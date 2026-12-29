//! Predicate algebra compiler for Burnish Query DSL (`DESIGN-QUERY-DSL §2.2 & §2.5`).
//!
//! Compiles recursive, Schema-First JSON predicates into flat validated wire DAGs
//! (`QueryPlan`, `PositionsQuery`, `JsonNested`, `relations.Plan`, `include.Spec`).
//! Automatically lifts top-level conjunct `relation` subtrees into `relations.root`
//! (WCOJ/SIP fast path) and lowers `relation` inside `or`/`not`/`bool.should`/`dis_max`
//! into `QueryNode.relation_ref` (`OR(local, relation)` path).
const std = @import("std");
const common = @import("common.zig");
const expr_mod = @import("expr.zig");
const A = common.A;
const Compiler = common.Compiler;
const PathScope = common.PathScope;
const search_query = common.search_query;
const QueryPlan = common.QueryPlan;
const QueryNode = common.QueryNode;
const search_values = common.search_values;
const search_relations = common.search_relations;
const search_include = common.search_include;
const ExpansionQuery = common.ExpansionQuery;
const ExpansionKind = common.ExpansionKind;
const ExpansionRewrite = common.ExpansionRewrite;
const ExpansionNamed = common.ExpansionNamed;
const PositionsQuery = common.PositionsQuery;
const PositionsNode = common.PositionsNode;
const PositionsRelationKind = common.PositionsRelationKind;
const GeoPolygon = common.GeoPolygon;
const GeoShape = common.GeoShape;
const GeoShapeRelation = common.GeoShapeRelation;
const JsonPredicate = common.JsonPredicate;
const JsonValue = common.JsonValue;
const JsonNestedQuery = common.JsonNestedQuery;
const JsonNode = common.JsonNode;
const JsonTextMode = common.JsonTextMode;

pub const QueryDag = struct {
    sa: A,
    nodes: std.ArrayList(QueryNode) = .empty,

    pub fn init(sa: A) QueryDag {
        return .{ .sa = sa };
    }

    pub fn emit(self: *QueryDag, node: QueryNode) !u32 {
        const idx = std.math.cast(u32, self.nodes.items.len) orelse return error.InvalidDsl;
        try self.nodes.append(self.sa, node);
        return idx;
    }

    pub fn buildPlan(self: *const QueryDag, root: u32, sim: search_query.Similarity) !QueryPlan {
        const plan = QueryPlan{
            .nodes = self.nodes.items,
            .root = root,
            .similarity = sim,
        };
        try search_query.validate(plan);
        return plan;
    }
};

pub const PredContext = union(enum) {
    root,
    stage: struct {
        stage_idx: u32,
        rel_conds_out: *std.ArrayList(u32),
    },
    pure_query,
};

pub fn parseSimilarity(sa: A, val: std.json.Value) !search_query.Similarity {
    const so = try common.expectObject(val);
    try common.checkKeys(so, &.{ "k1", "b", "provider" });
    var sim = search_query.Similarity{};
    if (so.get("k1")) |v| sim.k1 = try common.expectF32(v);
    if (so.get("b")) |v| sim.b = try common.expectF32(v);
    if (so.get("provider")) |pv| {
        if (pv != .null) {
            const ps = PathScope.push("provider");
            defer ps.pop();
            const po = try common.expectObject(pv);
            try common.checkKeys(po, &.{ "name", "version", "context" });
            const name = try sa.dupe(u8, try common.expectString(po.get("name") orelse {
                common.recordDiagKey("name", "missing required key 'name'", .{});
                return error.InvalidDsl;
            }));
            const ver = if (po.get("version")) |vv| try common.expectU64(vv) else 0;
            const ctx = if (po.get("context")) |cv| try sa.dupe(u8, try common.expectString(cv)) else "";
            sim.provider = .{ .name = name, .version = ver, .context = ctx };
        }
    }
    try sim.validate();
    return sim;
}

fn parseMatchOperator(val: std.json.Value) !search_query.MatchOperator {
    const s = try common.expectString(val);
    if (std.mem.eql(u8, s, "or")) return .or_op;
    if (std.mem.eql(u8, s, "and")) return .and_op;
    common.recordDiag("invalid operator '{s}'; expected 'or' or 'and'", .{s});
    return error.InvalidDsl;
}

fn parseWeightedField(sa: A, val: std.json.Value) !search_query.WeightedField {
    switch (val) {
        .string => |s| {
            if (std.mem.lastIndexOfScalar(u8, s, '^')) |caret| {
                const fname = s[0..caret];
                const boost_s = s[caret + 1 ..];
                if (fname.len == 0 or boost_s.len == 0) {
                    common.recordDiag("invalid weighted field '{s}'; expected 'field' or 'field^boost'", .{s});
                    return error.InvalidDsl;
                }
                const factor = std.fmt.parseFloat(f32, boost_s) catch {
                    common.recordDiag("invalid field boost '{s}' in '{s}'", .{ boost_s, s });
                    return error.InvalidDsl;
                };
                if (!std.math.isFinite(factor) or factor < 0) {
                    common.recordDiag("field boost must be finite and >= 0 in '{s}'", .{s});
                    return error.InvalidDsl;
                }
                return .{ .field = try sa.dupe(u8, fname), .boost = factor };
            }
            if (s.len == 0) {
                common.recordDiag("field name must not be empty", .{});
                return error.InvalidDsl;
            }
            return .{ .field = try sa.dupe(u8, s), .boost = 1.0 };
        },
        .object => |o| {
            try common.checkKeys(o, &.{ "field", "boost" });
            const fname = try common.expectString(o.get("field") orelse {
                common.recordDiagKey("field", "missing required key 'field'", .{});
                return error.InvalidDsl;
            });
            const factor: f32 = if (o.get("boost")) |bv| try common.expectF32(bv) else 1.0;
            return .{ .field = try sa.dupe(u8, fname), .boost = factor };
        },
        else => {
            common.recordDiag("expected field string ('title' or 'title^3') or {{field, boost}} object", .{});
            return error.InvalidDsl;
        },
    }
}

fn parseWeightedFields(sa: A, val: std.json.Value) ![]const search_query.WeightedField {
    const arr = try common.expectArray(val);
    const out = try sa.alloc(search_query.WeightedField, arr.len);
    for (arr, out) |item, *dst| dst.* = try parseWeightedField(sa, item);
    return out;
}

fn parseRangeValue(sa: A, val: std.json.Value) !search_query.RangeValue {
    return switch (val) {
        .bool => |b| .{ .boolean = b },
        .string => |s| .{ .string = try sa.dupe(u8, s) },
        .integer => |i| if (i >= 0) .{ .unsigned = @intCast(i) } else .{ .signed = i },
        .float => |f| if (std.math.isFinite(f)) .{ .float = f } else {
            common.recordDiag("range bound must be finite", .{});
            return error.InvalidDsl;
        },
        .number_string => |s| blk: {
            if (common.json_fmt.parseStrictDecimal(u64, s)) |u| break :blk .{ .unsigned = u } else |_| {}
            if (common.json_fmt.parseStrictSignedDecimal(i64, s)) |i| break :blk .{ .signed = i } else |_| {}
            const f = common.json_fmt.jsonToF64(val) catch {
                common.recordDiag("invalid numeric range bound '{s}'", .{s});
                return error.InvalidDsl;
            };
            break :blk .{ .float = f };
        },
        else => {
            common.recordDiag("range bound must be number, string, or boolean, got {s}", .{common.jsonValueKind(val)});
            return error.InvalidDsl;
        },
    };
}

fn formatTermValueString(sa: A, val: std.json.Value) ![]const u8 {
    return switch (val) {
        .string => |s| try sa.dupe(u8, s),
        .bool => |b| try sa.dupe(u8, if (b) "true" else "false"),
        .integer => |i| try std.fmt.allocPrint(sa, "{d}", .{i}),
        .float => |f| blk: {
            if (!std.math.isFinite(f)) {
                common.recordDiag("non-finite float in terms value", .{});
                return error.InvalidDsl;
            }
            break :blk try std.fmt.allocPrint(sa, "{d}", .{f});
        },
        .number_string => |s| blk: {
            _ = common.json_fmt.jsonToF64(val) catch {
                common.recordDiag("invalid numeric value '{s}' in terms", .{s});
                return error.InvalidDsl;
            };
            break :blk try sa.dupe(u8, s);
        },
        else => {
            common.recordDiag("expected string, number, or boolean in terms list, got {s}", .{common.jsonValueKind(val)});
            return error.InvalidDsl;
        },
    };
}

fn maybeWrapBoost(dag: *QueryDag, node_id: u32, o: std.json.ObjectMap) !u32 {
    if (o.get("boost")) |bv| {
        const ps = PathScope.push("boost");
        defer ps.pop();
        const factor = try common.expectF32(bv);
        return dag.emit(.{ .boost = .{ .input = node_id, .factor = factor } });
    }
    return node_id;
}

fn compileExpansionOp(sa: A, kind: ExpansionKind, o: std.json.ObjectMap) !ExpansionQuery {
    switch (kind) {
        .prefix, .wildcard => try common.checkKeys(o, &.{ "field", "text", "limit", "rewrite", "case_insensitive", "json_path", "boost" }),
        .fuzzy, .fuzzy_prefix => try common.checkKeys(o, &.{ "field", "text", "limit", "max_edits", "prefix_length", "transpositions", "rewrite", "case_insensitive", "json_path", "boost" }),
        .regex => try common.checkKeys(o, &.{ "field", "text", "limit", "rewrite", "regex_flags", "case_insensitive", "named", "json_path", "boost" }),
        .range => return error.InvalidDsl,
    }
    const field = try sa.dupe(u8, try common.expectString(o.get("field") orelse {
        common.recordDiagKey("field", "missing required key 'field'", .{});
        return error.InvalidDsl;
    }));
    const text = try sa.dupe(u8, try common.expectString(o.get("text") orelse {
        common.recordDiagKey("text", "missing required key 'text'", .{});
        return error.InvalidDsl;
    }));
    const limit: u32 = if (o.get("limit")) |lv| try common.expectU32(lv) else 64;
    const rewrite: ExpansionRewrite = if (o.get("rewrite")) |rv| blk: {
        const rs = try common.expectString(rv);
        break :blk std.meta.stringToEnum(ExpansionRewrite, rs) orelse {
            common.recordDiagKey("rewrite", "invalid rewrite '{s}'", .{rs});
            return error.InvalidDsl;
        };
    } else .constant_score;
    const ci = if (o.get("case_insensitive")) |v| try common.expectBool(v) else false;
    const jp: ?[]const []const u8 = if (o.get("json_path")) |jv| (if (jv == .null) null else try common.parseStringSlice(sa, jv)) else null;
    const max_edits: u8 = if (o.get("max_edits")) |v| try common.expectU8(v) else (if (kind == .fuzzy or kind == .fuzzy_prefix) 1 else 2);
    const trans: bool = if (o.get("transpositions")) |v| try common.expectBool(v) else true;
    const pfx_len: u32 = if (o.get("prefix_length")) |v| try common.expectU32(v) else 0;
    const regex_flags: u8 = if (o.get("regex_flags")) |v| try common.expectU8(v) else 63;
    const named: []const ExpansionNamed = if (o.get("named")) |nv| blk: {
        const narr = try common.expectArray(nv);
        const nout = try sa.alloc(ExpansionNamed, narr.len);
        for (narr, nout) |item, *dst| {
            const no = try common.expectObject(item);
            try common.checkKeys(no, &.{ "name", "expression" });
            dst.* = .{
                .name = try sa.dupe(u8, try common.expectString(no.get("name") orelse return error.InvalidDsl)),
                .expression = try sa.dupe(u8, try common.expectString(no.get("expression") orelse return error.InvalidDsl)),
            };
        }
        break :blk nout;
    } else &.{};
    return .{
        .field = field,
        .kind = kind,
        .limit = limit,
        .text = text,
        .json_path = jp,
        .max_edits = max_edits,
        .transpositions = trans,
        .prefix_length = pfx_len,
        .rewrite = rewrite,
        .regex_flags = regex_flags,
        .ascii_case_insensitive = ci,
        .named = named,
    };
}

fn compilePositionsNode(sa: A, nodes: *std.ArrayList(PositionsNode), val: std.json.Value, depth: usize) anyerror!u32 {
    if (depth > common.max_dsl_depth) {
        common.recordDiag("positions nesting exceeds maximum depth ({d})", .{common.max_dsl_depth});
        return error.DslTooDeep;
    }
    if (val == .string) {
        if (std.mem.eql(u8, val.string, "none")) {
            const idx = std.math.cast(u32, nodes.items.len) orelse return error.InvalidDsl;
            try nodes.append(sa, .none);
            return idx;
        }
        common.recordDiag("unknown string positions node '{s}'; expected 'none' or an operator object", .{val.string});
        return error.InvalidDsl;
    }
    const no = try common.expectObject(val);
    if (no.count() != 1) {
        common.recordDiag("positions node object must have exactly 1 operator key", .{});
        return error.InvalidDsl;
    }
    var it = no.iterator();
    const entry = it.next().?;
    const tag = entry.key_ptr.*;
    const body = entry.value_ptr.*;
    const ps = PathScope.push(tag);
    defer ps.pop();

    const node: PositionsNode = if (std.mem.eql(u8, tag, "none")) blk: {
        try common.expectUnitTag(body);
        break :blk .none;
    } else if (std.mem.eql(u8, tag, "term")) .{
        .term = try sa.dupe(u8, try common.expectString(body)),
    } else if (std.mem.eql(u8, tag, "analyzed")) blk: {
        if (body == .string) {
            break :blk .{ .analyzed = .{ .text = try sa.dupe(u8, body.string) } };
        }
        const sub = try common.expectObject(body);
        try common.checkKeys(sub, &.{ "text", "synonyms", "json_path" });
        break :blk .{ .analyzed = .{
            .text = try sa.dupe(u8, try common.expectString(sub.get("text") orelse return error.InvalidDsl)),
            .synonyms = if (sub.get("synonyms")) |sv| try common.expectBool(sv) else true,
            .json_path = if (sub.get("json_path")) |jv| (if (jv == .null) null else try common.parseStringSlice(sa, jv)) else null,
        } };
    } else if (std.mem.eql(u8, tag, "pattern")) blk: {
        const sub = try common.expectObject(body);
        try common.checkKeys(sub, &.{ "kind", "text", "upper", "include_lower", "include_upper", "max_edits", "prefix_length", "transpositions", "max_expansions", "json_path" });
        const ks = try common.expectString(sub.get("kind") orelse return error.InvalidDsl);
        const kind = std.meta.stringToEnum(ExpansionKind, ks) orelse {
            common.recordDiagKey("kind", "invalid positions pattern kind '{s}'", .{ks});
            return error.InvalidDsl;
        };
        break :blk .{ .pattern = .{
            .kind = kind,
            .json_path = if (sub.get("json_path")) |jv| (if (jv == .null) null else try common.parseStringSlice(sa, jv)) else null,
            .text = try sa.dupe(u8, try common.expectString(sub.get("text") orelse return error.InvalidDsl)),
            .upper = if (sub.get("upper")) |uv| try sa.dupe(u8, try common.expectString(uv)) else "",
            .include_lower = if (sub.get("include_lower")) |v| try common.expectBool(v) else true,
            .include_upper = if (sub.get("include_upper")) |v| try common.expectBool(v) else true,
            .max_edits = if (sub.get("max_edits")) |v| try common.expectU8(v) else 2,
            .prefix_length = if (sub.get("prefix_length")) |v| try common.expectU32(v) else 0,
            .transpositions = if (sub.get("transpositions")) |v| try common.expectBool(v) else true,
            .max_expansions = if (sub.get("max_expansions")) |v| try common.expectU32(v) else 128,
        } };
    } else if (std.mem.eql(u8, tag, "or")) blk: {
        const arr = try common.expectArray(body);
        const refs = try sa.alloc(u32, arr.len);
        for (arr, refs) |item, *dst| dst.* = try compilePositionsNode(sa, nodes, item, depth + 1);
        break :blk .{ .or_sources = refs };
    } else if (std.mem.eql(u8, tag, "phrase")) blk: {
        const arr = try common.expectArray(body);
        const refs = try sa.alloc(u32, arr.len);
        for (arr, refs) |item, *dst| dst.* = try compilePositionsNode(sa, nodes, item, depth + 1);
        break :blk .{ .phrase = refs };
    } else if (std.mem.eql(u8, tag, "near")) blk: {
        const sub = try common.expectObject(body);
        try common.checkKeys(sub, &.{ "sources", "slop", "ordered" });
        const arr = try common.expectArray(sub.get("sources") orelse return error.InvalidDsl);
        const refs = try sa.alloc(u32, arr.len);
        for (arr, refs) |item, *dst| dst.* = try compilePositionsNode(sa, nodes, item, depth + 1);
        break :blk .{ .near = .{
            .sources = refs,
            .slop = if (sub.get("slop")) |sv| try common.expectU32(sv) else 0,
            .ordered = if (sub.get("ordered")) |ov| try common.expectBool(ov) else true,
        } };
    } else if (std.mem.eql(u8, tag, "at_least")) blk: {
        const sub = try common.expectObject(body);
        try common.checkKeys(sub, &.{ "sources", "minimum" });
        const arr = try common.expectArray(sub.get("sources") orelse return error.InvalidDsl);
        const refs = try sa.alloc(u32, arr.len);
        for (arr, refs) |item, *dst| dst.* = try compilePositionsNode(sa, nodes, item, depth + 1);
        break :blk .{ .at_least = .{
            .sources = refs,
            .minimum = try common.expectU32(sub.get("minimum") orelse return error.InvalidDsl),
        } };
    } else if (std.mem.eql(u8, tag, "repeating")) blk: {
        const sub = try common.expectObject(body);
        try common.checkKeys(sub, &.{ "source", "count" });
        const src = try compilePositionsNode(sa, nodes, sub.get("source") orelse return error.InvalidDsl, depth + 1);
        break :blk .{ .repeating = .{ .source = src, .count = try common.expectU16(sub.get("count") orelse return error.InvalidDsl) } };
    } else if (std.mem.eql(u8, tag, "filter")) blk: {
        const sub = try common.expectObject(body);
        try common.checkKeys(sub, &.{ "source", "max_gaps", "max_width" });
        const src = try compilePositionsNode(sa, nodes, sub.get("source") orelse return error.InvalidDsl, depth + 1);
        break :blk .{ .filter = .{
            .source = src,
            .max_gaps = if (sub.get("max_gaps")) |mg| (if (mg == .null) null else try common.expectU32(mg)) else null,
            .max_width = if (sub.get("max_width")) |mw| (if (mw == .null) null else try common.expectU32(mw)) else null,
        } };
    } else if (std.mem.eql(u8, tag, "position_range")) blk: {
        const sub = try common.expectObject(body);
        try common.checkKeys(sub, &.{ "source", "start", "end" });
        const src = try compilePositionsNode(sa, nodes, sub.get("source") orelse return error.InvalidDsl, depth + 1);
        break :blk .{ .position_range = .{
            .source = src,
            .start = if (sub.get("start")) |sv| try common.expectU32(sv) else 0,
            .end = try common.expectU32(sub.get("end") orelse return error.InvalidDsl),
        } };
    } else if (std.mem.eql(u8, tag, "excluding")) blk: {
        const sub = try common.expectObject(body);
        try common.checkKeys(sub, &.{ "include", "exclude", "pre", "post" });
        const inc = try compilePositionsNode(sa, nodes, sub.get("include") orelse return error.InvalidDsl, depth + 1);
        const exc = try compilePositionsNode(sa, nodes, sub.get("exclude") orelse return error.InvalidDsl, depth + 1);
        break :blk .{ .excluding = .{
            .include = inc,
            .exclude = exc,
            .pre = if (sub.get("pre")) |pv| try common.expectU32(pv) else 0,
            .post = if (sub.get("post")) |pv| try common.expectU32(pv) else 0,
        } };
    } else if (std.mem.eql(u8, tag, "containing")) blk: {
        const sub = try common.expectObject(body);
        try common.checkKeys(sub, &.{ "big", "little" });
        const big = try compilePositionsNode(sa, nodes, sub.get("big") orelse return error.InvalidDsl, depth + 1);
        const lit = try compilePositionsNode(sa, nodes, sub.get("little") orelse return error.InvalidDsl, depth + 1);
        break :blk .{ .containing = .{ .big = big, .little = lit } };
    } else if (std.mem.eql(u8, tag, "within")) blk: {
        const sub = try common.expectObject(body);
        try common.checkKeys(sub, &.{ "big", "little" });
        const big = try compilePositionsNode(sa, nodes, sub.get("big") orelse return error.InvalidDsl, depth + 1);
        const lit = try compilePositionsNode(sa, nodes, sub.get("little") orelse return error.InvalidDsl, depth + 1);
        break :blk .{ .within = .{ .big = big, .little = lit } };
    } else if (std.mem.eql(u8, tag, "relation")) blk: {
        const sub = try common.expectObject(body);
        try common.checkKeys(sub, &.{ "source", "reference", "kind" });
        const src = try compilePositionsNode(sa, nodes, sub.get("source") orelse return error.InvalidDsl, depth + 1);
        const ref = try compilePositionsNode(sa, nodes, sub.get("reference") orelse return error.InvalidDsl, depth + 1);
        const ks = try common.expectString(sub.get("kind") orelse return error.InvalidDsl);
        const kind = std.meta.stringToEnum(PositionsRelationKind, ks) orelse {
            common.recordDiagKey("kind", "invalid positional relation kind '{s}'", .{ks});
            return error.InvalidDsl;
        };
        break :blk .{ .relation = .{ .source = src, .reference = ref, .kind = kind } };
    } else if (std.mem.eql(u8, tag, "positioned")) blk: {
        const sub = try common.expectObject(body);
        try common.checkKeys(sub, &.{ "terms", "positions" });
        break :blk .{ .positioned = .{
            .terms = try common.parseStringSlice(sa, sub.get("terms") orelse return error.InvalidDsl),
            .positions = try common.parseU32Slice(sa, sub.get("positions") orelse return error.InvalidDsl),
        } };
    } else if (std.mem.eql(u8, tag, "field_mask")) blk: {
        const sub = try common.expectObject(body);
        try common.checkKeys(sub, &.{ "field", "source" });
        const src = try compilePositionsNode(sa, nodes, sub.get("source") orelse return error.InvalidDsl, depth + 1);
        break :blk .{ .field_mask = .{
            .field = try sa.dupe(u8, try common.expectString(sub.get("field") orelse return error.InvalidDsl)),
            .source = src,
        } };
    } else if (std.mem.eql(u8, tag, "extend")) blk: {
        const sub = try common.expectObject(body);
        try common.checkKeys(sub, &.{ "source", "before", "after" });
        const src = try compilePositionsNode(sa, nodes, sub.get("source") orelse return error.InvalidDsl, depth + 1);
        break :blk .{ .extend = .{
            .source = src,
            .before = if (sub.get("before")) |bv| try common.expectU32(bv) else 0,
            .after = if (sub.get("after")) |av| try common.expectU32(av) else 0,
        } };
    } else {
        common.recordDiag("unknown positions operator '{s}'", .{tag});
        return error.InvalidDsl;
    };

    const idx = std.math.cast(u32, nodes.items.len) orelse return error.InvalidDsl;
    try nodes.append(sa, node);
    return idx;
}

fn compilePositions(sa: A, o: std.json.ObjectMap, depth: usize) !PositionsQuery {
    try common.checkKeys(o, &.{ "field", "root", "scoring", "boost" });
    const field = try sa.dupe(u8, try common.expectString(o.get("field") orelse {
        common.recordDiagKey("field", "missing required key 'field'", .{});
        return error.InvalidDsl;
    }));
    const root_val = o.get("root") orelse {
        common.recordDiagKey("root", "missing required key 'root'", .{});
        return error.InvalidDsl;
    };
    var nodes: std.ArrayList(PositionsNode) = .empty;
    const root = blk: {
        const ps = PathScope.push("root");
        defer ps.pop();
        break :blk try compilePositionsNode(sa, &nodes, root_val, depth + 1);
    };
    var scoring: @FieldType(PositionsQuery, "scoring") = .span;
    if (o.get("scoring")) |sv| {
        const ps = PathScope.push("scoring");
        defer ps.pop();
        if (sv == .string) {
            if (!std.mem.eql(u8, sv.string, "span")) {
                common.recordDiag("invalid positions scoring '{s}'; expected 'span' or {{\"interval\": ...}}", .{sv.string});
                return error.InvalidDsl;
            }
        } else {
            const so = try common.expectObject(sv);
            if (so.count() != 1) return error.InvalidDsl;
            if (so.get("span")) |spv| {
                try common.expectUnitTag(spv);
                scoring = .span;
            } else if (so.get("interval")) |iv| {
                const io_map = try common.expectObject(iv);
                try common.checkKeys(io_map, &.{ "pivot", "exponent" });
                scoring = .{ .interval = .{
                    .pivot = if (io_map.get("pivot")) |pv| try common.expectF32(pv) else 1.0,
                    .exponent = if (io_map.get("exponent")) |ev| try common.expectF32(ev) else 1.0,
                } };
            } else {
                common.recordDiag("expected 'span' or 'interval'", .{});
                return error.InvalidDsl;
            }
        }
    }
    return .{ .field = field, .nodes = nodes.items, .root = root, .scoring = scoring };
}

fn parseNestedPathFromObj(sa: A, o: std.json.ObjectMap) ![]const []const u8 {
    const has_path = o.get("path") != null;
    const has_field = o.get("field") != null;
    if (has_path == has_field) {
        common.recordDiag("nested predicate requires exactly one of 'field' or 'path'", .{});
        return error.InvalidDsl;
    }
    if (o.get("path")) |pv| {
        if (pv == .string) return common.splitDotPath(sa, pv.string);
        return common.parseNonEmptyPathSlice(sa, pv);
    }
    return common.splitDotPath(sa, try common.expectString(o.get("field").?));
}

fn compileJsonNestedNode(sa: A, nodes: *std.ArrayList(JsonNode), val: std.json.Value, depth: usize) anyerror!u32 {
    if (depth > common.max_dsl_depth) {
        common.recordDiag("json_nested nesting exceeds maximum depth ({d})", .{common.max_dsl_depth});
        return error.DslTooDeep;
    }
    const o = try common.expectObject(val);
    if (o.count() != 1) {
        common.recordDiag("json_nested predicate object must have exactly 1 operator key", .{});
        return error.InvalidDsl;
    }
    var it = o.iterator();
    const entry = it.next().?;
    const tag = entry.key_ptr.*;
    const body = entry.value_ptr.*;
    const ps = PathScope.push(tag);
    defer ps.pop();

    const node: JsonNode = if (std.mem.eql(u8, tag, "term")) blk: {
        const sub = try common.expectObject(body);
        try common.checkKeys(sub, &.{ "field", "path", "value" });
        const path = try parseNestedPathFromObj(sa, sub);
        const jv = try common.parseJsonValue(sa, sub.get("value") orelse {
            common.recordDiagKey("value", "missing required key 'value'", .{});
            return error.InvalidDsl;
        });
        break :blk .{ .path = .{ .path = path, .predicate = .{ .equal = jv } } };
    } else if (std.mem.eql(u8, tag, "exists")) blk: {
        const path: []const []const u8 = switch (body) {
            .string => |s| try common.splitDotPath(sa, s),
            .object => |sub| blk_o: {
                try common.checkKeys(sub, &.{ "field", "path" });
                break :blk_o try parseNestedPathFromObj(sa, sub);
            },
            else => {
                common.recordDiag("expected field path string or {{field|path}} object in 'exists'", .{});
                return error.InvalidDsl;
            },
        };
        break :blk .{ .path = .{ .path = path, .predicate = .exists } };
    } else if (std.mem.eql(u8, tag, "range")) blk: {
        const sub = try common.expectObject(body);
        try common.checkKeys(sub, &.{ "field", "path", "gt", "gte", "lt", "lte" });
        const path = try parseNestedPathFromObj(sa, sub);
        const gt_v: ?std.json.Value = if (sub.get("gt")) |v| (if (v == .null) null else v) else null;
        const gte_v: ?std.json.Value = if (sub.get("gte")) |v| (if (v == .null) null else v) else null;
        const lt_v: ?std.json.Value = if (sub.get("lt")) |v| (if (v == .null) null else v) else null;
        const lte_v: ?std.json.Value = if (sub.get("lte")) |v| (if (v == .null) null else v) else null;
        if (gt_v != null and gte_v != null) return error.InvalidDsl;
        if (lt_v != null and lte_v != null) return error.InvalidDsl;
        var min_v: ?JsonValue = null;
        var inc_min = true;
        if (gte_v) |v| {
            min_v = try common.parseJsonValue(sa, v);
            inc_min = true;
        } else if (gt_v) |v| {
            min_v = try common.parseJsonValue(sa, v);
            inc_min = false;
        }
        var max_v: ?JsonValue = null;
        var inc_max = true;
        if (lte_v) |v| {
            max_v = try common.parseJsonValue(sa, v);
            inc_max = true;
        } else if (lt_v) |v| {
            max_v = try common.parseJsonValue(sa, v);
            inc_max = false;
        }
        if (min_v == null and max_v == null) {
            common.recordDiag("range requires at least one of gt, gte, lt, lte", .{});
            return error.InvalidDsl;
        }
        break :blk .{ .path = .{ .path = path, .predicate = .{ .range = .{
            .min = min_v,
            .max = max_v,
            .include_min = inc_min,
            .include_max = inc_max,
        } } } };
    } else if (std.mem.eql(u8, tag, "json_path") or std.mem.eql(u8, tag, "path")) blk: {
        const sub = try common.expectObject(body);
        try common.checkKeys(sub, &.{ "path", "predicate" });
        break :blk .{ .path = .{
            .path = try common.parseNonEmptyPathSlice(sa, sub.get("path") orelse return error.InvalidDsl),
            .predicate = if (sub.get("predicate")) |pv| try common.parseJsonPredicate(sa, pv) else .exists,
        } };
    } else if (std.mem.eql(u8, tag, "match")) blk: {
        const sub = try common.expectObject(body);
        try common.checkKeys(sub, &.{ "field", "path", "text", "operator" });
        const path = try parseNestedPathFromObj(sa, sub);
        const text = try common.expectString(sub.get("text") orelse return error.InvalidDsl);
        if (std.mem.trim(u8, text, " \t\r\n").len == 0) {
            common.recordDiagKey("text", "nested match query requires non-empty text", .{});
            return error.InvalidDsl;
        }
        const mode: JsonTextMode = if (sub.get("operator")) |ov| blk_m: {
            const op = try parseMatchOperator(ov);
            break :blk_m if (op == .and_op) .all else .any;
        } else .any;
        break :blk .{ .analyzed_text = .{
            .path = path,
            .text = try sa.dupe(u8, text),
            .mode = switch (mode) {
                .all => .all,
                .any => .any,
                .phrase => .phrase,
            },
        } };
    } else if (std.mem.eql(u8, tag, "match_phrase")) blk: {
        const sub = try common.expectObject(body);
        try common.checkKeys(sub, &.{ "field", "path", "text" });
        const path = try parseNestedPathFromObj(sa, sub);
        const text = try common.expectString(sub.get("text") orelse return error.InvalidDsl);
        if (std.mem.trim(u8, text, " \t\r\n").len == 0) {
            common.recordDiagKey("text", "nested match_phrase query requires non-empty text", .{});
            return error.InvalidDsl;
        }
        break :blk .{ .analyzed_text = .{ .path = path, .text = try sa.dupe(u8, text), .mode = .phrase } };
    } else if (std.mem.eql(u8, tag, "text")) blk: {
        const sub = try common.expectObject(body);
        try common.checkKeys(sub, &.{ "field", "path", "terms", "mode" });
        const path = try parseNestedPathFromObj(sa, sub);
        const mode: JsonTextMode = if (sub.get("mode")) |mv|
            std.meta.stringToEnum(JsonTextMode, try common.expectString(mv)) orelse return error.InvalidDsl
        else
            .all;
        break :blk .{ .text = .{
            .path = path,
            .terms = try common.parseStringSlice(sa, sub.get("terms") orelse return error.InvalidDsl),
            .mode = mode,
        } };
    } else if (std.mem.eql(u8, tag, "and")) blk: {
        const arr = try common.expectArray(body);
        const refs = try sa.alloc(u32, arr.len);
        for (arr, refs) |item, *dst| dst.* = try compileJsonNestedNode(sa, nodes, item, depth + 1);
        break :blk .{ .boolean = .{ .musts = refs } };
    } else if (std.mem.eql(u8, tag, "or")) blk: {
        const arr = try common.expectArray(body);
        if (arr.len == 0) {
            common.recordDiag("'or' inside json_nested must not be empty", .{});
            return error.InvalidDsl;
        }
        const refs = try sa.alloc(u32, arr.len);
        for (arr, refs) |item, *dst| dst.* = try compileJsonNestedNode(sa, nodes, item, depth + 1);
        break :blk .{ .boolean = .{ .shoulds = refs, .minimum_should_match = 1 } };
    } else if (std.mem.eql(u8, tag, "not")) blk: {
        const child = try compileJsonNestedNode(sa, nodes, body, depth + 1);
        const refs = try sa.dupe(u32, &.{child});
        break :blk .{ .boolean = .{ .must_nots = refs } };
    } else if (std.mem.eql(u8, tag, "bool")) blk: {
        const sub = try common.expectObject(body);
        try common.checkKeys(sub, &.{ "must", "filter", "should", "must_not", "minimum_should_match" });
        var musts: std.ArrayList(u32) = .empty;
        var shoulds: std.ArrayList(u32) = .empty;
        var must_nots: std.ArrayList(u32) = .empty;
        inline for (.{ "must", "filter" }) |k| {
            if (sub.get(k)) |mv| {
                for (try common.expectArray(mv)) |item| {
                    try musts.append(sa, try compileJsonNestedNode(sa, nodes, item, depth + 1));
                }
            }
        }
        if (sub.get("should")) |sv| {
            for (try common.expectArray(sv)) |item| {
                try shoulds.append(sa, try compileJsonNestedNode(sa, nodes, item, depth + 1));
            }
        }
        if (sub.get("must_not")) |mnv| {
            for (try common.expectArray(mnv)) |item| {
                try must_nots.append(sa, try compileJsonNestedNode(sa, nodes, item, depth + 1));
            }
        }
        const msm: ?u32 = if (sub.get("minimum_should_match")) |mv| (if (mv == .null) null else try common.expectU32(mv)) else null;
        break :blk .{ .boolean = .{
            .musts = musts.items,
            .shoulds = shoulds.items,
            .must_nots = must_nots.items,
            .minimum_should_match = msm,
        } };
    } else if (std.mem.eql(u8, tag, "json_nested")) blk: {
        const sub = try common.expectObject(body);
        try common.checkKeys(sub, &.{ "path", "where" });
        const path = try common.parseNonEmptyPathSlice(sa, sub.get("path") orelse return error.InvalidDsl);
        const child = try compileJsonNestedNode(sa, nodes, sub.get("where") orelse return error.InvalidDsl, depth + 1);
        break :blk .{ .nested = .{ .path = path, .filter = child } };
    } else {
        common.recordDiag("unsupported operator '{s}' inside json_nested.where", .{tag});
        return error.InvalidDsl;
    };

    const idx = std.math.cast(u32, nodes.items.len) orelse return error.InvalidDsl;
    try nodes.append(sa, node);
    return idx;
}

pub fn compileJsonNestedSpec(sa: A, field: []const u8, path: []const []const u8, where_val: std.json.Value, depth: usize) !JsonNestedQuery {
    var nodes: std.ArrayList(JsonNode) = .empty;
    const root = blk: {
        const ps = PathScope.push("where");
        defer ps.pop();
        break :blk try compileJsonNestedNode(sa, &nodes, where_val, depth + 1);
    };
    return .{ .field = field, .path = path, .nodes = nodes.items, .root = root };
}

fn defaultInnerHitsName(sa: A, field: []const u8, path: []const []const u8) ![]const u8 {
    if (path.len == 0) return sa.dupe(u8, field);
    var total: usize = field.len;
    for (path) |seg| total += 1 + seg.len;
    const out = try sa.alloc(u8, total);
    @memcpy(out[0..field.len], field);
    var at: usize = field.len;
    for (path) |seg| {
        out[at] = '.';
        at += 1;
        @memcpy(out[at .. at + seg.len], seg);
        at += seg.len;
    }
    return out;
}

fn parseInnerHitsSort(sa: A, val: std.json.Value) !common.search_nested_hits.Sort {
    const so = try common.expectObject(val);
    try common.checkKeys(so, &.{ "field", "path", "type", "order", "missing", "selector" });
    const path = try parseNestedPathFromObj(sa, so);
    const ts = try common.expectString(so.get("type") orelse {
        common.recordDiagKey("type", "inner_hits sort requires 'type' (u64, i64, f64, boolean, string, or date)", .{});
        return error.InvalidDsl;
    });
    const kind = std.meta.stringToEnum(common.search_nested_hits.JsonType, ts) orelse {
        common.recordDiagKey("type", "invalid inner_hits sort type '{s}'; expected u64, i64, f64, boolean, string, or date", .{ts});
        return error.InvalidDsl;
    };
    const desc: bool = if (so.get("order")) |ov| blk: {
        const os = try common.expectString(ov);
        if (std.mem.eql(u8, os, "desc")) break :blk true;
        if (std.mem.eql(u8, os, "asc")) break :blk false;
        common.recordDiagKey("order", "invalid sort order '{s}'; expected 'asc' or 'desc'", .{os});
        return error.InvalidDsl;
    } else false;
    const missing_first: bool = if (so.get("missing")) |mv| blk: {
        const ms = try common.expectString(mv);
        if (std.mem.eql(u8, ms, "first")) break :blk true;
        if (std.mem.eql(u8, ms, "last")) break :blk false;
        common.recordDiagKey("missing", "invalid missing placement '{s}'; expected 'first' or 'last'", .{ms});
        return error.InvalidDsl;
    } else false;
    const selector: common.search_values.Selector = if (so.get("selector")) |sv|
        try common.parseSelector(try common.expectString(sv))
    else
        .min;
    return .{
        .path = path,
        .kind = kind,
        .desc = desc,
        .missing_first = missing_first,
        .selector = selector,
    };
}

fn compileInnerHitsSpec(c: *Compiler, query: JsonNestedQuery, val: std.json.Value) !void {
    const ps = PathScope.push("inner_hits");
    defer ps.pop();
    var spec = common.search_nested_hits.Spec{
        .name = try defaultInnerHitsName(c.sa, query.field, query.path),
        .query = query,
    };
    switch (val) {
        .bool => |b| {
            if (!b) return;
        },
        .object => |io| {
            try common.checkKeys(io, &.{ "name", "size", "offset", "sort", "source" });
            if (io.get("name")) |nv| {
                if (nv != .null) spec.name = try c.sa.dupe(u8, try common.expectString(nv));
            }
            if (io.get("size")) |sv| {
                if (sv != .null) spec.size = try common.expectU32(sv);
            }
            if (io.get("offset")) |ov| {
                if (ov != .null) spec.offset = try common.expectU32(ov);
            }
            if (io.get("sort")) |sv| {
                if (sv != .null) {
                    const sps = PathScope.push("sort");
                    defer sps.pop();
                    const sarr = try common.expectArray(sv);
                    if (sarr.len > common.search_nested_hits.max_sorts) {
                        common.recordDiag("inner_hits sort exceeds maximum {d} entries", .{common.search_nested_hits.max_sorts});
                        return error.InvalidDsl;
                    }
                    const sorts = try c.sa.alloc(common.search_nested_hits.Sort, sarr.len);
                    for (sarr, sorts) |item, *dst| dst.* = try parseInnerHitsSort(c.sa, item);
                    spec.sorts = sorts;
                }
            }
            if (io.get("source")) |sv| {
                if (sv != .null) {
                    const sps = PathScope.push("source");
                    defer sps.pop();
                    spec.source = try common.parseSourceFilterValue(c.sa, sv);
                }
            }
        },
        else => {
            common.recordDiag("expected boolean or object for inner_hits, got {s}", .{common.jsonValueKind(val)});
            return error.InvalidDsl;
        },
    }
    if (c.inner_hits.items.len >= common.search_nested_hits.max_specs) {
        common.recordDiag("exceeds maximum {d} inner_hits specifications", .{common.search_nested_hits.max_specs});
        return error.InvalidDsl;
    }
    for (c.inner_hits.items) |prev| {
        if (std.mem.eql(u8, prev.name, spec.name)) {
            common.recordDiag("duplicate inner_hits name '{s}'; specify distinct 'name' values", .{spec.name});
            return error.InvalidDsl;
        }
    }
    common.search_nested_hits.validateSpecs(&.{spec}) catch {
        common.recordDiag("invalid inner_hits specification (size <= {d}, offset + size <= {d})", .{
            common.search_nested_hits.max_size,
            common.search_nested_hits.max_window,
        });
        return error.InvalidDsl;
    };
    try c.inner_hits.append(c.sa, spec);
}

fn compileJsonNested(c: ?*Compiler, sa: A, o: std.json.ObjectMap, allow_inner_hits: bool, depth: usize) !JsonNestedQuery {
    if (allow_inner_hits) {
        try common.checkKeys(o, &.{ "field", "path", "where", "inner_hits", "boost" });
    } else {
        try common.checkKeys(o, &.{ "field", "path", "where", "boost" });
    }
    const field = try sa.dupe(u8, try common.expectString(o.get("field") orelse {
        common.recordDiagKey("field", "missing required key 'field'", .{});
        return error.InvalidDsl;
    }));
    const path: []const []const u8 = if (o.get("path")) |pv| blk: {
        if (pv == .null) break :blk &.{};
        if (pv == .string) break :blk try common.splitDotPath(sa, pv.string);
        break :blk try common.parseStringSlice(sa, pv);
    } else &.{};
    const where_val = o.get("where") orelse {
        common.recordDiagKey("where", "missing required key 'where'", .{});
        return error.InvalidDsl;
    };
    const query = try compileJsonNestedSpec(sa, field, path, where_val, depth);
    if (o.get("inner_hits")) |ihv| {
        if (ihv != .null) {
            if (!allow_inner_hits or c == null) {
                common.recordDiagKey("inner_hits", "'inner_hits' is only allowed on top-level query/filter json_nested clauses", .{});
                return error.InvalidDsl;
            }
            try compileInnerHitsSpec(c.?, query, ihv);
        }
    }
    return query;
}

/// Returns true iff `val` consists solely of `relation` nodes combined with
/// `and`, `or`, `not`, or `bool` (containing at least one `relation`).
pub fn isPureRelationPredicate(val: std.json.Value, has_rel: *bool, depth: usize) bool {
    if (depth > common.max_dsl_depth) return false;
    if (val != .object or val.object.count() != 1) return false;
    var it = val.object.iterator();
    const entry = it.next().?;
    const tag = entry.key_ptr.*;
    const body = entry.value_ptr.*;
    if (std.mem.eql(u8, tag, "relation")) {
        has_rel.* = true;
        return true;
    }
    if (std.mem.eql(u8, tag, "not")) {
        return isPureRelationPredicate(body, has_rel, depth + 1);
    }
    if (std.mem.eql(u8, tag, "and") or std.mem.eql(u8, tag, "or")) {
        if (body != .array or body.array.items.len == 0) return false;
        for (body.array.items) |item| {
            if (!isPureRelationPredicate(item, has_rel, depth + 1)) return false;
        }
        return true;
    }
    if (std.mem.eql(u8, tag, "bool")) {
        if (body != .object) return false;
        const bo = body.object;
        var has_req = false;
        var should_len: usize = 0;
        if (bo.get("must")) |v| {
            if (v != .array) return false;
            if (v.array.items.len != 0) has_req = true;
            for (v.array.items) |item| if (!isPureRelationPredicate(item, has_rel, depth + 1)) return false;
        }
        if (bo.get("filter")) |v| {
            if (v != .array) return false;
            if (v.array.items.len != 0) has_req = true;
            for (v.array.items) |item| if (!isPureRelationPredicate(item, has_rel, depth + 1)) return false;
        }
        if (bo.get("should")) |v| {
            if (v != .array) return false;
            should_len = v.array.items.len;
            for (v.array.items) |item| if (!isPureRelationPredicate(item, has_rel, depth + 1)) return false;
        }
        if (bo.get("must_not")) |v| {
            if (v != .array) return false;
            for (v.array.items) |item| if (!isPureRelationPredicate(item, has_rel, depth + 1)) return false;
        }
        const msm_opt: ?u32 = if (bo.get("minimum_should_match")) |mv|
            (if (mv == .null) null else common.json_fmt.jsonToUnsigned(u32, mv) catch return false)
        else
            null;
        if (msm_opt) |m| if (m > should_len) return false;
        const eff_msm: u32 = msm_opt orelse (if (has_req) 0 else if (should_len != 0) 1 else 0);
        if (eff_msm > 1) return false;
        return true;
    }
    return false;
}

pub const CompiledStage = struct {
    stage_idx: u32,
    where_cond: ?u32,
};

fn compileStageSpec(c: *Compiler, ro: std.json.ObjectMap, parent_stage: ?u32, allow_alias: bool, depth: usize) anyerror!CompiledStage {
    if (depth > common.max_dsl_depth) {
        common.recordDiag("relation nesting exceeds maximum depth ({d})", .{common.max_dsl_depth});
        return error.DslTooDeep;
    }
    if (allow_alias) {
        try common.checkKeys(ro, &.{ "as", "field", "direction", "targets", "where", "let" });
    } else {
        try common.checkKeys(ro, &.{ "field", "direction", "targets", "where", "let" });
    }

    const field_s = blk: {
        const ps = PathScope.push("field");
        defer ps.pop();
        break :blk try common.expectString(ro.get("field") orelse {
            common.recordDiag("missing required key 'field'", .{});
            return error.InvalidDsl;
        });
    };
    if (field_s.len == 0 or !std.unicode.utf8ValidateSlice(field_s)) {
        common.recordDiagKey("field", "relation field must be non-empty UTF-8", .{});
        return error.InvalidDsl;
    }

    const dir: search_relations.Direction = if (ro.get("direction")) |dv| blk: {
        const ps = PathScope.push("direction");
        defer ps.pop();
        const ds = try common.expectString(dv);
        break :blk std.meta.stringToEnum(search_relations.Direction, ds) orelse {
            common.recordDiag("invalid direction '{s}'; expected 'outgoing' or 'incoming'", .{ds});
            return error.InvalidDsl;
        };
    } else .outgoing;

    var target_kind: []const u8 = "";
    var target_kinds: []const []const u8 = &.{};
    if (ro.get("targets")) |tv| {
        if (tv != .null) {
            const ps = PathScope.push("targets");
            defer ps.pop();
            const ts = try common.parseStringSlice(c.sa, tv);
            if (ts.len == 0) {
                common.recordDiag("relation 'targets' must not be empty; omit 'targets' for polymorphic join", .{});
                return error.InvalidDsl;
            }
            for (ts) |tk| {
                if (tk.len == 0 or !std.unicode.utf8ValidateSlice(tk)) {
                    common.recordDiag("relation target kind must be non-empty UTF-8", .{});
                    return error.InvalidDsl;
                }
            }
            if (ts.len == 1) {
                target_kind = ts[0];
            } else {
                target_kinds = ts;
            }
        }
    }

    const stage_idx = std.math.cast(u32, c.stages.items.len) orelse return error.InvalidDsl;
    try c.stages.append(c.sa, .{
        .input = parent_stage,
        .field = try c.sa.dupe(u8, field_s),
        .direction = dir,
        .target_kind = target_kind,
        .target_kinds = target_kinds,
        .values = common.ValueScope.init(c.sa),
    });

    var registered_alias: ?[]const u8 = null;
    if (ro.get("as")) |av| {
        if (av != .null) {
            if (!c.allow_value_preds) {
                common.recordDiagKey("as", "'as' aliases are not supported in by_query predicates", .{});
                return error.InvalidDsl;
            }
            if (allow_alias) {
                const ps = PathScope.push("as");
                defer ps.pop();
                const alias = try common.expectString(av);
                if (alias.len == 0 or !std.unicode.utf8ValidateSlice(alias)) {
                    common.recordDiag("relation alias must be non-empty UTF-8", .{});
                    return error.InvalidDsl;
                }
                if (c.stage_aliases.contains(alias)) {
                    common.recordDiag("duplicate relation alias '{s}'", .{alias});
                    return error.InvalidDsl;
                }
                const duped = try c.sa.dupe(u8, alias);
                try c.stage_aliases.put(c.sa, duped, .{ .stage_idx = stage_idx, .where_cond = null });
                registered_alias = duped;
            }
        }
    }

    if (ro.get("let")) |lv| {
        if (lv != .null) {
            if (!c.allow_value_preds) {
                common.recordDiagKey("let", "'let' bindings are not supported in by_query predicates", .{});
                return error.InvalidDsl;
            }
            const ps = PathScope.push("let");
            defer ps.pop();
            try expr_mod.registerLetDefs(&c.stages.items[stage_idx].values, lv);
        }
    }

    var where_cond: ?u32 = null;
    if (ro.get("where")) |wv| {
        if (wv != .null) {
            const ps = PathScope.push("where");
            defer ps.pop();
            var stage_dag = QueryDag.init(c.sa);
            var child_rel_conds: std.ArrayList(u32) = .empty;
            const local_root = try compilePredicate(c, &stage_dag, wv, .{ .stage = .{
                .stage_idx = stage_idx,
                .rel_conds_out = &child_rel_conds,
            } }, true, depth + 1);
            if (local_root) |lr| {
                c.stages.items[stage_idx].query = try stage_dag.buildPlan(lr, .{});
            }
            if (child_rel_conds.items.len != 0) {
                var acc = child_rel_conds.items[0];
                for (child_rel_conds.items[1..]) |next| {
                    acc = try c.addRelCond(.{ .conjunction = .{ .left = acc, .right = next } });
                }
                where_cond = acc;
            }
        }
    }

    if (registered_alias) |alias| {
        c.stage_aliases.getPtr(alias).?.where_cond = where_cond;
    }

    // Validate any unused stage-local `let` definitions.
    try expr_mod.validateUnusedLets(c, &c.stages.items[stage_idx].values, false, false);
    return .{ .stage_idx = stage_idx, .where_cond = where_cond };
}

pub fn compileInlineRelStage(c: *Compiler, ro: std.json.ObjectMap, depth: usize) anyerror!CompiledStage {
    return compileStageSpec(c, ro, null, false, depth);
}

/// Compile a pure-relation predicate tree scoped to `parent_stage` into a `relations.Condition` index.
pub fn compileScopedRelCondition(c: *Compiler, val: std.json.Value, parent_stage: ?u32, depth: usize) anyerror!u32 {
    if (depth > common.max_dsl_depth) {
        common.recordDiag("relation condition nesting exceeds maximum depth ({d})", .{common.max_dsl_depth});
        return error.DslTooDeep;
    }
    const o = try common.expectObject(val);
    if (o.count() != 1) {
        common.recordDiag("relation condition must have exactly 1 operator key", .{});
        return error.InvalidDsl;
    }
    var it = o.iterator();
    const entry = it.next().?;
    const tag = entry.key_ptr.*;
    const body = entry.value_ptr.*;
    const ps = PathScope.push(tag);
    defer ps.pop();

    if (std.mem.eql(u8, tag, "relation")) {
        const ro = try common.expectObject(body);
        const st = try compileStageSpec(c, ro, parent_stage, true, depth + 1);
        return c.addRelCond(.{ .exists = .{ .stage = st.stage_idx, .where = st.where_cond } });
    }
    if (std.mem.eql(u8, tag, "not")) {
        const child = try compileScopedRelCondition(c, body, parent_stage, depth + 1);
        return c.addRelCond(.{ .not = child });
    }
    if (std.mem.eql(u8, tag, "and")) {
        const arr = try common.expectArray(body);
        if (arr.len == 0) return c.addRelCond(.all);
        var acc = try compileScopedRelCondition(c, arr[0], parent_stage, depth + 1);
        for (arr[1..]) |item| {
            const rhs = try compileScopedRelCondition(c, item, parent_stage, depth + 1);
            acc = try c.addRelCond(.{ .conjunction = .{ .left = acc, .right = rhs } });
        }
        return acc;
    }
    if (std.mem.eql(u8, tag, "or")) {
        const arr = try common.expectArray(body);
        if (arr.len == 0) {
            common.recordDiag("empty 'or' in relation condition", .{});
            return error.InvalidDsl;
        }
        var acc = try compileScopedRelCondition(c, arr[0], parent_stage, depth + 1);
        for (arr[1..]) |item| {
            const rhs = try compileScopedRelCondition(c, item, parent_stage, depth + 1);
            acc = try c.addRelCond(.{ .disjunction = .{ .left = acc, .right = rhs } });
        }
        return acc;
    }
    if (std.mem.eql(u8, tag, "bool")) {
        const bo = try common.expectObject(body);
        try common.checkKeys(bo, &.{ "must", "filter", "should", "must_not", "minimum_should_match" });
        var parts: std.ArrayList(u32) = .empty;
        var has_req = false;
        inline for (.{ "must", "filter" }) |k| {
            if (bo.get(k)) |v| {
                const arr = try common.expectArray(v);
                if (arr.len != 0) has_req = true;
                for (arr) |item| {
                    try parts.append(c.sa, try compileScopedRelCondition(c, item, parent_stage, depth + 1));
                }
            }
        }
        const sarr: []const std.json.Value = if (bo.get("should")) |sv| try common.expectArray(sv) else &.{};
        const msm_opt: ?u32 = if (bo.get("minimum_should_match")) |mv|
            (if (mv == .null) null else try common.expectU32(mv))
        else
            null;
        if (msm_opt) |m| if (m > sarr.len) {
            common.recordDiagKey("minimum_should_match", "minimum_should_match ({d}) exceeds should clause count ({d})", .{ m, sarr.len });
            return error.InvalidDsl;
        };
        const eff_msm: u32 = msm_opt orelse (if (has_req) 0 else if (sarr.len != 0) 1 else 0);
        if (eff_msm > 1) {
            common.recordDiagKey("minimum_should_match", "minimum_should_match > 1 is unsupported inside pure-relation condition", .{});
            return error.InvalidDsl;
        }
        if (sarr.len != 0) {
            const sps = PathScope.push("should");
            defer sps.pop();
            if (eff_msm == 1) {
                var disj = try compileScopedRelCondition(c, sarr[0], parent_stage, depth + 1);
                for (sarr[1..]) |item| {
                    const rhs = try compileScopedRelCondition(c, item, parent_stage, depth + 1);
                    disj = try c.addRelCond(.{ .disjunction = .{ .left = disj, .right = rhs } });
                }
                try parts.append(c.sa, disj);
            } else {
                // Validate optional `should` clauses and register any `"as"` aliases without narrowing match truth.
                for (sarr) |item| _ = try compileScopedRelCondition(c, item, parent_stage, depth + 1);
            }
        }
        if (bo.get("must_not")) |mnv| {
            for (try common.expectArray(mnv)) |item| {
                const sub = try compileScopedRelCondition(c, item, parent_stage, depth + 1);
                try parts.append(c.sa, try c.addRelCond(.{ .not = sub }));
            }
        }
        if (parts.items.len == 0) return c.addRelCond(.all);
        var acc = parts.items[0];
        for (parts.items[1..]) |p| {
            acc = try c.addRelCond(.{ .conjunction = .{ .left = acc, .right = p } });
        }
        return acc;
    }
    common.recordDiag("expected nested 'relation' condition, got '{s}' (place local field filters on the stage's own 'where')", .{tag});
    return error.InvalidDsl;
}

/// Compile any `<Predicate>` into `dag`. Returns `null` when the predicate was
/// completely lifted into `relations.root` or `values.predicates` (caller treats
/// `null` as an implicit conjunct identity / `.match_all`).
pub fn compilePredicate(
    c: *Compiler,
    dag: *QueryDag,
    val: std.json.Value,
    ctx: PredContext,
    can_lift: bool,
    depth: usize,
) anyerror!?u32 {
    if (depth > common.max_dsl_depth) {
        common.recordDiag("query nesting exceeds maximum depth ({d})", .{common.max_dsl_depth});
        return error.DslTooDeep;
    }
    if (val == .string) {
        if (std.mem.eql(u8, val.string, "match_all")) return try dag.emit(.match_all);
        if (std.mem.eql(u8, val.string, "match_none")) return try dag.emit(.match_none);
        common.recordDiag("unknown string predicate '{s}'; expected 'match_all' or 'match_none'", .{val.string});
        return error.InvalidDsl;
    }

    // Fast lifting of top-level pure-relation subtrees (e.g. `relation`, `not(relation)`, `or(relation, relation)`).
    if (can_lift and ctx != .pure_query and c.allow_relations) {
        var has_rel = false;
        if (isPureRelationPredicate(val, &has_rel, 0) and has_rel) {
            const parent_stage: ?u32 = switch (ctx) {
                .root => null,
                .stage => |st| st.stage_idx,
                .pure_query => unreachable,
            };
            const cond_id = try compileScopedRelCondition(c, val, parent_stage, depth);
            switch (ctx) {
                .root => try c.rel_root_conjuncts.append(c.sa, cond_id),
                .stage => |st| try st.rel_conds_out.append(c.sa, cond_id),
                .pure_query => unreachable,
            }
            return null;
        }
    }

    // Fast lifting of top-level pure-value `cmp` subtrees into `values.predicates`.
    if (can_lift and ctx != .pure_query and c.allow_value_preds) {
        var has_cmp = false;
        if (expr_mod.isPureValuePredicate(val, &has_cmp, 0) and has_cmp) {
            switch (ctx) {
                .root => try c.deferred_val_preds.append(c.sa, .{ .origin = c.current_pred_origin, .val = val }),
                .stage => |st| {
                    if (try expr_mod.compileValuePredicate(c, &c.stages.items[st.stage_idx].values, val, false, depth)) |pid| {
                        try c.stages.items[st.stage_idx].values.pred_roots.append(c.sa, pid);
                    }
                },
                .pure_query => unreachable,
            }
            return null;
        }
    }

    const obj = try common.expectObject(val);
    if (obj.count() != 1) {
        common.recordDiag("predicate object must have exactly 1 operator key, got {d}", .{obj.count()});
        return error.InvalidDsl;
    }
    var it = obj.iterator();
    const entry = it.next().?;
    const tag = entry.key_ptr.*;
    const body = entry.value_ptr.*;
    const tag_scope = PathScope.push(tag);
    defer tag_scope.pop();

    const PredicateTag = enum {
        match_all,
        match_none,
        match,
        match_phrase,
        multi_match,
        query_string,
        term,
        terms,
        exists,
        range,
        prefix,
        wildcard,
        fuzzy,
        fuzzy_prefix,
        regex,
        positions,
        geo_box,
        geo_distance,
        geo_polygons,
        geo_shape,
        ip_range,
        point_range,
        json_path,
        json_nested,
        cmp,
        relation,
        @"and",
        @"or",
        not,
        @"bool",
        dis_max,
        boost,
        constant_score,
    };
    const pt = std.meta.stringToEnum(PredicateTag, tag) orelse {
        common.recordDiag("unknown query operator '{s}'", .{tag});
        return error.InvalidDsl;
    };
    return switch (pt) {
        .match_all => {
            try common.expectUnitTag(body);
            return try dag.emit(.match_all);
        },
        .match_none => {
            try common.expectUnitTag(body);
            return try dag.emit(.match_none);
        },
        .match, .match_phrase, .multi_match, .query_string => try compileMatchPredicate(c, dag, tag, body),
        .term, .terms, .exists, .range, .prefix, .wildcard, .fuzzy, .fuzzy_prefix, .regex, .positions => try compileTermAndPatternPredicate(c, dag, tag, body, depth),
        .geo_box, .geo_distance, .geo_polygons, .geo_shape, .ip_range, .point_range, .json_path, .json_nested => try compileSpatialAndStructuredPredicate(c, dag, tag, body, ctx, depth),
        .cmp, .relation => try compileValueOrRelationPredicate(c, dag, tag, body, ctx, depth),
        .@"and", .@"or", .not, .@"bool", .dis_max, .boost, .constant_score => try compileCompoundPredicate(c, dag, tag, body, ctx, can_lift, depth),
    };
}

fn compileMatchPredicate(c: *Compiler, dag: *QueryDag, tag: []const u8, body: std.json.Value) anyerror!u32 {
    if (std.mem.eql(u8, tag, "match")) {
        const o = try common.expectObject(body);
        try common.checkKeys(o, &.{ "field", "text", "operator", "minimum_should_match", "fuzziness", "prefix_length", "synonyms", "boost" });
        const field = try c.sa.dupe(u8, try common.expectString(o.get("field") orelse {
            common.recordDiagKey("field", "missing required key 'field'", .{});
            return error.InvalidDsl;
        }));
        const text = try c.sa.dupe(u8, try common.expectString(o.get("text") orelse {
            common.recordDiagKey("text", "missing required key 'text'", .{});
            return error.InvalidDsl;
        }));
        const op: search_query.MatchOperator = if (o.get("operator")) |ov| try parseMatchOperator(ov) else .or_op;
        const msm: ?u32 = if (o.get("minimum_should_match")) |mv| (if (mv == .null) null else try common.expectU32(mv)) else null;
        if (msm) |m| {
            if (op == .and_op) {
                common.recordDiagKey("minimum_should_match", "'minimum_should_match' cannot be combined with 'operator': 'and'", .{});
                return error.InvalidDsl;
            }
            if (m == 0) {
                common.recordDiagKey("minimum_should_match", "'minimum_should_match' must be >= 1; omit it or use 'bool.should' with 'minimum_should_match': 0 for optional boosts", .{});
                return error.InvalidDsl;
            }
        }
        const fuzz: u8 = if (o.get("fuzziness")) |fv| try common.expectU8(fv) else 0;
        const pfx: u32 = if (o.get("prefix_length")) |pv| try common.expectU32(pv) else 0;
        const syn: bool = if (o.get("synonyms")) |sv| try common.expectBool(sv) else true;
        const id = try dag.emit(.{ .analyzed_match = .{
            .field = field,
            .text = text,
            .operator = op,
            .minimum_should_match = msm,
            .fuzziness = fuzz,
            .prefix_length = pfx,
            .synonyms = syn,
        } });
        return try maybeWrapBoost(dag, id, o);
    }
    if (std.mem.eql(u8, tag, "match_phrase")) {
        const o = try common.expectObject(body);
        try common.checkKeys(o, &.{ "field", "text", "slop", "synonyms", "boost" });
        const field = try c.sa.dupe(u8, try common.expectString(o.get("field") orelse {
            common.recordDiagKey("field", "missing required key 'field'", .{});
            return error.InvalidDsl;
        }));
        const text = try c.sa.dupe(u8, try common.expectString(o.get("text") orelse {
            common.recordDiagKey("text", "missing required key 'text'", .{});
            return error.InvalidDsl;
        }));
        const slop: u32 = if (o.get("slop")) |sv| try common.expectU32(sv) else 0;
        const syn: bool = if (o.get("synonyms")) |sv| try common.expectBool(sv) else true;
        const id = try dag.emit(.{ .analyzed_phrase = .{ .field = field, .text = text, .slop = slop, .synonyms = syn } });
        return try maybeWrapBoost(dag, id, o);
    }
    if (std.mem.eql(u8, tag, "multi_match")) {
        const o = try common.expectObject(body);
        try common.checkKeys(o, &.{ "fields", "text", "type", "tie_breaker", "operator", "minimum_should_match", "fuzziness", "prefix_length", "synonyms", "boost" });
        const fields = try parseWeightedFields(c.sa, o.get("fields") orelse {
            common.recordDiagKey("fields", "missing required key 'fields'", .{});
            return error.InvalidDsl;
        });
        const text = try c.sa.dupe(u8, try common.expectString(o.get("text") orelse {
            common.recordDiagKey("text", "missing required key 'text'", .{});
            return error.InvalidDsl;
        }));
        const mode: search_query.MultiMatchMode = if (o.get("type")) |tv| blk: {
            const ts = try common.expectString(tv);
            break :blk std.meta.stringToEnum(search_query.MultiMatchMode, ts) orelse {
                common.recordDiagKey("type", "invalid multi_match type '{s}'; expected best_fields, most_fields, or cross_fields", .{ts});
                return error.InvalidDsl;
            };
        } else .best_fields;
        const tie: f32 = if (o.get("tie_breaker")) |tv| try common.expectF32(tv) else 0.0;
        const op: search_query.MatchOperator = if (o.get("operator")) |ov| try parseMatchOperator(ov) else .or_op;
        const msm: ?u32 = if (o.get("minimum_should_match")) |mv| (if (mv == .null) null else try common.expectU32(mv)) else null;
        if (msm) |m| {
            if (op == .and_op) {
                common.recordDiagKey("minimum_should_match", "'minimum_should_match' cannot be combined with 'operator': 'and'", .{});
                return error.InvalidDsl;
            }
            if (m == 0) {
                common.recordDiagKey("minimum_should_match", "'minimum_should_match' must be >= 1; omit it or use 'bool.should' with 'minimum_should_match': 0 for optional boosts", .{});
                return error.InvalidDsl;
            }
        }
        const fuzz: u8 = if (o.get("fuzziness")) |fv| try common.expectU8(fv) else 0;
        const pfx: u32 = if (o.get("prefix_length")) |pv| try common.expectU32(pv) else 0;
        const syn: bool = if (o.get("synonyms")) |sv| try common.expectBool(sv) else true;
        const id = try dag.emit(.{ .multi_match = .{
            .fields = fields,
            .text = text,
            .mode = mode,
            .tie_breaker = tie,
            .operator = op,
            .minimum_should_match = msm,
            .fuzziness = fuzz,
            .prefix_length = pfx,
            .synonyms = syn,
        } });
        return try maybeWrapBoost(dag, id, o);
    }
    if (std.mem.eql(u8, tag, "query_string")) {
        const o = try common.expectObject(body);
        try common.checkKeys(o, &.{ "text", "fields", "default_operator", "tie_breaker", "synonyms", "fuzzy_max_expansions", "boost" });
        const text = try c.sa.dupe(u8, try common.expectString(o.get("text") orelse {
            common.recordDiagKey("text", "missing required key 'text'", .{});
            return error.InvalidDsl;
        }));
        const fields: []const search_query.WeightedField = if (o.get("fields")) |fv| (if (fv == .null) &.{} else try parseWeightedFields(c.sa, fv)) else &.{};
        const op: search_query.MatchOperator = if (o.get("default_operator")) |ov| try parseMatchOperator(ov) else .or_op;
        const tie: ?f32 = if (o.get("tie_breaker")) |tv| (if (tv == .null) null else try common.expectF32(tv)) else null;
        const syn: bool = if (o.get("synonyms")) |sv| try common.expectBool(sv) else true;
        const fme: u32 = if (o.get("fuzzy_max_expansions")) |fv| try common.expectU32(fv) else 1024;
        const id = try dag.emit(.{ .query_string = .{
            .text = text,
            .fields = fields,
            .default_operator = op,
            .tie_breaker = tie,
            .synonyms = syn,
            .fuzzy_max_expansions = fme,
        } });
        return try maybeWrapBoost(dag, id, o);
    }
    unreachable;
}

fn compileTermAndPatternPredicate(c: *Compiler, dag: *QueryDag, tag: []const u8, body: std.json.Value, depth: usize) anyerror!u32 {
    if (std.mem.eql(u8, tag, "term")) {
        const o = try common.expectObject(body);
        try common.checkKeys(o, &.{ "field", "value", "boost" });
        const field = try c.sa.dupe(u8, try common.expectString(o.get("field") orelse {
            common.recordDiagKey("field", "missing required key 'field'", .{});
            return error.InvalidDsl;
        }));
        const vval = o.get("value") orelse {
            common.recordDiagKey("value", "missing required key 'value'", .{});
            return error.InvalidDsl;
        };
        const id: u32 = switch (vval) {
            .string => |s| try dag.emit(.{ .term = .{ .field = field, .value = try c.sa.dupe(u8, s) } }),
            .bool, .integer, .float, .number_string => blk: {
                const rv = try parseRangeValue(c.sa, vval);
                const bound = search_query.RangeBound{ .value = rv, .inclusive = true };
                break :blk try dag.emit(.{ .range = .{ .field = field, .lower = bound, .upper = bound } });
            },
            else => {
                common.recordDiagKey("value", "term value must be string, number, or boolean, got {s}", .{common.jsonValueKind(vval)});
                return error.InvalidDsl;
            },
        };
        return try maybeWrapBoost(dag, id, o);
    }
    if (std.mem.eql(u8, tag, "terms")) {
        const o = try common.expectObject(body);
        try common.checkKeys(o, &.{ "field", "values", "boost" });
        const field = try c.sa.dupe(u8, try common.expectString(o.get("field") orelse {
            common.recordDiagKey("field", "missing required key 'field'", .{});
            return error.InvalidDsl;
        }));
        const varr = try common.expectArray(o.get("values") orelse {
            common.recordDiagKey("values", "missing required key 'values'", .{});
            return error.InvalidDsl;
        });
        const vals = try c.sa.alloc([]const u8, varr.len);
        for (varr, vals) |item, *dst| dst.* = try formatTermValueString(c.sa, item);
        const id = try dag.emit(.{ .terms = .{ .field = field, .values = vals } });
        return try maybeWrapBoost(dag, id, o);
    }
    if (std.mem.eql(u8, tag, "exists")) {
        const field = switch (body) {
            .string => |s| s,
            .object => |o| blk: {
                try common.checkKeys(o, &.{"field"});
                break :blk try common.expectString(o.get("field") orelse {
                    common.recordDiagKey("field", "missing required key 'field'", .{});
                    return error.InvalidDsl;
                });
            },
            else => {
                common.recordDiag("expected field name string or {{\"field\": \"...\"}}", .{});
                return error.InvalidDsl;
            },
        };
        return try dag.emit(.{ .exists = try c.sa.dupe(u8, field) });
    }
    if (std.mem.eql(u8, tag, "range")) {
        const o = try common.expectObject(body);
        try common.checkKeys(o, &.{ "field", "gt", "gte", "lt", "lte", "type", "boost" });
        const field = try c.sa.dupe(u8, try common.expectString(o.get("field") orelse {
            common.recordDiagKey("field", "missing required key 'field'", .{});
            return error.InvalidDsl;
        }));
        const gt_v = if (o.get("gt")) |v| (if (v == .null) null else v) else null;
        const gte_v = if (o.get("gte")) |v| (if (v == .null) null else v) else null;
        const lt_v = if (o.get("lt")) |v| (if (v == .null) null else v) else null;
        const lte_v = if (o.get("lte")) |v| (if (v == .null) null else v) else null;
        if (gt_v != null and gte_v != null) {
            common.recordDiag("specify only one of 'gt' or 'gte'", .{});
            return error.InvalidDsl;
        }
        if (lt_v != null and lte_v != null) {
            common.recordDiag("specify only one of 'lt' or 'lte'", .{});
            return error.InvalidDsl;
        }
        // Multi-dimensional point box shorthand: `range` with array `gte`/`lte` bounds
        // lowers directly to `.point_range`/`.i64_point_range`/`.u64_point_range`.
        const any_array = (gt_v != null and gt_v.? == .array) or
            (gte_v != null and gte_v.? == .array) or
            (lt_v != null and lt_v.? == .array) or
            (lte_v != null and lte_v.? == .array);
        if (any_array) {
            if (gt_v != null or lt_v != null) {
                common.recordDiag("point range bounds only support inclusive 'gte' and 'lte' coordinate arrays", .{});
                return error.InvalidDsl;
            }
            const lo_arr = gte_v orelse {
                common.recordDiagKey("gte", "point range requires both 'gte' and 'lte' coordinate arrays", .{});
                return error.InvalidDsl;
            };
            const hi_arr = lte_v orelse {
                common.recordDiagKey("lte", "point range requires both 'gte' and 'lte' coordinate arrays", .{});
                return error.InvalidDsl;
            };
            if (lo_arr != .array or hi_arr != .array) {
                common.recordDiag("point range 'gte' and 'lte' must both be numeric arrays", .{});
                return error.InvalidDsl;
            }
            const t_s = if (o.get("type")) |tv| (if (tv == .null) "f64" else try common.expectString(tv)) else "f64";
            const id: u32 = if (std.mem.eql(u8, t_s, "f64") or std.mem.eql(u8, t_s, "point"))
                try dag.emit(.{ .point_range = .{ .field = field, .min = try common.parseF64Slice(c.sa, lo_arr), .max = try common.parseF64Slice(c.sa, hi_arr) } })
            else if (std.mem.eql(u8, t_s, "i64") or std.mem.eql(u8, t_s, "i64_point"))
                try dag.emit(.{ .i64_point_range = .{ .field = field, .min = try common.parseI64Slice(c.sa, lo_arr), .max = try common.parseI64Slice(c.sa, hi_arr) } })
            else if (std.mem.eql(u8, t_s, "u64") or std.mem.eql(u8, t_s, "u64_point"))
                try dag.emit(.{ .u64_point_range = .{ .field = field, .min = try common.parseU64Slice(c.sa, lo_arr), .max = try common.parseU64Slice(c.sa, hi_arr) } })
            else {
                common.recordDiagKey("type", "invalid point range type '{s}'; expected f64, i64, or u64", .{t_s});
                return error.InvalidDsl;
            };
            return try maybeWrapBoost(dag, id, o);
        }
        var lower: ?search_query.RangeBound = null;
        if (gte_v) |v| {
            lower = .{ .value = try parseRangeValue(c.sa, v), .inclusive = true };
        } else if (gt_v) |v| {
            lower = .{ .value = try parseRangeValue(c.sa, v), .inclusive = false };
        }
        var upper: ?search_query.RangeBound = null;
        if (lte_v) |v| {
            upper = .{ .value = try parseRangeValue(c.sa, v), .inclusive = true };
        } else if (lt_v) |v| {
            upper = .{ .value = try parseRangeValue(c.sa, v), .inclusive = false };
        }
        if (lower == null and upper == null) {
            common.recordDiag("range requires at least one of gt, gte, lt, lte", .{});
            return error.InvalidDsl;
        }
        const explicit_kind: ?search_values.Kind = if (o.get("type")) |tv| blk_ek: {
            if (tv == .null) break :blk_ek null;
            const k = try common.parseValueKind(try common.expectString(tv));
            switch (k) {
                .auto, .u64, .i64, .f64, .f32, .date, .boolean, .string, .ip => break :blk_ek k,
                else => {
                    common.recordDiagKey("type", "range 'type' must be a concrete field type (u64, i64, f64, f32, date, boolean, string, ip, or auto)", .{});
                    return error.InvalidDsl;
                },
            }
        } else null;
        const id = try dag.emit(.{ .range = .{
            .field = field,
            .lower = lower,
            .upper = upper,
            .explicit_kind = explicit_kind,
        } });
        return try maybeWrapBoost(dag, id, o);
    }
    if (std.mem.eql(u8, tag, "prefix")) {
        const o = try common.expectObject(body);
        const id = try dag.emit(.{ .expansion = try compileExpansionOp(c.sa, .prefix, o) });
        return try maybeWrapBoost(dag, id, o);
    }
    if (std.mem.eql(u8, tag, "wildcard")) {
        const o = try common.expectObject(body);
        const id = try dag.emit(.{ .expansion = try compileExpansionOp(c.sa, .wildcard, o) });
        return try maybeWrapBoost(dag, id, o);
    }
    if (std.mem.eql(u8, tag, "fuzzy")) {
        const o = try common.expectObject(body);
        const id = try dag.emit(.{ .expansion = try compileExpansionOp(c.sa, .fuzzy, o) });
        return try maybeWrapBoost(dag, id, o);
    }
    if (std.mem.eql(u8, tag, "fuzzy_prefix")) {
        const o = try common.expectObject(body);
        const id = try dag.emit(.{ .expansion = try compileExpansionOp(c.sa, .fuzzy_prefix, o) });
        return try maybeWrapBoost(dag, id, o);
    }
    if (std.mem.eql(u8, tag, "regex")) {
        const o = try common.expectObject(body);
        const id = try dag.emit(.{ .expansion = try compileExpansionOp(c.sa, .regex, o) });
        return try maybeWrapBoost(dag, id, o);
    }
    if (std.mem.eql(u8, tag, "positions")) {
        const o = try common.expectObject(body);
        const id = try dag.emit(.{ .positions = try compilePositions(c.sa, o, depth) });
        return try maybeWrapBoost(dag, id, o);
    }
    unreachable;
}

fn compileSpatialAndStructuredPredicate(
    c: *Compiler,
    dag: *QueryDag,
    tag: []const u8,
    body: std.json.Value,
    ctx: PredContext,
    depth: usize,
) anyerror!u32 {
    if (std.mem.eql(u8, tag, "geo_box")) {
        const o = try common.expectObject(body);
        try common.checkKeys(o, &.{ "field", "min_lat", "max_lat", "min_lon", "max_lon", "boost" });
        const id = try dag.emit(.{ .geo_box = .{
            .field = try c.sa.dupe(u8, try common.expectString(o.get("field") orelse return error.InvalidDsl)),
            .min_lat = try common.expectF64(o.get("min_lat") orelse return error.InvalidDsl),
            .max_lat = try common.expectF64(o.get("max_lat") orelse return error.InvalidDsl),
            .min_lon = try common.expectF64(o.get("min_lon") orelse return error.InvalidDsl),
            .max_lon = try common.expectF64(o.get("max_lon") orelse return error.InvalidDsl),
        } });
        return try maybeWrapBoost(dag, id, o);
    }
    if (std.mem.eql(u8, tag, "geo_distance")) {
        const o = try common.expectObject(body);
        try common.checkKeys(o, &.{ "field", "lat", "lon", "radius", "boost" });
        const id = try dag.emit(.{ .geo_distance = .{
            .field = try c.sa.dupe(u8, try common.expectString(o.get("field") orelse return error.InvalidDsl)),
            .lat = try common.expectF64(o.get("lat") orelse return error.InvalidDsl),
            .lon = try common.expectF64(o.get("lon") orelse return error.InvalidDsl),
            .radius = try common.expectF64(o.get("radius") orelse return error.InvalidDsl),
        } });
        return try maybeWrapBoost(dag, id, o);
    }
    if (std.mem.eql(u8, tag, "geo_polygons")) {
        const o = try common.expectObject(body);
        try common.checkKeys(o, &.{ "field", "polygons", "boost" });
        const parr = try common.expectArray(o.get("polygons") orelse return error.InvalidDsl);
        const polys = try c.sa.alloc(GeoPolygon, parr.len);
        for (parr, polys) |item, *dst| dst.* = try common.parseGeoPolygon(c.sa, item);
        const id = try dag.emit(.{ .geo_polygons = .{
            .field = try c.sa.dupe(u8, try common.expectString(o.get("field") orelse return error.InvalidDsl)),
            .polygons = polys,
        } });
        return try maybeWrapBoost(dag, id, o);
    }
    if (std.mem.eql(u8, tag, "geo_shape")) {
        const o = try common.expectObject(body);
        try common.checkKeys(o, &.{ "field", "geometry", "relation", "boost" });
        const go = try common.expectObject(o.get("geometry") orelse return error.InvalidDsl);
        if (go.count() != 1) return error.InvalidDsl;
        const geom: @FieldType(GeoShape, "geometry") = if (go.get("point")) |pv|
            .{ .point = try common.parseGeoPoint(pv) }
        else if (go.get("line")) |lv|
            .{ .line = try common.parseGeoPointSlice(c.sa, lv) }
        else if (go.get("polygon")) |pgv|
            .{ .polygon = try common.parseGeoPolygon(c.sa, pgv) }
        else {
            common.recordDiagKey("geometry", "expected 'point', 'line', or 'polygon'", .{});
            return error.InvalidDsl;
        };
        const rel: GeoShapeRelation = if (o.get("relation")) |rv|
            std.meta.stringToEnum(GeoShapeRelation, try common.expectString(rv)) orelse return error.InvalidDsl
        else
            .intersects;
        const id = try dag.emit(.{ .geo_shape = .{
            .field = try c.sa.dupe(u8, try common.expectString(o.get("field") orelse return error.InvalidDsl)),
            .geometry = geom,
            .relation = rel,
        } });
        return try maybeWrapBoost(dag, id, o);
    }
    if (std.mem.eql(u8, tag, "ip_range")) {
        const o = try common.expectObject(body);
        try common.checkKeys(o, &.{ "field", "min", "max", "boost" });
        const id = try dag.emit(.{ .ip_range = .{
            .field = try c.sa.dupe(u8, try common.expectString(o.get("field") orelse return error.InvalidDsl)),
            .min = try common.parseIpBytes(o.get("min") orelse return error.InvalidDsl),
            .max = try common.parseIpBytes(o.get("max") orelse return error.InvalidDsl),
        } });
        return try maybeWrapBoost(dag, id, o);
    }
    if (std.mem.eql(u8, tag, "point_range")) {
        const o = try common.expectObject(body);
        try common.checkKeys(o, &.{ "field", "min", "max", "type", "boost" });
        const field = try c.sa.dupe(u8, try common.expectString(o.get("field") orelse return error.InvalidDsl));
        const min_v = o.get("min") orelse return error.InvalidDsl;
        const max_v = o.get("max") orelse return error.InvalidDsl;
        const t_s = if (o.get("type")) |tv| try common.expectString(tv) else "f64";
        const id: u32 = if (std.mem.eql(u8, t_s, "f64"))
            try dag.emit(.{ .point_range = .{ .field = field, .min = try common.parseF64Slice(c.sa, min_v), .max = try common.parseF64Slice(c.sa, max_v) } })
        else if (std.mem.eql(u8, t_s, "i64"))
            try dag.emit(.{ .i64_point_range = .{ .field = field, .min = try common.parseI64Slice(c.sa, min_v), .max = try common.parseI64Slice(c.sa, max_v) } })
        else if (std.mem.eql(u8, t_s, "u64"))
            try dag.emit(.{ .u64_point_range = .{ .field = field, .min = try common.parseU64Slice(c.sa, min_v), .max = try common.parseU64Slice(c.sa, max_v) } })
        else {
            common.recordDiagKey("type", "invalid point_range type '{s}'; expected f64, i64, or u64", .{t_s});
            return error.InvalidDsl;
        };
        return try maybeWrapBoost(dag, id, o);
    }
    if (std.mem.eql(u8, tag, "json_path")) {
        const o = try common.expectObject(body);
        try common.checkKeys(o, &.{ "field", "path", "predicate", "boost" });
        const pred_v: JsonPredicate = if (o.get("predicate")) |pv| try common.parseJsonPredicate(c.sa, pv) else .exists;
        const id = try dag.emit(.{ .json_path = .{
            .field = try c.sa.dupe(u8, try common.expectString(o.get("field") orelse return error.InvalidDsl)),
            .path = try common.parseNonEmptyPathSlice(c.sa, o.get("path") orelse return error.InvalidDsl),
            .predicate = pred_v,
        } });
        return try maybeWrapBoost(dag, id, o);
    }
    if (std.mem.eql(u8, tag, "json_nested")) {
        const o = try common.expectObject(body);
        const id = try dag.emit(.{ .json_nested = try compileJsonNested(c, c.sa, o, ctx == .root and c.allow_value_preds, depth) });
        return try maybeWrapBoost(dag, id, o);
    }
    unreachable;
}

fn compileValueOrRelationPredicate(
    c: *Compiler,
    dag: *QueryDag,
    tag: []const u8,
    body: std.json.Value,
    ctx: PredContext,
    depth: usize,
) anyerror!u32 {
    if (std.mem.eql(u8, tag, "cmp")) {
        if (!c.allow_value_preds or ctx == .pure_query) {
            common.recordDiag("'cmp' is not supported in this predicate position", .{});
            return error.InvalidDsl;
        }
        common.recordDiag("'cmp' cannot be combined inside 'or'/'dis_max'/'boost' with index predicates; place 'cmp' in 'filter' or combine with other 'cmp' predicates", .{});
        return error.InvalidDsl;
    }
    if (std.mem.eql(u8, tag, "relation")) {
        if (!c.allow_relations or ctx == .pure_query) {
            common.recordDiag("'relation' is not supported in this predicate position", .{});
            return error.InvalidDsl;
        }
        switch (ctx) {
            .root => {
                // Non-liftable position (inside `or`, `not`, `bool.should`, `dis_max`, `boost`, `constant_score`):
                // compile into `relations.conditions[]` and emit `QueryNode.relation_ref`!
                const ro = try common.expectObject(body);
                const st = try compileStageSpec(c, ro, null, true, depth + 1);
                const cond_id = try c.addRelCond(.{ .exists = .{ .stage = st.stage_idx, .where = st.where_cond } });
                return try dag.emit(.{ .relation_ref = cond_id });
            },
            .stage => {
                common.recordDiag("nested 'relation' inside a relation stage 'where' cannot be mixed inside 'or'/'dis_max' with local field predicates", .{});
                return error.InvalidDsl;
            },
            .pure_query => unreachable,
        }
    }
    unreachable;
}

fn compileCompoundPredicate(
    c: *Compiler,
    dag: *QueryDag,
    tag: []const u8,
    body: std.json.Value,
    ctx: PredContext,
    can_lift: bool,
    depth: usize,
) anyerror!?u32 {
    if (std.mem.eql(u8, tag, "and")) {
        const arr = try common.expectArray(body);
        if (arr.len == 0) return try dag.emit(.match_all);
        var clauses: std.ArrayList(u32) = .empty;
        for (arr) |item| {
            if (try compilePredicate(c, dag, item, ctx, can_lift, depth + 1)) |nid| {
                try clauses.append(c.sa, nid);
            }
        }
        if (clauses.items.len == 0) return if (can_lift) null else try dag.emit(.match_all);
        if (clauses.items.len == 1) return clauses.items[0];
        return try dag.emit(.{ .boolean = .{ .must = clauses.items } });
    }
    if (std.mem.eql(u8, tag, "or")) {
        const arr = try common.expectArray(body);
        if (arr.len == 0) return try dag.emit(.match_none);
        var clauses: std.ArrayList(u32) = .empty;
        for (arr) |item| {
            const nid = (try compilePredicate(c, dag, item, ctx, false, depth + 1)) orelse unreachable;
            try clauses.append(c.sa, nid);
        }
        if (clauses.items.len == 1) return clauses.items[0];
        return try dag.emit(.{ .boolean = .{ .should = clauses.items, .minimum_should_match = 1 } });
    }
    if (std.mem.eql(u8, tag, "not")) {
        const child = (try compilePredicate(c, dag, body, ctx, false, depth + 1)) orelse unreachable;
        const ma = try dag.emit(.match_all);
        return try dag.emit(.{ .boolean = .{
            .filter = try c.sa.dupe(u32, &.{ma}),
            .must_not = try c.sa.dupe(u32, &.{child}),
        } });
    }
    if (std.mem.eql(u8, tag, "bool")) {
        const o = try common.expectObject(body);
        try common.checkKeys(o, &.{ "must", "filter", "should", "must_not", "minimum_should_match" });
        var must_list: std.ArrayList(u32) = .empty;
        var filter_list: std.ArrayList(u32) = .empty;
        var should_list: std.ArrayList(u32) = .empty;
        var must_not_list: std.ArrayList(u32) = .empty;
        var had_required = false;
        var lifted_any = false;
        if (o.get("must")) |mv| {
            const ps = PathScope.push("must");
            defer ps.pop();
            const arr = try common.expectArray(mv);
            if (arr.len != 0) had_required = true;
            for (arr) |item| {
                if (try compilePredicate(c, dag, item, ctx, can_lift, depth + 1)) |nid| {
                    try must_list.append(c.sa, nid);
                } else {
                    lifted_any = true;
                }
            }
        }
        if (o.get("filter")) |fv| {
            const ps = PathScope.push("filter");
            defer ps.pop();
            const arr = try common.expectArray(fv);
            if (arr.len != 0) had_required = true;
            for (arr) |item| {
                if (try compilePredicate(c, dag, item, ctx, can_lift, depth + 1)) |nid| {
                    try filter_list.append(c.sa, nid);
                } else {
                    lifted_any = true;
                }
            }
        }
        if (o.get("should")) |sv| {
            const ps = PathScope.push("should");
            defer ps.pop();
            for (try common.expectArray(sv)) |item| {
                const nid = (try compilePredicate(c, dag, item, ctx, false, depth + 1)) orelse unreachable;
                try should_list.append(c.sa, nid);
            }
        }
        if (o.get("must_not")) |mnv| {
            const ps = PathScope.push("must_not");
            defer ps.pop();
            for (try common.expectArray(mnv)) |item| {
                // Top-level `must_not` of a pure relation lifts cleanly to `not(cond)` in `relations.root`!
                if (can_lift and ctx != .pure_query and c.allow_relations) {
                    var has_rel = false;
                    if (isPureRelationPredicate(item, &has_rel, 0) and has_rel) {
                        const parent_stage: ?u32 = switch (ctx) {
                            .root => null,
                            .stage => |st| st.stage_idx,
                            .pure_query => unreachable,
                        };
                        const inner_c = try compileScopedRelCondition(c, item, parent_stage, depth + 1);
                        const neg_c = try c.addRelCond(.{ .not = inner_c });
                        switch (ctx) {
                            .root => try c.rel_root_conjuncts.append(c.sa, neg_c),
                            .stage => |st| try st.rel_conds_out.append(c.sa, neg_c),
                            .pure_query => unreachable,
                        }
                        lifted_any = true;
                        continue;
                    }
                }
                // Top-level `must_not` of a pure value `cmp` lifts cleanly to `not(item)` in `values.predicates`.
                if (can_lift and ctx != .pure_query and c.allow_value_preds) {
                    var has_cmp = false;
                    if (expr_mod.isPureValuePredicate(item, &has_cmp, 0) and has_cmp) {
                        var not_map: std.json.ObjectMap = .empty;
                        try not_map.put(c.sa, "not", item);
                        const not_val = std.json.Value{ .object = not_map };
                        switch (ctx) {
                            .root => try c.deferred_val_preds.append(c.sa, .{ .origin = c.current_pred_origin, .val = not_val }),
                            .stage => |st| {
                                if (try expr_mod.compileValuePredicate(c, &c.stages.items[st.stage_idx].values, not_val, false, depth + 1)) |pid| {
                                    try c.stages.items[st.stage_idx].values.pred_roots.append(c.sa, pid);
                                }
                            },
                            .pure_query => unreachable,
                        }
                        lifted_any = true;
                        continue;
                    }
                }
                const nid = (try compilePredicate(c, dag, item, ctx, false, depth + 1)) orelse unreachable;
                try must_not_list.append(c.sa, nid);
            }
        }
        const msm: ?u32 = if (o.get("minimum_should_match")) |mv|
            (if (mv == .null) null else try common.expectU32(mv))
        else
            null;
        if (msm) |m| if (m > should_list.items.len) {
            common.recordDiagKey("minimum_should_match", "minimum_should_match ({d}) exceeds should clause count ({d})", .{ m, should_list.items.len });
            return error.InvalidDsl;
        };
        if (must_list.items.len == 0 and filter_list.items.len == 0 and should_list.items.len == 0 and must_not_list.items.len == 0) {
            return if (can_lift and lifted_any) null else try dag.emit(.match_all);
        }
        // Preserve optional `should` semantics when explicit `minimum_should_match: 0`
        // is requested OR when required `must`/`filter` clauses were lifted to
        // `relations.root`/`analytics.predicates` (preventing Core from flipping `msm` 0 -> 1).
        if (must_list.items.len == 0 and filter_list.items.len == 0 and should_list.items.len != 0 and
            ((msm != null and msm.? == 0) or (had_required and msm == null)))
        {
            try filter_list.append(c.sa, try dag.emit(.match_all));
        }
        if (must_list.items.len == 0 and filter_list.items.len == 0 and should_list.items.len == 0 and must_not_list.items.len != 0) {
            try filter_list.append(c.sa, try dag.emit(.match_all));
        }
        return try dag.emit(.{ .boolean = .{
            .must = must_list.items,
            .filter = filter_list.items,
            .should = should_list.items,
            .must_not = must_not_list.items,
            .minimum_should_match = msm,
        } });
    }
    if (std.mem.eql(u8, tag, "dis_max")) {
        const o = try common.expectObject(body);
        try common.checkKeys(o, &.{ "queries", "tie_breaker" });
        const qarr = try common.expectArray(o.get("queries") orelse return error.InvalidDsl);
        var ids: std.ArrayList(u32) = .empty;
        for (qarr) |item| {
            const nid = (try compilePredicate(c, dag, item, ctx, false, depth + 1)) orelse unreachable;
            try ids.append(c.sa, nid);
        }
        const tie: f32 = if (o.get("tie_breaker")) |tv| try common.expectF32(tv) else 0.0;
        return try dag.emit(.{ .disjunction_max = .{ .inputs = ids.items, .tie_breaker = tie } });
    }
    if (std.mem.eql(u8, tag, "boost")) {
        const o = try common.expectObject(body);
        try common.checkKeys(o, &.{ "query", "factor" });
        const child = (try compilePredicate(c, dag, o.get("query") orelse return error.InvalidDsl, ctx, false, depth + 1)) orelse unreachable;
        const factor = try common.expectF32(o.get("factor") orelse return error.InvalidDsl);
        return try dag.emit(.{ .boost = .{ .input = child, .factor = factor } });
    }
    if (std.mem.eql(u8, tag, "constant_score")) {
        const o = try common.expectObject(body);
        try common.checkKeys(o, &.{ "query", "boost" });
        const child = (try compilePredicate(c, dag, o.get("query") orelse return error.InvalidDsl, ctx, false, depth + 1)) orelse unreachable;
        const cs_id = try dag.emit(.{ .constant_score = child });
        return try maybeWrapBoost(dag, cs_id, o);
    }

    unreachable;
}

/// Compile a standalone pure `QueryPlan` (for `include.where` or `retrieve.branches[].lexical`).
pub fn compilePureQueryPlan(sa: A, val: std.json.Value, sim_opt: ?std.json.Value) !QueryPlan {
    var dummy = Compiler.init(sa, .{ .allow_relations = false, .allow_value_preds = false });
    var dag = QueryDag.init(sa);
    const root = (try compilePredicate(&dummy, &dag, val, .pure_query, false, 0)) orelse try dag.emit(.match_all);
    const sim = if (sim_opt) |sv| (if (sv == .null) search_query.Similarity{} else try parseSimilarity(sa, sv)) else search_query.Similarity{};
    return dag.buildPlan(root, sim);
}

/// Compile recursive `include` hydration specs (`DESIGN-QUERY-DSL §2.5`).
pub fn compileIncludeSpecs(sa: A, val: std.json.Value, depth: usize) anyerror![]const search_include.Spec {
    if (depth >= search_include.max_depth) {
        common.recordDiag("include nesting exceeds maximum depth ({d})", .{search_include.max_depth});
        return error.DslTooDeep;
    }
    const obj = try common.expectObject(val);
    if (obj.count() == 0) return &.{};
    if (obj.count() > search_include.max_specs_per_level) {
        common.recordDiag("include level exceeds maximum specs ({d})", .{search_include.max_specs_per_level});
        return error.InvalidDsl;
    }
    const specs = try sa.alloc(search_include.Spec, obj.count());
    var it = obj.iterator();
    var idx: usize = 0;
    while (it.next()) |entry| : (idx += 1) {
        const alias = entry.key_ptr.*;
        const ps = PathScope.push(alias);
        defer ps.pop();
        const so = try common.expectObject(entry.value_ptr.*);
        try common.checkKeys(so, &.{ "field", "direction", "targets", "where", "limit", "source", "include" });

        const field = try sa.dupe(u8, try common.expectString(so.get("field") orelse {
            common.recordDiagKey("field", "missing required key 'field'", .{});
            return error.InvalidDsl;
        }));
        const dir: search_relations.Direction = if (so.get("direction")) |dv| blk: {
            const ds = try common.expectString(dv);
            break :blk std.meta.stringToEnum(search_relations.Direction, ds) orelse {
                common.recordDiagKey("direction", "invalid direction '{s}'; expected 'outgoing' or 'incoming'", .{ds});
                return error.InvalidDsl;
            };
        } else .outgoing;
        const targets: []const []const u8 = if (so.get("targets")) |tv| blk: {
            if (tv == .null) break :blk &.{};
            const ts = try common.parseStringSlice(sa, tv);
            if (ts.len == 0) {
                common.recordDiagKey("targets", "include 'targets' must not be empty (omit or set null for all collections)", .{});
                return error.InvalidDsl;
            }
            break :blk ts;
        } else &.{};
        const where: ?QueryPlan = if (so.get("where")) |wv| blk: {
            if (wv == .null) break :blk null;
            const wps = PathScope.push("where");
            defer wps.pop();
            break :blk try compilePureQueryPlan(sa, wv, null);
        } else null;
        const limit: u32 = if (so.get("limit")) |lv| try common.expectU32(lv) else 10;
        const source: ?common.wire.types.SourceFilter = if (so.get("source")) |sv| blk: {
            if (sv == .null) break :blk null;
            const sps = PathScope.push("source");
            defer sps.pop();
            break :blk try common.parseSourceFilterValue(sa, sv);
        } else null;
        const children: []const search_include.Spec = if (so.get("include")) |iv| blk: {
            if (iv == .null) break :blk &.{};
            const ips = PathScope.push("include");
            defer ips.pop();
            break :blk try compileIncludeSpecs(sa, iv, depth + 1);
        } else &.{};

        specs[idx] = .{
            .alias = try sa.dupe(u8, alias),
            .field = field,
            .direction = dir,
            .targets = targets,
            .where = where,
            .limit = limit,
            .source = source,
            .children = children,
        };
    }
    if (depth == 0) try search_include.validateSpecs(specs);
    return specs;
}
