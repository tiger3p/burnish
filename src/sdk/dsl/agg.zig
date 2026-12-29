//! Burnish Query DSL — Aggregation Compiler (flat `values.Aggregate` + Wimble Core `agg_tree.Request`).
//!
//! Pure SDK module: zero `src/core/` or `src/product/` imports.
const std = @import("std");
const common = @import("common.zig");
const expr_mod = @import("expr.zig");
const pred_mod = @import("pred.zig");

const A = std.mem.Allocator;
const PathScope = common.PathScope;
const Compiler = common.Compiler;
const search_values = common.search_values;
const search_agg_tree = common.search_agg_tree;

const flat_agg_types = [_][]const u8{
    "count", "sum", "min", "max", "avg", "terms", "histogram", "date_histogram", "cardinality",
};

fn isFlatAggType(tag: []const u8) bool {
    for (flat_agg_types) |t| if (std.mem.eql(u8, t, tag)) return true;
    return false;
}

fn canUseFlatRoute(kind_s: []const u8, spec_v: std.json.Value, has_children: bool, has_pipelines: bool) bool {
    if (has_children or has_pipelines) return false;
    if (!isFlatAggType(kind_s)) return false;
    if (spec_v != .object) return false;
    const spec = spec_v.object;
    if (spec.get("json") != null or spec.get("spatial") != null) return false;
    // Standard numeric/date/cardinality aggregations (`sum`, `avg`, `histogram`, `date_histogram`,
    // `cardinality`) route through `agg_tree` when no flat-only keys (`population`/`of`) are set.
    // `terms`, `count`, `min`, and `max` without `agg_tree`-only options retain the flat
    // `values.Aggregate` route so numeric/boolean/date `terms` and string `count`/`min`/`max`
    // continue to work across all field types (while serializing to the identical unified JSON
    // schema via `AggregateResult.kind`).
    const is_polymorphic_type_flat = std.mem.eql(u8, kind_s, "terms") or
        std.mem.eql(u8, kind_s, "count") or
        std.mem.eql(u8, kind_s, "min") or
        std.mem.eql(u8, kind_s, "max");
    if (!is_polymorphic_type_flat and spec.get("population") == null and spec.get("of") == null) return false;
    if (std.mem.eql(u8, kind_s, "terms")) {
        if (spec.get("size") != null or spec.get("shard_size") != null or spec.get("order") != null or spec.get("metric_order") != null) return false;
    } else if (std.mem.eql(u8, kind_s, "histogram") or std.mem.eql(u8, kind_s, "date_histogram")) {
        if (spec.get("calendar_interval") != null or spec.get("fixed_interval") != null or
            spec.get("time_zone") != null or spec.get("hard_bounds") != null or
            spec.get("extended_bounds") != null or spec.get("min_doc_count") != null or
            spec.get("max_buckets") != null) return false;
        if (spec.get("interval")) |iv| {
            if (iv == .string) return false;
        }
    } else if (std.mem.eql(u8, kind_s, "cardinality")) {
        if (spec.get("mode") != null or spec.get("missing_bucket") != null or spec.get("max_values") != null) return false;
    }
    return true;
}

fn compileFlatAgg(c: *Compiler, name: []const u8, kind_s: []const u8, spec_v: std.json.Value) !void {
    const kind = std.meta.stringToEnum(search_values.AggregateKind, kind_s) orelse return error.InvalidDsl;
    const spec = try common.expectObject(spec_v);
    switch (kind) {
        .histogram, .date_histogram => try common.checkKeys(spec, &.{ "of", "field", "population", "interval", "offset", "precision" }),
        .cardinality => try common.checkKeys(spec, &.{ "of", "field", "population", "precision" }),
        else => try common.checkKeys(spec, &.{ "of", "field", "population" }),
    }
    const binding = try compileFlatAggTarget(c, spec);
    const pop: @FieldType(search_values.Aggregate, "population") = if (spec.get("population")) |pv| blk: {
        const pps = PathScope.push("population");
        defer pps.pop();
        const ps_s = try common.expectString(pv);
        break :blk std.meta.stringToEnum(@FieldType(search_values.Aggregate, "population"), ps_s) orelse {
            common.recordDiag("invalid population '{s}'; expected 'selected' or 'all_values'", .{ps_s});
            return error.InvalidDsl;
        };
    } else .selected;
    const interval: ?f64 = if (spec.get("interval")) |iv| (if (iv == .null) null else try common.expectF64(iv)) else null;
    const offset: f64 = if (spec.get("offset")) |ov| try common.expectF64(ov) else 0.0;
    const precision: u8 = if (spec.get("precision")) |pv| try common.expectU8(pv) else 12;

    try c.agg_names.append(c.sa, try c.sa.dupe(u8, name));
    try c.aggregates.append(c.sa, .{
        .kind = kind,
        .binding = binding,
        .population = pop,
        .interval = interval,
        .offset = offset,
        .precision = precision,
    });
}

fn compileFlatAggTarget(c: *Compiler, spec: std.json.ObjectMap) !search_values.Binding {
    const has_of = spec.get("of") != null;
    const has_field = spec.get("field") != null;
    if (has_of == has_field) {
        common.recordDiag("aggregate requires exactly one of 'of' (expression) or 'field' (field name)", .{});
        return error.InvalidDsl;
    }
    if (spec.get("of")) |ov| {
        const ps = PathScope.push("of");
        defer ps.pop();
        return expr_mod.compileBinding(c, &c.root_values, ov, true, 0);
    }
    const fv = spec.get("field").?;
    const ps = PathScope.push("field");
    defer ps.pop();
    const fname = try common.expectString(fv);
    if (fname.len == 0 or !std.unicode.utf8ValidateSlice(fname)) {
        common.recordDiag("field name must be non-empty UTF-8", .{});
        return error.InvalidDsl;
    }
    const fid = try c.root_values.addField(.{ .name = try c.sa.dupe(u8, fname), .kind = .auto });
    return .{ .field = fid };
}

pub fn compileAggs(c: *Compiler, val: std.json.Value) !void {
    const ao = try common.expectObject(val);
    if (ao.count() > 256) {
        common.recordDiag("aggs exceeds maximum 256 aggregates", .{});
        return error.InvalidDsl;
    }
    var it = ao.iterator();
    while (it.next()) |entry| {
        const name = entry.key_ptr.*;
        if (name.len == 0 or name.len > 256 or !std.unicode.utf8ValidateSlice(name)) {
            common.recordDiagKey(name, "aggregate name must be 1..256 bytes of valid UTF-8", .{});
            return error.InvalidDsl;
        }
        const nps = PathScope.push(name);
        defer nps.pop();
        const item_o = try common.expectObject(entry.value_ptr.*);
        const parsed = try extractAggTypeKey(item_o);
        const has_children = item_o.get("aggs") != null and item_o.get("aggs").? != .null;
        const has_pipelines = item_o.get("pipelines") != null and item_o.get("pipelines").? != .null;

        if (canUseFlatRoute(parsed.kind_s, parsed.spec_v, has_children, has_pipelines)) {
            const kps = PathScope.push(parsed.kind_s);
            defer kps.pop();
            try compileFlatAgg(c, name, parsed.kind_s, parsed.spec_v);
        } else {
            const req = try compileTreeNode(c, name, item_o, null, 0);
            try c.agg_tree.append(c.sa, req);
        }
    }
}

const ExtractedAgg = struct {
    kind_s: []const u8,
    spec_v: std.json.Value,
};

fn extractAggTypeKey(obj: std.json.ObjectMap) !ExtractedAgg {
    var found: ?ExtractedAgg = null;
    var it = obj.iterator();
    while (it.next()) |entry| {
        const k = entry.key_ptr.*;
        if (std.mem.eql(u8, k, "aggs") or std.mem.eql(u8, k, "pipelines")) continue;
        if (found != null) {
            common.recordDiag("aggregate object must have exactly 1 type key alongside optional 'aggs'/'pipelines'", .{});
            return error.InvalidDsl;
        }
        found = .{ .kind_s = k, .spec_v = entry.value_ptr.* };
    }
    return found orelse {
        common.recordDiag("aggregate object is missing a type key (e.g. stats, terms, histogram, percentiles, composite)", .{});
        return error.InvalidDsl;
    };
}

const NestedContext = struct {
    field: []const u8,
    path: []const []const u8,
};

fn concatPaths(a: A, prefix: []const []const u8, suffix: []const []const u8) ![]const []const u8 {
    const out = try a.alloc([]const u8, prefix.len + suffix.len);
    for (prefix, 0..) |s, i| out[i] = try a.dupe(u8, s);
    for (suffix, 0..) |s, i| out[prefix.len + i] = try a.dupe(u8, s);
    return out;
}

fn checkSourceKeys(obj: std.json.ObjectMap, allowed: []const []const u8, allow_nested_shorthand: bool) !void {
    if (!allow_nested_shorthand) {
        return common.checkKeys(obj, allowed);
    }
    var it = obj.iterator();
    while (it.next()) |entry| {
        const k = entry.key_ptr.*;
        if (std.mem.eql(u8, k, "path") or std.mem.eql(u8, k, "type")) continue;
        var found = false;
        for (allowed) |ak| {
            if (std.mem.eql(u8, k, ak)) {
                found = true;
                break;
            }
        }
        if (!found) {
            return common.checkKeys(obj, allowed);
        }
    }
}

fn compileTreeNode(c: *Compiler, name: []const u8, item_o: std.json.ObjectMap, nested_ctx: ?NestedContext, depth: usize) anyerror!search_agg_tree.Request {
    if (depth >= search_agg_tree.max_depth) {
        common.recordDiag("nested aggs exceed maximum depth {d}", .{search_agg_tree.max_depth});
        return error.InvalidDsl;
    }
    const parsed = try extractAggTypeKey(item_o);
    const kps = PathScope.push(parsed.kind_s);
    defer kps.pop();

    var child_nested_ctx = nested_ctx;
    const kind: search_agg_tree.RequestKind = blk: {
        if (std.mem.eql(u8, parsed.kind_s, "stats") or
            std.mem.eql(u8, parsed.kind_s, "count") or
            std.mem.eql(u8, parsed.kind_s, "sum") or
            std.mem.eql(u8, parsed.kind_s, "min") or
            std.mem.eql(u8, parsed.kind_s, "max") or
            std.mem.eql(u8, parsed.kind_s, "avg"))
        {
            break :blk .{ .stats = try compileStatsSpec(c, parsed.spec_v, std.mem.eql(u8, parsed.kind_s, "stats"), nested_ctx) };
        }
        if (std.mem.eql(u8, parsed.kind_s, "scripted_metric")) {
            break :blk .{ .scripted_metric = try compileScriptedMetricSpec(c, parsed.spec_v, nested_ctx) };
        }
        if (std.mem.eql(u8, parsed.kind_s, "cardinality")) {
            break :blk .{ .cardinality = try compileCardinalitySpec(c, parsed.spec_v, nested_ctx) };
        }
        if (std.mem.eql(u8, parsed.kind_s, "percentiles")) {
            break :blk .{ .percentiles = try compilePercentilesSpec(c, parsed.spec_v, nested_ctx) };
        }
        if (std.mem.eql(u8, parsed.kind_s, "top_hits")) {
            break :blk .{ .top_hits = try compileTopHitsSpec(c, parsed.spec_v, nested_ctx) };
        }
        if (std.mem.eql(u8, parsed.kind_s, "terms")) {
            break :blk .{ .terms = try compileTermsSpec(c, parsed.spec_v, nested_ctx) };
        }
        if (std.mem.eql(u8, parsed.kind_s, "facet")) {
            break :blk .{ .facet = try compileFacetSpec(c, parsed.spec_v, nested_ctx) };
        }
        if (std.mem.eql(u8, parsed.kind_s, "multi_terms")) {
            break :blk .{ .multi_terms = try compileMultiTermsSpec(c, parsed.spec_v, nested_ctx) };
        }
        if (std.mem.eql(u8, parsed.kind_s, "composite")) {
            break :blk .{ .composite = try compileCompositeSpec(c, parsed.spec_v, nested_ctx) };
        }
        if (std.mem.eql(u8, parsed.kind_s, "ranges")) {
            const rg = try compileRangesSpec(c, parsed.spec_v, nested_ctx);
            break :blk .{ .ranges = .{ .source = rg.source, .ranges = rg.ranges } };
        }
        if (std.mem.eql(u8, parsed.kind_s, "filters")) {
            break :blk .{ .filters = try compileFiltersSpec(c, parsed.spec_v) };
        }
        if (std.mem.eql(u8, parsed.kind_s, "histogram")) {
            break :blk .{ .histogram = try compileHistogramSpec(c, parsed.spec_v, false, nested_ctx) };
        }
        if (std.mem.eql(u8, parsed.kind_s, "date_histogram")) {
            break :blk .{ .histogram = try compileHistogramSpec(c, parsed.spec_v, true, nested_ctx) };
        }
        if (std.mem.eql(u8, parsed.kind_s, "nested")) {
            const ns = try compileNestedSpec(c, parsed.spec_v, nested_ctx, depth);
            child_nested_ctx = .{ .field = ns.field, .path = ns.path };
            break :blk .{ .nested = ns };
        }
        common.recordDiag(
            "unknown aggregate type '{s}'; expected stats, count, sum, min, max, avg, scripted_metric, cardinality, percentiles, top_hits, terms, facet, multi_terms, composite, ranges, filters, histogram, date_histogram, or nested",
            .{parsed.kind_s},
        );
        return error.InvalidDsl;
    };

    var children: []const search_agg_tree.Request = &.{};
    if (item_o.get("aggs")) |cv| {
        if (cv != .null) {
            const cps = PathScope.push("aggs");
            defer cps.pop();
            const co = try common.expectObject(cv);
            if (co.count() > 256) {
                common.recordDiag("nested aggs exceeds maximum 256 children", .{});
                return error.InvalidDsl;
            }
            const out = try c.sa.alloc(search_agg_tree.Request, co.count());
            var cit = co.iterator();
            var idx: usize = 0;
            while (cit.next()) |centry| : (idx += 1) {
                const cname = centry.key_ptr.*;
                if (cname.len == 0 or cname.len > 256 or !std.unicode.utf8ValidateSlice(cname)) {
                    common.recordDiagKey(cname, "nested aggregate name must be 1..256 bytes of valid UTF-8", .{});
                    return error.InvalidDsl;
                }
                const cnps = PathScope.push(cname);
                defer cnps.pop();
                out[idx] = try compileTreeNode(c, cname, try common.expectObject(centry.value_ptr.*), child_nested_ctx, depth + 1);
            }
            children = out;
        }
    }

    var pipelines: []const search_agg_tree.PipelineSpec = &.{};
    if (item_o.get("pipelines")) |pv| {
        if (pv != .null) {
            const pps = PathScope.push("pipelines");
            defer pps.pop();
            pipelines = try compilePipelines(c, pv);
        }
    }

    return .{
        .name = try c.sa.dupe(u8, name),
        .kind = kind,
        .children = children,
        .pipelines = pipelines,
    };
}

// ---------------------------------------------------------------------------
// FieldSource / Projection Parsers
// ---------------------------------------------------------------------------

fn parseFieldSourceFromObject(a: A, obj: std.json.ObjectMap, nested_ctx: ?NestedContext) !search_agg_tree.FieldSource {
    if (obj.get("field") == null and nested_ctx != null and obj.get("path") != null) {
        if (obj.get("json") != null or obj.get("spatial") != null) {
            common.recordDiag("do not combine relative nested 'path' shorthand with 'json'/'spatial'", .{});
            return error.InvalidDsl;
        }
        const ctx = nested_ctx.?;
        const pv = obj.get("path").?;
        const rel_path: []const []const u8 = blk: {
            const pps = PathScope.push("path");
            defer pps.pop();
            break :blk if (pv == .string) try common.splitDotPath(a, pv.string) else try common.parseNonEmptyPathSlice(a, pv);
        };
        const tv = obj.get("type") orelse {
            common.recordDiagKey("type", "nested relative 'path' shorthand requires 'type' (u64, i64, f64, boolean, string, or date)", .{});
            return error.InvalidDsl;
        };
        const ts = try common.expectString(tv);
        const jt = std.meta.stringToEnum(@FieldType(search_values.JsonProjection, "type"), ts) orelse {
            common.recordDiagKey("type", "invalid json projection type '{s}'; expected u64, i64, f64, boolean, string, or date", .{ts});
            return error.InvalidDsl;
        };
        return .{
            .field = try a.dupe(u8, ctx.field),
            .json = .{ .path = try concatPaths(a, ctx.path, rel_path), .type = jt },
            .spatial = null,
        };
    }
    if (obj.get("path") != null or obj.get("type") != null) {
        common.recordDiag("do not combine 'field' with relative nested 'path'/'type' shorthand; use 'json': {{path, type}}", .{});
        return error.InvalidDsl;
    }
    const fv = obj.get("field") orelse {
        common.recordDiagKey("field", "missing required key 'field'", .{});
        return error.InvalidDsl;
    };
    const field_name = try common.expectString(fv);
    if (field_name.len == 0 or !std.unicode.utf8ValidateSlice(field_name)) {
        common.recordDiagKey("field", "field name must be non-empty UTF-8", .{});
        return error.InvalidDsl;
    }
    const jp: ?search_values.JsonProjection = if (obj.get("json")) |jv| (if (jv == .null) null else blk: {
        const ps = PathScope.push("json");
        defer ps.pop();
        break :blk try common.parseJsonProjection(a, jv);
    }) else null;
    const sp: ?search_values.SpatialProjection = if (obj.get("spatial")) |sv| (if (sv == .null) null else blk: {
        const ps = PathScope.push("spatial");
        defer ps.pop();
        break :blk try common.parseSpatialProjection(sv);
    }) else null;
    if (jp != null and sp != null) {
        common.recordDiag("cannot specify both 'json' and 'spatial' on the same field source", .{});
        return error.InvalidDsl;
    }
    return .{
        .field = try a.dupe(u8, field_name),
        .json = jp,
        .spatial = sp,
    };
}

fn parseScriptFieldValue(a: A, val: std.json.Value, nested_ctx: ?NestedContext) !search_agg_tree.ScriptField {
    if (val == .string) {
        if (val.string.len == 0 or !std.unicode.utf8ValidateSlice(val.string)) {
            common.recordDiag("field name must be non-empty UTF-8", .{});
            return error.InvalidDsl;
        }
        return .{ .source = .{ .field = try a.dupe(u8, val.string) }, .selector = .min };
    }
    const obj = try common.expectObject(val);
    try checkSourceKeys(obj, &.{ "field", "selector", "json", "spatial" }, nested_ctx != null);
    const src = try parseFieldSourceFromObject(a, obj, nested_ctx);
    const sel: search_values.Selector = if (obj.get("selector")) |sv| blk: {
        const ps = PathScope.push("selector");
        defer ps.pop();
        break :blk try common.parseSelector(try common.expectString(sv));
    } else .min;
    return .{ .source = src, .selector = sel };
}

// ---------------------------------------------------------------------------
// Bounded Numeric Expression -> Core ScriptProgram Bytecode Compiler
// ---------------------------------------------------------------------------

const ScriptVarBinding = struct {
    name: []const u8,
    index: u8,
};

const ScriptEmit = struct {
    a: A,
    code: std.ArrayList(search_agg_tree.ScriptInstruction) = .empty,
    inputs: ?*std.ArrayList(search_agg_tree.ScriptField) = null,
    vars: []const ScriptVarBinding = &.{},
    let_defs: ?*const std.StringHashMapUnmanaged(std.json.Value) = null,
    nested_ctx: ?NestedContext = null,
    active_lets: [common.max_dsl_depth + 1][]const u8 = undefined,
    active_let_len: usize = 0,

    fn lookupVar(self: *const ScriptEmit, name: []const u8) ?u8 {
        for (self.vars) |v| if (std.mem.eql(u8, v.name, name)) return v.index;
        return null;
    }

    fn internField(self: *ScriptEmit, sf: search_agg_tree.ScriptField) !u8 {
        const list = self.inputs orelse {
            common.recordDiag("direct field reference not allowed here; bind inputs in 'inputs' and reference via {{\"var\": \"...\"}}", .{});
            return error.InvalidDsl;
        };
        for (list.items, 0..) |prev, i| {
            if (sameScriptField(prev, sf)) return @intCast(i);
        }
        if (list.items.len >= search_agg_tree.max_script_inputs) {
            common.recordDiag("script exceeds maximum {d} field inputs", .{search_agg_tree.max_script_inputs});
            return error.InvalidDsl;
        }
        const idx: u8 = @intCast(list.items.len);
        try list.append(self.a, sf);
        return idx;
    }

    fn emitOp(self: *ScriptEmit, op: search_agg_tree.ScriptInstruction) !void {
        if (self.code.items.len >= search_agg_tree.max_script_code) {
            common.recordDiag("script exceeds maximum {d} instructions", .{search_agg_tree.max_script_code});
            return error.InvalidDsl;
        }
        try self.code.append(self.a, op);
    }

    fn emitExpr(self: *ScriptEmit, val: std.json.Value, depth: usize) anyerror!void {
        if (depth > common.max_dsl_depth) return error.DslTooDeep;
        switch (val) {
            .null => try self.emitOp(.missing),
            .integer => |n| try self.emitOp(.{ .constant = @floatFromInt(n) }),
            .float => |f| {
                if (!std.math.isFinite(f)) return error.InvalidDsl;
                try self.emitOp(.{ .constant = f });
            },
            .number_string => {
                const f = try common.expectF64(val);
                try self.emitOp(.{ .constant = f });
            },
            .object => |obj| {
                if (obj.get("field") != null or (self.nested_ctx != null and obj.get("path") != null)) {
                    const sf = try parseScriptFieldValue(self.a, val, self.nested_ctx);
                    const idx = try self.internField(sf);
                    try self.emitOp(.{ .input = idx });
                    return;
                }
                if (obj.count() != 1) {
                    common.recordDiag("script expression object must have 1 operator key", .{});
                    return error.InvalidDsl;
                }
                var it = obj.iterator();
                const e = it.next().?;
                const op = e.key_ptr.*;
                const body = e.value_ptr.*;
                if (std.mem.eql(u8, op, "var")) {
                    const vname = try common.expectString(body);
                    const idx = self.lookupVar(vname) orelse {
                        common.recordDiag("unknown script variable '{s}'", .{vname});
                        return error.InvalidDsl;
                    };
                    try self.emitOp(.{ .input = idx });
                    return;
                }
                if (std.mem.eql(u8, op, "let")) {
                    const lname = try common.expectString(body);
                    for (self.active_lets[0..self.active_let_len]) |prev| {
                        if (std.mem.eql(u8, prev, lname)) {
                            common.recordDiag("cyclic let reference '{s}'", .{lname});
                            return error.InvalidDsl;
                        }
                    }
                    const defs = self.let_defs orelse {
                        common.recordDiag("unknown let binding '{s}'", .{lname});
                        return error.InvalidDsl;
                    };
                    const def = defs.get(lname) orelse {
                        common.recordDiag("unknown let binding '{s}'", .{lname});
                        return error.InvalidDsl;
                    };
                    if (self.active_let_len >= self.active_lets.len) return error.DslTooDeep;
                    self.active_lets[self.active_let_len] = lname;
                    self.active_let_len += 1;
                    defer self.active_let_len -= 1;
                    return self.emitExpr(def, depth + 1);
                }
                // Unary ops
                const unary_op: ?search_agg_tree.ScriptInstruction = if (std.mem.eql(u8, op, "neg"))
                    .negate
                else if (std.mem.eql(u8, op, "abs"))
                    .abs
                else if (std.mem.eql(u8, op, "ln"))
                    .ln
                else if (std.mem.eql(u8, op, "log10"))
                    .log10
                else if (std.mem.eql(u8, op, "log1p"))
                    .log1p
                else if (std.mem.eql(u8, op, "exp"))
                    .exp
                else if (std.mem.eql(u8, op, "sqrt"))
                    .sqrt
                else
                    null;
                if (unary_op) |uop| {
                    try self.emitExpr(body, depth + 1);
                    try self.emitOp(uop);
                    return;
                }
                // Variadic left-associative binary ops
                const bin_op: ?search_agg_tree.ScriptInstruction = if (std.mem.eql(u8, op, "add"))
                    .add
                else if (std.mem.eql(u8, op, "sub"))
                    .sub
                else if (std.mem.eql(u8, op, "mul"))
                    .mul
                else if (std.mem.eql(u8, op, "div"))
                    .div
                else if (std.mem.eql(u8, op, "min"))
                    .min
                else if (std.mem.eql(u8, op, "max"))
                    .max
                else if (std.mem.eql(u8, op, "coalesce"))
                    .coalesce
                else
                    null;
                if (bin_op) |bop| {
                    const arr = try common.expectArray(body);
                    if (arr.len < 2) {
                        common.recordDiag("'{s}' requires at least 2 operands", .{op});
                        return error.InvalidDsl;
                    }
                    try self.emitExpr(arr[0], depth + 1);
                    for (arr[1..]) |arg| {
                        try self.emitExpr(arg, depth + 1);
                        try self.emitOp(bop);
                    }
                    return;
                }
                common.recordDiag("unsupported operator '{s}' in aggregation script expression", .{op});
                return error.InvalidDsl;
            },
            else => {
                common.recordDiag("expected numeric literal, null, or expression object in script", .{});
                return error.InvalidDsl;
            },
        }
    }
};

fn sameFieldSource(x: search_agg_tree.FieldSource, y: search_agg_tree.FieldSource) bool {
    if (!std.mem.eql(u8, x.field, y.field)) return false;
    if ((x.json == null) != (y.json == null)) return false;
    if (x.json) |xj| {
        const yj = y.json.?;
        if (xj.type != yj.type or xj.path.len != yj.path.len) return false;
        for (xj.path, yj.path) |a, b| if (!std.mem.eql(u8, a, b)) return false;
    }
    if ((x.spatial == null) != (y.spatial == null)) return false;
    if (x.spatial) |xs| if (!std.meta.eql(xs, y.spatial.?)) return false;
    return true;
}

fn sameScriptField(x: search_agg_tree.ScriptField, y: search_agg_tree.ScriptField) bool {
    return x.selector == y.selector and sameFieldSource(x.source, y.source);
}

// ---------------------------------------------------------------------------
// Per-Kind Spec Compilers
// ---------------------------------------------------------------------------

fn compileNestedSpec(c: *Compiler, val: std.json.Value, parent_ctx: ?NestedContext, depth: usize) !search_agg_tree.NestedSpec {
    const obj = try common.expectObject(val);
    try common.checkKeys(obj, &.{ "field", "path", "where" });
    const has_explicit_field = obj.get("field") != null;
    const field_name: []const u8 = if (obj.get("field")) |fv|
        try c.sa.dupe(u8, try common.expectString(fv))
    else if (parent_ctx) |ctx|
        try c.sa.dupe(u8, ctx.field)
    else {
        common.recordDiagKey("field", "nested aggregate requires 'field'", .{});
        return error.InvalidDsl;
    };
    const raw_path: []const []const u8 = if (obj.get("path")) |pv| blk: {
        if (pv == .null) break :blk &.{};
        if (pv == .string) break :blk try common.splitDotPath(c.sa, pv.string);
        break :blk try common.parseStringSlice(c.sa, pv);
    } else &.{};
    const full_path: []const []const u8 = if (!has_explicit_field and parent_ctx != null)
        try concatPaths(c.sa, parent_ctx.?.path, raw_path)
    else
        raw_path;
    const where_q: ?common.JsonNestedQuery = if (obj.get("where")) |wv|
        (if (wv == .null) null else try pred_mod.compileJsonNestedSpec(c.sa, field_name, full_path, wv, depth))
    else
        null;
    return .{
        .field = field_name,
        .path = full_path,
        .where = where_q,
    };
}

fn compileStatsSpec(c: *Compiler, val: std.json.Value, allow_extended: bool, nested_ctx: ?NestedContext) !search_agg_tree.StatsSpec {
    const obj = try common.expectObject(val);
    if (allow_extended) {
        try checkSourceKeys(obj, &.{ "field", "of", "extended", "json", "spatial" }, nested_ctx != null);
    } else {
        try checkSourceKeys(obj, &.{ "field", "of", "json", "spatial" }, nested_ctx != null);
    }
    const extended = if (obj.get("extended")) |ev| try common.expectBool(ev) else false;
    const has_of = obj.get("of") != null;
    const has_field = obj.get("field") != null or (nested_ctx != null and obj.get("path") != null);
    if (has_of == has_field) {
        common.recordDiag("stats requires exactly one of 'field' or 'of'", .{});
        return error.InvalidDsl;
    }
    if (obj.get("of")) |ov| {
        if (obj.get("json") != null or obj.get("spatial") != null) {
            common.recordDiag("put 'json'/'spatial' inside the 'of' expression object rather than at the stats root", .{});
            return error.InvalidDsl;
        }
        const ps = PathScope.push("of");
        defer ps.pop();
        var inputs: std.ArrayList(search_agg_tree.ScriptField) = .empty;
        var emitter = ScriptEmit{ .a = c.sa, .inputs = &inputs, .let_defs = &c.root_values.let_defs, .nested_ctx = nested_ctx };
        try emitter.emitExpr(ov, 0);
        return .{
            .source = null,
            .extended = extended,
            .script = .{
                .inputs = inputs.items,
                .program = .{ .code = emitter.code.items },
            },
        };
    }
    return .{
        .source = try parseFieldSourceFromObject(c.sa, obj, nested_ctx),
        .extended = extended,
        .script = null,
    };
}

fn compileScriptedMetricSpec(c: *Compiler, val: std.json.Value, nested_ctx: ?NestedContext) !search_agg_tree.ScriptedMetricSpec {
    const obj = try common.expectObject(val);
    try common.checkKeys(obj, &.{ "inputs", "initial", "map", "reduce", "finalize" });

    var input_names: std.ArrayList([]const u8) = .empty;
    var input_fields: std.ArrayList(search_agg_tree.ScriptField) = .empty;
    if (obj.get("inputs")) |iv| {
        const ps = PathScope.push("inputs");
        defer ps.pop();
        switch (iv) {
            .object => |io| {
                var it = io.iterator();
                while (it.next()) |e| {
                    const vname = e.key_ptr.*;
                    if (vname.len == 0) return error.InvalidDsl;
                    try input_names.append(c.sa, vname);
                    try input_fields.append(c.sa, try parseScriptFieldValue(c.sa, e.value_ptr.*, nested_ctx));
                }
            },
            .array => |arr| {
                for (arr.items, 0..) |item, i| {
                    const vname = try std.fmt.allocPrint(c.sa, "in{d}", .{i});
                    try input_names.append(c.sa, vname);
                    try input_fields.append(c.sa, try parseScriptFieldValue(c.sa, item, nested_ctx));
                }
            },
            else => {
                common.recordDiag("'inputs' must be an object map or array of field specs", .{});
                return error.InvalidDsl;
            },
        }
    }

    const init_v = obj.get("initial") orelse {
        common.recordDiagKey("initial", "missing required key 'initial'", .{});
        return error.InvalidDsl;
    };
    var state_names: std.ArrayList([]const u8) = .empty;
    var initial_vals: std.ArrayList(?f64) = .empty;
    var named_state = false;
    {
        const ps = PathScope.push("initial");
        defer ps.pop();
        switch (init_v) {
            .object => |io| {
                named_state = true;
                var it = io.iterator();
                while (it.next()) |e| {
                    try state_names.append(c.sa, e.key_ptr.*);
                    try initial_vals.append(c.sa, if (e.value_ptr.* == .null) null else try common.expectF64(e.value_ptr.*));
                }
            },
            .array => |arr| {
                for (arr.items, 0..) |item, i| {
                    try state_names.append(c.sa, try std.fmt.allocPrint(c.sa, "s{d}", .{i}));
                    try initial_vals.append(c.sa, if (item == .null) null else try common.expectF64(item));
                }
            },
            else => {
                common.recordDiag("'initial' must be an object map or array of numeric/null initial states", .{});
                return error.InvalidDsl;
            },
        }
    }
    const n = initial_vals.items.len;
    if (n == 0 or n > search_agg_tree.max_script_state) {
        common.recordDiagKey("initial", "scripted_metric requires 1..16 state slots", .{});
        return error.InvalidDsl;
    }
    if (input_fields.items.len > search_agg_tree.max_script_inputs - n) {
        common.recordDiagKey("inputs", "too many inputs for scripted_metric", .{});
        return error.InvalidDsl;
    }

    // Build variable bindings for map, reduce, finalize.
    const map_vars = try c.sa.alloc(ScriptVarBinding, n + input_names.items.len);
    for (state_names.items, 0..) |sn, i| map_vars[i] = .{ .name = sn, .index = @intCast(i) };
    for (input_names.items, 0..) |inm, i| map_vars[n + i] = .{ .name = inm, .index = @intCast(n + i) };

    const red_vars = try c.sa.alloc(ScriptVarBinding, n * 2);
    for (state_names.items, 0..) |sn, i| {
        red_vars[i] = .{ .name = if (named_state) try std.fmt.allocPrint(c.sa, "left.{s}", .{sn}) else try std.fmt.allocPrint(c.sa, "l{d}", .{i}), .index = @intCast(i) };
        red_vars[n + i] = .{ .name = if (named_state) try std.fmt.allocPrint(c.sa, "right.{s}", .{sn}) else try std.fmt.allocPrint(c.sa, "r{d}", .{i}), .index = @intCast(n + i) };
    }

    const fin_vars = map_vars[0..n];

    const map_v = obj.get("map") orelse {
        common.recordDiagKey("map", "missing required key 'map'", .{});
        return error.InvalidDsl;
    };
    const map_progs = try compileStatePrograms(c, "map", map_v, state_names.items, named_state, map_vars);

    const red_v = obj.get("reduce") orelse {
        common.recordDiagKey("reduce", "missing required key 'reduce' (required for distributed merge)", .{});
        return error.InvalidDsl;
    };
    const red_progs = try compileStatePrograms(c, "reduce", red_v, state_names.items, named_state, red_vars);

    const fin_v = obj.get("finalize") orelse {
        common.recordDiagKey("finalize", "missing required key 'finalize'", .{});
        return error.InvalidDsl;
    };
    const fin_prog = blk: {
        const ps = PathScope.push("finalize");
        defer ps.pop();
        var em = ScriptEmit{ .a = c.sa, .vars = fin_vars, .let_defs = &c.root_values.let_defs };
        try em.emitExpr(fin_v, 0);
        break :blk search_agg_tree.ScriptProgram{ .code = em.code.items };
    };

    return .{
        .inputs = input_fields.items,
        .initial = initial_vals.items,
        .map = map_progs,
        .reduce = red_progs,
        .finalize = fin_prog,
    };
}

fn compileStatePrograms(
    c: *Compiler,
    key_name: []const u8,
    val: std.json.Value,
    state_names: []const []const u8,
    named_state: bool,
    vars: []const ScriptVarBinding,
) ![]const search_agg_tree.ScriptProgram {
    const ps = PathScope.push(key_name);
    defer ps.pop();
    const out = try c.sa.alloc(search_agg_tree.ScriptProgram, state_names.len);
    if (named_state) {
        const mo = try common.expectObject(val);
        if (mo.count() != state_names.len) {
            common.recordDiag("'{s}' object must define exactly the same state keys as 'initial'", .{key_name});
            return error.InvalidDsl;
        }
        for (state_names, out) |sn, *dst| {
            const ev = mo.get(sn) orelse {
                common.recordDiagKey(sn, "missing state key '{s}' in '{s}'", .{ sn, key_name });
                return error.InvalidDsl;
            };
            const sps = PathScope.push(sn);
            defer sps.pop();
            var em = ScriptEmit{ .a = c.sa, .vars = vars, .let_defs = &c.root_values.let_defs };
            try em.emitExpr(ev, 0);
            dst.* = .{ .code = em.code.items };
        }
    } else {
        const arr = try common.expectArray(val);
        if (arr.len != state_names.len) {
            common.recordDiag("'{s}' array length ({d}) must match 'initial' length ({d})", .{ key_name, arr.len, state_names.len });
            return error.InvalidDsl;
        }
        for (arr, out) |ev, *dst| {
            var em = ScriptEmit{ .a = c.sa, .vars = vars, .let_defs = &c.root_values.let_defs };
            try em.emitExpr(ev, 0);
            dst.* = .{ .code = em.code.items };
        }
    }
    return out;
}

fn compileCardinalitySpec(c: *Compiler, val: std.json.Value, nested_ctx: ?NestedContext) !search_agg_tree.CardinalitySpec {
    const obj = try common.expectObject(val);
    try checkSourceKeys(obj, &.{ "field", "mode", "precision", "missing_bucket", "max_values", "json", "spatial" }, nested_ctx != null);
    const src = try parseFieldSourceFromObject(c.sa, obj, nested_ctx);
    const mode: search_agg_tree.CardinalityMode = if (obj.get("mode")) |mv| blk: {
        const s = try common.expectString(mv);
        break :blk std.meta.stringToEnum(search_agg_tree.CardinalityMode, s) orelse {
            common.recordDiagKey("mode", "invalid cardinality mode '{s}'; expected 'exact' or 'hll'", .{s});
            return error.InvalidDsl;
        };
    } else .hll;
    const prec: u8 = if (obj.get("precision")) |pv| try common.expectU8(pv) else 12;
    if (prec < search_agg_tree.min_hll_precision or prec > search_agg_tree.max_hll_precision) {
        common.recordDiagKey("precision", "HLL precision must be between 4 and 14", .{});
        return error.InvalidDsl;
    }
    const missing_bucket = if (obj.get("missing_bucket")) |mv| try common.expectBool(mv) else false;
    const max_values = if (obj.get("max_values")) |mv| try common.expectU32(mv) else 1_000_000;
    return .{
        .source = src,
        .mode = mode,
        .precision = prec,
        .missing_bucket = missing_bucket,
        .max_values = max_values,
    };
}

fn compilePercentilesSpec(c: *Compiler, val: std.json.Value, nested_ctx: ?NestedContext) !search_agg_tree.PercentilesSpec {
    const obj = try common.expectObject(val);
    try checkSourceKeys(obj, &.{ "field", "percents", "mode", "compression", "max_values", "json", "spatial" }, nested_ctx != null);
    const src = try parseFieldSourceFromObject(c.sa, obj, nested_ctx);
    const percents: []const f64 = if (obj.get("percents")) |pv| blk: {
        const ps = PathScope.push("percents");
        defer ps.pop();
        break :blk try common.parseF64Slice(c.sa, pv);
    } else &.{ 1, 5, 25, 50, 75, 95, 99 };
    const mode: search_agg_tree.PercentilesMode = if (obj.get("mode")) |mv| blk: {
        const s = try common.expectString(mv);
        break :blk std.meta.stringToEnum(search_agg_tree.PercentilesMode, s) orelse {
            common.recordDiagKey("mode", "invalid percentiles mode '{s}'; expected 'tdigest' or 'exact'", .{s});
            return error.InvalidDsl;
        };
    } else .tdigest;
    const compression: u16 = if (obj.get("compression")) |cv| try common.expectU16(cv) else 100;
    const max_values: u32 = if (obj.get("max_values")) |mv| try common.expectU32(mv) else 1_000_000;
    return .{
        .source = src,
        .percents = percents,
        .mode = mode,
        .compression = compression,
        .max_values = max_values,
    };
}

fn compileTopHitsSpec(c: *Compiler, val: std.json.Value, nested_ctx: ?NestedContext) !search_agg_tree.TopHitsSpec {
    const obj = try common.expectObject(val);
    try common.checkKeys(obj, &.{ "size", "offset", "sort", "fields", "source" });
    const size: u32 = if (obj.get("size")) |sv| try common.expectU32(sv) else 3;
    const offset: u32 = if (obj.get("offset")) |ov| try common.expectU32(ov) else 0;

    var sorts: []const search_agg_tree.TopHitsSort = &.{};
    if (obj.get("sort")) |sv| {
        const ps = PathScope.push("sort");
        defer ps.pop();
        const arr = try common.expectArray(sv);
        const out = try c.sa.alloc(search_agg_tree.TopHitsSort, arr.len);
        for (arr, out) |item, *dst| {
            const so = try common.expectObject(item);
            try common.checkKeys(so, &.{ "by", "order", "missing" });
            const by_v = so.get("by") orelse {
                common.recordDiagKey("by", "missing required key 'by'", .{});
                return error.InvalidDsl;
            };
            const is_score = expr_mod.isScoreVarExpr(by_v);
            const desc: bool = if (so.get("order")) |ov| blk: {
                const os = try common.expectString(ov);
                if (std.mem.eql(u8, os, "asc")) break :blk false;
                if (std.mem.eql(u8, os, "desc")) break :blk true;
                common.recordDiagKey("order", "invalid sort order '{s}'; expected 'asc' or 'desc'", .{os});
                return error.InvalidDsl;
            } else is_score;
            const missing_first: bool = if (so.get("missing")) |mv| blk: {
                const ms = try common.expectString(mv);
                if (std.mem.eql(u8, ms, "first")) break :blk true;
                if (std.mem.eql(u8, ms, "last")) break :blk false;
                common.recordDiagKey("missing", "invalid missing placement '{s}'; expected 'first' or 'last'", .{ms});
                return error.InvalidDsl;
            } else false;

            if (is_score) {
                dst.* = .{ .kind = .score, .source = null, .desc = desc, .missing_first = missing_first };
            } else {
                const bps = PathScope.push("by");
                defer bps.pop();
                if (by_v != .object) {
                    common.recordDiag("top_hits sort.by requires a field object such as {{\"field\": \"price\"}} or {{\"var\": \"score\"}}", .{});
                    return error.InvalidDsl;
                }
                const sf = try parseScriptFieldValue(c.sa, by_v, nested_ctx);
                dst.* = .{ .kind = .auto, .source = sf.source, .desc = desc, .missing_first = missing_first, .selector = sf.selector };
            }
        }
        sorts = out;
    }

    var fields: []const search_agg_tree.FieldSource = &.{};
    if (obj.get("fields")) |fv| {
        const ps = PathScope.push("fields");
        defer ps.pop();
        const arr = try common.expectArray(fv);
        const out = try c.sa.alloc(search_agg_tree.FieldSource, arr.len);
        for (arr, out) |item, *dst| {
            if (item == .string) {
                dst.* = .{ .field = try c.sa.dupe(u8, item.string) };
            } else {
                const fo = try common.expectObject(item);
                try checkSourceKeys(fo, &.{ "field", "json", "spatial" }, nested_ctx != null);
                dst.* = try parseFieldSourceFromObject(c.sa, fo, nested_ctx);
            }
        }
        fields = out;
    }

    const source: ?common.search_inspect.SourceFilter = if (obj.get("source")) |sv|
        (if (sv == .null) null else blk: {
            const ps = PathScope.push("source");
            defer ps.pop();
            break :blk try common.parseSourceFilterValue(c.sa, sv);
        })
    else
        null;

    return .{ .size = size, .offset = offset, .sorts = sorts, .fields = fields, .source = source };
}

fn compileMetricOrder(a: A, val: std.json.Value) !search_agg_tree.MetricOrder {
    const mo = try common.expectObject(val);
    try common.checkKeys(mo, &.{ "child", "metric", "percent", "direction", "order" });
    const child = try common.expectString(mo.get("child") orelse {
        common.recordDiagKey("child", "missing required key 'child'", .{});
        return error.InvalidDsl;
    });
    const mstr = try common.expectString(mo.get("metric") orelse {
        common.recordDiagKey("metric", "missing required key 'metric'", .{});
        return error.InvalidDsl;
    });
    const metric: search_agg_tree.MetricOrderKind = if (std.mem.eql(u8, mstr, "avg"))
        .average
    else
        std.meta.stringToEnum(search_agg_tree.MetricOrderKind, mstr) orelse {
            common.recordDiagKey("metric", "unknown metric_order metric '{s}'", .{mstr});
            return error.InvalidDsl;
        };
    const percent: ?f64 = if (mo.get("percent")) |pv| (if (pv == .null) null else try common.expectF64(pv)) else null;
    if (mo.get("direction") != null and mo.get("order") != null) {
        common.recordDiag("specify only one of 'direction' or 'order' on metric_order", .{});
        return error.InvalidDsl;
    }
    const dir_val = mo.get("direction") orelse mo.get("order");
    const desc: bool = if (dir_val) |dv| blk: {
        const ds = try common.expectString(dv);
        if (std.mem.eql(u8, ds, "asc")) break :blk false;
        if (std.mem.eql(u8, ds, "desc")) break :blk true;
        common.recordDiag("invalid direction '{s}'; expected 'asc' or 'desc'", .{ds});
        return error.InvalidDsl;
    } else true;
    return .{ .child = try a.dupe(u8, child), .metric = metric, .percent = percent, .desc = desc };
}

fn compileTermsSpec(c: *Compiler, val: std.json.Value, nested_ctx: ?NestedContext) !search_agg_tree.TermsSpec {
    const obj = try common.expectObject(val);
    try checkSourceKeys(obj, &.{ "field", "size", "shard_size", "order", "metric_order", "json", "spatial" }, nested_ctx != null);
    const src = try parseFieldSourceFromObject(c.sa, obj, nested_ctx);
    const size: u32 = if (obj.get("size")) |sv| try common.expectU32(sv) else 10;
    const shard_size: ?u32 = if (obj.get("shard_size")) |ssv| (if (ssv == .null) null else blk: {
        const ss = try common.expectU32(ssv);
        if (ss == 0 or ss > search_agg_tree.max_buckets_wire) {
            common.recordDiagKey("shard_size", "shard_size must be in 1..{d}", .{search_agg_tree.max_buckets_wire});
            return error.InvalidDsl;
        }
        break :blk ss;
    }) else null;
    const order: search_agg_tree.TermsOrder = if (obj.get("order")) |ov| blk: {
        const os = try common.expectString(ov);
        break :blk std.meta.stringToEnum(search_agg_tree.TermsOrder, os) orelse {
            common.recordDiagKey("order", "invalid terms order '{s}'; expected 'count_desc' or 'key_asc'", .{os});
            return error.InvalidDsl;
        };
    } else .count_desc;
    const mo: ?search_agg_tree.MetricOrder = if (obj.get("metric_order")) |mv| (if (mv == .null) null else blk: {
        const ps = PathScope.push("metric_order");
        defer ps.pop();
        break :blk try compileMetricOrder(c.sa, mv);
    }) else null;
    return .{ .source = src, .size = size, .order = order, .metric_order = mo, .shard_size = shard_size };
}

fn compileFacetSpec(c: *Compiler, val: std.json.Value, nested_ctx: ?NestedContext) !search_agg_tree.FacetSpec {
    const obj = try common.expectObject(val);
    try checkSourceKeys(obj, &.{ "field", "root", "depth", "encoding", "size", "order", "metric_order", "json", "spatial" }, nested_ctx != null);
    const src = try parseFieldSourceFromObject(c.sa, obj, nested_ctx);
    const root_path = if (obj.get("root")) |rv| try c.sa.dupe(u8, try common.expectString(rv)) else "/";
    const depth: u32 = if (obj.get("depth")) |dv| try common.expectU32(dv) else 1;
    const encoding: search_agg_tree.FacetEncoding = if (obj.get("encoding")) |ev| blk: {
        const es = try common.expectString(ev);
        break :blk std.meta.stringToEnum(search_agg_tree.FacetEncoding, es) orelse {
            common.recordDiagKey("encoding", "invalid facet encoding '{s}'; expected 'raw' or 'escaped'", .{es});
            return error.InvalidDsl;
        };
    } else .raw;
    const size: u32 = if (obj.get("size")) |sv| try common.expectU32(sv) else 10;
    const order: search_agg_tree.TermsOrder = if (obj.get("order")) |ov| blk: {
        const os = try common.expectString(ov);
        break :blk std.meta.stringToEnum(search_agg_tree.TermsOrder, os) orelse {
            common.recordDiagKey("order", "invalid facet order '{s}'; expected 'count_desc' or 'key_asc'", .{os});
            return error.InvalidDsl;
        };
    } else .count_desc;
    const mo: ?search_agg_tree.MetricOrder = if (obj.get("metric_order")) |mv| (if (mv == .null) null else blk: {
        const ps = PathScope.push("metric_order");
        defer ps.pop();
        break :blk try compileMetricOrder(c.sa, mv);
    }) else null;
    return .{
        .source = src,
        .root = root_path,
        .depth = depth,
        .encoding = encoding,
        .size = size,
        .order = order,
        .metric_order = mo,
    };
}

fn parseTupleSources(c: *Compiler, val: std.json.Value, nested_ctx: ?NestedContext) ![]const search_agg_tree.TupleSource {
    const arr = try common.expectArray(val);
    if (arr.len == 0 or arr.len > search_agg_tree.max_sources) {
        common.recordDiag("sources must contain 1..16 entries", .{});
        return error.InvalidDsl;
    }
    const out = try c.sa.alloc(search_agg_tree.TupleSource, arr.len);
    for (arr, out) |item, *dst| {
        const so = try common.expectObject(item);
        try checkSourceKeys(so, &.{ "name", "field", "order", "missing_bucket", "missing", "interval", "fixed_interval", "calendar_interval", "time_zone", "offset", "json", "spatial" }, nested_ctx != null);
        const src = try parseFieldSourceFromObject(c.sa, so, nested_ctx);
        const default_name = if (src.json) |jp| (if (jp.path.len != 0) jp.path[jp.path.len - 1] else src.field) else src.field;
        const name = if (so.get("name")) |nv| try c.sa.dupe(u8, try common.expectString(nv)) else default_name;
        const desc: bool = if (so.get("order")) |ov| blk: {
            const os = try common.expectString(ov);
            if (std.mem.eql(u8, os, "asc")) break :blk false;
            if (std.mem.eql(u8, os, "desc")) break :blk true;
            common.recordDiagKey("order", "invalid source order '{s}'; expected 'asc' or 'desc'", .{os});
            return error.InvalidDsl;
        } else false;
        const missing_bucket = if (so.get("missing_bucket")) |mv| try common.expectBool(mv) else false;
        const missing_first: bool = if (so.get("missing")) |mv| blk: {
            const ms = try common.expectString(mv);
            if (std.mem.eql(u8, ms, "first")) break :blk true;
            if (std.mem.eql(u8, ms, "last")) break :blk false;
            common.recordDiagKey("missing", "invalid missing placement '{s}'; expected 'first' or 'last'", .{ms});
            return error.InvalidDsl;
        } else true;
        const hist: ?search_agg_tree.HistogramInterval = if (so.get("interval") != null or so.get("fixed_interval") != null or so.get("calendar_interval") != null)
            try parseHistogramInterval(c.sa, so, so.get("calendar_interval") != null or so.get("fixed_interval") != null)
        else
            null;
        dst.* = .{
            .name = name,
            .source = src,
            .desc = desc,
            .missing_bucket = missing_bucket,
            .missing_first = missing_first,
            .histogram = hist,
        };
    }
    return out;
}

fn compileMultiTermsSpec(c: *Compiler, val: std.json.Value, nested_ctx: ?NestedContext) !search_agg_tree.MultiTermsSpec {
    const obj = try common.expectObject(val);
    try common.checkKeys(obj, &.{ "sources", "size", "order" });
    const sv = obj.get("sources") orelse {
        common.recordDiagKey("sources", "missing required key 'sources'", .{});
        return error.InvalidDsl;
    };
    const sources = blk: {
        const ps = PathScope.push("sources");
        defer ps.pop();
        break :blk try parseTupleSources(c, sv, nested_ctx);
    };
    const size: u32 = if (obj.get("size")) |sz| try common.expectU32(sz) else 10;
    const order: search_agg_tree.MultiTermsOrder = if (obj.get("order")) |ov| blk: {
        const os = try common.expectString(ov);
        break :blk std.meta.stringToEnum(search_agg_tree.MultiTermsOrder, os) orelse {
            common.recordDiagKey("order", "invalid multi_terms order '{s}'; expected 'count_desc' or 'key'", .{os});
            return error.InvalidDsl;
        };
    } else .count_desc;
    return .{ .sources = sources, .size = size, .order = order };
}

fn compileCompositeSpec(c: *Compiler, val: std.json.Value, nested_ctx: ?NestedContext) !search_agg_tree.CompositeSpec {
    const obj = try common.expectObject(val);
    try common.checkKeys(obj, &.{ "sources", "size", "after" });
    const sv = obj.get("sources") orelse {
        common.recordDiagKey("sources", "missing required key 'sources'", .{});
        return error.InvalidDsl;
    };
    const sources = blk: {
        const ps = PathScope.push("sources");
        defer ps.pop();
        break :blk try parseTupleSources(c, sv, nested_ctx);
    };
    const size: u32 = if (obj.get("size")) |sz| try common.expectU32(sz) else 10;
    const after: ?[]const u8 = if (obj.get("after")) |av| (if (av == .null) null else try c.sa.dupe(u8, try common.expectString(av))) else null;
    return .{ .sources = sources, .size = size, .after_key_hex = after };
}

fn parseRangeBound(a: A, val: std.json.Value) !search_agg_tree.RangeBound {
    return switch (val) {
        .integer => |n| if (n >= 0) .{ .unsigned = @intCast(n) } else .{ .signed = n },
        .float => |f| blk: {
            if (!std.math.isFinite(f)) return error.InvalidDsl;
            break :blk .{ .float = f };
        },
        .number_string => |s| blk: {
            if (common.json_fmt.parseStrictDecimal(u64, s)) |u| {
                break :blk .{ .unsigned = u };
            } else |_| {}
            if (common.json_fmt.parseStrictSignedDecimal(i64, s)) |i| {
                break :blk .{ .signed = i };
            } else |_| {}
            const f = common.json_fmt.jsonToF64(val) catch {
                common.recordDiag("range bound must be a finite number", .{});
                return error.InvalidDsl;
            };
            break :blk .{ .float = f };
        },
        .string => |s| blk: {
            if (s.len == 0 or !std.unicode.utf8ValidateSlice(s)) {
                common.recordDiag("range bound string must be non-empty UTF-8", .{});
                return error.InvalidDsl;
            }
            break :blk .{ .text = try a.dupe(u8, s) };
        },
        else => {
            common.recordDiag("range bound must be a number or date/numeric string", .{});
            return error.InvalidDsl;
        },
    };
}

fn compileRangesSpec(c: *Compiler, val: std.json.Value, nested_ctx: ?NestedContext) !struct { source: search_agg_tree.FieldSource, ranges: []const search_agg_tree.RangeSpec } {
    const obj = try common.expectObject(val);
    try checkSourceKeys(obj, &.{ "field", "ranges", "json", "spatial" }, nested_ctx != null);
    const src = try parseFieldSourceFromObject(c.sa, obj, nested_ctx);
    const rv = obj.get("ranges") orelse {
        common.recordDiagKey("ranges", "missing required key 'ranges'", .{});
        return error.InvalidDsl;
    };
    const rps = PathScope.push("ranges");
    defer rps.pop();
    const arr = try common.expectArray(rv);
    if (arr.len == 0 or arr.len > search_agg_tree.max_ranges) {
        common.recordDiag("ranges must contain 1..1024 entries", .{});
        return error.InvalidDsl;
    }
    const out = try c.sa.alloc(search_agg_tree.RangeSpec, arr.len);
    for (arr, out) |item, *dst| {
        const ro = try common.expectObject(item);
        try common.checkKeys(ro, &.{ "key", "from", "to" });
        const key_opt: ?[]const u8 = if (ro.get("key")) |kv| (if (kv == .null) null else try c.sa.dupe(u8, try common.expectString(kv))) else null;
        const from_opt: ?search_agg_tree.RangeBound = if (ro.get("from")) |fv| (if (fv == .null) null else try parseRangeBound(c.sa, fv)) else null;
        const to_opt: ?search_agg_tree.RangeBound = if (ro.get("to")) |tv| (if (tv == .null) null else try parseRangeBound(c.sa, tv)) else null;
        dst.* = .{ .key = key_opt, .from = from_opt, .to = to_opt };
    }
    return .{ .source = src, .ranges = out };
}

fn compileFiltersSpec(c: *Compiler, val: std.json.Value) ![]const search_agg_tree.FilterSpec {
    const map_o = try common.expectObject(val);
    if (map_o.count() == 0 or map_o.count() > search_agg_tree.max_filters) {
        common.recordDiag("filters requires 1..1024 named predicates", .{});
        return error.InvalidDsl;
    }
    const out = try c.sa.alloc(search_agg_tree.FilterSpec, map_o.count());
    var it = map_o.iterator();
    var idx: usize = 0;
    while (it.next()) |e| : (idx += 1) {
        const fname = e.key_ptr.*;
        if (fname.len == 0 or fname.len > 256 or !std.unicode.utf8ValidateSlice(fname)) {
            common.recordDiagKey(fname, "filter bucket name must be 1..256 bytes of valid UTF-8", .{});
            return error.InvalidDsl;
        }
        const fps = PathScope.push(fname);
        defer fps.pop();
        var sub_c = Compiler.init(c.sa, .{ .allow_relations = false, .allow_value_preds = false });
        var dag = pred_mod.QueryDag.init(c.sa);
        const root_id = try pred_mod.compilePredicate(&sub_c, &dag, e.value_ptr.*, .pure_query, false, 0);
        const q: common.search_query.Query = if (root_id) |rid|
            (if (dag.nodes.items.len == 1 and dag.nodes.items[0] == .match_all) .match_all else .{ .plan = try dag.buildPlan(rid, .{}) })
        else
            .match_all;
        out[idx] = .{ .name = try c.sa.dupe(u8, fname), .query = q };
    }
    return out;
}

fn parseCalendarUnit(s: []const u8) !search_agg_tree.CalendarUnit {
    if (std.mem.eql(u8, s, "day") or std.mem.eql(u8, s, "1d")) return .day;
    if (std.mem.eql(u8, s, "week") or std.mem.eql(u8, s, "1w")) return .week;
    if (std.mem.eql(u8, s, "month") or std.mem.eql(u8, s, "1M")) return .month;
    if (std.mem.eql(u8, s, "quarter") or std.mem.eql(u8, s, "1q")) return .quarter;
    if (std.mem.eql(u8, s, "year") or std.mem.eql(u8, s, "1y")) return .year;
    common.recordDiag("invalid calendar_interval '{s}'; expected day, week, month, quarter, or year", .{s});
    return error.InvalidDsl;
}

fn parseFixedDurationUs(s: []const u8) !u64 {
    if (s.len < 2) {
        common.recordDiag("invalid duration '{s}'", .{s});
        return error.InvalidDsl;
    }
    var split: usize = 0;
    while (split < s.len and std.ascii.isDigit(s[split])) : (split += 1) {}
    if (split == 0 or split == s.len) {
        common.recordDiag("invalid duration '{s}'; expected e.g. 1s, 5m, 1h, 1d, 1w", .{s});
        return error.InvalidDsl;
    }
    const n = std.fmt.parseInt(u64, s[0..split], 10) catch return error.InvalidDsl;
    if (n == 0) return error.InvalidDsl;
    const unit = s[split..];
    const mult: u64 = if (std.mem.eql(u8, unit, "us"))
        1
    else if (std.mem.eql(u8, unit, "ms"))
        1_000
    else if (std.mem.eql(u8, unit, "s"))
        1_000_000
    else if (std.mem.eql(u8, unit, "m"))
        60 * 1_000_000
    else if (std.mem.eql(u8, unit, "h"))
        3600 * 1_000_000
    else if (std.mem.eql(u8, unit, "d"))
        86400 * 1_000_000
    else if (std.mem.eql(u8, unit, "w"))
        7 * 86400 * 1_000_000
    else {
        common.recordDiag("unknown duration unit '{s}'; expected us, ms, s, m, h, d, or w", .{unit});
        return error.InvalidDsl;
    };
    return std.math.mul(u64, n, mult) catch error.InvalidDsl;
}

fn parseSignedDurationUs(s: []const u8) !i64 {
    if (s.len < 2) {
        common.recordDiag("invalid duration offset '{s}'", .{s});
        return error.InvalidDsl;
    }
    var neg = false;
    var rest = s;
    if (rest[0] == '+' or rest[0] == '-') {
        neg = rest[0] == '-';
        rest = rest[1..];
    }
    var split: usize = 0;
    while (split < rest.len and std.ascii.isDigit(rest[split])) : (split += 1) {}
    if (split == 0 or split == rest.len) {
        common.recordDiag("invalid duration offset '{s}'; expected e.g. +30m, -1h, 0s", .{s});
        return error.InvalidDsl;
    }
    const n = std.fmt.parseInt(u64, rest[0..split], 10) catch return error.InvalidDsl;
    const unit = rest[split..];
    const mult: u64 = if (std.mem.eql(u8, unit, "us"))
        1
    else if (std.mem.eql(u8, unit, "ms"))
        1_000
    else if (std.mem.eql(u8, unit, "s"))
        1_000_000
    else if (std.mem.eql(u8, unit, "m"))
        60 * 1_000_000
    else if (std.mem.eql(u8, unit, "h"))
        3600 * 1_000_000
    else if (std.mem.eql(u8, unit, "d"))
        86400 * 1_000_000
    else if (std.mem.eql(u8, unit, "w"))
        7 * 86400 * 1_000_000
    else {
        common.recordDiag("unknown duration unit '{s}'; expected us, ms, s, m, h, d, or w", .{unit});
        return error.InvalidDsl;
    };
    const mag = std.math.mul(u64, n, mult) catch return error.InvalidDsl;
    if (neg) {
        if (mag == 0) return 0;
        const max_neg: u64 = @as(u64, std.math.maxInt(i64)) + 1;
        if (mag > max_neg) return error.InvalidDsl;
        if (mag == max_neg) return std.math.minInt(i64);
        return -@as(i64, @intCast(mag));
    }
    return std.math.cast(i64, mag) orelse error.InvalidDsl;
}

fn parseCalendarOffsetMinutes(val: std.json.Value) !i16 {
    switch (val) {
        .null => return 0,
        .integer, .number_string => {
            const mins = try common.expectI64(val);
            if (mins < -1439 or mins > 1439) {
                common.recordDiag("calendar_interval offset must be between -1439 and +1439 minutes", .{});
                return error.InvalidDsl;
            }
            return @intCast(mins);
        },
        .string => |s| {
            // Support ISO-8601 UTC offset `±HH:MM` (e.g. "+09:00", "-05:30") or signed whole-minute duration ("+2h", "-30m").
            if (s.len == 6 and (s[0] == '+' or s[0] == '-') and s[3] == ':' and
                std.ascii.isDigit(s[1]) and std.ascii.isDigit(s[2]) and
                std.ascii.isDigit(s[4]) and std.ascii.isDigit(s[5]))
            {
                const hh: i32 = @as(i32, s[1] - '0') * 10 + @as(i32, s[2] - '0');
                const mm: i32 = @as(i32, s[4] - '0') * 10 + @as(i32, s[5] - '0');
                if (hh > 23 or mm > 59) {
                    common.recordDiag("invalid calendar_interval offset '{s}'; hours must be 00..23 and minutes 00..59", .{s});
                    return error.InvalidDsl;
                }
                const total: i32 = hh * 60 + mm;
                return @intCast(if (s[0] == '-') -total else total);
            }
            const us = try parseSignedDurationUs(s);
            if (@rem(us, 60_000_000) != 0) {
                common.recordDiag("calendar_interval offset '{s}' must be a whole number of minutes", .{s});
                return error.InvalidDsl;
            }
            const mins = @divExact(us, 60_000_000);
            if (mins < -1439 or mins > 1439) {
                common.recordDiag("calendar_interval offset must be between -1439 and +1439 minutes", .{});
                return error.InvalidDsl;
            }
            return @intCast(mins);
        },
        else => {
            common.recordDiag("calendar_interval offset must be an integer (minutes) or string (e.g. '+09:00', '-30m')", .{});
            return error.InvalidDsl;
        },
    }
}

fn parseHistogramInterval(a: A, obj: std.json.ObjectMap, is_date: bool) !search_agg_tree.HistogramInterval {
    const has_cal = obj.get("calendar_interval") != null;
    const has_fix = obj.get("fixed_interval") != null;
    const has_iv = obj.get("interval") != null;
    const count: usize = @as(usize, @intFromBool(has_cal)) + @as(usize, @intFromBool(has_fix)) + @as(usize, @intFromBool(has_iv));
    if (count != 1) {
        common.recordDiag("histogram requires exactly one of 'interval', 'fixed_interval', or 'calendar_interval'", .{});
        return error.InvalidDsl;
    }
    if (obj.get("calendar_interval")) |cv| {
        const ps = PathScope.push("calendar_interval");
        defer ps.pop();
        const unit = try parseCalendarUnit(try common.expectString(cv));
        const tz: ?[]const u8 = if (obj.get("time_zone")) |tzv| (if (tzv == .null) null else try a.dupe(u8, try common.expectString(tzv))) else null;
        const offset_minutes: i16 = if (obj.get("offset")) |ov| blk: {
            if (ov == .null) break :blk 0;
            if (tz != null) {
                common.recordDiagKey("offset", "do not specify both 'time_zone' and 'offset' on 'calendar_interval'", .{});
                return error.InvalidDsl;
            }
            const ops = PathScope.push("offset");
            defer ops.pop();
            break :blk try parseCalendarOffsetMinutes(ov);
        } else 0;
        return .{ .calendar = .{ .unit = unit, .time_zone = tz, .offset_minutes = offset_minutes } };
    }
    if (obj.get("time_zone")) |tzv| if (tzv != .null) {
        common.recordDiagKey("time_zone", "'time_zone' is only supported with 'calendar_interval'", .{});
        return error.InvalidDsl;
    };
    const iv = obj.get("fixed_interval") orelse obj.get("interval").?;
    if (iv == .string) {
        const width = try parseFixedDurationUs(iv.string);
        const off: i64 = if (obj.get("offset")) |ov| blk: {
            if (ov == .null) break :blk 0;
            break :blk if (ov == .string) try parseSignedDurationUs(ov.string) else try common.expectI64(ov);
        } else 0;
        return .{ .integer = .{ .width = width, .offset = off } };
    }
    const is_int_num = switch (iv) {
        .integer => true,
        .number_string => |ns| std.mem.indexOfAny(u8, ns, ".eE") == null,
        else => false,
    };
    if (is_date or is_int_num) {
        const width = try common.expectU64(iv);
        if (width == 0) return error.InvalidDsl;
        const off: i64 = if (obj.get("offset")) |ov| (if (ov == .null) 0 else try common.expectI64(ov)) else 0;
        return .{ .integer = .{ .width = width, .offset = off } };
    }
    const width = try common.expectF64(iv);
    if (width <= 0) return error.InvalidDsl;
    const off: f64 = if (obj.get("offset")) |ov| (if (ov == .null) 0.0 else try common.expectF64(ov)) else 0.0;
    return .{ .float = .{ .width = width, .offset = off } };
}

fn compileHistogramSpec(c: *Compiler, val: std.json.Value, is_date: bool, nested_ctx: ?NestedContext) !search_agg_tree.HistogramSpec {
    const obj = try common.expectObject(val);
    if (is_date) {
        try checkSourceKeys(obj, &.{ "field", "interval", "fixed_interval", "calendar_interval", "time_zone", "offset", "hard_bounds", "extended_bounds", "min_doc_count", "max_buckets", "json", "spatial" }, nested_ctx != null);
    } else {
        try checkSourceKeys(obj, &.{ "field", "interval", "offset", "hard_bounds", "extended_bounds", "min_doc_count", "max_buckets", "json", "spatial" }, nested_ctx != null);
    }
    const src = try parseFieldSourceFromObject(c.sa, obj, nested_ctx);
    const interval = try parseHistogramInterval(c.sa, obj, is_date);
    const min_doc_count: u64 = if (obj.get("min_doc_count")) |mv| try common.expectU64(mv) else 1;
    const max_buckets: u32 = if (obj.get("max_buckets")) |mv| try common.expectU32(mv) else 100_000;
    const hard_bounds: ?search_agg_tree.RangeBounds = if (obj.get("hard_bounds")) |hv| (if (hv == .null) null else try parseRangeBoundsObj(c.sa, "hard_bounds", hv)) else null;
    const extended_bounds: ?search_agg_tree.RangeBounds = if (obj.get("extended_bounds")) |ev| (if (ev == .null) null else try parseRangeBoundsObj(c.sa, "extended_bounds", ev)) else null;
    return .{
        .source = src,
        .interval = interval,
        .min_doc_count = min_doc_count,
        .hard_bounds = hard_bounds,
        .extended_bounds = extended_bounds,
        .max_buckets = max_buckets,
        .is_date = is_date,
    };
}

fn parseRangeBoundsObj(a: A, key_name: []const u8, val: std.json.Value) !search_agg_tree.RangeBounds {
    const ps = PathScope.push(key_name);
    defer ps.pop();
    const bo = try common.expectObject(val);
    try common.checkKeys(bo, &.{ "min", "max" });
    const lo = try parseRangeBound(a, bo.get("min") orelse {
        common.recordDiagKey("min", "missing required key 'min'", .{});
        return error.InvalidDsl;
    });
    const hi = try parseRangeBound(a, bo.get("max") orelse {
        common.recordDiagKey("max", "missing required key 'max'", .{});
        return error.InvalidDsl;
    });
    return .{ .min = lo, .max = hi };
}

// ---------------------------------------------------------------------------
// Pipeline Compilers (all 7 post-reduction pipeline operations)
// ---------------------------------------------------------------------------

fn compilePipelines(c: *Compiler, val: std.json.Value) ![]const search_agg_tree.PipelineSpec {
    const po = try common.expectObject(val);
    if (po.count() > search_agg_tree.max_pipelines) {
        common.recordDiag("pipelines exceeds maximum {d}", .{search_agg_tree.max_pipelines});
        return error.InvalidDsl;
    }
    const out = try c.sa.alloc(search_agg_tree.PipelineSpec, po.count());
    var it = po.iterator();
    var idx: usize = 0;
    while (it.next()) |e| : (idx += 1) {
        const pname = e.key_ptr.*;
        if (pname.len == 0 or pname.len > 256 or !std.unicode.utf8ValidateSlice(pname)) {
            common.recordDiagKey(pname, "pipeline name must be 1..256 bytes of valid UTF-8", .{});
            return error.InvalidDsl;
        }
        const pps = PathScope.push(pname);
        defer pps.pop();
        const item = try common.expectObject(e.value_ptr.*);
        if (item.count() != 1) {
            common.recordDiag("pipeline entry must have exactly 1 operation key", .{});
            return error.InvalidDsl;
        }
        var oit = item.iterator();
        const op_e = oit.next().?;
        const op = std.meta.stringToEnum(search_agg_tree.PipelineOp, op_e.key_ptr.*) orelse {
            common.recordDiag("unknown pipeline operation '{s}'; expected sum_bucket, avg_bucket, min_bucket, max_bucket, cumulative_sum, derivative, or moving_average", .{op_e.key_ptr.*});
            return error.InvalidDsl;
        };
        const spec = try common.expectObject(op_e.value_ptr.*);
        try common.checkKeys(spec, &.{ "source", "gap", "window", "script" });
        const src_v = spec.get("source") orelse {
            common.recordDiagKey("source", "missing required key 'source'", .{});
            return error.InvalidDsl;
        };
        const src = try compilePipelineSource(c.sa, src_v);
        const gap: search_agg_tree.PipelineGap = if (spec.get("gap")) |gv| blk: {
            const gs = try common.expectString(gv);
            break :blk std.meta.stringToEnum(search_agg_tree.PipelineGap, gs) orelse {
                common.recordDiagKey("gap", "invalid gap policy '{s}'; expected 'skip' or 'insert_zero'", .{gs});
                return error.InvalidDsl;
            };
        } else .skip;
        const window: u32 = if (spec.get("window")) |wv| try common.expectU32(wv) else 3;
        const script: ?search_agg_tree.ScriptProgram = if (spec.get("script")) |sv| (if (sv == .null) null else blk: {
            const sps = PathScope.push("script");
            defer sps.pop();
            const pvars = [_]ScriptVarBinding{
                .{ .name = "value", .index = 0 },
                .{ .name = "x", .index = 0 },
            };
            var em = ScriptEmit{ .a = c.sa, .vars = &pvars, .let_defs = &c.root_values.let_defs };
            try em.emitExpr(sv, 0);
            break :blk .{ .code = em.code.items };
        }) else null;
        out[idx] = .{
            .name = try c.sa.dupe(u8, pname),
            .operation = op,
            .source = src,
            .gap = gap,
            .window = window,
            .script = script,
        };
    }
    return out;
}

fn compilePipelineSource(a: A, val: std.json.Value) !search_agg_tree.PipelineSource {
    if (val == .string) {
        if (std.mem.eql(u8, val.string, "doc_count")) return .doc_count;
        if (std.mem.eql(u8, val.string, "value_count")) return .value_count;
        common.recordDiag("invalid pipeline source string '{s}'; expected 'doc_count' or 'value_count'", .{val.string});
        return error.InvalidDsl;
    }
    const obj = try common.expectObject(val);
    if (obj.get("pipeline")) |pv| {
        try common.checkKeys(obj, &.{"pipeline"});
        return .{ .pipeline = try a.dupe(u8, try common.expectString(pv)) };
    }
    try common.checkKeys(obj, &.{ "child", "metric", "path" });
    const child = try a.dupe(u8, try common.expectString(obj.get("child") orelse {
        common.recordDiagKey("child", "missing required key 'child'", .{});
        return error.InvalidDsl;
    }));
    const mstr = try common.expectString(obj.get("metric") orelse {
        common.recordDiagKey("metric", "missing required key 'metric'", .{});
        return error.InvalidDsl;
    });
    const metric: search_agg_tree.PipelineMetric = if (std.mem.eql(u8, mstr, "avg"))
        .average
    else
        std.meta.stringToEnum(search_agg_tree.PipelineMetric, mstr) orelse {
            common.recordDiagKey("metric", "invalid pipeline metric '{s}'", .{mstr});
            return error.InvalidDsl;
        };
    var path: []const search_agg_tree.PipelineStep = &.{};
    if (obj.get("path")) |pv| {
        const arr = try common.expectArray(pv);
        const steps = try a.alloc(search_agg_tree.PipelineStep, arr.len);
        for (arr, steps) |item, *dst| {
            const so = try common.expectObject(item);
            try common.checkKeys(so, &.{ "agg", "key", "index" });
            const agg_v = so.get("agg") orelse {
                common.recordDiag("pipeline path step requires 'agg'", .{});
                return error.InvalidDsl;
            };
            const has_k = so.get("key") != null;
            const has_i = so.get("index") != null;
            if (has_k == has_i) {
                common.recordDiag("pipeline path step requires exactly one of 'key' or 'index'", .{});
                return error.InvalidDsl;
            }
            dst.* = .{
                .aggregation = try a.dupe(u8, try common.expectString(agg_v)),
                .bucket = if (has_k)
                    .{ .key = try a.dupe(u8, try common.expectString(so.get("key").?)) }
                else
                    .{ .index = try common.expectU32(so.get("index").?) },
            };
        }
        path = steps;
    }
    return .{ .metric = .{ .child = child, .metric = metric, .path = path } };
}
