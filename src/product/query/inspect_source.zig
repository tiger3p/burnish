//! Pure Per-Shard Document Inspection Kernel: Point-GET `_source` Projection,
//! Distributed Snippet Highlighting, and Score Explanation Tree Flattening (`ZS-292`).
//!
//! Single Responsibility:
//! - Reads snapshot-exact canonical `BREBDY01` bodies via `Anchor.bodyRef()` and
//!   projects them to canonical RFC 8259 JSON (`{"fields":{...},"references":{...}}`)
//!   respecting `SourceFilter`.
//! - Validates `HighlightPlan` against a kind's `Schema` and invokes Core's
//!   `IndexReader.highlightPrepared` and `IndexReader.explainPrepared` once per
//!   native `Part` over final post-Top-K winning hits.
//! - Zero Raft, lock, network, or coordinator dependencies.
const std = @import("std");
const A = std.mem.Allocator;
const Generation = @import("../read/generation.zig").Generation;
const Part = @import("../native/part.zig").Part;
const Schema = @import("../source/schema.zig").Schema;
const effect = @import("../source/effect.zig");
const ids = @import("../source/identity.zig");
const shard_codec = @import("../cluster/shard_codec.zig");
const model_features = @import("model_features.zig");
const predicate = @import("predicate.zig");
const filters_mod = @import("filters.zig");
const similarity = @import("similarity.zig");
const Corpus = @import("wimble_kernel").query.corpus;
const core_doc = @import("wimble_kernel").model.document;
const core_schema = @import("wimble_kernel").model.schema;
const execution = @import("wimble_kernel").runtime.execution;
const explanation = @import("wimble_kernel").query.inspect.explanation;
const snippet_mod = @import("wimble_kernel").text.snippet;
const core_json_fields = @import("wimble_kernel").json.fields;
const core_json_path = @import("wimble_kernel").json.path;
const core_json_codec = @import("wimble_kernel").json.codec;
const core_json_nested = @import("wimble_kernel").json.nested;
const core_json_source = @import("wimble_kernel").json.source;
const core_vb = @import("wimble_kernel").query.prepare.value_binding;
const core_budget = @import("wimble_kernel").query.prepare.budget;
const core_selection = @import("wimble_kernel").values.selection;
const core_float = @import("wimble_kernel").values.float;
const logical = @import("../../protocol/search/query.zig");
const search_values = @import("../../protocol/search/values.zig");
const inspect = @import("../../protocol/search/inspect.zig");
const search_nested_hits = @import("../../protocol/search/nested_hits.zig");
const client_types = @import("../../protocol/client/types.zig");

const hex_alphabet = "0123456789abcdef";

pub const PointGetResult = struct {
    found: bool,
    entity: client_types.EntityMetadata,
    source_json: ?[]u8 = null,

    pub fn deinit(self: *PointGetResult, a: A) void {
        if (self.source_json) |src| a.free(src);
        self.* = undefined;
    }
};

pub const HydrateTarget = struct {
    key: []const u8,
    score: f32,
};

pub const HydrateRequest = struct {
    similarities: []const similarity.Entry = &.{},
    query: logical.Query,
    targets: []const HydrateTarget,
    source: ?inspect.SourceFilter = null,
    highlight: ?inspect.HighlightPlan = null,
    explain: bool = false,
    /// Non-null when the final hit score originates outside Core's lexical scorer
    /// (e.g. `vector`, `candidate_window` fusion/rerank, or `analytics.scoring`),
    /// wrapping Core's lexical explanation under a root node with `value == target.score`.
    external_score_label: ?[]const u8 = null,
    /// When true (used by post-Top-K `include` hydration), dangling, deleted, or
    /// TTL-expired entities at `eval_ms` are omitted (`source_json = null`) instead
    /// of failing with `error.StaleSnapshot`.
    tolerate_missing_and_ttl: bool = false,
    eval_ms: ?u64 = null,
    inner_hits: []const search_nested_hits.Spec = &.{},
    work_units: usize = 500_000_000,
};

pub const HydrateItem = struct {
    present: bool = false,
    source_json: ?[]const u8 = null,
    highlights: []const inspect.FieldHighlight = &.{},
    explanation: ?inspect.ExplainTree = null,
    inner_hits: []const search_nested_hits.Group = &.{},
};

pub const HydrateResult = struct {
    allocator: A,
    arena: *std.heap.ArenaAllocator,
    items: []HydrateItem,
    work_used: usize = 0,
    matched_highlight_mask: u64 = 0,

    pub fn deinit(self: *HydrateResult) void {
        self.arena.deinit();
        self.allocator.destroy(self.arena);
        self.* = undefined;
    }
};

/// Validate explicit fields in `plan.fields` that exist on `schema` (`offsets = true`
/// and `isUserStored(fid)`), returning a bitmask of matched indices in `plan.fields`.
/// Fields defined only on sibling kinds in a multi-kind query leave their bit `0`.
pub fn validateHighlightFieldsMask(schema: *const Schema, plan: inspect.HighlightPlan) !u64 {
    comptime {
        std.debug.assert(inspect.max_highlight_fields <= 64);
    }
    try plan.validate();
    const native = schema.native.borrow();
    var mask: u64 = 0;
    for (plan.fields, 0..) |fname, i| {
        const fid = native.fieldByName(fname) orelse continue;
        if (fid >= schema.user_fields) continue;
        const def = native.field(fid);
        if (!def.offsets) return error.OffsetsNotIndexed;
        if (!schema.isUserStored(fid)) return error.FieldNotStored;
        mask |= (@as(u64, 1) << @intCast(i));
    }
    return mask;
}

pub fn fullHighlightMask(field_count: usize) u64 {
    if (field_count == 0) return 0;
    if (field_count >= 64) return std.math.maxInt(u64);
    return (@as(u64, 1) << @intCast(field_count)) - 1;
}

fn appendJsonString(out: *std.ArrayList(u8), a: A, bytes: []const u8) !void {
    try out.ensureUnusedCapacity(a, bytes.len + 2);
    out.appendAssumeCapacity('"');
    const Vec = @Vector(16, u8);
    const quote_v: Vec = @splat('"');
    const slash_v: Vec = @splat('\\');
    const ctrl_v: Vec = @splat(0x20);
    var start: usize = 0;
    var i: usize = 0;
    while (i < bytes.len) {
        while (i + 16 <= bytes.len) {
            const chunk: Vec = bytes[i..][0..16].*;
            const mask = (chunk == quote_v) | (chunk == slash_v) | (chunk < ctrl_v);
            if (!@reduce(.Or, mask)) {
                i += 16;
                continue;
            }
            const bits: u16 = @bitCast(mask);
            i += @ctz(bits);
            break;
        }
        while (i < bytes.len) {
            const ch = bytes[i];
            if (ch == '"' or ch == '\\' or ch < 0x20) break;
            i += 1;
        }
        if (i >= bytes.len) break;
        if (i > start) try out.appendSlice(a, bytes[start..i]);
        const ch = bytes[i];
        switch (ch) {
            '"' => try out.appendSlice(a, "\\\""),
            '\\' => try out.appendSlice(a, "\\\\"),
            '\x08' => try out.appendSlice(a, "\\b"),
            '\x0c' => try out.appendSlice(a, "\\f"),
            '\n' => try out.appendSlice(a, "\\n"),
            '\r' => try out.appendSlice(a, "\\r"),
            '\t' => try out.appendSlice(a, "\\t"),
            else => {
                const esc = [6]u8{ '\\', 'u', '0', '0', hex_alphabet[ch >> 4], hex_alphabet[ch & 0x0f] };
                try out.appendSlice(a, &esc);
            },
        }
        i += 1;
        start = i;
    }
    if (start < bytes.len) try out.appendSlice(a, bytes[start..]);
    try out.append(a, '"');
}

fn appendHexJsonString(out: *std.ArrayList(u8), a: A, bytes: []const u8) !void {
    try out.ensureUnusedCapacity(a, bytes.len * 2 + 2);
    out.appendAssumeCapacity('"');
    for (bytes) |b| {
        out.appendAssumeCapacity(hex_alphabet[b >> 4]);
        out.appendAssumeCapacity(hex_alphabet[b & 0x0f]);
    }
    out.appendAssumeCapacity('"');
}

const StoredFormat = enum {
    json_string,
    base64_string,
    raw_json,
};

fn storedFormatForType(ft: core_schema.FieldType) StoredFormat {
    return switch (ft) {
        .text, .string, .date, .ip => .json_string,
        .binary => .base64_string,
        .u64, .i64, .f64, .f32, .boolean, .json, .vector, .point, .i64_point, .u64_point, .geo_point, .geo_shape => .raw_json,
    };
}

fn storedFormatForTag(tag: []const u8) StoredFormat {
    if (std.mem.eql(u8, tag, "binary")) return .base64_string;
    if (std.mem.eql(u8, tag, "text") or
        std.mem.eql(u8, tag, "string") or
        std.mem.eql(u8, tag, "date") or
        std.mem.eql(u8, tag, "ip")) return .json_string;
    if (std.mem.eql(u8, tag, "u64") or
        std.mem.eql(u8, tag, "i64") or
        std.mem.eql(u8, tag, "f64") or
        std.mem.eql(u8, tag, "f32") or
        std.mem.eql(u8, tag, "boolean") or
        std.mem.eql(u8, tag, "json") or
        std.mem.eql(u8, tag, "vector") or
        std.mem.eql(u8, tag, "point") or
        std.mem.eql(u8, tag, "i64_point") or
        std.mem.eql(u8, tag, "u64_point") or
        std.mem.eql(u8, tag, "geo_point") or
        std.mem.eql(u8, tag, "geo_shape")) return .raw_json;
    return .json_string;
}

fn appendStoredValue(out: *std.ArrayList(u8), a: A, fmt: StoredFormat, raw: []const u8) !void {
    switch (fmt) {
        .json_string => try appendJsonString(out, a, raw),
        .base64_string => {
            const enc_len = std.base64.standard.Encoder.calcSize(raw.len);
            try out.ensureUnusedCapacity(a, enc_len + 2);
            out.appendAssumeCapacity('"');
            const dst = out.unusedCapacitySlice()[0..enc_len];
            _ = std.base64.standard.Encoder.encode(dst, raw);
            out.items.len += enc_len;
            out.appendAssumeCapacity('"');
        },
        .raw_json => {
            if (raw.len == 0) {
                try out.appendSlice(a, "null");
            } else if (core_doc.isPackedDenseF32(raw) and (raw.len - core_doc.packed_dense_f32_magic.len) % 4 == 0) {
                const payload = raw[core_doc.packed_dense_f32_magic.len..];
                const count = payload.len / 4;
                try out.ensureUnusedCapacity(a, 2 + count * 10);
                out.appendAssumeCapacity('[');
                var num_buf: [64]u8 = undefined;
                for (0..count) |i| {
                    if (i != 0) try out.append(a, ',');
                    const fval: f32 = @bitCast(std.mem.readInt(u32, payload[i * 4 ..][0..4], .little));
                    const abs_f = @abs(fval);
                    const s = if (fval == 0)
                        "0"
                    else if (abs_f >= 1e-6 and abs_f < 1e15)
                        std.fmt.bufPrint(&num_buf, "{d}", .{fval}) catch std.fmt.bufPrint(&num_buf, "{e}", .{fval}) catch "0"
                    else
                        std.fmt.bufPrint(&num_buf, "{e}", .{fval}) catch "0";
                    try out.appendSlice(a, s);
                }
                try out.append(a, ']');
            } else {
                try out.appendSlice(a, raw);
            }
        },
    }
}

/// Project canonical `BREBDY01` field & reference rows into Burnish's canonical
/// UTF-8 JSON document shape (`{"fields":{...}[,"references":{...}]}`), applying
/// `SourceFilter`. Returns `null` when `!filter.enabled`.
pub fn formatCanonicalSourceJson(
    a: A,
    schema: ?*const Schema,
    fields: []const effect.FieldRow,
    references: []const effect.ReferenceRow,
    filter: inspect.SourceFilter,
) !?[]u8 {
    if (!filter.enabled) return null;
    try filter.validate();

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(a);
    var est_bytes: usize = 32;
    for (fields) |row| {
        if (!filter.allowsField(row.name)) continue;
        est_bytes += row.name.len + 6;
        for (row.values) |val| est_bytes += val.len + 4;
    }
    try out.ensureTotalCapacity(a, est_bytes);

    try out.appendSlice(a, "{\"fields\":{");
    var emitted_fields: usize = 0;
    const native = if (schema) |s| s.native.borrow() else null;
    const user_fields: u16 = if (schema) |s| s.user_fields else 0;

    for (fields) |row| {
        if (!filter.allowsField(row.name)) continue;
        try execution.charge(1 + row.name.len);
        if (emitted_fields != 0) try out.append(a, ',');
        try appendJsonString(&out, a, row.name);
        try out.append(a, ':');

        var fmt = storedFormatForTag(row.type_tag);
        var multi_valued = row.values.len != 1;
        if (native) |ns| {
            if (ns.fieldByName(row.name)) |fid| {
                if (fid < user_fields) {
                    const def = ns.field(fid);
                    fmt = storedFormatForType(def.type);
                    multi_valued = def.multi_valued or row.values.len > 1;
                }
            }
        }

        if (multi_valued) {
            try out.append(a, '[');
            for (row.values, 0..) |val, vi| {
                try execution.charge(1 + val.len);
                if (vi != 0) try out.append(a, ',');
                try appendStoredValue(&out, a, fmt, val);
            }
            try out.append(a, ']');
        } else if (row.values.len == 1) {
            try execution.charge(1 + row.values[0].len);
            try appendStoredValue(&out, a, fmt, row.values[0]);
        } else {
            try out.appendSlice(a, "null");
        }
        emitted_fields += 1;
    }
    try out.append(a, '}');

    if (filter.include_references and references.len != 0) {
        var emitted_refs: usize = 0;
        for (references) |ref| {
            if (ref.targets.len == 0 or !filter.allowsField(ref.name)) continue;
            try execution.charge(1 + ref.name.len);
            if (emitted_refs == 0) {
                try out.appendSlice(a, ",\"references\":{");
            } else {
                try out.append(a, ',');
            }
            try appendJsonString(&out, a, ref.name);
            try out.appendSlice(a, ":[");
            for (ref.targets, 0..) |tgt, ti| {
                try execution.charge(1 + tgt.kind.len + tgt.key.len);
                if (ti != 0) try out.append(a, ',');
                try out.appendSlice(a, "{\"kind\":");
                if (std.unicode.utf8ValidateSlice(tgt.kind)) {
                    try appendJsonString(&out, a, tgt.kind);
                } else {
                    try out.appendSlice(a, "null,\"kind_hex\":");
                    try appendHexJsonString(&out, a, tgt.kind);
                }
                try out.appendSlice(a, ",\"key\":");
                if (std.unicode.utf8ValidateSlice(tgt.key)) {
                    try appendJsonString(&out, a, tgt.key);
                } else {
                    try out.appendSlice(a, "null,\"key_hex\":");
                    try appendHexJsonString(&out, a, tgt.key);
                }
                try out.append(a, '}');
            }
            try out.append(a, ']');
            emitted_refs += 1;
        }
        if (emitted_refs != 0) try out.append(a, '}');
    }

    try out.append(a, '}');
    return try out.toOwnedSlice(a);
}

/// Snapshot-isolated Point-GET of one entity from a pinned `*Generation` + `BodyReader`,
/// enforcing optional HLC `eval_ms = hlc.physicalMs(read_ts)` TTL exclusion (`ZS-297`).
pub fn readEntityFromGenerationAt(
    a: A,
    generation: *const Generation,
    body_reader: ?model_features.BodyReader,
    key: ids.EntityKey,
    filter: inspect.SourceFilter,
    eval_ms: ?u64,
) !PointGetResult {
    const schema = generation.schema();
    if (!std.mem.eql(u8, key.kind, schema.kind)) return error.WrongEntityKind;
    try filter.validate();
    try execution.charge(1 + key.key.len);

    const maybe_anchor = try generation.entities().anchor(a, key);
    const anchor = maybe_anchor orelse return .{
        .found = false,
        .entity = .{ .present = false, .incarnation = @splat(0), .revision = @splat(0) },
        .source_json = null,
    };
    if (!anchor.metadata.present or (eval_ms != null and anchor.isExpiredAt(eval_ms.?))) {
        return .{
            .found = false,
            .entity = .{ .present = false, .incarnation = @splat(0), .revision = @splat(0) },
            .source_json = null,
        };
    }

    const meta = client_types.EntityMetadata{
        .present = true,
        .incarnation = anchor.metadata.incarnation,
        .revision = anchor.metadata.revision,
    };
    if (!filter.enabled) {
        return .{ .found = true, .entity = meta, .source_json = null };
    }

    const ref = anchor.bodyRef();
    if (ref.isEmpty()) {
        const empty_src = try formatCanonicalSourceJson(a, schema, &.{}, &.{}, filter);
        return .{ .found = true, .entity = meta, .source_json = empty_src };
    }

    const br = body_reader orelse return error.MissingNativeMapping;
    const raw_bytes = try br.read_fn(br.ctx, a, ref);
    defer a.free(raw_bytes);
    try execution.charge(1 + raw_bytes.len);

    var dec_arena = std.heap.ArenaAllocator.init(a);
    defer dec_arena.deinit();
    const decoded = try shard_codec.decodeCanonicalEntityBorrowed(dec_arena.allocator(), raw_bytes);
    const src_json = try formatCanonicalSourceJson(a, schema, decoded.fields, decoded.references, filter);
    return .{ .found = true, .entity = meta, .source_json = src_json };
}

fn mapExplainRelation(rel: explanation.Relation) inspect.ExplainRelation {
    return switch (rel) {
        .root => .root,
        .must => .must,
        .should => .should,
        .must_not => .must_not,
        .child => .child,
        .factor => .factor,
        .field => .field,
    };
}

fn flattenNodeRec(
    aa: A,
    nodes: *std.ArrayList(inspect.ExplainNode),
    src: explanation.Node,
    override_relation: ?inspect.ExplainRelation,
    depth: usize,
) !u32 {
    if (nodes.items.len >= inspect.max_explain_nodes) return error.QueryTooComplex;
    const my_idx: u32 = @intCast(nodes.items.len);
    const desc = try aa.dupe(u8, src.description);
    const val: f32 = if (std.math.isFinite(src.value)) src.value else 0;
    try nodes.append(aa, .{
        .matched = src.matched,
        .value = val,
        .description = desc,
        .relation = override_relation orelse mapExplainRelation(src.relation),
        .children = &.{},
    });
    if (src.details.len == 0 or depth >= inspect.max_explain_depth) return my_idx;

    const remaining_slots = inspect.max_explain_nodes - nodes.items.len;
    const child_count = @min(src.details.len, remaining_slots);
    if (child_count == 0) return my_idx;
    const child_ids = try aa.alloc(u32, child_count);
    var actual: usize = 0;
    for (src.details[0..child_count]) |child| {
        if (nodes.items.len >= inspect.max_explain_nodes) break;
        child_ids[actual] = try flattenNodeRec(aa, nodes, child, null, depth + 1);
        actual += 1;
    }
    nodes.items[my_idx].children = child_ids[0..actual];
    return my_idx;
}

/// Flatten Core's recursive `explanation.Node` into a bounded flat `ExplainTree`.
/// When `wrap_score` is non-null, wraps the Core lexical tree under a root node
/// carrying the final composite score (`root.value == wrap_score.?`).
pub fn flattenExplanationTree(
    aa: A,
    core_root: explanation.Node,
    wrap_score: ?f32,
    wrap_label: ?[]const u8,
) !inspect.ExplainTree {
    var nodes: std.ArrayList(inspect.ExplainNode) = .empty;
    if (wrap_score) |ws| {
        const safe_score: f32 = if (std.math.isFinite(ws)) ws else 0;
        const label = try aa.dupe(u8, wrap_label orelse "combined score");
        try nodes.append(aa, .{
            .matched = true,
            .value = safe_score,
            .description = label,
            .relation = .root,
            .children = &.{},
        });
        const child_idx = try flattenNodeRec(aa, &nodes, core_root, .child, 1);
        const root_children = try aa.alloc(u32, 1);
        root_children[0] = child_idx;
        nodes.items[0].children = root_children;
    } else {
        _ = try flattenNodeRec(aa, &nodes, core_root, .root, 0);
    }
    const tree = inspect.ExplainTree{
        .nodes = nodes.items,
        .root = 0,
    };
    try tree.validate();
    return tree;
}

const PreparedInnerSort = struct {
    encoded_path: []const u8,
    kind: core_vb.JsonBinding.Type,
    desc: bool,
    missing_first: bool,
    selector: core_selection.Selector,
};

const PreparedInnerSpec = struct {
    spec: search_nested_hits.Spec,
    fid: ?u16 = null,
    field_name: []const u8 = "",
    json_opts: core_json_fields.Options = .{},
    scope_encoded_path: []const u8 = "",
    eval: ?core_json_nested.Evaluator = null,
    sorts: []const PreparedInnerSort = &.{},
};

fn mapInnerJsonType(t: search_nested_hits.JsonType) core_vb.JsonBinding.Type {
    return switch (t) {
        .u64 => .u64,
        .i64 => .i64,
        .f64 => .f64,
        .boolean => .boolean,
        .string => .string,
        .date => .date,
    };
}

fn mapInnerSelector(s: search_values.Selector) core_selection.Selector {
    return switch (s) {
        .min => .min,
        .max => .max,
        .middle_min => .middle_min,
        .middle_max => .middle_max,
    };
}

fn prepareInnerHitSpecs(
    pa: A,
    schema: *const Schema,
    specs: []const search_nested_hits.Spec,
) ![]PreparedInnerSpec {
    if (specs.len == 0) return &.{};
    try search_nested_hits.validateSpecs(specs);
    const native = schema.native.borrow();
    const out = try pa.alloc(PreparedInnerSpec, specs.len);
    for (specs, out) |spec, *dst| {
        dst.* = .{ .spec = spec };
        const lowered = try filters_mod.lowerJsonNested(pa, schema, spec.query) orelse continue;
        const fid = lowered.field;
        const def = native.field(fid);
        var jopts = def.json_options;
        jopts.indexed_paths = &.{};
        var budget = core_budget.Budget{};
        const prepared_nq = try core_json_nested.prepare(pa, lowered, jopts, 0, &budget);
        const eval = try core_json_nested.Evaluator.init(pa, prepared_nq.prepared.?, .{ .schema = native, .id = fid });
        const scope_enc: []const u8 = if (spec.query.path.len == 0) &.{} else blk_se: {
            const canon = try core_json_path.Canonical.init(spec.query.path, jopts.expand_dots);
            break :blk_se try canon.encode(pa);
        };
        const sorts = try pa.alloc(PreparedInnerSort, spec.sorts.len);
        for (spec.sorts, sorts) |s, *sdst| {
            const rel_canon = try core_json_path.Canonical.init(s.path, jopts.expand_dots);
            const rel_enc = try rel_canon.encode(pa);
            const full_enc = if (scope_enc.len == 0)
                rel_enc
            else
                try std.mem.concat(pa, u8, &.{ scope_enc, rel_enc });
            sdst.* = .{
                .encoded_path = full_enc,
                .kind = mapInnerJsonType(s.kind),
                .desc = s.desc,
                .missing_first = s.missing_first,
                .selector = mapInnerSelector(s.selector),
            };
        }
        dst.* = .{
            .spec = spec,
            .fid = fid,
            .field_name = def.name,
            .json_opts = jopts,
            .scope_encoded_path = scope_enc,
            .eval = eval,
            .sorts = sorts,
        };
    }
    return out;
}

fn appendJsonValueLossless(
    out: *std.ArrayList(u8),
    a: A,
    val: std.json.Value,
    filter: ?inspect.SourceFilter,
) anyerror!void {
    try execution.charge(1);
    switch (val) {
        .null => try out.appendSlice(a, "null"),
        .bool => |b| try out.appendSlice(a, if (b) "true" else "false"),
        .number_string => |s| {
            try execution.charge(s.len);
            try out.appendSlice(a, s);
        },
        .string => |s| {
            try execution.charge(s.len);
            try appendJsonString(out, a, s);
        },
        .integer => |n| {
            var buf: [32]u8 = undefined;
            const s = std.fmt.bufPrint(&buf, "{d}", .{n}) catch unreachable;
            try out.appendSlice(a, s);
        },
        .float => |n| {
            if (!std.math.isFinite(n)) {
                try out.appendSlice(a, "null");
            } else {
                var buf: [64]u8 = undefined;
                const s = std.fmt.bufPrint(&buf, "{d}", .{n}) catch
                    std.fmt.bufPrint(&buf, "{e}", .{n}) catch unreachable;
                try out.appendSlice(a, s);
            }
        },
        .array => |arr| {
            try out.append(a, '[');
            for (arr.items, 0..) |item, i| {
                if (i != 0) try out.append(a, ',');
                try appendJsonValueLossless(out, a, item, null);
            }
            try out.append(a, ']');
        },
        .object => |obj| {
            try out.append(a, '{');
            var emitted: usize = 0;
            var it = obj.iterator();
            while (it.next()) |entry| {
                const k = entry.key_ptr.*;
                if (filter) |sf| {
                    if (!sf.allowsField(k)) continue;
                }
                if (emitted != 0) try out.append(a, ',');
                try execution.charge(k.len);
                try appendJsonString(out, a, k);
                try out.append(a, ':');
                try appendJsonValueLossless(out, a, entry.value_ptr.*, null);
                emitted += 1;
            }
            try out.append(a, '}');
        },
    }
}

fn pushEncodedSegment(path_buf: *std.ArrayList(u8), sa: A, seg: []const u8) !void {
    var hdr: [4]u8 = undefined;
    std.mem.writeInt(u32, &hdr, @intCast(seg.len), .little);
    try path_buf.appendSlice(sa, &hdr);
    try path_buf.appendSlice(sa, seg);
}

fn walkExtractNestedSources(
    sa: A,
    oa: A,
    v: std.json.Value,
    expand_dots: bool,
    scope_encoded_path: []const u8,
    source_filter: ?inspect.SourceFilter,
    row_index: u32,
    winners: []const core_json_nested.MatchedScope,
    out_sources: []?[]const u8,
    path_buf: *std.ArrayList(u8),
    seen_ord: *u32,
    remaining_in_row: *usize,
) anyerror!void {
    if (remaining_in_row.* == 0) return;
    try execution.charge(1);
    switch (v) {
        .object => |obj| {
            if (std.mem.eql(u8, path_buf.items, scope_encoded_path)) {
                const cur_ord = seen_ord.*;
                seen_ord.* += 1;
                for (winners, 0..) |w, wi| {
                    if (w.row_index == row_index and w.ordinal == cur_ord and out_sources[wi] == null) {
                        var buf: std.ArrayList(u8) = .empty;
                        try appendJsonValueLossless(&buf, oa, v, source_filter);
                        out_sources[wi] = buf.items;
                        remaining_in_row.* -= 1;
                        break;
                    }
                }
                if (remaining_in_row.* == 0) return;
            }
            var it = obj.iterator();
            while (it.next()) |entry| {
                const start_len = path_buf.items.len;
                defer path_buf.items.len = start_len;
                if (expand_dots) {
                    var parts = std.mem.splitScalar(u8, entry.key_ptr.*, '.');
                    while (parts.next()) |part| try pushEncodedSegment(path_buf, sa, part);
                } else {
                    try pushEncodedSegment(path_buf, sa, entry.key_ptr.*);
                }
                try walkExtractNestedSources(
                    sa,
                    oa,
                    entry.value_ptr.*,
                    expand_dots,
                    scope_encoded_path,
                    source_filter,
                    row_index,
                    winners,
                    out_sources,
                    path_buf,
                    seen_ord,
                    remaining_in_row,
                );
                if (remaining_in_row.* == 0) return;
            }
        },
        .array => |arr| {
            for (arr.items) |item| {
                try walkExtractNestedSources(
                    sa,
                    oa,
                    item,
                    expand_dots,
                    scope_encoded_path,
                    source_filter,
                    row_index,
                    winners,
                    out_sources,
                    path_buf,
                    seen_ord,
                    remaining_in_row,
                );
                if (remaining_in_row.* == 0) return;
            }
        },
        else => {},
    }
}

fn innerSortKeyToScalar(oa: A, kind: core_vb.JsonBinding.Type, present: bool, num: u64, text: []const u8) !?search_values.Scalar {
    if (!present) return null;
    return switch (kind) {
        .string => .{ .bytes = try oa.dupe(u8, text) },
        .u64 => .{ .unsigned = num },
        .i64, .date => .{ .signed = @as(i64, @bitCast(num ^ (@as(u64, 1) << 63))) },
        .f64 => .{ .real = @as(f128, core_float.decode(num)) },
        .boolean => .{ .boolean = num != 0 },
    };
}

fn evaluateInnerHitsForHit(
    a: A,
    sa: A,
    oa: A,
    generation: *const Generation,
    body_reader: ?model_features.BodyReader,
    entity_key: ids.EntityKey,
    reader: anytype,
    native_sch: *const core_schema.Schema,
    loc_addr: explanation.Address,
    initial_decoded_fields: []const effect.FieldRow,
    prepared_specs: []PreparedInnerSpec,
) ![]const search_nested_hits.Group {
    if (prepared_specs.len == 0) return &.{};
    var groups: std.ArrayList(search_nested_hits.Group) = .empty;
    var decoded_fields = initial_decoded_fields;
    var lazy_body_attempted = (initial_decoded_fields.len != 0);
    var stored_fallback_loaded = false;
    var stored_fallback: []@import("wimble_kernel").storage.formats.StoredField = &.{};

    // Cache parsed JSON DOM per `(fid, row_index)` across multiple `inner_hits` specs
    // targeting the same JSON field on this hit (at most 1 DOM parse per field row).
    const ParsedRowCache = struct {
        fid: u16,
        row_index: u32,
        value: ?std.json.Value,
    };
    var parsed_cache: std.ArrayList(ParsedRowCache) = .empty;

    const SortKeyVal = struct {
        present: bool = false,
        num: u64 = 0,
        text: []const u8 = "",
    };
    const CandEntry = struct {
        scope: core_json_nested.MatchedScope,
        keys: []SortKeyVal = &.{},
    };

    for (prepared_specs) |*ps| {
        const fid = ps.fid orelse continue;
        const jrow = try reader.segments[loc_addr.segment_ord].jsonRow(fid, loc_addr.doc_id, ps.json_opts);
        var matches: std.ArrayList(core_json_nested.MatchedScope) = .empty;
        var row_bytes: std.ArrayList([]const u8) = .empty;
        try row_bytes.ensureTotalCapacity(sa, jrow.len());
        for (0..jrow.len()) |ri| {
            const ev = try jrow.events(sa, ri);
            row_bytes.appendAssumeCapacity(ev.bytesSlice());
            try ps.eval.?.collectMatches(sa, ev, @intCast(ri), &matches);
        }
        const total: u64 = matches.items.len;
        if (ps.spec.size == 0 or ps.spec.offset >= matches.items.len) {
            try groups.append(oa, .{
                .name = try oa.dupe(u8, ps.spec.name),
                .total = total,
                .hits = &.{},
            });
            continue;
        }

        const cands = try sa.alloc(CandEntry, matches.items.len);
        for (matches.items, cands) |m, *c| c.* = .{ .scope = m };

        if (ps.sorts.len != 0) {
            const num_sels = try sa.alloc(core_selection.ValueSelector(u64), ps.sorts.len);
            const str_sels = try sa.alloc(core_selection.ValueSelector([]const u8), ps.sorts.len);
            var budget = core_json_source.ExecutionBudget{};

            for (cands) |*cand| {
                const keys = try sa.alloc(SortKeyVal, ps.sorts.len);
                @memset(keys, .{});
                for (num_sels) |*ns| ns.* = .{};
                for (str_sels) |*ss| ss.* = .{};

                const bytes = row_bytes.items[cand.scope.row_index][cand.scope.event_start..cand.scope.event_end];
                var it = core_json_codec.SliceLeafIterator.init(bytes);
                while (try it.next()) |entry| {
                    for (ps.sorts, num_sels, str_sels) |s, *ns, *ss| {
                        if (!std.mem.eql(u8, entry.path, s.encoded_path)) continue;
                        if (s.kind == .string) {
                            if (entry.value == .string) {
                                try execution.charge(1 + entry.value.string.len);
                                try ss.add(sa, s.selector, entry.value.string);
                            }
                        } else {
                            if (try core_vb.JsonBinding.numericType(s.kind, entry.value)) |enc| {
                                try ns.add(sa, s.selector, enc);
                            }
                        }
                    }
                }
                for (ps.sorts, num_sels, str_sels, keys) |s, *ns, *ss, *kdst| {
                    if (s.kind == .string) {
                        if (try ss.finish(s.selector, &budget)) |txt| {
                            kdst.* = .{ .present = true, .text = txt };
                        }
                    } else {
                        if (try ns.finish(s.selector, &budget)) |enc| {
                            kdst.* = .{ .present = true, .num = enc };
                        }
                    }
                }
                cand.keys = keys;
            }

            try core_selection.sortBy(CandEntry, cands, ps.sorts, struct {
                fn less(sorts: []const PreparedInnerSort, l: CandEntry, r: CandEntry) !bool {
                    try execution.charge(1);
                    for (sorts, 0..) |s, si| {
                        const lk = l.keys[si];
                        const rk = r.keys[si];
                        if (!lk.present and !rk.present) continue;
                        if (!lk.present) return s.missing_first;
                        if (!rk.present) return !s.missing_first;
                        const ord = if (s.kind == .string)
                            std.mem.order(u8, lk.text, rk.text)
                        else
                            std.math.order(lk.num, rk.num);
                        if (ord != .eq) return if (s.desc) ord == .gt else ord == .lt;
                    }
                    if (l.scope.row_index != r.scope.row_index) return l.scope.row_index < r.scope.row_index;
                    return l.scope.ordinal < r.scope.ordinal;
                }
            }.less);
        }

        const start: usize = @intCast(ps.spec.offset);
        const end: usize = @min(start + @as(usize, ps.spec.size), cands.len);
        const take = end - start;
        const winners = try sa.alloc(core_json_nested.MatchedScope, take);
        for (cands[start..end], winners) |c, *dst| dst.* = c.scope;

        const winner_sources = try sa.alloc(?[]const u8, take);
        @memset(winner_sources, null);
        const want_inner_src = ps.spec.source == null or ps.spec.source.?.enabled;
        if (want_inner_src and take != 0) {
            var raw_values: []const []const u8 = &.{};
            for (decoded_fields) |row| {
                if (std.mem.eql(u8, row.name, ps.field_name)) {
                    raw_values = row.values;
                    break;
                }
            }
            if (raw_values.len == 0 and native_sch.field(fid).stored) {
                if (!stored_fallback_loaded) {
                    stored_fallback = try reader.storedFieldsEncoded(sa, .{
                        .segment_ord = loc_addr.segment_ord,
                        .doc_id = loc_addr.doc_id,
                        .score = 0,
                    });
                    stored_fallback_loaded = true;
                }
                var tmp_vals: std.ArrayList([]const u8) = .empty;
                for (stored_fallback) |sf| {
                    if (sf.field_id == fid) try tmp_vals.append(sa, sf.value);
                }
                raw_values = tmp_vals.items;
            }
            if (raw_values.len == 0 and !lazy_body_attempted) {
                lazy_body_attempted = true;
                if (body_reader) |br| {
                    if (try generation.entities().anchor(sa, entity_key)) |anchor| {
                        const ref = anchor.bodyRef();
                        if (anchor.metadata.present and !ref.isEmpty()) {
                            const raw_bytes = try br.read_fn(br.ctx, a, ref);
                            defer a.free(raw_bytes);
                            try execution.charge(1 + raw_bytes.len);
                            const decoded = try shard_codec.decodeCanonicalEntityInto(sa, raw_bytes);
                            decoded_fields = decoded.fields;
                            for (decoded_fields) |row| {
                                if (std.mem.eql(u8, row.name, ps.field_name)) {
                                    raw_values = row.values;
                                    break;
                                }
                            }
                        }
                    }
                }
            }

            if (raw_values.len != 0) {
                var visited_rows: std.ArrayList(u32) = .empty;
                var path_buf: std.ArrayList(u8) = .empty;
                for (winners) |w| {
                    var seen_row = false;
                    for (visited_rows.items) |vr| if (vr == w.row_index) {
                        seen_row = true;
                        break;
                    };
                    if (seen_row) continue;
                    try visited_rows.append(sa, w.row_index);
                    if (w.row_index >= raw_values.len) continue;
                    var rem_in_row: usize = 0;
                    for (winners) |w2| if (w2.row_index == w.row_index) {
                        rem_in_row += 1;
                    };
                    var cached_val: ?std.json.Value = null;
                    var cache_hit = false;
                    for (parsed_cache.items) |ce| {
                        if (ce.fid == fid and ce.row_index == w.row_index) {
                            cached_val = ce.value;
                            cache_hit = true;
                            break;
                        }
                    }
                    if (!cache_hit) {
                        const parsed = try std.json.parseFromSlice(std.json.Value, sa, raw_values[w.row_index], .{ .parse_numbers = false });
                        cached_val = parsed.value;
                        try parsed_cache.append(sa, .{ .fid = fid, .row_index = w.row_index, .value = cached_val });
                    }
                    const json_val = cached_val orelse continue;
                    path_buf.clearRetainingCapacity();
                    var seen_ord: u32 = 0;
                    try walkExtractNestedSources(
                        sa,
                        oa,
                        json_val,
                        ps.json_opts.expand_dots,
                        ps.scope_encoded_path,
                        ps.spec.source,
                        w.row_index,
                        winners,
                        winner_sources,
                        &path_buf,
                        &seen_ord,
                        &rem_in_row,
                    );
                }
            }
        }

        const out_hits = try oa.alloc(search_nested_hits.InnerHit, take);
        for (cands[start..end], winner_sources, out_hits) |c, src_opt, *hdst| {
            const sort_out: []const ?search_values.Scalar = if (ps.sorts.len == 0) &.{} else blk_so: {
                const arr = try oa.alloc(?search_values.Scalar, ps.sorts.len);
                for (ps.sorts, c.keys, arr) |s, k, *sdst| {
                    sdst.* = try innerSortKeyToScalar(oa, s.kind, k.present, k.num, k.text);
                }
                break :blk_so arr;
            };
            hdst.* = .{
                .row_index = c.scope.row_index,
                .offset = c.scope.ordinal,
                .sort = sort_out,
                .source_json = src_opt,
            };
        }

        try groups.append(oa, .{
            .name = try oa.dupe(u8, ps.spec.name),
            .total = total,
            .hits = out_hits,
        });
    }
    return groups.items;
}

/// Hydrate post-Top-K winning hits on one shard at a pinned `*Generation`:
/// - `_source` from snapshot-exact `BodyRef` (`BREBDY01`),
/// - `highlight` via Core `IndexReader.highlightPrepared`,
/// - `explain` via Core `IndexReader.explainPrepared` with global `Corpus.Input`.
pub fn hydrateShardHits(
    a: A,
    generation: *const Generation,
    body_reader: ?model_features.BodyReader,
    req: HydrateRequest,
    corpus_input: ?Corpus.Input,
    cancelled: ?*const std.atomic.Value(bool),
) !HydrateResult {
    if (req.work_units == 0) return error.InvalidQueryBudget;
    var scope = execution.Scope{ .cancelled = cancelled, .max_work = req.work_units, .local_only = true };
    scope.enterWithParent(null);
    defer scope.leave();

    const schema = generation.schema();
    const native_sch = schema.native.borrow();
    if (req.source) |sf| try sf.validate();
    if (req.inner_hits.len != 0) try search_nested_hits.validateSpecs(req.inner_hits);
    const hl_mask: u64 = if (req.highlight) |hl| try validateHighlightFieldsMask(schema, hl) else 0;

    const out_arena = try a.create(std.heap.ArenaAllocator);
    errdefer a.destroy(out_arena);
    out_arena.* = .init(a);
    errdefer out_arena.deinit();
    const oa = out_arena.allocator();

    const items = try oa.alloc(HydrateItem, req.targets.len);
    for (items) |*it| it.* = .{};
    if (req.targets.len == 0) {
        return .{
            .allocator = a,
            .arena = out_arena,
            .items = items,
            .work_used = scope.work.load(.monotonic),
            .matched_highlight_mask = hl_mask,
        };
    }

    // 1. Resolve highlight field IDs (`explicit` present on this kind's schema, or auto `offsets && isUserStored`).
    var hl_fids: std.ArrayList(u16) = .empty;
    defer hl_fids.deinit(a);
    if (req.highlight) |hl| {
        if (hl.fields.len != 0) {
            try hl_fids.ensureTotalCapacity(a, hl.fields.len);
            for (hl.fields) |fname| {
                const fid = native_sch.fieldByName(fname) orelse continue;
                if (fid >= schema.user_fields) continue;
                hl_fids.appendAssumeCapacity(fid);
            }
        } else {
            for (0..schema.user_fields) |i| {
                const fid: u16 = @intCast(i);
                const def = native_sch.field(fid);
                if (def.offsets and schema.isUserStored(fid)) try hl_fids.append(a, fid);
            }
        }
    }

    var scratch = std.heap.ArenaAllocator.init(a);
    defer scratch.deinit();
    const want_source = req.source != null and req.source.?.enabled;

    // Fast streaming path when ONLY `_source` (or liveness/TTL verification) is requested (zero `native().locate`).
    // Sort targets by key and reuse one block-cached `Entities.Scan` (`ZS-453`) to avoid redundant LZ4 block decodes.
    if (hl_fids.items.len == 0 and !req.explain and req.inner_hits.len == 0) {
        if (want_source or req.tolerate_missing_and_ttl) {
            var stack_order: [64]usize = undefined;
            const order: []usize = if (req.targets.len <= stack_order.len)
                stack_order[0..req.targets.len]
            else
                try a.alloc(usize, req.targets.len);
            defer if (req.targets.len > stack_order.len) a.free(order);
            for (order, 0..) |*slot, i| slot.* = i;
            if (order.len > 1) {
                std.mem.sort(usize, order, req.targets, struct {
                    fn less(tgts: []const HydrateTarget, x: usize, y: usize) bool {
                        return std.mem.lessThan(u8, tgts[x].key, tgts[y].key);
                    }
                }.less);
            }
            var ent_scan = @import("../read/entities.zig").Entities.Scan{
                .keys = @import("../read/run_map.zig").RunMap.Search.init(generation.entities().keys),
                .address = .{ .allocator = a },
            };
            defer ent_scan.deinit();

            for (order) |ti| {
                const tgt = req.targets[ti];
                const item = &items[ti];
                defer _ = scratch.reset(.retain_capacity);
                try execution.charge(1 + tgt.key.len);
                const entity_key = ids.EntityKey{ .kind = schema.kind, .key = tgt.key };
                const anchor_opt = try ent_scan.anchor(entity_key);
                if (anchor_opt == null) {
                    if (req.tolerate_missing_and_ttl) continue;
                    return error.StaleSnapshot;
                }
                const anchor = anchor_opt.?;
                if (!anchor.metadata.present or (req.tolerate_missing_and_ttl and req.eval_ms != null and anchor.isExpiredAt(req.eval_ms.?))) {
                    if (req.tolerate_missing_and_ttl) continue;
                    return error.StaleSnapshot;
                }
                item.present = true;
                if (!want_source) continue;
                const sf = req.source.?;
                const ref = anchor.bodyRef();
                if (ref.isEmpty()) {
                    item.source_json = try formatCanonicalSourceJson(oa, schema, &.{}, &.{}, sf);
                } else {
                    const br = body_reader orelse return error.MissingNativeMapping;
                    const raw_bytes = try br.read_fn(br.ctx, a, ref);
                    defer a.free(raw_bytes);
                    try execution.charge(1 + raw_bytes.len);
                    const decoded = try shard_codec.decodeCanonicalEntityBorrowed(scratch.allocator(), raw_bytes);
                    item.source_json = try formatCanonicalSourceJson(oa, schema, decoded.fields, decoded.references, sf);
                }
            }
        }
        return .{
            .allocator = a,
            .arena = out_arena,
            .items = items,
            .work_used = scope.work.load(.monotonic),
            .matched_highlight_mask = hl_mask,
        };
    }

    // 2. Prepare query / `inner_hits` specs once, then group targets by native `Part`.
    var plan_arena = std.heap.ArenaAllocator.init(a);
    defer plan_arena.deinit();
    const pa = plan_arena.allocator();

    const need_core_query = hl_fids.items.len != 0 or req.explain;
    const prepared_inner_specs = try prepareInnerHitSpecs(pa, schema, req.inner_hits);

    const lowered = if (need_core_query)
        try predicate.lowerWith(pa, schema, req.query, req.similarities)
    else
        @import("wimble_kernel").query.model.Query{ .root = .match_all };
    const prepared_corpus: ?*Corpus.PreparedCorpus = if (need_core_query and corpus_input != null)
        try Corpus.PreparedCorpus.create(a, schema.native, corpus_input.?)
    else
        null;
    defer if (prepared_corpus) |pc| pc.destroy();

    const TargetLoc = struct {
        target_idx: usize,
        address: explanation.Address,
        score: f32,
    };
    const PartGroup = struct {
        part: *const Part,
        locs: std.ArrayList(TargetLoc) = .empty,
    };

    var groups: std.ArrayList(PartGroup) = .empty;
    var group_map: std.AutoHashMapUnmanaged(*const Part, usize) = .empty;
    for (req.targets, 0..) |tgt, ti| {
        try execution.charge(1 + tgt.key.len);
        const loc = (try generation.native().locate(a, .{ .kind = schema.kind, .key = tgt.key })) orelse {
            if (req.tolerate_missing_and_ttl) continue;
            return error.StaleSnapshot;
        };
        const gop = try group_map.getOrPut(pa, loc.part);
        if (!gop.found_existing) {
            gop.value_ptr.* = groups.items.len;
            try groups.append(pa, .{ .part = loc.part });
        }
        try groups.items[gop.value_ptr.*].locs.append(pa, .{
            .target_idx = ti,
            .address = .{ .segment_ord = loc.address.segment, .doc_id = loc.address.doc },
            .score = tgt.score,
        });
    }

    // Single-SSOT body sharing (`ZS-301`): decode `BREBDY01` at most ONCE
    // per winning hit inside the `PartGroup` loop (O(1 doc) peak RAM) and feed the
    // exact canonical values into `_source`, `highlightPreparedWithValues`, and `inner_hits`.
    const need_body_for_hl = blk_nb: {
        for (hl_fids.items) |fid| {
            if (!native_sch.field(fid).stored) break :blk_nb true;
        }
        break :blk_nb false;
    };
    // Only load `BREBDY01` eagerly when `_source` or unstored `highlight` needs it.
    // `inner_hits` reads Core's already-stored `.json` column when `source: false`
    // (0 `BREBDY01` I/O) and lazily falls back to `BREBDY01` only if `!stored` AND matches exist.
    const need_body = want_source or need_body_for_hl;

    for (groups.items) |group| {
        const reader = group.part.snapshot.reader();
        var prepared_q_opt: ?@import("wimble_kernel").index.read.reader.PreparedQuery = if (need_core_query)
            try reader.prepareWith(a, lowered, .{ .corpus = prepared_corpus })
        else
            null;
        defer if (prepared_q_opt) |*pq| pq.deinit();

        for (group.locs.items) |loc| {
            defer _ = scratch.reset(.retain_capacity);
            try execution.charge(1);
            const tgt = req.targets[loc.target_idx];

            var decoded_fields: []const effect.FieldRow = &.{};
            var decoded_refs: []const effect.ReferenceRow = &.{};
            var raw_bytes_owned: ?[]u8 = null;
            defer if (raw_bytes_owned) |rb| a.free(rb);
            if (need_body) {
                const entity_key = ids.EntityKey{ .kind = schema.kind, .key = tgt.key };
                const anchor_opt = try generation.entities().anchor(scratch.allocator(), entity_key);
                if (anchor_opt == null) {
                    if (req.tolerate_missing_and_ttl) continue;
                    return error.StaleSnapshot;
                }
                const anchor = anchor_opt.?;
                if (!anchor.metadata.present or (req.tolerate_missing_and_ttl and req.eval_ms != null and anchor.isExpiredAt(req.eval_ms.?))) {
                    if (req.tolerate_missing_and_ttl) continue;
                    return error.StaleSnapshot;
                }
                const ref = anchor.bodyRef();
                if (!ref.isEmpty()) {
                    const br = body_reader orelse return error.MissingNativeMapping;
                    const raw_bytes = try br.read_fn(br.ctx, a, ref);
                    raw_bytes_owned = raw_bytes;
                    try execution.charge(1 + raw_bytes.len);
                    const decoded = try shard_codec.decodeCanonicalEntityBorrowed(scratch.allocator(), raw_bytes);
                    decoded_fields = decoded.fields;
                    decoded_refs = decoded.references;
                }
                items[loc.target_idx].present = true;
                if (want_source) {
                    items[loc.target_idx].source_json = try formatCanonicalSourceJson(oa, schema, decoded_fields, decoded_refs, req.source.?);
                }
            } else {
                if (req.tolerate_missing_and_ttl) {
                    const entity_key = ids.EntityKey{ .kind = schema.kind, .key = tgt.key };
                    const anchor_opt = try generation.entities().anchor(scratch.allocator(), entity_key);
                    if (anchor_opt == null) continue;
                    const anchor = anchor_opt.?;
                    if (!anchor.metadata.present or (req.eval_ms != null and anchor.isExpiredAt(req.eval_ms.?))) continue;
                }
                items[loc.target_idx].present = true;
            }

            if (hl_fids.items.len != 0) {
                const prepared_q = &prepared_q_opt.?;
                const hl = req.highlight.?;
                const rem_work = @max(@as(usize, 1), scope.max_work -| scope.work.load(.monotonic));
                const opts = snippet_mod.Options{
                    .max_bytes = 4 * 1024 * 1024,
                    .max_work = rem_work,
                    .max_passages = hl.max_passages,
                    .passage_chars = hl.passage_chars,
                    .passage_mode = switch (hl.passage_mode) {
                        .window => .window,
                        .sentence => .sentence,
                        .unicode_sentence => .unicode_sentence,
                    },
                    .passage_scorer = switch (hl.passage_scorer) {
                        .match_count => .match_count,
                        .bm25 => .bm25,
                    },
                };
                var field_hls: std.ArrayList(inspect.FieldHighlight) = .empty;
                for (hl_fids.items) |fid| {
                    const def = native_sch.field(fid);
                    var hres = if (def.stored)
                        try reader.highlightPrepared(a, prepared_q, loc.address, fid, opts)
                    else blk_ext: {
                        var ext_vals: []const []const u8 = &.{};
                        for (decoded_fields) |row| {
                            if (std.mem.eql(u8, row.name, def.name)) {
                                ext_vals = row.values;
                                break;
                            }
                        }
                        break :blk_ext try reader.highlightPreparedWithValues(a, prepared_q, loc.address, fid, ext_vals, opts);
                    };
                    defer hres.deinit();
                    if (hres.passages.len == 0) continue;
                    const take = @min(hres.passages.len, @as(usize, inspect.max_highlight_passages));
                    const passages = try oa.alloc(inspect.HighlightPassage, take);
                    for (hres.passages[0..take], passages) |p, *dst| {
                        dst.* = .{
                            .start = p.start,
                            .end = p.end,
                            .matches = std.math.cast(u32, p.matches) orelse std.math.maxInt(u32),
                            .score = if (std.math.isFinite(p.score)) p.score else 0,
                            .html = try oa.dupe(u8, p.html),
                        };
                    }
                    try field_hls.append(oa, .{
                        .field = try oa.dupe(u8, def.name),
                        .passages = passages,
                    });
                }
                items[loc.target_idx].highlights = field_hls.items;
            }
            if (req.explain) {
                const prepared_q = &prepared_q_opt.?;
                var etree = try reader.explainPrepared(a, prepared_q, loc.address, .{
                    .max_bytes = 4 * 1024 * 1024,
                    .max_nodes = inspect.max_explain_nodes - 1,
                });
                defer etree.deinit();
                items[loc.target_idx].explanation = try flattenExplanationTree(
                    oa,
                    etree.root,
                    if (req.external_score_label != null) loc.score else null,
                    req.external_score_label,
                );
            }
            if (prepared_inner_specs.len != 0) {
                items[loc.target_idx].inner_hits = try evaluateInnerHitsForHit(
                    a,
                    scratch.allocator(),
                    oa,
                    generation,
                    body_reader,
                    .{ .kind = schema.kind, .key = tgt.key },
                    reader,
                    native_sch,
                    loc.address,
                    decoded_fields,
                    prepared_inner_specs,
                );
            }
        }
    }

    return .{
        .allocator = a,
        .arena = out_arena,
        .items = items,
        .work_used = scope.work.load(.monotonic),
        .matched_highlight_mask = hl_mask,
    };
}

test "formatCanonicalSourceJson encodes all field types, multi_valued, binary, references, and filters" {
    const a = std.testing.allocator;
    const envs = @import("../../runtime/environment.zig");
    const env = try envs.Environment.create(a, std.testing.io, null);
    defer env.destroy() catch unreachable;

    var ms = core_schema.Schema.init(a);
    defer ms.deinit();
    _ = try ms.addField(.{ .name = "title", .type = .text, .stored = true, .offsets = true });
    _ = try ms.addField(.{ .name = "tags", .type = .string, .multi_valued = true });
    _ = try ms.addField(.{ .name = "views", .type = .u64 });
    _ = try ms.addField(.{ .name = "active", .type = .boolean });
    _ = try ms.addField(.{ .name = "meta", .type = .json });
    _ = try ms.addField(.{ .name = "raw", .type = .binary, .indexed = false });
    _ = try ms.addField(.{ .name = "emb", .type = .vector, .dimensions = 2, .stored = true });
    _ = try ms.addField(.{ .name = "secret_note", .type = .text, .stored = false, .offsets = true });

    const sch = try Schema.create(env, "article", &ms, &.{.{ .name = "author", .target_kind = "user" }});
    defer sch.release();
    // Mechanical Single-SSOT guard (`ZS-301`): EVERY user field except non-analyzed `.json`
    // MUST strip Core `.store` (`native.stored == false`), including `offsets = true` `.text`
    // and `.vector`, while `isUserStored` preserves original caller `.stored` intent!
    try std.testing.expect(!sch.native.borrow().field(0).stored); // title (text, offsets=true)
    try std.testing.expect(sch.native.borrow().field(0).offsets);
    try std.testing.expect(sch.isUserStored(0));
    try std.testing.expect(!sch.native.borrow().field(1).stored); // tags (string)
    try std.testing.expect(!sch.native.borrow().field(2).stored); // views (u64)
    try std.testing.expect(!sch.native.borrow().field(3).stored); // active (boolean)
    try std.testing.expect(sch.native.borrow().field(4).stored); // meta (non-analyzed json kept!)
    try std.testing.expect(!sch.native.borrow().field(5).stored); // raw (binary)
    try std.testing.expect(!sch.native.borrow().field(6).stored); // emb (vector — no JSON stringify!)
    try std.testing.expect(!sch.native.borrow().field(7).stored); // secret_note (stored=false)
    try std.testing.expect(!sch.isUserStored(7));

    var packed_emb: [12]u8 = undefined;
    @memcpy(packed_emb[0..4], &core_doc.packed_dense_f32_magic);
    std.mem.writeInt(u32, packed_emb[4..8], @bitCast(@as(f32, 0.5)), .little);
    std.mem.writeInt(u32, packed_emb[8..12], @bitCast(@as(f32, -1.25)), .little);

    const fields = [_]effect.FieldRow{
        .{ .name = "active", .type_tag = "boolean", .values = &.{"true"} },
        .{ .name = "emb", .type_tag = "vector", .values = &.{&packed_emb} },
        .{ .name = "meta", .type_tag = "json", .values = &.{"{\"nested\":1}"} },
        .{ .name = "raw", .type_tag = "binary", .values = &.{"hi!"} },
        .{ .name = "tags", .type_tag = "string", .values = &.{ "zig", "search" } },
        .{ .name = "title", .type_tag = "text", .values = &.{"Hello \"Zig\"\nWorld"} },
        .{ .name = "views", .type_tag = "u64", .values = &.{"42"} },
    };
    const refs = [_]effect.ReferenceRow{
        .{ .name = "author", .targets = &.{.{ .kind = "user", .key = "u1" }} },
    };

    // 1. Full source with references
    const full = (try formatCanonicalSourceJson(a, sch, &fields, &refs, .{})).?;
    defer a.free(full);
    var parsed = try std.json.parseFromSlice(std.json.Value, a, full, .{});
    defer parsed.deinit();
    const fobj = parsed.value.object.get("fields").?.object;
    try std.testing.expectEqualStrings("Hello \"Zig\"\nWorld", fobj.get("title").?.string);
    try std.testing.expectEqual(@as(i64, 42), fobj.get("views").?.integer);
    try std.testing.expectEqual(true, fobj.get("active").?.bool);
    try std.testing.expectEqual(@as(i64, 1), fobj.get("meta").?.object.get("nested").?.integer);
    try std.testing.expectEqualStrings("aGkh", fobj.get("raw").?.string);
    try std.testing.expectEqual(@as(usize, 2), fobj.get("emb").?.array.items.len);
    try std.testing.expectApproxEqAbs(@as(f64, 0.5), fobj.get("emb").?.array.items[0].float, 1e-6);
    try std.testing.expectApproxEqAbs(@as(f64, -1.25), fobj.get("emb").?.array.items[1].float, 1e-6);
    try std.testing.expectEqual(@as(usize, 2), fobj.get("tags").?.array.items.len);
    const robj = parsed.value.object.get("references").?.object;
    try std.testing.expectEqualStrings("u1", robj.get("author").?.array.items[0].object.get("key").?.string);

    // 2. Filtered source (includes + excludes + no references)
    const filtered = (try formatCanonicalSourceJson(a, sch, &fields, &refs, .{
        .includes = &.{ "title", "views", "tags" },
        .excludes = &.{"tags"},
        .include_references = false,
    })).?;
    defer a.free(filtered);
    var parsed2 = try std.json.parseFromSlice(std.json.Value, a, filtered, .{});
    defer parsed2.deinit();
    const fobj2 = parsed2.value.object.get("fields").?.object;
    try std.testing.expectEqual(@as(usize, 2), fobj2.count());
    try std.testing.expect(fobj2.get("title") != null);
    try std.testing.expect(fobj2.get("views") != null);
    try std.testing.expect(fobj2.get("tags") == null);
    try std.testing.expect(parsed2.value.object.get("references") == null);

    // 3. Disabled returns null
    try std.testing.expect((try formatCanonicalSourceJson(a, sch, &fields, &refs, .{ .enabled = false })) == null);

    // 4. Highlight plan schema validation
    try std.testing.expectEqual(fullHighlightMask(1), try validateHighlightFieldsMask(sch, .{ .fields = &.{"title"} }));
    try std.testing.expectError(error.FieldNotStored, validateHighlightFieldsMask(sch, .{ .fields = &.{"secret_note"} }));
    try std.testing.expectError(error.OffsetsNotIndexed, validateHighlightFieldsMask(sch, .{ .fields = &.{"tags"} }));
    try std.testing.expectEqual(@as(u64, 0), try validateHighlightFieldsMask(sch, .{ .fields = &.{"missing"} }));

    // 5. Flatten explanation tree (bare & wrapped)
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const leaf = explanation.Node{ .matched = true, .value = 1.25, .description = "idf(docFreq=2, docCount=10)", .relation = .factor };
    const root = explanation.Node{ .matched = true, .value = 2.5, .description = "bm25(title:zig)", .relation = .root, .details = &.{leaf} };
    const bare = try flattenExplanationTree(arena.allocator(), root, null, null);
    try std.testing.expectEqual(@as(usize, 2), bare.nodes.len);
    try std.testing.expectApproxEqAbs(@as(f32, 2.5), bare.nodes[bare.root].value, 1e-6);

    const wrapped = try flattenExplanationTree(arena.allocator(), root, 7.75, "candidate_window fusion/rerank");
    try std.testing.expectEqual(@as(usize, 3), wrapped.nodes.len);
    try std.testing.expectApproxEqAbs(@as(f32, 7.75), wrapped.nodes[wrapped.root].value, 1e-6);
    try std.testing.expectEqual(inspect.ExplainRelation.child, wrapped.nodes[1].relation);
}

test "ZS-473: appendJsonValueLossless handles extreme finite f64 without bufPrint overflow" {
    const a = std.testing.allocator;
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(a);

    try appendJsonValueLossless(&out, a, .{ .float = 1.7976931348623157e308 }, null);
    try out.append(a, ',');
    try appendJsonValueLossless(&out, a, .{ .float = -1.0e308 }, null);
    try out.append(a, ',');
    try appendJsonValueLossless(&out, a, .{ .float = 1.0e-308 }, null);
    try out.append(a, ',');
    try appendJsonValueLossless(&out, a, .{ .float = std.math.nan(f64) }, null);

    var wrapped: std.ArrayList(u8) = .empty;
    defer wrapped.deinit(a);
    try wrapped.append(a, '[');
    try wrapped.appendSlice(a, out.items);
    try wrapped.append(a, ']');

    var parsed = try std.json.parseFromSlice(std.json.Value, a, wrapped.items, .{});
    defer parsed.deinit();
    const arr = parsed.value.array.items;
    try std.testing.expectEqual(@as(usize, 4), arr.len);
    try std.testing.expect(arr[0].float > 1.0e307);
    try std.testing.expect(arr[1].float < -9.0e307);
    try std.testing.expect(arr[2].float > 0.0 and arr[2].float < 1.0e-307);
    try std.testing.expect(arr[3] == .null);
}
