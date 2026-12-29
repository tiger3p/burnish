//! Distributed HLC Aggregation Tree Executor (Wimble Core 100% Distributed).
//!
//! Single Responsibility (`DESIGN-QUERY-DSL §2.5 & §5`):
//! - Shard execution (`executeShardAggTree`): executes Wimble Core partial
//!   collection or 2-pass `composite` discovery across every `Part` in a pinned
//!   `*Generation`, honoring `analytics.predicates`, `allowed_keys`, `membership_sets`,
//!   `slot_table`, TTL expiration, and translating shard-local `top_hits` `(seg, doc)`
//!   into portable `(kind, key, score, sort, fields)`.
//! - Coordinator orchestration (`executeAggTree`): fans out depth-by-depth `composite`
//!   discovery + parallel `.collect` across local and remote shards (`op = 14`),
//!   recursively merges all 12 Core partial states, runs `histogram.Plan.enumerate()`,
//!   `metric_order`, and `Pipeline.Prepared.run()` ONCE globally, and batch-hydrates
//!   any requested `top_hits` `_source` via `op = 9` (0 `BodyStore` I/O on `work_exec`).
const std = @import("std");
const A = std.mem.Allocator;
const hlc = @import("../journal/hlc.zig");
const Generation = @import("../read/generation.zig").Generation;
const Schema = @import("../source/schema.zig").Schema;
const Part = @import("../native/part.zig").Part;
const analyzed = @import("../query/analyzed.zig");
const filters_mod = @import("../query/filters.zig");
const predicate = @import("../query/predicate.zig");
const value_plan = @import("../query/value_plan.zig");
const similarity = @import("../query/similarity.zig");
const slot_columns = @import("../query/slot_columns.zig");
const fragment = @import("../query/fragment.zig");
const membership_mod = @import("../query/membership.zig");
const executor = @import("../../runtime/executor.zig");
const corpus_mod = @import("hlc_query_corpus.zig");
const stats_mod = @import("hlc_query_stats.zig");
const qt = @import("hlc_query_types.zig");
const agg_wire = @import("agg_tree_wire.zig");

const Corpus = @import("wimble_kernel").query.corpus;
const Core = @import("wimble_kernel").query.frame.api;
const membership_core = @import("wimble_kernel").query.membership;
const IndexReader = @import("wimble_kernel").index.read.reader.IndexReader;
const execution = @import("wimble_kernel").runtime.execution;
const core_schema = @import("wimble_kernel").model.schema;
const core_json_nested = @import("wimble_kernel").json.nested;
const core_search = @import("wimble_kernel").query.model;
const core_tree = @import("wimble_kernel").aggregation.tree;
const core_partial = @import("wimble_kernel").aggregation.partial;
const core_model = @import("wimble_kernel").aggregation.model;
const core_stats = @import("wimble_kernel").aggregation.numeric;
const core_card = @import("wimble_kernel").aggregation.cardinality;
const core_pct = @import("wimble_kernel").aggregation.percentiles;
const core_td = @import("wimble_kernel").aggregation.tdigest;
const core_hist = @import("wimble_kernel").aggregation.histogram;
const core_ranges = @import("wimble_kernel").aggregation.ranges;
const core_tuples = @import("wimble_kernel").aggregation.tuple;
const core_pipe = @import("wimble_kernel").aggregation.pipeline;
const core_top = @import("wimble_kernel").aggregation.top_hits;
const core_facet = @import("wimble_kernel").aggregation.facet_path;
const core_script = @import("wimble_kernel").script.bindings;
const core_prog = @import("wimble_kernel").script.program;
const core_vb = @import("wimble_kernel").query.prepare.value_binding;
const core_float = @import("wimble_kernel").values.float;
const core_typed = @import("wimble_kernel").values.typed;
const core_hll = @import("wimble_kernel").hll;
const selection_mod = @import("wimble_kernel").values.selection;

const logical = @import("../../protocol/search/query.zig");
const search_values = @import("../../protocol/search/values.zig");
const search_agg_tree = @import("../../protocol/search/agg_tree.zig");
const search_inspect = @import("../../protocol/search/inspect.zig");

pub const HydrateSourcesFn = *const fn (
    a: A,
    env: qt.ExecutionEnv,
    read_ts: hlc.Timestamp,
    hits: []qt.SearchHit,
    source: search_inspect.SourceFilter,
) anyerror!void;

pub const FinalizedAggTree = struct {
    allocator: A,
    arena: *std.heap.ArenaAllocator,
    nodes: []const search_agg_tree.ResultNode,

    pub fn deinit(self: *FinalizedAggTree) void {
        self.arena.deinit();
        self.allocator.destroy(self.arena);
        self.* = undefined;
    }
};

// ---------------------------------------------------------------------------
// Protocol -> Core Lowering (Per-Kind Schema)
// ---------------------------------------------------------------------------

const LoweredNodeMeta = struct {
    req: *const search_agg_tree.Request = undefined,
    core_idx: ?usize = null,
    kind: core_schema.FieldType = .u64,
    sorts: []const core_search.SortSpec = &.{},
    sort_types: []const core_schema.FieldType = &.{},
    /// Maps each protocol `TopHits.sorts` slot to its lowered Core sort index, or `null` if missing on this schema.
    sort_map: []const ?usize = &.{},
    proj_names: []const []const u8 = &.{},
    proj_types: []const core_schema.FieldType = &.{},
    children: []const LoweredNodeMeta = &.{},
};

const ResolvedField = struct {
    fid: u16,
    json: ?core_vb.JsonBinding,
    spatial: ?core_vb.SpatialBinding,
    ft: core_schema.FieldType,
};

/// Resolve a field source against `schema`. Returns `null` when the user field is
/// absent from `schema`, and `error.UnknownField` when targeting an internal system field.
fn resolveFieldSourceOpt(schema: *const Schema, src: search_agg_tree.FieldSource) !?ResolvedField {
    const ns = schema.native.borrow();
    const fid = ns.fieldByName(src.field) orelse return null;
    if (fid >= schema.user_fields) return error.UnknownField;
    const jp = agg_wire.coreJsonBinding(src.json);
    const sp = agg_wire.coreSpatialBinding(src.spatial);
    const fdef = try core_vb.field(ns, fid, jp, sp);
    return .{ .fid = fid, .json = jp, .spatial = sp, .ft = fdef.type };
}

fn lowerScriptFields(a: A, schema: *const Schema, inputs: []const search_agg_tree.ScriptField, allow_missing: bool) !?[]const core_script.Field {
    const out = try a.alloc(core_script.Field, inputs.len);
    for (inputs, out) |inp, *dst| {
        const rf = (try resolveFieldSourceOpt(schema, inp.source)) orelse {
            if (allow_missing) return null;
            return error.UnknownField;
        };
        dst.* = .{
            .field = rf.fid,
            .selector = agg_wire.coreSelector(inp.selector),
            .json = rf.json,
            .spatial = rf.spatial,
        };
    }
    return out;
}

fn lowerTupleSources(a: A, schema: *const Schema, sources: []const search_agg_tree.TupleSource, zones: *agg_wire.ZoneCache, allow_missing: bool) !?[]const core_tuples.Source {
    const out = try a.alloc(core_tuples.Source, sources.len);
    for (sources, out) |src, *dst| {
        const rf = (try resolveFieldSourceOpt(schema, src.source)) orelse {
            if (allow_missing) return null;
            return error.UnknownField;
        };
        dst.* = .{
            .field = rf.fid,
            .json = rf.json,
            .spatial = rf.spatial,
            .desc = src.desc,
            .missing_bucket = src.missing_bucket,
            .missing_first = src.missing_first,
            .transform = if (src.histogram) |iv| .{ .histogram = try agg_wire.coreHistogramIntervalForField(rf.ft, iv, zones) } else .terms,
        };
    }
    return out;
}

const LoweredRequests = struct {
    reqs: []const core_model.Request = &.{},
    metas: []const LoweredNodeMeta = &.{},
    has_missing_root: bool = false,
};

fn lowerRequestsForSchema(
    a: A,
    schema: *const Schema,
    similarities: []const similarity.Entry,
    reqs: []const search_agg_tree.Request,
    zones: *agg_wire.ZoneCache,
    allow_missing_fields: bool,
    validation_only: bool,
) anyerror!LoweredRequests {
    var core_list: std.ArrayList(core_model.Request) = .empty;
    const metas = try a.alloc(LoweredNodeMeta, reqs.len);
    const ns = schema.native.borrow();
    var has_missing = false;

    for (reqs, metas) |*req, *meta| {
        meta.* = .{ .req = req };
        var field_id: u16 = 0;
        var json_b: ?core_vb.JsonBinding = null;
        var spatial_b: ?core_vb.SpatialBinding = null;
        var missing_node = false;

        const kind_opt: ?@FieldType(core_model.Request, "kind") = switch (req.kind) {
            .stats => |st| blk: {
                if (st.script) |sc| {
                    meta.kind = .f64;
                    const sc_in = (try lowerScriptFields(a, schema, sc.inputs, allow_missing_fields)) orelse {
                        missing_node = true;
                        break :blk null;
                    };
                    break :blk .{ .stats = .{
                        .extended = st.extended,
                        .script = .{
                            .inputs = sc_in,
                            .program = try agg_wire.coreScriptProgram(a, sc.program),
                        },
                    } };
                }
                const rf = (try resolveFieldSourceOpt(schema, st.source.?)) orelse {
                    if (!allow_missing_fields) return error.UnknownField;
                    missing_node = true;
                    break :blk null;
                };
                field_id = rf.fid;
                json_b = rf.json;
                spatial_b = rf.spatial;
                meta.kind = rf.ft;
                break :blk .{ .stats = .{ .extended = st.extended } };
            },
            .scripted_metric => |sm| blk: {
                meta.kind = .f64;
                const sc_in = (try lowerScriptFields(a, schema, sm.inputs, allow_missing_fields)) orelse {
                    missing_node = true;
                    break :blk null;
                };
                const map_p = try a.alloc(core_script.Program, sm.map.len);
                for (sm.map, map_p) |p, *mp| mp.* = try agg_wire.coreScriptProgram(a, p);
                const red_p = try a.alloc(core_script.Program, sm.reduce.len);
                for (sm.reduce, red_p) |p, *rp| rp.* = try agg_wire.coreScriptProgram(a, p);
                break :blk .{ .scripted_metric = .{
                    .inputs = sc_in,
                    .initial = sm.initial,
                    .map = map_p,
                    .reduce = red_p,
                    .finalize = try agg_wire.coreScriptProgram(a, sm.finalize),
                    .mergeable = true,
                } };
            },
            .cardinality => |c| blk: {
                const rf = (try resolveFieldSourceOpt(schema, c.source)) orelse {
                    if (!allow_missing_fields) return error.UnknownField;
                    missing_node = true;
                    break :blk null;
                };
                field_id = rf.fid;
                json_b = rf.json;
                spatial_b = rf.spatial;
                meta.kind = rf.ft;
                break :blk .{ .cardinality = .{
                    .max_values = c.max_values,
                    .missing_bucket = c.missing_bucket,
                    .mode = if (c.mode == .exact) .exact else .hll,
                    .precision = @intCast(c.precision),
                } };
            },
            .percentiles => |p| blk: {
                const rf = (try resolveFieldSourceOpt(schema, p.source)) orelse {
                    if (!allow_missing_fields) return error.UnknownField;
                    missing_node = true;
                    break :blk null;
                };
                field_id = rf.fid;
                json_b = rf.json;
                spatial_b = rf.spatial;
                meta.kind = rf.ft;
                break :blk .{ .percentiles = .{
                    .percents = p.percents,
                    .max_values = p.max_values,
                    .mode = if (p.mode == .exact) .exact else .tdigest,
                    .compression = p.compression,
                } };
            },
            .top_hits => |th| blk: {
                var sorts_list: std.ArrayList(core_search.SortSpec) = .empty;
                var sort_types_list: std.ArrayList(core_schema.FieldType) = .empty;
                const sort_map = try a.alloc(?usize, th.sorts.len);
                for (th.sorts, sort_map) |s, *sm_dst| {
                    if (s.kind == .score) {
                        sm_dst.* = sorts_list.items.len;
                        try sorts_list.append(a, .{ .kind = .score, .desc = s.desc, .missing_first = s.missing_first });
                        try sort_types_list.append(a, .f32);
                    } else {
                        const rf = (try resolveFieldSourceOpt(schema, s.source.?)) orelse {
                            if (!allow_missing_fields) return error.UnknownField;
                            sm_dst.* = null;
                            continue;
                        };
                        const sk: @FieldType(core_search.SortSpec, "kind") = switch (s.kind) {
                            .numeric => .numeric,
                            .string => .string,
                            .auto => if (rf.ft.isNumeric()) .numeric else .string,
                            .score => unreachable,
                        };
                        sm_dst.* = sorts_list.items.len;
                        try sorts_list.append(a, .{
                            .field = rf.fid,
                            .kind = sk,
                            .desc = s.desc,
                            .missing_first = s.missing_first,
                            .selector = agg_wire.coreSelector(s.selector),
                            .json = rf.json,
                            .spatial = rf.spatial,
                        });
                        try sort_types_list.append(a, rf.ft);
                    }
                }
                var projs_list: std.ArrayList(core_model.TopHits.Projection) = .empty;
                var pnames_list: std.ArrayList([]const u8) = .empty;
                var ptypes_list: std.ArrayList(core_schema.FieldType) = .empty;
                if (th.fields.len > 64) return error.InvalidQuery;
                for (th.fields) |f| {
                    const rf = (try resolveFieldSourceOpt(schema, f)) orelse {
                        if (!allow_missing_fields) return error.UnknownField;
                        continue;
                    };
                    const raw_def = ns.field(rf.fid);
                    const needs_stored = (rf.json == null and rf.spatial == null and !rf.ft.isNumeric() and
                        rf.ft != .binary and rf.ft != .json and (!raw_def.fast or (rf.ft != .text and rf.ft != .string)));
                    if (needs_stored) {
                        // Product stores non-fast user fields in `BodyStore` (`ZS-301`) while stripping
                        // Core's `def.stored = false`. Validate user-declared stored status here and
                        // defer projection to the coordinator's single `op = 9` hydration wave!
                        if (!schema.isUserStored(rf.fid)) return error.InvalidQuery;
                        continue;
                    }
                    try projs_list.append(a, .{ .field = rf.fid, .json = rf.json, .spatial = rf.spatial, .stored = false });
                    try pnames_list.append(a, f.field);
                    try ptypes_list.append(a, rf.ft);
                }
                meta.sorts = sorts_list.items;
                meta.sort_types = sort_types_list.items;
                meta.sort_map = sort_map;
                meta.proj_names = pnames_list.items;
                meta.proj_types = ptypes_list.items;
                // Keep from=0, size=offset+size on shard so global coordinator merge slices offset accurately.
                const shard_cap = std.math.add(usize, th.offset, th.size) catch return error.QueryTooComplex;
                break :blk .{ .top_hits = .{
                    .sorts = sorts_list.items,
                    .projections = projs_list.items,
                    .size = shard_cap,
                    .from = 0,
                } };
            },
            .terms => |t| blk: {
                const rf = (try resolveFieldSourceOpt(schema, t.source)) orelse {
                    if (!allow_missing_fields) return error.UnknownField;
                    missing_node = true;
                    break :blk null;
                };
                field_id = rf.fid;
                json_b = rf.json;
                spatial_b = rf.spatial;
                meta.kind = rf.ft;
                break :blk .{ .terms = .{
                    .limit = t.size,
                    .order = if (t.order == .key_asc) .key_asc else .count_desc,
                    .metric_order = if (t.metric_order) |mo| lowerMetricOrder(mo) else null,
                    .shard_size = if (t.shard_size) |ss| @as(usize, ss) else null,
                } };
            },
            .facet => |f| blk: {
                const rf = (try resolveFieldSourceOpt(schema, f.source)) orelse {
                    if (!allow_missing_fields) return error.UnknownField;
                    missing_node = true;
                    break :blk null;
                };
                field_id = rf.fid;
                json_b = rf.json;
                spatial_b = rf.spatial;
                meta.kind = rf.ft;
                break :blk .{ .facet = .{
                    .root = f.root,
                    .depth = f.depth,
                    .encoding = if (f.encoding == .escaped) .escaped else .raw,
                    .terms = .{
                        .limit = f.size,
                        .order = if (f.order == .key_asc) .key_asc else .count_desc,
                        .metric_order = if (f.metric_order) |mo| lowerMetricOrder(mo) else null,
                    },
                } };
            },
            .multi_terms => |mt| blk: {
                const srcs = (try lowerTupleSources(a, schema, mt.sources, zones, allow_missing_fields)) orelse {
                    missing_node = true;
                    break :blk null;
                };
                break :blk .{ .multi_terms = .{
                    .sources = srcs,
                    .size = mt.size,
                    .order = if (mt.order == .key) .key else .count_desc,
                } };
            },
            .composite => |cp| blk: {
                const srcs = (try lowerTupleSources(a, schema, cp.sources, zones, allow_missing_fields)) orelse {
                    missing_node = true;
                    break :blk null;
                };
                break :blk .{ .composite = .{
                    .sources = srcs,
                    .size = cp.size,
                    .after = if (cp.after_key_hex) |hex| .{
                        .snapshot = @splat(0),
                        .scope = @splat(0),
                        .key_hex = hex,
                    } else null,
                    .order = .key,
                } };
            },
            .ranges => |rg| blk: {
                const rf = (try resolveFieldSourceOpt(schema, rg.source)) orelse {
                    if (!allow_missing_fields) return error.UnknownField;
                    missing_node = true;
                    break :blk null;
                };
                field_id = rf.fid;
                json_b = rf.json;
                spatial_b = rf.spatial;
                meta.kind = rf.ft;
                const defs = try a.alloc(core_ranges.Range, rg.ranges.len);
                for (rg.ranges, defs) |r, *d| {
                    d.* = .{
                        .from = if (r.from) |fb| try agg_wire.encodeRangeBound(rf.ft, fb) else null,
                        .to = if (r.to) |tb| try agg_wire.encodeRangeBound(rf.ft, tb) else null,
                    };
                }
                break :blk .{ .ranges = defs };
            },
            .filters => |fs| blk: {
                const defs = try a.alloc(core_model.Filter, fs.len);
                for (fs, defs) |f, *d| {
                    var lq = try analyzed.lowerQuery(a, schema, f.query);
                    if (validation_only) {
                        var dummy_exps: std.ArrayList(logical.Query) = .empty;
                        const prefs = try analyzed.collectPositionsPatterns(a, lq, &dummy_exps);
                        if (prefs.len != 0) lq = try analyzed.rewritePositionsPatterns(a, schema, lq, prefs, &.{});
                    }
                    const cq = try predicate.lowerWith(a, schema, lq, similarities);
                    d.* = .{ .name = f.name, .query = cq };
                }
                break :blk .{ .filters = defs };
            },
            .histogram => |h| blk: {
                const rf = (try resolveFieldSourceOpt(schema, h.source)) orelse {
                    if (!allow_missing_fields) return error.UnknownField;
                    missing_node = true;
                    break :blk null;
                };
                field_id = rf.fid;
                json_b = rf.json;
                spatial_b = rf.spatial;
                meta.kind = rf.ft;
                break :blk .{ .histogram = .{
                    .interval = try agg_wire.coreHistogramIntervalForField(rf.ft, h.interval, zones),
                    .min_doc_count = h.min_doc_count,
                    .max_buckets = h.max_buckets,
                    .hard_bounds = if (h.hard_bounds) |hb| .{
                        .min = try agg_wire.encodeRangeBound(rf.ft, hb.min),
                        .max = try agg_wire.encodeRangeBound(rf.ft, hb.max),
                    } else null,
                    .extended_bounds = if (h.extended_bounds) |eb| .{
                        .min = try agg_wire.encodeRangeBound(rf.ft, eb.min),
                        .max = try agg_wire.encodeRangeBound(rf.ft, eb.max),
                    } else null,
                } };
            },
            .nested => |n| blk: {
                const fid = ns.fieldByName(n.field) orelse {
                    if (!allow_missing_fields) return error.UnknownField;
                    missing_node = true;
                    break :blk null;
                };
                if (fid >= schema.user_fields) return error.UnknownField;
                if (ns.field(fid).type != .json) return error.FieldTypeMismatch;
                field_id = fid;
                const flt: ?core_json_nested.Filter = if (n.where) |wq|
                    ((try filters_mod.lowerJsonNested(a, schema, wq)) orelse return error.UnknownField).filter
                else
                    null;
                break :blk .{ .nested = .{ .path = n.path, .filter = flt } };
            },
        };

        if (missing_node) {
            has_missing = true;
            meta.core_idx = null;
            continue;
        }

        const child_lowered: LoweredRequests = if (req.children.len != 0)
            try lowerRequestsForSchema(a, schema, similarities, req.children, zones, allow_missing_fields, validation_only)
        else
            .{};
        meta.children = child_lowered.metas;
        meta.core_idx = core_list.items.len;

        var kind_val = kind_opt.?;
        if (allow_missing_fields) {
            switch (kind_val) {
                .terms => |*t| if (t.metric_order) |mo| {
                    var found_child = false;
                    for (child_lowered.reqs) |cr| if (std.mem.eql(u8, cr.name, mo.child)) {
                        found_child = true;
                        break;
                    };
                    if (!found_child) t.metric_order = null;
                },
                .facet => |*f| if (f.terms.metric_order) |mo| {
                    var found_child = false;
                    for (child_lowered.reqs) |cr| if (std.mem.eql(u8, cr.name, mo.child)) {
                        found_child = true;
                        break;
                    };
                    if (!found_child) f.terms.metric_order = null;
                },
                else => {},
            }
        }

        // Pipelines are validated & executed ONCE on the coordinator after global merge.
        try core_list.append(a, .{
            .name = req.name,
            .field = field_id,
            .json = json_b,
            .spatial = spatial_b,
            .kind = kind_val,
            .children = child_lowered.reqs,
            .pipelines = &.{},
        });
    }
    return .{ .reqs = core_list.items, .metas = metas, .has_missing_root = has_missing };
}

fn lowerMetricOrder(mo: search_agg_tree.MetricOrder) core_model.MetricOrder {
    return .{
        .child = mo.child,
        .metric = switch (mo.metric) {
            inline else => |m| @field(@FieldType(core_model.MetricOrder, "metric"), @tagName(m)),
        },
        .percent = mo.percent,
        .direction = if (mo.desc) .desc else .asc,
    };
}

// ---------------------------------------------------------------------------
// Core PartialNode -> Portable WirePartialNode (with TopHits Key Materialization)
// ---------------------------------------------------------------------------

fn buildMissingFieldPartial(
    a: A,
    req: *const search_agg_tree.Request,
    parent_matched_docs: u64,
) anyerror!agg_wire.WirePartialNode {
    const payload: agg_wire.WirePartialPayload = switch (req.kind) {
        .stats => |st| .{ .stats = .{
            .kind = @intFromEnum(core_schema.FieldType.f64),
            .extended = st.extended,
            .matched = parent_matched_docs,
            .missing = parent_matched_docs,
            .count = 0,
            .min = null,
            .max = null,
            .unsigned_sum = 0,
            .signed_sum = 0,
            .float_sum = 0,
            .correction = 0,
            .mean = 0,
            .m2 = 0,
        } },
        .scripted_metric => .{ .scripted_metric = &.{} },
        .cardinality => |c| blk: {
            if (c.mode == .exact) {
                if (c.missing_bucket and parent_matched_docs > 0) {
                    const keys = try a.alloc([]const u8, 1);
                    keys[0] = try a.dupe(u8, &.{0});
                    break :blk .{ .cardinality = .{ .exact = keys } };
                }
                break :blk .{ .cardinality = .{ .exact = &.{} } };
            }
            if (c.missing_bucket and parent_matched_docs > 0) {
                const reg_count = try core_hll.registerCount(c.precision);
                const regs = try a.alloc(u8, reg_count);
                @memset(regs, 0);
                core_hll.addHash(regs, c.precision, std.hash.Wyhash.hash(0, &.{0}));
                break :blk .{ .cardinality = .{ .hll = .{ .precision = c.precision, .registers = regs } } };
            }
            break :blk .{ .cardinality = .{ .hll = .{ .precision = c.precision, .registers = &.{} } } };
        },
        .percentiles => |p| if (p.mode == .exact)
            .{ .percentiles = .{ .exact = .{ .kind = @intFromEnum(core_schema.FieldType.f64), .values = &.{} } } }
        else
            .{ .percentiles = .{ .tdigest = .{ .compression = p.compression, .count = 0, .minimum = null, .maximum = null, .centroids = &.{} } } },
        .top_hits => .{ .top_hits = &.{} },
        .terms, .facet, .multi_terms, .composite, .histogram => .{ .buckets = &.{} },
        .ranges => |rg| blk: {
            const wb = try a.alloc(agg_wire.WirePartialBucket, rg.ranges.len);
            for (wb, 0..) |*db, ri| {
                const kids = try a.alloc(agg_wire.WirePartialNode, req.children.len);
                for (req.children, kids) |*ch, *dc| dc.* = try buildMissingFieldPartial(a, ch, 0);
                db.* = .{ .key = .{ .range = @intCast(ri) }, .doc_count = 0, .value_count = 0, .children = kids };
            }
            break :blk .{ .buckets = wb };
        },
        .filters => |fs| blk: {
            const wb = try a.alloc(agg_wire.WirePartialBucket, fs.len);
            for (fs, wb) |f, *db| {
                const kids = try a.alloc(agg_wire.WirePartialNode, req.children.len);
                for (req.children, kids) |*ch, *dc| dc.* = try buildMissingFieldPartial(a, ch, 0);
                db.* = .{ .key = .{ .filter = try a.dupe(u8, f.name) }, .doc_count = 0, .value_count = 0, .children = kids };
            }
            break :blk .{ .buckets = wb };
        },
        .nested => blk: {
            const wb = try a.alloc(agg_wire.WirePartialBucket, 1);
            const kids = try a.alloc(agg_wire.WirePartialNode, req.children.len);
            for (req.children, kids) |*ch, *dc| dc.* = try buildMissingFieldPartial(a, ch, 0);
            wb[0] = .{ .key = .{ .filter = try a.dupe(u8, req.name) }, .doc_count = 0, .value_count = 0, .children = kids };
            break :blk .{ .buckets = wb };
        },
    };
    return .{
        .name = try a.dupe(u8, req.name),
        .matched_docs = parent_matched_docs,
        .missing_docs = parent_matched_docs,
        .payload = payload,
    };
}

fn convertPartPartialNodes(
    a: A,
    part: *const Part,
    schema: *const Schema,
    metas: []const LoweredNodeMeta,
    nodes: []const core_partial.Node,
    parent_matched_docs: u64,
) anyerror![]const agg_wire.WirePartialNode {
    const out = try a.alloc(agg_wire.WirePartialNode, metas.len);
    for (metas, out) |meta, *dst| {
        const core_idx = meta.core_idx orelse {
            dst.* = try buildMissingFieldPartial(a, meta.req, parent_matched_docs);
            continue;
        };
        if (core_idx >= nodes.len) return error.InvalidQuery;
        const node = nodes[core_idx];
        const payload: agg_wire.WirePartialPayload = switch (node.payload) {
            .stats => |st| .{ .stats = .{
                .kind = @intFromEnum(st.kind),
                .extended = st.extended,
                .matched = st.matched,
                .missing = st.missing,
                .count = st.count,
                .min = st.min,
                .max = st.max,
                .unsigned_sum = st.unsigned_sum,
                .signed_sum = st.signed_sum,
                .float_sum = st.float_sum,
                .correction = st.correction,
                .mean = st.mean,
                .m2 = st.m2,
            } },
            .scripted_metric => |sm| .{ .scripted_metric = try a.dupe(?f128, sm) },
            .cardinality => |c| switch (c) {
                .exact => |keys| blk: {
                    const cp = try a.alloc([]const u8, keys.len);
                    for (keys, cp) |k, *dk| dk.* = try a.dupe(u8, k);
                    break :blk .{ .cardinality = .{ .exact = cp } };
                },
                .hll => |sk| .{ .cardinality = .{ .hll = .{
                    .precision = @intCast(sk.precision),
                    .registers = try a.dupe(u8, sk.registers),
                } } },
            },
            .percentiles => |p| switch (p) {
                .exact => |vals| .{ .percentiles = .{ .exact = .{
                    .kind = @intFromEnum(meta.kind),
                    .values = try a.dupe(u64, vals),
                } } },
                .tdigest => |td| blk: {
                    const cs = try a.alloc(agg_wire.WireTDigestCentroid, td.centroids.len);
                    for (td.centroids, cs) |c, *dc| dc.* = .{ .mean = c.mean, .weight = c.weight };
                    break :blk .{ .percentiles = .{ .tdigest = .{
                        .compression = td.compression,
                        .count = td.count,
                        .minimum = td.minimum,
                        .maximum = td.maximum,
                        .centroids = cs,
                    } } };
                },
            },
            .top_hits => |hits| blk: {
                const reader = part.snapshot.reader();
                const seg_keys = try a.alloc(Core.PreparedTieOrder.SegmentKeys, reader.segments.len);
                for (seg_keys, 0..) |*sk, si| sk.* = part.key_order.segmentKeys(@intCast(si));

                const total_sorts = if (meta.sort_map.len != 0) meta.sort_map.len else meta.sorts.len;
                const whits = try a.alloc(agg_wire.WireTopHit, hits.len);
                for (hits, whits) |h, *wh| {
                    const ekey = try seg_keys[h.segment_ord].key(h.doc_id);
                    const svals = try a.alloc(agg_wire.WireSortVal, total_sorts);
                    const sscalars = try a.alloc(?search_values.Scalar, total_sorts);
                    for (0..total_sorts) |proto_si| {
                        const core_si_opt: ?usize = if (meta.sort_map.len != 0) meta.sort_map[proto_si] else proto_si;
                        const core_si = core_si_opt orelse {
                            svals[proto_si] = .{ .present = false, .encoded = 0, .text = "" };
                            sscalars[proto_si] = null;
                            continue;
                        };
                        if (core_si >= h.sort_values.len) {
                            svals[proto_si] = .{ .present = false, .encoded = 0, .text = "" };
                            sscalars[proto_si] = null;
                            continue;
                        }
                        const sv = h.sort_values[core_si];
                        svals[proto_si] = .{ .present = sv.present, .encoded = sv.encoded, .text = try a.dupe(u8, sv.text) };
                        if (!sv.present) {
                            sscalars[proto_si] = null;
                        } else if (core_si < meta.sorts.len) {
                            const spec = meta.sorts[core_si];
                            sscalars[proto_si] = switch (spec.kind) {
                                .score => .{ .real = @floatCast(h.score orelse 0) },
                                .string => .{ .bytes = try a.dupe(u8, sv.text) },
                                .numeric => try agg_wire.decodeNumericToScalar(meta.sort_types[core_si], sv.encoded),
                            };
                        } else {
                            sscalars[proto_si] = null;
                        }
                    }
                    const fields = try a.alloc(search_agg_tree.TopHitField, h.fields.len);
                    for (h.fields, fields, 0..) |fld, *df, fi| {
                        const fname = if (fi < meta.proj_names.len) meta.proj_names[fi] else schema.native.borrow().field(fld.field).name;
                        const ft = if (fi < meta.proj_types.len) meta.proj_types[fi] else schema.native.borrow().field(fld.field).type;
                        const vals = try a.alloc(search_values.Scalar, fld.values.len);
                        for (fld.values, vals) |fv, *dv| {
                            dv.* = switch (fv) {
                                .numeric => |enc| try agg_wire.decodeNumericToScalar(ft, enc),
                                .text => |txt| .{ .bytes = try a.dupe(u8, txt) },
                                .binary => |bin| .{ .bytes = try a.dupe(u8, bin) },
                            };
                        }
                        df.* = .{ .name = try a.dupe(u8, fname), .values = vals };
                    }
                    wh.* = .{
                        .kind = try a.dupe(u8, schema.kind),
                        .key = try a.dupe(u8, ekey),
                        .score = h.score,
                        .sort_vals = svals,
                        .sort_scalars = sscalars,
                        .fields = fields,
                    };
                }
                break :blk .{ .top_hits = whits };
            },
            .sorted_terms => |st| .{ .sorted_terms = .{
                .blob = try a.dupe(u8, st.blob),
                .ends = try a.dupe(u32, st.ends),
                .docs = try a.dupe(u64, st.docs),
                .truncated_docs = st.truncated_docs,
                .max_dropped_count = st.max_dropped_count,
            } },
            .buckets => |buckets| blk: {
                const wb = try a.alloc(agg_wire.WirePartialBucket, buckets.len);
                for (buckets, wb) |b, *db| {
                    const wk: agg_wire.WirePartialKey = switch (b.key) {
                        .filter => |k| .{ .filter = try a.dupe(u8, k) },
                        .term => |k| .{ .term = try a.dupe(u8, k) },
                        .tuple => |k| .{ .tuple = try a.dupe(u8, k) },
                        .range => |idx| .{ .range = @intCast(idx) },
                        .histogram => |h| switch (h.key) {
                            .integer => |v| .{ .histogram_int = .{ .index = h.index, .key = v } },
                            .float => |v| .{ .histogram_float = .{ .index = h.index, .key = v } },
                        },
                    };
                    db.* = .{
                        .key = wk,
                        .doc_count = b.doc_count,
                        .value_count = b.value_count,
                        .children = try convertPartPartialNodes(a, part, schema, meta.children, b.children, b.doc_count),
                    };
                }
                break :blk .{ .buckets = wb };
            },
        };
        dst.* = .{
            .name = try a.dupe(u8, node.name),
            .matched_docs = node.matched_docs,
            .missing_docs = node.missing_docs,
            .payload = payload,
        };
    }
    return out;
}

// ---------------------------------------------------------------------------
// Single-Shard Multi-Part Execution Kernel (`op = 14` Local & Remote Handler)
// ---------------------------------------------------------------------------

/// Self-contained single-shard multi-part streaming aggregation-tree collector.
/// Used identically by `op = 2` (`fragment.execute` via `partVisitor()`),
/// `op = 5` (`executeShardWindow`), and `op = 14` (`executeShardAggTree`).
pub const PartCollector = struct {
    allocator: A,
    io: std.Io,
    schema: *const Schema,
    agg_tree: []const search_agg_tree.Request,
    query_hash: [32]u8,
    work_units: usize,
    workspace_bytes: usize,
    cancelled: ?*const std.atomic.Value(bool),
    allow_embedded_membership: bool,
    allow_missing_fields: bool = false,
    plan_arena: std.heap.ArenaAllocator,
    zones: agg_wire.ZoneCache,
    lowered: LoweredRequests = undefined,
    part_partials: std.ArrayList([]const agg_wire.WirePartialNode) = .empty,
    active_session: ?core_tree.PartialSession = null,
    active_inner_visitor: ?Core.model.DocVisitor = null,
    part_matched_docs: u64 = 0,
    out_arena: ?*std.heap.ArenaAllocator = null,

    pub fn init(
        a: A,
        io: std.Io,
        schema: *const Schema,
        similarities: []const similarity.Entry,
        agg_tree: []const search_agg_tree.Request,
        query_hash: [32]u8,
        work_units: usize,
        workspace_bytes: usize,
        cancelled: ?*const std.atomic.Value(bool),
        allow_embedded_membership: bool,
        allow_missing_fields: bool,
        out_arena: *std.heap.ArenaAllocator,
    ) !PartCollector {
        var self = PartCollector{
            .allocator = a,
            .io = io,
            .schema = schema,
            .agg_tree = agg_tree,
            .query_hash = query_hash,
            .work_units = work_units,
            .workspace_bytes = workspace_bytes,
            .cancelled = cancelled,
            .allow_embedded_membership = allow_embedded_membership,
            .allow_missing_fields = allow_missing_fields,
            .plan_arena = std.heap.ArenaAllocator.init(a),
            .zones = agg_wire.ZoneCache.init(a, io),
            .out_arena = out_arena,
        };
        errdefer self.deinit();
        self.lowered = try lowerRequestsForSchema(self.plan_arena.allocator(), schema, similarities, agg_tree, &self.zones, allow_missing_fields, false);
        return self;
    }

    pub fn deinit(self: *PartCollector) void {
        self.abortPart();
        self.zones.deinit();
        self.plan_arena.deinit();
        self.* = undefined;
    }

    fn countingVisitDoc(ctx: *anyopaque, seg_ord: usize, doc_id: u32, score: f32) anyerror!void {
        const self: *PartCollector = @ptrCast(@alignCast(ctx));
        self.part_matched_docs += 1;
        if (self.active_inner_visitor) |iv| {
            try iv.visit(iv.ctx, seg_ord, doc_id, score);
        }
    }

    pub fn beginPart(self: *PartCollector, part: *const Part, rem_work: usize) !Core.model.DocVisitor {
        std.debug.assert(self.active_session == null);
        self.part_matched_docs = 0;
        self.active_inner_visitor = null;
        if (self.lowered.reqs.len == 0) {
            return .{ .ctx = self, .visit = countingVisitDoc };
        }
        const p_opts = core_partial.Options{
            .base = .{
                .max_bytes = @max(self.workspace_bytes, 16 * 1024 * 1024),
                .max_work = @max(rem_work, 1),
                .cancelled = self.cancelled,
            },
            .query_hash_override = self.query_hash,
            .ignore_cursor_snapshot = true,
            .allow_embedded_membership = self.allow_embedded_membership,
        };
        self.active_session = try core_tree.PartialSession.init(
            part.snapshot.reader(),
            self.allocator,
            self.lowered.reqs,
            self.query_hash,
            p_opts,
        );
        const vis = self.active_session.?.docVisitor();
        if (self.lowered.has_missing_root) {
            self.active_inner_visitor = vis;
            return .{ .ctx = self, .visit = countingVisitDoc };
        }
        return vis;
    }

    pub fn endPart(self: *PartCollector, part: *const Part) !void {
        const oa = self.out_arena.?.allocator();
        if (self.active_session) |*s| {
            var session = s.*;
            self.active_session = null;
            self.active_inner_visitor = null;
            defer session.deinit();
            var pres = try session.finishPartial();
            defer pres.deinit();
            const converted = try convertPartPartialNodes(oa, part, self.schema, self.lowered.metas, pres.nodes, self.part_matched_docs);
            try self.part_partials.append(self.plan_arena.allocator(), converted);
        } else if (self.lowered.has_missing_root) {
            const converted = try convertPartPartialNodes(oa, part, self.schema, self.lowered.metas, &.{}, self.part_matched_docs);
            try self.part_partials.append(self.plan_arena.allocator(), converted);
        }
    }

    pub fn abortPart(self: *PartCollector) void {
        self.active_inner_visitor = null;
        if (self.active_session) |*s| {
            s.deinit();
            self.active_session = null;
        }
    }

    pub fn partVisitor(self: *PartCollector) fragment.PartVisitor {
        return .{
            .ctx = self,
            .beginPart = beginPartCb,
            .endPart = endPartCb,
            .abortPart = abortPartCb,
        };
    }

    fn beginPartCb(ctx: *anyopaque, part: *const Part) anyerror!Core.model.DocVisitor {
        const self: *PartCollector = @ptrCast(@alignCast(ctx));
        return self.beginPart(part, self.work_units);
    }

    fn endPartCb(ctx: *anyopaque, part: *const Part) anyerror!void {
        const self: *PartCollector = @ptrCast(@alignCast(ctx));
        return self.endPart(part);
    }

    fn abortPartCb(ctx: *anyopaque) void {
        const self: *PartCollector = @ptrCast(@alignCast(ctx));
        self.abortPart();
    }

    pub fn finish(self: *PartCollector) ![]const agg_wire.WirePartialNode {
        if (self.part_partials.items.len == 0) return &.{};
        if (self.part_partials.items.len == 1) return self.part_partials.items[0];
        const oa = self.out_arena.?.allocator();
        var merger = GlobalReducer.init(oa, self.io, self.agg_tree, self.work_units, self.cancelled);
        merger.borrow_sorted_terms = true;
        defer merger.deinit();
        try merger.prepare(self.agg_tree, 1);
        const states = try merger.initStates(self.agg_tree);
        for (self.part_partials.items) |pp| try merger.mergeWireNodes(states, pp);
        return try merger.exportWireNodes(oa, states);
    }
};

pub fn validateAggTreeForSchema(
    a: A,
    io: std.Io,
    schema: *const Schema,
    similarities: []const similarity.Entry,
    agg_tree: []const search_agg_tree.Request,
) !void {
    if (agg_tree.len == 0) return;
    var pa = std.heap.ArenaAllocator.init(a);
    defer pa.deinit();
    var zones = agg_wire.ZoneCache.init(a, io);
    defer zones.deinit();
    _ = try lowerRequestsForSchema(pa.allocator(), schema, similarities, agg_tree, &zones, false, true);
}

fn ensureFieldExistsAcrossSchemas(
    schemas: []const *const Schema,
    src: search_agg_tree.FieldSource,
    require_same_type: bool,
) !void {
    var resolved: ?core_schema.FieldType = null;
    for (schemas) |sch| {
        if (try resolveFieldSourceOpt(sch, src)) |rf| {
            if (resolved) |prev| {
                if (require_same_type and prev != rf.ft) return error.FieldTypeMismatch;
            } else {
                resolved = rf.ft;
            }
        }
    }
    if (resolved == null) return error.UnknownField;
}

fn validateNodeFieldsAcrossSchemas(
    schemas: []const *const Schema,
    reqs: []const search_agg_tree.Request,
) anyerror!void {
    for (reqs) |req| {
        switch (req.kind) {
            .stats => |st| {
                if (st.script) |sc| {
                    for (sc.inputs) |inp| try ensureFieldExistsAcrossSchemas(schemas, inp.source, false);
                } else {
                    try ensureFieldExistsAcrossSchemas(schemas, st.source.?, false);
                }
            },
            .scripted_metric => |sm| {
                for (sm.inputs) |inp| try ensureFieldExistsAcrossSchemas(schemas, inp.source, false);
            },
            .cardinality => |c| try ensureFieldExistsAcrossSchemas(schemas, c.source, false),
            .percentiles => |p| try ensureFieldExistsAcrossSchemas(schemas, p.source, false),
            .top_hits => |th| {
                for (th.sorts) |s| {
                    if (s.kind != .score) try ensureFieldExistsAcrossSchemas(schemas, s.source.?, false);
                }
                for (th.fields) |f| try ensureFieldExistsAcrossSchemas(schemas, f, false);
            },
            .terms => |t| try ensureFieldExistsAcrossSchemas(schemas, t.source, false),
            .facet => |f| try ensureFieldExistsAcrossSchemas(schemas, f.source, false),
            .multi_terms => |mt| {
                for (mt.sources) |src| try ensureFieldExistsAcrossSchemas(schemas, src.source, true);
            },
            .composite => |cp| {
                for (cp.sources) |src| try ensureFieldExistsAcrossSchemas(schemas, src.source, true);
            },
            .ranges => |rg| try ensureFieldExistsAcrossSchemas(schemas, rg.source, false),
            .histogram => |h| try ensureFieldExistsAcrossSchemas(schemas, h.source, true),
            .filters => {},
            .nested => |n| {
                var found = false;
                for (schemas) |sch| {
                    const ns = sch.native.borrow();
                    if (ns.fieldByName(n.field)) |fid| {
                        if (fid >= sch.user_fields) return error.UnknownField;
                        if (ns.field(fid).type != .json) return error.FieldTypeMismatch;
                        found = true;
                    }
                }
                if (!found) return error.UnknownField;
            },
        }
        if (req.children.len != 0) try validateNodeFieldsAcrossSchemas(schemas, req.children);
    }
}

/// Validate an aggregation tree across one or more participating schemas.
/// Every referenced user field must exist on at least one schema, internal
/// system fields are always rejected, cross-kind bucket-key fields enforce type
/// compatibility, and every schema validates all present field bindings/scripts.
pub fn validateAggTreeAcrossSchemas(
    a: A,
    io: std.Io,
    schemas: []const *const Schema,
    similarities: []const similarity.Entry,
    agg_tree: []const search_agg_tree.Request,
) !void {
    if (agg_tree.len == 0 or schemas.len == 0) return;
    if (schemas.len == 1) {
        return validateAggTreeForSchema(a, io, schemas[0], similarities, agg_tree);
    }
    try validateNodeFieldsAcrossSchemas(schemas, agg_tree);
    var pa = std.heap.ArenaAllocator.init(a);
    defer pa.deinit();
    var zones = agg_wire.ZoneCache.init(a, io);
    defer zones.deinit();
    for (schemas) |sch| {
        _ = try lowerRequestsForSchema(pa.allocator(), sch, similarities, agg_tree, &zones, true, true);
    }
}

pub const ShardAggTreeRequest = struct {
    mode: agg_wire.Mode = .collect,
    depth: u32 = 0,
    query_hash: [32]u8,
    similarities: []const similarity.Entry = &.{},
    query: logical.Query,
    analytics: search_values.Plan = .{},
    agg_tree: []const search_agg_tree.Request,
    allowed_keys: ?*const std.StringHashMapUnmanaged(void) = null,
    membership_sets: []const ?*const std.StringHashMapUnmanaged(void) = &.{},
    slot_table: ?slot_columns.Table = null,
    page_keys: []const agg_wire.PageKeyEntry = &.{},
    allow_missing_fields: bool = false,
    eval_ms: ?u64 = null,
    work_units: usize = 500_000_000,
    workspace_bytes: usize = 64 * 1024 * 1024,
};

const CountDocVisitor = struct {
    matched: u64 = 0,
    inner: ?Core.model.DocVisitor = null,

    fn visit(ctx: *anyopaque, seg_ord: usize, doc_id: u32, score: f32) anyerror!void {
        const self: *CountDocVisitor = @ptrCast(@alignCast(ctx));
        self.matched += 1;
        if (self.inner) |iv| try iv.visit(iv.ctx, seg_ord, doc_id, score);
    }

    fn docVisitor(self: *CountDocVisitor) Core.model.DocVisitor {
        return .{ .ctx = self, .visit = visit };
    }
};

pub fn executeShardAggTree(
    a: A,
    io: std.Io,
    generation: *const Generation,
    request: ShardAggTreeRequest,
    corpus_input: Corpus.Input,
    cancelled: ?*const std.atomic.Value(bool),
) !agg_wire.RemoteAggTreeReply {
    if (request.work_units == 0) return error.InvalidQueryBudget;
    var scope = execution.Scope{ .cancelled = cancelled, .max_work = request.work_units, .local_only = true };
    scope.enterWithParent(null);
    defer scope.leave();

    const schema = generation.schema();
    var plan_arena = std.heap.ArenaAllocator.init(a);
    defer plan_arena.deinit();
    const pa = plan_arena.allocator();

    var zones = agg_wire.ZoneCache.init(a, io);
    defer zones.deinit();

    const lowered_aggs = try lowerRequestsForSchema(pa, schema, request.similarities, request.agg_tree, &zones, request.allow_missing_fields, false);

    const has_mem_slots = request.membership_sets.len != 0;
    const lowered_logical = try analyzed.lowerQuery(pa, schema, request.query);
    const dummy_query: ?core_search.Query = if (!has_mem_slots)
        try predicate.lowerWith(pa, schema, lowered_logical, request.similarities)
    else
        null;

    const has_val_preds = request.analytics.predicates.len != 0;
    const pre_analytics = search_values.Plan{
        .fields = if (has_val_preds) request.analytics.fields else &.{},
        .expressions = if (has_val_preds) request.analytics.expressions else &.{},
        .predicates = request.analytics.predicates,
    };
    const pre_vp = if (has_val_preds) try value_plan.prepare(pa, schema, pre_analytics) else null;

    const has_corpus = corpus_input.live_documents != 0 or corpus_input.terms.len != 0 or corpus_input.rewrites.len != 0;
    const prepared_corpus: ?*Corpus.PreparedCorpus = if (has_corpus)
        try Corpus.PreparedCorpus.create(a, schema.native, corpus_input)
    else
        null;
    defer if (prepared_corpus) |pc| pc.destroy();

    var ttl_expired: ?std.StringHashMapUnmanaged(void) = if (request.eval_ms) |ems|
        try generation.collectExpiredKeysAt(a, ems)
    else
        null;
    defer if (ttl_expired) |*m| m.deinit(a);
    const ex_ptr: ?*const std.StringHashMapUnmanaged(void) = if (ttl_expired) |*m| m else null;
    const has_filter_mask = (request.allowed_keys != null or ex_ptr != null);

    var page_key_map: std.AutoHashMapUnmanaged([32]u8, []const []const u8) = .empty;
    for (request.page_keys) |pe| {
        try page_key_map.put(pa, pe.scope, pe.keys);
    }

    const out_arena = try a.create(std.heap.ArenaAllocator);
    errdefer a.destroy(out_arena);
    out_arena.* = .init(a);
    errdefer out_arena.deinit();
    const oa = out_arena.allocator();

    if (request.allowed_keys) |al| {
        if (al.count() == 0) {
            return .{ .allocator = a, .arena = out_arena };
        }
    }
    if (request.mode == .discover and lowered_aggs.reqs.len == 0) {
        return .{ .allocator = a, .arena = out_arena };
    }

    var disc_merged: std.AutoHashMapUnmanaged([32]u8, DiscScopeState) = .empty;
    var part_partials: std.ArrayList([]const agg_wire.WirePartialNode) = .empty;

    var transient = std.heap.ArenaAllocator.init(a);
    defer transient.deinit();

    var parts = generation.native().iterator();
    while (parts.next()) |part| {
        defer _ = transient.reset(.retain_capacity);
        const scratch = transient.allocator();
        try execution.charge(1);
        const reader = part.snapshot.reader();

        const join_mask: ?*membership_core.PreparedMembership = if (has_filter_mask)
            (try membership_mod.buildKeyFiltered(a, scratch, reader, part.key_order, schema.kind, request.allowed_keys, ex_ptr, null)).mask
        else
            null;
        defer if (join_mask) |jm| jm.release();

        var slot_masks = try membership_mod.buildSlotMasks(a, scratch, reader, part.key_order, schema.kind, request.membership_sets, ex_ptr);
        defer slot_masks.release();

        const part_query = if (has_mem_slots)
            try predicate.lowerWithMemberships(scratch, schema, lowered_logical, request.similarities, slot_masks.view)
        else
            dummy_query.?;

        const rem_work = request.work_units -| scope.work.load(.monotonic);
        if (rem_work == 0) return error.QueryTooComplex;

        const p_opts = core_partial.Options{
            .base = .{
                .max_bytes = @max(request.workspace_bytes, 16 * 1024 * 1024),
                .max_work = rem_work,
                .cancelled = cancelled,
            },
            .query_hash_override = request.query_hash,
            .page_keys = if (page_key_map.count() != 0) &page_key_map else null,
            .ignore_cursor_snapshot = true,
            .allow_embedded_membership = has_mem_slots,
            .bounded_leaf_composite = request.mode == .collect,
        };

        if (pre_vp) |vp| {
            // Single-pass fusion via `Core.collect(.doc_visitor = ...)`:
            // evaluates `analytics.predicates` and streams matching live docs straight
            // into `PartialSession` without materializing `matched_addresses` or rescanning!
            var base_q = try reader.prepareWith(scratch, part_query, .{
                .corpus = prepared_corpus,
                .membership = join_mask,
                .allow_embedded_membership = has_mem_slots,
                .demand = .collection,
            });
            defer base_q.deinit();

            const part_cols = if (request.slot_table) |st|
                try slot_columns.buildPartColumns(a, scratch, reader, part.key_order, request.allowed_keys, ex_ptr, st)
            else
                null;
            defer if (part_cols) |pc| pc.release();

            const filter_frame = try Core.ExecutionFrame.prepare(scratch, reader, .{
                .source = .{ .query = &base_q },
                .columns = part_cols,
                .score_context = corpus_input.binding,
                .tie = part.key_order,
                .expressions = vp.expressions,
                .predicates = vp.predicates,
                .order = &.{.{ .key = .score, .desc = true }},
            });
            defer filter_frame.release();

            var counter = CountDocVisitor{};
            var session_opt: ?core_tree.PartialSession = if (lowered_aggs.reqs.len != 0)
                (if (request.mode == .discover)
                    try core_tree.PartialSession.initDiscovery(reader, a, lowered_aggs.reqs, request.query_hash, request.depth, p_opts)
                else
                    try core_tree.PartialSession.init(reader, a, lowered_aggs.reqs, request.query_hash, p_opts))
            else
                null;
            defer if (session_opt) |*s| s.deinit();

            const need_collect = if (session_opt) |*s| (s.isActive() or (request.mode == .collect and lowered_aggs.has_missing_root)) else (request.mode == .collect and lowered_aggs.has_missing_root);
            if (need_collect) {
                const visitor: Core.model.DocVisitor = if (request.mode == .collect and lowered_aggs.has_missing_root) blk_v: {
                    counter.inner = if (session_opt) |*s| (if (s.isActive()) s.docVisitor() else null) else null;
                    break :blk_v counter.docVisitor();
                } else session_opt.?.docVisitor();
                var fchild = execution.Scope{ .cancelled = cancelled, .max_work = rem_work, .local_only = true };
                var ffound = try Core.collect(reader, filter_frame, .{
                    .limit = 0,
                    .exact_count = false,
                    .doc_visitor = visitor,
                }, null, a, scratch, &fchild);
                defer ffound.deinit();
            }

            if (request.mode == .discover) {
                if (session_opt) |*s| {
                    var disc = try s.finishDiscovery();
                    defer disc.deinit();
                    for (disc.entries) |de| {
                        try mergeDiscoveryEntry(pa, &disc_merged, de.scope, de.size, de.keys);
                    }
                }
            } else if (session_opt) |*s| {
                var pres = try s.finishPartial();
                defer pres.deinit();
                const converted = try convertPartPartialNodes(oa, part, schema, lowered_aggs.metas, pres.nodes, counter.matched);
                try part_partials.append(pa, converted);
            } else {
                const converted = try convertPartPartialNodes(oa, part, schema, lowered_aggs.metas, &.{}, counter.matched);
                try part_partials.append(pa, converted);
            }
        } else {
            var prepared = try reader.prepareWith(scratch, part_query, .{
                .corpus = prepared_corpus,
                .membership = join_mask,
                .allow_embedded_membership = has_mem_slots,
                .demand = .collection,
            });
            defer prepared.deinit();

            if (request.mode == .discover) {
                var disc = try reader.discoverCompositeKeysPrepared(a, &prepared, lowered_aggs.reqs, request.depth, p_opts);
                defer disc.deinit();
                for (disc.entries) |de| {
                    try mergeDiscoveryEntry(pa, &disc_merged, de.scope, de.size, de.keys);
                }
            } else if (!lowered_aggs.has_missing_root) {
                var pres = try reader.aggregateTreePartialPrepared(a, &prepared, lowered_aggs.reqs, p_opts);
                defer pres.deinit();
                const converted = try convertPartPartialNodes(oa, part, schema, lowered_aggs.metas, pres.nodes, 0);
                try part_partials.append(pa, converted);
            } else {
                const frame = try Core.ExecutionFrame.prepare(scratch, reader, .{
                    .source = .{ .query = &prepared },
                    .score_context = corpus_input.binding,
                    .tie = part.key_order,
                    .order = &.{.{ .key = .score, .desc = true }},
                });
                defer frame.release();

                var counter = CountDocVisitor{};
                var session_opt: ?core_tree.PartialSession = if (lowered_aggs.reqs.len != 0)
                    try core_tree.PartialSession.init(reader, a, lowered_aggs.reqs, request.query_hash, p_opts)
                else
                    null;
                defer if (session_opt) |*s| s.deinit();
                counter.inner = if (session_opt) |*s| (if (s.isActive()) s.docVisitor() else null) else null;

                var fchild = execution.Scope{ .cancelled = cancelled, .max_work = rem_work, .local_only = true };
                var ffound = try Core.collect(reader, frame, .{
                    .limit = 0,
                    .exact_count = false,
                    .doc_visitor = counter.docVisitor(),
                }, null, a, scratch, &fchild);
                defer ffound.deinit();

                if (session_opt) |*s| {
                    var pres = try s.finishPartial();
                    defer pres.deinit();
                    const converted = try convertPartPartialNodes(oa, part, schema, lowered_aggs.metas, pres.nodes, counter.matched);
                    try part_partials.append(pa, converted);
                } else {
                    const converted = try convertPartPartialNodes(oa, part, schema, lowered_aggs.metas, &.{}, counter.matched);
                    try part_partials.append(pa, converted);
                }
            }
        }
    }

    if (request.mode == .discover) {
        const out = try oa.alloc(agg_wire.WireDiscoveryEntry, disc_merged.count());
        var it = disc_merged.iterator();
        var i: usize = 0;
        while (it.next()) |e| : (i += 1) {
            const capped = try finalizeDiscScopeKeys(oa, e.value_ptr, e.value_ptr.size +| 1);
            out[i] = .{ .scope = e.key_ptr.*, .size = e.value_ptr.size, .keys = capped.keys };
        }
        return .{ .allocator = a, .arena = out_arena, .discoveries = out };
    }

    if (part_partials.items.len == 0) {
        return .{ .allocator = a, .arena = out_arena };
    }
    if (part_partials.items.len == 1) {
        return .{ .allocator = a, .arena = out_arena, .partials = part_partials.items[0] };
    }
    // Merge multi-part shard partials into one compact shard WirePartialNode slice before returning/RPC!
    var merger = GlobalReducer.init(oa, io, request.agg_tree, request.work_units, cancelled);
    merger.borrow_sorted_terms = true;
    defer merger.deinit();
    try merger.prepare(request.agg_tree, 1);
    const states = try merger.initStates(request.agg_tree);
    for (part_partials.items) |pp| try merger.mergeWireNodes(states, pp);
    const merged = try merger.exportWireNodes(oa, states);
    return .{ .allocator = a, .arena = out_arena, .partials = merged };
}

const DiscScopeState = struct {
    size: u32 = 0,
    seen: std.StringHashMapUnmanaged(void) = .empty,
    keys: std.ArrayList([]const u8) = .empty,
};

fn mergeDiscoveryEntry(
    a: A,
    map: *std.AutoHashMapUnmanaged([32]u8, DiscScopeState),
    scope: [32]u8,
    size: u32,
    keys: []const []const u8,
) !void {
    const gop = try map.getOrPut(a, scope);
    if (!gop.found_existing) {
        gop.value_ptr.* = .{ .size = size };
    } else if (size > gop.value_ptr.size) {
        gop.value_ptr.size = size;
    }
    for (keys) |k| {
        if (!gop.value_ptr.seen.contains(k)) {
            const dup = try a.dupe(u8, k);
            try gop.value_ptr.seen.put(a, dup, {});
            try gop.value_ptr.keys.append(a, dup);
        }
    }
}

fn finalizeDiscScopeKeys(a: A, state: *DiscScopeState, keep_limit: usize) !struct { keys: []const []const u8, has_more: bool } {
    std.mem.sort([]const u8, state.keys.items, {}, struct {
        fn less(_: void, lhs: []const u8, rhs: []const u8) bool {
            return std.mem.lessThan(u8, lhs, rhs);
        }
    }.less);
    const has_more = state.keys.items.len > keep_limit;
    const take = @min(keep_limit, state.keys.items.len);
    const out = try a.alloc([]const u8, take);
    for (out, state.keys.items[0..take]) |*dst, src| dst.* = try a.dupe(u8, src);
    return .{ .keys = out, .has_more = has_more };
}

// ---------------------------------------------------------------------------
// Global Coordinator Reducer & Finalizer (All 12 Kinds + Pipelines + TopHits)
// ---------------------------------------------------------------------------

const OrderValue = union(enum) { unsigned: u128, signed: i128, float: f128 };

const GlobalPlan = struct {
    scripted_reduce: []const *const core_prog.Prepared = &.{},
    scripted_finalize: ?*const core_prog.Prepared = null,
    histogram_interval: ?core_hist.Interval = null,
    histogram_is_date: bool = false,
};

const GlobalBucket = struct {
    key: agg_wire.WirePartialKey,
    docs: u64 = 0,
    values: u64 = 0,
    children: []GlobalState = &.{},
    order_value: ?OrderValue = null,
};

const GlobalState = struct {
    request: *const search_agg_tree.Request,
    plan: *const GlobalPlan,
    matched: u64 = 0,
    missing: u64 = 0,
    stats_col: ?core_stats.Collector = null,
    stats_kind: core_schema.FieldType = .f64,
    scripted_state: [16]?f128 = @splat(null),
    scripted_has_data: bool = false,
    cardinality: ?core_card.Collector = null,
    percentiles: ?core_pct.Collector = null,
    pct_kind: ?core_schema.FieldType = null,
    pct_result: ?[]const core_pct.Value = null,
    top_hits: std.ArrayList(agg_wire.WireTopHit) = .empty,
    terms: std.StringHashMapUnmanaged(*GlobalBucket) = .empty,
    sorted_term_runs: std.ArrayList(agg_wire.WireSortedTerms) = .empty,
    truncated_docs: u64 = 0,
    doc_count_error_upper_bound: u64 = 0,
    other_docs_exact: bool = true,
    numbers: std.AutoHashMapUnmanaged(i128, *GlobalBucket) = .empty,
    fixed: []*GlobalBucket = &.{},
    hist_field_type: ?core_schema.FieldType = null,
};

const GlobalReducer = struct {
    allocator: A,
    zones: agg_wire.ZoneCache,
    root_reqs: []const search_agg_tree.Request,
    max_work: usize,
    max_buckets: usize = 100_000,
    max_nodes: usize = 200_000,
    cancelled: ?*const std.atomic.Value(bool),
    plans: std.AutoHashMapUnmanaged(*const search_agg_tree.Request, GlobalPlan) = .empty,
    schema_hints: []const *const Schema = &.{},
    borrow_sorted_terms: bool = false,
    local_exec: ?*executor.Executor = null,
    work: usize = 0,
    buckets: usize = 0,
    nodes: usize = 0,

    fn init(a: A, io: std.Io, reqs: []const search_agg_tree.Request, max_work: usize, cancelled: ?*const std.atomic.Value(bool)) GlobalReducer {
        return .{
            .allocator = a,
            .zones = agg_wire.ZoneCache.init(a, io),
            .root_reqs = reqs,
            .max_work = max_work,
            .cancelled = cancelled,
        };
    }

    fn deinit(self: *GlobalReducer) void {
        self.zones.deinit();
    }

    pub fn charge(self: *GlobalReducer, count: usize) !void {
        if (self.cancelled) |c| if (c.load(.monotonic)) return error.SearchCancelled;
        if (count > self.max_work -| self.work) return error.QueryTooComplex;
        self.work += count;
    }

    fn prepare(self: *GlobalReducer, reqs: []const search_agg_tree.Request, depth: usize) anyerror!void {
        if (depth > search_agg_tree.max_depth) return error.QueryTooComplex;
        for (reqs) |*req| {
            try self.charge(1);
            var gp = GlobalPlan{};
            switch (req.kind) {
                .scripted_metric => |sm| {
                    const n = sm.initial.len;
                    const reds = try self.allocator.alloc(*const core_prog.Prepared, sm.reduce.len);
                    for (sm.reduce, reds) |p, *dst| {
                        const cp = try agg_wire.coreScriptProgram(self.allocator, p);
                        dst.* = try core_prog.prepare(self.allocator, cp, n * 2, self);
                    }
                    const fin_cp = try agg_wire.coreScriptProgram(self.allocator, sm.finalize);
                    gp.scripted_reduce = reds;
                    gp.scripted_finalize = try core_prog.prepare(self.allocator, fin_cp, n, self);
                },
                .histogram => |h| {
                    gp.histogram_interval = try agg_wire.coreHistogramInterval(h.interval, &self.zones);
                    gp.histogram_is_date = h.is_date or h.interval == .calendar;
                },
                else => {},
            }
            try self.plans.put(self.allocator, req, gp);
            if (req.children.len != 0) try self.prepare(req.children, depth + 1);
        }
    }

    fn initStates(self: *GlobalReducer, reqs: []const search_agg_tree.Request) anyerror![]GlobalState {
        if (reqs.len > self.max_nodes -| self.nodes) return error.QueryTooComplex;
        self.nodes += reqs.len;
        const states = try self.allocator.alloc(GlobalState, reqs.len);
        for (states, reqs) |*state, *req| {
            try self.charge(1);
            const plan = self.plans.getPtr(req) orelse return error.InvalidQuery;
            state.* = .{ .request = req, .plan = plan };
            switch (req.kind) {
                .scripted_metric => |sm| {
                    for (sm.initial, 0..) |v, i| state.scripted_state[i] = if (v) |x| x else null;
                },
                .cardinality => |c| {
                    state.cardinality = .{ .options = .{
                        .max_values = c.max_values,
                        .missing_bucket = c.missing_bucket,
                        .mode = if (c.mode == .exact) .exact else .hll,
                        .precision = @intCast(c.precision),
                    } };
                },
                .filters => |fs| {
                    state.fixed = try self.allocator.alloc(*GlobalBucket, fs.len);
                    for (state.fixed, fs) |*b, f| {
                        b.* = try self.newBucket(req, .{ .filter = try self.allocator.dupe(u8, f.name) });
                    }
                },
                .nested => {
                    state.fixed = try self.allocator.alloc(*GlobalBucket, 1);
                    state.fixed[0] = try self.newBucket(req, .{ .filter = try self.allocator.dupe(u8, req.name) });
                },
                .ranges => |rg| {
                    state.fixed = try self.allocator.alloc(*GlobalBucket, rg.ranges.len);
                    for (state.fixed, 0..) |*b, i| {
                        b.* = try self.newBucket(req, .{ .range = @intCast(i) });
                    }
                },
                else => {},
            }
        }
        return states;
    }

    fn newBucket(self: *GlobalReducer, req: *const search_agg_tree.Request, key: agg_wire.WirePartialKey) anyerror!*GlobalBucket {
        try self.charge(1);
        if (self.buckets >= self.max_buckets) return error.QueryTooComplex;
        self.buckets += 1;
        const b = try self.allocator.create(GlobalBucket);
        b.* = .{ .key = key, .children = try self.initStates(req.children) };
        return b;
    }

    fn mergeWireNodes(self: *GlobalReducer, states: []GlobalState, incoming: []const agg_wire.WirePartialNode) anyerror!void {
        if (states.len != incoming.len) return error.InvalidQuery;
        for (states, incoming) |*state, node| {
            try self.charge(1);
            if (!std.mem.eql(u8, state.request.name, node.name)) return error.InvalidQuery;
            state.matched = std.math.add(u64, state.matched, node.matched_docs) catch return error.NumericOverflow;
            state.missing = std.math.add(u64, state.missing, node.missing_docs) catch return error.NumericOverflow;

            switch (state.request.kind) {
                .stats => {
                    if (node.payload != .stats) return error.InvalidQuery;
                    const ws = node.payload.stats;
                    const ft = std.enums.fromInt(core_schema.FieldType, ws.kind) orelse return error.InvalidQuery;
                    if (ws.count == 0) continue;
                    const p = core_stats.Partial{
                        .kind = ft,
                        .extended = ws.extended,
                        .matched = ws.matched,
                        .missing = ws.missing,
                        .count = ws.count,
                        .min = ws.min,
                        .max = ws.max,
                        .unsigned_sum = ws.unsigned_sum,
                        .signed_sum = ws.signed_sum,
                        .float_sum = ws.float_sum,
                        .correction = ws.correction,
                        .mean = ws.mean,
                        .m2 = ws.m2,
                    };
                    var other = try core_stats.Collector.fromPartial(p, self.max_work);
                    if (state.stats_col == null) {
                        state.stats_col = other;
                        state.stats_kind = ft;
                    } else if (state.stats_col.?.kind == other.kind) {
                        try state.stats_col.?.merge(&other);
                    } else {
                        // Cross-kind numeric type widening: promote both to f64 cleanly.
                        var left_f = try promoteStatsToF64(state.stats_col.?);
                        const right_f = try promoteStatsToF64(other);
                        try left_f.merge(&right_f);
                        state.stats_col = left_f;
                        state.stats_kind = .f64;
                    }
                },
                .scripted_metric => |sm| {
                    if (node.payload != .scripted_metric) return error.InvalidQuery;
                    const src = node.payload.scripted_metric;
                    if (node.matched_docs == 0 or src.len == 0) continue;
                    const n = sm.initial.len;
                    if (src.len != n) return error.InvalidScript;
                    for (src) |v| if (v) |x| if (!std.math.isFinite(x)) return error.InvalidScript;
                    if (!state.scripted_has_data) {
                        @memcpy(state.scripted_state[0..n], src);
                        state.scripted_has_data = true;
                    } else {
                        var bindings: [32]?f128 = undefined;
                        @memcpy(bindings[0..n], state.scripted_state[0..n]);
                        @memcpy(bindings[n .. n * 2], src);
                        try core_prog.applyAll(state.plan.scripted_reduce, state.scripted_state[0..n], bindings[0 .. n * 2], self);
                    }
                },
                .cardinality => {
                    if (node.payload != .cardinality) return error.InvalidQuery;
                    const cp: core_card.Partial = switch (node.payload.cardinality) {
                        .exact => |keys| .{ .exact = keys },
                        .hll => |sk| blk_h: {
                            if (sk.precision < core_hll.min_precision or sk.precision > core_hll.max_precision) return error.InvalidQuery;
                            const prec = std.math.cast(u5, sk.precision) orelse return error.InvalidQuery;
                            break :blk_h .{ .hll = .{ .precision = prec, .registers = sk.registers } };
                        },
                    };
                    try state.cardinality.?.mergePartial(self.allocator, cp, self);
                },
                .percentiles => |p| {
                    if (node.payload != .percentiles) return error.InvalidQuery;
                    const popts = core_pct.Options{
                        .percents = p.percents,
                        .max_values = p.max_values,
                        .mode = if (p.mode == .exact) .exact else .tdigest,
                        .compression = p.compression,
                    };
                    switch (node.payload.percentiles) {
                        .exact => |ex| {
                            const ft = std.enums.fromInt(core_schema.FieldType, ex.kind) orelse return error.InvalidQuery;
                            if (!ft.isNumeric()) return error.InvalidQuery;
                            if (ex.values.len == 0) continue;
                            if (state.percentiles == null) {
                                state.percentiles = try core_pct.Collector.init(ft, popts);
                                state.pct_kind = ft;
                            }
                            if (state.pct_kind.? == ft) {
                                try state.percentiles.?.mergePartial(self.allocator, .{ .exact = ex.values }, self);
                            } else {
                                // Cross-kind numeric widening: promote both existing & incoming exact values to f64.
                                if (state.pct_kind.? != .f64) {
                                    const cur_p = try state.percentiles.?.exportPartial(self.allocator, self);
                                    const cur_vals = cur_p.exact;
                                    const widened = try widenEncodedToF64(self.allocator, state.pct_kind.?, cur_vals);
                                    var f64_col = try core_pct.Collector.init(.f64, popts);
                                    try f64_col.mergePartial(self.allocator, .{ .exact = widened }, self);
                                    state.percentiles = f64_col;
                                    state.pct_kind = .f64;
                                }
                                const inc_widened = try widenEncodedToF64(self.allocator, ft, ex.values);
                                try state.percentiles.?.mergePartial(self.allocator, .{ .exact = inc_widened }, self);
                            }
                        },
                        .tdigest => |td| {
                            if (td.count == 0) continue;
                            if (state.percentiles == null) {
                                state.percentiles = try core_pct.Collector.init(.f64, popts);
                                state.pct_kind = .f64;
                            }
                            const cs = try self.allocator.alloc(core_td.Centroid, td.centroids.len);
                            for (td.centroids, cs) |c, *dc| dc.* = .{ .mean = c.mean, .weight = c.weight };
                            try state.percentiles.?.mergePartial(self.allocator, .{ .tdigest = .{
                                .compression = td.compression,
                                .count = td.count,
                                .minimum = td.minimum,
                                .maximum = td.maximum,
                                .centroids = cs,
                            } }, self);
                        },
                    }
                },
                .top_hits => |th| {
                    if (node.payload != .top_hits) return error.InvalidQuery;
                    const cap = std.math.add(usize, th.offset, th.size) catch return error.QueryTooComplex;
                    if (cap == 0) continue;
                    for (node.payload.top_hits) |h| {
                        try self.charge(1);
                        try state.top_hits.append(self.allocator, try search_values.copy(agg_wire.WireTopHit, self.allocator, h));
                    }
                    if (state.top_hits.items.len > cap * 2) {
                        sortWireTopHits(state.top_hits.items, th.sorts);
                        state.top_hits.items.len = cap;
                    }
                },
                .ranges, .filters, .nested => {
                    if (node.payload != .buckets) return error.InvalidQuery;
                    if (node.payload.buckets.len != state.fixed.len) return error.InvalidQuery;
                    for (state.fixed, node.payload.buckets) |dst, src| {
                        try self.mergeBucket(dst, src);
                    }
                },
                .terms, .facet => {
                    if (node.payload == .sorted_terms) {
                        if (state.request.kind != .terms or state.request.children.len != 0) return error.InvalidQuery;
                        const st_in = node.payload.sorted_terms;
                        if (st_in.ends.len != st_in.docs.len) return error.InvalidQuery;
                        if (st_in.truncated_docs != 0 or st_in.max_dropped_count != 0) {
                            state.truncated_docs = std.math.add(u64, state.truncated_docs, st_in.truncated_docs) catch return error.NumericOverflow;
                            state.doc_count_error_upper_bound = std.math.add(u64, state.doc_count_error_upper_bound, st_in.max_dropped_count) catch return error.NumericOverflow;
                            state.other_docs_exact = false;
                        }
                        if (st_in.ends.len == 0) continue;
                        if (st_in.ends[st_in.ends.len - 1] > st_in.blob.len) return error.InvalidQuery;
                        try self.charge(st_in.ends.len + st_in.blob.len);
                        if (state.terms.count() == 0) {
                            if (self.borrow_sorted_terms) {
                                try state.sorted_term_runs.append(self.allocator, st_in);
                            } else {
                                try state.sorted_term_runs.append(self.allocator, .{
                                    .blob = try self.allocator.dupe(u8, st_in.blob),
                                    .ends = try self.allocator.dupe(u32, st_in.ends),
                                    .docs = try self.allocator.dupe(u64, st_in.docs),
                                });
                            }
                            continue;
                        }
                        try self.mergeSortedRunIntoMap(state, st_in);
                        continue;
                    }
                    if (node.payload != .buckets) return error.InvalidQuery;
                    const buckets = node.payload.buckets;
                    if (buckets.len != 0) {
                        if (state.sorted_term_runs.items.len != 0) try self.materializeSortedTerms(state);
                        var total_klen: usize = buckets.len;
                        for (buckets) |src| {
                            if (src.key != .term) return error.InvalidQuery;
                            total_klen +|= src.key.term.len;
                        }
                        try self.charge(total_klen);
                        const need = std.math.cast(u32, buckets.len) orelse return error.QueryTooComplex;
                        if (state.terms.capacity() < need) try state.terms.ensureTotalCapacity(self.allocator, need);
                        for (buckets) |src| {
                            const raw_k = src.key.term;
                            const gop = try state.terms.getOrPut(self.allocator, raw_k);
                            if (!gop.found_existing) {
                                const owned = try self.allocator.dupe(u8, raw_k);
                                const created = try self.newBucket(state.request, .{ .term = owned });
                                gop.key_ptr.* = owned;
                                gop.value_ptr.* = created;
                            }
                            try self.mergeBucket(gop.value_ptr.*, src);
                        }
                    }
                },
                .multi_terms, .composite => {
                    if (node.payload != .buckets) return error.InvalidQuery;
                    for (node.payload.buckets) |src| {
                        if (src.key != .tuple) return error.InvalidQuery;
                        const raw_k = src.key.tuple;
                        try self.charge(1 + raw_k.len);
                        const dst = state.terms.get(raw_k) orelse blk: {
                            const owned = try self.allocator.dupe(u8, raw_k);
                            const created = try self.newBucket(state.request, .{ .tuple = owned });
                            try state.terms.put(self.allocator, owned, created);
                            break :blk created;
                        };
                        try self.mergeBucket(dst, src);
                    }
                },
                .histogram => |h| {
                    if (node.payload != .buckets) return error.InvalidQuery;
                    for (node.payload.buckets) |src| {
                        const idx: i128 = switch (src.key) {
                            .histogram_int => |v| v.index,
                            .histogram_float => |v| v.index,
                            else => return error.InvalidQuery,
                        };
                        const dst = state.numbers.get(idx) orelse blk: {
                            if (state.numbers.count() >= h.max_buckets) return error.QueryTooComplex;
                            const created = try self.newBucket(state.request, src.key);
                            try state.numbers.put(self.allocator, idx, created);
                            break :blk created;
                        };
                        try self.mergeBucket(dst, src);
                    }
                },
            }
        }
    }

    fn mergeSortedRunIntoMap(self: *GlobalReducer, state: *GlobalState, run: agg_wire.WireSortedTerms) !void {
        const need = std.math.cast(u32, state.terms.count() + run.ends.len) orelse return error.QueryTooComplex;
        if (state.terms.capacity() < need) try state.terms.ensureTotalCapacity(self.allocator, need);
        var prev_end: usize = 0;
        for (run.ends, run.docs) |end_u32, dc| {
            const end: usize = end_u32;
            if (end < prev_end or end > run.blob.len) return error.InvalidQuery;
            const raw_k = run.blob[prev_end..end];
            prev_end = end;
            const gop = try state.terms.getOrPut(self.allocator, raw_k);
            if (!gop.found_existing) {
                const owned = try self.allocator.dupe(u8, raw_k);
                const created = try self.newBucket(state.request, .{ .term = owned });
                gop.key_ptr.* = owned;
                gop.value_ptr.* = created;
            }
            gop.value_ptr.*.docs = std.math.add(u64, gop.value_ptr.*.docs, dc) catch return error.NumericOverflow;
            gop.value_ptr.*.values = std.math.add(u64, gop.value_ptr.*.values, dc) catch return error.NumericOverflow;
        }
    }

    fn materializeSortedTerms(self: *GlobalReducer, state: *GlobalState) !void {
        for (state.sorted_term_runs.items) |run| {
            try self.mergeSortedRunIntoMap(state, run);
        }
        state.sorted_term_runs.items.len = 0;
    }

    fn mergeSortedTermRunsToSlab(
        self: *GlobalReducer,
        a: A,
        runs: []const agg_wire.WireSortedTerms,
        truncated_docs: u64,
        max_dropped_count: u64,
    ) !agg_wire.WireSortedTerms {
        const k = runs.len;
        if (k == 0) return .{
            .blob = &.{},
            .ends = &.{},
            .docs = &.{},
            .truncated_docs = truncated_docs,
            .max_dropped_count = max_dropped_count,
        };
        if (k == 1) {
            if (self.borrow_sorted_terms) {
                return .{
                    .blob = runs[0].blob,
                    .ends = runs[0].ends,
                    .docs = runs[0].docs,
                    .truncated_docs = truncated_docs,
                    .max_dropped_count = max_dropped_count,
                };
            }
            return .{
                .blob = try a.dupe(u8, runs[0].blob),
                .ends = try a.dupe(u32, runs[0].ends),
                .docs = try a.dupe(u64, runs[0].docs),
                .truncated_docs = truncated_docs,
                .max_dropped_count = max_dropped_count,
            };
        }
        var total_terms: usize = 0;
        var total_bytes: usize = 0;
        for (runs) |r| {
            total_terms +|= r.ends.len;
            total_bytes +|= r.blob.len;
        }
        var stack_pos: [32]usize = undefined;
        var stack_prev: [32]usize = undefined;
        const pos = if (k <= stack_pos.len) stack_pos[0..k] else try self.allocator.alloc(usize, k);
        const prev = if (k <= stack_prev.len) stack_prev[0..k] else try self.allocator.alloc(usize, k);
        @memset(pos, 0);
        @memset(prev, 0);

        var blob_out: std.ArrayList(u8) = .empty;
        var ends_out: std.ArrayList(u32) = .empty;
        var docs_out: std.ArrayList(u64) = .empty;
        try blob_out.ensureTotalCapacity(a, @min(total_bytes, 4 * 1024 * 1024));
        try ends_out.ensureTotalCapacity(a, @min(total_terms, self.max_buckets));
        try docs_out.ensureTotalCapacity(a, @min(total_terms, self.max_buckets));

        while (true) {
            try self.charge(k);
            var min_key: ?[]const u8 = null;
            var eq_mask: u64 = 0;
            for (runs, 0..) |r, ri| {
                const pi = pos[ri];
                if (pi >= r.ends.len) continue;
                const end: usize = r.ends[pi];
                if (end < prev[ri] or end > r.blob.len) return error.InvalidQuery;
                const cand = r.blob[prev[ri]..end];
                if (min_key == null) {
                    min_key = cand;
                    if (k <= 64) eq_mask = @as(u64, 1) << @intCast(ri);
                } else {
                    const ord_cmp = std.mem.order(u8, cand, min_key.?);
                    if (ord_cmp == .lt) {
                        min_key = cand;
                        if (k <= 64) eq_mask = @as(u64, 1) << @intCast(ri);
                    } else if (ord_cmp == .eq and k <= 64) {
                        eq_mask |= @as(u64, 1) << @intCast(ri);
                    }
                }
            }
            const winner = min_key orelse break;
            var sum_docs: u64 = 0;
            if (k <= 64) {
                var m = eq_mask;
                while (m != 0) {
                    const ri: usize = @intCast(@ctz(m));
                    m &= m - 1;
                    const pi = pos[ri];
                    sum_docs = std.math.add(u64, sum_docs, runs[ri].docs[pi]) catch return error.NumericOverflow;
                    prev[ri] = runs[ri].ends[pi];
                    pos[ri] = pi + 1;
                }
            } else {
                for (runs, 0..) |r, ri| {
                    const pi = pos[ri];
                    if (pi >= r.ends.len) continue;
                    const end: usize = r.ends[pi];
                    const cand = r.blob[prev[ri]..end];
                    if (std.mem.eql(u8, cand, winner)) {
                        sum_docs = std.math.add(u64, sum_docs, r.docs[pi]) catch return error.NumericOverflow;
                        prev[ri] = end;
                        pos[ri] = pi + 1;
                    }
                }
            }
            if (ends_out.items.len >= self.max_buckets -| self.buckets) return error.QueryTooComplex;
            const next_end = std.math.add(usize, blob_out.items.len, winner.len) catch return error.QueryTooComplex;
            if (next_end > std.math.maxInt(u32)) return error.QueryTooComplex;
            try blob_out.appendSlice(a, winner);
            try ends_out.append(a, @intCast(next_end));
            try docs_out.append(a, sum_docs);
        }
        return .{
            .blob = blob_out.items,
            .ends = ends_out.items,
            .docs = docs_out.items,
            .truncated_docs = truncated_docs,
            .max_dropped_count = max_dropped_count,
        };
    }

    fn mergeBucket(self: *GlobalReducer, dst: *GlobalBucket, src: agg_wire.WirePartialBucket) anyerror!void {
        try self.charge(1);
        dst.docs = std.math.add(u64, dst.docs, src.doc_count) catch return error.NumericOverflow;
        dst.values = std.math.add(u64, dst.values, src.value_count) catch return error.NumericOverflow;
        try self.mergeWireNodes(dst.children, src.children);
    }

    /// Re-export merged in-memory states back to compact `WirePartialNode`s (for intra-shard multi-part reduction).
    fn exportWireNodes(self: *GlobalReducer, a: A, states: []GlobalState) anyerror![]const agg_wire.WirePartialNode {
        const out = try a.alloc(agg_wire.WirePartialNode, states.len);
        for (states, out) |*st, *dst| {
            const payload: agg_wire.WirePartialPayload = switch (st.request.kind) {
                .stats => blk: {
                    const col = st.stats_col orelse core_stats.Collector{ .kind = .f64, .max_work = self.max_work, .extended = st.request.kind.stats.extended };
                    const p = col.exportPartial();
                    break :blk .{ .stats = .{
                        .kind = @intFromEnum(p.kind),
                        .extended = p.extended,
                        .matched = st.matched,
                        .missing = st.missing,
                        .count = p.count,
                        .min = p.min,
                        .max = p.max,
                        .unsigned_sum = p.unsigned_sum,
                        .signed_sum = p.signed_sum,
                        .float_sum = p.float_sum,
                        .correction = p.correction,
                        .mean = p.mean,
                        .m2 = p.m2,
                    } };
                },
                .scripted_metric => |sm| .{ .scripted_metric = if (st.scripted_has_data) try a.dupe(?f128, st.scripted_state[0..sm.initial.len]) else &.{} },
                .cardinality => blk: {
                    const p = try st.cardinality.?.exportPartial(a, self);
                    break :blk switch (p) {
                        .exact => |ks| .{ .cardinality = .{ .exact = ks } },
                        .hll => |sk| .{ .cardinality = .{ .hll = .{ .precision = @intCast(sk.precision), .registers = sk.registers } } },
                    };
                },
                .percentiles => |p| blk: {
                    if (st.percentiles) |*col| {
                        const pp = try col.exportPartial(a, self);
                        break :blk switch (pp) {
                            .exact => |vs| .{ .percentiles = .{ .exact = .{ .kind = @intFromEnum(col.kind), .values = vs } } },
                            .tdigest => |td| td_blk: {
                                const cs = try a.alloc(agg_wire.WireTDigestCentroid, td.centroids.len);
                                for (td.centroids, cs) |c, *dc| dc.* = .{ .mean = c.mean, .weight = c.weight };
                                break :td_blk .{ .percentiles = .{ .tdigest = .{
                                    .compression = td.compression,
                                    .count = td.count,
                                    .minimum = td.minimum,
                                    .maximum = td.maximum,
                                    .centroids = cs,
                                } } };
                            },
                        };
                    }
                    break :blk if (p.mode == .exact)
                        .{ .percentiles = .{ .exact = .{ .kind = @intFromEnum(core_schema.FieldType.f64), .values = &.{} } } }
                    else
                        .{ .percentiles = .{ .tdigest = .{ .compression = p.compression, .count = 0, .minimum = null, .maximum = null, .centroids = &.{} } } };
                },
                .top_hits => |th| blk: {
                    const cap = std.math.add(usize, th.offset, th.size) catch return error.QueryTooComplex;
                    sortWireTopHits(st.top_hits.items, th.sorts);
                    const take = @min(cap, st.top_hits.items.len);
                    break :blk .{ .top_hits = try search_values.copy([]const agg_wire.WireTopHit, a, st.top_hits.items[0..take]) };
                },
                .ranges, .filters, .nested => blk: {
                    const bs = try a.alloc(agg_wire.WirePartialBucket, st.fixed.len);
                    for (st.fixed, bs) |b, *db| {
                        db.* = .{
                            .key = try search_values.copy(agg_wire.WirePartialKey, a, b.key),
                            .doc_count = b.docs,
                            .value_count = b.values,
                            .children = try self.exportWireNodes(a, b.children),
                        };
                    }
                    break :blk .{ .buckets = bs };
                },
                .terms, .facet, .multi_terms, .composite => blk: {
                    if (st.request.kind == .terms and st.request.children.len == 0) {
                        if (st.terms.count() == 0 and (st.sorted_term_runs.items.len != 0 or !st.other_docs_exact)) {
                            break :blk .{ .sorted_terms = try self.mergeSortedTermRunsToSlab(a, st.sorted_term_runs.items, st.truncated_docs, st.doc_count_error_upper_bound) };
                        }
                        if (!st.other_docs_exact and st.terms.count() != 0) {
                            const n_terms = st.terms.count();
                            const ptrs = try self.allocator.alloc(*GlobalBucket, n_terms);
                            var tit = st.terms.valueIterator();
                            var ti: usize = 0;
                            while (tit.next()) |bp| : (ti += 1) ptrs[ti] = bp.*;
                            std.sort.pdq(*GlobalBucket, ptrs, {}, struct {
                                fn less(_: void, lhs: *GlobalBucket, rhs: *GlobalBucket) bool {
                                    return std.mem.lessThan(u8, lhs.key.term, rhs.key.term);
                                }
                            }.less);
                            const ends = try a.alloc(u32, n_terms);
                            const docs = try a.alloc(u64, n_terms);
                            var blob_out: std.ArrayList(u8) = .empty;
                            try blob_out.ensureTotalCapacity(a, @min(n_terms *| 16, 4 * 1024 * 1024));
                            for (ptrs, 0..) |b, idx| {
                                const next_end = std.math.add(usize, blob_out.items.len, b.key.term.len) catch return error.QueryTooComplex;
                                if (next_end > std.math.maxInt(u32)) return error.QueryTooComplex;
                                try blob_out.appendSlice(a, b.key.term);
                                ends[idx] = @intCast(next_end);
                                docs[idx] = b.docs;
                            }
                            break :blk .{ .sorted_terms = .{
                                .blob = blob_out.items,
                                .ends = ends,
                                .docs = docs,
                                .truncated_docs = st.truncated_docs,
                                .max_dropped_count = st.doc_count_error_upper_bound,
                            } };
                        }
                    }
                    const bs = try a.alloc(agg_wire.WirePartialBucket, st.terms.count());
                    var it = st.terms.valueIterator();
                    var i: usize = 0;
                    while (it.next()) |bp| : (i += 1) {
                        const b = bp.*;
                        bs[i] = .{
                            .key = try search_values.copy(agg_wire.WirePartialKey, a, b.key),
                            .doc_count = b.docs,
                            .value_count = b.values,
                            .children = try self.exportWireNodes(a, b.children),
                        };
                    }
                    break :blk .{ .buckets = bs };
                },
                .histogram => blk: {
                    const bs = try a.alloc(agg_wire.WirePartialBucket, st.numbers.count());
                    var it = st.numbers.valueIterator();
                    var i: usize = 0;
                    while (it.next()) |bp| : (i += 1) {
                        const b = bp.*;
                        bs[i] = .{
                            .key = try search_values.copy(agg_wire.WirePartialKey, a, b.key),
                            .doc_count = b.docs,
                            .value_count = b.values,
                            .children = try self.exportWireNodes(a, b.children),
                        };
                    }
                    break :blk .{ .buckets = bs };
                },
            };
            dst.* = .{
                .name = try a.dupe(u8, st.request.name),
                .matched_docs = st.matched,
                .missing_docs = st.missing,
                .payload = payload,
            };
        }
        return out;
    }

    fn finishPercentiles(self: *GlobalReducer, st: *GlobalState) ![]const core_pct.Value {
        if (st.pct_result) |res| return res;
        if (st.percentiles) |*col| {
            st.pct_result = try col.finishWithBudget(self.allocator, self);
            return st.pct_result.?;
        }
        const ps = st.request.kind.percentiles.percents;
        const empty = try self.allocator.alloc(core_pct.Value, ps.len);
        for (empty, ps) |*dst, pct| dst.* = .{ .percent = pct, .value = null };
        st.pct_result = empty;
        return empty;
    }

    fn evalOrderValue(self: *GlobalReducer, st: *GlobalState, mo: search_agg_tree.MetricOrder) !?OrderValue {
        switch (mo.metric) {
            .script_value => {
                const n = st.request.kind.scripted_metric.initial.len;
                const val = try st.plan.scripted_finalize.?.run(st.scripted_state[0..n], self);
                return if (val) |x| .{ .float = x } else null;
            },
            .cardinality => {
                const c = &st.cardinality.?;
                try self.charge(c.registers.len);
                return .{ .unsigned = try c.count() };
            },
            .percentile => {
                for (try self.finishPercentiles(st)) |v| {
                    if (v.percent == mo.percent.?) return if (v.value) |x| .{ .float = x } else null;
                }
                return error.InvalidQuery;
            },
            else => {
                const col = st.stats_col orelse core_stats.Collector{ .kind = .f64, .max_work = self.max_work, .extended = st.request.kind.stats.extended };
                const res = try col.finish();
                return switch (mo.metric) {
                    .count => .{ .unsigned = res.count },
                    .sum => switch (res.sum) {
                        .unsigned => |v| .{ .unsigned = v },
                        .signed => |v| .{ .signed = v },
                        .float => |v| .{ .float = v },
                    },
                    .min => if (res.min_encoded) |v| try decodeOrderEncoded(col.kind, v) else null,
                    .max => if (res.max_encoded) |v| try decodeOrderEncoded(col.kind, v) else null,
                    .average => if (res.average) |v| .{ .float = v } else null,
                    .variance_population => if (res.variance_population) |v| .{ .float = v } else null,
                    .variance_sample => if (res.variance_sample) |v| .{ .float = v } else null,
                    .stddev_population => if (res.stddev_population) |v| .{ .float = v } else null,
                    .stddev_sample => if (res.stddev_sample) |v| .{ .float = v } else null,
                    .percentile, .cardinality, .script_value => unreachable,
                };
            },
        }
    }

    fn finalize(self: *GlobalReducer, states: []GlobalState, depth: usize) anyerror![]const search_agg_tree.ResultNode {
        const out = try self.allocator.alloc(search_agg_tree.ResultNode, states.len);
        for (states, out) |*st, *dst| {
            try self.charge(1);
            const name = try self.allocator.dupe(u8, st.request.name);
            switch (st.request.kind) {
                .stats => |spec| {
                    const col = st.stats_col orelse core_stats.Collector{ .kind = .f64, .max_work = self.max_work, .extended = spec.extended };
                    const sr = try col.finish();
                    dst.* = .{
                        .name = name,
                        .matched_docs = st.matched,
                        .missing_docs = st.missing,
                        .payload = .{ .stats = .{
                            .count = sr.count,
                            .min = if (sr.min_encoded) |enc| try agg_wire.decodeNumericToScalar(col.kind, enc) else null,
                            .max = if (sr.max_encoded) |enc| try agg_wire.decodeNumericToScalar(col.kind, enc) else null,
                            .sum = switch (sr.sum) {
                                .unsigned => |v| .{ .unsigned = v },
                                .signed => |v| .{ .signed = v },
                                .float => |v| .{ .real = v },
                            },
                            .average = sr.average,
                            .variance_population = sr.variance_population,
                            .variance_sample = sr.variance_sample,
                            .stddev_population = sr.stddev_population,
                            .stddev_sample = sr.stddev_sample,
                        } },
                    };
                    continue;
                },
                .scripted_metric => |sm| {
                    const n = sm.initial.len;
                    const scalar = try st.plan.scripted_finalize.?.run(st.scripted_state[0..n], self);
                    const state_f64 = try self.allocator.alloc(?f64, n);
                    for (st.scripted_state[0..n], state_f64) |v, *dv| {
                        dv.* = if (v) |x| blk: {
                            const f: f64 = @floatCast(x);
                            if (!std.math.isFinite(f)) return error.ScriptNumericOverflow;
                            break :blk f;
                        } else null;
                    }
                    const val_f64: ?f64 = if (scalar) |x| blk: {
                        const f: f64 = @floatCast(x);
                        if (!std.math.isFinite(f)) return error.ScriptNumericOverflow;
                        break :blk f;
                    } else null;
                    dst.* = .{
                        .name = name,
                        .matched_docs = st.matched,
                        .missing_docs = st.missing,
                        .payload = .{ .scripted_metric = .{ .value = val_f64, .state = state_f64 } },
                    };
                    continue;
                },
                .cardinality => |c| {
                    const col = &st.cardinality.?;
                    try self.charge(col.registers.len);
                    dst.* = .{
                        .name = name,
                        .matched_docs = st.matched,
                        .missing_docs = st.missing,
                        .payload = .{ .cardinality = .{
                            .value = try col.count(),
                            .approximate = c.mode == .hll,
                        } },
                    };
                    continue;
                },
                .percentiles => |p| {
                    const vals = try self.finishPercentiles(st);
                    const pvs = try self.allocator.alloc(search_agg_tree.PercentileValue, vals.len);
                    for (vals, pvs) |v, *dv| {
                        const fv: ?f64 = if (v.value) |x| blk: {
                            const f: f64 = @floatCast(x);
                            if (!std.math.isFinite(f)) return error.NumericOverflow;
                            break :blk f;
                        } else null;
                        dv.* = .{ .percent = v.percent, .value = fv };
                    }
                    dst.* = .{
                        .name = name,
                        .matched_docs = st.matched,
                        .missing_docs = st.missing,
                        .payload = .{ .percentiles = .{
                            .value_count = if (st.percentiles) |col| col.count() else 0,
                            .approximate = p.mode == .tdigest,
                            .values = pvs,
                        } },
                    };
                    continue;
                },
                .top_hits => |th| {
                    sortWireTopHits(st.top_hits.items, th.sorts);
                    const begin = @min(@as(usize, th.offset), st.top_hits.items.len);
                    const end = @min(begin +| @as(usize, th.size), st.top_hits.items.len);
                    const hits = try self.allocator.alloc(search_agg_tree.TopHit, end - begin);
                    for (st.top_hits.items[begin..end], hits) |wh, *dh| {
                        dh.* = .{
                            .kind = try self.allocator.dupe(u8, wh.kind),
                            .key = try self.allocator.dupe(u8, wh.key),
                            .score = wh.score,
                            .sort = try search_values.copy([]const ?search_values.Scalar, self.allocator, wh.sort_scalars),
                            .fields = try search_values.copy([]const search_agg_tree.TopHitField, self.allocator, wh.fields),
                            .source_json = null,
                        };
                    }
                    dst.* = .{
                        .name = name,
                        .matched_docs = st.matched,
                        .missing_docs = st.missing,
                        .payload = .{ .top_hits = hits },
                    };
                    continue;
                },
                .nested => {
                    const nb = st.fixed[0];
                    dst.* = .{
                        .name = name,
                        .matched_docs = st.matched,
                        .missing_docs = st.missing,
                        .payload = .{ .nested = .{
                            .doc_count = nb.docs,
                            .children = if (nb.children.len != 0) try self.finalize(nb.children, depth + 1) else &.{},
                        } },
                    };
                    continue;
                },
                else => {},
            }

            // Bucketed aggregations!
            var selected: []*GlobalBucket = undefined;
            var other_docs: u64 = st.truncated_docs;
            var other_exact = st.other_docs_exact;
            const doc_count_error_upper_bound: u64 = st.doc_count_error_upper_bound;
            var after_key_hex: ?[]const u8 = null;

            switch (st.request.kind) {
                .terms, .facet => selected = try self.finalizeTermsOrFacet(st, &other_docs),
                .multi_terms => |mt| {
                    selected = try self.allocator.alloc(*GlobalBucket, st.terms.count());
                    var it = st.terms.valueIterator();
                    var i: usize = 0;
                    while (it.next()) |bp| : (i += 1) selected[i] = bp.*;
                    try selection_mod.sortBy(*GlobalBucket, selected, .{ .budget = self, .ord = mt.order }, struct {
                        fn less(ctx: anytype, lhs: *GlobalBucket, rhs: *GlobalBucket) !bool {
                            try ctx.budget.charge(1);
                            if (ctx.ord == .count_desc and lhs.docs != rhs.docs) return lhs.docs > rhs.docs;
                            try ctx.budget.charge(@min(lhs.key.tuple.len, rhs.key.tuple.len));
                            return std.mem.lessThan(u8, lhs.key.tuple, rhs.key.tuple);
                        }
                    }.less);
                    const take = @min(@as(usize, mt.size), selected.len);
                    for (selected[take..]) |b| other_docs = std.math.add(u64, other_docs, b.docs) catch return error.NumericOverflow;
                    selected = selected[0..take];
                },
                .composite => |cp| {
                    other_exact = false;
                    selected = try self.allocator.alloc(*GlobalBucket, st.terms.count());
                    var it = st.terms.valueIterator();
                    var i: usize = 0;
                    while (it.next()) |bp| : (i += 1) selected[i] = bp.*;
                    try selection_mod.sortBy(*GlobalBucket, selected, self, struct {
                        fn less(budget: *GlobalReducer, lhs: *GlobalBucket, rhs: *GlobalBucket) !bool {
                            try budget.charge(1 + @min(lhs.key.tuple.len, rhs.key.tuple.len));
                            return std.mem.lessThan(u8, lhs.key.tuple, rhs.key.tuple);
                        }
                    }.less);
                    const has_more = selected.len > cp.size;
                    const take = @min(@as(usize, cp.size), selected.len);
                    for (selected[take..]) |b| other_docs = std.math.add(u64, other_docs, b.docs) catch return error.NumericOverflow;
                    if (has_more and take > 0) {
                        after_key_hex = try std.fmt.allocPrint(self.allocator, "{x}", .{selected[take - 1].key.tuple});
                    }
                    selected = selected[0..take];
                },
                .ranges, .filters => selected = st.fixed,
                .histogram => |h| {
                    const ft: core_schema.FieldType = blk_ft: {
                        if (try resolveFieldTypeAcrossSchemas(self.schema_hints, h.source)) |resolved_ft| {
                            break :blk_ft resolved_ft;
                        }
                        break :blk_ft switch (st.plan.histogram_interval.?) {
                            .calendar => .date,
                            .integer => if (h.is_date) .date else .i64,
                            .float => .f64,
                        };
                    };
                    const iv = try agg_wire.coreHistogramIntervalForField(ft, h.interval, &self.zones);
                    const hplan = try core_hist.Plan.init(ft, .{
                        .interval = iv,
                        .min_doc_count = h.min_doc_count,
                        .max_buckets = h.max_buckets,
                        .hard_bounds = if (h.hard_bounds) |hb| .{
                            .min = try agg_wire.encodeRangeBound(ft, hb.min),
                            .max = try agg_wire.encodeRangeBound(ft, hb.max),
                        } else null,
                        .extended_bounds = if (h.extended_bounds) |eb| .{
                            .min = try agg_wire.encodeRangeBound(ft, eb.min),
                            .max = try agg_wire.encodeRangeBound(ft, eb.max),
                        } else null,
                    });
                    var enumeration = try hplan.enumerate(self.allocator, &st.numbers);
                    defer enumeration.deinit(self.allocator);
                    var ordered: std.ArrayList(*GlobalBucket) = .empty;
                    var hw: usize = 0;
                    const hlim = self.max_work -| self.work;
                    while (try enumeration.next(&st.numbers, &hw, hlim)) |sel| {
                        const target = st.numbers.get(sel.index) orelse blk_nb: {
                            const wk: agg_wire.WirePartialKey = switch (sel.key) {
                                .integer => |v| .{ .histogram_int = .{ .index = sel.index, .key = v } },
                                .float => |v| .{ .histogram_float = .{ .index = sel.index, .key = v } },
                            };
                            break :blk_nb try self.newBucket(st.request, wk);
                        };
                        try ordered.append(self.allocator, target);
                    }
                    try self.charge(hw);
                    selected = ordered.items;
                },
                else => unreachable,
            }

            // Convert buckets & recurse on children
            const buckets_out = try self.allocator.alloc(search_agg_tree.BucketResult, selected.len);
            for (selected, buckets_out) |sb, *db| {
                const bk = try self.decodeBucketKey(st.request, sb.key);
                db.* = .{
                    .key = bk,
                    .doc_count = sb.docs,
                    .value_count = sb.values,
                    .children = if (sb.children.len != 0) try self.finalize(sb.children, depth + 1) else &.{},
                };
            }

            // Run all 7 post-reduction Core pipelines ONCE globally!
            const pipes_out = if (st.request.pipelines.len != 0)
                try self.runPipelines(st.request, buckets_out)
            else
                &.{};

            dst.* = .{
                .name = name,
                .matched_docs = st.matched,
                .missing_docs = st.missing,
                .other_docs = other_docs,
                .other_docs_exact = other_exact,
                .doc_count_error_upper_bound = doc_count_error_upper_bound,
                .after_key_hex = after_key_hex,
                .payload = .{ .buckets = buckets_out },
                .pipelines = pipes_out,
            };
        }
        return out;
    }

    fn finalizeTermsOrFacet(
        self: *GlobalReducer,
        st: *GlobalState,
        other_docs: *u64,
    ) anyerror![]*GlobalBucket {
        const size_lim: usize = if (st.request.kind == .terms) st.request.kind.terms.size else st.request.kind.facet.size;
        const ord = if (st.request.kind == .terms) st.request.kind.terms.order else st.request.kind.facet.order;
        const mo = if (st.request.kind == .terms) st.request.kind.terms.metric_order else st.request.kind.facet.metric_order;

        if (st.request.kind == .terms and st.terms.count() == 0 and (st.sorted_term_runs.items.len != 0 or !st.other_docs_exact)) {
            if (mo != null) {
                try self.materializeSortedTerms(st);
            } else {
                return self.finalizeSortedTermRuns(st, size_lim, ord, other_docs);
            }
        }
        const total_buckets = st.terms.count();

        const TermsCmp = struct {
            ord: search_agg_tree.TermsOrder,
            mo: ?search_agg_tree.MetricOrder,
            fn better(ctx: @This(), lhs: *GlobalBucket, rhs: *GlobalBucket) bool {
                if (ctx.mo) |m| {
                    if (lhs.order_value == null or rhs.order_value == null) {
                        if ((lhs.order_value == null) != (rhs.order_value == null)) return lhs.order_value != null;
                    } else {
                        const cmp = compareOrderVal(lhs.order_value.?, rhs.order_value.?);
                        if (cmp != .eq) return if (m.desc) cmp == .gt else cmp == .lt;
                    }
                }
                const eff_ord = if (ctx.mo != null) search_agg_tree.TermsOrder.key_asc else ctx.ord;
                if (eff_ord == .count_desc and lhs.docs != rhs.docs) return lhs.docs > rhs.docs;
                return std.mem.lessThan(u8, lhs.key.term, rhs.key.term);
            }
        };
        const cmp_ctx = TermsCmp{ .ord = ord, .mo = mo };

        if (size_lim == 0) {
            var it = st.terms.valueIterator();
            while (it.next()) |bp| other_docs.* = std.math.add(u64, other_docs.*, bp.*.docs) catch return error.NumericOverflow;
            return &.{};
        } else if (size_lim * 4 < total_buckets) {
            // O(N log K) bounded top-K heap (`ZS-449`) instead of O(N log N) full sort on 20K+ buckets!
            const log_k = @as(usize, std.math.log2_int(usize, @max(size_lim, 2))) + 1;
            try self.charge(total_buckets * log_k);
            const cidx: ?usize = if (mo) |order| try findMetricChildIdx(st.request, order) else null;
            const heap = try self.allocator.alloc(*GlobalBucket, size_lim);
            var heap_len: usize = 0;
            var it = st.terms.valueIterator();
            while (it.next()) |bp| {
                const b = bp.*;
                if (mo) |order| {
                    try self.charge(1);
                    b.order_value = try self.evalOrderValue(&b.children[cidx.?], order);
                }
                if (heap_len < size_lim) {
                    heap[heap_len] = b;
                    // Sift up: root heap[0] is the WORST kept element (`better(child, parent)` -> worst at top).
                    var cur = heap_len;
                    heap_len += 1;
                    while (cur > 0) {
                        const parent = (cur - 1) >> 1;
                        if (cmp_ctx.better(heap[parent], heap[cur])) {
                            const tmp = heap[parent];
                            heap[parent] = heap[cur];
                            heap[cur] = tmp;
                            cur = parent;
                        } else break;
                    }
                } else if (cmp_ctx.better(b, heap[0])) {
                    other_docs.* = std.math.add(u64, other_docs.*, heap[0].docs) catch return error.NumericOverflow;
                    heap[0] = b;
                    // Sift down worst to root.
                    var cur: usize = 0;
                    while (true) {
                        const l = (cur << 1) + 1;
                        if (l >= heap_len) break;
                        const r = l + 1;
                        var worst = l;
                        if (r < heap_len and cmp_ctx.better(heap[l], heap[r])) worst = r;
                        if (cmp_ctx.better(heap[cur], heap[worst])) {
                            const tmp = heap[cur];
                            heap[cur] = heap[worst];
                            heap[worst] = tmp;
                            cur = worst;
                        } else break;
                    }
                } else {
                    other_docs.* = std.math.add(u64, other_docs.*, b.docs) catch return error.NumericOverflow;
                }
            }
            const selected = heap[0..heap_len];
            std.sort.pdq(*GlobalBucket, selected, cmp_ctx, TermsCmp.better);
            return selected;
        } else {
            var selected = try self.allocator.alloc(*GlobalBucket, total_buckets);
            var it = st.terms.valueIterator();
            var i: usize = 0;
            while (it.next()) |bp| : (i += 1) selected[i] = bp.*;
            if (mo) |order| {
                const cidx = try findMetricChildIdx(st.request, order);
                for (selected) |b| {
                    try self.charge(1);
                    b.order_value = try self.evalOrderValue(&b.children[cidx], order);
                }
            }
            const log_n = @as(usize, std.math.log2_int(usize, @max(total_buckets, 2))) + 1;
            try self.charge(total_buckets * log_n);
            std.sort.pdq(*GlobalBucket, selected, cmp_ctx, TermsCmp.better);
            const take = @min(size_lim, selected.len);
            for (selected[take..]) |b| other_docs.* = std.math.add(u64, other_docs.*, b.docs) catch return error.NumericOverflow;
            return selected[0..take];
        }
    }

    fn finalizeSortedTermRuns(
        self: *GlobalReducer,
        st: *GlobalState,
        size_lim: usize,
        ord: search_agg_tree.TermsOrder,
        other_docs: *u64,
    ) anyerror![]*GlobalBucket {
        // Zero-hash exact k-way sorted merge directly into bounded Top-K heap + exact `other_docs`.
        const runs = st.sorted_term_runs.items;
        const k = runs.len;
        if (k == 0) {
            return &.{};
        }

        const TermEntry = struct { term: []const u8, docs: u64 };
        const EntryCmp = struct {
            ord: search_agg_tree.TermsOrder,
            fn better(ctx: @This(), lhs: TermEntry, rhs: TermEntry) bool {
                if (ctx.ord == .count_desc and lhs.docs != rhs.docs) return lhs.docs > rhs.docs;
                return std.mem.lessThan(u8, lhs.term, rhs.term);
            }
            inline fn pushHeap(
                ctx: @This(),
                heap_buf: []TermEntry,
                heap_len_ptr: *usize,
                lim: usize,
                cand: TermEntry,
                other_ptr: *u64,
            ) !void {
                if (lim == 0) {
                    other_ptr.* = std.math.add(u64, other_ptr.*, cand.docs) catch return error.NumericOverflow;
                    return;
                }
                if (heap_len_ptr.* < lim) {
                    var cur = heap_len_ptr.*;
                    heap_buf[cur] = cand;
                    heap_len_ptr.* = cur + 1;
                    while (cur > 0) {
                        const parent = (cur - 1) >> 1;
                        if (ctx.better(heap_buf[parent], heap_buf[cur])) {
                            const tmp = heap_buf[parent];
                            heap_buf[parent] = heap_buf[cur];
                            heap_buf[cur] = tmp;
                            cur = parent;
                        } else break;
                    }
                } else if (ctx.better(cand, heap_buf[0])) {
                    other_ptr.* = std.math.add(u64, other_ptr.*, heap_buf[0].docs) catch return error.NumericOverflow;
                    heap_buf[0] = cand;
                    var cur: usize = 0;
                    const hlen = heap_len_ptr.*;
                    while (true) {
                        const l = (cur << 1) + 1;
                        if (l >= hlen) break;
                        const r = l + 1;
                        var worst = l;
                        if (r < hlen and ctx.better(heap_buf[l], heap_buf[r])) worst = r;
                        if (ctx.better(heap_buf[cur], heap_buf[worst])) {
                            const tmp = heap_buf[cur];
                            heap_buf[cur] = heap_buf[worst];
                            heap_buf[worst] = tmp;
                            cur = worst;
                        } else break;
                    }
                } else {
                    other_ptr.* = std.math.add(u64, other_ptr.*, cand.docs) catch return error.NumericOverflow;
                }
            }
        };
        const ecmp = EntryCmp{ .ord = ord };
        const heap: []TermEntry = if (size_lim != 0) try self.allocator.alloc(TermEntry, size_lim) else &.{};
        var heap_len: usize = 0;
        var distinct: usize = 0;

        if (k == 1) {
            const r0 = runs[0];
            const log_k = @as(usize, std.math.log2_int(usize, @max(size_lim, 2))) + 1;
            try self.charge(r0.ends.len * log_k);
            var p0: usize = 0;
            for (r0.ends, r0.docs) |end_u32, dc| {
                const end: usize = end_u32;
                if (end < p0 or end > r0.blob.len) return error.InvalidQuery;
                const term = r0.blob[p0..end];
                p0 = end;
                distinct += 1;
                if ((distinct & 255) == 0) try self.charge(0);
                if (distinct > self.max_buckets -| self.buckets) return error.QueryTooComplex;
                try ecmp.pushHeap(heap, &heap_len, size_lim, .{ .term = term, .docs = dc }, other_docs);
            }
        } else {
            var total_in: usize = 0;
            var longest_ri: usize = 0;
            for (runs, 0..) |r, ri| {
                total_in +|= r.ends.len;
                if (r.ends.len > runs[longest_ri].ends.len) longest_ri = ri;
            }
            const log_k = @as(usize, std.math.log2_int(usize, @max(size_lim, 2))) + 1;
            try self.charge(total_in * log_k);

            const max_parts: usize = 4;
            const can_parallel = k <= 64 and total_in >= 4096 and runs[longest_ri].ends.len >= max_parts and
                self.local_exec != null and !self.local_exec.?.isCurrent();

            if (can_parallel) {
                const P = @min(max_parts, total_in / 1024);
                const base_run = runs[longest_ri];
                const base_len = base_run.ends.len;
                var split_keys: [max_parts - 1][]const u8 = undefined;
                for (0..(P - 1)) |s| {
                    const idx = (base_len * (s + 1)) / P;
                    const start_b: usize = if (idx == 0) 0 else base_run.ends[idx - 1];
                    const end_b: usize = base_run.ends[idx];
                    if (end_b < start_b or end_b > base_run.blob.len) return error.InvalidQuery;
                    split_keys[s] = base_run.blob[start_b..end_b];
                }

                var bounds: [max_parts + 1][64]usize = undefined;
                for (0..k) |ri| {
                    bounds[0][ri] = 0;
                    bounds[P][ri] = runs[ri].ends.len;
                }
                for (0..(P - 1)) |s| {
                    const target = split_keys[s];
                    for (runs, 0..) |r, ri| {
                        var lo: usize = bounds[s][ri];
                        var hi: usize = r.ends.len;
                        while (lo < hi) {
                            const mid = lo + ((hi - lo) >> 1);
                            const st_b: usize = if (mid == 0) 0 else r.ends[mid - 1];
                            const en_b: usize = r.ends[mid];
                            if (en_b < st_b or en_b > r.blob.len) return error.InvalidQuery;
                            if (std.mem.lessThan(u8, r.blob[st_b..en_b], target)) {
                                lo = mid + 1;
                            } else {
                                hi = mid;
                            }
                        }
                        bounds[s + 1][ri] = lo;
                    }
                }

                const RangeMergeTask = struct {
                    runs: []const agg_wire.WireSortedTerms,
                    k: usize,
                    start_pos: [64]usize,
                    end_pos: [64]usize,
                    size_lim: usize,
                    ecmp: EntryCmp,
                    cancelled: ?*const std.atomic.Value(bool),
                    max_buckets: usize,
                    heap_buf: []TermEntry,
                    heap_len: usize = 0,
                    other_docs: u64 = 0,
                    distinct: usize = 0,
                    err: ?anyerror = null,
                    group: *qt.ParallelGroup(@This()) = undefined,
                    work_node: executor.Node = undefined,
                    submitted: bool = false,

                    pub fn execute(tk: *@This()) void {
                        tk.runInner() catch |e| {
                            tk.err = e;
                        };
                    }

                    fn runInner(tk: *@This()) !void {
                        var ppos: [64]usize = undefined;
                        var pprev: [64]usize = undefined;
                        for (0..tk.k) |ri| {
                            const sp = tk.start_pos[ri];
                            ppos[ri] = sp;
                            pprev[ri] = if (sp == 0) 0 else tk.runs[ri].ends[sp - 1];
                        }
                        while (true) {
                            var min_key: ?[]const u8 = null;
                            var eq_mask: u64 = 0;
                            for (0..tk.k) |ri| {
                                const pi = ppos[ri];
                                if (pi >= tk.end_pos[ri]) continue;
                                const r = tk.runs[ri];
                                const end: usize = r.ends[pi];
                                if (end < pprev[ri] or end > r.blob.len) return error.InvalidQuery;
                                const cand_k = r.blob[pprev[ri]..end];
                                if (min_key == null) {
                                    min_key = cand_k;
                                    eq_mask = @as(u64, 1) << @intCast(ri);
                                } else {
                                    const ord_cmp = std.mem.order(u8, cand_k, min_key.?);
                                    if (ord_cmp == .lt) {
                                        min_key = cand_k;
                                        eq_mask = @as(u64, 1) << @intCast(ri);
                                    } else if (ord_cmp == .eq) {
                                        eq_mask |= @as(u64, 1) << @intCast(ri);
                                    }
                                }
                            }
                            const winner = min_key orelse break;
                            var sum_docs: u64 = 0;
                            var m = eq_mask;
                            while (m != 0) {
                                const ri: usize = @intCast(@ctz(m));
                                m &= m - 1;
                                const pi = ppos[ri];
                                sum_docs = std.math.add(u64, sum_docs, tk.runs[ri].docs[pi]) catch return error.NumericOverflow;
                                pprev[ri] = tk.runs[ri].ends[pi];
                                ppos[ri] = pi + 1;
                            }
                            tk.distinct += 1;
                            if ((tk.distinct & 255) == 0) {
                                if (tk.cancelled) |c| if (c.load(.monotonic)) return error.SearchCancelled;
                            }
                            if (tk.distinct > tk.max_buckets) return error.QueryTooComplex;
                            try tk.ecmp.pushHeap(tk.heap_buf, &tk.heap_len, tk.size_lim, .{ .term = winner, .docs = sum_docs }, &tk.other_docs);
                        }
                    }
                };

                const all_heaps: []TermEntry = if (size_lim != 0) try self.allocator.alloc(TermEntry, P * size_lim) else &.{};
                var tasks: [max_parts]RangeMergeTask = undefined;
                const rem_buckets = self.max_buckets -| self.buckets;
                for (0..P) |p| {
                    tasks[p] = .{
                        .runs = runs,
                        .k = k,
                        .start_pos = bounds[p],
                        .end_pos = bounds[p + 1],
                        .size_lim = size_lim,
                        .ecmp = ecmp,
                        .cancelled = self.cancelled,
                        .max_buckets = rem_buckets,
                        .heap_buf = if (size_lim != 0) all_heaps[p * size_lim .. (p + 1) * size_lim] else &.{},
                    };
                }
                var group = qt.ParallelGroup(RangeMergeTask){ .exec = self.local_exec.? };
                defer group.join();
                group.dispatchStealable(tasks[0..P], 1, 0);
                group.runInline(tasks[0..P]);
                group.join();

                for (tasks[0..P]) |tk| {
                    if (tk.err) |e| return e;
                    distinct += tk.distinct;
                    if (distinct > rem_buckets) return error.QueryTooComplex;
                    other_docs.* = std.math.add(u64, other_docs.*, tk.other_docs) catch return error.NumericOverflow;
                    for (tk.heap_buf[0..tk.heap_len]) |cand| {
                        try ecmp.pushHeap(heap, &heap_len, size_lim, cand, other_docs);
                    }
                }
            } else {
                var stack_pos: [32]usize = undefined;
                var stack_prev: [32]usize = undefined;
                const pos = if (k <= stack_pos.len) stack_pos[0..k] else try self.allocator.alloc(usize, k);
                const prev = if (k <= stack_prev.len) stack_prev[0..k] else try self.allocator.alloc(usize, k);
                @memset(pos, 0);
                @memset(prev, 0);
                while (true) {
                    var min_key: ?[]const u8 = null;
                    var eq_mask: u64 = 0;
                    for (runs, 0..) |r, ri| {
                        const pi = pos[ri];
                        if (pi >= r.ends.len) continue;
                        const end: usize = r.ends[pi];
                        if (end < prev[ri] or end > r.blob.len) return error.InvalidQuery;
                        const cand_k = r.blob[prev[ri]..end];
                        if (min_key == null) {
                            min_key = cand_k;
                            if (k <= 64) eq_mask = @as(u64, 1) << @intCast(ri);
                        } else {
                            const ord_cmp = std.mem.order(u8, cand_k, min_key.?);
                            if (ord_cmp == .lt) {
                                min_key = cand_k;
                                if (k <= 64) eq_mask = @as(u64, 1) << @intCast(ri);
                            } else if (ord_cmp == .eq and k <= 64) {
                                eq_mask |= @as(u64, 1) << @intCast(ri);
                            }
                        }
                    }
                    const winner = min_key orelse break;
                    var sum_docs: u64 = 0;
                    if (k <= 64) {
                        var m = eq_mask;
                        while (m != 0) {
                            const ri: usize = @intCast(@ctz(m));
                            m &= m - 1;
                            const pi = pos[ri];
                            sum_docs = std.math.add(u64, sum_docs, runs[ri].docs[pi]) catch return error.NumericOverflow;
                            prev[ri] = runs[ri].ends[pi];
                            pos[ri] = pi + 1;
                        }
                    } else {
                        for (runs, 0..) |r, ri| {
                            const pi = pos[ri];
                            if (pi >= r.ends.len) continue;
                            const end: usize = r.ends[pi];
                            const cand_k = r.blob[prev[ri]..end];
                            if (std.mem.eql(u8, cand_k, winner)) {
                                sum_docs = std.math.add(u64, sum_docs, r.docs[pi]) catch return error.NumericOverflow;
                                prev[ri] = end;
                                pos[ri] = pi + 1;
                            }
                        }
                    }
                    distinct += 1;
                    if ((distinct & 255) == 0) try self.charge(0);
                    if (distinct > self.max_buckets -| self.buckets) return error.QueryTooComplex;
                    try ecmp.pushHeap(heap, &heap_len, size_lim, .{ .term = winner, .docs = sum_docs }, other_docs);
                }
            }
        }
        self.buckets += distinct;
        const winners = heap[0..heap_len];
        std.sort.pdq(TermEntry, winners, ecmp, EntryCmp.better);
        const selected = try self.allocator.alloc(*GlobalBucket, heap_len);
        for (winners, selected) |w, *dst_b| {
            const gb = try self.allocator.create(GlobalBucket);
            gb.* = .{
                .key = .{ .term = w.term },
                .docs = w.docs,
                .values = w.docs,
                .children = &.{},
            };
            dst_b.* = gb;
        }
        return selected;
    }

    fn decodeBucketKey(self: *GlobalReducer, req: *const search_agg_tree.Request, wk: agg_wire.WirePartialKey) !search_agg_tree.BucketKey {
        return switch (wk) {
            .filter => |k| .{ .filter = try self.allocator.dupe(u8, k) },
            .term => |k| .{ .term = try self.allocator.dupe(u8, k) },
            .range => |idx| blk: {
                const rs = req.kind.ranges.ranges[idx];
                break :blk .{ .range = .{
                    .index = idx,
                    .key = if (rs.key) |rk| try self.allocator.dupe(u8, rk) else null,
                    .from = if (rs.from) |fb| try agg_wire.rangeBoundToScalar(fb).clone(self.allocator) else null,
                    .to = if (rs.to) |tb| try agg_wire.rangeBoundToScalar(tb).clone(self.allocator) else null,
                } };
            },
            .histogram_int => |h| if (req.kind.histogram.is_date or req.kind.histogram.interval == .calendar)
                .{ .histogram_date = std.math.cast(i64, h.key) orelse return error.NumericOverflow }
            else
                .{ .histogram_int = h.key },
            .histogram_float => |h| .{ .histogram_float = h.key },
            .tuple => |raw_bytes| blk: {
                const srcs = if (req.kind == .multi_terms) req.kind.multi_terms.sources else req.kind.composite.sources;
                const items = try self.allocator.alloc(search_agg_tree.TupleKeyItem, srcs.len);
                if (self.schema_hints.len != 0) {
                    const encs = try self.allocator.alloc(core_tuples.KeyEncoding, srcs.len);
                    for (srcs, encs) |s, *e| {
                        const resolved_ft = (try resolveFieldTypeAcrossSchemas(self.schema_hints, s.source)) orelse return error.UnknownField;
                        const tr: @FieldType(core_tuples.KeyEncoding, "transform") = if (s.histogram) |iv| blk_tr: {
                            const adapted = try agg_wire.coreHistogramIntervalForField(resolved_ft, iv, &self.zones);
                            break :blk_tr if (adapted == .float) .float else .integer;
                        } else .terms;
                        e.* = .{
                            .kind = resolved_ft,
                            .desc = s.desc,
                            .missing_bucket = s.missing_bucket,
                            .missing_first = s.missing_first,
                            .transform = tr,
                        };
                    }
                    const decoded = try core_tuples.decodeEncoded(self.allocator, encs, raw_bytes);
                    for (srcs, decoded, encs, items) |s, dv, enc, *di| {
                        di.* = .{
                            .name = try self.allocator.dupe(u8, if (s.name.len != 0) s.name else s.source.field),
                            .value = switch (dv) {
                                .missing => null,
                                .text => |txt| .{ .bytes = try self.allocator.dupe(u8, txt) },
                                .numeric => |num| try agg_wire.decodeNumericToScalar(enc.kind, num),
                                .bucket => |bk| switch (bk) {
                                    .integer => |n| .{ .signed = n },
                                    .float => |f| .{ .real = f },
                                },
                            },
                        };
                    }
                } else {
                    for (srcs, items) |s, *di| {
                        di.* = .{
                            .name = try self.allocator.dupe(u8, if (s.name.len != 0) s.name else s.source.field),
                            .value = .{ .bytes = try self.allocator.dupe(u8, raw_bytes) },
                        };
                    }
                }
                break :blk .{ .tuple = items };
            },
        };
    }

    fn runPipelines(
        self: *GlobalReducer,
        req: *const search_agg_tree.Request,
        buckets: []const search_agg_tree.BucketResult,
    ) ![]const search_agg_tree.PipelineResult {
        // Reuse Core's `Pipeline.prepare` + `Pipeline.Prepared.run()` directly!
        const p_reqs = try self.allocator.alloc(core_pipe.Request, req.pipelines.len);
        for (req.pipelines, p_reqs) |p, *dp| {
            const src: core_pipe.Source = switch (p.source) {
                .doc_count => .doc_count,
                .value_count => .value_count,
                .pipeline => |pn| .{ .pipeline = pn },
                .metric => |m| blk: {
                    const steps = try self.allocator.alloc(core_pipe.Step, m.path.len);
                    for (m.path, steps) |s, *ds| {
                        ds.* = .{
                            .aggregation = s.aggregation,
                            .bucket = switch (s.bucket) {
                                .key => |k| .{ .key = k },
                                .index => |idx| .{ .index = idx },
                            },
                        };
                    }
                    break :blk .{ .metric = .{
                        .child = m.child,
                        .metric = switch (m.metric) {
                            inline else => |mm| @field(core_pipe.Metric, @tagName(mm)),
                        },
                        .path = steps,
                    } };
                },
            };
            dp.* = .{
                .name = p.name,
                .source = src,
                .operation = switch (p.operation) {
                    inline else => |op| @field(core_pipe.Operation, @tagName(op)),
                },
                .gap = if (p.gap == .insert_zero) .insert_zero else .skip,
                .window = p.window,
                .script = if (p.script) |sc| try agg_wire.coreScriptProgram(self.allocator, sc) else null,
            };
        }

        const core_children = try self.buildStubCoreRequests(req.children);
        const ordered = (req.kind == .histogram or req.kind == .composite);

        const PipeAdapter = struct {
            reducer: *GlobalReducer,
            pub fn charge(ad: *@This(), n: usize) !void {
                try ad.reducer.charge(n);
            }
            pub fn pipelineValueKind(_: *@This(), _: *const core_model.Request) !core_schema.FieldType {
                // We encode finalized ResultNode stats min/max into f64 encodings in buildCoreOutputs.
                return .f64;
            }
        };
        var adapter = PipeAdapter{ .reducer = self };
        const prepared = try core_pipe.prepare(self.allocator, p_reqs, core_children, ordered, &adapter);
        const core_buckets = try self.buildCoreBuckets(buckets);
        const core_outs = try prepared.run(self.allocator, core_buckets, null, &adapter);

        const res = try self.allocator.alloc(search_agg_tree.PipelineResult, core_outs.len);
        for (core_outs, res) |co, *dr| {
            const val_opt: ?f64 = if (co.value) |v| blk: {
                const f: f64 = @floatCast(v);
                if (!std.math.isFinite(f)) return error.NumericOverflow;
                break :blk f;
            } else null;
            const vals = try self.allocator.alloc(?f64, co.values.len);
            for (co.values, vals) |mv, *dv| {
                dv.* = if (mv) |v| blk: {
                    const f: f64 = @floatCast(v);
                    if (!std.math.isFinite(f)) return error.NumericOverflow;
                    break :blk f;
                } else null;
            }
            dr.* = .{ .name = try self.allocator.dupe(u8, co.name), .value = val_opt, .values = vals };
        }
        return res;
    }

    fn buildStubCoreRequests(self: *GlobalReducer, reqs: []const search_agg_tree.Request) anyerror![]const core_model.Request {
        const out = try self.allocator.alloc(core_model.Request, reqs.len);
        for (reqs, out) |r, *d| {
            const k: @FieldType(core_model.Request, "kind") = switch (r.kind) {
                .stats => .{ .stats = .{} },
                .scripted_metric => .{ .scripted_metric = .{ .initial = &.{}, .map = &.{}, .finalize = .{ .code = &.{} } } },
                .cardinality => .{ .cardinality = .{} },
                .percentiles => .{ .percentiles = .{} },
                .top_hits => .{ .top_hits = .{} },
                .terms => .{ .terms = .{} },
                .facet => .{ .facet = .{} },
                .multi_terms => .{ .multi_terms = .{ .sources = &.{} } },
                .composite => .{ .composite = .{ .sources = &.{} } },
                .ranges => .{ .ranges = &.{} },
                .filters => .{ .filters = &.{} },
                .histogram => .{ .histogram = .{ .interval = .{ .integer = .{ .width = 1 } } } },
                .nested => .{ .nested = .{ .path = &.{} } },
            };
            d.* = .{
                .name = r.name,
                .kind = k,
                .children = try self.buildStubCoreRequests(r.children),
            };
        }
        return out;
    }

    fn buildCoreBuckets(self: *GlobalReducer, buckets: []const search_agg_tree.BucketResult) anyerror![]const core_model.Bucket {
        const out = try self.allocator.alloc(core_model.Bucket, buckets.len);
        for (buckets, out) |b, *db| {
            const ck: core_model.Key = switch (b.key) {
                .filter => |s| .{ .filter = s },
                .term => |s| .{ .term = s },
                .range => |rg| .{ .range = rg.index },
                .histogram_int => |n| .{ .histogram = .{ .integer = n } },
                .histogram_date => |us| .{ .histogram = .{ .integer = us } },
                .histogram_float => |f| .{ .histogram = .{ .float = f } },
                .tuple => .{ .tuple = "" },
            };
            db.* = .{
                .key = ck,
                .doc_count = b.doc_count,
                .value_count = b.value_count,
                .children = try self.buildCoreOutputs(b.children),
            };
        }
        return out;
    }

    fn buildCoreOutputs(self: *GlobalReducer, nodes: []const search_agg_tree.ResultNode) anyerror![]const core_model.Output {
        const out = try self.allocator.alloc(core_model.Output, nodes.len);
        for (nodes, out) |n, *dn| {
            var co = core_model.Output{
                .name = n.name,
                .matched_docs = n.matched_docs,
                .missing_docs = n.missing_docs,
            };
            switch (n.payload) {
                .stats => |st| {
                    co.stats = .{
                        .matched_docs = n.matched_docs,
                        .missing_docs = n.missing_docs,
                        .count = st.count,
                        .min_encoded = if (st.min) |sc| scalarToF64Encoded(sc) else null,
                        .max_encoded = if (st.max) |sc| scalarToF64Encoded(sc) else null,
                        .sum = switch (st.sum) {
                            .unsigned => |v| .{ .unsigned = v },
                            .signed => |v| .{ .signed = v },
                            .real => |v| .{ .float = @floatCast(v) },
                        },
                        .average = st.average,
                    };
                },
                .cardinality => |c| {
                    co.cardinality = c.value;
                    co.cardinality_approximate = c.approximate;
                },
                .scripted_metric => |sm| {
                    co.scripted_metric = .{ .value = if (sm.value) |v| @as(f128, v) else null, .state = &.{} };
                },
                .buckets => |bs| {
                    co.buckets = try self.buildCoreBuckets(bs);
                },
                .nested => |nr| {
                    const nb = try self.allocator.alloc(core_model.Bucket, 1);
                    nb[0] = .{
                        .key = .{ .filter = n.name },
                        .doc_count = nr.doc_count,
                        .value_count = nr.doc_count,
                        .children = try self.buildCoreOutputs(nr.children),
                    };
                    co.buckets = nb;
                },
                .percentiles, .top_hits => {},
            }
            dn.* = co;
        }
        return out;
    }
};

fn scalarToF64Encoded(sc: search_values.Scalar) ?u64 {
    const f: f64 = switch (sc) {
        .unsigned => |v| @floatFromInt(v),
        .signed => |v| @floatFromInt(v),
        .real => |v| @floatCast(v),
        .boolean => |v| if (v) 1.0 else 0.0,
        .bytes => return null,
    };
    if (!std.math.isFinite(f)) return null;
    return core_float.encode(f);
}

fn promoteStatsToF64(col: core_stats.Collector) !core_stats.Collector {
    if (col.kind == .f64) return col;
    var out = core_stats.Collector{
        .kind = .f64,
        .extended = col.extended,
        .mean = col.mean,
        .m2 = col.m2,
        .max_work = col.max_work,
        .matched = col.matched,
        .missing = col.missing,
        .count = col.count,
    };
    const total: f128 = switch (col.kind) {
        .u64, .boolean => @floatFromInt(col.unsigned_sum),
        .i64, .date => @floatFromInt(col.signed_sum),
        .f64, .f32 => col.float_sum + col.correction,
        else => 0,
    };
    out.float_sum = total;
    if (col.min) |lo| {
        const f: f64 = @floatCast(try core_script.decode(col.kind, lo));
        if (std.math.isFinite(f)) out.min = core_float.encode(f);
    }
    if (col.max) |hi| {
        const f: f64 = @floatCast(try core_script.decode(col.kind, hi));
        if (std.math.isFinite(f)) out.max = core_float.encode(f);
    }
    return out;
}

fn findMetricChildIdx(req: *const search_agg_tree.Request, mo: search_agg_tree.MetricOrder) !usize {
    for (req.children, 0..) |ch, i| {
        if (!std.mem.eql(u8, ch.name, mo.child)) continue;
        switch (mo.metric) {
            .script_value => return if (ch.kind == .scripted_metric) i else error.InvalidQuery,
            .cardinality => return if (ch.kind == .cardinality) i else error.InvalidQuery,
            .percentile => {
                if (ch.kind != .percentiles) return error.InvalidQuery;
                const target = mo.percent orelse return error.InvalidQuery;
                for (ch.kind.percentiles.percents) |p| if (p == target) return i;
                return error.InvalidQuery;
            },
            else => {
                if (ch.kind != .stats) return error.InvalidQuery;
                switch (mo.metric) {
                    .variance_population, .variance_sample, .stddev_population, .stddev_sample => if (!ch.kind.stats.extended) return error.InvalidQuery,
                    else => {},
                }
                return i;
            },
        }
    }
    return error.UnknownAggregationMetric;
}

fn decodeOrderEncoded(kind: core_schema.FieldType, encoded: u64) !OrderValue {
    if (!core_typed.validNumericEncoding(kind, encoded)) return error.CorruptFile;
    return switch (kind) {
        .u64, .boolean => .{ .unsigned = encoded },
        .i64, .date => .{ .signed = @as(i64, @bitCast(encoded ^ (@as(u64, 1) << 63))) },
        .f64, .f32 => .{ .float = @as(f128, core_float.decode(encoded)) },
        else => error.NotNumericField,
    };
}

fn widenEncodedToF64(a: A, kind: core_schema.FieldType, values: []const u64) ![]const u64 {
    if (kind == .f64) return values;
    const out = try a.alloc(u64, values.len);
    for (values, out) |enc, *dst| {
        if (!core_typed.validNumericEncoding(kind, enc)) return error.CorruptFile;
        const f: f64 = @floatCast(try core_script.decode(kind, enc));
        if (!std.math.isFinite(f)) return error.NumericOverflow;
        dst.* = core_float.encode(f);
    }
    return out;
}

fn compareOrderVal(lhs: OrderValue, rhs: OrderValue) std.math.Order {
    return switch (lhs) {
        .unsigned => |lu| switch (rhs) {
            .unsigned => |ru| std.math.order(lu, ru),
            .signed => |rs| if (rs < 0) .gt else std.math.order(lu, @as(u128, @intCast(rs))),
            .float => |rf| std.math.order(@as(f128, @floatFromInt(lu)), rf),
        },
        .signed => |ls| switch (rhs) {
            .signed => |rs| std.math.order(ls, rs),
            .unsigned => |ru| if (ls < 0) .lt else std.math.order(@as(u128, @intCast(ls)), ru),
            .float => |rf| std.math.order(@as(f128, @floatFromInt(ls)), rf),
        },
        .float => |lf| switch (rhs) {
            .float => |rf| std.math.order(lf, rf),
            .unsigned => |ru| std.math.order(lf, @as(f128, @floatFromInt(ru))),
            .signed => |rs| std.math.order(lf, @as(f128, @floatFromInt(rs))),
        },
    };
}

fn scalarToOrderValue(sc: search_values.Scalar) ?OrderValue {
    return switch (sc) {
        .unsigned => |v| .{ .unsigned = v },
        .signed => |v| .{ .signed = v },
        .real => |v| .{ .float = v },
        .boolean => |v| .{ .unsigned = if (v) 1 else 0 },
        .bytes => null,
    };
}

/// Total, transitive strict weak order across all `Scalar` variants for
/// cross-kind `top_hits` sorting (numeric < bytes; NaN > finite numeric).
fn compareSortScalar(lhs: search_values.Scalar, rhs: search_values.Scalar) std.math.Order {
    const l_ord = scalarToOrderValue(lhs);
    const r_ord = scalarToOrderValue(rhs);
    if (l_ord != null and r_ord != null) {
        const l_nan = l_ord.? == .float and std.math.isNan(l_ord.?.float);
        const r_nan = r_ord.? == .float and std.math.isNan(r_ord.?.float);
        if (l_nan or r_nan) {
            if (l_nan and r_nan) return .eq;
            return if (l_nan) .gt else .lt;
        }
        return compareOrderVal(l_ord.?, r_ord.?);
    }
    if (l_ord != null) return .lt;
    if (r_ord != null) return .gt;
    return std.mem.order(u8, lhs.bytes, rhs.bytes);
}

fn sortWireTopHits(hits: []agg_wire.WireTopHit, sorts: []const search_agg_tree.TopHitsSort) void {
    std.mem.sort(agg_wire.WireTopHit, hits, sorts, struct {
        fn less(specs: []const search_agg_tree.TopHitsSort, lhs: agg_wire.WireTopHit, rhs: agg_wire.WireTopHit) bool {
            if (specs.len == 0) {
                const ls = lhs.score orelse -std.math.inf(f32);
                const rs = rhs.score orelse -std.math.inf(f32);
                if (ls != rs) return ls > rs;
            } else {
                for (specs, 0..) |spec, si| {
                    if (si < lhs.sort_scalars.len and si < rhs.sort_scalars.len) {
                        const ls_opt = lhs.sort_scalars[si];
                        const rs_opt = rhs.sort_scalars[si];
                        if ((ls_opt != null) != (rs_opt != null)) {
                            return if (spec.missing_first) ls_opt == null else ls_opt != null;
                        }
                        if (ls_opt == null) continue;
                        const cmp = compareSortScalar(ls_opt.?, rs_opt.?);
                        if (cmp != .eq) {
                            return if (spec.desc) cmp == .gt else cmp == .lt;
                        }
                        continue;
                    }
                    if (si >= lhs.sort_vals.len or si >= rhs.sort_vals.len) break;
                    const lv = lhs.sort_vals[si];
                    const rv = rhs.sort_vals[si];
                    if (lv.present != rv.present) {
                        return if (spec.missing_first) !lv.present else lv.present;
                    }
                    if (!lv.present) continue;
                    const cmp: std.math.Order = if (lv.text.len != 0 or rv.text.len != 0 or spec.kind == .string)
                        std.mem.order(u8, lv.text, rv.text)
                    else
                        std.math.order(lv.encoded, rv.encoded);
                    if (cmp != .eq) {
                        return if (spec.desc) cmp == .gt else cmp == .lt;
                    }
                }
            }
            const kcmp = std.mem.order(u8, lhs.kind, rhs.kind);
            if (kcmp != .eq) return kcmp == .lt;
            return std.mem.lessThan(u8, lhs.key, rhs.key);
        }
    }.less);
}

// ---------------------------------------------------------------------------
// Top-Level Distributed Coordinator Orchestrator & Fused Single-Pass Reducer
// ---------------------------------------------------------------------------

fn resolveFieldTypeAcrossSchemas(schemas: []const *const Schema, src: search_agg_tree.FieldSource) !?core_schema.FieldType {
    var resolved: ?core_schema.FieldType = null;
    for (schemas) |sch| {
        if (try resolveFieldSourceOpt(sch, src)) |rf| {
            if (resolved) |prev| {
                if (prev != rf.ft) return error.FieldTypeMismatch;
            } else {
                resolved = rf.ft;
            }
        }
    }
    return resolved;
}

pub fn hasComposite(reqs: []const search_agg_tree.Request) bool {
    for (reqs) |r| {
        if (r.kind == .composite) return true;
        if (r.children.len != 0 and hasComposite(r.children)) return true;
    }
    return false;
}

pub fn hasTopHitsHydration(reqs: []const search_agg_tree.Request) bool {
    for (reqs) |r| {
        if (r.kind == .top_hits) {
            const th = r.kind.top_hits;
            if ((th.source != null and th.source.?.enabled) or th.fields.len != 0) return true;
        }
        if (r.children.len != 0 and hasTopHitsHydration(r.children)) return true;
    }
    return false;
}

pub fn findExactCountRootAgg(reqs: []const search_agg_tree.Request) ?usize {
    for (reqs, 0..) |r, idx| {
        if (r.kind != .nested) return idx;
    }
    return null;
}

pub fn computeSearchQueryHash(query: logical.Query, reqs: []const search_agg_tree.Request) [32]u8 {
    var h = std.crypto.hash.sha2.Sha256.init(.{});
    h.update("burnish-fused-agg-tree-v1");
    h.update(@tagName(query));
    for (reqs) |r| {
        h.update(r.name);
        h.update(@tagName(r.kind));
    }
    return h.finalResult();
}

fn findCompositeDepths(reqs: []const search_agg_tree.Request, depth: usize, depths: *[search_agg_tree.max_depth + 1]bool) void {
    if (depth > search_agg_tree.max_depth) return;
    for (reqs) |r| {
        // Depth-1 leaf composites with `after_key_hex == null` run in 1 bounded pass (`O(size+1)` RAM).
        // Nested composites or paginated/parent composites use depth-by-depth Pass-1 discovery.
        if (r.kind == .composite and (depth != 1 or r.children.len != 0 or r.kind.composite.after_key_hex != null)) depths[depth] = true;
        if (r.children.len != 0) findCompositeDepths(r.children, depth + 1, depths);
    }
}

fn aggTreeNeedsLexicalCorpus(reqs: []const search_agg_tree.Request) bool {
    for (reqs) |r| {
        if (r.kind == .top_hits) {
            const th = r.kind.top_hits;
            if (th.sorts.len == 0) return true;
            for (th.sorts) |s| if (s.kind == .score) return true;
        }
        if (r.children.len != 0 and aggTreeNeedsLexicalCorpus(r.children)) return true;
    }
    return false;
}

fn computeAggQueryHash(kind: []const u8, reqs: []const search_agg_tree.Request) [32]u8 {
    var h = std.crypto.hash.sha2.Sha256.init(.{});
    h.update("burnish-agg-tree-v1");
    h.update(kind);
    for (reqs) |r| {
        h.update(r.name);
        h.update(@tagName(r.kind));
    }
    return h.finalResult();
}

/// Coordinator-owned reducer for non-composite `agg_tree` fused directly into
/// Search `op = 2` (`fragment.execute`) or Window `op = 5` (`executeShardWindow`).
/// Receives shard partials directly with zero `cloneWirePartials` and zero extra RPCs!
pub const FusedReducer = struct {
    allocator: A,
    out_arena: ?*std.heap.ArenaAllocator,
    reducer: GlobalReducer,
    reducer_active: bool = true,
    states: []GlobalState,
    agg_tree: []const search_agg_tree.Request,
    retained_schemas: std.ArrayList(*Schema) = .empty,
    schema_ptrs: std.ArrayList(*const Schema) = .empty,

    pub fn init(
        a: A,
        io: std.Io,
        agg_tree: []const search_agg_tree.Request,
        max_work: usize,
        cancelled: ?*const std.atomic.Value(bool),
    ) !FusedReducer {
        try search_agg_tree.validateRequests(agg_tree);
        const out_arena = try a.create(std.heap.ArenaAllocator);
        errdefer a.destroy(out_arena);
        out_arena.* = .init(a);
        errdefer out_arena.deinit();
        const oa = out_arena.allocator();

        var reducer = GlobalReducer.init(oa, io, agg_tree, max_work, cancelled);
        errdefer reducer.deinit();
        try reducer.prepare(agg_tree, 1);
        const states = try reducer.initStates(agg_tree);
        return .{
            .allocator = a,
            .out_arena = out_arena,
            .reducer = reducer,
            .states = states,
            .agg_tree = agg_tree,
        };
    }

    pub fn deinit(self: *FusedReducer) void {
        if (self.reducer_active) {
            self.reducer.deinit();
            self.reducer_active = false;
        }
        for (self.retained_schemas.items) |s| s.release();
        self.retained_schemas.deinit(self.allocator);
        self.schema_ptrs.deinit(self.allocator);
        if (self.out_arena) |ar| {
            ar.deinit();
            self.allocator.destroy(ar);
            self.out_arena = null;
        }
        self.* = undefined;
    }

    pub fn addSchema(self: *FusedReducer, sch: *const Schema) !void {
        for (self.schema_ptrs.items) |existing| {
            if (existing == sch or std.mem.eql(u8, existing.kind, sch.kind)) return;
        }
        const retained = try @constCast(sch).retain();
        errdefer retained.release();
        try self.retained_schemas.append(self.allocator, retained);
        errdefer _ = self.retained_schemas.pop();
        try self.schema_ptrs.append(self.allocator, retained);
    }

    pub fn mergePartials(self: *FusedReducer, partials: []const agg_wire.WirePartialNode) !void {
        if (partials.len == 0) return;
        try self.reducer.mergeWireNodes(self.states, partials);
    }

    pub fn sink(self: *FusedReducer, query_hash: [32]u8, allow_missing_fields: bool) qt.FusedAggSink {
        return .{
            .ctx = self,
            .agg_tree = self.agg_tree,
            .query_hash = query_hash,
            .allow_missing_fields = allow_missing_fields,
            .addSchema = addSchemaCb,
            .mergePartials = mergePartialsCb,
        };
    }

    fn addSchemaCb(ctx: *anyopaque, sch: *const Schema) anyerror!void {
        const self: *FusedReducer = @ptrCast(@alignCast(ctx));
        return self.addSchema(sch);
    }

    fn mergePartialsCb(ctx: *anyopaque, partials: []const agg_wire.WirePartialNode) anyerror!void {
        const self: *FusedReducer = @ptrCast(@alignCast(ctx));
        return self.mergePartials(partials);
    }

    pub fn finalize(
        self: *FusedReducer,
        a: A,
        env: qt.ExecutionEnv,
        read_ts: hlc.Timestamp,
        existing_hits: []qt.SearchHit,
        existing_source_filter: ?search_inspect.SourceFilter,
        hydrate_outer_hits: bool,
        hydrate_sources_fn: ?HydrateSourcesFn,
    ) !FinalizedAggTree {
        const out_arena = self.out_arena orelse return error.InvalidSearchRequest;
        const oa = out_arena.allocator();
        self.reducer.schema_hints = self.schema_ptrs.items;
        self.reducer.local_exec = env.local_exec;
        const results = try self.reducer.finalize(self.states, 1);

        if (hydrate_sources_fn) |hfn| {
            try hydrateTopHitsTree(a, oa, env, read_ts, self.schema_ptrs.items, self.agg_tree, results, existing_hits, existing_source_filter, hydrate_outer_hits, hfn);
        }

        // Release reducer-owned state (`zones` backed by `out_arena`) BEFORE handing off
        // `out_arena` ownership so LIFO `FusedReducer.deinit()` never touches freed memory.
        if (self.reducer_active) {
            self.reducer.deinit();
            self.reducer_active = false;
        }
        self.out_arena = null;
        return .{ .allocator = a, .arena = out_arena, .nodes = results };
    }
};

pub const KindExecInput = struct {
    kind: []const u8,
    query: logical.Query,
    analytics: search_values.Plan = .{},
    allowed_keys: ?*const qt.KeySet = null,
    membership_sets: []const ?*const qt.KeySet = &.{},
    slot_table: ?slot_columns.Table = null,
    /// Optional pre-gathered corpus evidence & term queries from the preceding Search
    /// phase so fallback `composite` `op = 14` skips duplicate `op = 1` RTTs!
    evidence: ?*const stats_mod.KindCorpusEvidence = null,
    term_queries: []const corpus_mod.TermQuery = &.{},
};

fn queryHasPositionsPattern(q: logical.Query) bool {
    if (q != .plan) return false;
    for (q.plan.nodes) |nd| {
        if (nd == .positions) {
            for (nd.positions.nodes) |pn| {
                if (pn == .pattern) return true;
            }
        }
    }
    return false;
}

pub fn hasFilterPositionsPattern(reqs: []const search_agg_tree.Request) bool {
    for (reqs) |r| {
        if (r.kind == .filters) {
            for (r.kind.filters) |f| {
                if (queryHasPositionsPattern(f.query)) return true;
            }
        }
        if (hasFilterPositionsPattern(r.children)) return true;
    }
    return false;
}

fn collectAndRewriteAggTreeFilters(
    wa: A,
    ksch: ?*const Schema,
    reqs: []const search_agg_tree.Request,
    exps: *std.ArrayList(logical.Query),
    rewrites_opt: ?[]const @import("wimble_kernel").query.corpus.Rewrite,
) anyerror![]const search_agg_tree.Request {
    const out = try wa.dupe(search_agg_tree.Request, reqs);
    for (out) |*r| {
        if (r.kind == .filters) {
            const fs = try wa.dupe(search_agg_tree.FilterSpec, r.kind.filters);
            for (fs) |*f| {
                var fq = if (ksch) |s| try analyzed.lowerQuery(wa, s, f.query) else f.query;
                if (rewrites_opt) |rws| {
                    var dummy: std.ArrayList(logical.Query) = .empty;
                    const prefs = try analyzed.collectPositionsPatterns(wa, fq, &dummy);
                    if (prefs.len != 0) fq = try analyzed.rewritePositionsPatterns(wa, ksch, fq, prefs, rws);
                } else {
                    _ = try analyzed.collectPositionsPatterns(wa, fq, exps);
                }
                f.query = fq;
            }
            r.kind = .{ .filters = fs };
        }
        if (r.children.len != 0) {
            r.children = try collectAndRewriteAggTreeFilters(wa, ksch, r.children, exps, rewrites_opt);
        }
    }
    return out;
}

pub fn executeAggTree(
    a: A,
    env: qt.ExecutionEnv,
    read_ts: hlc.Timestamp,
    kind_inputs: []const KindExecInput,
    agg_tree: []const search_agg_tree.Request,
    hydrate_sources_fn: ?HydrateSourcesFn,
) !FinalizedAggTree {
    return executeAggTreeWithCache(a, env, read_ts, kind_inputs, agg_tree, &.{}, null, hydrate_sources_fn);
}

pub fn executeAggTreeWithCache(
    a: A,
    env: qt.ExecutionEnv,
    read_ts: hlc.Timestamp,
    kind_inputs: []const KindExecInput,
    agg_tree: []const search_agg_tree.Request,
    existing_hits: []qt.SearchHit,
    existing_source_filter: ?search_inspect.SourceFilter,
    hydrate_sources_fn: ?HydrateSourcesFn,
) !FinalizedAggTree {
    if (agg_tree.len == 0) {
        const ar = try a.create(std.heap.ArenaAllocator);
        ar.* = .init(a);
        return .{ .allocator = a, .arena = ar, .nodes = &.{} };
    }
    try search_agg_tree.validateRequests(agg_tree);

    const io = env.io orelse std.Options.debug_io;
    var fused = try FusedReducer.init(a, io, agg_tree, env.work_units, env.cancelled);
    defer fused.deinit();

    var work_arena = std.heap.ArenaAllocator.init(a);
    defer work_arena.deinit();
    const wa = work_arena.allocator();

    var comp_depths: [search_agg_tree.max_depth + 1]bool = @splat(false);
    findCompositeDepths(agg_tree, 1, &comp_depths);
    var has_composite = false;
    for (comp_depths) |d| if (d) {
        has_composite = true;
        break;
    };

    const allow_missing_fields = kind_inputs.len > 1;
    if (allow_missing_fields) {
        var multi_schemas: std.ArrayList(*const Schema) = .empty;
        defer multi_schemas.deinit(a);
        var multi_ret_gens: std.ArrayList(*Generation) = .empty;
        defer {
            for (multi_ret_gens.items) |g| g.release();
            multi_ret_gens.deinit(a);
        }
        var multi_ret_schs: std.ArrayList(*Schema) = .empty;
        defer {
            for (multi_ret_schs.items) |s| s.release();
            multi_ret_schs.deinit(a);
        }
        for (kind_inputs) |ki| {
            var sids = try qt.collectShardIdsForKinds(a, env.meta, &.{ki.kind});
            defer sids.deinit(a);
            var resolved_sch: ?*const Schema = null;
            for (sids.items) |sid| {
                if (qt.findShardHandle(env.local_shards, sid)) |sh| {
                    switch (try sh.acquireGenerationAt(read_ts)) {
                        .ready => |gen| {
                            {
                                errdefer gen.release();
                                try multi_ret_gens.append(a, gen);
                            }
                            resolved_sch = gen.schema();
                            break;
                        },
                        .wait => return error.SnapshotNotReady,
                        .stale => return error.StaleSnapshot,
                    }
                }
            }
            if (resolved_sch == null) {
                if (env.retain_schema) |rs_fn| {
                    const rs = try rs_fn(env.schema_ctx.?, ki.kind);
                    {
                        errdefer rs.release();
                        try multi_ret_schs.append(a, rs);
                    }
                    resolved_sch = rs;
                }
            }
            if (resolved_sch) |s| try multi_schemas.append(a, s);
        }
        if (multi_schemas.items.len != 0) {
            try validateAggTreeAcrossSchemas(a, io, multi_schemas.items, env.similarities, agg_tree);
        }
    }

    var shared_work: usize = 0;

    for (kind_inputs) |ki| {
        const qhash = computeAggQueryHash(ki.kind, agg_tree);

        var shard_ids = try qt.collectShardIdsForKinds(a, env.meta, &.{ki.kind});
        defer shard_ids.deinit(a);
        if (shard_ids.items.len == 0) continue;

        const pinned = try a.alloc(stats_mod.ShardGenSlot, shard_ids.items.len);
        var pinned_n: usize = 0;
        defer {
            for (pinned[0..pinned_n]) |p| if (p.gen) |g| g.release();
            a.free(pinned);
        }
        for (shard_ids.items, 0..) |sid, i| {
            if (qt.findShardHandle(env.local_shards, sid)) |sh| {
                const g = switch (try sh.acquireGenerationAt(read_ts)) {
                    .ready => |gen| gen,
                    .wait => return error.SnapshotNotReady,
                    .stale => return error.StaleSnapshot,
                };
                pinned[i] = .{ .shard_id = sid, .gen = g, .body_reader = sh.bodyReader() };
            } else {
                if (env.remote_rpc == null) return error.IncompleteCoverage;
                pinned[i] = .{ .shard_id = sid, .gen = null };
            }
            pinned_n += 1;
        }

        // Resolve and retain schema for every participating kind (for multi-kind
        // `GlobalReducer` field-type resolution and body-stored `top_hits.fields`).
        var ret_sch: ?*Schema = null;
        defer if (ret_sch) |rs| rs.release();
        const ksch: ?*const Schema = blk_s: {
            for (pinned) |p| if (p.gen) |g| break :blk_s g.schema();
            if (env.retain_schema) |rs_fn| {
                ret_sch = try rs_fn(env.schema_ctx.?, ki.kind);
                break :blk_s ret_sch;
            }
            break :blk_s null;
        };
        if (ksch) |s| try fused.addSchema(s);

        // Strip analytics down to predicates-only on the wire for `op = 14`.
        const pred_analytics: search_values.Plan = if (ki.analytics.predicates.len != 0) .{
            .fields = ki.analytics.fields,
            .expressions = ki.analytics.expressions,
            .predicates = ki.analytics.predicates,
        } else .{};

        var k_query = if (ksch) |s| try analyzed.lowerQuery(wa, s, ki.query) else ki.query;
        const k_analytics = if (ksch != null and pred_analytics.predicates.len != 0)
            try value_plan.resolveAutoKinds(wa, &.{ksch.?}, pred_analytics)
        else
            pred_analytics;

        // Reuse pre-gathered Search `KindCorpusEvidence` whenever provided; otherwise
        // gather only if lexical `top_hits` score, query expansions, or `aggs.filters`
        // `positions.pattern` clauses need cluster-wide dictionary expansion.
        var k_terms: std.ArrayList(corpus_mod.TermQuery) = .empty;
        defer k_terms.deinit(a);
        var ev_owned: ?stats_mod.KindCorpusEvidence = null;
        defer if (ev_owned) |*ev| ev.deinit();
        var eff_ev: ?*const stats_mod.KindCorpusEvidence = ki.evidence;
        var eff_terms: []const corpus_mod.TermQuery = ki.term_queries;
        var k_agg_tree = agg_tree;

        const need_filter_pat = hasFilterPositionsPattern(agg_tree);
        if (eff_ev == null or need_filter_pat) {
            var k_exps: std.ArrayList(logical.Query) = .empty;
            var k_pat_refs: []analyzed.PositionsPatternRef = &.{};
            {
                var prep_sc = execution.Scope{ .cancelled = env.cancelled, .max_work = env.work_units, .local_only = true };
                prep_sc.enterWithParent(null);
                defer prep_sc.leave();
                if (eff_ev == null) {
                    if (try corpus_mod.queryHasExpansion(a, k_query)) {
                        try k_exps.append(wa, k_query);
                    }
                    k_pat_refs = try analyzed.collectPositionsPatterns(wa, k_query, &k_exps);
                }
                if (need_filter_pat) {
                    k_agg_tree = try collectAndRewriteAggTreeFilters(wa, ksch, agg_tree, &k_exps, null);
                }
                if (eff_ev == null and (aggTreeNeedsLexicalCorpus(agg_tree) or k_exps.items.len != 0)) {
                    const agg_term_mode: corpus_mod.CollectMode = if (env.similarities.len != 0) .full else .collection;
                    k_terms = try corpus_mod.collectQueryTermNamesForMode(a, k_query, agg_term_mode);
                }
            }
            if (k_terms.items.len != 0 or k_exps.items.len != 0) {
                ev_owned = try stats_mod.gatherKindCorpusStats(a, env, ki.kind, read_ts, pinned, k_terms.items, &.{}, k_exps.items, &shared_work);
                if (k_pat_refs.len != 0) {
                    k_query = try analyzed.rewritePositionsPatterns(wa, ksch, k_query, k_pat_refs, ev_owned.?.rewrites);
                }
                if (need_filter_pat) {
                    k_agg_tree = try collectAndRewriteAggTreeFilters(wa, ksch, k_agg_tree, &k_exps, ev_owned.?.rewrites);
                }
                if (eff_ev == null) {
                    eff_ev = &ev_owned.?;
                    eff_terms = k_terms.items;
                }
            }
        }

        const eval_ms = hlc.physicalMs(read_ts);
        var page_keys_list: std.ArrayList(agg_wire.PageKeyEntry) = .empty;

        // Early empty-allowlist short-circuit: still validate `agg_tree` against `ksch`, skip shard RPCs!
        if (ki.allowed_keys) |al| {
            if (al.count() == 0) {
                if (!allow_missing_fields) {
                    if (ksch) |s| try validateAggTreeForSchema(a, io, s, env.similarities, agg_tree);
                }
                continue;
            }
        }

        // Pass 1: depth-by-depth composite discovery (only if request has composite nodes).
        if (has_composite) {
            for (comp_depths, 0..) |needed, depth| {
                if (!needed) continue;
                const disc_replies = try fanoutKindAggTree(
                    a,
                    wa,
                    io,
                    env,
                    ki.kind,
                    read_ts,
                    eval_ms,
                    pinned,
                    eff_ev,
                    eff_terms,
                    .discover,
                    @intCast(depth),
                    qhash,
                    k_query,
                    k_analytics,
                    k_agg_tree,
                    ki.allowed_keys,
                    ki.membership_sets,
                    ki.slot_table,
                    page_keys_list.items,
                    allow_missing_fields,
                );
                defer {
                    for (disc_replies) |*dr| dr.deinit();
                    a.free(disc_replies);
                }
                var merged_disc: std.AutoHashMapUnmanaged([32]u8, DiscScopeState) = .empty;
                for (disc_replies) |dr| {
                    for (dr.discoveries) |de| {
                        try mergeDiscoveryEntry(wa, &merged_disc, de.scope, de.size, de.keys);
                    }
                }
                var dit = merged_disc.iterator();
                while (dit.next()) |e| {
                    const keep_lim = @min(e.value_ptr.size +| 1, search_agg_tree.max_buckets_wire + 1);
                    const fin = try finalizeDiscScopeKeys(wa, e.value_ptr, keep_lim);
                    try page_keys_list.append(wa, .{ .scope = e.key_ptr.*, .keys = fin.keys });
                }
            }
        }

        // Pass 2 (or sole Pass when no composite): parallel `.collect` across all shards!
        const replies = try fanoutKindAggTree(
            a,
            wa,
            io,
            env,
            ki.kind,
            read_ts,
            eval_ms,
            pinned,
            eff_ev,
            eff_terms,
            .collect,
            0,
            qhash,
            k_query,
            k_analytics,
            k_agg_tree,
            ki.allowed_keys,
            ki.membership_sets,
            ki.slot_table,
            page_keys_list.items,
            allow_missing_fields,
        );
        defer {
            for (replies) |*rep| rep.deinit();
            a.free(replies);
        }
        // Reduce shard partials directly into `fused` with ZERO `cloneWirePartials`!
        for (replies) |rep| {
            if (rep.partials.len != 0) {
                try fused.mergePartials(rep.partials);
            }
        }
    }

    return try fused.finalize(a, env, read_ts, existing_hits, existing_source_filter, false, hydrate_sources_fn);
}

fn fanoutKindAggTree(
    a: A,
    wa: A,
    io: std.Io,
    env: qt.ExecutionEnv,
    kind: []const u8,
    read_ts: hlc.Timestamp,
    eval_ms: u64,
    pinned: []const stats_mod.ShardGenSlot,
    evidence: ?*const stats_mod.KindCorpusEvidence,
    term_queries: []const corpus_mod.TermQuery,
    mode: agg_wire.Mode,
    depth: u32,
    query_hash: [32]u8,
    query: logical.Query,
    analytics: search_values.Plan,
    agg_tree: []const search_agg_tree.Request,
    allowed_keys: ?*const qt.KeySet,
    membership_sets: []const ?*const qt.KeySet,
    slot_table: ?slot_columns.Table,
    page_keys: []const agg_wire.PageKeyEntry,
    allow_missing_fields: bool,
) ![]agg_wire.RemoteAggTreeReply {
    const full_allowed: ?[]const []const u8 = if (allowed_keys) |ak| blk: {
        const ks = try wa.alloc([]const u8, ak.map.count());
        var it = ak.map.keyIterator();
        var i: usize = 0;
        while (it.next()) |kp| : (i += 1) ks[i] = kp.*;
        break :blk ks;
    } else null;

    var mem_maps: []?*const std.StringHashMapUnmanaged(void) = &.{};
    var full_mems: [][]const []const u8 = &.{};
    if (membership_sets.len != 0) {
        mem_maps = try wa.alloc(?*const std.StringHashMapUnmanaged(void), membership_sets.len);
        full_mems = try wa.alloc([]const []const u8, membership_sets.len);
        for (membership_sets, mem_maps, full_mems) |ms_opt, *dm, *ds| {
            if (ms_opt) |ms| {
                dm.* = &ms.map;
                const ks = try wa.alloc([]const u8, ms.map.count());
                var it = ms.map.keyIterator();
                var i: usize = 0;
                while (it.next()) |kp| : (i += 1) ks[i] = kp.*;
                ds.* = ks;
            } else {
                dm.* = null;
                ds.* = &.{};
            }
        }
    }

    const LocalSlotPlan = struct {
        slot_idx: usize,
        shard_slot_table: ?slot_columns.Table,
        corpus_in: Corpus.Input,
    };

    var local_plans: std.ArrayList(LocalSlotPlan) = .empty;
    var remote_sids: std.ArrayList(u64) = .empty;
    var remote_reqs: std.ArrayList(agg_wire.RemoteAggTreeReq) = .empty;

    for (pinned, 0..) |p, idx| {
        const shard_allowed: ?[]const []const u8 = if (full_allowed) |fa| blk_sa: {
            const filtered = try qt.filterKeysForShard(wa, env.meta, p.shard_id, kind, fa);
            if (filtered.len == 0) {
                // Skip shard with 0 routed allowed keys!
                continue;
            }
            break :blk_sa filtered;
        } else null;

        const shard_slots: ?slot_columns.Table = if (slot_table) |st|
            try qt.sliceSlotTableForShard(wa, env.meta, p.shard_id, kind, st)
        else
            null;

        if (p.gen) |g| {
            const corpus_in = try qt.buildLocalCorpusInput(
                wa,
                g.schema(),
                if (evidence) |ev| ev.total_docs else 0,
                if (evidence) |ev| ev.field_stats else &.{},
                if (evidence != null) term_queries else &.{},
                if (evidence) |ev| ev.term_stats else &.{},
                if (evidence) |ev| ev.extra_terms else &.{},
                if (evidence) |ev| ev.rewrites else &.{},
            );
            try local_plans.append(wa, .{
                .slot_idx = idx,
                .shard_slot_table = shard_slots,
                .corpus_in = corpus_in,
            });
        } else {
            var shard_mems: [][]const []const u8 = &.{};
            if (full_mems.len != 0) {
                shard_mems = try wa.alloc([]const []const u8, full_mems.len);
                for (full_mems, shard_mems) |fm, *dst| {
                    dst.* = if (fm.len != 0)
                        try qt.filterKeysForShard(wa, env.meta, p.shard_id, kind, fm)
                    else
                        &.{};
                }
            }
            try remote_sids.append(wa, p.shard_id);
            try remote_reqs.append(wa, .{
                .mode = mode,
                .depth = depth,
                .query_hash = query_hash,
                .query = query,
                .analytics = analytics,
                .agg_tree = agg_tree,
                .corpus_live_documents = if (evidence) |ev| ev.total_docs else 0,
                .corpus_fields = if (evidence) |ev| ev.field_stats else &.{},
                .corpus_terms = if (evidence) |ev| ev.full_term_queries else term_queries,
                .corpus_term_stats = if (evidence) |ev| ev.full_term_stats else &.{},
                .corpus_rewrites = if (evidence) |ev| ev.rewrites else &.{},
                .allowed_keys = shard_allowed,
                .membership_sets = shard_mems,
                .slot_table = shard_slots,
                .page_keys = page_keys,
                .allow_missing_fields = allow_missing_fields,
                .work_units = env.work_units,
                .workspace_bytes = env.workspace_bytes,
            });
        }
    }

    const total = local_plans.items.len + remote_sids.items.len;
    if (total == 0) return try a.alloc(agg_wire.RemoteAggTreeReply, 0);

    const out = try a.alloc(agg_wire.RemoteAggTreeReply, total);
    var filled: usize = 0;
    errdefer {
        for (out[0..filled]) |*rep| rep.deinit();
        a.free(out);
    }

    const LocalAggTask = struct {
        a: A,
        io: std.Io,
        gen: *Generation,
        req: ShardAggTreeRequest,
        corpus_in: Corpus.Input,
        cancelled: ?*const std.atomic.Value(bool),
        res: ?agg_wire.RemoteAggTreeReply = null,
        err: ?anyerror = null,
        group: *qt.ParallelGroup(@This()) = undefined,
        work_node: executor.Node = undefined,
        submitted: bool = false,

        pub fn execute(self: *@This()) void {
            self.res = executeShardAggTree(self.a, self.io, self.gen, self.req, self.corpus_in, self.cancelled) catch |e| {
                self.err = e;
                return;
            };
        }
    };

    const tasks = try a.alloc(LocalAggTask, local_plans.items.len);
    defer {
        for (tasks) |*tk| if (tk.res) |*r| r.deinit();
        a.free(tasks);
    }
    for (local_plans.items, tasks) |lp, *tk| {
        tk.* = .{
            .a = a,
            .io = io,
            .gen = pinned[lp.slot_idx].gen.?,
            .req = .{
                .mode = mode,
                .depth = depth,
                .query_hash = query_hash,
                .similarities = env.similarities,
                .query = query,
                .analytics = analytics,
                .agg_tree = agg_tree,
                .allowed_keys = if (allowed_keys) |ak| &ak.map else null,
                .membership_sets = mem_maps,
                .slot_table = lp.shard_slot_table,
                .page_keys = page_keys,
                .allow_missing_fields = allow_missing_fields,
                .eval_ms = eval_ms,
                .work_units = env.work_units,
                .workspace_bytes = env.workspace_bytes,
            },
            .corpus_in = lp.corpus_in,
            .cancelled = env.cancelled,
        };
    }

    // Overlap local CPU shard execution (`work_exec`) with remote `op = 14` network RPCs
    // only when the caller is NOT already running on `work_exec` (prevents cooperative deadlock).
    var agg_overlap: qt.LocalRemoteOverlap(LocalAggTask) = .{};
    defer agg_overlap.deinit();
    agg_overlap.start(tasks, env, remote_sids.items.len != 0, false);
    try agg_overlap.checkNonOverlappedErrors(tasks);

    // 1. Remote shards in 1-RTT parallel batch while local shards run concurrently (when overlapped).
    if (remote_sids.items.len != 0) {
        const rpc = env.remote_rpc orelse return error.IncompleteCoverage;
        const batch_fn = rpc.execute_agg_tree orelse return error.IncompleteCoverage;
        const reps = try batch_fn(rpc.context, a, remote_sids.items, read_ts, remote_reqs.items, env.cancelled);
        var transferred: usize = 0;
        errdefer {
            for (reps[transferred..]) |*rep| rep.deinit();
            a.free(reps);
        }
        if (reps.len != remote_sids.items.len) return error.RemoteRpcFailed;
        for (reps) |rep| {
            out[filled] = rep;
            filled += 1;
            transferred += 1;
        }
        a.free(reps);
    }

    // 2. Finish any remaining local tasks and join overlapped parallel workers.
    try agg_overlap.finish(tasks);

    for (tasks) |*tk| {
        out[filled] = tk.res.?;
        tk.res = null;
        filled += 1;
    }

    return out;
}

// ---------------------------------------------------------------------------
// Unified 1-Wave `top_hits` `_source` & `ZS-301` Body-Stored Field Hydration
// ---------------------------------------------------------------------------

const TopHitHydrateTarget = struct {
    spec: *const search_agg_tree.Request,
    dst: *search_agg_tree.TopHit,
    need_source: bool,
    need_body_fields: bool,
};

fn fieldSourceNeedsBodyStoreForKind(schemas: []const *const Schema, hit_kind: ?[]const u8, f: search_agg_tree.FieldSource) bool {
    if (f.json != null or f.spatial != null) return false;
    for (schemas) |sch| {
        if (hit_kind) |hk| if (!std.mem.eql(u8, sch.kind, hk)) continue;
        const ns = sch.native.borrow();
        if (ns.fieldByName(f.field)) |fid| {
            const raw_def = ns.field(fid);
            const needs_stored = (!raw_def.type.isNumeric() and
                raw_def.type != .binary and raw_def.type != .json and
                (!raw_def.fast or (raw_def.type != .text and raw_def.type != .string)));
            if (needs_stored and sch.isUserStored(fid)) return true;
        }
        if (hit_kind != null) return false;
    }
    return false;
}

fn specNeedsBodyFields(schemas: []const *const Schema, th: search_agg_tree.TopHitsSpec) bool {
    for (th.fields) |f| {
        if (fieldSourceNeedsBodyStoreForKind(schemas, null, f)) return true;
    }
    return false;
}

fn collectAllTopHitHydrateTargets(
    a: A,
    schemas: []const *const Schema,
    reqs: []const search_agg_tree.Request,
    results: []const search_agg_tree.ResultNode,
    out: *std.ArrayList(TopHitHydrateTarget),
) anyerror!void {
    if (reqs.len != results.len) return;
    for (reqs, results) |*req, res| {
        if (req.kind == .top_hits and res.payload == .top_hits) {
            const th = req.kind.top_hits;
            const need_src = th.source != null and th.source.?.enabled;
            const need_bf = specNeedsBodyFields(schemas, th);
            if (need_src or need_bf) {
                for (@constCast(res.payload.top_hits)) |*h| {
                    try out.append(a, .{
                        .spec = req,
                        .dst = h,
                        .need_source = need_src,
                        .need_body_fields = need_bf,
                    });
                }
            }
            continue;
        }
        if (res.payload == .buckets and req.children.len != 0) {
            for (res.payload.buckets) |b| {
                try collectAllTopHitHydrateTargets(a, schemas, req.children, b.children, out);
            }
        }
        if (res.payload == .nested and req.children.len != 0) {
            try collectAllTopHitHydrateTargets(a, schemas, req.children, res.payload.nested.children, out);
        }
    }
}

fn sourceFilterEqlLocal(x: search_inspect.SourceFilter, y: search_inspect.SourceFilter) bool {
    if (x.enabled != y.enabled or x.include_references != y.include_references) return false;
    if (x.includes.len != y.includes.len or x.excludes.len != y.excludes.len) return false;
    for (x.includes, y.includes) |xi, yi| if (!std.mem.eql(u8, xi, yi)) return false;
    for (x.excludes, y.excludes) |xe, ye| if (!std.mem.eql(u8, xe, ye)) return false;
    return true;
}

fn sourceFilterCoversLocal(have: search_inspect.SourceFilter, want: search_inspect.SourceFilter) bool {
    if (!want.enabled) return true;
    if (!have.enabled) return false;
    if (want.include_references and !have.include_references) return false;
    if (have.includes.len == 0 and have.excludes.len == 0) return true;
    return sourceFilterEqlLocal(have, want);
}

fn jsonScalarToValue(oa: A, val: std.json.Value) !?search_values.Scalar {
    return switch (val) {
        .null => null,
        .bool => |b| .{ .boolean = b },
        .integer => |i| if (i >= 0) .{ .unsigned = @intCast(i) } else .{ .signed = i },
        .float => |f| .{ .real = f },
        .number_string => |s| .{ .bytes = try oa.dupe(u8, s) },
        .string => |s| .{ .bytes = try oa.dupe(u8, s) },
        .object, .array => .{ .bytes = try std.json.Stringify.valueAlloc(oa, val, .{}) },
    };
}

fn extractBodyFieldScalars(oa: A, fields_obj: std.json.ObjectMap, fname: []const u8) ![]const search_values.Scalar {
    const val = fields_obj.get(fname) orelse return &.{};
    if (val == .array) {
        var list: std.ArrayList(search_values.Scalar) = .empty;
        for (val.array.items) |item| {
            if (try jsonScalarToValue(oa, item)) |sc| try list.append(oa, sc);
        }
        return list.items;
    }
    if (try jsonScalarToValue(oa, val)) |sc| {
        const out = try oa.alloc(search_values.Scalar, 1);
        out[0] = sc;
        return out;
    }
    return &.{};
}

fn projectCanonicalSourceJson(
    oa: A,
    raw_json: []const u8,
    parsed_root: std.json.Value,
    filter: search_inspect.SourceFilter,
) ![]const u8 {
    if (filter.includes.len == 0 and filter.excludes.len == 0 and filter.include_references) {
        return try oa.dupe(u8, raw_json);
    }
    if (parsed_root != .object) return try oa.dupe(u8, raw_json);
    var out: std.ArrayList(u8) = .empty;
    try out.appendSlice(oa, "{\"fields\":{");
    var emitted: usize = 0;
    if (parsed_root.object.get("fields")) |fv| {
        if (fv == .object) {
            var it = fv.object.iterator();
            while (it.next()) |e| {
                if (!filter.allowsField(e.key_ptr.*)) continue;
                if (emitted != 0) try out.append(oa, ',');
                const kjson = try std.json.Stringify.valueAlloc(oa, e.key_ptr.*, .{});
                try out.appendSlice(oa, kjson);
                try out.append(oa, ':');
                const vjson = try std.json.Stringify.valueAlloc(oa, e.value_ptr.*, .{});
                try out.appendSlice(oa, vjson);
                emitted += 1;
            }
        }
    }
    try out.append(oa, '}');
    if (filter.include_references) {
        if (parsed_root.object.get("references")) |rv| {
            if (rv == .object) {
                var ref_emitted: usize = 0;
                var rit = rv.object.iterator();
                while (rit.next()) |re| {
                    if (!filter.allowsField(re.key_ptr.*)) continue;
                    if (ref_emitted == 0) {
                        try out.appendSlice(oa, ",\"references\":{");
                    } else {
                        try out.append(oa, ',');
                    }
                    const rkjson = try std.json.Stringify.valueAlloc(oa, re.key_ptr.*, .{});
                    try out.appendSlice(oa, rkjson);
                    try out.append(oa, ':');
                    const rvjson = try std.json.Stringify.valueAlloc(oa, re.value_ptr.*, .{});
                    try out.appendSlice(oa, rvjson);
                    ref_emitted += 1;
                }
                if (ref_emitted != 0) try out.append(oa, '}');
            }
        }
    }
    try out.append(oa, '}');
    return out.items;
}

fn hydrateTopHitsTree(
    a: A,
    oa: A,
    env: qt.ExecutionEnv,
    read_ts: hlc.Timestamp,
    schemas: []const *const Schema,
    reqs: []const search_agg_tree.Request,
    results: []const search_agg_tree.ResultNode,
    existing_hits: []qt.SearchHit,
    existing_source_filter: ?search_inspect.SourceFilter,
    hydrate_outer_hits: bool,
    hydrate_fn: HydrateSourcesFn,
) anyerror!void {
    var targets: std.ArrayList(TopHitHydrateTarget) = .empty;
    defer targets.deinit(a);
    try collectAllTopHitHydrateTargets(a, schemas, reqs, results, &targets);
    const need_outer = hydrate_outer_hits and existing_hits.len != 0 and existing_source_filter != null and existing_source_filter.?.enabled;
    if (targets.items.len == 0 and !need_outer) return;

    // Decide one unified `SourceFilter` for the single deduplicated `op = 9` wave
    // covering BOTH deferred outer Search hits (if any) AND `top_hits` targets.
    var any_body_fields = false;
    var any_inc_refs = false;
    var single_filter: ?search_inspect.SourceFilter = null;
    var filters_uniform = true;
    if (need_outer) {
        const osf = existing_source_filter.?;
        if (osf.include_references) any_inc_refs = true;
        single_filter = osf;
    }
    for (targets.items) |tgt| {
        if (tgt.need_body_fields) any_body_fields = true;
        if (tgt.need_source) {
            const sf = tgt.spec.kind.top_hits.source.?;
            if (sf.include_references) any_inc_refs = true;
            if (single_filter) |prev| {
                if (!sourceFilterEqlLocal(prev, sf)) filters_uniform = false;
            } else {
                single_filter = sf;
            }
        }
    }
    const fetch_filter: search_inspect.SourceFilter = if (!any_body_fields and filters_uniform and single_filter != null)
        single_filter.?
    else
        .{ .enabled = true, .include_references = any_inc_refs };
    const need_per_spec_project = any_body_fields or !filters_uniform;

    // Reuse already-hydrated Search `existing_hits` `_source` whenever NOT deferred and its filter covers `fetch_filter`!
    var cache_arena = std.heap.ArenaAllocator.init(a);
    defer cache_arena.deinit();
    const ca = cache_arena.allocator();

    const CachedDoc = struct {
        raw_json: []const u8,
        parsed: ?std.json.Value = null,
        needs_project: bool = false,
    };
    var doc_cache: std.StringHashMapUnmanaged(CachedDoc) = .empty;
    if (!need_outer) {
        if (existing_source_filter) |esf| {
            if (sourceFilterCoversLocal(esf, fetch_filter)) {
                const reuse_needs_project = !sourceFilterEqlLocal(esf, fetch_filter);
                for (existing_hits) |eh| {
                    const src = eh.source_json orelse continue;
                    const ck = try std.fmt.allocPrint(ca, "{s}\x00{s}", .{ eh.kind, eh.key });
                    try doc_cache.put(ca, ck, .{ .raw_json = src, .needs_project = reuse_needs_project });
                }
            }
        }
    }

    // Collect deduplicated `(kind, key)` misses across BOTH deferred outer hits AND `top_hits` into ONE single `op = 9` wave!
    var miss_hits: std.ArrayList(qt.SearchHit) = .empty;
    defer {
        for (miss_hits.items) |h| qt.freeSearchHit(a, h);
        miss_hits.deinit(a);
    }
    var seen_miss: std.StringHashMapUnmanaged(void) = .empty;
    if (need_outer) {
        for (existing_hits) |eh| {
            const ck = try std.fmt.allocPrint(ca, "{s}\x00{s}", .{ eh.kind, eh.key });
            if (seen_miss.contains(ck)) continue;
            try seen_miss.put(ca, ck, {});
            const kc = try a.dupe(u8, eh.kind);
            errdefer a.free(kc);
            const keyc = try a.dupe(u8, eh.key);
            errdefer a.free(keyc);
            try miss_hits.append(a, .{
                .kind = kc,
                .key = keyc,
                .score = eh.score,
            });
        }
    }
    for (targets.items) |tgt| {
        const ck = try std.fmt.allocPrint(ca, "{s}\x00{s}", .{ tgt.dst.kind, tgt.dst.key });
        if (doc_cache.contains(ck) or seen_miss.contains(ck)) continue;
        try seen_miss.put(ca, ck, {});
        const kc = try a.dupe(u8, tgt.dst.kind);
        errdefer a.free(kc);
        const keyc = try a.dupe(u8, tgt.dst.key);
        errdefer a.free(keyc);
        try miss_hits.append(a, .{
            .kind = kc,
            .key = keyc,
            .score = tgt.dst.score orelse 0,
        });
    }

    if (miss_hits.items.len != 0) {
        try hydrate_fn(a, env, read_ts, miss_hits.items, fetch_filter);
        for (miss_hits.items) |mh| {
            if (mh.source_json) |src| {
                const ck = try std.fmt.allocPrint(ca, "{s}\x00{s}", .{ mh.kind, mh.key });
                try doc_cache.put(ca, ck, .{ .raw_json = try ca.dupe(u8, src) });
            }
        }
    }

    // Populate deferred outer Search hits (allocated in `a`, owned by `SearchOutput`).
    if (need_outer) {
        const osf = existing_source_filter.?;
        const outer_needs_project = !sourceFilterEqlLocal(fetch_filter, osf);
        for (existing_hits) |*eh| {
            const ck = try std.fmt.allocPrint(ca, "{s}\x00{s}", .{ eh.kind, eh.key });
            const entry = doc_cache.getPtr(ck) orelse continue;
            if (eh.source_json) |old| {
                a.free(old);
                eh.source_json = null;
            }
            if (!outer_needs_project) {
                eh.source_json = try a.dupe(u8, entry.raw_json);
            } else {
                if (entry.parsed == null) {
                    entry.parsed = try std.json.parseFromSliceLeaky(std.json.Value, ca, entry.raw_json, .{ .allocate = .alloc_if_needed });
                }
                const projected = try projectCanonicalSourceJson(ca, entry.raw_json, entry.parsed.?, osf);
                eh.source_json = try a.dupe(u8, projected);
            }
        }
    }

    // Populate `_source` and any `ZS-301` body-stored `top_hits.fields` (parsing each unique doc at most once!).
    for (targets.items) |tgt| {
        const ck = try std.fmt.allocPrint(ca, "{s}\x00{s}", .{ tgt.dst.kind, tgt.dst.key });
        const entry = doc_cache.getPtr(ck) orelse continue;
        const th = tgt.spec.kind.top_hits;

        const project_this_source = need_per_spec_project or entry.needs_project;
        const need_parse = tgt.need_body_fields or (tgt.need_source and project_this_source);
        if (need_parse and entry.parsed == null) {
            entry.parsed = try std.json.parseFromSliceLeaky(std.json.Value, ca, entry.raw_json, .{ .allocate = .alloc_if_needed });
        }

        if (tgt.need_source) {
            const sf = th.source.?;
            if (!project_this_source) {
                tgt.dst.source_json = try oa.dupe(u8, entry.raw_json);
            } else {
                tgt.dst.source_json = try projectCanonicalSourceJson(oa, entry.raw_json, entry.parsed.?, sf);
            }
        }

        if (tgt.need_body_fields) {
            const fields_obj_opt: ?std.json.ObjectMap = if (entry.parsed) |root|
                (if (root == .object) (if (root.object.get("fields")) |fv| (if (fv == .object) fv.object else null) else null) else null)
            else
                null;
            tgt.dst.fields = try mergeTopHitBodyFields(oa, schemas, tgt.dst.kind, th.fields, tgt.dst.fields, fields_obj_opt);
        }
    }
}

/// Rebuild `top_hits.fields` preserving exact requested `requested_fields` order,
/// merging Core-projected fields (verified by exact field name so a multi-kind
/// omitted earlier field never consumes a later fast field out of order, `ZS-388`)
/// with body-stored fields extracted from `_source`.
fn mergeTopHitBodyFields(
    oa: A,
    schemas: []const *const Schema,
    kind: []const u8,
    requested_fields: []const search_agg_tree.FieldSource,
    core_fields: []const search_agg_tree.TopHitField,
    fields_obj_opt: ?std.json.ObjectMap,
) ![]const search_agg_tree.TopHitField {
    var merged_fields: std.ArrayList(search_agg_tree.TopHitField) = .empty;
    var core_idx: usize = 0;
    for (requested_fields) |f| {
        if (fieldSourceNeedsBodyStoreForKind(schemas, kind, f)) {
            const vals: []const search_values.Scalar = if (fields_obj_opt) |fo|
                try extractBodyFieldScalars(oa, fo, f.field)
            else
                &.{};
            try merged_fields.append(oa, .{ .name = try oa.dupe(u8, f.field), .values = vals });
        } else if (core_idx < core_fields.len and std.mem.eql(u8, core_fields[core_idx].name, f.field)) {
            try merged_fields.append(oa, core_fields[core_idx]);
            core_idx += 1;
        }
    }
    return merged_fields.items;
}

test "multi-kind GlobalReducer field type resolution and cross-kind conflict detection" {
    const a = std.testing.allocator;
    const envs = @import("../../runtime/environment.zig");
    const root_env = try envs.Environment.create(a, std.testing.io, null);
    defer root_env.destroy() catch unreachable;

    var s1_raw = core_schema.Schema.init(a);
    defer s1_raw.deinit();
    _ = try s1_raw.addField(.{ .name = "only_a", .type = .string, .fast = true });
    _ = try s1_raw.addField(.{ .name = "price", .type = .u64, .fast = true });
    const s1 = try Schema.create(root_env, "kind_a", &s1_raw, &.{});
    defer s1.release();

    var s2_raw = core_schema.Schema.init(a);
    defer s2_raw.deinit();
    _ = try s2_raw.addField(.{ .name = "only_b", .type = .i64, .fast = true });
    _ = try s2_raw.addField(.{ .name = "price", .type = .f64, .fast = true });
    const s2 = try Schema.create(root_env, "kind_b", &s2_raw, &.{});
    defer s2.release();

    const schemas = [_]*const Schema{ s1, s2 };
    // Field present ONLY on second kind (`kind_b`, NOT primary `kind_a`) resolves cleanly!
    const only_b_ft = try resolveFieldTypeAcrossSchemas(&schemas, .{ .field = "only_b" });
    try std.testing.expectEqual(@as(?core_schema.FieldType, .i64), only_b_ft);
    // Field present on both with conflicting types returns `error.FieldTypeMismatch`!
    try std.testing.expectError(error.FieldTypeMismatch, resolveFieldTypeAcrossSchemas(&schemas, .{ .field = "price" }));
    // Internal system fields fail closed even across multi-kind schemas!
    const internal_name = s1.native.borrow().field(s1.user_fields).name;
    try std.testing.expectError(error.UnknownField, resolveFieldTypeAcrossSchemas(&schemas, .{ .field = internal_name }));
}

test "ZS-373 sortWireTopHits heterogeneous numeric and auto mixed strict weak order" {
    const sorts = [_]search_agg_tree.TopHitsSort{
        .{ .kind = .auto, .desc = false, .missing_first = false },
    };
    var hits = [_]agg_wire.WireTopHit{
        .{ .kind = "k_str", .key = "s1", .sort_scalars = &.{.{ .bytes = "alpha" }} },
        .{ .kind = "k_u64", .key = "u1", .sort_scalars = &.{.{ .unsigned = 100 }} },
        .{ .kind = "k_i64", .key = "i1", .sort_scalars = &.{.{ .signed = -5 }} },
        .{ .kind = "k_f64", .key = "f1", .sort_scalars = &.{.{ .real = 12.5 }} },
        .{ .kind = "k_nil", .key = "n1", .sort_scalars = &.{null} },
        .{ .kind = "k_str", .key = "s2", .sort_scalars = &.{.{ .bytes = "beta" }} },
    };
    sortWireTopHits(&hits, &sorts);
    try std.testing.expectEqualStrings("i1", hits[0].key);
    try std.testing.expectEqualStrings("f1", hits[1].key);
    try std.testing.expectEqualStrings("u1", hits[2].key);
    try std.testing.expectEqualStrings("s1", hits[3].key);
    try std.testing.expectEqualStrings("s2", hits[4].key);
    try std.testing.expectEqualStrings("n1", hits[5].key);
}

test "ZS-373 multi-kind partial-field agg validation and exact u64 preservation" {
    const a = std.testing.allocator;
    const envs = @import("../../runtime/environment.zig");
    const root_env = try envs.Environment.create(a, std.testing.io, null);
    defer root_env.destroy() catch unreachable;

    var s1_raw = core_schema.Schema.init(a);
    defer s1_raw.deinit();
    _ = try s1_raw.addField(.{ .name = "price", .type = .u64, .fast = true });
    const s1 = try Schema.create(root_env, "kind_a", &s1_raw, &.{});
    defer s1.release();

    var s2_raw = core_schema.Schema.init(a);
    defer s2_raw.deinit();
    _ = try s2_raw.addField(.{ .name = "title", .type = .string, .fast = true });
    const s2 = try Schema.create(root_env, "kind_b", &s2_raw, &.{});
    defer s2.release();

    const schemas = [_]*const Schema{ s1, s2 };
    const reqs = [_]search_agg_tree.Request{
        .{ .name = "price_stats", .kind = .{ .stats = .{ .source = .{ .field = "price" } } } },
    };
    const bogus = [_]search_agg_tree.Request{
        .{ .name = "nope", .kind = .{ .stats = .{ .source = .{ .field = "does_not_exist" } } } },
    };
    try validateAggTreeAcrossSchemas(a, std.testing.io, &schemas, &.{}, &reqs);
    try std.testing.expectError(error.UnknownField, validateAggTreeAcrossSchemas(a, std.testing.io, &schemas, &.{}, &bogus));

    // Merging a missing-field kind's zero-count partial with kind_a's exact u64 partial preserves u64 sum/min/max!
    var fused = try FusedReducer.init(a, std.testing.io, &reqs, 100_000, null);
    defer fused.deinit();
    var tmp_arena = std.heap.ArenaAllocator.init(a);
    defer tmp_arena.deinit();
    const missing_node = try buildMissingFieldPartial(tmp_arena.allocator(), &reqs[0], 7);
    const exact_u64_val: u64 = (1 << 60) + 123;
    const present_node = agg_wire.WirePartialNode{
        .name = "price_stats",
        .matched_docs = 1,
        .missing_docs = 0,
        .payload = .{ .stats = .{
            .kind = @intFromEnum(core_schema.FieldType.u64),
            .extended = false,
            .matched = 1,
            .missing = 0,
            .count = 1,
            .min = exact_u64_val,
            .max = exact_u64_val,
            .unsigned_sum = exact_u64_val,
            .signed_sum = 0,
            .float_sum = 0,
            .correction = 0,
            .mean = @floatFromInt(exact_u64_val),
            .m2 = 0,
        } },
    };
    try fused.mergePartials(&.{missing_node});
    try fused.mergePartials(&.{present_node});
    const out = try fused.reducer.finalize(fused.states, 1);
    try std.testing.expectEqual(@as(u64, 8), out[0].matched_docs);
    try std.testing.expectEqual(@as(u64, 7), out[0].missing_docs);
    try std.testing.expectEqual(search_values.Scalar{ .unsigned = exact_u64_val }, out[0].payload.stats.min.?);
    try std.testing.expectEqual(search_values.Sum{ .unsigned = exact_u64_val }, out[0].payload.stats.sum);

    // Multi-kind `cardinality` with `missing_bucket = true` must emit the Core missing sentinel
    // (`&.{0}`) in both `.exact` and `.hll` modes whenever a schema lacking the field matches docs.
    const card_reqs = [_]search_agg_tree.Request{
        .{ .name = "card_exact", .kind = .{ .cardinality = .{ .source = .{ .field = "price" }, .mode = .exact, .missing_bucket = true } } },
        .{ .name = "card_hll", .kind = .{ .cardinality = .{ .source = .{ .field = "price" }, .mode = .hll, .precision = 12, .missing_bucket = true } } },
    };
    var card_fused = try FusedReducer.init(a, std.testing.io, &card_reqs, 100_000, null);
    defer card_fused.deinit();
    const miss_exact = try buildMissingFieldPartial(tmp_arena.allocator(), &card_reqs[0], 3);
    const miss_hll = try buildMissingFieldPartial(tmp_arena.allocator(), &card_reqs[1], 3);
    const present_key = [_]u8{ 1, 0, 0, 0, 0, 0, 0, 0, 42 };
    const present_hll_regs = try tmp_arena.allocator().alloc(u8, try core_hll.registerCount(12));
    @memset(present_hll_regs, 0);
    core_hll.addHash(present_hll_regs, 12, std.hash.Wyhash.hash(0, &present_key));
    const pres_exact = agg_wire.WirePartialNode{
        .name = "card_exact",
        .matched_docs = 1,
        .missing_docs = 0,
        .payload = .{ .cardinality = .{ .exact = &.{&present_key} } },
    };
    const pres_hll = agg_wire.WirePartialNode{
        .name = "card_hll",
        .matched_docs = 1,
        .missing_docs = 0,
        .payload = .{ .cardinality = .{ .hll = .{ .precision = 12, .registers = present_hll_regs } } },
    };
    try card_fused.mergePartials(&.{ miss_exact, miss_hll });
    try card_fused.mergePartials(&.{ pres_exact, pres_hll });
    const card_out = try card_fused.reducer.finalize(card_fused.states, 1);
    try std.testing.expectEqual(@as(u64, 2), card_out[0].payload.cardinality.value);
    try std.testing.expectEqual(@as(u64, 2), card_out[1].payload.cardinality.value);
    try std.testing.expectEqual(@as(u64, 3), card_out[0].missing_docs);
    try std.testing.expectEqual(@as(u64, 3), card_out[1].missing_docs);
}

test "ZS-388 mergeTopHitBodyFields preserves requested order when multi-kind omits an earlier field" {
    const a = std.testing.allocator;
    const envs = @import("../../runtime/environment.zig");
    const root_env = try envs.Environment.create(a, std.testing.io, null);
    defer root_env.destroy() catch unreachable;

    var sa_raw = core_schema.Schema.init(a);
    defer sa_raw.deinit();
    _ = try sa_raw.addField(.{ .name = "only_a", .type = .string, .fast = true });
    _ = try sa_raw.addField(.{ .name = "common_fast", .type = .u64, .fast = true });
    const sa = try Schema.create(root_env, "kind_a", &sa_raw, &.{});
    defer sa.release();

    var sb_raw = core_schema.Schema.init(a);
    defer sb_raw.deinit();
    _ = try sb_raw.addField(.{ .name = "only_b_stored", .type = .text, .stored = true, .fast = false });
    _ = try sb_raw.addField(.{ .name = "common_fast", .type = .u64, .fast = true });
    const sb = try Schema.create(root_env, "kind_b", &sb_raw, &.{});
    defer sb.release();

    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const oa = arena.allocator();

    const parsed = try std.json.parseFromSliceLeaky(
        std.json.Value,
        oa,
        "{\"fields\":{\"only_b_stored\":\"hello world\",\"common_fast\":7}}",
        .{ .allocate = .alloc_if_needed },
    );
    const schemas = [_]*const Schema{ sa, sb };
    const req_fields = [_]search_agg_tree.FieldSource{
        .{ .field = "only_a" },
        .{ .field = "only_b_stored" },
        .{ .field = "common_fast" },
    };
    const core_fields = [_]search_agg_tree.TopHitField{
        .{ .name = "common_fast", .values = &.{.{ .unsigned = 7 }} },
    };
    const merged = try mergeTopHitBodyFields(
        oa,
        &schemas,
        "kind_b",
        &req_fields,
        &core_fields,
        parsed.object.get("fields").?.object,
    );
    try std.testing.expectEqual(@as(usize, 2), merged.len);
    try std.testing.expectEqualStrings("only_b_stored", merged[0].name);
    try std.testing.expectEqualStrings("hello world", merged[0].values[0].bytes);
    try std.testing.expectEqualStrings("common_fast", merged[1].name);
    try std.testing.expectEqual(@as(u64, 7), merged[1].values[0].unsigned);
}

test "ZS-457 parallel range-partitioned exact sorted_terms merge matches sequential and opt-in shard_size reports exact error bound" {
    const a = std.testing.allocator;
    const result_json = @import("../../sdk/result_json.zig");
    var tmp_arena = std.heap.ArenaAllocator.init(a);
    defer tmp_arena.deinit();
    const ta = tmp_arena.allocator();

    // Build 4 synthetic sorted shard runs totaling 6,000 entries (>= 4096 parallel threshold)
    // with overlapping and disjoint keys and deterministic counts.
    var shard_runs: [4]agg_wire.WireSortedTerms = undefined;
    var shard_matched: [4]u64 = .{ 0, 0, 0, 0 };
    for (0..4) |si| {
        var blob: std.ArrayList(u8) = .empty;
        var ends: std.ArrayList(u32) = .empty;
        var docs: std.ArrayList(u64) = .empty;
        for (0..1500) |j| {
            // Mix overlapping keys (j % 3 == 0) and shard-specific keys so all 4 partitions merge both.
            const key_id = if (j % 3 == 0) j else j * 4 + si;
            var kbuf: [16]u8 = undefined;
            const k = std.fmt.bufPrint(&kbuf, "k_{d:0>6}", .{key_id}) catch unreachable;
            if (ends.items.len > 0) {
                const prev_start: usize = if (ends.items.len >= 2) ends.items[ends.items.len - 2] else 0;
                const prev_k = blob.items[prev_start..ends.items[ends.items.len - 1]];
                if (std.mem.eql(u8, prev_k, k)) {
                    docs.items[docs.items.len - 1] += @as(u64, (j % 7) + 1);
                    shard_matched[si] += @as(u64, (j % 7) + 1);
                    continue;
                }
            }
            const c: u64 = @as(u64, (j % 7) + 1) + (if (key_id == 42 or key_id == 900) @as(u64, 50) else 0);
            try blob.appendSlice(ta, k);
            try ends.append(ta, @intCast(blob.items.len));
            try docs.append(ta, c);
            shard_matched[si] += c;
        }
        shard_runs[si] = .{ .blob = blob.items, .ends = ends.items, .docs = docs.items };
    }

    const reqs = [_]search_agg_tree.Request{
        .{ .name = "high_card", .kind = .{ .terms = .{ .source = .{ .field = "seller" }, .size = 10 } } },
    };

    // 1. Sequential exact merge (`local_exec = null`)
    var seq_fused = try FusedReducer.init(a, std.testing.io, &reqs, 50_000_000, null);
    defer seq_fused.deinit();
    for (0..4) |si| {
        const node = agg_wire.WirePartialNode{
            .name = "high_card",
            .matched_docs = shard_matched[si],
            .missing_docs = 0,
            .payload = .{ .sorted_terms = shard_runs[si] },
        };
        try seq_fused.mergePartials(&.{node});
    }
    const seq_out = try seq_fused.reducer.finalize(seq_fused.states, 1);

    // 2. Parallel range-partitioned exact merge (`local_exec != null`)
    const envs = @import("../../runtime/environment.zig");
    const root_env = try envs.Environment.create(a, std.testing.io, null);
    defer root_env.destroy() catch unreachable;
    const plan = executor.Plan{ .lane = .cpu, .workers = 4, .data_nodes = 32, .progress_nodes = 8 };
    const exec = try executor.Executor.create(root_env, plan, try plan.stackBytes());
    defer exec.destroy();
    var par_fused = try FusedReducer.init(a, std.testing.io, &reqs, 50_000_000, null);
    defer par_fused.deinit();
    par_fused.reducer.local_exec = exec;
    for (0..4) |si| {
        const node = agg_wire.WirePartialNode{
            .name = "high_card",
            .matched_docs = shard_matched[si],
            .missing_docs = 0,
            .payload = .{ .sorted_terms = shard_runs[si] },
        };
        try par_fused.mergePartials(&.{node});
    }
    const par_out = try par_fused.reducer.finalize(par_fused.states, 1);

    try std.testing.expect(seq_out[0].other_docs_exact);
    try std.testing.expect(par_out[0].other_docs_exact);
    try std.testing.expectEqual(@as(u64, 0), seq_out[0].doc_count_error_upper_bound);
    try std.testing.expectEqual(@as(u64, 0), par_out[0].doc_count_error_upper_bound);
    try std.testing.expectEqual(seq_out[0].other_docs, par_out[0].other_docs);
    try std.testing.expectEqual(seq_out[0].payload.buckets.len, par_out[0].payload.buckets.len);
    for (seq_out[0].payload.buckets, par_out[0].payload.buckets) |sb, pb| {
        try std.testing.expectEqualStrings(sb.key.term, pb.key.term);
        try std.testing.expectEqual(sb.doc_count, pb.doc_count);
    }

    // 3. Explicit opt-in approximate `shard_size` propagates `truncated_docs` and `doc_count_error_upper_bound`.
    const approx_reqs = [_]search_agg_tree.Request{
        .{ .name = "approx_terms", .kind = .{ .terms = .{ .source = .{ .field = "seller" }, .size = 2, .shard_size = 2 } } },
    };
    var approx_fused = try FusedReducer.init(a, std.testing.io, &approx_reqs, 1_000_000, null);
    defer approx_fused.deinit();
    const s0 = agg_wire.WirePartialNode{
        .name = "approx_terms",
        .matched_docs = 25,
        .missing_docs = 0,
        .payload = .{ .sorted_terms = .{
            .blob = "ab",
            .ends = &.{ 1, 2 },
            .docs = &.{ 10, 6 },
            .truncated_docs = 9,
            .max_dropped_count = 4,
        } },
    };
    const s1 = agg_wire.WirePartialNode{
        .name = "approx_terms",
        .matched_docs = 20,
        .missing_docs = 0,
        .payload = .{ .sorted_terms = .{
            .blob = "ac",
            .ends = &.{ 1, 2 },
            .docs = &.{ 8, 5 },
            .truncated_docs = 7,
            .max_dropped_count = 3,
        } },
    };
    try approx_fused.mergePartials(&.{s0});
    try approx_fused.mergePartials(&.{s1});
    const approx_out = try approx_fused.reducer.finalize(approx_fused.states, 1);
    try std.testing.expect(!approx_out[0].other_docs_exact);
    try std.testing.expectEqual(@as(u64, 7), approx_out[0].doc_count_error_upper_bound);
    // Total matched = 45; top-2 kept are a=18, b=6 (sum=24); other_docs = 9 + 7 + 5 (evicted c) = 21.
    try std.testing.expectEqual(@as(u64, 21), approx_out[0].other_docs);
    try std.testing.expectEqualStrings("a", approx_out[0].payload.buckets[0].key.term);
    try std.testing.expectEqual(@as(u64, 18), approx_out[0].payload.buckets[0].doc_count);

    // JSON formatting emits `doc_count_error_upper_bound` when `!other_docs_exact`.
    var aw = std.Io.Writer.Allocating.init(a);
    defer aw.deinit();
    try result_json.writeSearchResult(&aw.writer, .{
        .view = 0,
        .cut = 0,
        .count = 45,
        .hits = &.{},
        .agg_tree = approx_out,
    });
    const jbytes = aw.written();
    try std.testing.expect(std.mem.indexOf(u8, jbytes, "\"other_docs_exact\":false") != null);
    try std.testing.expect(std.mem.indexOf(u8, jbytes, "\"doc_count_error_upper_bound\":7") != null);

    // 4. Multi-part shard merger preserves `truncated_docs` and `doc_count_error_upper_bound`
    // even when one part emits truncated `.sorted_terms` and another part emits `.buckets`.
    var part_arena = std.heap.ArenaAllocator.init(a);
    defer part_arena.deinit();
    const pa = part_arena.allocator();
    var part_merger = GlobalReducer.init(pa, std.testing.io, &approx_reqs, 1_000_000, null);
    defer part_merger.deinit();
    try part_merger.prepare(&approx_reqs, 1);
    const p_states = try part_merger.initStates(&approx_reqs);
    const p_buckets = agg_wire.WirePartialNode{
        .name = "approx_terms",
        .matched_docs = 12,
        .missing_docs = 0,
        .payload = .{ .buckets = &.{
            .{ .key = .{ .term = "b" }, .doc_count = 7, .value_count = 7 },
            .{ .key = .{ .term = "d" }, .doc_count = 5, .value_count = 5 },
        } },
    };
    try part_merger.mergeWireNodes(p_states, &.{s0});
    try part_merger.mergeWireNodes(p_states, &.{p_buckets});
    const exported = try part_merger.exportWireNodes(pa, p_states);
    try std.testing.expectEqual(@as(usize, 1), exported.len);
    try std.testing.expect(exported[0].payload == .sorted_terms);
    try std.testing.expectEqual(@as(u64, 9), exported[0].payload.sorted_terms.truncated_docs);
    try std.testing.expectEqual(@as(u64, 4), exported[0].payload.sorted_terms.max_dropped_count);

    var coord_fused = try FusedReducer.init(a, std.testing.io, &approx_reqs, 1_000_000, null);
    defer coord_fused.deinit();
    try coord_fused.mergePartials(exported);
    const coord_out = try coord_fused.reducer.finalize(coord_fused.states, 1);
    try std.testing.expect(!coord_out[0].other_docs_exact);
    try std.testing.expectEqual(@as(u64, 4), coord_out[0].doc_count_error_upper_bound);
    // Shard total = 25 + 12 = 37; kept top-2 are b=13, a=10 (sum=23); other_docs = 9 + 5 (evicted d) = 14.
    try std.testing.expectEqual(@as(u64, 14), coord_out[0].other_docs);
    try std.testing.expectEqualStrings("b", coord_out[0].payload.buckets[0].key.term);
    try std.testing.expectEqual(@as(u64, 13), coord_out[0].payload.buckets[0].doc_count);
}
