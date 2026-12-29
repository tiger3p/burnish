//! Distributed HLC Candidate-Window (`Search.window`) Execution & Multi-Source Fusion.
//!
//! Single Responsibility (`PROD-REQUIREMENTS L77-84` + `client-protocol.md L237-250`):
//! - Gathers per-kind 2-phase global BM25/TF-IDF + multi-branch Sparse IDF + live
//!   dictionary expansion statistics via `hlc_query_stats.gatherKindCorpusStats`.
//! - Computes full-population `count` & `aggregates` over `E_match` (`query` +
//!   `relations` + `analytics.predicates`), never truncated to `window.size`.
//! - Preserves Core HNSW unfiltered sub-linear `O(ef_search * log N)` graph search
//!   when `query == .match_all`, `allowed_keys == null`, and `predicates.len == 0`.
//! - Fuses global branch Top-K windows via RRF or DBSF (`window_merge.Merge`) and
//!   materializes terminal `analytics.scoring` (`.base_score` = global fusion score),
//!   `order`, and `projection` on owning shards with strict snapshot-isolation checks.
const std = @import("std");
const A = std.mem.Allocator;
const hlc = @import("../journal/hlc.zig");
const Generation = @import("../read/generation.zig").Generation;
const Part = @import("../native/part.zig").Part;
const Core = @import("wimble_kernel").query.frame.api;
const row_api = @import("wimble_kernel").query.frame.rows;
const Corpus = @import("wimble_kernel").query.corpus;
const membership_core = @import("wimble_kernel").query.membership;
const IndexReader = @import("wimble_kernel").index.read.reader.IndexReader;
const execution = @import("wimble_kernel").runtime.execution;
const core_memory = @import("wimble_kernel").runtime.memory;
const executor = @import("../../runtime/executor.zig");
const collector_mod = @import("../query/collector.zig");
const aggregate = @import("../query/aggregate.zig");
const predicate = @import("../query/predicate.zig");
const value_plan = @import("../query/value_plan.zig");
const vector_query = @import("../query/vector.zig");
const similarity = @import("../query/similarity.zig");
const model_features = @import("../query/model_features.zig");
const model_window = @import("../query/model_window.zig");
const slot_columns = @import("../query/slot_columns.zig");
const window_source = @import("../query/window_source.zig");
const window_merge = @import("../query/window_merge.zig");
const window_topk = @import("../query/window_topk.zig");
const mmr_mod = @import("../query/mmr.zig");
const analyzed = @import("../query/analyzed.zig");
const membership_mod = @import("../query/membership.zig");
const rel_expand = @import("../query/relation_expand.zig");
const Schema = @import("../source/schema.zig").Schema;
const vector_contract = @import("wimble_kernel").vector.search;
const vector_extra = @import("wimble_kernel").vector.extra;
const logical = @import("../../protocol/search/query.zig");
const search_values = @import("../../protocol/search/values.zig");
const search_window = @import("../../protocol/search/window.zig");
const search_model = @import("../../protocol/search/model.zig");
const search_nested_hits = @import("../../protocol/search/nested_hits.zig");
const search_retrieve_ext = @import("../../protocol/search/retrieve_ext.zig");
const search_agg_tree = @import("../../protocol/search/agg_tree.zig");
const client_types = @import("../../protocol/client/types.zig");
const corpus_mod = @import("hlc_query_corpus.zig");
const stats_mod = @import("hlc_query_stats.zig");
const qt = @import("hlc_query_types.zig");
const agg_wire = @import("agg_tree_wire.zig");
const agg_tree_exec = @import("hlc_query_agg_tree.zig");
const rel_exec = @import("hlc_query_relations.zig");
const hlc_query = @import("hlc_query.zig");

const ExecutionEnv = qt.ExecutionEnv;
const KeySet = qt.KeySet;
const SearchHit = qt.SearchHit;
const SearchOutput = qt.SearchOutput;
const FieldStat = corpus_mod.FieldStat;
const TermQuery = corpus_mod.TermQuery;
const TermStat = corpus_mod.TermStat;
const SparseVectorStats = corpus_mod.SparseVectorStats;

pub const ShardWindowRequest = struct {
    similarities: []const similarity.Entry = &.{},
    query: logical.Query,
    analytics: search_values.Plan = .{},
    branches: []const search_window.Branch,
    branch_vector_stats: []const ?SparseVectorStats,
    branch_score_thresholds: []const ?f32 = &.{},
    allowed_keys: ?*const std.StringHashMapUnmanaged(void) = null,
    membership_sets: []const ?*const std.StringHashMapUnmanaged(void) = &.{},
    slot_table: ?slot_columns.Table = null,
    eval_ms: ?u64 = null,
    model_features_check: []const search_model.Feature = &.{},
    agg_tree: []const search_agg_tree.Request = &.{},
    agg_tree_query_hash: [32]u8 = @splat(0),
    agg_tree_allow_missing_fields: bool = false,
    io: ?std.Io = null,
    workspace_bytes: usize = 64 * 1024 * 1024,
    work_units: usize = 500_000_000,
    shared_work_used: ?*std.atomic.Value(usize) = null,
    total_work_ceiling: usize = 500_000_000,
    /// Optional worker pool for parallel intra-shard Part/Branch fan-out.
    /// Never used recursively inside the same pool.
    /// Caller allocator `a` MUST be thread-safe whenever `part_exec != null`.
    part_exec: ?*executor.Executor = null,
    /// Optional peer executor whose active tasks count toward CPU saturation when
    /// deciding whether idle workers on `part_exec` may steal fan-out tasks.
    busy_exec: ?*const executor.Executor = null,
};

fn buildAddressesMembership(
    a: A,
    scratch: A,
    reader: *const IndexReader,
    matched: []const Core.model.Address,
) !*membership_core.PreparedMembership {
    const segments = try scratch.alloc(membership_core.Input, reader.segments.len);
    const lists = try scratch.alloc(std.ArrayList(u32), segments.len);
    @memset(lists, .empty);
    var pending_charge: usize = 0;
    for (matched) |addr| {
        pending_charge += 1;
        if (pending_charge >= 256) {
            try execution.charge(pending_charge);
            pending_charge = 0;
        }
        try lists[addr.segment].append(scratch, addr.doc);
    }
    if (pending_charge != 0) try execution.charge(pending_charge);
    for (reader.segments, lists, segments) |seg, ids_list, *out| {
        out.* = .{ .docs = seg.meta.num_docs, .values = .{ .ids = ids_list.items } };
    }
    var domain: ?membership_core.OwnedDomain = try membership_core.OwnedDomain.create(a, segments);
    defer if (domain) |*d| d.deinit();
    return reader.adoptMembership(a, &domain);
}

fn chargeSharedAtomic(shared: *std.atomic.Value(usize), ceiling: usize, delta: usize) !void {
    if (delta == 0) return;
    while (true) {
        const cur = shared.load(.monotonic);
        if (delta > ceiling -| cur) return error.QueryTooComplex;
        if (shared.cmpxchgWeak(cur, cur + delta, .monotonic, .monotonic) == null) return;
    }
}

const WindowPartEnv = struct {
    schema: *const Schema,
    similarities: []const similarity.Entry,
    branches: []const search_window.Branch,
    lowered_branches: []const ?@import("wimble_kernel").query.model.Query,
    prepared_vecs: []const ?vector_query.Prepared,
    prepared_corpus: *const Corpus.PreparedCorpus,
    corpus_binding: [32]u8,
    branch_score_thresholds: []const ?f32,
    workspace_bytes: usize,
    cancelled: ?*const std.atomic.Value(bool),
};

const PartBranchHit = struct {
    ordinal: u64,
    key: []const u8,
    score: f32,
};

const PartBranchStats = struct {
    ann_segments: u64 = 0,
    exact_segments: u64 = 0,
    visited_nodes: u64 = 0,
    fallback_segments: u64 = 0,
    distance_evaluations: u64 = 0,
    live_filter_matches: u64 = 0,
};

const PartBranchResult = struct {
    hits: std.ArrayList(PartBranchHit) = .empty,
    stats: PartBranchStats = .{},
};

fn addBranchStats(bo: *qt.RemoteWindowBranchReply, s: PartBranchStats) !void {
    bo.ann_segments = try std.math.add(u64, bo.ann_segments, s.ann_segments);
    bo.exact_segments = try std.math.add(u64, bo.exact_segments, s.exact_segments);
    bo.visited_nodes = try std.math.add(u64, bo.visited_nodes, s.visited_nodes);
    bo.fallback_segments = try std.math.add(u64, bo.fallback_segments, s.fallback_segments);
    bo.distance_evaluations = try std.math.add(u64, bo.distance_evaluations, s.distance_evaluations);
}

/// Single branch execution core shared by sequential execution, Part-parallel
/// fan-out, and single-Part Branch-parallel Hybrid fan-out.
fn executeBranchOnPart(
    env: *const WindowPartEnv,
    a: A,
    scratch: A,
    part: *const Part,
    reader: *const IndexReader,
    seg_keys: []const Core.PreparedTieOrder.SegmentKeys,
    bi: usize,
    part_mems_const: []const ?*const membership_core.PreparedMembership,
    eligibility_mask: ?*const membership_core.PreparedMembership,
    direct_filter_q: ?*const Core.model.PreparedQuery,
    rem_work: usize,
    hit_sink: anytype,
) !PartBranchStats {
    const br = env.branches[bi];
    const br_min_score: ?f32 = if (bi < env.branch_score_thresholds.len) env.branch_score_thresholds[bi] else null;
    var stats = PartBranchStats{};

    if (br.source == .lexical) {
        const has_mem_slots = part_mems_const.len != 0;
        const part_br = if (has_mem_slots)
            try predicate.lowerWithMemberships(scratch, env.schema, .{ .plan = br.source.lexical }, env.similarities, part_mems_const)
        else
            env.lowered_branches[bi].?;
        var bq = try reader.prepareWith(scratch, part_br, .{
            .membership = eligibility_mask,
            .corpus = env.prepared_corpus,
            .allow_embedded_membership = has_mem_slots,
            .demand = .collection,
        });
        defer bq.deinit();
        const bframe = try Core.ExecutionFrame.prepare(scratch, reader, .{
            .source = .{ .query = &bq },
            .score_context = env.corpus_binding,
            .tie = part.key_order,
            .order = &.{.{ .key = .score, .desc = true }},
        });
        defer bframe.release();
        var bchild = execution.Scope{ .cancelled = env.cancelled, .max_work = rem_work, .local_only = true };
        var bfound = try Core.collect(reader, bframe, .{ .limit = br.size, .min_score = br_min_score }, null, a, scratch, &bchild);
        defer bfound.deinit();

        try hit_sink.reserve(bfound.entries.len);
        for (bfound.entries) |entry| {
            const key = try seg_keys[entry.hit.segment_ord].key(entry.hit.doc_id);
            const ord = (@as(u64, entry.hit.segment_ord) << 32) | @as(u64, entry.hit.doc_id);
            try hit_sink.add(ord, key, entry.hit.score);
        }
        return stats;
    }

    const pvec = env.prepared_vecs[bi] orelse return stats;
    if (pvec.fid == null) return stats;
    const vscoring = try pvec.forReader(reader);
    defer vscoring.release();

    var filter_q: ?Core.model.PreparedQuery = if (direct_filter_q == null and eligibility_mask != null)
        try reader.prepareWith(scratch, .{ .root = .match_all }, .{ .membership = eligibility_mask.? })
    else
        null;
    defer if (filter_q) |*fq| fq.deinit();
    const active_filter_q: ?*const Core.model.PreparedQuery = direct_filter_q orelse if (filter_q) |*fq| fq else null;

    const nav = br.navigation;
    const eff_ef = nav.ef_search orelse br.size;
    const default_visit_limit: u32 = @intCast(@min(rem_work, @max(@as(usize, 10_000), eff_ef *| 64)));
    const vres = try Core.vectorWindow(
        reader,
        vscoring,
        active_filter_q,
        part.key_order,
        br.size,
        .{
            .mode = switch (nav.mode) {
                .automatic => .automatic,
                .exact => .exact,
                .ann => .ann,
            },
            .ef_search = eff_ef,
            .visit_limit = nav.visit_limit orelse default_visit_limit,
            .max_workspace_bytes = env.workspace_bytes,
            .max_work = rem_work,
            .max_distance_evaluations = rem_work,
            .cancelled = env.cancelled,
            .min_score = br_min_score,
        },
        a,
        scratch,
    );
    defer a.free(vres.hits);

    stats = .{
        .ann_segments = vres.stats.ann_segments,
        .exact_segments = vres.stats.exact_segments,
        .visited_nodes = vres.stats.visited_nodes,
        .fallback_segments = vres.stats.fallback_segments,
        .distance_evaluations = vres.stats.distance_evaluations,
        .live_filter_matches = vres.stats.live_filter_matches,
    };

    try hit_sink.reserve(vres.hits.len);
    for (vres.hits) |entry| {
        const key = try seg_keys[entry.segment_ord].key(entry.doc_id);
        const ord = (@as(u64, entry.segment_ord) << 32) | @as(u64, entry.doc_id);
        try hit_sink.add(ord, key, entry.score);
    }
    return stats;
}

/// Pure single-shard candidate-window execution kernel over an immutable `*Generation`.
pub fn executeShardWindow(
    a: A,
    generation: *const Generation,
    request: ShardWindowRequest,
    corpus_input: Corpus.Input,
    cancelled: ?*const std.atomic.Value(bool),
) !qt.RemoteWindowReply {
    if (request.work_units == 0) return error.InvalidQueryBudget;
    std.debug.assert(request.branches.len == request.branch_vector_stats.len);

    const eff_budget: usize = if (request.shared_work_used) |sw| blk: {
        const cur = sw.load(.monotonic);
        if (cur >= request.total_work_ceiling) return error.QueryTooComplex;
        break :blk @min(request.work_units, request.total_work_ceiling - cur);
    } else request.work_units;

    var scope = execution.Scope{ .cancelled = cancelled, .max_work = eff_budget, .local_only = true };
    scope.enterWithParent(null);
    defer scope.leave();

    const schema = generation.schema();
    var plan_arena = std.heap.ArenaAllocator.init(a);
    defer plan_arena.deinit();
    const pa = plan_arena.allocator();

    // Validate complete analytics plan + any `model_rerank` feature bindings upfront
    // so invalid field types or bindings fail fast even when 0 documents match!
    const mf_checked = try model_features.Prepared.init(pa, schema, request.analytics, request.model_features_check);
    _ = try value_plan.prepare(pa, schema, mf_checked.plan);

    const has_pre_consumers = request.analytics.predicates.len != 0 or request.analytics.aggregates.len != 0;
    const pre_analytics = search_values.Plan{
        .fields = if (has_pre_consumers) request.analytics.fields else &.{},
        .expressions = if (has_pre_consumers) request.analytics.expressions else &.{},
        .predicates = request.analytics.predicates,
        .aggregates = request.analytics.aggregates,
    };
    const pre_vp = try value_plan.prepare(pa, schema, pre_analytics);
    const has_mem_slots = request.membership_sets.len != 0;
    const dummy_mems: []const ?*const membership_core.PreparedMembership = if (has_mem_slots) blk_dm: {
        const arr = try pa.alloc(?*const membership_core.PreparedMembership, request.membership_sets.len);
        @memset(arr, null);
        break :blk_dm arr;
    } else &.{};
    const lowered_outer = try predicate.lowerWithMemberships(pa, schema, request.query, request.similarities, dummy_mems);

    const lowered_branches = try pa.alloc(?@import("wimble_kernel").query.model.Query, request.branches.len);
    for (request.branches, lowered_branches) |br, *lb| {
        if (br.source == .lexical) {
            lb.* = try predicate.lowerWithMemberships(pa, schema, .{ .plan = br.source.lexical }, request.similarities, dummy_mems);
        } else {
            lb.* = null;
        }
    }

    const prepared_corpus = try Corpus.PreparedCorpus.create(a, schema.native, corpus_input);
    defer prepared_corpus.destroy();

    const prepared_vecs = try a.alloc(?vector_query.Prepared, request.branches.len);
    @memset(prepared_vecs, null);
    defer {
        for (prepared_vecs) |*pv| if (pv.*) |*v| v.deinit();
        a.free(prepared_vecs);
    }
    for (request.branches, request.branch_vector_stats, prepared_vecs) |br, bvs, *pv| {
        if (br.source == .vector) {
            const local_vs: ?vector_query.Statistics = if (bvs) |vs| blk: {
                const fid = try vector_query.field(schema, br.source.vector) orelse break :blk null;
                break :blk .{ .field = fid, .documents = vs.documents, .dimensions = vs.dimensions };
            } else null;
            const rem_vec_prep = eff_budget -| scope.work.load(.monotonic);
            if (rem_vec_prep == 0) return error.QueryTooComplex;
            pv.* = try vector_query.Prepared.create(
                a,
                schema,
                br.source.vector,
                local_vs,
                corpus_input.binding,
                request.workspace_bytes,
                rem_vec_prep,
                cancelled,
            );
        }
    }

    var collector = collector_mod.Collector.initWith(a, 0, pre_analytics);
    defer collector.deinit();

    const heaps = try a.alloc(window_topk.TopK, request.branches.len);
    defer a.free(heaps);
    for (heaps, request.branches) |*heap, br| heap.* = .init(a, br.size);
    defer for (heaps) |*heap| heap.deinit();

    const out_arena = try a.create(std.heap.ArenaAllocator);
    errdefer a.destroy(out_arena);
    out_arena.* = .init(a);
    errdefer out_arena.deinit();
    const oa = out_arena.allocator();

    const branch_out = try oa.alloc(qt.RemoteWindowBranchReply, request.branches.len);
    for (branch_out) |*bo| bo.* = .{ .hits = &.{} };

    const has_agg_tree = request.agg_tree.len != 0;
    var agg_collector: ?agg_tree_exec.PartCollector = if (has_agg_tree)
        try agg_tree_exec.PartCollector.init(
            a,
            request.io orelse std.Options.debug_io,
            schema,
            request.similarities,
            request.agg_tree,
            request.agg_tree_query_hash,
            eff_budget,
            request.workspace_bytes,
            cancelled,
            has_mem_slots,
            request.agg_tree_allow_missing_fields,
            out_arena,
        )
    else
        null;
    defer if (agg_collector) |*ac| ac.deinit();

    var ttl_expired: ?std.StringHashMapUnmanaged(void) = if (request.eval_ms) |ems|
        try generation.collectExpiredKeysAt(a, ems)
    else
        null;
    defer if (ttl_expired) |*m| m.deinit(a);
    const ex_ptr: ?*const std.StringHashMapUnmanaged(void) = if (ttl_expired) |*m| m else null;
    const has_filter_mask = (request.allowed_keys != null or ex_ptr != null);

    if (request.allowed_keys == null or request.allowed_keys.?.count() != 0) {
        const win_env = WindowPartEnv{
            .schema = schema,
            .similarities = request.similarities,
            .branches = request.branches,
            .lowered_branches = lowered_branches,
            .prepared_vecs = prepared_vecs,
            .prepared_corpus = prepared_corpus,
            .corpus_binding = corpus_input.binding,
            .branch_score_thresholds = request.branch_score_thresholds,
            .workspace_bytes = request.workspace_bytes,
            .cancelled = cancelled,
        };
        const BufferedHitSink = struct {
            a: A,
            out: *std.ArrayList(PartBranchHit),
            fn reserve(self: *@This(), n: usize) !void {
                try self.out.ensureTotalCapacity(self.a, self.out.items.len + n);
            }
            fn add(self: *@This(), ordinal: u64, key: []const u8, score: f32) !void {
                self.out.appendAssumeCapacity(.{ .ordinal = ordinal, .key = key, .score = score });
            }
        };
        const DirectHeapSink = struct {
            heap: *window_topk.TopK,
            kind: []const u8,
            part_ord: u32,
            fn reserve(_: *@This(), _: usize) !void {}
            fn add(self: *@This(), ordinal: u64, key: []const u8, score: f32) !void {
                try self.heap.add(.{
                    .location = .{ .root = 0, .unit = self.part_ord, .ordinal = ordinal },
                    .kind = self.kind,
                    .key = key,
                    .score = score,
                });
            }
        };

        const unrestricted_eligibility = !has_mem_slots and
            lowered_outer.root == .match_all and
            !has_filter_mask and
            pre_vp.predicates.len == 0;

        const direct_vector_filter = !unrestricted_eligibility and
            !has_mem_slots and
            !has_filter_mask and
            pre_vp.predicates.len == 0 and
            pre_vp.aggregates.len == 0 and
            !has_agg_tree and
            request.branches.len == 1 and
            request.branches[0].size != 0 and
            request.branches[0].source == .vector and
            prepared_vecs[0] != null and
            prepared_vecs[0].?.fid != null;

        const can_parallel_parts = (unrestricted_eligibility or direct_vector_filter) and
            !has_mem_slots and
            !has_filter_mask and
            pre_vp.predicates.len == 0 and
            pre_vp.aggregates.len == 0 and
            !has_agg_tree and
            request.part_exec != null and
            !request.part_exec.?.isCurrent();

        const ActivePart = struct { part: *const Part, ord: u32 };
        var part_list: std.ArrayList(ActivePart) = .empty;
        defer part_list.deinit(a);
        if (can_parallel_parts) {
            var pit = generation.native().iterator();
            var pord: u32 = 0;
            while (pit.next()) |pt| : (pord += 1) {
                if (pt.snapshot.reader().numDocs() != 0) {
                    try part_list.append(a, .{ .part = pt, .ord = pord });
                }
            }
        }
        const fanout_by_part = part_list.items.len >= 2;
        const task_count: usize = if (fanout_by_part)
            part_list.items.len
        else if (part_list.items.len == 1 and request.branches.len >= 2)
            request.branches.len
        else
            0;

        if (can_parallel_parts and task_count >= 2) {
            // Unified intra-shard fan-out: coarsens to 1 balanced task per Part when
            // `parts >= 2` (so fast sparse branches never starve slow dense parts out of
            // worker slots and `seg_keys`/scratch arena are built once per part), or
            // 1 task per Branch when `parts == 1 and branches >= 2` (hybrid RRF/DBSF).
            const PartBranchTask = struct {
                a: A,
                env: *const WindowPartEnv,
                part: *const Part,
                part_ord: u32,
                bi_start: usize,
                bi_end: usize,
                direct_vector_filter: bool,
                part_outer: @import("wimble_kernel").query.model.Query,
                budget: usize,
                results: []PartBranchResult,
                work_used: usize = 0,
                err: ?anyerror = null,
                group: *qt.ParallelGroup(@This()) = undefined,
                work_node: executor.Node = undefined,
                submitted: bool = false,

                pub fn execute(self: *@This()) void {
                    self.runInner() catch |e| {
                        self.err = e;
                    };
                }

                fn runInner(self: *@This()) !void {
                    var tscope = execution.Scope{ .cancelled = self.env.cancelled, .max_work = self.budget, .local_only = true };
                    tscope.enterWithParent(null);
                    defer {
                        self.work_used = tscope.work.load(.monotonic);
                        tscope.leave();
                    }
                    try execution.charge(1);
                    const reader = self.part.snapshot.reader();
                    var transient = std.heap.ArenaAllocator.init(self.a);
                    defer transient.deinit();
                    const scratch = transient.allocator();

                    var direct_filter_q: ?Core.model.PreparedQuery = null;
                    defer if (direct_filter_q) |*dfq| dfq.deinit();
                    if (self.direct_vector_filter) {
                        direct_filter_q = try reader.prepareWith(scratch, self.part_outer, .{
                            .corpus = self.env.prepared_corpus,
                            .demand = .membership,
                        });
                    }

                    const seg_keys = try scratch.alloc(Core.PreparedTieOrder.SegmentKeys, reader.segments.len);
                    for (seg_keys, 0..) |*sk_out, seg_idx| {
                        sk_out.* = self.part.key_order.segmentKeys(@intCast(seg_idx));
                    }
                    const dfq_ptr: ?*const Core.model.PreparedQuery = if (direct_filter_q) |*dfq| dfq else null;
                    for (self.bi_start..self.bi_end, self.results) |bi, *res| {
                        const rem_work = self.budget -| tscope.work.load(.monotonic);
                        if (rem_work == 0) return error.QueryTooComplex;
                        var sink = BufferedHitSink{ .a = self.a, .out = &res.hits };
                        res.stats = try executeBranchOnPart(self.env, self.a, scratch, self.part, reader, seg_keys, bi, &.{}, null, dfq_ptr, rem_work, &sink);
                    }
                }
            };

            if (!direct_vector_filter) {
                for (part_list.items) |pe| {
                    collector.count = try std.math.add(u64, collector.count, pe.part.snapshot.reader().numDocs());
                }
            }

            const total_results = part_list.items.len * request.branches.len;
            const all_results = try a.alloc(PartBranchResult, total_results);
            @memset(all_results, .{});
            defer {
                for (all_results) |*res| res.hits.deinit(a);
                a.free(all_results);
            }
            const tasks = try a.alloc(PartBranchTask, task_count);
            defer a.free(tasks);

            const rem_total = eff_budget -| scope.work.load(.monotonic);
            if (rem_total == 0) return error.QueryTooComplex;
            if (fanout_by_part) {
                const nb = request.branches.len;
                for (part_list.items, tasks, 0..) |pe, *tk, pi| {
                    tk.* = .{
                        .a = a,
                        .env = &win_env,
                        .part = pe.part,
                        .part_ord = pe.ord,
                        .bi_start = 0,
                        .bi_end = nb,
                        .direct_vector_filter = direct_vector_filter,
                        .part_outer = lowered_outer,
                        .budget = rem_total,
                        .results = all_results[pi * nb .. (pi + 1) * nb],
                    };
                }
            } else {
                const pe = part_list.items[0];
                for (tasks, 0..) |*tk, bi| {
                    tk.* = .{
                        .a = a,
                        .env = &win_env,
                        .part = pe.part,
                        .part_ord = pe.ord,
                        .bi_start = bi,
                        .bi_end = bi + 1,
                        .direct_vector_filter = direct_vector_filter,
                        .part_outer = lowered_outer,
                        .budget = rem_total,
                        .results = all_results[bi .. bi + 1],
                    };
                }
            }

            var pgroup = qt.ParallelGroup(PartBranchTask){ .exec = request.part_exec.? };
            defer pgroup.join();
            const ext_busy: usize = if (request.busy_exec) |be| be.activeCount() else 0;
            pgroup.dispatchStealable(tasks, 1, ext_busy);
            pgroup.runInline(tasks);
            pgroup.join();

            for (tasks) |*tk| {
                if (tk.err) |e| return e;
                try execution.charge(tk.work_used);
                for (tk.bi_start..tk.bi_end, tk.results) |bi, *res| {
                    if (direct_vector_filter) {
                        collector.count = try std.math.add(u64, collector.count, res.stats.live_filter_matches);
                    }
                    try addBranchStats(&branch_out[bi], res.stats);
                    for (res.hits.items) |h| {
                        try heaps[bi].add(.{
                            .location = .{ .root = 0, .unit = tk.part_ord, .ordinal = h.ordinal },
                            .kind = schema.kind,
                            .key = h.key,
                            .score = h.score,
                        });
                    }
                }
            }
        } else {
            var transient = std.heap.ArenaAllocator.init(a);
            defer transient.deinit();

            var parts = generation.native().iterator();
            var part_ord: u32 = 0;
            while (parts.next()) |part| : (part_ord += 1) {
                defer _ = transient.reset(.retain_capacity);
                const scratch = transient.allocator();
                try execution.charge(1);
                const reader = part.snapshot.reader();

                var slot_masks = try membership_mod.buildSlotMasks(a, scratch, reader, part.key_order, schema.kind, request.membership_sets, ex_ptr);
                defer slot_masks.release();
                const part_outer = if (has_mem_slots)
                    try predicate.lowerWithMemberships(scratch, schema, request.query, request.similarities, slot_masks.view)
                else
                    lowered_outer;

                var eligibility_mask: ?*membership_core.PreparedMembership = null;
                defer if (eligibility_mask) |em| em.release();
                var direct_filter_q: ?Core.model.PreparedQuery = null;
                defer if (direct_filter_q) |*dfq| dfq.deinit();
                var has_candidates = false;

                if (unrestricted_eligibility and pre_vp.aggregates.len == 0 and !has_agg_tree) {
                    const part_matches = reader.numDocs();
                    collector.count = try std.math.add(u64, collector.count, part_matches);
                    has_candidates = part_matches != 0;
                } else if (direct_vector_filter) {
                    // Pass local filter directly into `Core.vectorWindow` with
                    // `.demand = .membership`, preserving `.range` AST for payload
                    // overlay across all vector kinds (dense, sparse, multi_dense).
                    // Exact match count comes from `bstats.live_filter_matches` below.
                    if (reader.numDocs() != 0) {
                        direct_filter_q = try reader.prepareWith(scratch, part_outer, .{
                            .corpus = prepared_corpus,
                            .demand = .membership,
                        });
                        has_candidates = true;
                    }
                } else if (!has_mem_slots and lowered_outer.root == .match_all and pre_vp.predicates.len == 0 and pre_vp.aggregates.len == 0 and !has_agg_tree and has_filter_mask) {
                    const built = try membership_mod.buildKeyFiltered(a, scratch, reader, part.key_order, schema.kind, request.allowed_keys, ex_ptr, null);
                    eligibility_mask = built.mask;
                    collector.count = try std.math.add(u64, collector.count, built.count);
                    has_candidates = built.count != 0;
                } else {
                    const join_mask: ?*membership_core.PreparedMembership = if (has_filter_mask)
                        (try membership_mod.buildKeyFiltered(a, scratch, reader, part.key_order, schema.kind, request.allowed_keys, ex_ptr, null)).mask
                    else
                        null;
                    defer if (join_mask) |jm| jm.release();

                    var outer_q = try reader.prepareWith(scratch, part_outer, .{
                        .corpus = prepared_corpus,
                        .membership = join_mask,
                        .allow_embedded_membership = has_mem_slots,
                        .demand = .collection,
                    });
                    defer outer_q.deinit();

                    const part_cols = if (request.slot_table) |st|
                        try slot_columns.buildPartColumns(a, scratch, reader, part.key_order, request.allowed_keys, ex_ptr, st)
                    else
                        null;
                    defer if (part_cols) |pc| pc.release();

                    const filter_frame = try Core.ExecutionFrame.prepare(scratch, reader, .{
                        .source = .{ .query = &outer_q },
                        .columns = part_cols,
                        .score_context = corpus_input.binding,
                        .tie = part.key_order,
                        .expressions = pre_vp.expressions,
                        .predicates = pre_vp.predicates,
                        .order = &.{.{ .key = .score, .desc = true }},
                    });
                    defer filter_frame.release();

                    const rem_filter_work = eff_budget -| scope.work.load(.monotonic);
                    if (rem_filter_work == 0) return error.QueryTooComplex;
                    var fchild = execution.Scope{ .cancelled = cancelled, .max_work = rem_filter_work, .local_only = true };
                    const agg_dv: ?Core.model.DocVisitor = if (agg_collector) |*ac| try ac.beginPart(part, rem_filter_work) else null;
                    var agg_active = agg_dv != null;
                    errdefer if (agg_active) agg_collector.?.abortPart();
                    // `Core.collect` attaches `fchild` to `scope` so charges accumulate into `scope.work`.
                    var ffound = try Core.collect(reader, filter_frame, .{
                        .limit = 0,
                        .exact_count = true,
                        .matched_addresses = !unrestricted_eligibility,
                        .aggregates = pre_vp.aggregates,
                        .doc_visitor = agg_dv,
                    }, null, a, scratch, &fchild);
                    defer ffound.deinit();
                    if (agg_active) {
                        agg_active = false;
                        try agg_collector.?.endPart(part);
                    }

                    const part_matches = ffound.total_hits orelse 0;
                    collector.count = try std.math.add(u64, collector.count, part_matches);
                    if (pre_vp.aggregates.len != 0) {
                        try collector.addCoreAggregates(ffound.aggregates);
                    }
                    if (!unrestricted_eligibility and part_matches != 0) {
                        eligibility_mask = try buildAddressesMembership(a, scratch, reader, ffound.matched_addresses);
                    }
                    has_candidates = part_matches != 0;
                }

                if (!has_candidates) continue;

                const seg_keys = try scratch.alloc(Core.PreparedTieOrder.SegmentKeys, reader.segments.len);
                for (seg_keys, 0..) |*sk_out, seg_idx| {
                    sk_out.* = part.key_order.segmentKeys(@intCast(seg_idx));
                }

                const dfq_ptr: ?*const Core.model.PreparedQuery = if (direct_filter_q) |*dfq| dfq else null;
                for (heaps, branch_out, 0..) |*heap, *bo, bi| {
                    try execution.charge(1);
                    const rem_work = eff_budget -| scope.work.load(.monotonic);
                    if (rem_work == 0) return error.QueryTooComplex;
                    var sink = DirectHeapSink{ .heap = heap, .kind = schema.kind, .part_ord = part_ord };
                    const bstats = try executeBranchOnPart(&win_env, a, scratch, part, reader, seg_keys, bi, slot_masks.view, eligibility_mask, dfq_ptr, rem_work, &sink);
                    if (direct_vector_filter) {
                        collector.count = try std.math.add(u64, collector.count, bstats.live_filter_matches);
                    }
                    try addBranchStats(bo, bstats);
                }
            }
        }
    }

    for (heaps, branch_out) |*heap, *bo| {
        const hits = try oa.alloc(qt.RemoteWindowHit, heap.count());
        var at = hits.len;
        while (heap.pop()) |cand| {
            defer heap.free(cand);
            at -= 1;
            hits[at] = .{
                .unit = cand.location.unit,
                .ordinal = cand.location.ordinal,
                .key = try oa.dupe(u8, cand.key),
                .score = cand.score,
            };
        }
        bo.hits = hits;
    }

    var coll_res = try collector.finish();
    defer coll_res.deinit();
    const cloned_aggs = try search_values.copy([]const search_values.AggregateResult, oa, coll_res.aggregates);
    const sug_res = if (request.analytics.suggests.len != 0)
        try @import("../query/suggest.zig").collectForGeneration(oa, a, generation, request.analytics.suggests)
    else
        @as([]const search_values.SuggestResult, &.{});

    if (request.shared_work_used) |sw| {
        try chargeSharedAtomic(sw, request.total_work_ceiling, scope.work.load(.monotonic));
    }

    const agg_tree_partials: []const agg_wire.WirePartialNode = if (agg_collector) |*ac|
        try ac.finish()
    else
        &.{};

    return .{
        .allocator = a,
        .arena = out_arena,
        .count = coll_res.count,
        .aggregates = cloned_aggs,
        .suggestions = sug_res,
        .branches = branch_out,
        .agg_tree_partials = agg_tree_partials,
    };
}

pub const MaterializeShardResult = struct {
    hits: []SearchHit,
    feature_arena: ?*std.heap.ArenaAllocator = null,
    feature_rows: []const search_model.Row = &.{},
    work_used: usize,
};

/// Pure single-shard post-fusion materialization kernel (`computed_score` over
/// global fusion `.base_score`, optional exact vector `rescore`, `relations.slots`
/// columns, `model_rerank` / `mmr` feature extraction, custom `order`, and typed `projection`).
pub fn materializeShardWindow(
    a: A,
    generation: *const Generation,
    body_reader: ?model_features.BodyReader,
    analytics: search_values.Plan,
    slot_table: ?slot_columns.Table,
    model_features_req: []const search_model.Feature,
    rescore_opt: ?qt.ShardRescoreSpec,
    min_score_opt: ?f32,
    candidates: []const qt.WindowCandidateInput,
    limit: usize,
    work_units: usize,
    workspace_bytes: usize,
    cancelled: ?*const std.atomic.Value(bool),
) !MaterializeShardResult {
    if (work_units == 0) return error.InvalidQueryBudget;
    if (candidates.len == 0) {
        return .{ .hits = try a.alloc(SearchHit, 0), .work_used = 0 };
    }

    var scope = execution.Scope{ .cancelled = cancelled, .max_work = work_units, .local_only = true };
    scope.enterWithParent(null);
    defer scope.leave();

    const schema = generation.schema();
    var scratch_arena = std.heap.ArenaAllocator.init(a);
    defer scratch_arena.deinit();
    const sa = scratch_arena.allocator();

    var prepared_rescore: ?vector_query.Prepared = null;
    defer if (prepared_rescore) |*pv| pv.deinit();
    if (rescore_opt) |rs| {
        const local_vs: ?vector_query.Statistics = if (rs.vector_stats) |vs| blk_vs: {
            const fid = try vector_query.field(schema, rs.vector) orelse break :blk_vs null;
            break :blk_vs .{ .field = fid, .documents = vs.documents, .dimensions = vs.dimensions };
        } else null;
        const rem_rp = work_units -| scope.work.load(.monotonic);
        if (rem_rp == 0) return error.QueryTooComplex;
        prepared_rescore = try vector_query.Prepared.create(
            a,
            schema,
            rs.vector,
            local_vs,
            generation.binding().stats,
            workspace_bytes,
            rem_rp,
            cancelled,
        );
        if (prepared_rescore.?.fid == null) {
            if (rs.missing == .drop) {
                return .{ .hits = try a.alloc(SearchHit, 0), .work_used = scope.work.load(.monotonic) };
            }
            if (rs.score_threshold) |th| {
                if (@as(f32, 0.0) < th) {
                    return .{ .hits = try a.alloc(SearchHit, 0), .work_used = scope.work.load(.monotonic) };
                }
            }
            if (min_score_opt) |ms| {
                if (analytics.scoring == null and @as(f32, 0.0) < ms) {
                    return .{ .hits = try a.alloc(SearchHit, 0), .work_used = scope.work.load(.monotonic) };
                }
            }
        }
    }

    const score_only_rescore_fast = rescore_opt != null and
        analytics.scoring == null and
        analytics.order.len == 0 and
        analytics.projection.len == 0 and
        analytics.collapse == null and
        model_features_req.len == 0 and
        slot_table == null;

    var parts_list: std.ArrayList(*const Part) = .empty;
    {
        var pit = generation.native().iterator();
        while (pit.next()) |p| try parts_list.append(sa, p);
    }

    const AddrKeyScore = struct { address: Core.model.Address, key: []const u8, score: f32 };
    const LocatedDoc = struct { part: *const Part, address: Core.model.Address };
    const Group = struct { part: *const Part, rows: std.ArrayList(AddrKeyScore) = .empty };
    var groups: std.ArrayList(Group) = .empty;
    var group_idx: std.AutoHashMapUnmanaged(*const Part, usize) = .empty;
    var key_locations: std.StringHashMapUnmanaged(LocatedDoc) = .empty;

    // Every candidate in `candidates` was proven live at `read_ts` in Phase 2 (`op = 5`).
    // Validate optional `(unit, ordinal)` hint in O(1) against this snapshot's part/key,
    // falling back to `generation.native().locate()` when replica layout differs; a missing
    // mapping or deleted doc indicates a torn/stale generation and MUST fail with `StaleSnapshot`.
    var locate_scratch = std.heap.ArenaAllocator.init(a);
    defer locate_scratch.deinit();
    for (candidates) |cand| {
        defer _ = locate_scratch.reset(.retain_capacity);
        try execution.charge(1 + cand.key.len);
        var resolved_part: ?*const Part = null;
        var resolved_addr: Core.model.Address = undefined;
        if (cand.has_loc and cand.unit < parts_list.items.len) {
            const p = parts_list.items[cand.unit];
            const seg_u64 = cand.ordinal >> 32;
            const doc_u32: u32 = @truncate(cand.ordinal);
            const rdr = p.snapshot.reader();
            if (seg_u64 < rdr.segments.len) {
                const seg_u32: u32 = @intCast(seg_u64);
                if (doc_u32 < rdr.segments[seg_u32].meta.num_docs and !rdr.segments[seg_u32].isDeleted(doc_u32)) {
                    const sk = p.key_order.segmentKeys(seg_u32);
                    if (sk.key(doc_u32)) |k| {
                        if (std.mem.eql(u8, k, cand.key)) {
                            resolved_part = p;
                            resolved_addr = .{ .segment = seg_u32, .doc = doc_u32 };
                        }
                    } else |_| {}
                }
            }
        }
        if (resolved_part == null) {
            const loc = (try generation.native().locate(locate_scratch.allocator(), .{ .kind = schema.kind, .key = cand.key })) orelse return error.StaleSnapshot;
            const addr = Core.model.Address{ .segment = loc.address.segment, .doc = loc.address.doc };
            if (loc.part.snapshot.reader().segments[addr.segment].isDeleted(addr.doc)) return error.StaleSnapshot;
            resolved_part = loc.part;
            resolved_addr = addr;
        }
        const loc_part = resolved_part.?;
        const addr = resolved_addr;
        if (model_features_req.len != 0) {
            try key_locations.put(sa, cand.key, .{ .part = loc_part, .address = addr });
        }
        const gop = try group_idx.getOrPut(sa, loc_part);
        if (!gop.found_existing) {
            gop.value_ptr.* = groups.items.len;
            try groups.append(sa, .{ .part = loc_part });
        }
        try groups.items[gop.value_ptr.*].rows.append(sa, .{ .address = addr, .key = cand.key, .score = cand.score });
    }

    const collect_limit: usize = if (analytics.collapse != null) candidates.len else @min(limit, candidates.len);
    const user_proj_len = analytics.projection.len;

    var fast_heap: ?window_topk.TopK = if (score_only_rescore_fast) window_topk.TopK.init(a, collect_limit) else null;
    defer if (fast_heap) |*fh| fh.deinit();

    var features_opt: ?model_features.Prepared = null;
    var post_vp_opt: ?value_plan.Prepared = null;
    var collector_opt: ?collector_mod.Collector = null;
    defer if (collector_opt) |*col| col.deinit();

    if (!score_only_rescore_fast) {
        const eff_projection: []const search_values.Binding = if (analytics.collapse) |c| blk_cp: {
            const ext = try sa.alloc(search_values.Binding, user_proj_len + 1);
            @memcpy(ext[0..user_proj_len], analytics.projection);
            ext[user_proj_len] = c.binding;
            break :blk_cp ext;
        } else analytics.projection;

        const post_analytics = search_values.Plan{
            .scoring = analytics.scoring,
            .fields = analytics.fields,
            .expressions = analytics.expressions,
            .predicates = &.{},
            .order = analytics.order,
            .projection = eff_projection,
            .aggregates = &.{},
        };
        features_opt = try model_features.Prepared.init(sa, schema, post_analytics, model_features_req);
        post_vp_opt = try value_plan.prepare(sa, schema, features_opt.?.plan);
        collector_opt = collector_mod.Collector.initWith(a, collect_limit, features_opt.?.plan);
    }

    for (groups.items) |*grp| {
        const rows = grp.rows.items;
        if (rows.len == 0) continue;
        std.mem.sort(AddrKeyScore, rows, {}, struct {
            fn less(_: void, l: AddrKeyScore, r: AddrKeyScore) bool {
                return Core.model.values.addressOrder(l.address, r.address) == .lt;
            }
        }.less);
        var uniq: usize = 0;
        for (rows) |item| {
            if (uniq == 0 or Core.model.values.addressOrder(rows[uniq - 1].address, item.address) != .eq) {
                rows[uniq] = item;
                uniq += 1;
            }
        }
        const unique_rows = rows[0..uniq];
        const reader = grp.part.snapshot.reader();

        var addrs: []Core.model.Address = undefined;
        var sorted_keys: [][]const u8 = undefined;
        var scores: []f32 = undefined;

        if (rescore_opt) |rs| {
            const pvec = &prepared_rescore.?;
            if (pvec.fid == null) {
                // Field absent on this kind with `.zero` policy (already checked threshold above).
                addrs = try sa.alloc(Core.model.Address, unique_rows.len);
                sorted_keys = try sa.alloc([]const u8, unique_rows.len);
                scores = try sa.alloc(f32, unique_rows.len);
                for (unique_rows, addrs, sorted_keys, scores) |ur, *ad, *sk_out, *sc| {
                    try execution.charge(1);
                    ad.* = ur.address;
                    sk_out.* = ur.key;
                    sc.* = 0.0;
                }
            } else {
                const vscoring = try pvec.forReader(reader);
                defer vscoring.release();
                const rem_v = work_units -| scope.work.load(.monotonic);
                if (rem_v == 0) return error.QueryTooComplex;
                var vctrl = vector_contract.Execution{ .options = .{
                    .max_workspace_bytes = workspace_bytes,
                    .max_work = rem_v,
                    .max_distance_evaluations = rem_v,
                    .cancelled = cancelled,
                } };
                var kept_addrs: std.ArrayList(Core.model.Address) = .empty;
                var kept_keys: std.ArrayList([]const u8) = .empty;
                var kept_scores: std.ArrayList(f32) = .empty;
                try kept_addrs.ensureTotalCapacity(sa, unique_rows.len);
                try kept_keys.ensureTotalCapacity(sa, unique_rows.len);
                try kept_scores.ensureTotalCapacity(sa, unique_rows.len);

                for (unique_rows) |ur| {
                    try execution.charge(1);
                    const vrow = try reader.segments[ur.address.segment].vectorRow(vscoring.fieldId(), ur.address.doc);
                    const new_score: f32 = if (vrow.present())
                        try vscoring.score(vrow, &vctrl)
                    else switch (rs.missing) {
                        .drop => continue,
                        .zero => 0.0,
                    };
                    if (!std.math.isFinite(new_score)) return error.InvalidScore;
                    if (rs.score_threshold) |th| {
                        if (new_score < th) continue;
                    }
                    kept_addrs.appendAssumeCapacity(ur.address);
                    kept_keys.appendAssumeCapacity(ur.key);
                    kept_scores.appendAssumeCapacity(new_score);
                }
                if (kept_addrs.items.len == 0) continue;
                addrs = kept_addrs.items;
                sorted_keys = kept_keys.items;
                scores = kept_scores.items;
            }
        } else {
            addrs = try sa.alloc(Core.model.Address, unique_rows.len);
            sorted_keys = try sa.alloc([]const u8, unique_rows.len);
            scores = try sa.alloc(f32, unique_rows.len);
            for (unique_rows, addrs, sorted_keys, scores) |ur, *ad, *sk_out, *sc| {
                ad.* = ur.address;
                sk_out.* = ur.key;
                sc.* = ur.score;
            }
        }

        // Lightweight score-only rescore fast path: feed `fast_heap` directly and bypass
        // `OwnedRows`, `CandidateRows`, `ExecutionFrame`, `Core.collect`, and `Collector`.
        if (fast_heap) |*fh| {
            for (sorted_keys, scores) |k, sc| {
                if (min_score_opt) |ms| if (sc < ms) continue;
                try fh.add(.{
                    .location = .{ .root = 0, .unit = 0, .ordinal = 0 },
                    .kind = schema.kind,
                    .key = k,
                    .score = sc,
                });
            }
            continue;
        }

        const post_vp = &post_vp_opt.?;
        var owned_rows: ?row_api.OwnedRows = try row_api.OwnedRows.create(a, addrs, scores);
        defer if (owned_rows) |*orw| orw.deinit();
        const cand_rows = try Core.CandidateRows.adopt(a, reader, schema.fingerprint, generation.binding().stats, &owned_rows);
        defer cand_rows.release();

        const cand_cols = if (slot_table) |st|
            try slot_columns.buildCandidateColumns(a, sa, reader, addrs, sorted_keys, st)
        else
            null;
        defer if (cand_cols) |cc| cc.release();

        const frame = try Core.ExecutionFrame.prepare(sa, reader, .{
            .source = .{ .rows = cand_rows },
            .columns = cand_cols,
            .score_context = generation.binding().stats,
            .tie = grp.part.key_order,
            .score = post_vp.score,
            .expressions = post_vp.expressions,
            .order = post_vp.order,
        });
        defer frame.release();

        const rem_work = work_units -| scope.work.load(.monotonic);
        if (rem_work == 0) return error.QueryTooComplex;
        var child = execution.Scope{ .cancelled = cancelled, .max_work = rem_work, .local_only = true };
        var selected = try Core.collect(reader, frame, .{
            .limit = if (analytics.collapse != null) addrs.len else @min(collect_limit, addrs.len),
            .exact_count = true,
            .min_score = min_score_opt,
            .projection = post_vp.projection,
        }, null, a, sa, &child);
        defer selected.deinit();

        try collector_opt.?.addRanked(.{
            .entries = selected.entries,
            .namespace = selected.namespace,
            .total_hits = selected.total_hits orelse addrs.len,
        });
    }

    if (fast_heap) |*fh| {
        const out_fast = try a.alloc(SearchHit, fh.count());
        var at_fast = out_fast.len;
        errdefer {
            for (out_fast[at_fast..]) |h| qt.freeSearchHit(a, h);
            a.free(out_fast);
        }
        while (fh.pop()) |cand| {
            defer fh.free(cand);
            const k_copy = try a.dupe(u8, cand.kind);
            errdefer a.free(k_copy);
            const key_copy = try a.dupe(u8, cand.key);
            at_fast -= 1;
            out_fast[at_fast] = .{ .kind = k_copy, .key = key_copy, .score = cand.score };
        }
        return .{ .hits = out_fast, .work_used = scope.work.load(.monotonic) };
    }

    const features = &features_opt.?;
    var finished = try collector_opt.?.finish();
    defer finished.deinit();

    var feat_arena: ?*std.heap.ArenaAllocator = null;
    errdefer if (feat_arena) |ar| {
        ar.deinit();
        a.destroy(ar);
    };
    var frows: []const search_model.Row = &.{};
    if (model_features_req.len != 0) {
        const ar = try a.create(std.heap.ArenaAllocator);
        ar.* = .init(a);
        feat_arena = ar;
        const fa = ar.allocator();
        const allocated_rows = try fa.alloc(search_model.Row, finished.hits.len);
        for (finished.hits, allocated_rows) |hit, *row_out| {
            const loc = key_locations.get(hit.key) orelse return error.InvalidReadResult;
            const proj_scalars = try sa.alloc(?Core.model.Scalar, hit.values.len);
            for (hit.values, proj_scalars) |v, *out_s| {
                out_s.* = if (v) |sv| value_plan.scalar(sv) else null;
            }
            const extracted = try features.row(
                fa,
                a,
                loc.part.snapshot.reader(),
                generation,
                body_reader,
                .{ .kind = hit.kind, .key = hit.key },
                .{ .segment_ord = loc.address.segment, .doc_id = loc.address.doc, .score = hit.score },
                proj_scalars,
            );
            row_out.* = .{
                .kind = try fa.dupe(u8, hit.kind),
                .key = try fa.dupe(u8, hit.key),
                .values = extracted,
            };
        }
        frows = allocated_rows;
    }

    const out = try a.alloc(SearchHit, finished.hits.len);
    var filled: usize = 0;
    errdefer {
        for (out[0..filled]) |h| qt.freeSearchHit(a, h);
        a.free(out);
    }
    for (finished.hits, out) |h, *dst| {
        const k_copy = try a.dupe(u8, h.kind);
        errdefer a.free(k_copy);
        const key_copy = try a.dupe(u8, h.key);
        errdefer a.free(key_copy);
        const sort_copy = try qt.cloneScalars(a, h.sort);
        errdefer qt.freeScalars(a, sort_copy);
        const val_copy = try qt.cloneScalars(a, h.values[0..user_proj_len]);
        errdefer qt.freeScalars(a, val_copy);
        const ck_copy: ?search_values.Scalar = if (analytics.collapse != null)
            (if (h.values[user_proj_len]) |ck| try ck.clone(a) else null)
        else
            null;
        dst.* = .{
            .kind = k_copy,
            .key = key_copy,
            .score = h.score,
            .sort = sort_copy,
            .values = val_copy,
            .collapse_key = ck_copy,
        };
        filled += 1;
    }
    return .{
        .hits = out,
        .feature_arena = feat_arena,
        .feature_rows = frows,
        .work_used = scope.work.load(.monotonic),
    };
}

const ShardSlot = struct {
    kind_idx: usize,
    kind: []const u8,
    shard_id: u64,
    sh_opt: ?qt.ShardHandle = null,
    gen: ?*Generation = null,
};

fn rerankUsesSlots(stages: []const search_model.Stage) bool {
    for (stages) |st| {
        for (st.features) |f| {
            if (f == .value and f.value == .slot) return true;
        }
    }
    return false;
}

fn validateWindowRerankBindings(
    stages: []const search_model.Stage,
    analytics: search_values.Plan,
    slot_count: usize,
) !void {
    for (stages) |st| {
        for (st.features) |f| {
            if (f == .value) {
                switch (f.value) {
                    .field => |idx| if (idx >= analytics.fields.len) return error.InvalidValuePlan,
                    .computed => |idx| if (idx >= analytics.expressions.len) return error.InvalidValuePlan,
                    .slot => |idx| if (idx >= slot_count) return error.InvalidValuePlan,
                }
            }
        }
    }
}

fn emptyWindowOutput(a: A, read_ts: hlc.Timestamp, analytics: search_values.Plan) !SearchOutput {
    var out = try hlc_query.emptySearchOutput(a, read_ts, analytics);
    out.window = .{
        .candidates = 0,
        .ann_segments = 0,
        .exact_segments = 0,
        .fallback_segments = 0,
        .visited_nodes = 0,
        .distance_evaluations = 0,
    };
    return out;
}

fn rescoreSpecForSlot(
    stage: search_retrieve_ext.RescoreStage,
    kind_evidences: []const ?stats_mod.KindCorpusEvidence,
    kind_idx: usize,
    stats_idx: usize,
) qt.ShardRescoreSpec {
    const vstats: ?SparseVectorStats = if (kind_idx < kind_evidences.len)
        if (kind_evidences[kind_idx]) |ev|
            (if (stats_idx < ev.branch_vector_stats.len) ev.branch_vector_stats[stats_idx] else null)
        else
            null
    else
        null;
    return .{
        .vector = stage.vector,
        .vector_stats = vstats,
        .missing = stage.missing,
        .score_threshold = stage.score_threshold,
    };
}

const ScoreValueMap = std.HashMapUnmanaged(
    @import("../source/identity.zig").EntityKey,
    []const ?search_values.Scalar,
    @import("../query/frontier.zig").Hash,
    std.hash_map.default_max_load_percentage,
);

const DeferredScoreSpec = struct {
    scoring: search_values.Scoring,
    feat_start: usize,
    binding_count: usize,
    expr_binding_idx: []const usize,
};

fn buildDeferredScoreSpec(
    aa: A,
    scoring: search_values.Scoring,
    base_features: []const search_model.Feature,
) !struct { spec: DeferredScoreSpec, features: []const search_model.Feature } {
    var bindings: std.ArrayList(search_values.Binding) = .empty;
    const expr_idx = try aa.alloc(usize, scoring.expressions.len);
    @memset(expr_idx, 0);
    for (scoring.expressions, 0..) |ex, i| {
        if (ex == .value) {
            const b = ex.value;
            var found: ?usize = null;
            for (bindings.items, 0..) |prev, bi| {
                if (std.meta.eql(prev, b)) {
                    found = bi;
                    break;
                }
            }
            if (found) |bi| {
                expr_idx[i] = bi;
            } else {
                expr_idx[i] = bindings.items.len;
                try bindings.append(aa, b);
            }
        }
    }
    const ext = try aa.alloc(search_model.Feature, base_features.len + bindings.items.len);
    @memcpy(ext[0..base_features.len], base_features);
    for (bindings.items, 0..) |b, bi| {
        ext[base_features.len + bi] = .{ .value = b };
    }
    return .{
        .spec = .{
            .scoring = scoring,
            .feat_start = base_features.len,
            .binding_count = bindings.items.len,
            .expr_binding_idx = expr_idx,
        },
        .features = ext,
    };
}

fn collectDeferredScoreValues(
    arena: A,
    map: *ScoreValueMap,
    feature_rows: []const search_model.Row,
    spec: DeferredScoreSpec,
) !void {
    if (spec.binding_count == 0) return;
    for (feature_rows) |frow| {
        if (spec.feat_start + spec.binding_count > frow.values.len) return error.InvalidReadResult;
        const vals = try arena.alloc(?search_values.Scalar, spec.binding_count);
        for (0..spec.binding_count) |bi| {
            vals[bi] = switch (frow.values[spec.feat_start + bi]) {
                .scalar => |sc| if (sc) |s| try s.clone(arena) else null,
                else => return error.InvalidReadResult,
            };
        }
        const key_owned = @import("../source/identity.zig").EntityKey{
            .kind = try arena.dupe(u8, frow.kind),
            .key = try arena.dupe(u8, frow.key),
        };
        try map.put(arena, key_owned, vals);
    }
}

fn scalarToF128(sc: search_values.Scalar) !f128 {
    return switch (sc) {
        .unsigned => |u| @floatFromInt(u),
        .signed => |s| @floatFromInt(s),
        .boolean => |b| @floatFromInt(@intFromBool(b)),
        .real => |r| blk: {
            if (!std.math.isFinite(r)) return error.ScriptNumericOverflow;
            break :blk r;
        },
        else => error.FieldTypeMismatch,
    };
}

fn scalarToIntOpt(sc: search_values.Scalar) ?i128 {
    return switch (sc) {
        .unsigned => |u| @intCast(u),
        .signed => |s| s,
        .boolean => |b| @intFromBool(b),
        else => null,
    };
}

fn compareScalars(l: search_values.Scalar, r: search_values.Scalar) !std.math.Order {
    if (std.meta.activeTag(l) == std.meta.activeTag(r)) {
        return switch (l) {
            .unsigned => |u| std.math.order(u, r.unsigned),
            .signed => |s| std.math.order(s, r.signed),
            .real => |f| std.math.order(f, r.real),
            .boolean => |b| std.math.order(@intFromBool(b), @intFromBool(r.boolean)),
            .bytes => |b| std.mem.order(u8, b, r.bytes),
        };
    }
    const lf = try scalarToF128(l);
    const rf = try scalarToF128(r);
    return std.math.order(lf, rf);
}

fn evalDeferredScoreNode(
    spec: DeferredScoreSpec,
    idx: usize,
    base_score: f32,
    vals: []const ?search_values.Scalar,
    cache: []?search_values.Scalar,
    computed: []bool,
) anyerror!?search_values.Scalar {
    if (computed[idx]) return cache[idx];
    try execution.charge(1);
    const ex = spec.scoring.expressions[idx];
    const res: ?search_values.Scalar = switch (ex) {
        .base_score => .{ .real = base_score },
        .value => vals[spec.expr_binding_idx[idx]],
        .constant => |c| c.value,
        .unary => |u| blk: {
            const v = (try evalDeferredScoreNode(spec, u.input, base_score, vals, cache, computed)) orelse break :blk null;
            const n = try scalarToF128(v);
            const nf: f64 = @floatCast(n);
            const out: f128 = switch (u.op) {
                .negate => -n,
                .abs => @abs(n),
                .ln => blk_ln: {
                    if (nf <= 0.0 or !std.math.isFinite(nf)) return error.ScriptNumericOverflow;
                    break :blk_ln @as(f128, @log(nf));
                },
                .log10 => blk_l10: {
                    if (nf <= 0.0 or !std.math.isFinite(nf)) return error.ScriptNumericOverflow;
                    break :blk_l10 @as(f128, @log10(nf));
                },
                .log1p => blk_l1p: {
                    if (nf <= -1.0 or !std.math.isFinite(nf)) return error.ScriptNumericOverflow;
                    break :blk_l1p @as(f128, std.math.log1p(nf));
                },
                .exp => blk_exp: {
                    if (!std.math.isFinite(nf)) return error.ScriptNumericOverflow;
                    const e = @exp(nf);
                    if (!std.math.isFinite(e)) return error.ScriptNumericOverflow;
                    break :blk_exp @as(f128, e);
                },
                .sqrt => blk_sq: {
                    if (nf < 0.0 or !std.math.isFinite(nf)) return error.ScriptNumericOverflow;
                    break :blk_sq @as(f128, @sqrt(nf));
                },
            };
            if (!std.math.isFinite(out)) return error.ScriptNumericOverflow;
            break :blk .{ .real = if (out == 0) 0 else out };
        },
        .arithmetic => |ar| blk: {
            const lv = try evalDeferredScoreNode(spec, ar.left, base_score, vals, cache, computed);
            const rv = try evalDeferredScoreNode(spec, ar.right, base_score, vals, cache, computed);
            if (ar.op == .coalesce) break :blk lv orelse rv;
            if (lv == null or rv == null) break :blk null;
            if (ar.op == .div) {
                if (scalarToIntOpt(lv.?)) |li| {
                    if (scalarToIntOpt(rv.?)) |ri| {
                        if (ri == 0) return error.ScriptDivisionByZero;
                        if (li == std.math.minInt(i128) and ri == -1) return error.NumericOverflow;
                        break :blk .{ .signed = @divTrunc(li, ri) };
                    }
                }
            }
            const l = try scalarToF128(lv.?);
            const r = try scalarToF128(rv.?);
            const out: f128 = switch (ar.op) {
                .add => l + r,
                .sub => l - r,
                .mul => l * r,
                .div => if (r == 0) return error.ScriptDivisionByZero else l / r,
                .min => @min(l, r),
                .max => @max(l, r),
                .coalesce => unreachable,
            };
            if (!std.math.isFinite(out)) return error.ScriptNumericOverflow;
            break :blk .{ .real = if (out == 0) 0 else out };
        },
        .clamp => |cl| blk: {
            const v = (try evalDeferredScoreNode(spec, cl.input, base_score, vals, cache, computed)) orelse break :blk null;
            const n = try scalarToF128(v);
            const cval = @min(@max(n, @as(f128, cl.min)), @as(f128, cl.max));
            break :blk .{ .real = if (cval == 0) 0 else cval };
        },
        .decay => |dc| blk: {
            const v = (try evalDeferredScoreNode(spec, dc.input, base_score, vals, cache, computed)) orelse break :blk null;
            const x128 = try scalarToF128(v);
            const diff128 = @abs(x128 - @as(f128, dc.origin));
            const dist128 = @max(@as(f128, 0), diff128 - @as(f128, dc.offset));
            const out_f64: f64 = if (dist128 == 0) 1.0 else blk_d: {
                const r128 = dist128 / @as(f128, dc.scale);
                if (!std.math.isFinite(r128)) break :blk_d 0.0;
                const r: f64 = @floatCast(r128);
                if (!std.math.isFinite(r)) break :blk_d 0.0;
                break :blk_d switch (dc.kind) {
                    .exp => @exp(@log(dc.decay) * r),
                    .gauss => blk_g: {
                        const r2 = r * r;
                        if (!std.math.isFinite(r2)) break :blk_g 0.0;
                        break :blk_g @exp(@log(dc.decay) * r2);
                    },
                    .linear => @max(@as(f64, 0.0), 1.0 - (1.0 - dc.decay) * r),
                };
            };
            if (!std.math.isFinite(out_f64)) return error.ScriptNumericOverflow;
            break :blk .{ .real = @as(f128, if (out_f64 == 0) 0.0 else out_f64) };
        },
        .conditional => |cond| blk: {
            const lv = try evalDeferredScoreNode(spec, cond.left, base_score, vals, cache, computed);
            const rv = try evalDeferredScoreNode(spec, cond.right, base_score, vals, cache, computed);
            const take_then = if (lv != null and rv != null) blk_c: {
                const ord = try compareScalars(lv.?, rv.?);
                break :blk_c switch (cond.op) {
                    .eq => ord == .eq,
                    .ne => ord != .eq,
                    .lt => ord == .lt,
                    .le => ord != .gt,
                    .gt => ord == .gt,
                    .ge => ord != .lt,
                };
            } else false;
            break :blk try evalDeferredScoreNode(spec, if (take_then) cond.then_expr else cond.else_expr, base_score, vals, cache, computed);
        },
    };
    cache[idx] = res;
    computed[idx] = true;
    return res;
}

fn evalDeferredScore(a: A, spec: DeferredScoreSpec, base_score: f32, vals: []const ?search_values.Scalar) !f32 {
    const n = spec.scoring.expressions.len;
    var stack_cache: [64]?search_values.Scalar = undefined;
    var stack_comp: [64]bool = undefined;
    var heap_cache: ?[]?search_values.Scalar = null;
    var heap_comp: ?[]bool = null;
    defer if (heap_cache) |hc| a.free(hc);
    defer if (heap_comp) |hc| a.free(hc);
    const cache = if (n <= 64) stack_cache[0..n] else blk: {
        heap_cache = try a.alloc(?search_values.Scalar, n);
        break :blk heap_cache.?;
    };
    const comp = if (n <= 64) stack_comp[0..n] else blk: {
        heap_comp = try a.alloc(bool, n);
        break :blk heap_comp.?;
    };
    @memset(comp, false);
    const out = (try evalDeferredScoreNode(spec, spec.scoring.result, base_score, vals, cache, comp)) orelse return error.MissingScore;
    const f: f32 = @floatCast(try scalarToF128(out));
    if (!std.math.isFinite(f)) return error.InvalidScore;
    return if (f == 0) 0 else f;
}

fn collectMmrVectorsFromRows(
    mmr_arena: A,
    vectors: *mmr_mod.VectorMap,
    feature_rows: []const search_model.Row,
    mmr_feat_idx: usize,
) !void {
    for (feature_rows) |frow| {
        if (mmr_feat_idx >= frow.values.len) continue;
        const v_opt: ?@import("../../protocol/search/vector.zig").Input = switch (frow.values[mmr_feat_idx]) {
            .vector => |vo| vo,
            else => null,
        };
        const key_owned = @import("../source/identity.zig").EntityKey{
            .kind = try mmr_arena.dupe(u8, frow.kind),
            .key = try mmr_arena.dupe(u8, frow.key),
        };
        const vec_owned = try search_values.copy(?@import("../../protocol/search/vector.zig").Input, mmr_arena, v_opt);
        try vectors.put(mmr_arena, key_owned, vec_owned);
    }
}

fn addModelRowsSliced(
    ms: *model_window.State,
    hits: []const SearchHit,
    feature_rows: []const search_model.Row,
    model_feat_len: usize,
    expected_kind: ?[]const u8,
) !void {
    if (model_feat_len == 0) {
        for (hits) |h| {
            if (expected_kind) |ek| if (!std.mem.eql(u8, h.kind, ek)) return error.InvalidReadResult;
            try ms.add(.{ .kind = h.kind, .key = h.key, .values = &.{} });
        }
    } else {
        for (feature_rows) |frow| {
            if (expected_kind) |ek| if (!std.mem.eql(u8, frow.kind, ek)) return error.InvalidReadResult;
            if (frow.values.len < model_feat_len) return error.InvalidReadResult;
            try ms.add(.{ .kind = frow.kind, .key = frow.key, .values = frow.values[0..model_feat_len] });
        }
    }
}

/// Execute one intermediate exact-vector rescore stage (`op = 6` score-only) across
/// owning local & remote shards and return globally truncated top-`stage.size` candidates
/// allocated inside `cand_arena`.
fn runIntermediateRescoreStage(
    a: A,
    cand_arena: A,
    env: ExecutionEnv,
    read_ts: hlc.Timestamp,
    shard_slots: []const ShardSlot,
    kind_evidences: []const ?stats_mod.KindCorpusEvidence,
    stage: search_retrieve_ext.RescoreStage,
    stats_idx: usize,
    input_cands: []const window_merge.Candidate,
    carry_loc_hints: bool,
    work_used: *usize,
) ![]window_merge.Candidate {
    if (input_cands.len == 0) return &.{};

    const per_slot = try a.alloc(std.ArrayList(qt.WindowCandidateInput), shard_slots.len);
    for (per_slot) |*lst| lst.* = .empty;
    defer {
        for (per_slot) |*lst| lst.deinit(a);
        a.free(per_slot);
    }
    for (input_cands) |cand| {
        if (cand.location.root >= per_slot.len) return error.InvalidReadResult;
        try per_slot[cand.location.root].append(a, .{
            .key = cand.key,
            .score = cand.score,
            .has_loc = carry_loc_hints,
            .unit = cand.location.unit,
            .ordinal = cand.location.ordinal,
        });
    }

    const LocalEntry = struct {
        slot_idx: usize,
        gen: *Generation,
        rescore: qt.ShardRescoreSpec,
        cands: []const qt.WindowCandidateInput,
    };
    const RemoteEntry = struct {
        slot_idx: usize,
        shard_id: u64,
        rescore: qt.ShardRescoreSpec,
        cands: []const qt.WindowCandidateInput,
    };
    var locals: std.ArrayList(LocalEntry) = .empty;
    defer locals.deinit(a);
    var remotes: std.ArrayList(RemoteEntry) = .empty;
    defer remotes.deinit(a);

    for (shard_slots, per_slot, 0..) |slot, lst, slot_idx| {
        if (lst.items.len == 0) continue;
        const rs = rescoreSpecForSlot(stage, kind_evidences, slot.kind_idx, stats_idx);
        if (slot.gen) |g| {
            try locals.append(a, .{ .slot_idx = slot_idx, .gen = g, .rescore = rs, .cands = lst.items });
        } else {
            try remotes.append(a, .{ .slot_idx = slot_idx, .shard_id = slot.shard_id, .rescore = rs, .cands = lst.items });
        }
    }

    const LocalTask = struct {
        a: A,
        gen: *Generation,
        rescore: qt.ShardRescoreSpec,
        cands: []const qt.WindowCandidateInput,
        limit: usize,
        work_units: usize,
        workspace_bytes: usize,
        cancelled: ?*const std.atomic.Value(bool),
        res: ?MaterializeShardResult = null,
        err: ?anyerror = null,
        group: *qt.ParallelGroup(@This()) = undefined,
        work_node: executor.Node = undefined,
        submitted: bool = false,

        pub fn execute(self: *@This()) void {
            self.res = materializeShardWindow(
                self.a,
                self.gen,
                null,
                .{},
                null,
                &.{},
                self.rescore,
                null,
                self.cands,
                self.limit,
                self.work_units,
                self.workspace_bytes,
                self.cancelled,
            ) catch |e| {
                self.err = e;
                return;
            };
        }

        fn deinit(self: *@This()) void {
            if (self.res) |r| {
                qt.freeSearchHits(self.a, r.hits);
                if (r.feature_arena) |ar| {
                    ar.deinit();
                    self.a.destroy(ar);
                }
                self.res = null;
            }
        }
    };

    const stage_limit: usize = @intCast(stage.size);
    const use_par = env.local_exec != null and
        (locals.items.len >= 2 or (locals.items.len == 1 and remotes.items.len >= 1 and !env.local_exec.?.isCurrent()));
    const overlap_remote = use_par and remotes.items.len >= 1 and !env.local_exec.?.isCurrent();

    const tasks = try a.alloc(LocalTask, locals.items.len);
    const rem_work = env.work_units -| work_used.*;
    if (rem_work == 0) return error.QueryTooComplex;
    for (locals.items, tasks) |le, *tk| {
        tk.* = .{
            .a = a,
            .gen = le.gen,
            .rescore = le.rescore,
            .cands = le.cands,
            .limit = stage_limit,
            .work_units = rem_work,
            .workspace_bytes = env.workspace_bytes,
            .cancelled = env.cancelled,
        };
    }
    defer {
        for (tasks) |*tk| tk.deinit();
        a.free(tasks);
    }

    var local_group = if (use_par) qt.ParallelGroup(LocalTask){ .exec = env.local_exec.? } else null;
    defer if (local_group) |*g| g.join();

    if (use_par) {
        const ext_busy = if (overlap_remote) env.externalBusy() -| 1 else env.externalBusy();
        local_group.?.dispatchStealable(tasks, if (overlap_remote) 0 else 1, ext_busy);
        if (!overlap_remote) {
            local_group.?.runInline(tasks);
            local_group.?.join();
            for (tasks) |tk| if (tk.err) |e| return e;
        }
    } else {
        for (tasks) |*tk| LocalTask.execute(tk);
        for (tasks) |tk| if (tk.err) |e| return e;
    }

    var out: std.ArrayList(window_merge.Candidate) = .empty;
    if (remotes.items.len != 0) {
        const rpc = env.remote_rpc.?;
        if (env.cancelled) |c| if (c.load(.acquire)) return error.SearchCancelled;
        const rem_rpc = env.work_units -| work_used.*;
        if (rem_rpc == 0) return error.QueryTooComplex;
        const batch_fn = rpc.materialize_window orelse return error.IncompleteCoverage;
        const sids = try a.alloc(u64, remotes.items.len);
        defer a.free(sids);
        const mreqs = try a.alloc(qt.RemoteWindowMaterializeReq, remotes.items.len);
        defer a.free(mreqs);
        for (remotes.items, sids, mreqs) |re, *sdst, *rdst| {
            sdst.* = re.shard_id;
            rdst.* = .{
                .analytics = .{},
                .candidates = re.cands,
                .rescore = re.rescore,
                .limit = stage_limit,
                .work_units = rem_rpc,
                .workspace_bytes = env.workspace_bytes,
            };
        }
        const mreps = try batch_fn(rpc.context, a, sids, read_ts, mreqs, env.cancelled);
        defer {
            for (mreps) |*mr| mr.deinit();
            a.free(mreps);
        }
        if (mreps.len != remotes.items.len) return error.RemoteRpcFailed;
        for (mreps, remotes.items) |mr, re| {
            for (mr.hits) |h| {
                try out.append(cand_arena, .{
                    .location = .{ .root = re.slot_idx, .unit = 0, .ordinal = 0 },
                    .kind = try cand_arena.dupe(u8, h.kind),
                    .key = try cand_arena.dupe(u8, h.key),
                    .score = h.score,
                });
            }
        }
    }

    if (overlap_remote) {
        local_group.?.runInline(tasks);
        local_group.?.join();
        for (tasks) |tk| if (tk.err) |e| return e;
    }

    var shared_w = std.atomic.Value(usize).init(work_used.*);
    for (locals.items, tasks) |le, *tk| {
        const mres = tk.res.?;
        var mw = mres.work_used;
        try qt.chargeJoinWorkShared(env, &shared_w, &mw);
        for (mres.hits) |h| {
            try out.append(cand_arena, .{
                .location = .{ .root = le.slot_idx, .unit = 0, .ordinal = 0 },
                .kind = try cand_arena.dupe(u8, h.kind),
                .key = try cand_arena.dupe(u8, h.key),
                .score = h.score,
            });
        }
    }
    work_used.* = shared_w.load(.monotonic);

    std.mem.sort(window_merge.Candidate, out.items, {}, struct {
        fn less(_: void, l: window_merge.Candidate, r: window_merge.Candidate) bool {
            return window_topk.compare(l, r) == .lt;
        }
    }.less);
    const keep = @min(out.items.len, stage_limit);
    return out.items[0..keep];
}

pub fn executeWindowSearchAt(
    a: A,
    env: ExecutionEnv,
    root_kinds: []const []const u8,
    read_ts: hlc.Timestamp,
    req: client_types.Search,
    win: search_window.Plan,
    limit: usize,
) !SearchOutput {
    if (env.work_units == 0) return error.InvalidQueryBudget;
    try validateWindowRerankBindings(win.rerank, req.analytics, req.relations.slots.len);

    var model_state: ?model_window.State = null;
    defer if (model_state) |*ms| ms.deinit(a);

    if (root_kinds.len == 0) {
        if (win.rerank.len != 0) {
            const reg = env.models orelse return error.UnknownModel;
            var sc = execution.Scope{ .cancelled = env.cancelled, .max_work = env.work_units, .local_only = true };
            sc.enterWithParent(null);
            defer sc.leave();
            var ms = try model_window.State.init(a, win.rerank, reg);
            ms.deinit(a);
        }
        return emptyWindowOutput(a, read_ts, req.analytics);
    }

    // Rewrite embedded `.relation_ref` leaves across outer `req.query` and `.lexical`
    // branches into shared dense `.membership_slot` IDs, and prepare sparse vector dims.
    var kind_lowered_arena = std.heap.ArenaAllocator.init(a);
    defer kind_lowered_arena.deinit();
    const kla = kind_lowered_arena.allocator();

    var cond_to_slot: std.AutoHashMapUnmanaged(u32, u32) = .empty;
    var rel_cond_indices: std.ArrayList(u32) = .empty;

    const eff_outer_query = try rel_expand.rewriteQueryRelationRefsShared(kla, req.query, req.relations, &cond_to_slot, &rel_cond_indices);
    const eff_branches_mut = try kla.dupe(search_window.Branch, win.branches);
    for (eff_branches_mut) |*br| {
        if (br.source == .lexical) {
            const rw = try rel_expand.rewriteQueryRelationRefsShared(kla, .{ .plan = br.source.lexical }, req.relations, &cond_to_slot, &rel_cond_indices);
            br.source = .{ .lexical = rw.plan };
        }
    }
    const eff_branches: []const search_window.Branch = eff_branches_mut;

    var sparse_budget = core_memory.Budget{ .backing = a, .max_bytes = env.workspace_bytes, .refund = true };
    var sparse_arena = std.heap.ArenaAllocator.init(sparse_budget.allocator());
    defer sparse_arena.deinit();
    const sa = sparse_arena.allocator();

    const rescore_stages = req.retrieve_ext.rescore_stages;
    const vector_specs = try a.alloc(stats_mod.VectorBranchSpec, eff_branches.len + rescore_stages.len);
    defer a.free(vector_specs);
    for (vector_specs) |*vs| vs.* = .{};

    var work_used: usize = 0;
    {
        var prep_scope = execution.Scope{ .cancelled = env.cancelled, .max_work = env.work_units, .local_only = true };
        prep_scope.enterWithParent(null);
        defer prep_scope.leave();

        if (win.rerank.len != 0) {
            const reg = env.models orelse return error.UnknownModel;
            model_state = try model_window.State.init(a, win.rerank, reg);
        }

        const lowerSparseDims = struct {
            fn run(sa_in: A, scoring: anytype, budget: anytype) ![]u32 {
                try execution.charge(1);
                const lowered = vector_query.lower(sa_in, scoring) catch |err| {
                    if (err == error.OutOfMemory and budget.limited) return error.QueryTooComplex;
                    return err;
                };
                const dims = vector_query.dimensions(sa_in, lowered) catch |err| {
                    if (err == error.OutOfMemory and budget.limited) return error.QueryTooComplex;
                    return err;
                };
                const idxs = sa_in.alloc(u32, dims.len) catch |err| {
                    if (err == error.OutOfMemory and budget.limited) return error.QueryTooComplex;
                    return err;
                };
                for (dims, idxs) |d, *dst| dst.* = d.dimension;
                return idxs;
            }
        }.run;

        for (eff_branches, vector_specs[0..eff_branches.len]) |br, *vs| {
            switch (br.source) {
                .lexical => {},
                .vector => |vq| {
                    vs.* = .{ .vector = vq, .base_dims = try lowerSparseDims(sa, vq.scoring, &sparse_budget) };
                },
            }
        }
        for (rescore_stages, vector_specs[eff_branches.len..]) |st, *vs| {
            vs.* = .{ .vector = st.vector, .base_dims = try lowerSparseDims(sa, st.vector.scoring, &sparse_budget) };
        }
        work_used = prep_scope.work.load(.monotonic);
    }

    const kind_queries = try kla.alloc(logical.Query, root_kinds.len);
    const kind_branches_list = try kla.alloc([]const search_window.Branch, root_kinds.len);
    const kind_term_queries = try kla.alloc([]const TermQuery, root_kinds.len);
    for (0..root_kinds.len) |ki| {
        kind_queries[ki] = eff_outer_query;
        kind_branches_list[ki] = eff_branches;
        kind_term_queries[ki] = &.{};
    }

    const model_features_slice: []const search_model.Feature = if (model_state) |*ms| ms.features else &.{};
    var mmr_feat_idx: ?usize = null;
    var eff_features: []const search_model.Feature = if (req.retrieve_ext.mmr) |mmr_spec| blk_mf: {
        for (model_features_slice, 0..) |f, fi| {
            if (f == .vector and std.mem.eql(u8, f.vector, mmr_spec.field)) {
                mmr_feat_idx = fi;
                break :blk_mf model_features_slice;
            }
        }
        const ext = try kla.alloc(search_model.Feature, model_features_slice.len + 1);
        @memcpy(ext[0..model_features_slice.len], model_features_slice);
        ext[model_features_slice.len] = .{ .vector = mmr_spec.field };
        mmr_feat_idx = model_features_slice.len;
        break :blk_mf ext;
    } else model_features_slice;

    // When both `rerank` and `score` are present, defer `score` evaluation to the coordinator
    // AFTER `rerank` finishes so `{"var": "score"}` observes the post-rerank score instead of
    // being overwritten by `ms.apply` (`ZS-487`).
    var deferred_score_spec: ?DeferredScoreSpec = null;
    if (win.rerank.len != 0) {
        if (req.analytics.scoring) |sc_plan| {
            const built = try buildDeferredScoreSpec(kla, sc_plan, eff_features);
            deferred_score_spec = built.spec;
            eff_features = built.features;
        }
    }

    // Validate `eff_features` (model rerank + MMR vector field) and `rescore_stages`
    // against participating schemas upfront so invalid field types/dims fail fast even on 0 hits.
    if (env.retain_schema) |rs_fn| {
        if (eff_features.len != 0 or rescore_stages.len != 0) {
            var check_scope = execution.Scope{ .cancelled = env.cancelled, .max_work = env.work_units -| work_used, .local_only = true };
            check_scope.enterWithParent(null);
            defer check_scope.leave();
            var check_arena = std.heap.ArenaAllocator.init(a);
            defer check_arena.deinit();
            for (root_kinds) |rk| {
                const sch = try rs_fn(env.schema_ctx.?, rk);
                defer sch.release();
                if (eff_features.len != 0) {
                    const mf = try model_features.Prepared.init(check_arena.allocator(), sch, req.analytics, eff_features);
                    _ = try value_plan.prepare(check_arena.allocator(), sch, mf.plan);
                }
                for (rescore_stages) |st| {
                    if (try vector_query.field(sch, st.vector)) |fid| {
                        const lowered = try vector_query.lower(check_arena.allocator(), st.vector.scoring);
                        try vector_extra.validateScoringQuery(lowered, sch.native.borrow().field(fid));
                    }
                }
                _ = check_arena.reset(.retain_capacity);
            }
            work_used +|= check_scope.work.load(.monotonic);
        }
    }

    const has_pre_consumers = req.analytics.predicates.len != 0 or req.analytics.aggregates.len != 0;
    const pre_analytics_check = search_values.Plan{
        .fields = if (has_pre_consumers) req.analytics.fields else &.{},
        .expressions = if (has_pre_consumers) req.analytics.expressions else &.{},
        .predicates = req.analytics.predicates,
        .aggregates = req.analytics.aggregates,
    };
    const need_pre_slots = req.relations.slots.len != 0 and pre_analytics_check.usesSlots();
    const need_post_slots = req.relations.slots.len != 0 and (req.analytics.usesSlots() or rerankUsesSlots(win.rerank));

    var kind_resolved_slots = try a.alloc(?rel_exec.ResolvedRelations, root_kinds.len);
    @memset(kind_resolved_slots, null);
    defer {
        for (kind_resolved_slots) |*rs| if (rs.*) |*r| r.deinit();
        a.free(kind_resolved_slots);
    }

    const inspect_opts = hlc_query.InspectOptions{
        .source = req.source,
        .highlight = req.highlight,
        .explain = req.explain,
        .inner_hits = req.inner_hits,
        .external_score_label = if (win.rerank.len != 0)
            "candidate_window fusion+rerank score"
        else if (rescore_stages.len != 0)
            "candidate_window rescore score"
        else
            "candidate_window fusion score",
    };
    const kind_evidences = try a.alloc(?stats_mod.KindCorpusEvidence, root_kinds.len);
    @memset(kind_evidences, null);
    defer {
        for (kind_evidences) |*ke| if (ke.*) |*ev| ev.deinit();
        a.free(kind_evidences);
    }

    // Retain all local `*Generation` pins across all kinds through Phase 4 materialization.
    var shard_slots: std.ArrayList(ShardSlot) = .empty;
    defer {
        for (shard_slots.items) |slot| if (slot.gen) |g| g.release();
        shard_slots.deinit(a);
    }

    var merge = try window_merge.Merge.init(a, win);
    defer merge.deinit();

    const agg_states = try hlc_query.initAggStates(a, req.analytics.aggregates);
    defer hlc_query.deinitAggStates(a, agg_states);
    var sug_partials_arena = std.heap.ArenaAllocator.init(a);
    defer sug_partials_arena.deinit();
    var sug_partials: std.ArrayList([]const search_values.SuggestResult) = .empty;
    defer sug_partials.deinit(a);
    var total_count: u64 = 0;
    var win_join_elapsed_ns: u64 = 0;
    var win_join_recorded = false;
    defer if (win_join_recorded) {
        if (env.join_latency_hist) |jh| jh.recordNs(win_join_elapsed_ns);
    };

    for (root_kinds, 0..) |kind, kind_idx| {
        var kind_mem_sets: []KeySet = &.{};
        var built_kind_mems: usize = 0;
        defer {
            for (kind_mem_sets[0..built_kind_mems]) |*ks| ks.deinit();
            if (kind_mem_sets.len != 0) a.free(kind_mem_sets);
        }
        var kind_mem_ptrs: []?*const KeySet = &.{};
        defer if (kind_mem_ptrs.len != 0) a.free(kind_mem_ptrs);
        if (rel_cond_indices.items.len != 0) {
            kind_mem_sets = try a.alloc(KeySet, rel_cond_indices.items.len);
            kind_mem_ptrs = try a.alloc(?*const KeySet, rel_cond_indices.items.len);
            var rel_env = env;
            rel_env.join_latency_hist = null;
            for (rel_cond_indices.items, 0..) |cidx, mi| {
                rel_env.work_units = env.work_units -| work_used;
                if (rel_env.work_units == 0) return error.QueryTooComplex;
                var sub_rel = req.relations;
                sub_rel.root = cidx;
                sub_rel.slots = &.{};
                const rel_res = try rel_exec.evaluateRelationsPlanWithWork(a, rel_env, sub_rel, kind, read_ts, null, hlc_query.evaluateStageFilter);
                kind_mem_sets[mi] = rel_res.keys;
                built_kind_mems += 1;
                kind_mem_ptrs[mi] = &kind_mem_sets[mi];
                work_used +|= @max(@as(usize, 1), rel_res.work_used);
                if (work_used > env.work_units) return error.QueryTooComplex;
            }
        }
        var allowed_only: ?KeySet = null;
        defer if (allowed_only) |*ks| ks.deinit();
        if (!req.relations.empty()) {
            var rel_env = env;
            rel_env.join_latency_hist = null;
            rel_env.work_units = env.work_units -| work_used;
            if (rel_env.work_units == 0) return error.QueryTooComplex;
            if (need_pre_slots) {
                const j_t0 = if (env.io) |io| std.Io.Clock.awake.now(io).nanoseconds else 0;
                const resolved = try rel_exec.evaluateRelationsWithSlots(a, rel_env, req.relations, kind, read_ts, null, hlc_query.evaluateStageFilter);
                if (env.io) |io| {
                    const j_t1 = std.Io.Clock.awake.now(io).nanoseconds;
                    if (j_t1 > j_t0) win_join_elapsed_ns +|= @intCast(j_t1 - j_t0);
                    win_join_recorded = true;
                }
                work_used +|= resolved.work_used;
                kind_resolved_slots[kind_idx] = resolved;
            } else if (req.relations.root != null) {
                const j_t0 = if (env.io) |io| std.Io.Clock.awake.now(io).nanoseconds else 0;
                const al_res = try rel_exec.evaluateRelationsPlanWithWork(a, rel_env, req.relations, kind, read_ts, null, hlc_query.evaluateStageFilter);
                if (env.io) |io| {
                    const j_t1 = std.Io.Clock.awake.now(io).nanoseconds;
                    if (j_t1 > j_t0) win_join_elapsed_ns +|= @intCast(j_t1 - j_t0);
                    win_join_recorded = true;
                }
                allowed_only = al_res.keys;
                work_used +|= al_res.work_used;
                if (work_used > env.work_units) return error.QueryTooComplex;
            }
        }
        const allowed_ptr: ?*const KeySet = if (kind_resolved_slots[kind_idx]) |*rs|
            (if (rs.allowed_keys) |*ak| ak else null)
        else if (allowed_only) |*ao|
            ao
        else
            null;

        var kind_sids = try qt.collectShardIdsForKinds(a, env.meta, &.{kind});
        defer kind_sids.deinit(a);
        if (kind_sids.items.len == 0) continue;

        const kind_slot_start = shard_slots.items.len;
        try shard_slots.ensureUnusedCapacity(a, kind_sids.items.len);
        const gen_slots = try a.alloc(stats_mod.ShardGenSlot, kind_sids.items.len);
        defer a.free(gen_slots);

        for (kind_sids.items, gen_slots) |sid, *gs| {
            if (qt.findShardHandle(env.local_shards, sid)) |sh| {
                const g = switch (try sh.acquireGenerationAt(read_ts)) {
                    .ready => |gen| gen,
                    .wait => return error.SnapshotNotReady,
                    .stale => return error.StaleSnapshot,
                };
                shard_slots.appendAssumeCapacity(.{ .kind_idx = kind_idx, .kind = kind, .shard_id = sid, .sh_opt = sh, .gen = g });
                gs.* = .{ .shard_id = sid, .gen = g, .body_reader = sh.bodyReader() };
            } else {
                if (env.remote_rpc == null or env.remote_rpc.?.execute_window == null) return error.IncompleteCoverage;
                shard_slots.appendAssumeCapacity(.{ .kind_idx = kind_idx, .kind = kind, .shard_id = sid, .sh_opt = null, .gen = null });
                gs.* = .{ .shard_id = sid, .gen = null };
            }
        }
        const kind_slots = shard_slots.items[kind_slot_start..];

        // Per-kind schema lowering (`analyzed.lowerQuery` + `positions.pattern` collection)
        // BEFORE Phase-1 `gatherKindCorpusStats` so analyzed/multi_match/query_string/terms/range
        // tokens participate in exact global BM25/IDF and highlight/explain.
        var ret_kind_sch: ?*Schema = null;
        defer if (ret_kind_sch) |rs| rs.release();
        const ksch: ?*const Schema = blk_ks: {
            for (gen_slots) |gs| if (gs.gen) |g| break :blk_ks g.schema();
            if (env.retain_schema) |rs_fn| {
                ret_kind_sch = try rs_fn(env.schema_ctx.?, kind);
                break :blk_ks ret_kind_sch;
            }
            break :blk_ks null;
        };
        if (env.fused_agg) |fa| {
            if (ksch) |s| try fa.addSchema(fa.ctx, s);
        }

        var k_query: logical.Query = eff_outer_query;
        const k_branches_mut = try kla.dupe(search_window.Branch, eff_branches);
        var k_term_collector: corpus_mod.TermCollector = .{};
        defer k_term_collector.deinit(a);
        var k_exp_plans: std.ArrayList(logical.Query) = .empty;
        var outer_pat_refs: []analyzed.PositionsPatternRef = &.{};
        const br_pat_refs = try kla.alloc([]analyzed.PositionsPatternRef, k_branches_mut.len);
        for (br_pat_refs) |*r| r.* = &.{};
        {
            const rem_low = env.work_units -| work_used;
            if (rem_low == 0) return error.QueryTooComplex;
            var lscope = execution.Scope{ .cancelled = env.cancelled, .max_work = rem_low, .local_only = true };
            lscope.enterWithParent(null);
            defer lscope.leave();

            if (ksch) |s| {
                k_query = try analyzed.lowerQuery(kla, s, eff_outer_query);
                for (k_branches_mut) |*br| {
                    if (br.source == .lexical) {
                        const lq = try analyzed.lowerQuery(kla, s, .{ .plan = br.source.lexical });
                        br.source = .{ .lexical = try logical.normalize(kla, lq) };
                    }
                }
            }
            const need_full_terms = req.highlight != null or req.explain or env.similarities.len != 0;
            const outer_term_mode: corpus_mod.CollectMode = if (need_full_terms) .full else .collection;
            const br_term_mode: corpus_mod.CollectMode = if (need_full_terms) .full else .collection;
            try k_term_collector.appendQueryForMode(a, k_query, outer_term_mode);
            if (try corpus_mod.queryHasExpansion(a, k_query)) {
                try k_exp_plans.append(kla, k_query);
            }
            outer_pat_refs = try analyzed.collectPositionsPatterns(kla, k_query, &k_exp_plans);

            for (k_branches_mut, 0..) |br, bi| {
                if (br.source == .lexical) {
                    const lq = logical.Query{ .plan = br.source.lexical };
                    try k_term_collector.appendQueryForMode(a, lq, br_term_mode);
                    if (try corpus_mod.queryHasExpansion(a, lq)) {
                        try k_exp_plans.append(kla, lq);
                    }
                    br_pat_refs[bi] = try analyzed.collectPositionsPatterns(kla, lq, &k_exp_plans);
                }
            }
            work_used += lscope.work.load(.monotonic);
        }
        k_term_collector.seen.deinit(a);
        k_term_collector.seen = .empty;
        const k_terms_owned = try kla.dupe(TermQuery, k_term_collector.list.items);

        // Phase 1: Shared per-kind corpus + multi-sparse IDF + dictionary expansion collector.
        kind_evidences[kind_idx] = try stats_mod.gatherKindCorpusStats(
            a,
            env,
            kind,
            read_ts,
            gen_slots,
            k_terms_owned,
            vector_specs,
            k_exp_plans.items,
            &work_used,
        );
        defer if (!inspect_opts.needsLexicalCorpus() and rescore_stages.len == 0) {
            if (kind_evidences[kind_idx]) |*ev| ev.deinit();
            kind_evidences[kind_idx] = null;
        };
        const evidence = &kind_evidences[kind_idx].?;

        if (outer_pat_refs.len != 0) {
            k_query = try analyzed.rewritePositionsPatterns(kla, ksch, k_query, outer_pat_refs, evidence.rewrites);
        }
        for (k_branches_mut, 0..) |*br, bi| {
            if (br_pat_refs[bi].len != 0) {
                const rwb = try analyzed.rewritePositionsPatterns(kla, ksch, .{ .plan = br.source.lexical }, br_pat_refs[bi], evidence.rewrites);
                br.source = .{ .lexical = try logical.normalize(kla, rwb) };
            }
        }
        const k_branches: []const search_window.Branch = k_branches_mut;
        kind_queries[kind_idx] = k_query;
        kind_branches_list[kind_idx] = k_branches;
        kind_term_queries[kind_idx] = k_terms_owned;

        const has_remote = blk_hr: {
            for (kind_slots) |s| if (s.gen == null) break :blk_hr true;
            break :blk_hr false;
        };
        var allowed_slice: ?[][]const u8 = null;
        defer if (allowed_slice) |sl| a.free(sl);
        if (allowed_ptr) |set| {
            if (has_remote) {
                const sl = try a.alloc([]const u8, set.count());
                var idx: usize = 0;
                var kit = set.keyIterator();
                while (kit.next()) |k| {
                    sl[idx] = k.*;
                    idx += 1;
                }
                allowed_slice = sl;
            }
        }

        var pre_slot_arena = std.heap.ArenaAllocator.init(a);
        defer pre_slot_arena.deinit();
        const psa = pre_slot_arena.allocator();

        var full_mem_slices: [][]const []const u8 = &.{};
        if (has_remote and kind_mem_sets.len != 0) {
            full_mem_slices = try psa.alloc([]const []const u8, kind_mem_sets.len);
            for (kind_mem_sets, full_mem_slices) |*ms, *dst| {
                const sl = try psa.alloc([]const u8, ms.count());
                var idx: usize = 0;
                var kit = ms.keyIterator();
                while (kit.next()) |k| {
                    sl[idx] = k.*;
                    idx += 1;
                }
                dst.* = sl;
            }
        }

        // Phase 2: Execute `executeShardWindow` across all local & remote shards of `kind`.
        try executeKindWindowFanout(a, psa, env, .{
            .kind = kind,
            .kind_slot_start = kind_slot_start,
            .kind_slots = kind_slots,
            .need_pre_slots = need_pre_slots,
            .kind_resolved_slot = &kind_resolved_slots[kind_idx],
            .read_ts = read_ts,
            .k_query = k_query,
            .req = req,
            .multi_kind = root_kinds.len > 1,
            .k_branches = k_branches,
            .evidence = evidence,
            .k_terms_owned = k_terms_owned,
            .allowed_ptr = allowed_ptr,
            .allowed_slice = allowed_slice,
            .kind_mem_ptrs = kind_mem_ptrs,
            .full_mem_slices = full_mem_slices,
            .eff_features = eff_features,
        }, &merge, agg_states, &sug_partials_arena, &sug_partials, &total_count, &work_used);
    }

    // Phase 3: Global RRF / DBSF fusion across all shards & branches.
    var fusion_arena = std.heap.ArenaAllocator.init(a);
    defer fusion_arena.deinit();
    const fused = blk_fuse: {
        const rem_fuse = env.work_units -| work_used;
        if (rem_fuse == 0) return error.QueryTooComplex;
        var fscope = execution.Scope{ .cancelled = env.cancelled, .max_work = rem_fuse, .local_only = true };
        fscope.enterWithParent(null);
        defer fscope.leave();
        const cands = try merge.finish(fusion_arena.allocator());
        work_used += fscope.work.load(.monotonic);
        break :blk_fuse cands;
    };

    const need_post_materialize = req.analytics.scoring != null or
        req.analytics.order.len != 0 or
        req.analytics.projection.len != 0 or
        req.analytics.collapse != null or
        win.rerank.len != 0 or
        rescore_stages.len != 0 or
        req.retrieve_ext.mmr != null;

    const offset: usize = req.offset;
    const fetch_limit: usize = if (offset != 0)
        (std.math.add(usize, limit, offset) catch return error.InvalidSearchRequest)
    else
        limit;

    // Fast path: 0 extra RPCs when no terminal scoring, custom sort order, projection, or model rerank is requested!
    if (!need_post_materialize) {
        const filtered_fused = if (env.min_score) |ms| blk_mf: {
            var keep: std.ArrayList(window_merge.Candidate) = .empty;
            for (fused) |cand| {
                if (cand.score >= ms) try keep.append(fusion_arena.allocator(), cand);
            }
            break :blk_mf keep.items;
        } else fused;

        var frozen_hits: []SearchHit = &.{};
        errdefer qt.freeSearchHits(a, frozen_hits);
        if (env.freeze_window) {
            frozen_hits = try a.alloc(SearchHit, filtered_fused.len);
            var f_filled: usize = 0;
            errdefer {
                for (frozen_hits[0..f_filled]) |fh| qt.freeSearchHit(a, fh);
                a.free(frozen_hits);
                frozen_hits = &.{};
            }
            for (filtered_fused, frozen_hits) |cand, *dst| {
                const k_copy = try a.dupe(u8, cand.kind);
                errdefer a.free(k_copy);
                const key_copy = try a.dupe(u8, cand.key);
                dst.* = .{ .kind = k_copy, .key = key_copy, .score = cand.score };
                f_filled += 1;
            }
        }

        const start = @min(offset, filtered_fused.len);
        const end = @min(start +| limit, filtered_fused.len);
        const take = end - start;
        const hits = try a.alloc(SearchHit, take);
        var filled: usize = 0;
        errdefer {
            for (hits[0..filled]) |h| qt.freeSearchHit(a, h);
            a.free(hits);
        }
        for (filtered_fused[start..end], hits) |cand, *dst| {
            const k_copy = try a.dupe(u8, cand.kind);
            errdefer a.free(k_copy);
            const key_copy = try a.dupe(u8, cand.key);
            dst.* = .{ .kind = k_copy, .key = key_copy, .score = cand.score };
            filled += 1;
        }
        try hydrateWindowHits(a, env, root_kinds, read_ts, kind_queries, kind_branches_list, shard_slots.items, kind_evidences, kind_term_queries, hits, inspect_opts, &work_used);
        const meta_out = try hlc_query.finishAggAndSuggests(a, agg_states, false, req.analytics.suggests, sug_partials.items);
        return .{
            .allocator = a,
            .agg_arena = meta_out.arena,
            .read_ts = read_ts,
            .total_count = total_count,
            .hits = hits,
            .frozen_hits = frozen_hits,
            .aggregates = meta_out.aggregates,
            .suggestions = meta_out.suggestions,
            .window = merge.report,
        };
    }

    // Phase 4: Multi-stage exact vector `rescore` (0..N-1 intermediate passes + final stage
    // piggybacked onto terminal `op = 6` whenever no global truncation before scoring/order/collapse
    // is needed), post-fusion materialization (`computed_score` over global score, `relations.slots`
    // columns, `model_rerank` + `mmr` vector extraction, `order`, and `projection`) partitioned
    // strictly by owning `shard_slots[cand.location.root]`!
    var current_cands: []window_merge.Candidate = fused;
    const pre_stage_count: usize = rescore_stages.len -| 1;
    for (0..pre_stage_count) |si| {
        if (current_cands.len == 0) break;
        current_cands = try runIntermediateRescoreStage(
            a,
            fusion_arena.allocator(),
            env,
            read_ts,
            shard_slots.items,
            kind_evidences,
            rescore_stages[si],
            eff_branches.len + si,
            current_cands,
            si == 0,
            &work_used,
        );
    }

    var terminal_rescore_stage: ?search_retrieve_ext.RescoreStage = null;
    const terminal_rescore_stats_idx: usize = eff_branches.len + rescore_stages.len -| 1;
    if (rescore_stages.len != 0 and current_cands.len != 0) {
        const last_stage = rescore_stages[rescore_stages.len - 1];
        const can_piggyback = (req.analytics.scoring == null and req.analytics.order.len == 0 and req.analytics.collapse == null) or
            current_cands.len <= last_stage.size;
        if (can_piggyback) {
            terminal_rescore_stage = last_stage;
        } else {
            current_cands = try runIntermediateRescoreStage(
                a,
                fusion_arena.allocator(),
                env,
                read_ts,
                shard_slots.items,
                kind_evidences,
                last_stage,
                terminal_rescore_stats_idx,
                current_cands,
                pre_stage_count == 0,
                &work_used,
            );
        }
    }

    // When no post-fusion score-changing stage (`rescore`, `scoring`, `rerank`) runs,
    // filter `env.min_score` BEFORE post-slot expansion, `mmr_cap` pre-slicing, and `op = 6`!
    if (env.min_score) |ms| {
        if (rescore_stages.len == 0 and req.analytics.scoring == null and win.rerank.len == 0) {
            var keep: std.ArrayList(window_merge.Candidate) = .empty;
            try keep.ensureTotalCapacity(fusion_arena.allocator(), current_cands.len);
            for (current_cands) |cand| {
                if (cand.score >= ms) keep.appendAssumeCapacity(cand);
            }
            current_cands = keep.items;
        }
    }

    if (current_cands.len == 0) {
        const meta_out = try hlc_query.finishAggAndSuggests(a, agg_states, false, req.analytics.suggests, sug_partials.items);
        return .{
            .allocator = a,
            .agg_arena = meta_out.arena,
            .read_ts = read_ts,
            .total_count = total_count,
            .hits = &.{},
            .aggregates = meta_out.aggregates,
            .suggestions = meta_out.suggestions,
            .window = merge.report,
        };
    }

    // When `relations.slots` are referenced ONLY in post-fusion stages (`scoring` / `order` /
    // `projection` / `model_rerank`), expand `Frontier` exclusively over the surviving
    // `current_cands` instead of scanning the full root corpus!
    if (!need_pre_slots and need_post_slots) {
        const per_kind_cands = try a.alloc(std.ArrayList([]const u8), root_kinds.len);
        for (per_kind_cands) |*lst| lst.* = .empty;
        defer {
            for (per_kind_cands) |*lst| lst.deinit(a);
            a.free(per_kind_cands);
        }
        for (current_cands) |cand| {
            if (cand.location.root >= shard_slots.items.len) return error.InvalidReadResult;
            const ki = shard_slots.items[cand.location.root].kind_idx;
            try per_kind_cands[ki].append(a, cand.key);
        }
        for (root_kinds, per_kind_cands, 0..) |rk, lst, ki| {
            if (lst.items.len == 0) continue;
            var rel_env = env;
            rel_env.join_latency_hist = null;
            rel_env.work_units = env.work_units -| work_used;
            if (rel_env.work_units == 0) return error.QueryTooComplex;
            const j_t0 = if (env.io) |io| std.Io.Clock.awake.now(io).nanoseconds else 0;
            const resolved = try rel_exec.evaluateRelationsWithSlots(a, rel_env, req.relations, rk, read_ts, lst.items, hlc_query.evaluateStageFilter);
            if (env.io) |io| {
                const j_t1 = std.Io.Clock.awake.now(io).nanoseconds;
                if (j_t1 > j_t0) win_join_elapsed_ns +|= @intCast(j_t1 - j_t0);
                win_join_recorded = true;
            }
            work_used +|= resolved.work_used;
            kind_resolved_slots[ki] = resolved;
        }
    }

    const mmr_cap: ?usize = if (req.retrieve_ext.mmr) |mmr_spec|
        @max(fetch_limit, @as(usize, mmr_spec.candidates))
    else
        null;

    // For non-rescore/non-scoring/non-order windows with `mmr` (and no rerank/collapse/freeze),
    // `current_cands` is already in exact global order (and already `min_score`-filtered above!):
    // pre-slice to `mmr_cap` BEFORE `per_slot` so shards extract at most `mmr_cap` vectors!
    if (mmr_cap) |mc| {
        if (rescore_stages.len == 0 and
            req.analytics.scoring == null and
            req.analytics.order.len == 0 and
            req.analytics.collapse == null and
            win.rerank.len == 0 and
            !env.freeze_window and
            current_cands.len > mc)
        {
            current_cands = current_cands[0..mc];
        }
    }

    var final_hits: std.ArrayList(SearchHit) = .empty;
    var final_hits_moved = false;
    errdefer if (!final_hits_moved) {
        for (final_hits.items) |h| qt.freeSearchHit(a, h);
        final_hits.deinit(a);
    };

    var mmr_arena = std.heap.ArenaAllocator.init(a);
    defer mmr_arena.deinit();
    var mmr_vectors: mmr_mod.VectorMap = .empty;
    var score_values: ScoreValueMap = .empty;

    try materializeWindowCandidates(
        a, env, req, win, read_ts, shard_slots.items, kind_evidences, kind_resolved_slots,
        current_cands, rescore_stages, pre_stage_count, terminal_rescore_stage,
        terminal_rescore_stats_idx, eff_features, model_features_slice, mmr_feat_idx,
        deferred_score_spec, mmr_cap, fetch_limit, &mmr_arena, &mmr_vectors, &score_values, &model_state, &final_hits, &work_used,
    );

    try applyWindowModelRerankAndMmr(
        a, env, req, terminal_rescore_stage, deferred_score_spec, fetch_limit, total_count,
        &mmr_vectors, &score_values, &model_state, &final_hits, &work_used,
    );

    const sliced = try sliceFinalWindowHits(
        a, &final_hits, &final_hits_moved, req.analytics.collapse != null,
        env.freeze_window, offset, limit,
    );
    const frozen_hits = sliced.frozen_hits;
    errdefer qt.freeSearchHits(a, frozen_hits);
    const owned_hits = sliced.hits;
    errdefer qt.freeSearchHits(a, owned_hits);

    try hydrateWindowHits(a, env, root_kinds, read_ts, kind_queries, kind_branches_list, shard_slots.items, kind_evidences, kind_term_queries, owned_hits, inspect_opts, &work_used);

    const meta_out = try hlc_query.finishAggAndSuggests(a, agg_states, false, req.analytics.suggests, sug_partials.items);
    return .{
        .allocator = a,
        .agg_arena = meta_out.arena,
        .read_ts = read_ts,
        .total_count = total_count,
        .hits = owned_hits,
        .frozen_hits = frozen_hits,
        .aggregates = meta_out.aggregates,
        .suggestions = meta_out.suggestions,
        .window = merge.report,
    };
}



const KindWindowFanoutArgs = struct {
    kind: []const u8,
    kind_slot_start: usize,
    kind_slots: []const ShardSlot,
    need_pre_slots: bool,
    kind_resolved_slot: *?rel_exec.ResolvedRelations,
    read_ts: hlc.Timestamp,
    k_query: logical.Query,
    req: client_types.Search,
    multi_kind: bool,
    k_branches: []const search_window.Branch,
    evidence: *const stats_mod.KindCorpusEvidence,
    k_terms_owned: []const TermQuery,
    allowed_ptr: ?*const KeySet,
    allowed_slice: ?[][]const u8,
    kind_mem_ptrs: []const ?*const KeySet,
    full_mem_slices: []const []const []const u8,
    eff_features: []const search_model.Feature,
};

fn executeKindWindowFanout(
    a: A,
    psa: A,
    env: ExecutionEnv,
    args: KindWindowFanoutArgs,
    merge: *window_merge.Merge,
    agg_states: []aggregate.State,
    sug_partials_arena: *std.heap.ArenaAllocator,
    sug_partials: *std.ArrayList([]const search_values.SuggestResult),
    total_count: *u64,
    work_used: *usize,
) !void {
    const kind = args.kind;
    const kind_slot_start = args.kind_slot_start;
    const kind_slots = args.kind_slots;
    const need_pre_slots = args.need_pre_slots;
    const kind_resolved_slot = args.kind_resolved_slot;
    const read_ts = args.read_ts;
    const k_query = args.k_query;
    const req = args.req;
    const multi_kind = args.multi_kind;
    const k_branches = args.k_branches;
    const evidence = args.evidence;
    const k_terms_owned = args.k_terms_owned;
    const allowed_ptr = args.allowed_ptr;
    const allowed_slice = args.allowed_slice;
    const kind_mem_ptrs = args.kind_mem_ptrs;
    const full_mem_slices = args.full_mem_slices;
    const eff_features = args.eff_features;
    const LocalWinEntry = struct { slot_idx: usize, gen: *Generation, slot_table: ?slot_columns.Table };
    const RemoteWinEntry = struct {
        slot_idx: usize,
        shard_id: u64,
        allowed: ?[]const []const u8,
        membership_sets: []const []const []const u8,
        slot_table: ?slot_columns.Table,
    };
    var local_entries: std.ArrayList(LocalWinEntry) = .empty;
    defer local_entries.deinit(a);
    var remote_entries: std.ArrayList(RemoteWinEntry) = .empty;
    defer {
        for (remote_entries.items) |re| if (re.allowed) |sl| a.free(sl);
        remote_entries.deinit(a);
    }

    for (kind_slots, 0..) |slot, si| {
        const global_slot = kind_slot_start + si;
        const shard_slot_table: ?slot_columns.Table = if (need_pre_slots)
            try kind_resolved_slot.*.?.sliceForShard(psa, env.meta, slot.shard_id, kind)
        else
            null;
        if (slot.gen) |g| {
            try local_entries.append(a, .{ .slot_idx = global_slot, .gen = g, .slot_table = shard_slot_table });
        } else {
            var shard_allowed: ?[]const []const u8 = null;
            if (allowed_slice) |full_allowed| {
                shard_allowed = try qt.filterKeysForShard(a, env.meta, slot.shard_id, kind, full_allowed);
            }
            errdefer if (shard_allowed) |sl| a.free(sl);
            var shard_mems: []const []const []const u8 = &.{};
            if (full_mem_slices.len != 0) {
                const sm = try psa.alloc([]const []const u8, full_mem_slices.len);
                for (full_mem_slices, sm) |fms, *dst| {
                    dst.* = try qt.filterKeysForShard(psa, env.meta, slot.shard_id, kind, fms);
                }
                shard_mems = sm;
            }
            try remote_entries.append(a, .{
                .slot_idx = global_slot,
                .shard_id = slot.shard_id,
                .allowed = shard_allowed,
                .membership_sets = shard_mems,
                .slot_table = shard_slot_table,
            });
        }
    }

    var shared_work = std.atomic.Value(usize).init(work_used.*);
    const rem_rpc_budget = env.work_units -| work_used.*;
    if (rem_rpc_budget == 0) return error.QueryTooComplex;

    const LocalWinTask = struct {
        a: A,
        env: ExecutionEnv,
        gen: *Generation,
        eval_ms: u64,
        query: logical.Query,
        analytics: search_values.Plan,
        branches: []const search_window.Branch,
        branch_score_thresholds: []const ?f32,
        evidence: *const stats_mod.KindCorpusEvidence,
        term_queries: []const TermQuery,
        allowed_keys: ?*const KeySet,
        membership_sets: []const ?*const KeySet,
        slot_table: ?slot_columns.Table,
        model_features_check: []const search_model.Feature,
        shared_work: *std.atomic.Value(usize),
        allow_part_parallel: bool = false,
        res: ?qt.RemoteWindowReply = null,
        err: ?anyerror = null,
        group: *qt.ParallelGroup(@This()) = undefined,
        work_node: executor.Node = undefined,
        submitted: bool = false,

        pub fn execute(self: *@This()) void {
            self.res = self.runInner() catch |e| {
                self.err = e;
                return;
            };
        }

        fn runInner(self: *@This()) !qt.RemoteWindowReply {
            const corpus_in = try qt.buildLocalCorpusInput(
                self.a,
                self.gen.schema(),
                self.evidence.total_docs,
                self.evidence.field_stats,
                self.term_queries,
                self.evidence.term_stats,
                self.evidence.extra_terms,
                self.evidence.rewrites,
            );
            defer qt.freeLocalCorpusInput(self.a, corpus_in);
            var mem_maps: []?*const std.StringHashMapUnmanaged(void) = &.{};
            defer if (mem_maps.len != 0) self.a.free(mem_maps);
            if (self.membership_sets.len != 0) {
                mem_maps = try self.a.alloc(?*const std.StringHashMapUnmanaged(void), self.membership_sets.len);
                for (self.membership_sets, mem_maps) |ms, *dst| {
                    dst.* = if (ms) |m| &m.map else null;
                }
            }
            return executeShardWindow(self.a, self.gen, .{
                .similarities = self.env.similarities,
                .query = self.query,
                .analytics = self.analytics,
                .branches = self.branches,
                .branch_vector_stats = self.evidence.branch_vector_stats[0..self.branches.len],
                .branch_score_thresholds = self.branch_score_thresholds,
                .allowed_keys = if (self.allowed_keys) |ak| &ak.map else null,
                .membership_sets = mem_maps,
                .slot_table = self.slot_table,
                .eval_ms = self.eval_ms,
                .model_features_check = self.model_features_check,
                .agg_tree = if (self.env.fused_agg) |fa| fa.agg_tree else &.{},
                .agg_tree_query_hash = if (self.env.fused_agg) |fa| fa.query_hash else @splat(0),
                .agg_tree_allow_missing_fields = if (self.env.fused_agg) |fa| fa.allow_missing_fields else false,
                .io = self.env.io,
                .workspace_bytes = self.env.workspace_bytes,
                .work_units = self.env.work_units,
                .shared_work_used = self.shared_work,
                .total_work_ceiling = self.env.work_units,
                .part_exec = if (self.allow_part_parallel) self.env.local_exec else null,
                .busy_exec = if (self.allow_part_parallel) self.env.busy_exec else null,
            }, corpus_in, self.env.cancelled);
        }

        fn deinit(self: *@This()) void {
            if (self.res) |*r| {
                r.deinit();
                self.res = null;
            }
        }
    };

    var win_shard_analytics = req.analytics;
    if (req.analytics.suggests.len != 0 and (kind_slots.len > 1 or multi_kind)) {
        win_shard_analytics.suggests = try hlc_query.expandShardSuggests(psa, req.analytics.suggests);
    }

    const win_eval_ms = hlc.physicalMs(read_ts);
    const local_tasks = try a.alloc(LocalWinTask, local_entries.items.len);
    for (local_entries.items, local_tasks) |le, *tk| {
        tk.* = .{
            .a = a,
            .env = env,
            .gen = le.gen,
            .eval_ms = win_eval_ms,
            .query = k_query,
            .analytics = win_shard_analytics,
            .branches = k_branches,
            .branch_score_thresholds = req.retrieve_ext.branch_score_thresholds,
            .evidence = evidence,
            .term_queries = k_terms_owned,
            .allowed_keys = allowed_ptr,
            .membership_sets = kind_mem_ptrs,
            .slot_table = le.slot_table,
            .model_features_check = eff_features,
            .shared_work = &shared_work,
            .allow_part_parallel = (local_entries.items.len == 1),
        };
    }
    defer {
        for (local_tasks) |*tk| tk.deinit();
        a.free(local_tasks);
    }

    var remote_replies: std.ArrayList(qt.RemoteWindowReply) = .empty;
    defer {
        for (remote_replies.items) |*rr| rr.deinit();
        remote_replies.deinit(a);
    }

    var win_overlap: qt.LocalRemoteOverlap(LocalWinTask) = .{};
    defer win_overlap.deinit();
    win_overlap.start(local_tasks, env, remote_entries.items.len != 0, false);
    try win_overlap.checkNonOverlappedErrors(local_tasks);

    if (remote_entries.items.len != 0) {
        const rpc = env.remote_rpc.?;
        if (env.cancelled) |c| if (c.load(.acquire)) return error.SearchCancelled;
        const batch_fn = rpc.execute_window orelse return error.IncompleteCoverage;
        const sids = try a.alloc(u64, remote_entries.items.len);
        defer a.free(sids);
        const reqs = try a.alloc(qt.RemoteWindowReq, remote_entries.items.len);
        defer a.free(reqs);
        for (remote_entries.items, sids, reqs) |re, *sid_dst, *req_dst| {
            sid_dst.* = re.shard_id;
            req_dst.* = .{
                .query = k_query,
                .analytics = win_shard_analytics,
                .branches = k_branches,
                .branch_vector_stats = evidence.branch_vector_stats[0..k_branches.len],
                .branch_score_thresholds = req.retrieve_ext.branch_score_thresholds,
                .corpus_live_documents = evidence.total_docs,
                .corpus_fields = evidence.field_stats,
                .corpus_terms = evidence.full_term_queries,
                .corpus_term_stats = evidence.full_term_stats,
                .corpus_rewrites = evidence.rewrites,
                .allowed_keys = re.allowed,
                .membership_sets = re.membership_sets,
                .slot_table = re.slot_table,
                .model_features_check = eff_features,
                .agg_tree = if (env.fused_agg) |fa| fa.agg_tree else &.{},
                .agg_tree_query_hash = if (env.fused_agg) |fa| fa.query_hash else @splat(0),
                .agg_tree_allow_missing_fields = if (env.fused_agg) |fa| fa.allow_missing_fields else false,
                .work_units = rem_rpc_budget,
                .workspace_bytes = env.workspace_bytes,
            };
        }
        const batch_replies = try batch_fn(rpc.context, a, sids, read_ts, reqs, env.cancelled);
        errdefer {
            for (batch_replies) |*rr| rr.deinit();
            a.free(batch_replies);
        }
        if (batch_replies.len != remote_entries.items.len) return error.RemoteRpcFailed;
        try remote_replies.ensureTotalCapacity(a, batch_replies.len);
        for (batch_replies) |rr| remote_replies.appendAssumeCapacity(rr);
        a.free(batch_replies);
    }

    try win_overlap.finish(local_tasks);
    work_used.* = shared_work.load(.monotonic);

    var conv_arena = std.heap.ArenaAllocator.init(a);
    defer conv_arena.deinit();
    const ca = conv_arena.allocator();

    var li: usize = 0;
    var ri: usize = 0;
    for (0..kind_slots.len) |si| {
        const global_slot = kind_slot_start + si;
        const rep = if (li < local_entries.items.len and local_entries.items[li].slot_idx == global_slot) blk_l: {
            defer li += 1;
            break :blk_l local_tasks[li].res.?;
        } else blk_r: {
            defer ri += 1;
            break :blk_r remote_replies.items[ri];
        };

        total_count.* = try std.math.add(u64, total_count.*, rep.count);
        try hlc_query.mergeAggStates(agg_states, rep.aggregates);
        if (env.fused_agg) |fa| {
            if (rep.agg_tree_partials.len != 0) try fa.mergePartials(fa.ctx, rep.agg_tree_partials);
        }
        if (rep.suggestions.len != 0) {
            try sug_partials.append(a, try search_values.copy([]const search_values.SuggestResult, sug_partials_arena.allocator(), rep.suggestions));
        }

        const bresults = try ca.alloc(window_source.BranchResult, rep.branches.len);
        for (rep.branches, bresults) |rb, *br_out| {
            const hits = try ca.alloc(window_source.Hit, rb.hits.len);
            for (rb.hits, hits) |rh, *ho| {
                ho.* = .{ .unit = rh.unit, .ordinal = rh.ordinal, .key = rh.key, .score = rh.score };
            }
            br_out.* = .{
                .hits = hits,
                .ann_segments = rb.ann_segments,
                .exact_segments = rb.exact_segments,
                .visited_nodes = rb.visited_nodes,
                .fallback_segments = rb.fallback_segments,
                .distance_evaluations = rb.distance_evaluations,
            };
        }
        try merge.add(global_slot, kind, bresults);
        _ = conv_arena.reset(.retain_capacity);
    }
}

fn materializeWindowCandidates(
    a: A,
    env: ExecutionEnv,
    req: client_types.Search,
    win: search_window.Plan,
    read_ts: hlc.Timestamp,
    shard_slots: []const ShardSlot,
    kind_evidences: []const ?stats_mod.KindCorpusEvidence,
    kind_resolved_slots: []?rel_exec.ResolvedRelations,
    current_cands: []const window_merge.Candidate,
    rescore_stages: []const search_retrieve_ext.RescoreStage,
    pre_stage_count: usize,
    terminal_rescore_stage: ?search_retrieve_ext.RescoreStage,
    terminal_rescore_stats_idx: usize,
    eff_features: []const search_model.Feature,
    model_features_slice: []const search_model.Feature,
    mmr_feat_idx: ?usize,
    deferred_score_spec: ?DeferredScoreSpec,
    mmr_cap: ?usize,
    fetch_limit: usize,
    mmr_arena: *std.heap.ArenaAllocator,
    mmr_vectors: *mmr_mod.VectorMap,
    score_values: *ScoreValueMap,
    model_state: *?model_window.State,
    final_hits: *std.ArrayList(SearchHit),
    work_used: *usize,
) !void {
    const per_slot = try a.alloc(std.ArrayList(qt.WindowCandidateInput), shard_slots.len);
    for (per_slot) |*lst| lst.* = .empty;
    defer {
        for (per_slot) |*lst| lst.deinit(a);
        a.free(per_slot);
    }
    const carry_loc_hints = (pre_stage_count == 0 and (rescore_stages.len == 0 or terminal_rescore_stage != null));
    for (current_cands) |cand| {
        if (cand.location.root >= per_slot.len) return error.InvalidReadResult;
        try per_slot[cand.location.root].append(a, .{
            .key = cand.key,
            .score = cand.score,
            .has_loc = carry_loc_hints,
            .unit = cand.location.unit,
            .ordinal = cand.location.ordinal,
        });
    }

    var post_slot_arena = std.heap.ArenaAllocator.init(a);
    defer post_slot_arena.deinit();
    const psta = post_slot_arena.allocator();

    var mat_analytics = req.analytics;
    if (deferred_score_spec != null) mat_analytics.scoring = null;

    const mat_min_score: ?f32 = if (win.rerank.len == 0) env.min_score else null;
    const max_post_size: usize = if (terminal_rescore_stage) |ts|
        @min(current_cands.len, @as(usize, @intCast(ts.size)))
    else
        current_cands.len;
    const shard_mat_limit: usize = if (win.rerank.len != 0 or env.freeze_window or req.analytics.collapse != null or (mmr_cap != null and req.analytics.order.len != 0))
        max_post_size
    else if (mmr_cap) |mc|
        @min(max_post_size, mc)
    else
        @min(max_post_size, fetch_limit);

    const LocalMatEntry = struct {
        sh: qt.ShardHandle,
        gen: *Generation,
        slot_table: ?slot_columns.Table,
        rescore: ?qt.ShardRescoreSpec,
        cands: []const qt.WindowCandidateInput,
    };
    const RemoteMatEntry = struct {
        shard_id: u64,
        kind: []const u8,
        slot_table: ?slot_columns.Table,
        rescore: ?qt.ShardRescoreSpec,
        cands: []const qt.WindowCandidateInput,
    };
    var local_mat: std.ArrayList(LocalMatEntry) = .empty;
    defer local_mat.deinit(a);
    var remote_mat: std.ArrayList(RemoteMatEntry) = .empty;
    defer remote_mat.deinit(a);

    for (shard_slots, per_slot) |slot, lst| {
        if (lst.items.len == 0) continue;
        const st_opt: ?slot_columns.Table = if (kind_resolved_slots[slot.kind_idx]) |*rs|
            try rs.sliceForShard(psta, env.meta, slot.shard_id, slot.kind)
        else
            null;
        const rs_opt: ?qt.ShardRescoreSpec = if (terminal_rescore_stage) |ts|
            rescoreSpecForSlot(ts, kind_evidences, slot.kind_idx, terminal_rescore_stats_idx)
        else
            null;
        if (slot.gen) |g| {
            try local_mat.append(a, .{
                .sh = slot.sh_opt.?,
                .gen = g,
                .slot_table = st_opt,
                .rescore = rs_opt,
                .cands = lst.items,
            });
        } else {
            try remote_mat.append(a, .{
                .shard_id = slot.shard_id,
                .kind = slot.kind,
                .slot_table = st_opt,
                .rescore = rs_opt,
                .cands = lst.items,
            });
        }
    }

    const has_stored_feature = blk_sf: {
        for (eff_features) |mf| {
            if (mf == .stored) break :blk_sf true;
        }
        break :blk_sf false;
    };

    const LocalMatTask = struct {
        a: A,
        gen: *Generation,
        analytics: search_values.Plan,
        slot_table: ?slot_columns.Table,
        features: []const search_model.Feature,
        rescore: ?qt.ShardRescoreSpec,
        min_score: ?f32,
        cands: []const qt.WindowCandidateInput,
        limit: usize,
        work_units: usize,
        workspace_bytes: usize,
        cancelled: ?*const std.atomic.Value(bool),
        res: ?MaterializeShardResult = null,
        err: ?anyerror = null,
        group: *qt.ParallelGroup(@This()) = undefined,
        work_node: executor.Node = undefined,
        submitted: bool = false,

        pub fn execute(self: *@This()) void {
            self.res = materializeShardWindow(
                self.a,
                self.gen,
                null, // Strictly zero `BodyStore`/`BodyGate` I/O on `work_exec.progress` (`AGENTS.md §5`).
                self.analytics,
                self.slot_table,
                self.features,
                self.rescore,
                self.min_score,
                self.cands,
                self.limit,
                self.work_units,
                self.workspace_bytes,
                self.cancelled,
            ) catch |e| {
                self.err = e;
                return;
            };
        }

        fn deinit(self: *@This()) void {
            if (self.res) |r| {
                qt.freeSearchHits(self.a, r.hits);
                if (r.feature_arena) |ar| {
                    ar.deinit();
                    self.a.destroy(ar);
                }
                self.res = null;
            }
        }
    };

    const use_local_mat_parallel = !has_stored_feature and env.local_exec != null and
        (local_mat.items.len >= 2 or (local_mat.items.len == 1 and remote_mat.items.len >= 1 and !env.local_exec.?.isCurrent()));
    const overlap_mat_remote = use_local_mat_parallel and remote_mat.items.len >= 1 and !env.local_exec.?.isCurrent();

    const local_tasks: []LocalMatTask = if (use_local_mat_parallel) blk_lt: {
        const rem_mat_work = env.work_units -| work_used.*;
        if (rem_mat_work == 0) return error.QueryTooComplex;
        const arr = try a.alloc(LocalMatTask, local_mat.items.len);
        for (local_mat.items, arr) |lm, *tk| {
            tk.* = .{
                .a = a,
                .gen = lm.gen,
                .analytics = mat_analytics,
                .slot_table = lm.slot_table,
                .features = eff_features,
                .rescore = lm.rescore,
                .min_score = mat_min_score,
                .cands = lm.cands,
                .limit = shard_mat_limit,
                .work_units = rem_mat_work,
                .workspace_bytes = env.workspace_bytes,
                .cancelled = env.cancelled,
            };
        }
        break :blk_lt arr;
    } else &.{};
    defer if (local_tasks.len != 0) {
        for (local_tasks) |*tk| tk.deinit();
        a.free(local_tasks);
    };

    // Declare `local_group` AFTER `local_tasks` so LIFO `defer` always joins active
    // workers BEFORE freeing `local_tasks` on any early error return (`ZS-302`).
    var local_group = if (use_local_mat_parallel) qt.ParallelGroup(LocalMatTask){ .exec = env.local_exec.? } else null;
    defer if (local_group) |*g| g.join();

    if (use_local_mat_parallel) {
        const ext_busy = if (overlap_mat_remote) env.externalBusy() -| 1 else env.externalBusy();
        local_group.?.dispatchStealable(local_tasks, if (overlap_mat_remote) 0 else 1, ext_busy);
        if (!overlap_mat_remote) {
            local_group.?.runInline(local_tasks);
            local_group.?.join();
            for (local_tasks) |tk| if (tk.err) |e| return e;
        }
    } else {
        for (local_mat.items) |*lm| {
            const rem_mat_work = env.work_units -| work_used.*;
            if (rem_mat_work == 0) return error.QueryTooComplex;
            const mres = try materializeShardWindow(
                a,
                lm.gen,
                if (has_stored_feature) lm.sh.bodyReader() else null,
                mat_analytics,
                lm.slot_table,
                eff_features,
                lm.rescore,
                mat_min_score,
                lm.cands,
                shard_mat_limit,
                rem_mat_work,
                env.workspace_bytes,
                env.cancelled,
            );
            defer if (mres.feature_arena) |ar| {
                ar.deinit();
                a.destroy(ar);
            };
            work_used.* += mres.work_used;
            const mhits = mres.hits;
            defer a.free(mhits);
            var transferred: usize = 0;
            errdefer {
                for (mhits[transferred..]) |h| qt.freeSearchHit(a, h);
            }
            if (mmr_feat_idx) |mfi| {
                try collectMmrVectorsFromRows(mmr_arena.allocator(), mmr_vectors, mres.feature_rows, mfi);
            }
            if (deferred_score_spec) |dss| {
                try collectDeferredScoreValues(mmr_arena.allocator(), score_values, mres.feature_rows, dss);
            }
            if (model_state.*) |*ms| {
                const rem_add = env.work_units -| work_used.*;
                if (rem_add == 0) return error.QueryTooComplex;
                var add_scope = execution.Scope{ .cancelled = env.cancelled, .max_work = rem_add, .local_only = true };
                add_scope.enterWithParent(null);
                defer add_scope.leave();
                try addModelRowsSliced(ms, mhits, mres.feature_rows, model_features_slice.len, null);
                work_used.* += add_scope.work.load(.monotonic);
            }
            try final_hits.ensureUnusedCapacity(a, mhits.len);
            for (mhits) |h| {
                final_hits.appendAssumeCapacity(h);
                transferred += 1;
            }
        }
    }

    if (remote_mat.items.len != 0) {
        const rpc = env.remote_rpc.?;
        if (env.cancelled) |c| if (c.load(.acquire)) return error.SearchCancelled;
        const rem_mat_rpc = env.work_units -| work_used.*;
        if (rem_mat_rpc == 0) return error.QueryTooComplex;

        const batch_fn = rpc.materialize_window orelse return error.IncompleteCoverage;
        const sids = try a.alloc(u64, remote_mat.items.len);
        defer a.free(sids);
        const mreqs = try a.alloc(qt.RemoteWindowMaterializeReq, remote_mat.items.len);
        defer a.free(mreqs);
        for (remote_mat.items, sids, mreqs) |rm, *sid_dst, *req_dst| {
            sid_dst.* = rm.shard_id;
            req_dst.* = .{
                .analytics = mat_analytics,
                .candidates = rm.cands,
                .slot_table = rm.slot_table,
                .features = eff_features,
                .rescore = rm.rescore,
                .min_score = mat_min_score,
                .limit = shard_mat_limit,
                .work_units = rem_mat_rpc,
                .workspace_bytes = env.workspace_bytes,
            };
        }
        const mreps = try batch_fn(rpc.context, a, sids, read_ts, mreqs, env.cancelled);
        defer {
            for (mreps) |*mr| mr.deinit();
            a.free(mreps);
        }
        if (mreps.len != remote_mat.items.len) return error.RemoteRpcFailed;
        for (mreps, remote_mat.items) |mr, rm| {
            if (mmr_feat_idx) |mfi| {
                try collectMmrVectorsFromRows(mmr_arena.allocator(), mmr_vectors, mr.feature_rows, mfi);
            }
            if (deferred_score_spec) |dss| {
                try collectDeferredScoreValues(mmr_arena.allocator(), score_values, mr.feature_rows, dss);
            }
            if (model_state.*) |*ms| {
                const rem_add = env.work_units -| work_used.*;
                if (rem_add == 0) return error.QueryTooComplex;
                var add_scope = execution.Scope{ .cancelled = env.cancelled, .max_work = rem_add, .local_only = true };
                add_scope.enterWithParent(null);
                defer add_scope.leave();
                try addModelRowsSliced(ms, mr.hits, mr.feature_rows, model_features_slice.len, rm.kind);
                work_used.* += add_scope.work.load(.monotonic);
            }
            for (mr.hits) |h| {
                const cloned = try qt.cloneSearchHit(a, h);
                errdefer qt.freeSearchHit(a, cloned);
                try final_hits.append(a, cloned);
            }
        }
    }

    if (use_local_mat_parallel) {
        if (overlap_mat_remote) {
            local_group.?.runInline(local_tasks);
            local_group.?.join();
        }
        for (local_tasks) |tk| if (tk.err) |e| return e;

        var shared_mat_work = std.atomic.Value(usize).init(work_used.*);
        for (local_tasks) |*tk| {
            var mres = tk.res.?;
            var mw = mres.work_used;
            try qt.chargeJoinWorkShared(env, &shared_mat_work, &mw);
            work_used.* = shared_mat_work.load(.monotonic);

            if (mmr_feat_idx) |mfi| {
                try collectMmrVectorsFromRows(mmr_arena.allocator(), mmr_vectors, mres.feature_rows, mfi);
            }
            if (deferred_score_spec) |dss| {
                try collectDeferredScoreValues(mmr_arena.allocator(), score_values, mres.feature_rows, dss);
            }
            if (model_state.*) |*ms| {
                const rem_add = env.work_units -| work_used.*;
                if (rem_add == 0) return error.QueryTooComplex;
                var add_scope = execution.Scope{ .cancelled = env.cancelled, .max_work = rem_add, .local_only = true };
                add_scope.enterWithParent(null);
                defer add_scope.leave();
                try addModelRowsSliced(ms, mres.hits, mres.feature_rows, model_features_slice.len, null);
                work_used.* += add_scope.work.load(.monotonic);
                shared_mat_work.store(work_used.*, .monotonic);
            }
            if (mres.feature_arena) |ar| {
                ar.deinit();
                a.destroy(ar);
                mres.feature_arena = null;
                mres.feature_rows = &.{};
                tk.res = mres;
            }

            try final_hits.ensureUnusedCapacity(a, mres.hits.len);
            for (mres.hits) |h| final_hits.appendAssumeCapacity(h);
            a.free(mres.hits);
            mres.hits = &.{};
            tk.res = mres;
        }
    }
}

fn applyWindowModelRerankAndMmr(
    a: A,
    env: ExecutionEnv,
    req: client_types.Search,
    terminal_rescore_stage: ?search_retrieve_ext.RescoreStage,
    deferred_score_spec: ?DeferredScoreSpec,
    fetch_limit: usize,
    total_count: u64,
    mmr_vectors: *mmr_mod.VectorMap,
    score_values: *ScoreValueMap,
    model_state: *?model_window.State,
    final_hits: *std.ArrayList(SearchHit),
    work_used: *usize,
) !void {
    // If the final exact-vector rescore stage rode onto terminal `op = 6`, cap globally
    // to `terminal_rescore_stage.size` in deterministic score-desc order BEFORE `rerank` / `mmr`.
    if (terminal_rescore_stage) |ts| {
        if (final_hits.items.len > ts.size) {
            hlc_query.sortAndTruncateHits(a, final_hits, &.{}, @intCast(ts.size));
        }
    }

    const post_sort_limit: usize = if (env.freeze_window)
        std.math.maxInt(usize)
    else if (req.retrieve_ext.mmr) |mmr_spec|
        @max(fetch_limit, @as(usize, mmr_spec.candidates))
    else
        fetch_limit;

    if (model_state.*) |*ms| {
        const rem_model = env.work_units -| work_used.*;
        if (rem_model == 0) return error.QueryTooComplex;
        var mscope = execution.Scope{ .cancelled = env.cancelled, .max_work = rem_model, .local_only = true };
        mscope.enterWithParent(null);
        defer mscope.leave();

        // Sort deterministically into global pre-model order before stage 0 so multi-shard
        // arrival order never affects model callbacks or equal-score tie ordering!
        hlc_query.sortAndTruncateHits(a, final_hits, &.{}, std.math.maxInt(usize));

        const res_arena = try a.create(std.heap.ArenaAllocator);
        res_arena.* = .init(a);
        const tmp_hits = res_arena.allocator().alloc(client_types.Hit, final_hits.items.len) catch |err| {
            res_arena.deinit();
            a.destroy(res_arena);
            return err;
        };
        var tmp_res = collector_mod.Result{
            .allocator = a,
            .storage = res_arena,
            .hits = tmp_hits,
            .count = total_count,
            .aggregates = &.{},
        };
        defer tmp_res.deinit();
        for (final_hits.items, tmp_res.hits) |fh, *th| {
            th.* = .{ .kind = fh.kind, .key = fh.key, .score = fh.score, .sort = fh.sort, .values = fh.values, .collapse_key = fh.collapse_key };
        }

        // Run rerank stages keeping hits in score-desc order; deferred `score`, `min_score`,
        // `mmr`, and explicit `sort`/`collapse` run cleanly downstream in pipeline order.
        try ms.apply(a, &tmp_res, &.{});

        var reranked_hits: std.ArrayList(SearchHit) = .empty;
        errdefer {
            for (reranked_hits.items) |rh| qt.freeSearchHit(a, rh);
            reranked_hits.deinit(a);
        }
        try reranked_hits.ensureTotalCapacity(a, tmp_res.hits.len);
        for (tmp_res.hits) |th| {
            var cloned = try qt.cloneSearchHit(a, .{
                .kind = th.kind,
                .key = th.key,
                .score = th.score,
                .sort = @constCast(th.sort),
                .values = @constCast(th.values),
                .collapse_key = th.collapse_key,
            });
            errdefer qt.freeSearchHit(a, cloned);
            if (deferred_score_spec) |dss| {
                const vals: []const ?search_values.Scalar = if (dss.binding_count == 0)
                    &.{}
                else
                    score_values.get(.{ .kind = cloned.kind, .key = cloned.key }) orelse return error.IncompleteLookup;
                cloned.score = try evalDeferredScore(a, dss, cloned.score, vals);
            }
            for (req.analytics.order, 0..) |term, oi| {
                if (term.key == .score and oi < cloned.sort.len) {
                    if (cloned.sort[oi]) |old_s| old_s.deinit(a);
                    cloned.sort[oi] = .{ .real = cloned.score };
                }
            }
            reranked_hits.appendAssumeCapacity(cloned);
        }
        work_used.* += mscope.work.load(.monotonic);
        for (final_hits.items) |fh| qt.freeSearchHit(a, fh);
        final_hits.deinit(a);
        final_hits.* = reranked_hits;
        reranked_hits = .empty;
    }

    if (env.min_score) |min_sc| qt.filterHitsByMinScore(a, final_hits, min_sc);

    if (req.retrieve_ext.mmr) |mmr_spec| {
        if (req.analytics.collapse == null) {
            // MMR always operates on score-desc relevance candidates before optional explicit `sort`.
            hlc_query.sortAndTruncateHits(a, final_hits, &.{}, post_sort_limit);
            if (final_hits.items.len > 1) {
                const rem_mmr = env.work_units -| work_used.*;
                if (rem_mmr == 0) return error.QueryTooComplex;
                var mmr_scope = execution.Scope{ .cancelled = env.cancelled, .max_work = rem_mmr, .local_only = true };
                mmr_scope.enterWithParent(null);
                defer mmr_scope.leave();
                try mmr_mod.applyInPlace(SearchHit, a, final_hits.items, mmr_spec, mmr_vectors);
                work_used.* += mmr_scope.work.load(.monotonic);
            }
            if (req.analytics.order.len != 0) {
                if (!env.freeze_window and final_hits.items.len > fetch_limit) {
                    for (final_hits.items[fetch_limit..]) |h| qt.freeSearchHit(a, h);
                    final_hits.items.len = fetch_limit;
                }
                hlc_query.sortAndTruncateHits(a, final_hits, req.analytics.order, if (env.freeze_window) std.math.maxInt(usize) else fetch_limit);
            }
            return;
        }
    }

    try hlc_query.sortAndCollapseOrTruncateHits(
        a,
        final_hits,
        req.analytics,
        post_sort_limit,
    );
}

const SlicedWindowHits = struct {
    hits: []SearchHit,
    frozen_hits: []SearchHit,
};

fn sliceFinalWindowHits(
    a: A,
    final_hits: *std.ArrayList(SearchHit),
    final_hits_moved: *bool,
    has_collapse: bool,
    freeze_window: bool,
    offset: usize,
    limit: usize,
) !SlicedWindowHits {
    var frozen_hits: []SearchHit = &.{};
    errdefer qt.freeSearchHits(a, frozen_hits);
    var owned_hits: []SearchHit = &.{};
    if (freeze_window) {
        frozen_hits = try final_hits.toOwnedSlice(a);
        final_hits_moved.* = true;
        if (has_collapse) {
            const sl = hlc_query.sliceCollapsedSearchHits(frozen_hits, 0, limit);
            owned_hits = try qt.cloneSearchHits(a, frozen_hits[sl.start..sl.end]);
        } else {
            const take = @min(limit, frozen_hits.len);
            owned_hits = try qt.cloneSearchHits(a, frozen_hits[0..take]);
        }
    } else if (offset != 0) {
        const all_sorted = try final_hits.toOwnedSlice(a);
        final_hits_moved.* = true;
        defer qt.freeSearchHits(a, all_sorted);
        if (has_collapse) {
            const sl = hlc_query.sliceCollapsedSearchHits(all_sorted, offset, limit);
            owned_hits = try qt.cloneSearchHits(a, all_sorted[sl.start..sl.end]);
        } else {
            const st = @min(offset, all_sorted.len);
            const en = @min(st +| limit, all_sorted.len);
            owned_hits = try qt.cloneSearchHits(a, all_sorted[st..en]);
        }
    } else {
        if (!has_collapse and final_hits.items.len > limit) {
            for (final_hits.items[limit..]) |h| qt.freeSearchHit(a, h);
            final_hits.items.len = limit;
        }
        owned_hits = try final_hits.toOwnedSlice(a);
        final_hits_moved.* = true;
    }
    return .{ .hits = owned_hits, .frozen_hits = frozen_hits };
}
const search_inspect = @import("../../protocol/search/inspect.zig");

fn similarityEql(x: logical.Similarity, y: logical.Similarity) bool {
    if (@as(u32, @bitCast(x.k1)) != @as(u32, @bitCast(y.k1))) return false;
    if (@as(u32, @bitCast(x.b)) != @as(u32, @bitCast(y.b))) return false;
    if (x.provider == null and y.provider == null) return true;
    if (x.provider == null or y.provider == null) return false;
    const xp = x.provider.?;
    const yp = y.provider.?;
    return xp.version == yp.version and std.mem.eql(u8, xp.name, yp.name) and std.mem.eql(u8, xp.context, yp.context);
}

fn mergeSameSimPlans(aa: A, plans: []const logical.Plan) !logical.Query {
    std.debug.assert(plans.len != 0);
    if (plans.len == 1) return .{ .plan = plans[0] };

    var all_nodes: std.ArrayList(logical.Node) = .empty;
    const roots = try aa.alloc(u32, plans.len);
    for (plans, roots) |p, *root_dst| {
        const offset: u32 = std.math.cast(u32, all_nodes.items.len) orelse return error.QueryTooComplex;
        for (p.nodes) |node| {
            try all_nodes.append(aa, try shiftNodeRefs(aa, node, offset));
        }
        root_dst.* = p.root + offset;
    }
    const root_idx: u32 = std.math.cast(u32, all_nodes.items.len) orelse return error.QueryTooComplex;
    try all_nodes.append(aa, .{ .boolean = .{ .should = roots } });
    return .{
        .plan = .{
            .nodes = all_nodes.items,
            .root = root_idx,
            .similarity = plans[0].similarity,
        },
    };
}

/// Partition `candidate_window` inspection queries by exact `logical.Similarity`:
/// - Never mixes boolean eligibility `outer` into lexical scoring branches (prevents
///   `outer` from overwriting custom `k1`/`b`/provider similarity or adding bogus `+1.0`
///   filter scores into `explanation`!).
/// - Falls back to `outer` ONLY when 0 lexical retrieval branches exist (e.g. pure vector window).
/// - Groups multiple lexical branches that share identical `Similarity` into one `Plan`,
///   and emits separate `Query` entries when lexical branches have distinct `Similarity` specs.
pub fn buildWindowInspectQueries(
    aa: A,
    outer: logical.Query,
    branches: []const search_window.Branch,
) ![]logical.Query {
    var lex_plans: std.ArrayList(logical.Plan) = .empty;
    for (branches) |br| {
        if (br.source == .lexical) {
            try lex_plans.append(aa, br.source.lexical);
        }
    }
    if (lex_plans.items.len == 0) {
        const out = try aa.alloc(logical.Query, 1);
        out[0] = outer;
        return out;
    }

    const SimGroup = struct {
        sim: logical.Similarity,
        plans: std.ArrayList(logical.Plan) = .empty,
    };
    var groups: std.ArrayList(SimGroup) = .empty;
    for (lex_plans.items) |lp| {
        var found: ?usize = null;
        for (groups.items, 0..) |g, gi| {
            if (similarityEql(g.sim, lp.similarity)) {
                found = gi;
                break;
            }
        }
        if (found) |gi| {
            try groups.items[gi].plans.append(aa, lp);
        } else {
            var sg = SimGroup{ .sim = lp.similarity };
            try sg.plans.append(aa, lp);
            try groups.append(aa, sg);
        }
    }

    const out = try aa.alloc(logical.Query, groups.items.len);
    for (groups.items, out) |g, *dst| {
        dst.* = try mergeSameSimPlans(aa, g.plans.items);
    }
    return out;
}

fn mergeHighlightsAcrossGroups(
    a: A,
    groups_hls: []const []const search_inspect.FieldHighlight,
    max_passages: u32,
) ![]search_inspect.FieldHighlight {
    var field_names: std.ArrayList([]const u8) = .empty;
    defer field_names.deinit(a);
    for (groups_hls) |hls| {
        for (hls) |fh| {
            if (field_names.items.len >= search_inspect.max_highlight_fields) break;
            var seen = false;
            for (field_names.items) |existing| {
                if (std.mem.eql(u8, existing, fh.field)) {
                    seen = true;
                    break;
                }
            }
            if (!seen) try field_names.append(a, fh.field);
        }
    }
    if (field_names.items.len == 0) return &.{};

    var out: std.ArrayList(search_inspect.FieldHighlight) = .empty;
    errdefer {
        for (out.items) |fh| {
            a.free(fh.field);
            for (fh.passages) |p| a.free(p.html);
            if (fh.passages.len != 0) a.free(fh.passages);
        }
        out.deinit(a);
    }

    for (field_names.items) |fname| {
        var merged_ps: std.ArrayList(search_inspect.HighlightPassage) = .empty;
        defer merged_ps.deinit(a);
        for (groups_hls) |hls| {
            for (hls) |fh| {
                if (!std.mem.eql(u8, fh.field, fname)) continue;
                for (fh.passages) |p| {
                    var dup_idx: ?usize = null;
                    for (merged_ps.items, 0..) |mp, mi| {
                        if (mp.start == p.start and mp.end == p.end) {
                            dup_idx = mi;
                            break;
                        }
                    }
                    if (dup_idx) |di| {
                        if (p.score > merged_ps.items[di].score) merged_ps.items[di] = p;
                    } else {
                        try merged_ps.append(a, p);
                    }
                }
            }
        }
        if (merged_ps.items.len == 0) continue;
        std.mem.sort(search_inspect.HighlightPassage, merged_ps.items, {}, struct {
            fn less(_: void, x: search_inspect.HighlightPassage, y: search_inspect.HighlightPassage) bool {
                if (x.score != y.score) return x.score > y.score;
                return x.start < y.start;
            }
        }.less);
        const take = @min(merged_ps.items.len, @min(@as(usize, max_passages), @as(usize, search_inspect.max_highlight_passages)));
        const ps_owned = try a.alloc(search_inspect.HighlightPassage, take);
        var pf: usize = 0;
        errdefer {
            for (ps_owned[0..pf]) |p| a.free(p.html);
            a.free(ps_owned);
        }
        for (merged_ps.items[0..take], ps_owned) |src_p, *dst_p| {
            dst_p.* = .{
                .start = src_p.start,
                .end = src_p.end,
                .matches = src_p.matches,
                .score = src_p.score,
                .html = try a.dupe(u8, src_p.html),
            };
            pf += 1;
        }
        const f_owned = try a.dupe(u8, fname);
        errdefer a.free(f_owned);
        try out.append(a, .{ .field = f_owned, .passages = ps_owned });
    }
    return out.toOwnedSlice(a);
}

fn mergeExplanationsAcrossGroups(
    a: A,
    trees: []const ?search_inspect.ExplainTree,
    final_score: f32,
    label: []const u8,
) !?search_inspect.ExplainTree {
    var valid_count: usize = 0;
    for (trees) |t_opt| {
        if (t_opt) |t| if (t.nodes.len != 0 and t.root < t.nodes.len) {
            valid_count += 1;
        };
    }
    if (valid_count == 0) return null;

    var nodes: std.ArrayList(search_inspect.ExplainNode) = .empty;
    errdefer {
        for (nodes.items) |n| {
            a.free(n.description);
            if (n.children.len != 0) a.free(n.children);
        }
        nodes.deinit(a);
    }
    {
        const root_desc = try a.dupe(u8, label);
        errdefer a.free(root_desc);
        try nodes.append(a, .{
            .matched = true,
            .value = if (std.math.isFinite(final_score)) final_score else 0,
            .description = root_desc,
            .relation = .root,
            .children = &.{},
        });
    }

    var root_children: std.ArrayList(u32) = .empty;
    defer root_children.deinit(a);

    const CopyCtx = struct {
        fn copySubtree(
            alloc: A,
            dst_nodes: *std.ArrayList(search_inspect.ExplainNode),
            src_nodes: []const search_inspect.ExplainNode,
            src_idx: u32,
            override_rel: ?search_inspect.ExplainRelation,
            depth: usize,
        ) !?u32 {
            if (src_idx >= src_nodes.len or dst_nodes.items.len >= search_inspect.max_explain_nodes) return null;
            const n = src_nodes[src_idx];
            const my_idx: u32 = @intCast(dst_nodes.items.len);
            {
                const desc = try alloc.dupe(u8, n.description);
                errdefer alloc.free(desc);
                try dst_nodes.append(alloc, .{
                    .matched = n.matched,
                    .value = n.value,
                    .description = desc,
                    .relation = override_rel orelse n.relation,
                    .children = &.{},
                });
            }
            if (n.children.len == 0 or depth >= search_inspect.max_explain_depth) return my_idx;

            const rem = search_inspect.max_explain_nodes - dst_nodes.items.len;
            const cap = @min(n.children.len, rem);
            if (cap == 0) return my_idx;
            var child_list: std.ArrayList(u32) = .empty;
            defer child_list.deinit(alloc);
            try child_list.ensureTotalCapacity(alloc, cap);
            for (n.children[0..cap]) |cid| {
                const mapped = try copySubtree(alloc, dst_nodes, src_nodes, cid, null, depth + 1) orelse break;
                child_list.appendAssumeCapacity(mapped);
            }
            if (child_list.items.len != 0) {
                dst_nodes.items[my_idx].children = try child_list.toOwnedSlice(alloc);
            }
            return my_idx;
        }
    };

    for (trees) |t_opt| {
        const t = t_opt orelse continue;
        if (t.nodes.len == 0 or t.root >= t.nodes.len) continue;
        if (nodes.items.len >= search_inspect.max_explain_nodes) break;
        const mapped_root = try CopyCtx.copySubtree(a, &nodes, t.nodes, t.root, .child, 1) orelse break;
        try root_children.append(a, mapped_root);
    }

    nodes.items[0].children = if (root_children.items.len == 0) & .{} else try a.dupe(u32, root_children.items);
    const owned_nodes = try nodes.toOwnedSlice(a);
    errdefer {
        for (owned_nodes) |n| {
            a.free(n.description);
            if (n.children.len != 0) a.free(n.children);
        }
        a.free(owned_nodes);
    }
    const out_tree = search_inspect.ExplainTree{ .nodes = owned_nodes, .root = 0 };
    try out_tree.validate();
    return out_tree;
}

fn hydrateKindHitsMultiGroup(
    a: A,
    env: ExecutionEnv,
    kind: []const u8,
    read_ts: hlc.Timestamp,
    hits: []SearchHit,
    gen_slots: ?[]const stats_mod.ShardGenSlot,
    ev_ptr: ?*const stats_mod.KindCorpusEvidence,
    term_queries: []const TermQuery,
    inspect_queries: []const logical.Query,
    inspect_opts: hlc_query.InspectOptions,
    shared_work: *std.atomic.Value(usize),
) !void {
    if (inspect_queries.len == 0) return;
    if (inspect_queries.len == 1) {
        return hlc_query.hydrateKindHitsWithEvidence(
            a,
            env,
            kind,
            read_ts,
            hits,
            gen_slots,
            ev_ptr,
            term_queries,
            inspect_queries[0],
            inspect_opts,
            shared_work,
        );
    }

    // Multiple distinct lexical `Similarity` groups: hydrate each group
    // under its own exact `Similarity` (fetching `_source` only on group 0), then
    // merge deduplicated field highlights and branch explanations under the fusion root.
    const g_count = inspect_queries.len;
    const per_group_hits = try a.alloc([]SearchHit, g_count);
    var init_g: usize = 0;
    defer {
        for (per_group_hits[0..init_g]) |ghs| qt.freeSearchHits(a, ghs);
        a.free(per_group_hits);
    }

    for (inspect_queries, 0..) |iq, gi| {
        const shells = blk_sh: {
            const shs = try a.alloc(SearchHit, hits.len);
            var filled: usize = 0;
            errdefer {
                for (shs[0..filled]) |sh| qt.freeSearchHit(a, sh);
                a.free(shs);
            }
            for (hits, shs) |h, *dst| {
                const kc = try a.dupe(u8, h.kind);
                errdefer a.free(kc);
                const keyc = try a.dupe(u8, h.key);
                dst.* = .{ .kind = kc, .key = keyc, .score = h.score };
                filled += 1;
            }
            break :blk_sh shs;
        };
        per_group_hits[gi] = shells;
        init_g += 1;

        const g_opts = hlc_query.InspectOptions{
            .source = if (gi == 0) inspect_opts.source else null,
            .highlight = inspect_opts.highlight,
            .explain = inspect_opts.explain,
            .inner_hits = if (gi == 0) inspect_opts.inner_hits else &.{},
            .external_score_label = null,
        };
        try hlc_query.hydrateKindHitsWithEvidence(
            a,
            env,
            kind,
            read_ts,
            shells,
            gen_slots,
            ev_ptr,
            term_queries,
            iq,
            g_opts,
            shared_work,
        );
    }

    const g_hls_buf = try a.alloc([]const search_inspect.FieldHighlight, g_count);
    defer a.free(g_hls_buf);
    const g_exp_buf = try a.alloc(?search_inspect.ExplainTree, g_count);
    defer a.free(g_exp_buf);
    const label = inspect_opts.external_score_label orelse "candidate_window fusion score";

    for (hits, 0..) |*dst_hit, hi| {
        if (!std.mem.eql(u8, dst_hit.kind, kind)) continue;
        var new_src: ?[]const u8 = null;
        errdefer if (new_src) |s| a.free(s);
        if (per_group_hits[0][hi].source_json) |s| new_src = try a.dupe(u8, s);

        var new_hls: []search_inspect.FieldHighlight = &.{};
        errdefer qt.freeFieldHighlights(a, new_hls);
        if (inspect_opts.highlight) |hl_plan| {
            for (0..g_count) |gi| g_hls_buf[gi] = per_group_hits[gi][hi].highlights;
            new_hls = try mergeHighlightsAcrossGroups(a, g_hls_buf, hl_plan.max_passages);
        }

        var new_exp: ?search_inspect.ExplainTree = null;
        errdefer if (new_exp) |e| qt.freeExplainTree(a, e);
        if (inspect_opts.explain) {
            for (0..g_count) |gi| g_exp_buf[gi] = per_group_hits[gi][hi].explanation;
            new_exp = try mergeExplanationsAcrossGroups(a, g_exp_buf, dst_hit.score, label);
        }

        const new_ih = try qt.cloneInnerHitGroups(a, per_group_hits[0][hi].inner_hits);

        if (dst_hit.source_json) |old| a.free(old);
        qt.freeFieldHighlights(a, dst_hit.highlights);
        if (dst_hit.explanation) |old_e| qt.freeExplainTree(a, old_e);
        qt.freeInnerHitGroups(a, dst_hit.inner_hits);

        dst_hit.source_json = new_src;
        dst_hit.highlights = new_hls;
        dst_hit.explanation = new_exp;
        dst_hit.inner_hits = new_ih;
    }
}

fn hydrateWindowHits(
    a: A,
    env: ExecutionEnv,
    root_kinds: []const []const u8,
    read_ts: hlc.Timestamp,
    kind_queries: []const logical.Query,
    kind_branches_list: []const []const search_window.Branch,
    shard_slots: anytype,
    kind_evidences: []const ?stats_mod.KindCorpusEvidence,
    kind_term_queries: []const []const TermQuery,
    hits: []SearchHit,
    inspect_opts: hlc_query.InspectOptions,
    work_used: *usize,
) !void {
    if (!inspect_opts.active() or hits.len == 0) return;
    var iq_arena = std.heap.ArenaAllocator.init(a);
    defer iq_arena.deinit();
    var shared_hydrate_work = std.atomic.Value(usize).init(work_used.*);
    for (root_kinds, 0..) |kind, kind_idx| {
        var has_hit = false;
        for (hits) |h| {
            if (std.mem.eql(u8, h.kind, kind)) {
                has_hit = true;
                break;
            }
        }
        if (!has_hit) continue;
        _ = iq_arena.reset(.retain_capacity);
        const iqa = iq_arena.allocator();
        const raw_iqs = try buildWindowInspectQueries(iqa, kind_queries[kind_idx], kind_branches_list[kind_idx]);
        const clean_iqs = try iqa.alloc(logical.Query, raw_iqs.len);
        for (raw_iqs, clean_iqs) |iq, *dst| {
            dst.* = (try rel_expand.stripRelationNodesForInspect(iqa, iq)).query;
        }
        var gen_slots: std.ArrayList(stats_mod.ShardGenSlot) = .empty;
        defer gen_slots.deinit(a);
        for (shard_slots) |slot| {
            if (slot.kind_idx == kind_idx) {
                try gen_slots.append(a, .{ .shard_id = slot.shard_id, .gen = slot.gen });
            }
        }
        const ev_ptr: ?*const stats_mod.KindCorpusEvidence = if (kind_evidences[kind_idx]) |*ev| ev else null;
        try hydrateKindHitsMultiGroup(
            a,
            env,
            kind,
            read_ts,
            hits,
            gen_slots.items,
            ev_ptr,
            kind_term_queries[kind_idx],
            clean_iqs,
            inspect_opts,
            &shared_hydrate_work,
        );
    }
    work_used.* = shared_hydrate_work.load(.monotonic);
}

/// Hydrate one page slice of a frozen `candidate_window` cursor on `next_page`
/// using exact per-branch `Similarity` groups and pinned `read_ts` snapshots.
pub fn hydrateFrozenWindowHits(
    a: A,
    env: ExecutionEnv,
    read_ts: hlc.Timestamp,
    hits: []SearchHit,
    outer_query: logical.Query,
    branches: []const search_window.Branch,
    inspect_opts: hlc_query.InspectOptions,
) !void {
    if (!inspect_opts.active() or hits.len == 0) return;

    var kinds: std.ArrayList([]const u8) = .empty;
    defer kinds.deinit(a);
    var seen: std.StringHashMapUnmanaged(void) = .empty;
    defer seen.deinit(a);
    for (hits) |h| {
        if (!seen.contains(h.kind)) {
            try seen.put(a, h.kind, {});
            try kinds.append(a, h.kind);
        }
    }

    var shared_work = std.atomic.Value(usize).init(0);

    for (kinds.items) |kind| {
        if (!inspect_opts.needsLexicalCorpus()) {
            try hydrateKindHitsMultiGroup(a, env, kind, read_ts, hits, null, null, &.{}, &.{.match_all}, inspect_opts, &shared_work);
            continue;
        }
        var kind_sids = try qt.collectShardIdsForKinds(a, env.meta, &.{kind});
        defer kind_sids.deinit(a);
        if (kind_sids.items.len == 0) continue;

        const pinned = try a.alloc(stats_mod.ShardGenSlot, kind_sids.items.len);
        var pinned_count: usize = 0;
        defer {
            for (pinned[0..pinned_count]) |p| if (p.gen) |g| g.release();
            a.free(pinned);
        }
        for (kind_sids.items, 0..) |sid, i| {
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
            pinned_count += 1;
        }

        var iq_arena = std.heap.ArenaAllocator.init(a);
        defer iq_arena.deinit();
        const ia = iq_arena.allocator();

        var ret_sch: ?*Schema = null;
        defer if (ret_sch) |rs| rs.release();
        const ksch: ?*const Schema = blk_hs: {
            for (pinned) |p| if (p.gen) |g| break :blk_hs g.schema();
            if (env.retain_schema) |rs_fn| {
                ret_sch = try rs_fn(env.schema_ctx.?, kind);
                break :blk_hs ret_sch;
            }
            break :blk_hs null;
        };

        var k_outer = if (ksch) |s| try analyzed.lowerQuery(ia, s, outer_query) else outer_query;
        const k_branches = try ia.dupe(search_window.Branch, branches);
        if (ksch) |s| {
            for (k_branches) |*br| {
                if (br.source == .lexical) {
                    const lq = try analyzed.lowerQuery(ia, s, .{ .plan = br.source.lexical });
                    br.source = .{ .lexical = try logical.normalize(ia, lq) };
                }
            }
        }
        const raw_iqs = try buildWindowInspectQueries(ia, k_outer, k_branches);
        const lowered_iqs = try ia.alloc(logical.Query, raw_iqs.len);
        for (raw_iqs, lowered_iqs) |iq, *dst| {
            dst.* = (try rel_expand.stripRelationNodesForInspect(ia, iq)).query;
        }

        var term_collector: corpus_mod.TermCollector = .{};
        defer term_collector.deinit(a);
        var expansion_plans: std.ArrayList(logical.Query) = .empty;
        const iq_pat_refs = try ia.alloc([]analyzed.PositionsPatternRef, lowered_iqs.len);
        {
            var prep_scope = execution.Scope{ .cancelled = env.cancelled, .max_work = env.work_units, .local_only = true };
            prep_scope.enterWithParent(null);
            defer prep_scope.leave();
            for (lowered_iqs, 0..) |iq, idx| {
                try term_collector.appendQuery(a, iq);
                if (try corpus_mod.queryHasExpansion(a, iq)) {
                    try expansion_plans.append(ia, iq);
                }
                iq_pat_refs[idx] = try analyzed.collectPositionsPatterns(ia, iq, &expansion_plans);
            }
            _ = shared_work.fetchAdd(prep_scope.work.load(.monotonic), .monotonic);
        }

        var wu = shared_work.load(.monotonic);
        var ev = try stats_mod.gatherKindCorpusStats(a, env, kind, read_ts, pinned, term_collector.list.items, &.{}, expansion_plans.items, &wu);
        defer ev.deinit();
        shared_work.store(wu, .monotonic);

        for (lowered_iqs, 0..) |*iq, idx| {
            if (iq_pat_refs[idx].len != 0) {
                iq.* = try analyzed.rewritePositionsPatterns(ia, ksch, iq.*, iq_pat_refs[idx], ev.rewrites);
            }
        }
        _ = &k_outer;
        try hydrateKindHitsMultiGroup(a, env, kind, read_ts, hits, pinned, &ev, term_collector.list.items, lowered_iqs, inspect_opts, &shared_work);
    }
}

fn shiftNodeRefs(aa: A, node: logical.Node, offset: u32) !logical.Node {
    return switch (node) {
        .boolean => |b| blk: {
            const must = try aa.alloc(u32, b.must.len);
            for (b.must, must) |id, *dst| dst.* = id + offset;
            const filter = try aa.alloc(u32, b.filter.len);
            for (b.filter, filter) |id, *dst| dst.* = id + offset;
            const should = try aa.alloc(u32, b.should.len);
            for (b.should, should) |id, *dst| dst.* = id + offset;
            const must_not = try aa.alloc(u32, b.must_not.len);
            for (b.must_not, must_not) |id, *dst| dst.* = id + offset;
            break :blk .{ .boolean = .{ .must = must, .filter = filter, .should = should, .must_not = must_not, .minimum_should_match = b.minimum_should_match } };
        },
        .boost => |bs| .{ .boost = .{ .input = bs.input + offset, .factor = bs.factor } },
        .constant_score => |cs| .{ .constant_score = cs + offset },
        .disjunction_max => |dm| blk: {
            const inputs = try aa.alloc(u32, dm.inputs.len);
            for (dm.inputs, inputs) |id, *dst| dst.* = id + offset;
            break :blk .{ .disjunction_max = .{ .inputs = inputs, .tie_breaker = dm.tie_breaker } };
        },
        else => node,
    };
}

test "ZS-388 mergeHighlightsAcrossGroups unwinds ArrayList without size-mismatch UB on every OOM point" {
    const p1 = [_]search_inspect.HighlightPassage{.{ .start = 0, .end = 5, .matches = 1, .score = 1.5, .html = "<em>hello</em>" }};
    const p2 = [_]search_inspect.HighlightPassage{.{ .start = 10, .end = 15, .matches = 1, .score = 2.0, .html = "<em>world</em>" }};
    const g1 = [_]search_inspect.FieldHighlight{
        .{ .field = "title", .passages = &p1 },
        .{ .field = "body", .passages = &p2 },
    };
    const g2 = [_]search_inspect.FieldHighlight{
        .{ .field = "summary", .passages = &p1 },
    };
    const groups = [_][]const search_inspect.FieldHighlight{ &g1, &g2 };
    var fail_at: usize = 0;
    while (fail_at < 32) : (fail_at += 1) {
        var fa = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = fail_at });
        if (mergeHighlightsAcrossGroups(fa.allocator(), &groups, 3)) |merged| {
            qt.freeFieldHighlights(fa.allocator(), merged);
            break;
        } else |err| {
            try std.testing.expectEqual(error.OutOfMemory, err);
        }
    }
    try std.testing.expect(fail_at >= 6);
}

test "ZS-388 mergeExplanationsAcrossGroups unwinds without double-free on every OOM point" {
    const child_indices = [_]u32{1};
    const t1_nodes = [_]search_inspect.ExplainNode{
        .{ .matched = true, .value = 2.5, .description = "branch1 root", .relation = .root, .children = &child_indices },
        .{ .matched = true, .value = 1.2, .description = "branch1 leaf", .relation = .child, .children = &.{} },
    };
    const t2_nodes = [_]search_inspect.ExplainNode{
        .{ .matched = true, .value = 3.0, .description = "branch2 root", .relation = .root, .children = &.{} },
    };
    const trees = [_]?search_inspect.ExplainTree{
        .{ .nodes = &t1_nodes, .root = 0 },
        .{ .nodes = &t2_nodes, .root = 0 },
    };
    var fail_at: usize = 0;
    while (fail_at < 48) : (fail_at += 1) {
        var fa = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = fail_at });
        if (mergeExplanationsAcrossGroups(fa.allocator(), &trees, 5.5, "fusion")) |maybe_tree| {
            if (maybe_tree) |tree| qt.freeExplainTree(fa.allocator(), tree);
            break;
        } else |err| {
            try std.testing.expectEqual(error.OutOfMemory, err);
        }
    }
    try std.testing.expect(fail_at >= 8);
}

test "ZS-487 evalDeferredScore evaluates post-rerank base_score, bindings, decay, clamp, and short-circuit conditional" {
    const a = std.testing.allocator;
    var scope = execution.Scope{ .cancelled = null, .max_work = 10_000, .local_only = true };
    scope.enterWithParent(null);
    defer scope.leave();

    // Formula: if (views > 0) then (base_score + clamp(ln(views), 0, 5)) else (base_score * 0.5)
    // Tests both short-circuit safety (views == 0 MUST NOT evaluate ln(0)) and post-rerank base_score usage.
    const exprs = [_]search_values.ScoreExpression{
        .base_score, // 0
        .{ .value = .{ .field = 0 } }, // 1: views
        .{ .constant = .{ .kind = .u64, .value = .{ .unsigned = 0 } } }, // 2: 0
        .{ .unary = .{ .op = .ln, .input = 1 } }, // 3: ln(views)
        .{ .clamp = .{ .input = 3, .min = 0.0, .max = 5.0 } }, // 4: clamp
        .{ .arithmetic = .{ .op = .add, .left = 0, .right = 4 } }, // 5: base + clamp
        .{ .constant = .{ .kind = .f64, .value = .{ .real = 0.5 } } }, // 6: 0.5
        .{ .arithmetic = .{ .op = .mul, .left = 0, .right = 6 } }, // 7: base * 0.5
        .{ .conditional = .{ .left = 1, .op = .gt, .right = 2, .then_expr = 5, .else_expr = 7 } }, // 8
    };
    const scoring = search_values.Scoring{ .expressions = &exprs, .result = 8 };
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const built = try buildDeferredScoreSpec(arena.allocator(), scoring, &.{});
    try std.testing.expectEqual(@as(usize, 1), built.spec.binding_count);

    // Case 1: views == 0 -> short-circuits `else` (no ln(0) error!), returns 10.0 * 0.5 = 5.0
    const s0 = try evalDeferredScore(a, built.spec, 10.0, &.{.{ .unsigned = 0 }});
    try std.testing.expectApproxEqAbs(@as(f32, 5.0), s0, 1e-5);

    // Case 2: views == 1000 (ln(1000) ~ 6.907 -> clamped to 5.0), returns 10.0 + 5.0 = 15.0
    const s1 = try evalDeferredScore(a, built.spec, 10.0, &.{.{ .unsigned = 1000 }});
    try std.testing.expectApproxEqAbs(@as(f32, 15.0), s1, 1e-5);

    // Case 3: boolean field (`true` -> 1.0) + integer division (`7 / 2` -> trunc 3) match Wimble Core.
    const bool_exprs = [_]search_values.ScoreExpression{
        .base_score, // 0
        .{ .value = .{ .field = 0 } }, // 1: featured (bool)
        .{ .constant = .{ .kind = .i64, .value = .{ .signed = 7 } } }, // 2: 7
        .{ .constant = .{ .kind = .i64, .value = .{ .signed = 2 } } }, // 3: 2
        .{ .arithmetic = .{ .op = .div, .left = 2, .right = 3 } }, // 4: 7 / 2 = 3
        .{ .arithmetic = .{ .op = .add, .left = 0, .right = 1 } }, // 5: base + bool
        .{ .arithmetic = .{ .op = .add, .left = 5, .right = 4 } }, // 6: base + bool + 3
    };
    const bool_built = try buildDeferredScoreSpec(arena.allocator(), .{ .expressions = &bool_exprs, .result = 6 }, &.{});
    const s2 = try evalDeferredScore(a, bool_built.spec, 2.5, &.{.{ .boolean = true }});
    try std.testing.expectApproxEqAbs(@as(f32, 6.5), s2, 1e-5);
}
