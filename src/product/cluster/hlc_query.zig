//! Unified HLC Distributed Query Coordinator (2-Phase Global Exact BM25/TF-IDF +
//! Global Sparse IDF + Live Dictionary Rewrite + Candidate-Window Dispatch).
//!
//! Single Responsibility (`ARCH-MULTIRAFT §4` + `PROD-REQUIREMENTS`):
//! - Plans snapshot `read_ts` via `SnapshotRouter` (`.nrt` / `.fresh` / `.at_least`),
//!   delegates `Search.window` to `hlc_query_window.zig` and `relations.Plan` DAG
//!   evaluation to `hlc_query_relations.zig`, gathers per-kind 2-phase corpus
//!   statistics via `hlc_query_stats.zig`, and merges per-shard Core fragments & aggregates.
const std = @import("std");
const A = std.mem.Allocator;
const hlc = @import("../journal/hlc.zig");
const meta_state = @import("meta_state.zig");
const hlc_snapshot = @import("../query/hlc_snapshot.zig");
const fragment = @import("../query/fragment.zig");
const collector = @import("../query/collector.zig");
const aggregate = @import("../query/aggregate.zig");
const suggest_mod = @import("../query/suggest.zig");
const vector_query = @import("../query/vector.zig");
const Corpus = @import("wimble_kernel").query.corpus;
const execution = @import("wimble_kernel").runtime.execution;
const core_memory = @import("wimble_kernel").runtime.memory;
const Generation = @import("../read/generation.zig").Generation;
const executor = @import("../../runtime/executor.zig");
const logical = @import("../../protocol/search/query.zig");
const search_values = @import("../../protocol/search/values.zig");
const search_inspect = @import("../../protocol/search/inspect.zig");
const search_nested_hits = @import("../../protocol/search/nested_hits.zig");
const search_retrieve_ext = @import("../../protocol/search/retrieve_ext.zig");
const search_window = @import("../../protocol/search/window.zig");
const search_agg_tree = @import("../../protocol/search/agg_tree.zig");
const client_types = @import("../../protocol/client/types.zig");
const ids = @import("../source/identity.zig");
const key_dict = @import("../read/key_dict.zig");
const sip_mod = @import("../query/sip_filter.zig");
const inspect_source = @import("../query/inspect_source.zig");
const slot_columns = @import("../query/slot_columns.zig");
const analyzed = @import("../query/analyzed.zig");
const value_plan = @import("../query/value_plan.zig");
const rel_expand = @import("../query/relation_expand.zig");
const Schema = @import("../source/schema.zig").Schema;
const corpus_mod = @import("hlc_query_corpus.zig");
const stats_mod = @import("hlc_query_stats.zig");
const qt = @import("hlc_query_types.zig");
const rel_exec = @import("hlc_query_relations.zig");
const win_exec = @import("hlc_query_window.zig");
const include_exec = @import("hlc_query_include.zig");
const agg_tree_exec = @import("hlc_query_agg_tree.zig");
const agg_wire = @import("agg_tree_wire.zig");

const ShardHandle = qt.ShardHandle;
const ExecutionEnv = qt.ExecutionEnv;
const KeySet = qt.KeySet;
const SearchHit = qt.SearchHit;
const SearchOutput = qt.SearchOutput;
const FieldStat = corpus_mod.FieldStat;
const TermQuery = corpus_mod.TermQuery;

pub const InspectOptions = struct {
    source: ?search_inspect.SourceFilter = null,
    highlight: ?search_inspect.HighlightPlan = null,
    explain: bool = false,
    inner_hits: []const search_nested_hits.Spec = &.{},
    external_score_label: ?[]const u8 = null,

    pub inline fn active(self: InspectOptions) bool {
        return needsInspect(self.source, self.highlight, self.explain, self.inner_hits);
    }

    pub inline fn needsLexicalCorpus(self: InspectOptions) bool {
        return self.highlight != null or self.explain;
    }

    pub inline fn onlySource(self: InspectOptions) bool {
        return self.source != null and self.source.?.enabled and self.highlight == null and !self.explain and self.inner_hits.len == 0;
    }

    pub fn fromSearch(req: client_types.Search) InspectOptions {
        const label: ?[]const u8 = if (req.vector != null and req.analytics.scoring != null)
            "vector+computed score"
        else if (req.vector != null)
            "vector score"
        else if (req.analytics.scoring != null)
            "computed score"
        else
            null;
        return .{
            .source = req.source,
            .highlight = req.highlight,
            .explain = req.explain,
            .inner_hits = req.inner_hits,
            .external_score_label = label,
        };
    }
};

pub inline fn needsInspect(
    source: ?search_inspect.SourceFilter,
    highlight: ?search_inspect.HighlightPlan,
    explain: bool,
    inner_hits: []const search_nested_hits.Spec,
) bool {
    return (source != null and source.?.enabled) or highlight != null or explain or inner_hits.len != 0;
}

pub fn effectiveExactCount(
    requested: bool,
    analytics: search_values.Plan,
    has_vector: bool,
    has_page: bool,
    has_window: bool,
    has_after: bool,
) bool {
    if (requested) return true;
    if (has_vector or has_page or has_window or has_after) return true;
    if (analytics.aggregates.len != 0 or analytics.collapse != null) return true;
    if (analytics.scoring != null or analytics.expressions.len != 0 or analytics.predicates.len != 0) return true;
    if (analytics.order.len != 0 and (analytics.order[0].key != .score or !analytics.order[0].desc)) return true;
    return false;
}

/// Execute a full `protocol/client/types.Search` request (exhaustive OR
/// `candidate_window`, 2-phase global exact BM25/TF-IDF + Sparse IDF + live
/// dictionary rewrite + full `relations.Plan` DAG + analytics) at a single
/// consistent HLC `read_ts` with ZERO `Publisher` / `ViewGrant`.
pub fn executeSearch(
    a: A,
    env: ExecutionEnv,
    req: client_types.Search,
) !SearchOutput {
    if (env.work_units == 0) return error.InvalidQueryBudget;
    try req.validate(a);

    const mode: hlc_snapshot.ReadMode = if (env.exact_read_ts) |ets|
        .{ .at_least = ets }
    else switch (req.mode) {
        .nrt => .nrt,
        .fresh => .fresh,
        .at_least => |wv| .{ .at_least = wv.sequence },
    };

    // Collect all permitted registered kinds from `MetaState` and canonicalize `root_kinds`.
    var avail_owned: std.ArrayList([]const u8) = .empty;
    defer avail_owned.deinit(a);
    {
        var seen_av: std.StringHashMapUnmanaged(void) = .empty;
        defer seen_av.deinit(a);
        var pit = env.meta.placements.valueIterator();
        while (pit.next()) |p| {
            if (env.permitted_kinds) |perms| {
                var ok = false;
                for (perms) |pk| if (std.mem.eql(u8, pk, p.kind)) {
                    ok = true;
                    break;
                };
                if (!ok) continue;
            }
            if (!seen_av.contains(p.kind)) {
                try seen_av.put(a, p.kind, {});
                try avail_owned.append(a, p.kind);
            }
        }
    }
    var kinds_owned: std.ArrayList([]const u8) = .empty;
    defer kinds_owned.deinit(a);
    {
        var seen: std.StringHashMapUnmanaged(void) = .empty;
        defer seen.deinit(a);
        if (req.kinds) |ks| {
            if (ks.len == 0) return error.InvalidInput;
            for (ks) |k| {
                if (k.len == 0 or !std.unicode.utf8ValidateSlice(k)) return error.InvalidEntityKind;
                if (!seen.contains(k)) {
                    try seen.put(a, k, {});
                    try kinds_owned.append(a, k);
                }
            }
        } else {
            try kinds_owned.appendSlice(a, avail_owned.items);
        }
    }
    const root_kinds: []const []const u8 = kinds_owned.items;

    // Arena for coordinator-local query/relation/value normalization (`expandPolymorphicPlan`,
    // `.auto` field kind resolution, and `.relation_ref` -> `.membership_slot` rewriting).
    var prep_arena = std.heap.ArenaAllocator.init(a);
    defer prep_arena.deinit();
    const pa = prep_arena.allocator();

    var eff_req = req;
    if (eff_req.window == null and eff_req.vector != null and !eff_req.retrieve_ext.empty()) {
        const base_need = std.math.add(u64, eff_req.offset, eff_req.limit) catch std.math.maxInt(u32);
        const rescore_need: u64 = if (eff_req.retrieve_ext.rescore_stages.len != 0) eff_req.retrieve_ext.rescore_stages[0].size else 0;
        const mmr_need: u64 = if (eff_req.retrieve_ext.mmr) |m| m.candidates else 0;
        const page_floor: u64 = if (eff_req.page != null) 100 else 1;
        const win_size: u32 = @intCast(@min(@max(@max(@max(base_need, rescore_need), mmr_need), page_floor), std.math.maxInt(u32)));
        const br_slice = try pa.alloc(search_window.Branch, 1);
        br_slice[0] = .{
            .size = win_size,
            .source = .{ .vector = eff_req.vector.? },
            .navigation = .{ .mode = .automatic },
        };
        eff_req.window = .{
            .branches = br_slice,
            .fusion = .none,
            .size = win_size,
        };
        eff_req.vector = null;
    }
    const schema_lookup = rel_expand.SchemaLookup{ .ctx = env.schema_ctx, .retain_fn = env.retain_schema };
    if (!eff_req.relations.empty()) {
        const expanded = try rel_expand.expandPolymorphicPlan(pa, eff_req.relations, root_kinds, avail_owned.items, env.permitted_kinds, schema_lookup);
        eff_req.relations = expanded.plan;
        eff_req.query = try rel_expand.remapQueryRelationRefs(pa, eff_req.query, expanded.cond_remap);
        if (eff_req.window) |win| {
            var any_br_ref = false;
            for (win.branches) |br| {
                if (br.source == .lexical and rel_expand.queryHasRelationRef(.{ .plan = br.source.lexical })) {
                    any_br_ref = true;
                    break;
                }
            }
            if (any_br_ref) {
                var wcopy = win;
                const bcopy = try pa.dupe(@import("../../protocol/search/window.zig").Branch, win.branches);
                for (bcopy) |*br| {
                    if (br.source == .lexical) {
                        const remapped = try rel_expand.remapQueryRelationRefs(pa, .{ .plan = br.source.lexical }, expanded.cond_remap);
                        br.source = .{ .lexical = remapped.plan };
                    }
                }
                wcopy.branches = bcopy;
                eff_req.window = wcopy;
            }
        }
    }

    // Collect ALL kinds involved (root kinds + expanded relation target kinds + include target kinds)
    // so `SnapshotRouter` computes a single consistent `read_ts` across every shard in the query.
    var all_kinds: std.ArrayList([]const u8) = .empty;
    defer all_kinds.deinit(a);
    {
        var seen: std.StringHashMapUnmanaged(void) = .empty;
        defer seen.deinit(a);
        for (root_kinds) |k| {
            if (!seen.contains(k)) {
                try seen.put(a, k, {});
                try all_kinds.append(a, k);
            }
        }
        var poly_rel = false;
        for (eff_req.relations.stages) |st| {
            if (st.target_kind.len == 0) {
                poly_rel = true;
            } else if (!seen.contains(st.target_kind)) {
                try seen.put(a, st.target_kind, {});
                try all_kinds.append(a, st.target_kind);
            }
        }
        const poly_inc = if (eff_req.include.len != 0)
            try include_exec.collectIncludeTargetKinds(a, eff_req.include, &seen, &all_kinds)
        else
            false;
        if (poly_rel or poly_inc) {
            for (avail_owned.items) |k| {
                if (!seen.contains(k)) {
                    try seen.put(a, k, {});
                    try all_kinds.append(a, k);
                }
            }
        }
    }

    if (all_kinds.items.len == 0) {
        var empty_out = try emptySearchOutput(a, env.exact_read_ts orelse 0, eff_req.analytics);
        errdefer empty_out.deinit();
        if (eff_req.agg_tree.len != 0) {
            const at_out = try agg_tree_exec.executeAggTree(a, env, env.exact_read_ts orelse 0, &.{}, eff_req.agg_tree, null);
            empty_out.agg_tree_arena = at_out.arena;
            empty_out.agg_tree = at_out.nodes;
        }
        if (eff_req.window != null) {
            empty_out.window = .{ .candidates = 0, .ann_segments = 0, .exact_segments = 0, .fallback_segments = 0, .visited_nodes = 0, .distance_evaluations = 0 };
        }
        return empty_out;
    }

    var all_plan_opt: ?hlc_snapshot.ReadPlan = if (env.exact_read_ts == null or env.pin_out != null)
        try env.router.planRead(a, env.meta, all_kinds.items, mode)
    else
        null;
    defer if (all_plan_opt) |*p| p.deinit();
    var read_ts = env.exact_read_ts orelse all_plan_opt.?.read_ts;

    // Wait locally for `closed_ts >= read_ts` ONLY when `wait_for_closed` is true
    // (`.fresh`/`.at_least`); `.nrt` and `exact_read_ts` continuations never wait.
    // For multi-shard relational/include queries under `.fresh`/`.at_least`, also run
    // the cross-shard reverse barrier (`ZS-490`) so `[T1, T2)` forward/reverse
    // asymmetry is closed and deferred target reverse batches fail closed.
    if (env.exact_read_ts == null) {
        if (all_plan_opt) |all_plan| {
            if (all_plan.wait_for_closed) {
                if (env.waiter) |w| {
                    const need_rev_barrier = (!eff_req.relations.empty() or eff_req.include.len != 0) and all_plan.targets.len > 1 and w.wait_reverse_barrier != null;
                    const sids_buf: []u64 = if (need_rev_barrier) blk_sb: {
                        const arr = try pa.alloc(u64, all_plan.targets.len);
                        for (all_plan.targets, arr) |tgt, *dst| dst.* = tgt.shard_id;
                        break :blk_sb arr;
                    } else &.{};
                    var pass: usize = 0;
                    while (true) : (pass += 1) {
                        const wait_ns: u64 = if (env.deadline_ns) |dl| blk_dl: {
                            if (env.io) |io| {
                                const now_ns = std.Io.Clock.awake.now(io).nanoseconds;
                                if (dl <= now_ns) return error.DeadlineExceeded;
                                const rem: u64 = std.math.cast(u64, dl - now_ns) orelse std.math.maxInt(u64);
                                break :blk_dl @min(rem, 5 * std.time.ns_per_s);
                            }
                            break :blk_dl 5 * std.time.ns_per_s;
                        } else 5 * std.time.ns_per_s;

                        for (all_plan.targets) |tgt| {
                            if (qt.findShardHandle(env.local_shards, tgt.shard_id) != null) {
                                try w.wait_closed(w.context, tgt.shard_id, read_ts, wait_ns);
                            }
                        }
                        if (!need_rev_barrier) break;
                        const synced_ts = try w.wait_reverse_barrier.?(w.context, sids_buf, read_ts, wait_ns);
                        if (synced_ts <= read_ts) break;
                        if (pass >= 3) return error.ReadUnavailable;
                        read_ts = synced_ts;
                    }
                }
            }
        }
    }

    // If caller requested snapshot pinning (initial paged `SEARCH`), acquire every
    // participating local shard's `*Generation` at `read_ts` NOW so page 1 and all
    // subsequent `next_page` calls read the exact same immutable snapshots.
    var eff_env = env;
    eff_env.min_score = eff_req.min_score;
    eff_env.exact_count = effectiveExactCount(
        eff_req.exact_count,
        eff_req.analytics,
        eff_req.vector != null,
        eff_req.page != null,
        eff_req.window != null,
        eff_env.after != null,
    ) or eff_req.agg_tree.len != 0 or eff_req.limit == 0;
    var pinned_handles: []ShardHandle = &.{};
    defer if (pinned_handles.len != 0) a.free(pinned_handles);
    if (env.pin_out) |pins| {
        pinned_handles = try a.dupe(ShardHandle, env.local_shards);
        for (all_plan_opt.?.targets) |tgt| {
            for (pinned_handles) |*sh| {
                if (sh.shard_id == tgt.shard_id and sh.pinned_gen == null) {
                    switch (try sh.acquireGenerationAt(read_ts)) {
                        .ready => |gen| {
                            errdefer gen.release();
                            try pins.append(a, .{
                                .shard_id = tgt.shard_id,
                                .gen = gen,
                                .body_install_epoch = sh.body_install_epoch,
                            });
                            sh.pinned_gen = gen;
                        },
                        .wait => return error.SnapshotNotReady,
                        .stale => return error.StaleSnapshot,
                    }
                    break;
                }
            }
        }
        eff_env.local_shards = pinned_handles;
    }

    // Resolve `.auto` field kinds in `analytics` across `root_kinds` schemas and in `relations.stages[].values`.
    eff_req.analytics = try resolvePlanAutoKinds(pa, eff_env, root_kinds, read_ts, eff_req.analytics);
    if (eff_req.relations.stages.len != 0) {
        var any_stage_auto = false;
        for (eff_req.relations.stages) |st| {
            for (st.values.fields) |f| if (f.kind == .auto) {
                any_stage_auto = true;
                break;
            };
        }
        if (any_stage_auto) {
            const stages_mut = try pa.dupe(@import("../../protocol/search/relations.zig").Stage, eff_req.relations.stages);
            for (stages_mut) |*st| {
                if (!st.values.empty()) {
                    const ks = [_][]const u8{st.target_kind};
                    st.values = try resolvePlanAutoKinds(pa, eff_env, &ks, read_ts, st.values);
                }
            }
            eff_req.relations.stages = stages_mut;
        }
    }
    if (eff_req.relations.slots.len != 0) {
        var any_slot_auto = false;
        for (eff_req.relations.slots) |sl| if (sl.kind == .auto) {
            any_slot_auto = true;
            break;
        };
        if (any_slot_auto) {
            const rels_mod = @import("../../protocol/search/relations.zig");
            const slots_mut = try pa.dupe(rels_mod.Slot, eff_req.relations.slots);
            for (slots_mut) |*sl| {
                if (sl.kind != .auto) continue;
                if (sl.reducer == .count_targets) {
                    sl.kind = .integer;
                    continue;
                }
                const st = eff_req.relations.stages[sl.stage];
                const proj = st.values.projection[sl.projection];
                sl.kind = inferStageBindingKind(st.values, proj, 0);
                if (sl.kind == .auto) return error.InvalidRelationPlan;
                if ((sl.reducer == .sum or sl.reducer == .avg) and !rels_mod.numeric(sl.kind)) {
                    return error.InvalidRelationPlan;
                }
            }
            eff_req.relations.slots = slots_mut;
        }
    }

    const limit: usize = std.math.cast(usize, eff_req.limit) orelse std.math.maxInt(usize);
    const offset: usize = eff_req.offset;
    const fetch_limit: usize = if (offset != 0 and eff_req.window == null)
        (std.math.add(usize, limit, offset) catch return error.InvalidSearchRequest)
    else
        limit;
    if (offset != 0 and eff_req.window == null) {
        eff_env.hydrate_skip = eff_env.hydrate_skip +| offset;
    }

    if (eff_req.highlight) |hl| {
        try validateHighlightAcrossKinds(a, eff_env, root_kinds, read_ts, hl);
    }

    if (eff_req.relations.stages.len != 0) {
        try validateRelationStages(a, eff_env, eff_req.relations.stages, read_ts);
    }

    // Pure `limit: 0` `agg_tree` queries (both composite AND non-composite) with no flat
    // analytics/predicates/expressions/order/vector/window skip `Frame.collect` + `PartialSession`
    // per-doc callbacks completely and execute directly via `op = 14` (`reader.aggregateTreePartialPrepared`),
    // obtaining exact `total_count` from the root aggregation's `matched_docs` (`ZS-449`)!
    const exact_count_agg_idx = if (eff_req.agg_tree.len != 0) agg_tree_exec.findExactCountRootAgg(eff_req.agg_tree) else null;
    const skip_search_for_agg_only = exact_count_agg_idx != null and
        limit == 0 and
        offset == 0 and
        eff_env.after == null and
        eff_req.window == null and
        eff_req.vector == null and
        eff_req.analytics.aggregates.len == 0 and
        eff_req.analytics.predicates.len == 0 and
        eff_req.analytics.expressions.len == 0 and
        eff_req.analytics.suggests.len == 0 and
        eff_req.analytics.collapse == null and
        eff_req.analytics.order.len == 0 and
        eff_req.analytics.scoring == null and
        eff_req.analytics.projection.len == 0 and
        eff_req.min_score == null;

    if (skip_search_for_agg_only) {
        const at_out = try executeAggTreeForSearch(a, pa, eff_env, root_kinds, read_ts, eff_req, &.{}, null, null);
        errdefer {
            var tmp = at_out;
            tmp.deinit();
        }
        return .{
            .allocator = a,
            .read_ts = read_ts,
            .total_count = at_out.nodes[exact_count_agg_idx.?].matched_docs,
            .count_exact = true,
            .hits = &.{},
            .agg_tree_arena = at_out.arena,
            .agg_tree = at_out.nodes,
        };
    }

    // Non-composite `agg_tree` with hits (`limit > 0` or analytics/vector/window) fuses
    // directly into Search `op = 2` / Window `op = 5` in a SINGLE PASS!
    const fuse_agg_tree = eff_req.agg_tree.len != 0 and !agg_tree_exec.hasComposite(eff_req.agg_tree) and !agg_tree_exec.hasFilterPositionsPattern(eff_req.agg_tree);

    var fused_agg_opt: ?agg_tree_exec.FusedReducer = if (fuse_agg_tree)
        try agg_tree_exec.FusedReducer.init(a, eff_env.io orelse std.Options.debug_io, eff_req.agg_tree, eff_env.work_units, eff_env.cancelled)
    else
        null;
    defer if (fused_agg_opt) |*fa| fa.deinit();
    if (fused_agg_opt) |*fa| {
        const allow_missing_fields = root_kinds.len > 1;
        if (allow_missing_fields) {
            try validateMultiKindAggTree(a, pa, eff_env, root_kinds, read_ts, eff_req.agg_tree);
        }
        eff_env.fused_agg = fa.sink(agg_tree_exec.computeSearchQueryHash(eff_req.query, eff_req.agg_tree), allow_missing_fields);
    }

    // When fused `agg_tree` has `top_hits` needing `_source`/`fields` AND outer Search only
    // needs `_source` (no highlight/explain/inner_hits/paging), defer outer `_source` hydration
    // so outer hits + `top_hits` misses run in ONE combined deduplicated `op = 9` wave!
    const defer_outer_source = fuse_agg_tree and
        eff_req.page == null and
        eff_env.hydrate_skip == 0 and
        !eff_env.freeze_window and
        InspectOptions.fromSearch(eff_req).onlySource() and
        agg_tree_exec.hasTopHitsHydration(eff_req.agg_tree);
    if (defer_outer_source) {
        eff_env.defer_source_hydration = true;
    }

    // When `composite` `agg_tree` falls back to `op = 14` on a non-window search with
    // relations, capture Search's evaluated per-kind `KindRelState` so `op = 14`
    // reuses the exact same join results with zero duplicate relation evaluation!
    const capture_rels_for_composite = !fuse_agg_tree and eff_req.agg_tree.len != 0 and eff_req.window == null and !eff_req.relations.empty() and root_kinds.len != 0;
    var composite_rel_cache: []KindRelState = &.{};
    if (capture_rels_for_composite) {
        composite_rel_cache = try a.alloc(KindRelState, root_kinds.len);
        @memset(composite_rel_cache, .{});
    }
    defer {
        for (composite_rel_cache) |*rs| rs.deinit(a);
        if (composite_rel_cache.len != 0) a.free(composite_rel_cache);
    }

    var out: SearchOutput = if (eff_req.window) |win|
        try win_exec.executeWindowSearchAt(a, eff_env, root_kinds, read_ts, eff_req, win, limit)
    else
        try executeNonWindowSearchAt(a, pa, eff_env, root_kinds, read_ts, eff_req, fetch_limit, if (capture_rels_for_composite) composite_rel_cache else null);
    errdefer out.deinit();

    // Apply bounded `offset` slice on non-window hits (window applies offset before hydration).
    if (offset != 0 and eff_req.window == null and out.hits.len != 0) {
        const sliced = if (eff_req.analytics.collapse != null) blk_cs: {
            const sl = sliceCollapsedSearchHits(out.hits, offset, limit);
            break :blk_cs try qt.cloneSearchHits(a, out.hits[sl.start..sl.end]);
        } else blk_ns: {
            const s = @min(offset, out.hits.len);
            const e = @min(s +| limit, out.hits.len);
            break :blk_ns try qt.cloneSearchHits(a, out.hits[s..e]);
        };
        qt.freeSearchHits(a, out.hits);
        out.hits = sliced;
    }

    // Post-Top-K same-HLC 1-RTT relational join hydration (`include`).
    if (eff_req.include.len != 0 and out.hits.len != 0) {
        const inc_out = try include_exec.hydrateIncludesAt(a, eff_env, read_ts, out.hits, eff_req.include, evaluateStageFilter);
        out.include_arena = inc_out.arena;
        out.included = inc_out.table;
    }

    // Finalize fused single-pass `agg_tree` OR run 2-pass `composite` `op = 14` fallback,
    // combining deferred outer `_source` + `top_hits` misses into ONE deduplicated `op = 9` wave!
    if (fused_agg_opt) |*fa| {
        var fin_env = eff_env;
        fin_env.fused_agg = null;
        fin_env.defer_source_hydration = false;
        const at_out = try fa.finalize(a, fin_env, read_ts, out.hits, eff_req.source, defer_outer_source, hydrateTopHitsSources);
        out.agg_tree_arena = at_out.arena;
        out.agg_tree = at_out.nodes;
    } else if (eff_req.agg_tree.len != 0) {
        const at_out = try executeAggTreeForSearch(
            a,
            pa,
            eff_env,
            root_kinds,
            read_ts,
            eff_req,
            out.hits,
            eff_req.source,
            if (capture_rels_for_composite) composite_rel_cache else null,
        );
        out.agg_tree_arena = at_out.arena;
        out.agg_tree = at_out.nodes;
    }

    return out;
}

const KindRelState = struct {
    populated: bool = false,
    allowed: ?KeySet = null,
    resolved: ?rel_exec.ResolvedRelations = null,
    mem_sets: []KeySet = &.{},
    mem_sets_built: usize = 0,
    mem_ptrs: []?*const KeySet = &.{},

    fn deinit(self: *KindRelState, a: A) void {
        if (self.allowed) |*al| al.deinit();
        if (self.resolved) |*rv| rv.deinit();
        for (self.mem_sets[0..self.mem_sets_built]) |*ms| ms.deinit();
        if (self.mem_sets.len != 0) a.free(self.mem_sets);
        if (self.mem_ptrs.len != 0) a.free(self.mem_ptrs);
        self.* = .{};
    }
};

fn hydrateTopHitsSources(
    a: A,
    env: ExecutionEnv,
    read_ts: hlc.Timestamp,
    hits: []SearchHit,
    source: search_inspect.SourceFilter,
) anyerror!void {
    var clean_env = env;
    clean_env.fused_agg = null;
    clean_env.defer_source_hydration = false;
    try hydrateHitsAcrossKinds(a, clean_env, read_ts, hits, .match_all, .{ .source = source });
}

fn executeAggTreeForSearch(
    a: A,
    pa: A,
    env: ExecutionEnv,
    root_kinds: []const []const u8,
    read_ts: hlc.Timestamp,
    req: client_types.Search,
    existing_hits: []SearchHit,
    existing_source_filter: ?search_inspect.SourceFilter,
    precomputed_rels: ?[]const KindRelState,
) !agg_tree_exec.FinalizedAggTree {
    var clean_env = env;
    clean_env.fused_agg = null;
    if (req.relations.empty()) {
        const inputs = try pa.alloc(agg_tree_exec.KindExecInput, root_kinds.len);
        for (root_kinds, inputs) |rk, *dst| {
            dst.* = .{
                .kind = rk,
                .query = req.query,
                .analytics = req.analytics,
            };
        }
        return agg_tree_exec.executeAggTreeWithCache(a, clean_env, read_ts, inputs, req.agg_tree, existing_hits, existing_source_filter, hydrateTopHitsSources);
    }

    const rel_refs = try rel_expand.rewriteRelationRefs(pa, req.query, req.relations);
    const kind_inputs = try pa.alloc(agg_tree_exec.KindExecInput, root_kinds.len);

    // Keep owned per-kind relation sets alive for any kind not already captured during Search.
    const rel_states = try a.alloc(KindRelState, root_kinds.len);
    @memset(rel_states, .{});
    defer {
        for (rel_states) |*rs| rs.deinit(a);
        a.free(rel_states);
    }

    var rel_eval_env = clean_env;
    rel_eval_env.join_latency_hist = null;
    for (root_kinds, kind_inputs, rel_states, 0..) |rk, *dst, *rs, ki| {
        if (precomputed_rels) |prs| {
            if (ki < prs.len and prs[ki].populated) {
                const pre = &prs[ki];
                const eff_allowed: ?*const KeySet = if (pre.resolved) |*rv|
                    (if (rv.allowed_keys) |*ak| ak else null)
                else if (pre.allowed) |*al|
                    al
                else
                    null;
                dst.* = .{
                    .kind = rk,
                    .query = if (rel_refs.cond_indices.len != 0) rel_refs.query else req.query,
                    .analytics = req.analytics,
                    .allowed_keys = eff_allowed,
                    .membership_sets = pre.mem_ptrs,
                    .slot_table = if (pre.resolved) |*rv| rv.table else null,
                };
                continue;
            }
        }
        if (rel_refs.cond_indices.len != 0) {
            rs.mem_sets = try a.alloc(KeySet, rel_refs.cond_indices.len);
            rs.mem_ptrs = try a.alloc(?*const KeySet, rel_refs.cond_indices.len);
            for (rel_refs.cond_indices, 0..) |cidx, si| {
                var sub_rel = req.relations;
                sub_rel.root = cidx;
                sub_rel.slots = &.{};
                rs.mem_sets[si] = try rel_exec.evaluateRelationsPlan(a, rel_eval_env, sub_rel, rk, read_ts, evaluateStageFilter);
                rs.mem_sets_built += 1;
                rs.mem_ptrs[si] = &rs.mem_sets[si];
            }
        }
        if (req.relations.slots.len != 0) {
            rs.resolved = try rel_exec.evaluateRelationsWithSlots(a, rel_eval_env, req.relations, rk, read_ts, null, evaluateStageFilter);
        } else if (req.relations.root != null) {
            rs.allowed = try rel_exec.evaluateRelationsPlan(a, rel_eval_env, req.relations, rk, read_ts, evaluateStageFilter);
        }
        const eff_allowed: ?*const KeySet = if (rs.resolved) |*rv|
            (if (rv.allowed_keys) |*ak| ak else null)
        else if (rs.allowed) |*al|
            al
        else
            null;
        dst.* = .{
            .kind = rk,
            .query = if (rel_refs.cond_indices.len != 0) rel_refs.query else req.query,
            .analytics = req.analytics,
            .allowed_keys = eff_allowed,
            .membership_sets = rs.mem_ptrs,
            .slot_table = if (rs.resolved) |*rv| rv.table else null,
        };
    }

    return agg_tree_exec.executeAggTreeWithCache(a, clean_env, read_ts, kind_inputs, req.agg_tree, existing_hits, existing_source_filter, hydrateTopHitsSources);
}

fn isFloatValueKind(k: search_values.Kind) bool {
    return k == .f32 or k == .f64 or k == .real;
}

fn isNumericValueKind(k: search_values.Kind) bool {
    return k == .u64 or k == .i64 or k == .date or k == .boolean or k == .integer or isFloatValueKind(k);
}

fn inferStageBindingKind(plan: search_values.Plan, binding: search_values.Binding, depth: usize) search_values.Kind {
    if (depth > 32) return .auto;
    return switch (binding) {
        .field => |fi| if (fi < plan.fields.len) plan.fields[fi].kind else .auto,
        .slot => .auto,
        .computed => |ei| blk: {
            if (ei >= plan.expressions.len) break :blk .auto;
            break :blk switch (plan.expressions[ei]) {
                .value => |b| inferStageBindingKind(plan, b, depth + 1),
                .constant => |c| c.kind,
                .unary => |u| switch (u.op) {
                    .ln, .log10, .log1p, .exp, .sqrt => .real,
                    .negate, .abs => blk_u: {
                        const sk = inferStageBindingKind(plan, .{ .computed = u.input }, depth + 1);
                        if (!isNumericValueKind(sk)) break :blk_u .auto;
                        break :blk_u if (isFloatValueKind(sk)) .real else .integer;
                    },
                },
                .arithmetic => |ar| blk_a: {
                    const lk = inferStageBindingKind(plan, .{ .computed = ar.left }, depth + 1);
                    const rk = inferStageBindingKind(plan, .{ .computed = ar.right }, depth + 1);
                    if (!isNumericValueKind(lk) or !isNumericValueKind(rk)) break :blk_a .auto;
                    break :blk_a if (isFloatValueKind(lk) or isFloatValueKind(rk)) .real else .integer;
                },
                .clamp, .decay => .real,
                .conditional => |c| blk_c: {
                    const tk = inferStageBindingKind(plan, .{ .computed = c.then_expr }, depth + 1);
                    const ek = inferStageBindingKind(plan, .{ .computed = c.else_expr }, depth + 1);
                    if (tk == .boolean and ek == .boolean) break :blk_c .boolean;
                    if (isNumericValueKind(tk) and isNumericValueKind(ek)) {
                        break :blk_c if (isFloatValueKind(tk) or isFloatValueKind(ek)) .real else .integer;
                    }
                    break :blk_c if (tk == ek) tk else .auto;
                },
            };
        },
    };
}

fn resolvePlanAutoKinds(
    pa: A,
    env: ExecutionEnv,
    kinds: []const []const u8,
    read_ts: hlc.Timestamp,
    plan: search_values.Plan,
) !search_values.Plan {
    var has_auto = false;
    for (plan.fields) |f| if (f.kind == .auto) {
        has_auto = true;
        break;
    };
    if (!has_auto) return plan;

    var retained: std.ArrayList(*Schema) = .empty;
    defer {
        for (retained.items) |s| s.release();
        retained.deinit(pa);
    }
    var gens: std.ArrayList(*Generation) = .empty;
    defer {
        for (gens.items) |g| g.release();
        gens.deinit(pa);
    }
    var sch_ptrs: std.ArrayList(*const Schema) = .empty;
    for (kinds) |k| {
        if (env.retain_schema) |rs_fn| {
            const s = try rs_fn(env.schema_ctx.?, k);
            {
                errdefer s.release();
                try retained.append(pa, s);
            }
            try sch_ptrs.append(pa, s);
            continue;
        }
        const sids = try qt.collectShardIdsForKinds(pa, env.meta, &.{k});
        for (sids.items) |sid| {
            if (qt.findShardHandle(env.local_shards, sid)) |sh| {
                const g = switch (try sh.acquireGenerationAt(read_ts)) {
                    .ready => |gen| gen,
                    .wait => return error.SnapshotNotReady,
                    .stale => return error.StaleSnapshot,
                };
                {
                    errdefer g.release();
                    try gens.append(pa, g);
                }
                try sch_ptrs.append(pa, g.schema());
                break;
            }
        }
    }
    return value_plan.resolveAutoKinds(pa, sch_ptrs.items, plan);
}

fn validateMultiKindAggTree(
    a: A,
    pa: A,
    env: ExecutionEnv,
    kinds: []const []const u8,
    read_ts: hlc.Timestamp,
    agg_tree: []const search_agg_tree.Request,
) !void {
    if (agg_tree.len == 0 or kinds.len <= 1) return;
    var retained: std.ArrayList(*Schema) = .empty;
    defer {
        for (retained.items) |s| s.release();
        retained.deinit(pa);
    }
    var gens: std.ArrayList(*Generation) = .empty;
    defer {
        for (gens.items) |g| g.release();
        gens.deinit(pa);
    }
    var sch_ptrs: std.ArrayList(*const Schema) = .empty;
    for (kinds) |k| {
        if (env.retain_schema) |rs_fn| {
            const s = try rs_fn(env.schema_ctx.?, k);
            {
                errdefer s.release();
                try retained.append(pa, s);
            }
            try sch_ptrs.append(pa, s);
            continue;
        }
        const sids = try qt.collectShardIdsForKinds(pa, env.meta, &.{k});
        for (sids.items) |sid| {
            if (qt.findShardHandle(env.local_shards, sid)) |sh| {
                const g = switch (try sh.acquireGenerationAt(read_ts)) {
                    .ready => |gen| gen,
                    .wait => return error.SnapshotNotReady,
                    .stale => return error.StaleSnapshot,
                };
                {
                    errdefer g.release();
                    try gens.append(pa, g);
                }
                try sch_ptrs.append(pa, g.schema());
                break;
            }
        }
    }
    if (sch_ptrs.items.len != 0) {
        try agg_tree_exec.validateAggTreeAcrossSchemas(a, env.io orelse std.Options.debug_io, sch_ptrs.items, env.similarities, agg_tree);
    }
}

const KindSearchConstraint = struct {
    allowed: ?*const KeySet = null,
    resolved: ?*const rel_exec.ResolvedRelations = null,
    membership_sets: []const ?*const KeySet = &.{},
    work_units: usize = 0,
    empty_skip: bool = false,
};

fn executeNonWindowSearchAt(
    a: A,
    pa: A,
    eff_env: ExecutionEnv,
    root_kinds: []const []const u8,
    read_ts: hlc.Timestamp,
    req: client_types.Search,
    limit: usize,
    rel_cache_out: ?[]KindRelState,
) !SearchOutput {
    const inspect_opts = InspectOptions.fromSearch(req);

    // Handle embedded `.relation_ref` leaves (`OR(local, relation)` / `NOT relation`) by
    // evaluating each referenced relation condition independently per root kind into
    // `membership_sets[]` without top-down root SIP pushdown or empty short-circuit.
    const rel_refs = try rel_expand.rewriteRelationRefs(pa, req.query, req.relations);
    if (rel_refs.cond_indices.len != 0) {
        if (root_kinds.len == 0) return emptySearchOutput(a, read_ts, req.analytics);
        var rel_eval_env = eff_env;
        rel_eval_env.join_latency_hist = null;
        var join_elapsed_ns: u64 = 0;
        var join_recorded = false;
        defer if (join_recorded) {
            if (eff_env.join_latency_hist) |jh| jh.recordNs(join_elapsed_ns);
        };

        const mk_rels = try a.alloc(KindRelState, root_kinds.len);
        @memset(mk_rels, .{});
        defer {
            for (mk_rels) |*rs| rs.deinit(a);
            a.free(mk_rels);
        }
        const constraints = try pa.alloc(KindSearchConstraint, root_kinds.len);
        var multi_cond_work: usize = 0;
        for (root_kinds, mk_rels, constraints) |rk, *rs, *cs| {
            const j_t0 = if (eff_env.io) |io| std.Io.Clock.awake.now(io).nanoseconds else 0;
            rs.mem_sets = try a.alloc(KeySet, rel_refs.cond_indices.len);
            rs.mem_ptrs = try a.alloc(?*const KeySet, rel_refs.cond_indices.len);
            for (rel_refs.cond_indices, 0..) |cidx, si| {
                rel_eval_env.work_units = eff_env.work_units -| multi_cond_work;
                if (rel_eval_env.work_units == 0) return error.QueryTooComplex;
                var sub_rel = req.relations;
                sub_rel.root = cidx;
                sub_rel.slots = &.{};
                const rel_res = try rel_exec.evaluateRelationsPlanWithWork(a, rel_eval_env, sub_rel, rk, read_ts, null, evaluateStageFilter);
                rs.mem_sets[si] = rel_res.keys;
                rs.mem_sets_built += 1;
                rs.mem_ptrs[si] = &rs.mem_sets[si];
                multi_cond_work +|= @max(@as(usize, 1), rel_res.work_used);
                if (multi_cond_work > eff_env.work_units) return error.QueryTooComplex;
            }
            rel_eval_env.work_units = eff_env.work_units -| multi_cond_work;
            if (rel_eval_env.work_units == 0) return error.QueryTooComplex;
            var sub_work = rel_eval_env.work_units;
            if (req.relations.slots.len != 0) {
                rs.resolved = try rel_exec.evaluateRelationsWithSlots(a, rel_eval_env, req.relations, rk, read_ts, null, evaluateStageFilter);
                multi_cond_work +|= rs.resolved.?.work_used;
                sub_work = eff_env.work_units -| multi_cond_work;
                if (sub_work == 0) return error.QueryTooComplex;
            } else if (req.relations.root != null) {
                const top_res = try rel_exec.evaluateRelationsPlanWithWork(a, rel_eval_env, req.relations, rk, read_ts, null, evaluateStageFilter);
                rs.allowed = top_res.keys;
                multi_cond_work +|= top_res.work_used;
                sub_work = eff_env.work_units -| multi_cond_work;
                if (sub_work == 0) return error.QueryTooComplex;
            }
            if (eff_env.io) |io| {
                const j_t1 = std.Io.Clock.awake.now(io).nanoseconds;
                if (j_t1 > j_t0) join_elapsed_ns +|= @intCast(j_t1 - j_t0);
                join_recorded = true;
            }
            rs.populated = true;
            const eff_allowed: ?*const KeySet = if (rs.resolved) |*ro|
                (if (ro.allowed_keys) |*ak| ak else null)
            else if (rs.allowed) |*ao|
                ao
            else
                null;
            cs.* = .{
                .allowed = eff_allowed,
                .resolved = if (rs.resolved) |*ro| ro else null,
                .membership_sets = rs.mem_ptrs,
                .work_units = sub_work,
            };
        }

        const out = try executeMultiKindSearchAt(
            a,
            rel_eval_env,
            root_kinds,
            constraints,
            read_ts,
            rel_refs.query,
            req.analytics,
            req.vector,
            limit,
            inspect_opts,
        );
        if (rel_cache_out) |rc| {
            for (mk_rels, rc) |*rs, *dst| {
                dst.* = rs.*;
                rs.* = .{};
            }
        }
        return out;
    }

    // Evaluate full finite logical `relations.Plan` DAG at `read_ts` if non-empty.
    if (!req.relations.empty()) {
        if (root_kinds.len == 0) return emptySearchOutput(a, read_ts, req.analytics);
        var rel_eval_env = eff_env;
        rel_eval_env.join_latency_hist = null;
        var join_elapsed_ns: u64 = 0;
        var join_recorded = false;
        defer if (join_recorded) {
            if (eff_env.join_latency_hist) |jh| jh.recordNs(join_elapsed_ns);
        };

        const mk_rels = try a.alloc(KindRelState, root_kinds.len);
        @memset(mk_rels, .{});
        defer {
            for (mk_rels) |*rs| rs.deinit(a);
            a.free(mk_rels);
        }
        const constraints = try pa.alloc(KindSearchConstraint, root_kinds.len);
        var all_empty = true;

        for (root_kinds, mk_rels, constraints) |rk, *rs, *cs| {
            var sub_work = rel_eval_env.work_units;
            var empty_skip = false;
            if (req.relations.slots.len != 0) {
                const j_t0 = if (eff_env.io) |io| std.Io.Clock.awake.now(io).nanoseconds else 0;
                const res = try rel_exec.evaluateRelationsWithSlots(a, rel_eval_env, req.relations, rk, read_ts, null, evaluateStageFilter);
                if (eff_env.io) |io| {
                    const j_t1 = std.Io.Clock.awake.now(io).nanoseconds;
                    if (j_t1 > j_t0) join_elapsed_ns +|= @intCast(j_t1 - j_t0);
                    join_recorded = true;
                }
                rs.resolved = res;
                if (rs.resolved.?.allowed_keys) |*ak| {
                    if (ak.count() == 0 and req.analytics.suggests.len == 0) {
                        empty_skip = true;
                        try validateEmptyKindSearch(a, eff_env, rk, read_ts, req.query, req.analytics, req.vector);
                    }
                }
                if (!empty_skip) {
                    sub_work = eff_env.work_units -| rs.resolved.?.work_used;
                    if (sub_work == 0) return error.QueryTooComplex;
                }
            } else {
                const j_t0 = if (eff_env.io) |io| std.Io.Clock.awake.now(io).nanoseconds else 0;
                const al_res = try evaluateRelationsWithRootSip(a, rel_eval_env, req, rk, read_ts);
                if (eff_env.io) |io| {
                    const j_t1 = std.Io.Clock.awake.now(io).nanoseconds;
                    if (j_t1 > j_t0) join_elapsed_ns +|= @intCast(j_t1 - j_t0);
                    join_recorded = true;
                }
                rs.allowed = al_res.keys;
                if (rs.allowed.?.count() == 0 and req.analytics.suggests.len == 0) {
                    empty_skip = true;
                    try validateEmptyKindSearch(a, eff_env, rk, read_ts, req.query, req.analytics, req.vector);
                }
                if (!empty_skip) {
                    sub_work = eff_env.work_units -| al_res.work_used;
                    if (sub_work == 0) return error.QueryTooComplex;
                }
            }
            rs.populated = true;
            if (!empty_skip) all_empty = false;
            const eff_allowed: ?*const KeySet = if (rs.resolved) |*ro|
                (if (ro.allowed_keys) |*ak| ak else null)
            else if (rs.allowed) |*ao|
                ao
            else
                null;
            cs.* = .{
                .allowed = eff_allowed,
                .resolved = if (rs.resolved) |*ro| ro else null,
                .work_units = sub_work,
                .empty_skip = empty_skip,
            };
        }

        const out = if (all_empty)
            try emptySearchOutput(a, read_ts, req.analytics)
        else
            try executeMultiKindSearchAt(
                a,
                rel_eval_env,
                root_kinds,
                constraints,
                read_ts,
                req.query,
                req.analytics,
                req.vector,
                limit,
                inspect_opts,
            );
        if (rel_cache_out) |rc| {
            for (mk_rels, rc) |*rs, *dst| {
                dst.* = rs.*;
                rs.* = .{};
            }
        }
        return out;
    }

    return executeMultiKindSearchAt(
        a,
        eff_env,
        root_kinds,
        null,
        read_ts,
        req.query,
        req.analytics,
        req.vector,
        limit,
        inspect_opts,
    );
}

/// Maximum root-candidate cardinality for top-down root SIP pushdown into
/// `evaluateRelationsPlanWithSip` (~4.5 KiB Binary Fuse8 wire ceiling).
const root_sip_probe_cap: usize = 4096;

fn evaluateRelationsWithRootSip(
    a: A,
    env: ExecutionEnv,
    req: client_types.Search,
    root_kind: []const u8,
    read_ts: hlc.Timestamp,
) !rel_exec.RelationsPlanResult {
    const is_match_all = switch (req.query) {
        .match_all => true,
        .term => false,
        .plan => |p| p.root < p.nodes.len and p.nodes[p.root] == .match_all,
    };
    const can_probe_root = req.relations.root != null and
        req.relations.slots.len == 0 and
        req.analytics.suggests.len == 0 and
        (!is_match_all or req.analytics.predicates.len != 0);
    if (!can_probe_root) {
        return rel_exec.evaluateRelationsPlanWithWork(a, env, req.relations, root_kind, read_ts, null, evaluateStageFilter);
    }

    // O(1) term-DF upper-bound pre-check: if a single-term root query without
    // analytics predicates already exceeds `root_sip_probe_cap` on local shards,
    // skip the full root probe instead of collecting & discarding 4K+ hits/shard.
    if (req.analytics.predicates.len == 0) {
        const single_term: ?struct { field: []const u8, value: []const u8 } = switch (req.query) {
            .term => |tv| .{ .field = tv.field, .value = tv.value },
            .plan => |p| if (p.root < p.nodes.len and p.nodes[p.root] == .term)
                .{ .field = p.nodes[p.root].term.field, .value = p.nodes[p.root].term.value }
            else
                null,
            .match_all => null,
        };
        if (single_term) |st_q| {
            var shard_ids = try qt.collectShardIdsForKinds(a, env.meta, &.{root_kind});
            defer shard_ids.deinit(a);
            const eval_ms = hlc.physicalMs(read_ts);
            var df_sum: u64 = 0;
            var all_local = true;
            var exact_df = true;
            for (shard_ids.items) |sid| {
                if (qt.findShardHandle(env.local_shards, sid)) |sh| {
                    const g = switch (try sh.acquireGenerationAt(read_ts)) {
                        .ready => |gen| gen,
                        else => {
                            exact_df = false;
                            continue;
                        },
                    };
                    defer g.release();
                    if (g.hasExpiredAt(eval_ms)) {
                        exact_df = false;
                        continue;
                    }
                    const ns = g.schema().native.borrow();
                    if (ns.fieldByName(st_q.field)) |fid| {
                        // Only skip for non-analyzed / exact single-token terms; analyzed multi-token
                        // text terms could tokenize differently, so check only if single token matches directly.
                        if (ns.field(fid).type == .string or ns.field(fid).type == .text) {
                            const ts = g.statistics().term(a, fid, st_q.value) catch {
                                exact_df = false;
                                continue;
                            };
                            df_sum +|= ts.documents;
                        } else {
                            exact_df = false;
                        }
                    }
                } else {
                    all_local = false;
                }
            }
            if (exact_df and df_sum > root_sip_probe_cap) {
                return rel_exec.evaluateRelationsPlanWithWork(a, env, req.relations, root_kind, read_ts, null, evaluateStageFilter);
            }
            if (all_local and exact_df and df_sum == 0 and std.mem.indexOfAny(u8, st_q.value, " \t\r\n") == null) {
                // Only shortcut df==0 for ASCII-lowercase single tokens where analyzer produces the exact term.
                var all_lower_alnum = st_q.value.len != 0;
                for (st_q.value) |c| {
                    if (!((c >= 'a' and c <= 'z') or (c >= '0' and c <= '9') or c == '_' or c == '-')) {
                        all_lower_alnum = false;
                        break;
                    }
                }
                if (all_lower_alnum) {
                    return .{ .keys = KeySet.init(a), .work_used = 1 };
                }
            }
        }
    }

    const probe_analytics: search_values.Plan = if (req.analytics.predicates.len != 0) .{
        .fields = req.analytics.fields,
        .expressions = req.analytics.expressions,
        .predicates = req.analytics.predicates,
    } else .{};
    var probe_env = env;
    probe_env.after = null;
    probe_env.min_score = null;
    probe_env.exact_count = true;
    probe_env.fused_agg = null;
    var probe = executeSingleKindSearchAt(
        a,
        probe_env,
        root_kind,
        read_ts,
        req.query,
        probe_analytics,
        null,
        null,
        null,
        root_sip_probe_cap,
        false,
        false,
        false,
        .{},
    ) catch |err| switch (err) {
        error.QueryTooComplex => return rel_exec.evaluateRelationsPlanWithWork(a, env, req.relations, root_kind, read_ts, null, evaluateStageFilter),
        else => return err,
    };
    defer probe.deinit();

    if (probe.total_count == 0) {
        return .{ .keys = KeySet.init(a), .work_used = 1 };
    }
    if (probe.total_count > root_sip_probe_cap or probe.hits.len != probe.total_count) {
        return rel_exec.evaluateRelationsPlanWithWork(a, env, req.relations, root_kind, read_ts, null, evaluateStageFilter);
    }

    var root_keys = KeySet.init(a);
    defer root_keys.deinit();
    try root_keys.ensureUnusedCapacity(probe.hits.len);
    const stids = try a.alloc(u64, probe.hits.len);
    defer a.free(stids);
    for (probe.hits, 0..) |h, i| {
        try root_keys.putDupedAssumeCapacity(h.key);
        stids[i] = key_dict.stableKeyId(root_kind, h.key);
    }

    var sip = try sip_mod.SipFilter.build(a, stids);
    defer sip.deinit(a);
    const sip_wire: ?[]u8 = if (env.remote_rpc != null) try sip.serializeAlloc(a) else null;
    defer if (sip_wire) |w| a.free(w);
    const view = rel_exec.SipView{ .filter = &sip, .wire = sip_wire, .id = 1 };

    var rel_res = try rel_exec.evaluateRelationsPlanWithWork(a, env, req.relations, root_kind, read_ts, &view, evaluateStageFilter);
    defer rel_res.keys.deinit();
    const inter = try rel_exec.intersectKeySetsConst(a, &root_keys, &rel_res.keys);
    return .{ .keys = inter, .work_used = rel_res.work_used +| probe.hits.len };
}

pub fn evaluateStageFilter(
    a: A,
    env: ExecutionEnv,
    kind: []const u8,
    read_ts: hlc.Timestamp,
    query: logical.Query,
    analytics: search_values.Plan,
    allowed_keys: ?*const KeySet,
) anyerror!SearchOutput {
    var stage_env = env;
    stage_env.after = null;
    stage_env.min_score = null;
    stage_env.membership_sets = &.{};
    stage_env.fused_agg = null;
    // Stage filters only need matching keys (never BM25 scores). When `analytics` is empty
    // (no value predicates/scoring that could reference `_score`), wrap the query in
    // `.constant_score` so Phase-1 corpus stats and BM25 scoring are skipped (`ZS-453`).
    var stack_nodes: [64]logical.Node = undefined;
    var heap_nodes: ?[]logical.Node = null;
    defer if (heap_nodes) |hn| a.free(hn);
    var eff_query = query;
    if (analytics.empty()) {
        switch (query) {
            .term => |t| {
                stack_nodes[0] = .{ .term = t };
                stack_nodes[1] = .{ .constant_score = 0 };
                eff_query = .{ .plan = .{ .nodes = stack_nodes[0..2], .root = 1 } };
            },
            .plan => |p| {
                if (p.nodes.len != 0 and p.root < p.nodes.len and p.nodes[p.root] != .constant_score and p.similarity.provider == null) {
                    const new_len = p.nodes.len + 1;
                    const dst: []logical.Node = if (new_len <= stack_nodes.len)
                        stack_nodes[0..new_len]
                    else blk_h: {
                        const buf = try a.alloc(logical.Node, new_len);
                        heap_nodes = buf;
                        break :blk_h buf;
                    };
                    @memcpy(dst[0..p.nodes.len], p.nodes);
                    dst[p.nodes.len] = .{ .constant_score = p.root };
                    eff_query = .{ .plan = .{ .nodes = dst, .root = @intCast(p.nodes.len), .similarity = p.similarity } };
                }
            },
            else => {},
        }
    }
    return executeSingleKindSearchAt(a, stage_env, kind, read_ts, eff_query, analytics, null, allowed_keys, null, std.math.maxInt(usize), false, false, false, .{});
}

/// Unified single- and multi-kind search fan-out, merge, 2-phase cross-kind
/// collapse hydration, and `_source`/highlight/explain hydration.
fn executeMultiKindSearchAt(
    a: A,
    env: ExecutionEnv,
    kinds: []const []const u8,
    constraints: ?[]const KindSearchConstraint,
    read_ts: hlc.Timestamp,
    query: fragment.Query,
    analytics: search_values.Plan,
    vector: ?client_types.ExactVector,
    limit: usize,
    inspect_opts: InspectOptions,
) !SearchOutput {
    if (kinds.len == 0) return emptySearchOutput(a, read_ts, analytics);
    if (kinds.len == 1) {
        const cs: KindSearchConstraint = if (constraints) |arr| arr[0] else .{};
        if (cs.empty_skip) return emptySearchOutput(a, read_ts, analytics);
        var sub_env = env;
        if (cs.work_units != 0) sub_env.work_units = cs.work_units;
        if (cs.membership_sets.len != 0) sub_env.membership_sets = cs.membership_sets;
        return executeSingleKindSearchAt(a, sub_env, kinds[0], read_ts, query, analytics, vector, cs.allowed, cs.resolved, limit, false, false, false, inspect_opts);
    }
    const two_phase_mk = analytics.collapse != null and analytics.collapse.?.inner_hits > 1 and limit > 0;
    var p1_analytics = analytics;
    if (two_phase_mk) p1_analytics.collapse.?.inner_hits = 1;
    var merged_hits: std.ArrayList(SearchHit) = .empty;
    var merged_moved = false;
    errdefer if (!merged_moved) {
        for (merged_hits.items) |h| qt.freeSearchHit(a, h);
        merged_hits.deinit(a);
    };
    const agg_states = try initAggStates(a, analytics.aggregates);
    defer deinitAggStates(a, agg_states);
    var sug_partials_arena = std.heap.ArenaAllocator.init(a);
    defer sug_partials_arena.deinit();
    var sug_partials: std.ArrayList([]const search_values.SuggestResult) = .empty;
    defer sug_partials.deinit(a);
    var total_count: u64 = 0;
    var count_exact = true;
    for (kinds, 0..) |k, ki| {
        const cs: KindSearchConstraint = if (constraints) |arr| arr[ki] else .{};
        if (cs.empty_skip) continue;
        var sub_env = env;
        if (cs.work_units != 0) sub_env.work_units = cs.work_units;
        if (cs.membership_sets.len != 0) sub_env.membership_sets = cs.membership_sets;
        var sub = try executeSingleKindSearchAt(a, sub_env, k, read_ts, query, p1_analytics, vector, cs.allowed, cs.resolved, limit, true, true, false, .{});
        defer sub.deinit();
        total_count = try std.math.add(u64, total_count, sub.total_count);
        if (!sub.count_exact) count_exact = false;
        try mergeAggStates(agg_states, sub.aggregates);
        if (sub.suggestions.len != 0) {
            try sug_partials.append(a, try search_values.copy([]const search_values.SuggestResult, sug_partials_arena.allocator(), sub.suggestions));
        }
        for (sub.hits) |h| {
            const cloned = try qt.cloneSearchHit(a, h);
            errdefer qt.freeSearchHit(a, cloned);
            try merged_hits.append(a, cloned);
        }
    }
    try sortAndCollapseOrTruncateHits(a, &merged_hits, p1_analytics, limit);
    if (two_phase_mk and merged_hits.items.len != 0) {
        var p2_arena = std.heap.ArenaAllocator.init(a);
        defer p2_arena.deinit();
        const p2a = p2_arena.allocator();
        const winning_keys = try extractWinningCollapseKeys(p2a, merged_hits.items);
        if (winning_keys.len != 0) {
            const p2_analytics = try buildCollapsePhase2Plan(p2a, analytics, winning_keys);
            var p2_hits: std.ArrayList(SearchHit) = .empty;
            errdefer {
                for (p2_hits.items) |h| qt.freeSearchHit(a, h);
                p2_hits.deinit(a);
            }
            for (merged_hits.items) |h| {
                if (h.collapse_key == null) {
                    const cloned = try qt.cloneSearchHit(a, h);
                    errdefer qt.freeSearchHit(a, cloned);
                    try p2_hits.append(a, cloned);
                }
            }
            for (kinds, 0..) |k, ki| {
                const cs: KindSearchConstraint = if (constraints) |arr| arr[ki] else .{};
                if (cs.empty_skip) continue;
                if (cs.allowed) |ak| if (ak.count() == 0) continue;
                var p2_env = env;
                if (cs.work_units != 0) p2_env.work_units = cs.work_units;
                if (cs.membership_sets.len != 0) p2_env.membership_sets = cs.membership_sets;
                p2_env.after = null;
                p2_env.fused_agg = null;
                var sub2 = try executeSingleKindSearchAt(a, p2_env, k, read_ts, query, p2_analytics, vector, cs.allowed, cs.resolved, winning_keys.len, false, false, true, .{});
                defer sub2.deinit();
                for (sub2.hits) |h| {
                    const cloned = try qt.cloneSearchHit(a, h);
                    errdefer qt.freeSearchHit(a, cloned);
                    try p2_hits.append(a, cloned);
                }
            }
            try sortAndCollapseOrTruncateHits(a, &p2_hits, analytics, limit);
            for (merged_hits.items) |h| qt.freeSearchHit(a, h);
            merged_hits.deinit(a);
            merged_hits = p2_hits;
        }
    }
    const owned_hits = try merged_hits.toOwnedSlice(a);
    merged_moved = true;
    errdefer qt.freeSearchHits(a, owned_hits);
    if (inspect_opts.active() and owned_hits.len != 0) {
        const hstart = hydrateStartIndex(owned_hits, analytics, env.hydrate_skip);
        if (hstart < owned_hits.len) {
            try hydrateHitsAcrossKinds(a, env, read_ts, owned_hits[hstart..], query, inspect_opts);
        }
    }
    const meta_out = try finishAggAndSuggests(a, agg_states, false, analytics.suggests, sug_partials.items);
    return .{
        .allocator = a,
        .agg_arena = meta_out.arena,
        .read_ts = read_ts,
        .total_count = total_count,
        .count_exact = count_exact,
        .hits = owned_hits,
        .aggregates = meta_out.aggregates,
        .suggestions = meta_out.suggestions,
    };
}

fn validateRelationStages(
    a: A,
    env: ExecutionEnv,
    stages: []const @import("../../protocol/search/relations.zig").Stage,
    read_ts: hlc.Timestamp,
) !void {
    const predicate = @import("../query/predicate.zig");

    var sc = execution.Scope{ .cancelled = env.cancelled, .max_work = env.work_units, .local_only = true };
    sc.enterWithParent(null);
    defer sc.leave();

    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();

    for (stages) |st| {
        if (st.query == null and st.values.empty()) continue;
        defer _ = arena.reset(.retain_capacity);
        const pa = arena.allocator();

        if (env.retain_schema) |rs_fn| {
            const sch = try rs_fn(env.schema_ctx.?, st.target_kind);
            defer sch.release();
            if (st.query) |qp| {
                var lq = try analyzed.lowerQuery(pa, sch, .{ .plan = qp });
                var dummy_exps: std.ArrayList(logical.Query) = .empty;
                defer dummy_exps.deinit(pa);
                const prefs = try analyzed.collectPositionsPatterns(pa, lq, &dummy_exps);
                if (prefs.len != 0) lq = try analyzed.rewritePositionsPatterns(pa, sch, lq, prefs, &.{});
                _ = try predicate.lowerWith(pa, sch, lq, env.similarities);
            }
            if (!st.values.empty()) _ = try value_plan.prepare(pa, sch, st.values);
            continue;
        }

        var sids = try qt.collectShardIdsForKinds(a, env.meta, &.{st.target_kind});
        defer sids.deinit(a);
        for (sids.items) |sid| {
            if (qt.findShardHandle(env.local_shards, sid)) |sh| {
                const g = switch (try sh.acquireGenerationAt(read_ts)) {
                    .ready => |gen| gen,
                    .wait => return error.SnapshotNotReady,
                    .stale => return error.StaleSnapshot,
                };
                defer g.release();
                const sch = g.schema();
                if (st.query) |qp| {
                    var lq = try analyzed.lowerQuery(pa, sch, .{ .plan = qp });
                    var dummy_exps: std.ArrayList(logical.Query) = .empty;
                    defer dummy_exps.deinit(pa);
                    const prefs = try analyzed.collectPositionsPatterns(pa, lq, &dummy_exps);
                    if (prefs.len != 0) lq = try analyzed.rewritePositionsPatterns(pa, sch, lq, prefs, &.{});
                    _ = try predicate.lowerWith(pa, sch, lq, env.similarities);
                }
                if (!st.values.empty()) _ = try value_plan.prepare(pa, sch, st.values);
                break;
            }
        }
    }
}

fn validateEmptyKindSearch(
    a: A,
    env: ExecutionEnv,
    kind: []const u8,
    read_ts: hlc.Timestamp,
    query: fragment.Query,
    analytics: search_values.Plan,
    vector: ?client_types.ExactVector,
) !void {
    const predicate = @import("../query/predicate.zig");

    var sc = execution.Scope{ .cancelled = env.cancelled, .max_work = env.work_units, .local_only = true };
    sc.enterWithParent(null);
    defer sc.leave();

    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const pa = arena.allocator();

    if (env.retain_schema) |rs_fn| {
        const sch = try rs_fn(env.schema_ctx.?, kind);
        defer sch.release();
        var lq = try analyzed.lowerQuery(pa, sch, query);
        var dummy_exps: std.ArrayList(logical.Query) = .empty;
        defer dummy_exps.deinit(pa);
        const prefs = try analyzed.collectPositionsPatterns(pa, lq, &dummy_exps);
        if (prefs.len != 0) lq = try analyzed.rewritePositionsPatterns(pa, sch, lq, prefs, &.{});
        _ = try predicate.lowerWith(pa, sch, lq, env.similarities);
        _ = try value_plan.prepare(pa, sch, analytics);
        if (vector) |v| {
            var vp = try vector_query.Prepared.create(a, sch, v, null, sch.native.fingerprint(), env.workspace_bytes, env.work_units, env.cancelled);
            vp.deinit();
        }
        if (env.fused_agg) |fa| {
            if (!fa.allow_missing_fields) {
                try agg_tree_exec.validateAggTreeForSchema(a, env.io orelse std.Options.debug_io, sch, env.similarities, fa.agg_tree);
            }
            try fa.addSchema(fa.ctx, sch);
        }
        return;
    }

    var sids = try qt.collectShardIdsForKinds(a, env.meta, &.{kind});
    defer sids.deinit(a);
    for (sids.items) |sid| {
        if (qt.findShardHandle(env.local_shards, sid)) |sh| {
            const g = switch (try sh.acquireGenerationAt(read_ts)) {
                .ready => |gen| gen,
                .wait => return error.SnapshotNotReady,
                .stale => return error.StaleSnapshot,
            };
            defer g.release();
            const sch = g.schema();
            var lq = try analyzed.lowerQuery(pa, sch, query);
            var dummy_exps: std.ArrayList(logical.Query) = .empty;
            defer dummy_exps.deinit(pa);
            const prefs = try analyzed.collectPositionsPatterns(pa, lq, &dummy_exps);
            if (prefs.len != 0) lq = try analyzed.rewritePositionsPatterns(pa, sch, lq, prefs, &.{});
            _ = try predicate.lowerWith(pa, sch, lq, env.similarities);
            _ = try value_plan.prepare(pa, sch, analytics);
            if (vector) |v| {
                var vp = try vector_query.Prepared.create(a, sch, v, null, sch.native.fingerprint(), env.workspace_bytes, env.work_units, env.cancelled);
                vp.deinit();
            }
            if (env.fused_agg) |fa| {
                if (!fa.allow_missing_fields) {
                    try agg_tree_exec.validateAggTreeForSchema(a, env.io orelse std.Options.debug_io, sch, env.similarities, fa.agg_tree);
                }
                try fa.addSchema(fa.ctx, sch);
            }
            return;
        }
    }
}

pub fn emptySearchOutput(a: A, read_ts: hlc.Timestamp, analytics: search_values.Plan) !SearchOutput {
    const agg_states = try initAggStates(a, analytics.aggregates);
    defer deinitAggStates(a, agg_states);
    const meta_out = try finishAggAndSuggests(a, agg_states, false, analytics.suggests, &.{});
    return .{
        .allocator = a,
        .agg_arena = meta_out.arena,
        .read_ts = read_ts,
        .total_count = 0,
        .hits = &.{},
        .aggregates = meta_out.aggregates,
        .suggestions = meta_out.suggestions,
    };
}

pub fn initAggStates(a: A, reqs: []const search_values.Aggregate) ![]aggregate.State {
    if (reqs.len == 0) return &.{};
    const states = try a.alloc(aggregate.State, reqs.len);
    for (states, reqs) |*s, r| s.* = .{ .a = a, .request = r };
    return states;
}

pub fn deinitAggStates(a: A, states: []aggregate.State) void {
    for (states) |*s| s.deinit();
    if (states.len != 0) a.free(states);
}

pub fn mergeAggStates(states: []aggregate.State, parts: []const search_values.AggregateResult) !void {
    if (parts.len != states.len) return error.InvalidAggregateResult;
    if (states.len == 0) return;
    for (states, parts) |*s, p| try s.add(p);
}

pub const MetaOutput = struct {
    arena: ?*std.heap.ArenaAllocator,
    aggregates: []const search_values.AggregateResult,
    suggestions: []const search_values.SuggestResult,
};

pub fn finishAggAndSuggests(
    a: A,
    states: []aggregate.State,
    keep_hll_registers: bool,
    suggest_reqs: []const search_values.Suggest,
    suggest_partials: []const []const search_values.SuggestResult,
) !MetaOutput {
    if (states.len == 0 and suggest_reqs.len == 0) {
        return .{ .arena = null, .aggregates = &.{}, .suggestions = &.{} };
    }
    const ar = try a.create(std.heap.ArenaAllocator);
    errdefer a.destroy(ar);
    ar.* = .init(a);
    errdefer ar.deinit();
    const aa = ar.allocator();
    const agg_out = try aa.alloc(search_values.AggregateResult, states.len);
    for (states, agg_out) |*s, *dst| dst.* = try s.finishWithRegisters(aa, keep_hll_registers);
    const sug_out = if (suggest_reqs.len == 0)
        @as([]const search_values.SuggestResult, &.{})
    else if (suggest_partials.len == 0)
        try suggest_mod.empty(aa, suggest_reqs)
    else
        try suggest_mod.merge(aa, a, suggest_reqs, suggest_partials);
    return .{ .arena = ar, .aggregates = agg_out, .suggestions = sug_out };
}

fn searchHitToClientHit(h: SearchHit) client_types.Hit {
    return .{
        .kind = h.kind,
        .key = h.key,
        .score = h.score,
        .sort = h.sort,
        .values = h.values,
        .collapse_key = h.collapse_key,
    };
}

pub fn countCollapsedSearchHits(hits: []const SearchHit) usize {
    return collector.countCollapsedGroups(SearchHit, hits, searchHitToClientHit);
}

pub const CollapsedSlice = collector.CollapsedSlice;

pub fn sliceCollapsedSearchHits(hits: []const SearchHit, skip_groups: usize, take_groups: usize) CollapsedSlice {
    return collector.sliceCollapsedGroups(SearchHit, hits, skip_groups, take_groups, searchHitToClientHit);
}

pub fn sortAndCollapseOrTruncateHits(
    a: A,
    all_hits: *std.ArrayList(SearchHit),
    analytics: search_values.Plan,
    limit: usize,
) !void {
    if (analytics.collapse) |c| {
        try collector.collapseSlice(
            SearchHit,
            a,
            all_hits,
            analytics.order,
            limit,
            c.inner_hits,
            searchHitToClientHit,
            qt.freeSearchHit,
        );
        return;
    }
    sortAndTruncateHits(a, all_hits, analytics.order, limit);
}

pub fn sortAndTruncateHits(a: A, all_hits: *std.ArrayList(SearchHit), order: []const search_values.Order, limit: usize) void {
    std.mem.sort(SearchHit, all_hits.items, order, struct {
        fn less(ord: []const search_values.Order, x: SearchHit, y: SearchHit) bool {
            return collector.compare(ord, searchHitToClientHit(x), searchHitToClientHit(y)) == .lt;
        }
    }.less);

    if (all_hits.items.len > limit) {
        for (all_hits.items[limit..]) |h| qt.freeSearchHit(a, h);
        all_hits.items.len = limit;
    }
}

const LocalFragResult = struct {
    frag: fragment.Result,
    agg_arena: ?*std.heap.ArenaAllocator = null,
    agg_partials: []const agg_wire.WirePartialNode = &.{},

    fn deinit(self: *LocalFragResult, a: A) void {
        self.frag.deinit();
        if (self.agg_arena) |ar| {
            ar.deinit();
            a.destroy(ar);
            self.agg_arena = null;
        }
    }
};

fn executeLocalFragment(
    a: A,
    env: ExecutionEnv,
    g: *Generation,
    eval_ms: u64,
    query: fragment.Query,
    analytics: search_values.Plan,
    vector: ?client_types.ExactVector,
    evidence: *const stats_mod.KindCorpusEvidence,
    term_queries: []const TermQuery,
    allowed_keys: ?*const KeySet,
    slot_table: ?slot_columns.Table,
    limit: usize,
    shared_work: *std.atomic.Value(usize),
    allow_local_constant_score: bool,
) !LocalFragResult {
    const cur_work = shared_work.load(.monotonic);
    if (cur_work >= env.work_units) return error.QueryTooComplex;
    const rem_work = env.work_units - cur_work;

    const sch = g.schema();
    const nf = sch.native.borrow().numFields();
    const c_fields = try a.alloc(Corpus.Field, nf);
    defer a.free(c_fields);
    for (0..nf) |fid| {
        const fs = if (fid < evidence.field_stats.len) evidence.field_stats[fid] else FieldStat{};
        c_fields[fid] = .{ .documents = fs.documents, .tokens = fs.tokens, .sum_doc_freq = fs.sum_doc_freq };
    }
    const c_terms = try corpus_mod.buildCorpusTermsWithExtra(a, sch, term_queries, evidence.term_stats, evidence.extra_terms);
    defer a.free(c_terms);
    const corpus_input = Corpus.Input{
        .binding = sch.native.fingerprint(),
        .live_documents = evidence.total_docs,
        .fields = c_fields,
        .terms = c_terms,
        .rewrites = evidence.rewrites,
        .allow_local_constant_score = allow_local_constant_score,
    };

    const local_vec_stats: ?vector_query.Statistics = if (vector != null and evidence.branch_vector_stats.len == 1 and evidence.branch_vector_stats[0] != null) blk: {
        const fid = try vector_query.field(sch, vector.?) orelse break :blk null;
        const vs = evidence.branch_vector_stats[0].?;
        break :blk .{ .field = fid, .documents = vs.documents, .dimensions = vs.dimensions };
    } else null;

    var mset_maps: []?*const std.StringHashMapUnmanaged(void) = &.{};
    if (env.membership_sets.len != 0) {
        mset_maps = try a.alloc(?*const std.StringHashMapUnmanaged(void), env.membership_sets.len);
        for (env.membership_sets, mset_maps) |ms_opt, *dst| {
            dst.* = if (ms_opt) |ms| &ms.map else null;
        }
    }
    defer if (mset_maps.len != 0) a.free(mset_maps);

    var agg_arena: ?*std.heap.ArenaAllocator = null;
    errdefer if (agg_arena) |ar| {
        ar.deinit();
        a.destroy(ar);
    };
    var agg_collector: ?agg_tree_exec.PartCollector = null;
    defer if (agg_collector) |*ac| ac.deinit();
    if (env.fused_agg) |fa| {
        const ar = try a.create(std.heap.ArenaAllocator);
        ar.* = .init(a);
        agg_arena = ar;
        agg_collector = try agg_tree_exec.PartCollector.init(
            a,
            env.io orelse std.Options.debug_io,
            sch,
            env.similarities,
            fa.agg_tree,
            fa.query_hash,
            rem_work,
            env.workspace_bytes,
            env.cancelled,
            mset_maps.len != 0,
            fa.allow_missing_fields,
            ar,
        );
    }

    var costs: fragment.Costs = .{};
    var res = try fragment.execute(a, g, .{
        .costs = &costs,
        .similarities = env.similarities,
        .query = query,
        .analytics = analytics,
        .vector = vector,
        .vector_stats = local_vec_stats,
        .after = env.after,
        .workspace_bytes = env.workspace_bytes,
        .allowed_keys = if (allowed_keys) |ak| &ak.map else null,
        .membership_sets = mset_maps,
        .slot_table = slot_table,
        .eval_ms = eval_ms,
        .exact_count = env.exact_count,
        .min_score = env.min_score,
        .part_visitor = if (agg_collector) |*ac| ac.partVisitor() else null,
        .limit = limit,
        .work_units = rem_work,
    }, corpus_input, env.cancelled);
    errdefer res.deinit();

    const agg_partials: []const agg_wire.WirePartialNode = if (agg_collector) |*ac|
        try ac.finish()
    else
        &.{};

    var delta: usize = std.math.cast(usize, costs.readers +| costs.segments +| costs.matches +| costs.collected_rows) orelse env.work_units;
    try qt.chargeJoinWorkShared(env, shared_work, &delta);
    return .{ .frag = res, .agg_arena = agg_arena, .agg_partials = agg_partials };
}

pub fn expandShardSuggests(aa: A, suggests: []const search_values.Suggest) ![]const search_values.Suggest {
    if (suggests.len == 0) return &.{};
    const expanded = try aa.alloc(search_values.Suggest, suggests.len);
    for (suggests, expanded) |sg, *dst| {
        dst.* = sg;
        dst.size = @min(search_values.max_suggest_size, @max(sg.size *| 4, 32));
    }
    return expanded;
}

fn extractWinningCollapseKeys(aa: A, hits: []const SearchHit) ![]const search_values.Scalar {
    var keys: std.ArrayList(search_values.Scalar) = .empty;
    var seen: std.HashMapUnmanaged(search_values.Scalar, void, aggregate.Hash, 80) = .empty;
    for (hits) |h| {
        const ck = h.collapse_key orelse continue;
        if (seen.contains(ck)) continue;
        const copy = try ck.clone(aa);
        try seen.put(aa, copy, {});
        try keys.append(aa, copy);
    }
    return keys.items;
}

fn buildCollapsePhase2Plan(aa: A, base: search_values.Plan, winning_keys: []const search_values.Scalar) !search_values.Plan {
    const c = base.collapse.?;
    var preds: std.ArrayList(search_values.Predicate) = .empty;
    try preds.appendSlice(aa, base.predicates);
    const orig_len = base.predicates.len;
    var or_root: u32 = 0;
    for (winning_keys, 0..) |ck, idx| {
        const cmp_idx: u32 = @intCast(preds.items.len);
        try preds.append(aa, .{ .compare = .{ .left = c.binding, .right = ck, .op = .eq } });
        if (idx == 0) {
            or_root = cmp_idx;
        } else {
            const disj_idx: u32 = @intCast(preds.items.len);
            try preds.append(aa, .{ .disjunction = .{ .left = or_root, .right = cmp_idx } });
            or_root = disj_idx;
        }
    }
    if (orig_len != 0) {
        try preds.append(aa, .{ .conjunction = .{ .left = @intCast(orig_len - 1), .right = or_root } });
    }
    return .{
        .scoring = base.scoring,
        .fields = base.fields,
        .expressions = base.expressions,
        .predicates = preds.items,
        .order = base.order,
        .projection = base.projection,
        .aggregates = &.{},
        .collapse = c,
        .suggests = &.{},
    };
}

fn executeSingleKindSearchAt(
    a: A,
    env: ExecutionEnv,
    kind: []const u8,
    read_ts: hlc.Timestamp,
    query: fragment.Query,
    analytics: search_values.Plan,
    vector: ?client_types.ExactVector,
    allowed_keys: ?*const KeySet,
    resolved_slots: ?*const rel_exec.ResolvedRelations,
    limit: usize,
    keep_hll_registers: bool,
    overfetch_suggests: bool,
    collapse_keys_pinned: bool,
    inspect_opts: InspectOptions,
) !SearchOutput {
    if (env.work_units == 0) return error.InvalidQueryBudget;
    var root_shard_ids = try qt.collectShardIdsForKinds(a, env.meta, &.{kind});
    defer root_shard_ids.deinit(a);
    if (root_shard_ids.items.len == 0) {
        return emptySearchOutput(a, read_ts, analytics);
    }

    // 1. Pin immutable `*Generation` at the EXACT same `read_ts` on every local shard.
    var pinned = try a.alloc(stats_mod.ShardGenSlot, root_shard_ids.items.len);
    var pinned_count: usize = 0;
    defer {
        for (pinned[0..pinned_count]) |p| if (p.gen) |g| g.release();
        a.free(pinned);
    }

    for (root_shard_ids.items, 0..) |sid, i| {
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

    // 2. Per-kind schema lowering (`analyzed.lowerQuery` + `positions.pattern`), bounded
    //    lexical term extraction, expansion detection, and sparse query dimension preparation.
    var kind_arena = std.heap.ArenaAllocator.init(a);
    defer kind_arena.deinit();
    const ka = kind_arena.allocator();

    var retained_kind_sch: ?*Schema = null;
    defer if (retained_kind_sch) |rs| rs.release();
    const kind_schema: ?*const Schema = blk_ks: {
        for (pinned) |p| if (p.gen) |g| break :blk_ks g.schema();
        if (env.retain_schema) |rs_fn| {
            retained_kind_sch = try rs_fn(env.schema_ctx.?, kind);
            break :blk_ks retained_kind_sch;
        }
        break :blk_ks null;
    };
    if (env.fused_agg) |fa| {
        if (kind_schema) |ksch| try fa.addSchema(fa.ctx, ksch);
    }

    var term_queries: std.ArrayList(TermQuery) = .empty;
    defer term_queries.deinit(a);
    var exp_plans: std.ArrayList(logical.Query) = .empty;
    var pattern_refs: []analyzed.PositionsPatternRef = &.{};

    var sparse_budget = core_memory.Budget{ .backing = a, .max_bytes = env.workspace_bytes, .refund = true };
    var sparse_arena = std.heap.ArenaAllocator.init(sparse_budget.allocator());
    defer sparse_arena.deinit();
    const sa = sparse_arena.allocator();
    var vec_spec: [1]stats_mod.VectorBranchSpec = .{.{}};
    var work_used: usize = 0;
    var kind_query: fragment.Query = query;
    const has_remote = blk_hr: {
        for (pinned) |p| if (p.gen == null) break :blk_hr true;
        break :blk_hr false;
    };
    const two_phase_collapse = !collapse_keys_pinned and analytics.collapse != null and analytics.collapse.?.inner_hits > 1 and pinned.len > 1 and limit > 0;
    var local_cs_exp_limit: ?usize = null;
    {
        var prep_scope = execution.Scope{ .cancelled = env.cancelled, .max_work = env.work_units, .local_only = true };
        prep_scope.enterWithParent(null);
        defer prep_scope.leave();

        if (kind_schema) |ksch| {
            kind_query = try analyzed.lowerQuery(ka, ksch, query);
        }
        const term_mode: corpus_mod.CollectMode = if (inspect_opts.needsLexicalCorpus() or env.similarities.len != 0)
            .full
        else if (vector != null)
            .membership
        else
            .collection;
        term_queries = try corpus_mod.collectQueryTermNamesForMode(a, kind_query, term_mode);
        pattern_refs = try analyzed.collectPositionsPatterns(ka, kind_query, &exp_plans);
        if (!has_remote and !inspect_opts.needsLexicalCorpus() and env.similarities.len == 0 and env.fused_agg == null and pattern_refs.len == 0 and !two_phase_collapse) {
            local_cs_exp_limit = try corpus_mod.constantScoreExpansionMinLimit(a, kind_query);
        }
        if (local_cs_exp_limit == null and try corpus_mod.queryHasExpansion(a, kind_query)) {
            try exp_plans.append(ka, kind_query);
        }
        if (vector) |vec| {
            try execution.charge(1);
            const lowered = vector_query.lower(sa, vec.scoring) catch |err| {
                if (err == error.OutOfMemory and sparse_budget.limited) return error.QueryTooComplex;
                return err;
            };
            const dims = vector_query.dimensions(sa, lowered) catch |err| {
                if (err == error.OutOfMemory and sparse_budget.limited) return error.QueryTooComplex;
                return err;
            };
            const idxs = sa.alloc(u32, dims.len) catch |err| {
                if (err == error.OutOfMemory and sparse_budget.limited) return error.QueryTooComplex;
                return err;
            };
            for (dims, idxs) |d, *dst| dst.* = d.dimension;
            vec_spec[0] = .{ .vector = vec, .base_dims = idxs };
        }
        work_used = prep_scope.work.load(.monotonic);
    }

    const vec_spec_slice: []const stats_mod.VectorBranchSpec = if (vector != null) vec_spec[0..1] else &.{};

    var evidence = try stats_mod.gatherKindCorpusStats(
        a,
        env,
        kind,
        read_ts,
        pinned,
        term_queries.items,
        vec_spec_slice,
        exp_plans.items,
        &work_used,
    );
    defer evidence.deinit();

    if (pattern_refs.len != 0) {
        kind_query = try analyzed.rewritePositionsPatterns(ka, kind_schema, kind_query, pattern_refs, evidence.rewrites);
    }

    // Phase-1 zero-match short-circuit (`ZS-441` / `ZS-453`): when global exact stats already
    // prove 0 matches for a validated pure-lexical `.term` or `.plan` query (including HTTP DSL
    // plans) and no suggests/aggs/vector/min_score/similarities/complex lowering need Phase-2
    // validation, return immediately.
    const guaranteed_empty = vector == null and
        analytics.suggests.len == 0 and
        analytics.aggregates.len == 0 and
        analytics.order.len == 0 and
        analytics.predicates.len == 0 and
        analytics.expressions.len == 0 and
        analytics.projection.len == 0 and
        analytics.collapse == null and
        analytics.scoring == null and
        env.after == null and
        env.min_score == null and
        env.similarities.len == 0 and
        env.fused_agg == null and
        pattern_refs.len == 0 and
        planGuaranteedEmpty(kind_schema, kind_query, term_queries.items, evidence.term_stats);
    if (guaranteed_empty) {
        return .{
            .allocator = a,
            .read_ts = read_ts,
            .total_count = 0,
            .count_exact = true,
            .hits = &.{},
        };
    }

    // `has_remote` computed above before Phase-1 stats gathering.
    var allowed_slice: ?[][]const u8 = null;
    defer if (allowed_slice) |sl| a.free(sl);
    if (allowed_keys) |set| {
        if (has_remote and env.remote_rpc != null) {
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

    // 3. Phase 2: Execute Core `fragment.execute` on every shard with global exact stats
    //    AND relation-join `allowed_keys` pushed directly into Core (`ZS-259`).
    var all_hits: std.ArrayList(SearchHit) = .empty;
    var all_hits_moved = false;
    errdefer if (!all_hits_moved) {
        for (all_hits.items) |h| qt.freeSearchHit(a, h);
        all_hits.deinit(a);
    };
    var exact_count: u64 = 0;
    var count_exact = true;
    var agg_states = try initAggStates(a, analytics.aggregates);
    defer deinitAggStates(a, agg_states);

    var slot_slice_arena = std.heap.ArenaAllocator.init(a);
    defer slot_slice_arena.deinit();
    const ssa = slot_slice_arena.allocator();

    // When fanning out `suggests` across multiple shards or kinds, overfetch each shard
    // so terms with moderate local DF but high global DF aren't truncated prematurely.
    var shard_analytics = analytics;
    if (analytics.suggests.len != 0 and (pinned.len > 1 or overfetch_suggests)) {
        shard_analytics.suggests = try expandShardSuggests(ssa, analytics.suggests);
    }

    // For multi-shard `collapse` with `inner_hits > 1`, run exact 2-phase collapse:
    // Phase 1 uses `inner_hits = 1` (mathematically exact for top-K winning groups)
    // alongside full-population count, aggregates, and suggests; Phase 2 fetches top
    // `inner_hits` exclusively for the winning collapse keys across all shards.
    var p1_shard_analytics = shard_analytics;
    if (two_phase_collapse) p1_shard_analytics.collapse.?.inner_hits = 1;

    const LocalEntry = struct { pinned_idx: usize, gen: *Generation, slot_table: ?slot_columns.Table };
    const RemoteEntry = struct { pinned_idx: usize, shard_id: u64, allowed: ?[]const []const u8, membership_sets: []const []const []const u8 = &.{}, slot_table: ?slot_columns.Table };
    var local_entries: std.ArrayList(LocalEntry) = .empty;
    defer local_entries.deinit(a);
    var remote_entries: std.ArrayList(RemoteEntry) = .empty;
    defer {
        for (remote_entries.items) |re| {
            if (re.allowed) |sl| a.free(sl);
            for (re.membership_sets) |ms| a.free(ms);
            if (re.membership_sets.len != 0) a.free(re.membership_sets);
        }
        remote_entries.deinit(a);
    }

    // Materialize full key slices for embedded membership sets only when remote shards exist.
    var full_msets: [][]const []const u8 = &.{};
    defer {
        for (full_msets) |ms| a.free(ms);
        if (full_msets.len != 0) a.free(full_msets);
    }
    if (has_remote and env.remote_rpc != null and env.membership_sets.len != 0) {
        full_msets = try a.alloc([]const []const u8, env.membership_sets.len);
        @memset(full_msets, &.{});
        for (env.membership_sets, full_msets) |mset_opt, *dst| {
            if (mset_opt) |set| {
                const sl = try a.alloc([]const u8, set.count());
                var idx: usize = 0;
                var kit = set.keyIterator();
                while (kit.next()) |k| {
                    sl[idx] = k.*;
                    idx += 1;
                }
                dst.* = sl;
            }
        }
    }

    for (pinned, 0..) |p, pi| {
        const shard_slots: ?slot_columns.Table = if (resolved_slots) |rs|
            try rs.sliceForShard(ssa, env.meta, p.shard_id, kind)
        else
            null;
        if (p.gen) |g| {
            try local_entries.append(a, .{ .pinned_idx = pi, .gen = g, .slot_table = shard_slots });
        } else {
            var shard_allowed: ?[]const []const u8 = null;
            if (allowed_slice) |full_allowed| {
                const filtered = try qt.filterKeysForShard(a, env.meta, p.shard_id, kind, full_allowed);
                if (filtered.len == 0 and analytics.suggests.len == 0) {
                    a.free(filtered);
                    continue;
                }
                shard_allowed = filtered;
            }
            errdefer if (shard_allowed) |sl| a.free(sl);
            var shard_msets: [][]const []const u8 = &.{};
            errdefer if (shard_msets.len != 0) {
                for (shard_msets) |ms| a.free(ms);
                a.free(shard_msets);
            };
            if (full_msets.len != 0) {
                shard_msets = try a.alloc([]const []const u8, full_msets.len);
                @memset(shard_msets, &.{});
                for (full_msets, shard_msets) |fms, *dst| {
                    dst.* = try qt.filterKeysForShard(a, env.meta, p.shard_id, kind, fms);
                }
            }
            try remote_entries.append(a, .{ .pinned_idx = pi, .shard_id = p.shard_id, .allowed = shard_allowed, .membership_sets = shard_msets, .slot_table = shard_slots });
        }
    }

    var shared_work = std.atomic.Value(usize).init(work_used);
    var sug_partials_arena = std.heap.ArenaAllocator.init(a);
    defer sug_partials_arena.deinit();
    var sug_partials: std.ArrayList([]const search_values.SuggestResult) = .empty;
    defer sug_partials.deinit(a);

    const ShardDispatcher = struct {
        fn run(
            alloc: A,
            run_env: ExecutionEnv,
            run_read_ts: hlc.Timestamp,
            run_pinned_len: usize,
            run_local: []const LocalEntry,
            run_remote: []const RemoteEntry,
            run_query: fragment.Query,
            run_analytics: search_values.Plan,
            run_vector: ?client_types.ExactVector,
            run_evidence: *const stats_mod.KindCorpusEvidence,
            run_term_queries: []const TermQuery,
            run_allowed_keys: ?*const KeySet,
            run_limit: usize,
            run_shared_work: *std.atomic.Value(usize),
            count_out: ?*u64,
            count_exact_out: ?*bool,
            agg_out_states: []aggregate.State,
            sug_arena_opt: ?A,
            sug_out_list: ?*std.ArrayList([]const search_values.SuggestResult),
            hits_out: *std.ArrayList(SearchHit),
            allow_local_cs: bool,
            local_cs_terms_out: ?*usize,
        ) !void {
            const rem_budget = run_env.work_units -| run_shared_work.load(.monotonic);
            if (rem_budget == 0) return error.QueryTooComplex;

            const LocalFragTask = struct {
                a: A,
                env: ExecutionEnv,
                gen: *Generation,
                eval_ms: u64,
                query: fragment.Query,
                analytics: search_values.Plan,
                vector: ?client_types.ExactVector,
                evidence: *const stats_mod.KindCorpusEvidence,
                term_queries: []const TermQuery,
                allowed_keys: ?*const KeySet,
                slot_table: ?slot_columns.Table,
                limit: usize,
                shared_work: *std.atomic.Value(usize),
                allow_local_cs: bool,
                res: ?LocalFragResult = null,
                err: ?anyerror = null,
                group: *qt.ParallelGroup(@This()) = undefined,
                work_node: executor.Node = undefined,
                submitted: bool = false,

                pub fn execute(self: *@This()) void {
                    self.res = executeLocalFragment(
                        self.a,
                        self.env,
                        self.gen,
                        self.eval_ms,
                        self.query,
                        self.analytics,
                        self.vector,
                        self.evidence,
                        self.term_queries,
                        self.allowed_keys,
                        self.slot_table,
                        self.limit,
                        self.shared_work,
                        self.allow_local_cs,
                    ) catch |e| {
                        self.err = e;
                        return;
                    };
                }

                fn deinit(self: *@This()) void {
                    if (self.res) |*r| {
                        r.deinit(self.a);
                        self.res = null;
                    }
                }
            };

            const frag_eval_ms = hlc.physicalMs(run_read_ts);
            const local_tasks = try alloc.alloc(LocalFragTask, run_local.len);
            for (run_local, local_tasks) |le, *tk| {
                tk.* = .{
                    .a = alloc,
                    .env = run_env,
                    .gen = le.gen,
                    .eval_ms = frag_eval_ms,
                    .query = run_query,
                    .analytics = run_analytics,
                    .vector = run_vector,
                    .evidence = run_evidence,
                    .term_queries = run_term_queries,
                    .allowed_keys = run_allowed_keys,
                    .slot_table = le.slot_table,
                    .limit = run_limit,
                    .shared_work = run_shared_work,
                    .allow_local_cs = allow_local_cs,
                };
            }
            defer {
                for (local_tasks) |*tk| tk.deinit();
                alloc.free(local_tasks);
            }

            var remote_replies: std.ArrayList(qt.RemoteFragmentReply) = .empty;
            defer {
                for (remote_replies.items) |*rr| rr.deinit();
                remote_replies.deinit(alloc);
            }

            const tiny_inline = run_remote.len == 0 and run_vector == null and run_env.fused_agg == null and
                run_analytics.aggregates.len == 0 and run_analytics.suggests.len == 0 and
                run_evidence.total_docs > 0 and run_evidence.total_docs <= 1024;
            var overlap: qt.LocalRemoteOverlap(LocalFragTask) = .{};
            defer overlap.deinit();
            overlap.start(local_tasks, run_env, run_remote.len != 0, tiny_inline);
            try overlap.checkNonOverlappedErrors(local_tasks);

            if (run_remote.len != 0) {
                const rpc = run_env.remote_rpc.?;
                if (run_env.cancelled) |c| if (c.load(.acquire)) return error.SearchCancelled;
                const vec_stats_opt: ?corpus_mod.SparseVectorStats = if (run_evidence.branch_vector_stats.len == 1) run_evidence.branch_vector_stats[0] else null;
                const sids = try alloc.alloc(u64, run_remote.len);
                defer alloc.free(sids);
                const reqs = try alloc.alloc(qt.RemoteFragmentReq, run_remote.len);
                defer alloc.free(reqs);
                for (run_remote, sids, reqs) |re, *sid_dst, *req_dst| {
                    sid_dst.* = re.shard_id;
                    req_dst.* = .{
                        .query = run_query,
                        .analytics = run_analytics,
                        .vector = run_vector,
                        .vector_stats = vec_stats_opt,
                        .after = run_env.after,
                        .limit = run_limit,
                        .corpus_live_documents = run_evidence.total_docs,
                        .corpus_fields = run_evidence.field_stats,
                        .corpus_terms = run_evidence.full_term_queries,
                        .corpus_term_stats = run_evidence.full_term_stats,
                        .corpus_rewrites = run_evidence.rewrites,
                        .allowed_keys = re.allowed,
                        .membership_sets = re.membership_sets,
                        .slot_table = re.slot_table,
                        .exact_count = run_env.exact_count,
                        .min_score = run_env.min_score,
                        .agg_tree = if (run_env.fused_agg) |fa| fa.agg_tree else &.{},
                        .agg_tree_query_hash = if (run_env.fused_agg) |fa| fa.query_hash else @splat(0),
                        .agg_tree_allow_missing_fields = if (run_env.fused_agg) |fa| fa.allow_missing_fields else false,
                        .work_units = rem_budget,
                        .workspace_bytes = run_env.workspace_bytes,
                    };
                }
                const batch_replies = try rpc.execute_fragment(rpc.context, alloc, sids, run_read_ts, reqs, run_env.cancelled);
                errdefer {
                    for (batch_replies) |*rr| rr.deinit();
                    alloc.free(batch_replies);
                }
                if (batch_replies.len != run_remote.len) return error.RemoteRpcFailed;
                try remote_replies.ensureTotalCapacity(alloc, batch_replies.len);
                for (batch_replies) |rr| remote_replies.appendAssumeCapacity(rr);
                alloc.free(batch_replies);
            }

            try overlap.finish(local_tasks);

            var li: usize = 0;
            var ri: usize = 0;
            for (0..run_pinned_len) |pi| {
                if (li < run_local.len and run_local[li].pinned_idx == pi) {
                    const lres = local_tasks[li].res.?;
                    const res = lres.frag;
                    if (local_cs_terms_out) |lcs| lcs.* +|= res.local_constant_terms;
                    if (count_out) |co| co.* = try std.math.add(u64, co.*, res.count);
                    if (count_exact_out) |ceo| if (!res.count_exact) {
                        ceo.* = false;
                    };
                    if (agg_out_states.len != 0) try mergeAggStates(agg_out_states, res.aggregates);
                    if (run_env.fused_agg) |fa| {
                        if (lres.agg_partials.len != 0) try fa.mergePartials(fa.ctx, lres.agg_partials);
                    }
                    if (sug_out_list) |sl| if (res.suggestions.len != 0) {
                        try sl.append(alloc, try search_values.copy([]const search_values.SuggestResult, sug_arena_opt.?, res.suggestions));
                    };
                    for (res.hits) |h| {
                        const cloned = try qt.cloneSearchHit(alloc, .{
                            .kind = h.kind,
                            .key = h.key,
                            .score = h.score,
                            .sort = @constCast(h.sort),
                            .values = @constCast(h.values),
                            .collapse_key = h.collapse_key,
                        });
                        errdefer qt.freeSearchHit(alloc, cloned);
                        try hits_out.append(alloc, cloned);
                    }
                    li += 1;
                } else if (ri < run_remote.len and run_remote[ri].pinned_idx == pi) {
                    const reply = remote_replies.items[ri];
                    if (count_out) |co| co.* = try std.math.add(u64, co.*, reply.count);
                    if (count_exact_out) |ceo| if (!reply.count_exact) {
                        ceo.* = false;
                    };
                    if (agg_out_states.len != 0) try mergeAggStates(agg_out_states, reply.aggregates);
                    if (run_env.fused_agg) |fa| {
                        if (reply.agg_tree_partials.len != 0) try fa.mergePartials(fa.ctx, reply.agg_tree_partials);
                    }
                    if (sug_out_list) |sl| if (reply.suggestions.len != 0) {
                        try sl.append(alloc, try search_values.copy([]const search_values.SuggestResult, sug_arena_opt.?, reply.suggestions));
                    };
                    for (reply.hits) |h| {
                        const cloned = try qt.cloneSearchHit(alloc, h);
                        errdefer qt.freeSearchHit(alloc, cloned);
                        try hits_out.append(alloc, cloned);
                    }
                    ri += 1;
                }
            }
        }
    };

    var total_local_cs_terms: usize = 0;
    const first_err: ?anyerror = blk_run: {
        ShardDispatcher.run(
            a,
            env,
            read_ts,
            pinned.len,
            local_entries.items,
            remote_entries.items,
            kind_query,
            p1_shard_analytics,
            vector,
            &evidence,
            term_queries.items,
            allowed_keys,
            limit,
            &shared_work,
            &exact_count,
            &count_exact,
            agg_states,
            sug_partials_arena.allocator(),
            &sug_partials,
            &all_hits,
            local_cs_exp_limit != null,
            &total_local_cs_terms,
        ) catch |e| break :blk_run e;
        break :blk_run null;
    };
    const need_exact_exp_fallback = if (local_cs_exp_limit) |min_lim|
        if (first_err) |fe| fe == error.TooManyTerms else total_local_cs_terms > min_lim
    else
        false;
    if (first_err) |e| {
        if (!need_exact_exp_fallback) return e;
    }
    if (need_exact_exp_fallback) {
        // Rare boundary case: sum of per-shard `.constant_score` FST terms exceeded `limit`
        // (or a shard hit `TooManyTerms` from dead/deleted FST terms). Fall back to exact
        // Phase-1 global distinct expansion to enforce the exact global `limit` contract.
        for (all_hits.items) |h| qt.freeSearchHit(a, h);
        all_hits.clearRetainingCapacity();
        exact_count = 0;
        count_exact = true;
        deinitAggStates(a, agg_states);
        agg_states = try initAggStates(a, analytics.aggregates);
        sug_partials.clearRetainingCapacity();
        _ = sug_partials_arena.reset(.retain_capacity);

        try exp_plans.append(ka, kind_query);
        var fb_work: usize = shared_work.load(.monotonic);
        const fb_evidence = try stats_mod.gatherKindCorpusStats(
            a,
            env,
            kind,
            read_ts,
            pinned,
            term_queries.items,
            vec_spec_slice,
            exp_plans.items,
            &fb_work,
        );
        evidence.deinit();
        evidence = fb_evidence;
        shared_work.store(fb_work, .monotonic);

        try ShardDispatcher.run(
            a,
            env,
            read_ts,
            pinned.len,
            local_entries.items,
            remote_entries.items,
            kind_query,
            p1_shard_analytics,
            vector,
            &evidence,
            term_queries.items,
            allowed_keys,
            limit,
            &shared_work,
            &exact_count,
            &count_exact,
            agg_states,
            sug_partials_arena.allocator(),
            &sug_partials,
            &all_hits,
            false,
            null,
        );
    }

    if (two_phase_collapse) {
        try sortAndCollapseOrTruncateHits(a, &all_hits, p1_shard_analytics, limit);
        const winning_keys = try extractWinningCollapseKeys(ssa, all_hits.items);
        if (winning_keys.len != 0) {
            const p2_analytics = try buildCollapsePhase2Plan(ssa, analytics, winning_keys);
            var p2_hits: std.ArrayList(SearchHit) = .empty;
            errdefer {
                for (p2_hits.items) |h| qt.freeSearchHit(a, h);
                p2_hits.deinit(a);
            }
            for (all_hits.items) |h| {
                if (h.collapse_key == null) {
                    const cloned = try qt.cloneSearchHit(a, h);
                    errdefer qt.freeSearchHit(a, cloned);
                    try p2_hits.append(a, cloned);
                }
            }
            var p2_env = env;
            p2_env.after = null;
            p2_env.fused_agg = null;
            try ShardDispatcher.run(
                a,
                p2_env,
                read_ts,
                pinned.len,
                local_entries.items,
                remote_entries.items,
                kind_query,
                p2_analytics,
                vector,
                &evidence,
                term_queries.items,
                allowed_keys,
                winning_keys.len,
                &shared_work,
                null,
                null,
                &.{},
                null,
                null,
                &p2_hits,
                false,
                null,
            );
            try sortAndCollapseOrTruncateHits(a, &p2_hits, analytics, limit);
            for (all_hits.items) |h| qt.freeSearchHit(a, h);
            all_hits.deinit(a);
            all_hits = p2_hits;
        }
    } else {
        try sortAndCollapseOrTruncateHits(a, &all_hits, analytics, limit);
    }

    const owned_hits = try all_hits.toOwnedSlice(a);
    all_hits_moved = true;
    errdefer qt.freeSearchHits(a, owned_hits);
    if (inspect_opts.active() and owned_hits.len != 0) {
        const hstart = hydrateStartIndex(owned_hits, analytics, env.hydrate_skip);
        if (hstart < owned_hits.len) {
            try hydrateKindHitsWithEvidence(
                a,
                env,
                kind,
                read_ts,
                owned_hits[hstart..],
                pinned,
                if (inspect_opts.needsLexicalCorpus()) &evidence else null,
                term_queries.items,
                kind_query,
                inspect_opts,
                &shared_work,
            );
        }
    }
    const meta_out = try finishAggAndSuggests(a, agg_states, keep_hll_registers, if (overfetch_suggests) shard_analytics.suggests else analytics.suggests, sug_partials.items);

    return .{
        .allocator = a,
        .agg_arena = meta_out.arena,
        .read_ts = read_ts,
        .total_count = exact_count,
        .count_exact = count_exact,
        .hits = owned_hits,
        .aggregates = meta_out.aggregates,
        .suggestions = meta_out.suggestions,
    };
}

pub fn hydrateStartIndex(hits: []const SearchHit, analytics: search_values.Plan, skip: usize) usize {
    if (skip == 0 or hits.len == 0) return 0;
    if (analytics.collapse != null) {
        return sliceCollapsedSearchHits(hits, skip, std.math.maxInt(usize)).start;
    }
    return @min(skip, hits.len);
}

fn validateHighlightMaskForKind(
    a: A,
    env: ExecutionEnv,
    kind: []const u8,
    read_ts: hlc.Timestamp,
    plan: search_inspect.HighlightPlan,
    has_schema_out: *bool,
) !u64 {
    if (env.retain_schema) |rs_fn| {
        const sch = try rs_fn(env.schema_ctx.?, kind);
        defer sch.release();
        has_schema_out.* = true;
        return inspect_source.validateHighlightFieldsMask(sch, plan);
    }
    var sids = try qt.collectShardIdsForKinds(a, env.meta, &.{kind});
    defer sids.deinit(a);
    for (sids.items) |sid| {
        if (qt.findShardHandle(env.local_shards, sid)) |sh| {
            const g = switch (try sh.acquireGenerationAt(read_ts)) {
                .ready => |gen| gen,
                .wait => return error.SnapshotNotReady,
                .stale => return error.StaleSnapshot,
            };
            defer g.release();
            has_schema_out.* = true;
            return inspect_source.validateHighlightFieldsMask(g.schema(), plan);
        }
    }
    // Remote-only fallback when `retain_schema == null`: auto-highlight (`fields.len == 0`)
    // is always schema-valid; explicit `fields` are validated deterministically via a
    // 0-target `op == 9` preflight on one remote shard.
    if (plan.fields.len == 0 or sids.items.len == 0) return 0;
    const rpc = env.remote_rpc orelse return error.IncompleteCoverage;
    has_schema_out.* = true;
    const zero_req = qt.RemoteHydrateReq{
        .query = .match_all,
        .targets = &.{},
        .highlight = plan,
        .work_units = @max(@as(usize, 1), env.work_units),
    };
    const batch_fn = rpc.hydrate_hits orelse return error.IncompleteCoverage;
    const reps = try batch_fn(rpc.context, a, sids.items[0..1], read_ts, (&zero_req)[0..1], env.cancelled);
    defer a.free(reps);
    var mask: u64 = 0;
    for (reps) |*rr| {
        mask |= rr.matched_highlight_mask;
        rr.deinit();
    }
    return mask;
}

fn validateHighlightAcrossKinds(
    a: A,
    env: ExecutionEnv,
    root_kinds: []const []const u8,
    read_ts: hlc.Timestamp,
    plan: search_inspect.HighlightPlan,
) !void {
    try plan.validate();
    if (plan.fields.len == 0 or root_kinds.len == 0) return;
    var union_mask: u64 = 0;
    var any_checked = false;
    for (root_kinds) |rk| {
        var kind_checked = false;
        const kmask = try validateHighlightMaskForKind(a, env, rk, read_ts, plan, &kind_checked);
        if (kind_checked) {
            any_checked = true;
            union_mask |= kmask;
        }
    }
    if (any_checked and union_mask != inspect_source.fullHighlightMask(plan.fields.len)) {
        return error.UnknownField;
    }
}

fn attachHydrateItem(a: A, hit: *SearchHit, item: inspect_source.HydrateItem) !void {
    var new_src: ?[]const u8 = null;
    errdefer if (new_src) |s| a.free(s);
    if (item.source_json) |src| new_src = try a.dupe(u8, src);

    const new_hls = try qt.cloneFieldHighlights(a, item.highlights);
    errdefer qt.freeFieldHighlights(a, new_hls);

    const new_exp: ?search_inspect.ExplainTree = if (item.explanation) |exp| try qt.cloneExplainTree(a, exp) else null;
    errdefer if (new_exp) |exp| qt.freeExplainTree(a, exp);

    const new_ih = try qt.cloneInnerHitGroups(a, item.inner_hits);

    if (hit.source_json) |old| a.free(old);
    qt.freeFieldHighlights(a, hit.highlights);
    if (hit.explanation) |old_e| qt.freeExplainTree(a, old_e);
    qt.freeInnerHitGroups(a, hit.inner_hits);

    hit.source_json = new_src;
    hit.highlights = new_hls;
    hit.explanation = new_exp;
    hit.inner_hits = new_ih;
}

fn lookupTermDf(term_queries: []const TermQuery, term_stats: []const corpus_mod.TermStat, field: []const u8, value: []const u8) ?u64 {
    if (term_queries.len != term_stats.len) return null;
    for (term_queries, term_stats) |tq, ts| {
        if (std.mem.eql(u8, tq.field, field) and std.mem.eql(u8, tq.term, value)) return ts.df;
    }
    return null;
}

fn isValidLexicalTerm(text: []const u8) bool {
    return text.len <= corpus_mod.max_term_len and std.unicode.utf8ValidateSlice(text);
}

fn isLexicalFieldOnSchema(ksch: *const Schema, field_name: []const u8) bool {
    const ns = ksch.native.borrow();
    const fid = ns.fieldByName(field_name) orelse return false;
    if (fid >= ksch.user_fields) return false;
    return ns.field(fid).isLexical();
}

fn hasPositionsOnSchema(ksch: *const Schema, field_name: []const u8) bool {
    const ns = ksch.native.borrow();
    const fid = ns.fieldByName(field_name) orelse return false;
    if (fid >= ksch.user_fields) return false;
    return ns.field(fid).positions;
}

/// Returns `true` ONLY when every node in `query` is a validated pure-lexical node on `kind_schema`
/// (guaranteeing Phase-2 cannot reject the query for unknown/non-lexical fields, missing positions,
/// invalid terms, or invalid filters) AND global exact `term_stats` prove the match set is empty.
fn planGuaranteedEmpty(
    kind_schema: ?*const Schema,
    query: fragment.Query,
    term_queries: []const TermQuery,
    term_stats: []const corpus_mod.TermStat,
) bool {
    const ksch = kind_schema orelse return false;
    switch (query) {
        .term => |t| {
            if (!isLexicalFieldOnSchema(ksch, t.field) or !isValidLexicalTerm(t.value)) return false;
            return (lookupTermDf(term_queries, term_stats, t.field, t.value) orelse return false) == 0;
        },
        .plan => |p| {
            if (p.nodes.len == 0 or p.nodes.len > 64 or p.root >= p.nodes.len) return false;
            if (p.similarity.provider != null) return false;
            // Verify every node in the plan is a pure lexical combinator with valid lexical fields
            // so short-circuiting can never mask a Phase-2 validation error on any branch.
            var node_empty: [64]bool = @splat(false);
            for (p.nodes, 0..) |node, i| {
                switch (node) {
                    .match_none => node_empty[i] = true,
                    .term => |t| {
                        if (!isLexicalFieldOnSchema(ksch, t.field) or !isValidLexicalTerm(t.value)) return false;
                        node_empty[i] = (lookupTermDf(term_queries, term_stats, t.field, t.value) orelse 1) == 0;
                    },
                    .phrase => |ph| {
                        if (!isLexicalFieldOnSchema(ksch, ph.field)) return false;
                        if (ph.terms.len == 0 or ph.terms.len > 64) return false;
                        const needs_positions = !(ph.terms.len == 1 and ph.slop == 0 and ph.positions.len == 0);
                        if (needs_positions and !hasPositionsOnSchema(ksch, ph.field)) return false;
                        if (ph.positions.len != 0) {
                            if (ph.positions.len != ph.terms.len) return false;
                            for (1..ph.positions.len) |pi| {
                                if (ph.positions[pi] <= ph.positions[pi - 1]) return false;
                            }
                        }
                        var any_zero = false;
                        for (ph.terms) |tv| {
                            if (!isValidLexicalTerm(tv)) return false;
                            if ((lookupTermDf(term_queries, term_stats, ph.field, tv) orelse 1) == 0) {
                                any_zero = true;
                            }
                        }
                        node_empty[i] = any_zero;
                    },
                    .boost => |b| {
                        if (b.input >= i or !std.math.isFinite(b.factor) or b.factor < 0) return false;
                        node_empty[i] = node_empty[b.input];
                    },
                    .constant_score => |ref| {
                        if (ref >= i) return false;
                        node_empty[i] = node_empty[ref];
                    },
                    .boolean => |b| {
                        var empty = false;
                        for (b.must) |c| {
                            if (c >= i) return false;
                            if (node_empty[c]) empty = true;
                        }
                        for (b.filter) |c| {
                            if (c >= i) return false;
                            if (node_empty[c]) empty = true;
                        }
                        for (b.must_not) |c| {
                            if (c >= i) return false;
                        }
                        var live_should: usize = 0;
                        for (b.should) |c| {
                            if (c >= i) return false;
                            if (!node_empty[c]) live_should += 1;
                        }
                        if (b.minimum_should_match) |msm| {
                            if (msm > b.should.len) return false;
                        }
                        if (!empty and b.should.len != 0) {
                            const need: usize = if (b.minimum_should_match) |msm|
                                msm
                            else if (b.must.len == 0 and b.filter.len == 0)
                                1
                            else
                                0;
                            if (live_should < need) empty = true;
                        }
                        node_empty[i] = empty;
                    },
                    .disjunction_max => |d| {
                        if (d.inputs.len == 0 or !std.math.isFinite(d.tie_breaker) or d.tie_breaker < 0 or d.tie_breaker > 1) return false;
                        var all_empty = true;
                        for (d.inputs) |c| {
                            if (c >= i) return false;
                            if (!node_empty[c]) all_empty = false;
                        }
                        node_empty[i] = all_empty;
                    },
                    else => return false,
                }
            }
            return node_empty[p.root];
        },
        else => return false,
    }
}

/// Hydrate all hits in `hits` belonging to `kind` (`_source`, `highlight`, `explain`)
/// in at most 1 parallel RTT across owning local/remote shards, reusing already-pinned
/// `*Generation`s and global `KindCorpusEvidence` when supplied.
pub fn hydrateKindHitsWithEvidence(
    a: A,
    env: ExecutionEnv,
    kind: []const u8,
    read_ts: hlc.Timestamp,
    hits: []SearchHit,
    pinned_opt: ?[]const stats_mod.ShardGenSlot,
    evidence_opt: ?*const stats_mod.KindCorpusEvidence,
    term_queries: []const TermQuery,
    raw_query: logical.Query,
    raw_opts: InspectOptions,
    shared_work: *std.atomic.Value(usize),
) !void {
    if (!raw_opts.active() or hits.len == 0) return;
    if (env.defer_source_hydration and raw_opts.onlySource()) return;

    var strip_arena = std.heap.ArenaAllocator.init(a);
    defer strip_arena.deinit();
    const stripped = try rel_expand.stripRelationNodesForInspect(strip_arena.allocator(), raw_query);
    const query = stripped.query;
    var opts = raw_opts;
    if (stripped.stripped and opts.external_score_label == null) {
        opts.external_score_label = "relation+lexical score";
    }

    const ShardBucket = struct {
        shard_id: u64,
        hit_indices: std.ArrayList(usize) = .empty,
        targets: std.ArrayList(inspect_source.HydrateTarget) = .empty,
    };

    var buckets: std.ArrayList(ShardBucket) = .empty;
    defer {
        for (buckets.items) |*b| {
            b.hit_indices.deinit(a);
            b.targets.deinit(a);
        }
        buckets.deinit(a);
    }
    var bucket_map: std.AutoHashMapUnmanaged(u64, usize) = .empty;
    defer bucket_map.deinit(a);

    for (hits, 0..) |h, idx| {
        if (!std.mem.eql(u8, h.kind, kind)) continue;
        const digest = try ids.entityDigest(.{ .kind = h.kind, .key = h.key });
        const hash = std.mem.readInt(u64, digest[0..8], .big);
        const placement = env.meta.lookupShard(kind, hash) orelse return error.UnknownShard;
        const gop = try bucket_map.getOrPut(a, placement.shard_id);
        if (!gop.found_existing) {
            gop.value_ptr.* = buckets.items.len;
            try buckets.append(a, .{ .shard_id = placement.shard_id });
        }
        const b = &buckets.items[gop.value_ptr.*];
        try b.hit_indices.append(a, idx);
        try b.targets.append(a, .{ .key = h.key, .score = h.score });
    }
    if (buckets.items.len == 0) return;

    const LocalHydrate = struct {
        bucket_idx: usize,
        sh: ShardHandle,
        gen: *Generation,
        owned_gen: bool,
    };
    const RemoteHydrate = struct {
        bucket_idx: usize,
        shard_id: u64,
    };

    var locals: std.ArrayList(LocalHydrate) = .empty;
    defer {
        for (locals.items) |lh| if (lh.owned_gen) lh.gen.release();
        locals.deinit(a);
    }
    var remotes: std.ArrayList(RemoteHydrate) = .empty;
    defer remotes.deinit(a);

    for (buckets.items, 0..) |b, bi| {
        if (qt.findShardHandle(env.local_shards, b.shard_id)) |sh| {
            var reuse_gen: ?*Generation = null;
            if (pinned_opt) |pins| {
                for (pins) |p| {
                    if (p.shard_id == b.shard_id and p.gen != null) {
                        reuse_gen = p.gen;
                        break;
                    }
                }
            }
            if (reuse_gen) |g| {
                try locals.append(a, .{ .bucket_idx = bi, .sh = sh, .gen = g, .owned_gen = false });
            } else {
                const g = switch (try sh.acquireGenerationAt(read_ts)) {
                    .ready => |gen| gen,
                    .wait => return error.SnapshotNotReady,
                    .stale => return error.StaleSnapshot,
                };
                errdefer g.release();
                try locals.append(a, .{ .bucket_idx = bi, .sh = sh, .gen = g, .owned_gen = true });
            }
        } else {
            if (env.remote_rpc == null or env.remote_rpc.?.hydrate_hits == null) {
                return error.IncompleteCoverage;
            }
            try remotes.append(a, .{ .bucket_idx = bi, .shard_id = b.shard_id });
        }
    }

    const rem_budget = env.work_units -| shared_work.load(.monotonic);
    if (rem_budget == 0) return error.QueryTooComplex;

    // 1. Run local shard hydrations directly on the caller (`cpu_exec`) thread so
    //    `BodyStore` disk I/O and `BodyGate` condvar waits are NEVER submitted onto
    //    `work_exec.progress` (preserving `AGENTS.md §5` non-blocking progress).
    var local_results: std.ArrayList(inspect_source.HydrateResult) = .empty;
    defer {
        for (local_results.items) |*r| r.deinit();
        local_results.deinit(a);
    }
    try local_results.ensureTotalCapacity(a, locals.items.len);

    var remote_replies: std.ArrayList(qt.RemoteHydrateReply) = .empty;
    defer {
        for (remote_replies.items) |*rr| rr.deinit();
        remote_replies.deinit(a);
    }

    const active_ev = if (opts.needsLexicalCorpus()) evidence_opt else null;
    for (locals.items) |lh| {
        var c_fields: []Corpus.Field = &.{};
        defer if (c_fields.len != 0) a.free(c_fields);
        var c_terms: []Corpus.Term = &.{};
        defer if (c_terms.len != 0) a.free(c_terms);
        var corpus_opt: ?Corpus.Input = null;
        if (active_ev) |ev| {
            const sch = lh.gen.schema();
            const nf = sch.native.borrow().numFields();
            c_fields = try a.alloc(Corpus.Field, nf);
            for (0..nf) |fid| {
                const fs = if (fid < ev.field_stats.len) ev.field_stats[fid] else FieldStat{};
                c_fields[fid] = .{ .documents = fs.documents, .tokens = fs.tokens, .sum_doc_freq = fs.sum_doc_freq };
            }
            c_terms = try corpus_mod.buildCorpusTermsWithExtra(a, sch, term_queries, ev.term_stats, ev.extra_terms);
            corpus_opt = .{
                .binding = sch.native.fingerprint(),
                .live_documents = ev.total_docs,
                .fields = c_fields,
                .terms = c_terms,
                .rewrites = ev.rewrites,
            };
        }
        const hres = try inspect_source.hydrateShardHits(
            a,
            lh.gen,
            lh.sh.bodyReader(),
            .{
                .similarities = env.similarities,
                .query = query,
                .targets = buckets.items[lh.bucket_idx].targets.items,
                .source = opts.source,
                .highlight = opts.highlight,
                .explain = opts.explain,
                .inner_hits = opts.inner_hits,
                .external_score_label = opts.external_score_label,
                .work_units = rem_budget,
            },
            corpus_opt,
            env.cancelled,
        );
        local_results.appendAssumeCapacity(hres);
    }

    // 2. Dispatch all remote shard hydrations in 1 parallel RTT.
    if (remotes.items.len != 0) {
        const rpc = env.remote_rpc.?;
        if (env.cancelled) |c| if (c.load(.acquire)) return error.SearchCancelled;
        const send_corpus = opts.needsLexicalCorpus() and evidence_opt != null;
        const batch_fn = rpc.hydrate_hits orelse return error.IncompleteCoverage;
        const sids = try a.alloc(u64, remotes.items.len);
        defer a.free(sids);
        const reqs = try a.alloc(qt.RemoteHydrateReq, remotes.items.len);
        defer a.free(reqs);
        for (remotes.items, sids, reqs) |rh, *sid_dst, *req_dst| {
            sid_dst.* = rh.shard_id;
            req_dst.* = .{
                .query = query,
                .targets = buckets.items[rh.bucket_idx].targets.items,
                .source = opts.source,
                .highlight = opts.highlight,
                .explain = opts.explain,
                .inner_hits = opts.inner_hits,
                .external_score_label = opts.external_score_label,
                .has_corpus = send_corpus,
                .corpus_live_documents = if (send_corpus) evidence_opt.?.total_docs else 0,
                .corpus_fields = if (send_corpus) evidence_opt.?.field_stats else &.{},
                .corpus_terms = if (send_corpus) evidence_opt.?.full_term_queries else &.{},
                .corpus_term_stats = if (send_corpus) evidence_opt.?.full_term_stats else &.{},
                .corpus_rewrites = if (send_corpus) evidence_opt.?.rewrites else &.{},
                .work_units = rem_budget,
            };
        }
        const batch_reps = try batch_fn(rpc.context, a, sids, read_ts, reqs, env.cancelled);
        errdefer {
            for (batch_reps) |*rr| rr.deinit();
            a.free(batch_reps);
        }
        if (batch_reps.len != remotes.items.len) return error.RemoteRpcFailed;
        try remote_replies.ensureTotalCapacity(a, batch_reps.len);
        for (batch_reps) |rr| remote_replies.appendAssumeCapacity(rr);
        a.free(batch_reps);
    }

    // 3. Account consumed hydration work into `shared_work` and attach
    //    hydrated items onto the winning `hits`.
    for (locals.items, local_results.items) |lh, res| {
        var wu = res.work_used;
        try qt.chargeJoinWorkShared(env, shared_work, &wu);
        const b = &buckets.items[lh.bucket_idx];
        if (res.items.len != b.hit_indices.items.len) return error.InvalidSearchResult;
        for (b.hit_indices.items, res.items) |hidx, item| {
            try attachHydrateItem(a, &hits[hidx], item);
        }
    }
    for (remotes.items, remote_replies.items) |rh, rep| {
        var wu = rep.work_used;
        try qt.chargeJoinWorkShared(env, shared_work, &wu);
        const b = &buckets.items[rh.bucket_idx];
        if (rep.items.len != b.hit_indices.items.len) return error.InvalidSearchResult;
        for (b.hit_indices.items, rep.items) |hidx, item| {
            try attachHydrateItem(a, &hits[hidx], item);
        }
    }
}

/// Hydrate winning hits spanning one or more kinds (multi-kind search or frozen
/// window `next_page`). Gathers corpus statistics ONLY when `highlight` or `explain`
/// is requested, and ONLY for kinds that have at least one hit in `hits`.
pub fn hydrateHitsAcrossKinds(
    a: A,
    env: ExecutionEnv,
    read_ts: hlc.Timestamp,
    hits: []SearchHit,
    query: logical.Query,
    opts: InspectOptions,
) !void {
    if (!opts.active() or hits.len == 0) return;
    if (env.defer_source_hydration and opts.onlySource()) return;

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
        if (!opts.needsLexicalCorpus()) {
            try hydrateKindHitsWithEvidence(a, env, kind, read_ts, hits, null, null, &.{}, query, opts, &shared_work);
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
        var h_arena = std.heap.ArenaAllocator.init(a);
        defer h_arena.deinit();
        const ha = h_arena.allocator();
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
        var k_query = if (ksch) |s| try analyzed.lowerQuery(ha, s, query) else query;
        var k_terms: std.ArrayList(TermQuery) = .empty;
        defer k_terms.deinit(a);
        var k_exps: std.ArrayList(logical.Query) = .empty;
        var k_pat_refs: []analyzed.PositionsPatternRef = &.{};
        {
            var prep_scope = execution.Scope{ .cancelled = env.cancelled, .max_work = env.work_units, .local_only = true };
            prep_scope.enterWithParent(null);
            defer prep_scope.leave();
            k_terms = try corpus_mod.collectQueryTermNames(a, k_query);
            if (try corpus_mod.queryHasExpansion(a, k_query)) {
                try k_exps.append(ha, k_query);
            }
            k_pat_refs = try analyzed.collectPositionsPatterns(ha, k_query, &k_exps);
        }
        var wu = shared_work.load(.monotonic);
        var ev = try stats_mod.gatherKindCorpusStats(a, env, kind, read_ts, pinned, k_terms.items, &.{}, k_exps.items, &wu);
        defer ev.deinit();
        shared_work.store(wu, .monotonic);
        if (k_pat_refs.len != 0) {
            k_query = try analyzed.rewritePositionsPatterns(ha, ksch, k_query, k_pat_refs, ev.rewrites);
        }
        try hydrateKindHitsWithEvidence(a, env, kind, read_ts, hits, pinned, &ev, k_terms.items, k_query, opts, &shared_work);
    }
}

/// Hydrate one page slice of a frozen `candidate_window` cursor on `next_page`
/// using the cursor's exact snapshot `read_ts` and pinned local generations.
pub fn hydrateFrozenWindowPage(
    a: A,
    env: ExecutionEnv,
    read_ts: hlc.Timestamp,
    page_hits: []SearchHit,
    req: client_types.Search,
) !void {
    const is_promoted_vec = req.window == null and req.vector != null and !req.retrieve_ext.empty();
    if (req.window == null and !is_promoted_vec) return;
    const branches: []const search_window.Branch = if (req.window) |w| w.branches else &.{};
    const has_rerank = if (req.window) |w| w.rerank.len != 0 else false;
    const opts = InspectOptions{
        .source = req.source,
        .highlight = req.highlight,
        .explain = req.explain,
        .inner_hits = req.inner_hits,
        .external_score_label = if (has_rerank)
            "candidate_window fusion+rerank score"
        else if (req.retrieve_ext.rescore_stages.len != 0)
            "candidate_window rescore score"
        else
            "candidate_window fusion score",
    };
    if (!opts.active() or page_hits.len == 0) return;
    try win_exec.hydrateFrozenWindowHits(a, env, read_ts, page_hits, req.query, branches, opts);
}
