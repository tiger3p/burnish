//! Distributed HLC Multi-Hop `relations.Plan` DAG Evaluator and Cross-Shard
//! CSR / ForwardPack Relation Expander.
//!
//! Single Responsibility (`PROD-RELATIONS` + `ARCH-MULTIRAFT §4`):
//! - Evaluates finite logical `relations.Plan` DAGs (`all`, `exists`,
//!   `conjunction`, `disjunction`, `not`, multi-hop `where`, cyclic, `stage.query`,
//!   `.outgoing` via `DenseReverse` CSR & `.incoming` via `ForwardPack`).
//! - Preserves dangling targets and delete → recreate reconnection at exact `read_ts`.
//! - Strictly acyclic: depends on `hlc_query_types`, receiving `StageFilterFn`
//!   for `stage.query`/`stage.values` evaluation without importing `hlc_query`.
const std = @import("std");
const A = std.mem.Allocator;
const hlc = @import("../journal/hlc.zig");
const meta_state = @import("meta_state.zig");
const ids = @import("../source/identity.zig");
const key_dict = @import("../read/key_dict.zig");
const csr_mod = @import("../read/relations_csr.zig");
const sip_mod = @import("../query/sip_filter.zig");
const lookup = @import("../query/lookup.zig");
const analyzed = @import("../query/analyzed.zig");
const predicate = @import("../query/predicate.zig");
const corpus_mod = @import("hlc_query_corpus.zig");
const Core = @import("wimble_kernel").query.frame.api;
const frontier_mod = @import("../query/frontier.zig");
const slot_columns = @import("../query/slot_columns.zig");
const relation_plan = @import("../query/relation_plan.zig");
const execution = @import("wimble_kernel").runtime.execution;
const Generation = @import("../read/generation.zig").Generation;
const executor = @import("../../runtime/executor.zig");
const logical = @import("../../protocol/search/query.zig");
const rels = @import("../../protocol/search/relations.zig");
const search_values = @import("../../protocol/search/values.zig");
const qt = @import("hlc_query_types.zig");

const KeySet = qt.KeySet;
const ExecutionEnv = qt.ExecutionEnv;
const ShardHandle = qt.ShardHandle;

/// Callback invoked when a relation `Stage` specifies `stage.query` or `stage.values`
/// on `stage.target_kind` (keeps `hlc_query_relations` 100% acyclic with `hlc_query`).
pub const StageFilterFn = *const fn (
    a: A,
    env: ExecutionEnv,
    kind: []const u8,
    read_ts: hlc.Timestamp,
    query: logical.Query,
    analytics: search_values.Plan,
    allowed_keys: ?*const KeySet,
) anyerror!qt.SearchOutput;

/// Upper bound on candidate set cardinality for building a Binary Fuse8 / BlockedBloom SIP filter
/// (~1.1 MiB wire cap at ~9 bits/key).
const max_sip_keys: usize = 1_000_000;

/// Borrowed Sideways Information Passing (SIP) filter pushed top-down across
/// conjunctions, root predicates, and cross-shard relation RPCs.
pub const SipView = struct {
    filter: *const sip_mod.SipFilter,
    wire: ?[]const u8 = null,
    id: u64 = 0,
};

const OwnedSip = struct {
    filter: sip_mod.SipFilter = .empty,
    wire: ?[]u8 = null,

    fn buildFromKeySet(a: A, kind: []const u8, set: *const KeySet, need_wire: bool) !?OwnedSip {
        const n = set.count();
        if (n == 0 or n > max_sip_keys) return null;
        const stids = try a.alloc(u64, n);
        defer a.free(stids);
        var i: usize = 0;
        var it = set.keyIterator();
        while (it.next()) |k| {
            stids[i] = key_dict.stableKeyId(kind, k.*);
            i += 1;
        }
        var filter = try sip_mod.SipFilter.build(a, stids);
        errdefer filter.deinit(a);
        const wire = if (need_wire) try filter.serializeAlloc(a) else null;
        return .{ .filter = filter, .wire = wire };
    }

    fn buildFromStableIds(a: A, ids_slice: []const u64, need_wire: bool) !?OwnedSip {
        if (ids_slice.len == 0 or ids_slice.len > max_sip_keys) return null;
        var filter = try sip_mod.SipFilter.build(a, ids_slice);
        errdefer filter.deinit(a);
        const wire = if (need_wire) try filter.serializeAlloc(a) else null;
        return .{ .filter = filter, .wire = wire };
    }

    fn viewWithId(self: *const OwnedSip, id: u64) SipView {
        return .{ .filter = &self.filter, .wire = self.wire, .id = id };
    }

    fn deinit(self: *OwnedSip, a: A) void {
        if (self.wire) |w| a.free(w);
        self.filter.deinit(a);
        self.* = .{};
    }
};

const ShardRangeEntry = struct {
    shard_id: u64,
    range: csr_mod.PartitionRange,
};

fn collectShardRangesForKind(a: A, meta: *const meta_state.MetaState, kind: []const u8) ![]ShardRangeEntry {
    var sids = try qt.collectShardIdsForKinds(a, meta, &.{kind});
    defer sids.deinit(a);
    const out = try a.alloc(ShardRangeEntry, sids.items.len);
    for (sids.items, out) |sid, *dst| {
        const p = meta.placements.get(sid) orelse return error.IncompleteCoverage;
        dst.* = .{ .shard_id = sid, .range = .{ .first = p.range_first, .last = p.range_last } };
    }
    std.mem.sort(ShardRangeEntry, out, {}, struct {
        fn less(_: void, x: ShardRangeEntry, y: ShardRangeEntry) bool {
            return x.shard_id < y.shard_id;
        }
    }.less);
    return out;
}

const PartitionedStableIdSet = struct {
    arena: std.heap.ArenaAllocator,
    shards: []const ShardRangeEntry = &.{},
    /// `buckets[i]` holds strictly ascending deduplicated `StableKeyId(u64)`s for `shards[i]`.
    buckets: [][]u64 = &.{},
    total_count: usize = 0,

    fn init(a: A) PartitionedStableIdSet {
        return .{ .arena = std.heap.ArenaAllocator.init(a) };
    }

    fn deinit(self: *PartitionedStableIdSet) void {
        self.arena.deinit();
        self.* = undefined;
    }

    fn flattenIds(self: *const PartitionedStableIdSet, a: A) ![]u64 {
        const out = try a.alloc(u64, self.total_count);
        var pos: usize = 0;
        for (self.buckets) |b| {
            @memcpy(out[pos..][0..b.len], b);
            pos += b.len;
        }
        return out;
    }
};

const TargetInput = union(enum) {
    none,
    keys: *const KeySet,
    stable_ids: *const PartitionedStableIdSet,
};

fn sortAndDedupU64(slice: []u64) []u64 {
    if (slice.len <= 1) return slice;
    std.mem.sort(u64, slice, {}, std.sort.asc(u64));
    var w: usize = 1;
    for (slice[1..]) |v| {
        if (v != slice[w - 1]) {
            slice[w] = v;
            w += 1;
        }
    }
    return slice[0..w];
}

fn canUseStableIdPath(env: ExecutionEnv) bool {
    if (env.remote_rpc) |rpc| return rpc.expand_relation_stable_ids != null;
    return true;
}

const MemoKey = struct {
    cond_idx: u32,
    sip_id: u64,
    kind: []const u8,
};

const MemoKeyCtx = struct {
    pub fn hash(_: @This(), k: MemoKey) u64 {
        var h = std.hash.Wyhash.init(0x9e3779b97f4a7c15);
        h.update(std.mem.asBytes(&k.cond_idx));
        h.update(std.mem.asBytes(&k.sip_id));
        h.update(k.kind);
        return h.final();
    }
    pub fn eql(_: @This(), x: MemoKey, y: MemoKey) bool {
        return x.cond_idx == y.cond_idx and x.sip_id == y.sip_id and std.mem.eql(u8, x.kind, y.kind);
    }
};

/// Request-scoped DAG evaluation context:
/// - Precomputes `can_stable`, `rank`, and `ref_count` bottom-up in O(|conditions|).
/// - Memoizes shared DAG nodes (bounding every node to <= 2 evaluations even on
///   adversarial 32-stage diamond DAGs while keeping zero cache overhead for trees).
/// - Tracks a single shared atomic `work_used` ceiling across all local & remote ops.
const EvalContext = struct {
    a: A,
    env: ExecutionEnv,
    plan: rels.Plan,
    can_stable: []bool,
    rank: []u8,
    ref_count: []u32,
    visited_with_sip: []bool,
    stable_visited_with_sip: []bool,
    next_sip_id_val: u64 = 2,
    work_used: *std.atomic.Value(usize),
    key_cache: std.HashMapUnmanaged(MemoKey, KeySet, MemoKeyCtx, 80) = .empty,
    stable_cache: std.HashMapUnmanaged(MemoKey, PartitionedStableIdSet, MemoKeyCtx, 80) = .empty,

    fn init(a: A, env: ExecutionEnv, plan: rels.Plan, shared_work: *std.atomic.Value(usize)) !EvalContext {
        const n = plan.conditions.len;
        const can_stable = try a.alloc(bool, n);
        errdefer a.free(can_stable);
        const rank = try a.alloc(u8, n);
        errdefer a.free(rank);
        const ref_count = try a.alloc(u32, n);
        errdefer a.free(ref_count);
        @memset(ref_count, 0);
        const visited_with_sip = try a.alloc(bool, n);
        errdefer a.free(visited_with_sip);
        @memset(visited_with_sip, false);
        const stable_visited_with_sip = try a.alloc(bool, n);
        errdefer a.free(stable_visited_with_sip);
        @memset(stable_visited_with_sip, false);

        // `plan.conditions` is a strict backward-reference DAG (child index < i).
        for (plan.conditions, 0..) |cond, i| {
            switch (cond) {
                .exists => |ex| {
                    const st = plan.stages[ex.stage];
                    can_stable[i] = st.direction == .outgoing;
                    if (ex.where) |w| {
                        std.debug.assert(w < i);
                        ref_count[w] +|= 1;
                        if (st.query != null or !st.values.empty()) {
                            rank[i] = 0;
                        } else {
                            rank[i] = if (rank[w] == 0) 1 else 2;
                        }
                    } else {
                        rank[i] = if (st.query != null or !st.values.empty()) 0 else 2;
                    }
                },
                .conjunction => |pair| {
                    std.debug.assert(pair.left < i and pair.right < i);
                    ref_count[pair.left] +|= 1;
                    ref_count[pair.right] +|= 1;
                    can_stable[i] = can_stable[pair.left] and can_stable[pair.right];
                    rank[i] = @min(rank[pair.left], rank[pair.right]);
                },
                .disjunction => |pair| {
                    std.debug.assert(pair.left < i and pair.right < i);
                    ref_count[pair.left] +|= 1;
                    ref_count[pair.right] +|= 1;
                    can_stable[i] = can_stable[pair.left] and can_stable[pair.right];
                    rank[i] = 3;
                },
                .not => |child| {
                    std.debug.assert(child < i);
                    ref_count[child] +|= 1;
                    can_stable[i] = false;
                    rank[i] = 4;
                },
                .all => {
                    can_stable[i] = false;
                    rank[i] = 5;
                },
            }
        }
        if (plan.root) |r| {
            if (r < n) ref_count[r] +|= 1;
        }

        return .{
            .a = a,
            .env = env,
            .plan = plan,
            .can_stable = can_stable,
            .rank = rank,
            .ref_count = ref_count,
            .visited_with_sip = visited_with_sip,
            .stable_visited_with_sip = stable_visited_with_sip,
            .work_used = shared_work,
        };
    }

    fn deinit(self: *EvalContext) void {
        var kit = self.key_cache.valueIterator();
        while (kit.next()) |ks| ks.deinit();
        self.key_cache.deinit(self.a);
        var sit = self.stable_cache.valueIterator();
        while (sit.next()) |ss| ss.deinit();
        self.stable_cache.deinit(self.a);
        self.a.free(self.stable_visited_with_sip);
        self.a.free(self.visited_with_sip);
        self.a.free(self.ref_count);
        self.a.free(self.rank);
        self.a.free(self.can_stable);
        self.* = undefined;
    }

    fn nextSipId(self: *EvalContext) u64 {
        const id = self.next_sip_id_val;
        self.next_sip_id_val += 1;
        return id;
    }

    fn remainingWork(self: *const EvalContext) !usize {
        if (self.env.cancelled) |c| if (c.load(.acquire)) return error.SearchCancelled;
        const cur = self.work_used.load(.monotonic);
        if (cur >= self.env.work_units) return error.QueryTooComplex;
        return self.env.work_units - cur;
    }

    fn charge(self: *EvalContext, units: usize) !void {
        var delta = units;
        try qt.chargeJoinWorkShared(self.env, self.work_used, &delta);
    }

    fn cloneKeySetFiltered(self: *EvalContext, src: *const KeySet, scope_kind: []const u8, sip: ?*const SipView) !KeySet {
        try self.charge(1 + src.count());
        var out = KeySet.init(self.a);
        errdefer out.deinit();
        if (sip == null) try out.ensureUnusedCapacity(src.count());
        var it = src.keyIterator();
        while (it.next()) |k| {
            if (sip) |s| if (!s.filter.contains(key_dict.stableKeyId(scope_kind, k.*))) continue;
            if (sip != null) try out.ensureUnusedCapacity(1);
            try out.putDupedAssumeCapacity(k.*);
        }
        return out;
    }

    fn cloneStableSetFiltered(self: *EvalContext, src: *const PartitionedStableIdSet, sip: ?*const SipView) !PartitionedStableIdSet {
        try self.charge(1 + src.total_count);
        var out = PartitionedStableIdSet.init(self.a);
        errdefer out.deinit();
        const oa = out.arena.allocator();
        out.shards = try oa.dupe(ShardRangeEntry, src.shards);
        const buckets = try oa.alloc([]u64, src.buckets.len);
        var total: usize = 0;
        for (src.buckets, buckets) |sb, *dst| {
            if (sb.len == 0) {
                dst.* = &.{};
                continue;
            }
            if (sip) |s| {
                var list: std.ArrayList(u64) = .empty;
                for (sb) |id| {
                    if (s.filter.contains(id)) try list.append(oa, id);
                }
                dst.* = list.items;
            } else {
                dst.* = try oa.dupe(u64, sb);
            }
            total += dst.len;
        }
        out.buckets = buckets;
        out.total_count = total;
        return out;
    }
};

fn flattenConjunction(
    a: A,
    plan: rels.Plan,
    root_cond: u32,
    cond_idx: u32,
    ref_count: []const u32,
    seen: []bool,
    out: *std.ArrayList(u32),
) !void {
    if (seen[cond_idx]) return;
    seen[cond_idx] = true;
    // Stop flattening at shared `.conjunction` DAG nodes (`ref_count > 1`) so
    // `evalCondition` memoizes the shared conjunction instead of re-evaluating
    // its uncached children exponentially across diamond paths.
    if (cond_idx != root_cond and ref_count[cond_idx] > 1) {
        try out.append(a, cond_idx);
        return;
    }
    switch (plan.conditions[cond_idx]) {
        .conjunction => |pair| {
            try flattenConjunction(a, plan, root_cond, pair.left, ref_count, seen, out);
            try flattenConjunction(a, plan, root_cond, pair.right, ref_count, seen, out);
        },
        else => try out.append(a, cond_idx),
    }
}

pub const RelationsPlanResult = struct {
    keys: KeySet,
    work_used: usize,
};

/// Evaluate a full finite logical `relations.Plan` DAG (`all`, `exists`,
/// `conjunction`, `disjunction`, `not`, multi-hop `where`, cyclic, `stage.query`,
/// `outgoing` & `incoming`) across all target shards at exact HLC `read_ts`.
pub fn evaluateRelationsPlan(
    a: A,
    env: ExecutionEnv,
    raw_plan: rels.Plan,
    root_kind: []const u8,
    read_ts: hlc.Timestamp,
    stage_filter: StageFilterFn,
) !KeySet {
    return evaluateRelationsPlanWithSip(a, env, raw_plan, root_kind, read_ts, null, stage_filter);
}

pub fn evaluateRelationsPlanWithSip(
    a: A,
    env: ExecutionEnv,
    raw_plan: rels.Plan,
    root_kind: []const u8,
    read_ts: hlc.Timestamp,
    root_sip: ?*const SipView,
    stage_filter: StageFilterFn,
) !KeySet {
    var shared_work = std.atomic.Value(usize).init(0);
    return evaluateRelationsPlanShared(a, env, raw_plan, root_kind, read_ts, root_sip, stage_filter, &shared_work);
}

pub fn evaluateRelationsPlanWithWork(
    a: A,
    env: ExecutionEnv,
    raw_plan: rels.Plan,
    root_kind: []const u8,
    read_ts: hlc.Timestamp,
    root_sip: ?*const SipView,
    stage_filter: StageFilterFn,
) !RelationsPlanResult {
    var shared_work = std.atomic.Value(usize).init(0);
    const keys = try evaluateRelationsPlanShared(a, env, raw_plan, root_kind, read_ts, root_sip, stage_filter, &shared_work);
    return .{ .keys = keys, .work_used = shared_work.load(.monotonic) };
}

fn evaluateRelationsPlanShared(
    a: A,
    env: ExecutionEnv,
    raw_plan: rels.Plan,
    root_kind: []const u8,
    read_ts: hlc.Timestamp,
    root_sip: ?*const SipView,
    stage_filter: StageFilterFn,
    shared_work: *std.atomic.Value(usize),
) !KeySet {
    if (env.work_units == 0) return error.InvalidQueryBudget;
    if (raw_plan.root == null) {
        return collectAllLiveKeysForKindShared(a, env, root_kind, read_ts, root_sip, shared_work);
    }
    const norm = try relation_plan.normalize(a, a, raw_plan);
    defer a.free(norm.conditions);
    defer a.free(norm.slots);
    const norm_root = norm.root orelse return collectAllLiveKeysForKindShared(a, env, root_kind, read_ts, root_sip, shared_work);
    var ctx = try EvalContext.init(a, env, norm, shared_work);
    defer ctx.deinit();
    return evalCondition(&ctx, norm_root, root_kind, read_ts, root_sip, stage_filter);
}

fn evalExistsTargets(
    ctx: *EvalContext,
    ex: @FieldType(rels.Condition, "exists"),
    read_ts: hlc.Timestamp,
    stage_filter: StageFilterFn,
) anyerror!?KeySet {
    const a = ctx.a;
    const stage = ctx.plan.stages[ex.stage];

    // Fast anti-join / positive-first order (`ZS-453`): when `stage.query`/`stage.values` is
    // paired with `ex.where = .not(child)` or `.all`, evaluate `stage.query` FIRST so `.not`
    // pushes a compact SIP into `child` and subtracts directly without `collectAllLiveKeysForKindShared`!
    if ((stage.query != null or !stage.values.empty()) and ex.where != null) {
        const w_cond = ctx.plan.conditions[ex.where.?];
        if (w_cond == .not or w_cond == .all) {
            const sq: logical.Query = if (stage.query) |qp| .{ .plan = qp } else .match_all;
            var sub_env = ctx.env;
            sub_env.work_units = try ctx.remainingWork();
            var res = try stage_filter(a, sub_env, stage.target_kind, read_ts, sq, stage.values, null);
            defer res.deinit();
            try ctx.charge(1 + res.hits.len);
            var filtered = KeySet.init(a);
            errdefer filtered.deinit();
            try filtered.ensureUnusedCapacity(res.hits.len);
            for (res.hits) |h| {
                try filtered.putDupedAssumeCapacity(h.key);
            }
            if (filtered.count() == 0 or w_cond == .all) return filtered;
            var owned_sip = try OwnedSip.buildFromKeySet(a, stage.target_kind, &filtered, ctx.env.remote_rpc != null);
            defer if (owned_sip) |*s| s.deinit(a);
            const sv: ?SipView = if (owned_sip) |*s| s.viewWithId(ctx.nextSipId()) else null;
            var excluded = try evalCondition(ctx, w_cond.not, stage.target_kind, read_ts, if (sv) |*v| v else null, stage_filter);
            defer excluded.deinit();
            var it = excluded.keyIterator();
            while (it.next()) |k| {
                _ = filtered.map.remove(k.*);
            }
            return filtered;
        }
    }

    // 1. Evaluate nested `where` condition on `stage.target_kind` (if any).
    var where_keys: ?KeySet = null;
    defer if (where_keys) |*ws| ws.deinit();
    if (ex.where) |w_idx| {
        where_keys = try evalCondition(ctx, w_idx, stage.target_kind, read_ts, null, stage_filter);
        if (where_keys.?.count() == 0) {
            const empty_set = KeySet.init(a);
            return empty_set;
        }
    }

    // 2. Apply `stage.query` / `stage.values` filter on `stage.target_kind` (if any).
    if (stage.query != null or !stage.values.empty()) {
        const sq: logical.Query = if (stage.query) |qp| .{ .plan = qp } else .match_all;
        var sub_env = ctx.env;
        sub_env.work_units = try ctx.remainingWork();
        var res = try stage_filter(
            a,
            sub_env,
            stage.target_kind,
            read_ts,
            sq,
            stage.values,
            if (where_keys) |*ws| ws else null,
        );
        defer res.deinit();
        try ctx.charge(1 + res.hits.len);
        var filtered = KeySet.init(a);
        errdefer filtered.deinit();
        try filtered.ensureUnusedCapacity(res.hits.len);
        for (res.hits) |h| {
            try filtered.putDupedAssumeCapacity(h.key);
        }
        return filtered;
    } else if (where_keys) |ws| {
        where_keys = null; // transfer ownership
        return ws;
    }
    return null;
}

fn findTargetShardId(_: A, meta: *const meta_state.MetaState, kind: []const u8, key: []const u8) !?u64 {
    return qt.findShardIdForEntity(meta, kind, key);
}

fn evalConjunction(
    ctx: *EvalContext,
    cond_idx: u32,
    scope_kind: []const u8,
    read_ts: hlc.Timestamp,
    parent_sip: ?*const SipView,
    stage_filter: StageFilterFn,
) anyerror!KeySet {
    const a = ctx.a;
    const env = ctx.env;
    const plan = ctx.plan;
    var terms: std.ArrayList(u32) = .empty;
    defer terms.deinit(a);
    const seen = try a.alloc(bool, plan.conditions.len);
    defer a.free(seen);
    @memset(seen, false);
    try flattenConjunction(a, plan, cond_idx, cond_idx, ctx.ref_count, seen, &terms);

    std.mem.sort(u32, terms.items, ctx.rank, struct {
        fn less(ranks: []const u8, x: u32, y: u32) bool {
            return ranks[x] < ranks[y];
        }
    }.less);

    const consumed = try a.alloc(bool, terms.items.len);
    defer a.free(consumed);
    @memset(consumed, false);

    var acc: ?KeySet = null;
    errdefer if (acc) |*ks| ks.deinit();

    // WCOJ Leapfrog fast path: when >= 2 selective `.outgoing` `.exists` clauses
    // share the same `(field, target_kind)` and resolve to singleton targets on the
    // same local shard, intersect their sorted CSR adjacency lists directly via
    // `DenseReverse.intersectTargetSourcesWithSip` (zero intermediate hash tables).
    const first_term = terms.items[0];
    if (plan.conditions[first_term] == .exists) blk_wcoj: {
        const ex0 = plan.conditions[first_term].exists;
        const st0 = plan.stages[ex0.stage];
        if (st0.direction != .outgoing) break :blk_wcoj;
        if (st0.query == null and st0.values.empty() and ex0.where == null) break :blk_wcoj;

        var cluster_indices: std.ArrayList(usize) = .empty;
        defer cluster_indices.deinit(a);
        for (terms.items, 0..) |t_idx, ti| {
            if (plan.conditions[t_idx] != .exists) continue;
            const ex = plan.conditions[t_idx].exists;
            const st = plan.stages[ex.stage];
            if (st.direction != .outgoing) continue;
            if (st.query == null and st.values.empty() and ex.where == null) continue;
            if (!std.mem.eql(u8, st.field, st0.field) or !std.mem.eql(u8, st.target_kind, st0.target_kind)) continue;
            try cluster_indices.append(a, ti);
        }
        if (cluster_indices.items.len < 2) break :blk_wcoj;

        const ClusterItem = struct {
            term_pos: usize,
            stage: rels.Stage,
            targets: ?KeySet = null,
            singleton_shard: ?u64 = null,
            singleton_key: ?[]const u8 = null,
        };
        const items = try a.alloc(ClusterItem, cluster_indices.items.len);
        for (cluster_indices.items, items) |ti, *it| {
            const ex = plan.conditions[terms.items[ti]].exists;
            it.* = .{ .term_pos = ti, .stage = plan.stages[ex.stage] };
        }
        defer {
            for (items) |*it| if (it.targets) |*ts| ts.deinit();
            a.free(items);
        }

        // Evaluate target sets for the cluster (short-circuit immediately on empty).
        for (items) |*it| {
            const ex = plan.conditions[terms.items[it.term_pos]].exists;
            const t_opt = try evalExistsTargets(ctx, ex, read_ts, stage_filter);
            if (t_opt) |ts| {
                it.targets = ts;
                if (it.targets.?.count() == 0) return KeySet.init(a);
                if (it.targets.?.count() == 1) {
                    var kit = it.targets.?.keyIterator();
                    const only_key = kit.next().?.*;
                    it.singleton_key = only_key;
                    it.singleton_shard = try findTargetShardId(a, env.meta, st0.target_kind, only_key);
                }
            }
        }

        // Find any local shard hosting >= 2 required singleton targets for Leapfrog WCOJ.
        var wcoj_shard: ?u64 = null;
        var wcoj_count: usize = 0;
        for (items) |it| {
            const sid = it.singleton_shard orelse continue;
            if (qt.findShardHandle(env.local_shards, sid) == null) continue;
            var cnt: usize = 0;
            for (items) |other| {
                if (other.singleton_shard != null and other.singleton_shard.? == sid) cnt += 1;
            }
            if (cnt >= 2 and cnt > wcoj_count) {
                wcoj_count = cnt;
                wcoj_shard = sid;
            }
        }

        if (wcoj_shard) |sid| {
            if (qt.findShardHandle(env.local_shards, sid)) |sh| {
                var req_targets: std.ArrayList([]const u8) = .empty;
                defer req_targets.deinit(a);
                for (items) |it| {
                    if (it.singleton_shard != null and it.singleton_shard.? == sid) {
                        try req_targets.append(a, it.singleton_key.?);
                    }
                }
                const gen = switch (try sh.acquireGenerationAt(read_ts)) {
                    .ready => |g| g,
                    .wait => return error.SnapshotNotReady,
                    .stale => return error.StaleSnapshot,
                };
                defer gen.release();

                var scratch = std.heap.ArenaAllocator.init(a);
                defer scratch.deinit();
                const rem = try ctx.remainingWork();
                var scope = execution.Scope{ .cancelled = env.cancelled, .max_work = rem, .local_only = true };
                scope.enterWithParent(null);
                defer scope.leave();

                const sip_ptr: ?*const sip_mod.SipFilter = if (parent_sip) |s| s.filter else null;
                const wcoj_opt = try gen.tryIntersectLiveIncomingSourcesAt(
                    st0.field,
                    scope_kind,
                    req_targets.items,
                    sip_ptr,
                    hlc.physicalMs(read_ts),
                    scratch.allocator(),
                    scratch.allocator(),
                );
                try ctx.charge(@max(@as(usize, 1), scope.work.load(.monotonic)));
                if (wcoj_opt) |wcoj_keys| {
                    var res_set = KeySet.init(a);
                    errdefer res_set.deinit();
                    try res_set.ensureUnusedCapacity(wcoj_keys.len);
                    for (wcoj_keys) |k| try res_set.putDupedAssumeCapacity(k);
                    for (items) |it| {
                        if (it.singleton_shard != null and it.singleton_shard.? == sid) {
                            consumed[it.term_pos] = true;
                        }
                    }
                    acc = res_set;
                    if (acc.?.count() == 0) {
                        const empty = acc.?;
                        acc = null;
                        return empty;
                    }
                }
            }
        }

        // Expand any remaining unconsumed cluster items ordered by ascending target cardinality
        // (reusing their already-computed `targets`, zero wasted re-evaluation!).
        const order = try a.alloc(usize, items.len);
        defer a.free(order);
        for (order, 0..) |*slot, i| slot.* = i;
        std.mem.sort(usize, order, items, struct {
            fn less(arr: []const ClusterItem, x: usize, y: usize) bool {
                const cx = if (arr[x].targets) |*ts| ts.count() else std.math.maxInt(usize);
                const cy = if (arr[y].targets) |*ts| ts.count() else std.math.maxInt(usize);
                return cx < cy;
            }
        }.less);

        for (order) |ii| {
            const it = &items[ii];
            if (consumed[it.term_pos]) continue;
            consumed[it.term_pos] = true;
            const targ: TargetInput = if (it.targets) |*ts| .{ .keys = ts } else .none;
            if (acc == null) {
                acc = try expandStageToParents(ctx, it.stage, scope_kind, targ, read_ts, parent_sip);
                if (acc.?.count() == 0) {
                    const empty = acc.?;
                    acc = null;
                    return empty;
                }
            } else {
                var owned_sip = try OwnedSip.buildFromKeySet(a, scope_kind, &acc.?, env.remote_rpc != null);
                defer if (owned_sip) |*s| s.deinit(a);
                const sv: ?SipView = if (owned_sip) |*s| s.viewWithId(ctx.nextSipId()) else null;
                var rhs = try expandStageToParents(ctx, it.stage, scope_kind, targ, read_ts, if (sv) |*v| v else parent_sip);
                defer rhs.deinit();
                const merged = try intersectKeySetsConst(a, &acc.?, &rhs);
                acc.?.deinit();
                acc = merged;
                if (acc.?.count() == 0) {
                    const empty = acc.?;
                    acc = null;
                    return empty;
                }
            }
        }
    }

    // Evaluate all remaining unconsumed conjuncts with top-down SIP pushdown.
    for (terms.items, 0..) |t_idx, ti| {
        if (consumed[ti]) continue;
        if (acc == null) {
            acc = try evalCondition(ctx, t_idx, scope_kind, read_ts, parent_sip, stage_filter);
            if (acc.?.count() == 0) {
                const empty = acc.?;
                acc = null;
                return empty;
            }
        } else {
            var owned_sip = try OwnedSip.buildFromKeySet(a, scope_kind, &acc.?, env.remote_rpc != null);
            defer if (owned_sip) |*s| s.deinit(a);
            const sv: ?SipView = if (owned_sip) |*s| s.viewWithId(ctx.nextSipId()) else null;
            if (plan.conditions[t_idx] == .not) {
                var excluded = try evalCondition(ctx, plan.conditions[t_idx].not, scope_kind, read_ts, if (sv) |*v| v else parent_sip, stage_filter);
                defer excluded.deinit();
                var it = excluded.keyIterator();
                while (it.next()) |k| {
                    _ = acc.?.map.remove(k.*);
                }
                if (acc.?.count() == 0) {
                    const empty = acc.?;
                    acc = null;
                    return empty;
                }
                continue;
            }
            var rhs = try evalCondition(ctx, t_idx, scope_kind, read_ts, if (sv) |*v| v else parent_sip, stage_filter);
            defer rhs.deinit();
            const merged = try intersectKeySetsConst(a, &acc.?, &rhs);
            acc.?.deinit();
            acc = merged;
            if (acc.?.count() == 0) {
                const empty = acc.?;
                acc = null;
                return empty;
            }
        }
    }

    const out = acc orelse KeySet.init(a);
    acc = null;
    return out;
}

fn evalCondition(
    ctx: *EvalContext,
    cond_idx: u32,
    scope_kind: []const u8,
    read_ts: hlc.Timestamp,
    parent_sip: ?*const SipView,
    stage_filter: StageFilterFn,
) anyerror!KeySet {
    try ctx.charge(1);
    const sip_id: u64 = if (parent_sip) |s| (if (s.id != 0) s.id else 1) else 0;
    const shared_node = ctx.ref_count[cond_idx] > 1;
    if (shared_node) {
        if (ctx.key_cache.getPtr(.{ .cond_idx = cond_idx, .sip_id = 0, .kind = scope_kind })) |cached| {
            return ctx.cloneKeySetFiltered(cached, scope_kind, parent_sip);
        }
        if (sip_id != 0) {
            if (ctx.key_cache.getPtr(.{ .cond_idx = cond_idx, .sip_id = sip_id, .kind = scope_kind })) |cached| {
                return ctx.cloneKeySetFiltered(cached, scope_kind, null);
            }
        }
    }

    // Bound every shared DAG node to at most 2 evaluations total across the entire
    // query (1st visit with SIP, 2nd visit promoted to un-SIP'd canonical cache entry).
    const promote_unfiltered = sip_id != 0 and shared_node and ctx.visited_with_sip[cond_idx];
    if (sip_id != 0 and shared_node) ctx.visited_with_sip[cond_idx] = true;
    const eval_sip: ?*const SipView = if (promote_unfiltered) null else parent_sip;

    var res = try evalConditionUncached(ctx, cond_idx, scope_kind, read_ts, eval_sip, stage_filter);
    errdefer res.deinit();

    if (shared_node) {
        const store_sip_id: u64 = if (eval_sip == null) 0 else sip_id;
        const mkey = MemoKey{ .cond_idx = cond_idx, .sip_id = store_sip_id, .kind = scope_kind };
        if (!ctx.key_cache.contains(mkey)) {
            var copy = try ctx.cloneKeySetFiltered(&res, scope_kind, null);
            errdefer copy.deinit();
            try ctx.key_cache.put(ctx.a, mkey, copy);
        }
    }
    if (promote_unfiltered) {
        const filtered = try ctx.cloneKeySetFiltered(&res, scope_kind, parent_sip);
        res.deinit();
        return filtered;
    }
    return res;
}

fn evalConditionUncached(
    ctx: *EvalContext,
    cond_idx: u32,
    scope_kind: []const u8,
    read_ts: hlc.Timestamp,
    parent_sip: ?*const SipView,
    stage_filter: StageFilterFn,
) anyerror!KeySet {
    const a = ctx.a;
    const env = ctx.env;
    const plan = ctx.plan;
    switch (plan.conditions[cond_idx]) {
        .all => return collectAllLiveKeysForKindShared(a, env, scope_kind, read_ts, parent_sip, ctx.work_used),
        .not => |child_idx| {
            var all = try collectAllLiveKeysForKindShared(a, env, scope_kind, read_ts, parent_sip, ctx.work_used);
            errdefer all.deinit();
            if (all.count() == 0) return all;
            var sub = try evalCondition(ctx, child_idx, scope_kind, read_ts, parent_sip, stage_filter);
            defer sub.deinit();
            var it = sub.keyIterator();
            while (it.next()) |k| {
                _ = all.map.remove(k.*);
            }
            return all;
        },
        .conjunction => return evalConjunction(ctx, cond_idx, scope_kind, read_ts, parent_sip, stage_filter),
        .disjunction => |pair| {
            var left = try evalCondition(ctx, pair.left, scope_kind, read_ts, parent_sip, stage_filter);
            errdefer left.deinit();
            var right = try evalCondition(ctx, pair.right, scope_kind, read_ts, parent_sip, stage_filter);
            defer right.deinit();
            try left.ensureUnusedCapacity(right.count());
            var it = right.keyIterator();
            while (it.next()) |k| {
                try left.putDupedAssumeCapacity(k.*);
            }
            return left;
        },
        .exists => |ex| {
            const stage = plan.stages[ex.stage];

            // Zero-string `StableKeyId(u64)` multi-hop CSR pipeline:
            // When this outer hop is `.outgoing` with no `stage.query`/`stage.values`
            // and its nested `where` can run in `StableKeyId(u64)` space, avoid all
            // intermediate FSST key decodes, string allocations, and SHA-256 routing!
            if (stage.direction == .outgoing and
                stage.query == null and
                stage.values.empty() and
                ex.where != null and
                canUseStableIdPath(env) and
                ctx.can_stable[ex.where.?])
            {
                var target_ids = try evalConditionStableIds(ctx, ex.where.?, stage.target_kind, read_ts, null, stage_filter);
                defer target_ids.deinit();
                if (target_ids.total_count == 0) return KeySet.init(a);
                return expandStageToParents(ctx, stage, scope_kind, .{ .stable_ids = &target_ids }, read_ts, parent_sip);
            }

            // Zero-string `StableKeyId(u64)` direct stage query + CSR pipeline (`ZS-453`):
            // when a leaf `.outgoing` stage has a simple `stage.query` with no `stage.values`
            // or `where` and all target shards are local, run Core `.membership` scan directly
            // into per-shard `StableKeyId` buckets (0 BM25, 0 SearchHit copies, 0 SHA-256 routing).
            if (stage.direction == .outgoing and
                stage.query != null and
                stage.values.empty() and
                ex.where == null and
                canUseStableIdPath(env) and
                env.similarities.len == 0 and
                canRunDirectStageStableIds(stage.query.?))
            {
                if (try collectStageStableIdsLocal(ctx, stage.target_kind, stage.query.?, read_ts)) |pset_val| {
                    var target_ids = pset_val;
                    defer target_ids.deinit();
                    if (target_ids.total_count == 0) return KeySet.init(a);
                    return expandStageToParents(ctx, stage, scope_kind, .{ .stable_ids = &target_ids }, read_ts, parent_sip);
                }
            }

            // Anti-join zero-string `StableKeyId(u64)` difference on outer hop (`ZS-456`):
            // keeps `u64` difference while emitting a compact `KeySet` for sparse `O(|allowed| log N)` root lookup.
            if (stage.direction == .outgoing and
                stage.query != null and
                stage.values.empty() and
                ex.where != null and
                canUseStableIdPath(env) and
                env.similarities.len == 0 and
                canRunDirectStageStableIds(stage.query.?))
            {
                const w_cond = plan.conditions[ex.where.?];
                if (w_cond == .not and ctx.can_stable[w_cond.not]) {
                    if (try collectStageStableIdsLocal(ctx, stage.target_kind, stage.query.?, read_ts)) |pset_val| {
                        var target_ids = pset_val;
                        defer target_ids.deinit();
                        if (target_ids.total_count == 0) return KeySet.init(a);
                        const flat = try target_ids.flattenIds(a);
                        defer a.free(flat);
                        var owned_sip = try OwnedSip.buildFromStableIds(a, flat, env.remote_rpc != null);
                        defer if (owned_sip) |*s| s.deinit(a);
                        const sv: ?SipView = if (owned_sip) |*s| s.viewWithId(ctx.nextSipId()) else null;
                        var excluded = try evalConditionStableIds(ctx, w_cond.not, stage.target_kind, read_ts, if (sv) |*v| v else null, stage_filter);
                        defer excluded.deinit();
                        var diff = try subtractPartitionedStableIds(a, &target_ids, &excluded);
                        defer diff.deinit();
                        if (diff.total_count == 0) return KeySet.init(a);
                        return expandStageToParents(ctx, stage, scope_kind, .{ .stable_ids = &diff }, read_ts, parent_sip);
                    }
                }
            }

            // Standard path: evaluate target filter (`where` + `stage.query`/`stage.values`)
            // and expand with top-down `parent_sip` pruning.
            var target_keys = try evalExistsTargets(ctx, ex, read_ts, stage_filter);
            defer if (target_keys) |*ts| ts.deinit();
            if (target_keys) |*ts| {
                if (ts.count() == 0) return KeySet.init(a);
                return expandStageToParents(ctx, stage, scope_kind, .{ .keys = ts }, read_ts, parent_sip);
            }
            return expandStageToParents(ctx, stage, scope_kind, .none, read_ts, parent_sip);
        },
    }
}

fn keySetToPartitionedStableIds(
    a: A,
    meta: *const meta_state.MetaState,
    kind: []const u8,
    set: *const KeySet,
) !PartitionedStableIdSet {
    var out = PartitionedStableIdSet.init(a);
    errdefer out.deinit();
    const oa = out.arena.allocator();
    const shards = try collectShardRangesForKind(oa, meta, kind);
    out.shards = shards;
    const nshards = shards.len;
    const lists = try a.alloc(std.ArrayList(u64), nshards);
    for (lists) |*l| l.* = .empty;
    defer {
        for (lists) |*l| l.deinit(a);
        a.free(lists);
    }

    const single_full = nshards == 1 and shards[0].range.first == 0 and shards[0].range.last == std.math.maxInt(u64);
    var kit = set.keyIterator();
    while (kit.next()) |k_ptr| {
        const k = k_ptr.*;
        const stid = key_dict.stableKeyId(kind, k);
        if (single_full) {
            try lists[0].append(a, stid);
            continue;
        }
        const digest = try ids.entityDigest(.{ .kind = kind, .key = k });
        const tok = std.mem.readInt(u64, digest[0..8], .big);
        for (shards, 0..) |sh, bi| {
            if (tok >= sh.range.first and tok <= sh.range.last) {
                try lists[bi].append(a, stid);
                break;
            }
        }
    }

    const buckets = try oa.alloc([]u64, nshards);
    var total: usize = 0;
    for (lists, buckets) |*l, *dst| {
        const deduped = sortAndDedupU64(l.items);
        dst.* = try oa.dupe(u64, deduped);
        total += dst.len;
    }
    out.buckets = buckets;
    out.total_count = total;
    return out;
}

fn intersectPartitionedStableIds(
    a: A,
    left: *const PartitionedStableIdSet,
    right: *const PartitionedStableIdSet,
) !PartitionedStableIdSet {
    std.debug.assert(left.shards.len == right.shards.len);
    var out = PartitionedStableIdSet.init(a);
    errdefer out.deinit();
    const oa = out.arena.allocator();
    out.shards = try oa.dupe(ShardRangeEntry, left.shards);
    const buckets = try oa.alloc([]u64, left.shards.len);
    var total: usize = 0;
    for (left.buckets, right.buckets, buckets) |lb, rb, *dst| {
        if (lb.len == 0 or rb.len == 0) {
            dst.* = &.{};
            continue;
        }
        const buf = try oa.alloc(u64, @min(lb.len, rb.len));
        var i: usize = 0;
        var j: usize = 0;
        var w: usize = 0;
        while (i < lb.len and j < rb.len) {
            if (lb[i] == rb[j]) {
                buf[w] = lb[i];
                w += 1;
                i += 1;
                j += 1;
            } else if (lb[i] < rb[j]) {
                i += 1;
            } else {
                j += 1;
            }
        }
        dst.* = buf[0..w];
        total += w;
    }
    out.buckets = buckets;
    out.total_count = total;
    return out;
}

fn unionPartitionedStableIds(
    a: A,
    left: *const PartitionedStableIdSet,
    right: *const PartitionedStableIdSet,
) !PartitionedStableIdSet {
    std.debug.assert(left.shards.len == right.shards.len);
    var out = PartitionedStableIdSet.init(a);
    errdefer out.deinit();
    const oa = out.arena.allocator();
    out.shards = try oa.dupe(ShardRangeEntry, left.shards);
    const buckets = try oa.alloc([]u64, left.shards.len);
    var total: usize = 0;
    for (left.buckets, right.buckets, buckets) |lb, rb, *dst| {
        if (lb.len == 0 and rb.len == 0) {
            dst.* = &.{};
            continue;
        }
        const buf = try oa.alloc(u64, lb.len + rb.len);
        var i: usize = 0;
        var j: usize = 0;
        var w: usize = 0;
        while (i < lb.len and j < rb.len) {
            if (lb[i] == rb[j]) {
                buf[w] = lb[i];
                w += 1;
                i += 1;
                j += 1;
            } else if (lb[i] < rb[j]) {
                buf[w] = lb[i];
                w += 1;
                i += 1;
            } else {
                buf[w] = rb[j];
                w += 1;
                j += 1;
            }
        }
        while (i < lb.len) : (i += 1) {
            buf[w] = lb[i];
            w += 1;
        }
        while (j < rb.len) : (j += 1) {
            buf[w] = rb[j];
            w += 1;
        }
        dst.* = buf[0..w];
        total += w;
    }
    out.buckets = buckets;
    out.total_count = total;
    return out;
}

fn subtractPartitionedStableIds(
    a: A,
    left: *const PartitionedStableIdSet,
    right: *const PartitionedStableIdSet,
) !PartitionedStableIdSet {
    std.debug.assert(left.shards.len == right.shards.len);
    var out = PartitionedStableIdSet.init(a);
    errdefer out.deinit();
    const oa = out.arena.allocator();
    out.shards = try oa.dupe(ShardRangeEntry, left.shards);
    const buckets = try oa.alloc([]u64, left.shards.len);
    var total: usize = 0;
    for (left.buckets, right.buckets, buckets) |lb, rb, *dst| {
        if (lb.len == 0) {
            dst.* = &.{};
            continue;
        }
        if (rb.len == 0) {
            dst.* = try oa.dupe(u64, lb);
            total += lb.len;
            continue;
        }
        const buf = try oa.alloc(u64, lb.len);
        var i: usize = 0;
        var j: usize = 0;
        var w: usize = 0;
        while (i < lb.len and j < rb.len) {
            if (lb[i] < rb[j]) {
                buf[w] = lb[i];
                w += 1;
                i += 1;
            } else if (lb[i] == rb[j]) {
                i += 1;
                j += 1;
            } else {
                j += 1;
            }
        }
        while (i < lb.len) : (i += 1) {
            buf[w] = lb[i];
            w += 1;
        }
        dst.* = buf[0..w];
        total += w;
    }
    out.buckets = buckets;
    out.total_count = total;
    return out;
}

fn evalConditionStableIds(
    ctx: *EvalContext,
    cond_idx: u32,
    scope_kind: []const u8,
    read_ts: hlc.Timestamp,
    parent_sip: ?*const SipView,
    stage_filter: StageFilterFn,
) anyerror!PartitionedStableIdSet {
    try ctx.charge(1);
    const sip_id: u64 = if (parent_sip) |s| (if (s.id != 0) s.id else 1) else 0;
    const shared_node = ctx.ref_count[cond_idx] > 1;
    if (shared_node) {
        if (ctx.stable_cache.getPtr(.{ .cond_idx = cond_idx, .sip_id = 0, .kind = scope_kind })) |cached| {
            return ctx.cloneStableSetFiltered(cached, parent_sip);
        }
        if (sip_id != 0) {
            if (ctx.stable_cache.getPtr(.{ .cond_idx = cond_idx, .sip_id = sip_id, .kind = scope_kind })) |cached| {
                return ctx.cloneStableSetFiltered(cached, null);
            }
        }
    }

    const promote_unfiltered = sip_id != 0 and shared_node and ctx.stable_visited_with_sip[cond_idx];
    if (sip_id != 0 and shared_node) ctx.stable_visited_with_sip[cond_idx] = true;
    const eval_sip: ?*const SipView = if (promote_unfiltered) null else parent_sip;

    var res = try evalConditionStableIdsUncached(ctx, cond_idx, scope_kind, read_ts, eval_sip, stage_filter);
    errdefer res.deinit();

    if (shared_node) {
        const store_sip_id: u64 = if (eval_sip == null) 0 else sip_id;
        const mkey = MemoKey{ .cond_idx = cond_idx, .sip_id = store_sip_id, .kind = scope_kind };
        if (!ctx.stable_cache.contains(mkey)) {
            var copy = try ctx.cloneStableSetFiltered(&res, null);
            errdefer copy.deinit();
            try ctx.stable_cache.put(ctx.a, mkey, copy);
        }
    }
    if (promote_unfiltered) {
        const filtered = try ctx.cloneStableSetFiltered(&res, parent_sip);
        res.deinit();
        return filtered;
    }
    return res;
}

fn evalConditionStableIdsUncached(
    ctx: *EvalContext,
    cond_idx: u32,
    scope_kind: []const u8,
    read_ts: hlc.Timestamp,
    parent_sip: ?*const SipView,
    stage_filter: StageFilterFn,
) anyerror!PartitionedStableIdSet {
    const a = ctx.a;
    const env = ctx.env;
    const plan = ctx.plan;
    switch (plan.conditions[cond_idx]) {
        .conjunction => |pair| {
            const first_idx = if (ctx.rank[pair.left] <= ctx.rank[pair.right]) pair.left else pair.right;
            const second_idx = if (first_idx == pair.left) pair.right else pair.left;
            var left = try evalConditionStableIds(ctx, first_idx, scope_kind, read_ts, parent_sip, stage_filter);
            errdefer left.deinit();
            if (left.total_count == 0) return left;

            const flat = try left.flattenIds(a);
            defer a.free(flat);
            var owned_sip = try OwnedSip.buildFromStableIds(a, flat, env.remote_rpc != null);
            defer if (owned_sip) |*s| s.deinit(a);
            const sv: ?SipView = if (owned_sip) |*s| s.viewWithId(ctx.nextSipId()) else null;

            var right = try evalConditionStableIds(ctx, second_idx, scope_kind, read_ts, if (sv) |*v| v else parent_sip, stage_filter);
            defer right.deinit();
            const merged = try intersectPartitionedStableIds(a, &left, &right);
            left.deinit();
            return merged;
        },
        .disjunction => |pair| {
            var left = try evalConditionStableIds(ctx, pair.left, scope_kind, read_ts, parent_sip, stage_filter);
            errdefer left.deinit();
            var right = try evalConditionStableIds(ctx, pair.right, scope_kind, read_ts, parent_sip, stage_filter);
            defer right.deinit();
            const merged = try unionPartitionedStableIds(a, &left, &right);
            left.deinit();
            return merged;
        },
        .exists => |ex| {
            const stage = plan.stages[ex.stage];
            std.debug.assert(stage.direction == .outgoing);

            if (stage.query == null and stage.values.empty()) {
                if (ex.where == null) {
                    return expandStageToStableIds(ctx, stage, scope_kind, null, read_ts, parent_sip);
                }
                if (ctx.can_stable[ex.where.?]) {
                    var inner_ids = try evalConditionStableIds(ctx, ex.where.?, stage.target_kind, read_ts, null, stage_filter);
                    defer inner_ids.deinit();
                    if (inner_ids.total_count == 0) {
                        return emptyPartitionedStableIds(a, env.meta, scope_kind);
                    }
                    return expandStageToStableIds(ctx, stage, scope_kind, &inner_ids, read_ts, parent_sip);
                }
            }

            if (stage.query != null and stage.values.empty() and ex.where == null and env.similarities.len == 0 and canRunDirectStageStableIds(stage.query.?)) {
                if (try collectStageStableIdsLocal(ctx, stage.target_kind, stage.query.?, read_ts)) |pset_val| {
                    var target_ids = pset_val;
                    defer target_ids.deinit();
                    if (target_ids.total_count == 0) return emptyPartitionedStableIds(a, env.meta, scope_kind);
                    return expandStageToStableIds(ctx, stage, scope_kind, &target_ids, read_ts, parent_sip);
                }
            }

            // Anti-join zero-string `StableKeyId(u64)` difference (`ZS-456`):
            // when `stage.query` is paired with `ex.where = .not(child)` where `child`
            // supports `StableKeyId(u64)`, evaluate `stage.query` locally into sorted `u64`
            // buckets, push a SIP into `child`, and subtract directly in `u64` space!
            if (stage.query != null and stage.values.empty() and ex.where != null and env.similarities.len == 0 and canRunDirectStageStableIds(stage.query.?)) {
                const w_cond = plan.conditions[ex.where.?];
                if (w_cond == .not and ctx.can_stable[w_cond.not]) {
                    if (try collectStageStableIdsLocal(ctx, stage.target_kind, stage.query.?, read_ts)) |pset_val| {
                        var target_ids = pset_val;
                        defer target_ids.deinit();
                        if (target_ids.total_count == 0) return emptyPartitionedStableIds(a, env.meta, scope_kind);
                        const flat = try target_ids.flattenIds(a);
                        defer a.free(flat);
                        var owned_sip = try OwnedSip.buildFromStableIds(a, flat, env.remote_rpc != null);
                        defer if (owned_sip) |*s| s.deinit(a);
                        const sv: ?SipView = if (owned_sip) |*s| s.viewWithId(ctx.nextSipId()) else null;
                        var excluded = try evalConditionStableIds(ctx, w_cond.not, stage.target_kind, read_ts, if (sv) |*v| v else null, stage_filter);
                        defer excluded.deinit();
                        var diff = try subtractPartitionedStableIds(a, &target_ids, &excluded);
                        defer diff.deinit();
                        if (diff.total_count == 0) return emptyPartitionedStableIds(a, env.meta, scope_kind);
                        return expandStageToStableIds(ctx, stage, scope_kind, &diff, read_ts, parent_sip);
                    }
                }
            }

            var target_keys = try evalExistsTargets(ctx, ex, read_ts, stage_filter);
            defer if (target_keys) |*ts| ts.deinit();
            if (target_keys) |*ts| {
                if (ts.count() == 0) return emptyPartitionedStableIds(a, env.meta, scope_kind);
                var pset = try keySetToPartitionedStableIds(a, env.meta, stage.target_kind, ts);
                defer pset.deinit();
                if (pset.total_count == 0) return emptyPartitionedStableIds(a, env.meta, scope_kind);
                return expandStageToStableIds(ctx, stage, scope_kind, &pset, read_ts, parent_sip);
            }
            return expandStageToStableIds(ctx, stage, scope_kind, null, read_ts, parent_sip);
        },
        .all, .not => unreachable,
    }
}

fn canRunDirectStageStableIds(qp: logical.Plan) bool {
    if (qp.nodes.len == 0 or qp.root >= qp.nodes.len) return false;
    if (qp.similarity.provider != null) return false;
    for (qp.nodes) |node| {
        switch (node) {
            .match_all,
            .match_none,
            .term,
            .terms,
            .exists,
            .numeric_range,
            .ip_range,
            .point_range,
            .i64_point_range,
            .u64_point_range,
            .geo_box,
            .geo_distance,
            .geo_polygons,
            .geo_shape,
            .json_path,
            .json_nested,
            .constant_score,
            .boolean,
            .disjunction_max,
            .phrase,
            .boost,
            => {},
            .analyzed_match => |am| {
                if (am.fuzziness != 0) return false;
            },
            .analyzed_phrase => {},
            else => return false,
        }
    }
    return true;
}

/// Directly scan all local shards of `target_kind` in `.membership` mode into
/// per-shard sorted `StableKeyId(u64)` buckets (`ZS-453`). Returns `null` if any
/// shard is remote so caller falls back cleanly to `evalExistsTargets`.
fn collectStageStableIdsLocal(
    ctx: *EvalContext,
    target_kind: []const u8,
    qp: logical.Plan,
    read_ts: hlc.Timestamp,
) !?PartitionedStableIdSet {
    const a = ctx.a;
    const env = ctx.env;
    var out = PartitionedStableIdSet.init(a);
    var moved = false;
    defer if (!moved) out.deinit();
    const oa = out.arena.allocator();
    const shards = try collectShardRangesForKind(oa, env.meta, target_kind);
    out.shards = shards;
    if (shards.len == 0) {
        out.buckets = &.{};
        moved = true;
        return out;
    }

    const gens = try a.alloc(*Generation, shards.len);
    var pinned_n: usize = 0;
    defer {
        for (gens[0..pinned_n]) |g| g.release();
        a.free(gens);
    }
    for (shards, 0..) |sh_ent, i| {
        const sh = qt.findShardHandle(env.local_shards, sh_ent.shard_id) orelse return null;
        gens[i] = switch (try sh.acquireGenerationAt(read_ts)) {
            .ready => |g| g,
            .wait => return error.SnapshotNotReady,
            .stale => return error.StaleSnapshot,
        };
        pinned_n += 1;
        if (i > 0 and !std.mem.eql(u8, &gens[i].schema().fingerprint, &gens[0].schema().fingerprint)) {
            return error.StaleSnapshot;
        }
    }

    const eval_ms = hlc.physicalMs(read_ts);
    const LocalStageTask = struct {
        a: A,
        env: ExecutionEnv,
        gen: *Generation,
        target_kind: []const u8,
        qp: logical.Plan,
        eval_ms: u64,
        shared_work: *std.atomic.Value(usize),
        ids_out: []u64 = &.{},
        needs_fallback: bool = false,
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
            var arena = std.heap.ArenaAllocator.init(self.a);
            defer arena.deinit();
            const ta = arena.allocator();

            const cur = self.shared_work.load(.monotonic);
            if (cur >= self.env.work_units) return error.QueryTooComplex;
            const rem = self.env.work_units - cur;
            var scope = execution.Scope{ .cancelled = self.env.cancelled, .max_work = rem, .local_only = true };
            scope.enterWithParent(null);
            defer {
                const used = scope.work.load(.monotonic);
                if (used != 0) _ = self.shared_work.fetchAdd(used, .monotonic);
                scope.leave();
            }

            const sch = self.gen.schema();
            const lowered_logical = try analyzed.lowerQuery(ta, sch, .{ .plan = self.qp });
            if (try corpus_mod.queryHasExpansion(ta, lowered_logical)) {
                self.needs_fallback = true;
                return;
            }
            var dummy_exps: std.ArrayList(logical.Query) = .empty;
            const pat_refs = try analyzed.collectPositionsPatterns(ta, lowered_logical, &dummy_exps);
            if (pat_refs.len != 0) {
                self.needs_fallback = true;
                return;
            }
            const core_q = try predicate.lowerWith(ta, sch, lowered_logical, &.{});

            var expired_opt: ?std.StringHashMapUnmanaged(void) = if (self.gen.hasExpiredAt(self.eval_ms))
                try self.gen.collectExpiredKeysAt(ta, self.eval_ms)
            else
                null;
            const ex_ptr: ?*const std.StringHashMapUnmanaged(void) = if (expired_opt) |*m| m else null;

            var collected: std.ArrayList(u64) = .empty;
            errdefer collected.deinit(self.a);

            var parts = self.gen.native().iterator();
            while (parts.next()) |part| {
                const reader = part.snapshot.reader();
                const seg_keys = try ta.alloc(Core.PreparedTieOrder.SegmentKeys, reader.segments.len);
                for (seg_keys, 0..) |*sk, si| sk.* = part.key_order.segmentKeys(@intCast(si));

                const Visitor = struct {
                    a: A,
                    kind: []const u8,
                    seg_keys: []const Core.PreparedTieOrder.SegmentKeys,
                    expired: ?*const std.StringHashMapUnmanaged(void),
                    out: *std.ArrayList(u64),

                    pub fn visit(v: *@This(), seg_ord: usize, doc_id: u32) !void {
                        const k = try v.seg_keys[seg_ord].key(doc_id);
                        if (v.expired) |ex| if (ex.contains(k)) return;
                        try v.out.append(v.a, key_dict.stableKeyId(v.kind, k));
                    }
                };
                var vis = Visitor{
                    .a = self.a,
                    .kind = self.target_kind,
                    .seg_keys = seg_keys,
                    .expired = ex_ptr,
                    .out = &collected,
                };
                try reader.visitMatchingDocs(ta, core_q, &vis);
            }
            const deduped = sortAndDedupU64(collected.items);
            collected.items.len = deduped.len;
            self.ids_out = try collected.toOwnedSlice(self.a);
        }
    };

    const tasks = try a.alloc(LocalStageTask, shards.len);
    defer {
        for (tasks) |tk| if (tk.ids_out.len != 0) a.free(tk.ids_out);
        a.free(tasks);
    }
    for (tasks, gens) |*tk, g| {
        tk.* = .{
            .a = a,
            .env = env,
            .gen = g,
            .target_kind = target_kind,
            .qp = qp,
            .eval_ms = eval_ms,
            .shared_work = ctx.work_used,
        };
    }

    if (env.local_exec != null and tasks.len >= 2) {
        var grp = qt.ParallelGroup(LocalStageTask){ .exec = env.local_exec.? };
        defer grp.join();
        grp.dispatchStealable(tasks, 1, env.externalBusy());
        grp.runInline(tasks);
        grp.join();
    } else {
        for (tasks) |*tk| tk.execute();
    }

    const buckets = try oa.alloc([]u64, shards.len);
    var total: usize = 0;
    for (tasks, buckets) |tk, *dst| {
        if (tk.err) |e| return e;
        if (tk.needs_fallback) return null;
        if (tk.ids_out.len == 0) {
            dst.* = &.{};
        } else {
            dst.* = try oa.dupe(u64, tk.ids_out);
            total += dst.len;
        }
    }
    if (ctx.work_used.load(.monotonic) > env.work_units) return error.QueryTooComplex;
    out.buckets = buckets;
    out.total_count = total;
    moved = true;
    return out;
}

fn emptyPartitionedStableIds(a: A, meta: *const meta_state.MetaState, kind: []const u8) !PartitionedStableIdSet {
    var out = PartitionedStableIdSet.init(a);
    errdefer out.deinit();
    const oa = out.arena.allocator();
    const shards = try collectShardRangesForKind(oa, meta, kind);
    out.shards = shards;
    const buckets = try oa.alloc([]u64, shards.len);
    for (buckets) |*b| b.* = &.{};
    out.buckets = buckets;
    out.total_count = 0;
    return out;
}

fn expandStageToStableIds(
    ctx: *EvalContext,
    stage: rels.Stage,
    parent_kind: []const u8,
    filtered_target_ids: ?*const PartitionedStableIdSet,
    read_ts: hlc.Timestamp,
    parent_sip: ?*const SipView,
) !PartitionedStableIdSet {
    const a = ctx.a;
    const env = ctx.env;
    var out = PartitionedStableIdSet.init(a);
    errdefer out.deinit();
    const oa = out.arena.allocator();

    const dest_shards = try collectShardRangesForKind(oa, env.meta, parent_kind);
    out.shards = dest_shards;
    const dest_n = dest_shards.len;
    const dest_ranges = try oa.alloc(csr_mod.PartitionRange, dest_n);
    for (dest_shards, dest_ranges) |ds, *dr| dr.* = ds.range;

    if (dest_n == 0) {
        out.buckets = &.{};
        return out;
    }

    const LocalEntry = struct { gen: *Generation, filter_ids: ?[]const u64 };
    const RemoteEntry = struct { shard_id: u64, filter_ids: ?[]const u64 };
    var local_entries: std.ArrayList(LocalEntry) = .empty;
    defer {
        for (local_entries.items) |le| le.gen.release();
        local_entries.deinit(a);
    }
    var remote_entries: std.ArrayList(RemoteEntry) = .empty;
    defer remote_entries.deinit(a);

    if (filtered_target_ids) |pset| {
        for (pset.shards, pset.buckets) |sh_ent, bucket| {
            if (bucket.len == 0) continue;
            if (qt.findShardHandle(env.local_shards, sh_ent.shard_id)) |sh| {
                const gen = switch (try sh.acquireGenerationAt(read_ts)) {
                    .ready => |g| g,
                    .wait => return error.SnapshotNotReady,
                    .stale => return error.StaleSnapshot,
                };
                errdefer gen.release();
                try local_entries.append(a, .{ .gen = gen, .filter_ids = bucket });
            } else {
                if (env.remote_rpc == null or env.remote_rpc.?.expand_relation_stable_ids == null) return error.IncompleteCoverage;
                try remote_entries.append(a, .{ .shard_id = sh_ent.shard_id, .filter_ids = bucket });
            }
        }
    } else {
        var target_shards = try qt.collectShardIdsForKinds(a, env.meta, &.{stage.target_kind});
        defer target_shards.deinit(a);
        for (target_shards.items) |sid| {
            if (qt.findShardHandle(env.local_shards, sid)) |sh| {
                const gen = switch (try sh.acquireGenerationAt(read_ts)) {
                    .ready => |g| g,
                    .wait => return error.SnapshotNotReady,
                    .stale => return error.StaleSnapshot,
                };
                errdefer gen.release();
                try local_entries.append(a, .{ .gen = gen, .filter_ids = null });
            } else {
                if (env.remote_rpc == null or env.remote_rpc.?.expand_relation_stable_ids == null) return error.IncompleteCoverage;
                try remote_entries.append(a, .{ .shard_id = sid, .filter_ids = null });
            }
        }
    }

    const LocalStableTask = struct {
        env: ExecutionEnv,
        gen: *Generation,
        read_ts: hlc.Timestamp,
        field: []const u8,
        parent_kind: []const u8,
        filter_ids: ?[]const u64,
        sip_filter: ?*const sip_mod.SipFilter,
        dest_ranges: []const csr_mod.PartitionRange,
        shared_work: *std.atomic.Value(usize),
        arena: std.heap.ArenaAllocator,
        res: csr_mod.PartitionedStableIds = .{ .ids = &.{}, .bucket_ends = &.{} },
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
            const ta = self.arena.allocator();
            const cur = self.shared_work.load(.monotonic);
            if (cur >= self.env.work_units) return error.QueryTooComplex;
            const rem = self.env.work_units - cur;
            var scope = execution.Scope{ .cancelled = self.env.cancelled, .max_work = rem, .local_only = true };
            scope.enterWithParent(null);
            defer scope.leave();
            self.res = try self.gen.collectLiveIncomingStableIdsWithSipAt(
                self.field,
                self.parent_kind,
                self.filter_ids,
                self.sip_filter,
                self.dest_ranges,
                hlc.physicalMs(self.read_ts),
                ta,
                ta,
            );
            var delta = @max(@as(usize, 1), scope.work.load(.monotonic));
            try qt.chargeJoinWorkShared(self.env, self.shared_work, &delta);
        }

        fn deinit(self: *@This()) void {
            self.arena.deinit();
        }
    };

    const sip_ptr: ?*const sip_mod.SipFilter = if (parent_sip) |s| s.filter else null;
    const local_tasks = try a.alloc(LocalStableTask, local_entries.items.len);
    for (local_entries.items, local_tasks) |le, *tk| {
        tk.* = .{
            .env = env,
            .gen = le.gen,
            .read_ts = read_ts,
            .field = stage.field,
            .parent_kind = parent_kind,
            .filter_ids = le.filter_ids,
            .sip_filter = sip_ptr,
            .dest_ranges = dest_ranges,
            .shared_work = ctx.work_used,
            .arena = std.heap.ArenaAllocator.init(a),
        };
    }
    defer {
        for (local_tasks) |*tk| tk.deinit();
        a.free(local_tasks);
    }

    var remote_replies: []qt.RemoteStableIdsReply = &.{};
    defer {
        for (remote_replies) |*rr| rr.deinit(a);
        if (remote_replies.len != 0) a.free(remote_replies);
    }

    const use_local_parallel = env.local_exec != null and
        (local_tasks.len >= 2 or (local_tasks.len == 1 and remote_entries.items.len >= 1 and !env.local_exec.?.isCurrent()));
    const overlap_remote = use_local_parallel and remote_entries.items.len >= 1 and !env.local_exec.?.isCurrent();

    var local_group = if (env.local_exec) |ex| qt.ParallelGroup(LocalStableTask){ .exec = ex } else null;
    defer if (local_group) |*g| g.join();

    if (use_local_parallel) {
        const ext_busy = if (overlap_remote) env.externalBusy() -| 1 else env.externalBusy();
        local_group.?.dispatchStealable(local_tasks, if (overlap_remote) 0 else 1, ext_busy);
        if (!overlap_remote) {
            local_group.?.runInline(local_tasks);
            local_group.?.join();
        }
    } else {
        for (local_tasks) |*tk| LocalStableTask.execute(tk);
    }

    if (!overlap_remote) {
        for (local_tasks) |tk| if (tk.err) |e| return e;
    }

    if (remote_entries.items.len != 0) {
        const rem_rpc = try ctx.remainingWork();
        const rpc = env.remote_rpc.?;
        const batch_fn = rpc.expand_relation_stable_ids.?;
        const sids = try a.alloc(u64, remote_entries.items.len);
        defer a.free(sids);
        const reqs = try a.alloc(qt.RemoteStableIdsReq, remote_entries.items.len);
        defer a.free(reqs);
        const sip_wire: ?[]const u8 = if (parent_sip) |s| s.wire else null;
        for (remote_entries.items, sids, reqs) |re, *sid_dst, *req_dst| {
            sid_dst.* = re.shard_id;
            req_dst.* = .{
                .field = stage.field,
                .source_kind = parent_kind,
                .filter_target_ids = re.filter_ids,
                .sip_filter = sip_wire,
                .partition_ranges = dest_ranges,
                .work_units = rem_rpc,
            };
        }
        remote_replies = try batch_fn(rpc.context, a, sids, read_ts, reqs, env.cancelled);
        if (remote_replies.len != remote_entries.items.len) return error.RemoteRpcFailed;
        var remote_charge: usize = remote_replies.len;
        for (remote_replies) |rr| remote_charge +|= rr.ids.len;
        try ctx.charge(remote_charge);
    }

    if (overlap_remote) {
        local_group.?.runInline(local_tasks);
        local_group.?.join();
    }
    for (local_tasks) |tk| if (tk.err) |e| return e;

    // Merge per-destination-shard buckets across all local + remote target shards.
    const counts = try a.alloc(usize, dest_n);
    defer a.free(counts);
    @memset(counts, 0);

    for (local_tasks) |tk| {
        if (tk.res.bucket_ends.len != dest_n) return error.InvalidReadResult;
        var prev: usize = 0;
        for (tk.res.bucket_ends, 0..) |end_u64, bi| {
            const end: usize = @intCast(end_u64);
            counts[bi] += (end - prev);
            prev = end;
        }
    }
    for (remote_replies) |rr| {
        if (rr.bucket_ends.len != dest_n) return error.CorruptReply;
        var prev: usize = 0;
        for (rr.bucket_ends, 0..) |end_u64, bi| {
            const end: usize = @intCast(end_u64);
            counts[bi] += (end - prev);
            prev = end;
        }
    }

    const buckets = try oa.alloc([]u64, dest_n);
    const cursors = try a.alloc(usize, dest_n);
    defer a.free(cursors);
    @memset(cursors, 0);
    for (0..dest_n) |bi| {
        buckets[bi] = if (counts[bi] != 0) try oa.alloc(u64, counts[bi]) else &.{};
    }

    for (local_tasks) |tk| {
        var prev: usize = 0;
        for (tk.res.bucket_ends, 0..) |end_u64, bi| {
            const end: usize = @intCast(end_u64);
            const slice = tk.res.ids[prev..end];
            if (slice.len != 0) {
                @memcpy(buckets[bi][cursors[bi]..][0..slice.len], slice);
                cursors[bi] += slice.len;
            }
            prev = end;
        }
    }
    for (remote_replies) |rr| {
        var prev: usize = 0;
        for (rr.bucket_ends, 0..) |end_u64, bi| {
            const end: usize = @intCast(end_u64);
            const slice = rr.ids[prev..end];
            if (slice.len != 0) {
                @memcpy(buckets[bi][cursors[bi]..][0..slice.len], slice);
                cursors[bi] += slice.len;
            }
            prev = end;
        }
    }

    var total: usize = 0;
    for (buckets) |*b| {
        b.* = sortAndDedupU64(b.*);
        total += b.len;
    }
    out.buckets = buckets;
    out.total_count = total;
    return out;
}

fn expandStageToParents(
    ctx: *EvalContext,
    stage: rels.Stage,
    parent_kind: []const u8,
    target_input: TargetInput,
    read_ts: hlc.Timestamp,
    parent_sip: ?*const SipView,
) !KeySet {
    const a = ctx.a;
    const env = ctx.env;
    var matched = KeySet.init(a);
    errdefer matched.deinit();

    // Materialize strictly ascending `filter_slice` once for string-keyed local CSR / lookup / remote RPC calls.
    var filter_slice: ?[][]const u8 = null;
    defer if (filter_slice) |sl| a.free(sl);
    if (target_input == .keys) {
        const set = target_input.keys;
        const sl = try a.alloc([]const u8, set.count());
        var idx: usize = 0;
        var kit = set.keyIterator();
        while (kit.next()) |k| {
            sl[idx] = k.*;
            idx += 1;
        }
        std.mem.sort([]const u8, sl, {}, struct {
            fn less(_: void, x: []const u8, y: []const u8) bool {
                return std.mem.order(u8, x, y) == .lt;
            }
        }.less);
        filter_slice = sl;
    }

    const LocalEntry = struct { gen: *Generation, filter: ?[]const []const u8 = null, filter_ids: ?[]const u64 };
    const RemoteExpandEntry = struct { shard_id: u64, filter: ?[]const []const u8, filter_ids: ?[]const u64 };
    var local_entries: std.ArrayList(LocalEntry) = .empty;
    defer {
        for (local_entries.items) |le| {
            le.gen.release();
            if (le.filter) |sf| a.free(sf);
        }
        local_entries.deinit(a);
    }
    var remote_entries: std.ArrayList(RemoteExpandEntry) = .empty;
    defer {
        for (remote_entries.items) |re| if (re.filter) |sf| a.free(sf);
        remote_entries.deinit(a);
    }

    if (target_input == .stable_ids) {
        const pset = target_input.stable_ids;
        for (pset.shards, pset.buckets) |sh_ent, bucket| {
            if (bucket.len == 0) continue;
            if (qt.findShardHandle(env.local_shards, sh_ent.shard_id)) |sh| {
                const gen = switch (try sh.acquireGenerationAt(read_ts)) {
                    .ready => |g| g,
                    .wait => return error.SnapshotNotReady,
                    .stale => return error.StaleSnapshot,
                };
                errdefer gen.release();
                try local_entries.append(a, .{ .gen = gen, .filter_ids = bucket });
            } else {
                if (env.remote_rpc == null) return error.IncompleteCoverage;
                try remote_entries.append(a, .{ .shard_id = sh_ent.shard_id, .filter = null, .filter_ids = bucket });
            }
        }
    } else {
        var target_shards = try qt.collectShardIdsForKinds(a, env.meta, &.{stage.target_kind});
        defer target_shards.deinit(a);
        // Partition `filter_slice` ONCE across `target_shards` (`O(N)` SHA-256 instead of `O(S * N)`, `ZS-453`).
        var part_filters: ?[][]const []const u8 = null;
        defer if (part_filters) |pf| {
            for (pf) |sl| if (sl.len != 0) a.free(sl);
            a.free(pf);
        };
        if (filter_slice) |full_filter| {
            if (target_shards.items.len > 1) {
                const lists = try a.alloc(std.ArrayList([]const u8), target_shards.items.len);
                for (lists) |*l| l.* = .empty;
                defer {
                    for (lists) |*l| l.deinit(a);
                    a.free(lists);
                }
                for (full_filter) |k| {
                    const digest = try ids.entityDigest(.{ .kind = stage.target_kind, .key = k });
                    const tok = std.mem.readInt(u64, digest[0..8], .big);
                    const placement = env.meta.lookupShard(stage.target_kind, tok) orelse continue;
                    for (target_shards.items, 0..) |sid, si| {
                        if (sid == placement.shard_id) {
                            try lists[si].append(a, k);
                            break;
                        }
                    }
                }
                const pf = try a.alloc([]const []const u8, target_shards.items.len);
                var filled: usize = 0;
                errdefer {
                    for (pf[0..filled]) |sl| if (sl.len != 0) a.free(sl);
                    a.free(pf);
                }
                for (lists, pf) |*l, *dst| {
                    dst.* = try l.toOwnedSlice(a);
                    filled += 1;
                }
                part_filters = pf;
            }
        }
        for (target_shards.items, 0..) |sid, si| {
            if (qt.findShardHandle(env.local_shards, sid)) |sh| {
                var shard_filter: ?[]const []const u8 = null;
                if (part_filters) |pf| {
                    if (pf[si].len == 0) continue;
                    shard_filter = pf[si];
                    pf[si] = &.{};
                }
                errdefer if (shard_filter) |sf| a.free(sf);
                const gen = switch (try sh.acquireGenerationAt(read_ts)) {
                    .ready => |g| g,
                    .wait => return error.SnapshotNotReady,
                    .stale => return error.StaleSnapshot,
                };
                errdefer gen.release();
                try local_entries.append(a, .{ .gen = gen, .filter = shard_filter, .filter_ids = null });
            } else {
                if (env.remote_rpc == null) return error.IncompleteCoverage;
                var shard_filter: ?[]const []const u8 = null;
                if (part_filters) |pf| {
                    if (pf[si].len == 0) continue;
                    shard_filter = pf[si];
                    pf[si] = &.{};
                } else if (filter_slice) |full_filter| {
                    const filtered = try qt.filterKeysForShard(a, env.meta, sid, stage.target_kind, full_filter);
                    if (filtered.len == 0) {
                        a.free(filtered);
                        continue;
                    }
                    shard_filter = filtered;
                }
                errdefer if (shard_filter) |sf| a.free(sf);
                try remote_entries.append(a, .{ .shard_id = sid, .filter = shard_filter, .filter_ids = null });
            }
        }
    }

    const LocalExpandTask = struct {
        a: A,
        env: ExecutionEnv,
        gen: *Generation,
        read_ts: hlc.Timestamp,
        stage: rels.Stage,
        parent_kind: []const u8,
        filter_slice: ?[]const []const u8,
        filter_ids: ?[]const u64,
        sip_filter: ?*const sip_mod.SipFilter,
        shared_work: *std.atomic.Value(usize),
        arena: std.heap.ArenaAllocator,
        keys: []const []const u8 = &.{},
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
            const ta = self.arena.allocator();
            const eval_ms = hlc.physicalMs(self.read_ts);
            var pending_work: usize = 1;
            try qt.chargeJoinWorkShared(self.env, self.shared_work, &pending_work);
            if (self.stage.direction == .outgoing) {
                const cur = self.shared_work.load(.monotonic);
                if (cur >= self.env.work_units) return error.QueryTooComplex;
                const rem = self.env.work_units - cur;
                var scope = execution.Scope{ .cancelled = self.env.cancelled, .max_work = rem, .local_only = true };
                scope.enterWithParent(null);
                defer scope.leave();
                if (self.filter_ids) |tids| {
                    self.keys = try self.gen.collectLiveIncomingSourcesByStableIdsWithSipAt(
                        self.stage.field,
                        self.parent_kind,
                        tids,
                        self.sip_filter,
                        eval_ms,
                        ta,
                        ta,
                    );
                } else {
                    self.keys = try self.gen.collectLiveIncomingSourcesWithSipAt(
                        self.stage.field,
                        self.parent_kind,
                        self.filter_slice,
                        self.sip_filter,
                        eval_ms,
                        ta,
                        ta,
                    );
                }
                var delta = @max(@as(usize, 1), scope.work.load(.monotonic));
                try qt.chargeJoinWorkShared(self.env, self.shared_work, &delta);
            } else {
                var known_rel = false;
                for (self.gen.schema().relations) |sr| {
                    if (std.mem.eql(u8, sr.name, self.stage.field)) {
                        known_rel = true;
                        break;
                    }
                }
                if (!known_rel) return;
                var local_targets = std.ArrayList([]const u8).empty;
                defer local_targets.deinit(self.a);
                if (self.filter_slice) |fs| {
                    try local_targets.appendSlice(self.a, fs);
                } else {
                    var parts = self.gen.native().iterator();
                    while (parts.next()) |part| {
                        const reader = part.snapshot.reader();
                        for (reader.segments, 0..) |*segment, seg_idx| {
                            const sk = part.key_order.segmentKeys(@intCast(seg_idx));
                            for (sk.entries) |entry| {
                                pending_work += 1;
                                if (pending_work >= 256) {
                                    try qt.chargeJoinWorkShared(self.env, self.shared_work, &pending_work);
                                }
                                if (segment.isDeleted(entry.address.doc)) continue;
                                try local_targets.append(self.a, entry.key);
                            }
                        }
                    }
                    if (pending_work != 0) try qt.chargeJoinWorkShared(self.env, self.shared_work, &pending_work);
                    qt.sortAndDedupKeys(&local_targets);
                }
                if (local_targets.items.len != 0) {
                    const cur = self.shared_work.load(.monotonic);
                    if (cur >= self.env.work_units) return error.QueryTooComplex;
                    const rem = self.env.work_units - cur;
                    var lres = try lookup.execute(self.a, self.gen, .{
                        .keys = local_targets.items,
                        .relation = .{ .field = self.stage.field, .direction = .outgoing, .kind = self.parent_kind },
                        .distinct_edges = true,
                        .eval_ms = eval_ms,
                    }, rem, self.env.cancelled);
                    defer lres.deinit();
                    if (lres.next != null) return error.QueryTooComplex;
                    var delta: usize = 1 + local_targets.items.len;
                    try qt.chargeJoinWorkShared(self.env, self.shared_work, &delta);
                    var out_keys: std.ArrayList([]const u8) = .empty;
                    for (lres.rows) |row| {
                        if (row.incarnation == null) continue;
                        for (row.edges) |edge| {
                            if (!std.mem.eql(u8, edge.kind, self.parent_kind)) continue;
                            if (self.sip_filter) |f| if (!f.contains(key_dict.stableKeyId(self.parent_kind, edge.key))) continue;
                            try out_keys.append(ta, try ta.dupe(u8, edge.key));
                        }
                    }
                    self.keys = out_keys.items;
                }
            }
        }

        fn deinit(self: *@This()) void {
            self.arena.deinit();
        }
    };

    const sip_ptr: ?*const sip_mod.SipFilter = if (parent_sip) |s| s.filter else null;
    const local_tasks = try a.alloc(LocalExpandTask, local_entries.items.len);
    for (local_entries.items, local_tasks) |le, *tk| {
        tk.* = .{
            .a = a,
            .env = env,
            .gen = le.gen,
            .read_ts = read_ts,
            .stage = stage,
            .parent_kind = parent_kind,
            .filter_slice = le.filter orelse filter_slice,
            .filter_ids = le.filter_ids,
            .sip_filter = sip_ptr,
            .shared_work = ctx.work_used,
            .arena = std.heap.ArenaAllocator.init(a),
        };
    }
    defer {
        for (local_tasks) |*tk| tk.deinit();
        a.free(local_tasks);
    }

    var remote_results: std.ArrayList([][]u8) = .empty;
    defer {
        for (remote_results.items) |keys| {
            for (keys) |k| a.free(k);
            a.free(keys);
        }
        remote_results.deinit(a);
    }

    const use_local_parallel = env.local_exec != null and
        (local_tasks.len >= 2 or (local_tasks.len == 1 and remote_entries.items.len >= 1 and !env.local_exec.?.isCurrent()));
    const overlap_remote = use_local_parallel and remote_entries.items.len >= 1 and !env.local_exec.?.isCurrent();

    var local_group = if (env.local_exec) |ex| qt.ParallelGroup(LocalExpandTask){ .exec = ex } else null;
    defer if (local_group) |*g| g.join();

    if (use_local_parallel) {
        const ext_busy = if (overlap_remote) env.externalBusy() -| 1 else env.externalBusy();
        local_group.?.dispatchStealable(local_tasks, if (overlap_remote) 0 else 1, ext_busy);
        if (!overlap_remote) {
            local_group.?.runInline(local_tasks);
            local_group.?.join();
        }
    } else {
        for (local_tasks) |*tk| LocalExpandTask.execute(tk);
    }

    if (!overlap_remote) {
        for (local_tasks) |tk| {
            if (tk.err) |e| return e;
        }
    }

    if (remote_entries.items.len != 0) {
        const rem_rpc = try ctx.remainingWork();
        const rpc = env.remote_rpc.?;
        const sip_wire: ?[]const u8 = if (parent_sip) |s| s.wire else null;
        const sids = try a.alloc(u64, remote_entries.items.len);
        defer a.free(sids);
        const reqs = try a.alloc(qt.RemoteRelationReq, remote_entries.items.len);
        defer a.free(reqs);
        for (remote_entries.items, sids, reqs) |re, *sid_dst, *req_dst| {
            sid_dst.* = re.shard_id;
            req_dst.* = .{
                .field = stage.field,
                .direction = stage.direction,
                .source_kind = parent_kind,
                .filter_keys = re.filter,
                .filter_target_ids = re.filter_ids,
                .sip_filter = sip_wire,
                .stage_query = null,
                .work_units = rem_rpc,
            };
        }
        var remote_charge: usize = 0;
        {
            const batch_keys = try rpc.expand_relation(rpc.context, a, sids, read_ts, reqs, env.cancelled);
            errdefer {
                for (batch_keys) |keys| {
                    for (keys) |k| a.free(k);
                    a.free(keys);
                }
                a.free(batch_keys);
            }
            if (batch_keys.len != remote_entries.items.len) return error.RemoteRpcFailed;
            remote_charge = batch_keys.len;
            try remote_results.ensureTotalCapacity(a, batch_keys.len);
            for (batch_keys) |keys| {
                remote_charge +|= keys.len;
                remote_results.appendAssumeCapacity(keys);
            }
            a.free(batch_keys);
        }
        try ctx.charge(remote_charge);
    }

    if (overlap_remote) {
        local_group.?.runInline(local_tasks);
        local_group.?.join();
    }

    for (local_tasks) |tk| {
        if (tk.err) |e| return e;
    }

    var total_keys: usize = 0;
    for (local_tasks) |tk| total_keys += tk.keys.len;
    for (remote_results.items) |keys| total_keys += keys.len;
    try matched.ensureUnusedCapacity(total_keys);

    for (local_tasks) |tk| {
        for (tk.keys) |src_key| {
            try matched.putDupedAssumeCapacity(src_key);
        }
    }
    for (remote_results.items) |keys| {
        for (keys) |k| {
            try matched.putDupedAssumeCapacity(k);
        }
    }
    return matched;
}

pub fn collectAllLiveKeysForKind(a: A, env: ExecutionEnv, kind: []const u8, read_ts: hlc.Timestamp) !KeySet {
    var shared_work = std.atomic.Value(usize).init(0);
    return collectAllLiveKeysForKindShared(a, env, kind, read_ts, null, &shared_work);
}

fn collectAllLiveKeysForKindShared(
    a: A,
    env: ExecutionEnv,
    kind: []const u8,
    read_ts: hlc.Timestamp,
    parent_sip: ?*const SipView,
    shared_work_used: *std.atomic.Value(usize),
) !KeySet {
    var shard_ids = try qt.collectShardIdsForKinds(a, env.meta, &.{kind});
    defer shard_ids.deinit(a);
    var set = KeySet.init(a);
    errdefer set.deinit();

    var local_gens: std.ArrayList(*Generation) = .empty;
    defer {
        for (local_gens.items) |g| g.release();
        local_gens.deinit(a);
    }
    var remote_shards: std.ArrayList(u64) = .empty;
    defer remote_shards.deinit(a);

    for (shard_ids.items) |sid| {
        if (qt.findShardHandle(env.local_shards, sid)) |sh| {
            const gen = switch (try sh.acquireGenerationAt(read_ts)) {
                .ready => |g| g,
                .wait => return error.SnapshotNotReady,
                .stale => return error.StaleSnapshot,
            };
            errdefer gen.release();
            try local_gens.append(a, gen);
        } else {
            if (env.remote_rpc == null) return error.IncompleteCoverage;
            try remote_shards.append(a, sid);
        }
    }

    const LocalLiveKeysTask = struct {
        a: A,
        env: ExecutionEnv,
        gen: *Generation,
        kind: []const u8,
        sip_filter: ?*const sip_mod.SipFilter,
        eval_ms: u64,
        shared_work_used: *std.atomic.Value(usize),
        keys: std.ArrayList([]const u8) = .empty,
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
            var pending_work: usize = 1;
            try qt.chargeJoinWorkShared(self.env, self.shared_work_used, &pending_work);
            if (self.sip_filter == null) {
                try self.keys.ensureTotalCapacity(self.a, @as(usize, @intCast(self.gen.statistics().documents)));
            }
            const check_ttl = self.gen.hasExpiredAt(self.eval_ms);
            var scan_opt: ?Generation.Scan = if (check_ttl) Generation.Scan.init(self.a, self.gen) else null;
            defer if (scan_opt) |*s| s.deinit();
            var parts = self.gen.native().iterator();
            while (parts.next()) |part| {
                const reader = part.snapshot.reader();
                for (reader.segments, 0..) |*segment, seg_idx| {
                    const sk = part.key_order.segmentKeys(@intCast(seg_idx));
                    for (sk.entries) |entry| {
                        pending_work += 1;
                        if (pending_work >= 256) {
                            try qt.chargeJoinWorkShared(self.env, self.shared_work_used, &pending_work);
                        }
                        if (segment.isDeleted(entry.address.doc)) continue;
                        if (self.sip_filter) |f| if (!f.contains(key_dict.stableKeyId(self.kind, entry.key))) continue;
                        if (scan_opt) |*sc| {
                            if (try sc.entityAt(entry.key, self.eval_ms) == null) continue;
                        }
                        try self.keys.append(self.a, entry.key);
                    }
                }
            }
            if (pending_work != 0) try qt.chargeJoinWorkShared(self.env, self.shared_work_used, &pending_work);
        }

        fn deinit(self: *@This()) void {
            self.keys.deinit(self.a);
        }
    };

    const sip_ptr: ?*const sip_mod.SipFilter = if (parent_sip) |s| s.filter else null;
    const eval_ms = hlc.physicalMs(read_ts);
    const local_tasks = try a.alloc(LocalLiveKeysTask, local_gens.items.len);
    for (local_gens.items, local_tasks) |g, *tk| {
        tk.* = .{
            .a = a,
            .env = env,
            .gen = g,
            .kind = kind,
            .sip_filter = sip_ptr,
            .eval_ms = eval_ms,
            .shared_work_used = shared_work_used,
        };
    }
    defer {
        for (local_tasks) |*tk| tk.deinit();
        a.free(local_tasks);
    }

    var remote_replies: std.ArrayList(qt.RemoteFragmentReply) = .empty;
    defer {
        for (remote_replies.items) |*rr| rr.deinit();
        remote_replies.deinit(a);
    }

    const use_local_parallel = env.local_exec != null and
        (local_tasks.len >= 2 or (local_tasks.len == 1 and remote_shards.items.len >= 1 and !env.local_exec.?.isCurrent()));
    const overlap_remote = use_local_parallel and remote_shards.items.len >= 1 and !env.local_exec.?.isCurrent();

    var local_group = if (env.local_exec) |ex| qt.ParallelGroup(LocalLiveKeysTask){ .exec = ex } else null;
    defer if (local_group) |*g| g.join();

    if (use_local_parallel) {
        const ext_busy = if (overlap_remote) env.externalBusy() -| 1 else env.externalBusy();
        local_group.?.dispatchStealable(local_tasks, if (overlap_remote) 0 else 1, ext_busy);
        if (!overlap_remote) {
            local_group.?.runInline(local_tasks);
            local_group.?.join();
        }
    } else {
        for (local_tasks) |*tk| LocalLiveKeysTask.execute(tk);
    }

    if (!overlap_remote) {
        for (local_tasks) |tk| {
            if (tk.err) |e| return e;
        }
    }

    if (remote_shards.items.len != 0) {
        const rpc = env.remote_rpc.?;
        var pending_work: usize = remote_shards.items.len;
        try qt.chargeJoinWorkShared(env, shared_work_used, &pending_work);

        const rem_rel_work = env.work_units -| shared_work_used.load(.monotonic);
        if (rem_rel_work == 0) return error.QueryTooComplex;

        const sip_wire: ?[]const u8 = if (parent_sip) |s| s.wire else null;

        const active_reqs = try a.alloc(qt.RemoteFragmentReq, remote_shards.items.len);
        defer a.free(active_reqs);
        for (active_reqs) |*req_dst| {
            req_dst.* = .{
                .query = .match_all,
                .limit = std.math.maxInt(usize),
                .corpus_live_documents = 0,
                .corpus_fields = &.{},
                .corpus_terms = &.{},
                .corpus_term_stats = &.{},
                .allowed_keys = null,
                .sip_filter = sip_wire,
                .work_units = rem_rel_work,
                .workspace_bytes = env.workspace_bytes,
            };
        }
        if (env.cancelled) |c| if (c.load(.acquire)) return error.SearchCancelled;
        const batch_replies = try rpc.execute_fragment(rpc.context, a, remote_shards.items, read_ts, active_reqs, env.cancelled);
        errdefer {
            for (batch_replies) |*rr| rr.deinit();
            a.free(batch_replies);
        }
        if (batch_replies.len != remote_shards.items.len) return error.RemoteRpcFailed;
        try remote_replies.ensureTotalCapacity(a, batch_replies.len);
        for (batch_replies) |rr| remote_replies.appendAssumeCapacity(rr);
        a.free(batch_replies);
    }

    if (overlap_remote) {
        local_group.?.runInline(local_tasks);
        local_group.?.join();
    }

    for (local_tasks) |tk| {
        if (tk.err) |e| return e;
    }

    var total_keys: usize = 0;
    for (local_tasks) |tk| total_keys += tk.keys.items.len;
    if (sip_ptr) |f| {
        for (remote_replies.items) |rr| {
            for (rr.hits) |h| {
                if (f.contains(key_dict.stableKeyId(kind, h.key))) total_keys += 1;
            }
        }
    } else {
        for (remote_replies.items) |rr| total_keys += rr.hits.len;
    }
    try set.ensureUnusedCapacity(total_keys);

    for (local_tasks) |tk| {
        for (tk.keys.items) |k| try set.putDupedAssumeCapacity(k);
    }
    for (remote_replies.items) |rr| {
        for (rr.hits) |h| {
            if (sip_ptr) |f| if (!f.contains(key_dict.stableKeyId(kind, h.key))) continue;
            try set.putDupedAssumeCapacity(h.key);
        }
    }
    return set;
}

pub fn intersectKeySetsConst(a: A, left: *const KeySet, right: *const KeySet) !KeySet {
    var out = KeySet.init(a);
    errdefer out.deinit();
    const small: *const KeySet = if (left.count() <= right.count()) left else right;
    const large: *const KeySet = if (left.count() <= right.count()) right else left;
    try out.ensureUnusedCapacity(small.count());
    var it = small.keyIterator();
    while (it.next()) |k| {
        if (large.contains(k.*)) try out.putDupedAssumeCapacity(k.*);
    }
    return out;
}

pub const ResolvedRelations = struct {
    allocator: A,
    arena: *std.heap.ArenaAllocator,
    allowed_keys: ?KeySet = null,
    table: slot_columns.Table = .{},
    work_used: usize = 0,

    pub fn deinit(self: *ResolvedRelations) void {
        if (self.allowed_keys) |*ak| ak.deinit();
        self.arena.deinit();
        self.allocator.destroy(self.arena);
        self.* = undefined;
    }

    /// Project `self.table` down to the keys belonging to `shard_id` (preserving
    /// ascending key order and exact per-slot scalar alignment).
    pub fn sliceForShard(
        self: *const ResolvedRelations,
        out_alloc: A,
        meta: *const meta_state.MetaState,
        shard_id: u64,
        kind: []const u8,
    ) !slot_columns.Table {
        return qt.sliceSlotTableForShard(out_alloc, meta, shard_id, kind, self.table);
    }
};

fn executeLookupBatchAcrossShards(
    a: A,
    env: ExecutionEnv,
    kind: []const u8,
    sorted_keys: []const ids.EntityKey,
    values_plan: search_values.Plan,
    relation: ?lookup.Relation,
    shared_work: *std.atomic.Value(usize),
    read_ts: hlc.Timestamp,
    out_arena: A,
    out_rows: []lookup.Row,
) !void {
    std.debug.assert(sorted_keys.len == out_rows.len);
    if (sorted_keys.len == 0) return;

    var shard_ids = try qt.collectShardIdsForKinds(a, env.meta, &.{kind});
    defer shard_ids.deinit(a);
    if (shard_ids.items.len == 0) return error.IncompleteCoverage;

    const ShardGroup = struct {
        shard_id: u64,
        gen: ?*Generation = null,
        keys: std.ArrayList([]const u8) = .empty,
        ordinals: std.ArrayList(usize) = .empty,
    };
    var groups = try a.alloc(ShardGroup, shard_ids.items.len);
    for (shard_ids.items, groups) |sid, *grp| grp.* = .{ .shard_id = sid };
    defer {
        for (groups) |*grp| {
            if (grp.gen) |g| g.release();
            grp.keys.deinit(a);
            grp.ordinals.deinit(a);
        }
        a.free(groups);
    }

    for (sorted_keys, 0..) |ek, ord| {
        const digest = try ids.entityDigest(ek);
        const hash = std.mem.readInt(u64, digest[0..8], .big);
        var matched_grp: ?usize = null;
        for (groups, 0..) |grp, gi| {
            if (env.meta.placements.get(grp.shard_id)) |p| {
                if (hash >= p.range_first and hash <= p.range_last) {
                    matched_grp = gi;
                    break;
                }
            }
        }
        const gi = matched_grp orelse return error.IncompleteCoverage;
        try groups[gi].keys.append(a, ek.key);
        try groups[gi].ordinals.append(a, ord);
    }

    var local_indices: std.ArrayList(usize) = .empty;
    defer local_indices.deinit(a);
    var remote_indices: std.ArrayList(usize) = .empty;
    defer remote_indices.deinit(a);

    for (groups, 0..) |*grp, gi| {
        if (grp.keys.items.len == 0) continue;
        if (qt.findShardHandle(env.local_shards, grp.shard_id)) |sh| {
            grp.gen = switch (try sh.acquireGenerationAt(read_ts)) {
                .ready => |g| g,
                .wait => return error.SnapshotNotReady,
                .stale => return error.StaleSnapshot,
            };
            try local_indices.append(a, gi);
        } else {
            if (env.remote_rpc == null or env.remote_rpc.?.execute_lookup == null) return error.IncompleteCoverage;
            try remote_indices.append(a, gi);
        }
    }

    const LocalLookupTask = struct {
        a: A,
        env: ExecutionEnv,
        gen: *Generation,
        eval_ms: u64,
        keys: []const []const u8,
        values_plan: search_values.Plan,
        relation: ?lookup.Relation,
        shared_work: *std.atomic.Value(usize),
        res: ?lookup.Result = null,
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

        fn runInner(self: *@This()) !lookup.Result {
            const cur = self.shared_work.load(.monotonic);
            if (cur >= self.env.work_units) return error.QueryTooComplex;
            const rem = self.env.work_units - cur;

            var eff_rel = self.relation;
            if (eff_rel) |r| {
                if (r.direction == .outgoing) {
                    var known = false;
                    for (self.gen.schema().relations) |sr| {
                        if (std.mem.eql(u8, sr.name, r.field)) {
                            known = true;
                            break;
                        }
                    }
                    if (!known) eff_rel = null;
                }
            }
            var lres = try lookup.executePageWith(
                self.a,
                self.gen,
                .{
                    .keys = self.keys,
                    .values = self.values_plan,
                    .relation = eff_rel,
                    .distinct_edges = false,
                    .eval_ms = self.eval_ms,
                },
                self.env.similarities,
                std.math.maxInt(usize),
                rem,
                self.env.cancelled,
            );
            errdefer lres.deinit();
            if (lres.next != null) return error.QueryTooComplex;
            var delta: usize = 1 + self.keys.len;
            try qt.chargeJoinWorkShared(self.env, self.shared_work, &delta);
            return lres;
        }

        fn deinit(self: *@This()) void {
            if (self.res) |*r| {
                r.deinit();
                self.res = null;
            }
        }
    };

    const lookup_eval_ms = hlc.physicalMs(read_ts);
    const local_tasks = try a.alloc(LocalLookupTask, local_indices.items.len);
    for (local_indices.items, local_tasks) |gi, *tk| {
        tk.* = .{
            .a = a,
            .env = env,
            .gen = groups[gi].gen.?,
            .eval_ms = lookup_eval_ms,
            .keys = groups[gi].keys.items,
            .values_plan = values_plan,
            .relation = relation,
            .shared_work = shared_work,
        };
    }
    defer {
        for (local_tasks) |*tk| tk.deinit();
        a.free(local_tasks);
    }

    var remote_replies: std.ArrayList(qt.RemoteLookupReply) = .empty;
    defer {
        for (remote_replies.items) |*rr| rr.deinit();
        remote_replies.deinit(a);
    }

    const use_local_parallel = env.local_exec != null and
        (local_tasks.len >= 2 or (local_tasks.len == 1 and remote_indices.items.len >= 1 and !env.local_exec.?.isCurrent()));
    const overlap_remote = use_local_parallel and remote_indices.items.len >= 1 and !env.local_exec.?.isCurrent();

    var local_group = if (env.local_exec) |ex| qt.ParallelGroup(LocalLookupTask){ .exec = ex } else null;
    defer if (local_group) |*g| g.join();

    if (use_local_parallel) {
        const ext_busy = if (overlap_remote) env.externalBusy() -| 1 else env.externalBusy();
        local_group.?.dispatchStealable(local_tasks, if (overlap_remote) 0 else 1, ext_busy);
        if (!overlap_remote) {
            local_group.?.runInline(local_tasks);
            local_group.?.join();
        }
    } else {
        for (local_tasks) |*tk| LocalLookupTask.execute(tk);
    }

    if (!overlap_remote) {
        for (local_tasks) |tk| if (tk.err) |e| return e;
    }

    if (remote_indices.items.len != 0) {
        if (env.cancelled) |c| if (c.load(.acquire)) return error.SearchCancelled;
        const rpc = env.remote_rpc.?;
        const rem = env.work_units -| shared_work.load(.monotonic);
        if (rem == 0) return error.QueryTooComplex;

        const r_sids = try a.alloc(u64, remote_indices.items.len);
        defer a.free(r_sids);
        const r_reqs = try a.alloc(qt.RemoteLookupReq, remote_indices.items.len);
        defer a.free(r_reqs);
        for (remote_indices.items, r_sids, r_reqs) |gi, *sid_out, *req_out| {
            sid_out.* = groups[gi].shard_id;
            req_out.* = .{
                .keys = groups[gi].keys.items,
                .values = values_plan,
                .relation = relation,
                .work_units = rem,
            };
        }

        const batch_fn = rpc.execute_lookup orelse return error.IncompleteCoverage;
        {
            const batch = try batch_fn(rpc.context, a, r_sids, read_ts, r_reqs, env.cancelled);
            errdefer {
                for (batch) |*b| b.deinit();
                a.free(batch);
            }
            if (batch.len != r_sids.len) return error.RemoteRpcFailed;
            try remote_replies.ensureTotalCapacity(a, batch.len);
            for (batch) |b| remote_replies.appendAssumeCapacity(b);
            a.free(batch);
        }
        var delta: usize = remote_indices.items.len;
        try qt.chargeJoinWorkShared(env, shared_work, &delta);
    }

    if (overlap_remote) {
        local_group.?.runInline(local_tasks);
        local_group.?.join();
    }
    for (local_tasks) |tk| if (tk.err) |e| return e;

    // Copy returned rows into `out_arena` at their exact input ordinals.
    for (local_indices.items, local_tasks) |gi, tk| {
        const res = tk.res.?;
        const grp = groups[gi];
        if (res.rows.len != grp.keys.items.len) return error.IncompleteLookup;
        for (res.rows, grp.keys.items, grp.ordinals.items) |row, expected_key, ord| {
            if (!std.mem.eql(u8, row.key, expected_key)) return error.InvalidReadResult;
            out_rows[ord] = try search_values.copy(lookup.Row, out_arena, row);
        }
    }
    for (remote_indices.items, remote_replies.items) |gi, rr| {
        const grp = groups[gi];
        if (rr.rows.len != grp.keys.items.len) return error.IncompleteLookup;
        for (rr.rows, grp.keys.items, grp.ordinals.items) |row, expected_key, ord| {
            if (!std.mem.eql(u8, row.key, expected_key)) return error.InvalidReadResult;
            out_rows[ord] = try search_values.copy(lookup.Row, out_arena, row);
        }
    }
}

fn resolveBindingDimensions(
    sch: *const @import("../source/schema.zig").Schema,
    plan: search_values.Plan,
    binding: search_values.Binding,
) !?u16 {
    switch (binding) {
        .field => |fidx| {
            if (fidx >= plan.fields.len) return null;
            const field = plan.fields[fidx];
            if (sch.native.borrow().fieldByName(field.name)) |id| {
                if (id >= sch.user_fields) return error.UnknownField;
                const vb = @import("wimble_kernel").query.prepare.value_binding;
                const core_model = @import("wimble_kernel").query.frame.model;
                const json: ?vb.JsonBinding = if (field.json) |v| .{ .path = v.path, .type = switch (v.type) {
                    inline else => |t| @field(vb.JsonBinding.Type, @tagName(t)),
                } } else null;
                const spatial: ?vb.SpatialBinding = if (field.spatial) |v| switch (v) {
                    .axis => |n| .{ .axis = n },
                    .distance => |x| .{ .distance = .{ .lat = x.lat, .lon = x.lon } },
                    .ip => .ip,
                    .tuple => .tuple,
                    .geotile => |n| .{ .geotile = n },
                } else null;
                const def = try vb.field(sch.native.borrow(), id, json, spatial);
                const actual = try core_model.Type.fromField(def);
                return actual.dimensions;
            }
            return null;
        },
        .computed => |cidx| {
            if (cidx >= plan.expressions.len) return null;
            switch (plan.expressions[cidx]) {
                .value => |inner| return resolveBindingDimensions(sch, plan, inner),
                .constant => |c| {
                    if (c.value) |val| {
                        if (val == .bytes and val.bytes.len >= 8 and val.bytes.len <= 128 and (val.bytes.len & 7) == 0) {
                            return @intCast(val.bytes.len / 8);
                        }
                    }
                    return null;
                },
                else => return null,
            }
        },
        .slot => return null,
    }
}

fn resolveSlotPointDimensions(
    a: A,
    env: ExecutionEnv,
    stage: rels.Stage,
    slot: rels.Slot,
    read_ts: hlc.Timestamp,
    values: []const ?search_values.Scalar,
) !u16 {
    const out_kind = rels.outputKind(slot);
    switch (out_kind) {
        .point, .i64_point, .u64_point => {},
        else => return 0,
    }
    if (slot.projection < stage.values.projection.len) {
        const proj = stage.values.projection[slot.projection];
        if (env.retain_schema) |rs_fn| {
            const sch = try rs_fn(env.schema_ctx.?, stage.target_kind);
            defer sch.release();
            if (try resolveBindingDimensions(sch, stage.values, proj)) |d| {
                if (d != 0) return d;
            }
        } else {
            var sids = try qt.collectShardIdsForKinds(a, env.meta, &.{stage.target_kind});
            defer sids.deinit(a);
            for (sids.items) |sid| {
                if (qt.findShardHandle(env.local_shards, sid)) |sh| {
                    const g = switch (try sh.acquireGenerationAt(read_ts)) {
                        .ready => |gen| gen,
                        .wait => return error.SnapshotNotReady,
                        .stale => return error.StaleSnapshot,
                    };
                    defer g.release();
                    if (try resolveBindingDimensions(g.schema(), stage.values, proj)) |d| {
                        if (d != 0) return d;
                    }
                    break;
                }
            }
        }
    }
    for (values) |val_opt| {
        if (val_opt) |val| {
            if (val == .bytes and val.bytes.len >= 8 and val.bytes.len <= 128 and (val.bytes.len & 7) == 0) {
                return @intCast(val.bytes.len / 8);
            }
        }
    }
    return 1;
}

/// Evaluate `raw_plan` (including `relations.slots` reductions via `Frontier`)
/// at exact `read_ts` across all participating shards.
/// When `candidate_keys` is provided (e.g. post-fusion `candidate_window` hits),
/// `Frontier` expands ONLY `candidate_keys` instead of the entire root corpus.
pub fn evaluateRelationsWithSlots(
    a: A,
    env: ExecutionEnv,
    raw_plan: rels.Plan,
    root_kind: []const u8,
    read_ts: hlc.Timestamp,
    candidate_keys: ?[]const []const u8,
    stage_filter: StageFilterFn,
) !ResolvedRelations {
    if (env.work_units == 0) return error.InvalidQueryBudget;

    const out_arena = try a.create(std.heap.ArenaAllocator);
    errdefer a.destroy(out_arena);
    out_arena.* = .init(a);
    errdefer out_arena.deinit();
    const oa = out_arena.allocator();

    var allowed_opt: ?KeySet = null;
    errdefer if (allowed_opt) |*ak| ak.deinit();

    var shared_work = std.atomic.Value(usize).init(0);

    var sorted_keys_list: std.ArrayList([]const u8) = .empty;
    defer sorted_keys_list.deinit(a);

    if (candidate_keys) |ckeys| {
        for (ckeys) |k| try sorted_keys_list.append(a, try oa.dupe(u8, k));
        qt.sortAndDedupKeys(&sorted_keys_list);
    } else {
        var root_set = if (raw_plan.root != null)
            try evaluateRelationsPlanShared(a, env, raw_plan, root_kind, read_ts, null, stage_filter, &shared_work)
        else
            try collectAllLiveKeysForKindShared(a, env, root_kind, read_ts, null, &shared_work);
        errdefer root_set.deinit();

        try sorted_keys_list.ensureTotalCapacity(a, root_set.count());
        var kit = root_set.keyIterator();
        while (kit.next()) |k| {
            sorted_keys_list.appendAssumeCapacity(try oa.dupe(u8, k.*));
        }
        qt.sortAndDedupKeys(&sorted_keys_list);

        if (raw_plan.root != null) {
            allowed_opt = root_set;
        } else {
            root_set.deinit();
        }
    }

    const sorted_keys = try oa.dupe([]const u8, sorted_keys_list.items);
    if (raw_plan.slots.len == 0) {
        return .{
            .allocator = a,
            .arena = out_arena,
            .allowed_keys = allowed_opt,
            .table = .{ .keys = sorted_keys, .columns = &.{} },
            .work_used = shared_work.load(.monotonic),
        };
    }

    const norm = try relation_plan.normalize(oa, a, raw_plan);
    if (sorted_keys.len == 0) {
        const empty_cols = try oa.alloc(slot_columns.Column, norm.slots.len);
        for (norm.slots, empty_cols, 0..) |slot, *col, idx| {
            col.* = .{
                .slot = @intCast(idx),
                .kind = rels.outputKind(slot),
                .dimensions = try resolveSlotPointDimensions(a, env, norm.stages[slot.stage], slot, read_ts, &.{}),
                .values = &.{},
            };
        }
        return .{
            .allocator = a,
            .arena = out_arena,
            .allowed_keys = allowed_opt,
            .table = .{ .keys = sorted_keys, .columns = empty_cols },
            .work_used = shared_work.load(.monotonic),
        };
    }

    const root_entities = try a.alloc(ids.EntityKey, sorted_keys.len);
    defer a.free(root_entities);
    for (sorted_keys, root_entities) |k, *ek| ek.* = .{ .kind = root_kind, .key = k };

    var frontier: frontier_mod.Frontier = blk_f: {
        const rem_init = env.work_units -| shared_work.load(.monotonic);
        if (rem_init == 0) return error.QueryTooComplex;
        var init_scope = execution.Scope{ .cancelled = env.cancelled, .max_work = rem_init, .local_only = true };
        init_scope.enterWithParent(null);
        defer init_scope.leave();
        const f = try frontier_mod.Frontier.create(a, norm, root_entities);
        _ = shared_work.fetchAdd(init_scope.work.load(.monotonic), .monotonic);
        break :blk_f f;
    };
    defer frontier.deinit();

    var stage_scratch = std.heap.ArenaAllocator.init(a);
    defer stage_scratch.deinit();

    for (norm.stages, 0..) |st, s| {
        defer _ = stage_scratch.reset(.retain_capacity);
        const sa = stage_scratch.allocator();
        const parent_kind = if (st.input) |p| norm.stages[p].target_kind else root_kind;

        const parent_keys = blk_pk: {
            const rem = env.work_units -| shared_work.load(.monotonic);
            if (rem == 0) return error.QueryTooComplex;
            var sc = execution.Scope{ .cancelled = env.cancelled, .max_work = rem, .local_only = true };
            sc.enterWithParent(null);
            defer sc.leave();
            const pk = try frontier.inputKeys(sa, s);
            _ = shared_work.fetchAdd(sc.work.load(.monotonic), .monotonic);
            break :blk_pk pk;
        };

        var exp = try frontier_mod.Expansion.init(&frontier, s);
        defer exp.deinit();

        if (parent_keys.len != 0) {
            const parent_rows = try sa.alloc(lookup.Row, parent_keys.len);
            try executeLookupBatchAcrossShards(
                a,
                env,
                parent_kind,
                parent_keys,
                .{},
                .{
                    .field = st.field,
                    .direction = switch (st.direction) {
                        .outgoing => .outgoing,
                        .incoming => .incoming,
                    },
                    .kind = st.target_kind,
                },
                &shared_work,
                read_ts,
                sa,
                parent_rows,
            );
            const rem = env.work_units -| shared_work.load(.monotonic);
            if (rem == 0) return error.QueryTooComplex;
            var sc = execution.Scope{ .cancelled = env.cancelled, .max_work = rem, .local_only = true };
            sc.enterWithParent(null);
            defer sc.leave();
            for (parent_rows) |prow| {
                try exp.append(parent_kind, prow);
            }
            _ = shared_work.fetchAdd(sc.work.load(.monotonic), .monotonic);
        }

        // Always resolve `pendingKeys` on `st.target_kind`'s owning shards at `read_ts`
        // (never short-circuiting `.incoming_sources` without verifying source entity
        // liveness & TTL expiration on `st.target_kind` across shards, `[C-3]`!).
        {
            const pending = blk_pend: {
                const rem = env.work_units -| shared_work.load(.monotonic);
                if (rem == 0) return error.QueryTooComplex;
                var sc = execution.Scope{ .cancelled = env.cancelled, .max_work = rem, .local_only = true };
                sc.enterWithParent(null);
                defer sc.leave();
                const pk = try frontier.pendingKeys(sa);
                _ = shared_work.fetchAdd(sc.work.load(.monotonic), .monotonic);
                break :blk_pend pk;
            };

            var selection = try frontier_mod.Selection.init(a, pending.len);
            defer selection.deinit();

            if (pending.len != 0) {
                var query_matched_opt: ?KeySet = null;
                defer if (query_matched_opt) |*qm| qm.deinit();
                if (st.query) |qp| {
                    var pend_set = KeySet.init(a);
                    defer pend_set.deinit();
                    try pend_set.ensureUnusedCapacity(pending.len);
                    for (pending) |pk| try pend_set.putDupedAssumeCapacity(pk.key);

                    var sub_env = env;
                    sub_env.work_units = env.work_units -| shared_work.load(.monotonic);
                    if (sub_env.work_units == 0) return error.QueryTooComplex;
                    var sres = try stage_filter(a, sub_env, st.target_kind, read_ts, .{ .plan = qp }, .{}, &pend_set);
                    defer sres.deinit();

                    var qm = KeySet.init(a);
                    errdefer qm.deinit();
                    try qm.ensureUnusedCapacity(sres.hits.len);
                    for (sres.hits) |h| try qm.putDupedAssumeCapacity(h.key);
                    query_matched_opt = qm;
                }

                const target_rows = try sa.alloc(lookup.Row, pending.len);
                try executeLookupBatchAcrossShards(
                    a,
                    env,
                    st.target_kind,
                    pending,
                    st.values,
                    null,
                    &shared_work,
                    read_ts,
                    sa,
                    target_rows,
                );

                const rem = env.work_units -| shared_work.load(.monotonic);
                if (rem == 0) return error.QueryTooComplex;
                var sc = execution.Scope{ .cancelled = env.cancelled, .max_work = rem, .local_only = true };
                sc.enterWithParent(null);
                defer sc.leave();
                for (target_rows, 0..) |trow, ord| {
                    var eff_row = trow;
                    if (query_matched_opt) |*qm| {
                        if (!qm.contains(trow.key)) {
                            eff_row.matched = false;
                            eff_row.values = &.{};
                        }
                    }
                    try selection.capture(frontier.arena(), ord, eff_row);
                }
                _ = shared_work.fetchAdd(sc.work.load(.monotonic), .monotonic);
            }

            const rem = env.work_units -| shared_work.load(.monotonic);
            if (rem == 0) return error.QueryTooComplex;
            var sc = execution.Scope{ .cancelled = env.cancelled, .max_work = rem, .local_only = true };
            sc.enterWithParent(null);
            defer sc.leave();
            try frontier.resolve(s, &selection);
            _ = shared_work.fetchAdd(sc.work.load(.monotonic), .monotonic);
        }
    }

    const cols = blk_cols: {
        const rem = env.work_units -| shared_work.load(.monotonic);
        if (rem == 0) return error.QueryTooComplex;
        var sc = execution.Scope{ .cancelled = env.cancelled, .max_work = rem, .local_only = true };
        sc.enterWithParent(null);
        defer sc.leave();
        if (candidate_keys == null and norm.root != null) {
            const elig = try frontier.eligibility(a);
            defer a.free(elig);
            if (allowed_opt) |*ak| {
                for (sorted_keys, elig) |k, ok| {
                    if (!ok) _ = ak.map.remove(k);
                }
            }
        }
        const computed = try frontier.columns(oa);
        _ = shared_work.fetchAdd(sc.work.load(.monotonic), .monotonic);
        break :blk_cols computed;
    };

    const typed_cols = try oa.alloc(slot_columns.Column, cols.len);
    for (norm.slots, cols, typed_cols) |slot, c, *dst| {
        dst.* = .{
            .slot = c.slot,
            .kind = c.kind,
            .dimensions = try resolveSlotPointDimensions(a, env, norm.stages[slot.stage], slot, read_ts, c.values),
            .values = c.values,
        };
    }

    return .{
        .allocator = a,
        .arena = out_arena,
        .allowed_keys = allowed_opt,
        .table = .{ .keys = sorted_keys, .columns = typed_cols },
        .work_used = shared_work.load(.monotonic),
    };
}

test "ZS-373 32-stage diamond relation DAG evaluates in linear time with bounded work" {
    const a = std.testing.allocator;
    const hlc_snapshot = @import("../query/hlc_snapshot.zig");
    var clk = hlc.Clock{ .io = std.testing.io };
    var router = hlc_snapshot.SnapshotRouter.init(a, 1, &clk);
    defer router.deinit();
    var meta = meta_state.MetaState.init(a);
    defer meta.deinit();

    // Build a TRUE non-collapsible 32-level diamond DAG that survives `relation_plan.normalize`:
    //   cond[0] = exists(stage 0)
    //   level k (1..32):
    //     left_k  = exists(stage 0, where = root_{k-1})
    //     right_k = exists(stage 1, where = root_{k-1})
    //     root_k  = disjunction(left_k, right_k)
    // This produces 97 normalized conditions with 2^32 distinct root-to-leaf paths.
    // Without `EvalContext` DAG memoization, evaluating `root_32` requires > 4 billion steps!
    const stages = [_]rels.Stage{
        .{ .field = "edge_a", .direction = .outgoing, .target_kind = "article" },
        .{ .field = "edge_b", .direction = .outgoing, .target_kind = "article" },
    };
    var conds: [1 + 32 * 3]rels.Condition = undefined;
    conds[0] = .{ .exists = .{ .stage = 0 } };
    var prev_root: u32 = 0;
    for (0..32) |lvl| {
        const base: u32 = @intCast(1 + lvl * 3);
        conds[base] = .{ .exists = .{ .stage = 0, .where = prev_root } };
        conds[base + 1] = .{ .exists = .{ .stage = 1, .where = prev_root } };
        conds[base + 2] = .{ .disjunction = .{ .left = base, .right = base + 1 } };
        prev_root = base + 2;
    }
    const plan = rels.Plan{ .stages = &stages, .conditions = &conds, .root = prev_root };
    const noopStageFilter = struct {
        fn run(alloc: A, _: ExecutionEnv, _: []const u8, read_ts: hlc.Timestamp, _: logical.Query, _: search_values.Plan, _: ?*const KeySet) anyerror!qt.SearchOutput {
            return .{ .allocator = alloc, .read_ts = read_ts, .total_count = 0, .hits = &.{} };
        }
    }.run;

    const env = ExecutionEnv{
        .router = &router,
        .meta = &meta,
        .local_shards = &.{},
        .work_units = 2048,
    };
    const res = try evaluateRelationsPlanWithWork(a, env, plan, "article", 1, null, noopStageFilter);
    var ks = res.keys;
    defer ks.deinit();
    try std.testing.expectEqual(@as(usize, 0), ks.count());
    try std.testing.expect(res.work_used >= 97 and res.work_used <= 512);

    // Exhausting a tiny work budget fails closed with `error.QueryTooComplex`.
    var tiny_env = env;
    tiny_env.work_units = 20;
    try std.testing.expectError(error.QueryTooComplex, evaluateRelationsPlanWithWork(a, tiny_env, plan, "article", 1, null, noopStageFilter));

    // Shared `.conjunction` diamond DAG (135 conditions, `s0` `.incoming` -> KeySet `evalCondition` path):
    // `E/X/Y` are `.not(...)` (rank 4 > disjunction rank 3), so `P_k`/`Q_k` MUST evaluate `J_k` first
    // and `J_k` MUST evaluate `D_{k-1}` first!
    // Without stopping `flattenConjunction` at shared `J_k` (`ref_count == 2`), `P_k` and `Q_k` both
    // flatten past `J_k` into uncached `D_{k-1}`, causing 2^32 evaluations and `error.QueryTooComplex`.
    const conj_stages = [_]rels.Stage{
        .{ .field = "rev", .direction = .incoming, .target_kind = "article" },
        .{ .field = "edge_e", .direction = .outgoing, .target_kind = "article" },
        .{ .field = "edge_x", .direction = .outgoing, .target_kind = "article" },
        .{ .field = "edge_y", .direction = .outgoing, .target_kind = "article" },
    };
    var conj_conds: [7 + 32 * 4]rels.Condition = undefined;
    conj_conds[0] = .{ .exists = .{ .stage = 0 } }; // D_0 (rank 2)
    conj_conds[1] = .{ .exists = .{ .stage = 1 } };
    conj_conds[2] = .{ .exists = .{ .stage = 2 } };
    conj_conds[3] = .{ .exists = .{ .stage = 3 } };
    conj_conds[4] = .{ .not = 1 }; // E (rank 4)
    conj_conds[5] = .{ .not = 2 }; // X (rank 4)
    conj_conds[6] = .{ .not = 3 }; // Y (rank 4)
    var prev_d: u32 = 0;
    for (0..32) |lvl| {
        const base: u32 = @intCast(7 + lvl * 4);
        conj_conds[base] = .{ .conjunction = .{ .left = prev_d, .right = 4 } }; // J_k (shared!)
        conj_conds[base + 1] = .{ .conjunction = .{ .left = base, .right = 5 } }; // P_k
        conj_conds[base + 2] = .{ .conjunction = .{ .left = base, .right = 6 } }; // Q_k
        conj_conds[base + 3] = .{ .disjunction = .{ .left = base + 1, .right = base + 2 } }; // D_k
        prev_d = base + 3;
    }
    const conj_plan = rels.Plan{ .stages = &conj_stages, .conditions = &conj_conds, .root = prev_d };
    const conj_res = try evaluateRelationsPlanWithWork(a, env, conj_plan, "article", 1, null, noopStageFilter);
    var conj_ks = conj_res.keys;
    defer conj_ks.deinit();
    try std.testing.expectEqual(@as(usize, 0), conj_ks.count());
    try std.testing.expect(conj_res.work_used >= 128 and conj_res.work_used <= 1024);
}
