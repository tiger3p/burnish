//! Distributed Shard Query Peer-RPC Transport, Wire Codecs & Inbound Handler.
//!
//! Owns the `.shard_query` protocol between `ClusterNode` query coordinators and
//! remote shard voter replicas:
//! - `waiter` / `remoteRpc`: `ExecutionEnv` bindings for `HlcQuery`
//! - `callRemoteShardQueriesParallel`: 1-RTT pipelined multi-shard fan-out with
//!   0 extra threads (`PeerRpc.startCall` + `AsyncCall.awaitUntil`) and bounded
//!   per-shard multi-replica RF failover
//! - Wire codecs & handlers for:
//!   - `op = 1`: shard lexical, multi-branch sparse IDF & live dictionary rewrite statistics
//!   - `op = 2`: shard fragment execution (lexical, exact vector, analytics, aggregates)
//!   - `op = 3`: relation expansion (incoming CSR or outgoing ForwardPack)
//!   - `op = 4`: cross-node idempotency record lookup (`lookup_request`)
//!   - `op = 5`: shard candidate-window retrieval (eligibility + full-pop count/aggregates + branch TopK)
//!   - `op = 6`: post-fusion candidate materialization (`computed_score` over global fusion `base_score`, `order`, `projection`)
//!   - `op = 7`: point entity/relation/projection batch lookup (`relations.slots`)
//!   - `op = 8`: snapshot-isolated Point-GET (`BodyStore` direct read + metadata)
//!   - `op = 9`: post-Top-K hit inspection hydration (`_source`, `highlight`, `explain`)
//!   - `op = 14`: distributed Wimble Core `AggTree` partial collection / `composite` discovery
const std = @import("std");
const A = std.mem.Allocator;
const t = @import("../consensus/types.zig");
const hlc = @import("../journal/hlc.zig");
const codec = @import("../codec.zig");
const peer_rpc = @import("peer_rpc.zig");
const shard_state = @import("../shard/shard_state.zig");
const hlc_query_corpus = @import("hlc_query_corpus.zig");
const hlc_query_types = @import("hlc_query_types.zig");
const hlc_query_window = @import("hlc_query_window.zig");
const hlc_query_agg_tree = @import("hlc_query_agg_tree.zig");
const agg_wire = @import("agg_tree_wire.zig");
const fragment = @import("../query/fragment.zig");
const lookup = @import("../query/lookup.zig");
const inspect_source = @import("../query/inspect_source.zig");
const ids = @import("../source/identity.zig");
const key_dict = @import("../read/key_dict.zig");
const csr_mod = @import("../read/relations_csr.zig");
const sip_mod = @import("../query/sip_filter.zig");
const slot_columns = @import("../query/slot_columns.zig");
const vector_query = @import("../query/vector.zig");
const gw_output = @import("../gateway/output.zig");
const Corpus = @import("wimble_kernel").query.corpus;
const sparse_core = @import("wimble_kernel").vector.prepared_sparse;
const execution = @import("wimble_kernel").runtime.execution;
const wire = @import("../../protocol/client/root.zig");
const logical = @import("../../protocol/search/query.zig");
const rels = @import("../../protocol/search/relations.zig");
const search_values = @import("../../protocol/search/values.zig");
const search_window = @import("../../protocol/search/window.zig");
const search_model = @import("../../protocol/search/model.zig");
const search_inspect = @import("../../protocol/search/inspect.zig");
const search_nested_hits = @import("../../protocol/search/nested_hits.zig");
const search_retrieve_ext = @import("../../protocol/search/retrieve_ext.zig");
const search_agg_tree = @import("../../protocol/search/agg_tree.zig");
const ClusterNode = @import("cluster_node.zig").ClusterNode;

const Generation = @import("../read/generation.zig").Generation;
const ShardWorker = @import("shard_worker.zig").ShardWorker;

/// Wire op-codes shared between coordinator RPC encoders and `onPeerShardQuery`.
/// Numeric values are wire-stable across rolling upgrades (gap at 12 reserved).
pub const ShardQueryOp = enum(u8) {
    stats = 1,
    fragment = 2,
    expand_relation = 3,
    lookup_idempotency = 4,
    window = 5,
    materialize_window = 6,
    point_lookup = 7,
    point_get = 8,
    hydrate_hits = 9,
    fetch_revisions = 10,
    query_eviction_lease = 11,
    expand_relation_stable_ids = 13,
    agg_tree = 14,
    reverse_barrier = 15,
};

/// Per-op trailing extension tag bytes (wire-stable; scoped per op to avoid ambiguity).
const FragmentExtTag = struct {
    const min_score_and_membership: u8 = 0xFE;
    const sip_filter: u8 = 0xFD;
    const agg_tree: u8 = 0xFC;
    const agg_tree_allow_missing: u8 = 0xFA;
};
const WindowExtTag = struct {
    const membership_sets: u8 = 0xFE;
    const branch_thresholds: u8 = 0xFC;
    const agg_tree: u8 = 0xFB;
    const agg_tree_allow_missing: u8 = 0xFA;
};
const MaterializeExtTag = struct {
    const rescore: u8 = 0xFD;
    const min_score: u8 = 0xFC;
    const candidate_locs: u8 = 0xFB;
};
const HydrateExtTag = struct {
    const tolerate_missing_and_ttl: u8 = 1;
    const inner_hits: u8 = 0xFE;
};
const RelExtTag = struct {
    const work_units: u8 = 0xFA;
};
const AggTreeExtTag = struct {
    const allow_missing_fields: u8 = 0xFA;
};
const ReplyExtTag = struct {
    const agg_tree_partials: u8 = 0xFA;
};

inline fn checkedU32(n: usize) !u32 {
    return std.math.cast(u32, n) orelse error.RecordTooLarge;
}

pub fn remoteRpc(node: *ClusterNode) hlc_query_types.RemoteShardRpc {
    return .{
        .context = node,
        .fetch_stats = remoteFetchStatsBatch,
        .execute_fragment = remoteExecuteFragmentBatch,
        .expand_relation = remoteExpandRelationBatch,
        .expand_relation_stable_ids = remoteExpandRelationStableIdsBatch,
        .execute_window = remoteExecuteWindowBatch,
        .materialize_window = remoteMaterializeWindowBatch,
        .execute_lookup = remoteExecuteLookupBatch,
        .hydrate_hits = remoteHydrateHitsBatch,
        .execute_agg_tree = remoteExecuteAggTreeBatch,
    };
}

pub fn waiter(node: *ClusterNode) hlc_query_types.ShardWaiter {
    return .{
        .context = node,
        .wait_closed = localWaitClosed,
        .wait_reverse_barrier = localAndRemoteWaitReverseBarrier,
    };
}

pub fn remoteLookupIdempotency(self: *ClusterNode, shard_id: u64, scoped_req_id: []const u8) !?shard_state.IdempotencyRecord {
    var w = codec.Writer{ .allocator = self.allocator };
    defer w.deinit();
    try w.int(u8, @intFromEnum(ShardQueryOp.lookup_idempotency));
    try w.int(u64, shard_id);
    try w.int(u64, 0);
    try w.blob(scoped_req_id);
    const reply = try callRemoteShardQuery(self, shard_id, w.bytes.items, 5 * std.time.ns_per_s);
    defer self.allocator.free(reply);
    var r = codec.Reader{ .bytes = reply };
    const present = (try r.int(u8)) != 0;
    if (!present) {
        try r.end();
        return null;
    }
    const rdig = (try r.take(32))[0..32].*;
    const tag = std.enums.fromInt(shard_state.OutcomeTag, try r.int(u8)) orelse return error.CorruptReply;
    const inc = (try r.take(16))[0..16].*;
    const rev = (try r.take(32))[0..32].*;
    const hts = try r.int(u64);
    const sidx = try r.int(u64);
    try r.end();
    return .{
        .request_digest = rdig,
        .tag = tag,
        .incarnation = inc,
        .revision = rev,
        .hlc_ts = hts,
        .shard_index = sidx,
    };
}

/// Resolve snapshot-isolated entity revisions (`?[32]u8`) at exact `read_ts`
/// on a remote shard (`op = 10`, used by `delete_by_query` / `update_by_query`
/// CAS target capture in `ZS-297`). Caller frees the returned slice with `a`.
pub fn remoteFetchRevisionsAt(
    self: *ClusterNode,
    a: A,
    shard_id: u64,
    read_ts: hlc.Timestamp,
    kind: []const u8,
    keys: []const []const u8,
    cancelled: ?*const std.atomic.Value(bool),
) ![]?[32]u8 {
    if (keys.len == 0) return a.alloc(?[32]u8, 0);
    var w = codec.Writer{ .allocator = self.allocator };
    defer w.deinit();
    try w.int(u8, @intFromEnum(ShardQueryOp.fetch_revisions));
    try w.int(u64, shard_id);
    try w.int(u64, read_ts);
    try w.blob(kind);
    try w.int(u32, try checkedU32(keys.len));
    for (keys) |k| try w.blob(k);

    const reply = try callRemoteShardQueryExcluding(self, shard_id, w.bytes.items, 10 * std.time.ns_per_s, null, error.ShardUnavailable, cancelled);
    defer self.allocator.free(reply);

    var r = codec.Reader{ .bytes = reply };
    const n = try r.count(1);
    if (n != keys.len) return error.CorruptReply;
    const out = try a.alloc(?[32]u8, n);
    errdefer a.free(out);
    for (out) |*dst| {
        const present = try r.int(u8);
        if (present == 1) {
            dst.* = (try r.take(32))[0..32].*;
        } else if (present == 0) {
            dst.* = null;
        } else return error.CorruptReply;
    }
    try r.end();
    return out;
}

/// Arm or release a per-task snapshot ring eviction lease (`op = 11`) across all
/// voters of `shard_id` so multi-page `by_query` scans never lose `read_ts` under
/// write bursts even across replica failover (`ZS-297`).
pub fn remoteSetSnapshotEvictionLease(
    self: *ClusterNode,
    shard_id: u64,
    task_id: [16]u8,
    lease_ns: u64,
) void {
    var remote_voters: [16]t.NodeId = undefined;
    var rv_len: usize = 0;
    var local_w: ?*@import("shard_worker.zig").ShardWorker = null;
    {
        self.raft_lock.lockUncancelable(self.io);
        defer self.raft_lock.unlock(self.io);
        local_w = self.retainLocalShardLocked(shard_id);
        if (self.meta.placements.get(shard_id)) |p| {
            for (p.voters) |v| {
                if (v != self.node_id and rv_len < remote_voters.len) {
                    remote_voters[rv_len] = v;
                    rv_len += 1;
                }
            }
        }
    }
    if (local_w) |lw| {
        defer self.releaseShardWorker(lw);
        lw.setQueryEvictionLease(task_id, lease_ns);
    }
    if (rv_len == 0) return;

    var buf: [1 + 8 + 8 + 16 + 8]u8 = undefined;
    buf[0] = @intFromEnum(ShardQueryOp.query_eviction_lease);
    std.mem.writeInt(u64, buf[1..9], shard_id, .little);
    std.mem.writeInt(u64, buf[9..17], 0, .little);
    @memcpy(buf[17..33], &task_id);
    std.mem.writeInt(u64, buf[33..41], lease_ns, .little);
    for (remote_voters[0..rv_len]) |v| {
        if (self.rpc.call(v, .shard_query, &buf, 1500 * std.time.ns_per_ms)) |rep| {
            self.allocator.free(rep);
        } else |_| {}
    }
}

fn triggerClosedAdvance(self: *ClusterNode, w: anytype, shard_id: u64, read_ts: hlc.Timestamp) void {
    if (w.currentClosedTs() >= read_ts) return;
    if (w.is_leader_atomic.load(.acquire)) {
        self.requestShardReadFence(shard_id, read_ts);
        return;
    }
    self.leader_lock.lockUncancelable(self.io);
    const leader_id = self.getShardLeaderHintLocked(shard_id) orelse 0;
    self.leader_lock.unlock(self.io);
    if (leader_id != 0 and leader_id != self.node_id) {
        self.rpc.sendReadFence(leader_id, shard_id, read_ts);
    }
}

fn localWaitClosed(ptr: *anyopaque, shard_id: u64, read_ts: hlc.Timestamp, timeout_ns: u64) anyerror!void {
    const self: *ClusterNode = @ptrCast(@alignCast(ptr));
    const w = self.retainLocalShardFast(shard_id) orelse return;
    defer self.releaseShardWorker(w);
    const capped = @min(timeout_ns, 5 * std.time.ns_per_s);
    if (w.currentClosedTs() < read_ts) triggerClosedAdvance(self, w, shard_id, read_ts);
    try w.waitClosed(read_ts, capped);
    try self.router.observeClosed(shard_id, w.currentClosedTs());
}

fn localAndRemoteWaitReverseBarrier(
    ptr: *anyopaque,
    shard_ids: []const u64,
    read_ts: hlc.Timestamp,
    timeout_ns: u64,
) anyerror!hlc.Timestamp {
    const self: *ClusterNode = @ptrCast(@alignCast(ptr));
    const reverse_coordinator = @import("reverse_coordinator.zig");
    var max_synced: hlc.Timestamp = read_ts;
    const deadline_ns = std.Io.Clock.awake.now(self.io).nanoseconds + @as(i96, @intCast(@min(timeout_ns, 5 * std.time.ns_per_s)));
    for (shard_ids) |src_sid| {
        const now = std.Io.Clock.awake.now(self.io).nanoseconds;
        if (now >= deadline_ns) return error.ReadUnavailable;
        const rem_ns: u64 = @intCast(deadline_ns - now);

        if (self.retainLocalShardFast(src_sid)) |w| {
            defer self.releaseShardWorker(w);
            if (w.is_leader_atomic.load(.acquire)) {
                if (w.currentClosedTs() < read_ts) triggerClosedAdvance(self, w, src_sid, read_ts);
                try w.waitClosed(read_ts, rem_ns);
                const synced = try reverse_coordinator.waitReverseBarrier(self, src_sid, shard_ids, read_ts, rem_ns);
                if (synced > max_synced) max_synced = synced;
                continue;
            }
        }

        // Source shard leader is remote: execute `ShardQueryOp.reverse_barrier` (`op = 15`)
        // failing over across voters until the shard leader answers or fails closed.
        var req_w = codec.Writer{ .allocator = self.allocator };
        defer req_w.deinit();
        try req_w.int(u8, @intFromEnum(ShardQueryOp.reverse_barrier));
        try req_w.int(u64, src_sid);
        try req_w.int(u64, read_ts);
        try req_w.int(u32, @intCast(@min(@max(rem_ns / std.time.ns_per_ms, 1), 5000)));
        try req_w.int(u32, try checkedU32(shard_ids.len));
        for (shard_ids) |tsid| try req_w.int(u64, tsid);

        const reply = try callRemoteShardQuery(self, src_sid, req_w.bytes.items, rem_ns);
        defer self.allocator.free(reply);
        var r = codec.Reader{ .bytes = reply };
        const synced = try r.int(u64);
        try r.end();
        if (synced > max_synced) max_synced = synced;
    }
    return max_synced;
}

fn isDeterministicQueryError(err: anyerror) bool {
    return switch (err) {
        error.QueryTooComplex,
        error.TooManyTerms,
        error.TooManyLeaves,
        error.VisitLimit,
        error.CostTooLarge,
        error.ScriptStackExceeded,
        error.SearchCancelled,
        error.ReadUnavailable,
        => true,
        else => gw_output.errorCode(err) == .invalid_input,
    };
}

fn evictLeaderHintIfMatches(self: *ClusterNode, shard_id: u64, target: t.NodeId) void {
    self.leader_lock.lockUncancelable(self.io);
    self.clearShardLeaderHintIfLocked(shard_id, target);
    self.leader_lock.unlock(self.io);
}

/// Execute a `.shard_query` RPC against a remote shard with automatic
/// multi-replica failover across ALL RF voters, evicting stale leader hints
/// immediately on transport or timeout failure.
fn callRemoteShardQuery(self: *ClusterNode, shard_id: u64, payload: []const u8, timeout_ns: u64) ![]u8 {
    return callRemoteShardQueryExcluding(self, shard_id, payload, timeout_ns, null, error.ShardUnavailable, null);
}

fn callRemoteShardQueryExcluding(
    self: *ClusterNode,
    shard_id: u64,
    payload: []const u8,
    timeout_ns: u64,
    skip_node: ?t.NodeId,
    prev_err: anyerror,
    cancelled: ?*const std.atomic.Value(bool),
) ![]u8 {
    var candidates: [16]t.NodeId = undefined;
    var cand_n: usize = 0;

    var voters_buf: [8]t.NodeId = undefined;
    const rt = self.copyShardRouteFast(shard_id, &voters_buf);
    if (!rt.found) return error.UnknownShard;
    if (rt.gossip_hint) |h| {
        if (h != 0 and h != self.node_id and (skip_node == null or h != skip_node.?)) {
            candidates[cand_n] = h;
            cand_n += 1;
        }
    }
    for (voters_buf[0..rt.voters_n]) |v| {
        if (v == self.node_id or (skip_node != null and v == skip_node.?) or cand_n >= candidates.len) continue;
        var dup = false;
        for (candidates[0..cand_n]) |c| if (c == v) {
            dup = true;
            break;
        };
        if (!dup) {
            candidates[cand_n] = v;
            cand_n += 1;
        }
    }
    if (cand_n == 0) return if (skip_node != null) prev_err else error.IncompleteCoverage;

    var last_err: anyerror = prev_err;
    var saw_stale = (prev_err == error.StaleSnapshot);
    const start_ns = std.Io.Clock.awake.now(self.io).nanoseconds;
    const deadline_ns = start_ns + @as(i96, @intCast(timeout_ns));
    const per_try_cap = @min(timeout_ns, @max(timeout_ns / cand_n, 1500 * std.time.ns_per_ms));
    for (candidates[0..cand_n]) |target| {
        if (cancelled) |c| if (c.load(.acquire)) return error.SearchCancelled;
        const now = std.Io.Clock.awake.now(self.io).nanoseconds;
        if (now >= deadline_ns) break;
        const rem_ns: u64 = @intCast(deadline_ns - now);
        const attempt_timeout = @min(rem_ns, per_try_cap);
        if (self.rpc.call(target, .shard_query, payload, attempt_timeout)) |reply| {
            return reply;
        } else |err| {
            if (isDeterministicQueryError(err) or err == error.PeerClosed) return err;
            if (err == error.StaleSnapshot) saw_stale = true;
            last_err = err;
            evictLeaderHintIfMatches(self, shard_id, target);
        }
    }
    return if (saw_stale) error.StaleSnapshot else last_err;
}

/// Pipelined 1-RTT parallel `.shard_query` fan-out across `shard_ids[0..N]`
/// with 0 extra threads (`PeerRpc.startCall` + `AsyncCall.awaitUntil`) and
/// per-shard RF replica failover. Caller frees each `out[i]` and `out` with
/// `self.allocator`.
fn callRemoteShardQueriesParallel(
    self: *ClusterNode,
    shard_ids: []const u64,
    payloads: []const []const u8,
    timeout_ns: u64,
    cancelled: ?*const std.atomic.Value(bool),
) ![][]u8 {
    std.debug.assert(shard_ids.len == payloads.len);
    const n = shard_ids.len;
    if (cancelled) |c| if (c.load(.acquire)) return error.SearchCancelled;
    if (n == 0) return self.allocator.alloc([]u8, 0);
    if (n == 1) {
        const one = try callRemoteShardQueryExcluding(self, shard_ids[0], payloads[0], timeout_ns, null, error.ShardUnavailable, cancelled);
        errdefer self.allocator.free(one);
        const out = try self.allocator.alloc([]u8, 1);
        out[0] = one;
        return out;
    }

    const Slot = struct {
        target: t.NodeId = 0,
        cand_count: usize = 0,
        handle: ?peer_rpc.PeerRpc.AsyncCall = null,
        initial_err: ?anyerror = null,
        reply: ?[]u8 = null,
    };
    const slots = try self.allocator.alloc(Slot, n);
    for (slots) |*s| s.* = .{};
    defer {
        for (slots) |*s| {
            if (s.handle) |*h| h.cancel(self.rpc);
            if (s.reply) |bytes| self.allocator.free(bytes);
        }
        self.allocator.free(slots);
    }

    {
        self.leader_lock.lockUncancelable(self.io);
        defer self.leader_lock.unlock(self.io);
        for (shard_ids, slots) |sid, *s| {
            if (self.getShardLeaderHintLocked(sid)) |h| {
                if (h != 0 and h != self.node_id) s.target = h;
            }
            var found = false;
            var non_local: usize = 0;
            var first_voter: t.NodeId = 0;
            var hint_in_voters = false;
            for (self.route_cache.items) |re| {
                if (re.shard_id == sid) {
                    found = true;
                    for (re.voters[0..re.voters_len]) |v| {
                        if (v == self.node_id) continue;
                        non_local += 1;
                        if (first_voter == 0) first_voter = v;
                        if (v == s.target) hint_in_voters = true;
                    }
                    break;
                }
            }
            if (!found) return error.UnknownShard;
            if (s.target != 0 and !hint_in_voters) non_local += 1;
            if (s.target == 0) s.target = first_voter;
            if (s.target == 0 or non_local == 0) return error.IncompleteCoverage;
            s.cand_count = non_local;
        }
    }

    for (shard_ids, payloads, slots) |sid, payload, *s| {
        if (cancelled) |c| if (c.load(.acquire)) return error.SearchCancelled;
        if (self.rpc.startCall(s.target, .shard_query, payload)) |h| {
            s.handle = h;
        } else |err| {
            if (err == error.PeerClosed) return err;
            s.initial_err = err;
            evictLeaderHintIfMatches(self, sid, s.target);
        }
    }

    const start_ns = std.Io.Clock.awake.now(self.io).nanoseconds;
    const total_deadline = start_ns + @as(i96, @intCast(timeout_ns));
    for (shard_ids, slots) |sid, *s| {
        if (cancelled) |c| if (c.load(.acquire)) return error.SearchCancelled;
        if (s.handle) |*h| {
            const per_try = @max(timeout_ns / @max(s.cand_count, 1), 1500 * std.time.ns_per_ms);
            const slot_deadline = @min(total_deadline, start_ns + @as(i96, @intCast(per_try)));
            if (h.awaitUntil(self.rpc, slot_deadline)) |bytes| {
                s.handle = null;
                s.reply = bytes;
            } else |err| {
                s.handle = null;
                if (isDeterministicQueryError(err) or err == error.PeerClosed) return err;
                s.initial_err = err;
                evictLeaderHintIfMatches(self, sid, s.target);
            }
        }
    }

    for (shard_ids, payloads, slots) |sid, payload, *s| {
        if (s.reply != null) continue;
        if (cancelled) |c| if (c.load(.acquire)) return error.SearchCancelled;
        const now = std.Io.Clock.awake.now(self.io).nanoseconds;
        if (now >= total_deadline) return s.initial_err orelse error.DeadlineExceeded;
        const rem_ns: u64 = @intCast(total_deadline - now);
        s.reply = try callRemoteShardQueryExcluding(
            self,
            sid,
            payload,
            rem_ns,
            s.target,
            s.initial_err orelse error.ShardUnavailable,
            cancelled,
        );
    }

    const out = try self.allocator.alloc([]u8, n);
    for (slots, out) |*s, *dst| {
        dst.* = s.reply.?;
        s.reply = null;
    }
    return out;
}

fn encodeWireVal(a: A, value: anytype) ![]u8 {
    var m = wire.bytes.Writer{};
    try search_values.write(&m, value);
    if (m.offset == 0) return &.{};
    const buf = try a.alloc(u8, m.offset);
    errdefer a.free(buf);
    var w = wire.bytes.Writer{ .bytes = buf };
    try search_values.write(&w, value);
    return buf;
}

fn encodeWireQuery(a: A, q: logical.Query) ![]u8 {
    var m = wire.bytes.Writer{};
    try logical.write(&m, q);
    const buf = try a.alloc(u8, m.offset);
    errdefer a.free(buf);
    var w = wire.bytes.Writer{ .bytes = buf };
    try logical.write(&w, q);
    return buf;
}

fn encodeRemoteStatsReq(
    a: A,
    shard_id: u64,
    read_ts: hlc.Timestamp,
    terms: []const hlc_query_corpus.TermQuery,
    sparse_queries: []const hlc_query_corpus.SparseVectorQuery,
    expansion_plans: []const logical.Query,
    work_units: usize,
) ![]u8 {
    var w = codec.Writer{ .allocator = a };
    errdefer w.deinit();
    try w.int(u8, @intFromEnum(ShardQueryOp.stats));
    try w.int(u64, shard_id);
    try w.int(u64, read_ts);
    try w.int(u64, work_units);
    try w.int(u32, try checkedU32(terms.len));
    for (terms) |tq| {
        try w.blob(tq.field);
        try w.blob(tq.term);
    }
    try w.int(u32, try checkedU32(sparse_queries.len));
    for (sparse_queries) |sq| {
        try w.blob(sq.field);
        try w.int(u32, try checkedU32(sq.dimensions.len));
        for (sq.dimensions) |dim| try w.int(u32, dim);
    }
    try w.int(u32, try checkedU32(expansion_plans.len));
    for (expansion_plans) |ep| {
        const qbuf = try encodeWireQuery(a, ep);
        defer a.free(qbuf);
        try w.blob(qbuf);
    }
    return w.bytes.toOwnedSlice(a);
}

fn decodeRemoteStatsReply(a: A, reply: []const u8) !hlc_query_corpus.ShardStatsReply {
    var r = codec.Reader{ .bytes = reply };
    const live_docs = try r.int(u64);
    const nf = try r.count(24);
    const fields = try a.alloc(hlc_query_corpus.FieldStat, nf);
    errdefer a.free(fields);
    for (fields) |*f| {
        f.* = .{ .documents = try r.int(u64), .tokens = try r.int(u64), .sum_doc_freq = try r.int(u64) };
    }
    const nt = try r.count(16);
    const tstats = try a.alloc(hlc_query_corpus.TermStat, nt);
    errdefer a.free(tstats);
    for (tstats) |*ts| {
        ts.* = .{ .df = try r.int(u64), .ttf = try r.int(u64) };
    }
    const nsq = try r.count(1);
    const sparse_fields = try a.alloc(hlc_query_corpus.SparseFieldReply, nsq);
    var sf_filled: usize = 0;
    errdefer {
        for (sparse_fields[0..sf_filled]) |*sf| sf.deinit(a);
        a.free(sparse_fields);
    }
    for (sparse_fields) |*sf| {
        const active = (try r.int(u8)) != 0;
        if (!active) {
            sf.* = .{};
            sf_filled += 1;
            continue;
        }
        const sp_docs = try r.int(u64);
        const nd = try r.count(8);
        const dfs = try a.alloc(u64, nd);
        errdefer a.free(dfs);
        for (dfs) |*df| df.* = try r.int(u64);
        sf.* = .{ .active = true, .documents = sp_docs, .dimension_df = dfs };
        sf_filled += 1;
    }
    const nexp = try r.count(4);
    const exp_plans = try a.alloc(hlc_query_corpus.ExpansionPlanReply, nexp);
    var ep_filled: usize = 0;
    errdefer {
        for (exp_plans[0..ep_filled]) |*ep| ep.deinit(a);
        a.free(exp_plans);
    }
    for (exp_plans) |*ep| {
        const npart = try r.count(10);
        const parts = try a.alloc(hlc_query_corpus.ExpansionNodeReply, npart);
        var pf: usize = 0;
        errdefer {
            for (parts[0..pf]) |*p| p.deinit(a);
            a.free(parts);
        }
        for (parts) |*p| {
            const node = try r.int(u32);
            const fid = try r.int(u16);
            const nterms = try r.count(20);
            const terms = try a.alloc(hlc_query_corpus.ExpansionTermReply, nterms);
            var tf: usize = 0;
            errdefer {
                for (terms[0..tf]) |*tr| tr.deinit(a);
                a.free(terms);
            }
            for (terms) |*tr| {
                const txt = try a.dupe(u8, try r.blob());
                errdefer a.free(txt);
                tr.* = .{ .text = txt, .df = try r.int(u64), .ttf = try r.int(u64) };
                tf += 1;
            }
            p.* = .{ .node = node, .field = fid, .terms = terms };
            pf += 1;
        }
        ep.* = .{ .partials = parts };
        ep_filled += 1;
    }
    var schema_fp: ?[32]u8 = null;
    if (r.at < r.bytes.len) {
        schema_fp = (try r.take(32))[0..32].*;
    }
    try r.end();
    return .{
        .allocator = a,
        .live_documents = live_docs,
        .fields = fields,
        .terms = tstats,
        .sparse_fields = sparse_fields,
        .expansion_plans = exp_plans,
        .schema_fingerprint = schema_fp,
    };
}

fn remoteFetchStatsBatch(
    ptr: *anyopaque,
    a: A,
    shard_ids: []const u64,
    read_ts: hlc.Timestamp,
    terms: []const hlc_query_corpus.TermQuery,
    sparse_queries: []const hlc_query_corpus.SparseVectorQuery,
    expansion_plans: []const logical.Query,
    work_units: usize,
    cancelled: ?*const std.atomic.Value(bool),
) anyerror![]hlc_query_corpus.ShardStatsReply {
    const self: *ClusterNode = @ptrCast(@alignCast(ptr));
    _ = self.remote_queries_count.fetchAdd(shard_ids.len, .monotonic);

    const payloads = try a.alloc([]u8, shard_ids.len);
    var built: usize = 0;
    defer {
        for (payloads[0..built]) |p| a.free(p);
        a.free(payloads);
    }
    for (shard_ids, payloads) |sid, *dst| {
        dst.* = try encodeRemoteStatsReq(a, sid, read_ts, terms, sparse_queries, expansion_plans, work_units);
        built += 1;
    }
    const raw_replies = try callRemoteShardQueriesParallel(self, shard_ids, payloads, 10 * std.time.ns_per_s, cancelled);
    defer {
        for (raw_replies) |rr| self.allocator.free(rr);
        self.allocator.free(raw_replies);
    }
    const out = try a.alloc(hlc_query_corpus.ShardStatsReply, shard_ids.len);
    var decoded: usize = 0;
    errdefer {
        for (out[0..decoded]) |*rep| rep.deinit();
        a.free(out);
    }
    for (raw_replies, out) |rr, *dst| {
        dst.* = try decodeRemoteStatsReply(a, rr);
        decoded += 1;
    }
    return out;
}

fn writeCorpusCommon(
    w: *codec.Writer,
    a: A,
    live_docs: u64,
    fields: []const hlc_query_corpus.FieldStat,
    terms: []const hlc_query_corpus.TermQuery,
    term_stats: []const hlc_query_corpus.TermStat,
    rewrites: []const Corpus.Rewrite,
    allowed_keys: ?[]const []const u8,
) !void {
    try w.int(u64, live_docs);
    try w.int(u32, try checkedU32(fields.len));
    for (fields) |f| {
        try w.int(u64, f.documents);
        try w.int(u64, f.tokens);
        try w.int(u64, f.sum_doc_freq);
    }
    try w.int(u32, try checkedU32(terms.len));
    for (terms, term_stats) |tq, ts| {
        try w.blob(tq.field);
        try w.blob(tq.term);
        try w.int(u64, ts.df);
        try w.int(u64, ts.ttf);
    }
    try w.int(u32, try checkedU32(rewrites.len));
    for (rewrites) |rw| {
        try w.bytes.appendSlice(a, &rw.key);
        try w.int(u32, try checkedU32(rw.terms.len));
        for (rw.terms) |rt| try w.blob(rt);
    }
    try w.int(u8, @intFromBool(allowed_keys != null));
    if (allowed_keys) |aks| {
        try w.int(u32, try checkedU32(aks.len));
        for (aks) |k| try w.blob(k);
    }
}

fn readCorpusCommon(
    aa: A,
    r: *codec.Reader,
    sch: anytype,
) !struct {
    corpus_in: Corpus.Input,
    allowed_set: ?std.StringHashMapUnmanaged(void),
} {
    const live_docs = try r.int(u64);
    const native_sch = sch.native.borrow();
    const wire_nf = try r.count(24);
    const local_nf = native_sch.numFields();
    const c_fields = try aa.alloc(Corpus.Field, local_nf);
    for (c_fields) |*cf| cf.* = .{ .documents = 0, .tokens = 0, .sum_doc_freq = 0 };
    for (0..wire_nf) |fi| {
        const cf = Corpus.Field{ .documents = try r.int(u64), .tokens = try r.int(u64), .sum_doc_freq = try r.int(u64) };
        if (fi < local_nf) c_fields[fi] = cf;
    }
    const nt = try r.count(16);
    var c_terms: std.ArrayList(Corpus.Term) = .empty;
    for (0..nt) |_| {
        const fname = try r.blob();
        const term = try r.blob();
        const df = try r.int(u64);
        const ttf = try r.int(u64);
        if (term.len <= hlc_query_corpus.max_term_len) {
            if (native_sch.fieldByName(fname)) |fid| {
                if (fid < native_sch.numFields() and native_sch.field(fid).isLexical()) {
                    try c_terms.append(aa, .{ .field = fid, .text = term, .df = df, .ttf = ttf });
                }
            }
        }
    }
    hlc_query_corpus.sortAndDedupCorpusTerms(&c_terms);

    const nrw = try r.count(36);
    var c_rewrites: std.ArrayList(Corpus.Rewrite) = .empty;
    for (0..nrw) |_| {
        const rkey = (try r.take(32))[0..32].*;
        const nrt = try r.count(4);
        const rterms = try aa.alloc([]const u8, nrt);
        for (rterms) |*rt| rt.* = try r.blob();
        try c_rewrites.append(aa, .{ .key = rkey, .terms = rterms });
    }
    hlc_query_corpus.sortAndDedupCorpusRewrites(&c_rewrites);

    var allowed_set: ?std.StringHashMapUnmanaged(void) = null;
    if ((try r.int(u8)) != 0) {
        var set: std.StringHashMapUnmanaged(void) = .empty;
        const nk = try r.count(4);
        try set.ensureTotalCapacity(aa, @intCast(nk));
        for (0..nk) |_| set.putAssumeCapacity(try r.blob(), {});
        allowed_set = set;
    }

    return .{
        .corpus_in = .{
            .binding = sch.native.fingerprint(),
            .live_documents = live_docs,
            .fields = c_fields,
            .terms = c_terms.items,
            .rewrites = c_rewrites.items,
        },
        .allowed_set = allowed_set,
    };
}

fn writeWireHits(w: *codec.Writer, aa: A, hits: anytype) !void {
    try w.int(u32, try checkedU32(hits.len));
    for (hits) |h| {
        try w.blob(h.kind);
        try w.blob(h.key);
        try w.int(u32, @bitCast(h.score));
        if (h.sort.len != 0) {
            const sbuf = try encodeWireVal(aa, h.sort);
            try w.blob(sbuf);
        } else {
            try w.blob(&.{});
        }
        if (h.values.len != 0) {
            const vbuf = try encodeWireVal(aa, h.values);
            try w.blob(vbuf);
        } else {
            try w.blob(&.{});
        }
        if (h.collapse_key) |ck| {
            const cbuf = try encodeWireVal(aa, ck);
            try w.blob(cbuf);
        } else {
            try w.blob(&.{});
        }
    }
}

fn readWireHits(a: A, r: *codec.Reader) ![]hlc_query_types.SearchHit {
    const nh = try r.count(8);
    const hits = try a.alloc(hlc_query_types.SearchHit, nh);
    var filled: usize = 0;
    errdefer {
        for (hits[0..filled]) |h| hlc_query_types.freeSearchHit(a, h);
        a.free(hits);
    }
    var parse_arena = std.heap.ArenaAllocator.init(a);
    defer parse_arena.deinit();
    for (hits) |*h| {
        defer _ = parse_arena.reset(.retain_capacity);
        const pa = parse_arena.allocator();
        const kind = try a.dupe(u8, try r.blob());
        errdefer a.free(kind);
        const key = try a.dupe(u8, try r.blob());
        errdefer a.free(key);
        const score_bits = try r.int(u32);
        const score_f: f32 = @bitCast(score_bits);
        if (!std.math.isFinite(score_f)) return error.InvalidScore;
        const sort_raw = try r.blob();
        const vals_raw = try r.blob();
        const ck_raw = try r.blob();
        var sort_slice: []?search_values.Scalar = &.{};
        if (sort_raw.len != 0) {
            var sr = wire.bytes.Reader{ .bytes = sort_raw };
            const parsed_sort = try search_values.read([]?search_values.Scalar, pa, &sr);
            try sr.end();
            sort_slice = try hlc_query_types.cloneScalars(a, parsed_sort);
        }
        errdefer hlc_query_types.freeScalars(a, sort_slice);
        var vals_slice: []?search_values.Scalar = &.{};
        if (vals_raw.len != 0) {
            var vr = wire.bytes.Reader{ .bytes = vals_raw };
            const parsed_vals = try search_values.read([]?search_values.Scalar, pa, &vr);
            try vr.end();
            vals_slice = try hlc_query_types.cloneScalars(a, parsed_vals);
        }
        errdefer hlc_query_types.freeScalars(a, vals_slice);
        var collapse_key: ?search_values.Scalar = null;
        if (ck_raw.len != 0) {
            var cr = wire.bytes.Reader{ .bytes = ck_raw };
            const parsed_ck = try search_values.read(search_values.Scalar, pa, &cr);
            try cr.end();
            collapse_key = try parsed_ck.clone(a);
        }
        h.* = .{ .kind = kind, .key = key, .score = score_f, .sort = sort_slice, .values = vals_slice, .collapse_key = collapse_key };
        filled += 1;
    }
    return hits;
}

fn writeSlotTable(w: *codec.Writer, a: A, slot_table: ?slot_columns.Table) !void {
    if (slot_table == null or slot_table.?.columns.len == 0) {
        try w.int(u8, 0);
        return;
    }
    const st = slot_table.?;
    try w.int(u8, 1);
    try w.int(u32, try checkedU32(st.keys.len));
    for (st.keys) |k| try w.blob(k);
    const cbuf = try encodeWireVal(a, st.columns);
    defer if (cbuf.len != 0) a.free(cbuf);
    try w.blob(cbuf);
}

fn readSlotTable(aa: A, r: *codec.Reader) !?slot_columns.Table {
    if ((try r.int(u8)) == 0) return null;
    const nk = try r.count(4);
    const keys = try aa.alloc([]const u8, nk);
    for (keys, 0..) |*k, idx| {
        k.* = try r.blob();
        if (idx != 0 and std.mem.order(u8, keys[idx - 1], k.*) != .lt) {
            return error.InvalidReadRequest;
        }
    }
    const cbytes = try r.blob();
    if (cbytes.len == 0) return null;
    var cr = wire.bytes.Reader{ .bytes = cbytes };
    const cols = try search_values.read([]const slot_columns.Column, aa, &cr);
    for (cols) |col| {
        if (col.values.len != keys.len) return error.InvalidReadRequest;
    }
    return .{ .keys = keys, .columns = cols };
}

fn encodeRemoteFragmentReq(a: A, shard_id: u64, read_ts: hlc.Timestamp, req: hlc_query_types.RemoteFragmentReq) ![]u8 {
    const qbuf = try encodeWireQuery(a, req.query);
    defer a.free(qbuf);
    const abuf = try encodeWireVal(a, req.analytics);
    defer if (abuf.len != 0) a.free(abuf);
    const vbuf: []u8 = if (req.vector) |ev| try encodeWireVal(a, ev) else &.{};
    defer if (vbuf.len != 0) a.free(vbuf);

    var w = codec.Writer{ .allocator = a };
    errdefer w.deinit();
    try w.int(u8, @intFromEnum(ShardQueryOp.fragment));
    try w.int(u64, shard_id);
    try w.int(u64, read_ts);
    try w.int(u64, req.limit);
    try w.int(u64, req.work_units);
    try w.int(u64, req.workspace_bytes);
    try w.blob(qbuf);
    try w.blob(abuf);
    try w.blob(vbuf);
    try writeCorpusCommon(&w, a, req.corpus_live_documents, req.corpus_fields, req.corpus_terms, req.corpus_term_stats, req.corpus_rewrites, req.allowed_keys);
    try w.int(u8, @intFromBool(req.vector_stats != null));
    if (req.vector_stats) |vs| {
        try w.int(u64, vs.documents);
        try w.int(u32, try checkedU32(vs.dimensions.len));
        for (vs.dimensions) |d| {
            try w.int(u32, d.dimension);
            try w.int(u64, d.documents);
        }
    }
    try writeSlotTable(&w, a, req.slot_table);
    if (req.after) |af| {
        const afbuf = try encodeWireVal(a, af);
        defer if (afbuf.len != 0) a.free(afbuf);
        try w.int(u8, 1);
        try w.blob(afbuf);
    } else {
        try w.int(u8, 0);
    }
    const has_ext = req.min_score != null or req.membership_sets.len != 0 or req.sip_filter != null or req.agg_tree.len != 0 or req.agg_tree_allow_missing_fields;
    if (!req.exact_count) {
        try w.int(u8, 0);
    } else if (has_ext) {
        try w.int(u8, 1);
    }
    if (req.min_score != null or req.membership_sets.len != 0) {
        try w.int(u8, 0xFE);
        if (req.min_score) |ms| {
            try w.int(u8, 1);
            try w.int(u32, @bitCast(ms));
        } else {
            try w.int(u8, 0);
        }
        try w.int(u32, try checkedU32(req.membership_sets.len));
        for (req.membership_sets) |mkeys| {
            try w.int(u32, try checkedU32(mkeys.len));
            for (mkeys) |k| try w.blob(k);
        }
    }
    if (req.sip_filter) |sb| {
        try w.int(u8, 0xFD);
        try w.blob(sb);
    }
    if (req.agg_tree.len != 0) {
        const atbuf = try encodeWireAggTreeReqs(a, req.agg_tree);
        defer if (atbuf.len != 0) a.free(atbuf);
        try w.int(u8, 0xFC);
        try w.bytes.appendSlice(a, &req.agg_tree_query_hash);
        try w.blob(atbuf);
    }
    if (req.agg_tree_allow_missing_fields) {
        try w.int(u8, 0xFA);
    }
    return w.bytes.toOwnedSlice(a);
}

fn decodeRemoteFragmentReply(a: A, reply: []const u8) !hlc_query_types.RemoteFragmentReply {
    var r = codec.Reader{ .bytes = reply };
    const count = try r.int(u64);
    const hits = try readWireHits(a, &r);
    errdefer hlc_query_types.freeSearchHits(a, hits);
    const agg_raw = try r.blob();
    const sug_raw = try r.blob();
    var count_exact = true;
    var has_agg_tree_tag = false;
    if (r.at < r.bytes.len) {
        const ec_b = try r.int(u8);
        if (ec_b == 0) {
            count_exact = false;
        } else if (ec_b != 1) {
            return error.CorruptReply;
        }
        if (r.at < r.bytes.len) {
            if (try r.int(u8) != 0xFA) return error.CorruptReply;
            has_agg_tree_tag = true;
        }
    }
    var agg_arena: ?*std.heap.ArenaAllocator = null;
    errdefer if (agg_arena) |ar| {
        ar.deinit();
        a.destroy(ar);
    };
    var agg_res: []const search_values.AggregateResult = &.{};
    var sug_res: []const search_values.SuggestResult = &.{};
    var agg_tree_partials: []const agg_wire.WirePartialNode = &.{};
    if (agg_raw.len != 0 or sug_raw.len != 0 or has_agg_tree_tag) {
        const ar = try a.create(std.heap.ArenaAllocator);
        ar.* = .init(a);
        agg_arena = ar;
        const aa = ar.allocator();
        if (agg_raw.len != 0) {
            var ar_r = wire.bytes.Reader{ .bytes = try aa.dupe(u8, agg_raw) };
            agg_res = try search_values.read([]const search_values.AggregateResult, aa, &ar_r);
            try ar_r.end();
        }
        if (sug_raw.len != 0) {
            var sr_r = wire.bytes.Reader{ .bytes = try aa.dupe(u8, sug_raw) };
            sug_res = try search_values.read([]const search_values.SuggestResult, aa, &sr_r);
            try sr_r.end();
        }
        if (has_agg_tree_tag) {
            agg_tree_partials = try agg_wire.readWirePartials(aa, &r);
        }
    }
    try r.end();
    return .{ .allocator = a, .arena = agg_arena, .count = count, .count_exact = count_exact, .hits = hits, .aggregates = agg_res, .suggestions = sug_res, .agg_tree_partials = agg_tree_partials };
}

fn remoteExecuteFragmentBatch(
    ptr: *anyopaque,
    a: A,
    shard_ids: []const u64,
    read_ts: hlc.Timestamp,
    reqs: []const hlc_query_types.RemoteFragmentReq,
    cancelled: ?*const std.atomic.Value(bool),
) anyerror![]hlc_query_types.RemoteFragmentReply {
    const self: *ClusterNode = @ptrCast(@alignCast(ptr));
    std.debug.assert(shard_ids.len == reqs.len);
    _ = self.remote_queries_count.fetchAdd(shard_ids.len, .monotonic);

    const payloads = try a.alloc([]u8, shard_ids.len);
    var built: usize = 0;
    defer {
        for (payloads[0..built]) |p| a.free(p);
        a.free(payloads);
    }
    for (shard_ids, reqs, payloads) |sid, req, *dst| {
        dst.* = try encodeRemoteFragmentReq(a, sid, read_ts, req);
        built += 1;
    }
    const raw_replies = try callRemoteShardQueriesParallel(self, shard_ids, payloads, 10 * std.time.ns_per_s, cancelled);
    defer {
        for (raw_replies) |rr| self.allocator.free(rr);
        self.allocator.free(raw_replies);
    }
    const out = try a.alloc(hlc_query_types.RemoteFragmentReply, shard_ids.len);
    var decoded: usize = 0;
    errdefer {
        for (out[0..decoded]) |*rep| rep.deinit();
        a.free(out);
    }
    for (raw_replies, out) |rr, *dst| {
        dst.* = try decodeRemoteFragmentReply(a, rr);
        decoded += 1;
    }
    return out;
}

fn encodeRemoteWindowReq(a: A, shard_id: u64, read_ts: hlc.Timestamp, req: hlc_query_types.RemoteWindowReq) ![]u8 {
    const qbuf = try encodeWireQuery(a, req.query);
    defer a.free(qbuf);
    const abuf = try encodeWireVal(a, req.analytics);
    defer if (abuf.len != 0) a.free(abuf);
    const bbuf = try encodeWireVal(a, req.branches);
    defer if (bbuf.len != 0) a.free(bbuf);
    const mfbuf: []u8 = if (req.model_features_check.len != 0) try encodeWireVal(a, req.model_features_check) else &.{};
    defer if (mfbuf.len != 0) a.free(mfbuf);

    var w = codec.Writer{ .allocator = a };
    errdefer w.deinit();
    try w.int(u8, @intFromEnum(ShardQueryOp.window));
    try w.int(u64, shard_id);
    try w.int(u64, read_ts);
    try w.int(u64, req.work_units);
    try w.int(u64, req.workspace_bytes);
    try w.blob(qbuf);
    try w.blob(abuf);
    try w.blob(bbuf);
    try writeCorpusCommon(&w, a, req.corpus_live_documents, req.corpus_fields, req.corpus_terms, req.corpus_term_stats, req.corpus_rewrites, req.allowed_keys);
    try w.int(u32, try checkedU32(req.branch_vector_stats.len));
    for (req.branch_vector_stats) |maybe_vs| {
        try w.int(u8, @intFromBool(maybe_vs != null));
        if (maybe_vs) |vs| {
            try w.int(u64, vs.documents);
            try w.int(u32, try checkedU32(vs.dimensions.len));
            for (vs.dimensions) |d| {
                try w.int(u32, d.dimension);
                try w.int(u64, d.documents);
            }
        }
    }
    try writeSlotTable(&w, a, req.slot_table);
    try w.blob(mfbuf);
    if (req.membership_sets.len != 0) {
        try w.int(u8, 0xFE);
        try w.int(u32, try checkedU32(req.membership_sets.len));
        for (req.membership_sets) |mkeys| {
            try w.int(u32, try checkedU32(mkeys.len));
            for (mkeys) |k| try w.blob(k);
        }
    }
    if (req.branch_score_thresholds.len != 0) {
        try w.int(u8, 0xFC);
        try w.int(u32, try checkedU32(req.branch_score_thresholds.len));
        for (req.branch_score_thresholds) |th_opt| {
            try w.int(u8, @intFromBool(th_opt != null));
            if (th_opt) |th| try w.int(u32, @bitCast(th));
        }
    }
    if (req.agg_tree.len != 0) {
        const atbuf = try encodeWireAggTreeReqs(a, req.agg_tree);
        defer if (atbuf.len != 0) a.free(atbuf);
        try w.int(u8, 0xFB);
        try w.bytes.appendSlice(a, &req.agg_tree_query_hash);
        try w.blob(atbuf);
    }
    if (req.agg_tree_allow_missing_fields) {
        try w.int(u8, 0xFA);
    }
    return w.bytes.toOwnedSlice(a);
}

fn decodeRemoteWindowReply(a: A, reply: []const u8) !hlc_query_types.RemoteWindowReply {
    const ar = try a.create(std.heap.ArenaAllocator);
    errdefer a.destroy(ar);
    ar.* = .init(a);
    errdefer ar.deinit();
    const aa = ar.allocator();

    var r = codec.Reader{ .bytes = reply };
    const count = try r.int(u64);
    const agg_raw = try r.blob();
    var agg_res: []const search_values.AggregateResult = &.{};
    if (agg_raw.len != 0) {
        var ar_r = wire.bytes.Reader{ .bytes = try aa.dupe(u8, agg_raw) };
        agg_res = try search_values.read([]const search_values.AggregateResult, aa, &ar_r);
        try ar_r.end();
    }
    const sug_raw = try r.blob();
    var sug_res: []const search_values.SuggestResult = &.{};
    if (sug_raw.len != 0) {
        var sr_r = wire.bytes.Reader{ .bytes = try aa.dupe(u8, sug_raw) };
        sug_res = try search_values.read([]const search_values.SuggestResult, aa, &sr_r);
        try sr_r.end();
    }
    const nbr = try r.count(44);
    const branches = try aa.alloc(hlc_query_types.RemoteWindowBranchReply, nbr);
    for (branches) |*br| {
        const ann_segs = try r.int(u64);
        const exact_segs = try r.int(u64);
        const visited = try r.int(u64);
        const fallback = try r.int(u64);
        const dist_evals = try r.int(u64);
        const nh = try r.count(20);
        const hits = try aa.alloc(hlc_query_types.RemoteWindowHit, nh);
        for (hits) |*h| {
            const unit = try r.int(u32);
            const ordinal = try r.int(u64);
            const key = try aa.dupe(u8, try r.blob());
            const score: f32 = @bitCast(try r.int(u32));
            if (!std.math.isFinite(score)) return error.InvalidScore;
            h.* = .{ .unit = unit, .ordinal = ordinal, .key = key, .score = score };
        }
        br.* = .{
            .hits = hits,
            .ann_segments = ann_segs,
            .exact_segments = exact_segs,
            .visited_nodes = visited,
            .fallback_segments = fallback,
            .distance_evaluations = dist_evals,
        };
    }
    var agg_tree_partials: []const agg_wire.WirePartialNode = &.{};
    if (r.at < r.bytes.len) {
        if (try r.int(u8) != 0xFA) return error.CorruptReply;
        agg_tree_partials = try agg_wire.readWirePartials(aa, &r);
    }
    try r.end();
    return .{
        .allocator = a,
        .arena = ar,
        .count = count,
        .aggregates = agg_res,
        .suggestions = sug_res,
        .branches = branches,
        .agg_tree_partials = agg_tree_partials,
    };
}

fn remoteExecuteWindowBatch(
    ptr: *anyopaque,
    a: A,
    shard_ids: []const u64,
    read_ts: hlc.Timestamp,
    reqs: []const hlc_query_types.RemoteWindowReq,
    cancelled: ?*const std.atomic.Value(bool),
) anyerror![]hlc_query_types.RemoteWindowReply {
    const self: *ClusterNode = @ptrCast(@alignCast(ptr));
    std.debug.assert(shard_ids.len == reqs.len);
    _ = self.remote_queries_count.fetchAdd(shard_ids.len, .monotonic);

    const payloads = try a.alloc([]u8, shard_ids.len);
    var built: usize = 0;
    defer {
        for (payloads[0..built]) |p| a.free(p);
        a.free(payloads);
    }
    for (shard_ids, reqs, payloads) |sid, req, *dst| {
        dst.* = try encodeRemoteWindowReq(a, sid, read_ts, req);
        built += 1;
    }
    const raw_replies = try callRemoteShardQueriesParallel(self, shard_ids, payloads, 10 * std.time.ns_per_s, cancelled);
    defer {
        for (raw_replies) |rr| self.allocator.free(rr);
        self.allocator.free(raw_replies);
    }
    const out = try a.alloc(hlc_query_types.RemoteWindowReply, shard_ids.len);
    var decoded: usize = 0;
    errdefer {
        for (out[0..decoded]) |*rep| rep.deinit();
        a.free(out);
    }
    for (raw_replies, out) |rr, *dst| {
        dst.* = try decodeRemoteWindowReply(a, rr);
        decoded += 1;
    }
    return out;
}

fn encodeRemoteWindowMaterializeReq(a: A, shard_id: u64, read_ts: hlc.Timestamp, req: hlc_query_types.RemoteWindowMaterializeReq) ![]u8 {
    const abuf = try encodeWireVal(a, req.analytics);
    defer if (abuf.len != 0) a.free(abuf);
    const fbuf: []u8 = if (req.features.len != 0) try encodeWireVal(a, req.features) else &.{};
    defer if (fbuf.len != 0) a.free(fbuf);

    var w = codec.Writer{ .allocator = a };
    errdefer w.deinit();
    try w.int(u8, @intFromEnum(ShardQueryOp.materialize_window));
    try w.int(u64, shard_id);
    try w.int(u64, read_ts);
    try w.int(u64, req.limit);
    try w.int(u64, req.work_units);
    try w.blob(abuf);
    try w.int(u32, try checkedU32(req.candidates.len));
    for (req.candidates) |c| {
        try w.blob(c.key);
        try w.int(u32, @bitCast(c.score));
    }
    try writeSlotTable(&w, a, req.slot_table);
    try w.blob(fbuf);
    if (req.rescore) |rs| {
        try w.int(u8, 0xFD);
        const vbuf = try encodeWireVal(a, rs.vector);
        defer if (vbuf.len != 0) a.free(vbuf);
        try w.blob(vbuf);
        try w.int(u8, @intFromEnum(rs.missing));
        try w.int(u8, @intFromBool(rs.score_threshold != null));
        if (rs.score_threshold) |th| try w.int(u32, @bitCast(th));
        try w.int(u8, @intFromBool(rs.vector_stats != null));
        if (rs.vector_stats) |vs| {
            try w.int(u64, vs.documents);
            try w.int(u32, try checkedU32(vs.dimensions.len));
            for (vs.dimensions) |d| {
                try w.int(u32, d.dimension);
                try w.int(u64, d.documents);
            }
        }
        try w.int(u64, req.workspace_bytes);
    }
    if (req.min_score) |ms| {
        try w.int(u8, 0xFC);
        try w.int(u32, @bitCast(ms));
    }
    var any_loc = false;
    for (req.candidates) |c| {
        if (c.has_loc) {
            any_loc = true;
            break;
        }
    }
    if (any_loc) {
        try w.int(u8, 0xFB);
        for (req.candidates) |c| {
            try w.int(u8, @intFromBool(c.has_loc));
            if (c.has_loc) {
                try w.int(u32, c.unit);
                try w.int(u64, c.ordinal);
            }
        }
    }
    return w.bytes.toOwnedSlice(a);
}

fn decodeRemoteWindowMaterializeReply(a: A, reply: []const u8) !hlc_query_types.RemoteWindowMaterializeReply {
    var r = codec.Reader{ .bytes = reply };
    const hits = try readWireHits(a, &r);
    errdefer hlc_query_types.freeSearchHits(a, hits);
    const frows_raw = try r.blob();
    var feat_arena: ?*std.heap.ArenaAllocator = null;
    errdefer if (feat_arena) |ar| {
        ar.deinit();
        a.destroy(ar);
    };
    var frows: []const search_model.Row = &.{};
    if (frows_raw.len != 0) {
        const ar = try a.create(std.heap.ArenaAllocator);
        ar.* = .init(a);
        feat_arena = ar;
        const fa = ar.allocator();
        var fr = wire.bytes.Reader{ .bytes = try fa.dupe(u8, frows_raw) };
        frows = try search_values.read([]const search_model.Row, fa, &fr);
        try fr.end();
    }
    try r.end();
    return .{
        .allocator = a,
        .hits = hits,
        .feature_arena = feat_arena,
        .feature_rows = frows,
    };
}

fn remoteMaterializeWindowBatch(
    ptr: *anyopaque,
    a: A,
    shard_ids: []const u64,
    read_ts: hlc.Timestamp,
    reqs: []const hlc_query_types.RemoteWindowMaterializeReq,
    cancelled: ?*const std.atomic.Value(bool),
) anyerror![]hlc_query_types.RemoteWindowMaterializeReply {
    const self: *ClusterNode = @ptrCast(@alignCast(ptr));
    std.debug.assert(shard_ids.len == reqs.len);
    _ = self.remote_queries_count.fetchAdd(shard_ids.len, .monotonic);

    const payloads = try a.alloc([]u8, shard_ids.len);
    var built: usize = 0;
    defer {
        for (payloads[0..built]) |p| a.free(p);
        a.free(payloads);
    }
    for (shard_ids, reqs, payloads) |sid, req, *dst| {
        dst.* = try encodeRemoteWindowMaterializeReq(a, sid, read_ts, req);
        built += 1;
    }
    const raw_replies = try callRemoteShardQueriesParallel(self, shard_ids, payloads, 10 * std.time.ns_per_s, cancelled);
    defer {
        for (raw_replies) |rr| self.allocator.free(rr);
        self.allocator.free(raw_replies);
    }
    const out = try a.alloc(hlc_query_types.RemoteWindowMaterializeReply, shard_ids.len);
    var decoded: usize = 0;
    errdefer {
        for (out[0..decoded]) |*rep| rep.deinit();
        a.free(out);
    }
    for (raw_replies, out) |rr, *dst| {
        dst.* = try decodeRemoteWindowMaterializeReply(a, rr);
        decoded += 1;
    }
    return out;
}

fn encodeRemoteRelationReq(a: A, shard_id: u64, read_ts: hlc.Timestamp, req: hlc_query_types.RemoteRelationReq) ![]u8 {
    var w = codec.Writer{ .allocator = a };
    errdefer w.deinit();
    try w.int(u8, @intFromEnum(ShardQueryOp.expand_relation));
    try w.int(u64, shard_id);
    try w.int(u64, read_ts);
    try w.blob(req.field);
    try w.int(u8, @intFromEnum(req.direction));
    try w.blob(req.source_kind);
    try w.int(u8, @intFromBool(req.filter_keys != null));
    if (req.filter_keys) |fks| {
        try w.int(u32, try checkedU32(fks.len));
        for (fks) |k| try w.blob(k);
    }
    if (req.sip_filter != null or req.filter_target_ids != null or req.work_units != 500_000_000) {
        try w.int(u8, @intFromBool(req.sip_filter != null));
        if (req.sip_filter) |sf| try w.blob(sf);
        try w.int(u8, @intFromBool(req.filter_target_ids != null));
        if (req.filter_target_ids) |tids| {
            try w.int(u32, try checkedU32(tids.len));
            for (tids) |id| try w.int(u64, id);
        }
        if (req.work_units != 500_000_000) {
            try w.int(u8, 0xFA);
            try w.int(u64, req.work_units);
        }
    }
    return w.bytes.toOwnedSlice(a);
}

fn encodeRemoteStableIdsReq(a: A, shard_id: u64, read_ts: hlc.Timestamp, req: hlc_query_types.RemoteStableIdsReq) ![]u8 {
    var w = codec.Writer{ .allocator = a };
    errdefer w.deinit();
    try w.int(u8, @intFromEnum(ShardQueryOp.expand_relation_stable_ids));
    try w.int(u64, shard_id);
    try w.int(u64, read_ts);
    try w.blob(req.field);
    try w.blob(req.source_kind);
    try w.int(u8, @intFromBool(req.filter_target_ids != null));
    if (req.filter_target_ids) |tids| {
        try w.int(u32, try checkedU32(tids.len));
        for (tids) |id| try w.int(u64, id);
    }
    try w.int(u8, @intFromBool(req.sip_filter != null));
    if (req.sip_filter) |sf| try w.blob(sf);
    try w.int(u32, try checkedU32(req.partition_ranges.len));
    for (req.partition_ranges) |rng| {
        try w.int(u64, rng.first);
        try w.int(u64, rng.last);
    }
    if (req.work_units != 500_000_000) {
        try w.int(u8, 0xFA);
        try w.int(u64, req.work_units);
    }
    return w.bytes.toOwnedSlice(a);
}

fn decodeRemoteStableIdsReply(a: A, reply: []const u8) !hlc_query_types.RemoteStableIdsReply {
    var r = codec.Reader{ .bytes = reply };
    const n_ids = try r.count(8);
    const out_ids = try a.alloc(u64, n_ids);
    errdefer a.free(out_ids);
    for (out_ids) |*id| id.* = try r.int(u64);
    const n_ends = try r.count(8);
    const out_ends = try a.alloc(u64, n_ends);
    errdefer a.free(out_ends);
    for (out_ends) |*e| e.* = try r.int(u64);
    try r.end();
    if (n_ends != 0) {
        var prev: u64 = 0;
        for (out_ends) |e| {
            if (e < prev or e > n_ids) return error.CorruptReply;
            prev = e;
        }
    }
    return .{ .ids = out_ids, .bucket_ends = out_ends };
}

fn remoteExpandRelationStableIdsBatch(
    ptr: *anyopaque,
    a: A,
    shard_ids: []const u64,
    read_ts: hlc.Timestamp,
    reqs: []const hlc_query_types.RemoteStableIdsReq,
    cancelled: ?*const std.atomic.Value(bool),
) anyerror![]hlc_query_types.RemoteStableIdsReply {
    const self: *ClusterNode = @ptrCast(@alignCast(ptr));
    std.debug.assert(shard_ids.len == reqs.len);
    _ = self.remote_queries_count.fetchAdd(shard_ids.len, .monotonic);

    const payloads = try a.alloc([]u8, shard_ids.len);
    var built: usize = 0;
    defer {
        for (payloads[0..built]) |p| a.free(p);
        a.free(payloads);
    }
    for (shard_ids, reqs, payloads) |sid, req, *dst| {
        dst.* = try encodeRemoteStableIdsReq(a, sid, read_ts, req);
        built += 1;
    }
    const raw_replies = try callRemoteShardQueriesParallel(self, shard_ids, payloads, 10 * std.time.ns_per_s, cancelled);
    defer {
        for (raw_replies) |rr| self.allocator.free(rr);
        self.allocator.free(raw_replies);
    }
    const out = try a.alloc(hlc_query_types.RemoteStableIdsReply, shard_ids.len);
    var decoded: usize = 0;
    errdefer {
        for (out[0..decoded]) |*rep| rep.deinit(a);
        a.free(out);
    }
    for (raw_replies, out) |rr, *dst| {
        dst.* = try decodeRemoteStableIdsReply(a, rr);
        decoded += 1;
    }
    return out;
}

fn decodeRemoteRelationReply(a: A, reply: []const u8) ![][]u8 {
    var r = codec.Reader{ .bytes = reply };
    const n = try r.count(4);
    const out = try a.alloc([]u8, n);
    var filled: usize = 0;
    errdefer {
        for (out[0..filled]) |k| a.free(k);
        a.free(out);
    }
    for (out) |*k| {
        k.* = try a.dupe(u8, try r.blob());
        filled += 1;
    }
    try r.end();
    return out;
}

fn remoteExpandRelationBatch(
    ptr: *anyopaque,
    a: A,
    shard_ids: []const u64,
    read_ts: hlc.Timestamp,
    reqs: []const hlc_query_types.RemoteRelationReq,
    cancelled: ?*const std.atomic.Value(bool),
) anyerror![][][]u8 {
    const self: *ClusterNode = @ptrCast(@alignCast(ptr));
    std.debug.assert(shard_ids.len == reqs.len);
    _ = self.remote_queries_count.fetchAdd(shard_ids.len, .monotonic);

    const payloads = try a.alloc([]u8, shard_ids.len);
    var built: usize = 0;
    defer {
        for (payloads[0..built]) |p| a.free(p);
        a.free(payloads);
    }
    for (shard_ids, reqs, payloads) |sid, req, *dst| {
        dst.* = try encodeRemoteRelationReq(a, sid, read_ts, req);
        built += 1;
    }
    const raw_replies = try callRemoteShardQueriesParallel(self, shard_ids, payloads, 10 * std.time.ns_per_s, cancelled);
    defer {
        for (raw_replies) |rr| self.allocator.free(rr);
        self.allocator.free(raw_replies);
    }
    const out = try a.alloc([][]u8, shard_ids.len);
    var decoded: usize = 0;
    errdefer {
        for (out[0..decoded]) |keys| {
            for (keys) |k| a.free(k);
            a.free(keys);
        }
        a.free(out);
    }
    for (raw_replies, out) |rr, *dst| {
        dst.* = try decodeRemoteRelationReply(a, rr);
        decoded += 1;
    }
    return out;
}

fn encodeRemoteLookupReq(a: A, shard_id: u64, read_ts: hlc.Timestamp, req: hlc_query_types.RemoteLookupReq) ![]u8 {
    const vbuf = try encodeWireVal(a, req.values);
    defer if (vbuf.len != 0) a.free(vbuf);
    const rbuf: []u8 = if (req.relation) |rel| try encodeWireVal(a, rel) else &.{};
    defer if (rbuf.len != 0) a.free(rbuf);

    var w = codec.Writer{ .allocator = a };
    errdefer w.deinit();
    try w.int(u8, @intFromEnum(ShardQueryOp.point_lookup));
    try w.int(u64, shard_id);
    try w.int(u64, read_ts);
    try w.int(u64, req.work_units);
    try w.int(u32, try checkedU32(req.keys.len));
    for (req.keys) |k| try w.blob(k);
    try w.blob(vbuf);
    try w.blob(rbuf);
    return w.bytes.toOwnedSlice(a);
}

fn decodeRemoteLookupReply(a: A, reply: []const u8) !hlc_query_types.RemoteLookupReply {
    const ar = try a.create(std.heap.ArenaAllocator);
    errdefer a.destroy(ar);
    ar.* = .init(a);
    errdefer ar.deinit();
    const aa = ar.allocator();

    var r = codec.Reader{ .bytes = reply };
    const rows_raw = try r.blob();
    try r.end();

    var rows: []const lookup.Row = &.{};
    if (rows_raw.len != 0) {
        var rr = wire.bytes.Reader{ .bytes = try aa.dupe(u8, rows_raw) };
        rows = try search_values.read([]const lookup.Row, aa, &rr);
        try rr.end();
    }
    return .{ .allocator = a, .arena = ar, .rows = rows };
}

fn remoteExecuteLookupBatch(
    ptr: *anyopaque,
    a: A,
    shard_ids: []const u64,
    read_ts: hlc.Timestamp,
    reqs: []const hlc_query_types.RemoteLookupReq,
    cancelled: ?*const std.atomic.Value(bool),
) anyerror![]hlc_query_types.RemoteLookupReply {
    const self: *ClusterNode = @ptrCast(@alignCast(ptr));
    std.debug.assert(shard_ids.len == reqs.len);
    _ = self.remote_queries_count.fetchAdd(shard_ids.len, .monotonic);

    const payloads = try a.alloc([]u8, shard_ids.len);
    var built: usize = 0;
    defer {
        for (payloads[0..built]) |p| a.free(p);
        a.free(payloads);
    }
    for (shard_ids, reqs, payloads) |sid, req, *dst| {
        dst.* = try encodeRemoteLookupReq(a, sid, read_ts, req);
        built += 1;
    }
    const raw_replies = try callRemoteShardQueriesParallel(self, shard_ids, payloads, 10 * std.time.ns_per_s, cancelled);
    defer {
        for (raw_replies) |rr| self.allocator.free(rr);
        self.allocator.free(raw_replies);
    }
    const out = try a.alloc(hlc_query_types.RemoteLookupReply, shard_ids.len);
    var decoded: usize = 0;
    errdefer {
        for (out[0..decoded]) |*rep| rep.deinit();
        a.free(out);
    }
    for (raw_replies, out) |rr, *dst| {
        dst.* = try decodeRemoteLookupReply(a, rr);
        decoded += 1;
    }
    return out;
}

/// Remote snapshot-isolated Point-GET (`op = 8`) with multi-replica RF failover.
pub fn remotePointGet(
    self: *ClusterNode,
    a: A,
    shard_id: u64,
    read_ts: hlc.Timestamp,
    key: ids.EntityKey,
    filter: search_inspect.SourceFilter,
    timeout_ns: u64,
    cancelled: ?*const std.atomic.Value(bool),
) !inspect_source.PointGetResult {
    _ = self.remote_queries_count.fetchAdd(1, .monotonic);
    var w = codec.Writer{ .allocator = a };
    defer w.deinit();
    try w.int(u8, @intFromEnum(ShardQueryOp.point_get));
    try w.int(u64, shard_id);
    try w.int(u64, read_ts);
    try w.blob(key.kind);
    try w.blob(key.key);
    const fbuf = try encodeWireVal(a, filter);
    defer if (fbuf.len != 0) a.free(fbuf);
    try w.blob(fbuf);

    const reply = try callRemoteShardQueryExcluding(self, shard_id, w.bytes.items, timeout_ns, null, error.ShardUnavailable, cancelled);
    defer self.allocator.free(reply);

    var r = codec.Reader{ .bytes = reply };
    const found_raw = try r.int(u8);
    if (found_raw > 1) return error.CorruptReply;
    const present_raw = try r.int(u8);
    if (present_raw > 1 or present_raw != found_raw) return error.CorruptReply;
    const inc = (try r.take(32))[0..32].*;
    const rev = (try r.take(32))[0..32].*;
    const has_src = try r.int(u8);
    if (has_src > 1 or (found_raw == 0 and has_src == 1)) return error.CorruptReply;
    var src_json: ?[]u8 = null;
    errdefer if (src_json) |s| a.free(s);
    if (has_src == 1) {
        const sraw = try r.blob();
        try search_inspect.validateSourceJson(sraw);
        src_json = try a.dupe(u8, sraw);
    }
    try r.end();
    return .{
        .found = found_raw == 1,
        .entity = .{ .present = present_raw == 1, .incarnation = inc, .revision = rev },
        .source_json = src_json,
    };
}

fn encodeRemoteHydrateReq(
    a: A,
    shard_id: u64,
    read_ts: hlc.Timestamp,
    req: hlc_query_types.RemoteHydrateReq,
) ![]u8 {
    var w = codec.Writer{ .allocator = a };
    errdefer w.deinit();
    try w.int(u8, @intFromEnum(ShardQueryOp.hydrate_hits));
    try w.int(u64, shard_id);
    try w.int(u64, read_ts);
    try w.int(u64, req.work_units);
    const qbuf = try encodeWireQuery(a, req.query);
    defer a.free(qbuf);
    try w.blob(qbuf);
    try w.int(u32, try checkedU32(req.targets.len));
    for (req.targets) |tgt| {
        try w.blob(tgt.key);
        try w.int(u32, @bitCast(tgt.score));
    }
    const sbuf = try encodeWireVal(a, req.source);
    defer if (sbuf.len != 0) a.free(sbuf);
    try w.blob(sbuf);
    const hbuf = try encodeWireVal(a, req.highlight);
    defer if (hbuf.len != 0) a.free(hbuf);
    try w.blob(hbuf);
    try w.int(u8, @intFromBool(req.explain));
    if (req.external_score_label) |lbl| {
        try w.int(u8, 1);
        try w.blob(lbl);
    } else {
        try w.int(u8, 0);
    }
    try w.int(u8, @intFromBool(req.has_corpus));
    if (req.has_corpus) {
        try writeCorpusCommon(
            &w,
            a,
            req.corpus_live_documents,
            req.corpus_fields,
            req.corpus_terms,
            req.corpus_term_stats,
            req.corpus_rewrites,
            null,
        );
    }
    if (req.tolerate_missing_and_ttl) {
        try w.int(u8, 1);
        try w.int(u8, @intFromBool(req.eval_ms != null));
        if (req.eval_ms) |ems| try w.int(u64, ems);
    }
    if (req.inner_hits.len != 0) {
        try w.int(u8, 0xFE);
        var im = wire.bytes.Writer{};
        try search_nested_hits.writeSpecs(&im, req.inner_hits);
        const ihbuf = try a.alloc(u8, im.offset);
        defer a.free(ihbuf);
        var iw = wire.bytes.Writer{ .bytes = ihbuf };
        try search_nested_hits.writeSpecs(&iw, req.inner_hits);
        try w.blob(ihbuf);
    }
    return w.bytes.toOwnedSlice(a);
}

fn decodeRemoteHydrateReply(a: A, reply: []const u8, expected_len: usize) !hlc_query_types.RemoteHydrateReply {
    const ar = try a.create(std.heap.ArenaAllocator);
    errdefer a.destroy(ar);
    ar.* = .init(a);
    errdefer ar.deinit();
    const aa = ar.allocator();

    var r = codec.Reader{ .bytes = reply };
    const items_raw = try r.blob();
    const work_used = std.math.cast(usize, try r.int(u64)) orelse std.math.maxInt(usize);
    const matched_highlight_mask = try r.int(u64);
    try r.end();

    var items: []inspect_source.HydrateItem = &.{};
    if (items_raw.len != 0) {
        var ir = wire.bytes.Reader{ .bytes = try aa.dupe(u8, items_raw) };
        const n = try ir.count(7);
        if (n != expected_len) return error.InvalidSearchResult;
        items = try aa.alloc(inspect_source.HydrateItem, n);
        for (items) |*it| {
            const present = try search_values.read(bool, aa, &ir);
            const src_opt = try search_values.read(?[]const u8, aa, &ir);
            if (src_opt) |src| try search_inspect.validateSourceJson(src);
            const hls = try search_inspect.readFieldHighlights(aa, &ir);
            const exp_opt = try search_inspect.readExplainTreeOpt(aa, &ir);
            const ih_groups = try search_values.read([]const search_nested_hits.Group, aa, &ir);
            if (ih_groups.len != 0) try search_nested_hits.validateHitGroups(&.{ih_groups}, 1);
            it.* = .{
                .present = present,
                .source_json = src_opt,
                .highlights = hls,
                .explanation = exp_opt,
                .inner_hits = ih_groups,
            };
        }
        try ir.end();
    } else if (expected_len != 0) {
        return error.InvalidSearchResult;
    }
    return .{
        .allocator = a,
        .arena = ar,
        .items = items,
        .work_used = work_used,
        .matched_highlight_mask = matched_highlight_mask,
    };
}

fn remoteHydrateHitsBatch(
    ptr: *anyopaque,
    a: A,
    shard_ids: []const u64,
    read_ts: hlc.Timestamp,
    reqs: []const hlc_query_types.RemoteHydrateReq,
    cancelled: ?*const std.atomic.Value(bool),
) anyerror![]hlc_query_types.RemoteHydrateReply {
    const self: *ClusterNode = @ptrCast(@alignCast(ptr));
    std.debug.assert(shard_ids.len == reqs.len);
    _ = self.remote_queries_count.fetchAdd(shard_ids.len, .monotonic);

    const payloads = try a.alloc([]u8, shard_ids.len);
    var built: usize = 0;
    defer {
        for (payloads[0..built]) |p| a.free(p);
        a.free(payloads);
    }
    for (shard_ids, reqs, payloads) |sid, req, *dst| {
        dst.* = try encodeRemoteHydrateReq(a, sid, read_ts, req);
        built += 1;
    }
    const raw_replies = try callRemoteShardQueriesParallel(self, shard_ids, payloads, 10 * std.time.ns_per_s, cancelled);
    defer {
        for (raw_replies) |rr| self.allocator.free(rr);
        self.allocator.free(raw_replies);
    }
    const out = try a.alloc(hlc_query_types.RemoteHydrateReply, shard_ids.len);
    var decoded: usize = 0;
    errdefer {
        for (out[0..decoded]) |*rep| rep.deinit();
        a.free(out);
    }
    for (raw_replies, reqs, out) |rr, req, *dst| {
        dst.* = try decodeRemoteHydrateReply(a, rr, req.targets.len);
        decoded += 1;
    }
    return out;
}

fn encodeWireAggTreeReqs(a: A, reqs: []const search_agg_tree.Request) ![]u8 {
    var m = wire.bytes.Writer{};
    try search_agg_tree.writeRequests(&m, reqs);
    if (m.offset == 0) return &.{};
    const buf = try a.alloc(u8, m.offset);
    errdefer a.free(buf);
    var bw = wire.bytes.Writer{ .bytes = buf };
    try search_agg_tree.writeRequests(&bw, reqs);
    return buf;
}

fn encodeRemoteAggTreeReq(
    a: A,
    shard_id: u64,
    read_ts: hlc.Timestamp,
    req: agg_wire.RemoteAggTreeReq,
) ![]u8 {
    const qbuf = try encodeWireQuery(a, req.query);
    defer a.free(qbuf);
    const abuf = try encodeWireVal(a, req.analytics);
    defer if (abuf.len != 0) a.free(abuf);
    const tbuf = try encodeWireAggTreeReqs(a, req.agg_tree);
    defer if (tbuf.len != 0) a.free(tbuf);

    var w = codec.Writer{ .allocator = a };
    errdefer w.deinit();
    try w.int(u8, @intFromEnum(ShardQueryOp.agg_tree));
    try w.int(u64, shard_id);
    try w.int(u64, read_ts);
    try w.int(u8, @intFromEnum(req.mode));
    try w.int(u32, req.depth);
    try w.bytes.appendSlice(a, &req.query_hash);
    try w.int(u64, req.work_units);
    try w.int(u64, req.workspace_bytes);
    try w.blob(qbuf);
    try w.blob(abuf);
    try w.blob(tbuf);
    try writeCorpusCommon(
        &w,
        a,
        req.corpus_live_documents,
        req.corpus_fields,
        req.corpus_terms,
        req.corpus_term_stats,
        req.corpus_rewrites,
        req.allowed_keys,
    );
    try writeSlotTable(&w, a, req.slot_table);
    try w.int(u32, try checkedU32(req.membership_sets.len));
    for (req.membership_sets) |mset| {
        try w.int(u32, try checkedU32(mset.len));
        for (mset) |k| try w.blob(k);
    }
    try agg_wire.writePageKeys(&w, req.page_keys);
    if (req.allow_missing_fields) {
        try w.int(u8, 0xFA);
    }
    return w.bytes.toOwnedSlice(a);
}

fn decodeRemoteAggTreeReply(a: A, reply: []const u8) !agg_wire.RemoteAggTreeReply {
    const ar = try a.create(std.heap.ArenaAllocator);
    errdefer a.destroy(ar);
    ar.* = .init(a);
    errdefer ar.deinit();
    const aa = ar.allocator();

    var r = codec.Reader{ .bytes = reply };
    const partials = try agg_wire.readWirePartials(aa, &r);
    const discoveries = try agg_wire.readWireDiscoveries(aa, &r);
    try r.end();
    return .{
        .allocator = a,
        .arena = ar,
        .partials = partials,
        .discoveries = discoveries,
    };
}

fn remoteExecuteAggTreeBatch(
    ptr: *anyopaque,
    a: A,
    shard_ids: []const u64,
    read_ts: hlc.Timestamp,
    reqs: []const agg_wire.RemoteAggTreeReq,
    cancelled: ?*const std.atomic.Value(bool),
) anyerror![]agg_wire.RemoteAggTreeReply {
    const self: *ClusterNode = @ptrCast(@alignCast(ptr));
    std.debug.assert(shard_ids.len == reqs.len);
    _ = self.remote_queries_count.fetchAdd(shard_ids.len, .monotonic);

    const payloads = try a.alloc([]u8, shard_ids.len);
    var built: usize = 0;
    defer {
        for (payloads[0..built]) |p| a.free(p);
        a.free(payloads);
    }
    for (shard_ids, reqs, payloads) |sid, req, *dst| {
        dst.* = try encodeRemoteAggTreeReq(a, sid, read_ts, req);
        built += 1;
    }
    const raw_replies = try callRemoteShardQueriesParallel(self, shard_ids, payloads, 15 * std.time.ns_per_s, cancelled);
    defer {
        for (raw_replies) |rr| self.allocator.free(rr);
        self.allocator.free(raw_replies);
    }
    const out = try a.alloc(agg_wire.RemoteAggTreeReply, shard_ids.len);
    var decoded: usize = 0;
    errdefer {
        for (out[0..decoded]) |*rep| rep.deinit();
        a.free(out);
    }
    for (raw_replies, out) |rr, *dst| {
        dst.* = try decodeRemoteAggTreeReply(a, rr);
        decoded += 1;
    }
    return out;
}

fn readAnalyticsPlan(aa: A, r: *codec.Reader, check_end: bool) !search_values.Plan {
    const abytes = try r.blob();
    if (abytes.len == 0) return .{};
    var ar = wire.bytes.Reader{ .bytes = abytes };
    const plan = try search_values.read(search_values.Plan, aa, &ar);
    if (check_end) try ar.end();
    return plan;
}

fn readSparseVectorStats(aa: A, r: *codec.Reader) !hlc_query_corpus.SparseVectorStats {
    const vdocs = try r.int(u64);
    const nd = try r.count(12);
    const vdims = try aa.alloc(sparse_core.Dimension, nd);
    for (vdims) |*vd| vd.* = .{ .dimension = try r.int(u32), .documents = try r.int(u64) };
    return .{ .documents = vdocs, .dimensions = vdims };
}

fn readMembershipSets(aa: A, r: *codec.Reader, empty_as_null: bool) ![]?*const std.StringHashMapUnmanaged(void) {
    const nsets = try r.count(4);
    if (nsets == 0) return &.{};
    const maps = try aa.alloc(std.StringHashMapUnmanaged(void), nsets);
    const ptrs = try aa.alloc(?*const std.StringHashMapUnmanaged(void), nsets);
    for (maps, ptrs) |*mp, *p| {
        mp.* = .empty;
        const nkeys = try r.count(4);
        if (nkeys != 0 or !empty_as_null) {
            try mp.ensureTotalCapacity(aa, std.math.cast(u32, nkeys) orelse return error.QueryTooComplex);
            for (0..nkeys) |_| try mp.put(aa, try r.blob(), {});
            p.* = mp;
        } else {
            p.* = null;
        }
    }
    return ptrs;
}

fn readAggTreeRequestsBlob(aa: A, r: *codec.Reader, validate: bool) ![]const search_agg_tree.Request {
    const atbytes = try r.blob();
    if (atbytes.len == 0) return &.{};
    var atr = wire.bytes.Reader{ .bytes = atbytes };
    const reqs = try search_agg_tree.readRequests(aa, &atr);
    try atr.end();
    if (validate) try search_agg_tree.validateRequests(reqs);
    return reqs;
}

const PeerShardCtx = struct {
    node: *ClusterNode,
    a: A,
    w_ptr: *ShardWorker,
    gen: *Generation,
    read_ts: u64,
    body_epoch: u64,
};

pub fn onPeerShardQuery(ptr: *anyopaque, a: A, _: t.NodeId, payload: []const u8) anyerror![]u8 {
    const self: *ClusterNode = @ptrCast(@alignCast(ptr));
    var r = codec.Reader{ .bytes = payload };
    const op = std.enums.fromInt(ShardQueryOp, try r.int(u8)) orelse return error.UnsupportedQueryOp;
    const shard_id = try r.int(u64);
    const read_ts = try r.int(u64);

    const w_ptr = self.retainLocalShardFast(shard_id) orelse return error.ShardNotLocal;
    defer self.releaseShardWorker(w_ptr);

    var w = codec.Writer{ .allocator = a };
    errdefer w.deinit();

    // Pre-snapshot metadata / lease / barrier ops do not pin a `Generation`.
    switch (op) {
        .lookup_idempotency => return handleLookupIdempotency(self, a, w_ptr, &r, &w),
        .query_eviction_lease => return handleQueryEvictionLease(a, w_ptr, &r, &w),
        .reverse_barrier => return handleReverseBarrier(self, a, w_ptr, shard_id, read_ts, &r, &w),
        else => {},
    }

    if (w_ptr.currentClosedTs() < read_ts) {
        triggerClosedAdvance(self, w_ptr, shard_id, read_ts);
        try w_ptr.waitClosed(read_ts, 5 * std.time.ns_per_s);
    }
    const body_epoch = w_ptr.body_gate.currentInstallEpoch();
    const gen = switch (try w_ptr.acquireGenerationAt(read_ts)) {
        .ready => |g| g,
        .wait => return error.SnapshotNotReady,
        .stale => return error.StaleSnapshot,
    };
    defer gen.release();

    const ctx = PeerShardCtx{
        .node = self,
        .a = a,
        .w_ptr = w_ptr,
        .gen = gen,
        .read_ts = read_ts,
        .body_epoch = body_epoch,
    };
    return switch (op) {
        .lookup_idempotency, .query_eviction_lease, .reverse_barrier => unreachable,
        .stats => handleShardStats(ctx, &r, &w),
        .fragment => handleShardFragment(ctx, &r, &w),
        .expand_relation => handleExpandRelation(ctx, &r, &w),
        .expand_relation_stable_ids => handleExpandRelationStableIds(ctx, &r, &w),
        .window => handleShardWindow(ctx, &r, &w),
        .materialize_window => handleMaterializeWindow(ctx, &r, &w),
        .point_lookup => handlePointLookup(ctx, &r, &w),
        .point_get => handlePointGet(ctx, &r, &w),
        .hydrate_hits => handleHydrateHits(ctx, &r, &w),
        .fetch_revisions => handleFetchRevisions(ctx, &r, &w),
        .agg_tree => handleAggTree(ctx, &r, &w),
    };
}

fn handleReverseBarrier(
    self: *ClusterNode,
    a: A,
    w_ptr: *ShardWorker,
    shard_id: u64,
    read_ts: hlc.Timestamp,
    r: *codec.Reader,
    w: *codec.Writer,
) ![]u8 {
    if (!w_ptr.is_leader_atomic.load(.acquire)) return error.NotLeader;
    const timeout_ms = try r.int(u32);
    const n_tgts = try r.count(8);
    if (n_tgts > 1024) return error.InvalidReadRequest;
    const tgts = try a.alloc(u64, n_tgts);
    defer a.free(tgts);
    for (tgts) |*dst| dst.* = try r.int(u64);
    try r.end();

    const capped_ns: u64 = @as(u64, @min(@max(timeout_ms, 1), 5000)) * std.time.ns_per_ms;
    if (w_ptr.currentClosedTs() < read_ts) {
        triggerClosedAdvance(self, w_ptr, shard_id, read_ts);
        try w_ptr.waitClosed(read_ts, capped_ns);
    }
    const reverse_coordinator = @import("reverse_coordinator.zig");
    const synced_ts = try reverse_coordinator.waitReverseBarrier(self, shard_id, tgts, read_ts, capped_ns);
    try w.int(u64, synced_ts);
    return w.bytes.toOwnedSlice(a);
}

fn handleLookupIdempotency(self: *ClusterNode, a: A, w_ptr: *ShardWorker, r: *codec.Reader, w: *codec.Writer) ![]u8 {
    const scoped_req_id = try r.blob();
    try r.end();
    w_ptr.lock.lockUncancelable(self.io);
    const rec = w_ptr.engine.state.idempotency.get(scoped_req_id);
    w_ptr.lock.unlock(self.io);
    if (rec) |rec_val| {
        try w.int(u8, 1);
        try w.bytes.appendSlice(a, &rec_val.request_digest);
        try w.int(u8, @intFromEnum(rec_val.tag));
        try w.bytes.appendSlice(a, &rec_val.incarnation);
        try w.bytes.appendSlice(a, &rec_val.revision);
        try w.int(u64, rec_val.hlc_ts);
        try w.int(u64, rec_val.shard_index);
    } else {
        try w.int(u8, 0);
    }
    return w.bytes.toOwnedSlice(a);
}

fn handleQueryEvictionLease(a: A, w_ptr: *ShardWorker, r: *codec.Reader, w: *codec.Writer) ![]u8 {
    const task_id = (try r.take(16))[0..16].*;
    const lease_ns = try r.int(u64);
    try r.end();
    w_ptr.setQueryEvictionLease(task_id, lease_ns);
    try w.int(u8, 1);
    return w.bytes.toOwnedSlice(a);
}

fn handleShardStats(ctx: PeerShardCtx, r: *codec.Reader, w: *codec.Writer) ![]u8 {
    const a = ctx.a;
    const work_units = std.math.cast(usize, try r.int(u64)) orelse std.math.maxInt(usize);
    if (work_units == 0) return error.InvalidQueryBudget;
    var sscope = execution.Scope{ .cancelled = null, .max_work = work_units, .local_only = true };
    sscope.enterWithParent(null);
    defer sscope.leave();

    var req_arena = std.heap.ArenaAllocator.init(a);
    defer req_arena.deinit();
    const ea = req_arena.allocator();

    const nt = try r.count(8);
    const TermReq = struct { fname: []const u8, term: []const u8 };
    const term_reqs = try ea.alloc(TermReq, nt);
    for (term_reqs) |*tr| tr.* = .{ .fname = try r.blob(), .term = try r.blob() };

    const nsq = try r.count(8);
    const SparseReq = struct { vfield: []const u8, dims: []u32 };
    const sparse_reqs = try ea.alloc(SparseReq, nsq);
    for (sparse_reqs) |*sr| {
        const vfield = try r.blob();
        const ndims = try r.count(4);
        const dims = try ea.alloc(u32, ndims);
        for (dims) |*d| d.* = try r.int(u32);
        sr.* = .{ .vfield = vfield, .dims = dims };
    }

    const nexp = try r.count(4);
    const exp_qs = try ea.alloc(logical.Query, nexp);
    for (exp_qs) |*eq| {
        const qbytes = try r.blob();
        var qr = wire.bytes.Reader{ .bytes = qbytes };
        eq.* = try logical.read(ea, &qr);
    }
    try r.end();

    const sh_stats = ctx.w_ptr.shardHandlePinned(null, ctx.body_epoch);
    var eff_st = try ctx.gen.effectiveStatisticsAt(a, hlc.physicalMs(ctx.read_ts), sh_stats.bodyReader());
    defer eff_st.deinit();
    const st = &eff_st.stats;
    const sch = ctx.gen.schema();
    const need_field_stats = nt != 0 or nexp != 0;
    const nf = if (need_field_stats) sch.native.borrow().numFields() else 0;
    try w.int(u64, st.documents);
    try w.int(u32, try checkedU32(nf));
    for (0..nf) |fid| {
        try execution.charge(1);
        const f = try st.field(@intCast(fid));
        try w.int(u64, f.documents);
        try w.int(u64, f.tokens);
        try w.int(u64, f.sum_doc_freq);
    }
    try w.int(u32, try checkedU32(nt));
    for (term_reqs) |tr| {
        try execution.charge(1);
        if (sch.native.borrow().fieldByName(tr.fname)) |fid| {
            const ts = try st.term(a, fid, tr.term);
            try w.int(u64, ts.documents);
            try w.int(u64, ts.frequency);
        } else {
            try w.int(u64, 0);
            try w.int(u64, 0);
        }
    }
    try w.int(u32, try checkedU32(nsq));
    for (sparse_reqs) |sr| {
        try execution.charge(1);
        if (sch.native.borrow().fieldByName(sr.vfield)) |fid| {
            if (fid >= sch.user_fields or sch.native.borrow().field(fid).type != .vector) return error.FieldTypeMismatch;
            const def = sch.native.borrow().field(fid);
            if (def.vector_kind == .sparse and def.sparse_modifier == .idf) {
                try w.int(u8, 1);
                try w.int(u64, try st.sparse.count(fid));
                try w.int(u32, try checkedU32(sr.dims.len));
                try execution.charge(sr.dims.len);
                var stack_dfs: [256]u64 = undefined;
                const dfs = if (sr.dims.len <= stack_dfs.len)
                    stack_dfs[0..sr.dims.len]
                else
                    try ea.alloc(u64, sr.dims.len);
                try st.sparse.lookupDfs(fid, sr.dims, dfs);
                for (dfs) |df| try w.int(u64, df);
            } else {
                try w.int(u8, 0);
            }
        } else {
            try w.int(u8, 0);
        }
    }
    try w.int(u32, try checkedU32(nexp));
    if (nexp != 0) {
        for (exp_qs) |eq| {
            var erep = try hlc_query_corpus.collectShardExpansionPlan(a, ea, sch, st, ctx.gen.native(), eq);
            defer erep.deinit(a);
            try w.int(u32, try checkedU32(erep.partials.len));
            for (erep.partials) |pr| {
                try w.int(u32, pr.node);
                try w.int(u16, pr.field);
                try w.int(u32, try checkedU32(pr.terms.len));
                for (pr.terms) |tr| {
                    try w.blob(tr.text);
                    try w.int(u64, tr.df);
                    try w.int(u64, tr.ttf);
                }
            }
        }
    }
    try w.bytes.appendSlice(a, &sch.fingerprint);
    return w.bytes.toOwnedSlice(a);
}

fn handleShardFragment(ctx: PeerShardCtx, r: *codec.Reader, w: *codec.Writer) ![]u8 {
    const a = ctx.a;
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const aa = arena.allocator();

    const limit = std.math.cast(usize, try r.int(u64)) orelse std.math.maxInt(usize);
    const work_units = std.math.cast(usize, try r.int(u64)) orelse std.math.maxInt(usize);
    const workspace_bytes = std.math.cast(usize, try r.int(u64)) orelse (64 * 1024 * 1024);
    const qbytes = try r.blob();
    var qr = wire.bytes.Reader{ .bytes = qbytes };
    const query = try logical.read(aa, &qr);
    const analytics = try readAnalyticsPlan(aa, r, false);
    const vbytes = try r.blob();
    var exact_vec: ?wire.types.ExactVector = null;
    if (vbytes.len != 0) {
        var vr = wire.bytes.Reader{ .bytes = vbytes };
        exact_vec = try search_values.read(wire.types.ExactVector, aa, &vr);
    }
    const sch = ctx.gen.schema();
    var common = try readCorpusCommon(aa, r, sch);
    var vector_stats: ?vector_query.Statistics = null;
    if ((try r.int(u8)) != 0) {
        const svs = try readSparseVectorStats(aa, r);
        if (exact_vec) |ev| {
            if (try vector_query.field(sch, ev)) |fid| {
                vector_stats = .{ .field = fid, .documents = svs.documents, .dimensions = svs.dimensions };
            }
        }
    }
    const slot_table = try readSlotTable(aa, r);
    var after_opt: ?search_values.Boundary = null;
    var exact_count = true;
    if (r.at < r.bytes.len) {
        const has_after = try r.int(u8);
        if (has_after == 1) {
            const af_raw = try r.blob();
            var afr = wire.bytes.Reader{ .bytes = af_raw };
            after_opt = try search_values.read(search_values.Boundary, aa, &afr);
            try afr.end();
        } else if (has_after != 0) {
            return error.InvalidReadRequest;
        }
    }
    var min_score_opt: ?f32 = null;
    var mset_ptrs: []?*const std.StringHashMapUnmanaged(void) = &.{};
    var sip_opt: ?sip_mod.SipFilter = null;
    var agg_tree: []const search_agg_tree.Request = &.{};
    var agg_tree_qhash: [32]u8 = @splat(0);
    var agg_tree_allow_missing = false;
    if (r.at < r.bytes.len) {
        const ec_b = try r.int(u8);
        if (ec_b == 0) {
            exact_count = false;
        } else if (ec_b != 1) {
            return error.InvalidReadRequest;
        }
        if (ec_b == 1 and r.at >= r.bytes.len) return error.InvalidReadRequest;
        while (r.at < r.bytes.len) {
            const tag = try r.int(u8);
            switch (tag) {
                FragmentExtTag.min_score_and_membership => {
                    const has_ms = try r.int(u8);
                    if (has_ms == 1) {
                        const ms: f32 = @bitCast(try r.int(u32));
                        if (!std.math.isFinite(ms)) return error.InvalidReadRequest;
                        min_score_opt = ms;
                    } else if (has_ms != 0) {
                        return error.InvalidReadRequest;
                    }
                    mset_ptrs = try readMembershipSets(aa, r, true);
                },
                FragmentExtTag.sip_filter => sip_opt = try sip_mod.SipFilter.deserialize(aa, try r.blob()),
                FragmentExtTag.agg_tree => {
                    agg_tree_qhash = (try r.take(32))[0..32].*;
                    agg_tree = try readAggTreeRequestsBlob(aa, r, true);
                },
                FragmentExtTag.agg_tree_allow_missing => agg_tree_allow_missing = true,
                else => return error.InvalidReadRequest,
            }
        }
    }
    try r.end();

    var agg_part_arena = std.heap.ArenaAllocator.init(a);
    defer agg_part_arena.deinit();
    var agg_collector: ?hlc_query_agg_tree.PartCollector = if (agg_tree.len != 0)
        try hlc_query_agg_tree.PartCollector.init(
            a,
            ctx.node.io,
            sch,
            ctx.node.similarities.entries,
            agg_tree,
            agg_tree_qhash,
            work_units,
            workspace_bytes,
            null,
            mset_ptrs.len != 0,
            agg_tree_allow_missing,
            &agg_part_arena,
        )
    else
        null;
    defer if (agg_collector) |*ac| ac.deinit();

    var res = try fragment.execute(a, ctx.gen, .{
        .similarities = ctx.node.similarities.entries,
        .query = query,
        .analytics = analytics,
        .vector = exact_vec,
        .vector_stats = vector_stats,
        .after = after_opt,
        .exact_count = exact_count,
        .min_score = min_score_opt,
        .workspace_bytes = workspace_bytes,
        .allowed_keys = if (common.allowed_set) |*set| set else null,
        .sip_filter = if (sip_opt) |*sf| sf else null,
        .membership_sets = mset_ptrs,
        .slot_table = slot_table,
        .eval_ms = hlc.physicalMs(ctx.read_ts),
        .part_visitor = if (agg_collector) |*ac| ac.partVisitor() else null,
        .limit = limit,
        .work_units = work_units,
    }, common.corpus_in, null);
    defer res.deinit();

    const agg_tree_partials: []const agg_wire.WirePartialNode = if (agg_collector) |*ac|
        try ac.finish()
    else
        &.{};

    try w.int(u64, res.count);
    try writeWireHits(w, aa, res.hits);
    try w.blob(if (res.aggregates.len != 0) try encodeWireVal(aa, res.aggregates) else &.{});
    try w.blob(if (res.suggestions.len != 0) try encodeWireVal(aa, res.suggestions) else &.{});
    if (!res.count_exact or agg_tree_partials.len != 0) {
        try w.int(u8, @intFromBool(res.count_exact));
        if (agg_tree_partials.len != 0) {
            try w.int(u8, ReplyExtTag.agg_tree_partials);
            try agg_wire.writeWirePartials(w, aa, agg_tree_partials);
        }
    }
    return w.bytes.toOwnedSlice(a);
}

fn handleExpandRelation(ctx: PeerShardCtx, r: *codec.Reader, w: *codec.Writer) ![]u8 {
    const a = ctx.a;
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const aa = arena.allocator();

    const field = try r.blob();
    const dir = std.enums.fromInt(rels.Direction, try r.int(u8)) orelse return error.InvalidDirection;
    const source_kind = try r.blob();
    var filter_keys: ?[][]const u8 = null;
    if ((try r.int(u8)) != 0) {
        const nk = try r.count(4);
        const sl = try aa.alloc([]const u8, nk);
        for (sl) |*k| k.* = try r.blob();
        filter_keys = sl;
    }
    var sip_opt: ?sip_mod.SipFilter = null;
    var filter_target_ids: ?[]u64 = null;
    var rel_work_units: usize = 500_000_000;
    if (r.at < r.bytes.len) {
        const has_sip = try r.int(u8);
        if (has_sip == 1) {
            sip_opt = try sip_mod.SipFilter.deserialize(aa, try r.blob());
        } else if (has_sip != 0) {
            return error.InvalidReadRequest;
        }
        const has_tids = try r.int(u8);
        if (has_tids == 1) {
            const nt = try r.count(8);
            const sl = try aa.alloc(u64, nt);
            for (sl) |*id| id.* = try r.int(u64);
            filter_target_ids = sl;
        } else if (has_tids != 0) {
            return error.InvalidReadRequest;
        }
        if (r.at < r.bytes.len) {
            const tag = try r.int(u8);
            if (tag != RelExtTag.work_units) return error.InvalidReadRequest;
            rel_work_units = std.math.cast(usize, try r.int(u64)) orelse std.math.maxInt(usize);
            if (rel_work_units == 0) return error.InvalidQueryBudget;
        }
    }
    try r.end();

    var scope = execution.Scope{ .cancelled = null, .max_work = rel_work_units, .local_only = true };
    scope.enterWithParent(null);
    defer scope.leave();

    const sip_ptr: ?*const sip_mod.SipFilter = if (sip_opt) |*sf| sf else null;
    if (dir == .outgoing) {
        const keys = if (filter_target_ids) |tids|
            try ctx.gen.collectLiveIncomingSourcesByStableIdsWithSipAt(field, source_kind, tids, sip_ptr, hlc.physicalMs(ctx.read_ts), aa, aa)
        else
            try ctx.gen.collectLiveIncomingSourcesWithSipAt(field, source_kind, filter_keys, sip_ptr, hlc.physicalMs(ctx.read_ts), aa, aa);
        try w.int(u32, try checkedU32(keys.len));
        for (keys) |k| try w.blob(k);
        return w.bytes.toOwnedSlice(a);
    }

    var known_rel = false;
    for (ctx.gen.schema().relations) |sr| {
        if (std.mem.eql(u8, sr.name, field)) {
            known_rel = true;
            break;
        }
    }
    if (!known_rel) {
        try w.int(u32, 0);
        return w.bytes.toOwnedSlice(a);
    }
    var dedup: std.StringHashMapUnmanaged(void) = .empty;
    var out_keys: std.ArrayList([]const u8) = .empty;
    var lookup_keys: std.ArrayList([]const u8) = .empty;
    if (filter_keys) |fks| {
        try lookup_keys.appendSlice(aa, fks);
        hlc_query_types.sortAndDedupKeys(&lookup_keys);
    } else {
        var pending_charge: usize = 0;
        var parts = ctx.gen.native().iterator();
        while (parts.next()) |part| {
            const reader = part.snapshot.reader();
            for (reader.segments, 0..) |*segment, seg_idx| {
                const sk = part.key_order.segmentKeys(@intCast(seg_idx));
                for (sk.entries) |entry| {
                    pending_charge += 1;
                    if (pending_charge >= 256) {
                        try execution.charge(pending_charge);
                        pending_charge = 0;
                    }
                    if (segment.isDeleted(entry.address.doc)) continue;
                    try lookup_keys.append(aa, entry.key);
                }
            }
        }
        if (pending_charge != 0) try execution.charge(pending_charge);
        hlc_query_types.sortAndDedupKeys(&lookup_keys);
    }
    if (lookup_keys.items.len != 0) {
        const rem_work = rel_work_units -| scope.work.load(.monotonic);
        if (rem_work == 0) return error.QueryTooComplex;
        var lres = try lookup.execute(a, ctx.gen, .{
            .keys = lookup_keys.items,
            .relation = .{ .field = field, .direction = .outgoing, .kind = source_kind },
            .distinct_edges = true,
            .eval_ms = hlc.physicalMs(ctx.read_ts),
        }, rem_work, null);
        defer lres.deinit();
        if (lres.next != null) return error.QueryTooComplex;
        for (lres.rows) |row| {
            if (row.incarnation == null) continue;
            for (row.edges) |e| {
                if (!std.mem.eql(u8, e.kind, source_kind)) continue;
                if (sip_ptr) |f| if (!f.contains(key_dict.stableKeyId(source_kind, e.key))) continue;
                if (!dedup.contains(e.key)) {
                    const owned = try aa.dupe(u8, e.key);
                    try dedup.put(aa, owned, {});
                    try out_keys.append(aa, owned);
                }
            }
        }
    }
    try w.int(u32, try checkedU32(out_keys.items.len));
    for (out_keys.items) |k| try w.blob(k);
    return w.bytes.toOwnedSlice(a);
}

fn handleExpandRelationStableIds(ctx: PeerShardCtx, r: *codec.Reader, w: *codec.Writer) ![]u8 {
    const a = ctx.a;
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const aa = arena.allocator();

    const field = try r.blob();
    const source_kind = try r.blob();
    var filter_target_ids: ?[]u64 = null;
    const has_tids = try r.int(u8);
    if (has_tids == 1) {
        const nt = try r.count(8);
        const sl = try aa.alloc(u64, nt);
        for (sl) |*id| id.* = try r.int(u64);
        filter_target_ids = sl;
    } else if (has_tids != 0) {
        return error.InvalidReadRequest;
    }
    var sip_opt: ?sip_mod.SipFilter = null;
    const has_sip = try r.int(u8);
    if (has_sip == 1) {
        sip_opt = try sip_mod.SipFilter.deserialize(aa, try r.blob());
    } else if (has_sip != 0) {
        return error.InvalidReadRequest;
    }
    const nr = try r.count(16);
    const ranges = try aa.alloc(csr_mod.PartitionRange, nr);
    for (ranges) |*rng| rng.* = .{ .first = try r.int(u64), .last = try r.int(u64) };
    var rel_work_units: usize = 500_000_000;
    if (r.at < r.bytes.len) {
        const tag = try r.int(u8);
        if (tag != RelExtTag.work_units) return error.InvalidReadRequest;
        rel_work_units = std.math.cast(usize, try r.int(u64)) orelse std.math.maxInt(usize);
        if (rel_work_units == 0) return error.InvalidQueryBudget;
    }
    try r.end();

    var scope = execution.Scope{ .cancelled = null, .max_work = rel_work_units, .local_only = true };
    scope.enterWithParent(null);
    defer scope.leave();

    const sip_ptr: ?*const sip_mod.SipFilter = if (sip_opt) |*sf| sf else null;
    const res = try ctx.gen.collectLiveIncomingStableIdsWithSipAt(
        field,
        source_kind,
        filter_target_ids,
        sip_ptr,
        ranges,
        hlc.physicalMs(ctx.read_ts),
        aa,
        aa,
    );
    try w.int(u32, try checkedU32(res.ids.len));
    for (res.ids) |id| try w.int(u64, id);
    try w.int(u32, try checkedU32(res.bucket_ends.len));
    for (res.bucket_ends) |e| try w.int(u64, e);
    return w.bytes.toOwnedSlice(a);
}

fn handleShardWindow(ctx: PeerShardCtx, r: *codec.Reader, w: *codec.Writer) ![]u8 {
    const a = ctx.a;
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const aa = arena.allocator();

    const work_units = std.math.cast(usize, try r.int(u64)) orelse std.math.maxInt(usize);
    const workspace_bytes = std.math.cast(usize, try r.int(u64)) orelse (64 * 1024 * 1024);
    const qbytes = try r.blob();
    var qr = wire.bytes.Reader{ .bytes = qbytes };
    const query = try logical.read(aa, &qr);
    const analytics = try readAnalyticsPlan(aa, r, false);
    const bbytes = try r.blob();
    var br_r = wire.bytes.Reader{ .bytes = bbytes };
    const branches = try search_values.read([]const search_window.Branch, aa, &br_r);

    const sch = ctx.gen.schema();
    var common = try readCorpusCommon(aa, r, sch);

    const nbvs = try r.count(1);
    if (nbvs != branches.len) return error.InvalidSearchRequest;
    const bvs = try aa.alloc(?hlc_query_corpus.SparseVectorStats, nbvs);
    for (bvs) |*dst| {
        dst.* = if ((try r.int(u8)) != 0) try readSparseVectorStats(aa, r) else null;
    }
    const slot_table = try readSlotTable(aa, r);
    const mf_bytes = try r.blob();
    var mf_check: []const search_model.Feature = &.{};
    if (mf_bytes.len != 0) {
        var mfr = wire.bytes.Reader{ .bytes = mf_bytes };
        mf_check = try search_values.read([]const search_model.Feature, aa, &mfr);
    }
    var mem_set_ptrs: []const ?*const std.StringHashMapUnmanaged(void) = &.{};
    var branch_ths: []?f32 = &.{};
    var agg_tree: []const search_agg_tree.Request = &.{};
    var agg_tree_qhash: [32]u8 = @splat(0);
    var agg_tree_allow_missing = false;
    while (r.at < r.bytes.len) {
        const tag = try r.int(u8);
        switch (tag) {
            WindowExtTag.membership_sets => mem_set_ptrs = try readMembershipSets(aa, r, false),
            WindowExtTag.branch_thresholds => {
                const nth = try r.count(1);
                if (nth > branches.len) return error.InvalidSearchRequest;
                branch_ths = try aa.alloc(?f32, nth);
                for (branch_ths) |*dst| {
                    const has = try r.int(u8);
                    if (has == 1) {
                        const th: f32 = @bitCast(try r.int(u32));
                        if (!std.math.isFinite(th)) return error.InvalidSearchRequest;
                        dst.* = th;
                    } else if (has == 0) {
                        dst.* = null;
                    } else {
                        return error.InvalidSearchRequest;
                    }
                }
            },
            WindowExtTag.agg_tree => {
                agg_tree_qhash = (try r.take(32))[0..32].*;
                agg_tree = try readAggTreeRequestsBlob(aa, r, true);
            },
            WindowExtTag.agg_tree_allow_missing => agg_tree_allow_missing = true,
            else => return error.InvalidSearchRequest,
        }
    }
    try r.end();

    var win_res = try hlc_query_window.executeShardWindow(a, ctx.gen, .{
        .similarities = ctx.node.similarities.entries,
        .query = query,
        .analytics = analytics,
        .branches = branches,
        .branch_vector_stats = bvs,
        .branch_score_thresholds = branch_ths,
        .allowed_keys = if (common.allowed_set) |*set| set else null,
        .membership_sets = mem_set_ptrs,
        .slot_table = slot_table,
        .eval_ms = hlc.physicalMs(ctx.read_ts),
        .model_features_check = mf_check,
        .agg_tree = agg_tree,
        .agg_tree_query_hash = agg_tree_qhash,
        .agg_tree_allow_missing_fields = agg_tree_allow_missing,
        .io = ctx.node.io,
        .workspace_bytes = workspace_bytes,
        .work_units = work_units,
        .part_exec = ctx.node.work_exec,
        .busy_exec = ctx.node.rpc_exec,
    }, common.corpus_in, null);
    defer win_res.deinit();

    try w.int(u64, win_res.count);
    try w.blob(if (win_res.aggregates.len != 0) try encodeWireVal(aa, win_res.aggregates) else &.{});
    try w.blob(if (win_res.suggestions.len != 0) try encodeWireVal(aa, win_res.suggestions) else &.{});
    try w.int(u32, try checkedU32(win_res.branches.len));
    for (win_res.branches) |br_out| {
        try w.int(u64, br_out.ann_segments);
        try w.int(u64, br_out.exact_segments);
        try w.int(u64, br_out.visited_nodes);
        try w.int(u64, br_out.fallback_segments);
        try w.int(u64, br_out.distance_evaluations);
        try w.int(u32, try checkedU32(br_out.hits.len));
        for (br_out.hits) |h| {
            try w.int(u32, h.unit);
            try w.int(u64, h.ordinal);
            try w.blob(h.key);
            try w.int(u32, @bitCast(h.score));
        }
    }
    if (win_res.agg_tree_partials.len != 0) {
        try w.int(u8, ReplyExtTag.agg_tree_partials);
        try agg_wire.writeWirePartials(w, aa, win_res.agg_tree_partials);
    }
    return w.bytes.toOwnedSlice(a);
}

fn handleMaterializeWindow(ctx: PeerShardCtx, r: *codec.Reader, w: *codec.Writer) ![]u8 {
    const a = ctx.a;
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const aa = arena.allocator();

    const limit = std.math.cast(usize, try r.int(u64)) orelse std.math.maxInt(usize);
    const work_units = std.math.cast(usize, try r.int(u64)) orelse std.math.maxInt(usize);
    const analytics = try readAnalyticsPlan(aa, r, false);
    const nc = try r.count(8);
    const cands = try aa.alloc(hlc_query_types.WindowCandidateInput, nc);
    for (cands) |*c| {
        const key = try r.blob();
        const score: f32 = @bitCast(try r.int(u32));
        if (!std.math.isFinite(score)) return error.InvalidScore;
        c.* = .{ .key = key, .score = score };
    }
    const slot_table = try readSlotTable(aa, r);
    const fbytes = try r.blob();
    var features: []const search_model.Feature = &.{};
    if (fbytes.len != 0) {
        var fr = wire.bytes.Reader{ .bytes = fbytes };
        features = try search_values.read([]const search_model.Feature, aa, &fr);
    }
    var rescore_opt: ?hlc_query_types.ShardRescoreSpec = null;
    var min_score_opt: ?f32 = null;
    var workspace_bytes: usize = 64 * 1024 * 1024;
    while (r.at < r.bytes.len) {
        const tag = try r.int(u8);
        switch (tag) {
            MaterializeExtTag.rescore => {
                const vbytes = try r.blob();
                var vr = wire.bytes.Reader{ .bytes = vbytes };
                const vec = try search_values.read(wire.types.ExactVector, aa, &vr);
                try vr.end();
                const missing = std.enums.fromInt(search_retrieve_ext.MissingPolicy, try r.int(u8)) orelse return error.InvalidReadRequest;
                var score_th: ?f32 = null;
                const has_th = try r.int(u8);
                if (has_th == 1) {
                    const th: f32 = @bitCast(try r.int(u32));
                    if (!std.math.isFinite(th)) return error.InvalidReadRequest;
                    score_th = th;
                } else if (has_th != 0) {
                    return error.InvalidReadRequest;
                }
                var vstats: ?hlc_query_corpus.SparseVectorStats = null;
                const has_vs = try r.int(u8);
                if (has_vs == 1) {
                    vstats = try readSparseVectorStats(aa, r);
                } else if (has_vs != 0) {
                    return error.InvalidReadRequest;
                }
                workspace_bytes = std.math.cast(usize, try r.int(u64)) orelse (64 * 1024 * 1024);
                rescore_opt = .{
                    .vector = vec,
                    .vector_stats = vstats,
                    .missing = missing,
                    .score_threshold = score_th,
                };
            },
            MaterializeExtTag.min_score => {
                const ms: f32 = @bitCast(try r.int(u32));
                if (!std.math.isFinite(ms)) return error.InvalidReadRequest;
                min_score_opt = ms;
            },
            MaterializeExtTag.candidate_locs => {
                for (cands) |*c| {
                    const has = try r.int(u8);
                    if (has == 1) {
                        c.has_loc = true;
                        c.unit = try r.int(u32);
                        c.ordinal = try r.int(u64);
                    } else if (has != 0) {
                        return error.InvalidReadRequest;
                    }
                }
            },
            else => return error.InvalidReadRequest,
        }
    }
    try r.end();

    const sh = ctx.w_ptr.shardHandlePinned(null, ctx.body_epoch);
    const mres = try hlc_query_window.materializeShardWindow(
        a,
        ctx.gen,
        sh.bodyReader(),
        analytics,
        slot_table,
        features,
        rescore_opt,
        min_score_opt,
        cands,
        limit,
        work_units,
        workspace_bytes,
        null,
    );
    defer if (mres.feature_arena) |ar| {
        ar.deinit();
        a.destroy(ar);
    };
    defer hlc_query_types.freeSearchHits(a, mres.hits);

    try writeWireHits(w, aa, mres.hits);
    try w.blob(if (mres.feature_rows.len != 0) try encodeWireVal(aa, mres.feature_rows) else &.{});
    return w.bytes.toOwnedSlice(a);
}

fn handlePointLookup(ctx: PeerShardCtx, r: *codec.Reader, w: *codec.Writer) ![]u8 {
    const a = ctx.a;
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const aa = arena.allocator();

    const work_units = std.math.cast(usize, try r.int(u64)) orelse std.math.maxInt(usize);
    const nk = try r.count(4);
    const keys = try aa.alloc([]const u8, nk);
    for (keys) |*k| k.* = try r.blob();
    const values_plan = try readAnalyticsPlan(aa, r, false);
    const rbytes = try r.blob();
    var eff_rel: ?lookup.Relation = null;
    if (rbytes.len != 0) {
        var rr = wire.bytes.Reader{ .bytes = rbytes };
        eff_rel = try search_values.read(lookup.Relation, aa, &rr);
        if (eff_rel.?.direction == .outgoing) {
            var known = false;
            for (ctx.gen.schema().relations) |sr| {
                if (std.mem.eql(u8, sr.name, eff_rel.?.field)) {
                    known = true;
                    break;
                }
            }
            if (!known) eff_rel = null;
        }
    }
    try r.end();

    var lres = try lookup.executePageWith(
        a,
        ctx.gen,
        .{
            .keys = keys,
            .values = values_plan,
            .relation = eff_rel,
            .distinct_edges = false,
            .eval_ms = hlc.physicalMs(ctx.read_ts),
        },
        ctx.node.similarities.entries,
        std.math.maxInt(usize),
        work_units,
        null,
    );
    defer lres.deinit();
    if (lres.next != null) return error.QueryTooComplex;

    try w.blob(if (lres.rows.len != 0) try encodeWireVal(aa, lres.rows) else &.{});
    return w.bytes.toOwnedSlice(a);
}

fn handlePointGet(ctx: PeerShardCtx, r: *codec.Reader, w: *codec.Writer) ![]u8 {
    const a = ctx.a;
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const aa = arena.allocator();

    const kind = try r.blob();
    const key = try r.blob();
    const fbytes = try r.blob();
    try r.end();

    const digest = try ids.entityDigest(.{ .kind = kind, .key = key });
    const hash = std.mem.readInt(u64, digest[0..8], .big);
    const rng = ctx.w_ptr.rangeSnapshot();
    if (hash < rng.first or hash > rng.last) return error.ShardNotLocal;

    var filter = search_inspect.SourceFilter{};
    if (fbytes.len != 0) {
        var fr = wire.bytes.Reader{ .bytes = fbytes };
        filter = try search_inspect.readSourceFilter(aa, &fr);
        try fr.end();
    }
    var pscope = execution.Scope{ .cancelled = null, .max_work = 64 * 1024 * 1024, .local_only = true };
    pscope.enterWithParent(null);
    defer pscope.leave();

    const sh = ctx.w_ptr.shardHandlePinned(null, ctx.body_epoch);
    var res = try inspect_source.readEntityFromGenerationAt(a, ctx.gen, sh.bodyReader(), .{ .kind = kind, .key = key }, filter, hlc.physicalMs(ctx.read_ts));
    defer res.deinit(a);

    try w.int(u8, @intFromBool(res.found));
    try w.int(u8, @intFromBool(res.entity.present));
    try w.bytes.appendSlice(a, &res.entity.incarnation);
    try w.bytes.appendSlice(a, &res.entity.revision);
    if (res.source_json) |src| {
        try w.int(u8, 1);
        try w.blob(src);
    } else {
        try w.int(u8, 0);
    }
    return w.bytes.toOwnedSlice(a);
}

fn handleHydrateHits(ctx: PeerShardCtx, r: *codec.Reader, w: *codec.Writer) ![]u8 {
    const a = ctx.a;
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const aa = arena.allocator();

    const work_units = std.math.cast(usize, try r.int(u64)) orelse std.math.maxInt(usize);
    const qbytes = try r.blob();
    var qr = wire.bytes.Reader{ .bytes = qbytes };
    const query = try logical.read(aa, &qr);
    try qr.end();
    const nt = try r.count(8);
    const targets = try aa.alloc(inspect_source.HydrateTarget, nt);
    for (targets) |*tgt| {
        const key = try r.blob();
        const score: f32 = @bitCast(try r.int(u32));
        if (!std.math.isFinite(score)) return error.InvalidScore;
        tgt.* = .{ .key = key, .score = score };
    }
    const sbytes = try r.blob();
    var source: ?search_inspect.SourceFilter = null;
    if (sbytes.len != 0) {
        var sr = wire.bytes.Reader{ .bytes = sbytes };
        source = try search_inspect.readSourceFilterOpt(aa, &sr);
        try sr.end();
    }
    const hbytes = try r.blob();
    var highlight: ?search_inspect.HighlightPlan = null;
    if (hbytes.len != 0) {
        var hr = wire.bytes.Reader{ .bytes = hbytes };
        highlight = try search_inspect.readHighlightPlanOpt(aa, &hr);
        try hr.end();
    }
    const explain_raw = try r.int(u8);
    if (explain_raw > 1) return error.InvalidReadRequest;
    const has_label = try r.int(u8);
    if (has_label > 1) return error.InvalidReadRequest;
    const ext_label: ?[]const u8 = if (has_label == 1) try r.blob() else null;
    const has_corpus_raw = try r.int(u8);
    if (has_corpus_raw > 1) return error.InvalidReadRequest;
    const corpus_opt: ?Corpus.Input = if (has_corpus_raw == 1)
        (try readCorpusCommon(aa, r, ctx.gen.schema())).corpus_in
    else
        null;
    var tolerate_missing_and_ttl = false;
    var eval_ms_opt: ?u64 = null;
    var inner_hits_specs: []const search_nested_hits.Spec = &.{};
    while (r.at < r.bytes.len) {
        const tag = try r.int(u8);
        if (tag == HydrateExtTag.tolerate_missing_and_ttl and !tolerate_missing_and_ttl) {
            tolerate_missing_and_ttl = true;
            const has_eval = try r.int(u8);
            if (has_eval == 1) {
                eval_ms_opt = try r.int(u64);
            } else if (has_eval != 0) {
                return error.InvalidReadRequest;
            }
        } else if (tag == HydrateExtTag.inner_hits and inner_hits_specs.len == 0) {
            const ihbytes = try r.blob();
            var ihr = wire.bytes.Reader{ .bytes = ihbytes };
            inner_hits_specs = try search_nested_hits.readSpecs(aa, &ihr);
            try ihr.end();
        } else {
            return error.InvalidReadRequest;
        }
    }
    try r.end();

    const sh = ctx.w_ptr.shardHandlePinned(null, ctx.body_epoch);
    var hres = try inspect_source.hydrateShardHits(
        a,
        ctx.gen,
        sh.bodyReader(),
        .{
            .similarities = ctx.node.similarities.entries,
            .query = query,
            .targets = targets,
            .source = source,
            .highlight = highlight,
            .explain = explain_raw == 1,
            .external_score_label = ext_label,
            .tolerate_missing_and_ttl = tolerate_missing_and_ttl,
            .eval_ms = eval_ms_opt,
            .inner_hits = inner_hits_specs,
            .work_units = work_units,
        },
        corpus_opt,
        null,
    );
    defer hres.deinit();

    try w.blob(if (hres.items.len != 0) try encodeWireVal(aa, hres.items) else &.{});
    try w.int(u64, hres.work_used);
    try w.int(u64, hres.matched_highlight_mask);
    return w.bytes.toOwnedSlice(a);
}

fn handleFetchRevisions(ctx: PeerShardCtx, r: *codec.Reader, w: *codec.Writer) ![]u8 {
    const a = ctx.a;
    const kind = try r.blob();
    if (!std.mem.eql(u8, kind, ctx.gen.schema().kind)) return error.ShardNotLocal;
    const nk = try r.count(4);
    var scan = Generation.Scan.init(a, ctx.gen);
    defer scan.deinit();
    const eval_ms = hlc.physicalMs(ctx.read_ts);

    try w.int(u32, try checkedU32(nk));
    const rng = ctx.w_ptr.rangeSnapshot();
    for (0..nk) |_| {
        const key = try r.blob();
        const digest = try ids.entityDigest(.{ .kind = kind, .key = key });
        const hash = std.mem.readInt(u64, digest[0..8], .big);
        if (hash < rng.first or hash > rng.last) return error.ShardNotLocal;
        if (try scan.entityAt(key, eval_ms)) |ent| {
            try w.int(u8, 1);
            try w.bytes.appendSlice(a, &ent.anchor.metadata.revision);
        } else {
            try w.int(u8, 0);
        }
    }
    try r.end();
    return w.bytes.toOwnedSlice(a);
}

fn handleAggTree(ctx: PeerShardCtx, r: *codec.Reader, w: *codec.Writer) ![]u8 {
    const a = ctx.a;
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const aa = arena.allocator();

    const mode = std.enums.fromInt(agg_wire.Mode, try r.int(u8)) orelse return error.InvalidReadRequest;
    const depth = try r.int(u32);
    const query_hash = (try r.take(32))[0..32].*;
    const work_units = std.math.cast(usize, try r.int(u64)) orelse std.math.maxInt(usize);
    const workspace_bytes = std.math.cast(usize, try r.int(u64)) orelse (64 * 1024 * 1024);
    const qbytes = try r.blob();
    var qr = wire.bytes.Reader{ .bytes = qbytes };
    const query = try logical.read(aa, &qr);
    try qr.end();
    const analytics = try readAnalyticsPlan(aa, r, true);
    const agg_tree = try readAggTreeRequestsBlob(aa, r, false);
    const sch = ctx.gen.schema();
    var common = try readCorpusCommon(aa, r, sch);
    const slot_table = try readSlotTable(aa, r);
    const mset_ptrs = try readMembershipSets(aa, r, true);
    const page_keys = try agg_wire.readPageKeys(aa, r);
    var allow_missing_fields = false;
    if (r.at < r.bytes.len) {
        const tag = try r.int(u8);
        if (tag != AggTreeExtTag.allow_missing_fields) return error.InvalidReadRequest;
        allow_missing_fields = true;
    }
    try r.end();

    var ares = try hlc_query_agg_tree.executeShardAggTree(a, ctx.node.io, ctx.gen, .{
        .mode = mode,
        .depth = depth,
        .query_hash = query_hash,
        .similarities = ctx.node.similarities.entries,
        .query = query,
        .analytics = analytics,
        .agg_tree = agg_tree,
        .allowed_keys = if (common.allowed_set) |*set| set else null,
        .membership_sets = mset_ptrs,
        .slot_table = slot_table,
        .page_keys = page_keys,
        .allow_missing_fields = allow_missing_fields,
        .eval_ms = hlc.physicalMs(ctx.read_ts),
        .work_units = work_units,
        .workspace_bytes = workspace_bytes,
    }, common.corpus_in, null);
    defer ares.deinit();

    try agg_wire.writeWirePartials(w, aa, ares.partials);
    try agg_wire.writeWireDiscoveries(w, ares.discoveries);
    return w.bytes.toOwnedSlice(a);
}
