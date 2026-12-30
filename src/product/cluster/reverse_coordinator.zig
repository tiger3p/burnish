//! Cross-Shard Reverse-Edge (`BRSHDREV`) Durability Coordinator & Shipper.
//!
//! Owns source-shard WAL compaction fencing (`unacked_origins`, `fence_sticky_all`),
//! local cross-shard reverse commit tracking (`inflight_local_revs`), asynchronous
//! outbound delivery on dedicated `rev_exec` (`ReverseShipJob`), and per-target-shard
//! exponential-backoff retry probing (`retry_remote_revs`, `retry_probe_active`,
//! `retry_shard_backoff`) so cross-shard incoming relation CSR edges are never
//! silently dropped across crashes, elections, or temporary peer partitions.
//!
//! Lock Discipline:
//! - `ReverseCoordinator.inflight_local_revs` and `reverse_queue` are protected by
//!   `node.raft_lock`.
//! - `ReverseCoordinator.done_lock` is a pure leaf lock (never nests `raft_lock`,
//!   `queue_lock`, or `leader_lock`) protecting `inflight_remote_rev`,
//!   `active_rev_jobs`, `unacked_origins`, `fence_sticky_all`, and retry queues.
const std = @import("std");
const waitTimeoutNs = @import("node_components.zig").waitTimeoutNs;
const A = std.mem.Allocator;
const run = @import("../../runtime/executor.zig");
const t = @import("../consensus/types.zig");
const hlc = @import("../journal/hlc.zig");
const raft_host = @import("../host/raft_host.zig");
const IncomingReverseEdge = @import("../shard/shard_indexer.zig").IncomingReverseEdge;
const shard_state = @import("../shard/shard_state.zig");
const EntitiesAnchor = @import("../read/entities.zig").Anchor;
const codec = @import("../codec.zig");
const shard_codec = @import("shard_codec.zig");
const shard_worker = @import("shard_worker.zig");
const ShardWorker = shard_worker.ShardWorker;
const ids = @import("../source/identity.zig");
const cluster_control = @import("cluster_control.zig");
const cluster_node = @import("cluster_node.zig");
const ClusterNode = cluster_node.ClusterNode;

pub const RevWaitKey = struct {
    group: t.GroupId,
    index: u64,
};

pub const ReverseOrigin = struct {
    shard_id: u64,
    index: u64,
};

pub const OriginTargetKey = struct {
    origin: ReverseOrigin,
    target_shard_id: u64,
};

pub const DrainResult = union(enum) {
    /// All cross-shard reverse batches emitted by this origin committed on their
    /// target shards; payload is the exact maximum target commit HLC (`0` if none).
    synced: hlc.Timestamp,
    /// At least one target shard deferred into `retry_remote_revs`/`resync_pending`
    /// or timed out; `.fresh`/`.at_least` relational reads will fail closed until caught up.
    deferred,
};

pub const PairDeliverySample = struct {
    source_hlc: hlc.Timestamp = 0,
    target_ts: hlc.Timestamp = 0,
};

pub const PairDeliveryRing = struct {
    samples: [16]PairDeliverySample = @splat(.{}),
    next: u8 = 0,
    count: u8 = 0,
    /// Conservative watermark for samples evicted from the 16-slot ring so
    /// concurrent writes can never hide an older `[T1, T2)` delivery window (`ZS-490`).
    evicted_min_source_hlc: hlc.Timestamp = 0,
    evicted_max_target_ts: hlc.Timestamp = 0,

    pub fn record(self: *PairDeliveryRing, source_hlc: hlc.Timestamp, target_ts: hlc.Timestamp) void {
        if (self.count == self.samples.len) {
            const old = self.samples[self.next];
            if (self.evicted_max_target_ts == 0 or old.source_hlc < self.evicted_min_source_hlc) {
                self.evicted_min_source_hlc = old.source_hlc;
            }
            if (old.target_ts > self.evicted_max_target_ts) {
                self.evicted_max_target_ts = old.target_ts;
            }
        }
        self.samples[self.next] = .{ .source_hlc = source_hlc, .target_ts = target_ts };
        self.next = @intCast((@as(usize, self.next) + 1) % self.samples.len);
        if (self.count < self.samples.len) self.count += 1;
    }

    pub fn maxTargetTsUpTo(self: *const PairDeliveryRing, read_ts: hlc.Timestamp) hlc.Timestamp {
        var best: hlc.Timestamp = 0;
        if (self.evicted_max_target_ts != 0 and self.evicted_min_source_hlc <= read_ts) {
            best = self.evicted_max_target_ts;
        }
        for (self.samples[0..self.count]) |s| {
            if (s.source_hlc <= read_ts and s.target_ts > best) best = s.target_ts;
        }
        return best;
    }
};

pub const ResyncKey = struct {
    source_shard_id: u64,
    target_shard_id: u64,
};

pub const ResyncEntry = struct {
    target_kind: ?[]u8 = null,
    /// Earliest unacked Raft index on `source_shard_id` fenced by this pending resync.
    fence_index: u64,
    /// Highest Raft index on `source_shard_id` whose reverse deltas overflowed into this resync.
    cutoff_index: u64,
    next_retry_ns: i96 = 0,
    backoff_ms: u64 = 250,
};

pub const LocalRevProposal = struct {
    group: t.GroupId,
    payload: *t.Buffer,
    target_kind: ?[]u8 = null,
    origin: ?ReverseOrigin = null,

    pub fn deinit(self: LocalRevProposal, a: A) void {
        self.payload.release();
        if (self.target_kind) |tk| a.free(tk);
    }
};

pub const TrackedLocalRev = struct {
    payload: *t.Buffer,
    target_kind: ?[]u8 = null,
    term: u64,
    origin: ?ReverseOrigin = null,
};

pub const TrackedLocalRevWithShard = struct {
    shard_id: u64,
    payload: *t.Buffer,
    target_kind: ?[]u8 = null,
    origin: ?ReverseOrigin,
};

pub const OutboundRemoteRev = struct {
    shard_id: u64,
    buf: *t.Buffer,
    target_kind: ?[]u8 = null,
    origin: ?ReverseOrigin = null,
};

const RetryRemoteRev = struct {
    shard_id: u64,
    payload: *t.Buffer,
    target_kind: ?[]u8 = null,
    origin: ?ReverseOrigin = null,
    extra_origins: []ReverseOrigin = &.{},
    /// Per-source maximum Raft index preserved across coalescing so spilling a
    /// previously coalesced entry never truncates `resync_pending.cutoff_index` (`ZS-358`).
    cutoff_origins: []ReverseOrigin = &.{},
    next_retry_ns: i96,
    backoff_ms: u64 = 250,
};

const BulkRemoteStage = struct {
    arena: std.heap.ArenaAllocator,
    target_kind: ?[]u8 = null,
    edges: std.ArrayList(IncomingReverseEdge) = .empty,
    origins: std.ArrayList(ReverseOrigin) = .empty,
    bytes: usize = 0,

    fn deinit(self: *BulkRemoteStage, a: A) void {
        self.edges.deinit(a);
        self.origins.deinit(a);
        if (self.target_kind) |tk| a.free(tk);
        self.arena.deinit();
    }
};

const bulk_stage_flush_edges: usize = 512;
const bulk_stage_flush_bytes: usize = 64 * 1024;
const resync_chunk_edges: usize = 256;

/// Default memory bounds for offline-target reverse-edge retry buffering (`ZS-358`):
/// - `default_retry_target_max_bytes` (4 MiB): per-target-shard coalesced retry cap before
///   spilling to O(1) watermark-based `resync_pending`; target-scoped write backpressure
///   engages at half this cap (2 MiB) so online writes stop growing memory before spill.
/// - `default_retry_total_max_bytes` (32 MiB): node-wide retry cap across all offline targets.
/// - `default_retry_target_max_edges` (16,384): per-target coalesced edge cap for tiny keys.
pub const default_retry_target_max_bytes: usize = 4 * 1024 * 1024;
pub const default_retry_total_max_bytes: usize = 32 * 1024 * 1024;
pub const default_retry_target_max_edges: usize = 16_384;

pub const ReverseCoordinator = struct {
    /// Queued cross-shard `BRSHDREV` reverse edge deliveries (protected by `node.raft_lock`).
    reverse_queue: std.ArrayList(shard_worker.OutgoingReverseDelta) = .empty,
    /// In-flight local `BRSHDREV` commits keyed by `(target_group, target_index)` (protected by `node.raft_lock`).
    inflight_local_revs: std.AutoHashMapUnmanaged(RevWaitKey, TrackedLocalRev) = .empty,
    /// Pure leaf lock protecting `inflight_remote_rev`, `active_rev_jobs`,
    /// `unacked_origins`, `fence_sticky_all`, and retry structures.
    done_lock: std.Io.Mutex = .init,
    done_cond: std.Io.Condition = .init,
    inflight_remote_rev: usize = 0,
    active_rev_jobs: usize = 0,
    purge_in_progress: usize = 0,
    purging_atomic: std.atomic.Value(bool) = .init(false),
    /// Per-source-entry count of cross-shard reverse batches not yet durably committed
    /// on their target shards. Blocks `shard.ckpt` & WAL compaction past any unacked
    /// `(source_shard, source_index)`.
    unacked_origins: std.AutoHashMapUnmanaged(ReverseOrigin, usize) = .empty,
    /// Exact `(origin, target_shard_id)` pending batch count so per-query reverse barriers
    /// wait/fail-closed strictly on participating target shards without blocking behind
    /// unrelated offline shards (`ZS-490`).
    origin_targets: std.AutoHashMapUnmanaged(OriginTargetKey, usize) = .empty,
    /// Exact `source_hlc` (`T1`) recorded for each active unacked origin (`ZS-490`).
    origin_source_hlc: std.AutoHashMapUnmanaged(ReverseOrigin, hlc.Timestamp) = .empty,
    /// Exact per-origin maximum target commit HLC (`T2`) observed across committed `BRSHDREV`
    /// batches for that origin, consumed by `waitOriginDrain` (`ZS-490`).
    origin_commit_ts: std.AutoHashMapUnmanaged(ReverseOrigin, hlc.Timestamp) = .empty,
    /// Bounded recent `(source_hlc, target_commit_ts)` delivery ring per `(source_shard, target_shard)`
    /// so `waitReverseBarrier` advances `read_ts` past any `[T1, T2)` window (`ZS-490`).
    pair_deliveries: std.AutoHashMapUnmanaged(ResyncKey, PairDeliveryRing) = .empty,
    /// Sticky safety latch set only if OOM prevented tracking an unacked origin (keeps WAL safe).
    fence_sticky_all: bool = false,
    /// Undelivered remote `BRSHDREV` batches deferred for periodic retry by `raftLoop`
    /// when a target shard is temporarily partitioned or electing.
    retry_remote_revs: std.ArrayList(RetryRemoteRev) = .empty,
    /// At most one background retry probe in flight per offline target shard.
    retry_probe_active: std.AutoHashMapUnmanaged(u64, void) = .empty,
    /// Bytes of the in-flight retry probe per target shard (kept in `retry_bytes_by_target`
    /// while the probe executes so backpressure never flaps during 1.5s probe RPCs, `ZS-358`).
    retry_probe_bytes: std.AutoHashMapUnmanaged(u64, usize) = .empty,
    /// Per-target-shard backoff schedule (`250ms -> 5s`) shared across sibling queued items.
    retry_shard_backoff: std.AutoHashMapUnmanaged(u64, struct { next_ns: i96, backoff_ms: u64 }) = .empty,
    /// Per-target-shard and node-wide retry byte tracking + configurable caps (`ZS-358`).
    retry_target_max_bytes: usize = default_retry_target_max_bytes,
    retry_total_max_bytes: usize = default_retry_total_max_bytes,
    retry_target_max_edges: usize = default_retry_target_max_edges,
    /// Optional explicit per-target backpressure threshold (defaults to `max(retry_target_max_bytes / 2, 1)`).
    retry_backpressure_bytes: ?usize = null,
    retry_bytes_by_target: std.AutoHashMapUnmanaged(u64, usize) = .empty,
    retry_total_bytes: usize = 0,
    /// O(1)-per-`(source_shard, target_shard)` watermark resync queue entered when a target
    /// shard's retry buffer exceeds its memory cap (e.g. `DELETE` flood or RF=3 follower
    /// overflow takeover, `ZS-358`).
    resync_pending: std.AutoHashMapUnmanaged(ResyncKey, ResyncEntry) = .empty,
    /// At most one in-flight `ResyncReverseJob` per `(source_shard, target_shard)`.
    resync_probe_active: std.AutoHashMapUnmanaged(ResyncKey, void) = .empty,
    /// Lock-free fast-path indicator: `false` whenever zero target shards are backpressured
    /// or pending resync so normal healthy writes pay only 1 atomic load (`ZS-358`).
    has_backpressured_targets: std.atomic.Value(bool) = .init(false),
    /// Per-target-shard coalescing stage for non-urgent bulk-mode remote `BRSHDREV`
    /// deltas (protected by `done_lock`; each staged shard holds 1 `inflight_remote_rev`
    /// credit transferred directly to its coalesced `ReverseShipJob` on flush).
    bulk_remote_stage: std.AutoHashMapUnmanaged(u64, *BulkRemoteStage) = .empty,
    last_commit_ts: std.atomic.Value(u64) = .init(0),

    pub fn targetBackpressureThreshold(self: *const ReverseCoordinator) usize {
        if (self.retry_backpressure_bytes) |bp| return @max(bp, 1);
        return @max(self.retry_target_max_bytes / 2, 1);
    }

    pub fn totalBackpressureThreshold(self: *const ReverseCoordinator) usize {
        return @max(self.retry_total_max_bytes / 2, 1);
    }

    pub fn deinit(self: *ReverseCoordinator, a: A) void {
        var lrit = self.inflight_local_revs.valueIterator();
        while (lrit.next()) |tr| {
            tr.payload.release();
            if (tr.target_kind) |tk| a.free(tk);
        }
        self.inflight_local_revs.deinit(a);
        self.unacked_origins.deinit(a);
        self.origin_targets.deinit(a);
        self.origin_source_hlc.deinit(a);
        self.origin_commit_ts.deinit(a);
        self.pair_deliveries.deinit(a);
        for (self.retry_remote_revs.items) |rr| {
            rr.payload.release();
            if (rr.target_kind) |tk| a.free(tk);
            if (rr.extra_origins.len != 0) a.free(rr.extra_origins);
            if (rr.cutoff_origins.len != 0) a.free(rr.cutoff_origins);
        }
        self.retry_remote_revs.deinit(a);
        self.retry_probe_active.deinit(a);
        self.retry_probe_bytes.deinit(a);
        self.retry_shard_backoff.deinit(a);
        self.retry_bytes_by_target.deinit(a);
        var rpit = self.resync_pending.valueIterator();
        while (rpit.next()) |rp| {
            if (rp.target_kind) |tk| a.free(tk);
        }
        self.resync_pending.deinit(a);
        self.resync_probe_active.deinit(a);
        var bsit = self.bulk_remote_stage.valueIterator();
        while (bsit.next()) |st_ptr| {
            st_ptr.*.deinit(a);
            a.destroy(st_ptr.*);
        }
        self.bulk_remote_stage.deinit(a);
        for (self.reverse_queue.items) |*d| d.deinit(a);
        self.reverse_queue.deinit(a);
    }
};

/// Re-partition an undelivered `BRSHDREV` batch targeting a retired `old_shard_id`
/// (after online Split `1 -> 2` or Merge `2 -> 1`) across the current `MetaState`
/// placements. Co-located self-kind edges inside a newly merged shard are skipped
/// because the merged shard's `BodyStore` rebuild already indexed them locally.
/// Returns `true` when all destination batches were dispatched (or skipped cleanly).
fn reRouteRetiredReverseBatch(
    node: *ClusterNode,
    payload_bytes: []const u8,
    maybe_target_kind: ?[]const u8,
    origin: ?ReverseOrigin,
    extra_origins: []const ReverseOrigin,
    cutoff_origins: []const ReverseOrigin,
) bool {
    const target_kind = maybe_target_kind orelse return false;
    if (target_kind.len == 0) return false;
    const dec = shard_codec.decodeReverseBatch(node.allocator, payload_bytes) catch return false;
    defer node.allocator.free(dec.edges);

    var by_shard: std.AutoHashMapUnmanaged(u64, std.ArrayList(IncomingReverseEdge)) = .empty;
    defer {
        var it = by_shard.valueIterator();
        while (it.next()) |list| list.deinit(node.allocator);
        by_shard.deinit(node.allocator);
    }

    {
        node.raft_lock.lockUncancelable(node.io);
        defer node.raft_lock.unlock(node.io);
        for (dec.edges) |e| {
            const digest = ids.entityDigest(.{ .kind = target_kind, .key = e.target_key }) catch continue;
            const h = std.mem.readInt(u64, digest[0..8], .big);
            const placement = node.meta.lookupShard(target_kind, h) orelse return false;
            if (std.mem.eql(u8, e.source_kind, target_kind)) {
                if (ids.entityDigest(.{ .kind = e.source_kind, .key = e.source_key })) |src_digest| {
                    const sh = std.mem.readInt(u64, src_digest[0..8], .big);
                    if (sh >= placement.range_first and sh <= placement.range_last) continue;
                } else |_| {}
            }
            const gop = by_shard.getOrPut(node.allocator, placement.shard_id) catch return false;
            if (!gop.found_existing) gop.value_ptr.* = .empty;
            gop.value_ptr.append(node.allocator, e) catch return false;
        }
    }

    const PreparedBatch = struct {
        sid: u64,
        buf: *t.Buffer,
        tk: []u8,
        max_hlc: hlc.Timestamp,
    };
    var prepared: std.ArrayList(PreparedBatch) = .empty;
    var dispatched = false;
    defer {
        if (!dispatched) {
            for (prepared.items) |pb| {
                pb.buf.release();
                node.allocator.free(pb.tk);
            }
        }
        prepared.deinit(node.allocator);
    }

    var bit = by_shard.iterator();
    while (bit.next()) |kv| {
        const edges = kv.value_ptr.items;
        if (edges.len == 0) continue;
        var batch_max_hlc: hlc.Timestamp = 0;
        for (edges) |e| batch_max_hlc = @max(batch_max_hlc, e.source_hlc);
        const buf = shard_codec.encodeReverseBatch(node.allocator, kv.key_ptr.*, edges) catch return false;
        ClusterNode.precompressWalTail(node.allocator, buf);
        const tk = node.allocator.dupe(u8, target_kind) catch {
            buf.release();
            return false;
        };
        prepared.append(node.allocator, .{ .sid = kv.key_ptr.*, .buf = buf, .tk = tk, .max_hlc = batch_max_hlc }) catch {
            buf.release();
            node.allocator.free(tk);
            return false;
        };
    }

    dispatched = true;
    for (prepared.items) |pb| {
        if (origin) |o| beginOriginForTarget(node, o, pb.sid, pb.max_hlc);
        for (extra_origins) |eo| beginOriginForTarget(node, eo, pb.sid, pb.max_hlc);
        const dup_extras: []ReverseOrigin = if (extra_origins.len != 0)
            node.allocator.dupe(ReverseOrigin, extra_origins) catch blk_oom: {
                markStickyFence(node);
                break :blk_oom &.{};
            }
        else
            &.{};
        const dup_cutoffs: []ReverseOrigin = if (cutoff_origins.len != 0)
            node.allocator.dupe(ReverseOrigin, cutoff_origins) catch blk_co: {
                markStickyFence(node);
                break :blk_co &.{};
            }
        else
            &.{};
        addInflight(node, 1);
        dispatchRemoteJob(node, pb.sid, pb.buf, pb.tk, origin, dup_extras, dup_cutoffs, false, 250);
    }
    return true;
}

/// Asynchronous remote `BRSHDREV` reverse-edge delivery job executed on dedicated
/// `rev_exec` so `raftLoop`, `cpu_exec`, and inbound `rpc_exec` never starve or deadlock.
const ReverseShipJob = struct {
    node: *ClusterNode,
    shard_id: u64,
    payload: *t.Buffer,
    target_kind: ?[]u8 = null,
    origin: ?ReverseOrigin = null,
    extra_origins: []ReverseOrigin = &.{},
    cutoff_origins: []ReverseOrigin = &.{},
    /// `true` when dispatched from `retry_remote_revs` (single fast probe, does not
    /// hold foreground `inflight_remote_rev` so healthy shards never stall).
    is_retry_probe: bool = false,
    backoff_ms: u64 = 250,
    work_node: run.Node = undefined,

    fn tryAbsorbIntoActiveResync(self: *ReverseShipJob, node: *ClusterNode) bool {
        if (!node.rev.has_backpressured_targets.load(.acquire)) return false;
        node.rev.done_lock.lockUncancelable(node.io);
        defer node.rev.done_lock.unlock(node.io);
        const probe = RetryRemoteRev{
            .shard_id = self.shard_id,
            .payload = self.payload,
            .target_kind = self.target_kind,
            .origin = self.origin,
            .extra_origins = self.extra_origins,
            .cutoff_origins = self.cutoff_origins,
            .next_retry_ns = 0,
        };
        if (!entryCoveredByResyncLocked(node, probe)) return false;
        // Fold min/max watermarks into `resync_pending` and release origin holds;
        // `defer` releases payload/slices because `handed_to_retry` stays `false`.
        if (self.origin) |o| {
            if (node.rev.resync_pending.getPtr(.{ .source_shard_id = o.shard_id, .target_shard_id = self.shard_id })) |rp| {
                rp.fence_index = @min(rp.fence_index, @max(o.index, 1));
                rp.cutoff_index = @max(rp.cutoff_index, o.index);
            }
            ackOriginForTargetLocked(node, self.shard_id, o);
        }
        for (self.extra_origins) |eo| {
            if (node.rev.resync_pending.getPtr(.{ .source_shard_id = eo.shard_id, .target_shard_id = self.shard_id })) |rp| {
                rp.fence_index = @min(rp.fence_index, @max(eo.index, 1));
                rp.cutoff_index = @max(rp.cutoff_index, eo.index);
            }
            ackOriginForTargetLocked(node, self.shard_id, eo);
        }
        for (self.cutoff_origins) |co| {
            if (node.rev.resync_pending.getPtr(.{ .source_shard_id = co.shard_id, .target_shard_id = self.shard_id })) |rp| {
                rp.cutoff_index = @max(rp.cutoff_index, co.index);
            }
        }
        node.rev.done_cond.broadcast(node.io);
        return true;
    }

    fn runWorker(ptr: *anyopaque) void {
        const self: *ReverseShipJob = @ptrCast(@alignCast(ptr));
        const node = self.node;
        var handed_to_retry = false;
        defer {
            if (!handed_to_retry) {
                self.payload.release();
                if (self.target_kind) |tk| node.allocator.free(tk);
                if (self.extra_origins.len != 0) node.allocator.free(self.extra_origins);
                if (self.cutoff_origins.len != 0) node.allocator.free(self.cutoff_origins);
            }
            const was_retry = self.is_retry_probe;
            const sid = self.shard_id;
            node.allocator.destroy(self);
            node.rev.done_lock.lockUncancelable(node.io);
            if (was_retry) {
                _ = node.rev.retry_probe_active.remove(sid);
                if (node.rev.retry_probe_bytes.fetchRemove(sid)) |kv| {
                    subRetryBytesLocked(node, sid, kv.value);
                }
            } else {
                if (node.rev.inflight_remote_rev > 0) node.rev.inflight_remote_rev -= 1;
                if (node.rev.inflight_remote_rev == 0) node.rev.done_cond.broadcast(node.io);
            }
            if (node.rev.active_rev_jobs > 0) node.rev.active_rev_jobs -= 1;
            if (node.rev.active_rev_jobs == 0) node.rev.done_cond.broadcast(node.io);
            node.rev.done_lock.unlock(node.io);
        }
        const max_attempts: usize = if (self.is_retry_probe) 1 else 15;
        const per_attempt_ns: u64 = if (self.is_retry_probe) 1500 * std.time.ns_per_ms else 1000 * std.time.ns_per_ms;
        var fg_backoff_ms: u64 = 25;
        var attempt: usize = 0;
        while (attempt < max_attempts and !node.stopping.load(.acquire)) : (attempt += 1) {
            // Stop shipping pre-resync stale batches once `(S, T)` has spilled to `resync_pending` (`ZS-358`).
            if (self.tryAbsorbIntoActiveResync(node)) return;
            var rev_outcomes: std.ArrayList(shard_worker.ItemOutcome) = .empty;
            defer rev_outcomes.deinit(node.allocator);
            const ship_res: anyerror!hlc.Timestamp = blk_ship: {
                const ts = node.submitToShardLeader(self.shard_id, self.payload, per_attempt_ns, &rev_outcomes) catch |e| break :blk_ship e;
                for (rev_outcomes.items) |oc| {
                    if (oc.tag == .rejected_frozen) break :blk_ship error.TopologyFrozen;
                }
                break :blk_ship ts;
            };
            if (ship_res) |rev_ts| {
                observeOriginCommit(node, self.shard_id, self.origin, self.extra_origins, rev_ts);
                clearRetryShardBackoff(node, self.shard_id);
                ackOriginsForTarget(node, self.shard_id, self.origin, self.extra_origins);
                return;
            } else |err| {
                const check_topology = (err == error.TopologyFrozen or err == error.UnknownShard or err == error.ShardNotLocal or err == error.ShardUnavailable);
                if (check_topology and !node.stopping.load(.acquire)) {
                    const meta_synced = cluster_control.syncMetaFromLeaderChecked(node);
                    const topo_chk = blk_ex: {
                        node.raft_lock.lockUncancelable(node.io);
                        defer node.raft_lock.unlock(node.io);
                        const exists = node.meta.placements.contains(self.shard_id);
                        const kind_dropped = !exists and
                            meta_synced and
                            self.target_kind != null and
                            self.target_kind.?.len != 0 and
                            !node.meta.schemas.contains(self.target_kind.?);
                        break :blk_ex .{ .exists = exists, .kind_dropped = kind_dropped };
                    };
                    if (!topo_chk.exists) {
                        if (reRouteRetiredReverseBatch(node, self.payload.bytes(), self.target_kind, self.origin, self.extra_origins, self.cutoff_origins)) {
                            clearRetryShardBackoff(node, self.shard_id);
                            ackOriginsForTarget(node, self.shard_id, self.origin, self.extra_origins);
                            return;
                        }
                        if (topo_chk.kind_dropped) {
                            // Target collection was dropped: discard dead reverse batch and
                            // release source WAL compaction fences immediately (`ZS-371`).
                            clearRetryShardBackoff(node, self.shard_id);
                            ackOriginsForTarget(node, self.shard_id, self.origin, self.extra_origins);
                            return;
                        }
                    }
                    // If this batch was emitted by a shard that is ITSELF currently frozen
                    // (e.g. a merge sibling during `.quiesced` pull), bounce immediately to `retry_remote_revs`
                    // so `quiesceLocalShardForPull` never stalls waiting on its own frozen sibling.
                    // For online writes from healthy unfrozen shards, stay in foreground briefly
                    // across Phase 2 freeze so `waitRemoteDrain` preserves `.fresh`/`.at_least` causality!
                    const origin_frozen: bool = blk_of: {
                        node.raft_lock.lockUncancelable(node.io);
                        defer node.raft_lock.unlock(node.io);
                        if (self.origin) |orig| {
                            if (node.local_shards.get(orig.shard_id)) |ow| if (ow.isTopologyFenced()) break :blk_of true;
                        }
                        for (self.extra_origins) |eo| {
                            if (node.local_shards.get(eo.shard_id)) |ow| if (ow.isTopologyFenced()) break :blk_of true;
                        }
                        break :blk_of false;
                    };

                    if (err == error.TopologyFrozen and !self.is_retry_probe and !origin_frozen and !node.rev.purging_atomic.load(.acquire) and attempt + 1 < max_attempts) {
                        node.rev.done_lock.lockUncancelable(node.io);
                        if (!node.stopping.load(.acquire)) {
                            waitTimeoutNs(&node.rev.done_cond, node.io, &node.rev.done_lock, fg_backoff_ms * std.time.ns_per_ms);
                        }
                        node.rev.done_lock.unlock(node.io);
                        fg_backoff_ms = @min(fg_backoff_ms * 2, 100);
                        continue;
                    }
                    if (err == error.TopologyFrozen or err == error.UnknownShard or err == error.ShardNotLocal) {
                        const next_backoff: u64 = if (self.is_retry_probe) @min(self.backoff_ms * 2, 5000) else 50;
                        const next_ns = std.Io.Clock.awake.now(node.io).nanoseconds + @as(i96, @intCast(next_backoff * std.time.ns_per_ms));
                        setRetryShardBackoff(node, self.shard_id, next_ns, next_backoff);
                        if (enqueueRetryRemoteRev(node, .{
                            .shard_id = self.shard_id,
                            .payload = self.payload,
                            .target_kind = self.target_kind,
                            .origin = self.origin,
                            .extra_origins = self.extra_origins,
                            .cutoff_origins = self.cutoff_origins,
                            .next_retry_ns = next_ns,
                            .backoff_ms = next_backoff,
                        }, self.is_retry_probe)) {
                            handed_to_retry = true;
                        }
                        return;
                    }
                }
                const fg_non_topo_limit: usize = if (self.is_retry_probe) 1 else 3;
                if (attempt + 1 >= fg_non_topo_limit or node.stopping.load(.acquire)) {
                    if (!node.stopping.load(.acquire)) {
                        const next_backoff: u64 = if (self.is_retry_probe) @min(self.backoff_ms * 2, 5000) else 250;
                        if (!self.is_retry_probe) {
                            std.log.warn("ClusterNode BRSHDREV delivery to shard={d} deferred to retry queue: {s}", .{ self.shard_id, @errorName(err) });
                        }
                        // Never drop undelivered reverse edges or release `self.origin`:
                        // queue for per-target-shard exponential-backoff retry by `raftLoop`
                        // while keeping source shard's WAL compaction fenced.
                        const next_ns = std.Io.Clock.awake.now(node.io).nanoseconds + @as(i96, @intCast(next_backoff * std.time.ns_per_ms));
                        setRetryShardBackoff(node, self.shard_id, next_ns, next_backoff);
                        if (enqueueRetryRemoteRev(node, .{
                            .shard_id = self.shard_id,
                            .payload = self.payload,
                            .target_kind = self.target_kind,
                            .origin = self.origin,
                            .extra_origins = self.extra_origins,
                            .cutoff_origins = self.cutoff_origins,
                            .next_retry_ns = next_ns,
                            .backoff_ms = next_backoff,
                        }, self.is_retry_probe)) {
                            handed_to_retry = true;
                        }
                    }
                    return;
                }
                node.rev.done_lock.lockUncancelable(node.io);
                if (!node.stopping.load(.acquire)) {
                    waitTimeoutNs(&node.rev.done_cond, node.io, &node.rev.done_lock, fg_backoff_ms * std.time.ns_per_ms);
                }
                node.rev.done_lock.unlock(node.io);
                fg_backoff_ms = @min(fg_backoff_ms * 2, 100);
            }
        }
    }
};

fn retryItemBytes(rr: RetryRemoteRev) usize {
    return @sizeOf(RetryRemoteRev) +
        rr.payload.bytes().len +
        (if (rr.target_kind) |tk| tk.len else 0) +
        rr.extra_origins.len * @sizeOf(ReverseOrigin) +
        rr.cutoff_origins.len * @sizeOf(ReverseOrigin);
}

fn recomputeBackpressureFlagLocked(self: *ClusterNode) void {
    var bp = self.rev.resync_pending.count() != 0 or
        self.rev.retry_total_bytes >= self.rev.totalBackpressureThreshold();
    if (!bp) {
        const thresh = self.rev.targetBackpressureThreshold();
        var it = self.rev.retry_bytes_by_target.valueIterator();
        while (it.next()) |bytes| {
            if (bytes.* >= thresh) {
                bp = true;
                break;
            }
        }
    }
    self.rev.has_backpressured_targets.store(bp, .release);
}

fn addRetryBytesLocked(self: *ClusterNode, shard_id: u64, nbytes: usize) void {
    self.rev.retry_total_bytes +|= nbytes;
    if (self.rev.retry_bytes_by_target.getOrPut(self.allocator, shard_id)) |gop| {
        if (gop.found_existing) {
            gop.value_ptr.* +|= nbytes;
        } else {
            gop.value_ptr.* = nbytes;
        }
        recomputeBackpressureFlagLocked(self);
    } else |_| {
        // Conservatively engage backpressure on OOM so memory bounds are never bypassed.
        self.rev.has_backpressured_targets.store(true, .release);
    }
}

fn subRetryBytesLocked(self: *ClusterNode, shard_id: u64, nbytes: usize) void {
    self.rev.retry_total_bytes -|= nbytes;
    if (self.rev.retry_bytes_by_target.getPtr(shard_id)) |cur| {
        cur.* -|= nbytes;
        if (cur.* == 0) _ = self.rev.retry_bytes_by_target.remove(shard_id);
    }
    recomputeBackpressureFlagLocked(self);
}

fn beginOriginLocked(self: *ClusterNode, origin: ReverseOrigin) void {
    const gop = self.rev.unacked_origins.getOrPut(self.allocator, origin) catch {
        // OOM while recording unacked origin: engage sticky safety latch so WAL
        // compaction never truncates past an untracked reverse delta.
        self.rev.fence_sticky_all = true;
        return;
    };
    if (gop.found_existing) {
        gop.value_ptr.* += 1;
    } else {
        gop.value_ptr.* = 1;
    }
}

fn recordOriginSourceHlcLocked(self: *ClusterNode, origin: ReverseOrigin, source_hlc: hlc.Timestamp) void {
    if (source_hlc == 0) return;
    const gop = self.rev.origin_source_hlc.getOrPut(self.allocator, origin) catch {
        self.rev.fence_sticky_all = true;
        return;
    };
    if (!gop.found_existing or source_hlc > gop.value_ptr.*) {
        gop.value_ptr.* = source_hlc;
    }
}

fn beginOriginForTargetLocked(self: *ClusterNode, origin: ReverseOrigin, target_shard_id: u64, source_hlc: hlc.Timestamp) void {
    beginOriginLocked(self, origin);
    recordOriginSourceHlcLocked(self, origin, source_hlc);
    if (target_shard_id != 0) {
        const key = OriginTargetKey{ .origin = origin, .target_shard_id = target_shard_id };
        const tgop = self.rev.origin_targets.getOrPut(self.allocator, key) catch {
            self.rev.fence_sticky_all = true;
            return;
        };
        if (tgop.found_existing) {
            tgop.value_ptr.* += 1;
        } else {
            tgop.value_ptr.* = 1;
        }
    }
}

pub fn beginOrigin(self: *ClusterNode, origin: ReverseOrigin) void {
    self.rev.done_lock.lockUncancelable(self.io);
    defer self.rev.done_lock.unlock(self.io);
    beginOriginLocked(self, origin);
}

pub fn beginOriginWithHlc(self: *ClusterNode, origin: ReverseOrigin, source_hlc: hlc.Timestamp) void {
    self.rev.done_lock.lockUncancelable(self.io);
    defer self.rev.done_lock.unlock(self.io);
    beginOriginLocked(self, origin);
    recordOriginSourceHlcLocked(self, origin, source_hlc);
}

pub fn beginOriginForTarget(self: *ClusterNode, origin: ReverseOrigin, target_shard_id: u64, source_hlc: hlc.Timestamp) void {
    self.rev.done_lock.lockUncancelable(self.io);
    defer self.rev.done_lock.unlock(self.io);
    beginOriginForTargetLocked(self, origin, target_shard_id, source_hlc);
}

fn registerResyncPendingLocked(
    self: *ClusterNode,
    source_shard_id: u64,
    target_shard_id: u64,
    target_kind: ?[]const u8,
    fence_index: u64,
    cutoff_index: u64,
    next_retry_ns: i96,
    backoff_ms: u64,
) bool {
    if (source_shard_id == 0 or target_shard_id == 0) return false;
    const key = ResyncKey{ .source_shard_id = source_shard_id, .target_shard_id = target_shard_id };
    const eff_fence = @max(fence_index, 1);
    const eff_cutoff = @max(cutoff_index, eff_fence);
    const gop = self.rev.resync_pending.getOrPut(self.allocator, key) catch {
        self.rev.fence_sticky_all = true;
        return false;
    };
    if (gop.found_existing) {
        gop.value_ptr.fence_index = @min(gop.value_ptr.fence_index, eff_fence);
        gop.value_ptr.cutoff_index = @max(gop.value_ptr.cutoff_index, eff_cutoff);
        if (gop.value_ptr.target_kind == null) {
            if (target_kind) |tk| {
                if (tk.len != 0) {
                    gop.value_ptr.target_kind = self.allocator.dupe(u8, tk) catch blk_tk: {
                        self.rev.fence_sticky_all = true;
                        break :blk_tk null;
                    };
                }
            }
        }
        if (next_retry_ns != 0 and (gop.value_ptr.next_retry_ns == 0 or next_retry_ns < gop.value_ptr.next_retry_ns)) {
            gop.value_ptr.next_retry_ns = next_retry_ns;
        }
    } else {
        const tk_copy: ?[]u8 = if (target_kind) |tk| (if (tk.len != 0) self.allocator.dupe(u8, tk) catch {
            _ = self.rev.resync_pending.remove(key);
            self.rev.fence_sticky_all = true;
            return false;
        } else null) else null;
        gop.value_ptr.* = .{
            .target_kind = tk_copy,
            .fence_index = eff_fence,
            .cutoff_index = eff_cutoff,
            .next_retry_ns = next_retry_ns,
            .backoff_ms = @max(backoff_ms, 50),
        };
    }
    recomputeBackpressureFlagLocked(self);
    self.rev.done_cond.broadcast(self.io);
    return true;
}

fn registerResyncPending(
    self: *ClusterNode,
    source_shard_id: u64,
    target_shard_id: u64,
    target_kind: ?[]const u8,
    fence_index: u64,
    cutoff_index: u64,
    next_retry_ns: i96,
    backoff_ms: u64,
) bool {
    self.rev.done_lock.lockUncancelable(self.io);
    defer self.rev.done_lock.unlock(self.io);
    return registerResyncPendingLocked(self, source_shard_id, target_shard_id, target_kind, fence_index, cutoff_index, next_retry_ns, backoff_ms);
}

/// If `(origin.shard_id, target_shard_id)` is already in watermark resync mode, fold
/// `origin.index` into its O(1) `[fence_index, cutoff_index]` range so `DELETE` floods
/// against an offline target allocate zero buffers and spawn zero retry jobs (`ZS-358`).
fn absorbIntoResyncIfActive(self: *ClusterNode, origin: ReverseOrigin, target_shard_id: u64) bool {
    if (!self.rev.has_backpressured_targets.load(.acquire)) return false;
    self.rev.done_lock.lockUncancelable(self.io);
    defer self.rev.done_lock.unlock(self.io);
    const rp = self.rev.resync_pending.getPtr(.{ .source_shard_id = origin.shard_id, .target_shard_id = target_shard_id }) orelse return false;
    rp.fence_index = @min(rp.fence_index, @max(origin.index, 1));
    rp.cutoff_index = @max(rp.cutoff_index, origin.index);
    return true;
}

pub fn isTargetBackpressured(self: *ClusterNode, target_shard_id: u64) bool {
    if (!self.rev.has_backpressured_targets.load(.acquire)) return false;
    self.rev.done_lock.lockUncancelable(self.io);
    defer self.rev.done_lock.unlock(self.io);
    const tgt_bytes = self.rev.retry_bytes_by_target.get(target_shard_id) orelse 0;
    if (tgt_bytes >= self.rev.targetBackpressureThreshold()) return true;
    if (tgt_bytes > 0 and self.rev.retry_total_bytes >= self.rev.totalBackpressureThreshold()) return true;
    var it = self.rev.resync_pending.keyIterator();
    while (it.next()) |k| {
        if (k.target_shard_id == target_shard_id) return true;
    }
    return false;
}

/// Target-scoped admission backpressure for `BRSHD001` batches on the source shard
/// leader (`ZS-358`):
/// - Fast path when healthy: 1 atomic load (`has_backpressured_targets == false`).
/// - Never blocks `DELETE` / TTL reap items.
/// - Never blocks unrelated collections or writes targeting healthy shards.
pub fn checkBatchBackpressure(self: *ClusterNode, payload_bytes: []const u8) !void {
    if (!self.rev.has_backpressured_targets.load(.acquire)) return;
    if (!shard_state.isShardPayload(payload_bytes)) return;
    var br = shard_state.BatchReader.init(payload_bytes) catch return;
    const Ctx = struct {
        node: *ClusterNode,
        source_shard_id: u64,
        fn check(ctx: @This(), tgt: ids.EntityKey) bool {
            const digest = ids.entityDigest(tgt) catch return false;
            const h = std.mem.readInt(u64, digest[0..8], .big);
            const tsid = ctx.node.lookupShardForKeyFast(tgt.kind, h) orelse return false;
            if (tsid == ctx.source_shard_id) return false;
            return isTargetBackpressured(ctx.node, tsid);
        }
    };
    while (br.next() catch return) |item| {
        if (item.op == .delete) continue;
        if (shard_codec.anyBodyTarget(item.body, Ctx{ .node = self, .source_shard_id = br.shard_id }, Ctx.check)) {
            return error.ReverseBackpressure;
        }
    }
}

/// Clear any pending resync entries on a stepped-down follower/former leader once
/// the current leader's gossip `reverse_acked_index` covers `cutoff_index` (`ZS-358`).
pub fn observePeerReverseAcked(self: *ClusterNode, source_shard_id: u64, acked_index: u64) void {
    if (acked_index == 0 or !self.rev.has_backpressured_targets.load(.acquire)) return;
    self.rev.done_lock.lockUncancelable(self.io);
    defer self.rev.done_lock.unlock(self.io);
    if (self.rev.resync_pending.count() == 0) return;
    var removed_any = false;
    var batch: [64]ResyncKey = undefined;
    while (true) {
        var n: usize = 0;
        var it = self.rev.resync_pending.iterator();
        while (it.next()) |kv| {
            if (kv.key_ptr.source_shard_id == source_shard_id and kv.value_ptr.cutoff_index <= acked_index) {
                batch[n] = kv.key_ptr.*;
                n += 1;
                if (n == batch.len) break;
            }
        }
        if (n == 0) break;
        for (batch[0..n]) |k| {
            if (self.rev.resync_pending.fetchRemove(k)) |removed| {
                removed_any = true;
                if (removed.value.target_kind) |tk| self.allocator.free(tk);
            }
        }
        if (n < batch.len) break;
    }
    if (removed_any) {
        recomputeBackpressureFlagLocked(self);
        self.rev.done_cond.broadcast(self.io);
    }
}

pub fn ackOrigin(self: *ClusterNode, maybe_origin: ?ReverseOrigin) void {
    const origin = maybe_origin orelse return;
    self.rev.done_lock.lockUncancelable(self.io);
    defer self.rev.done_lock.unlock(self.io);
    ackOriginLocked(self, origin);
}

/// Remove all `unacked_origins` and `resync_pending` entries for `shard_id` with
/// `index <= up_to_index` after an authoritative snapshot reinstall or shard unmount (`ZS-371`, `ZS-358`).
pub fn purgeOriginsUpTo(self: *ClusterNode, shard_id: u64, up_to_index: u64) void {
    self.rev.done_lock.lockUncancelable(self.io);
    defer self.rev.done_lock.unlock(self.io);
    var purged_any = false;
    {
        var batch: [64]ReverseOrigin = undefined;
        while (true) {
            var n: usize = 0;
            var it = self.rev.unacked_origins.keyIterator();
            while (it.next()) |k| {
                if (k.shard_id == shard_id and k.index <= up_to_index) {
                    batch[n] = k.*;
                    n += 1;
                    if (n == batch.len) break;
                }
            }
            if (n == 0) break;
            for (batch[0..n]) |k| {
                _ = self.rev.unacked_origins.remove(k);
                _ = self.rev.origin_source_hlc.remove(k);
                _ = self.rev.origin_commit_ts.remove(k);
            }
            purged_any = true;
            if (n < batch.len) break;
        }
    }
    {
        var tbatch: [64]OriginTargetKey = undefined;
        while (true) {
            var n: usize = 0;
            var tit = self.rev.origin_targets.keyIterator();
            while (tit.next()) |tk| {
                if (tk.origin.shard_id == shard_id and tk.origin.index <= up_to_index) {
                    tbatch[n] = tk.*;
                    n += 1;
                    if (n == tbatch.len) break;
                }
            }
            if (n == 0) break;
            for (tbatch[0..n]) |tk| _ = self.rev.origin_targets.remove(tk);
            purged_any = true;
            if (n < tbatch.len) break;
        }
    }
    {
        var removed_rs = false;
        var batch: [64]ResyncKey = undefined;
        while (true) {
            var n: usize = 0;
            var rit = self.rev.resync_pending.iterator();
            while (rit.next()) |kv| {
                if (kv.key_ptr.source_shard_id == shard_id and kv.value_ptr.cutoff_index <= up_to_index) {
                    batch[n] = kv.key_ptr.*;
                    n += 1;
                    if (n == batch.len) break;
                } else if (kv.key_ptr.source_shard_id == shard_id and kv.value_ptr.fence_index <= up_to_index) {
                    kv.value_ptr.fence_index = up_to_index +| 1;
                    purged_any = true;
                }
            }
            if (n == 0) break;
            for (batch[0..n]) |k| {
                if (self.rev.resync_pending.fetchRemove(k)) |removed| {
                    removed_rs = true;
                    if (removed.value.target_kind) |tk| self.allocator.free(tk);
                }
            }
            if (n < batch.len) break;
        }
        if (removed_rs) {
            recomputeBackpressureFlagLocked(self);
            purged_any = true;
        }
    }
    if (purged_any) self.rev.done_cond.broadcast(self.io);
}

const FilterRetryOutcome = enum { unchanged, updated, drop_all };

fn stripBulkStageEdgesLocked(
    self: *ClusterNode,
    target_sid: u64,
    st: *BulkRemoteStage,
    drop_ctx: anytype,
    comptime dropEdge: fn (@TypeOf(drop_ctx), IncomingReverseEdge) bool,
    comptime dropOrigin: fn (@TypeOf(drop_ctx), ReverseOrigin) bool,
) bool {
    var changed = false;
    var write_e: usize = 0;
    var next_bytes: usize = 0;
    for (st.edges.items) |edge| {
        if (dropEdge(drop_ctx, edge)) {
            changed = true;
        } else {
            st.edges.items[write_e] = edge;
            write_e += 1;
            next_bytes += edge.field.len + edge.target_key.len + edge.source_kind.len + edge.source_key.len + 24;
        }
    }
    if (write_e != st.edges.items.len) {
        st.edges.items.len = write_e;
        st.bytes = next_bytes;
    }

    var write_o: usize = 0;
    for (st.origins.items) |o| {
        if (dropOrigin(drop_ctx, o)) {
            ackOriginForTargetLocked(self, target_sid, o);
            changed = true;
        } else {
            st.origins.items[write_o] = o;
            write_o += 1;
        }
    }
    st.origins.items.len = write_o;
    return changed;
}

fn filterRetryEntryLocked(
    self: *ClusterNode,
    rr: *RetryRemoteRev,
    drop_ctx: anytype,
    comptime dropEdge: fn (@TypeOf(drop_ctx), IncomingReverseEdge) bool,
    comptime dropOrigin: fn (@TypeOf(drop_ctx), ReverseOrigin) bool,
) FilterRetryOutcome {
    const a = self.allocator;
    const dec = shard_codec.decodeReverseBatch(a, rr.payload.bytes()) catch {
        const all_origs_dropped = (rr.origin == null or dropOrigin(drop_ctx, rr.origin.?)) and blk_ao: {
            for (rr.extra_origins) |eo| {
                if (!dropOrigin(drop_ctx, eo)) break :blk_ao false;
            }
            break :blk_ao rr.origin != null or rr.extra_origins.len != 0;
        };
        return if (all_origs_dropped) .drop_all else .unchanged;
    };
    defer a.free(dec.edges);

    var kept_edge_count: usize = 0;
    for (dec.edges) |e| {
        if (!dropEdge(drop_ctx, e)) kept_edge_count += 1;
    }

    const drop_primary = if (rr.origin) |o| dropOrigin(drop_ctx, o) else false;
    var kept_extra_count: usize = 0;
    for (rr.extra_origins) |eo| {
        if (!dropOrigin(drop_ctx, eo)) kept_extra_count += 1;
    }
    var kept_cutoff_count: usize = 0;
    for (rr.cutoff_origins) |co| {
        if (!dropOrigin(drop_ctx, co)) kept_cutoff_count += 1;
    }

    const edges_changed = kept_edge_count != dec.edges.len;
    const origs_changed = drop_primary or kept_extra_count != rr.extra_origins.len;
    const cutoffs_changed = kept_cutoff_count != rr.cutoff_origins.len;

    if (!edges_changed and !origs_changed and !cutoffs_changed) return .unchanged;
    if (kept_edge_count == 0) return .drop_all;

    var new_buf: ?*t.Buffer = null;
    defer if (new_buf) |nb| nb.release();
    if (edges_changed) {
        const kept_edges = a.alloc(IncomingReverseEdge, kept_edge_count) catch return .unchanged;
        defer a.free(kept_edges);
        var ki: usize = 0;
        for (dec.edges) |e| {
            if (!dropEdge(drop_ctx, e)) {
                kept_edges[ki] = e;
                ki += 1;
            }
        }
        new_buf = shard_codec.encodeReverseBatchWithMode(a, dec.shard_id, kept_edges, dec.is_bulk_ingest) catch return .unchanged;
    }

    var new_origin: ?ReverseOrigin = rr.origin;
    var new_extra: []ReverseOrigin = rr.extra_origins;
    var extra_replaced = false;
    defer if (extra_replaced and new_extra.len != 0) a.free(new_extra);
    if (origs_changed) {
        var total_kept: usize = kept_extra_count;
        if (rr.origin != null and !drop_primary) total_kept += 1;
        if (total_kept == 0) {
            new_origin = null;
            new_extra = &.{};
            extra_replaced = true;
        } else {
            const extra_len = total_kept - 1;
            const buf_ex: []ReverseOrigin = if (extra_len != 0)
                a.alloc(ReverseOrigin, extra_len) catch return .unchanged
            else
                &.{};
            var ei: usize = 0;
            if (rr.origin) |o| {
                if (!drop_primary) {
                    new_origin = o;
                } else {
                    new_origin = null;
                }
            }
            for (rr.extra_origins) |eo| {
                if (dropOrigin(drop_ctx, eo)) continue;
                if (new_origin == null) {
                    new_origin = eo;
                } else {
                    buf_ex[ei] = eo;
                    ei += 1;
                }
            }
            new_extra = buf_ex;
            extra_replaced = true;
        }
    }

    var new_cutoff: []ReverseOrigin = rr.cutoff_origins;
    var cutoff_replaced = false;
    if (cutoffs_changed) {
        const buf_co: []ReverseOrigin = if (kept_cutoff_count != 0)
            a.alloc(ReverseOrigin, kept_cutoff_count) catch return .unchanged
        else
            &.{};
        var ci: usize = 0;
        for (rr.cutoff_origins) |co| {
            if (!dropOrigin(drop_ctx, co)) {
                buf_co[ci] = co;
                ci += 1;
            }
        }
        new_cutoff = buf_co;
        cutoff_replaced = true;
    }

    // Commit atomically after all fallible allocations have succeeded.
    const old_bytes = retryItemBytes(rr.*);
    if (new_buf) |nb| {
        rr.payload.release();
        rr.payload = nb;
        new_buf = null;
    }
    if (origs_changed) {
        if (drop_primary) ackOriginForTargetLocked(self, rr.shard_id, rr.origin);
        for (rr.extra_origins) |eo| {
            if (dropOrigin(drop_ctx, eo)) ackOriginForTargetLocked(self, rr.shard_id, eo);
        }
        if (rr.extra_origins.len != 0) a.free(rr.extra_origins);
        rr.origin = new_origin;
        rr.extra_origins = new_extra;
        extra_replaced = false;
    }
    if (cutoff_replaced) {
        if (rr.cutoff_origins.len != 0) a.free(rr.cutoff_origins);
        rr.cutoff_origins = new_cutoff;
    }
    subRetryBytesLocked(self, rr.shard_id, old_bytes);
    addRetryBytesLocked(self, rr.shard_id, retryItemBytes(rr.*));
    return .updated;
}

/// Immediately discard all queued retry/staged reverse batches aimed at `dropped_kind`
/// or emitted by `dropped_source_shards`, releasing their `unacked_origins` so source
/// shards never stall WAL compaction and dropped collections cannot re-insert ghost
/// edges after `BRSHDPRG` (`ZS-371`).
pub fn purgeDroppedKind(self: *ClusterNode, dropped_kind: []const u8, dropped_source_shards: []const u64) void {
    if (dropped_kind.len == 0 and dropped_source_shards.len == 0) return;
    self.rev.done_lock.lockUncancelable(self.io);
    defer self.rev.done_lock.unlock(self.io);

    const DropCtx = struct {
        kind: []const u8,
        source_shards: []const u64,
        fn edge(ctx: @This(), e: IncomingReverseEdge) bool {
            return ctx.kind.len != 0 and std.mem.eql(u8, e.source_kind, ctx.kind);
        }
        fn origin(ctx: @This(), o: ReverseOrigin) bool {
            return hasShardId(ctx.source_shards, o.shard_id);
        }
    };
    const ctx = DropCtx{ .kind = dropped_kind, .source_shards = dropped_source_shards };

    var purged_any = false;
    var write_i: usize = 0;
    for (self.rev.retry_remote_revs.items) |*rr| {
        const match_target = dropped_kind.len != 0 and rr.target_kind != null and std.mem.eql(u8, rr.target_kind.?, dropped_kind);
        const drop_whole = if (match_target) true else blk_f: {
            switch (filterRetryEntryLocked(self, rr, ctx, DropCtx.edge, DropCtx.origin)) {
                .unchanged => break :blk_f false,
                .updated => {
                    purged_any = true;
                    break :blk_f false;
                },
                .drop_all => break :blk_f true,
            }
        };
        if (drop_whole) {
            purged_any = true;
            subRetryBytesLocked(self, rr.shard_id, retryItemBytes(rr.*));
            if (match_target) _ = self.rev.retry_shard_backoff.remove(rr.shard_id);
            ackOriginForTargetLocked(self, rr.shard_id, rr.origin);
            for (rr.extra_origins) |eo| ackOriginForTargetLocked(self, rr.shard_id, eo);
            freeRetryEntry(self, rr.*);
        } else {
            self.rev.retry_remote_revs.items[write_i] = rr.*;
            write_i += 1;
        }
    }
    self.rev.retry_remote_revs.items.len = write_i;

    {
        var removed_rs = false;
        var batch: [64]ResyncKey = undefined;
        while (true) {
            var n: usize = 0;
            var rsit = self.rev.resync_pending.iterator();
            while (rsit.next()) |kv| {
                const match_target = dropped_kind.len != 0 and kv.value_ptr.target_kind != null and std.mem.eql(u8, kv.value_ptr.target_kind.?, dropped_kind);
                const match_source = hasShardId(dropped_source_shards, kv.key_ptr.source_shard_id);
                if (match_target or match_source) {
                    batch[n] = kv.key_ptr.*;
                    n += 1;
                    if (n == batch.len) break;
                }
            }
            if (n == 0) break;
            for (batch[0..n]) |k| {
                if (self.rev.resync_pending.fetchRemove(k)) |removed| {
                    purged_any = true;
                    removed_rs = true;
                    _ = self.rev.retry_shard_backoff.remove(k.target_shard_id);
                    if (removed.value.target_kind) |tk| self.allocator.free(tk);
                }
            }
            if (n < batch.len) break;
        }
        if (removed_rs) recomputeBackpressureFlagLocked(self);
    }

    {
        var batch: [64]u64 = undefined;
        while (true) {
            var n: usize = 0;
            var bsit = self.rev.bulk_remote_stage.iterator();
            while (bsit.next()) |kv| {
                const st = kv.value_ptr.*;
                if (dropped_kind.len != 0 and st.target_kind != null and std.mem.eql(u8, st.target_kind.?, dropped_kind)) {
                    batch[n] = kv.key_ptr.*;
                    n += 1;
                    if (n == batch.len) break;
                } else if (stripBulkStageEdgesLocked(self, kv.key_ptr.*, st, ctx, DropCtx.edge, DropCtx.origin)) {
                    purged_any = true;
                    if (st.edges.items.len == 0) {
                        batch[n] = kv.key_ptr.*;
                        n += 1;
                        if (n == batch.len) break;
                    }
                }
            }
            if (n == 0) break;
            for (batch[0..n]) |sid| {
                if (self.rev.bulk_remote_stage.fetchRemove(sid)) |kv| {
                    purged_any = true;
                    const st = kv.value;
                    for (st.origins.items) |o| ackOriginForTargetLocked(self, sid, o);
                    self.rev.inflight_remote_rev -|= 1;
                    st.deinit(self.allocator);
                    self.allocator.destroy(st);
                }
            }
            if (n < batch.len) break;
        }
    }
    if (purged_any) self.rev.done_cond.broadcast(self.io);
}

/// Atomically reconcile queued reverse target and source kinds against authoritative
/// `self.meta.schemas` under `raft_lock -> done_lock` (leaf lock order, zero TOCTOU
/// on drop+recreate), purging/stripping any pending reverse batches or edges whose
/// target or source collection no longer exists (`ZS-371`, `ZS-399`).
pub fn purgeDroppedKindsFromMeta(self: *ClusterNode) void {
    self.raft_lock.lockUncancelable(self.io);
    defer self.raft_lock.unlock(self.io);
    if (self.meta.applied_index == 0 and self.meta.schemas.count() == 0) return;

    self.rev.done_lock.lockUncancelable(self.io);
    defer self.rev.done_lock.unlock(self.io);

    const MetaCtx = struct {
        meta: *const @import("meta_state.zig").MetaState,
        fn edge(ctx: @This(), e: IncomingReverseEdge) bool {
            return !ctx.meta.schemas.contains(e.source_kind);
        }
        fn origin(ctx: @This(), o: ReverseOrigin) bool {
            return !ctx.meta.placements.contains(o.shard_id);
        }
    };
    const mctx = MetaCtx{ .meta = &self.meta };

    var purged_any = false;
    var write_i: usize = 0;
    for (self.rev.retry_remote_revs.items) |*rr| {
        const is_dropped = if (rr.target_kind) |tk|
            (tk.len != 0 and !self.meta.schemas.contains(tk) and !self.meta.placements.contains(rr.shard_id))
        else
            false;
        const drop_whole = if (is_dropped) true else blk_f: {
            switch (filterRetryEntryLocked(self, rr, mctx, MetaCtx.edge, MetaCtx.origin)) {
                .unchanged => break :blk_f false,
                .updated => {
                    purged_any = true;
                    break :blk_f false;
                },
                .drop_all => break :blk_f true,
            }
        };
        if (drop_whole) {
            purged_any = true;
            subRetryBytesLocked(self, rr.shard_id, retryItemBytes(rr.*));
            if (is_dropped) _ = self.rev.retry_shard_backoff.remove(rr.shard_id);
            ackOriginForTargetLocked(self, rr.shard_id, rr.origin);
            for (rr.extra_origins) |eo| ackOriginForTargetLocked(self, rr.shard_id, eo);
            freeRetryEntry(self, rr.*);
        } else {
            self.rev.retry_remote_revs.items[write_i] = rr.*;
            write_i += 1;
        }
    }
    self.rev.retry_remote_revs.items.len = write_i;

    {
        var removed_rs = false;
        var batch: [64]ResyncKey = undefined;
        while (true) {
            var n: usize = 0;
            var rsit = self.rev.resync_pending.iterator();
            while (rsit.next()) |kv| {
                const is_dropped = if (kv.value_ptr.target_kind) |tk|
                    (tk.len != 0 and !self.meta.schemas.contains(tk) and !self.meta.placements.contains(kv.key_ptr.target_shard_id))
                else
                    false;
                if (is_dropped or !self.meta.placements.contains(kv.key_ptr.source_shard_id)) {
                    batch[n] = kv.key_ptr.*;
                    n += 1;
                    if (n == batch.len) break;
                }
            }
            if (n == 0) break;
            for (batch[0..n]) |k| {
                if (self.rev.resync_pending.fetchRemove(k)) |removed| {
                    purged_any = true;
                    removed_rs = true;
                    _ = self.rev.retry_shard_backoff.remove(k.target_shard_id);
                    if (removed.value.target_kind) |tk| self.allocator.free(tk);
                }
            }
            if (n < batch.len) break;
        }
        if (removed_rs) recomputeBackpressureFlagLocked(self);
    }

    {
        var batch: [64]u64 = undefined;
        while (true) {
            var n: usize = 0;
            var bsit = self.rev.bulk_remote_stage.iterator();
            while (bsit.next()) |kv| {
                const st = kv.value_ptr.*;
                const drop_target = if (st.target_kind) |tk|
                    (tk.len != 0 and !self.meta.schemas.contains(tk) and !self.meta.placements.contains(kv.key_ptr.*))
                else
                    false;
                if (drop_target) {
                    batch[n] = kv.key_ptr.*;
                    n += 1;
                    if (n == batch.len) break;
                } else if (stripBulkStageEdgesLocked(self, kv.key_ptr.*, st, mctx, MetaCtx.edge, MetaCtx.origin)) {
                    purged_any = true;
                    if (st.edges.items.len == 0) {
                        batch[n] = kv.key_ptr.*;
                        n += 1;
                        if (n == batch.len) break;
                    }
                }
            }
            if (n == 0) break;
            for (batch[0..n]) |sid| {
                if (self.rev.bulk_remote_stage.fetchRemove(sid)) |kv| {
                    purged_any = true;
                    const st = kv.value;
                    for (st.origins.items) |o| ackOriginForTargetLocked(self, sid, o);
                    self.rev.inflight_remote_rev -|= 1;
                    st.deinit(self.allocator);
                    self.allocator.destroy(st);
                }
            }
            if (n < batch.len) break;
        }
    }
    if (purged_any) self.rev.done_cond.broadcast(self.io);
}

fn ackOrigins(self: *ClusterNode, maybe_origin: ?ReverseOrigin, extra_origins: []const ReverseOrigin) void {
    if (maybe_origin == null and extra_origins.len == 0) return;
    self.rev.done_lock.lockUncancelable(self.io);
    defer self.rev.done_lock.unlock(self.io);
    ackOriginLocked(self, maybe_origin);
    for (extra_origins) |eo| ackOriginLocked(self, eo);
}

fn ackOriginForTargetLocked(self: *ClusterNode, target_shard_id: u64, maybe_origin: ?ReverseOrigin) void {
    const origin = maybe_origin orelse return;
    if (target_shard_id != 0) {
        const key = OriginTargetKey{ .origin = origin, .target_shard_id = target_shard_id };
        if (self.rev.origin_targets.getPtr(key)) |cnt| {
            if (cnt.* <= 1) {
                _ = self.rev.origin_targets.remove(key);
            } else {
                cnt.* -= 1;
            }
        }
    }
    ackOriginLocked(self, origin);
}

pub fn ackOriginForTarget(self: *ClusterNode, target_shard_id: u64, maybe_origin: ?ReverseOrigin) void {
    const origin = maybe_origin orelse return;
    self.rev.done_lock.lockUncancelable(self.io);
    defer self.rev.done_lock.unlock(self.io);
    ackOriginForTargetLocked(self, target_shard_id, origin);
}

fn ackOriginsForTarget(self: *ClusterNode, target_shard_id: u64, maybe_origin: ?ReverseOrigin, extra_origins: []const ReverseOrigin) void {
    if (maybe_origin == null and extra_origins.len == 0) return;
    self.rev.done_lock.lockUncancelable(self.io);
    defer self.rev.done_lock.unlock(self.io);
    ackOriginForTargetLocked(self, target_shard_id, maybe_origin);
    for (extra_origins) |eo| ackOriginForTargetLocked(self, target_shard_id, eo);
}

fn recordPairDeliveryLocked(self: *ClusterNode, source_shard_id: u64, target_shard_id: u64, source_hlc: hlc.Timestamp, target_ts: hlc.Timestamp) void {
    if (source_shard_id == 0 or target_shard_id == 0 or target_ts == 0) return;
    const pk = ResyncKey{ .source_shard_id = source_shard_id, .target_shard_id = target_shard_id };
    const gop = self.rev.pair_deliveries.getOrPut(self.allocator, pk) catch return;
    if (!gop.found_existing) gop.value_ptr.* = .{};
    gop.value_ptr.record(source_hlc, target_ts);
}

pub fn recordPairDelivery(self: *ClusterNode, source_shard_id: u64, target_shard_id: u64, source_hlc: hlc.Timestamp, target_ts: hlc.Timestamp) void {
    observeCommitTs(self, target_ts);
    self.rev.done_lock.lockUncancelable(self.io);
    defer self.rev.done_lock.unlock(self.io);
    recordPairDeliveryLocked(self, source_shard_id, target_shard_id, source_hlc, target_ts);
}

fn recordOneOriginCommitLocked(self: *ClusterNode, target_shard_id: u64, origin: ReverseOrigin, commit_ts: hlc.Timestamp) void {
    const shlc = self.rev.origin_source_hlc.get(origin) orelse 0;
    recordPairDeliveryLocked(self, origin.shard_id, target_shard_id, shlc, commit_ts);
    if (self.rev.origin_commit_ts.count() >= 4096 and !self.rev.origin_commit_ts.contains(origin)) {
        // Evict stale entries no longer in `unacked_origins` (e.g. completed bulk writes
        // that never call `waitOriginDrain`), preserving every active foreground origin (`ZS-490`).
        var evict_batch: [256]ReverseOrigin = undefined;
        var evict_n: usize = 0;
        var it = self.rev.origin_commit_ts.keyIterator();
        while (it.next()) |k| {
            if (!self.rev.unacked_origins.contains(k.*)) {
                evict_batch[evict_n] = k.*;
                evict_n += 1;
                if (evict_n == evict_batch.len) break;
            }
        }
        for (evict_batch[0..evict_n]) |ek| _ = self.rev.origin_commit_ts.remove(ek);
    }
    const gop = self.rev.origin_commit_ts.getOrPut(self.allocator, origin) catch return;
    if (!gop.found_existing or commit_ts > gop.value_ptr.*) {
        gop.value_ptr.* = commit_ts;
    }
}

pub fn observeOriginCommit(
    self: *ClusterNode,
    target_shard_id: u64,
    maybe_origin: ?ReverseOrigin,
    extra_origins: []const ReverseOrigin,
    commit_ts: hlc.Timestamp,
) void {
    observeCommitTs(self, commit_ts);
    if (maybe_origin == null and extra_origins.len == 0) return;
    self.rev.done_lock.lockUncancelable(self.io);
    defer self.rev.done_lock.unlock(self.io);
    if (maybe_origin) |o| recordOneOriginCommitLocked(self, target_shard_id, o, commit_ts);
    for (extra_origins) |eo| recordOneOriginCommitLocked(self, target_shard_id, eo, commit_ts);
}

fn markStickyFence(self: *ClusterNode) void {
    self.rev.done_lock.lockUncancelable(self.io);
    self.rev.fence_sticky_all = true;
    self.rev.done_lock.unlock(self.io);
}

fn addInflight(self: *ClusterNode, delta: usize) void {
    if (delta == 0) return;
    self.rev.done_lock.lockUncancelable(self.io);
    self.rev.inflight_remote_rev += delta;
    self.rev.done_lock.unlock(self.io);
}

pub fn subInflight(self: *ClusterNode, delta: usize) void {
    if (delta == 0) return;
    self.rev.done_lock.lockUncancelable(self.io);
    self.rev.inflight_remote_rev -|= delta;
    if (self.rev.inflight_remote_rev == 0) self.rev.done_cond.broadcast(self.io);
    self.rev.done_lock.unlock(self.io);
}

pub fn broadcastStop(self: *ClusterNode) void {
    self.rev.done_lock.lockUncancelable(self.io);
    self.rev.done_cond.broadcast(self.io);
    self.rev.done_lock.unlock(self.io);
}

pub fn observeCommitTs(self: *ClusterNode, ts: hlc.Timestamp) void {
    var cur = self.rev.last_commit_ts.load(.monotonic);
    while (ts > cur) {
        if (self.rev.last_commit_ts.cmpxchgWeak(cur, ts, .acq_rel, .monotonic)) |actual| {
            cur = actual;
        } else break;
    }
}

/// Record `(shard_id, index)` origin holds on deltas appended to `reverse_queue`
/// starting at `from_idx` (used during WAL recovery and synchronous startup drain).
pub fn recordQueuedOriginsFrom(self: *ClusterNode, shard_id: u64, index: u64, from_idx: usize) void {
    if (self.rev.reverse_queue.items.len <= from_idx) return;
    for (self.rev.reverse_queue.items[from_idx..]) |*d| {
        d.source_shard_id = shard_id;
        d.source_index = index;
        beginOrigin(self, .{ .shard_id = shard_id, .index = index });
    }
}

/// Abort all in-flight local `BRSHDREV` waiters under `node.raft_lock` during shutdown
/// and return total dropped foreground count (`inflight_local_revs + dropped_queued_revs`).
pub fn abortAllLocalLocked(self: *ClusterNode, dropped_queued_revs: usize) usize {
    const total = self.rev.inflight_local_revs.count() + dropped_queued_revs;
    var it = self.rev.inflight_local_revs.valueIterator();
    while (it.next()) |tr| {
        tr.payload.release();
        if (tr.target_kind) |tk| self.allocator.free(tk);
    }
    self.rev.inflight_local_revs.clearRetainingCapacity();
    return total;
}

/// Propose batched local `BRSHDREV` entries into `raft_host` under `node.raft_lock`
/// so they coalesce into the active `SharedWal` `F_FULLFSYNC` group commit.
/// Any entry that cannot be proposed locally (including topology-fenced shards)
/// is rerouted to `remote_revs`.
pub fn proposeLocalBatchLocked(
    self: *ClusterNode,
    batch: []const LocalRevProposal,
    remote_revs: *std.ArrayList(OutboundRemoteRev),
) void {
    for (batch) |lr| {
        defer lr.payload.release();
        var tk_owned: ?[]u8 = lr.target_kind;
        defer if (tk_owned) |tk| self.allocator.free(tk);
        var proposed = false;
        const sid = raft_host.groupScope(lr.group);
        const fenced = self.isShardProposalFrozenLocked(lr.group, sid);
        if (!fenced and self.raft_host.isLeader(lr.group)) {
            const slot = self.raft_host.groups.get(lr.group).?;
            const before_rev = slot.core.log.last();
            const rev_term = slot.core.hard.term;
            if (self.raft_host.propose(lr.group, lr.payload)) |_| {
                const after_rev = slot.core.log.last();
                if (after_rev > before_rev) {
                    if (lr.payload.retain()) |ret_local| {
                        if (self.rev.inflight_local_revs.fetchPut(self.allocator, .{ .group = lr.group, .index = after_rev }, .{ .payload = ret_local, .target_kind = tk_owned, .term = rev_term, .origin = lr.origin })) |maybe_old| {
                            tk_owned = null;
                            proposed = true;
                            if (maybe_old) |old_kv| {
                                if (!self.stopping.load(.acquire)) {
                                    remote_revs.append(self.allocator, .{
                                        .shard_id = sid,
                                        .buf = old_kv.value.payload,
                                        .target_kind = old_kv.value.target_kind,
                                        .origin = old_kv.value.origin,
                                    }) catch {
                                        old_kv.value.payload.release();
                                        if (old_kv.value.target_kind) |otk| self.allocator.free(otk);
                                        subInflight(self, 1);
                                    };
                                } else {
                                    old_kv.value.payload.release();
                                    if (old_kv.value.target_kind) |otk| self.allocator.free(otk);
                                    subInflight(self, 1);
                                }
                            }
                        } else |_| {
                            ret_local.release();
                        }
                    } else |_| {}
                }
            } else |_| {}
        }
        if (!proposed) {
            var handed_off = false;
            if (!self.stopping.load(.acquire)) {
                if (lr.payload.retain()) |ret| {
                    if (remote_revs.append(self.allocator, .{ .shard_id = sid, .buf = ret, .target_kind = tk_owned, .origin = lr.origin })) |_| {
                        tk_owned = null;
                        handed_off = true;
                    } else |_| {
                        ret.release();
                    }
                } else |_| {}
            }
            if (!handed_off) {
                // Keep `lr.origin` unacked so WAL compaction stays safely fenced.
                subInflight(self, 1);
            }
        }
    }
}

pub fn dropOutboundRemoteRevs(self: *ClusterNode, remote_revs: *std.ArrayList(OutboundRemoteRev)) void {
    const dropped = remote_revs.items.len;
    for (remote_revs.items) |rr| {
        rr.buf.release();
        if (rr.target_kind) |tk| self.allocator.free(tk);
    }
    remote_revs.deinit(self.allocator);
    subInflight(self, dropped);
}

/// Scrub `inflight_local_revs` whose target shard stepped down or advanced term
/// before `drainCommittedLocked` so a higher-term entry at the same index never
/// falsely acknowledges an overwritten `BRSHDREV`.
pub fn scrubStaleLocalRevsLocked(self: *ClusterNode, remote_revs: *std.ArrayList(OutboundRemoteRev)) void {
    if (self.rev.inflight_local_revs.count() == 0) return;
    var dropped_count: usize = 0;
    var batch: [64]RevWaitKey = undefined;
    while (true) {
        var n: usize = 0;
        var lrit = self.rev.inflight_local_revs.iterator();
        while (lrit.next()) |kv| {
            const slot = self.raft_host.groups.get(kv.key_ptr.group);
            const still_same = if (slot) |s| (s.core.role == .leader and s.core.hard.term == kv.value_ptr.term) else false;
            if (!still_same) {
                batch[n] = kv.key_ptr.*;
                n += 1;
                if (n == batch.len) break;
            }
        }
        if (n == 0) break;
        for (batch[0..n]) |wk| {
            if (self.rev.inflight_local_revs.fetchRemove(wk)) |kv| {
                const tr = kv.value;
                if (!self.stopping.load(.acquire)) {
                    if (remote_revs.append(self.allocator, .{
                        .shard_id = raft_host.groupScope(wk.group),
                        .buf = tr.payload,
                        .target_kind = tr.target_kind,
                        .origin = tr.origin,
                    })) |_| {} else |_| {
                        markStickyFence(self);
                        tr.payload.release();
                        if (tr.target_kind) |tk| self.allocator.free(tk);
                        dropped_count += 1;
                    }
                } else {
                    tr.payload.release();
                    if (tr.target_kind) |tk| self.allocator.free(tk);
                    dropped_count += 1;
                }
            }
        }
        if (n < batch.len) break;
    }
    subInflight(self, dropped_count);
}

pub const CommittedLocalRev = struct {
    is_local_rev: bool = false,
    origin: ?ReverseOrigin = null,
};

pub fn checkCommittedLocalRevLocked(
    self: *ClusterNode,
    group: t.GroupId,
    index: u64,
    term: u64,
    shard_id: u64,
    shard_frozen: bool,
    mismatched: ?*std.ArrayList(TrackedLocalRevWithShard),
) CommittedLocalRev {
    const kv = self.rev.inflight_local_revs.fetchRemove(.{ .group = group, .index = index }) orelse return .{};
    if (term == kv.value.term and !shard_frozen) {
        kv.value.payload.release();
        if (kv.value.target_kind) |tk| self.allocator.free(tk);
        return .{ .is_local_rev = true, .origin = kv.value.origin };
    }
    if (mismatched) |dst| {
        dst.append(self.allocator, .{
            .shard_id = shard_id,
            .payload = kv.value.payload,
            .target_kind = kv.value.target_kind,
            .origin = kv.value.origin,
        }) catch {
            kv.value.payload.release();
            if (kv.value.target_kind) |tk| self.allocator.free(tk);
            subInflight(self, 1);
        };
    } else {
        kv.value.payload.release();
        if (kv.value.target_kind) |tk| self.allocator.free(tk);
        subInflight(self, 1);
    }
    return .{};
}

pub fn rerouteMismatchedLocalRevs(
    self: *ClusterNode,
    mismatched: []const TrackedLocalRevWithShard,
    remote_revs: *std.ArrayList(OutboundRemoteRev),
) void {
    if (mismatched.len == 0) return;
    var dropped_mm: usize = 0;
    for (mismatched) |mm| {
        if (!self.stopping.load(.acquire)) {
            remote_revs.append(self.allocator, .{
                .shard_id = mm.shard_id,
                .buf = mm.payload,
                .target_kind = mm.target_kind,
                .origin = mm.origin,
            }) catch {
                mm.payload.release();
                if (mm.target_kind) |tk| self.allocator.free(tk);
                dropped_mm += 1;
            };
        } else {
            mm.payload.release();
            if (mm.target_kind) |tk| self.allocator.free(tk);
            dropped_mm += 1;
        }
    }
    subInflight(self, dropped_mm);
}

/// RF=3 leader takeover: transfer any follower overflow watermarks into
/// `resync_pending`, then copy remaining buffered follower reverse deltas and register
/// `beginOrigin` holds before pruning `follower_rev_log` and flipping `is_leader` (`ZS-358`).
pub fn takeoverFollowerDeltasLocked(self: *ClusterNode, worker: *ShardWorker) void {
    if (!worker.hasFollowerRevDeltas()) return;
    const ov = worker.peekFollowerRevOverflow();
    if (ov.min_index != 0) {
        if (self.meta.placements.get(worker.shard_id)) |src_p| {
            if (self.retainSchema(src_p.kind)) |sschema| {
                defer sschema.release();
                const cutoff = @max(ov.max_index, worker.currentAppliedIndex());
                var all_registered = true;
                if (sschema.relations.len != 0) {
                    for (sschema.relations) |rel| {
                        var pit = self.meta.placements.valueIterator();
                        while (pit.next()) |tp| {
                            if (tp.shard_id == worker.shard_id) continue;
                            if (rel.target_kind) |rk| {
                                if (!std.mem.eql(u8, tp.kind, rk)) continue;
                            }
                            if (!registerResyncPending(self, worker.shard_id, tp.shard_id, tp.kind, ov.min_index, cutoff, 0, 250)) {
                                all_registered = false;
                            }
                        }
                    }
                } else {
                    // If a schema evolution dropped the last relation just before follower
                    // overflow + leader crash, conservatively reconcile all non-self target
                    // shards so stale incoming reverse edges are purged (`ZS-358`).
                    var pit = self.meta.placements.valueIterator();
                    while (pit.next()) |tp| {
                        if (tp.shard_id == worker.shard_id) continue;
                        if (!registerResyncPending(self, worker.shard_id, tp.shard_id, tp.kind, ov.min_index, cutoff, 0, 250)) {
                            all_registered = false;
                        }
                    }
                }
                if (all_registered) {
                    worker.clearFollowerRevOverflowThrough(ov.max_index);
                } else {
                    markStickyFence(self);
                }
            } else |_| {}
        }
    }
    const before_take = self.rev.reverse_queue.items.len;
    const copied = worker.copyFollowerRevDeltas(self.allocator, &self.rev.reverse_queue);
    if (self.rev.reverse_queue.items.len > before_take) {
        for (self.rev.reverse_queue.items[before_take..]) |d| {
            if (d.source_shard_id != 0) {
                beginOriginWithHlc(self, .{ .shard_id = d.source_shard_id, .index = d.source_index }, d.edge.source_hlc);
            }
        }
    }
    if (copied.max_index != 0) {
        worker.pruneFollowerRevDeltasThrough(copied.max_index);
    }
}

/// Partition queued `reverse_queue` deltas (from WAL replay or RF=3 leader takeover)
/// into direct local `raft_host` proposals or outbound `remote_revs`.
/// Returns `true` if `raftLoop` should run an immediate pass (non-bulk local proposal).
pub fn flushQueuedDeltasLocked(self: *ClusterNode, remote_revs: *std.ArrayList(OutboundRemoteRev)) bool {
    if (self.rev.reverse_queue.items.len == 0 or self.meta.placements.count() == 0) return false;
    var immediate_pass = false;
    var rev_batch: std.ArrayList(shard_worker.OutgoingReverseDelta) = .empty;
    std.mem.swap(std.ArrayList(shard_worker.OutgoingReverseDelta), &rev_batch, &self.rev.reverse_queue);
    defer {
        for (rev_batch.items) |*d| d.deinit(self.allocator);
        rev_batch.deinit(self.allocator);
    }
    const BatchKey = struct { target_sid: u64, src_sid: u64, src_idx: u64 };
    const BatchGroup = struct {
        edges: std.ArrayList(IncomingReverseEdge) = .empty,
        changed: bool = false,
        target_kind: []const u8 = "",
    };
    var by_key: std.AutoHashMapUnmanaged(BatchKey, BatchGroup) = .empty;
    defer {
        var bit = by_key.valueIterator();
        while (bit.next()) |grp| grp.edges.deinit(self.allocator);
        by_key.deinit(self.allocator);
    }
    for (rev_batch.items) |d| {
        const orig: ?ReverseOrigin = if (d.source_shard_id != 0) .{ .shard_id = d.source_shard_id, .index = d.source_index } else null;
        const digest = ids.entityDigest(.{ .kind = d.target_kind, .key = d.target_key }) catch {
            ackOrigin(self, orig);
            continue;
        };
        const h = std.mem.readInt(u64, digest[0..8], .big);
        const placement = self.meta.lookupShard(d.target_kind, h) orelse {
            // On early non-meta-voter boot before `meta` has synced placements,
            // do not prematurely ack recovered deltas.
            if (self.meta.placements.count() != 0) {
                ackOrigin(self, orig);
            }
            continue;
        };
        const bk = BatchKey{ .target_sid = placement.shard_id, .src_sid = d.source_shard_id, .src_idx = d.source_index };
        const gop = by_key.getOrPut(self.allocator, bk) catch {
            markStickyFence(self);
            continue;
        };
        if (!gop.found_existing) gop.value_ptr.* = .{};
        gop.value_ptr.edges.append(self.allocator, d.edge) catch {
            markStickyFence(self);
            continue;
        };
        if (d.changed) gop.value_ptr.changed = true;
        if (d.target_kind.len != 0) gop.value_ptr.target_kind = d.target_kind;
    }
    var bit = by_key.iterator();
    while (bit.next()) |kv| {
        const bk = kv.key_ptr.*;
        const sid = bk.target_sid;
        const orig: ?ReverseOrigin = if (bk.src_sid != 0) .{ .shard_id = bk.src_sid, .index = bk.src_idx } else null;
        const grp = kv.value_ptr.*;
        const edges = grp.edges.items;
        if (edges.len == 0) continue;
        if (!grp.changed) {
            if (orig) |o| {
                for (edges) |_| ackOrigin(self, o);
            }
            continue;
        }
        const buf = shard_codec.encodeReverseBatch(self.allocator, sid, edges) catch {
            markStickyFence(self);
            continue;
        };
        var tk_owned: ?[]u8 = if (grp.target_kind.len != 0) (self.allocator.dupe(u8, grp.target_kind) catch {
            buf.release();
            markStickyFence(self);
            continue;
        }) else null;
        defer if (tk_owned) |tk| self.allocator.free(tk);
        // Transfer per-delta origin holds into one target-attributed per-batch hold before dispatching.
        if (orig) |o| {
            var batch_max_hlc: hlc.Timestamp = 0;
            for (edges) |e| batch_max_hlc = @max(batch_max_hlc, e.source_hlc);
            beginOriginForTarget(self, o, sid, batch_max_hlc);
            for (edges) |_| ackOrigin(self, o);
        }
        const target_gid = raft_host.shardGroup(sid);
        const fenced = self.isShardProposalFrozenLocked(target_gid, sid);
        if (!fenced and self.raft_host.isLeader(target_gid)) {
            var proposed_rev = false;
            const slot = self.raft_host.groups.get(target_gid).?;
            const before_rev = slot.core.log.last();
            const rev_term = slot.core.hard.term;
            if (self.raft_host.propose(target_gid, buf)) |_| {
                const after_rev = slot.core.log.last();
                if (after_rev > before_rev) {
                    if (buf.retain()) |ret_local| {
                        if (self.rev.inflight_local_revs.fetchPut(self.allocator, .{ .group = target_gid, .index = after_rev }, .{ .payload = ret_local, .target_kind = tk_owned, .term = rev_term, .origin = orig })) |maybe_old| {
                            tk_owned = null;
                            addInflight(self, 1);
                            proposed_rev = true;
                            if (maybe_old) |old_kv| {
                                if (!self.stopping.load(.acquire)) {
                                    remote_revs.append(self.allocator, .{ .shard_id = sid, .buf = old_kv.value.payload, .target_kind = old_kv.value.target_kind, .origin = old_kv.value.origin }) catch {
                                        old_kv.value.payload.release();
                                        if (old_kv.value.target_kind) |otk| self.allocator.free(otk);
                                        subInflight(self, 1);
                                    };
                                } else {
                                    old_kv.value.payload.release();
                                    if (old_kv.value.target_kind) |otk| self.allocator.free(otk);
                                    subInflight(self, 1);
                                }
                            }
                        } else |_| {
                            ret_local.release();
                        }
                    } else |_| {}
                }
                immediate_pass = true;
            } else |_| {}
            if (proposed_rev) {
                buf.release();
            } else if (remote_revs.append(self.allocator, .{ .shard_id = sid, .buf = buf, .target_kind = tk_owned, .origin = orig })) |_| {
                tk_owned = null;
                addInflight(self, 1);
            } else |_| {
                buf.release();
            }
        } else {
            if (remote_revs.append(self.allocator, .{ .shard_id = sid, .buf = buf, .target_kind = tk_owned, .origin = orig })) |_| {
                tk_owned = null;
                addInflight(self, 1);
            } else |_| {
                buf.release();
            }
        }
    }
    return immediate_pass;
}

/// Highest Raft index on `shard_id` whose cross-shard reverse deltas are all
/// durably committed on target shards (`applied_index` if none pending, else `min_unacked - 1`).
pub fn safeAckedIndex(self: *ClusterNode, shard_id: u64, applied_index: u64) u64 {
    self.rev.done_lock.lockUncancelable(self.io);
    defer self.rev.done_lock.unlock(self.io);
    if (self.rev.fence_sticky_all) return 0;
    var min_unacked: ?u64 = null;
    var it = self.rev.unacked_origins.keyIterator();
    while (it.next()) |k| {
        if (k.shard_id == shard_id) {
            min_unacked = if (min_unacked) |m| @min(m, k.index) else k.index;
        }
    }
    var rit = self.rev.resync_pending.iterator();
    while (rit.next()) |kv| {
        if (kv.key_ptr.source_shard_id == shard_id) {
            min_unacked = if (min_unacked) |m| @min(m, kv.value_ptr.fence_index) else kv.value_ptr.fence_index;
        }
    }
    if (min_unacked) |m| {
        return @min(applied_index, m -| 1);
    }
    return applied_index;
}

fn isCheckpointSafeLocked(self: *ClusterNode, shard_id: u64, applied_index: u64) bool {
    if (self.rev.fence_sticky_all) return false;
    var it = self.rev.unacked_origins.keyIterator();
    while (it.next()) |k| {
        if (k.shard_id == shard_id and k.index <= applied_index) return false;
    }
    var rit = self.rev.resync_pending.iterator();
    while (rit.next()) |kv| {
        if (kv.key_ptr.source_shard_id == shard_id and kv.value_ptr.fence_index <= applied_index) return false;
    }
    return true;
}

fn isQuiesceSafeLocked(self: *ClusterNode, shard_id: u64, applied_index: u64, ignore_target_shard: u64) bool {
    if (ignore_target_shard == 0) return isCheckpointSafeLocked(self, shard_id, applied_index);
    if (self.rev.fence_sticky_all) return false;
    var rit = self.rev.resync_pending.iterator();
    while (rit.next()) |kv| {
        if (kv.key_ptr.source_shard_id == shard_id and
            kv.key_ptr.target_shard_id != ignore_target_shard and
            kv.value_ptr.fence_index <= applied_index)
        {
            return false;
        }
    }
    var it = self.rev.unacked_origins.iterator();
    while (it.next()) |kv| {
        const k = kv.key_ptr.*;
        if (k.shard_id != shard_id or k.index > applied_index) continue;
        // Count how many holds on `(shard_id, index)` are already safely bounced into
        // `retry_remote_revs` targeting `ignore_target_shard` (the frozen merge sibling
        // whose `BodyStore` is being combined into the same target shard). Any remaining
        // hold (in-flight or targeting another shard) MUST continue blocking quiesce (`ZS-387`).
        var ignored_cnt: usize = 0;
        for (self.rev.retry_remote_revs.items) |rr| {
            if (rr.shard_id != ignore_target_shard) continue;
            if (rr.origin) |o| {
                if (o.shard_id == k.shard_id and o.index == k.index) ignored_cnt += 1;
            }
            for (rr.extra_origins) |eo| {
                if (eo.shard_id == k.shard_id and eo.index == k.index) ignored_cnt += 1;
            }
        }
        if (kv.value_ptr.* > ignored_cnt) return false;
    }
    return true;
}

pub fn isQuiesceSafe(self: *ClusterNode, shard_id: u64, applied_index: u64, ignore_target_shard: u64) bool {
    self.rev.done_lock.lockUncancelable(self.io);
    defer self.rev.done_lock.unlock(self.io);
    return isQuiesceSafeLocked(self, shard_id, applied_index, ignore_target_shard);
}

pub fn waitQuiesceProgressTimeout(self: *ClusterNode, shard_id: u64, applied_index: u64, ignore_target_shard: u64, timeout_ns: u64) void {
    flushBulkRemoteStage(self);
    self.queue_lock.lockUncancelable(self.io);
    if (self.pending_local_revs.items.len != 0) {
        self.rev_flush_requested = true;
        self.queue_cond.broadcast(self.io);
    }
    self.queue_lock.unlock(self.io);

    self.rev.done_lock.lockUncancelable(self.io);
    defer self.rev.done_lock.unlock(self.io);
    if (self.stopping.load(.acquire) or isQuiesceSafeLocked(self, shard_id, applied_index, ignore_target_shard)) return;
    waitTimeoutNs(&self.rev.done_cond, self.io, &self.rev.done_lock, timeout_ns);
}

pub fn isCheckpointSafe(self: *ClusterNode, shard_id: u64, applied_index: u64) bool {
    self.rev.done_lock.lockUncancelable(self.io);
    defer self.rev.done_lock.unlock(self.io);
    return isCheckpointSafeLocked(self, shard_id, applied_index);
}

/// Wait on `rev.done_cond` up to `timeout_ns` while `shard_id` has unacked reverse
/// origins `<= applied_index`. Unlike `waitCheckpointSafeCb`, this never returns in
/// 0 ns when a batch is backed off in `retry_remote_revs`, preventing busy-spin loops.
pub fn waitCheckpointProgressTimeout(self: *ClusterNode, shard_id: u64, applied_index: u64, timeout_ns: u64) void {
    flushBulkRemoteStage(self);
    self.queue_lock.lockUncancelable(self.io);
    if (self.pending_local_revs.items.len != 0) {
        self.rev_flush_requested = true;
        self.queue_cond.broadcast(self.io);
    }
    self.queue_lock.unlock(self.io);

    self.rev.done_lock.lockUncancelable(self.io);
    defer self.rev.done_lock.unlock(self.io);
    if (self.stopping.load(.acquire) or isCheckpointSafeLocked(self, shard_id, applied_index)) return;
    waitTimeoutNs(&self.rev.done_cond, self.io, &self.rev.done_lock, timeout_ns);
}

pub fn isCheckpointSafeCb(ctx: *anyopaque, shard_id: u64, applied_index: u64) bool {
    const self: *ClusterNode = @ptrCast(@alignCast(ctx));
    return isCheckpointSafe(self, shard_id, applied_index);
}

pub fn waitCheckpointSafeCb(ctx: *anyopaque, shard_id: u64, applied_index: u64, timeout_ns: u64) bool {
    const self: *ClusterNode = @ptrCast(@alignCast(ctx));
    // Flush any staged bulk remote `BRSHDREV` batches and wake `raftLoop` immediately
    // before acquiring `done_lock` so bulk checkpoints never stall behind staged deltas.
    flushBulkRemoteStage(self);
    self.queue_lock.lockUncancelable(self.io);
    self.rev_flush_requested = true;
    self.queue_cond.broadcast(self.io);
    self.queue_lock.unlock(self.io);

    const deadline = std.Io.Clock.awake.now(self.io).nanoseconds + @as(i96, @intCast(timeout_ns));
    self.rev.done_lock.lockUncancelable(self.io);
    defer self.rev.done_lock.unlock(self.io);
    while (true) {
        if (!isCheckpointSafeLocked(self, shard_id, applied_index)) {
            // Fail fast when shutting down or when this shard has an unacked reverse origin
            // already backed off in `retry_remote_revs` or `resync_pending` (offline target peer).
            if (self.stopping.load(.acquire)) return false;
            var rit = self.rev.resync_pending.iterator();
            while (rit.next()) |kv| {
                if (kv.key_ptr.source_shard_id == shard_id and kv.value_ptr.fence_index <= applied_index) {
                    return false;
                }
            }
            for (self.rev.retry_remote_revs.items) |rr| {
                if (rr.origin == null or (rr.origin.?.shard_id == shard_id and rr.origin.?.index <= applied_index)) {
                    return false;
                }
                for (rr.extra_origins) |eo| {
                    if (eo.shard_id == shard_id and eo.index <= applied_index) return false;
                }
            }
        } else {
            return true;
        }
        const now = std.Io.Clock.awake.now(self.io).nanoseconds;
        if (now >= deadline) return false;
        const rem: i64 = @intCast(@min(deadline - now, std.math.maxInt(i64)));
        self.rev.done_cond.waitTimeout(self.io, &self.rev.done_lock, .{ .duration = .{ .raw = .fromNanoseconds(rem), .clock = .awake } }) catch return false;
    }
}

pub fn enqueueEmittedDeltas(self: *ClusterNode, deltas: []const shard_worker.OutgoingReverseDelta, origin: ?ReverseOrigin, is_bulk_batch: bool) bool {
    const ShardBatch = struct {
        edges: std.ArrayList(IncomingReverseEdge) = .empty,
        changed: bool = false,
        target_kind: []const u8 = "",
        is_local: bool = false,
    };
    var by_shard: std.AutoHashMapUnmanaged(u64, ShardBatch) = .empty;
    defer {
        var bit = by_shard.valueIterator();
        while (bit.next()) |sb| sb.edges.deinit(self.allocator);
        by_shard.deinit(self.allocator);
    }
    var oom_dropped = false;

    // Lock-free-of-`raft_lock` routing lookup via `route_cache` (`leader_lock` only).
    self.leader_lock.lockUncancelable(self.io);
    for (deltas) |d| {
        const digest = ids.entityDigest(.{ .kind = d.target_kind, .key = d.target_key }) catch continue;
        const h = std.mem.readInt(u64, digest[0..8], .big);
        var matched_sid: ?u64 = null;
        var matched_local = false;
        for (self.route_cache.items) |re| {
            if (std.mem.eql(u8, re.kind, d.target_kind) and h >= re.range_first and h <= re.range_last) {
                matched_sid = re.shard_id;
                matched_local = re.is_local_leader;
                break;
            }
        }
        const sid = matched_sid orelse continue;
        const gop = by_shard.getOrPut(self.allocator, sid) catch {
            oom_dropped = true;
            continue;
        };
        if (!gop.found_existing) gop.value_ptr.* = .{};
        gop.value_ptr.edges.append(self.allocator, d.edge) catch {
            oom_dropped = true;
            continue;
        };
        if (d.changed) gop.value_ptr.changed = true;
        if (d.target_kind.len != 0) gop.value_ptr.target_kind = d.target_kind;
        gop.value_ptr.is_local = matched_local;
    }
    self.leader_lock.unlock(self.io);

    if (oom_dropped) {
        if (origin) |o| beginOrigin(self, o);
    }

    const bulk_coalesce_remote = is_bulk_batch;
    var wake_raft = false;
    var enqueued_any = false;
    var bit = by_shard.iterator();
    while (bit.next()) |kv| {
        const sid = kv.key_ptr.*;
        const sb = kv.value_ptr.*;
        const edges = sb.edges.items;
        if (edges.len == 0) continue;
        if (!sb.changed) continue;
        if (origin) |o| {
            if (absorbIntoResyncIfActive(self, o, sid)) continue;
        }
        const target_gid = raft_host.shardGroup(sid);
        const is_local = sb.is_local;
        const tk_opt: ?[]const u8 = if (sb.target_kind.len != 0) sb.target_kind else null;

        if (!is_local and bulk_coalesce_remote) {
            if (stageBulkRemoteEdges(self, sid, edges, tk_opt, origin)) {
                enqueued_any = true;
                continue;
            }
            // Fall through to immediate send on OOM while staging.
        }

        const buf = shard_codec.encodeReverseBatchWithMode(self.allocator, sid, edges, is_bulk_batch) catch {
            if (origin) |o| beginOrigin(self, o);
            continue;
        };
        ClusterNode.precompressWalTail(self.allocator, buf);
        const tk_owned: ?[]u8 = if (tk_opt) |tk| (self.allocator.dupe(u8, tk) catch {
            buf.release();
            if (origin) |o| beginOrigin(self, o);
            continue;
        }) else null;

        // Account in `unacked_origins[origin]`, `origin_targets[(origin, sid)]`, and
        // `inflight_remote_rev` before enqueuing or waking client waiters.
        if (origin) |o| {
            var batch_max_hlc: hlc.Timestamp = 0;
            for (edges) |e| {
                if (e.source_hlc > batch_max_hlc) batch_max_hlc = e.source_hlc;
            }
            beginOriginForTarget(self, o, sid, batch_max_hlc);
        }
        addInflight(self, 1);
        enqueued_any = true;

        if (is_local) {
            self.queue_lock.lockUncancelable(self.io);
            if (self.stopping.load(.acquire)) {
                self.queue_lock.unlock(self.io);
                buf.release();
                if (tk_owned) |tk| self.allocator.free(tk);
                // Keep `origin` unacked so shutdown checkpoint preserves source WAL.
                subInflight(self, 1);
            } else {
                self.pending_local_revs.append(self.allocator, .{
                    .group = target_gid,
                    .payload = buf,
                    .target_kind = tk_owned,
                    .origin = origin,
                }) catch {
                    self.queue_lock.unlock(self.io);
                    buf.release();
                    if (tk_owned) |tk| self.allocator.free(tk);
                    subInflight(self, 1);
                    continue;
                };
                if (!is_bulk_batch) self.rev_flush_requested = true;
                if (self.rev_flush_requested or self.pending_local_revs.items.len >= 32) wake_raft = true;
                self.queue_lock.unlock(self.io);
            }
        } else {
            dispatchRemoteBatch(self, sid, buf, tk_owned, origin);
        }
    }
    if (wake_raft) {
        self.queue_lock.lockUncancelable(self.io);
        self.queue_cond.broadcast(self.io);
        self.queue_lock.unlock(self.io);
    }
    return enqueued_any;
}

fn dispatchBulkStage(self: *ClusterNode, sid: u64, st: *BulkRemoteStage) void {
    defer {
        st.deinit(self.allocator);
        self.allocator.destroy(st);
    }
    if (st.edges.items.len == 0 or self.stopping.load(.acquire)) {
        // Keep origins fenced if stopping; release the 1 transferred inflight credit.
        subInflight(self, 1);
        return;
    }
    const buf = shard_codec.encodeReverseBatchWithMode(self.allocator, sid, st.edges.items, true) catch {
        markStickyFence(self);
        subInflight(self, 1);
        return;
    };
    ClusterNode.precompressWalTail(self.allocator, buf);
    const tk_owned = st.target_kind;
    st.target_kind = null;
    const primary_origin: ?ReverseOrigin = if (st.origins.items.len != 0) st.origins.items[0] else null;
    const extra_origins: []ReverseOrigin = if (st.origins.items.len > 1)
        self.allocator.dupe(ReverseOrigin, st.origins.items[1..]) catch blk_eo: {
            markStickyFence(self);
            break :blk_eo &.{};
        }
    else
        &.{};
    // Transfers the stage's existing 1 `inflight_remote_rev` credit directly to `ReverseShipJob`!
    dispatchRemoteJob(self, sid, buf, tk_owned, primary_origin, extra_origins, &.{}, false, 250);
}

fn stageBulkRemoteEdges(
    self: *ClusterNode,
    sid: u64,
    edges: []const IncomingReverseEdge,
    target_kind: ?[]const u8,
    origin: ?ReverseOrigin,
) bool {
    var ready_stage: ?*BulkRemoteStage = null;
    {
        self.rev.done_lock.lockUncancelable(self.io);
        defer self.rev.done_lock.unlock(self.io);
        if (self.stopping.load(.acquire)) return false;

        const gop = self.rev.bulk_remote_stage.getOrPut(self.allocator, sid) catch return false;
        if (!gop.found_existing) {
            const st = self.allocator.create(BulkRemoteStage) catch {
                _ = self.rev.bulk_remote_stage.remove(sid);
                return false;
            };
            st.* = .{ .arena = std.heap.ArenaAllocator.init(self.allocator) };
            if (target_kind) |tk| {
                st.target_kind = self.allocator.dupe(u8, tk) catch {
                    st.deinit(self.allocator);
                    self.allocator.destroy(st);
                    _ = self.rev.bulk_remote_stage.remove(sid);
                    return false;
                };
            }
            gop.value_ptr.* = st;
            self.rev.inflight_remote_rev += 1;
        }
        const st = gop.value_ptr.*;
        const aa = st.arena.allocator();
        const prev_len = st.edges.items.len;
        const prev_bytes = st.bytes;
        var ok = true;
        for (edges) |e| {
            const f_dup = aa.dupe(u8, e.field) catch {
                ok = false;
                break;
            };
            const tk_dup = aa.dupe(u8, e.target_key) catch {
                ok = false;
                break;
            };
            const sk_dup = aa.dupe(u8, e.source_kind) catch {
                ok = false;
                break;
            };
            const key_dup = aa.dupe(u8, e.source_key) catch {
                ok = false;
                break;
            };
            var edge_copy = e;
            edge_copy.field = f_dup;
            edge_copy.target_key = tk_dup;
            edge_copy.source_kind = sk_dup;
            edge_copy.source_key = key_dup;
            st.edges.append(self.allocator, edge_copy) catch {
                ok = false;
                break;
            };
            st.bytes += f_dup.len + tk_dup.len + sk_dup.len + key_dup.len + 24;
        }
        if (!ok) {
            st.edges.items.len = prev_len;
            st.bytes = prev_bytes;
            return false;
        }
        if (origin) |o| {
            st.origins.append(self.allocator, o) catch {
                st.edges.items.len = prev_len;
                st.bytes = prev_bytes;
                return false;
            };
            var batch_max_hlc: hlc.Timestamp = 0;
            for (edges) |e| {
                if (e.source_hlc > batch_max_hlc) batch_max_hlc = e.source_hlc;
            }
            beginOriginForTargetLocked(self, o, sid, batch_max_hlc);
        }
        if (st.edges.items.len >= bulk_stage_flush_edges or st.bytes >= bulk_stage_flush_bytes) {
            if (self.rev.bulk_remote_stage.fetchRemove(sid)) |removed| {
                ready_stage = removed.value;
            }
        }
    }
    if (ready_stage) |st| {
        dispatchBulkStage(self, sid, st);
    }
    return true;
}

/// Flush all staged bulk-mode remote `BRSHDREV` batches onto `rev_exec` (1 coalesced
/// RPC per target shard). Safe to call outside locks at any time.
pub fn flushBulkRemoteStage(self: *ClusterNode) void {
    const Entry = struct { sid: u64, st: *BulkRemoteStage };
    var detached: std.ArrayList(Entry) = .empty;
    defer detached.deinit(self.allocator);

    {
        self.rev.done_lock.lockUncancelable(self.io);
        defer self.rev.done_lock.unlock(self.io);
        if (self.rev.bulk_remote_stage.count() == 0) return;
        var it = self.rev.bulk_remote_stage.iterator();
        while (it.next()) |kv| {
            detached.append(self.allocator, .{ .sid = kv.key_ptr.*, .st = kv.value_ptr.* }) catch {
                markStickyFenceLocked(self);
                break;
            };
        }
        for (detached.items) |d| {
            _ = self.rev.bulk_remote_stage.remove(d.sid);
        }
    }
    for (detached.items) |d| {
        dispatchBulkStage(self, d.sid, d.st);
    }
}

fn markStickyFenceLocked(self: *ClusterNode) void {
    self.rev.fence_sticky_all = true;
}

fn setRetryShardBackoff(self: *ClusterNode, shard_id: u64, next_ns: i96, backoff_ms: u64) void {
    self.rev.done_lock.lockUncancelable(self.io);
    defer self.rev.done_lock.unlock(self.io);
    self.rev.retry_shard_backoff.put(self.allocator, shard_id, .{ .next_ns = next_ns, .backoff_ms = backoff_ms }) catch {};
}

fn clearRetryShardBackoff(self: *ClusterNode, shard_id: u64) void {
    self.rev.done_lock.lockUncancelable(self.io);
    defer self.rev.done_lock.unlock(self.io);
    _ = self.rev.retry_shard_backoff.remove(shard_id);
}

const CoalescedEdgeKey = struct {
    field: []const u8,
    target_key: []const u8,
    source_kind: []const u8,
    source_key: []const u8,

    const Context = struct {
        pub fn hash(_: @This(), k: CoalescedEdgeKey) u64 {
            var h = std.hash.Wyhash.init(0x5a53_0358_cafe_babe);
            h.update(k.field);
            h.update(&.{0xff});
            h.update(k.target_key);
            h.update(&.{0xff});
            h.update(k.source_kind);
            h.update(&.{0xff});
            h.update(k.source_key);
            return h.final();
        }
        pub fn eql(_: @This(), a: CoalescedEdgeKey, b: CoalescedEdgeKey) bool {
            return std.mem.eql(u8, a.field, b.field) and
                std.mem.eql(u8, a.target_key, b.target_key) and
                std.mem.eql(u8, a.source_kind, b.source_kind) and
                std.mem.eql(u8, a.source_key, b.source_key);
        }
    };
};

const SourceRange = struct {
    min_idx: u64,
    max_idx: u64,
};

fn noteOriginRange(
    a: A,
    ranges: *std.AutoHashMapUnmanaged(u64, SourceRange),
    orig: ?ReverseOrigin,
) bool {
    const o = orig orelse return true;
    if (o.shard_id == 0) return true;
    const gop = ranges.getOrPut(a, o.shard_id) catch return false;
    if (gop.found_existing) {
        gop.value_ptr.min_idx = @min(gop.value_ptr.min_idx, o.index);
        gop.value_ptr.max_idx = @max(gop.value_ptr.max_idx, o.index);
    } else {
        gop.value_ptr.* = .{ .min_idx = o.index, .max_idx = o.index };
    }
    return true;
}

fn entryCoveredByResyncLocked(self: *ClusterNode, entry: RetryRemoteRev) bool {
    var has_any_origin = false;
    if (entry.origin) |o| {
        if (o.shard_id == 0) return false;
        has_any_origin = true;
        if (!self.rev.resync_pending.contains(.{ .source_shard_id = o.shard_id, .target_shard_id = entry.shard_id })) return false;
    }
    for (entry.extra_origins) |eo| {
        if (eo.shard_id == 0) return false;
        has_any_origin = true;
        if (!self.rev.resync_pending.contains(.{ .source_shard_id = eo.shard_id, .target_shard_id = entry.shard_id })) return false;
    }
    return has_any_origin;
}

fn absorbEntryIntoResyncLocked(self: *ClusterNode, entry: RetryRemoteRev) void {
    if (entry.origin) |o| {
        if (self.rev.resync_pending.getPtr(.{ .source_shard_id = o.shard_id, .target_shard_id = entry.shard_id })) |rp| {
            rp.fence_index = @min(rp.fence_index, @max(o.index, 1));
            rp.cutoff_index = @max(rp.cutoff_index, o.index);
        }
        ackOriginForTargetLocked(self, entry.shard_id, o);
    }
    for (entry.extra_origins) |eo| {
        if (self.rev.resync_pending.getPtr(.{ .source_shard_id = eo.shard_id, .target_shard_id = entry.shard_id })) |rp| {
            rp.fence_index = @min(rp.fence_index, @max(eo.index, 1));
            rp.cutoff_index = @max(rp.cutoff_index, eo.index);
        }
        ackOriginForTargetLocked(self, entry.shard_id, eo);
    }
    for (entry.cutoff_origins) |co| {
        if (self.rev.resync_pending.getPtr(.{ .source_shard_id = co.shard_id, .target_shard_id = entry.shard_id })) |rp| {
            rp.cutoff_index = @max(rp.cutoff_index, co.index);
        }
    }
    freeRetryEntry(self, entry);
}

fn freeRetryEntry(self: *ClusterNode, rr: RetryRemoteRev) void {
    rr.payload.release();
    if (rr.target_kind) |tk| self.allocator.free(tk);
    if (rr.extra_origins.len != 0) self.allocator.free(rr.extra_origins);
    if (rr.cutoff_origins.len != 0) self.allocator.free(rr.cutoff_origins);
}

/// Coalesce all queued `retry_remote_revs` entries targeting `target_sid` by
/// `(field, target_key, source_kind, source_key)` keeping the highest `(source_hlc,
/// source_index)`, collapsing `unacked_origins` to 1 earliest index per source shard.
/// If the coalesced batch still exceeds `retry_target_max_bytes` / `retry_total_max_bytes`
/// / `retry_target_max_edges` (or OOM occurs), spills the target's source-attributed
/// entries into O(1) `resync_pending` and frees all buffered payloads immediately (`ZS-358`).
fn compactOrSpillTargetLocked(self: *ClusterNode, target_sid: u64) void {
    var indices: std.ArrayList(usize) = .empty;
    defer indices.deinit(self.allocator);
    var gathered_bytes: usize = 0;
    var best_target_kind: ?[]const u8 = null;
    var min_next_ns: i96 = std.math.maxInt(i96);
    var max_backoff_ms: u64 = 50;

    for (self.rev.retry_remote_revs.items, 0..) |rr, idx| {
        if (rr.shard_id != target_sid) continue;
        indices.append(self.allocator, idx) catch {
            self.rev.fence_sticky_all = true;
            return;
        };
        gathered_bytes +|= retryItemBytes(rr);
        if (best_target_kind == null) {
            if (rr.target_kind) |tk| if (tk.len != 0) {
                best_target_kind = tk;
            };
        }
        if (rr.next_retry_ns < min_next_ns) min_next_ns = rr.next_retry_ns;
        if (rr.backoff_ms > max_backoff_ms) max_backoff_ms = rr.backoff_ms;
    }
    if (indices.items.len == 0) return;
    if (min_next_ns == std.math.maxInt(i96)) min_next_ns = 0;

    var src_ranges: std.AutoHashMapUnmanaged(u64, SourceRange) = .empty;
    defer src_ranges.deinit(self.allocator);
    var all_origins_tracked = true;
    for (indices.items) |idx| {
        const rr = self.rev.retry_remote_revs.items[idx];
        if (!noteOriginRange(self.allocator, &src_ranges, rr.origin)) all_origins_tracked = false;
        for (rr.extra_origins) |eo| {
            if (!noteOriginRange(self.allocator, &src_ranges, eo)) all_origins_tracked = false;
        }
        for (rr.cutoff_origins) |co| {
            if (!noteOriginRange(self.allocator, &src_ranges, co)) all_origins_tracked = false;
        }
    }

    // Attempt in-memory edge coalescing first.
    var coalesced_ok = false;
    var coalesced_entry: RetryRemoteRev = undefined;
    var compacted_origins: std.ArrayList(ReverseOrigin) = .empty;
    defer compacted_origins.deinit(self.allocator);

    if (all_origins_tracked) blk_coal: {
        var tmp_arena = std.heap.ArenaAllocator.init(self.allocator);
        defer tmp_arena.deinit();
        const aa = tmp_arena.allocator();

        const RankedEdge = struct {
            edge: IncomingReverseEdge,
            seq: usize,
        };
        var dedup = std.HashMapUnmanaged(CoalescedEdgeKey, RankedEdge, CoalescedEdgeKey.Context, 80){};
        var seq: usize = 0;
        for (indices.items) |idx| {
            const rr = self.rev.retry_remote_revs.items[idx];
            const dec = shard_codec.decodeReverseBatch(aa, rr.payload.bytes()) catch break :blk_coal;
            for (dec.edges) |e| {
                const cur_seq = seq;
                seq += 1;
                const k = CoalescedEdgeKey{
                    .field = e.field,
                    .target_key = e.target_key,
                    .source_kind = e.source_kind,
                    .source_key = e.source_key,
                };
                const gop = dedup.getOrPut(aa, k) catch break :blk_coal;
                if (!gop.found_existing) {
                    if (dedup.count() > self.rev.retry_target_max_edges) break :blk_coal;
                    gop.value_ptr.* = .{ .edge = e, .seq = cur_seq };
                } else {
                    const cur = gop.value_ptr.edge;
                    const newer = (e.source_hlc > cur.source_hlc) or
                        (e.source_hlc == cur.source_hlc and e.source_index > cur.source_index) or
                        (e.source_hlc == cur.source_hlc and e.source_index == cur.source_index and cur_seq >= gop.value_ptr.seq);
                    if (newer) gop.value_ptr.* = .{ .edge = e, .seq = cur_seq };
                }
            }
        }
        if (dedup.count() == 0) break :blk_coal;

        const ranked = aa.alloc(RankedEdge, dedup.count()) catch break :blk_coal;
        var ei: usize = 0;
        var dit = dedup.valueIterator();
        while (dit.next()) |ev| {
            ranked[ei] = ev.*;
            ei += 1;
        }
        // Apply in ascending `(source_hlc, source_index, seq)` order so intra-batch
        // monotonic guards and same-batch delete+recreate ordering are strictly preserved (`ZS-358`).
        std.mem.sort(RankedEdge, ranked, {}, struct {
            fn lessThan(_: void, x: RankedEdge, y: RankedEdge) bool {
                if (x.edge.source_hlc != y.edge.source_hlc) return x.edge.source_hlc < y.edge.source_hlc;
                if (x.edge.source_index != y.edge.source_index) return x.edge.source_index < y.edge.source_index;
                return x.seq < y.seq;
            }
        }.lessThan);
        const edges = aa.alloc(IncomingReverseEdge, ranked.len) catch break :blk_coal;
        for (ranked, edges) |re, *dst| dst.* = re.edge;

        const buf = shard_codec.encodeReverseBatch(self.allocator, target_sid, edges) catch break :blk_coal;
        var buf_owned = true;
        defer if (buf_owned) buf.release();
        ClusterNode.precompressWalTail(self.allocator, buf);

        const tk_copy: ?[]u8 = if (best_target_kind) |tk| (self.allocator.dupe(u8, tk) catch break :blk_coal) else null;
        var tk_owned = (tk_copy != null);
        defer if (tk_owned) if (tk_copy) |tk| self.allocator.free(tk);

        var cutoff_list: std.ArrayList(ReverseOrigin) = .empty;
        defer cutoff_list.deinit(self.allocator);
        var sit = src_ranges.iterator();
        while (sit.next()) |kv| {
            compacted_origins.append(self.allocator, .{ .shard_id = kv.key_ptr.*, .index = kv.value_ptr.min_idx }) catch break :blk_coal;
            if (kv.value_ptr.max_idx > kv.value_ptr.min_idx) {
                cutoff_list.append(self.allocator, .{ .shard_id = kv.key_ptr.*, .index = kv.value_ptr.max_idx }) catch break :blk_coal;
            }
        }
        const primary_orig: ?ReverseOrigin = if (compacted_origins.items.len != 0) compacted_origins.items[0] else null;
        const extra_origs: []ReverseOrigin = if (compacted_origins.items.len > 1)
            (self.allocator.dupe(ReverseOrigin, compacted_origins.items[1..]) catch break :blk_coal)
        else
            &.{};
        var extra_owned = (extra_origs.len != 0);
        defer if (extra_owned) self.allocator.free(extra_origs);

        const cutoff_origs: []ReverseOrigin = if (cutoff_list.items.len != 0)
            (self.allocator.dupe(ReverseOrigin, cutoff_list.items) catch break :blk_coal)
        else
            &.{};
        var cutoff_owned = (cutoff_origs.len != 0);
        defer if (cutoff_owned) self.allocator.free(cutoff_origs);

        const cand = RetryRemoteRev{
            .shard_id = target_sid,
            .payload = buf,
            .target_kind = tk_copy,
            .origin = primary_orig,
            .extra_origins = extra_origs,
            .cutoff_origins = cutoff_origs,
            .next_retry_ns = min_next_ns,
            .backoff_ms = max_backoff_ms,
        };
        const cand_bytes = retryItemBytes(cand);
        const projected_total = (self.rev.retry_total_bytes -| gathered_bytes) +| cand_bytes;
        if (cand_bytes > self.rev.retry_target_max_bytes or projected_total > self.rev.retry_total_max_bytes) {
            break :blk_coal;
        }

        buf_owned = false;
        tk_owned = false;
        extra_owned = false;
        cutoff_owned = false;
        coalesced_entry = cand;
        coalesced_ok = true;
    }

    if (coalesced_ok) {
        // Register compacted earliest origins BEFORE releasing old origin holds (zero fence gap!).
        for (compacted_origins.items) |co| {
            const shlc = self.rev.origin_source_hlc.get(co) orelse 0;
            beginOriginForTargetLocked(self, co, target_sid, shlc);
        }
        var write_i: usize = 0;
        for (self.rev.retry_remote_revs.items) |rr| {
            if (rr.shard_id == target_sid) {
                subRetryBytesLocked(self, rr.shard_id, retryItemBytes(rr));
                ackOriginForTargetLocked(self, rr.shard_id, rr.origin);
                for (rr.extra_origins) |eo| ackOriginForTargetLocked(self, rr.shard_id, eo);
                freeRetryEntry(self, rr);
            } else {
                self.rev.retry_remote_revs.items[write_i] = rr;
                write_i += 1;
            }
        }
        self.rev.retry_remote_revs.items.len = write_i;
        self.rev.retry_remote_revs.append(self.allocator, coalesced_entry) catch {
            // `items` just shrank by >= 1 slot, so capacity always exists; guard defensively.
            freeRetryEntry(self, coalesced_entry);
            self.rev.fence_sticky_all = true;
            recomputeBackpressureFlagLocked(self);
            return;
        };
        addRetryBytesLocked(self, target_sid, retryItemBytes(coalesced_entry));
        self.rev.done_cond.broadcast(self.io);
        return;
    }

    // Spill to O(1) watermark-based `resync_pending` for every attributed source shard.
    var registered_all = all_origins_tracked;
    var sit = src_ranges.iterator();
    while (sit.next()) |kv| {
        if (!registerResyncPendingLocked(
            self,
            kv.key_ptr.*,
            target_sid,
            best_target_kind,
            kv.value_ptr.min_idx,
            kv.value_ptr.max_idx,
            min_next_ns,
            max_backoff_ms,
        )) {
            registered_all = false;
        }
    }
    if (!registered_all) {
        self.rev.fence_sticky_all = true;
    }

    var write_i: usize = 0;
    for (self.rev.retry_remote_revs.items) |rr| {
        if (rr.shard_id == target_sid and entryCoveredByResyncLocked(self, rr)) {
            subRetryBytesLocked(self, rr.shard_id, retryItemBytes(rr));
            absorbEntryIntoResyncLocked(self, rr);
        } else {
            self.rev.retry_remote_revs.items[write_i] = rr;
            write_i += 1;
        }
    }
    self.rev.retry_remote_revs.items.len = write_i;

    // Also absorb any staged `bulk_remote_stage` batch targeting `target_sid` whose
    // origins are all covered by `resync_pending` so pre-resync bulk batches cannot
    // flush late after `BRSHDPRG` (`ZS-358`).
    if (self.rev.bulk_remote_stage.get(target_sid)) |st| {
        var all_staged_covered = st.origins.items.len != 0;
        for (st.origins.items) |o| {
            if (o.shard_id == 0 or !self.rev.resync_pending.contains(.{ .source_shard_id = o.shard_id, .target_shard_id = target_sid })) {
                all_staged_covered = false;
                break;
            }
        }
        if (all_staged_covered) {
            if (self.rev.bulk_remote_stage.fetchRemove(target_sid)) |kv| {
                const removed_st = kv.value;
                for (removed_st.origins.items) |o| {
                    if (self.rev.resync_pending.getPtr(.{ .source_shard_id = o.shard_id, .target_shard_id = target_sid })) |rp| {
                        rp.fence_index = @min(rp.fence_index, @max(o.index, 1));
                        rp.cutoff_index = @max(rp.cutoff_index, o.index);
                    }
                    ackOriginForTargetLocked(self, target_sid, o);
                }
                self.rev.inflight_remote_rev -|= 1;
                removed_st.deinit(self.allocator);
                self.allocator.destroy(removed_st);
            }
        }
    }
    recomputeBackpressureFlagLocked(self);
    self.rev.done_cond.broadcast(self.io);
}

fn enqueueRetryRemoteRev(self: *ClusterNode, entry: RetryRemoteRev, is_retry_probe: bool) bool {
    self.rev.done_lock.lockUncancelable(self.io);
    defer self.rev.done_lock.unlock(self.io);
    if (self.stopping.load(.acquire)) return false;

    const sid = entry.shard_id;
    // Fast path: if all source shards in this entry are already in watermark resync mode
    // for `entry.shard_id`, fold their index watermarks in O(1) and release RAM immediately.
    if (entryCoveredByResyncLocked(self, entry)) {
        absorbEntryIntoResyncLocked(self, entry);
        if (is_retry_probe) {
            if (self.rev.retry_probe_bytes.fetchRemove(sid)) |kv| {
                subRetryBytesLocked(self, sid, kv.value);
            }
        }
        self.rev.done_cond.broadcast(self.io);
        return true;
    }

    const item_bytes = retryItemBytes(entry);
    self.rev.retry_remote_revs.append(self.allocator, entry) catch {
        // OOM appending to retry queue: spill directly to `resync_pending` if attributed.
        var spilled = false;
        if (entry.origin) |o| {
            if (o.shard_id != 0 and registerResyncPendingLocked(self, o.shard_id, sid, entry.target_kind, o.index, o.index, entry.next_retry_ns, entry.backoff_ms)) {
                spilled = true;
            }
        }
        for (entry.extra_origins) |eo| {
            if (eo.shard_id != 0 and !registerResyncPendingLocked(self, eo.shard_id, sid, entry.target_kind, eo.index, eo.index, entry.next_retry_ns, entry.backoff_ms)) {
                spilled = false;
            }
        }
        if (spilled and entryCoveredByResyncLocked(self, entry)) {
            absorbEntryIntoResyncLocked(self, entry);
            if (is_retry_probe) {
                if (self.rev.retry_probe_bytes.fetchRemove(sid)) |kv| {
                    subRetryBytesLocked(self, sid, kv.value);
                }
            }
            self.rev.done_cond.broadcast(self.io);
            return true;
        }
        self.rev.fence_sticky_all = true;
        return false;
    };
    // Add the re-enqueued item's bytes BEFORE releasing the prior in-flight `retry_probe_bytes`
    // under the same `done_lock`: guarantees zero backpressure dip AND zero double-counting
    // when checking `tgt_bytes` / `retry_total_bytes` below (`ZS-358`).
    addRetryBytesLocked(self, sid, item_bytes);
    if (is_retry_probe) {
        if (self.rev.retry_probe_bytes.fetchRemove(sid)) |kv| {
            subRetryBytesLocked(self, sid, kv.value);
        }
    }

    var sid_count: usize = 0;
    for (self.rev.retry_remote_revs.items) |rr| {
        if (rr.shard_id == sid) sid_count += 1;
    }
    const tgt_bytes = self.rev.retry_bytes_by_target.get(sid) orelse 0;
    if (tgt_bytes > self.rev.retry_target_max_bytes or
        self.rev.retry_total_bytes > self.rev.retry_total_max_bytes or
        sid_count >= 4)
    {
        compactOrSpillTargetLocked(self, sid);
    }
    self.rev.done_cond.broadcast(self.io);
    return true;
}

/// Bounded streaming reverse-edge reconciler executed on `rev_exec` (`ZS-358`):
/// - Step A: Streams currently live outgoing edges from an immutable `*Generation`
///   snapshot of `source_shard_id` matching `target_shard_id`'s hash range in bounded
///   256-edge `BRSHDREV` chunks stamped `(snap_hlc, snap_applied)`.
/// - Step B: Commits ONE range- and watermark-scoped `BRSHDPRG` on `target_shard_id`
///   retiring stale/deleted incoming edges from `source_shard_id`'s range strictly older
///   than `(snap_hlc, snap_applied)` without touching sibling source shards or newer writes.
/// - Step C: Atomically clears `resync_pending[(S, T)]` when `cutoff_index <= snap_applied`,
///   re-enabling checkpoints and `SharedWal` compaction.
const ResyncReverseJob = struct {
    node: *ClusterNode,
    key: ResyncKey,
    target_kind: ?[]u8 = null,
    backoff_ms: u64 = 250,
    work_node: run.Node = undefined,

    fn backoffEntry(self: *ResyncReverseJob, node: *ClusterNode, next_backoff_ms: u64) void {
        const clamped: u64 = @min(@max(next_backoff_ms, 50), 5000);
        const next_ns = std.Io.Clock.awake.now(node.io).nanoseconds + @as(i96, @intCast(clamped * std.time.ns_per_ms));
        setRetryShardBackoff(node, self.key.target_shard_id, next_ns, clamped);
        node.rev.done_lock.lockUncancelable(node.io);
        if (node.rev.resync_pending.getPtr(self.key)) |rp| {
            rp.next_retry_ns = next_ns;
            rp.backoff_ms = clamped;
        }
        node.rev.done_lock.unlock(node.io);
    }

    fn removeEntry(self: *ResyncReverseJob, node: *ClusterNode) void {
        node.rev.done_lock.lockUncancelable(node.io);
        if (node.rev.resync_pending.fetchRemove(self.key)) |removed| {
            if (removed.value.target_kind) |tk| node.allocator.free(tk);
            recomputeBackpressureFlagLocked(node);
            node.rev.done_cond.broadcast(node.io);
        }
        node.rev.done_lock.unlock(node.io);
    }

    fn handleMissingOrRetiredTarget(self: *ResyncReverseJob, node: *ClusterNode, known_kind: ?[]const u8) bool {
        const meta_synced = cluster_control.syncMetaFromLeaderChecked(node);
        var replacements: std.ArrayList(u64) = .empty;
        defer replacements.deinit(node.allocator);
        var resolved_kind: ?[]u8 = null;
        defer if (resolved_kind) |rk| node.allocator.free(rk);
        var target_exists = false;
        var kind_dropped = false;
        var replacements_complete = true;

        {
            node.raft_lock.lockUncancelable(node.io);
            defer node.raft_lock.unlock(node.io);
            if (node.meta.placements.contains(self.key.target_shard_id)) {
                target_exists = true;
            } else if (known_kind) |tk| {
                if (tk.len != 0) {
                    if (node.meta.schemas.contains(tk)) {
                        resolved_kind = node.allocator.dupe(u8, tk) catch blk_rk: {
                            replacements_complete = false;
                            break :blk_rk null;
                        };
                        if (replacements_complete) {
                            var pit = node.meta.placements.valueIterator();
                            while (pit.next()) |p| {
                                if (p.shard_id == self.key.source_shard_id) continue;
                                if (std.mem.eql(u8, p.kind, tk)) {
                                    replacements.append(node.allocator, p.shard_id) catch {
                                        replacements_complete = false;
                                        break;
                                    };
                                }
                            }
                        }
                    } else if (meta_synced) {
                        kind_dropped = true;
                    }
                }
            }
        }
        if (target_exists or !replacements_complete) return false;
        if (kind_dropped) {
            clearRetryShardBackoff(node, self.key.target_shard_id);
            self.removeEntry(node);
            return true;
        }
        if (replacements.items.len != 0) {
            node.rev.done_lock.lockUncancelable(node.io);
            if (node.rev.resync_pending.fetchRemove(self.key)) |old| {
                const fence = old.value.fence_index;
                const cutoff = old.value.cutoff_index;
                const tk_str: ?[]const u8 = resolved_kind orelse old.value.target_kind;
                for (replacements.items) |new_tid| {
                    _ = registerResyncPendingLocked(node, self.key.source_shard_id, new_tid, tk_str, fence, cutoff, 0, 50);
                }
                if (old.value.target_kind) |tk| node.allocator.free(tk);
                recomputeBackpressureFlagLocked(node);
                node.rev.done_cond.broadcast(node.io);
            }
            node.rev.done_lock.unlock(node.io);
            clearRetryShardBackoff(node, self.key.target_shard_id);
            return true;
        }
        return false;
    }

    fn runWorker(ptr: *anyopaque) void {
        const self: *ResyncReverseJob = @ptrCast(@alignCast(ptr));
        const node = self.node;
        defer {
            const key = self.key;
            if (self.target_kind) |tk| node.allocator.free(tk);
            node.allocator.destroy(self);
            node.rev.done_lock.lockUncancelable(node.io);
            _ = node.rev.resync_probe_active.remove(key);
            _ = node.rev.retry_probe_active.remove(key.target_shard_id);
            if (node.rev.active_rev_jobs > 0) node.rev.active_rev_jobs -= 1;
            node.rev.done_cond.broadcast(node.io);
            node.rev.done_lock.unlock(node.io);
        }
        if (node.stopping.load(.acquire) or node.rev.purging_atomic.load(.acquire)) return;

        const w = node.retainLocalShard(self.key.source_shard_id) orelse {
            self.removeEntry(node);
            return;
        };
        defer node.releaseShardWorker(w);

        if (!w.is_leader_atomic.load(.acquire)) {
            const peer_acked = w.peer_reverse_acked_index.load(.acquire);
            if (peer_acked != 0) observePeerReverseAcked(node, self.key.source_shard_id, peer_acked);
            // Back off ONLY this stepped-down `(S, T)` entry without touching shared
            // `retry_shard_backoff[T]` so healthy sibling source shards on this node
            // targeting `T` are never throttled (`ZS-358`).
            const clamped: u64 = @min(@max(self.backoff_ms * 2, 50), 1000);
            const next_ns = std.Io.Clock.awake.now(node.io).nanoseconds + @as(i96, @intCast(clamped * std.time.ns_per_ms));
            node.rev.done_lock.lockUncancelable(node.io);
            if (node.rev.resync_pending.getPtr(self.key)) |rp| {
                rp.next_retry_ns = next_ns;
                rp.backoff_ms = clamped;
            }
            node.rev.done_lock.unlock(node.io);
            return;
        }

        // Resolve authoritative target shard `(kind, range_first, range_last)`.
        var tgt_kind_owned: ?[]u8 = null;
        defer if (tgt_kind_owned) |tk| node.allocator.free(tk);
        var tgt_range_first: u64 = 0;
        var tgt_range_last: u64 = std.math.maxInt(u64);
        var found_target = false;
        {
            node.raft_lock.lockUncancelable(node.io);
            defer node.raft_lock.unlock(node.io);
            if (node.meta.placements.get(self.key.target_shard_id)) |tp| {
                tgt_kind_owned = node.allocator.dupe(u8, tp.kind) catch null;
                tgt_range_first = tp.range_first;
                tgt_range_last = tp.range_last;
                found_target = (tgt_kind_owned != null);
            }
        }
        if (!found_target) {
            if (self.handleMissingOrRetiredTarget(node, self.target_kind)) return;
            self.backoffEntry(node, @min(self.backoff_ms * 2, 5000));
            return;
        }
        const tgt_kind = tgt_kind_owned.?;

        var snap = w.snapshotForReverseResync(node.allocator) catch {
            self.backoffEntry(node, @min(self.backoff_ms * 2, 5000));
            return;
        };
        defer snap.deinit(node.allocator);

        // Step A: Stream live outgoing edges from `snap.gen` targeting `(tgt_kind, [tgt_range_first..tgt_range_last])`
        // in bounded `resync_chunk_edges` chunks stamped `(snap.snap_hlc, snap.applied_index)`.
        var chunk_arena = std.heap.ArenaAllocator.init(node.allocator);
        defer chunk_arena.deinit();
        var chunk_edges: std.ArrayList(IncomingReverseEdge) = .empty;
        defer chunk_edges.deinit(node.allocator);
        var outcomes: std.ArrayList(shard_worker.ItemOutcome) = .empty;
        defer outcomes.deinit(node.allocator);

        const flushChunk = struct {
            fn send(
                job: *ResyncReverseJob,
                n: *ClusterNode,
                target_sid: u64,
                edges_slice: []const IncomingReverseEdge,
                out_list: *std.ArrayList(shard_worker.ItemOutcome),
                tk: []const u8,
                snap_hlc: hlc.Timestamp,
            ) bool {
                if (edges_slice.len == 0) return true;
                const buf = shard_codec.encodeReverseBatch(n.allocator, target_sid, edges_slice) catch {
                    job.backoffEntry(n, @min(job.backoff_ms * 2, 5000));
                    return false;
                };
                defer buf.release();
                ClusterNode.precompressWalTail(n.allocator, buf);
                out_list.clearRetainingCapacity();
                const res: anyerror!hlc.Timestamp = blk_s: {
                    const ts = n.submitToShardLeader(target_sid, buf, 1500 * std.time.ns_per_ms, out_list) catch |e| break :blk_s e;
                    for (out_list.items) |oc| {
                        if (oc.tag == .rejected_frozen) break :blk_s error.TopologyFrozen;
                    }
                    break :blk_s ts;
                };
                if (res) |ts| {
                    recordPairDelivery(n, job.key.source_shard_id, target_sid, snap_hlc, ts);
                    return true;
                } else |err| {
                    if ((err == error.TopologyFrozen or err == error.UnknownShard or err == error.ShardNotLocal or err == error.ShardUnavailable) and
                        job.handleMissingOrRetiredTarget(n, tk))
                    {
                        return false;
                    }
                    job.backoffEntry(n, @min(job.backoff_ms * 2, 5000));
                    return false;
                }
            }
        }.send;

        if (snap.has_relations) {
            var mit = snap.gen.entities().keys.iterator("");
            defer mit.deinit();
            while (mit.next() catch {
                self.backoffEntry(node, @min(self.backoff_ms * 2, 5000));
                return;
            }) |entry| {
                if (node.stopping.load(.acquire) or node.rev.purging_atomic.load(.acquire)) return;
                var kr = codec.Reader{ .bytes = entry.key };
                const ek = ids.readEntity(&kr) catch continue;
                kr.end() catch continue;
                var vr = codec.Reader{ .bytes = entry.value };
                const anchor = EntitiesAnchor.read(&vr) catch continue;
                if (!anchor.metadata.present) continue;
                const bref = anchor.bodyRef();
                if (bref.isEmpty()) continue;

                const raw = w.readResyncBody(node.allocator, bref, snap.body_epoch) catch {
                    self.backoffEntry(node, 100);
                    return;
                };
                defer node.allocator.free(raw);
                if (raw.len < shard_codec.canonical_body_magic.len) continue;
                var dec = shard_codec.decodeCanonicalEntity(node.allocator, raw) catch {
                    self.backoffEntry(node, 250);
                    return;
                };
                defer dec.deinit();

                const ca = chunk_arena.allocator();
                for (dec.references) |rr| {
                    for (rr.targets) |tgt| {
                        if (!std.mem.eql(u8, tgt.kind, tgt_kind)) continue;
                        const tdigest = ids.entityDigest(tgt) catch continue;
                        const th = std.mem.readInt(u64, tdigest[0..8], .big);
                        if (th < tgt_range_first or th > tgt_range_last) continue;
                        const f_dup = ca.dupe(u8, rr.name) catch {
                            self.backoffEntry(node, 250);
                            return;
                        };
                        const tk_dup = ca.dupe(u8, tgt.key) catch {
                            self.backoffEntry(node, 250);
                            return;
                        };
                        const sk_dup = ca.dupe(u8, ek.key) catch {
                            self.backoffEntry(node, 250);
                            return;
                        };
                        chunk_edges.append(node.allocator, .{
                            .field = f_dup,
                            .target_key = tk_dup,
                            .source_kind = snap.source_kind,
                            .source_key = sk_dup,
                            .source_incarnation = anchor.metadata.incarnation[0..16].*,
                            .source_revision = anchor.metadata.revision,
                            .source_hlc = snap.snap_hlc,
                            .source_index = snap.applied_index,
                            .source_alive = true,
                            .present = true,
                        }) catch {
                            self.backoffEntry(node, 250);
                            return;
                        };
                    }
                }
                // Flush between entities once the bounded chunk threshold is reached.
                if (chunk_edges.items.len >= resync_chunk_edges) {
                    if (!flushChunk(self, node, self.key.target_shard_id, chunk_edges.items, &outcomes, tgt_kind, snap.snap_hlc)) return;
                    chunk_edges.clearRetainingCapacity();
                    _ = chunk_arena.reset(.{ .retain_with_limit = 64 * 1024 });
                }
            }
            if (!w.isBodyEpochCurrent(snap.body_epoch)) {
                self.backoffEntry(node, 100);
                return;
            }
            if (chunk_edges.items.len != 0) {
                if (!flushChunk(self, node, self.key.target_shard_id, chunk_edges.items, &outcomes, tgt_kind, snap.snap_hlc)) return;
                chunk_edges.clearRetainingCapacity();
            }
        }

        // Step B: Commit range- and watermark-scoped `BRSHDPRG` on `target_shard_id`
        // to retire any deleted/reassigned edges from `source_shard_id`'s range older
        // than `(snap.snap_hlc, snap.applied_index)`.
        if (snap.snap_hlc != 0 or snap.applied_index != 0) {
            const prg_buf = shard_codec.encodePurgeReverseRangeBefore(
                node.allocator,
                self.key.target_shard_id,
                snap.source_kind,
                snap.range_first,
                snap.range_last,
                snap.snap_hlc,
                snap.applied_index,
            ) catch {
                self.backoffEntry(node, 250);
                return;
            };
            defer prg_buf.release();
            outcomes.clearRetainingCapacity();
            const prg_res: anyerror!hlc.Timestamp = blk_p: {
                const ts = node.submitToShardLeader(self.key.target_shard_id, prg_buf, 1500 * std.time.ns_per_ms, &outcomes) catch |e| break :blk_p e;
                for (outcomes.items) |oc| {
                    if (oc.tag == .rejected_frozen) break :blk_p error.TopologyFrozen;
                }
                break :blk_p ts;
            };
            if (prg_res) |ts| {
                recordPairDelivery(node, self.key.source_shard_id, self.key.target_shard_id, snap.snap_hlc, ts);
            } else |err| {
                if ((err == error.TopologyFrozen or err == error.UnknownShard or err == error.ShardNotLocal or err == error.ShardUnavailable) and
                    self.handleMissingOrRetiredTarget(node, tgt_kind))
                {
                    return;
                }
                self.backoffEntry(node, @min(self.backoff_ms * 2, 5000));
                return;
            }
        }

        clearRetryShardBackoff(node, self.key.target_shard_id);

        // Step C: Atomically clear `resync_pending[(S, T)]` if no newer overflowed
        // writes occurred past `snap.applied_index`; otherwise advance `fence_index`
        // and immediately schedule a follow-up pass.
        node.rev.done_lock.lockUncancelable(node.io);
        if (node.rev.resync_pending.getPtr(self.key)) |rp| {
            if (rp.cutoff_index <= snap.applied_index) {
                if (node.rev.resync_pending.fetchRemove(self.key)) |removed| {
                    if (removed.value.target_kind) |tk| node.allocator.free(tk);
                }
            } else {
                rp.fence_index = @max(rp.fence_index, snap.applied_index +| 1);
                rp.next_retry_ns = 0;
                rp.backoff_ms = 50;
            }
            recomputeBackpressureFlagLocked(node);
            node.rev.done_cond.broadcast(node.io);
        }
        node.rev.done_lock.unlock(node.io);
    }
};

fn dispatchResyncJob(self: *ClusterNode, key: ResyncKey, target_kind: ?[]u8, backoff_ms: u64) void {
    const job = self.allocator.create(ResyncReverseJob) catch {
        if (target_kind) |tk| self.allocator.free(tk);
        self.rev.done_lock.lockUncancelable(self.io);
        _ = self.rev.resync_probe_active.remove(key);
        _ = self.rev.retry_probe_active.remove(key.target_shard_id);
        self.rev.done_lock.unlock(self.io);
        return;
    };
    job.* = .{
        .node = self,
        .key = key,
        .target_kind = target_kind,
        .backoff_ms = backoff_ms,
        .work_node = .{ .context = job, .run = ResyncReverseJob.runWorker },
    };

    self.rev.done_lock.lockUncancelable(self.io);
    self.rev.active_rev_jobs += 1;
    self.rev.done_lock.unlock(self.io);

    var wn: ?*run.Node = &job.work_node;
    self.rev_exec.submit(&wn, .data) catch {
        self.rev.done_lock.lockUncancelable(self.io);
        if (self.rev.active_rev_jobs > 0) self.rev.active_rev_jobs -= 1;
        _ = self.rev.resync_probe_active.remove(key);
        _ = self.rev.retry_probe_active.remove(key.target_shard_id);
        self.rev.done_cond.broadcast(self.io);
        self.rev.done_lock.unlock(self.io);
        if (target_kind) |tk| self.allocator.free(tk);
        self.allocator.destroy(job);
    };
}

pub fn drainDueRetries(self: *ClusterNode) void {
    if (self.stopping.load(.acquire) or self.rev.purging_atomic.load(.acquire)) return;
    const now = std.Io.Clock.awake.now(self.io).nanoseconds;
    var due: std.ArrayList(RetryRemoteRev) = .empty;
    defer due.deinit(self.allocator);
    const DueResync = struct { key: ResyncKey, target_kind: ?[]u8, backoff_ms: u64 };
    var due_resyncs: std.ArrayList(DueResync) = .empty;
    defer due_resyncs.deinit(self.allocator);

    // Enforce at most 1 background retry/resync probe per offline target shard
    // and per-target-shard exponential backoff across sibling items:
    // does not touch foreground `inflight_remote_rev` so healthy shards never stall.
    self.rev.done_lock.lockUncancelable(self.io);
    if (self.rev.purge_in_progress != 0) {
        self.rev.done_lock.unlock(self.io);
        return;
    }
    var i: usize = 0;
    while (i < self.rev.retry_remote_revs.items.len) {
        const sid = self.rev.retry_remote_revs.items[i].shard_id;
        const shard_sched = self.rev.retry_shard_backoff.get(sid);
        const shard_ready = if (shard_sched) |sb| now >= sb.next_ns else true;
        if (shard_ready and now >= self.rev.retry_remote_revs.items[i].next_retry_ns and !self.rev.retry_probe_active.contains(sid)) {
            var item = self.rev.retry_remote_revs.swapRemove(i);
            if (shard_sched) |sb| item.backoff_ms = sb.backoff_ms;
            if (self.rev.retry_probe_active.put(self.allocator, sid, {})) |_| {
                const probe_bytes = retryItemBytes(item);
                if (self.rev.retry_probe_bytes.put(self.allocator, sid, probe_bytes)) |_| {
                    if (due.append(self.allocator, item)) |_| {
                        // Keep `probe_bytes` accounted in `retry_bytes_by_target[sid]` until
                        // `ReverseShipJob` finishes so backpressure never flaps during probes (`ZS-358`).
                    } else |_| {
                        _ = self.rev.retry_probe_bytes.remove(sid);
                        _ = self.rev.retry_probe_active.remove(sid);
                        self.rev.retry_remote_revs.append(self.allocator, item) catch {
                            subRetryBytesLocked(self, sid, probe_bytes);
                            freeRetryEntry(self, item);
                        };
                        break;
                    }
                } else |_| {
                    _ = self.rev.retry_probe_active.remove(sid);
                    self.rev.retry_remote_revs.append(self.allocator, item) catch {
                        subRetryBytesLocked(self, sid, probe_bytes);
                        freeRetryEntry(self, item);
                    };
                    break;
                }
            } else |_| {
                self.rev.retry_remote_revs.append(self.allocator, item) catch {
                    subRetryBytesLocked(self, sid, retryItemBytes(item));
                    freeRetryEntry(self, item);
                };
                break;
            }
        } else {
            i += 1;
        }
    }

    var rit = self.rev.resync_pending.iterator();
    while (rit.next()) |kv| {
        const key = kv.key_ptr.*;
        const rp = kv.value_ptr.*;
        const shard_sched = self.rev.retry_shard_backoff.get(key.target_shard_id);
        const shard_ready = if (shard_sched) |sb| now >= sb.next_ns else true;
        if (shard_ready and
            now >= rp.next_retry_ns and
            !self.rev.resync_probe_active.contains(key) and
            !self.rev.retry_probe_active.contains(key.target_shard_id))
        {
            const tk_dup: ?[]u8 = if (rp.target_kind) |tk| (self.allocator.dupe(u8, tk) catch break) else null;
            if (self.rev.resync_probe_active.put(self.allocator, key, {})) |_| {
                if (self.rev.retry_probe_active.put(self.allocator, key.target_shard_id, {})) |_| {
                    const bms = if (shard_sched) |sb| sb.backoff_ms else rp.backoff_ms;
                    if (due_resyncs.append(self.allocator, .{ .key = key, .target_kind = tk_dup, .backoff_ms = bms })) |_| {} else |_| {
                        _ = self.rev.retry_probe_active.remove(key.target_shard_id);
                        _ = self.rev.resync_probe_active.remove(key);
                        if (tk_dup) |tk| self.allocator.free(tk);
                        break;
                    }
                } else |_| {
                    _ = self.rev.resync_probe_active.remove(key);
                    if (tk_dup) |tk| self.allocator.free(tk);
                    break;
                }
            } else |_| {
                if (tk_dup) |tk| self.allocator.free(tk);
                break;
            }
        }
    }
    self.rev.done_lock.unlock(self.io);

    for (due.items) |item| {
        dispatchRemoteJob(self, item.shard_id, item.payload, item.target_kind, item.origin, item.extra_origins, item.cutoff_origins, true, item.backoff_ms);
    }
    for (due_resyncs.items) |dr| {
        dispatchResyncJob(self, dr.key, dr.target_kind, dr.backoff_ms);
    }
}

pub fn dispatchRemoteBatch(self: *ClusterNode, shard_id: u64, buf: *t.Buffer, target_kind: ?[]u8, origin: ?ReverseOrigin) void {
    dispatchRemoteJob(self, shard_id, buf, target_kind, origin, &.{}, &.{}, false, 250);
}

fn dispatchRemoteJob(self: *ClusterNode, shard_id: u64, buf: *t.Buffer, target_kind: ?[]u8, origin: ?ReverseOrigin, extra_origins: []ReverseOrigin, cutoff_origins: []ReverseOrigin, is_retry_probe: bool, backoff_ms: u64) void {
    // Foreground callers already pre-incremented `inflight_remote_rev` before waking client proposals.
    const job = self.allocator.create(ReverseShipJob) catch {
        const next_ns = std.Io.Clock.awake.now(self.io).nanoseconds + @as(i96, 50 * std.time.ns_per_ms);
        if (!enqueueRetryRemoteRev(self, .{ .shard_id = shard_id, .payload = buf, .target_kind = target_kind, .origin = origin, .extra_origins = extra_origins, .cutoff_origins = cutoff_origins, .next_retry_ns = next_ns, .backoff_ms = backoff_ms }, is_retry_probe)) {
            buf.release();
            if (target_kind) |tk| self.allocator.free(tk);
            if (extra_origins.len != 0) self.allocator.free(extra_origins);
            if (cutoff_origins.len != 0) self.allocator.free(cutoff_origins);
        }
        self.rev.done_lock.lockUncancelable(self.io);
        if (is_retry_probe) {
            _ = self.rev.retry_probe_active.remove(shard_id);
            if (self.rev.retry_probe_bytes.fetchRemove(shard_id)) |kv| {
                subRetryBytesLocked(self, shard_id, kv.value);
            }
        } else {
            if (self.rev.inflight_remote_rev > 0) self.rev.inflight_remote_rev -= 1;
            if (self.rev.inflight_remote_rev == 0) self.rev.done_cond.broadcast(self.io);
        }
        self.rev.done_lock.unlock(self.io);
        return;
    };
    job.* = .{
        .node = self,
        .shard_id = shard_id,
        .payload = buf,
        .target_kind = target_kind,
        .origin = origin,
        .extra_origins = extra_origins,
        .cutoff_origins = cutoff_origins,
        .is_retry_probe = is_retry_probe,
        .backoff_ms = backoff_ms,
        .work_node = .{ .context = job, .run = ReverseShipJob.runWorker },
    };

    self.rev.done_lock.lockUncancelable(self.io);
    self.rev.active_rev_jobs += 1;
    self.rev.done_lock.unlock(self.io);

    var wn: ?*run.Node = &job.work_node;
    self.rev_exec.submit(&wn, .data) catch {
        self.allocator.destroy(job);
        const next_ns = std.Io.Clock.awake.now(self.io).nanoseconds + @as(i96, 50 * std.time.ns_per_ms);
        if (!enqueueRetryRemoteRev(self, .{ .shard_id = shard_id, .payload = buf, .target_kind = target_kind, .origin = origin, .extra_origins = extra_origins, .cutoff_origins = cutoff_origins, .next_retry_ns = next_ns, .backoff_ms = backoff_ms }, is_retry_probe)) {
            buf.release();
            if (target_kind) |tk| self.allocator.free(tk);
            if (extra_origins.len != 0) self.allocator.free(extra_origins);
            if (cutoff_origins.len != 0) self.allocator.free(cutoff_origins);
        }
        self.rev.done_lock.lockUncancelable(self.io);
        if (self.rev.active_rev_jobs > 0) self.rev.active_rev_jobs -= 1;
        if (self.rev.active_rev_jobs == 0) self.rev.done_cond.broadcast(self.io);
        if (is_retry_probe) {
            _ = self.rev.retry_probe_active.remove(shard_id);
            if (self.rev.retry_probe_bytes.fetchRemove(shard_id)) |kv| {
                subRetryBytesLocked(self, shard_id, kv.value);
            }
        } else {
            if (self.rev.inflight_remote_rev > 0) self.rev.inflight_remote_rev -= 1;
            if (self.rev.inflight_remote_rev == 0) self.rev.done_cond.broadcast(self.io);
        }
        self.rev.done_lock.unlock(self.io);
    };
}

pub fn waitAllJobsIdle(self: *ClusterNode) void {
    flushBulkRemoteStage(self);
    self.rev.done_lock.lockUncancelable(self.io);
    defer self.rev.done_lock.unlock(self.io);
    while (self.rev.active_rev_jobs != 0) {
        self.rev.done_cond.waitUncancelable(self.io, &self.rev.done_lock);
    }
}

/// Wait until all foreground cross-shard reverse batches emitted by `origin`
/// have committed and applied (or moved to background `retry_remote_revs` when a
/// target peer is offline), returning `.synced(exact_max_target_ts)` when every
/// batch for `origin` durably committed or `.deferred` otherwise (`ZS-490`).
pub fn waitOriginDrain(self: *ClusterNode, origin: ReverseOrigin) DrainResult {
    return waitOriginDrainTimeout(self, origin, 5 * std.time.ns_per_s);
}

fn originCoveredByResyncLocked(self: *const ClusterNode, origin: ReverseOrigin) bool {
    var rit = self.rev.resync_pending.iterator();
    while (rit.next()) |kv| {
        if (kv.key_ptr.source_shard_id == origin.shard_id and
            origin.index >= kv.value_ptr.fence_index and
            origin.index <= kv.value_ptr.cutoff_index)
        {
            return true;
        }
    }
    return false;
}

pub fn waitOriginDrainTimeout(self: *ClusterNode, origin: ReverseOrigin, timeout_ns: u64) DrainResult {
    flushBulkRemoteStage(self);
    self.queue_lock.lockUncancelable(self.io);
    if (self.pending_local_revs.items.len != 0) {
        self.rev_flush_requested = true;
        self.queue_cond.broadcast(self.io);
    }
    self.queue_lock.unlock(self.io);
    const deadline = std.Io.Clock.awake.now(self.io).nanoseconds + @as(i96, @intCast(timeout_ns));
    self.rev.done_lock.lockUncancelable(self.io);
    defer self.rev.done_lock.unlock(self.io);
    while (!self.stopping.load(.acquire)) {
        if (!self.rev.fence_sticky_all) {
            const unacked_cnt = self.rev.unacked_origins.get(origin) orelse {
                if (originCoveredByResyncLocked(self, origin)) return .deferred;
                const exact_ts = if (self.rev.origin_commit_ts.fetchRemove(origin)) |kv| kv.value else 0;
                return .{ .synced = exact_ts };
            };
            var deferred_cnt: usize = 0;
            for (self.rev.retry_remote_revs.items) |rr| {
                if (rr.origin != null and std.meta.eql(rr.origin.?, origin)) deferred_cnt += 1;
                for (rr.extra_origins) |eo| {
                    if (std.meta.eql(eo, origin)) deferred_cnt += 1;
                }
            }
            if (unacked_cnt <= deferred_cnt) return .deferred;
        }
        const now = std.Io.Clock.awake.now(self.io).nanoseconds;
        if (now >= deadline) return .deferred;
        const rem: u64 = @intCast(deadline - now);
        self.rev.done_cond.waitTimeout(self.io, &self.rev.done_lock, .{
            .duration = .{ .raw = .fromNanoseconds(@intCast(rem)), .clock = .awake },
        }) catch return .deferred;
    }
    return .deferred;
}

fn shardInList(list: []const u64, sid: u64) bool {
    for (list) |x| if (x == sid) return true;
    return false;
}

fn retryHasOriginForTargetsLocked(self: *const ClusterNode, origin: ReverseOrigin, target_shard_ids: []const u64) bool {
    for (self.rev.retry_remote_revs.items) |rr| {
        if (!shardInList(target_shard_ids, rr.shard_id)) continue;
        if (rr.origin != null and std.meta.eql(rr.origin.?, origin)) return true;
        for (rr.extra_origins) |eo| {
            if (std.meta.eql(eo, origin)) return true;
        }
    }
    return false;
}

/// Snapshot-consistent cross-shard reverse barrier (`ZS-490`):
/// Ensures every cross-shard `BRSHDREV` delta emitted by `source_shard_id` with
/// `source_hlc <= read_ts` targeting any shard in `target_shard_ids` has durably
/// committed on its target shard, returning `max(read_ts, max_target_commit_ts)`
/// so callers close any `[T1, T2)` forward/reverse snapshot gap.
/// Fails closed immediately with `error.ReadUnavailable` if any participating target
/// shard is deferred in `retry_remote_revs` or `resync_pending` (never silently
/// returning missing edges across Node 1/2/3).
pub fn waitReverseBarrier(
    self: *ClusterNode,
    source_shard_id: u64,
    target_shard_ids: []const u64,
    read_ts: hlc.Timestamp,
    timeout_ns: u64,
) !hlc.Timestamp {
    if (target_shard_ids.len == 0) return read_ts;
    flushBulkRemoteStage(self);
    self.queue_lock.lockUncancelable(self.io);
    if (self.pending_local_revs.items.len != 0) {
        self.rev_flush_requested = true;
        self.queue_cond.broadcast(self.io);
    }
    self.queue_lock.unlock(self.io);

    const deadline = std.Io.Clock.awake.now(self.io).nanoseconds + @as(i96, @intCast(timeout_ns));
    self.rev.done_lock.lockUncancelable(self.io);
    defer self.rev.done_lock.unlock(self.io);

    while (true) {
        if (self.stopping.load(.acquire)) return error.NodeStopped;
        for (target_shard_ids) |tgt| {
            if (tgt == source_shard_id) continue;
            if (self.rev.resync_pending.contains(.{ .source_shard_id = source_shard_id, .target_shard_id = tgt })) {
                return error.ReadUnavailable;
            }
        }
        var must_wait = self.rev.fence_sticky_all;
        if (!must_wait) {
            var uit = self.rev.unacked_origins.iterator();
            while (uit.next()) |kv| {
                const orig = kv.key_ptr.*;
                if (orig.shard_id != source_shard_id) continue;
                const shlc = self.rev.origin_source_hlc.get(orig) orelse 0;
                if (shlc != 0 and shlc > read_ts) continue;

                var matched_tgt_cnt: usize = 0;
                var all_tgt_cnt: usize = 0;
                var tit = self.rev.origin_targets.iterator();
                while (tit.next()) |tkv| {
                    if (!std.meta.eql(tkv.key_ptr.origin, orig)) continue;
                    all_tgt_cnt += tkv.value_ptr.*;
                    if (shardInList(target_shard_ids, tkv.key_ptr.target_shard_id)) {
                        matched_tgt_cnt += tkv.value_ptr.*;
                    }
                }
                if (matched_tgt_cnt > 0) {
                    if (retryHasOriginForTargetsLocked(self, orig, target_shard_ids)) {
                        return error.ReadUnavailable;
                    }
                    must_wait = true;
                    break;
                }
                if (kv.value_ptr.* > all_tgt_cnt) {
                    if (retryHasOriginForTargetsLocked(self, orig, target_shard_ids)) {
                        return error.ReadUnavailable;
                    }
                    must_wait = true;
                    break;
                }
            }
        }
        if (!must_wait) {
            var synced_ts: hlc.Timestamp = read_ts;
            for (target_shard_ids) |tgt| {
                if (tgt == source_shard_id) continue;
                if (self.rev.pair_deliveries.getPtr(.{ .source_shard_id = source_shard_id, .target_shard_id = tgt })) |ring| {
                    const tts = ring.maxTargetTsUpTo(read_ts);
                    if (tts > synced_ts) synced_ts = tts;
                }
            }
            return synced_ts;
        }
        const now = std.Io.Clock.awake.now(self.io).nanoseconds;
        if (now >= deadline) return error.ReadUnavailable;
        const rem: u64 = @intCast(deadline - now);
        self.rev.done_cond.waitTimeout(self.io, &self.rev.done_lock, .{
            .duration = .{ .raw = .fromNanoseconds(@intCast(rem)), .clock = .awake },
        }) catch return error.ReadUnavailable;
    }
}

pub fn waitRemoteDrain(self: *ClusterNode) void {
    waitRemoteDrainTimeout(self, 5 * std.time.ns_per_s);
}

pub fn waitRemoteDrainTimeout(self: *ClusterNode, timeout_ns: u64) void {
    flushBulkRemoteStage(self);
    // Wake `raftLoop` immediately if any coalesced local `BRSHDREV` batches are pending
    // before acquiring `done_lock` (preserving lock order) so online `PUT`/`PATCH`/`DELETE`,
    // `begin_schema`, and foreground checkpoints never stall behind `tick_ms`.
    self.queue_lock.lockUncancelable(self.io);
    if (self.pending_local_revs.items.len != 0) {
        self.rev_flush_requested = true;
        self.queue_cond.broadcast(self.io);
    }
    self.queue_lock.unlock(self.io);
    const deadline = std.Io.Clock.awake.now(self.io).nanoseconds + @as(i96, @intCast(timeout_ns));
    self.rev.done_lock.lockUncancelable(self.io);
    defer self.rev.done_lock.unlock(self.io);
    while (self.rev.inflight_remote_rev != 0 and !self.stopping.load(.acquire)) {
        const now = std.Io.Clock.awake.now(self.io).nanoseconds;
        if (now >= deadline) break;
        const rem: u64 = @intCast(deadline - now);
        self.rev.done_cond.waitTimeout(self.io, &self.rev.done_lock, .{
            .duration = .{ .raw = .fromNanoseconds(@intCast(rem)), .clock = .awake },
        }) catch break;
    }
}

fn hasShardId(list: []const u64, sid: u64) bool {
    for (list) |s| {
        if (s == sid) return true;
    }
    return false;
}

fn hasKindName(list: []const []const u8, kind: []const u8) bool {
    for (list) |k| {
        if (std.mem.eql(u8, k, kind)) return true;
    }
    return false;
}

fn payloadHasRestoredSourceKind(a: A, payload_bytes: []const u8, restored_kinds: []const []const u8) bool {
    if (restored_kinds.len == 0) return false;
    const dec = shard_codec.decodeReverseBatch(a, payload_bytes) catch return false;
    defer a.free(dec.edges);
    for (dec.edges) |e| {
        if (hasKindName(restored_kinds, e.source_kind)) return true;
    }
    return false;
}

fn ackOriginLocked(self: *ClusterNode, maybe_origin: ?ReverseOrigin) void {
    const origin = maybe_origin orelse return;
    if (self.rev.unacked_origins.getPtr(origin)) |cnt| {
        if (cnt.* <= 1) {
            _ = self.rev.unacked_origins.remove(origin);
            _ = self.rev.origin_source_hlc.remove(origin);
            var tbatch: [16]OriginTargetKey = undefined;
            while (true) {
                var n: usize = 0;
                var tit = self.rev.origin_targets.keyIterator();
                while (tit.next()) |tk| {
                    if (std.meta.eql(tk.origin, origin)) {
                        tbatch[n] = tk.*;
                        n += 1;
                        if (n == tbatch.len) break;
                    }
                }
                if (n == 0) break;
                for (tbatch[0..n]) |tk| _ = self.rev.origin_targets.remove(tk);
                if (n < tbatch.len) break;
            }
            self.rev.done_cond.broadcast(self.io);
        } else {
            cnt.* -= 1;
        }
    }
}

/// Quiesce in-flight `ReverseShipJob` workers and purge pre-restore reverse queues,
/// `retry_remote_revs`, `follower_rev_log`, and `unacked_origins` referencing rolled-back
/// shards so delayed retry batches can never resurrect phantom reverse edges post-restore
/// or leak WAL compaction fences on retired shards.
pub fn drainAndPurgeForRestoreTargets(
    self: *ClusterNode,
    old_target_shards: []const u64,
    restored_kinds: []const []const u8,
    full_restore: bool,
    timeout_ns: u64,
) !void {
    const deadline = std.Io.Clock.awake.now(self.io).nanoseconds + @as(i96, @intCast(timeout_ns));

    self.waitAllShardsApplyIdle();
    self.queue_lock.lockUncancelable(self.io);
    self.rev_flush_requested = true;
    self.queue_cond.broadcast(self.io);
    self.queue_lock.unlock(self.io);
    waitRemoteDrainTimeout(self, @min(timeout_ns / 3, 3 * std.time.ns_per_s));

    {
        self.rev.done_lock.lockUncancelable(self.io);
        self.rev.purge_in_progress += 1;
        self.rev.purging_atomic.store(true, .release);
        self.rev.done_cond.broadcast(self.io);
        self.rev.done_lock.unlock(self.io);
    }
    defer {
        self.rev.done_lock.lockUncancelable(self.io);
        if (self.rev.purge_in_progress > 0) self.rev.purge_in_progress -= 1;
        if (self.rev.purge_in_progress == 0) self.rev.purging_atomic.store(false, .release);
        self.rev.done_cond.broadcast(self.io);
        self.rev.done_lock.unlock(self.io);
    }

    {
        self.rev.done_lock.lockUncancelable(self.io);
        defer self.rev.done_lock.unlock(self.io);
        while (self.rev.active_rev_jobs != 0) {
            if (self.stopping.load(.acquire)) return error.NodeStopped;
            const now = std.Io.Clock.awake.now(self.io).nanoseconds;
            if (now >= deadline) return error.DeadlineExceeded;
            const rem: u64 = @intCast(deadline - now);
            self.rev.done_cond.waitTimeout(self.io, &self.rev.done_lock, .{
                .duration = .{ .raw = .fromNanoseconds(@intCast(rem)), .clock = .awake },
            }) catch |err| switch (err) {
                error.Timeout => return error.DeadlineExceeded,
                else => return err,
            };
        }
    }

    const AckItem = struct { target_sid: u64, origin: ReverseOrigin };
    var origins_to_ack: std.ArrayList(AckItem) = .empty;
    defer origins_to_ack.deinit(self.allocator);

    // 1. Purge `pending_local_revs` under `queue_lock` alone using zero-alloc stack batches
    //    so `done_lock` (Rank 6) is NEVER acquired while holding `queue_lock` (Rank 6).
    while (true) {
        var ack_batch: [64]AckItem = undefined;
        var ack_n: usize = 0;
        var dropped_inflight: usize = 0;
        var hit_batch_cap = false;

        self.queue_lock.lockUncancelable(self.io);
        var write_i: usize = 0;
        for (self.pending_local_revs.items) |lr| {
            const tgt_sid = raft_host.groupScope(lr.group);
            const match = !hit_batch_cap and (full_restore or
                hasShardId(old_target_shards, tgt_sid) or
                (lr.origin != null and hasShardId(old_target_shards, lr.origin.?.shard_id)) or
                (lr.target_kind != null and hasKindName(restored_kinds, lr.target_kind.?)) or
                payloadHasRestoredSourceKind(self.allocator, lr.payload.bytes(), restored_kinds));
            if (match) {
                if (lr.origin) |o| {
                    ack_batch[ack_n] = .{ .target_sid = tgt_sid, .origin = o };
                    ack_n += 1;
                    if (ack_n == ack_batch.len) hit_batch_cap = true;
                }
                lr.deinit(self.allocator);
                dropped_inflight += 1;
            } else {
                self.pending_local_revs.items[write_i] = lr;
                write_i += 1;
            }
        }
        self.pending_local_revs.items.len = write_i;
        self.queue_lock.unlock(self.io);

        subInflight(self, dropped_inflight);
        for (ack_batch[0..ack_n]) |it_ack| ackOriginForTarget(self, it_ack.target_sid, it_ack.origin);
        if (!hit_batch_cap) break;
    }

    // 2. Purge `reverse_queue`, `inflight_local_revs`, and local `follower_rev_log` under `raft_lock` alone.
    {
        var dropped_inflight: usize = 0;

        self.raft_lock.lockUncancelable(self.io);
        {
            var write_q: usize = 0;
            for (self.rev.reverse_queue.items) |*d| {
                const match = full_restore or
                    hasShardId(old_target_shards, d.source_shard_id) or
                    hasKindName(restored_kinds, d.target_kind) or
                    hasKindName(restored_kinds, d.edge.source_kind);
                if (match) {
                    if (d.source_shard_id != 0) {
                        origins_to_ack.append(self.allocator, .{ .target_sid = 0, .origin = .{ .shard_id = d.source_shard_id, .index = d.source_index } }) catch {
                            ackOrigin(self, .{ .shard_id = d.source_shard_id, .index = d.source_index });
                        };
                    }
                    d.deinit(self.allocator);
                } else {
                    self.rev.reverse_queue.items[write_q] = d.*;
                    write_q += 1;
                }
            }
            self.rev.reverse_queue.items.len = write_q;
        }
        {
            var batch: [64]RevWaitKey = undefined;
            while (true) {
                var n: usize = 0;
                var lrit = self.rev.inflight_local_revs.iterator();
                while (lrit.next()) |kv| {
                    const tgt_sid = raft_host.groupScope(kv.key_ptr.group);
                    const tr = kv.value_ptr.*;
                    const match = full_restore or
                        hasShardId(old_target_shards, tgt_sid) or
                        (tr.origin != null and hasShardId(old_target_shards, tr.origin.?.shard_id)) or
                        (tr.target_kind != null and hasKindName(restored_kinds, tr.target_kind.?));
                    if (match) {
                        batch[n] = kv.key_ptr.*;
                        n += 1;
                        if (n == batch.len) break;
                    }
                }
                if (n == 0) break;
                for (batch[0..n]) |wk| {
                    if (self.rev.inflight_local_revs.fetchRemove(wk)) |kv| {
                        const tgt_sid = raft_host.groupScope(wk.group);
                        if (kv.value.origin) |o| {
                            origins_to_ack.append(self.allocator, .{ .target_sid = tgt_sid, .origin = o }) catch ackOriginForTarget(self, tgt_sid, o);
                        }
                        kv.value.payload.release();
                        if (kv.value.target_kind) |tk| self.allocator.free(tk);
                        dropped_inflight += 1;
                    }
                }
                if (n < batch.len) break;
            }
        }
        if (full_restore) {
            var sw_it = self.local_shards.valueIterator();
            while (sw_it.next()) |w_ptr| w_ptr.*.clearFollowerRevLogForRestore();
        } else {
            for (old_target_shards) |sid| {
                if (self.local_shards.get(sid)) |w| w.clearFollowerRevLogForRestore();
            }
        }
        self.raft_lock.unlock(self.io);

        subInflight(self, dropped_inflight);
        for (origins_to_ack.items) |it_ack| {
            if (it_ack.target_sid != 0) ackOriginForTarget(self, it_ack.target_sid, it_ack.origin) else ackOrigin(self, it_ack.origin);
        }
        origins_to_ack.clearRetainingCapacity();
    }

    // 3. Re-confirm `active_rev_jobs == 0` and purge `retry_remote_revs`, `retry_shard_backoff`,
    //    and `unacked_origins` atomically under pure leaf `done_lock`.
    {
        self.rev.done_lock.lockUncancelable(self.io);
        defer self.rev.done_lock.unlock(self.io);
        while (self.rev.active_rev_jobs != 0) {
            if (self.stopping.load(.acquire)) return error.NodeStopped;
            const now = std.Io.Clock.awake.now(self.io).nanoseconds;
            if (now >= deadline) return error.DeadlineExceeded;
            const rem: u64 = @intCast(deadline - now);
            self.rev.done_cond.waitTimeout(self.io, &self.rev.done_lock, .{
                .duration = .{ .raw = .fromNanoseconds(@intCast(rem)), .clock = .awake },
            }) catch |err| switch (err) {
                error.Timeout => return error.DeadlineExceeded,
                else => return err,
            };
        }

        const RestoreCtx = struct {
            kinds: []const []const u8,
            old_shards: []const u64,
            fn edge(ctx: @This(), e: IncomingReverseEdge) bool {
                return hasKindName(ctx.kinds, e.source_kind);
            }
            fn origin(ctx: @This(), o: ReverseOrigin) bool {
                return hasShardId(ctx.old_shards, o.shard_id);
            }
        };
        const rctx = RestoreCtx{ .kinds = restored_kinds, .old_shards = old_target_shards };

        var write_r: usize = 0;
        for (self.rev.retry_remote_revs.items) |*rr| {
            const drop_whole = full_restore or
                hasShardId(old_target_shards, rr.shard_id) or
                (rr.target_kind != null and hasKindName(restored_kinds, rr.target_kind.?)) or
                filterRetryEntryLocked(self, rr, rctx, RestoreCtx.edge, RestoreCtx.origin) == .drop_all;
            if (drop_whole) {
                subRetryBytesLocked(self, rr.shard_id, retryItemBytes(rr.*));
                ackOriginForTargetLocked(self, rr.shard_id, rr.origin);
                for (rr.extra_origins) |eo| ackOriginForTargetLocked(self, rr.shard_id, eo);
                freeRetryEntry(self, rr.*);
            } else {
                self.rev.retry_remote_revs.items[write_r] = rr.*;
                write_r += 1;
            }
        }
        self.rev.retry_remote_revs.items.len = write_r;

        // Purge `bulk_remote_stage` entries targeting restored shards/kinds (or containing
        // pre-restore edges from restored source shards/kinds) so staged bulk deltas never
        // flush post-restore and resurrect ghost reverse edges (`ZS-387`, `ZS-399`).
        {
            var stage_drop: std.ArrayList(u64) = .empty;
            defer stage_drop.deinit(self.allocator);
            try stage_drop.ensureTotalCapacity(self.allocator, self.rev.bulk_remote_stage.count());
            var bsit = self.rev.bulk_remote_stage.iterator();
            while (bsit.next()) |kv| {
                const sid = kv.key_ptr.*;
                const st = kv.value_ptr.*;
                const drop_whole = full_restore or
                    hasShardId(old_target_shards, sid) or
                    (st.target_kind != null and hasKindName(restored_kinds, st.target_kind.?));
                if (drop_whole) {
                    stage_drop.appendAssumeCapacity(sid);
                } else {
                    _ = stripBulkStageEdgesLocked(self, sid, st, rctx, RestoreCtx.edge, RestoreCtx.origin);
                    if (st.edges.items.len == 0) {
                        stage_drop.appendAssumeCapacity(sid);
                    }
                }
            }
            for (stage_drop.items) |sid| {
                if (self.rev.bulk_remote_stage.fetchRemove(sid)) |kv| {
                    const st = kv.value;
                    for (st.origins.items) |o| ackOriginForTargetLocked(self, sid, o);
                    self.rev.inflight_remote_rev -|= 1;
                    st.deinit(self.allocator);
                    self.allocator.destroy(st);
                }
            }
        }

        if (full_restore) {
            self.rev.unacked_origins.clearRetainingCapacity();
            self.rev.origin_targets.clearRetainingCapacity();
            self.rev.origin_source_hlc.clearRetainingCapacity();
            self.rev.origin_commit_ts.clearRetainingCapacity();
            self.rev.pair_deliveries.clearRetainingCapacity();
            self.rev.retry_shard_backoff.clearRetainingCapacity();
            self.rev.retry_bytes_by_target.clearRetainingCapacity();
            self.rev.retry_probe_bytes.clearRetainingCapacity();
            self.rev.retry_total_bytes = 0;
            var rpit = self.rev.resync_pending.valueIterator();
            while (rpit.next()) |rp| {
                if (rp.target_kind) |tk| self.allocator.free(tk);
            }
            self.rev.resync_pending.clearRetainingCapacity();
            self.rev.fence_sticky_all = false;
            recomputeBackpressureFlagLocked(self);
        } else {
            {
                var batch: [64]ReverseOrigin = undefined;
                while (true) {
                    var n: usize = 0;
                    var oit = self.rev.unacked_origins.keyIterator();
                    while (oit.next()) |k| {
                        if (hasShardId(old_target_shards, k.shard_id)) {
                            batch[n] = k.*;
                            n += 1;
                            if (n == batch.len) break;
                        }
                    }
                    if (n == 0) break;
                    for (batch[0..n]) |oo| {
                        _ = self.rev.unacked_origins.remove(oo);
                        _ = self.rev.origin_source_hlc.remove(oo);
                        _ = self.rev.origin_commit_ts.remove(oo);
                    }
                    if (n < batch.len) break;
                }
            }
            {
                var batch: [64]OriginTargetKey = undefined;
                while (true) {
                    var n: usize = 0;
                    var tit = self.rev.origin_targets.keyIterator();
                    while (tit.next()) |k| {
                        if (hasShardId(old_target_shards, k.origin.shard_id) or hasShardId(old_target_shards, k.target_shard_id)) {
                            batch[n] = k.*;
                            n += 1;
                            if (n == batch.len) break;
                        }
                    }
                    if (n == 0) break;
                    for (batch[0..n]) |tk| _ = self.rev.origin_targets.remove(tk);
                    if (n < batch.len) break;
                }
            }
            {
                var batch: [64]ReverseOrigin = undefined;
                while (true) {
                    var n: usize = 0;
                    var cit = self.rev.origin_commit_ts.keyIterator();
                    while (cit.next()) |k| {
                        if (hasShardId(old_target_shards, k.shard_id)) {
                            batch[n] = k.*;
                            n += 1;
                            if (n == batch.len) break;
                        }
                    }
                    if (n == 0) break;
                    for (batch[0..n]) |ck| _ = self.rev.origin_commit_ts.remove(ck);
                    if (n < batch.len) break;
                }
            }
            {
                var batch: [64]ResyncKey = undefined;
                while (true) {
                    var n: usize = 0;
                    var pdit = self.rev.pair_deliveries.keyIterator();
                    while (pdit.next()) |k| {
                        if (hasShardId(old_target_shards, k.source_shard_id) or hasShardId(old_target_shards, k.target_shard_id)) {
                            batch[n] = k.*;
                            n += 1;
                            if (n == batch.len) break;
                        }
                    }
                    if (n == 0) break;
                    for (batch[0..n]) |pk| _ = self.rev.pair_deliveries.remove(pk);
                    if (n < batch.len) break;
                }
            }
            {
                var batch: [64]ResyncKey = undefined;
                while (true) {
                    var n: usize = 0;
                    var rsit = self.rev.resync_pending.iterator();
                    while (rsit.next()) |kv| {
                        const match = hasShardId(old_target_shards, kv.key_ptr.source_shard_id) or
                            hasShardId(old_target_shards, kv.key_ptr.target_shard_id) or
                            (kv.value_ptr.target_kind != null and hasKindName(restored_kinds, kv.value_ptr.target_kind.?));
                        if (match) {
                            batch[n] = kv.key_ptr.*;
                            n += 1;
                            if (n == batch.len) break;
                        }
                    }
                    if (n == 0) break;
                    for (batch[0..n]) |k| {
                        if (self.rev.resync_pending.fetchRemove(k)) |removed| {
                            if (removed.value.target_kind) |tk| self.allocator.free(tk);
                        }
                    }
                    if (n < batch.len) break;
                }
            }
            for (old_target_shards) |sid| {
                _ = self.rev.retry_shard_backoff.remove(sid);
            }
            recomputeBackpressureFlagLocked(self);
        }
        self.rev.done_cond.broadcast(self.io);
    }

    self.waitAllShardsApplyIdle();
}

test "ZS-358: coalescing preserves intra-batch delete+recreate order and per-source cutoff_origins" {
    const a = std.testing.allocator;
    // Verify RankedEdge sort key `(source_hlc, source_index, seq)` keeps delete before recreate
    // at identical `(hlc=50, index=5)` even when keys hash in arbitrary order.
    const del_edge = IncomingReverseEdge{
        .field = "in_category",
        .target_key = "cat-a",
        .source_kind = "art",
        .source_key = "art-1",
        .source_incarnation = @splat(0x11),
        .source_revision = @splat(0x21),
        .source_hlc = 50,
        .source_index = 5,
        .source_alive = false,
        .present = false,
    };
    const put_edge = IncomingReverseEdge{
        .field = "in_category",
        .target_key = "cat-b",
        .source_kind = "art",
        .source_key = "art-1",
        .source_incarnation = @splat(0x12),
        .source_revision = @splat(0x22),
        .source_hlc = 50,
        .source_index = 5,
        .source_alive = true,
        .present = true,
    };
    const b1 = try shard_codec.encodeReverseBatch(a, 201, &.{ del_edge, put_edge });
    defer b1.release();
    const dec = try shard_codec.decodeReverseBatch(a, b1.bytes());
    defer a.free(dec.edges);

    const RankedEdge = struct { edge: IncomingReverseEdge, seq: usize };
    var dedup = std.HashMapUnmanaged(CoalescedEdgeKey, RankedEdge, CoalescedEdgeKey.Context, 80){};
    defer dedup.deinit(a);
    for (dec.edges, 0..) |e, s| {
        const k = CoalescedEdgeKey{ .field = e.field, .target_key = e.target_key, .source_kind = e.source_kind, .source_key = e.source_key };
        try dedup.put(a, k, .{ .edge = e, .seq = s });
    }
    var ranked: [2]RankedEdge = undefined;
    var idx: usize = 0;
    var it = dedup.valueIterator();
    while (it.next()) |v| : (idx += 1) ranked[idx] = v.*;
    std.mem.sort(RankedEdge, &ranked, {}, struct {
        fn lessThan(_: void, x: RankedEdge, y: RankedEdge) bool {
            if (x.edge.source_hlc != y.edge.source_hlc) return x.edge.source_hlc < y.edge.source_hlc;
            if (x.edge.source_index != y.edge.source_index) return x.edge.source_index < y.edge.source_index;
            return x.seq < y.seq;
        }
    }.lessThan);
    try std.testing.expect(!ranked[0].edge.present);
    try std.testing.expectEqualStrings("cat-a", ranked[0].edge.target_key);
    try std.testing.expect(ranked[1].edge.present);
    try std.testing.expectEqualStrings("cat-b", ranked[1].edge.target_key);

    // Verify `noteOriginRange` merges `origin` + `cutoff_origins` without truncating `max_idx`.
    var ranges: std.AutoHashMapUnmanaged(u64, SourceRange) = .empty;
    defer ranges.deinit(a);
    try std.testing.expect(noteOriginRange(a, &ranges, .{ .shard_id = 101, .index = 5 }));
    try std.testing.expect(noteOriginRange(a, &ranges, .{ .shard_id = 101, .index = 8 }));
    try std.testing.expectEqual(@as(u64, 5), ranges.get(101).?.min_idx);
    try std.testing.expectEqual(@as(u64, 8), ranges.get(101).?.max_idx);
}

test "ZS-399 filterRetryEntryLocked and stripBulkStageEdgesLocked strip dropped source kinds without losing co-staged surviving edges" {
    const a = std.testing.allocator;
    const io = std.testing.io;

    // Lightweight stack ClusterNode shell holding only allocator, io, and `rev` state.
    var node: ClusterNode = undefined;
    node.allocator = a;
    node.io = io;
    node.rev = .{};
    defer node.rev.deinit(a);

    const edge_drop = IncomingReverseEdge{
        .field = "ref_b",
        .target_key = "b-1",
        .source_kind = "dropped_a",
        .source_key = "a-1",
        .source_incarnation = @splat(0x01),
        .source_revision = @splat(0x02),
        .source_hlc = 10,
        .source_index = 1,
        .source_alive = true,
        .present = true,
    };
    const edge_keep = IncomingReverseEdge{
        .field = "ref_b",
        .target_key = "b-1",
        .source_kind = "surviving_c",
        .source_key = "c-1",
        .source_incarnation = @splat(0x03),
        .source_revision = @splat(0x04),
        .source_hlc = 11,
        .source_index = 2,
        .source_alive = true,
        .present = true,
    };

    const orig_a = ReverseOrigin{ .shard_id = 101, .index = 1 };
    const orig_c = ReverseOrigin{ .shard_id = 102, .index = 2 };
    beginOriginLocked(&node, orig_a);
    beginOriginLocked(&node, orig_c);

    const mixed_buf = try shard_codec.encodeReverseBatch(a, 201, &.{ edge_drop, edge_keep });
    const extra_origs = try a.dupe(ReverseOrigin, &.{orig_c});
    const cut_origs = try a.dupe(ReverseOrigin, &.{ orig_a, orig_c });
    var rr = RetryRemoteRev{
        .shard_id = 201,
        .payload = mixed_buf,
        .target_kind = try a.dupe(u8, "target_b"),
        .origin = orig_a,
        .extra_origins = extra_origs,
        .cutoff_origins = cut_origs,
        .next_retry_ns = 0,
    };
    addRetryBytesLocked(&node, 201, retryItemBytes(rr));
    defer freeRetryEntry(&node, rr);

    const DropA = struct {
        fn edge(_: void, e: IncomingReverseEdge) bool {
            return std.mem.eql(u8, e.source_kind, "dropped_a");
        }
        fn origin(_: void, o: ReverseOrigin) bool {
            return o.shard_id == 101;
        }
    };

    // 1. Mixed `RetryRemoteRev`: strips `dropped_a`, promotes surviving origin `orig_c`, acks `orig_a`, updates retry bytes.
    try std.testing.expectEqual(FilterRetryOutcome.updated, filterRetryEntryLocked(&node, &rr, {}, DropA.edge, DropA.origin));
    try std.testing.expect(!node.rev.unacked_origins.contains(orig_a));
    try std.testing.expect(node.rev.unacked_origins.contains(orig_c));
    try std.testing.expectEqual(orig_c, rr.origin.?);
    try std.testing.expectEqual(@as(usize, 0), rr.extra_origins.len);
    try std.testing.expectEqual(@as(usize, 1), rr.cutoff_origins.len);
    try std.testing.expectEqual(orig_c, rr.cutoff_origins[0]);
    try std.testing.expectEqual(retryItemBytes(rr), node.rev.retry_total_bytes);
    {
        const dec = try shard_codec.decodeReverseBatch(a, rr.payload.bytes());
        defer a.free(dec.edges);
        try std.testing.expectEqual(@as(usize, 1), dec.edges.len);
        try std.testing.expectEqualStrings("surviving_c", dec.edges[0].source_kind);
    }

    // 2. Dropping the remaining source kind returns `.drop_all`.
    const DropC = struct {
        fn edge(_: void, e: IncomingReverseEdge) bool {
            return std.mem.eql(u8, e.source_kind, "surviving_c");
        }
        fn origin(_: void, o: ReverseOrigin) bool {
            return o.shard_id == 102;
        }
    };
    try std.testing.expectEqual(FilterRetryOutcome.drop_all, filterRetryEntryLocked(&node, &rr, {}, DropC.edge, DropC.origin));

    // 3. Mixed `BulkRemoteStage`: strips `dropped_a` edge & acks `orig_a` while preserving `surviving_c` and `orig_c`.
    beginOriginLocked(&node, orig_a);
    var st = BulkRemoteStage{
        .arena = std.heap.ArenaAllocator.init(a),
        .target_kind = try a.dupe(u8, "target_b"),
    };
    defer st.deinit(a);
    try st.edges.append(a, edge_drop);
    try st.edges.append(a, edge_keep);
    try st.origins.append(a, orig_a);
    try st.origins.append(a, orig_c);
    try std.testing.expect(stripBulkStageEdgesLocked(&node, 201, &st, {}, DropA.edge, DropA.origin));
    try std.testing.expectEqual(@as(usize, 1), st.edges.items.len);
    try std.testing.expectEqualStrings("surviving_c", st.edges.items[0].source_kind);
    try std.testing.expectEqual(@as(usize, 1), st.origins.items.len);
    try std.testing.expectEqual(orig_c, st.origins.items[0]);
    try std.testing.expect(!node.rev.unacked_origins.contains(orig_a));
    try std.testing.expect(st.bytes > 0);
}

test "ZS-490 waitOriginDrain returns exact per-origin ts vs deferred, and waitReverseBarrier fails closed per-target" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var node: ClusterNode = undefined;
    node.allocator = a;
    node.io = io;
    node.stopping = std.atomic.Value(bool).init(false);
    node.queue_lock = .init;
    node.queue_cond = .init;
    node.pending_local_revs = .empty;
    node.rev_flush_requested = false;
    node.rev = .{};
    defer node.rev.deinit(a);

    const orig1 = ReverseOrigin{ .shard_id = 10, .index = 1 };
    const orig2 = ReverseOrigin{ .shard_id = 10, .index = 2 };

    // 1. Healthy synced delivery: `waitOriginDrain` returns exact per-origin `T2`, and
    //    `waitReverseBarrier` advances `read_ts` inside `[T1, T2)` up to `T2`!
    beginOriginForTarget(&node, orig1, 20, 100);
    observeOriginCommit(&node, 20, orig1, &.{}, 150);
    ackOriginForTarget(&node, 20, orig1);
    const dr1 = waitOriginDrainTimeout(&node, orig1, 50 * std.time.ns_per_ms);
    try std.testing.expectEqual(DrainResult{ .synced = 150 }, dr1);
    const synced_in_gap = try waitReverseBarrier(&node, 10, &.{ 10, 20 }, 120, 50 * std.time.ns_per_ms);
    try std.testing.expectEqual(@as(hlc.Timestamp, 150), synced_in_gap);

    // 2. Deferred batch targeting offline shard 30:
    //    - `waitOriginDrain(orig2)` returns `.deferred`
    //    - `waitReverseBarrier` targeting shard 30 fails closed with `error.ReadUnavailable`
    //    - `waitReverseBarrier` targeting UNRELATED healthy shard 20 succeeds without blocking!
    beginOriginForTarget(&node, orig2, 30, 200);
    const dummy_edge = IncomingReverseEdge{
        .field = "author",
        .target_key = "u1",
        .source_kind = "art",
        .source_key = "a2",
        .source_incarnation = @splat(0x11),
        .source_revision = @splat(0x22),
        .source_hlc = 200,
        .source_index = 2,
    };
    const buf = try shard_codec.encodeReverseBatch(a, 30, &.{dummy_edge});
    try node.rev.retry_remote_revs.append(a, .{
        .shard_id = 30,
        .payload = buf,
        .origin = orig2,
        .next_retry_ns = 0,
    });
    try std.testing.expectEqual(DrainResult.deferred, waitOriginDrainTimeout(&node, orig2, 20 * std.time.ns_per_ms));
    try std.testing.expectError(error.ReadUnavailable, waitReverseBarrier(&node, 10, &.{ 10, 30 }, 200, 20 * std.time.ns_per_ms));
    // Unrelated healthy target shard 20 is unaffected!
    const ok_unrelated = try waitReverseBarrier(&node, 10, &.{ 10, 20 }, 200, 20 * std.time.ns_per_ms);
    try std.testing.expectEqual(@as(hlc.Timestamp, 200), ok_unrelated);
    // Earlier snapshot `read_ts = 180 < 200` is also unaffected by newer deferred write at `T=200`!
    const ok_older = try waitReverseBarrier(&node, 10, &.{ 10, 30 }, 180, 20 * std.time.ns_per_ms);
    try std.testing.expectEqual(@as(hlc.Timestamp, 180), ok_older);

    // 3. PairDeliveryRing eviction watermark: 20 newer deliveries evicting `(100, 150)`
    //    MUST NOT reopen the `[100, 150)` window for `read_ts = 120`!
    for (0..20) |k| {
        const shlc: hlc.Timestamp = 500 + @as(hlc.Timestamp, @intCast(k)) * 10;
        recordPairDelivery(&node, 10, 20, shlc, shlc + 30);
    }
    const synced_after_evict = try waitReverseBarrier(&node, 10, &.{ 10, 20 }, 120, 20 * std.time.ns_per_ms);
    try std.testing.expect(synced_after_evict >= 150);
}
