//! Bulk Ingest Session Coordinator & Direct Shard-Raft Partitioned Pipeline.
//!
//! Owns session state (`IngestSessionState`), parallel 0-edge `BRSHDREV` seal
//! fences (`commitParallelSealFences`), cluster-wide ingest pipeline draining
//! (`drainLocalIngestPipeline`), and the `begin_ingest` / `append_ingest` /
//! `seal_ingest` / `get_ingest` / `cancel_ingest` protocol handler (`handleIngest`).
//!
//! Invariant:
//! - Session control metadata replicates on Group 0 (`Meta-Raft`), while document
//!   mutations partition by entity hash range and submit 100% directly to target
//!   `Shard-Raft` leaders with parallel `walTail` Zstd pre-compression and bounded
//!   64 MiB per-shard apply backpressure (0 document bytes on Group 0).
const std = @import("std");
const envs = @import("../../runtime/environment.zig");
const run = @import("../../runtime/executor.zig");
const t = @import("../consensus/types.zig");
const hlc = @import("../journal/hlc.zig");
const raft_host = @import("../host/raft_host.zig");
const meta_state = @import("meta_state.zig");
const shard_state = @import("../shard/shard_state.zig");
const shard_codec = @import("shard_codec.zig");
const ShardWorker = @import("shard_worker.zig").ShardWorker;
const ids = @import("../source/identity.zig");
const wire = @import("../../protocol/client/root.zig");
const native_session = @import("../gateway/native_session.zig");
const gw_output = @import("../gateway/output.zig");
const cluster_control = @import("cluster_control.zig");
const reverse_coordinator = @import("reverse_coordinator.zig");
const cluster_node = @import("cluster_node.zig");
const ClusterNode = cluster_node.ClusterNode;
const PendingProposal = cluster_node.PendingProposal;
const Schema = @import("../source/schema.zig").Schema;
const Sha256 = @import("../../protocol/sha256.zig").Sha256;
const codec = @import("../codec.zig");
const peer_rpc = @import("peer_rpc.zig");

pub const ItemStatus = @FieldType(wire.ingestion.Item, "status");

/// Bounded per-session outcome ring capacity (~72 B/entry => ~144 KiB max per session).
pub const max_retained_outcomes: usize = 2048;
/// Maximum number of ingest sessions retaining outcome rings simultaneously (~2.3 MiB soft / ~4.6 MiB hard cap).
const max_retained_result_rings: usize = 16;
const max_retained_result_rings_hard: usize = 32;

pub const StoredOutcome = struct {
    ordinal: u64 = 0,
    status: ItemStatus = .applied,
    version: u64 = 0,
    has_version: bool = false,
    has_result: bool = false,
    rejection: wire.types.Rejection = .missing,
    incarnation: [16]u8 = @splat(0),
    revision: [32]u8 = @splat(0),

    fn wireBytes(self: StoredOutcome) usize {
        const ver_len: usize = if (self.has_version) 8 else 0;
        const res_len: usize = if (!self.has_result) 0 else switch (self.status) {
            .applied => 65,
            .rejected => 2,
            else => 0,
        };
        return 8 + 1 + 1 + 1 + ver_len + 4 + res_len;
    }

    fn toWireItem(self: StoredOutcome, aa: std.mem.Allocator) !wire.ingestion.Item {
        var res_slice: []const u8 = &.{};
        if (self.has_result) {
            switch (self.status) {
                .applied => {
                    const buf = try aa.alloc(u8, 65);
                    buf[0] = 1;
                    @memcpy(buf[1..17], &self.incarnation);
                    @memset(buf[17..33], 0);
                    @memcpy(buf[33..65], &self.revision);
                    res_slice = buf;
                },
                .rejected => {
                    const buf = try aa.alloc(u8, 2);
                    buf[0] = 0;
                    buf[1] = @intFromEnum(self.rejection);
                    res_slice = buf;
                },
                else => {},
            }
        }
        return .{
            .ordinal = self.ordinal,
            .status = self.status,
            .digest = null,
            .version = if (self.has_version) self.version else null,
            .result = res_slice,
        };
    }
};

/// Bounded circular buffer of flat `StoredOutcome` values owned by `IngestSessionState`.
/// Accessed exclusively under `ClusterNode.ingest_lock`.
pub const ResultRing = struct {
    buf: []StoredOutcome = &.{},
    head: usize = 0,
    len: usize = 0,

    pub fn deinit(self: *ResultRing, a: std.mem.Allocator) void {
        if (self.buf.len != 0) a.free(self.buf);
        self.* = .{};
    }

    pub fn appendSlice(self: *ResultRing, a: std.mem.Allocator, items: []const StoredOutcome) void {
        if (items.len == 0) return;
        const tail_items = if (items.len > max_retained_outcomes)
            items[items.len - max_retained_outcomes ..]
        else
            items;
        if (self.buf.len == 0) {
            const init_cap = @min(max_retained_outcomes, @max(@as(usize, 64), tail_items.len));
            self.buf = a.alloc(StoredOutcome, init_cap) catch {
                std.log.warn("ClusterNode ingest ResultRing initial allocation OOM (outcomes truncated)", .{});
                return;
            };
            self.head = 0;
            self.len = 0;
        } else if (self.buf.len < max_retained_outcomes and self.len + tail_items.len > self.buf.len) {
            const want = @min(max_retained_outcomes, @max(self.buf.len * 2, self.len + tail_items.len));
            if (a.alloc(StoredOutcome, want)) |next_buf| {
                for (0..self.len) |i| {
                    next_buf[i] = self.buf[(self.head + i) % self.buf.len];
                }
                a.free(self.buf);
                self.buf = next_buf;
                self.head = 0;
            } else |_| {
                std.log.warn("ClusterNode ingest ResultRing growth OOM (retaining existing {d}-slot window)", .{self.buf.len});
            }
        }
        for (tail_items) |it| {
            if (self.len < self.buf.len) {
                self.buf[(self.head + self.len) % self.buf.len] = it;
                self.len += 1;
            } else {
                self.buf[self.head] = it;
                self.head = (self.head + 1) % self.buf.len;
            }
        }
    }

    /// Copies retained outcomes with `ordinal >= from` (or within `[from, end_excl)`) into `aa`.
    pub fn copyRange(self: *const ResultRing, aa: std.mem.Allocator, from: u64, end_excl: ?u64) ![]StoredOutcome {
        if (self.len == 0 or self.buf.len == 0) return &.{};
        var out: std.ArrayList(StoredOutcome) = .empty;
        for (0..self.len) |i| {
            const entry = self.buf[(self.head + i) % self.buf.len];
            if (entry.ordinal < from) continue;
            if (end_excl) |hi| if (entry.ordinal >= hi) break;
            try out.append(aa, entry);
        }
        return out.toOwnedSlice(aa);
    }
};

pub const IngestSessionState = struct {
    id: [16]u8,
    epoch: u64 = 1,
    phase: wire.ingestion.Phase = .open,
    failure: wire.ingestion.Failure = .none,
    pages: u64 = 0,
    received: u64 = 0,
    terminal: u64 = 0,
    succeeded: u64 = 0,
    chain: [32]u8 = @splat(0),
    last_version: u64 = 0,
    /// SHA-256 digests of the entity kinds registered at `begin_ingest` (up to 16;
    /// `kind_count == 0` matches any kind, e.g. recovered session or >16 kinds).
    kind_hashes: [16][32]u8 = @splat(@splat(0)),
    kind_count: u8 = 0,
    /// SHA-256 digest of the owning principal's `client` name (`has_owner == false`
    /// only for legacy Meta-replicated sessions recovered without owner metadata).
    owner_client_hash: [32]u8 = @splat(0),
    has_owner: bool = false,
    /// Set if any unawaited `durable_only` bulk commit hit durable `topology_frozen`
    /// so `seal_ingest` can never acknowledge silently dropped bulk items.
    frozen_aborted: bool = false,
    /// Set while a terminal phase transition (`.sealed`/`.cancelled`/`.failed`) is
    /// replicating to `Meta-Raft` so local pruning never evicts an entry before its
    /// terminal status is durable in `MetaState` (`ZS-359`).
    meta_replicating: bool = false,
    /// Monotonic touch sequence for bounded cross-session outcome ring eviction.
    outcomes_seq: u64 = 0,
    /// Shard IDs written by `append_ingest` so `seal_ingest` only fences touched
    /// shards (+ their reference target shards) instead of all cluster placements (`ZS-445`).
    touched_shards: [64]u64 = @splat(0),
    touched_shard_count: u8 = 0,
    touched_overflow: bool = false,
    /// Bounded circular buffer of recent item outcomes (`<= max_retained_outcomes`).
    outcomes: ResultRing = .{},

    pub fn recordTouchedShard(self: *IngestSessionState, sid: u64) void {
        if (self.touched_overflow) return;
        for (self.touched_shards[0..self.touched_shard_count]) |existing| {
            if (existing == sid) return;
        }
        if (self.touched_shard_count < self.touched_shards.len) {
            self.touched_shards[self.touched_shard_count] = sid;
            self.touched_shard_count += 1;
        } else {
            self.touched_overflow = true;
        }
    }
};

pub const max_retained_local_sessions: usize = meta_state.MetaState.max_retained_terminal_entries;

fn nextSessionTouchSeqLocked(self: *ClusterNode) u64 {
    var max_seq: u64 = 0;
    var it = self.ingest_sessions.valueIterator();
    while (it.next()) |st| {
        if (st.outcomes_seq > max_seq) max_seq = st.outcomes_seq;
    }
    return max_seq +| 1;
}

/// Bound local `ClusterNode.ingest_sessions` to `<= max_retained_local_sessions`
/// entries by evicting the oldest terminal (non-`.open`) sessions whose terminal
/// state has finished replicating to `Meta-Raft` (`(outcomes_seq, id)` ascending)
/// and freeing their `ResultRing`s until within cap or no evictable terminal
/// sessions remain. Active `.open` sessions are NEVER evicted (`ZS-359`).
pub fn pruneLocalTerminalSessionsLocked(self: *ClusterNode, keep_id: ?[16]u8) void {
    while (self.ingest_sessions.count() > max_retained_local_sessions) {
        var victim_id: ?[16]u8 = null;
        var oldest_seq: u64 = std.math.maxInt(u64);
        var it = self.ingest_sessions.valueIterator();
        while (it.next()) |st| {
            if (st.phase == .open or st.meta_replicating) continue;
            if (keep_id) |kid| if (std.mem.eql(u8, &st.id, &kid)) continue;
            const take = if (victim_id == null)
                true
            else if (st.outcomes_seq != oldest_seq)
                st.outcomes_seq < oldest_seq
            else
                std.mem.order(u8, &st.id, &victim_id.?) == .lt;
            if (take) {
                victim_id = st.id;
                oldest_seq = st.outcomes_seq;
            }
        }
        const vid = victim_id orelse break;
        if (self.ingest_sessions.fetchRemove(vid)) |kv| {
            var old = kv.value;
            old.outcomes.deinit(self.allocator);
        } else break;
    }
}

pub fn deinitSessions(self: *ClusterNode) void {
    var it = self.ingest_sessions.valueIterator();
    while (it.next()) |st| {
        st.outcomes.deinit(self.allocator);
    }
    self.ingest_sessions.deinit(self.allocator);
}

fn evictOldResultRingsLocked(self: *ClusterNode, keep_id: [16]u8) void {
    var active_rings: usize = 0;
    var max_seq: u64 = 0;
    var oldest_closed_id: ?[16]u8 = null;
    var oldest_closed_seq: u64 = std.math.maxInt(u64);
    var oldest_any_id: ?[16]u8 = null;
    var oldest_any_seq: u64 = std.math.maxInt(u64);

    var it = self.ingest_sessions.valueIterator();
    while (it.next()) |st| {
        if (st.outcomes_seq > max_seq) max_seq = st.outcomes_seq;
        if (st.outcomes.buf.len == 0) continue;
        active_rings += 1;
        if (std.mem.eql(u8, &st.id, &keep_id)) continue;
        if (st.phase != .open and st.outcomes_seq < oldest_closed_seq) {
            oldest_closed_seq = st.outcomes_seq;
            oldest_closed_id = st.id;
        }
        if (st.outcomes_seq < oldest_any_seq) {
            oldest_any_seq = st.outcomes_seq;
            oldest_any_id = st.id;
        }
    }
    if (self.ingest_sessions.getPtr(keep_id)) |cur| {
        cur.outcomes_seq = max_seq +| 1;
    }
    if (active_rings >= max_retained_result_rings) {
        if (oldest_closed_id) |victim| {
            if (self.ingest_sessions.getPtr(victim)) |vst| vst.outcomes.deinit(self.allocator);
            return;
        }
    }
    if (active_rings >= max_retained_result_rings_hard) {
        if (oldest_any_id) |victim| {
            if (self.ingest_sessions.getPtr(victim)) |vst| vst.outcomes.deinit(self.allocator);
        }
    }
}

fn storedOutcomeFromShard(ordinal: u64, orig_existence: shard_state.Existence, oc: shard_state.ItemOutcome, fallback_ts: hlc.Timestamp) StoredOutcome {
    const ts = if (oc.hlc_ts != 0) oc.hlc_ts else fallback_ts;
    return switch (oc.tag) {
        .applied => .{
            .ordinal = ordinal,
            .status = .applied,
            .version = ts,
            .has_version = true,
            .has_result = true,
            .incarnation = oc.incarnation,
            .revision = oc.revision,
        },
        .rejected_existence => .{
            .ordinal = ordinal,
            .status = .rejected,
            .has_result = true,
            .rejection = if (orig_existence == .missing) .already_present else .missing,
        },
        .rejected_revision => .{
            .ordinal = ordinal,
            .status = .rejected,
            .has_result = true,
            .rejection = .revision_mismatch,
        },
        .rejected_incarnation => .{
            .ordinal = ordinal,
            .status = .rejected,
            .has_result = true,
            .rejection = .incarnation_mismatch,
        },
        .rejected_conflict => .{
            .ordinal = ordinal,
            .status = .rejected,
            .has_result = true,
            .rejection = .already_present,
        },
        .rejected_schema, .rejected_frozen, .rejected_invalid_input => .{
            .ordinal = ordinal,
            .status = .failed,
            .has_result = false,
        },
    };
}

fn encodeProgressWithOutcomes(
    self: *const ClusterNode,
    out_env: *envs.Environment,
    aa: std.mem.Allocator,
    st: IngestSessionState,
    dec: wire.ingestion.Decision,
    outcomes: []const StoredOutcome,
    default_next: u64,
    limits: gw_output.Limits,
) !*gw_output.Encoded {
    var prog = sessionToProgress(self, st, dec);
    const budget: usize = limits.body_bytes -| 128;
    var used: usize = 0;
    var emit_count: usize = 0;
    for (outcomes) |so| {
        const wlen = so.wireBytes();
        if (used + wlen > budget) break;
        used += wlen;
        emit_count += 1;
    }
    if (emit_count != 0) {
        const wire_items = try aa.alloc(wire.ingestion.Item, emit_count);
        for (outcomes[0..emit_count], wire_items) |so, *dst| {
            dst.* = try so.toWireItem(aa);
        }
        prog.results = wire_items;
        const next_after = outcomes[emit_count - 1].ordinal +| 1;
        prog.next = @min(next_after, st.received);
    } else {
        prog.results = &.{};
        prog.next = @min(default_next, st.received);
    }
    return gw_output.Encoded.ingest(out_env, prog, limits);
}

fn clientDigest(client: []const u8) [32]u8 {
    var d: [32]u8 = undefined;
    Sha256.hash(client, &d, .{});
    return d;
}

fn permitsIngestSessionOwner(st: IngestSessionState, principal: @import("../gateway/configuration.zig").Principal, allow_admin: bool) bool {
    if (allow_admin and principal.allows(.admin, null)) return true;
    if (!st.has_owner) return false;
    return std.crypto.timing_safe.eql([32]u8, st.owner_client_hash, clientDigest(principal.client));
}

pub fn metaToIngestState(ms: meta_state.IngestSession) IngestSessionState {
    return .{
        .id = ms.id,
        .epoch = ms.epoch,
        .phase = switch (ms.phase) {
            .open => .open,
            .committed => .sealed,
            .aborted => .cancelled,
        },
        .pages = ms.pages,
        .received = ms.total_items,
        .terminal = ms.total_items,
        .succeeded = ms.succeeded,
        .chain = ms.chain,
        .last_version = ms.last_version,
        .owner_client_hash = ms.owner_client_hash,
        .has_owner = ms.has_owner,
    };
}

pub fn markOpenIngestSessionsFrozenAborted(self: *ClusterNode) void {
    self.ingest_lock.lockUncancelable(self.io);
    var changed = false;
    var it = self.ingest_sessions.valueIterator();
    while (it.next()) |st| {
        if (st.phase != .open) continue;
        st.frozen_aborted = true;
        changed = true;
    }
    if (changed) self.ingest_cond.broadcast(self.io);
    self.ingest_lock.unlock(self.io);
}

const ReplicateFailedIngestsJob = struct {
    node: *ClusterNode,
    snaps: []IngestSessionState,
    work_node: run.Node = undefined,

    fn runWorker(ptr: *anyopaque) void {
        const self: *@This() = @ptrCast(@alignCast(ptr));
        const n = self.node;
        const snaps = self.snaps;
        n.allocator.destroy(self);
        defer {
            n.allocator.free(snaps);
            n.tasks.endAsyncJob(n.io);
        }
        for (snaps) |snap| {
            replicateTerminalAndPrune(n, snap);
        }
    }
};

pub fn failOpenIngestSessionsForKind(self: *ClusterNode, kind: []const u8) void {
    var kh: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(kind, &kh, .{});
    var failed_snaps: std.ArrayList(IngestSessionState) = .empty;
    defer failed_snaps.deinit(self.allocator);

    self.ingest_lock.lockUncancelable(self.io);
    var changed = false;
    var next_seq: u64 = 0;
    var it = self.ingest_sessions.valueIterator();
    while (it.next()) |st| {
        if (st.phase != .open) continue;
        var matches = (st.kind_count == 0);
        if (!matches) {
            for (st.kind_hashes[0..st.kind_count]) |h| {
                if (std.mem.eql(u8, &h, &kh)) {
                    matches = true;
                    break;
                }
            }
        }
        if (matches) {
            if (next_seq == 0) next_seq = nextSessionTouchSeqLocked(self);
            st.phase = .failed;
            st.failure = .schema_changed;
            st.meta_replicating = true;
            st.outcomes_seq = next_seq;
            next_seq +|= 1;
            changed = true;
            failed_snaps.append(self.allocator, st.*) catch {
                // Keep `meta_replicating = true` so `pruneLocalTerminalSessionsLocked`
                // never evicts this unreplicated `.failed` session before retry (`ZS-484`).
                std.log.warn("ClusterNode failOpenIngestSessionsForKind OOM collecting failed session (retained locally)", .{});
            };
        }
    }
    if (changed) {
        self.ingest_cond.broadcast(self.io);
    }
    self.ingest_lock.unlock(self.io);

    if (failed_snaps.items.len == 0) {
        return;
    }

    // Replicate `.aborted` to `Meta-Raft` asynchronously on `cpu_exec` so callers on
    // `ShardApplyWorker` never block on `submitToMetaLeader`, while keeping `meta_replicating = true`
    // if dispatch fails so unreplicated `.failed` sessions are never prematurely pruned (`ZS-359`, `ZS-484`).
    if (!self.tasks.tryBeginAsyncJob(self.io, &self.stopping)) {
        return;
    }
    const owned_snaps = failed_snaps.toOwnedSlice(self.allocator) catch {
        self.tasks.endAsyncJob(self.io);
        std.log.warn("ClusterNode failOpenIngestSessionsForKind OOM cloning snaps (retained locally)", .{});
        return;
    };
    const job = self.allocator.create(ReplicateFailedIngestsJob) catch {
        self.tasks.endAsyncJob(self.io);
        self.allocator.free(owned_snaps);
        std.log.warn("ClusterNode failOpenIngestSessionsForKind OOM allocating job (retained locally)", .{});
        return;
    };
    job.* = .{
        .node = self,
        .snaps = owned_snaps,
        .work_node = .{ .context = job, .run = ReplicateFailedIngestsJob.runWorker },
    };
    var wn: ?*run.Node = &job.work_node;
    self.cpu_exec.submit(&wn, .data) catch |err| {
        self.allocator.destroy(job);
        self.tasks.endAsyncJob(self.io);
        self.allocator.free(owned_snaps);
        std.log.warn("ClusterNode failOpenIngestSessionsForKind job submit failed (retained locally): {s}", .{@errorName(err)});
    };
}

/// Drain all local async shard applies, wake any buffered local `BRSHDREV`
/// proposals, wait for all emitted local/remote reverse deliveries, and fail
/// loudly if any shard encountered an async apply failure.
pub fn drainLocalIngestPipeline(self: *ClusterNode) !void {
    self.waitAllShardsApplyIdle();
    try self.checkAllShardsHealthy();
    reverse_coordinator.flushBulkRemoteStage(self);
    self.queue_lock.lockUncancelable(self.io);
    self.rev_flush_requested = true;
    self.queue_cond.broadcast(self.io);
    self.queue_lock.unlock(self.io);
    reverse_coordinator.waitRemoteDrainTimeout(self, 30 * std.time.ns_per_s);
    self.waitAllShardsApplyIdle();
    try self.checkAllShardsHealthy();
}

fn replicateIngestMeta(self: *ClusterNode, st: IngestSessionState) !void {
    const mphase: meta_state.IngestPhase = switch (st.phase) {
        .open => .open,
        .sealed => .committed,
        .cancelled, .failed => .aborted,
    };
    const cmd = try meta_state.encodeCommand(self.allocator, .{
        .ingest_session = .{
            .id = st.id,
            .epoch = st.epoch,
            .phase = mphase,
            .pages = st.pages,
            .total_items = st.received,
            .succeeded = st.succeeded,
            .chain = st.chain,
            .last_version = st.last_version,
            .owner_client_hash = st.owner_client_hash,
            .has_owner = st.has_owner,
        },
    });
    defer cmd.release();
    try cluster_control.submitToMetaLeader(self, cmd, 5 * std.time.ns_per_s);
}

/// Replicate a terminal session snapshot (`.sealed`/`.cancelled`/`.failed`) to `Meta-Raft`,
/// clearing `meta_replicating` and pruning ONLY after Meta-Raft acknowledges it (`ZS-359`, `ZS-484`).
fn replicateTerminalAndPrune(self: *ClusterNode, snap: IngestSessionState) void {
    if (self.stopping.load(.acquire)) return;
    replicateIngestMeta(self, snap) catch |err| {
        std.log.warn("ClusterNode async ingest terminal meta replication failed (retaining local session): {s}", .{@errorName(err)});
        return;
    };
    self.ingest_lock.lockUncancelable(self.io);
    if (self.ingest_sessions.getPtr(snap.id)) |p| {
        p.meta_replicating = false;
    }
    pruneLocalTerminalSessionsLocked(self, snap.id);
    self.ingest_lock.unlock(self.io);
}

fn replicateTerminalAndPruneStrict(self: *ClusterNode, snap: IngestSessionState) !void {
    if (!self.stopping.load(.acquire)) {
        try replicateIngestMeta(self, snap);
    }
    self.ingest_lock.lockUncancelable(self.io);
    if (self.ingest_sessions.getPtr(snap.id)) |p| {
        p.meta_replicating = false;
    }
    pruneLocalTerminalSessionsLocked(self, snap.id);
    self.ingest_lock.unlock(self.io);
}

/// Look up an ingest session in `MetaState` outside `ingest_lock`. On local-miss fallback,
/// if local `MetaState` has no entry or still shows `.open` on a Meta-Raft follower, sync
/// from the Meta leader once so terminal transitions committed remotely are observed linearly.
fn lookupMetaIngestSession(self: *ClusterNode, id: [16]u8, refresh_if_open_or_missing: bool) ?meta_state.IngestSession {
    self.raft_lock.lockUncancelable(self.io);
    var ms = self.meta.ingest_sessions.get(id);
    self.raft_lock.unlock(self.io);
    if (refresh_if_open_or_missing and (ms == null or ms.?.phase == .open)) {
        _ = cluster_control.syncMetaFromLeader(self);
        self.raft_lock.lockUncancelable(self.io);
        ms = self.meta.ingest_sessions.get(id);
        self.raft_lock.unlock(self.io);
    }
    return ms;
}

/// Idempotent `seal_ingest` fallback against `MetaState` after restart or local terminal-session
/// pruning (`ZS-359`). Caller MUST NOT hold `ingest_lock` or `raft_lock`.
fn sealFromMetaFallback(
    self: *ClusterNode,
    out_env: *envs.Environment,
    call: *const native_session.RequestContext,
    sl: anytype,
    limits: gw_output.Limits,
) !*gw_output.Encoded {
    const ms = lookupMetaIngestSession(self, sl.handle.id, true) orelse return error.UnknownIngestSession;
    const meta_st = metaToIngestState(ms);
    if (!permitsIngestSessionOwner(meta_st, call.principal, false)) return error.Forbidden;
    if (sl.handle.epoch != meta_st.epoch) return error.InvalidIngestCursor;
    // Non-terminal `.open` sessions absent from local RAM cannot be sealed on this node.
    if (meta_st.phase == .open) return error.UnknownIngestSession;
    if (meta_st.phase == .cancelled) return error.InvalidIngestInput;
    if (sl.pages != meta_st.pages or sl.items != meta_st.received or !std.mem.eql(u8, &sl.digest, &meta_st.chain)) {
        return error.InvalidIngestInput;
    }
    if (meta_st.phase == .sealed) {
        return gw_output.Encoded.ingest(out_env, sessionToProgress(self, meta_st, .accepted), limits);
    }
    return error.UnknownIngestSession;
}

pub fn ingestAppendSlots(self: *const ClusterNode) u32 {
    // Bound concurrent ingest pages below `write_exec` workers (`ZS-442`) so the
    // lowest-ordinal page `st.pages` can never starve behind higher pages waiting on `ingest_cond`.
    const w = self.write_exec.plan.workers;
    return if (w > 1) @intCast(@min(w - 1, 8)) else 1;
}

fn sessionToProgress(self: *const ClusterNode, st: IngestSessionState, dec: wire.ingestion.Decision) wire.ingestion.Progress {
    const max_slots: u32 = ingestAppendSlots(self);
    return .{
        .handle = .{ .id = st.id, .epoch = st.epoch },
        .append_slots = max_slots,
        .decision = dec,
        .phase = st.phase,
        .failure = st.failure,
        .pages = st.pages,
        .received = st.received,
        .terminal = st.terminal,
        .succeeded = st.succeeded,
        .pending_bytes = 0,
        .chain = st.chain,
        .last_version = st.last_version,
        .next = st.received,
        .results = &.{},
    };
}

/// Best-effort flush of any buffered bulk docs/edges on local shards after an
/// open ingest session is cancelled (never fails `cancel_ingest` on frozen shards).
fn flushLocalShardsBulkBestEffort(self: *ClusterNode) void {
    self.queue_lock.lockUncancelable(self.io);
    if (self.pending_local_revs.items.len != 0) {
        self.rev_flush_requested = true;
        self.queue_cond.broadcast(self.io);
    }
    self.queue_lock.unlock(self.io);

    self.raft_lock.lockUncancelable(self.io);
    var workers: std.ArrayList(*ShardWorker) = .empty;
    var sit = self.local_shards.valueIterator();
    while (sit.next()) |w_ptr| {
        const w = w_ptr.*.retain();
        workers.append(self.allocator, w) catch {
            self.releaseShardWorkerDeferred(w);
        };
    }
    self.raft_lock.unlock(self.io);
    defer {
        for (workers.items) |w| self.releaseShardWorker(w);
        workers.deinit(self.allocator);
    }
    for (workers.items) |w| {
        w.waitApplyIdle();
        w.flushPendingBulkAndPrewarm() catch |err| switch (err) {
            error.TopologyFrozen, error.ShardNotLocal, error.NodeStopped => {},
            error.NoSpaceLeft => {
                self.disk_guard.tripEnospc();
                w.recordApplyFailure(err);
                std.log.err("ClusterNode cancel_ingest bulk flush shard={d} ENOSPC; fencing shard", .{w.shard_id});
            },
            else => {
                w.recordApplyFailure(err);
                std.log.err("ClusterNode cancel_ingest bulk flush shard={d} FATAL err={s}; fencing shard", .{ w.shard_id, @errorName(err) });
            },
        };
        self.router.observeClosed(w.shard_id, w.currentClosedTs()) catch |err| {
            std.log.warn("ClusterNode cancel_ingest observeClosed shard={d} failed: {s}", .{ w.shard_id, @errorName(err) });
        };
    }
}

/// Commit a 0-edge non-bulk `BRSHDREV` fence across all `shard_ids` in parallel
/// (zero extra worker threads: local leaders batch-enqueue onto `raftLoop` in 1
/// group commit; remote leaders fan out via non-blocking `PeerRpc.AsyncCall`),
/// flushing buffered bulk docs/edges and prewarming `DenseReverse` CSR on every
/// leader and follower in exact Raft log order (`ZS-370`).
fn commitParallelSealFences(self: *ClusterNode, shard_ids: []const u64) !hlc.Timestamp {
    if (shard_ids.len == 0) return 0;
    const FenceSlot = struct {
        sid: u64,
        buf: *t.Buffer,
        local_pp: ?*PendingProposal = null,
        remote_target: t.NodeId = 0,
        remote_handle: ?peer_rpc.PeerRpc.AsyncCall = null,
    };
    const slots = try self.allocator.alloc(FenceSlot, shard_ids.len);
    var init_n: usize = 0;
    defer {
        for (slots[0..init_n]) |*sl| {
            if (sl.remote_handle) |*rh| rh.cancel(self.rpc);
            if (sl.local_pp) |pp| pp.release(self.allocator);
            sl.buf.release();
        }
        self.allocator.free(slots);
    }

    for (shard_ids, 0..) |sid, idx| {
        const buf = try shard_codec.encodeReverseBatch(self.allocator, sid, &.{});
        slots[idx] = .{ .sid = sid, .buf = buf };
        init_n = idx + 1;
    }

    if (self.stopping.load(.acquire)) return error.NodeStopped;
    for (slots) |*sl| {
        const rt = self.copyShardRouteFast(sl.sid, null);
        if (rt.is_local_leader and (!self.draining.load(.acquire) or rt.voters_n <= 1)) {
            if (self.allocator.create(PendingProposal)) |pp| {
                if (sl.buf.retain()) |ret| {
                    pp.* = .{
                        .group = raft_host.shardGroup(sl.sid),
                        .shard_id = sl.sid,
                        .payload = ret,
                        .durable_only = false,
                    };
                    sl.local_pp = pp;
                    _ = self.shard_proposals_count.fetchAdd(1, .monotonic);
                } else |_| self.allocator.destroy(pp);
            } else |_| {}
        } else if (rt.local_hint) |h| {
            if (h != 0 and h != self.node_id) sl.remote_target = h;
        } else if (rt.gossip_hint) |h| {
            if (h != 0 and h != self.node_id) sl.remote_target = h;
        }
    }

    // Batch-enqueue all local-leader fences in one `queue_lock` handoff.
    {
        self.queue_lock.lockUncancelable(self.io);
        var enq: usize = 0;
        if (!self.stopping.load(.acquire)) {
            for (slots) |*sl| {
                if (sl.local_pp) |pp| {
                    if (self.pending_proposals.append(self.allocator, pp)) |_| {
                        enq += 1;
                    } else |_| {
                        pp.release(self.allocator);
                        pp.release(self.allocator);
                        sl.local_pp = null;
                    }
                }
            }
            if (enq != 0) self.queue_cond.broadcast(self.io);
            self.queue_lock.unlock(self.io);
        } else {
            for (slots) |*sl| {
                if (sl.local_pp) |pp| {
                    pp.release(self.allocator);
                    pp.release(self.allocator);
                    sl.local_pp = null;
                }
            }
            self.queue_lock.unlock(self.io);
            return error.NodeStopped;
        }
    }

    // Fan out remote-leader fences in 1 RTT without blocking `work_exec`.
    {
        var req_w = codec.Writer{ .allocator = self.allocator };
        defer req_w.deinit();
        for (slots) |*sl| {
            if (sl.local_pp != null or sl.remote_target == 0) continue;
            req_w.bytes.clearRetainingCapacity();
            req_w.int(u64, sl.sid) catch continue;
            req_w.blob(sl.buf.bytes()) catch continue;
            _ = self.forward_writes_count.fetchAdd(1, .monotonic);
            if (self.rpc.startCall(sl.remote_target, .forward_write, req_w.bytes.items)) |rh| {
                sl.remote_handle = rh;
            } else |_| {}
        }
    }

    var max_ts: hlc.Timestamp = 0;
    const wait_dl = std.Io.Clock.awake.now(self.io).nanoseconds + @as(i96, @intCast(60 * std.time.ns_per_s));
    var outcomes: std.ArrayList(shard_state.ItemOutcome) = .empty;
    defer outcomes.deinit(self.allocator);

    for (slots) |*sl| {
        if (sl.local_pp) |pp| {
            pp.lock.lockUncancelable(self.io);
            while (!pp.done) {
                const now_w = std.Io.Clock.awake.now(self.io).nanoseconds;
                if (now_w >= wait_dl) {
                    pp.lock.unlock(self.io);
                    return error.DeadlineExceeded;
                }
                const rem: u64 = @intCast(wait_dl - now_w);
                pp.cond.waitTimeout(self.io, &pp.lock, .{
                    .duration = .{ .raw = .fromNanoseconds(@intCast(rem)), .clock = .awake },
                }) catch |err| switch (err) {
                    error.Timeout => {
                        pp.lock.unlock(self.io);
                        return error.DeadlineExceeded;
                    },
                    else => {
                        pp.lock.unlock(self.io);
                        return err;
                    },
                };
            }
            const pp_err = pp.err;
            const pp_ts = pp.commit_ts;
            var hit_frozen = false;
            if (pp_err == null) {
                for (pp.outcomes.items) |oc| {
                    if (oc.tag == .rejected_frozen) hit_frozen = true;
                }
            }
            pp.lock.unlock(self.io);
            if (hit_frozen) return error.TopologyFrozen;
            if (pp_err == null) {
                max_ts = @max(max_ts, pp_ts);
                self.router.observeClosed(sl.sid, pp_ts) catch {};
                continue;
            }
            if (pp_err.? != error.NotLeader) return pp_err.?;
        } else if (sl.remote_handle) |*rh| {
            const await_res = rh.awaitUntil(self.rpc, wait_dl);
            sl.remote_handle = null;
            if (await_res) |reply_bytes| {
                defer self.allocator.free(reply_bytes);
                var r = codec.Reader{ .bytes = reply_bytes };
                const commit_ts = try r.int(u64);
                const n_out = try r.count(8);
                var hit_frozen = false;
                for (0..n_out) |_| {
                    const tag = std.enums.fromInt(shard_state.OutcomeTag, try r.int(u8)) orelse return error.CorruptReply;
                    _ = try r.int(u8); // replayed
                    _ = try r.take(16); // inc
                    _ = try r.take(32); // rev
                    _ = try r.int(u64); // hts
                    _ = try r.int(u64); // sidx
                    if (tag == .rejected_frozen) hit_frozen = true;
                }
                if (r.at < r.bytes.len) _ = try r.int(u8);
                try r.end();
                if (hit_frozen) return error.TopologyFrozen;
                _ = try self.raft_host.clock.observeCommitted(commit_ts);
                try self.router.observeClosed(sl.sid, commit_ts);
                max_ts = @max(max_ts, commit_ts);
                continue;
            } else |ferr| {
                if (ferr == error.TopologyFrozen or ferr == error.NoSpaceLeft or ferr == error.ShardFenced) return ferr;
                self.leader_lock.lockUncancelable(self.io);
                self.clearShardLeaderHintIfLocked(sl.sid, sl.remote_target);
                self.leader_lock.unlock(self.io);
            }
        }

        // Fallback via `submitToShardLeader` on `NotLeader` / stale leader hint.
        outcomes.clearRetainingCapacity();
        const fts = try self.submitToShardLeader(sl.sid, sl.buf, 60 * std.time.ns_per_s, &outcomes);
        for (outcomes.items) |oc| {
            if (oc.tag == .rejected_frozen) return error.TopologyFrozen;
        }
        max_ts = @max(max_ts, fts);
        try self.router.observeClosed(sl.sid, fts);
    }
    return max_ts;
}

fn isLivePeerAppError(err: anyerror) bool {
    return switch (err) {
        error.RemoteRpcFailed,
        error.ShardFenced,
        error.NoSpaceLeft,
        error.DiskFloodStage,
        error.ReverseBackpressure,
        error.TopologyFrozen,
        error.InvalidInput,
        => true,
        else => false,
    };
}

fn allowsIngestAny(p: @import("../gateway/configuration.zig").Principal) bool {
    const KA = wire.iam.KindActions;
    return p.allowsAnyDataAction(KA.write) or p.allowsAnyDataAction(KA.delete);
}

fn allowsIngestKind(p: @import("../gateway/configuration.zig").Principal, kind: []const u8) bool {
    const KA = wire.iam.KindActions;
    return p.allowsData(KA.write, kind) or p.allowsData(KA.delete, kind);
}

pub fn handleIngest(
    self: *ClusterNode,
    out_env: *envs.Environment,
    call: *const native_session.RequestContext,
    cancelled: *const std.atomic.Value(bool),
    limits: gw_output.Limits,
) !*gw_output.Encoded {
    var arena = std.heap.ArenaAllocator.init(self.allocator);
    defer arena.deinit();
    const aa = arena.allocator();
    const inp = try wire.ingestion.Input.read(aa, call.method, call.input);

    return switch (inp) {
        .begin => |b| handleBeginIngest(self, out_env, call, b, limits),
        .append => |ap| handleAppendIngest(self, out_env, aa, call, cancelled, ap, limits),
        .seal => |sl| handleSealIngest(self, out_env, call, sl, limits),
        .get => |g| handleGetIngest(self, out_env, aa, call, cancelled, g, limits),
        .cancel => |cn| handleCancelIngest(self, out_env, call, cn, limits),
    };
}

fn handleBeginIngest(
    self: *ClusterNode,
    out_env: *envs.Environment,
    call: *const native_session.RequestContext,
    b: @FieldType(wire.ingestion.Input, "begin"),
    limits: gw_output.Limits,
) !*gw_output.Encoded {
    if (!allowsIngestAny(call.principal)) return error.Forbidden;
    for (b.kinds) |k| if (!allowsIngestKind(call.principal, k)) return error.Forbidden;

    // 1. Check local `ingest_sessions` first (zero `raft_lock` on idempotent local retries).
    const local_hit: ?IngestSessionState = blk_loc: {
        self.ingest_lock.lockUncancelable(self.io);
        defer self.ingest_lock.unlock(self.io);
        const existing = self.ingest_sessions.get(b.id) orelse break :blk_loc null;
        if (!permitsIngestSessionOwner(existing, call.principal, false)) {
            return error.Forbidden;
        }
        if (existing.phase == .open and self.isDiskFloodStage()) {
            self.disk_guard.recordFloodRejection();
            return error.DiskFloodStage;
        }
        break :blk_loc existing;
    };
    if (local_hit) |st_hit| {
        if (st_hit.phase == .open) {
            try replicateIngestMeta(self, st_hit);
        }
        return gw_output.Encoded.ingest(out_env, sessionToProgress(self, st_hit, .accepted), limits);
    }

    // 2. Local miss: inspect Meta-Raft outside `ingest_lock` so `ingest_lock` stays a pure
    //    leaf lock and terminal sessions never repopulate local RAM (`ZS-359`).
    const maybe_ms = lookupMetaIngestSession(self, b.id, false);
    if (maybe_ms) |ms| {
        const meta_st = metaToIngestState(ms);
        if (!permitsIngestSessionOwner(meta_st, call.principal, false)) {
            return error.Forbidden;
        }
        if (meta_st.phase != .open) {
            return gw_output.Encoded.ingest(out_env, sessionToProgress(self, meta_st, .accepted), limits);
        }
    }

    // 3. Insert new (or recovered `.open`) session under `ingest_lock`, re-checking for
    //    a concurrent insert while `ingest_lock` was released.
    const st: IngestSessionState = blk_st: {
        self.ingest_lock.lockUncancelable(self.io);
        defer self.ingest_lock.unlock(self.io);
        if (self.ingest_sessions.get(b.id)) |existing| {
            if (!permitsIngestSessionOwner(existing, call.principal, false)) {
                return error.Forbidden;
            }
            if (existing.phase == .open and self.isDiskFloodStage()) {
                self.disk_guard.recordFloodRejection();
                return error.DiskFloodStage;
            }
            break :blk_st existing;
        }
        if (self.isDiskFloodStage()) {
            self.disk_guard.recordFloodRejection();
            return error.DiskFloodStage;
        }
        const touch_seq = nextSessionTouchSeqLocked(self);
        const gop = try self.ingest_sessions.getOrPut(self.allocator, b.id);
        if (!gop.found_existing) {
            var init_st: IngestSessionState = if (maybe_ms) |ms| metaToIngestState(ms) else .{ .id = b.id };
            init_st.outcomes_seq = touch_seq;
            if (!init_st.has_owner) {
                init_st.owner_client_hash = clientDigest(call.principal.client);
                init_st.has_owner = true;
            }
            if (b.kinds.len <= init_st.kind_hashes.len) {
                for (b.kinds, 0..) |k, i| {
                    std.crypto.hash.sha2.Sha256.hash(k, &init_st.kind_hashes[i], .{});
                }
                init_st.kind_count = @intCast(b.kinds.len);
            }
            gop.value_ptr.* = init_st;
        }
        const res_st = gop.value_ptr.*;
        pruneLocalTerminalSessionsLocked(self, b.id);
        break :blk_st res_st;
    };

    if (st.phase == .open) {
        try replicateIngestMeta(self, st);
    }
    return gw_output.Encoded.ingest(out_env, sessionToProgress(self, st, .accepted), limits);
}

fn handleAppendIngest(
    self: *ClusterNode,
    out_env: *envs.Environment,
    aa: std.mem.Allocator,
    call: *const native_session.RequestContext,
    cancelled: *const std.atomic.Value(bool),
    ap: @FieldType(wire.ingestion.Input, "append"),
    limits: gw_output.Limits,
) !*gw_output.Encoded {
    if (!allowsIngestAny(call.principal)) return error.Forbidden;
    // 1. Validate session existence, ownership, epoch, phase, and duplicate page before mutating any shard.
    var duplicate_snap: ?IngestSessionState = null;
    var duplicate_outcomes: []StoredOutcome = &.{};
    {
        self.ingest_lock.lockUncancelable(self.io);
        defer self.ingest_lock.unlock(self.io);
        const st_ptr = self.ingest_sessions.getPtr(ap.handle.id) orelse return error.UnknownIngestSession;
        if (!permitsIngestSessionOwner(st_ptr.*, call.principal, false)) return error.Forbidden;
        if (ap.handle.epoch != st_ptr.epoch) return error.InvalidIngestCursor;
        if (st_ptr.frozen_aborted) return error.ShardUnavailable;
        if (st_ptr.phase == .failed) {
            return gw_output.Encoded.ingest(out_env, sessionToProgress(self, st_ptr.*, .cancelled), limits);
        }
        if (st_ptr.phase != .open) return error.InvalidIngestInput;
        if (ap.page < st_ptr.pages) {
            // Already-applied page retry: idempotent without re-mutating shards.
            const end_ord = ap.first +| ap.mutations.len;
            duplicate_outcomes = try st_ptr.outcomes.copyRange(aa, ap.first, end_ord);
            duplicate_snap = st_ptr.*;
        } else {
            const max_slots = ingestAppendSlots(self);
            if (ap.page >= st_ptr.pages +| max_slots) return error.InvalidPageSequence;
            if (ap.page == st_ptr.pages and ap.first != st_ptr.received) return error.InvalidPageSequence;
            if (ap.page > st_ptr.pages and ap.first < st_ptr.received) return error.InvalidPageSequence;
        }
    }
    if (duplicate_snap) |dsnap| {
        return encodeProgressWithOutcomes(self, out_env, aa, dsnap, .accepted, duplicate_outcomes, dsnap.received, limits);
    }

    // 2. Partition page mutations by target shard -> submitted directly to `Shard-Raft`.
    //    Bulk ingest uses empty `request_id` (relies on session page-chain idempotency,
    //    never polluting or evicting online `ShardState.idempotency` records).
    const Bucket = struct {
        items: std.ArrayList(shard_state.MutationItem) = .empty,
        orig_indices: std.ArrayList(usize) = .empty,
        existences: std.ArrayList(shard_state.Existence) = .empty,
    };
    var buckets: std.AutoHashMapUnmanaged(u64, Bucket) = .empty;
    defer {
        var bit = buckets.valueIterator();
        while (bit.next()) |bk| {
            bk.items.deinit(self.allocator);
            bk.orig_indices.deinit(self.allocator);
            bk.existences.deinit(self.allocator);
        }
        buckets.deinit(self.allocator);
    }
    var page_body_arena = std.heap.ArenaAllocator.init(self.allocator);
    defer page_body_arena.deinit();
    var doc_scratch = std.heap.ArenaAllocator.init(self.allocator);
    defer doc_scratch.deinit();

    // Snapshot lightweight `route_cache` once under `leader_lock` (never touches `raft_lock`
    // during `prepareSdkMutation` calls + parallel `walTail` Zstd compression).
    const LocalRoute = struct {
        shard_id: u64,
        kind: []const u8,
        range_first: u64,
        range_last: u64,
        is_local_leader: bool,
        local_worker: ?*ShardWorker,
    };
    var routes_snap: std.ArrayList(LocalRoute) = .empty;
    defer {
        for (routes_snap.items) |r| {
            if (r.local_worker) |w| self.releaseShardWorker(w);
        }
        routes_snap.deinit(self.allocator);
    }
    const pba = page_body_arena.allocator();
    self.leader_lock.lockUncancelable(self.io);
    for (self.route_cache.items) |re| {
        const kcopy = pba.dupe(u8, re.kind) catch {
            self.leader_lock.unlock(self.io);
            return error.OutOfMemory;
        };
        const lw = if (re.local_worker) |w| w.retain() else null;
        routes_snap.append(self.allocator, .{
            .shard_id = re.shard_id,
            .kind = kcopy,
            .range_first = re.range_first,
            .range_last = re.range_last,
            .is_local_leader = re.is_local_leader,
            .local_worker = lw,
        }) catch {
            if (lw) |w| self.releaseShardWorkerDeferred(w);
            self.leader_lock.unlock(self.io);
            return error.OutOfMemory;
        };
    }
    self.leader_lock.unlock(self.io);

    var cached_schema: ?*Schema = null;
    defer if (cached_schema) |cs| cs.release();

    var page_hash = Sha256.init(.{});
    for (ap.mutations, 0..) |raw_mut, mut_idx| {
        _ = std.math.add(u64, ap.first, mut_idx) catch return error.InvalidPageSequence;
        page_hash.update(raw_mut);
        const parsed = try wire.methods.readMutation(raw_mut);
        if (!std.mem.eql(u8, &parsed.header.domain, &self.domain)) return error.WrongDomain;
        const req_act: u8 = if (parsed.header.operation == .delete) wire.iam.KindActions.delete else wire.iam.KindActions.write;
        if (!call.principal.allowsData(req_act, parsed.header.key.kind)) return error.Forbidden;
        const digest = try ids.entityDigest(.{ .kind = parsed.header.key.kind, .key = parsed.header.key.key });
        const hash = std.mem.readInt(u64, digest[0..8], .big);
        var found_sid: ?u64 = null;
        for (routes_snap.items) |r| {
            if (std.mem.eql(u8, r.kind, parsed.header.key.kind) and hash >= r.range_first and hash <= r.range_last) {
                found_sid = r.shard_id;
                break;
            }
        }
        const sid = found_sid orelse return error.UnknownEntityKind;
        const sschema: *Schema = if (cached_schema != null and std.mem.eql(u8, cached_schema.?.kind, parsed.header.key.kind))
            cached_schema.?
        else blk_sc: {
            const next_s = try self.retainSchema(parsed.header.key.kind);
            if (cached_schema) |prev_s| prev_s.release();
            cached_schema = next_s;
            break :blk_sc next_s;
        };

        const prep = try shard_codec.prepareParsedSdkMutationWithScratch(
            pba,
            doc_scratch.allocator(),
            sschema,
            self.domain,
            "",
            parsed,
            self.plan.max_input_bytes,
            false,
        );
        _ = doc_scratch.reset(.{ .retain_with_limit = 512 * 1024 });

        const gop = try buckets.getOrPut(self.allocator, sid);
        if (!gop.found_existing) gop.value_ptr.* = .{};
        var ingest_item = prep.item;
        ingest_item.is_bulk_ingest = true;
        try gop.value_ptr.items.append(self.allocator, ingest_item);
        try gop.value_ptr.orig_indices.append(self.allocator, mut_idx);
        try gop.value_ptr.existences.append(self.allocator, ingest_item.existence);
    }

    const page_outcomes = try aa.alloc(StoredOutcome, ap.mutations.len);
    for (page_outcomes, 0..) |*po, idx| {
        po.* = .{ .ordinal = ap.first + idx, .status = .failed, .has_result = false };
    }

    var max_ts: hlc.Timestamp = 0;
    var applied_total: u64 = 0;
    var outcomes: std.ArrayList(shard_state.ItemOutcome) = .empty;
    defer outcomes.deinit(self.allocator);

    // Batch-submit all local-leader shard buckets in one `queue_lock` handoff
    // with parallel `walTail` Zstd pre-compression on `cpu_exec` (0 `raft_lock` wait).
    const EncodedBucket = struct {
        sid: u64,
        buf: *t.Buffer,
        item_count: u64,
        orig_indices: []const usize,
        existences: []const shard_state.Existence,
        unconditional_puts: bool,
        is_local_leader: bool = false,
        local_pp: ?*PendingProposal = null,
        local_worker: ?*ShardWorker = null,
        remote_target: t.NodeId = 0,
        remote_handle: ?peer_rpc.PeerRpc.AsyncCall = null,
    };
    var encoded_buckets: std.ArrayList(EncodedBucket) = .empty;
    defer {
        for (encoded_buckets.items) |*eb| {
            if (eb.remote_handle) |*rh| rh.cancel(self.rpc);
            if (eb.local_pp) |pp| pp.release(self.allocator);
            eb.buf.release();
        }
        encoded_buckets.deinit(self.allocator);
    }

    {
        var bit = buckets.iterator();
        while (bit.next()) |kv| {
            const sid = kv.key_ptr.*;
            const bk = kv.value_ptr;
            var all_unconditional_puts = true;
            for (bk.items.items) |it| {
                if (it.op != .put or it.existence != .any or it.expected_incarnation != null or it.expected_revision != null or it.request_id.len != 0) {
                    all_unconditional_puts = false;
                    break;
                }
            }
            const batch_buf = try shard_state.encodeBatch(self.allocator, sid, bk.items.items);
            errdefer batch_buf.release();
            ClusterNode.precompressWalTail(self.allocator, batch_buf);
            var is_loc_ldr = false;
            var loc_w: ?*ShardWorker = null;
            for (routes_snap.items) |r| {
                if (r.shard_id == sid) {
                    is_loc_ldr = r.is_local_leader;
                    loc_w = r.local_worker;
                    break;
                }
            }
            try encoded_buckets.append(self.allocator, .{
                .sid = sid,
                .buf = batch_buf,
                .item_count = bk.items.items.len,
                .orig_indices = bk.orig_indices.items,
                .existences = bk.existences.items,
                .unconditional_puts = all_unconditional_puts,
                .is_local_leader = is_loc_ldr,
                .local_worker = loc_w,
            });
        }
    }

    // Enforce bounded 64 MiB per-shard apply backpressure, pre-check local
    // topology write fences before submitting any bucket, then submit all local
    // buckets in one `queue_lock` batch with zero `raft_lock` acquisitions.
    if (self.stopping.load(.acquire)) return error.NodeStopped;
    const local_flood = self.isDiskFloodStage();
    for (encoded_buckets.items) |eb| {
        if (eb.local_worker) |w| {
            if (w.isTopologyFenced()) return error.TopologyFrozen;
        }
        if (eb.is_local_leader and local_flood and shard_state.batchContainsNonDelete(eb.buf.bytes())) {
            self.disk_guard.recordFloodRejection();
            return error.DiskFloodStage;
        }
        if (eb.is_local_leader) {
            try reverse_coordinator.checkBatchBackpressure(self, eb.buf.bytes());
        }
    }
    var enqueued_local: usize = 0;
    {
        for (encoded_buckets.items) |eb| {
            if (eb.is_local_leader and eb.unconditional_puts) {
                if (eb.local_worker) |w| w.waitApplyBudget(64 * 1024 * 1024, &self.stopping);
            }
        }

        for (encoded_buckets.items) |*eb| {
            if (eb.is_local_leader) {
                const gid = raft_host.shardGroup(eb.sid);
                const pp = self.allocator.create(PendingProposal) catch continue;
                const retained = eb.buf.retain() catch {
                    self.allocator.destroy(pp);
                    continue;
                };
                pp.* = .{
                    .group = gid,
                    .shard_id = eb.sid,
                    .payload = retained,
                    .durable_only = eb.unconditional_puts,
                };
                eb.local_pp = pp;
                _ = self.shard_proposals_count.fetchAdd(1, .monotonic);
            }
        }

        self.queue_lock.lockUncancelable(self.io);
        if (!self.stopping.load(.acquire)) {
            for (encoded_buckets.items) |*eb| {
                if (eb.local_pp) |pp| {
                    if (self.pending_proposals.append(self.allocator, pp)) |_| {
                        enqueued_local += 1;
                    } else |_| {
                        pp.release(self.allocator); // queue ref never transferred
                        pp.release(self.allocator); // caller ref
                        eb.local_pp = null;
                    }
                }
            }
            if (enqueued_local != 0) self.queue_cond.broadcast(self.io);
        } else {
            for (encoded_buckets.items) |*eb| {
                if (eb.local_pp) |pp| {
                    pp.release(self.allocator);
                    pp.release(self.allocator);
                    eb.local_pp = null;
                }
            }
        }
        self.queue_lock.unlock(self.io);
    }

    // Pipelined 1-RTT parallel `.forward_write` fan-out for all remote shard
    // buckets in this page (0 extra threads; falls back cleanly to
    // `submitToShardLeader` on stale leader hint / failover / NotLeader).
    var started_remote: usize = 0;
    {
        var has_remote = false;
        for (encoded_buckets.items) |eb| {
            if (eb.local_pp == null) {
                has_remote = true;
                break;
            }
        }
        if (has_remote) {
            self.leader_lock.lockUncancelable(self.io);
            for (encoded_buckets.items) |*eb| {
                if (eb.local_pp != null) continue;
                if (self.getShardLeaderHintLocked(eb.sid)) |h| {
                    if (h != 0 and h != self.node_id) eb.remote_target = h;
                }
            }
            self.leader_lock.unlock(self.io);

            var req_w = codec.Writer{ .allocator = self.allocator };
            defer req_w.deinit();
            for (encoded_buckets.items) |*eb| {
                if (eb.local_pp != null or eb.remote_target == 0) continue;
                req_w.bytes.clearRetainingCapacity();
                req_w.int(u64, eb.sid) catch continue;
                req_w.blob(eb.buf.bytes()) catch continue;
                if (eb.unconditional_puts) req_w.int(u8, 1) catch continue;
                _ = self.forward_writes_count.fetchAdd(1, .monotonic);
                if (self.rpc.startCall(eb.remote_target, .forward_write, req_w.bytes.items)) |rh| {
                    eb.remote_handle = rh;
                    started_remote += 1;
                } else |_| {}
            }
        }
    }

    var schema_changed = false;
    var any_submitted = (enqueued_local != 0 or started_remote != 0);
    const wait_deadline = std.Io.Clock.awake.now(self.io).nanoseconds + @as(i96, @intCast(30 * std.time.ns_per_s));
    const remote_fast_deadline = std.Io.Clock.awake.now(self.io).nanoseconds + @as(i96, @intCast(3000 * std.time.ns_per_ms));
    for (encoded_buckets.items) |*eb| {
        if (eb.local_pp) |pp| {
            pp.lock.lockUncancelable(self.io);
            while (!pp.done) {
                const now_w = std.Io.Clock.awake.now(self.io).nanoseconds;
                if (now_w >= wait_deadline) {
                    pp.lock.unlock(self.io);
                    return error.DeadlineExceeded;
                }
                const rem: u64 = @intCast(wait_deadline - now_w);
                pp.cond.waitTimeout(self.io, &pp.lock, .{
                    .duration = .{ .raw = .fromNanoseconds(@intCast(rem)), .clock = .awake },
                }) catch |err| switch (err) {
                    error.Timeout => {
                        pp.lock.unlock(self.io);
                        return error.DeadlineExceeded;
                    },
                    else => {
                        pp.lock.unlock(self.io);
                        return err;
                    },
                };
            }
            const pp_err = pp.err;
            const pp_ts = pp.commit_ts;
            var hit_frozen = false;
            if (pp_err == null) {
                if (pp.durable_ack) {
                    applied_total += eb.item_count;
                    for (eb.orig_indices) |orig_idx| {
                        page_outcomes[orig_idx] = .{
                            .ordinal = ap.first + orig_idx,
                            .status = .applied,
                            .version = pp_ts,
                            .has_version = true,
                            .has_result = false,
                        };
                    }
                } else {
                    for (pp.outcomes.items, 0..) |oc, oc_i| {
                        if (oc.tag == .applied) applied_total += 1;
                        if (oc.tag == .rejected_schema) schema_changed = true;
                        if (oc.tag == .rejected_frozen) hit_frozen = true;
                        if (oc_i < eb.orig_indices.len) {
                            const orig_idx = eb.orig_indices[oc_i];
                            page_outcomes[orig_idx] = storedOutcomeFromShard(ap.first + orig_idx, eb.existences[oc_i], oc, pp_ts);
                        }
                    }
                }
            }
            pp.lock.unlock(self.io);
            if (hit_frozen) {
                // Never report pre-proposal `.not_accepted` once any bucket may have committed.
                return if (encoded_buckets.items.len > 1) error.ShardUnavailable else error.TopologyFrozen;
            }
            if (pp_err) |e| {
                if (e == error.NotLeader) {
                    outcomes.clearRetainingCapacity();
                    var fb_durable_ack = false;
                    const ts = self.submitToShardLeaderDurable(eb.sid, eb.buf, 30 * std.time.ns_per_s, eb.unconditional_puts, &outcomes, &fb_durable_ack, null, null) catch |serr| {
                        if (serr == error.UnknownShard or serr == error.ShardNotLocal or serr == error.TopologyFrozen) {
                            return if (encoded_buckets.items.len > 1) error.ShardUnavailable else error.TopologyFrozen;
                        }
                        if (serr == error.DiskFloodStage and encoded_buckets.items.len > 1) {
                            return error.NoSpaceLeft;
                        }
                        if (serr == error.ReverseBackpressure and encoded_buckets.items.len > 1) {
                            return error.ShardUnavailable;
                        }
                        return serr;
                    };
                    max_ts = @max(max_ts, ts);
                    if (fb_durable_ack and outcomes.items.len == 0) {
                        applied_total += eb.item_count;
                        for (eb.orig_indices) |orig_idx| {
                            page_outcomes[orig_idx] = .{
                                .ordinal = ap.first + orig_idx,
                                .status = .applied,
                                .version = ts,
                                .has_version = true,
                                .has_result = false,
                            };
                        }
                    } else {
                        for (outcomes.items, 0..) |oc, oc_i| {
                            if (oc.tag == .applied) applied_total += 1;
                            if (oc.tag == .rejected_schema) schema_changed = true;
                            if (oc.tag == .rejected_frozen) {
                                return if (encoded_buckets.items.len > 1) error.ShardUnavailable else error.TopologyFrozen;
                            }
                            if (oc_i < eb.orig_indices.len) {
                                const orig_idx = eb.orig_indices[oc_i];
                                page_outcomes[orig_idx] = storedOutcomeFromShard(ap.first + orig_idx, eb.existences[oc_i], oc, ts);
                            }
                        }
                    }
                } else if (e == error.TopologyFrozen and encoded_buckets.items.len > 1) {
                    return error.ShardUnavailable;
                } else if (e == error.DiskFloodStage and encoded_buckets.items.len > 1) {
                    return error.NoSpaceLeft;
                } else if (e == error.ReverseBackpressure and encoded_buckets.items.len > 1) {
                    return error.ShardUnavailable;
                } else return e;
            } else {
                max_ts = @max(max_ts, pp_ts);
            }
        } else {
            const had_prior_submit = any_submitted;
            any_submitted = true;
            outcomes.clearRetainingCapacity();
            var fast_ts: ?hlc.Timestamp = null;
            var remote_durable_ack = false;
            if (eb.remote_handle) |*rh| {
                const await_res = rh.awaitUntil(self.rpc, remote_fast_deadline);
                eb.remote_handle = null;
                if (await_res) |reply_bytes| {
                    defer self.allocator.free(reply_bytes);
                    var r = codec.Reader{ .bytes = reply_bytes };
                    const commit_ts = try r.int(u64);
                    const n_out = try r.count(8);
                    for (0..n_out) |_| {
                        const tag = std.enums.fromInt(shard_state.OutcomeTag, try r.int(u8)) orelse return error.CorruptReply;
                        const replayed = (try r.int(u8)) != 0;
                        const inc = (try r.take(16))[0..16].*;
                        const rev = (try r.take(32))[0..32].*;
                        const hts = try r.int(u64);
                        const sidx = try r.int(u64);
                        try outcomes.append(self.allocator, .{
                            .key = "",
                            .request_id = "",
                            .tag = tag,
                            .replayed = replayed,
                            .incarnation = inc,
                            .revision = rev,
                            .hlc_ts = hts,
                            .shard_index = sidx,
                            .body_ref = .{},
                        });
                    }
                    const ack_flag = if (r.at < r.bytes.len) (try r.int(u8)) != 0 else false;
                    try r.end();
                    remote_durable_ack = (eb.unconditional_puts and n_out == 0 and ack_flag);
                    _ = try self.raft_host.clock.observeCommitted(commit_ts);
                    if (eb.local_worker == null) {
                        try self.router.observeClosed(eb.sid, commit_ts);
                    }
                    fast_ts = commit_ts;
                } else |ferr| {
                    if (ferr == error.TopologyFrozen) {
                        return if (had_prior_submit or encoded_buckets.items.len > 1) error.ShardUnavailable else error.TopologyFrozen;
                    }
                    if (ferr == error.DiskFloodStage) {
                        return if (had_prior_submit or encoded_buckets.items.len > 1) error.NoSpaceLeft else error.DiskFloodStage;
                    }
                    if (ferr == error.ReverseBackpressure) {
                        return if (had_prior_submit or encoded_buckets.items.len > 1) error.ShardUnavailable else error.ReverseBackpressure;
                    }
                    if (ferr == error.NoSpaceLeft or ferr == error.ShardFenced) return ferr;
                    self.leader_lock.lockUncancelable(self.io);
                    self.clearShardLeaderHintIfLocked(eb.sid, eb.remote_target);
                    self.leader_lock.unlock(self.io);
                }
            }
            const ts = if (fast_ts) |fts| fts else self.submitToShardLeaderDurable(eb.sid, eb.buf, 30 * std.time.ns_per_s, eb.unconditional_puts, &outcomes, &remote_durable_ack, null, null) catch |serr| {
                if (serr == error.UnknownShard or serr == error.ShardNotLocal or serr == error.TopologyFrozen) {
                    return if (had_prior_submit or encoded_buckets.items.len > 1) error.ShardUnavailable else error.TopologyFrozen;
                }
                if (serr == error.DiskFloodStage and (had_prior_submit or encoded_buckets.items.len > 1)) {
                    return error.NoSpaceLeft;
                }
                if (serr == error.ReverseBackpressure and (had_prior_submit or encoded_buckets.items.len > 1)) {
                    return error.ShardUnavailable;
                }
                return serr;
            };
            max_ts = @max(max_ts, ts);
            if (remote_durable_ack and outcomes.items.len == 0) {
                applied_total += eb.item_count;
                for (eb.orig_indices) |orig_idx| {
                    page_outcomes[orig_idx] = .{
                        .ordinal = ap.first + orig_idx,
                        .status = .applied,
                        .version = ts,
                        .has_version = true,
                        .has_result = false,
                    };
                }
            } else {
                for (outcomes.items, 0..) |oc, oc_i| {
                    if (oc.tag == .applied) applied_total += 1;
                    if (oc.tag == .rejected_schema) schema_changed = true;
                    if (oc.tag == .rejected_frozen) {
                        return if (had_prior_submit or encoded_buckets.items.len > 1) error.ShardUnavailable else error.TopologyFrozen;
                    }
                    if (oc_i < eb.orig_indices.len) {
                        const orig_idx = eb.orig_indices[oc_i];
                        page_outcomes[orig_idx] = storedOutcomeFromShard(ap.first + orig_idx, eb.existences[oc_i], oc, ts);
                    }
                }
            }
        }
    }

    // 3. Update session receipt & chain digest in strict page order (supports pipelined window).
    var snap_after: IngestSessionState = undefined;
    var cancelled_snap: ?IngestSessionState = null;
    var replicate_failed = false;
    {
        self.ingest_lock.lockUncancelable(self.io);
        defer self.ingest_lock.unlock(self.io);
        var st = self.ingest_sessions.getPtr(ap.handle.id) orelse return error.UnknownIngestSession;
        if (schema_changed) {
            if (st.phase == .open) {
                st.phase = .failed;
                st.failure = .schema_changed;
                st.meta_replicating = true;
                st.outcomes_seq = nextSessionTouchSeqLocked(self);
                cancelled_snap = st.*;
                replicate_failed = true;
                self.ingest_cond.broadcast(self.io);
            } else if (st.phase == .failed) {
                cancelled_snap = st.*;
            } else {
                return error.InvalidIngestInput;
            }
        } else {
            const default_order_dl = std.Io.Clock.awake.now(self.io).nanoseconds + @as(i96, 30 * std.time.ns_per_s);
            const order_deadline: i96 = if (call.deadline > 0) @min(call.deadline, default_order_dl) else default_order_dl;
            while (ap.page > st.pages and st.phase == .open and !self.stopping.load(.acquire) and !cancelled.load(.acquire)) {
                const now_o = std.Io.Clock.awake.now(self.io).nanoseconds;
                if (now_o >= order_deadline) break;
                const rem_o: u64 = @min(@as(u64, @intCast(order_deadline - now_o)), 50 * std.time.ns_per_ms);
                self.ingest_cond.waitTimeout(self.io, &self.ingest_lock, .{
                    .duration = .{ .raw = .fromNanoseconds(@intCast(rem_o)), .clock = .awake },
                }) catch |err| if (err != error.Timeout) break;
                st = self.ingest_sessions.getPtr(ap.handle.id) orelse return error.UnknownIngestSession;
            }
            // Always refresh `st` after `waitTimeout` (which releases `ingest_lock`), even on
            // `catch break`, because a concurrent `begin_ingest` may have rehashed `ingest_sessions`.
            st = self.ingest_sessions.getPtr(ap.handle.id) orelse return error.UnknownIngestSession;
            if (st.phase == .failed) {
                cancelled_snap = st.*;
            } else if (st.phase != .open) {
                return error.InvalidIngestInput;
            } else if (ap.page > st.pages) {
                if (cancelled.load(.acquire)) return error.Cancelled;
                return if (self.stopping.load(.acquire)) error.NodeStopped else error.DeadlineExceeded;
            } else {
                if (ap.page == st.pages) {
                    if (ap.first != st.received) return error.InvalidPageSequence;
                    var ch = Sha256.init(.{});
                    ch.update(&st.chain);
                    var num_buf: [16]u8 = undefined;
                    std.mem.writeInt(u64, num_buf[0..8], ap.page, .little);
                    std.mem.writeInt(u64, num_buf[8..16], ap.first, .little);
                    ch.update(&num_buf);
                    const ph = page_hash.finalResult();
                    ch.update(&ph);
                    st.chain = ch.finalResult();
                    st.pages += 1;
                    st.received += ap.mutations.len;
                    st.terminal += ap.mutations.len;
                    st.succeeded += applied_total;
                    st.last_version = @max(st.last_version, max_ts);
                    for (encoded_buckets.items) |eb| st.recordTouchedShard(eb.sid);
                    evictOldResultRingsLocked(self, ap.handle.id);
                    st.outcomes.appendSlice(self.allocator, page_outcomes);
                    self.ingest_cond.broadcast(self.io);
                }
                snap_after = st.*;
            }
        }
    }
    if (cancelled_snap) |csnap| {
        if (replicate_failed) replicateTerminalAndPrune(self, csnap);
        return gw_output.Encoded.ingest(out_env, sessionToProgress(self, csnap, .cancelled), limits);
    }
    return encodeProgressWithOutcomes(self, out_env, aa, snap_after, .accepted, page_outcomes, snap_after.received, limits);
}

fn handleSealIngest(
    self: *ClusterNode,
    out_env: *envs.Environment,
    call: *const native_session.RequestContext,
    sl: @FieldType(wire.ingestion.Input, "seal"),
    limits: gw_output.Limits,
) !*gw_output.Encoded {
    if (!allowsIngestAny(call.principal)) return error.Forbidden;
    // 1. Validate local session first under `ingest_lock` (zero `raft_lock` on hot path,
    //    zero stale pre-snapshot TOCTOU, and never encode output while holding `ingest_lock`).
    //    Fall back to `MetaState` ONLY on local miss (`ZS-359`).
    var early_sealed_snap: ?IngestSessionState = null;
    var early_failed_snap: ?IngestSessionState = null;
    var local_missing = false;
    {
        self.ingest_lock.lockUncancelable(self.io);
        defer self.ingest_lock.unlock(self.io);
        if (self.ingest_sessions.getPtr(sl.handle.id)) |st_ptr| {
            if (!permitsIngestSessionOwner(st_ptr.*, call.principal, false)) return error.Forbidden;
            if (sl.handle.epoch != st_ptr.epoch) return error.InvalidIngestCursor;
            if (st_ptr.frozen_aborted) return error.ShardUnavailable;
            if (st_ptr.phase == .failed) {
                early_failed_snap = st_ptr.*;
            } else if (st_ptr.phase == .cancelled) {
                return error.InvalidIngestInput;
            } else if (sl.pages != st_ptr.pages or sl.items != st_ptr.received or !std.mem.eql(u8, &sl.digest, &st_ptr.chain)) {
                return error.InvalidIngestInput;
            } else if (st_ptr.phase == .sealed) {
                early_sealed_snap = st_ptr.*;
            }
        } else {
            local_missing = true;
        }
    }
    if (local_missing) {
        return sealFromMetaFallback(self, out_env, call, sl, limits);
    }
    if (early_failed_snap) |fs| {
        return gw_output.Encoded.ingest(out_env, sessionToProgress(self, fs, .cancelled), limits);
    }
    if (early_sealed_snap) |ss| {
        return gw_output.Encoded.ingest(out_env, sessionToProgress(self, ss, .accepted), limits);
    }

    // 2. Cluster-wide drain barrier before 0-edge `BRSHDREV` fences:
    //    drain local and reachable remote peers' async per-shard `apply_queue`,
    //    wake buffered `pending_local_revs`, drain `ReverseShipJob`s,
    //    and fail loudly if any reachable node reports a fenced shard
    //    (`error.RemoteRpcFailed`) while tolerating a down minority peer
    //    under RF=3 `f=1` fault tolerance (`docs/product/failures.md`).
    try drainLocalIngestPipeline(self);
    {
        var peer_ids: std.ArrayList(t.NodeId) = .empty;
        defer peer_ids.deinit(self.allocator);
        try cluster_control.collectAllPeerIds(self, &peer_ids);
        for (peer_ids.items) |pid| {
            if (self.rpc.call(pid, .shard_snapshot, "DRAIN", 30 * std.time.ns_per_s)) |reply| {
                self.allocator.free(reply);
            } else |err| {
                if (isLivePeerAppError(err)) return err;
            }
        }
    }
    // Commit a 0-edge non-bulk `BRSHDREV` fence across touched shards (+ their
    // reference target shards) in parallel (`ZS-445`), falling back to all placements
    // only if session touched-shard tracking overflowed or came from recovery.
    var snap_touched: [64]u64 = @splat(0);
    var snap_touched_n: usize = 0;
    var snap_touched_overflow = true;
    {
        self.ingest_lock.lockUncancelable(self.io);
        defer self.ingest_lock.unlock(self.io);
        if (self.ingest_sessions.getPtr(sl.handle.id)) |st_snap| {
            snap_touched = st_snap.touched_shards;
            snap_touched_n = st_snap.touched_shard_count;
            snap_touched_overflow = st_snap.touched_overflow or snap_touched_n == 0;
        }
    }
    var post_seal_ts: hlc.Timestamp = 0;
    var fence_attempt: usize = 0;
    while (fence_attempt < 2) : (fence_attempt += 1) {
        var fence_sids: std.ArrayList(u64) = .empty;
        defer fence_sids.deinit(self.allocator);
        var use_all = snap_touched_overflow;
        var touched_kinds: std.StringHashMapUnmanaged(void) = .empty;
        defer {
            var tkit = touched_kinds.keyIterator();
            while (tkit.next()) |kp| self.allocator.free(kp.*);
            touched_kinds.deinit(self.allocator);
        }
        if (!use_all) {
            self.raft_lock.lockUncancelable(self.io);
            defer self.raft_lock.unlock(self.io);
            for (snap_touched[0..snap_touched_n]) |tsid| {
                const pl = self.meta.placements.get(tsid) orelse {
                    // Touched shard was split/merged before seal; fence all placements.
                    use_all = true;
                    break;
                };
                if (!touched_kinds.contains(pl.kind)) {
                    const kd = try self.allocator.dupe(u8, pl.kind);
                    errdefer self.allocator.free(kd);
                    try touched_kinds.put(self.allocator, kd, {});
                }
            }
        }
        var ref_target_kinds: std.StringHashMapUnmanaged(void) = .empty;
        defer {
            var rkit = ref_target_kinds.keyIterator();
            while (rkit.next()) |kp| self.allocator.free(kp.*);
            ref_target_kinds.deinit(self.allocator);
        }
        if (!use_all) {
            var tkit = touched_kinds.keyIterator();
            while (tkit.next()) |kp| {
                const s = self.retainSchema(kp.*) catch {
                    use_all = true;
                    break;
                };
                defer s.release();
                for (s.relations) |ref| {
                    if (ref.target_kind) |tk| {
                        if (!ref_target_kinds.contains(tk)) {
                            const tkd = try self.allocator.dupe(u8, tk);
                            errdefer self.allocator.free(tkd);
                            try ref_target_kinds.put(self.allocator, tkd, {});
                        }
                    } else {
                        use_all = true;
                        break;
                    }
                }
                if (use_all) break;
            }
        }
        {
            self.raft_lock.lockUncancelable(self.io);
            defer self.raft_lock.unlock(self.io);
            if (!use_all) {
                for (snap_touched[0..snap_touched_n]) |tsid| {
                    const pl = self.meta.placements.get(tsid) orelse {
                        use_all = true;
                        break;
                    };
                    if (!touched_kinds.contains(pl.kind)) {
                        use_all = true;
                        break;
                    }
                    try fence_sids.append(self.allocator, tsid);
                }
                if (!use_all and ref_target_kinds.count() != 0) {
                    var pit = self.meta.placements.iterator();
                    while (pit.next()) |entry| {
                        const sid = entry.key_ptr.*;
                        if (!ref_target_kinds.contains(entry.value_ptr.kind)) continue;
                        var dup = false;
                        for (fence_sids.items) |es| if (es == sid) {
                            dup = true;
                            break;
                        };
                        if (!dup) try fence_sids.append(self.allocator, sid);
                    }
                }
            }
            if (use_all) {
                fence_sids.clearRetainingCapacity();
                try fence_sids.ensureTotalCapacity(self.allocator, self.meta.placements.count());
                var pid_it = self.meta.placements.keyIterator();
                while (pid_it.next()) |sid_ptr| {
                    fence_sids.appendAssumeCapacity(sid_ptr.*);
                }
            }
        }
        const fence_res = commitParallelSealFences(self, fence_sids.items);
        if (fence_res) |fts| {
            post_seal_ts = @max(post_seal_ts, fts);
            break;
        } else |err| switch (err) {
            error.UnknownShard, error.ShardNotLocal, error.TopologyFrozen => {
                if (fence_attempt == 0) {
                    cluster_control.syncMetaFromLeader(self);
                    continue;
                }
                return err;
            },
            else => return err,
        }
    }
    self.disk_guard.noteActivity();
    try self.checkAllShardsHealthy();

    self.ingest_lock.lockUncancelable(self.io);
    const st_ptr = self.ingest_sessions.getPtr(sl.handle.id) orelse {
        self.ingest_lock.unlock(self.io);
        return sealFromMetaFallback(self, out_env, call, sl, limits);
    };
    if (st_ptr.frozen_aborted) {
        self.ingest_lock.unlock(self.io);
        return error.ShardUnavailable;
    }
    if (st_ptr.phase == .failed) {
        st_ptr.meta_replicating = true;
        const fail_snap = st_ptr.*;
        self.ingest_lock.unlock(self.io);
        try replicateTerminalAndPruneStrict(self, fail_snap);
        return gw_output.Encoded.ingest(out_env, sessionToProgress(self, fail_snap, .cancelled), limits);
    }
    if (st_ptr.phase == .cancelled) {
        self.ingest_lock.unlock(self.io);
        return error.InvalidIngestInput;
    }
    if (sl.pages != st_ptr.pages or sl.items != st_ptr.received or !std.mem.eql(u8, &sl.digest, &st_ptr.chain)) {
        self.ingest_lock.unlock(self.io);
        return error.InvalidIngestInput;
    }
    if (st_ptr.phase == .sealed) {
        const sealed_snap = st_ptr.*;
        self.ingest_lock.unlock(self.io);
        if (sealed_snap.meta_replicating) {
            try replicateTerminalAndPruneStrict(self, sealed_snap);
        }
        return gw_output.Encoded.ingest(out_env, sessionToProgress(self, sealed_snap, .accepted), limits);
    }
    st_ptr.last_version = @max(st_ptr.last_version, post_seal_ts);
    st_ptr.phase = .sealed;
    st_ptr.meta_replicating = true;
    st_ptr.outcomes_seq = nextSessionTouchSeqLocked(self);
    const snap = st_ptr.*;
    self.ingest_cond.broadcast(self.io);
    self.ingest_lock.unlock(self.io);

    try replicateTerminalAndPruneStrict(self, snap);
    return gw_output.Encoded.ingest(out_env, sessionToProgress(self, snap, .accepted), limits);
}

fn handleGetIngest(
    self: *ClusterNode,
    out_env: *envs.Environment,
    aa: std.mem.Allocator,
    call: *const native_session.RequestContext,
    cancelled: *const std.atomic.Value(bool),
    g: @FieldType(wire.ingestion.Input, "get"),
    limits: gw_output.Limits,
) !*gw_output.Encoded {
    if (!allowsIngestAny(call.principal) and !call.principal.allows(.admin, null)) return error.Forbidden;
    const wait_dl: i96 = if (call.deadline > 0)
        call.deadline
    else
        std.Io.Clock.awake.now(self.io).nanoseconds + @as(i96, 30 * std.time.ns_per_s);

    var local_snap: ?IngestSessionState = null;
    var local_outcomes: []StoredOutcome = &.{};
    {
        self.ingest_lock.lockUncancelable(self.io);
        defer self.ingest_lock.unlock(self.io);
        if (self.ingest_sessions.getPtr(g.id)) |st0| {
            if (!permitsIngestSessionOwner(st0.*, call.principal, true)) return error.Forbidden;
            if (g.wait_for_terminal) |want| {
                var st = st0;
                while (st.phase == .open and st.terminal < want and !self.stopping.load(.acquire) and !cancelled.load(.acquire)) {
                    const now_ns = std.Io.Clock.awake.now(self.io).nanoseconds;
                    if (now_ns >= wait_dl) break;
                    const rem: u64 = @min(@as(u64, @intCast(wait_dl - now_ns)), 50 * std.time.ns_per_ms);
                    self.ingest_cond.waitTimeout(self.io, &self.ingest_lock, .{
                        .duration = .{ .raw = .fromNanoseconds(@intCast(rem)), .clock = .awake },
                    }) catch |err| if (err != error.Timeout) break;
                    st = self.ingest_sessions.getPtr(g.id) orelse break;
                }
                if (cancelled.load(.acquire)) return error.Cancelled;
            }
            if (self.ingest_sessions.getPtr(g.id)) |st_final| {
                local_outcomes = try st_final.outcomes.copyRange(aa, g.from, null);
                local_snap = st_final.*;
            }
        }
    }
    if (local_snap) |snap| {
        return encodeProgressWithOutcomes(self, out_env, aa, snap, .accepted, local_outcomes, g.from, limits);
    }
    if (lookupMetaIngestSession(self, g.id, true)) |ms| {
        const st_meta = metaToIngestState(ms);
        if (!permitsIngestSessionOwner(st_meta, call.principal, true)) return error.Forbidden;
        return encodeProgressWithOutcomes(self, out_env, aa, st_meta, .accepted, &.{}, g.from, limits);
    }
    return error.IngestNotFound;
}

fn handleCancelIngest(
    self: *ClusterNode,
    out_env: *envs.Environment,
    call: *const native_session.RequestContext,
    cn: @FieldType(wire.ingestion.Input, "cancel"),
    limits: gw_output.Limits,
) !*gw_output.Encoded {
    if (!allowsIngestAny(call.principal) and !call.principal.allows(.admin, null)) return error.Forbidden;
    // Check local `ingest_sessions` FIRST under `ingest_lock` (zero `raft_lock` on hot path,
    // zero stale pre-snapshot TOCTOU). Consult `MetaState` ONLY on local miss (`ZS-359`).
    self.ingest_lock.lockUncancelable(self.io);
    const maybe_ptr = self.ingest_sessions.getPtr(cn.id);
    if (maybe_ptr == null) {
        self.ingest_lock.unlock(self.io);
        const ms = lookupMetaIngestSession(self, cn.id, true) orelse return error.UnknownIngestSession;
        const meta_st = metaToIngestState(ms);
        if (!permitsIngestSessionOwner(meta_st, call.principal, true)) return error.Forbidden;
        if (cn.epoch != meta_st.epoch) return error.InvalidIngestCursor;
        if (meta_st.phase == .sealed) {
            return gw_output.Encoded.ingest(out_env, sessionToProgress(self, meta_st, .sealed), limits);
        }
        if (meta_st.phase == .cancelled) {
            return gw_output.Encoded.ingest(out_env, sessionToProgress(self, meta_st, .accepted), limits);
        }
        var aborted_st = meta_st;
        aborted_st.phase = .cancelled;
        try replicateIngestMeta(self, aborted_st);
        // Re-read authoritative `MetaState` after replication so if a concurrent `seal`
        // won `.committed` in Meta-Raft first, we preserve `.sealed` immutability.
        if (lookupMetaIngestSession(self, cn.id, true)) |after_ms| {
            const after_st = metaToIngestState(after_ms);
            if (after_st.phase == .sealed) {
                return gw_output.Encoded.ingest(out_env, sessionToProgress(self, after_st, .sealed), limits);
            }
        }
        return gw_output.Encoded.ingest(out_env, sessionToProgress(self, aborted_st, .accepted), limits);
    }
    const st_ptr = maybe_ptr.?;
    if (!permitsIngestSessionOwner(st_ptr.*, call.principal, true)) {
        self.ingest_lock.unlock(self.io);
        return error.Forbidden;
    }
    if (cn.epoch != st_ptr.epoch) {
        self.ingest_lock.unlock(self.io);
        return error.InvalidIngestCursor;
    }
    // Terminal phases (`.sealed`, `.failed`, `.cancelled`) are immutable (`ZS-370`):
    // delayed or retried `cancel_ingest` MUST NEVER overwrite a sealed or failed session!
    if (st_ptr.phase != .open) {
        const terminal_snap = st_ptr.*;
        self.ingest_lock.unlock(self.io);
        if (terminal_snap.meta_replicating) {
            try replicateTerminalAndPruneStrict(self, terminal_snap);
        }
        const dec: wire.ingestion.Decision = switch (terminal_snap.phase) {
            .sealed => .sealed,
            .failed => .cancelled,
            .cancelled => .accepted,
            .open => unreachable,
        };
        return gw_output.Encoded.ingest(out_env, sessionToProgress(self, terminal_snap, dec), limits);
    }
    st_ptr.phase = .cancelled;
    st_ptr.meta_replicating = true;
    st_ptr.outcomes_seq = nextSessionTouchSeqLocked(self);
    const snap = st_ptr.*;
    var any_open = false;
    var sit = self.ingest_sessions.valueIterator();
    while (sit.next()) |other| {
        if (other.phase == .open) {
            any_open = true;
            break;
        }
    }
    self.ingest_cond.broadcast(self.io);
    self.ingest_lock.unlock(self.io);

    if (!any_open) flushLocalShardsBulkBestEffort(self);
    try replicateTerminalAndPruneStrict(self, snap);
    return gw_output.Encoded.ingest(out_env, sessionToProgress(self, snap, .accepted), limits);
}
