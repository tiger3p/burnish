//! Data Lifecycle Coordinator (`delete_by_query`, `update_by_query`), Background
//! Leader TTL Reaper, and Online At-Rest Keyring Rotation (`ZS-297`).
//!
//! Architectural Invariants (`AGENTS.md §1, §3, §4, §5`):
//! - **Pure Product Coordination (`0` edits in `src/core/`)**:
//!   Snapshot match collection reuses `hlc_query.executeSearch` at a single fixed
//!   HLC `snapshot_hlc`, resolves exact per-entity `snap_revision`s during Phase 0
//!   (`.scanning`), and releases all `*Generation` pins BEFORE entering Phase 1
//!   (`.mutating`) so throttled `requests_per_second` execution never causes
//!   `StaleSnapshot` or pins old segments/body parts.
//! - **Per-Entity CAS Isolation & Idempotent Failover**:
//!   Every `delete_by_query` / `update_by_query` item executes through `Shard-Raft`
//!   with `existence = .present`, `expected_revision = snap_revision`, and a
//!   deterministic `(task_id, item_ordinal)` `request_id` so concurrent client
//!   mutations are protected by CAS (`conflicts = .proceed | .abort`) while
//!   Shard-Raft leader failovers replay idempotently with zero false conflicts.
//! - **Condition-Driven Leader TTL Reaper (Zero `sleep`)**:
//!   Only Shard-Raft leaders propose compact `is_ttl_reap = true` `.delete` batches
//!   guarded by `expected_revision`, woken via `shutdown_cond.waitTimeout`,
//!   permitted during `DiskGuard` `flood_stage`, and triggering rate-limited
//!   background checkpoints to reclaim physical Core segments, `.brb` parts, and WAL.
const std = @import("std");
const waitTimeoutNs = @import("node_components.zig").waitTimeoutNs;
const A = std.mem.Allocator;
const envs = @import("../../runtime/environment.zig");
const t = @import("../consensus/types.zig");
const hlc = @import("../journal/hlc.zig");
const codec = @import("../codec.zig");
const raft_host = @import("../host/raft_host.zig");
const meta_state = @import("meta_state.zig");
const shard_state = @import("../shard/shard_state.zig");
const shard_codec = @import("shard_codec.zig");
const ShardWorker = @import("shard_worker.zig").ShardWorker;
const Generation = @import("../read/generation.zig").Generation;
const source_schema = @import("../source/schema.zig");
const input_digest = @import("../source/input_digest.zig");
const ids = @import("../source/identity.zig");
const predicate = @import("../query/predicate.zig");
const analyzed = @import("../query/analyzed.zig");
const relation_expand = @import("../query/relation_expand.zig");
const value_plan = @import("../query/value_plan.zig");
const hlc_query_types = @import("hlc_query_types.zig");
const hlc_query = @import("hlc_query.zig");
const cluster_query_rpc = @import("cluster_query_rpc.zig");
const cluster_control = @import("cluster_control.zig");
const cluster_rebalance = @import("cluster_rebalance.zig");
const reverse_coordinator = @import("reverse_coordinator.zig");
const at_rest_cipher = @import("../storage/at_rest_cipher.zig");
const execution = @import("wimble_kernel").runtime.execution;
const wire = @import("../../protocol/client/root.zig");
const logical = @import("../../protocol/search/query.zig");
const rels = @import("../../protocol/search/relations.zig");
const search_values = @import("../../protocol/search/values.zig");
const native_session = @import("../gateway/native_session.zig");
const gw_output = @import("../gateway/output.zig");
const meta_task = @import("meta_task.zig");
const ClusterNode = @import("cluster_node.zig").ClusterNode;

pub const max_active_by_query_tasks: usize = 8;
pub const max_by_query_docs: u64 = 1_000_000;
const by_query_scan_page_limit: u64 = 8_192;
const by_query_scan_lease_ns: u64 = 30 * std.time.ns_per_s;
const ttl_reap_batch_limit: usize = 256;
const ttl_ckpt_cooldown_ns: i96 = 500 * std.time.ns_per_ms;
const remote_rev_chunk_keys: usize = 2048;
const progress_commit_interval_ns: i96 = 250 * std.time.ns_per_ms;

fn principalAllowsTaskKinds(
    principal: @import("../gateway/configuration.zig").Principal,
    need_write: bool,
    kinds: []const []const u8,
) bool {
    const KA = wire.iam.KindActions;
    const CP = wire.iam.ClusterPerms;
    if (need_write) {
        if (!principal.allowsAnyDataAction(KA.by_query)) return false;
        if (kinds.len == 0) {
            return if (principal.kind_rules != null) principal.allowsData(KA.by_query, "*") else (principal.kinds == null);
        }
        for (kinds) |k| {
            if (!principal.allowsData(KA.by_query, k)) return false;
        }
        return true;
    }
    if (principal.allowsCluster(CP.cluster_monitor)) return true;
    if (!principal.allowsAnyDataAction(KA.read) and !principal.allowsAnyDataAction(KA.by_query)) return false;
    if (kinds.len == 0) {
        return if (principal.kind_rules != null)
            (principal.allowsData(KA.read, "*") or principal.allowsData(KA.by_query, "*"))
        else
            (principal.kinds == null);
    }
    for (kinds) |k| {
        if (!principal.allowsData(KA.read, k) and !principal.allowsData(KA.by_query, k)) return false;
    }
    return true;
}

fn byQueryTaskToWire(
    domain: [16]u8,
    rec: meta_state.ByQueryTaskRecord,
    override_decision: ?wire.lifecycle.ByQueryDecision,
) wire.lifecycle.ByQueryResult {
    return .{
        .id = rec.id,
        .op = std.enums.fromInt(wire.lifecycle.ByQueryOp, rec.op_kind) orelse .delete_by_query,
        .decision = override_decision orelse (std.enums.fromInt(wire.lifecycle.ByQueryDecision, rec.decision) orelse .accepted),
        .phase = std.enums.fromInt(wire.lifecycle.ByQueryPhase, rec.phase) orelse .scanning,
        .conflicts_policy = std.enums.fromInt(wire.lifecycle.ConflictsPolicy, rec.conflicts_policy) orelse .proceed,
        .cancel_requested = rec.cancel_requested,
        .snapshot_hlc = rec.snapshot_hlc,
        .version = if (rec.last_write_version != 0) .{ .domain = domain, .sequence = rec.last_write_version } else null,
        .matched = rec.matched,
        .succeeded = rec.succeeded,
        .version_conflicts = rec.version_conflicts,
        .batches = rec.batches,
        .started = rec.started,
        .completed = rec.completed,
        .message = rec.message,
    };
}

pub fn isLifecyclePeerRpc(payload: []const u8) bool {
    if (payload.len < 4) return false;
    const tag = payload[0..4];
    return std.mem.eql(u8, tag, "KRSY") or std.mem.eql(u8, tag, "BYQC");
}

pub fn handlePeerLifecycleRpc(self: *ClusterNode, a: A, payload: []const u8) ![]u8 {
    if (payload.len == 4 and std.mem.eql(u8, payload[0..4], "KRSY")) {
        _ = cluster_control.syncMetaFromLeader(self);
        try self.syncLocalKeyringFromMeta();
        cluster_control.saveMetaCheckpointBestEffort(self);
        return a.dupe(u8, "OK");
    }
    if (payload.len == 20 and std.mem.eql(u8, payload[0..4], "BYQC")) {
        const tid = payload[4..20].*;
        notifyLocalByQueryCancel(self, tid);
        return a.dupe(u8, "OK");
    }
    return error.InvalidInput;
}

fn registerActiveByQueryTask(
    self: *ClusterNode,
    task_id: [16]u8,
    coord_token: [16]u8,
    cancel_flag: *std.atomic.Value(bool),
) !bool {
    return self.tasks.registerByQuery(self.allocator, self.io, task_id, coord_token, cancel_flag);
}

fn unregisterActiveByQueryTask(self: *ClusterNode, task_id: [16]u8, coord_token: [16]u8) void {
    self.tasks.unregisterByQuery(self.io, task_id, coord_token);
}

fn notifyLocalByQueryCancel(self: *ClusterNode, task_id: [16]u8) void {
    if (self.tasks.cancelLocalByQuery(self.io, task_id)) {
        self.notifyByQueryWaiters();
    }
}

fn commitByQueryTask(self: *ClusterNode, rec: meta_state.ByQueryTaskRecord) !void {
    try meta_task.commit(self, .{ .put_by_query_task = rec }, 10 * std.time.ns_per_s);
    self.notifyByQueryWaiters();
}

fn nextMetaCompletionIndex(self: *ClusterNode, started: u64) u64 {
    return meta_task.nextCompletionIndex(self, started);
}

/// Reconcile orphaned non-terminal `ByQueryTaskRecord`s whose coordinator node
/// rebooted, evicted, or confirmed `.gone` (`"LLIV"` == `.gone`). Transient
/// `.unreachable_peer` timeouts NEVER kill an active coordinator on a live member (`[C-2]`).
pub fn reconcileOrphanedByQueryTasks(self: *ClusterNode) void {
    const Candidate = struct {
        rec: meta_state.ByQueryTaskRecord,
        member_active: bool,
    };
    var active: std.ArrayList(Candidate) = .empty;
    defer active.deinit(self.allocator);

    var cur_idx: u64 = 1;
    var any_oom = false;
    {
        self.raft_lock.lockUncancelable(self.io);
        defer self.raft_lock.unlock(self.io);
        cur_idx = @max(self.meta.applied_index + 1, 1);
        var it = self.meta.by_query_tasks.valueIterator();
        while (it.next()) |tr| {
            if (!tr.isTerminal()) {
                var copy = tr.*;
                copy.kinds = &.{};
                copy.message = "";
                const active_member = cluster_control.isActiveClusterMemberLocked(self, tr.owner_node);
                active.append(self.allocator, .{ .rec = copy, .member_active = active_member }) catch {
                    any_oom = true;
                };
            }
        }
    }
    if (any_oom) self.install.meta_reconcile_needed.store(true, .release);
    if (active.items.len == 0) return;

    for (active.items) |cand| {
        const tr = cand.rec;
        if (!meta_task.isCoordinatorOrphaned(self, tr.owner_node, tr.id, tr.owner_boot, cand.member_active)) continue;
        var failed = tr;
        failed.phase = @intFromEnum(wire.lifecycle.ByQueryPhase.failed);
        failed.completed = @max(cur_idx, failed.started);
        failed.message = "coordinator_lost";
        commitByQueryTask(self, failed) catch |err| {
            std.log.warn("ClusterNode orphan by-query reconcile commit failed (will retry): {s}", .{@errorName(err)});
            self.install.meta_reconcile_needed.store(true, .release);
        };
    }
}

/// Retry committing a terminal by-query task record to Meta-Raft with bounded
/// backoff while the coordinator still holds liveness (`LLIV`) so transient
/// leader elections do not overwrite completed/cancelled results with `coordinator_lost`.
fn commitTerminalByQueryTask(node: *ClusterNode, rec: meta_state.ByQueryTaskRecord) void {
    var backoff_ms: u64 = 50;
    const deadline = std.Io.Clock.awake.now(node.io).nanoseconds + @as(i96, 15 * std.time.ns_per_s);
    while (!node.stopping.load(.acquire)) {
        if (commitByQueryTask(node, rec)) |_| {
            return;
        } else |err| {
            if (err == error.NodeStopped) return;
            const now = std.Io.Clock.awake.now(node.io).nanoseconds;
            if (now >= deadline) {
                std.log.err("ClusterNode by-query terminal commit failed after retries phase={d} err={s}", .{ rec.phase, @errorName(err) });
                node.install.meta_reconcile_needed.store(true, .release);
                return;
            }
            const wait_ns: i64 = @intCast(@min(backoff_ms * std.time.ns_per_ms, @as(u64, @intCast(deadline - now))));
            node.shutdown_lock.lockUncancelable(node.io);
            if (!node.stopping.load(.acquire)) {
                waitTimeoutNs(&node.shutdown_cond, node.io, &node.shutdown_lock, wait_ns);
            }
            node.shutdown_lock.unlock(node.io);
            backoff_ms = @min(backoff_ms * 2, 1000);
        }
    }
}

// ============================================================================
// Background Leader TTL Reaper (`ZS-297`)
// ============================================================================

pub fn maybeScheduleTtlCheckpoint(self: *ClusterNode, force: bool) void {
    const now_ns = std.Io.Clock.awake.now(self.io).nanoseconds;
    if (!force) {
        const prev: i96 = @intCast(self.ttl.last_ckpt_ms.load(.acquire));
        const now_ms: i96 = @divTrunc(now_ns, std.time.ns_per_ms);
        if (now_ms - prev < @divTrunc(ttl_ckpt_cooldown_ns, std.time.ns_per_ms)) return;
        self.ttl.last_ckpt_ms.store(@intCast(@max(now_ms, 0)), .release);
    } else {
        const now_ms: i96 = @divTrunc(now_ns, std.time.ns_per_ms);
        self.ttl.last_ckpt_ms.store(@intCast(@max(now_ms, 0)), .release);
    }
    self.scheduleBackgroundCheckpoint();
}

pub const ReapPassResult = struct {
    reaped: usize,
    hit_batch_cap: bool,
    drained_shard: bool,
    earliest_exp_ms: u64,
};

/// Reap up to `ttl_reap_batch_limit` expired entities per locally-led shard via
/// `Shard-Raft` CAS `.delete` (`is_ttl_reap = true`, allowed during `flood_stage`),
/// popping candidates in `O(B log N)` from `ShardState.ttl_heap` and returning the
/// exact earliest remaining deadline across local leader shards (`maxInt(u64)` if none).
pub fn reapExpiredLocalShardsOnce(self: *ClusterNode) ReapPassResult {
    if (self.stopping.load(.acquire) or self.draining.load(.acquire)) {
        return .{ .reaped = 0, .hit_batch_cap = false, .drained_shard = false, .earliest_exp_ms = std.math.maxInt(u64) };
    }
    const now_hlc = self.raft_host.clock.now() catch {
        return .{ .reaped = 0, .hit_batch_cap = false, .drained_shard = false, .earliest_exp_ms = 0 };
    };
    const now_ms = hlc.physicalMs(now_hlc);

    var leader_shards: std.ArrayList(struct { sid: u64, w: *ShardWorker }) = .empty;
    defer {
        for (leader_shards.items) |entry| self.releaseShardWorker(entry.w);
        leader_shards.deinit(self.allocator);
    }
    var leader_oom = false;
    {
        self.raft_lock.lockUncancelable(self.io);
        defer self.raft_lock.unlock(self.io);
        var sit = self.local_shards.iterator();
        while (sit.next()) |kv| {
            const sid = kv.key_ptr.*;
            const w = kv.value_ptr.*;
            if (w.hasApplyFailure() or !self.isLiveLocalShardLocked(sid, w)) continue;
            if (self.raft_host.isLeader(raft_host.shardGroup(sid))) {
                const rw = w.retain();
                leader_shards.append(self.allocator, .{ .sid = sid, .w = rw }) catch {
                    self.releaseShardWorkerDeferred(rw);
                    leader_oom = true;
                    break;
                };
            }
        }
    }
    if (leader_shards.items.len == 0) {
        return .{
            .reaped = 0,
            .hit_batch_cap = false,
            .drained_shard = false,
            .earliest_exp_ms = if (leader_oom) now_ms +| 100 else std.math.maxInt(u64),
        };
    }

    var total_reaped: usize = 0;
    var hit_cap = false;
    var drained_any = false;
    var any_has_refs = false;
    var earliest_exp_ms: u64 = std.math.maxInt(u64);

    for (leader_shards.items) |entry| {
        if (self.stopping.load(.acquire) or self.draining.load(.acquire)) break;
        if (entry.w.isTopologyFenced()) {
            if (entry.w.minExpiresAtMs() < std.math.maxInt(u64)) {
                earliest_exp_ms = @min(earliest_exp_ms, now_ms +| 200);
            }
            continue;
        }

        var cands: std.ArrayList(shard_state.ShardState.ExpiredCandidate) = .empty;
        defer {
            for (cands.items) |c| self.allocator.free(c.key);
            cands.deinit(self.allocator);
        }

        var skip_shard = false;
        {
            entry.w.lock.lockUncancelable(self.io);
            defer entry.w.lock.unlock(self.io);
            if (entry.w.lock_apply_failed != null or entry.w.engine.state.topology_frozen) {
                if (entry.w.engine.state.minExpiresAtMs() < std.math.maxInt(u64)) {
                    earliest_exp_ms = @min(earliest_exp_ms, now_ms +| 200);
                }
                skip_shard = true;
            } else {
                const s_min = entry.w.engine.state.minExpiresAtMs();
                entry.w.min_expires_at_ms_atomic.store(s_min, .release);
                if (s_min > now_ms) {
                    earliest_exp_ms = @min(earliest_exp_ms, s_min);
                    skip_shard = true;
                } else {
                    const more = entry.w.engine.state.collectExpiredCandidates(
                        self.allocator,
                        now_ms,
                        ttl_reap_batch_limit,
                        &cands,
                    ) catch blk_more: {
                        earliest_exp_ms = @min(earliest_exp_ms, now_ms +| 100);
                        skip_shard = true;
                        break :blk_more false;
                    };
                    if (more) hit_cap = true;
                }
            }
        }
        if (skip_shard) continue;
        if (cands.items.len == 0) {
            entry.w.lock.lockUncancelable(self.io);
            const s_min = entry.w.engine.state.minExpiresAtMs();
            entry.w.min_expires_at_ms_atomic.store(s_min, .release);
            entry.w.lock.unlock(self.io);
            earliest_exp_ms = @min(earliest_exp_ms, s_min);
            continue;
        }
        if (cands.items.len >= ttl_reap_batch_limit) hit_cap = true;

        var items = self.allocator.alloc(shard_state.MutationItem, cands.items.len) catch {
            earliest_exp_ms = @min(earliest_exp_ms, now_ms +| 100);
            continue;
        };
        defer self.allocator.free(items);
        for (cands.items, 0..) |c, idx| {
            var h = std.crypto.hash.sha2.Sha256.init(.{});
            h.update("zs-ttl-reap-v1");
            h.update(c.key);
            h.update(&c.revision);
            items[idx] = .{
                .op = .delete,
                .key = c.key,
                .request_id = "",
                .request_digest = h.finalResult(),
                .existence = .present,
                .expected_revision = c.revision,
                .is_ttl_reap = true,
            };
        }

        const buf = shard_state.encodeBatch(self.allocator, entry.sid, items) catch {
            earliest_exp_ms = @min(earliest_exp_ms, now_ms +| 100);
            continue;
        };
        defer buf.release();
        var outcomes: std.ArrayList(shard_state.ItemOutcome) = .empty;
        defer outcomes.deinit(self.allocator);
        if (self.proposeLocalAndWait(raft_host.shardGroup(entry.sid), entry.sid, buf, 5 * std.time.ns_per_s, &outcomes)) |_| {
            var shard_applied: usize = 0;
            for (outcomes.items) |oc| {
                if (oc.tag == .applied) shard_applied += 1;
            }
            if (shard_applied != 0) {
                total_reaped += shard_applied;
                _ = self.ttl.reaped_docs_total.fetchAdd(shard_applied, .monotonic);
                if (entry.w.hasReferences()) any_has_refs = true;
            }
            entry.w.lock.lockUncancelable(self.io);
            const next_min = entry.w.engine.state.minExpiresAtMs();
            const rem_live = entry.w.engine.state.live_count;
            entry.w.min_expires_at_ms_atomic.store(next_min, .release);
            entry.w.lock.unlock(self.io);
            earliest_exp_ms = @min(earliest_exp_ms, next_min);
            if (shard_applied != 0 and (next_min > now_ms or rem_live == 0)) drained_any = true;
        } else |_| {
            earliest_exp_ms = @min(earliest_exp_ms, now_ms +| 100);
        }
    }

    if (any_has_refs and !self.stopping.load(.acquire)) {
        reverse_coordinator.waitRemoteDrain(self);
    }
    return .{
        .reaped = total_reaped,
        .hit_batch_cap = hit_cap,
        .drained_shard = drained_any,
        .earliest_exp_ms = earliest_exp_ms,
    };
}

fn currentLocalLeaderMinExpiresAtMs(self: *ClusterNode) u64 {
    var best: u64 = std.math.maxInt(u64);
    self.raft_lock.lockUncancelable(self.io);
    defer self.raft_lock.unlock(self.io);
    var sit = self.local_shards.iterator();
    while (sit.next()) |kv| {
        const w = kv.value_ptr.*;
        if (self.isLiveLocalShardLocked(kv.key_ptr.*, w) and w.isLeader() and !w.hasApplyFailure()) {
            best = @min(best, w.minExpiresAtMs());
        }
    }
    return best;
}

pub fn ttlReaperMain(self: *ClusterNode) void {
    while (!self.stopping.load(.acquire)) {
        self.ttl.wakeup_requested.store(false, .release);
        const res = reapExpiredLocalShardsOnce(self);
        if (res.reaped != 0) {
            const under_pressure = self.disk_guard.stage() != .ok;
            if (res.drained_shard or under_pressure) {
                maybeScheduleTtlCheckpoint(self, under_pressure);
            }
            if (res.hit_batch_cap) continue;
        }

        // Publish `next_wake_ms` BEFORE re-checking `wakeup_requested` and
        // local shard deadlines so concurrent TTL commits / step-ups never miss a wakeup.
        self.ttl.next_wake_ms.store(res.earliest_exp_ms, .seq_cst);
        if (self.ttl.wakeup_requested.swap(false, .acq_rel)) continue;
        const rechecked_min = currentLocalLeaderMinExpiresAtMs(self);
        const target_ms = @min(res.earliest_exp_ms, rechecked_min);
        if (target_ms != res.earliest_exp_ms) {
            self.ttl.next_wake_ms.store(target_ms, .seq_cst);
        }

        if (target_ms == std.math.maxInt(u64)) {
            // Zero TTL deadlines across all local leader shards -> sleep indefinitely with 0 wakeups!
            self.shutdown_lock.lockUncancelable(self.io);
            if (!self.stopping.load(.acquire) and !self.ttl.wakeup_requested.load(.acquire)) {
                self.shutdown_cond.waitUncancelable(self.io, &self.shutdown_lock);
            }
            self.shutdown_lock.unlock(self.io);
            continue;
        }

        const now_ms: u64 = if (self.raft_host.clock.now()) |ts| hlc.physicalMs(ts) else |_| 0;
        const wait_ms: u64 = if (target_ms > now_ms)
            @min(target_ms - now_ms, 60_000)
        else
            10;
        const wait_ns: u64 = wait_ms * std.time.ns_per_ms;

        self.shutdown_lock.lockUncancelable(self.io);
        if (!self.stopping.load(.acquire) and !self.ttl.wakeup_requested.load(.acquire)) {
            waitTimeoutNs(&self.shutdown_cond, self.io, &self.shutdown_lock, wait_ns);
        }
        self.shutdown_lock.unlock(self.io);
    }
}

// ============================================================================
// Async `delete_by_query` / `update_by_query` Coordinator & Key Rotation (`ZS-297`)
// ============================================================================

const PreparedKindPatch = struct {
    kind: []u8,
    schema_fingerprint: [32]u8,
    patch_bytes: []u8,
    ref_count: u32,
    ttl_mode: shard_state.TtlMode,
    ttl_value_ms: u64,

    fn deinit(self: *PreparedKindPatch, a: A) void {
        a.free(self.kind);
        a.free(self.patch_bytes);
        self.* = undefined;
    }
};

fn prepareKindPatch(
    self: *ClusterNode,
    a: A,
    kind: []const u8,
    raw_patch_body: []const u8,
) !PreparedKindPatch {
    const schema = try self.retainSchema(kind);
    defer schema.release();

    const body_obj = try input_digest.PreparedBody.create(a, raw_patch_body);
    defer body_obj.destroy();

    const header = input_digest.Header{
        .domain = self.domain,
        .operation = .patch,
        .key = .{ .kind = schema.kind, .key = "__by_query_probe__" },
        .existence = .present,
        .incarnation = null,
        .revision = null,
        .schema_constraint = null,
    };
    var prep = try schema.prepare(a, header, body_obj, true, self.plan.max_input_bytes);
    defer prep.deinit();

    const pat = switch (prep.change) {
        .patch => |p| p,
        else => return error.InvalidMutationBody,
    };
    var ttl_mode: shard_state.TtlMode = .inherit;
    var ttl_value_ms: u64 = 0;
    switch (pat.ttl) {
        .inherit => ttl_mode = .inherit,
        .never => ttl_mode = .never,
        .expires_at_ms => |t_ms| {
            ttl_mode = .expires_at_ms;
            ttl_value_ms = t_ms;
        },
        .ttl_ms => |d_ms| {
            ttl_mode = .ttl_ms;
            ttl_value_ms = d_ms;
        },
    }
    const zspat = try shard_codec.encodePatchBody(a, pat.fields, pat.references);
    errdefer a.free(zspat);
    const kcopy = try a.dupe(u8, kind);
    return .{
        .kind = kcopy,
        .schema_fingerprint = schema.fingerprint,
        .patch_bytes = zspat,
        .ref_count = @intCast(pat.references.len),
        .ttl_mode = ttl_mode,
        .ttl_value_ms = ttl_value_ms,
    };
}

fn prevalidateByQuerySchemas(
    self: *ClusterNode,
    a: A,
    target_kinds: []const []const u8,
    query: logical.Query,
    relations_plan: rels.Plan,
) !void {
    var sc = execution.Scope{ .cancelled = null, .max_work = 64 * 1024 * 1024, .local_only = true };
    sc.enterWithParent(null);
    defer sc.leave();

    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();

    for (target_kinds) |k| {
        defer _ = arena.reset(.retain_capacity);
        const aa = arena.allocator();
        const sch = try self.retainSchema(k);
        defer sch.release();
        const stripped = try relation_expand.stripRelationNodesForInspect(aa, query);
        var lowered = try analyzed.lowerQuery(aa, sch, stripped.query);
        var dummy_exps: std.ArrayList(logical.Query) = .empty;
        const prefs = try analyzed.collectPositionsPatterns(aa, lowered, &dummy_exps);
        if (prefs.len != 0) lowered = try analyzed.rewritePositionsPatterns(aa, sch, lowered, prefs, &.{});
        _ = try predicate.lowerWith(aa, sch, lowered, self.similarities.entries);
    }
    if (!relations_plan.empty()) {
        try relations_plan.validate(a);
        for (relations_plan.stages) |st| {
            defer _ = arena.reset(.retain_capacity);
            const aa = arena.allocator();
            if (st.target_kind.len != 0) {
                const sch = try self.retainSchema(st.target_kind);
                defer sch.release();
                if (st.query) |qp| {
                    var lowered = try analyzed.lowerQuery(aa, sch, .{ .plan = qp });
                    var dummy_exps: std.ArrayList(logical.Query) = .empty;
                    const prefs = try analyzed.collectPositionsPatterns(aa, lowered, &dummy_exps);
                    if (prefs.len != 0) lowered = try analyzed.rewritePositionsPatterns(aa, sch, lowered, prefs, &.{});
                    _ = try predicate.lowerWith(aa, sch, lowered, self.similarities.entries);
                }
                if (!st.values.empty()) {
                    const schs = [_]*const source_schema.Schema{sch};
                    const resolved = try value_plan.resolveAutoKinds(aa, &schs, st.values);
                    _ = try value_plan.prepare(aa, sch, resolved);
                }
            } else {
                for (st.target_kinds) |tk| {
                    const sch = try self.retainSchema(tk);
                    defer sch.release();
                    if (st.query) |qp| {
                        var lowered = try analyzed.lowerQuery(aa, sch, .{ .plan = qp });
                        var dummy_exps: std.ArrayList(logical.Query) = .empty;
                        const prefs = try analyzed.collectPositionsPatterns(aa, lowered, &dummy_exps);
                        if (prefs.len != 0) lowered = try analyzed.rewritePositionsPatterns(aa, sch, lowered, prefs, &.{});
                        _ = try predicate.lowerWith(aa, sch, lowered, self.similarities.entries);
                    }
                    if (!st.values.empty()) {
                        const schs = [_]*const source_schema.Schema{sch};
                        const resolved = try value_plan.resolveAutoKinds(aa, &schs, st.values);
                        _ = try value_plan.prepare(aa, sch, resolved);
                    }
                }
            }
        }
    }
}

fn retainNodeSchema(ctx: *anyopaque, kind: []const u8) anyerror!*source_schema.Schema {
    const node: *ClusterNode = @ptrCast(@alignCast(ctx));
    return node.retainSchema(kind);
}

const AsyncByQueryJob = struct {
    node: *ClusterNode,
    arena: std.heap.ArenaAllocator,
    op: wire.lifecycle.ByQueryOp,
    id: [16]u8,
    target_kinds: [][]const u8,
    permitted_read_kinds: []const []const u8,
    query: logical.Query,
    relations: rels.Plan,
    mode: wire.types.Mode,
    conflicts: wire.lifecycle.ConflictsPolicy,
    batch_size: u32,
    max_docs: u64,
    requests_per_second: u64,
    raw_patch_body: []u8,
    patches: []PreparedKindPatch,
    rec: meta_state.ByQueryTaskRecord,
    cancel_flag: *std.atomic.Value(bool),

    fn destroy(self: *AsyncByQueryJob) void {
        const a = self.node.allocator;
        for (self.patches) |*p| p.deinit(a);
        if (self.patches.len != 0) a.free(self.patches);
        if (self.raw_patch_body.len != 0) a.free(self.raw_patch_body);
        a.destroy(self.cancel_flag);
        self.arena.deinit();
        a.destroy(self);
    }

    pub fn execute(self: *AsyncByQueryJob) void {
        const node = self.node;
        defer {
            unregisterActiveByQueryTask(node, self.id, self.rec.coord_token);
            self.destroy();
        }
        executeByQueryCoordinator(self);
    }
};

fn isByQueryCancelled(node: *ClusterNode, job: *AsyncByQueryJob) bool {
    if (job.cancel_flag.load(.acquire)) return true;
    node.raft_lock.lockUncancelable(node.io);
    const meta_canc = if (node.meta.by_query_tasks.get(job.id)) |tr| tr.cancel_requested else false;
    node.raft_lock.unlock(node.io);
    if (meta_canc) {
        job.cancel_flag.store(true, .release);
        return true;
    }
    return false;
}

const MatchedTarget = struct {
    shard_id: u64,
    kind_idx: u16,
    key: []u8,
    snap_revision: [32]u8,
};

fn collectSnapshotTargets(job: *AsyncByQueryJob, out_targets: *std.ArrayList(MatchedTarget)) !hlc.Timestamp {
    const node = job.node;
    const a = node.allocator;
    const da = node.data_env.allocator;

    var pins: std.ArrayList(hlc_query_types.PinnedShard) = .empty;
    defer {
        for (pins.items) |p| p.gen.release();
        pins.deinit(a);
    }

    var attempt: usize = 0;
    while (true) : (attempt += 1) {
        if (node.stopping.load(.acquire)) return error.NodeStopped;
        if (isByQueryCancelled(node, job)) return error.Cancelled;

        for (pins.items) |p| p.gen.release();
        pins.clearRetainingCapacity();
        for (out_targets.items) |mt| da.free(mt.key);
        out_targets.clearRetainingCapacity();

        var handles: std.ArrayList(hlc_query_types.ShardHandle) = .empty;
        defer handles.deinit(a);
        var retained_workers: std.ArrayList(*ShardWorker) = .empty;
        defer {
            for (retained_workers.items) |rw| node.releaseShardWorker(rw);
            retained_workers.deinit(a);
        }
        var meta_snap = blk_ms: {
            node.raft_lock.lockUncancelable(node.io);
            defer node.raft_lock.unlock(node.io);
            var sit = node.local_shards.iterator();
            while (sit.next()) |kv| {
                const sid = kv.key_ptr.*;
                const w_raw = kv.value_ptr.*;
                if (!node.isLiveLocalShardLocked(sid, w_raw)) continue;
                const rw = w_raw.retain();
                retained_workers.append(a, rw) catch |err| {
                    node.releaseShardWorkerDeferred(rw);
                    return err;
                };
                try handles.append(a, rw.shardHandle());
            }
            break :blk_ms try node.meta.clonePlacements(a);
        };
        defer meta_snap.deinit();

        // Arm per-task snapshot eviction leases across all involved shards BEFORE page 1
        // so write bursts on local or remote shards never evict `read_ts` mid-scan (`[H-4]`).
        var leased_sids: std.ArrayList(u64) = .empty;
        defer {
            for (leased_sids.items) |sid| {
                cluster_query_rpc.remoteSetSnapshotEvictionLease(node, sid, job.id, 0);
            }
            leased_sids.deinit(a);
        }
        {
            var pit = meta_snap.placements.valueIterator();
            while (pit.next()) |pl| {
                var involved = false;
                for (job.target_kinds) |tk| {
                    if (std.mem.eql(u8, tk, pl.kind)) {
                        involved = true;
                        break;
                    }
                }
                if (!involved) {
                    for (job.relations.stages) |st| {
                        if (st.target_kind.len != 0) {
                            if (std.mem.eql(u8, st.target_kind, pl.kind)) {
                                involved = true;
                                break;
                            }
                        } else if (st.target_kinds.len != 0) {
                            for (st.target_kinds) |tk| {
                                if (std.mem.eql(u8, tk, pl.kind)) {
                                    involved = true;
                                    break;
                                }
                            }
                            if (involved) break;
                        } else {
                            for (job.permitted_read_kinds) |pk| {
                                if (std.mem.eql(u8, pk, pl.kind)) {
                                    involved = true;
                                    break;
                                }
                            }
                            if (involved) break;
                        }
                    }
                }
                if (involved) {
                    try leased_sids.append(a, pl.shard_id);
                    cluster_query_rpc.remoteSetSnapshotEvictionLease(node, pl.shard_id, job.id, by_query_scan_lease_ns);
                }
            }
        }
        var last_lease_ns = std.Io.Clock.awake.now(node.io).nanoseconds;

        const target_cap: u64 = if (job.max_docs > 0) job.max_docs else max_by_query_docs;
        var seen_hits: u64 = 0;
        var read_ts: hlc.Timestamp = 0;
        var pinned_handles: []hlc_query_types.ShardHandle = &.{};
        defer if (pinned_handles.len != 0) a.free(pinned_handles);

        var prev_score: f32 = 0;
        var prev_kind: ?[]u8 = null;
        defer if (prev_kind) |pk| a.free(pk);
        var prev_key: ?[]u8 = null;
        defer if (prev_key) |pk| a.free(pk);

        const PendingKey = struct {
            shard_id: u64,
            kind_idx: u16,
            key: []const u8,
        };

        var page_retry = false;
        var page_idx: usize = 0;
        while (seen_hits < target_cap) : (page_idx += 1) {
            if (node.stopping.load(.acquire)) return error.NodeStopped;
            if (isByQueryCancelled(node, job)) return error.Cancelled;

            const now_lease = std.Io.Clock.awake.now(node.io).nanoseconds;
            if (now_lease - last_lease_ns >= 10 * std.time.ns_per_s) {
                last_lease_ns = now_lease;
                for (leased_sids.items) |sid| {
                    cluster_query_rpc.remoteSetSnapshotEvictionLease(node, sid, job.id, by_query_scan_lease_ns);
                }
            }

            const page_limit: u64 = @min(by_query_scan_page_limit, target_cap - seen_hits);
            var after_vals: [1]?search_values.Scalar = .{.{ .real = @as(f64, prev_score) }};
            const after_boundary: ?search_values.Boundary = if (page_idx > 0) .{
                .values = after_vals[0..1],
                .kind = prev_kind.?,
                .key = prev_key.?,
            } else null;

            const sreq = wire.types.Search{
                .kinds = job.target_kinds,
                .query = job.query,
                .relations = job.relations,
                .limit = page_limit,
                .mode = if (page_idx == 0) job.mode else .{ .at_least = .{ .domain = node.domain, .sequence = read_ts } },
            };
            const qenv = hlc_query_types.ExecutionEnv{
                .router = &node.router,
                .meta = &meta_snap,
                .local_shards = if (page_idx == 0) handles.items else pinned_handles,
                .remote_rpc = cluster_query_rpc.remoteRpc(node),
                .waiter = cluster_query_rpc.waiter(node),
                .similarities = node.similarities.entries,
                .models = &node.models,
                .schema_ctx = node,
                .retain_schema = retainNodeSchema,
                .local_exec = node.work_exec,
                .busy_exec = node.cpu_exec,
                .cancelled = job.cancel_flag,
                .exact_read_ts = if (page_idx == 0) null else read_ts,
                .after = after_boundary,
                .pin_out = if (page_idx == 0) &pins else null,
                .permitted_kinds = job.permitted_read_kinds,
                .io = node.io,
                .work_units = 2_000_000_000,
            };

            var search_out = hlc_query.executeSearch(a, qenv, sreq) catch |err| switch (err) {
                error.SearchCancelled => return error.Cancelled,
                error.UnknownShard, error.ShardNotLocal, error.ShardUnavailable, error.RemoteRpcFailed, error.IncompleteCoverage, error.SnapshotNotReady, error.StaleSnapshot => {
                    if (attempt < 2) {
                        cluster_control.syncMetaFromLeader(node);
                        page_retry = true;
                        break;
                    }
                    return err;
                },
                else => return err,
            };
            defer search_out.deinit();

            if (page_idx == 0) {
                read_ts = search_out.read_ts;
                if (job.max_docs == 0 and search_out.total_count > max_by_query_docs) {
                    return error.QueryTooComplex;
                }
                pinned_handles = try a.dupe(hlc_query_types.ShardHandle, handles.items);
                for (pinned_handles) |*sh| {
                    for (pins.items) |p| {
                        if (p.shard_id == sh.shard_id) {
                            sh.pinned_gen = p.gen;
                            sh.body_install_epoch = p.body_install_epoch;
                            break;
                        }
                    }
                }
            }

            if (search_out.hits.len == 0) break;
            seen_hits += search_out.hits.len;

            const last_hit = search_out.hits[search_out.hits.len - 1];
            const next_kind = try a.dupe(u8, last_hit.kind);
            errdefer a.free(next_kind);
            const next_key = try a.dupe(u8, last_hit.key);
            if (prev_kind) |pk| a.free(pk);
            if (prev_key) |pk| a.free(pk);
            prev_score = last_hit.score;
            prev_kind = next_kind;
            prev_key = next_key;

            // Group this page's `<= 8,192` hits by `(shard_id, kind_idx)` and resolve `snap_revision` at `read_ts`.
            var pending = da.alloc(PendingKey, search_out.hits.len) catch |err| switch (err) {
                error.OutOfMemory => return error.ResourceExhausted,
            };
            defer da.free(pending);
            for (search_out.hits, 0..) |hit, hi| {
                var kidx: u16 = 0;
                var found_k = false;
                for (job.target_kinds, 0..) |tk, ki| {
                    if (std.mem.eql(u8, tk, hit.kind)) {
                        kidx = @intCast(ki);
                        found_k = true;
                        break;
                    }
                }
                if (!found_k) return error.UnknownEntityKind;
                const digest = try ids.entityDigest(.{ .kind = hit.kind, .key = hit.key });
                const hash = std.mem.readInt(u64, digest[0..8], .big);
                const pl = meta_snap.lookupShard(hit.kind, hash) orelse return error.UnknownShard;
                pending[hi] = .{ .shard_id = pl.shard_id, .kind_idx = kidx, .key = hit.key };
            }
            std.mem.sort(PendingKey, pending, {}, struct {
                fn less(_: void, x: PendingKey, y: PendingKey) bool {
                    if (x.shard_id != y.shard_id) return x.shard_id < y.shard_id;
                    if (x.kind_idx != y.kind_idx) return x.kind_idx < y.kind_idx;
                    return std.mem.order(u8, x.key, y.key) == .lt;
                }
            }.less);

            const eval_ms = hlc.physicalMs(read_ts);
            var resolve_failed: ?anyerror = null;
            var start: usize = 0;
            while (start < pending.len) {
                if (node.stopping.load(.acquire)) return error.NodeStopped;
                if (isByQueryCancelled(node, job)) return error.Cancelled;

                const sid = pending[start].shard_id;
                const kidx = pending[start].kind_idx;
                var end = start + 1;
                while (end < pending.len and pending[end].shard_id == sid and pending[end].kind_idx == kidx) : (end += 1) {}
                const group_slice = pending[start..end];
                start = end;

                var local_gen: ?*Generation = null;
                for (pins.items) |p| {
                    if (p.shard_id == sid) {
                        local_gen = p.gen;
                        break;
                    }
                }
                if (local_gen) |gen| {
                    var scan = Generation.Scan.init(a, gen);
                    defer scan.deinit();
                    for (group_slice) |pk| {
                        if (try scan.entityAt(pk.key, eval_ms)) |ent| {
                            const kcopy = da.dupe(u8, pk.key) catch return error.ResourceExhausted;
                            errdefer da.free(kcopy);
                            out_targets.append(da, .{
                                .shard_id = sid,
                                .kind_idx = kidx,
                                .key = kcopy,
                                .snap_revision = ent.anchor.metadata.revision,
                            }) catch return error.ResourceExhausted;
                        }
                    }
                } else {
                    var c_start: usize = 0;
                    while (c_start < group_slice.len) {
                        const c_end = @min(c_start + remote_rev_chunk_keys, group_slice.len);
                        const sub = group_slice[c_start..c_end];
                        c_start = c_end;

                        const key_ptrs = try a.alloc([]const u8, sub.len);
                        defer a.free(key_ptrs);
                        for (sub, key_ptrs) |pk, *kp| kp.* = pk.key;

                        const revs = cluster_query_rpc.remoteFetchRevisionsAt(
                            node,
                            a,
                            sid,
                            read_ts,
                            job.target_kinds[kidx],
                            key_ptrs,
                            job.cancel_flag,
                        ) catch |err| {
                            resolve_failed = err;
                            break;
                        };
                        defer a.free(revs);
                        for (sub, revs) |pk, maybe_rev| {
                            if (maybe_rev) |rev| {
                                const kcopy = da.dupe(u8, pk.key) catch return error.ResourceExhausted;
                                errdefer da.free(kcopy);
                                out_targets.append(da, .{
                                    .shard_id = sid,
                                    .kind_idx = kidx,
                                    .key = kcopy,
                                    .snap_revision = rev,
                                }) catch return error.ResourceExhausted;
                            }
                        }
                    }
                    if (resolve_failed != null) break;
                }
            }
            if (resolve_failed) |err| switch (err) {
                error.SearchCancelled => return error.Cancelled,
                error.UnknownShard, error.ShardNotLocal, error.ShardUnavailable, error.RemoteRpcFailed, error.SnapshotNotReady, error.StaleSnapshot => {
                    if (attempt < 2) {
                        cluster_control.syncMetaFromLeader(node);
                        page_retry = true;
                        break;
                    }
                    return err;
                },
                else => return err,
            };

            if (search_out.hits.len < page_limit) break;
        }
        if (page_retry) continue;

        if (out_targets.items.len > 1) {
            std.mem.sort(MatchedTarget, out_targets.items, {}, struct {
                fn less(_: void, x: MatchedTarget, y: MatchedTarget) bool {
                    if (x.shard_id != y.shard_id) return x.shard_id < y.shard_id;
                    if (x.kind_idx != y.kind_idx) return x.kind_idx < y.kind_idx;
                    return std.mem.order(u8, x.key, y.key) == .lt;
                }
            }.less);
        }
        return read_ts;
    }
}

fn formatItemRequestId(buf: *[64]u8, task_id: [16]u8, item_ordinal: u64) []const u8 {
    const id_hex = std.fmt.bytesToHex(task_id, .lower);
    return std.fmt.bufPrint(buf, "$byq\x00{s}:{x}", .{ id_hex, item_ordinal }) catch unreachable;
}

fn computeItemRequestDigest(task_id: [16]u8, item_ordinal: u64, snap_rev: [32]u8) [32]u8 {
    var h = std.crypto.hash.sha2.Sha256.init(.{});
    h.update("zs-byq-item-v1");
    h.update(&task_id);
    var ord_le: [8]u8 = undefined;
    std.mem.writeInt(u64, &ord_le, item_ordinal, .little);
    h.update(&ord_le);
    h.update(&snap_rev);
    return h.finalResult();
}

fn submitShardSubBatch(
    node: *ClusterNode,
    job: *AsyncByQueryJob,
    shard_id: u64,
    kind_idx: u16,
    sub: []const MatchedTarget,
    base_ordinal: u64,
    outcomes_out: *std.ArrayList(shard_state.ItemOutcome),
) !hlc.Timestamp {
    const a = node.allocator;
    var req_id_bufs = try a.alloc([64]u8, sub.len);
    defer a.free(req_id_bufs);
    var items = try a.alloc(shard_state.MutationItem, sub.len);
    defer a.free(items);

    var schema_attempt: usize = 0;
    while (true) : (schema_attempt += 1) {
        outcomes_out.clearRetainingCapacity();
        for (sub, 0..) |mt, i| {
            const ord = base_ordinal + i;
            const req_id = formatItemRequestId(&req_id_bufs[i], job.id, ord);
            const req_dig = computeItemRequestDigest(job.id, ord, mt.snap_revision);
            if (job.op == .delete_by_query) {
                items[i] = .{
                    .op = .delete,
                    .key = mt.key,
                    .request_id = req_id,
                    .request_digest = req_dig,
                    .existence = .present,
                    .expected_revision = mt.snap_revision,
                };
            } else {
                const kp = job.patches[kind_idx];
                items[i] = .{
                    .op = .patch,
                    .key = mt.key,
                    .request_id = req_id,
                    .request_digest = req_dig,
                    .existence = .present,
                    .expected_revision = mt.snap_revision,
                    .schema_fingerprint = kp.schema_fingerprint,
                    .body = kp.patch_bytes,
                    .ref_count = kp.ref_count,
                    .ttl_mode = kp.ttl_mode,
                    .ttl_value_ms = kp.ttl_value_ms,
                };
            }
        }

        const buf = try shard_state.encodeBatch(a, shard_id, items);
        defer buf.release();
        const commit_ts = try node.submitToShardLeader(shard_id, buf, 15 * std.time.ns_per_s, outcomes_out);
        if (outcomes_out.items.len != sub.len) return error.InternalError;

        var saw_schema_rej = false;
        var saw_frozen = false;
        for (outcomes_out.items) |oc| {
            if (oc.tag == .rejected_schema) saw_schema_rej = true;
            if (oc.tag == .rejected_frozen) saw_frozen = true;
        }
        if (saw_frozen) return error.TopologyFrozen;
        if (saw_schema_rej and job.op == .update_by_query and schema_attempt == 0) {
            cluster_control.syncMetaFromLeader(node);
            try cluster_control.syncSchemasFromMeta(node);
            const refreshed = try prepareKindPatch(node, a, job.target_kinds[kind_idx], job.raw_patch_body);
            job.patches[kind_idx].deinit(a);
            job.patches[kind_idx] = refreshed;
            continue;
        }
        if (saw_schema_rej) return error.SchemaChanged;
        return commit_ts;
    }
}

fn paceThroughputWait(node: *ClusterNode, job: *AsyncByQueryJob, mutate_start_ns: i96, processed_docs: u64) void {
    if (job.requests_per_second == 0 or processed_docs == 0) return;
    const target_ns_u128 = (@as(u128, processed_docs) * std.time.ns_per_s) / @as(u128, job.requests_per_second);
    const target_ns: i96 = @intCast(@min(target_ns_u128, @as(u128, std.math.maxInt(i64))));
    const wake_at = mutate_start_ns + target_ns;
    while (!node.stopping.load(.acquire) and !isByQueryCancelled(node, job)) {
        const now = std.Io.Clock.awake.now(node.io).nanoseconds;
        if (now >= wake_at) break;
        const step_ns: u64 = @intCast(@min(wake_at - now, 50 * std.time.ns_per_ms));
        node.shutdown_lock.lockUncancelable(node.io);
        if (!node.stopping.load(.acquire) and !job.cancel_flag.load(.acquire)) {
            waitTimeoutNs(&node.shutdown_cond, node.io, &node.shutdown_lock, step_ns);
        }
        node.shutdown_lock.unlock(node.io);
    }
}

fn executeByQueryCoordinator(job: *AsyncByQueryJob) void {
    const node = job.node;
    const a = node.allocator;
    const da = node.data_env.allocator;

    var targets: std.ArrayList(MatchedTarget) = .empty;
    defer {
        for (targets.items) |mt| da.free(mt.key);
        targets.deinit(da);
    }

    // Phase 0: Snapshot match & exact `snap_revision` collection at fixed `read_ts`.
    const snap_ts = collectSnapshotTargets(job, &targets) catch |err| {
        if (err == error.NodeStopped) return;
        if (err == error.Cancelled or isByQueryCancelled(node, job)) {
            job.rec.cancel_requested = true;
            job.rec.phase = @intFromEnum(wire.lifecycle.ByQueryPhase.cancelled);
            job.rec.completed = nextMetaCompletionIndex(node, job.rec.started);
            job.rec.message = "cancelled";
            commitTerminalByQueryTask(node, job.rec);
            return;
        }
        job.rec.phase = @intFromEnum(wire.lifecycle.ByQueryPhase.failed);
        job.rec.completed = nextMetaCompletionIndex(node, job.rec.started);
        job.rec.message = @errorName(err);
        commitTerminalByQueryTask(node, job.rec);
        return;
    };

    job.rec.snapshot_hlc = snap_ts;
    job.rec.matched = targets.items.len;
    if (targets.items.len == 0) {
        job.rec.phase = @intFromEnum(wire.lifecycle.ByQueryPhase.completed);
        job.rec.completed = nextMetaCompletionIndex(node, job.rec.started);
        commitTerminalByQueryTask(node, job.rec);
        return;
    }

    if (isByQueryCancelled(node, job)) {
        job.rec.cancel_requested = true;
        job.rec.phase = @intFromEnum(wire.lifecycle.ByQueryPhase.cancelled);
        job.rec.completed = nextMetaCompletionIndex(node, job.rec.started);
        job.rec.message = "cancelled";
        commitTerminalByQueryTask(node, job.rec);
        return;
    }

    job.rec.phase = @intFromEnum(wire.lifecycle.ByQueryPhase.mutating);
    commitByQueryTask(node, job.rec) catch |err| {
        if (err == error.NodeStopped) return;
    };

    // Phase 1: Bounded, paced CAS mutation batches partitioned by `(shard_id, kind_idx)`.
    const batch_cap: usize = @intCast(job.batch_size);
    const mutate_start_ns = std.Io.Clock.awake.now(node.io).nanoseconds;
    var last_progress_ns = mutate_start_ns;
    var processed_docs: u64 = 0;
    var outcomes: std.ArrayList(shard_state.ItemOutcome) = .empty;
    defer outcomes.deinit(a);

    var cursor: usize = 0;
    while (cursor < targets.items.len) {
        if (node.stopping.load(.acquire)) return;
        if (isByQueryCancelled(node, job)) {
            if (job.rec.succeeded > 0) {
                reverse_coordinator.waitRemoteDrain(node);
                const rev_ts = node.rev.last_commit_ts.load(.acquire);
                if (rev_ts > job.rec.last_write_version) job.rec.last_write_version = rev_ts;
            }
            job.rec.cancel_requested = true;
            job.rec.phase = @intFromEnum(wire.lifecycle.ByQueryPhase.cancelled);
            job.rec.completed = nextMetaCompletionIndex(node, job.rec.started);
            job.rec.message = "cancelled";
            commitTerminalByQueryTask(node, job.rec);
            return;
        }

        const base_sid = targets.items[cursor].shard_id;
        const kidx = targets.items[cursor].kind_idx;
        var end = cursor + 1;
        while (end < targets.items.len and
            end - cursor < batch_cap and
            targets.items[end].shard_id == base_sid and
            targets.items[end].kind_idx == kidx) : (end += 1)
        {}
        const chunk = targets.items[cursor..end];
        const base_ordinal: u64 = @intCast(cursor);
        cursor = end;

        // Submit `chunk`, dynamically re-routing once if a concurrent split/merge retired `base_sid`.
        const submit_res: anyerror!void = blk_sub: {
            if (submitShardSubBatch(node, job, base_sid, kidx, chunk, base_ordinal, &outcomes)) |cts| {
                job.rec.batches += 1;
                var batch_applied: u64 = 0;
                for (outcomes.items) |oc| {
                    switch (oc.tag) {
                        .applied => batch_applied += 1,
                        .rejected_revision, .rejected_existence, .rejected_incarnation => {
                            job.rec.version_conflicts += 1;
                        },
                        else => break :blk_sub error.IdentityCollision,
                    }
                }
                job.rec.succeeded += batch_applied;
                if (batch_applied > 0 and cts > job.rec.last_write_version) {
                    job.rec.last_write_version = cts;
                }
                break :blk_sub {};
            } else |err| switch (err) {
                error.UnknownShard, error.ShardNotLocal, error.TopologyFrozen, error.ShardUnavailable => {
                    cluster_control.syncMetaFromLeader(node);
                    // Re-resolve current shard placements per item in `chunk` across topology transitions (`[M-3a]`).
                    for (chunk, 0..) |mt, sub_i| {
                        const digest = ids.entityDigest(.{ .kind = job.target_kinds[kidx], .key = mt.key }) catch |de| break :blk_sub de;
                        const hash = std.mem.readInt(u64, digest[0..8], .big);
                        const single = chunk[sub_i .. sub_i + 1];

                        var cts2: hlc.Timestamp = 0;
                        var topo_try: usize = 0;
                        while (true) : (topo_try += 1) {
                            if (node.stopping.load(.acquire)) break :blk_sub error.NodeStopped;
                            if (isByQueryCancelled(node, job)) break :blk_sub error.Cancelled;
                            const new_sid = blk_ns: {
                                node.raft_lock.lockUncancelable(node.io);
                                defer node.raft_lock.unlock(node.io);
                                const p = node.meta.lookupShard(job.target_kinds[kidx], hash) orelse break :blk_ns @as(?u64, null);
                                break :blk_ns p.shard_id;
                            } orelse break :blk_sub error.UnknownShard;
                            if (submitShardSubBatch(node, job, new_sid, kidx, single, base_ordinal + sub_i, &outcomes)) |ok_ts| {
                                cts2 = ok_ts;
                                break;
                            } else |e2| switch (e2) {
                                error.UnknownShard, error.ShardNotLocal, error.TopologyFrozen, error.ShardUnavailable => {
                                    if (topo_try >= 20) break :blk_sub e2;
                                    node.shutdown_lock.lockUncancelable(node.io);
                                    if (!node.stopping.load(.acquire) and !job.cancel_flag.load(.acquire)) {
                                        waitTimeoutNs(&node.shutdown_cond, node.io, &node.shutdown_lock, 100 * std.time.ns_per_ms);
                                    }
                                    node.shutdown_lock.unlock(node.io);
                                    cluster_control.syncMetaFromLeader(node);
                                    continue;
                                },
                                else => break :blk_sub e2,
                            }
                        }

                        const oc = outcomes.items[0];
                        switch (oc.tag) {
                            .applied => {
                                job.rec.succeeded += 1;
                                if (cts2 > job.rec.last_write_version) job.rec.last_write_version = cts2;
                            },
                            .rejected_revision, .rejected_existence, .rejected_incarnation => {
                                job.rec.version_conflicts += 1;
                                if (job.conflicts == .abort) break;
                            },
                            else => break :blk_sub error.IdentityCollision,
                        }
                    }
                    job.rec.batches += 1;
                    break :blk_sub {};
                },
                else => break :blk_sub err,
            }
        };

        submit_res catch |err| {
            if (err == error.NodeStopped) return;
            if (err == error.Cancelled or isByQueryCancelled(node, job)) {
                if (job.rec.succeeded > 0) {
                    reverse_coordinator.waitRemoteDrain(node);
                    const rev_ts = node.rev.last_commit_ts.load(.acquire);
                    if (rev_ts > job.rec.last_write_version) job.rec.last_write_version = rev_ts;
                }
                job.rec.cancel_requested = true;
                job.rec.phase = @intFromEnum(wire.lifecycle.ByQueryPhase.cancelled);
                job.rec.completed = nextMetaCompletionIndex(node, job.rec.started);
                job.rec.message = "cancelled";
                commitTerminalByQueryTask(node, job.rec);
                return;
            }
            job.rec.phase = @intFromEnum(wire.lifecycle.ByQueryPhase.failed);
            job.rec.completed = nextMetaCompletionIndex(node, job.rec.started);
            job.rec.message = @errorName(err);
            commitTerminalByQueryTask(node, job.rec);
            return;
        };

        processed_docs += chunk.len;

        if (job.rec.version_conflicts > 0 and job.conflicts == .abort) {
            if (job.rec.succeeded > 0) {
                reverse_coordinator.waitRemoteDrain(node);
                const rev_ts = node.rev.last_commit_ts.load(.acquire);
                if (rev_ts > job.rec.last_write_version) job.rec.last_write_version = rev_ts;
            }
            job.rec.phase = @intFromEnum(wire.lifecycle.ByQueryPhase.aborted_conflict);
            job.rec.completed = nextMetaCompletionIndex(node, job.rec.started);
            job.rec.message = "aborted on version conflict";
            commitTerminalByQueryTask(node, job.rec);
            return;
        }

        const now_ns = std.Io.Clock.awake.now(node.io).nanoseconds;
        if (cursor < targets.items.len and now_ns - last_progress_ns >= progress_commit_interval_ns) {
            last_progress_ns = now_ns;
            commitByQueryTask(node, job.rec) catch {};
        }

        if (cursor < targets.items.len and job.requests_per_second > 0) {
            paceThroughputWait(node, job, mutate_start_ns, processed_docs);
        }
    }

    // Phase 2: Ensure cross-shard reverse edges emitted by `succeeded` mutations are causally covered.
    if (job.rec.succeeded > 0 and !node.stopping.load(.acquire)) {
        reverse_coordinator.waitRemoteDrain(node);
        const rev_ts = node.rev.last_commit_ts.load(.acquire);
        if (rev_ts > job.rec.last_write_version) job.rec.last_write_version = rev_ts;
        if (job.rec.last_write_version != 0) {
            _ = node.raft_host.clock.observeCommitted(job.rec.last_write_version) catch {};
        }
    }
    job.rec.phase = @intFromEnum(wire.lifecycle.ByQueryPhase.completed);
    job.rec.completed = nextMetaCompletionIndex(node, job.rec.started);
    commitTerminalByQueryTask(node, job.rec);
}

fn waitForByQueryTerminal(
    self: *ClusterNode,
    out_env: *envs.Environment,
    principal: @import("../gateway/configuration.zig").Principal,
    need_write: bool,
    task_id: [16]u8,
    call_deadline: i96,
    cancelled: *std.atomic.Value(bool),
    limits: gw_output.Limits,
) !*gw_output.Encoded {
    const deadline = if (call_deadline > 0) call_deadline else std.Io.Clock.awake.now(self.io).nanoseconds + @as(i96, 60 * std.time.ns_per_s);
    var last_reconcile_ns: i96 = std.Io.Clock.awake.now(self.io).nanoseconds;
    while (true) {
        const seen_gen = self.tasks.by_query_wait_gen.load(.acquire);
        if (cancelled.load(.acquire)) return error.Cancelled;
        if (self.stopping.load(.acquire)) return error.NodeStopped;
        cluster_control.syncMetaFromLeader(self);

        var wire_res: ?wire.lifecycle.ByQueryResult = null;
        var msg_owned: ?[]u8 = null;
        var forbidden = false;
        var is_meta_leader = false;
        defer if (msg_owned) |m| out_env.allocator.free(m);
        {
            self.raft_lock.lockUncancelable(self.io);
            defer self.raft_lock.unlock(self.io);
            is_meta_leader = self.raft_host.isLeader(t.meta_group);
            if (self.meta.by_query_tasks.get(task_id)) |rec| {
                if (!principalAllowsTaskKinds(principal, need_write, rec.kinds)) {
                    forbidden = true;
                } else {
                    var wr = byQueryTaskToWire(self.domain, rec, null);
                    if (rec.message.len != 0) {
                        msg_owned = try out_env.allocator.dupe(u8, rec.message);
                        wr.message = msg_owned.?;
                    }
                    wire_res = wr;
                }
            }
        }
        if (forbidden) return error.Forbidden;
        const res = wire_res orelse return error.ByQueryTaskNotFound;
        if (res.isTerminal()) {
            return gw_output.Encoded.byQuery(out_env, res, limits);
        }
        const now = std.Io.Clock.awake.now(self.io).nanoseconds;
        if (now - last_reconcile_ns >= 2 * std.time.ns_per_s) {
            last_reconcile_ns = now;
            reconcileOrphanedByQueryTasks(self);
        }

        const now2 = std.Io.Clock.awake.now(self.io).nanoseconds;
        if (now2 >= deadline) return error.DeadlineExceeded;
        // Event-driven condition wait (`shutdown_cond` woken immediately on Meta-Raft commit,
        // `commitByQueryTask`, `notifyLocalByQueryCancel`, client cancel, or node stop).
        // Bounded only by orphan-reconcile horizon (2s on Meta leader; 250ms on follower).
        const next_reconcile_rem: u64 = if (now2 - last_reconcile_ns >= 2 * std.time.ns_per_s)
            1 * std.time.ns_per_ms
        else
            @intCast(2 * std.time.ns_per_s - (now2 - last_reconcile_ns));
        const max_horizon_ns: u64 = if (is_meta_leader) next_reconcile_rem else @min(next_reconcile_rem, 250 * std.time.ns_per_ms);
        const wait_ns: u64 = @min(@as(u64, @intCast(deadline - now2)), max_horizon_ns);
        self.shutdown_lock.lockUncancelable(self.io);
        if (self.tasks.by_query_wait_gen.load(.acquire) == seen_gen and !cancelled.load(.acquire) and !self.stopping.load(.acquire)) {
            waitTimeoutNs(&self.shutdown_cond, self.io, &self.shutdown_lock, wait_ns);
        }
        self.shutdown_lock.unlock(self.io);
    }
}

pub fn handleLifecycleRpc(
    self: *ClusterNode,
    out_env: *envs.Environment,
    call: *const native_session.RequestContext,
    cancelled: *std.atomic.Value(bool),
    limits: gw_output.Limits,
) !*gw_output.Encoded {
    const a = self.allocator;

    switch (call.method) {
        .begin_delete_by_query, .begin_update_by_query => {
            const KA = wire.iam.KindActions;
            if (!call.principal.allowsAnyDataAction(KA.by_query)) {
                return error.Forbidden;
            }
            var parse_arena = std.heap.ArenaAllocator.init(a);
            var arena_transferred = false;
            defer if (!arena_transferred) parse_arena.deinit();
            const aa = parse_arena.allocator();

            const input = try wire.lifecycle.ByQueryInput.read(aa, call.input, call.method, self.domain);
            if (input.max_docs > max_by_query_docs) return error.InvalidByQueryRequest;

            // Enforce per-kind `by_query` (and legacy `.read` + `.write`) RBAC on target kinds.
            var target_kinds_list: std.ArrayList([]const u8) = .empty;
            if (input.kinds) |ks| {
                var seen: std.StringHashMapUnmanaged(void) = .empty;
                for (ks) |k| {
                    if (!call.principal.allowsData(KA.by_query, k)) {
                        return error.Forbidden;
                    }
                    if (!seen.contains(k)) {
                        try seen.put(aa, k, {});
                        try target_kinds_list.append(aa, try aa.dupe(u8, k));
                    }
                }
                self.schema_lock.lockUncancelable(self.io);
                for (target_kinds_list.items) |k| {
                    if (!self.schemas.contains(k)) {
                        self.schema_lock.unlock(self.io);
                        return error.UnknownEntityKind;
                    }
                }
                self.schema_lock.unlock(self.io);
            } else {
                self.schema_lock.lockUncancelable(self.io);
                var kit = self.schemas.keyIterator();
                while (kit.next()) |k| {
                    if (call.principal.allowsData(KA.by_query, k.*)) {
                        const duped = aa.dupe(u8, k.*) catch {
                            self.schema_lock.unlock(self.io);
                            return error.OutOfMemory;
                        };
                        target_kinds_list.append(aa, duped) catch {
                            self.schema_lock.unlock(self.io);
                            return error.OutOfMemory;
                        };
                    }
                }
                self.schema_lock.unlock(self.io);
                if (target_kinds_list.items.len == 0) return error.Forbidden;
                std.mem.sort([]const u8, target_kinds_list.items, {}, struct {
                    fn less(_: void, x: []const u8, y: []const u8) bool {
                        return std.mem.order(u8, x, y) == .lt;
                    }
                }.less);
            }

            var permitted_read_kinds_list: std.ArrayList([]const u8) = .empty;
            {
                self.schema_lock.lockUncancelable(self.io);
                defer self.schema_lock.unlock(self.io);
                var pkit = self.schemas.keyIterator();
                while (pkit.next()) |kp| {
                    if (call.principal.allows(.read, kp.*)) {
                        try permitted_read_kinds_list.append(aa, try aa.dupe(u8, kp.*));
                    }
                }
            }

            if (input.relations.stages.len != 0) {
                self.schema_lock.lockUncancelable(self.io);
                defer self.schema_lock.unlock(self.io);
                for (input.relations.stages) |st| {
                    if (st.target_kind.len != 0) {
                        if (!call.principal.allows(.read, st.target_kind)) return error.Forbidden;
                        if (!self.schemas.contains(st.target_kind)) return error.UnknownEntityKind;
                    } else {
                        for (st.target_kinds) |tk| {
                            if (!call.principal.allows(.read, tk)) return error.Forbidden;
                            if (!self.schemas.contains(tk)) return error.UnknownEntityKind;
                        }
                    }
                }
            }

            if (call.method == .begin_update_by_query and self.disk_guard.isFloodStage()) {
                self.disk_guard.recordFloodRejection();
                return error.DiskFloodStage;
            }

            const req_digest = try input.computeDigest(a, call.method);
            const op: wire.lifecycle.ByQueryOp = if (call.method == .begin_update_by_query) .update_by_query else .delete_by_query;

            // Pre-flight query + relation + patch validation BEFORE creating `ByQueryTaskRecord`.
            try prevalidateByQuerySchemas(self, a, target_kinds_list.items, input.query, input.relations);

            var patches: []PreparedKindPatch = &.{};
            var patches_transferred = false;
            defer if (!patches_transferred) {
                for (patches) |*p| p.deinit(a);
                if (patches.len != 0) a.free(patches);
            };
            if (op == .update_by_query) {
                patches = try a.alloc(PreparedKindPatch, target_kinds_list.items.len);
                var p_init: usize = 0;
                errdefer {
                    for (patches[0..p_init]) |*p| p.deinit(a);
                    a.free(patches);
                    patches = &.{};
                }
                for (target_kinds_list.items, 0..) |tk, idx| {
                    patches[idx] = try prepareKindPatch(self, a, tk, input.patch_body);
                    p_init += 1;
                }
            }

            cluster_control.syncMetaFromLeader(self);
            reconcileOrphanedByQueryTasks(self);

            var started_idx: u64 = 1;
            var existing_wire: ?wire.lifecycle.ByQueryResult = null;
            var existing_msg: ?[]u8 = null;
            var existing_wait = false;
            var existing_busy = false;
            defer if (existing_msg) |m| out_env.allocator.free(m);
            {
                self.raft_lock.lockUncancelable(self.io);
                defer self.raft_lock.unlock(self.io);
                if (self.meta.by_query_tasks.get(input.id)) |existing| {
                    if (!principalAllowsTaskKinds(call.principal, true, existing.kinds)) {
                        return error.Forbidden;
                    }
                    const same = std.mem.eql(u8, &existing.request_digest, &req_digest);
                    const is_term = existing.isTerminal();
                    var wr = byQueryTaskToWire(self.domain, existing, if (same) null else .collision);
                    if (existing.message.len != 0) {
                        existing_msg = try out_env.allocator.dupe(u8, existing.message);
                        wr.message = existing_msg.?;
                    }
                    existing_wire = wr;
                    existing_wait = (same and input.wait_terminal and !is_term);
                } else {
                    started_idx = @max(self.meta.applied_index + 1, 1);
                    var active_count: usize = 0;
                    var bq_it = self.meta.by_query_tasks.valueIterator();
                    while (bq_it.next()) |tr| {
                        if (!tr.isTerminal()) active_count += 1;
                    }
                    if (active_count >= max_active_by_query_tasks) {
                        existing_busy = true;
                    }
                }
            }
            if (existing_wire) |wr| {
                if (existing_wait) {
                    return waitForByQueryTerminal(self, out_env, call.principal, true, input.id, call.deadline, cancelled, limits);
                }
                return gw_output.Encoded.byQuery(out_env, wr, limits);
            }
            if (existing_busy) {
                return gw_output.Encoded.byQuery(out_env, .{
                    .id = input.id,
                    .op = op,
                    .decision = .busy,
                    .phase = .scanning,
                    .conflicts_policy = input.conflicts,
                    .started = started_idx,
                    .completed = started_idx,
                    .message = "max concurrent by_query tasks reached",
                }, limits);
            }

            var coord_token: [16]u8 = undefined;
            try self.io.randomSecure(&coord_token);

            const cancel_flag = try a.create(std.atomic.Value(bool));
            cancel_flag.* = .init(false);
            var flag_transferred = false;
            defer if (!flag_transferred) a.destroy(cancel_flag);

            const local_registered = try registerActiveByQueryTask(self, input.id, coord_token, cancel_flag);
            var reg_transferred = false;
            defer if (local_registered and !reg_transferred) unregisterActiveByQueryTask(self, input.id, coord_token);

            const rec = meta_state.ByQueryTaskRecord{
                .id = input.id,
                .request_digest = req_digest,
                .op_kind = @intFromEnum(op),
                .decision = @intFromEnum(wire.lifecycle.ByQueryDecision.accepted),
                .phase = @intFromEnum(wire.lifecycle.ByQueryPhase.scanning),
                .conflicts_policy = @intFromEnum(input.conflicts),
                .started = started_idx,
                .owner_node = self.node_id,
                .owner_boot = self.boot,
                .coord_token = coord_token,
                .kinds = target_kinds_list.items,
            };
            if (local_registered) {
                try commitByQueryTask(self, rec);
            } else {
                cluster_control.syncMetaFromLeader(self);
            }

            // Verify linearizable admission outcome in `self.meta` (`MetaState.apply` enforces
            // single-winner per `id` via `coord_token` AND the global `max_active_by_query_tasks = 8` cap).
            var lost_wire: ?wire.lifecycle.ByQueryResult = null;
            var lost_msg: ?[]u8 = null;
            var lost_wait = false;
            var lost_busy = false;
            defer if (lost_msg) |m| out_env.allocator.free(m);
            {
                self.raft_lock.lockUncancelable(self.io);
                defer self.raft_lock.unlock(self.io);
                const committed_opt = self.meta.by_query_tasks.get(input.id);
                if (committed_opt == null) {
                    lost_busy = true;
                } else {
                    const committed = committed_opt.?;
                    if (!principalAllowsTaskKinds(call.principal, true, committed.kinds)) {
                        return error.Forbidden;
                    }
                    const we_won = local_registered and
                        committed.owner_node == self.node_id and
                        std.mem.eql(u8, &committed.owner_boot, &self.boot) and
                        std.mem.eql(u8, &committed.coord_token, &coord_token) and
                        std.mem.eql(u8, &committed.request_digest, &req_digest);
                    if (!we_won) {
                        const same = std.mem.eql(u8, &committed.request_digest, &req_digest);
                        const is_term = committed.isTerminal();
                        var wr = byQueryTaskToWire(self.domain, committed, if (same) null else .collision);
                        if (committed.message.len != 0) {
                            lost_msg = try out_env.allocator.dupe(u8, committed.message);
                            wr.message = lost_msg.?;
                        }
                        lost_wire = wr;
                        lost_wait = (same and input.wait_terminal and !is_term);
                    }
                }
            }
            if (lost_busy) {
                return gw_output.Encoded.byQuery(out_env, .{
                    .id = input.id,
                    .op = op,
                    .decision = .busy,
                    .phase = .scanning,
                    .conflicts_policy = input.conflicts,
                    .started = started_idx,
                    .completed = started_idx,
                    .message = "max concurrent by_query tasks reached",
                }, limits);
            }
            if (lost_wire) |wr| {
                if (lost_wait) {
                    return waitForByQueryTerminal(self, out_env, call.principal, true, input.id, call.deadline, cancelled, limits);
                }
                return gw_output.Encoded.byQuery(out_env, wr, limits);
            }

            var job_transferred = false;
            const raw_patch_copy: []u8 = if (op == .update_by_query) try a.dupe(u8, input.patch_body) else &.{};
            errdefer if (!job_transferred and raw_patch_copy.len != 0) a.free(raw_patch_copy);

            const job = try a.create(AsyncByQueryJob);
            errdefer if (!job_transferred) a.destroy(job);

            job.* = .{
                .node = self,
                .arena = parse_arena,
                .op = op,
                .id = input.id,
                .target_kinds = target_kinds_list.items,
                .permitted_read_kinds = permitted_read_kinds_list.items,
                .query = input.query,
                .relations = input.relations,
                .mode = input.mode,
                .conflicts = input.conflicts,
                .batch_size = input.batch_size,
                .max_docs = input.max_docs,
                .requests_per_second = input.requests_per_second,
                .raw_patch_body = raw_patch_copy,
                .patches = patches,
                .rec = rec,
                .cancel_flag = cancel_flag,
            };
            job_transferred = true;
            arena_transferred = true;
            patches_transferred = true;
            flag_transferred = true;
            reg_transferred = true;

            meta_task.spawnAsyncJob(self, AsyncByQueryJob, job) catch |spawn_err| {
                unregisterActiveByQueryTask(self, input.id, coord_token);
                var failed = rec;
                failed.kinds = &.{};
                failed.phase = @intFromEnum(wire.lifecycle.ByQueryPhase.failed);
                failed.completed = nextMetaCompletionIndex(self, rec.started);
                failed.message = @errorName(spawn_err);
                commitTerminalByQueryTask(self, failed);
                job.destroy();
                return spawn_err;
            };

            if (input.wait_terminal) {
                return waitForByQueryTerminal(self, out_env, call.principal, true, input.id, call.deadline, cancelled, limits);
            }
            return gw_output.Encoded.byQuery(out_env, byQueryTaskToWire(self.domain, rec, null), limits);
        },
        .get_by_query => {
            if (!call.principal.allowsAction(.read) and
                !call.principal.allowsAnyDataAction(wire.iam.KindActions.by_query) and
                !call.principal.allowsCluster(wire.iam.ClusterPerms.cluster_monitor))
            {
                return error.Forbidden;
            }
            var arena = std.heap.ArenaAllocator.init(a);
            defer arena.deinit();
            const input = try wire.lifecycle.ByQueryInput.read(arena.allocator(), call.input, .get_by_query, self.domain);
            if (input.wait_terminal) {
                return waitForByQueryTerminal(self, out_env, call.principal, false, input.id, call.deadline, cancelled, limits);
            }
            cluster_control.syncMetaFromLeader(self);
            var wire_res: ?wire.lifecycle.ByQueryResult = null;
            var msg_owned: ?[]u8 = null;
            var forbidden = false;
            defer if (msg_owned) |m| out_env.allocator.free(m);
            {
                self.raft_lock.lockUncancelable(self.io);
                defer self.raft_lock.unlock(self.io);
                if (self.meta.by_query_tasks.get(input.id)) |rec| {
                    if (!principalAllowsTaskKinds(call.principal, false, rec.kinds)) {
                        forbidden = true;
                    } else {
                        var wr = byQueryTaskToWire(self.domain, rec, null);
                        if (rec.message.len != 0) {
                            msg_owned = try out_env.allocator.dupe(u8, rec.message);
                            wr.message = msg_owned.?;
                        }
                        wire_res = wr;
                    }
                }
            }
            if (forbidden) return error.Forbidden;
            const res = wire_res orelse return error.ByQueryTaskNotFound;
            return gw_output.Encoded.byQuery(out_env, res, limits);
        },
        .cancel_by_query => {
            if (!call.principal.allowsAnyDataAction(wire.iam.KindActions.by_query)) {
                return error.Forbidden;
            }
            var arena = std.heap.ArenaAllocator.init(a);
            defer arena.deinit();
            const input = try wire.lifecycle.ByQueryInput.read(arena.allocator(), call.input, .cancel_by_query, self.domain);

            cluster_control.syncMetaFromLeader(self);
            var owner_node: t.NodeId = 0;
            var was_active = false;
            {
                self.raft_lock.lockUncancelable(self.io);
                if (self.meta.by_query_tasks.get(input.id)) |rec| {
                    if (!principalAllowsTaskKinds(call.principal, true, rec.kinds)) {
                        self.raft_lock.unlock(self.io);
                        return error.Forbidden;
                    }
                    owner_node = rec.owner_node;
                    was_active = !rec.isTerminal();
                } else {
                    self.raft_lock.unlock(self.io);
                    return error.ByQueryTaskNotFound;
                }
                self.raft_lock.unlock(self.io);
            }

            if (was_active) {
                try meta_task.commit(self, .{ .cancel_by_query_task = .{ .id = input.id } }, 10 * std.time.ns_per_s);

                if (owner_node == self.node_id) {
                    notifyLocalByQueryCancel(self, input.id);
                } else if (owner_node != 0) {
                    var req: [20]u8 = undefined;
                    @memcpy(req[0..4], "BYQC");
                    @memcpy(req[4..20], &input.id);
                    if (self.rpc.call(owner_node, .shard_snapshot, &req, 2 * std.time.ns_per_s)) |rep| {
                        a.free(rep);
                    } else |_| {}
                }
                reconcileOrphanedByQueryTasks(self);
            }

            var wire_res: ?wire.lifecycle.ByQueryResult = null;
            var msg_owned: ?[]u8 = null;
            defer if (msg_owned) |m| out_env.allocator.free(m);
            {
                self.raft_lock.lockUncancelable(self.io);
                defer self.raft_lock.unlock(self.io);
                if (self.meta.by_query_tasks.get(input.id)) |rec| {
                    var wr = byQueryTaskToWire(self.domain, rec, null);
                    if (rec.message.len != 0) {
                        msg_owned = try out_env.allocator.dupe(u8, rec.message);
                        wr.message = msg_owned.?;
                    }
                    wire_res = wr;
                }
            }
            const res = wire_res orelse return error.ByQueryTaskNotFound;
            return gw_output.Encoded.byQuery(out_env, res, limits);
        },
        .rotate_encryption_key => {
            if (!call.principal.allowsCluster(wire.iam.ClusterPerms.cluster_security)) {
                return error.Forbidden;
            }
            var arena = std.heap.ArenaAllocator.init(a);
            defer arena.deinit();
            const input = try wire.lifecycle.RotateKeyInput.read(arena.allocator(), call.input, self.domain);
            const ch = self.cipher_handle orelse return error.MissingEncryptionKey;
            const override_alg: ?at_rest_cipher.Algorithm = if (input.algorithm) |alg_str|
                try at_rest_cipher.parseAlgorithmName(alg_str)
            else
                null;

            self.mgmt_lock.lockUncancelable(self.io);
            defer self.mgmt_lock.unlock(self.io);

            cluster_control.syncMetaFromLeader(self);
            try self.syncLocalKeyringFromMeta();

            var prev_rev: u64 = 0;
            {
                self.raft_lock.lockUncancelable(self.io);
                prev_rev = self.meta.keyring_revision;
                self.raft_lock.unlock(self.io);
            }

            var next_ring = try ch.snapshotOwned(a);
            defer next_ring.deinit();
            var new_primary = try next_ring.rotate(self.io, override_alg);
            defer new_primary.wipe();
            const hist_count: u32 = @intCast(next_ring.historical.len);
            const next_rev = prev_rev + 1;

            var kek = ch.kekBytes();
            defer std.crypto.secureZero(u8, &kek);
            const wrapped = try at_rest_cipher.encodeWrappedKeyringAlloc(a, self.io, kek, next_ring.view());
            defer a.free(wrapped);

            const cmd = try meta_state.encodeCommand(a, .{
                .set_encryption_keyring = .{
                    .revision = next_rev,
                    .wrapped_keyring = wrapped,
                },
            });
            defer cmd.release();
            try cluster_control.submitToMetaLeader(self, cmd, 15 * std.time.ns_per_s);
            cluster_control.syncMetaFromLeader(self);

            var committed_ok = false;
            {
                self.raft_lock.lockUncancelable(self.io);
                committed_ok = self.meta.keyring_revision == next_rev and std.mem.eql(u8, self.meta.wrapped_keyring, wrapped);
                self.raft_lock.unlock(self.io);
            }
            if (!committed_ok) return error.IdentityCollision;

            try self.syncLocalKeyringFromMeta();
            cluster_control.saveMetaCheckpointBestEffort(self);

            var peer_ids: std.ArrayList(t.NodeId) = .empty;
            defer peer_ids.deinit(a);
            try cluster_control.collectAllPeerIds(self, &peer_ids);
            for (peer_ids.items) |pid| {
                if (self.rpc.call(pid, .shard_snapshot, "KRSY", 10 * std.time.ns_per_s)) |rep| {
                    a.free(rep);
                } else |err| {
                    std.log.warn("ClusterNode rotate_encryption_key KRSY peer={d} failed (will sync via Meta): {s}", .{ pid, @errorName(err) });
                }
            }

            return gw_output.Encoded.rotateKey(out_env, .{
                .active_key_id = new_primary.key_id,
                .keyring_revision = next_rev,
                .historical_keys = hist_count,
                .algorithm = new_primary.algorithm.name(),
            }, limits);
        },
        else => return error.UnsupportedMethod,
    }
}
