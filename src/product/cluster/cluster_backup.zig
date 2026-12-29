//! Cluster-Consistent HLC Online Backup, Incremental Deduplication, Verification & Restore (`ZS-295`).
//!
//! Architectural Invariants (`AGENTS.md §1, §3, §4, §5`):
//! - **Exact Cross-Shard HLC Cut (`backup_ts`)**:
//!   Phase 1 (`"BKPR"`) arms a bounded snapshot-eviction & `BodyStore` GC lease on every
//!   live shard leader and gathers `phase1_closed_ts`. Coordinator mints
//!   `backup_ts = max(clock.now(), max_i(phase1_closed_ts_i))`, observes `backup_ts` on
//!   voter HLC clocks (`"BKCL"`, without advancing `closed_ts` out-of-band), commits a
//!   0-item `BRSHD001` quorum barrier (`barrier_index`) on every shard, pins `@backup_ts`
//!   across ALL shards first (`"BKPN"`), and then streams missing 4 MiB chunks (`"BKCH"`).
//! - **Non-Shared-FS Incremental Streaming & Zero Key Leakage**:
//!   Coordinator owns `BackupRepo` (`BRBCK001`), passes only a domain-separated HKDF
//!   HMAC subkey to workers (never the repository DEK), checks `repo.hasBlob` locally in
//!   O(1), and pulls ONLY missing 4 MiB `.brb` / `BRSHARD2` chunks over `PeerRpc`.
//! - **Fail-Closed Verification, Bounded-Memory Staging & Exact Bidirectional `BRSHDREV`**:
//!   `begin_restore` runs deep schema/range/block/BodyRef verification before mutating
//!   cluster state, enforces linearizable cross-task mutual exclusion + `"LLIV"` crash
//!   reconciliation, pauses target Raft groups across `"BKWM" -> "BKIN" -> "BKUP"`,
//!   reconciles selected-`kind` cross-shard `BRSHDREV` in O(|E_old| + |E_new|) before
//!   exposing restored topology, and cleans up all `0o600` staging directories on exit.
const std = @import("std");
const A = std.mem.Allocator;
const envs = @import("../../runtime/environment.zig");
const t = @import("../consensus/types.zig");
const hlc = @import("../journal/hlc.zig");
const codec = @import("../codec.zig");
const meta_state = @import("meta_state.zig");
const shard_state = @import("../shard/shard_state.zig");
const shard_codec = @import("shard_codec.zig");
const schema_def = @import("schema_def.zig");
const source_schema = @import("../source/schema.zig");
const backup_repo = @import("../backup/backup_repo.zig");
const BackupRepo = backup_repo.BackupRepo;
const at_rest_cipher = @import("../storage/at_rest_cipher.zig");
const wire = @import("../../protocol/client/root.zig");
const native_session = @import("../gateway/native_session.zig");
const gw_output = @import("../gateway/output.zig");
const cluster_control = @import("cluster_control.zig");
const cluster_rebalance = @import("cluster_rebalance.zig");
const meta_task = @import("meta_task.zig");
const cluster_node = @import("cluster_node.zig");
const ClusterNode = cluster_node.ClusterNode;
const cluster_restore = @import("cluster_restore.zig");
const cluster_backup_rpc = @import("cluster_backup_rpc.zig");

pub const isBackupPeerRpc = cluster_backup_rpc.isBackupPeerRpc;
pub const handlePeerBackupRpc = cluster_backup_rpc.handlePeerBackupRpc;

const phase1_lease_ns: u64 = 300 * std.time.ns_per_s;
pub const max_backup_parallel_workers: usize = 4;

/// Bounded work-stealing parallel runner for independent shard backup/restore tasks (`ZS-316`).
/// Executes inline on the caller thread when `count <= 1`; otherwise spawns up to
/// `@min(count, max_workers) - 1` helper threads and always joins them before returning.
pub fn runBoundedParallel(
    io: std.Io,
    count: usize,
    max_workers: usize,
    ctx: anytype,
    comptime work_fn: fn (@TypeOf(ctx), usize) anyerror!void,
) !void {
    if (count == 0) return;
    if (count == 1 or max_workers <= 1) {
        for (0..count) |i| try work_fn(ctx, i);
        return;
    }

    const State = struct {
        io: std.Io,
        count: usize,
        ctx: @TypeOf(ctx),
        next_idx: std.atomic.Value(usize) = .init(0),
        failed: std.atomic.Value(bool) = .init(false),
        err_lock: std.Io.Mutex = .init,
        first_err: ?anyerror = null,

        fn run(self: *@This()) void {
            while (!self.failed.load(.acquire)) {
                const idx = self.next_idx.fetchAdd(1, .monotonic);
                if (idx >= self.count) break;
                work_fn(self.ctx, idx) catch |err| {
                    self.err_lock.lockUncancelable(self.io);
                    if (self.first_err == null) self.first_err = err;
                    self.err_lock.unlock(self.io);
                    self.failed.store(true, .release);
                    break;
                };
            }
        }
    };

    var st = State{ .io = io, .count = count, .ctx = ctx };
    const capped_workers = @min(max_workers, max_backup_parallel_workers);
    const extra_count = @min(count, capped_workers) - 1;
    var threads: [max_backup_parallel_workers]std.Thread = undefined;
    var spawned: usize = 0;
    for (0..extra_count) |_| {
        threads[spawned] = std.Thread.spawn(.{}, State.run, .{&st}) catch break;
        spawned += 1;
    }
    st.run();
    for (threads[0..spawned]) |th| th.join();
    if (st.first_err) |err| return err;
}

fn backupTaskToWire(rec: meta_state.BackupTaskRecord, override_decision: ?wire.backup.Decision) wire.backup.BackupResult {
    return .{
        .id = rec.id,
        .decision = override_decision orelse (std.enums.fromInt(wire.backup.Decision, rec.decision) orelse .accepted),
        .phase = std.enums.fromInt(wire.backup.BackupPhase, rec.phase) orelse .preparing,
        .backup_ts = rec.backup_ts,
        .shards = rec.shards,
        .total_blobs = rec.total_blobs,
        .new_blobs = rec.new_blobs,
        .reused_blobs = rec.reused_blobs,
        .total_bytes = rec.total_bytes,
        .new_bytes = rec.new_bytes,
        .started = rec.started,
        .completed = rec.completed,
        .message = rec.message,
    };
}

fn restoreTaskToWire(rec: meta_state.RestoreTaskRecord, override_decision: ?wire.backup.Decision) wire.backup.RestoreResult {
    return .{
        .id = rec.id,
        .decision = override_decision orelse (std.enums.fromInt(wire.backup.Decision, rec.decision) orelse .accepted),
        .phase = std.enums.fromInt(wire.backup.RestorePhase, rec.phase) orelse .preparing,
        .backup_id = rec.backup_id,
        .backup_ts = rec.backup_ts,
        .restored_shards = rec.restored_shards,
        .restored_entities = rec.restored_entities,
        .started = rec.started,
        .completed = rec.completed,
        .message = rec.message,
    };
}

/// Compute request idempotency digest excluding `wait_terminal` so async/sync retries never `.collision`.
fn computeBackupRequestDigest(input: wire.backup.BackupInput) [32]u8 {
    var h = std.crypto.hash.sha2.Sha256.init(.{});
    h.update("BR-BEGIN-BACKUP-V1");
    h.update(&input.domain);
    h.update(&input.id);
    var len_le: [4]u8 = undefined;
    std.mem.writeInt(u32, &len_le, @intCast(input.repo_path.len), .little);
    h.update(&len_le);
    h.update(input.repo_path);
    if (input.parent_backup_id) |pid| {
        h.update(&.{1});
        h.update(&pid);
    } else {
        h.update(&.{0});
    }
    return h.finalResult();
}

fn computeRestoreRequestDigest(input: wire.backup.RestoreInput) [32]u8 {
    var h = std.crypto.hash.sha2.Sha256.init(.{});
    h.update("BR-BEGIN-RESTORE-V1");
    h.update(&input.domain);
    h.update(&input.id);
    var len_le: [4]u8 = undefined;
    std.mem.writeInt(u32, &len_le, @intCast(input.repo_path.len), .little);
    h.update(&len_le);
    h.update(input.repo_path);
    if (input.backup_id) |bid| {
        h.update(&.{1});
        h.update(&bid);
    } else {
        h.update(&.{0});
    }
    std.mem.writeInt(u32, &len_le, @intCast(input.kinds.len), .little);
    h.update(&len_le);
    for (input.kinds) |k| {
        std.mem.writeInt(u32, &len_le, @intCast(k.len), .little);
        h.update(&len_le);
        h.update(k);
    }
    return h.finalResult();
}

fn isSubpathOrEqual(candidate: []const u8, root: []const u8) bool {
    const c = std.mem.trimEnd(u8, candidate, "/\\");
    const r = std.mem.trimEnd(u8, root, "/\\");
    if (r.len == 0) return true;
    if (std.mem.eql(u8, c, r)) return true;
    if (c.len > r.len and std.mem.startsWith(u8, c, r)) {
        const sep = c[r.len];
        if (sep == '/' or sep == '\\') return true;
    }
    return false;
}

/// Reject backup repositories equal to or nested inside `self.dir` (or vice versa).
pub fn validateRepoDisjointFromDataDir(self: *ClusterNode, a: A, repo_root: std.Io.Dir) !void {
    const data_real = try self.dir.realPathFileAlloc(self.io, ".", a);
    defer a.free(data_real);
    const repo_real = try repo_root.realPathFileAlloc(self.io, ".", a);
    defer a.free(repo_real);
    if (isSubpathOrEqual(repo_real, data_real) or isSubpathOrEqual(data_real, repo_real)) {
        return error.InvalidRepoPath;
    }
}

/// Reconcile orphaned non-terminal `BackupTaskRecord` / `RestoreTaskRecord` entries left
/// behind by a rebooted or evicted coordinator (`meta_task.isCoordinatorOrphaned`, `[C-2]`)
/// so the cluster never wedges in `.occupied` (`ZS-385`):
/// - Transient `.unreachable_peer` timeouts NEVER abort a live active cluster member!
/// - Restore tasks with `cutover_committed == true` are rolled forward to `.completed`
///   (and unpaused/unfrozen), NEVER marked `.failed`.
/// - Before aborting any restore task without `cutover_committed`, commits
///   `fence_topology_epoch(tr.expected_epoch)` so any delayed `install_restored_topology`
///   becomes a deterministic no-op.
pub fn reconcileOrphanedBackupRestoreTasks(self: *ClusterNode) void {
    const BackupCand = struct { rec: meta_state.BackupTaskRecord, member_active: bool };
    const RestoreCand = struct { rec: meta_state.RestoreTaskRecord, member_active: bool };
    var active_backups: std.ArrayList(BackupCand) = .empty;
    defer {
        for (active_backups.items) |*b| b.rec.deinit(self.allocator);
        active_backups.deinit(self.allocator);
    }
    var active_restores: std.ArrayList(RestoreCand) = .empty;
    defer {
        for (active_restores.items) |*r| r.rec.deinit(self.allocator);
        active_restores.deinit(self.allocator);
    }

    var cur_idx: u64 = 1;
    {
        self.raft_lock.lockUncancelable(self.io);
        defer self.raft_lock.unlock(self.io);
        cur_idx = @max(self.meta.applied_index + 1, 1);
        var bit = self.meta.backup_tasks.valueIterator();
        while (bit.next()) |tr| {
            if (tr.decision == 0 and tr.phase != 3 and tr.phase != 4) {
                var copy = tr.*;
                copy.message = "";
                active_backups.append(self.allocator, .{
                    .rec = copy,
                    .member_active = cluster_control.isActiveClusterMemberLocked(self, tr.owner_node),
                }) catch {};
            }
        }
        var rit = self.meta.restore_tasks.valueIterator();
        while (rit.next()) |tr| {
            if (tr.decision == 0 and tr.phase != 4 and tr.phase != 5) {
                var copy = tr.*;
                copy.message = "";
                active_restores.append(self.allocator, .{
                    .rec = copy,
                    .member_active = cluster_control.isActiveClusterMemberLocked(self, tr.owner_node),
                }) catch {};
            }
        }
    }
    if (active_backups.items.len == 0 and active_restores.items.len == 0) return;

    for (active_backups.items) |cand| {
        const tr = cand.rec;
        if (!meta_task.isCoordinatorOrphaned(self, tr.owner_node, tr.id, tr.owner_boot, cand.member_active)) continue;
        var failed = tr;
        failed.phase = @intFromEnum(wire.backup.BackupPhase.failed);
        failed.completed = @max(cur_idx, failed.started);
        failed.message = "coordinator_lost";
        commitBackupTask(self, failed) catch |err| {
            std.log.warn("ClusterNode reconcile orphan backup task failed (will retry): {s}", .{@errorName(err)});
            self.install.meta_reconcile_needed.store(true, .release);
        };
    }

    var aborted_restore_ids: std.ArrayList([16]u8) = .empty;
    defer aborted_restore_ids.deinit(self.allocator);
    var completed_restore_ids: std.ArrayList([16]u8) = .empty;
    defer completed_restore_ids.deinit(self.allocator);
    if (active_restores.items.len != 0) {
        aborted_restore_ids.ensureTotalCapacity(self.allocator, active_restores.items.len) catch {
            self.install.meta_reconcile_needed.store(true, .release);
            return;
        };
        completed_restore_ids.ensureTotalCapacity(self.allocator, active_restores.items.len) catch {
            self.install.meta_reconcile_needed.store(true, .release);
            return;
        };
    }
    var any_completed = false;
    var any_aborted = false;
    var aborted_mid_cutover = false;
    for (active_restores.items) |cand| {
        const tr = cand.rec;
        if (!meta_task.isCoordinatorOrphaned(self, tr.owner_node, tr.id, tr.owner_boot, cand.member_active)) continue;
        if (tr.cutover_committed) {
            var done_rec = tr;
            done_rec.phase = @intFromEnum(wire.backup.RestorePhase.completed);
            done_rec.completed = @max(cur_idx, done_rec.started);
            done_rec.message = "ok";
            if (commitRestoreTask(self, done_rec)) |_| {
                completed_restore_ids.appendAssumeCapacity(tr.id);
                any_completed = true;
            } else |err| {
                std.log.warn("ClusterNode reconcile orphan completed restore failed (will retry): {s}", .{@errorName(err)});
                self.install.meta_reconcile_needed.store(true, .release);
            }
            continue;
        }
        const fenced = cluster_control.fenceTopologyEpoch(self, tr.expected_epoch);
        const refreshed = blk_rf: {
            self.raft_lock.lockUncancelable(self.io);
            defer self.raft_lock.unlock(self.io);
            cur_idx = @max(self.meta.applied_index + 1, cur_idx);
            if (self.meta.restore_tasks.get(tr.id)) |rf| {
                var copy = rf;
                copy.message = "";
                break :blk_rf copy;
            }
            break :blk_rf null;
        };
        const rf = refreshed orelse continue;
        if (rf.decision != 0 or rf.phase == 4 or rf.phase == 5) continue;
        if (rf.cutover_committed) {
            var done_rec = rf;
            done_rec.phase = @intFromEnum(wire.backup.RestorePhase.completed);
            done_rec.completed = @max(cur_idx, done_rec.started);
            done_rec.message = "ok";
            if (commitRestoreTask(self, done_rec)) |_| {
                completed_restore_ids.appendAssumeCapacity(rf.id);
                any_completed = true;
            } else |err| {
                std.log.warn("ClusterNode reconcile orphan completed restore failed (will retry): {s}", .{@errorName(err)});
                self.install.meta_reconcile_needed.store(true, .release);
            }
            continue;
        }
        if (!fenced) continue;
        const was_rebuilding = (rf.phase >= @intFromEnum(wire.backup.RestorePhase.rebuilding));
        var failed = rf;
        failed.phase = @intFromEnum(wire.backup.RestorePhase.failed);
        failed.completed = @max(cur_idx, failed.started);
        failed.message = if (was_rebuilding) "cutover_fenced:coordinator_lost" else "coordinator_lost";
        if (commitRestoreTask(self, failed)) |_| {
            aborted_restore_ids.appendAssumeCapacity(rf.id);
            any_aborted = true;
            if (was_rebuilding) aborted_mid_cutover = true;
        } else |err| {
            std.log.warn("ClusterNode reconcile orphan aborted restore failed (will retry): {s}", .{@errorName(err)});
            self.install.meta_reconcile_needed.store(true, .release);
        }
    }

    if (any_completed or any_aborted) {
        if (cluster_restore.collectLiveClusterNodeIds(self, self.allocator)) |live_nodes| {
            defer self.allocator.free(live_nodes);
            for (completed_restore_ids.items) |rid| {
                cluster_restore.cleanupRestoreStagingAcrossNodes(self, rid, live_nodes);
            }
            for (aborted_restore_ids.items) |rid| {
                cluster_restore.cleanupRestoreStagingAcrossNodes(self, rid, live_nodes);
            }
        } else |err| {
            std.log.warn("ClusterNode reconcile restore staging cleanup failed to list live nodes: {s}", .{@errorName(err)});
            self.install.meta_reconcile_needed.store(true, .release);
        }
        if (any_completed) {
            cluster_restore.unpauseAllLivePlacementsBestEffort(self);
            cluster_control.unfreezeAllLiveShardsIfIdle(self);
            cluster_rebalance.broadcastMetaSync(self);
            cluster_rebalance.reconcileLocalShardsFromMeta(self, true);
        } else if (!aborted_mid_cutover) {
            // Only unfreeze live shards if the aborted coordinator never entered destructive
            // Step 5/6 `.rebuilding` cutover (and `unfreezeLiveShards` also enforces `restore_cutover_fenced`).
            cluster_control.unfreezeAllLiveShardsIfIdle(self);
            cluster_rebalance.broadcastMetaSync(self);
            cluster_rebalance.reconcileLocalShardsFromMeta(self, true);
        }
    }
}

pub fn nextMetaCompletionIndex(self: *ClusterNode, started: u64) u64 {
    return meta_task.nextCompletionIndex(self, started);
}

fn waitMetaStep(self: *ClusterNode, deadline: i96, cancelled: *const std.atomic.Value(bool)) !void {
    return meta_task.waitMetaStep(self, deadline, 30 * std.time.ns_per_ms, cancelled);
}

fn waitBackupTerminal(
    self: *ClusterNode,
    out_env: *envs.Environment,
    task_id: [16]u8,
    wait_terminal: bool,
    call_deadline: i96,
    cancelled: *const std.atomic.Value(bool),
    limits: gw_output.Limits,
) !*gw_output.Encoded {
    const deadline = if (call_deadline > 0) call_deadline else std.Io.Clock.awake.now(self.io).nanoseconds + @as(i96, 30 * std.time.ns_per_s);
    while (true) {
        if (cancelled.load(.acquire)) return error.Cancelled;
        cluster_control.syncMetaFromLeader(self);
        var wire_res: ?wire.backup.BackupResult = null;
        var msg_owned: ?[]u8 = null;
        defer if (msg_owned) |m| out_env.allocator.free(m);
        {
            self.raft_lock.lockUncancelable(self.io);
            defer self.raft_lock.unlock(self.io);
            if (self.meta.backup_tasks.get(task_id)) |rec| {
                var wr = backupTaskToWire(rec, null);
                if (rec.message.len != 0) {
                    msg_owned = try out_env.allocator.dupe(u8, rec.message);
                    wr.message = msg_owned.?;
                }
                wire_res = wr;
            }
        }
        const res = wire_res orelse return error.BackupTaskNotFound;
        if (!wait_terminal or res.isTerminal()) {
            return gw_output.Encoded.backup(out_env, res, limits);
        }
        if (self.mgmt_lock.tryLock()) {
            reconcileOrphanedBackupRestoreTasks(self);
            self.mgmt_lock.unlock(self.io);
        }
        try waitMetaStep(self, deadline, cancelled);
    }
}

fn waitRestoreTerminal(
    self: *ClusterNode,
    out_env: *envs.Environment,
    task_id: [16]u8,
    wait_terminal: bool,
    call_deadline: i96,
    cancelled: *const std.atomic.Value(bool),
    limits: gw_output.Limits,
) !*gw_output.Encoded {
    const deadline = if (call_deadline > 0) call_deadline else std.Io.Clock.awake.now(self.io).nanoseconds + @as(i96, 30 * std.time.ns_per_s);
    while (true) {
        if (cancelled.load(.acquire)) return error.Cancelled;
        cluster_control.syncMetaFromLeader(self);
        var wire_res: ?wire.backup.RestoreResult = null;
        var msg_owned: ?[]u8 = null;
        defer if (msg_owned) |m| out_env.allocator.free(m);
        {
            self.raft_lock.lockUncancelable(self.io);
            defer self.raft_lock.unlock(self.io);
            if (self.meta.restore_tasks.get(task_id)) |rec| {
                var wr = restoreTaskToWire(rec, null);
                if (rec.message.len != 0) {
                    msg_owned = try out_env.allocator.dupe(u8, rec.message);
                    wr.message = msg_owned.?;
                }
                wire_res = wr;
            }
        }
        const res = wire_res orelse return error.RestoreTaskNotFound;
        if (!wait_terminal or res.isTerminal()) {
            return gw_output.Encoded.restore(out_env, res, limits);
        }
        if (self.mgmt_lock.tryLock()) {
            reconcileOrphanedBackupRestoreTasks(self);
            self.mgmt_lock.unlock(self.io);
        }
        try waitMetaStep(self, deadline, cancelled);
    }
}

fn commitBackupTask(self: *ClusterNode, rec: meta_state.BackupTaskRecord) !void {
    try meta_task.commit(self, .{ .put_backup_task = rec }, 10 * std.time.ns_per_s);
}

pub fn commitRestoreTask(self: *ClusterNode, rec: meta_state.RestoreTaskRecord) !void {
    try meta_task.commit(self, .{ .put_restore_task = rec }, 10 * std.time.ns_per_s);
}

pub fn commitTerminalBackupTask(self: *ClusterNode, rec: meta_state.BackupTaskRecord) !void {
    var attempt: u8 = 0;
    var last_err: anyerror = error.MetaLeaderUnavailable;
    while (attempt < 3) : (attempt += 1) {
        if (self.stopping.load(.acquire)) return error.NodeStopped;
        commitBackupTask(self, rec) catch |err| {
            last_err = err;
            if (err == error.OutOfMemory or err == error.NoSpaceLeft) return err;
            const wait_ms: u64 = 50 * (@as(u64, attempt) + 1);
            self.raft_lock.lockUncancelable(self.io);
            if (!self.stopping.load(.acquire)) {
                self.raft_cond.waitTimeout(self.io, &self.raft_lock, .{
                    .duration = .{ .raw = .fromNanoseconds(@intCast(wait_ms * std.time.ns_per_ms)), .clock = .awake },
                }) catch {};
            }
            self.raft_lock.unlock(self.io);
            continue;
        };
        return;
    }
    return last_err;
}

pub fn commitTerminalRestoreTask(self: *ClusterNode, rec: meta_state.RestoreTaskRecord) !void {
    var attempt: u8 = 0;
    var last_err: anyerror = error.MetaLeaderUnavailable;
    while (attempt < 3) : (attempt += 1) {
        if (self.stopping.load(.acquire)) return error.NodeStopped;
        commitRestoreTask(self, rec) catch |err| {
            last_err = err;
            if (err == error.OutOfMemory or err == error.NoSpaceLeft) return err;
            const wait_ms: u64 = 50 * (@as(u64, attempt) + 1);
            self.raft_lock.lockUncancelable(self.io);
            if (!self.stopping.load(.acquire)) {
                self.raft_cond.waitTimeout(self.io, &self.raft_lock, .{
                    .duration = .{ .raw = .fromNanoseconds(@intCast(wait_ms * std.time.ns_per_ms)), .clock = .awake },
                }) catch {};
            }
            self.raft_lock.unlock(self.io);
            continue;
        };
        return;
    }
    return last_err;
}

pub fn callShardLeaderOrVoter(
    self: *ClusterNode,
    a: A,
    shard_id: u64,
    voters: []const t.NodeId,
    payload: []const u8,
    timeout_ns: u64,
    out_source_node: ?*t.NodeId,
) ![]u8 {
    const leader = cluster_control.resolveLiveShardLeader(self, shard_id, voters);
    var cands: std.ArrayList(t.NodeId) = .empty;
    defer cands.deinit(a);
    if (leader != 0) try cands.append(a, leader);
    for (voters) |v| {
        if (!t.has(cands.items, v)) try cands.append(a, v);
    }

    var last_err: anyerror = error.ShardUnavailable;
    for (cands.items) |nid| {
        if (nid == self.node_id) {
            const rep = handlePeerBackupRpc(self, a, payload) catch |err| {
                last_err = err;
                continue;
            };
            if (out_source_node) |sn| sn.* = nid;
            return rep;
        } else {
            const rep = self.rpc.call(nid, .shard_snapshot, payload, timeout_ns) catch |err| {
                last_err = err;
                continue;
            };
            const out = if (a.ptr == self.allocator.ptr) rep else blk: {
                defer self.allocator.free(rep);
                break :blk try a.dupe(u8, rep);
            };
            if (out_source_node) |sn| sn.* = nid;
            return out;
        }
    }
    return last_err;
}

pub fn callSpecificNodeBackupRpc(
    self: *ClusterNode,
    a: A,
    target_node: t.NodeId,
    payload: []const u8,
    timeout_ns: u64,
) ![]u8 {
    if (target_node == self.node_id) {
        return handlePeerBackupRpc(self, a, payload);
    }
    const rep = try self.rpc.call(target_node, .shard_snapshot, payload, timeout_ns);
    if (a.ptr == self.allocator.ptr) return rep;
    defer self.allocator.free(rep);
    return a.dupe(u8, rep);
}

fn releaseSingleShardBackupLeaseBestEffort(self: *ClusterNode, backup_id: [16]u8, st: ShardTarget) void {
    var rw = codec.Writer{ .allocator = self.allocator };
    defer rw.deinit();
    rw.bytes.appendSlice(self.allocator, "BKRL") catch return;
    rw.bytes.appendSlice(self.allocator, &backup_id) catch return;
    rw.int(u64, st.shard_id) catch return;
    for (st.voters) |vid| {
        if (callSpecificNodeBackupRpc(self, self.allocator, vid, rw.bytes.items, 3 * std.time.ns_per_s)) |rep| {
            self.allocator.free(rep);
        } else |_| {}
    }
}

fn releaseBackupLeasesBestEffort(self: *ClusterNode, backup_id: [16]u8, shards: []const ShardTarget) void {
    for (shards) |st| releaseSingleShardBackupLeaseBestEffort(self, backup_id, st);
}

const ShardTarget = struct {
    shard_id: u64,
    kind: []u8,
    range_first: u64,
    range_last: u64,
    voters: []t.NodeId,
    phase1_closed_ts: hlc.Timestamp = 0,
    phase1_applied_index: u64 = 0,
    barrier_index: u64 = 0,
    barrier_commit_ts: hlc.Timestamp = 0,
    expected_fp: [32]u8 = @splat(0),
    captured_node: t.NodeId = 0,

    fn deinit(self: *ShardTarget, a: A) void {
        a.free(self.kind);
        a.free(self.voters);
        self.* = undefined;
    }
};

fn finishBackupExecution(
    self: *ClusterNode,
    a: A,
    repo: *BackupRepo,
    input: wire.backup.BackupInput,
    rec: *meta_state.BackupTaskRecord,
) !void {
    self.backup_state.store(1, .release);
    if (executeOnlineBackup(self, a, repo, input, rec)) |_| {
        const now_sec: u64 = @intCast(@max(@divFloor(std.Io.Clock.real.now(self.io).nanoseconds, std.time.ns_per_s), 0));
        self.backup_last_success_ts_sec.store(now_sec, .release);
        self.backup_state.store(0, .release);
        self.obs.recordLifecycle(.{
            .level = .info,
            .event = .backup_completed,
            .items = rec.total_blobs,
            .outcome = "ok",
        });
    } else |err| {
        self.backup_state.store(2, .release);
        rec.phase = @intFromEnum(wire.backup.BackupPhase.failed);
        rec.completed = nextMetaCompletionIndex(self, rec.started);
        rec.message = @errorName(err);
        commitTerminalBackupTask(self, rec.*) catch |cerr| {
            std.log.warn("ClusterNode backup terminal failed commit failed: {s}", .{@errorName(cerr)});
            self.install.meta_reconcile_needed.store(true, .release);
            return cerr;
        };
        self.obs.recordLifecycle(.{
            .level = .err,
            .event = .backup_failed,
            .outcome = @errorName(err),
        });
    }
}

const AsyncBackupJob = struct {
    node: *ClusterNode,
    domain: [16]u8,
    id: [16]u8,
    live_token: u64,
    repo_path: []u8,
    parent_backup_id: ?[16]u8,
    rec: meta_state.BackupTaskRecord,

    fn deinit(self: *AsyncBackupJob, a: A) void {
        a.free(self.repo_path);
        a.destroy(self);
    }

    pub fn execute(self: *AsyncBackupJob) void {
        const node = self.node;
        const a = node.allocator;
        defer {
            meta_task.LiveTaskGuard.releaseToken(node, self.id, self.live_token);
            self.deinit(a);
        }
        if (node.stopping.load(.acquire)) return;

        node.mgmt_lock.lockUncancelable(node.io);
        defer node.mgmt_lock.unlock(node.io);
        if (node.stopping.load(.acquire)) return;

        const repo_alg: at_rest_cipher.Algorithm = if (node.cipher_handle) |ch| blk_alg: {
            var pk = ch.primaryKey();
            defer pk.wipe();
            break :blk_alg pk.algorithm;
        } else node.plan.encryption_cipher;
        var repo = BackupRepo.openOrInitWithCipher(a, node.io, self.repo_path, node.plan.encryption_kek, repo_alg) catch |err| {
            node.backup_state.store(2, .release);
            self.rec.phase = @intFromEnum(wire.backup.BackupPhase.failed);
            self.rec.completed = nextMetaCompletionIndex(node, self.rec.started);
            self.rec.message = @errorName(err);
            commitTerminalBackupTask(node, self.rec) catch |cerr| {
                std.log.warn("ClusterNode async backup openOrInit terminal commit failed: {s}", .{@errorName(cerr)});
                node.install.meta_reconcile_needed.store(true, .release);
            };
            return;
        };
        defer repo.deinit();

        validateRepoDisjointFromDataDir(node, a, repo.root_dir) catch |err| {
            node.backup_state.store(2, .release);
            self.rec.phase = @intFromEnum(wire.backup.BackupPhase.failed);
            self.rec.completed = nextMetaCompletionIndex(node, self.rec.started);
            self.rec.message = @errorName(err);
            commitTerminalBackupTask(node, self.rec) catch |cerr| {
                std.log.warn("ClusterNode async backup validateRepo terminal commit failed: {s}", .{@errorName(cerr)});
                node.install.meta_reconcile_needed.store(true, .release);
            };
            return;
        };

        const inp = wire.backup.BackupInput{
            .domain = self.domain,
            .id = self.id,
            .repo_path = self.repo_path,
            .parent_backup_id = self.parent_backup_id,
            .wait_terminal = true,
        };
        finishBackupExecution(node, a, &repo, inp, &self.rec) catch |cerr| {
            std.log.warn("ClusterNode async backup finishBackupExecution terminal commit failed: {s}", .{@errorName(cerr)});
            node.install.meta_reconcile_needed.store(true, .release);
        };
    }
};

const AsyncRestoreJob = struct {
    node: *ClusterNode,
    id: [16]u8,
    live_token: u64,
    repo_path: []u8,
    backup_id: [16]u8,
    kinds: [][]u8,
    rec: meta_state.RestoreTaskRecord,

    fn deinit(self: *AsyncRestoreJob, a: A) void {
        a.free(self.repo_path);
        for (self.kinds) |k| a.free(k);
        a.free(self.kinds);
        a.destroy(self);
    }

    pub fn execute(self: *AsyncRestoreJob) void {
        const node = self.node;
        const a = node.allocator;
        defer {
            meta_task.LiveTaskGuard.releaseToken(node, self.id, self.live_token);
            self.deinit(a);
        }
        if (node.stopping.load(.acquire)) return;

        node.mgmt_lock.lockUncancelable(node.io);
        defer node.mgmt_lock.unlock(node.io);
        if (node.stopping.load(.acquire)) return;

        var repo = BackupRepo.openExisting(a, node.io, self.repo_path, node.plan.encryption_kek) catch |err| {
            self.rec.phase = @intFromEnum(wire.backup.RestorePhase.failed);
            self.rec.completed = nextMetaCompletionIndex(node, self.rec.started);
            self.rec.message = @errorName(err);
            commitTerminalRestoreTask(node, self.rec) catch |cerr| {
                std.log.warn("ClusterNode async restore openExisting terminal commit failed: {s}", .{@errorName(cerr)});
                node.install.meta_reconcile_needed.store(true, .release);
            };
            return;
        };
        defer repo.deinit();

        validateRepoDisjointFromDataDir(node, a, repo.root_dir) catch |err| {
            self.rec.phase = @intFromEnum(wire.backup.RestorePhase.failed);
            self.rec.completed = nextMetaCompletionIndex(node, self.rec.started);
            self.rec.message = @errorName(err);
            commitTerminalRestoreTask(node, self.rec) catch |cerr| {
                std.log.warn("ClusterNode async restore validateRepo terminal commit failed: {s}", .{@errorName(cerr)});
                node.install.meta_reconcile_needed.store(true, .release);
            };
            return;
        };

        var manifest = repo.readManifest(a, self.backup_id) catch |err| {
            self.rec.phase = @intFromEnum(wire.backup.RestorePhase.failed);
            self.rec.completed = nextMetaCompletionIndex(node, self.rec.started);
            self.rec.message = @errorName(err);
            commitTerminalRestoreTask(node, self.rec) catch |cerr| {
                std.log.warn("ClusterNode async restore readManifest terminal commit failed: {s}", .{@errorName(cerr)});
                node.install.meta_reconcile_needed.store(true, .release);
            };
            return;
        };
        defer manifest.deinit(a);

        var msg_buf: [128]u8 = undefined;
        cluster_restore.finishRestoreExecution(node, a, &repo, &manifest, self.id, self.kinds, &self.rec, &msg_buf) catch |cerr| {
            std.log.warn("ClusterNode async restore finishRestoreExecution terminal commit failed: {s}", .{@errorName(cerr)});
            node.install.meta_reconcile_needed.store(true, .release);
        };
    }
};

pub fn handleBackupRpc(
    self: *ClusterNode,
    out_env: *envs.Environment,
    call: *const native_session.RequestContext,
    cancelled: *const std.atomic.Value(bool),
    limits: gw_output.Limits,
) !*gw_output.Encoded {
    const CP = wire.iam.ClusterPerms;
    const need_bits: u32 = if (call.method == .get_backup or call.method == .get_restore)
        (CP.cluster_backup | CP.cluster_monitor)
    else
        CP.cluster_backup;
    if ((call.principal.effectiveClusterPerms() & need_bits) == 0) return error.Forbidden;
    const a = self.allocator;
    switch (call.method) {
        .verify_backup => {
            var input = try wire.backup.VerifyInput.read(a, call.input, self.domain);
            defer input.deinit(a);

            var repo = BackupRepo.openExisting(a, self.io, input.repo_path, self.plan.encryption_kek) catch |err| {
                return gw_output.Encoded.verifyBackup(out_env, .{
                    .valid = false,
                    .backup_id = input.backup_id orelse @splat(0),
                    .message = @errorName(err),
                }, limits);
            };
            defer repo.deinit();

            validateRepoDisjointFromDataDir(self, a, repo.root_dir) catch |err| {
                return gw_output.Encoded.verifyBackup(out_env, .{
                    .valid = false,
                    .backup_id = input.backup_id orelse @splat(0),
                    .message = @errorName(err),
                }, limits);
            };

            const rep = repo.verifyBackupFull(a, self.domain, input.backup_id, self.native_env, self.plan.providers) catch |err| {
                return gw_output.Encoded.verifyBackup(out_env, .{
                    .valid = false,
                    .backup_id = input.backup_id orelse @splat(0),
                    .message = @errorName(err),
                }, limits);
            };
            return gw_output.Encoded.verifyBackup(out_env, .{
                .valid = true,
                .backup_id = rep.backup_id,
                .backup_ts = rep.backup_ts,
                .shards = rep.shards,
                .verified_blobs = rep.verified_blobs,
                .verified_bytes = rep.verified_bytes,
                .message = "ok",
            }, limits);
        },
        .get_backup => {
            var input = try wire.backup.BackupInput.read(a, call.input, .get_backup, self.domain);
            defer input.deinit(a);
            return waitBackupTerminal(self, out_env, input.id, input.wait_terminal, call.deadline, cancelled, limits);
        },
        .begin_backup => {
            var input = try wire.backup.BackupInput.read(a, call.input, .begin_backup, self.domain);
            defer input.deinit(a);
            const req_digest = computeBackupRequestDigest(input);

            self.mgmt_lock.lockUncancelable(self.io);
            var mgmt_held = true;
            defer if (mgmt_held) self.mgmt_lock.unlock(self.io);
            cluster_control.syncMetaFromLeader(self);
            cluster_control.reconcileOrphanedLayoutTasks(self);
            reconcileOrphanedBackupRestoreTasks(self);

            var started_idx: u64 = 1;
            var existing_wire: ?wire.backup.BackupResult = null;
            var existing_msg: ?[]u8 = null;
            var occupied = false;
            defer if (existing_msg) |m| out_env.allocator.free(m);
            {
                self.raft_lock.lockUncancelable(self.io);
                defer self.raft_lock.unlock(self.io);
                if (self.meta.backup_tasks.get(input.id)) |existing| {
                    const same = std.mem.eql(u8, &existing.request_digest, &req_digest);
                    var wr = backupTaskToWire(existing, if (same) null else .collision);
                    if (existing.message.len != 0) {
                        existing_msg = try out_env.allocator.dupe(u8, existing.message);
                        wr.message = existing_msg.?;
                    }
                    existing_wire = wr;
                } else {
                    started_idx = @max(self.meta.applied_index + 1, 1);
                    if (self.meta.hasActiveControlPlaneTask()) {
                        occupied = true;
                    }
                }
            }
            if (existing_wire) |wr| {
                if (wr.decision == .accepted and input.wait_terminal and !wr.isTerminal()) {
                    if (mgmt_held) {
                        self.mgmt_lock.unlock(self.io);
                        mgmt_held = false;
                    }
                    return waitBackupTerminal(self, out_env, input.id, true, call.deadline, cancelled, limits);
                }
                return gw_output.Encoded.backup(out_env, wr, limits);
            }
            if (occupied) {
                return gw_output.Encoded.backup(out_env, .{
                    .id = input.id,
                    .decision = .occupied,
                    .phase = .preparing,
                    .started = started_idx,
                    .completed = started_idx,
                    .message = "another control-plane or backup/restore task is active",
                }, limits);
            }

            // Validate `repo_path` (including non-overlap with `self.dir`) and `parent_backup_id` before mutating MetaState.
            const repo_alg: at_rest_cipher.Algorithm = if (self.cipher_handle) |ch| blk_alg: {
                var pk = ch.primaryKey();
                defer pk.wipe();
                break :blk_alg pk.algorithm;
            } else self.plan.encryption_cipher;
            var repo = BackupRepo.openOrInitWithCipher(a, self.io, input.repo_path, self.plan.encryption_kek, repo_alg) catch |err| {
                return gw_output.Encoded.backup(out_env, .{
                    .id = input.id,
                    .decision = .invalid_repo,
                    .phase = .failed,
                    .started = started_idx,
                    .completed = started_idx,
                    .message = @errorName(err),
                }, limits);
            };
            defer repo.deinit();

            validateRepoDisjointFromDataDir(self, a, repo.root_dir) catch |err| {
                return gw_output.Encoded.backup(out_env, .{
                    .id = input.id,
                    .decision = .invalid_repo,
                    .phase = .failed,
                    .started = started_idx,
                    .completed = started_idx,
                    .message = @errorName(err),
                }, limits);
            };

            if (input.parent_backup_id) |pid| {
                var pm = repo.readManifest(a, pid) catch |err| {
                    return gw_output.Encoded.backup(out_env, .{
                        .id = input.id,
                        .decision = .not_found,
                        .phase = .failed,
                        .started = started_idx,
                        .completed = started_idx,
                        .message = @errorName(err),
                    }, limits);
                };
                defer pm.deinit(a);
                if (!std.mem.eql(u8, &pm.domain, &self.domain)) return error.WrongDomain;
            }

            // Register `"LLIV"` coordinator liveness BEFORE submitting `.preparing` to Group 0.
            var live_guard = try meta_task.LiveTaskGuard.acquire(self, input.id);
            defer live_guard.release();

            var rec = meta_state.BackupTaskRecord{
                .id = input.id,
                .request_digest = req_digest,
                .decision = @intFromEnum(wire.backup.Decision.accepted),
                .phase = @intFromEnum(wire.backup.BackupPhase.preparing),
                .started = started_idx,
                .owner_node = self.node_id,
                .owner_boot = self.boot,
            };
            try commitBackupTask(self, rec);

            // Linearizable post-commit `[C-1]` admission verification (`MetaState.apply` drops losers, `ZS-385`).
            {
                var lost_wire: ?wire.backup.BackupResult = null;
                var lost_msg: ?[]u8 = null;
                defer if (lost_msg) |m| out_env.allocator.free(m);
                var we_won = false;
                {
                    self.raft_lock.lockUncancelable(self.io);
                    defer self.raft_lock.unlock(self.io);
                    if (self.meta.backup_tasks.get(input.id)) |committed| {
                        we_won = committed.owner_node == self.node_id and
                            std.mem.eql(u8, &committed.owner_boot, &self.boot) and
                            std.mem.eql(u8, &committed.request_digest, &req_digest);
                        if (!we_won) {
                            const same = std.mem.eql(u8, &committed.request_digest, &req_digest);
                            var wr = backupTaskToWire(committed, if (same) null else .collision);
                            if (committed.message.len != 0) {
                                lost_msg = try out_env.allocator.dupe(u8, committed.message);
                                wr.message = lost_msg.?;
                            }
                            lost_wire = wr;
                        }
                    }
                }
                if (lost_wire) |wr| {
                    if (wr.decision == .accepted and input.wait_terminal and !wr.isTerminal()) {
                        live_guard.release();
                        if (mgmt_held) {
                            self.mgmt_lock.unlock(self.io);
                            mgmt_held = false;
                        }
                        return waitBackupTerminal(self, out_env, input.id, true, call.deadline, cancelled, limits);
                    }
                    return gw_output.Encoded.backup(out_env, wr, limits);
                }
                if (!we_won) {
                    return gw_output.Encoded.backup(out_env, .{
                        .id = input.id,
                        .decision = .occupied,
                        .phase = .preparing,
                        .started = started_idx,
                        .completed = started_idx,
                        .message = "another control-plane or backup/restore task won admission",
                    }, limits);
                }
            }

            if (!input.wait_terminal) {
                const failAsyncStart = struct {
                    fn mark(n: *ClusterNode, r: *meta_state.BackupTaskRecord, e: anyerror) void {
                        n.backup_state.store(2, .release);
                        r.phase = @intFromEnum(wire.backup.BackupPhase.failed);
                        r.completed = nextMetaCompletionIndex(n, r.started);
                        r.message = @errorName(e);
                        commitTerminalBackupTask(n, r.*) catch |cerr| {
                            std.log.warn("ClusterNode async backup start-fail commit failed: {s}", .{@errorName(cerr)});
                            n.install.meta_reconcile_needed.store(true, .release);
                        };
                    }
                }.mark;
                if (self.stopping.load(.acquire)) {
                    failAsyncStart(self, &rec, error.NodeStopped);
                    return error.NodeStopped;
                }
                var job_owned = true;
                const job = a.create(AsyncBackupJob) catch |err| {
                    failAsyncStart(self, &rec, err);
                    return err;
                };
                errdefer if (job_owned) a.destroy(job);
                const rp_copy = a.dupe(u8, input.repo_path) catch |err| {
                    failAsyncStart(self, &rec, err);
                    return err;
                };
                errdefer if (job_owned) a.free(rp_copy);
                job.* = .{
                    .node = self,
                    .domain = input.domain,
                    .id = input.id,
                    .live_token = live_guard.token,
                    .repo_path = rp_copy,
                    .parent_backup_id = input.parent_backup_id,
                    .rec = rec,
                };
                if (meta_task.spawnAsyncJob(self, AsyncBackupJob, job)) |_| {
                    job_owned = false;
                    _ = live_guard.transfer();
                    self.mgmt_lock.unlock(self.io);
                    mgmt_held = false;
                    return gw_output.Encoded.backup(out_env, backupTaskToWire(rec, null), limits);
                } else |spawn_err| {
                    job_owned = false;
                    a.free(rp_copy);
                    a.destroy(job);
                    failAsyncStart(self, &rec, spawn_err);
                    return spawn_err;
                }
            }

            try finishBackupExecution(self, a, &repo, input, &rec);
            return gw_output.Encoded.backup(out_env, backupTaskToWire(rec, null), limits);
        },
        .get_restore => {
            var input = try wire.backup.RestoreInput.read(a, call.input, .get_restore, self.domain);
            defer input.deinit(a);
            return waitRestoreTerminal(self, out_env, input.id, input.wait_terminal, call.deadline, cancelled, limits);
        },
        .begin_restore => {
            var input = try wire.backup.RestoreInput.read(a, call.input, .begin_restore, self.domain);
            defer input.deinit(a);
            const req_digest = computeRestoreRequestDigest(input);

            self.mgmt_lock.lockUncancelable(self.io);
            var mgmt_held = true;
            defer if (mgmt_held) self.mgmt_lock.unlock(self.io);
            cluster_control.syncMetaFromLeader(self);
            cluster_control.reconcileOrphanedLayoutTasks(self);
            reconcileOrphanedBackupRestoreTasks(self);

            var started_idx: u64 = 1;
            var existing_wire: ?wire.backup.RestoreResult = null;
            var existing_msg: ?[]u8 = null;
            var occupied = false;
            defer if (existing_msg) |m| out_env.allocator.free(m);
            {
                self.raft_lock.lockUncancelable(self.io);
                defer self.raft_lock.unlock(self.io);
                if (self.meta.restore_tasks.get(input.id)) |existing| {
                    const same = std.mem.eql(u8, &existing.request_digest, &req_digest);
                    var wr = restoreTaskToWire(existing, if (same) null else .collision);
                    if (existing.message.len != 0) {
                        existing_msg = try out_env.allocator.dupe(u8, existing.message);
                        wr.message = existing_msg.?;
                    }
                    existing_wire = wr;
                } else {
                    started_idx = @max(self.meta.applied_index + 1, 1);
                    if (self.meta.hasActiveControlPlaneTask()) {
                        occupied = true;
                    }
                }
            }
            if (existing_wire) |wr| {
                if (wr.decision == .accepted and input.wait_terminal and !wr.isTerminal()) {
                    if (mgmt_held) {
                        self.mgmt_lock.unlock(self.io);
                        mgmt_held = false;
                    }
                    return waitRestoreTerminal(self, out_env, input.id, true, call.deadline, cancelled, limits);
                }
                return gw_output.Encoded.restore(out_env, wr, limits);
            }
            if (occupied) {
                return gw_output.Encoded.restore(out_env, .{
                    .id = input.id,
                    .decision = .occupied,
                    .phase = .preparing,
                    .started = started_idx,
                    .completed = started_idx,
                    .message = "another control-plane or backup/restore task is active",
                }, limits);
            }

            // Mandatory fail-closed pre-flight deep verification BEFORE mutating any cluster state!
            var repo = BackupRepo.openExisting(a, self.io, input.repo_path, self.plan.encryption_kek) catch |err| {
                const dec: wire.backup.Decision = switch (err) {
                    error.RepoNotFound => .not_found,
                    error.MissingEncryptionKey, error.InvalidMasterKey, error.CorruptKeyEnvelope, error.PlaintextFileInEncryptedStore => .corrupt,
                    else => .invalid_repo,
                };
                return gw_output.Encoded.restore(out_env, .{
                    .id = input.id,
                    .decision = dec,
                    .phase = .failed,
                    .started = started_idx,
                    .completed = started_idx,
                    .message = @errorName(err),
                }, limits);
            };
            defer repo.deinit();

            validateRepoDisjointFromDataDir(self, a, repo.root_dir) catch |err| {
                return gw_output.Encoded.restore(out_env, .{
                    .id = input.id,
                    .decision = .invalid_repo,
                    .phase = .failed,
                    .started = started_idx,
                    .completed = started_idx,
                    .message = @errorName(err),
                }, limits);
            };

            const ver = repo.verifyBackupFull(a, self.domain, input.backup_id, self.native_env, self.plan.providers) catch |err| {
                if (err == error.WrongDomain) return error.WrongDomain;
                const dec: wire.backup.Decision = switch (err) {
                    error.BackupNotFound => .not_found,
                    error.IncompatibleSchema => .incompatible_schema,
                    else => .corrupt,
                };
                return gw_output.Encoded.restore(out_env, .{
                    .id = input.id,
                    .decision = dec,
                    .phase = .failed,
                    .started = started_idx,
                    .completed = started_idx,
                    .message = @errorName(err),
                }, limits);
            };

            var manifest = try repo.readManifest(a, ver.backup_id);
            defer manifest.deinit(a);

            // Validate selected `kinds` exist in the manifest before accepting task.
            for (input.kinds) |req_kind| {
                var found_kind = false;
                for (manifest.schemas) |se| {
                    if (std.mem.eql(u8, se.kind, req_kind)) {
                        found_kind = true;
                        break;
                    }
                }
                if (!found_kind) {
                    return gw_output.Encoded.restore(out_env, .{
                        .id = input.id,
                        .decision = .not_found,
                        .phase = .failed,
                        .backup_id = manifest.backup_id,
                        .backup_ts = manifest.backup_ts,
                        .started = started_idx,
                        .completed = started_idx,
                        .message = "requested kind not present in backup manifest",
                    }, limits);
                }
            }

            var live_guard = try meta_task.LiveTaskGuard.acquire(self, input.id);
            defer live_guard.release();

            const captured_topo_epoch = blk_ep: {
                self.raft_lock.lockUncancelable(self.io);
                defer self.raft_lock.unlock(self.io);
                break :blk_ep self.meta.topology_epoch;
            };
            var rec = meta_state.RestoreTaskRecord{
                .id = input.id,
                .request_digest = req_digest,
                .decision = @intFromEnum(wire.backup.Decision.accepted),
                .phase = @intFromEnum(wire.backup.RestorePhase.installing),
                .backup_id = manifest.backup_id,
                .backup_ts = manifest.backup_ts,
                .started = started_idx,
                .owner_node = self.node_id,
                .owner_boot = self.boot,
                .expected_epoch = captured_topo_epoch,
            };
            try commitRestoreTask(self, rec);

            // Linearizable post-commit `[C-1]` admission verification (`MetaState.apply` drops losers, `ZS-385`).
            {
                var lost_wire: ?wire.backup.RestoreResult = null;
                var lost_msg: ?[]u8 = null;
                defer if (lost_msg) |m| out_env.allocator.free(m);
                var we_won = false;
                {
                    self.raft_lock.lockUncancelable(self.io);
                    defer self.raft_lock.unlock(self.io);
                    if (self.meta.restore_tasks.get(input.id)) |committed| {
                        we_won = committed.owner_node == self.node_id and
                            std.mem.eql(u8, &committed.owner_boot, &self.boot) and
                            std.mem.eql(u8, &committed.request_digest, &req_digest);
                        if (!we_won) {
                            const same = std.mem.eql(u8, &committed.request_digest, &req_digest);
                            var wr = restoreTaskToWire(committed, if (same) null else .collision);
                            if (committed.message.len != 0) {
                                lost_msg = try out_env.allocator.dupe(u8, committed.message);
                                wr.message = lost_msg.?;
                            }
                            lost_wire = wr;
                        } else {
                            rec.expected_epoch = self.meta.topology_epoch;
                        }
                    }
                }
                if (lost_wire) |wr| {
                    if (wr.decision == .accepted and input.wait_terminal and !wr.isTerminal()) {
                        live_guard.release();
                        if (mgmt_held) {
                            self.mgmt_lock.unlock(self.io);
                            mgmt_held = false;
                        }
                        return waitRestoreTerminal(self, out_env, input.id, true, call.deadline, cancelled, limits);
                    }
                    return gw_output.Encoded.restore(out_env, wr, limits);
                }
                if (!we_won) {
                    return gw_output.Encoded.restore(out_env, .{
                        .id = input.id,
                        .decision = .occupied,
                        .phase = .preparing,
                        .started = started_idx,
                        .completed = started_idx,
                        .message = "another control-plane or backup/restore task won admission",
                    }, limits);
                }
            }

            if (!input.wait_terminal) {
                const failAsyncStart = struct {
                    fn mark(n: *ClusterNode, r: *meta_state.RestoreTaskRecord, e: anyerror) void {
                        r.phase = @intFromEnum(wire.backup.RestorePhase.failed);
                        r.completed = nextMetaCompletionIndex(n, r.started);
                        r.message = @errorName(e);
                        commitTerminalRestoreTask(n, r.*) catch |cerr| {
                            std.log.warn("ClusterNode async restore start-fail commit failed: {s}", .{@errorName(cerr)});
                            n.install.meta_reconcile_needed.store(true, .release);
                        };
                    }
                }.mark;
                if (self.stopping.load(.acquire)) {
                    failAsyncStart(self, &rec, error.NodeStopped);
                    return error.NodeStopped;
                }
                var job_owned = true;
                const job = a.create(AsyncRestoreJob) catch |err| {
                    failAsyncStart(self, &rec, err);
                    return err;
                };
                errdefer if (job_owned) a.destroy(job);
                const rp_copy = a.dupe(u8, input.repo_path) catch |err| {
                    failAsyncStart(self, &rec, err);
                    return err;
                };
                errdefer if (job_owned) a.free(rp_copy);
                const kinds_copy = a.alloc([]u8, input.kinds.len) catch |err| {
                    failAsyncStart(self, &rec, err);
                    return err;
                };
                var k_built: usize = 0;
                errdefer if (job_owned) {
                    for (kinds_copy[0..k_built]) |kc| a.free(kc);
                    a.free(kinds_copy);
                };
                for (input.kinds, 0..) |k, idx| {
                    kinds_copy[idx] = a.dupe(u8, k) catch |err| {
                        failAsyncStart(self, &rec, err);
                        return err;
                    };
                    k_built = idx + 1;
                }
                job.* = .{
                    .node = self,
                    .id = input.id,
                    .live_token = live_guard.token,
                    .repo_path = rp_copy,
                    .backup_id = manifest.backup_id,
                    .kinds = kinds_copy,
                    .rec = rec,
                };
                if (meta_task.spawnAsyncJob(self, AsyncRestoreJob, job)) |_| {
                    job_owned = false;
                    _ = live_guard.transfer();
                    self.mgmt_lock.unlock(self.io);
                    mgmt_held = false;
                    return gw_output.Encoded.restore(out_env, restoreTaskToWire(rec, null), limits);
                } else |spawn_err| {
                    job_owned = false;
                    for (kinds_copy) |kc| a.free(kc);
                    a.free(kinds_copy);
                    a.free(rp_copy);
                    a.destroy(job);
                    failAsyncStart(self, &rec, spawn_err);
                    return spawn_err;
                }
            }

            var msg_buf: [128]u8 = undefined;
            try cluster_restore.finishRestoreExecution(self, a, &repo, &manifest, input.id, input.kinds, &rec, &msg_buf);
            return gw_output.Encoded.restore(out_env, restoreTaskToWire(rec, null), limits);
        },
        else => return error.UnsupportedMethod,
    }
}

fn observeClockOnVoters(self: *ClusterNode, voters: []const t.NodeId, ts: hlc.Timestamp) void {
    var cw = codec.Writer{ .allocator = self.allocator };
    defer cw.deinit();
    cw.bytes.appendSlice(self.allocator, "BKCL") catch return;
    cw.int(u64, ts) catch return;
    for (voters) |vid| {
        if (callSpecificNodeBackupRpc(self, self.allocator, vid, cw.bytes.items, 3 * std.time.ns_per_s)) |rep| {
            self.allocator.free(rep);
        } else |_| {}
    }
}

fn executeOnlineBackup(
    self: *ClusterNode,
    a: A,
    repo: *BackupRepo,
    input: wire.backup.BackupInput,
    rec: *meta_state.BackupTaskRecord,
) !void {
    cluster_control.syncMetaFromLeader(self);
    try cluster_control.syncSchemasFromMeta(self);

    var meta_epoch: u64 = 0;
    var schemas: std.ArrayList(backup_repo.SchemaEntry) = .empty;
    defer {
        for (schemas.items) |*s| s.deinit(a);
        schemas.deinit(a);
    }
    var targets: std.ArrayList(ShardTarget) = .empty;
    defer {
        for (targets.items) |*st| st.deinit(a);
        targets.deinit(a);
    }

    {
        self.raft_lock.lockUncancelable(self.io);
        defer self.raft_lock.unlock(self.io);
        meta_epoch = self.meta.topology_epoch;

        var sit = self.meta.schemas.valueIterator();
        while (sit.next()) |sr| {
            const kc = try a.dupe(u8, sr.kind);
            errdefer a.free(kc);
            const sb = try a.dupe(u8, sr.schema_bytes);
            errdefer a.free(sb);
            try schemas.append(a, .{
                .kind = kc,
                .fingerprint = sr.fingerprint,
                .schema_bytes = sb,
                .revision = sr.revision,
            });
        }

        var pit = self.meta.placements.valueIterator();
        while (pit.next()) |p| {
            const kc = try a.dupe(u8, p.kind);
            errdefer a.free(kc);
            const vc = try a.dupe(t.NodeId, p.voters);
            errdefer a.free(vc);
            try targets.append(a, .{
                .shard_id = p.shard_id,
                .kind = kc,
                .range_first = p.range_first,
                .range_last = p.range_last,
                .voters = vc,
            });
        }
    }

    // Include active bootstrap schemas from `self.schemas` not yet present in `self.meta.schemas`.
    {
        var extra_retained: std.ArrayList(*source_schema.Schema) = .empty;
        defer {
            for (extra_retained.items) |s| s.release();
            extra_retained.deinit(a);
        }
        {
            self.schema_lock.lockUncancelable(self.io);
            defer self.schema_lock.unlock(self.io);
            var kit = self.schemas.iterator();
            while (kit.next()) |kv| {
                var already = false;
                for (schemas.items) |se| {
                    if (std.mem.eql(u8, se.kind, kv.key_ptr.*)) {
                        already = true;
                        break;
                    }
                }
                if (!already) {
                    const ret = try kv.value_ptr.*.retain();
                    errdefer ret.release();
                    try extra_retained.append(a, ret);
                }
            }
        }
        for (extra_retained.items) |s| {
            const kc = try a.dupe(u8, s.kind);
            errdefer a.free(kc);
            const sb = try schema_def.Definition.encodeSingleSchema(a, s);
            errdefer a.free(sb);
            try schemas.append(a, .{
                .kind = kc,
                .fingerprint = s.fingerprint,
                .schema_bytes = sb,
                .revision = 1,
            });
        }
    }

    std.mem.sort(backup_repo.SchemaEntry, schemas.items, {}, struct {
        fn less(_: void, x: backup_repo.SchemaEntry, y: backup_repo.SchemaEntry) bool {
            return std.mem.order(u8, x.kind, y.kind) == .lt;
        }
    }.less);
    std.mem.sort(ShardTarget, targets.items, {}, struct {
        fn less(_: void, x: ShardTarget, y: ShardTarget) bool {
            return x.shard_id < y.shard_id;
        }
    }.less);

    defer releaseBackupLeasesBestEffort(self, input.id, targets.items);

    // Phase 1 (`"BKPR"`): arm eviction-freeze lease on every shard leader & gather `phase1_closed_ts`
    // in bounded-parallel across shards (`ZS-318`).
    {
        const Phase1Ctx = struct {
            node: *ClusterNode,
            alloc: A,
            backup_id: [16]u8,
            targets: []ShardTarget,

            fn prepareOne(ctx: *const @This(), idx: usize) !void {
                const st = &ctx.targets[idx];
                const alloc = ctx.alloc;
                var pw = codec.Writer{ .allocator = alloc };
                defer pw.deinit();
                try pw.bytes.appendSlice(alloc, "BKPR");
                try pw.bytes.appendSlice(alloc, &ctx.backup_id);
                try pw.int(u64, st.shard_id);
                try pw.int(u64, phase1_lease_ns);

                const rep = try callShardLeaderOrVoter(ctx.node, alloc, st.shard_id, st.voters, pw.bytes.items, 15 * std.time.ns_per_s, &st.captured_node);
                defer alloc.free(rep);
                var r = codec.Reader{ .bytes = rep };
                const closed_ts = try r.int(u64);
                st.phase1_applied_index = try r.int(u64);
                _ = try r.int(u64); // applied_term
                st.expected_fp = (try r.take(32))[0..32].*;
                try r.end();
                st.phase1_closed_ts = closed_ts;
            }
        };
        const p1_ctx = Phase1Ctx{
            .node = self,
            .alloc = a,
            .backup_id = input.id,
            .targets = targets.items,
        };
        try runBoundedParallel(self.io, targets.items.len, max_backup_parallel_workers, &p1_ctx, Phase1Ctx.prepareOne);
    }
    var max_phase1_ts: hlc.Timestamp = 0;
    for (targets.items) |st| {
        if (st.phase1_closed_ts > max_phase1_ts) max_phase1_ts = st.phase1_closed_ts;
    }

    // Mint cluster-wide `backup_ts >= max(clock.now(), max_phase1_ts)`.
    const local_now = try self.raft_host.clock.now();
    const backup_ts: hlc.Timestamp = @max(local_now, max_phase1_ts);
    _ = try self.raft_host.clock.observeCommitted(backup_ts);

    rec.phase = @intFromEnum(wire.backup.BackupPhase.capturing);
    rec.backup_ts = backup_ts;
    rec.shards = @intCast(targets.items.len);
    try commitBackupTask(self, rec.*);

    // Observe `backup_ts` on voters' HLC clocks (`"BKCL"` — never mutates `closed_ts`!) and
    // commit a linearizable `BRSHDBAR` quorum barrier (`st.barrier_commit_ts >= backup_ts`) on
    // every shard in bounded-parallel (`ZS-318`), recording its exact Raft log `st.barrier_index`
    // so no deposed minority leader can ever satisfy `waitBackupCutReady`!
    {
        const BarrierCtx = struct {
            node: *ClusterNode,
            alloc: A,
            backup_ts: hlc.Timestamp,
            targets: []ShardTarget,

            fn commitOne(ctx: *const @This(), idx: usize) !void {
                const st = &ctx.targets[idx];
                const alloc = ctx.alloc;
                const barrier = try shard_codec.encodeBackupBarrier(alloc, st.shard_id);
                defer barrier.release();
                var attempt: usize = 0;
                while (true) : (attempt += 1) {
                    observeClockOnVoters(ctx.node, st.voters, ctx.backup_ts);
                    var outcomes: std.ArrayList(shard_state.ItemOutcome) = .empty;
                    defer outcomes.deinit(alloc);
                    const commit_ts = try ctx.node.submitToShardLeader(st.shard_id, barrier, 15 * std.time.ns_per_s, &outcomes);
                    if (outcomes.items.len == 1 and outcomes.items[0].hlc_ts >= ctx.backup_ts and outcomes.items[0].shard_index > 0) {
                        st.barrier_index = outcomes.items[0].shard_index;
                        st.barrier_commit_ts = @max(commit_ts, outcomes.items[0].hlc_ts);
                        break;
                    }
                    if (attempt >= 4) return error.ClockSyncFailed;
                }
            }
        };
        const bar_ctx = BarrierCtx{
            .node = self,
            .alloc = a,
            .backup_ts = backup_ts,
            .targets = targets.items,
        };
        try runBoundedParallel(self.io, targets.items.len, max_backup_parallel_workers, &bar_ctx, BarrierCtx.commitOne);
    }

    // Re-check `MetaState.topology_epoch` so concurrent layout/schema changes cannot race the cut.
    cluster_control.syncMetaFromLeader(self);
    try cluster_control.syncSchemasFromMeta(self);
    {
        self.raft_lock.lockUncancelable(self.io);
        defer self.raft_lock.unlock(self.io);
        if (self.meta.topology_epoch != meta_epoch) return error.TopologyChangedDuringBackup;
    }

    // Derive domain-separated HMAC subkey once (NEVER send raw repository DEK over PeerRpc!).
    var hmac_subkey: ?[32]u8 = if (repo.primaryKey()) |rk| rk.deriveSubkey("zs-backup-blob-id-v1") else null;
    defer if (hmac_subkey) |*sk| std.crypto.secureZero(u8, sk);

    // Phase 2a (`"BKPN"` across ALL shards FIRST, bounded-parallel (`ZS-318`)): pin `@backup_ts`
    // and collect chunk digests across all shards before uploading `.brb` chunks so Phase-1 leases never expire!
    const shard_entries_opt = try a.alloc(?backup_repo.ShardEntry, targets.items.len);
    @memset(shard_entries_opt, null);
    defer {
        for (shard_entries_opt) |*slot| {
            if (slot.*) |*se| se.deinit(a);
        }
        a.free(shard_entries_opt);
    }

    {
        const PinCtx = struct {
            node: *ClusterNode,
            alloc: A,
            backup_id: [16]u8,
            backup_ts: hlc.Timestamp,
            hmac_subkey: *const ?[32]u8,
            targets: []ShardTarget,
            entries_opt: []?backup_repo.ShardEntry,

            fn pinOne(ctx: *const @This(), idx: usize) !void {
                const st = &ctx.targets[idx];
                const alloc = ctx.alloc;
                var nw = codec.Writer{ .allocator = alloc };
                defer {
                    std.crypto.secureZero(u8, nw.bytes.items);
                    nw.deinit();
                }
                try nw.bytes.appendSlice(alloc, "BKPN");
                try nw.bytes.appendSlice(alloc, &ctx.backup_id);
                try nw.int(u64, st.shard_id);
                try nw.int(u64, @max(st.phase1_applied_index, st.barrier_index));
                try nw.int(u64, @max(ctx.backup_ts, st.barrier_commit_ts));
                try nw.int(u64, ctx.backup_ts);
                try nw.bytes.appendSlice(alloc, &st.expected_fp);
                try nw.int(u8, @intFromBool(ctx.hmac_subkey.* != null));
                if (ctx.hmac_subkey.*) |*sk| {
                    try nw.bytes.appendSlice(alloc, sk);
                }

                const cap_rep = if (st.captured_node != 0)
                    callSpecificNodeBackupRpc(ctx.node, alloc, st.captured_node, nw.bytes.items, 30 * std.time.ns_per_s) catch
                        try callShardLeaderOrVoter(ctx.node, alloc, st.shard_id, st.voters, nw.bytes.items, 30 * std.time.ns_per_s, &st.captured_node)
                else
                    try callShardLeaderOrVoter(ctx.node, alloc, st.shard_id, st.voters, nw.bytes.items, 30 * std.time.ns_per_s, &st.captured_node);
                defer alloc.free(cap_rep);

                var cr = codec.Reader{ .bytes = cap_rep };
                const app_idx = try cr.int(u64);
                const app_term = try cr.int(u64);
                const live_cnt = try cr.int(u64);
                const tomb_cnt = try cr.int(u64);
                const state_bid = (try cr.take(32))[0..32].*;
                const state_rlen = try cr.int(u64);
                const n_parts = try cr.count(12);

                const part_entries = try alloc.alloc(backup_repo.PartEntry, n_parts);
                var built_parts: usize = 0;
                errdefer {
                    for (part_entries[0..built_parts]) |*pe| pe.deinit(alloc);
                    alloc.free(part_entries);
                }
                for (part_entries) |*pe| {
                    const pid = try cr.int(u32);
                    const ptotal = try cr.int(u64);
                    const n_chunks = try cr.count(36);
                    const chunks = try alloc.alloc(backup_repo.ChunkRef, n_chunks);
                    errdefer alloc.free(chunks);
                    for (chunks) |*cref| {
                        const bid = (try cr.take(32))[0..32].*;
                        const clen = try cr.int(u32);
                        cref.* = .{ .blob_id = bid, .raw_len = clen };
                    }
                    pe.* = .{
                        .part_id = pid,
                        .total_bytes = ptotal,
                        .chunks = chunks,
                    };
                    built_parts += 1;
                }
                try cr.end();

                const kind_copy = try alloc.dupe(u8, st.kind);
                ctx.entries_opt[idx] = .{
                    .shard_id = st.shard_id,
                    .kind = kind_copy,
                    .range_first = st.range_first,
                    .range_last = st.range_last,
                    .applied_index = app_idx,
                    .applied_term = app_term,
                    .live_count = live_cnt,
                    .tombstone_count = tomb_cnt,
                    .state_blob_id = state_bid,
                    .state_raw_len = state_rlen,
                    .parts = part_entries,
                };
            }
        };
        const pin_ctx = PinCtx{
            .node = self,
            .alloc = a,
            .backup_id = input.id,
            .backup_ts = backup_ts,
            .hmac_subkey = &hmac_subkey,
            .targets = targets.items,
            .entries_opt = shard_entries_opt,
        };
        try runBoundedParallel(self.io, targets.items.len, max_backup_parallel_workers, &pin_ctx, PinCtx.pinOne);
    }

    const shard_entries = try a.alloc(backup_repo.ShardEntry, targets.items.len);
    var transferred_entries: usize = 0;
    defer {
        for (shard_entries[0..transferred_entries]) |*se| se.deinit(a);
        a.free(shard_entries);
    }
    for (shard_entries_opt, 0..) |*slot, idx| {
        shard_entries[idx] = slot.*.?;
        slot.* = null;
        transferred_entries = idx + 1;
    }

    // Phase 2b (`"BKCH"` missing-chunk pull + per-shard `"BKRL"` release, bounded-parallel across shards):
    rec.phase = @intFromEnum(wire.backup.BackupPhase.uploading);
    try commitBackupTask(self, rec.*);

    const ShardUploadTotals = struct {
        total_blobs: u64 = 0,
        new_blobs: u64 = 0,
        reused_blobs: u64 = 0,
        total_bytes: u64 = 0,
        new_bytes: u64 = 0,
    };
    const per_shard_totals = try a.alloc(ShardUploadTotals, targets.items.len);
    defer a.free(per_shard_totals);
    @memset(per_shard_totals, .{});

    const UploadCtx = struct {
        node: *ClusterNode,
        alloc: A,
        repo: *BackupRepo,
        backup_id: [16]u8,
        targets: []const ShardTarget,
        entries: []const backup_repo.ShardEntry,
        totals: []ShardUploadTotals,

        fn uploadOne(ctx: *const @This(), idx: usize) !void {
            const st = ctx.targets[idx];
            const se = ctx.entries[idx];
            var tot = ShardUploadTotals{};
            const alloc = ctx.alloc;

            const state_len = se.state_raw_len;
            tot.total_blobs += 1;
            tot.total_bytes += se.state_raw_len;
            if (ctx.repo.hasBlob(se.state_blob_id, state_len)) {
                tot.reused_blobs += 1;
            } else {
                // Stream `BRSHARD4` directly through `BackupRepo.beginBlobStream` in `<= 4 MiB`
                // slices (zero contiguous full-state RAM buffer, 64 KiB streaming `BREAT001`, `ZS-355`).
                var state_stream = try ctx.repo.beginBlobStream(se.state_blob_id, se.state_raw_len);
                defer state_stream.deinit();
                var soff: u64 = 0;
                while (soff < state_len) {
                    const slen: usize = @intCast(@min(state_len - soff, backup_repo.canonical_chunk_bytes));
                    var cw = codec.Writer{ .allocator = alloc };
                    defer cw.deinit();
                    try cw.bytes.appendSlice(alloc, "BKCH");
                    try cw.bytes.appendSlice(alloc, &ctx.backup_id);
                    try cw.int(u64, st.shard_id);
                    try cw.int(u32, 0); // `part_id == 0` -> pinned `BRSHARD2` state slice
                    try cw.int(u64, soff);
                    try cw.int(u32, @intCast(slen));

                    const state_slice = try callSpecificNodeBackupRpc(ctx.node, alloc, st.captured_node, cw.bytes.items, 30 * std.time.ns_per_s);
                    defer {
                        std.crypto.secureZero(u8, state_slice);
                        alloc.free(state_slice);
                    }
                    if (state_slice.len != slen) return error.CorruptBackupBlob;
                    try state_stream.write(state_slice);
                    soff += slen;
                }
                const put_st = try state_stream.finish();
                if (put_st.was_new) {
                    tot.new_blobs += 1;
                    tot.new_bytes += se.state_raw_len;
                } else {
                    tot.reused_blobs += 1;
                }
            }

            for (se.parts) |pe| {
                var chunk_offset: u64 = 0;
                for (pe.chunks) |cref| {
                    tot.total_blobs += 1;
                    tot.total_bytes += cref.raw_len;
                    if (ctx.repo.hasBlob(cref.blob_id, cref.raw_len)) {
                        tot.reused_blobs += 1;
                    } else {
                        var cw = codec.Writer{ .allocator = alloc };
                        defer cw.deinit();
                        try cw.bytes.appendSlice(alloc, "BKCH");
                        try cw.bytes.appendSlice(alloc, &ctx.backup_id);
                        try cw.int(u64, st.shard_id);
                        try cw.int(u32, pe.part_id);
                        try cw.int(u64, chunk_offset);
                        try cw.int(u32, cref.raw_len);

                        const raw_chunk = try callSpecificNodeBackupRpc(ctx.node, alloc, st.captured_node, cw.bytes.items, 30 * std.time.ns_per_s);
                        defer {
                            std.crypto.secureZero(u8, raw_chunk);
                            alloc.free(raw_chunk);
                        }
                        const put_rc = try ctx.repo.putBlobWithKnownId(cref.blob_id, raw_chunk);
                        if (put_rc.was_new) {
                            tot.new_blobs += 1;
                            tot.new_bytes += cref.raw_len;
                        } else {
                            tot.reused_blobs += 1;
                        }
                    }
                    chunk_offset += cref.raw_len;
                }
            }

            // Release this shard's pin & `backup_state_bytes` immediately after upload finishes.
            releaseSingleShardBackupLeaseBestEffort(ctx.node, ctx.backup_id, st);
            ctx.totals[idx] = tot;
        }
    };
    const upload_ctx = UploadCtx{
        .node = self,
        .alloc = a,
        .repo = repo,
        .backup_id = input.id,
        .targets = targets.items,
        .entries = shard_entries,
        .totals = per_shard_totals,
    };
    try runBoundedParallel(self.io, targets.items.len, max_backup_parallel_workers, &upload_ctx, UploadCtx.uploadOne);

    var total_blobs: u64 = 0;
    var new_blobs: u64 = 0;
    var reused_blobs: u64 = 0;
    var total_bytes: u64 = 0;
    var new_bytes: u64 = 0;
    for (per_shard_totals) |t_sh| {
        total_blobs += t_sh.total_blobs;
        new_blobs += t_sh.new_blobs;
        reused_blobs += t_sh.reused_blobs;
        total_bytes += t_sh.total_bytes;
        new_bytes += t_sh.new_bytes;
    }

    const created_ns: u64 = @intCast(@max(std.Io.Clock.real.now(self.io).nanoseconds, 0));
    try repo.writeManifest(.{
        .backup_id = input.id,
        .parent_backup_id = input.parent_backup_id,
        .domain = self.domain,
        .backup_ts = backup_ts,
        .created_unix_ns = created_ns,
        .meta_epoch = meta_epoch,
        .schemas = schemas.items,
        .shards = shard_entries,
        .total_blobs = total_blobs,
        .new_blobs = new_blobs,
        .reused_blobs = reused_blobs,
        .total_bytes = total_bytes,
        .new_bytes = new_bytes,
    });

    rec.phase = @intFromEnum(wire.backup.BackupPhase.completed);
    rec.total_blobs = total_blobs;
    rec.new_blobs = new_blobs;
    rec.reused_blobs = reused_blobs;
    rec.total_bytes = total_bytes;
    rec.new_bytes = new_bytes;
    rec.completed = nextMetaCompletionIndex(self, rec.started);
    rec.message = "ok";
    try commitBackupTask(self, rec.*);
}


test "ZS-316 runBoundedParallel executes all items and propagates first error cleanly" {
    const io = std.testing.io;
    const SumCtx = struct {
        hits: [16]std.atomic.Value(u32) = @splat(.init(0)),
        fail_at: ?usize = null,
        fn work(ctx: *@This(), idx: usize) !void {
            if (ctx.fail_at) |fi| if (idx == fi) return error.CorruptBackupBlob;
            _ = ctx.hits[idx].fetchAdd(1, .monotonic);
        }
    };
    var ok_ctx = SumCtx{};
    try runBoundedParallel(io, 16, max_backup_parallel_workers, &ok_ctx, SumCtx.work);
    for (&ok_ctx.hits) |*h| try std.testing.expectEqual(@as(u32, 1), h.load(.acquire));

    var err_ctx = SumCtx{ .fail_at = 5 };
    try std.testing.expectError(error.CorruptBackupBlob, runBoundedParallel(io, 16, max_backup_parallel_workers, &err_ctx, SumCtx.work));
}
