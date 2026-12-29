//! Cohesive state/mutex sub-components owned by `ClusterNode` (`ZS-315`).
//! Each component encapsulates its own fields, locks, lifecycle, and cleanup
//! so `ClusterNode` composes independent units rather than raw mutex/field bags.
const std = @import("std");
const A = std.mem.Allocator;
const t = @import("../consensus/types.zig");
const shard_worker = @import("shard_worker.zig");
const ShardWorker = shard_worker.ShardWorker;
const shared_wal = @import("../journal/shared_wal.zig");

/// Wait on `cond` for at most `timeout_ns` on the monotonic awake clock,
/// explicitly absorbing normal `error.Timeout` (and `error.Canceled` on shutdown)
/// without repeating multi-line `std.Io.Timeout` boilerplate at every wait loop.
pub fn waitTimeoutNs(cond: *std.Io.Condition, io: std.Io, lock: *std.Io.Mutex, timeout_ns: i96) void {
    const clamped = @max(@as(i96, 0), timeout_ns);
    cond.waitTimeout(io, lock, .{
        .duration = .{ .raw = .fromNanoseconds(clamped), .clock = .awake },
    }) catch |err| switch (err) {
        error.Timeout, error.Canceled => {},
    };
}

/// An unmounted shard waiting for its final concurrent reader/cursor ref drop.
/// Stores `dir_path` inline (max `"shards/retired-{u64}-{u64}"` <= 56 bytes) so
/// shard retirement never fails on OOM or leaks retired directories.
pub const RetiredShard = struct {
    worker: *ShardWorker,
    dir_path_buf: [96]u8 = undefined,
    dir_path_len: u8 = 0,

    pub fn init(worker: *ShardWorker, path: ?[]const u8) RetiredShard {
        var r = RetiredShard{ .worker = worker };
        if (path) |p| {
            const n = @min(p.len, r.dir_path_buf.len);
            @memcpy(r.dir_path_buf[0..n], p[0..n]);
            r.dir_path_len = @intCast(n);
        }
        return r;
    }

    pub fn dirPath(self: *const RetiredShard) ?[]const u8 {
        if (self.dir_path_len == 0) return null;
        return self.dir_path_buf[0..self.dir_path_len];
    }
};

/// Owns retired shard queue, deferred reap flag, async reap coordination, and unique retired directory sequence.
pub const RetiredShardQueue = struct {
    lock: std.Io.Mutex = .init,
    items: std.ArrayList(RetiredShard) = .empty,
    reap_needed: std.atomic.Value(bool) = .init(false),
    reap_running: std.atomic.Value(bool) = .init(false),
    dir_seq: std.atomic.Value(u64) = .init(0),

    /// Pre-reserve retirement capacity at shard mount time (`retired.len + mounted_count + 1`)
    /// so later unmount/retire never fails on OOM.
    pub fn reserveForMount(self: *RetiredShardQueue, a: A, io: std.Io, mounted_count: usize) !void {
        self.lock.lockUncancelable(io);
        defer self.lock.unlock(io);
        try self.items.ensureTotalCapacity(a, self.items.items.len + mounted_count + 1);
    }

    pub fn nextDirSeq(self: *RetiredShardQueue) u64 {
        return self.dir_seq.fetchAdd(1, .monotonic) + 1;
    }

    pub fn pushAssumeCapacity(self: *RetiredShardQueue, io: std.Io, entry: RetiredShard) void {
        self.lock.lockUncancelable(io);
        self.items.appendAssumeCapacity(entry);
        self.lock.unlock(io);
    }

    pub fn count(self: *RetiredShardQueue, io: std.Io) usize {
        self.lock.lockUncancelable(io);
        defer self.lock.unlock(io);
        return self.items.items.len;
    }

    pub fn markReapNeeded(self: *RetiredShardQueue) void {
        self.reap_needed.store(true, .seq_cst);
    }

    /// Reclaims every retired shard whose refcount has dropped to 0.
    /// Returns true iff at least one shard was destroyed.
    pub fn reap(self: *RetiredShardQueue, _: A, io: std.Io, node_dir: std.Io.Dir) bool {
        var reaped_any = false;
        while (true) {
            var batch: [16]RetiredShard = undefined;
            var n: usize = 0;
            self.lock.lockUncancelable(io);
            var i: usize = 0;
            while (i < self.items.items.len and n < batch.len) {
                if (self.items.items[i].worker.refs.load(.acquire) == 0) {
                    batch[n] = self.items.swapRemove(i);
                    n += 1;
                } else {
                    i += 1;
                }
            }
            if (self.items.items.len == 0) {
                self.reap_needed.store(false, .release);
            }
            self.lock.unlock(io);
            if (n == 0) break;

            reaped_any = true;
            for (batch[0..n]) |*entry| {
                var sdir = entry.worker.dir;
                entry.worker.destroy();
                sdir.close(io);
                if (entry.dirPath()) |p| {
                    node_dir.deleteTree(io, p) catch {};
                }
            }
            if (n < batch.len) break;
        }
        return reaped_any;
    }

    /// Shutdown teardown after all readers/cursors have stopped.
    pub fn destroyAll(self: *RetiredShardQueue, a: A, io: std.Io, node_dir: std.Io.Dir) void {
        _ = self.reap(a, io, node_dir);
        for (self.items.items) |*entry| {
            var sdir = entry.worker.dir;
            entry.worker.destroy();
            sdir.close(io);
            if (entry.dirPath()) |p| {
                node_dir.deleteTree(io, p) catch {};
            }
        }
        self.items.deinit(a);
    }
};

/// Owns background checkpoint scheduling, serialization, and meta checkpoint index.
pub const CheckpointCoordinator = struct {
    lock: std.Io.Mutex = .init,
    cond: std.Io.Condition = .init,
    run_lock: std.Io.Mutex = .init,
    meta_lock: std.Io.Mutex = .init,
    last_meta_ckpt_index: u64 = 0,
    running: bool = false,
    rerun_requested: bool = false,
    running_atomic: std.atomic.Value(bool) = .init(false),

    pub fn isRunning(self: *const CheckpointCoordinator) bool {
        return self.running_atomic.load(.acquire);
    }

    /// Returns true if the caller won the slot and must dispatch the job.
    pub fn tryBeginSchedule(self: *CheckpointCoordinator, io: std.Io) bool {
        self.lock.lockUncancelable(io);
        defer self.lock.unlock(io);
        if (self.running) {
            self.rerun_requested = true;
            return false;
        }
        self.running = true;
        self.rerun_requested = false;
        self.running_atomic.store(true, .release);
        return true;
    }

    pub fn cancelSchedule(self: *CheckpointCoordinator, io: std.Io) void {
        self.lock.lockUncancelable(io);
        self.running = false;
        self.rerun_requested = false;
        self.running_atomic.store(false, .release);
        self.cond.broadcast(io);
        self.lock.unlock(io);
    }

    /// Returns true if another checkpoint cycle was requested and not stopping.
    pub fn finishCycleOrContinue(self: *CheckpointCoordinator, io: std.Io, stopping: bool) bool {
        self.lock.lockUncancelable(io);
        if (self.rerun_requested and !stopping) {
            self.rerun_requested = false;
            self.lock.unlock(io);
            return true;
        }
        self.running = false;
        self.rerun_requested = false;
        self.running_atomic.store(false, .release);
        self.cond.broadcast(io);
        self.lock.unlock(io);
        return false;
    }

    pub fn waitIdle(self: *CheckpointCoordinator, io: std.Io) void {
        self.lock.lockUncancelable(io);
        defer self.lock.unlock(io);
        while (self.running) {
            self.cond.waitUncancelable(io, &self.lock);
        }
    }
};

/// Owns follower snapshot installation, boot WAL preservation, and local shard reconciliation state.
pub const InstallCoordinator = struct {
    install_lock: std.Io.Mutex = .init,
    job_lock: std.Io.Mutex = .init,
    job_cond: std.Io.Condition = .init,
    active_jobs: usize = 0,
    active_groups: std.AutoHashMapUnmanaged(t.GroupId, void) = .empty,
    reconcile_scheduled: bool = false,
    reconcile_rerun: bool = false,
    boot_layout_reconciled: std.atomic.Value(bool) = .init(false),
    meta_reconcile_needed: std.atomic.Value(bool) = .init(false),
    boot_unmounted_wal: std.AutoHashMapUnmanaged(t.GroupId, shared_wal.RecoveredGroup) = .empty,
    /// Raft groups whose in-memory state was detached but whose durable WAL tombstone
    /// (`wal.resetGroup`) failed (e.g. `ENOSPC`/EIO) and must be committed before any remount.
    pending_wal_tombstones: std.AutoHashMapUnmanaged(t.GroupId, void) = .empty,
    /// Surviving target shards whose `BRSHDPRG` reverse-edge purge failed during
    /// `drop_collection` and must be retried in background reconciliation.
    pending_reverse_purges: std.ArrayList(PendingReversePurge) = .empty,

    pub const PendingReversePurge = struct {
        target_shard_id: u64,
        source_kind: []u8,
    };

    pub fn recordPendingWalTombstone(self: *InstallCoordinator, a: A, gid: t.GroupId) void {
        self.pending_wal_tombstones.put(a, gid, {}) catch {};
        self.meta_reconcile_needed.store(true, .release);
    }

    pub fn recordPendingReversePurge(self: *InstallCoordinator, a: A, io: std.Io, target_shard_id: u64, source_kind: []const u8) void {
        self.job_lock.lockUncancelable(io);
        defer self.job_lock.unlock(io);
        for (self.pending_reverse_purges.items) |it| {
            if (it.target_shard_id == target_shard_id and std.mem.eql(u8, it.source_kind, source_kind)) {
                self.meta_reconcile_needed.store(true, .release);
                return;
            }
        }
        const kdup = a.dupe(u8, source_kind) catch {
            self.meta_reconcile_needed.store(true, .release);
            return;
        };
        self.pending_reverse_purges.append(a, .{ .target_shard_id = target_shard_id, .source_kind = kdup }) catch {
            a.free(kdup);
        };
        self.meta_reconcile_needed.store(true, .release);
    }

    pub fn tryBeginGroup(self: *InstallCoordinator, a: A, io: std.Io, group: t.GroupId) bool {
        self.job_lock.lockUncancelable(io);
        defer self.job_lock.unlock(io);
        if (self.active_groups.contains(group)) return false;
        self.active_groups.put(a, group, {}) catch return false;
        self.active_jobs += 1;
        return true;
    }

    pub fn endGroup(self: *InstallCoordinator, io: std.Io, group: t.GroupId) void {
        self.job_lock.lockUncancelable(io);
        _ = self.active_groups.remove(group);
        self.active_jobs -= 1;
        if (self.active_jobs == 0) self.job_cond.broadcast(io);
        self.job_lock.unlock(io);
    }

    pub fn tryBeginReconcile(self: *InstallCoordinator, io: std.Io) bool {
        self.job_lock.lockUncancelable(io);
        defer self.job_lock.unlock(io);
        if (self.reconcile_scheduled) {
            self.reconcile_rerun = true;
            return false;
        }
        self.reconcile_scheduled = true;
        self.reconcile_rerun = false;
        self.active_jobs += 1;
        return true;
    }

    pub fn cancelReconcile(self: *InstallCoordinator, io: std.Io) void {
        self.job_lock.lockUncancelable(io);
        const need_retry = self.reconcile_rerun;
        self.reconcile_scheduled = false;
        self.reconcile_rerun = false;
        self.active_jobs -= 1;
        if (self.active_jobs == 0) self.job_cond.broadcast(io);
        self.job_lock.unlock(io);
        if (need_retry) self.meta_reconcile_needed.store(true, .release);
    }

    pub fn finishReconcileOrContinue(self: *InstallCoordinator, io: std.Io, stopping: bool) bool {
        self.job_lock.lockUncancelable(io);
        defer self.job_lock.unlock(io);
        if (self.reconcile_rerun and !stopping) {
            self.reconcile_rerun = false;
            return true;
        }
        self.reconcile_scheduled = false;
        self.reconcile_rerun = false;
        self.active_jobs -= 1;
        if (self.active_jobs == 0) self.job_cond.broadcast(io);
        return false;
    }

    pub fn waitJobsIdle(self: *InstallCoordinator, io: std.Io) void {
        self.job_lock.lockUncancelable(io);
        defer self.job_lock.unlock(io);
        while (self.active_jobs != 0) {
            self.job_cond.waitUncancelable(io, &self.job_lock);
        }
    }

    pub fn deinit(self: *InstallCoordinator, a: A) void {
        self.active_groups.deinit(a);
        var bwit = self.boot_unmounted_wal.valueIterator();
        while (bwit.next()) |rg| rg.deinit(a);
        self.boot_unmounted_wal.deinit(a);
        self.pending_wal_tombstones.deinit(a);
        for (self.pending_reverse_purges.items) |it| a.free(it.source_kind);
        self.pending_reverse_purges.deinit(a);
    }
};

/// Owns live coordinator liveness map (`"LLIV"`), local by-query cancellation flags,
/// and detached async management thread tracking for clean shutdown.
pub const AsyncTaskRegistry = struct {
    live_lock: std.Io.Mutex = .init,
    next_live_token: u64 = 1,
    active_layout_tasks: std.AutoHashMapUnmanaged([16]u8, u64) = .empty,
    active_by_query_tokens: std.AutoHashMapUnmanaged([16]u8, [16]u8) = .empty,
    active_by_query_cancels: std.AutoHashMapUnmanaged([16]u8, *std.atomic.Value(bool)) = .empty,

    async_lock: std.Io.Mutex = .init,
    async_cond: std.Io.Condition = .init,
    active_async_jobs: usize = 0,
    by_query_wait_gen: std.atomic.Value(u64) = .init(0),
    /// Set when `scheduleShardApply` could not dispatch to `work_exec` so `raftLoop`
    /// retries scheduling asynchronously on the next tick without blocking inline (`ZS-372`).
    shard_apply_retry_needed: std.atomic.Value(bool) = .init(false),

    pub fn isLive(self: *AsyncTaskRegistry, io: std.Io, task_id: [16]u8) bool {
        self.live_lock.lockUncancelable(io);
        defer self.live_lock.unlock(io);
        return self.active_layout_tasks.contains(task_id) or self.active_by_query_tokens.contains(task_id);
    }

    pub fn registerLive(self: *AsyncTaskRegistry, a: A, io: std.Io, task_id: [16]u8) !u64 {
        self.live_lock.lockUncancelable(io);
        defer self.live_lock.unlock(io);
        if (self.active_layout_tasks.contains(task_id) or self.active_by_query_tokens.contains(task_id)) {
            return error.TaskAlreadyLive;
        }
        const tok = self.next_live_token;
        self.next_live_token +%= 1;
        if (self.next_live_token == 0) self.next_live_token = 1;
        try self.active_layout_tasks.put(a, task_id, tok);
        return tok;
    }

    pub fn unregisterLive(self: *AsyncTaskRegistry, io: std.Io, task_id: [16]u8, token: u64) void {
        self.live_lock.lockUncancelable(io);
        if (self.active_layout_tasks.get(task_id)) |cur_tok| {
            if (cur_tok == token) {
                _ = self.active_layout_tasks.remove(task_id);
            }
        }
        self.live_lock.unlock(io);
    }

    pub fn registerByQuery(
        self: *AsyncTaskRegistry,
        a: A,
        io: std.Io,
        task_id: [16]u8,
        coord_token: [16]u8,
        cancel_flag: *std.atomic.Value(bool),
    ) !bool {
        self.live_lock.lockUncancelable(io);
        defer self.live_lock.unlock(io);
        if (self.active_layout_tasks.contains(task_id) or self.active_by_query_tokens.contains(task_id)) {
            return false;
        }
        try self.active_by_query_tokens.put(a, task_id, coord_token);
        errdefer _ = self.active_by_query_tokens.remove(task_id);
        try self.active_by_query_cancels.put(a, task_id, cancel_flag);
        return true;
    }

    pub fn unregisterByQuery(self: *AsyncTaskRegistry, io: std.Io, task_id: [16]u8, coord_token: [16]u8) void {
        self.live_lock.lockUncancelable(io);
        if (self.active_by_query_tokens.get(task_id)) |cur_tok| {
            if (std.mem.eql(u8, &cur_tok, &coord_token)) {
                _ = self.active_by_query_tokens.remove(task_id);
                _ = self.active_by_query_cancels.remove(task_id);
            }
        }
        self.live_lock.unlock(io);
    }

    pub fn cancelLocalByQuery(self: *AsyncTaskRegistry, io: std.Io, task_id: [16]u8) bool {
        var notified = false;
        self.live_lock.lockUncancelable(io);
        if (self.active_by_query_cancels.get(task_id)) |flag_ptr| {
            flag_ptr.store(true, .release);
            notified = true;
        }
        self.live_lock.unlock(io);
        return notified;
    }

    pub fn tryBeginAsyncJob(self: *AsyncTaskRegistry, io: std.Io, stopping: *const std.atomic.Value(bool)) bool {
        self.async_lock.lockUncancelable(io);
        defer self.async_lock.unlock(io);
        if (stopping.load(.acquire)) return false;
        self.active_async_jobs += 1;
        return true;
    }

    pub fn endAsyncJob(self: *AsyncTaskRegistry, io: std.Io) void {
        self.async_lock.lockUncancelable(io);
        self.active_async_jobs -= 1;
        if (self.active_async_jobs == 0) self.async_cond.broadcast(io);
        self.async_lock.unlock(io);
    }

    pub fn waitAsyncIdle(self: *AsyncTaskRegistry, io: std.Io) void {
        self.async_lock.lockUncancelable(io);
        defer self.async_lock.unlock(io);
        while (self.active_async_jobs != 0) {
            self.async_cond.waitUncancelable(io, &self.async_lock);
        }
    }

    pub fn deinit(self: *AsyncTaskRegistry, a: A) void {
        self.active_layout_tasks.deinit(a);
        self.active_by_query_tokens.deinit(a);
        self.active_by_query_cancels.deinit(a);
    }
};

/// Owns lazy TTL reaper thread and scheduling watermarks (0 OS threads at idle
/// until a shard commits or recovers a document with a finite TTL).
pub const TtlReaperState = struct {
    thread: ?std.Thread = null,
    last_ckpt_ms: std.atomic.Value(u64) = .init(0),
    reaped_docs_total: std.atomic.Value(usize) = .init(0),
    next_wake_ms: std.atomic.Value(u64) = .init(std.math.maxInt(u64)),
    wakeup_requested: std.atomic.Value(bool) = .init(false),

    pub fn isRunning(self: *const TtlReaperState, io: std.Io, shutdown_lock: *std.Io.Mutex) bool {
        shutdown_lock.lockUncancelable(io);
        defer shutdown_lock.unlock(io);
        return self.thread != null;
    }

    pub fn stopAndJoin(self: *TtlReaperState, io: std.Io, shutdown_lock: *std.Io.Mutex) void {
        shutdown_lock.lockUncancelable(io);
        const th = self.thread;
        self.thread = null;
        shutdown_lock.unlock(io);
        if (th) |t_handle| t_handle.join();
    }
};

test "ZS-369 InstallCoordinator reconcile_rerun latch preserves concurrent reconcile triggers" {
    const a = std.testing.allocator;
    const io = std.testing.io;

    var ic = InstallCoordinator{};
    defer ic.deinit(a);

    try std.testing.expect(ic.tryBeginReconcile(io));
    try std.testing.expectEqual(@as(usize, 1), ic.active_jobs);

    // Concurrent trigger while running latches `reconcile_rerun` without double-scheduling.
    try std.testing.expect(!ic.tryBeginReconcile(io));
    try std.testing.expect(ic.reconcile_rerun);

    // First completion sees latched rerun and stays active for one more pass.
    try std.testing.expect(ic.finishReconcileOrContinue(io, false));
    try std.testing.expect(!ic.reconcile_rerun);
    try std.testing.expectEqual(@as(usize, 1), ic.active_jobs);

    // Second completion with no new trigger exits cleanly and drops active_jobs to 0.
    try std.testing.expect(!ic.finishReconcileOrContinue(io, false));
    try std.testing.expectEqual(@as(usize, 0), ic.active_jobs);
    ic.waitJobsIdle(io);

    // Cancel after a concurrent trigger propagates `meta_reconcile_needed` for retry.
    try std.testing.expect(ic.tryBeginReconcile(io));
    try std.testing.expect(!ic.tryBeginReconcile(io));
    ic.cancelReconcile(io);
    try std.testing.expectEqual(@as(usize, 0), ic.active_jobs);
    try std.testing.expect(ic.meta_reconcile_needed.load(.acquire));
}

test "ZS-371 AsyncTaskRegistry token-checked live tasks and by_query isolation" {
    const a = std.testing.allocator;
    const io = std.testing.io;

    var reg = AsyncTaskRegistry{};
    defer reg.deinit(a);

    const tid1: [16]u8 = @splat(0x11);
    const tid2: [16]u8 = @splat(0x22);
    const bq_tok: [16]u8 = @splat(0x99);
    var cancel_flag = std.atomic.Value(bool).init(false);

    // Register live task with token; duplicate registration fails; wrong token cannot unregister.
    const tok1 = try reg.registerLive(a, io, tid1);
    try std.testing.expect(reg.isLive(io, tid1));
    try std.testing.expectError(error.TaskAlreadyLive, reg.registerLive(a, io, tid1));
    reg.unregisterLive(io, tid1, tok1 +% 1);
    try std.testing.expect(reg.isLive(io, tid1));
    reg.unregisterLive(io, tid1, tok1);
    try std.testing.expect(!reg.isLive(io, tid1));

    // Register by_query task: `isLive` reports true without populating `active_layout_tasks`,
    // and `unregisterLive` cannot clobber it.
    try std.testing.expect(try reg.registerByQuery(a, io, tid2, bq_tok, &cancel_flag));
    try std.testing.expect(reg.isLive(io, tid2));
    try std.testing.expect(!reg.active_layout_tasks.contains(tid2));
    try std.testing.expectError(error.TaskAlreadyLive, reg.registerLive(a, io, tid2));
    reg.unregisterLive(io, tid2, 1);
    try std.testing.expect(reg.isLive(io, tid2));
    try std.testing.expect(reg.cancelLocalByQuery(io, tid2));
    try std.testing.expect(cancel_flag.load(.acquire));
    reg.unregisterByQuery(io, tid2, bq_tok);
    try std.testing.expect(!reg.isLive(io, tid2));
}
