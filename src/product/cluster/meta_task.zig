//! Shared Meta-Raft async task coordination helpers (`ZS-315`).
//! Deduplicates Meta-Raft command commit, completion index calculation, bounded
//! meta-step waiting, `"LLIV"` live-coordinator tracking, and detached async
//! management thread lifecycle across `cluster_control`, `cluster_backup`, and
//! `cluster_lifecycle`.
const std = @import("std");
const t = @import("../consensus/types.zig");
const meta_state = @import("meta_state.zig");
const cluster_node = @import("cluster_node.zig");
const cluster_control = @import("cluster_control.zig");
const cluster_rebalance = @import("cluster_rebalance.zig");
const ClusterNode = cluster_node.ClusterNode;

/// Single `[C-2]` coordinator orphan predicate shared by all 7 control/backup/restore/by-query
/// orphan reconcilers (`ZS-385`):
/// - Returns `true` immediately when `owner_node == 0` (legacy/unowned).
/// - Probes `"LLIV"` first so a live, reachable coordinator (including a self-evicting
///   membership coordinator, a self-draining data-only layout coordinator, or a standby
///   dialable peer) is NEVER falsely aborted while actively executing.
/// - Confirmed `.gone` (rebooted boot ID or task no longer live) always returns `true`.
/// - Transient `.unreachable_peer` timeouts NEVER abort an active cluster member (`member_active`),
///   while an unreachable non-member (`!member_active`) is reconciled immediately.
pub fn isCoordinatorOrphaned(
    node: *ClusterNode,
    owner_node: t.NodeId,
    task_id: [16]u8,
    owner_boot: [16]u8,
    member_active: bool,
) bool {
    if (owner_node == 0) return true;
    return switch (cluster_rebalance.queryCoordinatorLiveness(node, owner_node, task_id, owner_boot)) {
        .live => false,
        .gone => true,
        .unreachable_peer => !member_active,
    };
}

/// Encodes `cmd`, submits it to the Meta-Raft leader within `timeout_ns`, and
/// refreshes local MetaState immediately afterward.
pub fn commit(node: *ClusterNode, cmd: meta_state.Command, timeout_ns: u64) !void {
    const encoded = try meta_state.encodeCommand(node.allocator, cmd);
    defer encoded.release();
    try cluster_control.submitToMetaLeader(node, encoded, timeout_ns);
    cluster_control.syncMetaFromLeader(node);
}

/// Computes a monotonically non-decreasing completion Raft index `>= started`.
pub fn nextCompletionIndex(node: *ClusterNode, started: u64) u64 {
    node.raft_lock.lockUncancelable(node.io);
    const idx = node.meta.applied_index + 1;
    node.raft_lock.unlock(node.io);
    return @max(idx, started);
}

/// Waits for up to `poll_interval_ns` on the leaf `shutdown_cond` (woken immediately
/// by Meta-Raft commit, client cancellation, or node stop, bounded by `deadline_ns`)
/// and syncs `MetaState` from the Meta-Raft leader (`ZS-386`).
pub fn waitMetaStep(
    node: *ClusterNode,
    deadline_ns: i96,
    poll_interval_ns: u64,
    cancelled: *const std.atomic.Value(bool),
) !void {
    if (cancelled.load(.acquire)) return error.Cancelled;
    if (node.stopping.load(.acquire)) return error.NodeStopped;
    const now = std.Io.Clock.awake.now(node.io).nanoseconds;
    if (now >= deadline_ns) return error.DeadlineExceeded;
    const rem: u64 = @min(@as(u64, @intCast(deadline_ns - now)), poll_interval_ns);
    node.shutdown_lock.lockUncancelable(node.io);
    if (!cancelled.load(.acquire) and !node.stopping.load(.acquire)) {
        node.shutdown_cond.waitTimeout(node.io, &node.shutdown_lock, .{
            .duration = .{ .raw = .fromNanoseconds(@intCast(rem)), .clock = .awake },
        }) catch {};
    }
    node.shutdown_lock.unlock(node.io);
    if (cancelled.load(.acquire)) return error.Cancelled;
    if (node.stopping.load(.acquire)) return error.NodeStopped;
    cluster_control.syncMetaFromLeader(node);
}

/// RAII guard registering a task ID in `node.tasks` (`"LLIV"` liveness map)
/// with an ownership token so concurrent/duplicate callers cannot clobber each
/// other's liveness registration (`ZS-371`).
/// Call `transfer()` when handing ownership to a detached background thread,
/// which must release via `LiveTaskGuard.releaseToken(node, task_id, token)`.
pub const LiveTaskGuard = struct {
    node: *ClusterNode,
    task_id: [16]u8,
    token: u64 = 0,
    active: bool = false,

    pub fn acquire(node: *ClusterNode, task_id: [16]u8) !LiveTaskGuard {
        const token = try node.tasks.registerLive(node.allocator, node.io, task_id);
        return .{ .node = node, .task_id = task_id, .token = token, .active = true };
    }

    pub fn transfer(self: *LiveTaskGuard) u64 {
        std.debug.assert(self.active);
        self.active = false;
        return self.token;
    }

    pub fn releaseToken(node: *ClusterNode, task_id: [16]u8, token: u64) void {
        node.tasks.unregisterLive(node.io, task_id, token);
    }

    pub fn release(self: *LiveTaskGuard) void {
        if (!self.active) return;
        self.active = false;
        self.node.tasks.unregisterLive(self.node.io, self.task_id, self.token);
    }
};

/// Spawns and detaches a tracked async management job (`wait_terminal = false`)
/// so `ClusterNode.destroy()` cleanly waits for it before tearing down `PeerRpc`.
/// `Job` must define `node: *ClusterNode` and `fn execute(*Job) void` (responsible
/// for freeing `job` and any owned fields).
pub fn spawnAsyncJob(node: *ClusterNode, comptime Job: type, job: *Job) !void {
    if (!node.tasks.tryBeginAsyncJob(node.io, &node.stopping)) {
        return error.NodeStopped;
    }
    const Wrapper = struct {
        fn entry(j: *Job) void {
            const n = j.node;
            defer n.tasks.endAsyncJob(n.io);
            Job.execute(j);
        }
    };
    const th = std.Thread.spawn(.{}, Wrapper.entry, .{job}) catch |err| {
        node.tasks.endAsyncJob(node.io);
        return err;
    };
    th.detach();
}
