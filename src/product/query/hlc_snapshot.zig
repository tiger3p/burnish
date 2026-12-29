//! HLC Distributed Snapshot Selector (replaces global scalar `cut: u64`
//! `Publisher` / `Manifest` / `ViewGrant` barrier).
//!
//! Invariant (`ARCH-MULTIRAFT §4` + `PROD-REQUIREMENTS §검색 시점과 최신성`):
//! - **Default NRT**: picks `read_ts = min_{s in target_shards} known_closed_ts(s)`
//!   locally with **0 network roundtrips** and **0 Meta-Raft writes**.
//! - **`.fresh`**: mints `read_ts = clock.now()` and instructs each target shard's
//!   owner replica to wait locally until `shard.closed_ts >= read_ts` (0 Meta-Raft writes!).
//! - **`.at_least(hlc_ts)`**: sets `read_ts = hlc_ts` (carried directly in
//!   `WriteVersion.sequence`) and waits locally per shard until `closed_ts >= read_ts`.
//! - **Replica Routing**: chooses 1 of the `RF` (default 3) owner voters for each
//!   shard from `MetaState.placements`, preferring the local node for zero-hop reads.
const std = @import("std");
const A = std.mem.Allocator;
const hlc = @import("../journal/hlc.zig");
const t = @import("../consensus/types.zig");
const meta_state = @import("../cluster/meta_state.zig");

pub const ReadMode = union(enum) {
    nrt,
    fresh,
    at_least: hlc.Timestamp,
};

pub const ShardTarget = struct {
    shard_id: u64,
    node_id: t.NodeId,
    is_local: bool,
};

pub const ReadPlan = struct {
    allocator: A,
    read_ts: hlc.Timestamp,
    /// When `true` (`.fresh` / `.at_least`), target shards wait locally until
    /// `closed_ts >= read_ts`; when `false` (`.nrt`), they serve immediately.
    wait_for_closed: bool,
    targets: []ShardTarget,

    pub fn deinit(self: *ReadPlan) void {
        self.allocator.free(self.targets);
        self.* = undefined;
    }
};

/// Zero-allocation single-shard read plan for Point-GET,
/// isolating one shard from unrelated sibling shards' voters or `closed_ts` lag.
pub const SingleShardReadPlan = struct {
    read_ts: hlc.Timestamp,
    wait_for_closed: bool,
    target: ShardTarget,
};

/// Cluster-wide HLC closed-timestamp cache + local shard placement router.
/// Maintained by lightweight heartbeat gossip — NEVER requires a global Raft commit.
pub const SnapshotRouter = struct {
    allocator: A,
    local_node: t.NodeId,
    clock: *hlc.Clock,
    lock: std.Io.Mutex = .init,
    /// Latest known `closed_ts` per shard (from local shard leaders + peer heartbeats).
    shard_closed: std.AutoHashMapUnmanaged(u64, hlc.Timestamp) = .empty,

    pub fn init(a: A, local_node: t.NodeId, clock: *hlc.Clock) SnapshotRouter {
        return .{ .allocator = a, .local_node = local_node, .clock = clock };
    }

    pub fn deinit(self: *SnapshotRouter) void {
        self.shard_closed.deinit(self.allocator);
        self.* = undefined;
    }

    /// Record a shard's newly observed `closed_ts` (monotonic, thread-safe).
    pub fn observeClosed(self: *SnapshotRouter, shard_id: u64, ts: hlc.Timestamp) !void {
        if (self.clock.io) |io| self.lock.lockUncancelable(io);
        defer if (self.clock.io) |io| self.lock.unlock(io);
        const gop = try self.shard_closed.getOrPut(self.allocator, shard_id);
        if (!gop.found_existing or ts > gop.value_ptr.*) {
            gop.value_ptr.* = ts;
        }
    }

    /// Plan a snapshot-isolated distributed read across all shards matching `kinds`
    /// (empty `kinds` = all shards in `meta`).
    pub fn planRead(
        self: *SnapshotRouter,
        a: A,
        meta: *const meta_state.MetaState,
        kinds: []const []const u8,
        mode: ReadMode,
    ) !ReadPlan {
        var targets: std.ArrayList(ShardTarget) = .empty;
        errdefer targets.deinit(a);

        var min_closed: hlc.Timestamp = std.math.maxInt(hlc.Timestamp);
        var max_closed: hlc.Timestamp = 0;
        var any_unobserved = false;
        {
            var pit = meta.placements.valueIterator();
            if (self.clock.io) |io| self.lock.lockUncancelable(io);
            defer if (self.clock.io) |io| self.lock.unlock(io);
            while (pit.next()) |p| {
                if (kinds.len != 0) {
                    var match = false;
                    for (kinds) |k| if (std.mem.eql(u8, k, p.kind)) {
                        match = true;
                        break;
                    };
                    if (!match) continue;
                }
                if (p.voters.len == 0) return error.IncompleteCoverage;

                // Prefer local owner replica for zero-hop execution; otherwise pick deterministic voter.
                var chosen = p.voters[0];
                var is_local = false;
                for (p.voters) |nid| {
                    if (nid == self.local_node) {
                        chosen = nid;
                        is_local = true;
                        break;
                    }
                }
                try targets.append(a, .{
                    .shard_id = p.shard_id,
                    .node_id = chosen,
                    .is_local = is_local,
                });

                if (self.shard_closed.get(p.shard_id)) |c_ts| {
                    if (c_ts < min_closed) min_closed = c_ts;
                    if (c_ts > max_closed) max_closed = c_ts;
                } else {
                    any_unobserved = true;
                }
            }
        }
        if (targets.items.len == 0) return error.EmptyReadScope;

        // Stable shard_id ordering for deterministic 2-phase stats & tie-breaking.
        std.mem.sort(ShardTarget, targets.items, {}, struct {
            fn lessThan(_: void, x: ShardTarget, y: ShardTarget) bool {
                return x.shard_id < y.shard_id;
            }
        }.lessThan);

        const read_ts: hlc.Timestamp = switch (mode) {
            .nrt => if (any_unobserved)
                (if (max_closed != 0) max_closed else try self.clock.now())
            else if (min_closed == std.math.maxInt(hlc.Timestamp))
                0
            else
                min_closed,
            .fresh => try self.clock.now(),
            .at_least => |v| blk: {
                _ = try self.clock.observe(v);
                break :blk @max(v, max_closed);
            },
        };

        return .{
            .allocator = a,
            .read_ts = read_ts,
            .wait_for_closed = (mode != .nrt) or any_unobserved,
            .targets = try targets.toOwnedSlice(a),
        };
    }

    /// Plan a snapshot-isolated read targeting ONE specific `shard_id` (Point-GET),
    /// strictly isolated from sibling shards' voter lists or `closed_ts` lag.
    pub fn planShardRead(
        self: *SnapshotRouter,
        meta: *const meta_state.MetaState,
        shard_id: u64,
        mode: ReadMode,
    ) !SingleShardReadPlan {
        const p = meta.placements.get(shard_id) orelse return error.UnknownShard;
        if (p.voters.len == 0) return error.IncompleteCoverage;

        var chosen = p.voters[0];
        var is_local = false;
        for (p.voters) |nid| {
            if (nid == self.local_node) {
                chosen = nid;
                is_local = true;
                break;
            }
        }
        const maybe_ts: ?hlc.Timestamp = blk: {
            if (self.clock.io) |io| self.lock.lockUncancelable(io);
            defer if (self.clock.io) |io| self.lock.unlock(io);
            break :blk self.shard_closed.get(shard_id);
        };
        const unobserved = maybe_ts == null;
        const read_ts: hlc.Timestamp = switch (mode) {
            .nrt => maybe_ts orelse try self.clock.now(),
            .fresh => try self.clock.now(),
            .at_least => |v| blk: {
                _ = try self.clock.observe(v);
                break :blk if (maybe_ts) |c_ts| @max(v, c_ts) else v;
            },
        };
        return .{
            .read_ts = read_ts,
            .wait_for_closed = (mode != .nrt) or unobserved,
            .target = .{
                .shard_id = shard_id,
                .node_id = chosen,
                .is_local = is_local,
            },
        };
    }
};

test "SnapshotRouter selects 0-RTT NRT min(closed_ts), fresh HLC, at_least, and prefers RF=3 local owner" {
    const a = std.testing.allocator;
    var clk = hlc.Clock{ .io = std.testing.io };
    var meta = meta_state.MetaState.init(a);
    defer meta.deinit();

    // 10-node cluster, 2 shards with RF=3 owners ONLY (no learners on other nodes!).
    const c1 = try meta_state.encodeCommand(a, .{ .put_placement = .{
        .shard_id = 101,
        .kind = "article",
        .range_first = 0,
        .range_last = 1000,
        .voters = &.{ 1, 2, 3 },
        .epoch = 1,
    } });
    defer c1.release();
    try meta.apply(1, 1, c1.bytes());

    const c2 = try meta_state.encodeCommand(a, .{ .put_placement = .{
        .shard_id = 102,
        .kind = "article",
        .range_first = 1001,
        .range_last = std.math.maxInt(u64),
        .voters = &.{ 4, 5, 6 },
        .epoch = 1,
    } });
    defer c2.release();
    try meta.apply(2, 1, c2.bytes());

    var router = SnapshotRouter.init(a, 2, &clk);
    defer router.deinit();
    try router.observeClosed(101, 5000);
    try router.observeClosed(102, 4200);

    // 1. NRT picks min(5000, 4200) = 4200 with 0 wait, routing shard 101 locally to node 2 and shard 102 to node 4!
    var p_nrt = try router.planRead(a, &meta, &.{"article"}, .nrt);
    defer p_nrt.deinit();
    try std.testing.expectEqual(@as(u64, 4200), p_nrt.read_ts);
    try std.testing.expect(!p_nrt.wait_for_closed);
    try std.testing.expectEqual(@as(usize, 2), p_nrt.targets.len);
    try std.testing.expectEqual(@as(u64, 2), p_nrt.targets[0].node_id);
    try std.testing.expect(p_nrt.targets[0].is_local);
    try std.testing.expectEqual(@as(u64, 4), p_nrt.targets[1].node_id);
    try std.testing.expect(!p_nrt.targets[1].is_local);

    // 2. Fresh mints strictly higher HLC and enables local closed_ts wait (0 Meta-Raft writes!).
    var p_fresh = try router.planRead(a, &meta, &.{"article"}, .fresh);
    defer p_fresh.deinit();
    try std.testing.expect(p_fresh.read_ts > 0);
    try std.testing.expect(p_fresh.wait_for_closed);

    // 3. at_least uses max(caller write_version, max_closed) so stale versions
    //    from before a checkpoint still read a consistent snapshot >= v!
    var p_at = try router.planRead(a, &meta, &.{}, .{ .at_least = 9999 });
    defer p_at.deinit();
    try std.testing.expectEqual(@as(u64, 9999), p_at.read_ts);
    try std.testing.expect(p_at.wait_for_closed);

    var p_at_old = try router.planRead(a, &meta, &.{}, .{ .at_least = 3000 });
    defer p_at_old.deinit();
    try std.testing.expectEqual(@as(u64, 5000), p_at_old.read_ts);
    try std.testing.expect(p_at_old.wait_for_closed);

    // 4. Far-future forged `.at_least` timestamps fail fast with `ClockSkewExceeded`!
    const now_ts = try clk.now();
    const far_future = hlc.pack(hlc.physicalMs(now_ts) + clk.max_offset_ms + 60_000, 0);
    try std.testing.expectError(error.ClockSkewExceeded, router.planRead(a, &meta, &.{}, .{ .at_least = far_future }));
    try std.testing.expectError(error.ClockSkewExceeded, router.planShardRead(&meta, 101, .{ .at_least = far_future }));

    // 5. Single-shard `planShardRead` (Point-GET) is strictly isolated from lagging (4200 vs 5000) or empty-voter sibling shards!
    try std.testing.expectEqual(@as(u64, 5000), (try router.planShardRead(&meta, 101, .nrt)).read_ts);
    const saved_voters = meta.placements.getPtr(102).?.voters;
    meta.placements.getPtr(102).?.voters = &.{};
    defer meta.placements.getPtr(102).?.voters = saved_voters;
    try std.testing.expectError(error.IncompleteCoverage, router.planRead(a, &meta, &.{"article"}, .nrt));
    const single_ok = try router.planShardRead(&meta, 101, .nrt);
    try std.testing.expectEqual(@as(u64, 5000), single_ok.read_ts);
    try std.testing.expect(!single_ok.wait_for_closed);
    try std.testing.expect(single_ok.target.is_local);
}
