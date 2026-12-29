//! Pure-Zig 64-bit Hybrid Logical Clock (HLC) & Per-Shard Closed-Timestamp
//! Global Snapshot Tracker.
//! Reference: Kulkarni et al. (2014) "Logical Physical Clocks"; CockroachDB HLC
//! + Closed Timestamps.
//!
//! Packed 64-bit representation (`Timestamp = u64`):
//! - High 48 bits: physical wall time in milliseconds (covers ~8,925 years).
//! - Low 16 bits: logical counter (up to 65,535 causal events per millisecond).
//!
//! Because `Timestamp` is a strictly monotonic `u64`, it fits directly inside
//! the existing external `WriteVersion.sequence: u64` wire field with zero
//! breaking changes to `src/protocol/`.
const std = @import("std");

pub const Timestamp = u64;
pub const zero: Timestamp = 0;

pub const logical_bits: u6 = 16;
pub const logical_mask: u64 = (@as(u64, 1) << logical_bits) - 1;
pub const max_physical_ms: u64 = (@as(u64, 1) << 48) - 1;

pub inline fn pack(physical_ms: u64, logical: u16) Timestamp {
    std.debug.assert(physical_ms <= max_physical_ms);
    return (physical_ms << logical_bits) | @as(u64, logical);
}

pub inline fn physicalMs(ts: Timestamp) u64 {
    return ts >> logical_bits;
}

pub inline fn logicalPart(ts: Timestamp) u16 {
    return @truncate(ts & logical_mask);
}

/// Thread-safe Hybrid Logical Clock with bounded remote clock-skew guard.
pub const Clock = struct {
    /// Maximum tolerated forward clock skew from a remote peer (default 500 ms).
    max_offset_ms: u64 = 500,
    /// Optional `std.Io` used by the default wall-clock reader.
    io: ?std.Io = null,
    /// Optional injectable physical clock source for deterministic unit tests.
    now_ms_fn: ?*const fn (?*anyopaque) u64 = null,
    now_ctx: ?*anyopaque = null,
    /// Last issued 64-bit HLC timestamp (strictly monotonic via CAS loop).
    last: std.atomic.Value(Timestamp) = .init(0),

    inline fn readPhysical(self: *const Clock) u64 {
        const ms: u64 = if (self.now_ms_fn) |func|
            func(self.now_ctx)
        else if (self.io) |io| blk: {
            const ns = std.Io.Clock.real.now(io).nanoseconds;
            break :blk if (ns > 0) @intCast(@divTrunc(ns, std.time.ns_per_ms)) else 1;
        } else 1;
        return @min(max_physical_ms, @max(@as(u64, 1), ms));
    }

    /// Mint a strictly higher local HLC timestamp for a new local event/commit.
    pub fn now(self: *Clock) error{LogicalOverflow}!Timestamp {
        var cur = self.last.load(.acquire);
        while (true) {
            const pt = self.readPhysical();
            const cur_pt = physicalMs(cur);
            const cur_l = logicalPart(cur);
            const next: Timestamp = if (pt > cur_pt)
                pack(pt, 0)
            else blk: {
                if (cur_l == std.math.maxInt(u16)) {
                    if (cur_pt >= max_physical_ms) return error.LogicalOverflow;
                    break :blk pack(cur_pt + 1, 0);
                }
                break :blk pack(cur_pt, cur_l + 1);
            };
            if (self.last.cmpxchgWeak(cur, next, .acq_rel, .acquire)) |actual| {
                cur = actual;
            } else {
                return next;
            }
        }
    }

    /// Observe a timestamp received from a remote peer/leader and advance our
    /// local HLC past both local physical time and `remote` while rejecting
    /// excessive forward clock skew (`> max_offset_ms`).
    pub fn observe(self: *Clock, remote: Timestamp) error{ ClockSkewExceeded, LogicalOverflow }!Timestamp {
        return self.observeImpl(remote, true);
    }

    /// Observe an already quorum-committed Raft timestamp and unconditionally
    /// advance our local HLC past it (preserving strict HLC causality across
    /// leader failover and clock skew without ever rejecting committed state).
    pub fn observeCommitted(self: *Clock, committed: Timestamp) error{LogicalOverflow}!Timestamp {
        return self.observeImpl(committed, false) catch |err| switch (err) {
            error.LogicalOverflow => return error.LogicalOverflow,
            error.ClockSkewExceeded => unreachable,
        };
    }

    fn observeImpl(self: *Clock, remote: Timestamp, check_skew: bool) error{ ClockSkewExceeded, LogicalOverflow }!Timestamp {
        const r_pt = physicalMs(remote);
        const r_l = logicalPart(remote);
        var cur = self.last.load(.acquire);
        while (true) {
            const pt = self.readPhysical();
            if (check_skew and r_pt > pt and (r_pt - pt) > self.max_offset_ms) {
                return error.ClockSkewExceeded;
            }
            const cur_pt = physicalMs(cur);
            const cur_l = logicalPart(cur);
            const max_pt = @max(pt, @max(cur_pt, r_pt));
            const next: Timestamp = if (max_pt == cur_pt and max_pt == r_pt) blk: {
                const nl = @max(cur_l, r_l);
                if (nl == std.math.maxInt(u16)) {
                    if (max_pt >= max_physical_ms) return error.LogicalOverflow;
                    break :blk pack(max_pt + 1, 0);
                }
                break :blk pack(max_pt, nl + 1);
            } else if (max_pt == cur_pt) blk: {
                if (cur_l == std.math.maxInt(u16)) {
                    if (max_pt >= max_physical_ms) return error.LogicalOverflow;
                    break :blk pack(max_pt + 1, 0);
                }
                break :blk pack(max_pt, cur_l + 1);
            } else if (max_pt == r_pt) blk: {
                if (r_l == std.math.maxInt(u16)) {
                    if (max_pt >= max_physical_ms) return error.LogicalOverflow;
                    break :blk pack(max_pt + 1, 0);
                }
                break :blk pack(max_pt, r_l + 1);
            } else pack(max_pt, 0);

            if (self.last.cmpxchgWeak(cur, next, .acq_rel, .acquire)) |actual| {
                cur = actual;
            } else {
                return next;
            }
        }
    }

    pub fn current(self: *const Clock) Timestamp {
        return self.last.load(.acquire);
    }
};

test "HLC monotonicity, causal observe, and skew rejection" {
    const FakeClock = struct {
        ms: u64 = 1_700_000_000_000,
        fn read(ctx: ?*anyopaque) u64 {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            return self.ms;
        }
    };
    var fake = FakeClock{};
    var clk = Clock{ .max_offset_ms = 250, .now_ms_fn = FakeClock.read, .now_ctx = &fake };

    const t1 = try clk.now();
    const t2 = try clk.now();
    try std.testing.expect(t2 > t1);
    try std.testing.expectEqual(physicalMs(t1), physicalMs(t2));
    try std.testing.expectEqual(@as(u16, 1), logicalPart(t2));

    // Observing a slightly ahead remote timestamp advances local HLC causally.
    const remote = pack(fake.ms + 50, 7);
    const t3 = try clk.observe(remote);
    try std.testing.expect(t3 > remote);
    try std.testing.expectEqual(fake.ms + 50, physicalMs(t3));
    try std.testing.expectEqual(@as(u16, 8), logicalPart(t3));

    // Excessive forward skew (> 250ms) is rejected cleanly.
    const too_far = pack(fake.ms + 500, 0);
    try std.testing.expectError(error.ClockSkewExceeded, clk.observe(too_far));

    // Physical clock advancing resets logical counter to 0.
    fake.ms += 100;
    const t4 = try clk.now();
    try std.testing.expectEqual(fake.ms, physicalMs(t4));
    try std.testing.expectEqual(@as(u16, 0), logicalPart(t4));
}
