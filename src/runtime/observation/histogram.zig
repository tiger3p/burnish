//! Lock-Free Fixed-Bucket Prometheus Latency Histogram (`ZS-296` `[GA-OBS-1]`).
//!
//! Concurrency & Mathematical Invariants (`AGENTS.md §3, §5`):
//! - Flat 144-byte inline value (`16` finite nanosecond bins + `1` `+Inf` overflow
//!   bin + `sum_ns`), zero heap allocations, zero locks on both `recordNs` and scrape.
//! - Stores **non-cumulative** per-bin atomic counts (`bins[0..bucket_count + 1]`) and
//!   computes the cumulative prefix sum `cum +|= bins[i].load(.monotonic)` during
//!   `snapshot()`, setting BOTH `le="+Inf"` and `_count` to `cumulative[bucket_count]`.
//!   Even under concurrent multi-core `recordNs()` calls mid-scrape, Prometheus
//!   monotonicity (`b_0 <= b_1 <= ... <= +Inf == _count`) holds unconditionally.
//! - Formats `_sum` in seconds using exact integer quotient/remainder (`sum_ns / 1e9`,
//!   `sum_ns % 1e9` as `"{d}.{d:0>9}"`), avoiding `f64` precision loss past `2^53` ns.
const std = @import("std");

pub const bucket_count: usize = 16;

/// Upper bounds in nanoseconds covering sub-ms in-memory search/WAL batching
/// (`100us..5ms`), multi-hop joins/Peer-RPC (`1ms..100ms`), and heavy bulk/compaction
/// tails (`100ms..10s`).
pub const bucket_bounds_ns = [bucket_count]u64{
    100 * std.time.ns_per_us, // 0.0001s (100us)
    250 * std.time.ns_per_us, // 0.00025s (250us)
    500 * std.time.ns_per_us, // 0.0005s (500us)
    1 * std.time.ns_per_ms, // 0.001s (1ms)
    2_500 * std.time.ns_per_us, // 0.0025s (2.5ms)
    5 * std.time.ns_per_ms, // 0.005s (5ms)
    10 * std.time.ns_per_ms, // 0.01s (10ms)
    25 * std.time.ns_per_ms, // 0.025s (25ms)
    50 * std.time.ns_per_ms, // 0.05s (50ms)
    100 * std.time.ns_per_ms, // 0.1s (100ms)
    250 * std.time.ns_per_ms, // 0.25s (250ms)
    500 * std.time.ns_per_ms, // 0.5s (500ms)
    1 * std.time.ns_per_s, // 1.0s
    2_500 * std.time.ns_per_ms, // 2.5s
    5 * std.time.ns_per_s, // 5.0s
    10 * std.time.ns_per_s, // 10.0s
};

pub const bucket_le_labels = [bucket_count][]const u8{
    "0.0001",
    "0.00025",
    "0.0005",
    "0.001",
    "0.0025",
    "0.005",
    "0.01",
    "0.025",
    "0.05",
    "0.1",
    "0.25",
    "0.5",
    "1",
    "2.5",
    "5",
    "10",
};

pub const Snapshot = struct {
    cumulative: [bucket_count + 1]u64 = @splat(0),
    sum_ns: u64 = 0,

    pub inline fn count(self: Snapshot) u64 {
        return self.cumulative[bucket_count];
    }

    /// Estimate the `q`-th quantile (`0.0 <= q <= 1.0`, e.g. `0.50`, `0.95`) in
    /// milliseconds using Prometheus-style linear interpolation within the matching
    /// finite bucket (returns `0.0` when `count() == 0`, or the top finite bound
    /// `10000.0 ms` when the quantile falls in the `+Inf` overflow bin).
    pub fn quantileMs(self: Snapshot, q: f64) f64 {
        const total = self.count();
        if (total == 0) return 0.0;
        const clamped = std.math.clamp(q, 0.0, 1.0);
        const rank = clamped * @as(f64, @floatFromInt(total));
        var prev_cum: u64 = 0;
        var prev_bound_ns: f64 = 0.0;
        for (bucket_bounds_ns, 0..) |bound_ns, i| {
            const cum = self.cumulative[i];
            const bound_f: f64 = @floatFromInt(bound_ns);
            if (@as(f64, @floatFromInt(cum)) >= rank) {
                const bin_count = cum - prev_cum;
                if (bin_count == 0) return bound_f / 1_000_000.0;
                const frac = std.math.clamp((rank - @as(f64, @floatFromInt(prev_cum))) / @as(f64, @floatFromInt(bin_count)), 0.0, 1.0);
                const est_ns = prev_bound_ns + frac * (bound_f - prev_bound_ns);
                return est_ns / 1_000_000.0;
            }
            prev_cum = cum;
            prev_bound_ns = bound_f;
        }
        return @as(f64, @floatFromInt(bucket_bounds_ns[bucket_count - 1])) / 1_000_000.0;
    }

    pub fn writePrometheus(self: Snapshot, w: *std.Io.Writer, comptime name: []const u8, comptime help: []const u8) !void {
        try w.writeAll("# HELP " ++ name ++ " " ++ help ++ "\n# TYPE " ++ name ++ " histogram\n");
        inline for (bucket_le_labels, 0..) |le, idx| {
            try w.print(name ++ "_bucket{{le=\"" ++ le ++ "\"}} {d}\n", .{self.cumulative[idx]});
        }
        const total = self.count();
        try w.print(
            name ++ "_bucket{{le=\"+Inf\"}} {d}\n" ++
                name ++ "_sum {d}.{d:0>9}\n" ++
                name ++ "_count {d}\n",
            .{ total, self.sum_ns / std.time.ns_per_s, self.sum_ns % std.time.ns_per_s, total },
        );
    }
};

pub const LatencyHistogram = struct {
    bins: [bucket_count + 1]std.atomic.Value(u64) = initBins(),
    sum_ns: std.atomic.Value(u64) = .init(0),

    fn initBins() [bucket_count + 1]std.atomic.Value(u64) {
        var b: [bucket_count + 1]std.atomic.Value(u64) = undefined;
        for (&b) |*slot| slot.* = .init(0);
        return b;
    }

    pub inline fn binIndex(ns: u64) usize {
        var lo: usize = 0;
        var hi: usize = bucket_count;
        while (lo < hi) {
            const mid = lo + (hi - lo) / 2;
            if (ns <= bucket_bounds_ns[mid]) {
                hi = mid;
            } else {
                lo = mid + 1;
            }
        }
        return lo;
    }

    pub fn recordNs(self: *LatencyHistogram, ns: u64) void {
        const idx = binIndex(ns);
        _ = self.bins[idx].fetchAdd(1, .monotonic);
        _ = self.sum_ns.fetchAdd(ns, .monotonic);
    }

    pub fn snapshot(self: *const LatencyHistogram) Snapshot {
        var out = Snapshot{
            .sum_ns = self.sum_ns.load(.monotonic),
        };
        var cum: u64 = 0;
        for (0..bucket_count + 1) |i| {
            cum +|= self.bins[i].load(.monotonic);
            out.cumulative[i] = cum;
        }
        return out;
    }
};

test "GA-OBS-1 LatencyHistogram binIndex, monotonic cumulative snapshot, and exact integer _sum formatting" {
    const a = std.testing.allocator;
    var hist = LatencyHistogram{};

    try std.testing.expectEqual(@as(usize, 0), LatencyHistogram.binIndex(0));
    try std.testing.expectEqual(@as(usize, 0), LatencyHistogram.binIndex(100 * std.time.ns_per_us));
    try std.testing.expectEqual(@as(usize, 1), LatencyHistogram.binIndex(100 * std.time.ns_per_us + 1));
    try std.testing.expectEqual(@as(usize, 3), LatencyHistogram.binIndex(1 * std.time.ns_per_ms));
    try std.testing.expectEqual(@as(usize, 15), LatencyHistogram.binIndex(10 * std.time.ns_per_s));
    try std.testing.expectEqual(@as(usize, 16), LatencyHistogram.binIndex(10 * std.time.ns_per_s + 1));

    hist.recordNs(50 * std.time.ns_per_us); // bin 0
    hist.recordNs(1 * std.time.ns_per_ms); // bin 3
    hist.recordNs(12 * std.time.ns_per_s + 7); // bin 16 (+Inf)

    const snap = hist.snapshot();
    try std.testing.expectEqual(@as(u64, 3), snap.count());
    for (1..bucket_count + 1) |i| {
        try std.testing.expect(snap.cumulative[i] >= snap.cumulative[i - 1]);
    }
    try std.testing.expectEqual(@as(u64, 1), snap.cumulative[0]);
    try std.testing.expectEqual(@as(u64, 2), snap.cumulative[3]);
    try std.testing.expectEqual(@as(u64, 2), snap.cumulative[15]);
    try std.testing.expectEqual(@as(u64, 3), snap.cumulative[16]);

    var out: std.Io.Writer.Allocating = .init(a);
    defer out.deinit();
    try snap.writePrometheus(&out.writer, "burnish_test_duration_seconds", "Test histogram.");
    const text = out.written();
    try std.testing.expect(std.mem.indexOf(u8, text, "burnish_test_duration_seconds_bucket{le=\"0.0001\"} 1\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "burnish_test_duration_seconds_bucket{le=\"0.001\"} 2\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "burnish_test_duration_seconds_bucket{le=\"+Inf\"} 3\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "burnish_test_duration_seconds_sum 12.001050007\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "burnish_test_duration_seconds_count 3\n") != null);

    // Quantile estimation (`ZS-331`): empty snapshot -> 0.0, populated snapshot -> monotonic p50 <= p95.
    const empty_snap = Snapshot{};
    try std.testing.expectEqual(@as(f64, 0.0), empty_snap.quantileMs(0.50));
    try std.testing.expectEqual(@as(f64, 0.0), empty_snap.quantileMs(0.95));
    const p50 = snap.quantileMs(0.50);
    const p95 = snap.quantileMs(0.95);
    try std.testing.expect(p50 >= 0.5 and p50 <= 1.0);
    try std.testing.expect(p95 >= p50 and p95 <= 10_000.0);
}
