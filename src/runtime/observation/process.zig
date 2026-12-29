//! Process-wide OS counters sampled only at diagnostic boundaries. High-water
//! RSS is a lifetime maximum, not a simultaneous multi-process maximum.
const std = @import("std");
const builtin = @import("builtin");
pub const Snapshot = struct {
    pid: i32,
    available: bool = false,
    user_cpu_us: ?u64 = null,
    system_cpu_us: ?u64 = null,
    max_rss_bytes: ?u64 = null,
    minor_faults: ?u64 = null,
    major_faults: ?u64 = null,
    voluntary_switches: ?u64 = null,
    involuntary_switches: ?u64 = null,
};
pub fn read() Snapshot {
    var result = Snapshot{ .pid = std.c.getpid() };
    if (comptime builtin.os.tag == .macos or builtin.os.tag == .linux) {
        var usage: std.c.rusage = undefined;
        if (std.c.getrusage(std.c.rusage.SELF, &usage) != 0) return result;
        const native_peak = std.math.cast(u64, usage.maxrss) orelse return result;
        // Darwin getrusage(2) reports bytes; Linux reports KiB.
        const peak = std.math.mul(u64, native_peak, if (builtin.os.tag == .linux) 1024 else 1) catch return result;
        result.available = true;
        result.max_rss_bytes = peak;
        result.user_cpu_us = @as(u64, @intCast(usage.utime.sec)) * std.time.us_per_s + @as(u64, @intCast(usage.utime.usec));
        result.system_cpu_us = @as(u64, @intCast(usage.stime.sec)) * std.time.us_per_s + @as(u64, @intCast(usage.stime.usec));
        result.minor_faults = std.math.cast(u64, usage.minflt);
        result.major_faults = std.math.cast(u64, usage.majflt);
        result.voluntary_switches = std.math.cast(u64, usage.nvcsw);
        result.involuntary_switches = std.math.cast(u64, usage.nivcsw);
    }
    return result;
}
