//! Thread CPU clock sampled only around an uninterrupted worker slice.
const std = @import("std");
pub fn read() ?u64 {
    if (comptime !@hasField(std.c.CLOCK, "THREAD_CPUTIME_ID")) return null;
    var time: std.c.timespec = undefined;
    if (std.c.clock_gettime(.THREAD_CPUTIME_ID, &time) != 0 or time.sec < 0 or time.nsec < 0) return null;
    return std.math.cast(u64, @as(u128, @intCast(time.sec)) * std.time.ns_per_s + @as(u128, @intCast(time.nsec)));
}
pub fn finish(start: ?u64) ?u64 {
    const begin = start orelse return null;
    const end = read() orelse return null;
    if (end < begin) return null;
    return end - begin;
}
