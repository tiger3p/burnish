//! A diagnostic-only signpost is bracketed by the product's awake clock. The
//! matching trace timestamp yields an offset interval, never assumed equality.
const std = @import("std");
const builtin = @import("builtin");
extern fn burnish_observation_marker_init() void;
extern fn burnish_observation_marker(ordinal: u64) c_int;
var sequence = std.atomic.Value(u64).init(0);
pub fn init() void {
    if (comptime builtin.os.tag == .macos) burnish_observation_marker_init();
}
pub fn capture(io: std.Io) struct { ordinal: u64, thread: u64, clock: []const u8, before_ns: i96, after_ns: i96, emitted: bool } {
    const ordinal = sequence.fetchAdd(1, .monotonic);
    const before = std.Io.Clock.awake.now(io).nanoseconds;
    const emitted = if (comptime builtin.os.tag == .macos) burnish_observation_marker(ordinal) != 0 else false;
    const after = std.Io.Clock.awake.now(io).nanoseconds;
    return .{ .ordinal = ordinal, .thread = @intCast(std.Thread.getCurrentId()), .clock = "awake_monotonic_ns", .before_ns = before, .after_ns = after, .emitted = emitted };
}
