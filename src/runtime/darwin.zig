//! Executable-local memory runtime for Darwin (`src/runtime/`).
//!
//! Exports strong symbol `memset` using pure-Zig 16-byte SIMD vector stores
//! (`@Vector(16, u8)`) with `@disableIntrinsics()` and zero `undefined` stack
//! temporaries so LLVM never lowers the loop into a recursive `bl _memset` call,
//! while keeping `src/core/` 100% pure Zig with zero C ABI exports or symbols.
const builtin = @import("builtin");
const std = @import("std");

comptime {
    if (!builtin.is_test) @export(&fill, .{ .name = "memset", .linkage = .strong });
}

fn fill(destination: ?[*]u8, value: c_int, len: usize) callconv(.c) ?[*]u8 {
    @setRuntimeSafety(false);
    @disableIntrinsics();

    if (len == 0) return destination;
    const dst = destination.?;
    const byte: u8 = @truncate(@as(c_uint, @bitCast(value)));

    if (len < 16) {
        if (len >= 8) {
            const v8: @Vector(8, u8) = @splat(byte);
            @as(*align(1) @Vector(8, u8), @ptrCast(dst)).* = v8;
            @as(*align(1) @Vector(8, u8), @ptrCast(dst + (len - 8))).* = v8;
            return destination;
        }
        if (len >= 4) {
            const v4: @Vector(4, u8) = @splat(byte);
            @as(*align(1) @Vector(4, u8), @ptrCast(dst)).* = v4;
            @as(*align(1) @Vector(4, u8), @ptrCast(dst + (len - 4))).* = v4;
            return destination;
        }
        var i: usize = 0;
        while (i < len) : (i += 1) {
            dst[i] = byte;
        }
        return destination;
    }

    const vec: @Vector(16, u8) = @splat(byte);
    // Unaligned head + tail cover `[0..16)` and `[len-16..len)`.
    @as(*align(1) @Vector(16, u8), @ptrCast(dst)).* = vec;
    @as(*align(1) @Vector(16, u8), @ptrCast(dst + (len - 16))).* = vec;
    if (len <= 32) return destination;

    const base_addr = @intFromPtr(dst);
    const aligned_addr = (base_addr + 16) & ~@as(usize, 15);
    const end_addr = base_addr + len;
    const aligned_end = end_addr & ~@as(usize, 15);

    var cur = aligned_addr;
    while (cur + 64 <= aligned_end) : (cur += 64) {
        const p: [*]align(16) @Vector(16, u8) = @ptrFromInt(cur);
        p[0] = vec;
        p[1] = vec;
        p[2] = vec;
        p[3] = vec;
    }
    while (cur < aligned_end) : (cur += 16) {
        const p: *align(16) @Vector(16, u8) = @ptrFromInt(cur);
        p.* = vec;
    }
    return destination;
}

test "Darwin pure-Zig SIMD memory fill preserves byte conversion, alignment, tails, and guards" {
    if (!builtin.os.tag.isDarwin()) return error.SkipZigTest;
    try std.testing.expect(fill(null, -1, 0) == null);
    var storage: [8192 + 64]u8 = undefined;
    for ([_]c_int{ 0, 1, 0x55, 0xaa, 0xff, -1, 0x1234 }) |value| {
        for (0..32) |offset| {
            for (0..142) |length_case| {
                const len = if (length_case < 130) length_case else ([_]usize{ 255, 256, 257, 511, 512, 513, 1023, 4095, 4096, 4097, 8000, 8192 })[length_case - 130];
                const start = 16 + offset;
                const end = start + len;
                const observed = storage[0 .. end + 16];
                for (observed) |*byte| byte.* = 0x39;
                const destination: [*]u8 = storage[start..].ptr;
                try std.testing.expect(fill(destination, value, len) == destination);
                for (observed, 0..) |byte, index| {
                    const expected: u8 = if (index >= start and index < end) @truncate(@as(c_uint, @bitCast(value))) else 0x39;
                    try std.testing.expectEqual(expected, byte);
                }
            }
        }
    }
}
