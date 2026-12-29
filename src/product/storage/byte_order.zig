//! Lexicographic ordering of encoded immutable keys, independent of alignment.
//! Big-endian native words preserve unsigned byte order without a common-prefix
//! byte loop. Length and the final partial word use the same byte semantics.
const std = @import("std");
pub fn order(left: []const u8, right: []const u8) std.math.Order {
    if (left.ptr == right.ptr) return std.math.order(left.len, right.len);
    const width = @sizeOf(usize);
    const length = @min(left.len, right.len);
    var at: usize = 0;
    while (length - at >= width) : (at += width) {
        const a = std.mem.readInt(usize, left[at..][0..width], .big);
        const b = std.mem.readInt(usize, right[at..][0..width], .big);
        if (a != b) return std.math.order(a, b);
    }
    return std.mem.order(u8, left[at..], right[at..]);
}

test "immutable byte keys preserve lexicographic prefixes and unaligned word order" {
    var left: [137]u8 = undefined;
    var right: [139]u8 = undefined;
    for (&left, 0..) |*b, i| b.* = @truncate(i * 173 + 251);
    for (0..8) |shift| {
        for (0..129) |length| {
            const a = left[1..][0..length];
            @memcpy(right[shift..][0..length], a);
            const b = right[shift..][0..length];
            try std.testing.expectEqual(std.mem.order(u8, a, b), order(a, b));
            try std.testing.expectEqual(std.mem.order(u8, a, a[0 .. length / 2]), order(a, a[0 .. length / 2]));
            for (0..length) |difference| {
                b[difference] +%= 1;
                try std.testing.expectEqual(std.mem.order(u8, a, b), order(a, b));
                try std.testing.expectEqual(std.mem.order(u8, b, a), order(b, a));
                b[difference] -%= 1;
            }
        }
    }
}
