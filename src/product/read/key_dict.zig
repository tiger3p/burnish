//! Deterministic 64-bit `StableKeyId` for cross-shard join SIP filters and CSR lookup.
//!
//! Design invariant:
//! - `StableKeyId` is a pure deterministic function of `(kind, key)` with bit 0
//!   set (`0` is reserved as an invalid/empty sentinel). Therefore dangling
//!   targets and delete-then-recreate entities always map to the exact same
//!   64-bit ID across every shard and snapshot without global coordination.
const std = @import("std");
const ids = @import("../source/identity.zig");

pub const StableKeyId = u64;
pub const invalid_id: StableKeyId = 0;

/// Compute the deterministic 64-bit `StableKeyId` for `(kind, key)`.
/// Always non-zero (`| 1`) so `0` can serve as an empty sentinel.
pub inline fn stableKeyId(kind: []const u8, key: []const u8) StableKeyId {
    var h = std.hash.Wyhash.init(0x9e3779b97f4a7c15);
    var len_buf: [8]u8 = undefined;
    std.mem.writeInt(u64, &len_buf, kind.len, .little);
    h.update(&len_buf);
    h.update(kind);
    h.update(key);
    return h.final() | 1;
}

/// Convenience overload for `EntityKey`.
pub inline fn entityStableId(entity: ids.EntityKey) StableKeyId {
    return stableKeyId(entity.kind, entity.key);
}

test "StableKeyId deterministic non-zero hash distinguishes kinds" {
    const id1 = stableKeyId("article", "United_States");
    const id2 = stableKeyId("article", "United_States");
    const id3 = stableKeyId("category", "United_States");
    try std.testing.expect(id1 != invalid_id);
    try std.testing.expectEqual(id1, id2);
    try std.testing.expect(id1 != id3);
    try std.testing.expectEqual(id1, entityStableId(.{ .kind = "article", .key = "United_States" }));
}
