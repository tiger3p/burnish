//! Identity framing is independent of routing, batching and schema revisions.
const std = @import("std");
const codec = @import("../codec.zig");
pub const EntityKey = @import("../../protocol/client/types.zig").EntityKey;
pub const Metadata = @import("../../protocol/client/types.zig").EntityMetadata;
pub const WriteVersion = @import("../../protocol/client/types.zig").WriteVersion;
pub fn writeEntity(w: *codec.Writer, key: EntityKey) !void {
    if (key.kind.len == 0 or key.key.len == 0) return error.InvalidEntityKey;
    try w.blob(key.kind);
    try w.blob(key.key);
}
pub fn readEntity(r: *codec.Reader) !EntityKey {
    const key = EntityKey{ .kind = try r.blob(), .key = try r.blob() };
    if (key.kind.len == 0 or key.key.len == 0) return error.InvalidEntityKey;
    return key;
}
pub fn order(left: EntityKey, right: EntityKey) std.math.Order {
    const kind = std.mem.order(u8, left.kind, right.kind);
    return if (kind == .eq) std.mem.order(u8, left.key, right.key) else kind;
}

pub const entityDigest = @import("../../protocol/client/routing.zig").entityDigest;
