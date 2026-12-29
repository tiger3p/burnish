//! Core's actual merge receipt, interpreted in one stable product part.
const std = @import("std");
const compact = @import("wimble_kernel").index.checkpoint.compact;
const images = @import("wimble_kernel").values.image;
const native = @import("wimble_kernel").index.read.native_base;
const native_image = @import("image.zig");

pub const Relocation = struct {
    part: [32]u8,
    target_part: [32]u8,
    before_layouts: []const native.DocumentLayout = &.{},
    result: *compact.CompactionResult,

    pub fn find(self: Relocation, layout: native.LayoutId, doc: u32) !?compact.MovedAddress {
        const entries = self.result.addresses();
        var lo: usize = 0;
        var hi = entries.len;
        while (lo < hi) {
            const mid = lo + (hi - lo) / 2;
            const before = entries[mid].before;
            const order = switch (std.mem.order(u8, &before.layout, &layout)) {
                .eq => std.math.order(before.doc, doc),
                else => |order| order,
            };
            switch (order) {
                .lt => lo = mid + 1,
                .gt => hi = mid,
                .eq => return entries[mid].after,
            }
        }
        return error.MissingCompactionAddress;
    }

    pub fn address(self: Relocation, base: *const native.NativeBase, before: images.Address) !?images.Address {
        const prior = base.layouts();
        if (before.segment >= prior.len) return error.InvalidDocument;
        const after = try self.find(prior[before.segment].id, before.doc) orelse return null;
        for (self.result.base().layouts(), 0..) |layout, ordinal| if (std.mem.eql(u8, &layout.id, &after.layout)) return .{ .segment = @intCast(ordinal), .doc = after.doc };
        return error.InvalidRelocation;
    }
};

pub fn less(_: void, left: Relocation, right: Relocation) bool {
    return std.mem.order(u8, &left.part, &right.part) == .lt;
}

/// Compact 12-byte address values (`[tag: u64][doc: u32]`) have fixed width.
/// Empty map tombstones and unrelated/new runs remain unchanged.
pub fn value(relocations: []const Relocation, before: []const u8, buffer: *[native_image.encoded_address_bytes]u8) ![]const u8 {
    if (before.len == 0) return before;
    if (before.len != buffer.len) return error.InvalidNativeAddress;
    if (relocations.len == 0) return before;
    const before_tag = std.mem.readInt(u64, before[0..8], .little);
    const before_doc = std.mem.readInt(u32, before[8..12], .little);
    for (relocations) |entry| {
        for (entry.before_layouts) |layout| {
            if (native_image.addressTag(entry.part, layout.id) == before_tag) {
                const next = try entry.find(layout.id, before_doc) orelse return error.CheckpointResurrection;
                buffer.* = native_image.encodeCompactAddress(entry.target_part, next.layout, next.doc);
                return buffer;
            }
        }
    }
    return before;
}
