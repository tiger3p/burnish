//! Bounded canonical little-endian records shared by WAL and wire adapters.
const std = @import("std");
const t = @import("consensus/types.zig");
pub const Writer = struct {
    allocator: std.mem.Allocator,
    bytes: std.ArrayList(u8) = .empty,
    pub fn deinit(self: *Writer) void {
        self.bytes.deinit(self.allocator);
    }
    pub fn int(self: *Writer, comptime T: type, value: T) !void {
        var buffer: [@sizeOf(T)]u8 = undefined;
        std.mem.writeInt(T, &buffer, value, .little);
        try self.bytes.appendSlice(self.allocator, &buffer);
    }
    pub fn blob(self: *Writer, bytes: []const u8) !void {
        try self.int(u32, std.math.cast(u32, bytes.len) orelse return error.RecordTooLarge);
        try self.bytes.appendSlice(self.allocator, bytes);
    }
    pub fn config(self: *Writer, value: t.Configuration) !void {
        for ([_][]const u64{ value.incoming, value.outgoing, value.learners }) |list| {
            try self.int(u32, std.math.cast(u32, list.len) orelse return error.RecordTooLarge);
            for (list) |id| try self.int(u64, id);
        }
    }
};
pub const Reader = struct {
    bytes: []const u8,
    at: usize = 0,
    pub fn take(self: *Reader, n: usize) ![]const u8 {
        if (n > self.bytes.len - self.at) return error.CorruptRecord;
        const result = self.bytes[self.at..][0..n];
        self.at += n;
        return result;
    }
    pub fn int(self: *Reader, comptime T: type) !T {
        return std.mem.readInt(T, (try self.take(@sizeOf(T)))[0..@sizeOf(T)], .little);
    }
    pub fn blob(self: *Reader) ![]const u8 {
        return self.take(try self.int(u32));
    }
    pub fn count(self: *Reader, minimum: usize) !usize {
        const n = try self.int(u32);
        if (minimum != 0 and n > (self.bytes.len - self.at) / minimum) return error.CorruptRecord;
        return n;
    }
    pub fn config(self: *Reader, a: std.mem.Allocator) !t.Configuration {
        var lists: [3][]u64 = undefined;
        var initialized: usize = 0;
        errdefer for (lists[0..initialized]) |list| a.free(list);
        for (&lists) |*list| {
            list.* = try a.alloc(u64, try self.count(8));
            initialized += 1;
            for (list.*) |*id| id.* = try self.int(u64);
        }
        const result = t.Configuration{ .incoming = lists[0], .outgoing = lists[1], .learners = lists[2] };
        try result.validate();
        return result;
    }
    pub fn end(self: *Reader) !void {
        if (self.at != self.bytes.len) return error.CorruptRecord;
    }
};
pub fn encodeConfiguration(a: std.mem.Allocator, value: t.Configuration) !*t.Buffer {
    var w = Writer{ .allocator = a };
    defer w.deinit();
    try value.validate();
    try w.config(value);
    return t.Buffer.copy(a, w.bytes.items);
}
