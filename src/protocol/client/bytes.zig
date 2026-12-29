//! Checked primitives shared by client records. No allocator, runtime or owner.
const std = @import("std");
pub const Reader = struct {
    bytes: []const u8,
    offset: usize = 0,
    pub fn take(self: *Reader, n: usize) ![]const u8 {
        if (n > self.bytes.len - self.offset) return error.TruncatedInput;
        const out = self.bytes[self.offset..][0..n];
        self.offset += n;
        return out;
    }
    pub fn int(self: *Reader, comptime T: type) !T {
        return std.mem.readInt(T, (try self.take(@sizeOf(T)))[0..@sizeOf(T)], .little);
    }
    pub fn blob(self: *Reader) ![]const u8 {
        return self.take(try self.int(u32));
    }
    pub fn count(self: *Reader, minimum: usize) !usize {
        const n = try self.int(u32);
        if (minimum != 0 and n > (self.bytes.len - self.offset) / minimum) return error.TruncatedInput;
        return n;
    }
    pub fn end(self: Reader) !void {
        if (self.offset != self.bytes.len) return error.TrailingInput;
    }
};
pub const Writer = struct {
    /// null measures the exact output without allocating it.
    bytes: ?[]u8 = null,
    offset: usize = 0,
    pub fn put(self: *Writer, input: []const u8) !void {
        const end = try std.math.add(usize, self.offset, input.len);
        if (self.bytes) |out| {
            if (end > out.len) return error.OutputTooSmall;
            @memcpy(out[self.offset..end], input);
        }
        self.offset = end;
    }
    pub fn int(self: *Writer, comptime T: type, input: T) !void {
        var bytes: [@sizeOf(T)]u8 = undefined;
        std.mem.writeInt(T, &bytes, input, .little);
        try self.put(&bytes);
    }
    pub fn blob(self: *Writer, input: []const u8) !void {
        try self.int(u32, std.math.cast(u32, input.len) orelse return error.InputTooLarge);
        try self.put(input);
    }
};
