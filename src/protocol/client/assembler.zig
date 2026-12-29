//! A bounded incremental frame reader. Payload borrows end when delivered
//! returns. The owner checks stream/byte credit at the header boundary.
const std = @import("std");
const framing = @import("frame.zig");
pub const Observer = struct {
    context: *anyopaque,
    admit: *const fn (*anyopaque, framing.Header) anyerror!void,
    delivered: *const fn (*anyopaque, framing.Header, []const u8) anyerror!void,
};
pub const Assembler = struct {
    header: [framing.header_bytes]u8 = undefined,
    header_at: usize = 0,
    current: ?framing.Header = null,
    payload: []u8,
    payload_at: usize = 0,
    pub fn feed(self: *Assembler, input: []const u8, observer: Observer) !void {
        var remaining = input;
        while (remaining.len != 0) {
            if (self.current == null) {
                const n = @min(remaining.len, self.header.len - self.header_at);
                @memcpy(self.header[self.header_at..][0..n], remaining[0..n]);
                self.header_at += n;
                remaining = remaining[n..];
                if (self.header_at != self.header.len) return;
                const header = try framing.Header.decode(&self.header, self.payload.len);
                try observer.admit(observer.context, header);
                self.current = header;
                self.payload_at = 0;
            }
            const current = self.current.?;
            const n = @min(remaining.len, current.payload_bytes - self.payload_at);
            @memcpy(self.payload[self.payload_at..][0..n], remaining[0..n]);
            self.payload_at += n;
            remaining = remaining[n..];
            if (self.payload_at != current.payload_bytes) return;
            self.current = null;
            self.header_at = 0;
            self.payload_at = 0;
            try observer.delivered(observer.context, current, self.payload[0..current.payload_bytes]);
        }
    }
    pub fn complete(self: *const Assembler) bool {
        return self.header_at == 0 and self.current == null;
    }
};
test "frame assembler admits before buffering and delivers fragmented records once" {
    const Context = struct {
        admitted: usize = 0,
        delivered_count: usize = 0,
        fn admit(pointer: *anyopaque, header: framing.Header) !void {
            const self: *@This() = @ptrCast(@alignCast(pointer));
            if (header.stream != 1 or header.payload_bytes != 5) return error.InvalidFrame;
            self.admitted += 1;
        }
        fn delivered(pointer: *anyopaque, _: framing.Header, payload: []const u8) !void {
            const self: *@This() = @ptrCast(@alignCast(pointer));
            try std.testing.expectEqual(@as(usize, 1), self.admitted);
            try std.testing.expectEqualStrings("value", payload);
            self.delivered_count += 1;
        }
    };
    var storage: [5]u8 = undefined;
    var assembler = Assembler{ .payload = &storage };
    var context: Context = .{};
    const observer = Observer{ .context = &context, .admit = Context.admit, .delivered = Context.delivered };
    const header = try (framing.Header{ .kind = .input, .stream = 1, .sequence = 3, .payload_bytes = 5 }).encode();
    try assembler.feed(header[0..7], observer);
    try std.testing.expect(!assembler.complete());
    try assembler.feed(header[7..], observer);
    try std.testing.expectEqual(@as(usize, 0), context.delivered_count);
    try assembler.feed("va", observer);
    try assembler.feed("lue", observer);
    try std.testing.expect(assembler.complete());
    try std.testing.expectEqual(@as(usize, 1), context.delivered_count);
}
