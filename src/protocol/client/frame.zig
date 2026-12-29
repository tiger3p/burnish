//! External framing is independent of peer identities and their privileged wire.
const std = @import("std");
const bytes = @import("bytes.zig");
pub const header_bytes = 24;
pub const major = 2;
pub const Kind = enum(u8) {
    hello = 1,
    welcome = 2,
    authenticate = 3,
    authenticated = 4,
    open = 5,
    ready = 6,
    input = 7,
    finish_input = 8,
    result = 9,
    end = 10,
    credit = 11,
    cancel = 12,
    input_closed = 13,
    route = 14,
    drain = 15,
    pub fn control(self: Kind) bool {
        return switch (self) {
            .hello, .welcome, .authenticate, .authenticated, .credit, .route, .drain => true,
            else => false,
        };
    }
};
pub const Header = struct {
    kind: Kind,
    stream: u64,
    sequence: u32,
    payload_bytes: u32,
    fn validate(self: Header, payload_cap: usize) !void {
        if ((self.stream == 0) != self.kind.control()) return error.InvalidStream;
        if (self.payload_bytes > payload_cap) return error.FrameTooLarge;
    }
    pub fn encode(self: Header) ![header_bytes]u8 {
        try self.validate(std.math.maxInt(u32));
        var out: [header_bytes]u8 = undefined;
        var w = bytes.Writer{ .bytes = &out };
        try w.put("BRC\x00");
        try w.int(u16, major);
        try w.int(u8, @backingInt(self.kind));
        try w.int(u8, 0);
        try w.int(u64, self.stream);
        try w.int(u32, self.sequence);
        try w.int(u32, self.payload_bytes);
        return out;
    }
    /// Run before reserving or allocating a payload supplied by the peer.
    pub fn decode(input: []const u8, payload_cap: usize) !Header {
        if (input.len != header_bytes) return error.InvalidHeader;
        var r = bytes.Reader{ .bytes = input };
        if (!std.mem.eql(u8, try r.take(4), "BRC\x00")) return error.InvalidProtocol;
        if (try r.int(u16) != major) return error.UnsupportedVersion;
        const kind = std.enums.fromInt(Kind, try r.int(u8)) orelse return error.UnknownFrame;
        if (try r.int(u8) != 0) return error.UnsupportedFlags;
        const out = Header{ .kind = kind, .stream = try r.int(u64), .sequence = try r.int(u32), .payload_bytes = try r.int(u32) };
        try out.validate(payload_cap);
        return out;
    }
};
/// Borrowed, ordered TLV iterator. Unknown required fields are rejected by the
/// record consumer; this layer checks bounds and uniqueness once.
pub const Fields = struct {
    reader: bytes.Reader,
    previous: u16 = 0,
    pub const Field = struct { id: u16, value: []const u8 };
    pub fn next(self: *Fields) !?Field {
        if (self.reader.offset == self.reader.bytes.len) return null;
        const id = try self.reader.int(u16);
        if (id <= self.previous) return error.InvalidFields;
        const value = try self.reader.blob();
        self.previous = id;
        return .{ .id = id, .value = value };
    }
    pub fn unknown(field: Field) !void {
        if (field.id & 0x8000 != 0) return error.UnsupportedField;
    }
    pub fn write(w: *bytes.Writer, id: u16, value: []const u8) !void {
        if (id == 0) return error.InvalidFields;
        try w.int(u16, id);
        try w.blob(value);
    }
};
test "external header rejects peer frames and length before allocation" {
    const h = Header{ .kind = .open, .stream = 3, .sequence = 0, .payload_bytes = 500 };
    var raw = try h.encode();
    try std.testing.expectEqualDeep(h, try Header.decode(&raw, 500));
    try std.testing.expectError(error.FrameTooLarge, Header.decode(&raw, 499));
    raw[7] = 1;
    try std.testing.expectError(error.UnsupportedFlags, Header.decode(&raw, 500));
    raw[0] = 'X';
    try std.testing.expectError(error.InvalidProtocol, Header.decode(&raw, 500));
    try std.testing.expectError(error.InvalidStream, (Header{ .kind = .open, .stream = 0, .sequence = 0, .payload_bytes = 0 }).encode());
}
