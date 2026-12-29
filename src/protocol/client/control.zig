//! Small connection/control records. Decoded slices borrow the frame backing;
//! credential processing and resource reservation belong to their owners.
const std = @import("std");
const bytes = @import("bytes.zig");
const frame = @import("frame.zig");
const types = @import("types.zig");
fn number(w: *bytes.Writer, id: u16, comptime T: type, value: T) !void {
    var raw: [@sizeOf(T)]u8 = undefined;
    std.mem.writeInt(T, &raw, value, .little);
    try frame.Fields.write(w, id, &raw);
}
fn readNumber(comptime T: type, f: frame.Fields.Field) !T {
    if (f.value.len != @sizeOf(T)) return error.InvalidFields;
    return std.mem.readInt(T, f.value[0..@sizeOf(T)], .little);
}
pub const Authenticate = struct {
    token: []const u8,
    pub fn write(self: Authenticate, w: *bytes.Writer) !void {
        if (self.token.len == 0) return error.MissingCredential;
        try frame.Fields.write(w, 1, self.token);
    }
    pub fn read(input: []const u8) !Authenticate {
        var token: ?[]const u8 = null;
        var fields = frame.Fields{ .reader = .{ .bytes = input } };
        while (try fields.next()) |f| switch (f.id) {
            1 => token = f.value,
            else => try frame.Fields.unknown(f),
        };
        const value = token orelse return error.MissingField;
        if (value.len == 0) return error.MissingCredential;
        return .{ .token = value };
    }
};
pub const Authenticated = struct {
    client: []const u8,
    revision: [32]u8,
    pub fn write(self: Authenticated, w: *bytes.Writer) !void {
        if (self.client.len == 0) return error.InvalidPrincipal;
        try frame.Fields.write(w, 1, self.client);
        try frame.Fields.write(w, 2, &self.revision);
    }
    pub fn read(input: []const u8) !Authenticated {
        var client: ?[]const u8 = null;
        var revision: ?[32]u8 = null;
        var fields = frame.Fields{ .reader = .{ .bytes = input } };
        while (try fields.next()) |f| switch (f.id) {
            1 => client = f.value,
            2 => {
                if (f.value.len != 32) return error.InvalidFields;
                revision = f.value[0..32].*;
            },
            else => try frame.Fields.unknown(f),
        };
        const value = client orelse return error.MissingField;
        if (value.len == 0) return error.InvalidPrincipal;
        return .{ .client = value, .revision = revision orelse return error.MissingField };
    }
};
pub const Ready = struct {
    input_bytes: u64,
    pub fn write(self: Ready, w: *bytes.Writer) !void {
        try number(w, 1, u64, self.input_bytes);
    }
    pub fn read(input: []const u8) !Ready {
        var value: ?u64 = null;
        var fields = frame.Fields{ .reader = .{ .bytes = input } };
        while (try fields.next()) |f| switch (f.id) {
            1 => value = try readNumber(u64, f),
            else => try frame.Fields.unknown(f),
        };
        return .{ .input_bytes = value orelse return error.MissingField };
    }
};
/// A permit's ordinal is single-use on its issuing authenticated connection.
/// Limits describe actual backing, not a promise to admit source execution.
pub const Permit = struct {
    ordinal: u64,
    input_bytes: u64,
    response_bytes: u64,
    pub const encoded_bytes = 24;
    pub fn write(self: Permit, w: *bytes.Writer) !void {
        if (self.ordinal == 0 or self.response_bytes == 0) return error.InvalidPermit;
        try w.int(u64, self.ordinal);
        try w.int(u64, self.input_bytes);
        try w.int(u64, self.response_bytes);
    }
    pub fn read(input: []const u8) !Permit {
        var r = bytes.Reader{ .bytes = input };
        const self = Permit{ .ordinal = try r.int(u64), .input_bytes = try r.int(u64), .response_bytes = try r.int(u64) };
        try r.end();
        if (self.ordinal == 0 or self.response_bytes == 0) return error.InvalidPermit;
        return self;
    }
};
pub const Credit = struct {
    direction: enum(u8) { input = 1, result = 2 },
    stream: u64,
    amount: u64,
    permit: ?Permit = null,
    pub fn write(self: Credit, w: *bytes.Writer) !void {
        try number(w, 1, u8, @backingInt(self.direction));
        try number(w, 2, u64, self.stream);
        try number(w, 3, u64, self.amount);
        if (self.permit) |p| {
            var raw: [Permit.encoded_bytes]u8 = undefined;
            var out = bytes.Writer{ .bytes = &raw };
            try p.write(&out);
            try frame.Fields.write(w, 4, &raw);
        }
    }
    pub fn read(input: []const u8) !Credit {
        var out = Credit{ .direction = undefined, .stream = undefined, .amount = undefined };
        var mask: u8 = 0;
        var fields = frame.Fields{ .reader = .{ .bytes = input } };
        while (try fields.next()) |f| switch (f.id) {
            1 => {
                out.direction = std.enums.fromInt(@TypeOf(out.direction), try readNumber(u8, f)) orelse return error.InvalidDirection;
                mask |= 1;
            },
            2 => {
                out.stream = try readNumber(u64, f);
                mask |= 2;
            },
            3 => {
                out.amount = try readNumber(u64, f);
                mask |= 4;
            },
            4 => out.permit = try Permit.read(f.value),
            else => try frame.Fields.unknown(f),
        };
        if (mask != 7) return error.MissingField;
        if (out.permit != null and (out.direction != .input or out.stream != 0)) return error.InvalidPermit;
        if (out.amount == 0 and out.permit == null) return error.InvalidCredit;
        return out;
    }
};
pub const Cancel = struct {
    code: types.Code,
    pub fn write(self: Cancel, w: *bytes.Writer) !void {
        try number(w, 1, u16, @backingInt(self.code));
    }
    pub fn read(input: []const u8) !Cancel {
        var code: ?types.Code = null;
        var fields = frame.Fields{ .reader = .{ .bytes = input } };
        while (try fields.next()) |f| switch (f.id) {
            1 => code = std.enums.fromInt(types.Code, try readNumber(u16, f)) orelse return error.InvalidStatus,
            else => try frame.Fields.unknown(f),
        };
        return .{ .code = code orelse return error.MissingField };
    }
};
pub const Drain = struct {
    last_stream: u64,
    code: types.Code,
    pub fn write(self: Drain, w: *bytes.Writer) !void {
        try number(w, 1, u64, self.last_stream);
        try number(w, 2, u16, @backingInt(self.code));
    }
    pub fn read(input: []const u8) !Drain {
        var stream: ?u64 = null;
        var code: ?types.Code = null;
        var fields = frame.Fields{ .reader = .{ .bytes = input } };
        while (try fields.next()) |f| switch (f.id) {
            1 => stream = try readNumber(u64, f),
            2 => code = std.enums.fromInt(types.Code, try readNumber(u16, f)) orelse return error.InvalidStatus,
            else => try frame.Fields.unknown(f),
        };
        return .{ .last_stream = stream orelse return error.MissingField, .code = code orelse return error.MissingField };
    }
};
