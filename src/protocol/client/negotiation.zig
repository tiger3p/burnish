//! Negotiation and call envelopes are small TLV records, decoded before large
//! user payload reservation. Borrowed bytes stay owned by the connection/call.
const std = @import("std");
const bytes = @import("bytes.zig");
const frame = @import("frame.zig");
const types = @import("types.zig");
pub const ObservationContext = @import("../../runtime/observation/context.zig").Context;
pub const Features = struct {
    pub const admin_obs: u64 = 1 << 28;
    pub const iam: u64 = 1 << 27;
    pub const collections: u64 = 1 << 26;
    pub const lifecycle: u64 = 1 << 25;
    pub const backup: u64 = 1 << 24;
    pub const search_inspect: u64 = 1 << 23;
    pub const entity_get: u64 = 1 << 22;
    pub const owner: u64 = 1 << 21;
    pub const layout: u64 = 1 << 20;
    pub const membership: u64 = 1 << 19;
    pub const schema: u64 = 1 << 18;
    pub const observation: u64 = 1 << 17;
    pub const mutation: u64 = 1 << 0;
    pub const lookup: u64 = 1 << 1;
    pub const basic_search: u64 = 1 << 2;
    pub const routes: u64 = 1 << 3;
    pub const ingestion: u64 = 1 << 4;
    pub const full_search: u64 = 1 << 5;
    pub const pages: u64 = 1 << 6;
    pub const lexical_graph: u64 = 1 << 7;
    pub const typed_values: u64 = 1 << 8;
    pub const exact_vector: u64 = 1 << 9;
    pub const global_rewrite: u64 = 1 << 10;
    pub const relation_values: u64 = 1 << 11;
    pub const candidate_window: u64 = 1 << 12;
    pub const native_predicates: u64 = 1 << 13;
    pub const computed_score: u64 = 1 << 14;
    pub const lexical_similarity: u64 = 1 << 15;
    pub const model_rerank: u64 = 1 << 16;
    pub const search: u64 = full_search | basic_search | pages | lexical_graph | typed_values | exact_vector | global_rewrite | relation_values | candidate_window | native_predicates | computed_score | lexical_similarity | model_rerank;
};
fn integer(w: *bytes.Writer, id: u16, comptime T: type, value: T) !void {
    var data: [@sizeOf(T)]u8 = undefined;
    std.mem.writeInt(T, &data, value, .little);
    try frame.Fields.write(w, id, &data);
}
fn readInteger(comptime T: type, field: frame.Fields.Field) !T {
    if (field.value.len != @sizeOf(T)) return error.InvalidFields;
    return std.mem.readInt(T, field.value[0..@sizeOf(T)], .little);
}
fn fixed(comptime n: usize, field: frame.Fields.Field) ![n]u8 {
    if (field.value.len != n) return error.InvalidFields;
    return field.value[0..n].*;
}
fn mark(mask: *u32, id: u16) void {
    mask.* |= @as(u32, 1) << @intCast(id - 1);
}
fn required(mask: u32, wanted: u32) !void {
    if (mask & wanted != wanted) return error.MissingField;
}
pub const Hello = struct {
    major: u16 = frame.major,
    optional_features: u64,
    required_features: u64,
    expected_domain: ?[16]u8,
    frame_bytes: u32,
    receive_bytes: u64,
    active_calls: u32,
    pub fn write(self: Hello, w: *bytes.Writer) !void {
        try integer(w, 1, u16, self.major);
        try integer(w, 2, u64, self.optional_features);
        try integer(w, 3, u64, self.required_features);
        if (self.expected_domain) |domain| try frame.Fields.write(w, 4, &domain);
        try integer(w, 5, u32, self.frame_bytes);
        try integer(w, 6, u64, self.receive_bytes);
        try integer(w, 7, u32, self.active_calls);
    }
    pub fn read(input: []const u8) !Hello {
        var out: Hello = undefined;
        out.expected_domain = null;
        var mask: u32 = 0;
        var fields = frame.Fields{ .reader = .{ .bytes = input } };
        while (try fields.next()) |f| switch (f.id) {
            1 => {
                out.major = try readInteger(u16, f);
                mark(&mask, 1);
            },
            2 => {
                out.optional_features = try readInteger(u64, f);
                mark(&mask, 2);
            },
            3 => {
                out.required_features = try readInteger(u64, f);
                mark(&mask, 3);
            },
            4 => out.expected_domain = try fixed(16, f),
            5 => {
                out.frame_bytes = try readInteger(u32, f);
                mark(&mask, 5);
            },
            6 => {
                out.receive_bytes = try readInteger(u64, f);
                mark(&mask, 6);
            },
            7 => {
                out.active_calls = try readInteger(u32, f);
                mark(&mask, 7);
            },
            else => try frame.Fields.unknown(f),
        };
        try required(mask, 0b1110111);
        if (out.frame_bytes == 0 or out.receive_bytes == 0 or out.active_calls == 0) return error.InvalidLimits;
        return out;
    }
};
pub const Welcome = struct {
    major: u16 = frame.major,
    features: u64,
    domain: [16]u8,
    server: u64,
    nonce: [16]u8,
    frame_bytes: u32,
    receive_bytes: u64,
    active_calls: u32,
    route_revision: [32]u8,
    pub fn write(self: Welcome, w: *bytes.Writer) !void {
        try integer(w, 1, u16, self.major);
        try integer(w, 2, u64, self.features);
        try frame.Fields.write(w, 3, &self.domain);
        try integer(w, 4, u64, self.server);
        try frame.Fields.write(w, 5, &self.nonce);
        try integer(w, 6, u32, self.frame_bytes);
        try integer(w, 7, u64, self.receive_bytes);
        try integer(w, 8, u32, self.active_calls);
        try frame.Fields.write(w, 9, &self.route_revision);
    }
    pub fn read(input: []const u8) !Welcome {
        var out: Welcome = undefined;
        var mask: u32 = 0;
        var fields = frame.Fields{ .reader = .{ .bytes = input } };
        while (try fields.next()) |f| {
            switch (f.id) {
                1 => out.major = try readInteger(u16, f),
                2 => out.features = try readInteger(u64, f),
                3 => out.domain = try fixed(16, f),
                4 => out.server = try readInteger(u64, f),
                5 => out.nonce = try fixed(16, f),
                6 => out.frame_bytes = try readInteger(u32, f),
                7 => out.receive_bytes = try readInteger(u64, f),
                8 => out.active_calls = try readInteger(u32, f),
                9 => out.route_revision = try fixed(32, f),
                else => {
                    try frame.Fields.unknown(f);
                    continue;
                },
            }
            mark(&mask, f.id);
        }
        try required(mask, 0b111111111);
        if (out.frame_bytes == 0 or out.receive_bytes == 0 or out.active_calls == 0) return error.InvalidLimits;
        return out;
    }
    pub fn accept(self: Welcome, hello: Hello) !void {
        if (self.major != frame.major or self.major != hello.major) return error.UnsupportedVersion;
        if (hello.expected_domain) |domain| if (!std.mem.eql(u8, &domain, &self.domain)) return error.WrongDomain;
        if (self.features & hello.required_features != hello.required_features or self.features & ~(hello.optional_features | hello.required_features) != 0) return error.UnsupportedCapability;
    }
};
pub const Open = struct {
    observation: ?ObservationContext = null,
    method: types.Method,
    deadline_ns: u64,
    identity: ?[]const u8,
    input_bytes: u64,
    response_bytes: u64,
    permit: ?[]const u8 = null,
    act_as: ?[]const u8 = null,
    pub fn write(self: Open, w: *bytes.Writer) !void {
        try integer(w, 1, u16, @backingInt(self.method));
        try integer(w, 2, u64, self.deadline_ns);
        if (self.identity) |id| try frame.Fields.write(w, 3, id);
        try integer(w, 4, u64, self.input_bytes);
        try integer(w, 5, u64, self.response_bytes);
        if (self.permit) |p| try frame.Fields.write(w, 6, p);
        if (self.observation) |o| try frame.Fields.write(w, 7, &o.encode());
        if (self.act_as) |aa| try frame.Fields.write(w, 8, aa);
    }
    pub fn read(input: []const u8) !Open {
        var out: Open = undefined;
        out.identity = null;
        out.permit = null;
        out.observation = null;
        out.act_as = null;
        var mask: u32 = 0;
        var fields = frame.Fields{ .reader = .{ .bytes = input } };
        while (try fields.next()) |f| switch (f.id) {
            1 => {
                out.method = std.enums.fromInt(types.Method, try readInteger(u16, f)) orelse return error.UnsupportedMethod;
                mark(&mask, 1);
            },
            2 => {
                out.deadline_ns = try readInteger(u64, f);
                mark(&mask, 2);
            },
            3 => out.identity = f.value,
            4 => {
                out.input_bytes = try readInteger(u64, f);
                mark(&mask, 4);
            },
            5 => {
                out.response_bytes = try readInteger(u64, f);
                mark(&mask, 5);
            },
            6 => out.permit = f.value,
            7 => out.observation = try ObservationContext.decode(f.value),
            8 => {
                if (f.value.len == 0 or f.value.len > 128 or !std.unicode.utf8ValidateSlice(f.value)) return error.InvalidFields;
                out.act_as = f.value;
            },
            else => try frame.Fields.unknown(f),
        };
        try required(mask, 0b11011);
        if (out.deadline_ns == 0 or out.response_bytes == 0) return error.InvalidLimits;
        if ((out.method == .mutate or out.method == .lookup_request) and (out.identity == null or out.identity.?.len == 0)) return error.MissingRequestIdentity;
        return out;
    }
};
pub const End = struct {
    status: types.Status,
    code: types.Code,
    identity: ?[]const u8 = null,
    original_digest: ?[32]u8 = null,
    version: ?types.WriteVersion = null,
    metadata: ?[]const u8 = null,
    detail: ?[]const u8 = null,
    pub fn write(self: End, w: *bytes.Writer) !void {
        try integer(w, 1, u16, @backingInt(self.status));
        try integer(w, 2, u16, @backingInt(self.code));
        if (self.identity) |id| try frame.Fields.write(w, 3, id);
        if (self.original_digest) |digest| try frame.Fields.write(w, 4, &digest);
        if (self.version) |v| try frame.Fields.write(w, 5, &v.encode());
        if (self.metadata) |m| try frame.Fields.write(w, 6, m);
        if (self.detail) |d| try frame.Fields.write(w, 7, d);
    }
    pub fn read(input: []const u8, domain: [16]u8) !End {
        var out = End{ .status = undefined, .code = undefined };
        var mask: u32 = 0;
        var fields = frame.Fields{ .reader = .{ .bytes = input } };
        while (try fields.next()) |f| switch (f.id) {
            1 => {
                out.status = std.enums.fromInt(types.Status, try readInteger(u16, f)) orelse return error.InvalidStatus;
                mark(&mask, 1);
            },
            2 => {
                out.code = std.enums.fromInt(types.Code, try readInteger(u16, f)) orelse return error.InvalidStatus;
                mark(&mask, 2);
            },
            3 => out.identity = f.value,
            4 => out.original_digest = try fixed(32, f),
            5 => out.version = try types.WriteVersion.decode(f.value, domain),
            6 => out.metadata = f.value,
            7 => out.detail = f.value,
            else => try frame.Fields.unknown(f),
        };
        try required(mask, 3);
        if (out.status == .applied and (out.code != .ok or out.version == null)) return error.InvalidStatus;
        return out;
    }
};
/// Enough room for required handshake and a durable mutation's fixed terminal.
/// Optional identity echo is omitted when it would exceed the selected frame.
pub const minimum_frame_bytes: usize = blk: {
    var w = bytes.Writer{};
    (Welcome{ .features = 0, .domain = @splat(0), .server = 1, .nonce = @splat(0), .frame_bytes = 1, .receive_bytes = 1, .active_calls = 1, .route_revision = @splat(0) }).write(&w) catch unreachable;
    const welcome = w.offset;
    w = .{};
    (End{ .status = .applied, .code = .ok, .original_digest = @splat(0), .version = .{ .domain = @splat(0), .sequence = 1 }, .metadata = &@as([65]u8, @splat(0)) }).write(&w) catch unreachable;
    break :blk @max(welcome, w.offset);
};

test "observation Open extension survives decode without entering the request identity" {
    const observation = ObservationContext{ .trace_id = @splat(1), .origin_boot = @splat(2), .span_id = 7 };
    const input = Open{ .method = .mutate, .deadline_ns = 100, .identity = "request-key", .input_bytes = 0, .response_bytes = 200, .observation = observation };
    var storage: [256]u8 = undefined;
    var w = bytes.Writer{ .bytes = &storage };
    try input.write(&w);
    const decoded = try Open.read(storage[0..w.offset]);
    try std.testing.expectEqualDeep(observation, decoded.observation.?);
    try std.testing.expectEqualStrings("request-key", decoded.identity.?);
    storage[w.offset - 1] = 0x80;
    try std.testing.expectError(error.InvalidObservationContext, Open.read(storage[0..w.offset]));
}
