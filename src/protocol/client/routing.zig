//! External locators are typed endpoints, never HTTP redirects or peer grants.
const std = @import("std");
const codec = @import("bytes.zig");
pub const Endpoint = struct {
    host: []const u8,
    port: u16,
    server_name: []const u8,
    pub fn validate(self: Endpoint) !void {
        if (self.host.len == 0 or self.server_name.len == 0 or self.port == 0) return error.InvalidEndpoint;
        for ([_][]const u8{ self.host, self.server_name }) |part| {
            for (part) |c| if (c <= 0x20 or c >= 0x7f or c == '/' or c == '\\' or c == '@' or c == '?' or c == '#') return error.InvalidEndpoint;
        }
    }
    pub fn clone(self: Endpoint, a: std.mem.Allocator) !Endpoint {
        try self.validate();
        const host = try a.dupe(u8, self.host);
        errdefer a.free(host);
        return .{ .host = host, .port = self.port, .server_name = try a.dupe(u8, self.server_name) };
    }
    pub fn write(self: Endpoint, w: *codec.Writer) !void {
        try self.validate();
        try w.blob(self.host);
        try w.int(u16, self.port);
        try w.blob(self.server_name);
    }
    pub fn read(r: *codec.Reader) !Endpoint {
        const self = Endpoint{ .host = try r.blob(), .port = try r.int(u16), .server_name = try r.blob() };
        try self.validate();
        return self;
    }
    pub fn eql(self: Endpoint, other: Endpoint) bool {
        return self.port == other.port and std.mem.eql(u8, self.host, other.host) and std.mem.eql(u8, self.server_name, other.server_name);
    }
};
pub const Target = struct { node: u64, endpoint: Endpoint };

pub fn entityDigest(key: @import("types.zig").EntityKey) ![32]u8 {
    if (key.kind.len == 0 or key.key.len == 0 or key.kind.len > std.math.maxInt(u32) or key.key.len > std.math.maxInt(u32)) return error.InvalidEntityKey;
    var h = @import("../sha256.zig").Sha256.init(.{});
    h.update("burnish-source-key-v1");
    for ([_][]const u8{ key.kind, key.key }) |part| {
        var length: [4]u8 = undefined;
        std.mem.writeInt(u32, &length, @intCast(part.len), .little);
        h.update(&length);
        h.update(part);
    }
    return h.finalResult();
}

/// null destination means this authenticated connection can submit the range.
/// It is not a promise that a bootstrap/LB address permanently names a node.
pub const Projection = struct {
    revision: [32]u8,
    routes: []const Entry,
    pub const Entry = struct { kind: []const u8, first: u64, last: u64, destination: ?Target };
    pub fn write(self: Projection, w: *codec.Writer) !void {
        try w.put(&self.revision);
        try w.int(u32, std.math.cast(u32, self.routes.len) orelse return error.InputTooLarge);
        for (self.routes) |entry| {
            if (entry.kind.len == 0 or entry.first > entry.last) return error.InvalidRoutes;
            try w.blob(entry.kind);
            try w.int(u64, entry.first);
            try w.int(u64, entry.last);
            try w.int(u8, if (entry.destination != null) 1 else 0);
            if (entry.destination) |target| {
                if (target.node == 0) return error.InvalidRoutes;
                try w.int(u64, target.node);
                try target.endpoint.write(w);
            }
        }
    }
    /// Bytes are borrowed from the immutable body; descriptor array belongs to a.
    pub fn read(a: std.mem.Allocator, bytes: []const u8) !Projection {
        var r = codec.Reader{ .bytes = bytes };
        const revision = (try r.take(32))[0..32].*;
        const count = try r.int(u32);
        // Every entry needs a nonempty kind and 21 fixed bytes. Validate before
        // allocation, so a peer cannot inflate the descriptor array by count.
        if (count > (bytes.len - r.offset) / 22) return error.TruncatedInput;
        const entries = try a.alloc(Entry, count);
        errdefer a.free(entries);
        for (entries, 0..) |*entry, i| {
            entry.kind = try r.blob();
            entry.first = try r.int(u64);
            entry.last = try r.int(u64);
            entry.destination = switch (try r.int(u8)) {
                0 => null,
                1 => .{ .node = try r.int(u64), .endpoint = try Endpoint.read(&r) },
                else => return error.InvalidRoutes,
            };
            if (entry.kind.len == 0 or entry.first > entry.last or (entry.destination != null and entry.destination.?.node == 0)) return error.InvalidRoutes;
            if (i != 0) {
                const prior = entries[i - 1];
                const order = std.mem.order(u8, prior.kind, entry.kind);
                if (order == .gt or (order == .eq and prior.last >= entry.first)) return error.InvalidRoutes;
            }
        }
        try r.end();
        return .{ .revision = revision, .routes = entries };
    }
};
