//! One pool entry owns endpoint, resolver operation and authenticated Session.
const std = @import("std");
const Client = @import("client.zig").Client;
const run = @import("../runtime/executor.zig");
const sockets = @import("../net/socket.zig");
const routing = @import("../protocol/client/routing.zig");
const sessions = @import("session.zig");
pub const Entry = struct {
    client: *Client,
    phase: enum { empty, resolving, resolved, live, retiring } = .empty,
    endpoint: ?routing.Endpoint = null,
    session: ?*sessions.Session = null,
    failure: ?anyerror = null,
    auth_noted: bool = false,
    drain_noted: bool = false,
    failure_noted: bool = false,
    users: usize = 0,
    used: u64 = 0,
    node: run.Node = undefined,
    credit: run.Credit = .{},
    pub fn initialize(self: *Entry, client: *Client) !void {
        self.* = .{ .client = client, .node = .{ .context = self, .run = resolveWork } };
        try client.transport.network.resolver.reserve(&self.credit, .progress);
    }
    /// Client lock protects phase; the endpoint remains owned through resolution.
    pub fn start(self: *Entry, endpoint: routing.Endpoint) !void {
        std.debug.assert(self.phase == .empty);
        self.endpoint = try endpoint.clone(self.client.memory.allocator);
        self.failure = null;
        self.auth_noted = false;
        self.drain_noted = false;
        self.failure_noted = false;
        self.phase = .resolving;
        var node: ?*run.Node = &self.node;
        self.client.transport.network.resolver.submitReserved(&self.credit, &node) catch @panic("reserved SDK resolver");
    }
    fn createSession(self: *Entry) !*sessions.Session {
        const c = self.client;
        const net = &c.transport.network;
        const endpoint = self.endpoint.?;
        const address = try resolve(c.root.io, endpoint.host, endpoint.port);
        const fd = try sockets.connect(address);
        errdefer _ = std.c.close(fd);
        const server_name = try c.memory.allocator.dupeSentinel(u8, endpoint.server_name, 0);
        defer c.memory.allocator.free(server_name);
        const session = try sessions.Session.create(c.memory, net.driver, net.workers, fd, net.tls, server_name, true, net.credential, c.bound_domain, c.bound_client, net.session_plan);
        session.events = .{ .context = c, .changed = Client.changed };
        return session;
    }
    fn resolveWork(pointer: *anyopaque) void {
        const self: *Entry = @ptrCast(@alignCast(pointer));
        const c = self.client;
        var failure: ?anyerror = null;
        const session = self.createSession() catch |err| failed: {
            failure = err;
            break :failed null;
        };
        c.lock.lockUncancelable(c.root.io);
        self.session = session;
        self.failure = failure;
        self.phase = .resolved;
        c.postLocked();
        c.lock.unlock(c.root.io);
    }
    pub fn clear(self: *Entry) void {
        std.debug.assert(self.users == 0 and self.session == null and self.phase != .resolving);
        if (self.endpoint) |endpoint| freeEndpoint(self.client.memory.allocator, endpoint);
        self.endpoint = null;
        self.phase = .empty;
        self.failure = null;
        self.auth_noted = false;
        self.drain_noted = false;
        self.failure_noted = false;
    }
};
pub fn freeEndpoint(a: std.mem.Allocator, endpoint: routing.Endpoint) void {
    a.free(endpoint.host);
    a.free(endpoint.server_name);
}
fn resolve(io: std.Io, host: []const u8, port: u16) !std.Io.net.IpAddress {
    return sockets.resolveHost(io, host, port);
}

test "ZS-382 connection.resolve handles IPv4, IPv6, localhost, and rejects invalid hostnames without bounded queue deadlock" {
    const io = std.testing.io;
    const ip4 = try resolve(io, "127.0.0.1", 18942);
    try std.testing.expect(ip4 == .ip4);
    try std.testing.expectEqual(@as(u16, 18942), ip4.ip4.port);

    const ip6 = try resolve(io, "::1", 18943);
    try std.testing.expect(ip6 == .ip6);
    try std.testing.expectEqual(@as(u16, 18943), ip6.ip6.port);

    const local = try resolve(io, "localhost", 18944);
    switch (local) {
        .ip4 => |a| try std.testing.expectEqual(@as(u16, 18944), a.port),
        .ip6 => |a| try std.testing.expectEqual(@as(u16, 18944), a.port),
    }

    try std.testing.expectError(error.InvalidHostName, resolve(io, "", 18942));
}
