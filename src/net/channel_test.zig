const std = @import("std");
const envs = @import("../runtime/environment.zig");
const reactors = @import("../runtime/reactor.zig");
const tls = @import("tls.zig");
const channels = @import("channel.zig");

test "native TCP connected and accepted sockets disable kernel frame coalescing" {
    const sockets = @import("socket.zig");
    const address: std.Io.net.IpAddress = .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = 0 } };
    var listener = try address.listen(std.testing.io, .{});
    defer listener.deinit(std.testing.io);
    const client = try sockets.connect(listener.socket.address);
    defer _ = std.c.close(client);
    const server = (try sockets.accept(listener.socket.handle)) orelse return error.MissingConnection;
    defer _ = std.c.close(server);
    for ([_]std.posix.fd_t{ client, server }) |fd| {
        var enabled: c_int = 0;
        var length: std.c.socklen_t = @sizeOf(c_int);
        try std.testing.expectEqual(@as(c_int, 0), std.c.getsockopt(fd, std.c.IPPROTO.TCP, std.c.TCP.NODELAY, &enabled, &length));
        // Darwin returns the enabled flag bit, not necessarily the integer 1.
        try std.testing.expect(enabled != 0);
    }
}

test "TLS byte channel completes owned transfers and drains before close notification" {
    const io = std.testing.io;
    const root = try envs.Environment.create(std.testing.allocator, io, null);
    defer root.destroy() catch unreachable;
    const reactor = try reactors.Reactor.create(root, .{ .watches = 2, .timers = 4, .commands = 2, .stack_bytes = std.Thread.SpawnConfig.default_stack_size });
    defer reactor.destroy();
    var server_context = try tls.Context.server("testdata/client-tls/localhost.pem", "testdata/client-tls/localhost-key.pem", 64 * 1024);
    defer server_context.deinit();
    var client_context = try tls.Context.client(.{ .file = "testdata/client-tls/localhost.pem" }, 64 * 1024);
    defer client_context.deinit();
    var fds: [2]std.posix.fd_t = undefined;
    try std.testing.expectEqual(@as(c_int, 0), std.c.socketpair(std.c.AF.UNIX, std.c.SOCK.STREAM, 0, &fds));
    const Context = struct {
        channel: *channels.Channel = undefined,
        reactor: *reactors.Reactor,
        client: bool,
        count: usize = 0,
        received_all: bool = false,
        sent: bool = false,
        failure: ?anyerror = null,
        done: std.Io.Event = .unset,
        closed: std.Io.Event = .unset,
        transfer: channels.Transfer = undefined,
        timer: reactors.Timer = undefined,
        fn observer(self: *@This()) channels.Observer {
            self.timer = .{ .context = self, .handle = deadline };
            return .{ .context = self, .opened = opened, .received = received, .writable = writable, .closed = ended };
        }
        fn opened(pointer: *anyopaque) void {
            const self: *@This() = @ptrCast(@alignCast(pointer));
            self.timer = .{ .context = self, .handle = deadline };
            self.reactor.arm(&self.timer, self.reactor.now() + 5 * std.time.ns_per_s) catch unreachable;
            self.transfer = .{ .bytes = if (self.client) "query" else "result", .context = self, .finished = finished };
            if (self.client) self.send();
        }
        fn send(self: *@This()) void {
            var transfer: ?*channels.Transfer = &self.transfer;
            self.channel.send(&transfer) catch |err| {
                self.failure = err;
                self.done.set(std.testing.io);
            };
        }
        fn received(pointer: *anyopaque, data: []const u8) !void {
            const self: *@This() = @ptrCast(@alignCast(pointer));
            const expected: []const u8 = if (self.client) "result" else "query";
            if (data.len > expected.len - self.count or !std.mem.eql(u8, expected[self.count..][0..data.len], data)) return error.IncorrectPayload;
            self.count += data.len;
            if (self.count == expected.len) {
                self.received_all = true;
                if (self.client) {
                    self.reactor.cancel(&self.timer);
                    self.done.set(std.testing.io);
                } else self.send();
            }
        }
        fn finished(pointer: *anyopaque, failure: ?anyerror) void {
            const self: *@This() = @ptrCast(@alignCast(pointer));
            self.sent = failure == null;
            if (failure) |err| {
                self.failure = err;
                self.done.set(std.testing.io);
            }
            if (!self.client) self.reactor.cancel(&self.timer);
        }
        fn writable(_: *anyopaque) void {}
        fn deadline(pointer: *anyopaque, _: *reactors.Reactor, _: reactors.TimerEvent) void {
            const self: *@This() = @ptrCast(@alignCast(pointer));
            self.failure = error.TestDeadline;
            self.done.set(std.testing.io);
            self.channel.close(error.TestDeadline);
        }
        fn ended(pointer: *anyopaque, failure: ?anyerror) void {
            const self: *@This() = @ptrCast(@alignCast(pointer));
            self.reactor.cancel(&self.timer);
            if (!self.received_all) {
                self.failure = failure orelse error.UnexpectedClose;
                self.done.set(std.testing.io);
            }
            self.closed.set(std.testing.io);
        }
    };
    var server = Context{ .reactor = reactor, .client = false };
    var client = Context{ .reactor = reactor, .client = true };
    const plan = channels.Plan{ .receive_turn_bytes = 4, .queued_send_bytes = 16, .handshake_ns = 5 * std.time.ns_per_s };
    server.channel = try channels.Channel.create(root, reactor, fds[0], server_context, null, false, plan, server.observer());
    client.channel = try channels.Channel.create(root, reactor, fds[1], client_context, "localhost", false, plan, client.observer());
    server.channel.start();
    client.channel.start();
    client.done.waitUncancelable(io);
    client.channel.close(null);
    server.channel.close(null);
    client.closed.waitUncancelable(io);
    server.closed.waitUncancelable(io);
    try client.channel.destroy();
    try server.channel.destroy();
    try std.testing.expect(client.failure == null);
    try std.testing.expect(server.failure == null);
    try std.testing.expect(client.sent and server.sent and client.received_all and server.received_all);
}

test "ZS-375 TLS channel drains turn-capped unread records cleanly when peer closes immediately" {
    const io = std.testing.io;
    const root = try envs.Environment.create(std.testing.allocator, io, null);
    defer root.destroy() catch unreachable;
    const reactor = try reactors.Reactor.create(root, .{ .watches = 2, .timers = 4, .commands = 2, .stack_bytes = std.Thread.SpawnConfig.default_stack_size });
    defer reactor.destroy();
    var server_context = try tls.Context.server("testdata/client-tls/localhost.pem", "testdata/client-tls/localhost-key.pem", 64 * 1024);
    defer server_context.deinit();
    var client_context = try tls.Context.client(.{ .file = "testdata/client-tls/localhost.pem" }, 64 * 1024);
    defer client_context.deinit();
    var fds: [2]std.posix.fd_t = undefined;
    try std.testing.expectEqual(@as(c_int, 0), std.c.socketpair(std.c.AF.UNIX, std.c.SOCK.STREAM, 0, &fds));

    var payload: [512]u8 = undefined;
    for (&payload, 0..) |*b, i| b.* = @truncate((i * 31) ^ 0xa5);

    const ServerCtx = struct {
        channel: *channels.Channel = undefined,
        payload: []const u8,
        transfer: channels.Transfer = undefined,
        closed: std.Io.Event = .unset,
        fn observer(self: *@This()) channels.Observer {
            return .{ .context = self, .opened = opened, .received = received, .writable = writable, .closed = ended };
        }
        fn opened(ptr: *anyopaque) void {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            self.transfer = .{ .bytes = self.payload, .context = self, .finished = finished };
            var h: ?*channels.Transfer = &self.transfer;
            self.channel.send(&h) catch {};
        }
        fn received(_: *anyopaque, _: []const u8) !void {}
        fn finished(ptr: *anyopaque, _: ?anyerror) void {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            // Immediately close the peer TLS channel + fd once payload is sent!
            self.channel.close(null);
        }
        fn writable(_: *anyopaque) void {}
        fn ended(ptr: *anyopaque, _: ?anyerror) void {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            self.closed.set(std.testing.io);
        }
    };

    const ClientCtx = struct {
        channel: *channels.Channel = undefined,
        got: [512]u8 = undefined,
        len: usize = 0,
        failure: ?anyerror = null,
        closed: std.Io.Event = .unset,
        fn observer(self: *@This()) channels.Observer {
            return .{ .context = self, .opened = opened, .received = received, .writable = writable, .closed = ended };
        }
        fn opened(_: *anyopaque) void {}
        fn received(ptr: *anyopaque, data: []const u8) !void {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            if (self.len + data.len > self.got.len) return error.TooManyBytes;
            @memcpy(self.got[self.len..][0..data.len], data);
            self.len += data.len;
        }
        fn writable(_: *anyopaque) void {}
        fn ended(ptr: *anyopaque, err: ?anyerror) void {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            self.failure = err;
            self.closed.set(std.testing.io);
        }
    };

    var srv = ServerCtx{ .payload = &payload };
    var cli = ClientCtx{};
    // Tiny `receive_turn_bytes = 16` forces 32 read turns after server sends all 512B + closes.
    const srv_plan = channels.Plan{ .receive_turn_bytes = 1024, .queued_send_bytes = 1024, .handshake_ns = 5 * std.time.ns_per_s };
    const cli_plan = channels.Plan{ .receive_turn_bytes = 16, .queued_send_bytes = 64, .handshake_ns = 5 * std.time.ns_per_s };
    srv.channel = try channels.Channel.create(root, reactor, fds[0], server_context, null, false, srv_plan, srv.observer());
    cli.channel = try channels.Channel.create(root, reactor, fds[1], client_context, "localhost", false, cli_plan, cli.observer());
    srv.channel.start();
    cli.channel.start();
    srv.closed.waitUncancelable(io);
    cli.closed.waitUncancelable(io);
    try srv.channel.destroy();
    try cli.channel.destroy();

    try std.testing.expectEqual(@as(usize, payload.len), cli.len);
    try std.testing.expectEqualSlices(u8, &payload, &cli.got);
}
