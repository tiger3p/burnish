const std = @import("std");
const envs = @import("../runtime/environment.zig");
const run = @import("../runtime/executor.zig");
const reactors = @import("../runtime/reactor.zig");
const tls = @import("../net/tls.zig");
const channels = @import("../net/channel.zig");
const wire = @import("../protocol/client/root.zig");
const sdk = @import("session.zig");
const requests = @import("request.zig");
const Peer = struct {
    channel: *channels.Channel = undefined,
    input: [512]u8 = undefined,
    output: [1024]u8 = undefined,
    assembler: wire.assembler.Assembler = undefined,
    transfer: channels.Transfer = undefined,
    stream: ?wire.stream.Stream = null,
    control_sequence: u32 = 0,
    input_at: usize = 0,
    busy: bool = false,
    closed: std.Io.Event = .unset,
    failure: ?anyerror = null,
    hold_result: bool = false,
    pending_bytes: usize = 0,
    result_prepared: std.Io.Event = .unset,
    release_command: reactors.Command = undefined,
    fn releaseResult(pointer: *anyopaque, _: *reactors.Reactor) void {
        const self: *Peer = @ptrCast(@alignCast(pointer));
        self.send(self.pending_bytes) catch |err| self.channel.close(err);
    }
    fn opened(_: *anyopaque) void {}
    fn received(pointer: *anyopaque, input: []const u8) !void {
        const self: *Peer = @ptrCast(@alignCast(pointer));
        try self.assembler.feed(input, .{ .context = self, .admit = admit, .delivered = delivered });
    }
    fn admit(pointer: *anyopaque, h: wire.frame.Header) !void {
        const self: *Peer = @ptrCast(@alignCast(pointer));
        if (h.stream != 0 and h.kind != .open) try self.stream.?.accept(.client, h);
    }
    fn delivered(pointer: *anyopaque, h: wire.frame.Header, payload: []const u8) !void {
        const self: *Peer = @ptrCast(@alignCast(pointer));
        var w = wire.bytes.Writer{ .bytes = self.output[wire.frame.header_bytes..] };
        switch (h.kind) {
            .hello => {
                const hello = try wire.negotiation.Hello.read(payload);
                try (wire.negotiation.Welcome{ .features = hello.optional_features, .domain = @splat(1), .server = 2, .nonce = @splat(3), .frame_bytes = 512, .receive_bytes = 512, .active_calls = 2, .route_revision = @splat(0) }).write(&w);
                try self.sendControl(.welcome, w.offset);
            },
            .authenticate => {
                try std.testing.expectEqualStrings("secret", (try wire.control.Authenticate.read(payload)).token);
                try (wire.control.Authenticated{ .client = "client", .revision = @splat(1) }).write(&w);
                try self.sendControl(.authenticated, w.offset);
            },
            .open => {
                const open = try wire.negotiation.Open.read(payload);
                self.stream = try wire.stream.Stream.init(h.stream, open.input_bytes, open.response_bytes, null);
                self.input_at = 0;
                try self.stream.?.accept(.client, h);
                try (wire.control.Ready{ .input_bytes = open.input_bytes }).write(&w);
                const ready = try self.stream.?.next(.server, .ready, @intCast(w.offset));
                try self.stream.?.accept(.server, ready);
                try self.stream.?.grantInput(open.input_bytes);
                @memcpy(self.output[0..wire.frame.header_bytes], &try ready.encode());
                try self.send(wire.frame.header_bytes + w.offset);
            },
            .input => self.input_at += payload.len,
            .finish_input => {
                try std.testing.expectEqual(self.stream.?.input_bytes, self.input_at);
                const hits = [_]wire.types.Hit{.{ .kind = "item", .key = "one", .score = 1.25 }};
                try wire.methods.writeSearchResult(&w, .{ .view = 9, .cut = 12, .count = 100, .hits = &hits });
                const result = try self.stream.?.next(.server, .result, @intCast(w.offset));
                try self.stream.?.accept(.server, result);
                @memcpy(self.output[0..wire.frame.header_bytes], &try result.encode());
                const end_at = wire.frame.header_bytes + w.offset;
                w = .{ .bytes = self.output[end_at + wire.frame.header_bytes ..] };
                try (wire.negotiation.End{ .status = .observed, .code = .ok }).write(&w);
                const end = try self.stream.?.next(.server, .end, @intCast(w.offset));
                try self.stream.?.accept(.server, end);
                @memcpy(self.output[end_at..][0..wire.frame.header_bytes], &try end.encode());
                self.pending_bytes = end_at + wire.frame.header_bytes + w.offset;
                if (self.hold_result) self.result_prepared.set(std.testing.io) else try self.send(self.pending_bytes);
            },
            .credit => _ = try wire.control.Credit.read(payload),
            .cancel => _ = try wire.control.Cancel.read(payload),
            .input_closed => {},
            else => return error.UnexpectedFrame,
        }
    }
    fn sendControl(self: *Peer, kind: wire.frame.Kind, n: usize) !void {
        const header = wire.frame.Header{ .kind = kind, .stream = 0, .sequence = self.control_sequence, .payload_bytes = @intCast(n) };
        self.control_sequence += 1;
        @memcpy(self.output[0..wire.frame.header_bytes], &try header.encode());
        try self.send(wire.frame.header_bytes + n);
    }
    fn send(self: *Peer, length: usize) !void {
        if (self.busy) return error.FixtureSendOverlap;
        self.busy = true;
        self.transfer = .{ .bytes = self.output[0..length], .context = self, .finished = sent };
        var handle: ?*channels.Transfer = &self.transfer;
        try self.channel.send(&handle);
    }
    fn sent(pointer: *anyopaque, failure: ?anyerror) void {
        const self: *Peer = @ptrCast(@alignCast(pointer));
        self.busy = false;
        if (failure) |err| self.failure = err;
    }
    fn writable(_: *anyopaque) void {}
    fn ended(pointer: *anyopaque, failure: ?anyerror) void {
        const self: *Peer = @ptrCast(@alignCast(pointer));
        if (failure) |err| self.failure = err;
        self.closed.set(std.testing.io);
    }
};
test "native SDK session reuses its only call slot inside closed and preserves independent result" {
    try runSession(false);
}
test "native SDK session notifies cancellation once and retains wire identity through late result" {
    try runSession(true);
}
fn runSession(cancelled: bool) !void {
    const io = std.testing.io;
    const root = try envs.Environment.create(std.testing.allocator, io, null);
    defer root.destroy() catch unreachable;
    const driver = try reactors.Reactor.create(root, .{ .watches = 2, .timers = 6, .commands = 4, .stack_bytes = std.Thread.SpawnConfig.default_stack_size });
    defer driver.destroy();
    const workers = try run.Executor.create(root, .{ .lane = .cpu, .workers = 1, .data_nodes = 0, .progress_nodes = 2 }, std.Thread.SpawnConfig.default_stack_size);
    defer workers.destroy();
    var server_tls = try tls.Context.server("testdata/client-tls/localhost.pem", "testdata/client-tls/localhost-key.pem", 64 * 1024);
    defer server_tls.deinit();
    var client_tls = try tls.Context.client(.{ .file = "testdata/client-tls/localhost.pem" }, 64 * 1024);
    defer client_tls.deinit();
    var fds: [2]std.posix.fd_t = undefined;
    try std.testing.expectEqual(@as(c_int, 0), std.c.socketpair(std.c.AF.UNIX, std.c.SOCK.STREAM, 0, &fds));
    var peer = Peer{ .hold_result = cancelled };
    peer.release_command = .{ .context = &peer, .run = Peer.releaseResult };
    try driver.reserve(&peer.release_command);
    defer driver.release(&peer.release_command);
    peer.assembler = .{ .payload = &peer.input };
    peer.channel = try channels.Channel.create(root, driver, fds[0], server_tls, null, false, .{ .receive_turn_bytes = 512, .queued_send_bytes = 1024, .handshake_ns = 5 * std.time.ns_per_s }, .{ .context = &peer, .opened = Peer.opened, .received = Peer.received, .writable = Peer.writable, .closed = Peer.ended });
    const session = try sdk.Session.create(root, driver, workers, fds[1], client_tls, "localhost", false, "secret", @splat(1), "client", .{ .active_calls = 1, .frame_bytes = 512, .handshake_ns = 5 * std.time.ns_per_s, .drain_ns = 5 * std.time.ns_per_s });
    peer.channel.start();
    session.start();
    session.connected.waitUncancelable(io);
    try std.testing.expectEqual(@as(?anyerror, null), session.connection_failure);
    const Context = struct {
        session: *sdk.Session,
        root: *envs.Environment,
        again: bool,
        next_ticket: ?sdk.Ticket = null,
        completed_count: usize = 0,
        ticket: ?sdk.Ticket = null,
        result: ?*@import("result.zig").Result = null,
        failure: ?anyerror = null,
        completion_ready: std.Io.Event = .unset,
        closed: std.Io.Event = .unset,
        fn completed(pointer: *anyopaque, completion: sdk.Completion) void {
            const self: *@This() = @ptrCast(@alignCast(pointer));
            self.completed_count += 1;
            switch (completion) {
                .result => |result| {
                    if (self.result) |previous| previous.release();
                    self.result = result;
                },
                .transport => |failure| self.failure = failure.cause,
            }
            self.completion_ready.set(std.testing.io);
        }
        fn ended(pointer: *anyopaque, ticket: sdk.Ticket) void {
            const self: *@This() = @ptrCast(@alignCast(pointer));
            if (self.again) {
                self.again = false;
                var request: ?*requests.Request = requests.Request.search(self.root, .{ .query = .match_all, .mode = .nrt, .limit = 10 }, 512) catch |err| {
                    self.failure = err;
                    self.closed.set(std.testing.io);
                    return;
                };
                defer if (request) |owned| owned.release();
                self.next_ticket = self.session.submit(&request, .{ .response_bytes = 512, .deadline_ns = 5 * std.time.ns_per_s }, .{ .context = self, .completed = completed, .closed = ended }) catch |err| {
                    self.failure = err;
                    self.closed.set(std.testing.io);
                    return;
                };
                return;
            }
            self.ticket = ticket;
            self.closed.set(std.testing.io);
        }
    };
    var context = Context{ .session = session, .root = root, .again = !cancelled };
    var request: ?*requests.Request = try requests.Request.search(root, .{ .query = .match_all, .mode = .nrt, .limit = 10 }, 512);
    const ticket = try session.submit(&request, .{ .response_bytes = 512, .deadline_ns = 5 * std.time.ns_per_s }, .{ .context = &context, .completed = Context.completed, .closed = Context.ended });
    try std.testing.expect(request == null);
    if (cancelled) {
        peer.result_prepared.waitUncancelable(io);
        session.cancel(ticket);
        context.completion_ready.waitUncancelable(io);
        try std.testing.expectEqual(@as(?anyerror, error.Cancelled), context.failure);
        var command: ?*reactors.Command = &peer.release_command;
        try driver.post(&command);
    }
    context.closed.waitUncancelable(io);
    try std.testing.expectEqualDeep(context.next_ticket orelse ticket, context.ticket.?);
    try std.testing.expectEqual(@as(usize, if (cancelled) 1 else 2), context.completed_count);
    if (!cancelled) try std.testing.expectEqual(@as(?anyerror, null), context.failure);
    session.close();
    try session.join();
    try session.destroy();
    peer.channel.close(null);
    peer.closed.waitUncancelable(io);
    try peer.channel.destroy();
    if (context.result) |result| {
        defer result.release();
        try std.testing.expect(!cancelled);
        try std.testing.expectEqual(@as(u64, 100), result.value().search.count);
        try std.testing.expectEqualStrings("one", result.value().search.hits[0].key);
    } else try std.testing.expect(cancelled);
}
