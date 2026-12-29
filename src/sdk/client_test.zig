const std = @import("std");
const envs = @import("../runtime/environment.zig");
const sdk = @import("../client.zig");
test "native SDK close cancels captured calls while connection is unauthenticated and returns global credit" {
    const root = try envs.Environment.create(std.testing.allocator, std.testing.io, null);
    defer root.destroy() catch unreachable;
    const address: std.Io.net.IpAddress = .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = 0 } };
    var listener = try address.listen(std.testing.io, .{ .reuse_address = true });
    defer listener.deinit(std.testing.io);
    const client = try sdk.Client.create(std.testing.allocator, std.testing.io, .{ .endpoint = .{ .host = "127.0.0.1", .port = listener.socket.address.getPort(), .server_name = "localhost" }, .trust = .{ .file = "testdata/client-tls/localhost.pem" }, .credential = "secret", .expected_domain = null, .heap_bytes = 1 << 20, .active_calls = 1, .connections = 1, .frame_bytes = 512, .worker_count = 1, .stack_bytes = try sdk.Client.stackBytes(1), .handshake_ns = std.time.ns_per_s, .drain_ns = std.time.ns_per_s, .certificate_bytes = 64 << 10 });
    const Context = struct {
        completions: usize = 0,
        closes: usize = 0,
        failure: ?sdk.Completion = null,
        fn completed(pointer: *anyopaque, completion: sdk.Completion) void {
            const self: *@This() = @ptrCast(@alignCast(pointer));
            self.completions += 1;
            self.failure = completion;
        }
        fn closed(pointer: *anyopaque, _: sdk.Ticket) void {
            const self: *@This() = @ptrCast(@alignCast(pointer));
            self.closes += 1;
        }
    };
    var context: Context = .{};
    try std.testing.expectEqual(@as(usize, 1), client.callCapacity());
    const observer: sdk.Observer = .{ .context = &context, .completed = Context.completed, .closed = Context.closed };
    var request: ?*sdk.Request = try sdk.Request.search(root, .{ .query = .match_all, .limit = 1 }, 512);
    _ = try client.submit(&request, .{ .response_bytes = 512, .deadline_ns = std.time.ns_per_s }, observer);
    try std.testing.expect(request == null);
    var excess: ?*sdk.Request = try sdk.Request.search(root, .{ .query = .match_all, .limit = 1 }, 512);
    defer excess.?.release();
    try std.testing.expectError(error.ActiveCallLimit, client.submit(&excess, .{ .response_bytes = 512, .deadline_ns = std.time.ns_per_s }, observer));
    try std.testing.expect(excess != null);
    client.close();
    try client.join();
    try client.destroy();
    try std.testing.expectEqual(@as(usize, 1), context.completions);
    try std.testing.expectEqual(@as(usize, 1), context.closes);
    try std.testing.expectEqual(error.ClientClosing, context.failure.?.transport.cause);
    try std.testing.expect(!context.failure.?.transport.outcome_unknown);
}

test "native SDK Client defaults, callSyncCompletion transport semantics, and SelfJoin protection" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    const address: std.Io.net.IpAddress = .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = 0 } };
    var listener = try address.listen(io, .{ .reuse_address = true });
    defer listener.deinit(io);
    const port = listener.socket.address.getPort();

    // Invalid zero default limits rejected cleanly.
    try std.testing.expectError(error.InvalidClientPlan, sdk.Client.create(a, io, .{
        .endpoint = .{ .host = "127.0.0.1", .port = port, .server_name = "localhost" },
        .trust = .{ .file = "testdata/client-tls/localhost.pem" },
        .credential = "secret",
        .expected_domain = null,
        .heap_bytes = 1 << 20,
        .active_calls = 2,
        .connections = 1,
        .frame_bytes = 1024,
        .worker_count = 1,
        .stack_bytes = try sdk.Client.stackBytes(1),
        .handshake_ns = std.time.ns_per_s,
        .drain_ns = std.time.ns_per_s,
        .certificate_bytes = 64 << 10,
        .default_input_limit = 0,
    }));

    const client = try sdk.Client.create(a, io, .{
        .endpoint = .{ .host = "127.0.0.1", .port = port, .server_name = "localhost" },
        .trust = .{ .file = "testdata/client-tls/localhost.pem" },
        .credential = "secret",
        .expected_domain = null,
        .heap_bytes = 1 << 20,
        .active_calls = 2,
        .connections = 1,
        .frame_bytes = 1024,
        .worker_count = 1,
        .stack_bytes = try sdk.Client.stackBytes(1),
        .handshake_ns = std.time.ns_per_s,
        .drain_ns = std.time.ns_per_s,
        .certificate_bytes = 64 << 10,
        .default_input_limit = 2048,
        .default_response_bytes = 4096,
        .default_deadline_ns = 150 * std.time.ns_per_ms,
    });
    defer {
        client.close();
        client.join() catch {};
        client.destroy() catch {};
    }

    try std.testing.expectEqual(@as(usize, 2048), client.defaultInputLimit());
    try std.testing.expectEqual(@as(usize, 4096), client.defaultCallOptions().response_bytes);
    try std.testing.expectEqual(@as(u64, 150 * std.time.ns_per_ms), client.defaultCallOptions().deadline_ns);

    // 1. Calling `callSync` from inside an SDK callback thread MUST return `error.SelfJoin`
    //    instead of deadlocking the worker pool.
    const SelfJoinCtx = struct {
        io: std.Io,
        client: *sdk.Client,
        sync_err: ?anyerror = null,
        done: std.Io.Event = .unset,
        fn completed(ptr: *anyopaque, _: sdk.Completion) void {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            var nested: ?*sdk.Request = sdk.Request.routes(self.client.environment(), @splat(0)) catch return;
            defer if (nested) |r| r.release();
            _ = self.client.callSync(&nested, null) catch |err| {
                self.sync_err = err;
                return;
            };
        }
        fn closed(ptr: *anyopaque, _: sdk.Ticket) void {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            self.done.set(self.io);
        }
    };
    var sj = SelfJoinCtx{ .io = io, .client = client };
    var sb = sdk.SearchBuilder.init(a);
    defer sb.deinit();
    sb.setLimit(1);
    var req1: ?*sdk.Request = try sb.buildForClient(client);
    defer if (req1) |r| r.release();
    _ = try client.submit(&req1, .{ .response_bytes = 1024, .deadline_ns = 80 * std.time.ns_per_ms }, .{
        .context = &sj,
        .completed = SelfJoinCtx.completed,
        .closed = SelfJoinCtx.closed,
    });
    sj.done.waitUncancelable(io);
    try std.testing.expectEqual(error.SelfJoin, sj.sync_err.?);

    // 2. `callSyncCompletion` preserves exact `transport` completion (deadline exceeded before handshake => `outcome_unknown == false`).
    var req2: ?*sdk.Request = try sb.buildForClient(client);
    defer if (req2) |r| r.release();
    const comp = try client.callSyncCompletion(&req2, .{ .response_bytes = 1024, .deadline_ns = 80 * std.time.ns_per_ms });
    try std.testing.expect(req2 == null);
    try std.testing.expect(comp == .transport);
    try std.testing.expect(!comp.transport.outcome_unknown);

    // 3. `mutateJsonSync` pre-validates identity and delete-body rules before JSON parsing.
    const domain: [16]u8 = @splat(1);
    try std.testing.expectError(
        error.MissingRequestIdentity,
        client.mutateJsonSync(.{ .domain = domain, .operation = .put, .key = .{ .kind = "article", .key = "k1" } }, "", "{invalid json", null),
    );
    try std.testing.expectError(
        error.InvalidMutationBody,
        client.mutateJsonSync(.{ .domain = domain, .operation = .delete, .key = .{ .kind = "article", .key = "k1" } }, "req-1", "{invalid json", null),
    );
}

test "native SDK partial destroy rejects callSync/callSyncCompletion/awaitReady cleanly with no UAF" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    const address: std.Io.net.IpAddress = .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = 0 } };
    var listener = try address.listen(io, .{ .reuse_address = true });
    defer listener.deinit(io);

    const client = try sdk.Client.create(a, io, .{
        .endpoint = .{ .host = "127.0.0.1", .port = listener.socket.address.getPort(), .server_name = "localhost" },
        .trust = .{ .file = "testdata/client-tls/localhost.pem" },
        .credential = "secret",
        .expected_domain = null,
        .heap_bytes = 1 << 20,
        .active_calls = 1,
        .connections = 1,
        .frame_bytes = 1024,
        .worker_count = 1,
        .stack_bytes = try sdk.Client.stackBytes(1),
        .handshake_ns = std.time.ns_per_s,
        .drain_ns = std.time.ns_per_s,
        .certificate_bytes = 64 << 10,
    });

    // Retain a Request allocated from `client.environment()` so the first `destroy()`
    // frees internal executors/driver and returns `error.ClientInUse`.
    var held: ?*sdk.Request = try sdk.Request.routes(client.environment(), @splat(0));
    defer if (held) |r| r.release();

    client.close();
    try client.join();
    try std.testing.expectError(error.ClientInUse, client.destroy());

    // Calling sync helpers after partial `destroy()` MUST return `error.ClientClosing`
    // without touching freed `driver`/`workers`/`resolver`.
    try std.testing.expectError(error.ClientClosing, client.awaitReady());
    try std.testing.expectError(error.ClientClosing, client.callSyncCompletion(&held, null));
    try std.testing.expect(held != null);
    try std.testing.expectError(error.ClientClosing, client.callSync(&held, null));
    try std.testing.expect(held != null);

    // Release lease and finish destroying the client cleanly.
    held.?.release();
    held = null;
    try client.destroy();
}

test "native SDK callSync maps post-send mutation failure to error.OutcomeUnknown while callSyncCompletion preserves cause and flag" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    const reactors = @import("../runtime/reactor.zig");
    const tls = @import("../net/tls.zig");
    const channels = @import("../net/channel.zig");
    const sockets = @import("../net/socket.zig");
    const wire = @import("../protocol/client/root.zig");

    const root = try envs.Environment.create(a, io, null);
    defer root.destroy() catch unreachable;
    const driver = try reactors.Reactor.create(root, .{
        .watches = 4,
        .timers = 8,
        .commands = 4,
        .stack_bytes = std.Thread.SpawnConfig.default_stack_size,
    });
    defer {
        driver.stop();
        driver.destroy();
    }
    var server_tls = try tls.Context.server("testdata/client-tls/localhost.pem", "testdata/client-tls/localhost-key.pem", 64 * 1024);
    defer server_tls.deinit();

    const address: std.Io.net.IpAddress = .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = 0 } };
    var listener = try address.listen(io, .{ .reuse_address = true });
    defer listener.deinit(io);
    const port = listener.socket.address.getPort();

    // Minimal TLS peer that completes Hello+Auth, accepts a mutation Open+Input+FinishInput,
    // and drops the TCP connection before sending End (leaving commit state ambiguous).
    const DropPeer = struct {
        channel: *channels.Channel = undefined,
        input: [2048]u8 = undefined,
        output: [2048]u8 = undefined,
        assembler: wire.assembler.Assembler = undefined,
        transfer: channels.Transfer = undefined,
        stream: ?wire.stream.Stream = null,
        control_sequence: u32 = 0,
        busy: bool = false,
        closed: std.Io.Event = .unset,

        fn opened(_: *anyopaque) void {}
        fn received(ptr: *anyopaque, bytes: []const u8) !void {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            try self.assembler.feed(bytes, .{ .context = self, .admit = admit, .delivered = delivered });
        }
        fn admit(ptr: *anyopaque, h: wire.frame.Header) !void {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            if (h.stream != 0 and h.kind != .open) try self.stream.?.accept(.client, h);
        }
        fn delivered(ptr: *anyopaque, h: wire.frame.Header, payload: []const u8) !void {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            var w = wire.bytes.Writer{ .bytes = self.output[wire.frame.header_bytes..] };
            switch (h.kind) {
                .hello => {
                    _ = try wire.negotiation.Hello.read(payload);
                    try (wire.negotiation.Welcome{
                        .features = wire.negotiation.Features.mutation | wire.negotiation.Features.lookup | wire.negotiation.Features.search,
                        .domain = @splat(1),
                        .server = 2,
                        .nonce = @splat(3),
                        .frame_bytes = 2048,
                        .receive_bytes = 2048,
                        .active_calls = 2,
                        .route_revision = @splat(0),
                    }).write(&w);
                    try self.sendControl(.welcome, w.offset);
                },
                .authenticate => {
                    _ = try wire.control.Authenticate.read(payload);
                    try (wire.control.Authenticated{ .client = "client", .revision = @splat(1) }).write(&w);
                    try self.sendControl(.authenticated, w.offset);
                },
                .open => {
                    const open = try wire.negotiation.Open.read(payload);
                    self.stream = try wire.stream.Stream.init(h.stream, open.input_bytes, open.response_bytes, null);
                    try self.stream.?.accept(.client, h);
                    try (wire.control.Ready{ .input_bytes = open.input_bytes }).write(&w);
                    const ready = try self.stream.?.next(.server, .ready, @intCast(w.offset));
                    try self.stream.?.accept(.server, ready);
                    try self.stream.?.grantInput(open.input_bytes);
                    @memcpy(self.output[0..wire.frame.header_bytes], &try ready.encode());
                    try self.send(wire.frame.header_bytes + w.offset);
                },
                .input => {},
                .finish_input => {
                    // Drop the connection immediately before sending `End`!
                    self.channel.close(null);
                },
                .credit, .cancel, .input_closed => {},
                else => return error.UnexpectedFrame,
            }
        }
        fn sendControl(self: *@This(), kind: wire.frame.Kind, n: usize) !void {
            const hdr = wire.frame.Header{ .kind = kind, .stream = 0, .sequence = self.control_sequence, .payload_bytes = @intCast(n) };
            self.control_sequence += 1;
            @memcpy(self.output[0..wire.frame.header_bytes], &try hdr.encode());
            try self.send(wire.frame.header_bytes + n);
        }
        fn send(self: *@This(), len: usize) !void {
            if (self.busy) return error.Overlap;
            self.busy = true;
            self.transfer = .{ .bytes = self.output[0..len], .context = self, .finished = sent };
            var handle: ?*channels.Transfer = &self.transfer;
            try self.channel.send(&handle);
        }
        fn sent(ptr: *anyopaque, _: ?anyerror) void {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            self.busy = false;
        }
        fn writable(_: *anyopaque) void {}
        fn ended(ptr: *anyopaque, _: ?anyerror) void {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            self.closed.set(std.testing.io);
        }
    };

    const AcceptCtx = struct {
        io: std.Io,
        root: *envs.Environment,
        driver: *reactors.Reactor,
        server_tls: tls.Context,
        listener: *std.Io.net.Server,
        fn run(ctx: *@This()) void {
            var i: usize = 0;
            while (i < 2) : (i += 1) {
                const stream = ctx.listener.accept(ctx.io) catch return;
                const fd = stream.socket.handle;
                sockets.nonblocking(fd) catch {
                    _ = std.c.close(fd);
                    return;
                };
                var peer = DropPeer{};
                peer.assembler = .{ .payload = &peer.input };
                peer.channel = channels.Channel.create(
                    ctx.root,
                    ctx.driver,
                    fd,
                    ctx.server_tls,
                    null,
                    false,
                    .{ .receive_turn_bytes = 2048, .queued_send_bytes = 2048, .handshake_ns = 5 * std.time.ns_per_s },
                    .{ .context = &peer, .opened = DropPeer.opened, .received = DropPeer.received, .writable = DropPeer.writable, .closed = DropPeer.ended },
                ) catch {
                    _ = std.c.close(fd);
                    return;
                };
                peer.channel.start();
                peer.closed.waitUncancelable(ctx.io);
                peer.channel.destroy() catch {};
            }
        }
    };
    var actx = AcceptCtx{ .io = io, .root = root, .driver = driver, .server_tls = server_tls, .listener = &listener };
    const accept_thread = try std.Thread.spawn(.{}, AcceptCtx.run, .{&actx});
    defer accept_thread.join();

    const domain: [16]u8 = @splat(1);
    const client = try sdk.Client.create(a, io, .{
        .endpoint = .{ .host = "127.0.0.1", .port = port, .server_name = "localhost" },
        .trust = .{ .file = "testdata/client-tls/localhost.pem" },
        .credential = "secret",
        .expected_domain = domain,
        .heap_bytes = 2 << 20,
        .active_calls = 2,
        .connections = 2,
        .frame_bytes = 2048,
        .worker_count = 1,
        .stack_bytes = try sdk.Client.stackBytes(1),
        .handshake_ns = 5 * std.time.ns_per_s,
        .drain_ns = 5 * std.time.ns_per_s,
        .certificate_bytes = 64 << 10,
        .default_input_limit = 16 * 1024,
        .default_response_bytes = 16 * 1024,
        .default_deadline_ns = 5 * std.time.ns_per_s,
    });
    defer {
        client.close();
        client.join() catch {};
        client.destroy() catch {};
    }
    try client.awaitReady();

    // 1. `callSyncCompletion` reports exact transport cause AND `outcome_unknown == true`.
    var req1: ?*sdk.Request = try sdk.MutationBuilder.put(domain, "article", "k1", "req-unk-1")
        .buildJsonForClient(client, "{\"fields\":{\"title\":\"drop1\"}}");
    defer if (req1) |r| r.release();
    const comp = try client.callSyncCompletion(&req1, null);
    try std.testing.expect(comp == .transport);
    try std.testing.expect(comp.transport.outcome_unknown);

    // 2. `callSync` / `mutateJsonSync` surfaces `error.OutcomeUnknown` (never bare transport cause).
    try std.testing.expectError(
        error.OutcomeUnknown,
        client.mutateJsonSync(.{ .domain = domain, .operation = .put, .key = .{ .kind = "article", .key = "k2" } }, "req-unk-2", "{\"fields\":{\"title\":\"drop2\"}}", null),
    );
}

test "native SDK refAllDecls verifies every public Client declaration compiles cleanly" {
    std.testing.refAllDecls(sdk.Client);
}

test "native SDK multi-seed validation, deduplication, and all-seeds-down bootstrap fails cleanly" {
    const a = std.testing.allocator;
    const io = std.testing.io;

    // Bind and immediately close two ephemeral ports so connects fail fast with ECONNREFUSED.
    var dead_ports: [2]u16 = undefined;
    for (&dead_ports) |*dp| {
        const lo: std.Io.net.IpAddress = .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = 0 } };
        var l = try lo.listen(io, .{});
        dp.* = l.socket.address.getPort();
        l.deinit(io);
    }

    const base_opts = sdk.Options{
        .endpoints = &.{
            .{ .host = "127.0.0.1", .port = dead_ports[0], .server_name = "localhost" },
            .{ .host = "127.0.0.1", .port = dead_ports[0], .server_name = "localhost" }, // duplicate
            .{ .host = "127.0.0.1", .port = dead_ports[1], .server_name = "localhost" },
        },
        .trust = .{ .file = "testdata/client-tls/localhost.pem" },
        .credential = "secret",
        .expected_domain = null,
        .heap_bytes = 2 << 20,
        .active_calls = 2,
        .connections = 2,
        .frame_bytes = 2048,
        .worker_count = 1,
        .stack_bytes = try sdk.Client.stackBytes(1),
        .handshake_ns = 2 * std.time.ns_per_s,
        .drain_ns = 1 * std.time.ns_per_s,
        .certificate_bytes = 64 << 10,
    };

    // 1. Conflicting `endpoint` + `endpoints` rejected cleanly.
    var conflict = base_opts;
    conflict.endpoint = .{ .host = "127.0.0.1", .port = 12345, .server_name = "localhost" };
    try std.testing.expectError(error.InvalidClientPlan, sdk.Client.create(a, io, conflict));

    // 2. Invalid backoff bounds rejected cleanly.
    var bad_bo = base_opts;
    bad_bo.reconnect_base_ns = 500 * std.time.ns_per_ms;
    bad_bo.reconnect_max_ns = 100 * std.time.ns_per_ms;
    try std.testing.expectError(error.InvalidClientPlan, sdk.Client.create(a, io, bad_bo));

    // 3. Valid multi-seed deduplicates exact duplicates (3 -> 2) and fails `awaitReady` cleanly when all seeds are down.
    const c = try sdk.Client.create(a, io, base_opts);
    defer {
        c.close();
        c.join() catch {};
        c.destroy() catch {};
    }
    try std.testing.expectEqual(@as(usize, 2), c.seedCount());
    try std.testing.expect(std.meta.isError(c.awaitReady()));
}

test "native SDK multi-seed preserves OutcomeUnknown when auto_reobserve is false" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    const reactors = @import("../runtime/reactor.zig");
    const tls = @import("../net/tls.zig");
    const channels = @import("../net/channel.zig");
    const sockets = @import("../net/socket.zig");
    const wire = @import("../protocol/client/root.zig");

    const root = try envs.Environment.create(a, io, null);
    defer root.destroy() catch unreachable;
    const driver = try reactors.Reactor.create(root, .{
        .watches = 8,
        .timers = 16,
        .commands = 8,
        .stack_bytes = std.Thread.SpawnConfig.default_stack_size,
    });
    defer {
        driver.stop();
        driver.destroy();
    }
    var server_tls = try tls.Context.server("testdata/client-tls/localhost.pem", "testdata/client-tls/localhost-key.pem", 64 * 1024);
    defer server_tls.deinit();

    const lo: std.Io.net.IpAddress = .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = 0 } };
    var l1 = try lo.listen(io, .{ .reuse_address = true });
    defer l1.deinit(io);
    var l2 = try lo.listen(io, .{ .reuse_address = true });
    defer l2.deinit(io);

    const DropPeer = struct {
        channel: *channels.Channel = undefined,
        input: [2048]u8 = undefined,
        output: [2048]u8 = undefined,
        assembler: wire.assembler.Assembler = undefined,
        transfer: channels.Transfer = undefined,
        stream: ?wire.stream.Stream = null,
        control_sequence: u32 = 0,
        busy: bool = false,
        closed: std.Io.Event = .unset,
        opens_counter: *std.atomic.Value(usize),
        server_id: u64,

        fn opened(_: *anyopaque) void {}
        fn received(ptr: *anyopaque, bytes: []const u8) !void {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            try self.assembler.feed(bytes, .{ .context = self, .admit = admit, .delivered = delivered });
        }
        fn admit(ptr: *anyopaque, h: wire.frame.Header) !void {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            if (h.stream != 0 and h.kind != .open) try self.stream.?.accept(.client, h);
        }
        fn delivered(ptr: *anyopaque, h: wire.frame.Header, payload: []const u8) !void {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            var w = wire.bytes.Writer{ .bytes = self.output[wire.frame.header_bytes..] };
            switch (h.kind) {
                .hello => {
                    _ = try wire.negotiation.Hello.read(payload);
                    try (wire.negotiation.Welcome{
                        .features = wire.negotiation.Features.mutation | wire.negotiation.Features.lookup | wire.negotiation.Features.search,
                        .domain = @splat(9),
                        .server = self.server_id,
                        .nonce = @splat(3),
                        .frame_bytes = 2048,
                        .receive_bytes = 2048,
                        .active_calls = 2,
                        .route_revision = @splat(0),
                    }).write(&w);
                    try self.sendControl(.welcome, w.offset);
                },
                .authenticate => {
                    _ = try wire.control.Authenticate.read(payload);
                    try (wire.control.Authenticated{ .client = "client", .revision = @splat(1) }).write(&w);
                    try self.sendControl(.authenticated, w.offset);
                },
                .open => {
                    _ = self.opens_counter.fetchAdd(1, .release);
                    const open = try wire.negotiation.Open.read(payload);
                    self.stream = try wire.stream.Stream.init(h.stream, open.input_bytes, open.response_bytes, null);
                    try self.stream.?.accept(.client, h);
                    try (wire.control.Ready{ .input_bytes = open.input_bytes }).write(&w);
                    const ready = try self.stream.?.next(.server, .ready, @intCast(w.offset));
                    try self.stream.?.accept(.server, ready);
                    try self.stream.?.grantInput(open.input_bytes);
                    @memcpy(self.output[0..wire.frame.header_bytes], &try ready.encode());
                    try self.send(wire.frame.header_bytes + w.offset);
                },
                .input => {},
                .finish_input => {
                    // Drop TCP mid-flight after request body arrived -> commit outcome is unknown!
                    self.channel.close(null);
                },
                .credit, .cancel, .input_closed => {},
                else => return error.UnexpectedFrame,
            }
        }
        fn sendControl(self: *@This(), kind: wire.frame.Kind, n: usize) !void {
            const hdr = wire.frame.Header{ .kind = kind, .stream = 0, .sequence = self.control_sequence, .payload_bytes = @intCast(n) };
            self.control_sequence += 1;
            @memcpy(self.output[0..wire.frame.header_bytes], &try hdr.encode());
            try self.send(wire.frame.header_bytes + n);
        }
        fn send(self: *@This(), len: usize) !void {
            if (self.busy) return error.Overlap;
            self.busy = true;
            self.transfer = .{ .bytes = self.output[0..len], .context = self, .finished = sent };
            var handle: ?*channels.Transfer = &self.transfer;
            try self.channel.send(&handle);
        }
        fn sent(ptr: *anyopaque, _: ?anyerror) void {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            self.busy = false;
        }
        fn writable(_: *anyopaque) void {}
        fn ended(ptr: *anyopaque, _: ?anyerror) void {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            self.closed.set(std.testing.io);
        }
    };

    const AcceptOne = struct {
        io: std.Io,
        root: *envs.Environment,
        driver: *reactors.Reactor,
        server_tls: tls.Context,
        listener: *std.Io.net.Server,
        opens_counter: *std.atomic.Value(usize),
        server_id: u64,
        fn run(ctx: *@This()) void {
            const stream = ctx.listener.accept(ctx.io) catch return;
            const fd = stream.socket.handle;
            sockets.nonblocking(fd) catch {
                _ = std.c.close(fd);
                return;
            };
            var peer = DropPeer{ .opens_counter = ctx.opens_counter, .server_id = ctx.server_id };
            peer.assembler = .{ .payload = &peer.input };
            peer.channel = channels.Channel.create(
                ctx.root,
                ctx.driver,
                fd,
                ctx.server_tls,
                null,
                false,
                .{ .receive_turn_bytes = 2048, .queued_send_bytes = 2048, .handshake_ns = 5 * std.time.ns_per_s },
                .{ .context = &peer, .opened = DropPeer.opened, .received = DropPeer.received, .writable = DropPeer.writable, .closed = DropPeer.ended },
            ) catch {
                _ = std.c.close(fd);
                return;
            };
            peer.channel.start();
            peer.closed.waitUncancelable(ctx.io);
            peer.channel.destroy() catch {};
        }
    };

    var s1_opens: std.atomic.Value(usize) = .init(0);
    var s2_opens: std.atomic.Value(usize) = .init(0);
    var a1 = AcceptOne{ .io = io, .root = root, .driver = driver, .server_tls = server_tls, .listener = &l1, .opens_counter = &s1_opens, .server_id = 1 };
    var a2 = AcceptOne{ .io = io, .root = root, .driver = driver, .server_tls = server_tls, .listener = &l2, .opens_counter = &s2_opens, .server_id = 2 };
    const th1 = try std.Thread.spawn(.{}, AcceptOne.run, .{&a1});
    defer th1.join();
    const th2 = try std.Thread.spawn(.{}, AcceptOne.run, .{&a2});
    defer th2.join();

    const domain: [16]u8 = @splat(9);
    const client = try sdk.Client.create(a, io, .{
        .endpoints = &.{
            .{ .host = "127.0.0.1", .port = l1.socket.address.getPort(), .server_name = "localhost" },
            .{ .host = "127.0.0.1", .port = l2.socket.address.getPort(), .server_name = "localhost" },
        },
        .trust = .{ .file = "testdata/client-tls/localhost.pem" },
        .credential = "secret",
        .expected_domain = domain,
        .heap_bytes = 2 << 20,
        .active_calls = 2,
        .connections = 4,
        .frame_bytes = 2048,
        .worker_count = 1,
        .stack_bytes = try sdk.Client.stackBytes(1),
        .handshake_ns = 5 * std.time.ns_per_s,
        .drain_ns = 2 * std.time.ns_per_s,
        .certificate_bytes = 64 << 10,
        .default_input_limit = 16 * 1024,
        .default_response_bytes = 16 * 1024,
        .default_deadline_ns = 5 * std.time.ns_per_s,
        .reconnect_base_ns = 500 * std.time.ns_per_ms,
        .reconnect_max_ns = 1000 * std.time.ns_per_ms,
    });
    defer {
        client.close();
        client.join() catch {};
        client.destroy() catch {};
    }
    try client.awaitReady();

    // Call 1 (`auto_reobserve = false`): drops mid-flight on Seed #1 -> MUST surface
    // `outcome_unknown == true` immediately and MUST NOT silently retry onto Seed #2!
    var req1: ?*sdk.Request = try sdk.MutationBuilder.put(domain, "article", "k1", "ms-unk-1")
        .buildJsonForClient(client, "{\"fields\":{\"title\":\"ms-drop1\"}}");
    defer if (req1) |r| r.release();
    const comp = try client.callSyncCompletion(&req1, .{ .response_bytes = 16 * 1024, .deadline_ns = 5 * std.time.ns_per_s, .auto_reobserve = false });
    try std.testing.expect(comp == .transport);
    try std.testing.expect(comp.transport.outcome_unknown);
    try std.testing.expectEqual(@as(usize, 1), s1_opens.load(.acquire));
    try std.testing.expectEqual(@as(usize, 0), s2_opens.load(.acquire));

    // Call 2 (`auto_reobserve = false`): Seed #1 is now in cooldown, so a brand-new call
    // shifts cleanly to Seed #2 and likewise surfaces `error.OutcomeUnknown` without retry.
    try std.testing.expectError(
        error.OutcomeUnknown,
        client.mutateJsonSync(.{ .domain = domain, .operation = .put, .key = .{ .kind = "article", .key = "k2" } }, "ms-unk-2", "{\"fields\":{\"title\":\"ms-drop2\"}}", .{
            .response_bytes = 16 * 1024,
            .deadline_ns = 5 * std.time.ns_per_s,
            .auto_reobserve = false,
        }),
    );
    try std.testing.expectEqual(@as(usize, 1), s2_opens.load(.acquire));
}

test "native SDK multi-seed recovers after all-seeds cooldown retry_at timer fires" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    const reactors = @import("../runtime/reactor.zig");
    const tls = @import("../net/tls.zig");
    const channels = @import("../net/channel.zig");
    const sockets = @import("../net/socket.zig");
    const wire = @import("../protocol/client/root.zig");

    const root = try envs.Environment.create(a, io, null);
    defer root.destroy() catch unreachable;
    const driver = try reactors.Reactor.create(root, .{
        .watches = 8,
        .timers = 16,
        .commands = 8,
        .stack_bytes = std.Thread.SpawnConfig.default_stack_size,
    });
    defer {
        driver.stop();
        driver.destroy();
    }
    var server_tls = try tls.Context.server("testdata/client-tls/localhost.pem", "testdata/client-tls/localhost-key.pem", 64 * 1024);
    defer server_tls.deinit();

    const lo: std.Io.net.IpAddress = .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = 0 } };
    var l1 = try lo.listen(io, .{ .reuse_address = true });
    var l1_open = true;
    defer if (l1_open) l1.deinit(io);
    const port1 = l1.socket.address.getPort();

    var l2 = try lo.listen(io, .{ .reuse_address = true });
    defer l2.deinit(io);
    const port2 = l2.socket.address.getPort();

    // Seed #1 peer: completes initial handshake for `awaitReady()`, then closes its socket
    // on receiving `Open` (and closes `l1` so Seed #1 is dead `ECONNREFUSED`).
    // Seed #2 peer: drops raw TCP on Connection #1 (putting Seed #2 in cooldown too, so ALL
    // seeds are in cooldown!), then serves a valid `Routes` response on Connection #2 after
    // the SDK's `retry_at` backoff timer wakes up.
    const MockPeer = struct {
        channel: *channels.Channel = undefined,
        input: [2048]u8 = undefined,
        output: [2048]u8 = undefined,
        assembler: wire.assembler.Assembler = undefined,
        transfer: channels.Transfer = undefined,
        stream: ?wire.stream.Stream = null,
        control_sequence: u32 = 0,
        busy: bool = false,
        closed: std.Io.Event = .unset,
        drop_on_open: bool,
        server_id: u64,

        fn opened(_: *anyopaque) void {}
        fn received(ptr: *anyopaque, bytes: []const u8) !void {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            try self.assembler.feed(bytes, .{ .context = self, .admit = admit, .delivered = delivered });
        }
        fn admit(ptr: *anyopaque, h: wire.frame.Header) !void {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            if (h.stream != 0 and h.kind != .open) try self.stream.?.accept(.client, h);
        }
        fn delivered(ptr: *anyopaque, h: wire.frame.Header, payload: []const u8) !void {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            var w = wire.bytes.Writer{ .bytes = self.output[wire.frame.header_bytes..] };
            switch (h.kind) {
                .hello => {
                    _ = try wire.negotiation.Hello.read(payload);
                    try (wire.negotiation.Welcome{
                        .features = wire.negotiation.Features.routes,
                        .domain = @splat(7),
                        .server = self.server_id,
                        .nonce = @splat(5),
                        .frame_bytes = 2048,
                        .receive_bytes = 2048,
                        .active_calls = 2,
                        .route_revision = @splat(0),
                    }).write(&w);
                    try self.sendControl(.welcome, w.offset);
                },
                .authenticate => {
                    _ = try wire.control.Authenticate.read(payload);
                    try (wire.control.Authenticated{ .client = "client", .revision = @splat(1) }).write(&w);
                    try self.sendControl(.authenticated, w.offset);
                },
                .open => {
                    if (self.drop_on_open) {
                        self.channel.close(null);
                        return;
                    }
                    const open = try wire.negotiation.Open.read(payload);
                    self.stream = try wire.stream.Stream.init(h.stream, open.input_bytes, open.response_bytes, null);
                    try self.stream.?.accept(.client, h);
                    try (wire.control.Ready{ .input_bytes = open.input_bytes }).write(&w);
                    const ready = try self.stream.?.next(.server, .ready, @intCast(w.offset));
                    try self.stream.?.accept(.server, ready);
                    try self.stream.?.grantInput(open.input_bytes);
                    @memcpy(self.output[0..wire.frame.header_bytes], &try ready.encode());
                    try self.send(wire.frame.header_bytes + w.offset);
                },
                .input => {},
                .finish_input => {
                    var body_buf: [64]u8 = undefined;
                    var bw = wire.bytes.Writer{ .bytes = &body_buf };
                    try (wire.routing.Projection{ .revision = @splat(2), .routes = &.{} }).write(&bw);
                    const res_hdr = try self.stream.?.next(.server, .result, @intCast(bw.offset));
                    try self.stream.?.accept(.server, res_hdr);

                    var end_buf: [64]u8 = undefined;
                    var ew = wire.bytes.Writer{ .bytes = &end_buf };
                    try (wire.negotiation.End{ .status = .observed, .code = .ok }).write(&ew);
                    const end_hdr = try self.stream.?.next(.server, .end, @intCast(ew.offset));
                    try self.stream.?.accept(.server, end_hdr);

                    var pos: usize = 0;
                    @memcpy(self.output[pos .. pos + wire.frame.header_bytes], &try res_hdr.encode());
                    pos += wire.frame.header_bytes;
                    @memcpy(self.output[pos .. pos + bw.offset], body_buf[0..bw.offset]);
                    pos += bw.offset;
                    @memcpy(self.output[pos .. pos + wire.frame.header_bytes], &try end_hdr.encode());
                    pos += wire.frame.header_bytes;
                    @memcpy(self.output[pos .. pos + ew.offset], end_buf[0..ew.offset]);
                    pos += ew.offset;
                    try self.send(pos);
                },
                .credit, .cancel, .input_closed => {},
                else => return error.UnexpectedFrame,
            }
        }
        fn sendControl(self: *@This(), kind: wire.frame.Kind, n: usize) !void {
            const hdr = wire.frame.Header{ .kind = kind, .stream = 0, .sequence = self.control_sequence, .payload_bytes = @intCast(n) };
            self.control_sequence += 1;
            @memcpy(self.output[0..wire.frame.header_bytes], &try hdr.encode());
            try self.send(wire.frame.header_bytes + n);
        }
        fn send(self: *@This(), len: usize) !void {
            if (self.busy) return error.Overlap;
            self.busy = true;
            self.transfer = .{ .bytes = self.output[0..len], .context = self, .finished = sent };
            var handle: ?*channels.Transfer = &self.transfer;
            try self.channel.send(&handle);
        }
        fn sent(ptr: *anyopaque, _: ?anyerror) void {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            self.busy = false;
        }
        fn writable(_: *anyopaque) void {}
        fn ended(ptr: *anyopaque, _: ?anyerror) void {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            self.closed.set(std.testing.io);
        }
    };

    const S1Ctx = struct {
        io: std.Io,
        root: *envs.Environment,
        driver: *reactors.Reactor,
        server_tls: tls.Context,
        listener: *std.Io.net.Server,
        fn run(ctx: *@This()) void {
            const stream = ctx.listener.accept(ctx.io) catch return;
            const fd = stream.socket.handle;
            sockets.nonblocking(fd) catch {
                _ = std.c.close(fd);
                return;
            };
            var peer = MockPeer{ .drop_on_open = true, .server_id = 1 };
            peer.assembler = .{ .payload = &peer.input };
            peer.channel = channels.Channel.create(
                ctx.root,
                ctx.driver,
                fd,
                ctx.server_tls,
                null,
                false,
                .{ .receive_turn_bytes = 2048, .queued_send_bytes = 2048, .handshake_ns = 5 * std.time.ns_per_s },
                .{ .context = &peer, .opened = MockPeer.opened, .received = MockPeer.received, .writable = MockPeer.writable, .closed = MockPeer.ended },
            ) catch {
                _ = std.c.close(fd);
                return;
            };
            peer.channel.start();
            peer.closed.waitUncancelable(ctx.io);
            peer.channel.destroy() catch {};
        }
    };

    const S2Ctx = struct {
        io: std.Io,
        root: *envs.Environment,
        driver: *reactors.Reactor,
        server_tls: tls.Context,
        listener: *std.Io.net.Server,
        accepts: std.atomic.Value(usize) = .init(0),
        fn run(ctx: *@This()) void {
            // Connection #1: immediately close raw TCP socket so Seed #2 enters cooldown too.
            const first = ctx.listener.accept(ctx.io) catch return;
            _ = ctx.accepts.fetchAdd(1, .release);
            _ = std.c.close(first.socket.handle);

            // Connection #2: after `retry_at` timer fires, serve valid TLS Routes response!
            const second = ctx.listener.accept(ctx.io) catch return;
            _ = ctx.accepts.fetchAdd(1, .release);
            const fd = second.socket.handle;
            sockets.nonblocking(fd) catch {
                _ = std.c.close(fd);
                return;
            };
            var peer = MockPeer{ .drop_on_open = false, .server_id = 2 };
            peer.assembler = .{ .payload = &peer.input };
            peer.channel = channels.Channel.create(
                ctx.root,
                ctx.driver,
                fd,
                ctx.server_tls,
                null,
                false,
                .{ .receive_turn_bytes = 2048, .queued_send_bytes = 2048, .handshake_ns = 5 * std.time.ns_per_s },
                .{ .context = &peer, .opened = MockPeer.opened, .received = MockPeer.received, .writable = MockPeer.writable, .closed = MockPeer.ended },
            ) catch {
                _ = std.c.close(fd);
                return;
            };
            peer.channel.start();
            peer.closed.waitUncancelable(ctx.io);
            peer.channel.destroy() catch {};
        }
    };

    var s1_ctx = S1Ctx{ .io = io, .root = root, .driver = driver, .server_tls = server_tls, .listener = &l1 };
    var s2_ctx = S2Ctx{ .io = io, .root = root, .driver = driver, .server_tls = server_tls, .listener = &l2 };
    const th1 = try std.Thread.spawn(.{}, S1Ctx.run, .{&s1_ctx});
    defer th1.join();
    const th2 = try std.Thread.spawn(.{}, S2Ctx.run, .{&s2_ctx});
    defer th2.join();

    const backoff_ns: u64 = 50 * std.time.ns_per_ms;
    const client = try sdk.Client.create(a, io, .{
        .endpoints = &.{
            .{ .host = "127.0.0.1", .port = port1, .server_name = "localhost" },
            .{ .host = "127.0.0.1", .port = port2, .server_name = "localhost" },
        },
        .trust = .{ .file = "testdata/client-tls/localhost.pem" },
        .credential = "secret",
        .expected_domain = @splat(7),
        .heap_bytes = 2 << 20,
        .active_calls = 2,
        .connections = 4,
        .frame_bytes = 2048,
        .worker_count = 1,
        .stack_bytes = try sdk.Client.stackBytes(1),
        .handshake_ns = 5 * std.time.ns_per_s,
        .drain_ns = 2 * std.time.ns_per_s,
        .certificate_bytes = 64 << 10,
        .default_input_limit = 16 * 1024,
        .default_response_bytes = 16 * 1024,
        .default_deadline_ns = 5 * std.time.ns_per_s,
        .reconnect_base_ns = backoff_ns,
        .reconnect_max_ns = 100 * std.time.ns_per_ms,
    });
    defer {
        client.close();
        client.join() catch {};
        client.destroy() catch {};
    }
    try client.awaitReady();

    // Close Seed #1's listening socket so any reconnect to Seed #1 fails with ECONNREFUSED.
    l1.deinit(io);
    l1_open = false;

    const t0 = std.Io.Clock.awake.now(io).nanoseconds;
    const res = try client.routesSync(null, .{ .response_bytes = 16 * 1024, .deadline_ns = 5 * std.time.ns_per_s });
    defer res.release();
    const elapsed_ns = std.Io.Clock.awake.now(io).nanoseconds - t0;

    try std.testing.expect(res.value() == .routes);
    // Both attempts on Seed #2 happened (attempt #1 dropped -> all-seeds cooldown -> retry_at timer -> attempt #2 ok).
    try std.testing.expectEqual(@as(usize, 2), s2_ctx.accepts.load(.acquire));
    try std.testing.expect(elapsed_ns >= @as(i96, @intCast(backoff_ns / 2)));
}

test "ZS-374 SDK caps cyclic Moved redirects, guards outcome_unknown Moved, and falls back to single seed on routed peer failure" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    const reactors = @import("../runtime/reactor.zig");
    const tls = @import("../net/tls.zig");
    const channels = @import("../net/channel.zig");
    const sockets = @import("../net/socket.zig");
    const wire = @import("../protocol/client/root.zig");

    const root = try envs.Environment.create(a, io, null);
    defer root.destroy() catch unreachable;
    const driver = try reactors.Reactor.create(root, .{
        .watches = 16,
        .timers = 16,
        .commands = 16,
        .stack_bytes = std.Thread.SpawnConfig.default_stack_size,
    });
    defer {
        driver.stop();
        driver.destroy();
    }
    var server_tls = try tls.Context.server("testdata/client-tls/localhost.pem", "testdata/client-tls/localhost-key.pem", 64 * 1024);
    defer server_tls.deinit();

    const lo: std.Io.net.IpAddress = .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = 0 } };
    var l1 = try lo.listen(io, .{ .reuse_address = true });
    defer l1.deinit(io);
    const port1 = l1.socket.address.getPort();

    var l2 = try lo.listen(io, .{ .reuse_address = true });
    defer l2.deinit(io);
    const port2 = l2.socket.address.getPort();

    const Mode = enum { moved_cycle, moved_unknown, moved_once_then_ok, drop_on_open };
    const RedirectPeer = struct {
        channel: *channels.Channel = undefined,
        input: [2048]u8 = undefined,
        output: [2048]u8 = undefined,
        assembler: wire.assembler.Assembler = undefined,
        transfer: channels.Transfer = undefined,
        stream: ?wire.stream.Stream = null,
        open_method: wire.types.Method = .get_routes,
        control_sequence: u32 = 0,
        busy: bool = false,
        closed: std.Io.Event = .unset,
        mode: *std.atomic.Value(u8),
        redirect_port: u16,
        server_id: u64,
        opens: *std.atomic.Value(usize),

        fn opened(_: *anyopaque) void {}
        fn received(ptr: *anyopaque, bytes: []const u8) !void {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            try self.assembler.feed(bytes, .{ .context = self, .admit = admit, .delivered = delivered });
        }
        fn admit(ptr: *anyopaque, h: wire.frame.Header) !void {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            if (h.stream != 0 and h.kind != .open) try self.stream.?.accept(.client, h);
        }
        fn delivered(ptr: *anyopaque, h: wire.frame.Header, payload: []const u8) !void {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            var w = wire.bytes.Writer{ .bytes = self.output[wire.frame.header_bytes..] };
            switch (h.kind) {
                .hello => {
                    _ = try wire.negotiation.Hello.read(payload);
                    try (wire.negotiation.Welcome{
                        .features = wire.negotiation.Features.routes | wire.negotiation.Features.mutation | wire.negotiation.Features.basic_search,
                        .domain = @splat(9),
                        .server = self.server_id,
                        .nonce = @splat(5),
                        .frame_bytes = 2048,
                        .receive_bytes = 2048,
                        .active_calls = 1,
                        .route_revision = @splat(0),
                    }).write(&w);
                    try self.sendControl(.welcome, w.offset);
                },
                .authenticate => {
                    _ = try wire.control.Authenticate.read(payload);
                    try (wire.control.Authenticated{ .client = "client", .revision = @splat(1) }).write(&w);
                    try self.sendControl(.authenticated, w.offset);
                },
                .open => {
                    const open = try wire.negotiation.Open.read(payload);
                    self.open_method = open.method;
                    const mode: Mode = @enumFromInt(self.mode.load(.acquire));
                    if (open.method != .get_routes) {
                        _ = self.opens.fetchAdd(1, .acq_rel);
                        if (mode == .drop_on_open) {
                            self.channel.close(null);
                            return;
                        }
                    }
                    self.stream = try wire.stream.Stream.init(h.stream, open.input_bytes, open.response_bytes, null);
                    try self.stream.?.accept(.client, h);
                    try (wire.control.Ready{ .input_bytes = open.input_bytes }).write(&w);
                    const ready = try self.stream.?.next(.server, .ready, @intCast(w.offset));
                    try self.stream.?.accept(.server, ready);
                    try self.stream.?.grantInput(open.input_bytes);
                    @memcpy(self.output[0..wire.frame.header_bytes], &try ready.encode());
                    try self.send(wire.frame.header_bytes + w.offset);
                },
                .input => {},
                .finish_input => {
                    if (self.open_method == .get_routes) {
                        var body_buf: [64]u8 = undefined;
                        var bw = wire.bytes.Writer{ .bytes = &body_buf };
                        try (wire.routing.Projection{ .revision = @splat(2), .routes = &.{} }).write(&bw);
                        const res_hdr = try self.stream.?.next(.server, .result, @intCast(bw.offset));
                        try self.stream.?.accept(.server, res_hdr);
                        var end_buf: [64]u8 = undefined;
                        var ew = wire.bytes.Writer{ .bytes = &end_buf };
                        try (wire.negotiation.End{ .status = .observed, .code = .ok }).write(&ew);
                        const end_hdr = try self.stream.?.next(.server, .end, @intCast(ew.offset));
                        try self.stream.?.accept(.server, end_hdr);
                        var pos: usize = 0;
                        @memcpy(self.output[pos .. pos + wire.frame.header_bytes], &try res_hdr.encode());
                        pos += wire.frame.header_bytes;
                        @memcpy(self.output[pos .. pos + bw.offset], body_buf[0..bw.offset]);
                        pos += bw.offset;
                        @memcpy(self.output[pos .. pos + wire.frame.header_bytes], &try end_hdr.encode());
                        pos += wire.frame.header_bytes;
                        @memcpy(self.output[pos .. pos + ew.offset], end_buf[0..ew.offset]);
                        pos += ew.offset;
                        try self.send(pos);
                        return;
                    }
                    const mode: Mode = @enumFromInt(self.mode.load(.acquire));
                    if (mode == .moved_once_then_ok and self.opens.load(.acquire) >= 2) {
                        var body_buf: [128]u8 = undefined;
                        var bw = wire.bytes.Writer{ .bytes = &body_buf };
                        try wire.methods.writeSearchResult(&bw, .{ .view = 1, .cut = 1, .count = 0, .hits = &.{} });
                        const res_hdr = try self.stream.?.next(.server, .result, @intCast(bw.offset));
                        try self.stream.?.accept(.server, res_hdr);
                        var end_buf: [64]u8 = undefined;
                        var ew = wire.bytes.Writer{ .bytes = &end_buf };
                        try (wire.negotiation.End{ .status = .observed, .code = .ok }).write(&ew);
                        const end_hdr = try self.stream.?.next(.server, .end, @intCast(ew.offset));
                        try self.stream.?.accept(.server, end_hdr);
                        var pos: usize = 0;
                        @memcpy(self.output[pos .. pos + wire.frame.header_bytes], &try res_hdr.encode());
                        pos += wire.frame.header_bytes;
                        @memcpy(self.output[pos .. pos + bw.offset], body_buf[0..bw.offset]);
                        pos += bw.offset;
                        @memcpy(self.output[pos .. pos + wire.frame.header_bytes], &try end_hdr.encode());
                        pos += wire.frame.header_bytes;
                        @memcpy(self.output[pos .. pos + ew.offset], end_buf[0..ew.offset]);
                        pos += ew.offset;
                        try self.send(pos);
                        return;
                    }
                    var target_buf: [128]u8 = undefined;
                    var tw = wire.bytes.Writer{ .bytes = &target_buf };
                    try wire.methods.writeTarget(&tw, .{
                        .node = if (self.server_id == 1) 2 else 1,
                        .endpoint = .{ .host = "127.0.0.1", .port = self.redirect_port, .server_name = "localhost" },
                    });
                    var end_buf: [256]u8 = undefined;
                    var ew = wire.bytes.Writer{ .bytes = &end_buf };
                    try (wire.negotiation.End{
                        .status = if (mode == .moved_unknown) .observation_failed else .not_accepted,
                        .code = .moved,
                        .metadata = target_buf[0..tw.offset],
                    }).write(&ew);
                    const end_hdr = try self.stream.?.next(.server, .end, @intCast(ew.offset));
                    try self.stream.?.accept(.server, end_hdr);
                    @memcpy(self.output[0..wire.frame.header_bytes], &try end_hdr.encode());
                    @memcpy(self.output[wire.frame.header_bytes .. wire.frame.header_bytes + ew.offset], end_buf[0..ew.offset]);
                    try self.send(wire.frame.header_bytes + ew.offset);
                },
                .credit, .cancel, .input_closed => {},
                else => return error.UnexpectedFrame,
            }
        }
        fn sendControl(self: *@This(), kind: wire.frame.Kind, n: usize) !void {
            const hdr = wire.frame.Header{ .kind = kind, .stream = 0, .sequence = self.control_sequence, .payload_bytes = @intCast(n) };
            self.control_sequence += 1;
            @memcpy(self.output[0..wire.frame.header_bytes], &try hdr.encode());
            try self.send(wire.frame.header_bytes + n);
        }
        fn send(self: *@This(), len: usize) !void {
            if (self.busy) return error.Overlap;
            self.busy = true;
            self.transfer = .{ .bytes = self.output[0..len], .context = self, .finished = sent };
            var handle: ?*channels.Transfer = &self.transfer;
            try self.channel.send(&handle);
        }
        fn sent(ptr: *anyopaque, _: ?anyerror) void {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            self.busy = false;
        }
        fn writable(_: *anyopaque) void {}
        fn ended(ptr: *anyopaque, _: ?anyerror) void {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            self.closed.set(std.testing.io);
        }
    };

    const LoopCtx = struct {
        io: std.Io,
        root: *envs.Environment,
        driver: *reactors.Reactor,
        server_tls: tls.Context,
        listener: *std.Io.net.Server,
        mode: *std.atomic.Value(u8),
        redirect_port: u16,
        server_id: u64,
        opens: *std.atomic.Value(usize),
        max_accepts: usize,
        fn run(ctx: *@This()) void {
            var accepted: usize = 0;
            while (accepted < ctx.max_accepts) : (accepted += 1) {
                const stream = ctx.listener.accept(ctx.io) catch return;
                const fd = stream.socket.handle;
                sockets.nonblocking(fd) catch {
                    _ = std.c.close(fd);
                    return;
                };
                var peer = RedirectPeer{
                    .mode = ctx.mode,
                    .redirect_port = ctx.redirect_port,
                    .server_id = ctx.server_id,
                    .opens = ctx.opens,
                };
                peer.assembler = .{ .payload = &peer.input };
                peer.channel = channels.Channel.create(
                    ctx.root,
                    ctx.driver,
                    fd,
                    ctx.server_tls,
                    null,
                    false,
                    .{ .receive_turn_bytes = 2048, .queued_send_bytes = 2048, .handshake_ns = 5 * std.time.ns_per_s },
                    .{ .context = &peer, .opened = RedirectPeer.opened, .received = RedirectPeer.received, .writable = RedirectPeer.writable, .closed = RedirectPeer.ended },
                ) catch {
                    _ = std.c.close(fd);
                    return;
                };
                peer.channel.start();
                peer.closed.waitUncancelable(ctx.io);
                peer.channel.destroy() catch {};
            }
        }
    };

    var p1_mode = std.atomic.Value(u8).init(@intFromEnum(Mode.moved_cycle));
    var p2_mode = std.atomic.Value(u8).init(@intFromEnum(Mode.moved_cycle));
    var p1_opens = std.atomic.Value(usize).init(0);
    var p2_opens = std.atomic.Value(usize).init(0);

    var ctx1 = LoopCtx{ .io = io, .root = root, .driver = driver, .server_tls = server_tls, .listener = &l1, .mode = &p1_mode, .redirect_port = port2, .server_id = 1, .opens = &p1_opens, .max_accepts = 1 };
    var ctx2 = LoopCtx{ .io = io, .root = root, .driver = driver, .server_tls = server_tls, .listener = &l2, .mode = &p2_mode, .redirect_port = port1, .server_id = 2, .opens = &p2_opens, .max_accepts = 1 };
    const th1 = try std.Thread.spawn(.{}, LoopCtx.run, .{&ctx1});
    defer th1.join();
    const th2 = try std.Thread.spawn(.{}, LoopCtx.run, .{&ctx2});
    defer th2.join();

    // Single-seed client bootstrapped to Seed #1 (`port1`).
    const client = try sdk.Client.create(a, io, .{
        .endpoint = .{ .host = "127.0.0.1", .port = port1, .server_name = "localhost" },
        .trust = .{ .file = "testdata/client-tls/localhost.pem" },
        .credential = "secret",
        .expected_domain = @splat(9),
        .heap_bytes = 2 << 20,
        .active_calls = 2,
        .connections = 4,
        .frame_bytes = 2048,
        .worker_count = 1,
        .stack_bytes = try sdk.Client.stackBytes(1),
        .handshake_ns = 5 * std.time.ns_per_s,
        .drain_ns = 2 * std.time.ns_per_s,
        .certificate_bytes = 64 << 10,
        .default_input_limit = 16 * 1024,
        .default_response_bytes = 16 * 1024,
        .default_deadline_ns = 5 * std.time.ns_per_s,
    });
    defer {
        client.close();
        client.join() catch {};
        client.destroy() catch {};
    }
    try client.awaitReady();

    // 1. Cyclic 2-hop Moved redirect (P1 <-> P2) terminates deterministically with `error.RouteLoop` in <= 9 opens.
    try std.testing.expectError(error.RouteLoop, client.searchSync(.{ .query = .match_all, .limit = 5 }, .{ .response_bytes = 16 * 1024, .deadline_ns = 5 * std.time.ns_per_s }));
    try std.testing.expect(p1_opens.load(.acquire) + p2_opens.load(.acquire) <= 9);

    // 2. `observation_failed` + `Moved` on mutating call MUST NOT redirect (preserves `outcome_unknown == true`).
    p1_opens.store(0, .release);
    p2_opens.store(0, .release);
    p1_mode.store(@intFromEnum(Mode.moved_unknown), .release);
    var mreq: ?*sdk.Request = try sdk.MutationBuilder.put(@splat(9), "article", "k1", "rk-unk-moved")
        .buildJsonForClient(client, "{\"fields\":{\"title\":\"x\"}}");
    defer if (mreq) |r| r.release();
    const mcomp = try client.callSyncCompletion(&mreq, .{ .response_bytes = 16 * 1024, .deadline_ns = 5 * std.time.ns_per_s, .auto_reobserve = false });
    try std.testing.expect(mcomp == .result);
    defer mcomp.result.release();
    try std.testing.expect(mcomp.result.value() == .failure);
    try std.testing.expect(mcomp.result.value().failure.outcome_unknown);
    try std.testing.expectEqual(@as(usize, 0), p2_opens.load(.acquire));

    // 3. Single-seed routed peer failure: S1 redirects to P2, P2 drops TCP -> client evicts P2 and falls back to healthy S1!
    p1_opens.store(0, .release);
    p2_opens.store(0, .release);
    p1_mode.store(@intFromEnum(Mode.moved_once_then_ok), .release);
    p2_mode.store(@intFromEnum(Mode.drop_on_open), .release);
    const sres = try client.searchSync(.{ .query = .match_all, .limit = 5 }, .{ .response_bytes = 16 * 1024, .deadline_ns = 5 * std.time.ns_per_s });
    defer sres.release();
    try std.testing.expect(sres.value() == .search);
    try std.testing.expectEqual(@as(usize, 2), p1_opens.load(.acquire));
    try std.testing.expectEqual(@as(usize, 1), p2_opens.load(.acquire));
}
