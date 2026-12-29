const std = @import("std");
const r = @import("../../runtime/reactor.zig");
const Environment = @import("../../runtime/environment.zig").Environment;

fn testReceive(fd: std.posix.fd_t, bytes: []u8) !?usize {
    while (true) {
        const n = std.c.recv(fd, bytes.ptr, bytes.len, std.c.MSG.DONTWAIT);
        if (n >= 0) return @intCast(n);
        switch (std.posix.errno(n)) {
            .INTR => continue,
            .AGAIN => return null,
            else => return error.ConnectionReadFailed,
        }
    }
}

fn testSend(fd: std.posix.fd_t, bytes: []const u8) !?usize {
    while (true) {
        const n = std.c.send(fd, bytes.ptr, bytes.len, std.c.MSG.DONTWAIT | std.c.MSG.NOSIGNAL);
        if (n >= 0) return @intCast(n);
        switch (std.posix.errno(n)) {
            .INTR => continue,
            .AGAIN => return null,
            else => return error.ConnectionWriteFailed,
        }
    }
}
test "reactor coalesced external burst and self posted continuation drain without another wake" {
    const environment = try Environment.create(std.testing.allocator, std.testing.io, null);
    defer environment.destroy() catch unreachable;
    const reactor = try r.Reactor.create(environment, .{ .watches = 0, .timers = 0, .commands = 3, .stack_bytes = std.Thread.SpawnConfig.default_stack_size });
    defer reactor.destroy();
    const Context = struct {
        commands: [3]r.Command = undefined,
        entered: std.Io.Event = .unset,
        release: std.Io.Event = .unset,
        finished: std.Io.Event = .unset,
        continued: bool = false,
        completed: usize = 0,
        failure: ?anyerror = null,
        fn gate(pointer: *anyopaque, driver: *r.Reactor) void {
            const self: *@This() = @ptrCast(@alignCast(pointer));
            if (!self.continued) {
                self.continued = true;
                self.entered.set(std.testing.io);
                self.release.waitUncancelable(std.testing.io);
                var command: ?*r.Command = &self.commands[0];
                driver.post(&command) catch |err| {
                    self.failure = err;
                    driver.release(&self.commands[0]);
                    self.finished.set(std.testing.io);
                };
            } else {
                if (self.completed != 2) self.failure = error.ReorderedCommands;
                driver.release(&self.commands[0]);
                self.finished.set(std.testing.io);
            }
        }
        fn work(pointer: *anyopaque, driver: *r.Reactor) void {
            const self: *@This() = @ptrCast(@alignCast(pointer));
            self.completed += 1;
            driver.release(&self.commands[self.completed]);
        }
    };
    var context: Context = .{};
    for (&context.commands, 0..) |*command, i| {
        command.* = .{ .context = &context, .run = if (i == 0) Context.gate else Context.work };
        try reactor.reserve(command);
    }
    var first: ?*r.Command = &context.commands[0];
    try reactor.post(&first);
    context.entered.waitUncancelable(std.testing.io);
    defer context.release.set(std.testing.io);
    for (context.commands[1..]) |*command| {
        var handle: ?*r.Command = command;
        try reactor.post(&handle);
    }
    context.release.set(std.testing.io);
    context.finished.waitUncancelable(std.testing.io);
    reactor.stop();
    reactor.thread.?.join();
    reactor.thread = null;
    try std.testing.expect(context.failure == null);
    try std.testing.expect(reactor.failure == null);
}

test "reactor native socket readiness command wakeup and one shot deadline use no tick" {
    const a = std.testing.allocator;
    const environment = try Environment.create(a, std.testing.io, null);
    defer environment.destroy() catch unreachable;
    const reactor = try r.Reactor.create(environment, .{ .watches = 1, .timers = 1, .commands = 1, .stack_bytes = std.Thread.SpawnConfig.default_stack_size });
    defer reactor.destroy();
    var pair: [2]std.posix.fd_t = undefined;
    if (std.c.socketpair(std.c.AF.UNIX, std.c.SOCK.STREAM, 0, &pair) != 0) return error.SocketPairFailed;
    defer {
        _ = std.c.close(pair[0]);
        _ = std.c.close(pair[1]);
    }
    const Context = struct {
        watch: r.Watch = undefined,
        timer: r.Timer = undefined,
        command: r.Command = undefined,
        received: std.Io.Event = .unset,
        expired: std.Io.Event = .unset,
        failure: ?anyerror = null,
        fn setup(pointer: *anyopaque, reactor_: *r.Reactor) void {
            const self: *@This() = @ptrCast(@alignCast(pointer));
            reactor_.watch(&self.watch) catch |err| {
                self.failure = err;
                self.received.set(std.testing.io);
            };
            reactor_.arm(&self.timer, reactor_.now()) catch |err| {
                self.failure = err;
                self.expired.set(std.testing.io);
            };
            reactor_.release(&self.command);
        }
        fn input(pointer: *anyopaque, reactor_: *r.Reactor, ready: r.Ready) void {
            const self: *@This() = @ptrCast(@alignCast(pointer));
            if (!ready.cancelled) {
                var byte: [1]u8 = undefined;
                const n = testReceive(self.watch.fd, &byte) catch |err| {
                    self.failure = err;
                    reactor_.unwatch(&self.watch);
                    self.received.set(std.testing.io);
                    return;
                };
                if (n == null) return;
                if (n.? != 1 or byte[0] != 'x') self.failure = error.WrongInput;
            }
            reactor_.unwatch(&self.watch);
            self.received.set(std.testing.io);
        }
        fn timeout(pointer: *anyopaque, _: *r.Reactor, event: r.TimerEvent) void {
            const self: *@This() = @ptrCast(@alignCast(pointer));
            if (event != .fired) self.failure = error.WrongTimerEvent;
            self.expired.set(std.testing.io);
        }
    };
    var context = Context{};
    context.watch = .{ .fd = pair[0], .context = &context, .handle = Context.input };
    context.timer = .{ .context = &context, .handle = Context.timeout };
    context.command = .{ .context = &context, .run = Context.setup };
    try reactor.reserve(&context.command);
    var command: ?*r.Command = &context.command;
    try reactor.post(&command);
    try std.testing.expectEqual(@as(?usize, 1), try testSend(pair[1], "x"));
    context.received.waitUncancelable(std.testing.io);
    context.expired.waitUncancelable(std.testing.io);
    // Join before reading callback-owned state or letting its storage expire.
    reactor.stop();
    reactor.thread.?.join();
    reactor.thread = null;
    try std.testing.expect(context.failure == null);
    try std.testing.expect(reactor.failure == null);
}

test "reactor selects native OS backend (epoll on Linux, kqueue on Darwin)" {
    const builtin = @import("builtin");
    if (builtin.os.tag == .linux) {
        try std.testing.expectEqual(r.Backend.epoll, r.backend);
    } else if (builtin.os.tag.isDarwin()) {
        try std.testing.expectEqual(r.Backend.kqueue, r.backend);
    }
}

test "reactor handles 1024 concurrent watched fds with low-latency scattered wakeups" {
    const a = std.testing.allocator;
    const count: usize = 1024;
    const batch_size: usize = 64;
    const rounds: usize = 4;

    // Best-effort bump of soft RLIMIT_NOFILE so standalone `zig build test-product`
    // passes on stock Linux (soft=1024) and macOS (soft=256) shells without wrapper flags.
    if (std.posix.getrlimit(.NOFILE)) |lim| {
        const wanted: std.posix.rlim_t = 4096;
        if (lim.cur < wanted) {
            const target = if (lim.max == std.posix.RLIM.INFINITY) wanted else @min(lim.max, wanted);
            if (target > lim.cur) {
                std.posix.setrlimit(.NOFILE, .{ .cur = target, .max = lim.max }) catch {};
            }
        }
    } else |_| {}

    const pairs = try a.alloc([2]std.posix.fd_t, count);
    defer a.free(pairs);
    var opened: usize = 0;
    defer {
        for (pairs[0..opened]) |p| {
            _ = std.c.close(p[0]);
            _ = std.c.close(p[1]);
        }
    }
    for (pairs) |*p| {
        if (std.c.socketpair(std.c.AF.UNIX, std.c.SOCK.STREAM, 0, p) != 0) {
            return error.SocketPairFailed;
        }
        opened += 1;
    }

    const environment = try Environment.create(a, std.testing.io, null);
    defer environment.destroy() catch unreachable;
    const reactor = try r.Reactor.create(environment, .{
        .watches = count,
        .timers = 4,
        .commands = 4,
        .stack_bytes = std.Thread.SpawnConfig.default_stack_size,
    });
    defer reactor.destroy();

    const Entry = struct {
        parent: *anyopaque = undefined,
        index: usize = 0,
        watch: r.Watch = undefined,
    };
    const State = struct {
        entries: []Entry,
        setup_cmd: r.Command = undefined,
        teardown_cmd: r.Command = undefined,
        setup_done: std.Io.Event = .unset,
        teardown_done: std.Io.Event = .unset,
        round_done: std.Io.Event = .unset,
        expected_tag: std.atomic.Value(u8) = .init(0),
        expected_hits: std.atomic.Value(usize) = .init(0),
        hits: std.atomic.Value(usize) = .init(0),
        failure: ?anyerror = null,

        fn onSetup(pointer: *anyopaque, drv: *r.Reactor) void {
            const self: *@This() = @ptrCast(@alignCast(pointer));
            for (self.entries) |*e| {
                drv.watch(&e.watch) catch |err| {
                    self.failure = err;
                    break;
                };
            }
            drv.release(&self.setup_cmd);
            self.setup_done.set(std.testing.io);
        }

        fn onTeardown(pointer: *anyopaque, drv: *r.Reactor) void {
            const self: *@This() = @ptrCast(@alignCast(pointer));
            for (self.entries) |*e| {
                drv.unwatch(&e.watch);
            }
            drv.release(&self.teardown_cmd);
            self.teardown_done.set(std.testing.io);
        }

        fn onReady(pointer: *anyopaque, drv: *r.Reactor, ready: r.Ready) void {
            const entry: *Entry = @ptrCast(@alignCast(pointer));
            const self: *@This() = @ptrCast(@alignCast(entry.parent));
            if (ready.cancelled) {
                drv.unwatch(&entry.watch);
                return;
            }
            if (ready.failed) {
                self.failure = error.UnexpectedSocketFailure;
                drv.unwatch(&entry.watch);
                return;
            }
            if (!ready.read) return;
            var buf: [16]u8 = undefined;
            while (true) {
                const n = (testReceive(entry.watch.fd, &buf) catch |err| {
                    self.failure = err;
                    drv.unwatch(&entry.watch);
                    return;
                }) orelse break;
                if (n == 0) break;
                const want = self.expected_tag.load(.acquire);
                for (buf[0..n]) |b| {
                    if (b != want) self.failure = error.CorruptedTagByte;
                    const got = self.hits.fetchAdd(1, .acq_rel) + 1;
                    if (got == self.expected_hits.load(.acquire)) {
                        self.round_done.set(std.testing.io);
                    }
                }
            }
        }
    };

    const entries = try a.alloc(Entry, count);
    defer a.free(entries);
    var state = State{ .entries = entries };
    for (entries, 0..) |*e, i| {
        e.* = .{
            .parent = &state,
            .index = i,
            .watch = .{ .fd = pairs[i][0], .read = true, .write = false, .context = e, .handle = State.onReady },
        };
    }

    state.setup_cmd = .{ .context = &state, .run = State.onSetup };
    try reactor.reserve(&state.setup_cmd);
    var h_setup: ?*r.Command = &state.setup_cmd;
    try reactor.post(&h_setup);
    state.setup_done.waitUncancelable(std.testing.io);
    try std.testing.expect(state.failure == null);

    var total_ns: i96 = 0;
    for (0..rounds) |round| {
        const tag: u8 = @intCast(0x41 + round);
        state.hits.store(0, .release);
        state.expected_hits.store(batch_size, .release);
        state.expected_tag.store(tag, .release);
        state.round_done.reset();

        const t0 = reactor.now();
        for (0..batch_size) |j| {
            // 13 is coprime to 1024 so every index in the batch is distinct.
            const idx = (round * 17 + j * 13) % count;
            try std.testing.expectEqual(@as(?usize, 1), try testSend(pairs[idx][1], &.{tag}));
        }
        state.round_done.waitUncancelable(std.testing.io);
        total_ns += reactor.now() - t0;
        try std.testing.expectEqual(batch_size, state.hits.load(.acquire));
        try std.testing.expect(state.failure == null);
    }

    // 4 scattered batches of 64 wakeups across 1,024 active fds must complete well under 5s total.
    try std.testing.expect(total_ns < 5 * std.time.ns_per_s);

    state.teardown_cmd = .{ .context = &state, .run = State.onTeardown };
    try reactor.reserve(&state.teardown_cmd);
    var h_td: ?*r.Command = &state.teardown_cmd;
    try reactor.post(&h_td);
    state.teardown_done.waitUncancelable(std.testing.io);

    reactor.stop();
    reactor.thread.?.join();
    reactor.thread = null;
    try std.testing.expect(state.failure == null);
    try std.testing.expect(reactor.failure == null);
}

test "reactor unwatch before fd close and reuse blocks stale events in same wait batch" {
    const a = std.testing.allocator;
    const environment = try Environment.create(a, std.testing.io, null);
    defer environment.destroy() catch unreachable;
    const reactor = try r.Reactor.create(environment, .{
        .watches = 2,
        .timers = 2,
        .commands = 2,
        .stack_bytes = std.Thread.SpawnConfig.default_stack_size,
    });
    defer reactor.destroy();

    var pair_a: [2]std.posix.fd_t = undefined;
    var pair_b: [2]std.posix.fd_t = undefined;
    if (std.c.socketpair(std.c.AF.UNIX, std.c.SOCK.STREAM, 0, &pair_a) != 0) return error.SocketPairFailed;
    var pair_a_open = true;
    defer if (pair_a_open) {
        _ = std.c.close(pair_a[0]);
        _ = std.c.close(pair_a[1]);
    };
    if (std.c.socketpair(std.c.AF.UNIX, std.c.SOCK.STREAM, 0, &pair_b) != 0) return error.SocketPairFailed;
    var pair_b_open = true;
    defer if (pair_b_open) {
        _ = std.c.close(pair_b[0]);
        _ = std.c.close(pair_b[1]);
    };

    const Context = struct {
        watch_a: r.Watch = undefined,
        watch_b: r.Watch = undefined,
        watch_c: r.Watch = undefined,
        cmd: r.Command = undefined,
        pair_a: *[2]std.posix.fd_t,
        pair_b: *[2]std.posix.fd_t,
        pair_a_open: *bool,
        pair_b_open: *bool,
        pair_c: [2]std.posix.fd_t = .{ -1, -1 },
        primed: bool = false,
        replaced: bool = false,
        stale_called: bool = false,
        c_got: u8 = 0,
        armed_gate: std.Io.Event = .unset,
        both_sent: std.Io.Event = .unset,
        replaced_evt: std.Io.Event = .unset,
        c_done: std.Io.Event = .unset,
        failure: ?anyerror = null,

        fn setup(pointer: *anyopaque, drv: *r.Reactor) void {
            const self: *@This() = @ptrCast(@alignCast(pointer));
            drv.watch(&self.watch_a) catch |err| {
                self.failure = err;
            };
            drv.watch(&self.watch_b) catch |err| {
                self.failure = err;
            };
            drv.release(&self.cmd);
        }

        fn replaceVictim(self: *@This(), drv: *r.Reactor, victim_watch: *r.Watch, victim_pair: *[2]std.posix.fd_t, victim_open: *bool) void {
            // Unwatch BEFORE closing victim_pair[0] so EPOLL_CTL_DEL / EV_DELETE runs on the live fd.
            drv.unwatch(victim_watch);
            _ = std.c.close(victim_pair[0]);
            _ = std.c.close(victim_pair[1]);
            victim_open.* = false;

            // Open a replacement socketpair; POSIX allocates the lowest available fd (reusing victim's fd),
            // and `drv.watch(&self.watch_c)` reuses the freed slot with `generation += 1`.
            if (std.c.socketpair(std.c.AF.UNIX, std.c.SOCK.STREAM, 0, &self.pair_c) != 0) {
                self.failure = error.SocketPairFailed;
                self.replaced_evt.set(std.testing.io);
                return;
            }
            self.watch_c = .{ .fd = self.pair_c[0], .read = true, .write = false, .context = self, .handle = onC };
            drv.watch(&self.watch_c) catch |err| {
                self.failure = err;
            };
            self.replaced = true;
            self.replaced_evt.set(std.testing.io);
        }

        fn onA(pointer: *anyopaque, drv: *r.Reactor, ready: r.Ready) void {
            const self: *@This() = @ptrCast(@alignCast(pointer));
            if (ready.cancelled) {
                drv.unwatch(&self.watch_a);
                return;
            }
            if (self.replaced) {
                self.stale_called = true;
                drv.unwatch(&self.watch_a);
                return;
            }
            var byte: [1]u8 = undefined;
            _ = testReceive(self.watch_a.fd, &byte) catch |err| {
                self.failure = err;
                drv.unwatch(&self.watch_a);
                return;
            };
            if (!self.primed) {
                // Priming event proves both watch_a and watch_b are now armed in epoll/kqueue.
                // Hold the reactor thread while main writes to BOTH pair_a and pair_b so
                // the next wait returns both slots in the exact same readiness batch.
                self.primed = true;
                self.armed_gate.set(std.testing.io);
                self.both_sent.waitUncancelable(std.testing.io);
                return;
            }
            // In the dual-ready batch: unwatch/close/replace B before B's pending event dispatches!
            self.replaceVictim(drv, &self.watch_b, self.pair_b, self.pair_b_open);
            drv.unwatch(&self.watch_a);
        }

        fn onB(pointer: *anyopaque, drv: *r.Reactor, ready: r.Ready) void {
            const self: *@This() = @ptrCast(@alignCast(pointer));
            if (ready.cancelled) {
                drv.unwatch(&self.watch_b);
                return;
            }
            if (self.replaced) {
                self.stale_called = true;
                drv.unwatch(&self.watch_b);
                return;
            }
            var byte: [1]u8 = undefined;
            _ = testReceive(self.watch_b.fd, &byte) catch |err| {
                self.failure = err;
                drv.unwatch(&self.watch_b);
                return;
            };
            // B fired first in the dual-ready batch: unwatch/close/replace A before A dispatches!
            self.replaceVictim(drv, &self.watch_a, self.pair_a, self.pair_a_open);
            drv.unwatch(&self.watch_b);
        }

        fn onC(pointer: *anyopaque, drv: *r.Reactor, ready: r.Ready) void {
            const self: *@This() = @ptrCast(@alignCast(pointer));
            if (ready.cancelled) {
                drv.unwatch(&self.watch_c);
                return;
            }
            var byte: [1]u8 = undefined;
            const n = (testReceive(self.watch_c.fd, &byte) catch |err| {
                self.failure = err;
                drv.unwatch(&self.watch_c);
                self.c_done.set(std.testing.io);
                return;
            }) orelse return;
            if (n == 1) self.c_got = byte[0];
            drv.unwatch(&self.watch_c);
            self.c_done.set(std.testing.io);
        }
    };

    var ctx = Context{
        .pair_a = &pair_a,
        .pair_b = &pair_b,
        .pair_a_open = &pair_a_open,
        .pair_b_open = &pair_b_open,
    };
    defer if (ctx.pair_c[0] >= 0) {
        _ = std.c.close(ctx.pair_c[0]);
        _ = std.c.close(ctx.pair_c[1]);
    };
    ctx.watch_a = .{ .fd = pair_a[0], .read = true, .write = false, .context = &ctx, .handle = Context.onA };
    ctx.watch_b = .{ .fd = pair_b[0], .read = true, .write = false, .context = &ctx, .handle = Context.onB };
    ctx.cmd = .{ .context = &ctx, .run = Context.setup };

    try reactor.reserve(&ctx.cmd);
    var cmd_h: ?*r.Command = &ctx.cmd;
    try reactor.post(&cmd_h);

    // Prime watch_a so both watches are armed in the kernel event set.
    try std.testing.expectEqual(@as(?usize, 1), try testSend(pair_a[1], "P"));
    ctx.armed_gate.waitUncancelable(std.testing.io);

    // Trigger BOTH pair_a and pair_b while reactor thread is paused inside onA priming.
    try std.testing.expectEqual(@as(?usize, 1), try testSend(pair_a[1], "A"));
    try std.testing.expectEqual(@as(?usize, 1), try testSend(pair_b[1], "B"));
    ctx.both_sent.set(std.testing.io);

    ctx.replaced_evt.waitUncancelable(std.testing.io);
    try std.testing.expectEqual(@as(?usize, 1), try testSend(ctx.pair_c[1], "Z"));
    ctx.c_done.waitUncancelable(std.testing.io);

    reactor.stop();
    reactor.thread.?.join();
    reactor.thread = null;

    try std.testing.expect(ctx.failure == null);
    try std.testing.expect(reactor.failure == null);
    try std.testing.expect(!ctx.stale_called);
    try std.testing.expectEqual(@as(u8, 'Z'), ctx.c_got);
}

test "reactor peer close drains buffered bytes before failed and reports empty EOF as failed" {
    const a = std.testing.allocator;
    const environment = try Environment.create(a, std.testing.io, null);
    defer environment.destroy() catch unreachable;
    const reactor = try r.Reactor.create(environment, .{
        .watches = 2,
        .timers = 2,
        .commands = 2,
        .stack_bytes = std.Thread.SpawnConfig.default_stack_size,
    });
    defer reactor.destroy();

    // Case 1: peer writes 4096 bytes and immediately closes; reader drains 512B/turn.
    var pair1: [2]std.posix.fd_t = undefined;
    if (std.c.socketpair(std.c.AF.UNIX, std.c.SOCK.STREAM, 0, &pair1) != 0) return error.SocketPairFailed;
    defer _ = std.c.close(pair1[0]);
    var payload: [4096]u8 = undefined;
    for (&payload, 0..) |*b, i| b.* = @truncate(i ^ 0x5a);
    var sent: usize = 0;
    while (sent < payload.len) {
        const n = (try testSend(pair1[1], payload[sent..])) orelse continue;
        sent += n;
    }
    _ = std.c.close(pair1[1]);

    // Case 2: peer closes immediately with 0 bytes written.
    var pair2: [2]std.posix.fd_t = undefined;
    if (std.c.socketpair(std.c.AF.UNIX, std.c.SOCK.STREAM, 0, &pair2) != 0) return error.SocketPairFailed;
    defer _ = std.c.close(pair2[0]);
    _ = std.c.close(pair2[1]);

    const Context = struct {
        w1: r.Watch = undefined,
        w2: r.Watch = undefined,
        cmd: r.Command = undefined,
        received: [4096]u8 = undefined,
        total: usize = 0,
        premature_fail: bool = false,
        saw_eof_after_drain: bool = false,
        empty_saw_fail: bool = false,
        done1: std.Io.Event = .unset,
        done2: std.Io.Event = .unset,
        failure: ?anyerror = null,

        fn setup(pointer: *anyopaque, drv: *r.Reactor) void {
            const self: *@This() = @ptrCast(@alignCast(pointer));
            drv.watch(&self.w1) catch |err| {
                self.failure = err;
            };
            drv.watch(&self.w2) catch |err| {
                self.failure = err;
            };
            drv.release(&self.cmd);
        }

        fn onBuffered(pointer: *anyopaque, drv: *r.Reactor, ready: r.Ready) void {
            const self: *@This() = @ptrCast(@alignCast(pointer));
            if (ready.cancelled) {
                drv.unwatch(&self.w1);
                return;
            }
            if (self.total < self.received.len) {
                if (ready.failed) self.premature_fail = true;
                var chunk: [512]u8 = undefined;
                const n = (testReceive(self.w1.fd, &chunk) catch |err| {
                    self.failure = err;
                    drv.unwatch(&self.w1);
                    self.done1.set(std.testing.io);
                    return;
                }) orelse return;
                if (n == 0) {
                    self.failure = error.UnexpectedEarlyEof;
                    drv.unwatch(&self.w1);
                    self.done1.set(std.testing.io);
                    return;
                }
                @memcpy(self.received[self.total..][0..n], chunk[0..n]);
                self.total += n;
                return;
            }
            // All 4096 bytes drained; next readiness must report peer-close failed or EOF.
            var extra: [16]u8 = undefined;
            const n = (testReceive(self.w1.fd, &extra) catch 0) orelse 0;
            if (ready.failed or n == 0) {
                self.saw_eof_after_drain = true;
                drv.unwatch(&self.w1);
                self.done1.set(std.testing.io);
            }
        }

        fn onEmptyClose(pointer: *anyopaque, drv: *r.Reactor, ready: r.Ready) void {
            const self: *@This() = @ptrCast(@alignCast(pointer));
            if (ready.cancelled) {
                drv.unwatch(&self.w2);
                return;
            }
            if (ready.failed) {
                self.empty_saw_fail = true;
            }
            drv.unwatch(&self.w2);
            self.done2.set(std.testing.io);
        }
    };

    var ctx = Context{};
    ctx.w1 = .{ .fd = pair1[0], .read = true, .write = false, .context = &ctx, .handle = Context.onBuffered };
    ctx.w2 = .{ .fd = pair2[0], .read = true, .write = false, .context = &ctx, .handle = Context.onEmptyClose };
    ctx.cmd = .{ .context = &ctx, .run = Context.setup };
    try reactor.reserve(&ctx.cmd);
    var cmd_h: ?*r.Command = &ctx.cmd;
    try reactor.post(&cmd_h);

    ctx.done1.waitUncancelable(std.testing.io);
    ctx.done2.waitUncancelable(std.testing.io);

    reactor.stop();
    reactor.thread.?.join();
    reactor.thread = null;

    try std.testing.expect(ctx.failure == null);
    try std.testing.expect(reactor.failure == null);
    try std.testing.expect(!ctx.premature_fail);
    try std.testing.expectEqual(@as(usize, 4096), ctx.total);
    try std.testing.expectEqualSlices(u8, &payload, &ctx.received);
    try std.testing.expect(ctx.saw_eof_after_drain);
    try std.testing.expect(ctx.empty_saw_fail);
}

test "reactor write-only watch stays writable without failed when TCP peer calls shutdown(SHUT_WR)" {
    const io = std.testing.io;
    const a = std.testing.allocator;
    const environment = try Environment.create(a, io, null);
    defer environment.destroy() catch unreachable;
    const reactor = try r.Reactor.create(environment, .{
        .watches = 1,
        .timers = 1,
        .commands = 1,
        .stack_bytes = std.Thread.SpawnConfig.default_stack_size,
    });
    defer reactor.destroy();

    const addr: std.Io.net.IpAddress = .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = 0 } };
    var listener = try addr.listen(io, .{});
    defer listener.deinit(io);
    var client = try listener.socket.address.connect(io, .{ .mode = .stream });
    defer client.close(io);
    var server = try listener.accept(io);
    defer server.close(io);

    // Peer (client) sends TCP FIN via shutdown(SHUT_WR) while keeping its read half open.
    try std.testing.expectEqual(@as(c_int, 0), std.c.shutdown(client.socket.handle, std.c.SHUT.WR));
    // Wait until server's TCP stack receives the FIN (recv returns 0 EOF).
    var eof_buf: [1]u8 = undefined;
    try std.testing.expectEqual(@as(isize, 0), std.c.recv(server.socket.handle, &eof_buf, eof_buf.len, 0));

    const Context = struct {
        watch: r.Watch = undefined,
        cmd: r.Command = undefined,
        done: std.Io.Event = .unset,
        saw_write: bool = false,
        saw_failed: bool = false,
        failure: ?anyerror = null,

        fn setup(pointer: *anyopaque, drv: *r.Reactor) void {
            const self: *@This() = @ptrCast(@alignCast(pointer));
            drv.watch(&self.watch) catch |err| {
                self.failure = err;
                self.done.set(std.testing.io);
            };
            drv.release(&self.cmd);
        }

        fn onWritable(pointer: *anyopaque, drv: *r.Reactor, ready: r.Ready) void {
            const self: *@This() = @ptrCast(@alignCast(pointer));
            if (ready.cancelled) {
                drv.unwatch(&self.watch);
                self.done.set(std.testing.io);
                return;
            }
            self.saw_write = ready.write;
            self.saw_failed = ready.failed;
            if (ready.write and !ready.failed) {
                _ = testSend(self.watch.fd, "OK") catch |err| {
                    self.failure = err;
                };
            }
            drv.unwatch(&self.watch);
            self.done.set(std.testing.io);
        }
    };

    var ctx = Context{};
    ctx.watch = .{ .fd = server.socket.handle, .read = false, .write = true, .context = &ctx, .handle = Context.onWritable };
    ctx.cmd = .{ .context = &ctx, .run = Context.setup };
    try reactor.reserve(&ctx.cmd);
    var cmd_h: ?*r.Command = &ctx.cmd;
    try reactor.post(&cmd_h);

    ctx.done.waitUncancelable(io);

    // Confirm the client actually received the bytes written after half-close.
    var reply: [2]u8 = undefined;
    try std.testing.expectEqual(@as(isize, 2), std.c.recv(client.socket.handle, &reply, reply.len, 0));
    try std.testing.expectEqualStrings("OK", &reply);

    reactor.stop();
    reactor.thread.?.join();
    reactor.thread = null;

    try std.testing.expect(ctx.failure == null);
    try std.testing.expect(reactor.failure == null);
    try std.testing.expect(ctx.saw_write);
    try std.testing.expect(!ctx.saw_failed);
}

test "ZS-375 reactor reports .failed on active watch with invalid fd (EBADF) instead of hanging" {
    const io = std.testing.io;
    const a = std.testing.allocator;
    const environment = try Environment.create(a, io, null);
    defer environment.destroy() catch unreachable;
    const reactor = try r.Reactor.create(environment, .{
        .watches = 1,
        .timers = 1,
        .commands = 1,
        .stack_bytes = std.Thread.SpawnConfig.default_stack_size,
    });
    defer reactor.destroy();

    // Obtain a definitively closed fd (EBADF) by opening and immediately closing a socketpair.
    var pair: [2]std.posix.fd_t = undefined;
    if (std.c.socketpair(std.c.AF.UNIX, std.c.SOCK.STREAM, 0, &pair) != 0) return error.SocketPairFailed;
    const bad_fd = pair[0];
    _ = std.c.close(pair[0]);
    _ = std.c.close(pair[1]);

    const Context = struct {
        watch: r.Watch = undefined,
        cmd: r.Command = undefined,
        done: std.Io.Event = .unset,
        saw_failed: bool = false,
        fn setup(pointer: *anyopaque, drv: *r.Reactor) void {
            const self: *@This() = @ptrCast(@alignCast(pointer));
            drv.watch(&self.watch) catch {};
            drv.release(&self.cmd);
        }
        fn onEvent(pointer: *anyopaque, drv: *r.Reactor, ready: r.Ready) void {
            const self: *@This() = @ptrCast(@alignCast(pointer));
            if (ready.failed) self.saw_failed = true;
            drv.unwatch(&self.watch);
            self.done.set(std.testing.io);
        }
    };
    var ctx = Context{};
    ctx.watch = .{ .fd = bad_fd, .read = true, .write = false, .context = &ctx, .handle = Context.onEvent };
    ctx.cmd = .{ .context = &ctx, .run = Context.setup };
    try reactor.reserve(&ctx.cmd);
    var cmd_h: ?*r.Command = &ctx.cmd;
    try reactor.post(&cmd_h);

    ctx.done.waitUncancelable(io);
    try std.testing.expect(ctx.saw_failed);
}
