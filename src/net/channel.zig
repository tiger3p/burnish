//! Shared TLS byte channel. It knows no methods, frames, product owners or Core.
//! Captured transfers retain their backing until the actual write/close callback.
const std = @import("std");
const envs = @import("../runtime/environment.zig");
const reactor = @import("../runtime/reactor.zig");
const sockets = @import("socket.zig");
const tls = @import("tls.zig");
pub const Plan = struct { receive_turn_bytes: usize, queued_send_bytes: usize, handshake_ns: u64 };
pub const Transfer = struct {
    next: ?*Transfer = null,
    bytes: []const u8,
    offset: usize = 0,
    write_end: usize = 0,
    captured: bool = false,
    context: *anyopaque,
    finished: *const fn (*anyopaque, ?anyerror) void,
};
pub const Observer = struct {
    context: *anyopaque,
    opened: *const fn (*anyopaque) void,
    received: *const fn (*anyopaque, []const u8) anyerror!void,
    writable: *const fn (*anyopaque) void,
    closed: *const fn (*anyopaque, ?anyerror) void,
};
pub const Channel = struct {
    sent_bytes: std.atomic.Value(u64) = .init(0),
    received_bytes: std.atomic.Value(u64) = .init(0),
    environment: ?envs.Lease,
    reactor: *reactor.Reactor,
    plan: Plan,
    observer: Observer,
    connection: tls.Connection,
    fd: std.posix.fd_t,
    input: []u8,
    phase: enum { dormant, connecting, handshaking, open, closed } = .dormant,
    connecting: bool,
    lock: std.Io.Mutex = .init,
    close_requested: bool = false,
    start_requested: bool = false,
    reason: ?anyerror = null,
    command_pending: bool = false,
    closed_notified: bool = false,
    first: ?*Transfer = null,
    last: ?*Transfer = null,
    queued_bytes: usize = 0,
    write_wait: tls.Wait = .write,
    read_wait: tls.Wait = .read,
    watch: reactor.Watch = undefined,
    timer: reactor.Timer = undefined,
    command: reactor.Command = undefined,
    /// Takes fd only on success. start is separate so the observer's owner can
    /// store this channel before any asynchronous callback can reach it.
    pub fn create(environment: *envs.Environment, driver: *reactor.Reactor, fd: std.posix.fd_t, context: tls.Context, server_name: ?[:0]const u8, connecting: bool, plan: Plan, observer: Observer) !*Channel {
        if (plan.receive_turn_bytes == 0 or plan.queued_send_bytes == 0 or plan.handshake_ns == 0) return error.InvalidChannelPlan;
        var lease: ?envs.Lease = try environment.retain();
        errdefer envs.Lease.release(&lease);
        const a = lease.?.allocator();
        const self = try a.create(Channel);
        errdefer a.destroy(self);
        const input = try a.alloc(u8, plan.receive_turn_bytes);
        errdefer a.free(input);
        var connection = try tls.Connection.init(context, fd, server_name);
        errdefer connection.deinit();
        self.* = .{ .environment = lease, .reactor = driver, .plan = plan, .observer = observer, .connection = connection, .fd = fd, .input = input, .connecting = connecting };
        self.watch = .{ .fd = fd, .context = self, .handle = onReady };
        self.timer = .{ .context = self, .handle = onDeadline };
        self.command = .{ .context = self, .run = onCommand };
        try driver.reserve(&self.command);
        return self;
    }
    fn io(self: *Channel) std.Io {
        return self.environment.?.io();
    }
    fn postLocked(self: *Channel) void {
        if (self.command_pending) return;
        self.command_pending = true;
        var pending: ?*reactor.Command = &self.command;
        self.reactor.post(&pending) catch @panic("reserved channel command");
    }
    pub fn start(self: *Channel) void {
        self.lock.lockUncancelable(self.io());
        if (!self.start_requested and !self.close_requested) {
            self.start_requested = true;
            self.postLocked();
        }
        self.lock.unlock(self.io());
    }
    /// No borrow is retained on failure. All callers supply already-accounted
    /// descriptors/buffers; the byte channel never allocates a queue node.
    pub fn send(self: *Channel, handle: *?*Transfer) !void {
        const transfer = handle.* orelse return error.MissingTransfer;
        if (transfer.bytes.len == 0) return error.EmptyTransfer;
        self.lock.lockUncancelable(self.io());
        defer self.lock.unlock(self.io());
        if (self.close_requested or self.closed_notified) return error.ChannelClosing;
        if (!self.start_requested) return error.ChannelNotStarted;
        if (transfer.captured) return error.TransferInUse;
        if (transfer.bytes.len > self.plan.queued_send_bytes - self.queued_bytes) return error.ChannelCapacity;
        transfer.next = null;
        transfer.offset = 0;
        transfer.write_end = 0;
        transfer.captured = true;
        if (self.last) |last| last.next = transfer else self.first = transfer;
        self.last = transfer;
        self.queued_bytes += transfer.bytes.len;
        handle.* = null;
        self.postLocked();
    }
    pub fn close(self: *Channel, reason: ?anyerror) void {
        self.lock.lockUncancelable(self.io());
        defer self.lock.unlock(self.io());
        if (self.close_requested or self.closed_notified) return;
        self.close_requested = true;
        self.reason = reason;
        self.postLocked();
    }
    fn closing(self: *Channel) bool {
        self.lock.lockUncancelable(self.io());
        defer self.lock.unlock(self.io());
        return self.close_requested;
    }
    fn head(self: *Channel) ?*Transfer {
        self.lock.lockUncancelable(self.io());
        defer self.lock.unlock(self.io());
        return self.first;
    }
    fn pop(self: *Channel) ?*Transfer {
        self.lock.lockUncancelable(self.io());
        defer self.lock.unlock(self.io());
        const transfer = self.first orelse return null;
        self.first = transfer.next;
        if (self.first == null) self.last = null;
        self.queued_bytes -= transfer.bytes.len;
        transfer.next = null;
        transfer.captured = false;
        return transfer;
    }
    fn onCommand(pointer: *anyopaque, _: *reactor.Reactor) void {
        const self: *Channel = @ptrCast(@alignCast(pointer));
        self.lock.lockUncancelable(self.io());
        self.command_pending = false;
        self.lock.unlock(self.io());
        self.advance(.{}) catch |err| self.finish(err);
        self.notifyClosed(); // last access; callback can destroy the channel.
    }
    fn onReady(pointer: *anyopaque, _: *reactor.Reactor, event: reactor.Ready) void {
        const self: *Channel = @ptrCast(@alignCast(pointer));
        if (event.cancelled) self.finish(error.DriverClosing) else {
            self.advance(event) catch |err| self.finish(err);
            if (event.failed and self.phase != .closed) {
                self.lock.lockUncancelable(self.io());
                const pending = self.command_pending;
                self.lock.unlock(self.io());
                if (!pending and !self.connection.hasPendingRead()) {
                    self.finish(error.SocketFailure);
                }
            }
        }
        self.notifyClosed();
    }
    fn onDeadline(pointer: *anyopaque, _: *reactor.Reactor, event: reactor.TimerEvent) void {
        const self: *Channel = @ptrCast(@alignCast(pointer));
        self.finish(if (event == .fired) error.TlsHandshakeTimeout else error.DriverClosing);
        self.notifyClosed();
    }
    fn advance(self: *Channel, event: reactor.Ready) !void {
        if (self.phase == .closed) return;
        if (self.closing()) {
            self.finish(self.reason);
            return;
        }
        if (self.phase == .dormant) {
            self.phase = if (self.connecting) .connecting else .handshaking;
            try self.reactor.arm(&self.timer, try std.math.add(i96, self.reactor.now(), self.plan.handshake_ns));
            if (self.connecting) {
                self.watch.read = false;
                self.watch.write = true;
                try self.reactor.watch(&self.watch);
                return;
            }
        }
        if (self.phase == .connecting) {
            if (!event.write and !event.failed) return;
            try sockets.connected(self.fd);
            self.phase = .handshaking;
        }
        var just_opened = false;
        if (self.phase == .handshaking) switch (try self.connection.handshake()) {
            .wait => |direction| {
                self.watch.read = direction == .read;
                self.watch.write = direction == .write;
                if (self.watch.slot == null) try self.reactor.watch(&self.watch);
                return;
            },
            .closed => {
                self.finish(error.TlsClosedDuringHandshake);
                return;
            },
            .ready => {
                self.phase = .open;
                just_opened = true;
                self.reactor.cancel(&self.timer);
                self.observer.opened(self.observer.context);
            },
        };
        if (self.phase != .open) return;
        if (self.closing()) {
            self.finish(self.reason);
            return;
        }
        if ((event.read and self.write_wait == .read) or event.write or (!event.read and !event.write)) try self.flush();
        if (self.phase != .open) return;
        if (just_opened or event.read or event.failed or (event.write and self.read_wait == .write) or self.connection.hasPendingRead()) try self.receive(event.failed);
        if (self.phase != .open) return;
        self.watch.read = true;
        self.watch.write = self.read_wait == .write or (self.head() != null and self.write_wait == .write);
        if (self.watch.slot == null) try self.reactor.watch(&self.watch);
    }
    fn flush(self: *Channel) !void {
        var sent: usize = 0;
        while (sent < self.plan.receive_turn_bytes) {
            if (self.closing()) return;
            const transfer = self.head() orelse break;
            // Keep this exact slice on WANT_READ/WRITE, as OpenSSL requires.
            if (transfer.write_end == 0) transfer.write_end = transfer.offset + @min(transfer.bytes.len - transfer.offset, self.plan.receive_turn_bytes - sent);
            switch (try self.connection.write(transfer.bytes[transfer.offset..transfer.write_end])) {
                .wait => |direction| {
                    self.write_wait = direction;
                    return;
                },
                .closed => {
                    self.finish(error.TlsPeerClosed);
                    return;
                },
                .ready => |n| {
                    if (n == 0) return error.EmptyTlsProgress;
                    sent = try std.math.add(usize, sent, n);
                    _ = self.sent_bytes.fetchAdd(n, .monotonic);
                    transfer.offset += n;
                    transfer.write_end = 0;
                    self.write_wait = .write;
                    if (transfer.offset == transfer.bytes.len) {
                        _ = self.pop();
                        const callback = transfer.finished;
                        const context = transfer.context;
                        callback(context, null);
                        self.observer.writable(self.observer.context);
                    }
                },
            }
        }
    }
    fn receive(self: *Channel, peer_failed: bool) !void {
        var consumed: usize = 0;
        while (consumed < self.input.len) {
            if (self.closing()) return;
            switch (try self.connection.read(self.input[0 .. self.input.len - consumed])) {
                .wait => |direction| {
                    self.read_wait = direction;
                    return;
                },
                .closed => {
                    self.finish(null);
                    return;
                },
                .ready => |n| {
                    if (n == 0) return error.EmptyTlsProgress;
                    _ = self.received_bytes.fetchAdd(n, .monotonic);
                    consumed += n;
                    self.read_wait = .read;
                    try self.observer.received(self.observer.context, self.input[0..n]);
                },
            }
        }
        if (self.connection.hasPendingRead() or (consumed == self.input.len and peer_failed)) {
            self.lock.lockUncancelable(self.io());
            self.postLocked();
            self.lock.unlock(self.io());
        }
    }
    fn finish(self: *Channel, reason: ?anyerror) void {
        if (self.phase == .closed) return;
        self.lock.lockUncancelable(self.io());
        self.close_requested = true;
        if (self.reason == null) self.reason = reason;
        const effective_reason = self.reason orelse error.ChannelClosed;
        self.lock.unlock(self.io());
        self.reactor.cancel(&self.timer);
        self.reactor.unwatch(&self.watch);
        self.connection.deinit();
        _ = std.c.close(self.fd);
        self.phase = .closed;
        while (self.pop()) |transfer| transfer.finished(transfer.context, effective_reason);
    }
    fn notifyClosed(self: *Channel) void {
        self.lock.lockUncancelable(self.io());
        if (self.phase != .closed or self.command_pending or self.closed_notified) {
            self.lock.unlock(self.io());
            return;
        }
        self.closed_notified = true;
        const observer = self.observer;
        const reason = self.reason;
        self.lock.unlock(self.io());
        observer.closed(observer.context, reason);
    }
    pub fn destroy(self: *Channel) !void {
        if (!self.closed_notified or self.command_pending) return error.ChannelInUse;
        self.reactor.release(&self.command);
        var lease = self.environment;
        const a = lease.?.allocator();
        a.free(self.input);
        a.destroy(self);
        envs.Lease.release(&lease);
    }
};
