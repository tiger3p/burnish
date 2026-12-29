//! Logical observation lifetime. A wire attempt cannot replace its identity,
//! deadline, accounting or final callback obligation.
const std = @import("std");
const Client = @import("client.zig").Client;
const connections = @import("connection.zig");
const sessions = @import("session.zig");
const requests = @import("request.zig");
const results = @import("result.zig");
const routes = @import("routes.zig");
const routing = @import("../protocol/client/routing.zig");
const budget = @import("../runtime/budget.zig");
const run = @import("../runtime/executor.zig");
const reactors = @import("../runtime/reactor.zig");
pub const Call = struct {
    client: *Client,
    occupied: bool = false,
    internal: bool = false,
    ordinal: u64 = 0,
    request: ?*requests.Request = null,
    hold: ?budget.Budget.Hold = null,
    key: ?routes.Key = null,
    destination: ?routing.Endpoint = null,
    connection: ?*connections.Entry = null,
    attempt: ?sessions.Ticket = null,
    options: sessions.Options = undefined,
    observer: ?sessions.Observer = null,
    due: i96 = 0,
    retry_at: ?i96 = null,
    failover_attempts: u16 = 0,
    redirect_hops: u8 = 0,
    cancel_cause: ?anyerror = null,
    unknown: bool = false,
    completed: bool = false,
    completion_running: bool = false,
    finishing: bool = false,
    pending: ?sessions.Completion = null,
    timer: reactors.Timer = undefined,
    node: run.Node = undefined,
    credit: run.Credit = .{},
    pub fn initialize(self: *Call, c: *Client) !void {
        self.* = .{ .client = c, .timer = .{ .context = self, .handle = expired }, .node = .{ .context = self, .run = finish } };
        try c.transport.network.workers.reserve(&self.credit, .progress);
    }
    pub fn captured(self: *Call, request: *requests.Request, hold: ?budget.Budget.Hold, key: ?routes.Key, ordinal: u64, due: i96, options: sessions.Options, observer: ?sessions.Observer) void {
        std.debug.assert(!self.occupied);
        self.occupied = true;
        self.internal = observer == null;
        self.ordinal = ordinal;
        self.request = request;
        self.hold = hold;
        self.key = key;
        self.options = options;
        self.observer = observer;
        self.due = due;
        self.retry_at = null;
        self.failover_attempts = 0;
        self.redirect_hops = 0;
        self.cancel_cause = null;
        self.unknown = false;
        self.completed = false;
        self.completion_running = false;
        self.finishing = false;
        self.pending = null;
    }
    pub fn observe(self: *Call) sessions.Observer {
        return .{ .context = self, .completed = attemptCompleted, .closed = attemptClosed };
    }
    fn attemptCompleted(pointer: *anyopaque, completion: sessions.Completion) void {
        const self: *Call = @ptrCast(@alignCast(pointer));
        const c = self.client;
        var displaced: [32]*results.Result = undefined;
        var displaced_len: usize = 0;
        c.lock.lockUncancelable(c.root.io);
        const result_to_release = switch (completion) {
            .result => |r| r,
            .transport => null,
        };
        const final = self.decide(completion, &displaced, &displaced_len) catch |err| sessions.Completion{ .transport = .{ .cause = err, .outcome_unknown = self.unknown } };
        if (final != null) {
            self.completed = true;
            self.completion_running = true;
        }
        const observer = self.observer;
        c.lock.unlock(c.root.io);
        for (displaced[0..displaced_len]) |r| r.release();
        if (final) |out| {
            const keeps_result = switch (out) {
                .result => true,
                .transport => false,
            };
            if (!keeps_result) {
                if (result_to_release) |r| r.release();
            }
            if (observer) |o| o.completed(o.context, out) else if (keeps_result) out.result.release();
            c.lock.lockUncancelable(c.root.io);
            self.completion_running = false;
            c.postLocked();
            c.lock.unlock(c.root.io);
        } else if (result_to_release) |r| r.release();
    }
    const max_redirect_hops: u8 = 8;
    fn decide(self: *Call, completion: sessions.Completion, displaced: *[32]*results.Result, displaced_len: *usize) !?sessions.Completion {
        const c = self.client;
        const net = &c.transport.network;
        switch (completion) {
            .result => |r| switch (r.value()) {
                .routes => {
                    if (try net.routes.install(r, self.connection.?.session.?.generation)) |old| {
                        displaced[displaced_len.*] = old;
                        displaced_len.* += 1;
                    }
                    return completion;
                },
                .failure => |failure| {
                    self.unknown = self.unknown or failure.outcome_unknown;
                    const method = self.request.?.descriptor().method;
                    const is_mutation_or_lookup = method == .mutate or method == .lookup_request;
                    if (failure.moved) |target| {
                        const allow_moved = !self.unknown or (self.options.auto_reobserve and !failure.outcome_unknown and is_mutation_or_lookup);
                        if (allow_moved and self.cancel_cause == null and !c.closing and net.driver.now() < self.due) {
                            if (target.endpoint.eql(self.connection.?.endpoint.?) or self.redirect_hops >= max_redirect_hops) return error.RouteLoop;
                            const next = try target.endpoint.clone(c.memory.allocator);
                            if (self.destination) |old| connections.freeEndpoint(c.memory.allocator, old);
                            self.destination = next;
                            self.redirect_hops += 1;
                            if (self.key) |key| {
                                if (try net.routes.moved(key, r)) |old| {
                                    displaced[displaced_len.*] = old;
                                    displaced_len.* += 1;
                                }
                            }
                            return null;
                        }
                    }
                    // A draining peer refusing an in-flight `Open` with `not_accepted` + `unavailable`
                    // guarantees the call was never accepted or executed (`outcome_unknown == false`);
                    // safely fail over to another seed even when `auto_reobserve == false`.
                    const now_ns = net.driver.now();
                    const failed_ep = self.connection.?.endpoint.?;
                    const has_alt_seed = net.seeds.len > 1 or (net.seeds.len == 1 and !failed_ep.eql(net.seeds[0].endpoint));
                    const max_failovers: u16 = @intCast(@min(@as(usize, 32), @max(net.seeds.len * 3, 6)));
                    if (failure.status == .not_accepted and !self.unknown and failure.code == .unavailable and has_alt_seed and self.failover_attempts < max_failovers and self.cancel_cause == null and !c.closing and now_ns < self.due) {
                        c.noteEntryFailureLocked(self.connection.?, now_ns);
                        c.evictHintsLocked(failed_ep, displaced, displaced_len);
                        const chosen = c.chooseSeedLocked(now_ns, failed_ep);
                        const endpoint = try net.seeds[chosen.index].endpoint.clone(c.memory.allocator);
                        if (self.destination) |old| connections.freeEndpoint(c.memory.allocator, old);
                        self.destination = endpoint;
                        self.retry_at = chosen.wait_until;
                        self.failover_attempts += 1;
                        return null;
                    }
                    if (self.unknown and !failure.outcome_unknown) return error.ReobservationNotAccepted;
                    return completion;
                },
                else => return completion,
            },
            .transport => |failure| {
                self.unknown = self.unknown or failure.outcome_unknown;
                const entry = self.connection.?;
                const session = entry.session.?;
                const failed_ep = entry.endpoint.?;
                const method = self.request.?.descriptor().method;
                const now_ns = net.driver.now();
                if (connectionFailure(failure.cause)) {
                    c.noteEntryFailureLocked(entry, now_ns);
                    c.evictHintsLocked(failed_ep, displaced, displaced_len);
                }
                const can_retry_window = self.cancel_cause == null and !c.closing and now_ns < self.due and connectionFailure(failure.cause);
                if (can_retry_window) {
                    const max_failovers: u16 = @intCast(@min(@as(usize, 32), @max(net.seeds.len * 3, 6)));
                    const is_mutation_or_lookup = method == .mutate or method == .lookup_request;
                    const has_alt_seed = net.seeds.len > 1 or (net.seeds.len == 1 and !failed_ep.eql(net.seeds[0].endpoint));
                    const allow_failover = has_alt_seed and self.failover_attempts < max_failovers and
                        ((is_mutation_or_lookup and (self.options.auto_reobserve or !self.unknown)) or
                        isStatelessReadMethod(method));
                    const allow_single_reobserve = !has_alt_seed and net.seeds.len == 1 and self.failover_attempts < max_failovers and self.options.auto_reobserve and is_mutation_or_lookup and session.authenticated.load(.acquire) and session.isClosed();
                    if (allow_failover) {
                        const chosen = c.chooseSeedLocked(now_ns, failed_ep);
                        const endpoint = try net.seeds[chosen.index].endpoint.clone(c.memory.allocator);
                        if (self.destination) |old| connections.freeEndpoint(c.memory.allocator, old);
                        self.destination = endpoint;
                        self.retry_at = chosen.wait_until;
                        self.failover_attempts += 1;
                        return null;
                    }
                    if (allow_single_reobserve) {
                        const chosen = c.chooseSeedLocked(now_ns, null);
                        const endpoint = try net.seeds[chosen.index].endpoint.clone(c.memory.allocator);
                        if (self.destination) |old| connections.freeEndpoint(c.memory.allocator, old);
                        self.destination = endpoint;
                        self.retry_at = if (self.failover_attempts == 0) null else chosen.wait_until;
                        self.failover_attempts += 1;
                        return null;
                    }
                }
                return .{ .transport = .{ .cause = self.cancel_cause orelse failure.cause, .outcome_unknown = self.unknown } };
            },
        }
    }
    fn attemptClosed(pointer: *anyopaque, _: sessions.Ticket) void {
        const self: *Call = @ptrCast(@alignCast(pointer));
        const c = self.client;
        c.lock.lockUncancelable(c.root.io);
        self.attempt = null;
        self.detach();
        c.postLocked();
        c.lock.unlock(c.root.io); // No further Call access: owner may dispatch it.
    }
    pub fn detach(self: *Call) void {
        if (self.connection) |entry| {
            std.debug.assert(entry.users > 0);
            entry.users -= 1;
            self.connection = null;
        }
    }
    pub fn fail(self: *Call, cause: anyerror) void {
        if (self.completed or self.finishing) return;
        self.pending = .{ .transport = .{ .cause = cause, .outcome_unknown = self.unknown } };
    }
    pub fn dispatchFinish(self: *Call) void {
        std.debug.assert(self.attempt == null and !self.completion_running and !self.finishing);
        const net = &self.client.transport.network;
        self.detach();
        net.driver.cancel(&self.timer);
        self.finishing = true;
        var node: ?*run.Node = &self.node;
        net.workers.submitReserved(&self.credit, &node) catch @panic("reserved SDK completion");
    }
    fn finish(pointer: *anyopaque) void {
        const self: *Call = @ptrCast(@alignCast(pointer));
        const c = self.client;
        const net = &c.transport.network;
        const observer = self.observer;
        const ticket: sessions.Ticket = .{ .generation = c.generation, .ordinal = self.ordinal };
        if (!self.completed) {
            const completion = self.pending.?;
            if (observer) |o| o.completed(o.context, completion) else switch (completion) {
                .result => |r| r.release(),
                .transport => {},
            }
        }
        self.request.?.release();
        self.request = null;
        budget.Budget.Hold.release(&self.hold);
        if (self.destination) |endpoint| connections.freeEndpoint(c.memory.allocator, endpoint);
        self.destination = null;
        c.lock.lockUncancelable(c.root.io);
        self.occupied = false;
        net.callbacks_running += 1;
        c.lock.unlock(c.root.io);
        if (observer) |o| o.closed(o.context, ticket);
        c.lock.lockUncancelable(c.root.io);
        net.callbacks_running -= 1;
        c.postLocked();
        c.lock.unlock(c.root.io);
    }
    fn expired(pointer: *anyopaque, _: *reactors.Reactor, event: reactors.TimerEvent) void {
        if (event == .cancelled) return;
        const self: *Call = @ptrCast(@alignCast(pointer));
        const c = self.client;
        const net = &c.transport.network;
        c.lock.lockUncancelable(c.root.io);
        if (!self.completed and !self.finishing) {
            if (net.driver.now() >= self.due) {
                self.cancel_cause = error.DeadlineExceeded;
            } else if (self.retry_at != null) {
                self.retry_at = null;
            } else {
                self.cancel_cause = error.DeadlineExceeded;
            }
        }
        c.postLocked();
        c.lock.unlock(c.root.io);
    }
};
pub fn isStatelessReadMethod(method: @import("../protocol/client/types.zig").Method) bool {
    return switch (method) {
        .search, .get_entity, .get_routes, .get_schema, .get_layout, .get_membership, .get_owner, .get_ingest, .get_backup, .verify_backup, .get_restore, .get_by_query => true,
        else => false,
    };
}
pub fn connectionFailure(cause: anyerror) bool {
    return switch (cause) {
        error.ConnectionClosed,
        error.ChannelClosed,
        error.ChannelClosing,
        error.TlsPeerClosed,
        error.TlsTransportFailed,
        error.TlsFailed,
        error.TlsHandshakeTimeout,
        error.TlsClosedDuringHandshake,
        error.AuthenticationDeadlineExceeded,
        error.DrainDeadlineExceeded,
        error.SocketFailure,
        error.ConnectionResetByPeer,
        error.ConnectionRefused,
        error.ConnectionTimedOut,
        error.NetworkUnreachable,
        error.HostUnreachable,
        error.ConnectionReadFailed,
        error.ConnectionWriteFailed,
        error.NoAddressReturned,
        error.SessionClosing,
        => true,
        else => false,
    };
}
