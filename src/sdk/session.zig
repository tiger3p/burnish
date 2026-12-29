//! One native authenticated multiplexed connection. Reactor owns wire state;
//! bounded workers own decoding, callbacks and actual payload reclamation.
const std = @import("std");
const envs = @import("../runtime/environment.zig");
const budget = @import("../runtime/budget.zig");
const run = @import("../runtime/executor.zig");
const reactors = @import("../runtime/reactor.zig");
const channels = @import("../net/channel.zig");
const tls = @import("../net/tls.zig");
const wire = @import("../protocol/client/root.zig");
const requests = @import("request.zig");
const results = @import("result.zig");
pub const Failure = struct { cause: anyerror, outcome_unknown: bool };
pub const Completion = union(enum) { result: *results.Result, transport: Failure };
pub const Ticket = struct { generation: [16]u8, ordinal: u64 };
pub const Observer = struct {
    context: *anyopaque,
    completed: *const fn (*anyopaque, Completion) void,
    closed: *const fn (*anyopaque, Ticket) void,
};
pub const Plan = struct {
    active_calls: usize,
    frame_bytes: usize,
    handshake_ns: u64,
    /// Retained deadline/cancel cells must eventually end even if the remote
    /// application never produces its terminal. This is a failure bound.
    drain_ns: u64,
    pub fn validate(plan: Plan, token: []const u8) !void {
        if (plan.active_calls == 0 or plan.active_calls > std.math.maxInt(u32) or plan.frame_bytes < wire.negotiation.minimum_frame_bytes or plan.frame_bytes > std.math.maxInt(u32) or plan.handshake_ns == 0 or plan.drain_ns == 0 or token.len == 0 or token.len > plan.frame_bytes - 6) return error.InvalidSessionPlan;
    }
};
pub const ActAs = struct {
    buf: [wire.iam.max_act_as_len]u8 = undefined,
    len: u8 = 0,

    pub fn fromSlice(s: []const u8) !ActAs {
        try wire.iam.validateActAs(s);
        var out = ActAs{ .len = @intCast(s.len) };
        @memcpy(out.buf[0..s.len], s);
        return out;
    }

    pub fn slice(self: *const ActAs) []const u8 {
        return self.buf[0..self.len];
    }
};
pub const Options = struct {
    response_bytes: usize,
    deadline_ns: u64,
    auto_reobserve: bool = false,
    observation: ?wire.negotiation.ObservationContext = null,
    act_as: ?ActAs = null,
    /// Optional SHA-256 digest of a static bearer token for in-process `LocalTransport`
    /// live-credential verification and real principal auditing (unused on wire TLS sessions).
    credential_sha256: ?[32]u8 = null,
};
pub const Events = struct { context: *anyopaque, changed: *const fn (*anyopaque) void };
const Phase = enum(u8) { free, queued, active, closing };
const Slot = struct {
    session: *Session,
    phase: std.atomic.Value(Phase) = .init(.free),
    ticket: u64 = 0,
    method: wire.types.Method = undefined,
    request: ?*requests.Request = null,
    input_hold: ?budget.Budget.Hold = null,
    observer: Observer = undefined,
    options: Options = undefined,
    due: i96 = 0,
    ready_since: ?i96 = null,
    permit_since: ?i96 = null,
    explicit_open: bool = false,
    stream: ?wire.stream.Stream = null,
    input_at: usize = 0,
    output: ?results.Body = null,
    terminal: []u8 = &.{},
    terminal_at: usize = 0,
    failure: ?Failure = null,
    cancel_requested: std.atomic.Value(bool) = .init(false),
    completion_started: bool = false,
    completion_done: bool = false,
    close_inline: bool = false,
    worker_pending: bool = false,
    worker_finished: bool = false,
    node: run.Node = undefined,
    credit: run.Credit = .{},
    timer: reactors.Timer = undefined,
    fn freeOutput(self: *Slot) void {
        if (self.output) |body| {
            if (self.request) |req| {
                if (req.descriptor().method == .iam_create_api_key) {
                    std.crypto.secureZero(u8, body.memory);
                }
            }
            self.session.allocator().free(body.memory);
            self.output = null;
        }
    }
    fn work(pointer: *anyopaque) void {
        const self: *Slot = @ptrCast(@alignCast(pointer));
        const s = self.session;
        if (self.phase.load(.acquire) == .closing and !self.close_inline) {
            self.freeOutput();
            if (self.request) |request| request.release();
            self.request = null;
            budget.Budget.Hold.release(&self.input_hold);
            s.allocator().free(self.terminal);
            self.terminal = &.{};
            const observer = self.observer;
            const ticket = Ticket{ .generation = s.generation, .ordinal = self.ticket };
            // All call resources have ended. Publish admission capacity before
            // its final callback; callback reentry must not depend on an extra
            // data slot or retry a transient ActiveCallLimit.
            s.lock.lockUncancelable(s.io());
            self.worker_pending = false;
            self.worker_finished = false;
            self.phase.store(.free, .release);
            s.callbacks_running += 1;
            s.lock.unlock(s.io());
            // No Slot/Node/context access after publishing free: another call
            // may reuse it, including while this callback is still running.
            observer.closed(observer.context, ticket);
            s.lock.lockUncancelable(s.io());
            s.callbacks_running -= 1;
            s.postLocked();
            s.lock.unlock(s.io());
            return;
        } else {
            const completion: Completion = if (self.failure) |failure| .{ .transport = failure } else decoded: {
                const result = results.Result.createTakeBody(s.environment.?.environment, self.request.?.descriptor(), s.domain.?, self.terminal[0..self.terminal_at], &self.output) catch |err| break :decoded .{ .transport = self.transportFailure(err) };
                break :decoded .{ .result = result };
            };
            // Result ownership goes to the application. No Client/Call lock is
            // held, and callback reentry may submit/cancel other work.
            const close_inline = self.close_inline;
            const observer = self.observer;
            const ticket = Ticket{ .generation = s.generation, .ordinal = self.ticket };
            observer.completed(observer.context, completion);
            self.freeOutput();
            self.request.?.release();
            self.request = null;
            budget.Budget.Hold.release(&self.input_hold);
            if (close_inline) {
                s.allocator().free(self.terminal);
                self.terminal = &.{};
                s.lock.lockUncancelable(s.io());
                self.worker_pending = false;
                self.worker_finished = false;
                self.close_inline = false;
                self.phase.store(.free, .release);
                s.callbacks_running += 1;
                s.lock.unlock(s.io());
                observer.closed(observer.context, ticket);
                s.lock.lockUncancelable(s.io());
                s.callbacks_running -= 1;
                s.postLocked();
                s.lock.unlock(s.io());
                return;
            }
        }
        s.lock.lockUncancelable(s.io());
        self.worker_finished = true;
        s.postLocked();
        s.lock.unlock(s.io()); // Last use before Reactor can reclaim this Slot.
    }
    fn transportFailure(self: *Slot, cause: anyerror) Failure {
        return .{ .cause = cause, .outcome_unknown = self.stream != null and self.stream.?.opened and (self.method.mayChange() or self.method == .lookup_request) };
    }
    fn expired(pointer: *anyopaque, _: *reactors.Reactor, event: reactors.TimerEvent) void {
        const self: *Slot = @ptrCast(@alignCast(pointer));
        if (event == .cancelled) return;
        const s = self.session;
        if (self.completion_started) {
            if (self.stream == null or self.stream.?.wireClosed()) return;
            s.channel.close(error.DrainDeadlineExceeded);
            return;
        }
        self.cancel_requested.store(true, .release);
        self.failure = self.transportFailure(error.DeadlineExceeded);
        s.complete(self);
        s.pump() catch |err| s.channel.close(err);
    }
};
pub const Session = struct {
    /// Installed before start. Notifications run on the reactor, outside locks.
    events: ?Events = null,
    authenticated: std.atomic.Value(bool) = .init(false),
    environment: ?envs.Lease,
    reactor: *reactors.Reactor,
    workers: *run.Executor,
    channel: *channels.Channel = undefined,
    plan: Plan,
    token: []u8,
    expected_domain: ?[16]u8,
    expected_client: ?[]u8,
    domain: ?[16]u8 = null,
    domain_ready: std.atomic.Value(bool) = .init(false),
    principal: ?[]u8 = null,
    hello: wire.negotiation.Hello,
    welcome: ?wire.negotiation.Welcome = null,
    phase: enum { dormant, hello, welcome, authenticate, authenticated, ready, failed } = .dormant,
    slots: []Slot,
    permits: []?wire.control.Permit,
    last_permit: ?wire.control.Permit = null,
    sequence: u64 = 0,
    generation: [16]u8 = undefined,
    control_send_sequence: u64 = 0,
    control_receive_sequence: u64 = 0,
    assembler: wire.assembler.Assembler,
    tx: []u8,
    transfer: channels.Transfer = undefined,
    tx_busy: bool = false,
    tx_frames: usize = 1,
    cursor: usize = 0,
    lock: std.Io.Mutex = .init,
    command: reactors.Command = undefined,
    command_pending: bool = false,
    accepting: bool = true,
    close_requested: bool = false,
    channel_closed: bool = false,
    command_drained: bool = false,
    callbacks_running: usize = 0,
    sent_frames: std.atomic.Value(u64) = .init(0),
    received_frames: std.atomic.Value(u64) = .init(0),
    prepaid_calls: std.atomic.Value(u64) = .init(0),
    explicit_calls: std.atomic.Value(u64) = .init(0),
    ready_wait_ns: std.atomic.Value(u64) = .init(0),
    permit_wait_ns: std.atomic.Value(u64) = .init(0),
    joined: bool = false,
    input_connection_credit: u64 = 0,
    result_connection_credit: u64 = 0,
    result_credit_pending: u64 = 0,
    connected: std.Io.Event = .unset,
    drained: std.Io.Event = .unset,
    connection_failure: ?anyerror = null,
    handshake_timer: reactors.Timer = undefined,

    pub fn needs(active_calls: usize) !struct { commands: usize, watches: usize, timers: usize, worker_nodes: usize } {
        return .{ .commands = 2, .watches = 1, .timers = try std.math.add(usize, active_calls, 2), .worker_nodes = active_calls };
    }
    /// fd transfers only on success. Executors/environment outlive destroy.
    /// A separate start prevents asynchronous callbacks before caller stores us.
    pub fn create(environment: *envs.Environment, driver: *reactors.Reactor, workers: *run.Executor, fd: std.posix.fd_t, context: tls.Context, server_name: [:0]const u8, connecting: bool, token: []const u8, expected_domain: ?[16]u8, expected_client: ?[]const u8, plan: Plan) !*Session {
        try plan.validate(token);
        var lease: ?envs.Lease = try environment.retain();
        errdefer envs.Lease.release(&lease);
        const a = lease.?.allocator();
        const self = try a.create(Session);
        errdefer a.destroy(self);
        const owned_token = try a.dupe(u8, token);
        errdefer {
            std.crypto.secureZero(u8, owned_token);
            a.free(owned_token);
        }
        const client = if (expected_client) |binding| try a.dupe(u8, binding) else null;
        errdefer if (client) |owned| a.free(owned);
        const slots = try a.alloc(Slot, plan.active_calls);
        errdefer a.free(slots);
        const permits = try a.alloc(?wire.control.Permit, plan.active_calls);
        errdefer a.free(permits);
        @memset(permits, null);
        const receive = try a.alloc(u8, plan.frame_bytes);
        errdefer a.free(receive);
        const tx = try a.alloc(u8, try std.math.add(usize, plan.frame_bytes, wire.frame.header_bytes));
        errdefer a.free(tx);
        self.* = .{ .environment = lease, .reactor = driver, .workers = workers, .plan = plan, .token = owned_token, .expected_domain = expected_domain, .expected_client = client, .slots = slots, .permits = permits, .assembler = .{ .payload = receive }, .tx = tx, .hello = .{ .optional_features = wire.negotiation.Features.admin_obs | wire.negotiation.Features.iam | wire.negotiation.Features.collections | wire.negotiation.Features.lifecycle | wire.negotiation.Features.backup | wire.negotiation.Features.search_inspect | wire.negotiation.Features.entity_get | wire.negotiation.Features.owner | wire.negotiation.Features.layout | wire.negotiation.Features.membership | wire.negotiation.Features.schema | wire.negotiation.Features.observation | wire.negotiation.Features.search | wire.negotiation.Features.mutation | wire.negotiation.Features.lookup | wire.negotiation.Features.routes | wire.negotiation.Features.ingestion, .required_features = 0, .expected_domain = expected_domain, .frame_bytes = @intCast(plan.frame_bytes), .receive_bytes = plan.frame_bytes, .active_calls = @intCast(plan.active_calls) } };
        for (slots) |*slot| slot.* = .{ .session = self };
        errdefer for (slots) |*slot| slot.credit.release();
        for (slots) |*slot| {
            slot.node = .{ .context = slot, .run = Slot.work };
            slot.timer = .{ .context = slot, .handle = Slot.expired };
            try workers.reserve(&slot.credit, .progress);
        }
        self.command = .{ .context = self, .run = commanded };
        try driver.reserve(&self.command);
        errdefer driver.release(&self.command);
        self.handshake_timer = .{ .context = self, .handle = handshakeExpired };
        try environment.io.randomSecure(&self.generation);
        self.channel = try channels.Channel.create(environment, driver, fd, context, server_name, connecting, .{ .receive_turn_bytes = plan.frame_bytes, .queued_send_bytes = tx.len, .handshake_ns = plan.handshake_ns }, .{ .context = self, .opened = opened, .received = received, .writable = writable, .closed = ended });
        return self;
    }
    fn allocator(self: *Session) std.mem.Allocator {
        return self.environment.?.allocator();
    }
    fn io(self: *Session) std.Io {
        return self.environment.?.io();
    }
    pub fn start(self: *Session) void {
        self.channel.start();
    }
    fn postLocked(self: *Session) void {
        if (self.command_pending) return;
        self.command_pending = true;
        var handle: ?*reactors.Command = &self.command;
        self.reactor.post(&handle) catch @panic("reserved SDK command");
    }
    /// No asynchronous borrow on error. Input and all result/drain descriptors
    /// are admitted before one Request reference transfers to this call.
    pub fn submit(self: *Session, handle: *?*requests.Request, options: Options, observer: Observer) !Ticket {
        return self.capture(handle, options, observer, false);
    }
    /// The logical Call retains its input accounting through this stream's closed.
    pub fn submitAccounted(self: *Session, handle: *?*requests.Request, options: Options, observer: Observer) !Ticket {
        return self.capture(handle, options, observer, true);
    }
    fn capture(self: *Session, handle: *?*requests.Request, options: Options, observer: Observer, accounted: bool) !Ticket {
        const request = handle.* orelse return error.MissingRequest;
        if (options.deadline_ns == 0 or options.response_bytes == 0) return error.InvalidCallLimits;
        self.lock.lockUncancelable(self.io());
        defer self.lock.unlock(self.io());
        if (!self.accepting) return error.SessionClosing;
        const slot = free: {
            for (self.slots) |*candidate| if (candidate.phase.load(.acquire) == .free) break :free candidate;
            return error.ActiveCallLimit;
        };
        const ticket = try std.math.add(u64, self.sequence, 1);
        const due = try std.math.add(i96, self.reactor.now(), options.deadline_ns);
        var hold: ?budget.Budget.Hold = if (!accounted and request.allocationEnvironment() != self.environment.?.environment) try budget.Budget.Hold.acquire(self.environment.?.environment, try request.heapBytes()) else null;
        errdefer budget.Budget.Hold.release(&hold);
        slot.ticket = ticket;
        slot.method = request.descriptor().method;
        slot.request = request;
        slot.input_hold = hold;
        slot.observer = observer;
        slot.options = options;
        slot.due = due;
        slot.ready_since = null;
        slot.permit_since = null;
        slot.explicit_open = false;
        slot.stream = null;
        slot.input_at = 0;
        slot.output = if (request.descriptor().method.hasResultBody()) .{ .memory = &.{}, .used = 0 } else null;
        slot.terminal = &.{};
        slot.terminal_at = 0;
        slot.failure = null;
        slot.cancel_requested.store(false, .release);
        slot.completion_started = false;
        slot.completion_done = false;
        slot.close_inline = false;
        slot.worker_pending = false;
        slot.worker_finished = false;
        slot.phase.store(.queued, .release);
        self.sequence = ticket;
        handle.* = null;
        self.postLocked();
        return .{ .generation = self.generation, .ordinal = ticket };
    }
    pub fn cancel(self: *Session, ticket: Ticket) void {
        if (!std.mem.eql(u8, &ticket.generation, &self.generation)) return;
        self.lock.lockUncancelable(self.io());
        defer self.lock.unlock(self.io());
        for (self.slots) |*slot| if (slot.phase.load(.acquire) != .free and slot.ticket == ticket.ordinal and !slot.completion_started) {
            slot.cancel_requested.store(true, .release);
            self.postLocked();
            return;
        };
    }
    pub fn close(self: *Session) void {
        self.lock.lockUncancelable(self.io());
        defer self.lock.unlock(self.io());
        if (self.close_requested or self.command_drained) return;
        self.accepting = false;
        self.close_requested = true;
        self.postLocked();
    }
    /// Must be called outside this Session's worker callbacks and driver.
    pub fn join(self: *Session) !void {
        if (self.workers.isCurrent() or self.reactor.id.load(.acquire) == std.Thread.getCurrentId()) return error.SelfJoin;
        self.drained.waitUncancelable(self.io());
        self.lock.lockUncancelable(self.io());
        self.joined = true;
        self.lock.unlock(self.io());
    }
    /// Pool owner uses this after a drain notification; it never blocks a worker.
    pub fn joinIfDrained(self: *Session) bool {
        self.lock.lockUncancelable(self.io());
        defer self.lock.unlock(self.io());
        if (!self.command_drained) return false;
        self.joined = true;
        return true;
    }
    pub fn isClosed(self: *Session) bool {
        self.lock.lockUncancelable(self.io());
        defer self.lock.unlock(self.io());
        return self.channel_closed;
    }
    pub fn isAccepting(self: *Session) bool {
        self.lock.lockUncancelable(self.io());
        defer self.lock.unlock(self.io());
        return self.accepting and !self.close_requested and !self.channel_closed;
    }
    fn commanded(pointer: *anyopaque, _: *reactors.Reactor) void {
        const self: *Session = @ptrCast(@alignCast(pointer));
        self.lock.lockUncancelable(self.io());
        self.command_pending = false;
        const close_requested = self.close_requested;
        self.lock.unlock(self.io());
        if (close_requested) self.channel.close(error.SessionClosing);
        self.advance() catch |err| self.channel.close(err);
        self.maybeDrained();
    }
    fn advance(self: *Session) !void {
        for (self.slots) |*slot| {
            self.lock.lockUncancelable(self.io());
            if (slot.worker_finished) {
                slot.worker_finished = false;
                slot.worker_pending = false;
                slot.completion_done = true;
            }
            const phase = slot.phase.load(.acquire);
            const cancelled = slot.cancel_requested.load(.acquire);
            self.lock.unlock(self.io());
            // Reclaim already owns a closing slot. It publishes free before
            // closed(), so dispatching it again can close a reused call twice.
            if (phase == .free or phase == .closing) continue;
            if (slot.timer.index == null and !slot.completion_started) try self.reactor.arm(&slot.timer, slot.due);
            if (!slot.completion_started and (cancelled or self.channel_closed)) {
                slot.failure = slot.transportFailure(if (self.channel_closed) self.connection_failure orelse error.ConnectionClosed else error.Cancelled);
                self.complete(slot);
                continue;
            }
            if (slot.completion_done and !slot.worker_pending and (self.channel_closed or slot.stream == null or slot.stream.?.wireClosed())) {
                self.reactor.cancel(&slot.timer);
                slot.phase.store(.closing, .release);
                self.dispatch(slot);
            }
        }
        try self.pump();
    }
    fn dispatch(self: *Session, slot: *Slot) void {
        slot.worker_pending = true;
        var node: ?*run.Node = &slot.node;
        self.workers.submitReserved(&slot.credit, &node) catch @panic("reserved SDK callback");
    }
    fn complete(self: *Session, slot: *Slot) void {
        if (slot.completion_started) return;
        const already_closed = self.channel_closed or slot.stream == null or slot.stream.?.wireClosed();
        self.lock.lockUncancelable(self.io());
        slot.completion_started = true;
        slot.close_inline = already_closed;
        // Transition to `.closing` before dispatching inline close so reactor
        // `advance()`/`pump()` never inspect this slot while the worker frees it.
        if (already_closed) slot.phase.store(.closing, .release);
        self.lock.unlock(self.io());
        self.reactor.cancel(&slot.timer);
        if (!already_closed) self.reactor.arm(&slot.timer, self.reactor.now() + self.plan.drain_ns) catch |err| self.channel.close(err);
        self.dispatch(slot);
    }
    fn opened(pointer: *anyopaque) void {
        const self: *Session = @ptrCast(@alignCast(pointer));
        self.phase = .hello;
        self.reactor.arm(&self.handshake_timer, self.reactor.now() + self.plan.handshake_ns) catch |err| {
            self.channel.close(err);
            return;
        };
        self.pump() catch |err| self.channel.close(err);
    }
    fn handshakeExpired(pointer: *anyopaque, _: *reactors.Reactor, event: reactors.TimerEvent) void {
        const self: *Session = @ptrCast(@alignCast(pointer));
        if (event == .fired) self.channel.close(error.AuthenticationDeadlineExceeded);
    }
    fn received(pointer: *anyopaque, input: []const u8) !void {
        const self: *Session = @ptrCast(@alignCast(pointer));
        try self.assembler.feed(input, .{ .context = self, .admit = admit, .delivered = delivered });
        try self.advance();
    }
    fn find(self: *Session, id: u64) !*Slot {
        for (self.slots) |*slot| if (slot.phase.load(.acquire) == .active and slot.ticket == id) return slot;
        return error.UnknownStream;
    }
    fn admit(pointer: *anyopaque, h: wire.frame.Header) !void {
        const self: *Session = @ptrCast(@alignCast(pointer));
        if (h.stream == 0) {
            if (self.control_receive_sequence != h.sequence) return error.InvalidSequence;
            self.control_receive_sequence += 1;
            return;
        }
        if (self.phase != .ready) return error.NotAuthenticated;
        const slot = try self.find(h.stream);
        if (h.kind == .result and !slot.method.hasResultBody()) return error.UnexpectedBody;
        const stream = if (slot.stream) |*stream| stream else return error.UnknownStream;
        try stream.accept(.server, h);
        if (h.kind == .result) {
            if (h.payload_bytes > self.result_connection_credit) return error.CreditExceeded;
            self.result_connection_credit -= h.payload_bytes;
        }
        if (h.kind == .result and !slot.completion_started) if (h.payload_bytes > slot.options.response_bytes - slot.output.?.used) return error.CreditExceeded;
    }
    fn delivered(pointer: *anyopaque, h: wire.frame.Header, input: []const u8) !void {
        const self: *Session = @ptrCast(@alignCast(pointer));
        _ = self.received_frames.fetchAdd(1, .monotonic);
        if (h.stream == 0) {
            switch (h.kind) {
                .welcome => {
                    if (self.phase != .welcome) return error.InvalidHandshake;
                    const welcome = try wire.negotiation.Welcome.read(input);
                    try welcome.accept(self.hello);
                    self.welcome = welcome;
                    self.input_connection_credit = welcome.receive_bytes;
                    self.result_connection_credit = self.hello.receive_bytes;
                    self.domain = welcome.domain;
                    self.domain_ready.store(true, .release);
                    self.phase = .authenticate;
                },
                .authenticated => {
                    if (self.phase != .authenticated) return error.InvalidHandshake;
                    const binding = try wire.control.Authenticated.read(input);
                    if (self.expected_client) |client| if (!std.mem.eql(u8, client, binding.client)) return error.PrincipalChanged;
                    self.principal = try self.allocator().dupe(u8, binding.client);
                    self.authenticated.store(true, .release);
                    self.phase = .ready;
                    self.reactor.cancel(&self.handshake_timer);
                    self.connected.set(self.io());
                    if (self.events) |events| events.changed(events.context);
                },
                .credit => {
                    if (self.phase != .ready) return error.NotAuthenticated;
                    const credit = try wire.control.Credit.read(input);
                    if (credit.direction != .input) return error.InvalidDirection;
                    if (credit.permit) |permit| {
                        if (self.last_permit) |last| if (permit.ordinal <= last.ordinal) return error.PermitReused;
                        const location = free: {
                            for (self.permits) |*entry| if (entry.* == null) break :free entry;
                            return error.PermitLimit;
                        };
                        location.* = permit;
                        self.last_permit = permit;
                    }
                    if (credit.amount != 0) {
                        if (credit.stream == 0) {
                            if (credit.amount > self.welcome.?.receive_bytes - self.input_connection_credit) return error.CreditExceeded;
                            self.input_connection_credit += credit.amount;
                        } else {
                            const slot = try self.find(credit.stream);
                            try slot.stream.?.grantInput(credit.amount);
                        }
                    }
                },
                .drain => {
                    const drain = try wire.control.Drain.read(input);
                    if (!self.authenticated.load(.acquire)) {
                        switch (drain.code) {
                            .unauthorized => return error.Unauthorized,
                            .wrong_domain => return error.WrongDomain,
                            else => {},
                        }
                    }
                    self.lock.lockUncancelable(self.io());
                    self.accepting = false;
                    self.lock.unlock(self.io());
                    // Existing calls keep their own completion/drain bounds; notify
                    // the pool owner so new calls fail over away from this peer.
                    if (self.events) |events| events.changed(events.context);
                },
                else => return error.InvalidDirection,
            }
            return;
        }
        const slot = try self.find(h.stream);
        switch (h.kind) {
            .ready => {
                try slot.stream.?.grantInput((try wire.control.Ready.read(input)).input_bytes);
                if (slot.ready_since) |since| {
                    _ = self.ready_wait_ns.fetchAdd(@intCast(@max(0, self.reactor.now() - since)), .monotonic);
                    slot.ready_since = null;
                }
            },
            .result => {
                if (!slot.completion_started) {
                    const body = &slot.output.?;
                    const need = body.used + input.len;
                    if (need > body.memory.len) {
                        const next_cap = if (body.memory.len == 0)
                            need
                        else
                            @min(slot.options.response_bytes, @max(need, body.memory.len *| 2));
                        const grown = if (body.memory.len == 0)
                            self.allocator().alloc(u8, next_cap)
                        else if (slot.method == .iam_create_api_key) blk: {
                            const next_buf = self.allocator().alloc(u8, next_cap) catch |err| break :blk err;
                            @memcpy(next_buf[0..body.used], body.memory[0..body.used]);
                            std.crypto.secureZero(u8, body.memory[0..body.used]);
                            self.allocator().free(body.memory);
                            break :blk next_buf;
                        } else self.allocator().realloc(body.memory, next_cap);
                        if (grown) |buf| {
                            body.memory = buf;
                        } else |err| {
                            slot.failure = slot.transportFailure(err);
                            self.complete(slot);
                            self.result_credit_pending += input.len;
                            return;
                        }
                    }
                    @memcpy(body.memory[body.used..][0..input.len], input);
                    body.used += input.len;
                }
                // Reuse frame staging after transfer into the reserved call
                // window, or after discarding a late response fragment.
                self.result_credit_pending += input.len;
            },
            .end => if (!slot.completion_started) {
                if (input.len != 0) {
                    const tbuf = self.allocator().alloc(u8, input.len) catch |err| {
                        slot.failure = slot.transportFailure(err);
                        self.complete(slot);
                        return;
                    };
                    @memcpy(tbuf, input);
                    slot.terminal = tbuf;
                }
                slot.terminal_at = input.len;
                self.complete(slot);
            },
            else => return error.InvalidDirection,
        }
    }
    fn emit(self: *Session, kind: wire.frame.Kind, slot: ?*Slot, payload_bytes: usize) !void {
        if (payload_bytes > self.plan.frame_bytes or (self.welcome != null and payload_bytes > self.welcome.?.frame_bytes)) return error.FrameTooLarge;
        const n = std.math.cast(u32, payload_bytes) orelse return error.FrameTooLarge;
        const header: wire.frame.Header = if (slot) |call| try call.stream.?.next(.client, kind, n) else .{ .kind = kind, .stream = 0, .sequence = std.math.cast(u32, self.control_send_sequence) orelse return error.SequenceExhausted, .payload_bytes = n };
        if (slot) |call| try call.stream.?.accept(.client, header) else self.control_send_sequence += 1;
        @memcpy(self.tx[0..wire.frame.header_bytes], &try header.encode());
        self.transfer = .{ .bytes = self.tx[0 .. wire.frame.header_bytes + payload_bytes], .context = self, .finished = written };
        var handle: ?*channels.Transfer = &self.transfer;
        try self.channel.send(&handle);
        self.tx_busy = true;
        self.tx_frames = 1;
    }
    fn pump(self: *Session) !void {
        if (self.tx_busy or self.channel_closed or self.phase == .failed) return;
        var w = wire.bytes.Writer{ .bytes = self.tx[wire.frame.header_bytes..] };
        switch (self.phase) {
            .hello => {
                try self.hello.write(&w);
                try self.emit(.hello, null, w.offset);
                self.phase = .welcome;
                return;
            },
            .authenticate => {
                try (wire.control.Authenticate{ .token = self.token }).write(&w);
                try self.emit(.authenticate, null, w.offset);
                self.phase = .authenticated;
                return;
            },
            .ready => {},
            else => return,
        }
        if (self.result_credit_pending != 0) {
            const amount = self.result_credit_pending;
            try (wire.control.Credit{ .direction = .result, .stream = 0, .amount = amount }).write(&w);
            try self.emit(.credit, null, w.offset);
            self.result_credit_pending = 0;
            self.result_connection_credit += amount;
            return;
        }
        // Termination wins at the next frame boundary, never ahead of a partly
        // written TLS record. A large body gets only one frame per round.
        for (self.slots) |*slot| if (slot.phase.load(.acquire) == .active) {
            const stream = &slot.stream.?;
            if (slot.completion_started and !stream.wireClosed()) {
                if (!stream.cancelled and !stream.ended) {
                    try (wire.control.Cancel{ .code = if (slot.failure != null and slot.failure.?.cause == error.DeadlineExceeded) .deadline_exceeded else .cancelled }).write(&w);
                    try self.emit(.cancel, slot, w.offset);
                    return;
                }
                if (!stream.input_finished and !stream.input_closed) {
                    try self.emit(.input_closed, slot, 0);
                    return;
                }
            }
        };
        var next_open: ?*Slot = null;
        var active: usize = 0;
        var explicit_active: bool = false;
        self.lock.lockUncancelable(self.io());
        for (self.slots) |*slot| {
            if (slot.phase.load(.acquire) == .active) {
                active += 1;
                if (slot.explicit_open) explicit_active = true;
            }
            if (slot.phase.load(.acquire) == .queued and !slot.completion_started and (next_open == null or slot.ticket < next_open.?.ticket)) next_open = slot;
        }
        self.lock.unlock(self.io());
        if (next_open != null and active < self.welcome.?.active_calls) try_open: {
            const slot = next_open.?;
            const request = slot.request.?;
            const method = request.descriptor().method;
            const feature: u64 = switch (method) {
                .mutate => wire.negotiation.Features.mutation,
                .lookup_request => wire.negotiation.Features.lookup,
                .next_page, .close_page => wire.negotiation.Features.pages,
                .search => wire.negotiation.Features.basic_search,
                .get_entity => wire.negotiation.Features.entity_get,
                .get_routes => wire.negotiation.Features.routes,
                .begin_schema, .get_schema, .cancel_schema => wire.negotiation.Features.schema,
                .begin_owner, .get_owner => wire.negotiation.Features.owner,
                .begin_layout, .get_layout, .cancel_layout => wire.negotiation.Features.layout,
                .begin_membership, .get_membership => wire.negotiation.Features.membership,
                .begin_ingest, .append_ingest, .seal_ingest, .get_ingest, .cancel_ingest => wire.negotiation.Features.ingestion,
                .begin_backup, .get_backup, .verify_backup, .begin_restore, .get_restore => wire.negotiation.Features.backup,
                .begin_delete_by_query, .begin_update_by_query, .get_by_query, .cancel_by_query, .rotate_encryption_key => wire.negotiation.Features.lifecycle,
                .create_collection, .list_collections, .get_collection, .update_collection_schema, .drop_collection, .analyze_text => wire.negotiation.Features.collections,
                .iam_authenticate, .iam_whoami, .iam_list_roles, .iam_put_role, .iam_delete_role, .iam_list_users, .iam_put_user, .iam_delete_user, .iam_list_api_keys, .iam_create_api_key, .iam_revoke_api_key => wire.negotiation.Features.iam,
                .admin_cluster_overview, .admin_list_jobs, .admin_list_backups, .admin_read_logs => wire.negotiation.Features.admin_obs,
            };
            const required_features = feature |
                request.descriptor().required_features |
                (if (slot.options.act_as != null) wire.negotiation.Features.iam else @as(u64, 0));
            if (self.welcome.?.features & required_features != required_features) {
                slot.failure = slot.transportFailure(error.UnsupportedCapability);
                self.complete(slot);
                self.lock.lockUncancelable(self.io());
                self.postLocked();
                self.lock.unlock(self.io());
                return;
            }
            const now = self.reactor.now();
            if (now >= slot.due) {
                slot.failure = slot.transportFailure(error.DeadlineExceeded);
                self.complete(slot);
                self.lock.lockUncancelable(self.io());
                self.postLocked();
                self.lock.unlock(self.io());
                return;
            }
            var permit: ?wire.control.Permit = null;
            var permit_location: ?*?wire.control.Permit = null;
            for (self.permits) |*entry| if (entry.*) |p| if (p.input_bytes >= request.bytes().len and p.response_bytes > 0) {
                permit = p;
                permit_location = entry;
                break;
            };
            // Once prepaid admission is established, normal capacity waits
            // for its real return event. Explicit Open has a single bounded
            // server-side reservation slot, so never pipeline a second explicit
            // Open while one is already in flight (e.g., initial `get_routes`
            // racing the first user call before initial Permits arrive).
            if (permit == null) {
                if (explicit_active) {
                    if (slot.permit_since == null) slot.permit_since = now;
                    break :try_open;
                }
                if (self.last_permit) |last| {
                    if (last.input_bytes >= request.bytes().len and last.response_bytes > 0) {
                        if (slot.permit_since == null) slot.permit_since = now;
                        break :try_open;
                    }
                }
            }
            const eff_response_bytes = if (permit) |p| @min(slot.options.response_bytes, p.response_bytes) else slot.options.response_bytes;
            var permit_bytes: [wire.control.Permit.encoded_bytes]u8 = undefined;
            if (permit) |p| {
                var p_writer = wire.bytes.Writer{ .bytes = &permit_bytes };
                try p.write(&p_writer);
            }
            const input = request.bytes();
            var measured = wire.bytes.Writer{};
            const envelope = wire.negotiation.Open{ .observation = if (self.welcome.?.features & wire.negotiation.Features.observation != 0) slot.options.observation else null, .method = method, .deadline_ns = @intCast(slot.due - now), .identity = request.descriptor().identity, .input_bytes = input.len, .response_bytes = eff_response_bytes, .permit = if (permit != null) &permit_bytes else null, .act_as = if (slot.options.act_as) |*aa| aa.slice() else null };
            try envelope.write(&measured);
            if (measured.offset > @min(self.plan.frame_bytes, self.welcome.?.frame_bytes)) {
                slot.failure = slot.transportFailure(error.InputTooLarge);
                self.complete(slot);
                self.lock.lockUncancelable(self.io());
                self.postLocked();
                self.lock.unlock(self.io());
                return;
            }
            slot.stream = try wire.stream.Stream.init(slot.ticket, input.len, eff_response_bytes, if (permit) |p| p.input_bytes else null);
            slot.explicit_open = (permit == null);
            slot.phase.store(.active, .release);
            const frame_cap = @min(self.plan.frame_bytes, self.welcome.?.frame_bytes);
            const open_frame_len = wire.frame.header_bytes + measured.offset;
            const input_frame_len = if (input.len > 0) wire.frame.header_bytes + input.len else 0;
            const fin_frame_len = wire.frame.header_bytes;
            const can_coalesce = permit != null and
                input.len <= slot.stream.?.input_credit and
                input.len <= self.input_connection_credit and
                input.len <= frame_cap and
                open_frame_len + input_frame_len + fin_frame_len <= self.tx.len;
            if (can_coalesce) {
                // Coalesce `.open` + `.input` + `.finish_input` into 1 TLS write.
                try envelope.write(&w);
                const h_open = try slot.stream.?.next(.client, .open, @intCast(w.offset));
                try slot.stream.?.accept(.client, h_open);
                @memcpy(self.tx[0..wire.frame.header_bytes], &try h_open.encode());
                var off: usize = wire.frame.header_bytes + w.offset;
                var frames: usize = 1;
                if (input.len > 0) {
                    const h_in = try slot.stream.?.next(.client, .input, @intCast(input.len));
                    try slot.stream.?.accept(.client, h_in);
                    @memcpy(self.tx[off..][0..wire.frame.header_bytes], &try h_in.encode());
                    off += wire.frame.header_bytes;
                    @memcpy(self.tx[off..][0..input.len], input);
                    off += input.len;
                    slot.input_at = input.len;
                    self.input_connection_credit -= input.len;
                    frames += 1;
                }
                const h_fin = try slot.stream.?.next(.client, .finish_input, 0);
                try slot.stream.?.accept(.client, h_fin);
                @memcpy(self.tx[off..][0..wire.frame.header_bytes], &try h_fin.encode());
                off += wire.frame.header_bytes;
                frames += 1;
                self.transfer = .{ .bytes = self.tx[0..off], .context = self, .finished = written };
                var handle: ?*channels.Transfer = &self.transfer;
                try self.channel.send(&handle);
                self.tx_busy = true;
                self.tx_frames = frames;
            } else {
                try envelope.write(&w);
                try self.emit(.open, slot, w.offset);
            }
            if (slot.permit_since) |since| {
                _ = self.permit_wait_ns.fetchAdd(@intCast(@max(0, now - since)), .monotonic);
                slot.permit_since = null;
            }
            if (permit != null) {
                _ = self.prepaid_calls.fetchAdd(1, .monotonic);
            } else {
                _ = self.explicit_calls.fetchAdd(1, .monotonic);
                slot.ready_since = now;
            }
            if (permit_location) |location| location.* = null;
            return;
        }
        for (0..self.slots.len) |offset| {
            const i = (self.cursor + offset) % self.slots.len;
            const slot = &self.slots[i];
            if (slot.phase.load(.acquire) != .active or slot.completion_started) continue;
            const stream = &slot.stream.?;
            if (!stream.ready or stream.input_finished) continue;
            const input = slot.request.?.bytes();
            if (slot.input_at == input.len) {
                try self.emit(.finish_input, slot, 0);
            } else {
                const n = @min(input.len - slot.input_at, stream.input_credit, self.input_connection_credit, self.welcome.?.frame_bytes, self.plan.frame_bytes);
                if (n == 0) continue;
                try w.put(input[slot.input_at..][0..n]);
                try self.emit(.input, slot, n);
                slot.input_at += n;
                self.input_connection_credit -= n;
            }
            self.cursor = (i + 1) % self.slots.len;
            return;
        }
    }
    fn written(pointer: *anyopaque, failure: ?anyerror) void {
        const self: *Session = @ptrCast(@alignCast(pointer));
        self.tx_busy = false;
        if (failure != null) return;
        _ = self.sent_frames.fetchAdd(self.tx_frames, .monotonic);
        self.advance() catch |err| self.channel.close(err);
    }
    fn writable(_: *anyopaque) void {}
    fn ended(pointer: *anyopaque, failure: ?anyerror) void {
        const self: *Session = @ptrCast(@alignCast(pointer));
        self.reactor.cancel(&self.handshake_timer);
        self.phase = .failed;
        self.lock.lockUncancelable(self.io());
        self.connection_failure = failure;
        self.channel_closed = true;
        self.close_requested = true;
        self.accepting = false;
        self.postLocked();
        self.lock.unlock(self.io());
        self.connected.set(self.io());
        if (self.events) |events| events.changed(events.context);
    }
    fn maybeDrained(self: *Session) void {
        if (!self.channel_closed) return;
        self.lock.lockUncancelable(self.io());
        if (self.command_pending or self.callbacks_running != 0 or self.command_drained) {
            self.lock.unlock(self.io());
            return;
        }
        for (self.slots) |slot| if (slot.phase.load(.acquire) != .free) {
            self.lock.unlock(self.io());
            return;
        };
        self.command_drained = true;
        self.drained.set(self.io());
        const events = self.events;
        self.lock.unlock(self.io());
        if (events) |event| event.changed(event.context);
    }
    pub fn destroy(self: *Session) !void {
        if (!self.joined) return error.SessionInUse;
        try self.channel.destroy();
        self.reactor.release(&self.command);
        const a = self.allocator();
        for (self.slots) |*slot| slot.credit.release();
        a.free(self.slots);
        a.free(self.permits);
        std.crypto.secureZero(u8, self.assembler.payload);
        a.free(self.assembler.payload);
        std.crypto.secureZero(u8, self.tx);
        a.free(self.tx);
        std.crypto.secureZero(u8, self.token);
        a.free(self.token);
        if (self.expected_client) |client| a.free(client);
        if (self.principal) |client| a.free(client);
        var lease = self.environment;
        a.destroy(self);
        envs.Lease.release(&lease);
    }
};

test "ZS-382 Session.find matches only active slots and rejects credit frames targeting queued or closing slots" {
    var slots = [_]Slot{
        .{ .session = undefined, .phase = .init(.queued), .ticket = 1, .stream = null },
        .{ .session = undefined, .phase = .init(.closing), .ticket = 2, .stream = null },
        .{ .session = undefined, .phase = .init(.active), .ticket = 3, .stream = try wire.stream.Stream.init(3, 64, 64, null) },
    };
    var sess: Session = undefined;
    sess.phase = .ready;
    sess.slots = &slots;
    sess.received_frames = .init(0);
    sess.last_permit = null;
    sess.permits = &.{};

    try std.testing.expectError(error.UnknownStream, sess.find(1));
    try std.testing.expectError(error.UnknownStream, sess.find(2));
    const active = try sess.find(3);
    try std.testing.expectEqual(@as(u64, 3), active.ticket);

    // Control credit frame targeting a `.queued` slot (where `stream == null`) must fail
    // cleanly with `error.UnknownStream` instead of null-unwrapping `slot.stream.?`.
    var credit_buf: [64]u8 = undefined;
    var w = wire.bytes.Writer{ .bytes = &credit_buf };
    try (wire.control.Credit{ .direction = .input, .stream = 1, .amount = 16, .permit = null }).write(&w);
    const hdr = wire.frame.Header{ .kind = .credit, .stream = 0, .sequence = 0, .payload_bytes = @intCast(w.offset) };
    try std.testing.expectError(error.UnknownStream, Session.delivered(&sess, hdr, credit_buf[0..w.offset]));

    // Likewise for a `.closing` slot.
    w.offset = 0;
    try (wire.control.Credit{ .direction = .input, .stream = 2, .amount = 16, .permit = null }).write(&w);
    try std.testing.expectError(error.UnknownStream, Session.delivered(&sess, hdr, credit_buf[0..w.offset]));
}
