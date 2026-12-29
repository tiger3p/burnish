//! Native TLS listener lifecycle. Accept/setup, authenticated sessions and
//! final destruction have separate bounded credits; no readiness turn waits.
const std = @import("std");
const envs = @import("../../runtime/environment.zig");
const run = @import("../../runtime/executor.zig");
const reactors = @import("../../runtime/reactor.zig");
const sockets = @import("../../net/socket.zig");
const tls = @import("../../net/tls.zig");
const native = @import("native_session.zig");
const configuration = @import("configuration.zig");
const audit_log = @import("audit_log.zig");
const wire = @import("../../protocol/client/root.zig");
pub const Plan = struct {
    listen: std.Io.net.IpAddress,
    connections: usize,
    /// Process-wide network call reservation, partitioned across the maximum
    /// admitted connections. Source/query Work have their own admission.
    call_budget: usize,
    frame_bytes: usize,
    input_bytes: usize,
    response_bytes: usize,
    handshake_ns: u64,
    drain_ns: u64,
    certificate: [:0]const u8,
    private_key: [:0]const u8,
    certificate_bytes: usize,
    pub fn session(self: Plan) !native.Plan {
        if (self.connections == 0 or self.call_budget < self.connections or self.certificate.len == 0 or self.private_key.len == 0 or self.certificate_bytes == 0) return error.InvalidIngressPlan;
        return .{ .active_calls = self.call_budget / self.connections, .frame_bytes = self.frame_bytes, .input_bytes = self.input_bytes, .response_bytes = self.response_bytes, .handshake_ns = self.handshake_ns, .drain_ns = self.drain_ns };
    }
};
pub const Observer = struct { context: *anyopaque, closed: *const fn (*anyopaque) void };
const Connection = struct {
    server: *Server,
    phase: enum { free, constructing, ready, active, reclaiming, reclaimed } = .free,
    fd: ?std.posix.fd_t = null,
    session: ?*native.Session = null,
    failure: ?anyerror = null,
    worker: run.Node = undefined,
    setup_credit: run.Credit = .{},
    reclaim_credit: run.Credit = .{},
    command: reactors.Command = undefined,
    pending: bool = false,
    physical: bool = false,
    fn work(pointer: *anyopaque) void {
        const self: *Connection = @ptrCast(@alignCast(pointer));
        const s = self.server;
        if (self.phase == .reclaiming) {
            self.session.?.destroy() catch @panic("native session final borrow");
            self.session = null;
            s.lock.lockUncancelable(s.io());
            self.phase = .reclaimed;
            self.postLocked();
            s.lock.unlock(s.io());
            return;
        }
        s.lock.lockUncancelable(s.io());
        const handler = s.direct_handler orelse @panic("ingress handler not set");
        const identity = s.identity;
        const retained_tls = s.tls.retain();
        s.lock.unlock(s.io());
        var result: ?*native.Session = null;
        var failure: ?anyerror = null;
        if (retained_tls) |tls_ctx| {
            var owned_tls = tls_ctx;
            defer owned_tls.deinit();
            const child = native.Session.create(s.environment.?.environment, s.reactor, s.state, s.cpu, s.reclaim, s.configuration, self.fd.?, owned_tls, identity, s.session_plan, handler, .{ .context = self, .network_released = networkReleased, .drained = drained });
            if (child) |session| result = session else |err| {
                _ = std.c.close(self.fd.?);
                failure = err;
            }
        } else |err| {
            _ = std.c.close(self.fd.?);
            failure = err;
        }
        s.lock.lockUncancelable(s.io());
        self.fd = null;
        self.session = result;
        self.failure = failure;
        self.phase = .ready;
        self.postLocked();
        s.lock.unlock(s.io());
    }
    fn postLocked(self: *Connection) void {
        if (self.pending) return;
        self.pending = true;
        var command: ?*reactors.Command = &self.command;
        self.server.reactor.post(&command) catch @panic("native listener connection completion");
    }
    fn drained(pointer: *anyopaque) void {
        const self: *Connection = @ptrCast(@alignCast(pointer));
        self.server.lock.lockUncancelable(self.server.io());
        self.phase = .reclaiming;
        self.server.lock.unlock(self.server.io());
        var worker: ?*run.Node = &self.worker;
        self.server.reclaim.submitReserved(&self.reclaim_credit, &worker) catch @panic("native session teardown reservation");
    }
    fn networkReleased(pointer: *anyopaque) void {
        const self: *Connection = @ptrCast(@alignCast(pointer));
        const s = self.server;
        s.lock.lockUncancelable(s.io());
        std.debug.assert(self.physical);
        self.physical = false;
        s.physical_active -= 1;
        s.lock.unlock(s.io());
        s.refresh() catch s.stop();
    }
    fn commandDone(pointer: *anyopaque, _: *reactors.Reactor) void {
        const self: *Connection = @ptrCast(@alignCast(pointer));
        const s = self.server;
        s.lock.lockUncancelable(s.io());
        self.pending = false;
        if (self.phase == .ready and self.session != null) {
            self.phase = .active;
            const session = self.session.?;
            const stopping = s.stopping or s.draining;
            s.lock.unlock(s.io());
            if (stopping) session.close() else session.start();
        } else {
            if (self.phase == .ready or self.phase == .reclaimed) {
                if (self.physical) {
                    self.physical = false;
                    s.physical_active -= 1;
                }
                self.phase = .free;
                s.active -= 1;
            }
            s.lock.unlock(s.io());
        }
        s.refresh() catch s.stop();
        s.notifyClosed();
    }
};
pub const Server = struct {
    environment: ?envs.Lease,
    reactor: *reactors.Reactor,
    state: *run.Executor,
    cpu: *run.Executor,
    reclaim: *run.Executor,
    configuration: *configuration.Configuration,
    session_plan: native.Plan,
    tls: tls.Context,
    identity: native.Identity,
    direct_handler: ?native.Handler = null,
    listener: std.Io.net.Server,
    address: std.Io.net.IpAddress,
    listener_open: bool = true,
    watch: reactors.Watch = undefined,
    command: reactors.Command = undefined,
    accept_retry_timer: reactors.Timer = undefined,
    accept_backoff_active: bool = false,
    connections: []Connection,
    active: usize = 0,
    physical_active: usize = 0,
    physical_limit: usize,
    lock: std.Io.Mutex = .init,
    pending: bool = false,
    started: bool = false,
    draining: bool = false,
    stopping: bool = false,
    revocation_sweep_requested: bool = false,
    closed: bool = false,
    observer: Observer,
    /// Backoff after transient OS descriptor/buffer exhaustion (`EMFILE`/`ENFILE`/
    /// `ENOBUFS`/`ENOMEM`) so the listener survives without spinning `kqueue`/`epoll` (`ZS-372`).
    const accept_backoff_ns: i96 = 50 * std.time.ns_per_ms;

    pub const Needs = struct { watches: usize, timers: usize, commands: usize, state_progress: usize, cpu_data: usize, reclaim_progress: usize };
    pub fn needs(plan: Plan) !Needs {
        const per = try native.Session.needs((try plan.session()).active_calls);
        const mul = std.math.mul;
        const add = std.math.add;
        const contexts = try add(usize, plan.connections, plan.call_budget);
        return .{ .watches = try add(usize, try mul(usize, contexts, per.watches), 1), .timers = try add(usize, try mul(usize, contexts, per.timers), 1), .commands = try add(usize, try mul(usize, contexts, try add(usize, per.commands, 1)), 1), .state_progress = try mul(usize, contexts, per.state_progress), .cpu_data = try mul(usize, contexts, try add(usize, per.auth_data, 1)), .reclaim_progress = try mul(usize, contexts, try add(usize, per.reclaim_progress, 1)) };
    }
    pub fn validatePlan(plan: Plan) !void {
        const session = try plan.session();
        if (session.active_calls > std.math.maxInt(u32) or session.frame_bytes < wire.negotiation.minimum_frame_bytes or session.frame_bytes > std.math.maxInt(u32) or session.input_bytes == 0 or session.response_bytes == 0 or session.handshake_ns == 0 or session.drain_ns == 0) return error.InvalidIngressPlan;
        _ = try needs(plan);
    }
    pub fn create(environment: *envs.Environment, reactor: *reactors.Reactor, state: *run.Executor, cpu: *run.Executor, reclaim: *run.Executor, configuration_: *configuration.Configuration, domain: [16]u8, node: u64, plan: Plan, observer: Observer) !*Server {
        try validatePlan(plan);
        var lease: ?envs.Lease = try environment.retain();
        errdefer envs.Lease.release(&lease);
        const a = lease.?.allocator();
        const self = try a.create(Server);
        errdefer a.destroy(self);
        const connections = try a.alloc(Connection, try std.math.add(usize, plan.connections, plan.call_budget));
        errdefer a.free(connections);
        var context = try tls.Context.server(plan.certificate, plan.private_key, plan.certificate_bytes);
        errdefer context.deinit();
        var listener = try plan.listen.listen(lease.?.io(), .{ .reuse_address = true });
        errdefer listener.deinit(lease.?.io());
        try sockets.nonblocking(listener.socket.handle);
        self.* = .{ .environment = lease, .reactor = reactor, .state = state, .cpu = cpu, .reclaim = reclaim, .configuration = configuration_, .session_plan = try plan.session(), .tls = context, .identity = .{ .domain = domain, .server = node, .features = 0, .route_revision = @splat(0) }, .listener = listener, .address = listener.socket.address, .connections = connections, .physical_limit = plan.connections, .observer = observer };
        self.watch = .{ .fd = listener.socket.handle, .context = self, .handle = readable };
        self.command = .{ .context = self, .run = commanded };
        self.accept_retry_timer = .{ .context = self, .handle = acceptRetryFired };
        try reactor.reserve(&self.command);
        errdefer reactor.release(&self.command);
        for (connections) |*connection| {
            connection.* = .{ .server = self };
            connection.worker = .{ .context = connection, .run = Connection.work };
            connection.command = .{ .context = connection, .run = Connection.commandDone };
        }
        errdefer self.releaseCredits();
        for (connections) |*connection| {
            try reactor.reserve(&connection.command);
            try cpu.reserve(&connection.setup_credit, .data);
            try reclaim.reserve(&connection.reclaim_credit, .progress);
        }
        return self;
    }
    fn io(self: *Server) std.Io {
        return self.environment.?.io();
    }
    pub fn setAuditLog(self: *Server, audit: *audit_log.AuditLog) void {
        self.lock.lockUncancelable(self.io());
        self.identity.audit = audit;
        self.lock.unlock(self.io());
    }
    pub fn setRouteRevision(self: *Server, revision: [32]u8) void {
        self.lock.lockUncancelable(self.io());
        self.identity.route_revision = revision;
        self.lock.unlock(self.io());
    }
    pub fn startWithHandler(self: *Server, handler: native.Handler, features: u64) void {
        self.lock.lockUncancelable(self.io());
        self.direct_handler = handler;
        self.identity.features = features;
        self.started = true;
        self.postLocked();
        self.lock.unlock(self.io());
    }
    /// Prepare and validate a replacement server `SSL_CTX` outside `self.lock`.
    pub fn prepareTls(certificate: [:0]const u8, private_key: [:0]const u8, certificate_bytes: usize) !tls.Context {
        return tls.Context.server(certificate, private_key, certificate_bytes);
    }
    /// Atomically install a prepared `SSL_CTX` for all future connections while
    /// keeping existing TLS connections alive via OpenSSL's internal refcount.
    pub fn commitTls(self: *Server, next: tls.Context) void {
        self.lock.lockUncancelable(self.io());
        var old = self.tls;
        self.tls = next;
        self.lock.unlock(self.io());
        old.deinit();
    }
    /// Trigger an immediate reactor-thread sweep across all active sessions to
    /// disconnect any client whose token was revoked in the latest credential reload.
    pub fn checkRevokedSessions(self: *Server) void {
        self.lock.lockUncancelable(self.io());
        if (!self.closed and !self.stopping) {
            self.revocation_sweep_requested = true;
            self.postLocked();
        }
        self.lock.unlock(self.io());
    }
    pub fn beginDrain(self: *Server) void {
        self.lock.lockUncancelable(self.io());
        if (!self.closed and !self.stopping and !self.draining) {
            self.draining = true;
            self.postLocked();
        }
        self.lock.unlock(self.io());
    }
    pub fn stop(self: *Server) void {
        self.lock.lockUncancelable(self.io());
        if (!self.closed) {
            self.stopping = true;
            self.postLocked();
        }
        self.lock.unlock(self.io());
    }
    fn postLocked(self: *Server) void {
        if (self.pending) return;
        self.pending = true;
        var command: ?*reactors.Command = &self.command;
        self.reactor.post(&command) catch @panic("native listener control");
    }
    fn commanded(pointer: *anyopaque, _: *reactors.Reactor) void {
        const self: *Server = @ptrCast(@alignCast(pointer));
        self.lock.lockUncancelable(self.io());
        self.pending = false;
        const stopping = self.stopping;
        const draining = self.draining;
        const sweep_rev = self.revocation_sweep_requested;
        self.revocation_sweep_requested = false;
        self.lock.unlock(self.io());
        if (stopping or draining) {
            self.reactor.cancel(&self.accept_retry_timer);
            self.lock.lockUncancelable(self.io());
            self.accept_backoff_active = false;
            self.lock.unlock(self.io());
            self.reactor.unwatch(&self.watch);
            if (self.listener_open) {
                self.listener.deinit(self.io());
                self.listener_open = false;
            }
            for (self.connections) |*connection| {
                self.lock.lockUncancelable(self.io());
                const session = if (connection.phase == .active) connection.session else null;
                self.lock.unlock(self.io());
                if (session) |child| {
                    if (stopping) child.close() else child.beginDrain();
                }
            }
        } else {
            if (sweep_rev) {
                for (self.connections) |*connection| {
                    self.lock.lockUncancelable(self.io());
                    const session = if (connection.phase == .active) connection.session else null;
                    self.lock.unlock(self.io());
                    if (session) |child| child.checkRevocation();
                }
            }
            self.refresh() catch self.stop();
        }
        self.notifyClosed();
    }
    fn refresh(self: *Server) !void {
        self.lock.lockUncancelable(self.io());
        const accepting = self.started and !self.stopping and !self.draining and !self.accept_backoff_active and self.physical_active < self.physical_limit and self.active < self.connections.len;
        self.lock.unlock(self.io());
        if (accepting) {
            self.watch.read = true;
            if (self.watch.slot == null) try self.reactor.watch(&self.watch);
        } else self.reactor.unwatch(&self.watch);
    }
    fn acceptRetryFired(pointer: *anyopaque, _: *reactors.Reactor, event: reactors.TimerEvent) void {
        const self: *Server = @ptrCast(@alignCast(pointer));
        self.lock.lockUncancelable(self.io());
        self.accept_backoff_active = false;
        self.lock.unlock(self.io());
        if (event == .cancelled) return;
        self.refresh() catch self.stop();
    }
    fn readable(pointer: *anyopaque, _: *reactors.Reactor, event: reactors.Ready) void {
        const self: *Server = @ptrCast(@alignCast(pointer));
        if (event.cancelled or event.failed) {
            self.stop();
            return;
        }
        while (true) {
            self.lock.lockUncancelable(self.io());
            const slot: ?*Connection = free: {
                if (!self.stopping and self.physical_active < self.physical_limit) for (self.connections) |*slot| if (slot.phase == .free) break :free slot;
                break :free null;
            };
            self.lock.unlock(self.io());
            const connection = slot orelse break;
            const fd = (sockets.accept(self.listener.socket.handle) catch |err| switch (err) {
                error.TransientAcceptExhausted => {
                    self.lock.lockUncancelable(self.io());
                    const should_arm = !self.stopping and !self.draining;
                    if (should_arm) self.accept_backoff_active = true;
                    self.lock.unlock(self.io());
                    self.reactor.unwatch(&self.watch);
                    if (should_arm) {
                        const due = std.Io.Clock.awake.now(self.io()).nanoseconds + accept_backoff_ns;
                        self.reactor.arm(&self.accept_retry_timer, due) catch {
                            self.lock.lockUncancelable(self.io());
                            self.accept_backoff_active = false;
                            self.lock.unlock(self.io());
                            self.stop();
                            return;
                        };
                    }
                    return;
                },
                else => {
                    self.stop();
                    return;
                },
            }) orelse break;
            self.lock.lockUncancelable(self.io());
            connection.phase = .constructing;
            connection.physical = true;
            connection.fd = fd;
            connection.failure = null;
            self.active += 1;
            self.physical_active += 1;
            self.lock.unlock(self.io());
            var worker: ?*run.Node = &connection.worker;
            self.cpu.submitReserved(&connection.setup_credit, &worker) catch {
                self.lock.lockUncancelable(self.io());
                connection.phase = .free;
                connection.physical = false;
                connection.fd = null;
                self.active -= 1;
                self.physical_active -= 1;
                self.lock.unlock(self.io());
                _ = std.c.close(fd);
                break;
            };
        }
        self.refresh() catch self.stop();
    }
    fn notifyClosed(self: *Server) void {
        self.lock.lockUncancelable(self.io());
        if ((!self.stopping and !self.draining) or self.active != 0 or self.pending or self.closed) {
            self.lock.unlock(self.io());
            return;
        }
        self.stopping = true;
        self.closed = true;
        const observer = self.observer;
        self.lock.unlock(self.io());
        observer.closed(observer.context);
    }
    fn releaseCredits(self: *Server) void {
        for (self.connections) |*connection| {
            if (connection.command.reactor != null) self.reactor.release(&connection.command);
            connection.setup_credit.release();
            connection.reclaim_credit.release();
        }
    }
    pub fn destroy(self: *Server) !void {
        if (!self.closed or self.active != 0) return error.IngressInUse;
        self.releaseCredits();
        self.reactor.release(&self.command);
        self.tls.deinit();
        const a = self.environment.?.allocator();
        a.free(self.connections);
        var lease = self.environment;
        a.destroy(self);
        envs.Lease.release(&lease);
    }
};
