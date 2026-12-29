//! One authenticated native connection. Wire state belongs to the reactor;
//! backend execution belongs to the typed Gateway and survives socket closure.
const std = @import("std");
const envs = @import("../../runtime/environment.zig");
const run = @import("../../runtime/executor.zig");
const reactors = @import("../../runtime/reactor.zig");
const channels = @import("../../net/channel.zig");
const tls = @import("../../net/tls.zig");
const wire = @import("../../protocol/client/root.zig");
const configuration = @import("configuration.zig");
const audit_log = @import("audit_log.zig");
const output = @import("output.zig");
pub const Plan = struct { active_calls: usize, frame_bytes: usize, input_bytes: usize, response_bytes: usize, handshake_ns: u64, drain_ns: u64 };
pub const Handler = struct {
    context: *anyopaque,
    /// Runs on State without the connection lock. Every start has one finished;
    /// a successful response transfers Encoded to Call.complete.
    start: *const fn (*anyopaque, *Call) void,
    cancel: *const fn (*anyopaque, *Call, anyerror) void,
};
pub const Identity = struct { domain: [16]u8, server: u64, features: u64, route_revision: [32]u8, audit: ?*audit_log.AuditLog = null };
pub const Observer = struct {
    context: *anyopaque,
    /// TLS/socket/frame storage ended; independent backend cleanup may remain.
    network_released: ?*const fn (*anyopaque) void = null,
    drained: *const fn (*anyopaque) void,
};
pub const RequestContext = struct {
    observation: ?wire.negotiation.ObservationContext = null,
    principal: configuration.Principal,
    method: wire.types.Method,
    negotiated_features: u64 = 0,
    identity: ?[]const u8 = null,
    input: []const u8 = &.{},
    deadline: i96 = 0,
    terminal_limit: usize = 0,
};
pub const ActAsOutcome = union(enum) {
    ok: configuration.Principal,
    refused: wire.types.Code,
};
/// Single canonical `act_as` admission helper shared by `Session.openCall`,
/// `Session.delivered(.finish_input)`, and in-process `ClusterNode.executeDirectCall`.
/// Always records an `access_denied` (`impersonation_forbidden`) audit entry when
/// a caller lacks `impersonate` permission.
pub fn resolveActAs(
    caller: configuration.Principal,
    iam_snap: ?*const configuration.IamSnapshot,
    act_as: []const u8,
    now_ms: u64,
    method_name: []const u8,
    audit: ?*audit_log.AuditLog,
) ActAsOutcome {
    if (!caller.canImpersonate()) {
        if (audit) |aud| {
            aud.record(.{
                .event = .access_denied,
                .outcome = .denied,
                .principal = caller.client,
                .method = method_name,
                .detail = "impersonation_forbidden",
            });
        }
        return .{ .refused = .forbidden };
    }
    wire.iam.validateActAs(act_as) catch return .{ .refused = .invalid_input };
    const iam_s = iam_snap orelse return .{ .refused = .unauthorized };
    const imp = iam_s.lookupActAs(act_as, now_ms) orelse return .{ .refused = .unauthorized };
    return .{ .ok = imp };
}
pub const Call = struct {
    observation: ?wire.negotiation.ObservationContext = null,
    session: *Session,
    /// Input/identity/principal remain stable through the backend's finished.
    principal: configuration.Principal = undefined,
    /// Retained refcount on the `CredentialSnapshot` backing `principal` slices.
    principal_snap: ?*configuration.CredentialSnapshot = null,
    /// Retained refcount on the `IamSnapshot` backing IAM/impersonated `principal` slices.
    principal_iam_snap: ?*configuration.IamSnapshot = null,
    /// Inline copy of `Open.act_as` (`"user:<name>"` / `"apikey:<id>"`) when impersonating.
    act_as_buf: [wire.iam.max_act_as_len]u8 = undefined,
    act_as_len: u8 = 0,
    method: wire.types.Method = undefined,
    /// Bitmask of negotiated features for this session (`identity.features & client_features`).
    negotiated_features: u64 = 0,
    identity: ?[]const u8 = null,
    input: []const u8 = &.{},
    deadline: i96 = 0,
    terminal_limit: usize = 0,
    backend: ?*anyopaque = null,
    stream: ?wire.stream.Stream = null,
    identity_memory: ?[]u8 = null,
    input_memory: []u8,
    input_at: usize = 0,
    response_at: usize = 0,
    response: ?*output.Encoded = null,
    small_end: ?struct { status: wire.types.Status, code: wire.types.Code } = null,
    available: bool = true,
    permit: ?wire.control.Permit = null,
    permit_issued: bool = false,
    ready_pending: bool = false,
    end_sent: bool = false,
    input_complete: bool = false,
    begin_delivered: bool = false,
    backend_finished: bool = true,
    cancel_reason: ?anyerror = null,
    cancel_delivered: bool = false,
    state_pending: bool = false,
    reclaim_pending: bool = false,
    reclaim_done: bool = false,
    reclaim_kind: enum { input, all } = .all,
    reclaim_release_input: bool = false,
    state_node: run.Node = undefined,
    state_credit: run.Credit = .{},
    reclaim_node: run.Node = undefined,
    reclaim_credit: run.Credit = .{},
    timer: reactors.Timer = undefined,

    pub fn requestContext(self: *const Call) RequestContext {
        return .{
            .observation = self.observation,
            .principal = self.principal,
            .method = self.method,
            .negotiated_features = self.negotiated_features,
            .identity = self.identity,
            .input = self.input,
            .deadline = self.deadline,
            .terminal_limit = self.terminal_limit,
        };
    }

    /// Returns true if this call slot still holds active admission credit.
    /// Only excludes a slot that has completely finished BOTH wire I/O (`end_sent`
    /// and `stream.wireClosed()`) AND backend execution (`backend_finished`),
    /// awaiting only asynchronous `reclaim_exec` cleanup (`docs/design/client-protocol.md:11,75`).
    fn countsAsLive(self: *const Call) bool {
        return !self.available and (!self.end_sent or !self.backend_finished or (self.stream != null and !self.stream.?.wireClosed()));
    }

    pub fn complete(self: *Call, handle: *?*output.Encoded) !void {
        const response = handle.* orelse return error.MissingResponse;
        const s = self.session;
        s.lock.lockUncancelable(s.io());
        defer s.lock.unlock(s.io());
        if (self.response != null or self.small_end != null or s.channel_closed) return error.ObservationClosed;
        if (response.terminal.len > self.terminal_limit or (response.body != null and response.body.?.len > self.stream.?.result_limit)) return error.ResponseTooLarge;
        self.response = response;
        handle.* = null;
        s.postLocked();
    }
    /// Small failure observation is always possible without allocating a body.
    pub fn fail(self: *Call, code: wire.types.Code) void {
        self.endFailure(code, false);
    }
    /// Caller proves that execution ownership was never transferred. Receiving
    /// the input/start callback alone does not make a mutation outcome unknown.
    pub fn reject(self: *Call, code: wire.types.Code) void {
        self.endFailure(code, true);
    }
    fn endFailure(self: *Call, code: wire.types.Code, not_accepted: bool) void {
        const s = self.session;
        s.lock.lockUncancelable(s.io());
        if (self.response == null and self.small_end == null) self.small_end = .{ .status = if (not_accepted or !self.begin_delivered) .not_accepted else .observation_failed, .code = code };
        s.postLocked();
        s.lock.unlock(s.io());
    }
    pub fn finished(self: *Call) void {
        const s = self.session;
        s.lock.lockUncancelable(s.io());
        std.debug.assert(self.begin_delivered and !self.backend_finished);
        self.backend_finished = true;
        s.postLocked();
        s.lock.unlock(s.io());
    }
    fn postStateLocked(self: *Call) void {
        if (self.state_pending) return;
        self.state_pending = true;
        var handle: ?*run.Node = &self.state_node;
        self.session.state.submitReserved(&self.state_credit, &handle) catch @panic("native Gateway state reservation");
    }
    fn stateTurn(pointer: *anyopaque) void {
        const self: *Call = @ptrCast(@alignCast(pointer));
        const s = self.session;
        s.lock.lockUncancelable(s.io());
        const begin = self.input_complete and !self.begin_delivered and self.cancel_reason == null;
        if (begin) {
            self.begin_delivered = true;
            self.backend_finished = false;
        }
        s.lock.unlock(s.io());
        if (begin) s.handler.start(s.handler.context, self);
        s.lock.lockUncancelable(s.io());
        const reason: ?anyerror = if (self.begin_delivered and !self.backend_finished and !self.cancel_delivered) self.cancel_reason else null;
        if (reason != null) self.cancel_delivered = true;
        s.lock.unlock(s.io());
        if (reason) |err| s.handler.cancel(s.handler.context, self, err);
        s.lock.lockUncancelable(s.io());
        self.state_pending = false;
        if (self.cancel_reason != null and !self.cancel_delivered and self.begin_delivered and !self.backend_finished) self.postStateLocked();
        s.postLocked();
        s.lock.unlock(s.io());
    }
    fn reclaim(pointer: *anyopaque) void {
        const self: *Call = @ptrCast(@alignCast(pointer));
        const s = self.session;
        if (self.reclaim_kind == .all) {
            if ((self.method == .iam_authenticate or self.method == .iam_put_user) and self.input_memory.len != 0) {
                const used = @min(self.input_at, self.input_memory.len);
                if (used != 0) std.crypto.secureZero(u8, self.input_memory[0..used]);
            }
            if (self.response) |response| response.destroy();
            self.response = null;
            if (self.identity_memory) |memory| s.environment.?.allocator().free(memory);
            self.identity_memory = null;
            self.identity = null;
            if (self.principal_snap) |ps| {
                ps.release();
                self.principal_snap = null;
            }
            if (self.principal_iam_snap) |is| {
                is.release();
                self.principal_iam_snap = null;
            }
            self.act_as_len = 0;
        }
        if (self.reclaim_release_input or self.input_memory.len > 64 * 1024) {
            if ((self.method == .iam_authenticate or self.method == .iam_put_user) and self.input_memory.len != 0) {
                const used = @min(self.input_at, self.input_memory.len);
                if (used != 0) std.crypto.secureZero(u8, self.input_memory[0..used]);
            }
            s.environment.?.allocator().free(self.input_memory);
            self.input_memory = &.{};
        }
        s.lock.lockUncancelable(s.io());
        self.reclaim_done = true;
        s.postLocked();
        s.lock.unlock(s.io());
    }
    fn expired(pointer: *anyopaque, _: *reactors.Reactor, event: reactors.TimerEvent) void {
        const self: *Call = @ptrCast(@alignCast(pointer));
        if (event == .cancelled) return;
        const s = self.session;
        if (self.end_sent) {
            if (!self.stream.?.wireClosed()) s.channel.close(error.DrainDeadlineExceeded);
            return;
        }
        s.cancelCall(self, error.DeadlineExceeded, .deadline_exceeded);
        s.pump() catch |err| s.channel.close(err);
    }
};
pub const Session = struct {
    environment: ?envs.Lease,
    reactor: *reactors.Reactor,
    state: *run.Executor,
    cpu: *run.Executor,
    reclaim: *run.Executor,
    config: *configuration.Configuration,
    handler: Handler,
    identity: Identity,
    plan: Plan,
    channel: *channels.Channel = undefined,
    calls: []Call,
    assembler: wire.assembler.Assembler,
    tx: []u8,
    auth_input: []u8,
    auth_bytes: usize = 0,
    principal: ?configuration.Principal = null,
    principal_snap: ?*configuration.CredentialSnapshot = null,
    principal_iam_snap: ?*configuration.IamSnapshot = null,
    auth_principal: ?configuration.Principal = null,
    auth_principal_snap: ?*configuration.CredentialSnapshot = null,
    auth_iam_snap: ?*configuration.IamSnapshot = null,
    credential_digest: [32]u8 = @splat(0),
    has_credential_digest: bool = false,
    credential_revision: [32]u8 = undefined,
    revocation_check_requested: bool = false,
    revoked: bool = false,
    revoked_logged: bool = false,
    nonce: [16]u8 = undefined,
    hello: ?wire.negotiation.Hello = null,
    phase: enum { hello, welcome, authenticate, authenticating, auth_rejected, authenticated, ready, failed } = .hello,
    control_in: u64 = 0,
    control_out: u64 = 0,
    highest_stream: u64 = 0,
    permit_sequence: u64 = 0,
    active_limit: usize = 0,
    input_credit: u64 = 0,
    input_credit_pending: u64 = 0,
    output_credit: u64 = 0,
    tx_busy: bool = false,
    cursor: usize = 0,
    transfer: channels.Transfer = undefined,
    lock: std.Io.Mutex = .init,
    command: reactors.Command = undefined,
    command_pending: bool = false,
    auth_node: run.Node = undefined,
    auth_credit: run.Credit = .{},
    auth_pending: bool = false,
    auth_done: bool = false,
    auth_failure: ?anyerror = null,
    network_reclaim_node: run.Node = undefined,
    network_reclaim_credit: run.Credit = .{},
    network_reclaim_pending: bool = false,
    network_released: bool = false,
    network_notified: bool = false,
    handshake_timer: reactors.Timer = undefined,
    channel_closed: bool = false,
    drain_requested: bool = false,
    drain_sent: bool = false,
    close_requested: bool = false,
    drained: std.Io.Event = .unset,
    joined: bool = false,
    observer: ?Observer,
    drain_notified: bool = false,
    /// Additional descriptors have distinct jobs: one explicit Open reservation
    /// while prepaid buffers are delegated, and one body-free rejection cell.
    pub fn callCount(active: usize) !usize {
        return std.math.add(usize, active, 2);
    }
    pub fn needs(active: usize) !struct { commands: usize, watches: usize, timers: usize, state_progress: usize, auth_data: usize, reclaim_progress: usize } {
        const count = try callCount(active);
        return .{ .commands = 2, .watches = 1, .timers = try std.math.add(usize, count, 2), .state_progress = count, .auth_data = 1, .reclaim_progress = try std.math.add(usize, count, 1) };
    }
    pub fn create(environment: *envs.Environment, driver: *reactors.Reactor, state: *run.Executor, cpu: *run.Executor, reclaim: *run.Executor, config: *configuration.Configuration, fd: std.posix.fd_t, context: tls.Context, identity: Identity, plan: Plan, handler: Handler, observer: ?Observer) !*Session {
        if (plan.active_calls == 0 or plan.active_calls > std.math.maxInt(u32) or plan.frame_bytes < wire.negotiation.minimum_frame_bytes or plan.frame_bytes > std.math.maxInt(u32) or plan.input_bytes == 0 or plan.response_bytes == 0 or plan.handshake_ns == 0 or plan.drain_ns == 0 or state.plan.lane != .state or cpu.plan.lane != .cpu or (reclaim.plan.lane != .reclaim and reclaim.plan.lane != .state)) return error.InvalidNativeSessionPlan;
        var lease: ?envs.Lease = try environment.retain();
        errdefer envs.Lease.release(&lease);
        const a = lease.?.allocator();
        const self = try a.create(Session);
        errdefer a.destroy(self);
        const calls = try a.alloc(Call, try callCount(plan.active_calls));
        errdefer a.free(calls);
        for (calls) |*call| call.* = .{ .session = self, .input_memory = &.{} };
        errdefer for (calls) |*call| {
            call.state_credit.release();
            call.reclaim_credit.release();
            a.free(call.input_memory);
        };
        for (calls) |*call| {
            call.input_memory = &.{};
            call.state_node = .{ .context = call, .run = Call.stateTurn };
            call.reclaim_node = .{ .context = call, .run = Call.reclaim };
            call.timer = .{ .context = call, .handle = Call.expired };
            try state.reserve(&call.state_credit, .progress);
            try reclaim.reserve(&call.reclaim_credit, .progress);
        }
        const receive = try a.alloc(u8, plan.frame_bytes);
        errdefer a.free(receive);
        const tx = try a.alloc(u8, try std.math.add(usize, plan.frame_bytes, wire.frame.header_bytes));
        errdefer a.free(tx);
        const auth_input = try a.alloc(u8, plan.frame_bytes);
        errdefer a.free(auth_input);
        self.* = .{ .environment = lease, .reactor = driver, .state = state, .cpu = cpu, .reclaim = reclaim, .config = config, .handler = handler, .identity = identity, .plan = plan, .calls = calls, .assembler = .{ .payload = receive }, .tx = tx, .auth_input = auth_input, .observer = observer };
        try environment.io.randomSecure(&self.nonce);
        self.command = .{ .context = self, .run = commanded };
        try driver.reserve(&self.command);
        errdefer driver.release(&self.command);
        self.auth_node = .{ .context = self, .run = authenticate };
        try cpu.reserve(&self.auth_credit, .data);
        errdefer self.auth_credit.release();
        self.network_reclaim_node = .{ .context = self, .run = reclaimNetwork };
        try reclaim.reserve(&self.network_reclaim_credit, .progress);
        errdefer self.network_reclaim_credit.release();
        self.handshake_timer = .{ .context = self, .handle = handshakeExpired };
        self.channel = try channels.Channel.create(environment, driver, fd, context, null, false, .{ .receive_turn_bytes = plan.frame_bytes, .queued_send_bytes = tx.len, .handshake_ns = plan.handshake_ns }, .{ .context = self, .opened = opened, .received = received, .writable = writable, .closed = ended });
        return self;
    }
    fn io(self: *Session) std.Io {
        return self.environment.?.io();
    }
    fn postLocked(self: *Session) void {
        if (self.command_pending) return;
        self.command_pending = true;
        var handle: ?*reactors.Command = &self.command;
        self.reactor.post(&handle) catch @panic("native session completion");
    }
    pub fn start(self: *Session) void {
        self.channel.start();
    }
    pub fn beginDrain(self: *Session) void {
        self.lock.lockUncancelable(self.io());
        if (!self.drain_notified and !self.close_requested and !self.drain_requested) {
            self.drain_requested = true;
            self.postLocked();
        }
        self.lock.unlock(self.io());
    }
    /// Schedule an immediate reactor-thread re-check of this session's
    /// credential digest against the latest `CredentialSnapshot` so revoked
    /// tokens disconnect immediately while still-valid sessions stay live.
    pub fn checkRevocation(self: *Session) void {
        self.lock.lockUncancelable(self.io());
        if (!self.drain_notified and !self.close_requested) {
            self.revocation_check_requested = true;
            self.postLocked();
        }
        self.lock.unlock(self.io());
    }
    fn nowEpochMs(self: *Session) u64 {
        const ns = std.Io.Clock.real.now(self.io()).nanoseconds;
        return if (ns > 0) @intCast(@divTrunc(ns, std.time.ns_per_ms)) else 0;
    }

    fn refreshPrincipalOrRevoke(self: *Session, method_name: ?[]const u8) bool {
        if (!self.has_credential_digest) return true;
        if (self.revoked) return false;
        const latest = self.config.retainAuthView();
        const now_ms = self.nowEpochMs();
        const unchanged = (self.principal_snap != null and latest.cred == self.principal_snap.?) and
            (self.principal_iam_snap != null and latest.iam == self.principal_iam_snap.?);
        if (unchanged) {
            // Even when snapshots are unchanged, enforce API key TTL expiration live.
            const exp = if (self.principal) |p| p.expires_at_ms else 0;
            if (exp == 0 or now_ms < exp) {
                latest.release();
                return true;
            }
        }
        if (latest.lookup(self.credential_digest, now_ms)) |updated| {
            const old_cred = self.principal_snap;
            const old_iam = self.principal_iam_snap;
            self.principal_snap = latest.cred;
            self.principal_iam_snap = latest.iam;
            self.principal = updated;
            if (old_cred) |o| o.release();
            if (old_iam) |o| o.release();
            return true;
        }
        latest.release();
        self.revoked = true;
        if (!self.revoked_logged) {
            self.revoked_logged = true;
            if (self.identity.audit) |aud| {
                aud.record(.{
                    .event = .token_revoked,
                    .outcome = .denied,
                    .principal = if (self.principal) |p| p.client else null,
                    .method = method_name,
                    .detail = "token_revoked",
                });
            }
        }
        return false;
    }
    pub fn close(self: *Session) void {
        self.lock.lockUncancelable(self.io());
        if (self.drain_notified) {
            self.lock.unlock(self.io());
            return;
        }
        self.close_requested = true;
        self.postLocked();
        self.lock.unlock(self.io());
    }
    pub fn join(self: *Session) !void {
        if (self.observer != null) return error.AsynchronousSessionOwner;
        if (self.state.isCurrent() or self.cpu.isCurrent() or self.reclaim.isCurrent() or self.reactor.id.load(.acquire) == std.Thread.getCurrentId()) return error.SelfJoin;
        self.drained.waitUncancelable(self.io());
        self.lock.lockUncancelable(self.io());
        self.joined = true;
        self.lock.unlock(self.io());
    }
    fn authenticate(pointer: *anyopaque) void {
        const self: *Session = @ptrCast(@alignCast(pointer));
        const view = self.config.retainAuthView();
        const result = view.authenticateToken(self.auth_input[0..self.auth_bytes], self.nowEpochMs());
        var principal: ?configuration.Principal = null;
        var owned_snap: ?*configuration.CredentialSnapshot = null;
        var owned_iam: ?*configuration.IamSnapshot = null;
        var digest: [32]u8 = @splat(0);
        var has_digest = false;
        var failure: ?anyerror = null;
        if (result) |match| {
            principal = match.principal;
            owned_snap = view.cred;
            owned_iam = view.iam;
            digest = match.token_sha256;
            has_digest = true;
        } else |err| {
            view.release();
            failure = err;
            if (self.identity.audit) |aud| {
                aud.record(.{
                    .event = .auth_failed,
                    .outcome = .denied,
                    .detail = @errorName(err),
                });
            }
        }
        var revision: [32]u8 = undefined;
        // A revision is not a credential or a new RequestKey namespace.
        std.crypto.hash.sha2.Sha256.hash(self.auth_input[0..self.auth_bytes], &revision, .{});
        std.crypto.secureZero(u8, self.auth_input[0..self.auth_bytes]);
        self.lock.lockUncancelable(self.io());
        self.auth_principal = principal;
        self.auth_principal_snap = owned_snap;
        self.auth_iam_snap = owned_iam;
        self.credential_digest = digest;
        self.has_credential_digest = has_digest;
        self.credential_revision = revision;
        self.auth_failure = failure;
        self.auth_done = true;
        self.postLocked();
        self.lock.unlock(self.io());
    }
    fn commanded(pointer: *anyopaque, _: *reactors.Reactor) void {
        const self: *Session = @ptrCast(@alignCast(pointer));
        var stale_snap: ?*configuration.CredentialSnapshot = null;
        var stale_iam: ?*configuration.IamSnapshot = null;
        var newly_authenticated = false;
        self.lock.lockUncancelable(self.io());
        self.command_pending = false;
        if (self.auth_done) {
            self.auth_done = false;
            self.auth_pending = false;
            const incoming_snap = self.auth_principal_snap;
            self.auth_principal_snap = null;
            const incoming_iam = self.auth_iam_snap;
            self.auth_iam_snap = null;
            if (!self.channel_closed and self.auth_failure == null) {
                stale_snap = self.principal_snap;
                stale_iam = self.principal_iam_snap;
                self.principal_snap = incoming_snap;
                self.principal_iam_snap = incoming_iam;
                self.principal = self.auth_principal;
                self.phase = .authenticated;
                newly_authenticated = true;
            } else {
                stale_snap = incoming_snap;
                stale_iam = incoming_iam;
                if (!self.channel_closed) if (self.auth_failure) |af| {
                    if (af == error.Unauthorized) {
                        self.phase = .auth_rejected;
                    } else {
                        self.lock.unlock(self.io());
                        if (stale_snap) |s| s.release();
                        if (stale_iam) |s| s.release();
                        self.channel.close(af);
                        self.advance() catch |err| self.channel.close(err);
                        self.notifyNetworkReleased();
                        self.maybeDrained();
                        return;
                    }
                };
            }
        }
        const check_rev = self.revocation_check_requested or newly_authenticated;
        self.revocation_check_requested = false;
        const closing = self.close_requested;
        self.lock.unlock(self.io());
        if (stale_snap) |s| s.release();
        if (stale_iam) |s| s.release();
        if (check_rev and !self.channel_closed and (self.phase == .authenticated or self.phase == .ready)) {
            if (!self.refreshPrincipalOrRevoke(null)) {
                self.channel.close(error.Unauthorized);
            }
        }
        if (closing and !self.channel_closed) self.channel.close(error.ServerClosing);
        self.advance() catch |err| self.channel.close(err);
        self.notifyNetworkReleased();
        self.maybeDrained();
    }
    fn opened(pointer: *anyopaque) void {
        const self: *Session = @ptrCast(@alignCast(pointer));
        self.reactor.arm(&self.handshake_timer, self.reactor.now() + self.plan.handshake_ns) catch |err| self.channel.close(err);
    }
    fn handshakeExpired(pointer: *anyopaque, _: *reactors.Reactor, event: reactors.TimerEvent) void {
        const self: *Session = @ptrCast(@alignCast(pointer));
        if (event == .fired) {
            if (self.phase != .auth_rejected) {
                if (self.identity.audit) |aud| {
                    aud.record(.{
                        .event = .auth_failed,
                        .outcome = .denied,
                        .detail = "authentication_deadline_exceeded",
                    });
                }
            }
            self.channel.close(error.AuthenticationDeadlineExceeded);
        }
    }
    fn received(pointer: *anyopaque, input: []const u8) !void {
        const self: *Session = @ptrCast(@alignCast(pointer));
        try self.assembler.feed(input, .{ .context = self, .admit = admit, .delivered = delivered });
        try self.advance();
    }
    fn find(self: *Session, id: u64) !*Call {
        for (self.calls) |*call| if (!call.available and call.stream.?.id == id) return call;
        return error.UnknownStream;
    }
    fn admit(pointer: *anyopaque, header: wire.frame.Header) !void {
        const self: *Session = @ptrCast(@alignCast(pointer));
        if (header.stream == 0) {
            if (header.sequence != self.control_in) return error.InvalidSequence;
            self.control_in += 1;
        } else {
            if (self.phase != .ready) return error.NotAuthenticated;
            if (header.kind == .open) {
                if (header.stream <= self.highest_stream or header.sequence != 0) return error.StreamIdReused;
            } else {
                const call = try self.find(header.stream);
                try call.stream.?.accept(.client, header);
                if (header.kind == .input) {
                    if (header.payload_bytes > self.input_credit) return error.CreditExceeded;
                    self.input_credit -= header.payload_bytes;
                }
            }
        }
    }
    fn delivered(pointer: *anyopaque, header: wire.frame.Header, payload: []const u8) !void {
        const self: *Session = @ptrCast(@alignCast(pointer));
        if (header.stream == 0) {
            switch (header.kind) {
                .hello => {
                    if (self.phase != .hello) return error.InvalidHandshake;
                    const hello = try wire.negotiation.Hello.read(payload);
                    if (hello.frame_bytes < wire.negotiation.minimum_frame_bytes) return error.InvalidLimits;
                    if (hello.major != wire.frame.major or hello.required_features & self.identity.features != hello.required_features) return error.UnsupportedCapability;
                    if (hello.expected_domain) |domain| if (!std.mem.eql(u8, &domain, &self.identity.domain)) return error.WrongDomain;
                    self.hello = hello;
                    self.active_limit = @min(self.plan.active_calls, hello.active_calls);
                    self.output_credit = hello.receive_bytes;
                    self.input_credit = self.plan.frame_bytes;
                    self.phase = .welcome;
                },
                .authenticate => {
                    if (self.phase != .authenticate) return error.InvalidHandshake;
                    const auth = try wire.control.Authenticate.read(payload);
                    @memcpy(self.auth_input[0..auth.token.len], auth.token);
                    self.auth_bytes = auth.token.len;
                    self.phase = .authenticating;
                    self.auth_pending = true;
                    errdefer self.auth_pending = false;
                    var node: ?*run.Node = &self.auth_node;
                    try self.cpu.submitReserved(&self.auth_credit, &node);
                },
                .credit => {
                    if (self.phase != .ready) return error.NotAuthenticated;
                    const credit = try wire.control.Credit.read(payload);
                    if (credit.direction != .result or credit.permit != null) return error.InvalidCredit;
                    if (credit.stream == 0) {
                        if (credit.amount > self.hello.?.receive_bytes - self.output_credit) return error.CreditExceeded;
                        self.output_credit += credit.amount;
                    } else try (try self.find(credit.stream)).stream.?.returnResult(credit.amount);
                },
                .drain => {
                    _ = try wire.control.Drain.read(payload);
                    self.close();
                },
                else => return error.InvalidDirection,
            }
            return;
        }
        if (header.kind == .open) {
            try self.openCall(header, payload);
            return;
        }
        const call = try self.find(header.stream);
        switch (header.kind) {
            .input => {
                // The whole input buffer is reserved before Ready/permit.
                if (!call.end_sent and call.small_end == null) {
                    @memcpy(call.input_memory[call.input_at..][0..payload.len], payload);
                    call.input_at += payload.len;
                }
                self.input_credit_pending += payload.len;
            },
            .finish_input => {
                // Re-verify live credentials right before admitting backend execution
                // so a stream pre-opened before a live permission downgrade or token
                // revocation cannot bypass updated RBAC (`ZS-289`).
                const still_valid = self.refreshPrincipalOrRevoke(@tagName(call.method));
                var stale_ps: ?*configuration.CredentialSnapshot = null;
                var stale_is: ?*configuration.IamSnapshot = null;
                var act_as_refusal: ?wire.types.Code = null;
                var resolved_act_as: ?configuration.Principal = null;
                if (still_valid and call.act_as_len != 0) {
                    const act_as = call.act_as_buf[0..call.act_as_len];
                    if (self.principal) |live_p| {
                        switch (resolveActAs(live_p, self.principal_iam_snap, act_as, self.nowEpochMs(), @tagName(call.method), self.identity.audit)) {
                            .ok => |imp| resolved_act_as = imp,
                            .refused => |code| act_as_refusal = code,
                        }
                    } else {
                        act_as_refusal = .unauthorized;
                    }
                }
                self.lock.lockUncancelable(self.io());
                call.input = call.input_memory[0..call.input_at];
                call.input_complete = true;
                if (!still_valid) {
                    if (call.small_end == null) {
                        call.small_end = .{ .status = .not_accepted, .code = .unauthorized };
                    }
                } else if (act_as_refusal) |rc| {
                    if (call.small_end == null) {
                        call.small_end = .{ .status = .not_accepted, .code = rc };
                    }
                } else if (call.small_end == null) {
                    if (resolved_act_as) |imp| {
                        call.principal = imp;
                    } else if (self.principal) |live_p| {
                        call.principal = live_p;
                    }
                    if (self.principal_snap != call.principal_snap) {
                        stale_ps = call.principal_snap;
                        call.principal_snap = if (self.principal_snap) |ps| ps.retain() else null;
                    }
                    if (self.principal_iam_snap != call.principal_iam_snap) {
                        stale_is = call.principal_iam_snap;
                        call.principal_iam_snap = if (self.principal_iam_snap) |is| is.retain() else null;
                    }
                    call.postStateLocked();
                }
                self.lock.unlock(self.io());
                if (stale_ps) |ps| ps.release();
                if (stale_is) |is| is.release();
            },
            .cancel => {
                const code = (try wire.control.Cancel.read(payload)).code;
                self.cancelCall(call, if (code == .deadline_exceeded) error.DeadlineExceeded else error.Cancelled, if (code == .deadline_exceeded) .deadline_exceeded else .cancelled);
            },
            .input_closed => self.cancelCall(call, error.Cancelled, .cancelled),
            else => return error.InvalidDirection,
        }
    }
    fn openCall(self: *Session, header: wire.frame.Header, payload: []const u8) !void {
        const open = try wire.negotiation.Open.read(payload);
        var selected: ?*Call = null;
        if (open.permit) |raw| {
            const permit = try wire.control.Permit.read(raw);
            if (open.input_bytes > permit.input_bytes or open.response_bytes > permit.response_bytes) return error.InvalidPermit;
            for (self.calls[0..self.active_limit]) |*call| if (call.available and call.permit_issued and call.permit != null and std.meta.eql(call.permit.?, permit)) {
                selected = call;
                break;
            };
            if (selected == null) return error.InvalidPermit;
        } else {
            // Explicit Open has its own bounded reservation; delegated prepaid
            // buffers cannot be stolen from another in-flight permit.
            const explicit = &self.calls[self.plan.active_calls];
            if (explicit.available) selected = explicit;
        }
        var live: usize = 0;
        self.lock.lockUncancelable(self.io());
        const is_draining = self.drain_requested or self.close_requested;
        for (self.calls) |*call| {
            if (call.countsAsLive()) live += 1;
        }
        self.lock.unlock(self.io());
        const still_valid = self.refreshPrincipalOrRevoke(@tagName(open.method));
        var refusal: ?wire.types.Code = if (!still_valid) .unauthorized else if (is_draining) .unavailable else null;
        const feature: u64 = switch (open.method) {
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
        const selected_features = self.identity.features & (self.hello.?.optional_features | self.hello.?.required_features);
        if (refusal != .unauthorized and (feature == 0 or feature & selected_features == 0)) refusal = .unsupported_capability;
        var resolved_principal = self.principal.?;
        if (open.act_as) |act_as| {
            if (refusal == null) {
                if (selected_features & wire.negotiation.Features.iam == 0) {
                    refusal = .unsupported_capability;
                } else switch (resolveActAs(self.principal.?, self.principal_iam_snap, act_as, self.nowEpochMs(), @tagName(open.method), self.identity.audit)) {
                    .ok => |imp| resolved_principal = imp,
                    .refused => |code| refusal = code,
                }
            }
        }
        if (refusal != .unauthorized and open.input_bytes > self.plan.input_bytes) refusal = .input_too_large;
        if (refusal == null and live >= self.active_limit) refusal = .resource_exhausted;
        if (selected == null or refusal != null and open.permit == null) {
            const rejection = &self.calls[self.calls.len - 1];
            if (!rejection.available) return error.ActiveCallLimit;
            selected = rejection;
            if (refusal == null) refusal = .resource_exhausted;
        }
        const call = selected.?;
        // Size call input buffer on demand up to `plan.input_bytes` (reused for small
        // calls <= 64 KiB, freed on reclaim for large bulk calls to prevent idle RSS bloat).
        if (refusal == null and open.input_bytes > call.input_memory.len) {
            const target_cap = @min(self.plan.input_bytes, @max(open.input_bytes, @min(self.plan.input_bytes, 16 * 1024)));
            const a_env = self.environment.?.allocator();
            if (a_env.alloc(u8, target_cap)) |buf| {
                if (call.input_memory.len != 0) a_env.free(call.input_memory);
                call.input_memory = buf;
            } else |_| {
                refusal = .resource_exhausted;
            }
        }
        // The identity is owned and diagnostic context is copied. No asynchronous
        // worker retains the shared frame backing or a full Open-sized arena.
        const identity = if (open.identity) |id| self.environment.?.allocator().dupe(u8, id) catch blk: {
            if (refusal == null) refusal = .resource_exhausted;
            break :blk null;
        } else null;
        call.available = false;
        call.permit = null;
        call.permit_issued = false;
        call.principal = resolved_principal;
        if (call.principal_snap) |old_ps| old_ps.release();
        call.principal_snap = if (self.principal_snap) |ps| ps.retain() else null;
        if (call.principal_iam_snap) |old_is| old_is.release();
        call.principal_iam_snap = if (self.principal_iam_snap) |is| is.retain() else null;
        if (open.act_as) |act_as| {
            const copy_len: usize = @min(act_as.len, call.act_as_buf.len);
            @memcpy(call.act_as_buf[0..copy_len], act_as[0..copy_len]);
            call.act_as_len = @intCast(copy_len);
        } else {
            call.act_as_len = 0;
        }
        call.method = open.method;
        call.negotiated_features = selected_features;
        call.observation = if (selected_features & wire.negotiation.Features.observation != 0) open.observation else null;
        call.identity_memory = identity;
        call.identity = identity;
        call.deadline = try std.math.add(i96, self.reactor.now(), open.deadline_ns);
        call.terminal_limit = @min(self.plan.frame_bytes, self.hello.?.frame_bytes);
        // Effective response ceiling is the lesser of the client's receive cap and the server's
        // ingress send cap: a client willing to accept a larger response than the server allows
        // should still succeed on responses that fit within the server's cap.
        const eff_response_bytes = @min(open.response_bytes, self.plan.response_bytes);
        call.stream = try wire.stream.Stream.init(header.stream, open.input_bytes, eff_response_bytes, if (open.permit != null) open.input_bytes else null);
        try call.stream.?.accept(.client, header);
        call.small_end = if (refusal) |code| .{ .status = .not_accepted, .code = code } else null;
        call.ready_pending = refusal == null and open.permit == null;
        call.input_at = 0;
        call.input = &.{};
        call.response_at = 0;
        call.end_sent = false;
        call.input_complete = false;
        call.begin_delivered = false;
        call.backend_finished = true;
        call.backend = null;
        call.cancel_reason = null;
        call.cancel_delivered = false;
        self.highest_stream = header.stream;
        try self.reactor.arm(&call.timer, call.deadline);
    }
    fn cancelCall(self: *Session, call: *Call, reason: anyerror, code: wire.types.Code) void {
        self.lock.lockUncancelable(self.io());
        call.cancel_reason = reason;
        if (!call.end_sent and call.response == null and call.small_end == null) call.small_end = .{ .status = if (call.begin_delivered) .observation_failed else .not_accepted, .code = code };
        if (call.begin_delivered and !call.backend_finished) call.postStateLocked();
        self.lock.unlock(self.io());
    }
    fn advance(self: *Session) !void {
        self.lock.lockUncancelable(self.io());
        if (self.channel_closed and !self.auth_pending and !self.network_reclaim_pending and !self.network_released) {
            self.network_reclaim_pending = true;
            var node: ?*run.Node = &self.network_reclaim_node;
            self.reclaim.submitReserved(&self.network_reclaim_credit, &node) catch @panic("native network reclaim reservation");
        }
        self.lock.unlock(self.io());
        for (self.calls) |*call| {
            self.lock.lockUncancelable(self.io());
            if (call.reclaim_done) {
                call.reclaim_done = false;
                call.reclaim_pending = false;
                if (call.reclaim_kind == .all) {
                    call.available = true;
                    call.stream = null;
                    call.small_end = null;
                }
            }
            if (!call.available and !call.reclaim_pending and !call.state_pending and call.backend_finished and (self.channel_closed or (call.end_sent and call.stream.?.wireClosed())) and !self.tx_busy) {
                self.reactor.cancel(&call.timer);
                call.reclaim_pending = true;
                call.reclaim_kind = .all;
                call.reclaim_release_input = self.channel_closed;
                var node: ?*run.Node = &call.reclaim_node;
                self.reclaim.submitReserved(&call.reclaim_credit, &node) catch @panic("native reclaim reservation");
            } else if (self.channel_closed and !call.reclaim_pending and call.input_memory.len != 0 and (call.available or (!call.begin_delivered and !call.state_pending))) {
                call.reclaim_pending = true;
                call.reclaim_kind = .input;
                call.reclaim_release_input = true;
                var node: ?*run.Node = &call.reclaim_node;
                self.reclaim.submitReserved(&call.reclaim_credit, &node) catch @panic("native raw input reclaim reservation");
            }
            self.lock.unlock(self.io());
        }
        try self.pump();
    }
    fn notifyNetworkReleased(self: *Session) void {
        self.lock.lockUncancelable(self.io());
        const notify = self.network_released and !self.network_notified;
        if (notify) self.network_notified = true;
        const observer = self.observer;
        self.lock.unlock(self.io());
        if (notify) if (observer) |owner| if (owner.network_released) |receive| receive(owner.context);
    }
    fn reclaimNetwork(pointer: *anyopaque) void {
        const self: *Session = @ptrCast(@alignCast(pointer));
        // Channel's closed callback has returned before this reserved handoff.
        // Backend children keep only Call metadata, never TLS/frame storage.
        self.channel.destroy() catch @panic("native closed channel borrow");
        const a = self.environment.?.allocator();
        if (self.assembler.payload.len != 0) std.crypto.secureZero(u8, self.assembler.payload);
        if (self.tx.len != 0) std.crypto.secureZero(u8, self.tx);
        if (self.auth_input.len != 0) std.crypto.secureZero(u8, self.auth_input);
        a.free(self.assembler.payload);
        a.free(self.tx);
        a.free(self.auth_input);
        self.lock.lockUncancelable(self.io());
        self.assembler.payload = &.{};
        self.tx = &.{};
        self.auth_input = &.{};
        self.network_released = true;
        self.network_reclaim_pending = false;
        self.postLocked();
        self.lock.unlock(self.io());
    }
    fn emit(self: *Session, kind: wire.frame.Kind, call: ?*Call, n: usize) !void {
        const cap = if (self.hello) |hello| @min(hello.frame_bytes, self.plan.frame_bytes) else self.plan.frame_bytes;
        if (n > cap) return error.FrameTooLarge;
        const h: wire.frame.Header = if (call) |owner| try owner.stream.?.next(.server, kind, @intCast(n)) else .{ .kind = kind, .stream = 0, .sequence = std.math.cast(u32, self.control_out) orelse return error.SequenceExhausted, .payload_bytes = @intCast(n) };
        if (call) |owner| try owner.stream.?.accept(.server, h) else self.control_out += 1;
        @memcpy(self.tx[0..wire.frame.header_bytes], &try h.encode());
        self.transfer = .{ .bytes = self.tx[0 .. wire.frame.header_bytes + n], .context = self, .finished = written };
        var transfer: ?*channels.Transfer = &self.transfer;
        try self.channel.send(&transfer);
        self.tx_busy = true;
    }
    fn pump(self: *Session) !void {
        if (self.tx_busy or self.channel_closed) return;
        var w = wire.bytes.Writer{ .bytes = self.tx[wire.frame.header_bytes..] };
        self.lock.lockUncancelable(self.io());
        const drain_req = self.drain_requested;
        self.lock.unlock(self.io());
        switch (self.phase) {
            .welcome => {
                if (drain_req) {
                    self.channel.close(error.ServerClosing);
                    return;
                }
                const h = self.hello.?;
                try (wire.negotiation.Welcome{ .features = self.identity.features & (h.optional_features | h.required_features), .domain = self.identity.domain, .server = self.identity.server, .nonce = self.nonce, .frame_bytes = @intCast(self.plan.frame_bytes), .receive_bytes = self.plan.frame_bytes, .active_calls = @intCast(self.active_limit), .route_revision = self.identity.route_revision }).write(&w);
                try self.emit(.welcome, null, w.offset);
                self.phase = .authenticate;
                return;
            },
            .auth_rejected => {
                if (drain_req) {
                    self.channel.close(error.ServerClosing);
                    return;
                }
                if (!self.drain_sent) {
                    try (wire.control.Drain{ .last_stream = 0, .code = .unauthorized }).write(&w);
                    try self.emit(.drain, null, w.offset);
                    self.drain_sent = true;
                    return;
                }
                self.channel.close(error.Unauthorized);
                return;
            },
            .authenticated => {
                if (drain_req) {
                    self.channel.close(error.ServerClosing);
                    return;
                }
                try (wire.control.Authenticated{ .client = self.principal.?.client, .revision = self.credential_revision }).write(&w);
                try self.emit(.authenticated, null, w.offset);
                self.phase = .ready;
                self.reactor.cancel(&self.handshake_timer);
                return;
            },
            .ready => {},
            else => {
                if (drain_req) self.channel.close(error.ServerClosing);
                return;
            },
        }
        if (drain_req and !self.drain_sent and !self.revoked) {
            try (wire.control.Drain{ .last_stream = self.highest_stream, .code = .unavailable }).write(&w);
            try self.emit(.drain, null, w.offset);
            self.drain_sent = true;
            return;
        }
        // Terminal/Ready never consume the body-credit account. Coalesce pending input credit
        // with `.end` / `.result`+`.end` into a single TLS write whenever everything fits in `self.tx`.
        const frame_cap = if (self.hello) |hello| @min(hello.frame_bytes, self.plan.frame_bytes) else self.plan.frame_bytes;
        for (self.calls) |*call| if (!call.available and !call.reclaim_pending) {
            self.lock.lockUncancelable(self.io());
            const response = call.response;
            const small_end = call.small_end;
            self.lock.unlock(self.io());
            if (!call.end_sent and (small_end != null or (response != null and (response.?.body == null or call.response_at == response.?.body.?.len)))) {
                var off: usize = 0;
                if (self.input_credit_pending != 0) {
                    var cw = wire.bytes.Writer{};
                    const credit_msg = wire.control.Credit{ .direction = .input, .stream = 0, .amount = self.input_credit_pending };
                    try credit_msg.write(&cw);
                    var end_len: usize = undefined;
                    if (small_end) |failure| {
                        var ew = wire.bytes.Writer{};
                        try (wire.negotiation.End{ .status = failure.status, .code = failure.code }).write(&ew);
                        end_len = ew.offset;
                    } else {
                        end_len = response.?.terminal.len;
                    }
                    if (wire.frame.header_bytes + cw.offset + wire.frame.header_bytes + end_len <= self.tx.len and cw.offset <= frame_cap and end_len <= frame_cap) {
                        var cw2 = wire.bytes.Writer{ .bytes = self.tx[wire.frame.header_bytes..] };
                        try credit_msg.write(&cw2);
                        const ch = wire.frame.Header{ .kind = .credit, .stream = 0, .sequence = std.math.cast(u32, self.control_out) orelse return error.SequenceExhausted, .payload_bytes = @intCast(cw2.offset) };
                        self.control_out += 1;
                        @memcpy(self.tx[0..wire.frame.header_bytes], &try ch.encode());
                        off = wire.frame.header_bytes + cw2.offset;
                        self.input_credit += self.input_credit_pending;
                        self.input_credit_pending = 0;
                    }
                }
                if (off > 0) {
                    var ew = wire.bytes.Writer{ .bytes = self.tx[off + wire.frame.header_bytes ..] };
                    if (small_end) |failure| try (wire.negotiation.End{ .status = failure.status, .code = failure.code }).write(&ew) else try ew.put(response.?.terminal);
                    const eh = try call.stream.?.next(.server, .end, @intCast(ew.offset));
                    try call.stream.?.accept(.server, eh);
                    @memcpy(self.tx[off..][0..wire.frame.header_bytes], &try eh.encode());
                    off += wire.frame.header_bytes + ew.offset;
                    self.transfer = .{ .bytes = self.tx[0..off], .context = self, .finished = written };
                    var transfer: ?*channels.Transfer = &self.transfer;
                    try self.channel.send(&transfer);
                    self.tx_busy = true;
                } else {
                    if (small_end) |failure| try (wire.negotiation.End{ .status = failure.status, .code = failure.code }).write(&w) else try w.put(response.?.terminal);
                    try self.emit(.end, call, w.offset);
                }
                self.lock.lockUncancelable(self.io());
                call.end_sent = true;
                self.lock.unlock(self.io());
                self.reactor.cancel(&call.timer);
                if (!call.stream.?.wireClosed()) try self.reactor.arm(&call.timer, self.reactor.now() + self.plan.drain_ns);
                return;
            }
            if (call.ready_pending and !call.end_sent) {
                try (wire.control.Ready{ .input_bytes = call.stream.?.input_bytes }).write(&w);
                try self.emit(.ready, call, w.offset);
                try call.stream.?.grantInput(call.stream.?.input_bytes);
                call.ready_pending = false;
                return;
            }
        };
        // Pass 1: Coalesce final `.result` + `.end` (+ pending input credit if it fits)
        // ahead of standalone `.credit`/permit frames so small single-frame RPCs finish in 1 TLS record
        // while multi-frame responses NEVER starve input credit or permit issuance.
        for (0..self.calls.len) |offset| {
            const i = (self.cursor + offset) % self.calls.len;
            const call = &self.calls[i];
            if (call.available or call.end_sent or call.reclaim_pending) continue;
            self.lock.lockUncancelable(self.io());
            const response = call.response;
            self.lock.unlock(self.io());
            if (response == null or response.?.body == null) continue;
            const body = response.?.body.?;
            const n = @min(body.len - call.response_at, call.stream.?.result_credit, self.output_credit, self.plan.frame_bytes, self.hello.?.frame_bytes);
            if (n == 0) continue;
            const is_final = (call.response_at + n == body.len);
            const term = response.?.terminal;
            const can_coalesce_end = is_final and term.len <= frame_cap and
                wire.frame.header_bytes + n + wire.frame.header_bytes + term.len <= self.tx.len;
            if (!can_coalesce_end) continue;
            var off: usize = 0;
            if (self.input_credit_pending != 0) {
                var cw = wire.bytes.Writer{};
                const credit_msg = wire.control.Credit{ .direction = .input, .stream = 0, .amount = self.input_credit_pending };
                try credit_msg.write(&cw);
                if (cw.offset <= frame_cap and wire.frame.header_bytes + cw.offset + wire.frame.header_bytes + n + wire.frame.header_bytes + term.len <= self.tx.len) {
                    var cw2 = wire.bytes.Writer{ .bytes = self.tx[wire.frame.header_bytes..] };
                    try credit_msg.write(&cw2);
                    const ch = wire.frame.Header{ .kind = .credit, .stream = 0, .sequence = std.math.cast(u32, self.control_out) orelse return error.SequenceExhausted, .payload_bytes = @intCast(cw2.offset) };
                    self.control_out += 1;
                    @memcpy(self.tx[0..wire.frame.header_bytes], &try ch.encode());
                    off = wire.frame.header_bytes + cw2.offset;
                    self.input_credit += self.input_credit_pending;
                    self.input_credit_pending = 0;
                }
            }
            const rh = try call.stream.?.next(.server, .result, @intCast(n));
            try call.stream.?.accept(.server, rh);
            @memcpy(self.tx[off..][0..wire.frame.header_bytes], &try rh.encode());
            off += wire.frame.header_bytes;
            @memcpy(self.tx[off..][0..n], body[call.response_at..][0..n]);
            off += n;
            call.response_at += n;
            self.output_credit -= n;

            const eh = try call.stream.?.next(.server, .end, @intCast(term.len));
            try call.stream.?.accept(.server, eh);
            @memcpy(self.tx[off..][0..wire.frame.header_bytes], &try eh.encode());
            off += wire.frame.header_bytes;
            @memcpy(self.tx[off..][0..term.len], term);
            off += term.len;

            self.transfer = .{ .bytes = self.tx[0..off], .context = self, .finished = written };
            var transfer: ?*channels.Transfer = &self.transfer;
            try self.channel.send(&transfer);
            self.tx_busy = true;
            self.lock.lockUncancelable(self.io());
            call.end_sent = true;
            self.lock.unlock(self.io());
            self.reactor.cancel(&call.timer);
            if (!call.stream.?.wireClosed()) try self.reactor.arm(&call.timer, self.reactor.now() + self.plan.drain_ns);
            self.cursor = (i + 1) % self.calls.len;
            return;
        }
        if (self.input_credit_pending != 0) {
            const amount = self.input_credit_pending;
            try (wire.control.Credit{ .direction = .input, .stream = 0, .amount = amount }).write(&w);
            try self.emit(.credit, null, w.offset);
            self.input_credit_pending = 0;
            self.input_credit += amount;
            return;
        }
        if (!self.drain_sent and !self.revoked) {
            for (self.calls[0..self.active_limit]) |*call| if (call.available and !call.permit_issued and !call.reclaim_pending) {
                const ordinal = try std.math.add(u64, self.permit_sequence, 1);
                const permit = wire.control.Permit{ .ordinal = ordinal, .input_bytes = self.plan.input_bytes, .response_bytes = self.plan.response_bytes };
                try (wire.control.Credit{ .direction = .input, .stream = 0, .amount = 0, .permit = permit }).write(&w);
                try self.emit(.credit, null, w.offset);
                call.permit = permit;
                call.permit_issued = true;
                self.permit_sequence = ordinal;
                return;
            };
        }
        // Pass 2: Non-final or non-coalescable streaming `.result` frames (round-robin).
        for (0..self.calls.len) |offset| {
            const i = (self.cursor + offset) % self.calls.len;
            const call = &self.calls[i];
            if (call.available or call.end_sent or call.reclaim_pending) continue;
            self.lock.lockUncancelable(self.io());
            const response = call.response;
            self.lock.unlock(self.io());
            if (response == null or response.?.body == null) continue;
            const body = response.?.body.?;
            const n = @min(body.len - call.response_at, call.stream.?.result_credit, self.output_credit, self.plan.frame_bytes, self.hello.?.frame_bytes);
            if (n == 0) continue;
            try w.put(body[call.response_at..][0..n]);
            try self.emit(.result, call, n);
            call.response_at += n;
            self.output_credit -= n;
            self.cursor = (i + 1) % self.calls.len;
            return;
        }
        if (self.revoked) {
            var any_unsent_end = false;
            self.lock.lockUncancelable(self.io());
            for (self.calls) |*call| {
                if (!call.available and !call.end_sent) {
                    any_unsent_end = true;
                    break;
                }
            }
            self.lock.unlock(self.io());
            if (!any_unsent_end) {
                self.channel.close(error.Unauthorized);
                return;
            }
        }
        if (self.drain_sent) {
            var any_busy = false;
            self.lock.lockUncancelable(self.io());
            for (self.calls) |*call| {
                if (!call.available or call.reclaim_pending) {
                    any_busy = true;
                    break;
                }
            }
            self.lock.unlock(self.io());
            if (!any_busy) self.channel.close(error.ServerClosing);
        }
    }
    fn written(pointer: *anyopaque, failure: ?anyerror) void {
        const self: *Session = @ptrCast(@alignCast(pointer));
        self.tx_busy = false;
        if (failure == null) self.advance() catch |err| self.channel.close(err);
    }
    fn writable(_: *anyopaque) void {}
    fn ended(pointer: *anyopaque, _: ?anyerror) void {
        const self: *Session = @ptrCast(@alignCast(pointer));
        self.reactor.cancel(&self.handshake_timer);
        self.phase = .failed;
        self.lock.lockUncancelable(self.io());
        self.channel_closed = true;
        self.lock.unlock(self.io());
        for (self.calls) |*call| if (!call.available) {
            self.reactor.cancel(&call.timer);
            self.cancelCall(call, error.ConnectionClosed, .cancelled);
        };
        self.lock.lockUncancelable(self.io());
        self.postLocked();
        self.lock.unlock(self.io());
    }
    fn maybeDrained(self: *Session) void {
        if (!self.channel_closed) return;
        self.lock.lockUncancelable(self.io());
        if (self.auth_pending or self.command_pending or self.drain_notified or !self.network_released) {
            self.lock.unlock(self.io());
            return;
        }
        for (self.calls) |call| if (!call.available or call.reclaim_pending) {
            self.lock.unlock(self.io());
            return;
        };
        self.drain_notified = true;
        const observer = self.observer;
        if (observer == null) self.drained.set(self.io());
        self.lock.unlock(self.io());
        if (observer) |owner| owner.drained(owner.context); // Last access.
    }
    pub fn destroy(self: *Session) !void {
        if (!self.joined and !(self.observer != null and self.drain_notified)) return error.SessionInUse;
        self.reactor.release(&self.command);
        self.auth_credit.release();
        self.network_reclaim_credit.release();
        const a = self.environment.?.allocator();
        for (self.calls) |*call| {
            call.state_credit.release();
            call.reclaim_credit.release();
            if (call.principal_snap) |ps| {
                ps.release();
                call.principal_snap = null;
            }
            if (call.principal_iam_snap) |is| {
                is.release();
                call.principal_iam_snap = null;
            }
            if (call.identity_memory) |memory| a.free(memory);
            if (call.input_memory.len != 0 and (call.method == .iam_authenticate or call.method == .iam_put_user)) {
                std.crypto.secureZero(u8, call.input_memory);
            }
            a.free(call.input_memory);
        }
        if (self.auth_principal_snap) |ps| {
            ps.release();
            self.auth_principal_snap = null;
        }
        if (self.auth_iam_snap) |is| {
            is.release();
            self.auth_iam_snap = null;
        }
        if (self.principal_snap) |ps| {
            ps.release();
            self.principal_snap = null;
        }
        if (self.principal_iam_snap) |is| {
            is.release();
            self.principal_iam_snap = null;
        }
        a.free(self.calls);
        std.crypto.secureZero(u8, self.assembler.payload);
        a.free(self.assembler.payload);
        std.crypto.secureZero(u8, self.tx);
        a.free(self.tx);
        std.crypto.secureZero(u8, self.auth_input);
        a.free(self.auth_input);
        var lease = self.environment;
        a.destroy(self);
        envs.Lease.release(&lease);
    }
};

test "native_session openCall enforces active_limit across explicit/prepaid/cancelled calls while excluding post-wire-and-backend reclaim slots" {
    const a = std.testing.allocator;
    const io = std.testing.io;

    const env = try envs.Environment.create(a, io, null);
    defer env.destroy() catch unreachable;
    const reactor = try reactors.Reactor.create(env, .{
        .commands = 2,
        .watches = 0,
        .timers = 8,
        .stack_bytes = std.Thread.SpawnConfig.default_stack_size,
    });
    defer reactor.destroy();

    const Runner = struct {
        a: std.mem.Allocator,
        io: std.Io,
        env: *envs.Environment,
        cmd: reactors.Command = undefined,
        done: std.Io.Event = .unset,
        failure: ?anyerror = null,

        fn execCmd(ptr: *anyopaque, drv: *reactors.Reactor) void {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            defer {
                drv.release(&self.cmd);
                self.done.set(self.io);
            }
            self.execute(drv) catch |err| {
                self.failure = err;
            };
        }

        fn execute(self: *@This(), drv: *reactors.Reactor) !void {
            const plan = Plan{
                .active_calls = 2,
                .frame_bytes = wire.negotiation.minimum_frame_bytes,
                .input_bytes = 1024,
                .response_bytes = 1024,
                .handshake_ns = std.time.ns_per_s,
                .drain_ns = std.time.ns_per_s,
            };
            const calls = try self.a.alloc(Call, try Session.callCount(plan.active_calls));
            defer self.a.free(calls);

            const noop = struct {
                fn start(_: *anyopaque, _: *Call) void {}
                fn cancel(_: *anyopaque, _: *Call, _: anyerror) void {}
            };
            var dummy_ctx: u8 = 0;
            var lease: ?envs.Lease = try self.env.retain();
            defer envs.Lease.release(&lease);

            var sess = Session{
                .environment = lease,
                .reactor = drv,
                .state = undefined,
                .cpu = undefined,
                .reclaim = undefined,
                .config = undefined,
                .handler = .{ .context = &dummy_ctx, .start = noop.start, .cancel = noop.cancel },
                .identity = .{
                    .domain = @splat(0x11),
                    .server = 1,
                    .features = wire.negotiation.Features.mutation | wire.negotiation.Features.routes,
                    .route_revision = @splat(0x22),
                },
                .plan = plan,
                .calls = calls,
                .assembler = .{ .payload = &.{} },
                .tx = &.{},
                .auth_input = &.{},
                .principal = .{ .client = "test", .kinds = null },
                .hello = .{
                    .required_features = wire.negotiation.Features.mutation | wire.negotiation.Features.routes,
                    .optional_features = 0,
                    .expected_domain = null,
                    .frame_bytes = wire.negotiation.minimum_frame_bytes,
                    .receive_bytes = wire.negotiation.minimum_frame_bytes,
                    .active_calls = 2,
                },
                .phase = .ready,
                .active_limit = 2,
                .observer = null,
            };
            for (calls) |*c| {
                c.* = .{ .session = &sess, .input_memory = &.{} };
                c.timer = .{ .context = c, .handle = Call.expired };
            }
            defer for (calls) |*c| drv.cancel(&c.timer);

            const mkWireClosed = struct {
                fn build(id: u64) !wire.stream.Stream {
                    var st = try wire.stream.Stream.init(id, 0, 128, 0);
                    try st.accept(.client, .{ .kind = .open, .stream = id, .sequence = 0, .payload_bytes = 0 });
                    try st.accept(.client, .{ .kind = .finish_input, .stream = id, .sequence = 1, .payload_bytes = 0 });
                    try st.accept(.server, .{ .kind = .end, .stream = id, .sequence = 0, .payload_bytes = 0 });
                    try std.testing.expect(st.wireClosed());
                    return st;
                }
            }.build;
            const mkWireOpen = struct {
                fn build(id: u64) !wire.stream.Stream {
                    var st = try wire.stream.Stream.init(id, 16, 128, 16);
                    try st.accept(.client, .{ .kind = .open, .stream = id, .sequence = 0, .payload_bytes = 0 });
                    try st.accept(.server, .{ .kind = .end, .stream = id, .sequence = 0, .payload_bytes = 0 });
                    try std.testing.expect(!st.wireClosed());
                    return st;
                }
            }.build;

            const permit = wire.control.Permit{ .ordinal = 7, .input_bytes = 1024, .response_bytes = 1024 };
            var pbuf: [64]u8 = undefined;
            var pw = wire.bytes.Writer{ .bytes = &pbuf };
            try permit.write(&pw);
            var obuf: [128]u8 = undefined;
            var ow = wire.bytes.Writer{ .bytes = &obuf };
            try (wire.negotiation.Open{
                .method = .mutate,
                .identity = "req-1",
                .input_bytes = 32,
                .response_bytes = 128,
                .deadline_ns = std.time.ns_per_s,
                .permit = pbuf[0..pw.offset],
            }).write(&ow);
            const open_payload = obuf[0..ow.offset];

            const resetCall1 = struct {
                fn freeIdentity(alloc: std.mem.Allocator, c: *Call) void {
                    if (c.identity_memory) |mem| {
                        alloc.free(mem);
                        c.identity_memory = null;
                        c.identity = null;
                    }
                    if (c.input_memory.len != 0) {
                        alloc.free(c.input_memory);
                        c.input_memory = &.{};
                    }
                }
            }.freeIdentity;
            defer resetCall1(self.a, &calls[1]);

            // Setup slot 0 as 1 active live call (`live = 1`), slot 1 holding the server-issued prepaid permit.
            calls[0].available = false;
            calls[0].end_sent = false;
            calls[0].backend_finished = false;
            calls[0].stream = try mkWireOpen(1);

            // Case 1: Explicit slot (`calls[2]`) completed BOTH wire (`wireClosed()`) AND backend (`backend_finished`),
            // awaiting only async `reclaim_exec`. Prepaid open on `calls[1]` MUST SUCCEED (no spurious `.resource_exhausted`)!
            calls[2].available = false;
            calls[2].end_sent = true;
            calls[2].backend_finished = true;
            calls[2].stream = try mkWireClosed(2);
            try std.testing.expect(!calls[2].countsAsLive());
            calls[1].available = true;
            calls[1].permit_issued = true;
            calls[1].permit = permit;
            try sess.openCall(.{ .kind = .open, .stream = 10, .sequence = 0, .payload_bytes = @intCast(open_payload.len) }, open_payload);
            try std.testing.expect(calls[1].small_end == null);
            try std.testing.expect(!calls[1].available);
            drv.cancel(&calls[1].timer);
            resetCall1(self.a, &calls[1]);

            // Case 2: Explicit slot (`calls[2]`) is STILL LIVE (`!end_sent`). Now `live == 2 == active_limit`,
            // so prepaid open on `calls[1]` MUST be refused with `.resource_exhausted` (`[H-1]` strict active_limit)!
            calls[2].end_sent = false;
            try std.testing.expect(calls[2].countsAsLive());
            calls[1].available = true;
            calls[1].permit_issued = true;
            calls[1].permit = permit;
            calls[1].small_end = null;
            try sess.openCall(.{ .kind = .open, .stream = 11, .sequence = 0, .payload_bytes = @intCast(open_payload.len) }, open_payload);
            try std.testing.expect(calls[1].small_end != null);
            try std.testing.expectEqual(wire.types.Code.resource_exhausted, calls[1].small_end.?.code);
            drv.cancel(&calls[1].timer);
            resetCall1(self.a, &calls[1]);

            // Case 3: Explicit slot sent End and `wireClosed()` is true, BUT backend is STILL RUNNING (`!backend_finished`,
            // e.g. cancelled/timed-out work still executing per `docs/design/client-protocol.md:11,75`). MUST still count as live!
            calls[2].end_sent = true;
            calls[2].backend_finished = false;
            calls[2].stream = try mkWireClosed(3);
            try std.testing.expect(calls[2].countsAsLive());
            calls[1].available = true;
            calls[1].permit_issued = true;
            calls[1].permit = permit;
            calls[1].small_end = null;
            try sess.openCall(.{ .kind = .open, .stream = 12, .sequence = 0, .payload_bytes = @intCast(open_payload.len) }, open_payload);
            try std.testing.expect(calls[1].small_end != null);
            try std.testing.expectEqual(wire.types.Code.resource_exhausted, calls[1].small_end.?.code);
            drv.cancel(&calls[1].timer);
            resetCall1(self.a, &calls[1]);

            // Case 4: Explicit slot sent End and `backend_finished == true`, BUT `!stream.wireClosed()` (client input
            // not finished/closed yet). MUST still count as live!
            calls[2].end_sent = true;
            calls[2].backend_finished = true;
            calls[2].stream = try mkWireOpen(4);
            try std.testing.expect(calls[2].countsAsLive());
            calls[1].available = true;
            calls[1].permit_issued = true;
            calls[1].permit = permit;
            calls[1].small_end = null;
            try sess.openCall(.{ .kind = .open, .stream = 13, .sequence = 0, .payload_bytes = @intCast(open_payload.len) }, open_payload);
            try std.testing.expect(calls[1].small_end != null);
            try std.testing.expectEqual(wire.types.Code.resource_exhausted, calls[1].small_end.?.code);
            drv.cancel(&calls[1].timer);
            resetCall1(self.a, &calls[1]);
        }
    };

    var runner = Runner{ .a = a, .io = io, .env = env };
    runner.cmd = .{ .context = &runner, .run = Runner.execCmd };
    try reactor.reserve(&runner.cmd);
    var cmd_ptr: ?*reactors.Command = &runner.cmd;
    try reactor.post(&cmd_ptr);
    runner.done.waitUncancelable(io);
    if (runner.failure) |err| return err;
}

test "native_session GA-SEC-1 finish_input re-checks live credentials after pre-opened stream downgrade or revocation" {
    const a = std.testing.allocator;
    const io = std.testing.io;

    const sha = struct {
        fn of(s: []const u8) [32]u8 {
            var d: [32]u8 = undefined;
            std.crypto.hash.sha2.Sha256.hash(s, &d, .{});
            return d;
        }
    }.of;

    const env = try envs.Environment.create(a, io, null);
    defer env.destroy() catch unreachable;
    const reactor = try reactors.Reactor.create(env, .{
        .commands = 4,
        .watches = 0,
        .timers = 8,
        .stack_bytes = std.Thread.SpawnConfig.default_stack_size,
    });
    defer reactor.destroy();
    const state_plan = run.Plan{ .lane = .state, .workers = 1, .progress_nodes = 8, .data_nodes = 4 };
    const state_exec = try run.Executor.create(env, state_plan, try state_plan.stackBytes());
    defer {
        state_exec.close();
        state_exec.destroy();
    }

    const init_creds = [_]configuration.Credential{
        .{ .client = "preopen-user", .permissions = configuration.Permissions.read_write, .token_sha256 = sha("preopen-tok") },
    };
    const cfg = try configuration.Configuration.create(env, &init_creds, .{ .active = 2, .input_bytes = 256, .heap_bytes = 4096, .work_units = 2 }, 512);
    defer cfg.destroy();

    const Capture = struct {
        io: std.Io,
        called: std.atomic.Value(usize) = .init(0),
        saw_write: std.atomic.Value(bool) = .init(true),
        done: std.Io.Event = .unset,

        fn start(ptr: *anyopaque, call: *Call) void {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            self.saw_write.store(call.principal.allows(.write, "art"), .release);
            _ = self.called.fetchAdd(1, .release);
            self.done.set(self.io);
        }
        fn cancel(_: *anyopaque, _: *Call, _: anyerror) void {}
    };

    const Runner = struct {
        a: std.mem.Allocator,
        io: std.Io,
        env: *envs.Environment,
        state_exec: *run.Executor,
        cfg: *configuration.Configuration,
        cmd: reactors.Command = undefined,
        done: std.Io.Event = .unset,
        failure: ?anyerror = null,

        fn execCmd(ptr: *anyopaque, drv: *reactors.Reactor) void {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            defer {
                drv.release(&self.cmd);
                self.done.set(self.io);
            }
            self.execute(drv) catch |err| {
                self.failure = err;
            };
        }

        fn execute(self: *@This(), drv: *reactors.Reactor) !void {
            const plan = Plan{
                .active_calls = 2,
                .frame_bytes = wire.negotiation.minimum_frame_bytes,
                .input_bytes = 1024,
                .response_bytes = 1024,
                .handshake_ns = std.time.ns_per_s,
                .drain_ns = std.time.ns_per_s,
            };
            const calls = try self.a.alloc(Call, try Session.callCount(plan.active_calls));
            defer self.a.free(calls);

            var cap = Capture{ .io = self.io };
            var lease: ?envs.Lease = try self.env.retain();
            defer envs.Lease.release(&lease);

            const snap1 = self.cfg.retainCredentials();
            const match1 = try snap1.authenticateToken("preopen-tok");

            var sess = Session{
                .environment = lease,
                .reactor = drv,
                .state = self.state_exec,
                .cpu = undefined,
                .reclaim = undefined,
                .config = self.cfg,
                .handler = .{ .context = &cap, .start = Capture.start, .cancel = Capture.cancel },
                .identity = .{
                    .domain = @splat(0x33),
                    .server = 1,
                    .features = wire.negotiation.Features.mutation | wire.negotiation.Features.routes,
                    .route_revision = @splat(0x44),
                },
                .plan = plan,
                .calls = calls,
                .assembler = .{ .payload = &.{} },
                .tx = &.{},
                .auth_input = &.{},
                .principal = match1.principal,
                .principal_snap = snap1,
                .credential_digest = match1.token_sha256,
                .has_credential_digest = true,
                .hello = .{
                    .required_features = wire.negotiation.Features.mutation | wire.negotiation.Features.routes,
                    .optional_features = 0,
                    .expected_domain = null,
                    .frame_bytes = wire.negotiation.minimum_frame_bytes,
                    .receive_bytes = wire.negotiation.minimum_frame_bytes,
                    .active_calls = 2,
                },
                .phase = .ready,
                .active_limit = 2,
                .observer = null,
            };
            defer {
                for (calls) |*c| {
                    drv.cancel(&c.timer);
                    c.state_credit.release();
                    if (c.principal_snap) |ps| {
                        ps.release();
                        c.principal_snap = null;
                    }
                    if (c.principal_iam_snap) |is| {
                        is.release();
                        c.principal_iam_snap = null;
                    }
                    if (c.identity_memory) |m| self.a.free(m);
                }
                if (sess.principal_snap) |ps| {
                    ps.release();
                    sess.principal_snap = null;
                }
                if (sess.principal_iam_snap) |is| {
                    is.release();
                    sess.principal_iam_snap = null;
                }
            }
            for (calls) |*c| {
                c.* = .{ .session = &sess, .input_memory = &.{} };
                c.state_node = .{ .context = c, .run = Call.stateTurn };
                c.timer = .{ .context = c, .handle = Call.expired };
                try self.state_exec.reserve(&c.state_credit, .progress);
            }

            const mkOpen = struct {
                fn build(buf: []u8, id: []const u8) ![]const u8 {
                    var w = wire.bytes.Writer{ .bytes = buf };
                    try (wire.negotiation.Open{
                        .method = .mutate,
                        .identity = id,
                        .input_bytes = 0,
                        .response_bytes = 128,
                        .deadline_ns = 10 * std.time.ns_per_s,
                    }).write(&w);
                    return buf[0..w.offset];
                }
            }.build;

            // Case 1: Stream 1 pre-opened while principal has `read_write`, then live reload
            // downgrades principal to `read_only` BEFORE `.finish_input` arrives.
            // Backend MUST observe downgraded `allows(.write) == false`!
            var obuf1: [128]u8 = undefined;
            const op1 = try mkOpen(&obuf1, "preopen-1");
            try sess.openCall(.{ .kind = .open, .stream = 1, .sequence = 0, .payload_bytes = @intCast(op1.len) }, op1);
            try std.testing.expect(calls[2].principal.allows(.write, "art"));

            const downgraded = [_]configuration.Credential{
                .{ .client = "preopen-user", .permissions = configuration.Permissions.read_only, .token_sha256 = sha("preopen-tok") },
            };
            _ = try self.cfg.replaceCredentials(&downgraded);

            // Prevent `stateTurn` from touching unreserved `sess.command` during postLocked in synthetic test.
            sess.command_pending = true;
            try Session.delivered(&sess, .{ .kind = .finish_input, .stream = 1, .sequence = 1, .payload_bytes = 0 }, &.{});
            cap.done.waitUncancelable(self.io);
            // Wait until `stateTurn` finishes clearing `state_pending`.
            while (true) {
                sess.lock.lockUncancelable(self.io);
                const pend = calls[2].state_pending;
                sess.lock.unlock(self.io);
                if (!pend) break;
                try self.io.sleep(.fromMilliseconds(1), .awake);
            }
            try std.testing.expectEqual(@as(usize, 1), cap.called.load(.acquire));
            try std.testing.expect(!cap.saw_write.load(.acquire));

            // Reset explicit slot for Case 2: Stream 2 pre-opened before full token revocation!
            drv.cancel(&calls[2].timer);
            if (calls[2].identity_memory) |m| self.a.free(m);
            calls[2].identity_memory = null;
            calls[2].identity = null;
            if (calls[2].principal_snap) |ps| {
                ps.release();
                calls[2].principal_snap = null;
            }
            if (calls[2].principal_iam_snap) |is| {
                is.release();
                calls[2].principal_iam_snap = null;
            }
            calls[2].available = true;
            calls[2].stream = null;
            calls[2].small_end = null;

            var obuf2: [128]u8 = undefined;
            const op2 = try mkOpen(&obuf2, "preopen-2");
            try sess.openCall(.{ .kind = .open, .stream = 2, .sequence = 0, .payload_bytes = @intCast(op2.len) }, op2);
            try std.testing.expect(calls[2].small_end == null);

            // Revoke token completely BEFORE `.finish_input` arrives!
            _ = try self.cfg.replaceCredentials(&.{});
            try Session.delivered(&sess, .{ .kind = .finish_input, .stream = 2, .sequence = 1, .payload_bytes = 0 }, &.{});
            try std.testing.expect(calls[2].small_end != null);
            try std.testing.expectEqual(wire.types.Status.not_accepted, calls[2].small_end.?.status);
            try std.testing.expectEqual(wire.types.Code.unauthorized, calls[2].small_end.?.code);
            // Backend MUST NOT have been invoked for the revoked stream!
            try std.testing.expectEqual(@as(usize, 1), cap.called.load(.acquire));
        }
    };

    var runner = Runner{ .a = a, .io = io, .env = env, .state_exec = state_exec, .cfg = cfg };
    runner.cmd = .{ .context = &runner, .run = Runner.execCmd };
    try reactor.reserve(&runner.cmd);
    var cmd_ptr: ?*reactors.Command = &runner.cmd;
    try reactor.post(&cmd_ptr);
    runner.done.waitUncancelable(io);
    if (runner.failure) |err| return err;
}

test "ZS-376 resolveActAs audits impersonation_forbidden on downgrade and Call.captured is removed" {
    try std.testing.expect(!@hasDecl(Call, "captured"));
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const dir_path = try tmp.dir.realPathFileAlloc(io, ".", a);
    defer a.free(dir_path);
    const audit_path = try std.fmt.allocPrint(a, "{s}/act_as_audit.jsonl", .{dir_path});
    defer a.free(audit_path);

    var audit = try audit_log.AuditLog.init(a, io, 1, audit_path);
    defer audit.deinit();

    const non_impersonator = configuration.Principal{
        .management = false,
        .permissions = configuration.Permissions.read_only,
        .client = "downgraded-svc",
        .kinds = null,
        .cluster_perms = 0,
        .kind_rules = &.{},
    };
    const res = resolveActAs(non_impersonator, null, "user:alice", 0, "search", &audit);
    try std.testing.expect(res == .refused);
    try std.testing.expectEqual(wire.types.Code.forbidden, res.refused);
    audit.flush();

    const f = try std.Io.Dir.cwd().openFile(io, audit_path, .{});
    defer f.close(io);
    const len: usize = @intCast(try f.length(io));
    const raw = try a.alloc(u8, len);
    defer a.free(raw);
    _ = try f.readPositionalAll(io, raw, 0);
    try std.testing.expect(std.mem.indexOf(u8, raw, "impersonation_forbidden") != null);
    try std.testing.expect(std.mem.indexOf(u8, raw, "\"downgraded-svc\"") != null);
}
