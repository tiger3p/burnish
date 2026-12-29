//! Application-owned SDK: logical Calls, bounded endpoint pool and independent
//! wire Sessions. Core and product execution remain server responsibilities.
const std = @import("std");
const envs = @import("../runtime/environment.zig");
const budget = @import("../runtime/budget.zig");
const run = @import("../runtime/executor.zig");
const reactors = @import("../runtime/reactor.zig");
const tls = @import("../net/tls.zig");
const wire = @import("../protocol/client/root.zig");
const routing = wire.routing;
const sessions = @import("session.zig");
const requests = @import("request.zig");
const results = @import("result.zig");
const connections = @import("connection.zig");
const calls = @import("call.zig");
const routes = @import("routes.zig");
pub const Options = struct {
    endpoint: routing.Endpoint = .{ .host = "", .port = 0, .server_name = "" },
    /// Optional multi-seed bootstrap list (`ZS-288`). When non-empty, supersedes `endpoint`
    /// and enables automatic seed failover on initial bootstrap, peer drain, and disconnect.
    endpoints: []const routing.Endpoint = &.{},
    trust: tls.Trust,
    credential: []const u8,
    expected_domain: ?[16]u8,
    expected_client: ?[]const u8 = null,
    heap_bytes: usize,
    active_calls: usize,
    /// Endpoint lifetime limit; default allows one replacement beyond live Calls.
    connections: ?usize = null,
    /// Advisory route projection collect cap; Moved hints remain independently bounded.
    route_bytes: ?usize = null,
    frame_bytes: usize,
    worker_count: usize,
    stack_bytes: usize,
    handshake_ns: u64,
    drain_ns: u64,
    certificate_bytes: usize,
    /// Initial exponential backoff when all seeds are temporarily failing (default 50ms).
    reconnect_base_ns: u64 = 50 * std.time.ns_per_ms,
    /// Maximum capped exponential backoff between failover rounds (default 2s).
    reconnect_max_ns: u64 = 2 * std.time.ns_per_s,
    /// Default encoded input byte cap for builder and sync convenience calls (defaults to `frame_bytes`).
    default_input_limit: ?usize = null,
    /// Default response byte cap for sync convenience calls (defaults to `frame_bytes`).
    default_response_bytes: ?usize = null,
    /// Default observation deadline for sync convenience calls (defaults to 30 seconds).
    default_deadline_ns: ?u64 = null,
    /// Default JSON/Value nesting and node limits for mutation/ingest convenience calls.
    default_value_limits: wire.values.Limits = .{ .nodes = 4096, .depth = 32 },
};
const Counters = struct {
    prepaid_calls: u64 = 0,
    explicit_calls: u64 = 0,
    ready_wait_ns: u64 = 0,
    permit_wait_ns: u64 = 0,
    sent_frames: u64 = 0,
    received_frames: u64 = 0,
    sent_plaintext_bytes: u64 = 0,
    received_plaintext_bytes: u64 = 0,
    fn add(self: *Counters, session: *sessions.Session) void {
        inline for (.{ "prepaid_calls", "explicit_calls", "ready_wait_ns", "permit_wait_ns", "sent_frames", "received_frames" }) |field| {
            @field(self, field) +%= @field(session, field).load(.monotonic);
        }
        self.sent_plaintext_bytes +%= session.channel.sent_bytes.load(.monotonic);
        self.received_plaintext_bytes +%= session.channel.received_bytes.load(.monotonic);
    }
};
pub const LocalTransport = struct {
    context: *anyopaque,
    domain: [16]u8,
    call_capacity: usize = 64,
    default_input_limit: usize = 16 * 1024 * 1024,
    default_response_bytes: usize = 16 * 1024 * 1024,
    default_deadline_ns: u64 = 30 * std.time.ns_per_s,
    default_value_limits: wire.values.Limits = .{ .nodes = 4096, .depth = 32 },
    heap_bytes: usize = 128 * 1024 * 1024,
    call_fn: *const fn (ctx: *anyopaque, req: *requests.Request, opts: sessions.Options, out_env: *envs.Environment, cancelled: *std.atomic.Value(bool)) anyerror!*results.Result,
    ready_fn: ?*const fn (ctx: *anyopaque) bool = null,
};
const ActiveLocalCall = struct {
    ordinal: u64,
    cancelled: std.atomic.Value(bool) = .init(false),
    prev: ?*ActiveLocalCall = null,
    next: ?*ActiveLocalCall = null,
};
const LocalState = struct {
    ops: LocalTransport,
    active_calls: usize = 0,
    callbacks_running: usize = 0,
    active_head: ?*ActiveLocalCall = null,
    idle: std.Io.Condition = .init,
    completed_calls: u64 = 0,

    fn linkLocked(self: *LocalState, node: *ActiveLocalCall) void {
        node.prev = null;
        node.next = self.active_head;
        if (self.active_head) |head| head.prev = node;
        self.active_head = node;
    }

    fn unlinkLocked(self: *LocalState, node: *ActiveLocalCall) void {
        if (node.prev) |p| p.next = node.next else self.active_head = node.next;
        if (node.next) |n| n.prev = node.prev;
        node.prev = null;
        node.next = null;
    }
};
const NetworkState = struct {
    seeds: []Client.SeedState,
    active_seed: usize = 0,
    bootstrap_attempts: usize = 0,
    last_bootstrap_failure: ?anyerror = null,
    reconnect_base_ns: u64,
    reconnect_max_ns: u64,
    backoff_prng: std.Random.DefaultPrng,
    credential: []u8,
    driver: *reactors.Reactor,
    workers: *run.Executor,
    resolver: *run.Executor,
    tls: tls.Context,
    session_plan: sessions.Plan,
    entries: []connections.Entry,
    calls: []calls.Call,
    routes: routes.Cache,
    route_bytes: usize,
    route_requested: bool = false,
    use_sequence: u64 = 0,
    command: reactors.Command = undefined,
    command_pending: bool = false,
    callbacks_running: usize = 0,
    ready: std.Io.Event = .unset,
    drained: std.Io.Event = .unset,
    command_drained: bool = false,
    retired: Counters = .{},
};
pub const Transport = union(enum) {
    network: NetworkState,
    local: LocalState,
};
pub const Client = struct {
    /// Immutable logical-call capacity. Transport negotiates narrower per-peer
    /// limits independently and owns every submitted request through Closed.
    pub fn callCapacity(self: *const Client) usize {
        return switch (self.transport) {
            .local => |l| l.ops.call_capacity,
            // The last slot is owned by the route refresh and cannot be submitted
            // by an application, even when the refresh is idle.
            .network => |n| n.calls.len - 1,
        };
    }
    pub const SeedState = struct {
        endpoint: routing.Endpoint,
        consecutive_failures: u32 = 0,
        cooldown_until: i96 = 0,
    };
    pub const ChosenSeed = struct {
        index: usize,
        wait_until: ?i96,
    };
    allocator: std.mem.Allocator,
    root: *envs.Environment,
    memory: *envs.Environment,
    bound_domain: ?[16]u8,
    bound_client: ?[]u8,
    default_input_limit: usize,
    default_response_bytes: usize,
    default_deadline_ns: u64,
    default_value_limits: wire.values.Limits,
    generation: [16]u8,
    sequence: u64 = 0,
    lock: std.Io.Mutex = .init,
    ready_set: bool = false,
    initialization_failure: ?anyerror = null,
    closing: bool = false,
    joined: bool = false,
    resources_destroyed: bool = false,
    transport: Transport,
    pub fn seedCount(self: *const Client) usize {
        return switch (self.transport) {
            .local => 0,
            .network => |n| n.seeds.len,
        };
    }
    pub fn stackBytes(worker_count: usize) !usize {
        if (worker_count == 0) return error.InvalidClientPlan;
        // One readiness thread and one blocking resolver lane, independent of
        // endpoint/Call count. TLS and remote waits never occupy the resolver.
        return std.math.mul(usize, try std.math.add(usize, worker_count, 2), std.Thread.SpawnConfig.default_stack_size);
    }
    /// Create a zero-hop in-process `Client` bound to a local backend transport
    /// (0 TCP/TLS sockets, 0 reactor/worker threads, full `call_capacity` & cancel enforcement).
    pub fn createLocal(a: std.mem.Allocator, io: std.Io, transport: LocalTransport) !*Client {
        if (transport.heap_bytes == 0 or transport.default_input_limit == 0 or transport.default_response_bytes == 0 or transport.default_deadline_ns == 0 or transport.call_capacity == 0 or transport.default_value_limits.nodes == 0 or transport.default_value_limits.depth == 0) return error.InvalidClientPlan;
        const root = try envs.Environment.create(a, io, null);
        errdefer root.destroy() catch {};
        const memory = try budget.Budget.createEnvironment(root, transport.heap_bytes);
        errdefer memory.destroy() catch {};
        const self = try a.create(Client);
        errdefer a.destroy(self);
        var gen: [16]u8 = undefined;
        try io.randomSecure(&gen);
        self.* = .{
            .allocator = a,
            .root = root,
            .memory = memory,
            .bound_domain = transport.domain,
            .bound_client = null,
            .default_input_limit = transport.default_input_limit,
            .default_response_bytes = transport.default_response_bytes,
            .default_deadline_ns = transport.default_deadline_ns,
            .default_value_limits = transport.default_value_limits,
            .generation = gen,
            .ready_set = true,
            .transport = .{ .local = .{ .ops = transport } },
        };
        return self;
    }
    pub fn create(a: std.mem.Allocator, io: std.Io, options: Options) !*Client {
        if (options.endpoints.len != 0) {
            var single_matches = options.endpoint.host.len == 0 and options.endpoint.port == 0 and options.endpoint.server_name.len == 0;
            for (options.endpoints) |ep| {
                try ep.validate();
                if (!single_matches and ep.eql(options.endpoint)) single_matches = true;
            }
            if (!single_matches) return error.InvalidClientPlan;
        } else {
            try options.endpoint.validate();
        }
        if (options.reconnect_base_ns == 0 or options.reconnect_max_ns < options.reconnect_base_ns) return error.InvalidClientPlan;
        if (options.heap_bytes == 0 or options.active_calls == 0 or try stackBytes(options.worker_count) > options.stack_bytes) return error.InvalidClientPlan;
        const stream_capacity = try std.math.add(usize, options.active_calls, 1);
        const session_plan: sessions.Plan = .{ .active_calls = stream_capacity, .frame_bytes = options.frame_bytes, .handshake_ns = options.handshake_ns, .drain_ns = options.drain_ns };
        try session_plan.validate(options.credential);
        const connection_limit = options.connections orelse stream_capacity;
        const default_input_limit = options.default_input_limit orelse options.frame_bytes;
        const default_response_bytes = options.default_response_bytes orelse options.frame_bytes;
        const default_deadline_ns = options.default_deadline_ns orelse (30 * std.time.ns_per_s);
        if (connection_limit == 0 or options.route_bytes == 0 or default_input_limit == 0 or default_response_bytes == 0 or default_deadline_ns == 0 or options.default_value_limits.nodes == 0 or options.default_value_limits.depth == 0) return error.InvalidClientPlan;
        const root = try envs.Environment.create(a, io, null);
        errdefer root.destroy() catch unreachable;
        const memory = try budget.Budget.createEnvironment(root, options.heap_bytes);
        errdefer memory.destroy() catch unreachable;
        const self = try a.create(Client);
        errdefer a.destroy(self);

        // Deduplicate & clone bootstrap seed list inside the client budget.
        const raw_seeds: []const routing.Endpoint = if (options.endpoints.len != 0) options.endpoints else &.{options.endpoint};
        var unique_count: usize = 0;
        for (raw_seeds, 0..) |ep, i| {
            var dup = false;
            for (raw_seeds[0..i]) |prev| if (prev.eql(ep)) {
                dup = true;
                break;
            };
            if (!dup) unique_count += 1;
        }
        const seeds = try memory.allocator.alloc(SeedState, unique_count);
        errdefer memory.allocator.free(seeds);
        var cloned_seeds: usize = 0;
        errdefer for (seeds[0..cloned_seeds]) |s| connections.freeEndpoint(memory.allocator, s.endpoint);
        for (raw_seeds, 0..) |ep, i| {
            var dup = false;
            for (raw_seeds[0..i]) |prev| if (prev.eql(ep)) {
                dup = true;
                break;
            };
            if (dup) continue;
            seeds[cloned_seeds] = .{ .endpoint = try ep.clone(memory.allocator) };
            cloned_seeds += 1;
        }

        const credential = try memory.allocator.dupe(u8, options.credential);
        errdefer {
            std.crypto.secureZero(u8, credential);
            memory.allocator.free(credential);
        }
        const principal = if (options.expected_client) |v| try memory.allocator.dupe(u8, v) else null;
        errdefer if (principal) |v| memory.allocator.free(v);
        var context = try tls.Context.client(options.trust, options.certificate_bytes);
        errdefer context.deinit();
        const needs = try sessions.Session.needs(stream_capacity);
        const driver = try reactors.Reactor.create(memory, .{
            .watches = try std.math.mul(usize, needs.watches, connection_limit),
            .timers = try std.math.add(usize, try std.math.mul(usize, needs.timers, connection_limit), stream_capacity),
            .commands = try std.math.add(usize, try std.math.mul(usize, needs.commands, connection_limit), 1),
            .stack_bytes = std.Thread.SpawnConfig.default_stack_size,
        });
        errdefer driver.destroy();
        const worker_plan: run.Plan = .{ .lane = .cpu, .workers = options.worker_count, .data_nodes = 0, .progress_nodes = try std.math.add(usize, try std.math.mul(usize, needs.worker_nodes, connection_limit), stream_capacity) };
        const workers = try run.Executor.create(memory, worker_plan, try worker_plan.stackBytes());
        errdefer workers.destroy();
        const resolver = try run.Executor.create(memory, .{ .lane = .cpu, .workers = 1, .data_nodes = 0, .progress_nodes = connection_limit }, std.Thread.SpawnConfig.default_stack_size);
        errdefer resolver.destroy();
        const entries = try memory.allocator.alloc(connections.Entry, connection_limit);
        errdefer memory.allocator.free(entries);
        const call_storage = try memory.allocator.alloc(calls.Call, stream_capacity);
        errdefer memory.allocator.free(call_storage);
        var cache = try routes.Cache.init(memory.allocator, options.active_calls);
        errdefer cache.deinit(memory.allocator);
        var generation: [16]u8 = undefined;
        try io.randomSecure(&generation);
        const prng_seed = std.mem.readInt(u64, generation[0..8], .little);
        self.* = .{
            .allocator = a,
            .root = root,
            .memory = memory,
            .bound_domain = options.expected_domain,
            .bound_client = principal,
            .default_input_limit = default_input_limit,
            .default_response_bytes = default_response_bytes,
            .default_deadline_ns = default_deadline_ns,
            .default_value_limits = options.default_value_limits,
            .generation = generation,
            .transport = .{ .network = .{
                .seeds = seeds,
                .bootstrap_attempts = 1,
                .reconnect_base_ns = options.reconnect_base_ns,
                .reconnect_max_ns = options.reconnect_max_ns,
                .backoff_prng = std.Random.DefaultPrng.init(prng_seed),
                .credential = credential,
                .driver = driver,
                .workers = workers,
                .resolver = resolver,
                .tls = context,
                .session_plan = session_plan,
                .entries = entries,
                .calls = call_storage,
                .routes = cache,
                .route_bytes = options.route_bytes orelse options.frame_bytes,
            } },
        };
        var entries_initialized: usize = 0;
        errdefer for (entries[0..entries_initialized]) |*entry| entry.credit.release();
        for (entries) |*entry| {
            try entry.initialize(self);
            entries_initialized += 1;
        }
        var calls_initialized: usize = 0;
        errdefer for (call_storage[0..calls_initialized]) |*call| call.credit.release();
        for (call_storage) |*call| {
            try call.initialize(self);
            calls_initialized += 1;
        }
        const net = &self.transport.network;
        net.command = .{ .context = self, .run = commanded };
        try driver.reserve(&net.command);
        errdefer driver.release(&net.command);
        // No failure path follows dispatch; the resolver owns its admitted work.
        try entries[0].start(seeds[0].endpoint);
        return self;
    }
    pub const Statistics = struct { prepaid_calls: u64, explicit_calls: u64, ready_wait_ns: u64, permit_wait_ns: u64, sent_frames: u64, received_frames: u64, sent_plaintext_bytes: u64, received_plaintext_bytes: u64, heap: budget.Budget.Usage };
    pub fn statistics(self: *const Client) !Statistics {
        const c = @constCast(self);
        c.lock.lockUncancelable(c.root.io);
        defer c.lock.unlock(c.root.io);
        if (c.resources_destroyed) return error.ClientClosing;
        var totals: Counters = .{};
        switch (c.transport) {
            .local => |l| totals.prepaid_calls = l.completed_calls,
            .network => |n| {
                totals = n.retired;
                for (n.entries) |entry| if (entry.phase != .resolving) {
                    if (entry.session) |session| totals.add(session);
                };
            },
        }
        return .{ .prepaid_calls = totals.prepaid_calls, .explicit_calls = totals.explicit_calls, .ready_wait_ns = totals.ready_wait_ns, .permit_wait_ns = totals.permit_wait_ns, .sent_frames = totals.sent_frames, .received_frames = totals.received_frames, .sent_plaintext_bytes = totals.sent_plaintext_bytes, .received_plaintext_bytes = totals.received_plaintext_bytes, .heap = try budget.Budget.usage(c.memory) };
    }
    pub fn environment(self: *Client) *envs.Environment {
        return self.memory;
    }
    pub fn defaultInputLimit(self: *const Client) usize {
        return self.default_input_limit;
    }
    pub fn defaultCallOptions(self: *const Client) sessions.Options {
        return .{ .response_bytes = self.default_response_bytes, .deadline_ns = self.default_deadline_ns };
    }
    pub fn defaultValueLimits(self: *const Client) wire.values.Limits {
        return self.default_value_limits;
    }
    fn executeLocal(
        self: *Client,
        local: *LocalState,
        handle: *?*requests.Request,
        eff_opts: sessions.Options,
        out_ticket: ?*sessions.Ticket,
        hold_callback: bool,
    ) !sessions.Completion {
        const req = handle.* orelse return error.MissingRequest;
        if (eff_opts.response_bytes == 0 or eff_opts.deadline_ns == 0) return error.InvalidCallLimits;
        var active = ActiveLocalCall{ .ordinal = 0 };
        {
            self.lock.lockUncancelable(self.root.io);
            defer self.lock.unlock(self.root.io);
            if (self.closing or self.resources_destroyed) return error.ClientClosing;
            if (local.active_calls >= local.ops.call_capacity) return error.ActiveCallLimit;
            const ord = try std.math.add(u64, self.sequence, 1);
            self.sequence = ord;
            active.ordinal = ord;
            local.active_calls += 1;
            local.linkLocked(&active);
        }
        handle.* = null;
        if (out_ticket) |t| t.* = .{ .generation = self.generation, .ordinal = active.ordinal };
        defer {
            self.lock.lockUncancelable(self.root.io);
            local.unlinkLocked(&active);
            local.active_calls -= 1;
            local.completed_calls +%= 1;
            if (hold_callback) {
                local.callbacks_running += 1;
            } else if (local.active_calls == 0 and local.callbacks_running == 0) {
                local.idle.broadcast(self.root.io);
            }
            self.lock.unlock(self.root.io);
        }
        defer req.release();
        const res = local.ops.call_fn(local.ops.context, req, eff_opts, self.memory, &active.cancelled) catch |err| {
            const unknown = req.descriptor().method.mayChange() or req.descriptor().method == .lookup_request;
            return .{ .transport = .{ .cause = err, .outcome_unknown = unknown } };
        };
        return .{ .result = res };
    }
    /// Blocking wrapper around `submit` that preserves the exact `Completion`
    /// (including `transport.outcome_unknown` for write/ingest reobservation)
    /// and waits via `std.Io.Event` until `closed` fires. Rejects SDK callback
    /// threads with `error.SelfJoin` to prevent deadlock.
    pub fn callSyncCompletion(self: *Client, handle: *?*requests.Request, options: ?sessions.Options) !sessions.Completion {
        const eff_opts = options orelse self.defaultCallOptions();
        switch (self.transport) {
            .local => |*local| return self.executeLocal(local, handle, eff_opts, null, false),
            .network => {},
        }
        {
            self.lock.lockUncancelable(self.root.io);
            defer self.lock.unlock(self.root.io);
            if (self.closing or self.resources_destroyed) return error.ClientClosing;
        }
        try self.checkJoinThread();
        const SyncCtx = struct {
            io: std.Io,
            done: std.Io.Event = .unset,
            completion: ?sessions.Completion = null,
            fn onCompleted(ptr: *anyopaque, c: sessions.Completion) void {
                const ctx: *@This() = @ptrCast(@alignCast(ptr));
                ctx.completion = c;
            }
            fn onClosed(ptr: *anyopaque, _: sessions.Ticket) void {
                const ctx: *@This() = @ptrCast(@alignCast(ptr));
                ctx.done.set(ctx.io);
            }
        };
        var ctx = SyncCtx{ .io = self.root.io };
        _ = try self.submit(handle, eff_opts, .{
            .context = &ctx,
            .completed = SyncCtx.onCompleted,
            .closed = SyncCtx.onClosed,
        });
        ctx.done.waitUncancelable(self.root.io);
        return ctx.completion orelse error.ConnectionClosed;
    }
    /// Blocking convenience wrapper around `callSyncCompletion` returning the
    /// owned `*Result` (caller must call `res.release()`).
    ///
    /// When a state-changing transport failure leaves server commit state
    /// ambiguous (`transport.outcome_unknown == true`), returns
    /// `error.OutcomeUnknown` rather than a bare transport cause so callers
    /// never mistake a potentially committed mutation for a pre-send failure.
    /// Callers needing both `cause` and `outcome_unknown` should use
    /// `callSyncCompletion`.
    pub fn callSync(self: *Client, handle: *?*requests.Request, options: ?sessions.Options) !*results.Result {
        return switch (try self.callSyncCompletion(handle, options)) {
            .result => |res| res,
            .transport => |fail| if (fail.outcome_unknown) error.OutcomeUnknown else fail.cause,
        };
    }
    pub fn searchSync(self: *Client, input: wire.types.Search, options: ?sessions.Options) !*results.Result {
        var req: ?*requests.Request = try requests.Request.search(self.memory, input, self.default_input_limit);
        defer if (req) |r| r.release();
        return self.callSync(&req, options);
    }
    pub fn getEntitySync(self: *Client, input: wire.types.GetEntity, options: ?sessions.Options) !*results.Result {
        var req: ?*requests.Request = try requests.Request.getEntity(self.memory, input, self.default_input_limit);
        defer if (req) |r| r.release();
        return self.callSync(&req, options);
    }
    pub fn nextPageSync(self: *Client, input: wire.types.PageRequest, options: ?sessions.Options) !*results.Result {
        var req: ?*requests.Request = try requests.Request.nextPage(self.memory, input);
        defer if (req) |r| r.release();
        return self.callSync(&req, options);
    }
    pub fn closePageSync(self: *Client, cursor: []const u8, options: ?sessions.Options) !*results.Result {
        var req: ?*requests.Request = try requests.Request.closePage(self.memory, cursor);
        defer if (req) |r| r.release();
        return self.callSync(&req, options);
    }
    /// Blocking mutation convenience wrapper. Returns `error.OutcomeUnknown`
    /// if transport fails after transmission begins; callers needing
    /// `lookupSync` reobservation should construct and `retain()` a `*Request`
    /// via `MutationBuilder` or `Request.mutation` and call `callSync` /
    /// `callSyncCompletion`.
    pub fn mutateSync(self: *Client, header: wire.types.MutationHeader, identity: []const u8, body: ?*const wire.values.Value, options: ?sessions.Options) !*results.Result {
        var req: ?*requests.Request = try requests.Request.mutation(self.memory, header, identity, body, self.default_input_limit, self.default_value_limits);
        defer if (req) |r| r.release();
        return self.callSync(&req, options);
    }
    /// Blocking JSON mutation convenience wrapper. Validates identity and
    /// mutation header constraints before parsing JSON into the client budget.
    /// Returns `error.OutcomeUnknown` when commit state is ambiguous after send;
    /// callers needing `lookupSync` reobservation should retain a `*Request`
    /// built via `MutationBuilder.buildJsonForClient`.
    pub fn mutateJsonSync(self: *Client, header: wire.types.MutationHeader, identity: []const u8, json_body: ?[]const u8, options: ?sessions.Options) !*results.Result {
        if (identity.len == 0) return error.MissingRequestIdentity;
        var probe = wire.bytes.Writer{};
        try wire.methods.writeMutationPrefix(&probe, header, if (json_body != null) 0 else null);
        var req: ?*requests.Request = if (json_body) |raw| blk: {
            var doc = try wire.json.Document.parse(self.memory.allocator, raw, self.default_value_limits);
            defer doc.deinit();
            break :blk try requests.Request.mutation(self.memory, header, identity, &doc.value, self.default_input_limit, self.default_value_limits);
        } else try requests.Request.mutation(self.memory, header, identity, null, self.default_input_limit, self.default_value_limits);
        defer if (req) |r| r.release();
        return self.callSync(&req, options);
    }
    pub fn lookupSync(self: *Client, original: *const requests.Request, options: ?sessions.Options) !*results.Result {
        var req: ?*requests.Request = try requests.Request.lookup(self.memory, original, self.default_input_limit);
        defer if (req) |r| r.release();
        return self.callSync(&req, options);
    }
    pub fn routesSync(self: *Client, known_revision: ?[32]u8, options: ?sessions.Options) !*results.Result {
        var req: ?*requests.Request = try requests.Request.routes(self.memory, known_revision);
        defer if (req) |r| r.release();
        return self.callSync(&req, options);
    }
    pub fn ingestSync(self: *Client, input: wire.ingestion.Input, options: ?sessions.Options) !*results.Result {
        var req: ?*requests.Request = try requests.Request.ingest(self.memory, input, self.default_input_limit);
        defer if (req) |r| r.release();
        return self.callSync(&req, options);
    }
    pub fn appendIngestSync(self: *Client, header: wire.ingestion.AppendHeader, items: []const requests.Request.MutationInput, options: ?sessions.Options) !*results.Result {
        var req: ?*requests.Request = try requests.Request.appendIngest(self.memory, header, items, self.default_input_limit, self.default_value_limits);
        defer if (req) |r| r.release();
        return self.callSync(&req, options);
    }
    pub fn schemaSync(self: *Client, method: wire.types.Method, input: wire.schema.Input, options: ?sessions.Options) !*results.Result {
        var req: ?*requests.Request = try requests.Request.schema(self.memory, method, input, self.default_input_limit);
        defer if (req) |r| r.release();
        return self.callSync(&req, options);
    }
    pub fn layoutSync(self: *Client, method: wire.types.Method, input: wire.layout.Input, options: ?sessions.Options) !*results.Result {
        var req: ?*requests.Request = try requests.Request.layout(self.memory, method, input, self.default_input_limit);
        defer if (req) |r| r.release();
        return self.callSync(&req, options);
    }
    pub fn membershipSync(self: *Client, method: wire.types.Method, input: wire.membership.Input, options: ?sessions.Options) !*results.Result {
        var req: ?*requests.Request = try requests.Request.membership(self.memory, method, input, self.default_input_limit);
        defer if (req) |r| r.release();
        return self.callSync(&req, options);
    }
    pub fn ownerSync(self: *Client, method: wire.types.Method, input: wire.owner.Input, options: ?sessions.Options) !*results.Result {
        var req: ?*requests.Request = try requests.Request.handoff(self.memory, method, input, self.default_input_limit);
        defer if (req) |r| r.release();
        return self.callSync(&req, options);
    }
    pub fn backupSync(self: *Client, method: wire.types.Method, input: wire.backup.BackupInput, options: ?sessions.Options) !*results.Result {
        var req: ?*requests.Request = try requests.Request.backup(self.memory, method, input, self.default_input_limit);
        defer if (req) |r| r.release();
        return self.callSync(&req, options);
    }
    pub fn verifyBackupSync(self: *Client, input: wire.backup.VerifyInput, options: ?sessions.Options) !*results.Result {
        var req: ?*requests.Request = try requests.Request.verifyBackup(self.memory, input, self.default_input_limit);
        defer if (req) |r| r.release();
        return self.callSync(&req, options);
    }
    pub fn restoreSync(self: *Client, method: wire.types.Method, input: wire.backup.RestoreInput, options: ?sessions.Options) !*results.Result {
        var req: ?*requests.Request = try requests.Request.restore(self.memory, method, input, self.default_input_limit);
        defer if (req) |r| r.release();
        return self.callSync(&req, options);
    }
    pub fn byQuerySync(self: *Client, method: wire.types.Method, input: wire.lifecycle.ByQueryInput, options: ?sessions.Options) !*results.Result {
        var req: ?*requests.Request = try requests.Request.byQuery(self.memory, method, input, self.default_input_limit);
        defer if (req) |r| r.release();
        return self.callSync(&req, options);
    }
    pub fn rotateEncryptionKeySync(self: *Client, input: wire.lifecycle.RotateKeyInput, options: ?sessions.Options) !*results.Result {
        var req: ?*requests.Request = try requests.Request.rotateEncryptionKey(self.memory, input, self.default_input_limit);
        defer if (req) |r| r.release();
        return self.callSync(&req, options);
    }
    pub fn createCollectionSync(self: *Client, input: wire.collection.CreateInput, options: ?sessions.Options) !*results.Result {
        var req: ?*requests.Request = try requests.Request.createCollection(self.memory, input, self.default_input_limit);
        defer if (req) |r| r.release();
        return self.callSync(&req, options);
    }
    pub fn listCollectionsSync(self: *Client, input: wire.collection.ListInput, options: ?sessions.Options) !*results.Result {
        var req: ?*requests.Request = try requests.Request.listCollections(self.memory, input, self.default_input_limit);
        defer if (req) |r| r.release();
        return self.callSync(&req, options);
    }
    pub fn getCollectionSync(self: *Client, input: wire.collection.GetInput, options: ?sessions.Options) !*results.Result {
        var req: ?*requests.Request = try requests.Request.getCollection(self.memory, input, self.default_input_limit);
        defer if (req) |r| r.release();
        return self.callSync(&req, options);
    }
    pub fn updateCollectionSchemaSync(self: *Client, input: wire.collection.UpdateInput, options: ?sessions.Options) !*results.Result {
        var req: ?*requests.Request = try requests.Request.updateCollectionSchema(self.memory, input, self.default_input_limit);
        defer if (req) |r| r.release();
        return self.callSync(&req, options);
    }
    pub fn dropCollectionSync(self: *Client, input: wire.collection.DropInput, options: ?sessions.Options) !*results.Result {
        var req: ?*requests.Request = try requests.Request.dropCollection(self.memory, input, self.default_input_limit);
        defer if (req) |r| r.release();
        return self.callSync(&req, options);
    }
    pub fn analyzeTextSync(self: *Client, input: wire.collection.AnalyzeInput, options: ?sessions.Options) !*results.Result {
        var req: ?*requests.Request = try requests.Request.analyzeText(self.memory, input, self.default_input_limit);
        defer if (req) |r| r.release();
        return self.callSync(&req, options);
    }
    pub fn iamAuthenticateSync(self: *Client, input: wire.iam.AuthInput, options: ?sessions.Options) !*results.Result {
        var req: ?*requests.Request = try requests.Request.iamAuthenticate(self.memory, input, self.default_input_limit);
        defer if (req) |r| r.release();
        return self.callSync(&req, options);
    }
    pub fn iamWhoamiSync(self: *Client, input: wire.iam.DomainInput, options: ?sessions.Options) !*results.Result {
        var req: ?*requests.Request = try requests.Request.iamWhoami(self.memory, input, self.default_input_limit);
        defer if (req) |r| r.release();
        return self.callSync(&req, options);
    }
    pub fn iamListRolesSync(self: *Client, input: wire.iam.DomainInput, options: ?sessions.Options) !*results.Result {
        var req: ?*requests.Request = try requests.Request.iamListRoles(self.memory, input, self.default_input_limit);
        defer if (req) |r| r.release();
        return self.callSync(&req, options);
    }
    pub fn iamPutRoleSync(self: *Client, input: wire.iam.PutRoleInput, options: ?sessions.Options) !*results.Result {
        var req: ?*requests.Request = try requests.Request.iamPutRole(self.memory, input, self.default_input_limit);
        defer if (req) |r| r.release();
        return self.callSync(&req, options);
    }
    pub fn iamDeleteRoleSync(self: *Client, input: wire.iam.DeleteNameInput, options: ?sessions.Options) !*results.Result {
        var req: ?*requests.Request = try requests.Request.iamDeleteRole(self.memory, input, self.default_input_limit);
        defer if (req) |r| r.release();
        return self.callSync(&req, options);
    }
    pub fn iamListUsersSync(self: *Client, input: wire.iam.DomainInput, options: ?sessions.Options) !*results.Result {
        var req: ?*requests.Request = try requests.Request.iamListUsers(self.memory, input, self.default_input_limit);
        defer if (req) |r| r.release();
        return self.callSync(&req, options);
    }
    pub fn iamPutUserSync(self: *Client, input: wire.iam.PutUserInput, options: ?sessions.Options) !*results.Result {
        var req: ?*requests.Request = try requests.Request.iamPutUser(self.memory, input, self.default_input_limit);
        defer if (req) |r| r.release();
        return self.callSync(&req, options);
    }
    pub fn iamDeleteUserSync(self: *Client, input: wire.iam.DeleteNameInput, options: ?sessions.Options) !*results.Result {
        var req: ?*requests.Request = try requests.Request.iamDeleteUser(self.memory, input, self.default_input_limit);
        defer if (req) |r| r.release();
        return self.callSync(&req, options);
    }
    pub fn iamListApiKeysSync(self: *Client, input: wire.iam.DomainInput, options: ?sessions.Options) !*results.Result {
        var req: ?*requests.Request = try requests.Request.iamListApiKeys(self.memory, input, self.default_input_limit);
        defer if (req) |r| r.release();
        return self.callSync(&req, options);
    }
    pub fn iamCreateApiKeySync(self: *Client, input: wire.iam.CreateApiKeyInput, options: ?sessions.Options) !*results.Result {
        var req: ?*requests.Request = try requests.Request.iamCreateApiKey(self.memory, input, self.default_input_limit);
        defer if (req) |r| r.release();
        return self.callSync(&req, options);
    }
    pub fn iamRevokeApiKeySync(self: *Client, input: wire.iam.DeleteNameInput, options: ?sessions.Options) !*results.Result {
        var req: ?*requests.Request = try requests.Request.iamRevokeApiKey(self.memory, input, self.default_input_limit);
        defer if (req) |r| r.release();
        return self.callSync(&req, options);
    }
    pub fn adminClusterOverviewSync(self: *Client, input: wire.admin_obs.DomainInput, options: ?sessions.Options) !*results.Result {
        var req: ?*requests.Request = try requests.Request.adminClusterOverview(self.memory, input, self.default_input_limit);
        defer if (req) |r| r.release();
        return self.callSync(&req, options);
    }
    pub fn adminListJobsSync(self: *Client, input: wire.admin_obs.DomainInput, options: ?sessions.Options) !*results.Result {
        var req: ?*requests.Request = try requests.Request.adminListJobs(self.memory, input, self.default_input_limit);
        defer if (req) |r| r.release();
        return self.callSync(&req, options);
    }
    pub fn adminListBackupsSync(self: *Client, input: wire.admin_obs.ListBackupsInput, options: ?sessions.Options) !*results.Result {
        var req: ?*requests.Request = try requests.Request.adminListBackups(self.memory, input, self.default_input_limit);
        defer if (req) |r| r.release();
        return self.callSync(&req, options);
    }
    pub fn adminReadLogsSync(self: *Client, input: wire.admin_obs.ReadLogsInput, options: ?sessions.Options) !*results.Result {
        var req: ?*requests.Request = try requests.Request.adminReadLogs(self.memory, input, self.default_input_limit);
        defer if (req) |r| r.release();
        return self.callSync(&req, options);
    }
    pub fn awaitReady(self: *Client) !void {
        switch (self.transport) {
            .local => {
                self.lock.lockUncancelable(self.root.io);
                defer self.lock.unlock(self.root.io);
                if (self.resources_destroyed) return error.ClientClosing;
                return;
            },
            .network => |*net| {
                {
                    self.lock.lockUncancelable(self.root.io);
                    defer self.lock.unlock(self.root.io);
                    if (self.resources_destroyed) return error.ClientClosing;
                }
                try self.checkJoinThread();
                net.ready.waitUncancelable(self.root.io);
                self.lock.lockUncancelable(self.root.io);
                defer self.lock.unlock(self.root.io);
                if (self.initialization_failure) |err| return err;
            },
        }
    }
    pub fn awaitReadyTimeout(self: *Client, timeout_ns: u64) !void {
        {
            self.lock.lockUncancelable(self.root.io);
            defer self.lock.unlock(self.root.io);
            if (self.resources_destroyed) return error.ClientClosing;
            if (self.ready_set) {
                if (self.initialization_failure) |err| return err;
                return;
            }
        }
        const net = &self.transport.network;
        try self.checkJoinThread();
        if (timeout_ns == 0) return error.DeadlineExceeded;
        const dur_ns: i64 = @intCast(@min(timeout_ns, std.math.maxInt(i64)));
        net.ready.waitTimeout(self.root.io, .{
            .duration = .{ .raw = .fromNanoseconds(dur_ns), .clock = .awake },
        }) catch |err| switch (err) {
            error.Timeout => return error.DeadlineExceeded,
            else => return err,
        };
        self.lock.lockUncancelable(self.root.io);
        defer self.lock.unlock(self.root.io);
        if (self.initialization_failure) |err| return err;
    }
    pub fn submit(self: *Client, handle: *?*requests.Request, options: sessions.Options, observer: sessions.Observer) !sessions.Ticket {
        switch (self.transport) {
            .local => |*local| {
                var ticket: sessions.Ticket = undefined;
                const comp = try self.executeLocal(local, handle, options, &ticket, true);
                defer {
                    self.lock.lockUncancelable(self.root.io);
                    local.callbacks_running -= 1;
                    if (local.active_calls == 0 and local.callbacks_running == 0) {
                        local.idle.broadcast(self.root.io);
                    }
                    self.lock.unlock(self.root.io);
                }
                observer.completed(observer.context, comp);
                observer.closed(observer.context, ticket);
                return ticket;
            },
            .network => |*net| {
                const request = handle.* orelse return error.MissingRequest;
                if (options.response_bytes == 0 or options.deadline_ns == 0) return error.InvalidCallLimits;
                self.lock.lockUncancelable(self.root.io);
                defer self.lock.unlock(self.root.io);
                if (self.closing or self.resources_destroyed) return error.ClientClosing;
                const call = free: {
                    for (net.calls[0..self.callCapacity()]) |*call| if (!call.occupied) break :free call;
                    return error.ActiveCallLimit;
                };
                const ordinal = try std.math.add(u64, self.sequence, 1);
                const due = try std.math.add(i96, net.driver.now(), options.deadline_ns);
                const key = try requestKey(request);
                const hold = if (request.allocationEnvironment() != self.memory) try budget.Budget.Hold.acquire(self.memory, try request.heapBytes()) else null;
                call.captured(request, hold, key, ordinal, due, options, observer);
                self.sequence = ordinal;
                handle.* = null;
                self.postLocked();
                return .{ .generation = self.generation, .ordinal = ordinal };
            },
        }
    }
    pub fn cancel(self: *Client, ticket: sessions.Ticket) void {
        if (!std.mem.eql(u8, &ticket.generation, &self.generation)) return;
        self.lock.lockUncancelable(self.root.io);
        defer self.lock.unlock(self.root.io);
        if (self.resources_destroyed) return;
        switch (self.transport) {
            .local => |*local| {
                var cur = local.active_head;
                while (cur) |node| : (cur = node.next) {
                    if (node.ordinal == ticket.ordinal) {
                        node.cancelled.store(true, .release);
                        return;
                    }
                }
            },
            .network => |*net| {
                if (net.command_drained) return;
                for (net.calls) |*call| if (call.occupied and call.ordinal == ticket.ordinal and !call.completed and !call.finishing) {
                    call.cancel_cause = error.Cancelled;
                    self.postLocked();
                    return;
                };
            },
        }
    }
    pub fn domain(self: *const Client) ![16]u8 {
        const c = @constCast(self);
        c.lock.lockUncancelable(c.root.io);
        defer c.lock.unlock(c.root.io);
        if (c.resources_destroyed) return error.ClientClosing;
        if (!c.ready_set or c.initialization_failure != null) return error.ClientNotReady;
        return c.bound_domain.?;
    }
    /// Returns true if the client has completed initial domain binding and currently
    /// holds at least one live, authenticated, non-draining upstream session.
    pub fn hasReadySession(self: *const Client) bool {
        const c = @constCast(self);
        const LocalProbe = struct { state: *LocalState, rfn: *const fn (*anyopaque) bool, ctx: *anyopaque };
        const local_probe: ?LocalProbe = blk: {
            c.lock.lockUncancelable(c.root.io);
            defer c.lock.unlock(c.root.io);
            if (c.closing or c.resources_destroyed or !c.ready_set or c.initialization_failure != null) return false;
            switch (c.transport) {
                .local => |*l| {
                    const rfn = l.ops.ready_fn orelse return true;
                    l.callbacks_running += 1;
                    break :blk .{ .state = l, .rfn = rfn, .ctx = l.ops.context };
                },
                .network => |n| {
                    for (n.entries) |entry| {
                        if (entry.phase == .live) {
                            if (entry.session) |session| {
                                if (session.authenticated.load(.acquire) and session.isAccepting() and !session.isClosed()) {
                                    return true;
                                }
                            }
                        }
                    }
                    return false;
                },
            }
        };
        if (local_probe) |p| {
            defer {
                c.lock.lockUncancelable(c.root.io);
                p.state.callbacks_running -= 1;
                if (p.state.active_calls == 0 and p.state.callbacks_running == 0) {
                    p.state.idle.broadcast(c.root.io);
                }
                c.lock.unlock(c.root.io);
            }
            return p.rfn(p.ctx);
        }
        return false;
    }
    /// Non-blocking O(1) readiness probe that never waits on I/O and never consumes
    /// application `callCapacity()` slots: returns `true` immediately when a live
    /// authenticated session is ready, or schedules at most one background reconnect
    /// on the reserved internal route-refresh slot (`calls[calls.len - 1]`) when idle.
    pub fn checkOrKickReadySession(self: *Client) bool {
        const LocalProbe = struct { state: *LocalState, rfn: *const fn (*anyopaque) bool, ctx: *anyopaque };
        const local_probe: ?LocalProbe = blk: {
            self.lock.lockUncancelable(self.root.io);
            defer self.lock.unlock(self.root.io);
            if (self.closing or self.resources_destroyed or !self.ready_set or self.initialization_failure != null) return false;
            switch (self.transport) {
                .local => |*l| {
                    const rfn = l.ops.ready_fn orelse return true;
                    l.callbacks_running += 1;
                    break :blk .{ .state = l, .rfn = rfn, .ctx = l.ops.context };
                },
                .network => |*n| {
                    var any_connecting = false;
                    for (n.entries) |entry| {
                        switch (entry.phase) {
                            .resolving, .resolved => any_connecting = true,
                            .live => if (entry.session) |session| {
                                if (!session.isClosed() and session.isAccepting()) {
                                    if (session.authenticated.load(.acquire)) return true;
                                    any_connecting = true;
                                }
                            },
                            .empty, .retiring => {},
                        }
                    }
                    if (!any_connecting and !n.calls[n.calls.len - 1].occupied) {
                        n.route_requested = false;
                        self.postLocked();
                    }
                    return false;
                },
            }
        };
        if (local_probe) |p| {
            defer {
                self.lock.lockUncancelable(self.root.io);
                p.state.callbacks_running -= 1;
                if (p.state.active_calls == 0 and p.state.callbacks_running == 0) {
                    p.state.idle.broadcast(self.root.io);
                }
                self.lock.unlock(self.root.io);
            }
            return p.rfn(p.ctx);
        }
        return false;
    }
    pub fn close(self: *Client) void {
        self.lock.lockUncancelable(self.root.io);
        defer self.lock.unlock(self.root.io);
        if (self.resources_destroyed) return;
        switch (self.transport) {
            .local => |*local| {
                self.closing = true;
                var cur = local.active_head;
                while (cur) |node| : (cur = node.next) {
                    node.cancelled.store(true, .release);
                }
                local.idle.broadcast(self.root.io);
            },
            .network => |net| {
                if (net.command_drained) return;
                self.closing = true;
                self.postLocked();
            },
        }
    }
    fn checkJoinThread(self: *Client) !void {
        switch (self.transport) {
            .local => return,
            .network => |net| {
                if (net.workers.isCurrent() or net.resolver.isCurrent() or net.driver.id.load(.acquire) == std.Thread.getCurrentId()) return error.SelfJoin;
            },
        }
    }
    pub fn join(self: *Client) !void {
        if (self.resources_destroyed) return;
        switch (self.transport) {
            .local => |*local| {
                self.lock.lockUncancelable(self.root.io);
                defer self.lock.unlock(self.root.io);
                if (self.resources_destroyed) return;
                while (!self.closing or local.active_calls != 0 or local.callbacks_running != 0) {
                    local.idle.waitUncancelable(self.root.io, &self.lock);
                }
                self.joined = true;
            },
            .network => |*net| {
                try self.checkJoinThread();
                net.drained.waitUncancelable(self.root.io);
                self.joined = true;
            },
        }
    }
    pub fn destroy(self: *Client) !void {
        if (!self.joined) return error.ClientInUse;
        if (!self.resources_destroyed) {
            switch (self.transport) {
                .local => {},
                .network => |*net| {
                    for (net.calls) |*call| call.credit.release();
                    for (net.entries) |*entry| entry.credit.release();
                    net.workers.destroy();
                    net.resolver.destroy();
                    net.driver.release(&net.command);
                    net.driver.destroy();
                    net.tls.deinit();
                    net.routes.deinit(self.memory.allocator);
                    self.memory.allocator.free(net.calls);
                    self.memory.allocator.free(net.entries);
                    std.crypto.secureZero(u8, net.credential);
                    self.memory.allocator.free(net.credential);
                    if (self.bound_client) |principal| self.memory.allocator.free(principal);
                    for (net.seeds) |s| connections.freeEndpoint(self.memory.allocator, s.endpoint);
                    self.memory.allocator.free(net.seeds);
                },
            }
            self.resources_destroyed = true;
        }
        self.memory.destroy() catch |err| return if (err == error.EnvironmentInUse) error.ClientInUse else err;
        try self.root.destroy();
        self.allocator.destroy(self);
    }
    pub fn changed(pointer: *anyopaque) void {
        const self: *Client = @ptrCast(@alignCast(pointer));
        self.lock.lockUncancelable(self.root.io);
        self.postLocked();
        self.lock.unlock(self.root.io);
    }
    pub fn postLocked(self: *Client) void {
        const net = &self.transport.network;
        if (net.command_pending or net.command_drained) return;
        net.command_pending = true;
        var command: ?*reactors.Command = &net.command;
        net.driver.post(&command) catch @panic("reserved SDK pool command");
    }
    fn commanded(pointer: *anyopaque, _: *reactors.Reactor) void {
        const self: *Client = @ptrCast(@alignCast(pointer));
        var displaced: [32]*results.Result = undefined;
        var displaced_len: usize = 0;
        self.lock.lockUncancelable(self.root.io);
        self.transport.network.command_pending = false;
        self.advance(&displaced, &displaced_len);
        self.lock.unlock(self.root.io);
        for (displaced[0..displaced_len]) |res| res.release();
    }
    pub fn evictHintsLocked(self: *Client, target: routing.Endpoint, displaced: *[32]*results.Result, displaced_len: *usize) void {
        const net = &self.transport.network;
        if (net.routes.invalidateProjectionEndpoint(target)) |old_proj| {
            if (displaced_len.* < displaced.len) {
                displaced[displaced_len.*] = old_proj;
                displaced_len.* += 1;
            } else {
                old_proj.release();
            }
        }
        while (net.routes.invalidateHint(target)) |old| {
            if (displaced_len.* < displaced.len) {
                displaced[displaced_len.*] = old;
                displaced_len.* += 1;
            } else {
                old.release();
            }
        }
    }
    fn markEndpointHealthyLocked(self: *Client, ep: routing.Endpoint) void {
        const net = &self.transport.network;
        for (net.seeds, 0..) |*s, idx| {
            if (s.endpoint.eql(ep)) {
                s.consecutive_failures = 0;
                s.cooldown_until = 0;
                if (!self.ready_set or net.seeds[net.active_seed].consecutive_failures > 0) {
                    net.active_seed = idx;
                }
                return;
            }
        }
    }
    pub fn noteEntryFailureLocked(self: *Client, entry: *connections.Entry, now_ns: i96) void {
        if (entry.failure_noted) return;
        entry.failure_noted = true;
        if (entry.endpoint) |ep| self.markEndpointFailedLocked(ep, now_ns);
    }
    pub fn markEndpointFailedLocked(self: *Client, ep: routing.Endpoint, now_ns: i96) void {
        const net = &self.transport.network;
        var matched: ?usize = null;
        for (net.seeds, 0..) |*s, idx| {
            if (s.endpoint.eql(ep)) {
                matched = idx;
                s.consecutive_failures = s.consecutive_failures +| 1;
                const shift: u6 = @intCast(@min(s.consecutive_failures - 1, 10));
                const raw_delay: u64 = net.reconnect_base_ns <<| shift;
                const capped: u64 = @min(raw_delay, net.reconnect_max_ns);
                // Equal-jitter backoff in [capped/2, capped] avoids thundering-herd reconnects.
                const half = @max(capped / 2, 1);
                const jitter = net.backoff_prng.random().uintLessThan(u64, half + 1);
                s.cooldown_until = now_ns + @as(i96, @intCast(half + jitter));
                break;
            }
        }
        // Refresh topology projection / allow background reconnect whenever any peer fails.
        net.route_requested = false;
        if (net.seeds.len > 1) {
            if (matched) |idx| {
                if (idx == net.active_seed) {
                    const next = self.chooseSeedLocked(now_ns, ep);
                    net.active_seed = next.index;
                }
            }
        }
    }
    pub fn chooseSeedLocked(self: *const Client, now_ns: i96, avoid: ?routing.Endpoint) ChosenSeed {
        const net = &self.transport.network;
        const n = net.seeds.len;
        // 1. Prefer a ready (non-cooldown) seed distinct from `avoid`.
        for (0..n) |offset| {
            const idx = (net.active_seed + offset) % n;
            const s = net.seeds[idx];
            if (avoid) |av| if (s.endpoint.eql(av)) continue;
            if (s.cooldown_until <= now_ns) return .{ .index = idx, .wait_until = null };
        }
        // 2. Fall back to `avoid` itself if it is not in cooldown (e.g. single-seed).
        if (avoid) |av| {
            for (net.seeds, 0..) |s, idx| {
                if (s.endpoint.eql(av) and s.cooldown_until <= now_ns) return .{ .index = idx, .wait_until = null };
            }
        }
        // 3. All seeds are in backoff cooldown: pick the earliest cooldown expiration,
        //    preferring a seed distinct from `avoid` on ties.
        var best_idx: usize = net.active_seed;
        var best_until: i96 = net.seeds[best_idx].cooldown_until;
        for (0..n) |offset| {
            const idx = (net.active_seed + offset) % n;
            const s = net.seeds[idx];
            const is_avoid = if (avoid) |av| s.endpoint.eql(av) else false;
            const best_is_avoid = if (avoid) |av| net.seeds[best_idx].endpoint.eql(av) else false;
            if (s.cooldown_until < best_until or (s.cooldown_until == best_until and best_is_avoid and !is_avoid)) {
                best_idx = idx;
                best_until = s.cooldown_until;
            }
        }
        return .{ .index = best_idx, .wait_until = if (best_until > now_ns) best_until else null };
    }
    fn canFailoverPreSendLocked(self: *const Client, call: *const calls.Call, entry: *const connections.Entry, cause: anyerror, now_ns: i96) bool {
        const net = &self.transport.network;
        const failed_ep = entry.endpoint orelse return false;
        const has_alt_seed = net.seeds.len > 1 or (net.seeds.len == 1 and !failed_ep.eql(net.seeds[0].endpoint));
        if (!has_alt_seed or self.closing or call.cancel_cause != null or now_ns >= call.due) return false;
        if (!calls.connectionFailure(cause)) return false;
        const max_failovers: u16 = @intCast(@min(@as(usize, 32), @max(net.seeds.len * 3, 6)));
        return call.failover_attempts < max_failovers;
    }
    fn failoverPreSendLocked(self: *Client, call: *calls.Call, entry: *connections.Entry, now_ns: i96, displaced: *[32]*results.Result, displaced_len: *usize) void {
        const net = &self.transport.network;
        const failed_ep = entry.endpoint.?;
        self.noteEntryFailureLocked(entry, now_ns);
        self.evictHintsLocked(failed_ep, displaced, displaced_len);
        const chosen = self.chooseSeedLocked(now_ns, failed_ep);
        const next_ep = net.seeds[chosen.index].endpoint.clone(self.memory.allocator) catch |err| {
            call.fail(err);
            call.dispatchFinish();
            return;
        };
        call.detach();
        if (call.destination) |old| connections.freeEndpoint(self.memory.allocator, old);
        call.destination = next_ep;
        call.retry_at = chosen.wait_until;
        call.failover_attempts += 1;
        self.postLocked();
    }
    fn recordBootstrapFailureLocked(self: *Client, err: anyerror) void {
        const net = &self.transport.network;
        if (net.last_bootstrap_failure) |prev| {
            if (!calls.connectionFailure(prev) and calls.connectionFailure(err)) return;
        }
        net.last_bootstrap_failure = err;
    }
    fn advance(self: *Client, displaced: *[32]*results.Result, displaced_len: *usize) void {
        const net = &self.transport.network;
        const now_ns = net.driver.now();
        for (net.entries) |*entry| {
            if (entry.phase == .resolved) {
                if (entry.session) |session| {
                    entry.phase = .live;
                    session.start();
                } else {
                    self.noteEntryFailureLocked(entry, now_ns);
                    if (entry.endpoint) |ep| self.evictHintsLocked(ep, displaced, displaced_len);
                    if (!self.ready_set) self.recordBootstrapFailureLocked(entry.failure orelse error.ConnectionClosed);
                    entry.phase = .retiring;
                }
            }
            if (entry.phase == .live) {
                const session = entry.session.?;
                if (session.authenticated.load(.acquire)) {
                    if (!entry.auth_noted) {
                        entry.auth_noted = true;
                        if (entry.endpoint) |ep| self.markEndpointHealthyLocked(ep);
                    }
                    if (!self.ready_set) {
                        self.bound_domain = session.domain;
                        if (self.bound_client == null) self.bound_client = self.memory.allocator.dupe(u8, session.principal.?) catch |err| failed: {
                            self.initialization_failure = err;
                            break :failed null;
                        };
                        self.ready_set = true;
                        net.ready.set(self.root.io);
                    }
                }
                if (session.isClosed()) {
                    entry.failure = session.connection_failure orelse error.ConnectionClosed;
                    self.noteEntryFailureLocked(entry, now_ns);
                    if (entry.endpoint) |ep| self.evictHintsLocked(ep, displaced, displaced_len);
                    if (!self.ready_set) self.recordBootstrapFailureLocked(entry.failure.?);
                    entry.phase = .retiring;
                } else if (self.closing) {
                    entry.phase = .retiring;
                    session.close();
                } else if (!session.isAccepting()) {
                    if (!entry.drain_noted) {
                        entry.drain_noted = true;
                        self.noteEntryFailureLocked(entry, now_ns);
                        if (entry.endpoint) |ep| self.evictHintsLocked(ep, displaced, displaced_len);
                    }
                    if (entry.users == 0) {
                        entry.phase = .retiring;
                        session.close();
                    }
                }
            }
            if (!self.ready_set and entry.phase == .retiring) {
                if (net.last_bootstrap_failure == null) {
                    net.last_bootstrap_failure = entry.failure orelse error.ClientClosing;
                }
            }
        }
        if (self.ready_set and self.initialization_failure == null and !self.closing and !net.route_requested and !net.calls[net.calls.len - 1].occupied) {
            net.route_requested = true;
            if (requests.Request.routes(self.memory, null)) |request| {
                const call = &net.calls[net.calls.len - 1];
                call.captured(request, null, null, 0, now_ns + net.session_plan.handshake_ns, .{ .response_bytes = net.route_bytes, .deadline_ns = net.session_plan.handshake_ns }, null);
            } else |_| {}
        }
        for (net.calls) |*call| {
            if (!call.occupied or call.finishing) continue;
            if (self.closing and !call.completed) call.cancel_cause = error.ClientClosing;
            if (call.retry_at) |rt| {
                if (now_ns >= rt) call.retry_at = null;
            }
            if (call.completed) net.driver.cancel(&call.timer);
            if (!call.completed and call.cancel_cause == null) {
                const target_due = if (call.retry_at) |rt| @min(rt, call.due) else call.due;
                if (call.timer.index == null or call.timer.due != target_due) {
                    net.driver.arm(&call.timer, target_due) catch |err| {
                        call.cancel_cause = err;
                        self.postLocked();
                    };
                }
            }
            if (call.cancel_cause) |cause| {
                if (call.attempt) |ticket| call.connection.?.session.?.cancel(ticket) else call.fail(cause);
            }
            if (call.attempt != null or call.completion_running) continue;
            if (call.completed or call.pending != null) {
                call.dispatchFinish();
                continue;
            }
            if (!self.ready_set) continue;
            if (self.initialization_failure) |failure| {
                call.fail(failure);
                call.dispatchFinish();
                continue;
            }
            if (call.retry_at != null) continue;
            if (call.connection == null) {
                const entry = self.select(call, now_ns) catch |err| {
                    call.fail(err);
                    call.dispatchFinish();
                    continue;
                };
                if (entry == null) {
                    // Re-arm timer immediately if `select()` set a backoff `retry_at`.
                    if (call.retry_at) |rt| {
                        const target_due = @min(rt, call.due);
                        if (call.timer.index == null or call.timer.due != target_due) {
                            net.driver.arm(&call.timer, target_due) catch |err| {
                                call.cancel_cause = err;
                                self.postLocked();
                            };
                        }
                    }
                    continue;
                }
                call.connection = entry;
                entry.?.users += 1;
            }
            const entry = call.connection.?;
            if (entry.failure) |failure| {
                if (self.canFailoverPreSendLocked(call, entry, failure, now_ns)) {
                    self.failoverPreSendLocked(call, entry, now_ns, displaced, displaced_len);
                    continue;
                }
                call.fail(failure);
                call.dispatchFinish();
                continue;
            }
            if (entry.phase != .live or !entry.session.?.authenticated.load(.acquire)) continue;
            if (!entry.session.?.isAccepting()) {
                if (self.canFailoverPreSendLocked(call, entry, error.SessionClosing, now_ns)) {
                    self.failoverPreSendLocked(call, entry, now_ns, displaced, displaced_len);
                    continue;
                }
                call.fail(error.SessionClosing);
                call.dispatchFinish();
                continue;
            }
            const remaining = call.due - net.driver.now();
            if (remaining <= 0) {
                call.fail(error.DeadlineExceeded);
                call.dispatchFinish();
                continue;
            }
            var request: ?*requests.Request = call.request.?.retain() catch |err| {
                call.fail(err);
                call.dispatchFinish();
                continue;
            };
            var options = call.options;
            options.deadline_ns = @intCast(remaining);
            call.attempt = entry.session.?.submitAccounted(&request, options, call.observe()) catch |err| {
                request.?.release();
                if (err == error.SessionClosing and self.canFailoverPreSendLocked(call, entry, err, now_ns)) {
                    self.failoverPreSendLocked(call, entry, now_ns, displaced, displaced_len);
                    continue;
                }
                call.fail(err);
                call.dispatchFinish();
                continue;
            };
        }
        for (net.entries) |*entry| if (entry.phase == .retiring and entry.users == 0) {
            if (entry.session) |session| {
                if (!session.joinIfDrained()) continue;
                net.retired.add(session);
                session.destroy() catch @panic("drained SDK session");
                entry.session = null;
            }
            entry.clear();
            // A waiting Call or bootstrap failover may need this just-returned slot.
            self.postLocked();
        };
        // Multi-seed bootstrap progression: rotate across distinct seeds with zero delay
        // until one authenticates or all seeds fail.
        if (!self.ready_set) {
            var any_active = false;
            for (net.entries) |entry| if (entry.phase != .empty) {
                any_active = true;
                break;
            };
            if (!any_active) {
                if (!self.closing and net.bootstrap_attempts < net.seeds.len) {
                    const next_seed = net.seeds[net.bootstrap_attempts].endpoint;
                    net.bootstrap_attempts += 1;
                    net.entries[0].start(next_seed) catch |err| {
                        self.initialization_failure = err;
                        self.ready_set = true;
                        net.ready.set(self.root.io);
                    };
                } else {
                    self.initialization_failure = net.last_bootstrap_failure orelse error.ClientClosing;
                    self.ready_set = true;
                    net.ready.set(self.root.io);
                }
            }
        }
        if (self.closing and net.callbacks_running == 0 and !net.command_pending) {
            for (net.calls) |call| if (call.occupied) return;
            for (net.entries) |entry| if (entry.phase != .empty) return;
            net.command_drained = true;
            net.drained.set(self.root.io);
        }
    }
    fn select(self: *Client, call: *calls.Call, now_ns: i96) !?*connections.Entry {
        const net = &self.transport.network;
        var target: routing.Endpoint = undefined;
        var has_explicit_target = false;
        if (call.destination) |dest| {
            target = dest;
            has_explicit_target = true;
        } else if (call.key) |key| {
            if (net.routes.target(key)) |endpoint| {
                target = endpoint;
                has_explicit_target = true;
            } else {
                for (net.entries) |*entry| if (entry.phase == .live and entry.session.?.isAccepting() and net.routes.local(key, entry.session.?.generation)) return self.used(entry);
            }
        }
        if (!has_explicit_target) {
            const chosen = self.chooseSeedLocked(now_ns, null);
            if (chosen.wait_until) |wt| {
                call.retry_at = wt;
                return null;
            }
            target = net.seeds[chosen.index].endpoint;
        }
        // Least-loaded multi-socket selection: reuse an idle live connection when available,
        // otherwise scale up to `connections` sockets for the same endpoint under concurrent load
        // and balance across all live sockets by fewest active users (tie-breaking round-robin).
        var best_live: ?*connections.Entry = null;
        var live_for_target: usize = 0;
        var pending_match: ?*connections.Entry = null;
        var empty_slot: ?*connections.Entry = null;
        for (net.entries) |*entry| {
            if (entry.phase == .empty) {
                if (empty_slot == null) empty_slot = entry;
            } else if (entry.phase == .resolving or entry.phase == .resolved) {
                if (entry.endpoint.?.eql(target) and pending_match == null) pending_match = entry;
            } else if (entry.phase == .live and entry.session.?.isAccepting()) {
                if (entry.endpoint.?.eql(target)) {
                    if (!entry.session.?.authenticated.load(.acquire)) {
                        if (pending_match == null) pending_match = entry;
                    } else {
                        live_for_target += 1;
                        if (best_live == null or entry.users < best_live.?.users or (entry.users == best_live.?.users and entry.used < best_live.?.used)) {
                            best_live = entry;
                        }
                    }
                }
            }
        }
        if (best_live) |entry| {
            const max_per_target: usize = @max(@as(usize, 1), net.entries.len / @max(net.seeds.len, 1));
            if (call.internal or entry.users < 2 or live_for_target >= max_per_target or empty_slot == null or pending_match != null) return self.used(entry);
            try empty_slot.?.start(target);
            return self.used(empty_slot.?);
        }
        if (pending_match) |entry| return self.used(entry);
        if (empty_slot) |entry| {
            try entry.start(target);
            return self.used(entry);
        }
        var oldest: ?*connections.Entry = null;
        for (net.entries) |*entry| if (entry.phase == .live and entry.users == 0 and (oldest == null or entry.used < oldest.?.used)) {
            oldest = entry;
        };
        if (oldest) |entry| {
            entry.phase = .retiring;
            entry.session.?.close();
        }
        return null;
    }
    fn used(self: *Client, entry: *connections.Entry) *connections.Entry {
        const net = &self.transport.network;
        net.use_sequence +%= 1;
        entry.used = net.use_sequence;
        return entry;
    }
};
fn requestKey(request: *requests.Request) !?routes.Key {
    const method = request.descriptor().method;
    if (method != .mutate and method != .lookup_request) return null;
    const bytes = request.bytes();
    const input = if (method == .lookup_request) bytes[0 .. bytes.len - 32] else bytes;
    const mutation = try wire.methods.readMutation(input);
    return .{ .kind = mutation.header.key.kind, .digest = try routing.entityDigest(mutation.header.key) };
}

test "ZS-382 Client.evictHintsLocked evicts projection and >32 hints without truncation or leaks" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    const root = try envs.Environment.create(a, io, null);
    defer root.destroy() catch unreachable;

    const dead_ep = routing.Endpoint{ .host = "10.0.0.9", .port = 18942, .server_name = "dead" };
    const live_ep = routing.Endpoint{ .host = "10.0.0.2", .port = 18942, .server_name = "live" };

    const makeMoved = struct {
        fn build(env: *envs.Environment, node_id: u64, ep: routing.Endpoint) !*results.Result {
            var meta_buf: [128]u8 = undefined;
            var mw = wire.bytes.Writer{ .bytes = &meta_buf };
            try wire.methods.writeTarget(&mw, .{ .node = node_id, .endpoint = ep });
            var end_buf: [256]u8 = undefined;
            var ew = wire.bytes.Writer{ .bytes = &end_buf };
            try (wire.negotiation.End{
                .status = .not_accepted,
                .code = .moved,
                .metadata = meta_buf[0..mw.offset],
            }).write(&ew);
            var body: ?results.Body = null;
            return results.Result.createTakeBody(env, .{ .method = .mutate, .identity = null, .original_digest = null }, @splat(1), end_buf[0..ew.offset], &body);
        }
    }.build;

    const dead_res = try makeMoved(root, 9, dead_ep);
    defer dead_res.release();
    const live_res = try makeMoved(root, 2, live_ep);
    defer live_res.release();

    var proj_body: ?results.Body = .{ .memory = try a.alloc(u8, 256), .used = 0 };
    var rw = wire.bytes.Writer{ .bytes = proj_body.?.memory };
    const route_entries = [_]routing.Projection.Entry{.{
        .kind = "doc",
        .first = 0,
        .last = std.math.maxInt(u64),
        .destination = .{ .node = 9, .endpoint = dead_ep },
    }};
    try (routing.Projection{ .revision = @splat(1), .routes = &route_entries }).write(&rw);
    proj_body.?.used = rw.offset;
    var proj_end_buf: [128]u8 = undefined;
    var pew = wire.bytes.Writer{ .bytes = &proj_end_buf };
    try (wire.negotiation.End{ .status = .observed, .code = .ok }).write(&pew);
    const proj_res = try results.Result.createTakeBody(root, .{ .method = .get_routes, .identity = null, .original_digest = null }, @splat(1), proj_end_buf[0..pew.offset], &proj_body);
    defer proj_res.release();

    var client: Client = undefined;
    client.transport = .{ .network = undefined };
    client.transport.network.routes = try routes.Cache.init(a, 64);
    defer client.transport.network.routes.deinit(a);

    // Install projection + 40 dead hints + 1 live hint.
    if (try client.transport.network.routes.install(proj_res, @splat(1))) |old| old.release();
    for (0..40) |i| {
        var dig: [32]u8 = @splat(0);
        std.mem.writeInt(u64, dig[0..8], @intCast(i + 1), .big);
        if (try client.transport.network.routes.moved(.{ .kind = "doc", .digest = dig }, dead_res)) |old| old.release();
    }
    var live_dig: [32]u8 = @splat(0);
    std.mem.writeInt(u64, live_dig[0..8], 999, .big);
    if (try client.transport.network.routes.moved(.{ .kind = "doc", .digest = live_dig }, live_res)) |old| old.release();

    var displaced: [32]*results.Result = undefined;
    var displaced_len: usize = 0;
    client.evictHintsLocked(dead_ep, &displaced, &displaced_len);
    for (displaced[0..displaced_len]) |r| r.release();

    // All 40 dead hints AND the projection must be evicted; the live hint must remain.
    try std.testing.expectEqual(@as(?*results.Result, null), client.transport.network.routes.projection);
    for (0..40) |i| {
        var dig: [32]u8 = @splat(0);
        std.mem.writeInt(u64, dig[0..8], @intCast(i + 1), .big);
        try std.testing.expectEqual(@as(?routing.Endpoint, null), client.transport.network.routes.target(.{ .kind = "doc", .digest = dig }));
    }
    const kept = client.transport.network.routes.target(.{ .kind = "doc", .digest = live_dig }) orelse return error.TestUnexpectedResult;
    try std.testing.expect(kept.eql(live_ep));
}
