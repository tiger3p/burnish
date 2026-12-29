//! Stable C ABI shared library (`libburnish_client`) over `burnish_client` SDK (`ZS-268`).
//!
//! Boundary invariant (`AGENTS.md §1`, `CONTRACT-CLIENT`, `DESIGN-ZIG-SDK`):
//! - Imports ONLY `std` and `burnish_client` (zero `http_gateway`, `src/core/`, or `src/product/` imports).
//! - Preserves native TLS framing, route cache, bounded receive-credit backpressure,
//!   `auto_reobserve`, pre-send `RequestKey`, `lookup_request`, and `outcome_unknown`.
//! - Zero extra wrapper allocation for `burnish_result_t*` (`@ptrCast(*sdk.Result)`) so async
//!   `completed` callbacks can never fail with OOM or drop a `*sdk.Result` lease.
const std = @import("std");
const sdk = @import("burnish_client");
const dsl = sdk.dsl;
const json_fmt = sdk.json_fmt;
const result_json = sdk.result_json;
const wire = sdk.protocol;

pub const abi_version: u32 = 1;

const c_alloc = if (@import("builtin").is_test) std.testing.allocator else std.heap.c_allocator;

pub const Status = enum(c_int) {
    ok = 0,
    invalid_arg = 1,
    out_of_memory = 2,
    not_ready = 3,
    closing = 4,
    active_call_limit = 5,
    input_too_large = 6,
    invalid_json = 7,
    invalid_dsl = 8,
    outcome_unknown = 9,
    deadline_exceeded = 10,
    transport = 11,
    self_join = 12,
    leaked_leases = 13,
    internal = 14,
    _,
};

pub const Operation = enum(c_int) {
    put = 1,
    patch = 2,
    delete = 3,
    _,
};

pub const Existence = enum(c_int) {
    any = 0,
    missing = 1,
    present = 2,
    _,
};

pub const CompletionKind = enum(c_int) {
    result = 1,
    transport_error = 2,
    _,
};

pub const ResultKind = enum(c_int) {
    unknown = 0,
    mutation = 1,
    lookup = 2,
    search = 3,
    page_closed = 4,
    routes = 5,
    ingest = 6,
    failure = 7,
    entity = 8,
    schema = 9,
    layout = 10,
    membership = 11,
    owner = 12,
    backup = 13,
    verify_backup = 14,
    restore = 15,
    by_query = 16,
    rotate_key = 17,
    collection = 18,
    collections = 19,
    collection_get = 20,
    collection_update = 21,
    collection_drop = 22,
    analyze = 23,
    iam_auth = 24,
    iam_principal = 25,
    iam_roles = 26,
    iam_role = 27,
    iam_users = 28,
    iam_user = 29,
    iam_api_keys = 30,
    iam_api_key_created = 31,
    iam_deleted = 32,
    admin_cluster = 33,
    admin_jobs = 34,
    admin_backups = 35,
    admin_logs = 36,
    _,
};

pub const Endpoint = extern struct {
    host: ?[*:0]const u8,
    port: u16,
    server_name: ?[*:0]const u8,
};

pub const ClientOptions = extern struct {
    struct_size: u32,
    host: ?[*:0]const u8,
    port: u16,
    server_name: ?[*:0]const u8,
    trust_pem_file: ?[*:0]const u8,
    credential: ?[*]const u8,
    credential_len: usize,
    expected_domain_hex: ?[*:0]const u8,
    expected_client: ?[*:0]const u8,
    heap_bytes: usize,
    active_calls: usize,
    connections: usize,
    frame_bytes: usize,
    worker_count: usize,
    handshake_ns: u64,
    drain_ns: u64,
    certificate_bytes: usize,
    default_input_limit: usize,
    default_response_bytes: usize,
    default_deadline_ns: u64,
    endpoints: ?[*]const Endpoint,
    endpoint_count: usize,
};

pub const CallOptions = extern struct {
    struct_size: u32,
    response_bytes: usize,
    deadline_ns: u64,
    auto_reobserve: bool,
};

pub const MutationCond = extern struct {
    existence: Existence,
    revision_hex: ?[*:0]const u8,
    incarnation_hex: ?[*:0]const u8,
    schema_constraint_hex: ?[*:0]const u8,
};

pub const Ticket = extern struct {
    generation: [16]u8,
    ordinal: u64,
};

pub const Completion = extern struct {
    kind: CompletionKind,
    result: ?*anyopaque,
    transport_status: Status,
    outcome_unknown: bool,
};

pub const CompletedFn = *const fn (?*anyopaque, Completion) callconv(.c) void;
pub const ClosedFn = *const fn (?*anyopaque, Ticket) callconv(.c) void;

pub const Observer = extern struct {
    context: ?*anyopaque,
    completed: ?CompletedFn,
    closed: ?ClosedFn,
};

pub const Statistics = extern struct {
    prepaid_calls: u64,
    explicit_calls: u64,
    ready_wait_ns: u64,
    permit_wait_ns: u64,
    sent_frames: u64,
    received_frames: u64,
    sent_plaintext_bytes: u64,
    received_plaintext_bytes: u64,
    heap_used_bytes: usize,
    heap_limit_bytes: usize,
};

const ClientHandle = struct {
    io_threaded: std.Io.Threaded,
    client: *sdk.Client,
};

const RequestHandle = struct {
    req: *sdk.Request,
    key_owned: ?[:0]u8,
};

const AsyncBridge = struct {
    observer: Observer,

    fn onCompleted(ptr: *anyopaque, comp: sdk.Completion) void {
        const self: *AsyncBridge = @ptrCast(@alignCast(ptr));
        if (self.observer.completed) |cb| {
            cb(self.observer.context, toCCompletion(comp));
        } else {
            switch (comp) {
                .result => |res| res.release(),
                .transport => {},
            }
        }
    }

    fn onClosed(ptr: *anyopaque, ticket: sdk.Ticket) void {
        const self: *AsyncBridge = @ptrCast(@alignCast(ptr));
        const obs = self.observer;
        c_alloc.destroy(self);
        if (obs.closed) |cb| {
            cb(obs.context, .{ .generation = ticket.generation, .ordinal = ticket.ordinal });
        }
    }
};

fn mapError(err: anyerror) Status {
    return switch (err) {
        error.OutOfMemory => .out_of_memory,
        error.ClientNotReady, error.NotAuthenticated => .not_ready,
        error.ClientClosing, error.SessionClosing, error.ChannelClosing, error.DriverClosing, error.ConnectionDraining => .closing,
        error.ActiveCallLimit, error.PermitLimit => .active_call_limit,
        error.InputTooLarge, error.ValueLimitExceeded, error.ValueTooLong, error.FrameTooLarge, error.OutputTooLarge => .input_too_large,
        error.InvalidDsl, error.DslTooDeep, error.InvalidSearchRequest, error.InvalidByQueryRequest, error.InvalidQuery, error.InvalidQueryGraph, error.InvalidVector, error.InvalidValuePlan, error.InvalidRelationPlan, error.InvalidSearchMode, error.OffsetsNotIndexed, error.FieldNotStored, error.InvalidExplanation => .invalid_dsl,
        error.SyntaxError, error.UnexpectedToken, error.UnexpectedEndOfInput, error.DuplicateField, error.JsonTooDeep, error.UnknownField, error.InvalidNumber, error.InvalidDecimal, error.InvalidUtf8, error.UnexpectedCharacter, error.NonIntegralNumber => .invalid_json,
        error.OutcomeUnknown => .outcome_unknown,
        error.DeadlineExceeded, error.AuthenticationDeadlineExceeded, error.DrainDeadlineExceeded, error.ConnectionTimedOut => .deadline_exceeded,
        error.SelfJoin => .self_join,
        error.ClientInUse, error.EnvironmentInUse, error.SessionInUse, error.ChannelInUse => .leaked_leases,
        error.Overflow, error.InvalidClientPlan, error.InvalidSessionPlan, error.InvalidChannelPlan, error.InvalidTlsLimits, error.InvalidTlsEndpoint, error.InvalidEndpoint, error.InvalidHex, error.InvalidEntityKey, error.InvalidIdentity, error.InvalidMutationBody, error.InvalidCondition, error.InvalidCursor, error.StaleCursor, error.InvalidPageRequest, error.InvalidPageSize, error.InvalidIngestInput, error.InvalidBulkItem, error.InvalidByQueryResult, error.InvalidLifecycleRequest, error.InvalidLifecycleResult, error.MissingBody, error.MissingRequestIdentity, error.ExpectedMutationRequest, error.EmptyInputPage, error.EmptyIngestKinds, error.EmptyIngestKind, error.InvalidCallLimits, error.MissingRequest, error.ReferenceOverflow, error.InvalidLimits, error.MissingCredential, error.InvalidOperation, error.InvalidPrincipal, error.WrongDomain, error.InvalidDirection, error.InvalidFields, error.MissingField, error.InvalidSearchResult, error.InvalidEntityMetadata => .invalid_arg,
        error.ConnectionClosed, error.ConnectionResetByPeer, error.ConnectionRefused, error.BrokenPipe, error.HostUnreachable, error.NetworkUnreachable, error.NoAddressReturned, error.SocketFailure, error.SocketCreateFailed, error.SocketFlagsFailed, error.SocketOptionFailed, error.SocketStatusFailed, error.ChannelClosed, error.ChannelCapacity, error.TlsFailed, error.TlsTransportFailed, error.TlsPeerClosed, error.TlsTrustFailed, error.TlsContextFailed, error.TlsConfigurationFailed, error.TlsCertificateFailed, error.TlsClosedDuringHandshake, error.TlsConnectionFailed, error.TlsHandshakeFailed, error.TlsNotReady, error.InvalidHandshake, error.PrincipalChanged, error.Cancelled, error.UnexpectedClose, error.UnexpectedFrame, error.MissingConnection, error.MissingRoute, error.MissingRoutes, error.RouteLoop, error.ReobservationNotAccepted, error.UnsupportedCapability, error.UnsupportedVersion => .transport,
        else => .internal,
    };
}

fn toCCompletion(comp: sdk.Completion) Completion {
    return switch (comp) {
        .result => |res| blk: {
            const unknown = switch (res.value()) {
                .failure => |f| f.outcome_unknown,
                else => false,
            };
            break :blk .{
                .kind = .result,
                .result = @ptrCast(res),
                .transport_status = .ok,
                .outcome_unknown = unknown,
            };
        },
        .transport => |fail| blk: {
            const mapped = mapError(fail.cause);
            break :blk .{
                .kind = .transport_error,
                .result = null,
                .transport_status = if (mapped == .internal) .transport else mapped,
                .outcome_unknown = fail.outcome_unknown,
            };
        },
    };
}

fn cSlice(ptr: ?[*]const u8, len: usize) ?[]const u8 {
    if (len == 0) return "";
    const p = ptr orelse return null;
    return p[0..len];
}

fn allocCString(bytes: []const u8) !struct { ptr: [*:0]u8, len: usize } {
    const raw = std.c.malloc(bytes.len + 1) orelse return error.OutOfMemory;
    const dst: [*]u8 = @ptrCast(raw);
    if (bytes.len != 0) @memcpy(dst[0..bytes.len], bytes);
    dst[bytes.len] = 0;
    return .{ .ptr = @ptrCast(dst), .len = bytes.len };
}

fn dupeKeyZ(key: []const u8) ![:0]u8 {
    const buf = try c_alloc.allocSentinel(u8, key.len, 0);
    @memcpy(buf, key);
    return buf;
}

fn parseHexOptional(comptime N: usize, zstr: ?[*:0]const u8) !?[N]u8 {
    const p = zstr orelse return null;
    return try json_fmt.decodeHexFixed(N, std.mem.span(p));
}

// ============================================================================
// Exported C ABI Symbols
// ============================================================================

pub export fn burnish_client_abi_version() callconv(.c) u32 {
    return abi_version;
}

pub export fn burnish_status_message(status: Status) callconv(.c) [*:0]const u8 {
    return switch (status) {
        .ok => "ok",
        .invalid_arg => "invalid_arg",
        .out_of_memory => "out_of_memory",
        .not_ready => "not_ready",
        .closing => "closing",
        .active_call_limit => "active_call_limit",
        .input_too_large => "input_too_large",
        .invalid_json => "invalid_json",
        .invalid_dsl => "invalid_dsl",
        .outcome_unknown => "outcome_unknown",
        .deadline_exceeded => "deadline_exceeded",
        .transport => "transport",
        .self_join => "self_join",
        .leaked_leases => "leaked_leases",
        .internal => "internal",
        _ => "unknown",
    };
}

pub export fn burnish_client_options_init(out_options: ?*ClientOptions) callconv(.c) void {
    const o = out_options orelse return;
    o.* = .{
        .struct_size = @sizeOf(ClientOptions),
        .host = null,
        .port = 0,
        .server_name = null,
        .trust_pem_file = null,
        .credential = null,
        .credential_len = 0,
        .expected_domain_hex = null,
        .expected_client = null,
        .heap_bytes = 32 * 1024 * 1024,
        .active_calls = 32,
        .connections = 4,
        .frame_bytes = 64 * 1024,
        .worker_count = 2,
        .handshake_ns = 10 * std.time.ns_per_s,
        .drain_ns = 5 * std.time.ns_per_s,
        .certificate_bytes = 64 * 1024,
        .default_input_limit = 512 * 1024,
        .default_response_bytes = 512 * 1024,
        .default_deadline_ns = 30 * std.time.ns_per_s,
        .endpoints = null,
        .endpoint_count = 0,
    };
}

pub export fn burnish_client_create(options: ?*const ClientOptions, out_client: ?*?*anyopaque) callconv(.c) Status {
    const out = out_client orelse return .invalid_arg;
    out.* = null;
    const opts = options orelse return .invalid_arg;
    if (opts.struct_size != @sizeOf(ClientOptions)) return .invalid_arg;

    const default_server_name: ?[]const u8 = if (opts.server_name) |sn| blk: {
        const s = std.mem.span(sn);
        if (s.len == 0) return .invalid_arg;
        break :blk s;
    } else null;

    var multi_eps: ?[]wire.routing.Endpoint = null;
    defer if (multi_eps) |slice| c_alloc.free(slice);
    var single_ep: wire.routing.Endpoint = .{ .host = "", .port = 0, .server_name = "" };

    if (opts.endpoint_count != 0) {
        const raw_ptr = opts.endpoints orelse return .invalid_arg;
        const eps = c_alloc.alloc(wire.routing.Endpoint, opts.endpoint_count) catch return .out_of_memory;
        multi_eps = eps;
        for (raw_ptr[0..opts.endpoint_count], 0..) |ep, idx| {
            const hz = ep.host orelse return .invalid_arg;
            const h = std.mem.span(hz);
            if (h.len == 0 or ep.port == 0) return .invalid_arg;
            const sn = if (ep.server_name) |snz| blk: {
                const s = std.mem.span(snz);
                if (s.len == 0) return .invalid_arg;
                break :blk s;
            } else (default_server_name orelse h);
            eps[idx] = .{ .host = h, .port = ep.port, .server_name = sn };
        }
    } else {
        const host_z = opts.host orelse return .invalid_arg;
        const host = std.mem.span(host_z);
        if (host.len == 0 or opts.port == 0) return .invalid_arg;
        single_ep = .{ .host = host, .port = opts.port, .server_name = default_server_name orelse host };
    }

    const trust: @FieldType(sdk.Options, "trust") = if (opts.trust_pem_file) |trust_z| blk: {
        const tp = std.mem.span(trust_z);
        if (tp.len == 0) return .invalid_arg;
        break :blk .{ .file = tp };
    } else .system;
    const cred = cSlice(opts.credential, opts.credential_len) orelse return .invalid_arg;
    if (cred.len == 0) return .invalid_arg;
    if (opts.worker_count == 0 or opts.heap_bytes == 0 or opts.active_calls == 0 or opts.frame_bytes == 0) return .invalid_arg;

    const expected_domain = parseHexOptional(16, opts.expected_domain_hex) catch |err| return mapError(err);
    const expected_client: ?[]const u8 = if (opts.expected_client) |ec| blk: {
        const s = std.mem.span(ec);
        if (s.len == 0) return .invalid_arg;
        break :blk s;
    } else null;

    const stack_bytes = sdk.Client.stackBytes(opts.worker_count) catch |err| return mapError(err);

    const handle = c_alloc.create(ClientHandle) catch return .out_of_memory;
    var handle_ok = false;
    defer if (!handle_ok) c_alloc.destroy(handle);

    // Use `init_single_threaded` (`have_signal_handler = false`) so creating or
    // destroying native clients never mutates host-process `SIGPIPE`/`SIGIO`.
    handle.io_threaded = .init_single_threaded;
    handle.io_threaded.allocator = c_alloc;
    defer if (!handle_ok) handle.io_threaded.deinit();

    const sdk_opts = sdk.Options{
        .endpoint = single_ep,
        .endpoints = multi_eps orelse &.{},
        .trust = trust,
        .credential = cred,
        .expected_domain = expected_domain,
        .expected_client = expected_client,
        .heap_bytes = opts.heap_bytes,
        .active_calls = opts.active_calls,
        .connections = if (opts.connections == 0) null else opts.connections,
        .frame_bytes = opts.frame_bytes,
        .worker_count = opts.worker_count,
        .stack_bytes = stack_bytes,
        .handshake_ns = if (opts.handshake_ns == 0) 10 * std.time.ns_per_s else opts.handshake_ns,
        .drain_ns = if (opts.drain_ns == 0) 5 * std.time.ns_per_s else opts.drain_ns,
        .certificate_bytes = if (opts.certificate_bytes == 0) 64 * 1024 else opts.certificate_bytes,
        .default_input_limit = if (opts.default_input_limit == 0) null else opts.default_input_limit,
        .default_response_bytes = if (opts.default_response_bytes == 0) null else opts.default_response_bytes,
        .default_deadline_ns = if (opts.default_deadline_ns == 0) null else opts.default_deadline_ns,
    };

    handle.client = sdk.Client.create(c_alloc, handle.io_threaded.io(), sdk_opts) catch |err| return mapError(err);
    handle_ok = true;
    out.* = @ptrCast(handle);
    return .ok;
}

fn clientFromOpaque(ptr: ?*anyopaque) ?*ClientHandle {
    return @ptrCast(@alignCast(ptr orelse return null));
}

fn clientFromConstOpaque(ptr: ?*const anyopaque) ?*const ClientHandle {
    return @ptrCast(@alignCast(ptr orelse return null));
}

fn reqFromOpaque(ptr: ?*anyopaque) ?*RequestHandle {
    return @ptrCast(@alignCast(ptr orelse return null));
}

fn reqFromConstOpaque(ptr: ?*const anyopaque) ?*const RequestHandle {
    return @ptrCast(@alignCast(ptr orelse return null));
}

fn resFromOpaque(ptr: ?*anyopaque) ?*sdk.Result {
    return @ptrCast(@alignCast(ptr orelse return null));
}

fn resFromConstOpaque(ptr: ?*const anyopaque) ?*const sdk.Result {
    return @ptrCast(@alignCast(ptr orelse return null));
}

pub export fn burnish_client_await_ready(client_ptr: ?*anyopaque) callconv(.c) Status {
    const h = clientFromOpaque(client_ptr) orelse return .invalid_arg;
    h.client.awaitReady() catch |err| return mapError(err);
    return .ok;
}

pub export fn burnish_client_domain_hex(client_ptr: ?*const anyopaque, out_hex: ?*[33]u8) callconv(.c) Status {
    const h = clientFromConstOpaque(client_ptr) orelse return .invalid_arg;
    const dst = out_hex orelse return .invalid_arg;
    const dom = h.client.domain() catch |err| return mapError(err);
    _ = json_fmt.encodeHexBuf(dst[0..32], &dom);
    dst[32] = 0;
    return .ok;
}

pub export fn burnish_client_call_capacity(client_ptr: ?*const anyopaque) callconv(.c) usize {
    const h = clientFromConstOpaque(client_ptr) orelse return 0;
    return h.client.callCapacity();
}

pub export fn burnish_client_statistics(client_ptr: ?*const anyopaque, out_stats: ?*Statistics) callconv(.c) Status {
    const h = clientFromConstOpaque(client_ptr) orelse return .invalid_arg;
    const dst = out_stats orelse return .invalid_arg;
    const st = h.client.statistics() catch |err| return mapError(err);
    dst.* = .{
        .prepaid_calls = st.prepaid_calls,
        .explicit_calls = st.explicit_calls,
        .ready_wait_ns = st.ready_wait_ns,
        .permit_wait_ns = st.permit_wait_ns,
        .sent_frames = st.sent_frames,
        .received_frames = st.received_frames,
        .sent_plaintext_bytes = st.sent_plaintext_bytes,
        .received_plaintext_bytes = st.received_plaintext_bytes,
        .heap_used_bytes = st.heap.used,
        .heap_limit_bytes = st.heap.limit,
    };
    return .ok;
}

pub export fn burnish_client_close(client_ptr: ?*anyopaque) callconv(.c) void {
    const h = clientFromOpaque(client_ptr) orelse return;
    h.client.close();
}

pub export fn burnish_client_join(client_ptr: ?*anyopaque) callconv(.c) Status {
    const h = clientFromOpaque(client_ptr) orelse return .invalid_arg;
    h.client.join() catch |err| return mapError(err);
    return .ok;
}

pub export fn burnish_client_destroy(client_ptr: ?*anyopaque) callconv(.c) Status {
    const h = clientFromOpaque(client_ptr) orelse return .invalid_arg;
    // Propagates `BURNISH_ERR_LEAKED_LEASES` without freeing `h` if any Request/Result
    // lease is still held so callers can release leaked handles and retry destroy.
    h.client.destroy() catch |err| return mapError(err);
    h.io_threaded.deinit();
    c_alloc.destroy(h);
    return .ok;
}

fn wrapRequest(req: *sdk.Request, key_opt: ?[]const u8) !*RequestHandle {
    errdefer req.release();
    const key_owned: ?[:0]u8 = if (key_opt) |k| try dupeKeyZ(k) else null;
    errdefer if (key_owned) |ko| c_alloc.free(ko);
    const rh = try c_alloc.create(RequestHandle);
    rh.* = .{ .req = req, .key_owned = key_owned };
    return rh;
}

pub export fn burnish_request_mutation_json(
    client_ptr: ?*anyopaque,
    op: Operation,
    kind_ptr: ?[*]const u8,
    kind_len: usize,
    key_ptr: ?[*]const u8,
    key_len: usize,
    request_key_ptr: ?[*]const u8,
    request_key_len: usize,
    cond_ptr: ?*const MutationCond,
    body_json_ptr: ?[*]const u8,
    body_json_len: usize,
    out_req: ?*?*anyopaque,
) callconv(.c) Status {
    const out = out_req orelse return .invalid_arg;
    out.* = null;
    const h = clientFromOpaque(client_ptr) orelse return .invalid_arg;
    const kind = cSlice(kind_ptr, kind_len) orelse return .invalid_arg;
    const key = cSlice(key_ptr, key_len) orelse return .invalid_arg;
    if (kind.len == 0 or key.len == 0 or !std.unicode.utf8ValidateSlice(kind) or !std.unicode.utf8ValidateSlice(key)) {
        return .invalid_arg;
    }

    const domain = h.client.domain() catch |err| return mapError(err);

    if (request_key_ptr == null and request_key_len != 0) return .invalid_arg;
    var gen_buf: [32]u8 = undefined;
    const req_key: []const u8 = if (request_key_len > 0) blk: {
        const rk = request_key_ptr.?[0..request_key_len];
        if (!std.unicode.utf8ValidateSlice(rk)) return .invalid_arg;
        break :blk rk;
    } else blk: {
        var rand_bytes: [16]u8 = undefined;
        h.io_threaded.io().randomSecure(&rand_bytes) catch return .internal;
        break :blk json_fmt.encodeHexBuf(&gen_buf, &rand_bytes);
    };

    var mb = switch (op) {
        .put => sdk.MutationBuilder.put(domain, kind, key, req_key),
        .patch => sdk.MutationBuilder.patch(domain, kind, key, req_key),
        .delete => sdk.MutationBuilder.delete(domain, kind, key, req_key),
        else => return .invalid_arg,
    };

    if (cond_ptr) |cond| {
        const ex: wire.types.Existence = switch (cond.existence) {
            .any => .any,
            .missing => .missing,
            .present => .present,
            else => return .invalid_arg,
        };
        mb = mb.withExistence(ex);
        if (parseHexOptional(32, cond.revision_hex) catch |err| return mapError(err)) |rev| mb = mb.withRevision(rev);
        if (parseHexOptional(32, cond.incarnation_hex) catch |err| return mapError(err)) |inc| mb = mb.withIncarnation(inc);
        if (parseHexOptional(32, cond.schema_constraint_hex) catch |err| return mapError(err)) |sc| mb = mb.withSchemaConstraint(sc);
    }

    const body_opt: ?[]const u8 = if (op == .delete) blk: {
        if (body_json_len != 0) return .invalid_arg;
        break :blk null;
    } else blk: {
        const b = cSlice(body_json_ptr, body_json_len) orelse return .invalid_arg;
        if (b.len == 0) return .invalid_arg;
        break :blk b;
    };

    const req = mb.buildJsonForClient(h.client, body_opt) catch |err| return mapError(err);
    const rh = wrapRequest(req, req_key) catch |err| return mapError(err);
    out.* = @ptrCast(rh);
    return .ok;
}

pub export fn burnish_request_search_json(
    client_ptr: ?*anyopaque,
    dsl_json_ptr: ?[*]const u8,
    dsl_json_len: usize,
    out_req: ?*?*anyopaque,
) callconv(.c) Status {
    const out = out_req orelse return .invalid_arg;
    out.* = null;
    const h = clientFromOpaque(client_ptr) orelse return .invalid_arg;
    const raw = if (dsl_json_len == 0) "{}" else (cSlice(dsl_json_ptr, dsl_json_len) orelse return .invalid_arg);

    var sb = dsl.parseSearchRequest(c_alloc, raw) catch |err| return mapError(err);
    defer sb.deinit();

    const req = sb.buildForClient(h.client) catch |err| return mapError(err);
    const rh = wrapRequest(req, null) catch |err| return mapError(err);
    out.* = @ptrCast(rh);
    return .ok;
}

pub export fn burnish_request_next_page(
    client_ptr: ?*anyopaque,
    cursor_hex_ptr: ?[*]const u8,
    cursor_hex_len: usize,
    sequence: u64,
    size: u64,
    out_req: ?*?*anyopaque,
) callconv(.c) Status {
    const out = out_req orelse return .invalid_arg;
    out.* = null;
    const h = clientFromOpaque(client_ptr) orelse return .invalid_arg;
    const cursor_hex = cSlice(cursor_hex_ptr, cursor_hex_len) orelse return .invalid_arg;
    if (cursor_hex.len == 0) return .invalid_arg;
    const cursor = json_fmt.decodeHexAlloc(c_alloc, cursor_hex) catch |err| return mapError(err);
    defer c_alloc.free(cursor);

    const req = sdk.Request.nextPage(h.client.environment(), .{ .cursor = cursor, .sequence = sequence, .size = size }) catch |err| return mapError(err);
    const rh = wrapRequest(req, null) catch |err| return mapError(err);
    out.* = @ptrCast(rh);
    return .ok;
}

pub export fn burnish_request_close_page(
    client_ptr: ?*anyopaque,
    cursor_hex_ptr: ?[*]const u8,
    cursor_hex_len: usize,
    out_req: ?*?*anyopaque,
) callconv(.c) Status {
    const out = out_req orelse return .invalid_arg;
    out.* = null;
    const h = clientFromOpaque(client_ptr) orelse return .invalid_arg;
    const cursor_hex = cSlice(cursor_hex_ptr, cursor_hex_len) orelse return .invalid_arg;
    if (cursor_hex.len == 0) return .invalid_arg;
    const cursor = json_fmt.decodeHexAlloc(c_alloc, cursor_hex) catch |err| return mapError(err);
    defer c_alloc.free(cursor);

    const req = sdk.Request.closePage(h.client.environment(), cursor) catch |err| return mapError(err);
    const rh = wrapRequest(req, null) catch |err| return mapError(err);
    out.* = @ptrCast(rh);
    return .ok;
}

pub export fn burnish_request_get_entity(
    client_ptr: ?*anyopaque,
    kind_ptr: ?[*]const u8,
    kind_len: usize,
    key_ptr: ?[*]const u8,
    key_len: usize,
    options_json_ptr: ?[*]const u8,
    options_json_len: usize,
    out_req: ?*?*anyopaque,
) callconv(.c) Status {
    const out = out_req orelse return .invalid_arg;
    out.* = null;
    const h = clientFromOpaque(client_ptr) orelse return .invalid_arg;
    const kind = cSlice(kind_ptr, kind_len) orelse return .invalid_arg;
    const key = cSlice(key_ptr, key_len) orelse return .invalid_arg;
    if (kind.len == 0 or key.len == 0 or !std.unicode.utf8ValidateSlice(kind)) return .invalid_arg;
    const opt_slice = cSlice(options_json_ptr, options_json_len) orelse return .invalid_arg;

    var arena = std.heap.ArenaAllocator.init(c_alloc);
    defer arena.deinit();
    var parsed = dsl.ParsedGetEntityOptions{};
    if (opt_slice.len != 0) {
        parsed = dsl.parseGetEntityOptionsJson(arena.allocator(), c_alloc, opt_slice) catch |err| return mapError(err);
    }

    const req = sdk.Request.getEntity(
        h.client.environment(),
        .{
            .key = .{ .kind = kind, .key = key },
            .mode = parsed.mode,
            .source = parsed.source,
        },
        h.client.defaultInputLimit(),
    ) catch |err| return mapError(err);
    const rh = wrapRequest(req, null) catch |err| return mapError(err);
    out.* = @ptrCast(rh);
    return .ok;
}

pub export fn burnish_request_routes(client_ptr: ?*anyopaque, out_req: ?*?*anyopaque) callconv(.c) Status {
    const out = out_req orelse return .invalid_arg;
    out.* = null;
    const h = clientFromOpaque(client_ptr) orelse return .invalid_arg;
    const req = sdk.Request.routes(h.client.environment(), null) catch |err| return mapError(err);
    const rh = wrapRequest(req, null) catch |err| return mapError(err);
    out.* = @ptrCast(rh);
    return .ok;
}

pub export fn burnish_request_lookup(
    client_ptr: ?*anyopaque,
    orig_req_ptr: ?*const anyopaque,
    out_req: ?*?*anyopaque,
) callconv(.c) Status {
    const out = out_req orelse return .invalid_arg;
    out.* = null;
    const h = clientFromOpaque(client_ptr) orelse return .invalid_arg;
    const orig = reqFromConstOpaque(orig_req_ptr) orelse return .invalid_arg;
    const req = sdk.Request.lookup(h.client.environment(), orig.req, h.client.defaultInputLimit()) catch |err| return mapError(err);
    const key_slice: ?[]const u8 = if (orig.key_owned) |ko| ko[0..ko.len] else null;
    const rh = wrapRequest(req, key_slice) catch |err| return mapError(err);
    out.* = @ptrCast(rh);
    return .ok;
}

pub export fn burnish_request_ingest_begin(
    client_ptr: ?*anyopaque,
    id_hex_ptr: ?[*]const u8,
    id_hex_len: usize,
    kinds_ptr: ?[*]const ?[*:0]const u8,
    kinds_count: usize,
    out_req: ?*?*anyopaque,
) callconv(.c) Status {
    const out = out_req orelse return .invalid_arg;
    out.* = null;
    const h = clientFromOpaque(client_ptr) orelse return .invalid_arg;
    if (kinds_count == 0 or kinds_ptr == null) return .invalid_arg;

    const kinds = c_alloc.alloc([]const u8, kinds_count) catch return .out_of_memory;
    defer c_alloc.free(kinds);
    for (0..kinds_count) |i| {
        const kp = kinds_ptr.?[i] orelse return .invalid_arg;
        const s = std.mem.span(kp);
        if (s.len == 0 or !std.unicode.utf8ValidateSlice(s)) return .invalid_arg;
        kinds[i] = s;
    }

    if (id_hex_ptr == null and id_hex_len != 0) return .invalid_arg;
    var id: wire.ingestion.Id = undefined;
    if (id_hex_len > 0) {
        id = json_fmt.decodeHexFixed(16, id_hex_ptr.?[0..id_hex_len]) catch |err| return mapError(err);
    } else {
        h.io_threaded.io().randomSecure(&id) catch return .internal;
    }
    var id_hex_buf: [32]u8 = undefined;
    const id_hex = json_fmt.encodeHexBuf(&id_hex_buf, &id);

    const req = sdk.Request.ingest(h.client.environment(), .{ .begin = .{ .id = id, .kinds = kinds } }, h.client.defaultInputLimit()) catch |err| return mapError(err);
    const rh = wrapRequest(req, id_hex) catch |err| return mapError(err);
    out.* = @ptrCast(rh);
    return .ok;
}

pub export fn burnish_request_ingest_append_json(
    client_ptr: ?*anyopaque,
    id_hex_ptr: ?[*]const u8,
    id_hex_len: usize,
    epoch: u64,
    page_num: u64,
    first: u64,
    items_json_ptr: ?[*]const u8,
    items_json_len: usize,
    out_req: ?*?*anyopaque,
) callconv(.c) Status {
    const out = out_req orelse return .invalid_arg;
    out.* = null;
    const h = clientFromOpaque(client_ptr) orelse return .invalid_arg;
    const id_hex = cSlice(id_hex_ptr, id_hex_len) orelse return .invalid_arg;
    const id = json_fmt.decodeHexFixed(16, id_hex) catch |err| return mapError(err);
    const items_raw = cSlice(items_json_ptr, items_json_len) orelse return .invalid_arg;
    if (items_raw.len == 0) return .invalid_arg;

    const domain = h.client.domain() catch |err| return mapError(err);
    const vlimits = h.client.defaultValueLimits();
    var parse_arena = std.heap.ArenaAllocator.init(c_alloc);
    defer parse_arena.deinit();
    const parsed_val = json_fmt.parseStrictValueBorrowed(parse_arena.allocator(), items_raw) catch |err| return mapError(err);
    if (parsed_val != .array or parsed_val.array.items.len == 0) return .invalid_arg;

    const page = sdk.IngestPage.create(h.client.environment(), h.client.defaultInputLimit(), vlimits) catch |err| return mapError(err);
    defer page.destroy();

    var item_scratch = std.heap.ArenaAllocator.init(c_alloc);
    defer item_scratch.deinit();
    for (parsed_val.array.items) |raw_item| {
        defer _ = item_scratch.reset(.{ .retain_with_limit = 64 * 1024 });
        const pi = dsl.parseBulkItemValue(item_scratch.allocator(), domain, raw_item, null, vlimits, null) catch |err| return mapError(err);
        const ok = page.append(.{ .header = pi.header, .body = if (pi.body) |*v| v else null }) catch |err| return mapError(err);
        if (!ok) return .input_too_large;
    }

    const req = sdk.Request.fromIngestPage(page, .{
        .handle = .{ .id = id, .epoch = epoch },
        .page = page_num,
        .first = first,
    }) catch |err| return mapError(err);
    const rh = wrapRequest(req, id_hex) catch |err| return mapError(err);
    out.* = @ptrCast(rh);
    return .ok;
}

pub export fn burnish_request_ingest_seal(
    client_ptr: ?*anyopaque,
    id_hex_ptr: ?[*]const u8,
    id_hex_len: usize,
    epoch: u64,
    pages: u64,
    items: u64,
    digest_hex_ptr: ?[*]const u8,
    digest_hex_len: usize,
    out_req: ?*?*anyopaque,
) callconv(.c) Status {
    const out = out_req orelse return .invalid_arg;
    out.* = null;
    const h = clientFromOpaque(client_ptr) orelse return .invalid_arg;
    const id_hex = cSlice(id_hex_ptr, id_hex_len) orelse return .invalid_arg;
    const id = json_fmt.decodeHexFixed(16, id_hex) catch |err| return mapError(err);
    const dig_hex = cSlice(digest_hex_ptr, digest_hex_len) orelse return .invalid_arg;
    const digest = json_fmt.decodeHexFixed(32, dig_hex) catch |err| return mapError(err);

    const req = sdk.Request.ingest(
        h.client.environment(),
        .{ .seal = .{ .handle = .{ .id = id, .epoch = epoch }, .pages = pages, .items = items, .digest = digest } },
        h.client.defaultInputLimit(),
    ) catch |err| return mapError(err);
    const rh = wrapRequest(req, id_hex) catch |err| return mapError(err);
    out.* = @ptrCast(rh);
    return .ok;
}

pub export fn burnish_request_ingest_get(
    client_ptr: ?*anyopaque,
    id_hex_ptr: ?[*]const u8,
    id_hex_len: usize,
    from: u64,
    has_wait_for_terminal: bool,
    wait_for_terminal: u64,
    out_req: ?*?*anyopaque,
) callconv(.c) Status {
    const out = out_req orelse return .invalid_arg;
    out.* = null;
    const h = clientFromOpaque(client_ptr) orelse return .invalid_arg;
    const id_hex = cSlice(id_hex_ptr, id_hex_len) orelse return .invalid_arg;
    const id = json_fmt.decodeHexFixed(16, id_hex) catch |err| return mapError(err);

    const req = sdk.Request.ingest(
        h.client.environment(),
        .{ .get = .{ .id = id, .from = from, .wait_for_terminal = if (has_wait_for_terminal) wait_for_terminal else null } },
        h.client.defaultInputLimit(),
    ) catch |err| return mapError(err);
    const rh = wrapRequest(req, id_hex) catch |err| return mapError(err);
    out.* = @ptrCast(rh);
    return .ok;
}

pub export fn burnish_request_ingest_cancel(
    client_ptr: ?*anyopaque,
    id_hex_ptr: ?[*]const u8,
    id_hex_len: usize,
    epoch: u64,
    out_req: ?*?*anyopaque,
) callconv(.c) Status {
    const out = out_req orelse return .invalid_arg;
    out.* = null;
    const h = clientFromOpaque(client_ptr) orelse return .invalid_arg;
    const id_hex = cSlice(id_hex_ptr, id_hex_len) orelse return .invalid_arg;
    const id = json_fmt.decodeHexFixed(16, id_hex) catch |err| return mapError(err);

    const req = sdk.Request.ingest(
        h.client.environment(),
        .{ .cancel = .{ .id = id, .epoch = epoch } },
        h.client.defaultInputLimit(),
    ) catch |err| return mapError(err);
    const rh = wrapRequest(req, id_hex) catch |err| return mapError(err);
    out.* = @ptrCast(rh);
    return .ok;
}

fn buildByQueryBeginRequest(
    client_ptr: ?*anyopaque,
    is_update: bool,
    id_hex_ptr: ?[*]const u8,
    id_hex_len: usize,
    body_json_ptr: ?[*]const u8,
    body_json_len: usize,
    out_req: ?*?*anyopaque,
) Status {
    const out = out_req orelse return .invalid_arg;
    out.* = null;
    const h = clientFromOpaque(client_ptr) orelse return .invalid_arg;
    const id_slice = cSlice(id_hex_ptr, id_hex_len) orelse return .invalid_arg;
    const body_slice = cSlice(body_json_ptr, body_json_len) orelse return .invalid_arg;

    const param_id: ?[16]u8 = if (id_slice.len > 0)
        json_fmt.decodeHexFixed(16, id_slice) catch |err| return mapError(err)
    else
        null;

    const domain = h.client.domain() catch |err| return mapError(err);
    const raw = if (body_slice.len == 0) "{}" else body_slice;

    const vlimits_opt: ?wire.values.Limits = if (is_update) h.client.defaultValueLimits() else null;
    var parsed = dsl.parseByQueryRequest(c_alloc, domain, @splat(0), is_update, raw, vlimits_opt) catch |err| return mapError(err);
    defer parsed.deinit();

    var final_id: [16]u8 = undefined;
    if (param_id) |pid| {
        if (parsed.explicit_id) |bid| {
            if (!std.mem.eql(u8, &pid, &bid)) return .invalid_arg;
        }
        final_id = pid;
    } else if (parsed.explicit_id) |bid| {
        final_id = bid;
    } else {
        h.io_threaded.io().randomSecure(&final_id) catch return .internal;
    }
    parsed.input.id = final_id;

    var id_hex_buf: [32]u8 = undefined;
    const id_hex = json_fmt.encodeHexBuf(&id_hex_buf, &final_id);
    const method: wire.types.Method = if (is_update) .begin_update_by_query else .begin_delete_by_query;
    const req = sdk.Request.byQuery(
        h.client.environment(),
        method,
        parsed.input,
        h.client.defaultInputLimit(),
    ) catch |err| return mapError(err);
    const rh = wrapRequest(req, id_hex) catch |err| return mapError(err);
    out.* = @ptrCast(rh);
    return .ok;
}

pub export fn burnish_request_delete_by_query_json(
    client_ptr: ?*anyopaque,
    id_hex_ptr: ?[*]const u8,
    id_hex_len: usize,
    body_json_ptr: ?[*]const u8,
    body_json_len: usize,
    out_req: ?*?*anyopaque,
) callconv(.c) Status {
    return buildByQueryBeginRequest(client_ptr, false, id_hex_ptr, id_hex_len, body_json_ptr, body_json_len, out_req);
}

pub export fn burnish_request_update_by_query_json(
    client_ptr: ?*anyopaque,
    id_hex_ptr: ?[*]const u8,
    id_hex_len: usize,
    body_json_ptr: ?[*]const u8,
    body_json_len: usize,
    out_req: ?*?*anyopaque,
) callconv(.c) Status {
    return buildByQueryBeginRequest(client_ptr, true, id_hex_ptr, id_hex_len, body_json_ptr, body_json_len, out_req);
}

pub export fn burnish_request_by_query_get(
    client_ptr: ?*anyopaque,
    id_hex_ptr: ?[*]const u8,
    id_hex_len: usize,
    wait_terminal: bool,
    out_req: ?*?*anyopaque,
) callconv(.c) Status {
    const out = out_req orelse return .invalid_arg;
    out.* = null;
    const h = clientFromOpaque(client_ptr) orelse return .invalid_arg;
    const id_hex = cSlice(id_hex_ptr, id_hex_len) orelse return .invalid_arg;
    const id = json_fmt.decodeHexFixed(16, id_hex) catch |err| return mapError(err);
    const domain = h.client.domain() catch |err| return mapError(err);

    const req = sdk.Request.byQuery(
        h.client.environment(),
        .get_by_query,
        .{ .domain = domain, .id = id, .wait_terminal = wait_terminal },
        h.client.defaultInputLimit(),
    ) catch |err| return mapError(err);
    const rh = wrapRequest(req, id_hex) catch |err| return mapError(err);
    out.* = @ptrCast(rh);
    return .ok;
}

pub export fn burnish_request_by_query_cancel(
    client_ptr: ?*anyopaque,
    id_hex_ptr: ?[*]const u8,
    id_hex_len: usize,
    out_req: ?*?*anyopaque,
) callconv(.c) Status {
    const out = out_req orelse return .invalid_arg;
    out.* = null;
    const h = clientFromOpaque(client_ptr) orelse return .invalid_arg;
    const id_hex = cSlice(id_hex_ptr, id_hex_len) orelse return .invalid_arg;
    const id = json_fmt.decodeHexFixed(16, id_hex) catch |err| return mapError(err);
    const domain = h.client.domain() catch |err| return mapError(err);

    const req = sdk.Request.byQuery(
        h.client.environment(),
        .cancel_by_query,
        .{ .domain = domain, .id = id },
        h.client.defaultInputLimit(),
    ) catch |err| return mapError(err);
    const rh = wrapRequest(req, id_hex) catch |err| return mapError(err);
    out.* = @ptrCast(rh);
    return .ok;
}

pub export fn burnish_request_retain(req_ptr: ?*const anyopaque, out_req: ?*?*anyopaque) callconv(.c) Status {
    const out = out_req orelse return .invalid_arg;
    out.* = null;
    const orig = reqFromConstOpaque(req_ptr) orelse return .invalid_arg;
    const retained = orig.req.retain() catch |err| return mapError(err);
    const key_slice: ?[]const u8 = if (orig.key_owned) |ko| ko[0..ko.len] else null;
    const rh = wrapRequest(retained, key_slice) catch |err| return mapError(err);
    out.* = @ptrCast(rh);
    return .ok;
}

pub export fn burnish_request_key(req_ptr: ?*const anyopaque, out_len: ?*usize) callconv(.c) ?[*:0]const u8 {
    if (out_len) |ol| ol.* = 0;
    const rh = reqFromConstOpaque(req_ptr) orelse return null;
    const k = rh.key_owned orelse return null;
    if (out_len) |ol| ol.* = k.len;
    return k.ptr;
}

pub export fn burnish_request_release(req_ptr: ?*anyopaque) callconv(.c) void {
    const rh = reqFromOpaque(req_ptr) orelse return;
    rh.req.release();
    if (rh.key_owned) |ko| c_alloc.free(ko);
    c_alloc.destroy(rh);
}

pub export fn burnish_call_options_init(out_options: ?*CallOptions) callconv(.c) void {
    const o = out_options orelse return;
    o.* = .{
        .struct_size = @sizeOf(CallOptions),
        .response_bytes = 0,
        .deadline_ns = 0,
        .auto_reobserve = false,
    };
}

fn resolveCallOptions(client: *const sdk.Client, opts_ptr: ?*const CallOptions) !sdk.CallOptions {
    var eff = client.defaultCallOptions();
    if (opts_ptr) |o| {
        if (o.struct_size != @sizeOf(CallOptions)) return error.InvalidClientPlan;
        if (o.response_bytes != 0) eff.response_bytes = o.response_bytes;
        if (o.deadline_ns != 0) eff.deadline_ns = o.deadline_ns;
        eff.auto_reobserve = o.auto_reobserve;
    }
    return eff;
}

pub export fn burnish_client_submit(
    client_ptr: ?*anyopaque,
    req_inout: ?*?*anyopaque,
    opts_ptr: ?*const CallOptions,
    observer: Observer,
    out_ticket: ?*Ticket,
) callconv(.c) Status {
    const h = clientFromOpaque(client_ptr) orelse return .invalid_arg;
    const req_slot = req_inout orelse return .invalid_arg;
    const rh = reqFromOpaque(req_slot.*) orelse return .invalid_arg;
    if (observer.completed == null or observer.closed == null) return .invalid_arg;

    const eff_opts = resolveCallOptions(h.client, opts_ptr) catch return .invalid_arg;

    const bridge = c_alloc.create(AsyncBridge) catch return .out_of_memory;
    bridge.* = .{ .observer = observer };

    var inner_req: ?*sdk.Request = rh.req;
    const ticket = h.client.submit(&inner_req, eff_opts, .{
        .context = bridge,
        .completed = AsyncBridge.onCompleted,
        .closed = AsyncBridge.onClosed,
    }) catch |err| {
        c_alloc.destroy(bridge);
        if (inner_req == null) {
            if (rh.key_owned) |ko| c_alloc.free(ko);
            c_alloc.destroy(rh);
            req_slot.* = null;
        }
        return mapError(err);
    };

    // Move succeeded: SDK owns `inner_req`; free C wrapper handle and NULL caller's pointer.
    if (rh.key_owned) |ko| c_alloc.free(ko);
    c_alloc.destroy(rh);
    req_slot.* = null;

    if (out_ticket) |ot| {
        ot.* = .{ .generation = ticket.generation, .ordinal = ticket.ordinal };
    }
    return .ok;
}

pub export fn burnish_client_cancel(client_ptr: ?*anyopaque, ticket: Ticket) callconv(.c) void {
    const h = clientFromOpaque(client_ptr) orelse return;
    h.client.cancel(.{ .generation = ticket.generation, .ordinal = ticket.ordinal });
}

pub export fn burnish_client_call_sync(
    client_ptr: ?*anyopaque,
    req_inout: ?*?*anyopaque,
    opts_ptr: ?*const CallOptions,
    out_completion: ?*Completion,
) callconv(.c) Status {
    const h = clientFromOpaque(client_ptr) orelse return .invalid_arg;
    const req_slot = req_inout orelse return .invalid_arg;
    const rh = reqFromOpaque(req_slot.*) orelse return .invalid_arg;
    const out_comp = out_completion orelse return .invalid_arg;
    out_comp.* = .{ .kind = .transport_error, .result = null, .transport_status = .internal, .outcome_unknown = false };

    const eff_opts = resolveCallOptions(h.client, opts_ptr) catch return .invalid_arg;

    var inner_req: ?*sdk.Request = rh.req;
    const comp = h.client.callSyncCompletion(&inner_req, eff_opts) catch |err| {
        if (inner_req == null) {
            if (rh.key_owned) |ko| c_alloc.free(ko);
            c_alloc.destroy(rh);
            req_slot.* = null;
        }
        return mapError(err);
    };
    if (rh.key_owned) |ko| c_alloc.free(ko);
    c_alloc.destroy(rh);
    req_slot.* = null;

    out_comp.* = toCCompletion(comp);
    return .ok;
}

pub export fn burnish_result_kind(res_ptr: ?*const anyopaque) callconv(.c) ResultKind {
    const res = resFromConstOpaque(res_ptr) orelse return .unknown;
    return switch (res.value()) {
        .mutation => .mutation,
        .lookup => .lookup,
        .search => .search,
        .page_closed => .page_closed,
        .routes => .routes,
        .ingest => .ingest,
        .entity => .entity,
        .schema => .schema,
        .layout => .layout,
        .membership => .membership,
        .owner => .owner,
        .backup => .backup,
        .verify_backup => .verify_backup,
        .restore => .restore,
        .by_query => .by_query,
        .rotate_key => .rotate_key,
        .collection => .collection,
        .collections => .collections,
        .collection_get => .collection_get,
        .collection_update => .collection_update,
        .collection_drop => .collection_drop,
        .analyze => .analyze,
        .iam_auth => .iam_auth,
        .iam_principal => .iam_principal,
        .iam_roles => .iam_roles,
        .iam_role => .iam_role,
        .iam_users => .iam_users,
        .iam_user => .iam_user,
        .iam_api_keys => .iam_api_keys,
        .iam_api_key_created => .iam_api_key_created,
        .iam_deleted => .iam_deleted,
        .admin_cluster => .admin_cluster,
        .admin_jobs => .admin_jobs,
        .admin_backups => .admin_backups,
        .admin_logs => .admin_logs,
        .failure => .failure,
    };
}

pub export fn burnish_result_outcome_unknown(res_ptr: ?*const anyopaque) callconv(.c) bool {
    const res = resFromConstOpaque(res_ptr) orelse return false;
    return switch (res.value()) {
        .failure => |f| f.outcome_unknown,
        else => false,
    };
}

pub export fn burnish_result_to_json(
    res_ptr: ?*const anyopaque,
    request_key_ptr: ?[*]const u8,
    request_key_len: usize,
    domain_hex_ptr: ?[*]const u8,
    domain_hex_len: usize,
    out_json: ?*?[*:0]u8,
    out_len: ?*usize,
) callconv(.c) Status {
    const oj = out_json orelse return .invalid_arg;
    oj.* = null;
    if (out_len) |ol| ol.* = 0;

    const res = resFromConstOpaque(res_ptr) orelse return .invalid_arg;
    if ((request_key_ptr == null and request_key_len != 0) or (domain_hex_ptr == null and domain_hex_len != 0)) {
        return .invalid_arg;
    }
    const req_key: ?[]const u8 = if (request_key_len > 0) blk: {
        const rk = request_key_ptr.?[0..request_key_len];
        if (!std.unicode.utf8ValidateSlice(rk)) return .invalid_arg;
        break :blk rk;
    } else res.descriptor().identity;
    const dom: [16]u8 = if (domain_hex_len > 0)
        json_fmt.decodeHexFixed(16, domain_hex_ptr.?[0..domain_hex_len]) catch return .invalid_arg
    else
        @splat(0);

    var out: std.Io.Writer.Allocating = .init(c_alloc);
    defer {
        if (res.value() == .iam_api_key_created) {
            std.crypto.secureZero(u8, out.written());
        }
        out.deinit();
    }
    if (res.value() == .iam_api_key_created) {
        var scratch: [64]u8 = undefined;
        defer std.crypto.secureZero(u8, &scratch);
        var counter: std.Io.Writer.Discarding = .init(&scratch);
        result_json.writeCreateApiKeyResult(&counter.writer, res.value().iam_api_key_created) catch return .out_of_memory;
        const exact_len = std.math.cast(usize, counter.fullCount()) orelse return .out_of_memory;
        out.ensureTotalCapacity(exact_len) catch return .out_of_memory;
    }
    const w = &out.writer;

    switch (res.value()) {
        .mutation => |mut| result_json.writeMutationResult(w, mut, req_key orelse "") catch return .out_of_memory,
        .lookup => |lk| switch (lk) {
            .unresolved => w.writeAll("{\"status\":\"unresolved\"}\n") catch return .out_of_memory,
            .terminal => |mut| result_json.writeMutationResult(w, mut, req_key orelse "") catch return .out_of_memory,
        },
        .search => |sr| result_json.writeSearchResult(w, sr) catch |err| return mapError(err),
        .page_closed => w.writeAll("{\"closed\":true}\n") catch return .out_of_memory,
        .routes => |proj| result_json.writeRoutesProjection(w, proj) catch |err| return mapError(err),
        .ingest => |prog| result_json.writeIngestProgress(w, prog, dom) catch |err| return mapError(err),
        .entity => |ent| result_json.writeGetEntityResult(w, ent, null, null) catch |err| return mapError(err),
        .schema => |sch| result_json.writeSchemaResult(w, sch) catch return .out_of_memory,
        .layout => |lay| result_json.writeLayoutResult(w, lay) catch return .out_of_memory,
        .membership => |mem| result_json.writeMembershipResult(w, mem) catch return .out_of_memory,
        .owner => |own| result_json.writeOwnerResult(w, own) catch return .out_of_memory,
        .backup => |bck| result_json.writeBackupResult(w, bck) catch return .out_of_memory,
        .verify_backup => |vb| result_json.writeVerifyBackupResult(w, vb) catch return .out_of_memory,
        .restore => |rst| result_json.writeRestoreResult(w, rst) catch return .out_of_memory,
        .by_query => |bq| result_json.writeByQueryResult(w, bq) catch return .out_of_memory,
        .rotate_key => |rk| result_json.writeRotateKeyResult(w, rk) catch return .out_of_memory,
        .collection => |col| result_json.writeCollectionInfo(w, col) catch |err| return mapError(err),
        .collections => |list| result_json.writeCollectionList(w, list) catch |err| return mapError(err),
        .collection_get => |gr| result_json.writeCollectionGet(w, gr) catch |err| return mapError(err),
        .collection_update => |ur| result_json.writeCollectionUpdate(w, ur) catch |err| return mapError(err),
        .collection_drop => |dr| result_json.writeCollectionDrop(w, dr) catch return .out_of_memory,
        .analyze => |ar| result_json.writeAnalyzeResult(w, ar) catch return .out_of_memory,
        .iam_auth => |ia| result_json.writeIamAuthResult(w, ia) catch return .out_of_memory,
        .iam_principal => |ip| result_json.writePrincipalInfo(w, ip) catch return .out_of_memory,
        .iam_roles => |ir| result_json.writeRoleList(w, ir) catch return .out_of_memory,
        .iam_role => |rv| result_json.writeRoleView(w, rv) catch return .out_of_memory,
        .iam_users => |iu| result_json.writeUserList(w, iu) catch return .out_of_memory,
        .iam_user => |uv| result_json.writeUserView(w, uv) catch return .out_of_memory,
        .iam_api_keys => |ik| result_json.writeApiKeyList(w, ik) catch return .out_of_memory,
        .iam_api_key_created => |ck| result_json.writeCreateApiKeyResult(w, ck) catch return .out_of_memory,
        .iam_deleted => |id| result_json.writeIamDeleteResult(w, id) catch return .out_of_memory,
        .admin_cluster => |ac| result_json.writeClusterOverview(w, ac) catch return .out_of_memory,
        .admin_jobs => |aj| result_json.writeJobList(w, aj) catch return .out_of_memory,
        .admin_backups => |ab| result_json.writeBackupList(w, ab) catch return .out_of_memory,
        .admin_logs => |al| result_json.writeLogList(w, al) catch return .out_of_memory,
        .failure => |fail| result_json.writeFailure(w, fail, req_key) catch return .out_of_memory,
    }

    const allocated = allocCString(out.written()) catch return .out_of_memory;
    oj.* = allocated.ptr;
    if (out_len) |ol| ol.* = allocated.len;
    return .ok;
}

pub export fn burnish_result_release(res_ptr: ?*anyopaque) callconv(.c) void {
    const res = resFromOpaque(res_ptr) orelse return;
    res.release();
}

pub export fn burnish_string_free(ptr: ?[*:0]u8) callconv(.c) void {
    const p = ptr orelse return;
    std.c.free(@ptrCast(p));
}

// ============================================================================
// Unit Tests
// ============================================================================

test "DX-3 C ABI options, null safety, status messages, and struct size guards" {
    try std.testing.expectEqual(@as(u32, 1), burnish_client_abi_version());
    try std.testing.expectEqualStrings("ok", std.mem.span(burnish_status_message(.ok)));
    try std.testing.expectEqualStrings("leaked_leases", std.mem.span(burnish_status_message(.leaked_leases)));

    var opts: ClientOptions = undefined;
    burnish_client_options_init(&opts);
    try std.testing.expectEqual(@as(u32, @sizeOf(ClientOptions)), opts.struct_size);

    var out_client: ?*anyopaque = null;
    // Missing host/credential rejected cleanly.
    try std.testing.expectEqual(Status.invalid_arg, burnish_client_create(&opts, &out_client));
    try std.testing.expect(out_client == null);

    // Wrong struct_size rejected cleanly.
    opts.struct_size = 0;
    try std.testing.expectEqual(Status.invalid_arg, burnish_client_create(&opts, &out_client));

    // Null-safe release / free / cancel / close.
    burnish_request_release(null);
    burnish_result_release(null);
    burnish_string_free(null);
    burnish_client_close(null);
    try std.testing.expectEqual(@as(usize, 0), burnish_client_call_capacity(null));
    try std.testing.expectEqual(ResultKind.unknown, burnish_result_kind(null));
    try std.testing.expect(!burnish_result_outcome_unknown(null));

    var c_opts: CallOptions = undefined;
    burnish_call_options_init(&c_opts);
    try std.testing.expectEqual(@as(u32, @sizeOf(CallOptions)), c_opts.struct_size);
    try std.testing.expect(!c_opts.auto_reobserve);

    // C string allocator round-trip.
    const cs = try allocCString("{\"ok\":true}");
    try std.testing.expectEqual(@as(usize, 11), cs.len);
    try std.testing.expectEqualStrings("{\"ok\":true}", std.mem.span(cs.ptr));
    burnish_string_free(cs.ptr);

    // Invalid C ABI enum integer values must not trigger UB.
    const bad_status: Status = @enumFromInt(999);
    try std.testing.expectEqualStrings("unknown", std.mem.span(burnish_status_message(bad_status)));

    // Null pointer with non-zero length rejected cleanly.
    try std.testing.expect(cSlice(null, 5) == null);
    try std.testing.expectEqualStrings("", cSlice(null, 0).?);
    var out_req: ?*anyopaque = null;
    try std.testing.expectEqual(Status.invalid_arg, burnish_request_search_json(null, null, 4, &out_req));
    try std.testing.expectEqual(Status.invalid_arg, burnish_request_ingest_begin(null, null, 4, null, 0, &out_req));
    try std.testing.expectEqual(Status.invalid_arg, burnish_request_delete_by_query_json(null, null, 0, null, 0, &out_req));
    try std.testing.expectEqual(Status.invalid_arg, burnish_request_update_by_query_json(null, null, 0, null, 0, &out_req));
    try std.testing.expectEqual(Status.invalid_arg, burnish_request_by_query_get(null, null, 0, false, &out_req));
    try std.testing.expectEqual(Status.invalid_arg, burnish_request_by_query_cancel(null, null, 0, &out_req));
    try std.testing.expectEqual(Status.invalid_arg, burnish_request_delete_by_query_json(null, null, 4, null, 0, null));
    try std.testing.expectEqual(Status.invalid_dsl, mapError(error.InvalidByQueryRequest));
    try std.testing.expectEqual(Status.invalid_arg, mapError(error.InvalidByQueryResult));
    var out_json: ?[*:0]u8 = null;
    try std.testing.expectEqual(Status.invalid_arg, burnish_result_to_json(null, null, 4, null, 0, &out_json, null));

    // Bulk item JSON parser (`sdk.dsl.parseBulkItemValue` single SSOT) preserves large integers AND supports
    // `clear`, `reference_edits`, `ttl_ms`, and `expires_at_ms` identically to HTTP Gateway (`ZS-316`, `ZS-378`).
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const aa = arena.allocator();
    const vlimits = wire.values.Limits{ .nodes = 128, .depth = 8 };
    const parsed_v = try json_fmt.parseStrictValueBorrowed(
        aa,
        "{\"op\":\"patch\",\"kind\":\"art\",\"key\":\"k1\",\"fields\":{\"big\":18446744073709551615},\"clear\":[\"old\"],\"reference_edits\":[{\"field\":\"tags\",\"target\":{\"kind\":\"tag\",\"key\":\"t1\"},\"present\":true}],\"ttl_ms\":60000}",
    );
    const bi = try dsl.parseBulkItemValue(aa, @splat(0x11), parsed_v, null, vlimits, null);
    try std.testing.expectEqual(wire.types.Operation.patch, bi.header.operation);
    const body_obj = bi.body.?.object;
    try std.testing.expectEqualStrings("18446744073709551615", body_obj.get("fields").?.object.get("big").?.decimal.coefficient);
    try std.testing.expectEqualStrings("old", body_obj.get("clear").?.array.items[0].string);
    try std.testing.expect(body_obj.get("reference_edits") != null);
    try std.testing.expectEqualStrings("6", body_obj.get("ttl_ms").?.decimal.coefficient);
    try std.testing.expectEqualStrings("4", body_obj.get("ttl_ms").?.decimal.exponent);

    // Delete with `ttl_ms` or `clear` must be rejected consistently.
    {
        const parsed_del = try json_fmt.parseStrictValueBorrowed(
            aa,
            "{\"op\":\"delete\",\"kind\":\"art\",\"key\":\"k1\",\"ttl_ms\":1000}",
        );
        try std.testing.expectError(error.InvalidMutationBody, dsl.parseBulkItemValue(aa, @splat(0x11), parsed_del, null, vlimits, null));
    }

    // Verify all 36 ResultKind ABI ordinals match `include/burnish_client.h` (`ZS-360`).
    try std.testing.expectEqual(@as(c_int, 0), @intFromEnum(ResultKind.unknown));
    try std.testing.expectEqual(@as(c_int, 1), @intFromEnum(ResultKind.mutation));
    try std.testing.expectEqual(@as(c_int, 2), @intFromEnum(ResultKind.lookup));
    try std.testing.expectEqual(@as(c_int, 3), @intFromEnum(ResultKind.search));
    try std.testing.expectEqual(@as(c_int, 4), @intFromEnum(ResultKind.page_closed));
    try std.testing.expectEqual(@as(c_int, 5), @intFromEnum(ResultKind.routes));
    try std.testing.expectEqual(@as(c_int, 6), @intFromEnum(ResultKind.ingest));
    try std.testing.expectEqual(@as(c_int, 7), @intFromEnum(ResultKind.failure));
    try std.testing.expectEqual(@as(c_int, 8), @intFromEnum(ResultKind.entity));
    try std.testing.expectEqual(@as(c_int, 9), @intFromEnum(ResultKind.schema));
    try std.testing.expectEqual(@as(c_int, 10), @intFromEnum(ResultKind.layout));
    try std.testing.expectEqual(@as(c_int, 11), @intFromEnum(ResultKind.membership));
    try std.testing.expectEqual(@as(c_int, 12), @intFromEnum(ResultKind.owner));
    try std.testing.expectEqual(@as(c_int, 13), @intFromEnum(ResultKind.backup));
    try std.testing.expectEqual(@as(c_int, 14), @intFromEnum(ResultKind.verify_backup));
    try std.testing.expectEqual(@as(c_int, 15), @intFromEnum(ResultKind.restore));
    try std.testing.expectEqual(@as(c_int, 16), @intFromEnum(ResultKind.by_query));
    try std.testing.expectEqual(@as(c_int, 17), @intFromEnum(ResultKind.rotate_key));
    try std.testing.expectEqual(@as(c_int, 18), @intFromEnum(ResultKind.collection));
    try std.testing.expectEqual(@as(c_int, 19), @intFromEnum(ResultKind.collections));
    try std.testing.expectEqual(@as(c_int, 20), @intFromEnum(ResultKind.collection_get));
    try std.testing.expectEqual(@as(c_int, 21), @intFromEnum(ResultKind.collection_update));
    try std.testing.expectEqual(@as(c_int, 22), @intFromEnum(ResultKind.collection_drop));
    try std.testing.expectEqual(@as(c_int, 23), @intFromEnum(ResultKind.analyze));
    try std.testing.expectEqual(@as(c_int, 24), @intFromEnum(ResultKind.iam_auth));
    try std.testing.expectEqual(@as(c_int, 25), @intFromEnum(ResultKind.iam_principal));
    try std.testing.expectEqual(@as(c_int, 26), @intFromEnum(ResultKind.iam_roles));
    try std.testing.expectEqual(@as(c_int, 27), @intFromEnum(ResultKind.iam_role));
    try std.testing.expectEqual(@as(c_int, 28), @intFromEnum(ResultKind.iam_users));
    try std.testing.expectEqual(@as(c_int, 29), @intFromEnum(ResultKind.iam_user));
    try std.testing.expectEqual(@as(c_int, 30), @intFromEnum(ResultKind.iam_api_keys));
    try std.testing.expectEqual(@as(c_int, 31), @intFromEnum(ResultKind.iam_api_key_created));
    try std.testing.expectEqual(@as(c_int, 32), @intFromEnum(ResultKind.iam_deleted));
    try std.testing.expectEqual(@as(c_int, 33), @intFromEnum(ResultKind.admin_cluster));
    try std.testing.expectEqual(@as(c_int, 34), @intFromEnum(ResultKind.admin_jobs));
    try std.testing.expectEqual(@as(c_int, 35), @intFromEnum(ResultKind.admin_backups));
    try std.testing.expectEqual(@as(c_int, 36), @intFromEnum(ResultKind.admin_logs));
    try std.testing.expectEqual(@as(usize, 37), @typeInfo(ResultKind).@"enum".field_names.len);

    // Error mapping covers overflow, SDK validation, TLS, and deadline errors accurately.
    try std.testing.expectEqual(Status.invalid_arg, mapError(error.Overflow));
    try std.testing.expectEqual(Status.invalid_arg, mapError(error.InvalidCondition));
    try std.testing.expectEqual(Status.invalid_arg, mapError(error.StaleCursor));
    try std.testing.expectEqual(Status.invalid_arg, mapError(error.EmptyIngestKinds));
    try std.testing.expectEqual(Status.transport, mapError(error.TlsFailed));
    try std.testing.expectEqual(Status.transport, mapError(error.PrincipalChanged));
    try std.testing.expectEqual(Status.deadline_exceeded, mapError(error.AuthenticationDeadlineExceeded));
    try std.testing.expectEqual(Status.closing, mapError(error.SessionClosing));

    // Empty `trust_pem_file` or `server_name` string is rejected (`NULL` uses system CA / host).
    var opts2: ClientOptions = undefined;
    burnish_client_options_init(&opts2);
    opts2.host = "127.0.0.1";
    opts2.port = 9000;
    opts2.credential = "secret";
    opts2.credential_len = 6;
    opts2.trust_pem_file = "";
    try std.testing.expectEqual(Status.invalid_arg, burnish_client_create(&opts2, &out_client));
    opts2.trust_pem_file = null;
    opts2.server_name = "";
    try std.testing.expectEqual(Status.invalid_arg, burnish_client_create(&opts2, &out_client));

    // Multi-seed C ABI validation: NULL endpoints with non-zero count, or invalid item rejected.
    var opts3: ClientOptions = undefined;
    burnish_client_options_init(&opts3);
    opts3.credential = "secret";
    opts3.credential_len = 6;
    opts3.endpoints = null;
    opts3.endpoint_count = 2;
    try std.testing.expectEqual(Status.invalid_arg, burnish_client_create(&opts3, &out_client));

    const bad_eps = [_]Endpoint{.{ .host = "127.0.0.1", .port = 0, .server_name = "localhost" }};
    opts3.endpoints = &bad_eps;
    opts3.endpoint_count = bad_eps.len;
    try std.testing.expectEqual(Status.invalid_arg, burnish_client_create(&opts3, &out_client));

    // ZS-374: `burnish_client_create` failing inside `sdk.Client.create` MUST clean up
    // `ClientHandle` and `io_threaded` with zero leaks (verified by `std.testing.allocator`).
    var opts_fail: ClientOptions = undefined;
    burnish_client_options_init(&opts_fail);
    opts_fail.host = "127.0.0.1";
    opts_fail.port = 9000;
    opts_fail.credential = "secret";
    opts_fail.credential_len = 6;
    opts_fail.trust_pem_file = "/nonexistent/burnish-zs374-missing-ca.pem";
    try std.testing.expect(burnish_client_create(&opts_fail, &out_client) != .ok);
    try std.testing.expect(out_client == null);
}
