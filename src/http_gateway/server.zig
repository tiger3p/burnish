//! Production HTTP/1.1 & HTTPS REST/JSON API Gateway over `burnish_client` (`ZS-267`, `ZS-293`).
//!
//! Boundary & Concurrency Invariants (`CONTRACT-CLIENT`, `DESIGN-ZIG-SDK`, `AGENTS.md §5`):
//! - Imports ONLY `std` and `burnish_client` (zero `src/core/` or `src/product/` imports).
//! - Multiplexed Keep-Alive connection pool (`max_connections`): idle HTTP/1.1 & HTTPS
//!   connections park in `acceptLoop`'s `poll()` (never pinning worker threads) with LRU
//!   idle eviction and silent idle-timeout closure (zero spurious `408` or `TIME_WAIT` churn).
//! - Unified `ConnStream` (`plain` | OpenSSL 3 `sdk.tls.Connection`) drives TLS handshakes,
//!   reads, and writes strictly on worker threads while honoring `SSL_pending` and Carry-Over
//!   pipelined bytes before returning sockets to `poll()`.
//! - Enforces RFC 9110/9112 framing, `Accept-Encoding` (`zstd`/`gzip`), configurable CORS
//!   (`OPTIONS` preflight), constant-time SHA-256 client token binding & multi-tenant cursor/
//!   ingest isolation, striped token-bucket `429` rate limiting, `X-Request-Id` propagation,
//!   non-blocking ring-buffered JSONL access logging, and `/v1/admin/{schema,layout,membership,owner}`.
const std = @import("std");
const builtin = @import("builtin");
const build_info = @import("build_info");
const A = std.mem.Allocator;
const sdk = @import("sdk_client.zig").sdk;
const wire = sdk.protocol;
const dsl = sdk.dsl;
const json_out = @import("json_out.zig");
const compress = @import("compress.zig");
const sec = @import("security.zig");
const admin_mod = @import("admin.zig");
const http_parse = @import("http_parse.zig");
const router = @import("router.zig");
const handlers_ops = @import("handlers_ops.zig");
const handlers_data = @import("handlers_data.zig");
const collections_mod = @import("collections.zig");
const auth_mod = @import("auth.zig");
const openapi_mod = @import("openapi.zig");
const static_files = @import("static_files.zig");

pub const max_header_bytes: usize = http_parse.max_header_bytes;
pub const ParsedHeaders = http_parse.ParsedHeaders;
pub const parseHeaders = http_parse.parseHeaders;
const HttpResponse = http_parse.HttpResponse;
const isAsciiToken = http_parse.isAsciiToken;
const percentDecode = http_parse.percentDecode;
const parseIngestGetQuery = http_parse.parseIngestGetQuery;
pub const default_max_body_bytes: usize = 4 * 1024 * 1024;
pub const default_io_timeout_ns: u64 = 10 * std.time.ns_per_s;
pub const default_keep_alive_timeout_ns: u64 = 30 * std.time.ns_per_s;
pub const default_max_requests_per_conn: u32 = 1000;
pub const default_max_connections: usize = 256;
pub const max_cluster_metrics_bytes: usize = 256 * 1024;
const max_pipelined_batch: usize = 8;

pub const playground_html: []const u8 = @embedFile("playground.html");
const playground_security_headers: []const u8 =
    "Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'\r\n" ++
    "X-Content-Type-Options: nosniff\r\n" ++
    "X-Frame-Options: DENY\r\n" ++
    "Referrer-Policy: no-referrer\r\n";

pub const TlsOptions = struct {
    certificate_file: [:0]const u8,
    private_key_file: [:0]const u8,
    certificate_bytes: usize = 64 * 1024,
};

pub const ClusterMetricsHost = struct {
    host: []const u8,
    port: u16,
};

pub const Options = struct {
    worker_threads: usize = 4,
    max_connections: usize = default_max_connections,
    max_body_bytes: usize = default_max_body_bytes,
    io_timeout_ns: u64 = default_io_timeout_ns,
    /// Idle HTTP/1.1 Keep-Alive timeout (`0` disables Keep-Alive and closes after 1 request).
    keep_alive_timeout_ns: u64 = default_keep_alive_timeout_ns,
    /// Maximum requests served on a single persistent TCP/TLS connection (`>= 1`).
    max_requests_per_conn: u32 = default_max_requests_per_conn,
    /// Minimum response body byte length before `zstd`/`gzip` compression activates (`0` disables compression).
    min_compress_bytes: usize = compress.default_min_compress_bytes,
    /// Optional OpenSSL 3 HTTPS server certificate + private key.
    tls: ?TlsOptions = null,
    /// Optional CORS policy (`allow_origins` empty = disabled).
    cors: sec.CorsConfig = .{},
    /// Optional gateway client token bindings (`tokens` empty = default single-client mode).
    auth: sec.AuthPolicy = .{},
    /// Require authentication (static token, IAM API key, or signed web session cookie)
    /// for all non-public endpoints (`ZS-330`).
    require_auth: bool = false,
    /// Optional shared 32-byte HMAC secret for stateless multi-replica Admin Console cookies/CSRF.
    /// When null, an ephemeral per-process random secret is generated on startup (`ZS-360`).
    session_secret: ?[32]u8 = null,
    /// Optional token-bucket rate limit (`rps == 0` = disabled unless overridden per token).
    rate_limit: sec.RateLimitConfig = .{},
    /// Optional append-only `0o600` structured JSONL access log path.
    access_log_path: ?[]const u8 = null,
    /// Optional explicit domain override for mutations when `client.domain()` is not yet cached.
    domain: ?[16]u8 = null,
    /// Serve the embedded single-HTML Playground UI on `GET /` and `GET /playground`.
    enable_playground: bool = true,
    /// Optional directory containing built Admin Console SPA (`ui/dist`).
    /// When set, replaces the embedded playground with confined static serving + SPA fallback.
    console_dir: ?[]const u8 = null,
    /// Optional operator-configured cluster node operational HTTP metrics address (IP literal).
    cluster_metrics_addr: ?std.Io.net.IpAddress = null,
    /// Optional DNS `host:port` cluster metrics target (re-resolved per scrape for Docker/K8s).
    cluster_metrics_host: ?ClusterMetricsHost = null,
};

const send_flags: c_int = std.c.MSG.DONTWAIT | (if (builtin.os.tag == .linux) std.c.MSG.NOSIGNAL else 0);

fn blockThreadSigpipe() void {
    if (comptime builtin.os.tag == .linux) {
        var mask = std.posix.sigemptyset();
        std.posix.sigaddset(&mask, .PIPE);
        var prev: std.posix.sigset_t = undefined;
        _ = std.c.pthread_sigmask(@intCast(std.posix.SIG.BLOCK), &mask, &prev);
    }
}

const SigpipeGuard = struct {
    prev: std.posix.sigset_t = undefined,
    active: bool = false,

    /// Blocks `SIGPIPE` on an external caller thread (e.g. `Gateway.destroy()`) during
    /// OpenSSL `SSL_shutdown` without mutating process-wide `sigaction(.PIPE)`.
    fn enter() SigpipeGuard {
        if (comptime builtin.os.tag != .linux) return .{};
        var mask = std.posix.sigemptyset();
        std.posix.sigaddset(&mask, .PIPE);
        var prev: std.posix.sigset_t = undefined;
        if (std.c.pthread_sigmask(@intCast(std.posix.SIG.BLOCK), &mask, &prev) != 0) return .{};
        return .{ .prev = prev, .active = !std.posix.sigismember(&prev, .PIPE) };
    }

    fn leave(self: *SigpipeGuard) void {
        if (comptime builtin.os.tag != .linux) return;
        if (!self.active) return;
        const c_linux = struct {
            extern "c" fn sigtimedwait(set: *const std.posix.sigset_t, info: ?*anyopaque, timeout: *const std.c.timespec) c_int;
        };
        var mask = std.posix.sigemptyset();
        std.posix.sigaddset(&mask, .PIPE);
        const zero = std.c.timespec{ .sec = 0, .nsec = 0 };
        while (true) {
            const rc = c_linux.sigtimedwait(&mask, null, &zero);
            if (rc < 0 and std.posix.errno(rc) == .INTR) continue;
            break;
        }
        var ignored: std.posix.sigset_t = undefined;
        _ = std.c.pthread_sigmask(@intCast(std.posix.SIG.SETMASK), &self.prev, &ignored);
        self.active = false;
    }
};

pub fn setNonblocking(fd: std.posix.fd_t) !void {
    const flags = while (true) {
        const n = std.c.fcntl(fd, std.c.F.GETFL);
        if (n >= 0) break n;
        if (std.posix.errno(n) != .INTR) return error.SocketFlagsFailed;
    };
    while (std.c.fcntl(fd, std.c.F.SETFL, flags | @as(c_int, @bitCast(std.c.O{ .NONBLOCK = true }))) < 0) {
        if (std.posix.errno(-1) != .INTR) return error.SocketFlagsFailed;
    }
    while (std.c.fcntl(fd, std.c.F.SETFD, @as(c_int, std.c.FD_CLOEXEC)) < 0) {
        if (std.posix.errno(-1) != .INTR) return error.SocketFlagsFailed;
    }
}

pub fn configureSocket(fd: std.posix.fd_t) void {
    const one: c_int = 1;
    _ = std.c.setsockopt(fd, std.c.IPPROTO.TCP, std.c.TCP.NODELAY, @ptrCast(&one), @sizeOf(c_int));
    if (comptime builtin.os.tag.isDarwin()) {
        _ = std.c.setsockopt(fd, std.posix.SOL.SOCKET, std.posix.SO.NOSIGPIPE, &one, @sizeOf(c_int));
    }
}

fn extractPeerIp(sa: *const std.posix.sockaddr.storage, sa_len: std.posix.socklen_t) sec.PeerIp {
    if (sa.family == std.posix.AF.INET and sa_len >= @sizeOf(std.posix.sockaddr.in)) {
        const sin: *const std.posix.sockaddr.in = @ptrCast(@alignCast(sa));
        var out = sec.PeerIp{ .tag = .ip4 };
        const addr_bytes: [4]u8 = @bitCast(sin.addr);
        @memcpy(out.bytes[0..4], &addr_bytes);
        return out;
    }
    if (sa.family == std.posix.AF.INET6 and sa_len >= @sizeOf(std.posix.sockaddr.in6)) {
        const sin6: *const std.posix.sockaddr.in6 = @ptrCast(@alignCast(sa));
        return .{ .tag = .ip6, .bytes = sin6.addr };
    }
    return .{};
}

const ConnState = enum(u8) {
    free,
    parked,
    queued,
    active,
};

const DetachedConn = struct {
    fd: std.posix.fd_t = -1,
    tls_conn: ?sdk.tls.Connection = null,
    write_failed: bool = false,

    fn close(self: *DetachedConn) void {
        if (self.tls_conn) |*tc| {
            var guard = SigpipeGuard.enter();
            defer guard.leave();
            // Emit nonblocking TLS `close_notify` on clean idle/evicted sockets so
            // OpenSSL 3 clients observe `SSL_ERROR_ZERO_RETURN` instead of truncation EOF.
            if (tc.handshaken and !self.write_failed and tc.pending_write == null) {
                _ = tc.shutdown() catch {};
            }
            tc.deinit();
            self.tls_conn = null;
        }
        if (self.fd >= 0) {
            _ = std.c.close(self.fd);
            self.fd = -1;
        }
    }
};

const ConnSlot = struct {
    state: ConnState = .free,
    fd: std.posix.fd_t = -1,
    tls_conn: ?sdk.tls.Connection = null,
    peer_ip: sec.PeerIp = .{},
    poll_events: i16 = std.posix.POLL.IN,
    timed_out: bool = false,
    requests_handled: u32 = 0,
    deadline_ns: i96 = 0,
    write_failed: bool = false,
    filled: usize = 0,
    dirty_len: usize = 0,
    buf: [max_header_bytes]u8 = undefined,

    fn hasPendingTlsRead(self: *const ConnSlot) bool {
        if (self.tls_conn) |*tc| return tc.hasPendingRead();
        return false;
    }

    fn isEvictableKeepAlive(self: *const ConnSlot) bool {
        return self.state == .parked and
            self.requests_handled > 0 and
            self.filled == 0 and
            (self.tls_conn == null or self.tls_conn.?.handshaken);
    }

    fn detachLocked(self: *ConnSlot) DetachedConn {
        const out = DetachedConn{
            .fd = self.fd,
            .tls_conn = self.tls_conn,
            .write_failed = self.write_failed,
        };
        self.fd = -1;
        self.tls_conn = null;
        self.state = .free;
        self.poll_events = std.posix.POLL.IN;
        self.timed_out = false;
        self.requests_handled = 0;
        self.deadline_ns = 0;
        self.write_failed = false;
        const scrub_end = @max(self.filled, self.dirty_len);
        if (scrub_end > 0) std.crypto.secureZero(u8, self.buf[0..scrub_end]);
        self.filled = 0;
        self.dirty_len = 0;
        return out;
    }
};

const ConnDisposition = enum {
    park_keepalive,
    park_wait,
    requeue_ready,
    graceful_close,
    abort_close,
};

pub const Gateway = struct {
    allocator: A,
    io: std.Io,
    client: *sdk.Client,
    options: Options,
    tls_ctx: ?sdk.tls.Context,
    rate_limiter: sec.RateLimiter,
    tenant_guard: sec.TenantGuard,
    session_signer: auth_mod.SessionSigner,
    access_log: sec.AccessLog,
    console: ?static_files.StaticConsoleDir = null,
    req_id_seed: u64,
    trace_seed: [32]u8,
    req_id_seq: std.atomic.Value(u64) = .init(1),

    listener: std.Io.net.Server,
    bound_address: std.Io.net.IpAddress,
    wake_fds: [2]std.posix.fd_t,

    stopping: std.atomic.Value(bool) = .init(false),
    accept_thread: ?std.Thread = null,
    workers: []std.Thread,

    queue_lock: std.Io.Mutex = .init,
    queue_cond: std.Io.Condition = .init,
    conns: []ConnSlot,
    work_queue: []usize,
    queue_head: usize = 0,
    queue_count: usize = 0,
    accept_pfds: []std.posix.pollfd,
    accept_slot_map: []usize,

    // Operational metrics
    active_connections: std.atomic.Value(usize) = .init(0),
    idle_connections: std.atomic.Value(usize) = .init(0),
    requests_total: std.atomic.Value(u64) = .init(0),
    reused_requests_total: std.atomic.Value(u64) = .init(0),
    errors_total: std.atomic.Value(u64) = .init(0),
    rate_limited_total: std.atomic.Value(u64) = .init(0),
    compressed_responses_total: std.atomic.Value(u64) = .init(0),
    outcome_unknown_total: std.atomic.Value(u64) = .init(0),
    mutate_requests: std.atomic.Value(u64) = .init(0),
    bulk_requests: std.atomic.Value(u64) = .init(0),
    search_requests: std.atomic.Value(u64) = .init(0),
    page_requests: std.atomic.Value(u64) = .init(0),
    status_requests: std.atomic.Value(u64) = .init(0),
    admin_requests: std.atomic.Value(u64) = .init(0),
    request_duration_hist: sdk.histogram.LatencyHistogram = .{},

    pub fn create(a: A, io: std.Io, bind: std.Io.net.IpAddress, client: *sdk.Client, options: Options) !*Gateway {
        if (options.worker_threads == 0 or options.worker_threads > 64 or
            options.max_connections == 0 or options.max_connections > 4096 or
            options.max_body_bytes == 0 or options.io_timeout_ns == 0 or
            options.max_requests_per_conn == 0)
        {
            return error.InvalidOptions;
        }
        for (options.auth.tokens, 0..) |tb, i| {
            if (!isAsciiToken(tb.client_id) or tb.client_id.len > 128) return error.InvalidOptions;
            for (options.auth.tokens[0..i]) |prev_tb| {
                if (std.crypto.timing_safe.eql([32]u8, prev_tb.token_sha256, tb.token_sha256)) {
                    return error.InvalidOptions;
                }
            }
        }

        var tls_ctx: ?sdk.tls.Context = if (options.tls) |topt|
            try sdk.tls.Context.server(topt.certificate_file, topt.private_key_file, topt.certificate_bytes)
        else
            null;
        errdefer if (tls_ctx) |*tc| tc.deinit();

        const rate_limiter = try sec.RateLimiter.init(io);
        var tenant_guard = try sec.TenantGuard.init(io);
        errdefer tenant_guard.deinit();
        var session_signer = if (options.session_secret) |sec_key|
            auth_mod.SessionSigner.initFromSecret(sec_key)
        else
            try auth_mod.SessionSigner.init(io);
        errdefer session_signer.deinit();
        var stored_options = options;
        if (stored_options.session_secret) |*s| std.crypto.secureZero(u8, s);
        stored_options.session_secret = null;
        var access_log = try sec.AccessLog.init(a, io, options.access_log_path);
        errdefer access_log.deinit();
        var console: ?static_files.StaticConsoleDir = if (options.console_dir) |cdir|
            try static_files.StaticConsoleDir.open(a, io, cdir)
        else
            null;
        errdefer if (console) |*cd| cd.deinit();

        var seed_bytes: [8]u8 = undefined;
        try io.randomSecure(&seed_bytes);
        const req_id_seed = std.mem.readInt(u64, &seed_bytes, .little);
        var trace_seed: [32]u8 = undefined;
        try io.randomSecure(&trace_seed);

        var listener = try bind.listen(io, .{ .reuse_address = true });
        errdefer listener.deinit(io);
        try setNonblocking(listener.socket.handle);

        var wake_fds: [2]std.posix.fd_t = .{ -1, -1 };
        if (std.c.socketpair(std.c.AF.UNIX, std.c.SOCK.STREAM, 0, &wake_fds) != 0) {
            return error.WakeSocketFailed;
        }
        errdefer {
            _ = std.c.close(wake_fds[0]);
            _ = std.c.close(wake_fds[1]);
        }
        try setNonblocking(wake_fds[0]);
        try setNonblocking(wake_fds[1]);
        configureSocket(wake_fds[1]);

        const workers = try a.alloc(std.Thread, options.worker_threads);
        errdefer a.free(workers);
        const conns = try a.alloc(ConnSlot, options.max_connections);
        errdefer a.free(conns);
        @memset(conns, .{});
        const work_queue = try a.alloc(usize, options.max_connections);
        errdefer a.free(work_queue);
        const accept_pfds = try a.alloc(std.posix.pollfd, 2 + options.max_connections);
        errdefer a.free(accept_pfds);
        const accept_slot_map = try a.alloc(usize, options.max_connections);
        errdefer a.free(accept_slot_map);

        const self = try a.create(Gateway);
        errdefer a.destroy(self);

        self.* = .{
            .allocator = a,
            .io = io,
            .client = client,
            .options = stored_options,
            .tls_ctx = tls_ctx,
            .rate_limiter = rate_limiter,
            .tenant_guard = tenant_guard,
            .session_signer = session_signer,
            .access_log = access_log,
            .console = console,
            .req_id_seed = req_id_seed,
            .trace_seed = trace_seed,
            .listener = listener,
            .bound_address = listener.socket.address,
            .wake_fds = wake_fds,
            .workers = workers,
            .conns = conns,
            .work_queue = work_queue,
            .accept_pfds = accept_pfds,
            .accept_slot_map = accept_slot_map,
        };

        var spawned: usize = 0;
        errdefer {
            self.stopping.store(true, .release);
            self.queue_lock.lockUncancelable(io);
            self.queue_cond.broadcast(io);
            self.queue_lock.unlock(io);
            for (self.workers[0..spawned]) |th| th.join();
        }
        while (spawned < options.worker_threads) : (spawned += 1) {
            self.workers[spawned] = try std.Thread.spawn(.{}, workerLoop, .{self});
        }

        self.accept_thread = try std.Thread.spawn(.{}, acceptLoop, .{self});
        return self;
    }

    pub fn address(self: *const Gateway) std.Io.net.IpAddress {
        return self.bound_address;
    }

    pub fn isTls(self: *const Gateway) bool {
        return self.tls_ctx != null;
    }

    pub fn reopenAccessLog(self: *Gateway) !void {
        try self.access_log.reopen();
    }

    pub fn sdkCallOpts(uclient: *sdk.Client, obs: sdk.trace.Context) sdk.CallOptions {
        var opts = uclient.defaultCallOptions();
        opts.observation = obs;
        return opts;
    }

    pub fn sdkCallOptsFor(uclient: *sdk.Client, obs: sdk.trace.Context, principal: sec.Principal) sdk.CallOptions {
        var opts = uclient.defaultCallOptions();
        opts.observation = obs;
        opts.act_as = principal.act_as;
        opts.credential_sha256 = principal.credential_sha256;
        return opts;
    }

    pub fn stop(self: *Gateway) void {
        if (self.stopping.swap(true, .acq_rel)) return;
        const b = [1]u8{'s'};
        _ = std.c.send(self.wake_fds[1], &b, 1, send_flags);

        // Interrupt all open sockets via `shutdown(SHUT_RDWR)` without calling `close(fd)` or
        // `SSL_shutdown` while `acceptLoop` may be entering `poll(accept_pfds)`; actual fd/TLS
        // teardown runs strictly after `accept_thread` and `workers` join in `destroy()`.
        self.queue_lock.lockUncancelable(self.io);
        self.queue_head = 0;
        self.queue_count = 0;
        for (self.conns) |*slot| {
            if (slot.state != .free and slot.fd >= 0) {
                _ = std.c.shutdown(slot.fd, std.c.SHUT.RDWR);
            }
            if (slot.state == .queued) {
                slot.state = .parked;
            }
        }
        self.idle_connections.store(0, .release);
        self.queue_cond.broadcast(self.io);
        self.queue_lock.unlock(self.io);
    }

    pub fn destroy(self: *Gateway) void {
        self.stop();
        if (self.accept_thread) |th| th.join();
        self.accept_thread = null;
        for (self.workers) |th| th.join();

        for (self.conns) |*slot| {
            if (slot.state != .free) {
                var dc = slot.detachLocked();
                dc.close();
            }
        }
        self.tenant_guard.deinit();
        self.session_signer.deinit();
        self.access_log.deinit();
        if (self.console) |*cd| cd.deinit();
        if (self.tls_ctx) |*tc| tc.deinit();

        self.allocator.free(self.accept_slot_map);
        self.allocator.free(self.accept_pfds);
        self.allocator.free(self.work_queue);
        self.allocator.free(self.conns);
        self.allocator.free(self.workers);
        _ = std.c.close(self.wake_fds[0]);
        _ = std.c.close(self.wake_fds[1]);
        self.listener.deinit(self.io);
        self.allocator.destroy(self);
    }

    fn wakeAccept(self: *Gateway) void {
        const b = [1]u8{'q'};
        _ = std.c.send(self.wake_fds[1], &b, 1, send_flags);
    }

    fn pushWorkLocked(self: *Gateway, slot_idx: usize) void {
        std.debug.assert(self.queue_count < self.work_queue.len);
        const tail = (self.queue_head + self.queue_count) % self.work_queue.len;
        self.work_queue[tail] = slot_idx;
        self.queue_count += 1;
        self.conns[slot_idx].state = .queued;
    }

    fn hasFreeOrEvictableSlotLocked(self: *const Gateway) bool {
        if (self.stopping.load(.acquire) or self.queue_count >= self.work_queue.len) return false;
        for (self.conns) |*slot| {
            if (slot.state == .free or slot.isEvictableKeepAlive()) return true;
        }
        return false;
    }

    fn acceptLoop(self: *Gateway) void {
        blockThreadSigpipe();
        const listener_fd = self.listener.socket.handle;
        var backoff_until_ns: i96 = 0;

        while (!self.stopping.load(.acquire)) {
            const now = std.Io.Clock.awake.now(self.io).nanoseconds;

            var expired_buf: [32]DetachedConn = undefined;
            var expired_n: usize = 0;
            var parked_count: usize = 0;
            var idle_keepalive_count: usize = 0;
            var timed_out_signaled: usize = 0;
            var has_free_or_evictable = false;
            var earliest_deadline_ns: ?i96 = null;

            self.queue_lock.lockUncancelable(self.io);
            for (self.conns, 0..) |*slot, idx| {
                switch (slot.state) {
                    .free => has_free_or_evictable = true,
                    .parked => {
                        if (now >= slot.deadline_ns) {
                            if (slot.filled > 0 and !slot.timed_out and self.queue_count < self.work_queue.len) {
                                slot.timed_out = true;
                                self.pushWorkLocked(idx);
                                timed_out_signaled += 1;
                            } else if (expired_n < expired_buf.len) {
                                expired_buf[expired_n] = slot.detachLocked();
                                expired_n += 1;
                                has_free_or_evictable = true;
                            } else {
                                earliest_deadline_ns = now;
                            }
                        } else {
                            if (slot.isEvictableKeepAlive()) {
                                has_free_or_evictable = true;
                                idle_keepalive_count += 1;
                            }
                            self.accept_pfds[2 + parked_count] = .{
                                .fd = slot.fd,
                                .events = slot.poll_events,
                                .revents = 0,
                            };
                            self.accept_slot_map[parked_count] = idx;
                            parked_count += 1;
                            earliest_deadline_ns = if (earliest_deadline_ns) |prev| @min(prev, slot.deadline_ns) else slot.deadline_ns;
                        }
                    },
                    .queued, .active => {},
                }
            }
            if (timed_out_signaled > 0) {
                if (timed_out_signaled == 1) self.queue_cond.signal(self.io) else self.queue_cond.broadcast(self.io);
            }
            self.idle_connections.store(idle_keepalive_count, .release);
            const can_accept = has_free_or_evictable and (self.queue_count < self.work_queue.len) and (now >= backoff_until_ns);
            self.queue_lock.unlock(self.io);

            for (expired_buf[0..expired_n]) |*dc| dc.close();
            if (expired_n == expired_buf.len) continue; // Drain remaining expired slots immediately.

            self.accept_pfds[0] = .{ .fd = self.wake_fds[0], .events = std.posix.POLL.IN, .revents = 0 };
            self.accept_pfds[1] = .{
                .fd = if (can_accept) listener_fd else -1,
                .events = std.posix.POLL.IN,
                .revents = 0,
            };
            const nfds: usize = 2 + parked_count;

            var next_wake_ns: ?i96 = earliest_deadline_ns;
            if (backoff_until_ns > now) {
                next_wake_ns = if (next_wake_ns) |prev| @min(prev, backoff_until_ns) else backoff_until_ns;
            }
            const timeout_ms: c_int = if (next_wake_ns) |target_ns| blk: {
                if (target_ns <= now) break :blk 0;
                const rem = target_ns - now;
                break :blk @intCast(@min(@divTrunc(rem + std.time.ns_per_ms - 1, std.time.ns_per_ms), 1000));
            } else -1;

            const rc = std.c.poll(self.accept_pfds.ptr, @intCast(nfds), timeout_ms);
            if (rc < 0) {
                switch (std.posix.errno(rc)) {
                    .INTR, .AGAIN => continue,
                    else => {
                        _ = std.c.poll(self.accept_pfds.ptr, 1, 20);
                        continue;
                    },
                }
            }
            if (self.stopping.load(.acquire)) break;

            if ((self.accept_pfds[0].revents & std.posix.POLL.IN) != 0) {
                var drain: [32]u8 = undefined;
                while (std.c.read(self.wake_fds[0], &drain, drain.len) > 0) {}
                if (self.stopping.load(.acquire)) break;
            }

            // 1. Dispatch ready parked connections to workers.
            if (parked_count > 0) {
                var signaled: usize = 0;
                var keepalive_woken: usize = 0;
                self.queue_lock.lockUncancelable(self.io);
                for (0..parked_count) |i| {
                    if (self.accept_pfds[2 + i].revents == 0) continue;
                    const sidx = self.accept_slot_map[i];
                    if (self.conns[sidx].state == .parked and self.queue_count < self.work_queue.len) {
                        if (self.conns[sidx].isEvictableKeepAlive()) keepalive_woken += 1;
                        self.pushWorkLocked(sidx);
                        signaled += 1;
                    }
                }
                if (keepalive_woken > 0) {
                    const cur = self.idle_connections.load(.monotonic);
                    self.idle_connections.store(cur -| keepalive_woken, .release);
                }
                if (signaled > 0) {
                    if (signaled == 1) self.queue_cond.signal(self.io) else self.queue_cond.broadcast(self.io);
                }
                self.queue_lock.unlock(self.io);
            }

            // 2. Accept new incoming TCP connections ONLY while a `.free` or evictable
            //    idle Keep-Alive slot (`requests_handled > 0`) is available; excess burst
            //    SYNs wait in the kernel `listen` backlog instead of being accepted + RSTed.
            if (can_accept and (self.accept_pfds[1].revents & std.posix.POLL.IN) != 0) {
                while (!self.stopping.load(.acquire)) {
                    self.queue_lock.lockUncancelable(self.io);
                    const slot_avail = self.hasFreeOrEvictableSlotLocked();
                    self.queue_lock.unlock(self.io);
                    if (!slot_avail) break;

                    var peer_sa: std.posix.sockaddr.storage = std.mem.zeroes(std.posix.sockaddr.storage);
                    var peer_len: std.posix.socklen_t = @sizeOf(std.posix.sockaddr.storage);
                    const accepted = std.c.accept(listener_fd, @ptrCast(&peer_sa), &peer_len);
                    if (accepted < 0) {
                        switch (std.posix.errno(accepted)) {
                            .INTR, .CONNABORTED => continue,
                            .AGAIN => break,
                            else => {
                                backoff_until_ns = std.Io.Clock.awake.now(self.io).nanoseconds + 20 * std.time.ns_per_ms;
                                break;
                            },
                        }
                    }
                    setNonblocking(accepted) catch {
                        _ = std.c.close(accepted);
                        continue;
                    };
                    configureSocket(accepted);
                    const peer_ip = extractPeerIp(&peer_sa, peer_len);

                    var evicted = DetachedConn{};
                    var enqueued = false;

                    self.queue_lock.lockUncancelable(self.io);
                    if (!self.stopping.load(.acquire) and self.queue_count < self.work_queue.len) {
                        var chosen: ?usize = null;
                        for (self.conns, 0..) |slot, idx| {
                            if (slot.state == .free) {
                                chosen = idx;
                                break;
                            }
                        }
                        if (chosen == null) {
                            var oldest_idx: ?usize = null;
                            var oldest_dl: i96 = std.math.maxInt(i96);
                            for (self.conns, 0..) |*slot, idx| {
                                if (slot.isEvictableKeepAlive() and slot.deadline_ns <= oldest_dl) {
                                    oldest_dl = slot.deadline_ns;
                                    oldest_idx = idx;
                                }
                            }
                            if (oldest_idx) |oi| {
                                evicted = self.conns[oi].detachLocked();
                                chosen = oi;
                            }
                        }
                        if (chosen) |cidx| {
                            // Park newly accepted sockets in `acceptLoop`'s `poll(POLLIN)` with a fixed,
                            // non-resetting `io_timeout_ns` deadline until the full first HTTP header block
                            // arrives — zero worker pinning and 100% compatible with `keep_alive_timeout_ns == 0`.
                            const slot = &self.conns[cidx];
                            slot.state = .parked;
                            slot.fd = accepted;
                            slot.tls_conn = null;
                            slot.peer_ip = peer_ip;
                            slot.poll_events = std.posix.POLL.IN;
                            slot.timed_out = false;
                            slot.requests_handled = 0;
                            slot.deadline_ns = std.Io.Clock.awake.now(self.io).nanoseconds + @as(i96, @intCast(self.options.io_timeout_ns));
                            slot.write_failed = false;
                            slot.filled = 0;
                            slot.dirty_len = 0;
                            enqueued = true;
                        }
                    }
                    self.queue_lock.unlock(self.io);

                    evicted.close();
                    if (!enqueued) {
                        _ = std.c.close(accepted);
                        break;
                    }
                }
            }
        }
    }

    fn workerLoop(self: *Gateway) void {
        blockThreadSigpipe();
        defer compress.releaseThreadLocal();
        while (true) {
            self.queue_lock.lockUncancelable(self.io);
            while (self.queue_count == 0 and !self.stopping.load(.acquire)) {
                self.queue_cond.waitUncancelable(self.io, &self.queue_lock);
            }
            if (self.queue_count == 0 and self.stopping.load(.acquire)) {
                self.queue_lock.unlock(self.io);
                return;
            }
            const slot_idx = self.work_queue[self.queue_head];
            self.queue_head = (self.queue_head + 1) % self.work_queue.len;
            self.queue_count -= 1;
            self.conns[slot_idx].state = .active;
            self.queue_lock.unlock(self.io);

            _ = self.active_connections.fetchAdd(1, .monotonic);
            const disp = self.processActiveConn(&self.conns[slot_idx]);
            _ = self.active_connections.fetchSub(1, .monotonic);

            if (disp == .graceful_close) {
                self.finishGracefulClose(&self.conns[slot_idx]);
            }

            var to_close = DetachedConn{};
            var need_wake_accept = false;

            self.queue_lock.lockUncancelable(self.io);
            if (self.stopping.load(.acquire)) {
                to_close = self.conns[slot_idx].detachLocked();
            } else switch (disp) {
                .park_keepalive => {
                    std.debug.assert(self.conns[slot_idx].filled == 0 and !self.conns[slot_idx].hasPendingTlsRead());
                    self.conns[slot_idx].state = .parked;
                    self.conns[slot_idx].poll_events = std.posix.POLL.IN;
                    self.conns[slot_idx].deadline_ns = std.Io.Clock.awake.now(self.io).nanoseconds + @as(i96, @intCast(self.options.keep_alive_timeout_ns));
                    need_wake_accept = true;
                },
                .park_wait => {
                    std.debug.assert(!self.conns[slot_idx].hasPendingTlsRead());
                    self.conns[slot_idx].state = .parked;
                    need_wake_accept = true;
                },
                .requeue_ready => {
                    if (self.queue_count < self.work_queue.len) {
                        self.pushWorkLocked(slot_idx);
                        self.queue_cond.signal(self.io);
                    } else {
                        to_close = self.conns[slot_idx].detachLocked();
                    }
                },
                .graceful_close, .abort_close => {
                    to_close = self.conns[slot_idx].detachLocked();
                    need_wake_accept = true;
                },
            }
            self.queue_lock.unlock(self.io);

            to_close.close();
            if (need_wake_accept) self.wakeAccept();
        }
    }

    fn pollSocketWait(self: *Gateway, fd: std.posix.fd_t, events: i16, deadline_ns: i96) !void {
        const now = std.Io.Clock.awake.now(self.io).nanoseconds;
        if (now >= deadline_ns) return error.Timeout;
        const rem_ms: c_int = @intCast(@min(@divTrunc(deadline_ns - now + std.time.ns_per_ms - 1, std.time.ns_per_ms), 250));
        var pfd = [1]std.posix.pollfd{.{ .fd = fd, .events = events, .revents = 0 }};
        const rc = std.c.poll(&pfd, 1, rem_ms);
        if (rc < 0 and std.posix.errno(rc) != .INTR) return error.IoFailed;
        if (rc > 0 and (pfd[0].revents & (std.posix.POLL.ERR | std.posix.POLL.NVAL)) != 0) return error.IoFailed;
    }

    const NonblockingStep = enum {
        ready,
        park_wait,
        graceful_close,
        abort_close,
    };

    /// Drives TLS server handshake strictly non-blockingly so slow/stalled `ClientHello`
    /// trickles park in `acceptLoop`'s `poll()` instead of pinning worker threads.
    fn stepTlsHandshakeNonblocking(self: *Gateway, slot: *ConnSlot) NonblockingStep {
        const ctx = self.tls_ctx orelse return .ready;
        if (slot.tls_conn == null) {
            slot.tls_conn = sdk.tls.Connection.init(ctx, slot.fd, null) catch return .abort_close;
        }
        const tc = &slot.tls_conn.?;
        while (!tc.handshaken) {
            if (self.stopping.load(.acquire)) return .abort_close;
            if (std.Io.Clock.awake.now(self.io).nanoseconds >= slot.deadline_ns) return .abort_close;
            switch (tc.handshake() catch return .abort_close) {
                .ready => return .ready,
                .closed => return .graceful_close,
                .wait => |w| {
                    slot.poll_events = if (w == .read) std.posix.POLL.IN else std.posix.POLL.OUT;
                    return .park_wait;
                },
            }
        }
        return .ready;
    }

    const HeaderReadStep = union(enum) {
        bytes: usize,
        park_wait,
        timeout,
        eof,
        failed,
    };

    /// Reads available HTTP header bytes strictly non-blockingly (`SSL_read_ex` / `O_NONBLOCK` `recv`).
    /// Latches `slot.deadline_ns` ONCE on the first HTTP byte of a reused Keep-Alive connection so
    /// 1-byte Slowloris header or TLS-record trickles can neither pin workers nor extend deadlines.
    fn tryReadHeaderNonblocking(self: *Gateway, slot: *ConnSlot, dst: []u8) HeaderReadStep {
        const now = std.Io.Clock.awake.now(self.io).nanoseconds;
        if (now >= slot.deadline_ns) return .timeout;

        if (slot.tls_conn) |*tc| {
            switch (tc.read(dst) catch return .failed) {
                .ready => |n| {
                    if (n == 0) return .eof;
                    if (slot.filled == 0 and slot.requests_handled > 0) {
                        slot.deadline_ns = now + @as(i96, @intCast(self.options.io_timeout_ns));
                    }
                    return .{ .bytes = n };
                },
                .closed => return .eof,
                .wait => |w| {
                    slot.poll_events = if (w == .read) std.posix.POLL.IN else std.posix.POLL.OUT;
                    return .park_wait;
                },
            }
        }

        while (true) {
            const rc = std.c.recv(slot.fd, dst.ptr, dst.len, std.c.MSG.DONTWAIT);
            if (rc > 0) {
                if (slot.filled == 0 and slot.requests_handled > 0) {
                    slot.deadline_ns = now + @as(i96, @intCast(self.options.io_timeout_ns));
                }
                return .{ .bytes = @intCast(rc) };
            }
            if (rc == 0) return .eof;
            switch (std.posix.errno(rc)) {
                .INTR => continue,
                .AGAIN => {
                    slot.poll_events = std.posix.POLL.IN;
                    return .park_wait;
                },
                else => return .failed,
            }
        }
    }

    fn connReadWithDeadline(self: *Gateway, slot: *ConnSlot, dst: []u8, deadline_ns: i96) !usize {
        if (slot.tls_conn) |*tc| {
            while (!self.stopping.load(.acquire)) {
                switch (tc.read(dst) catch return error.ReadFailed) {
                    .ready => |n| return n,
                    .closed => return 0,
                    .wait => |w| {
                        const ev: i16 = if (w == .read) std.posix.POLL.IN else std.posix.POLL.OUT;
                        self.pollSocketWait(slot.fd, ev, deadline_ns) catch |err| {
                            if (err == error.Timeout) return error.Timeout;
                            return error.ReadFailed;
                        };
                    },
                }
            }
            return error.Stopping;
        }
        return self.rawReadWithDeadline(slot.fd, dst, deadline_ns);
    }

    fn connWriteAllWithDeadline(self: *Gateway, slot: *ConnSlot, bytes: []const u8, deadline_ns: i96) bool {
        if (slot.tls_conn) |*tc| {
            var sent: usize = 0;
            while (sent < bytes.len and !self.stopping.load(.acquire)) {
                const rem = bytes[sent..];
                const step = tc.write(rem) catch {
                    slot.write_failed = true;
                    return false;
                };
                switch (step) {
                    .ready => |n| {
                        sent += n;
                    },
                    .closed => {
                        slot.write_failed = true;
                        return false;
                    },
                    .wait => |w| {
                        const ev: i16 = if (w == .read) std.posix.POLL.IN else std.posix.POLL.OUT;
                        self.pollSocketWait(slot.fd, ev, deadline_ns) catch {
                            slot.write_failed = true;
                            return false;
                        };
                    },
                }
            }
            if (sent != bytes.len) slot.write_failed = true;
            return sent == bytes.len;
        }
        const ok = self.rawWriteAllWithDeadline(slot.fd, bytes, deadline_ns);
        if (!ok) slot.write_failed = true;
        return ok;
    }

    fn finishGracefulClose(self: *Gateway, slot: *ConnSlot) void {
        _ = self;
        if (slot.tls_conn) |*tc| {
            if (tc.handshaken and !slot.write_failed and tc.pending_write == null) {
                _ = tc.shutdown() catch {};
            }
        }
        if (slot.fd >= 0) {
            _ = std.c.shutdown(slot.fd, std.c.SHUT.WR);
            var drain: [1024]u8 = undefined;
            var drained: usize = 0;
            while (drained < 32 * 1024) {
                const r = std.c.recv(slot.fd, &drain, drain.len, std.c.MSG.DONTWAIT);
                if (r > 0) drained += @intCast(r) else break;
            }
        }
    }

    pub fn rawReadWithDeadline(self: *Gateway, fd: std.posix.fd_t, dst: []u8, deadline_ns: i96) !usize {
        while (!self.stopping.load(.acquire)) {
            const n = std.c.recv(fd, dst.ptr, dst.len, std.c.MSG.DONTWAIT);
            if (n > 0) return @intCast(n);
            if (n == 0) return 0;
            switch (std.posix.errno(n)) {
                .INTR => continue,
                .AGAIN => {
                    self.pollSocketWait(fd, std.posix.POLL.IN, deadline_ns) catch |err| {
                        if (err == error.Timeout) return error.Timeout;
                        return error.ReadFailed;
                    };
                },
                else => return error.ReadFailed,
            }
        }
        return error.Stopping;
    }

    pub fn rawWriteAllWithDeadline(self: *Gateway, fd: std.posix.fd_t, bytes: []const u8, deadline_ns: i96) bool {
        var sent: usize = 0;
        while (sent < bytes.len and !self.stopping.load(.acquire)) {
            const rem = bytes[sent..];
            const n = std.c.send(fd, rem.ptr, rem.len, send_flags);
            if (n > 0) {
                sent += @intCast(n);
                continue;
            }
            if (n == 0) return false;
            switch (std.posix.errno(n)) {
                .INTR => continue,
                .AGAIN => {
                    self.pollSocketWait(fd, std.posix.POLL.OUT, deadline_ns) catch return false;
                },
                else => return false,
            }
        }
        return sent == bytes.len;
    }

    fn sendFormattedResponse(
        self: *Gateway,
        slot: *ConnSlot,
        resp: HttpResponse,
        request_id: []const u8,
        obs: sdk.trace.Context,
        cors_match: ?sec.CorsConfig.Match,
        is_cors_preflight: bool,
        enc: compress.Encoding,
        keep_alive: bool,
        deadline_ns: i96,
    ) ?struct { wire_body_len: usize, actual_enc: compress.Encoding } {
        var compressed_owned: ?[]u8 = null;
        defer if (compressed_owned) |cb| self.allocator.free(cb);

        var actual_enc: compress.Encoding = .identity;
        var payload: []const u8 = resp.body;
        if (!is_cors_preflight and resp.status != 204 and resp.compressible and !resp.sensitive_body and self.options.min_compress_bytes > 0 and enc != .identity) {
            if (compress.compressBody(self.allocator, enc, resp.body, self.options.min_compress_bytes) catch null) |cb| {
                compressed_owned = cb;
                payload = cb;
                actual_enc = enc;
                _ = self.compressed_responses_total.fetchAdd(1, .monotonic);
            }
        }

        const extra = resp.extra_headers_owned orelse resp.extra_headers;
        const sensitive = resp.sensitive_body or resp.extra_headers_owned != null;
        var out: std.Io.Writer.Allocating = .init(self.allocator);
        defer {
            if (sensitive) std.crypto.secureZero(u8, out.written());
            out.deinit();
        }
        if (sensitive) {
            const cors_est: usize = if (cors_match) |cm|
                cm.origin_value.len + self.options.cors.allow_methods.len + self.options.cors.allow_headers.len + self.options.cors.expose_headers.len
            else
                0;
            const body_est: usize = if (!resp.is_head and resp.status != 204) payload.len else 0;
            out.ensureTotalCapacity(1024 + request_id.len + extra.len + body_est + cors_est) catch return null;
        }
        const w = &out.writer;

        w.print("HTTP/1.1 {d} {s}\r\n", .{ resp.status, json_out.statusText(resp.status) }) catch return null;
        if (resp.status != 204) {
            w.print("Content-Type: {s}\r\n", .{resp.content_type}) catch return null;
        }
        if (std.mem.indexOf(u8, extra, "Cache-Control:") == null) {
            w.writeAll("Cache-Control: no-store\r\n") catch return null;
        }
        var tp_buf: [55]u8 = undefined;
        w.print("X-Request-Id: {s}\r\n", .{request_id}) catch return null;
        w.print("traceparent: {s}\r\n", .{obs.formatTraceParent(&tp_buf)}) catch return null;

        if (actual_enc.headerValue()) |ce| {
            w.print("Content-Encoding: {s}\r\n", .{ce}) catch return null;
        }

        const vary_ae = !is_cors_preflight and resp.status != 204 and resp.compressible and self.options.min_compress_bytes > 0;
        const vary_origin = if (cors_match) |cm| cm.vary_origin else (self.options.cors.enabled() and !self.corsHasWildcard());
        if (vary_ae and vary_origin) {
            w.writeAll("Vary: Accept-Encoding, Origin\r\n") catch return null;
        } else if (vary_ae) {
            w.writeAll("Vary: Accept-Encoding\r\n") catch return null;
        } else if (vary_origin) {
            w.writeAll("Vary: Origin\r\n") catch return null;
        }

        if (cors_match) |cm| {
            w.print("Access-Control-Allow-Origin: {s}\r\n", .{cm.origin_value}) catch return null;
            if (is_cors_preflight) {
                w.print(
                    "Access-Control-Allow-Methods: {s}\r\nAccess-Control-Allow-Headers: {s}\r\nAccess-Control-Max-Age: {d}\r\n",
                    .{ self.options.cors.allow_methods, self.options.cors.allow_headers, self.options.cors.max_age_seconds },
                ) catch return null;
            } else if (self.options.cors.expose_headers.len != 0) {
                w.print("Access-Control-Expose-Headers: {s}\r\n", .{self.options.cors.expose_headers}) catch return null;
            }
        }

        if (extra.len != 0) w.writeAll(extra) catch return null;

        // RFC 9110 §8.6: `204 No Content` MUST NOT send `Content-Length`.
        if (resp.status != 204) {
            w.print("Content-Length: {d}\r\n", .{payload.len}) catch return null;
        }

        if (keep_alive) {
            const timeout_secs: u64 = @max(self.options.keep_alive_timeout_ns / std.time.ns_per_s, 1);
            const rem_reqs: u32 = self.options.max_requests_per_conn -| slot.requests_handled;
            w.print("Connection: keep-alive\r\nKeep-Alive: timeout={d}, max={d}\r\n\r\n", .{ timeout_secs, rem_reqs }) catch return null;
        } else {
            w.writeAll("Connection: close\r\n\r\n") catch return null;
        }

        const send_body = !resp.is_head and resp.status != 204 and payload.len != 0;
        if (send_body and !sensitive and payload.len > 4096) {
            if (!self.connWriteAllWithDeadline(slot, out.written(), deadline_ns)) return null;
            if (!self.connWriteAllWithDeadline(slot, payload, deadline_ns)) return null;
        } else {
            if (send_body) w.writeAll(payload) catch return null;
            if (!self.connWriteAllWithDeadline(slot, out.written(), deadline_ns)) return null;
        }
        return .{ .wire_body_len = if (resp.is_head or resp.status == 204) 0 else payload.len, .actual_enc = actual_enc };
    }

    fn corsHasWildcard(self: *const Gateway) bool {
        for (self.options.cors.allow_origins) |ao| {
            if (std.mem.eql(u8, ao, "*")) return true;
        }
        return false;
    }

    pub fn makeJsonError(self: *Gateway, status: u16, code_name: []const u8, is_head: bool, extra_headers: []const u8) !HttpResponse {
        var out: std.Io.Writer.Allocating = .init(self.allocator);
        errdefer out.deinit();
        try out.writer.writeAll("{\"error\":");
        try json_out.writeJsonString(&out.writer, code_name);
        try out.writer.writeAll("}\n");
        return .{
            .status = status,
            .extra_headers = extra_headers,
            .body = try out.toOwnedSlice(),
            .is_head = is_head,
            .compressible = false,
        };
    }

    fn consumeBufferedBodyIfComplete(slot: *ConnSlot, header_end: usize, content_length: usize, scrub: bool) bool {
        const prev_filled = slot.filled;
        const already = prev_filled - header_end;
        if (already < content_length) {
            if (scrub) {
                const scrub_end = @max(prev_filled, slot.dirty_len);
                if (scrub_end > 0) std.crypto.secureZero(u8, slot.buf[0..scrub_end]);
                slot.filled = 0;
                slot.dirty_len = 0;
            }
            return false;
        }
        const consumed_total = header_end + content_length;
        const carry = prev_filled - consumed_total;
        if (carry > 0) {
            std.mem.copyForwards(u8, slot.buf[0..carry], slot.buf[consumed_total..prev_filled]);
        }
        if (scrub) {
            const scrub_end = @max(prev_filled, slot.dirty_len);
            if (scrub_end > carry) std.crypto.secureZero(u8, slot.buf[carry..scrub_end]);
            slot.dirty_len = carry;
        }
        slot.filled = carry;
        return true;
    }

    fn emitAccessRecord(
        self: *Gateway,
        slot: *const ConnSlot,
        started_ns: i96,
        request_id: []const u8,
        obs: sdk.trace.Context,
        method: []const u8,
        path: []const u8,
        status: u16,
        req_bytes: usize,
        resp_bytes: usize,
        client_id: []const u8,
        enc: compress.Encoding,
        reused_conn: bool,
    ) void {
        const now_awake = std.Io.Clock.awake.now(self.io).nanoseconds;
        const dur_ns: u64 = if (now_awake > started_ns) @intCast(now_awake - started_ns) else 0;
        self.request_duration_hist.recordNs(dur_ns);
        if (!self.access_log.isEnabled()) return;
        var ip_buf: [48]u8 = undefined;
        var tid_buf: [32]u8 = undefined;
        var sid_buf: [16]u8 = undefined;
        self.access_log.record(.{
            .ts_ns = std.Io.Clock.real.now(self.io).nanoseconds,
            .request_id = request_id,
            .trace_id = obs.traceIdHex(&tid_buf),
            .span_id = obs.spanIdHex(&sid_buf),
            .method = method,
            .path = path,
            .status = status,
            .duration_us = dur_ns / std.time.ns_per_us,
            .req_bytes = req_bytes,
            .resp_bytes = resp_bytes,
            .client = client_id,
            .peer_ip = slot.peer_ip.formatBuf(&ip_buf),
            .encoding = @tagName(enc),
            .reused_conn = reused_conn,
        });
    }

    fn emitHeaderTimeout408(self: *Gateway, slot: *ConnSlot, started_ns: i96, reused_conn: bool) ConnDisposition {
        var gen_req_id_buf: [32]u8 = undefined;
        const fallback_seq = self.req_id_seq.fetchAdd(1, .monotonic);
        const rid = sec.resolveOrGenerateRequestId(null, &gen_req_id_buf, self.req_id_seed, fallback_seq) catch unreachable;
        const obs = sdk.trace.Context.fromHttpHeaders(null, rid, self.trace_seed, fallback_seq);
        return self.emitFatalResponse(slot, started_ns, reused_conn, rid, obs, null, "TIMEOUT", "/", slot.filled, "unauthenticated", 408, "request_timeout", false);
    }

    fn emitFatalResponse(
        self: *Gateway,
        slot: *ConnSlot,
        started_ns: i96,
        reused_conn: bool,
        request_id: []const u8,
        obs: sdk.trace.Context,
        cors_match: ?sec.CorsConfig.Match,
        method: []const u8,
        path: []const u8,
        req_bytes: usize,
        client_id: []const u8,
        status: u16,
        code_name: []const u8,
        is_head: bool,
    ) ConnDisposition {
        _ = self.requests_total.fetchAdd(1, .monotonic);
        if (reused_conn) _ = self.reused_requests_total.fetchAdd(1, .monotonic);
        _ = self.errors_total.fetchAdd(1, .monotonic);
        const r = self.makeJsonError(status, code_name, is_head, "") catch return .abort_close;
        defer r.deinit(self.allocator);
        const wdl = std.Io.Clock.awake.now(self.io).nanoseconds + @as(i96, @intCast(self.options.io_timeout_ns));
        const sent_info = self.sendFormattedResponse(slot, r, request_id, obs, cors_match, false, .identity, false, wdl);
        self.emitAccessRecord(slot, started_ns, request_id, obs, method, path, status, req_bytes, if (sent_info) |si| si.wire_body_len else 0, client_id, .identity, reused_conn);
        return if (sent_info != null) .graceful_close else .abort_close;
    }

    const SingleReqOutcome = enum { keep_continue, park_wait, park_keepalive, graceful_close, abort_close };

    fn toSingleOutcome(d: ConnDisposition) SingleReqOutcome {
        return switch (d) {
            .park_wait => .park_wait,
            .park_keepalive => .park_keepalive,
            .graceful_close => .graceful_close,
            .abort_close, .requeue_ready => .abort_close,
        };
    }

    fn finishEarlyResponse(
        self: *Gateway,
        slot: *ConnSlot,
        ph: ParsedHeaders,
        started_ns: i96,
        reused_conn: bool,
        request_id: []const u8,
        obs: sdk.trace.Context,
        cors_match: ?sec.CorsConfig.Match,
        is_cors_preflight: bool,
        client_id: []const u8,
        resp: HttpResponse,
    ) SingleReqOutcome {
        const scrub_early = ph.authorization != null or ph.cookie != null or ph.csrf_token != null or
            std.mem.startsWith(u8, ph.path, "/v1/auth/login") or
            std.mem.startsWith(u8, ph.path, "/v1/security/users/");
        const body_drained = consumeBufferedBodyIfComplete(slot, ph.header_end, ph.content_length, scrub_early);
        _ = self.requests_total.fetchAdd(1, .monotonic);
        if (reused_conn) _ = self.reused_requests_total.fetchAdd(1, .monotonic);
        if (resp.status >= 400) _ = self.errors_total.fetchAdd(1, .monotonic);
        slot.requests_handled +|= 1;
        const keep = body_drained and self.canKeepAlive(ph, slot);
        const wdl = std.Io.Clock.awake.now(self.io).nanoseconds + @as(i96, @intCast(self.options.io_timeout_ns));
        if (keep and (slot.filled > 0 or slot.hasPendingTlsRead())) slot.deadline_ns = wdl;
        const sent_info = self.sendFormattedResponse(slot, resp, request_id, obs, cors_match, is_cors_preflight, .identity, keep, wdl) orelse return .abort_close;
        self.emitAccessRecord(slot, started_ns, request_id, obs, ph.method, ph.path, resp.status, ph.content_length, sent_info.wire_body_len, client_id, .identity, reused_conn);
        return if (keep) .keep_continue else .graceful_close;
    }

    fn processActiveConn(self: *Gateway, slot: *ConnSlot) ConnDisposition {
        if (slot.timed_out) {
            if (slot.filled == 0) return .graceful_close;
            return self.emitHeaderTimeout408(slot, std.Io.Clock.awake.now(self.io).nanoseconds, slot.requests_handled > 0);
        }

        switch (self.stepTlsHandshakeNonblocking(slot)) {
            .ready => {},
            .park_wait => return .park_wait,
            .graceful_close => return .graceful_close,
            .abort_close => return .abort_close,
        }

        var batch_idx: usize = 0;
        while (batch_idx < max_pipelined_batch) : (batch_idx += 1) {
            if (self.stopping.load(.acquire)) return .abort_close;
            if (batch_idx > 0 and slot.filled == 0 and !slot.hasPendingTlsRead()) break;
            switch (self.processOneRequest(slot, batch_idx)) {
                .keep_continue => continue,
                .park_wait => return .park_wait,
                .park_keepalive => return .park_keepalive,
                .graceful_close => return .graceful_close,
                .abort_close => return .abort_close,
            }
        }

        if (slot.filled > 0 or slot.hasPendingTlsRead()) {
            slot.deadline_ns = std.Io.Clock.awake.now(self.io).nanoseconds + @as(i96, @intCast(self.options.io_timeout_ns));
            return .requeue_ready;
        }
        return .park_keepalive;
    }

    fn processOneRequest(self: *Gateway, slot: *ConnSlot, batch_idx: usize) SingleReqOutcome {
        const started_ns = std.Io.Clock.awake.now(self.io).nanoseconds;
        const reused_conn = (slot.requests_handled > 0);

        var gen_req_id_buf: [32]u8 = undefined;
        const fallback_seq = self.req_id_seq.fetchAdd(1, .monotonic);

        var parsed_opt: ?ParsedHeaders = null;
        while (true) {
            if (slot.filled > 0) {
                parsed_opt = parseHeaders(slot.buf[0..slot.filled], self.options.max_body_bytes) catch |err| switch (err) {
                    error.Incomplete => null,
                    else => {
                        const head_like = std.mem.startsWith(u8, slot.buf[0..slot.filled], "HEAD ");
                        const status: u16 = switch (err) {
                            error.BadRequest, error.ImpersonationForbidden => 400,
                            error.HeadersTooLarge => 431,
                            error.PayloadTooLarge => 413,
                            error.ExpectationFailed => 417,
                            error.HttpVersionNotSupported => 505,
                            error.NotImplemented => 501,
                            error.Incomplete => unreachable,
                        };
                        const msg: []const u8 = switch (err) {
                            error.ImpersonationForbidden => "impersonation_forbidden",
                            error.HeadersTooLarge => "headers_too_large",
                            error.PayloadTooLarge => "payload_too_large",
                            error.ExpectationFailed => "expectation_failed",
                            error.HttpVersionNotSupported => "http_version_not_supported",
                            error.NotImplemented => "transfer_encoding_not_supported",
                            else => "bad_request",
                        };
                        const rid = sec.resolveOrGenerateRequestId(null, &gen_req_id_buf, self.req_id_seed, fallback_seq) catch unreachable;
                        const obs_bad = sdk.trace.Context.fromHttpHeaders(null, rid, self.trace_seed, fallback_seq);
                        return toSingleOutcome(self.emitFatalResponse(slot, started_ns, reused_conn, rid, obs_bad, null, "INVALID", "/", slot.filled, "unauthenticated", status, msg, head_like));
                    },
                };
                if (parsed_opt != null) break;
            }
            if (slot.filled >= slot.buf.len) return .abort_close;

            switch (self.tryReadHeaderNonblocking(slot, slot.buf[slot.filled..])) {
                .bytes => |n| {
                    slot.filled += n;
                    slot.dirty_len = @max(slot.dirty_len, slot.filled);
                },
                .park_wait => {
                    if (batch_idx > 0 and slot.filled == 0) return .park_keepalive;
                    return .park_wait;
                },
                .timeout => {
                    if (slot.filled == 0) return .graceful_close;
                    return toSingleOutcome(self.emitHeaderTimeout408(slot, started_ns, reused_conn));
                },
                .eof => return if (slot.filled == 0) .graceful_close else .abort_close,
                .failed => return .abort_close,
            }
        }

        const body_deadline = std.Io.Clock.awake.now(self.io).nanoseconds + @as(i96, @intCast(self.options.io_timeout_ns));

        // Copy `hdr_snap` onto stack so shifting pipelined carry-over in `slot.buf` never aliases `ph` slices!
        var hdr_snap: [max_header_bytes]u8 = undefined;
        const ph_end = parsed_opt.?.header_end;
        @memcpy(hdr_snap[0..ph_end], slot.buf[0..ph_end]);
        const ph = parseHeaders(hdr_snap[0..ph_end], self.options.max_body_bytes) catch unreachable;
        defer if (ph.authorization != null or ph.cookie != null or ph.csrf_token != null) std.crypto.secureZero(u8, hdr_snap[0..ph_end]);

        const is_head = std.mem.eql(u8, ph.method, "HEAD");
        const cors_match = self.options.cors.matchOrigin(ph.origin);

        // 1. Validate or generate `X-Request-Id` & W3C `traceparent`
        const request_id = sec.resolveOrGenerateRequestId(ph.request_id, &gen_req_id_buf, self.req_id_seed, fallback_seq) catch {
            const fallback_id = sec.resolveOrGenerateRequestId(null, &gen_req_id_buf, self.req_id_seed, fallback_seq) catch unreachable;
            const fallback_obs = sdk.trace.Context.fromHttpHeaders(ph.traceparent, fallback_id, self.trace_seed, fallback_seq);
            const r = self.makeJsonError(400, "invalid_request_id", is_head, "") catch return .abort_close;
            defer r.deinit(self.allocator);
            return self.finishEarlyResponse(slot, ph, started_ns, reused_conn, fallback_id, fallback_obs, cors_match, false, "unauthenticated", r);
        };
        const obs = sdk.trace.Context.fromHttpHeaders(ph.traceparent, request_id, self.trace_seed, fallback_seq);

        // 2. CORS `OPTIONS` Preflight (unauthenticated per Fetch/CORS spec; bodies forbidden)
        if (std.mem.eql(u8, ph.method, "OPTIONS")) {
            var eff_cors = cors_match;
            var is_preflight = false;
            var client_lbl: []const u8 = "preflight";
            const resp: HttpResponse = blk_opt: {
                if (ph.content_length != 0) {
                    break :blk_opt self.makeJsonError(400, "options_must_not_have_body", false, "") catch return .abort_close;
                }
                if (self.options.cors.enabled() and ph.origin != null and ph.ac_request_method != null) {
                    if (!isAsciiToken(ph.ac_request_method.?)) {
                        eff_cors = null;
                        break :blk_opt self.makeJsonError(400, "invalid_preflight_method", false, "") catch return .abort_close;
                    }
                    if (cors_match != null) {
                        is_preflight = true;
                        break :blk_opt .{ .status = 204, .body = "", .body_owned = false, .compressible = false };
                    }
                    eff_cors = null;
                    break :blk_opt self.makeJsonError(403, "cors_origin_forbidden", false, "") catch return .abort_close;
                }
                client_lbl = "unauthenticated";
                break :blk_opt self.makeJsonError(405, "method_not_allowed", false, "Allow: GET, HEAD, POST, PUT, PATCH, DELETE\r\n") catch return .abort_close;
            };
            defer resp.deinit(self.allocator);
            return self.finishEarlyResponse(slot, ph, started_ns, reused_conn, request_id, obs, eff_cors, is_preflight, client_lbl, resp);
        }

        // 3. Gateway Client Authentication (Static Token Binding, Live In-Process AuthView, Meta-Raft IAM API Key, or Signed Web Session Cookie)
        var auth_arena = std.heap.ArenaAllocator.init(self.allocator);
        defer auth_arena.deinit();
        var iam_principal_buf: [wire.iam.max_act_as_len]u8 = undefined;
        const auth_required = self.options.auth.isAuthRequired(self.options.require_auth);
        const is_login_route = std.mem.eql(u8, ph.method, "POST") and std.mem.eql(u8, ph.path, "/v1/auth/login");
        const is_logout_route = std.mem.eql(u8, ph.method, "POST") and std.mem.eql(u8, ph.path, "/v1/auth/logout");
        const is_public_route = router.isPublicUnauthenticatedRoute(self.options.enable_playground, self.console != null, ph);

        const principal: sec.Principal = blk_auth: {
            if (is_login_route) {
                break :blk_auth .{
                    .client_id = "anonymous",
                    .permissions = .{ .read = true, .write = false, .admin = false },
                    .kinds = null,
                    .upstream_client = self.client,
                    .shared_upstream = true,
                    .authenticated_token = false,
                };
            }
            if (ph.authorization != null) {
                if (self.options.auth.live) |lv| {
                    if (sec.extractBearerToken(ph.authorization, 4096)) |bearer| {
                        if (lv.authenticate_bearer(lv.context, auth_arena.allocator(), bearer, self.client)) |p| {
                            break :blk_auth p;
                        }
                    }
                } else if (self.options.auth.enabled()) {
                    if (self.options.auth.authenticate(ph.authorization, self.client)) |p| {
                        break :blk_auth p;
                    }
                }
                if (auth_mod.extractBearerToken(ph.authorization)) |bearer| {
                    if (std.mem.startsWith(u8, bearer, "brn_")) {
                        switch (auth_mod.authenticateApiKey(self, bearer, obs)) {
                            .authenticated => |act_as| {
                                const sl = act_as.slice();
                                @memcpy(iam_principal_buf[0..sl.len], sl);
                                break :blk_auth .{
                                    .client_id = iam_principal_buf[0..sl.len],
                                    .permissions = .{ .read = true, .write = true, .admin = true },
                                    .kinds = null,
                                    .upstream_client = self.client,
                                    .shared_upstream = true,
                                    .authenticated_token = true,
                                    .act_as = act_as,
                                    .iam_delegated = true,
                                    .csrf_required = false,
                                };
                            },
                            .unavailable => {
                                const r = self.makeJsonError(503, "service_unavailable", is_head, "") catch return .abort_close;
                                defer r.deinit(self.allocator);
                                return self.finishEarlyResponse(slot, ph, started_ns, reused_conn, request_id, obs, cors_match, false, "auth_unavailable", r);
                            },
                            .unauthorized => {},
                        }
                    }
                }
                const www_hdr = if (auth_required) "WWW-Authenticate: Bearer\r\n" else "";
                const r = self.makeJsonError(401, "unauthorized", is_head, www_hdr) catch return .abort_close;
                defer r.deinit(self.allocator);
                return self.finishEarlyResponse(slot, ph, started_ns, reused_conn, request_id, obs, cors_match, false, "unauthenticated", r);
            }
            if (auth_mod.hasSessionCookie(ph.cookie)) {
                const now_ns = std.Io.Clock.real.now(self.io).nanoseconds;
                const now_s: u64 = if (now_ns > 0) @intCast(@divTrunc(now_ns, std.time.ns_per_s)) else 0;
                if (self.session_signer.verifyCookieHeader(ph.cookie.?, now_s)) |vs| {
                    const sl = vs.act_as.slice();
                    @memcpy(iam_principal_buf[0..sl.len], sl);
                    break :blk_auth .{
                        .client_id = iam_principal_buf[0..sl.len],
                        .permissions = .{ .read = true, .write = true, .admin = true },
                        .kinds = null,
                        .upstream_client = self.client,
                        .shared_upstream = true,
                        .authenticated_token = true,
                        .act_as = vs.act_as,
                        .iam_delegated = true,
                        .csrf_required = true,
                        .csrf_expected = vs.csrf_token,
                    };
                }
                switch (invalidSessionCookieDisposition(auth_required, is_logout_route, is_public_route)) {
                    .anonymous => break :blk_auth .{
                        .client_id = "anonymous",
                        .permissions = .{ .read = true, .write = false, .admin = false },
                        .kinds = null,
                        .upstream_client = self.client,
                        .shared_upstream = true,
                        .authenticated_token = false,
                    },
                    .fallthrough_open => {},
                    .reject_401 => {
                        const r = self.makeJsonError(401, "unauthorized", is_head, "WWW-Authenticate: Bearer\r\n") catch return .abort_close;
                        defer r.deinit(self.allocator);
                        return self.finishEarlyResponse(slot, ph, started_ns, reused_conn, request_id, obs, cors_match, false, "unauthenticated", r);
                    },
                }
            }
            if (auth_required and is_public_route) {
                break :blk_auth .{
                    .client_id = "anonymous",
                    .permissions = .{ .read = true, .write = false, .admin = false },
                    .kinds = null,
                    .upstream_client = self.client,
                    .shared_upstream = true,
                    .authenticated_token = false,
                };
            }
            if (!auth_required) {
                if (self.options.auth.authenticate(null, self.client)) |p| {
                    break :blk_auth p;
                }
            }
            const www_hdr = if (auth_required) "WWW-Authenticate: Bearer\r\n" else "";
            const r = self.makeJsonError(401, "unauthorized", is_head, www_hdr) catch return .abort_close;
            defer r.deinit(self.allocator);
            return self.finishEarlyResponse(slot, ph, started_ns, reused_conn, request_id, obs, cors_match, false, "unauthenticated", r);
        };

        // 3b. CSRF verification for cookie-authenticated state-changing requests
        if (principal.csrf_required and
            !std.mem.eql(u8, ph.method, "GET") and
            !std.mem.eql(u8, ph.method, "HEAD") and
            !std.mem.eql(u8, ph.method, "OPTIONS"))
        {
            if (!auth_mod.verifyCsrfHeader(ph.csrf_token, principal.csrf_expected)) {
                const r = self.makeJsonError(403, "csrf_token_invalid", is_head, "") catch return .abort_close;
                defer r.deinit(self.allocator);
                return self.finishEarlyResponse(slot, ph, started_ns, reused_conn, request_id, obs, cors_match, false, principal.client_id, r);
            }
        }

        // 4. Token-Bucket Rate Limiting (`429 Too Many Requests` + `Retry-After`)
        //    Exempts `/livez`, `/readyz`, and `/healthz` so probes never flap under load.
        //    Always enforces per-IP brute-force protection on `POST /v1/auth/login`.
        if (is_login_route) {
            var login_key_buf: [24]u8 = undefined;
            const ip_bytes = slot.peer_ip.rateKey();
            const lk = std.fmt.bufPrint(&login_key_buf, "L:{s}", .{ip_bytes}) catch ip_bytes;
            const cfg_rps = self.options.rate_limit.rps;
            const cfg_burst = self.options.rate_limit.burst;
            const login_rps: u32 = if (cfg_rps > 0) @min(cfg_rps, 10) else 10;
            const login_burst: u32 = if (cfg_burst > 0) @min(cfg_burst, 20) else 20;
            switch (self.rate_limiter.check(false, lk, login_rps, login_burst, started_ns)) {
                .allowed => {},
                .limited => |retry_secs| {
                    _ = self.rate_limited_total.fetchAdd(1, .monotonic);
                    var ra_buf: [64]u8 = undefined;
                    const ra_hdr = std.fmt.bufPrint(&ra_buf, "Retry-After: {d}\r\n", .{retry_secs}) catch "Retry-After: 1\r\n";
                    const r = self.makeJsonError(429, "rate_limit_exceeded", false, ra_hdr) catch return .abort_close;
                    defer r.deinit(self.allocator);
                    return self.finishEarlyResponse(slot, ph, started_ns, reused_conn, request_id, obs, cors_match, false, principal.client_id, r);
                },
            }
        } else if (!router.isProbePath(ph.path)) {
            const eff_rps = principal.rate_limit_rps orelse self.options.rate_limit.rps;
            const eff_burst = principal.rate_limit_burst orelse self.options.rate_limit.burst;
            if (eff_rps > 0) {
                const rl_key = if (principal.authenticated_token) principal.client_id else slot.peer_ip.rateKey();
                switch (self.rate_limiter.check(principal.authenticated_token, rl_key, eff_rps, eff_burst, started_ns)) {
                    .allowed => {},
                    .limited => |retry_secs| {
                        _ = self.rate_limited_total.fetchAdd(1, .monotonic);
                        var ra_buf: [64]u8 = undefined;
                        const ra_hdr = std.fmt.bufPrint(&ra_buf, "Retry-After: {d}\r\n", .{retry_secs}) catch "Retry-After: 1\r\n";
                        const r = self.makeJsonError(429, "rate_limit_exceeded", is_head, ra_hdr) catch return .abort_close;
                        defer r.deinit(self.allocator);
                        return self.finishEarlyResponse(slot, ph, started_ns, reused_conn, request_id, obs, cors_match, false, principal.client_id, r);
                    },
                }
            }
        }

        // 5. Single-pass Route/Method/RBAC/`Content-Length` Resolution BEFORE emitting `100 Continue` or reading body
        const resolved_route: router.ResolvedRoute = blk_route: {
            const res = router.resolveAndAuthorize(
                self.allocator,
                ph,
                principal,
                self.options.enable_playground,
                self.console != null,
                auth_required,
            ) catch {
                const r = self.makeJsonError(503, "out_of_memory", is_head, "") catch return .abort_close;
                defer r.deinit(self.allocator);
                return self.finishEarlyResponse(slot, ph, started_ns, reused_conn, request_id, obs, cors_match, false, principal.client_id, r);
            };
            switch (res) {
                .route => |rt| break :blk_route rt,
                .reject => |rej| {
                    const r = self.makeJsonError(rej.status, rej.code_name, rej.is_head, rej.extra_headers) catch return .abort_close;
                    defer r.deinit(self.allocator);
                    return self.finishEarlyResponse(slot, ph, started_ns, reused_conn, request_id, obs, cors_match, false, principal.client_id, r);
                },
            }
        };
        defer resolved_route.deinit(self.allocator);

        // 6. Negotiate `Accept-Encoding` (`zstd` / `gzip` / `identity`)
        const negotiated_enc: compress.Encoding = switch (ph.accept_weights.resolve()) {
            .ok => |e| e,
            .not_acceptable => {
                const r = self.makeJsonError(406, "not_acceptable", is_head, "") catch return .abort_close;
                defer r.deinit(self.allocator);
                return self.finishEarlyResponse(slot, ph, started_ns, reused_conn, request_id, obs, cors_match, false, principal.client_id, r);
            },
        };

        // 7. Read full request body & preserve any pipelined carry-over bytes in `slot.buf`
        const avail_after_hdr = slot.filled - ph.header_end;
        const take_from_buf = @min(avail_after_hdr, ph.content_length);
        if (ph.expect_continue and ph.content_length > take_from_buf) {
            if (!self.connWriteAllWithDeadline(slot, "HTTP/1.1 100 Continue\r\n\r\n", body_deadline)) return .abort_close;
        }

        const is_secret_body = (resolved_route == .auth_login or resolved_route == .security_user_put);
        var body_list: std.ArrayList(u8) = .empty;
        defer {
            if (is_secret_body) {
                std.crypto.secureZero(u8, body_list.items);
            }
            body_list.deinit(self.allocator);
        }
        if (ph.content_length != 0) {
            body_list.ensureTotalCapacityPrecise(self.allocator, ph.content_length) catch {
                return toSingleOutcome(self.emitFatalResponse(slot, started_ns, reused_conn, request_id, obs, cors_match, ph.method, ph.path, ph.content_length, principal.client_id, 503, "out_of_memory", is_head));
            };
        }
        if (take_from_buf != 0) {
            body_list.appendSliceAssumeCapacity(slot.buf[ph.header_end .. ph.header_end + take_from_buf]);
        }
        const prev_filled = slot.filled;
        const consumed_in_buf = ph.header_end + take_from_buf;
        const carry = prev_filled - consumed_in_buf;
        if (carry > 0) {
            std.mem.copyForwards(u8, slot.buf[0..carry], slot.buf[consumed_in_buf..prev_filled]);
        }
        if (is_secret_body or ph.authorization != null or ph.cookie != null or ph.csrf_token != null) {
            const scrub_end = @max(prev_filled, slot.dirty_len);
            if (scrub_end > carry) std.crypto.secureZero(u8, slot.buf[carry..scrub_end]);
            slot.dirty_len = carry;
        }
        slot.filled = carry;

        var chunk_buf: [16 * 1024]u8 = undefined;
        defer if (is_secret_body) std.crypto.secureZero(u8, &chunk_buf);
        while (body_list.items.len < ph.content_length) {
            const want = @min(chunk_buf.len, ph.content_length - body_list.items.len);
            const n = self.connReadWithDeadline(slot, chunk_buf[0..want], body_deadline) catch |err| {
                if (err == error.Timeout) {
                    return toSingleOutcome(self.emitFatalResponse(slot, started_ns, reused_conn, request_id, obs, cors_match, ph.method, ph.path, body_list.items.len, principal.client_id, 408, "request_timeout", is_head));
                }
                return .abort_close;
            };
            if (n == 0) return .abort_close;
            body_list.appendSlice(self.allocator, chunk_buf[0..n]) catch {
                return toSingleOutcome(self.emitFatalResponse(slot, started_ns, reused_conn, request_id, obs, cors_match, ph.method, ph.path, body_list.items.len, principal.client_id, 503, "out_of_memory", is_head));
            };
        }

        // 8. Dispatch resolved route
        _ = self.requests_total.fetchAdd(1, .monotonic);
        if (reused_conn) _ = self.reused_requests_total.fetchAdd(1, .monotonic);
        const resp = self.dispatch(resolved_route, ph, body_list.items, principal, obs) catch |err| blk: {
            break :blk self.makeJsonError(if (err == error.OutOfMemory) 503 else 500, @errorName(err), is_head, "") catch return .abort_close;
        };
        defer resp.deinit(self.allocator);
        if (resp.status >= 400) _ = self.errors_total.fetchAdd(1, .monotonic);

        slot.requests_handled +|= 1;
        const keep_alive = self.canKeepAlive(ph, slot);

        const done_ns = std.Io.Clock.awake.now(self.io).nanoseconds;
        const write_deadline = done_ns + @as(i96, @intCast(self.options.io_timeout_ns));
        if (keep_alive and (slot.filled > 0 or slot.hasPendingTlsRead())) {
            slot.deadline_ns = write_deadline;
        }
        const sent_info = self.sendFormattedResponse(slot, resp, request_id, obs, cors_match, false, negotiated_enc, keep_alive, write_deadline) orelse return .abort_close;
        self.emitAccessRecord(slot, started_ns, request_id, obs, ph.method, ph.path, resp.status, ph.content_length, sent_info.wire_body_len, principal.client_id, sent_info.actual_enc, reused_conn);

        return if (keep_alive) .keep_continue else .graceful_close;
    }

    fn canKeepAlive(self: *const Gateway, ph: ParsedHeaders, slot: *const ConnSlot) bool {
        if (self.options.keep_alive_timeout_ns == 0) return false;
        if (self.stopping.load(.acquire)) return false;
        if (!ph.wantsKeepAlive()) return false;
        return slot.requests_handled < self.options.max_requests_per_conn;
    }

    /// Non-blocking O(1) upstream readiness check (`0` worker wait, `0` user `callCapacity` slots).
    pub fn checkUpstreamReady(self: *Gateway, uclient: *sdk.Client) bool {
        if (self.stopping.load(.acquire)) return false;
        return uclient.checkOrKickReadySession();
    }

    pub fn resolveDomainForClient(self: *Gateway, client: *sdk.Client) ![16]u8 {
        if (self.options.domain) |d| return d;
        return client.domain();
    }

    fn dispatch(self: *Gateway, route: router.ResolvedRoute, ph: ParsedHeaders, body: []const u8, principal: sec.Principal, obs: sdk.trace.Context) !HttpResponse {
        const is_head = std.mem.eql(u8, ph.method, "HEAD");
        switch (route) {
            .playground => {
                _ = self.status_requests.fetchAdd(1, .monotonic);
                return .{
                    .status = 200,
                    .content_type = "text/html; charset=utf-8",
                    .extra_headers = playground_security_headers,
                    .body = playground_html,
                    .body_owned = false,
                    .is_head = is_head,
                };
            },
            .console_static => {
                _ = self.status_requests.fetchAdd(1, .monotonic);
                const cdir = if (self.console) |*c| c else return self.makeJsonError(404, "not_found", is_head, "");
                const served = cdir.serve(self.allocator, ph.path) catch |err| switch (err) {
                    error.InvalidPath => return self.makeJsonError(400, "invalid_path", is_head, ""),
                    error.NotFound => return self.makeJsonError(404, "not_found", is_head, ""),
                    error.FileTooLarge => return self.makeJsonError(413, "file_too_large", is_head, ""),
                    error.OutOfMemory => return error.OutOfMemory,
                };
                return .{
                    .status = 200,
                    .content_type = served.content_type,
                    .extra_headers = served.extra_headers,
                    .body = served.body,
                    .body_owned = true,
                    .is_head = is_head,
                    .compressible = served.compressible,
                };
            },
            .openapi => {
                _ = self.status_requests.fetchAdd(1, .monotonic);
                return .{
                    .status = 200,
                    .content_type = "application/json; charset=utf-8",
                    .extra_headers = "X-Content-Type-Options: nosniff\r\nCache-Control: public, max-age=60\r\n",
                    .body = openapi_mod.spec_json,
                    .body_owned = false,
                    .is_head = is_head,
                };
            },
            .admin_cluster => {
                _ = self.admin_requests.fetchAdd(1, .monotonic);
                return handlers_ops.handleAdminClusterOverview(self, is_head, principal, obs);
            },
            .admin_jobs => {
                _ = self.admin_requests.fetchAdd(1, .monotonic);
                return handlers_ops.handleAdminListJobs(self, is_head, principal, obs);
            },
            .admin_backups => {
                _ = self.admin_requests.fetchAdd(1, .monotonic);
                return handlers_ops.handleAdminListBackups(self, ph.query, is_head, principal, obs);
            },
            .admin_logs_audit => {
                _ = self.admin_requests.fetchAdd(1, .monotonic);
                return handlers_ops.handleAdminReadLogs(self, .audit, ph.query, is_head, principal, obs);
            },
            .admin_logs_slow => {
                _ = self.admin_requests.fetchAdd(1, .monotonic);
                return handlers_ops.handleAdminReadLogs(self, .slow, ph.query, is_head, principal, obs);
            },
            .cluster_metrics => {
                _ = self.status_requests.fetchAdd(1, .monotonic);
                if (principal.iam_delegated) {
                    switch (auth_mod.checkLiveClusterPerm(self, principal, wire.iam.ClusterPerms.cluster_monitor, obs)) {
                        .ok => {},
                        .unauthorized => return self.makeJsonError(401, "unauthorized", is_head, "WWW-Authenticate: Bearer\r\n"),
                        .forbidden => return self.makeJsonError(403, "forbidden", is_head, ""),
                        .unavailable => return self.makeJsonError(503, "upstream_unavailable", is_head, ""),
                    }
                }
                return handlers_ops.handleClusterMetrics(self, is_head);
            },
            .livez => {
                _ = self.status_requests.fetchAdd(1, .monotonic);
                const live = !self.stopping.load(.acquire);
                const out_body = try self.allocator.dupe(u8, if (live) "{\"live\":true}\n" else "{\"live\":false}\n");
                return .{ .status = if (live) 200 else 503, .body = out_body, .is_head = is_head };
            },
            .readyz => {
                _ = self.status_requests.fetchAdd(1, .monotonic);
                const live = !self.stopping.load(.acquire);
                const ready = live and self.checkUpstreamReady(principal.upstream_client);
                const out_body = try self.allocator.dupe(
                    u8,
                    if (ready) "{\"live\":true,\"ready\":true}\n" else if (live) "{\"live\":true,\"ready\":false}\n" else "{\"live\":false,\"ready\":false}\n",
                );
                return .{ .status = if (ready) 200 else 503, .body = out_body, .is_head = is_head };
            },
            .healthz => {
                _ = self.status_requests.fetchAdd(1, .monotonic);
                const ready = !self.stopping.load(.acquire) and self.checkUpstreamReady(principal.upstream_client);
                const out_body = try self.allocator.dupe(
                    u8,
                    if (ready) "{\"ready\":true,\"version\":\"" ++ build_info.version ++ "\"}\n" else "{\"ready\":false,\"version\":\"" ++ build_info.version ++ "\"}\n",
                );
                return .{ .status = if (ready) 200 else 503, .body = out_body, .is_head = is_head };
            },
            .metrics => {
                _ = self.status_requests.fetchAdd(1, .monotonic);
                if (principal.iam_delegated) {
                    switch (auth_mod.checkLiveClusterPerm(self, principal, wire.iam.ClusterPerms.cluster_monitor, obs)) {
                        .ok => {},
                        .unauthorized => return self.makeJsonError(401, "unauthorized", is_head, "WWW-Authenticate: Bearer\r\n"),
                        .forbidden => return self.makeJsonError(403, "forbidden", is_head, ""),
                        .unavailable => return self.makeJsonError(503, "upstream_unavailable", is_head, ""),
                    }
                }
                return handlers_ops.handleMetrics(self, principal, is_head);
            },
            .status => {
                _ = self.status_requests.fetchAdd(1, .monotonic);
                if (principal.iam_delegated) {
                    switch (auth_mod.checkLiveClusterPerm(self, principal, 0, obs)) {
                        .ok => {},
                        .unauthorized => return self.makeJsonError(401, "unauthorized", is_head, "WWW-Authenticate: Bearer\r\n"),
                        .forbidden => return self.makeJsonError(403, "forbidden", is_head, ""),
                        .unavailable => return self.makeJsonError(503, "upstream_unavailable", is_head, ""),
                    }
                }
                return handlers_ops.handleStatus(self, principal.upstream_client, is_head);
            },
            .routes => {
                _ = self.status_requests.fetchAdd(1, .monotonic);
                return handlers_ops.handleRoutes(self, principal, is_head, obs);
            },
            .collections_list => {
                _ = self.status_requests.fetchAdd(1, .monotonic);
                return collections_mod.handleListCollections(self, ph.query, is_head, principal, obs);
            },
            .collection_get => |kind| {
                _ = self.status_requests.fetchAdd(1, .monotonic);
                return collections_mod.handleGetCollection(self, kind, ph.query, is_head, principal, obs);
            },
            .collection_create => |kind| {
                _ = self.admin_requests.fetchAdd(1, .monotonic);
                return collections_mod.handleCreateCollection(self, kind, ph.query, body, principal, obs);
            },
            .collection_update => |kind| {
                _ = self.admin_requests.fetchAdd(1, .monotonic);
                return collections_mod.handleUpdateCollection(self, kind, ph, body, principal, obs);
            },
            .collection_drop => |kind| {
                _ = self.admin_requests.fetchAdd(1, .monotonic);
                return collections_mod.handleDropCollection(self, kind, ph.query, principal, obs);
            },
            .collection_bulk => |kind| {
                _ = self.bulk_requests.fetchAdd(1, .monotonic);
                return handlers_data.handleBulk(self, ph, body, kind, principal, obs);
            },
            .analyze => {
                _ = self.search_requests.fetchAdd(1, .monotonic);
                return collections_mod.handleAnalyze(self, ph.query, body, principal, obs);
            },
            .auth_login => {
                _ = self.status_requests.fetchAdd(1, .monotonic);
                return auth_mod.handleLogin(self, ph.query, body, obs);
            },
            .auth_logout => {
                _ = self.status_requests.fetchAdd(1, .monotonic);
                return auth_mod.handleLogout(self, ph.query);
            },
            .auth_me => {
                _ = self.status_requests.fetchAdd(1, .monotonic);
                return auth_mod.handleMe(self, ph.query, is_head, principal, obs);
            },
            .security_roles_list => {
                _ = self.admin_requests.fetchAdd(1, .monotonic);
                return auth_mod.handleListRoles(self, ph.query, is_head, principal, obs);
            },
            .security_role_put => |name| {
                _ = self.admin_requests.fetchAdd(1, .monotonic);
                return auth_mod.handlePutRole(self, name, ph.query, body, principal, obs);
            },
            .security_role_delete => |name| {
                _ = self.admin_requests.fetchAdd(1, .monotonic);
                return auth_mod.handleDeleteRole(self, name, ph.query, principal, obs);
            },
            .security_users_list => {
                _ = self.admin_requests.fetchAdd(1, .monotonic);
                return auth_mod.handleListUsers(self, ph.query, is_head, principal, obs);
            },
            .security_user_put => |uname| {
                _ = self.admin_requests.fetchAdd(1, .monotonic);
                return auth_mod.handlePutUser(self, uname, ph.query, body, principal, obs);
            },
            .security_user_delete => |uname| {
                _ = self.admin_requests.fetchAdd(1, .monotonic);
                return auth_mod.handleDeleteUser(self, uname, ph.query, principal, obs);
            },
            .security_api_keys_list => {
                _ = self.admin_requests.fetchAdd(1, .monotonic);
                return auth_mod.handleListApiKeys(self, ph.query, is_head, principal, obs);
            },
            .security_api_keys_create => {
                _ = self.admin_requests.fetchAdd(1, .monotonic);
                return auth_mod.handleCreateApiKey(self, ph.query, body, principal, obs);
            },
            .security_api_key_revoke => |key_id| {
                _ = self.admin_requests.fetchAdd(1, .monotonic);
                return auth_mod.handleRevokeApiKey(self, key_id, ph.query, principal, obs);
            },
            .admin => |admin_route| {
                _ = self.admin_requests.fetchAdd(1, .monotonic);
                return handlers_ops.handleAdmin(self, admin_route, ph, body, principal, obs);
            },
            .search => {
                _ = self.search_requests.fetchAdd(1, .monotonic);
                return handlers_data.handleSearch(self, body, principal, obs);
            },
            .page_next => {
                _ = self.page_requests.fetchAdd(1, .monotonic);
                return handlers_data.handlePageNext(self, body, principal, obs);
            },
            .page_close => {
                _ = self.page_requests.fetchAdd(1, .monotonic);
                return handlers_data.handlePageClose(self, body, principal, obs);
            },
            .bulk => {
                _ = self.bulk_requests.fetchAdd(1, .monotonic);
                return handlers_data.handleBulk(self, ph, body, null, principal, obs);
            },
            .ingest_begin => {
                _ = self.bulk_requests.fetchAdd(1, .monotonic);
                return handlers_data.handleIngestBegin(self, ph.idempotency_key, body, principal, obs);
            },
            .ingest_append => {
                _ = self.bulk_requests.fetchAdd(1, .monotonic);
                return handlers_data.handleIngestAppend(self, body, principal, obs);
            },
            .ingest_seal => {
                _ = self.bulk_requests.fetchAdd(1, .monotonic);
                return handlers_data.handleIngestSeal(self, body, principal, obs);
            },
            .ingest_cancel => {
                _ = self.bulk_requests.fetchAdd(1, .monotonic);
                return handlers_data.handleIngestCancel(self, body, principal, obs);
            },
            .ingest_get => |id_hex| {
                _ = self.bulk_requests.fetchAdd(1, .monotonic);
                return handlers_data.handleIngestGet(self, id_hex, ph.query, is_head, principal, obs);
            },
            .by_query_delete => {
                _ = self.mutate_requests.fetchAdd(1, .monotonic);
                return handlers_data.handleBeginByQuery(self, false, ph, body, principal, obs);
            },
            .by_query_update => {
                _ = self.mutate_requests.fetchAdd(1, .monotonic);
                return handlers_data.handleBeginByQuery(self, true, ph, body, principal, obs);
            },
            .by_query_cancel => |id_hex| {
                if (ph.query.len != 0) return self.makeJsonError(400, "unexpected_query_param", false, "");
                _ = self.mutate_requests.fetchAdd(1, .monotonic);
                return handlers_data.handleByQueryCancel(self, id_hex, principal, obs);
            },
            .by_query_get => |id_hex| {
                _ = self.mutate_requests.fetchAdd(1, .monotonic);
                return handlers_data.handleByQueryGet(self, id_hex, ph.query, is_head, principal, obs);
            },
            .entity_get => |ent| {
                _ = self.search_requests.fetchAdd(1, .monotonic);
                return handlers_data.handleEntityGet(self, ent.kind, ent.raw_key, ph.query, is_head, principal, obs);
            },
            .entity_mutate => |ent| {
                _ = self.mutate_requests.fetchAdd(1, .monotonic);
                return handlers_data.handleEntityMutation(self, ent.op, ent.kind, ent.raw_key, ph, body, principal, obs);
            },
        }
    }
};

const InvalidSessionCookieDisposition = enum {
    anonymous,
    reject_401,
    fallthrough_open,
};

fn invalidSessionCookieDisposition(auth_required: bool, is_logout_route: bool, is_public_route: bool) InvalidSessionCookieDisposition {
    if (!auth_required) return .fallthrough_open;
    if (is_logout_route or is_public_route) return .anonymous;
    return .reject_401;
}

test "ZS-345 invalid session cookie falls through in open mode and rejects 401 when auth is required" {
    try std.testing.expectEqual(InvalidSessionCookieDisposition.fallthrough_open, invalidSessionCookieDisposition(false, false, false));
    try std.testing.expectEqual(InvalidSessionCookieDisposition.fallthrough_open, invalidSessionCookieDisposition(false, true, false));
    try std.testing.expectEqual(InvalidSessionCookieDisposition.fallthrough_open, invalidSessionCookieDisposition(false, false, true));
    try std.testing.expectEqual(InvalidSessionCookieDisposition.reject_401, invalidSessionCookieDisposition(true, false, false));
    try std.testing.expectEqual(InvalidSessionCookieDisposition.anonymous, invalidSessionCookieDisposition(true, true, false));
    try std.testing.expectEqual(InvalidSessionCookieDisposition.anonymous, invalidSessionCookieDisposition(true, false, true));
}

test "DX-2 & GA-HTTP-1 HTTP header parser enforces RFC 9112, Keep-Alive negotiation, CORS, Auth, and Request-Id headers" {
    const a = std.testing.allocator;
    try std.testing.expectError(error.ImpersonationForbidden, parseHeaders("PUT /v1/entities/article/1 HTTP/1.1\r\nHost: localhost\r\nX-Impersonate: admin\r\n\r\n", 1024));
    try std.testing.expectError(error.ImpersonationForbidden, parseHeaders("GET /v1/status HTTP/1.1\r\nHost: localhost\r\nX-Principal: root\r\n\r\n", 1024));
    try std.testing.expectError(error.ImpersonationForbidden, parseHeaders("GET /v1/status HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-User: root\r\n\r\n", 1024));
    try std.testing.expectError(error.ExpectationFailed, parseHeaders("POST /v1/search HTTP/1.1\r\nHost: localhost\r\nExpect: unsupported\r\n\r\n", 1024));
    try std.testing.expectError(error.BadRequest, parseHeaders("PUT /v1/entities/article/1 HTTP/1.1\r\nHost: localhost\r\nIf-Match: *\r\nIf-Match: *\r\n\r\n", 1024));
    try std.testing.expectError(error.BadRequest, parseHeaders("GET /v1/status HTTP/1.1\r\n\r\n", 1024));
    try std.testing.expectError(error.NotImplemented, parseHeaders("POST /v1/search HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n", 1024));
    try std.testing.expectError(error.PayloadTooLarge, parseHeaders("POST /v1/search HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2048\r\n\r\n", 1024));
    try std.testing.expectError(error.BadRequest, parseHeaders("POST /v1/search HTTP/1.1\r\nHost: localhost\r\nContent-Length: +2\r\n\r\n", 1024));
    try std.testing.expectError(error.BadRequest, parseHeaders("POST /v1/search HTTP/1.1\r\nHost: localhost\r\nContent-Length: -0\r\n\r\n", 1024));
    try std.testing.expectError(error.BadRequest, parseHeaders("POST /v1/search HTTP/1.1\r\nHost: localhost\r\nContent-Length: 1_0\r\n\r\n", 1024));
    try std.testing.expectError(error.BadRequest, parseHeaders("GET /v1/status HTTP/1.1\r\nHost: localhost\r\nX-Bad: a\x07b\r\n\r\n", 1024));
    try std.testing.expectError(error.BadRequest, parseHeaders("PUT /v1/entities/article/1 HTTP/1.1\r\nHost: localhost\r\nIdempotency-Key: a\r\nX-Request-Key: b\r\n\r\n", 1024));
    try std.testing.expectError(error.BadRequest, parseHeaders("GET /v1/status HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer a\r\nAuthorization: Bearer b\r\n\r\n", 1024));

    // HTTP/1.0 defaults to close unless `Connection: keep-alive` is supplied; `close` overrides `keep-alive`.
    const ph10 = try parseHeaders("POST /v1/search HTTP/1.0\r\nExpect: 100-continue\r\nContent-Length: 2\r\n\r\n", 1024);
    try std.testing.expect(!ph10.expect_continue);
    try std.testing.expect(!ph10.wantsKeepAlive());

    const ph10_ka = try parseHeaders("GET /healthz HTTP/1.0\r\nConnection: keep-alive\r\n\r\n", 1024);
    try std.testing.expect(ph10_ka.wantsKeepAlive());

    const ph11_both = try parseHeaders("GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive, close\r\n\r\n", 1024);
    try std.testing.expect(!ph11_both.wantsKeepAlive());

    const ph = try parseHeaders("PUT /v1/entities/article/a%20b HTTP/1.1\r\nHost: localhost\r\nExpect: 100-continue\r\nIdempotency-Key: req-1\r\nX-Request-Id: trace-99\r\nOrigin: https://app.example.com\r\nAccept-Encoding: zstd, gzip\r\nContent-Length: 10\r\n\r\n", 1024);
    try std.testing.expect(ph.expect_continue);
    try std.testing.expect(ph.wantsKeepAlive());
    try std.testing.expectEqualStrings("req-1", ph.idempotency_key.?);
    try std.testing.expectEqualStrings("trace-99", ph.request_id.?);
    try std.testing.expectEqualStrings("https://app.example.com", ph.origin.?);
    try std.testing.expectEqual(compress.Negotiated{ .ok = .zstd }, ph.accept_weights.resolve());
    try std.testing.expectEqual(@as(usize, 10), ph.content_length);

    const qok = try parseIngestGetQuery("from=0&wait_for_terminal=42");
    try std.testing.expectEqual(@as(u64, 0), qok.from);
    try std.testing.expectEqual(@as(?u64, 42), qok.wait_for_terminal);
    try std.testing.expectError(error.InvalidQueryParam, parseIngestGetQuery("from=1&from=2"));
    try std.testing.expectError(error.InvalidQueryParam, parseIngestGetQuery("wait_terminal=5"));
    try std.testing.expectError(error.InvalidQueryParam, parseIngestGetQuery("from"));
    try std.testing.expectError(error.InvalidQueryParam, parseIngestGetQuery("from=+1"));

    var bulk_arena = std.heap.ArenaAllocator.init(a);
    defer bulk_arena.deinit();
    const baa = bulk_arena.allocator();
    const vlimits = wire.values.Limits{ .nodes = 128, .depth = 8 };
    const parsed_lossless = try json_out.parseStrictValueBorrowed(baa, "{\"op\":\"put\",\"kind\":\"art\",\"key\":\"k1\",\"fields\":{\"precise\":1.0000000000000000001,\"big\":18446744073709551615}}");
    const bi = try sdk.dsl.parseBulkItemValue(baa, @splat(0), parsed_lossless, null, vlimits, null);
    const fields_obj = bi.body.?.object.get("fields").?.object;
    try std.testing.expectEqualStrings("10000000000000000001", fields_obj.get("precise").?.decimal.coefficient);
    try std.testing.expectEqualStrings("-19", fields_obj.get("precise").?.decimal.exponent);
    try std.testing.expectEqualStrings("18446744073709551615", fields_obj.get("big").?.decimal.coefficient);

    const parsed_unk = try json_out.parseStrictValueBorrowed(baa, "{\"op\":\"put\",\"kind\":\"art\",\"key\":\"k1\",\"refences\":{},\"fields\":{\"a\":1}}");
    try std.testing.expectError(error.InvalidBulkItem, sdk.dsl.parseBulkItemValue(baa, @splat(0), parsed_unk, null, vlimits, null));

    const dec = try percentDecode(a, "a%20b%2Fc");
    defer a.free(dec);
    try std.testing.expectEqualStrings("a b/c", dec);
    try std.testing.expectError(error.InvalidEncoding, percentDecode(a, "bad%00null"));
}

test "DX-4 embedded Playground HTML presets all parse cleanly under strict DSL and contain zero unsafe innerHTML" {
    const a = std.testing.allocator;
    try std.testing.expect(playground_html.len > 1024);
    try std.testing.expect(std.mem.indexOf(u8, playground_html, "innerHTML") == null);
    try std.testing.expect(std.mem.indexOf(u8, playground_html, "/v1/search") != null);
    try std.testing.expect(std.mem.indexOf(u8, playground_html, "/v1/cluster/metrics") != null);

    const presets = [_][]const u8{
        "{\"kinds\":[\"article\"],\"query\":\"match_all\",\"mode\":\"fresh\",\"limit\":10}",
        "{\"kinds\":[\"article\"],\"query\":{\"and\":[{\"match\":{\"field\":\"title\",\"text\":\"zig\"}},{\"relation\":{\"as\":\"author\",\"field\":\"by_author\",\"direction\":\"outgoing\",\"targets\":[\"author\"],\"where\":{\"range\":{\"field\":\"rating\",\"gte\":99,\"lte\":1000}}}}]},\"include\":{\"author\":{\"field\":\"by_author\",\"targets\":[\"author\"],\"limit\":1,\"source\":[\"name\",\"rating\"]}},\"mode\":\"fresh\",\"limit\":10}",
        "{\"kinds\":[\"article\"],\"query\":\"match_all\",\"mode\":\"fresh\",\"limit\":1,\"page\":{\"lifetime_ms\":30000}}",
        "{\"kinds\":[\"article\"],\"retrieve\":{\"size\":16,\"fuse\":{\"rrf\":60},\"branches\":[{\"lexical\":{\"match\":{\"field\":\"title\",\"text\":\"zig\"}},\"size\":16,\"weight\":1.0}]},\"mode\":\"fresh\",\"limit\":10}",
    };
    for (presets) |raw| {
        var sb = try dsl.parseSearchRequest(a, raw);
        defer sb.deinit();
        _ = try sb.build();
    }

    try std.testing.expectEqualStrings(
        "burnish_up 1\n",
        try http_parse.parseClusterMetricsResponse("HTTP/1.1 200 OK\r\nContent-Length: 13\r\n\r\nburnish_up 1\n"),
    );
    try std.testing.expectError(error.UpstreamError, http_parse.parseClusterMetricsResponse("HTTP/1.1 503 Unavailable\r\n\r\n"));
    try std.testing.expectError(error.UpstreamError, http_parse.parseClusterMetricsResponse("HTTP/1.1 2000 Weird\r\n\r\n"));
    try std.testing.expectError(error.InvalidResponse, http_parse.parseClusterMetricsResponse("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"));
    try std.testing.expectError(error.InvalidResponse, http_parse.parseClusterMetricsResponse("HTTP/1.1 200 OK\r\nTransfer-Encoding : chunked\r\n\r\n"));
    try std.testing.expectError(error.InvalidResponse, http_parse.parseClusterMetricsResponse("HTTP/1.1 200 OK\r\nBadHeaderLineNoColon\r\n\r\n"));
    try std.testing.expectError(error.InvalidResponse, http_parse.parseClusterMetricsResponse("HTTP/1.1 200 OK\r\nX-Foo: a\nContent-Length: 1\r\n\r\nx"));
    try std.testing.expectError(error.InvalidResponse, http_parse.parseClusterMetricsResponse("HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\nx"));
    try std.testing.expectError(error.Truncated, http_parse.parseClusterMetricsResponse("HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\nshort"));

    // ZS-401: strict `parseHostPort` rejects unbracketed IPv6, invalid bracketed IPv6, and signed/underscored ports.
    const hp_v4 = try http_parse.parseHostPort("127.0.0.1:8080");
    try std.testing.expectEqualStrings("127.0.0.1", hp_v4.host);
    try std.testing.expectEqual(@as(u16, 8080), hp_v4.port);
    const hp_v6 = try http_parse.parseHostPort("[::1]:9000");
    try std.testing.expectEqualStrings("::1", hp_v6.host);
    try std.testing.expectEqual(@as(u16, 9000), hp_v6.port);
    try std.testing.expectError(error.InvalidAddress, http_parse.parseHostPort("2001:db8::1:9000"));
    try std.testing.expectError(error.InvalidAddress, http_parse.parseHostPort("[not-ipv6]:9000"));
    try std.testing.expectError(error.InvalidAddress, http_parse.parseHostPort("127.0.0.1:+8080"));
    try std.testing.expectError(error.InvalidAddress, http_parse.parseHostPort("127.0.0.1:8_080"));
    try std.testing.expectError(error.InvalidAddress, http_parse.parseHostPort("host]bad:8080"));
}

test "ZS-391 ConnSlot scrubs secret bytes across early rejection, partial body, and detach paths" {
    // 1. Drained early rejection shifts carry-over bytes and zeroes consumed tail.
    var slot = ConnSlot{};
    const req1 = "POST /v1/auth/login HTTP/1.1\r\nAuthorization: Bearer top-secret-tok\r\nContent-Length: 20\r\n\r\n{\"password\":\"pw123\"}";
    const pip2 = "GET /v1/health HTTP/1.1\r\n\r\n";
    @memcpy(slot.buf[0..req1.len], req1);
    @memcpy(slot.buf[req1.len .. req1.len + pip2.len], pip2);
    slot.filled = req1.len + pip2.len;
    slot.dirty_len = slot.filled;
    const hdr_end = std.mem.indexOf(u8, req1, "\r\n\r\n").? + 4;
    try std.testing.expect(Gateway.consumeBufferedBodyIfComplete(&slot, hdr_end, 20, true));
    try std.testing.expectEqual(pip2.len, slot.filled);
    try std.testing.expectEqualStrings(pip2, slot.buf[0..slot.filled]);
    try std.testing.expect(std.mem.indexOf(u8, slot.buf[0 .. req1.len + pip2.len], "top-secret-tok") == null);
    try std.testing.expect(std.mem.indexOf(u8, slot.buf[0 .. req1.len + pip2.len], "pw123") == null);

    // 2. Partial body early rejection zeroes full buffered range immediately.
    @memcpy(slot.buf[0..req1.len], req1);
    slot.filled = req1.len;
    slot.dirty_len = req1.len;
    try std.testing.expect(!Gateway.consumeBufferedBodyIfComplete(&slot, hdr_end, 50, true));
    try std.testing.expectEqual(@as(usize, 0), slot.filled);
    try std.testing.expect(std.mem.indexOf(u8, slot.buf[0..req1.len], "top-secret-tok") == null);

    // 3. Fatal/timeout detach scrubs unparsed bytes up to high-water `dirty_len`.
    const raw_hdr = "GET /v1/search HTTP/1.1\r\nX-CSRF-Token: secret-csrf-token-value\r\n";
    @memcpy(slot.buf[0..raw_hdr.len], raw_hdr);
    slot.filled = raw_hdr.len;
    slot.dirty_len = raw_hdr.len;
    _ = slot.detachLocked();
    try std.testing.expectEqual(@as(usize, 0), slot.filled);
    try std.testing.expectEqual(@as(usize, 0), slot.dirty_len);
    try std.testing.expect(std.mem.indexOf(u8, slot.buf[0..raw_hdr.len], "secret-csrf-token-value") == null);
}
