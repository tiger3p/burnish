//! Gateway Security, CORS, Striped Token-Bucket Rate Limiting, `X-Request-Id`
//! Propagation, and Non-Blocking Ring-Buffered JSONL Access Log (`ZS-293`).
//!
//! Boundary & Security Invariants:
//! - Zero `src/core/` or `src/product/` imports (pure `std` + `burnish_client`).
//! - Constant-time SHA-256 bearer token authentication across all configured
//!   `TokenBinding` entries; when unconfigured, rejects any `Authorization`
//!   header (`401`) so callers never silently execute under the static upstream
//!   credential while believing their token was checked.
//! - Multi-tenant cursor (`HmacSha256`) and ingest session ownership guards prevent
//!   cross-tenant cursor/session hijacking when bindings share a default `*sdk.Client`.
//! - 64-stripe x 16-way fixed-memory token bucket (`429 Too Many Requests` +
//!   `Retry-After`) evicts idle/fullest buckets first so IP churn cannot reset
//!   depleted attacker buckets.
//! - Non-blocking `256 KiB` circular ring `AccessLog` slices strictly on `\n`
//!   boundaries (`<= 32 KiB`) and never logs `Authorization` or secrets.
const std = @import("std");
const A = std.mem.Allocator;
const sdk = @import("sdk_client.zig").sdk;
const json_out = @import("json_out.zig");
const Sha256 = std.crypto.hash.sha2.Sha256;
const HmacSha256 = std.crypto.auth.hmac.sha2.HmacSha256;

// =============================================================================
// 1. Configurable CORS Policy
// =============================================================================

pub const CorsConfig = struct {
    /// Empty slice = CORS disabled. `&.*{"*"}` = wildcard; otherwise exact origin allowlist.
    allow_origins: []const []const u8 = &.{},
    allow_methods: []const u8 = "GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS",
    allow_headers: []const u8 = "Authorization, Content-Type, Idempotency-Key, X-Request-Key, X-Request-Id, X-CSRF-Token, traceparent, tracestate, If-Match, If-None-Match, X-Existence, X-Revision, X-Incarnation, X-Schema-Constraint",
    expose_headers: []const u8 = "X-Request-Id, traceparent, X-Request-Key, X-Outcome-Unknown, Retry-After",
    max_age_seconds: u32 = 86400,

    pub const Match = struct {
        /// Slice owned by `CorsConfig.allow_origins` (never borrows untrusted request `Origin`!).
        origin_value: []const u8,
        vary_origin: bool,
    };

    pub fn enabled(self: CorsConfig) bool {
        return self.allow_origins.len != 0;
    }

    pub fn matchOrigin(self: CorsConfig, origin_hdr: ?[]const u8) ?Match {
        if (self.allow_origins.len == 0) return null;
        const orig = origin_hdr orelse return null;
        if (orig.len == 0) return null;
        for (self.allow_origins) |allowed| {
            if (std.mem.eql(u8, allowed, "*")) {
                return .{ .origin_value = "*", .vary_origin = false };
            }
        }
        for (self.allow_origins) |allowed| {
            if (std.mem.eql(u8, allowed, orig)) {
                return .{ .origin_value = allowed, .vary_origin = true };
            }
        }
        return null;
    }
};

// =============================================================================
// 2. Gateway Client Authentication, RBAC & Multi-Tenant Token Binding
// =============================================================================

pub const Action = enum {
    read,
    write,
    delete,
    admin,
};

pub const Permissions = struct {
    read: bool = true,
    write: bool = false,
    /// Optional explicit delete permission; when `null`, inherits `write` for
    /// backwards compatibility with existing static gateway token configs.
    delete: ?bool = null,
    admin: bool = false,

    pub fn effectiveDelete(self: Permissions) bool {
        return self.admin or (self.delete orelse self.write);
    }
};

pub const TokenBinding = struct {
    client_id: []const u8,
    token_sha256: [32]u8,
    permissions: Permissions = .{},
    /// Optional kind allowlist (`null` = unrestricted across all kinds).
    kinds: ?[]const []const u8 = null,
    /// Optional per-client token-bucket override (`null` = gateway default).
    rate_limit_rps: ?u32 = null,
    rate_limit_burst: ?u32 = null,
    /// Optional dedicated upstream `*sdk.Client` bound to this client's native credential.
    upstream_client: ?*sdk.Client = null,
};

pub const Principal = struct {
    client_id: []const u8,
    permissions: Permissions,
    kinds: ?[]const []const u8,
    rate_limit_rps: ?u32 = null,
    rate_limit_burst: ?u32 = null,
    upstream_client: *sdk.Client,
    /// True when `auth_tokens` is active and this binding shares the gateway's default `*sdk.Client`.
    shared_upstream: bool,
    authenticated_token: bool,
    /// Optional Meta-Raft IAM principal propagated on native protocol `Open.act_as` (`ZS-330`).
    act_as: ?sdk.ActAs = null,
    /// True when authorization is delegated authoritatively to `ClusterNode`'s live 7-bit + kind-rule RBAC.
    iam_delegated: bool = false,
    /// True when authenticated via `burnish_session` cookie (requires `X-CSRF-Token` on mutations).
    csrf_required: bool = false,
    csrf_expected: [32]u8 = @splat(0),
    /// Optional SHA-256 digest of a static bearer token authenticated by a live in-process
    /// `LiveAuthProvider` (`burnish serve --http-listen`), forwarded on `sdk.CallOptions` so
    /// `ClusterNode` re-verifies against live `AuthView` and records the true principal.
    credential_sha256: ?[32]u8 = null,

    pub fn allowsAction(self: Principal, action: Action) bool {
        if (self.iam_delegated) return true;
        return switch (action) {
            .read => self.permissions.read or self.permissions.admin,
            .write => self.permissions.write or self.permissions.admin,
            .delete => self.permissions.effectiveDelete(),
            .admin => self.permissions.admin,
        };
    }

    pub fn allows(self: Principal, action: Action, kind: ?[]const u8) bool {
        if (self.iam_delegated) return true;
        if (!self.allowsAction(action)) return false;
        if (action == .admin) return self.kinds == null;
        if (self.kinds) |allowed_kinds| {
            const target = kind orelse return false;
            for (allowed_kinds) |ak| {
                if (std.mem.eql(u8, ak, target)) return true;
            }
            return false;
        }
        return true;
    }
};

/// Canonical `Authorization: Bearer <token>` extractor shared by static token bindings,
/// live in-process `AuthView` authentication, and Meta-Raft IAM API key auth.
pub fn extractBearerToken(auth_header: ?[]const u8, max_len: usize) ?[]const u8 {
    const raw_hdr = std.mem.trim(u8, auth_header orelse return null, " \t");
    if (raw_hdr.len <= 7 or !std.ascii.eqlIgnoreCase(raw_hdr[0..6], "bearer")) return null;
    if (raw_hdr[6] != ' ' and raw_hdr[6] != '\t') return null;
    const bearer = std.mem.trim(u8, raw_hdr[7..], " \t");
    if (bearer.len == 0 or bearer.len > max_len) return null;
    for (bearer) |ch| {
        if (ch <= 0x20 or ch >= 0x7f) return null;
    }
    return bearer;
}

/// Optional live authentication hook used by in-process `burnish serve --http-listen`
/// so static credential reloads (`SIGHUP`) and online Meta-Raft IAM bootstrap/activation
/// take effect immediately on every HTTP request with zero `src/product/` coupling.
pub const LiveAuthProvider = struct {
    context: *anyopaque,
    is_required: *const fn (ctx: *anyopaque) bool,
    authenticate_bearer: *const fn (ctx: *anyopaque, a: A, bearer: []const u8, default_client: *sdk.Client) ?Principal,
};

pub const AuthPolicy = struct {
    tokens: []const TokenBinding = &.{},
    live: ?LiveAuthProvider = null,

    pub fn enabled(self: AuthPolicy) bool {
        return self.tokens.len != 0;
    }

    pub fn isAuthRequired(self: AuthPolicy, static_require_auth: bool) bool {
        if (static_require_auth or self.tokens.len != 0) return true;
        if (self.live) |lv| return lv.is_required(lv.context);
        return false;
    }

    pub fn authenticate(
        self: AuthPolicy,
        auth_header: ?[]const u8,
        default_client: *sdk.Client,
    ) ?Principal {
        if (self.tokens.len == 0) {
            // Fail-closed: when no gateway token bindings are configured, reject any
            // `Authorization` header rather than silently ignoring it under the static credential.
            if (auth_header != null) return null;
            return .{
                .client_id = "default",
                .permissions = .{ .read = true, .write = true, .admin = true },
                .kinds = null,
                .upstream_client = default_client,
                .shared_upstream = false,
                .authenticated_token = false,
            };
        }

        const bearer = extractBearerToken(auth_header, 4096) orelse return null;

        var digest: [32]u8 = undefined;
        Sha256.hash(bearer, &digest, .{});

        // Constant-time scan over ALL entries so neither token length nor table index leaks.
        var matched_idx: usize = std.math.maxInt(usize);
        for (self.tokens, 0..) |entry, idx| {
            if (std.crypto.timing_safe.eql([32]u8, digest, entry.token_sha256)) {
                matched_idx = idx;
            }
        }
        if (matched_idx == std.math.maxInt(usize)) return null;
        const b = self.tokens[matched_idx];
        return .{
            .client_id = b.client_id,
            .permissions = b.permissions,
            .kinds = b.kinds,
            .rate_limit_rps = b.rate_limit_rps,
            .rate_limit_burst = b.rate_limit_burst,
            .upstream_client = b.upstream_client orelse default_client,
            .shared_upstream = (b.upstream_client == null),
            .authenticated_token = true,
        };
    }
};

/// Protects shared-upstream `page.cursor` tokens and `ingest` session IDs across
/// distinct gateway `TokenBinding` principals (`ZS-293`).
///
/// Both cursor HMAC tags and upstream ingest session IDs use injective length-prefixed
/// encoding of `client_id` (`u64` little-endian) so prefix-overlapping client IDs can
/// never collide, and `scopeIngestId` is pure/stateless so unlimited concurrent ingest
/// sessions and gateway restarts preserve exact tenant isolation (`CONTRACT-CLIENT:11`).
pub const TenantGuard = struct {
    const hmac_tag_len: usize = 16;

    secret: [32]u8,

    pub fn init(io: std.Io) !TenantGuard {
        var secret: [32]u8 = undefined;
        try io.randomSecure(&secret);
        return .{ .secret = secret };
    }

    pub fn deinit(self: *TenantGuard) void {
        std.crypto.secureZero(u8, &self.secret);
    }

    pub fn wrapCursor(self: *const TenantGuard, a: A, client_id: []const u8, raw_cursor: []const u8) ![]u8 {
        const tag = self.computeCursorTag(client_id, raw_cursor);
        const out = try a.alloc(u8, hmac_tag_len + raw_cursor.len);
        @memcpy(out[0..hmac_tag_len], &tag);
        @memcpy(out[hmac_tag_len..], raw_cursor);
        return out;
    }

    pub fn unwrapCursor(self: *const TenantGuard, client_id: []const u8, wrapped: []const u8) ?[]const u8 {
        if (wrapped.len <= hmac_tag_len) return null;
        const got_tag = wrapped[0..hmac_tag_len][0..hmac_tag_len].*;
        const raw_cursor = wrapped[hmac_tag_len..];
        const expected = self.computeCursorTag(client_id, raw_cursor);
        if (!std.crypto.timing_safe.eql([hmac_tag_len]u8, got_tag, expected)) return null;
        return raw_cursor;
    }

    fn computeCursorTag(self: *const TenantGuard, client_id: []const u8, raw_cursor: []const u8) [hmac_tag_len]u8 {
        var mac = HmacSha256.init(&self.secret);
        mac.update("burnish-cursor-v1\x00");
        var len_le: [8]u8 = undefined;
        std.mem.writeInt(u64, &len_le, @intCast(client_id.len), .little);
        mac.update(&len_le);
        mac.update(client_id);
        mac.update(raw_cursor);
        var full: [32]u8 = undefined;
        mac.final(&full);
        return full[0..hmac_tag_len].*;
    }

    /// Deterministically namespaces a client's 16-byte `ingest_id` to `(client_id, user_id)`
    /// without server-side claim rings or per-restart state loss (`CONTRACT-CLIENT:11`).
    pub fn scopeIngestId(client_id: []const u8, user_id: [16]u8) [16]u8 {
        var h = Sha256.init(.{});
        h.update("burnish-http-ingest-v1\x00");
        var len_le: [8]u8 = undefined;
        std.mem.writeInt(u64, &len_le, @intCast(client_id.len), .little);
        h.update(&len_le);
        h.update(client_id);
        h.update(&user_id);
        const digest = h.finalResult();
        return digest[0..16].*;
    }
};

// =============================================================================
// 3. 64-Stripe x 16-Way Fixed-Memory Token-Bucket Rate Limiter (`429`)
// =============================================================================

pub const RateLimitConfig = struct {
    /// Steady-state refill rate in requests/second (`0` = rate limiting disabled).
    rps: u32 = 0,
    /// Bucket capacity (`0` defaults to `rps`).
    burst: u32 = 0,
};

pub const RateDecision = union(enum) {
    allowed,
    limited: u32, // `Retry-After` seconds (`>= 1`)
};

pub const RateLimiter = struct {
    const num_stripes: usize = 64;
    const ways_per_stripe: usize = 16;

    const Bucket = struct {
        key_tag: u64 = 0,
        /// Stored in fixed-point units where `1 token == 1_000_000_000` (`ns_per_s`).
        tokens_fp: u64 = 0,
        last_ns: i96 = 0,
        used: bool = false,
    };

    const Stripe = struct {
        lock: std.Io.Mutex = .init,
        buckets: [ways_per_stripe]Bucket = @splat(.{}),
    };

    io: std.Io,
    seed: u64,
    stripes: [num_stripes]Stripe = @splat(.{}),

    pub fn init(io: std.Io) !RateLimiter {
        var sb: [8]u8 = undefined;
        try io.randomSecure(&sb);
        return .{
            .io = io,
            .seed = std.mem.readInt(u64, &sb, .little),
        };
    }

    pub fn check(
        self: *RateLimiter,
        is_principal: bool,
        key_bytes: []const u8,
        rps: u32,
        burst_raw: u32,
        now_ns: i96,
    ) RateDecision {
        if (rps == 0) return .allowed;
        const burst: u32 = if (burst_raw == 0) rps else burst_raw;
        const cap_fp: u64 = std.math.mul(u64, burst, std.time.ns_per_s) catch std.math.maxInt(u64);
        const cost_fp: u64 = std.time.ns_per_s;

        var h = std.hash.Wyhash.init(self.seed ^ @as(u64, @intFromBool(is_principal)));
        h.update(key_bytes);
        const digest = h.final();
        const stripe_idx: usize = @intCast(digest % num_stripes);
        const key_tag: u64 = digest | 1;

        const stripe = &self.stripes[stripe_idx];
        stripe.lock.lockUncancelable(self.io);
        defer stripe.lock.unlock(self.io);

        var target_idx: ?usize = null;
        var evict_idx: usize = 0;
        var evict_tokens: u64 = 0;
        var found_unused = false;

        for (&stripe.buckets, 0..) |*b, idx| {
            if (!b.used) {
                if (!found_unused) {
                    found_unused = true;
                    evict_idx = idx;
                }
                continue;
            }
            const refilled = refillTokens(b.*, rps, cap_fp, now_ns);
            if (b.key_tag == key_tag) {
                b.tokens_fp = refilled;
                b.last_ns = now_ns;
                target_idx = idx;
                break;
            }
            // Evict fullest/idle buckets first so IP churn cannot reset depleted (`< 1` token) buckets.
            if (!found_unused and refilled >= evict_tokens) {
                evict_tokens = refilled;
                evict_idx = idx;
            }
        }

        const slot = if (target_idx) |ti| &stripe.buckets[ti] else blk: {
            const nb = &stripe.buckets[evict_idx];
            nb.* = .{
                .key_tag = key_tag,
                .tokens_fp = cap_fp,
                .last_ns = now_ns,
                .used = true,
            };
            break :blk nb;
        };

        if (slot.tokens_fp >= cost_fp) {
            slot.tokens_fp -= cost_fp;
            return .allowed;
        }

        const deficit_fp: u64 = cost_fp - slot.tokens_fp;
        const wait_ns: u64 = @intCast((@as(u128, deficit_fp) + @as(u128, rps) - 1) / @as(u128, rps));
        const retry_secs_u64 = @max(@divTrunc(wait_ns + std.time.ns_per_s - 1, std.time.ns_per_s), 1);
        const retry_secs: u32 = @intCast(@min(retry_secs_u64, 3600));
        return .{ .limited = retry_secs };
    }

    fn refillTokens(b: Bucket, rps: u32, cap_fp: u64, now_ns: i96) u64 {
        if (now_ns <= b.last_ns) return @min(b.tokens_fp, cap_fp);
        const elapsed_ns: u128 = @intCast(@min(now_ns - b.last_ns, 3600 * @as(i96, std.time.ns_per_s)));
        const added_u128 = elapsed_ns * @as(u128, rps);
        const added: u64 = if (added_u128 >= cap_fp) cap_fp else @intCast(added_u128);
        return @min(cap_fp, b.tokens_fp +| added);
    }
};

// =============================================================================
// 4. `X-Request-Id` Validation & Fast Generation
// =============================================================================

pub fn isValidRequestId(raw: []const u8) bool {
    if (raw.len == 0 or raw.len > 128) return false;
    for (raw) |ch| {
        const ok = (ch >= 'a' and ch <= 'z') or
            (ch >= 'A' and ch <= 'Z') or
            (ch >= '0' and ch <= '9') or
            ch == '-' or ch == '_' or ch == '.' or ch == ':';
        if (!ok) return false;
    }
    return true;
}

pub fn resolveOrGenerateRequestId(
    header_val: ?[]const u8,
    gen_buf: *[32]u8,
    seed_hi: u64,
    seq: u64,
) error{InvalidRequestId}![]const u8 {
    if (header_val) |hv| {
        if (!isValidRequestId(hv)) return error.InvalidRequestId;
        return hv;
    }
    var raw: [16]u8 = undefined;
    std.mem.writeInt(u64, raw[0..8], seed_hi, .big);
    std.mem.writeInt(u64, raw[8..16], seq, .big);
    return json_out.encodeHexBuf(gen_buf, &raw);
}

// =============================================================================
// 5. Peer IP Formatting (from `accept()` sockaddr — never spoofable headers)
// =============================================================================

pub const PeerIp = struct {
    tag: enum(u8) { unknown, ip4, ip6 } = .unknown,
    bytes: [16]u8 = @splat(0),

    pub fn rateKey(self: *const PeerIp) []const u8 {
        return switch (self.tag) {
            .ip4 => self.bytes[0..4],
            .ip6 => self.bytes[0..16],
            .unknown => "unknown",
        };
    }

    pub fn formatBuf(self: PeerIp, buf: *[48]u8) []const u8 {
        return switch (self.tag) {
            .unknown => "unknown",
            .ip4 => std.fmt.bufPrint(buf, "{d}.{d}.{d}.{d}", .{
                self.bytes[0],
                self.bytes[1],
                self.bytes[2],
                self.bytes[3],
            }) catch "unknown",
            .ip6 => json_out.encodeHexBuf(buf[0..32], &self.bytes),
        };
    }
};

// =============================================================================
// 6. Non-Blocking Ring-Buffered Structured JSONL Access Log
// =============================================================================

const sink_mod = sdk.async_jsonl_sink;

pub const AccessEntry = struct {
    ts_ns: i96,
    request_id: []const u8,
    trace_id: ?[]const u8 = null,
    span_id: ?[]const u8 = null,
    method: []const u8,
    path: []const u8,
    status: u16,
    duration_us: u64,
    req_bytes: usize,
    resp_bytes: usize,
    client: []const u8,
    peer_ip: []const u8,
    encoding: []const u8,
    reused_conn: bool,
};

pub const AccessLog = struct {
    const State = struct {
        allocator: A,
        path: []u8,
        sink: sink_mod.AsyncJsonlSink,
    };

    state: ?*State = null,

    pub fn init(a: A, io: std.Io, file_path: ?[]const u8) !AccessLog {
        const path = file_path orelse return .{ .state = null };
        const owned_path = try a.dupe(u8, path);
        errdefer a.free(owned_path);
        var sink = sink_mod.AsyncJsonlSink.init(a, io, path, .none) catch |err| return switch (err) {
            error.InvalidLogPath => error.InvalidAccessLogPath,
            error.LogOpenFailed => error.AccessLogOpenFailed,
            else => err,
        };
        errdefer sink.deinit();
        const st = try a.create(State);
        st.* = .{ .allocator = a, .path = owned_path, .sink = sink };
        return .{ .state = st };
    }

    pub fn deinit(self: *AccessLog) void {
        const st = self.state orelse return;
        st.sink.deinit();
        const a = st.allocator;
        a.free(st.path);
        a.destroy(st);
        self.state = null;
    }

    /// Atomically reopen the configured access log descriptor on `SIGHUP` (`logrotate`)
    /// after flushing all pre-rotation lines, leaving the active descriptor untouched on error.
    pub fn reopen(self: *AccessLog) !void {
        const st = self.state orelse return;
        st.sink.lockReopen();
        defer st.sink.unlockReopen();
        var prepared = st.sink.prepareReopenLocked(st.path) catch |err| return switch (err) {
            error.InvalidLogPath => error.InvalidAccessLogPath,
            error.LogOpenFailed => error.AccessLogOpenFailed,
            else => err,
        };
        errdefer prepared.discard();
        st.sink.commitReopenLocked(&prepared);
    }

    pub fn flush(self: *const AccessLog) void {
        const st = self.state orelse return;
        st.sink.flush();
    }

    pub fn isEnabled(self: *const AccessLog) bool {
        return self.state != null;
    }

    pub fn droppedRecords(self: *const AccessLog) u64 {
        const st = self.state orelse return 0;
        return st.sink.stats().dropped_records;
    }

    pub fn record(self: *const AccessLog, entry: AccessEntry) void {
        const st = self.state orelse return;
        var stack_buf: [2048]u8 = undefined;
        var fixed = std.Io.Writer.fixed(&stack_buf);
        if (std.json.Stringify.value(entry, .{ .emit_null_optional_fields = false }, &fixed)) |_| {
            if (fixed.writeByte('\n')) |_| {
                _ = st.sink.enqueueLine(fixed.buffered());
                return;
            } else |_| {}
        } else |_| {}

        var out: std.Io.Writer.Allocating = .init(st.allocator);
        defer out.deinit();
        std.json.Stringify.value(entry, .{ .emit_null_optional_fields = false }, &out.writer) catch {
            st.sink.noteWriteError();
            return;
        };
        out.writer.writeByte('\n') catch {
            st.sink.noteWriteError();
            return;
        };
        _ = st.sink.enqueueLine(out.written());
    }
};

test "GA-HTTP-1 security module enforces CORS allowlist, RateLimiter eviction defense, RequestId, TenantGuard, and AccessLog" {
    const a = std.testing.allocator;
    const io = std.testing.io;

    // 1. CORS exact match vs wildcard
    const cors = CorsConfig{ .allow_origins = &.{ "https://console.example.com", "https://app.example.com" } };
    try std.testing.expect(cors.matchOrigin("https://evil.example.com") == null);
    const m = cors.matchOrigin("https://app.example.com").?;
    try std.testing.expectEqualStrings("https://app.example.com", m.origin_value);
    try std.testing.expect(m.vary_origin);

    const cors_wild = CorsConfig{ .allow_origins = &.{"*"} };
    const mw = cors_wild.matchOrigin("https://any.example.com").?;
    try std.testing.expectEqualStrings("*", mw.origin_value);
    try std.testing.expect(!mw.vary_origin);

    // 2. RequestId validation & generation
    var gen_buf: [32]u8 = undefined;
    try std.testing.expectError(error.InvalidRequestId, resolveOrGenerateRequestId("bad\r\ninject", &gen_buf, 1, 2));
    try std.testing.expectError(error.InvalidRequestId, resolveOrGenerateRequestId("bad space", &gen_buf, 1, 2));
    try std.testing.expectEqualStrings("req-123_abc:9", try resolveOrGenerateRequestId("req-123_abc:9", &gen_buf, 1, 2));
    const gen_id = try resolveOrGenerateRequestId(null, &gen_buf, 0x0102030405060708, 9);
    try std.testing.expectEqual(@as(usize, 32), gen_id.len);

    // 3. RateLimiter burst, 429 Retry-After, and IP-churn eviction resistance
    var rl = try RateLimiter.init(io);
    const t0: i96 = 100 * std.time.ns_per_s;
    try std.testing.expectEqual(RateDecision.allowed, rl.check(true, "tenant-a", 2, 2, t0));
    try std.testing.expectEqual(RateDecision.allowed, rl.check(true, "tenant-a", 2, 2, t0));
    const lim = rl.check(true, "tenant-a", 2, 2, t0);
    try std.testing.expect(lim == .limited and lim.limited >= 1);
    // Churn 2,000 distinct fresh keys: full buckets evict each other, NEVER the depleted `tenant-a` bucket!
    for (0..2000) |i| {
        var kbuf: [16]u8 = undefined;
        const k = try std.fmt.bufPrint(&kbuf, "churn-{d}", .{i});
        _ = rl.check(false, k, 2, 2, t0);
    }
    try std.testing.expect(rl.check(true, "tenant-a", 2, 2, t0) == .limited);
    // Refill after 500ms at 2 rps -> 1 token restored!
    try std.testing.expectEqual(RateDecision.allowed, rl.check(true, "tenant-a", 2, 2, t0 + 500 * std.time.ns_per_ms));

    // 4. TenantGuard length-prefixed cursor HMAC & stateless ingest session scoping
    var tg = try TenantGuard.init(io);
    defer tg.deinit();
    const wrapped = try tg.wrapCursor(a, "tenant-a", "\xaa\xbb\xcc");
    defer a.free(wrapped);
    try std.testing.expectEqualSlices(u8, "\xaa\xbb\xcc", tg.unwrapCursor("tenant-a", wrapped).?);
    try std.testing.expect(tg.unwrapCursor("tenant-b", wrapped) == null);

    const ing_id: [16]u8 = @splat(0x44);
    const scoped_a = TenantGuard.scopeIngestId("org", ing_id);
    const scoped_b = TenantGuard.scopeIngestId("org:team", ing_id);
    try std.testing.expect(!std.mem.eql(u8, &scoped_a, &scoped_b));
    try std.testing.expectEqualSlices(u8, &scoped_a, &TenantGuard.scopeIngestId("org", ing_id));

    // 5. AccessLog JSONL formatting & 0o600 permissions
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const dir_path = try tmp.dir.realPathFileAlloc(io, ".", a);
    defer a.free(dir_path);
    const log_path = try std.fmt.allocPrint(a, "{s}/access.jsonl", .{dir_path});
    defer a.free(log_path);

    var alog = try AccessLog.init(a, io, log_path);
    defer alog.deinit();
    alog.record(.{
        .ts_ns = 123456789,
        .request_id = "req-1",
        .method = "POST",
        .path = "/v1/search",
        .status = 200,
        .duration_us = 450,
        .req_bytes = 64,
        .resp_bytes = 512,
        .client = "tenant-a",
        .peer_ip = "127.0.0.1",
        .encoding = "zstd",
        .reused_conn = true,
    });
    alog.flush();

    const f = try tmp.dir.openFile(io, "access.jsonl", .{});
    defer f.close(io);
    const st = try f.stat(io);
    try std.testing.expectEqual(@as(u32, 0o600), st.permissions.toMode() & 0o777);
    const len = std.math.cast(usize, try f.length(io)).?;
    const raw = try a.alloc(u8, len);
    defer a.free(raw);
    _ = try f.readPositionalAll(io, raw, 0);
    var parsed = try std.json.parseFromSlice(std.json.Value, a, std.mem.trimEnd(u8, raw, "\n"), .{});
    defer parsed.deinit();
    try std.testing.expectEqualStrings("req-1", parsed.value.object.get("request_id").?.string);
    try std.testing.expectEqual(true, parsed.value.object.get("reused_conn").?.bool);

    // 6. Write-only Principal (`read = false, write = true`) MUST NEVER grant `.read` (`[High-2]`)!
    const wonly_principal = Principal{
        .client_id = "shipper",
        .permissions = .{ .read = false, .write = true, .admin = false },
        .kinds = null,
        .upstream_client = undefined,
        .shared_upstream = true,
        .authenticated_token = true,
    };
    try std.testing.expect(!wonly_principal.allowsAction(.read));
    try std.testing.expect(wonly_principal.allowsAction(.write));
    try std.testing.expect(!wonly_principal.allows(.read, "article"));
    try std.testing.expect(wonly_principal.allows(.write, "article"));
}
