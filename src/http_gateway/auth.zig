//! Web Session Cookie (HMAC-SHA256 `HttpOnly; SameSite=Strict`), CSRF Protection,
//! Meta-Raft IAM API Key Authentication, and `/v1/auth/*` + `/v1/security/*` REST
//! Handlers for `burnish-http` (`ZS-330`).
//!
//! Boundary & Security Invariants (`AGENTS.md §1, §3`, `DESIGN-PLATFORM §4`):
//! - Zero `src/core/` or `src/product/` imports (pure `std`, `burnish_client`, sibling `http_gateway`).
//! - Cookies carry ONLY `(exp_unix_s, nonce, principal)` signed with HMAC-SHA256 (`burnish_session=...`);
//!   NEVER cache roles/permissions inside cookies! Every API call propagates `Open.act_as` so
//!   `ClusterNode` enforces live `Meta-Raft` RBAC & instant revocation/disablement.
//! - CSRF token is derived deterministically from the signed session MAC via HMAC-SHA256
//!   (32 lowercase hex chars) and verified in constant time on cookie-authenticated mutations.
const std = @import("std");
const A = std.mem.Allocator;
const HmacSha256 = std.crypto.auth.hmac.sha2.HmacSha256;
const sdk = @import("sdk_client.zig").sdk;
const wire = sdk.protocol;
const json_out = @import("json_out.zig");
const sec = @import("security.zig");
const http_parse = @import("http_parse.zig");
const handlers_ops = @import("handlers_ops.zig");
const server = @import("server.zig");

const Gateway = server.Gateway;
const HttpResponse = http_parse.HttpResponse;

pub const cookie_name = "burnish_session";
pub const default_session_ttl_secs: u64 = 8 * 3600; // 8 hours

pub const VerifiedSession = struct {
    act_as: sdk.ActAs,
    csrf_token: [32]u8,
};

pub const SessionSigner = struct {
    secret: [32]u8,

    pub fn init(io: std.Io) !SessionSigner {
        var secret: [32]u8 = undefined;
        try io.randomSecure(&secret);
        return .{ .secret = secret };
    }

    pub fn initFromSecret(secret: [32]u8) SessionSigner {
        return .{ .secret = secret };
    }

    /// Derive a 32-byte HMAC session signing key from a configured secret string/bytes
    /// (`--session-secret-file` / `BURNISH_HTTP_SESSION_SECRET`, `ZS-360`).
    /// Accepts a 64-character hex string (exact 32 bytes), raw 32 bytes, or any >=32-byte
    /// secret (hashed via SHA-256). Rejects short/weak inputs (< 32 bytes).
    pub fn deriveSecretFromSlice(raw: []const u8) error{InvalidSessionSecret}![32]u8 {
        if (raw.len < 32) return error.InvalidSessionSecret;
        if (raw.len == 64) {
            if (json_out.decodeHexFixed(32, raw)) |decoded| return decoded else |_| {}
        }
        if (raw.len == 32) return raw[0..32].*;
        var out: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(raw, &out, .{});
        return out;
    }

    pub fn deinit(self: *SessionSigner) void {
        std.crypto.secureZero(u8, &self.secret);
    }

    /// Issue a signed cookie value: `<exp_s>.<nonce16_hex>.<principal>.<mac64_hex>`
    /// and its paired 32-hex CSRF token.
    pub fn issue(
        self: *const SessionSigner,
        a: A,
        io: std.Io,
        principal: []const u8,
        now_unix_s: u64,
        ttl_secs: u64,
    ) !struct { value: []u8, csrf_token: [32]u8 } {
        try wire.iam.validateActAs(principal);
        const exp_s = std.math.add(u64, now_unix_s, ttl_secs) catch std.math.maxInt(u64);

        var nonce_raw: [8]u8 = undefined;
        defer std.crypto.secureZero(u8, &nonce_raw);
        try io.randomSecure(&nonce_raw);
        var nonce_hex: [16]u8 = undefined;
        defer std.crypto.secureZero(u8, &nonce_hex);
        _ = json_out.encodeHexBuf(&nonce_hex, &nonce_raw);

        var payload_buf: [256]u8 = undefined;
        defer std.crypto.secureZero(u8, &payload_buf);
        const payload = std.fmt.bufPrint(&payload_buf, "{d}.{s}.{s}", .{ exp_s, nonce_hex, principal }) catch return error.InvalidIamRequest;

        var mac = self.computeMac(payload);
        defer std.crypto.secureZero(u8, &mac);
        var mac_hex: [64]u8 = undefined;
        defer std.crypto.secureZero(u8, &mac_hex);
        _ = json_out.encodeHexBuf(&mac_hex, &mac);

        const csrf = self.deriveCsrf(&mac);
        const value = try a.alloc(u8, payload.len + 1 + mac_hex.len);
        @memcpy(value[0..payload.len], payload);
        value[payload.len] = '.';
        @memcpy(value[payload.len + 1 ..], &mac_hex);
        return .{ .value = value, .csrf_token = csrf };
    }

    pub fn verifyCookieValue(self: *const SessionSigner, raw_value: []const u8, now_unix_s: u64) ?VerifiedSession {
        if (raw_value.len < 68 or raw_value.len > 360) return null;
        const last_dot = std.mem.lastIndexOfScalar(u8, raw_value, '.') orelse return null;
        const payload = raw_value[0..last_dot];
        const mac_hex = raw_value[last_dot + 1 ..];
        if (mac_hex.len != 64) return null;
        const got_mac = json_out.decodeHexFixed(32, mac_hex) catch return null;
        const expected_mac = self.computeMac(payload);
        if (!std.crypto.timing_safe.eql([32]u8, got_mac, expected_mac)) return null;

        // Parse `<exp_s>.<nonce16>.<principal>`
        const d1 = std.mem.indexOfScalar(u8, payload, '.') orelse return null;
        const exp_s = json_out.parseStrictDecimal(u64, payload[0..d1]) catch return null;
        if (now_unix_s >= exp_s) return null;
        const rest1 = payload[d1 + 1 ..];
        const d2 = std.mem.indexOfScalar(u8, rest1, '.') orelse return null;
        if (d2 != 16) return null;
        const principal = rest1[d2 + 1 ..];
        const act_as = sdk.ActAs.fromSlice(principal) catch return null;
        return .{
            .act_as = act_as,
            .csrf_token = self.deriveCsrf(&expected_mac),
        };
    }

    pub fn verifyCookieHeader(self: *const SessionSigner, cookie_header: []const u8, now_unix_s: u64) ?VerifiedSession {
        const val = extractCookieValue(cookie_header, cookie_name) orelse return null;
        return self.verifyCookieValue(val, now_unix_s);
    }

    fn computeMac(self: *const SessionSigner, payload: []const u8) [32]u8 {
        var mac = HmacSha256.init(&self.secret);
        mac.update("burnish-session-v1\x00");
        mac.update(payload);
        var out: [32]u8 = undefined;
        mac.final(&out);
        return out;
    }

    fn deriveCsrf(self: *const SessionSigner, session_mac: *const [32]u8) [32]u8 {
        var mac = HmacSha256.init(&self.secret);
        mac.update("burnish-csrf-v1\x00");
        mac.update(session_mac);
        var full: [32]u8 = undefined;
        mac.final(&full);
        var hex: [32]u8 = undefined;
        _ = json_out.encodeHexBuf(&hex, full[0..16]);
        return hex;
    }
};

pub fn extractCookieValue(cookie_header: []const u8, target_name: []const u8) ?[]const u8 {
    var found: ?[]const u8 = null;
    var it = std.mem.splitScalar(u8, cookie_header, ';');
    while (it.next()) |part| {
        const trimmed = std.mem.trim(u8, part, " \t");
        const eq = std.mem.indexOfScalar(u8, trimmed, '=') orelse continue;
        const k = std.mem.trimEnd(u8, trimmed[0..eq], " \t");
        if (std.mem.eql(u8, k, target_name)) {
            if (found != null) return null; // Reject duplicate cookie names fail-closed.
            const v = std.mem.trimStart(u8, trimmed[eq + 1 ..], " \t");
            if (v.len == 0) return null;
            found = v;
        }
    }
    return found;
}

pub fn hasSessionCookie(cookie_header: ?[]const u8) bool {
    const hdr = cookie_header orelse return false;
    return http_parse.countNamedCookie(hdr, cookie_name) > 0;
}

pub fn verifyCsrfHeader(csrf_header: ?[]const u8, expected: [32]u8) bool {
    const got = std.mem.trim(u8, csrf_header orelse return false, " \t");
    if (got.len != 32) return false;
    return std.crypto.timing_safe.eql([32]u8, got[0..32].*, expected);
}

pub fn extractBearerToken(auth_header: ?[]const u8) ?[]const u8 {
    return sec.extractBearerToken(auth_header, wire.iam.max_secret_len);
}

fn nowUnixSecs(io: std.Io) u64 {
    const ns = std.Io.Clock.real.now(io).nanoseconds;
    return if (ns > 0) @intCast(@divTrunc(ns, std.time.ns_per_s)) else 0;
}

pub const ApiKeyAuthResult = union(enum) {
    authenticated: sdk.ActAs,
    unauthorized,
    unavailable,
};

/// Verify an IAM API Key (`Authorization: Bearer brn_<id>_<secret>`) against `ClusterNode`
/// and distinguish explicit authentication rejection (`.unauthorized` -> 401) from upstream
/// transport/unavailability failures (`.unavailable` -> 503).
pub fn authenticateApiKey(self: *Gateway, bearer: []const u8, obs: sdk.trace.Context) ApiKeyAuthResult {
    const uclient = self.client;
    const domain = self.resolveDomainForClient(uclient) catch return .unavailable;
    var req: ?*sdk.Request = sdk.Request.iamAuthenticate(
        uclient.environment(),
        .{ .domain = domain, .kind = .api_key, .secret = bearer },
        uclient.defaultInputLimit(),
    ) catch return .unavailable;
    defer if (req) |r| r.release();

    const comp = uclient.callSyncCompletion(&req, Gateway.sdkCallOpts(uclient, obs)) catch return .unavailable;
    switch (comp) {
        .transport => return .unavailable,
        .result => |res| {
            defer res.release();
            switch (res.value()) {
                .iam_auth => |ar| {
                    if (!ar.authenticated) return .unauthorized;
                    const p = ar.principal orelse return .unauthorized;
                    const act_as = sdk.ActAs.fromSlice(p.principal) catch return .unavailable;
                    return .{ .authenticated = act_as };
                },
                .failure => |f| return switch (f.code) {
                    .unauthorized => .unauthorized,
                    else => .unavailable,
                },
                else => return .unavailable,
            }
        },
    }
}

/// Verify an `iam_delegated` principal is still live/active on `ClusterNode` (and optionally
/// holds `required_cluster_bit`, e.g., `cluster_monitor` for `/v1/cluster/metrics` and `/metrics`).
pub const LiveCheckResult = enum {
    ok,
    unauthorized,
    forbidden,
    unavailable,
};

pub fn checkLiveClusterPerm(
    self: *Gateway,
    principal: sec.Principal,
    required_cluster_bit: u32,
    obs: sdk.trace.Context,
) LiveCheckResult {
    const uclient = principal.upstream_client;
    const domain = self.resolveDomainForClient(uclient) catch return .unavailable;
    var req: ?*sdk.Request = sdk.Request.iamWhoami(
        uclient.environment(),
        .{ .domain = domain },
        uclient.defaultInputLimit(),
    ) catch return .unavailable;
    defer if (req) |r| r.release();
    const comp = uclient.callSyncCompletion(&req, Gateway.sdkCallOptsFor(uclient, obs, principal)) catch return .unavailable;
    switch (comp) {
        .transport => return .unavailable,
        .result => |res| {
            defer res.release();
            switch (res.value()) {
                .iam_principal => |pi| {
                    if (required_cluster_bit != 0 and (pi.cluster_perms & required_cluster_bit) != required_cluster_bit) {
                        return .forbidden;
                    }
                    return .ok;
                },
                .failure => |f| return switch (f.code) {
                    .unauthorized => .unauthorized,
                    .forbidden => .forbidden,
                    else => .unavailable,
                },
                else => return .unavailable,
            }
        },
    }
}

// ============================================================================
// JSON Decoders for Role / User / API Key Payloads
// ============================================================================

fn parseClusterPermsJson(val: std.json.Value) !u32 {
    if (val != .array) return error.InvalidClusterPerms;
    var mask: u32 = 0;
    for (val.array.items) |item| {
        if (item != .string) return error.InvalidClusterPerms;
        const bit = wire.iam.ClusterPerms.fromName(item.string) orelse return error.InvalidClusterPerms;
        mask |= bit;
    }
    return mask;
}

fn parseKindRulesJson(a: A, val: std.json.Value) ![]wire.iam.KindRule {
    if (val != .array) return error.InvalidKindRules;
    if (val.array.items.len > wire.iam.max_kind_rules) return error.InvalidKindRules;
    const out = try a.alloc(wire.iam.KindRule, val.array.items.len);
    errdefer a.free(out);
    for (val.array.items, out) |item, *dst| {
        if (item != .object) return error.InvalidKindRules;
        const o = item.object;
        json_out.checkAllowedKeys(o, &.{ "pattern", "actions" }) catch return error.InvalidKindRules;
        const pv = o.get("pattern") orelse return error.InvalidKindRules;
        if (pv != .string) return error.InvalidKindRules;
        wire.iam.validateKindPattern(pv.string) catch return error.InvalidKindRules;
        const av = o.get("actions") orelse return error.InvalidKindRules;
        if (av != .array) return error.InvalidKindRules;
        var mask: u8 = 0;
        for (av.array.items) |act_v| {
            if (act_v != .string) return error.InvalidKindRules;
            const b = wire.iam.KindActions.fromName(act_v.string) orelse return error.InvalidKindRules;
            mask |= b;
        }
        dst.* = .{ .pattern = pv.string, .actions = mask };
    }
    return out;
}

fn parseRolesArrayJson(a: A, val: std.json.Value) ![][]const u8 {
    if (val != .array) return error.InvalidRoles;
    if (val.array.items.len > wire.iam.max_roles_per_user) return error.InvalidRoles;
    const out = try a.alloc([]const u8, val.array.items.len);
    errdefer a.free(out);
    for (val.array.items, out) |item, *dst| {
        if (item != .string) return error.InvalidRoles;
        wire.iam.validateIdentifier(item.string) catch return error.InvalidRoles;
        dst.* = item.string;
    }
    return out;
}

// ============================================================================
// HTTP Handlers: `/v1/auth/*` and `/v1/security/*`
// ============================================================================

fn writeLoginResponseJson(w: *std.Io.Writer, csrf_token: *const [32]u8, pi: wire.iam.PrincipalInfo) !void {
    try w.writeAll("{\"authenticated\":true,\"csrf_token\":");
    try json_out.writeJsonString(w, csrf_token);
    try w.writeAll(",\"principal\":");
    try json_out.writePrincipalInfoObject(w, pi);
    try w.writeAll("}\n");
}

fn encodeSensitiveLoginBody(allocator: A, csrf_token: *const [32]u8, pi: wire.iam.PrincipalInfo) ![]u8 {
    var scratch: [64]u8 = undefined;
    defer std.crypto.secureZero(u8, &scratch);
    var counter: std.Io.Writer.Discarding = .init(&scratch);
    try writeLoginResponseJson(&counter.writer, csrf_token, pi);
    const exact_len = std.math.cast(usize, counter.fullCount()) orelse return error.OutOfMemory;
    const buf = try allocator.alloc(u8, exact_len);
    errdefer {
        std.crypto.secureZero(u8, buf);
        allocator.free(buf);
    }
    var fixed = std.Io.Writer.fixed(buf);
    try writeLoginResponseJson(&fixed, csrf_token, pi);
    std.debug.assert(fixed.end == buf.len);
    return buf;
}

fn writeMeWithCsrfJson(w: *std.Io.Writer, pi: wire.iam.PrincipalInfo, csrf_expected: *const [32]u8) !void {
    try w.writeAll("{\"principal\":");
    try json_out.writeJsonString(w, pi.principal);
    try w.writeAll(",\"principal_type\":");
    try json_out.writeJsonString(w, pi.principal_type.label());
    try w.writeAll(",\"roles\":[");
    for (pi.roles, 0..) |rn, i| {
        if (i != 0) try w.writeByte(',');
        try json_out.writeJsonString(w, rn);
    }
    try w.writeAll("],\"cluster_perms\":");
    try sdk.result_json.writeClusterPermsArray(w, pi.cluster_perms);
    try w.writeAll(",\"kinds\":");
    try sdk.result_json.writeKindRulesArray(w, pi.kind_rules);
    try w.print(",\"expires_at_ms\":{d},\"csrf_token\":", .{pi.expires_at_ms});
    try json_out.writeJsonString(w, csrf_expected);
    try w.writeAll("}\n");
}

fn encodeSensitiveMeWithCsrfBody(allocator: A, pi: wire.iam.PrincipalInfo, csrf_expected: *const [32]u8) ![]u8 {
    var scratch: [64]u8 = undefined;
    defer std.crypto.secureZero(u8, &scratch);
    var counter: std.Io.Writer.Discarding = .init(&scratch);
    try writeMeWithCsrfJson(&counter.writer, pi, csrf_expected);
    const exact_len = std.math.cast(usize, counter.fullCount()) orelse return error.OutOfMemory;
    const buf = try allocator.alloc(u8, exact_len);
    errdefer {
        std.crypto.secureZero(u8, buf);
        allocator.free(buf);
    }
    var fixed = std.Io.Writer.fixed(buf);
    try writeMeWithCsrfJson(&fixed, pi, csrf_expected);
    std.debug.assert(fixed.end == buf.len);
    return buf;
}

fn formatSensitiveSetCookie(allocator: A, cookie_value: []const u8, ttl_secs: u64, secure_attr: []const u8) ![]u8 {
    const exact_len = std.fmt.count(
        "Set-Cookie: {s}={s}; Path=/; HttpOnly; SameSite=Strict; Max-Age={d}{s}\r\n",
        .{ cookie_name, cookie_value, ttl_secs, secure_attr },
    );
    const buf = try allocator.alloc(u8, exact_len);
    _ = std.fmt.bufPrint(
        buf,
        "Set-Cookie: {s}={s}; Path=/; HttpOnly; SameSite=Strict; Max-Age={d}{s}\r\n",
        .{ cookie_name, cookie_value, ttl_secs, secure_attr },
    ) catch unreachable;
    return buf;
}

pub fn handleLogin(self: *Gateway, query: []const u8, body: []const u8, obs: sdk.trace.Context) !HttpResponse {
    if (query.len != 0) return self.makeJsonError(400, "unexpected_query_param", false, "");
    if (body.len == 0) return self.makeJsonError(400, "missing_body", false, "");

    var scrub = sdk.json_fmt.ScrubbingAllocator.init(self.allocator);
    var parse_arena = std.heap.ArenaAllocator.init(scrub.allocator());
    defer parse_arena.deinit();
    const parsed_val = json_out.parseStrictValueBorrowed(parse_arena.allocator(), body) catch |err| {
        return handlers_ops.jsonParseErrorResponse(self, err);
    };
    if (parsed_val != .object) return self.makeJsonError(400, "invalid_json", false, "");
    const o = parsed_val.object;
    json_out.checkAllowedKeys(o, &.{ "username", "password" }) catch return self.makeJsonError(400, "unknown_field", false, "");

    const uv = o.get("username") orelse return self.makeJsonError(400, "missing_username", false, "");
    const pv = o.get("password") orelse return self.makeJsonError(400, "missing_password", false, "");
    if (uv != .string or pv != .string) return self.makeJsonError(400, "invalid_credentials", false, "");
    wire.iam.validateIdentifier(uv.string) catch return self.makeJsonError(401, "invalid_credentials", false, "");
    if (pv.string.len == 0 or pv.string.len > wire.iam.max_secret_len) return self.makeJsonError(401, "invalid_credentials", false, "");

    const uclient = self.client;
    const domain = self.resolveDomainForClient(uclient) catch return self.makeJsonError(503, "client_not_ready", false, "");
    var req: ?*sdk.Request = sdk.Request.iamAuthenticate(
        uclient.environment(),
        .{ .domain = domain, .kind = .password, .username = uv.string, .secret = pv.string },
        uclient.defaultInputLimit(),
    ) catch |err| return self.makeJsonError(handlers_ops.clientErrorStatus(err), @errorName(err), false, "");
    defer if (req) |r| r.release();

    const comp = uclient.callSyncCompletion(&req, Gateway.sdkCallOpts(uclient, obs)) catch |err| {
        return self.makeJsonError(503, @errorName(err), false, "");
    };
    switch (comp) {
        .transport => return handlers_ops.encodeCompletion(self, comp, null, false, domain, uclient),
        .result => |res| {
            if (res.value() == .iam_auth) {
                defer res.release();
                const ar = res.value().iam_auth;
                if (!ar.authenticated or ar.principal == null) {
                    return self.makeJsonError(401, "invalid_credentials", false, "");
                }
                const pi = ar.principal.?;
                var issued = self.session_signer.issue(
                    self.allocator,
                    self.io,
                    pi.principal,
                    nowUnixSecs(self.io),
                    default_session_ttl_secs,
                ) catch return self.makeJsonError(500, "session_issue_failed", false, "");
                defer {
                    std.crypto.secureZero(u8, &issued.csrf_token);
                    std.crypto.secureZero(u8, issued.value);
                    self.allocator.free(issued.value);
                }

                const secure_attr = if (self.isTls()) "; Secure" else "";
                const set_cookie = try formatSensitiveSetCookie(
                    self.allocator,
                    issued.value,
                    default_session_ttl_secs,
                    secure_attr,
                );
                errdefer {
                    std.crypto.secureZero(u8, set_cookie);
                    self.allocator.free(set_cookie);
                }

                const body_buf = try encodeSensitiveLoginBody(self.allocator, &issued.csrf_token, pi);
                return .{
                    .status = 200,
                    .extra_headers_owned = set_cookie,
                    .body = body_buf,
                    .compressible = false,
                    .sensitive_body = true,
                };
            }
            return handlers_ops.encodeCompletion(self, .{ .result = res }, null, false, domain, uclient);
        },
    }
}

pub fn handleLogout(self: *Gateway, query: []const u8) !HttpResponse {
    if (query.len != 0) return self.makeJsonError(400, "unexpected_query_param", false, "");
    const secure_attr = if (self.isTls()) "; Secure" else "";
    const clear_cookie = try std.fmt.allocPrint(
        self.allocator,
        "Set-Cookie: {s}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0{s}\r\n",
        .{ cookie_name, secure_attr },
    );
    errdefer self.allocator.free(clear_cookie);
    const body = try self.allocator.dupe(u8, "{\"logged_out\":true}\n");
    return .{
        .status = 200,
        .extra_headers_owned = clear_cookie,
        .body = body,
        .compressible = false,
    };
}

pub fn handleMe(self: *Gateway, query: []const u8, is_head: bool, principal: sec.Principal, obs: sdk.trace.Context) !HttpResponse {
    if (query.len != 0) return self.makeJsonError(400, "unexpected_query_param", is_head, "");
    // Static gateway token sharing the default upstream service account has no cluster-side
    // identity — synthesize its own static permissions instead of exposing the service account.
    if (principal.shared_upstream and !principal.iam_delegated) {
        var act: u8 = 0;
        if (principal.permissions.read or principal.permissions.admin) act |= wire.iam.KindActions.read;
        if (principal.permissions.write or principal.permissions.admin) act |= wire.iam.KindActions.write;
        if (principal.permissions.effectiveDelete()) act |= wire.iam.KindActions.delete;
        if ((principal.permissions.read and (principal.permissions.write or principal.permissions.effectiveDelete())) or principal.permissions.admin) act |= wire.iam.KindActions.by_query;
        var rules_list: std.ArrayList(wire.iam.KindRule) = .empty;
        defer rules_list.deinit(self.allocator);
        if (act != 0) {
            if (principal.kinds) |ks| {
                for (ks) |k| try rules_list.append(self.allocator, .{ .pattern = k, .actions = act });
            } else {
                try rules_list.append(self.allocator, .{ .pattern = "*", .actions = act });
            }
        }
        const pi = wire.iam.PrincipalInfo{
            .principal = principal.client_id,
            .principal_type = .static,
            .roles = &.{},
            .cluster_perms = if (principal.permissions.admin and principal.kinds == null) wire.iam.ClusterPerms.all_cluster else 0,
            .kind_rules = rules_list.items,
            .expires_at_ms = 0,
        };
        var out: std.Io.Writer.Allocating = .init(self.allocator);
        errdefer out.deinit();
        try json_out.writePrincipalInfo(&out.writer, pi);
        return .{ .status = 200, .body = try out.toOwnedSlice(), .is_head = is_head, .compressible = false };
    }
    const uclient = principal.upstream_client;
    const domain = self.resolveDomainForClient(uclient) catch return self.makeJsonError(503, "client_not_ready", is_head, "");

    var req: ?*sdk.Request = sdk.Request.iamWhoami(
        uclient.environment(),
        .{ .domain = domain },
        uclient.defaultInputLimit(),
    ) catch |err| return self.makeJsonError(handlers_ops.clientErrorStatus(err), @errorName(err), is_head, "");
    defer if (req) |r| r.release();

    const comp = uclient.callSyncCompletion(&req, Gateway.sdkCallOptsFor(uclient, obs, principal)) catch |err| {
        return self.makeJsonError(503, @errorName(err), is_head, "");
    };
    switch (comp) {
        .transport => return handlers_ops.encodeCompletion(self, comp, null, is_head, domain, uclient),
        .result => |res| {
            if (res.value() == .iam_principal) {
                defer res.release();
                const pi = res.value().iam_principal;
                if (principal.csrf_required) {
                    // Emit CSRF token alongside PrincipalInfo into a single exact-sized sensitive buffer
                    // so SPA recovers it cleanly on full page reload without leaving unzeroed heap copies.
                    return .{
                        .status = 200,
                        .body = try encodeSensitiveMeWithCsrfBody(self.allocator, pi, &principal.csrf_expected),
                        .is_head = is_head,
                        .compressible = false,
                        .sensitive_body = true,
                    };
                }
                var out: std.Io.Writer.Allocating = .init(self.allocator);
                errdefer out.deinit();
                try json_out.writePrincipalInfo(&out.writer, pi);
                return .{
                    .status = 200,
                    .body = try out.toOwnedSlice(),
                    .is_head = is_head,
                    .compressible = false,
                };
            }
            return handlers_ops.encodeCompletion(self, .{ .result = res }, null, is_head, domain, uclient);
        },
    }
}

pub fn handleListRoles(self: *Gateway, query: []const u8, is_head: bool, principal: sec.Principal, obs: sdk.trace.Context) !HttpResponse {
    if (query.len != 0) return self.makeJsonError(400, "unexpected_query_param", is_head, "");
    const uclient = principal.upstream_client;
    const domain = self.resolveDomainForClient(uclient) catch return self.makeJsonError(503, "client_not_ready", is_head, "");
    var req: ?*sdk.Request = sdk.Request.iamListRoles(uclient.environment(), .{ .domain = domain }, uclient.defaultInputLimit()) catch |err| {
        return self.makeJsonError(handlers_ops.clientErrorStatus(err), @errorName(err), is_head, "");
    };
    defer if (req) |r| r.release();
    const comp = uclient.callSyncCompletion(&req, Gateway.sdkCallOptsFor(uclient, obs, principal)) catch |err| {
        return self.makeJsonError(503, @errorName(err), is_head, "");
    };
    return handlers_ops.encodeCompletion(self, comp, null, is_head, domain, uclient);
}

pub fn handlePutRole(self: *Gateway, name: []const u8, query: []const u8, body: []const u8, principal: sec.Principal, obs: sdk.trace.Context) !HttpResponse {
    if (query.len != 0) return self.makeJsonError(400, "unexpected_query_param", false, "");
    if (body.len == 0) return self.makeJsonError(400, "missing_body", false, "");
    var parse_arena = std.heap.ArenaAllocator.init(self.allocator);
    defer parse_arena.deinit();
    const parsed_val = json_out.parseStrictValueBorrowed(parse_arena.allocator(), body) catch |err| {
        return handlers_ops.jsonParseErrorResponse(self, err);
    };
    if (parsed_val != .object) return self.makeJsonError(400, "invalid_json", false, "");
    const o = parsed_val.object;
    json_out.checkAllowedKeys(o, &.{ "description", "cluster_perms", "kinds" }) catch return self.makeJsonError(400, "unknown_field", false, "");

    var desc: []const u8 = "";
    if (o.get("description")) |dv| {
        if (dv != .null) {
            if (dv != .string) return self.makeJsonError(400, "invalid_description", false, "");
            desc = dv.string;
        }
    }
    const cperms: u32 = if (o.get("cluster_perms")) |cv| (if (cv == .null) 0 else parseClusterPermsJson(cv) catch return self.makeJsonError(400, "invalid_cluster_perms", false, "")) else 0;
    const krules: []wire.iam.KindRule = if (o.get("kinds")) |kv| (if (kv == .null) &.{} else parseKindRulesJson(self.allocator, kv) catch return self.makeJsonError(400, "invalid_kind_rules", false, "")) else &.{};
    defer if (krules.len != 0) self.allocator.free(krules);

    const uclient = principal.upstream_client;
    const domain = self.resolveDomainForClient(uclient) catch return self.makeJsonError(503, "client_not_ready", false, "");
    var req: ?*sdk.Request = sdk.Request.iamPutRole(uclient.environment(), .{
        .domain = domain,
        .name = name,
        .description = desc,
        .cluster_perms = cperms,
        .kind_rules = krules,
    }, uclient.defaultInputLimit()) catch |err| return self.makeJsonError(handlers_ops.clientErrorStatus(err), @errorName(err), false, "");
    defer if (req) |r| r.release();
    const comp = uclient.callSyncCompletion(&req, Gateway.sdkCallOptsFor(uclient, obs, principal)) catch |err| {
        return self.makeJsonError(503, @errorName(err), false, "");
    };
    return handlers_ops.encodeCompletion(self, comp, null, false, domain, uclient);
}

pub fn handleDeleteRole(self: *Gateway, name: []const u8, query: []const u8, principal: sec.Principal, obs: sdk.trace.Context) !HttpResponse {
    if (query.len != 0) return self.makeJsonError(400, "unexpected_query_param", false, "");
    const uclient = principal.upstream_client;
    const domain = self.resolveDomainForClient(uclient) catch return self.makeJsonError(503, "client_not_ready", false, "");
    var req: ?*sdk.Request = sdk.Request.iamDeleteRole(uclient.environment(), .{ .domain = domain, .name = name }, uclient.defaultInputLimit()) catch |err| {
        return self.makeJsonError(handlers_ops.clientErrorStatus(err), @errorName(err), false, "");
    };
    defer if (req) |r| r.release();
    const comp = uclient.callSyncCompletion(&req, Gateway.sdkCallOptsFor(uclient, obs, principal)) catch |err| {
        return self.makeJsonError(503, @errorName(err), false, "");
    };
    return encodeIamDeleteCompletion(self, comp, domain, uclient, "role_not_found");
}

pub fn handleListUsers(self: *Gateway, query: []const u8, is_head: bool, principal: sec.Principal, obs: sdk.trace.Context) !HttpResponse {
    if (query.len != 0) return self.makeJsonError(400, "unexpected_query_param", is_head, "");
    const uclient = principal.upstream_client;
    const domain = self.resolveDomainForClient(uclient) catch return self.makeJsonError(503, "client_not_ready", is_head, "");
    var req: ?*sdk.Request = sdk.Request.iamListUsers(uclient.environment(), .{ .domain = domain }, uclient.defaultInputLimit()) catch |err| {
        return self.makeJsonError(handlers_ops.clientErrorStatus(err), @errorName(err), is_head, "");
    };
    defer if (req) |r| r.release();
    const comp = uclient.callSyncCompletion(&req, Gateway.sdkCallOptsFor(uclient, obs, principal)) catch |err| {
        return self.makeJsonError(503, @errorName(err), is_head, "");
    };
    return handlers_ops.encodeCompletion(self, comp, null, is_head, domain, uclient);
}

pub fn handlePutUser(self: *Gateway, username: []const u8, query: []const u8, body: []const u8, principal: sec.Principal, obs: sdk.trace.Context) !HttpResponse {
    if (query.len != 0) return self.makeJsonError(400, "unexpected_query_param", false, "");
    if (body.len == 0) return self.makeJsonError(400, "missing_body", false, "");
    var scrub = sdk.json_fmt.ScrubbingAllocator.init(self.allocator);
    var parse_arena = std.heap.ArenaAllocator.init(scrub.allocator());
    defer parse_arena.deinit();
    const parsed_val = json_out.parseStrictValueBorrowed(parse_arena.allocator(), body) catch |err| {
        return handlers_ops.jsonParseErrorResponse(self, err);
    };
    if (parsed_val != .object) return self.makeJsonError(400, "invalid_json", false, "");
    const o = parsed_val.object;
    json_out.checkAllowedKeys(o, &.{ "password", "enabled", "roles", "principal_type" }) catch return self.makeJsonError(400, "unknown_field", false, "");

    var password_opt: ?[]const u8 = null;
    if (o.get("password")) |pv| {
        if (pv != .null) {
            if (pv != .string) return self.makeJsonError(400, "invalid_password", false, "");
            password_opt = pv.string;
        }
    }

    var enabled = true;
    if (o.get("enabled")) |ev| {
        if (ev != .bool) return self.makeJsonError(400, "invalid_enabled", false, "");
        enabled = ev.bool;
    }
    var ptype: wire.iam.PrincipalType = .user;
    if (o.get("principal_type")) |ptv| {
        if (ptv != .null) {
            if (ptv != .string) return self.makeJsonError(400, "invalid_principal_type", false, "");
            ptype = wire.iam.PrincipalType.parse(ptv.string) orelse return self.makeJsonError(400, "invalid_principal_type", false, "");
        }
    }
    const roles: [][]const u8 = if (o.get("roles")) |rv| (if (rv == .null) &.{} else parseRolesArrayJson(self.allocator, rv) catch return self.makeJsonError(400, "invalid_roles", false, "")) else &.{};
    defer if (roles.len != 0) self.allocator.free(roles);

    const uclient = principal.upstream_client;
    const domain = self.resolveDomainForClient(uclient) catch return self.makeJsonError(503, "client_not_ready", false, "");
    var req: ?*sdk.Request = sdk.Request.iamPutUser(uclient.environment(), .{
        .domain = domain,
        .username = username,
        .password = password_opt,
        .enabled = enabled,
        .roles = roles,
        .principal_type = ptype,
    }, uclient.defaultInputLimit()) catch |err| return self.makeJsonError(handlers_ops.clientErrorStatus(err), @errorName(err), false, "");
    defer if (req) |r| r.release();
    const comp = uclient.callSyncCompletion(&req, Gateway.sdkCallOptsFor(uclient, obs, principal)) catch |err| {
        return self.makeJsonError(503, @errorName(err), false, "");
    };
    return handlers_ops.encodeCompletion(self, comp, null, false, domain, uclient);
}

pub fn handleDeleteUser(self: *Gateway, username: []const u8, query: []const u8, principal: sec.Principal, obs: sdk.trace.Context) !HttpResponse {
    if (query.len != 0) return self.makeJsonError(400, "unexpected_query_param", false, "");
    const uclient = principal.upstream_client;
    const domain = self.resolveDomainForClient(uclient) catch return self.makeJsonError(503, "client_not_ready", false, "");
    var req: ?*sdk.Request = sdk.Request.iamDeleteUser(uclient.environment(), .{ .domain = domain, .name = username }, uclient.defaultInputLimit()) catch |err| {
        return self.makeJsonError(handlers_ops.clientErrorStatus(err), @errorName(err), false, "");
    };
    defer if (req) |r| r.release();
    const comp = uclient.callSyncCompletion(&req, Gateway.sdkCallOptsFor(uclient, obs, principal)) catch |err| {
        return self.makeJsonError(503, @errorName(err), false, "");
    };
    return encodeIamDeleteCompletion(self, comp, domain, uclient, "user_not_found");
}

pub fn handleListApiKeys(self: *Gateway, query: []const u8, is_head: bool, principal: sec.Principal, obs: sdk.trace.Context) !HttpResponse {
    if (query.len != 0) return self.makeJsonError(400, "unexpected_query_param", is_head, "");
    const uclient = principal.upstream_client;
    const domain = self.resolveDomainForClient(uclient) catch return self.makeJsonError(503, "client_not_ready", is_head, "");
    var req: ?*sdk.Request = sdk.Request.iamListApiKeys(uclient.environment(), .{ .domain = domain }, uclient.defaultInputLimit()) catch |err| {
        return self.makeJsonError(handlers_ops.clientErrorStatus(err), @errorName(err), is_head, "");
    };
    defer if (req) |r| r.release();
    const comp = uclient.callSyncCompletion(&req, Gateway.sdkCallOptsFor(uclient, obs, principal)) catch |err| {
        return self.makeJsonError(503, @errorName(err), is_head, "");
    };
    return handlers_ops.encodeCompletion(self, comp, null, is_head, domain, uclient);
}

pub fn handleCreateApiKey(self: *Gateway, query: []const u8, body: []const u8, principal: sec.Principal, obs: sdk.trace.Context) !HttpResponse {
    if (query.len != 0) return self.makeJsonError(400, "unexpected_query_param", false, "");
    if (body.len == 0) return self.makeJsonError(400, "missing_body", false, "");
    var parse_arena = std.heap.ArenaAllocator.init(self.allocator);
    defer parse_arena.deinit();
    const parsed_val = json_out.parseStrictValueBorrowed(parse_arena.allocator(), body) catch |err| {
        return handlers_ops.jsonParseErrorResponse(self, err);
    };
    if (parsed_val != .object) return self.makeJsonError(400, "invalid_json", false, "");
    const o = parsed_val.object;
    json_out.checkAllowedKeys(o, &.{ "name", "cluster_perms", "kinds", "ttl_ms" }) catch return self.makeJsonError(400, "unknown_field", false, "");

    const nv = o.get("name") orelse return self.makeJsonError(400, "missing_name", false, "");
    if (nv != .string or nv.string.len == 0) return self.makeJsonError(400, "invalid_name", false, "");
    const cperms: u32 = if (o.get("cluster_perms")) |cv| (if (cv == .null) 0 else parseClusterPermsJson(cv) catch return self.makeJsonError(400, "invalid_cluster_perms", false, "")) else 0;
    const krules: []wire.iam.KindRule = if (o.get("kinds")) |kv| (if (kv == .null) &.{} else parseKindRulesJson(self.allocator, kv) catch return self.makeJsonError(400, "invalid_kind_rules", false, "")) else &.{};
    defer if (krules.len != 0) self.allocator.free(krules);
    const ttl_ms: u64 = if (o.get("ttl_ms")) |tv| (if (tv == .null) 0 else json_out.jsonToUnsigned(u64, tv) catch return self.makeJsonError(400, "invalid_ttl_ms", false, "")) else 0;

    const uclient = principal.upstream_client;
    const domain = self.resolveDomainForClient(uclient) catch return self.makeJsonError(503, "client_not_ready", false, "");
    var req: ?*sdk.Request = sdk.Request.iamCreateApiKey(uclient.environment(), .{
        .domain = domain,
        .name = nv.string,
        .cluster_perms = cperms,
        .kind_rules = krules,
        .ttl_ms = ttl_ms,
    }, uclient.defaultInputLimit()) catch |err| return self.makeJsonError(handlers_ops.clientErrorStatus(err), @errorName(err), false, "");
    defer if (req) |r| r.release();
    const comp = uclient.callSyncCompletion(&req, Gateway.sdkCallOptsFor(uclient, obs, principal)) catch |err| {
        return self.makeJsonError(503, @errorName(err), false, "");
    };
    switch (comp) {
        .transport => return handlers_ops.encodeCompletion(self, comp, null, false, domain, uclient),
        .result => |res| {
            if (res.value() == .iam_api_key_created) {
                defer res.release();
                return .{
                    .status = 201,
                    .body = try handlers_ops.encodeSensitiveApiKeyCreated(self.allocator, res.value().iam_api_key_created),
                    .sensitive_body = true,
                    .compressible = false,
                };
            }
            return handlers_ops.encodeCompletion(self, .{ .result = res }, null, false, domain, uclient);
        },
    }
}

pub fn handleRevokeApiKey(self: *Gateway, id: []const u8, query: []const u8, principal: sec.Principal, obs: sdk.trace.Context) !HttpResponse {
    if (query.len != 0) return self.makeJsonError(400, "unexpected_query_param", false, "");
    const uclient = principal.upstream_client;
    const domain = self.resolveDomainForClient(uclient) catch return self.makeJsonError(503, "client_not_ready", false, "");
    var req: ?*sdk.Request = sdk.Request.iamRevokeApiKey(uclient.environment(), .{ .domain = domain, .name = id }, uclient.defaultInputLimit()) catch |err| {
        return self.makeJsonError(handlers_ops.clientErrorStatus(err), @errorName(err), false, "");
    };
    defer if (req) |r| r.release();
    const comp = uclient.callSyncCompletion(&req, Gateway.sdkCallOptsFor(uclient, obs, principal)) catch |err| {
        return self.makeJsonError(503, @errorName(err), false, "");
    };
    return encodeIamDeleteCompletion(self, comp, domain, uclient, "api_key_not_found");
}

fn encodeIamDeleteCompletion(
    self: *Gateway,
    comp: sdk.Completion,
    domain: [16]u8,
    uclient: *sdk.Client,
    not_found_code: []const u8,
) !HttpResponse {
    switch (comp) {
        .transport => return handlers_ops.encodeCompletion(self, comp, null, false, domain, uclient),
        .result => |res| {
            if (res.value() == .iam_deleted) {
                defer res.release();
                const dr = res.value().iam_deleted;
                if (!dr.deleted) return self.makeJsonError(404, not_found_code, false, "");
                var out: std.Io.Writer.Allocating = .init(self.allocator);
                errdefer out.deinit();
                try json_out.writeIamDeleteResult(&out.writer, dr);
                return .{ .status = 200, .body = try out.toOwnedSlice() };
            }
            return handlers_ops.encodeCompletion(self, .{ .result = res }, null, false, domain, uclient);
        },
    }
}

test "ZS-330 SessionSigner issues, verifies, rejects tampering/expiry, and derives constant-time CSRF tokens" {
    const a = std.testing.allocator;
    const io = std.testing.io;

    var signer = try SessionSigner.init(io);
    defer signer.deinit();

    const issued = try signer.issue(a, io, "user:alice", 1000, 3600);
    defer a.free(issued.value);

    // 1. Valid cookie verifies and matches paired CSRF token.
    const hdr = try std.fmt.allocPrint(a, "other=1; {s}={s}; theme=dark", .{ cookie_name, issued.value });
    defer a.free(hdr);
    const verified = signer.verifyCookieHeader(hdr, 2000).?;
    try std.testing.expectEqualStrings("user:alice", verified.act_as.slice());
    try std.testing.expectEqualSlices(u8, &issued.csrf_token, &verified.csrf_token);
    try std.testing.expect(verifyCsrfHeader(&issued.csrf_token, verified.csrf_token));
    try std.testing.expect(!verifyCsrfHeader("00000000000000000000000000000000", verified.csrf_token));
    try std.testing.expect(!verifyCsrfHeader(null, verified.csrf_token));

    // 2. Expired cookie is rejected.
    try std.testing.expect(signer.verifyCookieValue(issued.value, 4600) == null);

    // 3. Tampered payload or MAC is rejected.
    const tampered = try a.dupe(u8, issued.value);
    defer a.free(tampered);
    tampered[0] = if (tampered[0] == '4') '5' else '4';
    try std.testing.expect(signer.verifyCookieValue(tampered, 2000) == null);

    // 4. Different signer secret rejects cookie.
    var other_signer = try SessionSigner.init(io);
    defer other_signer.deinit();
    try std.testing.expect(other_signer.verifyCookieValue(issued.value, 2000) == null);
}

test "ZS-360 SessionSigner shared secret verifies cookies and CSRF identically across gateway replicas" {
    const a = std.testing.allocator;
    const io = std.testing.io;

    // Reject weak secrets (< 32 bytes).
    try std.testing.expectError(error.InvalidSessionSecret, SessionSigner.deriveSecretFromSlice(""));
    try std.testing.expectError(error.InvalidSessionSecret, SessionSigner.deriveSecretFromSlice("too-short-secret"));

    // Accept 64-hex (exact 32 bytes), raw 32 bytes, and >=32-byte passphrases/base64.
    const hex_key = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const key_a = try SessionSigner.deriveSecretFromSlice(hex_key);
    const key_b = try SessionSigner.deriveSecretFromSlice(hex_key);
    try std.testing.expectEqualSlices(u8, &key_a, &key_b);
    try std.testing.expectEqual(@as(u8, 0x01), key_a[0]);
    try std.testing.expectEqual(@as(u8, 0xef), key_a[31]);

    const raw32 = "0123456789abcdef0123456789abcdef";
    const key_raw = try SessionSigner.deriveSecretFromSlice(raw32);
    try std.testing.expectEqualSlices(u8, raw32, &key_raw);

    const b64_like = "YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXowMTIzNDU2";
    const key_b64_1 = try SessionSigner.deriveSecretFromSlice(b64_like);
    const key_b64_2 = try SessionSigner.deriveSecretFromSlice(b64_like);
    try std.testing.expectEqualSlices(u8, &key_b64_1, &key_b64_2);

    // Two independent gateway replicas sharing the same secret verify each other's cookies & CSRF tokens.
    var replica_a = SessionSigner.initFromSecret(key_a);
    defer replica_a.deinit();
    var replica_b = SessionSigner.initFromSecret(key_b);
    defer replica_b.deinit();

    const issued = try replica_a.issue(a, io, "user:admin", 5000, 3600);
    defer a.free(issued.value);

    const verified_b = replica_b.verifyCookieValue(issued.value, 5100) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("user:admin", verified_b.act_as.slice());
    try std.testing.expectEqualSlices(u8, &issued.csrf_token, &verified_b.csrf_token);
    try std.testing.expect(verifyCsrfHeader(&issued.csrf_token, verified_b.csrf_token));

    // A replica with a different key still rejects the cookie.
    var replica_c = SessionSigner.initFromSecret(key_raw);
    defer replica_c.deinit();
    try std.testing.expect(replica_c.verifyCookieValue(issued.value, 5100) == null);
}

test "ZS-391 SessionSigner.issue, Set-Cookie, login and me CSRF bodies never leak unzeroed secret copies on free" {
    const a = std.testing.allocator;
    const io = std.testing.io;

    const AuditAlloc = struct {
        child: A,
        leaked_secret: bool = false,
        needle1: []const u8 = "",
        needle2: []const u8 = "",

        fn alloc(ctx: *anyopaque, len: usize, alignment: std.mem.Alignment, ret_addr: usize) ?[*]u8 {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            return self.child.rawAlloc(len, alignment, ret_addr);
        }
        fn resize(ctx: *anyopaque, mem: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) bool {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            return self.child.rawResize(mem, alignment, new_len, ret_addr);
        }
        fn remap(ctx: *anyopaque, mem: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) ?[*]u8 {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            return self.child.rawRemap(mem, alignment, new_len, ret_addr);
        }
        fn free(ctx: *anyopaque, mem: []u8, alignment: std.mem.Alignment, ret_addr: usize) void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            if (self.needle1.len != 0 and std.mem.indexOf(u8, mem, self.needle1) != null) self.leaked_secret = true;
            if (self.needle2.len != 0 and std.mem.indexOf(u8, mem, self.needle2) != null) self.leaked_secret = true;
            self.child.rawFree(mem, alignment, ret_addr);
        }
        fn allocator(self: *@This()) A {
            return .{ .ptr = self, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
        }
    };

    var signer = SessionSigner.initFromSecret(@splat(0x42));
    defer signer.deinit();

    var audit = AuditAlloc{ .child = a };
    const aa = audit.allocator();

    // Use a long principal (> 24B) so an `allocPrint` growth/shrink bug would reliably trigger.
    var issued = try signer.issue(aa, io, "user:very-long-admin-principal-name-0123456789", 5000, 3600);
    const cookie_copy = try a.dupe(u8, issued.value);
    defer a.free(cookie_copy);
    const csrf_copy = issued.csrf_token;
    audit.needle1 = cookie_copy;
    audit.needle2 = &csrf_copy;

    const set_cookie = try formatSensitiveSetCookie(aa, issued.value, 3600, "; Secure");
    const pi = wire.iam.PrincipalInfo{
        .principal = "user:very-long-admin-principal-name-0123456789",
        .principal_type = .user,
        .roles = &.{"admin"},
        .cluster_perms = wire.iam.ClusterPerms.all_cluster,
        .kind_rules = &.{.{ .pattern = "*", .actions = wire.iam.KindActions.all }},
        .expires_at_ms = 0,
    };
    const login_body = try encodeSensitiveLoginBody(aa, &issued.csrf_token, pi);
    const me_body = try encodeSensitiveMeWithCsrfBody(aa, pi, &issued.csrf_token);

    try std.testing.expect(std.mem.indexOf(u8, set_cookie, cookie_copy) != null);
    try std.testing.expect(std.mem.indexOf(u8, login_body, &csrf_copy) != null);
    try std.testing.expect(std.mem.indexOf(u8, me_body, &csrf_copy) != null);
    // Zero intermediate copies leaked during construction!
    try std.testing.expect(!audit.leaked_secret);

    // Properly scrubbed frees also pass the audit allocator cleanly.
    std.crypto.secureZero(u8, set_cookie);
    aa.free(set_cookie);
    std.crypto.secureZero(u8, login_body);
    aa.free(login_body);
    std.crypto.secureZero(u8, me_body);
    aa.free(me_body);
    std.crypto.secureZero(u8, issued.value);
    aa.free(issued.value);
    try std.testing.expect(!audit.leaked_secret);
}
