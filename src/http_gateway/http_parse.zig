//! HTTP/1.1 header parser, query parsers, percent-decoder, and response container
//! for `burnish-http` (`ZS-315`).
//!
//! Strictly depends ONLY on `std`, `burnish_client`, and local `http_gateway` modules.
const std = @import("std");
const A = std.mem.Allocator;
const sdk = @import("sdk_client.zig").sdk;
const wire = sdk.protocol;
const json_out = @import("json_out.zig");
const compress = @import("compress.zig");

pub const max_header_bytes: usize = 8 * 1024;

pub fn isAsciiToken(bytes: []const u8) bool {
    if (bytes.len == 0) return false;
    for (bytes) |ch| {
        if (ch <= 0x20 or ch >= 0x7f) return false;
    }
    return true;
}

pub fn hasControlChars(bytes: []const u8) bool {
    for (bytes) |ch| {
        if ((ch < 0x20 and ch != '\t') or ch == 0x7f) return true;
    }
    return false;
}

pub fn isImpersonationHeader(name: []const u8) bool {
    return std.ascii.eqlIgnoreCase(name, "x-impersonate") or
        std.ascii.eqlIgnoreCase(name, "x-principal") or
        std.ascii.eqlIgnoreCase(name, "x-client-id") or
        std.ascii.eqlIgnoreCase(name, "x-client-identity") or
        std.ascii.eqlIgnoreCase(name, "x-user-id") or
        std.ascii.eqlIgnoreCase(name, "x-forwarded-user") or
        std.ascii.eqlIgnoreCase(name, "x-remote-user") or
        std.ascii.eqlIgnoreCase(name, "x-auth-user");
}

pub const ParsedHeaders = struct {
    method: []const u8,
    path: []const u8,
    query: []const u8,
    is_http11: bool,
    conn_close: bool = false,
    conn_keep_alive: bool = false,
    content_length: usize = 0,
    content_type: ?[]const u8 = null,
    expect_continue: bool = false,
    idempotency_key: ?[]const u8 = null,
    existence: ?[]const u8 = null,
    if_match: ?[]const u8 = null,
    if_none_match: ?[]const u8 = null,
    revision: ?[]const u8 = null,
    incarnation: ?[]const u8 = null,
    schema_constraint: ?[]const u8 = null,
    authorization: ?[]const u8 = null,
    cookie: ?[]const u8 = null,
    csrf_token: ?[]const u8 = null,
    accept_weights: compress.AcceptWeights = .{},
    origin: ?[]const u8 = null,
    ac_request_method: ?[]const u8 = null,
    request_id: ?[]const u8 = null,
    traceparent: ?[]const u8 = null,
    header_end: usize,

    pub fn wantsKeepAlive(self: ParsedHeaders) bool {
        if (self.conn_close) return false;
        if (self.is_http11) return true;
        return self.conn_keep_alive;
    }
};

pub const HeaderError = error{
    Incomplete,
    BadRequest,
    HeadersTooLarge,
    PayloadTooLarge,
    ExpectationFailed,
    HttpVersionNotSupported,
    NotImplemented,
    ImpersonationForbidden,
};

pub fn parseHeaders(buf: []const u8, max_body_bytes: usize) HeaderError!ParsedHeaders {
    const sep = std.mem.indexOf(u8, buf, "\r\n\r\n") orelse {
        if (buf.len >= max_header_bytes) return error.HeadersTooLarge;
        return error.Incomplete;
    };
    const head = buf[0..sep];
    const line_end = std.mem.indexOf(u8, head, "\r\n") orelse head.len;
    const req_line = head[0..line_end];
    if (hasControlChars(req_line)) return error.BadRequest;

    var parts = std.mem.splitScalar(u8, req_line, ' ');
    const method = parts.next() orelse return error.BadRequest;
    const target = parts.next() orelse return error.BadRequest;
    const version = parts.next() orelse return error.BadRequest;
    if (parts.next() != null) return error.BadRequest;
    if (!isAsciiToken(method) or target.len == 0) return error.BadRequest;

    const is_http11 = std.mem.eql(u8, version, "HTTP/1.1");
    if (!is_http11 and !std.mem.eql(u8, version, "HTTP/1.0")) return error.HttpVersionNotSupported;

    for (target) |ch| {
        if (ch <= 0x20 or ch >= 0x7f) return error.BadRequest;
    }
    const qpos = std.mem.indexOfScalar(u8, target, '?') orelse target.len;
    const path = target[0..qpos];
    const query = if (qpos < target.len) target[qpos + 1 ..] else "";
    if (path.len == 0 or path[0] != '/') return error.BadRequest;

    var out = ParsedHeaders{
        .method = method,
        .path = path,
        .query = query,
        .is_http11 = is_http11,
        .header_end = sep + 4,
    };
    var saw_host = false;
    var saw_cl = false;
    var saw_traceparent = false;

    if (line_end < head.len) {
        var rest = head[line_end + 2 ..];
        while (rest.len > 0) {
            const next_crlf = std.mem.indexOf(u8, rest, "\r\n") orelse rest.len;
            const line = rest[0..next_crlf];
            rest = if (next_crlf + 2 <= rest.len) rest[next_crlf + 2 ..] else &.{};
            if (hasControlChars(line)) return error.BadRequest;
            const colon = std.mem.indexOfScalar(u8, line, ':') orelse return error.BadRequest;
            const name = line[0..colon];
            const val = std.mem.trim(u8, line[colon + 1 ..], " \t");
            if (!isAsciiToken(name)) return error.BadRequest;

            if (isImpersonationHeader(name)) return error.ImpersonationForbidden;

            if (std.ascii.eqlIgnoreCase(name, "host")) {
                if (saw_host or val.len == 0) return error.BadRequest;
                saw_host = true;
            } else if (std.ascii.eqlIgnoreCase(name, "transfer-encoding")) {
                return error.NotImplemented;
            } else if (std.ascii.eqlIgnoreCase(name, "content-length")) {
                if (saw_cl) return error.BadRequest;
                saw_cl = true;
                const cl = json_out.parseStrictDecimal(usize, val) catch return error.BadRequest;
                if (cl > max_body_bytes) return error.PayloadTooLarge;
                out.content_length = cl;
            } else if (std.ascii.eqlIgnoreCase(name, "content-type")) {
                if (out.content_type != null) return error.BadRequest;
                out.content_type = val;
            } else if (std.ascii.eqlIgnoreCase(name, "connection")) {
                var cit = std.mem.splitScalar(u8, val, ',');
                while (cit.next()) |tok_raw| {
                    const tok = std.mem.trim(u8, tok_raw, " \t");
                    if (std.ascii.eqlIgnoreCase(tok, "close")) {
                        out.conn_close = true;
                    } else if (std.ascii.eqlIgnoreCase(tok, "keep-alive")) {
                        out.conn_keep_alive = true;
                    }
                }
            } else if (std.ascii.eqlIgnoreCase(name, "expect")) {
                if (std.ascii.eqlIgnoreCase(val, "100-continue")) {
                    if (is_http11) out.expect_continue = true;
                } else {
                    return error.ExpectationFailed;
                }
            } else if (std.ascii.eqlIgnoreCase(name, "authorization")) {
                if (out.authorization != null) return error.BadRequest;
                out.authorization = val;
            } else if (std.ascii.eqlIgnoreCase(name, "cookie")) {
                const cur_count = countNamedCookie(val, "burnish_session");
                if (cur_count > 1) return error.BadRequest;
                if (out.cookie) |prev| {
                    const prev_count = countNamedCookie(prev, "burnish_session");
                    if (prev_count > 0 and cur_count > 0) return error.BadRequest;
                    if (cur_count > 0) out.cookie = val;
                } else {
                    out.cookie = val;
                }
            } else if (std.ascii.eqlIgnoreCase(name, "x-csrf-token")) {
                if (out.csrf_token != null) return error.BadRequest;
                out.csrf_token = val;
            } else if (std.ascii.eqlIgnoreCase(name, "accept-encoding")) {
                out.accept_weights.addHeader(val);
            } else if (std.ascii.eqlIgnoreCase(name, "origin")) {
                if (out.origin != null) return error.BadRequest;
                out.origin = val;
            } else if (std.ascii.eqlIgnoreCase(name, "access-control-request-method")) {
                if (out.ac_request_method != null) return error.BadRequest;
                out.ac_request_method = val;
            } else if (std.ascii.eqlIgnoreCase(name, "x-request-id")) {
                if (out.request_id != null) return error.BadRequest;
                out.request_id = val;
            } else if (std.ascii.eqlIgnoreCase(name, "traceparent")) {
                // W3C Trace Context §3.2: multiple `traceparent` headers MUST be treated as
                // invalid and replaced with a fresh trace rather than failing the request.
                if (saw_traceparent) {
                    out.traceparent = "";
                } else {
                    saw_traceparent = true;
                    out.traceparent = val;
                }
            } else if (std.ascii.eqlIgnoreCase(name, "idempotency-key") or std.ascii.eqlIgnoreCase(name, "x-request-key")) {
                if (val.len == 0 or val.len > 256 or !isAsciiToken(val)) return error.BadRequest;
                if (out.idempotency_key) |prev| {
                    if (!std.mem.eql(u8, prev, val)) return error.BadRequest;
                } else {
                    out.idempotency_key = val;
                }
            } else if (std.ascii.eqlIgnoreCase(name, "x-existence")) {
                if (out.existence != null) return error.BadRequest;
                out.existence = val;
            } else if (std.ascii.eqlIgnoreCase(name, "if-match")) {
                if (out.if_match != null) return error.BadRequest;
                out.if_match = val;
            } else if (std.ascii.eqlIgnoreCase(name, "if-none-match")) {
                if (out.if_none_match != null) return error.BadRequest;
                out.if_none_match = val;
            } else if (std.ascii.eqlIgnoreCase(name, "x-revision")) {
                if (out.revision != null) return error.BadRequest;
                out.revision = val;
            } else if (std.ascii.eqlIgnoreCase(name, "x-incarnation")) {
                if (out.incarnation != null) return error.BadRequest;
                out.incarnation = val;
            } else if (std.ascii.eqlIgnoreCase(name, "x-schema-constraint")) {
                if (out.schema_constraint != null) return error.BadRequest;
                out.schema_constraint = val;
            }
        }
    }
    if (is_http11 and !saw_host) return error.BadRequest;
    return out;
}

pub const HostPort = @import("sdk_client.zig").sdk.HostPort;

/// Strict `host:port` / `[ipv6]:port` parser for gateway bind, upstream endpoint,
/// and cluster metrics addresses. Delegates to canonical `sdk.parseHostPort`.
pub const parseHostPort = @import("sdk_client.zig").sdk.parseHostPort;

pub fn percentDecode(a: A, raw: []const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(a);
    try out.ensureTotalCapacity(a, raw.len);
    var i: usize = 0;
    while (i < raw.len) {
        if (raw[i] == '%') {
            if (i + 2 >= raw.len) return error.InvalidEncoding;
            const pair = try json_out.decodeHexFixed(1, raw[i + 1 .. i + 3]);
            if (pair[0] == 0) return error.InvalidEncoding;
            try out.append(a, pair[0]);
            i += 3;
        } else {
            if (raw[i] == 0) return error.InvalidEncoding;
            try out.append(a, raw[i]);
            i += 1;
        }
    }
    return out.toOwnedSlice(a);
}

pub const IngestGetQuery = struct {
    from: u64 = 0,
    wait_for_terminal: ?u64 = null,
};

pub fn parseIngestGetQuery(query: []const u8) !IngestGetQuery {
    var out = IngestGetQuery{};
    if (query.len == 0) return out;
    var saw_from = false;
    var saw_wait = false;
    var it = std.mem.splitScalar(u8, query, '&');
    while (it.next()) |pair| {
        const eq = std.mem.indexOfScalar(u8, pair, '=') orelse return error.InvalidQueryParam;
        const k = pair[0..eq];
        const v = pair[eq + 1 ..];
        if (std.mem.eql(u8, k, "from")) {
            if (saw_from) return error.InvalidQueryParam;
            saw_from = true;
            out.from = json_out.parseStrictDecimal(u64, v) catch return error.InvalidQueryParam;
        } else if (std.mem.eql(u8, k, "wait_for_terminal")) {
            if (saw_wait) return error.InvalidQueryParam;
            saw_wait = true;
            out.wait_for_terminal = json_out.parseStrictDecimal(u64, v) catch return error.InvalidQueryParam;
        } else {
            return error.InvalidQueryParam;
        }
    }
    return out;
}

pub const EntityGetQuery = struct {
    mode: wire.types.Mode,
    source: ?wire.types.SourceFilter,
};

pub fn parseEntityGetQuery(aa: A, query: []const u8, default_domain: ?[16]u8) !EntityGetQuery {
    var mode_kind: enum { nrt, fresh, at_least } = .nrt;
    var saw_mode = false;
    var version_opt: ?u64 = null;
    var domain_opt: ?[16]u8 = null;
    var saw_source = false;
    var saw_includes = false;
    var saw_excludes = false;
    var saw_refs = false;
    var filter = wire.types.SourceFilter{};
    var use_filter = false;

    if (query.len != 0) {
        var it = std.mem.splitScalar(u8, query, '&');
        while (it.next()) |pair| {
            const eq = std.mem.indexOfScalar(u8, pair, '=') orelse return error.InvalidQueryParam;
            const k = pair[0..eq];
            const raw_v = pair[eq + 1 ..];
            if (std.mem.eql(u8, k, "source_includes")) {
                if (saw_includes or raw_v.len == 0) return error.InvalidQueryParam;
                saw_includes = true;
                use_filter = true;
                var list: std.ArrayList([]const u8) = .empty;
                var sit = std.mem.splitScalar(u8, raw_v, ',');
                while (sit.next()) |raw_item| {
                    const dec = percentDecode(aa, raw_item) catch return error.InvalidQueryParam;
                    if (dec.len == 0) return error.InvalidQueryParam;
                    try list.append(aa, dec);
                }
                filter.includes = list.items;
                continue;
            } else if (std.mem.eql(u8, k, "source_excludes")) {
                if (saw_excludes or raw_v.len == 0) return error.InvalidQueryParam;
                saw_excludes = true;
                use_filter = true;
                var list: std.ArrayList([]const u8) = .empty;
                var sit = std.mem.splitScalar(u8, raw_v, ',');
                while (sit.next()) |raw_item| {
                    const dec = percentDecode(aa, raw_item) catch return error.InvalidQueryParam;
                    if (dec.len == 0) return error.InvalidQueryParam;
                    try list.append(aa, dec);
                }
                filter.excludes = list.items;
                continue;
            }
            const v = percentDecode(aa, raw_v) catch return error.InvalidQueryParam;
            if (std.mem.eql(u8, k, "mode")) {
                if (saw_mode) return error.InvalidQueryParam;
                saw_mode = true;
                if (std.mem.eql(u8, v, "nrt")) {
                    mode_kind = .nrt;
                } else if (std.mem.eql(u8, v, "fresh")) {
                    mode_kind = .fresh;
                } else if (std.mem.eql(u8, v, "at_least")) {
                    mode_kind = .at_least;
                } else return error.InvalidQueryParam;
            } else if (std.mem.eql(u8, k, "version")) {
                if (version_opt != null) return error.InvalidQueryParam;
                version_opt = json_out.parseStrictDecimal(u64, v) catch return error.InvalidQueryParam;
            } else if (std.mem.eql(u8, k, "domain")) {
                if (domain_opt != null) return error.InvalidQueryParam;
                domain_opt = json_out.decodeHexFixed(16, v) catch return error.InvalidQueryParam;
            } else if (std.mem.eql(u8, k, "source") or std.mem.eql(u8, k, "_source")) {
                if (saw_source) return error.InvalidQueryParam;
                saw_source = true;
                use_filter = true;
                if (std.mem.eql(u8, v, "true")) {
                    filter.enabled = true;
                } else if (std.mem.eql(u8, v, "false")) {
                    filter.enabled = false;
                } else return error.InvalidQueryParam;
            } else if (std.mem.eql(u8, k, "include_references")) {
                if (saw_refs) return error.InvalidQueryParam;
                saw_refs = true;
                use_filter = true;
                if (std.mem.eql(u8, v, "true")) {
                    filter.include_references = true;
                } else if (std.mem.eql(u8, v, "false")) {
                    filter.include_references = false;
                } else return error.InvalidQueryParam;
            } else {
                return error.InvalidQueryParam;
            }
        }
    }

    const eff_mode: wire.types.Mode = switch (mode_kind) {
        .nrt => blk: {
            if (version_opt != null or domain_opt != null) return error.InvalidQueryParam;
            break :blk .nrt;
        },
        .fresh => blk: {
            if (version_opt != null or domain_opt != null) return error.InvalidQueryParam;
            break :blk .fresh;
        },
        .at_least => blk: {
            const seq = version_opt orelse return error.InvalidQueryParam;
            const dom = domain_opt orelse (default_domain orelse return error.ClientNotReady);
            break :blk .{ .at_least = .{ .domain = dom, .sequence = seq } };
        },
    };
    if (use_filter) {
        filter.validate() catch return error.InvalidQueryParam;
    }
    return .{ .mode = eff_mode, .source = if (use_filter) filter else null };
}

pub const HttpResponse = struct {
    status: u16,
    content_type: []const u8 = "application/json; charset=utf-8",
    extra_headers: []const u8 = "",
    extra_headers_owned: ?[]u8 = null,
    body: []const u8,
    body_owned: bool = true,
    sensitive_body: bool = false,
    is_head: bool = false,
    compressible: bool = true,

    pub fn deinit(self: HttpResponse, a: A) void {
        if (self.extra_headers_owned) |eh| {
            std.crypto.secureZero(u8, eh);
            a.free(eh);
        }
        if (self.body_owned) {
            if (self.sensitive_body) std.crypto.secureZero(u8, @constCast(self.body));
            a.free(self.body);
        }
    }
};

pub const ClusterMetricsParseError = error{
    InvalidResponse,
    UpstreamError,
    Truncated,
};

pub fn parseClusterMetricsResponse(raw: []const u8) ClusterMetricsParseError![]const u8 {
    const sep = std.mem.indexOf(u8, raw, "\r\n\r\n") orelse return error.InvalidResponse;
    const head = raw[0..sep];
    const body_slice = raw[sep + 4 ..];
    const first_line_end = std.mem.indexOf(u8, head, "\r\n") orelse head.len;
    const status_line = head[0..first_line_end];
    if (hasControlChars(status_line)) return error.InvalidResponse;
    const status_ok = std.mem.startsWith(u8, status_line, "HTTP/1.1 200 ") or
        std.mem.eql(u8, status_line, "HTTP/1.1 200") or
        std.mem.startsWith(u8, status_line, "HTTP/1.0 200 ") or
        std.mem.eql(u8, status_line, "HTTP/1.0 200");
    if (!status_ok) return error.UpstreamError;

    var saw_cl = false;
    var rest = if (first_line_end + 2 <= head.len) head[first_line_end + 2 ..] else &.{};
    while (rest.len > 0) {
        const nl = std.mem.indexOf(u8, rest, "\r\n") orelse rest.len;
        const line = rest[0..nl];
        rest = if (nl + 2 <= rest.len) rest[nl + 2 ..] else &.{};
        if (hasControlChars(line)) return error.InvalidResponse;
        const colon = std.mem.indexOfScalar(u8, line, ':') orelse return error.InvalidResponse;
        const hname = line[0..colon];
        if (!isAsciiToken(hname)) return error.InvalidResponse;
        if (std.ascii.eqlIgnoreCase(hname, "transfer-encoding")) return error.InvalidResponse;
        if (std.ascii.eqlIgnoreCase(hname, "content-length")) {
            if (saw_cl) return error.InvalidResponse;
            saw_cl = true;
            const cl_str = std.mem.trim(u8, line[colon + 1 ..], " \t");
            const cl = json_out.parseStrictDecimal(usize, cl_str) catch return error.InvalidResponse;
            if (body_slice.len != cl) return error.Truncated;
        }
    }
    return body_slice;
}

/// Counts exact `;`-delimited cookie entries whose trimmed name equals `target_name`.
/// Prevents substring false-positives (e.g. `not_burnish_session=...` or cookie values
/// containing `burnish_session=`) and detects duplicate cookie smuggling (`ZS-376`).
pub fn countNamedCookie(cookie_header: []const u8, target_name: []const u8) usize {
    var count: usize = 0;
    var it = std.mem.splitScalar(u8, cookie_header, ';');
    while (it.next()) |part| {
        const trimmed = std.mem.trim(u8, part, " \t");
        const eq = std.mem.indexOfScalar(u8, trimmed, '=') orelse continue;
        const k = std.mem.trimEnd(u8, trimmed[0..eq], " \t");
        if (std.mem.eql(u8, k, target_name)) count += 1;
    }
    return count;
}

test "ZS-376 strict cookie scanner ignores substring lookalikes and rejects duplicates" {
    try std.testing.expectEqual(@as(usize, 0), countNamedCookie("not_burnish_session=1; x=burnish_session=2", "burnish_session"));
    try std.testing.expectEqual(@as(usize, 1), countNamedCookie("foo=1; burnish_session=tok1; bar=2", "burnish_session"));
    try std.testing.expectEqual(@as(usize, 2), countNamedCookie("burnish_session=a; burnish_session=b", "burnish_session"));

    // Multiple Cookie headers: substring lookalike alongside real `burnish_session` must NOT 400.
    const ph_ok = try parseHeaders(
        "GET /v1/auth/me HTTP/1.1\r\nHost: localhost\r\nCookie: not_burnish_session=1\r\nCookie: burnish_session=real\r\nCookie: note=burnish_session=ignored\r\n\r\n",
        1024,
    );
    try std.testing.expectEqualStrings("burnish_session=real", ph_ok.cookie.?);

    // Duplicate `burnish_session` in a single header or across headers MUST fail with BadRequest.
    try std.testing.expectError(
        error.BadRequest,
        parseHeaders("GET /v1/auth/me HTTP/1.1\r\nHost: localhost\r\nCookie: burnish_session=a; burnish_session=b\r\n\r\n", 1024),
    );
    try std.testing.expectError(
        error.BadRequest,
        parseHeaders("GET /v1/auth/me HTTP/1.1\r\nHost: localhost\r\nCookie: burnish_session=a\r\nCookie: burnish_session=b\r\n\r\n", 1024),
    );
}
