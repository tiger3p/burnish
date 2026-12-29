//! End-to-End Verification Suite for `[GA-HTTP-1]` (`ZS-293`):
//! 1. HTTP/1.1 & OpenSSL 3 HTTPS Keep-Alive connection reuse, pipelined carry-over,
//!    worker non-starvation (`--workers 2` serving `6` concurrent persistent TLS
//!    connections), `max_requests_per_conn` boundary, and silent idle-timeout closure.
//! 2. `Accept-Encoding` negotiation (`zstd`, `gzip`, `identity`, `406 Not Acceptable`),
//!    lossless response decompression, and `Vary` headers.
//! 3. Configurable CORS allowlist (`OPTIONS` `204` preflight without `Content-Length`,
//!    `Vary: Origin`, and `403` unlisted-origin rejection).
//! 4. Multi-tenant client auth & upstream token binding (`auth_tokens`), HMAC cursor
//!    and ingest session isolation, impersonation rejection, striped token-bucket
//!    `429 Too Many Requests` (`Retry-After`), `X-Request-Id` validation/propagation,
//!    and `0o600` structured JSONL `AccessLog` with zero secret leakage.
//! 5. Control-plane management API (`/v1/admin/{schema,layout,membership,owner}`)
//!    exercised live against a 4-node Multi-Raft cluster (`schema` -> `owner` ->
//!    `layout` shard split -> `membership` voter expansion).
const std = @import("std");
const A = std.mem.Allocator;
const flate = std.compress.flate;
const Sha256 = std.crypto.hash.sha2.Sha256;
const envs = @import("../../runtime/environment.zig");
const t = @import("../consensus/types.zig");
const model_schema = @import("wimble_kernel").model.schema;
const source_schema = @import("../source/schema.zig");
const schema_def = @import("schema_def.zig");
const ingress_mod = @import("../gateway/ingress.zig");
const gw_config = @import("../gateway/configuration.zig");
const cluster_node = @import("cluster_node.zig");
const ClusterNode = cluster_node.ClusterNode;
const zstd = @import("../storage/zstd.zig");
const sdk = @import("../../client.zig");
const tls = @import("../../net/tls.zig");

extern "c" fn ZSTD_getFrameContentSize(src: [*]const u8, srcSize: usize) c_ulonglong;

fn sha256Hex(secret: []const u8) [32]u8 {
    var out: [32]u8 = undefined;
    Sha256.hash(secret, &out, .{});
    return out;
}

const ParsedHttpResp = struct {
    status: u16,
    headers: []u8,
    body: []u8,

    fn deinit(self: ParsedHttpResp, a: A) void {
        a.free(self.headers);
        a.free(self.body);
    }

    fn headerValue(self: ParsedHttpResp, name: []const u8) ?[]const u8 {
        var it = std.mem.splitSequence(u8, self.headers, "\r\n");
        _ = it.next();
        while (it.next()) |line| {
            const colon = std.mem.indexOfScalar(u8, line, ':') orelse continue;
            if (std.ascii.eqlIgnoreCase(line[0..colon], name)) {
                return std.mem.trim(u8, line[colon + 1 ..], " \t");
            }
        }
        return null;
    }
};

fn tryConsumeHttpResp(a: A, buf: *std.ArrayList(u8), is_head: bool) !?ParsedHttpResp {
    const sep = std.mem.indexOf(u8, buf.items, "\r\n\r\n") orelse return null;
    const head = buf.items[0..sep];
    const rest = buf.items[sep + 4 ..];

    const line_end = std.mem.indexOf(u8, head, "\r\n") orelse head.len;
    const status_line = head[0..line_end];
    const sp1 = std.mem.indexOfScalar(u8, status_line, ' ') orelse return error.InvalidHttpResponse;
    const after_sp1 = status_line[sp1 + 1 ..];
    const sp2 = std.mem.indexOfScalar(u8, after_sp1, ' ') orelse after_sp1.len;
    const status = try std.fmt.parseInt(u16, after_sp1[0..sp2], 10);

    var body_len: usize = 0;
    if (!is_head and status != 204 and status != 304) {
        var found_cl = false;
        var hit = std.mem.splitSequence(u8, head, "\r\n");
        _ = hit.next();
        while (hit.next()) |line| {
            if (std.ascii.startsWithIgnoreCase(line, "content-length:")) {
                const cl_s = std.mem.trim(u8, line["content-length:".len..], " \t");
                body_len = try std.fmt.parseInt(usize, cl_s, 10);
                found_cl = true;
                break;
            }
        }
        if (!found_cl) return error.MissingContentLength;
    }
    if (rest.len < body_len) return null;

    const headers_owned = try a.dupe(u8, head);
    errdefer a.free(headers_owned);
    const body_owned = try a.dupe(u8, rest[0..body_len]);

    const total_consumed = sep + 4 + body_len;
    const rem = buf.items.len - total_consumed;
    if (rem > 0) {
        std.mem.copyForwards(u8, buf.items[0..rem], buf.items[total_consumed..]);
    }
    buf.items.len = rem;
    return .{
        .status = status,
        .headers = headers_owned,
        .body = body_owned,
    };
}

const PersistentTlsClient = struct {
    a: A,
    io: std.Io,
    stream: std.Io.net.Stream,
    tls_conn: tls.Connection,
    rx_buf: std.ArrayList(u8) = .empty,

    fn connect(a: A, io: std.Io, tls_ctx: tls.Context, addr: std.Io.net.IpAddress) !PersistentTlsClient {
        var stream = try addr.connect(io, .{ .mode = .stream });
        errdefer stream.close(io);
        var tc = try tls.Connection.init(tls_ctx, stream.socket.handle, "localhost");
        errdefer tc.deinit();

        const deadline = std.Io.Clock.awake.now(io).nanoseconds + 5 * std.time.ns_per_s;
        while (true) {
            switch (try tc.handshake()) {
                .ready => break,
                .closed => return error.TlsHandshakeClosed,
                .wait => |w| try pollFd(io, stream.socket.handle, if (w == .read) std.posix.POLL.IN else std.posix.POLL.OUT, deadline),
            }
        }
        return .{ .a = a, .io = io, .stream = stream, .tls_conn = tc };
    }

    fn close(self: *PersistentTlsClient) void {
        self.rx_buf.deinit(self.a);
        self.tls_conn.deinit();
        self.stream.close(self.io);
    }

    fn writeAll(self: *PersistentTlsClient, bytes: []const u8) !void {
        const deadline = std.Io.Clock.awake.now(self.io).nanoseconds + 5 * std.time.ns_per_s;
        var sent: usize = 0;
        while (sent < bytes.len) {
            const rem = bytes[sent..];
            switch (try self.tls_conn.write(rem)) {
                .ready => |n| sent += n,
                .closed => return error.Closed,
                .wait => |w| try pollFd(self.io, self.stream.socket.handle, if (w == .read) std.posix.POLL.IN else std.posix.POLL.OUT, deadline),
            }
        }
    }

    fn readResponse(self: *PersistentTlsClient, is_head: bool) !ParsedHttpResp {
        const deadline = std.Io.Clock.awake.now(self.io).nanoseconds + 10 * std.time.ns_per_s;
        var tmp: [8192]u8 = undefined;
        while (true) {
            if (try tryConsumeHttpResp(self.a, &self.rx_buf, is_head)) |resp| return resp;
            switch (try self.tls_conn.read(&tmp)) {
                .ready => |n| try self.rx_buf.appendSlice(self.a, tmp[0..n]),
                .closed => return error.UnexpectedEof,
                .wait => |w| try pollFd(self.io, self.stream.socket.handle, if (w == .read) std.posix.POLL.IN else std.posix.POLL.OUT, deadline),
            }
        }
    }

    fn request(self: *PersistentTlsClient, method: []const u8, path: []const u8, extra_headers: []const u8, body: []const u8) !ParsedHttpResp {
        var req_w: std.Io.Writer.Allocating = .init(self.a);
        defer req_w.deinit();
        try req_w.writer.print("{s} {s} HTTP/1.1\r\nHost: localhost\r\nContent-Length: {d}\r\n{s}\r\n", .{
            method,
            path,
            body.len,
            extra_headers,
        });
        if (body.len != 0) try req_w.writer.writeAll(body);
        try self.writeAll(req_w.written());
        return self.readResponse(std.mem.eql(u8, method, "HEAD"));
    }
};

const PersistentTcpClient = struct {
    a: A,
    io: std.Io,
    stream: std.Io.net.Stream,
    rx_buf: std.ArrayList(u8) = .empty,
    closed: bool = false,

    fn connect(a: A, io: std.Io, addr: std.Io.net.IpAddress) !PersistentTcpClient {
        const stream = try addr.connect(io, .{ .mode = .stream });
        return .{ .a = a, .io = io, .stream = stream };
    }

    fn close(self: *PersistentTcpClient) void {
        if (self.closed) return;
        self.closed = true;
        self.rx_buf.deinit(self.a);
        self.stream.close(self.io);
    }

    fn writeAll(self: *PersistentTcpClient, raw: []const u8) !void {
        var sent: usize = 0;
        while (sent < raw.len) {
            const n = std.c.write(self.stream.socket.handle, raw[sent..].ptr, raw.len - sent);
            if (n <= 0) return error.WriteFailed;
            sent += @intCast(n);
        }
    }

    fn readResponse(self: *PersistentTcpClient, is_head: bool) !ParsedHttpResp {
        var tmp: [8192]u8 = undefined;
        while (true) {
            if (try tryConsumeHttpResp(self.a, &self.rx_buf, is_head)) |resp| return resp;
            const n = std.c.read(self.stream.socket.handle, &tmp, tmp.len);
            if (n == 0) return error.UnexpectedEof;
            if (n < 0) {
                if (std.posix.errno(n) == .INTR) continue;
                return error.ReadFailed;
            }
            try self.rx_buf.appendSlice(self.a, tmp[0..@intCast(n)]);
        }
    }

    fn request(self: *PersistentTcpClient, method: []const u8, path: []const u8, extra_headers: []const u8, body: []const u8) !ParsedHttpResp {
        var req_w: std.Io.Writer.Allocating = .init(self.a);
        defer req_w.deinit();
        try req_w.writer.print("{s} {s} HTTP/1.1\r\nHost: localhost\r\nContent-Length: {d}\r\n{s}\r\n", .{
            method,
            path,
            body.len,
            extra_headers,
        });
        if (body.len != 0) try req_w.writer.writeAll(body);

        try self.writeAll(req_w.written());
        return self.readResponse(std.mem.eql(u8, method, "HEAD"));
    }
};

fn pollFd(io: std.Io, fd: std.posix.fd_t, events: i16, deadline_ns: i96) !void {
    const now = std.Io.Clock.awake.now(io).nanoseconds;
    if (now >= deadline_ns) return error.Timeout;
    const rem_ms: c_int = @intCast(@min(@divTrunc(deadline_ns - now + std.time.ns_per_ms - 1, std.time.ns_per_ms), 250));
    var pfd = [1]std.posix.pollfd{.{ .fd = fd, .events = events, .revents = 0 }};
    const rc = std.c.poll(&pfd, 1, rem_ms);
    if (rc < 0 and std.posix.errno(rc) != .INTR) return error.PollFailed;
}

fn readReadyAddress(io: std.Io, child_stdout: std.Io.File, expected_prefix: []const u8) !std.Io.net.IpAddress {
    var line_buf: [256]u8 = undefined;
    var rlen: usize = 0;
    while (rlen < line_buf.len) {
        var ch: [1]u8 = undefined;
        const n = try child_stdout.readStreaming(io, &.{&ch});
        if (n == 0) return error.GatewayExitedEarly;
        if (ch[0] == '\n') break;
        line_buf[rlen] = ch[0];
        rlen += 1;
    }
    const line = line_buf[0..rlen];
    if (!std.mem.startsWith(u8, line, expected_prefix)) return error.UnexpectedReadyPrefix;
    const hp = line[expected_prefix.len..];
    const colon = std.mem.lastIndexOfScalar(u8, hp, ':') orelse return error.InvalidReadyLine;
    const port = try std.fmt.parseInt(u16, hp[colon + 1 ..], 10);
    return std.Io.net.IpAddress.parse(hp[0..colon], port);
}

test "ClusterNode GA-HTTP-1 burnish-http Keep-Alive, HTTPS, zstd/gzip, CORS, Auth/RateLimit/AccessLog, and /v1/admin/* E2E" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    const max_u64 = std.math.maxInt(u64);

    const root_env = try envs.Environment.create(a, io, null);
    defer root_env.destroy() catch unreachable;

    var dirs: [4]std.testing.TmpDir = .{
        std.testing.tmpDir(.{}),
        std.testing.tmpDir(.{}),
        std.testing.tmpDir(.{}),
        std.testing.tmpDir(.{}),
    };
    defer for (&dirs) |*d| d.cleanup();

    var art_schema = model_schema.Schema.init(a);
    defer art_schema.deinit();
    _ = try art_schema.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true });
    _ = try art_schema.addField(.{ .name = "views", .type = .u64, .indexed = true, .stored = true, .fast = true });

    var auth_schema = model_schema.Schema.init(a);
    defer auth_schema.deinit();
    _ = try auth_schema.addField(.{ .name = "name", .type = .text, .indexed = true, .stored = true });

    const domain: [16]u8 = @splat(0x93);
    const creds = [_]gw_config.Credential{
        .{
            .client = "data-client",
            .token_sha256 = sha256Hex("data-client-secret"),
            .permissions = .{ .read = true, .write = true, .admin = false },
            .kinds = &.{ "article", "author" },
        },
        .{
            .client = "ops-admin",
            .token_sha256 = sha256Hex("cluster-admin-secret"),
            .permissions = .{ .read = true, .write = true, .admin = true },
        },
    };
    const ingress_plan = ingress_mod.Plan{
        .listen = try std.Io.net.IpAddress.parse("127.0.0.1", 0),
        .certificate = "testdata/client-tls/localhost.pem",
        .private_key = "testdata/client-tls/localhost-key.pem",
        .certificate_bytes = 64 * 1024,
        .connections = 32,
        .call_budget = 256,
        .frame_bytes = 256 * 1024,
        .input_bytes = 2 * 1024 * 1024,
        .response_bytes = 2 * 1024 * 1024,
        .handshake_ns = 5 * std.time.ns_per_s,
        .drain_ns = 5 * std.time.ns_per_s,
    };

    const v123 = [_]t.NodeId{ 1, 2, 3 };
    const v234 = [_]t.NodeId{ 2, 3, 4 };
    const shards = [_]cluster_node.ShardSpec{
        .{ .shard_id = 101, .kind = "article", .range_first = 0, .range_last = max_u64, .voters = &v123, .schema = &art_schema },
        .{ .shard_id = 102, .kind = "author", .range_first = 0, .range_last = max_u64, .voters = &v234, .schema = &auth_schema },
    };

    const loopback0 = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
    var nodes: [4]?*ClusterNode = .{ null, null, null, null };
    defer for (&nodes) |*n| if (n.*) |ptr| ptr.destroy();

    for (0..4) |idx| {
        nodes[idx] = try ClusterNode.create(root_env, dirs[idx].dir, .{
            .node_id = idx + 1,
            .domain = domain,
            .peer_listen = loopback0,
            .ingress = ingress_plan,
            .credentials = &creds,
            .meta_voters = &v123,
            .shards = &shards,
            .tick_ms = 10,
        });
    }
    for (0..4) |i| {
        for (0..4) |j| {
            if (i != j) try nodes[i].?.addPeer(j + 1, nodes[j].?.peerAddress());
        }
    }
    for (0..3) |i| try nodes[i].?.awaitReady(10 * std.time.ns_per_s);

    const ep_str = try std.fmt.allocPrint(a, "127.0.0.1:{d},127.0.0.1:{d},127.0.0.1:{d}", .{
        nodes[0].?.clientAddress().getPort(),
        nodes[1].?.clientAddress().getPort(),
        nodes[2].?.clientAddress().getPort(),
    });
    defer a.free(ep_str);

    // =========================================================================
    // Part 1 & 2: Live OpenSSL 3 HTTPS Gateway — Keep-Alive, Pipelining,
    //             Non-Starvation (`--workers 2` vs `6` TLS conns), `zstd`/`gzip`, CORS
    // =========================================================================
    {
        var https_child = try std.process.spawn(io, .{
            .argv = &.{
                "zig-out/bin/burnish-http",
                "--listen",
                "127.0.0.1:0",
                "--endpoints",
                ep_str,
                "--server-name",
                "localhost",
                "--trust",
                "testdata/client-tls/localhost.pem",
                "--credential",
                "data-client-secret",
                "--tls-cert",
                "testdata/client-tls/localhost.pem",
                "--tls-key",
                "testdata/client-tls/localhost-key.pem",
                "--workers",
                "2",
                "--keep-alive-ms",
                "1200",
                "--max-requests-per-conn",
                "6",
                "--min-compress-bytes",
                "128",
                "--cors-origin",
                "https://console.burnish.io,https://admin.burnish.io",
            },
            .stdout = .pipe,
            .stderr = .ignore,
        });
        var https_waited = false;
        defer if (!https_waited) {
            if (https_child.id) |pid| std.posix.kill(pid, .KILL) catch {};
            _ = https_child.wait(io) catch {};
        };

        const https_addr = try readReadyAddress(io, https_child.stdout.?, "ready https=");
        var client_tls = try tls.Context.client(.{ .file = "testdata/client-tls/localhost.pem" }, 64 * 1024);
        defer client_tls.deinit();

        // 1. Open 6 concurrent persistent TLS connections against `--workers 2`:
        //    proves idle Keep-Alive sockets park in `acceptLoop` instead of starving workers!
        var conns: [6]PersistentTlsClient = undefined;
        var opened: usize = 0;
        defer for (conns[0..opened]) |*c| c.close();
        while (opened < conns.len) : (opened += 1) {
            conns[opened] = try PersistentTlsClient.connect(a, io, client_tls, https_addr);
            const r = try conns[opened].request("GET", "/healthz", "", "");
            defer r.deinit(a);
            try std.testing.expectEqual(@as(u16, 200), r.status);
            try std.testing.expectEqualStrings("keep-alive", r.headerValue("Connection").?);
        }

        // Seed 12 articles + 4 authors over persistent TLS connection #0!
        {
            var bulk_w: std.Io.Writer.Allocating = .init(a);
            defer bulk_w.deinit();
            try bulk_w.writer.writeAll("{\"items\":[");
            for (0..12) |i| {
                if (i > 0) try bulk_w.writer.writeByte(',');
                try bulk_w.writer.print(
                    "{{\"op\":\"put\",\"kind\":\"article\",\"key\":\"art-{d}\",\"fields\":{{\"title\":\"zig distributed search engine guide {d}\",\"views\":{d}}}}}",
                    .{ i, i, (i + 1) * 10 },
                );
            }
            for (0..4) |i| {
                try bulk_w.writer.print(
                    ",{{\"op\":\"put\",\"kind\":\"author\",\"key\":\"auth-{d}\",\"fields\":{{\"name\":\"Author {d}\"}}}}",
                    .{ i, i },
                );
            }
            try bulk_w.writer.writeAll("]}");

            const rb = try conns[0].request("POST", "/v1/bulk", "", bulk_w.written());
            defer rb.deinit(a);
            try std.testing.expectEqual(@as(u16, 200), rb.status);
        }

        // 2. Pipelined carry-over: send 2 complete HTTP/1.1 requests inside ONE TLS record on `conns[1]`!
        {
            const pipe_bytes =
                "GET /v1/status HTTP/1.1\r\nHost: localhost\r\nX-Request-Id: pipe-1\r\n\r\n" ++
                "GET /v1/routes HTTP/1.1\r\nHost: localhost\r\nX-Request-Id: pipe-2\r\n\r\n";
            try conns[1].writeAll(pipe_bytes);
            const r1 = try conns[1].readResponse(false);
            defer r1.deinit(a);
            const r2 = try conns[1].readResponse(false);
            defer r2.deinit(a);
            try std.testing.expectEqual(@as(u16, 200), r1.status);
            try std.testing.expectEqualStrings("pipe-1", r1.headerValue("X-Request-Id").?);
            try std.testing.expectEqual(@as(u16, 200), r2.status);
            try std.testing.expectEqualStrings("pipe-2", r2.headerValue("X-Request-Id").?);
        }

        // 3. `Accept-Encoding` `zstd`, `gzip`, and `406 Not Acceptable` + CORS `OPTIONS` preflight!
        const search_body = "{\"kinds\":[\"article\"],\"query\":\"match_all\",\"mode\":\"fresh\",\"limit\":12,\"source\":true}";
        {
            const rz = try conns[2].request(
                "POST",
                "/v1/search",
                "Accept-Encoding: gzip, zstd\r\nOrigin: https://console.burnish.io\r\n",
                search_body,
            );
            defer rz.deinit(a);
            try std.testing.expectEqual(@as(u16, 200), rz.status);
            try std.testing.expectEqualStrings("zstd", rz.headerValue("Content-Encoding").?);
            try std.testing.expectEqualStrings("https://console.burnish.io", rz.headerValue("Access-Control-Allow-Origin").?);
            try std.testing.expectEqualStrings("Accept-Encoding, Origin", rz.headerValue("Vary").?);

            const content_len: usize = @intCast(ZSTD_getFrameContentSize(rz.body.ptr, rz.body.len));
            try std.testing.expect(content_len > rz.body.len and content_len < 256 * 1024);
            const decomp = try a.alloc(u8, content_len);
            defer a.free(decomp);
            try zstd.decompress(a, rz.body, decomp);
            var parsed = try std.json.parseFromSlice(std.json.Value, a, decomp, .{});
            defer parsed.deinit();
            try std.testing.expectEqual(@as(i64, 12), parsed.value.object.get("count").?.integer);
        }
        {
            const rg = try conns[2].request(
                "POST",
                "/v1/search",
                "Accept-Encoding: gzip;q=1.0, zstd;q=0.4\r\n",
                search_body,
            );
            defer rg.deinit(a);
            try std.testing.expectEqual(@as(u16, 200), rg.status);
            try std.testing.expectEqualStrings("gzip", rg.headerValue("Content-Encoding").?);

            const win = try a.alloc(u8, flate.max_window_len);
            defer a.free(win);
            var fixed_in = std.Io.Reader.fixed(rg.body);
            var dec = flate.Decompress.init(&fixed_in, .gzip, win);
            var restored: std.Io.Writer.Allocating = .init(a);
            defer restored.deinit();
            _ = try dec.reader.streamRemaining(&restored.writer);
            var parsed = try std.json.parseFromSlice(std.json.Value, a, restored.written(), .{});
            defer parsed.deinit();
            try std.testing.expectEqual(@as(i64, 12), parsed.value.object.get("count").?.integer);
        }
        {
            const r406 = try conns[2].request("GET", "/v1/status", "Accept-Encoding: identity;q=0\r\n", "");
            defer r406.deinit(a);
            try std.testing.expectEqual(@as(u16, 406), r406.status);
        }
        {
            // CORS `OPTIONS` preflight: allowed origin -> `204 No Content` with zero body & NO `Content-Length`!
            const ropt = try conns[3].request(
                "OPTIONS",
                "/v1/search",
                "Origin: https://admin.burnish.io\r\nAccess-Control-Request-Method: POST\r\n",
                "",
            );
            defer ropt.deinit(a);
            try std.testing.expectEqual(@as(u16, 204), ropt.status);
            try std.testing.expectEqual(@as(usize, 0), ropt.body.len);
            try std.testing.expect(ropt.headerValue("Content-Length") == null);
            try std.testing.expectEqualStrings("https://admin.burnish.io", ropt.headerValue("Access-Control-Allow-Origin").?);

            // Evil origin preflight -> `403`!
            const revil = try conns[3].request(
                "OPTIONS",
                "/v1/search",
                "Origin: https://evil.attacker.example\r\nAccess-Control-Request-Method: POST\r\n",
                "",
            );
            defer revil.deinit(a);
            try std.testing.expectEqual(@as(u16, 403), revil.status);
        }

        // 4. Drive `conns[4]` (`requests_handled` already 1 from `/healthz`) up to `max_requests_per_conn = 6`:
        //    requests 2..5 stay `keep-alive`, request 6 emits `Connection: close`!
        for (2..7) |req_num| {
            const rk = try conns[4].request("GET", "/v1/status", "", "");
            defer rk.deinit(a);
            try std.testing.expectEqual(@as(u16, 200), rk.status);
            if (req_num < 6) {
                try std.testing.expectEqualStrings("keep-alive", rk.headerValue("Connection").?);
            } else {
                try std.testing.expectEqualStrings("close", rk.headerValue("Connection").?);
            }
        }

        // 5. Wait 1350ms (`> keep-alive-ms = 1200`) so parked idle sockets expire cleanly with TLS `close_notify`,
        //    verify `conns[5]` observes clean TLS `.closed` (`SSL_ERROR_ZERO_RETURN`), and check `/metrics`!
        try io.sleep(.fromMilliseconds(1350), .awake);
        {
            var eof_buf: [16]u8 = undefined;
            const eof_deadline = std.Io.Clock.awake.now(io).nanoseconds + 2 * std.time.ns_per_s;
            while (true) {
                switch (try conns[5].tls_conn.read(&eof_buf)) {
                    .closed => break,
                    .wait => |w| try pollFd(io, conns[5].stream.socket.handle, if (w == .read) std.posix.POLL.IN else std.posix.POLL.OUT, eof_deadline),
                    .ready => return error.ExpectedIdleTlsClose,
                }
            }

            var fresh = try PersistentTlsClient.connect(a, io, client_tls, https_addr);
            defer fresh.close();
            const rm = try fresh.request("GET", "/metrics", "Connection: close\r\n", "");
            defer rm.deinit(a);
            try std.testing.expectEqual(@as(u16, 200), rm.status);
            try std.testing.expect(std.mem.indexOf(u8, rm.body, "burnish_http_reused_requests_total 0\n") == null);
            try std.testing.expect(std.mem.indexOf(u8, rm.body, "burnish_http_compressed_responses_total 2\n") != null);
            // Expected intentional 4xx responses above: 406 + 403 = 2 (idle timeout MUST NOT increment errors_total!).
            try std.testing.expect(std.mem.indexOf(u8, rm.body, "burnish_http_errors_total 2\n") != null);
        }

        try std.posix.kill(https_child.id.?, .TERM);
        const term = try https_child.wait(io);
        https_waited = true;
        try std.testing.expect(term.success());
    }

    // =========================================================================
    // Part 2b: HTTPS with `--keep-alive-ms 0` (`keep_alive_timeout_ns == 0`)
    //          must complete TLS handshake + Request #1 cleanly before closing!
    // =========================================================================
    {
        var ka0_child = try std.process.spawn(io, .{
            .argv = &.{
                "zig-out/bin/burnish-http",
                "--listen",
                "127.0.0.1:0",
                "--endpoints",
                ep_str,
                "--server-name",
                "localhost",
                "--trust",
                "testdata/client-tls/localhost.pem",
                "--credential",
                "data-client-secret",
                "--tls-cert",
                "testdata/client-tls/localhost.pem",
                "--tls-key",
                "testdata/client-tls/localhost-key.pem",
                "--workers",
                "2",
                "--keep-alive-ms",
                "0",
            },
            .stdout = .pipe,
            .stderr = .ignore,
        });
        var ka0_waited = false;
        defer if (!ka0_waited) {
            if (ka0_child.id) |pid| std.posix.kill(pid, .KILL) catch {};
            _ = ka0_child.wait(io) catch {};
        };

        const ka0_addr = try readReadyAddress(io, ka0_child.stdout.?, "ready https=");
        var ka0_tls = try tls.Context.client(.{ .file = "testdata/client-tls/localhost.pem" }, 64 * 1024);
        defer ka0_tls.deinit();

        var c0 = try PersistentTlsClient.connect(a, io, ka0_tls, ka0_addr);
        defer c0.close();
        const r0 = try c0.request("GET", "/healthz", "", "");
        defer r0.deinit(a);
        try std.testing.expectEqual(@as(u16, 200), r0.status);
        try std.testing.expectEqualStrings("close", r0.headerValue("Connection").?);

        try std.posix.kill(ka0_child.id.?, .TERM);
        const ka0_term = try ka0_child.wait(io);
        ka0_waited = true;
        try std.testing.expect(ka0_term.success());
    }

    // =========================================================================
    // Part 3 & 4: Multi-Tenant Auth & Upstream Token Binding, Rate-Limiting (`429`),
    //             `0o600` AccessLog, and Full `/v1/admin/{schema,layout,membership,owner}`
    // =========================================================================
    {
        var gw_tmp = std.testing.tmpDir(.{});
        defer gw_tmp.cleanup();
        const gw_dir_path = try gw_tmp.dir.realPathFileAlloc(io, ".", a);
        defer a.free(gw_dir_path);
        const cfg_path = try std.fmt.allocPrint(a, "{s}/http-gateway.json", .{gw_dir_path});
        defer a.free(cfg_path);
        const access_path = try std.fmt.allocPrint(a, "{s}/access.jsonl", .{gw_dir_path});
        defer a.free(access_path);

        const ep0 = try std.fmt.allocPrint(a, "127.0.0.1:{d}", .{nodes[0].?.clientAddress().getPort()});
        defer a.free(ep0);
        const ep1 = try std.fmt.allocPrint(a, "127.0.0.1:{d}", .{nodes[1].?.clientAddress().getPort()});
        defer a.free(ep1);
        const ep2 = try std.fmt.allocPrint(a, "127.0.0.1:{d}", .{nodes[2].?.clientAddress().getPort()});
        defer a.free(ep2);

        var cfg_json: std.Io.Writer.Allocating = .init(a);
        defer cfg_json.deinit();
        try std.json.Stringify.value(.{
            .listen = "127.0.0.1:0",
            .endpoints = &[_][]const u8{ ep0, ep1, ep2 },
            .server_name = "localhost",
            .trust_file = "testdata/client-tls/localhost.pem",
            .credential = "data-client-secret",
            .workers = 2,
            .access_log_path = access_path,
            .cors_origins = &[_][]const u8{"*"},
            .auth_tokens = &[_]struct {
                client_id: []const u8,
                token: []const u8,
                permissions: struct { read: bool, write: bool, admin: bool },
                kinds: ?[]const []const u8 = null,
                rate_limit_rps: ?u32 = null,
                rate_limit_burst: ?u32 = null,
                upstream_credential: ?[]const u8 = null,
                upstream_expected_client: ?[]const u8 = null,
            }{
                .{
                    .client_id = "reader-art",
                    .token = "gw-tok-art-reader",
                    .permissions = .{ .read = true, .write = false, .admin = false },
                    .kinds = &[_][]const u8{"article"},
                    .rate_limit_rps = 3,
                    .rate_limit_burst = 3,
                },
                .{
                    .client_id = "writer-author",
                    .token = "gw-tok-author-writer",
                    .permissions = .{ .read = true, .write = true, .admin = false },
                    .kinds = &[_][]const u8{"author"},
                },
                .{
                    .client_id = "writer-art",
                    .token = "gw-tok-article-writer",
                    .permissions = .{ .read = true, .write = true, .admin = false },
                    .kinds = &[_][]const u8{"article"},
                },
                .{
                    .client_id = "ops-admin",
                    .token = "gw-tok-ops-admin",
                    .permissions = .{ .read = true, .write = true, .admin = true },
                    .upstream_credential = "cluster-admin-secret",
                    .upstream_expected_client = "ops-admin",
                },
            },
        }, .{}, &cfg_json.writer);

        {
            const cf = try gw_tmp.dir.createFile(io, "http-gateway.json", .{ .truncate = true });
            defer cf.close(io);
            try cf.writePositionalAll(io, cfg_json.written(), 0);
        }

        var gw_child = try std.process.spawn(io, .{
            .argv = &.{ "zig-out/bin/burnish-http", cfg_path },
            .stdout = .pipe,
            .stderr = .ignore,
        });
        var gw_waited = false;
        defer if (!gw_waited) {
            if (gw_child.id) |pid| std.posix.kill(pid, .KILL) catch {};
            _ = gw_child.wait(io) catch {};
        };

        const gaddr = try readReadyAddress(io, gw_child.stdout.?, "ready http=");

        var c_anon = try PersistentTcpClient.connect(a, io, gaddr);
        defer c_anon.close();
        var c_art = try PersistentTcpClient.connect(a, io, gaddr);
        defer c_art.close();
        var c_auth = try PersistentTcpClient.connect(a, io, gaddr);
        defer c_auth.close();
        var c_admin = try PersistentTcpClient.connect(a, io, gaddr);
        defer c_admin.close();

        // 1. Auth fail-closed, unauthenticated `/healthz`, `X-Request-Id` validation, and impersonation rejection
        {
            const rh = try c_anon.request("GET", "/healthz", "X-Request-Id: probe-health-1\r\n", "");
            defer rh.deinit(a);
            try std.testing.expectEqual(@as(u16, 200), rh.status);
            try std.testing.expectEqualStrings("probe-health-1", rh.headerValue("X-Request-Id").?);

            const r401 = try c_anon.request("GET", "/v1/status", "", "");
            defer r401.deinit(a);
            try std.testing.expectEqual(@as(u16, 401), r401.status);
            try std.testing.expectEqualStrings("Bearer", r401.headerValue("WWW-Authenticate").?);

            const r_bad_id = try c_anon.request("GET", "/healthz", "X-Request-Id: bad space\r\n", "");
            defer r_bad_id.deinit(a);
            try std.testing.expectEqual(@as(u16, 400), r_bad_id.status);

            // Slowloris & pre-body DoS defenses (`--workers 2`):
            // (a) 4 concurrent 1-byte Slowloris header trickles MUST NOT pin workers!
            var slow: [4]PersistentTcpClient = undefined;
            var slow_n: usize = 0;
            defer for (slow[0..slow_n]) |*sc| sc.close();
            while (slow_n < slow.len) : (slow_n += 1) {
                slow[slow_n] = try PersistentTcpClient.connect(a, io, gaddr);
                try slow[slow_n].writeAll("G");
            }
            const rh_under_slow = try c_anon.request("GET", "/healthz", "", "");
            defer rh_under_slow.deinit(a);
            try std.testing.expectEqual(@as(u16, 200), rh_under_slow.status);

            // (b) `GET /healthz` with `Content-Length > 0` (0 body bytes sent) is rejected immediately (`400`, `Connection: close`)!
            {
                var c_get_body = try PersistentTcpClient.connect(a, io, gaddr);
                defer c_get_body.close();
                try c_get_body.writeAll("GET /healthz HTTP/1.1\r\nHost: localhost\r\nContent-Length: 1048576\r\n\r\n");
                const r_gb = try c_get_body.readResponse(false);
                defer r_gb.deinit(a);
                try std.testing.expectEqual(@as(u16, 400), r_gb.status);
                try std.testing.expectEqualStrings("close", r_gb.headerValue("Connection").?);
            }

            // (c) Non-admin token sending `POST /v1/admin/membership` with `Expect: 100-continue` is rejected `403` BEFORE `100 Continue`!
            {
                var c_exp = try PersistentTcpClient.connect(a, io, gaddr);
                defer c_exp.close();
                try c_exp.writeAll(
                    "POST /v1/admin/membership HTTP/1.1\r\nHost: localhost\r\n" ++
                        "Authorization: Bearer gw-tok-author-writer\r\n" ++
                        "Expect: 100-continue\r\nContent-Length: 65536\r\n\r\n",
                );
                const r_exp = try c_exp.readResponse(false);
                defer r_exp.deinit(a);
                try std.testing.expectEqual(@as(u16, 403), r_exp.status);
                try std.testing.expectEqualStrings("close", r_exp.headerValue("Connection").?);
            }
        }

        // 2. Multi-tenant kind scoping, cursor HMAC isolation, and `429` token-bucket rate limiting (`burst = 3`)
        var art_cursor_hex: []u8 = &.{};
        defer if (art_cursor_hex.len != 0) a.free(art_cursor_hex);
        {
            // Request #1 of `reader-art` (`burst = 3`): wildcard search `{}` is scoped to `["article"]` (12 hits, not 16!)
            const rs = try c_art.request(
                "POST",
                "/v1/search",
                "Authorization: Bearer gw-tok-art-reader\r\n",
                "{\"query\":\"match_all\",\"mode\":\"fresh\",\"limit\":5,\"page\":{\"lifetime_ms\":30000}}",
            );
            defer rs.deinit(a);
            try std.testing.expectEqual(@as(u16, 200), rs.status);
            var parsed = try std.json.parseFromSlice(std.json.Value, a, rs.body, .{});
            defer parsed.deinit();
            try std.testing.expectEqual(@as(i64, 12), parsed.value.object.get("count").?.integer);
            const cur = parsed.value.object.get("page").?.object.get("cursor").?.string;
            art_cursor_hex = try a.dupe(u8, cur);

            // Request #2 of `reader-art`: reading forbidden kind `author` -> `403`!
            const rf = try c_art.request("GET", "/v1/entities/author/auth-0", "Authorization: Bearer gw-tok-art-reader\r\n", "");
            defer rf.deinit(a);
            try std.testing.expectEqual(@as(u16, 403), rf.status);

            // Request #3 of `reader-art`: attempting `/v1/admin/membership` -> `403`!
            const radm = try c_art.request("POST", "/v1/admin/membership", "Authorization: Bearer gw-tok-art-reader\r\n", "{\"voters\":[1,2,3]}");
            defer radm.deinit(a);
            try std.testing.expectEqual(@as(u16, 403), radm.status);

            // Request #4 of `reader-art`: exceeds `burst = 3` -> `429 Too Many Requests` + `Retry-After`!
            const r429 = try c_art.request("GET", "/v1/status", "Authorization: Bearer gw-tok-art-reader\r\n", "");
            defer r429.deinit(a);
            try std.testing.expectEqual(@as(u16, 429), r429.status);
            try std.testing.expect(r429.headerValue("Retry-After") != null);
            try std.testing.expectEqualStrings("keep-alive", r429.headerValue("Connection").?);

            // Meanwhile `writer-author` trying to hijack `reader-art`'s `page.cursor` gets `403 forbidden`!
            const hijack_body = try std.fmt.allocPrint(a, "{{\"cursor\":\"{s}\",\"sequence\":1,\"size\":5}}", .{art_cursor_hex});
            defer a.free(hijack_body);
            const rhijack = try c_auth.request("POST", "/v1/pages/next", "Authorization: Bearer gw-tok-author-writer\r\n", hijack_body);
            defer rhijack.deinit(a);
            try std.testing.expectEqual(@as(u16, 403), rhijack.status);

            // Wait 400ms (`rps = 3` refills >= 1 token) and `reader-art` closes its own cursor cleanly!
            try io.sleep(.fromMilliseconds(400), .awake);
            const close_body = try std.fmt.allocPrint(a, "{{\"cursor\":\"{s}\"}}", .{art_cursor_hex});
            defer a.free(close_body);
            const rclose = try c_art.request("POST", "/v1/pages/close", "Authorization: Bearer gw-tok-art-reader\r\n", close_body);
            defer rclose.deinit(a);
            try std.testing.expectEqual(@as(u16, 200), rclose.status);
        }

        // 2b. Stateless cross-tenant ingest session isolation + `X-Request-Key` header support:
        //     `writer-art` opens `ID_A` via `X-Request-Key`, `writer-author` blasts 260 invalid `/v1/bulk`
        //     calls AND tries `GET`/`cancel`/`begin` with `ID_A`, and `writer-art` still appends + seals `ID_A`!
        {
            var c_wart = try PersistentTcpClient.connect(a, io, gaddr);
            defer c_wart.close();
            const wart_hdr = "Authorization: Bearer gw-tok-article-writer\r\n";
            const wauth_hdr = "Authorization: Bearer gw-tok-author-writer\r\n";
            const shared_id = "88888888888888888888888888888888";

            const rbeg = try c_wart.request(
                "POST",
                "/v1/ingest/begin",
                "Authorization: Bearer gw-tok-article-writer\r\nX-Request-Key: " ++ shared_id ++ "\r\n",
                "{\"kinds\":[\"article\"]}",
            );
            defer rbeg.deinit(a);
            try std.testing.expectEqual(@as(u16, 200), rbeg.status);
            var pbeg = try std.json.parseFromSlice(std.json.Value, a, rbeg.body, .{});
            defer pbeg.deinit();
            const h_obj = pbeg.value.object.get("handle").?.object;
            try std.testing.expectEqualStrings(shared_id, h_obj.get("id").?.string);
            const epoch = h_obj.get("epoch").?.integer;

            // Conflicting `X-Request-Key` vs JSON `"id"` -> `400`!
            const rconf = try c_wart.request(
                "POST",
                "/v1/ingest/begin",
                "Authorization: Bearer gw-tok-article-writer\r\nX-Request-Key: " ++ shared_id ++ "\r\n",
                "{\"id\":\"99999999999999999999999999999999\",\"kinds\":[\"article\"]}",
            );
            defer rconf.deinit(a);
            try std.testing.expectEqual(@as(u16, 400), rconf.status);

            // `writer-author` blasts 260 invalid `/v1/bulk` calls + attempts cross-tenant interference on `shared_id`!
            for (0..260) |_| {
                const rbad = try c_auth.request("POST", "/v1/bulk", wauth_hdr, "{\"items\":[{\"op\":\"bad\",\"kind\":\"author\",\"key\":\"x\"}]}");
                defer rbad.deinit(a);
                try std.testing.expectEqual(@as(u16, 400), rbad.status);
            }
            const rget_other = try c_auth.request("GET", "/v1/ingest/" ++ shared_id, wauth_hdr, "");
            defer rget_other.deinit(a);
            try std.testing.expectEqual(@as(u16, 400), rget_other.status);

            const cancel_try = try std.fmt.allocPrint(a, "{{\"id\":\"{s}\",\"epoch\":{d}}}", .{ shared_id, epoch });
            defer a.free(cancel_try);
            const rcan_other = try c_auth.request("POST", "/v1/ingest/cancel", wauth_hdr, cancel_try);
            defer rcan_other.deinit(a);
            try std.testing.expectEqual(@as(u16, 400), rcan_other.status);

            const rbeg_other = try c_auth.request("POST", "/v1/ingest/begin", wauth_hdr, "{\"id\":\"" ++ shared_id ++ "\",\"kinds\":[\"author\"]}");
            defer rbeg_other.deinit(a);
            try std.testing.expectEqual(@as(u16, 200), rbeg_other.status);

            // `writer-art`'s live session `shared_id` is 100% intact: append page 0 and seal!
            const app_body = try std.fmt.allocPrint(
                a,
                "{{\"id\":\"{s}\",\"epoch\":{d},\"page\":0,\"first\":0,\"items\":[{{\"op\":\"put\",\"kind\":\"article\",\"key\":\"art-isolated\",\"fields\":{{\"title\":\"isolated tenant ingest\",\"views\":999}}}}]}}",
                .{ shared_id, epoch },
            );
            defer a.free(app_body);
            const rapp = try c_wart.request("POST", "/v1/ingest/append", wart_hdr, app_body);
            defer rapp.deinit(a);
            try std.testing.expectEqual(@as(u16, 200), rapp.status);
            var papp = try std.json.parseFromSlice(std.json.Value, a, rapp.body, .{});
            defer papp.deinit();
            const chain_hex = papp.value.object.get("chain").?.string;
            try std.testing.expectEqualStrings(shared_id, papp.value.object.get("handle").?.object.get("id").?.string);

            const seal_body = try std.fmt.allocPrint(
                a,
                "{{\"id\":\"{s}\",\"epoch\":{d},\"pages\":1,\"items\":1,\"digest\":\"{s}\"}}",
                .{ shared_id, epoch, chain_hex },
            );
            defer a.free(seal_body);
            const rseal = try c_wart.request("POST", "/v1/ingest/seal", wart_hdr, seal_body);
            defer rseal.deinit(a);
            try std.testing.expectEqual(@as(u16, 200), rseal.status);

            const rwait = try c_wart.request("GET", "/v1/ingest/" ++ shared_id ++ "?wait_for_terminal=1", wart_hdr, "");
            defer rwait.deinit(a);
            try std.testing.expectEqual(@as(u16, 200), rwait.status);
            try std.testing.expect(std.mem.indexOf(u8, rwait.body, "\"" ++ shared_id ++ "\"") != null);
        }

        // 3. Full Control-Plane Management API (`/v1/admin/{schema,owner,layout,membership}`) via `ops-admin`!
        const admin_hdr = "Authorization: Bearer gw-tok-ops-admin\r\n";

        // 3a. `POST /v1/admin/schema` + `GET /v1/admin/schema/{id}?wait_terminal=true` + `DELETE /v1/admin/schema/{id}`
        {
            var next_art = model_schema.Schema.init(a);
            defer next_art.deinit();
            _ = try next_art.addField(.{ .name = "category", .type = .string, .indexed = true, .stored = true, .fast = true });
            _ = try next_art.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true });
            _ = try next_art.addField(.{ .name = "views", .type = .u64, .indexed = true, .stored = true, .fast = true });

            const old_s = try nodes[0].?.retainSchema("article");
            defer old_s.release();
            const next_s = try source_schema.Schema.create(nodes[0].?.native_env, "article", &next_art, &.{});
            defer next_s.release();

            const def_cat = [_][]const u8{"systems"};
            var sdef = try schema_def.Definition.create(a, old_s, next_s, .{
                .fields = &.{
                    .{ .target = "category", .source = null, .missing = .{ .value = &def_cat } },
                    .{ .target = "title", .source = "title", .missing = .absent },
                    .{ .target = "views", .source = "views", .missing = .absent },
                },
            });
            defer sdef.deinit();

            const def_hex = try a.alloc(u8, sdef.bytes.len * 2);
            defer a.free(def_hex);
            for (sdef.bytes, 0..) |b, idx| {
                def_hex[idx * 2] = "0123456789abcdef"[b >> 4];
                def_hex[idx * 2 + 1] = "0123456789abcdef"[b & 0x0f];
            }
            const sbody = try std.fmt.allocPrint(
                a,
                "{{\"id\":\"01010101010101010101010101010101\",\"definition_hex\":\"{s}\"}}",
                .{def_hex},
            );
            defer a.free(sbody);

            const rb = try c_admin.request("POST", "/v1/admin/schema", admin_hdr, sbody);
            defer rb.deinit(a);
            try std.testing.expectEqual(@as(u16, 200), rb.status);

            const rg = try c_admin.request("GET", "/v1/admin/schema/01010101010101010101010101010101?wait_terminal=true", admin_hdr, "");
            defer rg.deinit(a);
            try std.testing.expectEqual(@as(u16, 200), rg.status);
            try std.testing.expect(std.mem.indexOf(u8, rg.body, "\"phase\":\"checkpointed\"") != null);
            try std.testing.expect(std.mem.indexOf(u8, rg.body, "\"terminal\":true") != null);

            const rd = try c_admin.request("DELETE", "/v1/admin/schema/01010101010101010101010101010101", admin_hdr, "");
            defer rd.deinit(a);
            try std.testing.expectEqual(@as(u16, 200), rd.status);
            try std.testing.expect(std.mem.indexOf(u8, rd.body, "\"decision\":\"retired\"") != null);

            const rs = try c_admin.request(
                "POST",
                "/v1/search",
                admin_hdr,
                "{\"kinds\":[\"article\"],\"query\":{\"term\":{\"field\":\"category\",\"value\":\"systems\"}},\"mode\":\"fresh\",\"limit\":20}",
            );
            defer rs.deinit(a);
            try std.testing.expectEqual(@as(u16, 200), rs.status);
            try std.testing.expect(std.mem.indexOf(u8, rs.body, "\"count\":13") != null);
        }

        // 3b. `POST /v1/admin/owner` via `X-Request-Key` header + `GET /v1/admin/owner/{id}?wait_terminal=true` (transfer Shard 101 -> Node 2)
        {
            const obody = try std.fmt.allocPrint(
                a,
                "{{\"scope\":101,\"target\":{{\"node\":2,\"host\":\"127.0.0.1\",\"port\":{d},\"server_name\":\"localhost\"}}}}",
                .{nodes[1].?.clientAddress().getPort()},
            );
            defer a.free(obody);

            // Unexpected query string on `POST /v1/admin/*` -> `400`!
            const rbadq = try c_admin.request("POST", "/v1/admin/owner?wait_terminal=true", admin_hdr, obody);
            defer rbadq.deinit(a);
            try std.testing.expectEqual(@as(u16, 400), rbadq.status);

            const ro = try c_admin.request(
                "POST",
                "/v1/admin/owner",
                "Authorization: Bearer gw-tok-ops-admin\r\nX-Request-Key: 02020202020202020202020202020202\r\n",
                obody,
            );
            defer ro.deinit(a);
            try std.testing.expectEqual(@as(u16, 200), ro.status);
            try std.testing.expectEqualStrings("02020202020202020202020202020202", ro.headerValue("X-Request-Key").?);

            const rgo = try c_admin.request("GET", "/v1/admin/owner/02020202020202020202020202020202?wait_terminal=true", admin_hdr, "");
            defer rgo.deinit(a);
            try std.testing.expectEqual(@as(u16, 200), rgo.status);
            try std.testing.expect(std.mem.indexOf(u8, rgo.body, "\"owner\":2") != null);
            try std.testing.expect(std.mem.indexOf(u8, rgo.body, "\"terminal\":true") != null);
        }

        // 3c. `POST /v1/admin/layout` (`split` Shard `101 -> 201 + 202` with live route `revision` CAS) + `GET` + `cancel`
        {
            const rroutes = try c_admin.request("GET", "/v1/routes", admin_hdr, "");
            defer rroutes.deinit(a);
            try std.testing.expectEqual(@as(u16, 200), rroutes.status);
            var parsed_r = try std.json.parseFromSlice(std.json.Value, a, rroutes.body, .{});
            defer parsed_r.deinit();
            const rev_hex = parsed_r.value.object.get("revision").?.string;

            const lbody = try std.fmt.allocPrint(
                a,
                "{{\"id\":\"03030303030303030303030303030303\",\"expected\":\"{s}\",\"split\":{{\"source_scope\":101,\"split_key\":{d},\"left_scope\":201,\"left_nodes\":[3,1,2],\"right_scope\":202,\"right_nodes\":[2,3,4]}}}}",
                .{ rev_hex, max_u64 / 2 },
            );
            defer a.free(lbody);

            const rl = try c_admin.request("POST", "/v1/admin/layout", admin_hdr, lbody);
            defer rl.deinit(a);
            try std.testing.expectEqual(@as(u16, 200), rl.status);

            const rgl = try c_admin.request("GET", "/v1/admin/layout/03030303030303030303030303030303?wait_terminal=true", admin_hdr, "");
            defer rgl.deinit(a);
            try std.testing.expectEqual(@as(u16, 200), rgl.status);
            try std.testing.expect(std.mem.indexOf(u8, rgl.body, "\"phase\":\"completed\"") != null);
            try std.testing.expect(std.mem.indexOf(u8, rgl.body, "\"terminal\":true") != null);

            const rcl = try c_admin.request(
                "POST",
                "/v1/admin/layout/cancel",
                admin_hdr,
                "{\"id\":\"03030303030303030303030303030303\"}",
            );
            defer rcl.deinit(a);
            try std.testing.expectEqual(@as(u16, 200), rcl.status);
            try std.testing.expect(std.mem.indexOf(u8, rcl.body, "\"decision\":\"retired\"") != null);

            // Verify all 13 articles remain searchable across split children 201 + 202!
            const rs = try c_admin.request("POST", "/v1/search", admin_hdr, "{\"kinds\":[\"article\"],\"query\":\"match_all\",\"mode\":\"fresh\",\"limit\":20}");
            defer rs.deinit(a);
            try std.testing.expectEqual(@as(u16, 200), rs.status);
            try std.testing.expect(std.mem.indexOf(u8, rs.body, "\"count\":13") != null);
        }

        // 3d. `POST /v1/admin/membership` (`{1,2,3} -> {1,2,3,4}`) + `GET ?wait_terminal=true`
        {
            const rm = try c_admin.request(
                "POST",
                "/v1/admin/membership",
                admin_hdr,
                "{\"id\":\"04040404040404040404040404040404\",\"voters\":[4,2,1,3]}",
            );
            defer rm.deinit(a);
            try std.testing.expectEqual(@as(u16, 200), rm.status);

            const rgm = try c_admin.request("GET", "/v1/admin/membership/04040404040404040404040404040404?wait_terminal=true", admin_hdr, "");
            defer rgm.deinit(a);
            try std.testing.expectEqual(@as(u16, 200), rgm.status);
            try std.testing.expect(std.mem.indexOf(u8, rgm.body, "\"decision\":\"accepted\"") != null);
            try std.testing.expect(std.mem.indexOf(u8, rgm.body, "\"terminal\":true") != null);

            nodes[3].?.raft_lock.lockUncancelable(io);
            const n4_has_meta = nodes[3].?.raft_host.groups.contains(t.meta_group);
            nodes[3].?.raft_lock.unlock(io);
            try std.testing.expect(n4_has_meta);
        }

        // Stop `burnish-http` cleanly via `SIGTERM` so `AccessLog.deinit()` flushes all buffered JSONL lines!
        c_anon.close();
        c_art.close();
        c_auth.close();
        c_admin.close();
        // Reinitialize dummy closed structs would double-close on defer unless we guard; simpler: kill/wait BEFORE defer!
        try std.posix.kill(gw_child.id.?, .TERM);
        const gw_term = try gw_child.wait(io);
        gw_waited = true;
        try std.testing.expect(gw_term.success());

        // 4. Verify `0o600` `access.jsonl`: strict JSON per line, reused_conn=true, zero secret leakage!
        const af = try gw_tmp.dir.openFile(io, "access.jsonl", .{});
        defer af.close(io);
        const ast = try af.stat(io);
        try std.testing.expectEqual(@as(u32, 0o600), ast.permissions.toMode() & 0o777);
        const alen = std.math.cast(usize, try af.length(io)).?;
        try std.testing.expect(alen > 0);
        const araw = try a.alloc(u8, alen);
        defer a.free(araw);
        _ = try af.readPositionalAll(io, araw, 0);

        try std.testing.expect(std.mem.indexOf(u8, araw, "gw-tok-") == null);
        try std.testing.expect(std.mem.indexOf(u8, araw, "cluster-admin-secret") == null);
        try std.testing.expect(std.mem.indexOf(u8, araw, "data-client-secret") == null);
        try std.testing.expect(std.mem.indexOf(u8, araw, "\"client\":\"ops-admin\"") != null);
        try std.testing.expect(std.mem.indexOf(u8, araw, "\"client\":\"reader-art\"") != null);
        try std.testing.expect(std.mem.indexOf(u8, araw, "\"reused_conn\":true") != null);

        var line_count: usize = 0;
        var lit = std.mem.splitScalar(u8, std.mem.trimEnd(u8, araw, "\n"), '\n');
        while (lit.next()) |line| {
            var parsed_line = try std.json.parseFromSlice(std.json.Value, a, line, .{});
            defer parsed_line.deinit();
            try std.testing.expect(parsed_line.value.object.get("request_id") != null);
            line_count += 1;
        }
        try std.testing.expect(line_count >= 15);
    }
}

test "ZS-329 empty 3-node cluster runtime collections CRUD, auto-sharding, cross-shard join, online schema PATCH, POST /v1/analyze, RBAC, and restart recovery E2E" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    const max_u64 = std.math.maxInt(u64);

    const root_env = try envs.Environment.create(a, io, null);
    defer root_env.destroy() catch unreachable;

    var dirs: [3]std.testing.TmpDir = .{
        std.testing.tmpDir(.{}),
        std.testing.tmpDir(.{}),
        std.testing.tmpDir(.{}),
    };
    defer for (&dirs) |*d| d.cleanup();

    const domain: [16]u8 = @splat(0xC9);
    const creds = [_]gw_config.Credential{
        .{
            .client = "reader-art",
            .token_sha256 = sha256Hex("reader-art-secret"),
            .permissions = .{ .read = true, .write = false, .admin = false },
            .kinds = &.{"article"},
        },
        .{
            .client = "ops-admin",
            .token_sha256 = sha256Hex("ops-admin-secret"),
            .permissions = .{ .read = true, .write = true, .admin = true },
        },
    };
    const ingress_plan = ingress_mod.Plan{
        .listen = try std.Io.net.IpAddress.parse("127.0.0.1", 0),
        .certificate = "testdata/client-tls/localhost.pem",
        .private_key = "testdata/client-tls/localhost-key.pem",
        .certificate_bytes = 64 * 1024,
        .connections = 32,
        .call_budget = 256,
        .frame_bytes = 256 * 1024,
        .input_bytes = 2 * 1024 * 1024,
        .response_bytes = 2 * 1024 * 1024,
        .handshake_ns = 5 * std.time.ns_per_s,
        .drain_ns = 5 * std.time.ns_per_s,
    };
    const v123 = [_]t.NodeId{ 1, 2, 3 };
    const loopback0 = try std.Io.net.IpAddress.parse("127.0.0.1", 0);

    var gw_tmp = std.testing.tmpDir(.{});
    defer gw_tmp.cleanup();
    const gw_dir_path = try gw_tmp.dir.realPathFileAlloc(io, ".", a);
    defer a.free(gw_dir_path);
    const cfg_path = try std.fmt.allocPrint(a, "{s}/http-gateway.json", .{gw_dir_path});
    defer a.free(cfg_path);

    var dropped_max_shard_id: u64 = 0;

    // =========================================================================
    // Phase 1: Boot EMPTY 3-node cluster (`shards = &.{}`) + `burnish-http`
    // =========================================================================
    {
        var nodes: [3]?*ClusterNode = .{ null, null, null };
        defer for (&nodes) |*n| if (n.*) |ptr| ptr.destroy();

        for (0..3) |idx| {
            nodes[idx] = try ClusterNode.create(root_env, dirs[idx].dir, .{
                .node_id = idx + 1,
                .domain = domain,
                .peer_listen = loopback0,
                .ingress = ingress_plan,
                .credentials = &creds,
                .meta_voters = &v123,
                .shards = &.{},
                .tick_ms = 10,
            });
        }
        for (0..3) |i| {
            for (0..3) |j| {
                if (i != j) try nodes[i].?.addPeer(j + 1, nodes[j].?.peerAddress());
            }
        }
        for (0..3) |i| try nodes[i].?.awaitReady(10 * std.time.ns_per_s);

        const ep0 = try std.fmt.allocPrint(a, "127.0.0.1:{d}", .{nodes[0].?.clientAddress().getPort()});
        defer a.free(ep0);
        const ep1 = try std.fmt.allocPrint(a, "127.0.0.1:{d}", .{nodes[1].?.clientAddress().getPort()});
        defer a.free(ep1);
        const ep2 = try std.fmt.allocPrint(a, "127.0.0.1:{d}", .{nodes[2].?.clientAddress().getPort()});
        defer a.free(ep2);

        var cfg_json: std.Io.Writer.Allocating = .init(a);
        defer cfg_json.deinit();
        try std.json.Stringify.value(.{
            .listen = "127.0.0.1:0",
            .endpoints = &[_][]const u8{ ep0, ep1, ep2 },
            .server_name = "localhost",
            .trust_file = "testdata/client-tls/localhost.pem",
            .credential = "ops-admin-secret",
            .workers = 2,
            .auth_tokens = &[_]struct {
                client_id: []const u8,
                token: []const u8,
                permissions: struct { read: bool, write: bool, admin: bool },
                kinds: ?[]const []const u8 = null,
                upstream_credential: ?[]const u8 = null,
                upstream_expected_client: ?[]const u8 = null,
            }{
                .{
                    .client_id = "reader-art",
                    .token = "tok-reader-art",
                    .permissions = .{ .read = true, .write = false, .admin = false },
                    .kinds = &[_][]const u8{"article"},
                    .upstream_credential = "reader-art-secret",
                    .upstream_expected_client = "reader-art",
                },
                .{
                    .client_id = "ops-admin",
                    .token = "tok-ops-admin",
                    .permissions = .{ .read = true, .write = true, .admin = true },
                    .upstream_credential = "ops-admin-secret",
                    .upstream_expected_client = "ops-admin",
                },
            },
        }, .{}, &cfg_json.writer);

        {
            const cf = try gw_tmp.dir.createFile(io, "http-gateway.json", .{ .truncate = true });
            defer cf.close(io);
            try cf.writePositionalAll(io, cfg_json.written(), 0);
        }

        var gw_child = try std.process.spawn(io, .{
            .argv = &.{ "zig-out/bin/burnish-http", cfg_path },
            .stdout = .pipe,
            .stderr = .ignore,
        });
        var gw_waited = false;
        defer if (!gw_waited) {
            if (gw_child.id) |pid| std.posix.kill(pid, .KILL) catch {};
            _ = gw_child.wait(io) catch {};
        };

        const gaddr = try readReadyAddress(io, gw_child.stdout.?, "ready http=");
        var c_admin = try PersistentTcpClient.connect(a, io, gaddr);
        defer c_admin.close();
        var c_reader = try PersistentTcpClient.connect(a, io, gaddr);
        defer c_reader.close();

        const admin_hdr = "Authorization: Bearer tok-ops-admin\r\nContent-Type: application/json\r\n";
        const reader_hdr = "Authorization: Bearer tok-reader-art\r\nContent-Type: application/json\r\n";

        // 1. Empty cluster starts with zero collections & empty search.
        {
            const r = try c_admin.request("GET", "/v1/collections", admin_hdr, "");
            defer r.deinit(a);
            try std.testing.expectEqual(@as(u16, 200), r.status);
            try std.testing.expectEqualStrings("{\"collections\":[]}\n", r.body);
        }

        // 2. `PUT /v1/collections/author` (2 shards, RF=3) -> 201 Created, gap-free [0..u64_max].
        {
            const body =
                \\{"shards":2,"replicas":3,"fields":[{"name":"name","type":"text","indexed":true,"stored":true},{"name":"country","type":"string","indexed":true,"stored":true}]}
            ;
            const r = try c_admin.request("PUT", "/v1/collections/author", admin_hdr, body);
            defer r.deinit(a);
            try std.testing.expectEqual(@as(u16, 201), r.status);

            var parsed_arena = std.heap.ArenaAllocator.init(a);
            defer parsed_arena.deinit();
            const parsed_val = try sdk.json_fmt.parseStrictValueBorrowed(parsed_arena.allocator(), r.body);
            const obj = parsed_val.object;
            try std.testing.expectEqualStrings("author", obj.get("kind").?.string);
            const shards_arr = obj.get("shards").?.array.items;
            try std.testing.expectEqual(@as(usize, 2), shards_arr.len);
            try std.testing.expectEqual(@as(u64, 0), try sdk.json_fmt.jsonToUnsigned(u64, shards_arr[0].object.get("range_first").?));
            const r0_last = try sdk.json_fmt.jsonToUnsigned(u64, shards_arr[0].object.get("range_last").?);
            const r1_first = try sdk.json_fmt.jsonToUnsigned(u64, shards_arr[1].object.get("range_first").?);
            try std.testing.expectEqual(r0_last + 1, r1_first);
            try std.testing.expectEqual(max_u64, try sdk.json_fmt.jsonToUnsigned(u64, shards_arr[1].object.get("range_last").?));
            try std.testing.expectEqual(@as(usize, 3), shards_arr[0].object.get("voters").?.array.items.len);

            // Duplicate PUT returns 409 Conflict.
            const dup = try c_admin.request("PUT", "/v1/collections/author", admin_hdr, body);
            defer dup.deinit(a);
            try std.testing.expectEqual(@as(u16, 409), dup.status);
        }

        // 3. `PUT /v1/collections/article` (3 shards, RF=3, cross-collection reference to `author`) -> 201 Created.
        {
            const body =
                \\{"shards":3,"replicas":3,"fields":[{"name":"title","type":"text","indexed":true,"stored":true},{"name":"views","type":"u64","indexed":true,"stored":true,"fast":true}],"references":[{"name":"by_author","target_kind":"author"}]}
            ;
            const r = try c_admin.request("PUT", "/v1/collections/article", admin_hdr, body);
            defer r.deinit(a);
            try std.testing.expectEqual(@as(u16, 201), r.status);
            var parsed = try std.json.parseFromSlice(std.json.Value, a, r.body, .{});
            defer parsed.deinit();
            const shards_arr = parsed.value.object.get("shards").?.array.items;
            try std.testing.expectEqual(@as(usize, 3), shards_arr.len);
            for (shards_arr) |sh| {
                const sid: u64 = @intCast(sh.object.get("shard_id").?.integer);
                if (sid > dropped_max_shard_id) dropped_max_shard_id = sid;
            }
        }

        // 4. Follower-routed native SDK `createCollectionSync` exercises `"COLM"` Meta-Raft leader forwarding!
        {
            var follower_idx: usize = 0;
            for (0..3) |i| {
                nodes[i].?.raft_lock.lockUncancelable(io);
                const is_ldr = nodes[i].?.raft_host.isLeader(t.meta_group);
                nodes[i].?.raft_lock.unlock(io);
                if (!is_ldr) {
                    follower_idx = i;
                    break;
                }
            }
            const fc = try sdk.Client.create(a, io, .{
                .endpoint = .{ .host = "127.0.0.1", .port = nodes[follower_idx].?.clientAddress().getPort(), .server_name = "localhost" },
                .trust = .{ .file = "testdata/client-tls/localhost.pem" },
                .credential = "ops-admin-secret",
                .expected_domain = domain,
                .expected_client = "ops-admin",
                .heap_bytes = 4 << 20,
                .active_calls = 4,
                .connections = 2,
                .frame_bytes = 256 * 1024,
                .worker_count = 1,
                .stack_bytes = try sdk.Client.stackBytes(1),
                .handshake_ns = 3 * std.time.ns_per_s,
                .drain_ns = 2 * std.time.ns_per_s,
                .certificate_bytes = 64 * 1024,
                .default_input_limit = 256 * 1024,
                .default_response_bytes = 256 * 1024,
                .default_deadline_ns = 15 * std.time.ns_per_s,
            });
            defer {
                fc.close();
                fc.join() catch {};
                fc.destroy() catch {};
            }
            try fc.awaitReady();

            const cr = try fc.createCollectionSync(.{
                .domain = domain,
                .kind = "tag",
                .shards = 1,
                .replicas = 3,
                .schema_json = "{\"fields\":[{\"name\":\"label\",\"type\":\"string\",\"indexed\":true,\"stored\":true}]}",
            }, null);
            defer cr.release();
            try std.testing.expect(cr.value() == .collection);
            try std.testing.expectEqualStrings("tag", cr.value().collection.kind);
            const tag_sid = cr.value().collection.shards[0].shard_id;
            if (tag_sid > dropped_max_shard_id) dropped_max_shard_id = tag_sid;

            // Duplicate field on follower-forwarded create MUST return `.invalid_input` (NOT `.internal_failure` / 500)!
            const bad_cr = try fc.createCollectionSync(.{
                .domain = domain,
                .kind = "bad_dup_field",
                .shards = 1,
                .replicas = 3,
                .schema_json = "{\"fields\":[{\"name\":\"x\",\"type\":\"string\"},{\"name\":\"x\",\"type\":\"string\"}]}",
            }, null);
            defer bad_cr.release();
            try std.testing.expect(bad_cr.value() == .failure);
            try std.testing.expectEqual(sdk.protocol.types.Code.invalid_input, bad_cr.value().failure.code);

            // Drop `tag` via the follower too!
            const dr = try fc.dropCollectionSync(.{ .domain = domain, .kind = "tag" }, null);
            defer dr.release();
            try std.testing.expect(dr.value() == .collection_drop and dr.value().collection_drop.found);
            try std.testing.expectEqual(@as(u32, 1), dr.value().collection_drop.dropped_shards);
        }

        // 5. Index authors & articles across shards and verify distributed cross-shard join search!
        {
            const a1 = try c_admin.request("PUT", "/v1/entities/author/alice", admin_hdr, "{\"fields\":{\"name\":\"Alice Kim\",\"country\":\"KR\"}}");
            defer a1.deinit(a);
            try std.testing.expectEqual(@as(u16, 200), a1.status);

            const a2 = try c_admin.request("PUT", "/v1/entities/author/bob", admin_hdr, "{\"fields\":{\"name\":\"Bob Lee\",\"country\":\"US\"}}");
            defer a2.deinit(a);
            try std.testing.expectEqual(@as(u16, 200), a2.status);

            const d1 = try c_admin.request(
                "PUT",
                "/v1/entities/article/p1",
                admin_hdr,
                "{\"fields\":{\"title\":\"Zig Distributed Search\",\"views\":42},\"references\":{\"by_author\":[{\"kind\":\"author\",\"key\":\"alice\"}]}}",
            );
            defer d1.deinit(a);
            try std.testing.expectEqual(@as(u16, 200), d1.status);

            const d2 = try c_admin.request(
                "PUT",
                "/v1/entities/article/p2",
                admin_hdr,
                "{\"fields\":{\"title\":\"Rust Notes\",\"views\":10},\"references\":{\"by_author\":[{\"kind\":\"author\",\"key\":\"bob\"}]}}",
            );
            defer d2.deinit(a);
            try std.testing.expectEqual(@as(u16, 200), d2.status);

            const join_q =
                \\{"kinds":["article"],"mode":"fresh","limit":10,"filter":{"relation":{"field":"by_author","direction":"outgoing","targets":["author"],"where":{"term":{"field":"country","value":"KR"}}}}}
            ;
            const rs = try c_admin.request("POST", "/v1/search", admin_hdr, join_q);
            defer rs.deinit(a);
            try std.testing.expectEqual(@as(u16, 200), rs.status);
            try std.testing.expect(std.mem.indexOf(u8, rs.body, "\"count\":1") != null);
            try std.testing.expect(std.mem.indexOf(u8, rs.body, "\"key\":\"p1\"") != null);
        }

        // 6. Online schema evolution via `PATCH /v1/collections/article` (adds `summary` field, zero `definition_hex`!).
        {
            const patch_body =
                \\{"fields":[{"name":"title","type":"text","indexed":true,"stored":true},{"name":"views","type":"u64","indexed":true,"stored":true,"fast":true},{"name":"summary","type":"text","indexed":true,"stored":true}],"references":[{"name":"by_author","target_kind":"author"}]}
            ;
            const rp = try c_admin.request("PATCH", "/v1/collections/article", admin_hdr, patch_body);
            defer rp.deinit(a);
            try std.testing.expectEqual(@as(u16, 200), rp.status);
            var parsed = try std.json.parseFromSlice(std.json.Value, a, rp.body, .{});
            defer parsed.deinit();
            try std.testing.expectEqualStrings("accepted", parsed.value.object.get("task").?.object.get("decision").?.string);
            try std.testing.expect(parsed.value.object.get("collection").?.object.get("revision").?.integer >= 2);

            // Existing articles remain intact, AND new `summary` field is immediately indexable & searchable!
            const d3 = try c_admin.request(
                "PUT",
                "/v1/entities/article/p3",
                admin_hdr,
                "{\"fields\":{\"title\":\"Schema Evolution\",\"views\":99,\"summary\":\"zero downtime online upgrade\"}}",
            );
            defer d3.deinit(a);
            try std.testing.expectEqual(@as(u16, 200), d3.status);

            const rs_all = try c_admin.request("POST", "/v1/search", admin_hdr, "{\"kinds\":[\"article\"],\"query\":\"match_all\",\"mode\":\"fresh\",\"limit\":10}");
            defer rs_all.deinit(a);
            try std.testing.expectEqual(@as(u16, 200), rs_all.status);
            try std.testing.expect(std.mem.indexOf(u8, rs_all.body, "\"count\":3") != null);

            const rs_sum = try c_admin.request("POST", "/v1/search", admin_hdr, "{\"kinds\":[\"article\"],\"mode\":\"fresh\",\"limit\":10,\"query\":{\"term\":{\"field\":\"summary\",\"value\":\"upgrade\"}}}");
            defer rs_sum.deinit(a);
            try std.testing.expectEqual(@as(u16, 200), rs_sum.status);
            try std.testing.expect(std.mem.indexOf(u8, rs_sum.body, "\"key\":\"p3\"") != null);
        }

        // 7. `POST /v1/analyze`: built-in default (Korean bigram), inline analyzer, and live `kind+field`.
        {
            const r_def = try c_admin.request("POST", "/v1/analyze", admin_hdr, "{\"text\":\"Zig로 한국어 검색\"}");
            defer r_def.deinit(a);
            try std.testing.expectEqual(@as(u16, 200), r_def.status);
            try std.testing.expect(std.mem.indexOf(u8, r_def.body, "\"analyzer\":\"default\"") != null);
            try std.testing.expect(std.mem.indexOf(u8, r_def.body, "\"text\":\"zig\"") != null);
            try std.testing.expect(std.mem.indexOf(u8, r_def.body, "\"text\":\"한국\"") != null);

            const r_inl = try c_admin.request(
                "POST",
                "/v1/analyze",
                admin_hdr,
                "{\"text\":\"Hello World 2026\",\"analyzer\":{\"tokenizer\":\"standard\",\"filters\":[\"ascii_lowercase\"]}}",
            );
            defer r_inl.deinit(a);
            try std.testing.expectEqual(@as(u16, 200), r_inl.status);
            try std.testing.expect(std.mem.indexOf(u8, r_inl.body, "\"analyzer\":\"inline\"") != null);
            try std.testing.expect(std.mem.indexOf(u8, r_inl.body, "\"text\":\"hello\"") != null);
            try std.testing.expect(std.mem.indexOf(u8, r_inl.body, "\"text\":\"2026\"") != null);

            const r_fld = try c_admin.request("POST", "/v1/analyze", admin_hdr, "{\"kind\":\"article\",\"field\":\"title\",\"text\":\"Zig Search\"}");
            defer r_fld.deinit(a);
            try std.testing.expectEqual(@as(u16, 200), r_fld.status);
            try std.testing.expect(std.mem.indexOf(u8, r_fld.body, "\"text\":\"search\"") != null);
        }

        // 8. RBAC negative & scoped-read checks (`reader-art` may ONLY read `article`).
        {
            const r_list = try c_reader.request("GET", "/v1/collections", reader_hdr, "");
            defer r_list.deinit(a);
            try std.testing.expectEqual(@as(u16, 200), r_list.status);
            try std.testing.expect(std.mem.indexOf(u8, r_list.body, "\"kind\":\"article\"") != null);
            try std.testing.expect(std.mem.indexOf(u8, r_list.body, "\"kind\":\"author\"") == null);

            const r_get_denied = try c_reader.request("GET", "/v1/collections/author", reader_hdr, "");
            defer r_get_denied.deinit(a);
            try std.testing.expectEqual(@as(u16, 403), r_get_denied.status);

            const r_put_denied = try c_reader.request("PUT", "/v1/collections/hack", reader_hdr, "{\"fields\":[{\"name\":\"x\",\"type\":\"text\"}]}");
            defer r_put_denied.deinit(a);
            try std.testing.expectEqual(@as(u16, 403), r_put_denied.status);

            const r_del_denied = try c_reader.request("DELETE", "/v1/collections/article", reader_hdr, "");
            defer r_del_denied.deinit(a);
            try std.testing.expectEqual(@as(u16, 403), r_del_denied.status);

            const r_an_denied = try c_reader.request("POST", "/v1/analyze", reader_hdr, "{\"kind\":\"author\",\"field\":\"name\",\"text\":\"Alice\"}");
            defer r_an_denied.deinit(a);
            try std.testing.expectEqual(@as(u16, 403), r_an_denied.status);

            const r_an_ok = try c_reader.request("POST", "/v1/analyze", reader_hdr, "{\"kind\":\"article\",\"field\":\"title\",\"text\":\"Allowed\"}");
            defer r_an_ok.deinit(a);
            try std.testing.expectEqual(@as(u16, 200), r_an_ok.status);
        }

        // 9. Drop `article` then drop `author` (last collection!) -> clean empty cluster!
        {
            const rd1 = try c_admin.request("DELETE", "/v1/collections/article", admin_hdr, "");
            defer rd1.deinit(a);
            try std.testing.expectEqual(@as(u16, 200), rd1.status);
            try std.testing.expect(std.mem.indexOf(u8, rd1.body, "\"dropped_shards\":3") != null);

            const rg404 = try c_admin.request("GET", "/v1/collections/article", admin_hdr, "");
            defer rg404.deinit(a);
            try std.testing.expectEqual(@as(u16, 404), rg404.status);

            const rd2 = try c_admin.request("DELETE", "/v1/collections/author", admin_hdr, "");
            defer rd2.deinit(a);
            try std.testing.expectEqual(@as(u16, 200), rd2.status);
            try std.testing.expect(std.mem.indexOf(u8, rd2.body, "\"dropped_shards\":2") != null);

            const r_empty = try c_admin.request("GET", "/v1/collections", admin_hdr, "");
            defer r_empty.deinit(a);
            try std.testing.expectEqual(@as(u16, 200), r_empty.status);
            try std.testing.expectEqualStrings("{\"collections\":[]}\n", r_empty.body);

            const rs0 = try c_admin.request("POST", "/v1/search", admin_hdr, "{\"query\":\"match_all\",\"mode\":\"fresh\",\"limit\":10}");
            defer rs0.deinit(a);
            try std.testing.expectEqual(@as(u16, 200), rs0.status);
            try std.testing.expect(std.mem.indexOf(u8, rs0.body, "\"count\":0") != null);
        }

        // 10. Create persistent `book` collection (2 shards), verify monotonic shard IDs (> dropped_max_shard_id), index 1 doc.
        {
            const r_book = try c_admin.request(
                "PUT",
                "/v1/collections/book",
                admin_hdr,
                "{\"shards\":2,\"replicas\":3,\"fields\":[{\"name\":\"title\",\"type\":\"text\",\"indexed\":true,\"stored\":true}]}",
            );
            defer r_book.deinit(a);
            try std.testing.expectEqual(@as(u16, 201), r_book.status);
            var parsed = try std.json.parseFromSlice(std.json.Value, a, r_book.body, .{});
            defer parsed.deinit();
            for (parsed.value.object.get("shards").?.array.items) |sh| {
                const sid: u64 = @intCast(sh.object.get("shard_id").?.integer);
                try std.testing.expect(sid > dropped_max_shard_id);
            }

            const d_book = try c_admin.request("PUT", "/v1/entities/book/b1", admin_hdr, "{\"fields\":{\"title\":\"Crafting Burnish\"}}");
            defer d_book.deinit(a);
            try std.testing.expectEqual(@as(u16, 200), d_book.status);
        }

        c_admin.close();
        c_reader.close();
        try std.posix.kill(gw_child.id.?, .TERM);
        const gw_term = try gw_child.wait(io);
        gw_waited = true;
        try std.testing.expect(gw_term.success());
    }

    // =========================================================================
    // Phase 2: Cold restart all 3 nodes with `shards = &.{}` -> `book` & doc persist, dropped collections stay gone!
    // =========================================================================
    {
        var nodes: [3]?*ClusterNode = .{ null, null, null };
        defer for (&nodes) |*n| if (n.*) |ptr| ptr.destroy();

        for (0..3) |idx| {
            nodes[idx] = try ClusterNode.create(root_env, dirs[idx].dir, .{
                .node_id = idx + 1,
                .domain = domain,
                .peer_listen = loopback0,
                .ingress = ingress_plan,
                .credentials = &creds,
                .meta_voters = &v123,
                .shards = &.{},
                .tick_ms = 10,
            });
        }
        for (0..3) |i| {
            for (0..3) |j| {
                if (i != j) try nodes[i].?.addPeer(j + 1, nodes[j].?.peerAddress());
            }
        }
        for (0..3) |i| try nodes[i].?.awaitReady(10 * std.time.ns_per_s);

        const c = try sdk.Client.create(a, io, .{
            .endpoint = .{ .host = "127.0.0.1", .port = nodes[0].?.clientAddress().getPort(), .server_name = "localhost" },
            .trust = .{ .file = "testdata/client-tls/localhost.pem" },
            .credential = "ops-admin-secret",
            .expected_domain = domain,
            .expected_client = "ops-admin",
            .heap_bytes = 4 << 20,
            .active_calls = 4,
            .connections = 2,
            .frame_bytes = 256 * 1024,
            .worker_count = 1,
            .stack_bytes = try sdk.Client.stackBytes(1),
            .handshake_ns = 3 * std.time.ns_per_s,
            .drain_ns = 2 * std.time.ns_per_s,
            .certificate_bytes = 64 * 1024,
            .default_input_limit = 256 * 1024,
            .default_response_bytes = 256 * 1024,
            .default_deadline_ns = 15 * std.time.ns_per_s,
        });
        defer {
            c.close();
            c.join() catch {};
            c.destroy() catch {};
        }
        try c.awaitReady();

        const lr = try c.listCollectionsSync(.{ .domain = domain }, null);
        defer lr.release();
        try std.testing.expect(lr.value() == .collections);
        try std.testing.expectEqual(@as(usize, 1), lr.value().collections.collections.len);
        try std.testing.expectEqualStrings("book", lr.value().collections.collections[0].kind);
        try std.testing.expectEqual(@as(usize, 2), lr.value().collections.collections[0].shards.len);

        const sr = try c.searchSync(.{ .kinds = &.{"book"}, .query = .match_all, .mode = .fresh, .limit = 10 }, null);
        defer sr.release();
        try std.testing.expect(sr.value() == .search);
        try std.testing.expectEqual(@as(u64, 1), sr.value().search.count);
        try std.testing.expectEqualStrings("b1", sr.value().search.hits[0].key);
    }
}

fn extractSessionCookiePair(a: A, set_cookie: []const u8) ![]u8 {
    const semi = std.mem.indexOfScalar(u8, set_cookie, ';') orelse set_cookie.len;
    return a.dupe(u8, std.mem.trim(u8, set_cookie[0..semi], " \t"));
}

const LoginSession = struct {
    cookie_pair: []u8,
    csrf: []u8,
    hdr_with_csrf: []u8,
    hdr_no_csrf: []u8,

    fn deinit(self: @This(), alloc: A) void {
        alloc.free(self.cookie_pair);
        alloc.free(self.csrf);
        alloc.free(self.hdr_with_csrf);
        alloc.free(self.hdr_no_csrf);
    }
};

fn doLogin(alloc: A, client: *PersistentTcpClient, username: []const u8, password: []const u8) !LoginSession {
    const body = try std.fmt.allocPrint(alloc, "{{\"username\":\"{s}\",\"password\":\"{s}\"}}", .{ username, password });
    defer alloc.free(body);
    const r = try client.request("POST", "/v1/auth/login", "Content-Type: application/json\r\n", body);
    defer r.deinit(alloc);
    try std.testing.expectEqual(@as(u16, 200), r.status);
    const sc = r.headerValue("Set-Cookie") orelse return error.MissingSetCookie;
    try std.testing.expect(std.mem.indexOf(u8, sc, "HttpOnly") != null);
    try std.testing.expect(std.mem.indexOf(u8, sc, "SameSite=Strict") != null);
    const cookie_pair = try extractSessionCookiePair(alloc, sc);
    errdefer alloc.free(cookie_pair);

    var parsed = try std.json.parseFromSlice(std.json.Value, alloc, r.body, .{});
    defer parsed.deinit();
    const csrf = try alloc.dupe(u8, parsed.value.object.get("csrf_token").?.string);
    errdefer alloc.free(csrf);

    const hdr_with = try std.fmt.allocPrint(
        alloc,
        "Cookie: {s}\r\nX-CSRF-Token: {s}\r\nContent-Type: application/json\r\n",
        .{ cookie_pair, csrf },
    );
    errdefer alloc.free(hdr_with);
    const hdr_no = try std.fmt.allocPrint(
        alloc,
        "Cookie: {s}\r\nContent-Type: application/json\r\n",
        .{cookie_pair},
    );
    return .{
        .cookie_pair = cookie_pair,
        .csrf = csrf,
        .hdr_with_csrf = hdr_with,
        .hdr_no_csrf = hdr_no,
    };
}

test "ZS-330 3-node unified IAM/RBAC, Web cookie+CSRF auth, role separation, scoped API keys, audit log, reset, and cold restart" {
    const a = std.testing.allocator;
    const io = std.testing.io;

    const root_env = try envs.Environment.create(a, io, null);
    defer root_env.destroy() catch unreachable;

    var dirs = [_]std.testing.TmpDir{
        std.testing.tmpDir(.{}),
        std.testing.tmpDir(.{}),
        std.testing.tmpDir(.{}),
    };
    defer for (&dirs) |*d| d.cleanup();

    var gw_tmp = std.testing.tmpDir(.{});
    defer gw_tmp.cleanup();
    const gw_dir_path = try gw_tmp.dir.realPathFileAlloc(io, ".", a);
    defer a.free(gw_dir_path);

    var audit_paths: [3][]u8 = undefined;
    for (0..3) |i| {
        const dp = try dirs[i].dir.realPathFileAlloc(io, ".", a);
        defer a.free(dp);
        audit_paths[i] = try std.fmt.allocPrint(a, "{s}/audit.jsonl", .{dp});
    }
    defer for (audit_paths) |p| a.free(p);

    const domain: [16]u8 = @splat(0x30);
    const loopback0 = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
    const v123 = [_]t.NodeId{ 1, 2, 3 };
    const creds = [_]gw_config.Credential{
        .{
            .client = "gw-service",
            .management = true,
            .permissions = .{ .read = true, .write = true, .admin = true },
            .token_sha256 = sha256Hex("gw-service-secret"),
        },
    };
    const ingress_plan = ingress_mod.Plan{
        .listen = loopback0,
        .connections = 16,
        .call_budget = 64,
        .frame_bytes = 256 * 1024,
        .input_bytes = 512 * 1024,
        .response_bytes = 512 * 1024,
        .handshake_ns = 3 * std.time.ns_per_s,
        .drain_ns = 2 * std.time.ns_per_s,
        .certificate = "testdata/client-tls/localhost.pem",
        .private_key = "testdata/client-tls/localhost-key.pem",
        .certificate_bytes = 64 * 1024,
    };

    var created_api_key_id: ?[]u8 = null;
    defer if (created_api_key_id) |k| a.free(k);
    var created_api_key_secret: ?[]u8 = null;
    defer if (created_api_key_secret) |s| a.free(s);

    // =========================================================================
    // Phase 1: 3-node cluster + burnish-http (--require-auth) full IAM E2E
    // =========================================================================
    {
        var nodes: [3]?*ClusterNode = .{ null, null, null };
        defer for (&nodes) |*n| if (n.*) |ptr| ptr.destroy();

        for (0..3) |idx| {
            nodes[idx] = try ClusterNode.create(root_env, dirs[idx].dir, .{
                .node_id = idx + 1,
                .domain = domain,
                .peer_listen = loopback0,
                .ingress = ingress_plan,
                .credentials = &creds,
                .meta_voters = &v123,
                .shards = &.{},
                .audit_log_path = audit_paths[idx],
                .tick_ms = 10,
            });
        }
        for (0..3) |i| {
            for (0..3) |j| {
                if (i != j) try nodes[i].?.addPeer(j + 1, nodes[j].?.peerAddress());
            }
        }
        for (0..3) |i| try nodes[i].?.awaitReady(10 * std.time.ns_per_s);

        // Bootstrap initial `admin` (`superadmin`) idempotently.
        try std.testing.expect(try nodes[0].?.bootstrapInitialAdmin("AdminPass!2026", null));
        try std.testing.expect(!(try nodes[1].?.bootstrapInitialAdmin("IgnoredPass!99", null)));

        // Start `burnish-http` with `require_auth: true` connected to all 3 nodes.
        const cfg_path = try std.fmt.allocPrint(a, "{s}/gw.json", .{gw_dir_path});
        defer a.free(cfg_path);
        {
            var cfg_json: std.Io.Writer.Allocating = .init(a);
            defer cfg_json.deinit();
            try cfg_json.writer.print(
                \\{{
                \\  "listen": "127.0.0.1:0",
                \\  "endpoints": ["127.0.0.1:{d}", "127.0.0.1:{d}", "127.0.0.1:{d}"],
                \\  "server_name": "localhost",
                \\  "trust_file": "testdata/client-tls/localhost.pem",
                \\  "credential": "gw-service-secret",
                \\  "expected_client": "gw-service",
                \\  "require_auth": true,
                \\  "workers": 2,
                \\  "enable_playground": false
                \\}}
            , .{
                nodes[0].?.clientAddress().getPort(),
                nodes[1].?.clientAddress().getPort(),
                nodes[2].?.clientAddress().getPort(),
            });
            const cf = try std.Io.Dir.cwd().createFile(io, cfg_path, .{});
            defer cf.close(io);
            try cf.writePositionalAll(io, cfg_json.written(), 0);
        }

        var gw_child = try std.process.spawn(io, .{
            .argv = &.{ "zig-out/bin/burnish-http", cfg_path },
            .stdout = .pipe,
            .stderr = .ignore,
        });
        var gw_waited = false;
        defer if (!gw_waited) {
            if (gw_child.id) |pid| std.posix.kill(pid, .KILL) catch {};
            _ = gw_child.wait(io) catch {};
        };
        const gaddr = try readReadyAddress(io, gw_child.stdout.?, "ready http=");

        var http = try PersistentTcpClient.connect(a, io, gaddr);
        defer http.close();

        // 1. Unauthenticated checks: probes 200, API & /v1/auth/me 401.
        {
            const rh = try http.request("GET", "/healthz", "", "");
            defer rh.deinit(a);
            try std.testing.expectEqual(@as(u16, 200), rh.status);

            const rme = try http.request("GET", "/v1/auth/me", "", "");
            defer rme.deinit(a);
            try std.testing.expectEqual(@as(u16, 401), rme.status);

            const rc = try http.request("GET", "/v1/collections", "", "");
            defer rc.deinit(a);
            try std.testing.expectEqual(@as(u16, 401), rc.status);

            const rbad = try http.request("POST", "/v1/auth/login", "Content-Type: application/json\r\n", "{\"username\":\"admin\",\"password\":\"WrongPass!2026\"}");
            defer rbad.deinit(a);
            try std.testing.expectEqual(@as(u16, 401), rbad.status);
        }

        // 2. Superadmin login + `/v1/auth/me` + CSRF enforcement.
        const admin_sess = try doLogin(a, &http, "admin", "AdminPass!2026");
        defer admin_sess.deinit(a);
        {
            const rme = try http.request("GET", "/v1/auth/me", admin_sess.hdr_no_csrf, "");
            defer rme.deinit(a);
            try std.testing.expectEqual(@as(u16, 200), rme.status);
            try std.testing.expect(std.mem.indexOf(u8, rme.body, "\"principal\":\"user:admin\"") != null);
            try std.testing.expect(std.mem.indexOf(u8, rme.body, "\"csrf_token\":") != null);

            // Cookie mutation WITHOUT `X-CSRF-Token` -> 403 csrf_token_invalid!
            const r_nocsrf = try http.request(
                "PUT",
                "/v1/security/roles/log_writer",
                admin_sess.hdr_no_csrf,
                "{\"description\":\"Logs writer\",\"cluster_perms\":[\"cluster.monitor\",\"schema.read\"],\"kinds\":[{\"pattern\":\"logs-*\",\"actions\":[\"read\",\"write\"]}]}",
            );
            defer r_nocsrf.deinit(a);
            try std.testing.expectEqual(@as(u16, 403), r_nocsrf.status);
            try std.testing.expect(std.mem.indexOf(u8, r_nocsrf.body, "csrf_token_invalid") != null);

            // Cookie mutation WITH `X-CSRF-Token` -> 200!
            const r_role = try http.request(
                "PUT",
                "/v1/security/roles/log_writer",
                admin_sess.hdr_with_csrf,
                "{\"description\":\"Logs writer\",\"cluster_perms\":[\"cluster.monitor\",\"schema.read\"],\"kinds\":[{\"pattern\":\"logs-*\",\"actions\":[\"read\",\"write\"]}]}",
            );
            defer r_role.deinit(a);
            try std.testing.expectEqual(@as(u16, 200), r_role.status);

            // Built-in role is immutable -> 409!
            const r_bi = try http.request(
                "PUT",
                "/v1/security/roles/superadmin",
                admin_sess.hdr_with_csrf,
                "{\"description\":\"hack\",\"cluster_perms\":[],\"kinds\":[]}",
            );
            defer r_bi.deinit(a);
            try std.testing.expectEqual(@as(u16, 409), r_bi.status);
        }

        // 3. Provision role-separated users: `op1`, `sa1`, `sec1`, `lw1`, `vw1`.
        const user_specs = [_]struct { name: []const u8, body: []const u8 }{
            .{ .name = "op1", .body = "{\"password\":\"OpPass!2026\",\"enabled\":true,\"roles\":[\"operator\"]}" },
            .{ .name = "sa1", .body = "{\"password\":\"SaPass!2026\",\"enabled\":true,\"roles\":[\"schema_admin\"]}" },
            .{ .name = "sec1", .body = "{\"password\":\"SecPass!2026\",\"enabled\":true,\"roles\":[\"security_admin\"]}" },
            .{ .name = "lw1", .body = "{\"password\":\"LwPass!2026\",\"enabled\":true,\"roles\":[\"log_writer\"]}" },
            .{ .name = "vw1", .body = "{\"password\":\"VwPass!2026\",\"enabled\":true,\"roles\":[\"viewer\"]}" },
        };
        for (user_specs) |us| {
            const path = try std.fmt.allocPrint(a, "/v1/security/users/{s}", .{us.name});
            defer a.free(path);
            const ru = try http.request("PUT", path, admin_sess.hdr_with_csrf, us.body);
            defer ru.deinit(a);
            try std.testing.expectEqual(@as(u16, 200), ru.status);
        }

        // Last active superadmin anti-lockout (`DELETE` and `enabled: false` both return 409!).
        {
            const rd = try http.request("DELETE", "/v1/security/users/admin", admin_sess.hdr_with_csrf, "");
            defer rd.deinit(a);
            try std.testing.expectEqual(@as(u16, 409), rd.status);

            const rdis = try http.request("PUT", "/v1/security/users/admin", admin_sess.hdr_with_csrf, "{\"enabled\":false,\"roles\":[\"superadmin\"]}");
            defer rdis.deinit(a);
            try std.testing.expectEqual(@as(u16, 409), rdis.status);
        }

        // 4. `schema_admin` (`sa1`): creates collections, ZERO implicit customer data read or security access!
        const sa_sess = try doLogin(a, &http, "sa1", "SaPass!2026");
        defer sa_sess.deinit(a);
        {
            const col_body = "{\"shards\":2,\"replicas\":3,\"fields\":[{\"name\":\"msg\",\"type\":\"text\",\"indexed\":true,\"stored\":true}]}";
            const r1 = try http.request("PUT", "/v1/collections/logs-app", sa_sess.hdr_with_csrf, col_body);
            defer r1.deinit(a);
            try std.testing.expectEqual(@as(u16, 201), r1.status);

            const r2 = try http.request("PUT", "/v1/collections/secret", sa_sess.hdr_with_csrf, col_body);
            defer r2.deinit(a);
            try std.testing.expectEqual(@as(u16, 201), r2.status);

            const r_search_denied = try http.request("POST", "/v1/search", sa_sess.hdr_with_csrf, "{\"kinds\":[\"logs-app\"],\"query\":\"match_all\",\"mode\":\"fresh\"}");
            defer r_search_denied.deinit(a);
            try std.testing.expectEqual(@as(u16, 403), r_search_denied.status);

            const r_sec_denied = try http.request("GET", "/v1/security/users", sa_sess.hdr_no_csrf, "");
            defer r_sec_denied.deinit(a);
            try std.testing.expectEqual(@as(u16, 403), r_sec_denied.status);
        }

        // 5. `operator` (`op1`): can monitor routes/collections, CANNOT read docs, CANNOT create collections, CANNOT manage users!
        const op_sess = try doLogin(a, &http, "op1", "OpPass!2026");
        defer op_sess.deinit(a);
        {
            const r_rt = try http.request("GET", "/v1/routes", op_sess.hdr_no_csrf, "");
            defer r_rt.deinit(a);
            try std.testing.expectEqual(@as(u16, 200), r_rt.status);

            const r_cols = try http.request("GET", "/v1/collections", op_sess.hdr_no_csrf, "");
            defer r_cols.deinit(a);
            try std.testing.expectEqual(@as(u16, 200), r_cols.status);

            const r_search_denied = try http.request("POST", "/v1/search", op_sess.hdr_with_csrf, "{\"kinds\":[\"logs-app\"],\"query\":\"match_all\",\"mode\":\"fresh\"}");
            defer r_search_denied.deinit(a);
            try std.testing.expectEqual(@as(u16, 403), r_search_denied.status);

            const r_col_denied = try http.request("PUT", "/v1/collections/hack", op_sess.hdr_with_csrf, "{\"fields\":[{\"name\":\"x\",\"type\":\"text\"}]}");
            defer r_col_denied.deinit(a);
            try std.testing.expectEqual(@as(u16, 403), r_col_denied.status);

            const r_sec_denied = try http.request("GET", "/v1/security/users", op_sess.hdr_no_csrf, "");
            defer r_sec_denied.deinit(a);
            try std.testing.expectEqual(@as(u16, 403), r_sec_denied.status);
        }

        // 6. Custom `log_writer` (`lw1`): read+write on `logs-*` ONLY; NO `delete`, NO `secret`, NO schema manage!
        const lw_sess = try doLogin(a, &http, "lw1", "LwPass!2026");
        defer lw_sess.deinit(a);
        {
            const r_put = try http.request("PUT", "/v1/entities/logs-app/e1", lw_sess.hdr_with_csrf, "{\"fields\":{\"msg\":\"hello iam\"}}");
            defer r_put.deinit(a);
            try std.testing.expectEqual(@as(u16, 200), r_put.status);

            const r_get = try http.request("GET", "/v1/entities/logs-app/e1?mode=fresh", lw_sess.hdr_no_csrf, "");
            defer r_get.deinit(a);
            try std.testing.expectEqual(@as(u16, 200), r_get.status);

            const r_srch = try http.request("POST", "/v1/search", lw_sess.hdr_with_csrf, "{\"kinds\":[\"logs-app\"],\"query\":\"match_all\",\"mode\":\"fresh\"}");
            defer r_srch.deinit(a);
            try std.testing.expectEqual(@as(u16, 200), r_srch.status);
            try std.testing.expect(std.mem.indexOf(u8, r_srch.body, "\"count\":1") != null);

            // `delete` bit NOT granted on `log_writer` -> 403 on BOTH single DELETE and `/v1/bulk` delete!
            const r_del = try http.request("DELETE", "/v1/entities/logs-app/e1", lw_sess.hdr_with_csrf, "");
            defer r_del.deinit(a);
            try std.testing.expectEqual(@as(u16, 403), r_del.status);

            const r_bulk_del = try http.request(
                "POST",
                "/v1/bulk",
                lw_sess.hdr_with_csrf,
                "{\"items\":[{\"op\":\"delete\",\"kind\":\"logs-app\",\"key\":\"e1\"}]}",
            );
            defer r_bulk_del.deinit(a);
            try std.testing.expectEqual(@as(u16, 403), r_bulk_del.status);

            // `secret` kind NOT matched by `logs-*` -> 403!
            const r_sec_put = try http.request("PUT", "/v1/entities/secret/s1", lw_sess.hdr_with_csrf, "{\"fields\":{\"msg\":\"nope\"}}");
            defer r_sec_put.deinit(a);
            try std.testing.expectEqual(@as(u16, 403), r_sec_put.status);

            const r_sec_get = try http.request("GET", "/v1/entities/secret/s1?mode=fresh", lw_sess.hdr_no_csrf, "");
            defer r_sec_get.deinit(a);
            try std.testing.expectEqual(@as(u16, 403), r_sec_get.status);
        }

        // 7. `viewer` (`vw1`): can read `logs-app`, CANNOT write `logs-app`, CANNOT view users.
        const vw_sess = try doLogin(a, &http, "vw1", "VwPass!2026");
        defer vw_sess.deinit(a);
        {
            const r_ok = try http.request("GET", "/v1/entities/logs-app/e1?mode=fresh", vw_sess.hdr_no_csrf, "");
            defer r_ok.deinit(a);
            try std.testing.expectEqual(@as(u16, 200), r_ok.status);

            const r_w = try http.request("PUT", "/v1/entities/logs-app/e2", vw_sess.hdr_with_csrf, "{\"fields\":{\"msg\":\"denied\"}}");
            defer r_w.deinit(a);
            try std.testing.expectEqual(@as(u16, 403), r_w.status);

            const r_u = try http.request("GET", "/v1/security/users", vw_sess.hdr_no_csrf, "");
            defer r_u.deinit(a);
            try std.testing.expectEqual(@as(u16, 403), r_u.status);
        }

        // 8. `security_admin` (`sec1`): manages non-superadmin users/roles, blocked from superadmin escalation & customer data!
        const sec_sess = try doLogin(a, &http, "sec1", "SecPass!2026");
        defer sec_sess.deinit(a);
        {
            const r_ul = try http.request("GET", "/v1/security/users", sec_sess.hdr_no_csrf, "");
            defer r_ul.deinit(a);
            try std.testing.expectEqual(@as(u16, 200), r_ul.status);

            const r_esc1 = try http.request("PUT", "/v1/security/users/lw1", sec_sess.hdr_with_csrf, "{\"enabled\":true,\"roles\":[\"superadmin\"]}");
            defer r_esc1.deinit(a);
            try std.testing.expectEqual(@as(u16, 403), r_esc1.status);

            // Cannot synthesize full `all_cluster` superadmin by combining multiple built-in roles!
            const r_esc_union = try http.request(
                "PUT",
                "/v1/security/users/pwn",
                sec_sess.hdr_with_csrf,
                "{\"password\":\"PwnPass!2026\",\"enabled\":true,\"roles\":[\"operator\",\"schema_admin\",\"security_admin\"]}",
            );
            defer r_esc_union.deinit(a);
            try std.testing.expectEqual(@as(u16, 403), r_esc_union.status);

            // Cannot hijack/modify existing `superadmin` password!
            const r_esc2 = try http.request("PUT", "/v1/security/users/admin", sec_sess.hdr_with_csrf, "{\"password\":\"Hijacked!2026\",\"enabled\":true,\"roles\":[\"superadmin\"]}");
            defer r_esc2.deinit(a);
            try std.testing.expectEqual(@as(u16, 403), r_esc2.status);

            const r_data = try http.request("POST", "/v1/search", sec_sess.hdr_with_csrf, "{\"kinds\":[\"logs-app\"],\"query\":\"match_all\",\"mode\":\"fresh\"}");
            defer r_data.deinit(a);
            try std.testing.expectEqual(@as(u16, 403), r_data.status);

            // ZS-368: non-superadmin `security_admin` MUST NOT mint roles/users exceeding caller's bounds,
            // nor escalate via 2-role split synthesis, nor mutate/delete higher/peer roles/users!
            const r_evil_data = try http.request(
                "PUT",
                "/v1/security/roles/evil_data",
                sec_sess.hdr_with_csrf,
                "{\"description\":\"esc\",\"cluster_perms\":[],\"kinds\":[{\"pattern\":\"*\",\"actions\":[\"read\",\"write\",\"delete\"]}]}",
            );
            defer r_evil_data.deinit(a);
            try std.testing.expectEqual(@as(u16, 403), r_evil_data.status);

            const r_evil_op = try http.request(
                "PUT",
                "/v1/security/roles/evil_op",
                sec_sess.hdr_with_csrf,
                "{\"description\":\"esc\",\"cluster_perms\":[\"cluster.topology\"],\"kinds\":[]}",
            );
            defer r_evil_op.deinit(a);
            try std.testing.expectEqual(@as(u16, 403), r_evil_op.status);

            // Cannot assign built-in roles outside caller's bounds (`viewer`, `operator`).
            const r_pwn_v = try http.request(
                "PUT",
                "/v1/security/users/pwn_view",
                sec_sess.hdr_with_csrf,
                "{\"password\":\"PwnPass!2026\",\"enabled\":true,\"roles\":[\"viewer\"]}",
            );
            defer r_pwn_v.deinit(a);
            try std.testing.expectEqual(@as(u16, 403), r_pwn_v.status);

            // Cannot modify/delete user (`lw1`) or custom role (`log_writer`) exceeding caller's bounds.
            const r_mod_lw = try http.request(
                "PUT",
                "/v1/security/users/lw1",
                sec_sess.hdr_with_csrf,
                "{\"password\":\"HijackLw!2026\",\"enabled\":true,\"roles\":[\"log_writer\"]}",
            );
            defer r_mod_lw.deinit(a);
            try std.testing.expectEqual(@as(u16, 403), r_mod_lw.status);

            const r_del_lw = try http.request("DELETE", "/v1/security/users/lw1", sec_sess.hdr_with_csrf, "");
            defer r_del_lw.deinit(a);
            try std.testing.expectEqual(@as(u16, 403), r_del_lw.status);

            const r_del_lr = try http.request("DELETE", "/v1/security/roles/log_writer", sec_sess.hdr_with_csrf, "");
            defer r_del_lr.deinit(a);
            try std.testing.expectEqual(@as(u16, 403), r_del_lr.status);

            // 2-role split synthesis guard: even though `split_r` is empty (subset of `sec1`),
            // editing it to add `cluster.security` would push `split_u` (`operator` + `split_r`)
            // beyond `sec1`'s bounds -> 403!
            {
                const r_mk_sr = try http.request(
                    "PUT",
                    "/v1/security/roles/split_r",
                    admin_sess.hdr_with_csrf,
                    "{\"description\":\"empty\",\"cluster_perms\":[],\"kinds\":[]}",
                );
                defer r_mk_sr.deinit(a);
                try std.testing.expectEqual(@as(u16, 200), r_mk_sr.status);

                const r_mk_su = try http.request(
                    "PUT",
                    "/v1/security/users/split_u",
                    admin_sess.hdr_with_csrf,
                    "{\"password\":\"SplitPass!2026\",\"enabled\":true,\"roles\":[\"operator\",\"split_r\"]}",
                );
                defer r_mk_su.deinit(a);
                try std.testing.expectEqual(@as(u16, 200), r_mk_su.status);

                const r_split_esc = try http.request(
                    "PUT",
                    "/v1/security/roles/split_r",
                    sec_sess.hdr_with_csrf,
                    "{\"description\":\"synth\",\"cluster_perms\":[\"cluster.security\",\"audit.read\"],\"kinds\":[]}",
                );
                defer r_split_esc.deinit(a);
                try std.testing.expectEqual(@as(u16, 403), r_split_esc.status);

                const r_clean_su = try http.request("DELETE", "/v1/security/users/split_u", admin_sess.hdr_with_csrf, "");
                defer r_clean_su.deinit(a);
                try std.testing.expectEqual(@as(u16, 200), r_clean_su.status);

                const r_clean_sr = try http.request("DELETE", "/v1/security/roles/split_r", admin_sess.hdr_with_csrf, "");
                defer r_clean_sr.deinit(a);
                try std.testing.expectEqual(@as(u16, 200), r_clean_sr.status);
            }

            // Strictly-subset delegation + role deletion stripping `UserRecord.roles` (no resurrection on recreate).
            {
                const r_sub_r = try http.request(
                    "PUT",
                    "/v1/security/roles/sec_audit_only",
                    sec_sess.hdr_with_csrf,
                    "{\"description\":\"audit\",\"cluster_perms\":[\"audit.read\"],\"kinds\":[]}",
                );
                defer r_sub_r.deinit(a);
                try std.testing.expectEqual(@as(u16, 200), r_sub_r.status);

                const r_sub_u = try http.request(
                    "PUT",
                    "/v1/security/users/sec_sub",
                    sec_sess.hdr_with_csrf,
                    "{\"password\":\"SubPass!2026\",\"enabled\":true,\"roles\":[\"sec_audit_only\"]}",
                );
                defer r_sub_u.deinit(a);
                try std.testing.expectEqual(@as(u16, 200), r_sub_u.status);

                // Delete `sec_audit_only` -> strips it from `sec_sub.roles`.
                const r_sub_dr = try http.request("DELETE", "/v1/security/roles/sec_audit_only", sec_sess.hdr_with_csrf, "");
                defer r_sub_dr.deinit(a);
                try std.testing.expectEqual(@as(u16, 200), r_sub_dr.status);

                // Superadmin recreates `sec_audit_only` with data read: `sec_sub` MUST NOT resurrect access!
                const r_recreate = try http.request(
                    "PUT",
                    "/v1/security/roles/sec_audit_only",
                    admin_sess.hdr_with_csrf,
                    "{\"description\":\"recreated\",\"cluster_perms\":[],\"kinds\":[{\"pattern\":\"*\",\"actions\":[\"read\"]}]}",
                );
                defer r_recreate.deinit(a);
                try std.testing.expectEqual(@as(u16, 200), r_recreate.status);

                const sub_sess = try doLogin(a, &http, "sec_sub", "SubPass!2026");
                defer sub_sess.deinit(a);
                const r_no_resurrect = try http.request("GET", "/v1/entities/logs-app/e1?mode=fresh", sub_sess.hdr_no_csrf, "");
                defer r_no_resurrect.deinit(a);
                try std.testing.expectEqual(@as(u16, 403), r_no_resurrect.status);

                const r_cu = try http.request("DELETE", "/v1/security/users/sec_sub", admin_sess.hdr_with_csrf, "");
                defer r_cu.deinit(a);
                try std.testing.expectEqual(@as(u16, 200), r_cu.status);

                const r_cr = try http.request("DELETE", "/v1/security/roles/sec_audit_only", admin_sess.hdr_with_csrf, "");
                defer r_cr.deinit(a);
                try std.testing.expectEqual(@as(u16, 200), r_cr.status);
            }
        }

        // 9. Scoped API Key creation, privilege-escalation guard, HTTP & direct native 3-node auth, and INSTANT revocation!
        {
            // Escalation: `lw1` tries wildcard `*` or `delete` -> 403!
            const r_bad1 = try http.request("POST", "/v1/security/api-keys", lw_sess.hdr_with_csrf, "{\"name\":\"too-broad\",\"kinds\":[{\"pattern\":\"*\",\"actions\":[\"read\"]}]}");
            defer r_bad1.deinit(a);
            try std.testing.expectEqual(@as(u16, 403), r_bad1.status);

            const r_bad2 = try http.request("POST", "/v1/security/api-keys", lw_sess.hdr_with_csrf, "{\"name\":\"too-strong\",\"kinds\":[{\"pattern\":\"logs-app\",\"actions\":[\"delete\"]}]}");
            defer r_bad2.deinit(a);
            try std.testing.expectEqual(@as(u16, 403), r_bad2.status);

            // Valid strictly-subset key: read-only on `logs-app` -> 201 Created!
            const r_ok = try http.request("POST", "/v1/security/api-keys", lw_sess.hdr_with_csrf, "{\"name\":\"ci-reader\",\"kinds\":[{\"pattern\":\"logs-app\",\"actions\":[\"read\"]}]}");
            defer r_ok.deinit(a);
            try std.testing.expectEqual(@as(u16, 201), r_ok.status);
            var parsed = try std.json.parseFromSlice(std.json.Value, a, r_ok.body, .{});
            defer parsed.deinit();
            created_api_key_id = try a.dupe(u8, parsed.value.object.get("api_key").?.object.get("id").?.string);
            created_api_key_secret = try a.dupe(u8, parsed.value.object.get("secret").?.string);
            try std.testing.expectEqual(@as(usize, 32), created_api_key_id.?.len);
            try std.testing.expectEqual(@as(usize, 4 + 32 + 1 + 32), created_api_key_secret.?.len);
            try std.testing.expect(std.mem.startsWith(u8, created_api_key_secret.?, "brn_"));

            const key_hdr = try std.fmt.allocPrint(a, "Authorization: Bearer {s}\r\nContent-Type: application/json\r\n", .{created_api_key_secret.?});
            defer a.free(key_hdr);

            // Works over HTTP Gateway: read `logs-app` 200, write `logs-app` 403!
            const r_kget = try http.request("GET", "/v1/entities/logs-app/e1?mode=fresh", key_hdr, "");
            defer r_kget.deinit(a);
            try std.testing.expectEqual(@as(u16, 200), r_kget.status);

            const r_kput = try http.request("PUT", "/v1/entities/logs-app/e2", key_hdr, "{\"fields\":{\"msg\":\"denied\"}}");
            defer r_kput.deinit(a);
            try std.testing.expectEqual(@as(u16, 403), r_kput.status);

            // API keys MUST NEVER self-mint new API keys (blocks TTL laundering & revocation evasion) -> 403!
            const r_kself = try http.request("POST", "/v1/security/api-keys", key_hdr, "{\"name\":\"laundered\",\"kinds\":[{\"pattern\":\"logs-app\",\"actions\":[\"read\"]}]}");
            defer r_kself.deinit(a);
            try std.testing.expectEqual(@as(u16, 403), r_kself.status);

            // Works directly on native TLS protocol against follower node (`nodes[2]`)!
            {
                const nc = try sdk.Client.create(a, io, .{
                    .endpoint = .{ .host = "127.0.0.1", .port = nodes[2].?.clientAddress().getPort(), .server_name = "localhost" },
                    .trust = .{ .file = "testdata/client-tls/localhost.pem" },
                    .credential = created_api_key_secret.?,
                    .expected_domain = domain,
                    .heap_bytes = 4 << 20,
                    .active_calls = 4,
                    .connections = 1,
                    .frame_bytes = 64 * 1024,
                    .worker_count = 1,
                    .stack_bytes = try sdk.Client.stackBytes(1),
                    .handshake_ns = 3 * std.time.ns_per_s,
                    .drain_ns = 2 * std.time.ns_per_s,
                    .certificate_bytes = 64 * 1024,
                    .default_input_limit = 64 * 1024,
                    .default_response_bytes = 64 * 1024,
                    .default_deadline_ns = 10 * std.time.ns_per_s,
                });
                defer {
                    nc.close();
                    nc.join() catch {};
                    nc.destroy() catch {};
                }
                try nc.awaitReady();
                const sr = try nc.searchSync(.{ .kinds = &.{"logs-app"}, .query = .match_all, .mode = .fresh, .limit = 5 }, null);
                defer sr.release();
                try std.testing.expect(sr.value() == .search and sr.value().search.count == 1);
            }

            // Revoke API key -> INSTANT 401 on HTTP Gateway!
            const rev_path = try std.fmt.allocPrint(a, "/v1/security/api-keys/{s}", .{created_api_key_id.?});
            defer a.free(rev_path);
            const r_rev = try http.request("DELETE", rev_path, lw_sess.hdr_with_csrf, "");
            defer r_rev.deinit(a);
            try std.testing.expectEqual(@as(u16, 200), r_rev.status);

            const r_after = try http.request("GET", "/v1/entities/logs-app/e1?mode=fresh", key_hdr, "");
            defer r_after.deinit(a);
            try std.testing.expectEqual(@as(u16, 401), r_after.status);
        }

        // 10. Logout clears cookie (`Max-Age=0`).
        {
            const r_lo = try http.request("POST", "/v1/auth/logout", vw_sess.hdr_with_csrf, "");
            defer r_lo.deinit(a);
            try std.testing.expectEqual(@as(u16, 200), r_lo.status);
            const sc = r_lo.headerValue("Set-Cookie") orelse return error.MissingSetCookie;
            try std.testing.expect(std.mem.indexOf(u8, sc, "Max-Age=0") != null);
        }

        // 11. Audit log records real impersonated principals (`user:sa1`, `user:lw1`, `user:sec1`, `apikey:<id>`).
        {
            var combined: std.ArrayList(u8) = .empty;
            defer combined.deinit(a);
            for (0..3) |i| {
                nodes[i].?.audit.flush();
                const af = std.Io.Dir.cwd().openFile(io, audit_paths[i], .{}) catch continue;
                defer af.close(io);
                const flen = std.math.cast(usize, try af.length(io)) orelse continue;
                if (flen == 0) continue;
                const buf = try a.alloc(u8, flen);
                defer a.free(buf);
                _ = try af.readPositionalAll(io, buf, 0);
                try combined.appendSlice(a, buf);
            }
            const apikey_tag = try std.fmt.allocPrint(a, "\"principal\":\"apikey:{s}\"", .{created_api_key_id.?});
            defer a.free(apikey_tag);
            try std.testing.expect(std.mem.indexOf(u8, combined.items, "\"principal\":\"user:sa1\"") != null);
            try std.testing.expect(std.mem.indexOf(u8, combined.items, "\"principal\":\"user:lw1\"") != null);
            try std.testing.expect(std.mem.indexOf(u8, combined.items, "\"principal\":\"user:sec1\"") != null);
            try std.testing.expect(std.mem.indexOf(u8, combined.items, apikey_tag) != null);
        }

        // 12. Break-glass password reset from follower/peer (`nodes[1]`).
        try nodes[1].?.forceResetAdminPassword("admin", "ResetPass!2026");

        http.close();
        try std.posix.kill(gw_child.id.?, .TERM);
        const gw_term = try gw_child.wait(io);
        gw_waited = true;
        try std.testing.expect(gw_term.success());
    }

    // =========================================================================
    // Phase 2: Cold restart all 3 nodes -> IAM users/roles/revocations & reset password persist!
    // =========================================================================
    {
        var nodes: [3]?*ClusterNode = .{ null, null, null };
        defer for (&nodes) |*n| if (n.*) |ptr| ptr.destroy();

        for (0..3) |idx| {
            nodes[idx] = try ClusterNode.create(root_env, dirs[idx].dir, .{
                .node_id = idx + 1,
                .domain = domain,
                .peer_listen = loopback0,
                .ingress = ingress_plan,
                .credentials = &creds,
                .meta_voters = &v123,
                .shards = &.{},
                .tick_ms = 10,
            });
        }
        for (0..3) |i| {
            for (0..3) |j| {
                if (i != j) try nodes[i].?.addPeer(j + 1, nodes[j].?.peerAddress());
            }
        }
        for (0..3) |i| try nodes[i].?.awaitReady(10 * std.time.ns_per_s);

        const c = try sdk.Client.create(a, io, .{
            .endpoint = .{ .host = "127.0.0.1", .port = nodes[2].?.clientAddress().getPort(), .server_name = "localhost" },
            .trust = .{ .file = "testdata/client-tls/localhost.pem" },
            .credential = "gw-service-secret",
            .expected_domain = domain,
            .expected_client = "gw-service",
            .heap_bytes = 4 << 20,
            .active_calls = 4,
            .connections = 2,
            .frame_bytes = 256 * 1024,
            .worker_count = 1,
            .stack_bytes = try sdk.Client.stackBytes(1),
            .handshake_ns = 3 * std.time.ns_per_s,
            .drain_ns = 2 * std.time.ns_per_s,
            .certificate_bytes = 64 * 1024,
            .default_input_limit = 256 * 1024,
            .default_response_bytes = 256 * 1024,
            .default_deadline_ns = 15 * std.time.ns_per_s,
        });
        defer {
            c.close();
            c.join() catch {};
            c.destroy() catch {};
        }
        try c.awaitReady();

        // Old password fails, new reset password succeeds!
        const a_old = try c.iamAuthenticateSync(.{ .domain = domain, .kind = .password, .username = "admin", .secret = "AdminPass!2026" }, null);
        defer a_old.release();
        try std.testing.expect(a_old.value() == .iam_auth and !a_old.value().iam_auth.authenticated);

        const a_new = try c.iamAuthenticateSync(.{ .domain = domain, .kind = .password, .username = "admin", .secret = "ResetPass!2026" }, null);
        defer a_new.release();
        try std.testing.expect(a_new.value() == .iam_auth and a_new.value().iam_auth.authenticated);

        // Custom user `lw1` persists & revoked API key remains rejected!
        const a_lw = try c.iamAuthenticateSync(.{ .domain = domain, .kind = .password, .username = "lw1", .secret = "LwPass!2026" }, null);
        defer a_lw.release();
        try std.testing.expect(a_lw.value() == .iam_auth and a_lw.value().iam_auth.authenticated);

        const a_key = try c.iamAuthenticateSync(.{ .domain = domain, .kind = .api_key, .secret = created_api_key_secret.? }, null);
        defer a_key.release();
        try std.testing.expect(a_key.value() == .iam_auth and !a_key.value().iam_auth.authenticated);
    }
}

test "ZS-331 3-node E2E: cluster overview, unified jobs, backups listing, audit/slow logs, OpenAPI 3.1, and DSL diagnostics" {
    const a = std.testing.allocator;
    const io = std.testing.io;

    const root_env = try envs.Environment.create(a, io, null);
    defer root_env.destroy() catch unreachable;

    var dirs = [_]std.testing.TmpDir{ std.testing.tmpDir(.{}), std.testing.tmpDir(.{}), std.testing.tmpDir(.{}) };
    defer for (&dirs) |*d| d.cleanup();
    var backup_tmp = std.testing.tmpDir(.{});
    defer backup_tmp.cleanup();
    const backup_dir_path = try backup_tmp.dir.realPathFileAlloc(io, ".", a);
    defer a.free(backup_dir_path);

    const domain: [16]u8 = @splat(0x73);
    const v123 = [_]t.NodeId{ 1, 2, 3 };
    const loopback0 = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
    const ingress_plan = ingress_mod.Plan{
        .listen = loopback0,
        .connections = 16,
        .call_budget = 64,
        .frame_bytes = 256 * 1024,
        .input_bytes = 512 * 1024,
        .response_bytes = 512 * 1024,
        .handshake_ns = 3 * std.time.ns_per_s,
        .drain_ns = 2 * std.time.ns_per_s,
        .certificate = "testdata/client-tls/localhost.pem",
        .private_key = "testdata/client-tls/localhost-key.pem",
        .certificate_bytes = 64 * 1024,
    };
    const creds = [_]gw_config.Credential{
        .{
            .client = "gw-service",
            .management = true,
            .permissions = .{ .read = true, .write = true, .admin = true },
            .token_sha256 = sha256Hex("gw-service-secret"),
        },
    };

    var nodes: [3]?*ClusterNode = .{ null, null, null };
    defer for (&nodes) |*n| if (n.*) |ptr| ptr.destroy();

    for (0..3) |idx| {
        nodes[idx] = try ClusterNode.create(root_env, dirs[idx].dir, .{
            .node_id = idx + 1,
            .domain = domain,
            .peer_listen = loopback0,
            .ingress = ingress_plan,
            .credentials = &creds,
            .meta_voters = &v123,
            .shards = &.{},
            .tick_ms = 10,
            // 1 us threshold guarantees real slow_query & slow_write records populate ObsLog recent ring.
            .slow_query_us = 1,
            .slow_write_us = 1,
        });
    }
    for (0..3) |i| {
        for (0..3) |j| {
            if (i != j) try nodes[i].?.addPeer(j + 1, nodes[j].?.peerAddress());
        }
    }
    for (0..3) |i| try nodes[i].?.awaitReady(10 * std.time.ns_per_s);

    var gen_buf: [24]u8 = undefined;
    _ = try nodes[0].?.bootstrapInitialAdmin("AdminPass!2026", &gen_buf);

    var gw_tmp = std.testing.tmpDir(.{});
    defer gw_tmp.cleanup();
    const gw_dir_path = try gw_tmp.dir.realPathFileAlloc(io, ".", a);
    defer a.free(gw_dir_path);
    const cfg_path = try std.fmt.allocPrint(a, "{s}/gw.json", .{gw_dir_path});
    defer a.free(cfg_path);
    {
        var cfg_json: std.Io.Writer.Allocating = .init(a);
        defer cfg_json.deinit();
        try cfg_json.writer.print(
            \\{{
            \\  "listen": "127.0.0.1:0",
            \\  "endpoints": ["127.0.0.1:{d}", "127.0.0.1:{d}", "127.0.0.1:{d}"],
            \\  "server_name": "localhost",
            \\  "trust_file": "testdata/client-tls/localhost.pem",
            \\  "credential": "gw-service-secret",
            \\  "expected_client": "gw-service",
            \\  "require_auth": true,
            \\  "workers": 2,
            \\  "enable_playground": false
            \\}}
        , .{
            nodes[0].?.clientAddress().getPort(),
            nodes[1].?.clientAddress().getPort(),
            nodes[2].?.clientAddress().getPort(),
        });
        const cf = try std.Io.Dir.cwd().createFile(io, cfg_path, .{});
        defer cf.close(io);
        try cf.writePositionalAll(io, cfg_json.written(), 0);
    }

    var gw_child = try std.process.spawn(io, .{
        .argv = &.{ "zig-out/bin/burnish-http", cfg_path },
        .stdout = .pipe,
        .stderr = .ignore,
    });
    var gw_waited = false;
    defer if (!gw_waited) {
        if (gw_child.id) |pid| std.posix.kill(pid, .KILL) catch {};
        _ = gw_child.wait(io) catch {};
    };
    const gaddr = try readReadyAddress(io, gw_child.stdout.?, "ready http=");

    var http = try PersistentTcpClient.connect(a, io, gaddr);
    defer http.close();

    // 1. Public `GET /openapi.json` (unauthenticated) returns valid OpenAPI 3.1.0 JSON.
    {
        const r_oa = try http.request("GET", "/openapi.json", "", "");
        defer r_oa.deinit(a);
        try std.testing.expectEqual(@as(u16, 200), r_oa.status);
        var parsed = try std.json.parseFromSlice(std.json.Value, a, r_oa.body, .{});
        defer parsed.deinit();
        try std.testing.expectEqualStrings("3.1.0", parsed.value.object.get("openapi").?.string);
        try std.testing.expect(parsed.value.object.get("paths").?.object.get("/v1/admin/cluster") != null);
    }

    // 2. Login as superadmin, create `viewer` and `security_admin` users, create 2-shard collection, write, search, by_query, backup.
    const admin_sess = try doLogin(a, &http, "admin", "AdminPass!2026");
    defer admin_sess.deinit(a);

    {
        const r_uv = try http.request("PUT", "/v1/security/users/vw1", admin_sess.hdr_with_csrf, "{\"password\":\"VwPass!2026\",\"enabled\":true,\"roles\":[\"viewer\"]}");
        defer r_uv.deinit(a);
        try std.testing.expectEqual(@as(u16, 200), r_uv.status);

        const r_us = try http.request("PUT", "/v1/security/users/sec1", admin_sess.hdr_with_csrf, "{\"password\":\"SecPass!2026\",\"enabled\":true,\"roles\":[\"security_admin\"]}");
        defer r_us.deinit(a);
        try std.testing.expectEqual(@as(u16, 200), r_us.status);

        const r_dr = try http.request("PUT", "/v1/security/roles/data_only", admin_sess.hdr_with_csrf, "{\"description\":\"Data only\",\"cluster_perms\":[],\"kinds\":[{\"pattern\":\"article\",\"actions\":[\"read\"]}]}");
        defer r_dr.deinit(a);
        try std.testing.expectEqual(@as(u16, 200), r_dr.status);

        const r_sa = try http.request("PUT", "/v1/security/users/du1", admin_sess.hdr_with_csrf, "{\"password\":\"DuPass!2026\",\"enabled\":true,\"roles\":[\"data_only\"]}");
        defer r_sa.deinit(a);
        try std.testing.expectEqual(@as(u16, 200), r_sa.status);

        const r_col = try http.request(
            "PUT",
            "/v1/collections/article",
            admin_sess.hdr_with_csrf,
            "{\"shards\":2,\"replicas\":3,\"fields\":[{\"name\":\"title\",\"type\":\"text\",\"indexed\":true,\"stored\":true}]}",
        );
        defer r_col.deinit(a);
        try std.testing.expectEqual(@as(u16, 201), r_col.status);

        const r_put1 = try http.request("PUT", "/v1/entities/article/doc-1", admin_sess.hdr_with_csrf, "{\"fields\":{\"title\":\"burnish observability\"}}");
        defer r_put1.deinit(a);
        try std.testing.expectEqual(@as(u16, 200), r_put1.status);

        const r_put2 = try http.request("PUT", "/v1/entities/article/doc-2", admin_sess.hdr_with_csrf, "{\"fields\":{\"title\":\"delete me soon\"}}");
        defer r_put2.deinit(a);
        try std.testing.expectEqual(@as(u16, 200), r_put2.status);

        const r_srch = try http.request("POST", "/v1/search", admin_sess.hdr_with_csrf, "{\"kinds\":[\"article\"],\"query\":\"match_all\",\"mode\":\"fresh\"}");
        defer r_srch.deinit(a);
        try std.testing.expectEqual(@as(u16, 200), r_srch.status);

        const r_bq = try http.request(
            "POST",
            "/v1/_delete_by_query?wait_terminal=true",
            admin_sess.hdr_with_csrf,
            "{\"kinds\":[\"article\"],\"query\":{\"term\":{\"field\":\"title\",\"value\":\"soon\"}},\"mode\":\"fresh\",\"wait_terminal\":true}",
        );
        defer r_bq.deinit(a);
        try std.testing.expectEqual(@as(u16, 200), r_bq.status);

        const bck_body = try std.fmt.allocPrint(a, "{{\"repo_path\":\"{s}\",\"wait_terminal\":true}}", .{backup_dir_path});
        defer a.free(bck_body);
        const r_bck = try http.request("POST", "/v1/admin/backup", admin_sess.hdr_with_csrf, bck_body);
        defer r_bck.deinit(a);
        try std.testing.expectEqual(@as(u16, 200), r_bck.status);
    }

    const vw_sess = try doLogin(a, &http, "vw1", "VwPass!2026");
    defer vw_sess.deinit(a);
    const sec_sess = try doLogin(a, &http, "sec1", "SecPass!2026");
    defer sec_sess.deinit(a);
    const du_sess = try doLogin(a, &http, "du1", "DuPass!2026");
    defer du_sess.deinit(a);

    // 3. `GET /v1/admin/cluster`: data_only 403 (lacks cluster.monitor), viewer 200 (green, 3 alive nodes, 2 shards, latency + 3-pool memory).
    {
        const r_denied = try http.request("GET", "/v1/admin/cluster", du_sess.hdr_no_csrf, "");
        defer r_denied.deinit(a);
        try std.testing.expectEqual(@as(u16, 403), r_denied.status);

        const r_jdenied = try http.request("GET", "/v1/admin/jobs", du_sess.hdr_no_csrf, "");
        defer r_jdenied.deinit(a);
        try std.testing.expectEqual(@as(u16, 403), r_jdenied.status);

        const r_ov = try http.request("GET", "/v1/admin/cluster", vw_sess.hdr_no_csrf, "");
        defer r_ov.deinit(a);
        try std.testing.expectEqual(@as(u16, 200), r_ov.status);
        var parsed = try std.json.parseFromSlice(std.json.Value, a, r_ov.body, .{});
        defer parsed.deinit();
        const root = parsed.value.object;
        try std.testing.expectEqualStrings("green", root.get("status").?.string);
        const jnodes = root.get("nodes").?.array.items;
        try std.testing.expectEqual(@as(usize, 3), jnodes.len);
        var total_search_cnt: i64 = 0;
        var total_write_cnt: i64 = 0;
        for (jnodes) |jn| {
            const o = jn.object;
            try std.testing.expect(o.get("alive").?.bool);
            try std.testing.expect(o.get("ready").?.bool);
            try std.testing.expect(o.get("memory").?.object.get("data_limit").?.integer > 0);
            try std.testing.expectEqualStrings("normal", o.get("disk").?.object.get("stage").?.string);
            total_search_cnt += o.get("latency").?.object.get("search").?.object.get("count").?.integer;
            total_write_cnt += o.get("latency").?.object.get("write").?.object.get("count").?.integer;
        }
        try std.testing.expect(total_search_cnt >= 1);
        try std.testing.expect(total_write_cnt >= 2);
        const jshards = root.get("shards").?.array.items;
        try std.testing.expectEqual(@as(usize, 2), jshards.len);
        var docs_sum: i64 = 0;
        for (jshards) |js| {
            const so = js.object;
            try std.testing.expectEqualStrings("article", so.get("kind").?.string);
            try std.testing.expect(so.get("leader").?.integer > 0);
            try std.testing.expect(!so.get("fenced").?.bool);
            docs_sum += so.get("live_docs").?.integer;
        }
        try std.testing.expectEqual(@as(i64, 1), docs_sum);
    }

    // 4. `GET /v1/admin/jobs`: viewer 200 with both `backup` and `by_query` tasks visible.
    {
        const r_jobs = try http.request("GET", "/v1/admin/jobs", vw_sess.hdr_no_csrf, "");
        defer r_jobs.deinit(a);
        try std.testing.expectEqual(@as(u16, 200), r_jobs.status);
        var parsed = try std.json.parseFromSlice(std.json.Value, a, r_jobs.body, .{});
        defer parsed.deinit();
        var saw_backup = false;
        var saw_bq = false;
        for (parsed.value.object.get("jobs").?.array.items) |ji| {
            const jt = ji.object.get("type").?.string;
            if (std.mem.eql(u8, jt, "backup")) saw_backup = true;
            if (std.mem.eql(u8, jt, "by_query")) saw_bq = true;
        }
        try std.testing.expect(saw_backup);
        try std.testing.expect(saw_bq);
    }

    // 5. `GET /v1/admin/backups?repo=...`: viewer 403, missing repo 400, admin 200 with 1 verified manifest.
    {
        const bck_q = try std.fmt.allocPrint(a, "/v1/admin/backups?repo={s}", .{backup_dir_path});
        defer a.free(bck_q);

        const r_vden = try http.request("GET", bck_q, vw_sess.hdr_no_csrf, "");
        defer r_vden.deinit(a);
        try std.testing.expectEqual(@as(u16, 403), r_vden.status);

        const r_missing = try http.request("GET", "/v1/admin/backups", admin_sess.hdr_no_csrf, "");
        defer r_missing.deinit(a);
        try std.testing.expectEqual(@as(u16, 400), r_missing.status);

        const r_ok = try http.request("GET", bck_q, admin_sess.hdr_no_csrf, "");
        defer r_ok.deinit(a);
        try std.testing.expectEqual(@as(u16, 200), r_ok.status);
        var parsed = try std.json.parseFromSlice(std.json.Value, a, r_ok.body, .{});
        defer parsed.deinit();
        const blist = parsed.value.object.get("backups").?.array.items;
        try std.testing.expectEqual(@as(usize, 1), blist.len);
        try std.testing.expectEqual(@as(i64, 2), blist[0].object.get("shards").?.integer);
        try std.testing.expectEqualStrings("article", blist[0].object.get("kinds").?.array.items[0].string);
    }

    // 6. `GET /v1/admin/logs/audit` & `/v1/admin/logs/slow`: viewer 403, security_admin 200 with real entries.
    {
        const r_vden = try http.request("GET", "/v1/admin/logs/audit?limit=20", vw_sess.hdr_no_csrf, "");
        defer r_vden.deinit(a);
        try std.testing.expectEqual(@as(u16, 403), r_vden.status);

        const r_badlim = try http.request("GET", "/v1/admin/logs/audit?limit=0", sec_sess.hdr_no_csrf, "");
        defer r_badlim.deinit(a);
        try std.testing.expectEqual(@as(u16, 400), r_badlim.status);

        const r_aud = try http.request("GET", "/v1/admin/logs/audit?limit=50", sec_sess.hdr_no_csrf, "");
        defer r_aud.deinit(a);
        try std.testing.expectEqual(@as(u16, 200), r_aud.status);
        var pa = try std.json.parseFromSlice(std.json.Value, a, r_aud.body, .{});
        defer pa.deinit();
        try std.testing.expectEqualStrings("audit", pa.value.object.get("stream").?.string);
        try std.testing.expect(pa.value.object.get("entries").?.array.items.len >= 1);

        const r_slow = try http.request("GET", "/v1/admin/logs/slow?limit=50", sec_sess.hdr_no_csrf, "");
        defer r_slow.deinit(a);
        try std.testing.expectEqual(@as(u16, 200), r_slow.status);
        var ps = try std.json.parseFromSlice(std.json.Value, a, r_slow.body, .{});
        defer ps.deinit();
        try std.testing.expectEqualStrings("slow", ps.value.object.get("stream").?.string);
        var saw_slow_query = false;
        for (ps.value.object.get("entries").?.array.items) |ent| {
            if (ent.object.get("event")) |ev| {
                if (std.mem.eql(u8, ev.string, "slow_query")) saw_slow_query = true;
            }
        }
        try std.testing.expect(saw_slow_query);
    }

    // 7. Detailed DSL error diagnostics on `POST /v1/search`.
    {
        const r_bad1 = try http.request(
            "POST",
            "/v1/search",
            admin_sess.hdr_with_csrf,
            "{\"query\":{\"bool\":{\"must\":[],\"bogus\":[]}}}",
        );
        defer r_bad1.deinit(a);
        try std.testing.expectEqual(@as(u16, 400), r_bad1.status);
        var p1 = try std.json.parseFromSlice(std.json.Value, a, r_bad1.body, .{});
        defer p1.deinit();
        try std.testing.expectEqualStrings("query.bool.bogus", p1.value.object.get("path").?.string);
        try std.testing.expect(std.mem.indexOf(u8, p1.value.object.get("detail").?.string, "unknown key 'bogus'") != null);

        const r_bad2 = try http.request("POST", "/v1/search", admin_sess.hdr_with_csrf, "{\"limit\":\"not-a-num\"}");
        defer r_bad2.deinit(a);
        try std.testing.expectEqual(@as(u16, 400), r_bad2.status);
        var p2 = try std.json.parseFromSlice(std.json.Value, a, r_bad2.body, .{});
        defer p2.deinit();
        try std.testing.expectEqualStrings("limit", p2.value.object.get("path").?.string);
        try std.testing.expect(std.mem.indexOf(u8, p2.value.object.get("detail").?.string, "expected unsigned 64-bit integer") != null);
    }

    // 8. Stop node 3 -> `GET /v1/admin/cluster` degrades gracefully to `yellow` with 2 alive & 1 offline node!
    {
        nodes[2].?.destroy();
        nodes[2] = null;

        const r_deg = try http.request("GET", "/v1/admin/cluster", vw_sess.hdr_no_csrf, "");
        defer r_deg.deinit(a);
        try std.testing.expectEqual(@as(u16, 200), r_deg.status);
        var pd = try std.json.parseFromSlice(std.json.Value, a, r_deg.body, .{});
        defer pd.deinit();
        try std.testing.expectEqualStrings("yellow", pd.value.object.get("status").?.string);
        var alive_cnt: usize = 0;
        var dead_cnt: usize = 0;
        for (pd.value.object.get("nodes").?.array.items) |jn| {
            if (jn.object.get("alive").?.bool) alive_cnt += 1 else dead_cnt += 1;
        }
        try std.testing.expectEqual(@as(usize, 2), alive_cnt);
        try std.testing.expectEqual(@as(usize, 1), dead_cnt);
    }

    http.close();
    try std.posix.kill(gw_child.id.?, .TERM);
    const gw_term = try gw_child.wait(io);
    gw_waited = true;
    try std.testing.expect(gw_term.success());
}

test "ZS-332 E2E: burnish-http --console-dir SPA serving, security confinement, API isolation, and Playground fallback" {
    const a = std.testing.allocator;
    const io = std.testing.io;

    const root_env = try envs.Environment.create(a, io, null);
    defer root_env.destroy() catch unreachable;

    var node_tmp = std.testing.tmpDir(.{});
    defer node_tmp.cleanup();

    const domain: [16]u8 = @splat(0x74);
    const v1 = [_]t.NodeId{1};
    const loopback0 = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
    const ingress_plan = ingress_mod.Plan{
        .listen = loopback0,
        .connections = 16,
        .call_budget = 64,
        .frame_bytes = 256 * 1024,
        .input_bytes = 512 * 1024,
        .response_bytes = 512 * 1024,
        .handshake_ns = 3 * std.time.ns_per_s,
        .drain_ns = 2 * std.time.ns_per_s,
        .certificate = "testdata/client-tls/localhost.pem",
        .private_key = "testdata/client-tls/localhost-key.pem",
        .certificate_bytes = 64 * 1024,
    };
    const creds = [_]gw_config.Credential{
        .{
            .client = "gw-service",
            .management = true,
            .permissions = .{ .read = true, .write = true, .admin = true },
            .token_sha256 = sha256Hex("gw-service-secret"),
        },
    };

    const node = try ClusterNode.create(root_env, node_tmp.dir, .{
        .node_id = 1,
        .domain = domain,
        .peer_listen = loopback0,
        .ingress = ingress_plan,
        .credentials = &creds,
        .meta_voters = &v1,
        .shards = &.{},
        .tick_ms = 10,
    });
    defer node.destroy();
    try node.awaitReady(10 * std.time.ns_per_s);

    var gen_buf: [24]u8 = undefined;
    _ = try node.bootstrapInitialAdmin("AdminPass!2026", &gen_buf);

    // Deterministic self-contained console fixture (independent of `ui/dist`).
    var fixture_tmp = std.testing.tmpDir(.{});
    defer fixture_tmp.cleanup();
    try fixture_tmp.dir.writeFile(io, .{ .sub_path = "secret.txt", .data = "TOP_SECRET" });
    try fixture_tmp.dir.createDirPath(io, "console/assets");
    try fixture_tmp.dir.writeFile(io, .{
        .sub_path = "console/index.html",
        .data = "<!doctype html><html><title>Burnish Console</title></html>",
    });
    try fixture_tmp.dir.writeFile(io, .{
        .sub_path = "console/assets/app-abc123.js",
        .data = "console.log('burnish');",
    });
    try fixture_tmp.dir.symLink(io, "../secret.txt", "console/escape.txt", .{});

    const fixture_path = try fixture_tmp.dir.realPathFileAlloc(io, ".", a);
    defer a.free(fixture_path);
    const console_path = try std.fmt.allocPrint(a, "{s}/console", .{fixture_path});
    defer a.free(console_path);
    const cfg_path = try std.fmt.allocPrint(a, "{s}/gw.json", .{fixture_path});
    defer a.free(cfg_path);

    {
        var cfg_json: std.Io.Writer.Allocating = .init(a);
        defer cfg_json.deinit();
        try cfg_json.writer.print(
            \\{{
            \\  "listen": "127.0.0.1:0",
            \\  "endpoints": ["127.0.0.1:{d}"],
            \\  "server_name": "localhost",
            \\  "trust_file": "testdata/client-tls/localhost.pem",
            \\  "credential": "gw-service-secret",
            \\  "expected_client": "gw-service",
            \\  "require_auth": true,
            \\  "workers": 2,
            \\  "enable_playground": true
            \\}}
        , .{node.clientAddress().getPort()});
        const cf = try std.Io.Dir.cwd().createFile(io, cfg_path, .{});
        defer cf.close(io);
        try cf.writePositionalAll(io, cfg_json.written(), 0);
    }

    // Part 1: `--console-dir` enabled -> serves SPA + hashed assets, blocks traversal/symlink, preserves `/v1/*` JSON errors.
    {
        var gw_child = try std.process.spawn(io, .{
            .argv = &.{ "zig-out/bin/burnish-http", cfg_path, "--console-dir", console_path },
            .stdout = .pipe,
            .stderr = .ignore,
        });
        var gw_waited = false;
        defer if (!gw_waited) {
            if (gw_child.id) |pid| std.posix.kill(pid, .KILL) catch {};
            _ = gw_child.wait(io) catch {};
        };
        const gaddr = try readReadyAddress(io, gw_child.stdout.?, "ready http=");

        var http = try PersistentTcpClient.connect(a, io, gaddr);
        defer http.close();

        // Unauthenticated `GET /` serves console index.html with `no-store` & strict CSP.
        {
            const r = try http.request("GET", "/", "", "");
            defer r.deinit(a);
            try std.testing.expectEqual(@as(u16, 200), r.status);
            try std.testing.expect(std.mem.indexOf(u8, r.body, "<title>Burnish Console</title>") != null);
            const ct = r.headerValue("Content-Type") orelse return error.MissingContentType;
            try std.testing.expect(std.mem.indexOf(u8, ct, "text/html") != null);
            const cc = r.headerValue("Cache-Control") orelse return error.MissingCacheControl;
            try std.testing.expect(std.mem.indexOf(u8, cc, "no-store") != null);
            const csp = r.headerValue("Content-Security-Policy") orelse return error.MissingCsp;
            try std.testing.expect(std.mem.indexOf(u8, csp, "script-src 'self'") != null);
        }

        // Unauthenticated extensionless SPA routes fall back to index.html.
        for ([_][]const u8{ "/collections", "/workbench/article?q=test", "/security" }) |spa_path| {
            const r = try http.request("GET", spa_path, "", "");
            defer r.deinit(a);
            try std.testing.expectEqual(@as(u16, 200), r.status);
            try std.testing.expect(std.mem.indexOf(u8, r.body, "<title>Burnish Console</title>") != null);
        }

        // Hashed JS asset served with immutable caching.
        {
            const r = try http.request("GET", "/assets/app-abc123.js", "", "");
            defer r.deinit(a);
            try std.testing.expectEqual(@as(u16, 200), r.status);
            try std.testing.expectEqualStrings("console.log('burnish');", r.body);
            const ct = r.headerValue("Content-Type") orelse return error.MissingContentType;
            try std.testing.expect(std.mem.indexOf(u8, ct, "application/javascript") != null);
            const cc = r.headerValue("Cache-Control") orelse return error.MissingCacheControl;
            try std.testing.expect(std.mem.indexOf(u8, cc, "immutable") != null);
        }

        // Missing asset with file extension MUST return 404 (not index.html).
        {
            const r = try http.request("GET", "/assets/missing.js", "", "");
            defer r.deinit(a);
            try std.testing.expectEqual(@as(u16, 404), r.status);
            try std.testing.expect(std.mem.indexOf(u8, r.body, "Burnish Console") == null);
        }

        // Traversal & symlink escape attempts MUST be rejected with 400 (never leak TOP_SECRET).
        for ([_][]const u8{ "/../secret.txt", "/%2e%2e/secret.txt", "/escape.txt" }) |bad_path| {
            const r = try http.request("GET", bad_path, "", "");
            defer r.deinit(a);
            try std.testing.expectEqual(@as(u16, 400), r.status);
            try std.testing.expect(std.mem.indexOf(u8, r.body, "TOP_SECRET") == null);
        }

        // `/v1/*` API boundary is strictly preserved (unauthenticated -> 401; authenticated unknown -> 404 JSON).
        {
            const r_unauth = try http.request("GET", "/v1/collections", "", "");
            defer r_unauth.deinit(a);
            try std.testing.expectEqual(@as(u16, 401), r_unauth.status);
            try std.testing.expect(std.mem.indexOf(u8, r_unauth.body, "Burnish Console") == null);

            const admin_sess = try doLogin(a, &http, "admin", "AdminPass!2026");
            defer admin_sess.deinit(a);
            const r_404 = try http.request("GET", "/v1/nonexistent", admin_sess.hdr_no_csrf, "");
            defer r_404.deinit(a);
            try std.testing.expectEqual(@as(u16, 404), r_404.status);
            try std.testing.expect(std.mem.indexOf(u8, r_404.body, "\"not_found\"") != null);
        }

        http.close();
        try std.posix.kill(gw_child.id.?, .TERM);
        const gw_term = try gw_child.wait(io);
        gw_waited = true;
        try std.testing.expect(gw_term.success());
    }

    // Part 2: `--console-dir` omitted with `enable_playground: true` preserves legacy Playground fallback.
    {
        var gw_child = try std.process.spawn(io, .{
            .argv = &.{ "zig-out/bin/burnish-http", cfg_path },
            .stdout = .pipe,
            .stderr = .ignore,
        });
        var gw_waited = false;
        defer if (!gw_waited) {
            if (gw_child.id) |pid| std.posix.kill(pid, .KILL) catch {};
            _ = gw_child.wait(io) catch {};
        };
        const gaddr = try readReadyAddress(io, gw_child.stdout.?, "ready http=");

        var http = try PersistentTcpClient.connect(a, io, gaddr);
        defer http.close();

        const r = try http.request("GET", "/", "", "");
        defer r.deinit(a);
        try std.testing.expectEqual(@as(u16, 200), r.status);
        try std.testing.expect(std.mem.indexOf(u8, r.body, "Burnish Console") == null);
        try std.testing.expect(std.mem.indexOf(u8, r.body, "<!doctype html>") != null or std.mem.indexOf(u8, r.body, "<!DOCTYPE html>") != null);

        http.close();
        try std.posix.kill(gw_child.id.?, .TERM);
        const gw_term = try gw_child.wait(io);
        gw_waited = true;
        try std.testing.expect(gw_term.success());
    }
}
