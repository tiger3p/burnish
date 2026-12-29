//! End-to-End Verification Suite for `[GA-OBS-1]` (`ZS-296`):
//! 1. Prometheus 0.0.4 text exposition & lock-free `LatencyHistogram` invariants:
//!    strict `le` bucket monotonicity (`b_0 <= ... <= +Inf == _count`), exact integer
//!    `_sum` formatting, label escaping (`\"`, `\\`, `\n`), operational gauges
//!    (disk watermark, fenced shards, leader handoffs, backup state, obs/audit counters),
//!    and live `_count >= 1` across all 6 histograms (`search`, `join`, `mutate`,
//!    `shared_wal_fsync`, `peer_rpc`, and `burnish_http_request_duration`).
//! 2. Kubernetes Liveness (`/livez`) vs Readiness (`/readyz` & backward-compatible `/healthz`)
//!    probe separation: unauthenticated & rate-limit-exempt probes, `200/200` when healthy,
//!    `/livez=200` + `/readyz=503` (`/healthz=503`) under Raft quorum loss on `ClusterNode`,
//!    and `/livez=200` + `/readyz=503` on `burnish-http` when upstream cluster disconnects.
//! 3. End-to-end W3C `traceparent` + `X-Request-Id` propagation (`burnish-http` ->
//!    native `Open.observation` -> `ObsLog`), non-blocking `0o600` JSONL slow-query &
//!    slow-write logging with default `[REDACTED]` masking vs unmasked reload,
//!    2-phase `ClusterNode.reloadSecurity` `ObsLog` rotation, and `burnish-http`
//!    `SIGHUP` `AccessLog` rotation without downtime.
const std = @import("std");
const A = std.mem.Allocator;
const Sha256 = std.crypto.hash.sha2.Sha256;
const envs = @import("../../runtime/environment.zig");
const process_obs = @import("../../runtime/observation/process.zig");
const histogram_mod = @import("../../runtime/observation/histogram.zig");
const t = @import("../consensus/types.zig");
const model_schema = @import("wimble_kernel").model.schema;
const source_schema = @import("../source/schema.zig");
const ingress_mod = @import("../gateway/ingress.zig");
const gw_config = @import("../gateway/configuration.zig");
const metrics_http = @import("../gateway/metrics_http.zig");
const cluster_node = @import("cluster_node.zig");
const ClusterNode = cluster_node.ClusterNode;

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

fn oneShotHttp(a: A, io: std.Io, addr: std.Io.net.IpAddress, method: []const u8, path: []const u8, extra_headers: []const u8, body: []const u8) !ParsedHttpResp {
    var stream = try addr.connect(io, .{ .mode = .stream });
    defer stream.close(io);

    var req_w: std.Io.Writer.Allocating = .init(a);
    defer req_w.deinit();
    try req_w.writer.print("{s} {s} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Length: {d}\r\n{s}\r\n", .{
        method,
        path,
        body.len,
        extra_headers,
    });
    if (body.len != 0) try req_w.writer.writeAll(body);

    const raw = req_w.written();
    var sent: usize = 0;
    while (sent < raw.len) {
        const n = std.c.write(stream.socket.handle, raw[sent..].ptr, raw.len - sent);
        if (n <= 0) {
            if (n < 0 and std.posix.errno(n) == .INTR) continue;
            return error.WriteFailed;
        }
        sent += @intCast(n);
    }

    var rx_buf: std.ArrayList(u8) = .empty;
    defer rx_buf.deinit(a);
    const is_head = std.mem.eql(u8, method, "HEAD");
    var tmp: [8192]u8 = undefined;
    while (true) {
        if (try tryConsumeHttpResp(a, &rx_buf, is_head)) |resp| return resp;
        const n = std.c.read(stream.socket.handle, &tmp, tmp.len);
        if (n == 0) return error.UnexpectedEof;
        if (n < 0) {
            if (std.posix.errno(n) == .INTR) continue;
            return error.ReadFailed;
        }
        try rx_buf.appendSlice(a, tmp[0..@intCast(n)]);
    }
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

fn verifyHistogramSeries(prom: []const u8, base_name: []const u8) !u64 {
    var bucket_prefix_buf: [160]u8 = undefined;
    const bucket_prefix = try std.fmt.bufPrint(&bucket_prefix_buf, "{s}_bucket{{le=\"", .{base_name});
    var sum_prefix_buf: [160]u8 = undefined;
    const sum_prefix = try std.fmt.bufPrint(&sum_prefix_buf, "{s}_sum ", .{base_name});
    var count_prefix_buf: [160]u8 = undefined;
    const count_prefix = try std.fmt.bufPrint(&count_prefix_buf, "{s}_count ", .{base_name});
    var type_line_buf: [160]u8 = undefined;
    const type_line = try std.fmt.bufPrint(&type_line_buf, "# TYPE {s} histogram", .{base_name});

    try std.testing.expect(std.mem.indexOf(u8, prom, type_line) != null);

    var prev_bucket: u64 = 0;
    var saw_buckets: usize = 0;
    var inf_bucket: ?u64 = null;
    var total_count: ?u64 = null;
    var saw_sum = false;

    var it = std.mem.splitScalar(u8, prom, '\n');
    while (it.next()) |line| {
        if (std.mem.startsWith(u8, line, bucket_prefix)) {
            const after = line[bucket_prefix.len..];
            const qend = std.mem.indexOf(u8, after, "\"} ") orelse return error.MalformedBucketLine;
            const le_label = after[0..qend];
            const val_s = after[qend + 3 ..];
            const bval = try std.fmt.parseInt(u64, val_s, 10);
            try std.testing.expect(bval >= prev_bucket);
            prev_bucket = bval;
            if (std.mem.eql(u8, le_label, "+Inf")) {
                inf_bucket = bval;
            } else {
                try std.testing.expectEqualStrings(histogram_mod.bucket_le_labels[saw_buckets], le_label);
                saw_buckets += 1;
            }
        } else if (std.mem.startsWith(u8, line, sum_prefix)) {
            const sum_s = line[sum_prefix.len..];
            const dot = std.mem.indexOfScalar(u8, sum_s, '.') orelse return error.MalformedSumLine;
            _ = try std.fmt.parseInt(u64, sum_s[0..dot], 10);
            try std.testing.expectEqual(@as(usize, 9), sum_s[dot + 1 ..].len);
            _ = try std.fmt.parseInt(u64, sum_s[dot + 1 ..], 10);
            saw_sum = true;
        } else if (std.mem.startsWith(u8, line, count_prefix)) {
            total_count = try std.fmt.parseInt(u64, line[count_prefix.len..], 10);
        }
    }

    try std.testing.expectEqual(histogram_mod.bucket_count, saw_buckets);
    try std.testing.expect(saw_sum);
    try std.testing.expect(inf_bucket != null and total_count != null);
    try std.testing.expectEqual(inf_bucket.?, total_count.?);
    return total_count.?;
}

fn verifyPrometheusGrammar(a: A, prom: []const u8) !void {
    try std.testing.expect(prom.len > 0 and prom[prom.len - 1] == '\n');
    var families: std.StringHashMapUnmanaged([]const u8) = .empty;
    defer families.deinit(a);

    var it = std.mem.splitScalar(u8, prom[0 .. prom.len - 1], '\n');
    while (it.next()) |line| {
        try std.testing.expect(line.len > 0);
        try std.testing.expect(std.mem.indexOfScalar(u8, line, '\r') == null);
        if (line[0] == '#') {
            try std.testing.expect(std.mem.startsWith(u8, line, "# HELP ") or std.mem.startsWith(u8, line, "# TYPE "));
            if (std.mem.startsWith(u8, line, "# TYPE ")) {
                const rest = line["# TYPE ".len..];
                const sp = std.mem.indexOfScalar(u8, rest, ' ') orelse return error.MalformedTypeLine;
                const mname = rest[0..sp];
                const mtype = rest[sp + 1 ..];
                const family = if (std.mem.eql(u8, mtype, "counter") and std.mem.endsWith(u8, mname, "_total"))
                    mname[0 .. mname.len - "_total".len]
                else
                    mname;
                const gop = try families.getOrPut(a, family);
                // OpenMetrics 1.0 canonicalization forbids two distinct `# TYPE` declarations sharing one MetricFamily base!
                try std.testing.expect(!gop.found_existing);
                gop.value_ptr.* = mtype;
            }
            continue;
        }
        // Sample line `<metric>[{labels}] <number>`: verify quotes inside `{...}` are balanced & escaped.
        if (std.mem.indexOfScalar(u8, line, '{')) |lb| {
            var in_quotes = false;
            var escaped = false;
            var rb_pos: ?usize = null;
            for (line[lb + 1 ..], lb + 1..) |ch, idx| {
                if (in_quotes) {
                    if (escaped) {
                        try std.testing.expect(ch == '\\' or ch == '"' or ch == 'n');
                        escaped = false;
                    } else if (ch == '\\') {
                        escaped = true;
                    } else if (ch == '"') {
                        in_quotes = false;
                    }
                } else if (ch == '"') {
                    in_quotes = true;
                } else if (ch == '}') {
                    rb_pos = idx;
                    break;
                }
            }
            try std.testing.expect(!in_quotes and rb_pos != null);
            try std.testing.expect(rb_pos.? + 2 <= line.len and line[rb_pos.? + 1] == ' ');
        } else {
            try std.testing.expect(std.mem.indexOfScalar(u8, line, ' ') != null);
        }
    }
}

fn parsePromMetricU64(prom: []const u8, exact_name: []const u8) !u64 {
    var prefix_buf: [160]u8 = undefined;
    const prefix = try std.fmt.bufPrint(&prefix_buf, "{s} ", .{exact_name});
    var it = std.mem.splitScalar(u8, prom, '\n');
    while (it.next()) |line| {
        if (std.mem.startsWith(u8, line, prefix)) {
            return std.fmt.parseInt(u64, line[prefix.len..], 10);
        }
    }
    return error.MetricNotFound;
}

test "GA-OBS-1 renderPrometheus enforces histogram le monotonicity, +Inf==_count, exact _sum, and label escaping" {
    const a = std.testing.allocator;
    var s_hist = histogram_mod.LatencyHistogram{};
    s_hist.recordNs(80 * std.time.ns_per_us);
    s_hist.recordNs(3 * std.time.ns_per_ms);
    s_hist.recordNs(25 * std.time.ns_per_s);

    var summary: metrics_http.SummaryMetrics = std.mem.zeroes(metrics_http.SummaryMetrics);
    summary.node_id = 1;
    summary.ready = true;
    summary.meta_mounted = true;
    summary.meta_leader = 1;
    summary.snapshot_complete = true;
    summary.disk_watermark_stage = 1;
    summary.fenced_shards = 2;
    summary.leader_handoff_tasks_active = 1;
    summary.leader_handoffs_completed_total = 4;
    summary.backup_state = 2;
    summary.backup_last_success_timestamp_seconds = 1700000123;
    summary.search_latency_hist = s_hist.snapshot();

    const shards = [_]metrics_http.ShardView{.{
        .shard_id = 7,
        .kind = "art\"icle\\line\n1",
        .is_leader = true,
        .applied_index = 42,
        .live_docs = 10,
        .native_parts = 1,
        .topology_frozen = false,
        .pending_apply_bytes = 0,
        .closed_ts = 999,
        .leader_node = 1,
        .apply_fenced = true,
    }};

    const prom = try metrics_http.renderPrometheus(a, summary, &shards, process_obs.read());
    defer a.free(prom);

    try verifyPrometheusGrammar(a, prom);
    try std.testing.expectEqual(@as(u64, 3), try verifyHistogramSeries(prom, "burnish_search_duration_seconds"));
    try std.testing.expectEqual(@as(u64, 0), try verifyHistogramSeries(prom, "burnish_join_duration_seconds"));
    try std.testing.expectEqual(@as(u64, 0), try verifyHistogramSeries(prom, "burnish_mutate_duration_seconds"));
    try std.testing.expectEqual(@as(u64, 0), try verifyHistogramSeries(prom, "burnish_shared_wal_fsync_duration_seconds"));
    try std.testing.expectEqual(@as(u64, 0), try verifyHistogramSeries(prom, "burnish_peer_rpc_duration_seconds"));

    try std.testing.expect(std.mem.indexOf(u8, prom, "kind=\"art\\\"icle\\\\line\\n1\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, prom, "burnish_search_duration_seconds_sum 25.003080000\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, prom, "burnish_backup_state 2\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, prom, "burnish_backup_last_success_timestamp_seconds 1700000123\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, prom, "burnish_leader_handoffs_completed_total 4\n") != null);
}

test "ClusterNode GA-OBS-1 4-node histograms, /livez vs /readyz quorum-loss separation, traceparent E2E, slow-log redaction & log rotation" {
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

    var obs_tmp = std.testing.tmpDir(.{});
    defer obs_tmp.cleanup();
    const obs_dir = try obs_tmp.dir.realPathFileAlloc(io, ".", a);
    defer a.free(obs_dir);
    const obs_log1 = try std.fmt.allocPrint(a, "{s}/obs-1.jsonl", .{obs_dir});
    defer a.free(obs_log1);
    const obs_log2 = try std.fmt.allocPrint(a, "{s}/obs-2.jsonl", .{obs_dir});
    defer a.free(obs_log2);
    const access_log_path = try std.fmt.allocPrint(a, "{s}/gw-access.jsonl", .{obs_dir});
    defer a.free(access_log_path);
    const access_rotated_path = try std.fmt.allocPrint(a, "{s}/gw-access.rotated.jsonl", .{obs_dir});
    defer a.free(access_rotated_path);

    var art_schema = model_schema.Schema.init(a);
    defer art_schema.deinit();
    _ = try art_schema.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true });
    _ = try art_schema.addField(.{ .name = "secret_tag", .type = .string, .indexed = true, .stored = true });

    var author_schema = model_schema.Schema.init(a);
    defer author_schema.deinit();
    _ = try author_schema.addField(.{ .name = "name", .type = .text, .indexed = true, .stored = true });
    _ = try author_schema.addField(.{ .name = "rating", .type = .u64, .indexed = true, .stored = true, .fast = true });

    const art_refs = [_]source_schema.Reference{
        .{ .name = "by_author", .target_kind = "author" },
    };

    const domain: [16]u8 = @splat(0x96);
    const creds = [_]gw_config.Credential{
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

    // Shard 101 (`article`) on `[1, 2, 3]`, Shard 201 (`author`) on `[2, 3, 4]`:
    // Node 1 coordinates without mounting Shard 201, exercising `PeerRpc` on both writes and multi-hop joins!
    const v123 = [_]t.NodeId{ 1, 2, 3 };
    const v234 = [_]t.NodeId{ 2, 3, 4 };
    const shards = [_]cluster_node.ShardSpec{
        .{ .shard_id = 101, .kind = "article", .range_first = 0, .range_last = max_u64, .voters = &v123, .schema = &art_schema, .references = &art_refs },
        .{ .shard_id = 201, .kind = "author", .range_first = 0, .range_last = max_u64, .voters = &v234, .schema = &author_schema },
    };

    var nodes: [4]?*ClusterNode = .{ null, null, null, null };
    defer for (&nodes) |*mn| {
        if (mn.*) |n| n.destroy();
    };

    for (0..4) |idx| {
        nodes[idx] = try ClusterNode.create(root_env, dirs[idx].dir, .{
            .domain = domain,
            .node_id = @intCast(idx + 1),
            .peer_listen = try std.Io.net.IpAddress.parse("127.0.0.1", 0),
            .meta_voters = &v123,
            .shards = &shards,
            .credentials = &creds,
            .ingress = ingress_plan,
            .metrics_bind = try std.Io.net.IpAddress.parse("127.0.0.1", 0),
            .obs_log_path = if (idx == 0) obs_log1 else null,
            .slow_query_us = if (idx == 0) 1 else 0,
            .slow_write_us = if (idx == 0) 1 else 0,
            .slow_log_redact_sensitive = true,
            .cpu_workers = 2,
            .data_heap_bytes = 48 * 1024 * 1024,
            .control_heap_bytes = 24 * 1024 * 1024,
            .native_heap_bytes = 48 * 1024 * 1024,
        });
    }
    for (0..4) |i| {
        for (0..4) |j| {
            if (i != j) try nodes[i].?.addPeer(@intCast(j + 1), nodes[j].?.peerAddress());
        }
    }
    for (0..4) |i| try nodes[i].?.awaitReady(15 * std.time.ns_per_s);

    const n1_metrics = nodes[0].?.metricsAddress().?;
    var endpoints_arg_buf: [256]u8 = undefined;
    const endpoints_arg = try std.fmt.bufPrint(&endpoints_arg_buf, "127.0.0.1:{d}", .{
        nodes[0].?.clientAddress().getPort(),
    });
    var cluster_metrics_buf: [64]u8 = undefined;
    const cluster_metrics_arg = try std.fmt.bufPrint(&cluster_metrics_buf, "127.0.0.1:{d}", .{n1_metrics.getPort()});

    const gw_cfg_path = try std.fmt.allocPrint(a, "{s}/gw-config.json", .{obs_dir});
    defer a.free(gw_cfg_path);
    {
        var cfg_w: std.Io.Writer.Allocating = .init(a);
        defer cfg_w.deinit();
        var jw: std.json.Stringify = .{ .writer = &cfg_w.writer };
        try jw.beginObject();
        try jw.objectField("listen");
        try jw.write("127.0.0.1:0");
        try jw.objectField("endpoints");
        try jw.beginArray();
        try jw.write(endpoints_arg);
        try jw.endArray();
        try jw.objectField("server_name");
        try jw.write("localhost");
        try jw.objectField("trust_file");
        try jw.write("testdata/client-tls/localhost.pem");
        try jw.objectField("credential");
        try jw.write("cluster-admin-secret");
        try jw.objectField("workers");
        try jw.write(@as(usize, 2));
        try jw.objectField("access_log_path");
        try jw.write(access_log_path);
        try jw.objectField("cluster_metrics");
        try jw.write(cluster_metrics_arg);
        try jw.objectField("auth_tokens");
        try jw.beginArray();
        // Token 1: rate-limited principal (`rate_limit_rps = 2, burst = 2`) for Phase A `429` & probe-exemption verification.
        try jw.beginObject();
        try jw.objectField("client_id");
        try jw.write("throttled-reader");
        try jw.objectField("token");
        try jw.write("gw-throttled-token");
        try jw.objectField("permissions");
        try jw.beginObject();
        try jw.objectField("read");
        try jw.write(true);
        try jw.objectField("write");
        try jw.write(false);
        try jw.objectField("admin");
        try jw.write(false);
        try jw.endObject();
        try jw.objectField("rate_limit_rps");
        try jw.write(@as(u32, 2));
        try jw.objectField("rate_limit_burst");
        try jw.write(@as(u32, 2));
        try jw.endObject();
        // Token 2: unthrottled admin principal (`rate_limit_rps = 0`) for deterministic Phase B/C/E requests without retry sleeps.
        try jw.beginObject();
        try jw.objectField("client_id");
        try jw.write("ops-admin");
        try jw.objectField("token");
        try jw.write("gw-obs-token");
        try jw.objectField("permissions");
        try jw.beginObject();
        try jw.objectField("read");
        try jw.write(true);
        try jw.objectField("write");
        try jw.write(true);
        try jw.objectField("admin");
        try jw.write(true);
        try jw.endObject();
        try jw.objectField("rate_limit_rps");
        try jw.write(@as(u32, 0));
        try jw.endObject();
        try jw.endArray();
        try jw.endObject();

        const cf = try obs_tmp.dir.createFile(io, "gw-config.json", .{ .truncate = true });
        defer cf.close(io);
        try cf.writeStreamingAll(io, cfg_w.written());
    }

    var gw_child = try std.process.spawn(io, .{
        .argv = &.{
            "./zig-out/bin/burnish-http",
            gw_cfg_path,
        },
        .stdout = .pipe,
        .stderr = .ignore,
    });
    var gw_reaped = false;
    defer if (!gw_reaped) {
        gw_child.kill(io);
    };
    const gw_addr = try readReadyAddress(io, gw_child.stdout.?, "ready http=");
    const auth_hdr = "Authorization: Bearer gw-obs-token\r\n";
    const throttled_hdr = "Authorization: Bearer gw-throttled-token\r\n";

    // =========================================================================
    // Phase A: Healthy `/livez`, `/readyz`, `/healthz` (`GET` & `HEAD`) + Rate-Limit Exemption
    // =========================================================================
    {
        for ([_][]const u8{ "/livez", "/readyz", "/healthz" }) |p| {
            const rn = try oneShotHttp(a, io, n1_metrics, "GET", p, "", "");
            defer rn.deinit(a);
            try std.testing.expectEqual(@as(u16, 200), rn.status);
            try std.testing.expect(std.mem.indexOf(u8, rn.body, "\"live\":true") != null);

            const rnh = try oneShotHttp(a, io, n1_metrics, "HEAD", p, "", "");
            defer rnh.deinit(a);
            try std.testing.expectEqual(@as(u16, 200), rnh.status);
            try std.testing.expectEqual(@as(usize, 0), rnh.body.len);

            // Unauthenticated probe on `burnish-http` (even with `auth_tokens` enabled!)
            const rg = try oneShotHttp(a, io, gw_addr, "GET", p, "", "");
            defer rg.deinit(a);
            try std.testing.expectEqual(@as(u16, 200), rg.status);
            const expected_json = if (std.mem.eql(u8, p, "/healthz")) "\"ready\":true" else "\"live\":true";
            try std.testing.expect(std.mem.indexOf(u8, rg.body, expected_json) != null);
        }

        // Unauthenticated non-probe route returns `401` (and must still be counted in duration histogram).
        const r_unauth = try oneShotHttp(a, io, gw_addr, "GET", "/v1/status", "", "");
        defer r_unauth.deinit(a);
        try std.testing.expectEqual(@as(u16, 401), r_unauth.status);

        // Exhaust `throttled-reader` (`rate_limit_burst = 2`) on `/v1/status`, then verify `/livez` & `/readyz` NEVER `429`!
        var saw_429 = false;
        for (0..5) |_| {
            const rs = try oneShotHttp(a, io, gw_addr, "GET", "/v1/status", throttled_hdr, "");
            defer rs.deinit(a);
            if (rs.status == 429) saw_429 = true;
        }
        try std.testing.expect(saw_429);
        for ([_][]const u8{ "/livez", "/readyz", "/healthz" }) |p| {
            const rg = try oneShotHttp(a, io, gw_addr, "GET", p, "", "");
            defer rg.deinit(a);
            try std.testing.expectEqual(@as(u16, 200), rg.status);
        }
    }

    // =========================================================================
    // Phase B: W3C `traceparent` + `X-Request-Id` E2E, Cross-Shard Join, Owner Handoff & Histograms
    // =========================================================================
    const tp_write = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
    const tp_search = "00-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-bbbbbbbbbbbbbbbb-01";
    {
        // 1. Write `author` (forwarded via PeerRpc from Node 1 -> Shard 201 leader)
        const r_auth = try oneShotHttp(
            a,
            io,
            gw_addr,
            "PUT",
            "/v1/entities/author/secret-author-id",
            auth_hdr ++ "X-Request-Id: req-obs-author-1\r\ntraceparent: " ++ tp_write ++ "\r\n",
            "{\"fields\":{\"name\":\"Ada Lovelace\",\"rating\":99}}",
        );
        defer r_auth.deinit(a);
        try std.testing.expectEqual(@as(u16, 200), r_auth.status);
        try std.testing.expectEqualStrings("req-obs-author-1", r_auth.headerValue("X-Request-Id").?);
        try std.testing.expectEqualStrings(tp_write, r_auth.headerValue("traceparent").?);

        // 1b. ZS-380: Node 1 does NOT host Shard 201 (`author` is on `[2,3,4]`); `GET /v1/collections/author`
        //     MUST report exact remote `live_docs: 1` and `total_docs: 1` via peer `"STAT"` telemetry!
        {
            const r_col = try oneShotHttp(a, io, gw_addr, "GET", "/v1/collections/author", auth_hdr, "");
            defer r_col.deinit(a);
            try std.testing.expectEqual(@as(u16, 200), r_col.status);
            try std.testing.expect(std.mem.indexOf(u8, r_col.body, "\"total_docs\":1") != null);
            try std.testing.expect(std.mem.indexOf(u8, r_col.body, "\"live_docs\":1") != null);
        }

        // 2. Write `article` on Shard 101 referencing `author/secret-author-id`
        const r_art = try oneShotHttp(
            a,
            io,
            gw_addr,
            "PUT",
            "/v1/entities/article/secret-article-key",
            auth_hdr ++ "X-Request-Id: req-obs-art-1\r\ntraceparent: " ++ tp_write ++ "\r\n",
            "{\"fields\":{\"title\":\"Distributed Observability\",\"secret_tag\":\"top-secret-literal-777\"},\"references\":{\"by_author\":[{\"kind\":\"author\",\"key\":\"secret-author-id\"}]}}",
        );
        defer r_art.deinit(a);
        try std.testing.expectEqual(@as(u16, 200), r_art.status);

        // 3a. Invalid W3C `traceparent` (`ff-...`) falls back cleanly per W3C §3.2 to a fresh 55-char `00-...` trace
        const r_bad_tp = try oneShotHttp(
            a,
            io,
            gw_addr,
            "GET",
            "/v1/status",
            auth_hdr ++ "traceparent: ff-00000000000000000000000000000000-0000000000000000-00\r\n",
            "",
        );
        defer r_bad_tp.deinit(a);
        try std.testing.expectEqual(@as(u16, 200), r_bad_tp.status);
        const gen_tp = r_bad_tp.headerValue("traceparent").?;
        try std.testing.expectEqual(@as(usize, 55), gen_tp.len);
        try std.testing.expect(std.mem.startsWith(u8, gen_tp, "00-"));

        // 3b. Duplicate `traceparent` headers must be discarded per W3C Trace Context §3.2 (fresh trace minted, never 400!)
        const r_dup_tp = try oneShotHttp(
            a,
            io,
            gw_addr,
            "GET",
            "/v1/status",
            auth_hdr ++ "traceparent: " ++ tp_write ++ "\r\ntraceparent: " ++ tp_search ++ "\r\n",
            "",
        );
        defer r_dup_tp.deinit(a);
        try std.testing.expectEqual(@as(u16, 200), r_dup_tp.status);
        const dup_gen_tp = r_dup_tp.headerValue("traceparent").?;
        try std.testing.expectEqual(@as(usize, 55), dup_gen_tp.len);
        try std.testing.expect(std.mem.startsWith(u8, dup_gen_tp, "00-"));
        try std.testing.expect(!std.mem.eql(u8, dup_gen_tp, tp_write));
        try std.testing.expect(!std.mem.eql(u8, dup_gen_tp, tp_search));

        // 4. Cross-shard multi-hop relation join search (`article.by_author -> author`) with sensitive literal
        const join_search_body =
            \\{
            \\  "kinds": ["article"],
            \\  "mode": "fresh",
            \\  "query": {
            \\    "and": [
            \\      {"term": {"field": "secret_tag", "value": "top-secret-literal-777"}},
            \\      {"relation": {"as": "author", "field": "by_author", "direction": "outgoing", "targets": ["author"]}}
            \\    ]
            \\  },
            \\  "select": {"max_rating": {"rel": "author", "reduce": "max", "field": "rating"}},
            \\  "limit": 10
            \\}
        ;
        const r_search = try oneShotHttp(
            a,
            io,
            gw_addr,
            "POST",
            "/v1/search",
            auth_hdr ++ "X-Request-Id: req-obs-search-99\r\ntraceparent: " ++ tp_search ++ "\r\n",
            join_search_body,
        );
        defer r_search.deinit(a);
        try std.testing.expectEqual(@as(u16, 200), r_search.status);
        try std.testing.expect(std.mem.indexOf(u8, r_search.body, "\"count\":1") != null);
        try std.testing.expectEqualStrings(tp_search, r_search.headerValue("traceparent").?);

        // 5. Explicit `POST /v1/admin/owner` leadership handoff (`Shard 101 -> Node 2`)
        const obody = try std.fmt.allocPrint(
            a,
            "{{\"scope\":101,\"target\":{{\"node\":2,\"host\":\"127.0.0.1\",\"port\":{d},\"server_name\":\"localhost\"}}}}",
            .{nodes[1].?.clientAddress().getPort()},
        );
        defer a.free(obody);
        const r_own = try oneShotHttp(
            a,
            io,
            gw_addr,
            "POST",
            "/v1/admin/owner",
            auth_hdr ++ "X-Request-Key: 96969696969696969696969696969696\r\n",
            obody,
        );
        defer r_own.deinit(a);
        try std.testing.expectEqual(@as(u16, 200), r_own.status);

        // 6. Scrape Prometheus `/metrics` from Node 1 AND `burnish-http`: verify all 6 histograms & OpenMetrics uniqueness!
        const r_prom_node = try oneShotHttp(a, io, n1_metrics, "GET", "/metrics", "", "");
        defer r_prom_node.deinit(a);
        try std.testing.expectEqual(@as(u16, 200), r_prom_node.status);
        try verifyPrometheusGrammar(a, r_prom_node.body);
        try std.testing.expect((try verifyHistogramSeries(r_prom_node.body, "burnish_search_duration_seconds")) >= 1);
        try std.testing.expect((try verifyHistogramSeries(r_prom_node.body, "burnish_join_duration_seconds")) >= 1);
        try std.testing.expect((try verifyHistogramSeries(r_prom_node.body, "burnish_mutate_duration_seconds")) >= 2);
        try std.testing.expect((try verifyHistogramSeries(r_prom_node.body, "burnish_shared_wal_fsync_duration_seconds")) >= 1);
        try std.testing.expect((try verifyHistogramSeries(r_prom_node.body, "burnish_peer_rpc_duration_seconds")) >= 1);
        try std.testing.expect(std.mem.indexOf(u8, r_prom_node.body, "burnish_leader_handoffs_completed_total 1\n") != null);

        const r_prom_gw = try oneShotHttp(a, io, gw_addr, "GET", "/metrics", auth_hdr, "");
        defer r_prom_gw.deinit(a);
        try std.testing.expectEqual(@as(u16, 200), r_prom_gw.status);
        try verifyPrometheusGrammar(a, r_prom_gw.body);
        const gw_hist_count = try verifyHistogramSeries(r_prom_gw.body, "burnish_http_request_duration_seconds");
        const gw_reqs_total = try parsePromMetricU64(r_prom_gw.body, "burnish_http_requests_total");
        // Every completed HTTP request (including pre-dispatch `401` and `429`) is recorded in `request_duration_hist`;
        // `+ 1` accounts for the in-flight `GET /metrics` scrape itself.
        try std.testing.expectEqual(gw_reqs_total, gw_hist_count + 1);
    }

    // =========================================================================
    // Phase C: `ObsLog` Redaction, 2-Phase `reloadSecurity` Rotation & `burnish-http` `SIGHUP` Reopen
    // =========================================================================
    {
        nodes[0].?.obs.flush();
        const f1 = try obs_tmp.dir.openFile(io, "obs-1.jsonl", .{});
        defer f1.close(io);
        const st1 = try f1.stat(io);
        try std.testing.expectEqual(@as(u32, 0o600), st1.permissions.toMode() & 0o777);
        const len1 = std.math.cast(usize, try f1.length(io)).?;
        const txt1 = try a.alloc(u8, len1);
        defer a.free(txt1);
        _ = try f1.readPositionalAll(io, txt1, 0);

        // Every line must parse as valid JSON; `traceparent` propagated; sensitive literals & keys REDACTED!
        var saw_started = false;
        var saw_slow_write = false;
        var saw_slow_query = false;
        var lit = std.mem.splitScalar(u8, std.mem.trimEnd(u8, txt1, "\n"), '\n');
        while (lit.next()) |line| {
            var pj = try std.json.parseFromSlice(std.json.Value, a, line, .{});
            defer pj.deinit();
            const ev = pj.value.object.get("event").?.string;
            if (std.mem.eql(u8, ev, "node_started")) saw_started = true;
            if (std.mem.eql(u8, ev, "slow_write")) {
                saw_slow_write = true;
                try std.testing.expectEqualStrings(tp_write, pj.value.object.get("traceparent").?.string);
                try std.testing.expectEqual(true, pj.value.object.get("redacted").?.bool);
            }
            if (std.mem.eql(u8, ev, "slow_query")) {
                saw_slow_query = true;
                try std.testing.expectEqualStrings(tp_search, pj.value.object.get("traceparent").?.string);
                try std.testing.expectEqual(true, pj.value.object.get("redacted").?.bool);
            }
        }
        try std.testing.expect(saw_started and saw_slow_write and saw_slow_query);
        try std.testing.expect(std.mem.indexOf(u8, txt1, "top-secret-literal-777") == null);
        try std.testing.expect(std.mem.indexOf(u8, txt1, "secret-article-key") == null);
        try std.testing.expect(std.mem.indexOf(u8, txt1, "secret-author-id") == null);
        try std.testing.expect(std.mem.indexOf(u8, txt1, "[REDACTED]") != null);

        // Rotate `ObsLog` via `reloadSecurity` (`obs-2.jsonl`, `redact_sensitive = false`)
        _ = try nodes[0].?.reloadSecurity(.{
            .trigger = .admin_api,
            .principal = "ops-admin",
            .update_obs_log = true,
            .obs_log_path = obs_log2,
            .obs_policy = .{
                .slow_query_us = 1,
                .slow_write_us = 1,
                .redact_sensitive = false,
            },
        });

        const r_s2 = try oneShotHttp(
            a,
            io,
            gw_addr,
            "POST",
            "/v1/search",
            auth_hdr,
            "{\"kinds\":[\"article\"],\"query\":{\"term\":{\"field\":\"secret_tag\",\"value\":\"visible-diagnostic-term\"}},\"limit\":5}",
        );
        defer r_s2.deinit(a);
        try std.testing.expectEqual(@as(u16, 200), r_s2.status);

        nodes[0].?.obs.flush();
        const f2 = try obs_tmp.dir.openFile(io, "obs-2.jsonl", .{});
        defer f2.close(io);
        const len2 = std.math.cast(usize, try f2.length(io)).?;
        const txt2 = try a.alloc(u8, len2);
        defer a.free(txt2);
        _ = try f2.readPositionalAll(io, txt2, 0);
        try std.testing.expect(std.mem.indexOf(u8, txt2, "\"event\":\"security_reloaded\"") != null);
        try std.testing.expect(std.mem.indexOf(u8, txt2, "\"redacted\":false") != null);
        try std.testing.expect(std.mem.indexOf(u8, txt2, "visible-diagnostic-term") != null);

        // Rotate `burnish-http` `AccessLog` via `SIGHUP` (`logrotate` rename -> `SIGHUP` -> fresh `0o600` file)
        try std.Io.Dir.rename(obs_tmp.dir, "gw-access.jsonl", obs_tmp.dir, "gw-access.rotated.jsonl", io);
        _ = std.c.kill(@intCast(gw_child.id.?), std.posix.SIG.HUP);

        const rot_dl = std.Io.Clock.awake.now(io).nanoseconds + 5 * std.time.ns_per_s;
        var reopened_ok = false;
        while (std.Io.Clock.awake.now(io).nanoseconds < rot_dl) {
            const rp = try oneShotHttp(a, io, gw_addr, "GET", "/livez", "traceparent: " ++ tp_search ++ "\r\n", "");
            rp.deinit(a);
            if (obs_tmp.dir.openFile(io, "gw-access.jsonl", .{})) |af| {
                defer af.close(io);
                const alen = std.math.cast(usize, try af.length(io)).?;
                if (alen > 0) {
                    const atxt = try a.alloc(u8, alen);
                    defer a.free(atxt);
                    _ = try af.readPositionalAll(io, atxt, 0);
                    if (std.mem.indexOf(u8, atxt, "\"trace_id\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"") != null and
                        std.mem.indexOf(u8, atxt, "\"span_id\":\"bbbbbbbbbbbbbbbb\"") != null)
                    {
                        reopened_ok = true;
                        break;
                    }
                }
            } else |_| {}
            var pfd = [1]std.posix.pollfd{.{ .fd = -1, .events = 0, .revents = 0 }};
            _ = std.c.poll(&pfd, 0, 20);
        }
        try std.testing.expect(reopened_ok);
    }

    // =========================================================================
    // Phase D: Quorum Loss on Node 1 -> `/livez = 200` vs `/readyz = 503` (`/healthz = 503`)
    // =========================================================================
    nodes[1].?.stop();
    nodes[2].?.stop();
    {
        const q_dl = std.Io.Clock.awake.now(io).nanoseconds + 8 * std.time.ns_per_s;
        var saw_not_ready = false;
        while (std.Io.Clock.awake.now(io).nanoseconds < q_dl) {
            const rr = try oneShotHttp(a, io, n1_metrics, "GET", "/readyz", "", "");
            defer rr.deinit(a);
            if (rr.status == 503) {
                // Confirm steady-state `check_quorum` step-down (not a transient 1ms election
                // candidate tick before a draining peer's final `VoteResponse` drains).
                var settle_pfd = [1]std.posix.pollfd{.{ .fd = -1, .events = 0, .revents = 0 }};
                _ = std.c.poll(&settle_pfd, 0, 30);
                const rh_chk = try oneShotHttp(a, io, n1_metrics, "GET", "/healthz", "", "");
                defer rh_chk.deinit(a);
                if (rh_chk.status == 503) {
                    try std.testing.expect(std.mem.indexOf(u8, rr.body, "\"ready\":false") != null);
                    try std.testing.expect(std.mem.indexOf(u8, rr.body, "\"live\":true") != null);
                    saw_not_ready = true;
                    break;
                }
            }
            var pfd = [1]std.posix.pollfd{.{ .fd = -1, .events = 0, .revents = 0 }};
            _ = std.c.poll(&pfd, 0, 25);
        }
        try std.testing.expect(saw_not_ready);

        // `/livez` MUST stay `200 OK` while quorum is lost so Kubernetes does NOT SIGKILL the node!
        const rl = try oneShotHttp(a, io, n1_metrics, "GET", "/livez", "", "");
        defer rl.deinit(a);
        try std.testing.expectEqual(@as(u16, 200), rl.status);
        try std.testing.expect(std.mem.indexOf(u8, rl.body, "\"live\":true") != null);

        // Backward-compatible `/healthz` also reflects readiness (`503`).
        const rh = try oneShotHttp(a, io, n1_metrics, "GET", "/healthz", "", "");
        defer rh.deinit(a);
        try std.testing.expectEqual(@as(u16, 503), rh.status);
    }

    // =========================================================================
    // Phase E: Stop Remaining Upstream Nodes -> `burnish-http` `/livez = 200` vs `/readyz = 503`
    // =========================================================================
    nodes[0].?.stop();
    nodes[3].?.stop();
    {
        const gw_dl = std.Io.Clock.awake.now(io).nanoseconds + 5 * std.time.ns_per_s;
        var gw_not_ready = false;
        while (std.Io.Clock.awake.now(io).nanoseconds < gw_dl) {
            const rr = try oneShotHttp(a, io, gw_addr, "GET", "/readyz", "", "");
            defer rr.deinit(a);
            if (rr.status == 503) {
                try std.testing.expect(std.mem.indexOf(u8, rr.body, "\"live\":true,\"ready\":false") != null);
                gw_not_ready = true;
                break;
            }
            var pfd = [1]std.posix.pollfd{.{ .fd = -1, .events = 0, .revents = 0 }};
            _ = std.c.poll(&pfd, 0, 25);
        }
        try std.testing.expect(gw_not_ready);

        const rl = try oneShotHttp(a, io, gw_addr, "GET", "/livez", "", "");
        defer rl.deinit(a);
        try std.testing.expectEqual(@as(u16, 200), rl.status);
        try std.testing.expectEqualStrings("{\"live\":true}\n", rl.body);

        const rst = try oneShotHttp(a, io, gw_addr, "GET", "/v1/status", auth_hdr, "");
        defer rst.deinit(a);
        try std.testing.expectEqual(@as(u16, 503), rst.status);
        try std.testing.expect(std.mem.indexOf(u8, rst.body, "\"ready\":false") != null);

        // Concurrent `/readyz` + `/livez` burst with `workers = 2` while upstream is down:
        // O(1) `checkOrKickReadySession()` must NEVER block gateway workers on reconnect backoff!
        const ProbeWorker = struct {
            addr: std.Io.net.IpAddress,
            io_: std.Io,
            ok: std.atomic.Value(bool) = .init(true),
            fn run(ctx: *@This(), idx: usize) void {
                const p = if (idx % 2 == 0) "/readyz" else "/livez";
                const exp_status: u16 = if (idx % 2 == 0) 503 else 200;
                const resp = oneShotHttp(std.heap.page_allocator, ctx.io_, ctx.addr, "GET", p, "", "") catch {
                    ctx.ok.store(false, .release);
                    return;
                };
                defer resp.deinit(std.heap.page_allocator);
                if (resp.status != exp_status) ctx.ok.store(false, .release);
            }
        };
        var pw = ProbeWorker{ .addr = gw_addr, .io_ = io };
        const burst_t0 = std.Io.Clock.awake.now(io).nanoseconds;
        var threads: [16]std.Thread = undefined;
        for (&threads, 0..) |*th, idx| {
            th.* = try std.Thread.spawn(.{}, ProbeWorker.run, .{ &pw, idx });
        }
        for (&threads) |th| th.join();
        const burst_ns = std.Io.Clock.awake.now(io).nanoseconds - burst_t0;
        try std.testing.expect(pw.ok.load(.acquire));
        // If probes blocked on upstream reconnect backoff (`>= 25ms..2000ms` across 2 workers for 8 `/readyz`),
        // 16 concurrent probes would stall for seconds; O(1) readiness completes in a tiny fraction of 2s.
        try std.testing.expect(burst_ns < 2 * std.time.ns_per_s);
    }

    _ = std.c.kill(@intCast(gw_child.id.?), std.posix.SIG.TERM);
    _ = try gw_child.wait(io);
    gw_reaped = true;
}
