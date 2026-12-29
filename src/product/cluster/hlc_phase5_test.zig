//! End-to-End 3-Node Distributed Phase 5 Tests (`ZS-338`):
//! - Multi-shard `cluster_ingest` original page ordinal preservation across local & remote shards
//! - Accurate per-item `results[]` (`applied` with 16B->32B zero-padded `incarnation` parity,
//!   `rejected` with exact `already_present`/`missing`/`revision_mismatch`/`incarnation_mismatch`,
//!   and fast-path `durable_only` applied status with `Item.outcome == null`)
//! - `get_ingest(from, wait_for_terminal)` pagination & condition-variable wakeup (zero polling)
//! - HTTP Gateway `/v1/bulk` (`default_kind`, `append_slots` multi-page pipelining, per-item
//!   `results[]`, `items[i]` diagnostics, `op: "delete"` RBAC) & `/v1/collections/{kind}/_bulk`
//!   (`application/x-ndjson`)
//! - Live `cli/import.runImport` streaming CSV (BOM + CRLF + escaped quotes + embedded newlines)
//!   and JSONL import over native TLS `sdk.Client`.
const std = @import("std");
const A = std.mem.Allocator;
const t = @import("../consensus/types.zig");
const envs = @import("../../runtime/environment.zig");
const model_schema = @import("wimble_kernel").model.schema;
const ids = @import("../source/identity.zig");
const ClusterNode = @import("cluster_node.zig").ClusterNode;
const ShardSpec = @import("cluster_node.zig").ShardSpec;
const gw_config = @import("../gateway/configuration.zig");
const ingress_mod = @import("../gateway/ingress.zig");
const sdk = @import("../../client.zig");
const wire = sdk.protocol;
const cli_import = @import("../../cli/import.zig");

fn phase5TokenHash() [32]u8 {
    var out: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash("phase5-secret", &out, .{});
    return out;
}

fn sha256Hex(secret: []const u8) [64]u8 {
    var d: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(secret, &d, .{});
    var hex: [64]u8 = undefined;
    _ = sdk.json_fmt.encodeHexBuf(&hex, &d);
    return hex;
}

fn httpRaw(
    a: A,
    io: std.Io,
    addr: std.Io.net.IpAddress,
    method: []const u8,
    path: []const u8,
    extra_headers: []const u8,
    body: []const u8,
) !struct { status: u16, headers: []u8, body: []u8 } {
    var stream = try addr.connect(io, .{ .mode = .stream });
    defer stream.close(io);

    var req_buf: std.Io.Writer.Allocating = .init(a);
    defer req_buf.deinit();
    try req_buf.writer.print(
        "{s} {s} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n{s}Content-Length: {d}\r\n\r\n",
        .{ method, path, extra_headers, body.len },
    );
    try req_buf.writer.writeAll(body);

    const payload = req_buf.written();
    var sent: usize = 0;
    while (sent < payload.len) {
        const n = std.c.send(stream.socket.handle, payload[sent..].ptr, payload.len - sent, 0);
        if (n <= 0) return error.WriteFailed;
        sent += @intCast(n);
    }

    var resp_buf: std.ArrayList(u8) = .empty;
    defer resp_buf.deinit(a);
    var tmp: [4096]u8 = undefined;
    while (true) {
        const n = std.c.recv(stream.socket.handle, &tmp, tmp.len, 0);
        if (n < 0) return error.ReadFailed;
        if (n == 0) break;
        try resp_buf.appendSlice(a, tmp[0..@intCast(n)]);
    }

    const sep = std.mem.indexOf(u8, resp_buf.items, "\r\n\r\n") orelse return error.InvalidHttpResponse;
    const head = resp_buf.items[0..sep];
    const line_end = std.mem.indexOf(u8, head, "\r\n") orelse head.len;
    const status_line = head[0..line_end];
    var parts = std.mem.splitScalar(u8, status_line, ' ');
    _ = parts.next();
    const code_s = parts.next() orelse return error.InvalidHttpResponse;
    const status = try std.fmt.parseInt(u16, code_s, 10);

    const headers_owned = try a.dupe(u8, head);
    errdefer a.free(headers_owned);
    const body_owned = try a.dupe(u8, resp_buf.items[sep + 4 ..]);
    return .{ .status = status, .headers = headers_owned, .body = body_owned };
}

fn pickKeyForShard(kind: []const u8, low_half: bool, seed: usize, buf: *[32]u8) ![]const u8 {
    const mid: u64 = std.math.maxInt(u64) / 2;
    var n: usize = seed * 17;
    while (n < seed * 17 + 10000) : (n += 1) {
        const k = std.fmt.bufPrint(buf, "k-{s}-{d}", .{ if (low_half) "lo" else "hi", n }) catch unreachable;
        const d = try ids.entityDigest(.{ .kind = kind, .key = k });
        const h = std.mem.readInt(u64, d[0..8], .big);
        if ((low_half and h <= mid) or (!low_half and h > mid)) return k;
    }
    return error.KeySearchExhausted;
}

test "Phase 5 E2E: multi-shard ingest results[], wait_for_terminal, HTTP bulk pipelining/NDJSON/delete-RBAC, and CLI streaming import" {
    const a = std.testing.allocator;
    const io = std.testing.io;

    const root_env = try envs.Environment.create(a, io, null);
    defer root_env.destroy() catch unreachable;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const domain: [16]u8 = @splat(0x5A);
    const voters = [_]t.NodeId{ 1, 2, 3 };
    const mid: u64 = std.math.maxInt(u64) / 2;

    var schema = model_schema.Schema.init(a);
    defer schema.deinit();
    _ = try schema.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true, .positions = true });
    _ = try schema.addField(.{ .name = "views", .type = .u64, .indexed = true, .stored = true, .fast = true });
    _ = try schema.addField(.{ .name = "zip", .type = .string, .indexed = true, .stored = true, .fast = true });
    _ = try schema.addField(.{ .name = "id", .type = .u64, .indexed = true, .stored = true, .fast = true });

    const shard_specs = [_]ShardSpec{
        .{
            .shard_id = 501,
            .kind = "article",
            .range_first = 0,
            .range_last = mid,
            .voters = &voters,
            .schema = &schema,
        },
        .{
            .shard_id = 502,
            .kind = "article",
            .range_first = mid + 1,
            .range_last = std.math.maxInt(u64),
            .voters = &voters,
            .schema = &schema,
        },
    };

    const creds = [_]gw_config.Credential{
        .{
            .client = "phase5-admin",
            .token_sha256 = phase5TokenHash(),
            .permissions = .{ .read = true, .write = true, .admin = true },
            .management = true,
        },
    };
    const loopback0 = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
    const ingress_plan = ingress_mod.Plan{
        .listen = loopback0,
        .connections = 16,
        .call_budget = 32,
        .frame_bytes = 64 * 1024,
        .input_bytes = 256 * 1024,
        .response_bytes = 256 * 1024,
        .handshake_ns = 5 * std.time.ns_per_s,
        .drain_ns = 2 * std.time.ns_per_s,
        .certificate = "testdata/client-tls/localhost.pem",
        .private_key = "testdata/client-tls/localhost-key.pem",
        .certificate_bytes = 32 * 1024,
    };

    var node_dirs: [3]std.Io.Dir = undefined;
    var dirs_opened: usize = 0;
    defer for (0..dirs_opened) |i| node_dirs[i].close(io);
    const dir_names = [_][]const u8{ "n1", "n2", "n3" };
    for (0..3) |i| {
        try tmp.dir.createDirPath(io, dir_names[i]);
        node_dirs[i] = try tmp.dir.openDir(io, dir_names[i], .{ .iterate = true });
        dirs_opened += 1;
    }

    var nodes: [3]?*ClusterNode = .{ null, null, null };
    defer for (nodes) |maybe| if (maybe) |n| n.destroy();
    for (0..3) |i| {
        nodes[i] = try ClusterNode.create(root_env, node_dirs[i], .{
            .domain = domain,
            .node_id = i + 1,
            .peer_listen = loopback0,
            .meta_voters = &voters,
            .shards = &shard_specs,
            .credentials = &creds,
            .ingress = ingress_plan,
            .cpu_workers = 4,
            .data_heap_bytes = 32 * 1024 * 1024,
            .control_heap_bytes = 24 * 1024 * 1024,
            .native_heap_bytes = 24 * 1024 * 1024,
            .wal_segment_bytes = 64 * 1024,
            .body_part_bytes = 64 * 1024,
            .checkpoint_wal_bytes = 512 * 1024,
            .tick_ms = 10,
        });
    }
    for (0..3) |i| {
        for (0..3) |j| {
            if (i == j) continue;
            try nodes[i].?.addPeer(j + 1, nodes[j].?.peerAddress());
        }
    }
    for (0..3) |i| try nodes[i].?.awaitReady(15 * std.time.ns_per_s);

    const client = try sdk.Client.create(a, io, .{
        .endpoint = .{ .host = "127.0.0.1", .port = nodes[0].?.clientAddress().getPort(), .server_name = "localhost" },
        .trust = .{ .file = "testdata/client-tls/localhost.pem" },
        .credential = "phase5-secret",
        .expected_domain = domain,
        .expected_client = "phase5-admin",
        .heap_bytes = 16 * 1024 * 1024,
        .active_calls = 16,
        .frame_bytes = 64 * 1024,
        .worker_count = 1,
        .stack_bytes = try sdk.Client.stackBytes(1),
        .handshake_ns = 5 * std.time.ns_per_s,
        .drain_ns = 5 * std.time.ns_per_s,
        .certificate_bytes = 32 * 1024,
    });
    defer {
        client.close();
        client.join() catch {};
        client.destroy() catch {};
    }
    try client.awaitReady();

    // =========================================================================
    // 1. Native Multi-Shard Ingest Normalization:
    //    - Original page ordinal order preserved across shard 501 & shard 502
    //    - Exact `applied` 16B->32B incarnation/revision parity with `getEntity`
    //    - Exact `rejected` reasons (`already_present`, `missing`, `revision_mismatch`, `incarnation_mismatch`)
    //    - `durable_only` fast-path unconditional PUT page returns `.applied` + `outcome == null`
    //    - `get_ingest(from, wait_for_terminal)` pagination & condition-variable wakeup
    // =========================================================================
    var k_lo0_b: [32]u8 = undefined;
    var k_hi0_b: [32]u8 = undefined;
    var k_lo1_b: [32]u8 = undefined;
    var k_hi1_b: [32]u8 = undefined;
    const k_lo0 = try pickKeyForShard("article", true, 1, &k_lo0_b);
    const k_hi0 = try pickKeyForShard("article", false, 2, &k_hi0_b);
    const k_lo1 = try pickKeyForShard("article", true, 3, &k_lo1_b);
    const k_hi1 = try pickKeyForShard("article", false, 4, &k_hi1_b);

    // Seed k_lo0 first via normal mutate so we can test CAS rejections & incarnation parity.
    {
        var jdoc = try wire.json.Document.parse(a, "{\"fields\":{\"title\":\"seed\",\"views\":1}}", client.defaultValueLimits());
        defer jdoc.deinit();
        var mreq: ?*sdk.Request = try sdk.Request.mutation(
            client.environment(),
            .{ .domain = domain, .operation = .put, .key = .{ .kind = "article", .key = k_lo0 } },
            "p5-seed-1",
            &jdoc.value,
            client.defaultInputLimit(),
            client.defaultValueLimits(),
        );
        defer if (mreq) |r| r.release();
        const mres = try client.callSync(&mreq, null);
        defer mres.release();
        try std.testing.expect(mres.value() == .mutation and mres.value().mutation == .applied);
    }

    const sess_id: [16]u8 = @splat(0x71);
    const beg_res = try client.ingestSync(.{ .begin = .{ .id = sess_id, .kinds = &.{"article"} } }, null);
    defer beg_res.release();
    try std.testing.expect(beg_res.value() == .ingest and beg_res.value().ingest.decision == .accepted);
    var handle = beg_res.value().ingest.handle;
    var chain = beg_res.value().ingest.chain;

    // Page 0: mixed operations spanning shard 501 (lo) & shard 502 (hi):
    //   0: k_hi0 conditional PUT(missing)     -> applied (exact inc/rev)
    //   1: k_lo0 conditional PUT(missing)     -> rejected(already_present)
    //   2: k_hi1 PATCH (non-existent)         -> rejected(missing)
    //   3: k_lo0 PUT(bad revision)            -> rejected(revision_mismatch)
    //   4: k_lo0 PUT(bad incarnation)         -> rejected(incarnation_mismatch)
    //   5: k_lo1 conditional PUT(missing)     -> applied (exact inc/rev)
    var k_hi0_inc: [32]u8 = undefined;
    var k_hi0_rev: [32]u8 = undefined;
    {
        const page = try sdk.IngestPage.create(client.environment(), client.defaultInputLimit(), client.defaultValueLimits());
        defer page.destroy();
        var d0 = try wire.json.Document.parse(a, "{\"fields\":{\"title\":\"hi0\",\"views\":10}}", client.defaultValueLimits());
        defer d0.deinit();
        var d1 = try wire.json.Document.parse(a, "{\"fields\":{\"title\":\"dup\",\"views\":20}}", client.defaultValueLimits());
        defer d1.deinit();
        var d2 = try wire.json.Document.parse(a, "{\"fields\":{\"views\":30}}", client.defaultValueLimits());
        defer d2.deinit();
        var d5 = try wire.json.Document.parse(a, "{\"fields\":{\"title\":\"lo1\",\"views\":50}}", client.defaultValueLimits());
        defer d5.deinit();

        try std.testing.expect(try page.append(.{ .header = .{ .domain = domain, .operation = .put, .key = .{ .kind = "article", .key = k_hi0 }, .existence = .missing }, .body = &d0.value }));
        try std.testing.expect(try page.append(.{ .header = .{ .domain = domain, .operation = .put, .key = .{ .kind = "article", .key = k_lo0 }, .existence = .missing }, .body = &d1.value }));
        try std.testing.expect(try page.append(.{ .header = .{ .domain = domain, .operation = .patch, .key = .{ .kind = "article", .key = k_hi1 } }, .body = &d2.value }));
        try std.testing.expect(try page.append(.{ .header = .{ .domain = domain, .operation = .put, .key = .{ .kind = "article", .key = k_lo0 }, .revision = @splat(0xEE) }, .body = &d1.value }));
        try std.testing.expect(try page.append(.{ .header = .{ .domain = domain, .operation = .put, .key = .{ .kind = "article", .key = k_lo0 }, .incarnation = @splat(0xDD) }, .body = &d1.value }));
        try std.testing.expect(try page.append(.{ .header = .{ .domain = domain, .operation = .put, .key = .{ .kind = "article", .key = k_lo1 }, .existence = .missing }, .body = &d5.value }));

        var req: ?*sdk.Request = try sdk.Request.fromIngestPage(page, .{ .handle = handle, .page = 0, .first = 0 });
        defer if (req) |r| r.release();
        const res = try client.callSync(&req, null);
        defer res.release();
        const prog = res.value().ingest;
        try std.testing.expectEqual(@as(u64, 6), prog.received);
        try std.testing.expectEqual(@as(u64, 2), prog.succeeded);
        try std.testing.expectEqual(@as(usize, 6), prog.results.len);
        for (prog.results, 0..) |it, idx| try std.testing.expectEqual(@as(u64, idx), it.ordinal);

        const oc0 = (try prog.results[0].outcome(domain)).?;
        try std.testing.expect(oc0 == .applied);
        k_hi0_inc = oc0.applied.incarnation;
        k_hi0_rev = oc0.applied.revision;
        try std.testing.expectEqualSlices(u8, &@as([16]u8, @splat(0)), k_hi0_inc[16..32]);

        try std.testing.expectEqual(wire.types.Rejection.already_present, (try prog.results[1].outcome(domain)).?.rejected);
        try std.testing.expectEqual(wire.types.Rejection.missing, (try prog.results[2].outcome(domain)).?.rejected);
        try std.testing.expectEqual(wire.types.Rejection.revision_mismatch, (try prog.results[3].outcome(domain)).?.rejected);
        try std.testing.expectEqual(wire.types.Rejection.incarnation_mismatch, (try prog.results[4].outcome(domain)).?.rejected);
        try std.testing.expect((try prog.results[5].outcome(domain)).? == .applied);

        handle = prog.handle;
        chain = prog.chain;
    }

    // Verify `get_ingest(from = 2)` pagination returns ordinals 2..5 with `next == 6`.
    {
        const gres = try client.ingestSync(.{ .get = .{ .id = sess_id, .from = 2 } }, null);
        defer gres.release();
        const gprog = gres.value().ingest;
        try std.testing.expectEqual(@as(usize, 4), gprog.results.len);
        try std.testing.expectEqual(@as(u64, 2), gprog.results[0].ordinal);
        try std.testing.expectEqual(@as(u64, 5), gprog.results[3].ordinal);
        try std.testing.expectEqual(@as(u64, 6), gprog.next);
    }

    // Verify `get_ingest(from = 6, wait_for_terminal = 8)` wakes cleanly via condition variable when page 1 lands!
    const WaitCtx = struct {
        c: *sdk.Client,
        sid: [16]u8,
        got_terminal: u64 = 0,
        got_len: usize = 0,
        got_first_ord: u64 = 0,
        err: ?anyerror = null,

        fn run(ctx: *@This()) void {
            const r = ctx.c.ingestSync(.{ .get = .{ .id = ctx.sid, .from = 6, .wait_for_terminal = 8 } }, null) catch |e| {
                ctx.err = e;
                return;
            };
            defer r.release();
            const p = r.value().ingest;
            ctx.got_terminal = p.terminal;
            ctx.got_len = p.results.len;
            if (p.results.len > 0) ctx.got_first_ord = p.results[0].ordinal;
        }
    };
    var wctx = WaitCtx{ .c = client, .sid = sess_id };
    var waiter_thread = try std.Thread.spawn(.{}, WaitCtx.run, .{&wctx});
    var waiter_joined = false;
    defer if (!waiter_joined) {
        client.close();
        waiter_thread.join();
    };

    try io.sleep(.fromMilliseconds(40), .awake);
    // Page 1: unconditional PUTs across both shards (exercises `durable_only` fast path on local leader!).
    {
        const page = try sdk.IngestPage.create(client.environment(), client.defaultInputLimit(), client.defaultValueLimits());
        defer page.destroy();
        var da = try wire.json.Document.parse(a, "{\"fields\":{\"title\":\"fast-lo\",\"views\":60}}", client.defaultValueLimits());
        defer da.deinit();
        var db = try wire.json.Document.parse(a, "{\"fields\":{\"title\":\"fast-hi\",\"views\":70}}", client.defaultValueLimits());
        defer db.deinit();
        try std.testing.expect(try page.append(.{ .header = .{ .domain = domain, .operation = .put, .key = .{ .kind = "article", .key = k_lo0 } }, .body = &da.value }));
        try std.testing.expect(try page.append(.{ .header = .{ .domain = domain, .operation = .put, .key = .{ .kind = "article", .key = k_hi1 } }, .body = &db.value }));

        var req: ?*sdk.Request = try sdk.Request.fromIngestPage(page, .{ .handle = handle, .page = 1, .first = 6 });
        defer if (req) |r| r.release();
        const res = try client.callSync(&req, null);
        defer res.release();
        const prog = res.value().ingest;
        try std.testing.expectEqual(@as(u64, 8), prog.received);
        try std.testing.expectEqual(@as(usize, 2), prog.results.len);
        try std.testing.expectEqual(@as(u64, 6), prog.results[0].ordinal);
        try std.testing.expectEqual(@as(u64, 7), prog.results[1].ordinal);
        try std.testing.expect(prog.results[0].status == .applied);
        try std.testing.expect(prog.results[1].status == .applied);
        // BOTH local AND remote shard leaders execute `durable_only` fast path (0 outcome blobs on wire)!
        try std.testing.expectEqual(@as(usize, 0), prog.results[0].result.len);
        try std.testing.expectEqual(@as(usize, 0), prog.results[1].result.len);
        try std.testing.expect((try prog.results[0].outcome(domain)) == null);
        try std.testing.expect((try prog.results[1].outcome(domain)) == null);
        handle = prog.handle;
        chain = prog.chain;
    }

    waiter_thread.join();
    waiter_joined = true;
    try std.testing.expect(wctx.err == null);
    try std.testing.expectEqual(@as(u64, 8), wctx.got_terminal);
    try std.testing.expectEqual(@as(usize, 2), wctx.got_len);
    try std.testing.expectEqual(@as(u64, 6), wctx.got_first_ord);

    // Seal session and verify `k_hi0` incarnation/revision matches `getEntity` bit-for-bit!
    {
        const sres = try client.ingestSync(.{ .seal = .{ .handle = handle, .pages = 2, .items = 8, .digest = chain } }, null);
        defer sres.release();
        try std.testing.expect(sres.value().ingest.complete());

        var greq: ?*sdk.Request = try sdk.Request.getEntity(
            client.environment(),
            .{ .key = .{ .kind = "article", .key = k_hi0 }, .mode = .fresh },
            client.defaultInputLimit(),
        );
        defer if (greq) |r| r.release();
        const gres = try client.callSync(&greq, null);
        defer gres.release();
        const ent = gres.value().entity;
        try std.testing.expect(ent.found);
        try std.testing.expectEqualSlices(u8, &k_hi0_inc, &ent.entity.incarnation);
        try std.testing.expectEqualSlices(u8, &k_hi0_rev, &ent.entity.revision);
    }

    // =========================================================================
    // 2. Live HTTP Gateway (`burnish-http`):
    //    - `op: "delete"` RBAC (`writer-no-del` -> 403, `del-only` -> 200)
    //    - Multi-page pipelined `/v1/bulk` with `default_kind` & partial rejections
    //    - Per-item `items[1]` diagnostic on bad bulk item
    //    - `/v1/collections/article/_bulk` with `Content-Type: application/x-ndjson`
    // =========================================================================
    var cfg_path_buf: [256]u8 = undefined;
    const cfg_rel = "gw_phase5.json";
    {
        const w_hash = sha256Hex("tok-write-only");
        const d_hash = sha256Hex("tok-del-only");
        const f_hash = sha256Hex("tok-full");
        const cfg_json = try std.fmt.allocPrint(
            a,
            \\{{
            \\  "listen": "127.0.0.1:0",
            \\  "endpoint_host": "127.0.0.1",
            \\  "endpoint_port": {d},
            \\  "server_name": "localhost",
            \\  "trust_file": "testdata/client-tls/localhost.pem",
            \\  "credential": "phase5-secret",
            \\  "expected_client": "phase5-admin",
            \\  "input_limit_bytes": 512,
            \\  "response_bytes": 262144,
            \\  "auth_tokens": [
            \\    {{"client_id": "writer-no-del", "token_sha256": "{s}", "permissions": {{"read": true, "write": true, "delete": false, "admin": false}}, "kinds": ["article"]}},
            \\    {{"client_id": "del-only", "token_sha256": "{s}", "permissions": {{"read": true, "write": false, "delete": true, "admin": false}}, "kinds": ["article"]}},
            \\    {{"client_id": "full", "token_sha256": "{s}", "permissions": {{"read": true, "write": true, "delete": true, "admin": false}}, "kinds": ["article"]}}
            \\  ]
            \\}}
        ,
            .{ nodes[0].?.clientAddress().getPort(), w_hash, d_hash, f_hash },
        );
        defer a.free(cfg_json);
        const cf = try tmp.dir.createFile(io, cfg_rel, .{});
        defer cf.close(io);
        try cf.writeStreamingAll(io, cfg_json);
    }
    const cfg_abs_len = try tmp.dir.realPathFile(io, cfg_rel, &cfg_path_buf);
    const cfg_abs = cfg_path_buf[0..cfg_abs_len];

    const gw_argv = [_][]const u8{ "zig-out/bin/burnish-http", cfg_abs };
    var child = try std.process.spawn(io, .{ .argv = &gw_argv, .stdout = .pipe, .stderr = .ignore });
    var child_waited = false;
    defer if (!child_waited) {
        std.posix.kill(child.id.?, .TERM) catch {};
        _ = child.wait(io) catch {};
    };

    var line_buf: [256]u8 = undefined;
    var line_len: usize = 0;
    while (line_len < line_buf.len) {
        const n = try child.stdout.?.readStreaming(io, &.{line_buf[line_len .. line_len + 1]});
        if (n == 0) return error.GatewayExitedEarly;
        if (line_buf[line_len] == '\n') break;
        line_len += 1;
    }
    const ready_line = line_buf[0..line_len];
    const rprefix = "ready http=";
    try std.testing.expect(std.mem.startsWith(u8, ready_line, rprefix));
    const addr_s = ready_line[rprefix.len..];
    const colon = std.mem.lastIndexOfScalar(u8, addr_s, ':').?;
    const gaddr = try std.Io.net.IpAddress.parse(addr_s[0..colon], try std.fmt.parseInt(u16, addr_s[colon + 1 ..], 10));

    // 2a. `op: "delete"` RBAC check on `/v1/bulk`: `writer-no-del` -> 403; `del-only` -> 200!
    {
        const del_body = try std.fmt.allocPrint(
            a,
            "{{\"default_kind\":\"article\",\"items\":[{{\"op\":\"delete\",\"key\":\"{s}\"}}]}}",
            .{k_lo1},
        );
        defer a.free(del_body);

        const r_forbid = try httpRaw(a, io, gaddr, "POST", "/v1/bulk", "Authorization: Bearer tok-write-only\r\nContent-Type: application/json\r\n", del_body);
        defer {
            a.free(r_forbid.headers);
            a.free(r_forbid.body);
        }
        try std.testing.expectEqual(@as(u16, 403), r_forbid.status);

        const r_allow = try httpRaw(a, io, gaddr, "POST", "/v1/bulk", "Authorization: Bearer tok-del-only\r\nContent-Type: application/json\r\n", del_body);
        defer {
            a.free(r_allow.headers);
            a.free(r_allow.body);
        }
        try std.testing.expectEqual(@as(u16, 200), r_allow.status);
        try std.testing.expect(std.mem.indexOf(u8, r_allow.body, "\"succeeded\":1") != null);
        try std.testing.expect(std.mem.indexOf(u8, r_allow.body, "\"results\":[{\"ordinal\":0,\"status\":\"applied\"") != null);
    }

    // 2b. Multi-page pipelined `/v1/bulk` (input_limit_bytes=512 forces >= 3 pages!) + `default_kind` + partial rejection
    {
        var body_w: std.Io.Writer.Allocating = .init(a);
        defer body_w.deinit();
        try body_w.writer.writeAll("{\"default_kind\":\"article\",\"items\":[");
        for (0..12) |i| {
            if (i != 0) try body_w.writer.writeByte(',');
            if (i == 5) {
                // Intentionally trigger `already_present` on existing `k_hi0` at ordinal 5
                try body_w.writer.print("{{\"key\":\"{s}\",\"existence\":\"missing\",\"fields\":{{\"title\":\"dup-5\",\"views\":5}}}}", .{k_hi0});
            } else {
                try body_w.writer.print("{{\"key\":\"pipe-{d}\",\"existence\":\"missing\",\"fields\":{{\"title\":\"pipelined document payload number {d} padding padding\",\"views\":{d}}}}}", .{ i, i, i * 10 });
            }
        }
        try body_w.writer.writeAll("]}");

        const r_pipe = try httpRaw(a, io, gaddr, "POST", "/v1/bulk", "Authorization: Bearer tok-full\r\nContent-Type: application/json\r\n", body_w.written());
        defer {
            a.free(r_pipe.headers);
            a.free(r_pipe.body);
        }
        try std.testing.expectEqual(@as(u16, 200), r_pipe.status);
        var parsed_p = try std.json.parseFromSlice(std.json.Value, a, r_pipe.body, .{});
        defer parsed_p.deinit();
        const po = parsed_p.value.object;
        try std.testing.expect(po.get("pages").?.integer >= 3);
        try std.testing.expectEqual(@as(i64, 12), po.get("received").?.integer);
        try std.testing.expectEqual(@as(i64, 11), po.get("succeeded").?.integer);
        const res_arr = po.get("results").?.array.items;
        try std.testing.expectEqual(@as(usize, 12), res_arr.len);
        for (res_arr, 0..) |rv, idx| {
            try std.testing.expectEqual(@as(i64, @intCast(idx)), rv.object.get("ordinal").?.integer);
            if (idx == 5) {
                try std.testing.expectEqualStrings("rejected", rv.object.get("status").?.string);
                try std.testing.expectEqualStrings("already_present", rv.object.get("rejection").?.string);
            } else {
                try std.testing.expectEqualStrings("applied", rv.object.get("status").?.string);
            }
        }
    }

    // 2c. Per-item diagnostic path (`items[1]`) on malformed bulk item
    {
        const bad_body = "{\"default_kind\":\"article\",\"items\":[{\"key\":\"ok\",\"fields\":{\"title\":\"a\"}},{\"key\":\"bad\",\"op\":\"upsert\",\"fields\":{\"title\":\"b\"}}]}";
        const r_bad = try httpRaw(a, io, gaddr, "POST", "/v1/bulk", "Authorization: Bearer tok-full\r\nContent-Type: application/json\r\n", bad_body);
        defer {
            a.free(r_bad.headers);
            a.free(r_bad.body);
        }
        try std.testing.expectEqual(@as(u16, 400), r_bad.status);
        try std.testing.expect(std.mem.indexOf(u8, r_bad.body, "\"path\":\"items[1]\"") != null);
        try std.testing.expect(std.mem.indexOf(u8, r_bad.body, "\"detail\":") != null);
    }

    // 2d. `POST /v1/collections/article/_bulk` with `application/x-ndjson`
    {
        const ndjson_body =
            "{\"key\":\"nd-1\",\"fields\":{\"title\":\"ndjson alpha\",\"views\":101}}\n" ++
            "{\"key\":\"nd-2\",\"fields\":{\"title\":\"ndjson beta\",\"views\":202}}\n";
        const r_nd = try httpRaw(a, io, gaddr, "POST", "/v1/collections/article/_bulk", "Authorization: Bearer tok-full\r\nContent-Type: application/x-ndjson\r\n", ndjson_body);
        defer {
            a.free(r_nd.headers);
            a.free(r_nd.body);
        }
        try std.testing.expectEqual(@as(u16, 200), r_nd.status);
        try std.testing.expect(std.mem.indexOf(u8, r_nd.body, "\"succeeded\":2") != null);
    }

    try std.posix.kill(child.id.?, .TERM);
    const term = try child.wait(io);
    child_waited = true;
    try std.testing.expect(term.success());

    // =========================================================================
    // 3. Live `cli/import.runImport` Streaming CSV & JSONL Import E2E
    // =========================================================================
    const csv_rel = "phase5_sample.csv";
    {
        const cf = try tmp.dir.createFile(io, csv_rel, .{});
        defer cf.close(io);
        try cf.writeStreamingAll(
            io,
            "\xEF\xBB\xBFkey,title,views,zip\r\n" ++
                "csv-1,\"Hello, \"\"Burnish\"\"\r\nLine2\",111,01234\r\n" ++
                "csv-2,Streaming CSV Row,222,94107\r\n",
        );
    }
    var csv_path_buf: [256]u8 = undefined;
    const csv_abs = csv_path_buf[0..try tmp.dir.realPathFile(io, csv_rel, &csv_path_buf)];

    {
        var out_w: std.Io.Writer.Allocating = .init(a);
        defer out_w.deinit();
        try cli_import.runImport(
            a,
            io,
            client,
            64 * 1024,
            64 * 1024,
            15 * std.time.ns_per_s,
            &.{ csv_abs, "--kind", "article", "--batch-size", "1", "--concurrency", "2" },
            &out_w.writer,
        );
        try std.testing.expect(std.mem.indexOf(u8, out_w.written(), "\"phase\":\"sealed\"") != null);
        try std.testing.expect(std.mem.indexOf(u8, out_w.written(), "\"succeeded\":2") != null);
        try std.testing.expect(std.mem.indexOf(u8, out_w.written(), "\"rejected\":0") != null);
    }

    const jsonl_rel = "phase5_sample.jsonl";
    {
        const jf = try tmp.dir.createFile(io, jsonl_rel, .{});
        defer jf.close(io);
        try jf.writeStreamingAll(
            io,
            "{\"_key\":\"jl-1\",\"id\":777,\"title\":\"Lossless Flat JSONL\",\"views\":333}\n" ++
                "{\"key\":\"jl-2\",\"fields\":{\"title\":\"Canonical JSONL\",\"views\":444}}\n",
        );
    }
    var jsonl_path_buf: [256]u8 = undefined;
    const jsonl_abs = jsonl_path_buf[0..try tmp.dir.realPathFile(io, jsonl_rel, &jsonl_path_buf)];

    {
        var out_w: std.Io.Writer.Allocating = .init(a);
        defer out_w.deinit();
        try cli_import.runImport(
            a,
            io,
            client,
            64 * 1024,
            64 * 1024,
            15 * std.time.ns_per_s,
            &.{ jsonl_abs, "--kind", "article", "--batch-size", "2" },
            &out_w.writer,
        );
        try std.testing.expect(std.mem.indexOf(u8, out_w.written(), "\"phase\":\"sealed\"") != null);
        try std.testing.expect(std.mem.indexOf(u8, out_w.written(), "\"succeeded\":2") != null);
    }

    // Verify `csv-1` (preserved multiline quote & leading-zero zip `"01234"`) AND `jl-1` (preserved `id: 777`) via `getEntity`!
    for ([_][]const u8{ "csv-1", "jl-1", "nd-1" }) |k| {
        var greq: ?*sdk.Request = try sdk.Request.getEntity(
            client.environment(),
            .{ .key = .{ .kind = "article", .key = k }, .mode = .fresh, .source = .{ .enabled = true } },
            client.defaultInputLimit(),
        );
        defer if (greq) |r| r.release();
        const gres = try client.callSync(&greq, null);
        defer gres.release();
        const ent = gres.value().entity;
        try std.testing.expect(ent.found);
        const src = ent.source_json.?;
        if (std.mem.eql(u8, k, "csv-1")) {
            try std.testing.expect(std.mem.indexOf(u8, src, "01234") != null);
            try std.testing.expect(std.mem.indexOf(u8, src, "Line2") != null);
        } else if (std.mem.eql(u8, k, "jl-1")) {
            try std.testing.expect(std.mem.indexOf(u8, src, "\"id\":777") != null);
        } else if (std.mem.eql(u8, k, "nd-1")) {
            try std.testing.expect(std.mem.indexOf(u8, src, "ndjson alpha") != null);
        }
    }

    // =========================================================================
    // 4. Phase C (`ZS-341`) Server & CLI Regression Contracts:
    //    - Upfront `ap.page >= st.pages + append_slots` rejection BEFORE mutating any shard
    //    - `ingest_cond` wait timeout returns DeadlineExceeded (NEVER stale `.accepted`)
    //    - CLI `runImport` handles >20 KiB line 1 JSONL with `_key`+`fields` and omitted `--kind`
    // =========================================================================
    {
        const guard_id: [16]u8 = @splat(0x7C);
        const bres = try client.ingestSync(.{ .begin = .{ .id = guard_id, .kinds = &.{"article"} } }, null);
        defer bres.release();
        const bprog = bres.value().ingest;
        try std.testing.expect(bprog.decision == .accepted and bprog.phase == .open);
        const slots = bprog.append_slots;

        // (a) Out-of-window `page == append_slots` rejected upfront BEFORE shard mutation!
        {
            const page = try sdk.IngestPage.create(client.environment(), client.defaultInputLimit(), client.defaultValueLimits());
            defer page.destroy();
            var doc = try wire.json.Document.parse(a, "{\"fields\":{\"title\":\"must-not-write\",\"views\":1}}", client.defaultValueLimits());
            defer doc.deinit();
            try std.testing.expect(try page.append(.{
                .header = .{ .domain = domain, .operation = .put, .key = .{ .kind = "article", .key = "oow-never-written" } },
                .body = &doc.value,
            }));
            var req: ?*sdk.Request = try sdk.Request.fromIngestPage(page, .{ .handle = bprog.handle, .page = slots, .first = 0 });
            defer if (req) |r| r.release();
            const r = try client.callSync(&req, null);
            defer r.release();
            try std.testing.expect(r.value() == .failure);
            try std.testing.expect(r.value().failure.code == .invalid_input);

            // Confirm shard was NEVER mutated!
            var greq: ?*sdk.Request = try sdk.Request.getEntity(
                client.environment(),
                .{ .key = .{ .kind = "article", .key = "oow-never-written" }, .mode = .fresh },
                client.defaultInputLimit(),
            );
            defer if (greq) |gr| gr.release();
            const gres = try client.callSync(&greq, null);
            defer gres.release();
            try std.testing.expect(!gres.value().entity.found);
        }

        // (b) `ingest_cond` wait timeout: send `page = 1` without `page = 0` under a 300ms deadline;
        //     MUST fail with timeout/deadline (NEVER return stale `.accepted`)!
        try std.testing.expect(slots >= 2);
        {
            const page = try sdk.IngestPage.create(client.environment(), client.defaultInputLimit(), client.defaultValueLimits());
            defer page.destroy();
            var doc = try wire.json.Document.parse(a, "{\"fields\":{\"title\":\"wait-gap\",\"views\":2}}", client.defaultValueLimits());
            defer doc.deinit();
            try std.testing.expect(try page.append(.{
                .header = .{ .domain = domain, .operation = .put, .key = .{ .kind = "article", .key = "gap-timeout-key" } },
                .body = &doc.value,
            }));
            var req: ?*sdk.Request = try sdk.Request.fromIngestPage(page, .{ .handle = bprog.handle, .page = 1, .first = 1 });
            defer if (req) |r| r.release();
            const comp = try client.callSyncCompletion(&req, .{ .response_bytes = 64 * 1024, .deadline_ns = 300 * std.time.ns_per_ms });
            switch (comp) {
                .transport => |f| try std.testing.expectEqual(@as(anyerror, error.DeadlineExceeded), f.cause),
                .result => |res| {
                    defer res.release();
                    try std.testing.expect(res.value() == .failure);
                    const code = res.value().failure.code;
                    try std.testing.expect(code == .deadline_exceeded or code == .cancelled);
                },
            }
        }

        const cres = try client.ingestSync(.{ .cancel = bprog.handle }, null);
        cres.release();
    }

    // (c) CLI `runImport` with >20 KiB line 1 JSONL, `_key` + `fields`, and NO `--kind` flag!
    {
        const big_rel = "phase5_big_line1.jsonl";
        const pad = try a.alloc(u8, 20 * 1024);
        defer a.free(pad);
        @memset(pad, 'x');
        const big_line = try std.fmt.allocPrint(
            a,
            "{{\"kind\":\"article\",\"_key\":\"big-l1\",\"fields\":{{\"title\":\"{s}\",\"views\":9001}}}}\n",
            .{pad},
        );
        defer a.free(big_line);
        {
            const bf = try tmp.dir.createFile(io, big_rel, .{});
            defer bf.close(io);
            try bf.writeStreamingAll(io, big_line);
        }
        var big_path_buf: [256]u8 = undefined;
        const big_abs = big_path_buf[0..try tmp.dir.realPathFile(io, big_rel, &big_path_buf)];

        var out_w: std.Io.Writer.Allocating = .init(a);
        defer out_w.deinit();
        try cli_import.runImport(
            a,
            io,
            client,
            64 * 1024,
            64 * 1024,
            15 * std.time.ns_per_s,
            &.{ big_abs, "--batch-size", "2" },
            &out_w.writer,
        );
        try std.testing.expect(std.mem.indexOf(u8, out_w.written(), "\"phase\":\"sealed\"") != null);
        try std.testing.expect(std.mem.indexOf(u8, out_w.written(), "\"succeeded\":1") != null);

        var greq: ?*sdk.Request = try sdk.Request.getEntity(
            client.environment(),
            .{ .key = .{ .kind = "article", .key = "big-l1" }, .mode = .fresh, .source = .{ .enabled = true } },
            client.defaultInputLimit(),
        );
        defer if (greq) |r| r.release();
        const gres = try client.callSync(&greq, null);
        defer gres.release();
        try std.testing.expect(gres.value().entity.found);
        try std.testing.expect(std.mem.indexOf(u8, gres.value().entity.source_json.?, "9001") != null);
    }

    // ZS-370 Regression Gate 1: `cancel_ingest` on an already `.sealed` session MUST preserve
    // `.sealed` immutability (return `.sealed` decision & `.sealed` phase, never revert to `.cancelled`).
    {
        const canc_sealed = try client.ingestSync(.{ .cancel = .{ .id = sess_id, .epoch = 1 } }, null);
        defer canc_sealed.release();
        try std.testing.expect(canc_sealed.value() == .ingest);
        try std.testing.expectEqual(wire.ingestion.Decision.sealed, canc_sealed.value().ingest.decision);
        try std.testing.expectEqual(wire.ingestion.Phase.sealed, canc_sealed.value().ingest.phase);

        const get_after = try client.ingestSync(.{ .get = .{ .id = sess_id, .from = 0 } }, null);
        defer get_after.release();
        try std.testing.expect(get_after.value() == .ingest);
        try std.testing.expectEqual(wire.ingestion.Phase.sealed, get_after.value().ingest.phase);
    }

    // ZS-370 Regression Gate 2: `durable_only` bulk PUT batch with stale/mismatched `schema_fingerprint`
    // submitted across BOTH local shard leader AND remote `.forward_write` shard leader
    // MUST demote out of `durable_only` fast-ack (`durable_ack == false`) and report exact `.rejected_schema`
    // outcomes — NEVER silently acknowledging dropped documents!
    {
        const shard_state = @import("../shard/shard_state.zig");
        const stale_fp: [32]u8 = @splat(0xEE);
        for ([_]*ClusterNode{ nodes[0].?, nodes[1].? }) |caller_node| {
            for ([_]u64{ 501, 502 }) |sid| {
                const stale_item = shard_state.MutationItem{
                    .op = .put,
                    .key = "zs370-stale-fp-doc",
                    .request_id = "",
                    .request_digest = @splat(0x70),
                    .existence = .any,
                    .schema_fingerprint = stale_fp,
                    .is_bulk_ingest = true,
                    .body = "",
                };
                const batch = try shard_state.encodeBatch(a, sid, &.{stale_item});
                defer batch.release();

                var outs: std.ArrayList(shard_state.ItemOutcome) = .empty;
                defer outs.deinit(a);
                var durable_ack = true;
                _ = try caller_node.submitToShardLeaderDurable(sid, batch, 10 * std.time.ns_per_s, true, &outs, &durable_ack, null, null);
                try std.testing.expect(!durable_ack);
                try std.testing.expectEqual(@as(usize, 1), outs.items.len);
                try std.testing.expectEqual(shard_state.OutcomeTag.rejected_schema, outs.items[0].tag);
            }
        }
    }
}
