//! End-to-End Verification Suite for `[GA-LIFE-1]` (`ZS-297` — Data Lifecycle
//! `delete_by_query` · `update_by_query` · Document TTL & Encryption at Rest):
//! 1. **At-Rest Encryption & Online Keyring Rotation (`XChaCha20-Poly1305` -> `AES-256-GCM`)**:
//!    - 3-node non-shared-FS Multi-Raft cluster (`SharedWal` `BRWALSG1`, `BodyStore` `BRBODY02`,
//!      Core segments `BREAT002`, checkpoints `BREAT001`, keyring `BRKEYS01`).
//!    - Raw byte-scan across every regular file in all 3 node directories proves ZERO canary
//!      plaintext exposure on disk both before and after checkpointing & online rotation.
//!    - Online `rotate_encryption_key` (via CLI `burnish admin encryption rotate` & HTTP
//!      `/v1/admin/encryption/rotate`) switches algorithms online with zero downtime; pre-rotation
//!      (`key_id = 1`) and post-rotation (`key_id = 2`) entities remain 100% readable across Warm
//!      Restart (`adopted_restart_image == true`), while missing/wrong KEK fails closed.
//! 2. **Document TTL (`Schema.default_ttl_ms` + Per-Doc `ttl_ms` / `expires_at_ms` / `null`)**:
//!    - Immediate HLC read/search/BM25 (`effectiveStatisticsAt`) and cross-shard outgoing/incoming
//!      join exclusion at exact expiry boundary (prior to background reaping).
//!    - CAS semantics on expired-but-unreaped entities (`PATCH` rejects `.missing`; `PUT(.missing)`
//!      succeeds with a fresh `incarnation` and auto-reconnects dangling cross-shard edges!).
//!    - Background Leader TTL Reaper (`ttlReaperMain`, allowed during `DiskGuard` `flood_stage`)
//!      physically reaps expired docs and compacts `.brb` + Core segments to reclaim disk bytes.
//! 3. **Async `delete_by_query` & `update_by_query` (SDK + HTTP Gateway + CLI + RBAC)**:
//!    - Multi-shard + cross-shard `relations` filtering, `max_docs`, `batch_size`, and
//!      `requests_per_second` pacing with concurrent online search/write latency non-regression.
//!    - Per-entity CAS conflict handling (`conflicts = .proceed` preserving newer client writes vs
//!      `conflicts = .abort` halting immediately with `phase = .aborted_conflict` / HTTP `409`).
//!    - `cancel_by_query`, idempotent retry vs `.collision`, RBAC (`403` / exit `3`), and `"LLIV"`
//!      orphaned coordinator crash reconciliation.
const std = @import("std");
const A = std.mem.Allocator;
const Sha256 = std.crypto.hash.sha2.Sha256;
const envs = @import("../../runtime/environment.zig");
const t = @import("../consensus/types.zig");
const hlc = @import("../journal/hlc.zig");
const model_schema = @import("wimble_kernel").model.schema;
const source_schema = @import("../source/schema.zig");
const ids = @import("../source/identity.zig");
const wire = @import("../../protocol/client/root.zig");
const rels = @import("../../protocol/search/relations.zig");
const ingress_mod = @import("../gateway/ingress.zig");
const gw_config = @import("../gateway/configuration.zig");
const meta_state = @import("meta_state.zig");
const cluster_control = @import("cluster_control.zig");
const cluster_lifecycle = @import("cluster_lifecycle.zig");
const at_rest_cipher = @import("../storage/at_rest_cipher.zig");
const cluster_node = @import("cluster_node.zig");
const ClusterNode = cluster_node.ClusterNode;
const ShardSpec = cluster_node.ShardSpec;
const sdk = @import("../../client.zig");

fn sha256Of(secret: []const u8) [32]u8 {
    var out: [32]u8 = undefined;
    Sha256.hash(secret, &out, .{});
    return out;
}

fn makeSdkClient(a: A, io: std.Io, addr: std.Io.net.IpAddress, domain: [16]u8, token: []const u8) !*sdk.Client {
    const c = try sdk.Client.create(a, io, .{
        .endpoint = .{ .host = "127.0.0.1", .port = addr.getPort(), .server_name = "localhost" },
        .trust = .{ .file = "testdata/client-tls/localhost.pem" },
        .credential = token,
        .expected_domain = domain,
        .heap_bytes = 24 << 20,
        .active_calls = 16,
        .connections = 2,
        .frame_bytes = 64 * 1024,
        .worker_count = 1,
        .stack_bytes = try sdk.Client.stackBytes(1),
        .handshake_ns = 5 * std.time.ns_per_s,
        .drain_ns = 2 * std.time.ns_per_s,
        .certificate_bytes = 64 * 1024,
        .default_input_limit = 512 * 1024,
        .default_response_bytes = 512 * 1024,
        .default_deadline_ns = 20 * std.time.ns_per_s,
    });
    errdefer {
        c.close();
        c.join() catch {};
        c.destroy() catch {};
    }
    try c.awaitReady();
    return c;
}

fn closeSdkClient(c: *sdk.Client) void {
    c.close();
    c.join() catch {};
    c.destroy() catch {};
}

const CliResult = struct {
    exit_code: u8,
    stdout: []u8,
    stderr: []u8,

    fn deinit(self: CliResult, a: A) void {
        a.free(self.stdout);
        a.free(self.stderr);
    }
};

fn runAdminCli(a: A, io: std.Io, extra_args: []const []const u8) !CliResult {
    var argv: std.ArrayList([]const u8) = .empty;
    defer argv.deinit(a);
    try argv.append(a, "zig-out/bin/burnish");
    try argv.append(a, "admin");
    try argv.appendSlice(a, extra_args);

    const res = try std.process.run(a, io, .{ .argv = argv.items });
    const code: u8 = switch (res.term) {
        .exited => |c| c,
        else => 255,
    };
    return .{ .exit_code = code, .stdout = res.stdout, .stderr = res.stderr };
}

fn writeAdminConfigFile(
    a: A,
    io: std.Io,
    dir: std.Io.Dir,
    filename: []const u8,
    p0: u16,
    p1: u16,
    p2: u16,
    secret: []const u8,
) ![]u8 {
    var w: std.Io.Writer.Allocating = .init(a);
    defer w.deinit();
    try w.writer.print(
        \\{{
        \\  "client": {{
        \\    "endpoints": [
        \\      {{"host": "127.0.0.1", "port": {d}, "server_name": "localhost"}},
        \\      {{"host": "127.0.0.1", "port": {d}, "server_name": "localhost"}},
        \\      {{"host": "127.0.0.1", "port": {d}, "server_name": "localhost"}}
        \\    ],
        \\    "trust": {{"file": "testdata/client-tls/localhost.pem"}},
        \\    "credential": "{s}"
        \\  }},
        \\  "input_bytes": 524288,
        \\  "response_bytes": 524288,
        \\  "deadline_ns": 20000000000
        \\}}
    , .{ p0, p1, p2, secret });
    const f = try dir.createFile(io, filename, .{ .truncate = true });
    defer f.close(io);
    try f.writePositionalAll(io, w.written(), 0);

    const dir_real = try dir.realPathFileAlloc(io, ".", a);
    defer a.free(dir_real);
    return std.fmt.allocPrint(a, "{s}/{s}", .{ dir_real, filename });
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

const ParsedHttp = struct {
    status: u16,
    body: []u8,

    fn deinit(self: ParsedHttp, a: A) void {
        a.free(self.body);
    }
};

fn httpCall(a: A, io: std.Io, addr: std.Io.net.IpAddress, method: []const u8, path: []const u8, bearer: ?[]const u8, body: []const u8) !ParsedHttp {
    var req_w: std.Io.Writer.Allocating = .init(a);
    defer req_w.deinit();
    try req_w.writer.print("{s} {s} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n", .{ method, path });
    if (bearer) |tok| {
        try req_w.writer.print("Authorization: Bearer {s}\r\n", .{tok});
    }
    if (body.len != 0) {
        try req_w.writer.print("Content-Type: application/json\r\nContent-Length: {d}\r\n", .{body.len});
    }
    try req_w.writer.writeAll("\r\n");
    if (body.len != 0) try req_w.writer.writeAll(body);
    const req = req_w.written();

    var stream = try addr.connect(io, .{ .mode = .stream });
    defer stream.close(io);
    const fd = stream.socket.handle;
    var sent: usize = 0;
    while (sent < req.len) {
        const n = std.c.write(fd, req[sent..].ptr, req.len - sent);
        if (n <= 0) return error.WriteFailed;
        sent += @intCast(n);
    }
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(a);
    var buf: [4096]u8 = undefined;
    while (true) {
        const n = std.c.read(fd, &buf, buf.len);
        if (n == 0) break;
        if (n < 0) {
            if (std.posix.errno(n) == .INTR) continue;
            return error.ReadFailed;
        }
        try out.appendSlice(a, buf[0..@intCast(n)]);
    }
    const sep = std.mem.indexOf(u8, out.items, "\r\n\r\n") orelse return error.InvalidHttpResponse;
    const head = out.items[0..sep];
    const sp1 = std.mem.indexOfScalar(u8, head, ' ') orelse return error.InvalidHttpResponse;
    const status_str = head[sp1 + 1 ..][0..3];
    const status = try std.fmt.parseInt(u16, status_str, 10);
    return .{ .status = status, .body = try a.dupe(u8, out.items[sep + 4 ..]) };
}

fn assertNoCanaryInTree(a: A, io: std.Io, dir: std.Io.Dir, canary: []const u8) !usize {
    var iter_dir = try dir.openDir(io, ".", .{ .iterate = true });
    defer iter_dir.close(io);

    var files_scanned: usize = 0;
    var it = iter_dir.iterate();
    while (try it.next(io)) |entry| {
        switch (entry.kind) {
            .directory => {
                var sub = try iter_dir.openDir(io, entry.name, .{ .iterate = true });
                defer sub.close(io);
                files_scanned += try assertNoCanaryInTree(a, io, sub, canary);
            },
            .file => {
                const raw = try iter_dir.readFileAllocOptions(io, entry.name, a, .limited(64 * 1024 * 1024), .of(u8), 0);
                defer a.free(raw);
                if (std.mem.indexOf(u8, raw, canary) != null) {
                    std.debug.print("SECURITY FAILURE: Plaintext canary leaked in file `{s}`!\n", .{entry.name});
                    return error.PlaintextLeakedOnDisk;
                }
                files_scanned += 1;
            },
            else => {},
        }
    }
    return files_scanned;
}

fn sumShardZsbBytes(io: std.Io, dir: std.Io.Dir) !u64 {
    var iter_dir = try dir.openDir(io, ".", .{ .iterate = true });
    defer iter_dir.close(io);
    var total: u64 = 0;
    var it = iter_dir.iterate();
    while (try it.next(io)) |entry| {
        if (entry.kind == .directory) {
            var sub = try iter_dir.openDir(io, entry.name, .{ .iterate = true });
            defer sub.close(io);
            total += try sumShardZsbBytes(io, sub);
        } else if (entry.kind == .file and std.mem.endsWith(u8, entry.name, ".brb")) {
            const st = try iter_dir.statFile(io, entry.name, .{});
            total += st.size;
        }
    }
    return total;
}

test "GA-LIFE-1.1: 3-node RF=3 encryption-at-rest (XChaCha20-Poly1305 -> online AES-256-GCM rotation), zero plaintext on disk, warm restart, and wrong/missing KEK fail-closed" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    const domain: [16]u8 = @splat(0x71);
    const loopback0 = try std.Io.net.IpAddress.parse("127.0.0.1", 0);

    var kek: [32]u8 = undefined;
    for (&kek, 0..) |*b, i| b.* = @truncate((i *% 37) ^ 0xA5);

    const root_env = try envs.Environment.create(a, io, null);
    defer root_env.destroy() catch unreachable;

    var art_schema = model_schema.Schema.init(a);
    defer art_schema.deinit();
    _ = try art_schema.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true, .offsets = true });
    _ = try art_schema.addField(.{ .name = "secret_body", .type = .text, .indexed = true, .stored = true });
    const art_refs = [_]source_schema.Reference{.{ .name = "by_author", .target_kind = "author" }};

    var auth_schema = model_schema.Schema.init(a);
    defer auth_schema.deinit();
    _ = try auth_schema.addField(.{ .name = "name", .type = .text, .indexed = true, .stored = true });

    const creds = [_]gw_config.Credential{
        .{
            .client = "life-admin",
            .token_sha256 = sha256Of("life-admin-secret"),
            .permissions = .{ .read = true, .write = true, .admin = true },
        },
        .{
            .client = "life-writer",
            .token_sha256 = sha256Of("life-writer-secret"),
            .permissions = .{ .read = true, .write = true, .admin = false },
        },
    };

    const ingress_plan = ingress_mod.Plan{
        .listen = loopback0,
        .connections = 16,
        .call_budget = 32,
        .frame_bytes = 64 * 1024,
        .input_bytes = 512 * 1024,
        .response_bytes = 512 * 1024,
        .handshake_ns = 5 * std.time.ns_per_s,
        .drain_ns = 2 * std.time.ns_per_s,
        .certificate = "testdata/client-tls/localhost.pem",
        .private_key = "testdata/client-tls/localhost-key.pem",
        .certificate_bytes = 32 * 1024,
    };

    const v123 = [_]t.NodeId{ 1, 2, 3 };
    const shards = [_]ShardSpec{
        .{ .shard_id = 101, .kind = "article", .range_first = 0, .range_last = 0x7fff_ffff_ffff_ffff, .voters = &v123, .schema = &art_schema, .references = &art_refs },
        .{ .shard_id = 102, .kind = "article", .range_first = 0x8000_0000_0000_0000, .range_last = std.math.maxInt(u64), .voters = &v123, .schema = &art_schema, .references = &art_refs },
        .{ .shard_id = 201, .kind = "author", .range_first = 0, .range_last = std.math.maxInt(u64), .voters = &v123, .schema = &auth_schema },
    };

    var tdirs = [3]std.testing.TmpDir{ std.testing.tmpDir(.{}), std.testing.tmpDir(.{}), std.testing.tmpDir(.{}) };
    defer for (&tdirs) |*td| td.cleanup();

    var cfg_tmp = std.testing.tmpDir(.{});
    defer cfg_tmp.cleanup();

    var nodes: [3]?*ClusterNode = .{ null, null, null };
    defer for (&nodes) |*n| {
        if (n.*) |ptr| {
            ptr.destroy();
            n.* = null;
        }
    };

    for (0..3) |i| {
        nodes[i] = try ClusterNode.create(root_env, tdirs[i].dir, .{
            .domain = domain,
            .node_id = i + 1,
            .meta_voters = &v123,
            .peer_listen = loopback0,
            .ingress = ingress_plan,
            .credentials = &creds,
            .shards = &shards,
            .cpu_workers = 2,
            .encryption_kek = kek,
            .encryption_cipher = .xchacha20_poly1305,
        });
    }
    for (0..3) |i| {
        for (0..3) |j| {
            if (i != j) try nodes[i].?.addPeer(j + 1, nodes[j].?.peerAddress());
        }
    }
    for (0..3) |i| try nodes[i].?.awaitReady(15 * std.time.ns_per_s);

    const canary1 = "BRN_AT_REST_SECRET_CANARY_KEY1_XCHACHA_99887766";
    const canary2 = "BRN_AT_REST_SECRET_CANARY_KEY2_AES256GCM_554433";

    {
        const c = try makeSdkClient(a, io, nodes[0].?.clientAddress(), domain, "life-admin-secret");
        defer closeSdkClient(c);

        const ma = try c.mutateJsonSync(
            .{ .domain = domain, .operation = .put, .key = .{ .kind = "author", .key = "grace" } },
            "enc-auth-1",
            "{\"fields\":{\"name\":\"Grace Hopper " ++ canary1 ++ "\"}}",
            null,
        );
        defer ma.release();
        try std.testing.expect(ma.value().mutation == .applied);

        for (0..12) |idx| {
            var kbuf: [32]u8 = undefined;
            var ibuf: [32]u8 = undefined;
            const k = try std.fmt.bufPrint(&kbuf, "enc-doc-{d}", .{idx});
            const req_id = try std.fmt.bufPrint(&ibuf, "enc-put-{d}", .{idx});
            const body = try std.fmt.allocPrint(
                a,
                "{{\"fields\":{{\"title\":\"encrypted doc {d}\",\"secret_body\":\"{s} item {d}\"}},\"references\":{{\"by_author\":[{{\"kind\":\"author\",\"key\":\"grace\"}}]}}}}",
                .{ idx, canary1, idx },
            );
            defer a.free(body);
            const mr = try c.mutateJsonSync(.{ .domain = domain, .operation = .put, .key = .{ .kind = "article", .key = k } }, req_id, body, null);
            defer mr.release();
            try std.testing.expect(mr.value().mutation == .applied);
        }

        // Checkpoint all 3 nodes so `BRIMAGE7`, `BREAT002` Core segments, `BRBODY02` `.brb`, `meta.ckpt`, and `shard.ckpt` hit disk!
        for (0..3) |i| try nodes[i].?.checkpointAllLocalShards();

        for (0..3) |i| {
            const scanned = try assertNoCanaryInTree(a, io, tdirs[i].dir, canary1);
            try std.testing.expect(scanned >= 5);
        }

        // Non-admin credential MUST be denied `rotate_encryption_key` (`Forbidden`).
        {
            const cw = try makeSdkClient(a, io, nodes[1].?.clientAddress(), domain, "life-writer-secret");
            defer closeSdkClient(cw);
            const denied = try cw.rotateEncryptionKeySync(.{ .domain = domain, .algorithm = "aes-256-gcm" }, null);
            defer denied.release();
            try std.testing.expect(denied.value() == .failure);
            try std.testing.expectEqual(wire.types.Code.forbidden, denied.value().failure.code);
        }

        // Online rotation #1 via HTTP Gateway (`POST /v1/admin/encryption/rotate` -> `aes-256-gcm`, `key_id = 2`)
        // AND rotation #2 via CLI (`burnish admin encryption rotate` -> `key_id = 3`)!
        const ep_str = try std.fmt.allocPrint(a, "127.0.0.1:{d}", .{nodes[1].?.clientAddress().getPort()});
        defer a.free(ep_str);
        var gw_child = try std.process.spawn(io, .{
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
                "life-admin-secret",
                "--workers",
                "1",
            },
            .stdout = .pipe,
            .stderr = .ignore,
        });
        defer {
            if (gw_child.id) |pid| std.posix.kill(pid, .TERM) catch {};
            _ = gw_child.wait(io) catch {};
        }
        const gw_addr = try readReadyAddress(io, gw_child.stdout.?, "ready http=");

        const rot_http = try httpCall(a, io, gw_addr, "POST", "/v1/admin/encryption/rotate", null, "{\"algorithm\":\"aes-256-gcm\"}");
        defer rot_http.deinit(a);
        try std.testing.expectEqual(@as(u16, 200), rot_http.status);
        try std.testing.expect(std.mem.indexOf(u8, rot_http.body, "\"active_key_id\":2") != null);
        try std.testing.expect(std.mem.indexOf(u8, rot_http.body, "\"algorithm\":\"aes-256-gcm\"") != null);

        // Verify ALL 3 nodes synchronized `active_key_id == 2` (`aes_256_gcm`)!
        for (0..3) |i| {
            const pk = nodes[i].?.cipher_handle.?.primaryKey();
            try std.testing.expectEqual(@as(u24, 2), pk.key_id);
            try std.testing.expectEqual(at_rest_cipher.Algorithm.aes_256_gcm, pk.algorithm);
        }

        // Write post-rotation entities (encrypted with `key_id = 2` AES-256-GCM) and rotate once more via CLI!
        for (12..20) |idx| {
            var kbuf: [32]u8 = undefined;
            var ibuf: [32]u8 = undefined;
            const k = try std.fmt.bufPrint(&kbuf, "enc-doc-{d}", .{idx});
            const req_id = try std.fmt.bufPrint(&ibuf, "enc-put-{d}", .{idx});
            const body = try std.fmt.allocPrint(
                a,
                "{{\"fields\":{{\"title\":\"encrypted doc {d}\",\"secret_body\":\"{s} item {d}\"}},\"references\":{{\"by_author\":[{{\"kind\":\"author\",\"key\":\"grace\"}}]}}}}",
                .{ idx, canary2, idx },
            );
            defer a.free(body);
            const mr = try c.mutateJsonSync(.{ .domain = domain, .operation = .put, .key = .{ .kind = "article", .key = k } }, req_id, body, null);
            defer mr.release();
            try std.testing.expect(mr.value().mutation == .applied);
        }

        const admin_cfg = try writeAdminConfigFile(
            a,
            io,
            cfg_tmp.dir,
            "enc-admin.json",
            nodes[0].?.clientAddress().getPort(),
            nodes[1].?.clientAddress().getPort(),
            nodes[2].?.clientAddress().getPort(),
            "life-admin-secret",
        );
        defer a.free(admin_cfg);

        const rot_cli = try runAdminCli(a, io, &.{ admin_cfg, "encryption", "rotate", "--yes", "--json" });
        defer rot_cli.deinit(a);
        try std.testing.expectEqual(@as(u8, 0), rot_cli.exit_code);
        try std.testing.expect(std.mem.indexOf(u8, rot_cli.stdout, "\"active_key_id\":3") != null);

        for (0..3) |i| {
            try nodes[i].?.checkpointAllLocalShards();
            _ = try assertNoCanaryInTree(a, io, tdirs[i].dir, canary1);
            _ = try assertNoCanaryInTree(a, io, tdirs[i].dir, canary2);
        }
    }

    // Stop Node 1, test fail-closed rejection on missing KEK and wrong KEK, then Warm-Restart Node 1!
    const old_peer1 = nodes[0].?.peerAddress();
    _ = old_peer1;
    nodes[0].?.destroy();
    nodes[0] = null;

    try std.testing.expectError(error.MissingEncryptionKey, ClusterNode.create(root_env, tdirs[0].dir, .{
        .domain = domain,
        .node_id = 1,
        .meta_voters = &v123,
        .peer_listen = loopback0,
        .ingress = ingress_plan,
        .credentials = &creds,
        .shards = &shards,
        .cpu_workers = 2,
        .encryption_kek = null,
    }));

    var wrong_kek = kek;
    wrong_kek[0] ^= 0x01;
    try std.testing.expectError(error.InvalidMasterKey, ClusterNode.create(root_env, tdirs[0].dir, .{
        .domain = domain,
        .node_id = 1,
        .meta_voters = &v123,
        .peer_listen = loopback0,
        .ingress = ingress_plan,
        .credentials = &creds,
        .shards = &shards,
        .cpu_workers = 2,
        .encryption_kek = wrong_kek,
    }));

    // Valid KEK Warm-Restarts cleanly without corrupting or losing any rotated-key data!
    nodes[0] = try ClusterNode.create(root_env, tdirs[0].dir, .{
        .domain = domain,
        .node_id = 1,
        .meta_voters = &v123,
        .peer_listen = loopback0,
        .ingress = ingress_plan,
        .credentials = &creds,
        .shards = &shards,
        .cpu_workers = 2,
        .encryption_kek = kek,
    });
    for (1..3) |j| {
        try nodes[0].?.addPeer(j + 1, nodes[j].?.peerAddress());
        try nodes[j].?.addPeer(1, nodes[0].?.peerAddress());
    }
    try nodes[0].?.awaitReady(15 * std.time.ns_per_s);

    {
        nodes[0].?.raft_lock.lockUncancelable(io);
        const w101 = nodes[0].?.local_shards.get(101).?;
        const adopted = w101.adopted_restart_image;
        nodes[0].?.raft_lock.unlock(io);
        try std.testing.expect(adopted);
    }

    {
        const c = try makeSdkClient(a, io, nodes[0].?.clientAddress(), domain, "life-admin-secret");
        defer closeSdkClient(c);

        // Verify both pre-rotation (`enc-doc-0`, `key_id = 1`) and post-rotation (`enc-doc-15`, `key_id = 2`) Point-GET + Highlight + Join!
        const g0 = try c.getEntitySync(.{ .key = .{ .kind = "article", .key = "enc-doc-0" }, .mode = .fresh }, null);
        defer g0.release();
        try std.testing.expect(g0.value().entity.found);
        try std.testing.expect(std.mem.indexOf(u8, g0.value().entity.source_json.?, canary1) != null);

        const g15 = try c.getEntitySync(.{ .key = .{ .kind = "article", .key = "enc-doc-15" }, .mode = .fresh }, null);
        defer g15.release();
        try std.testing.expect(g15.value().entity.found);
        try std.testing.expect(std.mem.indexOf(u8, g15.value().entity.source_json.?, canary2) != null);

        const stages = [_]rels.Stage{.{
            .field = "by_author",
            .direction = .outgoing,
            .target_kind = "author",
        }};
        const sr = try c.searchSync(.{
            .kinds = &.{"article"},
            .query = .match_all,
            .relations = .{ .stages = &stages, .conditions = &.{.{ .exists = .{ .stage = 0 } }}, .root = 0 },
            .highlight = .{ .fields = &.{"title"} },
            .limit = 50,
            .mode = .fresh,
        }, null);
        defer sr.release();
        try std.testing.expectEqual(@as(u64, 20), sr.value().search.count);
    }
}

test "GA-LIFE-1.2: Document TTL (default_ttl_ms, ttl_ms/expires_at_ms/null override, immediate HLC BM25/join exclusion, CAS incarnation renewal, dangling reconnect & physical disk reclamation)" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    const domain: [16]u8 = @splat(0x72);
    const loopback0 = try std.Io.net.IpAddress.parse("127.0.0.1", 0);

    const root_env = try envs.Environment.create(a, io, null);
    defer root_env.destroy() catch unreachable;

    var sess_schema = model_schema.Schema.init(a);
    defer sess_schema.deinit();
    _ = try sess_schema.addField(.{ .name = "token_tag", .type = .text, .indexed = true, .stored = true });
    _ = try sess_schema.addField(.{ .name = "payload", .type = .text, .indexed = false, .stored = true });

    var art_schema = model_schema.Schema.init(a);
    defer art_schema.deinit();
    _ = try art_schema.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true });
    const art_refs = [_]source_schema.Reference{.{ .name = "active_session", .target_kind = "session" }};

    const creds = [_]gw_config.Credential{.{
        .client = "ttl-admin",
        .token_sha256 = sha256Of("ttl-secret"),
        .permissions = .{ .read = true, .write = true, .admin = true },
    }};

    const ingress_plan = ingress_mod.Plan{
        .listen = loopback0,
        .connections = 16,
        .call_budget = 32,
        .frame_bytes = 64 * 1024,
        .input_bytes = 512 * 1024,
        .response_bytes = 512 * 1024,
        .handshake_ns = 5 * std.time.ns_per_s,
        .drain_ns = 2 * std.time.ns_per_s,
        .certificate = "testdata/client-tls/localhost.pem",
        .private_key = "testdata/client-tls/localhost-key.pem",
        .certificate_bytes = 32 * 1024,
    };

    const v1 = [_]t.NodeId{1};
    const shards = [_]ShardSpec{
        .{ .shard_id = 101, .kind = "session", .range_first = 0, .range_last = std.math.maxInt(u64), .voters = &v1, .schema = &sess_schema, .default_ttl_ms = 500 },
        .{ .shard_id = 201, .kind = "article", .range_first = 0, .range_last = std.math.maxInt(u64), .voters = &v1, .schema = &art_schema, .references = &art_refs },
    };

    var tdir = std.testing.tmpDir(.{});
    defer tdir.cleanup();

    const node = try ClusterNode.create(root_env, tdir.dir, .{
        .domain = domain,
        .node_id = 1,
        .meta_voters = &v1,
        .peer_listen = loopback0,
        .ingress = ingress_plan,
        .credentials = &creds,
        .shards = &shards,
        .cpu_workers = 2,
        .body_part_bytes = 64 * 1024,
    });
    defer node.destroy();
    try node.awaitReady(10 * std.time.ns_per_s);

    const c = try makeSdkClient(a, io, node.clientAddress(), domain, "ttl-secret");
    defer closeSdkClient(c);

    // 1. Insert `s-never` (`"ttl_ms": null` overrides `default_ttl_ms = 500`!), `s-fast` (`"ttl_ms": 220`), and `art-linked` -> `s-fast`.
    {
        const r_never = try c.mutateJsonSync(
            .{ .domain = domain, .operation = .put, .key = .{ .kind = "session", .key = "s-never" } },
            "ttl-put-never",
            "{\"fields\":{\"token_tag\":\"common unique_never\",\"payload\":\"permanent\"},\"ttl_ms\":null}",
            null,
        );
        defer r_never.release();
        try std.testing.expect(r_never.value().mutation == .applied);
    }

    var s_fast_inc1: [32]u8 = undefined;
    {
        const r_fast = try c.mutateJsonSync(
            .{ .domain = domain, .operation = .put, .key = .{ .kind = "session", .key = "s-fast" } },
            "ttl-put-fast",
            "{\"fields\":{\"token_tag\":\"common ephemeral_term\",\"payload\":\"short\"},\"ttl_ms\":220}",
            null,
        );
        defer r_fast.release();
        try std.testing.expect(r_fast.value().mutation == .applied);
        s_fast_inc1 = r_fast.value().mutation.applied.entity.incarnation;
    }
    {
        const r_art = try c.mutateJsonSync(
            .{ .domain = domain, .operation = .put, .key = .{ .kind = "article", .key = "art-linked" } },
            "ttl-put-art",
            "{\"fields\":{\"title\":\"protected resource\"},\"references\":{\"active_session\":[{\"kind\":\"session\",\"key\":\"s-fast\"}]}}",
            null,
        );
        defer r_art.release();
        try std.testing.expect(r_art.value().mutation == .applied);
    }

    // Before expiry: `session` count == 2, and `article -> active_session -> session` join returns `art-linked`!
    const out_stage = [_]rels.Stage{.{ .field = "active_session", .direction = .outgoing, .target_kind = "session" }};
    {
        const s_all = try c.searchSync(.{ .kinds = &.{"session"}, .query = .match_all, .limit = 10, .mode = .fresh }, null);
        defer s_all.release();
        try std.testing.expectEqual(@as(u64, 2), s_all.value().search.count);

        const s_join = try c.searchSync(.{
            .kinds = &.{"article"},
            .query = .match_all,
            .relations = .{ .stages = &out_stage, .conditions = &.{.{ .exists = .{ .stage = 0 } }}, .root = 0 },
            .limit = 10,
            .mode = .fresh,
        }, null);
        defer s_join.release();
        try std.testing.expectEqual(@as(u64, 1), s_join.value().search.count);
    }

    // Wait 260ms so `s-fast` crosses its TTL boundary.
    io.sleep(.fromMilliseconds(260), .awake) catch {};

    // Immediately after expiry:
    // - Point-GET `s-fast` -> `found == false`
    // - BM25 term search on `"common"` & `"ephemeral_term"` succeeds with exact `effectiveStatisticsAt` (count == 1, 0 `InvalidCorpus`)!
    // - Cross-shard join `article -> active_session -> session` returns 0 (target `s-fast` is now dangling!)
    {
        const ge = try c.getEntitySync(.{ .key = .{ .kind = "session", .key = "s-fast" }, .mode = .fresh }, null);
        defer ge.release();
        try std.testing.expect(!ge.value().entity.found);

        const qnodes = [_]wire.types.QueryNode{.{ .term = .{ .field = "token_tag", .value = "common" } }};
        const s_bm25 = try c.searchSync(.{
            .kinds = &.{"session"},
            .query = .{ .plan = .{ .nodes = &qnodes, .root = 0 } },
            .limit = 10,
            .mode = .fresh,
        }, null);
        defer s_bm25.release();
        try std.testing.expectEqual(@as(u64, 1), s_bm25.value().search.count);
        try std.testing.expectEqualStrings("s-never", s_bm25.value().search.hits[0].key);

        const s_join = try c.searchSync(.{
            .kinds = &.{"article"},
            .query = .match_all,
            .relations = .{ .stages = &out_stage, .conditions = &.{.{ .exists = .{ .stage = 0 } }}, .root = 0 },
            .limit = 10,
            .mode = .fresh,
        }, null);
        defer s_join.release();
        try std.testing.expectEqual(@as(u64, 0), s_join.value().search.count);
    }

    // CAS on expired `s-fast`: `PATCH` rejects as `.missing`; `PUT(.missing)` succeeds with a brand-new `incarnation`
    // AND automatically reconnects `art-linked` in the cross-shard join!
    {
        const r_patch = try c.mutateJsonSync(
            .{ .domain = domain, .operation = .patch, .existence = .present, .key = .{ .kind = "session", .key = "s-fast" } },
            "ttl-patch-expired",
            "{\"fields\":{\"payload\":\"should-fail\"}}",
            null,
        );
        defer r_patch.release();
        try std.testing.expect(r_patch.value().mutation == .rejected);

        const r_recreate = try c.mutateJsonSync(
            .{ .domain = domain, .operation = .put, .existence = .missing, .key = .{ .kind = "session", .key = "s-fast" } },
            "ttl-recreate-fast",
            "{\"fields\":{\"token_tag\":\"reborn\",\"payload\":\"renewed\"},\"ttl_ms\":180}",
            null,
        );
        defer r_recreate.release();
        try std.testing.expect(r_recreate.value().mutation == .applied);
        try std.testing.expect(!std.mem.eql(u8, &s_fast_inc1, &r_recreate.value().mutation.applied.entity.incarnation));

        const s_join_reborn = try c.searchSync(.{
            .kinds = &.{"article"},
            .query = .match_all,
            .relations = .{ .stages = &out_stage, .conditions = &.{.{ .exists = .{ .stage = 0 } }}, .root = 0 },
            .limit = 10,
            .mode = .fresh,
        }, null);
        defer s_join_reborn.release();
        try std.testing.expectEqual(@as(u64, 1), s_join_reborn.value().search.count);
    }

    // 2. Physical disk reclamation + `flood_stage` reaping test:
    //    - Verify `s-default` with no explicit `ttl_ms` inherits `Schema.default_ttl_ms = 500`!
    //    - Write 8 documents (~384 KiB raw / ~288 KiB compressed across 8 `.brb` parts) with `"ttl_ms": 2500`,
    //      checkpoint to seal `.brb` parts on disk while all 8 are live, trip `DiskGuard` `flood_stage`
    //      (verifying `PUT` is rejected while background Leader TTL Reaper STILL reaps expired docs!),
    //      and prove `.brb` disk bytes shrink >4x while `s-never` survives!
    {
        const r_def = try c.mutateJsonSync(
            .{ .domain = domain, .operation = .put, .key = .{ .kind = "session", .key = "s-default" } },
            "ttl-put-default",
            "{\"fields\":{\"token_tag\":\"default_inherited\",\"payload\":\"inherits_500ms\"}}",
            null,
        );
        defer r_def.release();
        try std.testing.expect(r_def.value().mutation == .applied);
    }

    var bulky_val: [48 * 1024]u8 = undefined;
    var prng = std.Random.DefaultPrng.init(0x5eed_cafe);
    const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    for (0..8) |idx| {
        for (&bulky_val) |*ch| ch.* = alphabet[prng.random().uintLessThan(usize, alphabet.len)];
        var kbuf: [32]u8 = undefined;
        var ibuf: [32]u8 = undefined;
        const k = try std.fmt.bufPrint(&kbuf, "bulk-ttl-{d}", .{idx});
        const req_id = try std.fmt.bufPrint(&ibuf, "bulk-ttl-put-{d}", .{idx});
        const body = try std.fmt.allocPrint(a, "{{\"fields\":{{\"token_tag\":\"bulk\",\"payload\":\"{s}\"}},\"ttl_ms\":2500}}", .{&bulky_val});
        defer a.free(body);
        const mr = try c.mutateJsonSync(.{ .domain = domain, .operation = .put, .key = .{ .kind = "session", .key = k } }, req_id, body, null);
        defer mr.release();
        try std.testing.expect(mr.value().mutation == .applied);
    }
    try node.checkpointAllLocalShards();

    var shard101_dir = try tdir.dir.openDir(io, "shards/shard-101", .{ .iterate = true });
    defer shard101_dir.close(io);
    const peak_zsb_bytes = try sumShardZsbBytes(io, shard101_dir);
    try std.testing.expect(peak_zsb_bytes >= 200 * 1024);

    // Trip `DiskGuard` ENOSPC `flood_stage`: new `PUT` MUST reject (`resource_exhausted`),
    // while `ttlReaperMain` (`is_ttl_reap = true` `.delete`) MUST continue reaping all 10+ ephemeral docs!
    node.disk_guard.tripEnospc();
    {
        const r_flood = try c.mutateJsonSync(
            .{ .domain = domain, .operation = .put, .key = .{ .kind = "session", .key = "blocked-by-flood" } },
            "ttl-flood-put",
            "{\"fields\":{\"token_tag\":\"flood\",\"payload\":\"blocked\"}}",
            null,
        );
        defer r_flood.release();
        try std.testing.expect(r_flood.value() == .failure);
        try std.testing.expectEqual(wire.types.Code.resource_exhausted, r_flood.value().failure.code);
    }

    var wait_rounds: usize = 0;
    while (wait_rounds < 80) : (wait_rounds += 1) {
        if (node.ttl.reaped_docs_total.load(.acquire) >= 10) break;
        io.sleep(.fromMilliseconds(100), .awake) catch {};
    }
    try std.testing.expect(node.ttl.reaped_docs_total.load(.acquire) >= 10);

    // Verify `s-default` (inherited `default_ttl_ms = 500`) was also expired and reaped!
    {
        const ge_def = try c.getEntitySync(.{ .key = .{ .kind = "session", .key = "s-default" }, .mode = .fresh }, null);
        defer ge_def.release();
        try std.testing.expect(!ge_def.value().entity.found);
    }

    // Force final checkpoint so unreferenced `.brb` parts & tombstoned segments are physically unlinked!
    try node.checkpointAllLocalShards();
    const post_reap_zsb_bytes = try sumShardZsbBytes(io, shard101_dir);
    try std.testing.expect(post_reap_zsb_bytes < peak_zsb_bytes / 4);

    // `s-never` (`"ttl_ms": null`) MUST still be alive!
    const ge_never = try c.getEntitySync(.{ .key = .{ .kind = "session", .key = "s-never" }, .mode = .fresh }, null);
    defer ge_never.release();
    try std.testing.expect(ge_never.value().entity.found);
}

test "GA-LIFE-1.3: Async delete_by_query & update_by_query (multi-shard + relations, CAS proceed/abort, pacing + online latency non-regression, cancel, CLI/HTTP & orphan recovery)" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    const domain: [16]u8 = @splat(0x73);
    const loopback0 = try std.Io.net.IpAddress.parse("127.0.0.1", 0);

    const root_env = try envs.Environment.create(a, io, null);
    defer root_env.destroy() catch unreachable;

    var art_schema = model_schema.Schema.init(a);
    defer art_schema.deinit();
    _ = try art_schema.addField(.{ .name = "category", .type = .text, .indexed = true, .stored = true });
    _ = try art_schema.addField(.{ .name = "status", .type = .text, .indexed = true, .stored = true });
    _ = try art_schema.addField(.{ .name = "views", .type = .u64, .indexed = true, .stored = true, .fast = true });
    const art_refs = [_]source_schema.Reference{.{ .name = "by_author", .target_kind = "author" }};

    var auth_schema = model_schema.Schema.init(a);
    defer auth_schema.deinit();
    _ = try auth_schema.addField(.{ .name = "tier", .type = .text, .indexed = true, .stored = true });

    const creds = [_]gw_config.Credential{
        .{
            .client = "byq-admin",
            .token_sha256 = sha256Of("byq-admin-secret"),
            .permissions = .{ .read = true, .write = true, .admin = true },
        },
        .{
            .client = "byq-reader",
            .token_sha256 = sha256Of("byq-reader-secret"),
            .permissions = .{ .read = true, .write = false, .admin = false },
        },
    };

    const ingress_plan = ingress_mod.Plan{
        .listen = loopback0,
        .connections = 24,
        .call_budget = 48,
        .frame_bytes = 64 * 1024,
        .input_bytes = 512 * 1024,
        .response_bytes = 512 * 1024,
        .handshake_ns = 5 * std.time.ns_per_s,
        .drain_ns = 2 * std.time.ns_per_s,
        .certificate = "testdata/client-tls/localhost.pem",
        .private_key = "testdata/client-tls/localhost-key.pem",
        .certificate_bytes = 32 * 1024,
    };

    const v12 = [_]t.NodeId{ 1, 2 };
    const v23 = [_]t.NodeId{ 2, 3 };
    const v13 = [_]t.NodeId{ 1, 3 };
    const v123 = [_]t.NodeId{ 1, 2, 3 };
    const shards = [_]ShardSpec{
        .{ .shard_id = 101, .kind = "article", .range_first = 0, .range_last = 0x7fff_ffff_ffff_ffff, .voters = &v12, .schema = &art_schema, .references = &art_refs },
        .{ .shard_id = 102, .kind = "article", .range_first = 0x8000_0000_0000_0000, .range_last = std.math.maxInt(u64), .voters = &v23, .schema = &art_schema, .references = &art_refs },
        .{ .shard_id = 201, .kind = "author", .range_first = 0, .range_last = std.math.maxInt(u64), .voters = &v13, .schema = &auth_schema },
    };

    var tdirs = [3]std.testing.TmpDir{ std.testing.tmpDir(.{}), std.testing.tmpDir(.{}), std.testing.tmpDir(.{}) };
    defer for (&tdirs) |*td| td.cleanup();
    var cfg_tmp = std.testing.tmpDir(.{});
    defer cfg_tmp.cleanup();

    var nodes: [3]?*ClusterNode = .{ null, null, null };
    defer for (&nodes) |*n| {
        if (n.*) |ptr| {
            ptr.destroy();
            n.* = null;
        }
    };

    for (0..3) |i| {
        nodes[i] = try ClusterNode.create(root_env, tdirs[i].dir, .{
            .domain = domain,
            .node_id = i + 1,
            .meta_voters = &v123,
            .peer_listen = loopback0,
            .ingress = ingress_plan,
            .credentials = &creds,
            .shards = &shards,
            .cpu_workers = 2,
        });
    }
    for (0..3) |i| {
        for (0..3) |j| {
            if (i != j) try nodes[i].?.addPeer(j + 1, nodes[j].?.peerAddress());
        }
    }
    for (0..3) |i| try nodes[i].?.awaitReady(15 * std.time.ns_per_s);

    const c = try makeSdkClient(a, io, nodes[0].?.clientAddress(), domain, "byq-admin-secret");
    defer closeSdkClient(c);

    // Seed authors (`gold` vs `free`) and 80 articles across shards 101 & 102!
    {
        const a1 = try c.mutateJsonSync(.{ .domain = domain, .operation = .put, .key = .{ .kind = "author", .key = "au-gold" } }, "seed-au-1", "{\"fields\":{\"tier\":\"gold\"}}", null);
        defer a1.release();
        const a2 = try c.mutateJsonSync(.{ .domain = domain, .operation = .put, .key = .{ .kind = "author", .key = "au-free" } }, "seed-au-2", "{\"fields\":{\"tier\":\"free\"}}", null);
        defer a2.release();
    }
    for (0..80) |idx| {
        var kbuf: [32]u8 = undefined;
        var ibuf: [32]u8 = undefined;
        const k = try std.fmt.bufPrint(&kbuf, "art-{d}", .{idx});
        const req_id = try std.fmt.bufPrint(&ibuf, "seed-art-{d}", .{idx});
        const au = if (idx < 30) "au-gold" else "au-free";
        const cat = if (idx < 20) "promo" else if (idx < 30) "archive" else "bulk_del";
        const body = try std.fmt.allocPrint(
            a,
            "{{\"fields\":{{\"category\":\"{s}\",\"status\":\"draft\",\"views\":{d}}},\"references\":{{\"by_author\":[{{\"kind\":\"author\",\"key\":\"{s}\"}}]}}}}",
            .{ cat, idx, au },
        );
        defer a.free(body);
        const mr = try c.mutateJsonSync(.{ .domain = domain, .operation = .put, .key = .{ .kind = "article", .key = k } }, req_id, body, null);
        defer mr.release();
        try std.testing.expect(mr.value().mutation == .applied);
    }

    // Start `burnish-http` connected to Node 1 (where Shard 102 is REMOTE on Nodes 2 & 3 -> exercises `op = 10` remote revision RPC!).
    const ep_str = try std.fmt.allocPrint(a, "127.0.0.1:{d}", .{nodes[0].?.clientAddress().getPort()});
    defer a.free(ep_str);
    var gw_child = try std.process.spawn(io, .{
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
            "byq-admin-secret",
            "--workers",
            "2",
        },
        .stdout = .pipe,
        .stderr = .ignore,
    });
    defer {
        if (gw_child.id) |pid| std.posix.kill(pid, .TERM) catch {};
        _ = gw_child.wait(io) catch {};
    }
    const gw_addr = try readReadyAddress(io, gw_child.stdout.?, "ready http=");

    // 1. HTTP `POST /v1/_update_by_query` with cross-shard `relation` filter (`by_author` -> `tier == "gold"`, 30 docs across shards 101 & 102)!
    {
        const ubq_json =
            \\{
            \\  "id": "00112233445566778899aabbccddeeff",
            \\  "kinds": ["article"],
            \\  "query": "match_all",
            \\  "filter": {
            \\    "relation": {
            \\      "field": "by_author",
            \\      "direction": "outgoing",
            \\      "targets": ["author"],
            \\      "where": {"term": {"field": "tier", "value": "gold"}}
            \\    }
            \\  },
            \\  "batch_size": 8,
            \\  "wait_terminal": true,
            \\  "patch": {"fields": {"status": "published"}}
            \\}
        ;
        const resp = try httpCall(a, io, gw_addr, "POST", "/v1/_update_by_query", null, ubq_json);
        defer resp.deinit(a);
        try std.testing.expectEqual(@as(u16, 200), resp.status);
        try std.testing.expect(std.mem.indexOf(u8, resp.body, "\"phase\":\"completed\"") != null);
        try std.testing.expect(std.mem.indexOf(u8, resp.body, "\"matched\":30") != null);
        try std.testing.expect(std.mem.indexOf(u8, resp.body, "\"succeeded\":30") != null);

        // Idempotent retry with `wait_terminal = false` MUST return `.accepted` (200), whereas mismatched query on same `id` MUST return `.collision` (409)!
        const retry_json =
            \\{
            \\  "id": "00112233445566778899aabbccddeeff",
            \\  "kinds": ["article"],
            \\  "query": "match_all",
            \\  "filter": {
            \\    "relation": {
            \\      "field": "by_author",
            \\      "direction": "outgoing",
            \\      "targets": ["author"],
            \\      "where": {"term": {"field": "tier", "value": "gold"}}
            \\    }
            \\  },
            \\  "batch_size": 8,
            \\  "wait_terminal": false,
            \\  "patch": {"fields": {"status": "published"}}
            \\}
        ;
        const retry_resp = try httpCall(a, io, gw_addr, "POST", "/v1/_update_by_query", null, retry_json);
        defer retry_resp.deinit(a);
        try std.testing.expectEqual(@as(u16, 200), retry_resp.status);
        try std.testing.expect(std.mem.indexOf(u8, retry_resp.body, "\"decision\":\"accepted\"") != null);

        const coll_resp = try httpCall(
            a,
            io,
            gw_addr,
            "POST",
            "/v1/_delete_by_query",
            null,
            "{\"id\":\"00112233445566778899aabbccddeeff\",\"kinds\":[\"article\"]}",
        );
        defer coll_resp.deinit(a);
        try std.testing.expectEqual(@as(u16, 409), coll_resp.status);
        try std.testing.expect(std.mem.indexOf(u8, coll_resp.body, "\"decision\":\"collision\"") != null);

        const q_pub = [_]wire.types.QueryNode{.{ .term = .{ .field = "status", .value = "published" } }};
        const sr_pub = try c.searchSync(.{
            .kinds = &.{"article"},
            .query = .{ .plan = .{ .nodes = &q_pub, .root = 0 } },
            .limit = 0,
            .mode = .fresh,
        }, null);
        defer sr_pub.release();
        try std.testing.expectEqual(@as(u64, 30), sr_pub.value().search.count);
    }

    // 2. CAS Conflict Handling: `conflicts = "proceed"` vs `conflicts = "abort"`!
    {
        // Launch paced async `update_by_query` over the 20 `"promo"` articles (`batch_size = 2`, `requests_per_second = 12`, `conflicts = "proceed"`).
        const start_resp = try httpCall(
            a,
            io,
            gw_addr,
            "POST",
            "/v1/_update_by_query",
            null,
            \\{
            \\  "id": "11111111222222223333333344444444",
            \\  "kinds": ["article"],
            \\  "query": {"term": {"field": "category", "value": "promo"}},
            \\  "conflicts": "proceed",
            \\  "batch_size": 2,
            \\  "requests_per_second": 20,
            \\  "wait_terminal": false,
            \\  "patch": {"fields": {"status": "promo_v2"}}
            \\}
        );
        defer start_resp.deinit(a);
        try std.testing.expectEqual(@as(u16, 200), start_resp.status);

        // Wait briefly for Phase 0 `.scanning` to snapshot revisions (`snapshot_hlc != 0`), then mutate `art-19` & `art-18` concurrently!
        for (0..30) |_| {
            const p = try httpCall(a, io, gw_addr, "GET", "/v1/_by_query/11111111222222223333333344444444", null, "");
            defer p.deinit(a);
            if (std.mem.indexOf(u8, p.body, "\"snapshot_hlc\":0") == null) break;
            io.sleep(.fromMilliseconds(15), .awake) catch {};
        }
        for ([_][]const u8{ "art-18", "art-19", "art-17", "art-16" }) |ck| {
            const mr = try c.mutateJsonSync(
                .{ .domain = domain, .operation = .put, .key = .{ .kind = "article", .key = ck } },
                ck,
                "{\"fields\":{\"category\":\"promo\",\"status\":\"concurrent_override\",\"views\":999},\"references\":{\"by_author\":[{\"kind\":\"author\",\"key\":\"au-gold\"}]}}",
                null,
            );
            defer mr.release();
        }

        const term_resp = try httpCall(a, io, gw_addr, "GET", "/v1/_by_query/11111111222222223333333344444444?wait_terminal=true", null, "");
        defer term_resp.deinit(a);
        try std.testing.expectEqual(@as(u16, 200), term_resp.status);
        var parsed_p = try std.json.parseFromSlice(std.json.Value, a, term_resp.body, .{});
        defer parsed_p.deinit();
        const po = parsed_p.value.object;
        try std.testing.expectEqualStrings("completed", po.get("phase").?.string);
        try std.testing.expectEqual(@as(i64, 20), po.get("matched").?.integer);
        try std.testing.expect(po.get("version_conflicts").?.integer >= 1);
        try std.testing.expectEqual(@as(i64, 20), po.get("succeeded").?.integer + po.get("version_conflicts").?.integer);

        // Concurrent client write on `art-19` MUST NOT be overwritten by stale snapshot patch!
        const ge19 = try c.getEntitySync(.{ .key = .{ .kind = "article", .key = "art-19" }, .mode = .fresh }, null);
        defer ge19.release();
        try std.testing.expect(std.mem.indexOf(u8, ge19.value().entity.source_json.?, "concurrent_override") != null);

        // Now test `conflicts = "abort"` on the 20 `"promo"` articles -> MUST halt with `aborted_conflict` (HTTP 409)!
        const abort_start = try httpCall(
            a,
            io,
            gw_addr,
            "POST",
            "/v1/_update_by_query",
            null,
            \\{
            \\  "id": "55555555666666667777777788888888",
            \\  "kinds": ["article"],
            \\  "query": {"term": {"field": "category", "value": "promo"}},
            \\  "conflicts": "abort",
            \\  "batch_size": 2,
            \\  "requests_per_second": 15,
            \\  "wait_terminal": false,
            \\  "patch": {"fields": {"status": "promo_v3"}}
            \\}
        );
        defer abort_start.deinit(a);
        try std.testing.expectEqual(@as(u16, 200), abort_start.status);

        for (0..30) |_| {
            const p = try httpCall(a, io, gw_addr, "GET", "/v1/_by_query/55555555666666667777777788888888", null, "");
            defer p.deinit(a);
            if (std.mem.indexOf(u8, p.body, "\"snapshot_hlc\":0") == null) break;
            io.sleep(.fromMilliseconds(15), .awake) catch {};
        }
        for (0..20) |idx| {
            var kbuf: [32]u8 = undefined;
            var ibuf: [32]u8 = undefined;
            const k = try std.fmt.bufPrint(&kbuf, "art-{d}", .{idx});
            const req_id = try std.fmt.bufPrint(&ibuf, "race-abort-{d}", .{idx});
            const mr = try c.mutateJsonSync(
                .{ .domain = domain, .operation = .put, .key = .{ .kind = "article", .key = k } },
                req_id,
                "{\"fields\":{\"category\":\"promo\",\"status\":\"abort_winner\",\"views\":1000},\"references\":{\"by_author\":[{\"kind\":\"author\",\"key\":\"au-gold\"}]}}",
                null,
            );
            defer mr.release();
        }

        const abort_term = try httpCall(a, io, gw_addr, "GET", "/v1/_by_query/55555555666666667777777788888888?wait_terminal=true", null, "");
        defer abort_term.deinit(a);
        try std.testing.expectEqual(@as(u16, 409), abort_term.status);
        try std.testing.expect(std.mem.indexOf(u8, abort_term.body, "\"phase\":\"aborted_conflict\"") != null);
    }

    // 3. Paced `delete_by_query` over 50 `"bulk_del"` articles + concurrent online search/write latency non-regression + `cancel_by_query`!
    {
        const del_start = try httpCall(
            a,
            io,
            gw_addr,
            "POST",
            "/v1/_delete_by_query",
            null,
            \\{
            \\  "id": "99999999aaaaaaaabbbbbbbbcccccccc",
            \\  "kinds": ["article"],
            \\  "query": {"term": {"field": "category", "value": "bulk_del"}},
            \\  "batch_size": 5,
            \\  "requests_per_second": 20,
            \\  "wait_terminal": false
            \\}
        );
        defer del_start.deinit(a);
        try std.testing.expectEqual(@as(u16, 200), del_start.status);

        // Execute 10 interactive searches & 5 interactive writes concurrently while `delete_by_query` runs;
        // every online operation MUST complete cleanly well below 500ms!
        var max_search_ns: u64 = 0;
        var max_write_ns: u64 = 0;
        for (0..10) |iter| {
            const t0 = std.Io.Clock.awake.now(io).nanoseconds;
            const sr = try c.searchSync(.{ .kinds = &.{"article"}, .query = .match_all, .limit = 10, .mode = .nrt }, null);
            sr.release();
            const dt_s: u64 = @intCast(std.Io.Clock.awake.now(io).nanoseconds - t0);
            if (dt_s > max_search_ns) max_search_ns = dt_s;

            if (iter < 5) {
                var kbuf: [32]u8 = undefined;
                var ibuf: [32]u8 = undefined;
                const k = try std.fmt.bufPrint(&kbuf, "online-live-{d}", .{iter});
                const req_id = try std.fmt.bufPrint(&ibuf, "online-put-{d}", .{iter});
                const tw0 = std.Io.Clock.awake.now(io).nanoseconds;
                const mr = try c.mutateJsonSync(
                    .{ .domain = domain, .operation = .put, .key = .{ .kind = "article", .key = k } },
                    req_id,
                    "{\"fields\":{\"category\":\"online\",\"status\":\"ok\",\"views\":1}}",
                    null,
                );
                defer mr.release();
                try std.testing.expect(mr.value().mutation == .applied);
                const dt_w: u64 = @intCast(std.Io.Clock.awake.now(io).nanoseconds - tw0);
                if (dt_w > max_write_ns) max_write_ns = dt_w;
            }
            io.sleep(.fromMilliseconds(20), .awake) catch {};
        }
        try std.testing.expect(max_search_ns < 500 * std.time.ns_per_ms);
        try std.testing.expect(max_write_ns < 500 * std.time.ns_per_ms);

        // Cancel mid-flight via `POST /v1/_by_query/{id}/_cancel`!
        const canc_resp = try httpCall(a, io, gw_addr, "POST", "/v1/_by_query/99999999aaaaaaaabbbbbbbbcccccccc/_cancel", null, "");
        defer canc_resp.deinit(a);
        try std.testing.expectEqual(@as(u16, 200), canc_resp.status);

        const canc_term = try httpCall(a, io, gw_addr, "GET", "/v1/_by_query/99999999aaaaaaaabbbbbbbbcccccccc?wait_terminal=true", null, "");
        defer canc_term.deinit(a);
        var parsed_c = try std.json.parseFromSlice(std.json.Value, a, canc_term.body, .{});
        defer parsed_c.deinit();
        try std.testing.expectEqualStrings("cancelled", parsed_c.value.object.get("phase").?.string);
        try std.testing.expect(parsed_c.value.object.get("succeeded").?.integer < 50);
    }

    // 4. CLI `burnish admin by-query delete` (`max_docs = 5`) + RBAC denial + `"LLIV"` orphaned task reconciliation!
    {
        const admin_cfg = try writeAdminConfigFile(
            a,
            io,
            cfg_tmp.dir,
            "byq-admin.json",
            nodes[0].?.clientAddress().getPort(),
            nodes[1].?.clientAddress().getPort(),
            nodes[2].?.clientAddress().getPort(),
            "byq-admin-secret",
        );
        defer a.free(admin_cfg);

        const reader_cfg = try writeAdminConfigFile(
            a,
            io,
            cfg_tmp.dir,
            "byq-reader.json",
            nodes[0].?.clientAddress().getPort(),
            nodes[1].?.clientAddress().getPort(),
            nodes[2].?.clientAddress().getPort(),
            "byq-reader-secret",
        );
        defer a.free(reader_cfg);

        const spec_json = "{\"kinds\":[\"article\"],\"query\":{\"term\":{\"field\":\"category\",\"value\":\"archive\"}},\"max_docs\":5}";
        {
            const sf = try cfg_tmp.dir.createFile(io, "del-archive.json", .{ .truncate = true });
            defer sf.close(io);
            try sf.writePositionalAll(io, spec_json, 0);
        }
        const dir_real = try cfg_tmp.dir.realPathFileAlloc(io, ".", a);
        defer a.free(dir_real);
        const spec_path = try std.fmt.allocPrint(a, "{s}/del-archive.json", .{dir_real});
        defer a.free(spec_path);

        // Missing `--yes` -> exit `2`!
        const no_yes = try runAdminCli(a, io, &.{ admin_cfg, "by-query", "delete", spec_path, "--json" });
        defer no_yes.deinit(a);
        try std.testing.expectEqual(@as(u8, 2), no_yes.exit_code);

        // Read-only credential -> exit `3` (`Forbidden`)!
        const r_deny = try runAdminCli(a, io, &.{ reader_cfg, "by-query", "delete", spec_path, "--yes", "--json" });
        defer r_deny.deinit(a);
        try std.testing.expectEqual(@as(u8, 3), r_deny.exit_code);

        // Admin CLI `by-query delete --yes --wait --json` deletes exactly `max_docs = 5` of the 10 `"archive"` docs!
        const ok_cli = try runAdminCli(a, io, &.{ admin_cfg, "by-query", "delete", spec_path, "--yes", "--wait", "--json" });
        defer ok_cli.deinit(a);
        try std.testing.expectEqual(@as(u8, 0), ok_cli.exit_code);
        try std.testing.expect(std.mem.indexOf(u8, ok_cli.stdout, "\"matched\":5") != null);
        try std.testing.expect(std.mem.indexOf(u8, ok_cli.stdout, "\"succeeded\":5") != null);

        const q_arch = [_]wire.types.QueryNode{.{ .term = .{ .field = "category", .value = "archive" } }};
        const sr_rem = try c.searchSync(.{
            .kinds = &.{"article"},
            .query = .{ .plan = .{ .nodes = &q_arch, .root = 0 } },
            .limit = 0,
            .mode = .fresh,
        }, null);
        defer sr_rem.release();
        try std.testing.expectEqual(@as(u64, 5), sr_rem.value().search.count);

        // Inject a synthetic orphaned non-terminal `ByQueryTaskRecord` from a crashed coordinator (`owner_boot = 0xEE`)
        // and verify `reconcileOrphanedByQueryTasks` marks it `.failed` (`"coordinator_lost"`) via `"LLIV"`!
        const orphan_id: [16]u8 = @splat(0xde);
        const cmd = try meta_state.encodeCommand(a, .{
            .put_by_query_task = .{
                .id = orphan_id,
                .request_digest = @splat(0x11),
                .op_kind = 0,
                .decision = 0,
                .phase = 1, // mutating
                .started = 1,
                .owner_node = 2,
                .owner_boot = @splat(0xee),
            },
        });
        defer cmd.release();
        try cluster_control.submitToMetaLeader(nodes[0].?, cmd, 5 * std.time.ns_per_s);
        cluster_control.syncMetaFromLeader(nodes[0].?);

        cluster_lifecycle.reconcileOrphanedByQueryTasks(nodes[0].?);
        const orphan_res = try c.byQuerySync(.get_by_query, .{ .domain = domain, .id = orphan_id }, null);
        defer orphan_res.release();
        try std.testing.expectEqual(wire.lifecycle.ByQueryPhase.failed, orphan_res.value().by_query.phase);
        try std.testing.expectEqualStrings("coordinator_lost", orphan_res.value().by_query.message);
    }
}

test "GA-LIFE-1.4: Round-1 adversarial regressions (encrypted backup/restore + >8MiB rebalance zero-plaintext, incoming relation slots TTL filter, ttl_ms:0 rejection, multi-tenant RBAC, terminal immutability, canonical CLI DSL & open ingest visibility)" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    const domain: [16]u8 = @splat(0x74);
    const kek: [32]u8 = @splat(0xC3);
    const loopback0 = try std.Io.net.IpAddress.parse("127.0.0.1", 0);

    const root_env = try envs.Environment.create(a, io, null);
    defer root_env.destroy() catch unreachable;

    var art_schema = model_schema.Schema.init(a);
    defer art_schema.deinit();
    _ = try art_schema.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true });
    _ = try art_schema.addField(.{ .name = "views", .type = .u64, .indexed = true, .stored = true, .fast = true });
    _ = try art_schema.addField(.{ .name = "blob", .type = .string, .indexed = false, .stored = true });
    const art_refs = [_]source_schema.Reference{.{ .name = "by_author", .target_kind = "author" }};

    var auth_schema = model_schema.Schema.init(a);
    defer auth_schema.deinit();
    _ = try auth_schema.addField(.{ .name = "name", .type = .text, .indexed = true, .stored = true });

    const creds = [_]gw_config.Credential{
        .{
            .client = "r1-admin",
            .token_sha256 = sha256Of("r1-admin-secret"),
            .permissions = .{ .read = true, .write = true, .admin = true },
        },
        .{
            .client = "r1-tenant-author",
            .token_sha256 = sha256Of("r1-tenant-author-secret"),
            .permissions = .{ .read = true, .write = true, .admin = false },
            .kinds = &.{"author"},
        },
        .{
            .client = "r1-write-only",
            .token_sha256 = sha256Of("r1-write-only-secret"),
            .permissions = .{ .read = false, .write = true, .admin = false },
        },
    };

    const ingress_plan = ingress_mod.Plan{
        .listen = loopback0,
        .connections = 24,
        .call_budget = 48,
        .frame_bytes = 64 * 1024,
        .input_bytes = 2 * 1024 * 1024,
        .response_bytes = 512 * 1024,
        .handshake_ns = 5 * std.time.ns_per_s,
        .drain_ns = 2 * std.time.ns_per_s,
        .certificate = "testdata/client-tls/localhost.pem",
        .private_key = "testdata/client-tls/localhost-key.pem",
        .certificate_bytes = 32 * 1024,
    };

    const v12 = [_]t.NodeId{ 1, 2 };
    const v13 = [_]t.NodeId{ 1, 3 };
    const v123 = [_]t.NodeId{ 1, 2, 3 };
    const shards = [_]ShardSpec{
        .{ .shard_id = 101, .kind = "article", .range_first = 0, .range_last = std.math.maxInt(u64), .voters = &v12, .schema = &art_schema, .references = &art_refs },
        .{ .shard_id = 201, .kind = "author", .range_first = 0, .range_last = std.math.maxInt(u64), .voters = &v13, .schema = &auth_schema },
    };

    var tdirs = [3]std.testing.TmpDir{ std.testing.tmpDir(.{}), std.testing.tmpDir(.{}), std.testing.tmpDir(.{}) };
    defer for (&tdirs) |*td| td.cleanup();
    var repo_tmp = std.testing.tmpDir(.{});
    defer repo_tmp.cleanup();
    var cfg_tmp = std.testing.tmpDir(.{});
    defer cfg_tmp.cleanup();

    var nodes: [3]?*ClusterNode = .{ null, null, null };
    defer for (&nodes) |*n| {
        if (n.*) |ptr| {
            ptr.destroy();
            n.* = null;
        }
    };

    for (0..3) |i| {
        nodes[i] = try ClusterNode.create(root_env, tdirs[i].dir, .{
            .domain = domain,
            .node_id = i + 1,
            .meta_voters = &v123,
            .peer_listen = loopback0,
            .ingress = ingress_plan,
            .credentials = &creds,
            .shards = &shards,
            .cpu_workers = 2,
            .encryption_kek = kek,
            .encryption_cipher = .xchacha20_poly1305,
        });
    }
    for (0..3) |i| {
        for (0..3) |j| {
            if (i != j) try nodes[i].?.addPeer(j + 1, nodes[j].?.peerAddress());
        }
    }
    for (0..3) |i| try nodes[i].?.awaitReady(15 * std.time.ns_per_s);

    const c_admin = try makeSdkClient(a, io, nodes[0].?.clientAddress(), domain, "r1-admin-secret");
    defer closeSdkClient(c_admin);
    const c_tenant_au = try makeSdkClient(a, io, nodes[0].?.clientAddress(), domain, "r1-tenant-author-secret");
    defer closeSdkClient(c_tenant_au);
    const c_wonly = try makeSdkClient(a, io, nodes[0].?.clientAddress(), domain, "r1-write-only-secret");
    defer closeSdkClient(c_wonly);

    // 1. `[High-2]` `"ttl_ms": 0` and `"expires_at_ms": 0` MUST be rejected with `invalid_input`!
    {
        const bad_ttl0 = try c_admin.mutateJsonSync(
            .{ .domain = domain, .operation = .put, .key = .{ .kind = "article", .key = "bad-ttl0" } },
            "r1-bad-ttl0",
            "{\"fields\":{\"title\":\"zero\",\"views\":1},\"ttl_ms\":0}",
            null,
        );
        defer bad_ttl0.release();
        try std.testing.expect(bad_ttl0.value() == .failure);
        try std.testing.expectEqual(wire.types.Code.invalid_input, bad_ttl0.value().failure.code);

        const bad_exp0 = try c_admin.mutateJsonSync(
            .{ .domain = domain, .operation = .put, .key = .{ .kind = "article", .key = "bad-exp0" } },
            "r1-bad-exp0",
            "{\"fields\":{\"title\":\"zero\",\"views\":1},\"expires_at_ms\":0}",
            null,
        );
        defer bad_exp0.release();
        try std.testing.expect(bad_exp0.value() == .failure);
        try std.testing.expectEqual(wire.types.Code.invalid_input, bad_exp0.value().failure.code);
    }

    // 2. `[Critical-3]` / `[C-3]` Incoming `relations.slots` (`count_targets` WITHOUT `exists` condition)
    //    MUST exclude TTL-expired source entities immediately upon expiry!
    {
        const p_au = try c_admin.mutateJsonSync(
            .{ .domain = domain, .operation = .put, .key = .{ .kind = "author", .key = "au-slot" } },
            "r1-au-slot",
            "{\"fields\":{\"name\":\"Ada\"}}",
            null,
        );
        defer p_au.release();
        const p_live = try c_admin.mutateJsonSync(
            .{ .domain = domain, .operation = .put, .key = .{ .kind = "article", .key = "art-perm" } },
            "r1-art-perm",
            "{\"fields\":{\"title\":\"perm\",\"views\":5},\"references\":{\"by_author\":[{\"kind\":\"author\",\"key\":\"au-slot\"}]}}",
            null,
        );
        defer p_live.release();
        const p_exp = try c_admin.mutateJsonSync(
            .{ .domain = domain, .operation = .put, .key = .{ .kind = "article", .key = "art-short-ttl" } },
            "r1-art-short",
            "{\"fields\":{\"title\":\"ephemeral\",\"views\":6},\"ttl_ms\":250,\"references\":{\"by_author\":[{\"kind\":\"author\",\"key\":\"au-slot\"}]}}",
            null,
        );
        defer p_exp.release();
        try std.testing.expect(p_exp.value().mutation == .applied);

        io.sleep(.fromMilliseconds(350), .awake) catch {};

        const stages = [_]rels.Stage{.{
            .field = "by_author",
            .direction = .incoming,
            .target_kind = "article",
        }};
        const slots = [_]rels.Slot{.{
            .stage = 0,
            .projection = 0,
            .kind = .integer,
            .reducer = .count_targets,
        }};
        const projs = [_]wire.types.search_values.Binding{.{ .slot = 0 }};
        const sr_slot = try c_admin.searchSync(.{
            .kinds = &.{"author"},
            .query = .match_all,
            .relations = .{ .stages = &stages, .slots = &slots },
            .analytics = .{ .projection = &projs },
            .limit = 10,
            .mode = .fresh,
        }, null);
        defer sr_slot.release();
        try std.testing.expectEqual(@as(usize, 1), sr_slot.value().search.hits.len);
        // Only `art-perm` is live; `art-short-ttl` is expired so `count_targets` MUST equal 1 (NOT 2)!
        try std.testing.expectEqual(@as(i128, 1), sr_slot.value().search.hits[0].values[0].?.signed);
    }

    // 3. `[Critical-1, 2]` Encrypted online Backup + Restore + `> 8 MiB` chunked Rebalance (`begin_layout(.rebalance)`)
    //    MUST leave ZERO canary plaintext bytes anywhere across all 3 node directories!
    const canary = "ENC-STAGE-CANARY-SECRET-99112233";
    {
        // Write ~9 MiB of incompressible random + canary payload across 36 docs (256 KiB each) so shard 101's
        // `BRSHDW02` bundle exceeds `chunk_threshold = 8 MiB` (`"CHNK"` path in `cluster_rebalance.zig`)!
        var prng = std.Random.DefaultPrng.init(0x9988_7766_5544_3322);
        const raw_random = try a.alloc(u8, 128 * 1024);
        defer a.free(raw_random);
        const hex_blob = try a.alloc(u8, 256 * 1024 + canary.len);
        defer a.free(hex_blob);
        for (0..36) |idx| {
            prng.random().bytes(raw_random);
            _ = std.fmt.bufPrint(hex_blob[0 .. 256 * 1024], "{x}", .{raw_random}) catch unreachable;
            @memcpy(hex_blob[256 * 1024 ..], canary);
            var kbuf: [32]u8 = undefined;
            var ibuf: [32]u8 = undefined;
            const k = try std.fmt.bufPrint(&kbuf, "big-{d}", .{idx});
            const req_id = try std.fmt.bufPrint(&ibuf, "r1-big-{d}", .{idx});
            const body = try std.fmt.allocPrint(
                a,
                "{{\"fields\":{{\"title\":\"bigdoc\",\"views\":{d},\"blob\":\"{s}\"}},\"references\":{{\"by_author\":[{{\"kind\":\"author\",\"key\":\"au-slot\"}}]}}}}",
                .{ 10 + idx, hex_blob },
            );
            defer a.free(body);
            const mr = try c_admin.mutateJsonSync(
                .{ .domain = domain, .operation = .put, .key = .{ .kind = "article", .key = k } },
                req_id,
                body,
                null,
            );
            defer mr.release();
            try std.testing.expect(mr.value().mutation == .applied);
        }

        // Trigger `> 8 MiB` chunked streaming rebalance of shard 101 onto Node 3 via production `begin_layout(.rebalance)`!
        const reb_voters = [_]u64{ 1, 2, 3 };
        const reb_parts = [_]wire.layout.Partition{.{ .scope = 101, .nodes = &reb_voters }};
        const reb_res = try c_admin.layoutSync(.begin_layout, .{
            .domain = domain,
            .id = @splat(0xb0),
            .operation = .{ .rebalance = &reb_parts },
        }, null);
        defer reb_res.release();
        try std.testing.expectEqual(wire.layout.Decision.accepted, reb_res.value().layout.decision);
        try std.testing.expectEqual(wire.layout.Phase.completed, reb_res.value().layout.phase);

        // Create encrypted online backup (`openOrInitWithCipher` inherits cluster's `encryption_cipher`) and restore!
        const repo_real = try repo_tmp.dir.realPathFileAlloc(io, ".", a);
        defer a.free(repo_real);
        const bkup_id: [16]u8 = @splat(0xb1);
        const bk_res = try c_admin.backupSync(.begin_backup, .{
            .domain = domain,
            .id = bkup_id,
            .repo_path = repo_real,
            .wait_terminal = true,
        }, null);
        defer bk_res.release();
        try std.testing.expectEqual(wire.backup.BackupPhase.completed, bk_res.value().backup.phase);

        const rest_id: [16]u8 = @splat(0xb2);
        const rs_res = try c_admin.restoreSync(.begin_restore, .{
            .domain = domain,
            .id = rest_id,
            .repo_path = repo_real,
            .backup_id = bkup_id,
            .wait_terminal = true,
        }, null);
        defer rs_res.release();
        try std.testing.expectEqual(wire.backup.RestorePhase.completed, rs_res.value().restore.phase);

        // Scan EVERY file in all 3 node directories AND the backup repo for zero canary plaintext!
        for (&tdirs) |*td| {
            _ = try assertNoCanaryInTree(a, io, td.dir, canary);
        }
        _ = try assertNoCanaryInTree(a, io, repo_tmp.dir, canary);
    }

    // 4. `[High-1]`, `[C-2]`, `[High-3]`, `[H-5]` Multi-tenant RBAC, terminal immutability, canonical CLI `numeric_range` & open ingest visibility!
    {
        const t_id: [16]u8 = @splat(0xa7);
        const q_views = [_]wire.types.QueryNode{.{
            .numeric_range = .{ .field = "views", .min = .{ .u64 = 43 }, .max = .{ .u64 = 100 } },
        }};
        const start_res = try c_admin.byQuerySync(.begin_delete_by_query, .{
            .domain = domain,
            .id = t_id,
            .kinds = &.{"article"},
            .query = .{ .plan = .{ .nodes = &q_views, .root = 0 } },
            .wait_terminal = true,
        }, null);
        defer start_res.release();
        try std.testing.expectEqual(wire.lifecycle.ByQueryPhase.completed, start_res.value().by_query.phase);
        try std.testing.expectEqual(@as(u64, 3), start_res.value().by_query.succeeded); // views 43, 44, 45 (`big-33..35`)

        // `[C-2]` Completed task MUST remain `.completed` even after `reconcileOrphanedByQueryTasks` AND a forged stale `put_by_query_task(failed)`!
        cluster_lifecycle.reconcileOrphanedByQueryTasks(nodes[0].?);
        const stale_fail = try meta_state.encodeCommand(a, .{
            .put_by_query_task = .{
                .id = t_id,
                .request_digest = @splat(0),
                .op_kind = 0,
                .decision = 0,
                .phase = @intFromEnum(wire.lifecycle.ByQueryPhase.failed),
                .started = 1,
                .completed = 999,
                .owner_node = 1,
                .owner_boot = nodes[0].?.boot,
                .message = "coordinator_lost",
            },
        });
        defer stale_fail.release();
        try cluster_control.submitToMetaLeader(nodes[0].?, stale_fail, 5 * std.time.ns_per_s);
        cluster_control.syncMetaFromLeader(nodes[0].?);
        const check_comp = try c_admin.byQuerySync(.get_by_query, .{ .domain = domain, .id = t_id }, null);
        defer check_comp.release();
        try std.testing.expectEqual(wire.lifecycle.ByQueryPhase.completed, check_comp.value().by_query.phase);

        // `[High-1]` Tenant scoped to `"author"` CANNOT `get_by_query`, `cancel_by_query`, or collide-probe `"article"` task `t_id`!
        const au_get = try c_tenant_au.byQuerySync(.get_by_query, .{ .domain = domain, .id = t_id }, null);
        defer au_get.release();
        try std.testing.expectEqual(wire.types.Code.forbidden, au_get.value().failure.code);

        const au_canc = try c_tenant_au.byQuerySync(.cancel_by_query, .{ .domain = domain, .id = t_id }, null);
        defer au_canc.release();
        try std.testing.expectEqual(wire.types.Code.forbidden, au_canc.value().failure.code);

        const au_probe = try c_tenant_au.byQuerySync(.begin_delete_by_query, .{
            .domain = domain,
            .id = t_id,
            .kinds = &.{"author"},
        }, null);
        defer au_probe.release();
        try std.testing.expectEqual(wire.types.Code.forbidden, au_probe.value().failure.code);

        // Write-only token (`read=false, write=true`) CANNOT `get_by_query` or `cancel_by_query`!
        const wo_get = try c_wonly.byQuerySync(.get_by_query, .{ .domain = domain, .id = t_id }, null);
        defer wo_get.release();
        try std.testing.expectEqual(wire.types.Code.forbidden, wo_get.value().failure.code);
        const wo_canc = try c_wonly.byQuerySync(.cancel_by_query, .{ .domain = domain, .id = t_id }, null);
        defer wo_canc.release();
        try std.testing.expectEqual(wire.types.Code.forbidden, wo_canc.value().failure.code);

        // `[High-3]` CLI `by-query delete` rejects unknown `"filter"` inside `"boolean"` with exit code `2`
        // AND executes `numeric_range` (`views >= 20`) cleanly!
        const admin_cfg = try writeAdminConfigFile(
            a,
            io,
            cfg_tmp.dir,
            "r1-admin.json",
            nodes[0].?.clientAddress().getPort(),
            nodes[1].?.clientAddress().getPort(),
            nodes[2].?.clientAddress().getPort(),
            "r1-admin-secret",
        );
        defer a.free(admin_cfg);
        const dir_real = try cfg_tmp.dir.realPathFileAlloc(io, ".", a);
        defer a.free(dir_real);

        {
            const f_bad = try cfg_tmp.dir.createFile(io, "bad-filter.json", .{ .truncate = true });
            try f_bad.writePositionalAll(io, "{\"kinds\":[\"article\"],\"query\":{\"boolean\":{\"filter\":[{\"term\":{\"field\":\"title\",\"value\":\"bigdoc\"}}]}}}", 0);
            f_bad.close(io);
        }
        const bad_path = try std.fmt.allocPrint(a, "{s}/bad-filter.json", .{dir_real});
        defer a.free(bad_path);
        const bad_cli = try runAdminCli(a, io, &.{ admin_cfg, "by-query", "delete", bad_path, "--yes", "--json" });
        defer bad_cli.deinit(a);
        try std.testing.expectEqual(@as(u8, 2), bad_cli.exit_code);

        {
            const f_rng = try cfg_tmp.dir.createFile(io, "ok-range.json", .{ .truncate = true });
            try f_rng.writePositionalAll(io, "{\"kinds\":[\"article\"],\"query\":{\"range\":{\"field\":\"views\",\"gte\":20,\"lte\":24}}}", 0);
            f_rng.close(io);
        }
        const rng_path = try std.fmt.allocPrint(a, "{s}/ok-range.json", .{dir_real});
        defer a.free(rng_path);
        const ok_rng_cli = try runAdminCli(a, io, &.{ admin_cfg, "by-query", "delete", rng_path, "--yes", "--wait", "--json" });
        defer ok_rng_cli.deinit(a);
        try std.testing.expectEqual(@as(u8, 0), ok_rng_cli.exit_code);
        try std.testing.expect(std.mem.indexOf(u8, ok_rng_cli.stdout, "\"succeeded\":5") != null);

        // `[H-5]` Interactive `update_by_query` during an open `ingest` session
        // MUST flush & index synchronously so `.at_least(version)` sees the updated docs immediately!
        const ing_id: [16]u8 = @splat(0x49);
        const open_ing = try c_admin.ingestSync(.{ .begin = .{ .id = ing_id, .kinds = &.{"article"} } }, null);
        defer open_ing.release();
        try std.testing.expect(open_ing.value().ingest.decision == .accepted);

        var ubq_open = try sdk.dsl.parseByQueryRequest(
            a,
            domain,
            @splat(0x4a),
            true,
            "{\"kinds\":[\"article\"],\"query\":{\"range\":{\"field\":\"views\",\"gte\":10,\"lte\":12}},\"wait_terminal\":true,\"patch\":{\"fields\":{\"title\":\"live_during_ingest\"}}}",
            c_admin.defaultValueLimits(),
        );
        defer ubq_open.deinit();
        const ubq_res = try c_admin.byQuerySync(.begin_update_by_query, ubq_open.input, null);
        defer ubq_res.release();
        const bqv = ubq_res.value().by_query;
        try std.testing.expectEqual(wire.lifecycle.ByQueryPhase.completed, bqv.phase);
        try std.testing.expectEqual(@as(u64, 3), bqv.succeeded);
        try std.testing.expect(bqv.version != null);

        const q_live = [_]wire.types.QueryNode{.{ .term = .{ .field = "title", .value = "live_during_ingest" } }};
        const sr_imm = try c_admin.searchSync(.{
            .kinds = &.{"article"},
            .query = .{ .plan = .{ .nodes = &q_live, .root = 0 } },
            .limit = 10,
            .mode = .{ .at_least = bqv.version.? },
        }, null);
        defer sr_imm.release();
        try std.testing.expectEqual(@as(u64, 3), sr_imm.value().search.count);

        const canc_ing = try c_admin.ingestSync(.{ .cancel = .{ .id = ing_id, .epoch = 1 } }, null);
        defer canc_ing.release();

        // `[High-2]` Live `burnish-http` with write-only Bearer token (`shipper:write:ship-secret`,
        // `read = false, write = true`) MUST reject `_delete_by_query`, `_update_by_query`,
        // `GET /v1/_by_query/{id}`, and `/v1/search` with `403`, while permitting `PUT /v1/entities` (`200`)!
        {
            const ep_str = try std.fmt.allocPrint(
                a,
                "127.0.0.1:{d},127.0.0.1:{d},127.0.0.1:{d}",
                .{
                    nodes[0].?.clientAddress().getPort(),
                    nodes[1].?.clientAddress().getPort(),
                    nodes[2].?.clientAddress().getPort(),
                },
            );
            defer a.free(ep_str);

            var http_child = try std.process.spawn(io, .{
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
                    "r1-admin-secret",
                    "--auth-token",
                    "shipper:write:ship-secret",
                },
                .stdout = .pipe,
                .stderr = .ignore,
            });
            defer {
                if (http_child.id) |pid| std.posix.kill(pid, .KILL) catch {};
                _ = http_child.wait(io) catch {};
            }

            var line_buf: [256]u8 = undefined;
            var rlen: usize = 0;
            while (rlen < line_buf.len) {
                var ch: [1]u8 = undefined;
                const nr = try http_child.stdout.?.readStreaming(io, &.{&ch});
                if (nr == 0) return error.GatewayExitedEarly;
                if (ch[0] == '\n') break;
                line_buf[rlen] = ch[0];
                rlen += 1;
            }
            const ready_line = line_buf[0..rlen];
            try std.testing.expect(std.mem.startsWith(u8, ready_line, "ready http="));
            const hp = ready_line["ready http=".len..];
            const colon = std.mem.lastIndexOfScalar(u8, hp, ':').?;
            const http_port = try std.fmt.parseInt(u16, hp[colon + 1 ..], 10);
            const http_addr = try std.Io.net.IpAddress.parse(hp[0..colon], http_port);

            const sendOneHttp = struct {
                fn call(alloc: A, io_h: std.Io, addr: std.Io.net.IpAddress, raw_req: []const u8) !u16 {
                    var stream = try addr.connect(io_h, .{ .mode = .stream });
                    defer stream.close(io_h);
                    var wb: [2048]u8 = undefined;
                    var w = stream.writer(io_h, &wb);
                    try w.interface.writeAll(raw_req);
                    try w.interface.flush();
                    var resp: std.ArrayList(u8) = .empty;
                    defer resp.deinit(alloc);
                    var rb: [2048]u8 = undefined;
                    while (true) {
                        const n = stream.socket.receive(io_h, &rb) catch break;
                        if (n.data.len == 0) break;
                        try resp.appendSlice(alloc, n.data);
                    }
                    const sp1 = std.mem.indexOfScalar(u8, resp.items, ' ') orelse return error.InvalidHttpResponse;
                    return std.fmt.parseInt(u16, resp.items[sp1 + 1 .. sp1 + 4], 10);
                }
            }.call;

            const dbq_body = "{\"kinds\":[\"article\"],\"query\":\"match_all\"}";
            const dbq_req = try std.fmt.allocPrint(
                a,
                "POST /v1/_delete_by_query HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer ship-secret\r\nConnection: close\r\nContent-Length: {d}\r\n\r\n{s}",
                .{ dbq_body.len, dbq_body },
            );
            defer a.free(dbq_req);
            try std.testing.expectEqual(@as(u16, 403), try sendOneHttp(a, io, http_addr, dbq_req));

            const srch_req = try std.fmt.allocPrint(
                a,
                "POST /v1/search HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer ship-secret\r\nConnection: close\r\nContent-Length: {d}\r\n\r\n{s}",
                .{ dbq_body.len, dbq_body },
            );
            defer a.free(srch_req);
            try std.testing.expectEqual(@as(u16, 403), try sendOneHttp(a, io, http_addr, srch_req));

            const get_bq_req = "GET /v1/_by_query/a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7 HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer ship-secret\r\nConnection: close\r\n\r\n";
            try std.testing.expectEqual(@as(u16, 403), try sendOneHttp(a, io, http_addr, get_bq_req));

            const put_body = "{\"fields\":{\"title\":\"wonly\",\"views\":1}}";
            const put_req = try std.fmt.allocPrint(
                a,
                "PUT /v1/entities/article/wonly-ok HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer ship-secret\r\nIdempotency-Key: r1-wonly-put\r\nConnection: close\r\nContent-Length: {d}\r\n\r\n{s}",
                .{ put_body.len, put_body },
            );
            defer a.free(put_req);
            try std.testing.expectEqual(@as(u16, 200), try sendOneHttp(a, io, http_addr, put_req));
        }
    }
}

test "ZS-316 Generation.effectiveStatisticsAt incremental cache and historical snapshot isolation" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    const root_env = try envs.Environment.create(a, io, null);
    defer root_env.destroy() catch {};

    const domain: [16]u8 = @splat(0x76);
    const loopback0 = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
    var sess_schema = model_schema.Schema.init(a);
    defer sess_schema.deinit();
    _ = try sess_schema.addField(.{ .name = "tag", .type = .text, .indexed = true, .stored = true });
    const creds = [_]gw_config.Credential{.{
        .client = "ttl-cache-admin",
        .token_sha256 = sha256Of("ttl-cache-secret"),
        .permissions = .{ .read = true, .write = true, .admin = true },
    }};
    const ingress_plan = ingress_mod.Plan{
        .listen = loopback0,
        .connections = 8,
        .call_budget = 16,
        .frame_bytes = 64 * 1024,
        .input_bytes = 512 * 1024,
        .response_bytes = 512 * 1024,
        .handshake_ns = 5 * std.time.ns_per_s,
        .drain_ns = 2 * std.time.ns_per_s,
        .certificate = "testdata/client-tls/localhost.pem",
        .private_key = "testdata/client-tls/localhost-key.pem",
        .certificate_bytes = 32 * 1024,
    };
    const v1 = [_]t.NodeId{1};
    const shards = [_]ShardSpec{
        .{ .shard_id = 101, .kind = "session", .range_first = 0, .range_last = std.math.maxInt(u64), .voters = &v1, .schema = &sess_schema },
    };

    var tdir = std.testing.tmpDir(.{});
    defer tdir.cleanup();

    const node = try ClusterNode.create(root_env, tdir.dir, .{
        .domain = domain,
        .node_id = 1,
        .meta_voters = &v1,
        .peer_listen = loopback0,
        .ingress = ingress_plan,
        .credentials = &creds,
        .shards = &shards,
        .cpu_workers = 1,
    });
    defer node.destroy();
    try node.awaitReady(10 * std.time.ns_per_s);

    const c = try makeSdkClient(a, io, node.clientAddress(), domain, "ttl-cache-secret");
    defer {
        c.close();
        c.join() catch {};
        c.destroy() catch {};
    }
    try c.awaitReady();

    const now_ms: u64 = @intCast(@divTrunc(std.Io.Clock.real.now(io).nanoseconds, std.time.ns_per_ms));
    const exp1 = now_ms + 30_000;
    const exp2 = now_ms + 40_000;
    const exp3 = now_ms + 50_000;

    // Insert 4 docs: 3 with strictly increasing future `expires_at_ms` + 1 immortal doc.
    const bodies = [_]struct { key: []const u8, body: []const u8 }{
        .{ .key = "d-keep", .body = "{\"fields\":{\"tag\":\"alpha keep\"}}" },
        .{ .key = "d-1", .body = try std.fmt.allocPrint(a, "{{\"fields\":{{\"tag\":\"alpha one\"}},\"expires_at_ms\":{d}}}", .{exp1}) },
        .{ .key = "d-2", .body = try std.fmt.allocPrint(a, "{{\"fields\":{{\"tag\":\"alpha two\"}},\"expires_at_ms\":{d}}}", .{exp2}) },
        .{ .key = "d-3", .body = try std.fmt.allocPrint(a, "{{\"fields\":{{\"tag\":\"alpha three\"}},\"expires_at_ms\":{d}}}", .{exp3}) },
    };
    defer {
        a.free(bodies[1].body);
        a.free(bodies[2].body);
        a.free(bodies[3].body);
    }
    for (bodies, 0..) |item, i| {
        var rk_buf: [32]u8 = undefined;
        const rk = std.fmt.bufPrint(&rk_buf, "ttl-cache-put-{d}", .{i}) catch unreachable;
        const r = try c.mutateJsonSync(.{ .domain = domain, .operation = .put, .key = .{ .kind = "session", .key = item.key } }, rk, item.body, null);
        defer r.release();
        switch (r.value()) {
            .mutation => |m| try std.testing.expect(m == .applied),
            .failure => |f| {
                std.debug.print("ttl-cache put i={d} failed code={s} detail={s}\n", .{ i, @tagName(f.code), f.detail orelse "" });
                return error.TestUnexpectedResult;
            },
            else => return error.TestUnexpectedResult,
        }
    }

    const w = node.retainLocalShard(101).?;
    defer node.releaseShardWorker(w);
    const snap = try w.acquireGenerationAt(w.currentClosedTs());
    const gen = snap.ready;
    defer gen.release();

    const CountingReader = struct {
        inner: @import("../query/model_features.zig").BodyReader,
        reads: usize = 0,
        fn readFn(ctx: *anyopaque, alloc: A, ref: @import("../read/entities.zig").BodyRef) anyerror![]u8 {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            self.reads += 1;
            return self.inner.read_fn(self.inner.ctx, alloc, ref);
        }
    };
    const sh_handle = w.shardHandle();
    var cr = CountingReader{ .inner = sh_handle.bodyReader() };
    const reader = @import("../query/model_features.zig").BodyReader{ .ctx = &cr, .read_fn = CountingReader.readFn };

    // 1. Before any expiry: 0 body reads, exact 4 docs.
    {
        var st0 = try gen.effectiveStatisticsAt(a, exp1 - 1, reader);
        defer st0.deinit();
        try std.testing.expectEqual(@as(u64, 4), st0.stats.documents);
        try std.testing.expectEqual(@as(usize, 0), cr.reads);
    }

    // 2. First query with 1 expired doc (`exp1`): reads 1 body and caches snapshot.
    {
        var st1 = try gen.effectiveStatisticsAt(a, exp1, reader);
        defer st1.deinit();
        try std.testing.expectEqual(@as(u64, 3), st1.stats.documents);
        try std.testing.expectEqual(@as(usize, 1), cr.reads);
        const alpha = try st1.stats.term(a, 0, "alpha");
        try std.testing.expectEqual(@as(u64, 3), alpha.documents);
        const one = try st1.stats.term(a, 0, "one");
        try std.testing.expectEqual(@as(u64, 0), one.documents);
    }

    // 3. Repeat query with same expired prefix (`exp1 + 5000 < exp2`): O(1) cache hit -> ZERO extra body reads!
    {
        var st1b = try gen.effectiveStatisticsAt(a, exp1 + 5000, reader);
        defer st1b.deinit();
        try std.testing.expectEqual(@as(u64, 3), st1b.stats.documents);
        try std.testing.expectEqual(@as(usize, 1), cr.reads);
    }

    // 4. Advance timestamp across `exp2` and `exp3` (3 expired total): reads ONLY the 2 newly expired bodies!
    {
        var st3 = try gen.effectiveStatisticsAt(a, exp3, reader);
        defer st3.deinit();
        try std.testing.expectEqual(@as(u64, 1), st3.stats.documents);
        try std.testing.expectEqual(@as(usize, 3), cr.reads);
        const alpha = try st3.stats.term(a, 0, "alpha");
        try std.testing.expectEqual(@as(u64, 1), alpha.documents);
        const keep = try st3.stats.term(a, 0, "keep");
        try std.testing.expectEqual(@as(u64, 1), keep.documents);
    }

    // 5. Historical snapshot query at `exp2` (2 expired < cached 3): returns exact 2 docs without corrupting forward cache!
    {
        var st_hist = try gen.effectiveStatisticsAt(a, exp2, reader);
        defer st_hist.deinit();
        try std.testing.expectEqual(@as(u64, 2), st_hist.stats.documents);
        const reads_after_hist = cr.reads;

        // Forward query at `exp3` STILL hits the cached 3-expired snapshot with 0 extra reads!
        var st3b = try gen.effectiveStatisticsAt(a, exp3 + 1000, reader);
        defer st3b.deinit();
        try std.testing.expectEqual(@as(u64, 1), st3b.stats.documents);
        try std.testing.expectEqual(reads_after_hist, cr.reads);
    }
}
