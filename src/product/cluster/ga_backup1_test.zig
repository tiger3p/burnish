//! End-to-End Verification Suite for `[GA-BACKUP-1]` (`ZS-295` — Cluster-Consistent HLC Online
//! Backup, Incremental Snapshot Deduplication, Verification & Restore):
//! 1. 3-node non-shared-FS Multi-Raft cluster (`article` shards 101/102, `author` shard 201,
//!    `org` shard 301) under concurrent live write traffic:
//!    - Full Backup #1 + Incremental Backup #2 (`--parent`, asserting `reused_blobs >= 1` and
//!      `new_bytes < total_bytes`) via `zig-out/bin/burnish admin` & `burnish-http` `/v1/admin/backup*`,
//!      plus `/metrics` (`burnish_backup_state`, `burnish_backup_last_success_timestamp_seconds`),
//!      RBAC denial (exit `3`), and confirmation gate (exit `2`).
//!    - Complete wipe of all 3 nodes' data directories -> fresh 3-node cluster -> `burnish admin restore run`
//!      -> 100% parity on document bodies, `incarnation`s, tombstones, collision-free post-restore `PUT`s,
//!      dangling references, global BM25 scores, and 2-hop outgoing/incoming cross-shard joins.
//! 2. Selected-`kind` online restore (`--kind article`) on a live cluster with post-backup mutations:
//!    rolls back `article` to `backup_ts` while keeping `author` post-backup mutations intact and
//!    reconciling bidirectional cross-shard reverse CSR (`BRSHDREV`) in both directions (`BKRF` + `BKXR`).
//! 3. Encrypted backup (`encryption_kek` -> `BRKEY001` + `BREAT001` + keyed HMAC blob IDs):
//!    zero plaintext leakage on disk, and fail-closed rejection (`valid == false` / `decision == .corrupt`)
//!    on 1-byte `.blob` tamper or wrong KEK without mutating live cluster state.
const std = @import("std");
const A = std.mem.Allocator;
const Sha256 = std.crypto.hash.sha2.Sha256;
const envs = @import("../../runtime/environment.zig");
const t = @import("../consensus/types.zig");
const model_schema = @import("wimble_kernel").model.schema;
const source_schema = @import("../source/schema.zig");
const ids = @import("../source/identity.zig");
const wire = @import("../../protocol/client/root.zig");
const rels = @import("../../protocol/search/relations.zig");
const ingress_mod = @import("../gateway/ingress.zig");
const gw_config = @import("../gateway/configuration.zig");
const cluster_node = @import("cluster_node.zig");
const ClusterNode = cluster_node.ClusterNode;
const ShardSpec = cluster_node.ShardSpec;
const sdk = @import("../../client.zig");

fn sha256Of(secret: []const u8) [32]u8 {
    var out: [32]u8 = undefined;
    Sha256.hash(secret, &out, .{});
    return out;
}

fn keyHashHighBit(kind: []const u8, key: []const u8) !bool {
    const dig = try ids.entityDigest(.{ .kind = kind, .key = key });
    const h = std.mem.readInt(u64, dig[0..8], .big);
    return h >= 0x8000_0000_0000_0000;
}

fn findKeysForHalf(a: A, kind: []const u8, high_half: bool, count: usize) ![][]u8 {
    const out = try a.alloc([]u8, count);
    var found: usize = 0;
    errdefer {
        for (out[0..found]) |k| a.free(k);
        a.free(out);
    }
    var n: usize = 0;
    while (found < count) : (n += 1) {
        const cand = try std.fmt.allocPrint(a, "bdoc-{d}", .{n});
        if (try keyHashHighBit(kind, cand) == high_half) {
            out[found] = cand;
            found += 1;
        } else {
            a.free(cand);
        }
    }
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

fn httpRaw(a: A, io: std.Io, addr: std.Io.net.IpAddress, req: []const u8) ![]u8 {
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
    errdefer out.deinit(a);
    var buf: [4096]u8 = undefined;
    while (true) {
        if (std.mem.indexOf(u8, out.items, "\r\n\r\n")) |sep| {
            const head = out.items[0..sep];
            const body = out.items[sep + 4 ..];
            var cl_opt: ?usize = null;
            var hit = std.mem.splitSequence(u8, head, "\r\n");
            _ = hit.next();
            while (hit.next()) |line| {
                if (std.ascii.startsWithIgnoreCase(line, "content-length:")) {
                    const cl_s = std.mem.trim(u8, line["content-length:".len..], " \t");
                    cl_opt = std.fmt.parseInt(usize, cl_s, 10) catch null;
                    break;
                }
            }
            if (cl_opt) |cl| if (body.len >= cl) break;
        }
        const n = std.c.read(fd, &buf, buf.len);
        if (n == 0) break;
        if (n < 0) {
            if (std.posix.errno(n) == .INTR) continue;
            return error.ReadFailed;
        }
        try out.appendSlice(a, buf[0..@intCast(n)]);
    }
    return out.toOwnedSlice(a);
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
        \\  "deadline_ns": 30000000000
        \\}}
    , .{ p0, p1, p2, secret });
    const f = try dir.createFile(io, filename, .{ .truncate = true });
    defer f.close(io);
    try f.writePositionalAll(io, w.written(), 0);

    const dir_real = try dir.realPathFileAlloc(io, ".", a);
    defer a.free(dir_real);
    return std.fmt.allocPrint(a, "{s}/{s}", .{ dir_real, filename });
}

const EntitySnapshot = struct {
    kind: []const u8,
    key: []const u8,
    found: bool,
    incarnation: [32]u8,
    revision: [32]u8,
    source_json: ?[]u8,

    fn deinit(self: *EntitySnapshot, a: A) void {
        if (self.source_json) |sj| a.free(sj);
        self.* = undefined;
    }
};

fn captureEntity(a: A, client: *sdk.Client, kind: []const u8, key: []const u8) !EntitySnapshot {
    const res = try client.getEntitySync(.{
        .key = .{ .kind = kind, .key = key },
        .mode = .fresh,
    }, null);
    defer res.release();
    try std.testing.expect(res.value() == .entity);
    const ent = res.value().entity;
    return .{
        .kind = kind,
        .key = key,
        .found = ent.found,
        .incarnation = ent.entity.incarnation,
        .revision = ent.entity.revision,
        .source_json = if (ent.source_json) |sj| try a.dupe(u8, sj) else null,
    };
}

test "GA-BACKUP-1 E2E: 3-node live-traffic full + incremental backup, CLI/HTTP control, wipe-all restore, and incarnation/BM25/2-hop join parity" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    const domain: [16]u8 = @splat(0xb5);
    const loopback0 = try std.Io.net.IpAddress.parse("127.0.0.1", 0);

    const root_env = try envs.Environment.create(a, io, null);
    defer root_env.destroy() catch unreachable;

    var art_schema = model_schema.Schema.init(a);
    defer art_schema.deinit();
    _ = try art_schema.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true, .offsets = true });
    _ = try art_schema.addField(.{ .name = "body", .type = .text, .indexed = true, .stored = true });
    _ = try art_schema.addField(.{ .name = "views", .type = .u64, .indexed = true, .stored = true, .fast = true });
    const art_refs = [_]source_schema.Reference{
        .{ .name = "by_author", .target_kind = "author" },
        .{ .name = "cited", .target_kind = "article" },
    };

    var auth_schema = model_schema.Schema.init(a);
    defer auth_schema.deinit();
    _ = try auth_schema.addField(.{ .name = "name", .type = .text, .indexed = true, .stored = true });
    _ = try auth_schema.addField(.{ .name = "rating", .type = .u64, .indexed = true, .stored = true, .fast = true });
    const auth_refs = [_]source_schema.Reference{
        .{ .name = "member_of", .target_kind = "org" },
    };

    var org_schema = model_schema.Schema.init(a);
    defer org_schema.deinit();
    _ = try org_schema.addField(.{ .name = "org_name", .type = .text, .indexed = true, .stored = true });

    const creds = [_]gw_config.Credential{
        .{
            .client = "backup-admin",
            .token_sha256 = sha256Of("backup-admin-secret"),
            .permissions = .{ .read = true, .write = true, .admin = true },
        },
        .{
            .client = "reader-only",
            .token_sha256 = sha256Of("backup-reader-secret"),
            .permissions = .{ .read = true, .write = false, .admin = false },
        },
        .{
            .client = "scoped-admin",
            .token_sha256 = sha256Of("scoped-admin-secret"),
            .permissions = .{ .read = true, .write = true, .admin = true },
            .kinds = &.{"article"},
        },
    };

    const ingress_plan = ingress_mod.Plan{
        .listen = loopback0,
        .connections = 24,
        .call_budget = 48,
        .frame_bytes = 64 * 1024,
        .input_bytes = 1024 * 1024,
        .response_bytes = 1024 * 1024,
        .handshake_ns = 5 * std.time.ns_per_s,
        .drain_ns = 2 * std.time.ns_per_s,
        .certificate = "testdata/client-tls/localhost.pem",
        .private_key = "testdata/client-tls/localhost-key.pem",
        .certificate_bytes = 32 * 1024,
    };

    // Non-colocated RF=2 / RF=3 placement across 3 nodes so coordinator on Node 1
    // MUST stream `.brb` chunks over `"BKCH"` / `"BKSC"` PeerRpc for Shard 102!
    const v12 = [_]t.NodeId{ 1, 2 };
    const v23 = [_]t.NodeId{ 2, 3 };
    const v13 = [_]t.NodeId{ 1, 3 };
    const v123 = [_]t.NodeId{ 1, 2, 3 };
    const shards_orig = [_]ShardSpec{
        .{ .shard_id = 101, .kind = "article", .range_first = 0, .range_last = 0x7fff_ffff_ffff_ffff, .voters = &v12, .schema = &art_schema, .references = &art_refs },
        .{ .shard_id = 102, .kind = "article", .range_first = 0x8000_0000_0000_0000, .range_last = std.math.maxInt(u64), .voters = &v23, .schema = &art_schema, .references = &art_refs },
        .{ .shard_id = 201, .kind = "author", .range_first = 0, .range_last = std.math.maxInt(u64), .voters = &v13, .schema = &auth_schema, .references = &auth_refs },
        .{ .shard_id = 301, .kind = "org", .range_first = 0, .range_last = std.math.maxInt(u64), .voters = &v123, .schema = &org_schema },
    };

    const low_keys = try findKeysForHalf(a, "article", false, 4);
    defer {
        for (low_keys) |k| a.free(k);
        a.free(low_keys);
    }
    const high_keys = try findKeysForHalf(a, "article", true, 5);
    defer {
        for (high_keys) |k| a.free(k);
        a.free(high_keys);
    }

    var repo_tmp = std.testing.tmpDir(.{});
    defer repo_tmp.cleanup();
    const repo_path = try repo_tmp.dir.realPathFileAlloc(io, ".", a);
    defer a.free(repo_path);

    var cfg_tmp = std.testing.tmpDir(.{});
    defer cfg_tmp.cleanup();

    // Ground truth captured at Backup #2 (before wiping all 3 nodes).
    var gt_entities: std.ArrayList(EntitySnapshot) = .empty;
    defer {
        for (gt_entities.items) |*es| es.deinit(a);
        gt_entities.deinit(a);
    }
    var tombstone_pre_delete_inc: [32]u8 = undefined;
    var b2_id_hex_buf: [32]u8 = undefined;
    var gt_bm25_count: u64 = 0;
    var gt_bm25_top_score: f32 = 0;
    var gt_bm25_top_key_buf: [64]u8 = undefined;
    var gt_bm25_top_key_len: usize = 0;
    var gt_out_2hop_count: u64 = 0;
    var gt_in_2hop_count: u64 = 0;

    // 2-hop outgoing: article -> author -> org(org_name == "deepmind")
    const rel_2hop_out = rels.Plan{
        .stages = &.{
            .{
                .direction = .outgoing,
                .field = "by_author",
                .target_kind = "author",
            },
            .{
                .input = 0,
                .direction = .outgoing,
                .field = "member_of",
                .target_kind = "org",
                .query = .{ .nodes = &.{.{ .term = .{ .field = "org_name", .value = "deepmind" } }}, .root = 0 },
            },
        },
        .conditions = &.{
            .{ .exists = .{ .stage = 1 } },
            .{ .exists = .{ .stage = 0, .where = 0 } },
        },
        .root = 1,
    };

    // 2-hop incoming: org <- author <- article(title == "multiraft")
    const rel_2hop_in = rels.Plan{
        .stages = &.{
            .{
                .direction = .incoming,
                .field = "member_of",
                .target_kind = "author",
            },
            .{
                .input = 0,
                .direction = .incoming,
                .field = "by_author",
                .target_kind = "article",
                .query = .{ .nodes = &.{.{ .term = .{ .field = "title", .value = "multiraft" } }}, .root = 0 },
            },
        },
        .conditions = &.{
            .{ .exists = .{ .stage = 1 } },
            .{ .exists = .{ .stage = 0, .where = 0 } },
        },
        .root = 1,
    };

    // =========================================================================
    // Phase A: Live 3-Node Cluster -> Concurrent Traffic + Full Backup #1 + Incremental Backup #2
    // =========================================================================
    {
        var dirs_orig: [3]std.testing.TmpDir = .{ std.testing.tmpDir(.{}), std.testing.tmpDir(.{}), std.testing.tmpDir(.{}) };
        defer for (&dirs_orig) |*d| d.cleanup();

        var nodes: [3]?*ClusterNode = .{ null, null, null };
        defer {
            for (&nodes) |*mn| if (mn.*) |n| n.stop();
            for (&nodes) |*mn| if (mn.*) |n| {
                n.destroy();
                mn.* = null;
            };
        }

        for (0..3) |i| {
            nodes[i] = try ClusterNode.create(root_env, dirs_orig[i].dir, .{
                .node_id = @intCast(i + 1),
                .domain = domain,
                .peer_listen = loopback0,
                .ingress = ingress_plan,
                .credentials = &creds,
                .meta_voters = &v123,
                .shards = &shards_orig,
                .tick_ms = 10,
                .cpu_workers = 2,
                .body_part_bytes = 64 * 1024, // seal `.brb` part 0 quickly so Backup #2 reuses sealed blobs!
                .metrics_bind = if (i == 0) loopback0 else null,
            });
        }
        for (0..3) |i| {
            for (0..3) |j| {
                if (i != j) try nodes[i].?.addPeer(@intCast(j + 1), nodes[j].?.peerAddress());
            }
        }
        for (nodes) |n| try n.?.awaitReady(15 * std.time.ns_per_s);

        const c1 = try makeSdkClient(a, io, nodes[0].?.clientAddress(), domain, "backup-admin-secret");
        defer closeSdkClient(c1);

        // 1. Seed organizations, authors, and articles (including 72 KiB body on Shard 101 so part 0 seals!).
        {
            const r1 = try c1.mutateJsonSync(.{ .domain = domain, .operation = .put, .key = .{ .kind = "org", .key = "deepmind" } }, "seed-org-1", "{\"fields\":{\"org_name\":\"deepmind research\"}}", null);
            defer r1.release();
            try std.testing.expect(r1.value().mutation == .applied);

            const r2 = try c1.mutateJsonSync(.{ .domain = domain, .operation = .put, .key = .{ .kind = "org", .key = "foundation" } }, "seed-org-2", "{\"fields\":{\"org_name\":\"systems foundation\"}}", null);
            defer r2.release();
            try std.testing.expect(r2.value().mutation == .applied);

            const a1 = try c1.mutateJsonSync(.{ .domain = domain, .operation = .put, .key = .{ .kind = "author", .key = "ada" } }, "seed-auth-1", "{\"fields\":{\"name\":\"ada lovelace\",\"rating\":99},\"references\":{\"member_of\":[{\"kind\":\"org\",\"key\":\"deepmind\"}]}}", null);
            defer a1.release();
            try std.testing.expect(a1.value().mutation == .applied);

            const a2 = try c1.mutateJsonSync(.{ .domain = domain, .operation = .put, .key = .{ .kind = "author", .key = "grace" } }, "seed-auth-2", "{\"fields\":{\"name\":\"grace hopper\",\"rating\":95},\"references\":{\"member_of\":[{\"kind\":\"org\",\"key\":\"foundation\"}]}}", null);
            defer a2.release();
            try std.testing.expect(a2.value().mutation == .applied);
        }

        // Large payload on Shard 101 (`low_keys[0]`) + Shard 101 dangling ref (`low_keys[1]`) + Shard 101 tombstone (`low_keys[2]`).
        {
            var big_body: std.ArrayList(u8) = .empty;
            defer big_body.deinit(a);
            try big_body.appendSlice(a, "{\"fields\":{\"title\":\"multiraft consensus kernel\",\"body\":\"");
            for (0..1200) |widx| {
                var wbuf: [80]u8 = undefined;
                const s = std.fmt.bufPrint(&wbuf, "deterministic-segment-block-word-{d:0>5} ", .{widx}) catch unreachable;
                try big_body.appendSlice(a, s);
            }
            const tail_json = try std.fmt.allocPrint(
                a,
                "\",\"views\":500}},\"references\":{{\"by_author\":[{{\"kind\":\"author\",\"key\":\"ada\"}}],\"cited\":[{{\"kind\":\"article\",\"key\":\"{s}\"}}]}}}}",
                .{high_keys[0]},
            );
            defer a.free(tail_json);
            try big_body.appendSlice(a, tail_json);

            const m0 = try c1.mutateJsonSync(.{ .domain = domain, .operation = .put, .key = .{ .kind = "article", .key = low_keys[0] } }, "seed-low-0", big_body.items, null);
            defer m0.release();
            try std.testing.expect(m0.value().mutation == .applied);

            // Second doc on Shard 101 pushes part 0 past 64 KiB so `00000000.brb` is sealed & immutable!
            const m1 = try c1.mutateJsonSync(.{ .domain = domain, .operation = .put, .key = .{ .kind = "article", .key = low_keys[1] } }, "seed-low-1", "{\"fields\":{\"title\":\"dangling target multiraft note\",\"body\":\"points to ghost author\",\"views\":42},\"references\":{\"by_author\":[{\"kind\":\"author\",\"key\":\"ghost-author\"}]}}", null);
            defer m1.release();
            try std.testing.expect(m1.value().mutation == .applied);

            // `low_keys[2]`: PUT then DELETE -> live tombstone that MUST survive backup & restore!
            const m2_put = try c1.mutateJsonSync(.{ .domain = domain, .operation = .put, .key = .{ .kind = "article", .key = low_keys[2] } }, "seed-low-2-put", "{\"fields\":{\"title\":\"ephemeral multiraft draft\",\"body\":\"to be deleted\",\"views\":1}}", null);
            defer m2_put.release();
            tombstone_pre_delete_inc = m2_put.value().mutation.applied.entity.incarnation;
            const m2_del = try c1.mutateJsonSync(.{ .domain = domain, .operation = .delete, .key = .{ .kind = "article", .key = low_keys[2] } }, "seed-low-2-del", null, null);
            defer m2_del.release();
            try std.testing.expect(m2_del.value().mutation == .applied);
        }

        // Seed Shard 102 (`high_keys[0..3]`, including delete-then-recreate on `high_keys[2]`).
        {
            const h0 = try c1.mutateJsonSync(.{ .domain = domain, .operation = .put, .key = .{ .kind = "article", .key = high_keys[0] } }, "seed-high-0", "{\"fields\":{\"title\":\"multiraft snapshot isolation\",\"body\":\"remote shard article zero\",\"views\":700},\"references\":{\"by_author\":[{\"kind\":\"author\",\"key\":\"ada\"}]}}", null);
            defer h0.release();
            try std.testing.expect(h0.value().mutation == .applied);

            const h1 = try c1.mutateJsonSync(.{ .domain = domain, .operation = .put, .key = .{ .kind = "article", .key = high_keys[1] } }, "seed-high-1-v1", "{\"fields\":{\"title\":\"grace compiler notes\",\"body\":\"version one before incremental\",\"views\":110},\"references\":{\"by_author\":[{\"kind\":\"author\",\"key\":\"grace\"}]}}", null);
            defer h1.release();
            try std.testing.expect(h1.value().mutation == .applied);

            const h2a = try c1.mutateJsonSync(.{ .domain = domain, .operation = .put, .key = .{ .kind = "article", .key = high_keys[2] } }, "seed-high-2-a", "{\"fields\":{\"title\":\"recreated multiraft first\",\"body\":\"v1\",\"views\":10}}", null);
            defer h2a.release();
            const inc_first = h2a.value().mutation.applied.entity.incarnation;
            const h2d = try c1.mutateJsonSync(.{ .domain = domain, .operation = .delete, .key = .{ .kind = "article", .key = high_keys[2] } }, "seed-high-2-del", null, null);
            defer h2d.release();
            const h2b = try c1.mutateJsonSync(.{ .domain = domain, .operation = .put, .key = .{ .kind = "article", .key = high_keys[2] } }, "seed-high-2-b", "{\"fields\":{\"title\":\"multiraft recreated second\",\"body\":\"v2 alive\",\"views\":250},\"references\":{\"by_author\":[{\"kind\":\"author\",\"key\":\"ada\"}]}}", null);
            defer h2b.release();
            try std.testing.expect(!std.mem.eql(u8, &inc_first, &h2b.value().mutation.applied.entity.incarnation));
        }

        const admin_cfg = try writeAdminConfigFile(
            a,
            io,
            cfg_tmp.dir,
            "orig-admin.json",
            nodes[0].?.clientAddress().getPort(),
            nodes[1].?.clientAddress().getPort(),
            nodes[2].?.clientAddress().getPort(),
            "backup-admin-secret",
        );
        defer a.free(admin_cfg);

        const reader_cfg = try writeAdminConfigFile(
            a,
            io,
            cfg_tmp.dir,
            "orig-reader.json",
            nodes[0].?.clientAddress().getPort(),
            nodes[1].?.clientAddress().getPort(),
            nodes[2].?.clientAddress().getPort(),
            "backup-reader-secret",
        );
        defer a.free(reader_cfg);

        const scoped_cfg = try writeAdminConfigFile(
            a,
            io,
            cfg_tmp.dir,
            "orig-scoped.json",
            nodes[0].?.clientAddress().getPort(),
            nodes[1].?.clientAddress().getPort(),
            nodes[2].?.clientAddress().getPort(),
            "scoped-admin-secret",
        );
        defer a.free(scoped_cfg);

        // RBAC & CLI confirmation checks:
        // - `reader-only` and `scoped-admin` (`kinds: ["article"]`) MUST be denied (`exit = 3`).
        // - `restore run` without `--yes` MUST fail with `exit = 2`.
        {
            const r_deny = try runAdminCli(a, io, &.{ reader_cfg, "backup", "create", "--repo", repo_path, "--json" });
            defer r_deny.deinit(a);
            try std.testing.expectEqual(@as(u8, 3), r_deny.exit_code);

            const s_deny = try runAdminCli(a, io, &.{ scoped_cfg, "backup", "create", "--repo", repo_path, "--json" });
            defer s_deny.deinit(a);
            try std.testing.expectEqual(@as(u8, 3), s_deny.exit_code);

            const no_yes = try runAdminCli(a, io, &.{ admin_cfg, "restore", "run", "--repo", repo_path, "--json" });
            defer no_yes.deinit(a);
            try std.testing.expectEqual(@as(u8, 2), no_yes.exit_code);
        }

        // 2. Spawn concurrent live write traffic on Shard 102 while executing Full Backup #1!
        const LiveWriter = struct {
            stop: std.atomic.Value(bool) = .init(false),
            done: std.atomic.Value(bool) = .init(false),
            written: std.atomic.Value(u64) = .init(0),
            client: *sdk.Client,
            domain: [16]u8,
            key_target: []const u8,

            fn run(ctx: *@This()) void {
                defer ctx.done.store(true, .release);
                var seq: u64 = 0;
                while (!ctx.stop.load(.acquire)) : (seq += 1) {
                    var id_buf: [48]u8 = undefined;
                    const rid = std.fmt.bufPrint(&id_buf, "churn-write-{d}", .{seq}) catch unreachable;
                    var body_buf: [160]u8 = undefined;
                    const body = std.fmt.bufPrint(&body_buf, "{{\"fields\":{{\"title\":\"live traffic churn\",\"body\":\"seq {d}\",\"views\":{d}}}}}", .{ seq, seq }) catch unreachable;
                    const mr = ctx.client.mutateJsonSync(.{
                        .domain = ctx.domain,
                        .operation = .put,
                        .key = .{ .kind = "article", .key = ctx.key_target },
                    }, rid, body, null) catch break;
                    mr.release();
                    _ = ctx.written.fetchAdd(1, .release);
                }
            }
        };

        const churn_client = try makeSdkClient(a, io, nodes[2].?.clientAddress(), domain, "backup-admin-secret");
        defer closeSdkClient(churn_client);
        var writer_ctx = LiveWriter{
            .client = churn_client,
            .domain = domain,
            .key_target = high_keys[4],
        };
        const writer_th = try std.Thread.spawn(.{}, LiveWriter.run, .{&writer_ctx});
        var writer_joined = false;
        defer if (!writer_joined) {
            writer_ctx.stop.store(true, .release);
            churn_client.close();
            writer_th.join();
        };
        const writer_deadline = std.Io.Clock.awake.now(io).nanoseconds + @as(i96, 10 * std.time.ns_per_s);
        while (writer_ctx.written.load(.acquire) < 3 and !writer_ctx.done.load(.acquire)) {
            if (std.Io.Clock.awake.now(io).nanoseconds >= writer_deadline) break;
            io.sleep(.fromMilliseconds(5), .awake) catch {};
        }
        try std.testing.expect(writer_ctx.written.load(.acquire) >= 3);

        var b1_id_hex: [32]u8 = undefined;
        {
            const b1_cli = try runAdminCli(a, io, &.{ admin_cfg, "backup", "create", "--repo", repo_path, "--wait", "--json" });
            defer b1_cli.deinit(a);
            writer_ctx.stop.store(true, .release);
            writer_th.join();
            writer_joined = true;

            try std.testing.expectEqual(@as(u8, 0), b1_cli.exit_code);
            var parsed = try std.json.parseFromSlice(std.json.Value, a, std.mem.trim(u8, b1_cli.stdout, " \t\r\n"), .{});
            defer parsed.deinit();
            const o = parsed.value.object;
            try std.testing.expectEqual(true, o.get("ok").?.bool);
            try std.testing.expectEqualStrings("accepted", o.get("decision").?.string);
            try std.testing.expectEqualStrings("completed", o.get("phase").?.string);
            try std.testing.expectEqual(@as(i64, 4), o.get("shards").?.integer);
            try std.testing.expect(o.get("total_blobs").?.integer >= 3);
            try std.testing.expectEqual(o.get("total_blobs").?.integer, o.get("new_blobs").?.integer);
            try std.testing.expectEqual(@as(i64, 0), o.get("reused_blobs").?.integer);
            @memcpy(&b1_id_hex, o.get("id").?.string[0..32]);
        }

        // Check Prometheus `/metrics` on Node 1 (`backup_state == 0` and `last_success > 0`).
        {
            const maddr = nodes[0].?.metricsAddress().?;
            const mraw = try httpRaw(a, io, maddr, "GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
            defer a.free(mraw);
            try std.testing.expect(std.mem.indexOf(u8, mraw, "burnish_backup_state 0\n") != null);
            try std.testing.expect(std.mem.indexOf(u8, mraw, "burnish_backup_last_success_timestamp_seconds 0\n") == null);
            try std.testing.expect(std.mem.indexOf(u8, mraw, "burnish_backup_last_success_timestamp_seconds ") != null);
        }

        // 3. Apply post-Backup-#1 mutations on Shard 102 ONLY (leaving Shard 101's sealed >64KiB `.brb` part untouched),
        //    then run Incremental Backup #2 (`--parent <b1_id_hex>`)!
        {
            const up1 = try c1.mutateJsonSync(.{ .domain = domain, .operation = .put, .key = .{ .kind = "article", .key = high_keys[1] } }, "inc-high-1-v2", "{\"fields\":{\"title\":\"grace multiraft compiler\",\"body\":\"updated version two for incremental\",\"views\":880},\"references\":{\"by_author\":[{\"kind\":\"author\",\"key\":\"grace\"}]}}", null);
            defer up1.release();
            try std.testing.expect(up1.value().mutation == .applied);

            const up3 = try c1.mutateJsonSync(.{ .domain = domain, .operation = .put, .key = .{ .kind = "article", .key = high_keys[3] } }, "inc-high-3", "{\"fields\":{\"title\":\"multiraft incremental delta\",\"body\":\"fresh shard 102 doc\",\"views\":333},\"references\":{\"by_author\":[{\"kind\":\"author\",\"key\":\"ada\"}]}}", null);
            defer up3.release();
            try std.testing.expect(up3.value().mutation == .applied);
        }

        {
            const b2_cli = try runAdminCli(a, io, &.{ admin_cfg, "backup", "create", "--repo", repo_path, "--parent", &b1_id_hex, "--wait", "--json" });
            defer b2_cli.deinit(a);
            try std.testing.expectEqual(@as(u8, 0), b2_cli.exit_code);
            var parsed = try std.json.parseFromSlice(std.json.Value, a, std.mem.trim(u8, b2_cli.stdout, " \t\r\n"), .{});
            defer parsed.deinit();
            const o = parsed.value.object;
            try std.testing.expectEqual(true, o.get("ok").?.bool);
            try std.testing.expectEqualStrings("completed", o.get("phase").?.string);
            // Sealed part(s) on Shard 101 + untouched `author`/`org` blobs MUST be deduplicated!
            try std.testing.expect(o.get("reused_blobs").?.integer >= 1);
            try std.testing.expect(o.get("new_bytes").?.integer < o.get("total_bytes").?.integer);
            @memcpy(&b2_id_hex_buf, o.get("id").?.string[0..32]);
        }

        // Verify via CLI `backup get` & `backup verify` AND via `burnish-http` `/v1/admin/backup/verify`!
        {
            const g_cli = try runAdminCli(a, io, &.{ admin_cfg, "backup", "get", &b2_id_hex_buf, "--json" });
            defer g_cli.deinit(a);
            try std.testing.expectEqual(@as(u8, 0), g_cli.exit_code);

            const v_cli = try runAdminCli(a, io, &.{ admin_cfg, "backup", "verify", "--repo", repo_path, "--backup-id", &b2_id_hex_buf, "--json" });
            defer v_cli.deinit(a);
            try std.testing.expectEqual(@as(u8, 0), v_cli.exit_code);
            try std.testing.expect(std.mem.indexOf(u8, v_cli.stdout, "\"valid\":true") != null);
        }

        {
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
                    "backup-admin-secret",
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

            const vbody = try std.fmt.allocPrint(a, "{{\"repo_path\":\"{s}\",\"backup_id\":\"{s}\"}}", .{ repo_path, b2_id_hex_buf });
            defer a.free(vbody);
            const vreq = try std.fmt.allocPrint(
                a,
                "POST /v1/admin/backup/verify HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n{s}",
                .{ vbody.len, vbody },
            );
            defer a.free(vreq);
            const vresp = try httpRaw(a, io, gw_addr, vreq);
            defer a.free(vresp);
            try std.testing.expect(std.mem.startsWith(u8, vresp, "HTTP/1.1 200 "));
            try std.testing.expect(std.mem.indexOf(u8, vresp, "\"valid\":true") != null);

            const greq = try std.fmt.allocPrint(
                a,
                "GET /v1/admin/backup/{s} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
                .{b2_id_hex_buf},
            );
            defer a.free(greq);
            const gresp = try httpRaw(a, io, gw_addr, greq);
            defer a.free(gresp);
            try std.testing.expect(std.mem.startsWith(u8, gresp, "HTTP/1.1 200 "));
            try std.testing.expect(std.mem.indexOf(u8, gresp, "\"phase\":\"completed\"") != null);
        }

        // 4. Record complete Ground Truth at Backup #2!
        const check_pairs = [_]struct { kind: []const u8, key: []const u8 }{
            .{ .kind = "org", .key = "deepmind" },
            .{ .kind = "org", .key = "foundation" },
            .{ .kind = "author", .key = "ada" },
            .{ .kind = "author", .key = "grace" },
            .{ .kind = "article", .key = low_keys[0] },
            .{ .kind = "article", .key = low_keys[1] },
            .{ .kind = "article", .key = low_keys[2] }, // deleted tombstone!
            .{ .kind = "article", .key = high_keys[0] },
            .{ .kind = "article", .key = high_keys[1] },
            .{ .kind = "article", .key = high_keys[2] },
            .{ .kind = "article", .key = high_keys[3] },
            .{ .kind = "article", .key = high_keys[4] },
        };
        for (check_pairs) |cp| {
            try gt_entities.append(a, try captureEntity(a, c1, cp.kind, cp.key));
        }

        // Global BM25 across Shards 101 + 102
        {
            const sr = try c1.searchSync(.{
                .kinds = &.{"article"},
                .query = .{ .term = .{ .field = "title", .value = "multiraft" } },
                .mode = .fresh,
                .limit = 20,
            }, null);
            defer sr.release();
            const sv = sr.value().search;
            gt_bm25_count = sv.count;
            try std.testing.expect(gt_bm25_count >= 5);
            gt_bm25_top_score = sv.hits[0].score;
            gt_bm25_top_key_len = sv.hits[0].key.len;
            @memcpy(gt_bm25_top_key_buf[0..gt_bm25_top_key_len], sv.hits[0].key);
        }

        // 2-hop outgoing (`article -> author -> org/deepmind`)
        {
            const sr = try c1.searchSync(.{
                .kinds = &.{"article"},
                .query = .match_all,
                .relations = rel_2hop_out,
                .mode = .fresh,
                .limit = 20,
            }, null);
            defer sr.release();
            gt_out_2hop_count = sr.value().search.count;
            try std.testing.expectEqual(@as(u64, 4), gt_out_2hop_count);
        }

        // 2-hop incoming (`org <- author <- article(title="multiraft")`)
        {
            const sr = try c1.searchSync(.{
                .kinds = &.{"org"},
                .query = .match_all,
                .relations = rel_2hop_in,
                .mode = .fresh,
                .limit = 20,
            }, null);
            defer sr.release();
            gt_in_2hop_count = sr.value().search.count;
            try std.testing.expectEqual(@as(u64, 2), gt_in_2hop_count); // deepmind (ada) + foundation (grace via high_keys[1] v2!)
        }
    } // <-- ALL 3 ORIGINAL NODES STOPPED & ALL DATA DIRECTORIES COMPLETELY WIPED HERE!

    // =========================================================================
    // Phase B: Boot Brand-New Empty 3-Node Cluster -> Restore via CLI -> Verify 100% Parity!
    // =========================================================================
    {
        var dirs_wiped: [3]std.testing.TmpDir = .{ std.testing.tmpDir(.{}), std.testing.tmpDir(.{}), std.testing.tmpDir(.{}) };
        defer for (&dirs_wiped) |*d| d.cleanup();

        // Start with a completely unrelated dummy kind/shard `999` to prove full restore
        // retires stale bootstrap topology/schemas and installs the exact `BRBCK001` manifest!
        var boot_dummy_schema = model_schema.Schema.init(a);
        defer boot_dummy_schema.deinit();
        _ = try boot_dummy_schema.addField(.{ .name = "placeholder", .type = .string, .indexed = true, .stored = true });
        const dummy_shards = [_]ShardSpec{
            .{ .shard_id = 999, .kind = "bootstrap_placeholder", .range_first = 0, .range_last = std.math.maxInt(u64), .voters = &v123, .schema = &boot_dummy_schema },
        };

        var nodes_new: [3]?*ClusterNode = .{ null, null, null };
        defer {
            for (&nodes_new) |*mn| if (mn.*) |n| n.stop();
            for (&nodes_new) |*mn| if (mn.*) |n| {
                n.destroy();
                mn.* = null;
            };
        }

        for (0..3) |i| {
            nodes_new[i] = try ClusterNode.create(root_env, dirs_wiped[i].dir, .{
                .node_id = @intCast(i + 1),
                .domain = domain,
                .peer_listen = loopback0,
                .ingress = ingress_plan,
                .credentials = &creds,
                .meta_voters = &v123,
                .shards = &dummy_shards,
                .tick_ms = 10,
                .cpu_workers = 2,
                .body_part_bytes = 64 * 1024,
            });
        }
        for (0..3) |i| {
            for (0..3) |j| {
                if (i != j) try nodes_new[i].?.addPeer(@intCast(j + 1), nodes_new[j].?.peerAddress());
            }
        }
        for (nodes_new) |n| try n.?.awaitReady(15 * std.time.ns_per_s);

        const wiped_admin_cfg = try writeAdminConfigFile(
            a,
            io,
            cfg_tmp.dir,
            "wiped-admin.json",
            nodes_new[0].?.clientAddress().getPort(),
            nodes_new[1].?.clientAddress().getPort(),
            nodes_new[2].?.clientAddress().getPort(),
            "backup-admin-secret",
        );
        defer a.free(wiped_admin_cfg);

        // Execute full restore via `zig-out/bin/burnish admin restore run --yes --wait --json`!
        {
            const r_cli = try runAdminCli(a, io, &.{
                wiped_admin_cfg,
                "restore",
                "run",
                "--repo",
                repo_path,
                "--backup-id",
                &b2_id_hex_buf,
                "--yes",
                "--wait",
                "--json",
            });
            defer r_cli.deinit(a);
            try std.testing.expectEqual(@as(u8, 0), r_cli.exit_code);
            var parsed = try std.json.parseFromSlice(std.json.Value, a, std.mem.trim(u8, r_cli.stdout, " \t\r\n"), .{});
            defer parsed.deinit();
            const o = parsed.value.object;
            try std.testing.expectEqual(true, o.get("ok").?.bool);
            try std.testing.expectEqualStrings("accepted", o.get("decision").?.string);
            try std.testing.expectEqualStrings("completed", o.get("phase").?.string);
            try std.testing.expectEqual(@as(i64, 4), o.get("restored_shards").?.integer);
        }

        const cr = try makeSdkClient(a, io, nodes_new[0].?.clientAddress(), domain, "backup-admin-secret");
        defer closeSdkClient(cr);

        // 1. Verify dummy `bootstrap_placeholder` kind was cleanly retired!
        {
            const dr = try cr.getEntitySync(.{
                .key = .{ .kind = "bootstrap_placeholder", .key = "any" },
                .mode = .fresh,
            }, null);
            defer dr.release();
            try std.testing.expect(dr.value() == .failure);
        }

        // 2. Verify 100% exact entity parity (`found`, `incarnation`, `revision`, `_source` JSON, and dangling `ghost-author`!)
        for (gt_entities.items) |expected| {
            var actual = try captureEntity(a, cr, expected.kind, expected.key);
            defer actual.deinit(a);
            try std.testing.expectEqual(expected.found, actual.found);
            if (expected.found) {
                try std.testing.expectEqualSlices(u8, &expected.incarnation, &actual.incarnation);
                try std.testing.expectEqualSlices(u8, &expected.revision, &actual.revision);
                try std.testing.expectEqualStrings(expected.source_json.?, actual.source_json.?);
            } else {
                try std.testing.expect(actual.source_json == null);
            }
        }

        // 3. Verify Global BM25 score & hit parity across Shards 101 + 102!
        {
            const sr = try cr.searchSync(.{
                .kinds = &.{"article"},
                .query = .{ .term = .{ .field = "title", .value = "multiraft" } },
                .mode = .fresh,
                .limit = 20,
            }, null);
            defer sr.release();
            const sv = sr.value().search;
            try std.testing.expectEqual(gt_bm25_count, sv.count);
            try std.testing.expectApproxEqAbs(gt_bm25_top_score, sv.hits[0].score, 1e-5);
            try std.testing.expectEqualStrings(gt_bm25_top_key_buf[0..gt_bm25_top_key_len], sv.hits[0].key);
        }

        // 4. Verify 2-hop outgoing AND 2-hop incoming cross-shard joins!
        {
            const sr_out = try cr.searchSync(.{
                .kinds = &.{"article"},
                .query = .match_all,
                .relations = rel_2hop_out,
                .mode = .fresh,
                .limit = 20,
            }, null);
            defer sr_out.release();
            try std.testing.expectEqual(gt_out_2hop_count, sr_out.value().search.count);

            const sr_in = try cr.searchSync(.{
                .kinds = &.{"org"},
                .query = .match_all,
                .relations = rel_2hop_in,
                .mode = .fresh,
                .limit = 20,
            }, null);
            defer sr_in.release();
            try std.testing.expectEqual(gt_in_2hop_count, sr_in.value().search.count);
        }

        // 5. Verify tombstone CAS protection AND collision-free post-restore `incarnation` on `low_keys[2]`!
        {
            const stale_cas = try cr.mutateJsonSync(.{
                .domain = domain,
                .operation = .patch,
                .key = .{ .kind = "article", .key = low_keys[2] },
                .existence = .present,
            }, "post-restore-stale-cas", "{\"fields\":{\"views\":99}}", null);
            defer stale_cas.release();
            try std.testing.expect(stale_cas.value().mutation == .rejected);

            const fresh_put = try cr.mutateJsonSync(.{
                .domain = domain,
                .operation = .put,
                .key = .{ .kind = "article", .key = low_keys[2] },
                .existence = .missing,
            }, "post-restore-recreate", "{\"fields\":{\"title\":\"reborn after restore\",\"body\":\"fresh incarnation\",\"views\":777}}", null);
            defer fresh_put.release();
            try std.testing.expect(fresh_put.value().mutation == .applied);
            const new_inc = fresh_put.value().mutation.applied.entity.incarnation;
            try std.testing.expect(!std.mem.eql(u8, &tombstone_pre_delete_inc, &new_inc));
        }
    }
}

test "GA-BACKUP-1 E2E: Selected-kind online restore (--kind article) preserves sibling kinds and bidirectional BRSHDREV" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    const domain: [16]u8 = @splat(0xb6);
    const loopback0 = try std.Io.net.IpAddress.parse("127.0.0.1", 0);

    const root_env = try envs.Environment.create(a, io, null);
    defer root_env.destroy() catch unreachable;

    var art_schema = model_schema.Schema.init(a);
    defer art_schema.deinit();
    _ = try art_schema.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true });
    const art_refs = [_]source_schema.Reference{.{ .name = "by_author", .target_kind = "author" }};

    var auth_schema = model_schema.Schema.init(a);
    defer auth_schema.deinit();
    _ = try auth_schema.addField(.{ .name = "name", .type = .text, .indexed = true, .stored = true });
    _ = try auth_schema.addField(.{ .name = "score", .type = .u64, .indexed = true, .stored = true, .fast = true });
    const auth_refs = [_]source_schema.Reference{.{ .name = "featured", .target_kind = "article" }};

    const creds = [_]gw_config.Credential{.{
        .client = "admin",
        .token_sha256 = sha256Of("sel-admin-secret"),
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

    const v12 = [_]t.NodeId{ 1, 2 };
    const v23 = [_]t.NodeId{ 2, 3 };
    const v123 = [_]t.NodeId{ 1, 2, 3 };
    const shards = [_]ShardSpec{
        .{ .shard_id = 101, .kind = "article", .range_first = 0, .range_last = std.math.maxInt(u64), .voters = &v12, .schema = &art_schema, .references = &art_refs },
        .{ .shard_id = 201, .kind = "author", .range_first = 0, .range_last = std.math.maxInt(u64), .voters = &v23, .schema = &auth_schema, .references = &auth_refs },
    };

    var dirs: [3]std.testing.TmpDir = .{ std.testing.tmpDir(.{}), std.testing.tmpDir(.{}), std.testing.tmpDir(.{}) };
    defer for (&dirs) |*d| d.cleanup();
    var nodes: [3]?*ClusterNode = .{ null, null, null };
    defer {
        for (&nodes) |*mn| if (mn.*) |n| n.stop();
        for (&nodes) |*mn| if (mn.*) |n| {
            n.destroy();
            mn.* = null;
        };
    }

    for (0..3) |i| {
        nodes[i] = try ClusterNode.create(root_env, dirs[i].dir, .{
            .node_id = @intCast(i + 1),
            .domain = domain,
            .peer_listen = loopback0,
            .ingress = ingress_plan,
            .credentials = &creds,
            .meta_voters = &v123,
            .shards = &shards,
            .tick_ms = 10,
            .cpu_workers = 2,
        });
    }
    for (0..3) |i| {
        for (0..3) |j| {
            if (i != j) try nodes[i].?.addPeer(@intCast(j + 1), nodes[j].?.peerAddress());
        }
    }
    for (nodes) |n| try n.?.awaitReady(15 * std.time.ns_per_s);

    const c = try makeSdkClient(a, io, nodes[0].?.clientAddress(), domain, "sel-admin-secret");
    defer closeSdkClient(c);

    // Seed initial state before Backup #1:
    // - `author/ada` (score=10), `article/art-a` (`by_author: ada`), `article/art-b` (`by_author: ada`)
    {
        const ma = try c.mutateJsonSync(.{ .domain = domain, .operation = .put, .key = .{ .kind = "author", .key = "ada" } }, "s-ada-1", "{\"fields\":{\"name\":\"ada\",\"score\":10}}", null);
        defer ma.release();
        const m1 = try c.mutateJsonSync(.{ .domain = domain, .operation = .put, .key = .{ .kind = "article", .key = "art-a" } }, "s-arta-1", "{\"fields\":{\"title\":\"alpha baseline\"},\"references\":{\"by_author\":[{\"kind\":\"author\",\"key\":\"ada\"}]}}", null);
        defer m1.release();
        const m2 = try c.mutateJsonSync(.{ .domain = domain, .operation = .put, .key = .{ .kind = "article", .key = "art-b" } }, "s-artb-1", "{\"fields\":{\"title\":\"beta baseline\"},\"references\":{\"by_author\":[{\"kind\":\"author\",\"key\":\"ada\"}]}}", null);
        defer m2.release();
    }

    var repo_tmp = std.testing.tmpDir(.{});
    defer repo_tmp.cleanup();
    const repo_path = try repo_tmp.dir.realPathFileAlloc(io, ".", a);
    defer a.free(repo_path);

    const b_id: [16]u8 = @splat(0x41);
    {
        const bres = try c.backupSync(.begin_backup, .{
            .domain = domain,
            .id = b_id,
            .repo_path = repo_path,
            .wait_terminal = true,
        }, null);
        defer bres.release();
        try std.testing.expectEqual(wire.backup.BackupPhase.completed, bres.value().backup.phase);
    }

    // Post-backup mutations on BOTH kinds:
    // 1. Sibling `author` (NOT restored): `ada` patched `score=999`, AND `linus` added with `featured -> art-a`!
    // 2. Target `article` (TO BE RESTORED): `art-a` deleted, `art-post` added with `by_author -> linus`!
    {
        const p_ada = try c.mutateJsonSync(.{ .domain = domain, .operation = .patch, .key = .{ .kind = "author", .key = "ada" } }, "s-ada-patch", "{\"fields\":{\"score\":999}}", null);
        defer p_ada.release();
        const p_linus = try c.mutateJsonSync(.{ .domain = domain, .operation = .put, .key = .{ .kind = "author", .key = "linus" } }, "s-linus-put", "{\"fields\":{\"name\":\"linus\",\"score\":500},\"references\":{\"featured\":[{\"kind\":\"article\",\"key\":\"art-a\"}]}}", null);
        defer p_linus.release();

        const d_arta = try c.mutateJsonSync(.{ .domain = domain, .operation = .delete, .key = .{ .kind = "article", .key = "art-a" } }, "s-arta-del", null, null);
        defer d_arta.release();
        // Also overwrite surviving `art-b` so its outgoing edge switches `ada -> linus` post-backup!
        const u_artb = try c.mutateJsonSync(.{ .domain = domain, .operation = .put, .key = .{ .kind = "article", .key = "art-b" } }, "s-artb-repoint", "{\"fields\":{\"title\":\"beta repointed\"},\"references\":{\"by_author\":[{\"kind\":\"author\",\"key\":\"linus\"}]}}", null);
        defer u_artb.release();
        const p_post = try c.mutateJsonSync(.{ .domain = domain, .operation = .put, .key = .{ .kind = "article", .key = "art-post" } }, "s-artpost-put", "{\"fields\":{\"title\":\"post backup unwanted\"},\"references\":{\"by_author\":[{\"kind\":\"author\",\"key\":\"linus\"}]}}", null);
        defer p_post.release();
    }

    // Run online selected-`kind` restore (`kinds = &.{"article"}`)!
    {
        const rres = try c.restoreSync(.begin_restore, .{
            .domain = domain,
            .id = @splat(0x42),
            .repo_path = repo_path,
            .backup_id = b_id,
            .kinds = &.{"article"},
            .wait_terminal = true,
        }, null);
        defer rres.release();
        try std.testing.expectEqual(wire.backup.Decision.accepted, rres.value().restore.decision);
        try std.testing.expectEqual(wire.backup.RestorePhase.completed, rres.value().restore.phase);
        try std.testing.expectEqual(@as(u32, 1), rres.value().restore.restored_shards);
    }

    // 1. Sibling `author` mutations MUST remain 100% untouched!
    {
        var ada_snap = try captureEntity(a, c, "author", "ada");
        defer ada_snap.deinit(a);
        try std.testing.expect(ada_snap.found);
        try std.testing.expect(std.mem.indexOf(u8, ada_snap.source_json.?, "999") != null);

        var linus_snap = try captureEntity(a, c, "author", "linus");
        defer linus_snap.deinit(a);
        try std.testing.expect(linus_snap.found);
    }

    // 2. `article` MUST be rolled back to `b_id` (`art-a` alive again, `art-post` gone)!
    {
        var arta_snap = try captureEntity(a, c, "article", "art-a");
        defer arta_snap.deinit(a);
        try std.testing.expect(arta_snap.found);

        var artpost_snap = try captureEntity(a, c, "article", "art-post");
        defer artpost_snap.deinit(a);
        try std.testing.expect(!artpost_snap.found);
    }

    // 3. Bidirectional `BRSHDREV` verification:
    // (a) `BKXR`: querying `author` via incoming `by_author <- article` MUST NOT match `linus`
    //     (since `art-post` was rolled back!) and MUST match `ada` (via restored `art-a` & `art-b`)!
    {
        const sr_authors = try c.searchSync(.{
            .kinds = &.{"author"},
            .query = .match_all,
            .relations = .{
                .stages = &.{.{ .direction = .incoming, .field = "by_author", .target_kind = "article" }},
                .conditions = &.{.{ .exists = .{ .stage = 0 } }},
                .root = 0,
            },
            .mode = .fresh,
            .limit = 10,
        }, null);
        defer sr_authors.release();
        try std.testing.expectEqual(@as(u64, 1), sr_authors.value().search.count);
        try std.testing.expectEqualStrings("ada", sr_authors.value().search.hits[0].key);

        // Outgoing join `article -> author(name="ada")` MUST return BOTH `art-a` and `art-b` (`count == 2`)!
        const sr_by_ada = try c.searchSync(.{
            .kinds = &.{"article"},
            .query = .match_all,
            .relations = .{
                .stages = &.{.{
                    .direction = .outgoing,
                    .field = "by_author",
                    .target_kind = "author",
                    .query = .{ .nodes = &.{.{ .term = .{ .field = "name", .value = "ada" } }}, .root = 0 },
                }},
                .conditions = &.{.{ .exists = .{ .stage = 0 } }},
                .root = 0,
            },
            .mode = .fresh,
            .limit = 10,
        }, null);
        defer sr_by_ada.release();
        try std.testing.expectEqual(@as(u64, 2), sr_by_ada.value().search.count);
    }

    // (b) `BKRF`: querying restored `article` via incoming `featured <- author(name="linus")`
    //     MUST match `art-a` (live post-backup sibling edge reconnected onto restored target)!
    {
        const sr_featured = try c.searchSync(.{
            .kinds = &.{"article"},
            .query = .match_all,
            .relations = .{
                .stages = &.{.{
                    .direction = .incoming,
                    .field = "featured",
                    .target_kind = "author",
                    .query = .{ .nodes = &.{.{ .term = .{ .field = "name", .value = "linus" } }}, .root = 0 },
                }},
                .conditions = &.{.{ .exists = .{ .stage = 0 } }},
                .root = 0,
            },
            .mode = .fresh,
            .limit = 10,
        }, null);
        defer sr_featured.release();
        try std.testing.expectEqual(@as(u64, 1), sr_featured.value().search.count);
        try std.testing.expectEqualStrings("art-a", sr_featured.value().search.hits[0].key);
    }
}

fn assertNoPlaintextInDir(a: A, io: std.Io, dir: std.Io.Dir, forbidden: []const u8) !usize {
    var count: usize = 0;
    var it_dir = try dir.openDir(io, ".", .{ .iterate = true });
    defer it_dir.close(io);
    var it = it_dir.iterate();
    while (try it.next(io)) |entry| {
        switch (entry.kind) {
            .directory => {
                var sub = try dir.openDir(io, entry.name, .{ .iterate = true });
                defer sub.close(io);
                count += try assertNoPlaintextInDir(a, io, sub, forbidden);
            },
            .file => {
                const f = try dir.openFile(io, entry.name, .{ .mode = .read_only });
                defer f.close(io);
                const sz: usize = @intCast((try f.stat(io)).size);
                const buf = try a.alloc(u8, sz);
                defer a.free(buf);
                _ = try f.readPositionalAll(io, buf, 0);
                try std.testing.expect(std.mem.indexOf(u8, buf, forbidden) == null);
                count += 1;
            },
            else => {},
        }
    }
    return count;
}

fn flipFirstBlobByte(io: std.Io, blobs_dir: std.Io.Dir, flip_mask: u8) !bool {
    var top = try blobs_dir.openDir(io, ".", .{ .iterate = true });
    defer top.close(io);
    var it = top.iterate();
    while (try it.next(io)) |e1| {
        if (e1.kind != .directory) continue;
        var sub = try blobs_dir.openDir(io, e1.name, .{ .iterate = true });
        defer sub.close(io);
        var sit = sub.iterate();
        while (try sit.next(io)) |e2| {
            if (e2.kind != .file or !std.mem.endsWith(u8, e2.name, ".blob")) continue;
            const f = try sub.openFile(io, e2.name, .{ .mode = .read_write });
            defer f.close(io);
            var b: [1]u8 = undefined;
            _ = try f.readPositionalAll(io, &b, 50);
            b[0] ^= flip_mask;
            try f.writePositionalAll(io, &b, 50);
            return true;
        }
    }
    return false;
}

test "GA-BACKUP-1 E2E: Encrypted BRBCK001 repository hides all plaintext and rejects corrupt blobs or wrong KEK fail-closed" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    const domain: [16]u8 = @splat(0xb7);
    const loopback0 = try std.Io.net.IpAddress.parse("127.0.0.1", 0);

    const root_env = try envs.Environment.create(a, io, null);
    defer root_env.destroy() catch unreachable;

    var sec_schema = model_schema.Schema.init(a);
    defer sec_schema.deinit();
    _ = try sec_schema.addField(.{ .name = "secret_body", .type = .text, .indexed = true, .stored = true });

    const creds = [_]gw_config.Credential{.{
        .client = "sec-admin",
        .token_sha256 = sha256Of("sec-admin-secret"),
        .permissions = .{ .read = true, .write = true, .admin = true },
    }};
    const ingress_plan = ingress_mod.Plan{
        .listen = loopback0,
        .connections = 12,
        .call_budget = 24,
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
        .{ .shard_id = 101, .kind = "vault_doc", .range_first = 0, .range_last = std.math.maxInt(u64), .voters = &v1, .schema = &sec_schema },
    };

    var dir1 = std.testing.tmpDir(.{});
    defer dir1.cleanup();
    const kek_good: [32]u8 = @splat(0x5a);
    const node1 = try ClusterNode.create(root_env, dir1.dir, .{
        .node_id = 1,
        .domain = domain,
        .peer_listen = loopback0,
        .ingress = ingress_plan,
        .credentials = &creds,
        .meta_voters = &v1,
        .shards = &shards,
        .tick_ms = 10,
        .encryption_kek = kek_good,
    });
    defer node1.destroy();
    try node1.awaitReady(10 * std.time.ns_per_s);

    const c = try makeSdkClient(a, io, node1.clientAddress(), domain, "sec-admin-secret");
    defer closeSdkClient(c);

    const canary = "ULTRA_SENSITIVE_CANARY_PLAINTEXT_998877665544";
    {
        const body = try std.fmt.allocPrint(a, "{{\"fields\":{{\"secret_body\":\"{s}\"}}}}", .{canary});
        defer a.free(body);
        const mr = try c.mutateJsonSync(.{ .domain = domain, .operation = .put, .key = .{ .kind = "vault_doc", .key = "k1" } }, "put-canary", body, null);
        defer mr.release();
        try std.testing.expect(mr.value().mutation == .applied);
    }

    var repo_tmp = std.testing.tmpDir(.{});
    defer repo_tmp.cleanup();
    const repo_path = try repo_tmp.dir.realPathFileAlloc(io, ".", a);
    defer a.free(repo_path);

    const bid: [16]u8 = @splat(0x71);
    {
        const bres = try c.backupSync(.begin_backup, .{
            .domain = domain,
            .id = bid,
            .repo_path = repo_path,
            .wait_terminal = true,
        }, null);
        defer bres.release();
        try std.testing.expectEqual(wire.backup.BackupPhase.completed, bres.value().backup.phase);
    }

    // 1. `repo.key` exists (`BRKEY001`), and ZERO files in `repo_tmp` contain `canary` or `"vault_doc"`!
    try repo_tmp.dir.access(io, "repo.key", .{});
    const scanned_files = try assertNoPlaintextInDir(a, io, repo_tmp.dir, canary);
    try std.testing.expect(scanned_files >= 4);
    _ = try assertNoPlaintextInDir(a, io, repo_tmp.dir, "vault_doc");

    // 2. Valid before tamper -> `valid == true`.
    {
        const vr = try c.verifyBackupSync(.{ .domain = domain, .repo_path = repo_path, .backup_id = bid }, null);
        defer vr.release();
        try std.testing.expect(vr.value().verify_backup.valid);
    }

    // 3. Mutate live cluster (`k2`) then flip 1 byte in a `.blob` -> `verify` returns `valid == false`,
    //    `begin_restore` returns `decision == .corrupt`, AND `k2` remains 100% intact on the live cluster!
    {
        const mr2 = try c.mutateJsonSync(.{ .domain = domain, .operation = .put, .key = .{ .kind = "vault_doc", .key = "k2" } }, "put-live-k2", "{\"fields\":{\"secret_body\":\"live post backup doc\"}}", null);
        defer mr2.release();
    }
    {
        var blobs_dir = try repo_tmp.dir.openDir(io, "blobs/sha256", .{});
        defer blobs_dir.close(io);
        try std.testing.expect(try flipFirstBlobByte(io, blobs_dir, 0x80));

        const vr_bad = try c.verifyBackupSync(.{ .domain = domain, .repo_path = repo_path, .backup_id = bid }, null);
        defer vr_bad.release();
        try std.testing.expect(!vr_bad.value().verify_backup.valid);

        const rr_bad = try c.restoreSync(.begin_restore, .{
            .domain = domain,
            .id = @splat(0x72),
            .repo_path = repo_path,
            .backup_id = bid,
            .wait_terminal = true,
        }, null);
        defer rr_bad.release();
        try std.testing.expectEqual(wire.backup.Decision.corrupt, rr_bad.value().restore.decision);

        // Live `k2` MUST still exist (zero partial mutation on corrupt backup)!
        var k2_snap = try captureEntity(a, c, "vault_doc", "k2");
        defer k2_snap.deinit(a);
        try std.testing.expect(k2_snap.found);

        // Unflip the byte -> valid again!
        try std.testing.expect(try flipFirstBlobByte(io, blobs_dir, 0x80));
    }

    // 4. Node booted with a WRONG `encryption_kek` MUST reject both `verify` and `restore` fail-closed!
    {
        var dir_wrong = std.testing.tmpDir(.{});
        defer dir_wrong.cleanup();
        const node_wrong = try ClusterNode.create(root_env, dir_wrong.dir, .{
            .node_id = 1,
            .domain = domain,
            .peer_listen = loopback0,
            .ingress = ingress_plan,
            .credentials = &creds,
            .meta_voters = &v1,
            .shards = &shards,
            .tick_ms = 10,
            .encryption_kek = @splat(0xee), // wrong master key!
        });
        defer node_wrong.destroy();
        try node_wrong.awaitReady(10 * std.time.ns_per_s);

        const cw = try makeSdkClient(a, io, node_wrong.clientAddress(), domain, "sec-admin-secret");
        defer closeSdkClient(cw);

        const vr_w = try cw.verifyBackupSync(.{ .domain = domain, .repo_path = repo_path, .backup_id = bid }, null);
        defer vr_w.release();
        try std.testing.expect(!vr_w.value().verify_backup.valid);

        const rr_w = try cw.restoreSync(.begin_restore, .{
            .domain = domain,
            .id = @splat(0x73),
            .repo_path = repo_path,
            .backup_id = bid,
            .wait_terminal = true,
        }, null);
        defer rr_w.release();
        try std.testing.expectEqual(wire.backup.Decision.corrupt, rr_w.value().restore.decision);
    }

    // 5. `repo_path` overlapping `node1`'s `data_dir` MUST be rejected with `.invalid_repo`!
    {
        const data_real = try dir1.dir.realPathFileAlloc(io, ".", a);
        defer a.free(data_real);
        const nested_repo = try std.fmt.allocPrint(a, "{s}/nested-bck", .{data_real});
        defer a.free(nested_repo);

        const b_overlap = try c.backupSync(.begin_backup, .{
            .domain = domain,
            .id = @splat(0x74),
            .repo_path = nested_repo,
            .wait_terminal = true,
        }, null);
        defer b_overlap.release();
        try std.testing.expectEqual(wire.backup.Decision.invalid_repo, b_overlap.value().backup.decision);
    }

    // 6. Async `wait_terminal = false` backup + `get_backup(wait_terminal = true)` + idempotent retry with `wait_terminal = true`!
    {
        const async_bid: [16]u8 = @splat(0x75);
        const b_async = try c.backupSync(.begin_backup, .{
            .domain = domain,
            .id = async_bid,
            .repo_path = repo_path,
            .parent_backup_id = bid,
            .wait_terminal = false,
        }, null);
        defer b_async.release();
        try std.testing.expectEqual(wire.backup.Decision.accepted, b_async.value().backup.decision);

        const b_polled = try c.backupSync(.get_backup, .{
            .domain = domain,
            .id = async_bid,
            .wait_terminal = true,
        }, null);
        defer b_polled.release();
        try std.testing.expectEqual(wire.backup.BackupPhase.completed, b_polled.value().backup.phase);

        // Retrying `begin_backup` with `wait_terminal = true` on the same `id` MUST be idempotent (NOT `.collision`)!
        const b_idem = try c.backupSync(.begin_backup, .{
            .domain = domain,
            .id = async_bid,
            .repo_path = repo_path,
            .parent_backup_id = bid,
            .wait_terminal = true,
        }, null);
        defer b_idem.release();
        try std.testing.expectEqual(wire.backup.Decision.accepted, b_idem.value().backup.decision);
        try std.testing.expectEqual(wire.backup.BackupPhase.completed, b_idem.value().backup.phase);
    }

    // 7. Deleted-only shard (`live_count == 0`) cold restart without `restart-101` head (`S11#1`)
    //    MUST NOT retain or resurrect tombstones (`ZS-355`), while still rejecting old-incarnation CAS
    //    and minting a collision-free fresh incarnation on recreate!
    {
        const dk1 = try c.mutateJsonSync(.{ .domain = domain, .operation = .delete, .key = .{ .kind = "vault_doc", .key = "k1" } }, "del-k1", null, null);
        defer dk1.release();
        const dk2 = try c.mutateJsonSync(.{ .domain = domain, .operation = .delete, .key = .{ .kind = "vault_doc", .key = "k2" } }, "del-k2", null, null);
        defer dk2.release();

        var dir_tomb = std.testing.tmpDir(.{});
        defer dir_tomb.cleanup();
        const tomb_bid: [16]u8 = @splat(0x76);
        var pre_del_inc: [32]u8 = undefined;
        {
            const n_tomb = try ClusterNode.create(root_env, dir_tomb.dir, .{
                .node_id = 1,
                .domain = domain,
                .peer_listen = loopback0,
                .ingress = ingress_plan,
                .credentials = &creds,
                .meta_voters = &v1,
                .shards = &shards,
                .tick_ms = 10,
                .encryption_kek = kek_good,
            });
            errdefer n_tomb.destroy();
            try n_tomb.awaitReady(10 * std.time.ns_per_s);
            {
                const ct = try makeSdkClient(a, io, n_tomb.clientAddress(), domain, "sec-admin-secret");
                defer closeSdkClient(ct);
                const p1 = try ct.mutateJsonSync(.{ .domain = domain, .operation = .put, .key = .{ .kind = "vault_doc", .key = "t1" } }, "t1-put", "{\"fields\":{\"secret_body\":\"temp1\"}}", null);
                defer p1.release();
                pre_del_inc = p1.value().mutation.applied.entity.incarnation;
                const d1 = try ct.mutateJsonSync(.{ .domain = domain, .operation = .delete, .key = .{ .kind = "vault_doc", .key = "t1" } }, "t1-del", null, null);
                defer d1.release();
            }
            n_tomb.destroy();
        }
        // Delete actual `restart-101` head pointer to force genuine cold rebuild from `shard.ckpt` + `BodyStore` (`S11#1`)!
        try dir_tomb.dir.deleteFile(io, "shards/shard-101/restart-101");
        {
            const n_reopen = try ClusterNode.create(root_env, dir_tomb.dir, .{
                .node_id = 1,
                .domain = domain,
                .peer_listen = loopback0,
                .ingress = ingress_plan,
                .credentials = &creds,
                .meta_voters = &v1,
                .shards = &shards,
                .tick_ms = 10,
                .encryption_kek = kek_good,
            });
            defer n_reopen.destroy();
            try n_reopen.awaitReady(10 * std.time.ns_per_s);
            if (n_reopen.local_shards.get(101)) |w101| {
                try std.testing.expect(!w101.adopted_restart_image);
                try std.testing.expectEqual(@as(usize, 0), w101.engine.state.entities.count());
            } else return error.TestUnexpectedResult;

            const ct2 = try makeSdkClient(a, io, n_reopen.clientAddress(), domain, "sec-admin-secret");
            defer closeSdkClient(ct2);
            const bt = try ct2.backupSync(.begin_backup, .{
                .domain = domain,
                .id = tomb_bid,
                .repo_path = repo_path,
                .wait_terminal = true,
            }, null);
            defer bt.release();
            try std.testing.expectEqual(wire.backup.BackupPhase.completed, bt.value().backup.phase);

            // Stale CAS targeting pre-delete incarnation MUST reject, and recreate MUST mint a fresh distinct incarnation!
            const stale_cas = try ct2.mutateJsonSync(.{
                .domain = domain,
                .operation = .put,
                .key = .{ .kind = "vault_doc", .key = "t1" },
                .incarnation = pre_del_inc,
            }, "t1-stale-cas", "{\"fields\":{\"secret_body\":\"bad\"}}", null);
            defer stale_cas.release();
            try std.testing.expect(stale_cas.value().mutation == .rejected);

            const reborn = try ct2.mutateJsonSync(.{
                .domain = domain,
                .operation = .put,
                .key = .{ .kind = "vault_doc", .key = "t1" },
            }, "t1-reborn", "{\"fields\":{\"secret_body\":\"reborn\"}}", null);
            defer reborn.release();
            try std.testing.expect(reborn.value().mutation == .applied);
            try std.testing.expect(!std.mem.eql(u8, &pre_del_inc, &reborn.value().mutation.applied.entity.incarnation));
        }
        const BackupRepo = @import("../backup/backup_repo.zig").BackupRepo;
        var vrepo = try BackupRepo.openExisting(a, io, repo_path, kek_good);
        defer vrepo.deinit();
        var m_tomb = try vrepo.readManifest(a, tomb_bid);
        defer m_tomb.deinit(a);
        try std.testing.expectEqual(@as(u64, 0), m_tomb.shards[0].live_count);
        try std.testing.expectEqual(@as(u64, 0), m_tomb.shards[0].tombstone_count);
    }

    // 8. Hot online restore onto a live shard with an active AEAD `BodyStore` keyring
    //    (including `historical` rotation keys) MUST transcode `.brb` parts to ciphertext,
    //    pass `ShardEngine.openWithCipher` without truncation, and preserve `historical` keys!
    {
        // Rotate node1's live keyring (`key_id = 1 -> 2` + `historical` retaining initial `key_id = 1`)
        // before running hot online restore so `.brb` parts transcode under `key_id = 2` and preserve `historical`!
        var expected_hist_dek: [32]u8 = undefined;
        {
            const ch = node1.cipher_handle.?;
            var next_ring = try ch.snapshotOwned(a);
            expected_hist_dek = next_ring.primary.dek;
            _ = try next_ring.rotate(io, .aes_256_gcm);
            _ = try ch.installOwnedRing(next_ring, dir1.dir, "encryption.key");
        }
        const w101 = blk_w: {
            node1.raft_lock.lockUncancelable(io);
            defer node1.raft_lock.unlock(io);
            break :blk_w node1.local_shards.get(101).?;
        };
        try w101.onCipherRotated();

        const rr_enc = try c.restoreSync(.begin_restore, .{
            .domain = domain,
            .id = @splat(0x78),
            .repo_path = repo_path,
            .backup_id = bid,
            .wait_terminal = true,
        }, null);
        defer rr_enc.release();
        try std.testing.expectEqual(wire.backup.Decision.accepted, rr_enc.value().restore.decision);
        try std.testing.expectEqual(wire.backup.RestorePhase.completed, rr_enc.value().restore.phase);
        try std.testing.expectEqual(@as(u64, 1), rr_enc.value().restore.restored_entities);

        var k1_snap = try captureEntity(a, c, "vault_doc", "k1");
        defer k1_snap.deinit(a);
        try std.testing.expect(k1_snap.found);
        try std.testing.expect(std.mem.indexOf(u8, k1_snap.source_json.?, canary) != null);

        {
            w101.lock.lockUncancelable(io);
            defer w101.lock.unlock(io);
            try std.testing.expect(w101.engine.bodies.cipher != null);
            try std.testing.expectEqualSlices(u8, &expected_hist_dek, &w101.engine.bodies.cipher.?.historical[0].dek);
        }
        var shard101_dir = try dir1.dir.openDir(io, "shards/shard-101", .{ .iterate = true });
        defer shard101_dir.close(io);
        var s_it = shard101_dir.iterate();
        var zsb_checked: usize = 0;
        while (try s_it.next(io)) |ent| {
            if (ent.kind == .file and std.mem.startsWith(u8, ent.name, "body-") and std.mem.endsWith(u8, ent.name, ".brb")) {
                const raw = try shard101_dir.readFileAlloc(io, ent.name, a, .limited(16 * 1024 * 1024));
                defer a.free(raw);
                try std.testing.expect(std.mem.indexOf(u8, raw, canary) == null);
                if (raw.len > 0) zsb_checked += 1;
            }
        }
        try std.testing.expect(zsb_checked >= 1);

        // ZS-316 Cutover Recovery Hardening: simulate a shard left Raft-paused by an aborted
        // mid-cutover restore, then verify a follow-up `begin_restore` recognizes `BKFZ == 1`
        // without deadlocking on `commitDurableFreezeBarrier`, completes cleanly, and unpauses writes.
        {
            const rh_mod = @import("../host/raft_host.zig");
            const pause_until = std.Io.Clock.awake.now(io).nanoseconds + @as(i96, 60 * std.time.ns_per_s);
            node1.raft_lock.lockUncancelable(io);
            node1.raft_host.setGroupRestorePause(rh_mod.shardGroup(101), pause_until);
            node1.raft_lock.unlock(io);

            const rr_rec = try c.restoreSync(.begin_restore, .{
                .domain = domain,
                .id = @splat(0x79),
                .repo_path = repo_path,
                .backup_id = bid,
                .wait_terminal = true,
            }, null);
            defer rr_rec.release();
            try std.testing.expectEqual(wire.backup.Decision.accepted, rr_rec.value().restore.decision);
            try std.testing.expectEqual(wire.backup.RestorePhase.completed, rr_rec.value().restore.phase);

            // Restored shard is unpaused and immediately accepts fresh mutations!
            const r_post = try c.mutateJsonSync(
                .{ .domain = domain, .operation = .put, .key = .{ .kind = "vault_doc", .key = "k-after-rec" } },
                "zs316-post-cutover-recovery-put",
                "{\"fields\":{\"secret_body\":\"recovered-live\"}}",
                null,
            );
            defer r_post.release();
            try std.testing.expect(r_post.value().mutation == .applied);
        }
    }
}

test "GA-BACKUP-1 E2E: ZS-318 3-node partial BKIN cutover failure + node reboot preserves durable fence and recovers cleanly" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    const domain: [16]u8 = @splat(0xb8);
    const kek: [32]u8 = @splat(0x6d);
    const loopback0 = try std.Io.net.IpAddress.parse("127.0.0.1", 0);

    const codec = @import("../codec.zig");
    const BackupRepo = @import("../backup/backup_repo.zig").BackupRepo;
    const cluster_backup = @import("cluster_backup.zig");
    const cluster_rebalance = @import("cluster_rebalance.zig");

    const root_env = try envs.Environment.create(a, io, null);
    defer root_env.destroy() catch unreachable;

    var art_schema = model_schema.Schema.init(a);
    defer art_schema.deinit();
    _ = try art_schema.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true });

    const creds = [_]gw_config.Credential{.{
        .client = "cutover-admin",
        .token_sha256 = sha256Of("cutover-admin-secret"),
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

    const v123 = [_]t.NodeId{ 1, 2, 3 };
    const shards = [_]ShardSpec{.{
        .shard_id = 101,
        .kind = "article",
        .range_first = 0,
        .range_last = std.math.maxInt(u64),
        .voters = &v123,
        .schema = &art_schema,
    }};

    var dirs: [3]std.testing.TmpDir = .{ std.testing.tmpDir(.{}), std.testing.tmpDir(.{}), std.testing.tmpDir(.{}) };
    defer for (&dirs) |*d| d.cleanup();

    var repo_tmp = std.testing.tmpDir(.{});
    defer repo_tmp.cleanup();
    const repo_path = try repo_tmp.dir.realPathFileAlloc(io, ".", a);
    defer a.free(repo_path);

    var nodes: [3]?*ClusterNode = .{ null, null, null };
    defer {
        for (&nodes) |*mn| if (mn.*) |n| n.stop();
        for (&nodes) |*mn| if (mn.*) |n| {
            n.destroy();
            mn.* = null;
        };
    }

    for (0..3) |i| {
        nodes[i] = try ClusterNode.create(root_env, dirs[i].dir, .{
            .node_id = @intCast(i + 1),
            .domain = domain,
            .peer_listen = loopback0,
            .ingress = ingress_plan,
            .credentials = &creds,
            .meta_voters = &v123,
            .shards = &shards,
            .tick_ms = 10,
            .cpu_workers = 2,
            .encryption_kek = kek,
        });
    }
    for (0..3) |i| {
        for (0..3) |j| {
            if (i != j) try nodes[i].?.addPeer(@intCast(j + 1), nodes[j].?.peerAddress());
        }
    }
    for (nodes) |n| try n.?.awaitReady(15 * std.time.ns_per_s);

    const bid1: [16]u8 = @splat(0xc1);
    {
        const c1 = try makeSdkClient(a, io, nodes[0].?.clientAddress(), domain, "cutover-admin-secret");
        defer closeSdkClient(c1);

        const p1 = try c1.mutateJsonSync(.{ .domain = domain, .operation = .put, .key = .{ .kind = "article", .key = "doc-a" } }, "cut-p1", "{\"fields\":{\"title\":\"backup-v1\"}}", null);
        defer p1.release();
        try std.testing.expect(p1.value().mutation == .applied);

        const p2 = try c1.mutateJsonSync(.{ .domain = domain, .operation = .put, .key = .{ .kind = "article", .key = "doc-b" } }, "cut-p2", "{\"fields\":{\"title\":\"keep-v1\"}}", null);
        defer p2.release();
        try std.testing.expect(p2.value().mutation == .applied);

        const b1 = try c1.backupSync(.begin_backup, .{
            .domain = domain,
            .id = bid1,
            .repo_path = repo_path,
            .wait_terminal = true,
        }, null);
        defer b1.release();
        try std.testing.expectEqual(wire.backup.BackupPhase.completed, b1.value().backup.phase);

        // Mutate post-backup state before triggering partial cutover failure.
        const m1 = try c1.mutateJsonSync(.{ .domain = domain, .operation = .put, .key = .{ .kind = "article", .key = "doc-a" } }, "cut-m1", "{\"fields\":{\"title\":\"mutated-v2\"}}", null);
        defer m1.release();
        try std.testing.expect(m1.value().mutation == .applied);

        const m2 = try c1.mutateJsonSync(.{ .domain = domain, .operation = .put, .key = .{ .kind = "article", .key = "doc-after" } }, "cut-m2", "{\"fields\":{\"title\":\"should-vanish\"}}", null);
        defer m2.release();
        try std.testing.expect(m2.value().mutation == .applied);
    }

    // 1. Stop Node 3 BEFORE durable freeze so Node 3 remains UNFROZEN on disk (`topology_frozen == false`).
    nodes[2].?.stop();
    nodes[2].?.destroy();
    nodes[2] = null;

    // 2. Durably freeze Shard 101 on quorum `{Node 1, Node 2}` and wait for follower Node 2
    //    to commit & apply `BRSHDFRZ` before pausing both via `"BKWM"` (avoiding a heartbeat race).
    const v12 = [_]t.NodeId{ 1, 2 };
    try cluster_rebalance.setShardFreezeOnVoters(nodes[0].?, 101, &v12, true);
    const freeze_epoch = try nodes[0].?.raft_host.clock.now();
    _ = try cluster_rebalance.commitDurableFreezeBarrier(nodes[0].?, 101, true, freeze_epoch, 10 * std.time.ns_per_s);
    {
        const deadline = std.Io.Clock.awake.now(io).nanoseconds + @as(i96, 5 * std.time.ns_per_s);
        for ([_]*ClusterNode{ nodes[0].?, nodes[1].? }) |nd| {
            const wn = nd.retainLocalShard(101).?;
            defer nd.releaseShardWorker(wn);
            while (!wn.topology_frozen_atomic.load(.acquire) and std.Io.Clock.awake.now(io).nanoseconds < deadline) {
                io.sleep(.fromMilliseconds(10), .awake) catch {};
            }
            try std.testing.expect(wn.topology_frozen_atomic.load(.acquire));
        }
    }

    var max_idx: u64 = 0;
    var max_term: u64 = 0;
    var max_hlc: u64 = 0;
    for ([_]*ClusterNode{ nodes[0].?, nodes[1].? }) |nd| {
        var ww = codec.Writer{ .allocator = a };
        defer ww.deinit();
        try ww.bytes.appendSlice(a, "BKWM");
        try ww.int(u64, 101);
        const wrep = try cluster_backup.handlePeerBackupRpc(nd, a, ww.bytes.items);
        defer a.free(wrep);
        var wr = codec.Reader{ .bytes = wrep };
        max_idx = @max(max_idx, try wr.int(u64));
        max_term = @max(max_term, try wr.int(u64));
        max_hlc = @max(max_hlc, try wr.int(u64));
        try wr.end();
    }

    // 3. Drive real `"BKST"` -> `"BKSS"` -> `"BKSC"` -> `"BKIN"` on Node 1 ONLY, leaving
    //    Node 2 at old post-backup state (frozen+paused) and Node 3 stopped pre-freeze!
    {
        var repo = try BackupRepo.openExisting(a, io, repo_path, kek);
        defer repo.deinit();
        var m = try repo.readManifest(a, bid1);
        defer m.deinit(a);
        const msh = m.shards[0];
        const schema_bytes = m.schemas[0].schema_bytes;
        const partial_rid: [16]u8 = @splat(0xc2);

        {
            var sw = codec.Writer{ .allocator = a };
            defer sw.deinit();
            try sw.bytes.appendSlice(a, "BKST");
            try sw.bytes.appendSlice(a, &partial_rid);
            try sw.int(u64, msh.shard_id);
            const rep = try cluster_backup.handlePeerBackupRpc(nodes[0].?, a, sw.bytes.items);
            a.free(rep);
        }
        {
            const state_bytes = try repo.readAndVerifyBlobAlloc(a, msh.state_blob_id, @intCast(msh.state_raw_len));
            defer a.free(state_bytes);
            var sw = codec.Writer{ .allocator = a };
            defer sw.deinit();
            try sw.bytes.appendSlice(a, "BKSS");
            try sw.bytes.appendSlice(a, &partial_rid);
            try sw.int(u64, msh.shard_id);
            try sw.int(u64, 0);
            try sw.blob(state_bytes);
            const rep = try cluster_backup.handlePeerBackupRpc(nodes[0].?, a, sw.bytes.items);
            a.free(rep);
        }
        for (msh.parts) |p| {
            var off: u64 = 0;
            for (p.chunks) |c| {
                const cbytes = try repo.readAndVerifyBlobAlloc(a, c.blob_id, c.raw_len);
                defer a.free(cbytes);
                var cw = codec.Writer{ .allocator = a };
                defer cw.deinit();
                try cw.bytes.appendSlice(a, "BKSC");
                try cw.bytes.appendSlice(a, &partial_rid);
                try cw.int(u64, msh.shard_id);
                try cw.int(u32, p.part_id);
                try cw.int(u64, off);
                try cw.blob(cbytes);
                const rep = try cluster_backup.handlePeerBackupRpc(nodes[0].?, a, cw.bytes.items);
                a.free(rep);
                off += c.raw_len;
            }
        }
        {
            var iw = codec.Writer{ .allocator = a };
            defer iw.deinit();
            try iw.bytes.appendSlice(a, "BKIN");
            try iw.bytes.appendSlice(a, &partial_rid);
            try iw.int(u64, msh.shard_id);
            try iw.blob(msh.kind);
            try iw.int(u64, msh.range_first);
            try iw.int(u64, msh.range_last);
            try iw.int(u64, max_idx + 100);
            try iw.int(u64, max_term + 1);
            try iw.int(u64, max_hlc + 1000);
            try iw.int(u32, @intCast(v123.len));
            for (v123) |v| try iw.int(u64, v);
            try iw.blob(schema_bytes);
            try iw.int(u32, @intCast(msh.parts.len));
            for (msh.parts) |p| {
                try iw.int(u32, p.part_id);
                try iw.int(u64, p.total_bytes);
            }
            try iw.int(u64, 0);
            const rep = try cluster_backup.handlePeerBackupRpc(nodes[0].?, a, iw.bytes.items);
            a.free(rep);
        }
    }

    // 4. Reboot Node 1 (post-BKIN) while Node 3 is STILL stopped!
    nodes[0].?.stop();
    nodes[0].?.destroy();
    nodes[0] = null;

    nodes[0] = try ClusterNode.create(root_env, dirs[0].dir, .{
        .node_id = 1,
        .domain = domain,
        .peer_listen = loopback0,
        .ingress = ingress_plan,
        .credentials = &creds,
        .meta_voters = &v123,
        .shards = &shards,
        .tick_ms = 10,
        .cpu_workers = 2,
        .encryption_kek = kek,
    });

    // Verify durable fence survived Node 1's reboot from `shard.ckpt`.
    {
        const w1 = nodes[0].?.retainLocalShard(101).?;
        defer nodes[0].?.releaseShardWorker(w1);
        w1.waitApplyIdle();
        try std.testing.expect(w1.topology_frozen_atomic.load(.acquire));
        try std.testing.expect(w1.topology_fenced.load(.acquire));
    }

    // Reconnect `{Node 1, Node 2}` while Node 3 remains down so Meta-Raft has quorum `{1, 2}`.
    try nodes[0].?.addPeer(2, nodes[1].?.peerAddress());
    try nodes[1].?.addPeer(1, nodes[0].?.peerAddress());
    {
        const deadline = std.Io.Clock.awake.now(io).nanoseconds + @as(i96, 10 * std.time.ns_per_s);
        while (std.Io.Clock.awake.now(io).nanoseconds < deadline) {
            nodes[0].?.raft_lock.lockUncancelable(io);
            const ml = if (nodes[0].?.raft_host.groups.get(t.meta_group)) |mg| mg.core.leader else 0;
            nodes[0].?.raft_lock.unlock(io);
            if (ml != 0) break;
            io.sleep(.fromMilliseconds(20), .awake) catch {};
        }
    }

    // Normal writes MUST be refused while fenced, AND a failed pre-cutover recovery restore
    // (Node 3 still down) MUST preserve the pre-existing durable cutover fence on `{Node 1, Node 2}`!
    {
        const c1 = try makeSdkClient(a, io, nodes[0].?.clientAddress(), domain, "cutover-admin-secret");
        defer closeSdkClient(c1);

        const fenced_write = c1.mutateJsonSync(
            .{ .domain = domain, .operation = .put, .key = .{ .kind = "article", .key = "should-reject" } },
            "cut-fenced-put",
            "{\"fields\":{\"title\":\"must-fail\"}}",
            .{ .response_bytes = 512 * 1024, .deadline_ns = 2 * std.time.ns_per_s },
        );
        if (fenced_write) |res| {
            defer res.release();
            switch (res.value()) {
                .failure => {},
                .mutation => |m| try std.testing.expect(m != .applied),
                else => return error.UnexpectedResult,
            }
        } else |_| {}

        const rr_abort = try c1.restoreSync(.begin_restore, .{
            .domain = domain,
            .id = @splat(0xc4),
            .repo_path = repo_path,
            .backup_id = bid1,
            .wait_terminal = true,
        }, null);
        defer rr_abort.release();
        try std.testing.expectEqual(wire.backup.RestorePhase.failed, rr_abort.value().restore.phase);

        // Pre-existing durable fence on BOTH Node 1 and Node 2 MUST still be intact!
        for ([_]*ClusterNode{ nodes[0].?, nodes[1].? }) |nd| {
            const wn = nd.retainLocalShard(101).?;
            defer nd.releaseShardWorker(wn);
            wn.waitApplyIdle();
            try std.testing.expect(wn.topology_frozen_atomic.load(.acquire));
            try std.testing.expect(wn.topology_fenced.load(.acquire));
        }
    }

    // 5. Re-arm `"BKWM"` pause on `{Node 1, Node 2}` (the exact 2/3-paused partial-cutover state
    //    where `commitDurableFreezeBarrier` CANNOT reach quorum and would deadlock), then bring
    //    Node 3 back online UNFROZEN (`topology_frozen == false`) and reconnect all 3 nodes!
    for ([_]*ClusterNode{ nodes[0].?, nodes[1].? }) |nd| {
        var ww = codec.Writer{ .allocator = a };
        defer ww.deinit();
        try ww.bytes.appendSlice(a, "BKWM");
        try ww.int(u64, 101);
        const wrep = try cluster_backup.handlePeerBackupRpc(nd, a, ww.bytes.items);
        a.free(wrep);
    }

    nodes[2] = try ClusterNode.create(root_env, dirs[2].dir, .{
        .node_id = 3,
        .domain = domain,
        .peer_listen = loopback0,
        .ingress = ingress_plan,
        .credentials = &creds,
        .meta_voters = &v123,
        .shards = &shards,
        .tick_ms = 10,
        .cpu_workers = 2,
        .encryption_kek = kek,
    });

    for (0..3) |i| {
        for (0..3) |j| {
            if (i != j) try nodes[i].?.addPeer(@intCast(j + 1), nodes[j].?.peerAddress());
        }
    }

    // Assert right before Recovery Restore that Node 3 is genuinely UNFROZEN while `{Node 1, Node 2}`
    // are Raft-paused (2/3 majority), forcing `isShardAlreadyDurablyFrozenAcrossLiveVoters` to take
    // the 2/3 quorum `BKFZ` anti-deadlock path!
    {
        const rh_mod = @import("../host/raft_host.zig");
        const now_ns = std.Io.Clock.awake.now(io).nanoseconds;
        for ([_]*ClusterNode{ nodes[0].?, nodes[1].? }) |nd| {
            nd.raft_lock.lockUncancelable(io);
            const rep = nd.raft_host.groups.get(rh_mod.shardGroup(101)).?;
            const paused = rep.paused_until_ns > now_ns;
            nd.raft_lock.unlock(io);
            try std.testing.expect(paused);
        }
        const w3 = nodes[2].?.retainLocalShard(101).?;
        defer nodes[2].?.releaseShardWorker(w3);
        w3.waitApplyIdle();
        try std.testing.expect(!w3.topology_frozen_atomic.load(.acquire));
    }

    // Run Recovery Restore with fresh ID across all 3 nodes — MUST succeed via 2/3 quorum BKFZ!
    {
        const c1 = try makeSdkClient(a, io, nodes[0].?.clientAddress(), domain, "cutover-admin-secret");
        defer closeSdkClient(c1);

        const rr2 = try c1.restoreSync(.begin_restore, .{
            .domain = domain,
            .id = @splat(0xc3),
            .repo_path = repo_path,
            .backup_id = bid1,
            .wait_terminal = true,
        }, null);
        defer rr2.release();
        try std.testing.expectEqual(wire.backup.Decision.accepted, rr2.value().restore.decision);
        try std.testing.expectEqual(wire.backup.RestorePhase.completed, rr2.value().restore.phase);
        try std.testing.expectEqual(@as(u64, 2), rr2.value().restore.restored_entities);
    }

    // 6. Verify ALL 3 nodes are unfrozen, hold exact Backup #1 data, and accept fresh writes!
    for (nodes) |n| {
        const w = n.?.retainLocalShard(101).?;
        defer n.?.releaseShardWorker(w);
        w.waitApplyIdle();
        try std.testing.expect(!w.topology_frozen_atomic.load(.acquire));
        try std.testing.expect(!w.topology_fenced.load(.acquire));
    }

    {
        const c1 = try makeSdkClient(a, io, nodes[0].?.clientAddress(), domain, "cutover-admin-secret");
        defer closeSdkClient(c1);
        const p_after = try c1.mutateJsonSync(
            .{ .domain = domain, .operation = .put, .key = .{ .kind = "article", .key = "doc-post-rec" } },
            "cut-post-rec",
            "{\"fields\":{\"title\":\"alive-after-cutover-recovery\"}}",
            null,
        );
        defer p_after.release();
        try std.testing.expect(p_after.value().mutation == .applied);
    }

    for (nodes) |n| {
        const cn = try makeSdkClient(a, io, n.?.clientAddress(), domain, "cutover-admin-secret");
        defer closeSdkClient(cn);

        var snap_a = try captureEntity(a, cn, "article", "doc-a");
        defer snap_a.deinit(a);
        try std.testing.expect(snap_a.found);
        try std.testing.expect(std.mem.indexOf(u8, snap_a.source_json.?, "backup-v1") != null);

        var snap_after = try captureEntity(a, cn, "article", "doc-after");
        defer snap_after.deinit(a);
        try std.testing.expect(!snap_after.found);

        var snap_rec = try captureEntity(a, cn, "article", "doc-post-rec");
        defer snap_rec.deinit(a);
        try std.testing.expect(snap_rec.found);
        try std.testing.expect(std.mem.indexOf(u8, snap_rec.source_json.?, "alive-after-cutover-recovery") != null);
    }
}
