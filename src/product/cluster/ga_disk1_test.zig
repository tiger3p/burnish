//! End-to-End Verification Suite for `[GA-DISK-1]` (`ZS-291`):
//! 1. Two-stage disk watermark (`ok` -> `warning` -> `flood_stage`): rejects
//!    `PUT`/`PATCH`/`ingest` with `Code.resource_exhausted` (`not_accepted`),
//!    permits `search` & `DELETE` & checkpoint/WAL/BodyStore reclamation, and
//!    automatically resumes writes once usage drops below threshold.
//! 2. Multi-node forwarded write flood-stage enforcement (`PeerRpc.forward_write`).
//! 3. Fenced shard observability (`/healthz` 503 + `fenced_shards`, `/metrics`
//!    `burnish_fenced_shards` & `burnish_shard_fenced`) and recovery from
//!    live healthy Shard-Raft leader `BRSHDW02`/`BRSHDSB1` snapshot (both follower
//!    fenced via authenticated `POST /admin/recover-fenced` and leader fenced via
//!    automatic `"LEAD"` transfer + `"LPUL"`).
//! 4. `SharedWal` `JournalSpaceExhausted` rollback safety + strict `serve.zig`
//!    validation against `examples/product/node.json` & `examples/quickstart/node.json`.
const std = @import("std");
const A = std.mem.Allocator;
const envs = @import("../../runtime/environment.zig");
const t = @import("../consensus/types.zig");
const raft_host = @import("../host/raft_host.zig");
const shared_wal = @import("../journal/shared_wal.zig");
const model_schema = @import("wimble_kernel").model.schema;
const wire = @import("../../protocol/client/root.zig");
const ingress_mod = @import("../gateway/ingress.zig");
const gw_config = @import("../gateway/configuration.zig");
const disk_guard = @import("disk_guard.zig");
const cluster_node = @import("cluster_node.zig");
const ClusterNode = cluster_node.ClusterNode;
const ShardSpec = cluster_node.ShardSpec;
const serve = @import("../../cli/serve.zig");
const sdk = @import("../../client.zig");

fn sha256Of(token: []const u8) [32]u8 {
    var out: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(token, &out, .{});
    return out;
}

fn makeSdkClient(a: A, io: std.Io, addr: std.Io.net.IpAddress, domain: [16]u8, token: []const u8) !*sdk.Client {
    const c = try sdk.Client.create(a, io, .{
        .endpoint = .{ .host = "127.0.0.1", .port = addr.getPort(), .server_name = "localhost" },
        .trust = .{ .file = "testdata/client-tls/localhost.pem" },
        .credential = token,
        .expected_domain = domain,
        .heap_bytes = 8 << 20,
        .active_calls = 8,
        .connections = 2,
        .frame_bytes = 64 * 1024,
        .worker_count = 1,
        .stack_bytes = try sdk.Client.stackBytes(1),
        .handshake_ns = 3 * std.time.ns_per_s,
        .drain_ns = 2 * std.time.ns_per_s,
        .certificate_bytes = 64 * 1024,
        .default_input_limit = 256 * 1024,
        .default_response_bytes = 256 * 1024,
        .default_deadline_ns = 5 * std.time.ns_per_s,
    });
    errdefer {
        c.close();
        c.join() catch {};
        c.destroy() catch {};
    }
    try c.awaitReady();
    return c;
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

test "GA-DISK-1 E2E: disk watermark flood_stage blocks PUT/PATCH/ingest, allows search & DELETE, and auto-recovers after space reclaim" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    const domain: [16]u8 = @splat(0xD1);

    const root_env = try envs.Environment.create(a, io, null);
    defer root_env.destroy() catch unreachable;

    var raw_schema = model_schema.Schema.init(a);
    defer raw_schema.deinit();
    _ = try raw_schema.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true });

    const creds = [_]gw_config.Credential{.{
        .client = "admin-disk",
        .token_sha256 = sha256Of("disk-admin-tok"),
        .management = true,
    }};
    const voters = [_]t.NodeId{1};
    const shards = [_]ShardSpec{.{
        .shard_id = 101,
        .kind = "doc",
        .range_first = 0,
        .range_last = std.math.maxInt(u64),
        .voters = &voters,
        .schema = &raw_schema,
    }};

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const loopback0 = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
    const node = try ClusterNode.create(root_env, tmp.dir, .{
        .domain = domain,
        .node_id = 1,
        .peer_listen = loopback0,
        .meta_voters = &voters,
        .shards = &shards,
        .credentials = &creds,
        .ingress = .{
            .listen = loopback0,
            .connections = 8,
            .call_budget = 16,
            .frame_bytes = 64 * 1024,
            .input_bytes = 256 * 1024,
            .response_bytes = 256 * 1024,
            .handshake_ns = 5 * std.time.ns_per_s,
            .drain_ns = 2 * std.time.ns_per_s,
            .certificate = "testdata/client-tls/localhost.pem",
            .private_key = "testdata/client-tls/localhost-key.pem",
            .certificate_bytes = 16 * 1024,
        },
        .metrics_bind = loopback0,
        .cpu_workers = 2,
        .data_heap_bytes = 32 * 1024 * 1024,
        .control_heap_bytes = 32 * 1024 * 1024,
        .native_heap_bytes = 32 * 1024 * 1024,
        .wal_segment_bytes = 128 * 1024,
        .body_part_bytes = 128 * 1024,
        .checkpoint_wal_bytes = 64 * 1024 * 1024, // prevent auto-checkpoint before we trip flood_stage
        .disk_limit_bytes = 2 * 1024 * 1024, // 2 MiB quota -> flood at 1.84 MiB (above Core Lane reserve)
        .disk_warn_percent = 80,
        .disk_flood_percent = 92,
        .tick_ms = 10,
    });
    defer node.destroy();
    try node.awaitReady(5 * std.time.ns_per_s);

    const client = try makeSdkClient(a, io, node.clientAddress(), domain, "disk-admin-tok");
    defer {
        client.close();
        client.join() catch {};
        client.destroy() catch {};
    }

    // 1. Write incompressible pseudo-random ASCII payloads until disk usage crosses 92% flood_stage.
    var prng = std.Random.DefaultPrng.init(0x51525354);
    var inserted: usize = 0;
    const payload_buf = try a.alloc(u8, 40 * 1024);
    defer a.free(payload_buf);
    const text_buf = try a.alloc(u8, 32 * 1024);
    defer a.free(text_buf);
    while (inserted < 128 and node.refreshDiskStatus() != .flood_stage) : (inserted += 1) {
        var key_buf: [32]u8 = undefined;
        const key = try std.fmt.bufPrint(&key_buf, "d-{d}", .{inserted});
        var req_buf: [32]u8 = undefined;
        const req = try std.fmt.bufPrint(&req_buf, "put-{d}", .{inserted});

        for (text_buf, 0..) |*ch, idx| {
            ch.* = if (idx % 12 == 11) ' ' else @as(u8, 'a') + prng.random().uintLessThan(u8, 26);
        }
        const json_body = try std.fmt.bufPrint(payload_buf, "{{\"fields\":{{\"title\":\"needle {s}\"}}}}", .{text_buf});
        const res = try client.mutateJsonSync(
            .{ .domain = domain, .operation = .put, .key = .{ .kind = "doc", .key = key } },
            req,
            json_body,
            null,
        );
        defer res.release();
        if (res.value() == .failure) {
            try std.testing.expectEqual(wire.types.Code.resource_exhausted, res.value().failure.code);
            break;
        }
        try std.testing.expect(res.value() == .mutation and res.value().mutation == .applied);
    }
    try std.testing.expect(inserted >= 2);
    try std.testing.expectEqual(disk_guard.Stage.flood_stage, node.refreshDiskStatus());

    // 2. Verify `/healthz` and `/metrics` expose `flood_stage` telemetry accurately.
    const maddr = node.metricsAddress().?;
    {
        const hz = try httpRaw(a, io, maddr, "GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n");
        defer a.free(hz);
        try std.testing.expect(std.mem.indexOf(u8, hz, "\"disk_watermark\":\"flood_stage\"") != null);
    }
    {
        const mp = try httpRaw(a, io, maddr, "GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n");
        defer a.free(mp);
        try std.testing.expect(std.mem.indexOf(u8, mp, "burnish_disk_watermark_stage 2\n") != null);
    }

    // 3. During flood_stage: PUT, PATCH, and begin_ingest MUST be rejected with Code.resource_exhausted
    //    and `outcome_unknown == false` (pre-proposal rejection).
    {
        const r_put = try client.mutateJsonSync(
            .{ .domain = domain, .operation = .put, .key = .{ .kind = "doc", .key = "blocked-put" } },
            "req-blocked-put",
            "{\"fields\":{\"title\":\"blocked\"}}",
            null,
        );
        defer r_put.release();
        try std.testing.expect(r_put.value() == .failure);
        try std.testing.expectEqual(wire.types.Code.resource_exhausted, r_put.value().failure.code);
        try std.testing.expect(!r_put.value().failure.outcome_unknown);
    }
    {
        const r_patch = try client.mutateJsonSync(
            .{ .domain = domain, .operation = .patch, .key = .{ .kind = "doc", .key = "d-0" } },
            "req-blocked-patch",
            "{\"fields\":{\"title\":\"blocked patch\"}}",
            null,
        );
        defer r_patch.release();
        try std.testing.expect(r_patch.value() == .failure);
        try std.testing.expectEqual(wire.types.Code.resource_exhausted, r_patch.value().failure.code);
        try std.testing.expect(!r_patch.value().failure.outcome_unknown);
    }
    {
        const sid: [16]u8 = @splat(0x77);
        var req: ?*sdk.Request = try sdk.Request.ingest(client.environment(), .{ .begin = .{ .id = sid, .kinds = &.{"doc"} } }, 64 * 1024);
        defer if (req) |r| r.release();
        const r_ing = try client.callSync(&req, null);
        defer r_ing.release();
        try std.testing.expect(r_ing.value() == .failure);
        try std.testing.expectEqual(wire.types.Code.resource_exhausted, r_ing.value().failure.code);
        try std.testing.expect(!r_ing.value().failure.outcome_unknown);
    }
    try std.testing.expect(node.diskStatus().flood_rejections >= 3);

    // 4. Reads (`search`) MUST still succeed during flood_stage!
    {
        const s = try client.searchSync(.{ .kinds = &.{"doc"}, .query = .{ .term = .{ .field = "title", .value = "needle" } }, .mode = .fresh, .limit = 5 }, null);
        defer s.release();
        try std.testing.expect(s.value() == .search);
        try std.testing.expectEqual(@as(u64, inserted), s.value().search.count);
    }

    // 5. `DELETE` MUST still succeed during flood_stage so operators/clients can free space!
    for (0..inserted) |i| {
        var key_buf: [32]u8 = undefined;
        const key = try std.fmt.bufPrint(&key_buf, "d-{d}", .{i});
        var req_buf: [32]u8 = undefined;
        const req = try std.fmt.bufPrint(&req_buf, "del-{d}", .{i});
        const r_del = try client.mutateJsonSync(
            .{ .domain = domain, .operation = .delete, .key = .{ .kind = "doc", .key = key } },
            req,
            null,
            null,
        );
        defer r_del.release();
        try std.testing.expect(r_del.value() == .mutation and r_del.value().mutation == .applied);
    }

    // 6. Checkpoint + BodyStore/WAL reclaim frees disk space -> DiskGuard auto-recovers to `.ok`!
    try node.checkpointAllLocalShards();
    try std.testing.expectEqual(disk_guard.Stage.ok, node.diskStatus().stage);

    // 7. New PUT & search MUST succeed automatically after space recovery!
    {
        const r_ok = try client.mutateJsonSync(
            .{ .domain = domain, .operation = .put, .key = .{ .kind = "doc", .key = "recovered-doc" } },
            "req-after-recover",
            "{\"fields\":{\"title\":\"resumed after disk reclaim\"}}",
            null,
        );
        defer r_ok.release();
        try std.testing.expect(r_ok.value() == .mutation and r_ok.value().mutation == .applied);
    }
    {
        const s2 = try client.searchSync(.{ .kinds = &.{"doc"}, .query = .match_all, .mode = .fresh, .limit = 5 }, null);
        defer s2.release();
        try std.testing.expect(s2.value() == .search and s2.value().search.count == 1);
        try std.testing.expectEqualStrings("recovered-doc", s2.value().search.hits[0].key);
    }
}

test "GA-DISK-1 E2E: 3-node forwarded write respects leader flood_stage and allows DELETE" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    const domain: [16]u8 = @splat(0xD2);

    const root_env = try envs.Environment.create(a, io, null);
    defer root_env.destroy() catch unreachable;

    var raw_schema = model_schema.Schema.init(a);
    defer raw_schema.deinit();
    _ = try raw_schema.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true });

    const creds = [_]gw_config.Credential{.{
        .client = "admin-disk",
        .token_sha256 = sha256Of("disk-3n-tok"),
        .management = true,
    }};
    const voters = [_]t.NodeId{ 1, 2, 3 };
    const shards = [_]ShardSpec{.{
        .shard_id = 101,
        .kind = "doc",
        .range_first = 0,
        .range_last = std.math.maxInt(u64),
        .voters = &voters,
        .schema = &raw_schema,
    }};

    var dirs: [3]std.testing.TmpDir = .{ std.testing.tmpDir(.{}), std.testing.tmpDir(.{}), std.testing.tmpDir(.{}) };
    defer for (&dirs) |*d| d.cleanup();
    var nodes: [3]?*ClusterNode = .{ null, null, null };
    defer for (nodes) |m| if (m) |n| n.destroy();

    const loopback0 = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
    const ingress_plan = ingress_mod.Plan{
        .listen = loopback0,
        .connections = 8,
        .call_budget = 16,
        .frame_bytes = 64 * 1024,
        .input_bytes = 256 * 1024,
        .response_bytes = 256 * 1024,
        .handshake_ns = 5 * std.time.ns_per_s,
        .drain_ns = 2 * std.time.ns_per_s,
        .certificate = "testdata/client-tls/localhost.pem",
        .private_key = "testdata/client-tls/localhost-key.pem",
        .certificate_bytes = 16 * 1024,
    };

    for (0..3) |i| {
        nodes[i] = try ClusterNode.create(root_env, dirs[i].dir, .{
            .domain = domain,
            .node_id = i + 1,
            .peer_listen = loopback0,
            .meta_voters = &voters,
            .shards = &shards,
            .credentials = &creds,
            .ingress = ingress_plan,
            .cpu_workers = 2,
            .data_heap_bytes = 32 * 1024 * 1024,
            .control_heap_bytes = 32 * 1024 * 1024,
            .native_heap_bytes = 32 * 1024 * 1024,
            .wal_segment_bytes = 64 * 1024,
            .body_part_bytes = 64 * 1024,
            .checkpoint_wal_bytes = 512 * 1024,
            .tick_ms = 10,
        });
    }
    for (0..3) |i| {
        for (0..3) |j| {
            if (i != j) try nodes[i].?.addPeer(j + 1, nodes[j].?.peerAddress());
        }
    }
    for (nodes) |n| try n.?.awaitReady(10 * std.time.ns_per_s);

    // Find current leader and a follower ingress node.
    const gid = raft_host.shardGroup(101);
    var leader_idx: usize = 0;
    for (nodes, 0..) |n, idx| {
        n.?.raft_lock.lockUncancelable(io);
        const is_l = n.?.raft_host.isLeader(gid);
        n.?.raft_lock.unlock(io);
        if (is_l) {
            leader_idx = idx;
            break;
        }
    }
    const follower_idx: usize = (leader_idx + 1) % 3;

    const client = try makeSdkClient(a, io, nodes[follower_idx].?.clientAddress(), domain, "disk-3n-tok");
    defer {
        client.close();
        client.join() catch {};
        client.destroy() catch {};
    }

    // Seed one doc through follower -> forwarded to leader.
    {
        const r = try client.mutateJsonSync(.{ .domain = domain, .operation = .put, .key = .{ .kind = "doc", .key = "k1" } }, "seed-1", "{\"fields\":{\"title\":\"hello\"}}", null);
        defer r.release();
        try std.testing.expect(r.value() == .mutation and r.value().mutation == .applied);
    }

    // Latch ENOSPC flood_stage ONLY on the shard leader (follower ingress is still .ok!).
    nodes[leader_idx].?.disk_guard.tripEnospc();
    try std.testing.expect(nodes[leader_idx].?.isDiskFloodStage());
    try std.testing.expect(!nodes[follower_idx].?.isDiskFloodStage());

    // Forwarded PUT via follower MUST propagate leader's DiskFloodStage as resource_exhausted!
    {
        const r = try client.mutateJsonSync(.{ .domain = domain, .operation = .put, .key = .{ .kind = "doc", .key = "k2" } }, "fwd-put", "{\"fields\":{\"title\":\"blocked\"}}", null);
        defer r.release();
        try std.testing.expect(r.value() == .failure);
        try std.testing.expectEqual(wire.types.Code.resource_exhausted, r.value().failure.code);
        try std.testing.expect(!r.value().failure.outcome_unknown);
    }

    // Forwarded DELETE via follower MUST succeed even while leader is in flood_stage!
    {
        const r = try client.mutateJsonSync(.{ .domain = domain, .operation = .delete, .key = .{ .kind = "doc", .key = "k1" } }, "fwd-del", null, null);
        defer r.release();
        try std.testing.expect(r.value() == .mutation and r.value().mutation == .applied);
    }

    // Conversely (`[H2]`): clear leader flood_stage and put ONLY the follower into flood_stage.
    // A PUT sent to the flooded follower MUST route cleanly to the healthy leader and succeed!
    _ = nodes[leader_idx].?.refreshDiskStatus();
    try std.testing.expect(!nodes[leader_idx].?.isDiskFloodStage());
    nodes[follower_idx].?.disk_guard.tripEnospc();
    try std.testing.expect(nodes[follower_idx].?.isDiskFloodStage());
    {
        const r = try client.mutateJsonSync(.{ .domain = domain, .operation = .put, .key = .{ .kind = "doc", .key = "k3" } }, "follower-flood-put", "{\"fields\":{\"title\":\"routed to healthy leader\"}}", null);
        defer r.release();
        try std.testing.expect(r.value() == .mutation and r.value().mutation == .applied);
    }
}

test "GA-DISK-1 E2E: fenced follower & fenced leader surface in /healthz & /metrics and recover cleanly via leader BRSHDSB1 snapshot" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    const domain: [16]u8 = @splat(0xD3);

    const root_env = try envs.Environment.create(a, io, null);
    defer root_env.destroy() catch unreachable;

    var raw_schema = model_schema.Schema.init(a);
    defer raw_schema.deinit();
    _ = try raw_schema.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true });

    const creds = [_]gw_config.Credential{
        .{
            .client = "admin-ops",
            .token_sha256 = sha256Of("ops-admin-secret"),
            .permissions = .{ .read = true, .write = true, .admin = true },
        },
        .{
            .client = "reader-only",
            .token_sha256 = sha256Of("reader-only-secret"),
            .permissions = .{ .read = true },
        },
    };
    const voters = [_]t.NodeId{ 1, 2, 3 };
    const shards = [_]ShardSpec{.{
        .shard_id = 101,
        .kind = "article",
        .range_first = 0,
        .range_last = std.math.maxInt(u64),
        .voters = &voters,
        .schema = &raw_schema,
    }};

    var dirs: [3]std.testing.TmpDir = .{ std.testing.tmpDir(.{}), std.testing.tmpDir(.{}), std.testing.tmpDir(.{}) };
    defer for (&dirs) |*d| d.cleanup();
    var nodes: [3]?*ClusterNode = .{ null, null, null };
    defer for (nodes) |m| if (m) |n| n.destroy();

    const loopback0 = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
    const ingress_plan = ingress_mod.Plan{
        .listen = loopback0,
        .connections = 8,
        .call_budget = 16,
        .frame_bytes = 64 * 1024,
        .input_bytes = 256 * 1024,
        .response_bytes = 256 * 1024,
        .handshake_ns = 5 * std.time.ns_per_s,
        .drain_ns = 2 * std.time.ns_per_s,
        .certificate = "testdata/client-tls/localhost.pem",
        .private_key = "testdata/client-tls/localhost-key.pem",
        .certificate_bytes = 16 * 1024,
    };

    for (0..3) |i| {
        nodes[i] = try ClusterNode.create(root_env, dirs[i].dir, .{
            .domain = domain,
            .node_id = i + 1,
            .peer_listen = loopback0,
            .meta_voters = &voters,
            .shards = &shards,
            .credentials = &creds,
            .ingress = ingress_plan,
            .metrics_bind = loopback0,
            .cpu_workers = 2,
            .data_heap_bytes = 32 * 1024 * 1024,
            .control_heap_bytes = 32 * 1024 * 1024,
            .native_heap_bytes = 32 * 1024 * 1024,
            .wal_segment_bytes = 64 * 1024,
            .body_part_bytes = 64 * 1024,
            .checkpoint_wal_bytes = 512 * 1024,
            .tick_ms = 10,
        });
    }
    for (0..3) |i| {
        for (0..3) |j| {
            if (i != j) try nodes[i].?.addPeer(j + 1, nodes[j].?.peerAddress());
        }
    }
    for (nodes) |n| try n.?.awaitReady(10 * std.time.ns_per_s);

    const gid = raft_host.shardGroup(101);
    var leader_idx: usize = 0;
    for (nodes, 0..) |n, idx| {
        n.?.raft_lock.lockUncancelable(io);
        const is_l = n.?.raft_host.isLeader(gid);
        n.?.raft_lock.unlock(io);
        if (is_l) {
            leader_idx = idx;
            break;
        }
    }
    const follower_idx: usize = (leader_idx + 1) % 3;

    const client = try makeSdkClient(a, io, nodes[leader_idx].?.clientAddress(), domain, "ops-admin-secret");
    defer {
        client.close();
        client.join() catch {};
        client.destroy() catch {};
    }

    // 1. Write initial 5 docs.
    for (0..5) |i| {
        var kb: [16]u8 = undefined;
        var rb: [16]u8 = undefined;
        var jb: [96]u8 = undefined;
        const k = try std.fmt.bufPrint(&kb, "art-{d}", .{i});
        const rq = try std.fmt.bufPrint(&rb, "r-{d}", .{i});
        const jb_s = try std.fmt.bufPrint(&jb, "{{\"fields\":{{\"title\":\"initial article {d}\"}}}}", .{i});
        const r = try client.mutateJsonSync(.{ .domain = domain, .operation = .put, .key = .{ .kind = "article", .key = k } }, rq, jb_s, null);
        defer r.release();
        try std.testing.expect(r.value() == .mutation and r.value().mutation == .applied);
    }

    // 2. Inject fatal apply error on follower node -> fences shard 101!
    const fnode = nodes[follower_idx].?;
    {
        fnode.raft_lock.lockUncancelable(io);
        const fw = fnode.local_shards.get(101).?;
        fnode.raft_lock.unlock(io);
        fw.recordApplyFailure(error.NoSpaceLeft);
    }

    // Write 3 MORE docs on leader while follower is fenced (so follower falls behind by 3 Raft indices!).
    for (5..8) |i| {
        var kb: [16]u8 = undefined;
        var rb: [16]u8 = undefined;
        var jb: [96]u8 = undefined;
        const k = try std.fmt.bufPrint(&kb, "art-{d}", .{i});
        const rq = try std.fmt.bufPrint(&rb, "r-{d}", .{i});
        const jb_s = try std.fmt.bufPrint(&jb, "{{\"fields\":{{\"title\":\"post fence article {d}\"}}}}", .{i});
        const r = try client.mutateJsonSync(.{ .domain = domain, .operation = .put, .key = .{ .kind = "article", .key = k } }, rq, jb_s, null);
        defer r.release();
        try std.testing.expect(r.value() == .mutation and r.value().mutation == .applied);
    }

    // 3. Verify follower `/healthz` returns 503 (`fenced_shards: 1`) and `/metrics` exposes fenced gauges!
    const fmaddr = fnode.metricsAddress().?;
    {
        const hz = try httpRaw(a, io, fmaddr, "GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n");
        defer a.free(hz);
        try std.testing.expect(std.mem.startsWith(u8, hz, "HTTP/1.1 503 Service Unavailable\r\n"));
        try std.testing.expect(std.mem.indexOf(u8, hz, "\"ready\":false") != null);
        try std.testing.expect(std.mem.indexOf(u8, hz, "\"fenced_shards\":1") != null);
    }
    {
        const mp = try httpRaw(a, io, fmaddr, "GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n");
        defer a.free(mp);
        try std.testing.expect(std.mem.indexOf(u8, mp, "burnish_fenced_shards 1\n") != null);
        try std.testing.expect(std.mem.indexOf(u8, mp, "burnish_shard_fenced{shard=\"101\",kind=\"article\"} 1\n") != null);
    }

    // 3b. `[C4]` Regression: while remote follower has a fenced shard, `seal_ingest`
    //     on the leader MUST fail loudly (never silently swallowing `error.ShardFenced`).
    {
        const ing_id: [16]u8 = @splat(0x5A);
        var beg_req: ?*sdk.Request = try sdk.Request.ingest(client.environment(), .{ .begin = .{ .id = ing_id, .kinds = &.{"article"} } }, 64 * 1024);
        defer if (beg_req) |r| r.release();
        const beg = try client.callSync(&beg_req, null);
        defer beg.release();
        try std.testing.expect(beg.value() == .ingest);
        const handle = beg.value().ingest.handle;

        var seal_req: ?*sdk.Request = try sdk.Request.ingest(client.environment(), .{ .seal = .{ .handle = handle, .pages = 0, .items = 0, .digest = @splat(0) } }, 64 * 1024);
        defer if (seal_req) |r| r.release();
        const seal = try client.callSync(&seal_req, null);
        defer seal.release();
        try std.testing.expect(seal.value() == .failure);

        var canc_req: ?*sdk.Request = try sdk.Request.ingest(client.environment(), .{ .cancel = handle }, 64 * 1024);
        defer if (canc_req) |r| r.release();
        const canc = try client.callSync(&canc_req, null);
        defer canc.release();
    }

    // 4. Verify RBAC on `POST /admin/recover-fenced` (401 unauth, 403 reader, 200 admin).
    {
        const unauth = try httpRaw(a, io, fmaddr, "POST /admin/recover-fenced HTTP/1.1\r\nHost: localhost\r\n\r\n");
        defer a.free(unauth);
        try std.testing.expect(std.mem.startsWith(u8, unauth, "HTTP/1.1 401 Unauthorized\r\n"));
    }
    {
        const forb = try httpRaw(a, io, fmaddr, "POST /admin/recover-fenced HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer reader-only-secret\r\n\r\n");
        defer a.free(forb);
        try std.testing.expect(std.mem.startsWith(u8, forb, "HTTP/1.1 403 Forbidden\r\n"));
    }
    {
        const ok = try httpRaw(a, io, fmaddr, "POST /admin/recover-fenced HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer ops-admin-secret\r\n\r\n");
        defer a.free(ok);
        try std.testing.expect(std.mem.startsWith(u8, ok, "HTTP/1.1 200 OK\r\n"));
        try std.testing.expect(std.mem.indexOf(u8, ok, "\"recovered\":1") != null);
        try std.testing.expect(std.mem.indexOf(u8, ok, "\"failed\":0") != null);
    }

    // 5. Verify follower is unfenced, `/healthz` returns 200, and live_docs == 8!
    {
        const hz2 = try httpRaw(a, io, fmaddr, "GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n");
        defer a.free(hz2);
        try std.testing.expect(std.mem.startsWith(u8, hz2, "HTTP/1.1 200 OK\r\n"));
        try std.testing.expect(std.mem.indexOf(u8, hz2, "\"fenced_shards\":0") != null);
    }
    try std.testing.expectEqual(@as(u64, 8), fnode.metrics().total_live_docs);

    // 6. Write 2 MORE docs after follower recovery -> follower applies them sequentially to 10!
    for (8..10) |i| {
        var kb: [16]u8 = undefined;
        var rb: [16]u8 = undefined;
        var jb: [96]u8 = undefined;
        const k = try std.fmt.bufPrint(&kb, "art-{d}", .{i});
        const rq = try std.fmt.bufPrint(&rb, "r-{d}", .{i});
        const jb_s = try std.fmt.bufPrint(&jb, "{{\"fields\":{{\"title\":\"after recovery article {d}\"}}}}", .{i});
        const r = try client.mutateJsonSync(.{ .domain = domain, .operation = .put, .key = .{ .kind = "article", .key = k } }, rq, jb_s, null);
        defer r.release();
        try std.testing.expect(r.value() == .mutation and r.value().mutation == .applied);
    }
    // Wait briefly for follower to replicate indices 9 & 10.
    const sync_dl = std.Io.Clock.awake.now(io).nanoseconds + @as(i96, 5 * std.time.ns_per_s);
    while (fnode.metrics().total_live_docs < 10 and std.Io.Clock.awake.now(io).nanoseconds < sync_dl) {
        try io.sleep(.fromMilliseconds(20), .awake);
    }
    try std.testing.expectEqual(@as(u64, 10), fnode.metrics().total_live_docs);

    // 7. Fence the CURRENT SHARD LEADER itself -> recoverFencedShard transfers leadership,
    //    pulls snapshot from the newly elected leader, and unfences cleanly!
    const lnode = nodes[leader_idx].?;
    {
        lnode.raft_lock.lockUncancelable(io);
        const lw = lnode.local_shards.get(101).?;
        lnode.raft_lock.unlock(io);
        lw.recordApplyFailure(error.NoSpaceLeft);
    }
    const lrec = try lnode.recoverFencedShard(101, 10 * std.time.ns_per_s);
    try std.testing.expect(lrec.recovered);
    try std.testing.expect(lrec.source_node != lnode.node_id);
    try std.testing.expectEqual(@as(usize, 0), lnode.healthStatus().fenced_shards);
    try std.testing.expectEqual(@as(u64, 10), lnode.metrics().total_live_docs);
}

test "GA-DISK-1 SharedWal JournalSpaceExhausted leaves WAL intact and examples/*.json pass strict serve validation" {
    const a = std.testing.allocator;
    const io = std.testing.io;

    // 1. SharedWal `JournalSpaceExhausted` rollback & continuation safety.
    {
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        var opened = try shared_wal.SharedWal.open(a, io, tmp.dir, 4096);
        defer opened.wal.deinit();
        defer opened.recovery.deinit();

        const p1 = try t.Buffer.copy(a, "first-durable-entry");
        defer p1.release();
        const rec1 = [_]t.Persist{.{
            .group = 1,
            .id = 1,
            .hard = .{ .term = 1, .vote = 1, .commit = 1 },
            .entries = &.{.{ .index = 1, .term = 1, .kind = .command, .payload = p1 }},
        }};
        try opened.wal.commitBatch(&rec1);
        const off_before = opened.wal.active_offset;
        const disk_before = opened.wal.total_disk_bytes;

        // Enforce tight cap that rejects the next write BEFORE corrupting active segment.
        opened.wal.max_disk_bytes = disk_before + 8;
        const big = try a.alloc(u8, 1024);
        defer a.free(big);
        @memset(big, 'Z');
        const p2 = try t.Buffer.copy(a, big);
        defer p2.release();
        const rec2 = [_]t.Persist{.{
            .group = 1,
            .id = 2,
            .hard = .{ .term = 1, .vote = 1, .commit = 2 },
            .entries = &.{.{ .index = 2, .term = 1, .kind = .command, .payload = p2 }},
        }};
        try std.testing.expectError(error.JournalSpaceExhausted, opened.wal.commitBatch(&rec2));
        try std.testing.expect(opened.wal.active_file != null);
        try std.testing.expectEqual(off_before, opened.wal.active_offset);
        try std.testing.expectEqual(disk_before, opened.wal.total_disk_bytes);

        // Once space cap expands, subsequent commit succeeds cleanly!
        opened.wal.max_disk_bytes = 0;
        try opened.wal.commitBatch(&rec2);
        try std.testing.expect(opened.wal.active_offset > off_before);
    }

    // 2. `[C2]` Regression: `RaftHost.refreshGroupHardState` and `reclaimWalSegments`
    //    MUST skip any group with unpersisted `pending_persists` so `hard.commit`
    //    is NEVER persisted ahead of `durable_log_last` (prevents `InvalidRecovery` on restart).
    {
        var tmp_rh = std.testing.tmpDir(.{});
        defer tmp_rh.cleanup();
        const gid = raft_host.shardGroup(77);
        const voters = [_]t.NodeId{1};
        const gcfg = raft_host.GroupConfig{
            .timing = .{ .election_min = 4, .election_max = 8, .heartbeat = 1 },
            .limits = .{ .metadata_bytes = 64 * 1024, .cached_bytes = 64 * 1024, .peer_inflight_bytes = 64 * 1024, .message_bytes = 64 * 1024, .pending_reads = 16 },
        };
        {
            var opened = try raft_host.RaftHost.open(a, io, tmp_rh.dir, 1, 4096);
            defer opened.recovery.deinit();
            var rh = opened.host;
            defer rh.deinit();
            try rh.addGroup(gid, gcfg, .{ .incoming = &voters }, null);
            try rh.campaign(gid);
            _ = try rh.flushGroupCommit();

            // Propose entry 2 WITHOUT calling `flushGroupCommit()`: single-voter leader
            // advances `rep.core.hard.commit` in RAM while entry 2 stays in `pending_persists`.
            const p2 = try t.Buffer.copy(a, "unpersisted-payload");
            defer p2.release();
            try rh.propose(gid, p2);
            try std.testing.expect(rh.hasPendingPersistFor(gid));

            // Calling `refreshGroupHardState` and `reclaimWalSegments` MUST NOT write
            // `rep.core.hard` bypassing `pending_persists`!
            try rh.refreshGroupHardState(gid);
            _ = try rh.reclaimWalSegments(true);
        }
        // Reopen WAL + mount group from disk: MUST succeed cleanly without `InvalidRecovery`!
        var reopened = try raft_host.RaftHost.open(a, io, tmp_rh.dir, 1, 4096);
        defer reopened.recovery.deinit();
        var rh2 = reopened.host;
        defer rh2.deinit();
        const rec_g = reopened.recovery.groups.get(gid) orelse return error.MissingRecoveredGroup;
        try rh2.addGroup(gid, gcfg, .{ .incoming = &voters }, &rec_g);
    }

    // 3. Both shipped example configs MUST pass strict `serve` parsing & `--admission-plan`!
    for ([_][]const u8{ "examples/product/node.json", "examples/quickstart/node.json" }) |cfg_path| {
        var out: std.Io.Writer.Allocating = .init(a);
        defer out.deinit();
        const args = [_][]const u8{ cfg_path, "--admission-plan" };
        try serve.run(a, io, &args, &.{}, &out.writer, .stdout());
        const json_out = out.written();
        try std.testing.expect(std.mem.indexOf(u8, json_out, "\"architecture\":\"unified_multiraft_hlc\"") != null);
        try std.testing.expect(std.mem.indexOf(u8, json_out, "\"resources\":") != null);
        if (std.mem.eql(u8, cfg_path, "examples/product/node.json")) {
            try std.testing.expect(std.mem.indexOf(u8, json_out, "\"host\":{\"limits\":") != null);
        }
    }
}
