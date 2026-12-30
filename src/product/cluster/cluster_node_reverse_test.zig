//! ClusterNode live E2E tests: cross-shard reverse edges, checkpoint fencing, SIP RPC, and backpressure.
const std = @import("std");
const A = std.mem.Allocator;
const envs = @import("../../runtime/environment.zig");
const t = @import("../consensus/types.zig");
const raft_host = @import("../host/raft_host.zig");
const meta_state = @import("meta_state.zig");
const shard_state = @import("../shard/shard_state.zig");
const shard_codec = @import("shard_codec.zig");
const shard_split = @import("shard_split.zig");
const cluster_control = @import("cluster_control.zig");
const cluster_rebalance = @import("cluster_rebalance.zig");
const reverse_coordinator = @import("reverse_coordinator.zig");
const schema_def = @import("schema_def.zig");
const model_schema = @import("wimble_kernel").model.schema;
const source_schema = @import("../source/schema.zig");
const ids = @import("../source/identity.zig");
const wire = @import("../../protocol/client/root.zig");
const ingress_mod = @import("../gateway/ingress.zig");
const gw_config = @import("../gateway/configuration.zig");
const cluster_node = @import("cluster_node.zig");
const ClusterNode = cluster_node.ClusterNode;
const ShardSpec = cluster_node.ShardSpec;
const meta_ckpt_file = cluster_node.meta_ckpt_file;
const loadMetaCheckpointIfPresentWithCipher = cluster_node.loadMetaCheckpointIfPresentWithCipher;

const test_support = @import("cluster_test_support.zig");
const testTokenHash = test_support.testTokenHash;

test "ClusterNode: Q2 checkpoint fence prevents WAL truncation before cross-shard reverse delivery across target outage & full crash-restart" {
    const sdk = @import("../../client.zig");
    const rels = @import("../../protocol/search/relations.zig");
    const a = std.testing.allocator;
    const io = std.testing.io;

    const root_env = try envs.Environment.create(a, io, null);
    defer root_env.destroy() catch unreachable;

    var dirs: [2]std.testing.TmpDir = .{ std.testing.tmpDir(.{}), std.testing.tmpDir(.{}) };
    defer for (&dirs) |*d| d.cleanup();

    var art_schema = model_schema.Schema.init(a);
    defer art_schema.deinit();
    _ = try art_schema.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true });

    var cat_schema = model_schema.Schema.init(a);
    defer cat_schema.deinit();
    _ = try cat_schema.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true });

    const art_refs = [_]source_schema.Reference{.{ .name = "in_category", .target_kind = "cat" }};

    const domain: [16]u8 = @splat(0xE9);
    var admin_digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash("admin-secret", &admin_digest, .{});
    const creds = [_]gw_config.Credential{.{ .management = true, .client = "admin", .token_sha256 = admin_digest }};
    const meta_voters = [_]t.NodeId{1};
    const v1_only = [_]t.NodeId{1};
    const v2_only = [_]t.NodeId{2};
    const shard_specs = [_]ShardSpec{
        .{ .shard_id = 101, .kind = "art", .range_first = 0, .range_last = std.math.maxInt(u64), .voters = &v1_only, .schema = &art_schema, .references = &art_refs },
        .{ .shard_id = 201, .kind = "cat", .range_first = 0, .range_last = std.math.maxInt(u64), .voters = &v2_only, .schema = &cat_schema },
    };
    const loopback0 = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
    const ingress_plan = ingress_mod.Plan{
        .listen = loopback0,
        .certificate = "testdata/client-tls/localhost.pem",
        .private_key = "testdata/client-tls/localhost-key.pem",
        .connections = 16,
        .call_budget = 16,
        .frame_bytes = 64 * 1024,
        .input_bytes = 1024 * 1024,
        .response_bytes = 1024 * 1024,
        .handshake_ns = 5 * std.time.ns_per_s,
        .drain_ns = 5 * std.time.ns_per_s,
        .certificate_bytes = 64 * 1024,
    };

    const Exchange = struct {
        fn call(io_: std.Io, c: *sdk.Client, req: *?*sdk.Request) !*sdk.Result {
            const Ctx = struct {
                io: std.Io,
                res: ?*sdk.Result = null,
                err: ?anyerror = null,
                done: std.Io.Event = .unset,
                fn completed(p: *anyopaque, v: sdk.Completion) void {
                    const s: *@This() = @ptrCast(@alignCast(p));
                    switch (v) {
                        .result => |r| s.res = r,
                        .transport => s.err = error.TransportFailed,
                    }
                }
                fn closed(p: *anyopaque, _: sdk.Ticket) void {
                    const s: *@This() = @ptrCast(@alignCast(p));
                    s.done.set(s.io);
                }
            };
            var ctx = Ctx{ .io = io_ };
            _ = try c.submit(req, .{ .response_bytes = 512 * 1024, .deadline_ns = 15 * std.time.ns_per_s }, .{
                .context = &ctx,
                .completed = Ctx.completed,
                .closed = Ctx.closed,
            });
            ctx.done.waitUncancelable(io_);
            if (ctx.err) |e| return e;
            return ctx.res.?;
        }
    };

    const mkClient = struct {
        fn build(alloc: A, io_: std.Io, port: u16, dom: [16]u8, ip: ingress_mod.Plan) !*sdk.Client {
            const c = try sdk.Client.create(alloc, io_, .{
                .endpoint = .{ .host = "127.0.0.1", .port = port, .server_name = "localhost" },
                .trust = .{ .file = "testdata/client-tls/localhost.pem" },
                .credential = "admin-secret",
                .expected_domain = dom,
                .expected_client = "admin",
                .heap_bytes = 8 << 20,
                .active_calls = 4,
                .frame_bytes = ip.frame_bytes,
                .worker_count = 1,
                .stack_bytes = try sdk.Client.stackBytes(1),
                .handshake_ns = 5 * std.time.ns_per_s,
                .drain_ns = 5 * std.time.ns_per_s,
                .certificate_bytes = ip.certificate_bytes,
            });
            errdefer {
                c.close();
                c.join() catch {};
                c.destroy() catch {};
            }
            try c.awaitReady();
            return c;
        }
    }.build;

    const mkNode = struct {
        fn build(re: *envs.Environment, dir: std.Io.Dir, nid: t.NodeId, dom: [16]u8, lo: std.Io.net.IpAddress, mv: []const t.NodeId, specs: []const ShardSpec, cr: []const gw_config.Credential, ip: ingress_mod.Plan) !*ClusterNode {
            return ClusterNode.create(re, dir, .{
                .domain = dom,
                .node_id = nid,
                .peer_listen = lo,
                .meta_voters = mv,
                .shards = specs,
                .credentials = cr,
                .ingress = ip,
                .cpu_workers = 2,
                .data_heap_bytes = 64 * 1024 * 1024,
                .control_heap_bytes = 64 * 1024 * 1024,
                .native_heap_bytes = 64 * 1024 * 1024,
                .wal_segment_bytes = 64 * 1024,
                .body_part_bytes = 64 * 1024,
                .checkpoint_wal_bytes = 512 * 1024,
                .tick_ms = 10,
            });
        }
    }.build;

    // Phase 1: Boot Node 1 (`art` Shard 101) and Node 2 (`cat` Shard 201), seed `cat-1`.
    var n1: ?*ClusterNode = try mkNode(root_env, dirs[0].dir, 1, domain, loopback0, &meta_voters, &shard_specs, &creds, ingress_plan);
    errdefer if (n1) |n| n.destroy();
    var n2: ?*ClusterNode = try mkNode(root_env, dirs[1].dir, 2, domain, loopback0, &meta_voters, &shard_specs, &creds, ingress_plan);
    errdefer if (n2) |n| n.destroy();

    try n1.?.addPeer(2, n2.?.peerAddress());
    try n2.?.addPeer(1, n1.?.peerAddress());
    try n1.?.awaitReady(5 * std.time.ns_per_s);
    try n2.?.awaitReady(5 * std.time.ns_per_s);

    {
        const c2 = try mkClient(a, io, n2.?.clientAddress().getPort(), domain, ingress_plan);
        defer {
            c2.close();
            c2.join() catch {};
            c2.destroy() catch {};
        }
        var j = try sdk.protocol.json.Document.parse(a, "{\"fields\":{\"title\":\"science\"}}", .{ .nodes = 32, .depth = 8 });
        defer j.deinit();
        var req: ?*sdk.Request = try sdk.Request.mutation(c2.environment(), .{ .domain = domain, .operation = .put, .key = .{ .kind = "cat", .key = "cat-1" } }, "cat-rid-1", &j.value, 64 * 1024, .{ .nodes = 32, .depth = 8 });
        defer if (req) |r| r.release();
        const res = try Exchange.call(io, c2, &req);
        defer res.release();
        try std.testing.expect(res.value() == .mutation);
    }

    // Phase 2: Take Node 2 (`cat` Shard 201) offline before mutating `art-1 -> cat-1`.
    n2.?.destroy();
    n2 = null;

    {
        const c1 = try mkClient(a, io, n1.?.clientAddress().getPort(), domain, ingress_plan);
        defer {
            c1.close();
            c1.join() catch {};
            c1.destroy() catch {};
        }
        var j = try sdk.protocol.json.Document.parse(a, "{\"fields\":{\"title\":\"quantum\"},\"references\":{\"in_category\":[{\"kind\":\"cat\",\"key\":\"cat-1\"}]}}", .{ .nodes = 64, .depth = 8 });
        defer j.deinit();
        var req: ?*sdk.Request = try sdk.Request.mutation(c1.environment(), .{ .domain = domain, .operation = .put, .key = .{ .kind = "art", .key = "art-1" } }, "art-rid-1", &j.value, 64 * 1024, .{ .nodes = 32, .depth = 8 });
        defer if (req) |r| r.release();
        const res = try Exchange.call(io, c1, &req);
        defer res.release();
        try std.testing.expect(res.value() == .mutation);
    }

    // Phase 3: Attempt `checkpointAllLocalShards()` while target Node 2 is still offline.
    const ckpt_before = n1.?.checkpoints_written_count.load(.monotonic);
    const applied_101 = blk: {
        n1.?.raft_lock.lockUncancelable(io);
        const w101 = n1.?.local_shards.get(101).?;
        n1.?.raft_lock.unlock(io);
        break :blk w101.currentAppliedIndex();
    };
    try std.testing.expect(!reverse_coordinator.isCheckpointSafe(n1.?, 101, applied_101));
    try n1.?.checkpointAllLocalShards();
    try std.testing.expectEqual(ckpt_before, n1.?.checkpoints_written_count.load(.monotonic));

    // Phase 4: Crash/stop Node 1 while Shard 101's reverse edge is still undelivered, then restart both nodes.
    n1.?.destroy();
    n1 = null;

    n2 = try mkNode(root_env, dirs[1].dir, 2, domain, loopback0, &meta_voters, &shard_specs, &creds, ingress_plan);
    n1 = try mkNode(root_env, dirs[0].dir, 1, domain, loopback0, &meta_voters, &shard_specs, &creds, ingress_plan);
    try n1.?.addPeer(2, n2.?.peerAddress());
    try n2.?.addPeer(1, n1.?.peerAddress());
    try n1.?.awaitReady(5 * std.time.ns_per_s);
    try n2.?.awaitReady(5 * std.time.ns_per_s);

    const deadline = std.Io.Clock.awake.now(io).nanoseconds + @as(i96, 10 * std.time.ns_per_s);
    while (!reverse_coordinator.isCheckpointSafe(n1.?, 101, applied_101)) {
        if (std.Io.Clock.awake.now(io).nanoseconds >= deadline) return error.DeadlineExceeded;
        io.sleep(.fromMilliseconds(20), .awake) catch {};
    }

    // Verify cross-shard `EXISTS` join now sees `art-1` on Node 2's CSR.
    {
        const c1 = try mkClient(a, io, n1.?.clientAddress().getPort(), domain, ingress_plan);
        defer {
            c1.close();
            c1.join() catch {};
            c1.destroy() catch {};
        }
        const art_kinds = [_][]const u8{"art"};
        const rel_plan = rels.Plan{
            .stages = &.{.{ .field = "in_category", .direction = .outgoing, .target_kind = "cat" }},
            .conditions = &.{.{ .exists = .{ .stage = 0 } }},
            .root = 0,
        };
        var q: ?*sdk.Request = try sdk.Request.search(c1.environment(), .{
            .kinds = &art_kinds,
            .query = .match_all,
            .relations = rel_plan,
            .mode = .fresh,
            .limit = 10,
        }, 256 * 1024);
        defer if (q) |r| r.release();
        const r = try Exchange.call(io, c1, &q);
        defer r.release();
        try std.testing.expect(r.value() == .search);
        try std.testing.expectEqual(@as(u64, 1), r.value().search.count);
        try std.testing.expectEqualStrings("art-1", r.value().search.hits[0].key);
    }

    const ckpt_after_before = n1.?.checkpoints_written_count.load(.monotonic);
    try n1.?.checkpointAllLocalShards();
    try std.testing.expect(n1.?.checkpoints_written_count.load(.monotonic) > ckpt_after_before);

    n1.?.destroy();
    n1 = null;
    n2.?.destroy();
    n2 = null;
}

test "ClusterNode: Q2 RF=3 source leader crash before cross-shard reverse delivery recovers via follower takeover" {
    const sdk = @import("../../client.zig");
    const rels = @import("../../protocol/search/relations.zig");
    const a = std.testing.allocator;
    const io = std.testing.io;

    const root_env = try envs.Environment.create(a, io, null);
    defer root_env.destroy() catch unreachable;

    var dirs: [4]std.testing.TmpDir = .{ std.testing.tmpDir(.{}), std.testing.tmpDir(.{}), std.testing.tmpDir(.{}), std.testing.tmpDir(.{}) };
    defer for (&dirs) |*d| d.cleanup();

    var art_schema = model_schema.Schema.init(a);
    defer art_schema.deinit();
    _ = try art_schema.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true });

    var cat_schema = model_schema.Schema.init(a);
    defer cat_schema.deinit();
    _ = try cat_schema.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true });

    const art_refs = [_]source_schema.Reference{.{ .name = "in_category", .target_kind = "cat" }};

    const domain: [16]u8 = @splat(0xEA);
    var admin_digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash("admin-secret", &admin_digest, .{});
    const creds = [_]gw_config.Credential{.{ .management = true, .client = "admin", .token_sha256 = admin_digest }};
    const rf3_voters = [_]t.NodeId{ 1, 2, 3 };
    const v4_only = [_]t.NodeId{4};
    const shard_specs = [_]ShardSpec{
        .{ .shard_id = 101, .kind = "art", .range_first = 0, .range_last = std.math.maxInt(u64), .voters = &rf3_voters, .schema = &art_schema, .references = &art_refs },
        .{ .shard_id = 201, .kind = "cat", .range_first = 0, .range_last = std.math.maxInt(u64), .voters = &v4_only, .schema = &cat_schema },
    };
    const loopback0 = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
    const ingress_plan = ingress_mod.Plan{
        .listen = loopback0,
        .certificate = "testdata/client-tls/localhost.pem",
        .private_key = "testdata/client-tls/localhost-key.pem",
        .connections = 16,
        .call_budget = 16,
        .frame_bytes = 64 * 1024,
        .input_bytes = 1024 * 1024,
        .response_bytes = 1024 * 1024,
        .handshake_ns = 5 * std.time.ns_per_s,
        .drain_ns = 5 * std.time.ns_per_s,
        .certificate_bytes = 64 * 1024,
    };

    const Exchange = struct {
        fn call(io_: std.Io, c: *sdk.Client, req: *?*sdk.Request) !*sdk.Result {
            const Ctx = struct {
                io: std.Io,
                res: ?*sdk.Result = null,
                err: ?anyerror = null,
                done: std.Io.Event = .unset,
                fn completed(p: *anyopaque, v: sdk.Completion) void {
                    const s: *@This() = @ptrCast(@alignCast(p));
                    switch (v) {
                        .result => |r| s.res = r,
                        .transport => s.err = error.TransportFailed,
                    }
                }
                fn closed(p: *anyopaque, _: sdk.Ticket) void {
                    const s: *@This() = @ptrCast(@alignCast(p));
                    s.done.set(s.io);
                }
            };
            var ctx = Ctx{ .io = io_ };
            _ = try c.submit(req, .{ .response_bytes = 512 * 1024, .deadline_ns = 15 * std.time.ns_per_s }, .{
                .context = &ctx,
                .completed = Ctx.completed,
                .closed = Ctx.closed,
            });
            ctx.done.waitUncancelable(io_);
            if (ctx.err) |e| return e;
            return ctx.res.?;
        }
    };

    const mkClient = struct {
        fn build(alloc: A, io_: std.Io, port: u16, dom: [16]u8, ip: ingress_mod.Plan) !*sdk.Client {
            const c = try sdk.Client.create(alloc, io_, .{
                .endpoint = .{ .host = "127.0.0.1", .port = port, .server_name = "localhost" },
                .trust = .{ .file = "testdata/client-tls/localhost.pem" },
                .credential = "admin-secret",
                .expected_domain = dom,
                .expected_client = "admin",
                .heap_bytes = 8 << 20,
                .active_calls = 4,
                .frame_bytes = ip.frame_bytes,
                .worker_count = 1,
                .stack_bytes = try sdk.Client.stackBytes(1),
                .handshake_ns = 5 * std.time.ns_per_s,
                .drain_ns = 5 * std.time.ns_per_s,
                .certificate_bytes = ip.certificate_bytes,
            });
            errdefer {
                c.close();
                c.join() catch {};
                c.destroy() catch {};
            }
            try c.awaitReady();
            return c;
        }
    }.build;

    const mkNode = struct {
        fn build(re: *envs.Environment, dir: std.Io.Dir, nid: t.NodeId, dom: [16]u8, lo: std.Io.net.IpAddress, mv: []const t.NodeId, specs: []const ShardSpec, cr: []const gw_config.Credential, ip: ingress_mod.Plan) !*ClusterNode {
            return ClusterNode.create(re, dir, .{
                .domain = dom,
                .node_id = nid,
                .peer_listen = lo,
                .meta_voters = mv,
                .shards = specs,
                .credentials = cr,
                .ingress = ip,
                .cpu_workers = 2,
                .data_heap_bytes = 64 * 1024 * 1024,
                .control_heap_bytes = 64 * 1024 * 1024,
                .native_heap_bytes = 64 * 1024 * 1024,
                .wal_segment_bytes = 64 * 1024,
                .body_part_bytes = 64 * 1024,
                .checkpoint_wal_bytes = 512 * 1024,
                .tick_ms = 10,
            });
        }
    }.build;

    var nodes: [4]?*ClusterNode = .{ null, null, null, null };
    defer for (nodes) |maybe| if (maybe) |n| n.destroy();
    for (0..4) |i| {
        nodes[i] = try mkNode(root_env, dirs[i].dir, i + 1, domain, loopback0, &rf3_voters, &shard_specs, &creds, ingress_plan);
    }
    for (0..4) |i| {
        for (0..4) |j| {
            if (i == j) continue;
            try nodes[i].?.addPeer(j + 1, nodes[j].?.peerAddress());
        }
    }
    for (0..4) |i| try nodes[i].?.awaitReady(10 * std.time.ns_per_s);

    // 1. Seed target `cat-1` on Node 4.
    {
        const c4 = try mkClient(a, io, nodes[3].?.clientAddress().getPort(), domain, ingress_plan);
        defer {
            c4.close();
            c4.join() catch {};
            c4.destroy() catch {};
        }
        var j = try sdk.protocol.json.Document.parse(a, "{\"fields\":{\"title\":\"physics\"}}", .{ .nodes = 32, .depth = 8 });
        defer j.deinit();
        var req: ?*sdk.Request = try sdk.Request.mutation(c4.environment(), .{ .domain = domain, .operation = .put, .key = .{ .kind = "cat", .key = "cat-1" } }, "rf3-cat-1", &j.value, 64 * 1024, .{ .nodes = 32, .depth = 8 });
        defer if (req) |r| r.release();
        const res = try Exchange.call(io, c4, &req);
        defer res.release();
        try std.testing.expect(res.value() == .mutation);
    }

    // 2. Take target Node 4 offline so Shard 101's leader cannot deliver `BRSHDREV`.
    nodes[3].?.destroy();
    nodes[3] = null;

    // 3. Find current RF=3 leader of Shard 101 and commit `art-rf3 -> cat-1`.
    var leader_idx: ?usize = null;
    {
        const dl = std.Io.Clock.awake.now(io).nanoseconds + @as(i96, 5 * std.time.ns_per_s);
        while (leader_idx == null) {
            for (0..3) |i| {
                nodes[i].?.raft_lock.lockUncancelable(io);
                const is_l = nodes[i].?.raft_host.isLeader(raft_host.shardGroup(101));
                nodes[i].?.raft_lock.unlock(io);
                if (is_l) {
                    leader_idx = i;
                    break;
                }
            }
            if (leader_idx == null) {
                if (std.Io.Clock.awake.now(io).nanoseconds >= dl) return error.DeadlineExceeded;
                io.sleep(.fromMilliseconds(15), .awake) catch {};
            }
        }
    }
    const old_leader = leader_idx.?;

    {
        const cl = try mkClient(a, io, nodes[old_leader].?.clientAddress().getPort(), domain, ingress_plan);
        defer {
            cl.close();
            cl.join() catch {};
            cl.destroy() catch {};
        }
        var j = try sdk.protocol.json.Document.parse(a, "{\"fields\":{\"title\":\"relativity\"},\"references\":{\"in_category\":[{\"kind\":\"cat\",\"key\":\"cat-1\"}]}}", .{ .nodes = 64, .depth = 8 });
        defer j.deinit();
        var req: ?*sdk.Request = try sdk.Request.mutation(cl.environment(), .{ .domain = domain, .operation = .put, .key = .{ .kind = "art", .key = "art-rf3" } }, "rf3-art-1", &j.value, 64 * 1024, .{ .nodes = 64, .depth = 8 });
        defer if (req) |r| r.release();
        const res = try Exchange.call(io, cl, &req);
        defer res.release();
        try std.testing.expect(res.value() == .mutation);
    }

    const follower_a = (old_leader + 1) % 3;
    const follower_b = (old_leader + 2) % 3;
    const leader_applied = blk: {
        nodes[old_leader].?.raft_lock.lockUncancelable(io);
        const w = nodes[old_leader].?.local_shards.get(101).?;
        nodes[old_leader].?.raft_lock.unlock(io);
        break :blk w.currentAppliedIndex();
    };
    {
        const dl = std.Io.Clock.awake.now(io).nanoseconds + @as(i96, 5 * std.time.ns_per_s);
        while (true) {
            var both_ready = true;
            for ([_]usize{ follower_a, follower_b }) |fi| {
                nodes[fi].?.raft_lock.lockUncancelable(io);
                const w = nodes[fi].?.local_shards.get(101).?;
                nodes[fi].?.raft_lock.unlock(io);
                if (w.currentAppliedIndex() < leader_applied or !w.hasFollowerRevDeltas()) both_ready = false;
            }
            if (both_ready) break;
            if (std.Io.Clock.awake.now(io).nanoseconds >= dl) return error.DeadlineExceeded;
            io.sleep(.fromMilliseconds(15), .awake) catch {};
        }
    }
    // Follower checkpoint is fenced (cannot compact past unacked `leader_applied`).
    {
        const ckpt_before = nodes[follower_a].?.checkpoints_written_count.load(.monotonic);
        try nodes[follower_a].?.checkpointAllLocalShards();
        try std.testing.expectEqual(ckpt_before, nodes[follower_a].?.checkpoints_written_count.load(.monotonic));
    }

    // 4. Permanently kill Shard 101's old leader while target Node 4 is still offline.
    nodes[old_leader].?.destroy();
    nodes[old_leader] = null;

    // 5. Resurrect target Node 4 (`cat` Shard 201) and wire surviving peers.
    nodes[3] = try mkNode(root_env, dirs[3].dir, 4, domain, loopback0, &rf3_voters, &shard_specs, &creds, ingress_plan);
    for ([_]usize{ follower_a, follower_b }) |fi| {
        try nodes[fi].?.addPeer(4, nodes[3].?.peerAddress());
        try nodes[3].?.addPeer(fi + 1, nodes[fi].?.peerAddress());
    }
    try nodes[3].?.awaitReady(5 * std.time.ns_per_s);

    // 6. Wait for surviving quorum to elect a new leader for Shard 101, take over `follower_rev_log`, and deliver to Node 4.
    var survivor_client_node: usize = follower_a;
    {
        const dl = std.Io.Clock.awake.now(io).nanoseconds + @as(i96, 15 * std.time.ns_per_s);
        while (true) {
            var new_leader: ?usize = null;
            for ([_]usize{ follower_a, follower_b }) |fi| {
                nodes[fi].?.raft_lock.lockUncancelable(io);
                const is_l = nodes[fi].?.raft_host.isLeader(raft_host.shardGroup(101));
                nodes[fi].?.raft_lock.unlock(io);
                if (is_l) {
                    new_leader = fi;
                    break;
                }
            }
            if (new_leader) |nl| {
                survivor_client_node = nl;
                if (reverse_coordinator.isCheckpointSafe(nodes[nl].?, 101, leader_applied)) {
                    nodes[3].?.raft_lock.lockUncancelable(io);
                    const w201 = nodes[3].?.local_shards.get(201).?;
                    nodes[3].?.raft_lock.unlock(io);
                    if (!w201.hasFollowerRevDeltas() and w201.currentAppliedIndex() >= 2) break;
                }
            }
            if (std.Io.Clock.awake.now(io).nanoseconds >= dl) return error.DeadlineExceeded;
            io.sleep(.fromMilliseconds(25), .awake) catch {};
        }
    }

    // 7. Cross-shard `EXISTS` join on surviving cluster returns `art-rf3`.
    {
        const cs = try mkClient(a, io, nodes[survivor_client_node].?.clientAddress().getPort(), domain, ingress_plan);
        defer {
            cs.close();
            cs.join() catch {};
            cs.destroy() catch {};
        }
        const art_kinds = [_][]const u8{"art"};
        const rel_plan = rels.Plan{
            .stages = &.{.{ .field = "in_category", .direction = .outgoing, .target_kind = "cat" }},
            .conditions = &.{.{ .exists = .{ .stage = 0 } }},
            .root = 0,
        };
        var q: ?*sdk.Request = try sdk.Request.search(cs.environment(), .{
            .kinds = &art_kinds,
            .query = .match_all,
            .relations = rel_plan,
            .mode = .fresh,
            .limit = 10,
        }, 256 * 1024);
        defer if (q) |r| r.release();
        const r = try Exchange.call(io, cs, &q);
        defer r.release();
        try std.testing.expect(r.value() == .search);
        try std.testing.expectEqual(@as(u64, 1), r.value().search.count);
        try std.testing.expectEqualStrings("art-rf3", r.value().search.hits[0].key);
    }
}

test "ZS-313 3-node cross-shard multi-hop StableKeyId + SIP RPC (op=3, op=13) and unified pool headroom" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    const sdk = @import("../../client.zig");
    const budget_mod = @import("../../runtime/budget.zig");
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const root_env = try envs.Environment.create(a, io, null);
    defer root_env.destroy() catch unreachable;

    var sm = model_schema.Schema.init(a);
    defer sm.deinit();
    _ = try sm.addField(.{ .name = "title", .type = .text });
    _ = try sm.addField(.{ .name = "tag", .type = .string });

    const domain: [16]u8 = @splat(0x33);
    const creds = [_]gw_config.Credential{.{ .client = "c313", .token_sha256 = testTokenHash(), .kinds = &.{ "A", "B", "C" } }};
    const meta_voters = [_]t.NodeId{ 1, 2, 3 };
    const v1 = [_]t.NodeId{1};
    const v2 = [_]t.NodeId{2};
    const v3 = [_]t.NodeId{3};
    const refs_c = [_]source_schema.Reference{.{ .name = "to_b", .target_kind = "B" }};
    const refs_b = [_]source_schema.Reference{.{ .name = "to_a", .target_kind = "A" }};
    // Place C on node 1, B on node 2, A on node 3 -> EVERY hop crosses real PeerRpc!
    const shard_specs = [_]ShardSpec{
        .{ .shard_id = 301, .kind = "C", .range_first = 0, .range_last = std.math.maxInt(u64), .voters = &v1, .schema = &sm, .references = &refs_c },
        .{ .shard_id = 302, .kind = "B", .range_first = 0, .range_last = std.math.maxInt(u64), .voters = &v2, .schema = &sm, .references = &refs_b },
        .{ .shard_id = 303, .kind = "A", .range_first = 0, .range_last = std.math.maxInt(u64), .voters = &v3, .schema = &sm },
    };
    const loopback0 = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
    const ingress_plan = ingress_mod.Plan{
        .listen = loopback0,
        .certificate = "testdata/client-tls/localhost.pem",
        .private_key = "testdata/client-tls/localhost-key.pem",
        .connections = 8,
        .call_budget = 8,
        .frame_bytes = 64 * 1024,
        .input_bytes = 256 * 1024,
        .response_bytes = 256 * 1024,
        .handshake_ns = 5 * std.time.ns_per_s,
        .drain_ns = 2 * std.time.ns_per_s,
        .certificate_bytes = 64 * 1024,
    };

    var dirs: [3]std.Io.Dir = undefined;
    var nodes: [3]*ClusterNode = undefined;
    var dirs_open: usize = 0;
    var nodes_open: usize = 0;
    defer {
        var i = nodes_open;
        while (i > 0) {
            i -= 1;
            nodes[i].destroy();
        }
        var d = dirs_open;
        while (d > 0) {
            d -= 1;
            dirs[d].close(io);
        }
    }
    const dir_names = [_][]const u8{ "n1", "n2", "n3" };
    for (0..3) |i| {
        dirs[i] = try tmp.dir.createDirPathOpen(io, dir_names[i], .{});
        dirs_open += 1;
        nodes[i] = try ClusterNode.create(root_env, dirs[i], .{
            .domain = domain,
            .node_id = @intCast(i + 1),
            .peer_listen = loopback0,
            .meta_voters = &meta_voters,
            .shards = &shard_specs,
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
        nodes_open += 1;
    }
    for (0..3) |i| {
        for (0..3) |j| {
            if (i != j) try nodes[i].addPeer(@intCast(j + 1), nodes[j].peerAddress());
        }
    }
    for (nodes) |n| try n.awaitReady(15 * std.time.ns_per_s);

    // 1. Verify unified soft-floor pool + ThreadCache + disjoint class accounting on node 1.
    try std.testing.expect(budget_mod.Budget.sharesPool(nodes[0].data_env, nodes[0].control_env));
    try std.testing.expect(budget_mod.Budget.sharesPool(nodes[0].data_env, nodes[0].native_env));
    try std.testing.expect(budget_mod.Budget.isCacheable(nodes[0].native_env));
    const m0 = nodes[0].metrics();
    const pool_u = try budget_mod.Budget.usage(nodes[0].data_env);
    try std.testing.expectEqual(@as(usize, 96 * 1024 * 1024), pool_u.limit);
    try std.testing.expectEqual(@as(usize, 32 * 1024 * 1024), m0.data_heap_limit);

    // Connect SDK client to node 1 (owns C only; B and A are strictly remote!).
    const client = try sdk.Client.create(a, io, .{
        .endpoint = .{ .host = "127.0.0.1", .port = nodes[0].clientAddress().getPort(), .server_name = "localhost" },
        .trust = .{ .file = "testdata/client-tls/localhost.pem" },
        .credential = "test-secret",
        .expected_domain = domain,
        .expected_client = "c313",
        .heap_bytes = 8 << 20,
        .active_calls = 4,
        .connections = 2,
        .frame_bytes = 64 * 1024,
        .worker_count = 1,
        .stack_bytes = try sdk.Client.stackBytes(1),
        .handshake_ns = 5 * std.time.ns_per_s,
        .drain_ns = 5 * std.time.ns_per_s,
        .certificate_bytes = 64 << 10,
        .default_input_limit = 64 * 1024,
        .default_response_bytes = 128 * 1024,
        .default_deadline_ns = 5 * std.time.ns_per_s,
    });
    defer {
        client.close();
        client.join() catch {};
        client.destroy() catch {};
    }
    try client.awaitReady();

    // Insert C -> B -> A chain with one dangling target (a_late) and root selective tag.
    const puts = [_]struct { kind: []const u8, key: []const u8, req: []const u8, json: []const u8 }{
        .{ .kind = "A", .key = "a1", .req = "r-a1", .json = "{\"fields\":{\"title\":\"root a1\",\"tag\":\"ok\"}}" },
        .{ .kind = "B", .key = "b1", .req = "r-b1", .json = "{\"fields\":{\"title\":\"mid b1\",\"tag\":\"t1\"},\"references\":{\"to_a\":[{\"kind\":\"A\",\"key\":\"a1\"}]}}" },
        .{ .kind = "B", .key = "b2", .req = "r-b2", .json = "{\"fields\":{\"title\":\"mid b2\",\"tag\":\"t2\"},\"references\":{\"to_a\":[{\"kind\":\"A\",\"key\":\"a_late\"}]}}" },
        .{ .kind = "C", .key = "c1", .req = "r-c1", .json = "{\"fields\":{\"title\":\"leaf one\",\"tag\":\"keep\"},\"references\":{\"to_b\":[{\"kind\":\"B\",\"key\":\"b1\"},{\"kind\":\"B\",\"key\":\"b2\"}]}}" },
        .{ .kind = "C", .key = "c2", .req = "r-c2", .json = "{\"fields\":{\"title\":\"leaf two\",\"tag\":\"drop\"},\"references\":{\"to_b\":[{\"kind\":\"B\",\"key\":\"b1\"}]}}" },
        .{ .kind = "C", .key = "c3", .req = "r-c3", .json = "{\"fields\":{\"title\":\"leaf three\",\"tag\":\"keep\"},\"references\":{\"to_b\":[{\"kind\":\"B\",\"key\":\"b2\"}]}}" },
    };
    for (puts) |p| {
        const res = try client.mutateJsonSync(.{ .domain = domain, .operation = .put, .key = .{ .kind = p.kind, .key = p.key } }, p.req, p.json, null);
        defer res.release();
        try std.testing.expect(res.value() == .mutation and res.value().mutation == .applied);
    }

    // 2. 2-hop cross-node query (`C --to_b--> B --to_a--> A`) with root filter `tag = "keep"`:
    //    Only `a1` is live -> `b1` matches -> among `c1, c2`, root SIP prunes to `c1`!
    const two_hop_req = wire.types.Search{
        .kinds = &.{"C"},
        .query = .{ .term = .{ .field = "tag", .value = "keep" } },
        .relations = .{
            .stages = &.{
                .{ .field = "to_b", .direction = .outgoing, .target_kind = "B" },
                .{ .input = 0, .field = "to_a", .direction = .outgoing, .target_kind = "A" },
            },
            .conditions = &.{
                .{ .exists = .{ .stage = 1 } },
                .{ .exists = .{ .stage = 0, .where = 0 } },
            },
            .root = 1,
        },
        .mode = .fresh,
        .limit = 10,
    };
    {
        const s1 = try client.searchSync(two_hop_req, null);
        defer s1.release();
        try std.testing.expect(s1.value() == .search);
        try std.testing.expectEqual(@as(u64, 1), s1.value().search.count);
        try std.testing.expectEqualStrings("c1", s1.value().search.hits[0].key);
    }

    // 3. Create previously dangling `a_late` -> `b2` reconnects -> `c1` & `c3` BOTH match!
    {
        const ra = try client.mutateJsonSync(.{ .domain = domain, .operation = .put, .key = .{ .kind = "A", .key = "a_late" } }, "r-alate", "{\"fields\":{\"title\":\"late a\",\"tag\":\"ok\"}}", null);
        defer ra.release();
        try std.testing.expect(ra.value() == .mutation and ra.value().mutation == .applied);
    }
    {
        const s2 = try client.searchSync(two_hop_req, null);
        defer s2.release();
        try std.testing.expect(s2.value() == .search);
        try std.testing.expectEqual(@as(u64, 2), s2.value().search.count);
    }

    // 4. Delete `a1` then recreate `a1` -> verify exact disconnect & reconnect through StableKeyId + SIP RPC!
    {
        const del = try client.mutateJsonSync(.{ .domain = domain, .operation = .delete, .key = .{ .kind = "A", .key = "a1" } }, "r-del-a1", null, null);
        defer del.release();
        try std.testing.expect(del.value() == .mutation and del.value().mutation == .applied);
    }
    {
        // Query for `tag = "drop"` (`c2` only points to `b1 -> a1`) -> must be 0 hits while `a1` deleted!
        var req_drop = two_hop_req;
        req_drop.query = .{ .term = .{ .field = "tag", .value = "drop" } };
        const s3 = try client.searchSync(req_drop, null);
        defer s3.release();
        try std.testing.expect(s3.value() == .search);
        try std.testing.expectEqual(@as(u64, 0), s3.value().search.count);

        const rec = try client.mutateJsonSync(.{ .domain = domain, .operation = .put, .key = .{ .kind = "A", .key = "a1" } }, "r-rec-a1", "{\"fields\":{\"title\":\"recreated a1\",\"tag\":\"ok\"}}", null);
        defer rec.release();
        try std.testing.expect(rec.value() == .mutation and rec.value().mutation == .applied);

        const s4 = try client.searchSync(req_drop, null);
        defer s4.release();
        try std.testing.expect(s4.value() == .search);
        try std.testing.expectEqual(@as(u64, 1), s4.value().search.count);
        try std.testing.expectEqualStrings("c2", s4.value().search.hits[0].key);
    }
}

test "ClusterNode: ZS-358 target-scoped backpressure, coalescing, DELETE exemption, and watermark resync recovery" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    const sdk = @import("../../client.zig");
    const rels = @import("../../protocol/search/relations.zig");
    const domain: [16]u8 = @splat(0x58);

    const root_env = try envs.Environment.create(a, io, null);
    defer root_env.destroy() catch unreachable;

    var cat_raw = model_schema.Schema.init(a);
    defer cat_raw.deinit();
    _ = try cat_raw.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true });

    var art_raw = model_schema.Schema.init(a);
    defer art_raw.deinit();
    _ = try art_raw.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true });
    const art_refs = [_]source_schema.Reference{.{ .name = "in_category", .target_kind = "cat" }};

    var note_raw = model_schema.Schema.init(a);
    defer note_raw.deinit();
    _ = try note_raw.addField(.{ .name = "body", .type = .text, .indexed = true, .stored = true });

    var tmp1 = std.testing.tmpDir(.{});
    defer tmp1.cleanup();
    var tmp2 = std.testing.tmpDir(.{});
    defer tmp2.cleanup();

    const mid: u64 = std.math.maxInt(u64) / 2;
    const meta_voters = [_]t.NodeId{1};
    const v1 = [_]t.NodeId{1};
    const v2 = [_]t.NodeId{2};
    const shard_specs = [_]ShardSpec{
        .{ .shard_id = 101, .kind = "art", .range_first = 0, .range_last = mid, .schema = &art_raw, .references = &art_refs, .voters = &v1 },
        .{ .shard_id = 102, .kind = "art", .range_first = mid + 1, .range_last = std.math.maxInt(u64), .schema = &art_raw, .references = &art_refs, .voters = &v1 },
        .{ .shard_id = 201, .kind = "cat", .range_first = 0, .range_last = mid, .schema = &cat_raw, .voters = &v2 },
        .{ .shard_id = 202, .kind = "cat", .range_first = mid + 1, .range_last = std.math.maxInt(u64), .schema = &cat_raw, .voters = &v1 },
        .{ .shard_id = 301, .kind = "note", .range_first = 0, .range_last = std.math.maxInt(u64), .schema = &note_raw, .voters = &v1 },
    };

    var secret_hash: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash("admin-secret", &secret_hash, .{});
    const creds = [_]gw_config.Credential{.{ .management = true, .client = "admin", .token_sha256 = secret_hash }};
    const loopback0 = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
    const ingress_plan = ingress_mod.Plan{
        .listen = loopback0,
        .certificate = "testdata/client-tls/localhost.pem",
        .private_key = "testdata/client-tls/localhost-key.pem",
        .connections = 16,
        .call_budget = 16,
        .frame_bytes = 64 * 1024,
        .input_bytes = 1024 * 1024,
        .response_bytes = 1024 * 1024,
        .handshake_ns = 5 * std.time.ns_per_s,
        .drain_ns = 5 * std.time.ns_per_s,
        .certificate_bytes = 64 * 1024,
    };

    const mkNode = struct {
        fn build(re: *envs.Environment, dir: std.Io.Dir, nid: t.NodeId, dom: [16]u8, lo: std.Io.net.IpAddress, mv: []const t.NodeId, specs: []const ShardSpec, cr: []const gw_config.Credential, ip: ingress_mod.Plan) !*ClusterNode {
            return ClusterNode.create(re, dir, .{
                .domain = dom,
                .node_id = nid,
                .peer_listen = lo,
                .meta_voters = mv,
                .shards = specs,
                .credentials = cr,
                .ingress = ip,
                .cpu_workers = 2,
                .data_heap_bytes = 64 * 1024 * 1024,
                .control_heap_bytes = 64 * 1024 * 1024,
                .native_heap_bytes = 64 * 1024 * 1024,
                .wal_segment_bytes = 64 * 1024,
                .body_part_bytes = 64 * 1024,
                .checkpoint_wal_bytes = 512 * 1024,
                .tick_ms = 10,
            });
        }
    }.build;

    var n1 = try mkNode(root_env, tmp1.dir, 1, domain, loopback0, &meta_voters, &shard_specs, &creds, ingress_plan);
    defer n1.destroy();
    var n2_opt: ?*ClusterNode = try mkNode(root_env, tmp2.dir, 2, domain, loopback0, &meta_voters, &shard_specs, &creds, ingress_plan);
    defer if (n2_opt) |n| n.destroy();

    try n1.addPeer(2, n2_opt.?.peerAddress());
    try n2_opt.?.addPeer(1, n1.peerAddress());
    try n1.awaitReady(10 * std.time.ns_per_s);
    try n2_opt.?.awaitReady(10 * std.time.ns_per_s);

    const client = try sdk.Client.create(a, io, .{
        .endpoint = .{ .host = "127.0.0.1", .port = n1.clientAddress().getPort(), .server_name = "localhost" },
        .trust = .{ .file = "testdata/client-tls/localhost.pem" },
        .credential = "admin-secret",
        .expected_domain = domain,
        .expected_client = "admin",
        .heap_bytes = 16 << 20,
        .active_calls = 8,
        .frame_bytes = ingress_plan.frame_bytes,
        .worker_count = 1,
        .stack_bytes = try sdk.Client.stackBytes(1),
        .handshake_ns = 5 * std.time.ns_per_s,
        .drain_ns = 5 * std.time.ns_per_s,
        .certificate_bytes = ingress_plan.certificate_bytes,
    });
    defer {
        client.close();
        client.join() catch {};
        client.destroy() catch {};
    }
    try client.awaitReady();

    // Find deterministic keys mapping to exact hash ranges.
    const findKey = struct {
        fn find(alloc: A, kind: []const u8, lo: u64, hi: u64, prefix: []const u8, start: usize) ![]u8 {
            var seq: usize = start;
            while (true) : (seq += 1) {
                const k = try std.fmt.allocPrint(alloc, "{s}-{d}", .{ prefix, seq });
                const dig = try ids.entityDigest(.{ .kind = kind, .key = k });
                const h = std.mem.readInt(u64, dig[0..8], .big);
                if (h >= lo and h <= hi) return k;
                alloc.free(k);
            }
        }
    }.find;

    const cat_off = try findKey(a, "cat", 0, mid, "c-off", 0);
    defer a.free(cat_off);
    const cat_ok = try findKey(a, "cat", mid + 1, std.math.maxInt(u64), "c-ok", 0);
    defer a.free(cat_ok);

    const art_keep_101 = try findKey(a, "art", 0, mid, "ak", 0);
    defer a.free(art_keep_101);
    const art_del_101 = try findKey(a, "art", 0, mid, "ad", 0);
    defer a.free(art_del_101);
    const art_del2_101 = try findKey(a, "art", 0, mid, "ad2", 0);
    defer a.free(art_del2_101);
    const art_move_101 = try findKey(a, "art", 0, mid, "am", 0);
    defer a.free(art_move_101);
    const art_sib_102 = try findKey(a, "art", mid + 1, std.math.maxInt(u64), "asib", 0);
    defer a.free(art_sib_102);

    const putDoc = struct {
        fn run(alloc: A, c: *sdk.Client, dom: [16]u8, kind: []const u8, key: []const u8, req_id: []const u8, body_json: []const u8) !*sdk.Result {
            var j = try sdk.protocol.json.Document.parse(alloc, body_json, .{ .nodes = 64, .depth = 8 });
            defer j.deinit();
            var req: ?*sdk.Request = try sdk.Request.mutation(c.environment(), .{ .domain = dom, .operation = .put, .key = .{ .kind = kind, .key = key } }, req_id, &j.value, 64 * 1024, .{ .nodes = 64, .depth = 8 });
            defer if (req) |r| r.release();
            return c.callSync(&req, .{ .response_bytes = 256 * 1024, .deadline_ns = 15 * std.time.ns_per_s });
        }
    }.run;

    const delDoc = struct {
        fn run(c: *sdk.Client, dom: [16]u8, kind: []const u8, key: []const u8, req_id: []const u8) !*sdk.Result {
            var req: ?*sdk.Request = try sdk.Request.mutation(c.environment(), .{ .domain = dom, .operation = .delete, .key = .{ .kind = kind, .key = key } }, req_id, null, 64 * 1024, .{ .nodes = 64, .depth = 8 });
            defer if (req) |r| r.release();
            return c.callSync(&req, .{ .response_bytes = 256 * 1024, .deadline_ns = 15 * std.time.ns_per_s });
        }
    }.run;

    const countIncomingForCat = struct {
        fn run(alloc: A, c: *sdk.Client, cat_title: []const u8) !std.ArrayList([]u8) {
            const art_kinds = [_][]const u8{"art"};
            const rel_plan = rels.Plan{
                .stages = &.{.{
                    .field = "in_category",
                    .direction = .outgoing,
                    .target_kind = "cat",
                    .query = .{ .nodes = &.{.{ .term = .{ .field = "title", .value = cat_title } }}, .root = 0 },
                }},
                .conditions = &.{.{ .exists = .{ .stage = 0 } }},
                .root = 0,
            };
            var q: ?*sdk.Request = try sdk.Request.search(c.environment(), .{
                .kinds = &art_kinds,
                .query = .match_all,
                .relations = rel_plan,
                .mode = .fresh,
                .limit = 64,
            }, 256 * 1024);
            defer if (q) |r| r.release();
            const res = try c.callSync(&q, .{ .response_bytes = 512 * 1024, .deadline_ns = 15 * std.time.ns_per_s });
            defer res.release();
            try std.testing.expect(res.value() == .search);
            var out: std.ArrayList([]u8) = .empty;
            errdefer {
                for (out.items) |k| alloc.free(k);
                out.deinit(alloc);
            }
            for (res.value().search.hits) |h| try out.append(alloc, try alloc.dupe(u8, h.key));
            return out;
        }
    }.run;

    // 1. Seed target categories & baseline articles on BOTH Shard 101 and Shard 102.
    {
        const r1 = try putDoc(a, client, domain, "cat", cat_off, "seed-c1", "{\"fields\":{\"title\":\"catoff\"}}");
        defer r1.release();
        try std.testing.expect(r1.value() == .mutation);

        const r2 = try putDoc(a, client, domain, "cat", cat_ok, "seed-c2", "{\"fields\":{\"title\":\"catok\"}}");
        defer r2.release();
        try std.testing.expect(r2.value() == .mutation);

        const art_off_json = try std.fmt.allocPrint(a, "{{\"fields\":{{\"title\":\"v0\"}},\"references\":{{\"in_category\":[{{\"kind\":\"cat\",\"key\":\"{s}\"}}]}}}}", .{cat_off});
        defer a.free(art_off_json);

        inline for (.{
            .{ art_keep_101, "seed-ak" },
            .{ art_del_101, "seed-ad" },
            .{ art_del2_101, "seed-ad2" },
            .{ art_move_101, "seed-am" },
            .{ art_sib_102, "seed-asib" },
        }) |pair| {
            const rr = try putDoc(a, client, domain, "art", pair[0], pair[1], art_off_json);
            defer rr.release();
            try std.testing.expect(rr.value() == .mutation);
        }
    }

    // 2. Take Node 2 (cat Shard 201) OFFLINE and configure tight memory caps on Node 1.
    n2_opt.?.destroy();
    n2_opt = null;
    {
        n1.rev.done_lock.lockUncancelable(io);
        n1.rev.retry_target_max_bytes = 2500;
        n1.rev.retry_backpressure_bytes = 1200;
        n1.rev.done_lock.unlock(io);
    }

    // 3. Coalescing check: repeated updates to the SAME entity `art_keep_101 -> cat_off`
    //    must coalesce into <= 1 retry item and <= 1 `unacked_origins` entry (no unbounded growth!).
    for (1..7) |iter| {
        const body = try std.fmt.allocPrint(a, "{{\"fields\":{{\"title\":\"v{d}\"}},\"references\":{{\"in_category\":[{{\"kind\":\"cat\",\"key\":\"{s}\"}}]}}}}", .{ iter, cat_off });
        defer a.free(body);
        const rid = try std.fmt.allocPrint(a, "coal-{d}", .{iter});
        defer a.free(rid);
        const rr = try putDoc(a, client, domain, "art", art_keep_101, rid, body);
        defer rr.release();
        try std.testing.expect(rr.value() == .mutation);
    }
    // Wait briefly for in-flight foreground ReverseShipJobs to defer to retry queue and coalesce.
    {
        const dl = std.Io.Clock.awake.now(io).nanoseconds + @as(i96, 10 * std.time.ns_per_s);
        while (true) {
            n1.rev.done_lock.lockUncancelable(io);
            const active = n1.rev.active_rev_jobs;
            const retry_len = n1.rev.retry_remote_revs.items.len;
            const unacked_len = n1.rev.unacked_origins.count();
            const resync_len = n1.rev.resync_pending.count();
            n1.rev.done_lock.unlock(io);
            if (active == 0 and (retry_len <= 1 or resync_len != 0)) {
                try std.testing.expect(retry_len <= 1);
                try std.testing.expect(unacked_len <= 1);
                break;
            }
            if (std.Io.Clock.awake.now(io).nanoseconds >= dl) return error.DeadlineExceeded;
            io.sleep(.fromMilliseconds(20), .awake) catch {};
        }
    }

    // 4. Delete `art_del_101`, move `art_move_101` to healthy `cat_ok`, and push distinct new
    //    `art` keys on Shard 101 targeting `cat_off` until Shard 201 overflows into `resync_pending`
    //    and engages target-scoped backpressure!
    {
        const rd = try delDoc(client, domain, "art", art_del_101, "outage-del-1");
        defer rd.release();
        try std.testing.expect(rd.value() == .mutation);

        const move_body = try std.fmt.allocPrint(a, "{{\"fields\":{{\"title\":\"moved\"}},\"references\":{{\"in_category\":[{{\"kind\":\"cat\",\"key\":\"{s}\"}}]}}}}", .{cat_ok});
        defer a.free(move_body);
        const rm = try putDoc(a, client, domain, "art", art_move_101, "outage-move-1", move_body);
        defer rm.release();
        try std.testing.expect(rm.value() == .mutation);
    }

    var live_new_keys: std.ArrayList([]u8) = .empty;
    defer {
        for (live_new_keys.items) |k| a.free(k);
        live_new_keys.deinit(a);
    }
    var hit_backpressure = false;
    var seq: usize = 0;
    while (seq < 40) : (seq += 1) {
        const nk = try findKey(a, "art", 0, mid, "anew", seq * 7);
        errdefer a.free(nk);
        const body = try std.fmt.allocPrint(a, "{{\"fields\":{{\"title\":\"new-{d}\"}},\"references\":{{\"in_category\":[{{\"kind\":\"cat\",\"key\":\"{s}\"}}]}}}}", .{ seq, cat_off });
        defer a.free(body);
        const rid = try std.fmt.allocPrint(a, "anew-req-{d}", .{seq});
        defer a.free(rid);
        const rr = try putDoc(a, client, domain, "art", nk, rid, body);
        defer rr.release();
        switch (rr.value()) {
            .mutation => try live_new_keys.append(a, nk),
            .failure => |f| {
                a.free(nk);
                try std.testing.expectEqual(wire.types.Code.resource_exhausted, f.code);
                try std.testing.expect(!f.outcome_unknown);
                hit_backpressure = true;
                break;
            },
            else => return error.UnexpectedResult,
        }
    }
    // Lower cap further if coalescing alone stayed under 2500B so we also deterministically exercise spill->resync!
    if (!hit_backpressure) {
        n1.rev.done_lock.lockUncancelable(io);
        n1.rev.retry_target_max_bytes = 200;
        n1.rev.retry_backpressure_bytes = 100;
        n1.rev.done_lock.unlock(io);
        const extra_k = try findKey(a, "art", 0, mid, "aspill", 0);
        errdefer a.free(extra_k);
        const body = try std.fmt.allocPrint(a, "{{\"fields\":{{\"title\":\"spill\"}},\"references\":{{\"in_category\":[{{\"kind\":\"cat\",\"key\":\"{s}\"}}]}}}}", .{cat_off});
        defer a.free(body);
        const rr = try putDoc(a, client, domain, "art", extra_k, "aspill-req", body);
        defer rr.release();
        if (rr.value() == .mutation) {
            try live_new_keys.append(a, extra_k);
        } else {
            a.free(extra_k);
        }
    }

    // Force deterministic spill if still in coalesced mode (tight cap + one DELETE flood item),
    // and verify bounded RAM + backpressure + exemptions!
    {
        n1.rev.done_lock.lockUncancelable(io);
        n1.rev.retry_target_max_bytes = 128;
        n1.rev.retry_backpressure_bytes = 64;
        n1.rev.done_lock.unlock(io);

        // DELETE MUST NEVER be blocked even under active backpressure!
        const rd2 = try delDoc(client, domain, "art", art_del2_101, "outage-del-2");
        defer rd2.release();
        try std.testing.expect(rd2.value() == .mutation);

        const dl = std.Io.Clock.awake.now(io).nanoseconds + @as(i96, 10 * std.time.ns_per_s);
        while (true) {
            n1.rev.done_lock.lockUncancelable(io);
            const rcnt = n1.rev.resync_pending.count();
            const rbytes = n1.rev.retry_total_bytes;
            const rlen = n1.rev.retry_remote_revs.items.len;
            const bp = n1.rev.has_backpressured_targets.load(.acquire);
            n1.rev.done_lock.unlock(io);
            if (rcnt >= 1 and rlen == 0 and rbytes == 0 and bp) break;
            if (std.Io.Clock.awake.now(io).nanoseconds >= dl) return error.DeadlineExceeded;
            io.sleep(.fromMilliseconds(20), .awake) catch {};
        }

        // Verify ALL 4 backpressure/exemption invariants while Shard 201 is down:
        // (a) Non-DELETE `art` pointing to degraded `cat_off` (Shard 201) -> REJECTED pre-proposal!
        const blk_k = try findKey(a, "art", 0, mid, "ablk", 0);
        defer a.free(blk_k);
        const blk_body = try std.fmt.allocPrint(a, "{{\"fields\":{{\"title\":\"blocked\"}},\"references\":{{\"in_category\":[{{\"kind\":\"cat\",\"key\":\"{s}\"}}]}}}}", .{cat_off});
        defer a.free(blk_body);
        const rblk = try putDoc(a, client, domain, "art", blk_k, "ablk-req", blk_body);
        defer rblk.release();
        try std.testing.expect(rblk.value() == .failure);
        try std.testing.expectEqual(wire.types.Code.resource_exhausted, rblk.value().failure.code);
        try std.testing.expect(!rblk.value().failure.outcome_unknown);

        // (b) Non-DELETE `art` pointing to HEALTHY `cat_ok` (Shard 202, same target collection!) -> SUCCEEDS!
        const ok_k = try findKey(a, "art", 0, mid, "aok", 0);
        defer a.free(ok_k);
        const ok_body = try std.fmt.allocPrint(a, "{{\"fields\":{{\"title\":\"healthy-tgt\"}},\"references\":{{\"in_category\":[{{\"kind\":\"cat\",\"key\":\"{s}\"}}]}}}}", .{cat_ok});
        defer a.free(ok_body);
        const rok = try putDoc(a, client, domain, "art", ok_k, "aok-req", ok_body);
        defer rok.release();
        try std.testing.expect(rok.value() == .mutation);

        // (c) Unrelated collection `note` -> SUCCEEDS!
        const rn = try putDoc(a, client, domain, "note", "n-1", "note-req-1", "{\"fields\":{\"body\":\"unaffected\"}}");
        defer rn.release();
        try std.testing.expect(rn.value() == .mutation);
    }

    // 5. Resurrect Node 2 (`cat` Shard 201) and verify watermark resync completes cleanly!
    n2_opt = try mkNode(root_env, tmp2.dir, 2, domain, loopback0, &meta_voters, &shard_specs, &creds, ingress_plan);
    try n1.addPeer(2, n2_opt.?.peerAddress());
    try n2_opt.?.addPeer(1, n1.peerAddress());
    try n2_opt.?.awaitReady(10 * std.time.ns_per_s);

    {
        const dl = std.Io.Clock.awake.now(io).nanoseconds + @as(i96, 15 * std.time.ns_per_s);
        while (true) {
            n1.rev.done_lock.lockUncancelable(io);
            const rcnt = n1.rev.resync_pending.count();
            const qcnt = n1.rev.retry_remote_revs.items.len;
            const ucnt = n1.rev.unacked_origins.count();
            const bp = n1.rev.has_backpressured_targets.load(.acquire);
            n1.rev.done_lock.unlock(io);
            if (rcnt == 0 and qcnt == 0 and ucnt == 0 and !bp) break;
            if (std.Io.Clock.awake.now(io).nanoseconds >= dl) return error.DeadlineExceeded;
            io.sleep(.fromMilliseconds(25), .awake) catch {};
        }
    }

    // 6. Verify exact reverse-edge reconciliation on `cat_off` (Shard 201):
    //    - `art_keep_101`, `art_sib_102` (sibling Shard 102 untouched!), and all `live_new_keys` PRESENT;
    //    - `art_del_101`, `art_del2_101`, and `art_move_101` GONE (0 ghost edges)!
    {
        var hits = try countIncomingForCat(a, client, "catoff");
        defer {
            for (hits.items) |k| a.free(k);
            hits.deinit(a);
        }
        const hasKey = struct {
            fn f(list: []const []u8, want: []const u8) bool {
                for (list) |it| if (std.mem.eql(u8, it, want)) return true;
                return false;
            }
        }.f;
        try std.testing.expect(hasKey(hits.items, art_keep_101));
        try std.testing.expect(hasKey(hits.items, art_sib_102));
        for (live_new_keys.items) |nk| try std.testing.expect(hasKey(hits.items, nk));
        try std.testing.expect(!hasKey(hits.items, art_del_101));
        try std.testing.expect(!hasKey(hits.items, art_del2_101));
        try std.testing.expect(!hasKey(hits.items, art_move_101));
        try std.testing.expectEqual(2 + live_new_keys.items.len, hits.items.len);
    }

    // 7. Verify checkpoints & WAL compaction recover cleanly AND writes to `cat_off` work again!
    {
        const ckpt_before = n1.checkpoints_written_count.load(.monotonic);
        try n1.checkpointAllLocalShards();
        try std.testing.expect(n1.checkpoints_written_count.load(.monotonic) > ckpt_before);

        const after_k = try findKey(a, "art", 0, mid, "aafter", 0);
        defer a.free(after_k);
        const after_body = try std.fmt.allocPrint(a, "{{\"fields\":{{\"title\":\"post-heal\"}},\"references\":{{\"in_category\":[{{\"kind\":\"cat\",\"key\":\"{s}\"}}]}}}}", .{cat_off});
        defer a.free(after_body);
        const ra = try putDoc(a, client, domain, "art", after_k, "after-heal-req", after_body);
        defer ra.release();
        try std.testing.expect(ra.value() == .mutation);
    }
}

test "ClusterNode: ZS-358 RF=3 follower_rev_log bounded overflow recovers on failover and gossip ack" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    const sdk = @import("../../client.zig");
    const rels = @import("../../protocol/search/relations.zig");
    const domain: [16]u8 = @splat(0x59);

    const root_env = try envs.Environment.create(a, io, null);
    defer root_env.destroy() catch unreachable;

    var cat_raw = model_schema.Schema.init(a);
    defer cat_raw.deinit();
    _ = try cat_raw.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true });

    var art_raw = model_schema.Schema.init(a);
    defer art_raw.deinit();
    _ = try art_raw.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true });
    const art_refs = [_]source_schema.Reference{.{ .name = "in_category", .target_kind = "cat" }};

    var dirs: [4]std.testing.TmpDir = .{
        std.testing.tmpDir(.{}),
        std.testing.tmpDir(.{}),
        std.testing.tmpDir(.{}),
        std.testing.tmpDir(.{}),
    };
    defer for (&dirs) |*d| d.cleanup();

    const rf3_voters = [_]t.NodeId{ 1, 2, 3 };
    const tgt_voters = [_]t.NodeId{4};
    const shard_specs = [_]ShardSpec{
        .{ .shard_id = 101, .kind = "art", .range_first = 0, .range_last = std.math.maxInt(u64), .schema = &art_raw, .references = &art_refs, .voters = &rf3_voters },
        .{ .shard_id = 201, .kind = "cat", .range_first = 0, .range_last = std.math.maxInt(u64), .schema = &cat_raw, .voters = &tgt_voters },
    };

    var secret_hash: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash("admin-secret", &secret_hash, .{});
    const creds = [_]gw_config.Credential{.{ .management = true, .client = "admin", .token_sha256 = secret_hash }};
    const loopback0 = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
    const ingress_plan = ingress_mod.Plan{
        .listen = loopback0,
        .certificate = "testdata/client-tls/localhost.pem",
        .private_key = "testdata/client-tls/localhost-key.pem",
        .connections = 16,
        .call_budget = 16,
        .frame_bytes = 64 * 1024,
        .input_bytes = 1024 * 1024,
        .response_bytes = 1024 * 1024,
        .handshake_ns = 5 * std.time.ns_per_s,
        .drain_ns = 5 * std.time.ns_per_s,
        .certificate_bytes = 64 * 1024,
    };

    const mkNode = struct {
        fn build(re: *envs.Environment, dir: std.Io.Dir, nid: t.NodeId, dom: [16]u8, lo: std.Io.net.IpAddress, mv: []const t.NodeId, specs: []const ShardSpec, cr: []const gw_config.Credential, ip: ingress_mod.Plan) !*ClusterNode {
            return ClusterNode.create(re, dir, .{
                .domain = dom,
                .node_id = nid,
                .peer_listen = lo,
                .meta_voters = mv,
                .shards = specs,
                .credentials = cr,
                .ingress = ip,
                .cpu_workers = 2,
                .data_heap_bytes = 64 * 1024 * 1024,
                .control_heap_bytes = 64 * 1024 * 1024,
                .native_heap_bytes = 64 * 1024 * 1024,
                .wal_segment_bytes = 64 * 1024,
                .body_part_bytes = 64 * 1024,
                .checkpoint_wal_bytes = 512 * 1024,
                .tick_ms = 10,
            });
        }
    }.build;

    const mkClient = struct {
        fn build(alloc: A, io_: std.Io, port: u16, dom: [16]u8, ip: ingress_mod.Plan) !*sdk.Client {
            const c = try sdk.Client.create(alloc, io_, .{
                .endpoint = .{ .host = "127.0.0.1", .port = port, .server_name = "localhost" },
                .trust = .{ .file = "testdata/client-tls/localhost.pem" },
                .credential = "admin-secret",
                .expected_domain = dom,
                .expected_client = "admin",
                .heap_bytes = 8 << 20,
                .active_calls = 4,
                .frame_bytes = ip.frame_bytes,
                .worker_count = 1,
                .stack_bytes = try sdk.Client.stackBytes(1),
                .handshake_ns = 5 * std.time.ns_per_s,
                .drain_ns = 5 * std.time.ns_per_s,
                .certificate_bytes = ip.certificate_bytes,
            });
            errdefer {
                c.close();
                c.join() catch {};
                c.destroy() catch {};
            }
            try c.awaitReady();
            return c;
        }
    }.build;

    var nodes: [4]?*ClusterNode = .{ null, null, null, null };
    defer for (nodes) |maybe| if (maybe) |n| n.destroy();
    for (0..4) |i| {
        nodes[i] = try mkNode(root_env, dirs[i].dir, i + 1, domain, loopback0, &rf3_voters, &shard_specs, &creds, ingress_plan);
    }
    for (0..4) |i| {
        for (0..4) |j| {
            if (i == j) continue;
            try nodes[i].?.addPeer(j + 1, nodes[j].?.peerAddress());
        }
    }
    for (0..4) |i| try nodes[i].?.awaitReady(10 * std.time.ns_per_s);

    // 1. Seed `cat-1`, `art-keep -> cat-1`, and `art-del -> cat-1` while healthy.
    {
        const c4 = try mkClient(a, io, nodes[3].?.clientAddress().getPort(), domain, ingress_plan);
        defer {
            c4.close();
            c4.join() catch {};
            c4.destroy() catch {};
        }
        var jc = try sdk.protocol.json.Document.parse(a, "{\"fields\":{\"title\":\"physics\"}}", .{ .nodes = 32, .depth = 8 });
        defer jc.deinit();
        var rc: ?*sdk.Request = try sdk.Request.mutation(c4.environment(), .{ .domain = domain, .operation = .put, .key = .{ .kind = "cat", .key = "cat-1" } }, "ov-cat-1", &jc.value, 64 * 1024, .{ .nodes = 32, .depth = 8 });
        defer if (rc) |r| r.release();
        const rcr = try c4.callSync(&rc, .{ .response_bytes = 256 * 1024, .deadline_ns = 15 * std.time.ns_per_s });
        defer rcr.release();
        try std.testing.expect(rcr.value() == .mutation);

        const ja_json = "{\"fields\":{\"title\":\"base\"},\"references\":{\"in_category\":[{\"kind\":\"cat\",\"key\":\"cat-1\"}]}}";
        inline for (.{ .{ "art-keep", "ov-ak" }, .{ "art-del", "ov-ad" } }) |pair| {
            var ja = try sdk.protocol.json.Document.parse(a, ja_json, .{ .nodes = 64, .depth = 8 });
            defer ja.deinit();
            var ra: ?*sdk.Request = try sdk.Request.mutation(c4.environment(), .{ .domain = domain, .operation = .put, .key = .{ .kind = "art", .key = pair[0] } }, pair[1], &ja.value, 64 * 1024, .{ .nodes = 64, .depth = 8 });
            defer if (ra) |r| r.release();
            const rar = try c4.callSync(&ra, .{ .response_bytes = 256 * 1024, .deadline_ns = 15 * std.time.ns_per_s });
            defer rar.release();
            try std.testing.expect(rar.value() == .mutation);
        }
    }

    // Configure tiny `follower_rev_max_bytes` on all 3 Shard 101 replicas so follower
    // overflow triggers deterministically in a few mutations!
    for (0..3) |i| {
        const w = nodes[i].?.retainLocalShard(101).?;
        defer nodes[i].?.releaseShardWorker(w);
        w.setFollowerRevMaxBytes(256);
    }

    // 2. Take target Node 4 OFFLINE and find Shard 101's current leader.
    nodes[3].?.destroy();
    nodes[3] = null;

    var old_leader: usize = 0;
    {
        const dl = std.Io.Clock.awake.now(io).nanoseconds + @as(i96, 5 * std.time.ns_per_s);
        var found = false;
        while (!found) {
            for (0..3) |i| {
                nodes[i].?.raft_lock.lockUncancelable(io);
                const is_l = nodes[i].?.raft_host.isLeader(raft_host.shardGroup(101));
                nodes[i].?.raft_lock.unlock(io);
                if (is_l) {
                    old_leader = i;
                    found = true;
                    break;
                }
            }
            if (!found) {
                if (std.Io.Clock.awake.now(io).nanoseconds >= dl) return error.DeadlineExceeded;
                io.sleep(.fromMilliseconds(15), .awake) catch {};
            }
        }
    }
    const follower_a = (old_leader + 1) % 3;
    const follower_b = (old_leader + 2) % 3;

    // 3. Commit 4 new `art` docs + DELETE `art-del` while Node 4 is offline so both
    //    followers exceed `follower_rev_max_bytes` and evict `follower_rev_log` -> 0 bytes!
    {
        const cl = try mkClient(a, io, nodes[old_leader].?.clientAddress().getPort(), domain, ingress_plan);
        defer {
            cl.close();
            cl.join() catch {};
            cl.destroy() catch {};
        }
        const ja_json = "{\"fields\":{\"title\":\"during-outage\"},\"references\":{\"in_category\":[{\"kind\":\"cat\",\"key\":\"cat-1\"}]}}";
        inline for (.{ "art-ov-1", "art-ov-2", "art-ov-3", "art-ov-4" }) |k| {
            var ja = try sdk.protocol.json.Document.parse(a, ja_json, .{ .nodes = 64, .depth = 8 });
            defer ja.deinit();
            var ra: ?*sdk.Request = try sdk.Request.mutation(cl.environment(), .{ .domain = domain, .operation = .put, .key = .{ .kind = "art", .key = k } }, k, &ja.value, 64 * 1024, .{ .nodes = 64, .depth = 8 });
            defer if (ra) |r| r.release();
            const rar = try cl.callSync(&ra, .{ .response_bytes = 256 * 1024, .deadline_ns = 15 * std.time.ns_per_s });
            defer rar.release();
            try std.testing.expect(rar.value() == .mutation);
        }
        var rd: ?*sdk.Request = try sdk.Request.mutation(cl.environment(), .{ .domain = domain, .operation = .delete, .key = .{ .kind = "art", .key = "art-del" } }, "ov-del-1", null, 64 * 1024, .{ .nodes = 64, .depth = 8 });
        defer if (rd) |r| r.release();
        const rdr = try cl.callSync(&rd, .{ .response_bytes = 256 * 1024, .deadline_ns = 15 * std.time.ns_per_s });
        defer rdr.release();
        try std.testing.expect(rdr.value() == .mutation);
    }

    const leader_applied = blk: {
        const w = nodes[old_leader].?.retainLocalShard(101).?;
        defer nodes[old_leader].?.releaseShardWorker(w);
        break :blk w.currentAppliedIndex();
    };
    {
        const dl = std.Io.Clock.awake.now(io).nanoseconds + @as(i96, 5 * std.time.ns_per_s);
        while (true) {
            var both_ov = true;
            for ([_]usize{ follower_a, follower_b }) |fi| {
                const w = nodes[fi].?.retainLocalShard(101).?;
                defer nodes[fi].?.releaseShardWorker(w);
                if (w.currentAppliedIndex() < leader_applied or w.peekFollowerRevOverflow().min_index == 0) {
                    both_ov = false;
                }
            }
            if (both_ov) break;
            if (std.Io.Clock.awake.now(io).nanoseconds >= dl) return error.DeadlineExceeded;
            io.sleep(.fromMilliseconds(15), .awake) catch {};
        }
        // Both followers MUST hold strictly 0 buffered bytes (bounded memory!) while fenced!
        for ([_]usize{ follower_a, follower_b }) |fi| {
            const w = nodes[fi].?.retainLocalShard(101).?;
            defer nodes[fi].?.releaseShardWorker(w);
            try std.testing.expectEqual(@as(usize, 0), w.followerRevBufferedBytes());
            try std.testing.expect(w.minFollowerRevIndex() != null);
            try std.testing.expect(w.minFollowerRevIndex().? > 0);
        }
    }

    // 4. Permanently kill old leader while Node 4 is still offline, then resurrect Node 4.
    nodes[old_leader].?.destroy();
    nodes[old_leader] = null;

    nodes[3] = try mkNode(root_env, dirs[3].dir, 4, domain, loopback0, &rf3_voters, &shard_specs, &creds, ingress_plan);
    for ([_]usize{ follower_a, follower_b }) |fi| {
        try nodes[fi].?.addPeer(4, nodes[3].?.peerAddress());
        try nodes[3].?.addPeer(fi + 1, nodes[fi].?.peerAddress());
    }
    try nodes[3].?.awaitReady(10 * std.time.ns_per_s);

    // 5. Wait for surviving overflowed follower to become leader, transfer overflow watermark
    //    into `resync_pending`, reconcile Node 4, AND gossip `reverse_acked_index` to clear the
    //    surviving follower's overflow watermark too!
    var new_leader_idx: usize = follower_a;
    {
        const dl = std.Io.Clock.awake.now(io).nanoseconds + @as(i96, 15 * std.time.ns_per_s);
        while (true) {
            var ldr: ?usize = null;
            for ([_]usize{ follower_a, follower_b }) |fi| {
                nodes[fi].?.raft_lock.lockUncancelable(io);
                const is_l = nodes[fi].?.raft_host.isLeader(raft_host.shardGroup(101));
                nodes[fi].?.raft_lock.unlock(io);
                if (is_l) {
                    ldr = fi;
                    break;
                }
            }
            if (ldr) |nl| {
                new_leader_idx = nl;
                const other = if (nl == follower_a) follower_b else follower_a;
                const w_other = nodes[other].?.retainLocalShard(101).?;
                defer nodes[other].?.releaseShardWorker(w_other);
                if (reverse_coordinator.isCheckpointSafe(nodes[nl].?, 101, leader_applied) and
                    !w_other.hasFollowerRevDeltas() and
                    w_other.minFollowerRevIndex() == null)
                {
                    break;
                }
            }
            if (std.Io.Clock.awake.now(io).nanoseconds >= dl) return error.DeadlineExceeded;
            io.sleep(.fromMilliseconds(25), .awake) catch {};
        }
    }

    // 6. Both surviving leader AND surviving follower MUST now checkpoint cleanly!
    for ([_]usize{ follower_a, follower_b }) |fi| {
        const ckpt_before = nodes[fi].?.checkpoints_written_count.load(.monotonic);
        try nodes[fi].?.checkpointAllLocalShards();
        try std.testing.expect(nodes[fi].?.checkpoints_written_count.load(.monotonic) > ckpt_before);
    }

    // 7. Cross-shard reverse join on `cat-1` MUST return `art-keep` + `art-ov-1..4` (5 hits)
    //    and MUST NOT return deleted `art-del`!
    {
        const cs = try mkClient(a, io, nodes[new_leader_idx].?.clientAddress().getPort(), domain, ingress_plan);
        defer {
            cs.close();
            cs.join() catch {};
            cs.destroy() catch {};
        }
        const art_kinds = [_][]const u8{"art"};
        const rel_plan = rels.Plan{
            .stages = &.{.{ .field = "in_category", .direction = .outgoing, .target_kind = "cat" }},
            .conditions = &.{.{ .exists = .{ .stage = 0 } }},
            .root = 0,
        };
        var q: ?*sdk.Request = try sdk.Request.search(cs.environment(), .{
            .kinds = &art_kinds,
            .query = .match_all,
            .relations = rel_plan,
            .mode = .fresh,
            .limit = 32,
        }, 256 * 1024);
        defer if (q) |r| r.release();
        const r = try cs.callSync(&q, .{ .response_bytes = 512 * 1024, .deadline_ns = 15 * std.time.ns_per_s });
        defer r.release();
        try std.testing.expect(r.value() == .search);
        try std.testing.expectEqual(@as(usize, 5), r.value().search.hits.len);
        for (r.value().search.hits) |h| {
            try std.testing.expect(!std.mem.eql(u8, h.key, "art-del"));
        }
    }
}

test "ClusterNode: ZS-490 cross-shard reverse barrier fails closed on deferred batch and closes [T1, T2) gap across nodes" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    const sdk = @import("../../client.zig");
    const rels = @import("../../protocol/search/relations.zig");
    const domain: [16]u8 = @splat(0x49);

    const root_env = try envs.Environment.create(a, io, null);
    defer root_env.destroy() catch unreachable;

    var cat_raw = model_schema.Schema.init(a);
    defer cat_raw.deinit();
    _ = try cat_raw.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true });

    var art_raw = model_schema.Schema.init(a);
    defer art_raw.deinit();
    _ = try art_raw.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true });
    const art_refs = [_]source_schema.Reference{.{ .name = "in_category", .target_kind = "cat" }};

    var tmp1 = std.testing.tmpDir(.{});
    defer tmp1.cleanup();
    var tmp2 = std.testing.tmpDir(.{});
    defer tmp2.cleanup();
    var tmp3 = std.testing.tmpDir(.{});
    defer tmp3.cleanup();

    const meta_voters = [_]t.NodeId{1};
    const v1 = [_]t.NodeId{1};
    const v2 = [_]t.NodeId{2};
    const v3 = [_]t.NodeId{3};
    const mid: u64 = std.math.maxInt(u64) / 2;
    const shard_specs = [_]ShardSpec{
        .{ .shard_id = 101, .kind = "art", .range_first = 0, .range_last = std.math.maxInt(u64), .schema = &art_raw, .references = &art_refs, .voters = &v1 },
        .{ .shard_id = 201, .kind = "cat", .range_first = 0, .range_last = mid, .schema = &cat_raw, .voters = &v2 },
        .{ .shard_id = 202, .kind = "cat", .range_first = mid + 1, .range_last = std.math.maxInt(u64), .schema = &cat_raw, .voters = &v3 },
    };

    var secret_hash: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash("admin-secret", &secret_hash, .{});
    const creds = [_]gw_config.Credential{.{ .management = true, .client = "admin", .token_sha256 = secret_hash }};
    const loopback0 = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
    const ingress_plan = ingress_mod.Plan{
        .listen = loopback0,
        .certificate = "testdata/client-tls/localhost.pem",
        .private_key = "testdata/client-tls/localhost-key.pem",
        .connections = 16,
        .call_budget = 16,
        .frame_bytes = 64 * 1024,
        .input_bytes = 1024 * 1024,
        .response_bytes = 1024 * 1024,
        .handshake_ns = 5 * std.time.ns_per_s,
        .drain_ns = 5 * std.time.ns_per_s,
        .certificate_bytes = 64 * 1024,
    };

    const mkNode = struct {
        fn build(re: *envs.Environment, dir: std.Io.Dir, nid: t.NodeId, dom: [16]u8, lo: std.Io.net.IpAddress, mv: []const t.NodeId, specs: []const ShardSpec, cr: []const gw_config.Credential, ip: ingress_mod.Plan) !*ClusterNode {
            return ClusterNode.create(re, dir, .{
                .domain = dom,
                .node_id = nid,
                .peer_listen = lo,
                .meta_voters = mv,
                .shards = specs,
                .credentials = cr,
                .ingress = ip,
                .cpu_workers = 2,
                .data_heap_bytes = 64 * 1024 * 1024,
                .control_heap_bytes = 64 * 1024 * 1024,
                .native_heap_bytes = 64 * 1024 * 1024,
                .wal_segment_bytes = 64 * 1024,
                .body_part_bytes = 64 * 1024,
                .checkpoint_wal_bytes = 512 * 1024,
                .tick_ms = 10,
            });
        }
    }.build;

    const mkClient = struct {
        fn build(alloc: A, io_: std.Io, port: u16, dom: [16]u8, ip: ingress_mod.Plan) !*sdk.Client {
            const c = try sdk.Client.create(alloc, io_, .{
                .endpoint = .{ .host = "127.0.0.1", .port = port, .server_name = "localhost" },
                .trust = .{ .file = "testdata/client-tls/localhost.pem" },
                .credential = "admin-secret",
                .expected_domain = dom,
                .expected_client = "admin",
                .heap_bytes = 16 << 20,
                .active_calls = 8,
                .frame_bytes = ip.frame_bytes,
                .worker_count = 1,
                .stack_bytes = try sdk.Client.stackBytes(1),
                .handshake_ns = 5 * std.time.ns_per_s,
                .drain_ns = 5 * std.time.ns_per_s,
                .certificate_bytes = ip.certificate_bytes,
            });
            errdefer {
                c.close();
                c.join() catch {};
                c.destroy() catch {};
            }
            try c.awaitReady();
            return c;
        }
    }.build;

    const findKey = struct {
        fn find(alloc: A, kind: []const u8, lo: u64, hi: u64, prefix: []const u8) ![]u8 {
            var seq: usize = 0;
            while (true) : (seq += 1) {
                const k = try std.fmt.allocPrint(alloc, "{s}-{d}", .{ prefix, seq });
                const dig = try ids.entityDigest(.{ .kind = kind, .key = k });
                const h = std.mem.readInt(u64, dig[0..8], .big);
                if (h >= lo and h <= hi) return k;
                alloc.free(k);
            }
        }
    }.find;

    const n1 = try mkNode(root_env, tmp1.dir, 1, domain, loopback0, &meta_voters, &shard_specs, &creds, ingress_plan);
    defer n1.destroy();
    var n2_opt: ?*ClusterNode = try mkNode(root_env, tmp2.dir, 2, domain, loopback0, &meta_voters, &shard_specs, &creds, ingress_plan);
    defer if (n2_opt) |n| n.destroy();
    const n3 = try mkNode(root_env, tmp3.dir, 3, domain, loopback0, &meta_voters, &shard_specs, &creds, ingress_plan);
    defer n3.destroy();

    const wirePeers = struct {
        fn wire(a1: *ClusterNode, a2: *ClusterNode, a3: *ClusterNode) !void {
            try a1.addPeer(2, a2.peerAddress());
            try a1.addPeer(3, a3.peerAddress());
            try a2.addPeer(1, a1.peerAddress());
            try a2.addPeer(3, a3.peerAddress());
            try a3.addPeer(1, a1.peerAddress());
            try a3.addPeer(2, a2.peerAddress());
        }
    }.wire;
    try wirePeers(n1, n2_opt.?, n3);
    try n1.awaitReady(10 * std.time.ns_per_s);
    try n2_opt.?.awaitReady(10 * std.time.ns_per_s);
    try n3.awaitReady(10 * std.time.ns_per_s);

    const c1 = try mkClient(a, io, n1.clientAddress().getPort(), domain, ingress_plan);
    defer {
        c1.close();
        c1.join() catch {};
        c1.destroy() catch {};
    }
    const c3 = try mkClient(a, io, n3.clientAddress().getPort(), domain, ingress_plan);
    defer {
        c3.close();
        c3.join() catch {};
        c3.destroy() catch {};
    }

    const cat_201 = try findKey(a, "cat", 0, mid, "cat201");
    defer a.free(cat_201);
    const cat_202 = try findKey(a, "cat", mid + 1, std.math.maxInt(u64), "cat202");
    defer a.free(cat_202);

    const putDoc = struct {
        fn run(alloc: A, c: *sdk.Client, dom: [16]u8, kind: []const u8, key: []const u8, rid: []const u8, body: []const u8) !wire.types.WriteVersion {
            var j = try sdk.protocol.json.Document.parse(alloc, body, .{ .nodes = 64, .depth = 8 });
            defer j.deinit();
            var req: ?*sdk.Request = try sdk.Request.mutation(c.environment(), .{
                .domain = dom,
                .operation = .put,
                .key = .{ .kind = kind, .key = key },
            }, rid, &j.value, 64 * 1024, .{ .nodes = 64, .depth = 8 });
            defer if (req) |r| r.release();
            const res = try c.callSync(&req, .{ .response_bytes = 512 * 1024, .deadline_ns = 15 * std.time.ns_per_s });
            defer res.release();
            try std.testing.expect(res.value() == .mutation);
            try std.testing.expect(res.value().mutation == .applied);
            return res.value().mutation.applied.version;
        }
    }.run;

    _ = try putDoc(a, c1, domain, "cat", cat_201, "put-c201", "{\"fields\":{\"title\":\"shard201\"}}");
    _ = try putDoc(a, c1, domain, "cat", cat_202, "put-c202", "{\"fields\":{\"title\":\"shard202\"}}");

    // 1. Healthy cross-shard write `art-ok -> cat_202`: immediate `at_least(write_version)`
    //    incoming join from Node 3 MUST observe `cat_202`.
    const ok_body = try std.fmt.allocPrint(a, "{{\"fields\":{{\"title\":\"ok\"}},\"references\":{{\"in_category\":[{{\"kind\":\"cat\",\"key\":\"{s}\"}}]}}}}", .{cat_202});
    defer a.free(ok_body);
    const t_ok = try putDoc(a, c1, domain, "art", "art-ok", "put-art-ok", ok_body);

    const cat_kinds = [_][]const u8{"cat"};
    const art_kinds = [_][]const u8{"art"};
    const incoming_plan = rels.Plan{
        .stages = &.{.{ .field = "in_category", .direction = .incoming, .target_kind = "art" }},
        .conditions = &.{.{ .exists = .{ .stage = 0 } }},
        .root = 0,
    };

    {
        var q: ?*sdk.Request = try sdk.Request.search(c3.environment(), .{
            .kinds = &cat_kinds,
            .query = .match_all,
            .relations = incoming_plan,
            .mode = .{ .at_least = t_ok },
            .limit = 16,
        }, 256 * 1024);
        defer if (q) |r| r.release();
        const r = try c3.callSync(&q, .{ .response_bytes = 512 * 1024, .deadline_ns = 15 * std.time.ns_per_s });
        defer r.release();
        try std.testing.expect(r.value() == .search);
        try std.testing.expectEqual(@as(usize, 1), r.value().search.hits.len);
        try std.testing.expectEqualStrings(cat_202, r.value().search.hits[0].key);
    }

    // 2. Stop Node 2 (`cat` Shard 201), write `art-off -> cat_201` on Node 1 (`T1`),
    //    and wait until its remote reverse batch is queued in `retry_remote_revs`.
    n2_opt.?.destroy();
    n2_opt = null;

    const off_body = try std.fmt.allocPrint(a, "{{\"fields\":{{\"title\":\"off\"}},\"references\":{{\"in_category\":[{{\"kind\":\"cat\",\"key\":\"{s}\"}}]}}}}", .{cat_201});
    defer a.free(off_body);
    const t1 = try putDoc(a, c1, domain, "art", "art-off", "put-art-off", off_body);

    // Wait for the foreground ship attempt to defer into `retry_remote_revs` / `resync_pending`.
    {
        const dl = std.Io.Clock.awake.now(io).nanoseconds + @as(i96, 10 * std.time.ns_per_s);
        while (true) {
            n1.rev.done_lock.lockUncancelable(io);
            const deferred = n1.rev.retry_remote_revs.items.len != 0 or n1.rev.resync_pending.count() != 0;
            n1.rev.done_lock.unlock(io);
            if (deferred) break;
            if (std.Io.Clock.awake.now(io).nanoseconds >= dl) return error.DeadlineExceeded;
            io.sleep(.fromMilliseconds(20), .awake) catch {};
        }
    }

    // Push the retry timer out so Node 2 can be restarted and reachable for reads
    // BEFORE `BRSHDREV` lands — isolating the exact `[T1, T2)` deferred-reverse window!
    n1.rev.done_lock.lockUncancelable(io);
    const future_ns = std.Io.Clock.awake.now(io).nanoseconds + @as(i96, 60 * std.time.ns_per_s);
    for (n1.rev.retry_remote_revs.items) |*rr| rr.next_retry_ns = future_ns;
    n1.rev.done_lock.unlock(io);

    n2_opt = try mkNode(root_env, tmp2.dir, 2, domain, loopback0, &meta_voters, &shard_specs, &creds, ingress_plan);
    try wirePeers(n1, n2_opt.?, n3);
    try n2_opt.?.awaitReady(10 * std.time.ns_per_s);

    // 3. Even though Node 2 (`Shard 201`) IS alive and reachable for normal reads,
    //    `BRSHDREV` for `(101 -> 201)` at `T1` is still deferred!
    //    - `.at_least(T1)` and `.fresh` relational queries from Node 3 MUST fail closed
    //      with `.unavailable` (`ReadUnavailable`) instead of silently missing `cat_201`!
    //    - Non-relational `.fresh` read on `art` MUST still succeed immediately!
    //    - `.nrt` relational query MUST NOT fail closed on the reverse barrier!
    for ([_]wire.types.Mode{ .{ .at_least = t1 }, .fresh }) |rm| {
        var q: ?*sdk.Request = try sdk.Request.search(c3.environment(), .{
            .kinds = &cat_kinds,
            .query = .match_all,
            .relations = incoming_plan,
            .mode = rm,
            .limit = 16,
        }, 256 * 1024);
        defer if (q) |r| r.release();
        const r = try c3.callSync(&q, .{ .response_bytes = 512 * 1024, .deadline_ns = 15 * std.time.ns_per_s });
        defer r.release();
        try std.testing.expect(r.value() == .failure);
        try std.testing.expectEqual(wire.types.Code.unavailable, r.value().failure.code);
    }

    {
        var q: ?*sdk.Request = try sdk.Request.search(c3.environment(), .{
            .kinds = &art_kinds,
            .query = .match_all,
            .mode = .fresh,
            .limit = 16,
        }, 256 * 1024);
        defer if (q) |r| r.release();
        const r = try c3.callSync(&q, .{ .response_bytes = 512 * 1024, .deadline_ns = 15 * std.time.ns_per_s });
        defer r.release();
        try std.testing.expect(r.value() == .search);
        try std.testing.expectEqual(@as(usize, 2), r.value().search.hits.len);
    }

    {
        var q: ?*sdk.Request = try sdk.Request.search(c3.environment(), .{
            .kinds = &cat_kinds,
            .query = .match_all,
            .relations = incoming_plan,
            .mode = .nrt,
            .limit = 16,
        }, 256 * 1024);
        defer if (q) |r| r.release();
        const r = try c3.callSync(&q, .{ .response_bytes = 512 * 1024, .deadline_ns = 15 * std.time.ns_per_s });
        defer r.release();
        try std.testing.expect(r.value() == .search);
    }

    // 4. Release the retry backoff so `BRSHDREV` commits on Shard 201 at `T2 > T1`,
    //    then verify `.at_least(T1)` (using exact `T1`!) advances past `T2` and returns BOTH cats!
    n1.rev.done_lock.lockUncancelable(io);
    for (n1.rev.retry_remote_revs.items) |*rr| rr.next_retry_ns = 0;
    if (n1.rev.retry_shard_backoff.getPtr(201)) |sb| sb.next_ns = 0;
    n1.rev.done_lock.unlock(io);
    reverse_coordinator.drainDueRetries(n1);

    {
        const dl = std.Io.Clock.awake.now(io).nanoseconds + @as(i96, 10 * std.time.ns_per_s);
        while (true) {
            n1.rev.done_lock.lockUncancelable(io);
            const drained = n1.rev.retry_remote_revs.items.len == 0 and
                n1.rev.resync_pending.count() == 0 and
                n1.rev.unacked_origins.count() == 0;
            n1.rev.done_lock.unlock(io);
            if (drained) break;
            if (std.Io.Clock.awake.now(io).nanoseconds >= dl) return error.DeadlineExceeded;
            io.sleep(.fromMilliseconds(20), .awake) catch {};
        }
    }

    {
        var q: ?*sdk.Request = try sdk.Request.search(c3.environment(), .{
            .kinds = &cat_kinds,
            .query = .match_all,
            .relations = incoming_plan,
            .mode = .{ .at_least = t1 },
            .limit = 16,
        }, 256 * 1024);
        defer if (q) |r| r.release();
        const r = try c3.callSync(&q, .{ .response_bytes = 512 * 1024, .deadline_ns = 15 * std.time.ns_per_s });
        defer r.release();
        try std.testing.expect(r.value() == .search);
        try std.testing.expectEqual(@as(usize, 2), r.value().search.hits.len);
        var saw_201 = false;
        var saw_202 = false;
        for (r.value().search.hits) |h| {
            if (std.mem.eql(u8, h.key, cat_201)) saw_201 = true;
            if (std.mem.eql(u8, h.key, cat_202)) saw_202 = true;
        }
        try std.testing.expect(saw_201 and saw_202);
    }
}


