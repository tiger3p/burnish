//! ClusterNode live E2E tests: online shard split/merge, schema evolution, topology freeze, and orphan recovery.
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

test "ClusterNode enforces domain management auth, preserves cross-shard reverse edges across begin_schema, and recovers schema/layout/membership after restart" {
    const sdk = @import("../../client.zig");
    const logical = @import("../../protocol/search/query.zig");
    const rels = @import("../../protocol/search/relations.zig");
    const a = std.testing.allocator;
    const io = std.testing.io;
    const domain: [16]u8 = @splat(0xCA);

    const root_env = try envs.Environment.create(a, io, null);
    defer root_env.destroy() catch unreachable;

    var item_schema = model_schema.Schema.init(a);
    defer item_schema.deinit();
    _ = try item_schema.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true });

    var cat_schema = model_schema.Schema.init(a);
    defer cat_schema.deinit();
    _ = try cat_schema.addField(.{ .name = "label", .type = .string, .indexed = true, .stored = true, .fast = true });

    const item_refs = [_]source_schema.Reference{.{ .name = "in_cat", .target_kind = "cat" }};
    const scoped_kinds = [_][]const u8{"item"};
    const sha = struct {
        fn h(s: []const u8) [32]u8 {
            var out: [32]u8 = undefined;
            std.crypto.hash.sha2.Sha256.hash(s, &out, .{});
            return out;
        }
    }.h;
    const creds = [_]gw_config.Credential{
        .{ .client = "admin", .token_sha256 = sha("admin-secret"), .kinds = null, .management = true },
        .{ .client = "writer", .token_sha256 = sha("writer-secret"), .kinds = null, .management = false },
        .{ .client = "scoped-mgr", .token_sha256 = sha("scoped-secret"), .kinds = &scoped_kinds, .management = true },
    };

    const v_item = [_]t.NodeId{ 1, 2, 3 };
    const v_cat = [_]t.NodeId{ 2, 3, 4 };
    const meta_voters = [_]t.NodeId{ 1, 2, 3 };
    const shard_specs = [_]ShardSpec{
        .{ .shard_id = 101, .kind = "item", .range_first = 0, .range_last = std.math.maxInt(u64), .voters = &v_item, .schema = &item_schema, .references = &item_refs },
        .{ .shard_id = 201, .kind = "cat", .range_first = 0, .range_last = std.math.maxInt(u64), .voters = &v_cat, .schema = &cat_schema },
    };

    var dirs: [4]std.testing.TmpDir = .{
        std.testing.tmpDir(.{}),
        std.testing.tmpDir(.{}),
        std.testing.tmpDir(.{}),
        std.testing.tmpDir(.{}),
    };
    defer for (&dirs) |*d| d.cleanup();

    const loopback0 = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
    const ingress_plan = ingress_mod.Plan{
        .listen = loopback0,
        .connections = 8,
        .call_budget = 16,
        .frame_bytes = 64 * 1024,
        .input_bytes = 1024 * 1024,
        .response_bytes = 1024 * 1024,
        .handshake_ns = 5 * std.time.ns_per_s,
        .drain_ns = 2 * std.time.ns_per_s,
        .certificate = "testdata/client-tls/localhost.pem",
        .private_key = "testdata/client-tls/localhost-key.pem",
        .certificate_bytes = 16 * 1024,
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
                        .transport => |f| s.err = f.cause,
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

    // Phase 1: Boot cluster, verify auth + cross-shard reverse-edge preservation + layout + membership.
    {
        var nodes: [4]?*ClusterNode = .{ null, null, null, null };
        defer for (nodes) |maybe| if (maybe) |n| n.destroy();

        for (0..4) |i| {
            nodes[i] = try ClusterNode.create(root_env, dirs[i].dir, .{
                .domain = domain,
                .node_id = i + 1,
                .peer_listen = loopback0,
                .meta_voters = &meta_voters,
                .shards = &shard_specs,
                .credentials = &creds,
                .ingress = ingress_plan,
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
        for (0..4) |i| {
            for (0..4) |j| {
                if (i == j) continue;
                try nodes[i].?.addPeer(j + 1, nodes[j].?.peerAddress());
            }
        }
        for (0..4) |i| try nodes[i].?.awaitReady(10 * std.time.ns_per_s);

        const connectClient = struct {
            fn open(a_: A, io_: std.Io, port: u16, dom: [16]u8, name: []const u8, secret: []const u8, ing: ingress_mod.Plan) !*sdk.Client {
                const c = try sdk.Client.create(a_, io_, .{
                    .endpoint = .{ .host = "127.0.0.1", .port = port, .server_name = "localhost" },
                    .trust = .{ .file = "testdata/client-tls/localhost.pem" },
                    .credential = secret,
                    .expected_domain = dom,
                    .expected_client = name,
                    .heap_bytes = 8 << 20,
                    .active_calls = 4,
                    .frame_bytes = ing.frame_bytes,
                    .worker_count = 1,
                    .stack_bytes = try sdk.Client.stackBytes(1),
                    .handshake_ns = 5 * std.time.ns_per_s,
                    .drain_ns = 5 * std.time.ns_per_s,
                    .certificate_bytes = ing.certificate_bytes,
                });
                errdefer {
                    c.close();
                    c.join() catch {};
                    c.destroy() catch {};
                }
                try c.awaitReady();
                return c;
            }
        }.open;

        const port0 = nodes[0].?.clientAddress().getPort();
        const admin = try connectClient(a, io, port0, domain, "admin", "admin-secret", ingress_plan);
        defer {
            admin.close();
            admin.join() catch {};
            admin.destroy() catch {};
        }

        // 1. Domain management auth rejects both `management = false` and `management = true, kinds != null`.
        const unauth_cases = [_]struct { name: []const u8, secret: []const u8 }{
            .{ .name = "writer", .secret = "writer-secret" },
            .{ .name = "scoped-mgr", .secret = "scoped-secret" },
        };
        for (unauth_cases) |uc| {
            const c = try connectClient(a, io, port0, domain, uc.name, uc.secret, ingress_plan);
            defer {
                c.close();
                c.join() catch {};
                c.destroy() catch {};
            }
            const o_id: [16]u8 = @splat(0x71);
            var req: ?*sdk.Request = try sdk.Request.handoff(c.environment(), .begin_owner, .{
                .domain = domain,
                .id = o_id,
                .scope = 101,
                .target = .{ .node = 2, .endpoint = .{ .host = "127.0.0.1", .port = nodes[1].?.clientAddress().getPort(), .server_name = "localhost" } },
            }, 64 * 1024);
            defer if (req) |r| r.release();
            const res = try Exchange.call(io, c, &req);
            defer res.release();
            try std.testing.expect(res.value() == .failure);
            try std.testing.expectEqual(sdk.protocol.types.Code.forbidden, res.value().failure.code);
        }

        // 2. `begin_owner` with mismatched `expected` returns `.stale`.
        {
            const stale_oid: [16]u8 = @splat(0x72);
            var req: ?*sdk.Request = try sdk.Request.handoff(admin.environment(), .begin_owner, .{
                .domain = domain,
                .id = stale_oid,
                .scope = 101,
                .expected = 9999,
                .target = .{ .node = 2, .endpoint = .{ .host = "127.0.0.1", .port = nodes[1].?.clientAddress().getPort(), .server_name = "localhost" } },
            }, 64 * 1024);
            defer if (req) |r| r.release();
            const res = try Exchange.call(io, admin, &req);
            defer res.release();
            try std.testing.expect(res.value() == .owner);
            try std.testing.expectEqual(wire.owner.Decision.stale, res.value().owner.decision);
            try std.testing.expectEqual(wire.owner.Phase.superseded, res.value().owner.phase);
        }

        // 3. Seed cross-shard entities: `cat:c1` (shard 201) and `item:i1 -> cat:c1` (shard 101).
        {
            var j1 = try sdk.protocol.json.Document.parse(a, "{\"fields\":{\"label\":\"science\"}}", .{ .nodes = 32, .depth = 8 });
            defer j1.deinit();
            var r1: ?*sdk.Request = try sdk.Request.mutation(admin.environment(), .{ .domain = domain, .operation = .put, .key = .{ .kind = "cat", .key = "c1" } }, "req-c1", &j1.value, 64 * 1024, .{ .nodes = 32, .depth = 8 });
            defer if (r1) |r| r.release();
            const res1 = try Exchange.call(io, admin, &r1);
            defer res1.release();
            try std.testing.expect(res1.value() == .mutation and res1.value().mutation == .applied);

            var j2 = try sdk.protocol.json.Document.parse(a, "{\"fields\":{\"title\":\"quantum physics\"},\"references\":{\"in_cat\":[{\"kind\":\"cat\",\"key\":\"c1\"}]}}", .{ .nodes = 64, .depth = 8 });
            defer j2.deinit();
            var r2: ?*sdk.Request = try sdk.Request.mutation(admin.environment(), .{ .domain = domain, .operation = .put, .key = .{ .kind = "item", .key = "i1" } }, "req-i1", &j2.value, 64 * 1024, .{ .nodes = 64, .depth = 8 });
            defer if (r2) |r| r.release();
            const res2 = try Exchange.call(io, admin, &r2);
            defer res2.release();
            try std.testing.expect(res2.value() == .mutation and res2.value().mutation == .applied);
        }

        const runJoin = struct {
            fn count(io_: std.Io, c: *sdk.Client, field: []const u8, value: []const u8) !u64 {
                const qnodes = [_]logical.Node{.{ .term = .{ .field = field, .value = value } }};
                const stages = [_]rels.Stage{.{ .field = "in_cat", .direction = .outgoing, .target_kind = "cat", .query = .{ .nodes = &qnodes, .root = 0 } }};
                const conds = [_]rels.Condition{.{ .exists = .{ .stage = 0 } }};
                const item_kinds = [_][]const u8{"item"};
                var qreq: ?*sdk.Request = try sdk.Request.search(c.environment(), .{
                    .kinds = &item_kinds,
                    .query = .match_all,
                    .relations = .{ .stages = &stages, .conditions = &conds, .root = 0 },
                    .mode = .fresh,
                    .limit = 10,
                }, 256 * 1024);
                defer if (qreq) |r| r.release();
                const qres = try Exchange.call(io_, c, &qreq);
                defer qres.release();
                try std.testing.expect(qres.value() == .search);
                return qres.value().search.count;
            }
        }.count;

        try std.testing.expectEqual(@as(u64, 1), try runJoin(io, admin, "label", "science"));

        // 4. Evolve `cat` schema (adding `tier = "gold"`): incoming cross-shard reverse edges survive.
        {
            var cat_v2 = model_schema.Schema.init(a);
            defer cat_v2.deinit();
            _ = try cat_v2.addField(.{ .name = "label", .type = .string, .indexed = true, .stored = true, .fast = true });
            _ = try cat_v2.addField(.{ .name = "tier", .type = .string, .indexed = true, .stored = true, .fast = true });

            const old_c = try nodes[0].?.retainSchema("cat");
            defer old_c.release();
            const next_c = try source_schema.Schema.create(nodes[0].?.native_env, "cat", &cat_v2, &.{});
            defer next_c.release();

            const def_tier = [_][]const u8{"gold"};
            var cdef = try schema_def.Definition.create(a, old_c, next_c, .{
                .fields = &.{
                    .{ .target = "label", .source = "label", .missing = .absent },
                    .{ .target = "tier", .source = null, .missing = .{ .value = &def_tier } },
                },
            });
            defer cdef.deinit();

            const cid: [16]u8 = @splat(0x73);
            var req: ?*sdk.Request = try sdk.Request.schema(admin.environment(), .begin_schema, .{
                .domain = domain,
                .id = cid,
                .definition = cdef.bytes,
            }, 256 * 1024);
            defer if (req) |r| r.release();
            const res = try Exchange.call(io, admin, &req);
            defer res.release();
            try std.testing.expect(res.value() == .schema);
            try std.testing.expectEqual(wire.schema.Decision.accepted, res.value().schema.decision);
            try std.testing.expectEqual(wire.schema.Phase.checkpointed, res.value().schema.phase);
        }

        try std.testing.expectEqual(@as(u64, 1), try runJoin(io, admin, "tier", "gold"));

        // 5. Evolve `item` schema dropping `in_cat` relation -> emits `BRSHDREV` removal delta -> EXISTS returns 0.
        {
            const old_i = try nodes[0].?.retainSchema("item");
            defer old_i.release();
            const next_i = try source_schema.Schema.create(nodes[0].?.native_env, "item", &item_schema, &.{});
            defer next_i.release();
            const dropped_rels = [_][]const u8{"in_cat"};
            var idef = try schema_def.Definition.create(a, old_i, next_i, .{
                .fields = &.{.{ .target = "title", .source = "title", .missing = .absent }},
                .drop_relations = &dropped_rels,
            });
            defer idef.deinit();

            const iid: [16]u8 = @splat(0x74);
            var req: ?*sdk.Request = try sdk.Request.schema(admin.environment(), .begin_schema, .{
                .domain = domain,
                .id = iid,
                .definition = idef.bytes,
            }, 256 * 1024);
            defer if (req) |r| r.release();
            const res = try Exchange.call(io, admin, &req);
            defer res.release();
            try std.testing.expect(res.value() == .schema);
            try std.testing.expectEqual(wire.schema.Phase.checkpointed, res.value().schema.phase);
        }
        try std.testing.expectEqual(@as(u64, 0), try runJoin(io, admin, "tier", "gold"));

        // 6. Migrate Shard 101 `{1,2,3} -> {2,3,4}` and expand Group 0 `{1,2,3} -> {1,2,3,4}` before restart.
        {
            const l_id: [16]u8 = @splat(0x75);
            const v234 = [_]u64{ 2, 3, 4 };
            const parts = [_]wire.layout.Partition{.{ .scope = 101, .nodes = &v234 }};
            var lreq: ?*sdk.Request = try sdk.Request.layout(admin.environment(), .begin_layout, .{
                .domain = domain,
                .id = l_id,
                .operation = .{ .rebalance = &parts },
            }, 64 * 1024);
            defer if (lreq) |r| r.release();
            const lres = try Exchange.call(io, admin, &lreq);
            defer lres.release();
            try std.testing.expect(lres.value() == .layout and lres.value().layout.phase == .completed);

            const m_id: [16]u8 = @splat(0x76);
            const v1234 = [_]u64{ 1, 2, 3, 4 };
            var mreq: ?*sdk.Request = try sdk.Request.membership(admin.environment(), .begin_membership, .{
                .domain = domain,
                .id = m_id,
                .voters = &v1234,
                .learners = &.{},
            }, 64 * 1024);
            defer if (mreq) |r| r.release();
            const mres = try Exchange.call(io, admin, &mreq);
            defer mres.release();
            try std.testing.expect(mres.value() == .membership and mres.value().membership.decision == .accepted);
        }
    }

    // Phase 2: Full 4-node restart using original bootstrap Plan.
    {
        var nodes: [4]?*ClusterNode = .{ null, null, null, null };
        defer for (nodes) |maybe| if (maybe) |n| n.destroy();

        for (0..4) |i| {
            nodes[i] = try ClusterNode.create(root_env, dirs[i].dir, .{
                .domain = domain,
                .node_id = i + 1,
                .peer_listen = loopback0,
                .meta_voters = &meta_voters,
                .shards = &shard_specs,
                .credentials = &creds,
                .ingress = ingress_plan,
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
        for (0..4) |i| {
            for (0..4) |j| {
                if (i == j) continue;
                try nodes[i].?.addPeer(j + 1, nodes[j].?.peerAddress());
            }
        }
        for (0..4) |i| try nodes[i].?.awaitReady(10 * std.time.ns_per_s);

        try std.testing.expectEqual(@as(usize, 0), nodes[0].?.metrics().mounted_shard_groups);
        try std.testing.expectEqual(@as(usize, 2), nodes[3].?.metrics().mounted_shard_groups);
        nodes[3].?.raft_lock.lockUncancelable(io);
        const n4_meta = nodes[3].?.raft_host.groups.contains(t.meta_group);
        nodes[3].?.raft_lock.unlock(io);
        try std.testing.expect(n4_meta);

        const admin = try sdk.Client.create(a, io, .{
            .endpoint = .{ .host = "127.0.0.1", .port = nodes[0].?.clientAddress().getPort(), .server_name = "localhost" },
            .trust = .{ .file = "testdata/client-tls/localhost.pem" },
            .credential = "admin-secret",
            .expected_domain = domain,
            .expected_client = "admin",
            .heap_bytes = 8 << 20,
            .active_calls = 4,
            .frame_bytes = ingress_plan.frame_bytes,
            .worker_count = 1,
            .stack_bytes = try sdk.Client.stackBytes(1),
            .handshake_ns = 5 * std.time.ns_per_s,
            .drain_ns = 5 * std.time.ns_per_s,
            .certificate_bytes = ingress_plan.certificate_bytes,
        });
        defer {
            admin.close();
            admin.join() catch {};
            admin.destroy() catch {};
        }
        try admin.awaitReady();

        const cat_kinds = [_][]const u8{"cat"};
        var qreq: ?*sdk.Request = try sdk.Request.search(admin.environment(), .{
            .kinds = &cat_kinds,
            .query = .{ .term = .{ .field = "tier", .value = "gold" } },
            .mode = .fresh,
            .limit = 10,
        }, 256 * 1024);
        defer if (qreq) |r| r.release();
        const qres = try Exchange.call(io, admin, &qreq);
        defer qres.release();
        try std.testing.expect(qres.value() == .search);
        try std.testing.expectEqual(@as(u64, 1), qres.value().search.count);
    }
}

test "ClusterNode recovers committed transition_topology across both meta.ckpt and WAL-only restarts without resurrecting retired shards" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    const sdk = @import("../../client.zig");
    const max_u64 = std.math.maxInt(u64);
    const mid: u64 = 0x7fff_ffff_ffff_ffff;

    const root_env = try envs.Environment.create(a, io, null);
    defer root_env.destroy() catch unreachable;

    const domain: [16]u8 = @splat(0xD3);
    const creds = [_]gw_config.Credential{.{
        .client = "api-client",
        .token_sha256 = testTokenHash(),
        .management = true,
    }};
    var raw_schema = model_schema.Schema.init(a);
    defer raw_schema.deinit();
    _ = try raw_schema.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true });
    const voters = [_]t.NodeId{1};
    // Original bootstrap plan has ONLY shard 101 covering [0..max_u64].
    const shard_specs = [_]ShardSpec{
        .{ .shard_id = 101, .kind = "doc", .range_first = 0, .range_last = max_u64, .voters = &voters, .schema = &raw_schema },
    };

    var dir = std.testing.tmpDir(.{});
    defer dir.cleanup();
    var crash_dir = std.testing.tmpDir(.{});
    defer crash_dir.cleanup();

    const loopback0 = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
    const ingress_plan = ingress_mod.Plan{
        .listen = loopback0,
        .certificate = "testdata/client-tls/localhost.pem",
        .private_key = "testdata/client-tls/localhost-key.pem",
        .connections = 4,
        .call_budget = 8,
        .frame_bytes = 64 * 1024,
        .input_bytes = 512 * 1024,
        .response_bytes = 512 * 1024,
        .handshake_ns = 5 * std.time.ns_per_s,
        .drain_ns = 5 * std.time.ns_per_s,
        .certificate_bytes = 64 * 1024,
    };

    const Exchange = struct {
        fn call(io_: std.Io, client_: *sdk.Client, req: *?*sdk.Request) !*sdk.Result {
            const Ctx = struct {
                io: std.Io,
                done: std.Io.Event = .unset,
                res: ?*sdk.Result = null,
                err: ?anyerror = null,
                fn completed(ptr: *anyopaque, v: sdk.Completion) void {
                    const self: *@This() = @ptrCast(@alignCast(ptr));
                    switch (v) {
                        .result => |r| self.res = r,
                        .transport => self.err = error.TransportFailed,
                    }
                }
                fn closed(ptr: *anyopaque, _: sdk.Ticket) void {
                    const self: *@This() = @ptrCast(@alignCast(ptr));
                    self.done.set(self.io);
                }
            };
            var ctx = Ctx{ .io = io_ };
            _ = try client_.submit(req, .{ .response_bytes = 512 * 1024, .deadline_ns = 15 * std.time.ns_per_s }, .{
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
        fn open(alloc: A, io_: std.Io, port: u16, dom: [16]u8, ip: ingress_mod.Plan) !*sdk.Client {
            const client_ = try sdk.Client.create(alloc, io_, .{
                .endpoint = .{ .host = "127.0.0.1", .port = port, .server_name = "localhost" },
                .trust = .{ .file = "testdata/client-tls/localhost.pem" },
                .credential = "test-secret",
                .expected_domain = dom,
                .expected_client = "api-client",
                .heap_bytes = 4 << 20,
                .active_calls = 4,
                .frame_bytes = ip.frame_bytes,
                .worker_count = 1,
                .stack_bytes = try sdk.Client.stackBytes(1),
                .handshake_ns = 5 * std.time.ns_per_s,
                .drain_ns = 5 * std.time.ns_per_s,
                .certificate_bytes = ip.certificate_bytes,
            });
            errdefer {
                client_.close();
                client_.join() catch {};
                client_.destroy() catch {};
            }
            try client_.awaitReady();
            return client_;
        }
    }.open;

    var expected_rev: [32]u8 = undefined;
    var expected_epoch: u64 = 0;

    // Phase 1: Boot with bootstrap shard 101 and commit `transition_topology` splitting 101 -> {201, 202}.
    {
        const node = try ClusterNode.create(root_env, dir.dir, .{
            .domain = domain,
            .node_id = 1,
            .peer_listen = loopback0,
            .meta_voters = &voters,
            .shards = &shard_specs,
            .credentials = &creds,
            .ingress = ingress_plan,
            .cpu_workers = 2,
            .data_heap_bytes = 32 * 1024 * 1024,
            .control_heap_bytes = 32 * 1024 * 1024,
            .native_heap_bytes = 32 * 1024 * 1024,
            .wal_segment_bytes = 256 * 1024,
            .body_part_bytes = 64 * 1024,
            .checkpoint_wal_bytes = 1024 * 1024,
            .tick_ms = 10,
        });
        defer node.destroy();
        try node.awaitReady(5 * std.time.ns_per_s);

        const cmd = try meta_state.encodeCommand(a, .{ .transition_topology = .{
            .expected_topology_epoch = 0,
            .remove_shards = &.{101},
            .add_placements = &.{
                .{ .shard_id = 201, .kind = "doc", .range_first = 0, .range_last = mid, .voters = &voters, .epoch = 2 },
                .{ .shard_id = 202, .kind = "doc", .range_first = mid + 1, .range_last = max_u64, .voters = &voters, .epoch = 2 },
            },
        } });
        defer cmd.release();
        try cluster_control.submitToMetaLeader(node, cmd, 5 * std.time.ns_per_s);

        {
            node.raft_lock.lockUncancelable(io);
            defer node.raft_lock.unlock(io);
            try std.testing.expect(!node.meta.placements.contains(101));
            try std.testing.expect(node.meta.placements.contains(201));
            try std.testing.expect(node.meta.placements.contains(202));
            expected_epoch = node.meta.topology_epoch;
            expected_rev = try node.meta.topologyDigest(a);

            // Snapshot uncompacted `wal/` into `crash_dir/wal/` WITHOUT `meta.ckpt` BEFORE
            // graceful `node.destroy()` checkpoints and compacts Group 0 WAL.
            var src_wal = try dir.dir.openDir(io, "wal", .{ .iterate = true });
            defer src_wal.close(io);
            var dst_wal = try crash_dir.dir.createDirPathOpen(io, "wal", .{});
            defer dst_wal.close(io);
            var it = src_wal.iterate();
            while (try it.next(io)) |entry| {
                if (entry.kind != .file) continue;
                try src_wal.copyFile(entry.name, dst_wal, entry.name, io, .{});
            }
        }
    }

    // Phase 2A: Restart WITH `meta.ckpt` present using original bootstrap `plan.shards = &.{101}`.
    // Retired shard 101 MUST NOT be resurrected alongside {201, 202}.
    {
        const node = try ClusterNode.create(root_env, dir.dir, .{
            .domain = domain,
            .node_id = 1,
            .peer_listen = loopback0,
            .meta_voters = &voters,
            .shards = &shard_specs,
            .credentials = &creds,
            .ingress = ingress_plan,
            .cpu_workers = 2,
            .data_heap_bytes = 32 * 1024 * 1024,
            .control_heap_bytes = 32 * 1024 * 1024,
            .native_heap_bytes = 32 * 1024 * 1024,
            .wal_segment_bytes = 256 * 1024,
            .body_part_bytes = 64 * 1024,
            .checkpoint_wal_bytes = 1024 * 1024,
            .tick_ms = 10,
        });
        defer node.destroy();
        try node.awaitReady(5 * std.time.ns_per_s);

        try std.testing.expectEqual(@as(usize, 2), node.metrics().mounted_shard_groups);
        {
            node.raft_lock.lockUncancelable(io);
            defer node.raft_lock.unlock(io);
            try std.testing.expectEqual(@as(usize, 2), node.meta.placements.count());
            try std.testing.expect(!node.meta.placements.contains(101));
            try std.testing.expect(node.meta.placements.contains(201));
            try std.testing.expect(node.meta.placements.contains(202));
            try std.testing.expectEqual(expected_epoch, node.meta.topology_epoch);
            try node.meta.validateRangeCoverageForKind("doc");
        }

        const c = try mkClient(a, io, node.clientAddress().getPort(), domain, ingress_plan);
        defer {
            c.close();
            c.join() catch {};
            c.destroy() catch {};
        }
        var rreq: ?*sdk.Request = try sdk.Request.routes(c.environment(), @splat(0));
        defer if (rreq) |r| r.release();
        const rres = try Exchange.call(io, c, &rreq);
        defer rres.release();
        try std.testing.expect(rres.value() == .routes);
        try std.testing.expectEqual(@as(usize, 2), rres.value().routes.routes.len);
        try std.testing.expectEqualSlices(u8, &expected_rev, &rres.value().routes.revision);
    }

    // Phase 2B: Recover from `crash_dir` (uncompacted Group 0 WAL ONLY, zero `meta.ckpt`).
    // Bootstrap seedPlacement MUST run before Group 0 WAL replay so `transition_topology`
    // deterministically transitions {101} -> {201, 202} with identical topology_epoch & revision.
    {
        const node = try ClusterNode.create(root_env, crash_dir.dir, .{
            .domain = domain,
            .node_id = 1,
            .peer_listen = loopback0,
            .meta_voters = &voters,
            .shards = &shard_specs,
            .credentials = &creds,
            .ingress = ingress_plan,
            .cpu_workers = 2,
            .data_heap_bytes = 32 * 1024 * 1024,
            .control_heap_bytes = 32 * 1024 * 1024,
            .native_heap_bytes = 32 * 1024 * 1024,
            .wal_segment_bytes = 256 * 1024,
            .body_part_bytes = 64 * 1024,
            .checkpoint_wal_bytes = 1024 * 1024,
            .tick_ms = 10,
        });
        defer node.destroy();
        try node.awaitReady(5 * std.time.ns_per_s);

        try std.testing.expectEqual(@as(usize, 2), node.metrics().mounted_shard_groups);
        {
            node.raft_lock.lockUncancelable(io);
            defer node.raft_lock.unlock(io);
            try std.testing.expectEqual(@as(usize, 2), node.meta.placements.count());
            try std.testing.expect(!node.meta.placements.contains(101));
            try std.testing.expect(node.meta.placements.contains(201));
            try std.testing.expect(node.meta.placements.contains(202));
            try std.testing.expectEqual(expected_epoch, node.meta.topology_epoch);
            try node.meta.validateRangeCoverageForKind("doc");
        }

        const c = try mkClient(a, io, node.clientAddress().getPort(), domain, ingress_plan);
        defer {
            c.close();
            c.join() catch {};
            c.destroy() catch {};
        }
        var rreq: ?*sdk.Request = try sdk.Request.routes(c.environment(), @splat(0));
        defer if (rreq) |r| r.release();
        const rres = try Exchange.call(io, c, &rreq);
        defer rres.release();
        try std.testing.expect(rres.value() == .routes);
        try std.testing.expectEqual(@as(usize, 2), rres.value().routes.routes.len);
        try std.testing.expectEqualSlices(u8, &expected_rev, &rres.value().routes.revision);
    }
}

test "ClusterNode online zero-downtime 4-node RF=3 shard split (1->2) and merge (2->1) preserve search, relations, dangling targets, idempotency, cursor invalidation, and restart recovery" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    const sdk = @import("../../client.zig");
    const max_u64 = std.math.maxInt(u64);
    const mid: u64 = 0x7fff_ffff_ffff_ffff;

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
    _ = try art_schema.addField(.{ .name = "tag", .type = .string, .indexed = true, .stored = true, .fast = true });
    const art_refs = [_]source_schema.Reference{
        .{ .name = "by_author", .target_kind = "author" },
        .{ .name = "parent", .target_kind = "art" },
    };

    var author_schema = model_schema.Schema.init(a);
    defer author_schema.deinit();
    _ = try author_schema.addField(.{ .name = "name", .type = .text, .indexed = true, .stored = true });
    const author_refs = [_]source_schema.Reference{
        .{ .name = "featured", .target_kind = "art" },
    };

    const domain: [16]u8 = @splat(0xD4);
    const creds = [_]gw_config.Credential{.{
        .client = "admin",
        .token_sha256 = testTokenHash(),
        .management = true,
    }};
    const meta_voters = [_]t.NodeId{ 1, 2, 3 };
    const art_voters_init = [_]t.NodeId{ 1, 2, 3 };
    const author_voters = [_]t.NodeId{ 1, 2, 4 };
    const left_voters = [_]t.NodeId{ 1, 2, 3 };
    const right_voters = [_]t.NodeId{ 2, 3, 4 };
    const merged_voters = [_]t.NodeId{ 1, 3, 4 };

    const shard_specs = [_]ShardSpec{
        .{ .shard_id = 101, .kind = "art", .range_first = 0, .range_last = max_u64, .voters = &art_voters_init, .schema = &art_schema, .references = &art_refs },
        .{ .shard_id = 201, .kind = "author", .range_first = 0, .range_last = max_u64, .voters = &author_voters, .schema = &author_schema, .references = &author_refs },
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
        fn call(io_: std.Io, client_: *sdk.Client, req: *?*sdk.Request) !*sdk.Result {
            const Ctx = struct {
                io: std.Io,
                done: std.Io.Event = .unset,
                res: ?*sdk.Result = null,
                err: ?anyerror = null,
                fn completed(ptr: *anyopaque, v: sdk.Completion) void {
                    const self: *@This() = @ptrCast(@alignCast(ptr));
                    switch (v) {
                        .result => |r| self.res = r,
                        .transport => |f| self.err = f.cause,
                    }
                }
                fn closed(ptr: *anyopaque, _: sdk.Ticket) void {
                    const self: *@This() = @ptrCast(@alignCast(ptr));
                    self.done.set(self.io);
                }
            };
            var ctx = Ctx{ .io = io_ };
            _ = try client_.submit(req, .{ .response_bytes = 512 * 1024, .deadline_ns = 30 * std.time.ns_per_s }, .{
                .context = &ctx,
                .completed = Ctx.completed,
                .closed = Ctx.closed,
            });
            ctx.done.waitUncancelable(io_);
            if (ctx.err) |e| return e;
            return ctx.res.?;
        }
    };

    const ClusterHelper = struct {
        fn boot(
            root_env_: *envs.Environment,
            dirs_: *[4]std.testing.TmpDir,
            dom: [16]u8,
            mv: []const t.NodeId,
            specs: []const ShardSpec,
            cs: []const gw_config.Credential,
            ip: ingress_mod.Plan,
            lo: std.Io.net.IpAddress,
        ) ![4]*ClusterNode {
            var nodes: [4]?*ClusterNode = .{ null, null, null, null };
            errdefer for (nodes) |maybe| if (maybe) |n| n.destroy();
            for (0..4) |i| {
                nodes[i] = try ClusterNode.create(root_env_, dirs_[i].dir, .{
                    .domain = dom,
                    .node_id = i + 1,
                    .peer_listen = lo,
                    .meta_voters = mv,
                    .shards = specs,
                    .credentials = cs,
                    .ingress = ip,
                    .cpu_workers = 2,
                    .data_heap_bytes = 64 * 1024 * 1024,
                    .control_heap_bytes = 64 * 1024 * 1024,
                    .native_heap_bytes = 64 * 1024 * 1024,
                    .wal_segment_bytes = 256 * 1024,
                    .body_part_bytes = 64 * 1024,
                    .checkpoint_wal_bytes = 1024 * 1024,
                    .tick_ms = 10,
                });
            }
            for (0..4) |i| {
                for (0..4) |j| {
                    if (i != j) try nodes[i].?.addPeer(j + 1, nodes[j].?.peerAddress());
                }
            }
            for (0..4) |i| try nodes[i].?.awaitReady(10 * std.time.ns_per_s);
            return .{ nodes[0].?, nodes[1].?, nodes[2].?, nodes[3].? };
        }

        fn openClient(alloc: A, io_: std.Io, port: u16, dom: [16]u8, ip: ingress_mod.Plan) !*sdk.Client {
            const c = try sdk.Client.create(alloc, io_, .{
                .endpoint = .{ .host = "127.0.0.1", .port = port, .server_name = "localhost" },
                .trust = .{ .file = "testdata/client-tls/localhost.pem" },
                .credential = "test-secret",
                .expected_domain = dom,
                .expected_client = "admin",
                .heap_bytes = 8 << 20,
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
    };

    // Pick deterministic keys that land strictly in Left [0..mid] and Right [mid+1..max_u64].
    var left_keys: [10][24]u8 = undefined;
    var left_lens: [10]usize = undefined;
    var right_keys: [10][24]u8 = undefined;
    var right_lens: [10]usize = undefined;
    var l_found: usize = 0;
    var r_found: usize = 0;
    var probe_i: usize = 0;
    while (l_found < 10 or r_found < 10) : (probe_i += 1) {
        var kb: [24]u8 = undefined;
        const ks = std.fmt.bufPrint(&kb, "art-k-{d}", .{probe_i}) catch unreachable;
        const h = try shard_split.entityKeyHash("art", ks);
        if (h <= mid and l_found < 10) {
            @memcpy(left_keys[l_found][0..ks.len], ks);
            left_lens[l_found] = ks.len;
            l_found += 1;
        } else if (h > mid and r_found < 10) {
            @memcpy(right_keys[r_found][0..ks.len], ks);
            right_lens[r_found] = ks.len;
            r_found += 1;
        }
    }
    const left0 = left_keys[0][0..left_lens[0]];
    const right0 = right_keys[0][0..right_lens[0]];

    const rels = @import("../../protocol/search/relations.zig");
    const art_kinds = [_][]const u8{"art"};
    const author_kinds = [_][]const u8{"author"};
    const rel_art_from_author = rels.Plan{
        .stages = &.{.{
            .direction = .incoming,
            .field = "featured",
            .target_kind = "author",
        }},
        .conditions = &.{.{ .exists = .{ .stage = 0 } }},
        .root = 0,
    };
    const rel_art_to_author = rels.Plan{
        .stages = &.{.{
            .direction = .outgoing,
            .field = "by_author",
            .target_kind = "author",
            .query = .{ .nodes = &.{.{ .term = .{ .field = "name", .value = "ada" } }}, .root = 0 },
        }},
        .conditions = &.{.{ .exists = .{ .stage = 0 } }},
        .root = 0,
    };
    const rel_art_self_parent = rels.Plan{
        .stages = &.{.{
            .direction = .incoming,
            .field = "parent",
            .target_kind = "art",
        }},
        .conditions = &.{.{ .exists = .{ .stage = 0 } }},
        .root = 0,
    };

    var left0_incarnation: [32]u8 = @splat(0);
    var left0_revision: [32]u8 = @splat(0);
    var post_split_rev: [32]u8 = @splat(0);
    var post_merge_rev: [32]u8 = @splat(0);
    var concurrent_authors_written: u64 = 0;
    var concurrent_split_arts: u64 = 0;
    var concurrent_merge_arts: u64 = 0;
    var pre_crash_502_term: u64 = 0;

    // =========================================================================
    // Phase 1: Boot 4-node RF=3 cluster, populate docs + relations + dangling target,
    //          run online `1 -> 2` Split under concurrent searches & cross-shard writes!
    // =========================================================================
    {
        const nodes = try ClusterHelper.boot(root_env, &dirs, domain, &meta_voters, &shard_specs, &creds, ingress_plan, loopback0);
        defer for (nodes) |n| n.destroy();

        const c1 = try ClusterHelper.openClient(a, io, nodes[0].clientAddress().getPort(), domain, ingress_plan);
        defer {
            c1.close();
            c1.join() catch {};
            c1.destroy() catch {};
        }
        const c4 = try ClusterHelper.openClient(a, io, nodes[3].clientAddress().getPort(), domain, ingress_plan);
        defer {
            c4.close();
            c4.join() catch {};
            c4.destroy() catch {};
        }

        // Write `author-ada` referencing `left0`, `right0`, and a dangling `art-dangling`!
        {
            var body_buf: [256]u8 = undefined;
            const b = std.fmt.bufPrint(
                &body_buf,
                "{{\"fields\":{{\"name\":\"ada lovelace\"}},\"references\":{{\"featured\":[{{\"kind\":\"art\",\"key\":\"{s}\"}},{{\"kind\":\"art\",\"key\":\"{s}\"}},{{\"kind\":\"art\",\"key\":\"art-dangling\"}}]}}}}",
                .{ left0, right0 },
            ) catch unreachable;
            var j = try sdk.protocol.json.Document.parse(a, b, .{ .nodes = 64, .depth = 8 });
            defer j.deinit();
            var req: ?*sdk.Request = try sdk.Request.mutation(c1.environment(), .{ .domain = domain, .operation = .put, .key = .{ .kind = "author", .key = "author-ada" } }, "req-author-ada", &j.value, 64 * 1024, .{ .nodes = 64, .depth = 8 });
            defer if (req) |r| r.release();
            const res = try Exchange.call(io, c1, &req);
            defer res.release();
            try std.testing.expect(res.value() == .mutation and res.value().mutation == .applied);
        }

        // Write 10 left + 10 right `art` docs (`right0` references `left0` via `parent` -> becomes cross-child self-kind edge!).
        for (0..10) |i| {
            const lk = left_keys[i][0..left_lens[i]];
            var rid_b: [32]u8 = undefined;
            const rid = std.fmt.bufPrint(&rid_b, "rid-left-{d}", .{i}) catch unreachable;
            var body_b: [256]u8 = undefined;
            const b = std.fmt.bufPrint(&body_b, "{{\"fields\":{{\"title\":\"burnish split left {d}\",\"tag\":\"L\"}},\"references\":{{\"by_author\":[{{\"kind\":\"author\",\"key\":\"author-ada\"}}]}}}}", .{i}) catch unreachable;
            var j = try sdk.protocol.json.Document.parse(a, b, .{ .nodes = 64, .depth = 8 });
            defer j.deinit();
            var req: ?*sdk.Request = try sdk.Request.mutation(c1.environment(), .{ .domain = domain, .operation = .put, .key = .{ .kind = "art", .key = lk } }, rid, &j.value, 64 * 1024, .{ .nodes = 64, .depth = 8 });
            defer if (req) |r| r.release();
            const res = try Exchange.call(io, c1, &req);
            defer res.release();
            try std.testing.expect(res.value() == .mutation and res.value().mutation == .applied);
            if (i == 0) {
                left0_incarnation = res.value().mutation.applied.entity.incarnation;
                left0_revision = res.value().mutation.applied.entity.revision;
            }
        }
        for (0..10) |i| {
            const rk = right_keys[i][0..right_lens[i]];
            var rid_b: [32]u8 = undefined;
            const rid = std.fmt.bufPrint(&rid_b, "rid-right-{d}", .{i}) catch unreachable;
            var body_b: [256]u8 = undefined;
            const b = if (i == 0)
                std.fmt.bufPrint(&body_b, "{{\"fields\":{{\"title\":\"burnish split right {d}\",\"tag\":\"R\"}},\"references\":{{\"by_author\":[{{\"kind\":\"author\",\"key\":\"author-ada\"}}],\"parent\":[{{\"kind\":\"art\",\"key\":\"{s}\"}}]}}}}", .{ i, left0 }) catch unreachable
            else
                std.fmt.bufPrint(&body_b, "{{\"fields\":{{\"title\":\"burnish split right {d}\",\"tag\":\"R\"}},\"references\":{{\"by_author\":[{{\"kind\":\"author\",\"key\":\"author-ada\"}}]}}}}", .{i}) catch unreachable;
            var j = try sdk.protocol.json.Document.parse(a, b, .{ .nodes = 64, .depth = 8 });
            defer j.deinit();
            var req: ?*sdk.Request = try sdk.Request.mutation(c1.environment(), .{ .domain = domain, .operation = .put, .key = .{ .kind = "art", .key = rk } }, rid, &j.value, 64 * 1024, .{ .nodes = 64, .depth = 8 });
            defer if (req) |r| r.release();
            const res = try Exchange.call(io, c1, &req);
            defer res.release();
            try std.testing.expect(res.value() == .mutation and res.value().mutation == .applied);
        }

        // Open PageStore cursor (Page 1, limit=3) on non-Meta-voter Node 4 BEFORE split.
        var cursor_buf: [64]u8 = undefined;
        var cursor_len: usize = 0;
        {
            var qreq: ?*sdk.Request = try sdk.Request.search(c4.environment(), .{
                .kinds = &art_kinds,
                .query = .{ .term = .{ .field = "title", .value = "burnish" } },
                .mode = .fresh,
                .limit = 3,
                .page = .{ .lifetime_ns = 30 * std.time.ns_per_s },
            }, 256 * 1024);
            defer if (qreq) |r| r.release();
            const qres = try Exchange.call(io, c4, &qreq);
            defer qres.release();
            try std.testing.expect(qres.value() == .search);
            try std.testing.expectEqual(@as(u64, 20), qres.value().search.count);
            const cur = qres.value().search.page.?.cursor;
            @memcpy(cursor_buf[0..cur.len], cur);
            cursor_len = cur.len;
        }

        // Capture current routes digest as CAS token.
        var init_rev: [32]u8 = undefined;
        {
            var rreq: ?*sdk.Request = try sdk.Request.routes(c1.environment(), @splat(0));
            defer if (rreq) |r| r.release();
            const rres = try Exchange.call(io, c1, &rreq);
            defer rres.release();
            try std.testing.expect(rres.value() == .routes);
            try std.testing.expectEqual(@as(usize, 2), rres.value().routes.routes.len);
            init_rev = rres.value().routes.revision;
        }

        // Spawn concurrent `.fresh`+`.nrt` reader on Node 4, concurrent cross-shard `author -> art`
        // writer, AND concurrent `art` writer directly targeting the splitting kind during Split!
        var stop_bg = std.atomic.Value(bool).init(false);
        var bg_read_ok = std.atomic.Value(u64).init(0);
        var bg_nrt_ok = std.atomic.Value(u64).init(0);
        var bg_read_err = std.atomic.Value(u64).init(0);
        var bg_author_ok = std.atomic.Value(u64).init(0);
        var bg_art_ok = std.atomic.Value(u64).init(0);
        const BgReader = struct {
            io_: std.Io,
            c: *sdk.Client,
            stop: *std.atomic.Value(bool),
            ok: *std.atomic.Value(u64),
            nrt_ok: *std.atomic.Value(u64),
            errs: *std.atomic.Value(u64),
            fn run(ctx: *@This()) void {
                const ks = [_][]const u8{"art"};
                var iter: usize = 0;
                while (!ctx.stop.load(.acquire)) : (iter += 1) {
                    const use_nrt = (iter % 2 == 1);
                    var req: ?*sdk.Request = sdk.Request.search(ctx.c.environment(), .{
                        .kinds = &ks,
                        .query = .{ .term = .{ .field = "title", .value = "burnish" } },
                        .mode = if (use_nrt) .nrt else .fresh,
                        .limit = 5,
                    }, 256 * 1024) catch {
                        _ = ctx.errs.fetchAdd(1, .monotonic);
                        break;
                    };
                    defer if (req) |r| r.release();
                    if (Exchange.call(ctx.io_, ctx.c, &req)) |res| {
                        defer res.release();
                        if (res.value() == .search and res.value().search.count >= 20) {
                            _ = ctx.ok.fetchAdd(1, .monotonic);
                            if (use_nrt) _ = ctx.nrt_ok.fetchAdd(1, .monotonic);
                        } else {
                            _ = ctx.errs.fetchAdd(1, .monotonic);
                        }
                    } else |_| {
                        _ = ctx.errs.fetchAdd(1, .monotonic);
                    }
                }
            }
        };
        const BgAuthorWriter = struct {
            alloc: A,
            io_: std.Io,
            c: *sdk.Client,
            dom: [16]u8,
            target_art: []const u8,
            stop: *std.atomic.Value(bool),
            written: *std.atomic.Value(u64),
            fn run(ctx: *@This()) void {
                var idx: usize = 0;
                while (!ctx.stop.load(.acquire) and idx < 6) : (idx += 1) {
                    var kb: [32]u8 = undefined;
                    const key = std.fmt.bufPrint(&kb, "author-bg-{d}", .{idx}) catch break;
                    var bb: [256]u8 = undefined;
                    const body = std.fmt.bufPrint(&bb, "{{\"fields\":{{\"name\":\"bg author {d}\"}},\"references\":{{\"featured\":[{{\"kind\":\"art\",\"key\":\"{s}\"}}]}}}}", .{ idx, ctx.target_art }) catch break;
                    var j = sdk.protocol.json.Document.parse(ctx.alloc, body, .{ .nodes = 64, .depth = 8 }) catch break;
                    defer j.deinit();
                    var req: ?*sdk.Request = sdk.Request.mutation(ctx.c.environment(), .{ .domain = ctx.dom, .operation = .put, .key = .{ .kind = "author", .key = key } }, key, &j.value, 64 * 1024, .{ .nodes = 64, .depth = 8 }) catch break;
                    defer if (req) |r| r.release();
                    if (Exchange.call(ctx.io_, ctx.c, &req)) |res| {
                        defer res.release();
                        if (res.value() == .mutation and res.value().mutation == .applied) {
                            _ = ctx.written.fetchAdd(1, .monotonic);
                        }
                    } else |_| {}
                }
            }
        };
        const BgArtWriter = struct {
            alloc: A,
            io_: std.Io,
            c: *sdk.Client,
            dom: [16]u8,
            prefix: []const u8,
            stop: *std.atomic.Value(bool),
            written: *std.atomic.Value(u64),
            fn run(ctx: *@This()) void {
                var idx: usize = 0;
                while (!ctx.stop.load(.acquire) and idx < 8) {
                    var kb: [48]u8 = undefined;
                    const key = std.fmt.bufPrint(&kb, "{s}-{d}", .{ ctx.prefix, idx }) catch break;
                    var bb: [256]u8 = undefined;
                    const body = std.fmt.bufPrint(&bb, "{{\"fields\":{{\"title\":\"burnish live {s} {d}\",\"tag\":\"W\"}},\"references\":{{\"by_author\":[{{\"kind\":\"author\",\"key\":\"author-ada\"}}]}}}}", .{ ctx.prefix, idx }) catch break;
                    var j = sdk.protocol.json.Document.parse(ctx.alloc, body, .{ .nodes = 64, .depth = 8 }) catch break;
                    defer j.deinit();
                    var retries: usize = 0;
                    var committed = false;
                    while (retries < 12) : (retries += 1) {
                        var req: ?*sdk.Request = sdk.Request.mutation(ctx.c.environment(), .{ .domain = ctx.dom, .operation = .put, .key = .{ .kind = "art", .key = key } }, key, &j.value, 64 * 1024, .{ .nodes = 64, .depth = 8 }) catch break;
                        defer if (req) |r| r.release();
                        if (Exchange.call(ctx.io_, ctx.c, &req)) |res| {
                            defer res.release();
                            if (res.value() == .mutation and res.value().mutation == .applied) {
                                _ = ctx.written.fetchAdd(1, .monotonic);
                                committed = true;
                                break;
                            }
                            // Pre-proposal freeze rejection (`outcome_unknown == false`): retry same key cleanly.
                            if (res.value() == .failure and !res.value().failure.outcome_unknown) {
                                if (ctx.stop.load(.acquire)) break;
                                continue;
                            }
                            // Unknown outcome: keep retrying with the exact same `RequestKey` until terminal!
                            continue;
                        } else |_| {
                            if (ctx.stop.load(.acquire)) break;
                        }
                    }
                    if (!committed) break;
                    idx += 1;
                }
            }
        };

        var rctx = BgReader{ .io_ = io, .c = c4, .stop = &stop_bg, .ok = &bg_read_ok, .nrt_ok = &bg_nrt_ok, .errs = &bg_read_err };
        var wctx = BgAuthorWriter{ .alloc = a, .io_ = io, .c = c4, .dom = domain, .target_art = right_keys[1][0..right_lens[1]], .stop = &stop_bg, .written = &bg_author_ok };
        var actx = BgArtWriter{ .alloc = a, .io_ = io, .c = c4, .dom = domain, .prefix = "art-live-split", .stop = &stop_bg, .written = &bg_art_ok };
        var bg_joined = false;
        const rth = try std.Thread.spawn(.{}, BgReader.run, .{&rctx});
        const wth = try std.Thread.spawn(.{}, BgAuthorWriter.run, .{&wctx});
        const ath = try std.Thread.spawn(.{}, BgArtWriter.run, .{&actx});
        errdefer if (!bg_joined) {
            stop_bg.store(true, .release);
            rth.join();
            wth.join();
            ath.join();
        };

        // Execute live online Shard Split `101 -> {501, 502}`!
        const split_task_id: [16]u8 = @splat(0x71);
        {
            var sreq: ?*sdk.Request = try sdk.Request.layout(c1.environment(), .begin_layout, .{
                .domain = domain,
                .id = split_task_id,
                .operation = .{ .split = .{
                    .source_scope = 101,
                    .split_key = mid,
                    .left_scope = 501,
                    .left_nodes = &left_voters,
                    .right_scope = 502,
                    .right_nodes = &right_voters,
                } },
                .expected = init_rev,
            }, 256 * 1024);
            defer if (sreq) |r| r.release();
            const sres = try Exchange.call(io, c1, &sreq);
            defer sres.release();
            try std.testing.expect(sres.value() == .layout);
            try std.testing.expectEqual(wire.layout.Decision.accepted, sres.value().layout.decision);
            try std.testing.expectEqual(wire.layout.Phase.completed, sres.value().layout.phase);
            try std.testing.expect(sres.value().layout.started > 0);
            try std.testing.expect(sres.value().layout.activated >= sres.value().layout.started);
            try std.testing.expect(sres.value().layout.completed >= sres.value().layout.activated);
        }

        stop_bg.store(true, .release);
        rth.join();
        wth.join();
        ath.join();
        bg_joined = true;
        concurrent_authors_written = bg_author_ok.load(.acquire);
        concurrent_split_arts = bg_art_ok.load(.acquire);
        try std.testing.expectEqual(@as(u64, 0), bg_read_err.load(.acquire));
        try std.testing.expect(bg_read_ok.load(.acquire) > 0);
        try std.testing.expect(bg_nrt_ok.load(.acquire) > 0);
        try std.testing.expect(concurrent_split_arts > 0);

        // Drain any retried cross-shard reverse edges emitted during Phase 2 freeze so they land on `{501, 502}`!
        for (nodes) |n| reverse_coordinator.waitRemoteDrain(n);

        // Verify `get_routes` on Node 1 AND non-Meta-voter Node 4 match `{501, 502, 201}`!
        {
            var r1_req: ?*sdk.Request = try sdk.Request.routes(c1.environment(), @splat(0));
            defer if (r1_req) |r| r.release();
            const r1_res = try Exchange.call(io, c1, &r1_req);
            defer r1_res.release();
            try std.testing.expect(r1_res.value() == .routes);
            try std.testing.expectEqual(@as(usize, 3), r1_res.value().routes.routes.len);
            post_split_rev = r1_res.value().routes.revision;
            try std.testing.expect(!std.mem.eql(u8, &init_rev, &post_split_rev));

            var r4_req: ?*sdk.Request = try sdk.Request.routes(c4.environment(), @splat(0));
            defer if (r4_req) |r| r.release();
            const r4_res = try Exchange.call(io, c4, &r4_req);
            defer r4_res.release();
            try std.testing.expect(r4_res.value() == .routes);
            try std.testing.expectEqual(@as(usize, 3), r4_res.value().routes.routes.len);
            try std.testing.expectEqualSlices(u8, &post_split_rev, &r4_res.value().routes.revision);
        }

        // Pre-split PageStore cursor MUST be invalidated with `.stale_page`!
        {
            var preq: ?*sdk.Request = try sdk.Request.nextPage(c4.environment(), .{ .cursor = cursor_buf[0..cursor_len], .sequence = 2, .size = 3 });
            defer if (preq) |r| r.release();
            const pres = try Exchange.call(io, c4, &preq);
            defer pres.release();
            try std.testing.expect(pres.value() == .failure);
            try std.testing.expectEqual(wire.types.Code.stale_page, pres.value().failure.code);
        }

        // Verify BM25 + `.nrt` parity + outgoing join + incoming join + cross-child self-join parity post-split
        // (ZERO lost acknowledged writes from `BgArtWriter`!).
        {
            const expected_art_count = 20 + concurrent_split_arts;
            var q1: ?*sdk.Request = try sdk.Request.search(c4.environment(), .{ .kinds = &art_kinds, .query = .{ .term = .{ .field = "title", .value = "burnish" } }, .mode = .fresh, .limit = 40 }, 256 * 1024);
            defer if (q1) |r| r.release();
            const r1 = try Exchange.call(io, c4, &q1);
            defer r1.release();
            try std.testing.expect(r1.value() == .search);
            try std.testing.expectEqual(expected_art_count, r1.value().search.count);

            var q_nrt: ?*sdk.Request = try sdk.Request.search(c4.environment(), .{ .kinds = &art_kinds, .query = .{ .term = .{ .field = "title", .value = "burnish" } }, .mode = .nrt, .limit = 40 }, 256 * 1024);
            defer if (q_nrt) |r| r.release();
            const r_nrt = try Exchange.call(io, c4, &q_nrt);
            defer r_nrt.release();
            try std.testing.expect(r_nrt.value() == .search);
            try std.testing.expectEqual(expected_art_count, r_nrt.value().search.count);

            var q2: ?*sdk.Request = try sdk.Request.search(c4.environment(), .{ .kinds = &art_kinds, .query = .match_all, .relations = rel_art_to_author, .mode = .fresh, .limit = 40 }, 256 * 1024);
            defer if (q2) |r| r.release();
            const r2 = try Exchange.call(io, c4, &q2);
            defer r2.release();
            try std.testing.expect(r2.value() == .search);
            try std.testing.expectEqual(expected_art_count, r2.value().search.count);

            var q3: ?*sdk.Request = try sdk.Request.search(c4.environment(), .{ .kinds = &art_kinds, .query = .match_all, .relations = rel_art_self_parent, .mode = .fresh, .limit = 10 }, 256 * 1024);
            defer if (q3) |r| r.release();
            const r3 = try Exchange.call(io, c4, &q3);
            defer r3.release();
            try std.testing.expect(r3.value() == .search);
            try std.testing.expectEqual(@as(u64, 1), r3.value().search.count);
            try std.testing.expectEqualStrings(left0, r3.value().search.hits[0].key);
        }

        // Post-split RequestKey idempotency replay & `lookup_request` on `left0`!
        {
            var j = try sdk.protocol.json.Document.parse(a, "{\"fields\":{\"title\":\"burnish split left 0\",\"tag\":\"L\"},\"references\":{\"by_author\":[{\"kind\":\"author\",\"key\":\"author-ada\"}]}}", .{ .nodes = 64, .depth = 8 });
            defer j.deinit();
            var replay_req: ?*sdk.Request = try sdk.Request.mutation(c4.environment(), .{ .domain = domain, .operation = .put, .key = .{ .kind = "art", .key = left0 } }, "rid-left-0", &j.value, 64 * 1024, .{ .nodes = 64, .depth = 8 });
            defer if (replay_req) |r| r.release();
            const replay_res = try Exchange.call(io, c4, &replay_req);
            defer replay_res.release();
            try std.testing.expect(replay_res.value() == .mutation and replay_res.value().mutation == .applied);
            try std.testing.expectEqualSlices(u8, &left0_incarnation, &replay_res.value().mutation.applied.entity.incarnation);
            try std.testing.expectEqualSlices(u8, &left0_revision, &replay_res.value().mutation.applied.entity.revision);

            const orig: *sdk.Request = try sdk.Request.mutation(c4.environment(), .{ .domain = domain, .operation = .put, .key = .{ .kind = "art", .key = left0 } }, "rid-left-0", &j.value, 64 * 1024, .{ .nodes = 64, .depth = 8 });
            defer orig.release();
            var lreq: ?*sdk.Request = try sdk.Request.lookup(c4.environment(), orig, 256 * 1024);
            defer if (lreq) |r| r.release();
            const lres = try Exchange.call(io, c4, &lreq);
            defer lres.release();
            try std.testing.expect(lres.value() == .lookup and lres.value().lookup == .terminal);
            try std.testing.expect(lres.value().lookup.terminal == .applied);
            try std.testing.expectEqualSlices(u8, &left0_incarnation, &lres.value().lookup.terminal.applied.entity.incarnation);
        }

        // Reconnect dangling target `art-dangling` AFTER split + DELETE `right0` (cross-child self-kind edge removal)!
        {
            var j = try sdk.protocol.json.Document.parse(a, "{\"fields\":{\"title\":\"burnish reconnected dangling\",\"tag\":\"D\"},\"references\":{\"by_author\":[{\"kind\":\"author\",\"key\":\"author-ada\"}]}}", .{ .nodes = 64, .depth = 8 });
            defer j.deinit();
            var req: ?*sdk.Request = try sdk.Request.mutation(c4.environment(), .{ .domain = domain, .operation = .put, .key = .{ .kind = "art", .key = "art-dangling" } }, "rid-dangling", &j.value, 64 * 1024, .{ .nodes = 64, .depth = 8 });
            defer if (req) |r| r.release();
            const res = try Exchange.call(io, c4, &req);
            defer res.release();
            try std.testing.expect(res.value() == .mutation and res.value().mutation == .applied);

            // Incoming join `author -> art` MUST now see `left0`, `right0`, `art-dangling`, PLUS `right_keys[1]` if any bg author committed!
            var q_in: ?*sdk.Request = try sdk.Request.search(c4.environment(), .{ .kinds = &art_kinds, .query = .match_all, .relations = rel_art_from_author, .mode = .fresh, .limit = 10 }, 256 * 1024);
            defer if (q_in) |r| r.release();
            const r_in = try Exchange.call(io, c4, &q_in);
            defer r_in.release();
            try std.testing.expect(r_in.value() == .search);
            const expected_in: u64 = if (concurrent_authors_written > 0) 4 else 3;
            try std.testing.expectEqual(expected_in, r_in.value().search.count);

            // DELETE `right0` -> removes cross-child self-kind incoming edge on `left0`!
            var dreq: ?*sdk.Request = try sdk.Request.mutation(c4.environment(), .{ .domain = domain, .operation = .delete, .key = .{ .kind = "art", .key = right0 } }, "rid-del-right0", null, 64 * 1024, .{ .nodes = 64, .depth = 8 });
            defer if (dreq) |r| r.release();
            const dres = try Exchange.call(io, c4, &dreq);
            defer dres.release();
            try std.testing.expect(dres.value() == .mutation and dres.value().mutation == .applied);

            var q_self: ?*sdk.Request = try sdk.Request.search(c4.environment(), .{ .kinds = &art_kinds, .query = .match_all, .relations = rel_art_self_parent, .mode = .fresh, .limit = 10 }, 256 * 1024);
            defer if (q_self) |r| r.release();
            const r_self = try Exchange.call(io, c4, &q_self);
            defer r_self.release();
            try std.testing.expect(r_self.value() == .search);
            try std.testing.expectEqual(@as(u64, 0), r_self.value().search.count);
        }

        // Capture non-Meta-voter Node 4's live Shard 502 Raft `HardState.term` before
        // simulating a pre-`"SCHR"` crash (deleting Node 4's `meta.ckpt` before reboot).
        {
            nodes[3].raft_lock.lockUncancelable(io);
            defer nodes[3].raft_lock.unlock(io);
            const rep502 = nodes[3].raft_host.groups.get(raft_host.shardGroup(502)).?;
            pre_crash_502_term = rep502.core.hard.term;
            try std.testing.expect(pre_crash_502_term >= 1);
        }
    }

    // =========================================================================
    // Phase 2: Full 4-node restart after Split (original bootstrap plan `{101, 201}`),
    //          ALSO delete non-Meta-voter Node 4's `meta.ckpt` before boot to prove
    //          automatic post-boot shard reconciliation mounts `502` from Meta leader
    //          WITHOUT wiping Node 4's surviving Raft `HardState.term` in `SharedWal`!
    //          Then run online `2 -> 1` Merge (`{501, 502} -> 503`) under concurrent
    //          `.fresh`+`.nrt` reads AND concurrent `art` writes!
    // =========================================================================
    {
        dirs[3].dir.deleteFile(io, meta_ckpt_file) catch {};
        const nodes = try ClusterHelper.boot(root_env, &dirs, domain, &meta_voters, &shard_specs, &creds, ingress_plan, loopback0);
        defer for (nodes) |n| n.destroy();

        // Wait up to 5s for non-Meta-voter Node 4 to auto-reconcile & mount `502`,
        // and verify `502`'s Raft `HardState.term` was preserved (`>= pre_crash_502_term`)!
        {
            const dl = std.Io.Clock.awake.now(io).nanoseconds + 5 * std.time.ns_per_s;
            var mounted_502 = false;
            var post_boot_502_term: u64 = 0;
            while (std.Io.Clock.awake.now(io).nanoseconds < dl) {
                nodes[3].raft_lock.lockUncancelable(io);
                mounted_502 = nodes[3].local_shards.contains(502);
                if (mounted_502) {
                    if (nodes[3].raft_host.groups.get(raft_host.shardGroup(502))) |rep502| {
                        post_boot_502_term = rep502.core.hard.term;
                    }
                } else {
                    nodes[3].raft_cond.waitTimeout(io, &nodes[3].raft_lock, .{
                        .duration = .{ .raw = .fromNanoseconds(25 * std.time.ns_per_ms), .clock = .awake },
                    }) catch {};
                }
                nodes[3].raft_lock.unlock(io);
                if (mounted_502) break;
            }
            try std.testing.expect(mounted_502);
            try std.testing.expect(post_boot_502_term >= pre_crash_502_term);
        }

        const c1 = try ClusterHelper.openClient(a, io, nodes[0].clientAddress().getPort(), domain, ingress_plan);
        defer {
            c1.close();
            c1.join() catch {};
            c1.destroy() catch {};
        }
        const c4 = try ClusterHelper.openClient(a, io, nodes[3].clientAddress().getPort(), domain, ingress_plan);
        defer {
            c4.close();
            c4.join() catch {};
            c4.destroy() catch {};
        }

        // Retired shard 101 MUST NOT be resurrected on ANY node!
        for (nodes) |n| {
            n.raft_lock.lockUncancelable(io);
            defer n.raft_lock.unlock(io);
            try std.testing.expect(!n.local_shards.contains(101));
        }

        // Verify post-restart search count == `20 + concurrent_split_arts` (+1 dangling -1 deleted right0).
        const pre_merge_art_count = 20 + concurrent_split_arts;
        {
            var q: ?*sdk.Request = try sdk.Request.search(c4.environment(), .{ .kinds = &art_kinds, .query = .{ .term = .{ .field = "title", .value = "burnish" } }, .mode = .fresh, .limit = 40 }, 256 * 1024);
            defer if (q) |r| r.release();
            const r = try Exchange.call(io, c4, &q);
            defer r.release();
            try std.testing.expect(r.value() == .search);
            try std.testing.expectEqual(pre_merge_art_count, r.value().search.count);
        }

        // Execute live online Shard Merge `{501, 502} -> 503` while concurrent `.fresh`+`.nrt`
        // searches AND concurrent `art` writes run on Node 4!
        var stop_mr = std.atomic.Value(bool).init(false);
        var mr_ok = std.atomic.Value(u64).init(0);
        var mr_nrt_ok = std.atomic.Value(u64).init(0);
        var mr_err = std.atomic.Value(u64).init(0);
        var mr_art_ok = std.atomic.Value(u64).init(0);
        const MergeReader = struct {
            io_: std.Io,
            c: *sdk.Client,
            min_count: u64,
            stop: *std.atomic.Value(bool),
            ok: *std.atomic.Value(u64),
            nrt_ok: *std.atomic.Value(u64),
            errs: *std.atomic.Value(u64),
            fn run(ctx: *@This()) void {
                const ks = [_][]const u8{"art"};
                var iter: usize = 0;
                while (!ctx.stop.load(.acquire)) : (iter += 1) {
                    const use_nrt = (iter % 2 == 1);
                    var req: ?*sdk.Request = sdk.Request.search(ctx.c.environment(), .{
                        .kinds = &ks,
                        .query = .{ .term = .{ .field = "title", .value = "burnish" } },
                        .mode = if (use_nrt) .nrt else .fresh,
                        .limit = 5,
                    }, 256 * 1024) catch {
                        _ = ctx.errs.fetchAdd(1, .monotonic);
                        break;
                    };
                    defer if (req) |r| r.release();
                    if (Exchange.call(ctx.io_, ctx.c, &req)) |res| {
                        defer res.release();
                        if (res.value() == .search and res.value().search.count >= ctx.min_count) {
                            _ = ctx.ok.fetchAdd(1, .monotonic);
                            if (use_nrt) _ = ctx.nrt_ok.fetchAdd(1, .monotonic);
                        } else {
                            _ = ctx.errs.fetchAdd(1, .monotonic);
                        }
                    } else |_| {
                        _ = ctx.errs.fetchAdd(1, .monotonic);
                    }
                }
            }
        };
        const MergeArtWriter = struct {
            alloc: A,
            io_: std.Io,
            c: *sdk.Client,
            dom: [16]u8,
            stop: *std.atomic.Value(bool),
            written: *std.atomic.Value(u64),
            fn run(ctx: *@This()) void {
                var idx: usize = 0;
                while (!ctx.stop.load(.acquire) and idx < 8) {
                    var kb: [48]u8 = undefined;
                    const key = std.fmt.bufPrint(&kb, "art-live-merge-{d}", .{idx}) catch break;
                    var bb: [256]u8 = undefined;
                    const body = std.fmt.bufPrint(&bb, "{{\"fields\":{{\"title\":\"burnish live merge {d}\",\"tag\":\"M\"}},\"references\":{{\"by_author\":[{{\"kind\":\"author\",\"key\":\"author-ada\"}}]}}}}", .{idx}) catch break;
                    var j = sdk.protocol.json.Document.parse(ctx.alloc, body, .{ .nodes = 64, .depth = 8 }) catch break;
                    defer j.deinit();
                    var retries: usize = 0;
                    var committed = false;
                    while (retries < 12) : (retries += 1) {
                        var req: ?*sdk.Request = sdk.Request.mutation(ctx.c.environment(), .{ .domain = ctx.dom, .operation = .put, .key = .{ .kind = "art", .key = key } }, key, &j.value, 64 * 1024, .{ .nodes = 64, .depth = 8 }) catch break;
                        defer if (req) |r| r.release();
                        if (Exchange.call(ctx.io_, ctx.c, &req)) |res| {
                            defer res.release();
                            if (res.value() == .mutation and res.value().mutation == .applied) {
                                _ = ctx.written.fetchAdd(1, .monotonic);
                                committed = true;
                                break;
                            }
                            if (res.value() == .failure and !res.value().failure.outcome_unknown) {
                                if (ctx.stop.load(.acquire)) break;
                                continue;
                            }
                            continue;
                        } else |_| {
                            if (ctx.stop.load(.acquire)) break;
                        }
                    }
                    if (!committed) break;
                    idx += 1;
                }
            }
        };
        var mr_ctx = MergeReader{ .io_ = io, .c = c4, .min_count = pre_merge_art_count, .stop = &stop_mr, .ok = &mr_ok, .nrt_ok = &mr_nrt_ok, .errs = &mr_err };
        var mw_ctx = MergeArtWriter{ .alloc = a, .io_ = io, .c = c4, .dom = domain, .stop = &stop_mr, .written = &mr_art_ok };
        var mr_joined = false;
        const mr_th = try std.Thread.spawn(.{}, MergeReader.run, .{&mr_ctx});
        const mw_th = try std.Thread.spawn(.{}, MergeArtWriter.run, .{&mw_ctx});
        errdefer if (!mr_joined) {
            stop_mr.store(true, .release);
            mr_th.join();
            mw_th.join();
        };

        const merge_task_id: [16]u8 = @splat(0x72);
        {
            var mreq: ?*sdk.Request = try sdk.Request.layout(c1.environment(), .begin_layout, .{
                .domain = domain,
                .id = merge_task_id,
                .operation = .{ .merge = .{
                    .left_scope = 501,
                    .right_scope = 502,
                    .target_scope = 503,
                    .target_nodes = &merged_voters,
                } },
                .expected = post_split_rev,
            }, 256 * 1024);
            defer if (mreq) |r| r.release();
            const mres = try Exchange.call(io, c1, &mreq);
            defer mres.release();
            try std.testing.expect(mres.value() == .layout);
            try std.testing.expectEqual(wire.layout.Decision.accepted, mres.value().layout.decision);
            try std.testing.expectEqual(wire.layout.Phase.completed, mres.value().layout.phase);
        }
        stop_mr.store(true, .release);
        mr_th.join();
        mw_th.join();
        mr_joined = true;
        concurrent_merge_arts = mr_art_ok.load(.acquire);
        try std.testing.expectEqual(@as(u64, 0), mr_err.load(.acquire));
        try std.testing.expect(mr_nrt_ok.load(.acquire) > 0);
        try std.testing.expect(concurrent_merge_arts > 0);

        // Verify `get_routes` converges to `{503, 201}` on both Node 1 & Node 4!
        {
            var r1_req: ?*sdk.Request = try sdk.Request.routes(c1.environment(), @splat(0));
            defer if (r1_req) |r| r.release();
            const r1_res = try Exchange.call(io, c1, &r1_req);
            defer r1_res.release();
            try std.testing.expect(r1_res.value() == .routes);
            try std.testing.expectEqual(@as(usize, 2), r1_res.value().routes.routes.len);
            post_merge_rev = r1_res.value().routes.revision;

            var r4_req: ?*sdk.Request = try sdk.Request.routes(c4.environment(), @splat(0));
            defer if (r4_req) |r| r.release();
            const r4_res = try Exchange.call(io, c4, &r4_req);
            defer r4_res.release();
            try std.testing.expect(r4_res.value() == .routes);
            try std.testing.expectEqual(@as(usize, 2), r4_res.value().routes.routes.len);
            try std.testing.expectEqualSlices(u8, &post_merge_rev, &r4_res.value().routes.revision);
        }

        // Write a brand-new post-merge `art` doc onto merged shard 503!
        {
            var j = try sdk.protocol.json.Document.parse(a, "{\"fields\":{\"title\":\"burnish post merge doc\",\"tag\":\"M\"},\"references\":{\"by_author\":[{\"kind\":\"author\",\"key\":\"author-ada\"}]}}", .{ .nodes = 64, .depth = 8 });
            defer j.deinit();
            var req: ?*sdk.Request = try sdk.Request.mutation(c4.environment(), .{ .domain = domain, .operation = .put, .key = .{ .kind = "art", .key = "art-post-merge" } }, "rid-post-merge", &j.value, 64 * 1024, .{ .nodes = 64, .depth = 8 });
            defer if (req) |r| r.release();
            const res = try Exchange.call(io, c4, &req);
            defer res.release();
            try std.testing.expect(res.value() == .mutation and res.value().mutation == .applied);
        }
        // Author count check (ensures author shard untouched).
        {
            var qa: ?*sdk.Request = try sdk.Request.search(c1.environment(), .{ .kinds = &author_kinds, .query = .match_all, .mode = .fresh, .limit = 20 }, 256 * 1024);
            defer if (qa) |r| r.release();
            const ra = try Exchange.call(io, c1, &qa);
            defer ra.release();
            try std.testing.expect(ra.value() == .search);
            try std.testing.expectEqual(1 + concurrent_authors_written, ra.value().search.count);
        }
    }

    // =========================================================================
    // Phase 3: Full 4-node restart after Merge (original bootstrap plan `{101, 201}`),
    //          verify ONLY `{503, 201}` mounted and all 21 `art` docs + joins survive!
    // =========================================================================
    {
        const nodes = try ClusterHelper.boot(root_env, &dirs, domain, &meta_voters, &shard_specs, &creds, ingress_plan, loopback0);
        defer for (nodes) |n| n.destroy();

        for (nodes) |n| {
            n.raft_lock.lockUncancelable(io);
            defer n.raft_lock.unlock(io);
            try std.testing.expect(!n.local_shards.contains(101));
            try std.testing.expect(!n.local_shards.contains(501));
            try std.testing.expect(!n.local_shards.contains(502));
        }

        const c4 = try ClusterHelper.openClient(a, io, nodes[3].clientAddress().getPort(), domain, ingress_plan);
        defer {
            c4.close();
            c4.join() catch {};
            c4.destroy() catch {};
        }

        const final_expected_arts = 21 + concurrent_split_arts + concurrent_merge_arts;
        var q1: ?*sdk.Request = try sdk.Request.search(c4.environment(), .{ .kinds = &art_kinds, .query = .{ .term = .{ .field = "title", .value = "burnish" } }, .mode = .fresh, .limit = 50 }, 256 * 1024);
        defer if (q1) |r| r.release();
        const r1 = try Exchange.call(io, c4, &q1);
        defer r1.release();
        try std.testing.expect(r1.value() == .search);
        try std.testing.expectEqual(final_expected_arts, r1.value().search.count);

        var q_nrt_final: ?*sdk.Request = try sdk.Request.search(c4.environment(), .{ .kinds = &art_kinds, .query = .{ .term = .{ .field = "title", .value = "burnish" } }, .mode = .nrt, .limit = 50 }, 256 * 1024);
        defer if (q_nrt_final) |r| r.release();
        const r_nrt_final = try Exchange.call(io, c4, &q_nrt_final);
        defer r_nrt_final.release();
        try std.testing.expect(r_nrt_final.value() == .search);
        try std.testing.expectEqual(final_expected_arts, r_nrt_final.value().search.count);

        var q2: ?*sdk.Request = try sdk.Request.search(c4.environment(), .{ .kinds = &art_kinds, .query = .match_all, .relations = rel_art_from_author, .mode = .fresh, .limit = 10 }, 256 * 1024);
        defer if (q2) |r| r.release();
        const r2 = try Exchange.call(io, c4, &q2);
        defer r2.release();
        try std.testing.expect(r2.value() == .search);
        // `left0`, `art-dangling`, plus `right_keys[1]` if bg author committed (`right0` was deleted!).
        const expected_in_after: u64 = if (concurrent_authors_written > 0) 3 else 2;
        try std.testing.expectEqual(expected_in_after, r2.value().search.count);
    }
}

test "ClusterNode topology write freeze rejects writes pre-proposal while serving reads, and cancel_layout respects preparing vs finishing boundaries" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    const sdk = @import("../../client.zig");
    const max_u64 = std.math.maxInt(u64);

    const root_env = try envs.Environment.create(a, io, null);
    defer root_env.destroy() catch unreachable;

    var dir = std.testing.tmpDir(.{});
    defer dir.cleanup();

    var raw_schema = model_schema.Schema.init(a);
    defer raw_schema.deinit();
    _ = try raw_schema.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true });

    const domain: [16]u8 = @splat(0xD5);
    const creds = [_]gw_config.Credential{.{
        .client = "admin",
        .token_sha256 = testTokenHash(),
        .management = true,
    }};
    const voters = [_]t.NodeId{1};
    const shard_specs = [_]ShardSpec{
        .{ .shard_id = 101, .kind = "doc", .range_first = 0, .range_last = max_u64, .voters = &voters, .schema = &raw_schema },
    };
    const loopback0 = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
    const ingress_plan = ingress_mod.Plan{
        .listen = loopback0,
        .certificate = "testdata/client-tls/localhost.pem",
        .private_key = "testdata/client-tls/localhost-key.pem",
        .connections = 8,
        .call_budget = 8,
        .frame_bytes = 64 * 1024,
        .input_bytes = 512 * 1024,
        .response_bytes = 512 * 1024,
        .handshake_ns = 5 * std.time.ns_per_s,
        .drain_ns = 5 * std.time.ns_per_s,
        .certificate_bytes = 64 * 1024,
    };

    const node = try ClusterNode.create(root_env, dir.dir, .{
        .domain = domain,
        .node_id = 1,
        .peer_listen = loopback0,
        .meta_voters = &voters,
        .shards = &shard_specs,
        .credentials = &creds,
        .ingress = ingress_plan,
        .cpu_workers = 2,
        .data_heap_bytes = 32 * 1024 * 1024,
        .control_heap_bytes = 32 * 1024 * 1024,
        .native_heap_bytes = 32 * 1024 * 1024,
        .wal_segment_bytes = 256 * 1024,
        .body_part_bytes = 64 * 1024,
        .checkpoint_wal_bytes = 1024 * 1024,
        .tick_ms = 10,
    });
    defer node.destroy();
    try node.awaitReady(5 * std.time.ns_per_s);

    const client = try sdk.Client.create(a, io, .{
        .endpoint = .{ .host = "127.0.0.1", .port = node.clientAddress().getPort(), .server_name = "localhost" },
        .trust = .{ .file = "testdata/client-tls/localhost.pem" },
        .credential = "test-secret",
        .expected_domain = domain,
        .expected_client = "admin",
        .heap_bytes = 4 << 20,
        .active_calls = 4,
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

    const Exchange = struct {
        fn call(io_: std.Io, c: *sdk.Client, req: *?*sdk.Request) !*sdk.Result {
            const Ctx = struct {
                io: std.Io,
                done: std.Io.Event = .unset,
                res: ?*sdk.Result = null,
                err: ?anyerror = null,
                fn completed(ptr: *anyopaque, v: sdk.Completion) void {
                    const self: *@This() = @ptrCast(@alignCast(ptr));
                    switch (v) {
                        .result => |r| self.res = r,
                        .transport => |f| self.err = f.cause,
                    }
                }
                fn closed(ptr: *anyopaque, _: sdk.Ticket) void {
                    const self: *@This() = @ptrCast(@alignCast(ptr));
                    self.done.set(self.io);
                }
            };
            var ctx = Ctx{ .io = io_ };
            _ = try c.submit(req, .{ .response_bytes = 256 * 1024, .deadline_ns = 10 * std.time.ns_per_s }, .{
                .context = &ctx,
                .completed = Ctx.completed,
                .closed = Ctx.closed,
            });
            ctx.done.waitUncancelable(io_);
            if (ctx.err) |e| return e;
            return ctx.res.?;
        }
    };

    // 1. Write 1 baseline doc.
    {
        var j = try sdk.protocol.json.Document.parse(a, "{\"fields\":{\"title\":\"baseline doc\"}}", .{ .nodes = 32, .depth = 8 });
        defer j.deinit();
        var req: ?*sdk.Request = try sdk.Request.mutation(client.environment(), .{ .domain = domain, .operation = .put, .key = .{ .kind = "doc", .key = "k1" } }, "r1", &j.value, 64 * 1024, .{ .nodes = 32, .depth = 8 });
        defer if (req) |r| r.release();
        const res = try Exchange.call(io, client, &req);
        defer res.release();
        try std.testing.expect(res.value() == .mutation and res.value().mutation == .applied);
    }

    // 2. Engage write freeze on shard 101: new writes MUST return pre-proposal
    //    `.not_accepted` + `.unavailable` (`outcome_unknown == false`),
    //    while searches continue serving cleanly with ZERO downtime!
    try cluster_rebalance.setShardFreezeOnVoters(node, 101, &voters, true);
    {
        var j = try sdk.protocol.json.Document.parse(a, "{\"fields\":{\"title\":\"blocked while frozen\"}}", .{ .nodes = 32, .depth = 8 });
        defer j.deinit();
        var req: ?*sdk.Request = try sdk.Request.mutation(client.environment(), .{ .domain = domain, .operation = .put, .key = .{ .kind = "doc", .key = "k2" } }, "r2", &j.value, 64 * 1024, .{ .nodes = 32, .depth = 8 });
        defer if (req) |r| r.release();
        const res = try Exchange.call(io, client, &req);
        defer res.release();
        try std.testing.expect(res.value() == .failure);
        try std.testing.expectEqual(wire.types.Status.not_accepted, res.value().failure.status);
        try std.testing.expectEqual(wire.types.Code.unavailable, res.value().failure.code);
        try std.testing.expect(!res.value().failure.outcome_unknown);
    }
    const doc_kinds = [_][]const u8{"doc"};
    {
        var q: ?*sdk.Request = try sdk.Request.search(client.environment(), .{ .kinds = &doc_kinds, .query = .match_all, .mode = .fresh, .limit = 10 }, 256 * 1024);
        defer if (q) |r| r.release();
        const r = try Exchange.call(io, client, &q);
        defer r.release();
        try std.testing.expect(r.value() == .search);
        try std.testing.expectEqual(@as(u64, 1), r.value().search.count);
    }

    // 3. Unfreeze shard 101 -> writes succeed immediately!
    try cluster_rebalance.setShardFreezeOnVoters(node, 101, &voters, false);
    {
        var j = try sdk.protocol.json.Document.parse(a, "{\"fields\":{\"title\":\"accepted after unfreeze\"}}", .{ .nodes = 32, .depth = 8 });
        defer j.deinit();
        var req: ?*sdk.Request = try sdk.Request.mutation(client.environment(), .{ .domain = domain, .operation = .put, .key = .{ .kind = "doc", .key = "k2" } }, "r2", &j.value, 64 * 1024, .{ .nodes = 32, .depth = 8 });
        defer if (req) |r| r.release();
        const res = try Exchange.call(io, client, &req);
        defer res.release();
        try std.testing.expect(res.value() == .mutation and res.value().mutation == .applied);
    }

    // 4. Verify `cancel_layout` on `.preparing` vs `.finishing` state machine boundaries.
    const prep_id: [16]u8 = @splat(0x81);
    {
        const pcmd = try meta_state.encodeCommand(a, .{ .put_layout_task = .{
            .id = prep_id,
            .request_digest = @splat(0x11),
            .decision = @intFromEnum(wire.layout.Decision.accepted),
            .phase = @intFromEnum(wire.layout.Phase.preparing),
            .started = 10,
            .activated = 0,
            .completed = 0,
        } });
        defer pcmd.release();
        try cluster_control.submitToMetaLeader(node, pcmd, 5 * std.time.ns_per_s);

        var creq: ?*sdk.Request = try sdk.Request.layout(client.environment(), .cancel_layout, .{ .domain = domain, .id = prep_id }, 64 * 1024);
        defer if (creq) |r| r.release();
        const cres = try Exchange.call(io, client, &creq);
        defer cres.release();
        try std.testing.expect(cres.value() == .layout);
        try std.testing.expectEqual(wire.layout.Decision.accepted, cres.value().layout.decision);
        try std.testing.expectEqual(wire.layout.Phase.cancelled, cres.value().layout.phase);

        // A stale `.finishing` proposal after `.cancelled` MUST be ignored by MetaState!
        const fcmd = try meta_state.encodeCommand(a, .{ .put_layout_task = .{
            .id = prep_id,
            .request_digest = @splat(0x11),
            .decision = @intFromEnum(wire.layout.Decision.accepted),
            .phase = @intFromEnum(wire.layout.Phase.finishing),
            .started = 10,
            .activated = 11,
            .completed = 0,
        } });
        defer fcmd.release();
        try cluster_control.submitToMetaLeader(node, fcmd, 5 * std.time.ns_per_s);

        var greq: ?*sdk.Request = try sdk.Request.layout(client.environment(), .get_layout, .{ .domain = domain, .id = prep_id }, 64 * 1024);
        defer if (greq) |r| r.release();
        const gres = try Exchange.call(io, client, &greq);
        defer gres.release();
        try std.testing.expect(gres.value() == .layout);
        try std.testing.expectEqual(wire.layout.Phase.cancelled, gres.value().layout.phase);
    }

    const fin_id: [16]u8 = @splat(0x82);
    {
        const fcmd = try meta_state.encodeCommand(a, .{ .put_layout_task = .{
            .id = fin_id,
            .request_digest = @splat(0x22),
            .decision = @intFromEnum(wire.layout.Decision.accepted),
            .phase = @intFromEnum(wire.layout.Phase.finishing),
            .started = 20,
            .activated = 21,
            .completed = 0,
        } });
        defer fcmd.release();
        try cluster_control.submitToMetaLeader(node, fcmd, 5 * std.time.ns_per_s);

        var creq: ?*sdk.Request = try sdk.Request.layout(client.environment(), .cancel_layout, .{ .domain = domain, .id = fin_id }, 64 * 1024);
        defer if (creq) |r| r.release();
        const cres = try Exchange.call(io, client, &creq);
        defer cres.release();
        try std.testing.expect(cres.value() == .layout);
        try std.testing.expectEqual(wire.layout.Decision.retired, cres.value().layout.decision);
        try std.testing.expectEqual(wire.layout.Phase.finishing, cres.value().layout.phase);
    }
}

test "ClusterNode split/merge crash recovery: durable freeze survival, orphaned WAL reuse, and finishing task reconciliation" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    const sdk = @import("../../client.zig");
    const max_u64 = std.math.maxInt(u64);
    const mid: u64 = (@as(u64, 1) << 63);

    const root_env = try envs.Environment.create(a, io, null);
    defer root_env.destroy() catch unreachable;

    var dir = std.testing.tmpDir(.{});
    defer dir.cleanup();

    var raw_schema = model_schema.Schema.init(a);
    defer raw_schema.deinit();
    _ = try raw_schema.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true });

    const domain: [16]u8 = @splat(0xD6);
    const creds = [_]gw_config.Credential{.{
        .client = "admin",
        .token_sha256 = testTokenHash(),
        .management = true,
    }};
    const voters = [_]t.NodeId{1};
    const shard_specs = [_]ShardSpec{
        .{ .shard_id = 101, .kind = "doc", .range_first = 0, .range_last = max_u64, .voters = &voters, .schema = &raw_schema },
    };
    const loopback0 = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
    const ingress_plan = ingress_mod.Plan{
        .listen = loopback0,
        .certificate = "testdata/client-tls/localhost.pem",
        .private_key = "testdata/client-tls/localhost-key.pem",
        .connections = 8,
        .call_budget = 8,
        .frame_bytes = 64 * 1024,
        .input_bytes = 512 * 1024,
        .response_bytes = 512 * 1024,
        .handshake_ns = 5 * std.time.ns_per_s,
        .drain_ns = 5 * std.time.ns_per_s,
        .certificate_bytes = 64 * 1024,
    };
    const doc_kinds = [_][]const u8{"doc"};

    const Helper = struct {
        fn bootNode(
            env: *envs.Environment,
            d: std.Io.Dir,
            dom: [16]u8,
            v: []const t.NodeId,
            specs: []const ShardSpec,
            cr: []const gw_config.Credential,
            ing: ingress_mod.Plan,
            lo: std.Io.net.IpAddress,
        ) !*ClusterNode {
            const node = try ClusterNode.create(env, d, .{
                .domain = dom,
                .node_id = 1,
                .peer_listen = lo,
                .meta_voters = v,
                .shards = specs,
                .credentials = cr,
                .ingress = ing,
                .cpu_workers = 2,
                .data_heap_bytes = 32 * 1024 * 1024,
                .control_heap_bytes = 32 * 1024 * 1024,
                .native_heap_bytes = 32 * 1024 * 1024,
                .wal_segment_bytes = 256 * 1024,
                .body_part_bytes = 64 * 1024,
                .checkpoint_wal_bytes = 1024 * 1024,
                .tick_ms = 10,
            });
            errdefer node.destroy();
            try node.awaitReady(5 * std.time.ns_per_s);
            return node;
        }
        fn openClient(alloc: A, io_: std.Io, port: u16, dom: [16]u8, ing: ingress_mod.Plan) !*sdk.Client {
            const c = try sdk.Client.create(alloc, io_, .{
                .endpoint = .{ .host = "127.0.0.1", .port = port, .server_name = "localhost" },
                .trust = .{ .file = "testdata/client-tls/localhost.pem" },
                .credential = "test-secret",
                .expected_domain = dom,
                .expected_client = "admin",
                .heap_bytes = 4 << 20,
                .active_calls = 4,
                .frame_bytes = ing.frame_bytes,
                .worker_count = 1,
                .stack_bytes = try sdk.Client.stackBytes(1),
                .handshake_ns = 5 * std.time.ns_per_s,
                .drain_ns = 5 * std.time.ns_per_s,
                .certificate_bytes = ing.certificate_bytes,
            });
            errdefer {
                c.close();
                c.join() catch {};
                c.destroy() catch {};
            }
            try c.awaitReady();
            return c;
        }
        fn call(io_: std.Io, c: *sdk.Client, req: *?*sdk.Request) !*sdk.Result {
            const Ctx = struct {
                io: std.Io,
                done: std.Io.Event = .unset,
                res: ?*sdk.Result = null,
                err: ?anyerror = null,
                fn completed(ptr: *anyopaque, v: sdk.Completion) void {
                    const self: *@This() = @ptrCast(@alignCast(ptr));
                    switch (v) {
                        .result => |r| self.res = r,
                        .transport => |f| self.err = f.cause,
                    }
                }
                fn closed(ptr: *anyopaque, _: sdk.Ticket) void {
                    const self: *@This() = @ptrCast(@alignCast(ptr));
                    self.done.set(self.io);
                }
            };
            var ctx = Ctx{ .io = io_ };
            _ = try c.submit(req, .{ .response_bytes = 256 * 1024, .deadline_ns = 15 * std.time.ns_per_s }, .{
                .context = &ctx,
                .completed = Ctx.completed,
                .closed = Ctx.closed,
            });
            ctx.done.waitUncancelable(io_);
            if (ctx.err) |e| return e;
            return ctx.res.?;
        }
    };

    // Phase A: Populate 6 docs spanning left/right of `mid`, commit durable `BRSHDFRZ(frozen=true)`!
    {
        const node = try Helper.bootNode(root_env, dir.dir, domain, &voters, &shard_specs, &creds, ingress_plan, loopback0);
        defer node.destroy();
        const client = try Helper.openClient(a, io, node.clientAddress().getPort(), domain, ingress_plan);
        defer {
            client.close();
            client.join() catch {};
            client.destroy() catch {};
        }

        for (0..6) |i| {
            var kb: [32]u8 = undefined;
            const key = std.fmt.bufPrint(&kb, "crash-doc-{d}", .{i}) catch unreachable;
            var bb: [128]u8 = undefined;
            const body = std.fmt.bufPrint(&bb, "{{\"fields\":{{\"title\":\"crash recovery doc {d}\"}}}}", .{i}) catch unreachable;
            var j = try sdk.protocol.json.Document.parse(a, body, .{ .nodes = 32, .depth = 8 });
            defer j.deinit();
            var req: ?*sdk.Request = try sdk.Request.mutation(client.environment(), .{ .domain = domain, .operation = .put, .key = .{ .kind = "doc", .key = key } }, key, &j.value, 64 * 1024, .{ .nodes = 32, .depth = 8 });
            defer if (req) |r| r.release();
            const res = try Helper.call(io, client, &req);
            defer res.release();
            try std.testing.expect(res.value() == .mutation and res.value().mutation == .applied);
        }

        // Durably freeze shard 101 via Shard-Raft quorum (`BRSHDFRZ`) with high `fence_epoch`.
        const freeze_idx = try cluster_rebalance.commitDurableFreezeBarrier(node, 101, true, 9_000_000, 5 * std.time.ns_per_s);
        try std.testing.expect(freeze_idx > 0);
    }

    // Phase B: Reboot -> shard 101 MUST stay durably frozen across restart, reject writes cleanly,
    //          serve reads cleanly, and unfreeze cleanly even with a smaller `fence_epoch`!
    //          Then simulate a Phase 2 pre-cutover crash leaving staged shard `501` in `SharedWal`
    //          + `shards/shard-501`, durable freeze on `101`, and a crashed-boot `.preparing` task!
    {
        const node = try Helper.bootNode(root_env, dir.dir, domain, &voters, &shard_specs, &creds, ingress_plan, loopback0);
        defer node.destroy();
        const client = try Helper.openClient(a, io, node.clientAddress().getPort(), domain, ingress_plan);
        defer {
            client.close();
            client.join() catch {};
            client.destroy() catch {};
        }

        {
            node.raft_lock.lockUncancelable(io);
            defer node.raft_lock.unlock(io);
            try std.testing.expect(node.local_shards.get(101).?.isTopologyFenced());
        }
        // Write MUST be rejected pre-proposal while reads still see all 6 docs!
        {
            var j = try sdk.protocol.json.Document.parse(a, "{\"fields\":{\"title\":\"blocked post restart\"}}", .{ .nodes = 32, .depth = 8 });
            defer j.deinit();
            var req: ?*sdk.Request = try sdk.Request.mutation(client.environment(), .{ .domain = domain, .operation = .put, .key = .{ .kind = "doc", .key = "k-blocked" } }, "rid-blocked", &j.value, 64 * 1024, .{ .nodes = 32, .depth = 8 });
            defer if (req) |r| r.release();
            const res = try Helper.call(io, client, &req);
            defer res.release();
            try std.testing.expect(res.value() == .failure);
            try std.testing.expectEqual(wire.types.Status.not_accepted, res.value().failure.status);
            try std.testing.expectEqual(wire.types.Code.unavailable, res.value().failure.code);
            try std.testing.expect(!res.value().failure.outcome_unknown);
        }
        {
            var q: ?*sdk.Request = try sdk.Request.search(client.environment(), .{ .kinds = &doc_kinds, .query = .match_all, .mode = .fresh, .limit = 20 }, 256 * 1024);
            defer if (q) |r| r.release();
            const r = try Helper.call(io, client, &q);
            defer r.release();
            try std.testing.expect(r.value() == .search);
            try std.testing.expectEqual(@as(u64, 6), r.value().search.count);
        }

        // Verify bulk ingest (`durable_only`) hitting a durably frozen shard NEVER acknowledges
        // silently discarded docs (`append_ingest` fails cleanly while frozen).
        {
            const ing_id: [16]u8 = @splat(0xB4);
            const ing_kinds = [_][]const u8{"doc"};
            var breq: ?*sdk.Request = try sdk.Request.ingest(client.environment(), .{ .begin = .{ .id = ing_id, .kinds = &ing_kinds } }, 64 * 1024);
            defer if (breq) |r| r.release();
            const bres = try Helper.call(io, client, &breq);
            defer bres.release();
            try std.testing.expect(bres.value() == .ingest);
            const handle = bres.value().ingest.handle;

            var j = try sdk.protocol.json.Document.parse(a, "{\"fields\":{\"title\":\"bulk blocked while frozen\"}}", .{ .nodes = 32, .depth = 8 });
            defer j.deinit();
            const items = [_]sdk.Request.MutationInput{.{
                .header = .{ .domain = domain, .operation = .put, .key = .{ .kind = "doc", .key = "bulk-frozen-1" } },
                .body = &j.value,
            }};
            var areq: ?*sdk.Request = try sdk.Request.appendIngest(client.environment(), .{
                .handle = handle,
                .page = 0,
                .first = 0,
            }, &items, 64 * 1024, .{ .nodes = 32, .depth = 8 });
            defer if (areq) |r| r.release();
            const ares = try Helper.call(io, client, &areq);
            defer ares.release();
            try std.testing.expect(ares.value() == .failure);
            try std.testing.expectEqual(wire.types.Code.unavailable, ares.value().failure.code);

            // Cancel the unused session cleanly.
            var creq: ?*sdk.Request = try sdk.Request.ingest(client.environment(), .{ .cancel = handle }, 64 * 1024);
            defer if (creq) |r| r.release();
            const cres = try Helper.call(io, client, &creq);
            defer cres.release();
            try std.testing.expect(cres.value() == .ingest);
        }

        // Unfreeze with deliberately smaller `fence_epoch = 1` (Raft index order supersedes clock skew!).
        _ = try cluster_rebalance.commitDurableFreezeBarrier(node, 101, false, 1, 5 * std.time.ns_per_s);
        {
            var j = try sdk.protocol.json.Document.parse(a, "{\"fields\":{\"title\":\"crash recovery doc 6\"}}", .{ .nodes = 32, .depth = 8 });
            defer j.deinit();
            var req: ?*sdk.Request = try sdk.Request.mutation(client.environment(), .{ .domain = domain, .operation = .put, .key = .{ .kind = "doc", .key = "crash-doc-6" } }, "crash-doc-6", &j.value, 64 * 1024, .{ .nodes = 32, .depth = 8 });
            defer if (req) |r| r.release();
            const res = try Helper.call(io, client, &req);
            defer res.release();
            try std.testing.expect(res.value() == .mutation and res.value().mutation == .applied);
        }

        // Simulate a Phase 2 pre-cutover crash: stage shard `501` (writing real WAL entries + `shards/shard-501`),
        // durably freeze source `101`, and record a `.preparing` task owned by THIS boot (`node.boot`).
        {
            var work_rel_buf: [96]u8 = undefined;
            var work = try cluster_rebalance.createIsolatedStageDir(node, "test-split", &work_rel_buf);
            defer {
                work.dir.close(io);
                node.dir.deleteTree(io, work.rel) catch {};
            }
            var src_d = try work.dir.createDirPathOpen(io, "src", .{});
            defer src_d.close(io);
            var left_d = try work.dir.createDirPathOpen(io, "left", .{});
            defer left_d.close(io);
            var right_d = try work.dir.createDirPathOpen(io, "right", .{});
            defer right_d.close(io);
            var warm = try cluster_rebalance.pullShardSnapshotToDir(node, 101, &voters, .shard, 0, 0, src_d, 20 * std.time.ns_per_s);
            defer warm.deinit(a);
            var split_res = try shard_split.splitStagedDir(a, io, node.storageIo(), src_d, warm.parts, left_d, right_d, .{
                .kind = "doc",
                .source_shard_id = 101,
                .source_range_first = 0,
                .source_range_last = max_u64,
                .split_key = mid,
                .left_shard_id = 501,
                .right_shard_id = 502,
                .body_part_bytes = 64 * 1024,
                .closed_hlc = warm.closed_ts,
            });
            defer split_res.deinit(a);
            try cluster_rebalance.stageStagedDirOnVoters(node, 501, "doc", 0, mid - 1, &voters, left_d, split_res.left_parts, true, true);
        }
        // Commit a real Raft entry on staged shard `501` so `SharedWal` has live entries & HardState for group 501!
        _ = try cluster_rebalance.commitDurableFreezeBarrier(node, 501, false, 77, 5 * std.time.ns_per_s);
        // Freeze source `101` and leave an uncompleted `.preparing` task owned by this boot.
        _ = try cluster_rebalance.commitDurableFreezeBarrier(node, 101, true, 88, 5 * std.time.ns_per_s);
        const orphan_prep_id: [16]u8 = @splat(0x91);
        const cur_epoch = blk_ep: {
            node.raft_lock.lockUncancelable(io);
            defer node.raft_lock.unlock(io);
            break :blk_ep node.meta.topology_epoch;
        };
        const pcmd = try meta_state.encodeCommand(a, .{ .put_layout_task = .{
            .id = orphan_prep_id,
            .request_digest = @splat(0xAA),
            .decision = @intFromEnum(wire.layout.Decision.accepted),
            .phase = @intFromEnum(wire.layout.Phase.preparing),
            .started = 10,
            .activated = 0,
            .completed = 0,
            .owner_node = 1,
            .owner_boot = node.boot,
            .expected_epoch = cur_epoch,
        } });
        defer pcmd.release();
        try cluster_control.submitToMetaLeader(node, pcmd, 5 * std.time.ns_per_s);
    }

    // Phase C: Reboot after pre-cutover crash! Retry Split (`101 -> {501, 502}`) reusing `left_scope = 501`,
    //          then simulate a post-cutover `.finishing` crash (`expected_epoch < cur_epoch`) and verify
    //          subsequent Merge (`{501, 502} -> 503`) auto-finalizes the orphaned `.finishing` task!
    {
        const node = try Helper.bootNode(root_env, dir.dir, domain, &voters, &shard_specs, &creds, ingress_plan, loopback0);
        defer node.destroy();
        const client = try Helper.openClient(a, io, node.clientAddress().getPort(), domain, ingress_plan);
        defer {
            client.close();
            client.join() catch {};
            client.destroy() catch {};
        }

        // Capture routes digest before retry Split.
        var pre_rev: [32]u8 = undefined;
        {
            var rreq: ?*sdk.Request = try sdk.Request.routes(client.environment(), @splat(0));
            defer if (rreq) |r| r.release();
            const rres = try Helper.call(io, client, &rreq);
            defer rres.release();
            try std.testing.expect(rres.value() == .routes);
            pre_rev = rres.value().routes.revision;
        }

        // Retry Split reusing `left_scope = 501`! `reconcileOrphanedLayoutTasks` MUST cancel the
        // crashed-boot `.preparing` task, durably unfreeze `101`, tombstone orphaned `501` WAL/dir,
        // and complete the fresh Split cleanly with ZERO corruption!
        const retry_split_id: [16]u8 = @splat(0x92);
        {
            var sreq: ?*sdk.Request = try sdk.Request.layout(client.environment(), .begin_layout, .{
                .domain = domain,
                .id = retry_split_id,
                .operation = .{ .split = .{
                    .source_scope = 101,
                    .split_key = mid,
                    .left_scope = 501,
                    .left_nodes = &voters,
                    .right_scope = 502,
                    .right_nodes = &voters,
                } },
                .expected = pre_rev,
            }, 256 * 1024);
            defer if (sreq) |r| r.release();
            const sres = try Helper.call(io, client, &sreq);
            defer sres.release();
            try std.testing.expect(sres.value() == .layout);
            try std.testing.expectEqual(wire.layout.Decision.accepted, sres.value().layout.decision);
            try std.testing.expectEqual(wire.layout.Phase.completed, sres.value().layout.phase);
        }

        // Verify crashed-boot `.preparing` task was cancelled and all 7 docs are searchable!
        {
            const orphan_prep_id: [16]u8 = @splat(0x91);
            var greq: ?*sdk.Request = try sdk.Request.layout(client.environment(), .get_layout, .{ .domain = domain, .id = orphan_prep_id }, 64 * 1024);
            defer if (greq) |r| r.release();
            const gres = try Helper.call(io, client, &greq);
            defer gres.release();
            try std.testing.expect(gres.value() == .layout);
            try std.testing.expectEqual(wire.layout.Phase.cancelled, gres.value().layout.phase);
        }
        {
            var q: ?*sdk.Request = try sdk.Request.search(client.environment(), .{ .kinds = &doc_kinds, .query = .match_all, .mode = .fresh, .limit = 20 }, 256 * 1024);
            defer if (q) |r| r.release();
            const r = try Helper.call(io, client, &q);
            defer r.release();
            try std.testing.expect(r.value() == .search);
            try std.testing.expectEqual(@as(u64, 7), r.value().search.count);
        }

        // 1) Dead coordinator (`owner_node = 99`) in `.finishing` WITHOUT `cutover_committed`
        //    (even though `expected_epoch < cur_epoch`, simulating concurrent `set_meta_membership`
        //    bumping `topology_epoch`) AND shard `501` durably frozen -> `reconcileOrphanedLayoutTasks`
        //    MUST fence + mark it `.cancelled` (NEVER falsely `.completed`) AND durably unfreeze `501`!
        const orphan_uncommitted_fin_id: [16]u8 = @splat(0x95);
        const cur_epoch = blk_ep2: {
            node.raft_lock.lockUncancelable(io);
            defer node.raft_lock.unlock(io);
            break :blk_ep2 node.meta.topology_epoch;
        };
        {
            _ = try cluster_rebalance.commitDurableFreezeBarrier(node, 501, true, 555, 5 * std.time.ns_per_s);
            const fcmd = try meta_state.encodeCommand(a, .{ .put_layout_task = .{
                .id = orphan_uncommitted_fin_id,
                .request_digest = @splat(0xBC),
                .decision = @intFromEnum(wire.layout.Decision.accepted),
                .phase = @intFromEnum(wire.layout.Phase.finishing),
                .started = 40,
                .activated = 41,
                .completed = 0,
                .owner_node = 99,
                .owner_boot = @splat(0xCD),
                .expected_epoch = cur_epoch - 1,
                .cutover_committed = false,
            } });
            defer fcmd.release();
            try cluster_control.submitToMetaLeader(node, fcmd, 5 * std.time.ns_per_s);

            cluster_control.reconcileOrphanedLayoutTasks(node);
            var greq: ?*sdk.Request = try sdk.Request.layout(client.environment(), .get_layout, .{ .domain = domain, .id = orphan_uncommitted_fin_id }, 64 * 1024);
            defer if (greq) |r| r.release();
            const gres = try Helper.call(io, client, &greq);
            defer gres.release();
            try std.testing.expect(gres.value() == .layout);
            try std.testing.expectEqual(wire.layout.Phase.cancelled, gres.value().layout.phase);

            // Shard `501` MUST be durably unfrozen now!
            node.raft_lock.lockUncancelable(io);
            const still_fenced = node.local_shards.get(501).?.isTopologyFenced();
            node.raft_lock.unlock(io);
            try std.testing.expect(!still_fenced);
        }

        // 2) Inject an orphaned post-cutover `.finishing` task (`cutover_committed == true`),
        //    then run Merge `{501, 502} -> 503` -> MUST auto-finalize orphaned `.finishing` to `.completed`
        //    instead of permanently wedging `.occupied`!
        const orphan_fin_id: [16]u8 = @splat(0x93);
        {
            const fcmd = try meta_state.encodeCommand(a, .{ .put_layout_task = .{
                .id = orphan_fin_id,
                .request_digest = @splat(0xBB),
                .decision = @intFromEnum(wire.layout.Decision.accepted),
                .phase = @intFromEnum(wire.layout.Phase.finishing),
                .started = 50,
                .activated = 51,
                .completed = 0,
                .owner_node = 99,
                .owner_boot = @splat(0xCC),
                .expected_epoch = cur_epoch - 1,
                .cutover_committed = true,
            } });
            defer fcmd.release();
            try cluster_control.submitToMetaLeader(node, fcmd, 5 * std.time.ns_per_s);
        }

        var post_split_rev: [32]u8 = undefined;
        {
            var rreq: ?*sdk.Request = try sdk.Request.routes(client.environment(), @splat(0));
            defer if (rreq) |r| r.release();
            const rres = try Helper.call(io, client, &rreq);
            defer rres.release();
            try std.testing.expect(rres.value() == .routes);
            post_split_rev = rres.value().routes.revision;
        }
        const merge_id: [16]u8 = @splat(0x94);
        {
            var mreq: ?*sdk.Request = try sdk.Request.layout(client.environment(), .begin_layout, .{
                .domain = domain,
                .id = merge_id,
                .operation = .{ .merge = .{
                    .left_scope = 501,
                    .right_scope = 502,
                    .target_scope = 503,
                    .target_nodes = &voters,
                } },
                .expected = post_split_rev,
            }, 256 * 1024);
            defer if (mreq) |r| r.release();
            const mres = try Helper.call(io, client, &mreq);
            defer mres.release();
            try std.testing.expect(mres.value() == .layout);
            try std.testing.expectEqual(wire.layout.Decision.accepted, mres.value().layout.decision);
            try std.testing.expectEqual(wire.layout.Phase.completed, mres.value().layout.phase);
        }
        {
            var greq: ?*sdk.Request = try sdk.Request.layout(client.environment(), .get_layout, .{ .domain = domain, .id = orphan_fin_id }, 64 * 1024);
            defer if (greq) |r| r.release();
            const gres = try Helper.call(io, client, &greq);
            defer gres.release();
            try std.testing.expect(gres.value() == .layout);
            try std.testing.expectEqual(wire.layout.Phase.completed, gres.value().layout.phase);
        }
    }

    // Phase D: Final reboot after Split + Crash Recovery + Merge -> verify all 7 docs survive on shard 503!
    {
        const node = try Helper.bootNode(root_env, dir.dir, domain, &voters, &shard_specs, &creds, ingress_plan, loopback0);
        defer node.destroy();
        const client = try Helper.openClient(a, io, node.clientAddress().getPort(), domain, ingress_plan);
        defer {
            client.close();
            client.join() catch {};
            client.destroy() catch {};
        }

        var q: ?*sdk.Request = try sdk.Request.search(client.environment(), .{ .kinds = &doc_kinds, .query = .match_all, .mode = .fresh, .limit = 20 }, 256 * 1024);
        defer if (q) |r| r.release();
        const r = try Helper.call(io, client, &q);
        defer r.release();
        try std.testing.expect(r.value() == .search);
        try std.testing.expectEqual(@as(u64, 7), r.value().search.count);
    }
}

test "ZS-371 orphan control-plane task recovery, multi-shard closed schema roll-forward, and cancel_schema" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    const sdk = @import("../../client.zig");
    const max_u64 = std.math.maxInt(u64);
    const mid: u64 = max_u64 / 2;

    const root_env = try envs.Environment.create(a, io, null);
    defer root_env.destroy() catch unreachable;

    var dir = std.testing.tmpDir(.{});
    defer dir.cleanup();

    var s_v1 = model_schema.Schema.init(a);
    defer s_v1.deinit();
    _ = try s_v1.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true });

    const domain: [16]u8 = @splat(0x71);
    const creds = [_]gw_config.Credential{.{ .client = "admin", .token_sha256 = testTokenHash(), .management = true }};
    const voters = [_]t.NodeId{1};
    const shard_specs = [_]ShardSpec{
        .{ .shard_id = 101, .kind = "art", .range_first = 0, .range_last = mid, .voters = &voters, .schema = &s_v1 },
        .{ .shard_id = 102, .kind = "art", .range_first = mid + 1, .range_last = max_u64, .voters = &voters, .schema = &s_v1 },
    };
    const loopback0 = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
    const ingress_plan = ingress_mod.Plan{
        .listen = loopback0,
        .certificate = "testdata/client-tls/localhost.pem",
        .private_key = "testdata/client-tls/localhost-key.pem",
        .connections = 8,
        .call_budget = 8,
        .frame_bytes = 64 * 1024,
        .input_bytes = 512 * 1024,
        .response_bytes = 512 * 1024,
        .handshake_ns = 5 * std.time.ns_per_s,
        .drain_ns = 5 * std.time.ns_per_s,
        .certificate_bytes = 64 * 1024,
    };
    const node = try ClusterNode.create(root_env, dir.dir, .{
        .domain = domain,
        .node_id = 1,
        .peer_listen = loopback0,
        .meta_voters = &voters,
        .shards = &shard_specs,
        .credentials = &creds,
        .ingress = ingress_plan,
        .cpu_workers = 2,
        .data_heap_bytes = 32 * 1024 * 1024,
        .control_heap_bytes = 32 * 1024 * 1024,
        .native_heap_bytes = 32 * 1024 * 1024,
        .wal_segment_bytes = 256 * 1024,
        .body_part_bytes = 64 * 1024,
        .checkpoint_wal_bytes = 1024 * 1024,
        .tick_ms = 10,
    });
    defer node.destroy();
    try node.awaitReady(5 * std.time.ns_per_s);

    const client = try sdk.Client.create(a, io, .{
        .endpoint = .{ .host = "127.0.0.1", .port = node.clientAddress().getPort(), .server_name = "localhost" },
        .trust = .{ .file = "testdata/client-tls/localhost.pem" },
        .credential = "test-secret",
        .expected_domain = domain,
        .expected_client = "admin",
        .heap_bytes = 4 << 20,
        .active_calls = 4,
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

    // Seed docs across BOTH shards 101 and 102.
    for (0..8) |i| {
        var kbuf: [24]u8 = undefined;
        const key = std.fmt.bufPrint(&kbuf, "art-{d}", .{i}) catch unreachable;
        var j = try sdk.protocol.json.Document.parse(a, "{\"fields\":{\"title\":\"hello world\"}}", .{ .nodes = 32, .depth = 8 });
        defer j.deinit();
        var req: ?*sdk.Request = try sdk.Request.mutation(client.environment(), .{ .domain = domain, .operation = .put, .key = .{ .kind = "art", .key = key } }, key, &j.value, 64 * 1024, .{ .nodes = 32, .depth = 8 });
        defer if (req) |r| r.release();
        const res = try client.callSync(&req, null);
        defer res.release();
        try std.testing.expect(res.value() == .mutation and res.value().mutation == .applied);
    }

    // 1. Inject orphaned `.preparing` membership, owner, and schema tasks from a dead coordinator (node 99)
    //    plus a volatile `"FRZE"` on shard 101. `reconcileOrphanedControlTasks` MUST clear all three
    //    and unfreeze shard 101!
    const dead_mem_id: [16]u8 = @splat(0xA1);
    const dead_own_id: [16]u8 = @splat(0xA2);
    const dead_sch_id: [16]u8 = @splat(0xA3);
    {
        const mcmd = try meta_state.encodeCommand(a, .{ .put_membership_task = .{
            .id = dead_mem_id,
            .request_digest = @splat(1),
            .decision = 0,
            .started = 5,
            .completed = 0,
            .owner_node = 99,
            .owner_boot = @splat(0xEE),
        } });
        defer mcmd.release();
        try cluster_control.submitToMetaLeader(node, mcmd, 5 * std.time.ns_per_s);

        const ocmd = try meta_state.encodeCommand(a, .{ .put_owner_task = .{
            .id = dead_own_id,
            .scope = 101,
            .request_digest = @splat(2),
            .decision = 0,
            .phase = 0,
            .owner = 1,
            .started = 6,
            .completed = 0,
            .owner_node = 99,
            .owner_boot = @splat(0xEE),
        } });
        defer ocmd.release();
        try cluster_control.submitToMetaLeader(node, ocmd, 5 * std.time.ns_per_s);

        {
            node.mgmt_lock.lockUncancelable(io);
            defer node.mgmt_lock.unlock(io);
            cluster_control.reconcileOrphanedControlTasks(node);
        }

        {
            node.raft_lock.lockUncancelable(io);
            defer node.raft_lock.unlock(io);
            try std.testing.expect(node.meta.membership_tasks.get(dead_mem_id).?.completed != 0);
            try std.testing.expectEqual(@as(u8, @intFromEnum(wire.owner.Phase.superseded)), node.meta.owner_tasks.get(dead_own_id).?.phase);
            try std.testing.expect(!node.meta.hasActiveControlPlaneTask());
        }

        // Now inject an orphaned `.preparing` schema task + volatile `"FRZE"` on shard 101.
        try cluster_rebalance.setShardFreezeOnVoters(node, 101, &voters, true);
        const scmd = try meta_state.encodeCommand(a, .{ .put_schema_task = .{ .rec = .{
            .id = dead_sch_id,
            .request_digest = @splat(3),
            .decision = 0,
            .epoch = 2,
            .phase = @intFromEnum(wire.schema.Phase.preparing),
            .cut_index = 7,
            .cut_visible = 7,
            .has_closed = false,
            .closed_index = 0,
            .closed_visible = 0,
            .has_activated = false,
            .activated_index = 0,
            .activated_visible = 0,
            .owner_node = 99,
            .owner_boot = @splat(0xEE),
        } } });
        defer scmd.release();
        try cluster_control.submitToMetaLeader(node, scmd, 5 * std.time.ns_per_s);

        {
            node.mgmt_lock.lockUncancelable(io);
            defer node.mgmt_lock.unlock(io);
            cluster_control.reconcileOrphanedControlTasks(node);
        }

        {
            node.raft_lock.lockUncancelable(io);
            defer node.raft_lock.unlock(io);
            try std.testing.expectEqual(@as(u8, @intFromEnum(wire.schema.Phase.aborted)), node.meta.schema_tasks.get(dead_sch_id).?.phase);
            try std.testing.expect(!node.local_shards.get(101).?.isTopologyFenced());
        }
    }

    // 2. Simulate coordinator crash mid-evolution AFTER committing `.closed` + `pending_schema_def_bytes`
    //    AND applying `BRSHDSCH` ONLY to shard 101 (leaving shard 102 and `MetaState.schemas` on v1).
    const old_s = try node.retainSchema("art");
    defer old_s.release();
    var s_v2_raw = model_schema.Schema.init(a);
    defer s_v2_raw.deinit();
    _ = try s_v2_raw.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true });
    _ = try s_v2_raw.addField(.{ .name = "tag", .type = .text, .indexed = true, .stored = true });
    const next_s = try source_schema.Schema.create(node.native_env, "art", &s_v2_raw, &.{});
    defer next_s.release();

    const f_rules = [_]schema_def.Field{
        .{ .target = "tag", .source = null, .missing = .absent },
        .{ .target = "title", .source = "title", .missing = .absent },
    };
    var def = try schema_def.Definition.create(a, old_s, next_s, .{ .fields = &f_rules });
    defer def.deinit();

    const closed_sch_id: [16]u8 = @splat(0xA4);
    var req_dig: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(def.bytes, &req_dig, .{});

    try cluster_rebalance.setShardFreezeOnVoters(node, 101, &voters, true);
    try cluster_rebalance.setShardFreezeOnVoters(node, 102, &voters, true);
    {
        const ccmd = try meta_state.encodeCommand(a, .{ .put_schema_task = .{
            .rec = .{
                .id = closed_sch_id,
                .request_digest = req_dig,
                .decision = @intFromEnum(wire.schema.Decision.accepted),
                .epoch = 3,
                .phase = @intFromEnum(wire.schema.Phase.closed),
                .cut_index = 10,
                .cut_visible = 10,
                .has_closed = true,
                .closed_index = 11,
                .closed_visible = 11,
                .has_activated = false,
                .activated_index = 0,
                .activated_visible = 0,
                .owner_node = 99,
                .owner_boot = @splat(0xDD),
            },
            .pending_def_bytes = def.bytes,
        } });
        defer ccmd.release();
        try cluster_control.submitToMetaLeader(node, ccmd, 5 * std.time.ns_per_s);

        // Apply `BRSHDSCH` ONLY to shard 101 (simulating partial failure / crash before shard 102!).
        const b101 = try shard_codec.encodeSchemaChange(a, 101, def.bytes);
        defer b101.release();
        _ = try node.submitToShardLeader(101, b101, 10 * std.time.ns_per_s, null);
    }

    // Verify true split state: shard 101 is v2, shard 102 is still v1, and `cancel_schema` returns `.retired`!
    {
        const w101 = node.retainLocalShard(101).?;
        defer node.releaseShardWorker(w101);
        const w102 = node.retainLocalShard(102).?;
        defer node.releaseShardWorker(w102);
        try std.testing.expectEqualSlices(u8, &next_s.fingerprint, &w101.readPublishedSchemaFingerprint());
        try std.testing.expectEqualSlices(u8, &old_s.fingerprint, &w102.readPublishedSchemaFingerprint());

        var creq: ?*sdk.Request = try sdk.Request.schema(client.environment(), .cancel_schema, .{ .domain = domain, .id = closed_sch_id }, 64 * 1024);
        defer if (creq) |r| r.release();
        const cres = try client.callSync(&creq, null);
        defer cres.release();
        try std.testing.expect(cres.value() == .schema);
        try std.testing.expectEqual(wire.schema.Decision.retired, cres.value().schema.decision);
        try std.testing.expectEqual(wire.schema.Phase.closed, cres.value().schema.phase);
    }

    // `reconcileOrphanedControlTasks` MUST deterministically roll forward shard 102, update MetaState,
    // lift `"FRZE"`, mark `.checkpointed`, and clear `pending_schema_def_bytes`!
    node.mgmt_lock.lockUncancelable(io);
    cluster_control.reconcileOrphanedControlTasks(node);
    node.mgmt_lock.unlock(io);

    {
        const w101 = node.retainLocalShard(101).?;
        defer node.releaseShardWorker(w101);
        const w102 = node.retainLocalShard(102).?;
        defer node.releaseShardWorker(w102);
        try std.testing.expectEqualSlices(u8, &next_s.fingerprint, &w101.readPublishedSchemaFingerprint());
        try std.testing.expectEqualSlices(u8, &next_s.fingerprint, &w102.readPublishedSchemaFingerprint());
        try std.testing.expect(!w101.isTopologyFenced());
        try std.testing.expect(!w102.isTopologyFenced());

        node.raft_lock.lockUncancelable(io);
        defer node.raft_lock.unlock(io);
        try std.testing.expectEqual(@as(u8, @intFromEnum(wire.schema.Phase.checkpointed)), node.meta.schema_tasks.get(closed_sch_id).?.phase);
        try std.testing.expectEqual(@as(usize, 0), node.meta.pending_schema_def_bytes.len);
        try std.testing.expectEqualSlices(u8, &next_s.fingerprint, &node.meta.schemas.get("art").?.fingerprint);
    }

    // Writes using the new v2 `tag` field now succeed on BOTH shards!
    for (0..6) |i| {
        var kbuf: [24]u8 = undefined;
        const key = std.fmt.bufPrint(&kbuf, "art-v2-{d}", .{i}) catch unreachable;
        var j = try sdk.protocol.json.Document.parse(a, "{\"fields\":{\"title\":\"after rollforward\",\"tag\":\"v2\"}}", .{ .nodes = 32, .depth = 8 });
        defer j.deinit();
        var req: ?*sdk.Request = try sdk.Request.mutation(client.environment(), .{ .domain = domain, .operation = .put, .key = .{ .kind = "art", .key = key } }, key, &j.value, 64 * 1024, .{ .nodes = 32, .depth = 8 });
        defer if (req) |r| r.release();
        const res = try client.callSync(&req, null);
        defer res.release();
        try std.testing.expect(res.value() == .mutation and res.value().mutation == .applied);
    }
}

test "ZS-371 Meta-Raft PULL rejects non-leader, follower meta install checks monotonicity, and encrypted mountPreservedLocalShard recovers" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    const codec = @import("../codec.zig");
    const max_u64 = std.math.maxInt(u64);

    const root_env = try envs.Environment.create(a, io, null);
    defer root_env.destroy() catch unreachable;

    var dirs: [3]std.testing.TmpDir = undefined;
    for (&dirs) |*d| d.* = std.testing.tmpDir(.{});
    defer for (&dirs) |*d| d.cleanup();

    var s_raw = model_schema.Schema.init(a);
    defer s_raw.deinit();
    _ = try s_raw.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true });

    const domain: [16]u8 = @splat(0x72);
    const creds = [_]gw_config.Credential{.{ .client = "admin", .token_sha256 = testTokenHash(), .management = true }};
    // Meta voters `{1, 2}` (so we have both a Meta leader and a Meta follower for `"PULL"` testing),
    // while node 3 is a non-Meta-voter shard replica (the exact topology where pre-`"SCHR"` crashes
    // leave a surviving encrypted shard in `boot_unmounted_wal` on reboot!).
    const meta_voters = [_]t.NodeId{ 1, 2 };
    const shard_voters = [_]t.NodeId{ 1, 2, 3 };
    const shard_specs = [_]ShardSpec{
        .{ .shard_id = 101, .kind = "doc", .range_first = 0, .range_last = max_u64, .voters = &shard_voters, .schema = &s_raw },
    };
    const kek: [32]u8 = @splat(0x4B);
    const loopback0 = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
    const ingress_plan = ingress_mod.Plan{
        .listen = loopback0,
        .certificate = "testdata/client-tls/localhost.pem",
        .private_key = "testdata/client-tls/localhost-key.pem",
        .connections = 8,
        .call_budget = 8,
        .frame_bytes = 64 * 1024,
        .input_bytes = 512 * 1024,
        .response_bytes = 512 * 1024,
        .handshake_ns = 5 * std.time.ns_per_s,
        .drain_ns = 5 * std.time.ns_per_s,
        .certificate_bytes = 64 * 1024,
    };

    var nodes: [3]?*ClusterNode = .{ null, null, null };
    defer for (&nodes) |*np| if (np.*) |n| {
        n.destroy();
        np.* = null;
    };
    for (0..3) |i| {
        nodes[i] = try ClusterNode.create(root_env, dirs[i].dir, .{
            .domain = domain,
            .node_id = i + 1,
            .peer_listen = loopback0,
            .meta_voters = &meta_voters,
            .shards = &shard_specs,
            .credentials = &creds,
            .ingress = ingress_plan,
            .encryption_kek = kek,
            .cpu_workers = 2,
            .data_heap_bytes = 32 * 1024 * 1024,
            .control_heap_bytes = 32 * 1024 * 1024,
            .native_heap_bytes = 32 * 1024 * 1024,
            .wal_segment_bytes = 256 * 1024,
            .body_part_bytes = 64 * 1024,
            .checkpoint_wal_bytes = 1024 * 1024,
            .tick_ms = 10,
        });
    }
    for (0..3) |i| {
        for (0..3) |j| {
            if (i == j) continue;
            try nodes[i].?.addPeer(j + 1, nodes[j].?.peerAddress());
        }
    }
    for (nodes) |n| try n.?.awaitReady(15 * std.time.ns_per_s);

    // 1. Identify Meta-Raft leader vs non-leader Meta follower among `{1, 2}` and verify `"PULL"` rejects non-leader!
    var meta_ldr_idx: usize = 0;
    var meta_flw_idx: usize = 1;
    for (0..2) |idx| {
        const n = nodes[idx].?;
        n.raft_lock.lockUncancelable(io);
        const is_ldr = n.raft_host.isLeader(t.meta_group);
        n.raft_lock.unlock(io);
        if (is_ldr) {
            meta_ldr_idx = idx;
            meta_flw_idx = 1 - idx;
            break;
        }
    }

    var pull_w = codec.Writer{ .allocator = a };
    defer pull_w.deinit();
    try pull_w.bytes.appendSlice(a, "PULL");
    try pull_w.int(u64, t.meta_group);

    // Non-leader follower MUST reject `"PULL"` with `NotLeader` (surfaced over RPC as `RemoteRpcFailed`).
    try std.testing.expectError(
        error.RemoteRpcFailed,
        nodes[meta_ldr_idx].?.rpc.call(meta_flw_idx + 1, .shard_snapshot, pull_w.bytes.items, 5 * std.time.ns_per_s),
    );
    // Leader MUST serve `"PULL"` cleanly.
    const pulled_meta = try nodes[meta_flw_idx].?.rpc.call(meta_ldr_idx + 1, .shard_snapshot, pull_w.bytes.items, 5 * std.time.ns_per_s);
    defer a.free(pulled_meta);
    var dec_meta = try meta_state.MetaState.decodeSnapshot(a, pulled_meta);
    defer dec_meta.deinit();
    try std.testing.expect(dec_meta.placements.contains(101));

    // 2. Persist `"doc"` schema + placement in Meta-Raft, write 2 encrypted documents to shard 101
    //    (checkpointing node 3 after doc 1 so doc 2 lives ONLY in node 3's WAL tail), shut down
    //    node 3 without re-checkpointing, wipe its cached `meta.ckpt` (non-Meta-voter!), and reboot
    //    with `.shards = &.{}` so boot preserves shard 101 in `boot_unmounted_wal`.
    //    Reconciliation MUST invoke `mountPreservedLocalShard` with `cipher_handle`, decrypt doc 1,
    //    replay doc 2 from WAL, and drain `boot_unmounted_wal`!
    {
        const doc_s = try nodes[0].?.retainSchema("doc");
        defer doc_s.release();
        const sbytes = try schema_def.Definition.encodeSingleSchema(a, doc_s);
        defer a.free(sbytes);
        const scmd = try meta_state.encodeCommand(a, .{ .put_schema = .{
            .kind = "doc",
            .fingerprint = doc_s.fingerprint,
            .schema_bytes = sbytes,
        } });
        defer scmd.release();
        try cluster_control.submitToMetaLeader(nodes[0].?, scmd, 5 * std.time.ns_per_s);

        const pcmd = try meta_state.encodeCommand(a, .{ .put_placement = .{
            .shard_id = 101,
            .kind = "doc",
            .range_first = 0,
            .range_last = max_u64,
            .voters = &shard_voters,
            .epoch = 2,
        } });
        defer pcmd.release();
        try cluster_control.submitToMetaLeader(nodes[0].?, pcmd, 5 * std.time.ns_per_s);
    }
    const write_body = try shard_codec.encodeCanonicalEntity(a, &.{
        .{ .name = "title", .type_tag = "text", .values = &.{"encrypted-preserved-doc"} },
    }, &.{});
    defer a.free(write_body);
    const batch = try shard_state.encodeBatch(a, 101, &.{.{
        .op = .put,
        .key = "enc-1",
        .request_id = "enc-req-1",
        .request_digest = @splat(1),
        .body = write_body,
    }});
    defer batch.release();
    _ = try nodes[0].?.submitToShardLeader(101, batch, 10 * std.time.ns_per_s, null);
    for (nodes) |n| n.?.waitAllShardsApplyIdle();
    try nodes[2].?.checkpointAllLocalShards();

    // Write a second uncheckpointed entry so node 3 has encrypted WAL tail > shard.ckpt!
    const batch2 = try shard_state.encodeBatch(a, 101, &.{.{
        .op = .put,
        .key = "enc-2",
        .request_id = "enc-req-2",
        .request_digest = @splat(2),
        .body = write_body,
    }});
    defer batch2.release();
    _ = try nodes[0].?.submitToShardLeader(101, batch2, 10 * std.time.ns_per_s, null);
    const wait_end = std.Io.Clock.awake.now(io).nanoseconds + @as(i96, 5 * std.time.ns_per_s);
    while (std.Io.Clock.awake.now(io).nanoseconds < wait_end) {
        if (nodes[2].?.retainLocalShard(101)) |w3| {
            const live = w3.metricSnapshot().live_docs;
            nodes[2].?.releaseShardWorker(w3);
            if (live >= 2) break;
        }
        try io.sleep(.fromMilliseconds(20), .awake);
    }

    // Tear down node 3 WITHOUT re-checkpointing, wipe its cached `meta.ckpt` (non-Meta-voter),
    // and reboot with empty bootstrap `.shards = &.{}` (with NO peers yet so boot puts 101 in `boot_unmounted_wal`).
    nodes[2].?.destroy();
    nodes[2] = null;
    dirs[2].dir.deleteFile(io, meta_ckpt_file) catch {};

    nodes[2] = try ClusterNode.create(root_env, dirs[2].dir, .{
        .domain = domain,
        .node_id = 3,
        .peer_listen = loopback0,
        .meta_voters = &meta_voters,
        .shards = &.{},
        .credentials = &creds,
        .ingress = ingress_plan,
        .encryption_kek = kek,
        .cpu_workers = 2,
        .data_heap_bytes = 32 * 1024 * 1024,
        .control_heap_bytes = 32 * 1024 * 1024,
        .native_heap_bytes = 32 * 1024 * 1024,
        .wal_segment_bytes = 256 * 1024,
        .body_part_bytes = 64 * 1024,
        .checkpoint_wal_bytes = 1024 * 1024,
        .tick_ms = 10,
    });
    // Prove shard 101 was preserved in `boot_unmounted_wal` before peering/reconciliation!
    {
        nodes[2].?.raft_lock.lockUncancelable(io);
        defer nodes[2].?.raft_lock.unlock(io);
        try std.testing.expect(!nodes[2].?.local_shards.contains(101));
        try std.testing.expect(nodes[2].?.install.boot_unmounted_wal.contains(raft_host.shardGroup(101)));
    }
    try nodes[2].?.addPeer(1, nodes[0].?.peerAddress());
    try nodes[2].?.addPeer(2, nodes[1].?.peerAddress());
    try nodes[0].?.addPeer(3, nodes[2].?.peerAddress());
    try nodes[1].?.addPeer(3, nodes[2].?.peerAddress());

    // Trigger Meta sync + shard reconcile on node 3 -> `mountPreservedLocalShard` decrypts and remounts shard 101!
    const remount_deadline = std.Io.Clock.awake.now(io).nanoseconds + @as(i96, 10 * std.time.ns_per_s);
    var remounted_docs: u64 = 0;
    while (std.Io.Clock.awake.now(io).nanoseconds < remount_deadline) {
        _ = cluster_control.syncMetaFromLeader(nodes[2].?);
        cluster_rebalance.reconcileLocalShardsFromMeta(nodes[2].?, true);
        if (nodes[2].?.retainLocalShard(101)) |w3| {
            remounted_docs = w3.metricSnapshot().live_docs;
            nodes[2].?.releaseShardWorker(w3);
            if (remounted_docs >= 2) break;
        }
        try io.sleep(.fromMilliseconds(30), .awake);
    }
    try std.testing.expectEqual(@as(u64, 2), remounted_docs);
    {
        nodes[2].?.raft_lock.lockUncancelable(io);
        defer nodes[2].?.raft_lock.unlock(io);
        try std.testing.expect(!nodes[2].?.install.boot_unmounted_wal.contains(raft_host.shardGroup(101)));
    }
}

test "ZS-371 BKIN failure visibility, rebindIdentityLocked warm restart, and drop_collection reverse queue + ghost edge purge" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    const sdk = @import("../../client.zig");
    const max_u64 = std.math.maxInt(u64);

    const root_env = try envs.Environment.create(a, io, null);
    defer root_env.destroy() catch unreachable;

    var dir = std.testing.tmpDir(.{});
    defer dir.cleanup();

    var art_schema = model_schema.Schema.init(a);
    defer art_schema.deinit();
    _ = try art_schema.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true });

    var author_schema = model_schema.Schema.init(a);
    defer author_schema.deinit();
    _ = try author_schema.addField(.{ .name = "name", .type = .text, .indexed = true, .stored = true });

    const art_refs = [_]source_schema.Reference{.{ .name = "by_author", .target_kind = "author" }};
    const domain: [16]u8 = @splat(0x73);
    const creds = [_]gw_config.Credential{.{ .client = "admin", .token_sha256 = testTokenHash(), .management = true }};
    const voters = [_]t.NodeId{1};
    const shard_specs = [_]ShardSpec{
        .{ .shard_id = 101, .kind = "art", .range_first = 0, .range_last = max_u64, .voters = &voters, .schema = &art_schema, .references = &art_refs },
        .{ .shard_id = 201, .kind = "author", .range_first = 0, .range_last = max_u64, .voters = &voters, .schema = &author_schema },
    };
    const loopback0 = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
    const ingress_plan = ingress_mod.Plan{
        .listen = loopback0,
        .certificate = "testdata/client-tls/localhost.pem",
        .private_key = "testdata/client-tls/localhost-key.pem",
        .connections = 8,
        .call_budget = 8,
        .frame_bytes = 64 * 1024,
        .input_bytes = 512 * 1024,
        .response_bytes = 512 * 1024,
        .handshake_ns = 5 * std.time.ns_per_s,
        .drain_ns = 5 * std.time.ns_per_s,
        .certificate_bytes = 64 * 1024,
    };

    const node = try ClusterNode.create(root_env, dir.dir, .{
        .domain = domain,
        .node_id = 1,
        .peer_listen = loopback0,
        .meta_voters = &voters,
        .shards = &shard_specs,
        .credentials = &creds,
        .ingress = ingress_plan,
        .cpu_workers = 2,
        .data_heap_bytes = 32 * 1024 * 1024,
        .control_heap_bytes = 32 * 1024 * 1024,
        .native_heap_bytes = 32 * 1024 * 1024,
        .wal_segment_bytes = 256 * 1024,
        .body_part_bytes = 64 * 1024,
        .checkpoint_wal_bytes = 1024 * 1024,
        .tick_ms = 10,
    });
    defer node.destroy();
    try node.awaitReady(5 * std.time.ns_per_s);

    const client = try sdk.Client.create(a, io, .{
        .endpoint = .{ .host = "127.0.0.1", .port = node.clientAddress().getPort(), .server_name = "localhost" },
        .trust = .{ .file = "testdata/client-tls/localhost.pem" },
        .credential = "test-secret",
        .expected_domain = domain,
        .expected_client = "admin",
        .heap_bytes = 4 << 20,
        .active_calls = 4,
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

    // 1. Write author "a1" and article "d1" referencing "a1" -> verify incoming reverse edge exists on shard 201!
    {
        var j_a = try sdk.protocol.json.Document.parse(a, "{\"fields\":{\"name\":\"Ada Lovelace\"}}", .{ .nodes = 32, .depth = 8 });
        defer j_a.deinit();
        var ra: ?*sdk.Request = try sdk.Request.mutation(client.environment(), .{ .domain = domain, .operation = .put, .key = .{ .kind = "author", .key = "a1" } }, "req-a1", &j_a.value, 64 * 1024, .{ .nodes = 32, .depth = 8 });
        defer if (ra) |r| r.release();
        const resa = try client.callSync(&ra, null);
        defer resa.release();
        try std.testing.expect(resa.value() == .mutation and resa.value().mutation == .applied);

        var j_d = try sdk.protocol.json.Document.parse(a, "{\"fields\":{\"title\":\"Engines\"},\"references\":{\"by_author\":[{\"kind\":\"author\",\"key\":\"a1\"}]}}", .{ .nodes = 64, .depth = 8 });
        defer j_d.deinit();
        var rd: ?*sdk.Request = try sdk.Request.mutation(client.environment(), .{ .domain = domain, .operation = .put, .key = .{ .kind = "art", .key = "d1" } }, "req-d1", &j_d.value, 64 * 1024, .{ .nodes = 64, .depth = 8 });
        defer if (rd) |r| r.release();
        const resd = try client.callSync(&rd, null);
        defer resd.release();
        try std.testing.expect(resd.value() == .mutation and resd.value().mutation == .applied);
    }
    reverse_coordinator.waitRemoteDrain(node);
    node.waitAllShardsApplyIdle();
    {
        const w201 = node.retainLocalShard(201).?;
        defer node.releaseShardWorker(w201);
        var rev = blk: {
            w201.lock.lockUncancelable(io);
            defer w201.lock.unlock(io);
            break :blk try w201.indexer.exportLiveReverseEdges(a, &w201.engine);
        };
        defer rev.deinit();
        try std.testing.expectEqual(@as(usize, 1), rev.edges.len);
        try std.testing.expectEqualStrings("art", rev.edges[0].source_kind);
    }

    // 2. Verify `recordApplyFailure` sentinel -> real error visibility & `rebindIdentityLocked` updates `restart_identity`.
    {
        const w201 = node.retainLocalShard(201).?;
        defer node.releaseShardWorker(w201);
        w201.recordApplyFailure(error.ShardFenced);
        try std.testing.expect(w201.hasApplyFailure());
        try std.testing.expect(w201.metricSnapshot().apply_failed);
        w201.recordApplyFailure(error.DiskFull);
        try std.testing.expectEqual(@as(?anyerror, error.DiskFull), w201.applyFailure());
        w201.clearApplyFailureAfterRecovery();
        try std.testing.expect(!w201.hasApplyFailure());

        w201.lock.lockUncancelable(io);
        defer w201.lock.unlock(io);
        const orig_rid = w201.restart_identity;
        try w201.rebindIdentityLocked("author", 0, max_u64 / 2);
        try std.testing.expect(!std.mem.eql(u8, &orig_rid, &w201.restart_identity));
        try w201.rebindIdentityLocked("author", 0, max_u64);
        try std.testing.expectEqualSlices(u8, &orig_rid, &w201.restart_identity);
    }

    // 3. Inject a synthetic queued retry reverse batch + `unacked_origins` hold targeting "art",
    //    then `drop_collection("art")` -> MUST purge BOTH:
    //    (a) queued `retry_remote_revs` / `unacked_origins` targeting "art", AND
    //    (b) ghost incoming reverse edges from "art" inside surviving "author" shard 201 (via `BRSHDPRG`)!
    {
        const synth_origin = reverse_coordinator.ReverseOrigin{ .shard_id = 201, .index = 42 };
        reverse_coordinator.beginOrigin(node, synth_origin);
        {
            const dummy_buf = try shard_codec.encodeReverseBatch(a, 101, &.{});
            errdefer dummy_buf.release();
            const tk_dup = try a.dupe(u8, "art");
            errdefer a.free(tk_dup);
            node.rev.done_lock.lockUncancelable(io);
            defer node.rev.done_lock.unlock(io);
            try node.rev.retry_remote_revs.append(a, .{
                .shard_id = 101,
                .payload = dummy_buf,
                .target_kind = tk_dup,
                .origin = synth_origin,
                .next_retry_ns = std.Io.Clock.awake.now(io).nanoseconds + @as(i96, 60 * std.time.ns_per_s),
                .backoff_ms = 5000,
            });
        }
        try std.testing.expect(!reverse_coordinator.isCheckpointSafe(node, 201, 42));
    }

    const drop_res = try client.dropCollectionSync(.{ .domain = domain, .kind = "art" }, null);
    defer drop_res.release();
    try std.testing.expect(drop_res.value() == .collection_drop);
    try std.testing.expect(drop_res.value().collection_drop.found);

    // (a) Queued retry batch + origin hold MUST be released immediately so shard 201 WAL compaction is unblocked!
    try std.testing.expect(reverse_coordinator.isCheckpointSafe(node, 201, 42));
    {
        node.rev.done_lock.lockUncancelable(io);
        defer node.rev.done_lock.unlock(io);
        try std.testing.expectEqual(@as(usize, 0), node.rev.retry_remote_revs.items.len);
    }

    // (b) Surviving "author" shard 201 MUST have 0 ghost incoming reverse edges from dropped "art"
    //     and stay at 0 across checkpoint!
    try node.checkpointAllLocalShards();
    {
        const w201 = node.retainLocalShard(201).?;
        defer node.releaseShardWorker(w201);
        var rev = blk: {
            w201.lock.lockUncancelable(io);
            defer w201.lock.unlock(io);
            break :blk try w201.indexer.exportLiveReverseEdges(a, &w201.engine);
        };
        defer rev.deinit();
        try std.testing.expectEqual(@as(usize, 0), rev.edges.len);
    }
}

test "ZS-357 online schema evolution: lightweight O(1) path, StalePage, multi-chunk remote SCHV, concurrent readers during full_rebuild, and durable BRSHDSCH" {
    const sdk = @import("../../client.zig");
    const a = std.testing.allocator;
    const io = std.testing.io;

    const root_env = try envs.Environment.create(a, io, null);
    defer root_env.destroy() catch unreachable;

    var dirs: [2]std.testing.TmpDir = .{ std.testing.tmpDir(.{}), std.testing.tmpDir(.{}) };
    defer for (&dirs) |*d| d.cleanup();

    var v1_schema = model_schema.Schema.init(a);
    defer v1_schema.deinit();
    _ = try v1_schema.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true });

    const domain: [16]u8 = @splat(0x57);
    var admin_digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash("admin-secret", &admin_digest, .{});
    const creds = [_]gw_config.Credential{.{ .management = true, .client = "admin", .token_sha256 = admin_digest }};
    const meta_voters = [_]t.NodeId{1};
    const v1_only = [_]t.NodeId{1};
    const v2_only = [_]t.NodeId{2};
    const mid: u64 = std.math.maxInt(u64) / 2;
    const shard_specs = [_]ShardSpec{
        .{ .shard_id = 101, .kind = "art", .range_first = 0, .range_last = mid, .voters = &v1_only, .schema = &v1_schema },
        .{ .shard_id = 102, .kind = "art", .range_first = mid + 1, .range_last = std.math.maxInt(u64), .voters = &v2_only, .schema = &v1_schema },
    };
    const loopback0 = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
    const ingress_plan = ingress_mod.Plan{
        .listen = loopback0,
        .certificate = "testdata/client-tls/localhost.pem",
        .private_key = "testdata/client-tls/localhost-key.pem",
        .connections = 16,
        .call_budget = 32,
        .frame_bytes = 64 * 1024,
        .input_bytes = 1024 * 1024,
        .response_bytes = 1024 * 1024,
        .handshake_ns = 5 * std.time.ns_per_s,
        .drain_ns = 5 * std.time.ns_per_s,
        .certificate_bytes = 64 * 1024,
    };

    var nodes: [2]?*ClusterNode = .{ null, null };
    defer for (nodes) |maybe| if (maybe) |n| n.destroy();
    for (0..2) |i| {
        nodes[i] = try ClusterNode.create(root_env, dirs[i].dir, .{
            .domain = domain,
            .node_id = i + 1,
            .peer_listen = loopback0,
            .meta_voters = &meta_voters,
            .shards = &shard_specs,
            .credentials = &creds,
            .ingress = ingress_plan,
            .cpu_workers = 2,
            .data_heap_bytes = 64 * 1024 * 1024,
            .control_heap_bytes = 64 * 1024 * 1024,
            .native_heap_bytes = 64 * 1024 * 1024,
            .wal_segment_bytes = 512 * 1024,
            .body_part_bytes = 512 * 1024,
            .checkpoint_wal_bytes = 4 * 1024 * 1024,
            .tick_ms = 10,
        });
    }
    try nodes[0].?.addPeer(2, nodes[1].?.peerAddress());
    try nodes[1].?.addPeer(1, nodes[0].?.peerAddress());
    try nodes[0].?.awaitReady(5 * std.time.ns_per_s);
    try nodes[1].?.awaitReady(5 * std.time.ns_per_s);

    const client = try sdk.Client.create(a, io, .{
        .endpoint = .{ .host = "127.0.0.1", .port = nodes[0].?.clientAddress().getPort(), .server_name = "localhost" },
        .trust = .{ .file = "testdata/client-tls/localhost.pem" },
        .credential = "admin-secret",
        .expected_domain = domain,
        .expected_client = "admin",
        .heap_bytes = 8 << 20,
        .active_calls = 8,
        .frame_bytes = ingress_plan.frame_bytes,
        .worker_count = 2,
        .stack_bytes = try sdk.Client.stackBytes(2),
        .handshake_ns = 5 * std.time.ns_per_s,
        .drain_ns = 5 * std.time.ns_per_s,
        .certificate_bytes = ingress_plan.certificate_bytes,
    });
    defer {
        client.close();
        client.join() catch {};
        client.destroy() catch {};
    }

    // Seed 2,200 docs into REMOTE Shard 102 (crossing production 2048-doc SCHV chunk boundary!)
    // + 300 docs into LOCAL Shard 101 = 2,500 total docs!
    const total_s101: usize = 300;
    const total_s102: usize = 2200;
    const total_docs: u64 = total_s101 + total_s102;
    {
        const s_v1 = try nodes[0].?.retainSchema("art");
        defer s_v1.release();
        var items101: std.ArrayList(shard_state.MutationItem) = .empty;
        defer items101.deinit(a);
        var items102: std.ArrayList(shard_state.MutationItem) = .empty;
        defer items102.deinit(a);
        var arena = std.heap.ArenaAllocator.init(a);
        defer arena.deinit();
        const aa = arena.allocator();

        const body_fields = [_]@import("../source/effect.zig").FieldRow{
            .{ .name = "title", .type_tag = "text", .values = &.{"alpha omega"} },
        };
        const canon_body = try shard_codec.encodeCanonicalEntity(aa, &body_fields, &.{});

        var c101: usize = 0;
        var c102: usize = 0;
        var seq: usize = 0;
        while (c101 < total_s101 or c102 < total_s102) : (seq += 1) {
            const key = try std.fmt.allocPrint(aa, "k-{d}", .{seq});
            const dig = try @import("../source/identity.zig").entityDigest(.{ .kind = "art", .key = key });
            const khash = std.mem.readInt(u64, dig[0..8], .big);
            const item = shard_state.MutationItem{
                .op = .put,
                .key = key,
                .request_id = try std.fmt.allocPrint(aa, "seed-{d}", .{seq}),
                .request_digest = dig,
                .body = canon_body,
                .schema_fingerprint = s_v1.fingerprint,
                .is_bulk_ingest = false,
            };
            if (khash <= mid) {
                if (c101 < total_s101) {
                    try items101.append(a, item);
                    c101 += 1;
                }
            } else {
                if (c102 < total_s102) {
                    try items102.append(a, item);
                    c102 += 1;
                }
            }
        }
        // Commit in 250-doc batches directly to Shard 101 and Shard 102 leaders.
        var off: usize = 0;
        while (off < items101.items.len) : (off += 250) {
            const end = @min(off + 250, items101.items.len);
            const b = try shard_state.encodeBatch(a, 101, items101.items[off..end]);
            defer b.release();
            _ = try nodes[0].?.submitToShardLeader(101, b, 10 * std.time.ns_per_s, null);
        }
        off = 0;
        while (off < items102.items.len) : (off += 250) {
            const end = @min(off + 250, items102.items.len);
            const b = try shard_state.encodeBatch(a, 102, items102.items[off..end]);
            defer b.release();
            _ = try nodes[1].?.submitToShardLeader(102, b, 10 * std.time.ns_per_s, null);
        }
    }

    const art_kinds = [_][]const u8{"art"};
    const searchCount = struct {
        fn run(c: *sdk.Client, kinds: []const []const u8, field: []const u8, text: []const u8) !u64 {
            var req: ?*sdk.Request = try sdk.Request.search(c.environment(), .{
                .kinds = kinds,
                .query = .{ .term = .{ .field = field, .value = text } },
                .mode = .fresh,
                .limit = 5,
            }, 256 * 1024);
            defer if (req) |r| r.release();
            const res = try c.callSync(&req, .{ .response_bytes = 512 * 1024, .deadline_ns = 15 * std.time.ns_per_s });
            defer res.release();
            if (res.value() == .failure) {
                if (res.value().failure.code == .stale_page or res.value().failure.code == .unavailable) {
                    return error.StaleSnapshot;
                }
                return error.UnexpectedResponse;
            }
            if (res.value() != .search) return error.UnexpectedResponse;
            return res.value().search.count;
        }
    }.run;

    try std.testing.expectEqual(total_docs, try searchCount(client, &art_kinds, "title", "alpha"));

    // Open a paginated search cursor BEFORE lightweight evolution to verify StalePage!
    var cursor_buf: [256]u8 = undefined;
    var cursor_len: usize = 0;
    {
        var req: ?*sdk.Request = try sdk.Request.search(client.environment(), .{
            .kinds = &art_kinds,
            .query = .{ .term = .{ .field = "title", .value = "alpha" } },
            .mode = .fresh,
            .limit = 5,
            .page = .{ .lifetime_ns = 30 * std.time.ns_per_s },
        }, 256 * 1024);
        defer if (req) |r| r.release();
        const res = try client.callSync(&req, .{ .response_bytes = 512 * 1024, .deadline_ns = 15 * std.time.ns_per_s });
        defer res.release();
        try std.testing.expect(res.value() == .search);
        const cur = res.value().search.page.?.cursor;
        cursor_len = cur.len;
        @memcpy(cursor_buf[0..cursor_len], cur);
    }

    // 1. Lightweight O(1) `begin_schema` (default_ttl_ms + new relation) across BOTH local Shard 101 & remote Shard 102!
    {
        const old_s = try nodes[0].?.retainSchema("art");
        defer old_s.release();
        const next_rels = [_]source_schema.Reference{.{ .name = "extra_ref", .target_kind = "other" }};
        const next_s = try source_schema.Schema.createWithOptions(nodes[0].?.native_env, "art", &v1_schema, &next_rels, .{ .default_ttl_ms = 120_000 });
        defer next_s.release();
        var def_lw = try schema_def.Definition.create(a, old_s, next_s, .{
            .fields = &.{.{ .target = "title", .source = "title", .missing = .absent }},
            .relations = &.{.{ .target = "extra_ref", .source = null }},
        });
        defer def_lw.deinit();
        try std.testing.expectEqual(schema_def.EvolutionMode.lightweight, def_lw.evolutionMode());

        var sreq: ?*sdk.Request = try sdk.Request.schema(client.environment(), .begin_schema, .{
            .domain = domain,
            .id = @splat(0xA1),
            .definition = def_lw.bytes,
        }, 256 * 1024);
        defer if (sreq) |r| r.release();
        const sres = try client.callSync(&sreq, .{ .response_bytes = 256 * 1024, .deadline_ns = 15 * std.time.ns_per_s });
        defer sres.release();
        try std.testing.expect(sres.value() == .schema);
        try std.testing.expectEqual(wire.schema.Phase.checkpointed, sres.value().schema.phase);
    }

    // Both Shard 101 (local) & Shard 102 (remote) MUST have taken lightweight path (0 full rebuilds)!
    {
        const w101 = nodes[0].?.retainLocalShard(101).?;
        defer nodes[0].?.releaseShardWorker(w101);
        const w102 = nodes[1].?.retainLocalShard(102).?;
        defer nodes[1].?.releaseShardWorker(w102);
        try std.testing.expectEqual(@as(u64, 1), w101.lightweight_schema_exchanges.load(.acquire));
        try std.testing.expectEqual(@as(u64, 0), w101.full_schema_exchanges.load(.acquire));
        try std.testing.expectEqual(@as(u64, 1), w102.lightweight_schema_exchanges.load(.acquire));
        try std.testing.expectEqual(@as(u64, 0), w102.full_schema_exchanges.load(.acquire));
    }

    // Pre-schema `next_page` MUST strictly return `.stale_page` (CONTRACT-CLIENT)!
    {
        var nreq: ?*sdk.Request = try sdk.Request.nextPage(client.environment(), .{
            .cursor = cursor_buf[0..cursor_len],
            .sequence = 2,
            .size = 5,
        });
        defer if (nreq) |r| r.release();
        const nres = try client.callSync(&nreq, .{ .response_bytes = 256 * 1024, .deadline_ns = 15 * std.time.ns_per_s });
        defer nres.release();
        try std.testing.expect(nres.value() == .failure and nres.value().failure.code == .stale_page);
    }

    // 2. Heavy `.full_rebuild` across 2,500 docs (crossing 2048-doc remote SCHV chunk boundary!)
    //    with a concurrent search reader thread verifying zero empty/partial index visibility or UAF!
    var reader_stop = std.atomic.Value(bool).init(false);
    var reader_ok_count = std.atomic.Value(u64).init(0);
    var reader_bad_hits = std.atomic.Value(u64).init(0);
    var reader_err_count = std.atomic.Value(u64).init(0);
    const ReaderCtx = struct {
        c: *sdk.Client,
        kinds: []const []const u8,
        expected: u64,
        stop: *std.atomic.Value(bool),
        ok_n: *std.atomic.Value(u64),
        bad_n: *std.atomic.Value(u64),
        err_n: *std.atomic.Value(u64),
        fn run(ctx: *@This()) void {
            while (!ctx.stop.load(.acquire)) {
                const got = searchCount(ctx.c, ctx.kinds, "title", "alpha") catch |err| {
                    if (err == error.StaleSnapshot) continue;
                    _ = ctx.err_n.fetchAdd(1, .monotonic);
                    continue;
                };
                if (got == ctx.expected) {
                    _ = ctx.ok_n.fetchAdd(1, .monotonic);
                } else {
                    _ = ctx.bad_n.fetchAdd(1, .monotonic);
                }
            }
        }
    };
    var rctx = ReaderCtx{
        .c = client,
        .kinds = &art_kinds,
        .expected = total_docs,
        .stop = &reader_stop,
        .ok_n = &reader_ok_count,
        .bad_n = &reader_bad_hits,
        .err_n = &reader_err_count,
    };
    const rthread = try std.Thread.spawn(.{}, ReaderCtx.run, .{&rctx});
    defer {
        reader_stop.store(true, .release);
        rthread.join();
    }

    {
        const old_s = try nodes[0].?.retainSchema("art");
        defer old_s.release();
        var v3_schema = model_schema.Schema.init(a);
        defer v3_schema.deinit();
        _ = try v3_schema.addField(.{ .name = "tier", .type = .string, .indexed = true, .stored = true, .fast = true });
        _ = try v3_schema.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true });
        const next_rels = [_]source_schema.Reference{.{ .name = "extra_ref", .target_kind = "other" }};
        const next_s = try source_schema.Schema.createWithOptions(nodes[0].?.native_env, "art", &v3_schema, &next_rels, .{ .default_ttl_ms = 120_000 });
        defer next_s.release();
        const def_tier = [_][]const u8{"gold"};
        var def_full = try schema_def.Definition.create(a, old_s, next_s, .{
            .fields = &.{
                .{ .target = "tier", .source = null, .missing = .{ .value = &def_tier } },
                .{ .target = "title", .source = "title", .missing = .absent },
            },
            .relations = &.{.{ .target = "extra_ref", .source = "extra_ref" }},
        });
        defer def_full.deinit();
        try std.testing.expectEqual(schema_def.EvolutionMode.full_rebuild, def_full.evolutionMode());

        var sreq: ?*sdk.Request = try sdk.Request.schema(client.environment(), .begin_schema, .{
            .domain = domain,
            .id = @splat(0xA2),
            .definition = def_full.bytes,
        }, 256 * 1024);
        defer if (sreq) |r| r.release();
        const sres = try client.callSync(&sreq, .{ .response_bytes = 256 * 1024, .deadline_ns = 30 * std.time.ns_per_s });
        defer sres.release();
        try std.testing.expect(sres.value() == .schema);
        try std.testing.expectEqual(wire.schema.Phase.checkpointed, sres.value().schema.phase);
    }

    reader_stop.store(true, .release);
    // Concurrent reader MUST have observed ZERO half-built/empty index counts and ZERO errors!
    try std.testing.expectEqual(@as(u64, 0), reader_bad_hits.load(.acquire));
    try std.testing.expectEqual(@as(u64, 0), reader_err_count.load(.acquire));
    try std.testing.expect(reader_ok_count.load(.acquire) > 0);

    {
        const w101 = nodes[0].?.retainLocalShard(101).?;
        defer nodes[0].?.releaseShardWorker(w101);
        const w102 = nodes[1].?.retainLocalShard(102).?;
        defer nodes[1].?.releaseShardWorker(w102);
        try std.testing.expectEqual(@as(u64, 1), w101.full_schema_exchanges.load(.acquire));
        try std.testing.expectEqual(@as(u64, 1), w102.full_schema_exchanges.load(.acquire));
    }
    try std.testing.expectEqual(total_docs, try searchCount(client, &art_kinds, "tier", "gold"));
}

test "ZS-386 staged shard isolation, grace orphan reclaim, partial freeze rollback, and waitMetaStep cancel + layout deadline" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    const sdk = @import("../../client.zig");
    const meta_task = @import("meta_task.zig");

    const root_env = try envs.Environment.create(a, io, null);
    defer root_env.destroy() catch unreachable;

    var raw_schema = model_schema.Schema.init(a);
    defer raw_schema.deinit();
    _ = try raw_schema.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true });

    var dir = std.testing.tmpDir(.{});
    defer dir.cleanup();

    const domain: [16]u8 = @splat(0x86);
    const v1 = [_]t.NodeId{1};
    const shards = [_]ShardSpec{.{
        .shard_id = 101,
        .kind = "doc",
        .range_first = 0,
        .range_last = std.math.maxInt(u64),
        .voters = &v1,
        .schema = &raw_schema,
    }};
    const loopback0 = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
    const ingress_plan = ingress_mod.Plan{
        .listen = loopback0,
        .certificate = "testdata/client-tls/localhost.pem",
        .private_key = "testdata/client-tls/localhost-key.pem",
        .connections = 8,
        .call_budget = 16,
        .frame_bytes = 64 * 1024,
        .input_bytes = 1024 * 1024,
        .response_bytes = 1024 * 1024,
        .handshake_ns = 5 * std.time.ns_per_s,
        .drain_ns = 5 * std.time.ns_per_s,
        .certificate_bytes = 64 * 1024,
    };
    const creds = [_]gw_config.Credential{.{ .client = "test", .token_sha256 = testTokenHash(), .management = true }};

    const node = try ClusterNode.create(root_env, dir.dir, .{
        .domain = domain,
        .node_id = 1,
        .peer_listen = loopback0,
        .meta_voters = &v1,
        .shards = &shards,
        .ingress = ingress_plan,
        .credentials = &creds,
        .tick_ms = 20,
    });
    defer node.destroy();
    try node.awaitReady(10 * std.time.ns_per_s);

    // 1. Partial voter freeze failure rolls back already-frozen local voter (`ZS-386`).
    {
        const w101 = node.retainLocalShard(101).?;
        defer node.releaseShardWorker(w101);
        try std.testing.expect(!w101.isTopologyFenced());
        const bad_voters = [_]t.NodeId{ 1, 99 };
        try std.testing.expectError(error.UnknownPeer, cluster_rebalance.setShardFreezeOnVoters(node, 101, &bad_voters, true));
        try std.testing.expect(!w101.isTopologyFenced());
    }

    // 2. Pre-cutover `staged_pending_meta` shard MUST NOT be exposed in `refreshRouteCacheLocked`
    //    or `isLiveLocalShardLocked`, and unowned staged shards are reclaimed once grace expires.
    {
        node.raft_lock.lockUncancelable(io);
        defer node.raft_lock.unlock(io);
        const w101 = node.local_shards.get(101).?;
        w101.staged_pending_meta = true;
        w101.staged_meta_topology_epoch = node.meta.topology_epoch;
        w101.staged_at_ns = std.Io.Clock.awake.now(io).nanoseconds;
        node.refreshRouteCacheLocked();
        try std.testing.expect(!node.isLiveLocalShardLocked(101, w101));
        {
            node.leader_lock.lockUncancelable(io);
            defer node.leader_lock.unlock(io);
            try std.testing.expectEqual(@as(usize, 1), node.route_cache.items.len);
            try std.testing.expect(node.route_cache.items[0].local_worker == null);
        }
        // Advance topology epoch (simulating committed cutover) and verify promotion.
        node.meta.topology_epoch += 1;
        node.refreshRouteCacheLocked();
        try std.testing.expect(!w101.staged_pending_meta);
        try std.testing.expect(node.isLiveLocalShardLocked(101, w101));
        {
            node.leader_lock.lockUncancelable(io);
            defer node.leader_lock.unlock(io);
            try std.testing.expect(node.route_cache.items[0].local_worker != null);
        }
    }

    // 2b. Unowned staged shard is preserved inside grace window and reclaimed after grace expiry.
    {
        const src_schema = try node.retainSchema("doc");
        defer src_schema.release();
        var st_dir = try dir.dir.createDirPathOpen(io, "shards/shard-202", .{});
        const w202 = try @import("shard_worker.zig").ShardWorker.openWithProvidersOpts(
            node.data_env,
            node.native_env,
            st_dir,
            domain,
            202,
            0,
            std.math.maxInt(u64),
            node.boot,
            src_schema,
            &.{},
            .{ .heap = 16 * 1024 * 1024, .disk = 64 * 1024 * 1024, .mapping = 64 * 1024 * 1024 },
            64 * 1024,
            .{},
        );
        var transferred = false;
        errdefer if (!transferred) {
            w202.destroy();
            st_dir.close(io);
        };
        {
            node.raft_lock.lockUncancelable(io);
            defer node.raft_lock.unlock(io);
            w202.staged_pending_meta = true;
            w202.staged_meta_topology_epoch = node.meta.topology_epoch;
            w202.staged_at_ns = std.Io.Clock.awake.now(io).nanoseconds;
            try node.registerMountedLocalShard(202, &v1, w202, null, &transferred);
            try std.testing.expect(!node.isLiveLocalShardLocked(202, w202));
        }
        // Within grace window: preserved.
        cluster_rebalance.reconcileLocalShardsFromMeta(node, true);
        {
            node.raft_lock.lockUncancelable(io);
            defer node.raft_lock.unlock(io);
            try std.testing.expect(node.local_shards.contains(202));
            node.local_shards.get(202).?.staged_at_ns -= cluster_rebalance.staged_orphan_grace_ns + 1;
        }
        // After grace window expires with zero active layout/restore tasks: reclaimed!
        cluster_rebalance.reconcileLocalShardsFromMeta(node, true);
        {
            node.raft_lock.lockUncancelable(io);
            defer node.raft_lock.unlock(io);
            try std.testing.expect(!node.local_shards.contains(202));
        }
    }

    // 3. `waitMetaStep` wakes promptly on cancellation via `notifyByQueryWaiters()`.
    {
        var cancelled = std.atomic.Value(bool).init(false);
        const Ctx = struct {
            n: *ClusterNode,
            c: *std.atomic.Value(bool),
            fn wake(ctx: *@This()) void {
                ctx.n.io.sleep(.fromMilliseconds(40), .awake) catch {};
                ctx.c.store(true, .release);
                ctx.n.notifyByQueryWaiters();
            }
        };
        var ctx = Ctx{ .n = node, .c = &cancelled };
        const th = try std.Thread.spawn(.{}, Ctx.wake, .{&ctx});
        defer th.join();
        const t0 = std.Io.Clock.awake.now(io).nanoseconds;
        const dl = t0 + @as(i96, 10 * std.time.ns_per_s);
        try std.testing.expectError(error.Cancelled, meta_task.waitMetaStep(node, dl, 5 * std.time.ns_per_s, &cancelled));
        const elapsed = std.Io.Clock.awake.now(io).nanoseconds - t0;
        try std.testing.expect(elapsed < 2 * std.time.ns_per_s);
    }

    // 4. `get_layout(wait_terminal = true)` obeys short client `deadline_ns` instead of 30s hardcode.
    {
        const fake_id: [16]u8 = @splat(0xA6);
        var live_guard = try meta_task.LiveTaskGuard.acquire(node, fake_id);
        defer live_guard.release();
        try meta_task.commit(node, .{ .put_layout_task = .{
            .id = fake_id,
            .request_digest = @splat(0x42),
            .decision = @intFromEnum(wire.layout.Decision.accepted),
            .phase = @intFromEnum(wire.layout.Phase.preparing),
            .started = 1,
            .activated = 0,
            .completed = 0,
            .owner_node = 1,
            .owner_boot = node.boot,
        } }, 5 * std.time.ns_per_s);

        const client = try sdk.Client.create(a, io, .{
            .endpoint = .{ .host = "127.0.0.1", .port = node.clientAddress().getPort(), .server_name = "localhost" },
            .trust = .{ .file = "testdata/client-tls/localhost.pem" },
            .credential = "test-secret",
            .expected_domain = domain,
            .expected_client = "test",
            .heap_bytes = 8 << 20,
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

        const t0 = std.Io.Clock.awake.now(io).nanoseconds;
        var greq: ?*sdk.Request = try sdk.Request.layout(client.environment(), .get_layout, .{
            .domain = domain,
            .id = fake_id,
            .wait_terminal = true,
        }, 64 * 1024);
        defer if (greq) |r| r.release();
        const err_res = client.callSync(&greq, .{ .response_bytes = 64 * 1024, .deadline_ns = 300 * std.time.ns_per_ms });
        try std.testing.expectError(error.DeadlineExceeded, err_res);
        const elapsed = std.Io.Clock.awake.now(io).nanoseconds - t0;
        try std.testing.expect(elapsed < 3 * std.time.ns_per_s);
    }
}

test "ZS-387 quiesceLocalShardForPull gates external unacked reverse origins and unblocks frozen merge siblings" {
    const sdk = @import("../../client.zig");
    const a = std.testing.allocator;
    const io = std.testing.io;
    const max_u64 = std.math.maxInt(u64);
    const mid: u64 = max_u64 / 2;

    const root_env = try envs.Environment.create(a, io, null);
    defer root_env.destroy() catch unreachable;

    var dir = std.testing.tmpDir(.{});
    defer dir.cleanup();

    var item_raw = model_schema.Schema.init(a);
    defer item_raw.deinit();
    _ = try item_raw.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true });
    const item_refs = [_]source_schema.Reference{.{ .name = "link", .target_kind = "item" }};

    var ext_raw = model_schema.Schema.init(a);
    defer ext_raw.deinit();
    _ = try ext_raw.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true });

    const domain: [16]u8 = @splat(0x87);
    const v1 = [_]t.NodeId{1};
    const shards = [_]ShardSpec{
        .{ .shard_id = 101, .kind = "item", .range_first = 0, .range_last = mid, .schema = &item_raw, .references = &item_refs, .voters = &v1 },
        .{ .shard_id = 102, .kind = "item", .range_first = mid + 1, .range_last = max_u64, .schema = &item_raw, .references = &item_refs, .voters = &v1 },
        .{ .shard_id = 201, .kind = "ext", .range_first = 0, .range_last = max_u64, .schema = &ext_raw, .voters = &v1 },
    };
    const loopback0 = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
    const ingress_plan = ingress_mod.Plan{
        .listen = loopback0,
        .certificate = "testdata/client-tls/localhost.pem",
        .private_key = "testdata/client-tls/localhost-key.pem",
        .connections = 8,
        .call_budget = 16,
        .frame_bytes = 64 * 1024,
        .input_bytes = 1024 * 1024,
        .response_bytes = 1024 * 1024,
        .handshake_ns = 5 * std.time.ns_per_s,
        .drain_ns = 5 * std.time.ns_per_s,
        .certificate_bytes = 64 * 1024,
    };
    const creds = [_]gw_config.Credential{.{ .client = "test", .token_sha256 = testTokenHash(), .management = true }};

    const node = try ClusterNode.create(root_env, dir.dir, .{
        .domain = domain,
        .node_id = 1,
        .peer_listen = loopback0,
        .meta_voters = &v1,
        .shards = &shards,
        .ingress = ingress_plan,
        .credentials = &creds,
        .tick_ms = 20,
    });
    defer node.destroy();
    try node.awaitReady(10 * std.time.ns_per_s);

    // (a) Offline/external target MUST fail closed with `error.ReverseBackpressure` even
    //     when `ignore_target_shard` names the merge sibling (`102`), and MUST unblock
    //     immediately once only the bounced merge-sibling retry remains!
    {
        const fe = try node.raft_host.clock.now();
        try cluster_rebalance.setShardFreezeOnVoters(node, 101, &v1, true);
        const fidx = try cluster_rebalance.commitDurableFreezeBarrier(node, 101, true, fe, 5 * std.time.ns_per_s);

        const orig = reverse_coordinator.ReverseOrigin{ .shard_id = 101, .index = fidx };
        // Fan out same origin to BOTH sibling 102 and external shard 201 (`unacked == 2`).
        reverse_coordinator.beginOrigin(node, orig);
        reverse_coordinator.beginOrigin(node, orig);
        const buf_sib = try shard_codec.encodeReverseBatch(a, 102, &.{});
        const tk_sib = try a.dupe(u8, "item");
        const buf_ext = try shard_codec.encodeReverseBatch(a, 201, &.{});
        const tk_ext = try a.dupe(u8, "ext");
        const far_ns = std.Io.Clock.awake.now(io).nanoseconds + @as(i96, 60 * std.time.ns_per_s);
        node.rev.done_lock.lockUncancelable(io);
        try node.rev.retry_remote_revs.append(a, .{
            .shard_id = 102,
            .payload = buf_sib,
            .target_kind = tk_sib,
            .origin = orig,
            .next_retry_ns = far_ns,
            .backoff_ms = 5000,
        });
        try node.rev.retry_remote_revs.append(a, .{
            .shard_id = 201,
            .payload = buf_ext,
            .target_kind = tk_ext,
            .origin = orig,
            .next_retry_ns = far_ns,
            .backoff_ms = 5000,
        });
        node.rev.done_lock.unlock(io);

        // External target 201 still holds 1 of 2 credits -> MUST block quiesce!
        try std.testing.expect(!reverse_coordinator.isQuiesceSafe(node, 101, fidx, 102));
        try std.testing.expectError(
            error.ReverseBackpressure,
            cluster_rebalance.quiesceLocalShardForPull(node, 101, fidx, 102, 200 * std.time.ns_per_ms),
        );

        // Remove ONLY external target 201's retry & ack its 1 credit: sibling 102's
        // bounced retry remains (`unacked == 1 == ignored_cnt`) -> MUST unblock merge quiesce
        // while keeping normal checkpoint fence (`ignore_target_shard == 0`) closed!
        node.rev.done_lock.lockUncancelable(io);
        const popped_ext = node.rev.retry_remote_revs.pop().?;
        popped_ext.payload.release();
        if (popped_ext.target_kind) |tk| a.free(tk);
        if (node.rev.unacked_origins.getPtr(orig)) |cnt| cnt.* -= 1;
        node.rev.done_lock.unlock(io);

        try std.testing.expect(!reverse_coordinator.isCheckpointSafe(node, 101, fidx));
        try std.testing.expect(reverse_coordinator.isQuiesceSafe(node, 101, fidx, 102));
        const qw = try cluster_rebalance.quiesceLocalShardForPull(node, 101, fidx, 102, 2 * std.time.ns_per_s);
        node.releaseShardWorker(qw);

        // Clean up synthetic sibling retry & unfreeze 101 before live merge test.
        node.rev.done_lock.lockUncancelable(io);
        const popped_sib = node.rev.retry_remote_revs.pop().?;
        popped_sib.payload.release();
        if (popped_sib.target_kind) |tk| a.free(tk);
        _ = node.rev.unacked_origins.remove(orig);
        node.rev.done_lock.unlock(io);
        const unfe = try node.raft_host.clock.now();
        _ = try cluster_rebalance.commitDurableFreezeBarrier(node, 101, false, unfe, 5 * std.time.ns_per_s);
        try cluster_rebalance.setShardFreezeOnVoters(node, 101, &v1, false);
    }

    // (b) End-to-end `begin_layout(.merge)` (`101 + 102 -> 301`) with a bounced self-kind
    //     `101 -> 102` retry present BEFORE mutual freeze: MUST complete `.completed` with
    //     zero circular-wait deadlock and full post-merge reverse visibility!
    const client = try sdk.Client.create(a, io, .{
        .endpoint = .{ .host = "127.0.0.1", .port = node.clientAddress().getPort(), .server_name = "localhost" },
        .trust = .{ .file = "testdata/client-tls/localhost.pem" },
        .credential = "test-secret",
        .expected_domain = domain,
        .expected_client = "test",
        .heap_bytes = 8 << 20,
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

    // Find deterministic keys on shard 101 (`<= mid`) and shard 102 (`> mid`).
    const k_left = blk_l: {
        var i: usize = 0;
        while (true) : (i += 1) {
            const k = try std.fmt.allocPrint(a, "merge-L-{d}", .{i});
            if ((try shard_split.entityKeyHash("item", k)) <= mid) break :blk_l k;
            a.free(k);
        }
    };
    defer a.free(k_left);
    const k_right = blk_r: {
        var i: usize = 0;
        while (true) : (i += 1) {
            const k = try std.fmt.allocPrint(a, "merge-R-{d}", .{i});
            if ((try shard_split.entityKeyHash("item", k)) > mid) break :blk_r k;
            a.free(k);
        }
    };
    defer a.free(k_right);

    const body_r = "{\"fields\":{\"title\":\"right target\"}}";
    const body_l = try std.fmt.allocPrint(a, "{{\"fields\":{{\"title\":\"left src\"}},\"references\":{{\"link\":[{{\"kind\":\"item\",\"key\":\"{s}\"}}]}}}}", .{k_right});
    defer a.free(body_l);

    {
        const res_r = try client.mutateJsonSync(.{ .domain = domain, .operation = .put, .key = .{ .kind = "item", .key = k_right } }, "zs387-put-r", body_r, null);
        defer res_r.release();
        try std.testing.expect(res_r.value() == .mutation);

        const res_l = try client.mutateJsonSync(.{ .domain = domain, .operation = .put, .key = .{ .kind = "item", .key = k_left } }, "zs387-put-l", body_l, null);
        defer res_l.release();
        try std.testing.expect(res_l.value() == .mutation);
    }

    // Inject a pending `101 -> 102` retry (simulating a bulk/online self-kind delta that
    // bounced when sibling 102 froze) and run production `begin_layout(.merge)`.
    {
        const w101 = node.retainLocalShard(101).?;
        const idx101 = w101.currentAppliedIndex();
        node.releaseShardWorker(w101);
        const orig = reverse_coordinator.ReverseOrigin{ .shard_id = 101, .index = idx101 };
        reverse_coordinator.beginOrigin(node, orig);
        const buf_sib = try shard_codec.encodeReverseBatch(a, 102, &.{});
        const tk_sib = try a.dupe(u8, "item");
        node.rev.done_lock.lockUncancelable(io);
        try node.rev.retry_remote_revs.append(a, .{
            .shard_id = 102,
            .payload = buf_sib,
            .target_kind = tk_sib,
            .origin = orig,
            .next_retry_ns = std.Io.Clock.awake.now(io).nanoseconds + @as(i96, 60 * std.time.ns_per_s),
            .backoff_ms = 5000,
        });
        node.rev.done_lock.unlock(io);
    }

    var rev: [32]u8 = @splat(0);
    {
        var rreq: ?*sdk.Request = try sdk.Request.routes(client.environment(), @splat(0));
        defer if (rreq) |r| r.release();
        const rres = try client.callSync(&rreq, .{ .response_bytes = 64 * 1024, .deadline_ns = 5 * std.time.ns_per_s });
        defer rres.release();
        try std.testing.expect(rres.value() == .routes);
        rev = rres.value().routes.revision;
    }

    const merge_id: [16]u8 = @splat(0x87);
    {
        var mreq: ?*sdk.Request = try sdk.Request.layout(client.environment(), .begin_layout, .{
            .domain = domain,
            .id = merge_id,
            .operation = .{ .merge = .{
                .left_scope = 101,
                .right_scope = 102,
                .target_scope = 301,
                .target_nodes = &v1,
            } },
            .expected = rev,
        }, 256 * 1024);
        defer if (mreq) |r| r.release();
        const mres = try client.callSync(&mreq, .{ .response_bytes = 256 * 1024, .deadline_ns = 15 * std.time.ns_per_s });
        defer mres.release();
        try std.testing.expect(mres.value() == .layout);
        try std.testing.expectEqual(wire.layout.Decision.accepted, mres.value().layout.decision);
        try std.testing.expectEqual(wire.layout.Phase.completed, mres.value().layout.phase);
    }

    // Verify merged shard 301 exists and self-kind outgoing join (`link -> item`) returns `k_left`!
    {
        const w301 = node.retainLocalShard(301) orelse return error.TestUnexpectedResult;
        node.releaseShardWorker(w301);
        const rels_proto = @import("../../protocol/search/relations.zig");
        const sres = try client.searchSync(.{
            .kinds = &.{"item"},
            .query = .match_all,
            .relations = rels_proto.Plan{
                .stages = &.{.{ .field = "link", .direction = .outgoing, .target_kind = "item" }},
                .conditions = &.{.{ .exists = .{ .stage = 0 } }},
                .root = 0,
            },
            .mode = .fresh,
            .limit = 10,
        }, null);
        defer sres.release();
        try std.testing.expect(sres.value() == .search);
        try std.testing.expectEqual(@as(usize, 1), sres.value().search.hits.len);
        try std.testing.expectEqualStrings(k_left, sres.value().search.hits[0].key);
    }
}
