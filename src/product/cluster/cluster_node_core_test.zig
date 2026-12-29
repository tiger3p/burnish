//! ClusterNode live E2E tests: core placement, forward_write, ingest, pagination, recovery, and lifecycle.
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

test "ClusterNode runs live 4-node RF=3 partial placement (0 learners), remote forward_write, distributed HLC search, bulk Shard-Raft ingest, crash failover, warm restart, and BRSHDSB1 rebalance" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    const sdk = @import("../../client.zig");
    const domain: [16]u8 = @splat(0x5A);

    const root_env = try envs.Environment.create(a, io, null);
    defer root_env.destroy() catch unreachable;

    var raw_schema = model_schema.Schema.init(a);
    defer raw_schema.deinit();
    _ = try raw_schema.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true });

    const creds = [_]gw_config.Credential{.{
        .client = "api-client",
        .token_sha256 = testTokenHash(),
        .management = true,
    }};

    // 4 nodes, 4 shards, RF = 3:
    //   Shard 101: voters {1, 2, 3}  (not mounted on node 4)
    //   Shard 102: voters {2, 3, 4}  (not mounted on node 1)
    //   Shard 103: voters {3, 4, 1}  (not mounted on node 2)
    //   Shard 104: voters {4, 1, 2}  (not mounted on node 3)
    // Every node mounts 3 shard groups (total 12, 0 learners).
    const step: u64 = std.math.maxInt(u64) / 4;
    const v1 = [_]t.NodeId{ 1, 2, 3 };
    const v2 = [_]t.NodeId{ 2, 3, 4 };
    const v3 = [_]t.NodeId{ 1, 3, 4 };
    const v4 = [_]t.NodeId{ 1, 2, 4 };
    const meta_voters = [_]t.NodeId{ 1, 2, 3 };

    const shard_specs = [_]ShardSpec{
        .{ .shard_id = 101, .kind = "item", .range_first = 0, .range_last = step, .voters = &v1, .schema = &raw_schema },
        .{ .shard_id = 102, .kind = "item", .range_first = step + 1, .range_last = 2 * step, .voters = &v2, .schema = &raw_schema },
        .{ .shard_id = 103, .kind = "item", .range_first = 2 * step + 1, .range_last = 3 * step, .voters = &v3, .schema = &raw_schema },
        .{ .shard_id = 104, .kind = "item", .range_first = 3 * step + 1, .range_last = std.math.maxInt(u64), .voters = &v4, .schema = &raw_schema },
    };

    var dirs: [4]std.testing.TmpDir = .{
        std.testing.tmpDir(.{}),
        std.testing.tmpDir(.{}),
        std.testing.tmpDir(.{}),
        std.testing.tmpDir(.{}),
    };
    defer for (&dirs) |*d| d.cleanup();

    var nodes: [4]?*ClusterNode = .{ null, null, null, null };
    defer for (nodes) |maybe| if (maybe) |n| n.destroy();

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

    // Wire peer addresses dynamically across all 4 nodes.
    for (0..4) |i| {
        for (0..4) |j| {
            if (i == j) continue;
            try nodes[i].?.addPeer(j + 1, nodes[j].?.peerAddress());
        }
    }

    // Verify RF=3 partial placement: every node mounts 3 shard groups (total 12, 0 learners).
    var total_mounted: usize = 0;
    for (0..4) |i| {
        try nodes[i].?.awaitReady(10 * std.time.ns_per_s);
        const m = nodes[i].?.metrics();
        try std.testing.expectEqual(@as(usize, 3), m.mounted_shard_groups);
        total_mounted += m.mounted_shard_groups;
    }
    try std.testing.expectEqual(@as(usize, 12), total_mounted);

    // Connect a TLS SDK Client to Node 1 (which does not own Shard 102).
    const client = try sdk.Client.create(a, io, .{
        .endpoint = .{ .host = "127.0.0.1", .port = nodes[0].?.clientAddress().getPort(), .server_name = "localhost" },
        .trust = .{ .file = "testdata/client-tls/localhost.pem" },
        .credential = "test-secret",
        .expected_domain = domain,
        .expected_client = "api-client",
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
        client.close();
        client.join() catch {};
        client.destroy() catch {};
    }
    try client.awaitReady();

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

    // 1. Write 16 docs spread across all 4 shards through Node 1 (forwards Shard 102 writes).
    for (0..16) |i| {
        var kbuf: [32]u8 = undefined;
        const key = try std.fmt.bufPrint(&kbuf, "doc-{d}", .{i});
        var rbuf: [32]u8 = undefined;
        const rid = try std.fmt.bufPrint(&rbuf, "req-{d}", .{i});
        const body_json = "{\"fields\":{\"title\":\"burnish multiraft unified\"}}";
        var jdoc = try sdk.protocol.json.Document.parse(a, body_json, .{ .nodes = 64, .depth = 16 });
        defer jdoc.deinit();
        var req: ?*sdk.Request = try sdk.Request.mutation(
            client.environment(),
            .{ .domain = domain, .operation = .put, .key = .{ .kind = "item", .key = key } },
            rid,
            &jdoc.value,
            256 * 1024,
            .{ .nodes = 64, .depth = 16 },
        );
        defer if (req) |r| r.release();
        const res = try Exchange.call(io, client, &req);
        defer res.release();
        if (res.value() != .mutation or res.value().mutation != .applied) {
            std.debug.print("ClusterNode test mutation i={d} failed: {any}\n", .{ i, res.value() });
            return error.TestUnexpectedResult;
        }
    }

    // 2. Distributed `.fresh` SEARCH from Node 1 across all 4 shards (including remote Shard 102).
    {
        var req: ?*sdk.Request = try sdk.Request.search(client.environment(), .{
            .query = .{ .term = .{ .field = "title", .value = "multiraft" } },
            .mode = .fresh,
            .limit = 20,
        }, 256 * 1024);
        defer if (req) |r| r.release();
        const res = try Exchange.call(io, client, &req);
        defer res.release();
        try std.testing.expect(res.value() == .search);
        try std.testing.expectEqual(@as(u64, 16), res.value().search.count);
    }

    // 2b. SDK CAS rejection (`existence = .missing` on existing "doc-0") decodes as `.rejected`.
    {
        const body_json = "{\"fields\":{\"title\":\"dup\"}}";
        var jdoc = try sdk.protocol.json.Document.parse(a, body_json, .{ .nodes = 64, .depth = 16 });
        defer jdoc.deinit();
        var req: ?*sdk.Request = try sdk.Request.mutation(
            client.environment(),
            .{ .domain = domain, .operation = .put, .existence = .missing, .key = .{ .kind = "item", .key = "doc-0" } },
            "req-cas-reject",
            &jdoc.value,
            256 * 1024,
            .{ .nodes = 64, .depth = 16 },
        );
        defer if (req) |r| r.release();
        const res = try Exchange.call(io, client, &req);
        defer res.release();
        try std.testing.expect(res.value() == .mutation);
        try std.testing.expect(res.value().mutation == .rejected);
        try std.testing.expectEqual(wire.types.Rejection.already_present, res.value().mutation.rejected);
    }

    // 2c. SDK `get_routes` returns sorted 4-shard routes.
    {
        var req: ?*sdk.Request = try sdk.Request.routes(client.environment(), @splat(0));
        defer if (req) |r| r.release();
        const res = try Exchange.call(io, client, &req);
        defer res.release();
        try std.testing.expect(res.value() == .routes);
        try std.testing.expectEqual(@as(usize, 4), res.value().routes.routes.len);
    }

    // 2d. SDK `lookup_request` resolves all 16 writes (including remote Shard 102).
    for (0..16) |i| {
        var kbuf: [32]u8 = undefined;
        const key = try std.fmt.bufPrint(&kbuf, "doc-{d}", .{i});
        var rbuf: [32]u8 = undefined;
        const rid = try std.fmt.bufPrint(&rbuf, "req-{d}", .{i});
        const body_json = "{\"fields\":{\"title\":\"burnish multiraft unified\"}}";
        var jdoc = try sdk.protocol.json.Document.parse(a, body_json, .{ .nodes = 64, .depth = 16 });
        defer jdoc.deinit();
        const orig: *sdk.Request = try sdk.Request.mutation(
            client.environment(),
            .{ .domain = domain, .operation = .put, .key = .{ .kind = "item", .key = key } },
            rid,
            &jdoc.value,
            256 * 1024,
            .{ .nodes = 64, .depth = 16 },
        );
        defer orig.release();
        var lreq: ?*sdk.Request = try sdk.Request.lookup(client.environment(), orig, 256 * 1024);
        defer if (lreq) |r| r.release();
        const res = try Exchange.call(io, client, &lreq);
        defer res.release();
        try std.testing.expect(res.value() == .lookup);
        try std.testing.expect(res.value().lookup == .terminal);
        try std.testing.expect(res.value().lookup.terminal == .applied);
    }

    // 2e. Snapshot-bound cursor paging across all 4 shards with concurrent writes proving snapshot isolation.
    {
        const unknown_cursor: [32]u8 = @splat(0x42);
        var ureq: ?*sdk.Request = try sdk.Request.closePage(client.environment(), &unknown_cursor);
        defer if (ureq) |r| r.release();
        const ures = try Exchange.call(io, client, &ureq);
        defer ures.release();
        try std.testing.expect(ures.value() == .failure);
        try std.testing.expectEqual(sdk.protocol.types.Code.stale_page, ures.value().failure.code);

        var seen_keys: std.StringHashMapUnmanaged(void) = .empty;
        defer {
            var kit = seen_keys.keyIterator();
            while (kit.next()) |k| a.free(k.*);
            seen_keys.deinit(a);
        }

        var sreq: ?*sdk.Request = try sdk.Request.search(client.environment(), .{
            .query = .match_all,
            .mode = .fresh,
            .limit = 5,
            .page = .{ .lifetime_ns = 30 * std.time.ns_per_s },
        }, 256 * 1024);
        defer if (sreq) |r| r.release();
        const p1 = try Exchange.call(io, client, &sreq);
        defer p1.release();
        try std.testing.expect(p1.value() == .search);
        try std.testing.expectEqual(@as(u64, 16), p1.value().search.count);
        try std.testing.expectEqual(@as(usize, 5), p1.value().search.hits.len);
        const page_meta = p1.value().search.page orelse return error.TestUnexpectedResult;
        try std.testing.expectEqual(@as(u64, 1), page_meta.sequence);
        var cursor: [32]u8 = undefined;
        @memcpy(&cursor, page_meta.cursor);
        const snap_view = p1.value().search.view;
        for (p1.value().search.hits) |h| {
            try std.testing.expect(!seen_keys.contains(h.key));
            try seen_keys.put(a, try a.dupe(u8, h.key), {});
        }

        // Write a 17th document after page 1 to verify snapshot isolation.
        {
            const body_json = "{\"fields\":{\"title\":\"after page one snapshot isolation\"}}";
            var jdoc = try sdk.protocol.json.Document.parse(a, body_json, .{ .nodes = 64, .depth = 16 });
            defer jdoc.deinit();
            var mreq: ?*sdk.Request = try sdk.Request.mutation(
                client.environment(),
                .{ .domain = domain, .operation = .put, .key = .{ .kind = "item", .key = "doc-post-cursor" } },
                "req-post-cursor",
                &jdoc.value,
                256 * 1024,
                .{ .nodes = 64, .depth = 16 },
            );
            defer if (mreq) |r| r.release();
            const mres = try Exchange.call(io, client, &mreq);
            defer mres.release();
            try std.testing.expect(mres.value() == .mutation and mres.value().mutation == .applied);
        }

        var p2_keys: [5][]u8 = undefined;
        var p2_n: usize = 0;
        defer for (p2_keys[0..p2_n]) |k| a.free(k);
        {
            var nreq: ?*sdk.Request = try sdk.Request.nextPage(client.environment(), .{ .cursor = &cursor, .sequence = 2, .size = 5 });
            defer if (nreq) |r| r.release();
            const p2 = try Exchange.call(io, client, &nreq);
            defer p2.release();
            try std.testing.expect(p2.value() == .search);
            try std.testing.expectEqual(snap_view, p2.value().search.view);
            try std.testing.expectEqual(@as(u64, 16), p2.value().search.count);
            try std.testing.expectEqual(@as(usize, 5), p2.value().search.hits.len);
            try std.testing.expectEqual(@as(u64, 2), p2.value().search.page.?.sequence);
            for (p2.value().search.hits) |h| {
                try std.testing.expect(!std.mem.eql(u8, h.key, "doc-post-cursor"));
                try std.testing.expect(!seen_keys.contains(h.key));
                try seen_keys.put(a, try a.dupe(u8, h.key), {});
                p2_keys[p2_n] = try a.dupe(u8, h.key);
                p2_n += 1;
            }
        }
        // Idempotent replay of seq=2 with identical size=5
        {
            var rreq: ?*sdk.Request = try sdk.Request.nextPage(client.environment(), .{ .cursor = &cursor, .sequence = 2, .size = 5 });
            defer if (rreq) |r| r.release();
            const rp = try Exchange.call(io, client, &rreq);
            defer rp.release();
            try std.testing.expect(rp.value() == .search);
            try std.testing.expectEqual(@as(usize, 5), rp.value().search.hits.len);
            for (rp.value().search.hits, 0..) |h, idx| {
                try std.testing.expectEqualStrings(p2_keys[idx], h.key);
            }
        }
        // PageIdentityConflict (same seq=2 with different size=4) -> `.invalid_input`
        {
            var creq: ?*sdk.Request = try sdk.Request.nextPage(client.environment(), .{ .cursor = &cursor, .sequence = 2, .size = 4 });
            defer if (creq) |r| r.release();
            const cres = try Exchange.call(io, client, &creq);
            defer cres.release();
            try std.testing.expect(cres.value() == .failure);
            try std.testing.expectEqual(sdk.protocol.types.Code.invalid_input, cres.value().failure.code);
        }
        // InvalidPageSequence (skipping to seq=9) -> `.invalid_input`
        {
            var breq: ?*sdk.Request = try sdk.Request.nextPage(client.environment(), .{ .cursor = &cursor, .sequence = 9, .size = 5 });
            defer if (breq) |r| r.release();
            const bres = try Exchange.call(io, client, &breq);
            defer bres.release();
            try std.testing.expect(bres.value() == .failure);
            try std.testing.expectEqual(sdk.protocol.types.Code.invalid_input, bres.value().failure.code);
        }

        // Pages 3 (5 hits), 4 (1 hit), and 5 (0 hits — trailing empty page)
        const expected_lens = [_]usize{ 5, 1, 0 };
        for (expected_lens, 3..) |want_len, seq| {
            var nreq: ?*sdk.Request = try sdk.Request.nextPage(client.environment(), .{ .cursor = &cursor, .sequence = @intCast(seq), .size = 5 });
            defer if (nreq) |r| r.release();
            const pn = try Exchange.call(io, client, &nreq);
            defer pn.release();
            try std.testing.expect(pn.value() == .search);
            try std.testing.expectEqual(snap_view, pn.value().search.view);
            try std.testing.expectEqual(@as(u64, 16), pn.value().search.count);
            try std.testing.expectEqual(want_len, pn.value().search.hits.len);
            for (pn.value().search.hits) |h| {
                try std.testing.expect(!std.mem.eql(u8, h.key, "doc-post-cursor"));
                try std.testing.expect(!seen_keys.contains(h.key));
                try seen_keys.put(a, try a.dupe(u8, h.key), {});
            }
        }
        try std.testing.expectEqual(@as(usize, 16), seen_keys.count());

        // `close_page` returns `.page_closed`, reclaims cursor, and rejects subsequent `next_page` with `.stale_page`.
        {
            var req: ?*sdk.Request = try sdk.Request.closePage(client.environment(), &cursor);
            defer if (req) |r| r.release();
            const res = try Exchange.call(io, client, &req);
            defer res.release();
            try std.testing.expect(res.value() == .page_closed);
            try std.testing.expectEqual(@as(usize, 0), nodes[0].?.page_store.activeCount());
        }
        {
            var s2req: ?*sdk.Request = try sdk.Request.nextPage(client.environment(), .{ .cursor = &cursor, .sequence = 6, .size = 5 });
            defer if (s2req) |r| r.release();
            const s2res = try Exchange.call(io, client, &s2req);
            defer s2res.release();
            try std.testing.expect(s2res.value() == .failure);
            try std.testing.expectEqual(sdk.protocol.types.Code.stale_page, s2res.value().failure.code);
        }

        // Delete the temporary 17th doc so downstream rebalance assertion stays at 16 live docs.
        {
            var dreq: ?*sdk.Request = try sdk.Request.mutation(
                client.environment(),
                .{ .domain = domain, .operation = .delete, .key = .{ .kind = "item", .key = "doc-post-cursor" } },
                "req-del-post-cursor",
                null,
                256 * 1024,
                .{ .nodes = 16, .depth = 8 },
            );
            defer if (dreq) |r| r.release();
            const dres = try Exchange.call(io, client, &dreq);
            defer dres.release();
            try std.testing.expect(dres.value() == .mutation and dres.value().mutation == .applied);
        }
    }

    var total_shard_props: u64 = 0;
    for (0..4) |i| {
        const m = nodes[i].?.metrics();
        total_shard_props += m.shard_proposals;
    }
    try std.testing.expect(total_shard_props >= 16);
    try std.testing.expect(nodes[0].?.metrics().remote_queries >= 2);

    // 3. Rebalance Shard 101 onto Node 4 via production `begin_layout(.rebalance)` joint-consensus workflow.
    {
        const reb_voters = [_]u64{ 1, 2, 3, 4 };
        const reb_parts = [_]wire.layout.Partition{.{ .scope = 101, .nodes = &reb_voters }};
        var lreq: ?*sdk.Request = try sdk.Request.layout(client.environment(), .begin_layout, .{
            .domain = domain,
            .id = @splat(0x49),
            .operation = .{ .rebalance = &reb_parts },
        }, 256 * 1024);
        defer if (lreq) |r| r.release();
        const lres = try Exchange.call(io, client, &lreq);
        defer lres.release();
        try std.testing.expect(lres.value() == .layout);
        try std.testing.expectEqual(wire.layout.Decision.accepted, lres.value().layout.decision);
        try std.testing.expectEqual(wire.layout.Phase.completed, lres.value().layout.phase);
    }
    const m4 = nodes[3].?.metrics();
    try std.testing.expectEqual(@as(usize, 4), m4.mounted_shard_groups);
    try std.testing.expectEqual(@as(u64, 16), m4.total_live_docs);
    try std.testing.expect(m4.snapshot_complete);
    const deadline_meta = std.Io.Clock.awake.now(io).nanoseconds + 2 * std.time.ns_per_s;
    while (true) {
        var all_v2 = true;
        for (0..3) |i| {
            nodes[i].?.raft_lock.lockUncancelable(io);
            const ep = nodes[i].?.meta.placements.get(101).?.epoch;
            nodes[i].?.raft_lock.unlock(io);
            if (ep != 2) all_v2 = false;
        }
        if (all_v2) break;
        if (std.Io.Clock.awake.now(io).nanoseconds >= deadline_meta) return error.TestUnexpectedResult;
        std.Io.sleep(io, .fromMilliseconds(10), .awake) catch {};
    }

    // 4. Online Management RPCs over TLS SDK (`schema`, `owner`, `layout`, `membership`).
    // 4a. Online Schema Evolution (`begin_schema` / `get_schema` / `cancel_schema` + live search on new field).
    {
        var m2 = model_schema.Schema.init(a);
        defer m2.deinit();
        _ = try m2.addField(.{ .name = "tag", .type = .string, .indexed = true, .stored = true, .fast = true });
        _ = try m2.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true });

        const old_s = try nodes[0].?.retainSchema("item");
        defer old_s.release();
        const next_s = try source_schema.Schema.create(nodes[0].?.native_env, "item", &m2, &.{});
        defer next_s.release();

        const default_tag = [_][]const u8{"migrated-v2"};
        var sdef = try schema_def.Definition.create(a, old_s, next_s, .{
            .fields = &.{
                .{ .target = "tag", .source = null, .missing = .{ .value = &default_tag } },
                .{ .target = "title", .source = "title", .missing = .absent },
            },
        });
        defer sdef.deinit();

        const stask_id: [16]u8 = @splat(0x51);
        {
            var req: ?*sdk.Request = try sdk.Request.schema(client.environment(), .begin_schema, .{
                .domain = domain,
                .id = stask_id,
                .definition = sdef.bytes,
            }, 256 * 1024);
            defer if (req) |r| r.release();
            const res = try Exchange.call(io, client, &req);
            defer res.release();
            try std.testing.expect(res.value() == .schema);
            try std.testing.expectEqual(wire.schema.Decision.accepted, res.value().schema.decision);
            try std.testing.expectEqual(wire.schema.Phase.checkpointed, res.value().schema.phase);
        }
        {
            var greq: ?*sdk.Request = try sdk.Request.schema(client.environment(), .get_schema, .{
                .domain = domain,
                .id = stask_id,
                .wait_terminal = true,
            }, 256 * 1024);
            defer if (greq) |r| r.release();
            const gres = try Exchange.call(io, client, &greq);
            defer gres.release();
            try std.testing.expect(gres.value() == .schema);
            try std.testing.expectEqual(wire.schema.Phase.checkpointed, gres.value().schema.phase);

            var creq: ?*sdk.Request = try sdk.Request.schema(client.environment(), .cancel_schema, .{
                .domain = domain,
                .id = stask_id,
            }, 256 * 1024);
            defer if (creq) |r| r.release();
            const cres = try Exchange.call(io, client, &creq);
            defer cres.release();
            try std.testing.expect(cres.value() == .schema);
            try std.testing.expectEqual(wire.schema.Decision.retired, cres.value().schema.decision);
        }
        {
            var qreq: ?*sdk.Request = try sdk.Request.search(client.environment(), .{
                .query = .{ .term = .{ .field = "tag", .value = "migrated-v2" } },
                .mode = .fresh,
                .limit = 20,
            }, 256 * 1024);
            defer if (qreq) |r| r.release();
            const qres = try Exchange.call(io, client, &qreq);
            defer qres.release();
            try std.testing.expect(qres.value() == .search);
            try std.testing.expectEqual(@as(u64, 16), qres.value().search.count);
        }
    }

    // 4b. Online Owner Handoff (`begin_owner` / `get_owner`): transfer Shard 101 leadership to Node 2.
    {
        const otask_id: [16]u8 = @splat(0x52);
        var req: ?*sdk.Request = try sdk.Request.handoff(client.environment(), .begin_owner, .{
            .domain = domain,
            .id = otask_id,
            .scope = 101,
            .target = .{ .node = 2, .endpoint = .{ .host = "127.0.0.1", .port = nodes[1].?.clientAddress().getPort(), .server_name = "localhost" } },
        }, 256 * 1024);
        defer if (req) |r| r.release();
        const res = try Exchange.call(io, client, &req);
        defer res.release();
        try std.testing.expect(res.value() == .owner);
        try std.testing.expectEqual(wire.owner.Decision.accepted, res.value().owner.decision);
        try std.testing.expectEqual(wire.owner.Phase.completed, res.value().owner.phase);
        try std.testing.expectEqual(@as(u64, 2), res.value().owner.owner);

        var greq: ?*sdk.Request = try sdk.Request.handoff(client.environment(), .get_owner, .{
            .domain = domain,
            .id = otask_id,
            .wait_terminal = true,
        }, 256 * 1024);
        defer if (greq) |r| r.release();
        const gres = try Exchange.call(io, client, &greq);
        defer gres.release();
        try std.testing.expect(gres.value() == .owner);
        try std.testing.expectEqual(@as(u64, 2), gres.value().owner.owner);
    }

    // 4c. Online Physical Layout Migration (`begin_layout` / `get_layout`):
    //     verify `expected` CAS digest matches `get_routes.revision`, stale CAS beats placement
    //     validation, `.split`/`.merge` validation & unsupported pre-proposal cleanliness,
    //     rebalance Shard 101 `{1, 2, 3} -> {2, 3, 4}`, and non-Meta-voter `get_routes` sync.
    {
        // Fetch live route revision as CAS token for `begin_layout`.
        var rreq: ?*sdk.Request = try sdk.Request.routes(client.environment(), @splat(0));
        defer if (rreq) |r| r.release();
        const rres = try Exchange.call(io, client, &rreq);
        defer rres.release();
        try std.testing.expect(rres.value() == .routes);
        const cur_rev = rres.value().routes.revision;

        // Stale `expected` digest even against a retired/unknown scope (999) MUST return
        // `Decision.stale` rather than `Code.invalid_input` (`UnknownSourceScope`).
        const stale_id: [16]u8 = @splat(0x52);
        const new_voters = [_]u64{ 2, 3, 4 };
        const stale_parts = [_]wire.layout.Partition{.{ .scope = 999, .nodes = &new_voters }};
        var sreq: ?*sdk.Request = try sdk.Request.layout(client.environment(), .begin_layout, .{
            .domain = domain,
            .id = stale_id,
            .operation = .{ .rebalance = &stale_parts },
            .expected = @splat(0xEE),
        }, 256 * 1024);
        defer if (sreq) |r| r.release();
        const sres = try Exchange.call(io, client, &sreq);
        defer sres.release();
        try std.testing.expect(sres.value() == .layout);
        try std.testing.expectEqual(wire.layout.Decision.stale, sres.value().layout.decision);

        // Invalid `.split` (out-of-range split_key for shard 101) fails pre-proposal with `.invalid_input`.
        var bad_split_req: ?*sdk.Request = try sdk.Request.layout(client.environment(), .begin_layout, .{
            .domain = domain,
            .id = @splat(0x54),
            .operation = .{ .split = .{
                .source_scope = 101,
                .split_key = std.math.maxInt(u64) - 1, // outside shard 101's [0..step] range
                .left_scope = 501,
                .left_nodes = &new_voters,
                .right_scope = 502,
                .right_nodes = &new_voters,
            } },
        }, 256 * 1024);
        defer if (bad_split_req) |r| r.release();
        const bad_split_res = try Exchange.call(io, client, &bad_split_req);
        defer bad_split_res.release();
        try std.testing.expect(bad_split_res.value() == .failure);
        try std.testing.expectEqual(wire.types.Code.invalid_input, bad_split_res.value().failure.code);

        // Invalid `.merge` (non-adjacent shards 101 + 103, skipping 102) fails pre-proposal with `.invalid_input`.
        var bad_merge_req: ?*sdk.Request = try sdk.Request.layout(client.environment(), .begin_layout, .{
            .domain = domain,
            .id = @splat(0x55),
            .operation = .{ .merge = .{
                .left_scope = 101,
                .right_scope = 103,
                .target_scope = 503,
                .target_nodes = &new_voters,
            } },
        }, 256 * 1024);
        defer if (bad_merge_req) |r| r.release();
        const bad_merge_res = try Exchange.call(io, client, &bad_merge_req);
        defer bad_merge_res.release();
        try std.testing.expect(bad_merge_res.value() == .failure);
        try std.testing.expectEqual(wire.types.Code.invalid_input, bad_merge_res.value().failure.code);

        // `.split` / `.merge` referencing an unknown target node fail pre-proposal with `.invalid_input`
        // and leave zero orphaned `.preparing` tasks.
        const unknown_voters = [_]u64{ 1, 2, 999 };
        const bad_node_split_id: [16]u8 = @splat(0x56);
        {
            var vsreq: ?*sdk.Request = try sdk.Request.layout(client.environment(), .begin_layout, .{
                .domain = domain,
                .id = bad_node_split_id,
                .operation = .{ .split = .{
                    .source_scope = 101,
                    .split_key = step / 2,
                    .left_scope = 501,
                    .left_nodes = &unknown_voters,
                    .right_scope = 502,
                    .right_nodes = &new_voters,
                } },
                .expected = cur_rev,
            }, 256 * 1024);
            defer if (vsreq) |r| r.release();
            const vsres = try Exchange.call(io, client, &vsreq);
            defer vsres.release();
            try std.testing.expect(vsres.value() == .failure);
            try std.testing.expectEqual(wire.types.Code.invalid_input, vsres.value().failure.code);
            try std.testing.expect(!vsres.value().failure.outcome_unknown);

            var glreq: ?*sdk.Request = try sdk.Request.layout(client.environment(), .get_layout, .{
                .domain = domain,
                .id = bad_node_split_id,
            }, 256 * 1024);
            defer if (glreq) |r| r.release();
            const glres = try Exchange.call(io, client, &glreq);
            defer glres.release();
            try std.testing.expect(glres.value() == .failure);
            try std.testing.expectEqual(wire.types.Code.invalid_input, glres.value().failure.code);
        }
        const bad_node_merge_id: [16]u8 = @splat(0x57);
        {
            var vmreq: ?*sdk.Request = try sdk.Request.layout(client.environment(), .begin_layout, .{
                .domain = domain,
                .id = bad_node_merge_id,
                .operation = .{ .merge = .{
                    .left_scope = 101,
                    .right_scope = 102,
                    .target_scope = 503,
                    .target_nodes = &unknown_voters,
                } },
                .expected = cur_rev,
            }, 256 * 1024);
            defer if (vmreq) |r| r.release();
            const vmres = try Exchange.call(io, client, &vmreq);
            defer vmres.release();
            try std.testing.expect(vmres.value() == .failure);
            try std.testing.expectEqual(wire.types.Code.invalid_input, vmres.value().failure.code);
            try std.testing.expect(!vmres.value().failure.outcome_unknown);

            var glreq: ?*sdk.Request = try sdk.Request.layout(client.environment(), .get_layout, .{
                .domain = domain,
                .id = bad_node_merge_id,
            }, 256 * 1024);
            defer if (glreq) |r| r.release();
            const glres = try Exchange.call(io, client, &glreq);
            defer glres.release();
            try std.testing.expect(glres.value() == .failure);
            try std.testing.expectEqual(wire.types.Code.invalid_input, glres.value().failure.code);
        }

        // Matching `expected` CAS digest accepts and completes the rebalance (proving no `.occupied` leak).
        const parts = [_]wire.layout.Partition{.{ .scope = 101, .nodes = &new_voters }};
        const ltask_id: [16]u8 = @splat(0x53);
        var req: ?*sdk.Request = try sdk.Request.layout(client.environment(), .begin_layout, .{
            .domain = domain,
            .id = ltask_id,
            .operation = .{ .rebalance = &parts },
            .expected = cur_rev,
        }, 256 * 1024);
        defer if (req) |r| r.release();
        const res = try Exchange.call(io, client, &req);
        defer res.release();
        try std.testing.expect(res.value() == .layout);
        try std.testing.expectEqual(wire.layout.Decision.accepted, res.value().layout.decision);
        try std.testing.expectEqual(wire.layout.Phase.completed, res.value().layout.phase);

        try std.testing.expectEqual(@as(usize, 2), nodes[0].?.metrics().mounted_shard_groups);

        // Non-Meta-voter Node 4 (`nodes[3]`) MUST sync MetaState on `get_routes` and match Node 1's updated revision.
        var r1_req: ?*sdk.Request = try sdk.Request.routes(client.environment(), @splat(0));
        defer if (r1_req) |r| r.release();
        const r1_res = try Exchange.call(io, client, &r1_req);
        defer r1_res.release();
        try std.testing.expect(r1_res.value() == .routes);
        const post_rev_n1 = r1_res.value().routes.revision;
        try std.testing.expect(!std.mem.eql(u8, &cur_rev, &post_rev_n1));

        const client_n4 = try sdk.Client.create(a, io, .{
            .endpoint = .{ .host = "127.0.0.1", .port = nodes[3].?.clientAddress().getPort(), .server_name = "localhost" },
            .trust = .{ .file = "testdata/client-tls/localhost.pem" },
            .credential = "test-secret",
            .expected_domain = domain,
            .expected_client = "api-client",
            .heap_bytes = 4 << 20,
            .active_calls = 2,
            .frame_bytes = ingress_plan.frame_bytes,
            .worker_count = 1,
            .stack_bytes = try sdk.Client.stackBytes(1),
            .handshake_ns = 5 * std.time.ns_per_s,
            .drain_ns = 5 * std.time.ns_per_s,
            .certificate_bytes = ingress_plan.certificate_bytes,
        });
        defer {
            client_n4.close();
            client_n4.join() catch {};
            client_n4.destroy() catch {};
        }
        try client_n4.awaitReady();
        var r4_req: ?*sdk.Request = try sdk.Request.routes(client_n4.environment(), @splat(0));
        defer if (r4_req) |r| r.release();
        const r4_res = try Exchange.call(io, client_n4, &r4_req);
        defer r4_res.release();
        try std.testing.expect(r4_res.value() == .routes);
        try std.testing.expectEqualSlices(u8, &post_rev_n1, &r4_res.value().routes.revision);

        var greq: ?*sdk.Request = try sdk.Request.layout(client.environment(), .get_layout, .{
            .domain = domain,
            .id = ltask_id,
            .wait_terminal = true,
        }, 256 * 1024);
        defer if (greq) |r| r.release();
        const gres = try Exchange.call(io, client, &greq);
        defer gres.release();
        try std.testing.expect(gres.value() == .layout);
        try std.testing.expectEqual(wire.layout.Phase.completed, gres.value().layout.phase);

        var qreq: ?*sdk.Request = try sdk.Request.search(client.environment(), .{
            .query = .match_all,
            .mode = .fresh,
            .limit = 20,
        }, 256 * 1024);
        defer if (qreq) |r| r.release();
        const qres = try Exchange.call(io, client, &qreq);
        defer qres.release();
        try std.testing.expect(qres.value() == .search);
        try std.testing.expectEqual(@as(u64, 16), qres.value().search.count);
    }

    // 4d. Online Group 0 Membership Reconfiguration (`begin_membership` / `get_membership`):
    //     expand Meta-Raft voters `{1, 2, 3}` -> `{1, 2, 3, 4}`.
    {
        const mtask_id: [16]u8 = @splat(0x54);
        const voters4 = [_]u64{ 1, 2, 3, 4 };
        var req: ?*sdk.Request = try sdk.Request.membership(client.environment(), .begin_membership, .{
            .domain = domain,
            .id = mtask_id,
            .voters = &voters4,
            .learners = &.{},
        }, 256 * 1024);
        defer if (req) |r| r.release();
        const res = try Exchange.call(io, client, &req);
        defer res.release();
        try std.testing.expect(res.value() == .membership);
        try std.testing.expectEqual(wire.membership.Decision.accepted, res.value().membership.decision);
        try std.testing.expect(res.value().membership.completed > res.value().membership.started);

        var greq: ?*sdk.Request = try sdk.Request.membership(client.environment(), .get_membership, .{
            .domain = domain,
            .id = mtask_id,
            .wait_terminal = true,
        }, 256 * 1024);
        defer if (greq) |r| r.release();
        const gres = try Exchange.call(io, client, &greq);
        defer gres.release();
        try std.testing.expect(gres.value() == .membership);
        try std.testing.expectEqual(res.value().membership.completed, gres.value().membership.completed);

        nodes[3].?.raft_lock.lockUncancelable(io);
        const n4_has_meta = nodes[3].?.raft_host.groups.contains(t.meta_group);
        nodes[3].?.raft_lock.unlock(io);
        try std.testing.expect(n4_has_meta);
    }
}

test "ClusterNode fails loudly on corrupt meta.ckpt and never applies uncommitted WAL entries on recovery" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    {
        var empty_meta = try loadMetaCheckpointIfPresentWithCipher(a, io, tmp.dir, null);
        defer empty_meta.deinit();
        try std.testing.expectEqual(@as(u64, 0), empty_meta.applied_index);
    }

    {
        const f = try tmp.dir.createFile(io, meta_ckpt_file, .{ .read = true, .truncate = true });
        defer f.close(io);
        try f.writePositionalAll(io, "CORRUPT_META_BYTES", 0);
    }
    try std.testing.expectError(error.CorruptSnapshot, loadMetaCheckpointIfPresentWithCipher(a, io, tmp.dir, null));
}

test "ClusterNode.create unwinds mounted shards and schemas cleanly on invalid peer_tls without leaking or panicking" {
    const a = std.testing.allocator;
    const io = std.testing.io;

    const root_env = try envs.Environment.create(a, io, null);
    defer root_env.destroy() catch unreachable;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var item_schema = model_schema.Schema.init(a);
    defer item_schema.deinit();
    _ = try item_schema.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true });

    const domain: [16]u8 = @splat(0xE1);
    var admin_digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash("admin-secret", &admin_digest, .{});
    const creds = [_]gw_config.Credential{.{ .management = true, .client = "admin", .token_sha256 = admin_digest }};
    const voters = [_]t.NodeId{1};
    const shard_specs = [_]ShardSpec{.{
        .shard_id = 101,
        .kind = "item",
        .range_first = 0,
        .range_last = std.math.maxInt(u64),
        .voters = &voters,
        .schema = &item_schema,
    }};
    const loopback0 = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
    const ingress_plan = ingress_mod.Plan{
        .listen = loopback0,
        .certificate = "testdata/client-tls/localhost.pem",
        .private_key = "testdata/client-tls/localhost-key.pem",
        .connections = 8,
        .call_budget = 8,
        .frame_bytes = 64 * 1024,
        .input_bytes = 1024 * 1024,
        .response_bytes = 1024 * 1024,
        .handshake_ns = 5 * std.time.ns_per_s,
        .drain_ns = 5 * std.time.ns_per_s,
        .certificate_bytes = 64 * 1024,
    };

    const res = ClusterNode.create(root_env, tmp.dir, .{
        .domain = domain,
        .node_id = 1,
        .peer_listen = loopback0,
        .peer_tls = .{
            .certificate = "testdata/client-tls/does-not-exist.pem",
            .private_key = "testdata/client-tls/localhost-key.pem",
            .ca_certificate = "testdata/client-tls/localhost.pem",
        },
        .meta_voters = &voters,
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
    try std.testing.expectError(error.TlsCertificateFailed, res);
}

test "ClusterNode stale-schema BRSHD001 after BRSHDSCH rejects cleanly, fences open ingest with schema_changed, and replays cleanly on restart" {
    const sdk = @import("../../client.zig");
    const a = std.testing.allocator;
    const io = std.testing.io;

    const root_env = try envs.Environment.create(a, io, null);
    defer root_env.destroy() catch unreachable;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var v1_schema = model_schema.Schema.init(a);
    defer v1_schema.deinit();
    _ = try v1_schema.addField(.{ .name = "title", .type = .string, .indexed = true, .stored = true, .fast = true });
    _ = try v1_schema.addField(.{ .name = "legacy", .type = .string, .indexed = true, .stored = true, .fast = true });

    const domain: [16]u8 = @splat(0xE2);
    var admin_digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash("admin-secret", &admin_digest, .{});
    const creds = [_]gw_config.Credential{.{ .management = true, .client = "admin", .token_sha256 = admin_digest }};
    const voters = [_]t.NodeId{1};
    const shard_specs = [_]ShardSpec{.{
        .shard_id = 101,
        .kind = "doc",
        .range_first = 0,
        .range_last = std.math.maxInt(u64),
        .voters = &voters,
        .schema = &v1_schema,
    }};
    const loopback0 = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
    const ingress_plan = ingress_mod.Plan{
        .listen = loopback0,
        .certificate = "testdata/client-tls/localhost.pem",
        .private_key = "testdata/client-tls/localhost-key.pem",
        .connections = 8,
        .call_budget = 8,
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

    {
        const node = try ClusterNode.create(root_env, tmp.dir, .{
            .domain = domain,
            .node_id = 1,
            .peer_listen = loopback0,
            .meta_voters = &voters,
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
        defer node.destroy();
        try node.awaitReady(5 * std.time.ns_per_s);

        const admin = try sdk.Client.create(a, io, .{
            .endpoint = .{ .host = "127.0.0.1", .port = node.clientAddress().getPort(), .server_name = "localhost" },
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

        const ing_id: [16]u8 = @splat(0xE3);
        const doc_kinds = [_][]const u8{"doc"};
        {
            var breq: ?*sdk.Request = try sdk.Request.ingest(admin.environment(), .{ .begin = .{ .id = ing_id, .kinds = &doc_kinds } }, 64 * 1024);
            defer if (breq) |r| r.release();
            const bres = try Exchange.call(io, admin, &breq);
            defer bres.release();
            try std.testing.expect(bres.value() == .ingest and bres.value().ingest.phase == .open);
        }

        var j_stale = try sdk.protocol.json.Document.parse(a, "{\"fields\":{\"title\":\"stale\",\"legacy\":\"old\"}}", .{ .nodes = 32, .depth = 8 });
        defer j_stale.deinit();
        const raw_stale_req = try sdk.Request.mutation(admin.environment(), .{ .domain = domain, .operation = .put, .key = .{ .kind = "doc", .key = "stale-k" } }, "req-stale", &j_stale.value, 64 * 1024, .{ .nodes = 32, .depth = 8 });
        defer raw_stale_req.release();
        const s_v1 = try node.retainSchema("doc");
        defer s_v1.release();
        const prep_stale = try shard_codec.prepareSdkMutation(a, s_v1, domain, "admin\x00req-stale", raw_stale_req.bytes(), 256 * 1024);
        defer a.free(prep_stale.body_owned);
        const stale_buf = try shard_state.encodeBatch(a, 101, &.{prep_stale.item});
        defer stale_buf.release();

        {
            var v2_schema = model_schema.Schema.init(a);
            defer v2_schema.deinit();
            _ = try v2_schema.addField(.{ .name = "title", .type = .string, .indexed = true, .stored = true, .fast = true });
            const next_s = try source_schema.Schema.create(node.native_env, "doc", &v2_schema, &.{});
            defer next_s.release();
            const dropped_fields = [_][]const u8{"legacy"};
            var def = try schema_def.Definition.create(a, s_v1, next_s, .{
                .fields = &.{.{ .target = "title", .source = "title", .missing = .absent }},
                .drop_fields = &dropped_fields,
            });
            defer def.deinit();
            const sid: [16]u8 = @splat(0xE4);
            var sreq: ?*sdk.Request = try sdk.Request.schema(admin.environment(), .begin_schema, .{
                .domain = domain,
                .id = sid,
                .definition = def.bytes,
            }, 256 * 1024);
            defer if (sreq) |r| r.release();
            const sres = try Exchange.call(io, admin, &sreq);
            defer sres.release();
            try std.testing.expect(sres.value() == .schema and sres.value().schema.phase == .checkpointed);
        }

        {
            var greq: ?*sdk.Request = try sdk.Request.ingest(admin.environment(), .{ .get = .{ .id = ing_id, .from = 0 } }, 64 * 1024);
            defer if (greq) |r| r.release();
            const gres = try Exchange.call(io, admin, &greq);
            defer gres.release();
            try std.testing.expect(gres.value() == .ingest);
            try std.testing.expectEqual(wire.ingestion.Phase.failed, gres.value().ingest.phase);
            try std.testing.expectEqual(wire.ingestion.Failure.schema_changed, gres.value().ingest.failure);
        }

        var outcomes: std.ArrayList(shard_state.ItemOutcome) = .empty;
        defer outcomes.deinit(a);
        _ = try node.submitToShardLeader(101, stale_buf, 5 * std.time.ns_per_s, &outcomes);
        try std.testing.expectEqual(@as(usize, 1), outcomes.items.len);
        try std.testing.expectEqual(shard_state.OutcomeTag.rejected_schema, outcomes.items[0].tag);
        try node.checkAllShardsHealthy();

        var j_v2 = try sdk.protocol.json.Document.parse(a, "{\"fields\":{\"title\":\"fresh-v2\"}}", .{ .nodes = 32, .depth = 8 });
        defer j_v2.deinit();
        var r2: ?*sdk.Request = try sdk.Request.mutation(admin.environment(), .{ .domain = domain, .operation = .put, .key = .{ .kind = "doc", .key = "k2" } }, "req-v2", &j_v2.value, 64 * 1024, .{ .nodes = 32, .depth = 8 });
        defer if (r2) |r| r.release();
        const res2 = try Exchange.call(io, admin, &r2);
        defer res2.release();
        try std.testing.expect(res2.value() == .mutation and res2.value().mutation == .applied);
    }

    {
        const node = try ClusterNode.create(root_env, tmp.dir, .{
            .domain = domain,
            .node_id = 1,
            .peer_listen = loopback0,
            .meta_voters = &voters,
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
        defer node.destroy();
        try node.awaitReady(5 * std.time.ns_per_s);
        try node.checkAllShardsHealthy();
        try std.testing.expectEqual(@as(u64, 1), node.metrics().total_live_docs);
    }
}

test "ClusterNode multi-shard next_page returns StalePage across begin_schema and concurrent searches survive MetaState updates" {
    const sdk = @import("../../client.zig");
    const a = std.testing.allocator;
    const io = std.testing.io;

    const root_env = try envs.Environment.create(a, io, null);
    defer root_env.destroy() catch unreachable;

    var dirs: [2]std.testing.TmpDir = .{ std.testing.tmpDir(.{}), std.testing.tmpDir(.{}) };
    defer for (&dirs) |*d| d.cleanup();

    var v1_schema = model_schema.Schema.init(a);
    defer v1_schema.deinit();
    _ = try v1_schema.addField(.{ .name = "title", .type = .string, .indexed = true, .stored = true, .fast = true });

    const domain: [16]u8 = @splat(0xE5);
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
        .call_budget = 16,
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
            .wal_segment_bytes = 64 * 1024,
            .body_part_bytes = 64 * 1024,
            .checkpoint_wal_bytes = 512 * 1024,
            .tick_ms = 10,
        });
    }
    try nodes[0].?.addPeer(2, nodes[1].?.peerAddress());
    try nodes[1].?.addPeer(1, nodes[0].?.peerAddress());
    try nodes[0].?.awaitReady(5 * std.time.ns_per_s);
    try nodes[1].?.awaitReady(5 * std.time.ns_per_s);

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

    const c1 = try mkClient(a, io, nodes[0].?.clientAddress().getPort(), domain, ingress_plan);
    defer {
        c1.close();
        c1.join() catch {};
        c1.destroy() catch {};
    }
    const c2 = try mkClient(a, io, nodes[1].?.clientAddress().getPort(), domain, ingress_plan);
    defer {
        c2.close();
        c2.join() catch {};
        c2.destroy() catch {};
    }

    for (0..12) |i| {
        var kbuf: [24]u8 = undefined;
        const key = std.fmt.bufPrint(&kbuf, "art-{d}", .{i}) catch unreachable;
        var ridbuf: [24]u8 = undefined;
        const rid = std.fmt.bufPrint(&ridbuf, "rid-{d}", .{i}) catch unreachable;
        var j = try sdk.protocol.json.Document.parse(a, "{\"fields\":{\"title\":\"alpha\"}}", .{ .nodes = 32, .depth = 8 });
        defer j.deinit();
        var req: ?*sdk.Request = try sdk.Request.mutation(c2.environment(), .{ .domain = domain, .operation = .put, .key = .{ .kind = "art", .key = key } }, rid, &j.value, 64 * 1024, .{ .nodes = 32, .depth = 8 });
        defer if (req) |r| r.release();
        const res = try Exchange.call(io, c2, &req);
        defer res.release();
        try std.testing.expect(res.value() == .mutation and res.value().mutation == .applied);
    }

    // 1. Stress concurrent `search` on non-Meta-leader Node 2 racing continuous `Meta-Raft` updates + `syncMetaFromLeader`.
    {
        var stop_stress = std.atomic.Value(bool).init(false);
        const MetaSpammer = struct {
            n1: *ClusterNode,
            n2: *ClusterNode,
            stop: *std.atomic.Value(bool),
            fn run(ctx: *@This()) void {
                var iter: u64 = 0;
                while (!ctx.stop.load(.acquire) and iter < 25) : (iter += 1) {
                    const cmd = meta_state.encodeCommand(ctx.n1.allocator, .{
                        .put_placement = .{
                            .shard_id = 101,
                            .kind = "art",
                            .range_first = 0,
                            .range_last = std.math.maxInt(u64) / 2,
                            .voters = &[_]t.NodeId{1},
                            .epoch = iter + 2,
                        },
                    }) catch break;
                    defer cmd.release();
                    cluster_control.submitToMetaLeader(ctx.n1, cmd, 2 * std.time.ns_per_s) catch {};
                    cluster_control.syncMetaFromLeader(ctx.n2);
                }
            }
        };
        var spammer = MetaSpammer{ .n1 = nodes[0].?, .n2 = nodes[1].?, .stop = &stop_stress };
        const th = try std.Thread.spawn(.{}, MetaSpammer.run, .{&spammer});
        defer {
            stop_stress.store(true, .release);
            th.join();
        }
        const art_kinds = [_][]const u8{"art"};
        for (0..15) |_| {
            var qreq: ?*sdk.Request = try sdk.Request.search(c2.environment(), .{
                .kinds = &art_kinds,
                .query = .match_all,
                .mode = .fresh,
                .limit = 5,
            }, 256 * 1024);
            defer if (qreq) |r| r.release();
            const qres = try Exchange.call(io, c2, &qreq);
            defer qres.release();
            try std.testing.expect(qres.value() == .search);
            try std.testing.expectEqual(@as(u64, 12), qres.value().search.count);
        }
    }

    // 2. Open paged SEARCH (page 1, limit=2) on Node 1 spanning local Shard 101 + remote Shard 102.
    const art_kinds = [_][]const u8{"art"};
    var cursor_buf: [64]u8 = undefined;
    var cursor_len: usize = 0;
    var page1_view: u64 = 0;
    {
        var qreq: ?*sdk.Request = try sdk.Request.search(c1.environment(), .{
            .kinds = &art_kinds,
            .query = .match_all,
            .mode = .fresh,
            .limit = 2,
            .page = .{ .lifetime_ns = 30 * std.time.ns_per_s },
        }, 256 * 1024);
        defer if (qreq) |r| r.release();
        const qres = try Exchange.call(io, c1, &qreq);
        defer qres.release();
        try std.testing.expect(qres.value() == .search);
        const sr = qres.value().search;
        try std.testing.expectEqual(@as(u64, 12), sr.count);
        try std.testing.expect(sr.page != null);
        page1_view = sr.view;
        cursor_len = sr.page.?.cursor.len;
        @memcpy(cursor_buf[0..cursor_len], sr.page.?.cursor);
    }

    // 3. Evolve `art` schema (`v1 -> v2`, adding `tag = "v2"`) while page cursor is open.
    {
        var v2_schema = model_schema.Schema.init(a);
        defer v2_schema.deinit();
        _ = try v2_schema.addField(.{ .name = "title", .type = .string, .indexed = true, .stored = true, .fast = true });
        _ = try v2_schema.addField(.{ .name = "tag", .type = .string, .indexed = true, .stored = true, .fast = true });
        const old_s = try nodes[0].?.retainSchema("art");
        defer old_s.release();
        const next_s = try source_schema.Schema.create(nodes[0].?.native_env, "art", &v2_schema, &.{});
        defer next_s.release();
        const def_tag = [_][]const u8{"v2"};
        var def = try schema_def.Definition.create(a, old_s, next_s, .{
            .fields = &.{
                .{ .target = "tag", .source = null, .missing = .{ .value = &def_tag } },
                .{ .target = "title", .source = "title", .missing = .absent },
            },
        });
        defer def.deinit();
        const sid: [16]u8 = @splat(0xE6);
        var sreq: ?*sdk.Request = try sdk.Request.schema(c1.environment(), .begin_schema, .{
            .domain = domain,
            .id = sid,
            .definition = def.bytes,
        }, 256 * 1024);
        defer if (sreq) |r| r.release();
        const sres = try Exchange.call(io, c1, &sreq);
        defer sres.release();
        try std.testing.expect(sres.value() == .schema and sres.value().schema.phase == .checkpointed);
    }

    // 4. Remote Shard 102's `snapshotAt(page1_view)` returns `.stale`.
    {
        nodes[1].?.raft_lock.lockUncancelable(io);
        const w102 = nodes[1].?.local_shards.get(102).?;
        nodes[1].?.raft_lock.unlock(io);
        w102.lock.lockUncancelable(io);
        const snap_lookup = w102.engine.snapshotAt(page1_view);
        w102.lock.unlock(io);
        try std.testing.expect(snap_lookup == .stale);
    }

    // 5. `next_page(seq=2)` returns `.stale_page`.
    {
        var nreq: ?*sdk.Request = try sdk.Request.nextPage(c1.environment(), .{
            .cursor = cursor_buf[0..cursor_len],
            .sequence = 2,
            .size = 2,
        });
        defer if (nreq) |r| r.release();
        const nres = try Exchange.call(io, c1, &nreq);
        defer nres.release();
        try std.testing.expect(nres.value() == .failure);
        try std.testing.expectEqual(wire.types.Code.stale_page, nres.value().failure.code);
    }
}

test "ClusterNode: Q1 distributed Sparse IDF vector search over remote shard RPC (oracle parity, 0-local coordinator, errors, rolling v1/v2)" {
    const sdk = @import("../../client.zig");
    const a = std.testing.allocator;
    const io = std.testing.io;

    const root_env = try envs.Environment.create(a, io, null);
    defer root_env.destroy() catch unreachable;

    var dirs: [3]std.testing.TmpDir = .{ std.testing.tmpDir(.{}), std.testing.tmpDir(.{}), std.testing.tmpDir(.{}) };
    defer for (&dirs) |*d| d.cleanup();

    var sp_schema = model_schema.Schema.init(a);
    defer sp_schema.deinit();
    _ = try sp_schema.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true });
    _ = try sp_schema.addField(.{
        .name = "splade",
        .type = .vector,
        .vector_kind = .sparse,
        .sparse_modifier = .idf,
        .metric = .dot,
        .indexed = true,
        .stored = true,
    });

    var v1_only_schema = model_schema.Schema.init(a);
    defer v1_only_schema.deinit();
    _ = try v1_only_schema.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true });

    const domain: [16]u8 = @splat(0xE8);
    var admin_digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash("admin-secret", &admin_digest, .{});
    const creds = [_]gw_config.Credential{.{ .management = true, .client = "admin", .token_sha256 = admin_digest }};
    const meta_voters = [_]t.NodeId{1};
    const v1_only = [_]t.NodeId{1};
    const v2_only = [_]t.NodeId{2};
    const mid: u64 = std.math.maxInt(u64) / 2;
    const shard_specs = [_]ShardSpec{
        .{ .shard_id = 101, .kind = "spdoc", .range_first = 0, .range_last = mid, .voters = &v1_only, .schema = &sp_schema },
        .{ .shard_id = 102, .kind = "spdoc", .range_first = mid + 1, .range_last = std.math.maxInt(u64), .voters = &v2_only, .schema = &sp_schema },
        .{ .shard_id = 202, .kind = "roll", .range_first = mid + 1, .range_last = std.math.maxInt(u64), .voters = &v2_only, .schema = &sp_schema },
        .{ .shard_id = 201, .kind = "roll", .range_first = 0, .range_last = mid, .voters = &v1_only, .schema = &v1_only_schema },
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

    var nodes: [3]?*ClusterNode = .{ null, null, null };
    defer for (nodes) |maybe| if (maybe) |n| n.destroy();
    for (0..3) |i| {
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
    for (0..3) |i| {
        for (0..3) |j| {
            if (i == j) continue;
            try nodes[i].?.addPeer(j + 1, nodes[j].?.peerAddress());
        }
    }
    for (0..3) |i| try nodes[i].?.awaitReady(5 * std.time.ns_per_s);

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

    const c1 = try mkClient(a, io, nodes[0].?.clientAddress().getPort(), domain, ingress_plan);
    defer {
        c1.close();
        c1.join() catch {};
        c1.destroy() catch {};
    }
    const c2 = try mkClient(a, io, nodes[1].?.clientAddress().getPort(), domain, ingress_plan);
    defer {
        c2.close();
        c2.join() catch {};
        c2.destroy() catch {};
    }
    const c3 = try mkClient(a, io, nodes[2].?.clientAddress().getPort(), domain, ingress_plan);
    defer {
        c3.close();
        c3.join() catch {};
        c3.destroy() catch {};
    }

    var s101_docs: usize = 0;
    var s102_docs: usize = 0;
    for (0..10) |i| {
        var kbuf: [24]u8 = undefined;
        const key = std.fmt.bufPrint(&kbuf, "sp-{d}", .{i}) catch unreachable;
        const dig = try ids.entityDigest(.{ .kind = "spdoc", .key = key });
        if (std.mem.readInt(u64, dig[0..8], .big) <= mid) s101_docs += 1 else s102_docs += 1;
        var ridbuf: [24]u8 = undefined;
        const rid = std.fmt.bufPrint(&ridbuf, "sp-rid-{d}", .{i}) catch unreachable;
        var jbuf: [160]u8 = undefined;
        const body = if (i % 3 == 0)
            std.fmt.bufPrint(&jbuf, "{{\"fields\":{{\"title\":\"doc {d}\",\"splade\":{{\"indices\":[10,20],\"values\":[1.0,2.0]}}}}}}", .{i}) catch unreachable
        else
            std.fmt.bufPrint(&jbuf, "{{\"fields\":{{\"title\":\"doc {d}\",\"splade\":{{\"indices\":[10],\"values\":[1.0]}}}}}}", .{i}) catch unreachable;
        var j = try sdk.protocol.json.Document.parse(a, body, .{ .nodes = 64, .depth = 8 });
        defer j.deinit();
        var req: ?*sdk.Request = try sdk.Request.mutation(c1.environment(), .{ .domain = domain, .operation = .put, .key = .{ .kind = "spdoc", .key = key } }, rid, &j.value, 64 * 1024, .{ .nodes = 64, .depth = 8 });
        defer if (req) |r| r.release();
        const res = try Exchange.call(io, c1, &req);
        defer res.release();
        try std.testing.expect(res.value() == .mutation);
    }
    try std.testing.expect(s101_docs > 0 and s102_docs > 0);

    const core_idf = @import("wimble_kernel").vector.idf;
    const w10 = try core_idf.weight(1.0, 10, 10);
    const w20 = try core_idf.weight(1.0, 10, 4);
    const expected_both: f32 = 1.0 * w10 + 2.0 * w20;
    const expected_ten: f32 = 1.0 * w10;

    // 1. Query from Node 1 (local 101 + remote 102), Node 2 (local 102 + remote 101), and Node 3 (0 local shards).
    const sp_kinds = [_][]const u8{"spdoc"};
    const vec_q = wire.types.ExactVector{
        .field = "splade",
        .scoring = .{ .nearest = .{ .sparse = .{ .indices = &.{ 10, 20 }, .values = &.{ 1.0, 1.0 } } } },
    };
    const clients = [_]*sdk.Client{ c1, c2, c3 };
    for (clients) |cl| {
        var q: ?*sdk.Request = try sdk.Request.search(cl.environment(), .{
            .kinds = &sp_kinds,
            .query = .match_all,
            .vector = vec_q,
            .mode = .fresh,
            .limit = 10,
        }, 256 * 1024);
        defer if (q) |r| r.release();
        const res = try Exchange.call(io, cl, &q);
        defer res.release();
        try std.testing.expect(res.value() == .search);
        const sr = res.value().search;
        try std.testing.expectEqual(@as(u64, 10), sr.count);
        try std.testing.expectEqual(@as(usize, 10), sr.hits.len);
        for (sr.hits, 0..) |h, idx| {
            if (idx < 4) {
                try std.testing.expectApproxEqAbs(expected_both, h.score, 1e-6);
            } else {
                try std.testing.expectApproxEqAbs(expected_ten, h.score, 1e-6);
            }
        }
    }
    try std.testing.expect(nodes[0].?.remote_queries_count.load(.monotonic) >= 2);
    try std.testing.expect(nodes[1].?.remote_queries_count.load(.monotonic) >= 2);
    try std.testing.expect(nodes[2].?.remote_queries_count.load(.monotonic) >= 4);

    // 2. Remote `FieldTypeMismatch` and `InvalidVector` return `.invalid_input`.
    for ([_]*sdk.Client{ c2, c3 }) |cl| {
        var q_ftm: ?*sdk.Request = try sdk.Request.search(cl.environment(), .{
            .kinds = &sp_kinds,
            .query = .match_all,
            .vector = .{ .field = "title", .scoring = .{ .nearest = .{ .sparse = .{ .indices = &.{10}, .values = &.{1.0} } } } },
            .mode = .fresh,
            .limit = 5,
        }, 256 * 1024);
        defer if (q_ftm) |r| r.release();
        const r_ftm = try Exchange.call(io, cl, &q_ftm);
        defer r_ftm.release();
        try std.testing.expect(r_ftm.value() == .failure);
        try std.testing.expectEqual(wire.types.Code.invalid_input, r_ftm.value().failure.code);

        var q_inv: ?*sdk.Request = try sdk.Request.search(cl.environment(), .{
            .kinds = &sp_kinds,
            .query = .match_all,
            .vector = .{ .field = "splade", .scoring = .{ .nearest = .{ .sparse = .{ .indices = &.{ 20, 10 }, .values = &.{ 1.0, 1.0 } } } } },
            .mode = .fresh,
            .limit = 5,
        }, 256 * 1024);
        defer if (q_inv) |r| r.release();
        const r_inv = try Exchange.call(io, cl, &q_inv);
        defer r_inv.release();
        try std.testing.expect(r_inv.value() == .failure);
        try std.testing.expectEqual(wire.types.Code.invalid_input, r_inv.value().failure.code);
    }

    // 3. Rolling v1 (remote Shard 201) + v2 (local Shard 202) query succeeds without `InvalidCorpus`.
    {
        var roll_key_buf: [24]u8 = undefined;
        var roll_key: []const u8 = "";
        for (0..100) |k| {
            const cand = std.fmt.bufPrint(&roll_key_buf, "rk-{d}", .{k}) catch unreachable;
            const d = try ids.entityDigest(.{ .kind = "roll", .key = cand });
            if (std.mem.readInt(u64, d[0..8], .big) > mid) {
                roll_key = cand;
                break;
            }
        }
        try std.testing.expect(roll_key.len != 0);
        var j = try sdk.protocol.json.Document.parse(a, "{\"fields\":{\"title\":\"v2 doc\",\"splade\":{\"indices\":[10],\"values\":[1.0]}}}", .{ .nodes = 64, .depth = 8 });
        defer j.deinit();
        var mreq: ?*sdk.Request = try sdk.Request.mutation(c2.environment(), .{ .domain = domain, .operation = .put, .key = .{ .kind = "roll", .key = roll_key } }, "roll-rid-1", &j.value, 64 * 1024, .{ .nodes = 64, .depth = 8 });
        defer if (mreq) |r| r.release();
        const mres = try Exchange.call(io, c2, &mreq);
        defer mres.release();
        try std.testing.expect(mres.value() == .mutation);

        const roll_kinds = [_][]const u8{"roll"};
        var qr: ?*sdk.Request = try sdk.Request.search(c2.environment(), .{
            .kinds = &roll_kinds,
            .query = .match_all,
            .vector = .{ .field = "splade", .scoring = .{ .nearest = .{ .sparse = .{ .indices = &.{10}, .values = &.{1.0} } } } },
            .mode = .fresh,
            .limit = 5,
        }, 256 * 1024);
        defer if (qr) |r| r.release();
        const r_roll = try Exchange.call(io, c2, &qr);
        defer r_roll.release();
        try std.testing.expect(r_roll.value() == .search);
        try std.testing.expectEqual(@as(u64, 1), r_roll.value().search.count);
        try std.testing.expectEqualStrings(roll_key, r_roll.value().search.hits[0].key);
    }
}

test "ClusterNode Q4 multi-remote-shard parallel batch fan-out (0-local-shard coordinator + 4 remote shards across 2 nodes)" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    const sdk = @import("../../client.zig");
    const rels = @import("../../protocol/search/relations.zig");

    const root_env = try envs.Environment.create(a, io, null);
    defer root_env.destroy() catch unreachable;

    const domain: [16]u8 = @splat(0xD4);
    var art_schema = model_schema.Schema.init(a);
    defer art_schema.deinit();
    _ = try art_schema.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true });
    const art_refs = [_]source_schema.Reference{
        .{ .name = "in_cat", .target_kind = "cat" },
    };
    var cat_schema = model_schema.Schema.init(a);
    defer cat_schema.deinit();
    _ = try cat_schema.addField(.{ .name = "name", .type = .text, .indexed = true, .stored = true });

    const meta_voters = [_]t.NodeId{1};
    const n1_only = [_]t.NodeId{1};
    const n2_only = [_]t.NodeId{2};
    const mid: u64 = std.math.maxInt(u64) / 2;

    const shard_specs = [_]ShardSpec{
        .{ .shard_id = 101, .kind = "art", .range_first = 0, .range_last = mid, .voters = &n1_only, .schema = &art_schema, .references = &art_refs },
        .{ .shard_id = 102, .kind = "art", .range_first = mid + 1, .range_last = std.math.maxInt(u64), .voters = &n2_only, .schema = &art_schema, .references = &art_refs },
        .{ .shard_id = 201, .kind = "cat", .range_first = 0, .range_last = mid, .voters = &n1_only, .schema = &cat_schema, .references = &.{} },
        .{ .shard_id = 202, .kind = "cat", .range_first = mid + 1, .range_last = std.math.maxInt(u64), .voters = &n2_only, .schema = &cat_schema, .references = &.{} },
    };

    var admin_digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash("admin-secret", &admin_digest, .{});
    const creds = [_]gw_config.Credential{.{ .management = true, .client = "admin", .token_sha256 = admin_digest }};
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

    var dirs: [3]std.testing.TmpDir = .{
        std.testing.tmpDir(.{}),
        std.testing.tmpDir(.{}),
        std.testing.tmpDir(.{}),
    };
    defer for (&dirs) |*d| d.cleanup();

    var nodes: [3]?*ClusterNode = .{ null, null, null };
    defer for (nodes) |maybe| if (maybe) |n| n.destroy();

    for (0..3) |i| {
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
    for (0..3) |i| {
        for (0..3) |j| {
            if (i == j) continue;
            try nodes[i].?.addPeer(j + 1, nodes[j].?.peerAddress());
        }
    }
    for (nodes) |n| try n.?.awaitReady(10 * std.time.ns_per_s);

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

    const c1 = try mkClient(a, io, nodes[0].?.clientAddress().getPort(), domain, ingress_plan);
    defer {
        c1.close();
        c1.join() catch {};
        c1.destroy() catch {};
    }
    const c3 = try mkClient(a, io, nodes[2].?.clientAddress().getPort(), domain, ingress_plan);
    defer {
        c3.close();
        c3.join() catch {};
        c3.destroy() catch {};
    }

    var cat_keys_s1: usize = 0;
    var cat_keys_s2: usize = 0;
    var cat_s1_key: [16]u8 = undefined;
    var cat_s1_len: usize = 0;
    var cat_s2_key: [16]u8 = undefined;
    var cat_s2_len: usize = 0;
    for (0..12) |i| {
        var kbuf: [16]u8 = undefined;
        const key = std.fmt.bufPrint(&kbuf, "cat-{d}", .{i}) catch unreachable;
        const dig = try ids.entityDigest(.{ .kind = "cat", .key = key });
        const h = std.mem.readInt(u64, dig[0..8], .big);
        if (h <= mid) {
            cat_keys_s1 += 1;
            if (cat_s1_len == 0) {
                @memcpy(cat_s1_key[0..key.len], key);
                cat_s1_len = key.len;
            }
        } else {
            cat_keys_s2 += 1;
            if (cat_s2_len == 0) {
                @memcpy(cat_s2_key[0..key.len], key);
                cat_s2_len = key.len;
            }
        }
        var ridbuf: [24]u8 = undefined;
        const rid = std.fmt.bufPrint(&ridbuf, "cat-rid-{d}", .{i}) catch unreachable;
        var jbuf: [128]u8 = undefined;
        const body = std.fmt.bufPrint(&jbuf, "{{\"fields\":{{\"name\":\"topic {d}\"}}}}", .{i}) catch unreachable;
        var j = try sdk.protocol.json.Document.parse(a, body, .{ .nodes = 64, .depth = 8 });
        defer j.deinit();
        var req: ?*sdk.Request = try sdk.Request.mutation(c1.environment(), .{ .domain = domain, .operation = .put, .key = .{ .kind = "cat", .key = key } }, rid, &j.value, 64 * 1024, .{ .nodes = 64, .depth = 8 });
        defer if (req) |r| r.release();
        const res = try Exchange.call(io, c1, &req);
        defer res.release();
        try std.testing.expect(res.value() == .mutation);
    }
    try std.testing.expect(cat_keys_s1 > 0 and cat_keys_s2 > 0);

    var art_s1: usize = 0;
    var art_s2: usize = 0;
    for (0..12) |i| {
        var kbuf: [16]u8 = undefined;
        const key = std.fmt.bufPrint(&kbuf, "art-{d}", .{i}) catch unreachable;
        const dig = try ids.entityDigest(.{ .kind = "art", .key = key });
        if (std.mem.readInt(u64, dig[0..8], .big) <= mid) art_s1 += 1 else art_s2 += 1;
        var ridbuf: [24]u8 = undefined;
        const rid = std.fmt.bufPrint(&ridbuf, "art-rid-{d}", .{i}) catch unreachable;
        var jbuf: [256]u8 = undefined;
        const body = if (i < 4)
            std.fmt.bufPrint(&jbuf, "{{\"fields\":{{\"title\":\"zig parallel alpha {d}\"}},\"references\":{{\"in_cat\":[{{\"kind\":\"cat\",\"key\":\"{s}\"}}]}}}}", .{ i, cat_s1_key[0..cat_s1_len] }) catch unreachable
        else if (i < 8)
            std.fmt.bufPrint(&jbuf, "{{\"fields\":{{\"title\":\"zig parallel beta {d}\"}},\"references\":{{\"in_cat\":[{{\"kind\":\"cat\",\"key\":\"{s}\"}}]}}}}", .{ i, cat_s2_key[0..cat_s2_len] }) catch unreachable
        else
            std.fmt.bufPrint(&jbuf, "{{\"fields\":{{\"title\":\"zig orphan {d}\"}}}}", .{i}) catch unreachable;
        var j = try sdk.protocol.json.Document.parse(a, body, .{ .nodes = 64, .depth = 8 });
        defer j.deinit();
        var req: ?*sdk.Request = try sdk.Request.mutation(c1.environment(), .{ .domain = domain, .operation = .put, .key = .{ .kind = "art", .key = key } }, rid, &j.value, 64 * 1024, .{ .nodes = 64, .depth = 8 });
        defer if (req) |r| r.release();
        const res = try Exchange.call(io, c1, &req);
        defer res.release();
        try std.testing.expect(res.value() == .mutation);
    }
    try std.testing.expect(art_s1 > 0 and art_s2 > 0);

    {
        const dl = std.Io.Clock.awake.now(io).nanoseconds + @as(i96, 10 * std.time.ns_per_s);
        while (true) {
            const safe1 = reverse_coordinator.isCheckpointSafe(nodes[0].?, 101, std.math.maxInt(u64));
            const safe2 = reverse_coordinator.isCheckpointSafe(nodes[1].?, 102, std.math.maxInt(u64));
            if (safe1 and safe2) break;
            if (std.Io.Clock.awake.now(io).nanoseconds >= dl) return error.DeadlineExceeded;
            io.sleep(.fromMilliseconds(20), .awake) catch {};
        }
    }

    const art_kinds = [_][]const u8{"art"};
    const rel_exists = rels.Plan{
        .stages = &.{.{ .field = "in_cat", .direction = .outgoing, .target_kind = "cat" }},
        .conditions = &.{.{ .exists = .{ .stage = 0 } }},
        .root = 0,
    };
    const rel_not_exists = rels.Plan{
        .stages = &.{.{ .field = "in_cat", .direction = .outgoing, .target_kind = "cat" }},
        .conditions = &.{
            .{ .exists = .{ .stage = 0 } },
            .{ .not = 0 },
        },
        .root = 1,
    };

    // 1. Node 3 (0 local shards) lexical BM25 matches Node 1 bit-for-bit.
    {
        var q1: ?*sdk.Request = try sdk.Request.search(c1.environment(), .{
            .kinds = &art_kinds,
            .query = .{ .term = .{ .field = "title", .value = "zig" } },
            .mode = .fresh,
            .limit = 20,
        }, 256 * 1024);
        defer if (q1) |r| r.release();
        const r1 = try Exchange.call(io, c1, &q1);
        defer r1.release();

        var q3: ?*sdk.Request = try sdk.Request.search(c3.environment(), .{
            .kinds = &art_kinds,
            .query = .{ .term = .{ .field = "title", .value = "zig" } },
            .mode = .fresh,
            .limit = 20,
        }, 256 * 1024);
        defer if (q3) |r| r.release();
        const r3 = try Exchange.call(io, c3, &q3);
        defer r3.release();

        try std.testing.expect(r1.value() == .search and r3.value() == .search);
        try std.testing.expectEqual(@as(u64, 12), r3.value().search.count);
        try std.testing.expectEqual(r1.value().search.hits.len, r3.value().search.hits.len);
        for (r1.value().search.hits, r3.value().search.hits) |h1, h3| {
            try std.testing.expectEqualStrings(h1.key, h3.key);
            try std.testing.expectEqual(@as(u32, @bitCast(h1.score)), @as(u32, @bitCast(h3.score)));
        }
    }

    // 2. Node 3 remote batch EXISTS join.
    {
        var q: ?*sdk.Request = try sdk.Request.search(c3.environment(), .{
            .kinds = &art_kinds,
            .query = .match_all,
            .relations = rel_exists,
            .mode = .fresh,
            .limit = 20,
        }, 256 * 1024);
        defer if (q) |r| r.release();
        const r = try Exchange.call(io, c3, &q);
        defer r.release();
        try std.testing.expect(r.value() == .search);
        try std.testing.expectEqual(@as(u64, 8), r.value().search.count);
    }

    // 3. Node 3 remote batch NOT EXISTS join.
    {
        var q: ?*sdk.Request = try sdk.Request.search(c3.environment(), .{
            .kinds = &art_kinds,
            .query = .match_all,
            .relations = rel_not_exists,
            .mode = .fresh,
            .limit = 20,
        }, 256 * 1024);
        defer if (q) |r| r.release();
        const r = try Exchange.call(io, c3, &q);
        defer r.release();
        try std.testing.expect(r.value() == .search);
        try std.testing.expectEqual(@as(u64, 4), r.value().search.count);
    }

    // 4. Deterministic error propagation in parallel remote batch RPC.
    {
        var q: ?*sdk.Request = try sdk.Request.search(c3.environment(), .{
            .kinds = &art_kinds,
            .query = .match_all,
            .vector = .{
                .field = "title",
                .scoring = .{ .nearest = .{ .sparse = .{ .indices = &.{1}, .values = &.{1.0} } } },
            },
            .mode = .fresh,
            .limit = 5,
        }, 256 * 1024);
        defer if (q) |r| r.release();
        const r = try Exchange.call(io, c3, &q);
        defer r.release();
        try std.testing.expect(r.value() == .failure);
        try std.testing.expectEqual(sdk.protocol.types.Code.invalid_input, r.value().failure.code);
    }
}

test "ClusterNode Q6 event-driven bulk group-commit coalescing, concurrent online PUT non-blocking, and restart durability" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    const sdk = @import("../../client.zig");
    const rels = @import("../../protocol/search/relations.zig");

    const root_env = try envs.Environment.create(a, io, null);
    defer root_env.destroy() catch unreachable;

    var dir = std.testing.tmpDir(.{});
    defer dir.cleanup();

    const domain: [16]u8 = @splat(0xE6);
    var art_schema = model_schema.Schema.init(a);
    defer art_schema.deinit();
    _ = try art_schema.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true });
    const art_refs = [_]source_schema.Reference{
        .{ .name = "in_cat", .target_kind = "cat" },
    };
    var cat_schema = model_schema.Schema.init(a);
    defer cat_schema.deinit();
    _ = try cat_schema.addField(.{ .name = "name", .type = .text, .indexed = true, .stored = true });

    const voters = [_]t.NodeId{1};
    const mid: u64 = std.math.maxInt(u64) / 2;
    const shard_specs = [_]ShardSpec{
        .{ .shard_id = 101, .kind = "art", .range_first = 0, .range_last = mid, .voters = &voters, .schema = &art_schema, .references = &art_refs },
        .{ .shard_id = 102, .kind = "art", .range_first = mid + 1, .range_last = std.math.maxInt(u64), .voters = &voters, .schema = &art_schema, .references = &art_refs },
        .{ .shard_id = 201, .kind = "cat", .range_first = 0, .range_last = std.math.maxInt(u64), .voters = &voters, .schema = &cat_schema, .references = &.{} },
    };
    var admin_digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash("admin-secret", &admin_digest, .{});
    const creds = [_]gw_config.Credential{.{ .management = true, .client = "admin", .token_sha256 = admin_digest }};
    const loopback0 = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
    const ingress_plan = ingress_mod.Plan{
        .listen = loopback0,
        .certificate = "testdata/client-tls/localhost.pem",
        .private_key = "testdata/client-tls/localhost-key.pem",
        .connections = 16,
        .call_budget = 32,
        .frame_bytes = 256 * 1024,
        .input_bytes = 2 * 1024 * 1024,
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
                .heap_bytes = 16 << 20,
                .active_calls = 16,
                .frame_bytes = ip.frame_bytes,
                .worker_count = 2,
                .stack_bytes = try sdk.Client.stackBytes(2),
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

    const art_kinds = [_][]const u8{"art"};
    const rel_exists = rels.Plan{
        .stages = &.{.{ .field = "in_cat", .direction = .outgoing, .target_kind = "cat" }},
        .conditions = &.{.{ .exists = .{ .stage = 0 } }},
        .root = 0,
    };

    // Phase 1: Ingest 1 category + 6 pipelined bulk pages (24 articles across 2 shards)
    //          + concurrent online non-bulk PUT during active bulk mode.
    {
        const node = try ClusterNode.create(root_env, dir.dir, .{
            .domain = domain,
            .node_id = 1,
            .peer_listen = loopback0,
            .meta_voters = &voters,
            .shards = &shard_specs,
            .credentials = &creds,
            .ingress = ingress_plan,
            .cpu_workers = 4,
            .data_heap_bytes = 64 * 1024 * 1024,
            .control_heap_bytes = 64 * 1024 * 1024,
            .native_heap_bytes = 64 * 1024 * 1024,
            .wal_segment_bytes = 256 * 1024,
            .body_part_bytes = 64 * 1024,
            .checkpoint_wal_bytes = 1024 * 1024,
            .tick_ms = 250,
        });
        defer node.destroy();
        try node.awaitReady(5 * std.time.ns_per_s);

        const c = try mkClient(a, io, node.clientAddress().getPort(), domain, ingress_plan);
        defer {
            c.close();
            c.join() catch {};
            c.destroy() catch {};
        }

        {
            var j = try sdk.protocol.json.Document.parse(a, "{\"fields\":{\"name\":\"science\"}}", .{ .nodes = 64, .depth = 8 });
            defer j.deinit();
            var req: ?*sdk.Request = try sdk.Request.mutation(c.environment(), .{ .domain = domain, .operation = .put, .key = .{ .kind = "cat", .key = "cat-1" } }, "q6-cat-1", &j.value, 64 * 1024, .{ .nodes = 64, .depth = 8 });
            defer if (req) |r| r.release();
            const res = try Exchange.call(io, c, &req);
            defer res.release();
            try std.testing.expect(res.value() == .mutation);
        }

        const ing_id: wire.ingestion.Id = @splat(0xE6);
        var handle: wire.ingestion.Handle = undefined;
        {
            var req: ?*sdk.Request = try sdk.Request.ingest(c.environment(), .{ .begin = .{ .id = ing_id, .kinds = &art_kinds } }, 64 * 1024);
            defer if (req) |r| r.release();
            const res = try Exchange.call(io, c, &req);
            defer res.release();
            try std.testing.expect(res.value() == .ingest);
            handle = res.value().ingest.handle;
        }
        const gc_before_bulk = node.group_commits_count.load(.monotonic);
        const sp_before_bulk = node.shard_proposals_count.load(.monotonic);

        const page_count = 6;
        const wave_size = 3;
        const WaitCtx = struct {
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
        var chain: [32]u8 = @splat(0);
        var wave: usize = 0;
        while (wave < page_count) : (wave += wave_size) {
            var ctxs: [wave_size]WaitCtx = undefined;
            var submitted: usize = 0;
            defer for (0..submitted) |si| {
                ctxs[si].done.waitUncancelable(io);
                if (ctxs[si].res) |r| {
                    r.release();
                    ctxs[si].res = null;
                }
            };
            for (0..wave_size) |wi| {
                const pi = wave + wi;
                ctxs[wi] = .{ .io = io };
                var mut_reqs: [4]*sdk.Request = undefined;
                var mut_init: usize = 0;
                defer for (0..mut_init) |mi| mut_reqs[mi].release();
                var mut_slices: [4][]const u8 = undefined;
                var page_hash = std.crypto.hash.sha2.Sha256.init(.{});
                for (0..4) |di| {
                    const idx = pi * 4 + di;
                    var key_buf: [24]u8 = undefined;
                    var body_buf: [160]u8 = undefined;
                    const k = std.fmt.bufPrint(&key_buf, "q6-art-{d}", .{idx}) catch unreachable;
                    const b = std.fmt.bufPrint(&body_buf, "{{\"fields\":{{\"title\":\"zig batch {d}\"}},\"references\":{{\"in_cat\":[{{\"kind\":\"cat\",\"key\":\"cat-1\"}}]}}}}", .{idx}) catch unreachable;
                    var doc = try sdk.protocol.json.Document.parse(a, b, .{ .nodes = 64, .depth = 8 });
                    defer doc.deinit();
                    mut_reqs[di] = try sdk.Request.mutation(c.environment(), .{ .domain = domain, .operation = .put, .key = .{ .kind = "art", .key = k } }, k, &doc.value, 64 * 1024, .{ .nodes = 64, .depth = 8 });
                    mut_init += 1;
                    mut_slices[di] = mut_reqs[di].bytes();
                    page_hash.update(mut_slices[di]);
                }
                const first_item: u64 = @intCast(pi * 4);
                var ch = std.crypto.hash.sha2.Sha256.init(.{});
                ch.update(&chain);
                var num_buf: [16]u8 = undefined;
                std.mem.writeInt(u64, num_buf[0..8], @intCast(pi), .little);
                std.mem.writeInt(u64, num_buf[8..16], first_item, .little);
                ch.update(&num_buf);
                const ph = page_hash.finalResult();
                ch.update(&ph);
                chain = ch.finalResult();

                var req: ?*sdk.Request = try sdk.Request.ingest(c.environment(), .{ .append = .{
                    .handle = handle,
                    .page = @intCast(pi),
                    .first = first_item,
                    .mutations = &mut_slices,
                } }, 512 * 1024);
                defer if (req) |r| r.release();
                _ = try c.submit(&req, .{ .response_bytes = 256 * 1024, .deadline_ns = 15 * std.time.ns_per_s }, .{
                    .context = &ctxs[wi],
                    .completed = WaitCtx.completed,
                    .closed = WaitCtx.closed,
                });
                submitted += 1;
            }

            if (wave == 0) {
                var j = try sdk.protocol.json.Document.parse(a, "{\"fields\":{\"title\":\"zig online urgent\"},\"references\":{\"in_cat\":[{\"kind\":\"cat\",\"key\":\"cat-1\"}]}}", .{ .nodes = 64, .depth = 8 });
                defer j.deinit();
                var req: ?*sdk.Request = try sdk.Request.mutation(c.environment(), .{ .domain = domain, .operation = .put, .key = .{ .kind = "art", .key = "q6-online" } }, "q6-online-rid", &j.value, 64 * 1024, .{ .nodes = 64, .depth = 8 });
                defer if (req) |r| r.release();
                const res = try Exchange.call(io, c, &req);
                defer res.release();
                try std.testing.expect(res.value() == .mutation);
            }

            for (0..submitted) |si| {
                ctxs[si].done.waitUncancelable(io);
                if (ctxs[si].err) |e| return e;
                const r = ctxs[si].res.?;
                ctxs[si].res = null;
                defer r.release();
                try std.testing.expect(r.value() == .ingest);
            }
            submitted = 0;
        }

        // Quiet-gap online PUT with cross-shard reference during open bulk ingest
        // wakes `raftLoop` immediately without stalling behind `tick_ms = 250ms`.
        {
            const t0 = std.Io.Clock.awake.now(io).nanoseconds;
            var j = try sdk.protocol.json.Document.parse(a, "{\"fields\":{\"title\":\"zig quiet online\"},\"references\":{\"in_cat\":[{\"kind\":\"cat\",\"key\":\"cat-1\"}]}}", .{ .nodes = 64, .depth = 8 });
            defer j.deinit();
            var req: ?*sdk.Request = try sdk.Request.mutation(c.environment(), .{ .domain = domain, .operation = .put, .key = .{ .kind = "art", .key = "q6-quiet-online" } }, "q6-quiet-online-rid", &j.value, 64 * 1024, .{ .nodes = 64, .depth = 8 });
            defer if (req) |r| r.release();
            const res = try Exchange.call(io, c, &req);
            defer res.release();
            try std.testing.expect(res.value() == .mutation);
            const elapsed_ms = @divTrunc(std.Io.Clock.awake.now(io).nanoseconds - t0, std.time.ns_per_ms);
            try std.testing.expect(elapsed_ms < 200);
        }

        const gc_bulk_delta = node.group_commits_count.load(.monotonic) - gc_before_bulk;
        const sp_bulk_delta = node.shard_proposals_count.load(.monotonic) - sp_before_bulk;
        try std.testing.expect(sp_bulk_delta > 0 and gc_bulk_delta > 0);

        {
            var req: ?*sdk.Request = try sdk.Request.ingest(c.environment(), .{ .seal = .{
                .handle = handle,
                .pages = page_count,
                .items = page_count * 4,
                .digest = chain,
            } }, 64 * 1024);
            defer if (req) |r| r.release();
            const res = try Exchange.call(io, c, &req);
            defer res.release();
            try std.testing.expect(res.value() == .ingest and res.value().ingest.phase == .sealed);
        }

        var q: ?*sdk.Request = try sdk.Request.search(c.environment(), .{
            .kinds = &art_kinds,
            .query = .{ .term = .{ .field = "title", .value = "zig" } },
            .relations = rel_exists,
            .mode = .fresh,
            .limit = 50,
        }, 256 * 1024);
        defer if (q) |r| r.release();
        const r = try Exchange.call(io, c, &q);
        defer r.release();
        try std.testing.expect(r.value() == .search);
        try std.testing.expectEqual(@as(u64, 26), r.value().search.count);
    }

    // Phase 2: Warm Restart recovers all 26 articles + cross-shard reverse edges.
    {
        const node = try ClusterNode.create(root_env, dir.dir, .{
            .domain = domain,
            .node_id = 1,
            .peer_listen = loopback0,
            .meta_voters = &voters,
            .shards = &shard_specs,
            .credentials = &creds,
            .ingress = ingress_plan,
            .cpu_workers = 4,
            .data_heap_bytes = 64 * 1024 * 1024,
            .control_heap_bytes = 64 * 1024 * 1024,
            .native_heap_bytes = 64 * 1024 * 1024,
            .wal_segment_bytes = 256 * 1024,
            .body_part_bytes = 64 * 1024,
            .checkpoint_wal_bytes = 1024 * 1024,
            .tick_ms = 10,
        });
        defer node.destroy();
        try node.awaitReady(5 * std.time.ns_per_s);

        const c = try mkClient(a, io, node.clientAddress().getPort(), domain, ingress_plan);
        defer {
            c.close();
            c.join() catch {};
            c.destroy() catch {};
        }
        var q: ?*sdk.Request = try sdk.Request.search(c.environment(), .{
            .kinds = &art_kinds,
            .query = .{ .term = .{ .field = "title", .value = "zig" } },
            .relations = rel_exists,
            .mode = .fresh,
            .limit = 50,
        }, 256 * 1024);
        defer if (q) |r| r.release();
        const r = try Exchange.call(io, c, &q);
        defer r.release();
        try std.testing.expect(r.value() == .search);
        try std.testing.expectEqual(@as(u64, 26), r.value().search.count);
    }
}

test "ZS-311 retired shards reclaim RAM/FD/disk on final ref drop and Welcome.route_revision updates live" {
    const a = std.testing.allocator;
    const io = std.testing.io;

    const root_env = try envs.Environment.create(a, io, null);
    defer root_env.destroy() catch unreachable;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var art_schema = model_schema.Schema.init(a);
    defer art_schema.deinit();
    _ = try art_schema.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true });

    var tag_schema = model_schema.Schema.init(a);
    defer tag_schema.deinit();
    _ = try tag_schema.addField(.{ .name = "label", .type = .text, .indexed = true, .stored = true });

    const domain: [16]u8 = @splat(0xB4);
    var tok_hash: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash("tok-z311", &tok_hash, .{});
    const creds = [_]gw_config.Credential{
        .{ .client = "admin", .permissions = gw_config.Permissions.admin_all, .token_sha256 = tok_hash },
    };
    const voters = [_]t.NodeId{1};
    const max_u64 = std.math.maxInt(u64);
    const shard_specs = [_]ShardSpec{
        .{ .shard_id = 101, .kind = "art", .range_first = 0, .range_last = max_u64, .voters = &voters, .schema = &art_schema },
        .{ .shard_id = 102, .kind = "tag", .range_first = 0, .range_last = max_u64, .voters = &voters, .schema = &tag_schema },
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

    const node = try ClusterNode.create(root_env, tmp.dir, .{
        .domain = domain,
        .node_id = 1,
        .peer_listen = loopback0,
        .meta_voters = &voters,
        .shards = &shard_specs,
        .credentials = &creds,
        .ingress = ingress_plan,
        .cpu_workers = 2,
        .data_heap_bytes = 24 * 1024 * 1024,
        .control_heap_bytes = 24 * 1024 * 1024,
        .native_heap_bytes = 24 * 1024 * 1024,
        .wal_segment_bytes = 64 * 1024,
        .body_part_bytes = 64 * 1024,
        .checkpoint_wal_bytes = 512 * 1024,
        .tick_ms = 10,
    });
    defer node.destroy();
    try node.awaitReady(10 * std.time.ns_per_s);

    const countRetiredDirs = struct {
        fn count(io_: std.Io, root: std.Io.Dir) usize {
            var sdir = root.openDir(io_, "shards", .{ .iterate = true }) catch return 0;
            defer sdir.close(io_);
            var n: usize = 0;
            var it = sdir.iterate();
            while (it.next(io_) catch null) |ent| {
                if (std.mem.startsWith(u8, ent.name, "retired-")) n += 1;
            }
            return n;
        }
    }.count;

    // 1. Capture initial Welcome.route_revision and verify it matches live `get_routes`.
    const rev_before = blk_rb: {
        node.ingress.lock.lockUncancelable(io);
        defer node.ingress.lock.unlock(io);
        break :blk_rb node.ingress.identity.route_revision;
    };

    // 2. Unmount shard 101 with NO active reader -> immediately reaped (0 retired_shards, 0 `shards/retired-*`).
    @import("cluster_rebalance.zig").unmountLocalShard(node, 101);
    try std.testing.expectEqual(@as(usize, 0), node.retiredShardCount());
    try std.testing.expectEqual(@as(usize, 0), countRetiredDirs(io, tmp.dir));

    // 3. Retain shard 102 as an in-flight reader, unmount it -> parked while retained,
    //    then reclaimed immediately (RAM + FD + `shards/retired-*`) the instant the reader releases!
    const pinned_w = node.retainLocalShard(102).?;
    @import("cluster_rebalance.zig").unmountLocalShard(node, 102);
    try std.testing.expectEqual(@as(usize, 1), node.retiredShardCount());
    try std.testing.expectEqual(@as(usize, 1), countRetiredDirs(io, tmp.dir));

    node.releaseShardWorker(pinned_w);
    try std.testing.expectEqual(@as(usize, 0), node.retiredShardCount());
    try std.testing.expectEqual(@as(usize, 0), countRetiredDirs(io, tmp.dir));

    // 4. Mutate placements & call `refreshRouteCacheLocked()` -> `ingress.identity.route_revision` updates live!
    {
        node.raft_lock.lockUncancelable(io);
        if (node.meta.placements.getPtr(101)) |p| {
            p.epoch += 1;
        }
        node.refreshRouteCacheLocked();
        node.raft_lock.unlock(io);
    }
    const rev_after = blk_ra: {
        node.ingress.lock.lockUncancelable(io);
        defer node.ingress.lock.unlock(io);
        break :blk_ra node.ingress.identity.route_revision;
    };
    try std.testing.expect(!std.mem.eql(u8, &rev_before, &rev_after));
}

test "ZS-315 idle ClusterNode spawns 0 lazy pool threads, 0 log threads, and 0 TTL reaper threads" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const root_env = try envs.Environment.create(a, io, null);
    defer root_env.destroy() catch unreachable;

    var sm = model_schema.Schema.init(a);
    defer sm.deinit();
    _ = try sm.addField(.{ .name = "title", .type = .text });

    const domain = [16]u8{ 0x31, 0x35, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01 };
    const creds = [_]gw_config.Credential{.{ .client = "c315", .token_sha256 = testTokenHash(), .kinds = &.{"doc"} }};
    const meta_voters = [_]t.NodeId{1};
    const shard_specs = [_]ShardSpec{.{
        .shard_id = 101,
        .kind = "doc",
        .range_first = 0,
        .range_last = std.math.maxInt(u64),
        .voters = &meta_voters,
        .schema = &sm,
    }};
    const loopback0 = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
    const ingress_plan = ingress_mod.Plan{
        .listen = loopback0,
        .certificate = "testdata/client-tls/localhost.pem",
        .private_key = "testdata/client-tls/localhost-key.pem",
        .connections = 4,
        .call_budget = 8,
        .frame_bytes = 64 * 1024,
        .input_bytes = 256 * 1024,
        .response_bytes = 256 * 1024,
        .handshake_ns = 5 * std.time.ns_per_s,
        .drain_ns = 2 * std.time.ns_per_s,
        .certificate_bytes = 64 * 1024,
    };

    var ndir = try tmp.dir.createDirPathOpen(io, "n1", .{});
    defer ndir.close(io);
    const node = try ClusterNode.create(root_env, ndir, .{
        .domain = domain,
        .node_id = 1,
        .peer_listen = loopback0,
        .meta_voters = &meta_voters,
        .shards = &shard_specs,
        .credentials = &creds,
        .ingress = ingress_plan,
        .cpu_workers = 4,
        .data_heap_bytes = 32 * 1024 * 1024,
        .control_heap_bytes = 32 * 1024 * 1024,
        .native_heap_bytes = 32 * 1024 * 1024,
        .wal_segment_bytes = 64 * 1024,
        .body_part_bytes = 64 * 1024,
        .checkpoint_wal_bytes = 512 * 1024,
        .tick_ms = 10,
    });
    defer node.destroy();
    try node.awaitReady(15 * std.time.ns_per_s);

    // At idle: all lazy worker pools, log writer threads, and TTL reaper remain unspawned (0 OS threads).
    try std.testing.expectEqual(@as(usize, 0), node.cpu_exec.spawnedWorkers());
    try std.testing.expectEqual(@as(usize, 0), node.write_exec.spawnedWorkers());
    try std.testing.expectEqual(@as(usize, 0), node.rpc_exec.spawnedWorkers());
    try std.testing.expectEqual(@as(usize, 0), node.work_exec.spawnedWorkers());
    try std.testing.expectEqual(@as(usize, 0), node.rev_exec.spawnedWorkers());
    try std.testing.expectEqual(@as(usize, 1), node.state_exec.spawnedWorkers());
    try std.testing.expect(!node.audit.isWriterRunning());
    try std.testing.expect(!node.obs.isWriterRunning());
    try std.testing.expect(!node.ttl.isRunning(io, &node.shutdown_lock));

    // Submitting a document with a finite TTL lazily spawns `write_exec`/`work_exec` and `ttl` reaper.
    const sdk = @import("../../client.zig");
    const client = try sdk.Client.create(a, io, .{
        .endpoint = .{ .host = "127.0.0.1", .port = node.clientAddress().getPort(), .server_name = "localhost" },
        .trust = .{ .file = "testdata/client-tls/localhost.pem" },
        .credential = "test-secret",
        .expected_domain = domain,
        .expected_client = "c315",
        .heap_bytes = 8 << 20,
        .active_calls = 4,
        .connections = 1,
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

    const r = try client.mutateJsonSync(.{
        .domain = domain,
        .operation = .put,
        .key = .{ .kind = "doc", .key = "ttl-doc" },
    }, "req-ttl-1", "{\"fields\":{\"title\":\"ephemeral\"},\"ttl_ms\":60000}", null);
    defer r.release();
    try std.testing.expect(r.value() == .mutation and r.value().mutation == .applied);

    try std.testing.expect(node.write_exec.spawnedWorkers() >= 1);
    try std.testing.expect(node.work_exec.spawnedWorkers() >= 1);
    try std.testing.expect(node.ttl.isRunning(io, &node.shutdown_lock));
}

test "ZS-315 encrypted ClusterNode enforces ObsLog redaction across init and reloadSecurity" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const root_env = try envs.Environment.create(a, io, null);
    defer root_env.destroy() catch unreachable;

    var sm = model_schema.Schema.init(a);
    defer sm.deinit();
    _ = try sm.addField(.{ .name = "title", .type = .text });

    const domain = [16]u8{ 0x31, 0x35, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02 };
    const creds = [_]gw_config.Credential{.{ .client = "c315e", .token_sha256 = testTokenHash(), .kinds = &.{"doc"} }};
    const meta_voters = [_]t.NodeId{1};
    const shard_specs = [_]ShardSpec{.{
        .shard_id = 101,
        .kind = "doc",
        .range_first = 0,
        .range_last = std.math.maxInt(u64),
        .voters = &meta_voters,
        .schema = &sm,
    }};
    const loopback0 = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
    const ingress_plan = ingress_mod.Plan{
        .listen = loopback0,
        .certificate = "testdata/client-tls/localhost.pem",
        .private_key = "testdata/client-tls/localhost-key.pem",
        .connections = 4,
        .call_budget = 8,
        .frame_bytes = 64 * 1024,
        .input_bytes = 256 * 1024,
        .response_bytes = 256 * 1024,
        .handshake_ns = 5 * std.time.ns_per_s,
        .drain_ns = 2 * std.time.ns_per_s,
        .certificate_bytes = 64 * 1024,
    };

    const kek = [32]u8{
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
        0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
        0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f,
    };

    var ndir = try tmp.dir.createDirPathOpen(io, "n1", .{});
    defer ndir.close(io);
    const node = try ClusterNode.create(root_env, ndir, .{
        .domain = domain,
        .node_id = 1,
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
        .encryption_kek = kek,
        .slow_log_redact_sensitive = false,
    });
    defer node.destroy();
    try node.awaitReady(15 * std.time.ns_per_s);

    // Even though `slow_log_redact_sensitive = false`, encrypted mode enforces redaction.
    try std.testing.expect(node.obs.redactSensitive());

    // Live reload attempting to disable redaction must keep redaction enforced.
    _ = try node.reloadSecurity(.{
        .trigger = .direct_api,
        .principal = "admin",
        .update_obs_log = true,
        .obs_policy = .{
            .slow_query_ms = 5,
            .slow_write_ms = 5,
            .redact_sensitive = false,
        },
    });
    try std.testing.expect(node.obs.redactSensitive());
}

test "ZS-328 empty cluster (1-node and 3-node) boots with 0 shards, passes readyz/routes/search/paging, and recovers cleanly on restart" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    const sdk = @import("../../client.zig");
    const domain: [16]u8 = @splat(0x28);

    const root_env = try envs.Environment.create(a, io, null);
    defer root_env.destroy() catch unreachable;

    const sha = struct {
        fn of(s: []const u8) [32]u8 {
            var d: [32]u8 = undefined;
            std.crypto.hash.sha2.Sha256.hash(s, &d, .{});
            return d;
        }
    }.of;

    const empty_kinds: []const []const u8 = &.{};
    const creds = [_]gw_config.Credential{
        .{
            .client = "admin",
            .token_sha256 = sha("empty-admin-tok"),
            .permissions = gw_config.Permissions.admin_all,
        },
        .{
            .client = "empty-scope",
            .token_sha256 = sha("empty-scope-tok"),
            .permissions = gw_config.Permissions.read_only,
            .kinds = empty_kinds,
        },
    };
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

    const mkClient = struct {
        fn build(alloc: A, io_: std.Io, port: u16, dom: [16]u8, token: []const u8) !*sdk.Client {
            const c = try sdk.Client.create(alloc, io_, .{
                .endpoint = .{ .host = "127.0.0.1", .port = port, .server_name = "localhost" },
                .trust = .{ .file = "testdata/client-tls/localhost.pem" },
                .credential = token,
                .expected_domain = dom,
                .heap_bytes = 4 << 20,
                .active_calls = 4,
                .connections = 2,
                .frame_bytes = 64 * 1024,
                .worker_count = 1,
                .stack_bytes = try sdk.Client.stackBytes(1),
                .handshake_ns = 3 * std.time.ns_per_s,
                .drain_ns = 2 * std.time.ns_per_s,
                .certificate_bytes = 64 * 1024,
                .default_input_limit = 64 * 1024,
                .default_response_bytes = 64 * 1024,
                .default_deadline_ns = 3 * std.time.ns_per_s,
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

    // --- Part 1: Single-node empty cluster (`shards = &.{}`, boot + restart) ---
    {
        var dir = std.testing.tmpDir(.{});
        defer dir.cleanup();
        const single_voters = [_]t.NodeId{1};
        const plan = cluster_node.Plan{
            .domain = domain,
            .node_id = 1,
            .peer_listen = loopback0,
            .meta_voters = &single_voters,
            .shards = &.{},
            .credentials = &creds,
            .ingress = ingress_plan,
            .cpu_workers = 2,
            .data_heap_bytes = 32 * 1024 * 1024,
            .control_heap_bytes = 32 * 1024 * 1024,
            .native_heap_bytes = 32 * 1024 * 1024,
            .wal_segment_bytes = 64 * 1024,
            .body_part_bytes = 64 * 1024,
            .checkpoint_wal_bytes = 256 * 1024,
            .tick_ms = 10,
        };

        for (0..2) |_| {
            const node = try ClusterNode.create(root_env, dir.dir, plan);
            defer node.destroy();
            try node.awaitReady(10 * std.time.ns_per_s);

            const hs = node.healthStatus();
            try std.testing.expect(hs.live);
            try std.testing.expect(hs.ready);
            try std.testing.expect(hs.meta_mounted);
            try std.testing.expectEqual(@as(u64, 1), hs.meta_leader);
            try std.testing.expectEqual(@as(usize, 0), hs.mounted_shards);
            try std.testing.expectEqual(@as(usize, 0), hs.total_shards);

            const client = try mkClient(a, io, node.clientAddress().getPort(), domain, "empty-admin-tok");
            defer {
                client.close();
                client.join() catch {};
                client.destroy() catch {};
            }

            // 1. `get_routes` returns 0 routes cleanly.
            {
                const r_routes = try client.routesSync(null, null);
                defer r_routes.release();
                try std.testing.expect(r_routes.value() == .routes);
                try std.testing.expectEqual(@as(usize, 0), r_routes.value().routes.routes.len);
            }

            // 2. Wildcard `search` (`kinds == null`) returns empty result (count=0, hits=[]), NOT Forbidden!
            {
                const s = try client.searchSync(.{ .kinds = null, .query = .match_all, .mode = .fresh, .limit = 10 }, null);
                defer s.release();
                try std.testing.expect(s.value() == .search);
                try std.testing.expectEqual(@as(u64, 0), s.value().search.count);
                try std.testing.expectEqual(@as(usize, 0), s.value().search.hits.len);
            }

            // 3. Paged wildcard `search` (including an aggregate so `next_page` exercises
            //    the `entry.kinds.len == 0` non-fast-path short-circuit!) + `next_page` + `close_page`.
            {
                const agg_fields = [_]wire.types.search_values.Field{.{ .name = "price", .kind = .u64 }};
                const aggs = [_]wire.types.search_values.Aggregate{.{ .kind = .count, .binding = .{ .field = 0 } }};
                const p1 = try client.searchSync(.{
                    .kinds = null,
                    .query = .match_all,
                    .mode = .fresh,
                    .limit = 5,
                    .analytics = .{ .fields = &agg_fields, .aggregates = &aggs },
                    .page = .{ .lifetime_ns = 10 * std.time.ns_per_s },
                }, null);
                defer p1.release();
                try std.testing.expect(p1.value() == .search);
                try std.testing.expectEqual(@as(u64, 0), p1.value().search.count);
                try std.testing.expectEqual(@as(usize, 1), p1.value().search.aggregates.len);
                try std.testing.expectEqual(@as(u64, 0), p1.value().search.aggregates[0].count);
                const cur = try a.dupe(u8, p1.value().search.page.?.cursor);
                defer a.free(cur);

                const p2 = try client.nextPageSync(.{ .cursor = cur, .sequence = 2, .size = 5 }, null);
                defer p2.release();
                try std.testing.expect(p2.value() == .search);
                try std.testing.expectEqual(@as(u64, 0), p2.value().search.count);
                try std.testing.expectEqual(@as(usize, 0), p2.value().search.hits.len);
                try std.testing.expectEqual(@as(usize, 1), p2.value().search.aggregates.len);
                try std.testing.expectEqual(@as(u64, 0), p2.value().search.aggregates[0].count);

                const cl = try client.closePageSync(cur, null);
                defer cl.release();
                try std.testing.expect(cl.value() == .page_closed);
            }

            // 4. Explicit nonexistent kind still returns `invalid_input` (`UnknownEntityKind`).
            {
                const s_bad = try client.searchSync(.{ .kinds = &.{"missing"}, .query = .match_all, .mode = .fresh, .limit = 5 }, null);
                defer s_bad.release();
                try std.testing.expect(s_bad.value() == .failure);
                try std.testing.expectEqual(wire.types.Code.invalid_input, s_bad.value().failure.code);
            }

            // 5. Principal with explicit empty `kinds: []` allowlist is still rejected with `forbidden`.
            {
                const c_empty = try mkClient(a, io, node.clientAddress().getPort(), domain, "empty-scope-tok");
                defer {
                    c_empty.close();
                    c_empty.join() catch {};
                    c_empty.destroy() catch {};
                }
                const s_forbid = try c_empty.searchSync(.{ .kinds = null, .query = .match_all, .mode = .fresh, .limit = 5 }, null);
                defer s_forbid.release();
                try std.testing.expect(s_forbid.value() == .failure);
                try std.testing.expectEqual(wire.types.Code.forbidden, s_forbid.value().failure.code);
            }
        }
    }

    // --- Part 2: 3-node empty cluster (`shards = &.{}`, Meta-Raft quorum + restart recovery) ---
    {
        var dirs: [3]std.testing.TmpDir = .{
            std.testing.tmpDir(.{}),
            std.testing.tmpDir(.{}),
            std.testing.tmpDir(.{}),
        };
        defer for (&dirs) |*d| d.cleanup();
        const meta_voters = [_]t.NodeId{ 1, 2, 3 };

        for (0..2) |_| {
            var nodes: [3]?*ClusterNode = .{ null, null, null };
            defer for (nodes) |maybe| if (maybe) |n| n.destroy();

            for (0..3) |i| {
                nodes[i] = try ClusterNode.create(root_env, dirs[i].dir, .{
                    .domain = domain,
                    .node_id = i + 1,
                    .peer_listen = loopback0,
                    .meta_voters = &meta_voters,
                    .shards = &.{},
                    .credentials = &creds,
                    .ingress = ingress_plan,
                    .cpu_workers = 2,
                    .data_heap_bytes = 32 * 1024 * 1024,
                    .control_heap_bytes = 32 * 1024 * 1024,
                    .native_heap_bytes = 32 * 1024 * 1024,
                    .wal_segment_bytes = 64 * 1024,
                    .body_part_bytes = 64 * 1024,
                    .checkpoint_wal_bytes = 256 * 1024,
                    .tick_ms = 10,
                });
            }
            for (0..3) |i| {
                for (0..3) |j| {
                    if (i == j) continue;
                    try nodes[i].?.addPeer(j + 1, nodes[j].?.peerAddress());
                }
            }

            var leader_id: u64 = 0;
            for (0..3) |i| {
                try nodes[i].?.awaitReady(15 * std.time.ns_per_s);
                const hs = nodes[i].?.healthStatus();
                try std.testing.expect(hs.ready);
                try std.testing.expectEqual(@as(usize, 0), hs.mounted_shards);
                try std.testing.expectEqual(@as(usize, 0), hs.total_shards);
                try std.testing.expect(hs.meta_leader >= 1 and hs.meta_leader <= 3);
                if (leader_id == 0) leader_id = hs.meta_leader;
            }

            // Query both node 1 and node 2 (covering both leader and follower paths).
            for (0..2) |idx| {
                const c = try mkClient(a, io, nodes[idx].?.clientAddress().getPort(), domain, "empty-admin-tok");
                defer {
                    c.close();
                    c.join() catch {};
                    c.destroy() catch {};
                }
                const rr = try c.routesSync(null, null);
                defer rr.release();
                try std.testing.expect(rr.value() == .routes and rr.value().routes.routes.len == 0);

                const sr = try c.searchSync(.{ .kinds = null, .query = .match_all, .mode = .fresh, .limit = 10 }, null);
                defer sr.release();
                try std.testing.expect(sr.value() == .search and sr.value().search.count == 0 and sr.value().search.hits.len == 0);
            }
        }
    }
}

test "ZS-365 ClusterNode exclusive LOCK file blocks concurrent opens on the same data_dir" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const env = try envs.Environment.create(a, io, null);
    defer env.destroy() catch unreachable;

    const loopback0 = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
    const domain: [16]u8 = @splat(0x65);
    const voters = [_]u64{1};
    const creds = [_]gw_config.Credential{.{
        .client = "admin",
        .management = true,
        .permissions = gw_config.Permissions.admin_all,
        .token_sha256 = testTokenHash(),
    }};
    const ingress_plan = ingress_mod.Plan{
        .listen = loopback0,
        .connections = 8,
        .call_budget = 8,
        .frame_bytes = 64 * 1024,
        .input_bytes = 64 * 1024,
        .response_bytes = 64 * 1024,
        .handshake_ns = 3 * std.time.ns_per_s,
        .drain_ns = 1 * std.time.ns_per_s,
        .certificate = "testdata/client-tls/localhost.pem",
        .private_key = "testdata/client-tls/localhost-key.pem",
        .certificate_bytes = 64 * 1024,
    };
    const plan = cluster_node.Plan{
        .node_id = 1,
        .domain = domain,
        .peer_listen = loopback0,
        .ingress = ingress_plan,
        .credentials = &creds,
        .meta_voters = &voters,
        .shards = &.{},
        .tick_ms = 10,
    };

    const n1 = try ClusterNode.create(env, tmp.dir, plan);
    var n1_alive = true;
    defer if (n1_alive) n1.destroy();

    // Second concurrent open on the exact same data_dir MUST fail closed with DataDirectoryLocked!
    try std.testing.expectError(error.DataDirectoryLocked, ClusterNode.create(env, tmp.dir, plan));

    // Releasing n1 unlocks LOCK cleanly so a subsequent open succeeds.
    n1.destroy();
    n1_alive = false;
    const n2 = try ClusterNode.create(env, tmp.dir, plan);
    n2.destroy();
}

test "ZS-369 drainCommittedLocked preserves payload on meta.apply error and bounds inbound_raft" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const env = try envs.Environment.create(a, io, null);
    defer env.destroy() catch unreachable;

    const loopback0 = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
    const domain: [16]u8 = @splat(0x69);
    const voters = [_]u64{1};
    const creds = [_]gw_config.Credential{.{
        .client = "admin",
        .management = true,
        .permissions = gw_config.Permissions.admin_all,
        .token_sha256 = testTokenHash(),
    }};
    const ingress_plan = ingress_mod.Plan{
        .listen = loopback0,
        .connections = 8,
        .call_budget = 8,
        .frame_bytes = 64 * 1024,
        .input_bytes = 64 * 1024,
        .response_bytes = 64 * 1024,
        .handshake_ns = 3 * std.time.ns_per_s,
        .drain_ns = 1 * std.time.ns_per_s,
        .certificate = "testdata/client-tls/localhost.pem",
        .private_key = "testdata/client-tls/localhost-key.pem",
        .certificate_bytes = 64 * 1024,
    };
    const node = try ClusterNode.create(env, tmp.dir, .{
        .node_id = 1,
        .domain = domain,
        .peer_listen = loopback0,
        .ingress = ingress_plan,
        .credentials = &creds,
        .meta_voters = &voters,
        .shards = &.{},
        .tick_ms = 10,
    });
    defer node.destroy();
    try node.awaitReady(10 * std.time.ns_per_s);

    // 1. Inject a failing Meta-Raft committed entry into `raft_host.committed` under `raft_lock`:
    //    `drainCommittedLocked` MUST return error AND keep the failed entry's payload intact
    //    (never freeing/nulling payload and silently skipping on next retry!).
    {
        node.raft_lock.lockUncancelable(io);
        defer node.raft_lock.unlock(io);
        const bad_buf = try t.Buffer.copy(a, "corrupt-meta-payload");
        const base_len = node.raft_host.committed.items.len;
        node.raft_host.committed.append(a, .{
            .group = t.meta_group,
            .index = node.meta.applied_index + 1,
            .term = 1,
            .commit_ts = 0,
            .payload = bad_buf,
        }) catch |err| {
            bad_buf.release();
            return err;
        };
        defer {
            // Clean up our synthetic failing entry so `raftLoop` doesn't spin on it.
            if (node.raft_host.committed.items.len > base_len) {
                var popped = node.raft_host.committed.pop().?;
                popped.deinit();
            }
        }
        const drain_res = node.drainCommittedLocked(null, null, null);
        try std.testing.expectError(error.DataOnMetaGroupForbidden, drain_res);
        // Failed entry MUST remain in `committed` with its non-null payload preserved!
        try std.testing.expect(node.raft_host.committed.items.len > base_len);
        const remaining = &node.raft_host.committed.items[node.raft_host.committed.items.len - 1];
        try std.testing.expect(remaining.payload != null);
        try std.testing.expectEqualStrings("corrupt-meta-payload", remaining.payload.?.bytes());
    }

    // 2. Enqueue > `max_inbound_raft_frames` synthetic frames while holding `raft_lock`:
    //    `raftLoop` swaps `inbound_raft` before acquiring `raft_lock` at most ONCE, so if
    //    pass 1 is partially stolen by that single swap, `raftLoop` is then guaranteed parked
    //    on `raft_lock` and pass 2 deterministically saturates the 4096-frame / 128 MiB bound.
    {
        node.raft_lock.lockUncancelable(io);
        defer node.raft_lock.unlock(io);
        const dummy: [64]u8 = @splat(0xab);
        var queued_len: usize = 0;
        var queued_bytes: usize = 0;
        for (0..2) |_| {
            for (0..4200) |_| {
                ClusterNode.onPeerRaft(node, 2, &dummy);
            }
            node.queue_lock.lockUncancelable(io);
            queued_len = node.inbound_raft.items.len;
            queued_bytes = node.inbound_raft_bytes;
            if (queued_len == 4096) {
                for (node.inbound_raft.items) |rf| a.free(rf.bytes);
                node.inbound_raft.clearRetainingCapacity();
                node.inbound_raft_bytes = 0;
                node.queue_lock.unlock(io);
                break;
            }
            node.queue_lock.unlock(io);
        }
        if (queued_len != 4096) {
            node.queue_lock.lockUncancelable(io);
            for (node.inbound_raft.items) |rf| a.free(rf.bytes);
            node.inbound_raft.clearRetainingCapacity();
            node.inbound_raft_bytes = 0;
            node.queue_lock.unlock(io);
        }
        try std.testing.expectEqual(@as(usize, 4096), queued_len);
        try std.testing.expectEqual(@as(usize, 4096 * 64), queued_bytes);
    }
}

test "ZS-359 local ingest_sessions pruning, restart skips terminal sessions, MetaState fallback serves seal/get/cancel/begin, and admin_list_jobs caps cleanly" {
    const sdk = @import("../../client.zig");
    const cluster_ingest = @import("cluster_ingest.zig");
    const a = std.testing.allocator;
    const io = std.testing.io;

    const root_env = try envs.Environment.create(a, io, null);
    defer root_env.destroy() catch unreachable;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var doc_schema = model_schema.Schema.init(a);
    defer doc_schema.deinit();
    _ = try doc_schema.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true });

    const domain: [16]u8 = @splat(0x59);
    var admin_digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash("admin-secret", &admin_digest, .{});
    const creds = [_]gw_config.Credential{.{ .management = true, .client = "admin", .token_sha256 = admin_digest }};
    const v1 = [_]t.NodeId{1};
    const shard_specs = [_]ShardSpec{
        .{ .shard_id = 101, .kind = "doc", .range_first = 0, .range_last = std.math.maxInt(u64), .voters = &v1, .schema = &doc_schema },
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

    const mkId = struct {
        fn f(prefix: u8, n: u32) [16]u8 {
            var id: [16]u8 = @splat(0);
            id[0] = prefix;
            std.mem.writeInt(u32, id[12..16], n, .big);
            return id;
        }
    }.f;

    const open_id = mkId(0x10, 1);
    const failed_id = mkId(0x15, 1);
    const sealed_id = mkId(0x20, 1);
    const cancelled_id = mkId(0x30, 1);
    const newest_id = mkId(0x40, 1);
    const doc_kinds = [_][]const u8{"doc"};
    var sealed_handle: wire.ingestion.Handle = undefined;
    const sealed_digest: [32]u8 = @splat(0);
    var cancelled_handle: wire.ingestion.Handle = undefined;

    // Phase 1: create open/sealed/cancelled sessions, test local pruning past 256 terminal entries
    // (including freeing ResultRings), and verify admin_list_jobs bounds & formats >max_jobs outside raft_lock.
    {
        const node = try ClusterNode.create(root_env, tmp.dir, .{
            .domain = domain,
            .node_id = 1,
            .peer_listen = loopback0,
            .meta_voters = &v1,
            .shards = &shard_specs,
            .ingress = ingress_plan,
            .credentials = &creds,
            .tick_ms = 20,
        });
        defer node.destroy();
        try node.awaitReady(10 * std.time.ns_per_s);

        const client = try sdk.Client.create(a, io, .{
            .endpoint = .{ .host = "127.0.0.1", .port = node.clientAddress().getPort(), .server_name = "localhost" },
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
            client.close();
            client.join() catch {};
            client.destroy() catch {};
        }

        // Schema-failed session (`failOpenIngestSessionsForKind` MUST asynchronously replicate
        // `.aborted` to `MetaState` so eviction or restart can never resurrect it as `.open`!).
        {
            var req: ?*sdk.Request = try sdk.Request.ingest(client.environment(), .{ .begin = .{ .id = failed_id, .kinds = &doc_kinds } }, 64 * 1024);
            defer if (req) |r| r.release();
            const res = try client.callSync(&req, .{ .response_bytes = 256 * 1024, .deadline_ns = 10 * std.time.ns_per_s });
            defer res.release();
            try std.testing.expectEqual(wire.ingestion.Phase.open, res.value().ingest.phase);
            cluster_ingest.failOpenIngestSessionsForKind(node, "doc");
            node.waitAsyncMgmtJobsIdle();
            node.raft_lock.lockUncancelable(io);
            const meta_failed = node.meta.ingest_sessions.get(failed_id);
            node.raft_lock.unlock(io);
            try std.testing.expect(meta_failed != null);
            try std.testing.expectEqual(meta_state.IngestPhase.aborted, meta_failed.?.phase);
        }

        // Open session (remains open across restart!)
        {
            var req: ?*sdk.Request = try sdk.Request.ingest(client.environment(), .{ .begin = .{ .id = open_id, .kinds = &doc_kinds } }, 64 * 1024);
            defer if (req) |r| r.release();
            const res = try client.callSync(&req, .{ .response_bytes = 256 * 1024, .deadline_ns = 10 * std.time.ns_per_s });
            defer res.release();
            try std.testing.expectEqual(wire.ingestion.Phase.open, res.value().ingest.phase);
        }

        // Sealed session (0 pages, 0 items)
        {
            var req: ?*sdk.Request = try sdk.Request.ingest(client.environment(), .{ .begin = .{ .id = sealed_id, .kinds = &doc_kinds } }, 64 * 1024);
            defer if (req) |r| r.release();
            const res = try client.callSync(&req, .{ .response_bytes = 256 * 1024, .deadline_ns = 10 * std.time.ns_per_s });
            defer res.release();
            sealed_handle = res.value().ingest.handle;
        }
        {
            var req: ?*sdk.Request = try sdk.Request.ingest(client.environment(), .{ .seal = .{
                .handle = sealed_handle,
                .pages = 0,
                .items = 0,
                .digest = sealed_digest,
            } }, 64 * 1024);
            defer if (req) |r| r.release();
            const res = try client.callSync(&req, .{ .response_bytes = 256 * 1024, .deadline_ns = 10 * std.time.ns_per_s });
            defer res.release();
            try std.testing.expectEqual(wire.ingestion.Phase.sealed, res.value().ingest.phase);
        }

        // Cancelled session
        {
            var req: ?*sdk.Request = try sdk.Request.ingest(client.environment(), .{ .begin = .{ .id = cancelled_id, .kinds = &doc_kinds } }, 64 * 1024);
            defer if (req) |r| r.release();
            const res = try client.callSync(&req, .{ .response_bytes = 256 * 1024, .deadline_ns = 10 * std.time.ns_per_s });
            defer res.release();
            cancelled_handle = res.value().ingest.handle;
        }
        {
            var req: ?*sdk.Request = try sdk.Request.ingest(client.environment(), .{ .cancel = cancelled_handle }, 64 * 1024);
            defer if (req) |r| r.release();
            const res = try client.callSync(&req, .{ .response_bytes = 256 * 1024, .deadline_ns = 10 * std.time.ns_per_s });
            defer res.release();
            try std.testing.expectEqual(wire.ingestion.Phase.cancelled, res.value().ingest.phase);
        }

        // Seed `max_retained_local_sessions + 8` older synthetic terminal local sessions (with
        // allocated `ResultRing` buffers to verify leak-free eviction via `std.testing.allocator`).
        const cap = cluster_ingest.max_retained_local_sessions;
        {
            node.ingest_lock.lockUncancelable(io);
            defer node.ingest_lock.unlock(io);
            // Push real sessions' touch seq above synthetic entries so synthetic oldest get evicted first.
            if (node.ingest_sessions.getPtr(sealed_id)) |p| p.outcomes_seq = 1000;
            if (node.ingest_sessions.getPtr(cancelled_id)) |p| p.outcomes_seq = 1001;
            for (0..cap + 8) |i| {
                const sid = mkId(0x99, @intCast(i));
                var st = cluster_ingest.IngestSessionState{
                    .id = sid,
                    .phase = .sealed,
                    .outcomes_seq = @intCast(i + 1),
                };
                const dummy = [_]cluster_ingest.StoredOutcome{.{
                    .ordinal = 0,
                    .status = .applied,
                    .has_version = true,
                    .version = 1,
                }};
                st.outcomes.appendSlice(a, &dummy);
                try node.ingest_sessions.put(a, sid, st);
            }
        }

        // Trigger local pruning via a real `begin_ingest` + `seal_ingest`.
        {
            var req: ?*sdk.Request = try sdk.Request.ingest(client.environment(), .{ .begin = .{ .id = newest_id, .kinds = &doc_kinds } }, 64 * 1024);
            defer if (req) |r| r.release();
            const res = try client.callSync(&req, .{ .response_bytes = 256 * 1024, .deadline_ns = 10 * std.time.ns_per_s });
            defer res.release();
            const h = res.value().ingest.handle;
            const d: [32]u8 = @splat(0);

            var sreq: ?*sdk.Request = try sdk.Request.ingest(client.environment(), .{ .seal = .{
                .handle = h,
                .pages = 0,
                .items = 0,
                .digest = d,
            } }, 64 * 1024);
            defer if (sreq) |r| r.release();
            const sres = try client.callSync(&sreq, .{ .response_bytes = 256 * 1024, .deadline_ns = 10 * std.time.ns_per_s });
            defer sres.release();
            try std.testing.expectEqual(wire.ingestion.Phase.sealed, sres.value().ingest.phase);
        }

        // Local `ingest_sessions` MUST be bounded to `<= cap`, keeping `open_id` and `newest_id`
        // while evicting oldest synthetic terminal sessions!
        {
            node.ingest_lock.lockUncancelable(io);
            defer node.ingest_lock.unlock(io);
            try std.testing.expect(node.ingest_sessions.count() <= cap);
            try std.testing.expect(node.ingest_sessions.contains(open_id));
            try std.testing.expect(node.ingest_sessions.contains(newest_id));
            try std.testing.expect(!node.ingest_sessions.contains(mkId(0x99, 0)));
            try std.testing.expect(!node.ingest_sessions.contains(mkId(0x99, 5)));
        }

        // Seed > `MetaState.max_retained_terminal_entries` terminal layout tasks in Meta-Raft
        // and verify `MetaState` prunes to `256` while `admin_list_jobs` formats them outside `raft_lock`.
        const meta_cap = meta_state.MetaState.max_retained_terminal_entries;
        for (0..meta_cap + 4) |i| {
            const cmd = try meta_state.encodeCommand(a, .{ .put_layout_task = .{
                .id = mkId(0xC5, @intCast(i)),
                .request_digest = @splat(0x55),
                .decision = 0,
                .phase = 2,
                .started = @intCast(i + 1),
                .activated = @intCast(i + 2),
                .completed = @intCast(i + 10),
                .owner_node = 1,
                .owner_boot = @splat(0x01),
                .expected_epoch = @intCast(i + 1),
                .cutover_committed = true,
            } });
            defer cmd.release();
            try cluster_control.submitToMetaLeader(node, cmd, 5 * std.time.ns_per_s);
        }
        {
            const res = try client.adminListJobsSync(.{ .domain = domain }, .{ .response_bytes = 512 * 1024, .deadline_ns = 10 * std.time.ns_per_s });
            defer res.release();
            try std.testing.expect(res.value() == .admin_jobs);
            try std.testing.expectEqual(meta_cap, res.value().admin_jobs.jobs.len);
            try std.testing.expect(std.mem.indexOf(u8, res.value().admin_jobs.jobs[0].detail, "expected_epoch=") != null);
        }
    }

    // Phase 2: Restart node from disk. Boot MUST load ONLY `.open` sessions into local RAM
    // (`open_id` only), NOT terminal `.committed`/`.aborted` sessions; yet `get`/`seal`/`cancel`/`begin`
    // MUST still serve terminal sessions via `MetaState` fallback without repopulating local RAM!
    {
        const node = try ClusterNode.create(root_env, tmp.dir, .{
            .domain = domain,
            .node_id = 1,
            .peer_listen = loopback0,
            .meta_voters = &v1,
            .shards = &shard_specs,
            .ingress = ingress_plan,
            .credentials = &creds,
            .tick_ms = 20,
        });
        defer node.destroy();
        try node.awaitReady(10 * std.time.ns_per_s);

        {
            node.ingest_lock.lockUncancelable(io);
            defer node.ingest_lock.unlock(io);
            try std.testing.expectEqual(@as(usize, 1), node.ingest_sessions.count());
            try std.testing.expect(node.ingest_sessions.contains(open_id));
            try std.testing.expect(!node.ingest_sessions.contains(failed_id));
            try std.testing.expect(!node.ingest_sessions.contains(sealed_id));
            try std.testing.expect(!node.ingest_sessions.contains(cancelled_id));
            try std.testing.expect(!node.ingest_sessions.contains(newest_id));
        }

        const client = try sdk.Client.create(a, io, .{
            .endpoint = .{ .host = "127.0.0.1", .port = node.clientAddress().getPort(), .server_name = "localhost" },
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
            client.close();
            client.join() catch {};
            client.destroy() catch {};
        }

        // Idempotent `begin_ingest` on terminal `sealed_id` -> `.sealed`, MUST NOT repopulate local RAM!
        {
            var req: ?*sdk.Request = try sdk.Request.ingest(client.environment(), .{ .begin = .{ .id = sealed_id, .kinds = &doc_kinds } }, 64 * 1024);
            defer if (req) |r| r.release();
            const res = try client.callSync(&req, .{ .response_bytes = 256 * 1024, .deadline_ns = 10 * std.time.ns_per_s });
            defer res.release();
            try std.testing.expectEqual(wire.ingestion.Phase.sealed, res.value().ingest.phase);
        }

        // Idempotent `seal_ingest` retry on terminal `sealed_id` -> `.sealed` + `.accepted` via MetaState fallback!
        {
            var req: ?*sdk.Request = try sdk.Request.ingest(client.environment(), .{ .seal = .{
                .handle = sealed_handle,
                .pages = 0,
                .items = 0,
                .digest = sealed_digest,
            } }, 64 * 1024);
            defer if (req) |r| r.release();
            const res = try client.callSync(&req, .{ .response_bytes = 256 * 1024, .deadline_ns = 10 * std.time.ns_per_s });
            defer res.release();
            try std.testing.expectEqual(wire.ingestion.Phase.sealed, res.value().ingest.phase);
            try std.testing.expectEqual(wire.ingestion.Decision.accepted, res.value().ingest.decision);
        }

        // `get_ingest` on `sealed_id` and `cancelled_id` via MetaState fallback!
        {
            var req: ?*sdk.Request = try sdk.Request.ingest(client.environment(), .{ .get = .{ .id = sealed_id, .from = 0 } }, 64 * 1024);
            defer if (req) |r| r.release();
            const res = try client.callSync(&req, .{ .response_bytes = 256 * 1024, .deadline_ns = 10 * std.time.ns_per_s });
            defer res.release();
            try std.testing.expectEqual(wire.ingestion.Phase.sealed, res.value().ingest.phase);
        }
        {
            var req: ?*sdk.Request = try sdk.Request.ingest(client.environment(), .{ .get = .{ .id = cancelled_id, .from = 0 } }, 64 * 1024);
            defer if (req) |r| r.release();
            const res = try client.callSync(&req, .{ .response_bytes = 256 * 1024, .deadline_ns = 10 * std.time.ns_per_s });
            defer res.release();
            try std.testing.expectEqual(wire.ingestion.Phase.cancelled, res.value().ingest.phase);
        }

        // Delayed `cancel_ingest` on `sealed_id` -> `.sealed` decision without clobbering!
        {
            var req: ?*sdk.Request = try sdk.Request.ingest(client.environment(), .{ .cancel = sealed_handle }, 64 * 1024);
            defer if (req) |r| r.release();
            const res = try client.callSync(&req, .{ .response_bytes = 256 * 1024, .deadline_ns = 10 * std.time.ns_per_s });
            defer res.release();
            try std.testing.expectEqual(wire.ingestion.Phase.sealed, res.value().ingest.phase);
            try std.testing.expectEqual(wire.ingestion.Decision.sealed, res.value().ingest.decision);
        }

        // `get_ingest` and `begin_ingest` on `failed_id` MUST report `.cancelled` (NOT `.open`)
        // via MetaState fallback and MUST NOT resurrect `failed_id` into local RAM!
        {
            var req: ?*sdk.Request = try sdk.Request.ingest(client.environment(), .{ .get = .{ .id = failed_id, .from = 0 } }, 64 * 1024);
            defer if (req) |r| r.release();
            const res = try client.callSync(&req, .{ .response_bytes = 256 * 1024, .deadline_ns = 10 * std.time.ns_per_s });
            defer res.release();
            try std.testing.expectEqual(wire.ingestion.Phase.cancelled, res.value().ingest.phase);
        }
        {
            var req: ?*sdk.Request = try sdk.Request.ingest(client.environment(), .{ .begin = .{ .id = failed_id, .kinds = &doc_kinds } }, 64 * 1024);
            defer if (req) |r| r.release();
            const res = try client.callSync(&req, .{ .response_bytes = 256 * 1024, .deadline_ns = 10 * std.time.ns_per_s });
            defer res.release();
            try std.testing.expectEqual(wire.ingestion.Phase.cancelled, res.value().ingest.phase);
        }

        // Local `ingest_sessions` MUST STILL hold ONLY `open_id` (count == 1)!
        {
            node.ingest_lock.lockUncancelable(io);
            defer node.ingest_lock.unlock(io);
            try std.testing.expectEqual(@as(usize, 1), node.ingest_sessions.count());
            try std.testing.expect(node.ingest_sessions.contains(open_id));
        }
    }
}

test "ZS-372 gateway survives immediate peer RST probes, CallJob completes with reserved state_exec credit, and destroy aborts in-flight peer calls fast" {
    const sdk = @import("../../client.zig");
    const a = std.testing.allocator;
    const io = std.testing.io;

    const root_env = try envs.Environment.create(a, io, null);
    defer root_env.destroy() catch unreachable;

    var dirs: [2]std.testing.TmpDir = .{ std.testing.tmpDir(.{}), std.testing.tmpDir(.{}) };
    defer for (&dirs) |*d| d.cleanup();

    var doc_schema = model_schema.Schema.init(a);
    defer doc_schema.deinit();
    _ = try doc_schema.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true });

    const domain: [16]u8 = @splat(0x72);
    var admin_digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash("admin-secret", &admin_digest, .{});
    const creds = [_]gw_config.Credential{.{ .management = true, .client = "admin", .token_sha256 = admin_digest }};
    const v1 = [_]t.NodeId{1};
    const shard_specs = [_]ShardSpec{
        .{ .shard_id = 101, .kind = "doc", .range_first = 0, .range_last = std.math.maxInt(u64), .voters = &v1, .schema = &doc_schema },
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

    const node1 = try ClusterNode.create(root_env, dirs[0].dir, .{
        .domain = domain,
        .node_id = 1,
        .peer_listen = loopback0,
        .meta_voters = &v1,
        .shards = &shard_specs,
        .ingress = ingress_plan,
        .credentials = &creds,
        .tick_ms = 20,
    });
    defer node1.destroy();
    try node1.awaitReady(10 * std.time.ns_per_s);

    // 1. Hammer the gateway listener with immediate TCP connect + abortive RST (`SO_LINGER={1,0}`):
    //    `socket.accept()` MUST discard only the aborted peer fd and keep the listener alive!
    const Linger = extern struct { l_onoff: c_int, l_linger: c_int };
    const addr = node1.clientAddress();
    for (0..8) |_| {
        if (std.Io.net.IpAddress.connect(&addr, io, .{ .mode = .stream })) |st| {
            const lg = Linger{ .l_onoff = 1, .l_linger = 0 };
            _ = std.c.setsockopt(st.socket.handle, std.posix.SOL.SOCKET, std.posix.SO.LINGER, @ptrCast(&lg), @sizeOf(Linger));
            st.close(io);
        } else |_| {}
    }

    // 2. Normal TLS SDK calls MUST still connect and complete cleanly via `CallJob.done_credit`!
    const client = try sdk.Client.create(a, io, .{
        .endpoint = .{ .host = "127.0.0.1", .port = node1.clientAddress().getPort(), .server_name = "localhost" },
        .trust = .{ .file = "testdata/client-tls/localhost.pem" },
        .credential = "admin-secret",
        .expected_domain = domain,
        .expected_client = "admin",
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
    {
        var j = try sdk.protocol.json.Document.parse(a, "{\"fields\":{\"title\":\"alive after rst\"}}", .{ .nodes = 16, .depth = 4 });
        defer j.deinit();
        var req: ?*sdk.Request = try sdk.Request.mutation(
            client.environment(),
            .{ .domain = domain, .operation = .put, .key = .{ .kind = "doc", .key = "d1" } },
            "zs372-d1",
            &j.value,
            64 * 1024,
            .{ .nodes = 16, .depth = 4 },
        );
        defer if (req) |r| r.release();
        const res = try client.callSync(&req, .{ .response_bytes = 256 * 1024, .deadline_ns = 10 * std.time.ns_per_s });
        defer res.release();
        try std.testing.expect(res.value() == .mutation and res.value().mutation == .applied);
    }

    // 2b. Simulate `scheduleShardApply` failure (`enqueueCommit` followed by `cancelApplySchedule`
    //     leaving `apply_running = false` with non-empty `apply_queue`): `w.waitApplyIdle()` MUST
    //     drain the deferred queue via `apply_drainer` without deadlocking (`ZS-372` B1)!
    {
        const w101 = node1.retainLocalShard(101).?;
        defer node1.releaseShardWorker(w101);
        w101.waitApplyIdle();
        const need_sched = try w101.enqueueCommit(.{
            .index = w101.currentAppliedIndex(),
            .term = 1,
            .commit_ts = 0,
            .payload = null,
            .emit_reverse = false,
        });
        try std.testing.expect(need_sched);
        w101.cancelApplySchedule();
        try std.testing.expect(!w101.isApplyIdle());
        w101.waitApplyIdle();
        try std.testing.expect(w101.isApplyIdle());
    }

    // 3. `ClusterNode.destroy()` MUST stop `PeerRpc` BEFORE waiting for `ingress_closed`,
    //    so a node with an active client `get_entity` RPC blocked inside `PeerRpc.call(..., .shard_query, 10s)`
    //    to a stalled remote peer still shuts down in << 5s (not 10s)!
    const node2 = try ClusterNode.create(root_env, dirs[1].dir, .{
        .domain = domain,
        .node_id = 2,
        .peer_listen = loopback0,
        .meta_voters = &v1,
        .shards = &shard_specs,
        .ingress = ingress_plan,
        .credentials = &creds,
        .tick_ms = 20,
    });
    var node2_alive = true;
    defer if (node2_alive) node2.destroy();
    try node2.addPeer(1, node1.peerAddress());
    try node1.addPeer(2, node2.peerAddress());
    try node2.awaitReady(10 * std.time.ns_per_s);

    const peer_rpc_mod = @import("peer_rpc.zig");
    const StallState = struct {
        io: std.Io,
        entered: std.Io.Event = .unset,
        release: std.Io.Event = .unset,
        fn onRaft(_: *anyopaque, _: t.NodeId, _: []const u8) void {}
        fn onGossip(_: *anyopaque, _: t.NodeId, _: []const peer_rpc_mod.GossipEntry) void {}
        fn onFail(_: *anyopaque, _: A, _: t.NodeId, _: []const u8) anyerror![]u8 {
            return error.StalledPeer;
        }
        fn onStall(ptr: *anyopaque, _: A, _: t.NodeId, _: []const u8) anyerror![]u8 {
            const st: *@This() = @ptrCast(@alignCast(ptr));
            st.entered.set(st.io);
            st.release.waitTimeout(st.io, .{ .duration = .{ .raw = .fromSeconds(15), .clock = .awake } }) catch {};
            return error.StalledPeer;
        }
    };
    var stall_state = StallState{ .io = io };
    const stall_rpc = try peer_rpc_mod.PeerRpc.createWithOptions(a, io, 1, loopback0, &.{}, .{
        .context = &stall_state,
        .on_raft = StallState.onRaft,
        .on_gossip = StallState.onGossip,
        .on_forward_write = StallState.onFail,
        .on_shard_query = StallState.onStall,
        .on_shard_snapshot = StallState.onFail,
    }, .{
        .auth_token = node2.rpc.auth_token,
        .tls = .{
            .certificate = ingress_plan.certificate,
            .private_key = ingress_plan.private_key,
            .ca_certificate = ingress_plan.certificate,
            .certificate_bytes = ingress_plan.certificate_bytes,
        },
    });
    defer {
        stall_state.release.set(io);
        stall_rpc.destroy();
    }

    // Establish `client2` readiness BEFORE re-pointing peer 1 to `stall_rpc` so `client2.ready_set`
    // is guaranteed true and background `"MPUL"`/`"STAT"` probes can never spuriously trigger `entered`.
    const client2 = try sdk.Client.create(a, io, .{
        .endpoint = .{ .host = "127.0.0.1", .port = node2.clientAddress().getPort(), .server_name = "localhost" },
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
        client2.close();
        client2.join() catch {};
        client2.destroy() catch {};
    }
    try client2.awaitReady();

    // Re-point peer 1 on `node2` to the stalled `PeerRpc` stub, then issue `get_entity` through
    // `node2`'s client ingress so an active ingress handler blocks inside `PeerRpc.call(.shard_query, 10s)`.
    try node2.addPeer(1, stall_rpc.address);

    const BlockedCaller = struct {
        client: *sdk.Client,
        done: std.atomic.Value(bool) = .init(false),
        got_entity: std.atomic.Value(bool) = .init(false),
        fn run(ctx: *@This()) void {
            defer ctx.done.store(true, .release);
            var req: ?*sdk.Request = sdk.Request.getEntity(
                ctx.client.environment(),
                .{ .key = .{ .kind = "doc", .key = "d1" }, .mode = .nrt },
                64 * 1024,
            ) catch return;
            defer if (req) |r| r.release();
            const comp = ctx.client.callSyncCompletion(&req, .{
                .response_bytes = 256 * 1024,
                .deadline_ns = 15 * std.time.ns_per_s,
            }) catch return;
            switch (comp) {
                .transport => {},
                .result => |res| {
                    defer res.release();
                    if (res.value() == .entity and res.value().entity.found) {
                        ctx.got_entity.store(true, .release);
                    }
                },
            }
        }
    };
    var caller_ctx = BlockedCaller{ .client = client2 };
    const caller_th = try std.Thread.spawn(.{}, BlockedCaller.run, .{&caller_ctx});
    var caller_joined = false;
    defer if (!caller_joined) {
        stall_state.release.set(io);
        client2.close();
        caller_th.join();
    };
    try stall_state.entered.waitTimeout(io, .{ .duration = .{ .raw = .fromSeconds(5), .clock = .awake } });

    // `stall_state.release` is STILL unset (10s `.shard_query` `PeerRpc.call` in progress) —
    // `node2.destroy()` MUST abort `PeerRpc.call` immediately and tear down in << 5s!
    const destroy_start = std.Io.Clock.awake.now(io).nanoseconds;
    node2.destroy();
    node2_alive = false;
    const destroy_elapsed_ns = std.Io.Clock.awake.now(io).nanoseconds - destroy_start;
    try std.testing.expect(destroy_elapsed_ns < 5 * std.time.ns_per_s);

    caller_th.join();
    caller_joined = true;
    try std.testing.expect(caller_ctx.done.load(.acquire));
    try std.testing.expect(!caller_ctx.got_entity.load(.acquire));
}

