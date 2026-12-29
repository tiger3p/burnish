//! ClusterNode live E2E tests: HA failover, leadership transfer, RBAC/audit, TLS/mTLS rotation, and SIGHUP.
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
const httpProbe = test_support.httpProbe;
const httpRequest = test_support.httpRequest;

test "ClusterNode GA-HA-1 3-node multi-seed SDK and burnish-http failover + graceful leadership transfer <100ms under continuous writes" {
    const sdk = @import("../../client.zig");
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

    var art_schema = model_schema.Schema.init(a);
    defer art_schema.deinit();
    _ = try art_schema.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true });
    _ = try art_schema.addField(.{ .name = "seq", .type = .u64, .indexed = true, .stored = true, .fast = true });

    const domain: [16]u8 = @splat(0x88);
    const creds = [_]gw_config.Credential{.{ .client = "ha-client", .token_sha256 = testTokenHash(), .management = true }};
    const voters = [_]t.NodeId{ 1, 2, 3 };
    const shard_specs = [_]ShardSpec{
        .{ .shard_id = 101, .kind = "art", .range_first = 0, .range_last = max_u64, .voters = &voters, .schema = &art_schema },
    };
    const loopback0 = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
    const ingress_plan = ingress_mod.Plan{
        .listen = loopback0,
        .certificate = "testdata/client-tls/localhost.pem",
        .private_key = "testdata/client-tls/localhost-key.pem",
        .connections = 16,
        .call_budget = 16,
        .frame_bytes = 64 * 1024,
        .input_bytes = 512 * 1024,
        .response_bytes = 512 * 1024,
        .handshake_ns = 5 * std.time.ns_per_s,
        .drain_ns = 2 * std.time.ns_per_s,
        .certificate_bytes = 64 * 1024,
    };

    var nodes: [3]?*ClusterNode = .{ null, null, null };
    defer for (nodes) |maybe| if (maybe) |n| n.destroy();
    for (0..3) |i| {
        nodes[i] = try ClusterNode.create(root_env, dirs[i].dir, .{
            .domain = domain,
            .node_id = i + 1,
            .peer_listen = loopback0,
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
            .shutdown_ns = 3 * std.time.ns_per_s,
        });
    }
    for (0..3) |i| {
        for (0..3) |j| {
            if (i == j) continue;
            try nodes[i].?.addPeer(j + 1, nodes[j].?.peerAddress());
        }
    }
    for (0..3) |i| try nodes[i].?.awaitReady(10 * std.time.ns_per_s);

    // Ensure Node 1 leads BOTH Meta-Raft (Group 0) and Shard-Raft 101 so graceful stop()
    // exercises parallel multi-group leadership transfer.
    const shard_gid = @import("../host/raft_host.zig").shardGroup(101);
    const ensure_deadline = std.Io.Clock.awake.now(io).nanoseconds + @as(i96, 5 * std.time.ns_per_s);
    while (std.Io.Clock.awake.now(io).nanoseconds < ensure_deadline) {
        const n0 = nodes[0].?;
        n0.raft_lock.lockUncancelable(io);
        const meta_ldr = n0.raft_host.isLeader(t.meta_group);
        const shard_ldr = n0.raft_host.isLeader(shard_gid);
        if (!meta_ldr) n0.raft_host.transferCampaign(t.meta_group) catch {};
        if (!shard_ldr) n0.raft_host.transferCampaign(shard_gid) catch {};
        n0.raft_lock.unlock(io);
        if (meta_ldr and shard_ldr) break;
        n0.queue_lock.lockUncancelable(io);
        n0.raft_wakeup_requested = true;
        n0.queue_cond.broadcast(io);
        n0.queue_lock.unlock(io);
        try io.sleep(.fromMilliseconds(20), .awake);
    }
    {
        const n0 = nodes[0].?;
        n0.raft_lock.lockUncancelable(io);
        defer n0.raft_lock.unlock(io);
        try std.testing.expect(n0.raft_host.isLeader(t.meta_group));
        try std.testing.expect(n0.raft_host.isLeader(shard_gid));
    }

    const ports = [3]u16{
        nodes[0].?.clientAddress().getPort(),
        nodes[1].?.clientAddress().getPort(),
        nodes[2].?.clientAddress().getPort(),
    };
    const all_seeds = [_]sdk.protocol.routing.Endpoint{
        .{ .host = "127.0.0.1", .port = ports[0], .server_name = "localhost" },
        .{ .host = "127.0.0.1", .port = ports[1], .server_name = "localhost" },
        .{ .host = "127.0.0.1", .port = ports[2], .server_name = "localhost" },
    };

    // 1. Connect multi-seed SDK client (initially connects to Seed #1 = Node 1, the active leader).
    const c_write = try sdk.Client.create(a, io, .{
        .endpoints = &all_seeds,
        .trust = .{ .file = "testdata/client-tls/localhost.pem" },
        .credential = "test-secret",
        .expected_domain = domain,
        .expected_client = "ha-client",
        .heap_bytes = 8 << 20,
        .active_calls = 4,
        .connections = 6,
        .frame_bytes = 64 * 1024,
        .worker_count = 2,
        .stack_bytes = try sdk.Client.stackBytes(2),
        .handshake_ns = 5 * std.time.ns_per_s,
        .drain_ns = 2 * std.time.ns_per_s,
        .certificate_bytes = 64 * 1024,
        .default_input_limit = 64 * 1024,
        .default_response_bytes = 64 * 1024,
        .default_deadline_ns = 10 * std.time.ns_per_s,
    });
    defer {
        c_write.close();
        c_write.join() catch {};
        c_write.destroy() catch {};
    }
    try c_write.awaitReady();

    // 2. Continuous write load across Node 1's graceful stop() (SIGTERM path).
    const WriterCtx = struct {
        client: *sdk.Client,
        domain: [16]u8,
        stop_flag: std.atomic.Value(bool) = .init(false),
        succeeded: std.atomic.Value(usize) = .init(0),
        failed: std.atomic.Value(usize) = .init(0),
        first_err: ?anyerror = null,

        fn run(ctx: *@This()) void {
            var idx: usize = 0;
            while (!ctx.stop_flag.load(.acquire)) : (idx += 1) {
                var key_buf: [32]u8 = undefined;
                var req_buf: [48]u8 = undefined;
                var body_buf: [128]u8 = undefined;
                const key = std.fmt.bufPrint(&key_buf, "ha-doc-{d}", .{idx}) catch break;
                const req_id = std.fmt.bufPrint(&req_buf, "ha-req-{d}", .{idx}) catch break;
                const body = std.fmt.bufPrint(&body_buf, "{{\"fields\":{{\"title\":\"ha_write_{d}\",\"seq\":{d}}}}}", .{ idx, idx }) catch break;
                const call_opts = sdk.CallOptions{
                    .response_bytes = 64 * 1024,
                    .deadline_ns = 10 * std.time.ns_per_s,
                    // `auto_reobserve = false`: proves genuine server wire `.drain` + `not_accepted`
                    // failover without ever suffering mid-flight `OutcomeUnknown` drops.
                    .auto_reobserve = false,
                };
                if (ctx.client.mutateJsonSync(.{ .domain = ctx.domain, .operation = .put, .key = .{ .kind = "art", .key = key } }, req_id, body, call_opts)) |res| {
                    defer res.release();
                    if (res.value() == .mutation and res.value().mutation == .applied) {
                        _ = ctx.succeeded.fetchAdd(1, .release);
                    } else {
                        _ = ctx.failed.fetchAdd(1, .release);
                    }
                } else |err| {
                    if (ctx.first_err == null) ctx.first_err = err;
                    _ = ctx.failed.fetchAdd(1, .release);
                }
            }
        }
    };

    var wctx = WriterCtx{ .client = c_write, .domain = domain };
    const writer_th = try std.Thread.spawn(.{}, WriterCtx.run, .{&wctx});
    var writer_joined = false;
    defer if (!writer_joined) {
        wctx.stop_flag.store(true, .release);
        writer_th.join();
    };

    // Wait for steady writes flowing through Node 1 before graceful SIGTERM stop().
    const pre_deadline = std.Io.Clock.awake.now(io).nanoseconds + @as(i96, 5 * std.time.ns_per_s);
    while (wctx.succeeded.load(.acquire) < 15 and std.Io.Clock.awake.now(io).nanoseconds < pre_deadline) {
        try io.sleep(.fromMilliseconds(5), .awake);
    }
    try std.testing.expect(wctx.succeeded.load(.acquire) >= 15);

    // Trigger exact SIGTERM/SIGINT graceful shutdown on Meta + Shard 101 leader (Node 1)!
    nodes[0].?.stop();
    const xfer = nodes[0].?.last_transfer_stats;
    try std.testing.expectEqual(@as(usize, 2), xfer.attempted_groups);
    try std.testing.expectEqual(@as(usize, 2), xfer.transferred_groups);
    // Leadership transfer MUST complete in < 100ms via 1-RTT TimeoutNow!
    try std.testing.expect(xfer.elapsed_ns < 100 * std.time.ns_per_ms);

    // Keep writing at least 15 more mutations AFTER Node 1 stopped to prove continuous zero-error failover.
    const count_at_stop = wctx.succeeded.load(.acquire);
    const post_deadline = std.Io.Clock.awake.now(io).nanoseconds + @as(i96, 8 * std.time.ns_per_s);
    while (wctx.succeeded.load(.acquire) < count_at_stop + 15 and std.Io.Clock.awake.now(io).nanoseconds < post_deadline) {
        try io.sleep(.fromMilliseconds(5), .awake);
    }
    wctx.stop_flag.store(true, .release);
    writer_th.join();
    writer_joined = true;

    if (wctx.failed.load(.acquire) != 0) {
        std.debug.print("GA-HA-1 continuous writer failed={d} first_err={?}\n", .{ wctx.failed.load(.acquire), wctx.first_err });
    }
    try std.testing.expectEqual(@as(usize, 0), wctx.failed.load(.acquire));
    const total_continuous = wctx.succeeded.load(.acquire);
    try std.testing.expect(total_continuous >= count_at_stop + 15);

    // Fully destroy Node 1 so Seed #1 (`ports[0]`) is completely dead (ECONNREFUSED).
    nodes[0].?.destroy();
    nodes[0] = null;

    // 3. Fresh multi-seed SDK bootstrap with Seed #1 DOWN -> must connect to Seed #2/#3 seamlessly!
    const c_boot = try sdk.Client.create(a, io, .{
        .endpoints = &all_seeds,
        .trust = .{ .file = "testdata/client-tls/localhost.pem" },
        .credential = "test-secret",
        .expected_domain = domain,
        .expected_client = "ha-client",
        .heap_bytes = 8 << 20,
        .active_calls = 4,
        .connections = 4,
        .frame_bytes = 64 * 1024,
        .worker_count = 1,
        .stack_bytes = try sdk.Client.stackBytes(1),
        .handshake_ns = 5 * std.time.ns_per_s,
        .drain_ns = 2 * std.time.ns_per_s,
        .certificate_bytes = 64 * 1024,
        .default_input_limit = 64 * 1024,
        .default_response_bytes = 64 * 1024,
        .default_deadline_ns = 10 * std.time.ns_per_s,
    });
    defer {
        c_boot.close();
        c_boot.join() catch {};
        c_boot.destroy() catch {};
    }
    try c_boot.awaitReady();

    {
        const res = try c_boot.mutateJsonSync(
            .{ .domain = domain, .operation = .put, .key = .{ .kind = "art", .key = "ha-boot-after-down" } },
            "ha-boot-req-1",
            "{\"fields\":{\"title\":\"boot_after_seed1_down\",\"seq\":9999}}",
            null,
        );
        defer res.release();
        try std.testing.expect(res.value() == .mutation and res.value().mutation == .applied);
    }
    {
        const sres = try c_boot.searchSync(.{
            .kinds = &.{"art"},
            .query = .match_all,
            .mode = .fresh,
            .limit = 1,
        }, null);
        defer sres.release();
        try std.testing.expect(sres.value() == .search);
        try std.testing.expectEqual(@as(u64, total_continuous + 1), sres.value().search.count);
    }

    // 4. `burnish-http` multi-seed CLI (`--endpoints dead_seed1,live_seed2,live_seed3`) bootstrap & traffic!
    const eps_arg = try std.fmt.allocPrint(a, "127.0.0.1:{d},127.0.0.1:{d},127.0.0.1:{d}", .{ ports[0], ports[1], ports[2] });
    defer a.free(eps_arg);
    const gw_argv = [_][]const u8{
        "zig-out/bin/burnish-http",
        "--listen",
        "127.0.0.1:0",
        "--endpoints",
        eps_arg,
        "--server-name",
        "localhost",
        "--trust",
        "testdata/client-tls/localhost.pem",
        "--credential",
        "test-secret",
        "--workers",
        "2",
    };
    var child = try std.process.spawn(io, .{
        .argv = &gw_argv,
        .stdin = .ignore,
        .stdout = .pipe,
        .stderr = .ignore,
    });
    var child_waited = false;
    defer if (!child_waited) child.kill(io);

    var line_buf: [256]u8 = undefined;
    var line_len: usize = 0;
    const stdout_fd = child.stdout.?.handle;
    while (line_len < line_buf.len) {
        const n = std.c.read(stdout_fd, line_buf[line_len .. line_len + 1].ptr, 1);
        if (n < 0) {
            if (std.posix.errno(n) == .INTR) continue;
            break;
        }
        if (n == 0) break;
        line_len += 1;
        if (line_buf[line_len - 1] == '\n') break;
    }
    const ready_line = std.mem.trimEnd(u8, line_buf[0..line_len], "\r\n");
    const prefix = "ready http=127.0.0.1:";
    try std.testing.expect(std.mem.startsWith(u8, ready_line, prefix));
    const gw_port = try std.fmt.parseInt(u16, ready_line[prefix.len..], 10);
    const gaddr = try std.Io.net.IpAddress.parse("127.0.0.1", gw_port);

    const put_http = try httpRequest(
        a,
        io,
        gaddr,
        "PUT",
        "/v1/entities/art/ha-http-1",
        "Idempotency-Key: ha-http-req-1\r\n",
        "{\"fields\":{\"title\":\"http_multiseed_ok\",\"seq\":10000}}",
    );
    defer {
        a.free(put_http.headers);
        a.free(put_http.body);
    }
    try std.testing.expectEqual(@as(u16, 200), put_http.status);

    const srch_http = try httpRequest(
        a,
        io,
        gaddr,
        "POST",
        "/v1/search",
        "",
        "{\"kinds\":[\"art\"],\"query\":{\"term\":{\"field\":\"title\",\"value\":\"http_multiseed_ok\"}},\"mode\":\"fresh\",\"limit\":5}",
    );
    defer {
        a.free(srch_http.headers);
        a.free(srch_http.body);
    }
    try std.testing.expectEqual(@as(u16, 200), srch_http.status);
    try std.testing.expect(std.mem.indexOf(u8, srch_http.body, "\"key\":\"ha-http-1\"") != null);

    try std.posix.kill(child.id.?, .TERM);
    const term = try child.wait(io);
    child_waited = true;
    try std.testing.expect(term.success());
}

test "ClusterNode GA-HA-1 concurrent stop() and destroy() synchronization safety" {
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

    var art_schema = model_schema.Schema.init(a);
    defer art_schema.deinit();
    _ = try art_schema.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true });

    const domain: [16]u8 = @splat(0x89);
    const creds = [_]gw_config.Credential{.{ .client = "ha-race", .token_sha256 = testTokenHash(), .management = true }};
    const voters = [_]t.NodeId{ 1, 2, 3 };
    const shard_specs = [_]ShardSpec{
        .{ .shard_id = 101, .kind = "art", .range_first = 0, .range_last = max_u64, .voters = &voters, .schema = &art_schema },
    };
    const loopback0 = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
    const ingress_plan = ingress_mod.Plan{
        .listen = loopback0,
        .certificate = "testdata/client-tls/localhost.pem",
        .private_key = "testdata/client-tls/localhost-key.pem",
        .connections = 8,
        .call_budget = 8,
        .frame_bytes = 64 * 1024,
        .input_bytes = 128 * 1024,
        .response_bytes = 128 * 1024,
        .handshake_ns = 5 * std.time.ns_per_s,
        .drain_ns = 2 * std.time.ns_per_s,
        .certificate_bytes = 64 * 1024,
    };

    var nodes: [3]?*ClusterNode = .{ null, null, null };
    defer for (nodes) |maybe| if (maybe) |n| n.destroy();
    for (0..3) |i| {
        nodes[i] = try ClusterNode.create(root_env, dirs[i].dir, .{
            .domain = domain,
            .node_id = i + 1,
            .peer_listen = loopback0,
            .meta_voters = &voters,
            .shards = &shard_specs,
            .credentials = &creds,
            .ingress = ingress_plan,
            .cpu_workers = 1,
            .data_heap_bytes = 16 * 1024 * 1024,
            .control_heap_bytes = 16 * 1024 * 1024,
            .native_heap_bytes = 16 * 1024 * 1024,
            .wal_segment_bytes = 64 * 1024,
            .body_part_bytes = 64 * 1024,
            .checkpoint_wal_bytes = 256 * 1024,
            .tick_ms = 10,
            .shutdown_ns = 2 * std.time.ns_per_s,
        });
    }
    for (0..3) |i| {
        for (0..3) |j| {
            if (i == j) continue;
            try nodes[i].?.addPeer(j + 1, nodes[j].?.peerAddress());
        }
    }
    for (0..3) |i| try nodes[i].?.awaitReady(10 * std.time.ns_per_s);

    // Fire 3 concurrent stop() callers + immediate destroy() after joining stoppers on Node 1.
    // Must synchronize strictly via `drain_done` before `closed` without UAF or deadlock.
    const target = nodes[0].?;
    const Race = struct {
        node: *ClusterNode,
        start_ev: *std.Io.Event,
        io: std.Io,
        fn run(ctx: *@This()) void {
            ctx.start_ev.waitUncancelable(ctx.io);
            ctx.node.stop();
        }
    };
    var start_ev: std.Io.Event = .unset;
    var r1 = Race{ .node = target, .start_ev = &start_ev, .io = io };
    var r2 = Race{ .node = target, .start_ev = &start_ev, .io = io };
    const t1 = try std.Thread.spawn(.{}, Race.run, .{&r1});
    const t2 = try std.Thread.spawn(.{}, Race.run, .{&r2});
    start_ev.set(io);
    target.stop();
    t1.join();
    t2.join();
    // Calling destroy() on Node 1 immediately after concurrent stop()s completes cleanly.
    nodes[0].?.destroy();
    nodes[0] = null;

    // Also exercise the exact `serve.zig` shutdown pattern: a signal thread calls `stop()`
    // while the owner thread waits on `closed` and immediately invokes `destroy()` BEFORE
    // joining the signal thread (`closed.set(io)` fires before `drain_done.set(io)`, so
    // `destroy()` -> `stop()` synchronizes on `drain_done` and never UAFs the signal thread).
    const target2 = nodes[1].?;
    var stop2_ev: std.Io.Event = .unset;
    var r3 = Race{ .node = target2, .start_ev = &stop2_ev, .io = io };
    const t3 = try std.Thread.spawn(.{}, Race.run, .{&r3});
    stop2_ev.set(io);
    target2.closed.waitUncancelable(io);
    nodes[1].?.destroy();
    nodes[1] = null;
    t3.join();
}

test "ClusterNode GA-SEC-1 granular RBAC (read/write/admin x kind) and JSONL audit log" {
    const sdk = @import("../../client.zig");
    const rels = @import("../../protocol/search/relations.zig");
    const a = std.testing.allocator;
    const io = std.testing.io;
    const max_u64 = std.math.maxInt(u64);

    const sha = struct {
        fn of(s: []const u8) [32]u8 {
            var d: [32]u8 = undefined;
            std.crypto.hash.sha2.Sha256.hash(s, &d, .{});
            return d;
        }
    }.of;

    const root_env = try envs.Environment.create(a, io, null);
    defer root_env.destroy() catch unreachable;

    var dir = std.testing.tmpDir(.{});
    defer dir.cleanup();
    const dir_path = try dir.dir.realPathFileAlloc(io, ".", a);
    defer a.free(dir_path);
    const audit_path = try std.fmt.allocPrint(a, "{s}/audit.jsonl", .{dir_path});
    defer a.free(audit_path);

    var art_schema = model_schema.Schema.init(a);
    defer art_schema.deinit();
    _ = try art_schema.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true });
    const art_refs = [_]source_schema.Reference{.{ .name = "in_cat", .target_kind = "cat" }};

    var cat_schema = model_schema.Schema.init(a);
    defer cat_schema.deinit();
    _ = try cat_schema.addField(.{ .name = "name", .type = .text, .indexed = true, .stored = true });

    const domain: [16]u8 = @splat(0xA1);
    const art_only_kinds = [_][]const u8{"art"};
    const creds = [_]gw_config.Credential{
        .{ .client = "reader", .permissions = gw_config.Permissions.read_only, .token_sha256 = sha("reader-secret") },
        .{ .client = "scoped-reader", .permissions = gw_config.Permissions.read_only, .kinds = &art_only_kinds, .token_sha256 = sha("scoped-ro-secret") },
        .{ .client = "writer", .permissions = gw_config.Permissions.write_only, .token_sha256 = sha("writer-secret") },
        .{ .client = "rw-user", .permissions = gw_config.Permissions.read_write, .token_sha256 = sha("rw-secret") },
        .{ .client = "admin", .permissions = gw_config.Permissions.admin_all, .token_sha256 = sha("admin-secret") },
    };
    const voters = [_]t.NodeId{1};
    const shard_specs = [_]ShardSpec{
        .{ .shard_id = 101, .kind = "art", .range_first = 0, .range_last = max_u64, .voters = &voters, .schema = &art_schema, .references = &art_refs },
        .{ .shard_id = 201, .kind = "cat", .range_first = 0, .range_last = max_u64, .voters = &voters, .schema = &cat_schema },
    };
    const loopback0 = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
    const ingress_plan = ingress_mod.Plan{
        .listen = loopback0,
        .certificate = "testdata/client-tls/localhost.pem",
        .private_key = "testdata/client-tls/localhost-key.pem",
        .connections = 16,
        .call_budget = 16,
        .frame_bytes = 64 * 1024,
        .input_bytes = 256 * 1024,
        .response_bytes = 256 * 1024,
        .handshake_ns = 5 * std.time.ns_per_s,
        .drain_ns = 2 * std.time.ns_per_s,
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
        .wal_segment_bytes = 64 * 1024,
        .body_part_bytes = 64 * 1024,
        .checkpoint_wal_bytes = 512 * 1024,
        .tick_ms = 10,
        .audit_log_path = audit_path,
    });
    defer node.destroy();
    try node.awaitReady(5 * std.time.ns_per_s);
    const port = node.clientAddress().getPort();

    const mkClient = struct {
        fn build(alloc: A, io_: std.Io, p: u16, dom: [16]u8, token: []const u8) !*sdk.Client {
            const c = try sdk.Client.create(alloc, io_, .{
                .endpoint = .{ .host = "127.0.0.1", .port = p, .server_name = "localhost" },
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
    }.build;

    const c_admin = try mkClient(a, io, port, domain, "admin-secret");
    defer {
        c_admin.close();
        c_admin.join() catch {};
        c_admin.destroy() catch {};
    }
    const c_reader = try mkClient(a, io, port, domain, "reader-secret");
    defer {
        c_reader.close();
        c_reader.join() catch {};
        c_reader.destroy() catch {};
    }
    const c_scoped = try mkClient(a, io, port, domain, "scoped-ro-secret");
    defer {
        c_scoped.close();
        c_scoped.join() catch {};
        c_scoped.destroy() catch {};
    }
    const c_writer = try mkClient(a, io, port, domain, "writer-secret");
    defer {
        c_writer.close();
        c_writer.join() catch {};
        c_writer.destroy() catch {};
    }
    const c_rw = try mkClient(a, io, port, domain, "rw-secret");
    defer {
        c_rw.close();
        c_rw.join() catch {};
        c_rw.destroy() catch {};
    }

    // Seed initial data via admin.
    {
        const r1 = try c_admin.mutateJsonSync(.{ .domain = domain, .operation = .put, .key = .{ .kind = "cat", .key = "c1" } }, "seed-cat-1", "{\"fields\":{\"name\":\"security\"}}", null);
        defer r1.release();
        try std.testing.expect(r1.value() == .mutation and r1.value().mutation == .applied);

        const r2 = try c_admin.mutateJsonSync(.{ .domain = domain, .operation = .put, .key = .{ .kind = "art", .key = "a1" } }, "seed-art-1", "{\"fields\":{\"title\":\"rbac article\"},\"references\":{\"in_cat\":[{\"kind\":\"cat\",\"key\":\"c1\"}]}}", null);
        defer r2.release();
        try std.testing.expect(r2.value() == .mutation and r2.value().mutation == .applied);
    }

    // 1. `reader` (read-only): search OK; PUT/PATCH/DELETE/lookup/ingest/admin ALL forbidden!
    {
        const s = try c_reader.searchSync(.{ .kinds = &.{"art"}, .query = .match_all, .mode = .fresh, .limit = 5 }, null);
        defer s.release();
        try std.testing.expect(s.value() == .search and s.value().search.count == 1);

        const r_put = try c_reader.mutateJsonSync(.{ .domain = domain, .operation = .put, .key = .{ .kind = "art", .key = "ro-put" } }, "ro-put-1", "{\"fields\":{\"title\":\"nope\"}}", null);
        defer r_put.release();
        try std.testing.expect(r_put.value() == .failure and r_put.value().failure.code == .forbidden);

        const r_patch = try c_reader.mutateJsonSync(.{ .domain = domain, .operation = .patch, .key = .{ .kind = "art", .key = "a1" } }, "ro-patch-1", "{\"fields\":{\"title\":\"nope\"}}", null);
        defer r_patch.release();
        try std.testing.expect(r_patch.value() == .failure and r_patch.value().failure.code == .forbidden);

        const r_del = try c_reader.mutateJsonSync(.{ .domain = domain, .operation = .delete, .key = .{ .kind = "art", .key = "a1" } }, "ro-del-1", null, null);
        defer r_del.release();
        try std.testing.expect(r_del.value() == .failure and r_del.value().failure.code == .forbidden);

        const orig = try sdk.MutationBuilder.put(domain, "art", "a1", "ro-lk-1")
            .buildJsonForClient(c_reader, "{\"fields\":{\"title\":\"lk\"}}");
        defer orig.release();
        const r_lk = try c_reader.lookupSync(orig, null);
        defer r_lk.release();
        try std.testing.expect(r_lk.value() == .failure and r_lk.value().failure.code == .forbidden);

        const ing_id: wire.ingestion.Id = @splat(0x55);
        const r_ing_beg = try c_reader.ingestSync(.{ .begin = .{ .id = ing_id, .kinds = &.{"art"} } }, null);
        defer r_ing_beg.release();
        try std.testing.expect(r_ing_beg.value() == .failure and r_ing_beg.value().failure.code == .forbidden);

        const r_ing_get = try c_reader.ingestSync(.{ .get = .{ .id = ing_id, .from = 0 } }, null);
        defer r_ing_get.release();
        try std.testing.expect(r_ing_get.value() == .failure and r_ing_get.value().failure.code == .forbidden);

        const r_ing_can = try c_reader.ingestSync(.{ .cancel = .{ .id = ing_id, .epoch = 1 } }, null);
        defer r_ing_can.release();
        try std.testing.expect(r_ing_can.value() == .failure and r_ing_can.value().failure.code == .forbidden);

        const r_sch = try c_reader.schemaSync(.get_schema, .{ .domain = domain, .id = @splat(1) }, null);
        defer r_sch.release();
        try std.testing.expect(r_sch.value() == .failure and r_sch.value().failure.code == .forbidden);

        const r_lay = try c_reader.layoutSync(.get_layout, .{ .domain = domain, .id = @splat(1) }, null);
        defer r_lay.release();
        try std.testing.expect(r_lay.value() == .failure and r_lay.value().failure.code == .forbidden);

        const r_mem = try c_reader.membershipSync(.get_membership, .{ .domain = domain, .id = @splat(1) }, null);
        defer r_mem.release();
        try std.testing.expect(r_mem.value() == .failure and r_mem.value().failure.code == .forbidden);

        const r_own = try c_reader.ownerSync(.get_owner, .{ .domain = domain, .id = @splat(1) }, null);
        defer r_own.release();
        try std.testing.expect(r_own.value() == .failure and r_own.value().failure.code == .forbidden);
    }

    // 2. `scoped-reader` (read-only, kinds = ["art"]): art search OK, cat & cross-kind join forbidden!
    {
        const s_ok = try c_scoped.searchSync(.{ .kinds = &.{"art"}, .query = .match_all, .mode = .fresh, .limit = 5 }, null);
        defer s_ok.release();
        try std.testing.expect(s_ok.value() == .search and s_ok.value().search.count == 1);

        const s_cat = try c_scoped.searchSync(.{ .kinds = &.{"cat"}, .query = .match_all, .mode = .fresh, .limit = 5 }, null);
        defer s_cat.release();
        try std.testing.expect(s_cat.value() == .failure and s_cat.value().failure.code == .forbidden);

        const s_rel = try c_scoped.searchSync(.{
            .kinds = &.{"art"},
            .query = .match_all,
            .relations = rels.Plan{
                .stages = &.{.{ .field = "in_cat", .direction = .outgoing, .target_kind = "cat" }},
                .conditions = &.{.{ .exists = .{ .stage = 0 } }},
                .root = 0,
            },
            .mode = .fresh,
            .limit = 5,
        }, null);
        defer s_rel.release();
        try std.testing.expect(s_rel.value() == .failure and s_rel.value().failure.code == .forbidden);
    }

    // 3. `writer` (write-only): PUT & ingest OK; search & admin RPCs forbidden!
    {
        const w_put = try c_writer.mutateJsonSync(.{ .domain = domain, .operation = .put, .key = .{ .kind = "art", .key = "w-art-1" } }, "w-put-1", "{\"fields\":{\"title\":\"written by writer\"}}", null);
        defer w_put.release();
        try std.testing.expect(w_put.value() == .mutation and w_put.value().mutation == .applied);

        const w_search = try c_writer.searchSync(.{ .kinds = &.{"art"}, .query = .match_all, .mode = .fresh, .limit = 5 }, null);
        defer w_search.release();
        try std.testing.expect(w_search.value() == .failure and w_search.value().failure.code == .forbidden);

        // `[H-4]` Write-only token MUST get `.forbidden` (never `.stale_page` existence oracle)
        // on `next_page` and `close_page` for BOTH invalid cursors and another user's live cursor!
        const p1 = try c_reader.searchSync(.{
            .kinds = &.{"art"},
            .query = .match_all,
            .mode = .fresh,
            .limit = 1,
            .page = .{ .lifetime_ns = 30 * std.time.ns_per_s },
        }, null);
        defer p1.release();
        try std.testing.expect(p1.value() == .search and p1.value().search.page != null);
        const live_cursor = p1.value().search.page.?.cursor;

        const bogus_cursor: [32]u8 = @splat(0xEE);
        const w_next_dummy = try c_writer.nextPageSync(.{ .cursor = &bogus_cursor, .sequence = 2, .size = 1 }, null);
        defer w_next_dummy.release();
        try std.testing.expect(w_next_dummy.value() == .failure and w_next_dummy.value().failure.code == .forbidden);

        const w_next_live = try c_writer.nextPageSync(.{ .cursor = live_cursor, .sequence = 2, .size = 1 }, null);
        defer w_next_live.release();
        try std.testing.expect(w_next_live.value() == .failure and w_next_live.value().failure.code == .forbidden);

        const w_close_dummy = try c_writer.closePageSync(&bogus_cursor, null);
        defer w_close_dummy.release();
        try std.testing.expect(w_close_dummy.value() == .failure and w_close_dummy.value().failure.code == .forbidden);

        const w_close_live = try c_writer.closePageSync(live_cursor, null);
        defer w_close_live.release();
        try std.testing.expect(w_close_live.value() == .failure and w_close_live.value().failure.code == .forbidden);

        const r_close_ok = try c_reader.closePageSync(live_cursor, null);
        defer r_close_ok.release();
        try std.testing.expect(r_close_ok.value() == .page_closed);

        const w_sch = try c_writer.schemaSync(.get_schema, .{ .domain = domain, .id = @splat(1) }, null);
        defer w_sch.release();
        try std.testing.expect(w_sch.value() == .failure and w_sch.value().failure.code == .forbidden);

        const w_lay = try c_writer.layoutSync(.get_layout, .{ .domain = domain, .id = @splat(1) }, null);
        defer w_lay.release();
        try std.testing.expect(w_lay.value() == .failure and w_lay.value().failure.code == .forbidden);

        // Writer opens an ingest session; another write user (`rw-user`) cannot hijack/seal/cancel it!
        const w_ing_id: wire.ingestion.Id = @splat(0x77);
        const beg = try c_writer.ingestSync(.{ .begin = .{ .id = w_ing_id, .kinds = &.{"art"} } }, null);
        defer beg.release();
        try std.testing.expect(beg.value() == .ingest);
        const epoch = beg.value().ingest.handle.epoch;

        const hijack = try c_rw.ingestSync(.{ .cancel = .{ .id = w_ing_id, .epoch = epoch } }, null);
        defer hijack.release();
        try std.testing.expect(hijack.value() == .failure and hijack.value().failure.code == .forbidden);

        const own_can = try c_writer.ingestSync(.{ .cancel = .{ .id = w_ing_id, .epoch = epoch } }, null);
        defer own_can.release();
        try std.testing.expect(own_can.value() == .ingest and own_can.value().ingest.phase == .cancelled);
    }

    // 4. `rw-user` (read_write, non-admin): admin RPCs forbidden; `admin`: admin RPC succeeds & audited.
    {
        const rw_own = try c_rw.ownerSync(.get_owner, .{ .domain = domain, .id = @splat(2) }, null);
        defer rw_own.release();
        try std.testing.expect(rw_own.value() == .failure and rw_own.value().failure.code == .forbidden);

        // Admin calls `get_schema` (returns not-found failure, still audited as `admin_rpc`).
        const adm_sch = try c_admin.schemaSync(.get_schema, .{ .domain = domain, .id = @splat(2) }, null);
        defer adm_sch.release();
        try std.testing.expect(adm_sch.value() == .failure and adm_sch.value().failure.code == .invalid_input);
    }

    // 5. Invalid credential triggers `auth_failed` audit event (without leaking plaintext token!).
    {
        try std.testing.expect(std.meta.isError(mkClient(a, io, port, domain, "totally-wrong-secret-token")));
    }

    // 6. Inspect `audit.jsonl`: strict JSONL, contains `auth_failed`, `access_denied`, `admin_rpc`,
    //    and NEVER leaks any raw secret!
    node.audit.flush();
    const af = try dir.dir.openFile(io, "audit.jsonl", .{});
    defer af.close(io);
    const alen = std.math.cast(usize, try af.length(io)).?;
    const araw = try a.alloc(u8, alen);
    defer a.free(araw);
    _ = try af.readPositionalAll(io, araw, 0);

    try std.testing.expect(std.mem.indexOf(u8, araw, "totally-wrong-secret-token") == null);
    try std.testing.expect(std.mem.indexOf(u8, araw, "reader-secret") == null);
    try std.testing.expect(std.mem.indexOf(u8, araw, "admin-secret") == null);

    var saw_auth_failed = false;
    var saw_access_denied = false;
    var saw_admin_rpc = false;
    var lines = std.mem.splitScalar(u8, std.mem.trimEnd(u8, araw, "\n"), '\n');
    while (lines.next()) |line| {
        if (line.len == 0) continue;
        const parsed = try std.json.parseFromSlice(std.json.Value, a, line, .{});
        defer parsed.deinit();
        const ev = parsed.value.object.get("event").?.string;
        if (std.mem.eql(u8, ev, "auth_failed")) saw_auth_failed = true;
        if (std.mem.eql(u8, ev, "access_denied")) saw_access_denied = true;
        if (std.mem.eql(u8, ev, "admin_rpc")) saw_admin_rpc = true;
    }
    try std.testing.expect(saw_auth_failed);
    try std.testing.expect(saw_access_denied);
    try std.testing.expect(saw_admin_rpc);
}

test "ClusterNode GA-SEC-1 zero-downtime client TLS + peer mTLS + credential rotation, immediate revocation & authenticated POST /admin/reload" {
    const sdk = @import("../../client.zig");
    const a = std.testing.allocator;
    const io = std.testing.io;
    const max_u64 = std.math.maxInt(u64);

    const sha = struct {
        fn of(s: []const u8) [32]u8 {
            var d: [32]u8 = undefined;
            std.crypto.hash.sha2.Sha256.hash(s, &d, .{});
            return d;
        }
    }.of;

    const root_env = try envs.Environment.create(a, io, null);
    defer root_env.destroy() catch unreachable;

    var dirs: [2]std.testing.TmpDir = .{ std.testing.tmpDir(.{}), std.testing.tmpDir(.{}) };
    defer for (&dirs) |*d| d.cleanup();
    const d0_path = try dirs[0].dir.realPathFileAlloc(io, ".", a);
    defer a.free(d0_path);
    const audit_path = try std.fmt.allocPrint(a, "{s}/reload_audit.jsonl", .{d0_path});
    defer a.free(audit_path);

    var art_schema = model_schema.Schema.init(a);
    defer art_schema.deinit();
    _ = try art_schema.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true });

    const domain: [16]u8 = @splat(0xA2);
    const initial_creds = [_]gw_config.Credential{
        .{ .client = "keep-user", .permissions = gw_config.Permissions.read_write, .token_sha256 = sha("keep-secret") },
        .{ .client = "revoke-user", .permissions = gw_config.Permissions.read_write, .token_sha256 = sha("revoke-secret") },
        .{ .client = "admin", .permissions = gw_config.Permissions.admin_all, .token_sha256 = sha("admin-secret") },
    };
    const voters = [_]t.NodeId{ 1, 2 };
    const shard_specs = [_]ShardSpec{
        .{ .shard_id = 101, .kind = "art", .range_first = 0, .range_last = max_u64, .voters = &voters, .schema = &art_schema },
    };
    const loopback0 = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
    const ingress_plan = ingress_mod.Plan{
        .listen = loopback0,
        .certificate = "testdata/client-tls/localhost.pem",
        .private_key = "testdata/client-tls/localhost-key.pem",
        .connections = 16,
        .call_budget = 16,
        .frame_bytes = 64 * 1024,
        .input_bytes = 256 * 1024,
        .response_bytes = 256 * 1024,
        .handshake_ns = 5 * std.time.ns_per_s,
        .drain_ns = 2 * std.time.ns_per_s,
        .certificate_bytes = 64 * 1024,
    };

    const HookState = struct {
        calls: std.atomic.Value(usize) = .init(0),
        creds: []const gw_config.Credential,
        fn onReload(ptr: *anyopaque, n: *ClusterNode, principal: []const u8) anyerror!@import("cluster_node.zig").ReloadReport {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            _ = self.calls.fetchAdd(1, .release);
            return n.reloadSecurity(.{
                .trigger = .admin_api,
                .principal = principal,
                .credentials = self.creds,
            });
        }
    };
    const rotated_creds = [_]gw_config.Credential{
        .{ .client = "keep-user", .permissions = gw_config.Permissions.read_only, .token_sha256 = sha("keep-secret") },
        .{ .client = "new-writer", .permissions = gw_config.Permissions.write_only, .token_sha256 = sha("new-writer-secret") },
        .{ .client = "admin", .permissions = gw_config.Permissions.admin_all, .token_sha256 = sha("admin-secret") },
    };
    var hook_state = HookState{ .creds = &rotated_creds };

    var nodes: [2]?*ClusterNode = .{ null, null };
    defer for (nodes) |maybe| if (maybe) |n| n.destroy();
    for (0..2) |i| {
        nodes[i] = try ClusterNode.create(root_env, dirs[i].dir, .{
            .domain = domain,
            .node_id = i + 1,
            .peer_listen = loopback0,
            .meta_voters = &voters,
            .shards = &shard_specs,
            .credentials = &initial_creds,
            .ingress = ingress_plan,
            .cpu_workers = 2,
            .data_heap_bytes = 24 * 1024 * 1024,
            .control_heap_bytes = 24 * 1024 * 1024,
            .native_heap_bytes = 24 * 1024 * 1024,
            .wal_segment_bytes = 64 * 1024,
            .body_part_bytes = 64 * 1024,
            .checkpoint_wal_bytes = 512 * 1024,
            .tick_ms = 10,
            .metrics_bind = if (i == 0) loopback0 else null,
            .audit_log_path = if (i == 0) audit_path else null,
            .admin_reload_hook = if (i == 0) .{ .context = &hook_state, .reload = HookState.onReload } else null,
        });
    }
    try nodes[0].?.addPeer(2, nodes[1].?.peerAddress());
    try nodes[1].?.addPeer(1, nodes[0].?.peerAddress());
    try nodes[0].?.awaitReady(10 * std.time.ns_per_s);
    try nodes[1].?.awaitReady(10 * std.time.ns_per_s);

    const n0 = nodes[0].?;
    const n1 = nodes[1].?;
    const port0 = n0.clientAddress().getPort();
    const maddr0 = n0.metricsAddress().?;

    const mkClient = struct {
        fn build(alloc: A, io_: std.Io, p: u16, dom: [16]u8, trust_file: [:0]const u8, token: []const u8) !*sdk.Client {
            const c = try sdk.Client.create(alloc, io_, .{
                .endpoint = .{ .host = "127.0.0.1", .port = p, .server_name = "localhost" },
                .trust = .{ .file = trust_file },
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

    const c_keep = try mkClient(a, io, port0, domain, "testdata/client-tls/localhost.pem", "keep-secret");
    defer {
        c_keep.close();
        c_keep.join() catch {};
        c_keep.destroy() catch {};
    }
    const c_revoke = try mkClient(a, io, port0, domain, "testdata/client-tls/localhost.pem", "revoke-secret");
    defer {
        c_revoke.close();
        c_revoke.join() catch {};
        c_revoke.destroy() catch {};
    }

    // Both clients succeed before reload.
    {
        const r1 = try c_keep.mutateJsonSync(.{ .domain = domain, .operation = .put, .key = .{ .kind = "art", .key = "pre-1" } }, "pre-keep-1", "{\"fields\":{\"title\":\"before reload\"}}", null);
        defer r1.release();
        try std.testing.expect(r1.value() == .mutation and r1.value().mutation == .applied);

        const r2 = try c_revoke.mutateJsonSync(.{ .domain = domain, .operation = .put, .key = .{ .kind = "art", .key = "pre-2" } }, "pre-rev-1", "{\"fields\":{\"title\":\"before revoke\"}}", null);
        defer r2.release();
        try std.testing.expect(r2.value() == .mutation and r2.value().mutation == .applied);
    }

    // Step A: Atomic rollback on invalid TLS path — live credentials MUST remain untouched!
    try std.testing.expectError(error.TlsCertificateFailed, n0.reloadSecurity(.{
        .trigger = .direct_api,
        .credentials = &rotated_creds,
        .ingress_tls = .{
            .certificate = "testdata/client-tls/does-not-exist.pem",
            .private_key = "testdata/client-tls/localhost-key.pem",
        },
    }));
    {
        const still_ok = try c_revoke.searchSync(.{ .kinds = &.{"art"}, .query = .match_all, .mode = .fresh, .limit = 5 }, null);
        defer still_ok.release();
        try std.testing.expect(still_ok.value() == .search and still_ok.value().search.count == 2);
    }

    // Step B: Zero-downtime atomic reload of Client TLS (`localhost-alt.pem`) + Credentials
    // (downgrades `keep-user` -> read_only, revokes `revoke-user`, adds `new-writer`).
    const rep = try n0.reloadSecurity(.{
        .trigger = .direct_api,
        .credentials = &rotated_creds,
        .ingress_tls = .{
            .certificate = "testdata/client-tls/localhost-alt.pem",
            .private_key = "testdata/client-tls/localhost-alt-key.pem",
            .certificate_bytes = 64 * 1024,
        },
    });
    try std.testing.expectEqual(@as(u64, 2), rep.credential_generation);
    try std.testing.expect(rep.reloaded_credentials and rep.reloaded_ingress_tls and !rep.reloaded_peer_tls);

    // Existing `c_keep` (connected with OLD `localhost.pem`!) stays alive with ZERO disconnect,
    // reads succeed immediately, and downgraded write is IMMEDIATELY forbidden!
    {
        const s = try c_keep.searchSync(.{ .kinds = &.{"art"}, .query = .match_all, .mode = .fresh, .limit = 5 }, null);
        defer s.release();
        try std.testing.expect(s.value() == .search and s.value().search.count == 2);

        const downgraded_put = try c_keep.mutateJsonSync(.{ .domain = domain, .operation = .put, .key = .{ .kind = "art", .key = "post-keep" } }, "post-keep-1", "{\"fields\":{\"title\":\"should forbid\"}}", null);
        defer downgraded_put.release();
        try std.testing.expect(downgraded_put.value() == .failure and downgraded_put.value().failure.code == .forbidden);
    }

    // Existing `c_revoke` is IMMEDIATELY blocked (either rejected `.unauthorized` or proactively disconnected)!
    {
        var req: ?*sdk.Request = try sdk.SearchBuilder.init(a).buildForClient(c_revoke);
        defer if (req) |r| r.release();
        const comp = try c_revoke.callSyncCompletion(&req, .{ .response_bytes = 16 * 1024, .deadline_ns = 1500 * std.time.ns_per_ms });
        switch (comp) {
            .result => |res| {
                defer res.release();
                try std.testing.expect(res.value() == .failure and res.value().failure.code == .unauthorized);
            },
            .transport => {}, // Proactively closed by server revocation sweep!
        }
        // New connection with revoked token fails cleanly!
        try std.testing.expect(std.meta.isError(mkClient(a, io, port0, domain, "testdata/client-tls/localhost-alt.pem", "revoke-secret")));
    }

    // New client trusting ONLY old `localhost.pem` MUST fail TLS verification after cert rotation!
    try std.testing.expect(std.meta.isError(mkClient(a, io, port0, domain, "testdata/client-tls/localhost.pem", "new-writer-secret")));

    // New client trusting rotated `localhost-alt.pem` with `new-writer-secret` connects and writes!
    const c_new = try mkClient(a, io, port0, domain, "testdata/client-tls/localhost-alt.pem", "new-writer-secret");
    defer {
        c_new.close();
        c_new.join() catch {};
        c_new.destroy() catch {};
    }
    {
        const wres = try c_new.mutateJsonSync(.{ .domain = domain, .operation = .put, .key = .{ .kind = "art", .key = "post-new-1" } }, "post-new-req-1", "{\"fields\":{\"title\":\"after tls rotation\"}}", null);
        defer wres.release();
        try std.testing.expect(wres.value() == .mutation and wres.value().mutation == .applied);
    }

    // Step C: Zero-downtime Peer mTLS rotation across Node 1 & Node 2!
    const peer_rpc_mod = @import("peer_rpc.zig");
    const alt_peer_tls = peer_rpc_mod.TlsConfig{
        .certificate = "testdata/client-tls/localhost-alt.pem",
        .private_key = "testdata/client-tls/localhost-alt-key.pem",
        .ca_certificate = "testdata/client-tls/localhost-alt.pem",
        .certificate_bytes = 64 * 1024,
    };
    try n0.reloadPeerTls(alt_peer_tls);
    try n1.reloadPeerTls(alt_peer_tls);
    // Force a fresh outbound mTLS redial on both nodes to prove the rotated peer CA/certs handshake!
    try n0.rpc.setPeer(2, n1.peerAddress());
    try n1.rpc.setPeer(1, n0.peerAddress());
    {
        const wres2 = try c_new.mutateJsonSync(.{ .domain = domain, .operation = .put, .key = .{ .kind = "art", .key = "post-peer-mtls-1" } }, "post-peer-mtls-req-1", "{\"fields\":{\"title\":\"after peer mtls rotation\"}}", null);
        defer wres2.release();
        try std.testing.expect(wres2.value() == .mutation and wres2.value().mutation == .applied);

        const s2 = try c_keep.searchSync(.{ .kinds = &.{"art"}, .query = .match_all, .mode = .fresh, .limit = 10 }, null);
        defer s2.release();
        try std.testing.expect(s2.value() == .search and s2.value().search.count == 4);
    }

    // Step D: Authenticated Loopback `POST /admin/reload`!
    {
        const r_unauth = try httpRequest(a, io, maddr0, "POST", "/admin/reload", "", "");
        defer {
            a.free(r_unauth.headers);
            a.free(r_unauth.body);
        }
        try std.testing.expectEqual(@as(u16, 401), r_unauth.status);

        const r_forbid = try httpRequest(a, io, maddr0, "POST", "/admin/reload", "Authorization: Bearer keep-secret\r\n", "");
        defer {
            a.free(r_forbid.headers);
            a.free(r_forbid.body);
        }
        try std.testing.expectEqual(@as(u16, 403), r_forbid.status);

        const r_ok = try httpRequest(a, io, maddr0, "POST", "/admin/reload", "Authorization: Bearer admin-secret\r\n", "");
        defer {
            a.free(r_ok.headers);
            a.free(r_ok.body);
        }
        try std.testing.expectEqual(@as(u16, 200), r_ok.status);
        try std.testing.expect(std.mem.indexOf(u8, r_ok.body, "\"status\":\"reloaded\"") != null);
        try std.testing.expectEqual(@as(usize, 1), hook_state.calls.load(.acquire));

        const r_metrics_post = try httpRequest(a, io, maddr0, "POST", "/metrics", "", "");
        defer {
            a.free(r_metrics_post.headers);
            a.free(r_metrics_post.body);
        }
        try std.testing.expectEqual(@as(u16, 405), r_metrics_post.status);
    }

    // Verify `reload_audit.jsonl` recorded failed & ok reloads + revocation + auth/access checks with 0 leaked secrets.
    nodes[0].?.audit.flush();
    const af = try dirs[0].dir.openFile(io, "reload_audit.jsonl", .{});
    defer af.close(io);
    const alen = std.math.cast(usize, try af.length(io)).?;
    const araw = try a.alloc(u8, alen);
    defer a.free(araw);
    _ = try af.readPositionalAll(io, araw, 0);
    try std.testing.expect(std.mem.indexOf(u8, araw, "admin-secret") == null);
    try std.testing.expect(std.mem.indexOf(u8, araw, "keep-secret") == null);
    try std.testing.expect(std.mem.indexOf(u8, araw, "\"event\":\"security_reload\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, araw, "\"outcome\":\"failed\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, araw, "\"trigger\":\"admin_api\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, araw, "\"event\":\"token_revoked\"") != null);
}

test "ClusterNode GA-SEC-1 live burnish serve SIGHUP zero-downtime TLS and credential reload" {
    const sdk = @import("../../client.zig");
    const a = std.testing.allocator;
    const io = std.testing.io;

    const sha = struct {
        fn of(s: []const u8) [32]u8 {
            var d: [32]u8 = undefined;
            std.crypto.hash.sha2.Sha256.hash(s, &d, .{});
            return d;
        }
    }.of;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const tmp_path = try tmp.dir.realPathFileAlloc(io, ".", a);
    defer a.free(tmp_path);

    const data_path = try std.fmt.allocPrint(a, "{s}/node-data", .{tmp_path});
    defer a.free(data_path);
    const audit_path = try std.fmt.allocPrint(a, "{s}/serve_audit.jsonl", .{tmp_path});
    defer a.free(audit_path);
    const cfg_path = try std.fmt.allocPrint(a, "{s}/serve.json", .{tmp_path});
    defer a.free(cfg_path);

    const writeConfig = struct {
        fn save(alloc: A, io_: std.Io, path: []const u8, data_dir: []const u8, audit_file: []const u8, cert: []const u8, key: []const u8, client_name: []const u8, digest: [32]u8) !void {
            var out: std.Io.Writer.Allocating = .init(alloc);
            defer out.deinit();
            const w = &out.writer;
            try w.print(
                \\{{
                \\  "directory": "{s}",
                \\  "audit_log_path": "{s}",
                \\  "cpu_workers": 2,
                \\  "data_heap_bytes": 25165824,
                \\  "control_heap_bytes": 25165824,
                \\  "native_heap_bytes": 25165824,
                \\  "sources": [
                \\    {{
                \\      "scope": 101,
                \\      "kind": "art",
                \\      "fields": [
                \\        {{"name": "title", "type": "text", "indexed": true, "stored": true}}
                \\      ]
                \\    }}
                \\  ],
                \\  "credentials": [
                \\    {{
                \\      "client": "{s}",
                \\      "permissions": {{"read": true, "write": true, "admin": true}},
                \\      "token_sha256": [
            , .{ data_dir, audit_file, client_name });
            for (digest, 0..) |b, bi| {
                if (bi != 0) try w.writeByte(',');
                try w.print("{d}", .{b});
            }
            try w.print(
                \\]
                \\    }}
                \\  ],
                \\  "ingress": {{
                \\    "listen": {{"ip4": {{"bytes": [127, 0, 0, 1], "port": 0}}}},
                \\    "certificate": "{s}",
                \\    "private_key": "{s}",
                \\    "connections": 8,
                \\    "call_budget": 8,
                \\    "frame_bytes": 65536,
                \\    "input_bytes": 262144,
                \\    "response_bytes": 262144,
                \\    "handshake_ns": 5000000000,
                \\    "drain_ns": 2000000000,
                \\    "certificate_bytes": 65536
                \\  }}
                \\}}
                \\
            , .{ cert, key });

            const tmp_cfg = try std.fmt.allocPrint(alloc, "{s}.tmp", .{path});
            defer alloc.free(tmp_cfg);
            const f = try std.Io.Dir.cwd().createFile(io_, tmp_cfg, .{ .truncate = true });
            try f.writePositionalAll(io_, out.written(), 0);
            f.close(io_);
            try std.Io.Dir.cwd().rename(tmp_cfg, std.Io.Dir.cwd(), path, io_);
        }
    }.save;

    try writeConfig(a, io, cfg_path, data_path, audit_path, "testdata/client-tls/localhost.pem", "testdata/client-tls/localhost-key.pem", "ops-v1", sha("sighup-tok-v1"));

    const argv = [_][]const u8{ "zig-out/bin/burnish", "serve", cfg_path };
    var child = try std.process.spawn(io, .{
        .argv = &argv,
        .stdin = .ignore,
        .stdout = .pipe,
        .stderr = .ignore,
    });
    var child_waited = false;
    defer if (!child_waited) child.kill(io);

    var line_buf: [256]u8 = undefined;
    var line_len: usize = 0;
    const stdout_fd = child.stdout.?.handle;
    while (line_len < line_buf.len) {
        const n = std.c.read(stdout_fd, line_buf[line_len .. line_len + 1].ptr, 1);
        if (n < 0) {
            if (std.posix.errno(n) == .INTR) continue;
            break;
        }
        if (n == 0) break;
        line_len += 1;
        if (line_buf[line_len - 1] == '\n') break;
    }
    const ready_line = std.mem.trimEnd(u8, line_buf[0..line_len], "\r\n");
    const marker = "native=127.0.0.1:";
    const mpos = std.mem.indexOf(u8, ready_line, marker) orelse return error.UnexpectedReadyLine;
    const after = ready_line[mpos + marker.len ..];
    const end_idx = std.mem.indexOfScalar(u8, after, ' ') orelse after.len;
    const port = try std.fmt.parseInt(u16, after[0..end_idx], 10);

    const domain: [16]u8 = @splat(1);
    const mkClient = struct {
        fn build(alloc: A, io_: std.Io, p: u16, dom: [16]u8, trust_file: [:0]const u8, token: []const u8) !*sdk.Client {
            const c = try sdk.Client.create(alloc, io_, .{
                .endpoint = .{ .host = "127.0.0.1", .port = p, .server_name = "localhost" },
                .trust = .{ .file = trust_file },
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

    // 1. Write a document with v1 cert + v1 token.
    {
        const c1 = try mkClient(a, io, port, domain, "testdata/client-tls/localhost.pem", "sighup-tok-v1");
        defer {
            c1.close();
            c1.join() catch {};
            c1.destroy() catch {};
        }
        const r = try c1.mutateJsonSync(.{ .domain = domain, .operation = .put, .key = .{ .kind = "art", .key = "hup-1" } }, "hup-req-1", "{\"fields\":{\"title\":\"survives sighup\"}}", null);
        defer r.release();
        try std.testing.expect(r.value() == .mutation and r.value().mutation == .applied);
    }

    // 2. Atomically rotate config to `localhost-alt.pem` + `sighup-tok-v2` and send `SIGHUP`!
    try writeConfig(a, io, cfg_path, data_path, audit_path, "testdata/client-tls/localhost-alt.pem", "testdata/client-tls/localhost-alt-key.pem", "ops-v2", sha("sighup-tok-v2"));
    try std.posix.kill(child.id.?, .HUP);

    // 3. Connect with rotated `localhost-alt.pem` + `sighup-tok-v2` and verify data survived zero-downtime!
    const deadline = std.Io.Clock.awake.now(io).nanoseconds + @as(i96, 5 * std.time.ns_per_s);
    var c2_opt: ?*sdk.Client = null;
    defer if (c2_opt) |c2| {
        c2.close();
        c2.join() catch {};
        c2.destroy() catch {};
    };
    while (std.Io.Clock.awake.now(io).nanoseconds < deadline) {
        if (mkClient(a, io, port, domain, "testdata/client-tls/localhost-alt.pem", "sighup-tok-v2")) |c2| {
            c2_opt = c2;
            break;
        } else |_| {
            try io.sleep(.fromMilliseconds(25), .awake);
        }
    }
    try std.testing.expect(c2_opt != null);
    {
        const s = try c2_opt.?.searchSync(.{ .kinds = &.{"art"}, .query = .match_all, .mode = .fresh, .limit = 5 }, null);
        defer s.release();
        try std.testing.expect(s.value() == .search and s.value().search.count == 1);
        try std.testing.expectEqualStrings("hup-1", s.value().search.hits[0].key);
    }
    // Old v1 token is now rejected!
    try std.testing.expect(std.meta.isError(mkClient(a, io, port, domain, "testdata/client-tls/localhost-alt.pem", "sighup-tok-v1")));

    // 3b. Simulate `logrotate` renaming `serve_audit.jsonl` -> `serve_audit.jsonl.1` while live,
    //     send `SIGHUP` to trigger `AuditLog.reopen()`, and verify new `serve_audit.jsonl` is created (`0o600`)!
    try tmp.dir.rename("serve_audit.jsonl", tmp.dir, "serve_audit.jsonl.1", io);
    try std.posix.kill(child.id.?, .HUP);
    {
        var reopened = false;
        for (0..80) |_| {
            if (tmp.dir.openFile(io, "serve_audit.jsonl", .{})) |rf| {
                const rlen = try rf.length(io);
                rf.close(io);
                if (rlen > 0) {
                    reopened = true;
                    break;
                }
            } else |_| {}
            try io.sleep(.fromMilliseconds(25), .awake);
        }
        try std.testing.expect(reopened);
    }

    try std.posix.kill(child.id.?, .TERM);
    const term = try child.wait(io);
    child_waited = true;
    try std.testing.expect(term.success());

    // 4. Verify `serve_audit.jsonl` logged the `sighup` reload cleanly!
    const af = try tmp.dir.openFile(io, "serve_audit.jsonl", .{});
    defer af.close(io);
    const alen = std.math.cast(usize, try af.length(io)).?;
    const araw = try a.alloc(u8, alen);
    defer a.free(araw);
    _ = try af.readPositionalAll(io, araw, 0);
    try std.testing.expect(std.mem.indexOf(u8, araw, "\"event\":\"security_reload\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, araw, "\"trigger\":\"sighup\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, araw, "\"outcome\":\"ok\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, araw, "sighup-tok-v1") == null);
    try std.testing.expect(std.mem.indexOf(u8, araw, "sighup-tok-v2") == null);
}

test "ClusterNode GA-SEC-1 ingest session ownership persists across nodes and restarts (Meta-Raft H-1)" {
    const sdk = @import("../../client.zig");
    const a = std.testing.allocator;
    const io = std.testing.io;
    const max_u64 = std.math.maxInt(u64);

    const sha = struct {
        fn of(s: []const u8) [32]u8 {
            var d: [32]u8 = undefined;
            std.crypto.hash.sha2.Sha256.hash(s, &d, .{});
            return d;
        }
    }.of;

    const root_env = try envs.Environment.create(a, io, null);
    defer root_env.destroy() catch unreachable;

    var dirs: [2]std.testing.TmpDir = .{ std.testing.tmpDir(.{}), std.testing.tmpDir(.{}) };
    defer for (&dirs) |*d| d.cleanup();

    var art_schema = model_schema.Schema.init(a);
    defer art_schema.deinit();
    _ = try art_schema.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true });

    const domain: [16]u8 = @splat(0xA3);
    const creds = [_]gw_config.Credential{
        .{ .client = "writer-a", .permissions = gw_config.Permissions.write_only, .token_sha256 = sha("tok-wa") },
        .{ .client = "writer-b", .permissions = gw_config.Permissions.write_only, .token_sha256 = sha("tok-wb") },
        .{ .client = "admin", .permissions = gw_config.Permissions.admin_all, .token_sha256 = sha("tok-adm") },
    };
    const voters = [_]t.NodeId{ 1, 2 };
    const shard_specs = [_]ShardSpec{
        .{ .shard_id = 101, .kind = "art", .range_first = 0, .range_last = max_u64, .voters = &voters, .schema = &art_schema },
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

    const mkClient = struct {
        fn build(alloc: A, io_: std.Io, p: u16, dom: [16]u8, token: []const u8) !*sdk.Client {
            const c = try sdk.Client.create(alloc, io_, .{
                .endpoint = .{ .host = "127.0.0.1", .port = p, .server_name = "localhost" },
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
    }.build;

    const ing_id: wire.ingestion.Id = @splat(0x91);

    // Phase 1: 2-node cluster — `writer-a` opens ingest session on Node 1;
    // `writer-b` on Node 2 MUST get `.forbidden` on `get_ingest` and `begin_ingest` (no cross-node hijack!).
    {
        var nodes: [2]?*ClusterNode = .{ null, null };
        defer for (nodes) |maybe| if (maybe) |n| n.destroy();
        for (0..2) |i| {
            nodes[i] = try ClusterNode.create(root_env, dirs[i].dir, .{
                .domain = domain,
                .node_id = i + 1,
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
        }
        try nodes[0].?.addPeer(2, nodes[1].?.peerAddress());
        try nodes[1].?.addPeer(1, nodes[0].?.peerAddress());
        try nodes[0].?.awaitReady(10 * std.time.ns_per_s);
        try nodes[1].?.awaitReady(10 * std.time.ns_per_s);

        const c_wa = try mkClient(a, io, nodes[0].?.clientAddress().getPort(), domain, "tok-wa");
        defer {
            c_wa.close();
            c_wa.join() catch {};
            c_wa.destroy() catch {};
        }
        const c_wb_n2 = try mkClient(a, io, nodes[1].?.clientAddress().getPort(), domain, "tok-wb");
        defer {
            c_wb_n2.close();
            c_wb_n2.join() catch {};
            c_wb_n2.destroy() catch {};
        }
        const c_adm_n2 = try mkClient(a, io, nodes[1].?.clientAddress().getPort(), domain, "tok-adm");
        defer {
            c_adm_n2.close();
            c_adm_n2.join() catch {};
            c_adm_n2.destroy() catch {};
        }

        const beg = try c_wa.ingestSync(.{ .begin = .{ .id = ing_id, .kinds = &.{"art"} } }, null);
        defer beg.release();
        try std.testing.expect(beg.value() == .ingest);

        // Wait for Group 0 Meta-Raft replication to land `ing_id` on Node 2.
        const rep_dl = std.Io.Clock.awake.now(io).nanoseconds + @as(i96, 5 * std.time.ns_per_s);
        while (std.Io.Clock.awake.now(io).nanoseconds < rep_dl) {
            nodes[1].?.raft_lock.lockUncancelable(io);
            const has_meta = nodes[1].?.meta.ingest_sessions.contains(ing_id);
            nodes[1].?.raft_lock.unlock(io);
            if (has_meta) break;
            try io.sleep(.fromMilliseconds(15), .awake);
        }

        // Cross-node `get_ingest` and `begin_ingest` hijack by `writer-b` on Node 2 MUST return `.forbidden`!
        const wb_get = try c_wb_n2.ingestSync(.{ .get = .{ .id = ing_id, .from = 0 } }, null);
        defer wb_get.release();
        try std.testing.expect(wb_get.value() == .failure and wb_get.value().failure.code == .forbidden);

        const wb_hijack = try c_wb_n2.ingestSync(.{ .begin = .{ .id = ing_id, .kinds = &.{"art"} } }, null);
        defer wb_hijack.release();
        try std.testing.expect(wb_hijack.value() == .failure and wb_hijack.value().failure.code == .forbidden);

        // Unscoped `admin` CAN inspect via `get_ingest` on Node 2.
        const adm_get = try c_adm_n2.ingestSync(.{ .get = .{ .id = ing_id, .from = 0 } }, null);
        defer adm_get.release();
        try std.testing.expect(adm_get.value() == .ingest);

        // Force Meta checkpoint before warm restart so both Meta WAL and `meta.ckpt` snapshot codec are tested.
        try nodes[0].?.checkpointAllLocalShards();
        try nodes[1].?.checkpointAllLocalShards();
    }

    // Phase 2: Warm restart both nodes — ownership MUST survive restart (`has_owner == true` preserved)!
    {
        var nodes: [2]?*ClusterNode = .{ null, null };
        defer for (nodes) |maybe| if (maybe) |n| n.destroy();
        for (0..2) |i| {
            nodes[i] = try ClusterNode.create(root_env, dirs[i].dir, .{
                .domain = domain,
                .node_id = i + 1,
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
        }
        try nodes[0].?.addPeer(2, nodes[1].?.peerAddress());
        try nodes[1].?.addPeer(1, nodes[0].?.peerAddress());
        try nodes[0].?.awaitReady(10 * std.time.ns_per_s);
        try nodes[1].?.awaitReady(10 * std.time.ns_per_s);

        const c_wa = try mkClient(a, io, nodes[0].?.clientAddress().getPort(), domain, "tok-wa");
        defer {
            c_wa.close();
            c_wa.join() catch {};
            c_wa.destroy() catch {};
        }
        const c_wb = try mkClient(a, io, nodes[0].?.clientAddress().getPort(), domain, "tok-wb");
        defer {
            c_wb.close();
            c_wb.join() catch {};
            c_wb.destroy() catch {};
        }

        // Post-restart: `writer-b` STILL cannot inspect, hijack, or cancel `writer-a`'s session!
        const wb_get2 = try c_wb.ingestSync(.{ .get = .{ .id = ing_id, .from = 0 } }, null);
        defer wb_get2.release();
        try std.testing.expect(wb_get2.value() == .failure and wb_get2.value().failure.code == .forbidden);

        const wb_can2 = try c_wb.ingestSync(.{ .cancel = .{ .id = ing_id, .epoch = 1 } }, null);
        defer wb_can2.release();
        try std.testing.expect(wb_can2.value() == .failure and wb_can2.value().failure.code == .forbidden);

        // Owner `writer-a` CAN still inspect and cleanly cancel its recovered session!
        const wa_get2 = try c_wa.ingestSync(.{ .get = .{ .id = ing_id, .from = 0 } }, null);
        defer wa_get2.release();
        try std.testing.expect(wa_get2.value() == .ingest);

        const wa_can2 = try c_wa.ingestSync(.{ .cancel = .{ .id = ing_id, .epoch = 1 } }, null);
        defer wa_can2.release();
        try std.testing.expect(wa_can2.value() == .ingest and wa_can2.value().ingest.phase == .cancelled);
    }
}

test "ZS-328 live burnish serve boots from burnish.yaml (empty cluster), serves SDK/metrics, and hot-reloads on SIGHUP" {
    const sdk = @import("../../client.zig");
    const serve_mod = @import("../../cli/serve.zig");
    const yaml_cfg = @import("../../cli/yaml_config.zig");
    const a = std.testing.allocator;
    const io = std.testing.io;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const tmp_path = try tmp.dir.realPathFileAlloc(io, ".", a);
    defer a.free(tmp_path);

    const data_path = try std.fmt.allocPrint(a, "{s}/yaml-data", .{tmp_path});
    defer a.free(data_path);
    const cfg_path = try std.fmt.allocPrint(a, "{s}/burnish.yaml", .{tmp_path});
    defer a.free(cfg_path);

    const writeYaml = struct {
        fn save(alloc: A, io_: std.Io, path: []const u8, data_dir: []const u8, tok: []const u8) !void {
            var out: std.Io.Writer.Allocating = .init(alloc);
            defer out.deinit();
            try out.writer.print(
                \\cluster:
                \\  name: yaml-e2e
                \\node:
                \\  id: 1
                \\  data_dir: "{s}"
                \\network:
                \\  native: "127.0.0.1:0"
                \\  peer: "127.0.0.1:0"
                \\  metrics: "127.0.0.1:0"
                \\resources:
                \\  cpu_workers: 2
                \\  memory_limit: 96Mi
                \\  disk_limit: 512Mi
                \\security:
                \\  tls:
                \\    cert: testdata/client-tls/localhost.pem
                \\    key: testdata/client-tls/localhost-key.pem
                \\  credentials:
                \\    - client: ops
                \\      token: "{s}"
                \\      permissions:
                \\        read: true
                \\        write: true
                \\        admin: true
                \\
            , .{ data_dir, tok });
            const tmp_cfg = try std.fmt.allocPrint(alloc, "{s}.tmp", .{path});
            defer alloc.free(tmp_cfg);
            const f = try std.Io.Dir.cwd().createFile(io_, tmp_cfg, .{ .truncate = true });
            try f.writePositionalAll(io_, out.written(), 0);
            f.close(io_);
            try std.Io.Dir.cwd().rename(tmp_cfg, std.Io.Dir.cwd(), path, io_);
        }
    }.save;

    try writeYaml(a, io, cfg_path, data_path, "yaml-secret-v1");

    // 1. Verify `--admission-plan` works cleanly on `burnish.yaml`.
    {
        var plan_out: std.Io.Writer.Allocating = .init(a);
        defer plan_out.deinit();
        const plan_args = [_][]const u8{ cfg_path, "--admission-plan" };
        try serve_mod.run(a, io, &plan_args, &.{}, &plan_out.writer, .stdout());
        try std.testing.expect(std.mem.indexOf(u8, plan_out.written(), "\"architecture\":\"unified_multiraft_hlc\"") != null);
    }

    // 2. Spawn live `burnish serve burnish.yaml` with 0 collections.
    const argv = [_][]const u8{ "zig-out/bin/burnish", "serve", cfg_path };
    var child = try std.process.spawn(io, .{
        .argv = &argv,
        .stdin = .ignore,
        .stdout = .pipe,
        .stderr = .ignore,
    });
    var child_waited = false;
    defer if (!child_waited) child.kill(io);

    var line_buf: [256]u8 = undefined;
    var line_len: usize = 0;
    const stdout_fd = child.stdout.?.handle;
    while (line_len < line_buf.len) {
        const n = std.c.read(stdout_fd, line_buf[line_len .. line_len + 1].ptr, 1);
        if (n < 0) {
            if (std.posix.errno(n) == .INTR) continue;
            break;
        }
        if (n == 0) break;
        line_len += 1;
        if (line_buf[line_len - 1] == '\n') break;
    }
    const ready_line = std.mem.trimEnd(u8, line_buf[0..line_len], "\r\n");
    const marker = "native=127.0.0.1:";
    const mpos = std.mem.indexOf(u8, ready_line, marker) orelse return error.UnexpectedReadyLine;
    const after = ready_line[mpos + marker.len ..];
    const end_idx = std.mem.indexOfScalar(u8, after, ' ') orelse after.len;
    const port = try std.fmt.parseInt(u16, after[0..end_idx], 10);
    try std.testing.expect(std.mem.indexOf(u8, ready_line, "metrics=127.0.0.1:") != null);

    const domain = yaml_cfg.deriveClusterDomain("yaml-e2e");
    const mkClient = struct {
        fn build(alloc: A, io_: std.Io, p: u16, dom: [16]u8, token: []const u8) !*sdk.Client {
            const c = try sdk.Client.create(alloc, io_, .{
                .endpoint = .{ .host = "127.0.0.1", .port = p, .server_name = "localhost" },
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

    // 3. Verify empty-cluster routes & wildcard search over TLS SDK.
    {
        const c1 = try mkClient(a, io, port, domain, "yaml-secret-v1");
        defer {
            c1.close();
            c1.join() catch {};
            c1.destroy() catch {};
        }
        const rr = try c1.routesSync(null, null);
        defer rr.release();
        try std.testing.expect(rr.value() == .routes and rr.value().routes.routes.len == 0);

        const sr = try c1.searchSync(.{ .kinds = null, .query = .match_all, .mode = .fresh, .limit = 10 }, null);
        defer sr.release();
        try std.testing.expect(sr.value() == .search and sr.value().search.count == 0 and sr.value().search.hits.len == 0);
    }

    // 4. Rotate `burnish.yaml` token and send `SIGHUP` -> zero-downtime YAML reload!
    try writeYaml(a, io, cfg_path, data_path, "yaml-secret-v2");
    try std.posix.kill(child.id.?, .HUP);

    const deadline = std.Io.Clock.awake.now(io).nanoseconds + @as(i96, 5 * std.time.ns_per_s);
    var c2_opt: ?*sdk.Client = null;
    defer if (c2_opt) |c2| {
        c2.close();
        c2.join() catch {};
        c2.destroy() catch {};
    };
    while (std.Io.Clock.awake.now(io).nanoseconds < deadline) {
        if (mkClient(a, io, port, domain, "yaml-secret-v2")) |c2| {
            c2_opt = c2;
            break;
        } else |_| {
            try io.sleep(.fromMilliseconds(25), .awake);
        }
    }
    try std.testing.expect(c2_opt != null);
    try std.testing.expect(std.meta.isError(mkClient(a, io, port, domain, "yaml-secret-v1")));

    try std.posix.kill(child.id.?, .TERM);
    const term = try child.wait(io);
    child_waited = true;
    try std.testing.expect(term.success());
}

