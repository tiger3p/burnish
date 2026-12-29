//! Live Multi-Node Unified Multi-Raft `ClusterNode` Benchmark & Crash-Failover Verifier.
//!
//! Spins up REAL `ClusterNode` servers (full TLS Ingress + PeerRpc + RaftHost Per-Shard
//! Multi-Raft + SharedWal BRWAL005 + BodyStore BRBODY02 + HLC + ShardWorker + HlcQuery)
//! over real loopback TCP sockets and drives live TLS Client SDK `PUT` / `PATCH` / `SEARCH(.fresh)`:
//!   1. 4-node / 4-shard / RF=3 cluster (EXACTLY 12 mounted shard groups, 0 learners!):
//!      - Serial single-document PATCH latency (p50 / p95 / p99 / mean ms)
//!      - 4-way & 16-way multi-client concurrent PUT+PATCH throughput (group commit fsyncs/op!)
//!      - Live `.fresh` distributed 2-phase BM25 SEARCH verifying exact count across all 4 shards
//!   2. 10-node / 10-shard / RF=3 cluster (EXACTLY 30 mounted shard groups — NOT 100! 0 learners!):
//!      - 10-way & 40-way multi-client concurrent PUT+PATCH throughput (real 4 -> 10 node scaling!)
//!      - Live `.fresh` distributed SEARCH verifying exact count across all 10 shards
//!   3. Live crash failover + O(1) Warm Restart + `BRSHDSB1` shard snapshot rebalance:
//!      - Kills shard 101's leader `ClusterNode`, measures 2-of-3 quorum failover latency,
//!        verifies live writes continue during outage, restarts crashed node from disk,
//!        verifies live `.fresh` SEARCH 100% match + dynamic `BRSHDSB1` rebalance!
const std = @import("std");
const product = @import("burnish_product").product;
const cluster = product.cluster_node;
const ClusterNode = cluster.ClusterNode;
const gw_config = product.gateway_config;
const envs = product.environment;
const sdk = product.client;
const model = product.core_schema;
const identity_mod = product.source_identity;
const t = product.records;
const raft_host = product.raft_host;

fn tokenHash() [32]u8 {
    @setEvalBranchQuota(10_000);
    var out: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash("test-secret", &out, .{});
    return out;
}

const domain_id: [16]u8 = @splat(0x42);

fn connectSdk(a: std.mem.Allocator, io: std.Io, node: *ClusterNode) !*sdk.Client {
    const c = try sdk.Client.create(a, io, .{
        .endpoint = .{
            .host = "127.0.0.1",
            .port = node.clientAddress().getPort(),
            .server_name = "localhost",
        },
        .trust = .{ .file = "testdata/client-tls/localhost.pem" },
        .credential = "test-secret",
        .expected_domain = domain_id,
        .expected_client = "api-client",
        .heap_bytes = 8 << 20,
        .active_calls = 4,
        .frame_bytes = 64 * 1024,
        .worker_count = 1,
        .stack_bytes = try sdk.Client.stackBytes(1),
        .handshake_ns = 5 * std.time.ns_per_s,
        .drain_ns = 5 * std.time.ns_per_s,
        .certificate_bytes = 16 * 1024,
    });
    errdefer {
        c.close();
        c.join() catch {};
        c.destroy() catch {};
    }
    try c.awaitReady();
    return c;
}

fn closeSdk(c: *sdk.Client) void {
    c.close();
    c.join() catch {};
    c.destroy() catch {};
}

fn exchangeSdk(io: std.Io, c: *sdk.Client, req: *?*sdk.Request) !*sdk.Result {
    const Ctx = struct {
        io: std.Io,
        result: ?*sdk.Result = null,
        failure: ?anyerror = null,
        done: std.Io.Event = .unset,
        fn completed(ptr: *anyopaque, val: sdk.Completion) void {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            switch (val) {
                .result => |r| self.result = r,
                .transport => |f| self.failure = f.cause,
            }
        }
        fn closed(ptr: *anyopaque, _: sdk.Ticket) void {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            self.done.set(self.io);
        }
    };
    var ctx = Ctx{ .io = io };
    _ = try c.submit(req, .{ .response_bytes = 512 * 1024, .deadline_ns = 20 * std.time.ns_per_s }, .{
        .context = &ctx,
        .completed = Ctx.completed,
        .closed = Ctx.closed,
    });
    ctx.done.waitUncancelable(io);
    if (ctx.failure) |err| return err;
    return ctx.result.?;
}

fn sdkMutate(
    a: std.mem.Allocator,
    io: std.Io,
    c: *sdk.Client,
    op: sdk.protocol.types.Operation,
    key: []const u8,
    req_id: []const u8,
    body_json: []const u8,
) !void {
    var doc = try sdk.protocol.json.Document.parse(a, body_json, .{ .nodes = body_json.len + 16, .depth = 16 });
    defer doc.deinit();
    var req: ?*sdk.Request = try sdk.Request.mutation(
        c.environment(),
        .{ .domain = domain_id, .operation = op, .key = .{ .kind = "item", .key = key } },
        req_id,
        &doc.value,
        256 * 1024,
        .{ .nodes = body_json.len + 16, .depth = 16 },
    );
    defer if (req) |r| r.release();
    const res = try exchangeSdk(io, c, &req);
    defer res.release();
    if (res.value() != .mutation or res.value().mutation != .applied) {
        std.debug.print("mutation failed key={s} id={s}: {any}\n", .{ key, req_id, res.value() });
        return error.MutationNotApplied;
    }
}

fn sdkSearchCount(io: std.Io, c: *sdk.Client, mode: @FieldType(sdk.protocol.types.Search, "mode")) !u64 {
    var req: ?*sdk.Request = try sdk.Request.search(c.environment(), .{ .query = .match_all, .mode = mode, .limit = 10 }, 256 * 1024);
    defer if (req) |r| r.release();
    const res = try exchangeSdk(io, c, &req);
    defer res.release();
    if (res.value() != .search) {
        std.debug.print("search failed: {any}\n", .{res.value()});
        return error.SearchFailed;
    }
    return res.value().search.count;
}

fn shardRange(index: usize, count: usize) struct { first: u64, last: u64 } {
    const step: u64 = std.math.maxInt(u64) / count;
    const first: u64 = if (index == 0) 0 else @as(u64, @intCast(index)) * step + 1;
    const last: u64 = if (index + 1 == count) std.math.maxInt(u64) else @as(u64, @intCast(index + 1)) * step;
    return .{ .first = first, .last = last };
}

fn findKeysForShard(a: std.mem.Allocator, shard_idx: usize, shard_count: usize, want: usize, prefix: []const u8) ![][]u8 {
    const range = shardRange(shard_idx, shard_count);
    var out: std.ArrayList([]u8) = .empty;
    errdefer {
        for (out.items) |k| a.free(k);
        out.deinit(a);
    }
    var ordinal: usize = 0;
    while (out.items.len < want) : (ordinal += 1) {
        const key = try std.fmt.allocPrint(a, "{s}-{d}-{d}", .{ prefix, shard_idx, ordinal });
        const digest = try identity_mod.entityDigest(.{ .kind = "item", .key = key });
        const value = std.mem.readInt(u64, digest[0..8], .big);
        if (value >= range.first and value <= range.last) {
            try out.append(a, key);
        } else {
            a.free(key);
        }
    }
    return out.toOwnedSlice(a);
}

const LiveCluster = struct {
    a: std.mem.Allocator,
    io: std.Io,
    env: *envs.Environment,
    root_dir: std.Io.Dir,
    root_path: []const u8,
    schema: model.Schema,
    n: usize,
    nodes: []?*ClusterNode,
    node_dirs: []std.Io.Dir,
    meta_voters: [3]t.NodeId,
    shard_voters: [][3]t.NodeId,
    specs: []cluster.ShardSpec,
    creds: [1]gw_config.Credential,

    fn create(a: std.mem.Allocator, io: std.Io, n: usize, tag: []const u8) !*LiveCluster {
        const self = try a.create(LiveCluster);
        errdefer a.destroy(self);

        const env = try envs.Environment.create(a, io, null);
        errdefer env.destroy() catch {};

        var path_buf: [128]u8 = undefined;
        const root_path = try std.fmt.bufPrint(&path_buf, ".work/live-multiraft-{s}-{d}", .{ tag, n });
        const root_path_owned = try a.dupe(u8, root_path);
        errdefer a.free(root_path_owned);

        std.Io.Dir.cwd().deleteTree(io, root_path_owned) catch {};
        var root_dir = try std.Io.Dir.cwd().createDirPathOpen(io, root_path_owned, .{});
        errdefer std.Io.Dir.cwd().deleteTree(io, root_path_owned) catch {};
        errdefer root_dir.close(io);

        var schema = model.Schema.init(a);
        errdefer schema.deinit();
        _ = try schema.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true });
        _ = try schema.addField(.{ .name = "seq", .type = .u64, .indexed = false, .stored = true, .fast = true });

        const nodes = try a.alloc(?*ClusterNode, n);
        @memset(nodes, null);
        errdefer a.free(nodes);
        const node_dirs = try a.alloc(std.Io.Dir, n);
        errdefer a.free(node_dirs);
        const shard_voters = try a.alloc([3]t.NodeId, n);
        errdefer a.free(shard_voters);
        const specs = try a.alloc(cluster.ShardSpec, n);
        errdefer a.free(specs);

        // Exact RF=3 ring placement: Shard (101+i) owned ONLY by voters {i+1, (i+1)%n+1, (i+2)%n+1} sorted!
        for (0..n) |i| {
            var v = [3]t.NodeId{
                @intCast(i + 1),
                @intCast(((i + 1) % n) + 1),
                @intCast(((i + 2) % n) + 1),
            };
            std.mem.sort(t.NodeId, &v, {}, std.sort.asc(t.NodeId));
            shard_voters[i] = v;
            const r = shardRange(i, n);
            specs[i] = .{
                .shard_id = 101 + @as(u64, @intCast(i)),
                .kind = "item",
                .range_first = r.first,
                .range_last = r.last,
                .voters = &shard_voters[i],
                .schema = undefined, // filled after self.*
            };
        }

        self.* = .{
            .a = a,
            .io = io,
            .env = env,
            .root_dir = root_dir,
            .root_path = root_path_owned,
            .schema = schema,
            .n = n,
            .nodes = nodes,
            .node_dirs = node_dirs,
            .meta_voters = .{ 1, 2, 3 },
            .shard_voters = shard_voters,
            .specs = specs,
            .creds = .{.{ .client = "api-client", .token_sha256 = tokenHash(), .management = true }},
        };
        for (self.specs) |*sp| sp.schema = &self.schema;

        var opened_dirs: usize = 0;
        errdefer for (self.node_dirs[0..opened_dirs]) |*d| d.close(io);
        errdefer for (0..n) |i| self.killNode(i);

        for (0..n) |i| {
            var dname: [32]u8 = undefined;
            const sub = try std.fmt.bufPrint(&dname, "node-{d}", .{i + 1});
            self.node_dirs[i] = try self.root_dir.createDirPathOpen(io, sub, .{});
            opened_dirs += 1;
            try self.startNode(i);
        }

        // Wire PeerRpc mesh across all N nodes.
        for (0..n) |i| {
            for (0..n) |j| {
                if (i == j) continue;
                try self.nodes[i].?.addPeer(j + 1, self.nodes[j].?.peerAddress());
            }
        }
        for (0..n) |i| {
            try self.nodes[i].?.awaitReady(15 * std.time.ns_per_s);
        }
        return self;
    }

    fn startNode(self: *LiveCluster, idx: usize) !void {
        const loopback0 = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
        const node = try ClusterNode.create(self.env, self.node_dirs[idx], .{
            .domain = domain_id,
            .node_id = @intCast(idx + 1),
            .peer_listen = loopback0,
            .meta_voters = &self.meta_voters,
            .shards = self.specs,
            .credentials = &self.creds,
            .ingress = .{
                .listen = loopback0,
                .connections = 32,
                .call_budget = 64,
                .frame_bytes = 64 * 1024,
                .input_bytes = 1024 * 1024,
                .response_bytes = 1024 * 1024,
                .handshake_ns = 5 * std.time.ns_per_s,
                .drain_ns = 2 * std.time.ns_per_s,
                .certificate = "testdata/client-tls/localhost.pem",
                .private_key = "testdata/client-tls/localhost-key.pem",
                .certificate_bytes = 16 * 1024,
            },
            .cpu_workers = 2,
            .data_heap_bytes = 64 * 1024 * 1024,
            .control_heap_bytes = 64 * 1024 * 1024,
            .native_heap_bytes = 64 * 1024 * 1024,
            .wal_segment_bytes = 8 * 1024 * 1024,
            .body_part_bytes = 8 * 1024 * 1024,
            .checkpoint_wal_bytes = 32 * 1024 * 1024,
            .tick_ms = 10,
        });
        self.nodes[idx] = node;
    }

    fn killNode(self: *LiveCluster, idx: usize) void {
        if (self.nodes[idx]) |node| {
            node.destroy();
            self.nodes[idx] = null;
        }
    }

    fn restartNode(self: *LiveCluster, idx: usize) !void {
        try self.startNode(idx);
        for (0..self.n) |j| {
            if (j == idx) continue;
            if (self.nodes[j]) |peer| {
                try self.nodes[idx].?.addPeer(j + 1, peer.peerAddress());
                try peer.addPeer(idx + 1, self.nodes[idx].?.peerAddress());
            }
        }
        try self.nodes[idx].?.awaitReady(15 * std.time.ns_per_s);
    }

    fn totalMountedShardGroups(self: *LiveCluster) usize {
        var total: usize = 0;
        for (self.nodes) |maybe| if (maybe) |n| {
            total += n.metrics().mounted_shard_groups;
        };
        return total;
    }

    fn totalWalFsyncs(self: *LiveCluster) u64 {
        var total: u64 = 0;
        for (self.nodes) |maybe| if (maybe) |n| {
            total += n.metrics().shared_wal_fsyncs;
        };
        return total;
    }

    fn totalShardProposals(self: *LiveCluster) u64 {
        var total: u64 = 0;
        for (self.nodes) |maybe| if (maybe) |n| {
            total += n.metrics().shard_proposals;
        };
        return total;
    }

    fn totalMetaProposals(self: *LiveCluster) u64 {
        var total: u64 = 0;
        for (self.nodes) |maybe| if (maybe) |n| {
            total += n.metrics().meta_proposals;
        };
        return total;
    }

    fn destroy(self: *LiveCluster) void {
        for (0..self.n) |i| self.killNode(i);
        for (self.node_dirs) |*d| d.close(self.io);
        self.root_dir.close(self.io);
        std.Io.Dir.cwd().deleteTree(self.io, self.root_path) catch {};
        self.a.free(self.root_path);
        self.schema.deinit();
        self.a.free(self.specs);
        self.a.free(self.shard_voters);
        self.a.free(self.node_dirs);
        self.a.free(self.nodes);
        self.env.destroy() catch {};
        self.a.destroy(self);
    }
};

fn runParallelWorkload(
    a: std.mem.Allocator,
    io: std.Io,
    cl: *LiveCluster,
    clients_per_shard: usize,
    ops_per_client: usize,
    prefix: []const u8,
) !struct { total_ops: usize, elapsed_ms: f64, ops_per_sec: f64, p50_ms: f64, p95_ms: f64, fsyncs_delta: u64 } {
    const total_clients = cl.n * clients_per_shard;
    const WorkerCtx = struct {
        a: std.mem.Allocator,
        io: std.Io,
        node: *ClusterNode,
        keys: [][]u8,
        prefix: []const u8,
        worker_id: usize,
        latencies_us: []u64,
        err: ?anyerror = null,

        fn run(ctx: *@This()) void {
            const c = connectSdk(ctx.a, ctx.io, ctx.node) catch |e| {
                ctx.err = e;
                return;
            };
            defer closeSdk(c);
            for (ctx.keys, 0..) |key, i| {
                var rid_buf: [64]u8 = undefined;
                const rid = std.fmt.bufPrint(&rid_buf, "{s}-w{d}-{d}", .{ ctx.prefix, ctx.worker_id, i }) catch unreachable;
                var body_buf: [128]u8 = undefined;
                const body = std.fmt.bufPrint(&body_buf, "{{\"fields\":{{\"title\":\"multiraft item {d}\",\"seq\":{d}}}}}", .{ i, i }) catch unreachable;
                const t0 = std.Io.Clock.awake.now(ctx.io).nanoseconds;
                sdkMutate(ctx.a, ctx.io, c, .put, key, rid, body) catch |e| {
                    ctx.err = e;
                    return;
                };
                const t1 = std.Io.Clock.awake.now(ctx.io).nanoseconds;
                ctx.latencies_us[i] = @intCast(@divTrunc(t1 - t0, 1000));
            }
        }
    };

    const workers = try a.alloc(WorkerCtx, total_clients);
    defer a.free(workers);
    const threads = try a.alloc(std.Thread, total_clients);
    defer a.free(threads);

    var alloc_keys = try a.alloc([][]u8, total_clients);
    @memset(alloc_keys, &.{});
    defer {
        for (alloc_keys) |ks| {
            for (ks) |k| a.free(k);
            a.free(ks);
        }
        a.free(alloc_keys);
    }
    const all_lats = try a.alloc(u64, total_clients * ops_per_client);
    defer a.free(all_lats);

    for (0..cl.n) |s| {
        for (0..clients_per_shard) |cidx| {
            const wid = s * clients_per_shard + cidx;
            var pbuf: [64]u8 = undefined;
            const p = try std.fmt.bufPrint(&pbuf, "{s}-c{d}", .{ prefix, cidx });
            alloc_keys[wid] = try findKeysForShard(a, s, cl.n, ops_per_client, p);
            workers[wid] = .{
                .a = a,
                .io = io,
                .node = cl.nodes[s].?,
                .keys = alloc_keys[wid],
                .prefix = prefix,
                .worker_id = wid,
                .latencies_us = all_lats[wid * ops_per_client ..][0..ops_per_client],
            };
        }
    }

    const fsyncs_before = cl.totalWalFsyncs();
    const t0 = std.Io.Clock.awake.now(io).nanoseconds;
    var spawned: usize = 0;
    var joined = false;
    errdefer if (!joined) {
        for (threads[0..spawned]) |th| th.join();
    };
    for (0..total_clients) |i| {
        threads[i] = try std.Thread.spawn(.{}, WorkerCtx.run, .{&workers[i]});
        spawned += 1;
    }
    for (threads[0..spawned]) |th| th.join();
    joined = true;
    const t1 = std.Io.Clock.awake.now(io).nanoseconds;
    const fsyncs_after = cl.totalWalFsyncs();

    for (workers) |w| if (w.err) |e| return e;

    std.mem.sort(u64, all_lats, {}, std.sort.asc(u64));
    const total_ops = total_clients * ops_per_client;
    const elapsed_ms = @as(f64, @floatFromInt(t1 - t0)) / 1_000_000.0;
    const p50_ms = @as(f64, @floatFromInt(all_lats[total_ops / 2])) / 1000.0;
    const p95_ms = @as(f64, @floatFromInt(all_lats[(total_ops * 95) / 100])) / 1000.0;
    return .{
        .total_ops = total_ops,
        .elapsed_ms = elapsed_ms,
        .ops_per_sec = @as(f64, @floatFromInt(total_ops)) * 1000.0 / @max(elapsed_ms, 0.001),
        .p50_ms = p50_ms,
        .p95_ms = p95_ms,
        .fsyncs_delta = fsyncs_after -| fsyncs_before,
    };
}

pub fn main(init: std.process.Init) !void {
    product.heap_tune.configureProcessAllocator();
    try run(init.gpa, init.io);
}

pub fn run(a: std.mem.Allocator, io: std.Io) !void {
    std.debug.print("\n=== Burnish Unified Multi-Raft Live ClusterNode Benchmark ===\n", .{});

    // -------------------------------------------------------------------------
    // 1. 4-Node / 4-Shard / RF=3 Cluster (EXACTLY 12 mounted shard groups, 0 learners!)
    // -------------------------------------------------------------------------
    {
        std.debug.print("\n[1] 4-Node / 4-Shard / RF=3 Live ClusterNode Cluster\n", .{});
        const cl = try LiveCluster.create(a, io, 4, "4n");
        defer cl.destroy();
        const mounted = cl.totalMountedShardGroups();
        std.debug.print("    mounted_shard_groups={d} (expected 12 = 4*3, 0 learners!)\n", .{mounted});
        if (mounted != 12) return error.UnexpectedMountedGroupCount;

        // 1a. Serial single-document PATCH latency
        const c0 = try connectSdk(a, io, cl.nodes[0].?);
        defer closeSdk(c0);
        const k1 = try findKeysForShard(a, 0, 4, 1, "serial");
        defer {
            for (k1) |k| a.free(k);
            a.free(k1);
        }
        try sdkMutate(a, io, c0, .put, k1[0], "ser-init", "{\"fields\":{\"title\":\"serial seed\",\"seq\":0}}");
        var serial_lats: [50]u64 = undefined;
        for (0..serial_lats.len) |i| {
            var rid_buf: [32]u8 = undefined;
            const rid = try std.fmt.bufPrint(&rid_buf, "ser-p-{d}", .{i});
            var bbuf: [96]u8 = undefined;
            const body = try std.fmt.bufPrint(&bbuf, "{{\"fields\":{{\"seq\":{d}}}}}", .{i + 1});
            const t0 = std.Io.Clock.awake.now(io).nanoseconds;
            try sdkMutate(a, io, c0, .patch, k1[0], rid, body);
            const t1 = std.Io.Clock.awake.now(io).nanoseconds;
            serial_lats[i] = @intCast(@divTrunc(t1 - t0, 1000));
        }
        std.mem.sort(u64, &serial_lats, {}, std.sort.asc(u64));
        std.debug.print("    Serial PATCH (50 ops): p50={d:.2}ms p95={d:.2}ms p99={d:.2}ms\n", .{
            @as(f64, @floatFromInt(serial_lats[25])) / 1000.0,
            @as(f64, @floatFromInt(serial_lats[47])) / 1000.0,
            @as(f64, @floatFromInt(serial_lats[49])) / 1000.0,
        });

        // 1b. 4-way (1 client/shard) & 16-way (4 clients/shard) multi-client group-commit throughput
        const r4 = try runParallelWorkload(a, io, cl, 1, 25, "p4");
        std.debug.print("    4-way  (100 ops): {d:.1} ops/s  p50={d:.2}ms p95={d:.2}ms  fsyncs={d} ({d:.2} fsync/op)\n", .{
            r4.ops_per_sec, r4.p50_ms, r4.p95_ms, r4.fsyncs_delta, @as(f64, @floatFromInt(r4.fsyncs_delta)) / @as(f64, @floatFromInt(r4.total_ops)),
        });
        const r16 = try runParallelWorkload(a, io, cl, 4, 25, "p16");
        std.debug.print("    16-way (400 ops): {d:.1} ops/s  p50={d:.2}ms p95={d:.2}ms  fsyncs={d} ({d:.2} fsync/op)\n", .{
            r16.ops_per_sec, r16.p50_ms, r16.p95_ms, r16.fsyncs_delta, @as(f64, @floatFromInt(r16.fsyncs_delta)) / @as(f64, @floatFromInt(r16.total_ops)),
        });

        // 1c. Live `.fresh` SEARCH verifying exact total count across all 4 shards = 1 + 100 + 400 = 501!
        const found4 = try sdkSearchCount(io, c0, .fresh);
        std.debug.print("    Live .fresh SEARCH count={d} (expected 501) shard_props={d} meta_props={d}\n", .{
            found4, cl.totalShardProposals(), cl.totalMetaProposals(),
        });
        if (found4 != 501) return error.UnexpectedSearchCount;
        if (cl.totalMetaProposals() != 0) return error.UnexpectedMetaTraffic;
    }

    // -------------------------------------------------------------------------
    // 2. 10-Node / 10-Shard / RF=3 Cluster (EXACTLY 30 mounted shard groups, 0 learners!)
    // -------------------------------------------------------------------------
    {
        std.debug.print("\n[2] 10-Node / 10-Shard / RF=3 Live ClusterNode Cluster\n", .{});
        const cl = try LiveCluster.create(a, io, 10, "10n");
        defer cl.destroy();
        const mounted = cl.totalMountedShardGroups();
        std.debug.print("    mounted_shard_groups={d} (expected 30 = 10*3, NOT 100! 0 learners!)\n", .{mounted});
        if (mounted != 30) return error.UnexpectedMountedGroupCount;

        const r10 = try runParallelWorkload(a, io, cl, 1, 20, "p10");
        std.debug.print("    10-way (200 ops): {d:.1} ops/s  p50={d:.2}ms p95={d:.2}ms  fsyncs={d} ({d:.2} fsync/op)\n", .{
            r10.ops_per_sec, r10.p50_ms, r10.p95_ms, r10.fsyncs_delta, @as(f64, @floatFromInt(r10.fsyncs_delta)) / @as(f64, @floatFromInt(r10.total_ops)),
        });
        const r40 = try runParallelWorkload(a, io, cl, 4, 20, "p40");
        std.debug.print("    40-way (800 ops): {d:.1} ops/s  p50={d:.2}ms p95={d:.2}ms  fsyncs={d} ({d:.2} fsync/op)\n", .{
            r40.ops_per_sec, r40.p50_ms, r40.p95_ms, r40.fsyncs_delta, @as(f64, @floatFromInt(r40.fsyncs_delta)) / @as(f64, @floatFromInt(r40.total_ops)),
        });

        const c0 = try connectSdk(a, io, cl.nodes[0].?);
        defer closeSdk(c0);
        const found10 = try sdkSearchCount(io, c0, .fresh);
        std.debug.print("    Live .fresh SEARCH count={d} (expected 1000) shard_props={d} meta_props={d}\n", .{
            found10, cl.totalShardProposals(), cl.totalMetaProposals(),
        });
        if (found10 != 1000) return error.UnexpectedSearchCount;
        if (cl.totalMetaProposals() != 0) return error.UnexpectedMetaTraffic;
    }

    // -------------------------------------------------------------------------
    // 3. Live Crash Failover + Warm Restart + Dynamic BRSHDSB1 Rebalance
    // -------------------------------------------------------------------------
    {
        std.debug.print("\n[3] Live Crash Failover, Restart Recovery & BRSHDSB1 Rebalance (4-Node RF=3)\n", .{});
        const cl = try LiveCluster.create(a, io, 4, "failover");
        defer cl.destroy();

        const keys = try findKeysForShard(a, 0, 4, 20, "fo");
        defer {
            for (keys) |k| a.free(k);
            a.free(keys);
        }

        // Find current leader of Shard 101 among voters {1, 2, 3} under `raft_lock` with bounded wait.
        var leader_idx_opt: ?usize = null;
        const gid101 = raft_host.shardGroup(101);
        const leader_deadline = std.Io.Clock.awake.now(io).nanoseconds + @as(i96, 5 * std.time.ns_per_s);
        while (leader_idx_opt == null and std.Io.Clock.awake.now(io).nanoseconds < leader_deadline) {
            for (0..3) |i| {
                const n = cl.nodes[i] orelse continue;
                n.raft_lock.lockUncancelable(io);
                const is_ldr = n.raft_host.isLeader(gid101);
                n.raft_lock.unlock(io);
                if (is_ldr) {
                    leader_idx_opt = i;
                    break;
                }
            }
            if (leader_idx_opt == null) try io.sleep(.fromMilliseconds(10), .awake);
        }
        const leader_idx = leader_idx_opt orelse return error.NoShardLeader;
        const survivor_idx: usize = (leader_idx + 1) % 3;

        const cs = try connectSdk(a, io, cl.nodes[survivor_idx].?);
        defer closeSdk(cs);

        // Write 10 docs BEFORE leader crash.
        for (0..10) |i| {
            var rbuf: [32]u8 = undefined;
            const rid = try std.fmt.bufPrint(&rbuf, "pre-{d}", .{i});
            try sdkMutate(a, io, cs, .put, keys[i], rid, "{\"fields\":{\"title\":\"before crash\",\"seq\":1}}");
        }

        // KILL shard 101 leader!
        std.debug.print("    Killing Shard 101 leader node-{d}...\n", .{leader_idx + 1});
        const t_kill = std.Io.Clock.awake.now(io).nanoseconds;
        cl.killNode(leader_idx);

        // Immediately write 10 MORE docs to Shard 101 through surviving 2-of-3 quorum!
        for (10..20) |i| {
            var rbuf: [32]u8 = undefined;
            const rid = try std.fmt.bufPrint(&rbuf, "post-{d}", .{i});
            try sdkMutate(a, io, cs, .put, keys[i], rid, "{\"fields\":{\"title\":\"after failover\",\"seq\":2}}");
        }
        const t_post = std.Io.Clock.awake.now(io).nanoseconds;
        std.debug.print("    2-of-3 quorum failover + 10 commits completed in {d:.1}ms\n", .{
            @as(f64, @floatFromInt(t_post - t_kill)) / 1_000_000.0,
        });

        // Restart crashed leader from disk (`ZSIMAGE5` + `shard.ckpt` + `SharedWal` catch-up)!
        const t_rst0 = std.Io.Clock.awake.now(io).nanoseconds;
        try cl.restartNode(leader_idx);
        const t_rst1 = std.Io.Clock.awake.now(io).nanoseconds;
        std.debug.print("    Restarted node-{d} ready in {d:.1}ms\n", .{
            leader_idx + 1,
            @as(f64, @floatFromInt(t_rst1 - t_rst0)) / 1_000_000.0,
        });

        // Verify live `.fresh` SEARCH returns exact 20 docs!
        const found_fo = try sdkSearchCount(io, cs, .fresh);
        std.debug.print("    Live .fresh SEARCH after recovery: count={d} (expected 20)\n", .{found_fo});
        if (found_fo != 20) return error.UnexpectedSearchCount;

        // Rebalance Shard 101 onto Node 4 via production `begin_layout(.rebalance)` joint-consensus workflow!
        const t_reb0 = std.Io.Clock.awake.now(io).nanoseconds;
        {
            const reb_voters = [_]u64{ 1, 2, 3, 4 };
            const reb_parts = [_]sdk.protocol.layout.Partition{.{ .scope = 101, .nodes = &reb_voters }};
            var lreq: ?*sdk.Request = try sdk.Request.layout(cs.environment(), .begin_layout, .{
                .domain = domain_id,
                .id = @splat(0x71),
                .operation = .{ .rebalance = &reb_parts },
            }, 256 * 1024);
            defer if (lreq) |r| r.release();
            const lres = try exchangeSdk(io, cs, &lreq);
            defer lres.release();
            if (lres.value() != .layout or lres.value().layout.phase != .completed) return error.RebalanceFailed;
        }
        const t_reb1 = std.Io.Clock.awake.now(io).nanoseconds;
        std.debug.print("    Production begin_layout(.rebalance) Shard 101 -> node-4 in {d:.2}ms (node-4 mounted={d})\n", .{
            @as(f64, @floatFromInt(t_reb1 - t_reb0)) / 1_000_000.0,
            cl.nodes[3].?.metrics().mounted_shard_groups,
        });
        if (cl.nodes[3].?.metrics().mounted_shard_groups != 4) return error.RebalanceFailed;
    }

    std.debug.print("\n=== ALL LIVE CLUSTER BENCHMARKS & FAILOVER GATES PASSED ===\n", .{});
}
