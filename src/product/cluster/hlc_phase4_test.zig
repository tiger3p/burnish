//! End-to-End 3-Node Distributed Phase 4 Tests (`ZS-337`):
//! - Post-Top-K `json_nested inner_hits` (`size`, `offset`, `sort`, `source` filter, default name, `next_page` regular & `FrozenWindow`)
//! - Distributed `nested` Aggregations (`op = 14`, true object-level correlation, `where` filter, nested-within-nested, `composite`, `scripted_metric`, `pipelines`)
//! - Per-branch `score_threshold` before RRF/DBSF fusion
//! - 1-stage & 2-stage `prefetch` exact vector rescoring (`dense` Matryoshka, `multi_dense` ColBERT, global `sparse` IDF, `missing: drop` vs `zero`, rescore `score_threshold`)
//! - Distributed Carbonell & Goldstein `mmr` diversity reranking (`lambda = 0.5` vs `lambda = 1.0`)
//! - Strict bit-for-bit parity between Node 1 (0 local shards = 100% remote RPCs) and Node 2 (all local shards).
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

fn phase4TokenHash() [32]u8 {
    var out: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash("phase4-secret", &out, .{});
    return out;
}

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

    fn mutateJson(
        alloc: A,
        io_: std.Io,
        c: *sdk.Client,
        dom: [16]u8,
        kind: []const u8,
        key: []const u8,
        req_id: []const u8,
        json_body: []const u8,
    ) !void {
        var jdoc = try wire.json.Document.parse(alloc, json_body, .{ .nodes = 512, .depth = 16 });
        defer jdoc.deinit();
        var mreq: ?*sdk.Request = try sdk.Request.mutation(
            c.environment(),
            .{ .domain = dom, .operation = .put, .key = .{ .kind = kind, .key = key } },
            req_id,
            &jdoc.value,
            256 * 1024,
            .{ .nodes = 512, .depth = 16 },
        );
        defer if (mreq) |r| r.release();
        const mres = try call(io_, c, &mreq);
        defer mres.release();
        try std.testing.expect(mres.value() == .mutation and mres.value().mutation == .applied);
    }

    fn searchDslJson(
        alloc: A,
        io_: std.Io,
        c: *sdk.Client,
        dsl_body: []const u8,
    ) ![]u8 {
        var diag: sdk.dsl.Diagnostic = .{};
        var sb = sdk.dsl.parseSearchRequestWithDiag(alloc, dsl_body, &diag) catch |err| {
            std.debug.print("DSL diag: path={s} msg={s}\n", .{ diag.path(), diag.message() });
            return err;
        };
        defer sb.deinit();
        const req_val = try sb.build();
        var sreq: ?*sdk.Request = try sdk.Request.search(c.environment(), req_val, 512 * 1024);
        defer if (sreq) |r| r.release();
        const sres = try call(io_, c, &sreq);
        defer sres.release();
        if (sres.value() != .search) {
            std.debug.print("unexpected search result: {any}\n", .{sres.value()});
            return error.UnexpectedResult;
        }
        var w = std.Io.Writer.Allocating.init(alloc);
        defer w.deinit();
        try sdk.result_json.writeSearchResult(&w.writer, sres.value().search);
        return alloc.dupe(u8, w.written());
    }

    fn searchDslRaw(
        alloc: A,
        io_: std.Io,
        c: *sdk.Client,
        dsl_body: []const u8,
    ) !*sdk.Result {
        var diag: sdk.dsl.Diagnostic = .{};
        var sb = sdk.dsl.parseSearchRequestWithDiag(alloc, dsl_body, &diag) catch |err| {
            std.debug.print("DSL diag: path={s} msg={s}\n", .{ diag.path(), diag.message() });
            return err;
        };
        defer sb.deinit();
        const req_val = try sb.build();
        var sreq: ?*sdk.Request = try sdk.Request.search(c.environment(), req_val, 512 * 1024);
        defer if (sreq) |r| r.release();
        return call(io_, c, &sreq);
    }

    fn nextPageJson(
        alloc: A,
        io_: std.Io,
        c: *sdk.Client,
        cursor: []const u8,
        sequence: u64,
        size: u64,
    ) ![]u8 {
        var nreq: ?*sdk.Request = try sdk.Request.nextPage(c.environment(), .{
            .cursor = cursor,
            .sequence = sequence,
            .size = size,
        });
        defer if (nreq) |r| r.release();
        const nres = try call(io_, c, &nreq);
        defer nres.release();
        if (nres.value() != .search) return error.UnexpectedResult;
        var w = std.Io.Writer.Allocating.init(alloc);
        defer w.deinit();
        try sdk.result_json.writeSearchResult(&w.writer, nres.value().search);
        return alloc.dupe(u8, w.written());
    }
};

fn findKeysOnBothShards(a: A, kind: []const u8, mid: u64, left_out: [][]u8, right_out: [][]u8) !void {
    var li: usize = 0;
    var ri: usize = 0;
    var seq: usize = 0;
    errdefer {
        for (left_out[0..li]) |k| a.free(k);
        for (right_out[0..ri]) |k| a.free(k);
    }
    while (li < left_out.len or ri < right_out.len) : (seq += 1) {
        const k = try std.fmt.allocPrint(a, "{s}-{d}", .{ kind, seq });
        const dig = try ids.entityDigest(.{ .kind = kind, .key = k });
        const h = std.mem.readInt(u64, dig[0..8], .big);
        if (h <= mid and li < left_out.len) {
            left_out[li] = k;
            li += 1;
        } else if (h > mid and ri < right_out.len) {
            right_out[ri] = k;
            ri += 1;
        } else {
            a.free(k);
        }
    }
}

fn jsonFloat(v: std.json.Value) f64 {
    return switch (v) {
        .float => |f| f,
        .integer => |i| @floatFromInt(i),
        else => std.math.nan(f64),
    };
}

fn payloadAfterCut(s: []const u8) []const u8 {
    if (std.mem.indexOf(u8, s, ",\"count\":")) |idx| return s[idx..];
    return s;
}

test "ZS-337 Phase 4 E2E: 3-node TLS distributed inner_hits, nested agg, score_threshold, multi-stage prefetch rescore, and MMR" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    const domain: [16]u8 = "zs-337-phase4!!!".*;

    const root_env = try envs.Environment.create(a, io, null);
    defer root_env.destroy() catch unreachable;

    // Schema: `catalog` across 2 shards (JSON nested + 2D coarse dense + 4D fine dense + ColBERT multi_dense + sparse IDF).
    var cat_raw = model_schema.Schema.init(a);
    defer cat_raw.deinit();
    _ = try cat_raw.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true, .positions = true, .offsets = true });
    _ = try cat_raw.addField(.{
        .name = "meta",
        .type = .json,
        .indexed = true,
        .stored = true,
        .json_options = .{ .analyzed_strings = true, .expand_dots = true },
    });
    _ = try cat_raw.addField(.{
        .name = "emb_small",
        .type = .vector,
        .dimensions = 2,
        .metric = .cosine,
        .vector_kind = .dense,
        .indexed = true,
    });
    _ = try cat_raw.addField(.{
        .name = "emb_full",
        .type = .vector,
        .dimensions = 4,
        .metric = .cosine,
        .vector_kind = .dense,
        .indexed = true,
    });
    _ = try cat_raw.addField(.{
        .name = "colbert",
        .type = .vector,
        .dimensions = 2,
        .metric = .cosine,
        .vector_kind = .multi_dense,
        .indexed = true,
    });
    _ = try cat_raw.addField(.{
        .name = "sparse_v",
        .type = .vector,
        .metric = .dot,
        .vector_kind = .sparse,
        .sparse_modifier = .idf,
        .indexed = true,
    });

    const creds = [_]gw_config.Credential{
        .{
            .client = "phase4-client",
            .token_sha256 = phase4TokenHash(),
            .management = true,
        },
    };

    const mid: u64 = std.math.maxInt(u64) / 2;
    const data_voters = [_]t.NodeId{ 2, 3 };
    const meta_voters = [_]t.NodeId{ 1, 2, 3 };
    const shard_specs = [_]ShardSpec{
        .{ .shard_id = 941, .kind = "catalog", .range_first = 0, .range_last = mid, .voters = &data_voters, .schema = &cat_raw },
        .{ .shard_id = 942, .kind = "catalog", .range_first = mid + 1, .range_last = std.math.maxInt(u64), .voters = &data_voters, .schema = &cat_raw },
    };

    var dirs: [3]std.testing.TmpDir = .{
        std.testing.tmpDir(.{}),
        std.testing.tmpDir(.{}),
        std.testing.tmpDir(.{}),
    };
    defer for (&dirs) |*d| d.cleanup();

    var nodes: [3]?*ClusterNode = .{ null, null, null };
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
            .body_part_bytes = 4096,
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
    for (0..3) |i| try nodes[i].?.awaitReady(10 * std.time.ns_per_s);
    try std.testing.expectEqual(@as(usize, 0), nodes[0].?.metrics().mounted_shard_groups);
    try std.testing.expectEqual(@as(usize, 2), nodes[1].?.metrics().mounted_shard_groups);

    const remote_client = try sdk.Client.create(a, io, .{
        .endpoint = .{ .host = "127.0.0.1", .port = nodes[0].?.clientAddress().getPort(), .server_name = "localhost" },
        .trust = .{ .file = "testdata/client-tls/localhost.pem" },
        .credential = "phase4-secret",
        .expected_domain = domain,
        .expected_client = "phase4-client",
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
        remote_client.close();
        remote_client.join() catch {};
        remote_client.destroy() catch {};
    }
    try remote_client.awaitReady();

    const local_client = try sdk.Client.create(a, io, .{
        .endpoint = .{ .host = "127.0.0.1", .port = nodes[1].?.clientAddress().getPort(), .server_name = "localhost" },
        .trust = .{ .file = "testdata/client-tls/localhost.pem" },
        .credential = "phase4-secret",
        .expected_domain = domain,
        .expected_client = "phase4-client",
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
        local_client.close();
        local_client.join() catch {};
        local_client.destroy() catch {};
    }
    try local_client.awaitReady();

    // Generate 3 keys on Shard 1 (left) and 3 keys on Shard 2 (right).
    var left_keys: [3][]u8 = undefined;
    var right_keys: [3][]u8 = undefined;
    try findKeysOnBothShards(a, "catalog", mid, &left_keys, &right_keys);
    defer {
        for (left_keys) |k| a.free(k);
        for (right_keys) |k| a.free(k);
    }

    // Shard 1 (left):
    // - L0: red expensive items (offsets 0, 2, 3), nested orders/lines, cluster A emb_full [1,0,0,0], strong ColBERT
    try Exchange.mutateJson(a, io, remote_client, domain, "catalog", left_keys[0], "p4-l0",
        \\{"fields":{
        \\  "title":"alpha jacket",
        \\  "meta":{
        \\    "items":[
        \\      {"sku":"L0-A","color":"red","price":150},
        \\      {"sku":"L0-B","color":"blue","price":900},
        \\      {"sku":"L0-C","color":"red","price":420},
        \\      {"sku":"L0-D","color":"red","price":260}
        \\    ],
        \\    "orders":[{"id":"o1","lines":[{"dept":"books","qty":2},{"dept":"games","qty":5}]}]
        \\  },
        \\  "emb_small":[0.95, 0.31],
        \\  "emb_full":[1.0, 0.0, 0.0, 0.0],
        \\  "colbert":[[1.0, 0.0], [0.9, 0.43589]],
        \\  "sparse_v":{"indices":[1, 10],"values":[2.0, 1.0]}
        \\}}
    );
    // - L1: cross-object false-positive trap (red/20 + blue/500), cluster A near-duplicate emb_full [0.999, 0.0447, 0, 0]
    try Exchange.mutateJson(a, io, remote_client, domain, "catalog", left_keys[1], "p4-l1",
        \\{"fields":{
        \\  "title":"alpha coat",
        \\  "meta":{
        \\    "items":[
        \\      {"sku":"L1-A","color":"red","price":20},
        \\      {"sku":"L1-B","color":"blue","price":500}
        \\    ],
        \\    "orders":[{"id":"o2","lines":[{"dept":"books","qty":3}]}]
        \\  },
        \\  "emb_small":[1.0, 0.0],
        \\  "emb_full":[0.999, 0.0447, 0.0, 0.0],
        \\  "colbert":[[0.2, 0.9798], [0.1, 0.995]],
        \\  "sparse_v":{"indices":[1, 20],"values":[1.0, 3.0]}
        \\}}
    );
    // - L2: orthogonal cluster B emb_full [0.6, 0.8, 0, 0] (diverse vs L0/L1), highest ColBERT on dim [0,1]
    try Exchange.mutateJson(a, io, remote_client, domain, "catalog", left_keys[2], "p4-l2",
        \\{"fields":{
        \\  "title":"beta boots",
        \\  "meta":{
        \\    "items":[
        \\      {"sku":"L2-A","color":"green","price":120}
        \\    ],
        \\    "orders":[{"id":"o3","lines":[{"dept":"games","qty":7}]}]
        \\  },
        \\  "emb_small":[0.7, 0.714],
        \\  "emb_full":[0.6, 0.8, 0.0, 0.0],
        \\  "colbert":[[1.0, 0.0], [0.0, 1.0]],
        \\  "sparse_v":{"indices":[1, 30],"values":[1.0, 4.0]}
        \\}}
    );

    // Shard 2 (right):
    // - R0: red expensive items (offsets 1, 2), strong fine emb_full [0.98, 0.199, 0, 0] (cluster A)
    try Exchange.mutateJson(a, io, remote_client, domain, "catalog", right_keys[0], "p4-r0",
        \\{"fields":{
        \\  "title":"alpha hat",
        \\  "meta":{
        \\    "items":[
        \\      {"sku":"R0-A","color":"blue","price":300},
        \\      {"sku":"R0-B","color":"red","price":310},
        \\      {"sku":"R0-C","color":"red","price":180}
        \\    ],
        \\    "orders":[{"id":"o4","lines":[{"dept":"books","qty":4},{"dept":"games","qty":1}]}]
        \\  },
        \\  "emb_small":[0.92, 0.39],
        \\  "emb_full":[0.98, 0.199, 0.0, 0.0],
        \\  "colbert":[[0.8, 0.6], [0.7, 0.714]],
        \\  "sparse_v":{"indices":[10],"values":[2.5]}
        \\}}
    );
    // - R1: low similarity on emb_small [0, 1], strong on emb_full [0, 0, 1, 0]
    try Exchange.mutateJson(a, io, remote_client, domain, "catalog", right_keys[1], "p4-r1",
        \\{"fields":{
        \\  "title":"gamma scarf",
        \\  "meta":{
        \\    "items":[
        \\      {"sku":"R1-A","color":"red","price":200}
        \\    ]
        \\  },
        \\  "emb_small":[0.0, 1.0],
        \\  "emb_full":[0.0, 0.0, 1.0, 0.0],
        \\  "colbert":[[0.0, 1.0]],
        \\  "sparse_v":{"indices":[1],"values":[1.0]}
        \\}}
    );
    // - R2: missing `colbert` vector (tests `missing: drop` vs `missing: zero` in rescore!)
    try Exchange.mutateJson(a, io, remote_client, domain, "catalog", right_keys[2], "p4-r2",
        \\{"fields":{
        \\  "title":"delta gloves",
        \\  "meta":{
        \\    "items":[
        \\      {"sku":"R2-A","color":"blue","price":50}
        \\    ]
        \\  },
        \\  "emb_small":[0.96, 0.28],
        \\  "emb_full":[0.85, 0.0, 0.5268, 0.0]
        \\}}
    );

    // =========================================================================
    // 1. Distributed `json_nested inner_hits` (`op = 9`) + Pagination Parity
    // =========================================================================
    {
        const q_inner =
            \\{
            \\  "kinds": ["catalog"],
            \\  "mode": "fresh",
            \\  "filter": {
            \\    "json_nested": {
            \\      "field": "meta",
            \\      "path": "items",
            \\      "where": {
            \\        "and": [
            \\          {"term": {"field": "color", "value": "red"}},
            \\          {"range": {"field": "price", "gte": 100}}
            \\        ]
            \\      },
            \\      "inner_hits": {
            \\        "name": "red_expensive",
            \\        "size": 2,
            \\        "offset": 0,
            \\        "sort": [{"path": "price", "type": "i64", "order": "desc"}],
            \\        "source": {"includes": ["sku", "price"]}
            \\      }
            \\    }
            \\  },
            \\  "limit": 10
            \\}
        ;
        const r_json = try Exchange.searchDslJson(a, io, remote_client, q_inner);
        defer a.free(r_json);
        const l_json = try Exchange.searchDslJson(a, io, local_client, q_inner);
        defer a.free(l_json);
        try std.testing.expectEqualStrings(payloadAfterCut(l_json), payloadAfterCut(r_json));

        var parsed = try std.json.parseFromSlice(std.json.Value, a, r_json, .{});
        defer parsed.deinit();
        const hits = parsed.value.object.get("hits").?.array.items;
        // Must match L0, R0, R1 — MUST NOT match L1 (cross-object false-positive red/20 + blue/500)!
        try std.testing.expectEqual(@as(usize, 3), hits.len);

        var saw_l0 = false;
        var saw_r0 = false;
        var saw_r1 = false;
        for (hits) |h| {
            const key = h.object.get("key").?.string;
            const ih = h.object.get("inner_hits").?.object.get("red_expensive").?.object;
            if (std.mem.eql(u8, key, left_keys[0])) {
                saw_l0 = true;
                try std.testing.expectEqual(@as(i64, 3), ih.get("total").?.integer);
                const ihits = ih.get("hits").?.array.items;
                try std.testing.expectEqual(@as(usize, 2), ihits.len);
                // Top 2 sorted by price desc: L0-C (price 420, offset 2), L0-D (price 260, offset 3)
                try std.testing.expectEqual(@as(i64, 2), ihits[0].object.get("offset").?.integer);
                try std.testing.expectEqual(@as(i64, 420), ihits[0].object.get("sort").?.array.items[0].integer);
                const s0 = ihits[0].object.get("_source").?.object;
                try std.testing.expectEqualStrings("L0-C", s0.get("sku").?.string);
                try std.testing.expectApproxEqAbs(@as(f64, 420.0), jsonFloat(s0.get("price").?), 1e-6);
                try std.testing.expect(s0.get("color") == null); // filtered out by source.includes!
                try std.testing.expectEqual(@as(i64, 3), ihits[1].object.get("offset").?.integer);
                try std.testing.expectEqual(@as(i64, 260), ihits[1].object.get("sort").?.array.items[0].integer);
            } else if (std.mem.eql(u8, key, right_keys[0])) {
                saw_r0 = true;
                try std.testing.expectEqual(@as(i64, 2), ih.get("total").?.integer);
                const ihits = ih.get("hits").?.array.items;
                try std.testing.expectEqual(@as(usize, 2), ihits.len);
                try std.testing.expectEqual(@as(i64, 1), ihits[0].object.get("offset").?.integer);
                try std.testing.expectEqual(@as(i64, 310), ihits[0].object.get("sort").?.array.items[0].integer);
                try std.testing.expectEqual(@as(i64, 2), ihits[1].object.get("offset").?.integer);
                try std.testing.expectEqual(@as(i64, 180), ihits[1].object.get("sort").?.array.items[0].integer);
            } else if (std.mem.eql(u8, key, right_keys[1])) {
                saw_r1 = true;
                try std.testing.expectEqual(@as(i64, 1), ih.get("total").?.integer);
                try std.testing.expectEqual(@as(i64, 0), ih.get("hits").?.array.items[0].object.get("offset").?.integer);
            } else {
                return error.UnexpectedHit;
            }
        }
        try std.testing.expect(saw_l0 and saw_r0 and saw_r1);

        // Test `inner_hits: true` (default name "meta.items") + cursor `next_page` (regular keyset)
        const q_page =
            \\{
            \\  "kinds": ["catalog"],
            \\  "mode": "fresh",
            \\  "filter": {
            \\    "json_nested": {
            \\      "field": "meta",
            \\      "path": "items",
            \\      "where": {"and": [{"term": {"field": "color", "value": "red"}}, {"range": {"field": "price", "gte": 100}}]},
            \\      "inner_hits": true
            \\    }
            \\  },
            \\  "limit": 2,
            \\  "page": {"lifetime_ms": 30000}
            \\}
        ;
        const p1_res = try Exchange.searchDslRaw(a, io, remote_client, q_page);
        defer p1_res.release();
        const p1 = p1_res.value().search;
        try std.testing.expectEqual(@as(usize, 2), p1.hits.len);
        try std.testing.expectEqualStrings("meta.items", p1.hits[0].inner_hits[0].name);
        const p2_json = try Exchange.nextPageJson(a, io, remote_client, p1.page.?.cursor, 2, 2);
        defer a.free(p2_json);
        var p2_parsed = try std.json.parseFromSlice(std.json.Value, a, p2_json, .{});
        defer p2_parsed.deinit();
        const p2_hits = p2_parsed.value.object.get("hits").?.array.items;
        try std.testing.expectEqual(@as(usize, 1), p2_hits.len);
        try std.testing.expect(p2_hits[0].object.get("inner_hits").?.object.get("meta.items") != null);
    }

    // =========================================================================
    // 2. Distributed `nested` Aggregation (`op = 14`): Correlation, Where, Nested-in-Nested, Composite & Pipeline
    // =========================================================================
    {
        const q_nested_agg =
            \\{
            \\  "kinds": ["catalog"],
            \\  "mode": "fresh",
            \\  "limit": 0,
            \\  "aggs": {
            \\    "by_item": {
            \\      "nested": {"field": "meta", "path": "items"},
            \\      "aggs": {
            \\        "by_color": {
            \\          "terms": {"path": "color", "type": "string", "order": "key_asc"},
            \\          "aggs": {
            \\            "price_stats": {"stats": {"path": "price", "type": "u64"}}
            \\          }
            \\        }
            \\      }
            \\    },
            \\    "red_only": {
            \\      "nested": {
            \\        "field": "meta",
            \\        "path": "items",
            \\        "where": {"term": {"field": "color", "value": "red"}}
            \\      },
            \\      "aggs": {
            \\        "sum_price": {"stats": {"path": "price", "type": "u64"}},
            \\        "distinct_sku": {"cardinality": {"path": "sku", "type": "string"}},
            \\        "red_high": {
            \\          "nested": {"where": {"range": {"field": "price", "gte": 200}}},
            \\          "aggs": {
            \\            "high_sum": {"stats": {"path": "price", "type": "u64"}}
            \\          }
            \\        }
            \\      }
            \\    },
            \\    "orders": {
            \\      "nested": {"field": "meta", "path": "orders"},
            \\      "aggs": {
            \\        "lines": {
            \\          "nested": {"path": "lines"},
            \\          "aggs": {
            \\            "by_dept": {
            \\              "terms": {"path": "dept", "type": "string", "order": "key_asc"},
            \\              "aggs": {
            \\                "qty": {"stats": {"path": "qty", "type": "u64"}}
            \\              },
            \\              "pipelines": {
            \\                "total_qty": {"sum_bucket": {"source": {"child": "qty", "metric": "sum"}}}
            \\              }
            \\            }
            \\          }
            \\        }
            \\      }
            \\    },
            \\    "item_pairs": {
            \\      "nested": {"field": "meta", "path": "items"},
            \\      "aggs": {
            \\        "comp": {
            \\          "composite": {
            \\            "size": 20,
            \\            "sources": [
            \\              {"field": "meta", "json": {"path": ["items", "color"], "type": "string"}},
            \\              {"field": "meta", "json": {"path": ["items", "price"], "type": "u64"}}
            \\            ]
            \\          }
            \\        }
            \\      }
            \\    }
            \\  }
            \\}
        ;
        const r_json = try Exchange.searchDslJson(a, io, remote_client, q_nested_agg);
        defer a.free(r_json);
        const l_json = try Exchange.searchDslJson(a, io, local_client, q_nested_agg);
        defer a.free(l_json);
        try std.testing.expectEqualStrings(payloadAfterCut(l_json), payloadAfterCut(r_json));

        var parsed = try std.json.parseFromSlice(std.json.Value, a, r_json, .{});
        defer parsed.deinit();
        const aggs = parsed.value.object.get("aggs").?.object;

        // 1) Object-level correlation:
        //    total items = 4 (L0) + 2 (L1) + 1 (L2) + 3 (R0) + 1 (R1) + 1 (R2) = 12
        //    blue: 900 + 500 + 300 + 50 = 1750 (count 4)
        //    green: 120 (count 1)
        //    red: 150 + 420 + 260 + 20 + 310 + 180 + 200 = 1540 (count 7)
        const by_item = aggs.get("by_item").?.object;
        try std.testing.expectEqual(@as(i64, 12), by_item.get("doc_count").?.integer);
        const colors = by_item.get("aggs").?.object.get("by_color").?.object.get("buckets").?.array.items;
        try std.testing.expectEqual(@as(usize, 3), colors.len);
        try std.testing.expectEqualStrings("blue", colors[0].object.get("key").?.string);
        try std.testing.expectEqual(@as(i64, 4), colors[0].object.get("doc_count").?.integer);
        try std.testing.expectApproxEqAbs(@as(f64, 1750.0), jsonFloat(colors[0].object.get("aggs").?.object.get("price_stats").?.object.get("sum").?), 1e-6);
        try std.testing.expectEqualStrings("green", colors[1].object.get("key").?.string);
        try std.testing.expectApproxEqAbs(@as(f64, 120.0), jsonFloat(colors[1].object.get("aggs").?.object.get("price_stats").?.object.get("sum").?), 1e-6);
        try std.testing.expectEqualStrings("red", colors[2].object.get("key").?.string);
        try std.testing.expectEqual(@as(i64, 7), colors[2].object.get("doc_count").?.integer);
        try std.testing.expectApproxEqAbs(@as(f64, 1540.0), jsonFloat(colors[2].object.get("aggs").?.object.get("price_stats").?.object.get("sum").?), 1e-6);

        // 2) Filtered nested (`where: color == "red"`): 7 items, sum 1540, 7 distinct SKUs
        //    plus same-path child nested refinement (`price >= 200`): 420+260+310+200 = 1190 (4 items)!
        const red_only = aggs.get("red_only").?.object;
        try std.testing.expectEqual(@as(i64, 7), red_only.get("doc_count").?.integer);
        try std.testing.expectApproxEqAbs(@as(f64, 1540.0), jsonFloat(red_only.get("aggs").?.object.get("sum_price").?.object.get("sum").?), 1e-6);
        try std.testing.expectEqual(@as(i64, 7), red_only.get("aggs").?.object.get("distinct_sku").?.object.get("value").?.integer);
        const red_high = red_only.get("aggs").?.object.get("red_high").?.object;
        try std.testing.expectEqual(@as(i64, 4), red_high.get("doc_count").?.integer);
        try std.testing.expectApproxEqAbs(@as(f64, 1190.0), jsonFloat(red_high.get("aggs").?.object.get("high_sum").?.object.get("sum").?), 1e-6);

        // 3) Nested-within-nested (`orders -> lines -> by_dept -> qty` + `sum_bucket` pipeline):
        //    orders count = 4 (L0, L1, L2, R0); lines count = 6;
        //    books: 2 + 3 + 4 = 9; games: 5 + 7 + 1 = 13; total_qty pipeline = 22!
        const orders_agg = aggs.get("orders").?.object;
        try std.testing.expectEqual(@as(i64, 4), orders_agg.get("doc_count").?.integer);
        const lines_agg = orders_agg.get("aggs").?.object.get("lines").?.object;
        try std.testing.expectEqual(@as(i64, 6), lines_agg.get("doc_count").?.integer);
        const by_dept = lines_agg.get("aggs").?.object.get("by_dept").?.object;
        const dept_buckets = by_dept.get("buckets").?.array.items;
        try std.testing.expectEqual(@as(usize, 2), dept_buckets.len);
        try std.testing.expectEqualStrings("books", dept_buckets[0].object.get("key").?.string);
        try std.testing.expectApproxEqAbs(@as(f64, 9.0), jsonFloat(dept_buckets[0].object.get("aggs").?.object.get("qty").?.object.get("sum").?), 1e-6);
        try std.testing.expectEqualStrings("games", dept_buckets[1].object.get("key").?.string);
        try std.testing.expectApproxEqAbs(@as(f64, 13.0), jsonFloat(dept_buckets[1].object.get("aggs").?.object.get("qty").?.object.get("sum").?), 1e-6);
        try std.testing.expectApproxEqAbs(@as(f64, 22.0), jsonFloat(by_dept.get("pipelines").?.object.get("total_qty").?.object.get("value").?), 1e-6);

        // 4) Composite inside nested: 12 unique (color, price) pairs across 2 shards!
        const comp_buckets = aggs.get("item_pairs").?.object.get("aggs").?.object.get("comp").?.object.get("buckets").?.array.items;
        try std.testing.expectEqual(@as(usize, 12), comp_buckets.len);
    }

    // =========================================================================
    // 3. Per-Branch `score_threshold` Before Fusion
    // =========================================================================
    {
        // Core cosine score = (1 + cos) / 2: L1=1.000, R2=0.980, L0=0.975, R0=0.960, L2=0.850, R1=0.500.
        // With score_threshold = 0.97, ONLY L1, R2, L0 pass the vector branch!
        const q_thresh =
            \\{
            \\  "kinds": ["catalog"],
            \\  "mode": "fresh",
            \\  "retrieve": {
            \\    "branches": [
            \\      {"vector": {"field": "emb_small", "nearest": {"dense": [1.0, 0.0]}}, "size": 10, "score_threshold": 0.97}
            \\    ],
            \\    "fuse": {"rrf": 60},
            \\    "size": 10
            \\  },
            \\  "limit": 10
            \\}
        ;
        const r_json = try Exchange.searchDslJson(a, io, remote_client, q_thresh);
        defer a.free(r_json);
        const l_json = try Exchange.searchDslJson(a, io, local_client, q_thresh);
        defer a.free(l_json);
        try std.testing.expectEqualStrings(payloadAfterCut(l_json), payloadAfterCut(r_json));

        var parsed = try std.json.parseFromSlice(std.json.Value, a, r_json, .{});
        defer parsed.deinit();
        const hits = parsed.value.object.get("hits").?.array.items;
        try std.testing.expectEqual(@as(usize, 3), hits.len);
        try std.testing.expectEqualStrings(left_keys[1], hits[0].object.get("key").?.string);
        try std.testing.expectEqualStrings(right_keys[2], hits[1].object.get("key").?.string);
        try std.testing.expectEqualStrings(left_keys[0], hits[2].object.get("key").?.string);
    }

    // =========================================================================
    // 4. Multi-Stage `prefetch` Exact Rescore (`dense` Matryoshka, `multi_dense` ColBERT,
    //    `missing: drop` vs `zero`, `score_threshold`, and Global `sparse` IDF)
    // =========================================================================
    {
        // 4A. 1-stage `prefetch` (emb_small [1,0]) -> `rescore` (emb_full [0,0,0.6,0] -> wait: [0,0,1,0] or [0.5,0.866,0,0]):
        //     Coarse emb_small ranks L1 > R2 > L0 > R0 > L2 > R1;
        //     Fine emb_full [0.6, 0.8, 0, 0] puts L2 (cosine 1.0) #1 and R0 (0.747) #2 ahead of L1 (0.635) and L0 (0.600)!
        const q_rescore1 =
            \\{
            \\  "kinds": ["catalog"],
            \\  "mode": "fresh",
            \\  "retrieve": {
            \\    "prefetch": {"vector": {"field": "emb_small", "nearest": {"dense": [1.0, 0.0]}}, "size": 6},
            \\    "rescore": {
            \\      "vector": {"field": "emb_full", "nearest": {"dense": [0.6, 0.8, 0.0, 0.0]}},
            \\      "score_threshold": 0.81
            \\    },
            \\    "size": 5
            \\  },
            \\  "limit": 5
            \\}
        ;
        const r_json = try Exchange.searchDslJson(a, io, remote_client, q_rescore1);
        defer a.free(r_json);
        const l_json = try Exchange.searchDslJson(a, io, local_client, q_rescore1);
        defer a.free(l_json);
        try std.testing.expectEqualStrings(payloadAfterCut(l_json), payloadAfterCut(r_json));

        var parsed = try std.json.parseFromSlice(std.json.Value, a, r_json, .{});
        defer parsed.deinit();
        const hits = parsed.value.object.get("hits").?.array.items;
        // L2 (1.0), R0 (~0.747), L1 (~0.635) survive >= 0.61; L0 (0.60), R2 (0.51), R1 (0.0) filtered!
        try std.testing.expectEqual(@as(usize, 3), hits.len);
        try std.testing.expectEqualStrings(left_keys[2], hits[0].object.get("key").?.string);
        try std.testing.expectApproxEqAbs(@as(f64, 1.0), jsonFloat(hits[0].object.get("score").?), 1e-4);
        try std.testing.expectEqualStrings(right_keys[0], hits[1].object.get("key").?.string);
        try std.testing.expectEqualStrings(left_keys[1], hits[2].object.get("key").?.string);

        // 4B. 2-stage `prefetch` -> `emb_full` -> `colbert` (`multi_dense`), comparing `missing: drop` vs `missing: zero` (R2 lacks colbert!)
        const q_rescore2_drop =
            \\{
            \\  "kinds": ["catalog"],
            \\  "mode": "fresh",
            \\  "retrieve": {
            \\    "prefetch": {
            \\      "prefetch": {"vector": {"field": "emb_small", "nearest": {"dense": [1.0, 0.0]}}, "size": 6},
            \\      "rescore": {"vector": {"field": "emb_full", "nearest": {"dense": [1.0, 0.0, 0.0, 0.0]}}},
            \\      "size": 5
            \\    },
            \\    "rescore": {
            \\      "vector": {"field": "colbert", "nearest": {"multi_dense": {"rows": 2, "values": [1.0, 0.0, 0.0, 1.0]}}},
            \\      "missing": "drop"
            \\    },
            \\    "size": 5
            \\  },
            \\  "limit": 5
            \\}
        ;
        const r_drop = try Exchange.searchDslJson(a, io, remote_client, q_rescore2_drop);
        defer a.free(r_drop);
        const l_drop = try Exchange.searchDslJson(a, io, local_client, q_rescore2_drop);
        defer a.free(l_drop);
        try std.testing.expectEqualStrings(payloadAfterCut(l_drop), payloadAfterCut(r_drop));

        var p_drop = try std.json.parseFromSlice(std.json.Value, a, r_drop, .{});
        defer p_drop.deinit();
        const drop_hits = p_drop.value.object.get("hits").?.array.items;
        // Top 5 from stage 1 are L0, L1, R0, R2, L2. R2 lacks colbert -> dropped => 4 hits; L2 has exact MaxSim = 2.0 (#1)!
        try std.testing.expectEqual(@as(usize, 4), drop_hits.len);
        try std.testing.expectEqualStrings(left_keys[2], drop_hits[0].object.get("key").?.string);
        try std.testing.expectApproxEqAbs(@as(f64, 2.0), jsonFloat(drop_hits[0].object.get("score").?), 1e-4);
        for (drop_hits) |h| {
            try std.testing.expect(!std.mem.eql(u8, right_keys[2], h.object.get("key").?.string));
        }

        const q_rescore2_zero =
            \\{
            \\  "kinds": ["catalog"],
            \\  "mode": "fresh",
            \\  "retrieve": {
            \\    "prefetch": {
            \\      "prefetch": {"vector": {"field": "emb_small", "nearest": {"dense": [1.0, 0.0]}}, "size": 6},
            \\      "rescore": {"vector": {"field": "emb_full", "nearest": {"dense": [1.0, 0.0, 0.0, 0.0]}}},
            \\      "size": 5
            \\    },
            \\    "rescore": {
            \\      "vector": {"field": "colbert", "nearest": {"multi_dense": {"rows": 2, "values": [1.0, 0.0, 0.0, 1.0]}}},
            \\      "missing": "zero"
            \\    },
            \\    "size": 5
            \\  },
            \\  "limit": 5
            \\}
        ;
        const r_zero = try Exchange.searchDslJson(a, io, remote_client, q_rescore2_zero);
        defer a.free(r_zero);
        const l_zero = try Exchange.searchDslJson(a, io, local_client, q_rescore2_zero);
        defer a.free(l_zero);
        try std.testing.expectEqualStrings(payloadAfterCut(l_zero), payloadAfterCut(r_zero));

        var p_zero = try std.json.parseFromSlice(std.json.Value, a, r_zero, .{});
        defer p_zero.deinit();
        const zero_hits = p_zero.value.object.get("hits").?.array.items;
        // R2 is retained at rank #5 with exact score 0.0!
        try std.testing.expectEqual(@as(usize, 5), zero_hits.len);
        try std.testing.expectEqualStrings(right_keys[2], zero_hits[4].object.get("key").?.string);
        try std.testing.expectApproxEqAbs(@as(f64, 0.0), jsonFloat(zero_hits[4].object.get("score").?), 1e-6);

        // 4C. Global Sparse IDF rescore across 2 shards (verifies op=1 sparse IDF stats ride into op=6 rescore!)
        const q_sparse_rescore =
            \\{
            \\  "kinds": ["catalog"],
            \\  "mode": "fresh",
            \\  "retrieve": {
            \\    "prefetch": {"vector": {"field": "emb_small", "nearest": {"dense": [1.0, 0.0]}}, "size": 6},
            \\    "rescore": {
            \\      "vector": {"field": "sparse_v", "nearest": {"sparse": {"indices": [1, 10, 30], "values": [1.0, 1.0, 1.0]}}},
            \\      "missing": "drop"
            \\    },
            \\    "size": 5
            \\  },
            \\  "limit": 5
            \\}
        ;
        const r_sp = try Exchange.searchDslJson(a, io, remote_client, q_sparse_rescore);
        defer a.free(r_sp);
        const l_sp = try Exchange.searchDslJson(a, io, local_client, q_sparse_rescore);
        defer a.free(l_sp);
        try std.testing.expectEqualStrings(payloadAfterCut(l_sp), payloadAfterCut(r_sp));

        var p_sp = try std.json.parseFromSlice(std.json.Value, a, r_sp, .{});
        defer p_sp.deinit();
        const sp_hits = p_sp.value.object.get("hits").?.array.items;
        // R2 lacks sparse_v -> dropped => 5 hits; L2 has rare dim 30 with weight 4.0 -> #1!
        try std.testing.expectEqual(@as(usize, 5), sp_hits.len);
        try std.testing.expectEqualStrings(left_keys[2], sp_hits[0].object.get("key").?.string);
        try std.testing.expect(jsonFloat(sp_hits[0].object.get("score").?) > jsonFloat(sp_hits[1].object.get("score").?));
    }

    // =========================================================================
    // 5. Distributed `mmr` Diversity Reranking + FrozenWindow Pagination Parity
    // =========================================================================
    {
        // Relevance for emb_full query [1, 0, 0, 0]:
        //   L0 = 1.000, L1 = 0.999, R0 = 0.980, R2 = 0.850, L2 = 0.600, R1 = 0.000
        // Notice L0, L1, R0 are all in Cluster A (~[1,0,0,0]), while R1=[0,0,1,0] & L2=[0.6,0.8,0,0] are diverse!
        // With lambda = 1.0 -> exact relevance order: [L0, L1, R0, R2, L2, R1]
        // With lambda = 0.3 -> L0 is #1, then a diverse vector (R1 or L2) MUST jump ahead of near-duplicate L1!
        const q_mmr_rel =
            \\{
            \\  "kinds": ["catalog"],
            \\  "mode": "fresh",
            \\  "retrieve": {
            \\    "prefetch": {"vector": {"field": "emb_small", "nearest": {"dense": [1.0, 0.0]}}, "size": 6},
            \\    "rescore": {"vector": {"field": "emb_full", "nearest": {"dense": [1.0, 0.0, 0.0, 0.0]}}},
            \\    "size": 6,
            \\    "mmr": {"field": "emb_full", "lambda": 1.0, "candidates": 6}
            \\  },
            \\  "limit": 6
            \\}
        ;
        const r_rel = try Exchange.searchDslJson(a, io, remote_client, q_mmr_rel);
        defer a.free(r_rel);
        const l_rel = try Exchange.searchDslJson(a, io, local_client, q_mmr_rel);
        defer a.free(l_rel);
        try std.testing.expectEqualStrings(payloadAfterCut(l_rel), payloadAfterCut(r_rel));

        var p_rel = try std.json.parseFromSlice(std.json.Value, a, r_rel, .{});
        defer p_rel.deinit();
        const rel_hits = p_rel.value.object.get("hits").?.array.items;
        try std.testing.expectEqual(@as(usize, 6), rel_hits.len);
        try std.testing.expectEqualStrings(left_keys[0], rel_hits[0].object.get("key").?.string);
        try std.testing.expectEqualStrings(left_keys[1], rel_hits[1].object.get("key").?.string);
        try std.testing.expectEqualStrings(right_keys[0], rel_hits[2].object.get("key").?.string);

        const q_mmr_div =
            \\{
            \\  "kinds": ["catalog"],
            \\  "mode": "fresh",
            \\  "retrieve": {
            \\    "prefetch": {"vector": {"field": "emb_small", "nearest": {"dense": [1.0, 0.0]}}, "size": 6},
            \\    "rescore": {"vector": {"field": "emb_full", "nearest": {"dense": [1.0, 0.0, 0.0, 0.0]}}},
            \\    "size": 6,
            \\    "mmr": {"field": "emb_full", "lambda": 0.3, "candidates": 6}
            \\  },
            \\  "limit": 6
            \\}
        ;
        const r_div = try Exchange.searchDslJson(a, io, remote_client, q_mmr_div);
        defer a.free(r_div);
        const l_div = try Exchange.searchDslJson(a, io, local_client, q_mmr_div);
        defer a.free(l_div);
        try std.testing.expectEqualStrings(payloadAfterCut(l_div), payloadAfterCut(r_div));

        var p_div = try std.json.parseFromSlice(std.json.Value, a, r_div, .{});
        defer p_div.deinit();
        const div_hits = p_div.value.object.get("hits").?.array.items;
        try std.testing.expectEqual(@as(usize, 6), div_hits.len);
        // Rank #1 stays L0 (highest relevance), rank #2 MUST NOT be near-duplicate L1!
        try std.testing.expectEqualStrings(left_keys[0], div_hits[0].object.get("key").?.string);
        try std.testing.expect(!std.mem.eql(u8, left_keys[1], div_hits[1].object.get("key").?.string));
        // Specifically R1 ([0,0,1,0], sim=0 to L0) or L2 ([0.6,0.8,0,0], sim=0.6) beats L1 (sim=0.999)!
        try std.testing.expect(
            std.mem.eql(u8, right_keys[1], div_hits[1].object.get("key").?.string) or
                std.mem.eql(u8, left_keys[2], div_hits[1].object.get("key").?.string),
        );

        // FrozenWindow cursor pagination WITH `inner_hits` + `rescore` + `mmr`:
        const q_fw_page =
            \\{
            \\  "kinds": ["catalog"],
            \\  "mode": "fresh",
            \\  "filter": {
            \\    "json_nested": {
            \\      "field": "meta",
            \\      "path": "items",
            \\      "where": {"term": {"field": "color", "value": "red"}},
            \\      "inner_hits": {"name": "reds", "size": 1}
            \\    }
            \\  },
            \\  "retrieve": {
            \\    "prefetch": {"vector": {"field": "emb_small", "nearest": {"dense": [1.0, 0.0]}}, "size": 6},
            \\    "rescore": {"vector": {"field": "emb_full", "nearest": {"dense": [1.0, 0.0, 0.0, 0.0]}}},
            \\    "size": 6,
            \\    "mmr": {"field": "emb_full", "lambda": 0.4, "candidates": 6}
            \\  },
            \\  "limit": 2,
            \\  "page": {"lifetime_ms": 30000}
            \\}
        ;
        const fw1_res = try Exchange.searchDslRaw(a, io, remote_client, q_fw_page);
        defer fw1_res.release();
        const fw1 = fw1_res.value().search;
        try std.testing.expectEqual(@as(usize, 2), fw1.hits.len);
        try std.testing.expectEqualStrings("reds", fw1.hits[0].inner_hits[0].name);
        const fw2_json = try Exchange.nextPageJson(a, io, remote_client, fw1.page.?.cursor, 2, 2);
        defer a.free(fw2_json);
        var fw2_parsed = try std.json.parseFromSlice(std.json.Value, a, fw2_json, .{});
        defer fw2_parsed.deinit();
        const fw2_hits = fw2_parsed.value.object.get("hits").?.array.items;
        try std.testing.expectEqual(@as(usize, 2), fw2_hits.len);
        try std.testing.expect(fw2_hits[0].object.get("inner_hits").?.object.get("reds") != null);
        try std.testing.expect(fw2_hits[1].object.get("inner_hits").?.object.get("reds") != null);
    }

    // =========================================================================
    // 6. Phase A (ZS-339): 1-Branch Passthrough Scores + `min_score` + Cached `inner_hits`
    // =========================================================================
    {
        // Single-vector DSL (both implicit default and explicit `nav: automatic`) MUST preserve
        // true cosine similarity (~1.0 for L0, NOT RRF <= 0.01639!) and honor `min_score: 0.9`!
        const q_vec_plain =
            \\{
            \\  "kinds": ["catalog"],
            \\  "mode": "fresh",
            \\  "retrieve": {
            \\    "vector": {"field": "emb_full", "nearest": {"dense": [1.0, 0.0, 0.0, 0.0]}}
            \\  },
            \\  "min_score": 0.95,
            \\  "limit": 6
            \\}
        ;
        const r_vp = try Exchange.searchDslJson(a, io, remote_client, q_vec_plain);
        defer a.free(r_vp);
        const l_vp = try Exchange.searchDslJson(a, io, local_client, q_vec_plain);
        defer a.free(l_vp);
        try std.testing.expectEqualStrings(payloadAfterCut(l_vp), payloadAfterCut(r_vp));

        var p_vp = try std.json.parseFromSlice(std.json.Value, a, r_vp, .{});
        defer p_vp.deinit();
        const vp_hits = p_vp.value.object.get("hits").?.array.items;
        // Cosine scores `(1+cos)/2`: L0 (1.000), L1 (0.9995), R0 (0.990) >= 0.95; R2 (0.925), L2 (0.800), R1 (0.500) drop!
        try std.testing.expectEqual(@as(usize, 3), vp_hits.len);
        try std.testing.expectEqualStrings(left_keys[0], vp_hits[0].object.get("key").?.string);
        try std.testing.expect(jsonFloat(vp_hits[0].object.get("score").?) > 0.99);
        try std.testing.expect(p_vp.value.object.get("window") != null);

        // Two `inner_hits` specs targeting the same `.json` field with `source: false`
        // (exercises Core-stored `.json` extraction without BREBDY01 + per-hit JSON DOM cache).
        const q_multi_ih =
            \\{
            \\  "kinds": ["catalog"],
            \\  "mode": "fresh",
            \\  "source": false,
            \\  "filter": {
            \\    "and": [
            \\      {
            \\        "json_nested": {
            \\          "field": "meta",
            \\          "path": "items",
            \\          "where": {"term": {"field": "color", "value": "red"}},
            \\          "inner_hits": {"name": "reds", "size": 2}
            \\        }
            \\      },
            \\      {
            \\        "json_nested": {
            \\          "field": "meta",
            \\          "path": "items",
            \\          "where": {"range": {"field": "price", "gte": 10}},
            \\          "inner_hits": {"name": "priced", "size": 2}
            \\        }
            \\      }
            \\    ]
            \\  },
            \\  "limit": 6
            \\}
        ;
        const r_mih = try Exchange.searchDslJson(a, io, remote_client, q_multi_ih);
        defer a.free(r_mih);
        var p_mih = try std.json.parseFromSlice(std.json.Value, a, r_mih, .{});
        defer p_mih.deinit();
        const mih_hits = p_mih.value.object.get("hits").?.array.items;
        try std.testing.expect(mih_hits.len > 0);
        for (mih_hits) |h| {
            try std.testing.expect(h.object.get("_source") == null);
            const ih_obj = h.object.get("inner_hits").?.object;
            try std.testing.expect(ih_obj.get("reds").?.object.get("hits").?.array.items.len > 0);
            try std.testing.expect(ih_obj.get("priced").?.object.get("hits").?.array.items.len > 0);
            try std.testing.expect(ih_obj.get("reds").?.object.get("hits").?.array.items[0].object.get("_source") != null);
            try std.testing.expect(ih_obj.get("priced").?.object.get("hits").?.array.items[0].object.get("_source") != null);
        }
    }
}
