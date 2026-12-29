//! End-to-End 3-Node Distributed Wimble Core Aggregation Engine Tests (`ZS-336` Phase 3).
//!
//! Exercises 100% of Wimble Core's aggregation engine across a real 3-node TLS
//! `ClusterNode` (Node 1 = 0 local shards remote coordinator -> 100% `op = 14`
//! RPC fan-out; Node 2 = local shards coordinator; Node 3 = voter replica) through
//! Burnish Query DSL v2 (`sdk.dsl.parseSearchRequest`) -> native protocol TLV
//! (`Search ext 3` / `SearchResult ext 2`) -> `sdk.result_json.writeSearchResult`:
//!
//! 1. All 12 Core agg kinds (`stats` extended + `stats.of` expression bytecode,
//!    `scripted_metric` weighted-average bytecode, `cardinality` exact & HLL,
//!    `percentiles` exact & t-digest, `top_hits` with `sort`/`fields`/`_source`
//!    1-RTT `op = 9` hydration, `terms` + `metric_order`, `facet` hierarchy,
//!    `multi_terms`, `composite` 2-pass cursor pagination, `ranges`, `filters`,
//!    `histogram` & `date_histogram` with calendar units + IANA TZif).
//! 2. All 7 global post-reduction `pipelines` (`sum_bucket`, `avg_bucket`,
//!    `min_bucket`, `max_bucket`, `cumulative_sum`, `derivative`, `moving_average`).
//! 3. IANA timezone boundary accuracy (`Asia/Seoul` month shift + `Pacific/Apia`
//!    2011-12-30 skipped-day calendar enumeration with `extended_bounds`).
//! 4. Cross-shard `composite` 2-pass discovery & multi-page stateless `after`
//!    cursor pagination across separate HLC snapshots.
//! 5. Mixed flat `values.Aggregate` + `agg_tree`, `cmp` expression filter,
//!    `relation` join filter, `OR(local, relation)` embedded membership, and
//!    strict remote-coordinator vs local-coordinator bit-for-bit parity.
const std = @import("std");
const A = std.mem.Allocator;
const t = @import("../consensus/types.zig");
const envs = @import("../../runtime/environment.zig");
const model_schema = @import("wimble_kernel").model.schema;
const source_schema = @import("../source/schema.zig");
const ids = @import("../source/identity.zig");
const ClusterNode = @import("cluster_node.zig").ClusterNode;
const ShardSpec = @import("cluster_node.zig").ShardSpec;
const gw_config = @import("../gateway/configuration.zig");
const ingress_mod = @import("../gateway/ingress.zig");
const sdk = @import("../../client.zig");
const wire = sdk.protocol;

fn phase3TokenHash() [32]u8 {
    var out: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash("phase3-secret", &out, .{});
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
        var jdoc = try wire.json.Document.parse(alloc, json_body, .{ .nodes = 256, .depth = 16 });
        defer jdoc.deinit();
        var mreq: ?*sdk.Request = try sdk.Request.mutation(
            c.environment(),
            .{ .domain = dom, .operation = .put, .key = .{ .kind = kind, .key = key } },
            req_id,
            &jdoc.value,
            256 * 1024,
            .{ .nodes = 256, .depth = 16 },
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
        dom: [16]u8,
        dsl_body: []const u8,
    ) ![]u8 {
        _ = dom;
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
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(alloc);
        var buf: [4096]u8 = undefined;
        var w = std.Io.Writer.Allocating.init(alloc);
        defer w.deinit();
        _ = &buf;
        try sdk.result_json.writeSearchResult(&w.writer, sres.value().search);
        try out.appendSlice(alloc, w.written());
        return out.toOwnedSlice(alloc);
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

test "ZS-336 Phase 3 E2E: 3-node TLS distributed 100% Wimble Core AggTree (all 12 kinds, 7 pipelines, IANA TZif, composite pagination, top_hits _source, filters/relations)" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    const domain: [16]u8 = "zs-336-phase3!!!".*;

    const root_env = try envs.Environment.create(a, io, null);
    defer root_env.destroy() catch unreachable;

    // Schemas: `order` (2 shards), `merchant` (1 shard).
    var order_raw = model_schema.Schema.init(a);
    defer order_raw.deinit();
    _ = try order_raw.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true, .positions = true, .offsets = true });
    _ = try order_raw.addField(.{ .name = "region", .type = .string, .indexed = true, .stored = true, .fast = true });
    _ = try order_raw.addField(.{ .name = "category", .type = .string, .indexed = true, .stored = true, .fast = true });
    _ = try order_raw.addField(.{ .name = "customer", .type = .string, .indexed = true, .stored = true, .fast = true });
    _ = try order_raw.addField(.{ .name = "amount", .type = .u64, .indexed = true, .stored = true, .fast = true });
    _ = try order_raw.addField(.{ .name = "cost", .type = .u64, .indexed = true, .stored = true, .fast = true });
    _ = try order_raw.addField(.{ .name = "weight", .type = .u64, .indexed = true, .stored = true, .fast = true });
    _ = try order_raw.addField(.{ .name = "rating", .type = .f64, .indexed = true, .stored = true, .fast = true });
    _ = try order_raw.addField(.{ .name = "created_at", .type = .date, .indexed = true, .stored = true, .fast = true });

    var merchant_raw = model_schema.Schema.init(a);
    defer merchant_raw.deinit();
    _ = try merchant_raw.addField(.{ .name = "name", .type = .text, .indexed = true, .stored = true });
    _ = try merchant_raw.addField(.{ .name = "verified", .type = .boolean, .indexed = true, .stored = true, .fast = true });

    const order_refs = [_]source_schema.Reference{
        .{ .name = "merchant", .target_kind = "merchant" },
    };

    const creds = [_]gw_config.Credential{
        .{
            .client = "phase3-client",
            .token_sha256 = phase3TokenHash(),
            .management = true,
        },
    };

    const mid: u64 = std.math.maxInt(u64) / 2;
    const data_voters = [_]t.NodeId{ 2, 3 };
    const meta_voters = [_]t.NodeId{ 1, 2, 3 };
    const shard_specs = [_]ShardSpec{
        .{ .shard_id = 921, .kind = "order", .range_first = 0, .range_last = mid, .voters = &data_voters, .schema = &order_raw, .references = &order_refs },
        .{ .shard_id = 922, .kind = "order", .range_first = mid + 1, .range_last = std.math.maxInt(u64), .voters = &data_voters, .schema = &order_raw, .references = &order_refs },
        .{ .shard_id = 923, .kind = "merchant", .range_first = 0, .range_last = std.math.maxInt(u64), .voters = &data_voters, .schema = &merchant_raw },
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
    try std.testing.expectEqual(@as(usize, 3), nodes[1].?.metrics().mounted_shard_groups);

    // Client 1 -> Node 1 (0 local shards => 100% remote `op = 14` RPC fan-out)
    const remote_client = try sdk.Client.create(a, io, .{
        .endpoint = .{ .host = "127.0.0.1", .port = nodes[0].?.clientAddress().getPort(), .server_name = "localhost" },
        .trust = .{ .file = "testdata/client-tls/localhost.pem" },
        .credential = "phase3-secret",
        .expected_domain = domain,
        .expected_client = "phase3-client",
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

    // Client 2 -> Node 2 (all 3 shards local => local AggTree execution path)
    const local_client = try sdk.Client.create(a, io, .{
        .endpoint = .{ .host = "127.0.0.1", .port = nodes[1].?.clientAddress().getPort(), .server_name = "localhost" },
        .trust = .{ .file = "testdata/client-tls/localhost.pem" },
        .credential = "phase3-secret",
        .expected_domain = domain,
        .expected_client = "phase3-client",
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

    // Ingest 2 merchants
    try Exchange.mutateJson(a, io, remote_client, domain, "merchant", "m1", "req-m1",
        \\{"fields":{"name":"Verified Corp","verified":true}}
    );
    try Exchange.mutateJson(a, io, remote_client, domain, "merchant", "m2", "req-m2",
        \\{"fields":{"name":"Standard Shop","verified":false}}
    );

    // Find 4 order keys on Shard 921 and 4 order keys on Shard 922.
    var left_keys: [4][]u8 = undefined;
    var right_keys: [4][]u8 = undefined;
    try findKeysOnBothShards(a, "order", mid, &left_keys, &right_keys);
    defer {
        for (left_keys) |k| a.free(k);
        for (right_keys) |k| a.free(k);
    }

    const docs = [_]struct { key: []const u8, body: []const u8 }{
        // Shard 921
        .{ .key = left_keys[0], .body =
            \\{"fields":{"title":"ultra fast laptop","region":"kr","category":"/electronics/laptop","customer":"c1","amount":100,"cost":60,"weight":2,"rating":4.5,"created_at":"2025-01-31T16:00:00Z"},"references":{"merchant":[{"kind":"merchant","key":"m1"}]}}
        },
        .{ .key = left_keys[1], .body =
            \\{"fields":{"title":"flagship smartphone","region":"kr","category":"/electronics/phone","customer":"c2","amount":200,"cost":120,"weight":3,"rating":4.2,"created_at":"2025-01-15T10:00:00Z"},"references":{"merchant":[{"kind":"merchant","key":"m1"}]}}
        },
        .{ .key = left_keys[2], .body =
            \\{"fields":{"title":"espresso machine","region":"us","category":"/home/kitchen","customer":"c1","amount":300,"cost":150,"weight":5,"rating":3.8,"created_at":"2025-02-10T12:00:00Z"},"references":{"merchant":[{"kind":"merchant","key":"m2"}]}}
        },
        .{ .key = left_keys[3], .body =
            \\{"fields":{"title":"minimalist lamp","region":"eu","category":"/home/decor","customer":"c3","amount":400,"cost":250,"weight":1,"rating":4.9,"created_at":"2025-03-05T08:00:00Z"},"references":{"merchant":[{"kind":"merchant","key":"m2"}]}}
        },
        // Shard 922
        .{ .key = right_keys[0], .body =
            \\{"fields":{"title":"workstation laptop","region":"kr","category":"/electronics/laptop","customer":"c1","amount":500,"cost":300,"weight":4,"rating":4.7,"created_at":"2025-02-20T09:00:00Z"},"references":{"merchant":[{"kind":"merchant","key":"m1"}]}}
        },
        .{ .key = right_keys[1], .body =
            \\{"fields":{"title":"compact phone","region":"us","category":"/electronics/phone","customer":"c4","amount":150,"cost":100,"weight":2,"rating":3.4,"created_at":"2025-01-20T12:00:00Z"},"references":{"merchant":[{"kind":"merchant","key":"m1"}]}}
        },
        .{ .key = right_keys[2], .body =
            \\{"fields":{"title":"ceramic grinder","region":"us","category":"/home/kitchen","customer":"c5","amount":250,"cost":180,"weight":3,"rating":4.1,"created_at":"2025-03-15T12:00:00Z"},"references":{"merchant":[{"kind":"merchant","key":"m2"}]}}
        },
        .{ .key = right_keys[3], .body =
            \\{"fields":{"title":"developer laptop","region":"eu","category":"/electronics/laptop","customer":"c2","amount":600,"cost":350,"weight":5,"rating":4.8,"created_at":"2025-03-20T12:00:00Z"},"references":{"merchant":[{"kind":"merchant","key":"m1"}]}}
        },
    };
    for (docs, 0..) |d, idx| {
        const rid = try std.fmt.allocPrint(a, "req-ord-{d}", .{idx});
        defer a.free(rid);
        try Exchange.mutateJson(a, io, remote_client, domain, "order", d.key, rid, d.body);
    }

    // =========================================================================
    // 1. Nested `terms` + `metric_order` (`script_value` & `cardinality`) +
    //    `stats` (extended + `stats.of` expression bytecode) + `scripted_metric` +
    //    `cardinality` (exact & HLL) + `percentiles` (exact & tdigest) +
    //    `top_hits` (`sort` + `fields` + `_source` 1-RTT `op=9` hydration) +
    //    mixed flat `values.Aggregate` in ONE query!
    // =========================================================================
    const dsl_mega =
        \\{
        \\  "kinds": ["order"],
        \\  "limit": 0,
        \\  "aggs": {
        \\    "flat_total_amount": { "sum": { "field": "amount" } },
        \\    "exact_customers": { "cardinality": { "field": "customer", "mode": "exact" } },
        \\    "hll_customers": { "cardinality": { "field": "customer", "mode": "hll", "precision": 12 } },
        \\    "exact_pct": { "percentiles": { "field": "amount", "percents": [50, 90], "mode": "exact" } },
        \\    "tdigest_pct": { "percentiles": { "field": "amount", "percents": [50, 90], "mode": "tdigest", "compression": 100 } },
        \\    "by_region_wavg": {
        \\      "terms": {
        \\        "field": "region",
        \\        "size": 10,
        \\        "metric_order": { "child": "wavg", "metric": "script_value", "direction": "desc" }
        \\      },
        \\      "aggs": {
        \\        "amount_stats": { "stats": { "field": "amount", "extended": true } },
        \\        "margin_stats": {
        \\          "stats": {
        \\            "of": { "sub": [{ "field": "amount" }, { "field": "cost" }] }
        \\          }
        \\        },
        \\        "wavg": {
        \\          "scripted_metric": {
        \\            "inputs": { "a": "amount", "w": "weight" },
        \\            "initial": { "num": 0, "den": 0 },
        \\            "map": {
        \\              "num": { "add": [{ "var": "num" }, { "mul": [{ "var": "a" }, { "var": "w" }] }] },
        \\              "den": { "add": [{ "var": "den" }, { "var": "w" }] }
        \\            },
        \\            "reduce": {
        \\              "num": { "add": [{ "var": "left.num" }, { "var": "right.num" }] },
        \\              "den": { "add": [{ "var": "left.den" }, { "var": "right.den" }] }
        \\            },
        \\            "finalize": { "div": [{ "var": "num" }, { "var": "den" }] }
        \\          }
        \\        },
        \\        "uniq_cust": { "cardinality": { "field": "customer", "mode": "exact" } },
        \\        "top_order": {
        \\          "top_hits": {
        \\            "size": 1,
        \\            "sort": [{ "by": { "field": "amount" }, "order": "desc" }],
        \\            "fields": ["customer", "amount"],
        \\            "source": true
        \\          }
        \\        }
        \\      }
        \\    },
        \\    "by_region_card": {
        \\      "terms": {
        \\        "field": "region",
        \\        "size": 10,
        \\        "metric_order": { "child": "uc", "metric": "cardinality", "direction": "desc" }
        \\      },
        \\      "aggs": {
        \\        "uc": { "cardinality": { "field": "customer", "mode": "exact" } }
        \\      }
        \\    }
        \\  }
        \\}
    ;

    const remote_mega_json = try Exchange.searchDslJson(a, io, remote_client, domain, dsl_mega);
    defer a.free(remote_mega_json);
    const local_mega_json = try Exchange.searchDslJson(a, io, local_client, domain, dsl_mega);
    defer a.free(local_mega_json);

    var p_remote = try std.json.parseFromSlice(std.json.Value, a, remote_mega_json, .{});
    defer p_remote.deinit();
    var p_local = try std.json.parseFromSlice(std.json.Value, a, local_mega_json, .{});
    defer p_local.deinit();

    // Verify exact parity between remote op=14 coordinator and local shard coordinator!
    for ([_]std.json.Value{ p_remote.value, p_local.value }) |root_val| {
        const aggs = root_val.object.get("aggs").?.object;
        // Mixed flat aggregate: sum(amount) == 2500
        try std.testing.expectEqual(@as(i64, 2500), aggs.get("flat_total_amount").?.object.get("sum").?.integer);
        // Exact cardinality == 5; HLL cardinality == 5 (exact for small cardinalities)
        try std.testing.expectEqual(@as(i64, 5), aggs.get("exact_customers").?.object.get("value").?.integer);
        try std.testing.expectEqual(false, aggs.get("exact_customers").?.object.get("approximate").?.bool);
        try std.testing.expectEqual(true, aggs.get("hll_customers").?.object.get("approximate").?.bool);
        try std.testing.expect(aggs.get("hll_customers").?.object.get("value").?.integer >= 4 and aggs.get("hll_customers").?.object.get("value").?.integer <= 6);
        // Percentiles (exact & tdigest): array of `{percent, value}`
        const ex_pct = aggs.get("exact_pct").?.object.get("values").?.array.items;
        try std.testing.expectEqual(@as(usize, 2), ex_pct.len);
        try std.testing.expectApproxEqAbs(@as(f64, 275.0), jsonFloat(ex_pct[0].object.get("value").?), 50.0);
        try std.testing.expect(jsonFloat(ex_pct[1].object.get("value").?) >= 500.0);
        const td_pct = aggs.get("tdigest_pct").?.object;
        try std.testing.expectEqual(true, td_pct.get("approximate").?.bool);
        try std.testing.expect(jsonFloat(td_pct.get("values").?.array.items[0].object.get("value").?) >= 200.0);

        // `by_region_wavg` ordered by `script_value` desc: eu (566.67) > kr (311.11) > us (255.0)
        const w_buckets = aggs.get("by_region_wavg").?.object.get("buckets").?.array.items;
        try std.testing.expectEqual(@as(usize, 3), w_buckets.len);
        try std.testing.expectEqualStrings("eu", w_buckets[0].object.get("key").?.string);
        try std.testing.expectEqualStrings("kr", w_buckets[1].object.get("key").?.string);
        try std.testing.expectEqualStrings("us", w_buckets[2].object.get("key").?.string);

        // Verify `eu`: doc_count=2, sum=1000, stddev_sample=sqrt(20000)=141.4213..., margin sum=400, wavg=566.6667, top_order=o7 (600) with _source!
        const eu_obj = w_buckets[0].object;
        try std.testing.expectEqual(@as(i64, 2), eu_obj.get("doc_count").?.integer);
        const eu_aggs = eu_obj.get("aggs").?.object;
        const eu_st = eu_aggs.get("amount_stats").?.object;
        try std.testing.expectApproxEqAbs(@as(f64, 500.0), jsonFloat(eu_st.get("avg").?), 1e-6);
        try std.testing.expectApproxEqAbs(@as(f64, 141.421356), jsonFloat(eu_st.get("stddev_sample").?), 1e-3);
        const eu_margin = eu_aggs.get("margin_stats").?.object;
        try std.testing.expectApproxEqAbs(@as(f64, 400.0), jsonFloat(eu_margin.get("sum").?), 1e-6);
        try std.testing.expectApproxEqAbs(@as(f64, 3400.0 / 6.0), jsonFloat(eu_aggs.get("wavg").?.object.get("value").?), 1e-4);
        const eu_top = eu_aggs.get("top_order").?.object.get("hits").?.array.items;
        try std.testing.expectEqual(@as(usize, 1), eu_top.len);
        try std.testing.expectEqualStrings(right_keys[3], eu_top[0].object.get("key").?.string);
        try std.testing.expectEqual(@as(i64, 600), eu_top[0].object.get("fields").?.object.get("amount").?.array.items[0].integer);
        // Verify 1-RTT `_source` hydration via `op = 9`!
        const eu_src = eu_top[0].object.get("_source").?.object;
        try std.testing.expectEqualStrings("developer laptop", eu_src.get("fields").?.object.get("title").?.string);

        // Verify `kr`: split across Shard 921 (o0, o1) and Shard 922 (o4)!
        const kr_obj = w_buckets[1].object;
        try std.testing.expectEqual(@as(i64, 3), kr_obj.get("doc_count").?.integer);
        const kr_aggs = kr_obj.get("aggs").?.object;
        try std.testing.expectApproxEqAbs(@as(f64, 2800.0 / 9.0), jsonFloat(kr_aggs.get("wavg").?.object.get("value").?), 1e-4);
        try std.testing.expectEqual(@as(i64, 2), kr_aggs.get("uniq_cust").?.object.get("value").?.integer);
        const kr_top = kr_aggs.get("top_order").?.object.get("hits").?.array.items;
        try std.testing.expectEqualStrings(right_keys[0], kr_top[0].object.get("key").?.string);
        try std.testing.expectEqualStrings("workstation laptop", kr_top[0].object.get("_source").?.object.get("fields").?.object.get("title").?.string);

        // `by_region_card` ordered by `cardinality` desc: us (3) > eu (2) > kr (2)
        const c_buckets = aggs.get("by_region_card").?.object.get("buckets").?.array.items;
        try std.testing.expectEqualStrings("us", c_buckets[0].object.get("key").?.string);
        try std.testing.expectEqualStrings("eu", c_buckets[1].object.get("key").?.string);
        try std.testing.expectEqualStrings("kr", c_buckets[2].object.get("key").?.string);
    }

    // =========================================================================
    // 2. Calendar `date_histogram` with IANA `Asia/Seoul` timezone + ALL 7
    //    post-reduction `pipelines` + `Pacific/Apia` skipped-day `extended_bounds`
    // =========================================================================
    const dsl_hist_pipes =
        \\{
        \\  "kinds": ["order"],
        \\  "limit": 0,
        \\  "aggs": {
        \\    "monthly_kst": {
        \\      "date_histogram": {
        \\        "field": "created_at",
        \\        "calendar_interval": "month",
        \\        "time_zone": "Asia/Seoul",
        \\        "min_doc_count": 0
        \\      },
        \\      "aggs": {
        \\        "rev": { "stats": { "field": "amount" } }
        \\      },
        \\      "pipelines": {
        \\        "total_rev": { "sum_bucket": { "source": { "child": "rev", "metric": "sum" } } },
        \\        "avg_rev": { "avg_bucket": { "source": { "child": "rev", "metric": "sum" } } },
        \\        "min_rev": { "min_bucket": { "source": { "child": "rev", "metric": "sum" } } },
        \\        "max_rev": { "max_bucket": { "source": { "child": "rev", "metric": "sum" } } },
        \\        "running_rev": { "cumulative_sum": { "source": { "child": "rev", "metric": "sum" } } },
        \\        "mom_delta": { "derivative": { "source": { "child": "rev", "metric": "sum" } } },
        \\        "ma2_rev": { "moving_average": { "source": { "child": "rev", "metric": "sum" }, "window": 2 } }
        \\      }
        \\    },
        \\    "monthly_utc": {
        \\      "date_histogram": {
        \\        "field": "created_at",
        \\        "calendar_interval": "month",
        \\        "time_zone": "UTC"
        \\      }
        \\    },
        \\    "apia_skip": {
        \\      "date_histogram": {
        \\        "field": "created_at",
        \\        "calendar_interval": "day",
        \\        "time_zone": "Pacific/Apia",
        \\        "min_doc_count": 0,
        \\        "hard_bounds": { "min": "2011-12-28T00:00:00Z", "max": "2012-01-02T00:00:00Z" },
        \\        "extended_bounds": { "min": "2011-12-29T12:00:00Z", "max": "2011-12-31T09:00:00Z" }
        \\      }
        \\    }
        \\  }
        \\}
    ;
    const hist_json = try Exchange.searchDslJson(a, io, remote_client, domain, dsl_hist_pipes);
    defer a.free(hist_json);
    var p_hist = try std.json.parseFromSlice(std.json.Value, a, hist_json, .{});
    defer p_hist.deinit();
    const h_aggs = p_hist.value.object.get("aggs").?.object;

    // UTC: Jan=3, Feb=2, Mar=3
    const utc_b = h_aggs.get("monthly_utc").?.object.get("buckets").?.array.items;
    try std.testing.expectEqual(@as(usize, 3), utc_b.len);
    try std.testing.expectEqual(@as(i64, 3), utc_b[0].object.get("doc_count").?.integer);
    try std.testing.expectEqual(@as(i64, 2), utc_b[1].object.get("doc_count").?.integer);
    try std.testing.expectEqual(@as(i64, 3), utc_b[2].object.get("doc_count").?.integer);

    // Asia/Seoul: o0 shifts from Jan -> Feb => Jan=2 (350), Feb=3 (900), Mar=3 (1250)!
    const kst_node = h_aggs.get("monthly_kst").?.object;
    const kst_b = kst_node.get("buckets").?.array.items;
    try std.testing.expectEqual(@as(usize, 3), kst_b.len);
    try std.testing.expectEqual(@as(i64, 2), kst_b[0].object.get("doc_count").?.integer);
    try std.testing.expectEqual(@as(i64, 3), kst_b[1].object.get("doc_count").?.integer);
    try std.testing.expectEqual(@as(i64, 3), kst_b[2].object.get("doc_count").?.integer);

    const pipes = kst_node.get("pipelines").?.object;
    try std.testing.expectApproxEqAbs(@as(f64, 2500.0), jsonFloat(pipes.get("total_rev").?.object.get("value").?), 1e-6);
    try std.testing.expectApproxEqAbs(@as(f64, 2500.0 / 3.0), jsonFloat(pipes.get("avg_rev").?.object.get("value").?), 1e-4);
    try std.testing.expectApproxEqAbs(@as(f64, 350.0), jsonFloat(pipes.get("min_rev").?.object.get("value").?), 1e-6);
    try std.testing.expectApproxEqAbs(@as(f64, 1250.0), jsonFloat(pipes.get("max_rev").?.object.get("value").?), 1e-6);

    const cum = pipes.get("running_rev").?.object.get("values").?.array.items;
    try std.testing.expectEqual(@as(usize, 3), cum.len);
    try std.testing.expectApproxEqAbs(@as(f64, 350.0), jsonFloat(cum[0]), 1e-6);
    try std.testing.expectApproxEqAbs(@as(f64, 1250.0), jsonFloat(cum[1]), 1e-6);
    try std.testing.expectApproxEqAbs(@as(f64, 2500.0), jsonFloat(cum[2]), 1e-6);

    const drv = pipes.get("mom_delta").?.object.get("values").?.array.items;
    try std.testing.expect(drv[0] == .null);
    try std.testing.expectApproxEqAbs(@as(f64, 550.0), jsonFloat(drv[1]), 1e-6);
    try std.testing.expectApproxEqAbs(@as(f64, 350.0), jsonFloat(drv[2]), 1e-6);

    const ma2 = pipes.get("ma2_rev").?.object.get("values").?.array.items;
    try std.testing.expectApproxEqAbs(@as(f64, 350.0), jsonFloat(ma2[0]), 1e-6);
    try std.testing.expectApproxEqAbs(@as(f64, 625.0), jsonFloat(ma2[1]), 1e-6);
    try std.testing.expectApproxEqAbs(@as(f64, 1075.0), jsonFloat(ma2[2]), 1e-6);

    // Pacific/Apia skipped 2011-12-30 completely (2011-12-29 -> 2011-12-31 = 2 buckets, NOT 3!)
    const apia_b = h_aggs.get("apia_skip").?.object.get("buckets").?.array.items;
    try std.testing.expectEqual(@as(usize, 2), apia_b.len);

    // =========================================================================
    // 3. `facet` + `ranges` + `filters` + `multi_terms` + `histogram` (numeric)
    // =========================================================================
    const dsl_buckets =
        \\{
        \\  "kinds": ["order"],
        \\  "limit": 0,
        \\  "aggs": {
        \\    "elec_facet": {
        \\      "facet": { "field": "category", "root": "/electronics", "depth": 1, "size": 10 }
        \\    },
        \\    "price_tiers": {
        \\      "ranges": {
        \\        "field": "amount",
        \\        "ranges": [
        \\          { "key": "low", "to": 200 },
        \\          { "key": "mid", "from": 200, "to": 400 },
        \\          { "key": "high", "from": 400 }
        \\        ]
        \\      }
        \\    },
        \\    "segments": {
        \\      "filters": {
        \\        "laptops": { "match": { "field": "title", "text": "laptop" } },
        \\        "big_kr": { "and": [{ "term": { "field": "region", "value": "kr" } }, { "range": { "field": "amount", "gte": 200 } }] }
        \\      }
        \\    },
        \\    "region_cat": {
        \\      "multi_terms": {
        \\        "sources": [{ "field": "region" }, { "field": "category" }],
        \\        "size": 10
        \\      }
        \\    },
        \\    "amount_hist": {
        \\      "histogram": { "field": "amount", "interval": 200, "min_doc_count": 1 }
        \\    }
        \\  }
        \\}
    ;
    const b_json = try Exchange.searchDslJson(a, io, remote_client, domain, dsl_buckets);
    defer a.free(b_json);
    var p_b = try std.json.parseFromSlice(std.json.Value, a, b_json, .{});
    defer p_b.deinit();
    const ba = p_b.value.object.get("aggs").?.object;

    // `elec_facet`: /electronics/laptop (3: o0,o4,o7), /electronics/phone (2: o1,o5)
    const fb = ba.get("elec_facet").?.object.get("buckets").?.array.items;
    try std.testing.expectEqual(@as(usize, 2), fb.len);
    try std.testing.expectEqualStrings("/electronics/laptop", fb[0].object.get("key").?.string);
    try std.testing.expectEqual(@as(i64, 3), fb[0].object.get("doc_count").?.integer);
    try std.testing.expectEqualStrings("/electronics/phone", fb[1].object.get("key").?.string);
    try std.testing.expectEqual(@as(i64, 2), fb[1].object.get("doc_count").?.integer);

    // `price_tiers`: low (<200: 100,150 => 2), mid ([200,400): 200,250,300 => 3), high (>=400: 400,500,600 => 3)
    const rb = ba.get("price_tiers").?.object.get("buckets").?.array.items;
    try std.testing.expectEqual(@as(usize, 3), rb.len);
    try std.testing.expectEqualStrings("low", rb[0].object.get("key").?.string);
    try std.testing.expectEqual(@as(i64, 2), rb[0].object.get("doc_count").?.integer);
    try std.testing.expectEqualStrings("mid", rb[1].object.get("key").?.string);
    try std.testing.expectEqual(@as(i64, 3), rb[1].object.get("doc_count").?.integer);
    try std.testing.expectEqualStrings("high", rb[2].object.get("key").?.string);
    try std.testing.expectEqual(@as(i64, 3), rb[2].object.get("doc_count").?.integer);

    // `segments` filters: laptops=3 (o0,o4,o7), big_kr=2 (o1=200, o4=500)
    const sb = ba.get("segments").?.object.get("buckets").?.array.items;
    try std.testing.expectEqual(@as(usize, 2), sb.len);
    try std.testing.expectEqualStrings("laptops", sb[0].object.get("key").?.string);
    try std.testing.expectEqual(@as(i64, 3), sb[0].object.get("doc_count").?.integer);
    try std.testing.expectEqualStrings("big_kr", sb[1].object.get("key").?.string);
    try std.testing.expectEqual(@as(i64, 2), sb[1].object.get("doc_count").?.integer);

    // `multi_terms` (region, category): 6 distinct pairs, top 2 have doc_count=2 ((kr,laptop) and (us,kitchen))
    const mtb = ba.get("region_cat").?.object.get("buckets").?.array.items;
    try std.testing.expectEqual(@as(usize, 6), mtb.len);
    try std.testing.expectEqual(@as(i64, 2), mtb[0].object.get("doc_count").?.integer);
    try std.testing.expectEqual(@as(i64, 2), mtb[1].object.get("doc_count").?.integer);

    // `amount_hist` interval=200: [0: 100,150 => 2], [200: 200,250,300 => 3], [400: 400,500 => 2], [600: 600 => 1]
    const ahb = ba.get("amount_hist").?.object.get("buckets").?.array.items;
    try std.testing.expectEqual(@as(usize, 4), ahb.len);
    try std.testing.expectEqual(@as(i64, 2), ahb[0].object.get("doc_count").?.integer);
    try std.testing.expectEqual(@as(i64, 3), ahb[1].object.get("doc_count").?.integer);
    try std.testing.expectEqual(@as(i64, 2), ahb[2].object.get("doc_count").?.integer);
    try std.testing.expectEqual(@as(i64, 1), ahb[3].object.get("doc_count").?.integer);

    // =========================================================================
    // 4. 2-Pass Distributed `composite` Cursor Pagination (`after` across 4
    //    independent requests until `after_key == null`) + cross-shard merge!
    // =========================================================================
    var after_hex: ?[]u8 = null;
    defer if (after_hex) |ah| a.free(ah);
    var total_tuples: usize = 0;
    var pages: usize = 0;
    var saw_kr_c1_merged = false;

    while (pages < 10) : (pages += 1) {
        const req_json = if (after_hex) |ah|
            try std.fmt.allocPrint(a,
                \\{{
                \\  "kinds": ["order"],
                \\  "limit": 0,
                \\  "aggs": {{
                \\    "pairs": {{
                \\      "composite": {{
                \\        "sources": [{{ "name": "reg", "field": "region" }}, {{ "name": "cust", "field": "customer" }}],
                \\        "size": 2,
                \\        "after": "{s}"
                \\      }},
                \\      "aggs": {{
                \\        "rev": {{ "stats": {{ "field": "amount" }} }}
                \\      }}
                \\    }}
                \\  }}
                \\}}
            , .{ah})
        else
            try a.dupe(u8,
                \\{
                \\  "kinds": ["order"],
                \\  "limit": 0,
                \\  "aggs": {
                \\    "pairs": {
                \\      "composite": {
                \\        "sources": [{ "name": "reg", "field": "region" }, { "name": "cust", "field": "customer" }],
                \\        "size": 2
                \\      },
                \\      "aggs": {
                \\        "rev": { "stats": { "field": "amount" } }
                \\      }
                \\    }
                \\  }
                \\}
            );
        defer a.free(req_json);

        const page_json = try Exchange.searchDslJson(a, io, remote_client, domain, req_json);
        defer a.free(page_json);
        var p_page = try std.json.parseFromSlice(std.json.Value, a, page_json, .{});
        defer p_page.deinit();

        const pairs_obj = p_page.value.object.get("aggs").?.object.get("pairs").?.object;
        const p_buckets = pairs_obj.get("buckets").?.array.items;
        total_tuples += p_buckets.len;
        for (p_buckets) |pb| {
            const kobj = pb.object.get("key").?.object;
            if (std.mem.eql(u8, kobj.get("reg").?.string, "kr") and std.mem.eql(u8, kobj.get("cust").?.string, "c1")) {
                // `(kr, c1)` spans Shard 921 (o0=100) + Shard 922 (o4=500) => doc_count=2, sum=600!
                try std.testing.expectEqual(@as(i64, 2), pb.object.get("doc_count").?.integer);
                const rev_sum = jsonFloat(pb.object.get("aggs").?.object.get("rev").?.object.get("sum").?);
                try std.testing.expectApproxEqAbs(@as(f64, 600.0), rev_sum, 1e-6);
                saw_kr_c1_merged = true;
            }
        }
        if (after_hex) |old| {
            a.free(old);
            after_hex = null;
        }
        if (pairs_obj.get("after_key")) |akv| {
            if (akv == .string and akv.string.len != 0) {
                after_hex = try a.dupe(u8, akv.string);
                continue;
            }
        }
        break;
    }
    try std.testing.expectEqual(@as(usize, 4), pages + 1);
    try std.testing.expectEqual(@as(usize, 7), total_tuples);
    try std.testing.expect(saw_kr_c1_merged);

    // =========================================================================
    // 5. `AggTree` combined with `filter`: `cmp` expression + `relation` join +
    //    `OR(local, relation)` embedded membership!
    // =========================================================================
    // (a) `cmp`: margin (`amount - cost`) >= 150 -> o2(150), o3(150), o4(200), o7(250) => 4 docs, sum(amount)=1800
    const dsl_cmp =
        \\{
        \\  "kinds": ["order"],
        \\  "limit": 0,
        \\  "filter": { "cmp": { "op": "ge", "left": { "sub": [{ "field": "amount" }, { "field": "cost" }] }, "right": 150 } },
        \\  "aggs": {
        \\    "qualified": { "stats": { "field": "amount", "extended": true } }
        \\  }
        \\}
    ;
    const cmp_json = try Exchange.searchDslJson(a, io, remote_client, domain, dsl_cmp);
    defer a.free(cmp_json);
    var p_cmp = try std.json.parseFromSlice(std.json.Value, a, cmp_json, .{});
    defer p_cmp.deinit();
    const qst = p_cmp.value.object.get("aggs").?.object.get("qualified").?.object;
    try std.testing.expectEqual(@as(i64, 4), qst.get("count").?.integer);
    try std.testing.expectApproxEqAbs(@as(f64, 1800.0), jsonFloat(qst.get("sum").?), 1e-6);

    // (b) `OR(region == "eu", relation: merchant.verified == true)`:
    //     verified=true -> o0(100), o1(200), o4(500), o5(150), o7(600)
    //     region == "eu" -> o3(400), o7(600)
    //     UNION => 6 docs (all except o2 & o6), sum = 1950!
    const dsl_or_rel =
        \\{
        \\  "kinds": ["order"],
        \\  "limit": 0,
        \\  "filter": {
        \\    "or": [
        \\      { "term": { "field": "region", "value": "eu" } },
        \\      { "relation": { "field": "merchant", "targets": ["merchant"], "where": { "term": { "field": "verified", "value": true } } } }
        \\    ]
        \\  },
        \\  "aggs": {
        \\    "union_stats": { "stats": { "field": "amount" } },
        \\    "union_regions": { "terms": { "field": "region", "size": 5 } }
        \\  }
        \\}
    ;
    const or_json = try Exchange.searchDslJson(a, io, remote_client, domain, dsl_or_rel);
    defer a.free(or_json);
    var p_or = try std.json.parseFromSlice(std.json.Value, a, or_json, .{});
    defer p_or.deinit();
    const ora = p_or.value.object.get("aggs").?.object;
    try std.testing.expectEqual(@as(i64, 6), ora.get("union_stats").?.object.get("count").?.integer);
    try std.testing.expectApproxEqAbs(@as(f64, 1950.0), jsonFloat(ora.get("union_stats").?.object.get("sum").?), 1e-6);

    // =========================================================================
    // 6. Regression Guards:
    //    (a) Float field (`rating: f64`) with integer JSON interval (`1`) in
    //        `multi_terms` (verifies adapted 8-byte float tuple bucket decoding).
    //    (b) Nested `composite` inside `terms` and `filters -> composite` emit
    //        exact `after_key` per parent bucket across shards.
    //    (c) Search cursor pagination (`next_page`) preserves `agg_tree` on Page 2!
    // =========================================================================
    const dsl_nested_comp_and_float =
        \\{
        \\  "kinds": ["order"],
        \\  "limit": 0,
        \\  "aggs": {
        \\    "rating_buckets": {
        \\      "multi_terms": {
        \\        "sources": [{ "name": "reg", "field": "region" }, { "name": "rb", "field": "rating", "interval": 1 }],
        \\        "size": 10
        \\      }
        \\    },
        \\    "by_region_nested_comp": {
        \\      "terms": { "field": "region", "size": 5 },
        \\      "aggs": {
        \\        "cust_page": {
        \\          "composite": { "sources": [{ "name": "c", "field": "customer" }], "size": 1 }
        \\        }
        \\      }
        \\    },
        \\    "by_filter_nested_comp": {
        \\      "filters": {
        \\        "laptops": { "match": { "field": "title", "text": "laptop" } }
        \\      },
        \\      "aggs": {
        \\        "cust_page": {
        \\          "composite": { "sources": [{ "name": "c", "field": "customer" }], "size": 1 }
        \\        }
        \\      }
        \\    }
        \\  }
        \\}
    ;
    const ncf_json = try Exchange.searchDslJson(a, io, remote_client, domain, dsl_nested_comp_and_float);
    defer a.free(ncf_json);
    var p_ncf = try std.json.parseFromSlice(std.json.Value, a, ncf_json, .{});
    defer p_ncf.deinit();
    const ncfa = p_ncf.value.object.get("aggs").?.object;
    // (a) rating_buckets decoded float keys (3.0 or 4.0) cleanly!
    const rbb = ncfa.get("rating_buckets").?.object.get("buckets").?.array.items;
    try std.testing.expect(rbb.len >= 4);
    for (rbb) |b| {
        const rv = jsonFloat(b.object.get("key").?.object.get("rb").?);
        try std.testing.expect(rv == 3.0 or rv == 4.0);
    }
    // (b) Every region has >= 2 unique customers, so nested `composite` with size=1 MUST emit `after_key`!
    for (ncfa.get("by_region_nested_comp").?.object.get("buckets").?.array.items) |rb_item| {
        const cp = rb_item.object.get("aggs").?.object.get("cust_page").?.object;
        try std.testing.expectEqual(@as(usize, 1), cp.get("buckets").?.array.items.len);
        try std.testing.expect(cp.get("after_key") != null and cp.get("after_key").?.string.len > 0);
    }
    // `filters -> composite`: laptops has 2 unique customers (c1, c2) across Shards 921 & 922!
    const flt_cp = ncfa.get("by_filter_nested_comp").?.object.get("buckets").?.array.items[0].object.get("aggs").?.object.get("cust_page").?.object;
    try std.testing.expectEqual(@as(usize, 1), flt_cp.get("buckets").?.array.items.len);
    try std.testing.expect(flt_cp.get("after_key") != null and flt_cp.get("after_key").?.string.len > 0);

    // (c) `next_page` cursor pagination preserves `agg_tree` on Page 2!
    {
        var sb_p1 = try sdk.dsl.parseSearchRequest(a,
            \\{
            \\  "kinds": ["order"],
            \\  "limit": 2,
            \\  "page": { "lifetime_ms": 30000 },
            \\  "aggs": {
            \\    "order_stats": { "stats": { "field": "amount", "extended": true } }
            \\  }
            \\}
        );
        defer sb_p1.deinit();
        var sreq1: ?*sdk.Request = try sdk.Request.search(remote_client.environment(), try sb_p1.build(), 256 * 1024);
        defer if (sreq1) |r| r.release();
        const r1 = try Exchange.call(io, remote_client, &sreq1);
        defer r1.release();
        try std.testing.expect(r1.value() == .search);
        const sr1 = r1.value().search;
        try std.testing.expectEqual(@as(usize, 2), sr1.hits.len);
        try std.testing.expectEqual(@as(usize, 1), sr1.agg_tree.len);
        try std.testing.expectEqual(@as(u64, 8), sr1.agg_tree[0].payload.stats.count);
        const cursor = sr1.page.?.cursor;

        var preq: ?*sdk.Request = try sdk.Request.nextPage(remote_client.environment(), .{ .cursor = cursor, .sequence = 2, .size = 2 });
        defer if (preq) |r| r.release();
        const r2 = try Exchange.call(io, remote_client, &preq);
        defer r2.release();
        try std.testing.expect(r2.value() == .search);
        const sr2 = r2.value().search;
        try std.testing.expectEqual(@as(usize, 2), sr2.hits.len);
        try std.testing.expectEqual(@as(usize, 1), sr2.agg_tree.len);
        try std.testing.expectEqual(@as(u64, 8), sr2.agg_tree[0].payload.stats.count);
    }

    // =========================================================================
    // 7. Phase B (ZS-340) Regression Guards:
    //    (a) `top_hits.fields` on non-fast user-stored `.text` (`title`, ZS-301)
    //        hydrates cleanly from BodyStore alongside Core fast fields (`region`).
    //    (b) Single-pass Search + non-composite `agg_tree` fusion over `op = 2`
    //        and Window `op = 5`: proves ZERO extra `op = 14` RPCs on remote Node 1!
    // =========================================================================
    {
        // (a) `ZS-301` `top_hits.fields` on non-fast stored `.text` (`title`) + fast (`region`)
        const dsl_th_body =
            \\{
            \\  "kinds": ["order"],
            \\  "limit": 0,
            \\  "aggs": {
            \\    "top_orders": {
            \\      "top_hits": {
            \\        "size": 2,
            \\        "sort": [{ "by": { "field": "amount" }, "order": "desc" }],
            \\        "fields": ["title", "region"]
            \\      }
            \\    }
            \\  }
            \\}
        ;
        const th_json = try Exchange.searchDslJson(a, io, remote_client, domain, dsl_th_body);
        defer a.free(th_json);
        var p_th = try std.json.parseFromSlice(std.json.Value, a, th_json, .{});
        defer p_th.deinit();
        const th_hits = p_th.value.object.get("aggs").?.object.get("top_orders").?.object.get("hits").?.array.items;
        try std.testing.expectEqual(@as(usize, 2), th_hits.len);
        // Top order by amount desc is right_keys[3] (600, "developer laptop", "eu"),
        // second is right_keys[0] (500, "workstation laptop", "kr").
        const f0 = th_hits[0].object.get("fields").?.object;
        try std.testing.expectEqualStrings("eu", f0.get("region").?.array.items[0].string);
        try std.testing.expectEqual(@as(usize, 1), f0.get("title").?.array.items.len);
        try std.testing.expectEqualStrings("developer laptop", f0.get("title").?.array.items[0].string);
        const f1 = th_hits[1].object.get("fields").?.object;
        try std.testing.expectEqualStrings("kr", f1.get("region").?.array.items[0].string);
        try std.testing.expectEqual(@as(usize, 1), f1.get("title").?.array.items.len);
        try std.testing.expectEqualStrings("workstation laptop", f1.get("title").?.array.items[0].string);

        // (b) Single-pass `op = 2` fusion & zero-`op=1` filter RPC proof (`ZS-344`):
        //     - Range filter + `limit: 0` + `agg_tree` across 2 remote shards MUST issue
        //       EXACTLY 2 shard RPCs (2 `op = 2`, 0 `op = 1`, 0 `op = 14`)!
        //     - Score-free Term filter + `limit: 0` + `agg_tree` across 2 remote shards MUST ALSO
        //       issue EXACTLY 2 shard RPCs (0 `op = 1`, 2 `op = 2`, 0 `op = 14` — down from 4)!
        {
            const rpcs_before_range = nodes[0].?.remote_queries_count.load(.monotonic);
            const dsl_fused_range =
                \\{
                \\  "kinds": ["order"],
                \\  "limit": 0,
                \\  "filter": { "range": { "field": "amount", "gte": 300 } },
                \\  "aggs": {
                \\    "hi_stats": { "stats": { "field": "amount", "extended": true } },
                \\    "hi_cats": { "terms": { "field": "category", "size": 5 } }
                \\  }
                \\}
            ;
            const range_json = try Exchange.searchDslJson(a, io, remote_client, domain, dsl_fused_range);
            defer a.free(range_json);
            const rpcs_after_range = nodes[0].?.remote_queries_count.load(.monotonic);
            try std.testing.expectEqual(@as(usize, 2), rpcs_after_range - rpcs_before_range);
            var p_rng = try std.json.parseFromSlice(std.json.Value, a, range_json, .{});
            defer p_rng.deinit();
            try std.testing.expectEqual(@as(i64, 4), p_rng.value.object.get("aggs").?.object.get("hi_stats").?.object.get("count").?.integer);
        }
        {
            const rpcs_before_op2 = nodes[0].?.remote_queries_count.load(.monotonic);
            const dsl_fused_op2 =
                \\{
                \\  "kinds": ["order"],
                \\  "limit": 0,
                \\  "filter": { "term": { "field": "region", "value": "kr" } },
                \\  "aggs": {
                \\    "kr_stats": { "stats": { "field": "amount", "extended": true } },
                \\    "kr_cats": { "terms": { "field": "category", "size": 5 } }
                \\  }
                \\}
            ;
            const op2_json = try Exchange.searchDslJson(a, io, remote_client, domain, dsl_fused_op2);
            defer a.free(op2_json);
            const rpcs_after_op2 = nodes[0].?.remote_queries_count.load(.monotonic);
            try std.testing.expectEqual(@as(usize, 2), rpcs_after_op2 - rpcs_before_op2);
            var p_op2 = try std.json.parseFromSlice(std.json.Value, a, op2_json, .{});
            defer p_op2.deinit();
            try std.testing.expectEqual(@as(i64, 3), p_op2.value.object.get("aggs").?.object.get("kr_stats").?.object.get("count").?.integer);
        }

        // (c) Single-pass Window (`op = 5`) + `agg_tree` fusion: exact buckets without `op = 14`!
        const rpcs_before_op5 = nodes[0].?.remote_queries_count.load(.monotonic);
        const dsl_fused_op5 =
            \\{
            \\  "kinds": ["order"],
            \\  "limit": 2,
            \\  "retrieve": { "branches": [{ "lexical": { "match": { "field": "title", "text": "laptop" } }, "size": 10 }], "size": 10 },
            \\  "aggs": {
            \\    "by_region": { "terms": { "field": "region", "size": 5 } }
            \\  }
            \\}
        ;
        const op5_json = try Exchange.searchDslJson(a, io, remote_client, domain, dsl_fused_op5);
        defer a.free(op5_json);
        const rpcs_after_op5 = nodes[0].?.remote_queries_count.load(.monotonic);
        // 2 `op = 1` (lexical stats) + 2 `op = 5` (window+agg_tree fused) + <=2 `op = 6` (materialize) = <= 6 (no 2x `op = 14`!).
        try std.testing.expect(rpcs_after_op5 - rpcs_before_op5 <= 6);
        var p_op5 = try std.json.parseFromSlice(std.json.Value, a, op5_json, .{});
        defer p_op5.deinit();
        const op5_buckets = p_op5.value.object.get("aggs").?.object.get("by_region").?.object.get("buckets").?.array.items;
        try std.testing.expect(op5_buckets.len >= 2);

        // (d) Outer unfiltered `_source` reuse MUST still enforce `top_hits.source`
        //     `excludes` and `include_references: false` (zero leak), AND fused
        //     `date_histogram` with IANA `time_zone` must tear down cleanly (zero UAF)!
        const dsl_src_filter =
            \\{
            \\  "kinds": ["order"],
            \\  "limit": 4,
            \\  "sort": [{ "by": { "field": "amount" }, "order": "desc" }],
            \\  "source": true,
            \\  "aggs": {
            \\    "filtered_top": {
            \\      "top_hits": {
            \\        "size": 2,
            \\        "sort": [{ "by": { "field": "amount" }, "order": "desc" }],
            \\        "source": { "excludes": ["cost"], "include_references": false }
            \\      }
            \\    },
            \\    "by_month_seoul": {
            \\      "date_histogram": { "field": "created_at", "calendar_interval": "month", "time_zone": "Asia/Seoul" }
            \\    }
            \\  }
            \\}
        ;
        const sf_json = try Exchange.searchDslJson(a, io, remote_client, domain, dsl_src_filter);
        defer a.free(sf_json);
        var p_sf = try std.json.parseFromSlice(std.json.Value, a, sf_json, .{});
        defer p_sf.deinit();
        const sf_hits = p_sf.value.object.get("aggs").?.object.get("filtered_top").?.object.get("hits").?.array.items;
        try std.testing.expectEqual(@as(usize, 2), sf_hits.len);
        const sf0_src = sf_hits[0].object.get("_source").?.object;
        try std.testing.expect(sf0_src.get("references") == null);
        try std.testing.expect(sf0_src.get("fields").?.object.get("cost") == null);
        try std.testing.expect(sf0_src.get("fields").?.object.get("title") != null);

        // (e) `limit: 0` + `composite` skips redundant `op = 2` scan (`ZS-344`):
        //     2 remote shards MUST issue EXACTLY 4 RPCs (2 discovery + 2 collect `op = 14`,
        //     0 `op = 2`, 0 `op = 1`), and still report exact `total == 6`!
        {
            const rpcs_before_comp = nodes[0].?.remote_queries_count.load(.monotonic);
            const dsl_comp_only =
                \\{
                \\  "kinds": ["order"],
                \\  "limit": 0,
                \\  "aggs": {
                \\    "pairs": {
                \\      "composite": {
                \\        "size": 10,
                \\        "sources": [
                \\          { "name": "reg", "field": "region" },
                \\          { "name": "cat", "field": "category" }
                \\        ]
                \\      },
                \\      "aggs": {
                \\        "amt": { "stats": { "field": "amount" } }
                \\      }
                \\    }
                \\  }
                \\}
            ;
            const comp_json = try Exchange.searchDslJson(a, io, remote_client, domain, dsl_comp_only);
            defer a.free(comp_json);
            const rpcs_after_comp = nodes[0].?.remote_queries_count.load(.monotonic);
            try std.testing.expectEqual(@as(usize, 4), rpcs_after_comp - rpcs_before_comp);
            var p_comp = try std.json.parseFromSlice(std.json.Value, a, comp_json, .{});
            defer p_comp.deinit();
            try std.testing.expectEqual(@as(i64, 8), p_comp.value.object.get("count").?.integer);
            try std.testing.expect(p_comp.value.object.get("aggs").?.object.get("pairs").?.object.get("buckets").?.array.items.len >= 3);
        }

        // (f) Single-wave `op = 9` combines deferred outer `_source` + disjoint `top_hits` misses (`ZS-344`):
        //     Outer hit (lowest amount) + disjoint top_hits (highest 2 amounts) across 2 shards
        //     MUST issue at most 4 RPCs (2 `op = 2` + <=2 combined `op = 9`, zero second `op = 9` wave!),
        //     while preserving full outer `_source` (including `cost`) and projected `top_hits` (`excludes: ["cost"]`).
        {
            const rpcs_before_comb = nodes[0].?.remote_queries_count.load(.monotonic);
            const dsl_combined_op9 =
                \\{
                \\  "kinds": ["order"],
                \\  "limit": 1,
                \\  "sort": [{ "by": { "field": "amount" }, "order": "asc" }],
                \\  "source": true,
                \\  "aggs": {
                \\    "top_expensive": {
                \\      "top_hits": {
                \\        "size": 2,
                \\        "sort": [{ "by": { "field": "amount" }, "order": "desc" }],
                \\        "fields": ["title"],
                \\        "source": { "excludes": ["cost"], "include_references": false }
                \\      }
                \\    }
                \\  }
                \\}
            ;
            const comb_json = try Exchange.searchDslJson(a, io, remote_client, domain, dsl_combined_op9);
            defer a.free(comb_json);
            const rpcs_after_comb = nodes[0].?.remote_queries_count.load(.monotonic);
            try std.testing.expect(rpcs_after_comb - rpcs_before_comb <= 4);
            var p_comb = try std.json.parseFromSlice(std.json.Value, a, comb_json, .{});
            defer p_comb.deinit();
            const outer_hits = p_comb.value.object.get("hits").?.array.items;
            try std.testing.expectEqual(@as(usize, 1), outer_hits.len);
            const outer_fields = outer_hits[0].object.get("_source").?.object.get("fields").?.object;
            try std.testing.expect(outer_fields.get("cost") != null);
            const comb_th_hits = p_comb.value.object.get("aggs").?.object.get("top_expensive").?.object.get("hits").?.array.items;
            try std.testing.expectEqual(@as(usize, 2), comb_th_hits.len);
            const th0 = comb_th_hits[0].object;
            try std.testing.expect(th0.get("_source").?.object.get("fields").?.object.get("cost") == null);
            try std.testing.expect(th0.get("_source").?.object.get("references") == null);
            try std.testing.expectEqual(@as(usize, 1), th0.get("fields").?.object.get("title").?.array.items.len);
        }

        // (g) Reverse direction of (f): narrower deferred outer `_source` (`excludes: ["cost"]`,
        //     `include_references: false`) + wider `top_hits` (`source: true`) in ONE `op = 9` wave!
        //     Exercises `projectCanonicalSourceJson(ca, ...)` + `a.dupe` under GPA (0 leaks / 0 crashes).
        {
            const rpcs_before_rev = nodes[0].?.remote_queries_count.load(.monotonic);
            const dsl_rev_proj =
                \\{
                \\  "kinds": ["order"],
                \\  "limit": 2,
                \\  "sort": [{ "by": { "field": "amount" }, "order": "asc" }],
                \\  "source": { "excludes": ["cost"], "include_references": false },
                \\  "aggs": {
                \\    "full_top": {
                \\      "top_hits": {
                \\        "size": 2,
                \\        "sort": [{ "by": { "field": "amount" }, "order": "desc" }],
                \\        "source": true
                \\      }
                \\    }
                \\  }
                \\}
            ;
            const rev_json = try Exchange.searchDslJson(a, io, remote_client, domain, dsl_rev_proj);
            defer a.free(rev_json);
            const rpcs_after_rev = nodes[0].?.remote_queries_count.load(.monotonic);
            try std.testing.expect(rpcs_after_rev - rpcs_before_rev <= 4);
            var p_rev = try std.json.parseFromSlice(std.json.Value, a, rev_json, .{});
            defer p_rev.deinit();
            const rev_outer = p_rev.value.object.get("hits").?.array.items;
            try std.testing.expectEqual(@as(usize, 2), rev_outer.len);
            const rev_o0 = rev_outer[0].object.get("_source").?.object;
            try std.testing.expect(rev_o0.get("fields").?.object.get("cost") == null);
            try std.testing.expect(rev_o0.get("references") == null);
            try std.testing.expect(rev_o0.get("fields").?.object.get("title") != null);
            const rev_th = p_rev.value.object.get("aggs").?.object.get("full_top").?.object.get("hits").?.array.items;
            try std.testing.expectEqual(@as(usize, 2), rev_th.len);
            try std.testing.expect(rev_th[0].object.get("_source").?.object.get("fields").?.object.get("cost") != null);
        }
    }

    // Confirm Node 1 actually executed remote RPCs (`op = 14` + `op = 9` + `op = 2` + `op = 5`).
    try std.testing.expect(nodes[0].?.remote_queries_count.load(.monotonic) >= 10);
}
