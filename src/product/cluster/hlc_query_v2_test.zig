//! End-to-End 3-Node Distributed Query Phase 1 Integration Tests (`ZS-334`).
//!
//! Exercises ALL Phase 1 capabilities across a real 3-node TLS `ClusterNode`
//! (Node 1 = 0 local shards remote coordinator; Nodes 2 & 3 = multi-shard data
//! nodes) + official `burnish_client` SDK + wire TLV `0xFE` extensions +
//! `result_json` serialization:
//! 1. Analyzed natural language (`analyzed_match` with `or`/`and`/`msm`/`fuzziness`/
//!    `synonyms`, `analyzed_phrase` with `slop`, `multi_match` `best_fields`/
//!    `most_fields`/`cross_fields`, `query_string`) + global BM25/highlight/explain
//!    + hybrid `window` RRF fusion.
//! 2. `positions.{analyzed, at_least, pattern}` with global Phase-1 pattern expansion.
//! 3. `OR(local full-text, cross-shard relation)` & `NOT relation` via `.relation_ref`
//!    -> `.membership_slot` (both non-window AND hybrid `window`).
//! 4. Polymorphic `relation` filters (`target_kinds: [...]` AND omitted = schema-pruned)
//!    + 2-hop chained polymorphic join (`article -> author -> org`).
//! 5. Same-HLC 1-RTT Top-K `include` hydration (multi-hop nested `author -> org`,
//!    polymorphic, `where`, `limit`, dangling/deleted target omitted cleanly, hub
//!    entity deduplication, JSON output, AND `next_page` hydration on regular &
//!    frozen window cursors).
//! 6. Schema `.auto` field kinds, `terms` (string & numeric), open/closed `range`
//!    (numeric, ISO-8601 datetime, IP, string), `boolean.filter` (exact 0.0 score),
//!    `min_score` (preserving population `count`/`aggregates`), bounded `offset`
//!    (and `offset + page` rejection), and `Predicate.compare_bindings` (`price < list_price`).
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
const logical = @import("../../protocol/search/query.zig");
const rels = @import("../../protocol/search/relations.zig");
const search_values = @import("../../protocol/search/values.zig");
const search_window = @import("../../protocol/search/window.zig");
const search_positions = @import("../../protocol/search/positions.zig");
const search_include = @import("../../protocol/search/include.zig");

fn phase1TokenHash() [32]u8 {
    var out: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash("phase1-secret", &out, .{});
    return out;
}

fn restrictedTokenHash() [32]u8 {
    var out: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash("restricted-secret", &out, .{});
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
        op: wire.types.Operation,
        kind: []const u8,
        key: []const u8,
        req_id: []const u8,
        json_body: []const u8,
    ) !void {
        var jdoc = try wire.json.Document.parse(alloc, json_body, .{ .nodes = 256, .depth = 16 });
        defer jdoc.deinit();
        var mreq: ?*sdk.Request = try sdk.Request.mutation(
            c.environment(),
            .{ .domain = dom, .operation = op, .key = .{ .kind = kind, .key = key } },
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

    fn search(io_: std.Io, c: *sdk.Client, req: wire.types.Search) !*sdk.Result {
        var sreq: ?*sdk.Request = try sdk.Request.search(c.environment(), req, 256 * 1024);
        defer if (sreq) |r| r.release();
        return call(io_, c, &sreq);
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

fn containsKey(hits: []const wire.types.Hit, key: []const u8) bool {
    for (hits) |h| if (std.mem.eql(u8, h.key, key)) return true;
    return false;
}

test "ZS-334 Phase 1 E2E: 3-node TLS distributed analyzed NL, positions, OR(local,relation), polymorphic relations, include, and ergonomics" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    const domain: [16]u8 = "zs-334-phase1!!!".*;

    const root_env = try envs.Environment.create(a, io, null);
    defer root_env.destroy() catch unreachable;

    // Schemas: `article` (2 shards), `author` (1 shard), `org` (1 shard).
    var article_raw = model_schema.Schema.init(a);
    defer article_raw.deinit();
    _ = try article_raw.addField(.{
        .name = "title",
        .type = .text,
        .indexed = true,
        .stored = true,
        .positions = true,
        .offsets = true,
        .query_synonyms = &.{.{ .input = "db", .output = "database" }},
    });
    _ = try article_raw.addField(.{
        .name = "body",
        .type = .text,
        .indexed = true,
        .stored = true,
        .positions = true,
        .offsets = true,
    });
    _ = try article_raw.addField(.{ .name = "category", .type = .string, .indexed = true, .stored = true, .fast = true });
    _ = try article_raw.addField(.{ .name = "price", .type = .u64, .indexed = true, .stored = true, .fast = true });
    _ = try article_raw.addField(.{ .name = "list_price", .type = .u64, .indexed = true, .stored = true, .fast = true });
    _ = try article_raw.addField(.{ .name = "published_at", .type = .date, .indexed = true, .stored = true, .fast = true });
    _ = try article_raw.addField(.{ .name = "ip", .type = .ip, .indexed = true, .stored = true, .fast = true });
    _ = try article_raw.addField(.{
        .name = "dense",
        .type = .vector,
        .vector_kind = .dense,
        .dimensions = 2,
        .metric = .dot,
        .vector_index = .{ .algorithm = .hnsw },
    });

    var author_raw = model_schema.Schema.init(a);
    defer author_raw.deinit();
    _ = try author_raw.addField(.{ .name = "name", .type = .text, .indexed = true, .stored = true });
    _ = try author_raw.addField(.{ .name = "tier", .type = .string, .indexed = true, .stored = true, .fast = true });
    _ = try author_raw.addField(.{ .name = "reputation", .type = .u64, .indexed = true, .stored = true, .fast = true });

    var org_raw = model_schema.Schema.init(a);
    defer org_raw.deinit();
    _ = try org_raw.addField(.{ .name = "name", .type = .text, .indexed = true, .stored = true });
    _ = try org_raw.addField(.{ .name = "country", .type = .string, .indexed = true, .stored = true, .fast = true });

    const article_refs = [_]source_schema.Reference{
        .{ .name = "creator", .target_kind = null }, // polymorphic: points to `author` OR `org`
    };
    const author_refs = [_]source_schema.Reference{
        .{ .name = "org", .target_kind = "org" },
    };

    const creds = [_]gw_config.Credential{
        .{
            .client = "phase1-client",
            .token_sha256 = phase1TokenHash(),
            .management = true,
        },
        .{
            .client = "restricted-client",
            .token_sha256 = restrictedTokenHash(),
            .permissions = .{ .read = true, .write = false, .admin = false },
            .kinds = &.{ "article", "author" },
        },
    };

    const mid: u64 = std.math.maxInt(u64) / 2;
    const data_voters = [_]t.NodeId{ 2, 3 };
    const meta_voters = [_]t.NodeId{ 1, 2, 3 };
    const shard_specs = [_]ShardSpec{
        .{ .shard_id = 911, .kind = "article", .range_first = 0, .range_last = mid, .voters = &data_voters, .schema = &article_raw, .references = &article_refs },
        .{ .shard_id = 912, .kind = "article", .range_first = mid + 1, .range_last = std.math.maxInt(u64), .voters = &data_voters, .schema = &article_raw, .references = &article_refs },
        .{ .shard_id = 913, .kind = "author", .range_first = 0, .range_last = std.math.maxInt(u64), .voters = &data_voters, .schema = &author_raw, .references = &author_refs },
        .{ .shard_id = 914, .kind = "org", .range_first = 0, .range_last = std.math.maxInt(u64), .voters = &data_voters, .schema = &org_raw },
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
    try std.testing.expectEqual(@as(usize, 4), nodes[1].?.metrics().mounted_shard_groups);

    const client = try sdk.Client.create(a, io, .{
        .endpoint = .{ .host = "127.0.0.1", .port = nodes[0].?.clientAddress().getPort(), .server_name = "localhost" },
        .trust = .{ .file = "testdata/client-tls/localhost.pem" },
        .credential = "phase1-secret",
        .expected_domain = domain,
        .expected_client = "phase1-client",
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

    // Find 2 article keys on Shard 911 and 2 article keys on Shard 912.
    var left_keys: [2][]u8 = undefined;
    var right_keys: [2][]u8 = undefined;
    try findKeysOnBothShards(a, "article", mid, &left_keys, &right_keys);
    defer {
        for (left_keys) |k| a.free(k);
        for (right_keys) |k| a.free(k);
    }
    const art0 = left_keys[0]; // shard 911
    const art1 = left_keys[1]; // shard 911
    const art2 = right_keys[0]; // shard 912
    const art3 = right_keys[1]; // shard 912

    // Populate `org`, `author`, and 4 `article` documents across both shards.
    try Exchange.mutateJson(a, io, client, domain, .put, "org", "org-kr", "o-kr", "{\"fields\":{\"name\":\"Seoul Systems Lab\",\"country\":\"KR\"}}");
    try Exchange.mutateJson(a, io, client, domain, .put, "org", "org-us", "o-us", "{\"fields\":{\"name\":\"Pacific Search Co\",\"country\":\"US\"}}");
    try Exchange.mutateJson(a, io, client, domain, .put, "author", "auth-alice", "a-alice", "{\"fields\":{\"name\":\"Alice Kim\",\"tier\":\"vip\",\"reputation\":950},\"references\":{\"org\":[{\"kind\":\"org\",\"key\":\"org-kr\"}]}}");
    try Exchange.mutateJson(a, io, client, domain, .put, "author", "auth-bob", "a-bob", "{\"fields\":{\"name\":\"Bob Lee\",\"tier\":\"std\",\"reputation\":200},\"references\":{\"org\":[{\"kind\":\"org\",\"key\":\"org-us\"}]}}");

    // art0 (shard 911): "Distributed Database Engine" + creator = auth-alice (vip -> org-kr) + dangling org-ghost
    try Exchange.mutateJson(
        a,
        io,
        client,
        domain,
        .put,
        "article",
        art0,
        "p-art0",
        "{\"fields\":{\"title\":\"Distributed Database Engine\",\"body\":\"fast zig vector search architecture\",\"category\":\"systems\",\"price\":100,\"list_price\":150,\"published_at\":\"2026-01-15T00:00:00Z\",\"ip\":\"10.0.0.10\",\"dense\":[1.0,0.0]},\"references\":{\"creator\":[{\"kind\":\"author\",\"key\":\"auth-alice\"},{\"kind\":\"org\",\"key\":\"org-ghost\"}]}}",
    );
    // art1 (shard 911): title has "Zig", body has "Search" (cross_fields match!), price == list_price (200), creator = auth-alice (shared hub!)
    try Exchange.mutateJson(
        a,
        io,
        client,
        domain,
        .put,
        "article",
        art1,
        "p-art1",
        "{\"fields\":{\"title\":\"Modern Zig Guide\",\"body\":\"inverted index search fundamentals\",\"category\":\"lang\",\"price\":200,\"list_price\":200,\"published_at\":\"2026-02-10T00:00:00Z\",\"ip\":\"10.0.0.20\",\"dense\":[0.8,0.6]},\"references\":{\"creator\":[{\"kind\":\"author\",\"key\":\"auth-alice\"}]}}",
    );
    // art2 (shard 912): title has "Cooking Recipes" (no DB/Zig), creator = auth-alice (vip) -> tests OR(local, relation)!
    try Exchange.mutateJson(
        a,
        io,
        client,
        domain,
        .put,
        "article",
        art2,
        "p-art2",
        "{\"fields\":{\"title\":\"Korean Cooking Recipes\",\"body\":\"warm kimchi stew and noodles\",\"category\":\"food\",\"price\":50,\"list_price\":80,\"published_at\":\"2026-03-01T00:00:00Z\",\"ip\":\"10.0.0.30\",\"dense\":[0.0,1.0]},\"references\":{\"creator\":[{\"kind\":\"author\",\"key\":\"auth-alice\"}]}}",
    );
    // art3 (shard 912): polymorphic creator = org-kr (direct org, NOT author!) + "database indexing"
    try Exchange.mutateJson(
        a,
        io,
        client,
        domain,
        .put,
        "article",
        art3,
        "p-art3",
        "{\"fields\":{\"title\":\"Cloud Database Notes\",\"body\":\"raft log storage engine design\",\"category\":\"cloud\",\"price\":300,\"list_price\":250,\"published_at\":\"2026-04-01T00:00:00Z\",\"ip\":\"10.0.0.40\",\"dense\":[0.6,0.8]},\"references\":{\"creator\":[{\"kind\":\"org\",\"key\":\"org-kr\"},{\"kind\":\"author\",\"key\":\"auth-bob\"}]}}",
    );

    // -------------------------------------------------------------------------
    // 1. Analyzed match (synonyms "db" -> "database", fuzziness, AND/OR/MSM),
    //    analyzed_phrase (slop), multi_match (cross_fields vs best_fields),
    //    query_string, highlight & explain across 2 remote shards.
    // -------------------------------------------------------------------------
    {
        // 1a. `analyzed_match` with synonym `"db"` matches `"Database"` on BOTH shards (art0 & art3) + highlight!
        const nodes_syn = [_]logical.Node{
            .{ .analyzed_match = .{ .field = "title", .text = "DB", .synonyms = true } },
        };
        const res = try Exchange.search(io, client, .{
            .kinds = &.{"article"},
            .query = .{ .plan = .{ .nodes = &nodes_syn, .root = 0 } },
            .mode = .fresh,
            .limit = 10,
            .highlight = .{ .fields = &.{"title"} },
            .explain = true,
        });
        defer res.release();
        try std.testing.expect(res.value() == .search);
        const sr = res.value().search;
        try std.testing.expectEqual(@as(u64, 2), sr.count);
        try std.testing.expect(containsKey(sr.hits, art0));
        try std.testing.expect(containsKey(sr.hits, art3));
        for (sr.hits) |h| {
            try std.testing.expect(h.highlights.len == 1);
            try std.testing.expect(h.explanation != null);
        }
    }
    {
        // 1b. `analyzed_match` with fuzziness=1 ("databse" -> "database")
        const nodes_fz = [_]logical.Node{
            .{ .analyzed_match = .{ .field = "title", .text = "databse", .fuzziness = 1, .synonyms = false } },
        };
        const res = try Exchange.search(io, client, .{
            .kinds = &.{"article"},
            .query = .{ .plan = .{ .nodes = &nodes_fz, .root = 0 } },
            .mode = .fresh,
            .limit = 10,
        });
        defer res.release();
        const sr = res.value().search;
        try std.testing.expectEqual(@as(u64, 2), sr.count);
        try std.testing.expect(containsKey(sr.hits, art0));
        try std.testing.expect(containsKey(sr.hits, art3));
    }
    {
        // 1c. `analyzed_phrase` with slop=1 ("fast vector" matches "fast zig vector" in art0)
        const nodes_ph = [_]logical.Node{
            .{ .analyzed_phrase = .{ .field = "body", .text = "Fast Vector", .slop = 1 } },
        };
        const res = try Exchange.search(io, client, .{
            .kinds = &.{"article"},
            .query = .{ .plan = .{ .nodes = &nodes_ph, .root = 0 } },
            .mode = .fresh,
            .limit = 10,
        });
        defer res.release();
        const sr = res.value().search;
        try std.testing.expectEqual(@as(u64, 1), sr.count);
        try std.testing.expectEqualStrings(art0, sr.hits[0].key);
    }
    {
        // 1d. `multi_match` `cross_fields` with `operator = .@"and"`: `"zig search"` spans
        //     `title` ("Modern Zig Guide") + `body` ("inverted index search...") on art1,
        //     plus both appear in `body` of art0!
        const mm_fields = [_]logical.WeightedField{
            .{ .field = "title", .boost = 2.0 },
            .{ .field = "body", .boost = 1.0 },
        };
        const nodes_cf = [_]logical.Node{
            .{ .multi_match = .{ .fields = &mm_fields, .text = "zig search", .mode = .cross_fields, .operator = .and_op } },
        };
        const res = try Exchange.search(io, client, .{
            .kinds = &.{"article"},
            .query = .{ .plan = .{ .nodes = &nodes_cf, .root = 0 } },
            .mode = .fresh,
            .limit = 10,
        });
        defer res.release();
        const sr = res.value().search;
        try std.testing.expectEqual(@as(u64, 2), sr.count);
        try std.testing.expect(containsKey(sr.hits, art0));
        try std.testing.expect(containsKey(sr.hits, art1));
    }
    {
        // 1e. `query_string`: `title:database AND (body:zig OR body:raft)` -> matches art0 & art3!
        const qs_fields = [_]logical.WeightedField{.{ .field = "title" }};
        const nodes_qs = [_]logical.Node{
            .{ .query_string = .{ .text = "title:database AND (body:zig OR body:raft)", .fields = &qs_fields } },
        };
        const res = try Exchange.search(io, client, .{
            .kinds = &.{"article"},
            .query = .{ .plan = .{ .nodes = &nodes_qs, .root = 0 } },
            .mode = .fresh,
            .limit = 10,
        });
        defer res.release();
        const sr = res.value().search;
        try std.testing.expectEqual(@as(u64, 2), sr.count);
        try std.testing.expect(containsKey(sr.hits, art0));
        try std.testing.expect(containsKey(sr.hits, art3));
    }

    // -------------------------------------------------------------------------
    // 2. `positions.{analyzed, pattern, at_least}` across 2 remote shards
    // -------------------------------------------------------------------------
    {
        // `pattern(prefix "arch")` near `analyzed("vector")` within slop=1 in `body` -> art0!
        // Plus `at_least(2 of [analyzed("raft"), pattern(prefix "stor"), analyzed("missing")])` -> art3!
        const pos_nodes = [_]search_positions.Node{
            .{ .analyzed = .{ .text = "Vector" } },
            .{ .pattern = .{ .kind = .prefix, .text = "arch", .max_expansions = 32 } },
            .{ .near = .{ .sources = &.{ 0, 1 }, .slop = 1, .ordered = true } },
            .{ .analyzed = .{ .text = "Raft" } },
            .{ .pattern = .{ .kind = .prefix, .text = "stor", .max_expansions = 32 } },
            .{ .analyzed = .{ .text = "nonexistent" } },
            .{ .at_least = .{ .sources = &.{ 3, 4, 5 }, .minimum = 2 } },
            .{ .or_sources = &.{ 2, 6 } },
        };
        const qnodes = [_]logical.Node{
            .{ .positions = .{ .field = "body", .nodes = &pos_nodes, .root = 7, .scoring = .span } },
        };
        const res = try Exchange.search(io, client, .{
            .kinds = &.{"article"},
            .query = .{ .plan = .{ .nodes = &qnodes, .root = 0 } },
            .mode = .fresh,
            .limit = 10,
        });
        defer res.release();
        const sr = res.value().search;
        try std.testing.expectEqual(@as(u64, 2), sr.count);
        try std.testing.expect(containsKey(sr.hits, art0));
        try std.testing.expect(containsKey(sr.hits, art3));
    }

    // -------------------------------------------------------------------------
    // 3. `OR(local full-text, cross-shard relation)` & `NOT relation`
    //    (both non-window AND hybrid `window`!)
    // -------------------------------------------------------------------------
    {
        // Relation condition 0: `creator -> author` where `tier == "vip"` (matches art0, art1, art2)
        const stage_q = [_]logical.Node{.{ .term = .{ .field = "tier", .value = "vip" } }};
        const stages = [_]rels.Stage{.{
            .field = "creator",
            .direction = .outgoing,
            .target_kind = "author",
            .query = .{ .nodes = &stage_q, .root = 0 },
        }};
        const conds = [_]rels.Condition{.{ .exists = .{ .stage = 0 } }};
        // Non-window OR: `title matches "cloud"` (art3) OR `relation_ref(0)` (art0, art1, art2) => ALL 4!
        // Also tests `OR(local, relation)` + `highlight` + `explain` (no `InvalidQueryGraph`!).
        const or_nodes = [_]logical.Node{
            .{ .analyzed_match = .{ .field = "title", .text = "cloud" } },
            .{ .relation_ref = 0 },
            .{ .boolean = .{ .should = &.{ 0, 1 }, .minimum_should_match = 1 } },
        };
        const res = try Exchange.search(io, client, .{
            .kinds = &.{"article"},
            .query = .{ .plan = .{ .nodes = &or_nodes, .root = 2 } },
            .relations = .{ .stages = &stages, .conditions = &conds, .root = null },
            .mode = .fresh,
            .limit = 10,
            .highlight = .{ .fields = &.{"title"} },
            .explain = true,
        });
        defer res.release();
        try std.testing.expectEqual(@as(u64, 4), res.value().search.count);
        for (res.value().search.hits) |h| {
            try std.testing.expect(h.explanation != null);
        }

        // NOT relation: `match_all` AND NOT `relation_ref(0)` => ONLY art3!
        const not_nodes = [_]logical.Node{
            .match_all,
            .{ .relation_ref = 0 },
            .{ .boolean = .{ .must = &.{0}, .must_not = &.{1} } },
        };
        const res_not = try Exchange.search(io, client, .{
            .kinds = &.{"article"},
            .query = .{ .plan = .{ .nodes = &not_nodes, .root = 2 } },
            .relations = .{ .stages = &stages, .conditions = &conds, .root = null },
            .mode = .fresh,
            .limit = 10,
        });
        defer res_not.release();
        try std.testing.expectEqual(@as(u64, 1), res_not.value().search.count);
        try std.testing.expectEqualStrings(art3, res_not.value().search.hits[0].key);

        // Hybrid `window` with outer `OR(title:"cloud", relation_ref(0))` + analyzed lexical + dense vector + offset=1!
        const lex_br_nodes = [_]logical.Node{
            .{ .analyzed_match = .{ .field = "title", .text = "database" } },
        };
        const branches = [_]search_window.Branch{
            .{ .source = .{ .lexical = .{ .nodes = &lex_br_nodes, .root = 0 } }, .size = 4 },
            .{ .source = .{ .vector = .{ .field = "dense", .scoring = .{ .nearest = .{ .dense = &.{ 1.0, 0.0 } } } } }, .size = 4, .navigation = .{ .mode = .exact } },
        };
        const res_w = try Exchange.search(io, client, .{
            .kinds = &.{"article"},
            .query = .{ .plan = .{ .nodes = &or_nodes, .root = 2 } },
            .relations = .{ .stages = &stages, .conditions = &conds, .root = null },
            .mode = .fresh,
            .limit = 2,
            .offset = 1,
            .window = .{ .branches = &branches, .fusion = .{ .rrf = 60.0 }, .size = 4 },
        });
        defer res_w.release();
        try std.testing.expectEqual(@as(u64, 4), res_w.value().search.count);
        try std.testing.expectEqual(@as(usize, 2), res_w.value().search.hits.len);
    }

    // -------------------------------------------------------------------------
    // 4. Polymorphic `relation` filters (`target_kinds` explicit AND omitted)
    //    + 2-hop chained join (`article -> author -> org`)
    // -------------------------------------------------------------------------
    {
        // 4a. Explicit polymorphic `target_kinds = &.{"author", "org"}` where `name` matches "seoul" OR "alice":
        //     `auth-alice` matches art0, art1, art2; `org-kr` ("Seoul Systems Lab") matches art3 => ALL 4!
        const poly_q = [_]logical.Node{
            .{ .analyzed_match = .{ .field = "name", .text = "alice seoul", .operator = .or_op } },
        };
        const poly_stages = [_]rels.Stage{.{
            .field = "creator",
            .direction = .outgoing,
            .target_kind = "",
            .target_kinds = &.{ "author", "org" },
            .query = .{ .nodes = &poly_q, .root = 0 },
        }};
        const poly_conds = [_]rels.Condition{.{ .exists = .{ .stage = 0 } }};
        const res = try Exchange.search(io, client, .{
            .kinds = &.{"article"},
            .query = .match_all,
            .relations = .{ .stages = &poly_stages, .conditions = &poly_conds, .root = 0 },
            .mode = .fresh,
            .limit = 10,
        });
        defer res.release();
        try std.testing.expectEqual(@as(u64, 4), res.value().search.count);

        // 4b. Omitted `target_kind` & `target_kinds` with `country = "KR"` (schema-pruned to `org` ONLY!) => art3!
        const kr_q = [_]logical.Node{.{ .term = .{ .field = "country", .value = "KR" } }};
        const pruned_stages = [_]rels.Stage{.{
            .field = "creator",
            .direction = .outgoing,
            .target_kind = "",
            .target_kinds = &.{},
            .query = .{ .nodes = &kr_q, .root = 0 },
        }};
        const res_pruned = try Exchange.search(io, client, .{
            .kinds = &.{"article"},
            .query = .match_all,
            .relations = .{ .stages = &pruned_stages, .conditions = &poly_conds, .root = 0 },
            .mode = .fresh,
            .limit = 10,
        });
        defer res_pruned.release();
        try std.testing.expectEqual(@as(u64, 1), res_pruned.value().search.count);
        try std.testing.expectEqualStrings(art3, res_pruned.value().search.hits[0].key);

        // 4c. 2-hop chained polymorphic join: `article --creator(poly: author|org)--> ... --org--> org(country=US)`
        //     `auth-bob` -> `org-us`, and `art3` references `auth-bob` => ONLY art3!
        const us_q = [_]logical.Node{.{ .term = .{ .field = "country", .value = "US" } }};
        const hop_stages = [_]rels.Stage{
            .{ .field = "creator", .direction = .outgoing, .target_kind = "", .target_kinds = &.{ "author", "org" } },
            .{ .input = 0, .field = "org", .direction = .outgoing, .target_kind = "org", .query = .{ .nodes = &us_q, .root = 0 } },
        };
        const hop_conds = [_]rels.Condition{
            .{ .exists = .{ .stage = 1 } },
            .{ .exists = .{ .stage = 0, .where = 0 } },
        };
        const res_hop = try Exchange.search(io, client, .{
            .kinds = &.{"article"},
            .query = .match_all,
            .relations = .{ .stages = &hop_stages, .conditions = &hop_conds, .root = 1 },
            .mode = .fresh,
            .limit = 10,
        });
        defer res_hop.release();
        try std.testing.expectEqual(@as(u64, 1), res_hop.value().search.count);
        try std.testing.expectEqualStrings(art3, res_hop.value().search.hits[0].key);
    }

    // -------------------------------------------------------------------------
    // 5. Same-HLC 1-RTT Top-K `include` hydration (multi-hop, polymorphic,
    //    `where`, dangling omitted, hub dedup, JSON serialization, `next_page`)
    // -------------------------------------------------------------------------
    {
        const org_inc = [_]search_include.Spec{.{
            .alias = "org",
            .field = "org",
            .direction = .outgoing,
            .targets = &.{"org"},
            .limit = 4,
        }};
        const inc_specs = [_]search_include.Spec{.{
            .alias = "creators",
            .field = "creator",
            .direction = .outgoing,
            .targets = &.{}, // polymorphic: hydrates BOTH `author` and `org`, skips dangling `org-ghost`!
            .limit = 10,
            .children = &org_inc,
        }};
        const res = try Exchange.search(io, client, .{
            .kinds = &.{"article"},
            .query = .match_all,
            .mode = .fresh,
            .limit = 10,
            .include = &inc_specs,
        });
        defer res.release();
        const sr = res.value().search;
        try std.testing.expectEqual(@as(u64, 4), sr.count);
        try std.testing.expect(sr.included != null);
        const inc = sr.included.?;
        // Distinct live included entities: `auth-alice`, `auth-bob`, `org-kr`, `org-us` (4 total — NO `org-ghost`, NO duplicates!).
        try std.testing.expectEqual(@as(usize, 4), inc.entities.len);
        for (inc.entities) |ent| {
            try std.testing.expect(!std.mem.eql(u8, ent.key, "org-ghost"));
            try std.testing.expect(ent.source_json != null);
            if (std.mem.eql(u8, ent.kind, "author") and std.mem.eql(u8, ent.key, "auth-alice")) {
                try std.testing.expectEqual(@as(usize, 1), ent.links.len);
                try std.testing.expectEqualStrings("org", ent.links[0].alias);
                try std.testing.expectEqual(@as(usize, 1), ent.links[0].refs.len);
                try std.testing.expectEqualStrings("org-kr", ent.links[0].refs[0].key);
            }
        }
        // Verify `art0` only links to `auth-alice` (dangling `org-ghost` was omitted from hit.links!).
        for (sr.hits) |h| {
            if (std.mem.eql(u8, h.key, art0)) {
                try std.testing.expectEqual(@as(usize, 1), h.links.len);
                try std.testing.expectEqualStrings("creators", h.links[0].alias);
                try std.testing.expectEqual(@as(usize, 1), h.links[0].refs.len);
                try std.testing.expectEqualStrings("auth-alice", h.links[0].refs[0].key);
            }
        }
        // Verify `result_json.writeSearchResult` emits valid JSON containing `"included"` and `"links"`.
        var jbuf: std.Io.Writer.Allocating = .init(a);
        defer jbuf.deinit();
        try sdk.result_json.writeSearchResult(&jbuf.writer, sr);
        const json_out = jbuf.written();
        try std.testing.expect(std.mem.indexOf(u8, json_out, "\"included\":{") != null);
        try std.testing.expect(std.mem.indexOf(u8, json_out, "\"auth-alice\"") != null);
        try std.testing.expect(std.mem.indexOf(u8, json_out, "\"links\":{\"creators\":") != null);
        var parsed_json = try wire.json.Document.parse(a, json_out, .{ .nodes = 4096, .depth = 32 });
        parsed_json.deinit();

        // Paged search (`limit=2`) + `next_page` hydrates `include` cleanly for Page 2!
        const p1_res = try Exchange.search(io, client, .{
            .kinds = &.{"article"},
            .query = .match_all,
            .mode = .fresh,
            .limit = 2,
            .page = .{ .lifetime_ns = 30 * std.time.ns_per_s },
            .include = &inc_specs,
        });
        defer p1_res.release();
        const p1 = p1_res.value().search;
        try std.testing.expectEqual(@as(usize, 2), p1.hits.len);
        try std.testing.expect(p1.included != null and p1.included.?.entities.len >= 1);

        var nreq: ?*sdk.Request = try sdk.Request.nextPage(client.environment(), .{ .cursor = p1.page.?.cursor, .sequence = 2, .size = 2 });
        defer if (nreq) |r| r.release();
        const p2_res = try Exchange.call(io, client, &nreq);
        defer p2_res.release();
        const p2 = p2_res.value().search;
        try std.testing.expectEqual(@as(usize, 2), p2.hits.len);
        try std.testing.expect(p2.included != null and p2.included.?.entities.len >= 1);
    }

    // -------------------------------------------------------------------------
    // 6. Basic Ergonomics: `.auto` field kinds, `terms`, schema-inferred `range`
    //    (numeric / ISO datetime / IP), `boolean.filter` (exact 0.0 score),
    //    `min_score` (preserves count & aggs), bounded `offset` (+ page reject),
    //    and `Predicate.compare_bindings` (`price < list_price`).
    // -------------------------------------------------------------------------
    {
        // 6a. `terms` (string AND u64) + `range` (ISO-8601 datetime + IP) + `boolean.filter` (0.0 score)
        const nodes_erg = [_]logical.Node{
            .{ .terms = .{ .field = "category", .values = &.{ "systems", "cloud" } } },
            .{ .terms = .{ .field = "price", .values = &.{ "100", "300" } } },
            .{ .range = .{
                .field = "published_at",
                .lower = .{ .value = .{ .string = "2026-01-01T00:00:00Z" }, .inclusive = true },
                .upper = .{ .value = .{ .string = "2026-03-01T00:00:00Z" }, .inclusive = false },
            } },
            .{ .range = .{
                .field = "ip",
                .lower = .{ .value = .{ .string = "10.0.0.1" }, .inclusive = true },
                .upper = .{ .value = .{ .string = "10.0.0.15" }, .inclusive = true },
            } },
            .{ .boolean = .{ .filter = &.{ 0, 1, 2, 3 } } },
        };
        const res = try Exchange.search(io, client, .{
            .kinds = &.{"article"},
            .query = .{ .plan = .{ .nodes = &nodes_erg, .root = 4 } },
            .mode = .fresh,
            .limit = 10,
        });
        defer res.release();
        const sr = res.value().search;
        try std.testing.expectEqual(@as(u64, 1), sr.count);
        try std.testing.expectEqualStrings(art0, sr.hits[0].key);
        // Pure `boolean.filter` contributes exact `0.0` score!
        try std.testing.expectEqual(@as(f32, 0.0), sr.hits[0].score);
    }
    {
        // 6b. Schema `.auto` field kinds + `Predicate.compare_bindings` (`price < list_price`):
        //     art0 (100 < 150) & art2 (50 < 80) match; art1 (200 == 200) & art3 (300 > 250) do NOT!
        const res = try Exchange.search(io, client, .{
            .kinds = &.{"article"},
            .query = .match_all,
            .mode = .fresh,
            .limit = 10,
            .analytics = .{
                .fields = &.{
                    .{ .name = "price", .kind = .auto },
                    .{ .name = "list_price", .kind = .auto },
                },
                .predicates = &.{.{ .compare_bindings = .{
                    .left = .{ .field = 0 },
                    .op = .lt,
                    .right = .{ .field = 1 },
                } }},
                .order = &.{.{ .key = .{ .value = .{ .field = 0 } }, .desc = false }},
                .projection = &.{ .{ .field = 0 }, .{ .field = 1 } },
            },
        });
        defer res.release();
        const sr = res.value().search;
        try std.testing.expectEqual(@as(u64, 2), sr.count);
        try std.testing.expectEqualStrings(art2, sr.hits[0].key); // price 50
        try std.testing.expectEqualStrings(art0, sr.hits[1].key); // price 100
        try std.testing.expectEqual(@as(u64, 50), sr.hits[0].values[0].?.unsigned);
    }
    {
        // 6c. `min_score` + `aggregates`: high `min_score` drops low-score hits while preserving population `count` & `sum(price)`!
        const q_sc = [_]logical.Node{
            .{ .analyzed_match = .{ .field = "title", .text = "database" } },
        };
        const res_all = try Exchange.search(io, client, .{
            .kinds = &.{"article"},
            .query = .{ .plan = .{ .nodes = &q_sc, .root = 0 } },
            .mode = .fresh,
            .limit = 10,
        });
        defer res_all.release();
        try std.testing.expectEqual(@as(usize, 2), res_all.value().search.hits.len);
        const impossible_min = res_all.value().search.hits[0].score + 100.0;

        const res_cut = try Exchange.search(io, client, .{
            .kinds = &.{"article"},
            .query = .{ .plan = .{ .nodes = &q_sc, .root = 0 } },
            .mode = .fresh,
            .limit = 10,
            .min_score = impossible_min,
            .analytics = .{
                .fields = &.{.{ .name = "price", .kind = .auto }},
                .aggregates = &.{.{ .kind = .sum, .binding = .{ .field = 0 } }},
            },
        });
        defer res_cut.release();
        const sr = res_cut.value().search;
        try std.testing.expectEqual(@as(u64, 2), sr.count);
        try std.testing.expectEqual(@as(usize, 0), sr.hits.len);
        try std.testing.expectEqual(@as(u128, 400), sr.aggregates[0].sum.?.unsigned); // 100 + 300
    }
    {
        // 6d. Bounded `offset` slices deterministically, and `offset + page` is rejected!
        const res_off = try Exchange.search(io, client, .{
            .kinds = &.{"article"},
            .query = .match_all,
            .mode = .fresh,
            .limit = 2,
            .offset = 1,
            .analytics = .{
                .fields = &.{.{ .name = "price", .kind = .auto }},
                .order = &.{.{ .key = .{ .value = .{ .field = 0 } }, .desc = false }},
            },
        });
        defer res_off.release();
        const sr = res_off.value().search;
        try std.testing.expectEqual(@as(u64, 4), sr.count);
        try std.testing.expectEqual(@as(usize, 2), sr.hits.len);
        // Prices sorted asc: art2(50), art0(100), art1(200), art3(300) -> offset=1, limit=2 => [art0, art1]!
        try std.testing.expectEqualStrings(art0, sr.hits[0].key);
        try std.testing.expectEqualStrings(art1, sr.hits[1].key);

        // `offset` + `page` MUST fail validation cleanly.
        try std.testing.expectError(error.InvalidSearchRequest, sdk.Request.search(client.environment(), .{
            .kinds = &.{"article"},
            .query = .match_all,
            .mode = .fresh,
            .limit = 2,
            .offset = 1,
            .page = .{ .lifetime_ns = 30 * std.time.ns_per_s },
        }, 256 * 1024));
    }

    // -------------------------------------------------------------------------
    // 7. Verification Regression Guards:
    //    - 7a: RBAC isolation on polymorphic `relations` and polymorphic `include`
    //    - 7b: `include` with `source.enabled = false` + `limit = 1` over dangling edge
    //    - 7c: `relations.Slot` with `.kind = .auto`
    //    - 7d: Window `min_score` + custom non-score `order` (`price ASC`)
    // -------------------------------------------------------------------------
    {
        // 7a. Connect as `restricted-client` (allowed ONLY `article` & `author`, NOT `org`).
        const rclient = try sdk.Client.create(a, io, .{
            .endpoint = .{ .host = "127.0.0.1", .port = nodes[0].?.clientAddress().getPort(), .server_name = "localhost" },
            .trust = .{ .file = "testdata/client-tls/localhost.pem" },
            .credential = "restricted-secret",
            .expected_domain = domain,
            .expected_client = "restricted-client",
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
            rclient.close();
            rclient.join() catch {};
            rclient.destroy() catch {};
        }
        try rclient.awaitReady();

        // Polymorphic `include` (`targets = &.{}`) MUST omit `org` entities completely!
        const poly_inc = [_]search_include.Spec{.{
            .alias = "creators",
            .field = "creator",
            .direction = .outgoing,
            .targets = &.{},
            .limit = 10,
        }};
        const inc_res = try Exchange.search(io, rclient, .{
            .kinds = &.{"article"},
            .query = .match_all,
            .mode = .fresh,
            .limit = 10,
            .include = &poly_inc,
        });
        defer inc_res.release();
        const isr = inc_res.value().search;
        try std.testing.expect(isr.included != null);
        for (isr.included.?.entities) |ent| {
            try std.testing.expect(!std.mem.eql(u8, ent.kind, "org"));
        }
        for (isr.hits) |h| {
            for (h.links) |al| {
                for (al.refs) |ref| try std.testing.expect(!std.mem.eql(u8, ref.kind, "org"));
            }
        }

        // Polymorphic `relation` (omitted target_kind) MUST NOT query unauthorized `org` (`country == "KR"` -> 0 hits)!
        const kr_q = [_]logical.Node{.{ .term = .{ .field = "country", .value = "KR" } }};
        const r_stages = [_]rels.Stage{.{
            .field = "creator",
            .direction = .outgoing,
            .target_kind = "",
            .target_kinds = &.{},
            .query = .{ .nodes = &kr_q, .root = 0 },
        }};
        const r_conds = [_]rels.Condition{.{ .exists = .{ .stage = 0 } }};
        const rel_res = try Exchange.search(io, rclient, .{
            .kinds = &.{"article"},
            .query = .match_all,
            .relations = .{ .stages = &r_stages, .conditions = &r_conds, .root = 0 },
            .mode = .fresh,
            .limit = 10,
        });
        defer rel_res.release();
        try std.testing.expectEqual(@as(u64, 0), rel_res.value().search.count);
    }
    {
        // 7b. `include` with `source = .{ .enabled = false }` + `limit = 1` over `art0`
        //     (`creator` has `[author/auth-alice, org/org-ghost]` — dangling `org-ghost` must NOT
        //      be marked present even when `source.enabled == false`, and `limit = 1` must return `auth-alice`).
        const inc_no_src = [_]search_include.Spec{.{
            .alias = "creators",
            .field = "creator",
            .direction = .outgoing,
            .targets = &.{},
            .limit = 1,
            .source = .{ .enabled = false },
        }};
        const res = try Exchange.search(io, client, .{
            .kinds = &.{"article"},
            .query = .{ .term = .{ .field = "category", .value = "systems" } },
            .mode = .fresh,
            .limit = 10,
            .include = &inc_no_src,
        });
        defer res.release();
        const sr = res.value().search;
        try std.testing.expectEqual(@as(usize, 1), sr.hits.len);
        try std.testing.expect(sr.included != null);
        try std.testing.expectEqual(@as(usize, 1), sr.included.?.entities.len);
        try std.testing.expectEqualStrings("auth-alice", sr.included.?.entities[0].key);
        try std.testing.expect(sr.included.?.entities[0].source_json == null);
    }
    {
        // 7c. `relations.Slot` with `.kind = .auto` resolves `author.reputation` (`u64`) automatically!
        const stages_sl = [_]rels.Stage{.{
            .field = "creator",
            .direction = .outgoing,
            .target_kind = "author",
            .values = .{
                .fields = &.{.{ .name = "reputation", .kind = .auto }},
                .projection = &.{.{ .field = 0 }},
            },
        }};
        const conds_sl = [_]rels.Condition{.{ .exists = .{ .stage = 0 } }};
        const slots_sl = [_]rels.Slot{.{
            .stage = 0,
            .projection = 0,
            .kind = .auto,
            .reducer = .sum,
        }};
        const res = try Exchange.search(io, client, .{
            .kinds = &.{"article"},
            .query = .{ .term = .{ .field = "category", .value = "systems" } },
            .relations = .{ .stages = &stages_sl, .conditions = &conds_sl, .root = 0, .slots = &slots_sl },
            .mode = .fresh,
            .limit = 10,
            .analytics = .{
                .projection = &.{.{ .slot = 0 }},
            },
        });
        defer res.release();
        const sr = res.value().search;
        try std.testing.expectEqual(@as(usize, 1), sr.hits.len);
        try std.testing.expectEqual(@as(i128, 950), sr.hits[0].values[0].?.signed);
    }
    {
        // 7d. Window `min_score` + custom non-score `order` (`price ASC`) + `limit = 1`:
        //     `art2` has lowest `price` (50) and lowest dot-product with `[1.0, 0.0]` (0.0 -> low RRF score),
        //     while `art0` (`price` 100) has highest dot-product (1.0 -> highest RRF score).
        //     With `min_score` above `art2`'s RRF score and `limit = 1`, coordinator must return `art0` (not 0 hits)!
        const vec_br = [_]search_window.Branch{
            .{ .source = .{ .vector = .{ .field = "dense", .scoring = .{ .nearest = .{ .dense = &.{ 1.0, 0.0 } } } } }, .size = 4, .navigation = .{ .mode = .exact } },
        };
        const res_base = try Exchange.search(io, client, .{
            .kinds = &.{"article"},
            .query = .match_all,
            .mode = .fresh,
            .limit = 4,
            .window = .{ .branches = &vec_br, .fusion = .{ .rrf = 60.0 }, .size = 4 },
        });
        defer res_base.release();
        try std.testing.expectEqual(@as(usize, 4), res_base.value().search.hits.len);
        // RRF rank #1 (`art0`) has score `1/(60+1) ~= 0.01639`, rank #4 (`art2`) has `1/(60+4) ~= 0.015625`.
        const cutoff = (res_base.value().search.hits[0].score + res_base.value().search.hits[1].score) * 0.5;
        const res_ord = try Exchange.search(io, client, .{
            .kinds = &.{"article"},
            .query = .match_all,
            .mode = .fresh,
            .limit = 1,
            .min_score = cutoff,
            .analytics = .{
                .fields = &.{.{ .name = "price", .kind = .auto }},
                .order = &.{.{ .key = .{ .value = .{ .field = 0 } }, .desc = false }},
            },
            .window = .{ .branches = &vec_br, .fusion = .{ .rrf = 60.0 }, .size = 4 },
        });
        defer res_ord.release();
        try std.testing.expectEqual(@as(usize, 1), res_ord.value().search.hits.len);
        try std.testing.expectEqualStrings(art0, res_ord.value().search.hits[0].key);
    }
    {
        // 7e. `include` `SourceFilter` collision: spec 1 disables source (`source: false`),
        //     sibling spec 2 requests `includes: ["name"]`, sibling spec 3 requests `includes: ["reputation"]`.
        //     `auth-alice` MUST be hydrated with BOTH `name` and `reputation`!
        const inc_collide = [_]search_include.Spec{
            .{ .alias = "c_none", .field = "creator", .direction = .outgoing, .targets = &.{"author"}, .limit = 2, .source = .{ .enabled = false } },
            .{ .alias = "c_name", .field = "creator", .direction = .outgoing, .targets = &.{"author"}, .limit = 2, .source = .{ .enabled = true, .includes = &.{"name"} } },
            .{ .alias = "c_rep", .field = "creator", .direction = .outgoing, .targets = &.{"author"}, .limit = 2, .source = .{ .enabled = true, .includes = &.{"reputation"} } },
        };
        const res = try Exchange.search(io, client, .{
            .kinds = &.{"article"},
            .query = .{ .term = .{ .field = "category", .value = "systems" } },
            .mode = .fresh,
            .limit = 10,
            .include = &inc_collide,
        });
        defer res.release();
        const sr = res.value().search;
        try std.testing.expect(sr.included != null);
        try std.testing.expectEqual(@as(usize, 1), sr.included.?.entities.len);
        const src = sr.included.?.entities[0].source_json orelse return error.TestUnexpectedResult;
        try std.testing.expect(std.mem.indexOf(u8, src, "\"name\"") != null);
        try std.testing.expect(std.mem.indexOf(u8, src, "\"reputation\"") != null);
    }
    {
        // 7f. `min_score` + cursor paging early exhaustion (`PageEntry.exhausted`):
        //     Page 1 with impossible `min_score` returns 0 hits while preserving population count,
        //     and Page 2 short-circuits cleanly with 0 hits.
        const res1 = try Exchange.search(io, client, .{
            .kinds = &.{"article"},
            .query = .match_all,
            .mode = .fresh,
            .limit = 2,
            .min_score = 999.0,
            .page = .{ .lifetime_ns = 30 * std.time.ns_per_s },
        });
        defer res1.release();
        const s1 = res1.value().search;
        try std.testing.expectEqual(@as(u64, 4), s1.count);
        try std.testing.expectEqual(@as(usize, 0), s1.hits.len);
        try std.testing.expect(s1.page != null);

        var next_req: ?*sdk.Request = try sdk.Request.nextPage(client.environment(), .{
            .cursor = s1.page.?.cursor,
            .sequence = 2,
            .size = 2,
        });
        defer if (next_req) |r| r.release();
        const res2 = try Exchange.call(io, client, &next_req);
        defer res2.release();
        const s2 = res2.value().search;
        try std.testing.expectEqual(@as(u64, 4), s2.count);
        try std.testing.expectEqual(@as(usize, 0), s2.hits.len);
    }
}
