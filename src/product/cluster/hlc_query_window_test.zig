//! Distributed HLC Candidate-Window (`ANN-1`) Unit & Multi-Node Live Cluster Tests.
const std = @import("std");
const A = std.mem.Allocator;
const envs = @import("../../runtime/environment.zig");
const budget = @import("../../runtime/budget.zig");
const executor = @import("../../runtime/executor.zig");
const t = @import("../consensus/types.zig");
const raft_host = @import("../host/raft_host.zig");
const meta_state = @import("meta_state.zig");
const ShardEngine = @import("../shard/shard_engine.zig").ShardEngine;
const ShardIndexer = @import("../shard/shard_indexer.zig").ShardIndexer;
const IndexedDoc = @import("../shard/shard_indexer.zig").IndexedDoc;
const hlc_snapshot = @import("../query/hlc_snapshot.zig");
const similarity_mod = @import("../query/similarity.zig");
const native_sim = @import("wimble_kernel").query.score.similarity;
const model_schema = @import("wimble_kernel").model.schema;
const source_schema = @import("../source/schema.zig");
const LaneLimits = @import("../native/lane.zig").Limits;
const wire = @import("../../protocol/client/root.zig");
const logical = @import("../../protocol/search/query.zig");
const rels = @import("../../protocol/search/relations.zig");
const search_values = @import("../../protocol/search/values.zig");
const search_vector = @import("../../protocol/search/vector.zig");
const search_window = @import("../../protocol/search/window.zig");
const ingress_mod = @import("../gateway/ingress.zig");
const gw_config = @import("../gateway/configuration.zig");
const cluster_node = @import("cluster_node.zig");
const ClusterNode = cluster_node.ClusterNode;
const ShardSpec = cluster_node.ShardSpec;
const qt = @import("hlc_query_types.zig");
const hlc_query = @import("hlc_query.zig");

fn testTokenHash() [32]u8 {
    @setEvalBranchQuota(10_000);
    var out: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash("ann-secret", &out, .{});
    return out;
}

fn customSimilarityScore(_: []const u8, doc: native_sim.Inputs) f32 {
    return doc.frequency * 7.5 + 1.0;
}

test "hlc_query_window: multi-shard ANN + sparse IDF + multi-dense + lexical expansion RRF/DBSF bit-identical to single-shard & full-population count/aggregates" {
    const a = std.testing.allocator;
    const io = std.testing.io;

    const root_env = try envs.Environment.create(a, io, null);
    defer root_env.destroy() catch unreachable;
    const mem_env = try budget.Budget.createEnvironment(root_env, 128 * 1024 * 1024);
    defer mem_env.destroy() catch unreachable;

    const exec_plan = executor.Plan{ .lane = .cpu, .workers = 2, .progress_nodes = 128, .data_nodes = 64 };
    const work_exec = try executor.Executor.create(mem_env, exec_plan, try exec_plan.stackBytes());
    defer {
        work_exec.close();
        work_exec.destroy();
    }

    var wal_dir = std.testing.tmpDir(.{});
    defer wal_dir.cleanup();
    var single_dir = std.testing.tmpDir(.{});
    defer single_dir.cleanup();
    var s1_dir = std.testing.tmpDir(.{});
    defer s1_dir.cleanup();
    var s2_dir = std.testing.tmpDir(.{});
    defer s2_dir.cleanup();

    var opened = try raft_host.RaftHost.open(a, io, wal_dir.dir, 1, 64 * 1024);
    defer opened.recovery.deinit();
    var rh = opened.host;
    defer rh.deinit();

    var raw_schema = model_schema.Schema.init(a);
    defer raw_schema.deinit();
    _ = try raw_schema.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true });
    _ = try raw_schema.addField(.{ .name = "price", .type = .u64, .indexed = true, .stored = true });
    _ = try raw_schema.addField(.{
        .name = "dense_emb",
        .type = .vector,
        .vector_kind = .dense,
        .dimensions = 4,
        .metric = .dot,
        .vector_index = .{ .algorithm = .hnsw, .quantization = .scalar8 },
    });
    _ = try raw_schema.addField(.{
        .name = "splade",
        .type = .vector,
        .vector_kind = .sparse,
        .sparse_modifier = .idf,
        .metric = .dot,
    });
    _ = try raw_schema.addField(.{
        .name = "colbert",
        .type = .vector,
        .vector_kind = .multi_dense,
        .dimensions = 2,
        .metric = .dot,
    });

    const doc_schema = try source_schema.Schema.create(mem_env, "doc", &raw_schema, &.{
        .{ .name = "parent", .target_kind = "doc" },
    });
    defer doc_schema.release();

    const lane_limits = LaneLimits{ .heap = 32 * 1024 * 1024, .disk = 64 * 1024 * 1024, .mapping = 64 * 1024 * 1024 };

    var eng_single = try ShardEngine.open(a, io, single_dir.dir, 600, 64 * 1024);
    defer eng_single.deinit();
    var idx_single = try ShardIndexer.create(mem_env, single_dir.dir, 600, @splat(0x60), doc_schema, lane_limits, &eng_single);
    defer idx_single.deinit();

    var eng_s1 = try ShardEngine.open(a, io, s1_dir.dir, 601, 64 * 1024);
    defer eng_s1.deinit();
    var idx_s1 = try ShardIndexer.create(mem_env, s1_dir.dir, 601, @splat(0x61), doc_schema, lane_limits, &eng_s1);
    defer idx_s1.deinit();

    var eng_s2 = try ShardEngine.open(a, io, s2_dir.dir, 602, 64 * 1024);
    defer eng_s2.deinit();
    var idx_s2 = try ShardIndexer.create(mem_env, s2_dir.dir, 602, @splat(0x62), doc_schema, lane_limits, &eng_s2);
    defer idx_s2.deinit();

    const docs_s1 = [_]IndexedDoc{
        .{
            .key = "d1",
            .op = .put,
            .incarnation = @splat(1),
            .revision = @splat(1),
            .fields = &.{
                .{ .field = 0, .value = .{ .string = "quantum kernel" } },
                .{ .field = 1, .value = .{ .u64 = 10 } },
                .{ .field = 2, .value = .{ .vector = .{ .dense = &.{ 1.0, 0.0, 0.0, 0.0 } } } },
                .{ .field = 3, .value = .{ .vector = .{ .sparse = .{ .indices = &.{ 1, 7 }, .values = &.{ 2.0, 1.0 } } } } },
                .{ .field = 4, .value = .{ .vector = .{ .multi_dense = .{ .rows = 2, .values = &.{ 1.0, 0.0, 0.2, 0.8 } } } } },
            },
            .references = &.{.{ .field = "parent", .target_kind = "doc", .target_key = "d2" }},
        },
        .{
            .key = "d2",
            .op = .put,
            .incarnation = @splat(2),
            .revision = @splat(2),
            .fields = &.{
                .{ .field = 0, .value = .{ .string = "quantum storage" } },
                .{ .field = 1, .value = .{ .u64 = 20 } },
                .{ .field = 2, .value = .{ .vector = .{ .dense = &.{ 0.8, 0.2, 0.0, 0.0 } } } },
                .{ .field = 3, .value = .{ .vector = .{ .sparse = .{ .indices = &.{7}, .values = &.{1.5} } } } },
                .{ .field = 4, .value = .{ .vector = .{ .multi_dense = .{ .rows = 1, .values = &.{ 0.5, 0.5 } } } } },
            },
        },
        .{
            .key = "d3",
            .op = .put,
            .incarnation = @splat(3),
            .revision = @splat(3),
            .fields = &.{
                .{ .field = 0, .value = .{ .string = "vector graph" } },
                .{ .field = 1, .value = .{ .u64 = 30 } },
                .{ .field = 2, .value = .{ .vector = .{ .dense = &.{ 0.1, 0.9, 0.0, 0.0 } } } },
                .{ .field = 3, .value = .{ .vector = .{ .sparse = .{ .indices = &.{ 2, 7 }, .values = &.{ 3.0, 0.5 } } } } },
                .{ .field = 4, .value = .{ .vector = .{ .multi_dense = .{ .rows = 1, .values = &.{ 0.0, 1.0 } } } } },
            },
            .references = &.{.{ .field = "parent", .target_kind = "doc", .target_key = "d4" }},
        },
    };
    const docs_s2 = [_]IndexedDoc{
        .{
            .key = "d4",
            .op = .put,
            .incarnation = @splat(4),
            .revision = @splat(4),
            .fields = &.{
                .{ .field = 0, .value = .{ .string = "quantum vector" } },
                .{ .field = 1, .value = .{ .u64 = 40 } },
                .{ .field = 2, .value = .{ .vector = .{ .dense = &.{ 0.9, 0.1, 0.0, 0.0 } } } },
                .{ .field = 3, .value = .{ .vector = .{ .sparse = .{ .indices = &.{ 1, 2 }, .values = &.{ 1.5, 2.0 } } } } },
                .{ .field = 4, .value = .{ .vector = .{ .multi_dense = .{ .rows = 2, .values = &.{ 0.9, 0.2, 0.1, 0.9 } } } } },
            },
        },
        .{
            .key = "d5",
            .op = .put,
            .incarnation = @splat(5),
            .revision = @splat(5),
            .fields = &.{
                .{ .field = 0, .value = .{ .string = "distributed consensus" } },
                .{ .field = 1, .value = .{ .u64 = 50 } },
                .{ .field = 2, .value = .{ .vector = .{ .dense = &.{ 0.0, 0.0, 1.0, 0.0 } } } },
                .{ .field = 3, .value = .{ .vector = .{ .sparse = .{ .indices = &.{9}, .values = &.{4.0} } } } },
                .{ .field = 4, .value = .{ .vector = .{ .multi_dense = .{ .rows = 1, .values = &.{ 0.1, 0.1 } } } } },
            },
            .references = &.{.{ .field = "parent", .target_kind = "doc", .target_key = "d2" }},
        },
        .{
            .key = "d6",
            .op = .put,
            .incarnation = @splat(6),
            .revision = @splat(6),
            .fields = &.{
                .{ .field = 0, .value = .{ .string = "quartile metric" } },
                .{ .field = 1, .value = .{ .u64 = 60 } },
                .{ .field = 2, .value = .{ .vector = .{ .dense = &.{ 0.7, 0.3, 0.0, 0.0 } } } },
                .{ .field = 3, .value = .{ .vector = .{ .sparse = .{ .indices = &.{ 1, 9 }, .values = &.{ 1.0, 1.0 } } } } },
                .{ .field = 4, .value = .{ .vector = .{ .multi_dense = .{ .rows = 1, .values = &.{ 0.8, 0.1 } } } } },
            },
        },
    };
    const docs_all = docs_s1 ++ docs_s2;

    const ts1 = try rh.clock.now();
    _ = try idx_single.indexBatch(&eng_single, ts1, &docs_all, &.{});
    _ = try idx_s1.indexBatch(&eng_s1, ts1, &docs_s1, &.{});
    _ = try idx_s2.indexBatch(&eng_s2, ts1, &docs_s2, &.{});

    const voters = [_]t.NodeId{1};
    var meta_single = meta_state.MetaState.init(a);
    defer meta_single.deinit();
    {
        const p = try meta_state.encodeCommand(a, .{ .put_placement = .{ .shard_id = 600, .kind = "doc", .range_first = 0, .range_last = std.math.maxInt(u64), .voters = &voters, .epoch = 1 } });
        defer p.release();
        try meta_single.apply(1, 1, p.bytes());
    }

    var meta_multi = meta_state.MetaState.init(a);
    defer meta_multi.deinit();
    {
        const mid: u64 = std.math.maxInt(u64) / 2;
        const p1 = try meta_state.encodeCommand(a, .{ .put_placement = .{ .shard_id = 601, .kind = "doc", .range_first = 0, .range_last = mid, .voters = &voters, .epoch = 1 } });
        defer p1.release();
        try meta_multi.apply(1, 1, p1.bytes());
        const p2 = try meta_state.encodeCommand(a, .{ .put_placement = .{ .shard_id = 602, .kind = "doc", .range_first = mid + 1, .range_last = std.math.maxInt(u64), .voters = &voters, .epoch = 1 } });
        defer p2.release();
        try meta_multi.apply(2, 1, p2.bytes());
    }

    var router_s = hlc_snapshot.SnapshotRouter.init(a, 1, &rh.clock);
    defer router_s.deinit();
    try router_s.observeClosed(600, ts1);

    var router_m = hlc_snapshot.SnapshotRouter.init(a, 1, &rh.clock);
    defer router_m.deinit();
    try router_m.observeClosed(601, ts1);
    try router_m.observeClosed(602, ts1);

    const sims = [_]similarity_mod.Entry{.{
        .name = "linear_tf",
        .version = 1,
        .score = customSimilarityScore,
    }};

    const h_single = [_]qt.ShardHandle{.{ .shard_id = 600, .engine = &eng_single }};
    const h_multi = [_]qt.ShardHandle{
        .{ .shard_id = 601, .engine = &eng_s1 },
        .{ .shard_id = 602, .engine = &eng_s2 },
    };

    const env_single = qt.ExecutionEnv{
        .router = &router_s,
        .meta = &meta_single,
        .local_shards = &h_single,
        .similarities = &sims,
    };
    const env_multi = qt.ExecutionEnv{
        .router = &router_m,
        .meta = &meta_multi,
        .local_shards = &h_multi,
        .similarities = &sims,
        .local_exec = work_exec,
    };

    // 4-branch hybrid window: lexical prefix expansion + custom similarity lexical + sparse IDF + multi_dense!
    const prefix_plan = logical.Plan{
        .nodes = &.{.{ .expansion = .{
            .field = "title",
            .kind = .prefix,
            .text = "qua",
            .limit = 8,
            .rewrite = .top_terms_blended,
        } }},
        .root = 0,
    };
    const custom_sim_plan = logical.Plan{
        .nodes = &.{.{ .term = .{ .field = "title", .value = "vector" } }},
        .root = 0,
        .similarity = .{ .provider = .{ .name = "linear_tf", .version = 1 } },
    };
    const branches = [_]search_window.Branch{
        .{ .source = .{ .lexical = prefix_plan }, .size = 4, .weight = 1.0 },
        .{ .source = .{ .lexical = custom_sim_plan }, .size = 4, .weight = 1.5 },
        .{
            .source = .{ .vector = .{
                .field = "dense_emb",
                .scoring = .{ .nearest = .{ .dense = &.{ 1.0, 0.0, 0.0, 0.0 } } },
            } },
            .size = 4,
            .weight = 2.0,
            .navigation = .{ .mode = .exact },
        },
        .{
            .source = .{ .vector = .{
                .field = "splade",
                .scoring = .{ .nearest = .{ .sparse = .{ .indices = &.{ 1, 7 }, .values = &.{ 1.0, 1.0 } } } },
            } },
            .size = 4,
            .weight = 1.25,
            .navigation = .{ .mode = .exact },
        },
        .{
            .source = .{ .vector = .{
                .field = "colbert",
                .scoring = .{ .nearest = .{ .multi_dense = .{ .rows = 2, .values = &.{ 1.0, 0.0, 0.0, 1.0 } } } },
            } },
            .size = 4,
            .weight = 1.0,
            .navigation = .{ .mode = .exact },
        },
    };

    // Test both RRF and DBSF + full-population aggregates + computed_score over global fusion `.base_score`!
    const fusions = [_]search_window.Fusion{
        .{ .rrf = 60.0 },
        .dbsf,
    };
    for (fusions) |fus| {
        const search_req = wire.types.Search{
            .kinds = &.{"doc"},
            .query = .match_all,
            .mode = .nrt,
            .limit = 3,
            .analytics = .{
                .fields = &.{.{ .name = "price", .kind = .u64 }},
                .scoring = .{
                    .expressions = &.{
                        .base_score,
                        .{ .value = .{ .field = 0 } },
                        .{ .constant = .{ .kind = .real, .value = .{ .real = 0.01 } } },
                        .{ .arithmetic = .{ .op = .mul, .left = 1, .right = 2 } },
                        .{ .arithmetic = .{ .op = .add, .left = 0, .right = 3 } },
                    },
                    .result = 4,
                },
                .projection = &.{.{ .field = 0 }},
                .aggregates = &.{
                    .{ .kind = .sum, .binding = .{ .field = 0 } },
                    .{ .kind = .count, .binding = .{ .field = 0 } },
                },
            },
            .window = .{
                .branches = &branches,
                .fusion = fus,
                .size = 4,
            },
        };

        var ref_out = try hlc_query.executeSearch(a, env_single, search_req);
        defer ref_out.deinit();
        var dist_out = try hlc_query.executeSearch(a, env_multi, search_req);
        defer dist_out.deinit();

        // Full-population count (6) & sum(price) (210) MUST cover all 6 docs, NOT window.size (4) or limit (3)!
        try std.testing.expectEqual(@as(u64, 6), ref_out.total_count);
        try std.testing.expectEqual(@as(u64, 6), dist_out.total_count);
        try std.testing.expectEqual(@as(u64, 4), dist_out.window.?.candidates);
        try std.testing.expectEqual(@as(u128, 210), dist_out.aggregates[0].sum.?.unsigned);
        try std.testing.expectEqual(@as(u64, 6), dist_out.aggregates[1].count);

        try std.testing.expectEqual(ref_out.hits.len, dist_out.hits.len);
        for (ref_out.hits, dist_out.hits) |rhit, dhit| {
            try std.testing.expectEqualStrings(rhit.key, dhit.key);
            try std.testing.expectEqual(@as(u32, @bitCast(rhit.score)), @as(u32, @bitCast(dhit.score)));
            try std.testing.expectEqual(rhit.values[0].?.unsigned, dhit.values[0].?.unsigned);
        }
    }

    // MissingScore in terminal `analytics.scoring` is caught even when `limit == 0`!
    try std.testing.expectError(error.MissingScore, hlc_query.executeSearch(a, env_multi, .{
        .kinds = &.{"doc"},
        .query = .match_all,
        .mode = .nrt,
        .limit = 0,
        .analytics = .{
            .scoring = .{
                .expressions = &.{.{ .constant = .{ .kind = .real, .value = null } }},
                .result = 0,
            },
        },
        .window = .{
            .branches = branches[2..3],
            .fusion = .{ .rrf = 60.0 },
            .size = 2,
        },
    }));
}

test "ClusterNode 3-node distributed ANN candidate_window: 0-local-shard coordinator, HNSW ann_segments, sparse IDF, hybrid RRF/DBSF, EXISTS join, and error propagation" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    const sdk = @import("../../client.zig");
    const domain: [16]u8 = @splat(0x7C);

    const root_env = try envs.Environment.create(a, io, null);
    defer root_env.destroy() catch unreachable;

    var raw_schema = model_schema.Schema.init(a);
    defer raw_schema.deinit();
    _ = try raw_schema.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true });
    _ = try raw_schema.addField(.{ .name = "price", .type = .u64, .indexed = true, .stored = true });
    _ = try raw_schema.addField(.{
        .name = "emb",
        .type = .vector,
        .vector_kind = .dense,
        .dimensions = 4,
        .metric = .cosine,
        .vector_index = .{ .algorithm = .hnsw },
    });
    _ = try raw_schema.addField(.{
        .name = "sparse_emb",
        .type = .vector,
        .vector_kind = .sparse,
        .sparse_modifier = .idf,
        .metric = .dot,
    });

    const refs = [_]source_schema.Reference{.{ .name = "linked", .target_kind = "item" }};
    const creds = [_]gw_config.Credential{.{
        .client = "ann-client",
        .token_sha256 = testTokenHash(),
        .management = true,
    }};

    // Node 1 mounts 0 data shards (pure coordinator!); Shards 201 & 202 live on {2, 3}.
    const mid: u64 = std.math.maxInt(u64) / 2;
    const data_voters = [_]t.NodeId{ 2, 3 };
    const meta_voters = [_]t.NodeId{ 1, 2, 3 };
    const shard_specs = [_]ShardSpec{
        .{ .shard_id = 201, .kind = "item", .range_first = 0, .range_last = mid, .voters = &data_voters, .schema = &raw_schema, .references = &refs },
        .{ .shard_id = 202, .kind = "item", .range_first = mid + 1, .range_last = std.math.maxInt(u64), .voters = &data_voters, .schema = &raw_schema, .references = &refs },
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

    const sims = [_]similarity_mod.Entry{.{
        .name = "custom_bm25_plus",
        .version = 2,
        .score = customSimilarityScore,
    }};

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
            .query_bindings = .{ .similarities = &sims },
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

    // Connect SDK Client strictly to Node 1 (0 local data shards!).
    const client = try sdk.Client.create(a, io, .{
        .endpoint = .{ .host = "127.0.0.1", .port = nodes[0].?.clientAddress().getPort(), .server_name = "localhost" },
        .trust = .{ .file = "testdata/client-tls/localhost.pem" },
        .credential = "ann-secret",
        .expected_domain = domain,
        .expected_client = "ann-client",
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

    // Ingest 32 documents across Shards 201 & 202 via Node 1 forwarding.
    var expected_sum: u128 = 0;
    for (0..32) |i| {
        var kbuf: [32]u8 = undefined;
        const key = try std.fmt.bufPrint(&kbuf, "item-{d:0>2}", .{i});
        var rbuf: [32]u8 = undefined;
        const rid = try std.fmt.bufPrint(&rbuf, "put-{d}", .{i});
        const price: u64 = (i + 1) * 10;
        expected_sum += price;
        const x: f32 = if (i == 0) 1.0 else if (i < 5) 0.9 - @as(f32, @floatFromInt(i)) * 0.05 else 0.05;
        const y: f32 = 1.0 - x;
        const tag_word = if (i % 2 == 0) "nebula" else "cosmos";

        var jbuf: [512]u8 = undefined;
        const body_json = if (i > 0 and i % 4 == 0)
            try std.fmt.bufPrint(
                &jbuf,
                "{{\"fields\":{{\"title\":\"{s} hnswsearch\",\"price\":{d},\"emb\":[{d:.4},{d:.4},0.0,0.1],\"sparse_emb\":{{\"indices\":[1,5],\"values\":[1.5,0.5]}}}},\"references\":{{\"linked\":[{{\"kind\":\"item\",\"key\":\"item-00\"}}]}}}}",
                .{ tag_word, price, x, y },
            )
        else
            try std.fmt.bufPrint(
                &jbuf,
                "{{\"fields\":{{\"title\":\"{s} hnswsearch\",\"price\":{d},\"emb\":[{d:.4},{d:.4},0.0,0.1],\"sparse_emb\":{{\"indices\":[5],\"values\":[1.0]}}}}}}",
                .{ tag_word, price, x, y },
            );

        var jdoc = try sdk.protocol.json.Document.parse(a, body_json, .{ .nodes = 128, .depth = 16 });
        defer jdoc.deinit();
        var mreq: ?*sdk.Request = try sdk.Request.mutation(
            client.environment(),
            .{ .domain = domain, .operation = .put, .key = .{ .kind = "item", .key = key } },
            rid,
            &jdoc.value,
            256 * 1024,
            .{ .nodes = 128, .depth = 16 },
        );
        defer if (mreq) |r| r.release();
        const mres = try Exchange.call(io, client, &mreq);
        defer mres.release();
        try std.testing.expect(mres.value() == .mutation and mres.value().mutation == .applied);
    }

    // 1. Unfiltered HNSW `.ann` search via Node 1 (0 local shards): verifies HNSW graph
    //    navigation (`ann_segments >= 2`, `visited_nodes > 0`), `item-00` ranked #1, and
    //    full-population `count == 32` while `window.candidates == 5`!
    {
        const ann_branches = [_]search_window.Branch{.{
            .source = .{ .vector = .{
                .field = "emb",
                .scoring = .{ .nearest = .{ .dense = &.{ 1.0, 0.0, 0.0, 0.1 } } },
            } },
            .size = 5,
            .navigation = .{ .mode = .ann, .ef_search = 16 },
        }};
        var sreq: ?*sdk.Request = try sdk.Request.search(client.environment(), .{
            .kinds = &.{"item"},
            .query = .match_all,
            .mode = .fresh,
            .limit = 3,
            .window = .{ .branches = &ann_branches, .fusion = .{ .rrf = 60.0 }, .size = 5 },
        }, 256 * 1024);
        defer if (sreq) |r| r.release();
        const sres = try Exchange.call(io, client, &sreq);
        defer sres.release();
        try std.testing.expect(sres.value() == .search);
        const ok = sres.value().search;
        try std.testing.expectEqual(@as(u64, 32), ok.count);
        try std.testing.expectEqual(@as(usize, 3), ok.hits.len);
        try std.testing.expectEqualStrings("item-00", ok.hits[0].key);
        try std.testing.expect(ok.window != null);
        try std.testing.expectEqual(@as(u64, 5), ok.window.?.candidates);
        try std.testing.expect(ok.window.?.ann_segments >= 2);
        try std.testing.expect(ok.window.?.visited_nodes > 0);
    }

    // 2. Hybrid 3-branch (prefix expansion + custom similarity + sparse IDF) DBSF fusion
    //    with post-fusion `computed_score`, `projection`, and full-population `sum(price)`.
    {
        const p_plan = logical.Plan{
            .nodes = &.{.{ .expansion = .{
                .field = "title",
                .kind = .prefix,
                .text = "neb",
                .limit = 8,
            } }},
            .root = 0,
        };
        const sim_plan = logical.Plan{
            .nodes = &.{.{ .term = .{ .field = "title", .value = "hnswsearch" } }},
            .root = 0,
            .similarity = .{ .provider = .{ .name = "custom_bm25_plus", .version = 2 } },
        };
        const hyb_branches = [_]search_window.Branch{
            .{ .source = .{ .lexical = p_plan }, .size = 6, .weight = 1.0 },
            .{ .source = .{ .lexical = sim_plan }, .size = 6, .weight = 0.5 },
            .{
                .source = .{ .vector = .{
                    .field = "sparse_emb",
                    .scoring = .{ .nearest = .{ .sparse = .{ .indices = &.{ 1, 5 }, .values = &.{ 2.0, 0.5 } } } },
                } },
                .size = 6,
                .weight = 2.0,
            },
        };
        var sreq: ?*sdk.Request = try sdk.Request.search(client.environment(), .{
            .kinds = &.{"item"},
            .query = .match_all,
            .mode = .fresh,
            .limit = 4,
            .analytics = .{
                .fields = &.{.{ .name = "price", .kind = .u64 }},
                .scoring = .{
                    .expressions = &.{
                        .base_score,
                        .{ .constant = .{ .kind = .real, .value = .{ .real = 10.0 } } },
                        .{ .arithmetic = .{ .op = .mul, .left = 0, .right = 1 } },
                    },
                    .result = 2,
                },
                .projection = &.{.{ .field = 0 }},
                .aggregates = &.{.{ .kind = .sum, .binding = .{ .field = 0 } }},
            },
            .window = .{ .branches = &hyb_branches, .fusion = .dbsf, .size = 6 },
        }, 256 * 1024);
        defer if (sreq) |r| r.release();
        const sres = try Exchange.call(io, client, &sreq);
        defer sres.release();
        try std.testing.expect(sres.value() == .search);
        const ok = sres.value().search;
        try std.testing.expectEqual(@as(u64, 32), ok.count);
        try std.testing.expectEqual(expected_sum, ok.aggregates[0].sum.?.unsigned);
        try std.testing.expectEqual(@as(usize, 4), ok.hits.len);
        try std.testing.expectEqual(@as(usize, 1), ok.hits[0].values.len);
        try std.testing.expect(ok.window.?.candidates <= 6 and ok.window.?.candidates >= 4);
    }

    // 3. Cross-shard `EXISTS` relation join pre-filtered ANN (`i > 0 and i % 4 == 0` -> 7 items link to `item-00`).
    {
        const rel_plan = rels.Plan{
            .stages = &.{.{ .field = "linked", .direction = .outgoing, .target_kind = "item" }},
            .conditions = &.{.{ .exists = .{ .stage = 0 } }},
            .root = 0,
        };
        const ann_branches = [_]search_window.Branch{.{
            .source = .{ .vector = .{
                .field = "emb",
                .scoring = .{ .nearest = .{ .dense = &.{ 1.0, 0.0, 0.0, 0.1 } } },
            } },
            .size = 4,
            .navigation = .{ .mode = .ann, .ef_search = 16 },
        }};
        var sreq: ?*sdk.Request = try sdk.Request.search(client.environment(), .{
            .kinds = &.{"item"},
            .query = .match_all,
            .relations = rel_plan,
            .mode = .fresh,
            .limit = 4,
            .window = .{ .branches = &ann_branches, .fusion = .{ .rrf = 60.0 }, .size = 4 },
        }, 256 * 1024);
        defer if (sreq) |r| r.release();
        const sres = try Exchange.call(io, client, &sreq);
        defer sres.release();
        try std.testing.expect(sres.value() == .search);
        const ok = sres.value().search;
        try std.testing.expectEqual(@as(u64, 7), ok.count);
        try std.testing.expectEqual(@as(usize, 4), ok.hits.len);
        // `item-00` itself has no outgoing `linked` reference, so `item-04` is the closest eligible neighbor!
        try std.testing.expectEqualStrings("item-04", ok.hits[0].key);
    }

    // 4. Protocol rejection checks:
    //    (a) `window != null` AND `vector != null` -> `.invalid_input`
    //    (b) Unknown `lexical_similarity` on remote shard -> `.invalid_input` (NOT `.unavailable`)!
    {
        const ann_branches = [_]search_window.Branch{.{
            .source = .{ .vector = .{
                .field = "emb",
                .scoring = .{ .nearest = .{ .dense = &.{ 1.0, 0.0, 0.0, 0.1 } } },
            } },
            .size = 2,
        }};
        // (a) `window != null` AND `vector != null` is rejected at the canonical Search.validate boundary.
        try std.testing.expectError(error.InvalidSearchRequest, sdk.Request.search(client.environment(), .{
            .kinds = &.{"item"},
            .query = .match_all,
            .mode = .nrt,
            .limit = 2,
            .vector = .{ .field = "emb", .scoring = .{ .nearest = .{ .dense = &.{ 1.0, 0.0, 0.0, 0.1 } } } },
            .window = .{ .branches = &ann_branches, .fusion = .{ .rrf = 60.0 }, .size = 2 },
        }, 256 * 1024));

        const unknown_sim_plan = logical.Plan{
            .nodes = &.{.{ .term = .{ .field = "title", .value = "nebula" } }},
            .root = 0,
            .similarity = .{ .provider = .{ .name = "nonexistent_sim", .version = 99 } },
        };
        const bad_sim_branches = [_]search_window.Branch{.{
            .source = .{ .lexical = unknown_sim_plan },
            .size = 2,
        }};
        var bad_sim: ?*sdk.Request = try sdk.Request.search(client.environment(), .{
            .kinds = &.{"item"},
            .query = .match_all,
            .mode = .nrt,
            .limit = 2,
            .window = .{ .branches = &bad_sim_branches, .fusion = .{ .rrf = 60.0 }, .size = 2 },
        }, 256 * 1024);
        defer if (bad_sim) |r| r.release();
        const res_sim = try Exchange.call(io, client, &bad_sim);
        defer res_sim.release();
        try std.testing.expect(res_sim.value() == .failure);
        try std.testing.expectEqual(wire.types.Code.invalid_input, res_sim.value().failure.code);

        // (c) Duplicate `kinds` (`&.{"item", "item"}`) deduplicates canonically with exact count=32 (no 2x inflation or DuplicateEntity).
        var dup_kinds_req: ?*sdk.Request = try sdk.Request.search(client.environment(), .{
            .kinds = &.{ "item", "item" },
            .query = .match_all,
            .mode = .nrt,
            .limit = 2,
            .window = .{ .branches = &ann_branches, .fusion = .{ .rrf = 60.0 }, .size = 3 },
        }, 256 * 1024);
        defer if (dup_kinds_req) |r| r.release();
        const res_dup = try Exchange.call(io, client, &dup_kinds_req);
        defer res_dup.release();
        try std.testing.expect(res_dup.value() == .search);
        try std.testing.expectEqual(@as(u64, 32), res_dup.value().search.count);
        try std.testing.expectEqual(@as(u64, 2), res_dup.value().search.window.?.candidates);

        // (d) Unknown `kinds` (`&.{"ghost"}`) returns `.invalid_input`.
        var unk_kinds_req: ?*sdk.Request = try sdk.Request.search(client.environment(), .{
            .kinds = &.{"ghost"},
            .query = .match_all,
            .mode = .nrt,
            .limit = 2,
            .window = .{ .branches = &ann_branches, .fusion = .{ .rrf = 60.0 }, .size = 2 },
        }, 256 * 1024);
        defer if (unk_kinds_req) |r| r.release();
        const res_unk = try Exchange.call(io, client, &unk_kinds_req);
        defer res_unk.release();
        try std.testing.expect(res_unk.value() == .failure);
        try std.testing.expectEqual(wire.types.Code.invalid_input, res_unk.value().failure.code);

        // (e) Remote `ScriptDivisionByZero` in post-fusion `computed_score` (`op = 6`) returns `.invalid_input` (NOT `.unavailable`).
        var div_zero_req: ?*sdk.Request = try sdk.Request.search(client.environment(), .{
            .kinds = &.{"item"},
            .query = .match_all,
            .mode = .nrt,
            .limit = 2,
            .analytics = .{
                .scoring = .{
                    .expressions = &.{
                        .base_score,
                        .{ .constant = .{ .kind = .real, .value = .{ .real = 0.0 } } },
                        .{ .arithmetic = .{ .op = .div, .left = 0, .right = 1 } },
                    },
                    .result = 2,
                },
            },
            .window = .{ .branches = &ann_branches, .fusion = .{ .rrf = 60.0 }, .size = 2 },
        }, 256 * 1024);
        defer if (div_zero_req) |r| r.release();
        const res_div = try Exchange.call(io, client, &div_zero_req);
        defer res_div.release();
        try std.testing.expect(res_div.value() == .failure);
        try std.testing.expectEqual(wire.types.Code.invalid_input, res_div.value().failure.code);

        // (f) Diamond `positions.Query` DAG inside a `.lexical` branch:
        //     - 8-level diamond executes cleanly and returns exact matches
        //     - 45-level diamond completes immediately (0 coordinator O(2^45) hang!) and rejects cleanly with `.resource_exhausted`.
        const raw_pos = @import("../../protocol/search/positions.zig");
        var small_pos: [9]raw_pos.Node = undefined;
        small_pos[0] = .{ .term = "nebula" };
        var small_refs: [8][2]u32 = undefined;
        for (1..9) |lvl| {
            small_refs[lvl - 1] = .{ @intCast(lvl - 1), @intCast(lvl - 1) };
            small_pos[lvl] = .{ .or_sources = &small_refs[lvl - 1] };
        }
        const small_diamond_plan = logical.Plan{
            .nodes = &.{.{ .positions = .{
                .field = "title",
                .nodes = &small_pos,
                .root = 8,
                .scoring = .span,
            } }},
            .root = 0,
        };
        const small_diamond_branches = [_]search_window.Branch{.{
            .source = .{ .lexical = small_diamond_plan },
            .size = 4,
        }};
        var small_diamond_req: ?*sdk.Request = try sdk.Request.search(client.environment(), .{
            .kinds = &.{"item"},
            .query = .match_all,
            .mode = .nrt,
            .limit = 4,
            .window = .{ .branches = &small_diamond_branches, .fusion = .{ .rrf = 60.0 }, .size = 4 },
        }, 256 * 1024);
        defer if (small_diamond_req) |r| r.release();
        const res_small_diamond = try Exchange.call(io, client, &small_diamond_req);
        defer res_small_diamond.release();
        try std.testing.expect(res_small_diamond.value() == .search);
        try std.testing.expectEqual(@as(u64, 32), res_small_diamond.value().search.count);
        try std.testing.expectEqual(@as(usize, 4), res_small_diamond.value().search.hits.len);

        var pos_nodes: [46]raw_pos.Node = undefined;
        pos_nodes[0] = .{ .term = "nebula" };
        var refs_arr: [45][2]u32 = undefined;
        for (1..46) |lvl| {
            refs_arr[lvl - 1] = .{ @intCast(lvl - 1), @intCast(lvl - 1) };
            pos_nodes[lvl] = .{ .or_sources = &refs_arr[lvl - 1] };
        }
        const diamond_plan = logical.Plan{
            .nodes = &.{.{ .positions = .{
                .field = "title",
                .nodes = &pos_nodes,
                .root = 45,
                .scoring = .span,
            } }},
            .root = 0,
        };
        const diamond_branches = [_]search_window.Branch{.{
            .source = .{ .lexical = diamond_plan },
            .size = 4,
        }};
        var diamond_req: ?*sdk.Request = try sdk.Request.search(client.environment(), .{
            .kinds = &.{"item"},
            .query = .match_all,
            .mode = .nrt,
            .limit = 4,
            .window = .{ .branches = &diamond_branches, .fusion = .{ .rrf = 60.0 }, .size = 4 },
        }, 256 * 1024);
        defer if (diamond_req) |r| r.release();
        const res_diamond = try Exchange.call(io, client, &diamond_req);
        defer res_diamond.release();
        try std.testing.expect(res_diamond.value() == .failure);
        try std.testing.expectEqual(wire.types.Code.resource_exhausted, res_diamond.value().failure.code);
    }
}

test "hlc_query_window: 0-local-shard refcount-1 retained_schema release safety on expansion & InvalidAggregateResult check" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    const corpus_mod = @import("hlc_query_corpus.zig");

    const root_env = try envs.Environment.create(a, io, null);
    defer root_env.destroy() catch unreachable;
    const mem_env = try budget.Budget.createEnvironment(root_env, 32 * 1024 * 1024);
    defer mem_env.destroy() catch unreachable;

    var wal_dir = std.testing.tmpDir(.{});
    defer wal_dir.cleanup();
    var opened = try raft_host.RaftHost.open(a, io, wal_dir.dir, 1, 64 * 1024);
    defer opened.recovery.deinit();
    var rh = opened.host;
    defer rh.deinit();

    const voters = [_]t.NodeId{2};
    var meta = meta_state.MetaState.init(a);
    defer meta.deinit();
    {
        const p = try meta_state.encodeCommand(a, .{ .put_placement = .{ .shard_id = 701, .kind = "ephemeral", .range_first = 0, .range_last = std.math.maxInt(u64), .voters = &voters, .epoch = 1 } });
        defer p.release();
        try meta.apply(1, 1, p.bytes());
    }

    var router = hlc_snapshot.SnapshotRouter.init(a, 1, &rh.clock);
    defer router.deinit();
    const ts1 = try rh.clock.now();
    try router.observeClosed(701, ts1);

    const EphemeralMock = struct {
        env: *envs.Environment,
        alloc: A,
        saw_expected_field: bool = false,
        drop_aggregates: bool = false,

        /// Returns a freshly created `*source_schema.Schema` with refcount == 1,
        /// so `rs.release()` inside `gatherKindCorpusStats` immediately frees it!
        fn retainEphemeralSchema(ctx: *anyopaque, kind: []const u8) anyerror!*source_schema.Schema {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            var raw = model_schema.Schema.init(self.alloc);
            defer raw.deinit();
            _ = try raw.addField(.{ .name = "ephemeral_title_field_long_name", .type = .text, .indexed = true, .stored = true });
            _ = try raw.addField(.{ .name = "price", .type = .u64, .indexed = true, .stored = true });
            return source_schema.Schema.create(self.env, kind, &raw, &.{});
        }

        fn fetchStats(_: *anyopaque, alloc: A, sids: []const u64, _: u64, terms: []const corpus_mod.TermQuery, _: []const corpus_mod.SparseVectorQuery, exp_plans: []const logical.Query, _: usize, _: ?*const std.atomic.Value(bool)) anyerror![]corpus_mod.ShardStatsReply {
            const out = try alloc.alloc(corpus_mod.ShardStatsReply, sids.len);
            for (out) |*dst| {
                const fs = try alloc.alloc(corpus_mod.FieldStat, 2);
                fs[0] = .{ .documents = 1, .tokens = 1, .sum_doc_freq = 1 };
                fs[1] = .{};
                const ts = try alloc.alloc(corpus_mod.TermStat, terms.len);
                for (ts) |*t_st| t_st.* = .{};
                const eps = try alloc.alloc(corpus_mod.ExpansionPlanReply, exp_plans.len);
                for (eps) |*ep| {
                    const parts = try alloc.alloc(corpus_mod.ExpansionNodeReply, 1);
                    const eterms = try alloc.alloc(corpus_mod.ExpansionTermReply, 1);
                    eterms[0] = .{ .text = try alloc.dupe(u8, "quantum"), .df = 1, .ttf = 1 };
                    parts[0] = .{ .node = 0, .field = 0, .terms = eterms };
                    ep.* = .{ .partials = parts };
                }
                dst.* = .{
                    .allocator = alloc,
                    .live_documents = 1,
                    .fields = fs,
                    .terms = ts,
                    .expansion_plans = eps,
                };
            }
            return out;
        }

        fn execFrag(_: *anyopaque, _: A, _: []const u64, _: u64, _: []const qt.RemoteFragmentReq, _: ?*const std.atomic.Value(bool)) anyerror![]qt.RemoteFragmentReply {
            return error.Unexpected;
        }
        fn expandRel(_: *anyopaque, _: A, _: []const u64, _: u64, _: []const qt.RemoteRelationReq, _: ?*const std.atomic.Value(bool)) anyerror![][][]u8 {
            return error.Unexpected;
        }
        fn execWindow(ctx: *anyopaque, alloc: A, sids: []const u64, _: u64, reqs: []const qt.RemoteWindowReq, _: ?*const std.atomic.Value(bool)) anyerror![]qt.RemoteWindowReply {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            const out = try alloc.alloc(qt.RemoteWindowReply, sids.len);
            for (reqs, out) |req, *dst| {
                // Verify `req.corpus_terms` is intact (not poisoned `0xaa` UAF bytes after `rs.release()`!).
                for (req.corpus_terms) |ct| {
                    if (std.mem.eql(u8, ct.field, "ephemeral_title_field_long_name") and std.mem.eql(u8, ct.term, "quantum")) {
                        self.saw_expected_field = true;
                    }
                }
                const ar = try alloc.create(std.heap.ArenaAllocator);
                ar.* = .init(alloc);
                const aa = ar.allocator();
                const brs = try aa.alloc(qt.RemoteWindowBranchReply, req.branches.len);
                for (brs) |*b| b.* = .{ .hits = &.{} };
                const aggs: []const search_values.AggregateResult = if (self.drop_aggregates)
                    &.{}
                else blk: {
                    const arr = try aa.alloc(search_values.AggregateResult, req.analytics.aggregates.len);
                    for (arr) |*ag| ag.* = .{ .documents = 1, .missing = 0, .count = 1, .min = null, .max = null, .sum = null, .average = null, .terms = &.{} };
                    break :blk arr;
                };
                dst.* = .{ .allocator = alloc, .arena = ar, .count = 1, .aggregates = aggs, .branches = brs };
            }
            return out;
        }
    };

    var mock = EphemeralMock{ .env = mem_env, .alloc = a };
    const qenv = qt.ExecutionEnv{
        .router = &router,
        .meta = &meta,
        .local_shards = &.{},
        .schema_ctx = &mock,
        .retain_schema = EphemeralMock.retainEphemeralSchema,
        .remote_rpc = .{
            .context = &mock,
            .fetch_stats = EphemeralMock.fetchStats,
            .execute_fragment = EphemeralMock.execFrag,
            .expand_relation = EphemeralMock.expandRel,
            .execute_window = EphemeralMock.execWindow,
        },
    };

    const exp_plan = logical.Plan{
        .nodes = &.{.{ .expansion = .{
            .field = "ephemeral_title_field_long_name",
            .kind = .prefix,
            .text = "qua",
            .limit = 4,
        } }},
        .root = 0,
    };
    const branches = [_]search_window.Branch{.{ .source = .{ .lexical = exp_plan }, .size = 4 }};
    const sreq = wire.types.Search{
        .kinds = &.{"ephemeral"},
        .query = .match_all,
        .mode = .nrt,
        .limit = 4,
        .analytics = .{
            .fields = &.{.{ .name = "price", .kind = .u64 }},
            .aggregates = &.{.{ .kind = .count, .binding = .{ .field = 0 } }},
        },
        .window = .{ .branches = &branches, .fusion = .{ .rrf = 60.0 }, .size = 4 },
    };

    var ok_out = try hlc_query.executeSearch(a, qenv, sreq);
    defer ok_out.deinit();
    try std.testing.expect(mock.saw_expected_field);
    try std.testing.expectEqual(@as(u64, 1), ok_out.aggregates[0].count);

    // Truncated remote aggregate reply (`parts.len == 0 != states.len == 1`) fails closed with `InvalidAggregateResult`!
    mock.drop_aggregates = true;
    try std.testing.expectError(error.InvalidAggregateResult, hlc_query.executeSearch(a, qenv, sreq));
}

test "ZS-321 hlc_query_window hybrid lexical branch uses WAND on multi-block shard and preserves exact window population count" {
    const a = std.testing.allocator;
    const io = std.testing.io;

    const root_env = try envs.Environment.create(a, io, null);
    defer root_env.destroy() catch unreachable;
    const mem_env = try budget.Budget.createEnvironment(root_env, 64 * 1024 * 1024);
    defer mem_env.destroy() catch unreachable;

    var s_dir = std.testing.tmpDir(.{});
    defer s_dir.cleanup();

    var raw_schema = model_schema.Schema.init(a);
    defer raw_schema.deinit();
    _ = try raw_schema.addField(.{ .name = "body", .type = .text, .indexed = true, .stored = true });
    const sch = try source_schema.Schema.create(mem_env, "article", &raw_schema, &.{});
    defer sch.release();

    var eng = try ShardEngine.open(a, io, s_dir.dir, 701, 64 * 1024);
    defer eng.deinit();

    var meta = meta_state.MetaState.init(a);
    defer meta.deinit();
    const voters = [_]t.NodeId{1};
    const p1 = try meta_state.encodeCommand(a, .{ .put_placement = .{ .shard_id = 701, .kind = "article", .range_first = 0, .range_last = std.math.maxInt(u64), .voters = &voters, .epoch = 1 } });
    defer p1.release();
    try meta.apply(1, 1, p1.bytes());

    const lane_limits = LaneLimits{ .heap = 32 * 1024 * 1024, .disk = 64 * 1024 * 1024, .mapping = 64 * 1024 * 1024 };
    var idx = try ShardIndexer.create(mem_env, s_dir.dir, 701, @splat(0x71), sch, lane_limits, &eng);
    defer idx.deinit();

    var clock = @import("../journal/hlc.zig").Clock{ .io = io };
    const ts1 = try clock.now();

    const filler = "alpha w1 w2 w3 w4 w5 w6 w7 w8 w9 w10 w11 w12 w13 w14 w15 w16 w17 w18";
    const hot = "alpha alpha alpha alpha alpha";
    const model_doc = @import("wimble_kernel").model.document;
    var docs = try a.alloc(IndexedDoc, 640);
    defer a.free(docs);
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const aa = arena.allocator();

    for (0..640) |i| {
        const key_s = try std.fmt.allocPrint(aa, "art-{d:0>4}", .{i});
        const is_hot = (i == 3 or i == 12 or i == 400 or i == 610);
        const body_s = if (is_hot) hot else filler;
        const fields = try aa.dupe(model_doc.Field, &.{.{ .field = 0, .value = .{ .string = body_s } }});
        docs[i] = .{
            .key = key_s,
            .op = .put,
            .incarnation = @splat(@as(u8, @truncate((i % 250) + 1))),
            .revision = @splat(1),
            .fields = fields,
        };
    }
    _ = try idx.indexBatch(&eng, ts1, docs, &.{});

    var router = hlc_snapshot.SnapshotRouter.init(a, 1, &clock);
    defer router.deinit();
    try router.observeClosed(701, ts1);

    const handles = [_]qt.ShardHandle{.{ .shard_id = 701, .engine = &eng }};
    const env = qt.ExecutionEnv{ .router = &router, .meta = &meta, .local_shards = &handles };

    const lex_plan = logical.Plan{
        .nodes = &.{.{ .term = .{ .field = "body", .value = "alpha" } }},
        .root = 0,
    };
    const branches = [_]search_window.Branch{.{ .source = .{ .lexical = lex_plan }, .size = 4 }};

    // Hybrid candidate window with `exact_count = false` still preserves exact full-population count (`count_exact = true`)
    // while its internal lexical branch (`Core.collect` default `exact_count = false`) uses WAND and matches exact Top-4!
    var win_out = try hlc_query.executeSearch(a, env, .{
        .kinds = &.{"article"},
        .query = .match_all,
        .mode = .nrt,
        .limit = 4,
        .exact_count = false,
        .window = .{ .branches = &branches, .fusion = .{ .rrf = 60.0 }, .size = 4 },
    });
    defer win_out.deinit();
    try std.testing.expect(win_out.count_exact);
    try std.testing.expectEqual(@as(u64, 640), win_out.total_count);
    try std.testing.expectEqual(@as(usize, 4), win_out.hits.len);
    try std.testing.expectEqualStrings("art-0003", win_out.hits[0].key);
    try std.testing.expectEqualStrings("art-0012", win_out.hits[1].key);
    try std.testing.expectEqualStrings("art-0400", win_out.hits[2].key);
    try std.testing.expectEqualStrings("art-0610", win_out.hits[3].key);
}

test "ZS-351 hlc_query_window direct_vector_filter preserves exact total_count and hits across dense, sparse, and multi_dense with partial vector presence" {
    const a = std.testing.allocator;
    const io = std.testing.io;

    const root_env = try envs.Environment.create(a, io, null);
    defer root_env.destroy() catch unreachable;
    const mem_env = try budget.Budget.createEnvironment(root_env, 64 * 1024 * 1024);
    defer mem_env.destroy() catch unreachable;

    var s_dir = std.testing.tmpDir(.{});
    defer s_dir.cleanup();

    var raw_schema = model_schema.Schema.init(a);
    defer raw_schema.deinit();
    _ = try raw_schema.addField(.{ .name = "price", .type = .u64, .indexed = true, .stored = true });
    _ = try raw_schema.addField(.{ .name = "dense_emb", .type = .vector, .vector_kind = .dense, .dimensions = 2, .metric = .dot });
    _ = try raw_schema.addField(.{ .name = "splade", .type = .vector, .vector_kind = .sparse, .sparse_modifier = .idf, .metric = .dot });
    _ = try raw_schema.addField(.{ .name = "colbert", .type = .vector, .vector_kind = .multi_dense, .dimensions = 2, .metric = .dot });

    const sch = try source_schema.Schema.create(mem_env, "item", &raw_schema, &.{});
    defer sch.release();

    var meta = meta_state.MetaState.init(a);
    defer meta.deinit();
    const voters = [_]t.NodeId{1};
    const p1 = try meta_state.encodeCommand(a, .{ .put_placement = .{ .shard_id = 801, .kind = "item", .range_first = 0, .range_last = std.math.maxInt(u64), .voters = &voters, .epoch = 1 } });
    defer p1.release();
    try meta.apply(1, 1, p1.bytes());

    var eng = try ShardEngine.open(a, io, s_dir.dir, 801, 64 * 1024);
    defer eng.deinit();
    const lane_limits = LaneLimits{ .heap = 32 * 1024 * 1024, .disk = 64 * 1024 * 1024, .mapping = 64 * 1024 * 1024 };
    var idx = try ShardIndexer.create(mem_env, s_dir.dir, 801, @splat(0x81), sch, lane_limits, &eng);
    defer idx.deinit();

    var clock = @import("../journal/hlc.zig").Clock{ .io = io };
    const ts1 = try clock.now();
    // 4 docs match price in [10, 40], but d4 omits all vector fields to verify
    // `direct_vector_filter` counts ALL filter-matching docs (4) while returning only the 3 vector hits.
    const docs = [_]IndexedDoc{
        .{
            .key = "d1",
            .op = .put,
            .incarnation = @splat(1),
            .revision = @splat(1),
            .fields = &.{
                .{ .field = 0, .value = .{ .u64 = 10 } },
                .{ .field = 1, .value = .{ .vector = .{ .dense = &.{ 1.0, 0.0 } } } },
                .{ .field = 2, .value = .{ .vector = .{ .sparse = .{ .indices = &.{1}, .values = &.{3.0} } } } },
                .{ .field = 3, .value = .{ .vector = .{ .multi_dense = .{ .rows = 1, .values = &.{ 1.0, 0.0 } } } } },
            },
        },
        .{
            .key = "d2",
            .op = .put,
            .incarnation = @splat(2),
            .revision = @splat(1),
            .fields = &.{
                .{ .field = 0, .value = .{ .u64 = 20 } },
                .{ .field = 1, .value = .{ .vector = .{ .dense = &.{ 0.6, 0.4 } } } },
                .{ .field = 2, .value = .{ .vector = .{ .sparse = .{ .indices = &.{1}, .values = &.{1.5} } } } },
                .{ .field = 3, .value = .{ .vector = .{ .multi_dense = .{ .rows = 1, .values = &.{ 0.6, 0.4 } } } } },
            },
        },
        .{
            .key = "d3",
            .op = .put,
            .incarnation = @splat(3),
            .revision = @splat(1),
            .fields = &.{
                .{ .field = 0, .value = .{ .u64 = 30 } },
                .{ .field = 1, .value = .{ .vector = .{ .dense = &.{ 0.2, 0.8 } } } },
                .{ .field = 2, .value = .{ .vector = .{ .sparse = .{ .indices = &.{1}, .values = &.{0.5} } } } },
                .{ .field = 3, .value = .{ .vector = .{ .multi_dense = .{ .rows = 1, .values = &.{ 0.2, 0.8 } } } } },
            },
        },
        .{
            .key = "d4_no_vec",
            .op = .put,
            .incarnation = @splat(4),
            .revision = @splat(1),
            .fields = &.{
                .{ .field = 0, .value = .{ .u64 = 40 } },
            },
        },
        .{
            .key = "d5_out_of_range",
            .op = .put,
            .incarnation = @splat(5),
            .revision = @splat(1),
            .fields = &.{
                .{ .field = 0, .value = .{ .u64 = 99 } },
                .{ .field = 1, .value = .{ .vector = .{ .dense = &.{ 10.0, 0.0 } } } },
                .{ .field = 2, .value = .{ .vector = .{ .sparse = .{ .indices = &.{1}, .values = &.{99.0} } } } },
                .{ .field = 3, .value = .{ .vector = .{ .multi_dense = .{ .rows = 1, .values = &.{ 10.0, 0.0 } } } } },
            },
        },
    };
    _ = try idx.indexBatch(&eng, ts1, &docs, &.{});

    var router = hlc_snapshot.SnapshotRouter.init(a, 1, &clock);
    defer router.deinit();
    try router.observeClosed(801, ts1);

    const handles = [_]qt.ShardHandle{.{ .shard_id = 801, .engine = &eng }};
    const env = qt.ExecutionEnv{ .router = &router, .meta = &meta, .local_shards = &handles };
    const range_filter = logical.Plan{
        .nodes = &.{.{ .range = .{
            .field = "price",
            .lower = .{ .value = .{ .unsigned = 10 } },
            .upper = .{ .value = .{ .unsigned = 40 } },
        } }},
        .root = 0,
    };

    const cases = [_]search_window.Branch{
        .{ .source = .{ .vector = .{ .field = "dense_emb", .scoring = .{ .nearest = .{ .dense = &.{ 1.0, 0.0 } } } } }, .size = 5 },
        .{ .source = .{ .vector = .{ .field = "splade", .scoring = .{ .nearest = .{ .sparse = .{ .indices = &.{1}, .values = &.{1.0} } } } } }, .size = 5 },
        .{ .source = .{ .vector = .{ .field = "colbert", .scoring = .{ .nearest = .{ .multi_dense = .{ .rows = 1, .values = &.{ 1.0, 0.0 } } } } } }, .size = 5 },
    };
    for (cases) |br| {
        var out = try hlc_query.executeSearch(a, env, .{
            .kinds = &.{"item"},
            .query = .{ .plan = range_filter },
            .mode = .nrt,
            .limit = 5,
            .exact_count = true,
            .window = .{ .branches = &.{br}, .fusion = .{ .rrf = 60.0 }, .size = 5 },
        });
        defer out.deinit();
        try std.testing.expectEqual(@as(u64, 4), out.total_count);
        try std.testing.expectEqual(@as(usize, 3), out.hits.len);
        try std.testing.expectEqualStrings("d1", out.hits[0].key);
        try std.testing.expectEqualStrings("d2", out.hits[1].key);
        try std.testing.expectEqualStrings("d3", out.hits[2].key);
    }
}
