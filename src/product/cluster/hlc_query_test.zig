//! Multi-Shard Integration, Oracle Parity, Relation DAG, Sparse IDF, and
//! Parallel Fan-Out Tests for `hlc_query`, `hlc_query_relations`, and `hlc_query_corpus`.
const std = @import("std");
const A = std.mem.Allocator;
const hlc = @import("../journal/hlc.zig");
const t = @import("../consensus/types.zig");
const meta_state = @import("meta_state.zig");
const hlc_snapshot = @import("../query/hlc_snapshot.zig");
const ShardEngine = @import("../shard/shard_engine.zig").ShardEngine;
const ShardIndexer = @import("../shard/shard_indexer.zig").ShardIndexer;
const raft_host = @import("../host/raft_host.zig");
const envs = @import("../../runtime/environment.zig");
const budget = @import("../../runtime/budget.zig");
const executor = @import("../../runtime/executor.zig");
const model_schema = @import("wimble_kernel").model.schema;
const source_schema = @import("../source/schema.zig");
const ids = @import("../source/identity.zig");
const logical = @import("../../protocol/search/query.zig");
const rels = @import("../../protocol/search/relations.zig");
const search_values = @import("../../protocol/search/values.zig");
const search_vector = @import("../../protocol/search/vector.zig");
const client_types = @import("../../protocol/client/types.zig");
const hlc_query = @import("hlc_query.zig");
const corpus_mod = @import("hlc_query_corpus.zig");
const qt = @import("hlc_query_types.zig");
const rel_exec = @import("hlc_query_relations.zig");

const ShardHandle = qt.ShardHandle;
const ExecutionEnv = qt.ExecutionEnv;
const TermQuery = corpus_mod.TermQuery;
const SparseVectorQuery = corpus_mod.SparseVectorQuery;
const ShardStatsReply = corpus_mod.ShardStatsReply;
const FieldStat = corpus_mod.FieldStat;
const TermStat = corpus_mod.TermStat;
const RemoteFragmentReq = qt.RemoteFragmentReq;
const RemoteFragmentReply = qt.RemoteFragmentReply;
const RemoteRelationReq = qt.RemoteRelationReq;
const SearchHit = qt.SearchHit;
const SearchOutput = qt.SearchOutput;
const executeSearch = hlc_query.executeSearch;
const collectAllLiveKeysForKind = rel_exec.collectAllLiveKeysForKind;

test "HlcQuery runs 2-phase global BM25, cross-shard dangling/delete/recreate reverse join, and historical HLC isolation with ZERO Publisher/ViewGrant" {
    const a = std.testing.allocator;
    const io = std.testing.io;

    const root_env = try envs.Environment.create(a, io, null);
    defer root_env.destroy() catch unreachable;
    const mem_env = try budget.Budget.createEnvironment(root_env, 64 * 1024 * 1024);
    defer mem_env.destroy() catch unreachable;

    var wal_dir = std.testing.tmpDir(.{});
    defer wal_dir.cleanup();
    var s1_dir = std.testing.tmpDir(.{});
    defer s1_dir.cleanup();
    var s2_dir = std.testing.tmpDir(.{});
    defer s2_dir.cleanup();

    var opened = try raft_host.RaftHost.open(a, io, wal_dir.dir, 1, 64 * 1024);
    defer opened.recovery.deinit();
    var rh = opened.host;
    defer rh.deinit();

    const voters = [_]t.NodeId{1};
    const gcfg = raft_host.GroupConfig{
        .timing = .{ .election_min = 4, .election_max = 8, .heartbeat = 1 },
        .limits = .{ .metadata_bytes = 64 * 1024, .cached_bytes = 64 * 1024, .peer_inflight_bytes = 64 * 1024, .message_bytes = 64 * 1024, .pending_reads = 16 },
    };
    try rh.addGroup(t.meta_group, gcfg, .{ .incoming = &voters }, null);
    try rh.addGroup(raft_host.shardGroup(101), gcfg, .{ .incoming = &voters }, null);
    try rh.addGroup(raft_host.shardGroup(102), gcfg, .{ .incoming = &voters }, null);
    try rh.campaign(t.meta_group);
    try rh.campaign(raft_host.shardGroup(101));
    try rh.campaign(raft_host.shardGroup(102));
    _ = try rh.flushGroupCommit();

    // Partition the `"article"` hash space cleanly between shard 101 (`src-a`) and
    // shard 102 (`tgt-b`) so `MetaState` and both `ShardIndexer` ranges agree on
    // authoritative entity ownership (`ZS-366` delayed pre-merge `BRSHDREV` guard).
    const h_src = std.mem.readInt(u64, (try ids.entityDigest(.{ .kind = "article", .key = "src-a" }))[0..8], .big);
    const h_tgt = std.mem.readInt(u64, (try ids.entityDigest(.{ .kind = "article", .key = "tgt-b" }))[0..8], .big);
    try std.testing.expect(h_src != h_tgt);
    const split = @min(h_src, h_tgt);
    const s1_first: u64 = if (h_src < h_tgt) 0 else split + 1;
    const s1_last: u64 = if (h_src < h_tgt) split else std.math.maxInt(u64);
    const s2_first: u64 = if (h_src < h_tgt) split + 1 else 0;
    const s2_last: u64 = if (h_src < h_tgt) std.math.maxInt(u64) else split;

    var meta = meta_state.MetaState.init(a);
    defer meta.deinit();
    const p1 = try meta_state.encodeCommand(a, .{ .put_placement = .{ .shard_id = 101, .kind = "article", .range_first = s1_first, .range_last = s1_last, .voters = &voters, .epoch = 1 } });
    defer p1.release();
    try meta.apply(1, 1, p1.bytes());
    const p2 = try meta_state.encodeCommand(a, .{ .put_placement = .{ .shard_id = 102, .kind = "article", .range_first = s2_first, .range_last = s2_last, .voters = &voters, .epoch = 1 } });
    defer p2.release();
    try meta.apply(2, 1, p2.bytes());

    var raw_schema = model_schema.Schema.init(a);
    defer raw_schema.deinit();
    _ = try raw_schema.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true });
    const sschema = try source_schema.Schema.create(mem_env, "article", &raw_schema, &.{.{ .name = "link_article", .target_kind = "article" }});
    defer sschema.release();

    var eng1 = try ShardEngine.open(a, io, s1_dir.dir, 101, 64 * 1024);
    defer eng1.deinit();
    var eng2 = try ShardEngine.open(a, io, s2_dir.dir, 102, 64 * 1024);
    defer eng2.deinit();

    const lane_limits = @import("../native/lane.zig").Limits{ .heap = 16 * 1024 * 1024, .disk = 32 * 1024 * 1024, .mapping = 32 * 1024 * 1024 };
    var idx1 = try ShardIndexer.create(mem_env, s1_dir.dir, 101, @splat(0x11), sschema, lane_limits, &eng1);
    defer idx1.deinit();
    idx1.range_first = s1_first;
    idx1.range_last = s1_last;
    var idx2 = try ShardIndexer.create(mem_env, s2_dir.dir, 102, @splat(0x22), sschema, lane_limits, &eng2);
    defer idx2.deinit();
    idx2.range_first = s2_first;
    idx2.range_last = s2_last;

    var router = hlc_snapshot.SnapshotRouter.init(a, 1, &rh.clock);
    defer router.deinit();

    const ts1 = try rh.clock.now();
    _ = try idx1.indexBatch(&eng1, ts1, &.{.{
        .key = "src-a",
        .op = .put,
        .incarnation = @splat(0x01),
        .revision = @splat(0x01),
        .fields = &.{.{ .field = 0, .value = .{ .string = "burnish multiraft engine" } }},
        .references = &.{.{ .field = "link_article", .target_kind = "article", .target_key = "tgt-b" }},
    }}, &.{});
    _ = try idx2.indexBatch(&eng2, ts1, &.{}, &.{.{
        .field = "link_article",
        .target_key = "tgt-b",
        .source_kind = "article",
        .source_key = "src-a",
        .source_incarnation = @splat(0x01),
        .source_revision = @splat(0x01),
    }});
    try router.observeClosed(101, ts1);
    try router.observeClosed(102, ts1);

    const handles = [_]ShardHandle{ .{ .shard_id = 101, .engine = &eng1 }, .{ .shard_id = 102, .engine = &eng2 } };
    const rev_env = ExecutionEnv{ .router = &router, .meta = &meta, .local_shards = &handles };
    const rev_plan = @import("../../protocol/search/relations.zig").Plan{
        .stages = &.{.{ .field = "link_article", .direction = .outgoing, .target_kind = "article" }},
        .conditions = &.{.{ .exists = .{ .stage = 0 } }},
        .root = 0,
    };

    {
        var joined1 = try rel_exec.evaluateRelationsPlan(a, rev_env, rev_plan, "article", ts1, hlc_query.evaluateStageFilter);
        defer joined1.deinit();
        try std.testing.expectEqual(@as(usize, 0), joined1.count());
    }

    const ts2 = try rh.clock.now();
    eng1.advanceClosedTs(ts2);
    _ = try idx2.indexBatch(&eng2, ts2, &.{.{
        .key = "tgt-b",
        .op = .put,
        .incarnation = @splat(0x02),
        .revision = @splat(0x02),
        .fields = &.{.{ .field = 0, .value = .{ .string = "burnish target" } }},
    }}, &.{});
    try router.observeClosed(101, ts2);
    try router.observeClosed(102, ts2);

    {
        var joined2 = try rel_exec.evaluateRelationsPlan(a, rev_env, rev_plan, "article", ts2, hlc_query.evaluateStageFilter);
        defer joined2.deinit();
        try std.testing.expectEqual(@as(usize, 1), joined2.count());
        try std.testing.expect(joined2.contains("src-a"));

        var out_all = try executeSearch(a, rev_env, .{
            .kinds = &.{"article"},
            .mode = .{ .at_least = .{ .domain = @splat(0), .sequence = ts2 } },
            .query = .{ .term = .{ .field = "title", .value = "burnish" } },
            .limit = 10,
        });
        defer out_all.deinit();
        try std.testing.expectEqual(@as(u64, 2), out_all.total_count);
    }

    const ts3 = try rh.clock.now();
    eng1.advanceClosedTs(ts3);
    _ = try idx2.indexBatch(&eng2, ts3, &.{.{
        .key = "tgt-b",
        .op = .delete,
        .incarnation = @splat(0x02),
        .revision = @splat(0x03),
        .prior_fields = &.{.{ .field = 0, .value = .{ .string = "burnish target" } }},
    }}, &.{});
    try router.observeClosed(101, ts3);
    try router.observeClosed(102, ts3);

    {
        var joined3 = try rel_exec.evaluateRelationsPlan(a, rev_env, rev_plan, "article", ts3, hlc_query.evaluateStageFilter);
        defer joined3.deinit();
        try std.testing.expectEqual(@as(usize, 0), joined3.count());

        var hist2 = try rel_exec.evaluateRelationsPlan(a, rev_env, rev_plan, "article", ts2, hlc_query.evaluateStageFilter);
        defer hist2.deinit();
        try std.testing.expectEqual(@as(usize, 1), hist2.count());
    }

    const ts4 = try rh.clock.now();
    eng1.advanceClosedTs(ts4);
    _ = try idx2.indexBatch(&eng2, ts4, &.{.{
        .key = "tgt-b",
        .op = .put,
        .incarnation = @splat(0x09),
        .revision = @splat(0x04),
        .fields = &.{.{ .field = 0, .value = .{ .string = "burnish reborn" } }},
    }}, &.{});
    try router.observeClosed(101, ts4);
    try router.observeClosed(102, ts4);

    {
        var joined4 = try rel_exec.evaluateRelationsPlan(a, rev_env, rev_plan, "article", ts4, hlc_query.evaluateStageFilter);
        defer joined4.deinit();
        try std.testing.expectEqual(@as(usize, 1), joined4.count());
        try std.testing.expect(joined4.contains("src-a"));
    }
}

test "HlcQuery evaluates full multi-hop (3-hop), cyclic, AND, OR, NOT, and stage-filtered relation DAGs across multiple shards" {
    const a = std.testing.allocator;
    const io = std.testing.io;

    const root_env = try envs.Environment.create(a, io, null);
    defer root_env.destroy() catch unreachable;
    const mem_env = try budget.Budget.createEnvironment(root_env, 64 * 1024 * 1024);
    defer mem_env.destroy() catch unreachable;

    var wal_dir = std.testing.tmpDir(.{});
    defer wal_dir.cleanup();
    var s1_dir = std.testing.tmpDir(.{});
    defer s1_dir.cleanup();
    var s2_dir = std.testing.tmpDir(.{});
    defer s2_dir.cleanup();

    var opened = try raft_host.RaftHost.open(a, io, wal_dir.dir, 1, 64 * 1024);
    defer opened.recovery.deinit();
    var rh = opened.host;
    defer rh.deinit();

    const voters = [_]t.NodeId{1};
    var meta = meta_state.MetaState.init(a);
    defer meta.deinit();
    const p1 = try meta_state.encodeCommand(a, .{ .put_placement = .{ .shard_id = 101, .kind = "article", .range_first = 0, .range_last = std.math.maxInt(u64), .voters = &voters, .epoch = 1 } });
    defer p1.release();
    try meta.apply(1, 1, p1.bytes());
    const p2 = try meta_state.encodeCommand(a, .{ .put_placement = .{ .shard_id = 201, .kind = "category", .range_first = 0, .range_last = std.math.maxInt(u64), .voters = &voters, .epoch = 1 } });
    defer p2.release();
    try meta.apply(2, 1, p2.bytes());

    var art_raw = model_schema.Schema.init(a);
    defer art_raw.deinit();
    _ = try art_raw.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true });
    const art_schema = try source_schema.Schema.create(mem_env, "article", &art_raw, &.{
        .{ .name = "link_article", .target_kind = "article" },
        .{ .name = "in_category", .target_kind = "category" },
    });
    defer art_schema.release();

    var cat_raw = model_schema.Schema.init(a);
    defer cat_raw.deinit();
    _ = try cat_raw.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true });
    const cat_schema = try source_schema.Schema.create(mem_env, "category", &cat_raw, &.{});
    defer cat_schema.release();

    var eng_art = try ShardEngine.open(a, io, s1_dir.dir, 101, 64 * 1024);
    defer eng_art.deinit();
    var eng_cat = try ShardEngine.open(a, io, s2_dir.dir, 201, 64 * 1024);
    defer eng_cat.deinit();

    const lane_limits = @import("../native/lane.zig").Limits{ .heap = 16 * 1024 * 1024, .disk = 32 * 1024 * 1024, .mapping = 32 * 1024 * 1024 };
    var idx_art = try ShardIndexer.create(mem_env, s1_dir.dir, 101, @splat(0x11), art_schema, lane_limits, &eng_art);
    defer idx_art.deinit();
    var idx_cat = try ShardIndexer.create(mem_env, s2_dir.dir, 201, @splat(0x22), cat_schema, lane_limits, &eng_cat);
    defer idx_cat.deinit();

    const ts1 = try rh.clock.now();
    _ = try idx_art.indexBatch(&eng_art, ts1, &.{
        .{
            .key = "A",
            .op = .put,
            .incarnation = @splat(1),
            .revision = @splat(1),
            .fields = &.{.{ .field = 0, .value = .{ .string = "alpha root" } }},
            .references = &.{
                .{ .field = "link_article", .target_kind = "article", .target_key = "B" },
                .{ .field = "in_category", .target_kind = "category", .target_key = "cat-sci" },
            },
        },
        .{
            .key = "B",
            .op = .put,
            .incarnation = @splat(2),
            .revision = @splat(2),
            .fields = &.{.{ .field = 0, .value = .{ .string = "beta mid" } }},
            .references = &.{.{ .field = "link_article", .target_kind = "article", .target_key = "C" }},
        },
        .{
            .key = "C",
            .op = .put,
            .incarnation = @splat(3),
            .revision = @splat(3),
            .fields = &.{.{ .field = 0, .value = .{ .string = "gamma leaf" } }},
            .references = &.{.{ .field = "link_article", .target_kind = "article", .target_key = "A" }},
        },
        .{
            .key = "D",
            .op = .put,
            .incarnation = @splat(4),
            .revision = @splat(4),
            .fields = &.{.{ .field = 0, .value = .{ .string = "delta isolated" } }},
            .references = &.{.{ .field = "in_category", .target_kind = "category", .target_key = "cat-art" }},
        },
    }, &.{});

    _ = try idx_cat.indexBatch(&eng_cat, ts1, &.{
        .{ .key = "cat-sci", .op = .put, .incarnation = @splat(5), .revision = @splat(5), .fields = &.{.{ .field = 0, .value = .{ .string = "science physics" } }} },
        .{ .key = "cat-art", .op = .put, .incarnation = @splat(6), .revision = @splat(6), .fields = &.{.{ .field = 0, .value = .{ .string = "history art" } }} },
    }, &.{
        .{ .field = "in_category", .target_key = "cat-sci", .source_kind = "article", .source_key = "A", .source_incarnation = @splat(1), .source_revision = @splat(1) },
        .{ .field = "in_category", .target_key = "cat-art", .source_kind = "article", .source_key = "D", .source_incarnation = @splat(4), .source_revision = @splat(4) },
    });

    var router = hlc_snapshot.SnapshotRouter.init(a, 1, &rh.clock);
    defer router.deinit();
    try router.observeClosed(101, ts1);
    try router.observeClosed(201, ts1);

    const handles = [_]ShardHandle{ .{ .shard_id = 101, .engine = &eng_art }, .{ .shard_id = 201, .engine = &eng_cat } };
    const qenv = ExecutionEnv{ .router = &router, .meta = &meta, .local_shards = &handles };

    // 3-hop cyclic outgoing join (`A -> B -> C -> A` matching leaf `title:"alpha"`).
    {
        const leaf_nodes = [_]logical.Node{.{ .term = .{ .field = "title", .value = "alpha" } }};
        const plan = rels.Plan{
            .stages = &.{
                .{ .field = "link_article", .direction = .outgoing, .target_kind = "article" },
                .{ .input = 0, .field = "link_article", .direction = .outgoing, .target_kind = "article" },
                .{ .input = 1, .field = "link_article", .direction = .outgoing, .target_kind = "article", .query = .{ .nodes = &leaf_nodes, .root = 0 } },
            },
            .conditions = &.{
                .{ .exists = .{ .stage = 2 } },
                .{ .exists = .{ .stage = 1, .where = 0 } },
                .{ .exists = .{ .stage = 0, .where = 1 } },
            },
            .root = 2,
        };
        var out = try executeSearch(a, qenv, .{ .kinds = &.{"article"}, .query = .match_all, .relations = plan, .mode = .nrt, .limit = 10 });
        defer out.deinit();
        try std.testing.expectEqual(@as(u64, 1), out.total_count);
        try std.testing.expectEqualStrings("A", out.hits[0].key);
    }

    // Cross-shard conjunction (`link_article` AND `in_category` with `title:"science"`).
    {
        const cat_nodes = [_]logical.Node{.{ .term = .{ .field = "title", .value = "science" } }};
        const plan = rels.Plan{
            .stages = &.{
                .{ .field = "link_article", .direction = .outgoing, .target_kind = "article" },
                .{ .field = "in_category", .direction = .outgoing, .target_kind = "category", .query = .{ .nodes = &cat_nodes, .root = 0 } },
            },
            .conditions = &.{
                .{ .exists = .{ .stage = 0 } },
                .{ .exists = .{ .stage = 1 } },
                .{ .conjunction = .{ .left = 0, .right = 1 } },
            },
            .root = 2,
        };
        var out = try executeSearch(a, qenv, .{ .kinds = &.{"article"}, .query = .match_all, .relations = plan, .mode = .nrt, .limit = 10 });
        defer out.deinit();
        try std.testing.expectEqual(@as(u64, 1), out.total_count);
        try std.testing.expectEqualStrings("A", out.hits[0].key);
    }

    // Negation (`NOT EXISTS` outgoing `link_article`).
    {
        const plan = rels.Plan{
            .stages = &.{.{ .field = "link_article", .direction = .outgoing, .target_kind = "article" }},
            .conditions = &.{
                .{ .exists = .{ .stage = 0 } },
                .{ .not = 0 },
            },
            .root = 1,
        };
        var out = try executeSearch(a, qenv, .{ .kinds = &.{"article"}, .query = .match_all, .relations = plan, .mode = .nrt, .limit = 10 });
        defer out.deinit();
        try std.testing.expectEqual(@as(u64, 1), out.total_count);
        try std.testing.expectEqualStrings("D", out.hits[0].key);
    }

    // Unfiltered `.incoming` ForwardPack join (`category` referenced by any live `article`).
    {
        const plan = rels.Plan{
            .stages = &.{.{ .field = "in_category", .direction = .incoming, .target_kind = "article" }},
            .conditions = &.{.{ .exists = .{ .stage = 0 } }},
            .root = 0,
        };
        var out = try executeSearch(a, qenv, .{ .kinds = &.{"category"}, .query = .match_all, .relations = plan, .mode = .nrt, .limit = 10 });
        defer out.deinit();
        try std.testing.expectEqual(@as(u64, 2), out.total_count);
    }

    // Stage-filtered `.incoming` join (`category` referenced by `article` matching `title:"alpha"`).
    {
        const art_nodes = [_]logical.Node{.{ .term = .{ .field = "title", .value = "alpha" } }};
        const plan = rels.Plan{
            .stages = &.{.{ .field = "in_category", .direction = .incoming, .target_kind = "article", .query = .{ .nodes = &art_nodes, .root = 0 } }},
            .conditions = &.{.{ .exists = .{ .stage = 0 } }},
            .root = 0,
        };
        var out = try executeSearch(a, qenv, .{ .kinds = &.{"category"}, .query = .match_all, .relations = plan, .mode = .nrt, .limit = 10 });
        defer out.deinit();
        try std.testing.expectEqual(@as(u64, 1), out.total_count);
        try std.testing.expectEqualStrings("cat-sci", out.hits[0].key);
    }

    // Unsorted multi-term boolean query sorted into canonical `Corpus.Term` order.
    {
        const q_nodes = [_]logical.Node{
            .{ .term = .{ .field = "title", .value = "zeta" } },
            .{ .term = .{ .field = "title", .value = "alpha" } },
            .{ .boolean = .{ .should = &.{ 0, 1 }, .minimum_should_match = 1 } },
        };
        var out = try executeSearch(a, qenv, .{ .kinds = &.{"article"}, .query = .{ .plan = .{ .nodes = &q_nodes, .root = 2 } }, .mode = .nrt, .limit = 10 });
        defer out.deinit();
        try std.testing.expectEqual(@as(u64, 1), out.total_count);
    }

    // Multi-kind search with per-kind isolated corpus statistics.
    {
        var out = try executeSearch(a, qenv, .{ .kinds = &.{ "article", "category" }, .query = .match_all, .mode = .nrt, .limit = 20 });
        defer out.deinit();
        try std.testing.expectEqual(@as(u64, 6), out.total_count);
    }

    // Bounded Top-K `match_all` + `EXISTS` preserves exact `total_count` and key order.
    {
        const plan = rels.Plan{
            .stages = &.{.{ .field = "link_article", .direction = .outgoing, .target_kind = "article" }},
            .conditions = &.{.{ .exists = .{ .stage = 0 } }},
            .root = 0,
        };
        var out = try executeSearch(a, qenv, .{ .kinds = &.{"article"}, .query = .match_all, .relations = plan, .mode = .nrt, .limit = 2 });
        defer out.deinit();
        try std.testing.expectEqual(@as(u64, 3), out.total_count);
        try std.testing.expectEqual(@as(usize, 2), out.hits.len);
        try std.testing.expectEqualStrings("A", out.hits[0].key);
        try std.testing.expectEqualStrings("B", out.hits[1].key);
        try std.testing.expectEqual(@as(f32, 1.0), out.hits[0].score);
    }

    // Core `MembershipMask` pushdown preserves exact unjoined BM25 score and joined aggregates.
    {
        const plan = rels.Plan{
            .stages = &.{.{ .field = "link_article", .direction = .outgoing, .target_kind = "article" }},
            .conditions = &.{.{ .exists = .{ .stage = 0 } }},
            .root = 0,
        };
        var unjoined = try executeSearch(a, qenv, .{
            .kinds = &.{"article"},
            .query = .{ .term = .{ .field = "title", .value = "alpha" } },
            .mode = .nrt,
            .limit = 5,
        });
        defer unjoined.deinit();
        try std.testing.expectEqual(@as(u64, 1), unjoined.total_count);

        const agg_plan = search_values.Plan{
            .expressions = &.{.{ .constant = .{ .kind = .integer, .value = .{ .signed = 1 } } }},
            .aggregates = &.{.{ .kind = .count, .binding = .{ .computed = 0 } }},
        };
        var joined_agg = try executeSearch(a, qenv, .{
            .kinds = &.{"article"},
            .query = .{ .term = .{ .field = "title", .value = "alpha" } },
            .relations = plan,
            .analytics = agg_plan,
            .mode = .nrt,
            .limit = 5,
        });
        defer joined_agg.deinit();
        try std.testing.expectEqual(@as(u64, 1), joined_agg.total_count);
        try std.testing.expectEqualStrings("A", joined_agg.hits[0].key);
        try std.testing.expectEqual(unjoined.hits[0].score, joined_agg.hits[0].score);
        try std.testing.expectEqual(@as(usize, 1), joined_agg.aggregates.len);
        try std.testing.expectEqual(@as(u64, 1), joined_agg.aggregates[0].count);
    }
}

test "hlc_query: ZS-259 edge cases (empty agg, boost, multi-part, vector, cancel/budget, mixed local+remote)" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    const root_env = try envs.Environment.create(a, io, null);
    defer root_env.destroy() catch unreachable;
    const mem_env = try budget.Budget.createEnvironment(root_env, 64 * 1024 * 1024);
    defer mem_env.destroy() catch unreachable;

    var wal_dir = std.testing.tmpDir(.{});
    defer wal_dir.cleanup();
    var s1_dir = std.testing.tmpDir(.{});
    defer s1_dir.cleanup();

    var opened = try raft_host.RaftHost.open(a, io, wal_dir.dir, 1, 64 * 1024);
    defer opened.recovery.deinit();
    var rh = opened.host;
    defer rh.deinit();

    const voters = [_]t.NodeId{1};
    var meta = meta_state.MetaState.init(a);
    defer meta.deinit();
    const p1 = try meta_state.encodeCommand(a, .{ .put_placement = .{ .shard_id = 301, .kind = "item", .range_first = 0, .range_last = std.math.maxInt(u64), .voters = &voters, .epoch = 1 } });
    defer p1.release();
    try meta.apply(1, 1, p1.bytes());

    var raw_schema = model_schema.Schema.init(a);
    defer raw_schema.deinit();
    _ = try raw_schema.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true });
    _ = try raw_schema.addField(.{ .name = "emb", .type = .vector, .vector_kind = .dense, .dimensions = 2, .metric = .cosine, .indexed = true, .stored = true });
    const item_schema = try source_schema.Schema.create(mem_env, "item", &raw_schema, &.{
        .{ .name = "rel", .target_kind = "item" },
    });
    defer item_schema.release();

    var eng = try ShardEngine.open(a, io, s1_dir.dir, 301, 64 * 1024);
    defer eng.deinit();
    const lane_limits = @import("../native/lane.zig").Limits{ .heap = 16 * 1024 * 1024, .disk = 32 * 1024 * 1024, .mapping = 32 * 1024 * 1024 };
    var idx = try ShardIndexer.create(mem_env, s1_dir.dir, 301, @splat(0x33), item_schema, lane_limits, &eng);
    defer idx.deinit();

    const ts1 = try rh.clock.now();
    _ = try idx.indexBatch(&eng, ts1, &.{
        .{
            .key = "A",
            .op = .put,
            .incarnation = @splat(1),
            .revision = @splat(1),
            .fields = &.{
                .{ .field = 0, .value = .{ .string = "alpha red" } },
                .{ .field = 1, .value = .{ .vector = .{ .dense = &.{ 1.0, 0.0 } } } },
            },
            .references = &.{.{ .field = "rel", .target_kind = "item", .target_key = "B" }},
        },
        .{
            .key = "B",
            .op = .put,
            .incarnation = @splat(2),
            .revision = @splat(2),
            .fields = &.{
                .{ .field = 0, .value = .{ .string = "beta blue" } },
                .{ .field = 1, .value = .{ .vector = .{ .dense = &.{ 0.8, 0.6 } } } },
            },
            .references = &.{.{ .field = "rel", .target_kind = "item", .target_key = "C" }},
        },
        .{
            .key = "C",
            .op = .put,
            .incarnation = @splat(3),
            .revision = @splat(3),
            .fields = &.{
                .{ .field = 0, .value = .{ .string = "gamma red" } },
                .{ .field = 1, .value = .{ .vector = .{ .dense = &.{ 0.0, 1.0 } } } },
            },
            .references = &.{.{ .field = "rel", .target_kind = "item", .target_key = "A" }},
        },
        .{
            .key = "D",
            .op = .put,
            .incarnation = @splat(4),
            .revision = @splat(4),
            .fields = &.{
                .{ .field = 0, .value = .{ .string = "delta red" } },
                .{ .field = 1, .value = .{ .vector = .{ .dense = &.{ 1.0, 0.0 } } } },
            },
        },
    }, &.{});

    const ts2 = try rh.clock.now();
    _ = try idx.indexBatch(&eng, ts2, &.{
        .{
            .key = "B",
            .op = .put,
            .incarnation = @splat(2),
            .revision = @splat(22),
            .fields = &.{
                .{ .field = 0, .value = .{ .string = "beta red updated" } },
                .{ .field = 1, .value = .{ .vector = .{ .dense = &.{ 0.6, 0.8 } } } },
            },
            .prior_fields = &.{
                .{ .field = 0, .value = .{ .string = "beta blue" } },
                .{ .field = 1, .value = .{ .vector = .{ .dense = &.{ 0.8, 0.6 } } } },
            },
            .references = &.{.{ .field = "rel", .target_kind = "item", .target_key = "E" }},
        },
        .{
            .key = "C",
            .op = .delete,
            .incarnation = @splat(3),
            .revision = @splat(33),
            .prior_fields = &.{
                .{ .field = 0, .value = .{ .string = "gamma red" } },
                .{ .field = 1, .value = .{ .vector = .{ .dense = &.{ 0.0, 1.0 } } } },
            },
        },
        .{
            .key = "E",
            .op = .put,
            .incarnation = @splat(5),
            .revision = @splat(5),
            .fields = &.{
                .{ .field = 0, .value = .{ .string = "epsilon green" } },
                .{ .field = 1, .value = .{ .vector = .{ .dense = &.{ 0.0, 1.0 } } } },
            },
            .references = &.{.{ .field = "rel", .target_kind = "item", .target_key = "A" }},
        },
    }, &.{});

    {
        const acquired = try ShardIndexer.acquireGenerationAt(&eng, ts2);
        const gen = acquired.ready;
        defer gen.release();
        var part_n: usize = 0;
        var it = gen.native().iterator();
        while (it.next()) |_| part_n += 1;
        try std.testing.expect(part_n >= 2);
    }

    var router = hlc_snapshot.SnapshotRouter.init(a, 1, &rh.clock);
    defer router.deinit();
    try router.observeClosed(301, ts2);

    const handles = [_]ShardHandle{.{ .shard_id = 301, .engine = &eng }};
    const qenv = ExecutionEnv{ .router = &router, .meta = &meta, .local_shards = &handles };

    const rel_exists = rels.Plan{
        .stages = &.{.{ .field = "rel", .direction = .outgoing, .target_kind = "item" }},
        .conditions = &.{.{ .exists = .{ .stage = 0 } }},
        .root = 0,
    };

    // Multi-part generation with update + delete + bounded Top-K `limit`.
    {
        var out = try executeSearch(a, qenv, .{ .kinds = &.{"item"}, .query = .match_all, .relations = rel_exists, .mode = .nrt, .limit = 2 });
        defer out.deinit();
        try std.testing.expectEqual(@as(u64, 3), out.total_count);
        try std.testing.expectEqual(@as(usize, 2), out.hits.len);
        try std.testing.expectEqualStrings("A", out.hits[0].key);
        try std.testing.expectEqualStrings("B", out.hits[1].key);
        try std.testing.expectEqual(@as(f32, 1.0), out.hits[0].score);
    }

    // Zero-match relation join still returns initialized empty aggregate slots.
    {
        const no_match_nodes = [_]logical.Node{.{ .term = .{ .field = "title", .value = "nonexistent_term_xyz" } }};
        const empty_rel = rels.Plan{
            .stages = &.{.{ .field = "rel", .direction = .outgoing, .target_kind = "item", .query = .{ .nodes = &no_match_nodes, .root = 0 } }},
            .conditions = &.{.{ .exists = .{ .stage = 0 } }},
            .root = 0,
        };
        const agg_plan = search_values.Plan{
            .expressions = &.{.{ .constant = .{ .kind = .integer, .value = .{ .signed = 1 } } }},
            .aggregates = &.{.{ .kind = .count, .binding = .{ .computed = 0 } }},
        };
        var out = try executeSearch(a, qenv, .{
            .kinds = &.{"item"},
            .query = .match_all,
            .relations = empty_rel,
            .analytics = agg_plan,
            .mode = .nrt,
            .limit = 5,
        });
        defer out.deinit();
        try std.testing.expectEqual(@as(u64, 0), out.total_count);
        try std.testing.expectEqual(@as(usize, 0), out.hits.len);
        try std.testing.expectEqual(@as(usize, 1), out.aggregates.len);
        try std.testing.expectEqual(@as(u64, 0), out.aggregates[0].count);
        try std.testing.expect(out.aggregates[0].sum == null);
    }

    // Boosted `match_all` + `relations` preserves exact boosted score.
    {
        const boost_nodes = [_]logical.Node{
            .match_all,
            .{ .boost = .{ .input = 0, .factor = 2.5 } },
        };
        var out = try executeSearch(a, qenv, .{
            .kinds = &.{"item"},
            .query = .{ .plan = .{ .nodes = &boost_nodes, .root = 1 } },
            .relations = rel_exists,
            .mode = .nrt,
            .limit = 2,
        });
        defer out.deinit();
        try std.testing.expectEqual(@as(u64, 3), out.total_count);
        try std.testing.expectEqual(@as(usize, 2), out.hits.len);
        try std.testing.expectApproxEqAbs(@as(f32, 2.5), out.hits[0].score, 1e-5);
        try std.testing.expectApproxEqAbs(@as(f32, 2.5), out.hits[1].score, 1e-5);
    }

    // Dense exact vector search combined with relation join eligibility.
    {
        const vec_q = client_types.ExactVector{
            .field = "emb",
            .scoring = .{ .nearest = .{ .dense = &.{ 1.0, 0.0 } } },
        };
        var out_all = try executeSearch(a, qenv, .{
            .kinds = &.{"item"},
            .query = .match_all,
            .vector = vec_q,
            .relations = rel_exists,
            .mode = .nrt,
            .limit = 2,
        });
        defer out_all.deinit();
        try std.testing.expectEqual(@as(u64, 3), out_all.total_count);
        try std.testing.expectEqual(@as(usize, 2), out_all.hits.len);
        try std.testing.expectEqualStrings("A", out_all.hits[0].key);
        try std.testing.expectEqualStrings("B", out_all.hits[1].key);

        var out_lex = try executeSearch(a, qenv, .{
            .kinds = &.{"item"},
            .query = .{ .term = .{ .field = "title", .value = "red" } },
            .vector = vec_q,
            .relations = rel_exists,
            .mode = .nrt,
            .limit = 5,
        });
        defer out_lex.deinit();
        try std.testing.expectEqual(@as(u64, 2), out_lex.total_count);
        try std.testing.expectEqualStrings("A", out_lex.hits[0].key);
        try std.testing.expectEqualStrings("B", out_lex.hits[1].key);
    }

    // Cancellation and `work_units` budget enforcement on `NOT EXISTS` and `.incoming`.
    {
        const not_exists = rels.Plan{
            .stages = &.{.{ .field = "rel", .direction = .outgoing, .target_kind = "item" }},
            .conditions = &.{ .{ .exists = .{ .stage = 0 } }, .{ .not = 0 } },
            .root = 1,
        };
        const incoming_unfiltered = rels.Plan{
            .stages = &.{.{ .field = "rel", .direction = .incoming, .target_kind = "item" }},
            .conditions = &.{.{ .exists = .{ .stage = 0 } }},
            .root = 0,
        };

        var cancel_flag = std.atomic.Value(bool).init(true);
        var cancel_env = qenv;
        cancel_env.cancelled = &cancel_flag;
        try std.testing.expectError(error.SearchCancelled, executeSearch(a, cancel_env, .{
            .kinds = &.{"item"},
            .query = .match_all,
            .relations = not_exists,
            .mode = .nrt,
            .limit = 5,
        }));
        try std.testing.expectError(error.SearchCancelled, executeSearch(a, cancel_env, .{
            .kinds = &.{"item"},
            .query = .match_all,
            .relations = incoming_unfiltered,
            .mode = .nrt,
            .limit = 5,
        }));

        var tight_env = qenv;
        tight_env.work_units = 2;
        try std.testing.expectError(error.QueryTooComplex, executeSearch(a, tight_env, .{
            .kinds = &.{"item"},
            .query = .match_all,
            .relations = not_exists,
            .mode = .nrt,
            .limit = 5,
        }));
        try std.testing.expectError(error.QueryTooComplex, executeSearch(a, tight_env, .{
            .kinds = &.{"item"},
            .query = .match_all,
            .relations = incoming_unfiltered,
            .mode = .nrt,
            .limit = 5,
        }));
    }

    // Mixed local + remote `collectAllLiveKeysForKind` calls RPC only for remote shards.
    {
        const p2 = try meta_state.encodeCommand(a, .{ .put_placement = .{ .shard_id = 302, .kind = "item", .range_first = 0, .range_last = std.math.maxInt(u64), .voters = &voters, .epoch = 1 } });
        defer p2.release();
        try meta.apply(2, 1, p2.bytes());

        const MockRpc = struct {
            stats_calls: usize = 0,
            frag_calls: usize = 0,
            saw_local_shard: bool = false,

            fn fetchStats(ctx: *anyopaque, alloc: A, sids: []const u64, _: hlc.Timestamp, _: []const TermQuery, _: []const SparseVectorQuery, _: []const logical.Query, _: usize, _: ?*const std.atomic.Value(bool)) anyerror![]ShardStatsReply {
                const self: *@This() = @ptrCast(@alignCast(ctx));
                const out = try alloc.alloc(ShardStatsReply, sids.len);
                for (sids, out) |shard_id, *dst| {
                    if (shard_id == 301) self.saw_local_shard = true;
                    self.stats_calls += 1;
                    dst.* = .{
                        .allocator = alloc,
                        .live_documents = 1,
                        .fields = try alloc.alloc(FieldStat, 0),
                        .terms = try alloc.alloc(TermStat, 0),
                    };
                }
                return out;
            }
            fn execFrag(ctx: *anyopaque, alloc: A, sids: []const u64, _: hlc.Timestamp, _: []const RemoteFragmentReq, _: ?*const std.atomic.Value(bool)) anyerror![]RemoteFragmentReply {
                const self: *@This() = @ptrCast(@alignCast(ctx));
                const out = try alloc.alloc(RemoteFragmentReply, sids.len);
                for (sids, out) |shard_id, *dst| {
                    if (shard_id == 301) self.saw_local_shard = true;
                    self.frag_calls += 1;
                    const hits = try alloc.alloc(SearchHit, 1);
                    hits[0] = .{
                        .kind = try alloc.dupe(u8, "item"),
                        .key = try alloc.dupe(u8, "R1"),
                        .score = 1.0,
                    };
                    dst.* = .{ .allocator = alloc, .count = 1, .hits = hits };
                }
                return out;
            }
            fn expandRel(_: *anyopaque, alloc: A, sids: []const u64, _: hlc.Timestamp, _: []const RemoteRelationReq, _: ?*const std.atomic.Value(bool)) anyerror![][][]u8 {
                const out = try alloc.alloc([][]u8, sids.len);
                for (out) |*dst| dst.* = try alloc.alloc([]u8, 0);
                return out;
            }
        };
        var mock = MockRpc{};
        var mixed_env = qenv;
        mixed_env.remote_rpc = .{
            .context = &mock,
            .fetch_stats = MockRpc.fetchStats,
            .execute_fragment = MockRpc.execFrag,
            .expand_relation = MockRpc.expandRel,
        };
        var all_keys = try collectAllLiveKeysForKind(a, mixed_env, "item", ts2);
        defer all_keys.deinit();
        try std.testing.expect(!mock.saw_local_shard);
        // Non-lexical `collectAllLiveKeysForKind` skips wasted `op = 1` stats RPCs (ZS-339).
        try std.testing.expectEqual(@as(usize, 0), mock.stats_calls);
        try std.testing.expectEqual(@as(usize, 1), mock.frag_calls);
        try std.testing.expectEqual(@as(usize, 5), all_keys.count());
        try std.testing.expect(all_keys.contains("A"));
        try std.testing.expect(all_keys.contains("B"));
        try std.testing.expect(!all_keys.contains("C"));
        try std.testing.expect(all_keys.contains("D"));
        try std.testing.expect(all_keys.contains("E"));
        try std.testing.expect(all_keys.contains("R1"));
    }
}

test "hlc_query: Q1 global Sparse IDF vector stats across multiple shards (bit-identical to single-shard + EXISTS join + FieldTypeMismatch)" {
    const a = std.testing.allocator;
    const io = std.testing.io;

    const root_env = try envs.Environment.create(a, io, null);
    defer root_env.destroy() catch unreachable;
    const mem_env = try budget.Budget.createEnvironment(root_env, 64 * 1024 * 1024);
    defer mem_env.destroy() catch unreachable;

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
    _ = try raw_schema.addField(.{
        .name = "splade",
        .type = .vector,
        .vector_kind = .sparse,
        .sparse_modifier = .idf,
        .metric = .dot,
        .indexed = true,
        .stored = true,
    });
    const doc_schema = try source_schema.Schema.create(mem_env, "doc", &raw_schema, &.{
        .{ .name = "ref", .target_kind = "doc" },
    });
    defer doc_schema.release();

    const lane_limits = @import("../native/lane.zig").Limits{ .heap = 16 * 1024 * 1024, .disk = 32 * 1024 * 1024, .mapping = 32 * 1024 * 1024 };

    const IndexedDoc = @import("../shard/shard_indexer.zig").IndexedDoc;
    const docs_a = [_]IndexedDoc{
        .{
            .key = "d1",
            .op = .put,
            .incarnation = @splat(1),
            .revision = @splat(1),
            .fields = &.{
                .{ .field = 0, .value = .{ .string = "one" } },
                .{ .field = 1, .value = .{ .vector = .{ .sparse = .{ .indices = &.{ 10, 30 }, .values = &.{ 1.0, 2.0 } } } } },
            },
            .references = &.{.{ .field = "ref", .target_kind = "doc", .target_key = "d2" }},
        },
        .{
            .key = "d2",
            .op = .put,
            .incarnation = @splat(2),
            .revision = @splat(2),
            .fields = &.{
                .{ .field = 0, .value = .{ .string = "two" } },
                .{ .field = 1, .value = .{ .vector = .{ .sparse = .{ .indices = &.{30}, .values = &.{1.0} } } } },
            },
        },
    };
    const docs_b = [_]IndexedDoc{
        .{
            .key = "d3",
            .op = .put,
            .incarnation = @splat(3),
            .revision = @splat(3),
            .fields = &.{
                .{ .field = 0, .value = .{ .string = "three" } },
                .{ .field = 1, .value = .{ .vector = .{ .sparse = .{ .indices = &.{ 10, 20 }, .values = &.{ 1.0, 1.5 } } } } },
            },
            .references = &.{.{ .field = "ref", .target_kind = "doc", .target_key = "d4" }},
        },
        .{
            .key = "d4",
            .op = .put,
            .incarnation = @splat(4),
            .revision = @splat(4),
            .fields = &.{
                .{ .field = 0, .value = .{ .string = "four" } },
                .{ .field = 1, .value = .{ .vector = .{ .sparse = .{ .indices = &.{10}, .values = &.{0.5} } } } },
            },
        },
    };
    const docs_all = docs_a ++ docs_b;

    var eng_single = try ShardEngine.open(a, io, single_dir.dir, 400, 64 * 1024);
    defer eng_single.deinit();
    var idx_single = try ShardIndexer.create(mem_env, single_dir.dir, 400, @splat(0x40), doc_schema, lane_limits, &eng_single);
    defer idx_single.deinit();

    var eng_s1 = try ShardEngine.open(a, io, s1_dir.dir, 401, 64 * 1024);
    defer eng_s1.deinit();
    var idx_s1 = try ShardIndexer.create(mem_env, s1_dir.dir, 401, @splat(0x41), doc_schema, lane_limits, &eng_s1);
    defer idx_s1.deinit();

    var eng_s2 = try ShardEngine.open(a, io, s2_dir.dir, 402, 64 * 1024);
    defer eng_s2.deinit();
    var idx_s2 = try ShardIndexer.create(mem_env, s2_dir.dir, 402, @splat(0x42), doc_schema, lane_limits, &eng_s2);
    defer idx_s2.deinit();

    const ts1 = try rh.clock.now();
    _ = try idx_single.indexBatch(&eng_single, ts1, &docs_all, &.{});
    _ = try idx_s1.indexBatch(&eng_s1, ts1, &docs_a, &.{});
    _ = try idx_s2.indexBatch(&eng_s2, ts1, &docs_b, &.{});

    const voters = [_]t.NodeId{1};
    var meta_single = meta_state.MetaState.init(a);
    defer meta_single.deinit();
    const ps = try meta_state.encodeCommand(a, .{ .put_placement = .{ .shard_id = 400, .kind = "doc", .range_first = 0, .range_last = std.math.maxInt(u64), .voters = &voters, .epoch = 1 } });
    defer ps.release();
    try meta_single.apply(1, 1, ps.bytes());

    var meta_multi = meta_state.MetaState.init(a);
    defer meta_multi.deinit();
    const mid: u64 = std.math.maxInt(u64) / 2;
    const pm1 = try meta_state.encodeCommand(a, .{ .put_placement = .{ .shard_id = 401, .kind = "doc", .range_first = 0, .range_last = mid, .voters = &voters, .epoch = 1 } });
    defer pm1.release();
    try meta_multi.apply(1, 1, pm1.bytes());
    const pm2 = try meta_state.encodeCommand(a, .{ .put_placement = .{ .shard_id = 402, .kind = "doc", .range_first = mid + 1, .range_last = std.math.maxInt(u64), .voters = &voters, .epoch = 1 } });
    defer pm2.release();
    try meta_multi.apply(2, 1, pm2.bytes());

    var router = hlc_snapshot.SnapshotRouter.init(a, 1, &rh.clock);
    defer router.deinit();
    try router.observeClosed(400, ts1);
    try router.observeClosed(401, ts1);
    try router.observeClosed(402, ts1);

    const h_single = [_]ShardHandle{.{ .shard_id = 400, .engine = &eng_single }};
    const h_multi = [_]ShardHandle{
        .{ .shard_id = 401, .engine = &eng_s1 },
        .{ .shard_id = 402, .engine = &eng_s2 },
    };
    const env_single = ExecutionEnv{ .router = &router, .meta = &meta_single, .local_shards = &h_single };
    const env_multi = ExecutionEnv{ .router = &router, .meta = &meta_multi, .local_shards = &h_multi };

    const sparse_vec_q = client_types.ExactVector{
        .field = "splade",
        .scoring = .{ .nearest = .{ .sparse = .{ .indices = &.{ 10, 20, 30 }, .values = &.{ 1.0, 1.0, 1.0 } } } },
    };

    var out_single = try executeSearch(a, env_single, .{
        .kinds = &.{"doc"},
        .query = .match_all,
        .vector = sparse_vec_q,
        .mode = .nrt,
        .limit = 10,
    });
    defer out_single.deinit();

    var out_multi = try executeSearch(a, env_multi, .{
        .kinds = &.{"doc"},
        .query = .match_all,
        .vector = sparse_vec_q,
        .mode = .nrt,
        .limit = 10,
    });
    defer out_multi.deinit();

    try std.testing.expectEqual(@as(u64, 4), out_single.total_count);
    try std.testing.expectEqual(out_single.total_count, out_multi.total_count);
    try std.testing.expectEqual(out_single.hits.len, out_multi.hits.len);
    for (out_single.hits, out_multi.hits) |hs, hm| {
        try std.testing.expectEqualStrings(hs.key, hm.key);
        try std.testing.expectEqual(hs.score, hm.score);
    }

    const rel_plan = rels.Plan{
        .stages = &.{.{ .field = "ref", .direction = .outgoing, .target_kind = "doc" }},
        .conditions = &.{.{ .exists = .{ .stage = 0 } }},
        .root = 0,
    };
    var out_joined = try executeSearch(a, env_multi, .{
        .kinds = &.{"doc"},
        .query = .match_all,
        .vector = sparse_vec_q,
        .relations = rel_plan,
        .mode = .nrt,
        .limit = 10,
    });
    defer out_joined.deinit();
    try std.testing.expectEqual(@as(u64, 2), out_joined.total_count);
    for (out_joined.hits) |hj| {
        var found = false;
        for (out_single.hits) |hs| {
            if (std.mem.eql(u8, hs.key, hj.key)) {
                try std.testing.expectEqual(hs.score, hj.score);
                found = true;
                break;
            }
        }
        try std.testing.expect(found);
    }

    try std.testing.expectError(error.FieldTypeMismatch, executeSearch(a, env_multi, .{
        .kinds = &.{"doc"},
        .query = .match_all,
        .vector = .{ .field = "title", .scoring = .{ .nearest = .{ .sparse = .{ .indices = &.{10}, .values = &.{1.0} } } } },
        .mode = .nrt,
        .limit = 5,
    }));

    const v_pos = [_]search_vector.Input{.{ .sparse = .{ .indices = &.{ 10, 20 }, .values = &.{ 1.0, 1.0 } } }};
    const v_neg = [_]search_vector.Input{.{ .sparse = .{ .indices = &.{30}, .values = &.{1.0} } }};
    const v_pairs = [_]search_vector.Pair{.{ .positive = v_pos[0], .negative = v_neg[0] }};
    const scoring_variants = [_]search_vector.Scoring{
        .{ .recommend_best_score = .{ .positives = &v_pos, .negatives = &v_neg } },
        .{ .recommend_sum_scores = .{ .positives = &v_pos, .negatives = &v_neg } },
        .{ .context = .{ .pairs = &v_pairs } },
        .{ .discover = .{ .target = v_pos[0], .pairs = &v_pairs } },
        .{ .feedback = .{
            .target = v_pos[0],
            .items = &.{.{ .vector = v_neg[0], .score = 0.2 }},
            .coefficients = .{ .a = 1.0, .b = 0.5, .c = 0.25 },
        } },
    };
    for (scoring_variants) |sv| {
        const vq = client_types.ExactVector{ .field = "splade", .scoring = sv };
        var os = try executeSearch(a, env_single, .{ .kinds = &.{"doc"}, .query = .match_all, .vector = vq, .mode = .nrt, .limit = 10 });
        defer os.deinit();
        var om = try executeSearch(a, env_multi, .{ .kinds = &.{"doc"}, .query = .match_all, .vector = vq, .mode = .nrt, .limit = 10 });
        defer om.deinit();
        try std.testing.expectEqual(os.total_count, om.total_count);
        try std.testing.expectEqual(os.hits.len, om.hits.len);
        for (os.hits, om.hits) |hs, hm| {
            try std.testing.expectEqualStrings(hs.key, hm.key);
            try std.testing.expectEqual(hs.score, hm.score);
        }
    }

    // Empty sparse vector query succeeds with score 0.0 and matches 1-shard oracle.
    {
        const empty_vq = client_types.ExactVector{
            .field = "splade",
            .scoring = .{ .nearest = .{ .sparse = .{ .indices = &.{}, .values = &.{} } } },
        };
        var out_empty_single = try executeSearch(a, env_single, .{
            .kinds = &.{"doc"},
            .query = .match_all,
            .vector = empty_vq,
            .mode = .nrt,
            .limit = 10,
        });
        defer out_empty_single.deinit();
        var out_empty_vec = try executeSearch(a, env_multi, .{
            .kinds = &.{"doc"},
            .query = .match_all,
            .vector = empty_vq,
            .mode = .nrt,
            .limit = 10,
        });
        defer out_empty_vec.deinit();
        try std.testing.expectEqual(out_empty_single.total_count, out_empty_vec.total_count);
        for (out_empty_single.hits, out_empty_vec.hits) |hs, hm| {
            try std.testing.expectEqualStrings(hs.key, hm.key);
            try std.testing.expectEqual(hs.score, hm.score);
        }
    }

    // Empty shard paired with populated shard aggregates global Sparse IDF cleanly.
    {
        var s3_dir = std.testing.tmpDir(.{});
        defer s3_dir.cleanup();
        var eng_empty = try ShardEngine.open(a, io, s3_dir.dir, 403, 64 * 1024);
        defer eng_empty.deinit();
        var idx_empty = try ShardIndexer.create(mem_env, s3_dir.dir, 403, @splat(0x43), doc_schema, lane_limits, &eng_empty);
        defer idx_empty.deinit();
        eng_empty.advanceClosedTs(ts1);
        try router.observeClosed(403, ts1);

        var meta_em = meta_state.MetaState.init(a);
        defer meta_em.deinit();
        const pe1 = try meta_state.encodeCommand(a, .{ .put_placement = .{ .shard_id = 403, .kind = "doc", .range_first = 0, .range_last = mid, .voters = &voters, .epoch = 1 } });
        defer pe1.release();
        try meta_em.apply(1, 1, pe1.bytes());
        const pe2 = try meta_state.encodeCommand(a, .{ .put_placement = .{ .shard_id = 402, .kind = "doc", .range_first = mid + 1, .range_last = std.math.maxInt(u64), .voters = &voters, .epoch = 1 } });
        defer pe2.release();
        try meta_em.apply(2, 1, pe2.bytes());

        const h_em = [_]ShardHandle{
            .{ .shard_id = 403, .engine = &eng_empty },
            .{ .shard_id = 402, .engine = &eng_s2 },
        };
        const env_em = ExecutionEnv{ .router = &router, .meta = &meta_em, .local_shards = &h_em };
        var out_em = try executeSearch(a, env_em, .{ .kinds = &.{"doc"}, .query = .match_all, .vector = sparse_vec_q, .mode = .nrt, .limit = 10 });
        defer out_em.deinit();
        try std.testing.expectEqual(@as(u64, 2), out_em.total_count);
    }

    // Phase 1 Sparse IDF preparation enforces cancellation and `work_units` budget.
    {
        var cancel_flag = std.atomic.Value(bool).init(true);
        var cancel_env = env_multi;
        cancel_env.cancelled = &cancel_flag;
        try std.testing.expectError(error.SearchCancelled, executeSearch(a, cancel_env, .{
            .kinds = &.{"doc"},
            .query = .match_all,
            .vector = sparse_vec_q,
            .mode = .nrt,
            .limit = 5,
        }));

        var tight_env = env_multi;
        tight_env.work_units = 2;
        try std.testing.expectError(error.QueryTooComplex, executeSearch(a, tight_env, .{
            .kinds = &.{"doc"},
            .query = .match_all,
            .vector = sparse_vec_q,
            .mode = .nrt,
            .limit = 5,
        }));
    }

    // Corrupt remote stats reply (`df > sparse_documents`) is rejected with `InvalidVectorCorpus`.
    {
        const CorruptRpc = struct {
            fn fetchStats(_: *anyopaque, alloc: A, sids: []const u64, _: hlc.Timestamp, _: []const TermQuery, sqs: []const SparseVectorQuery, _: []const logical.Query, _: usize, _: ?*const std.atomic.Value(bool)) anyerror![]ShardStatsReply {
                const out = try alloc.alloc(ShardStatsReply, sids.len);
                const nd = if (sqs.len != 0) sqs[0].dimensions.len else 0;
                for (out) |*dst| {
                    const dfs = try alloc.alloc(u64, nd);
                    for (dfs) |*d| d.* = 99;
                    const sfs = try alloc.alloc(corpus_mod.SparseFieldReply, 1);
                    sfs[0] = .{ .active = true, .documents = 1, .dimension_df = dfs };
                    dst.* = .{
                        .allocator = alloc,
                        .live_documents = 1,
                        .fields = try alloc.alloc(FieldStat, 0),
                        .terms = try alloc.alloc(TermStat, 0),
                        .sparse_fields = sfs,
                    };
                }
                return out;
            }
            fn execFrag(_: *anyopaque, _: A, _: []const u64, _: hlc.Timestamp, _: []const RemoteFragmentReq, _: ?*const std.atomic.Value(bool)) anyerror![]RemoteFragmentReply {
                return error.Unexpected;
            }
            fn expandRel(_: *anyopaque, _: A, _: []const u64, _: hlc.Timestamp, _: []const RemoteRelationReq, _: ?*const std.atomic.Value(bool)) anyerror![][][]u8 {
                return error.Unexpected;
            }
        };
        var dummy: u8 = 0;
        const h_partial = [_]ShardHandle{.{ .shard_id = 401, .engine = &eng_s1 }};
        const corrupt_env = ExecutionEnv{
            .router = &router,
            .meta = &meta_multi,
            .local_shards = &h_partial,
            .remote_rpc = .{
                .context = &dummy,
                .fetch_stats = CorruptRpc.fetchStats,
                .execute_fragment = CorruptRpc.execFrag,
                .expand_relation = CorruptRpc.expandRel,
            },
        };
        try std.testing.expectError(error.InvalidVectorCorpus, executeSearch(a, corrupt_env, .{
            .kinds = &.{"doc"},
            .query = .match_all,
            .vector = sparse_vec_q,
            .mode = .nrt,
            .limit = 5,
        }));
    }
}

test "hlc_query: Q4 parallel local fan-out (workers=1 & workers=4) bit-identical to sequential + remote batch callbacks" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    const IndexedDoc = @import("../shard/shard_indexer.zig").IndexedDoc;
    const LaneLimits = @import("../native/lane.zig").Limits;

    const root_env = try envs.Environment.create(a, io, null);
    defer root_env.destroy() catch unreachable;
    const mem_env = try budget.Budget.createEnvironment(root_env, 128 * 1024 * 1024);
    defer mem_env.destroy() catch unreachable;

    const exec1 = try executor.Executor.create(root_env, .{
        .lane = .cpu,
        .workers = 1,
        .data_nodes = 16,
        .progress_nodes = 64,
    }, 16 * 1024 * 1024);
    defer exec1.destroy();

    const exec4 = try executor.Executor.create(root_env, .{
        .lane = .cpu,
        .workers = 4,
        .data_nodes = 16,
        .progress_nodes = 64,
    }, 64 * 1024 * 1024);
    defer exec4.destroy();

    var wal_dir = std.testing.tmpDir(.{});
    defer wal_dir.cleanup();
    var opened = try raft_host.RaftHost.open(a, io, wal_dir.dir, 1, 64 * 1024);
    defer {
        opened.recovery.deinit();
        opened.host.deinit();
    }
    const rh = &opened.host;

    var art_model = model_schema.Schema.init(a);
    defer art_model.deinit();
    _ = try art_model.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true });
    _ = try art_model.addField(.{ .name = "views", .type = .i64, .indexed = false, .fast = true });
    const art_refs = [_]source_schema.Reference{
        .{ .name = "in_cat", .target_kind = "cat" },
    };
    const art_schema = try source_schema.Schema.create(mem_env, "article", &art_model, &art_refs);
    defer art_schema.release();

    var cat_model = model_schema.Schema.init(a);
    defer cat_model.deinit();
    _ = try cat_model.addField(.{ .name = "name", .type = .text, .indexed = true, .stored = true });
    const cat_schema = try source_schema.Schema.create(mem_env, "cat", &cat_model, &.{});
    defer cat_schema.release();

    const lane_limits = LaneLimits{ .heap = 16 * 1024 * 1024, .disk = 32 * 1024 * 1024, .mapping = 32 * 1024 * 1024 };

    var art_dirs: [4]std.testing.TmpDir = undefined;
    var art_engs: [4]ShardEngine = undefined;
    var art_idxs: [4]ShardIndexer = undefined;
    for (0..4) |i| {
        art_dirs[i] = std.testing.tmpDir(.{});
        art_engs[i] = try ShardEngine.open(a, io, art_dirs[i].dir, 501 + i, 64 * 1024);
        art_idxs[i] = try ShardIndexer.create(mem_env, art_dirs[i].dir, 501 + i, @splat(@intCast(0x50 + i)), art_schema, lane_limits, &art_engs[i]);
    }
    defer for (0..4) |i| {
        art_idxs[i].deinit();
        art_engs[i].deinit();
        art_dirs[i].cleanup();
    };

    var cat_dirs: [2]std.testing.TmpDir = undefined;
    var cat_engs: [2]ShardEngine = undefined;
    var cat_idxs: [2]ShardIndexer = undefined;
    for (0..2) |i| {
        cat_dirs[i] = std.testing.tmpDir(.{});
        cat_engs[i] = try ShardEngine.open(a, io, cat_dirs[i].dir, 601 + i, 64 * 1024);
        cat_idxs[i] = try ShardIndexer.create(mem_env, cat_dirs[i].dir, 601 + i, @splat(@intCast(0x60 + i)), cat_schema, lane_limits, &cat_engs[i]);
    }
    defer for (0..2) |i| {
        cat_idxs[i].deinit();
        cat_engs[i].deinit();
        cat_dirs[i].cleanup();
    };

    const ts1 = try rh.clock.now();
    const c1 = [_]IndexedDoc{.{
        .key = "c1",
        .op = .put,
        .incarnation = @splat(11),
        .revision = @splat(11),
        .fields = &.{.{ .field = 0, .value = .{ .string = "science" } }},
    }};
    const c2 = [_]IndexedDoc{.{
        .key = "c2",
        .op = .put,
        .incarnation = @splat(12),
        .revision = @splat(12),
        .fields = &.{.{ .field = 0, .value = .{ .string = "history" } }},
    }};
    _ = try cat_idxs[0].indexBatch(&cat_engs[0], ts1, &c1, &.{
        .{ .field = "in_cat", .target_key = "c1", .source_kind = "article", .source_key = "a0", .source_incarnation = @splat(1), .source_revision = @splat(1) },
        .{ .field = "in_cat", .target_key = "c1", .source_kind = "article", .source_key = "a2", .source_incarnation = @splat(3), .source_revision = @splat(3) },
    });
    _ = try cat_idxs[1].indexBatch(&cat_engs[1], ts1, &c2, &.{
        .{ .field = "in_cat", .target_key = "c2", .source_kind = "article", .source_key = "a1", .source_incarnation = @splat(2), .source_revision = @splat(2) },
    });

    const a_docs = [4]IndexedDoc{
        .{
            .key = "a0",
            .op = .put,
            .incarnation = @splat(1),
            .revision = @splat(1),
            .fields = &.{ .{ .field = 0, .value = .{ .string = "zig parallel search engine" } }, .{ .field = 1, .value = .{ .i64 = 100 } } },
            .references = &.{.{ .field = "in_cat", .target_kind = "cat", .target_key = "c1" }},
        },
        .{
            .key = "a1",
            .op = .put,
            .incarnation = @splat(2),
            .revision = @splat(2),
            .fields = &.{ .{ .field = 0, .value = .{ .string = "zig distributed raft consensus" } }, .{ .field = 1, .value = .{ .i64 = 200 } } },
            .references = &.{.{ .field = "in_cat", .target_kind = "cat", .target_key = "c2" }},
        },
        .{
            .key = "a2",
            .op = .put,
            .incarnation = @splat(3),
            .revision = @splat(3),
            .fields = &.{ .{ .field = 0, .value = .{ .string = "zig search parallel fast zig" } }, .{ .field = 1, .value = .{ .i64 = 300 } } },
            .references = &.{.{ .field = "in_cat", .target_kind = "cat", .target_key = "c1" }},
        },
        .{
            .key = "a3",
            .op = .put,
            .incarnation = @splat(4),
            .revision = @splat(4),
            .fields = &.{ .{ .field = 0, .value = .{ .string = "zig orphan unlinked doc" } }, .{ .field = 1, .value = .{ .i64 = 400 } } },
        },
    };
    for (0..4) |i| {
        const single = [_]IndexedDoc{a_docs[i]};
        _ = try art_idxs[i].indexBatch(&art_engs[i], ts1, &single, &.{});
    }

    const voters = [_]t.NodeId{1};
    var meta = meta_state.MetaState.init(a);
    defer meta.deinit();
    var cmd_idx: u64 = 1;
    const step: u64 = std.math.maxInt(u64) / 4;
    for (0..4) |i| {
        const r_first: u64 = if (i == 0) 0 else step * i + 1;
        const r_last: u64 = if (i == 3) std.math.maxInt(u64) else step * (i + 1);
        const cmd = try meta_state.encodeCommand(a, .{ .put_placement = .{ .shard_id = 501 + i, .kind = "article", .range_first = r_first, .range_last = r_last, .voters = &voters, .epoch = 1 } });
        defer cmd.release();
        try meta.apply(cmd_idx, 1, cmd.bytes());
        cmd_idx += 1;
    }
    const mid: u64 = std.math.maxInt(u64) / 2;
    for (0..2) |i| {
        const r_first: u64 = if (i == 0) 0 else mid + 1;
        const r_last: u64 = if (i == 1) std.math.maxInt(u64) else mid;
        const cmd = try meta_state.encodeCommand(a, .{ .put_placement = .{ .shard_id = 601 + i, .kind = "cat", .range_first = r_first, .range_last = r_last, .voters = &voters, .epoch = 1 } });
        defer cmd.release();
        try meta.apply(cmd_idx, 1, cmd.bytes());
        cmd_idx += 1;
    }

    var router = hlc_snapshot.SnapshotRouter.init(a, 1, &rh.clock);
    defer router.deinit();
    for (0..4) |i| try router.observeClosed(501 + i, ts1);
    for (0..2) |i| try router.observeClosed(601 + i, ts1);

    const handles = [_]ShardHandle{
        .{ .shard_id = 501, .engine = &art_engs[0] },
        .{ .shard_id = 502, .engine = &art_engs[1] },
        .{ .shard_id = 503, .engine = &art_engs[2] },
        .{ .shard_id = 504, .engine = &art_engs[3] },
        .{ .shard_id = 601, .engine = &cat_engs[0] },
        .{ .shard_id = 602, .engine = &cat_engs[1] },
    };

    const env_seq = ExecutionEnv{ .router = &router, .meta = &meta, .local_shards = &handles, .local_exec = null };
    const env_p1 = ExecutionEnv{ .router = &router, .meta = &meta, .local_shards = &handles, .local_exec = exec1 };
    const env_p4 = ExecutionEnv{ .router = &router, .meta = &meta, .local_shards = &handles, .local_exec = exec4 };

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
    const rel_incoming = rels.Plan{
        .stages = &.{.{ .field = "in_cat", .direction = .incoming, .target_kind = "article" }},
        .conditions = &.{.{ .exists = .{ .stage = 0 } }},
        .root = 0,
    };
    const agg_fields = [_]search_values.Field{
        .{ .name = "views", .kind = .i64 },
    };
    const aggs = [_]search_values.Aggregate{
        .{ .kind = .sum, .binding = .{ .field = 0 } },
    };

    const cases = [_]client_types.Search{
        .{
            .kinds = &.{"article"},
            .query = .{ .term = .{ .field = "title", .value = "zig" } },
            .analytics = .{ .fields = &agg_fields, .aggregates = &aggs },
            .mode = .nrt,
            .limit = 10,
        },
        .{
            .kinds = &.{"article"},
            .query = .match_all,
            .relations = rel_exists,
            .mode = .nrt,
            .limit = 10,
        },
        .{
            .kinds = &.{"article"},
            .query = .match_all,
            .relations = rel_not_exists,
            .mode = .nrt,
            .limit = 10,
        },
        .{
            .kinds = &.{"cat"},
            .query = .match_all,
            .relations = rel_incoming,
            .mode = .nrt,
            .limit = 10,
        },
    };

    for (cases, 0..) |req, ci| {
        var out_seq = try executeSearch(a, env_seq, req);
        defer out_seq.deinit();
        var out_p1 = try executeSearch(a, env_p1, req);
        defer out_p1.deinit();
        var out_p4 = try executeSearch(a, env_p4, req);
        defer out_p4.deinit();

        for ([_]*const SearchOutput{ &out_p1, &out_p4 }) |par| {
            try std.testing.expectEqual(out_seq.total_count, par.total_count);
            try std.testing.expectEqual(out_seq.hits.len, par.hits.len);
            for (out_seq.hits, par.hits) |sh, ph| {
                try std.testing.expectEqualStrings(sh.kind, ph.kind);
                try std.testing.expectEqualStrings(sh.key, ph.key);
                try std.testing.expectEqual(@as(u32, @bitCast(sh.score)), @as(u32, @bitCast(ph.score)));
            }
            try std.testing.expectEqual(out_seq.aggregates.len, par.aggregates.len);
        }
        if (ci == 0) try std.testing.expectEqual(@as(u64, 4), out_seq.total_count);
        if (ci == 1) try std.testing.expectEqual(@as(u64, 3), out_seq.total_count);
        if (ci == 2) {
            try std.testing.expectEqual(@as(u64, 1), out_seq.total_count);
            try std.testing.expectEqualStrings("a3", out_seq.hits[0].key);
        }
        if (ci == 3) try std.testing.expectEqual(@as(u64, 2), out_seq.total_count);
    }

    var cancel_flag = std.atomic.Value(bool).init(true);
    var env_cancel = env_p4;
    env_cancel.cancelled = &cancel_flag;
    try std.testing.expectError(error.SearchCancelled, executeSearch(a, env_cancel, cases[0]));
    try std.testing.expectError(error.SearchCancelled, executeSearch(a, env_cancel, cases[2]));

    const MockBatch = struct {
        stats_batches: usize = 0,
        frag_batches: usize = 0,
        rel_batches: usize = 0,
        fn fetchBatch(ptr: *anyopaque, alloc: A, sids: []const u64, _: hlc.Timestamp, terms: []const TermQuery, _: []const SparseVectorQuery, _: []const logical.Query, _: usize, _: ?*const std.atomic.Value(bool)) anyerror![]ShardStatsReply {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            self.stats_batches += 1;
            const res_out = try alloc.alloc(ShardStatsReply, sids.len);
            for (res_out) |*dst| {
                const fs = try alloc.alloc(FieldStat, 2);
                for (fs) |*f| f.* = .{};
                const ts = try alloc.alloc(TermStat, terms.len);
                for (ts) |*t_st| t_st.* = .{};
                dst.* = .{ .allocator = alloc, .live_documents = 0, .fields = fs, .terms = ts };
            }
            return res_out;
        }
        fn execBatch(ptr: *anyopaque, alloc: A, sids: []const u64, _: hlc.Timestamp, _: []const RemoteFragmentReq, _: ?*const std.atomic.Value(bool)) anyerror![]RemoteFragmentReply {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            self.frag_batches += 1;
            const res_out = try alloc.alloc(RemoteFragmentReply, sids.len);
            for (res_out) |*dst| {
                dst.* = .{ .allocator = alloc, .count = 0, .hits = try alloc.alloc(SearchHit, 0) };
            }
            return res_out;
        }
        fn expandBatch(ptr: *anyopaque, alloc: A, sids: []const u64, _: hlc.Timestamp, _: []const RemoteRelationReq, _: ?*const std.atomic.Value(bool)) anyerror![][][]u8 {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            self.rel_batches += 1;
            const res_out = try alloc.alloc([][]u8, sids.len);
            for (res_out) |*dst| {
                dst.* = try alloc.alloc([]u8, 0);
            }
            return res_out;
        }
    };
    var mock = MockBatch{};
    const partial_handles = [_]ShardHandle{
        .{ .shard_id = 501, .engine = &art_engs[0] },
        .{ .shard_id = 502, .engine = &art_engs[1] },
    };
    const env_mixed = ExecutionEnv{
        .router = &router,
        .meta = &meta,
        .local_shards = &partial_handles,
        .local_exec = exec4,
        .remote_rpc = .{
            .context = &mock,
            .fetch_stats = MockBatch.fetchBatch,
            .execute_fragment = MockBatch.execBatch,
            .expand_relation = MockBatch.expandBatch,
        },
    };
    var mixed_search = try executeSearch(a, env_mixed, .{
        .kinds = &.{"article"},
        .query = .{ .term = .{ .field = "title", .value = "zig" } },
        .mode = .nrt,
        .limit = 10,
    });
    defer mixed_search.deinit();
    try std.testing.expectEqual(@as(usize, 1), mock.stats_batches);
    try std.testing.expectEqual(@as(usize, 1), mock.frag_batches);
    try std.testing.expectEqual(@as(u64, 2), mixed_search.total_count);

    var mixed_join = try executeSearch(a, env_mixed, .{
        .kinds = &.{"article"},
        .query = .match_all,
        .relations = rel_exists,
        .mode = .nrt,
        .limit = 10,
    });
    defer mixed_join.deinit();
    try std.testing.expectEqual(@as(usize, 1), mock.rel_batches);

    // Shared cross-shard `work_units` ceiling and cancelled remote batch fast-fail.
    var env_tiny_budget = env_p4;
    env_tiny_budget.work_units = 5;
    try std.testing.expectError(error.QueryTooComplex, executeSearch(a, env_tiny_budget, cases[2]));

    var env_cancel_remote = env_mixed;
    env_cancel_remote.cancelled = &cancel_flag;
    const stats_before = mock.stats_batches;
    const frag_before = mock.frag_batches;
    const rel_before = mock.rel_batches;
    try std.testing.expectError(error.SearchCancelled, executeSearch(a, env_cancel_remote, cases[0]));
    try std.testing.expectError(error.SearchCancelled, executeSearch(a, env_cancel_remote, cases[1]));
    try std.testing.expectEqual(stats_before, mock.stats_batches);
    try std.testing.expectEqual(frag_before, mock.frag_batches);
    try std.testing.expectEqual(rel_before, mock.rel_batches);
}

test "Q-EXT distributed 2-shard scoring (decay/log/clamp/if), collapse, live suggest, histogram, date_histogram, and HLL++ cardinality merge" {
    const a = std.testing.allocator;
    const io = std.testing.io;

    const root_env = try envs.Environment.create(a, io, null);
    defer root_env.destroy() catch unreachable;
    const mem_env = try budget.Budget.createEnvironment(root_env, 64 * 1024 * 1024);
    defer mem_env.destroy() catch unreachable;

    var wal_dir = std.testing.tmpDir(.{});
    defer wal_dir.cleanup();
    var s1_dir = std.testing.tmpDir(.{});
    defer s1_dir.cleanup();
    var s2_dir = std.testing.tmpDir(.{});
    defer s2_dir.cleanup();

    var opened = try raft_host.RaftHost.open(a, io, wal_dir.dir, 1, 64 * 1024);
    defer opened.recovery.deinit();
    var rh = opened.host;
    defer rh.deinit();

    const voters = [_]t.NodeId{1};
    const gcfg = raft_host.GroupConfig{
        .timing = .{ .election_min = 4, .election_max = 8, .heartbeat = 1 },
        .limits = .{ .metadata_bytes = 64 * 1024, .cached_bytes = 64 * 1024, .peer_inflight_bytes = 64 * 1024, .message_bytes = 64 * 1024, .pending_reads = 16 },
    };
    try rh.addGroup(t.meta_group, gcfg, .{ .incoming = &voters }, null);
    try rh.addGroup(raft_host.shardGroup(701), gcfg, .{ .incoming = &voters }, null);
    try rh.addGroup(raft_host.shardGroup(702), gcfg, .{ .incoming = &voters }, null);
    try rh.campaign(t.meta_group);
    try rh.campaign(raft_host.shardGroup(701));
    try rh.campaign(raft_host.shardGroup(702));
    _ = try rh.flushGroupCommit();

    var meta = meta_state.MetaState.init(a);
    defer meta.deinit();
    const p1 = try meta_state.encodeCommand(a, .{ .put_placement = .{ .shard_id = 701, .kind = "product", .range_first = 0, .range_last = 1000, .voters = &voters, .epoch = 1 } });
    defer p1.release();
    try meta.apply(1, 1, p1.bytes());
    const p2 = try meta_state.encodeCommand(a, .{ .put_placement = .{ .shard_id = 702, .kind = "product", .range_first = 1001, .range_last = std.math.maxInt(u64), .voters = &voters, .epoch = 1 } });
    defer p2.release();
    try meta.apply(2, 1, p2.bytes());

    var raw_schema = model_schema.Schema.init(a);
    defer raw_schema.deinit();
    _ = try raw_schema.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true });
    _ = try raw_schema.addField(.{ .name = "brand", .type = .string, .indexed = true, .fast = true });
    _ = try raw_schema.addField(.{ .name = "views", .type = .u64 });
    _ = try raw_schema.addField(.{ .name = "price", .type = .f64 });
    _ = try raw_schema.addField(.{ .name = "ts", .type = .date });
    const sschema = try source_schema.Schema.create(mem_env, "product", &raw_schema, &.{});
    defer sschema.release();

    var eng1 = try ShardEngine.open(a, io, s1_dir.dir, 701, 64 * 1024);
    defer eng1.deinit();
    var eng2 = try ShardEngine.open(a, io, s2_dir.dir, 702, 64 * 1024);
    defer eng2.deinit();

    const lane_limits = @import("../native/lane.zig").Limits{ .heap = 16 * 1024 * 1024, .disk = 32 * 1024 * 1024, .mapping = 32 * 1024 * 1024 };
    var idx1 = try ShardIndexer.create(mem_env, s1_dir.dir, 701, @splat(0x71), sschema, lane_limits, &eng1);
    defer idx1.deinit();
    var idx2 = try ShardIndexer.create(mem_env, s2_dir.dir, 702, @splat(0x72), sschema, lane_limits, &eng2);
    defer idx2.deinit();

    var router = hlc_snapshot.SnapshotRouter.init(a, 1, &rh.clock);
    defer router.deinit();

    // Index overlapping brands ("acme", "beta") and overlapping title terms ("laptop") across BOTH shards,
    // plus a deleted doc ("ghostphone") on Shard 2 to verify live-DF suggest exclusion!
    const ts1 = try rh.clock.now();
    _ = try idx1.indexBatch(&eng1, ts1, &.{
        .{
            .key = "p1",
            .op = .put,
            .incarnation = @splat(1),
            .revision = @splat(1),
            .fields = &.{
                .{ .field = 0, .value = .{ .string = "laptop pro" } },
                .{ .field = 1, .value = .{ .string = "acme" } },
                .{ .field = 2, .value = .{ .u64 = 100 } },
                .{ .field = 3, .value = .{ .f64 = 15.0 } },
                .{ .field = 4, .value = .{ .date = .{ .unix_micros = 1700000000000 } } },
            },
        },
        .{
            .key = "p2",
            .op = .put,
            .incarnation = @splat(2),
            .revision = @splat(1),
            .fields = &.{
                .{ .field = 0, .value = .{ .string = "laptop air" } },
                .{ .field = 1, .value = .{ .string = "beta" } },
                .{ .field = 2, .value = .{ .u64 = 0 } }, // views=0 tests short-circuit conditional
                .{ .field = 3, .value = .{ .f64 = 25.0 } },
                .{ .field = 4, .value = .{ .date = .{ .unix_micros = 1700000003600 } } },
            },
        },
        .{
            .key = "p3",
            .op = .put,
            .incarnation = @splat(3),
            .revision = @splat(1),
            .fields = &.{
                .{ .field = 0, .value = .{ .string = "lamp desk" } },
                // missing brand -> independent singleton under collapse
                .{ .field = 2, .value = .{ .u64 = 50 } },
                .{ .field = 3, .value = .{ .f64 = 12.0 } },
                .{ .field = 4, .value = .{ .date = .{ .unix_micros = 1700000000000 } } },
            },
        },
    }, &.{});

    _ = try idx2.indexBatch(&eng2, ts1, &.{
        .{
            .key = "p4",
            .op = .put,
            .incarnation = @splat(4),
            .revision = @splat(1),
            .fields = &.{
                .{ .field = 0, .value = .{ .string = "laptop ultra" } },
                .{ .field = 1, .value = .{ .string = "acme" } }, // same brand "acme" on Shard 2 with higher views!
                .{ .field = 2, .value = .{ .u64 = 1000 } },
                .{ .field = 3, .value = .{ .f64 = 18.0 } },
                .{ .field = 4, .value = .{ .date = .{ .unix_micros = 1700000003600 } } },
            },
        },
        .{
            .key = "p5",
            .op = .put,
            .incarnation = @splat(5),
            .revision = @splat(1),
            .fields = &.{
                .{ .field = 0, .value = .{ .string = "lantern camp" } },
                .{ .field = 1, .value = .{ .string = "gamma" } },
                .{ .field = 2, .value = .{ .u64 = 200 } },
                .{ .field = 3, .value = .{ .f64 = 29.0 } },
                .{ .field = 4, .value = .{ .date = .{ .unix_micros = 1700000007200 } } },
            },
        },
        .{
            .key = "p6",
            .op = .put,
            .incarnation = @splat(6),
            .revision = @splat(1),
            .fields = &.{
                .{ .field = 0, .value = .{ .string = "lazergun ghost" } },
                .{ .field = 1, .value = .{ .string = "deletedbrand" } },
                .{ .field = 2, .value = .{ .u64 = 9999 } },
                .{ .field = 3, .value = .{ .f64 = 99.0 } },
                .{ .field = 4, .value = .{ .date = .{ .unix_micros = 1700000007200 } } },
            },
        },
    }, &.{});

    // Delete p6 on Shard 2 before querying
    const ts2 = try rh.clock.now();
    eng1.advanceClosedTs(ts2);
    _ = try idx2.indexBatch(&eng2, ts2, &.{.{
        .key = "p6",
        .op = .delete,
        .incarnation = @splat(6),
        .revision = @splat(2),
    }}, &.{});
    try router.observeClosed(701, ts2);
    try router.observeClosed(702, ts2);

    const handles = [_]ShardHandle{
        .{ .shard_id = 701, .engine = &eng1 },
        .{ .shard_id = 702, .engine = &eng2 },
    };
    const env = ExecutionEnv{
        .router = &router,
        .meta = &meta,
        .local_shards = &handles,
    };

    const analytics = search_values.Plan{
        .fields = &.{
            .{ .name = "brand", .kind = .string },
            .{ .name = "views", .kind = .u64 },
            .{ .name = "price", .kind = .f64 },
            .{ .name = "ts", .kind = .date },
        },
        .scoring = .{
            .expressions = &.{
                .{ .value = .{ .field = 1 } }, // 0: views
                .{ .constant = .{ .kind = .integer, .value = .{ .signed = 0 } } }, // 1: 0
                .{ .unary = .{ .op = .ln, .input = 0 } }, // 2: ln(views)
                .{ .clamp = .{ .input = 2, .min = 0.0, .max = 20.0 } }, // 3: clamp(ln(views))
                .{ .constant = .{ .kind = .real, .value = .{ .real = 0.0 } } }, // 4: 0.0
                .{ .conditional = .{ .left = 0, .op = .gt, .right = 1, .then_expr = 3, .else_expr = 4 } }, // 5: safe ln(views)
                .{ .value = .{ .field = 2 } }, // 6: price
                .{ .decay = .{ .kind = .gauss, .input = 6, .origin = 18.0, .scale = 10.0, .offset = 0.0, .decay = 0.5 } }, // 7: price decay
                .{ .arithmetic = .{ .op = .add, .left = 5, .right = 7 } }, // 8: total score
            },
            .result = 8,
        },
        .aggregates = &.{
            .{ .kind = .histogram, .binding = .{ .field = 2 }, .interval = 10.0, .offset = 0.0 },
            .{ .kind = .date_histogram, .binding = .{ .field = 3 }, .interval = 3600.0, .offset = 0.0 },
            .{ .kind = .cardinality, .binding = .{ .field = 0 }, .precision = 12 },
        },
        .collapse = .{ .binding = .{ .field = 0 }, .inner_hits = 1 },
        .suggests = &.{
            .{ .name = "pref", .field = "title", .text = "la", .kind = .prefix, .size = 5 },
            .{ .name = "fz", .field = "title", .text = "laptp", .kind = .fuzzy, .size = 3, .max_edits = 1 },
        },
    };

    var out = try executeSearch(a, env, .{
        .kinds = &.{"product"},
        .query = .match_all,
        .analytics = analytics,
        .mode = .nrt,
        .limit = 10,
    });
    defer out.deinit();

    // 5 live docs total (p1..p5; p6 deleted)
    try std.testing.expectEqual(@as(u64, 5), out.total_count);
    // Cross-shard collapse (`inner_hits=1`): "acme" split across Shard 1 (p1, views=100) and Shard 2 (p4, views=1000)
    // merges into ONE hit winning p4! Total 4 collapsed hits: p4 (acme), p5 (gamma), p3 (null), p2 (beta).
    try std.testing.expectEqual(@as(usize, 4), out.hits.len);
    try std.testing.expectEqualStrings("p4", out.hits[0].key);
    try std.testing.expectEqualStrings("acme", out.hits[0].collapse_key.?.bytes);
    for (out.hits) |h| {
        try std.testing.expect(!std.mem.eql(u8, h.key, "p1")); // p1 was collapsed under p4!
    }

    // Cross-shard 2-phase histogram (price, interval 10): [10: 3 docs (15,12,18)], [20: 2 docs (25,29)]
    try std.testing.expectEqual(@as(usize, 2), out.aggregates[0].terms.len);
    try std.testing.expectEqual(@as(f128, 10.0), out.aggregates[0].terms[0].value.real);
    try std.testing.expectEqual(@as(u64, 3), out.aggregates[0].terms[0].documents);
    try std.testing.expectEqual(@as(f128, 20.0), out.aggregates[0].terms[1].value.real);
    try std.testing.expectEqual(@as(u64, 2), out.aggregates[0].terms[1].documents);

    // Cross-shard 2-phase date_histogram (ts, interval 3600): 3 buckets (2, 2, 1)
    try std.testing.expectEqual(@as(usize, 3), out.aggregates[1].terms.len);
    try std.testing.expectEqual(@as(u64, 2), out.aggregates[1].terms[0].documents);
    try std.testing.expectEqual(@as(u64, 2), out.aggregates[1].terms[1].documents);
    try std.testing.expectEqual(@as(u64, 1), out.aggregates[1].terms[2].documents);

    // Cross-shard 2-phase HLL++ cardinality (brand): Shard 1 has {acme, beta}, Shard 2 has {acme, gamma}.
    // Naive sum would be 2+2=4; HLL++ register union gives exact 3!
    // AND external output MUST strip internal `hll_registers`!
    try std.testing.expectEqual(@as(u64, 1), out.aggregates[2].missing);
    try std.testing.expectEqual(@as(u64, 4), out.aggregates[2].count);
    try std.testing.expectEqual(@as(?u64, 3), out.aggregates[2].cardinality);
    try std.testing.expectEqual(@as(usize, 0), out.aggregates[2].hll_registers.len);

    // Cross-shard distributed Suggest:
    // "pref" ("la"): "laptop" appears in p1,p2 (Shard 1) + p4 (Shard 2) -> global doc_freq=3!
    // "lamp" (df=1), "lantern" (df=1); deleted "lazergun" MUST NOT appear!
    try std.testing.expectEqual(@as(usize, 2), out.suggestions.len);
    const pref = out.suggestions[0];
    try std.testing.expectEqualStrings("pref", pref.name);
    try std.testing.expectEqual(@as(usize, 3), pref.options.len);
    try std.testing.expectEqualStrings("laptop", pref.options[0].text);
    try std.testing.expectEqual(@as(u64, 3), pref.options[0].doc_freq);
    try std.testing.expectEqualStrings("lamp", pref.options[1].text);
    try std.testing.expectEqualStrings("lantern", pref.options[2].text);

    // "fz" ("laptp", 1 edit) -> "laptop" with global doc_freq=3!
    const fz = out.suggestions[1];
    try std.testing.expectEqualStrings("fz", fz.name);
    try std.testing.expectEqual(@as(usize, 1), fz.options.len);
    try std.testing.expectEqualStrings("laptop", fz.options[0].text);
    try std.testing.expectEqual(@as(u64, 3), fz.options[0].doc_freq);
}

test "Q-EXT exact 2-phase multi-shard collapse inner_hits>1 counterexample and empty-allowlist suggest" {
    const a = std.testing.allocator;
    const io = std.testing.io;

    const root_env = try envs.Environment.create(a, io, null);
    defer root_env.destroy() catch unreachable;
    const mem_env = try budget.Budget.createEnvironment(root_env, 64 * 1024 * 1024);
    defer mem_env.destroy() catch unreachable;

    var wal_dir = std.testing.tmpDir(.{});
    defer wal_dir.cleanup();
    var s1_dir = std.testing.tmpDir(.{});
    defer s1_dir.cleanup();
    var s2_dir = std.testing.tmpDir(.{});
    defer s2_dir.cleanup();

    var opened = try raft_host.RaftHost.open(a, io, wal_dir.dir, 1, 64 * 1024);
    defer opened.recovery.deinit();
    var rh = opened.host;
    defer rh.deinit();

    const voters = [_]t.NodeId{1};
    const gcfg = raft_host.GroupConfig{
        .timing = .{ .election_min = 4, .election_max = 8, .heartbeat = 1 },
        .limits = .{ .metadata_bytes = 64 * 1024, .cached_bytes = 64 * 1024, .peer_inflight_bytes = 64 * 1024, .message_bytes = 64 * 1024, .pending_reads = 16 },
    };
    try rh.addGroup(t.meta_group, gcfg, .{ .incoming = &voters }, null);
    try rh.addGroup(raft_host.shardGroup(711), gcfg, .{ .incoming = &voters }, null);
    try rh.addGroup(raft_host.shardGroup(712), gcfg, .{ .incoming = &voters }, null);
    try rh.campaign(t.meta_group);
    try rh.campaign(raft_host.shardGroup(711));
    try rh.campaign(raft_host.shardGroup(712));
    _ = try rh.flushGroupCommit();

    var meta = meta_state.MetaState.init(a);
    defer meta.deinit();
    const mid: u64 = std.math.maxInt(u64) / 2;
    const p1 = try meta_state.encodeCommand(a, .{ .put_placement = .{ .shard_id = 711, .kind = "item", .range_first = 0, .range_last = mid, .voters = &voters, .epoch = 1 } });
    defer p1.release();
    try meta.apply(1, 1, p1.bytes());
    const p2 = try meta_state.encodeCommand(a, .{ .put_placement = .{ .shard_id = 712, .kind = "item", .range_first = mid + 1, .range_last = std.math.maxInt(u64), .voters = &voters, .epoch = 1 } });
    defer p2.release();
    try meta.apply(2, 1, p2.bytes());

    var raw_schema = model_schema.Schema.init(a);
    defer raw_schema.deinit();
    _ = try raw_schema.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true });
    _ = try raw_schema.addField(.{ .name = "grp", .type = .string, .indexed = true, .fast = true });
    _ = try raw_schema.addField(.{ .name = "rank", .type = .u64 });
    const rel_defs = [_]source_schema.Reference{
        .{ .name = "parent", .target_kind = "item" },
    };
    const sschema = try source_schema.Schema.create(mem_env, "item", &raw_schema, &rel_defs);
    defer sschema.release();

    var eng1 = try ShardEngine.open(a, io, s1_dir.dir, 711, 64 * 1024);
    defer eng1.deinit();
    var eng2 = try ShardEngine.open(a, io, s2_dir.dir, 712, 64 * 1024);
    defer eng2.deinit();

    const lane_limits = @import("../native/lane.zig").Limits{ .heap = 16 * 1024 * 1024, .disk = 32 * 1024 * 1024, .mapping = 32 * 1024 * 1024 };
    var idx1 = try ShardIndexer.create(mem_env, s1_dir.dir, 711, @splat(0x81), sschema, lane_limits, &eng1);
    defer idx1.deinit();
    var idx2 = try ShardIndexer.create(mem_env, s2_dir.dir, 712, @splat(0x82), sschema, lane_limits, &eng2);
    defer idx2.deinit();

    var router = hlc_snapshot.SnapshotRouter.init(a, 1, &rh.clock);
    defer router.deinit();

    // Counterexample layout:
    // Shard 1: A(100), B(90), C(80)
    // Shard 2: B(95),  C(85), A(50)  <-- A(50) is 3rd on Shard 2, below per-shard limit=2!
    const ts1 = try rh.clock.now();
    _ = try idx1.indexBatch(&eng1, ts1, &.{
        .{ .key = "a100", .op = .put, .incarnation = @splat(1), .revision = @splat(1), .fields = &.{
            .{ .field = 0, .value = .{ .string = "laptop alpha" } },
            .{ .field = 1, .value = .{ .string = "A" } },
            .{ .field = 2, .value = .{ .u64 = 100 } },
        } },
        .{ .key = "b90", .op = .put, .incarnation = @splat(2), .revision = @splat(1), .fields = &.{
            .{ .field = 0, .value = .{ .string = "laptop beta" } },
            .{ .field = 1, .value = .{ .string = "B" } },
            .{ .field = 2, .value = .{ .u64 = 90 } },
        } },
        .{ .key = "c80", .op = .put, .incarnation = @splat(3), .revision = @splat(1), .fields = &.{
            .{ .field = 0, .value = .{ .string = "lamp gamma" } },
            .{ .field = 1, .value = .{ .string = "C" } },
            .{ .field = 2, .value = .{ .u64 = 80 } },
        } },
    }, &.{});
    _ = try idx2.indexBatch(&eng2, ts1, &.{
        .{ .key = "b95", .op = .put, .incarnation = @splat(4), .revision = @splat(1), .fields = &.{
            .{ .field = 0, .value = .{ .string = "laptop beta2" } },
            .{ .field = 1, .value = .{ .string = "B" } },
            .{ .field = 2, .value = .{ .u64 = 95 } },
        } },
        .{ .key = "c85", .op = .put, .incarnation = @splat(5), .revision = @splat(1), .fields = &.{
            .{ .field = 0, .value = .{ .string = "lamp gamma2" } },
            .{ .field = 1, .value = .{ .string = "C" } },
            .{ .field = 2, .value = .{ .u64 = 85 } },
        } },
        .{ .key = "a50", .op = .put, .incarnation = @splat(6), .revision = @splat(1), .fields = &.{
            .{ .field = 0, .value = .{ .string = "lantern alpha2" } },
            .{ .field = 1, .value = .{ .string = "A" } },
            .{ .field = 2, .value = .{ .u64 = 50 } },
        } },
    }, &.{});
    try router.observeClosed(711, ts1);
    try router.observeClosed(712, ts1);

    const handles = [_]ShardHandle{
        .{ .shard_id = 711, .engine = &eng1 },
        .{ .shard_id = 712, .engine = &eng2 },
    };
    const env = ExecutionEnv{
        .router = &router,
        .meta = &meta,
        .local_shards = &handles,
    };

    // Exact 2-phase collapse with limit=2, inner_hits=2 MUST return [a100, a50, b95, b90]!
    var out = try executeSearch(a, env, .{
        .kinds = &.{"item"},
        .query = .match_all,
        .analytics = .{
            .fields = &.{
                .{ .name = "grp", .kind = .string },
                .{ .name = "rank", .kind = .u64 },
            },
            .order = &.{.{ .key = .{ .value = .{ .field = 1 } }, .desc = true }},
            .collapse = .{ .binding = .{ .field = 0 }, .inner_hits = 2 },
        },
        .mode = .nrt,
        .limit = 2,
    });
    defer out.deinit();

    try std.testing.expectEqual(@as(u64, 6), out.total_count);
    try std.testing.expectEqual(@as(usize, 4), out.hits.len);
    try std.testing.expectEqualStrings("a100", out.hits[0].key);
    try std.testing.expectEqualStrings("A", out.hits[0].collapse_key.?.bytes);
    try std.testing.expectEqualStrings("a50", out.hits[1].key);
    try std.testing.expectEqualStrings("A", out.hits[1].collapse_key.?.bytes);
    try std.testing.expectEqualStrings("b95", out.hits[2].key);
    try std.testing.expectEqualStrings("B", out.hits[2].collapse_key.?.bytes);
    try std.testing.expectEqualStrings("b90", out.hits[3].key);
    try std.testing.expectEqualStrings("B", out.hits[3].collapse_key.?.bytes);

    // Remote shard with empty relation allowlist MUST still be queried for live suggests!
    const MockSuggestRemote = struct {
        frag_calls: usize = 0,
        saw_empty_allowed: bool = false,
        fn fetchBatch(_: *anyopaque, alloc: A, sids: []const u64, _: hlc.Timestamp, terms: []const TermQuery, _: []const SparseVectorQuery, _: []const logical.Query, _: usize, _: ?*const std.atomic.Value(bool)) anyerror![]ShardStatsReply {
            const res_out = try alloc.alloc(ShardStatsReply, sids.len);
            for (res_out) |*dst| {
                const fs = try alloc.alloc(FieldStat, 3);
                for (fs) |*f| f.* = .{};
                const ts = try alloc.alloc(TermStat, terms.len);
                for (ts) |*t_st| t_st.* = .{};
                dst.* = .{ .allocator = alloc, .live_documents = 1, .fields = fs, .terms = ts };
            }
            return res_out;
        }
        fn execBatch(ptr: *anyopaque, alloc: A, sids: []const u64, _: hlc.Timestamp, reqs: []const RemoteFragmentReq, _: ?*const std.atomic.Value(bool)) anyerror![]RemoteFragmentReply {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            const res_out = try alloc.alloc(RemoteFragmentReply, sids.len);
            for (reqs, res_out) |req, *dst| {
                self.frag_calls += 1;
                if (req.allowed_keys) |ak| {
                    if (ak.len == 0) self.saw_empty_allowed = true;
                }
                const ar = try alloc.create(std.heap.ArenaAllocator);
                errdefer alloc.destroy(ar);
                ar.* = .init(alloc);
                errdefer ar.deinit();
                const aa = ar.allocator();
                const opts = try aa.alloc(search_values.Suggestion, 1);
                opts[0] = .{ .text = try aa.dupe(u8, "laptop"), .score = 1.0, .doc_freq = 2 };
                const sugs = try aa.alloc(search_values.SuggestResult, 1);
                sugs[0] = .{ .name = try aa.dupe(u8, "pref"), .options = opts };
                dst.* = .{
                    .allocator = alloc,
                    .arena = ar,
                    .count = 0,
                    .hits = try alloc.alloc(SearchHit, 0),
                    .suggestions = sugs,
                };
            }
            return res_out;
        }
        fn expandBatch(_: *anyopaque, alloc: A, sids: []const u64, _: hlc.Timestamp, _: []const RemoteRelationReq, _: ?*const std.atomic.Value(bool)) anyerror![][][]u8 {
            const res_out = try alloc.alloc([][]u8, sids.len);
            for (res_out) |*dst| dst.* = try alloc.alloc([]u8, 0);
            return res_out;
        }
    };
    var mock_rem = MockSuggestRemote{};
    const local_only_1 = [_]ShardHandle{.{ .shard_id = 711, .engine = &eng1 }};
    const env_rem = ExecutionEnv{
        .router = &router,
        .meta = &meta,
        .local_shards = &local_only_1,
        .remote_rpc = .{
            .context = &mock_rem,
            .fetch_stats = MockSuggestRemote.fetchBatch,
            .execute_fragment = MockSuggestRemote.execBatch,
            .expand_relation = MockSuggestRemote.expandBatch,
        },
    };
    // Find a key routed strictly to local shard 711, add an outgoing relation on shard 711 only,
    // and execute via public `executeSearch` so shard 712 receives an empty allowlist yet still serves live suggests!
    var key_buf: [32]u8 = undefined;
    var chosen_key: []const u8 = "k0";
    for (0..10000) |i| {
        const cand = try std.fmt.bufPrint(&key_buf, "k{d}", .{i});
        const filtered = try qt.filterKeysForShard(a, &meta, 711, "item", &.{cand});
        defer a.free(filtered);
        if (filtered.len == 1) {
            chosen_key = cand;
            break;
        }
    }
    const ts2 = try rh.clock.now();
    _ = try idx1.indexBatch(&eng1, ts2, &.{.{
        .key = chosen_key,
        .op = .put,
        .incarnation = @splat(7),
        .revision = @splat(1),
        .fields = &.{
            .{ .field = 0, .value = .{ .string = "desk chair" } },
            .{ .field = 1, .value = .{ .string = "Z" } },
            .{ .field = 2, .value = .{ .u64 = 1 } },
        },
        .references = &.{.{ .field = "parent", .target_kind = "item", .target_key = chosen_key }},
    }}, &.{.{
        .field = "parent",
        .target_key = chosen_key,
        .source_kind = "item",
        .source_key = chosen_key,
        .source_incarnation = @splat(7),
        .source_revision = @splat(1),
    }});
    eng2.advanceClosedTs(ts2);
    try router.observeClosed(711, ts2);
    try router.observeClosed(712, ts2);

    const rel_parent = rels.Plan{
        .stages = &.{.{ .field = "parent", .direction = .outgoing, .target_kind = "item" }},
        .conditions = &.{.{ .exists = .{ .stage = 0 } }},
        .root = 0,
    };
    var sug_out = try executeSearch(a, env_rem, .{
        .kinds = &.{"item"},
        .query = .match_all,
        .relations = rel_parent,
        .analytics = .{ .suggests = &.{.{ .name = "pref", .field = "title", .text = "lap", .kind = .prefix, .size = 5 }} },
        .mode = .nrt,
        .limit = 5,
    });
    defer sug_out.deinit();
    try std.testing.expectEqual(@as(u64, 1), sug_out.total_count);
    try std.testing.expectEqual(@as(usize, 1), mock_rem.frag_calls);
    try std.testing.expect(mock_rem.saw_empty_allowed);
    try std.testing.expectEqual(@as(usize, 1), sug_out.suggestions.len);
    try std.testing.expectEqualStrings("laptop", sug_out.suggestions[0].options[0].text);
    // Shard 711 has df=2 ("a100","b90") + Remote Shard 712 contributed df=2 -> global df=4!
    try std.testing.expectEqual(@as(u64, 4), sug_out.suggestions[0].options[0].doc_freq);
}

test "ZS-313 SIP pushdown, zero-string StableKeyId multi-hop CSR, and Leapfrog WCOJ exactness" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    const sip_mod = @import("../query/sip_filter.zig");
    const key_dict = @import("../read/key_dict.zig");
    const csr_mod = @import("../read/relations_csr.zig");

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const root_env = try envs.Environment.create(a, io, null);
    defer root_env.destroy() catch unreachable;
    const data_env = try budget.Budget.createEnvironment(root_env, 128 * 1024 * 1024);
    defer data_env.destroy() catch unreachable;
    const native_env = try budget.Budget.createEnvironment(root_env, 128 * 1024 * 1024);
    defer native_env.destroy() catch unreachable;

    var sm = model_schema.Schema.init(a);
    defer sm.deinit();
    _ = try sm.addField(.{ .name = "title", .type = .text });
    _ = try sm.addField(.{ .name = "tag", .type = .string });

    const s_d0 = try source_schema.Schema.create(native_env, "d0", &sm, &.{
        .{ .name = "to_d1", .target_kind = "d1" },
        .{ .name = "to_alt", .target_kind = "d1" },
    });
    defer s_d0.release();
    const s_d1 = try source_schema.Schema.create(native_env, "d1", &sm, &.{
        .{ .name = "to_d2", .target_kind = "d2" },
    });
    defer s_d1.release();
    const s_d2 = try source_schema.Schema.create(native_env, "d2", &sm, &.{});
    defer s_d2.release();

    var dir0 = try tmp.dir.createDirPathOpen(io, "d0", .{});
    defer dir0.close(io);
    var dir1 = try tmp.dir.createDirPathOpen(io, "d1", .{});
    defer dir1.close(io);
    var dir2 = try tmp.dir.createDirPathOpen(io, "d2", .{});
    defer dir2.close(io);

    var eng0 = try ShardEngine.open(a, io, dir0, 801, 64 * 1024);
    defer eng0.deinit();
    var eng1 = try ShardEngine.open(a, io, dir1, 802, 64 * 1024);
    defer eng1.deinit();
    var eng2 = try ShardEngine.open(a, io, dir2, 803, 64 * 1024);
    defer eng2.deinit();

    const lane_limits = @import("../native/lane.zig").Limits{ .heap = 16 * 1024 * 1024, .disk = 32 * 1024 * 1024, .mapping = 32 * 1024 * 1024 };
    var idx0 = try ShardIndexer.create(native_env, dir0, 801, @splat(0x81), s_d0, lane_limits, &eng0);
    defer idx0.deinit();
    var idx1 = try ShardIndexer.create(native_env, dir1, 802, @splat(0x82), s_d1, lane_limits, &eng1);
    defer idx1.deinit();
    var idx2 = try ShardIndexer.create(native_env, dir2, 803, @splat(0x83), s_d2, lane_limits, &eng2);
    defer idx2.deinit();

    var wdir = try tmp.dir.createDirPathOpen(io, "wal", .{});
    defer wdir.close(io);
    var opened = try raft_host.RaftHost.open(a, io, wdir, 1, 64 * 1024);
    defer opened.host.deinit();
    defer opened.recovery.deinit();
    var rh = &opened.host;

    var meta = meta_state.MetaState.init(a);
    defer meta.deinit();
    const voters_800 = [_]t.NodeId{1};
    const p801 = try meta_state.encodeCommand(a, .{ .put_placement = .{ .shard_id = 801, .kind = "d0", .range_first = 0, .range_last = std.math.maxInt(u64), .voters = &voters_800, .epoch = 1 } });
    defer p801.release();
    try meta.apply(1, 1, p801.bytes());
    const p802 = try meta_state.encodeCommand(a, .{ .put_placement = .{ .shard_id = 802, .kind = "d1", .range_first = 0, .range_last = std.math.maxInt(u64), .voters = &voters_800, .epoch = 1 } });
    defer p802.release();
    try meta.apply(2, 1, p802.bytes());
    const p803 = try meta_state.encodeCommand(a, .{ .put_placement = .{ .shard_id = 803, .kind = "d2", .range_first = 0, .range_last = std.math.maxInt(u64), .voters = &voters_800, .epoch = 1 } });
    defer p803.release();
    try meta.apply(3, 1, p803.bytes());

    var router = hlc_snapshot.SnapshotRouter.init(a, 1, &rh.clock);
    defer router.deinit();

    const ts1 = try rh.clock.now();
    // Graph:
    //   d0: "a1" -> d1:"m1", d1:"m2" (tag="keep")
    //   d0: "a2" -> d1:"m1"          (tag="keep")
    //   d0: "a3" -> d1:"m2"          (tag="drop")
    //   d0: "a4" -> d1:"m1", d1:"m2" (tag="drop")
    //   d1: "m1" -> d2:"z1"          (tag="t1")
    //   d1: "m2" -> d2:"z2"          (tag="t2")
    //   d2: "z1" (live), "z2" (dangling initially!)
    _ = try idx0.indexBatch(&eng0, ts1, &.{
        .{ .key = "a1", .op = .put, .incarnation = @splat(1), .revision = @splat(1), .fields = &.{ .{ .field = 0, .value = .{ .string = "alpha" } }, .{ .field = 1, .value = .{ .string = "keep" } } } },
        .{ .key = "a2", .op = .put, .incarnation = @splat(2), .revision = @splat(1), .fields = &.{ .{ .field = 0, .value = .{ .string = "alpha" } }, .{ .field = 1, .value = .{ .string = "keep" } } } },
        .{ .key = "a3", .op = .put, .incarnation = @splat(3), .revision = @splat(1), .fields = &.{ .{ .field = 0, .value = .{ .string = "beta" } }, .{ .field = 1, .value = .{ .string = "drop" } } } },
        .{ .key = "a4", .op = .put, .incarnation = @splat(4), .revision = @splat(1), .fields = &.{ .{ .field = 0, .value = .{ .string = "beta" } }, .{ .field = 1, .value = .{ .string = "drop" } } } },
    }, &.{});
    _ = try idx1.indexBatch(&eng1, ts1, &.{
        .{ .key = "m1", .op = .put, .incarnation = @splat(11), .revision = @splat(1), .fields = &.{ .{ .field = 0, .value = .{ .string = "mid1" } }, .{ .field = 1, .value = .{ .string = "t1" } } } },
        .{ .key = "m2", .op = .put, .incarnation = @splat(12), .revision = @splat(1), .fields = &.{ .{ .field = 0, .value = .{ .string = "mid2" } }, .{ .field = 1, .value = .{ .string = "t2" } } } },
    }, &.{
        .{ .field = "to_d1", .target_key = "m1", .source_kind = "d0", .source_key = "a1", .source_incarnation = @splat(1), .source_revision = @splat(1) },
        .{ .field = "to_d1", .target_key = "m2", .source_kind = "d0", .source_key = "a1", .source_incarnation = @splat(1), .source_revision = @splat(1) },
        .{ .field = "to_d1", .target_key = "m1", .source_kind = "d0", .source_key = "a2", .source_incarnation = @splat(2), .source_revision = @splat(1) },
        .{ .field = "to_d1", .target_key = "m2", .source_kind = "d0", .source_key = "a3", .source_incarnation = @splat(3), .source_revision = @splat(1) },
        .{ .field = "to_d1", .target_key = "m1", .source_kind = "d0", .source_key = "a4", .source_incarnation = @splat(4), .source_revision = @splat(1) },
        .{ .field = "to_d1", .target_key = "m2", .source_kind = "d0", .source_key = "a4", .source_incarnation = @splat(4), .source_revision = @splat(1) },
    });
    _ = try idx2.indexBatch(&eng2, ts1, &.{
        .{ .key = "z1", .op = .put, .incarnation = @splat(21), .revision = @splat(1), .fields = &.{ .{ .field = 0, .value = .{ .string = "leaf1" } }, .{ .field = 1, .value = .{ .string = "z" } } } },
    }, &.{
        .{ .field = "to_d2", .target_key = "z1", .source_kind = "d1", .source_key = "m1", .source_incarnation = @splat(11), .source_revision = @splat(1) },
        .{ .field = "to_d2", .target_key = "z2", .source_kind = "d1", .source_key = "m2", .source_incarnation = @splat(12), .source_revision = @splat(1) },
    });
    try router.observeClosed(801, ts1);
    try router.observeClosed(802, ts1);
    try router.observeClosed(803, ts1);

    // 1. Force a clean DenseReverse CSR on shard 802 to exercise Leapfrog WCOJ (`tryIntersectLiveIncomingSourcesAt`)
    //    on conjunction `exists(d0 -> d1 where tag="t1") AND exists(d0 -> d1 where tag="t2")`!
    {
        const g1 = (try ShardIndexer.acquireGenerationAt(&eng1, ts1)).ready;
        defer g1.release();
        const csr1 = (try csr_mod.DenseReverse.buildWithThreshold(a, "d1", g1.relations(), g1.entities(), 0)).?;
        defer csr1.release();
        var scratch = std.heap.ArenaAllocator.init(a);
        defer scratch.deinit();
        var sip_keep = try sip_mod.SipFilter.build(a, &.{key_dict.stableKeyId("d0", "a1")});
        defer sip_keep.deinit(a);
        const wcoj_all = try csr1.intersectTargetSourcesWithSip("to_d1", "d0", &.{ "m1", "m2" }, null, scratch.allocator(), scratch.allocator());
        try std.testing.expectEqual(@as(usize, 2), wcoj_all.len); // a1 & a4
        const wcoj_sip = try csr1.intersectTargetSourcesWithSip("to_d1", "d0", &.{ "m1", "m2" }, &sip_keep, scratch.allocator(), scratch.allocator());
        try std.testing.expectEqual(@as(usize, 1), wcoj_sip.len);
        try std.testing.expectEqualStrings("a1", wcoj_sip[0]);
    }

    // 2. Verify Spy Remote RPC: `d2` (803) and `d1` (802) are remote, `d0` (801) is local.
    //    2-hop `d0 -> d1 -> d2` with root predicate `title: "alpha"` MUST:
    //    - Call `expand_relation_stable_ids` (op=13) on shard 803 (`d1 -> d2`)
    //    - Call `expand_relation` (op=3) on shard 802 (`d0 -> d1`) WITH `filter_target_ids` AND `sip_filter`!
    const SpyRpc = struct {
        eng1_ptr: *ShardEngine,
        eng2_ptr: *ShardEngine,
        stable_id_batches: usize = 0,
        saw_filter_target_ids: bool = false,
        saw_sip_wire: bool = false,

        fn fetchStats(_: *anyopaque, _: A, _: []const u64, _: hlc.Timestamp, _: []const TermQuery, _: []const SparseVectorQuery, _: []const logical.Query, _: usize, _: ?*const std.atomic.Value(bool)) anyerror![]ShardStatsReply {
            return error.UnexpectedCall;
        }
        fn execFrag(_: *anyopaque, _: A, _: []const u64, _: hlc.Timestamp, _: []const RemoteFragmentReq, _: ?*const std.atomic.Value(bool)) anyerror![]RemoteFragmentReply {
            return error.UnexpectedCall;
        }
        fn expandBatch(ptr: *anyopaque, alloc: A, sids: []const u64, read_ts: hlc.Timestamp, reqs: []const RemoteRelationReq, _: ?*const std.atomic.Value(bool)) anyerror![][][]u8 {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            const out = try alloc.alloc([][]u8, sids.len);
            var filled: usize = 0;
            errdefer {
                for (out[0..filled]) |ks| {
                    for (ks) |k| alloc.free(k);
                    alloc.free(ks);
                }
                alloc.free(out);
            }
            for (sids, reqs, out) |sid, req, *dst| {
                const eng = if (sid == 802) self.eng1_ptr else self.eng2_ptr;
                const g = (try ShardIndexer.acquireGenerationAt(eng, read_ts)).ready;
                defer g.release();
                var arena = std.heap.ArenaAllocator.init(alloc);
                defer arena.deinit();
                const aa = arena.allocator();
                var sip_opt: ?sip_mod.SipFilter = null;
                if (req.sip_filter) |wire_bytes| {
                    self.saw_sip_wire = true;
                    sip_opt = try sip_mod.SipFilter.deserialize(aa, wire_bytes);
                }
                if (req.filter_target_ids != null) self.saw_filter_target_ids = true;
                const keys = if (req.filter_target_ids) |tids|
                    try g.collectLiveIncomingSourcesByStableIdsWithSipAt(req.field, req.source_kind, tids, if (sip_opt) |*sf| sf else null, hlc.physicalMs(read_ts), aa, aa)
                else
                    try g.collectLiveIncomingSourcesWithSipAt(req.field, req.source_kind, req.filter_keys, if (sip_opt) |*sf| sf else null, hlc.physicalMs(read_ts), aa, aa);
                const duped = try alloc.alloc([]u8, keys.len);
                var kf: usize = 0;
                errdefer {
                    for (duped[0..kf]) |k| alloc.free(k);
                    alloc.free(duped);
                }
                for (keys, duped) |k, *kd| {
                    kd.* = try alloc.dupe(u8, k);
                    kf += 1;
                }
                dst.* = duped;
                filled += 1;
            }
            return out;
        }
        fn expandStableBatch(ptr: *anyopaque, alloc: A, sids: []const u64, read_ts: hlc.Timestamp, reqs: []const qt.RemoteStableIdsReq, _: ?*const std.atomic.Value(bool)) anyerror![]qt.RemoteStableIdsReply {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            self.stable_id_batches += 1;
            const out = try alloc.alloc(qt.RemoteStableIdsReply, sids.len);
            var filled: usize = 0;
            errdefer {
                for (out[0..filled]) |*r| r.deinit(alloc);
                alloc.free(out);
            }
            for (sids, reqs, out) |sid, req, *dst| {
                const eng = if (sid == 802) self.eng1_ptr else self.eng2_ptr;
                const g = (try ShardIndexer.acquireGenerationAt(eng, read_ts)).ready;
                defer g.release();
                var arena = std.heap.ArenaAllocator.init(alloc);
                defer arena.deinit();
                const aa = arena.allocator();
                var sip_opt: ?sip_mod.SipFilter = null;
                if (req.sip_filter) |wire_bytes| {
                    self.saw_sip_wire = true;
                    sip_opt = try sip_mod.SipFilter.deserialize(aa, wire_bytes);
                }
                const res = try g.collectLiveIncomingStableIdsWithSipAt(req.field, req.source_kind, req.filter_target_ids, if (sip_opt) |*sf| sf else null, req.partition_ranges, hlc.physicalMs(read_ts), aa, aa);
                const out_ids = try alloc.dupe(u64, res.ids);
                errdefer alloc.free(out_ids);
                const out_ends = try alloc.dupe(u64, res.bucket_ends);
                dst.* = .{ .ids = out_ids, .bucket_ends = out_ends };
                filled += 1;
            }
            return out;
        }
    };
    var spy = SpyRpc{ .eng1_ptr = &eng1, .eng2_ptr = &eng2 };
    const local_d0 = [_]ShardHandle{.{ .shard_id = 801, .engine = &eng0 }};
    const env_spy = ExecutionEnv{
        .router = &router,
        .meta = &meta,
        .local_shards = &local_d0,
        .remote_rpc = .{
            .context = &spy,
            .fetch_stats = SpyRpc.fetchStats,
            .execute_fragment = SpyRpc.execFrag,
            .expand_relation = SpyRpc.expandBatch,
            .expand_relation_stable_ids = SpyRpc.expandStableBatch,
        },
    };

    // 2-hop plan: d0 --to_d1--> d1 --to_d2--> d2, with root query `title: "alpha"`.
    // Only z1 is live -> m1 survives -> a1, a2, a4 point to m1 -> root SIP prunes to a1, a2!
    const two_hop = rels.Plan{
        .stages = &.{
            .{ .field = "to_d1", .direction = .outgoing, .target_kind = "d1" },
            .{ .input = 0, .field = "to_d2", .direction = .outgoing, .target_kind = "d2" },
        },
        .conditions = &.{
            .{ .exists = .{ .stage = 1 } },
            .{ .exists = .{ .stage = 0, .where = 0 } },
        },
        .root = 1,
    };
    var res_2hop = try executeSearch(a, env_spy, .{
        .kinds = &.{"d0"},
        .query = .{ .term = .{ .field = "title", .value = "alpha" } },
        .relations = two_hop,
        .mode = .nrt,
        .limit = 10,
    });
    defer res_2hop.deinit();
    try std.testing.expectEqual(@as(u64, 2), res_2hop.total_count);
    try std.testing.expectEqual(@as(usize, 1), spy.stable_id_batches);
    try std.testing.expect(spy.saw_filter_target_ids);
    try std.testing.expect(spy.saw_sip_wire);

    // 3. Reconnect dangling target z2 at ts2 -> now m2 also connects -> query for `title: "beta"`
    //    matches both a3 (via m2->z2) and a4 (via m1->z1 & m2->z2)!
    const ts2 = try rh.clock.now();
    _ = try idx2.indexBatch(&eng2, ts2, &.{
        .{ .key = "z2", .op = .put, .incarnation = @splat(22), .revision = @splat(1), .fields = &.{ .{ .field = 0, .value = .{ .string = "leaf2" } }, .{ .field = 1, .value = .{ .string = "z" } } } },
    }, &.{});
    eng0.advanceClosedTs(ts2);
    eng1.advanceClosedTs(ts2);
    try router.observeClosed(801, ts2);
    try router.observeClosed(802, ts2);
    try router.observeClosed(803, ts2);

    var res_reconn = try executeSearch(a, env_spy, .{
        .kinds = &.{"d0"},
        .query = .{ .term = .{ .field = "title", .value = "beta" } },
        .relations = two_hop,
        .mode = .nrt,
        .limit = 10,
    });
    defer res_reconn.deinit();
    try std.testing.expectEqual(@as(u64, 2), res_reconn.total_count);

    // 4. Local all-shards conjunction `exists(to_d1 where tag="t1") AND exists(to_d1 where tag="t2")`
    //    plus `AND NOT exists(to_d1 where tag="t2")` exactness!
    const all_local = [_]ShardHandle{
        .{ .shard_id = 801, .engine = &eng0 },
        .{ .shard_id = 802, .engine = &eng1 },
        .{ .shard_id = 803, .engine = &eng2 },
    };
    const env_local = ExecutionEnv{ .router = &router, .meta = &meta, .local_shards = &all_local };
    const conj_plan = rels.Plan{
        .stages = &.{
            .{ .field = "to_d1", .direction = .outgoing, .target_kind = "d1", .query = .{ .nodes = &.{.{ .term = .{ .field = "tag", .value = "t1" } }}, .root = 0 } },
            .{ .field = "to_d1", .direction = .outgoing, .target_kind = "d1", .query = .{ .nodes = &.{.{ .term = .{ .field = "tag", .value = "t2" } }}, .root = 0 } },
        },
        .conditions = &.{
            .{ .exists = .{ .stage = 0 } },
            .{ .exists = .{ .stage = 1 } },
            .{ .conjunction = .{ .left = 0, .right = 1 } },
        },
        .root = 2,
    };
    var res_conj = try executeSearch(a, env_local, .{
        .kinds = &.{"d0"},
        .query = .match_all,
        .relations = conj_plan,
        .mode = .nrt,
        .limit = 10,
    });
    defer res_conj.deinit();
    try std.testing.expectEqual(@as(u64, 2), res_conj.total_count); // a1 and a4

    // Conjunction + NOT: `exists(to_d1 where tag="t1") AND NOT exists(to_d1 where tag="t2")` -> ONLY a2!
    const conj_not_plan = rels.Plan{
        .stages = conj_plan.stages,
        .conditions = &.{
            .{ .exists = .{ .stage = 0 } },
            .{ .exists = .{ .stage = 1 } },
            .{ .not = 1 },
            .{ .conjunction = .{ .left = 0, .right = 2 } },
        },
        .root = 3,
    };
    var res_not = try executeSearch(a, env_local, .{
        .kinds = &.{"d0"},
        .query = .match_all,
        .relations = conj_not_plan,
        .mode = .nrt,
        .limit = 10,
    });
    defer res_not.deinit();
    try std.testing.expectEqual(@as(u64, 1), res_not.total_count);
    try std.testing.expectEqualStrings("a2", res_not.hits[0].key);
}

test "ZS-321 distributed HlcQuery exact_count=false uses WAND across shards while preserving exact Top-K and aggregate/collapse/page fallbacks" {
    const a = std.testing.allocator;
    const io = std.testing.io;

    const root_env = try envs.Environment.create(a, io, null);
    defer root_env.destroy() catch unreachable;
    const mem_env = try budget.Budget.createEnvironment(root_env, 64 * 1024 * 1024);
    defer mem_env.destroy() catch unreachable;

    var s1_dir = std.testing.tmpDir(.{});
    defer s1_dir.cleanup();
    var s2_dir = std.testing.tmpDir(.{});
    defer s2_dir.cleanup();
    var g_dir = std.testing.tmpDir(.{});
    defer g_dir.cleanup();

    var doc_raw = model_schema.Schema.init(a);
    defer doc_raw.deinit();
    _ = try doc_raw.addField(.{ .name = "body", .type = .text });
    _ = try doc_raw.addField(.{ .name = "cat", .type = .string, .fast = true });
    _ = try doc_raw.addField(.{ .name = "rank", .type = .u64 });
    const doc_sch = try source_schema.Schema.create(mem_env, "doc", &doc_raw, &.{
        .{ .name = "in_group", .target_kind = "grp" },
    });
    defer doc_sch.release();

    var grp_raw = model_schema.Schema.init(a);
    defer grp_raw.deinit();
    _ = try grp_raw.addField(.{ .name = "name", .type = .string, .fast = true });
    const grp_sch = try source_schema.Schema.create(mem_env, "grp", &grp_raw, &.{});
    defer grp_sch.release();

    var eng1 = try ShardEngine.open(a, io, s1_dir.dir, 901, 64 * 1024);
    defer eng1.deinit();
    var eng2 = try ShardEngine.open(a, io, s2_dir.dir, 902, 64 * 1024);
    defer eng2.deinit();
    var eng_g = try ShardEngine.open(a, io, g_dir.dir, 903, 64 * 1024);
    defer eng_g.deinit();

    var meta = meta_state.MetaState.init(a);
    defer meta.deinit();
    const voters = [_]t.NodeId{1};
    const mid: u64 = 1 << 63;
    const p1 = try meta_state.encodeCommand(a, .{ .put_placement = .{ .shard_id = 901, .kind = "doc", .range_first = 0, .range_last = mid - 1, .voters = &voters, .epoch = 1 } });
    defer p1.release();
    try meta.apply(1, 1, p1.bytes());
    const p2 = try meta_state.encodeCommand(a, .{ .put_placement = .{ .shard_id = 902, .kind = "doc", .range_first = mid, .range_last = std.math.maxInt(u64), .voters = &voters, .epoch = 1 } });
    defer p2.release();
    try meta.apply(2, 1, p2.bytes());
    const p3 = try meta_state.encodeCommand(a, .{ .put_placement = .{ .shard_id = 903, .kind = "grp", .range_first = 0, .range_last = std.math.maxInt(u64), .voters = &voters, .epoch = 1 } });
    defer p3.release();
    try meta.apply(3, 1, p3.bytes());

    const lane_limits = @import("../native/lane.zig").Limits{ .heap = 32 * 1024 * 1024, .disk = 64 * 1024 * 1024, .mapping = 64 * 1024 * 1024 };
    var idx1 = try ShardIndexer.create(mem_env, s1_dir.dir, 901, @splat(0x11), doc_sch, lane_limits, &eng1);
    defer idx1.deinit();
    var idx2 = try ShardIndexer.create(mem_env, s2_dir.dir, 902, @splat(0x22), doc_sch, lane_limits, &eng2);
    defer idx2.deinit();
    var idx_g = try ShardIndexer.create(mem_env, g_dir.dir, 903, @splat(0x33), grp_sch, lane_limits, &eng_g);
    defer idx_g.deinit();

    var clock = hlc.Clock{ .io = io };
    const ts1 = try clock.now();

    const filler = "alpha w1 w2 w3 w4 w5 w6 w7 w8 w9 w10 w11 w12 w13 w14 w15 w16 w17 w18";
    const hot = "alpha alpha alpha alpha alpha";
    const shard_indexer_mod = @import("../shard/shard_indexer.zig");
    const model_doc = @import("wimble_kernel").model.document;
    var batch1: std.ArrayList(shard_indexer_mod.IndexedDoc) = .empty;
    defer batch1.deinit(a);
    var batch2: std.ArrayList(shard_indexer_mod.IndexedDoc) = .empty;
    defer batch2.deinit(a);
    var rev_g: std.ArrayList(shard_indexer_mod.IncomingReverseEdge) = .empty;
    defer rev_g.deinit(a);
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const aa = arena.allocator();

    for (0..600) |i| {
        const key_s = try std.fmt.allocPrint(aa, "doc-{d:0>4}", .{i});
        const is_hot = (i == 11 or i == 250 or i == 420 or i == 580);
        const body_s = if (is_hot) hot else filler;
        const cat_s = if ((i % 2) == 0) "even" else "odd";
        const grp_k = if ((i % 3) == 0 or is_hot) "g-allow" else "g-deny";
        const fields = try aa.dupe(model_doc.Field, &.{
            .{ .field = 0, .value = .{ .string = body_s } },
            .{ .field = 1, .value = .{ .string = cat_s } },
            .{ .field = 2, .value = .{ .u64 = i } },
        });
        const refs = try aa.dupe(shard_indexer_mod.ReferenceEdge, &.{
            .{ .field = "in_group", .target_kind = "grp", .target_key = grp_k },
        });
        const inc: [16]u8 = @splat(@as(u8, @truncate((i % 250) + 1)));
        const delta = shard_indexer_mod.IndexedDoc{
            .key = key_s,
            .op = .put,
            .incarnation = inc,
            .revision = @splat(1),
            .fields = fields,
            .references = refs,
        };
        try rev_g.append(a, .{
            .field = "in_group",
            .target_key = grp_k,
            .source_kind = "doc",
            .source_key = key_s,
            .source_incarnation = inc,
            .source_revision = @splat(1),
        });
        const d = try @import("../source/identity.zig").entityDigest(.{ .kind = "doc", .key = key_s });
        const h = std.mem.readInt(u64, d[0..8], .big);
        if (h < mid) try batch1.append(a, delta) else try batch2.append(a, delta);
    }
    _ = try idx_g.indexBatch(&eng_g, ts1, &.{
        .{ .key = "g-allow", .op = .put, .incarnation = @splat(1), .revision = @splat(1), .fields = &.{.{ .field = 0, .value = .{ .string = "allowed" } }} },
        .{ .key = "g-deny", .op = .put, .incarnation = @splat(2), .revision = @splat(1), .fields = &.{.{ .field = 0, .value = .{ .string = "denied" } }} },
    }, rev_g.items);
    _ = try idx1.indexBatch(&eng1, ts1, batch1.items, &.{});
    _ = try idx2.indexBatch(&eng2, ts1, batch2.items, &.{});

    var router = hlc_snapshot.SnapshotRouter.init(a, 1, &clock);
    defer router.deinit();
    try router.observeClosed(901, ts1);
    try router.observeClosed(902, ts1);
    try router.observeClosed(903, ts1);

    const handles = [_]ShardHandle{
        .{ .shard_id = 901, .engine = &eng1 },
        .{ .shard_id = 902, .engine = &eng2 },
        .{ .shard_id = 903, .engine = &eng_g },
    };
    const env = ExecutionEnv{ .router = &router, .meta = &meta, .local_shards = &handles };

    // 1. Multi-shard single lexical search: exact_count=false matches exact_count=true Top-K
    var res_exact = try executeSearch(a, env, .{
        .kinds = &.{"doc"},
        .query = .{ .term = .{ .field = "body", .value = "alpha" } },
        .mode = .nrt,
        .limit = 5,
        .exact_count = true,
    });
    defer res_exact.deinit();
    try std.testing.expectEqual(@as(u64, 600), res_exact.total_count);
    try std.testing.expect(res_exact.count_exact);

    var res_wand = try executeSearch(a, env, .{
        .kinds = &.{"doc"},
        .query = .{ .term = .{ .field = "body", .value = "alpha" } },
        .mode = .nrt,
        .limit = 5,
        .exact_count = false,
    });
    defer res_wand.deinit();
    try std.testing.expect(!res_wand.count_exact);
    try std.testing.expect(res_wand.total_count >= res_wand.hits.len);
    try std.testing.expect(res_wand.total_count <= res_exact.total_count);
    try std.testing.expectEqual(res_exact.hits.len, res_wand.hits.len);
    for (res_exact.hits, res_wand.hits) |eh, wh| {
        try std.testing.expectEqualStrings(eh.key, wh.key);
        try std.testing.expectEqual(eh.score, wh.score);
    }

    // 2. Distributed relation join (ACL allowlist) + exact_count=false preserves exact Top-K and marks gte
    const acl_rel = rels.Plan{
        .stages = &.{.{
            .field = "in_group",
            .direction = .outgoing,
            .target_kind = "grp",
            .query = .{ .nodes = &.{.{ .term = .{ .field = "name", .value = "allowed" } }}, .root = 0 },
        }},
        .conditions = &.{.{ .exists = .{ .stage = 0 } }},
        .root = 0,
    };
    var res_acl_exact = try executeSearch(a, env, .{
        .kinds = &.{"doc"},
        .query = .{ .term = .{ .field = "body", .value = "alpha" } },
        .relations = acl_rel,
        .mode = .nrt,
        .limit = 4,
        .exact_count = true,
    });
    defer res_acl_exact.deinit();
    var res_acl_wand = try executeSearch(a, env, .{
        .kinds = &.{"doc"},
        .query = .{ .term = .{ .field = "body", .value = "alpha" } },
        .relations = acl_rel,
        .mode = .nrt,
        .limit = 4,
        .exact_count = false,
    });
    defer res_acl_wand.deinit();
    try std.testing.expect(res_acl_exact.total_count >= 200);
    try std.testing.expectEqual(@as(usize, 4), res_acl_exact.hits.len);
    try std.testing.expect(!res_acl_wand.count_exact);
    try std.testing.expect(res_acl_wand.total_count >= res_acl_wand.hits.len);
    try std.testing.expect(res_acl_wand.total_count <= res_acl_exact.total_count);
    try std.testing.expectEqual(res_acl_exact.hits.len, res_acl_wand.hits.len);
    for (res_acl_exact.hits, res_acl_wand.hits) |eh, wh| {
        try std.testing.expectEqualStrings(eh.key, wh.key);
        try std.testing.expectEqual(eh.score, wh.score);
    }

    // 3. Aggregates + exact_count=false MUST preserve exact full-population count & aggregates (`count_exact == true`).
    var res_agg = try executeSearch(a, env, .{
        .kinds = &.{"doc"},
        .query = .{ .term = .{ .field = "body", .value = "alpha" } },
        .analytics = .{
            .fields = &.{.{ .name = "rank", .kind = .u64 }},
            .aggregates = &.{.{ .kind = .count, .binding = .{ .field = 0 } }},
        },
        .mode = .nrt,
        .limit = 3,
        .exact_count = false,
    });
    defer res_agg.deinit();
    try std.testing.expect(res_agg.count_exact);
    try std.testing.expectEqual(@as(u64, 600), res_agg.total_count);
    try std.testing.expectEqual(@as(u64, 600), res_agg.aggregates[0].documents);

    // 4. Collapse + exact_count=false MUST preserve exact full-population count (`count_exact == true`).
    var res_col = try executeSearch(a, env, .{
        .kinds = &.{"doc"},
        .query = .{ .term = .{ .field = "body", .value = "alpha" } },
        .analytics = .{
            .fields = &.{.{ .name = "cat", .kind = .string }},
            .collapse = .{ .binding = .{ .field = 0 }, .inner_hits = 1 },
        },
        .mode = .nrt,
        .limit = 2,
        .exact_count = false,
    });
    defer res_col.deinit();
    try std.testing.expect(res_col.count_exact);
    try std.testing.expectEqual(@as(u64, 600), res_col.total_count);
    try std.testing.expectEqual(@as(usize, 2), res_col.hits.len);

    // 5. Paging + exact_count=false MUST preserve exact count (`count_exact == true`).
    var res_page = try executeSearch(a, env, .{
        .kinds = &.{"doc"},
        .query = .{ .term = .{ .field = "body", .value = "alpha" } },
        .page = .{ .lifetime_ns = 30 * std.time.ns_per_s },
        .mode = .nrt,
        .limit = 5,
        .exact_count = false,
    });
    defer res_page.deinit();
    try std.testing.expect(res_page.count_exact);
    try std.testing.expectEqual(@as(u64, 600), res_page.total_count);

    // 6. match_all + ACL allowlist + exact_count=false fast-stop path
    var res_ma_wand = try executeSearch(a, env, .{
        .kinds = &.{"doc"},
        .query = .match_all,
        .relations = acl_rel,
        .mode = .nrt,
        .limit = 3,
        .exact_count = false,
    });
    defer res_ma_wand.deinit();
    try std.testing.expect(!res_ma_wand.count_exact);
    try std.testing.expectEqual(@as(usize, 3), res_ma_wand.hits.len);
    try std.testing.expect(res_ma_wand.total_count >= 3 and res_ma_wand.total_count <= res_acl_exact.total_count);

    // 7. Count-only `limit = 0` with `exact_count = false` MUST execute and return exact total_count.
    var res_zero = try executeSearch(a, env, .{
        .kinds = &.{"doc"},
        .query = .{ .term = .{ .field = "body", .value = "alpha" } },
        .mode = .nrt,
        .limit = 0,
        .exact_count = false,
    });
    defer res_zero.deinit();
    try std.testing.expect(res_zero.count_exact);
    try std.testing.expectEqual(@as(usize, 0), res_zero.hits.len);
    try std.testing.expectEqual(@as(u64, 600), res_zero.total_count);
}
