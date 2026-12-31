//! Unit, Compaction, and Crash-Recovery Tests for `ShardWorker` and `shard_codec`.
const std = @import("std");
const A = std.mem.Allocator;
const envs = @import("../../runtime/environment.zig");
const budget = @import("../../runtime/budget.zig");
const t = @import("../consensus/types.zig");
const hlc = @import("../journal/hlc.zig");
const source_schema = @import("../source/schema.zig");
const Schema = source_schema.Schema;
const model_schema = @import("wimble_kernel").model.schema;
const LaneLimits = @import("../native/lane.zig").Limits;
const IncomingReverseEdge = @import("../shard/shard_indexer.zig").IncomingReverseEdge;
const shard_state = @import("../shard/shard_state.zig");
const ItemOutcome = shard_state.ItemOutcome;
const raft_host = @import("../host/raft_host.zig");
const hlc_query = @import("hlc_query.zig");
const hlc_query_types = @import("hlc_query_types.zig");
const hlc_snapshot = @import("../query/hlc_snapshot.zig");
const meta_state = @import("meta_state.zig");
const wire_methods = @import("../../protocol/client/methods.zig");
const wire_types = @import("../../protocol/client/types.zig");
const schema_def = @import("schema_def.zig");
const shard_codec = @import("shard_codec.zig");
const shard_worker = @import("shard_worker.zig");
const ShardWorker = shard_worker.ShardWorker;
const OutgoingReverseDelta = shard_worker.OutgoingReverseDelta;

fn encodeTestMutation(a: A, header: wire_types.MutationHeader, body_json: ?[]const u8) ![]u8 {
    const val_mod = @import("../../protocol/client/value.zig");
    const json_mod = @import("../../protocol/client/json.zig");
    const bytes_mod = @import("../../protocol/client/bytes.zig");
    var body_buf: ?[]u8 = null;
    defer if (body_buf) |b| a.free(b);
    if (body_json) |j| {
        const lim = val_mod.Limits{ .nodes = j.len + 16, .depth = 16 };
        var doc = try json_mod.Document.parse(a, j, lim);
        defer doc.deinit();
        var bw = bytes_mod.Writer{};
        try val_mod.write(a, &bw, &doc.value, lim);
        const raw = try a.alloc(u8, bw.offset);
        errdefer a.free(raw);
        var bw2 = bytes_mod.Writer{ .bytes = raw };
        try val_mod.write(a, &bw2, &doc.value, lim);
        body_buf = raw;
    }
    var mw = bytes_mod.Writer{};
    try wire_methods.writeMutation(&mw, .{ .header = header, .body = body_buf });
    const out = try a.alloc(u8, mw.offset);
    errdefer a.free(out);
    var mw2 = bytes_mod.Writer{ .bytes = out };
    try wire_methods.writeMutation(&mw2, .{ .header = header, .body = body_buf });
    return out;
}

test "ShardWorker handles SDK PUT/PATCH/DELETE/RECREATE, cross-shard reverse deltas, O(1) WAL truncation, and BRIMAGE5 Warm Restart" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    const domain: [16]u8 = @splat(0x77);

    const root_env = try envs.Environment.create(a, io, null);
    defer root_env.destroy() catch unreachable;
    const mem_env = try budget.Budget.createEnvironment(root_env, 64 * 1024 * 1024);
    defer mem_env.destroy() catch unreachable;

    var wal_dir = std.testing.tmpDir(.{});
    defer wal_dir.cleanup();
    var shard_dir = std.testing.tmpDir(.{});
    defer shard_dir.cleanup();

    var raw_schema = model_schema.Schema.init(a);
    defer raw_schema.deinit();
    _ = try raw_schema.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true });
    _ = try raw_schema.addField(.{ .name = "views", .type = .u64, .indexed = false, .stored = true, .fast = true });
    const sschema = try source_schema.Schema.create(mem_env, "article", &raw_schema, &.{
        .{ .name = "in_category", .target_kind = "category" },
    });
    defer sschema.release();

    const voters = [_]t.NodeId{1};
    const gid = raft_host.shardGroup(101);
    const gcfg = raft_host.GroupConfig{
        .timing = .{ .election_min = 4, .election_max = 8, .heartbeat = 1 },
        .limits = .{ .metadata_bytes = 64 * 1024, .cached_bytes = 64 * 1024, .peer_inflight_bytes = 64 * 1024, .message_bytes = 64 * 1024, .pending_reads = 16 },
    };
    const lane_limits = LaneLimits{ .heap = 16 * 1024 * 1024, .disk = 32 * 1024 * 1024, .mapping = 32 * 1024 * 1024 };

    var last_ts: hlc.Timestamp = 0;

    // Phase 1: Live PUT -> PATCH -> checkpoint (saves BRIMAGE5 + shard.ckpt + compacts SharedWal).
    {
        var opened = try raft_host.RaftHost.open(a, io, wal_dir.dir, 1, 2048);
        defer opened.recovery.deinit();
        var rh = opened.host;
        defer rh.deinit();
        try rh.addGroup(gid, gcfg, .{ .incoming = &voters }, null);
        try rh.campaign(gid);
        _ = try rh.flushGroupCommit();

        const worker = try ShardWorker.open(mem_env, mem_env, shard_dir.dir, domain, 101, 0, std.math.maxInt(u64), @splat(0x11), sschema, lane_limits, 64 * 1024);
        defer worker.destroy();

        var outcomes: std.ArrayList(ItemOutcome) = .empty;
        defer outcomes.deinit(a);
        var deltas: std.ArrayList(OutgoingReverseDelta) = .empty;
        defer {
            for (deltas.items) |*d| d.deinit(a);
            deltas.deinit(a);
        }

        // 1. PUT "doc-1" referencing cross-shard "cat-sci"
        const put_json = "{\"fields\":{\"title\":\"burnish multiraft\",\"views\":10},\"references\":{\"in_category\":[{\"kind\":\"category\",\"key\":\"cat-sci\"}]}}";
        const put_wire = try encodeTestMutation(a, .{ .domain = domain, .operation = .put, .key = .{ .kind = "article", .key = "doc-1" } }, put_json);
        defer a.free(put_wire);

        const prep_put = try shard_codec.prepareSdkMutation(a, sschema, domain, "req-put-1", put_wire, 1 << 20);
        defer a.free(prep_put.body_owned);
        const batch1 = try shard_state.encodeBatch(a, 101, &.{prep_put.item});
        defer batch1.release();
        try rh.propose(gid, batch1);
        _ = try rh.flushGroupCommit();
        for (rh.committed.items) |*c| {
            defer c.deinit();
            try worker.applyCommitted(a, c.index, c.term, c.commit_ts, c.payload.?.bytes(), &outcomes, &deltas);
            last_ts = c.commit_ts;
        }
        rh.committed.clearRetainingCapacity();

        try std.testing.expectEqual(@as(usize, 1), outcomes.items.len);
        try std.testing.expectEqual(shard_state.OutcomeTag.applied, outcomes.items[0].tag);
        // Cross-shard reverse delta emitted for "cat-sci" (`present = true`)!
        try std.testing.expectEqual(@as(usize, 1), deltas.items.len);
        try std.testing.expectEqualStrings("category", deltas.items[0].target_kind);
        try std.testing.expectEqualStrings("cat-sci", deltas.items[0].target_key);
        try std.testing.expect(deltas.items[0].edge.present);

        for (deltas.items) |*d| d.deinit(a);
        deltas.clearRetainingCapacity();
        outcomes.clearRetainingCapacity();

        // 2. PATCH "doc-1": update title to "burnish patched", remove "cat-sci", add "cat-db"!
        const pat_json = "{\"fields\":{\"title\":\"burnish patched\"},\"reference_edits\":[{\"field\":\"in_category\",\"target\":{\"kind\":\"category\",\"key\":\"cat-sci\"},\"present\":false},{\"field\":\"in_category\",\"target\":{\"kind\":\"category\",\"key\":\"cat-db\"},\"present\":true}]}";
        const pat_wire = try encodeTestMutation(a, .{ .domain = domain, .operation = .patch, .key = .{ .kind = "article", .key = "doc-1" } }, pat_json);
        defer a.free(pat_wire);

        const prep_pat = try shard_codec.prepareSdkMutation(a, sschema, domain, "req-pat-1", pat_wire, 1 << 20);
        defer a.free(prep_pat.body_owned);
        const batch2 = try shard_state.encodeBatch(a, 101, &.{prep_pat.item});
        defer batch2.release();
        try rh.propose(gid, batch2);
        _ = try rh.flushGroupCommit();
        for (rh.committed.items) |*c| {
            defer c.deinit();
            try worker.applyCommitted(a, c.index, c.term, c.commit_ts, c.payload.?.bytes(), &outcomes, &deltas);
            last_ts = c.commit_ts;
        }
        rh.committed.clearRetainingCapacity();

        try std.testing.expectEqual(shard_state.OutcomeTag.applied, outcomes.items[0].tag);
        // Two reverse deltas: +cat-db and -cat-sci!
        try std.testing.expectEqual(@as(usize, 2), deltas.items.len);

        // 3. Checkpoint saves BRIMAGE5 + shard.ckpt + compacts SharedWal!
        _ = try worker.checkpoint(&rh);
    }

    // Phase 2: Warm Restart from disk (`BRIMAGE5` + `shard.ckpt` + `BodyStore`)!
    {
        var opened = try raft_host.RaftHost.open(a, io, wal_dir.dir, 1, 2048);
        defer opened.recovery.deinit();
        var rh = opened.host;
        defer rh.deinit();

        const worker = try ShardWorker.open(mem_env, mem_env, shard_dir.dir, domain, 101, 0, std.math.maxInt(u64), @splat(0x22), sschema, lane_limits, 64 * 1024);
        defer worker.destroy();

        try std.testing.expectEqual(@as(u64, 1), worker.engine.state.live_count);
        try worker.waitClosed(last_ts, 1_000_000_000);

        // Verify search on Warm-Restarted `BRIMAGE5` finds "patched" and does NOT find replaced "multiraft"!
        var meta = meta_state.MetaState.init(a);
        defer meta.deinit();
        const p1 = try meta_state.encodeCommand(a, .{ .put_placement = .{ .shard_id = 101, .kind = "article", .range_first = 0, .range_last = std.math.maxInt(u64), .voters = &voters, .epoch = 1 } });
        defer p1.release();
        try meta.apply(1, 1, p1.bytes());

        var router = hlc_snapshot.SnapshotRouter.init(a, 1, &rh.clock);
        defer router.deinit();
        try router.observeClosed(101, worker.currentClosedTs());

        const handles = [_]hlc_query_types.ShardHandle{worker.shardHandle()};
        const senv = hlc_query_types.ExecutionEnv{ .router = &router, .meta = &meta, .local_shards = &handles };
        var hit_patched = try hlc_query.executeSearch(a, senv, .{ .kinds = &.{"article"}, .mode = .nrt, .query = .{ .term = .{ .field = "title", .value = "patched" } }, .limit = 10 });
        defer hit_patched.deinit();
        try std.testing.expectEqual(@as(u64, 1), hit_patched.total_count);

        var hit_old = try hlc_query.executeSearch(a, senv, .{ .kinds = &.{"article"}, .mode = .nrt, .query = .{ .term = .{ .field = "title", .value = "multiraft" } }, .limit = 10 });
        defer hit_old.deinit();
        try std.testing.expectEqual(@as(u64, 0), hit_old.total_count);
    }
}

test "ShardWorker handles idempotent PATCH replay without re-indexing, intra-batch PUT+PATCH and PUT+DELETE without phantom docs, and sparse vector overwrite/delete" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    const domain: [16]u8 = @splat(0x43);

    var shard_dir = std.testing.tmpDir(.{});
    defer shard_dir.cleanup();
    const root_env = try envs.Environment.create(a, io, null);
    defer root_env.destroy() catch unreachable;
    const env = try budget.Budget.createEnvironment(root_env, 128 * 1024 * 1024);
    defer env.destroy() catch unreachable;

    var raw_schema = model_schema.Schema.init(a);
    defer raw_schema.deinit();
    _ = try raw_schema.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true });
    _ = try raw_schema.addField(.{ .name = "tag", .type = .string, .indexed = true, .stored = true });
    const sp_fid = try raw_schema.addField(.{ .name = "sp", .type = .vector, .vector_kind = .sparse, .metric = .dot, .indexed = true, .stored = true });

    const sschema = try Schema.create(env, "article", &raw_schema, &.{});
    defer sschema.release();
    const lane_limits = LaneLimits{ .heap = 32 * 1024 * 1024, .disk = 64 * 1024 * 1024, .mapping = 64 * 1024 * 1024 };

    const worker = try ShardWorker.open(env, env, shard_dir.dir, domain, 101, 0, std.math.maxInt(u64), @splat(0x33), sschema, lane_limits, 64 * 1024);
    defer worker.destroy();

    var outcomes: std.ArrayList(ItemOutcome) = .empty;
    defer outcomes.deinit(a);
    var deltas: std.ArrayList(OutgoingReverseDelta) = .empty;
    defer {
        for (deltas.items) |*d| d.deinit(a);
        deltas.deinit(a);
    }

    // 1. Intra-batch [PUT d1, PATCH d1] + [PUT d2, DELETE d2] in ONE committed Raft entry!
    const put_d1_wire = try encodeTestMutation(a, .{ .domain = domain, .operation = .put, .key = .{ .kind = "article", .key = "d1" } }, "{\"fields\":{\"title\":\"alpha\",\"tag\":\"v1\",\"sp\":{\"indices\":[1,5],\"values\":[0.5,0.8]}}}");
    defer a.free(put_d1_wire);
    const pat_d1_wire = try encodeTestMutation(a, .{ .domain = domain, .operation = .patch, .key = .{ .kind = "article", .key = "d1" } }, "{\"fields\":{\"tag\":\"v2\"}}");
    defer a.free(pat_d1_wire);
    const put_d2_wire = try encodeTestMutation(a, .{ .domain = domain, .operation = .put, .key = .{ .kind = "article", .key = "d2" } }, "{\"fields\":{\"title\":\"phantom\",\"sp\":{\"indices\":[5,9],\"values\":[0.2,0.4]}}}");
    defer a.free(put_d2_wire);
    const del_d2_wire = try encodeTestMutation(a, .{ .domain = domain, .operation = .delete, .key = .{ .kind = "article", .key = "d2" } }, null);
    defer a.free(del_d2_wire);

    const p1 = try shard_codec.prepareSdkMutation(a, sschema, domain, "r-p1", put_d1_wire, 1 << 20);
    defer a.free(p1.body_owned);
    const p2 = try shard_codec.prepareSdkMutation(a, sschema, domain, "r-p2", pat_d1_wire, 1 << 20);
    defer a.free(p2.body_owned);
    const p3 = try shard_codec.prepareSdkMutation(a, sschema, domain, "r-p3", put_d2_wire, 1 << 20);
    defer a.free(p3.body_owned);
    const p4 = try shard_codec.prepareSdkMutation(a, sschema, domain, "r-p4", del_d2_wire, 1 << 20);
    defer a.free(p4.body_owned);

    const batch1 = try shard_state.encodeBatch(a, 101, &.{ p1.item, p2.item, p3.item, p4.item });
    defer batch1.release();
    try worker.applyCommitted(a, 1, 1, 1000, batch1.bytes(), &outcomes, &deltas);
    try std.testing.expectEqual(@as(usize, 4), outcomes.items.len);
    for (outcomes.items) |oc| try std.testing.expectEqual(shard_state.OutcomeTag.applied, oc.tag);
    try std.testing.expectEqual(@as(u64, 1), worker.engine.state.live_count);

    // Core statistics MUST reflect exactly 1 live doc (d1 with title="alpha", tag="v2", sparse dim 1 & 5) and 0 phantoms!
    try std.testing.expectEqual(@as(u64, 1), worker.indexer.current.statistics().documents);
    try std.testing.expectEqual(@as(u64, 1), try worker.indexer.current.statistics().sparse.count(sp_fid));
    try std.testing.expectEqual(@as(u64, 1), try worker.indexer.current.statistics().sparse.df(sp_fid, 5));
    try std.testing.expectEqual(@as(u64, 0), try worker.indexer.current.statistics().sparse.df(sp_fid, 9));

    // 2. Duplicate replay of PATCH "r-p2" MUST mark replayed=true and NOT mutate stats or docs!
    outcomes.clearRetainingCapacity();
    const batch2 = try shard_state.encodeBatch(a, 101, &.{p2.item});
    defer batch2.release();
    try worker.applyCommitted(a, 2, 1, 2000, batch2.bytes(), &outcomes, &deltas);
    try std.testing.expectEqual(shard_state.OutcomeTag.applied, outcomes.items[0].tag);
    try std.testing.expect(outcomes.items[0].replayed);
    try std.testing.expectEqual(@as(u64, 1), worker.indexer.current.statistics().documents);

    // 3. Overwrite then delete sparse-vector doc d1 -> sparse counts cleanly drop to 0 without InvalidStatisticsDelta!
    const put_d1_v3 = try encodeTestMutation(a, .{ .domain = domain, .operation = .put, .key = .{ .kind = "article", .key = "d1" } }, "{\"fields\":{\"title\":\"beta\",\"sp\":{\"indices\":[7],\"values\":[0.9]}}}");
    defer a.free(put_d1_v3);
    const p5 = try shard_codec.prepareSdkMutation(a, sschema, domain, "r-p5", put_d1_v3, 1 << 20);
    defer a.free(p5.body_owned);
    const batch3 = try shard_state.encodeBatch(a, 101, &.{p5.item});
    defer batch3.release();
    outcomes.clearRetainingCapacity();
    try worker.applyCommitted(a, 3, 1, 3000, batch3.bytes(), &outcomes, &deltas);
    try std.testing.expectEqual(@as(u64, 1), try worker.indexer.current.statistics().sparse.df(sp_fid, 7));
    try std.testing.expectEqual(@as(u64, 0), try worker.indexer.current.statistics().sparse.df(sp_fid, 5));

    const del_d1_wire = try encodeTestMutation(a, .{ .domain = domain, .operation = .delete, .key = .{ .kind = "article", .key = "d1" } }, null);
    defer a.free(del_d1_wire);
    const p6 = try shard_codec.prepareSdkMutation(a, sschema, domain, "r-p6", del_d1_wire, 1 << 20);
    defer a.free(p6.body_owned);
    const batch4 = try shard_state.encodeBatch(a, 101, &.{p6.item});
    defer batch4.release();
    outcomes.clearRetainingCapacity();
    try worker.applyCommitted(a, 4, 1, 4000, batch4.bytes(), &outcomes, &deltas);
    try std.testing.expectEqual(@as(u64, 0), worker.indexer.current.statistics().documents);
    try std.testing.expectEqual(@as(u64, 0), try worker.indexer.current.statistics().sparse.count(sp_fid));
    try std.testing.expectEqual(@as(u64, 0), try worker.indexer.current.statistics().sparse.df(sp_fid, 7));

    // 4. Out-of-order delayed BRSHDREV (hlc=100, idx=1) arriving AFTER delete (hlc=200, idx=2)
    //    MUST be ignored and NEVER resurrect the deleted reverse edge!
    const del_edge = IncomingReverseEdge{
        .field = "in_category",
        .target_key = "cat-1",
        .source_kind = "other",
        .source_key = "src-1",
        .source_incarnation = @splat(0x11),
        .source_revision = @splat(0x22),
        .source_hlc = 200,
        .source_index = 2,
        .source_alive = false,
        .present = false,
    };
    const rev_del_buf = try shard_codec.encodeReverseBatch(a, 101, &.{del_edge});
    defer rev_del_buf.release();
    try worker.applyCommitted(a, 5, 1, 5000, rev_del_buf.bytes(), &outcomes, null);

    const stale_add_edge = IncomingReverseEdge{
        .field = "in_category",
        .target_key = "cat-1",
        .source_kind = "other",
        .source_key = "src-1",
        .source_incarnation = @splat(0x11),
        .source_revision = @splat(0x11),
        .source_hlc = 100,
        .source_index = 1,
        .source_alive = true,
        .present = true,
    };
    const rev_stale_buf = try shard_codec.encodeReverseBatch(a, 101, &.{stale_add_edge});
    defer rev_stale_buf.release();
    try worker.applyCommitted(a, 6, 1, 6000, rev_stale_buf.bytes(), &outcomes, null);

    // Put target "cat-1" so target is live, then verify incoming sources from "other" is STILL 0!
    const put_cat = try encodeTestMutation(a, .{ .domain = domain, .operation = .put, .key = .{ .kind = "article", .key = "cat-1" } }, "{\"fields\":{\"title\":\"cat\"}}");
    defer a.free(put_cat);
    const pcat = try shard_codec.prepareSdkMutation(a, sschema, domain, "r-cat", put_cat, 1 << 20);
    defer a.free(pcat.body_owned);
    const bcat = try shard_state.encodeBatch(a, 101, &.{pcat.item});
    defer bcat.release();
    try worker.applyCommitted(a, 7, 1, 7000, bcat.bytes(), &outcomes, null);

    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const incoming = try worker.indexer.current.collectLiveIncomingSources("in_category", "other", &.{"cat-1"}, arena.allocator(), arena.allocator());
    try std.testing.expectEqual(@as(usize, 0), incoming.len);

    // 5. Idle `advanceClosedTs(T_tick > 7000)` + `saveCheckpointDisk()` MUST preserve
    //    `begin_ts` of the last mutation so `acquireGenerationAt(7000)` returns `.ready` (NOT `.stale`!).
    worker.advanceClosedTs(99_000);
    _ = try worker.saveCheckpointDisk();
    switch (try worker.acquireGenerationAt(7000)) {
        .ready => |g| g.release(),
        else => return error.TestUnexpectedResult,
    }
}

test "ShardWorker C1-R2 crash recovery replays uncheckpointed BRSHDSCH without boot crash or skipped migration" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    const domain: [16]u8 = @splat(0x88);

    const root_env = try envs.Environment.create(a, io, null);
    defer root_env.destroy() catch unreachable;
    const mem_env = try budget.Budget.createEnvironment(root_env, 64 * 1024 * 1024);
    defer mem_env.destroy() catch unreachable;

    var shard_dir = std.testing.tmpDir(.{});
    defer shard_dir.cleanup();

    var m1 = model_schema.Schema.init(a);
    defer m1.deinit();
    _ = try m1.addField(.{ .name = "old_field", .type = .text, .indexed = true, .stored = true });
    _ = try m1.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true });
    const s1 = try source_schema.Schema.create(mem_env, "item", &m1, &.{});
    defer s1.release();

    var m2 = model_schema.Schema.init(a);
    defer m2.deinit();
    _ = try m2.addField(.{ .name = "tag", .type = .string, .indexed = true, .stored = true, .fast = true });
    _ = try m2.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true });
    const s2 = try source_schema.Schema.create(mem_env, "item", &m2, &.{});
    defer s2.release();

    const def_tag = [_][]const u8{"v2-migrated"};
    const drop_old = [_][]const u8{"old_field"};
    var def = try schema_def.Definition.create(a, s1, s2, .{
        .fields = &.{
            .{ .target = "tag", .source = null, .missing = .{ .value = &def_tag } },
            .{ .target = "title", .source = "title", .missing = .absent },
        },
        .drop_fields = &drop_old,
    });
    defer def.deinit();

    const sch_cmd = try shard_codec.encodeSchemaChange(a, 101, def.bytes);
    defer sch_cmd.release();
    const lane_limits = LaneLimits{ .heap = 16 * 1024 * 1024, .disk = 32 * 1024 * 1024, .mapping = 32 * 1024 * 1024 };

    // Phase 1: Write v1 doc with `old_field`, save checkpoint at idx=1, THEN apply `BRSHDSCH`
    //          at idx=2 WITHOUT saving a checkpoint (simulates follower SIGKILL right after apply!).
    {
        const w = try ShardWorker.open(mem_env, mem_env, shard_dir.dir, domain, 101, 0, std.math.maxInt(u64), @splat(0x21), s1, lane_limits, 64 * 1024);
        defer w.destroy();

        const put_wire = try encodeTestMutation(a, .{ .domain = domain, .operation = .put, .key = .{ .kind = "item", .key = "k1" } }, "{\"fields\":{\"title\":\"hello\",\"old_field\":\"legacy\"}}");
        defer a.free(put_wire);
        const prep = try shard_codec.prepareSdkMutation(a, s1, domain, "req-k1", put_wire, 1 << 20);
        defer a.free(prep.body_owned);
        const batch = try shard_state.encodeBatch(a, 101, &.{prep.item});
        defer batch.release();

        var outcomes: std.ArrayList(ItemOutcome) = .empty;
        defer outcomes.deinit(a);
        try w.applyCommitted(a, 1, 1, 1000, batch.bytes(), &outcomes, null);
        _ = try w.saveCheckpointDisk(); // shard.ckpt at idx=1 paired with schema-1.bin (v1)!

        // Apply BRSHDSCH at idx=2, then crash BEFORE saveCheckpointDisk()!
        try w.applyCommitted(a, 2, 1, 2000, sch_cmd.bytes(), &outcomes, null);
        try std.testing.expectEqualSlices(u8, &s2.fingerprint, &w.schema.fingerprint);
    }

    // Phase 2: Restart passing `s2` (simulating MetaState already at v2!), reopen `shard.ckpt` (idx=1, v1 BodyStore).
    //          MUST boot with `schema-1.bin` (v1), NOT crash on `old_field`, then replay `BRSHDSCH` idx=2 -> v2!
    {
        const w = try ShardWorker.open(mem_env, mem_env, shard_dir.dir, domain, 101, 0, std.math.maxInt(u64), @splat(0x22), s2, lane_limits, 64 * 1024);
        defer w.destroy();
        // Opened cleanly at idx=1 under paired v1 schema (did NOT crash or prematurely adopt v2)!
        try std.testing.expectEqual(@as(u64, 1), w.engine.state.applied_index);
        try std.testing.expectEqualSlices(u8, &s1.fingerprint, &w.schema.fingerprint);

        // Replay committed WAL entry idx=2 (`BRSHDSCH`)!
        var outcomes: std.ArrayList(ItemOutcome) = .empty;
        defer outcomes.deinit(a);
        try w.applyCommitted(a, 2, 1, 2000, sch_cmd.bytes(), &outcomes, null);
        try std.testing.expectEqualSlices(u8, &s2.fingerprint, &w.schema.fingerprint);
        try std.testing.expectEqual(@as(u64, 1), w.indexer.current.statistics().documents);
        // Verify transformed BodyStore entity actually contains `tag = "v2-migrated"` and NOT `old_field`!
        const raw_after = (try w.engine.readBody(a, "k1")).?;
        defer a.free(raw_after);
        var dec = try shard_codec.decodeCanonicalEntity(a, raw_after);
        defer dec.deinit();
        var saw_tag = false;
        for (dec.fields) |f| {
            try std.testing.expect(!std.mem.eql(u8, f.name, "old_field"));
            if (std.mem.eql(u8, f.name, "tag")) {
                try std.testing.expectEqualStrings("v2-migrated", f.values[0]);
                saw_tag = true;
            }
        }
        try std.testing.expect(saw_tag);
    }
}

test "ShardWorker Q5 multi-wave native part compaction convergence (26 parts -> <= 12), clean-checkpoint cache, and warm reopen parity" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    const NativeImage = @import("../native/image.zig").Image;

    const root_env = try envs.Environment.create(a, io, null);
    defer root_env.destroy() catch unreachable;
    const mem_env = try budget.Budget.createEnvironment(root_env, 128 * 1024 * 1024);
    defer mem_env.destroy() catch unreachable;

    var shard_dir = std.testing.tmpDir(.{});
    defer shard_dir.cleanup();

    var model = model_schema.Schema.init(a);
    defer model.deinit();
    _ = try model.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true });
    const sch = try Schema.create(mem_env, "doc", &model, &.{});
    defer sch.release();

    const domain: [16]u8 = @splat(0xE5);
    const lane_limits = LaneLimits{ .heap = 32 * 1024 * 1024, .disk = 64 * 1024 * 1024, .mapping = 64 * 1024 * 1024 };

    // Phase 1: Create 26 distinct native parts distributed across 3 binary tiers
    // (10x1-doc tier 0 + 10x2-doc tier 1 + 6x4-doc tier 2 = 26 parts, 54 live docs!).
    const batch_sizes = [_]usize{
        1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
        2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
        4, 4, 4, 4, 4, 4,
    };
    var converged_parts: usize = 0;
    {
        const w = try ShardWorker.open(mem_env, mem_env, shard_dir.dir, domain, 501, 0, std.math.maxInt(u64), @splat(0x51), sch, lane_limits, 64 * 1024);
        defer w.destroy();

        var outcomes: std.ArrayList(ItemOutcome) = .empty;
        defer outcomes.deinit(a);
        var doc_seq: usize = 0;
        for (batch_sizes, 0..) |bsz, bi| {
            var prep_items: std.ArrayList(shard_state.MutationItem) = .empty;
            defer prep_items.deinit(a);
            var owned_bodies: std.ArrayList([]u8) = .empty;
            defer {
                for (owned_bodies.items) |b| a.free(b);
                owned_bodies.deinit(a);
            }
            var owned_rids: std.ArrayList([]u8) = .empty;
            defer {
                for (owned_rids.items) |r| a.free(r);
                owned_rids.deinit(a);
            }
            var owned_keys: std.ArrayList([]u8) = .empty;
            defer {
                for (owned_keys.items) |k| a.free(k);
                owned_keys.deinit(a);
            }
            var owned_wires: std.ArrayList([]u8) = .empty;
            defer {
                for (owned_wires.items) |mw| a.free(mw);
                owned_wires.deinit(a);
            }
            for (0..bsz) |_| {
                const key = try std.fmt.allocPrint(a, "doc-{d}", .{doc_seq});
                try owned_keys.append(a, key);
                const rid = try std.fmt.allocPrint(a, "rid-{d}", .{doc_seq});
                try owned_rids.append(a, rid);
                const json = try std.fmt.allocPrint(a, "{{\"fields\":{{\"title\":\"burnish compaction doc {d}\"}}}}", .{doc_seq});
                defer a.free(json);
                const wire_mut = try encodeTestMutation(a, .{ .domain = domain, .operation = .put, .key = .{ .kind = "doc", .key = key } }, json);
                try owned_wires.append(a, wire_mut);
                const prep = try shard_codec.prepareSdkMutation(a, sch, domain, rid, wire_mut, 1 << 20);
                try owned_bodies.append(a, prep.body_owned);
                try prep_items.append(a, prep.item);
                doc_seq += 1;
            }
            const batch = try shard_state.encodeBatch(a, 501, prep_items.items);
            defer batch.release();
            try w.applyCommitted(a, @intCast(bi + 1), 1, @intCast((bi + 1) * 1000), batch.bytes(), &outcomes, null);
        }
        try std.testing.expectEqual(@as(u64, 54), w.indexer.current.statistics().documents);
        try std.testing.expectEqual(@as(usize, 26), w.indexer.current.native().livePartCount());
        try std.testing.expect(w.indexer.current.native().needsCompaction(NativeImage.default_max_parts_per_shard));

        // Single non-bulk checkpoint MUST converge all 26 parts down to <= 12 parts!
        const rcpt1 = try w.saveCheckpointDisk();
        converged_parts = w.indexer.current.native().livePartCount();
        try std.testing.expect(converged_parts <= NativeImage.default_max_parts_per_shard);
        try std.testing.expect(!w.indexer.current.native().needsCompaction(NativeImage.default_max_parts_per_shard));
        try std.testing.expectEqual(@as(u64, 54), w.indexer.current.statistics().documents);
        const ckpts_after_first = w.engine.checkpoints_written;

        // Back-to-back clean checkpoint with 0 mutations MUST return cached receipt in O(1)!
        const rcpt2 = try w.saveCheckpointDisk();
        try std.testing.expectEqual(rcpt1.applied_index, rcpt2.applied_index);
        try std.testing.expectEqualSlices(u8, &rcpt1.digest, &rcpt2.digest);
        try std.testing.expectEqual(ckpts_after_first, w.engine.checkpoints_written);

        // Advancing idle `closed_ts` MUST bypass the cache and persist the new watermark!
        w.advanceClosedTs(99_000);
        _ = try w.saveCheckpointDisk();
        try std.testing.expectEqual(ckpts_after_first + 1, w.engine.checkpoints_written);
    }

    // Phase 2: Warm reopen MUST load exact converged part count, 54 live docs, and exact closed_ts!
    {
        const w = try ShardWorker.open(mem_env, mem_env, shard_dir.dir, domain, 501, 0, std.math.maxInt(u64), @splat(0x52), sch, lane_limits, 64 * 1024);
        defer w.destroy();
        try std.testing.expectEqual(converged_parts, w.indexer.current.native().livePartCount());
        try std.testing.expectEqual(@as(u64, 54), w.indexer.current.statistics().documents);
        try std.testing.expectEqual(@as(hlc.Timestamp, 99_000), w.currentClosedTs());
    }
}

test "ShardWorker durable topology_frozen rejects BRSHDREV and BRSHDSCH without mutating state" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    const root_env = try envs.Environment.create(a, io, null);
    defer root_env.destroy() catch unreachable;
    const mem_env = try budget.Budget.createEnvironment(root_env, 64 * 1024 * 1024);
    defer mem_env.destroy() catch unreachable;

    var raw = model_schema.Schema.init(a);
    defer raw.deinit();
    _ = try raw.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true });
    const sch = try Schema.create(mem_env, "doc", &raw, &.{});
    defer sch.release();

    var shard_dir = std.testing.tmpDir(.{});
    defer shard_dir.cleanup();
    const domain: [16]u8 = @splat(0x77);
    const lane_limits = LaneLimits{ .heap = 32 * 1024 * 1024, .disk = 32 * 1024 * 1024, .mapping = 32 * 1024 * 1024 };

    const w = try ShardWorker.open(mem_env, mem_env, shard_dir.dir, domain, 601, 0, std.math.maxInt(u64), @splat(0x61), sch, lane_limits, 64 * 1024);
    defer w.destroy();

    var outcomes: std.ArrayList(ItemOutcome) = .empty;
    defer outcomes.deinit(a);

    // 1. Commit durable `BRSHDFRZ(frozen=true)` at index 1.
    const frz = try shard_codec.encodeFreezeBarrier(a, 601, true, 100);
    defer frz.release();
    try w.applyCommitted(a, 1, 1, 1000, frz.bytes(), &outcomes, null);
    try std.testing.expect(w.engine.state.topology_frozen);
    try std.testing.expectEqual(@as(usize, 1), outcomes.items.len);
    try std.testing.expectEqual(shard_state.OutcomeTag.applied, outcomes.items[0].tag);

    // 2. `BRSHDREV` hitting durably frozen shard at index 2 MUST emit `.rejected_frozen` without mutating reverse index!
    outcomes.clearRetainingCapacity();
    const rev_edges = [_]IncomingReverseEdge{.{
        .field = "featured",
        .target_key = "doc-1",
        .source_kind = "author",
        .source_key = "ada",
        .source_incarnation = @splat(1),
        .source_revision = @splat(2),
        .source_hlc = 1100,
        .source_index = 1,
        .source_alive = true,
        .present = true,
    }};
    const rev_buf = try shard_codec.encodeReverseBatch(a, 601, &rev_edges);
    defer rev_buf.release();
    try w.applyCommitted(a, 2, 1, 1100, rev_buf.bytes(), &outcomes, null);
    try std.testing.expectEqual(@as(usize, 1), outcomes.items.len);
    try std.testing.expectEqual(shard_state.OutcomeTag.rejected_frozen, outcomes.items[0].tag);
    const incoming = try w.indexer.current.collectLiveIncomingSources("featured", "author", &.{"doc-1"}, a, a);
    defer a.free(incoming);
    try std.testing.expectEqual(@as(usize, 0), incoming.len);

    // 3. `BRSHDSCH` hitting durably frozen shard at index 3 MUST emit `.rejected_frozen` without mutating schema!
    const orig_fields = w.indexer.current.schema().native.borrow().numFields();
    outcomes.clearRetainingCapacity();
    var raw2 = model_schema.Schema.init(a);
    defer raw2.deinit();
    _ = try raw2.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true });
    _ = try raw2.addField(.{ .name = "extra", .type = .text, .indexed = true, .stored = true });
    const sch2 = try Schema.create(mem_env, "doc", &raw2, &.{});
    defer sch2.release();
    const def_bytes = try schema_def.Definition.encodeSingleSchema(a, sch2);
    defer a.free(def_bytes);
    const sch_cmd = try shard_codec.encodeSchemaChange(a, 601, def_bytes);
    defer sch_cmd.release();
    try w.applyCommitted(a, 3, 1, 1200, sch_cmd.bytes(), &outcomes, null);
    try std.testing.expectEqual(@as(usize, 1), outcomes.items.len);
    try std.testing.expectEqual(shard_state.OutcomeTag.rejected_frozen, outcomes.items[0].tag);
    try std.testing.expectEqual(orig_fields, w.indexer.current.schema().native.borrow().numFields());
    try std.testing.expect(w.frozen_rejections.load(.acquire) >= 2);
}

test "Encrypted ShardWorker uses paged maps/docstore, zero hardlink alias dirs, O(1) ReuseHandles across checkpoints, and warm restart" {
    const a = std.testing.allocator;
    const raw_io = std.testing.io;
    const cipher_mod = @import("../storage/at_rest_cipher.zig");
    const enc_io_mod = @import("../storage/encrypted_io.zig");

    var shard_dir = std.testing.tmpDir(.{});
    defer shard_dir.cleanup();
    const kek: [32]u8 = @splat(0x5A);
    const ring = try cipher_mod.loadOrInitKeyringFile(a, raw_io, shard_dir.dir, "encryption.key", kek, .aes_256_gcm, true);
    const ch = try cipher_mod.CipherHandle.create(a, raw_io, kek, ring);
    defer ch.destroy();

    // Strict zero-anon-mmap cap (`max_anon_map_bytes = 1`) & 2 MiB chunk cache: proves
    // neither Map, DocStore, nor `.bincol` entity-key columns ever use anonymous mappings.
    const enc = try enc_io_mod.EncryptedStorageIo.createWithCaps(a, raw_io, ch, 1, 2 * 1024 * 1024);
    defer enc.destroy();

    const raw_root = try envs.Environment.create(a, raw_io, null);
    defer raw_root.destroy() catch unreachable;
    const data_env = try budget.Budget.createEnvironment(raw_root, 128 * 1024 * 1024);
    defer data_env.destroy() catch unreachable;

    const enc_root = try envs.Environment.create(a, enc.io(), null);
    defer enc_root.destroy() catch unreachable;
    const native_env = try budget.Budget.createEnvironment(enc_root, 128 * 1024 * 1024);
    defer native_env.destroy() catch unreachable;

    var raw_schema = model_schema.Schema.init(a);
    defer raw_schema.deinit();
    _ = try raw_schema.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true });
    _ = try raw_schema.addField(.{ .name = "payload", .type = .text, .indexed = false, .stored = true });

    const sschema = try Schema.create(native_env, "article", &raw_schema, &.{});
    defer sschema.release();
    const lane_limits = LaneLimits{ .heap = 32 * 1024 * 1024, .disk = 64 * 1024 * 1024, .mapping = 64 * 1024 * 1024 };

    const domain: [16]u8 = @splat(0x88);
    const boot: [16]u8 = @splat(0x21);

    // Prepare a 4 KiB repeated payload so stored docstore easily exceeds a single 16 KiB block.
    var big_payload: [4096]u8 = @splat('x');
    big_payload[0] = 'P';
    big_payload[4095] = 'Q';

    var saved_part0_ptr: usize = 0;
    var saved_part0_id: [32]u8 = @splat(0);

    {
        const w = try ShardWorker.openWithProvidersOpts(
            data_env,
            native_env,
            shard_dir.dir,
            domain,
            701,
            0,
            std.math.maxInt(u64),
            boot,
            sschema,
            &.{},
            lane_limits,
            64 * 1024,
            .{ .cipher_handle = ch },
        );
        defer w.destroy();

        var outcomes: std.ArrayList(ItemOutcome) = .empty;
        defer outcomes.deinit(a);

        // Batch 1: 20 docs -> checkpoint 1
        var idx: u64 = 1;
        for (0..20) |i| {
            var key_buf: [32]u8 = undefined;
            const key = try std.fmt.bufPrint(&key_buf, "enc-{d}", .{i});
            const body_json = try std.fmt.allocPrint(a, "{{\"fields\":{{\"title\":\"alpha token{d}\",\"payload\":\"{s}\"}}}}", .{ i, big_payload[0..] });
            defer a.free(body_json);
            const wire = try encodeTestMutation(a, .{ .domain = domain, .operation = .put, .key = .{ .kind = "article", .key = key } }, body_json);
            defer a.free(wire);
            var rid_buf: [32]u8 = undefined;
            const rid = try std.fmt.bufPrint(&rid_buf, "r-{d}", .{idx});
            const prep = try shard_codec.prepareSdkMutation(a, sschema, domain, rid, wire, 1 << 20);
            defer a.free(prep.body_owned);
            const batch = try shard_state.encodeBatch(a, 701, &.{prep.item});
            defer batch.release();
            outcomes.clearRetainingCapacity();
            try w.applyCommitted(a, idx, 1, idx * 1000, batch.bytes(), &outcomes, null);
            idx += 1;
        }
        _ = try w.checkpoint(null);

        // 1. Verify ZERO hardlink alias dirs (`files-*` or `read-native-*`) in `restart_store`!
        {
            var rdir = try shard_dir.dir.openDir(raw_io, "restart", .{ .iterate = true });
            defer rdir.close(raw_io);
            var it = rdir.iterate();
            while (try it.next(raw_io)) |entry| {
                try std.testing.expect(!std.mem.startsWith(u8, entry.name, "files-"));
                try std.testing.expect(!std.mem.startsWith(u8, entry.name, "read-native-"));
            }
        }

        // 2. Verify maps are paged & store_backed, and native parts are borrowed + paged_blocks!
        const ent_runs = w.indexer.current.entities().keys.disk_runs orelse return error.TestUnexpectedResult;
        try std.testing.expect(ent_runs.maps.len >= 1);
        for (ent_runs.maps) |m| {
            try std.testing.expect(m.store_backed);
            try std.testing.expect(m.pagedFile() != null);
            try std.testing.expect(m.mappedBytes() == null);
        }
        var part_it = w.indexer.current.native().iterator();
        const part0 = part_it.next() orelse return error.TestUnexpectedResult;
        try std.testing.expect(part0.files.namespace == .borrowed);
        saved_part0_ptr = @intFromPtr(part0);
        saved_part0_id = part0.id;

        // Batch 2: 5 more docs -> checkpoint 2 MUST reuse unchanged part0 in O(1)!
        for (20..25) |i| {
            var key_buf: [32]u8 = undefined;
            const key = try std.fmt.bufPrint(&key_buf, "enc-{d}", .{i});
            const body_json = try std.fmt.allocPrint(a, "{{\"fields\":{{\"title\":\"beta token{d}\",\"payload\":\"{s}\"}}}}", .{ i, big_payload[0..] });
            defer a.free(body_json);
            const wire = try encodeTestMutation(a, .{ .domain = domain, .operation = .put, .key = .{ .kind = "article", .key = key } }, body_json);
            defer a.free(wire);
            var rid_buf: [32]u8 = undefined;
            const rid = try std.fmt.bufPrint(&rid_buf, "r-{d}", .{idx});
            const prep = try shard_codec.prepareSdkMutation(a, sschema, domain, rid, wire, 1 << 20);
            defer a.free(prep.body_owned);
            const batch = try shard_state.encodeBatch(a, 701, &.{prep.item});
            defer batch.release();
            outcomes.clearRetainingCapacity();
            try w.applyCommitted(a, idx, 1, idx * 1000, batch.bytes(), &outcomes, null);
            idx += 1;
        }
        _ = try w.checkpoint(null);

        // Verify unchanged part0 survived and its pointer was reused in O(1)!
        var saw_part0 = false;
        var part_it2 = w.indexer.current.native().iterator();
        while (part_it2.next()) |p| {
            if (std.mem.eql(u8, &p.id, &saved_part0_id)) {
                try std.testing.expectEqual(saved_part0_ptr, @intFromPtr(p));
                saw_part0 = true;
            }
        }
        try std.testing.expect(saw_part0);
        try std.testing.expectEqual(@as(u64, 25), w.indexer.current.statistics().documents);
    }

    // 3. Cold/Warm Restart under encryption: adopts BRIMAGE7 in O(1), queries return exact docs!
    {
        const w2 = try ShardWorker.openWithProvidersOpts(
            data_env,
            native_env,
            shard_dir.dir,
            domain,
            701,
            0,
            std.math.maxInt(u64),
            boot,
            sschema,
            &.{},
            lane_limits,
            64 * 1024,
            .{ .cipher_handle = ch },
        );
        defer w2.destroy();
        try std.testing.expect(w2.adopted_restart_image);
        try std.testing.expectEqual(@as(u64, 25), w2.indexer.current.statistics().documents);

        // Verify lexical + stored document retrieval through paged encrypted DocStore + ChunkCache!
        var meta = meta_state.MetaState.init(a);
        defer meta.deinit();
        const voters = [_]t.NodeId{1};
        const p1 = try meta_state.encodeCommand(a, .{ .put_placement = .{ .shard_id = 701, .kind = "article", .range_first = 0, .range_last = std.math.maxInt(u64), .voters = &voters, .epoch = 1 } });
        defer p1.release();
        try meta.apply(1, 1, p1.bytes());

        var clock: hlc.Clock = .{ .io = raw_io };
        var router = hlc_snapshot.SnapshotRouter.init(a, 1, &clock);
        defer router.deinit();
        try router.observeClosed(701, w2.currentClosedTs());

        const handles = [_]hlc_query_types.ShardHandle{w2.shardHandle()};
        const senv = hlc_query_types.ExecutionEnv{ .router = &router, .meta = &meta, .local_shards = &handles };
        var res = try hlc_query.executeSearch(a, senv, .{ .kinds = &.{"article"}, .mode = .nrt, .query = .{ .term = .{ .field = "title", .value = "alpha" } }, .limit = 30 });
        defer res.deinit();
        try std.testing.expectEqual(@as(u64, 20), res.total_count);
        try std.testing.expectEqual(@as(usize, 20), res.hits.len);

        var res2 = try hlc_query.executeSearch(a, senv, .{ .kinds = &.{"article"}, .mode = .nrt, .query = .{ .term = .{ .field = "title", .value = "token24" } }, .limit = 10 });
        defer res2.deinit();
        try std.testing.expectEqual(@as(u64, 1), res2.total_count);
        try std.testing.expectEqualStrings("enc-24", res2.hits[0].key);
        try std.testing.expectEqual(@as(usize, 0), enc.mapped_anon_bytes.load(.acquire));
    }
}

test "ZS-491/ZS-493 BREAT002 encrypted ShardWorker indexes, patches, deletes, checkpoints, restarts, and searches all column/index formats with zero anonymous mmap" {
    const a = std.testing.allocator;
    const raw_io = std.testing.io;
    const cipher_mod = @import("../storage/at_rest_cipher.zig");
    const enc_io_mod = @import("../storage/encrypted_io.zig");

    var shard_dir = std.testing.tmpDir(.{});
    defer shard_dir.cleanup();
    const kek: [32]u8 = @splat(0x91);
    const ring = try cipher_mod.loadOrInitKeyringFile(a, raw_io, shard_dir.dir, "encryption.key", kek, .aes_256_gcm, true);
    const ch = try cipher_mod.CipherHandle.create(a, raw_io, kek, ring);
    defer ch.destroy();

    // `max_anon_map_bytes = 1` enforces ZERO anonymous mmap bytes (`mapped_anon_bytes == 0`)
    // across `.store`, `.idx`, `.pos`, `.term`, `.offsets`, `.tstats`, `.presence`, `.fieldnorm`,
    // `.column`, `.numlist`, `.bincol` (including internal `_entity_key` + spatial KD-trees),
    // `.strcol`, COW overlays (`cv.*`), filter indexes (`fi.*`, `cv.*.fi`), `BRBLK003` maps,
    // `BodyStore`, and `WAL`!
    const enc = try enc_io_mod.EncryptedStorageIo.createWithCaps(a, raw_io, ch, 1, 2 * 1024 * 1024);
    defer enc.destroy();

    const raw_root = try envs.Environment.create(a, raw_io, null);
    defer raw_root.destroy() catch unreachable;
    const data_env = try budget.Budget.createEnvironment(raw_root, 128 * 1024 * 1024);
    defer data_env.destroy() catch unreachable;

    const enc_root = try envs.Environment.create(a, enc.io(), null);
    defer enc_root.destroy() catch unreachable;
    const native_env = try budget.Budget.createEnvironment(enc_root, 128 * 1024 * 1024);
    defer native_env.destroy() catch unreachable;

    var raw_schema = model_schema.Schema.init(a);
    defer raw_schema.deinit();
    _ = try raw_schema.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true, .positions = true, .offsets = true });
    _ = try raw_schema.addField(.{ .name = "body", .type = .text, .indexed = true, .stored = true, .positions = true, .offsets = true });
    _ = try raw_schema.addField(.{ .name = "tag", .type = .string, .indexed = false, .stored = true, .fast = true });
    _ = try raw_schema.addField(.{ .name = "price", .type = .u64, .stored = true, .filter_index = true });
    _ = try raw_schema.addField(.{ .name = "scores", .type = .i64, .stored = true, .multi_valued = true, .filter_index = true });
    _ = try raw_schema.addField(.{ .name = "loc", .type = .geo_point, .stored = true });
    _ = try raw_schema.addField(.{ .name = "meta", .type = .json, .indexed = false, .stored = true, .json_options = .{ .indexed_paths = &.{ &.{"tier"}, &.{"items", "price"} } } });

    const sschema = try Schema.create(native_env, "doc", &raw_schema, &.{});
    defer sschema.release();
    const lane_limits = LaneLimits{ .heap = 32 * 1024 * 1024, .disk = 64 * 1024 * 1024, .mapping = 64 * 1024 * 1024 };

    const domain: [16]u8 = @splat(0x49);
    const boot: [16]u8 = @splat(0x91);

    var filler: [1024]u8 = undefined;
    for (&filler, 0..) |*c, idx_c| c.* = if (idx_c % 9 == 8) ' ' else 'a' + @as(u8, @intCast(idx_c % 26));

    // 1. Index 160 docs (> 128 so `.idx` and `.column` have multi-block layouts!),
    //    then apply column PATCHes and a DELETE across checkpoints with `max_anon_map_bytes = 1`.
    {
        const w = try ShardWorker.openWithProvidersOpts(
            data_env,
            native_env,
            shard_dir.dir,
            domain,
            791,
            0,
            std.math.maxInt(u64),
            boot,
            sschema,
            &.{},
            lane_limits,
            64 * 1024,
            .{ .cipher_handle = ch },
        );
        defer w.destroy();

        var outcomes: std.ArrayList(ItemOutcome) = .empty;
        defer outcomes.deinit(a);

        var idx: u64 = 1;
        for (0..160) |i| {
            var key_buf: [32]u8 = undefined;
            const key = try std.fmt.bufPrint(&key_buf, "p-{d}", .{i});
            const body_json = try std.fmt.allocPrint(
                a,
                "{{\"fields\":{{\"title\":\"alpha beta item{d}\",\"body\":\"search engine paged block {s}\",\"tag\":\"cat-{d}\",\"price\":{d},\"scores\":[{d},{d}],\"loc\":[37.{d:0>4},127.{d:0>4}],\"meta\":{{\"tier\":\"t{d}\",\"items\":[{{\"color\":\"red\",\"price\":{d}}},{{\"color\":\"blue\",\"price\":500}}]}}}}}}",
                .{ i, filler[0..], i % 5, 100 + i * 10, @as(i64, @intCast(i)) - 20, @as(i64, @intCast(i)) + 20, i * 10, i * 10, i % 3, i * 5 },
            );
            defer a.free(body_json);
            const wire = try encodeTestMutation(a, .{ .domain = domain, .operation = .put, .key = .{ .kind = "doc", .key = key } }, body_json);
            defer a.free(wire);
            var rid_buf: [32]u8 = undefined;
            const rid = try std.fmt.bufPrint(&rid_buf, "p491-{d}", .{idx});
            const prep = try shard_codec.prepareSdkMutation(a, sschema, domain, rid, wire, 1 << 20);
            defer a.free(prep.body_owned);
            const batch = try shard_state.encodeBatch(a, 791, &.{prep.item});
            defer batch.release();
            outcomes.clearRetainingCapacity();
            try w.applyCommitted(a, idx, 1, idx * 1000, batch.bytes(), &outcomes, null);
            idx += 1;
            if (i == 139) _ = try w.checkpoint(null);
        }
        _ = try w.checkpoint(null);
        try std.testing.expectEqual(@as(usize, 0), enc.mapped_anon_bytes.load(.acquire));

        // Apply column PATCH (COW overlays `cv.*` + `cv.*.fi`) on `p-0` and DELETE on `p-5`, then checkpoint!
        const pat_wire = try encodeTestMutation(
            a,
            .{ .domain = domain, .operation = .patch, .key = .{ .kind = "doc", .key = "p-0" } },
            "{\"fields\":{\"tag\":\"cat-vip\",\"price\":999999,\"loc\":[35.1000,129.0000],\"meta\":{\"tier\":\"vip\",\"items\":[{\"color\":\"red\",\"price\":7777}]}}}",
        );
        defer a.free(pat_wire);
        const del_wire = try encodeTestMutation(a, .{ .domain = domain, .operation = .delete, .key = .{ .kind = "doc", .key = "p-5" } }, null);
        defer a.free(del_wire);
        const prep_pat = try shard_codec.prepareSdkMutation(a, sschema, domain, "p493-pat", pat_wire, 1 << 20);
        defer a.free(prep_pat.body_owned);
        const prep_del = try shard_codec.prepareSdkMutation(a, sschema, domain, "p493-del", del_wire, 1 << 20);
        defer a.free(prep_del.body_owned);
        const delta_batch = try shard_state.encodeBatch(a, 791, &.{ prep_pat.item, prep_del.item });
        defer delta_batch.release();
        outcomes.clearRetainingCapacity();
        try w.applyCommitted(a, idx, 1, idx * 1000, delta_batch.bytes(), &outcomes, null);
        _ = try w.checkpoint(null);

        try std.testing.expectEqual(@as(usize, 0), enc.mapped_anon_bytes.load(.acquire));
        try std.testing.expect(enc.cache_hits.load(.monotonic) > 0);
    }

    // 2. Cold restart from encrypted `BRIMAGE7` with `max_anon_map_bytes = 1`:
    //    verify exact term, phrase, prefix, numeric/JSON filter, sort, aggregation, inner_hits, and highlight queries!
    {
        const w2 = try ShardWorker.openWithProvidersOpts(
            data_env,
            native_env,
            shard_dir.dir,
            domain,
            791,
            0,
            std.math.maxInt(u64),
            boot,
            sschema,
            &.{},
            lane_limits,
            64 * 1024,
            .{ .cipher_handle = ch },
        );
        defer w2.destroy();
        try std.testing.expect(w2.adopted_restart_image);
        try std.testing.expectEqual(@as(u64, 159), w2.indexer.current.statistics().documents);
        try std.testing.expectEqual(@as(usize, 0), enc.mapped_anon_bytes.load(.acquire));

        var meta = meta_state.MetaState.init(a);
        defer meta.deinit();
        const voters = [_]t.NodeId{1};
        const p1 = try meta_state.encodeCommand(a, .{ .put_placement = .{ .shard_id = 791, .kind = "doc", .range_first = 0, .range_last = std.math.maxInt(u64), .voters = &voters, .epoch = 1 } });
        defer p1.release();
        try meta.apply(1, 1, p1.bytes());

        var clock: hlc.Clock = .{ .io = raw_io };
        var router = hlc_snapshot.SnapshotRouter.init(a, 1, &clock);
        defer router.deinit();
        try router.observeClosed(791, w2.currentClosedTs());

        const handles = [_]hlc_query_types.ShardHandle{w2.shardHandle()};
        const senv = hlc_query_types.ExecutionEnv{ .router = &router, .meta = &meta, .local_shards = &handles };

        var r_term = try hlc_query.executeSearch(a, senv, .{
            .kinds = &.{"doc"},
            .mode = .nrt,
            .query = .{ .term = .{ .field = "title", .value = "alpha" } },
            .analytics = .{
                .fields = &.{ .{ .name = "price", .kind = .u64 }, .{ .name = "tag", .kind = .string } },
                .order = &.{
                    .{ .key = .{ .value = .{ .field = 0 } }, .desc = true },
                    .{ .key = .{ .value = .{ .field = 1 } }, .desc = false },
                },
            },
            .limit = 10,
        });
        defer r_term.deinit();
        try std.testing.expectEqual(@as(u64, 159), r_term.total_count);
        try std.testing.expectEqualStrings("p-0", r_term.hits[0].key);

        var r_vip = try hlc_query.executeSearch(a, senv, .{
            .kinds = &.{"doc"},
            .mode = .nrt,
            .query = .{ .plan = .{ .nodes = &.{.{ .json_path = .{ .field = "meta", .path = &.{"tier"}, .predicate = .{ .equal = .{ .string = "vip" } } } }}, .root = 0 } },
            .inner_hits = &.{.{
                .name = "red_items",
                .query = .{ .field = "meta", .path = &.{"items"}, .nodes = &.{.{ .path = .{ .path = &.{"color"}, .predicate = .{ .equal = .{ .string = "red" } } } }}, .root = 0 },
                .size = 2,
            }},
            .limit = 5,
        });
        defer r_vip.deinit();
        try std.testing.expectEqual(@as(u64, 1), r_vip.total_count);
        try std.testing.expectEqualStrings("p-0", r_vip.hits[0].key);
        try std.testing.expectEqual(@as(usize, 1), r_vip.hits[0].inner_hits.len);

        var r_phrase = try hlc_query.executeSearch(a, senv, .{
            .kinds = &.{"doc"},
            .mode = .nrt,
            .query = .{ .plan = .{ .nodes = &.{.{ .phrase = .{ .field = "body", .terms = &.{ "search", "engine", "paged" } } }}, .root = 0 } },
            .limit = 10,
        });
        defer r_phrase.deinit();
        try std.testing.expectEqual(@as(u64, 159), r_phrase.total_count);

        var r_prefix = try hlc_query.executeSearch(a, senv, .{
            .kinds = &.{"doc"},
            .mode = .nrt,
            .query = .{ .plan = .{ .nodes = &.{.{ .expansion = .{ .field = "title", .kind = .prefix, .text = "item15", .limit = 64 } }}, .root = 0 } },
            .limit = 20,
        });
        defer r_prefix.deinit();
        try std.testing.expectEqual(@as(u64, 11), r_prefix.total_count); // item15 + item150..159

        var r_hl = try hlc_query.executeSearch(a, senv, .{
            .kinds = &.{"doc"},
            .mode = .nrt,
            .query = .{ .term = .{ .field = "title", .value = "item155" } },
            .limit = 5,
            .highlight = .{ .fields = &.{"title"} },
        });
        defer r_hl.deinit();
        try std.testing.expectEqual(@as(u64, 1), r_hl.total_count);
        try std.testing.expectEqualStrings("p-155", r_hl.hits[0].key);
        try std.testing.expectEqual(@as(usize, 0), enc.mapped_anon_bytes.load(.acquire));
    }
}

test "ZS-508 BREAT002 encrypted ShardWorker indexes, patches, deletes, merges, checkpoints, restarts, and searches dense HNSW, binary HNSW, sparse IDF, and MUVERA multi_dense with zero anonymous mmap" {
    const a = std.testing.allocator;
    const raw_io = std.testing.io;
    const cipher_mod = @import("../storage/at_rest_cipher.zig");
    const enc_io_mod = @import("../storage/encrypted_io.zig");

    const algorithms = [_]cipher_mod.Algorithm{ .xchacha20_poly1305, .aes_256_gcm };
    for (algorithms, 0..) |cipher_alg, alg_idx| {
        var shard_dir = std.testing.tmpDir(.{});
        defer shard_dir.cleanup();
        const kek: [32]u8 = @splat(@as(u8, 0xa1) + @as(u8, @intCast(alg_idx)));
        const ring = try cipher_mod.loadOrInitKeyringFile(a, raw_io, shard_dir.dir, "encryption.key", kek, cipher_alg, true);
        const ch = try cipher_mod.CipherHandle.create(a, raw_io, kek, ring);
        defer ch.destroy();

        // Strict `max_anon_map_bytes = 1` enforces ZERO anonymous mmap bytes (`mapped_anon_bytes == 0`)
        // across ALL files including `.vector`, `.hnsw`, and `.vextra` (dense HNSW scalar8/binary,
        // sparse IDF postings, and MUVERA multi_dense FDE HNSW + exact MaxSim rescoring)!
        const enc = try enc_io_mod.EncryptedStorageIo.createWithCaps(a, raw_io, ch, 1, 2 * 1024 * 1024);
        defer enc.destroy();

        const raw_root = try envs.Environment.create(a, raw_io, null);
        defer raw_root.destroy() catch unreachable;
        const data_env = try budget.Budget.createEnvironment(raw_root, 128 * 1024 * 1024);
        defer data_env.destroy() catch unreachable;

        const enc_root = try envs.Environment.create(a, enc.io(), null);
        defer enc_root.destroy() catch unreachable;
        const native_env = try budget.Budget.createEnvironment(enc_root, 128 * 1024 * 1024);
        defer native_env.destroy() catch unreachable;

        var raw_schema = model_schema.Schema.init(a);
        defer raw_schema.deinit();
        _ = try raw_schema.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true });
        _ = try raw_schema.addField(.{ .name = "tag", .type = .string, .indexed = false, .stored = true, .fast = true });
        _ = try raw_schema.addField(.{ .name = "rank", .type = .u64, .stored = true, .filter_index = true });
        _ = try raw_schema.addField(.{
            .name = "emb",
            .type = .vector,
            .vector_kind = .dense,
            .dimensions = 4,
            .metric = .cosine,
            .stored = true,
            .vector_index = .{ .algorithm = .hnsw, .quantization = .scalar8, .hnsw = .{ .m = 8, .ef_construction = 32 } },
        });
        _ = try raw_schema.addField(.{
            .name = "emb_bin",
            .type = .vector,
            .vector_kind = .dense,
            .dimensions = 4,
            .metric = .dot,
            .stored = true,
            .vector_index = .{ .algorithm = .hnsw, .quantization = .binary, .hnsw = .{ .m = 8, .ef_construction = 32 } },
        });
        _ = try raw_schema.addField(.{
            .name = "sp",
            .type = .vector,
            .vector_kind = .sparse,
            .sparse_modifier = .idf,
            .metric = .dot,
            .stored = true,
        });
        _ = try raw_schema.addField(.{
            .name = "colbert",
            .type = .vector,
            .vector_kind = .multi_dense,
            .dimensions = 4,
            .metric = .cosine,
            .stored = true,
            .vector_index = .{
                .algorithm = .muvera,
                .quantization = .scalar8,
                .hnsw = .{ .m = 8, .ef_construction = 32 },
                .muvera = .{ .num_repetitions = 2, .simhash_projections = 2, .projection_dimensions = 4 },
            },
        });

        const sschema = try Schema.create(native_env, "vdoc", &raw_schema, &.{});
        defer sschema.release();
        const lane_limits = LaneLimits{ .heap = 32 * 1024 * 1024, .disk = 64 * 1024 * 1024, .mapping = 64 * 1024 * 1024 };
        const domain: [16]u8 = @splat(0x58);
        const boot: [16]u8 = @splat(0x85);
        const shard_id: u64 = 795 + alg_idx;

        // 1. Index 36 docs across multiple commits & checkpoints, update doc-1, delete doc-2,
        //    and compact/merge segments under `max_anon_map_bytes = 1`.
        {
            const w = try ShardWorker.openWithProvidersOpts(
                data_env,
                native_env,
                shard_dir.dir,
                domain,
                shard_id,
                0,
                std.math.maxInt(u64),
                boot,
                sschema,
                &.{},
                lane_limits,
                64 * 1024,
                .{ .cipher_handle = ch },
            );
            defer w.destroy();

            var outcomes: std.ArrayList(ItemOutcome) = .empty;
            defer outcomes.deinit(a);

            var idx: u64 = 1;
            for (0..36) |i| {
                var key_buf: [32]u8 = undefined;
                const key = try std.fmt.bufPrint(&key_buf, "v-{d}", .{i});
                const is_anchor = (i == 0);
                const e0: f32 = if (is_anchor) 1.0 else 0.05;
                const e1: f32 = if (is_anchor) 0.0 else 0.99;
                const e2: f32 = @as(f32, @floatFromInt(i % 7)) * 0.04;
                const e3: f32 = if (i == 1) 1.0 else 0.02;
                const b0: f32 = if (is_anchor) 1.0 else -1.0;
                const b1: f32 = if (is_anchor) 1.0 else -0.5;
                const b2: f32 = if (i % 2 == 0) 0.5 else -0.5;
                const b3: f32 = if (is_anchor) 1.0 else -1.0;
                const sp_w: f32 = if (is_anchor) 5.0 else 0.25;
                const body_json = try std.fmt.allocPrint(
                    a,
                    "{{\"fields\":{{\"title\":\"encrypted vector doc {d} {s}\",\"tag\":\"g-{d}\",\"rank\":{d},\"emb\":[{d:.4},{d:.4},{d:.4},{d:.4}],\"emb_bin\":[{d:.4},{d:.4},{d:.4},{d:.4}],\"sp\":{{\"indices\":[1,7],\"values\":[{d:.4},1.0]}},\"colbert\":[[{d:.4},{d:.4},{d:.4},{d:.4}],[{d:.4},{d:.4},{d:.4},{d:.4}]]}}}}",
                    .{ i, if (is_anchor) "muvera" else "other", i % 4, 10 + i, e0, e1, e2, e3, b0, b1, b2, b3, sp_w, e0, e1, e2, e3, e3, e2, e0, e1 },
                );
                defer a.free(body_json);
                const wire = try encodeTestMutation(a, .{ .domain = domain, .operation = .put, .key = .{ .kind = "vdoc", .key = key } }, body_json);
                defer a.free(wire);
                var rid_buf: [32]u8 = undefined;
                const rid = try std.fmt.bufPrint(&rid_buf, "v508-{d}", .{idx});
                const prep = try shard_codec.prepareSdkMutation(a, sschema, domain, rid, wire, 1 << 20);
                defer a.free(prep.body_owned);
                const batch = try shard_state.encodeBatch(a, shard_id, &.{prep.item});
                defer batch.release();
                outcomes.clearRetainingCapacity();
                try w.applyCommitted(a, idx, 1, idx * 1000, batch.bytes(), &outcomes, null);
                idx += 1;
                if (i == 5 or i == 11 or i == 17 or i == 23 or i == 29) _ = try w.checkpoint(null);
            }

            // Column-only PATCH on v-0 (`tag`, `rank`) + full replacement PUT on v-1 + DELETE on v-2.
            const pat_wire = try encodeTestMutation(a, .{ .domain = domain, .operation = .patch, .key = .{ .kind = "vdoc", .key = "v-0" } }, "{\"fields\":{\"tag\":\"vip-muvera\",\"rank\":9999}}");
            defer a.free(pat_wire);
            const rep_wire = try encodeTestMutation(a, .{ .domain = domain, .operation = .put, .key = .{ .kind = "vdoc", .key = "v-1" } }, "{\"fields\":{\"title\":\"replaced doc\",\"tag\":\"g-1\",\"rank\":11,\"emb\":[0.0,1.0,0.0,0.0],\"emb_bin\":[-1.0,-1.0,-1.0,-1.0],\"sp\":{\"indices\":[2],\"values\":[1.0]},\"colbert\":[[0.0,1.0,0.0,0.0],[0.0,0.0,1.0,0.0]]}}");
            defer a.free(rep_wire);
            const del_wire = try encodeTestMutation(a, .{ .domain = domain, .operation = .delete, .key = .{ .kind = "vdoc", .key = "v-2" } }, null);
            defer a.free(del_wire);
            const prep_pat = try shard_codec.prepareSdkMutation(a, sschema, domain, "v508-pat", pat_wire, 1 << 20);
            defer a.free(prep_pat.body_owned);
            const prep_rep = try shard_codec.prepareSdkMutation(a, sschema, domain, "v508-rep", rep_wire, 1 << 20);
            defer a.free(prep_rep.body_owned);
            const prep_del = try shard_codec.prepareSdkMutation(a, sschema, domain, "v508-del", del_wire, 1 << 20);
            defer a.free(prep_del.body_owned);
            const delta_batch = try shard_state.encodeBatch(a, shard_id, &.{ prep_pat.item, prep_rep.item, prep_del.item });
            defer delta_batch.release();
            outcomes.clearRetainingCapacity();
            try w.applyCommitted(a, idx, 1, idx * 1000, delta_batch.bytes(), &outcomes, null);

            // Force multi-part merge/compaction (>4 live parts triggers geometric vector merge!)
            // and encrypted BRIMAGE7 checkpoint, all under `max_anon_map_bytes = 1`.
            const parts_before_compact = w.indexer.current.native().livePartCount();
            try std.testing.expect(parts_before_compact > 4);
            try w.compactPartsOnline();
            try std.testing.expect(w.indexer.current.native().livePartCount() < parts_before_compact);
            _ = try w.checkpoint(null);
            try std.testing.expectEqual(@as(usize, 0), enc.mapped_anon_bytes.load(.acquire));
            try std.testing.expect(enc.cache_hits.load(.monotonic) > 0);
        }

        // 2. Cold restart from encrypted `BRIMAGE7` with `max_anon_map_bytes = 1`:
        //    verify dense HNSW (scalar8), binary HNSW, sparse IDF, MUVERA multi_dense, and hybrid RRF!
        {
            const w2 = try ShardWorker.openWithProvidersOpts(
                data_env,
                native_env,
                shard_dir.dir,
                domain,
                shard_id,
                0,
                std.math.maxInt(u64),
                boot,
                sschema,
                &.{},
                lane_limits,
                64 * 1024,
                .{ .cipher_handle = ch },
            );
            defer w2.destroy();
            try std.testing.expect(w2.adopted_restart_image);
            try std.testing.expectEqual(@as(u64, 35), w2.indexer.current.statistics().documents);
            try std.testing.expectEqual(@as(usize, 0), enc.mapped_anon_bytes.load(.acquire));

            var meta = meta_state.MetaState.init(a);
            defer meta.deinit();
            const voters = [_]t.NodeId{1};
            const p1 = try meta_state.encodeCommand(a, .{ .put_placement = .{ .shard_id = shard_id, .kind = "vdoc", .range_first = 0, .range_last = std.math.maxInt(u64), .voters = &voters, .epoch = 1 } });
            defer p1.release();
            try meta.apply(1, 1, p1.bytes());

            var clock: hlc.Clock = .{ .io = raw_io };
            var router = hlc_snapshot.SnapshotRouter.init(a, 1, &clock);
            defer router.deinit();
            try router.observeClosed(shard_id, w2.currentClosedTs());

            const handles = [_]hlc_query_types.ShardHandle{w2.shardHandle()};
            const senv = hlc_query_types.ExecutionEnv{ .router = &router, .meta = &meta, .local_shards = &handles };

            // 2a. Dense HNSW (scalar8)
            var r_dense = try hlc_query.executeSearch(a, senv, .{
                .kinds = &.{"vdoc"},
                .mode = .nrt,
                .query = .match_all,
                .vector = .{ .field = "emb", .scoring = .{ .nearest = .{ .dense = &.{ 1.0, 0.0, 0.0, 0.0 } } } },
                .limit = 5,
            });
            defer r_dense.deinit();
            try std.testing.expect(r_dense.hits.len >= 1);
            try std.testing.expectEqualStrings("v-0", r_dense.hits[0].key);

            // 2b. Dense HNSW (binary)
            var r_bin = try hlc_query.executeSearch(a, senv, .{
                .kinds = &.{"vdoc"},
                .mode = .nrt,
                .query = .match_all,
                .vector = .{ .field = "emb_bin", .scoring = .{ .nearest = .{ .dense = &.{ 1.0, 1.0, 1.0, 1.0 } } } },
                .limit = 5,
            });
            defer r_bin.deinit();
            try std.testing.expect(r_bin.hits.len >= 1);
            try std.testing.expectEqualStrings("v-0", r_bin.hits[0].key);

            // 2c. Sparse IDF
            var r_sparse = try hlc_query.executeSearch(a, senv, .{
                .kinds = &.{"vdoc"},
                .mode = .nrt,
                .query = .match_all,
                .vector = .{ .field = "sp", .scoring = .{ .nearest = .{ .sparse = .{ .indices = &.{1}, .values = &.{1.0} } } } },
                .limit = 5,
            });
            defer r_sparse.deinit();
            try std.testing.expect(r_sparse.hits.len >= 1);
            try std.testing.expectEqualStrings("v-0", r_sparse.hits[0].key);

            // 2d. MUVERA multi_dense + MaxSim exact rescore
            var r_muvera = try hlc_query.executeSearch(a, senv, .{
                .kinds = &.{"vdoc"},
                .mode = .nrt,
                .query = .match_all,
                .vector = .{ .field = "colbert", .scoring = .{ .nearest = .{ .multi_dense = .{ .rows = 2, .values = &.{ 1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 1.0, 0.0 } } } } },
                .limit = 5,
            });
            defer r_muvera.deinit();
            try std.testing.expect(r_muvera.hits.len >= 1);
            try std.testing.expectEqualStrings("v-0", r_muvera.hits[0].key);
            for (r_muvera.hits) |h| try std.testing.expect(!std.mem.eql(u8, h.key, "v-2"));

            // 2e. Hybrid RRF (lexical + MUVERA multi_dense) + COW patched numeric filter (`rank=9999`) + COW `.strcol` sort (`tag`)
            var r_hybrid = try hlc_query.executeSearch(a, senv, .{
                .kinds = &.{"vdoc"},
                .mode = .nrt,
                .query = .{ .plan = .{ .nodes = &.{.{ .numeric_range = .{
                    .field = "rank",
                    .min = .{ .u64 = 9999 },
                    .max = .{ .u64 = 9999 },
                } }}, .root = 0 } },
                .analytics = .{
                    .fields = &.{.{ .name = "tag", .kind = .string }},
                    .order = &.{.{ .key = .{ .value = .{ .field = 0 } }, .desc = true }},
                },
                .window = .{
                    .branches = &.{
                        .{ .source = .{ .lexical = .{ .nodes = &.{.{ .term = .{ .field = "title", .value = "muvera" } }}, .root = 0 } }, .size = 5 },
                        .{ .source = .{ .vector = .{ .field = "colbert", .scoring = .{ .nearest = .{ .multi_dense = .{ .rows = 1, .values = &.{ 1.0, 0.0, 0.0, 0.0 } } } } } }, .size = 5 },
                    },
                    .fusion = .{ .rrf = 60.0 },
                    .size = 5,
                },
                .limit = 5,
            });
            defer r_hybrid.deinit();
            try std.testing.expectEqual(@as(usize, 1), r_hybrid.hits.len);
            try std.testing.expectEqualStrings("v-0", r_hybrid.hits[0].key);

            try std.testing.expectEqual(@as(usize, 0), enc.mapped_anon_bytes.load(.acquire));
            try std.testing.expect(enc.cache_hits.load(.monotonic) > 0);
        }
    }
}

test "ZS-355 ShardWorker create-delete churn bounds ShardState RAM, shard.ckpt, and derived LSM .entities/.sources/.reverse disk" {
    const a = std.testing.allocator;
    const io = std.testing.io;

    const raw_root = try envs.Environment.create(a, io, null);
    defer raw_root.destroy() catch unreachable;
    const env = try budget.Budget.createEnvironment(raw_root, 128 * 1024 * 1024);
    defer env.destroy() catch unreachable;

    var raw_schema = model_schema.Schema.init(a);
    defer raw_schema.deinit();
    _ = try raw_schema.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true });
    const sschema = try Schema.create(env, "node", &raw_schema, &.{
        .{ .name = "parent", .target_kind = "node" },
    });
    defer sschema.release();

    var shard_dir = std.testing.tmpDir(.{});
    defer shard_dir.cleanup();

    const domain: [16]u8 = @splat(0x55);
    const boot: [16]u8 = @splat(0x66);
    const lane_limits = LaneLimits{ .heap = 32 * 1024 * 1024, .disk = 32 * 1024 * 1024, .mapping = 32 * 1024 * 1024 };

    const w = try ShardWorker.open(env, env, shard_dir.dir, domain, 801, 0, std.math.maxInt(u64), boot, sschema, lane_limits, 64 * 1024);
    defer w.destroy();

    var outcomes: std.ArrayList(shard_state.ItemOutcome) = .empty;
    defer outcomes.deinit(a);

    // Keep 1 permanent root entity alive so we test BOTH steady-state live+churn AND full drain.
    const put_root = try encodeTestMutation(a, .{ .domain = domain, .operation = .put, .key = .{ .kind = "node", .key = "root" } }, "{\"fields\":{\"title\":\"permanent anchor\"}}");
    defer a.free(put_root);
    const prep_root = try shard_codec.prepareSdkMutation(a, sschema, domain, "req-root", put_root, 1 << 20);
    defer a.free(prep_root.body_owned);
    const b_root = try shard_state.encodeBatch(a, 801, &.{prep_root.item});
    defer b_root.release();
    try w.applyCommitted(a, 1, 1, 1000, b_root.bytes(), &outcomes, null);
    _ = try w.checkpoint(null);

    var idx: u64 = 2;
    var ckpt_bytes_round1: u64 = 0;
    var ent_disk_records_round1: u64 = 0;

    // Run 6 waves of inserting 80 distinct entities (with same-shard `parent -> root` edges),
    // checkpointing so disk runs exist, then deleting all 80 entities and checkpointing again!
    for (0..6) |wave| {
        for (0..80) |i| {
            var kbuf: [32]u8 = undefined;
            const key = std.fmt.bufPrint(&kbuf, "w{d}-k{d:0>3}", .{ wave, i }) catch unreachable;
            const body = "{\"fields\":{\"title\":\"ephemeral churn payload\"},\"references\":{\"parent\":[{\"kind\":\"node\",\"key\":\"root\"}]}}";
            const wire = try encodeTestMutation(a, .{ .domain = domain, .operation = .put, .key = .{ .kind = "node", .key = key } }, body);
            defer a.free(wire);
            var rbuf: [32]u8 = undefined;
            const rid = std.fmt.bufPrint(&rbuf, "put-{d}-{d}", .{ wave, i }) catch unreachable;
            const prep = try shard_codec.prepareSdkMutation(a, sschema, domain, rid, wire, 1 << 20);
            defer a.free(prep.body_owned);
            const batch = try shard_state.encodeBatch(a, 801, &.{prep.item});
            defer batch.release();
            outcomes.clearRetainingCapacity();
            try w.applyCommitted(a, idx, 1, idx * 1000, batch.bytes(), &outcomes, null);
            idx += 1;
        }
        _ = try w.checkpoint(null);
        try std.testing.expectEqual(@as(u64, 81), w.engine.state.live_count);

        for (0..80) |i| {
            var kbuf: [32]u8 = undefined;
            const key = std.fmt.bufPrint(&kbuf, "w{d}-k{d:0>3}", .{ wave, i }) catch unreachable;
            const wire = try encodeTestMutation(a, .{ .domain = domain, .operation = .delete, .key = .{ .kind = "node", .key = key } }, null);
            defer a.free(wire);
            var rbuf: [32]u8 = undefined;
            const rid = std.fmt.bufPrint(&rbuf, "del-{d}-{d}", .{ wave, i }) catch unreachable;
            const prep = try shard_codec.prepareSdkMutation(a, sschema, domain, rid, wire, 1 << 20);
            defer a.free(prep.body_owned);
            const batch = try shard_state.encodeBatch(a, 801, &.{prep.item});
            defer batch.release();
            outcomes.clearRetainingCapacity();
            try w.applyCommitted(a, idx, 1, idx * 1000, batch.bytes(), &outcomes, null);
            idx += 1;
        }
        _ = try w.checkpoint(null);

        // After every delete wave: ShardState retains ONLY `root` (0 tombstones in RAM!).
        try std.testing.expectEqual(@as(u64, 1), w.engine.state.live_count);
        try std.testing.expectEqual(@as(usize, 1), w.engine.state.entities.count());

        const ent_recs: u64 = if (w.indexer.current.entities().keys.disk_runs) |r| r.physicalRecords() else 0;
        const src_recs: u64 = if (w.indexer.current.relations().sources.disk_runs) |r| r.physicalRecords() else 0;
        const rev_recs: u64 = if (w.indexer.current.relations().reverse.disk_runs) |r| r.physicalRecords() else 0;
        const ckpt_st = try shard_dir.dir.statFile(io, "shard.ckpt", .{});

        if (wave == 1) {
            ckpt_bytes_round1 = ckpt_st.size;
            ent_disk_records_round1 = ent_recs;
        }
        // Derived LSM maps MUST drop deleted `.entities`, `.sources`, and `.reverse` tombstones!
        try std.testing.expect(ent_recs <= 2);
        try std.testing.expect(src_recs <= 2);
        try std.testing.expect(rev_recs <= 2);
    }

    // Delete the last live doc `root` too -> ALL maps drop to 0 live docs and 0 retained tombstones!
    {
        const del_root = try encodeTestMutation(a, .{ .domain = domain, .operation = .delete, .key = .{ .kind = "node", .key = "root" } }, null);
        defer a.free(del_root);
        const prep = try shard_codec.prepareSdkMutation(a, sschema, domain, "del-root", del_root, 1 << 20);
        defer a.free(prep.body_owned);
        const batch = try shard_state.encodeBatch(a, 801, &.{prep.item});
        defer batch.release();
        outcomes.clearRetainingCapacity();
        try w.applyCommitted(a, idx, 1, idx * 1000, batch.bytes(), &outcomes, null);
        _ = try w.checkpoint(null);

        try std.testing.expectEqual(@as(u64, 0), w.engine.state.live_count);
        try std.testing.expectEqual(@as(usize, 0), w.engine.state.entities.count());
        const ent_recs: u64 = if (w.indexer.current.entities().keys.disk_runs) |r| r.physicalRecords() else 0;
        try std.testing.expectEqual(@as(u64, 0), ent_recs);
        try std.testing.expect(ent_disk_records_round1 <= 2);
        try std.testing.expect(ckpt_bytes_round1 > 0);
    }
}

test "ZS-357 ShardWorker lightweight O(1) rebind preserves Native parts + BRIMAGE7 reopen and off-lock chunked SCHV" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    const domain: [16]u8 = @splat(0x7A);

    const root_env = try envs.Environment.create(a, io, null);
    defer root_env.destroy() catch unreachable;
    const mem_env = try budget.Budget.createEnvironment(root_env, 64 * 1024 * 1024);
    defer mem_env.destroy() catch unreachable;

    var shard_dir = std.testing.tmpDir(.{});
    defer shard_dir.cleanup();

    var m1 = model_schema.Schema.init(a);
    defer m1.deinit();
    _ = try m1.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true });
    const rels_v1 = [_]source_schema.Reference{.{ .name = "rel", .target_kind = "author" }};
    const s1 = try source_schema.Schema.createWithOptions(mem_env, "doc", &m1, &rels_v1, .{ .default_ttl_ms = 0 });
    defer s1.release();

    // Lightweight v2: toggle `user_stored` on `.text`, change `default_ttl_ms`, widen `rel`, add `extra_rel`.
    var m2 = model_schema.Schema.init(a);
    defer m2.deinit();
    _ = try m2.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = false });
    const rels_v2 = [_]source_schema.Reference{
        .{ .name = "extra_rel", .target_kind = "tag" },
        .{ .name = "rel", .target_kind = null },
    };
    const s2 = try source_schema.Schema.createWithOptions(mem_env, "doc", &m2, &rels_v2, .{ .default_ttl_ms = 60_000 });
    defer s2.release();

    var def_lw = try schema_def.Definition.create(a, s1, s2, .{
        .fields = &.{.{ .target = "title", .source = "title", .missing = .absent }},
        .relations = &.{
            .{ .target = "extra_rel", .source = null },
            .{ .target = "rel", .source = "rel" },
        },
    });
    defer def_lw.deinit();
    try std.testing.expectEqual(schema_def.EvolutionMode.lightweight, def_lw.evolutionMode());

    // Full-rebuild v3: add new field `tier` with default `"gold"`.
    var m3 = model_schema.Schema.init(a);
    defer m3.deinit();
    _ = try m3.addField(.{ .name = "tier", .type = .string, .indexed = true, .stored = true, .fast = true });
    _ = try m3.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = false });
    const s3 = try source_schema.Schema.createWithOptions(mem_env, "doc", &m3, &rels_v2, .{ .default_ttl_ms = 60_000 });
    defer s3.release();
    const def_tier = [_][]const u8{"gold"};
    var def_full = try schema_def.Definition.create(a, s2, s3, .{
        .fields = &.{
            .{ .target = "tier", .source = null, .missing = .{ .value = &def_tier } },
            .{ .target = "title", .source = "title", .missing = .absent },
        },
        .relations = &.{
            .{ .target = "extra_rel", .source = "extra_rel" },
            .{ .target = "rel", .source = "rel" },
        },
    });
    defer def_full.deinit();
    try std.testing.expectEqual(schema_def.EvolutionMode.full_rebuild, def_full.evolutionMode());

    const lane_limits = LaneLimits{ .heap = 16 * 1024 * 1024, .disk = 32 * 1024 * 1024, .mapping = 32 * 1024 * 1024 };
    var idx: u64 = 1;

    // 1. Insert 15 docs under s1 and save checkpoint so disk-backed RunMaps exist with s1.fingerprint.
    {
        const w = try ShardWorker.open(mem_env, mem_env, shard_dir.dir, domain, 901, 0, std.math.maxInt(u64), @splat(0x31), s1, lane_limits, 64 * 1024);
        defer w.destroy();

        var outcomes: std.ArrayList(ItemOutcome) = .empty;
        defer outcomes.deinit(a);
        for (0..15) |i| {
            var kbuf: [32]u8 = undefined;
            const key = std.fmt.bufPrint(&kbuf, "k-{d:0>2}", .{i}) catch unreachable;
            const wire = try encodeTestMutation(a, .{ .domain = domain, .operation = .put, .key = .{ .kind = "doc", .key = key } }, "{\"fields\":{\"title\":\"lightweight test\"}}");
            defer a.free(wire);
            var rbuf: [32]u8 = undefined;
            const rid = std.fmt.bufPrint(&rbuf, "put-{d}", .{i}) catch unreachable;
            const prep = try shard_codec.prepareSdkMutation(a, s1, domain, rid, wire, 1 << 20);
            defer a.free(prep.body_owned);
            const batch = try shard_state.encodeBatch(a, 901, &.{prep.item});
            defer batch.release();
            outcomes.clearRetainingCapacity();
            try w.applyCommitted(a, idx, 1, idx * 1000, batch.bytes(), &outcomes, null);
            idx += 1;
        }
        _ = try w.checkpoint(null);

        // Capture Core Native Part IDs and pre-evolution HLC timestamp BEFORE lightweight BRSHDSCH.
        var before_parts: std.ArrayList([32]u8) = .empty;
        defer before_parts.deinit(a);
        var pit_before = w.indexer.current.native().iterator();
        while (pit_before.next()) |p| try before_parts.append(a, p.id);
        try std.testing.expect(before_parts.items.len > 0);
        const pre_ts = w.currentClosedTs();

        // O(1) lightweight validation and BRSHDSCH cutover!
        var lw_chk = try w.validateSchemaChangeChunk(a, &def_lw, "", 0, 0, 1, 1);
        defer lw_chk.deinit(a);
        try std.testing.expect(lw_chk.done);

        const sch_lw = try shard_codec.encodeSchemaChange(a, 901, def_lw.bytes);
        defer sch_lw.release();
        outcomes.clearRetainingCapacity();
        try w.applyCommitted(a, idx, 1, idx * 1000, sch_lw.bytes(), &outcomes, null);
        idx += 1;

        try std.testing.expectEqual(@as(u64, 1), w.lightweight_schema_exchanges.load(.acquire));
        try std.testing.expectEqual(@as(u64, 0), w.full_schema_exchanges.load(.acquire));
        try std.testing.expectEqual(ShardWorker.SchemaApplyStatus.applied, w.schemaApplyStatus(s2.fingerprint));

        // Core Native Part IDs MUST be 100% identical (ZERO Core rebuild)!
        var after_parts: std.ArrayList([32]u8) = .empty;
        defer after_parts.deinit(a);
        var pit_after = w.indexer.current.native().iterator();
        while (pit_after.next()) |p| try after_parts.append(a, p.id);
        try std.testing.expectEqual(before_parts.items.len, after_parts.items.len);
        for (before_parts.items, after_parts.items) |bp, ap| {
            try std.testing.expectEqualSlices(u8, &bp, &ap);
        }
        // Pre-schema read_ts MUST strictly return `.stale` (StaleSnapshot / StalePage contract)!
        try std.testing.expect(w.engine.snapshotAt(pre_ts) == .stale);

        // Save checkpoint: search.zig MUST re-stamp disk-backed RunMaps with s2.fingerprint!
        _ = try w.checkpoint(null);
    }

    // 2. Reopen with Warm Restart under s2: MUST adopt BRIMAGE7 cleanly without cold rebuild!
    {
        const w = try ShardWorker.open(mem_env, mem_env, shard_dir.dir, domain, 901, 0, std.math.maxInt(u64), @splat(0x32), s2, lane_limits, 64 * 1024);
        defer w.destroy();
        try std.testing.expect(w.adopted_restart_image);
        try std.testing.expectEqual(@as(u64, 15), w.engine.state.live_count);
        try std.testing.expectEqual(@as(u64, 60_000), w.schema.default_ttl_ms);

        // Test off-lock chunked `validateSchemaChangeChunk` with max_docs = 3 -> >= 5 chunks!
        var cursor: []u8 = &.{};
        defer if (cursor.len != 0) a.free(cursor);
        var chunk_count: usize = 0;
        var first_applied: u64 = 0;
        var first_hlc: u64 = 0;
        while (true) {
            var res = try w.validateSchemaChangeChunk(a, &def_full, cursor, 0, 0, 3, 0);
            errdefer res.deinit(a);
            if (chunk_count == 0) {
                first_applied = res.snap_applied;
                first_hlc = res.snap_hlc;
            }
            chunk_count += 1;
            if (cursor.len != 0) {
                a.free(cursor);
                cursor = &.{};
            }
            if (res.done) {
                res.deinit(a);
                break;
            }
            cursor = res.next_cursor;
        }
        try std.testing.expect(chunk_count >= 5);

        // Phase 1b zero-delta skip when applied_index unchanged finishes in 1 call!
        var skip_res = try w.validateSchemaChangeChunk(a, &def_full, "", first_applied, first_hlc, 1, 0);
        defer skip_res.deinit(a);
        try std.testing.expect(skip_res.done);

        // Insert 1 new doc (`k-15`), verify Phase 1b delta validation checks it cleanly!
        var outcomes: std.ArrayList(ItemOutcome) = .empty;
        defer outcomes.deinit(a);
        {
            const wire = try encodeTestMutation(a, .{ .domain = domain, .operation = .put, .key = .{ .kind = "doc", .key = "k-15" } }, "{\"fields\":{\"title\":\"delta doc\"}}");
            defer a.free(wire);
            const prep = try shard_codec.prepareSdkMutation(a, s2, domain, "put-15", wire, 1 << 20);
            defer a.free(prep.body_owned);
            const batch = try shard_state.encodeBatch(a, 901, &.{prep.item});
            defer batch.release();
            try w.applyCommitted(a, idx, 1, idx * 1000, batch.bytes(), &outcomes, null);
            idx += 1;
        }
        var delta_res = try w.validateSchemaChangeChunk(a, &def_full, "", first_applied, first_hlc, 3, 0);
        defer delta_res.deinit(a);
        try std.testing.expect(delta_res.done);

        // Verify failing `validateSchemaChangeChunk` (`missing = .fail`) releases `snap_gen`
        // and unpins `body_gate` exactly once (zero double-release UAF / pin underflow).
        {
            var m_fail = model_schema.Schema.init(a);
            defer m_fail.deinit();
            _ = try m_fail.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = false });
            _ = try m_fail.addField(.{ .name = "required_tag", .type = .string, .indexed = true, .stored = true });
            const s_fail = try source_schema.Schema.createWithOptions(mem_env, "doc", &m_fail, &rels_v2, .{ .default_ttl_ms = 60_000 });
            defer s_fail.release();
            var def_fail = try schema_def.Definition.create(a, s2, s_fail, .{
                .fields = &.{
                    .{ .target = "required_tag", .source = null, .missing = .fail },
                    .{ .target = "title", .source = "title", .missing = .absent },
                },
                .relations = &.{
                    .{ .target = "extra_rel", .source = "extra_rel" },
                    .{ .target = "rel", .source = "rel" },
                },
            });
            defer def_fail.deinit();
            try std.testing.expectError(
                error.InvalidSchemaTransform,
                w.validateSchemaChangeChunk(a, &def_fail, "", 0, 0, 3, 0),
            );
            try std.testing.expectEqual(@as(usize, 0), w.body_gate.snapshot_pins.load(.acquire));
        }

        // Apply `.full_rebuild` BRSHDSCH via streaming off-snapshot SchemaRebuildSession!
        const sch_full = try shard_codec.encodeSchemaChange(a, 901, def_full.bytes);
        defer sch_full.release();
        outcomes.clearRetainingCapacity();
        try w.applyCommitted(a, idx, 1, idx * 1000, sch_full.bytes(), &outcomes, null);
        try std.testing.expectEqual(@as(u64, 1), w.full_schema_exchanges.load(.acquire));
        try std.testing.expectEqual(@as(u64, 16), w.indexer.current.statistics().documents);
        const raw15 = (try w.engine.readBody(a, "k-15")).?;
        defer a.free(raw15);
        var dec15 = try shard_codec.decodeCanonicalEntity(a, raw15);
        defer dec15.deinit();
        var saw_tier = false;
        for (dec15.fields) |f| {
            if (std.mem.eql(u8, f.name, "tier") and f.values.len == 1 and std.mem.eql(u8, f.values[0], "gold")) saw_tier = true;
        }
        try std.testing.expect(saw_tier);
        _ = try w.checkpoint(null);
    }
}

test "ZS-366 cross-kind want_source_kind=null TTL exclusion preserves other-kind same-key source and ignores delayed pre-merge local BRSHDREV" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    const key_dict = @import("../read/key_dict.zig");

    var shard_dir = std.testing.tmpDir(.{});
    defer shard_dir.cleanup();
    const root_env = try envs.Environment.create(a, io, null);
    defer root_env.destroy() catch unreachable;
    const mem_env = try @import("../../runtime/budget.zig").Budget.createEnvironment(root_env, 64 * 1024 * 1024);
    defer mem_env.destroy() catch unreachable;

    const domain: [16]u8 = @splat(0x66);
    var m = model_schema.Schema.init(a);
    defer m.deinit();
    _ = try m.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true });
    const rels = [_]source_schema.Reference{.{ .name = "parent", .target_kind = null }};
    const sch = try source_schema.Schema.create(mem_env, "node", &m, &rels);
    defer sch.release();

    const lane_limits = LaneLimits{ .heap = 16 * 1024 * 1024, .disk = 32 * 1024 * 1024, .mapping = 32 * 1024 * 1024 };
    const w = try ShardWorker.open(mem_env, mem_env, shard_dir.dir, domain, 966, 0, std.math.maxInt(u64), @splat(0x66), sch, lane_limits, 64 * 1024);
    defer w.destroy();

    var outcomes: std.ArrayList(ItemOutcome) = .empty;
    defer outcomes.deinit(a);

    // 1. Insert live target ("node", "t1") and expiring local source ("node", "shared-key") -> parent ("node", "t1") with TTL expiring at 5000ms.
    {
        const w_t1 = try encodeTestMutation(a, .{ .domain = domain, .operation = .put, .key = .{ .kind = "node", .key = "t1" } }, "{\"fields\":{\"title\":\"target\"}}");
        defer a.free(w_t1);
        const p_t1 = try shard_codec.prepareSdkMutation(a, sch, domain, "put-t1", w_t1, 1 << 20);
        defer a.free(p_t1.body_owned);
        const b1 = try shard_state.encodeBatch(a, 966, &.{p_t1.item});
        defer b1.release();
        try w.applyCommitted(a, 1, 1, 1000, b1.bytes(), &outcomes, null);
    }
    {
        const w_s1 = try encodeTestMutation(a, .{
            .domain = domain,
            .operation = .put,
            .key = .{ .kind = "node", .key = "shared-key" },
        }, "{\"fields\":{\"title\":\"expiring-local\"},\"references\":{\"parent\":[{\"kind\":\"node\",\"key\":\"t1\"}]}}");
        defer a.free(w_s1);
        var p_s1 = try shard_codec.prepareSdkMutation(a, sch, domain, "put-s1", w_s1, 1 << 20);
        defer a.free(p_s1.body_owned);
        p_s1.item.ttl_mode = .expires_at_ms;
        p_s1.item.ttl_value_ms = 5_000;
        const b2 = try shard_state.encodeBatch(a, 966, &.{p_s1.item});
        defer b2.release();
        outcomes.clearRetainingCapacity();
        try w.applyCommitted(a, 2, 1, 2000, b2.bytes(), &outcomes, null);
    }

    // 2. Deliver a live cross-kind incoming reverse edge from ("external", "shared-key") -> ("node", "t1").
    {
        const ext_edge = IncomingReverseEdge{
            .field = "parent",
            .target_key = "t1",
            .source_kind = "external",
            .source_key = "shared-key",
            .source_incarnation = @splat(0x22),
            .source_revision = @splat(0x33),
            .source_hlc = 3000,
            .source_index = 1,
            .source_alive = true,
            .present = true,
        };
        const rbuf = try shard_codec.encodeReverseBatch(a, 966, &.{ext_edge});
        defer rbuf.release();
        outcomes.clearRetainingCapacity();
        try w.applyCommitted(a, 3, 1, 3000, rbuf.bytes(), &outcomes, null);
    }

    // 3. Verify S06#7: a delayed pre-merge `BRSHDREV` deleting local source ("node", "shared-key")
    //    MUST be ignored because this shard owns ("node", "shared-key") locally!
    {
        const delayed_local_del = IncomingReverseEdge{
            .field = "parent",
            .target_key = "t1",
            .source_kind = "node",
            .source_key = "shared-key",
            .source_incarnation = @splat(0x99),
            .source_revision = @splat(0x88),
            .source_hlc = 999_999,
            .source_index = 99,
            .source_alive = false,
            .present = false,
        };
        const rbuf = try shard_codec.encodeReverseBatch(a, 966, &.{delayed_local_del});
        defer rbuf.release();
        outcomes.clearRetainingCapacity();
        try w.applyCommitted(a, 4, 1, 4000, rbuf.bytes(), &outcomes, null);
    }

    const verifyAt = struct {
        fn check(alloc: std.mem.Allocator, gen: *const @import("../read/generation.zig").Generation) !void {
            var arena = std.heap.ArenaAllocator.init(alloc);
            defer arena.deinit();
            const aa = arena.allocator();
            const t1_id = key_dict.stableKeyId("node", "t1");

            // Before expiry (eval_ms = 4000): BOTH ("node", "shared-key") (NOT clobbered by delayed BRSHDREV!)
            // and ("external", "shared-key") are live -> count == 2 for `want_source_kind == null`!
            const live_local = try gen.collectLiveIncomingSourcesWithSipAt("parent", "node", &.{"t1"}, null, 4_000, aa, aa);
            try std.testing.expectEqual(@as(usize, 1), live_local.len);
            try std.testing.expectEqualStrings("shared-key", live_local[0]);
            const live_all = try gen.collectLiveIncomingSourcesWithSipAt("parent", null, &.{"t1"}, null, 4_000, aa, aa);
            try std.testing.expectEqual(@as(usize, 2), live_all.len);

            // After expiry (eval_ms = 10_000): ("node", "shared-key") expired, BUT ("external", "shared-key")
            // MUST still be returned across ALL `want_source_kind == null` paths!
            const after_all_none = try gen.collectLiveIncomingSourcesWithSipAt("parent", null, null, null, 10_000, aa, aa);
            try std.testing.expectEqual(@as(usize, 1), after_all_none.len);
            try std.testing.expectEqualStrings("shared-key", after_all_none[0]);

            const after_all_keys = try gen.collectLiveIncomingSourcesWithSipAt("parent", null, &.{"t1"}, null, 10_000, aa, aa);
            try std.testing.expectEqual(@as(usize, 1), after_all_keys.len);
            try std.testing.expectEqualStrings("shared-key", after_all_keys[0]);

            const after_all_ids = try gen.collectLiveIncomingSourcesByStableIdsWithSipAt("parent", null, &.{t1_id}, null, 10_000, aa, aa);
            try std.testing.expectEqual(@as(usize, 1), after_all_ids.len);
            try std.testing.expectEqualStrings("shared-key", after_all_ids[0]);

            // Meanwhile `want_source_kind = "node"` MUST exclude expired ("node", "shared-key")!
            const after_node_only = try gen.collectLiveIncomingSourcesWithSipAt("parent", "node", &.{"t1"}, null, 10_000, aa, aa);
            try std.testing.expectEqual(@as(usize, 0), after_node_only.len);
        }
    }.check;

    // Verify BEFORE checkpoint (pure-RAM fallback path without DenseReverse CSR).
    try verifyAt(a, w.indexer.current);

    // Checkpoint (builds disk-backed DenseReverse CSR!) and verify AGAIN on the CSR path!
    _ = try w.checkpoint(null);
    try std.testing.expect((try w.indexer.current.denseReverse()) != null);
    try verifyAt(a, w.indexer.current);
}

test "ZS-358: BRSHDPRG watermark floor blocks delayed pre-resync BRSHDREV across restart and BRPAT001 add vs clear" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    const ids = @import("../source/identity.zig");

    // 1. Verify `anyBodyTarget` inspects `BRPAT001` reference adds (`present=true`) while exempting clears (`present=false`).
    {
        const pat_clear = try shard_codec.encodePatchBody(a, &.{}, &.{.{
            .field = "in_category",
            .target = .{ .kind = "cat", .key = "c1" },
            .present = false,
        }});
        defer a.free(pat_clear);
        const pat_add = try shard_codec.encodePatchBody(a, &.{}, &.{.{
            .field = "in_category",
            .target = .{ .kind = "cat", .key = "c1" },
            .present = true,
        }});
        defer a.free(pat_add);
        const Match = struct {
            fn f(_: void, tgt: ids.EntityKey) bool {
                return std.mem.eql(u8, tgt.kind, "cat") and std.mem.eql(u8, tgt.key, "c1");
            }
        };
        try std.testing.expect(!shard_codec.anyBodyTarget(pat_clear, {}, Match.f));
        try std.testing.expect(shard_codec.anyBodyTarget(pat_add, {}, Match.f));
    }

    // 2. Commit watermark `BRSHDPRG` on target shard 958, checkpoint + reopen from disk,
    //    then deliver a delayed pre-resync `BRSHDREV` for an entity never seen before on 958:
    //    MUST be rejected (no ghost resurrection!), while a newer edge MUST apply cleanly!
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const root_env = try envs.Environment.create(a, io, null);
    defer root_env.destroy() catch unreachable;
    const env = try budget.Budget.createEnvironment(root_env, 64 * 1024 * 1024);
    defer env.destroy() catch unreachable;

    var raw_schema = model_schema.Schema.init(a);
    defer raw_schema.deinit();
    _ = try raw_schema.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true });
    const schema = try source_schema.Schema.create(env, "cat", &raw_schema, &.{});
    defer schema.release();

    const domain: [16]u8 = @splat(0x58);
    const lane_limits = LaneLimits{ .heap = 16 * 1024 * 1024, .disk = 32 * 1024 * 1024, .mapping = 32 * 1024 * 1024 };

    {
        const w = try ShardWorker.open(env, env, tmp.dir, domain, 958, 0, std.math.maxInt(u64), @splat(0x58), schema, lane_limits, 64 * 1024);
        defer w.destroy();

        var outcomes: std.ArrayList(shard_state.ItemOutcome) = .empty;
        defer outcomes.deinit(a);

        // Seed live target `("cat", "c1")` so incoming reverse joins match a live target.
        const w_c1 = try encodeTestMutation(a, .{ .domain = domain, .operation = .put, .key = .{ .kind = "cat", .key = "c1" } }, "{\"fields\":{\"title\":\"target\"}}");
        defer a.free(w_c1);
        const p_c1 = try shard_codec.prepareSdkMutation(a, schema, domain, "put-c1", w_c1, 1 << 20);
        defer a.free(p_c1.body_owned);
        const b1 = try shard_state.encodeBatch(a, 958, &.{p_c1.item});
        defer b1.release();
        try w.applyCommitted(a, 1, 1, 550, b1.bytes(), &outcomes, null);
        outcomes.clearRetainingCapacity();

        // Commit watermark `BRSHDPRG` covering all `"art"` sources `< (hlc=500, idx=10)`.
        const prg = try shard_codec.encodePurgeReverseRangeBefore(a, 958, "art", 0, std.math.maxInt(u64), 500, 10);
        defer prg.release();
        try w.applyCommitted(a, 2, 1, 600, prg.bytes(), &outcomes, null);
        _ = try w.checkpoint(null);
    }

    // Reopen target shard 958 from disk (`BRSHARD4` checkpoint) and test delayed vs newer `BRSHDREV`.
    {
        const w = try ShardWorker.open(env, env, tmp.dir, domain, 958, 0, std.math.maxInt(u64), @splat(0x58), schema, lane_limits, 64 * 1024);
        defer w.destroy();

        var outcomes: std.ArrayList(shard_state.ItemOutcome) = .empty;
        defer outcomes.deinit(a);

        // Delayed pre-resync `PUT art:ghost -> c1` at `(400, 8) < (500, 10)`: MUST be dropped!
        const ghost_edge = IncomingReverseEdge{
            .field = "in_category",
            .target_key = "c1",
            .source_kind = "art",
            .source_key = "art-ghost",
            .source_incarnation = @splat(0x11),
            .source_revision = @splat(0x22),
            .source_hlc = 400,
            .source_index = 8,
            .source_alive = true,
            .present = true,
        };
        const r_ghost = try shard_codec.encodeReverseBatch(a, 958, &.{ghost_edge});
        defer r_ghost.release();
        try w.applyCommitted(a, 3, 1, 700, r_ghost.bytes(), &outcomes, null);

        // Newer `PUT art:live -> c1` at `(500, 11) > (500, 10)`: MUST be accepted!
        const live_edge = IncomingReverseEdge{
            .field = "in_category",
            .target_key = "c1",
            .source_kind = "art",
            .source_key = "art-live",
            .source_incarnation = @splat(0x33),
            .source_revision = @splat(0x44),
            .source_hlc = 500,
            .source_index = 11,
            .source_alive = true,
            .present = true,
        };
        const r_live = try shard_codec.encodeReverseBatch(a, 958, &.{live_edge});
        defer r_live.release();
        try w.applyCommitted(a, 4, 1, 800, r_live.bytes(), &outcomes, null);

        var arena = std.heap.ArenaAllocator.init(a);
        defer arena.deinit();
        const aa = arena.allocator();
        const sources = try w.indexer.current.collectLiveIncomingSourcesWithSipAt("in_category", "art", &.{"c1"}, null, 900, aa, aa);
        try std.testing.expectEqual(@as(usize, 1), sources.len);
        try std.testing.expectEqualStrings("art-live", sources[0]);
    }
}

test "ZS-468: deterministic per-document analysis/token-graph errors reject cleanly with rejected_invalid_input without fencing shard or poisoning WAL replay" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    const domain: [16]u8 = @splat(0x68);
    const analysis = @import("wimble_kernel").analysis.analyzer;

    // Mock external tokenizer emulating `bmo-ko` (`BMO_DECOMPOUND_MIXED`):
    // emits a compound token graph (`position_length = 2`) whenever input contains "GRAPH_DOC",
    // and normal single-span tokens otherwise.
    const GraphStream = struct {
        input: []const u8,
        step: u8 = 0,
        is_graph: bool,

        fn next(ctx: *anyopaque, ts: *analysis.TokenStream) bool {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            if (self.is_graph) {
                switch (self.step) {
                    0 => {
                        self.step = 1;
                        ts.token = .{
                            .text = self.input,
                            .increment = 1,
                            .position_length = 2,
                            .start = 0,
                            .end = @intCast(self.input.len),
                            .exact_byte_offsets = true,
                        };
                        return true;
                    },
                    else => return false,
                }
            }
            if (self.step != 0 or self.input.len == 0) return false;
            self.step = 1;
            ts.token = .{
                .text = self.input,
                .increment = 1,
                .position_length = 1,
                .start = 0,
                .end = @intCast(self.input.len),
                .exact_byte_offsets = true,
            };
            return true;
        }

        fn endState(ctx: *anyopaque) analysis.StreamEndError!analysis.EndState {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            return .{ .offset = @intCast(self.input.len), .increment = 0 };
        }

        fn create(_: ?*anyopaque, arena: A, input: []const u8, _: ?analysis.TokenStream) analysis.AnalysisError!analysis.TokenStream {
            const st = try arena.create(@This());
            st.* = .{
                .input = input,
                .is_graph = std.mem.indexOf(u8, input, "GRAPH_DOC") != null,
            };
            return .{
                .ctx = st,
                .nextFn = next,
                .endFn = endState,
                .max_token_bytes = @max(input.len, 1),
            };
        }
    };

    const mock_provider = analysis.Provider{
        .spec = .{ .id = "mock-bmo-ko", .version = 1 },
        .factory = .{ .ctx = null, .createFn = GraphStream.create },
        .retainFn = struct {
            fn f(_: ?*anyopaque) void {}
        }.f,
        .releaseFn = struct {
            fn f(_: ?*anyopaque) void {}
        }.f,
    };

    const root_env = try envs.Environment.create(a, io, null);
    defer root_env.destroy() catch unreachable;
    const mem_env = try budget.Budget.createEnvironment(root_env, 64 * 1024 * 1024);
    defer mem_env.destroy() catch unreachable;

    var shard_dir1 = std.testing.tmpDir(.{});
    defer shard_dir1.cleanup();
    var shard_dir2 = std.testing.tmpDir(.{});
    defer shard_dir2.cleanup();

    var raw_schema = model_schema.Schema.init(a);
    defer raw_schema.deinit();
    try raw_schema.registerProvider(mock_provider);
    try raw_schema.registerAnalyzer(.{
        .name = "ko_graph",
        .chain = .{
            .tokenizer = .external,
            .external_tokenizer = .{ .id = "mock-bmo-ko", .version = 1 },
        },
    });
    // Default `index_graph.mode == .reject`: triggers `error.UnsupportedIndexTokenGraph` on "GRAPH_DOC"!
    _ = try raw_schema.addField(.{
        .name = "body",
        .type = .text,
        .indexed = true,
        .stored = true,
        .analyzer = "ko_graph",
    });

    const sschema = try source_schema.Schema.create(mem_env, "ko_doc", &raw_schema, &.{});
    defer sschema.release();
    try std.testing.expect(sschema.hasExternalOrGraphText());

    const lane_limits = LaneLimits{ .heap = 16 * 1024 * 1024, .disk = 32 * 1024 * 1024, .mapping = 32 * 1024 * 1024 };

    // Build all 5 committed batches once so we can verify both live apply AND clean WAL replay!
    const w_d1 = try encodeTestMutation(a, .{ .domain = domain, .operation = .put, .key = .{ .kind = "ko_doc", .key = "d1" } }, "{\"fields\":{\"body\":\"hello\"}}");
    defer a.free(w_d1);
    const p_d1 = try shard_codec.prepareSdkMutation(a, sschema, domain, "req-d1", w_d1, 1 << 20);
    defer a.free(p_d1.body_owned);
    const b1 = try shard_state.encodeBatch(a, 101, &.{p_d1.item});
    defer b1.release();

    const w_bad = try encodeTestMutation(a, .{ .domain = domain, .operation = .put, .key = .{ .kind = "ko_doc", .key = "d2-bad" } }, "{\"fields\":{\"body\":\"GRAPH_DOC\"}}");
    defer a.free(w_bad);
    const p_bad = try shard_codec.prepareSdkMutation(a, sschema, domain, "req-bad", w_bad, 1 << 20);
    defer a.free(p_bad.body_owned);
    const b2 = try shard_state.encodeBatch(a, 101, &.{p_bad.item});
    defer b2.release();

    const w_patch_bad = try encodeTestMutation(a, .{ .domain = domain, .operation = .patch, .key = .{ .kind = "ko_doc", .key = "d1" } }, "{\"fields\":{\"body\":\"GRAPH_DOC\"}}");
    defer a.free(w_patch_bad);
    const p_patch_bad = try shard_codec.prepareSdkMutation(a, sschema, domain, "req-patch-bad", w_patch_bad, 1 << 20);
    defer a.free(p_patch_bad.body_owned);
    const b3 = try shard_state.encodeBatch(a, 101, &.{p_patch_bad.item});
    defer b3.release();

    // Mixed multi-item batch (exercises optimistic batch prepare -> per-item isolation fallback!).
    const w_d3 = try encodeTestMutation(a, .{ .domain = domain, .operation = .put, .key = .{ .kind = "ko_doc", .key = "d3" } }, "{\"fields\":{\"body\":\"good3\"}}");
    defer a.free(w_d3);
    const p_d3 = try shard_codec.prepareSdkMutation(a, sschema, domain, "req-d3", w_d3, 1 << 20);
    defer a.free(p_d3.body_owned);
    const w_d4 = try encodeTestMutation(a, .{ .domain = domain, .operation = .put, .key = .{ .kind = "ko_doc", .key = "d4-bad" } }, "{\"fields\":{\"body\":\"GRAPH_DOC\"}}");
    defer a.free(w_d4);
    const p_d4 = try shard_codec.prepareSdkMutation(a, sschema, domain, "req-d4", w_d4, 1 << 20);
    defer a.free(p_d4.body_owned);
    const w_d5 = try encodeTestMutation(a, .{ .domain = domain, .operation = .put, .key = .{ .kind = "ko_doc", .key = "d5" } }, "{\"fields\":{\"body\":\"good5\"}}");
    defer a.free(w_d5);
    const p_d5 = try shard_codec.prepareSdkMutation(a, sschema, domain, "req-d5", w_d5, 1 << 20);
    defer a.free(p_d5.body_owned);
    var m3 = p_d3.item;
    m3.is_bulk_ingest = true;
    var m4 = p_d4.item;
    m4.is_bulk_ingest = true;
    var m5 = p_d5.item;
    m5.is_bulk_ingest = true;
    const b4 = try shard_state.encodeBatch(a, 101, &.{ m3, m4, m5 });
    defer b4.release();

    // Idempotency replay of poisoned request + valid follow-up write.
    const w_d6 = try encodeTestMutation(a, .{ .domain = domain, .operation = .put, .key = .{ .kind = "ko_doc", .key = "d6" } }, "{\"fields\":{\"body\":\"after\"}}");
    defer a.free(w_d6);
    const p_d6 = try shard_codec.prepareSdkMutation(a, sschema, domain, "req-d6", w_d6, 1 << 20);
    defer a.free(p_d6.body_owned);
    const b5 = try shard_state.encodeBatch(a, 101, &.{ p_bad.item, p_d6.item });
    defer b5.release();

    // Run identically on BOTH a live worker and a fresh WAL-replay worker!
    for ([_]std.Io.Dir{ shard_dir1.dir, shard_dir2.dir }) |dir| {
        const w = try ShardWorker.open(mem_env, mem_env, dir, domain, 101, 0, std.math.maxInt(u64), @splat(0x68), sschema, lane_limits, 64 * 1024);
        defer w.destroy();

        var outcomes: std.ArrayList(ItemOutcome) = .empty;
        defer outcomes.deinit(a);

        try w.applyCommitted(a, 1, 1, 100, b1.bytes(), &outcomes, null);
        try std.testing.expectEqual(@as(usize, 1), outcomes.items.len);
        try std.testing.expectEqual(shard_state.OutcomeTag.applied, outcomes.items[0].tag);

        outcomes.clearRetainingCapacity();
        try w.applyCommitted(a, 2, 1, 200, b2.bytes(), &outcomes, null);
        try std.testing.expectEqual(@as(usize, 1), outcomes.items.len);
        try std.testing.expectEqual(shard_state.OutcomeTag.rejected_invalid_input, outcomes.items[0].tag);
        try std.testing.expect(w.applyFailure() == null);
        try std.testing.expectEqual(@as(u64, 1), w.engine.state.live_count);
        try std.testing.expect(w.engine.state.entities.get("d2-bad") == null);

        outcomes.clearRetainingCapacity();
        try w.applyCommitted(a, 3, 1, 300, b3.bytes(), &outcomes, null);
        try std.testing.expectEqual(@as(usize, 1), outcomes.items.len);
        try std.testing.expectEqual(shard_state.OutcomeTag.rejected_invalid_input, outcomes.items[0].tag);
        try std.testing.expect(w.applyFailure() == null);
        // Existing `d1` body MUST remain untouched ("hello").
        const d1_raw = (try w.engine.readBody(a, "d1")).?;
        defer a.free(d1_raw);
        var d1_dec = try shard_codec.decodeCanonicalEntity(a, d1_raw);
        defer d1_dec.deinit();
        try std.testing.expectEqualStrings("hello", d1_dec.fields[0].values[0]);

        outcomes.clearRetainingCapacity();
        try w.applyCommitted(a, 4, 1, 400, b4.bytes(), &outcomes, null);
        try std.testing.expectEqual(@as(usize, 3), outcomes.items.len);
        try std.testing.expectEqual(shard_state.OutcomeTag.applied, outcomes.items[0].tag);
        try std.testing.expectEqual(shard_state.OutcomeTag.rejected_invalid_input, outcomes.items[1].tag);
        try std.testing.expectEqual(shard_state.OutcomeTag.applied, outcomes.items[2].tag);
        try std.testing.expect(w.applyFailure() == null);
        try std.testing.expectEqual(@as(u64, 3), w.engine.state.live_count);

        outcomes.clearRetainingCapacity();
        try w.applyCommitted(a, 5, 1, 500, b5.bytes(), &outcomes, null);
        try std.testing.expectEqual(@as(usize, 2), outcomes.items.len);
        try std.testing.expectEqual(shard_state.OutcomeTag.rejected_invalid_input, outcomes.items[0].tag);
        try std.testing.expect(outcomes.items[0].replayed);
        try std.testing.expectEqual(shard_state.OutcomeTag.applied, outcomes.items[1].tag);
        try std.testing.expectEqual(@as(u64, 4), w.engine.state.live_count);
    }
}

test "ZS-469: atomic PATCH numeric inc (i64/u64/f64/f32), BRPAT001 compatibility, conflict/overflow/underflow rejection, and WAL replay" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    const domain: [16]u8 = @splat(0x69);

    const root_env = try envs.Environment.create(a, io, null);
    defer root_env.destroy() catch unreachable;
    const mem_env = try budget.Budget.createEnvironment(root_env, 64 * 1024 * 1024);
    defer mem_env.destroy() catch unreachable;

    var raw_schema = model_schema.Schema.init(a);
    defer raw_schema.deinit();
    _ = try raw_schema.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true });
    _ = try raw_schema.addField(.{ .name = "df", .type = .u64, .indexed = true, .stored = true, .fast = true });
    _ = try raw_schema.addField(.{ .name = "tf", .type = .u64, .indexed = true, .stored = true, .fast = true });
    _ = try raw_schema.addField(.{ .name = "delta", .type = .i64, .indexed = true, .stored = true, .fast = true });
    _ = try raw_schema.addField(.{ .name = "score", .type = .f64, .indexed = true, .stored = true, .fast = true });
    _ = try raw_schema.addField(.{ .name = "ratio", .type = .f32, .indexed = true, .stored = true, .fast = true });
    _ = try raw_schema.addField(.{ .name = "tags", .type = .u64, .indexed = true, .stored = true, .multi_valued = true });

    const sschema = try source_schema.Schema.create(mem_env, "concept", &raw_schema, &.{
        .{ .name = "rel", .target_kind = "other" },
    });
    defer sschema.release();

    // 1. Validation rejections in `Schema.prepare` (before Raft!).
    {
        const bad_cases = [_]struct { op: wire_types.Operation, json: []const u8, err: anyerror }{
            .{ .op = .put, .json = "{\"fields\":{\"df\":1},\"inc\":{\"df\":1}}", .err = error.UnknownInputProperty },
            .{ .op = .patch, .json = "{\"inc\":{\"title\":1}}", .err = error.InvalidPatchIncrement },
            .{ .op = .patch, .json = "{\"inc\":{\"tags\":1}}", .err = error.InvalidPatchIncrement },
            .{ .op = .patch, .json = "{\"inc\":{\"df\":1.5}}", .err = error.InvalidPatchIncrement },
            .{ .op = .patch, .json = "{\"inc\":{\"delta\":2.5}}", .err = error.InvalidPatchIncrement },
            .{ .op = .patch, .json = "{\"fields\":{\"df\":5},\"inc\":{\"df\":1}}", .err = error.ConflictingFieldEdits },
            .{ .op = .patch, .json = "{\"clear\":[\"df\"],\"inc\":{\"df\":1}}", .err = error.ConflictingFieldEdits },
        };
        for (bad_cases) |bc| {
            const raw_wire = try encodeTestMutation(a, .{ .domain = domain, .operation = bc.op, .key = .{ .kind = "concept", .key = "c1" } }, bc.json);
            defer a.free(raw_wire);
            try std.testing.expectError(bc.err, shard_codec.prepareSdkMutation(a, sschema, domain, "req-bad", raw_wire, 1 << 20));
        }
    }

    // 2. Verify `anyBodyTarget` scans past `BRPAT001` tag=3 (`inc`) to reach `reference_edits`.
    {
        const w_mix = try encodeTestMutation(a, .{ .domain = domain, .operation = .patch, .key = .{ .kind = "concept", .key = "c1" } },
            \\{"inc":{"df":2},"reference_edits":[{"field":"rel","target":{"kind":"other","key":"t1"},"present":true}]}
        );
        defer a.free(w_mix);
        const p_mix = try shard_codec.prepareSdkMutation(a, sschema, domain, "req-mix", w_mix, 1 << 20);
        defer a.free(p_mix.body_owned);
        const Ctx = struct {
            saw_t1: bool = false,
            fn visit(self: *@This(), k: @import("../source/identity.zig").EntityKey) bool {
                if (std.mem.eql(u8, k.key, "t1")) {
                    self.saw_t1 = true;
                    return true;
                }
                return false;
            }
        };
        var ctx = Ctx{};
        try std.testing.expect(shard_codec.anyBodyTarget(p_mix.body_owned, &ctx, Ctx.visit));
        try std.testing.expect(ctx.saw_t1);
    }

    // 3. Live ShardWorker apply + underflow/overflow isolation + WAL replay determinism.
    var shard_dir1 = std.testing.tmpDir(.{});
    defer shard_dir1.cleanup();
    var shard_dir2 = std.testing.tmpDir(.{});
    defer shard_dir2.cleanup();
    const lane_limits = LaneLimits{ .heap = 16 * 1024 * 1024, .disk = 32 * 1024 * 1024, .mapping = 32 * 1024 * 1024 };

    const w_put = try encodeTestMutation(a, .{ .domain = domain, .operation = .put, .key = .{ .kind = "concept", .key = "c1" } },
        \\{"fields":{"title":"burnish","df":10,"delta":-5,"score":1.5,"ratio":0.25}}
    );
    defer a.free(w_put);
    const p_put = try shard_codec.prepareSdkMutation(a, sschema, domain, "req-p0", w_put, 1 << 20);
    defer a.free(p_put.body_owned);
    const b1 = try shard_state.encodeBatch(a, 101, &.{p_put.item});
    defer b1.release();

    // Atomic increment across all 4 numeric types (including absent `tf` defaulting to 0!).
    const w_inc1 = try encodeTestMutation(a, .{ .domain = domain, .operation = .patch, .key = .{ .kind = "concept", .key = "c1" } },
        \\{"inc":{"df":3,"tf":7,"delta":-2,"score":-0.5,"ratio":0.75}}
    );
    defer a.free(w_inc1);
    const p_inc1 = try shard_codec.prepareSdkMutation(a, sschema, domain, "req-p1", w_inc1, 1 << 20);
    defer a.free(p_inc1.body_owned);
    const b2 = try shard_state.encodeBatch(a, 101, &.{p_inc1.item});
    defer b2.release();

    // Decrement `u64` safely (`13 - 5 = 8`).
    const w_inc2 = try encodeTestMutation(a, .{ .domain = domain, .operation = .patch, .key = .{ .kind = "concept", .key = "c1" } },
        \\{"inc":{"df":-5}}
    );
    defer a.free(w_inc2);
    const p_inc2 = try shard_codec.prepareSdkMutation(a, sschema, domain, "req-p2", w_inc2, 1 << 20);
    defer a.free(p_inc2.body_owned);
    const b3 = try shard_state.encodeBatch(a, 101, &.{p_inc2.item});
    defer b3.release();

    // `u64` underflow (`8 - 20 < 0`) MUST deterministically reject without fencing shard!
    const w_under = try encodeTestMutation(a, .{ .domain = domain, .operation = .patch, .key = .{ .kind = "concept", .key = "c1" } },
        \\{"inc":{"df":-20}}
    );
    defer a.free(w_under);
    const p_under = try shard_codec.prepareSdkMutation(a, sschema, domain, "req-p3", w_under, 1 << 20);
    defer a.free(p_under.body_owned);
    const b4 = try shard_state.encodeBatch(a, 101, &.{p_under.item});
    defer b4.release();

    for ([_]std.Io.Dir{ shard_dir1.dir, shard_dir2.dir }) |dir| {
        const w = try ShardWorker.open(mem_env, mem_env, dir, domain, 101, 0, std.math.maxInt(u64), @splat(0x69), sschema, lane_limits, 64 * 1024);
        defer w.destroy();

        var outcomes: std.ArrayList(ItemOutcome) = .empty;
        defer outcomes.deinit(a);

        try w.applyCommitted(a, 1, 1, 100, b1.bytes(), &outcomes, null);
        try std.testing.expectEqual(shard_state.OutcomeTag.applied, outcomes.items[0].tag);

        outcomes.clearRetainingCapacity();
        try w.applyCommitted(a, 2, 1, 200, b2.bytes(), &outcomes, null);
        try std.testing.expectEqual(shard_state.OutcomeTag.applied, outcomes.items[0].tag);

        outcomes.clearRetainingCapacity();
        try w.applyCommitted(a, 3, 1, 300, b3.bytes(), &outcomes, null);
        try std.testing.expectEqual(shard_state.OutcomeTag.applied, outcomes.items[0].tag);

        outcomes.clearRetainingCapacity();
        try w.applyCommitted(a, 4, 1, 400, b4.bytes(), &outcomes, null);
        try std.testing.expectEqual(shard_state.OutcomeTag.rejected_invalid_input, outcomes.items[0].tag);
        try std.testing.expect(w.applyFailure() == null);

        // Verify exact final canonical field values after live apply & WAL replay!
        const raw_body = (try w.engine.readBody(a, "c1")).?;
        defer a.free(raw_body);
        var dec = try shard_codec.decodeCanonicalEntity(a, raw_body);
        defer dec.deinit();
        var got_df: ?[]const u8 = null;
        var got_tf: ?[]const u8 = null;
        var got_delta: ?[]const u8 = null;
        var got_score: ?[]const u8 = null;
        var got_ratio: ?[]const u8 = null;
        for (dec.fields) |f| {
            if (std.mem.eql(u8, f.name, "df")) got_df = f.values[0];
            if (std.mem.eql(u8, f.name, "tf")) got_tf = f.values[0];
            if (std.mem.eql(u8, f.name, "delta")) got_delta = f.values[0];
            if (std.mem.eql(u8, f.name, "score")) got_score = f.values[0];
            if (std.mem.eql(u8, f.name, "ratio")) got_ratio = f.values[0];
        }
        try std.testing.expectEqualStrings("8", got_df.?);
        try std.testing.expectEqualStrings("7", got_tf.?);
        try std.testing.expectEqualStrings("-7", got_delta.?);
        try std.testing.expectApproxEqAbs(@as(f64, 1.0), try std.fmt.parseFloat(f64, got_score.?), 1e-9);
        try std.testing.expectApproxEqAbs(@as(f32, 1.0), try std.fmt.parseFloat(f32, got_ratio.?), 1e-6);
    }
}

test "ZS-470: column-only PATCH (inc/set/clear/relations) uses Wimble COW ValueImage with 0 re-tokenization, 0 new segments, exact range/agg/sort, and BRIMAGE7 warm restart" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    const domain: [16]u8 = @splat(0x70);
    const analysis = @import("wimble_kernel").analysis.analyzer;
    const logical = @import("../../protocol/search/query.zig");
    const fragment = @import("../query/fragment.zig");
    const core_corpus = @import("wimble_kernel").query.corpus;

    const Counter = struct {
        calls: std.atomic.Value(u64) = .init(0),
    };
    var tok_counter = Counter{};

    const CountingStream = struct {
        input: []const u8,
        done: bool = false,

        fn next(ctx: *anyopaque, ts: *analysis.TokenStream) bool {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            if (self.done or self.input.len == 0) return false;
            self.done = true;
            ts.token = .{
                .text = self.input,
                .increment = 1,
                .position_length = 1,
                .start = 0,
                .end = @intCast(self.input.len),
                .exact_byte_offsets = true,
            };
            return true;
        }

        fn endState(ctx: *anyopaque) analysis.StreamEndError!analysis.EndState {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            return .{ .offset = @intCast(self.input.len), .increment = 0 };
        }

        fn create(ctx: ?*anyopaque, arena: A, input: []const u8, _: ?analysis.TokenStream) analysis.AnalysisError!analysis.TokenStream {
            const c: *Counter = @ptrCast(@alignCast(ctx.?));
            _ = c.calls.fetchAdd(1, .monotonic);
            const st = try arena.create(@This());
            st.* = .{ .input = input };
            return .{
                .ctx = st,
                .nextFn = next,
                .endFn = endState,
                .max_token_bytes = @max(input.len, 1),
            };
        }
    };

    const counting_provider = analysis.Provider{
        .spec = .{ .id = "counting-ko", .version = 1 },
        .factory = .{ .ctx = &tok_counter, .createFn = CountingStream.create },
        .retainFn = struct {
            fn f(_: ?*anyopaque) void {}
        }.f,
        .releaseFn = struct {
            fn f(_: ?*anyopaque) void {}
        }.f,
    };

    const root_env = try envs.Environment.create(a, io, null);
    defer root_env.destroy() catch unreachable;
    const mem_env = try budget.Budget.createEnvironment(root_env, 64 * 1024 * 1024);
    defer mem_env.destroy() catch unreachable;

    var shard_dir = std.testing.tmpDir(.{});
    defer shard_dir.cleanup();

    var raw_schema = model_schema.Schema.init(a);
    defer raw_schema.deinit();
    try raw_schema.registerProvider(counting_provider);
    try raw_schema.registerAnalyzer(.{
        .name = "cnt_ko",
        .chain = .{
            .tokenizer = .external,
            .external_tokenizer = .{ .id = "counting-ko", .version = 1 },
        },
    });
    _ = try raw_schema.addField(.{ .name = "body", .type = .text, .indexed = true, .stored = true, .analyzer = "cnt_ko" });
    _ = try raw_schema.addField(.{ .name = "emb", .type = .vector, .vector_kind = .dense, .dimensions = 2, .indexed = true, .stored = true });
    _ = try raw_schema.addField(.{ .name = "df", .type = .u64, .indexed = true, .stored = true, .fast = true, .filter_index = true });
    _ = try raw_schema.addField(.{ .name = "score", .type = .f64, .indexed = true, .stored = true, .fast = true });
    _ = try raw_schema.addField(.{ .name = "active", .type = .boolean, .indexed = true, .stored = true, .fast = true });
    _ = try raw_schema.addField(.{ .name = "label", .type = .string, .indexed = false, .stored = true, .fast = true });

    const sschema = try source_schema.Schema.create(mem_env, "concept", &raw_schema, &.{
        .{ .name = "rel", .target_kind = "other" },
    });
    defer sschema.release();
    const lane_limits = LaneLimits{ .heap = 16 * 1024 * 1024, .disk = 32 * 1024 * 1024, .mapping = 32 * 1024 * 1024 };

    // Helper to execute a numeric range query on `w.indexer.current`.
    const NumericBound = @TypeOf(@as(@import("../../protocol/search/filters.zig").NumericRange, undefined).min);
    const runRangeCount = struct {
        fn f(alloc: A, worker: *ShardWorker, field: []const u8, min_val: NumericBound, max_val: NumericBound) !u64 {
            const gen = try worker.indexer.current.retain();
            defer gen.release();
            const sch = gen.schema();
            const nf = sch.native.borrow().numFields();
            const c_fields = try alloc.alloc(core_corpus.Field, nf);
            defer alloc.free(c_fields);
            @memset(c_fields, .{ .documents = 1, .tokens = 1, .sum_doc_freq = 1 });
            const ci = core_corpus.Input{
                .binding = sch.native.fingerprint(),
                .live_documents = 1,
                .fields = c_fields,
                .terms = &.{},
                .allow_local_constant_score = true,
            };
            var nodes = [_]logical.Node{.{ .numeric_range = .{ .field = field, .min = min_val, .max = max_val } }};
            const req = fragment.Request{
                .query = .{ .plan = .{ .nodes = &nodes, .root = 0 } },
                .limit = 10,
                .exact_count = true,
                .work_units = 1_000_000,
            };
            var res = try fragment.execute(alloc, gen, req, ci, null);
            defer res.deinit();
            return res.count;
        }
    }.f;

    const runTermCount = struct {
        fn f(alloc: A, worker: *ShardWorker, field: []const u8, term: []const u8) !u64 {
            const gen = try worker.indexer.current.retain();
            defer gen.release();
            const sch = gen.schema();
            const nf = sch.native.borrow().numFields();
            const c_fields = try alloc.alloc(core_corpus.Field, nf);
            defer alloc.free(c_fields);
            @memset(c_fields, .{ .documents = 2, .tokens = 2, .sum_doc_freq = 2 });
            const fid = sch.native.borrow().fieldByName(field).?;
            const c_terms = [_]core_corpus.Term{.{ .field = fid, .text = term, .df = 1, .ttf = 1 }};
            const ci = core_corpus.Input{
                .binding = sch.native.fingerprint(),
                .live_documents = 2,
                .fields = c_fields,
                .terms = &c_terms,
                .allow_local_constant_score = true,
            };
            const req = fragment.Request{
                .query = .{ .term = .{ .field = field, .value = term } },
                .limit = 10,
                .exact_count = true,
                .work_units = 1_000_000,
            };
            var res = try fragment.execute(alloc, gen, req, ci, null);
            defer res.deinit();
            return res.count;
        }
    }.f;

    const SortSumOut = struct { top_key_buf: [16]u8, top_key_len: usize, sum_df: u128 };
    const runDfOrderAndSum = struct {
        fn f(alloc: A, worker: *ShardWorker) !SortSumOut {
            const gen = try worker.indexer.current.retain();
            defer gen.release();
            const sch = gen.schema();
            const nf = sch.native.borrow().numFields();
            const c_fields = try alloc.alloc(core_corpus.Field, nf);
            defer alloc.free(c_fields);
            @memset(c_fields, .{ .documents = 2, .tokens = 2, .sum_doc_freq = 2 });
            const ci = core_corpus.Input{
                .binding = sch.native.fingerprint(),
                .live_documents = 2,
                .fields = c_fields,
                .terms = &.{},
                .allow_local_constant_score = true,
            };
            const fields_plan = [_]fragment.values.Field{.{ .name = "df", .kind = .u64 }};
            const order_plan = [_]fragment.values.Order{.{ .key = .{ .value = .{ .field = 0 } }, .desc = true }};
            const aggs_plan = [_]fragment.values.Aggregate{.{ .kind = .sum, .binding = .{ .field = 0 } }};
            const req = fragment.Request{
                .query = .match_all,
                .analytics = .{ .fields = &fields_plan, .order = &order_plan, .aggregates = &aggs_plan },
                .limit = 10,
                .exact_count = true,
                .work_units = 1_000_000,
            };
            var res = try fragment.execute(alloc, gen, req, ci, null);
            defer res.deinit();
            var out = SortSumOut{ .top_key_buf = undefined, .top_key_len = 0, .sum_df = 0 };
            if (res.hits.len > 0) {
                const k = res.hits[0].key;
                @memcpy(out.top_key_buf[0..k.len], k);
                out.top_key_len = k.len;
            }
            if (res.aggregates.len > 0) {
                if (res.aggregates[0].sum) |s| out.sum_df = s.unsigned;
            }
            return out;
        }
    }.f;

    var next_idx: u64 = 1;
    var next_ts: hlc.Timestamp = 100;

    // Phase 1: PUT + 12 column-only PATCHes + range/text/source checks + full-reindex fallback + BRIMAGE7 checkpoint!
    {
        const w = try ShardWorker.openWithProviders(mem_env, mem_env, shard_dir.dir, domain, 101, 0, std.math.maxInt(u64), @splat(0x70), sschema, &.{counting_provider}, lane_limits, 64 * 1024);
        defer w.destroy();

        var outcomes: std.ArrayList(ItemOutcome) = .empty;
        defer outcomes.deinit(a);

        // 1. PUT initial docs `c1` (df=10) and `c2` (df=15) with text + dense vector + columns.
        const w_put = try encodeTestMutation(a, .{ .domain = domain, .operation = .put, .key = .{ .kind = "concept", .key = "c1" } },
            \\{"fields":{"body":"hello","emb":[1.0,0.0],"df":10,"score":1.5,"active":false,"label":"v1"}}
        );
        defer a.free(w_put);
        const p_put = try shard_codec.prepareSdkMutation(a, sschema, domain, "r-put", w_put, 1 << 20);
        defer a.free(p_put.body_owned);
        const w_put2 = try encodeTestMutation(a, .{ .domain = domain, .operation = .put, .key = .{ .kind = "concept", .key = "c2" } },
            \\{"fields":{"body":"anchor","emb":[0.0,1.0],"df":15,"score":2.0,"active":false,"label":"v0"}}
        );
        defer a.free(w_put2);
        const p_put2 = try shard_codec.prepareSdkMutation(a, sschema, domain, "r-put-2", w_put2, 1 << 20);
        defer a.free(p_put2.body_owned);
        const b_put = try shard_state.encodeBatch(a, 101, &.{ p_put.item, p_put2.item });
        defer b_put.release();
        try w.applyCommitted(a, next_idx, 1, next_ts, b_put.bytes(), &outcomes, null);
        next_idx += 1;
        next_ts += 100;
        try std.testing.expectEqual(shard_state.OutcomeTag.applied, outcomes.items[0].tag);
        try std.testing.expectEqual(shard_state.OutcomeTag.applied, outcomes.items[1].tag);

        const initial_order = try runDfOrderAndSum(a, w);
        try std.testing.expectEqualStrings("c2", initial_order.top_key_buf[0..initial_order.top_key_len]);
        try std.testing.expectEqual(@as(u128, 25), initial_order.sum_df);

        const calls_after_put = tok_counter.calls.load(.monotonic);
        const parts_after_put = w.indexer.current.native().partCount();
        try std.testing.expect(calls_after_put >= 1);

        // 2. Apply 10 consecutive atomic `PATCH inc`s (`df: +1, score: +0.5`) -> df=20, score=6.5.
        for (0..10) |step| {
            var rid_buf: [32]u8 = undefined;
            const rid = try std.fmt.bufPrint(&rid_buf, "r-inc-{d}", .{step});
            const w_inc = try encodeTestMutation(a, .{ .domain = domain, .operation = .patch, .key = .{ .kind = "concept", .key = "c1" } },
                \\{"inc":{"df":1,"score":0.5}}
            );
            defer a.free(w_inc);
            const p_inc = try shard_codec.prepareSdkMutation(a, sschema, domain, rid, w_inc, 1 << 20);
            defer a.free(p_inc.body_owned);
            const b_inc = try shard_state.encodeBatch(a, 101, &.{p_inc.item});
            defer b_inc.release();
            outcomes.clearRetainingCapacity();
            try w.applyCommitted(a, next_idx, 1, next_ts, b_inc.bytes(), &outcomes, null);
            next_idx += 1;
            next_ts += 100;
            try std.testing.expectEqual(shard_state.OutcomeTag.applied, outcomes.items[0].tag);
        }

        // 3. Column-only PATCH with bool + fast string + relation edge, pure relation-only PATCH, then clear fast string.
        {
            const w_col = try encodeTestMutation(a, .{ .domain = domain, .operation = .patch, .key = .{ .kind = "concept", .key = "c1" } },
                \\{"fields":{"active":true,"label":"v2"},"reference_edits":[{"field":"rel","target":{"kind":"other","key":"t1"},"present":true}]}
            );
            defer a.free(w_col);
            const p_col = try shard_codec.prepareSdkMutation(a, sschema, domain, "r-col", w_col, 1 << 20);
            defer a.free(p_col.body_owned);
            const b_col = try shard_state.encodeBatch(a, 101, &.{p_col.item});
            defer b_col.release();
            outcomes.clearRetainingCapacity();
            try w.applyCommitted(a, next_idx, 1, next_ts, b_col.bytes(), &outcomes, null);
            next_idx += 1;
            next_ts += 100;
            try std.testing.expectEqual(shard_state.OutcomeTag.applied, outcomes.items[0].tag);

            const w_rel = try encodeTestMutation(a, .{ .domain = domain, .operation = .patch, .key = .{ .kind = "concept", .key = "c1" } },
                \\{"reference_edits":[{"field":"rel","target":{"kind":"other","key":"t2"},"present":true}]}
            );
            defer a.free(w_rel);
            const p_rel = try shard_codec.prepareSdkMutation(a, sschema, domain, "r-rel-only", w_rel, 1 << 20);
            defer a.free(p_rel.body_owned);
            const b_rel = try shard_state.encodeBatch(a, 101, &.{p_rel.item});
            defer b_rel.release();
            outcomes.clearRetainingCapacity();
            try w.applyCommitted(a, next_idx, 1, next_ts, b_rel.bytes(), &outcomes, null);
            next_idx += 1;
            next_ts += 100;
            try std.testing.expectEqual(shard_state.OutcomeTag.applied, outcomes.items[0].tag);

            const w_clr = try encodeTestMutation(a, .{ .domain = domain, .operation = .patch, .key = .{ .kind = "concept", .key = "c1" } },
                \\{"clear":["label"]}
            );
            defer a.free(w_clr);
            const p_clr = try shard_codec.prepareSdkMutation(a, sschema, domain, "r-clr", w_clr, 1 << 20);
            defer a.free(p_clr.body_owned);
            const b_clr = try shard_state.encodeBatch(a, 101, &.{p_clr.item});
            defer b_clr.release();
            outcomes.clearRetainingCapacity();
            try w.applyCommitted(a, next_idx, 1, next_ts, b_clr.bytes(), &outcomes, null);
            next_idx += 1;
            next_ts += 100;
            try std.testing.expectEqual(shard_state.OutcomeTag.applied, outcomes.items[0].tag);
        }

        // PROOF OF ZERO RE-INDEX:
        // - 0 extra tokenizer calls across all 13 PATCHes!
        // - 0 new native segments/parts!
        // - Exact column_only_patches count == 13!
        try std.testing.expectEqual(calls_after_put, tok_counter.calls.load(.monotonic));
        try std.testing.expectEqual(parts_after_put, w.indexer.current.native().partCount());
        try std.testing.expectEqual(@as(u64, 13), w.column_only_patches.load(.monotonic));

        // Verify live queries over COW ValueImage overlay (filter_index + numeric_range + bool + sort + sum + lexical)!
        try std.testing.expectEqual(@as(u64, 1), try runRangeCount(a, w, "df", .{ .u64 = 20 }, .{ .u64 = 20 }));
        try std.testing.expectEqual(@as(u64, 0), try runRangeCount(a, w, "df", .{ .u64 = 10 }, .{ .u64 = 14 }));
        try std.testing.expectEqual(@as(u64, 1), try runRangeCount(a, w, "score", .{ .f64 = 6.0 }, .{ .f64 = 7.0 }));
        try std.testing.expectEqual(@as(u64, 1), try runRangeCount(a, w, "active", .{ .boolean = true }, .{ .boolean = true }));
        try std.testing.expectEqual(@as(u64, 1), try runTermCount(a, w, "body", "hello"));
        const updated_order = try runDfOrderAndSum(a, w);
        try std.testing.expectEqualStrings("c1", updated_order.top_key_buf[0..updated_order.top_key_len]);
        try std.testing.expectEqual(@as(u128, 35), updated_order.sum_df);

        // 4. Text-modifying PATCH MUST fall back to full re-index while preserving updated `df = 20`.
        {
            const w_txt = try encodeTestMutation(a, .{ .domain = domain, .operation = .patch, .key = .{ .kind = "concept", .key = "c1" } },
                \\{"fields":{"body":"world"}}
            );
            defer a.free(w_txt);
            const p_txt = try shard_codec.prepareSdkMutation(a, sschema, domain, "r-txt", w_txt, 1 << 20);
            defer a.free(p_txt.body_owned);
            const b_txt = try shard_state.encodeBatch(a, 101, &.{p_txt.item});
            defer b_txt.release();
            outcomes.clearRetainingCapacity();
            try w.applyCommitted(a, next_idx, 1, next_ts, b_txt.bytes(), &outcomes, null);
            next_idx += 1;
            next_ts += 100;
            try std.testing.expectEqual(shard_state.OutcomeTag.applied, outcomes.items[0].tag);
            try std.testing.expect(tok_counter.calls.load(.monotonic) > calls_after_put);
            try std.testing.expectEqual(@as(u64, 13), w.column_only_patches.load(.monotonic));
            try std.testing.expectEqual(@as(u64, 1), try runTermCount(a, w, "body", "world"));
            try std.testing.expectEqual(@as(u64, 0), try runTermCount(a, w, "body", "hello"));
            try std.testing.expectEqual(@as(u64, 1), try runRangeCount(a, w, "df", .{ .u64 = 20 }, .{ .u64 = 20 }));
        }

        // 5. Same-batch dual `PATCH inc` (`df: +2` then `df: +3` -> 25), then save `BRIMAGE7` checkpoint!
        {
            const w_inc2 = try encodeTestMutation(a, .{ .domain = domain, .operation = .patch, .key = .{ .kind = "concept", .key = "c1" } },
                \\{"inc":{"df":2}}
            );
            defer a.free(w_inc2);
            const p_inc2 = try shard_codec.prepareSdkMutation(a, sschema, domain, "r-inc-batch-a", w_inc2, 1 << 20);
            defer a.free(p_inc2.body_owned);
            const w_inc3 = try encodeTestMutation(a, .{ .domain = domain, .operation = .patch, .key = .{ .kind = "concept", .key = "c1" } },
                \\{"inc":{"df":3}}
            );
            defer a.free(w_inc3);
            const p_inc3 = try shard_codec.prepareSdkMutation(a, sschema, domain, "r-inc-batch-b", w_inc3, 1 << 20);
            defer a.free(p_inc3.body_owned);
            const b_dual = try shard_state.encodeBatch(a, 101, &.{ p_inc2.item, p_inc3.item });
            defer b_dual.release();
            outcomes.clearRetainingCapacity();
            try w.applyCommitted(a, next_idx, 1, next_ts, b_dual.bytes(), &outcomes, null);
            next_idx += 1;
            next_ts += 100;
            try std.testing.expectEqual(shard_state.OutcomeTag.applied, outcomes.items[0].tag);
            try std.testing.expectEqual(shard_state.OutcomeTag.applied, outcomes.items[1].tag);
            // Exact corpus document count MUST stay 2 (no double-counted lexical stats after col-only + full coalesce).
            try std.testing.expectEqual(@as(u64, 2), w.indexer.current.statistics().documents);

            // One final standalone column-only PATCH (`df: +5` -> 30) right before checkpoint so ValueImage delta is live!
            const calls_before = tok_counter.calls.load(.monotonic);
            const w_inc5 = try encodeTestMutation(a, .{ .domain = domain, .operation = .patch, .key = .{ .kind = "concept", .key = "c1" } },
                \\{"inc":{"df":5}}
            );
            defer a.free(w_inc5);
            const p_inc5 = try shard_codec.prepareSdkMutation(a, sschema, domain, "r-inc-final", w_inc5, 1 << 20);
            defer a.free(p_inc5.body_owned);
            const b_inc5 = try shard_state.encodeBatch(a, 101, &.{p_inc5.item});
            defer b_inc5.release();
            outcomes.clearRetainingCapacity();
            try w.applyCommitted(a, next_idx, 1, next_ts, b_inc5.bytes(), &outcomes, null);
            try std.testing.expectEqual(shard_state.OutcomeTag.applied, outcomes.items[0].tag);
            try std.testing.expectEqual(calls_before, tok_counter.calls.load(.monotonic));
            try std.testing.expectEqual(@as(u64, 15), w.column_only_patches.load(.monotonic));
            _ = try w.saveCheckpointDisk();
        }
    }

    // Phase 2: Warm Restart from `BRIMAGE7` checkpoint MUST adopt the exported ValueImage delta cleanly!
    {
        const w2 = try ShardWorker.openWithProviders(mem_env, mem_env, shard_dir.dir, domain, 101, 0, std.math.maxInt(u64), @splat(0x70), sschema, &.{counting_provider}, lane_limits, 64 * 1024);
        defer w2.destroy();
        try std.testing.expect(w2.adopted_restart_image);
        try std.testing.expectEqual(@as(u64, 1), try runRangeCount(a, w2, "df", .{ .u64 = 30 }, .{ .u64 = 30 }));
        try std.testing.expectEqual(@as(u64, 0), try runRangeCount(a, w2, "df", .{ .u64 = 20 }, .{ .u64 = 25 }));
        try std.testing.expectEqual(@as(u64, 1), try runTermCount(a, w2, "body", "world"));
        const restart_order = try runDfOrderAndSum(a, w2);
        try std.testing.expectEqualStrings("c1", restart_order.top_key_buf[0..restart_order.top_key_len]);
        try std.testing.expectEqual(@as(u128, 45), restart_order.sum_df);
        const raw_c1 = (try w2.engine.readBody(a, "c1")).?;
        defer a.free(raw_c1);
        var dec_c1 = try shard_codec.decodeCanonicalEntity(a, raw_c1);
        defer dec_c1.deinit();
        var got_df: ?[]const u8 = null;
        for (dec_c1.fields) |f| {
            if (std.mem.eql(u8, f.name, "df")) got_df = f.values[0];
        }
        try std.testing.expectEqualStrings("30", got_df.?);
    }
}

test "ZS-471: online dense-vector compaction merges small deltas while leaving large HNSW base part untouched" {
    const a = std.testing.allocator;
    const io = std.testing.io;

    const root_env = try envs.Environment.create(a, io, null);
    defer root_env.destroy() catch unreachable;
    const mem_env = try budget.Budget.createEnvironment(root_env, 256 * 1024 * 1024);
    defer mem_env.destroy() catch unreachable;

    var shard_dir = std.testing.tmpDir(.{});
    defer shard_dir.cleanup();
    const domain: [16]u8 = @splat(0x71);

    var raw_schema = model_schema.Schema.init(a);
    defer raw_schema.deinit();
    _ = try raw_schema.addField(.{ .name = "emb", .type = .vector, .vector_kind = .dense, .dimensions = 4, .indexed = true, .stored = true });

    const sschema = try source_schema.Schema.create(mem_env, "concept", &raw_schema, &.{});
    defer sschema.release();
    const lane_limits = LaneLimits{ .heap = 64 * 1024 * 1024, .disk = 64 * 1024 * 1024, .mapping = 64 * 1024 * 1024 };

    const w = try ShardWorker.open(mem_env, mem_env, shard_dir.dir, domain, 101, 0, std.math.maxInt(u64), @splat(0x71), sschema, lane_limits, 64 * 1024);
    defer w.destroy();

    var outcomes: std.ArrayList(ItemOutcome) = .empty;
    defer outcomes.deinit(a);
    var next_idx: u64 = 1;
    var next_ts: hlc.Timestamp = 100;

    // 1. Seed 5 x 220 = 1,100 docs (< 1,024 each -> 5 parts > online max 4), then compact into
    //    ONE 1,100-doc HNSW base part (`>= dense_vector_hnsw_threshold = 1,024`).
    for (0..5) |wave| {
        var items: std.ArrayList(shard_state.MutationItem) = .empty;
        defer items.deinit(a);
        var owned_bufs: std.ArrayList([]u8) = .empty;
        defer {
            for (owned_bufs.items) |buf| a.free(buf);
            owned_bufs.deinit(a);
        }
        for (0..220) |i| {
            const key = try std.fmt.allocPrint(a, "base-{d}-{d}", .{ wave, i });
            try owned_bufs.append(a, key);
            const rid = try std.fmt.allocPrint(a, "r-base-{d}-{d}", .{ wave, i });
            try owned_bufs.append(a, rid);
            const w_put = try encodeTestMutation(a, .{ .domain = domain, .operation = .put, .key = .{ .kind = "concept", .key = key } },
                \\{"fields":{"emb":[1.0,0.0,0.0,0.0]}}
            );
            try owned_bufs.append(a, w_put);
            const p_put = try shard_codec.prepareSdkMutation(a, sschema, domain, rid, w_put, 1 << 20);
            try owned_bufs.append(a, p_put.body_owned);
            try items.append(a, p_put.item);
        }
        const b = try shard_state.encodeBatch(a, 101, items.items);
        defer b.release();
        outcomes.clearRetainingCapacity();
        try w.applyCommitted(a, next_idx, 1, next_ts, b.bytes(), &outcomes, null);
        try w.flushPendingBulk();
        next_idx += 1;
        next_ts += 100;
    }

    try std.testing.expect(w.indexer.current.native().livePartCount() >= 5);
    try w.compactPartsOnline();
    try std.testing.expectEqual(@as(usize, 1), w.indexer.current.native().livePartCount());
    try std.testing.expectEqual(@as(usize, 1), w.indexer.current.native().hnswPartCount());
    const base_part_id = w.indexer.current.native().parts.?.items[0].id;

    // 2. Append 4 small delta batches (4 x 25 = 100 docs < 25% of 1,100) -> 5 live parts (> online max 4).
    for (0..4) |wave| {
        var items: std.ArrayList(shard_state.MutationItem) = .empty;
        defer items.deinit(a);
        var owned_bufs: std.ArrayList([]u8) = .empty;
        defer {
            for (owned_bufs.items) |buf| a.free(buf);
            owned_bufs.deinit(a);
        }
        for (0..25) |j| {
            const key = try std.fmt.allocPrint(a, "d-{d}-{d}", .{ wave, j });
            try owned_bufs.append(a, key);
            const rid = try std.fmt.allocPrint(a, "r-d-{d}-{d}", .{ wave, j });
            try owned_bufs.append(a, rid);
            const w_put = try encodeTestMutation(a, .{ .domain = domain, .operation = .put, .key = .{ .kind = "concept", .key = key } },
                \\{"fields":{"emb":[0.0,1.0,0.0,0.0]}}
            );
            try owned_bufs.append(a, w_put);
            const p_put = try shard_codec.prepareSdkMutation(a, sschema, domain, rid, w_put, 1 << 20);
            try owned_bufs.append(a, p_put.body_owned);
            try items.append(a, p_put.item);
        }
        const b = try shard_state.encodeBatch(a, 101, items.items);
        defer b.release();
        outcomes.clearRetainingCapacity();
        try w.applyCommitted(a, next_idx, 1, next_ts, b.bytes(), &outcomes, null);
        try w.flushPendingBulk();
        next_idx += 1;
        next_ts += 100;
    }

    try std.testing.expectEqual(@as(usize, 5), w.indexer.current.native().livePartCount());
    try std.testing.expect(w.needsOnlineCompaction());

    // 3. Run online compaction: MUST merge ONLY the 4 delta parts into 1 while keeping
    //    the 1,100-doc HNSW base part ID 100% untouched (0 HNSW rebuild!), leaving 2 parts.
    try w.compactPartsOnline();
    try std.testing.expectEqual(@as(usize, 2), w.indexer.current.native().livePartCount());
    try std.testing.expect(w.indexer.current.native().hasPart(base_part_id));
    try std.testing.expect(!w.indexer.current.native().needsCompactionForSchema(sschema, false));
    try std.testing.expect(!w.needsOnlineCompaction());
    try std.testing.expectEqual(@as(u64, 1200), w.indexer.current.statistics().documents);

    // 4. Append 4 more batches x 75 docs (cumulative deltas = 100 + 300 = 400 >= 25% of 1,100):
    //    geometric LSM ratio is now satisfied, so online compaction absorbs the 1,100-doc base ONCE
    //    into a single unified 1,500-doc HNSW graph!
    for (0..4) |wave| {
        var items: std.ArrayList(shard_state.MutationItem) = .empty;
        defer items.deinit(a);
        var owned_bufs: std.ArrayList([]u8) = .empty;
        defer {
            for (owned_bufs.items) |buf| a.free(buf);
            owned_bufs.deinit(a);
        }
        for (0..75) |j| {
            const key = try std.fmt.allocPrint(a, "g-{d}-{d}", .{ wave, j });
            try owned_bufs.append(a, key);
            const rid = try std.fmt.allocPrint(a, "r-g-{d}-{d}", .{ wave, j });
            try owned_bufs.append(a, rid);
            const w_put = try encodeTestMutation(a, .{ .domain = domain, .operation = .put, .key = .{ .kind = "concept", .key = key } },
                \\{"fields":{"emb":[0.0,0.0,1.0,0.0]}}
            );
            try owned_bufs.append(a, w_put);
            const p_put = try shard_codec.prepareSdkMutation(a, sschema, domain, rid, w_put, 1 << 20);
            try owned_bufs.append(a, p_put.body_owned);
            try items.append(a, p_put.item);
        }
        const b = try shard_state.encodeBatch(a, 101, items.items);
        defer b.release();
        outcomes.clearRetainingCapacity();
        try w.applyCommitted(a, next_idx, 1, next_ts, b.bytes(), &outcomes, null);
        try w.flushPendingBulk();
        next_idx += 1;
        next_ts += 100;
    }
    try std.testing.expectEqual(@as(usize, 6), w.indexer.current.native().livePartCount());
    try std.testing.expect(w.needsOnlineCompaction());
    try w.compactPartsOnline();
    try std.testing.expectEqual(@as(usize, 1), w.indexer.current.native().livePartCount());
    try std.testing.expect(!w.needsOnlineCompaction());
    try std.testing.expectEqual(@as(u64, 1500), w.indexer.current.statistics().documents);
}
