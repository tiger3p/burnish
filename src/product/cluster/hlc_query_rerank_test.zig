//! Distributed HLC Versioned `model_rerank`, `relations.slots`, Frozen Window
//! Paging, and `BodyStore` Snapshot-Isolation E2E Tests (`ANN-2` / `ZS-280`).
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
const shard_codec = @import("shard_codec.zig");
const hlc_snapshot = @import("../query/hlc_snapshot.zig");
const model_registry = @import("../query/model_registry.zig");
const model_schema = @import("wimble_kernel").model.schema;
const source_schema = @import("../source/schema.zig");
const ids = @import("../source/identity.zig");
const LaneLimits = @import("../native/lane.zig").Limits;
const wire = @import("../../protocol/client/root.zig");
const logical = @import("../../protocol/search/query.zig");
const rels = @import("../../protocol/search/relations.zig");
const search_values = @import("../../protocol/search/values.zig");
const search_window = @import("../../protocol/search/window.zig");
const search_model = @import("../../protocol/search/model.zig");
const ingress_mod = @import("../gateway/ingress.zig");
const gw_config = @import("../gateway/configuration.zig");
const cluster_node = @import("cluster_node.zig");
const ClusterNode = cluster_node.ClusterNode;
const ShardSpec = cluster_node.ShardSpec;
const qt = @import("hlc_query_types.zig");
const hlc_query = @import("hlc_query.zig");
const sdk = @import("../../client.zig");

fn rerankTokenHash() [32]u8 {
    @setEvalBranchQuota(10_000);
    var out: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash("rerank-secret", &out, .{});
    return out;
}

const ModelProbe = struct {
    calls: std.atomic.Value(usize) = .init(0),
    retained: std.atomic.Value(usize) = .init(0),

    fn retain(ptr: ?*anyopaque) void {
        const self: *@This() = @ptrCast(@alignCast(ptr.?));
        _ = self.retained.fetchAdd(1, .acq_rel);
    }

    fn release(ptr: ?*anyopaque) void {
        const self: *@This() = @ptrCast(@alignCast(ptr.?));
        _ = self.retained.fetchSub(1, .acq_rel);
    }

    /// Stage context modes:
    /// - `&.{0}`: emit `NaN` to test fail-closed `InvalidScore` -> `.invalid_input`
    /// - `&.{1}`: Stage 1 feature-fusion scorer across ALL 5 feature kinds
    /// - `&.{2}`: Stage 2 rank-flipping scorer (`200.0 - row.score + base_score * 0.0`)
    fn score(
        ptr: ?*anyopaque,
        reg_ctx: []const u8,
        stage_ctx: []const u8,
        rows: []const model_registry.Row,
        scores: []f32,
        control: model_registry.Control,
    ) anyerror!void {
        const self: *@This() = @ptrCast(@alignCast(ptr.?));
        if (!std.mem.eql(u8, reg_ctx, "reg-v1")) return error.InvalidModelContext;
        _ = self.calls.fetchAdd(1, .acq_rel);

        try control.check();
        const scratch = try control.allocator.alloc(f32, rows.len);
        defer control.allocator.free(scratch);

        if (stage_ctx.len == 1 and stage_ctx[0] == 0) {
            for (scores) |*s| s.* = std.math.nan(f32);
            return;
        }
        if (stage_ctx.len == 1 and stage_ctx[0] == 2) {
            for (rows, scores) |row, *out| {
                // Verify `base_score` remains the pre-stage-0 score while `row.score` is Stage 1's output!
                if (!(row.base_score > 0 and row.score > 10.0)) return error.InvalidStageChain;
                out.* = 500.0 - row.score;
            }
            return;
        }
        if (stage_ctx.len == 1 and stage_ctx[0] == 3) {
            for (rows, scores, 0..) |row, *out, idx| {
                if (row.values.len != 0) return error.UnexpectedFeatureArity;
                out.* = row.base_score * 10.0 + @as(f32, @floatFromInt(rows.len - idx));
            }
            return;
        }

        // Stage 1 (`&.{1}`): inspect all 8 feature bindings across all 5 `Feature` variants:
        // [0] = `.value(.slot = 0)` (brand price sum)
        // [1] = `.stored("title")` (deduplicated indexed full-text read via `BodyRef` / `BREBDY01`!)
        // [2] = `.stored("note")` (`stored = true` string in Core `.store`)
        // [3] = `.stored("secret")` (`stored = false` unstored string -> MUST be empty `&.{}`!)
        // [4] = `.current_text("label")` (`fast = true` string)
        // [5] = `.vector("dense")`
        // [6] = `.projected_text` JSON path `details.items.color`
        // [7] = `.projected_text` spatial `.ip` on `address`
        for (rows, scratch, scores) |row, *tmp, *out| {
            try control.check();
            if (row.values.len != 8) return error.UnexpectedFeatureArity;

            const slot_price: f32 = if (row.values[0].scalar) |sc| @floatFromInt(sc.signed) else 0.0;

            var title_bonus: f32 = 0.0;
            for (row.values[1].text) |txt| {
                if (std.mem.indexOf(u8, txt, "other") != null) title_bonus += 100.0;
                if (std.mem.indexOf(u8, txt, "term") != null) title_bonus += 10.0;
                if (std.mem.indexOf(u8, txt, "patched") != null) title_bonus += 25.0;
            }

            var note_bonus: f32 = 0.0;
            for (row.values[2].text) |nt| {
                if (std.mem.eql(u8, nt, "vip")) note_bonus += 5.0;
            }

            // Explicitly unstored `secret` (`stored = false`) MUST NEVER leak from `BREBDY01`!
            if (row.values[3].text.len != 0) return error.UnstoredFieldLeaked;

            var label_len: f32 = 0.0;
            for (row.values[4].text) |lb| label_len += @floatFromInt(lb.len);

            var vec_x: f32 = 0.0;
            if (row.values[5].vector) |vin| {
                vec_x = vin.dense[0];
            }

            var color_bonus: f32 = 0.0;
            for (row.values[6].text) |col| {
                if (std.mem.eql(u8, col, "gold")) color_bonus += 7.0;
            }

            var ip_bonus: f32 = 0.0;
            for (row.values[7].text) |ip_txt| {
                if (std.mem.indexOf(u8, ip_txt, "127.0.0.2") != null) ip_bonus += 3.0;
            }

            tmp.* = slot_price + title_bonus + note_bonus + label_len * 0.5 + vec_x + color_bonus + ip_bonus;
            out.* = tmp.*;
        }
    }
};

test "hlc_query_rerank: multi-shard relations.slots + multi-stage versioned model_rerank bit-identical to single-shard" {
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
    var m_single_dir = std.testing.tmpDir(.{});
    defer m_single_dir.cleanup();
    var b_single_dir = std.testing.tmpDir(.{});
    defer b_single_dir.cleanup();
    var m1_dir = std.testing.tmpDir(.{});
    defer m1_dir.cleanup();
    var m2_dir = std.testing.tmpDir(.{});
    defer m2_dir.cleanup();
    var b1_dir = std.testing.tmpDir(.{});
    defer b1_dir.cleanup();

    var opened = try raft_host.RaftHost.open(a, io, wal_dir.dir, 1, 64 * 1024);
    defer opened.recovery.deinit();
    var rh = opened.host;
    defer rh.deinit();

    var menu_raw = model_schema.Schema.init(a);
    defer menu_raw.deinit();
    // [0] deduplicated indexed full-text (`Schema.create` sets `native.stored = false`, served from `BodyRef`!)
    _ = try menu_raw.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true });
    // [1] Core `.store` string (`stored = true, indexed = false`)
    _ = try menu_raw.addField(.{ .name = "note", .type = .string, .indexed = false, .stored = true });
    // [2] Explicitly unstored string (`stored = false`) -> `.stored` MUST return `&.{}`!
    _ = try menu_raw.addField(.{ .name = "secret", .type = .string, .indexed = true, .stored = false });
    // [3] `.current_text` fast string
    _ = try menu_raw.addField(.{ .name = "label", .type = .string, .indexed = true, .stored = false, .fast = true });
    // [4] numeric field
    _ = try menu_raw.addField(.{ .name = "base_cost", .type = .u64, .indexed = true, .stored = true });
    // [5] dense vector
    _ = try menu_raw.addField(.{
        .name = "dense",
        .type = .vector,
        .vector_kind = .dense,
        .dimensions = 2,
        .metric = .dot,
        .vector_index = .{ .algorithm = .hnsw },
    });
    // [6] JSON field
    _ = try menu_raw.addField(.{ .name = "details", .type = .json });
    // [7] IP field
    _ = try menu_raw.addField(.{ .name = "address", .type = .ip });

    const menu_schema = try source_schema.Schema.create(mem_env, "menu", &menu_raw, &.{
        .{ .name = "brand", .target_kind = "brand" },
    });
    defer menu_schema.release();

    var brand_raw = model_schema.Schema.init(a);
    defer brand_raw.deinit();
    _ = try brand_raw.addField(.{ .name = "name", .type = .text, .indexed = true, .stored = true });
    _ = try brand_raw.addField(.{ .name = "price", .type = .u64, .indexed = true, .stored = true });
    const brand_schema = try source_schema.Schema.create(mem_env, "brand", &brand_raw, &.{});
    defer brand_schema.release();

    const lane_limits = LaneLimits{ .heap = 32 * 1024 * 1024, .disk = 64 * 1024 * 1024, .mapping = 64 * 1024 * 1024 };

    var eng_ms = try ShardEngine.open(a, io, m_single_dir.dir, 700, 64 * 1024);
    defer eng_ms.deinit();
    var idx_ms = try ShardIndexer.create(mem_env, m_single_dir.dir, 700, @splat(0x70), menu_schema, lane_limits, &eng_ms);
    defer idx_ms.deinit();

    var eng_bs = try ShardEngine.open(a, io, b_single_dir.dir, 710, 64 * 1024);
    defer eng_bs.deinit();
    var idx_bs = try ShardIndexer.create(mem_env, b_single_dir.dir, 710, @splat(0x71), brand_schema, lane_limits, &eng_bs);
    defer idx_bs.deinit();

    var eng_m1 = try ShardEngine.open(a, io, m1_dir.dir, 701, 64 * 1024);
    defer eng_m1.deinit();
    var idx_m1 = try ShardIndexer.create(mem_env, m1_dir.dir, 701, @splat(0x72), menu_schema, lane_limits, &eng_m1);
    defer idx_m1.deinit();

    var eng_m2 = try ShardEngine.open(a, io, m2_dir.dir, 702, 64 * 1024);
    defer eng_m2.deinit();
    var idx_m2 = try ShardIndexer.create(mem_env, m2_dir.dir, 702, @splat(0x73), menu_schema, lane_limits, &eng_m2);
    defer idx_m2.deinit();

    var eng_b1 = try ShardEngine.open(a, io, b1_dir.dir, 711, 64 * 1024);
    defer eng_b1.deinit();
    var idx_b1 = try ShardIndexer.create(mem_env, b1_dir.dir, 711, @splat(0x74), brand_schema, lane_limits, &eng_b1);
    defer idx_b1.deinit();

    // Find 2 keys in `[0..mid]` and 2 keys in `[mid+1..max]` for `menu`.
    const mid: u64 = std.math.maxInt(u64) / 2;
    var left_keys: std.ArrayList([]u8) = .empty;
    defer {
        for (left_keys.items) |k| a.free(k);
        left_keys.deinit(a);
    }
    var right_keys: std.ArrayList([]u8) = .empty;
    defer {
        for (right_keys.items) |k| a.free(k);
        right_keys.deinit(a);
    }
    var ord_i: usize = 0;
    while (left_keys.items.len < 2 or right_keys.items.len < 2) : (ord_i += 1) {
        const k = try std.fmt.allocPrint(a, "m-{d:0>2}", .{ord_i});
        const dig = try ids.entityDigest(.{ .kind = "menu", .key = k });
        const h = std.mem.readInt(u64, dig[0..8], .big);
        if (h <= mid and left_keys.items.len < 2) {
            try left_keys.append(a, k);
        } else if (h > mid and right_keys.items.len < 2) {
            try right_keys.append(a, k);
        } else {
            a.free(k);
        }
    }

    const brand_docs = [_]IndexedDoc{
        .{
            .key = "B1",
            .op = .put,
            .incarnation = @splat(1),
            .revision = @splat(1),
            .fields = &.{
                .{ .field = 0, .value = .{ .string = "artisan roast" } },
                .{ .field = 1, .value = .{ .u64 = 30 } },
            },
        },
        .{
            .key = "B2",
            .op = .put,
            .incarnation = @splat(2),
            .revision = @splat(2),
            .fields = &.{
                .{ .field = 0, .value = .{ .string = "heritage mill" } },
                .{ .field = 1, .value = .{ .u64 = 50 } },
            },
        },
    };

    const MenuInput = struct {
        key: []const u8,
        title: []const u8,
        note: []const u8,
        label: []const u8,
        cost: u64,
        dx: f32,
        dy: f32,
        json: []const u8,
        ip: [16]u8,
        brands: []const []const u8,
    };
    const ip1 = [16]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1 };
    const ip2 = [16]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 2 };
    const menu_inputs = [4]MenuInput{
        .{ .key = left_keys.items[0], .title = "shared term", .note = "std", .label = "latte", .cost = 10, .dx = 1.0, .dy = 0.0, .json = "{\"items\":[{\"color\":\"silver\"}]}", .ip = ip1, .brands = &.{"B1"} },
        .{ .key = left_keys.items[1], .title = "shared other", .note = "vip", .label = "espresso", .cost = 20, .dx = 0.7, .dy = 0.3, .json = "{\"items\":[{\"color\":\"gold\"}]}", .ip = ip2, .brands = &.{ "B1", "B2" } },
        .{ .key = right_keys.items[0], .title = "shared term", .note = "vip", .label = "mocha", .cost = 15, .dx = 0.85, .dy = 0.15, .json = "{\"items\":[{\"color\":\"bronze\"}]}", .ip = ip1, .brands = &.{"B2"} },
        .{ .key = right_keys.items[1], .title = "shared other", .note = "std", .label = "americano", .cost = 25, .dx = 0.4, .dy = 0.6, .json = "{\"items\":[{\"color\":\"gold\"}]}", .ip = ip2, .brands = &.{"B1"} },
    };

    const WriteHelper = struct {
        fn appendMenuDoc(
            alloc: A,
            eng: *ShardEngine,
            mi: MenuInput,
            ord: u8,
            docs_out: *std.ArrayList(IndexedDoc),
            rev_out: *std.ArrayList(@import("../shard/shard_indexer.zig").IncomingReverseEdge),
            arena: A,
        ) !void {
            const cost_str = try std.fmt.allocPrint(arena, "{d}", .{mi.cost});
            const frows = try arena.dupe(@import("../source/effect.zig").FieldRow, &.{
                .{ .name = "title", .type_tag = "text", .values = &.{mi.title} },
                .{ .name = "note", .type_tag = "string", .values = &.{mi.note} },
                .{ .name = "secret", .type_tag = "string", .values = &.{"top-secret-token"} },
                .{ .name = "label", .type_tag = "string", .values = &.{mi.label} },
                .{ .name = "base_cost", .type_tag = "u64", .values = &.{cost_str} },
            });
            const tgts = try arena.alloc(ids.EntityKey, mi.brands.len);
            const doc_refs = try arena.alloc(@import("../shard/shard_indexer.zig").ReferenceEdge, mi.brands.len);
            for (mi.brands, tgts, doc_refs) |bk, *tk, *dr| {
                tk.* = .{ .kind = "brand", .key = bk };
                dr.* = .{ .field = "brand", .target_kind = "brand", .target_key = bk };
                try rev_out.append(arena, .{
                    .field = "brand",
                    .target_key = bk,
                    .source_kind = "menu",
                    .source_key = mi.key,
                    .source_incarnation = @splat(ord),
                    .source_revision = @splat(ord),
                    .present = true,
                });
            }
            const cbytes = try shard_codec.encodeCanonicalEntity(alloc, frows, &.{.{ .name = "brand", .targets = tgts }});
            defer alloc.free(cbytes);
            const bref = try eng.bodies.append(cbytes);

            const dense_slice = try arena.dupe(f32, &.{ mi.dx, mi.dy });
            const fields = try arena.dupe(@import("wimble_kernel").model.document.Field, &.{
                .{ .field = 0, .value = .{ .string = mi.title } },
                .{ .field = 1, .value = .{ .string = mi.note } },
                .{ .field = 2, .value = .{ .string = "top-secret-token" } },
                .{ .field = 3, .value = .{ .string = mi.label } },
                .{ .field = 4, .value = .{ .u64 = mi.cost } },
                .{ .field = 5, .value = .{ .vector = .{ .dense = dense_slice } } },
                .{ .field = 6, .value = .{ .json = mi.json } },
                .{ .field = 7, .value = .{ .ip = mi.ip } },
            });
            try docs_out.append(arena, .{
                .key = mi.key,
                .op = .put,
                .incarnation = @splat(ord),
                .revision = @splat(ord),
                .body_ref = bref,
                .fields = fields,
                .references = doc_refs,
            });
        }
    };

    var build_arena = std.heap.ArenaAllocator.init(a);
    defer build_arena.deinit();
    const ba = build_arena.allocator();

    var docs_ms: std.ArrayList(IndexedDoc) = .empty;
    var rev_bs: std.ArrayList(@import("../shard/shard_indexer.zig").IncomingReverseEdge) = .empty;
    var docs_m1: std.ArrayList(IndexedDoc) = .empty;
    var docs_m2: std.ArrayList(IndexedDoc) = .empty;
    var rev_b1: std.ArrayList(@import("../shard/shard_indexer.zig").IncomingReverseEdge) = .empty;

    for (menu_inputs, 0..) |mi, i| {
        try WriteHelper.appendMenuDoc(a, &eng_ms, mi, @intCast(i + 1), &docs_ms, &rev_bs, ba);
        if (i < 2) {
            try WriteHelper.appendMenuDoc(a, &eng_m1, mi, @intCast(i + 1), &docs_m1, &rev_b1, ba);
        } else {
            try WriteHelper.appendMenuDoc(a, &eng_m2, mi, @intCast(i + 1), &docs_m2, &rev_b1, ba);
        }
    }

    const ts1 = try rh.clock.now();
    _ = try idx_ms.indexBatch(&eng_ms, ts1, docs_ms.items, &.{});
    _ = try idx_bs.indexBatch(&eng_bs, ts1, &brand_docs, rev_bs.items);
    _ = try idx_m1.indexBatch(&eng_m1, ts1, docs_m1.items, &.{});
    _ = try idx_m2.indexBatch(&eng_m2, ts1, docs_m2.items, &.{});
    _ = try idx_b1.indexBatch(&eng_b1, ts1, &brand_docs, rev_b1.items);

    const voters = [_]t.NodeId{1};
    var meta_single = meta_state.MetaState.init(a);
    defer meta_single.deinit();
    {
        const p1 = try meta_state.encodeCommand(a, .{ .put_placement = .{ .shard_id = 700, .kind = "menu", .range_first = 0, .range_last = std.math.maxInt(u64), .voters = &voters, .epoch = 1 } });
        defer p1.release();
        try meta_single.apply(1, 1, p1.bytes());
        const p2 = try meta_state.encodeCommand(a, .{ .put_placement = .{ .shard_id = 710, .kind = "brand", .range_first = 0, .range_last = std.math.maxInt(u64), .voters = &voters, .epoch = 1 } });
        defer p2.release();
        try meta_single.apply(2, 1, p2.bytes());
    }

    var meta_multi = meta_state.MetaState.init(a);
    defer meta_multi.deinit();
    {
        const p1 = try meta_state.encodeCommand(a, .{ .put_placement = .{ .shard_id = 701, .kind = "menu", .range_first = 0, .range_last = mid, .voters = &voters, .epoch = 1 } });
        defer p1.release();
        try meta_multi.apply(1, 1, p1.bytes());
        const p2 = try meta_state.encodeCommand(a, .{ .put_placement = .{ .shard_id = 702, .kind = "menu", .range_first = mid + 1, .range_last = std.math.maxInt(u64), .voters = &voters, .epoch = 1 } });
        defer p2.release();
        try meta_multi.apply(2, 1, p2.bytes());
        const p3 = try meta_state.encodeCommand(a, .{ .put_placement = .{ .shard_id = 711, .kind = "brand", .range_first = 0, .range_last = std.math.maxInt(u64), .voters = &voters, .epoch = 1 } });
        defer p3.release();
        try meta_multi.apply(3, 1, p3.bytes());
    }

    var router_s = hlc_snapshot.SnapshotRouter.init(a, 1, &rh.clock);
    defer router_s.deinit();
    try router_s.observeClosed(700, ts1);
    try router_s.observeClosed(710, ts1);

    var router_m = hlc_snapshot.SnapshotRouter.init(a, 1, &rh.clock);
    defer router_m.deinit();
    try router_m.observeClosed(701, ts1);
    try router_m.observeClosed(702, ts1);
    try router_m.observeClosed(711, ts1);

    var probe = ModelProbe{};
    var reg = try model_registry.Registry.init(a, &.{.{
        .name = "cross-rerank",
        .version = 1,
        .context = "reg-v1",
        .handle = &probe,
        .retain = ModelProbe.retain,
        .release = ModelProbe.release,
        .score = ModelProbe.score,
    }});
    defer reg.deinit();
    try std.testing.expectEqual(@as(usize, 1), probe.retained.load(.acquire));

    const h_single = [_]qt.ShardHandle{
        .{ .shard_id = 700, .engine = &eng_ms },
        .{ .shard_id = 710, .engine = &eng_bs },
    };
    const h_multi = [_]qt.ShardHandle{
        .{ .shard_id = 701, .engine = &eng_m1 },
        .{ .shard_id = 702, .engine = &eng_m2 },
        .{ .shard_id = 711, .engine = &eng_b1 },
    };

    const env_single = qt.ExecutionEnv{
        .router = &router_s,
        .meta = &meta_single,
        .local_shards = &h_single,
        .models = &reg,
    };
    const env_multi = qt.ExecutionEnv{
        .router = &router_m,
        .meta = &meta_multi,
        .local_shards = &h_multi,
        .models = &reg,
        .local_exec = work_exec,
    };

    // 2-hop relation DAG (`menu -> brand -> menu`) with slots:
    // slot 0: sum(brand.price)
    // slot 1: count_targets(stage 1) (distinct sibling menus sharing a brand)
    // slot 2: count_targets(stage 1, population = .paths) (path multiplicity!)
    const rel_plan = rels.Plan{
        .stages = &.{
            .{ .field = "brand", .target_kind = "brand", .values = .{ .fields = &.{.{ .name = "price", .kind = .u64 }}, .projection = &.{.{ .field = 0 }} } },
            .{ .input = 0, .field = "brand", .direction = .incoming, .target_kind = "menu" },
        },
        .conditions = &.{
            .{ .exists = .{ .stage = 1 } },
            .{ .exists = .{ .stage = 0, .where = 0 } },
        },
        .root = 1,
        .slots = &.{
            .{ .stage = 0, .kind = .u64, .reducer = .sum },
            .{ .stage = 1, .kind = .integer, .reducer = .count_targets },
            .{ .stage = 1, .kind = .integer, .reducer = .count_targets, .population = .paths },
        },
    };

    // (A) Exhaustive `executeSearch` with `relations.slots` in `predicates`, `aggregates`, `order`, and `projection`:
    {
        const ex_req = wire.types.Search{
            .kinds = &.{"menu"},
            .query = .match_all,
            .relations = rel_plan,
            .mode = .nrt,
            .limit = 4,
            .analytics = .{
                .predicates = &.{.{ .compare = .{ .left = .{ .slot = 0 }, .right = .{ .signed = 30 }, .op = .ge } }},
                .projection = &.{ .{ .slot = 0 }, .{ .slot = 1 }, .{ .slot = 2 } },
                .order = &.{.{ .key = .{ .value = .{ .slot = 0 } }, .desc = true }},
                .aggregates = &.{.{ .kind = .sum, .binding = .{ .slot = 0 } }},
            },
        };
        var out_s = try hlc_query.executeSearch(a, env_single, ex_req);
        defer out_s.deinit();
        var out_m = try hlc_query.executeSearch(a, env_multi, ex_req);
        defer out_m.deinit();

        try std.testing.expectEqual(@as(u64, 4), out_s.total_count);
        try std.testing.expectEqual(out_s.total_count, out_m.total_count);
        // Sum of slot 0 across the 4 menus: 30 + (30+50) + 50 + 30 = 190!
        try std.testing.expectEqual(@as(i128, 190), out_s.aggregates[0].sum.?.signed);
        try std.testing.expectEqual(@as(i128, 190), out_m.aggregates[0].sum.?.signed);
        // `left_keys[1]` connects to BOTH B1 and B2 -> sum=80, distinct menu targets=4, paths = 3(via B1) + 2(via B2) = 5!
        try std.testing.expectEqualStrings(left_keys.items[1], out_m.hits[0].key);
        try std.testing.expectEqual(@as(i128, 80), out_m.hits[0].values[0].?.signed);
        try std.testing.expectEqual(@as(i128, 4), out_m.hits[0].values[1].?.signed);
        try std.testing.expectEqual(@as(i128, 5), out_m.hits[0].values[2].?.signed);

        for (out_s.hits, out_m.hits) |hs, hm| {
            try std.testing.expectEqualStrings(hs.key, hm.key);
            try std.testing.expectEqualDeep(hs.values, hm.values);
        }
    }

    // (B) Hybrid `candidate_window` + 2-stage versioned `model_rerank` across ALL 5 feature kinds:
    //     Stage 1 (`keep = 3`) scores all 4 candidates and keeps top 3;
    //     Stage 2 (`keep = 2`) flips `500 - stage1_score` and keeps top 2!
    {
        const m_features = [_]search_model.Feature{
            .{ .value = .{ .slot = 0 } },
            .{ .stored = "title" },
            .{ .stored = "note" },
            .{ .stored = "secret" },
            .{ .current_text = "label" },
            .{ .vector = "dense" },
            .{ .projected_text = .{ .name = "details", .kind = .string, .json = .{ .path = &.{ "items", "color" }, .type = .string } } },
            .{ .projected_text = .{ .name = "address", .kind = .string, .spatial = .ip } },
        };
        const branches = [_]search_window.Branch{
            .{
                .source = .{ .lexical = .{ .nodes = &.{.{ .term = .{ .field = "title", .value = "shared" } }}, .root = 0 } },
                .size = 4,
            },
            .{
                .source = .{ .vector = .{ .field = "dense", .scoring = .{ .nearest = .{ .dense = &.{ 1.0, 0.0 } } } } },
                .size = 4,
                .navigation = .{ .mode = .ann, .ef_search = 8 },
            },
        };
        const stages = [_]search_model.Stage{
            .{ .name = "cross-rerank", .version = 1, .context = &.{1}, .features = &m_features, .keep = 3 },
            .{ .name = "cross-rerank", .version = 1, .context = &.{2}, .features = &m_features, .keep = 2 },
        };
        const win_req = wire.types.Search{
            .kinds = &.{"menu"},
            .query = .match_all,
            .relations = rel_plan,
            .mode = .nrt,
            .limit = 4,
            .analytics = .{
                .fields = &.{.{ .name = "base_cost", .kind = .u64 }},
                .projection = &.{ .{ .field = 0 }, .{ .slot = 0 } },
                .order = &.{.{ .key = .score, .desc = true }},
                .aggregates = &.{.{ .kind = .sum, .binding = .{ .slot = 0 } }},
            },
            .window = .{
                .branches = &branches,
                .fusion = .{ .rrf = 60.0 },
                .size = 4,
                .rerank = &stages,
            },
        };

        var out_s = try hlc_query.executeSearch(a, env_single, win_req);
        defer out_s.deinit();
        var out_m = try hlc_query.executeSearch(a, env_multi, win_req);
        defer out_m.deinit();

        // `total_count == 4` and `aggregates[0].sum == 190` are untouched by `stage.keep = 2`!
        try std.testing.expectEqual(@as(u64, 4), out_m.total_count);
        try std.testing.expectEqual(@as(i128, 190), out_m.aggregates[0].sum.?.signed);
        // `stage 2` `keep = 2` truncates returned window hits to 2 even when `limit = 4`!
        try std.testing.expectEqual(@as(usize, 2), out_m.hits.len);
        try std.testing.expectEqual(out_s.hits.len, out_m.hits.len);
        for (out_s.hits, out_m.hits) |hs, hm| {
            try std.testing.expectEqualStrings(hs.key, hm.key);
            try std.testing.expectApproxEqAbs(hs.score, hm.score, 1e-6);
            // Verify `sort[0]` for `order[0].key == .score` was updated to post-rerank `hm.score`!
            try std.testing.expectApproxEqAbs(@as(f64, hm.score), hm.sort[0].?.real, 1e-6);
            // Verify `values` was truncated back to user `projection.len == 2` (NOT polluted by model features)!
            try std.testing.expectEqual(@as(usize, 2), hm.values.len);
            try std.testing.expectEqualDeep(hs.values, hm.values);
        }
    }
}

test "hlc_query_rerank: 3-node TLS ClusterNode + SDK full_search/model_rerank + frozen window paging + BodyStore snapshot isolation" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    const domain: [16]u8 = "zs-ann2-rerank!!".*;

    const root_env = try envs.Environment.create(a, io, null);
    defer root_env.destroy() catch unreachable;

    var menu_raw = model_schema.Schema.init(a);
    defer menu_raw.deinit();
    _ = try menu_raw.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true });
    _ = try menu_raw.addField(.{ .name = "note", .type = .string, .indexed = false, .stored = true });
    _ = try menu_raw.addField(.{ .name = "secret", .type = .string, .indexed = true, .stored = false });
    _ = try menu_raw.addField(.{ .name = "label", .type = .string, .indexed = true, .stored = false, .fast = true });
    _ = try menu_raw.addField(.{
        .name = "dense",
        .type = .vector,
        .vector_kind = .dense,
        .dimensions = 2,
        .metric = .dot,
        .vector_index = .{ .algorithm = .hnsw },
    });
    _ = try menu_raw.addField(.{ .name = "details", .type = .json });
    _ = try menu_raw.addField(.{ .name = "address", .type = .ip });

    var brand_raw = model_schema.Schema.init(a);
    defer brand_raw.deinit();
    _ = try brand_raw.addField(.{ .name = "name", .type = .text, .indexed = true, .stored = true });
    _ = try brand_raw.addField(.{ .name = "price", .type = .u64, .indexed = true, .stored = true });

    const menu_refs = [_]source_schema.Reference{.{ .name = "brand", .target_kind = "brand" }};
    const creds = [_]gw_config.Credential{.{
        .client = "rerank-client",
        .token_sha256 = rerankTokenHash(),
        .management = true,
    }};

    // Node 1 mounts 0 data shards (pure coordinator!); Shards 801, 802, 803 live on {2, 3}.
    const mid: u64 = std.math.maxInt(u64) / 2;
    const data_voters = [_]t.NodeId{ 2, 3 };
    const meta_voters = [_]t.NodeId{ 1, 2, 3 };
    const shard_specs = [_]ShardSpec{
        .{ .shard_id = 801, .kind = "menu", .range_first = 0, .range_last = mid, .voters = &data_voters, .schema = &menu_raw, .references = &menu_refs },
        .{ .shard_id = 802, .kind = "menu", .range_first = mid + 1, .range_last = std.math.maxInt(u64), .voters = &data_voters, .schema = &menu_raw, .references = &menu_refs },
        .{ .shard_id = 803, .kind = "brand", .range_first = 0, .range_last = std.math.maxInt(u64), .voters = &data_voters, .schema = &brand_raw },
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

    var probe = ModelProbe{};
    const models = [_]model_registry.Entry{.{
        .name = "cross-rerank",
        .version = 1,
        .context = "reg-v1",
        .handle = &probe,
        .retain = ModelProbe.retain,
        .release = ModelProbe.release,
        .score = ModelProbe.score,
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
            // Small `body_part_bytes` so overwrites rotate `.brb` parts and exercise GC!
            .body_part_bytes = 512,
            .checkpoint_wal_bytes = 512 * 1024,
            .tick_ms = 10,
            .query_bindings = .{ .models = &models },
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

    // Connect official `burnish_client` SDK to Node 1 (0 local shards!),
    // negotiating full `Features.search` (`full_search | model_rerank | candidate_window`)!
    const client = try sdk.Client.create(a, io, .{
        .endpoint = .{ .host = "127.0.0.1", .port = nodes[0].?.clientAddress().getPort(), .server_name = "localhost" },
        .trust = .{ .file = "testdata/client-tls/localhost.pem" },
        .credential = "rerank-secret",
        .expected_domain = domain,
        .expected_client = "rerank-client",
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
            var jdoc = try sdk.protocol.json.Document.parse(alloc, json_body, .{ .nodes = 256, .depth = 16 });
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
    };

    // Find 2 keys on Shard 801 (`<= mid`) and 1 key on Shard 802 (`> mid`).
    var k_left0: ?[]u8 = null;
    defer if (k_left0) |k| a.free(k);
    var k_left1: ?[]u8 = null;
    defer if (k_left1) |k| a.free(k);
    var k_right0: ?[]u8 = null;
    defer if (k_right0) |k| a.free(k);
    var seq_i: usize = 0;
    while (k_left0 == null or k_left1 == null or k_right0 == null) : (seq_i += 1) {
        const k = try std.fmt.allocPrint(a, "dish-{d}", .{seq_i});
        const dig = try ids.entityDigest(.{ .kind = "menu", .key = k });
        const h = std.mem.readInt(u64, dig[0..8], .big);
        if (h <= mid and k_left0 == null) {
            k_left0 = k;
        } else if (h <= mid and k_left1 == null) {
            k_left1 = k;
        } else if (h > mid and k_right0 == null) {
            k_right0 = k;
        } else {
            a.free(k);
        }
    }

    // Put brand `B` (price = 31) and 3 menu entities across Shards 801 & 802, then PATCH `k_right0`'s title!
    try Exchange.mutateJson(a, io, client, domain, .put, "brand", "B", "put-b", "{\"fields\":{\"name\":\"roastery\",\"price\":31}}");
    try Exchange.mutateJson(
        a,
        io,
        client,
        domain,
        .put,
        "menu",
        k_left0.?,
        "put-l0",
        "{\"fields\":{\"title\":\"shared term\",\"note\":\"std\",\"secret\":\"classified-0\",\"label\":\" drip \",\"dense\":[1.0,0.0],\"details\":{\"items\":[{\"color\":\"silver\"}]},\"address\":\"127.0.0.1\"},\"references\":{\"brand\":[{\"kind\":\"brand\",\"key\":\"B\"}]}}",
    );
    try Exchange.mutateJson(
        a,
        io,
        client,
        domain,
        .put,
        "menu",
        k_left1.?,
        "put-l1",
        "{\"fields\":{\"title\":\"shared other\",\"note\":\"vip\",\"secret\":\"classified-1\",\"label\":\"pour\",\"dense\":[0.6,0.4],\"details\":{\"items\":[{\"color\":\"gold\"}]},\"address\":\"127.0.0.2\"},\"references\":{\"brand\":[{\"kind\":\"brand\",\"key\":\"B\"}]}}",
    );
    try Exchange.mutateJson(
        a,
        io,
        client,
        domain,
        .put,
        "menu",
        k_right0.?,
        "put-r0",
        "{\"fields\":{\"title\":\"shared term\",\"note\":\"vip\",\"secret\":\"classified-2\",\"label\":\"coldbrew\",\"dense\":[0.8,0.2],\"details\":{\"items\":[{\"color\":\"silver\"}]},\"address\":\"127.0.0.1\"},\"references\":{\"brand\":[{\"kind\":\"brand\",\"key\":\"B\"}]}}",
    );
    // Exercise `PATCH` (`BRPAT001` -> `BREBDY01` merge) on `k_right0` so `BodyRef` on patched entities is proven!
    try Exchange.mutateJson(
        a,
        io,
        client,
        domain,
        .patch,
        "menu",
        k_right0.?,
        "patch-r0",
        "{\"fields\":{\"title\":\"shared term patched\"}}",
    );

    const rel_plan = rels.Plan{
        .stages = &.{.{
            .field = "brand",
            .target_kind = "brand",
            .values = .{ .fields = &.{.{ .name = "price", .kind = .u64 }}, .projection = &.{.{ .field = 0 }} },
        }},
        .conditions = &.{.{ .exists = .{ .stage = 0 } }},
        .root = 0,
        .slots = &.{.{ .stage = 0, .kind = .u64, .reducer = .sum }},
    };

    const m_features = [_]search_model.Feature{
        .{ .value = .{ .slot = 0 } },
        .{ .stored = "title" },
        .{ .stored = "note" },
        .{ .stored = "secret" },
        .{ .current_text = "label" },
        .{ .vector = "dense" },
        .{ .projected_text = .{ .name = "details", .kind = .string, .json = .{ .path = &.{ "items", "color" }, .type = .string } } },
        .{ .projected_text = .{ .name = "address", .kind = .string, .spatial = .ip } },
    };
    const branches = [_]search_window.Branch{
        .{ .source = .{ .lexical = .{ .nodes = &.{.{ .term = .{ .field = "title", .value = "shared" } }}, .root = 0 } }, .size = 3 },
        .{ .source = .{ .vector = .{ .field = "dense", .scoring = .{ .nearest = .{ .dense = &.{ 1.0, 0.0 } } } } }, .size = 3, .navigation = .{ .mode = .ann, .ef_search = 8 } },
    };
    const stages = [_]search_model.Stage{.{
        .name = "cross-rerank",
        .version = 1,
        .context = &.{1},
        .features = &m_features,
        .keep = 3,
    }};

    // 1. Frozen candidate-window cursor paging (`limit = 1`, `window.size = 3`):
    //    Page 1 invokes `ModelProbe.score` ONCE; subsequent mutations + `next_page`
    //    (`seq = 2`, replay `seq = 2`, `seq = 3`, empty `seq = 4`) NEVER re-invoke the model!
    {
        var sreq: ?*sdk.Request = try sdk.Request.search(client.environment(), .{
            .kinds = &.{"menu"},
            .query = .match_all,
            .relations = rel_plan,
            .mode = .fresh,
            .limit = 1,
            .analytics = .{
                .projection = &.{.{ .slot = 0 }},
                .aggregates = &.{.{ .kind = .sum, .binding = .{ .slot = 0 } }},
            },
            .window = .{ .branches = &branches, .fusion = .{ .rrf = 60.0 }, .size = 3, .rerank = &stages },
            .page = .{ .lifetime_ns = 30 * std.time.ns_per_s },
        }, 256 * 1024);
        defer if (sreq) |r| r.release();
        const p1_res = try Exchange.call(io, client, &sreq);
        defer p1_res.release();
        try std.testing.expect(p1_res.value() == .search);
        const p1 = p1_res.value().search;
        try std.testing.expectEqual(@as(u64, 3), p1.count);
        try std.testing.expectEqual(@as(i128, 93), p1.aggregates[0].sum.?.signed);
        try std.testing.expectEqual(@as(usize, 1), p1.hits.len);
        // `k_left1` has `"other"` (+100), `"vip"` (+5), `"gold"` (+7), `"127.0.0.2"` (+3) -> highest reranked score!
        try std.testing.expectEqualStrings(k_left1.?, p1.hits[0].key);
        try std.testing.expectEqual(@as(i128, 31), p1.hits[0].values[0].?.signed);
        try std.testing.expect(p1.window != null);
        try std.testing.expectEqual(@as(usize, 1), probe.calls.load(.acquire));

        const cursor = try a.dupe(u8, p1.page.?.cursor);
        defer a.free(cursor);

        // Mutate brand `B` price `31 -> 100` AND overwrite `k_right0` title between Page 1 and Page 2!
        try Exchange.mutateJson(a, io, client, domain, .patch, "brand", "B", "patch-b-100", "{\"fields\":{\"price\":100}}");
        try Exchange.mutateJson(a, io, client, domain, .patch, "menu", k_right0.?, "patch-r0-after", "{\"fields\":{\"title\":\"completely mutated after page1\"}}");

        // Page 2 (`seq = 2`) + idempotent replay (`seq = 2`):
        // `k_right0` had `"patched"` (+25) + `"term"` (+10) -> ranked #2 on Page 1!
        for (0..2) |_| {
            var nreq: ?*sdk.Request = try sdk.Request.nextPage(client.environment(), .{ .cursor = cursor, .sequence = 2, .size = 1 });
            defer if (nreq) |r| r.release();
            const p2_res = try Exchange.call(io, client, &nreq);
            defer p2_res.release();
            try std.testing.expect(p2_res.value() == .search);
            const p2 = p2_res.value().search;
            try std.testing.expectEqual(p1.view, p2.view);
            try std.testing.expectEqualDeep(p1.window, p2.window);
            try std.testing.expectEqual(@as(u64, 3), p2.count);
            try std.testing.expectEqual(@as(i128, 93), p2.aggregates[0].sum.?.signed);
            try std.testing.expectEqual(@as(usize, 1), p2.hits.len);
            try std.testing.expectEqualStrings(k_right0.?, p2.hits[0].key);
            try std.testing.expectEqual(@as(i128, 31), p2.hits[0].values[0].?.signed);
        }

        // Page 3 (`seq = 3`): returns `k_left0` (#3)!
        {
            var nreq: ?*sdk.Request = try sdk.Request.nextPage(client.environment(), .{ .cursor = cursor, .sequence = 3, .size = 1 });
            defer if (nreq) |r| r.release();
            const p3_res = try Exchange.call(io, client, &nreq);
            defer p3_res.release();
            try std.testing.expect(p3_res.value() == .search);
            const p3 = p3_res.value().search;
            try std.testing.expectEqual(@as(usize, 1), p3.hits.len);
            try std.testing.expectEqualStrings(k_left0.?, p3.hits[0].key);
            try std.testing.expectEqual(@as(i128, 93), p3.aggregates[0].sum.?.signed);
        }

        // Page 4 (`seq = 4`): trailing empty page still carries frozen `aggregates` & `WindowReport`!
        {
            var nreq: ?*sdk.Request = try sdk.Request.nextPage(client.environment(), .{ .cursor = cursor, .sequence = 4, .size = 1 });
            defer if (nreq) |r| r.release();
            const p4_res = try Exchange.call(io, client, &nreq);
            defer p4_res.release();
            try std.testing.expect(p4_res.value() == .search);
            const p4 = p4_res.value().search;
            try std.testing.expectEqual(@as(usize, 0), p4.hits.len);
            try std.testing.expectEqual(@as(i128, 93), p4.aggregates[0].sum.?.signed);
            try std.testing.expectEqualDeep(p1.window, p4.window);
        }

        // Model callback count is STILL 1 across all 4 pages + replay!
        try std.testing.expectEqual(@as(usize, 1), probe.calls.load(.acquire));

        var creq: ?*sdk.Request = try sdk.Request.closePage(client.environment(), cursor);
        defer if (creq) |r| r.release();
        const cres = try Exchange.call(io, client, &creq);
        defer cres.release();
        try std.testing.expect(cres.value() == .page_closed);
        try std.testing.expectEqual(@as(usize, 0), nodes[0].?.page_store.currentCachedBytes());
    }

    // 2. Snapshot isolation of `BodyStore` (`BREBDY01`) under concurrent overwrites & disk checkpointing:
    //    Pin Shard 801's current `*Generation` on Node 2, overwrite `k_left1` 4 times (rotating 512B `.brb` parts!)
    //    and force `saveCheckpointDisk` on Node 2 — `hasExternalReaders()` MUST defer `.brb` deletion so reading
    //    the pinned snapshot via `at_least` / `exact_read_ts` still reads `"shared other"`!
    {
        const w2 = blk_w2: {
            nodes[1].?.raft_lock.lockUncancelable(io);
            defer nodes[1].?.raft_lock.unlock(io);
            break :blk_w2 nodes[1].?.local_shards.get(801).?;
        };
        const sh2 = w2.shardHandle();
        const pinned_ts = w2.currentClosedTs();
        const pinned_gen = switch (try sh2.acquireGenerationAt(pinned_ts)) {
            .ready => |g| g,
            else => unreachable,
        };
        var gen_released = false;
        defer if (!gen_released) pinned_gen.release();

        for (0..4) |ow| {
            var rbuf: [32]u8 = undefined;
            const rid = try std.fmt.bufPrint(&rbuf, "ow-l1-{d}", .{ow});
            var jbuf: [256]u8 = undefined;
            const jb = try std.fmt.bufPrint(&jbuf, "{{\"fields\":{{\"title\":\"overwritten generation {d} padding text to rotate zsb parts\"}}}}", .{ow});
            try Exchange.mutateJson(a, io, client, domain, .patch, "menu", k_left1.?, rid, jb);
        }

        // Force disk checkpoint on Node 2 while `pinned_gen` has external reader (`!canGarbageCollectBodyParts()`)!
        {
            w2.lock.lockUncancelable(io);
            const can_gc = w2.engine.canGarbageCollectBodyParts();
            w2.lock.unlock(io);
            try std.testing.expect(!can_gc);
            _ = try w2.saveCheckpointDisk();
        }

        // Evaluate `materializeShardWindow` directly against `pinned_gen` + `w2`'s `BodyReader`:
        // `k_left1`'s `.stored("title")` MUST still be `"shared other"` (NOT `"overwritten..."` and NOT missing `.brb`)!
        const only_title = [_]search_model.Feature{.{ .stored = "title" }};
        const cands = [_]qt.WindowCandidateInput{.{ .key = k_left1.?, .score = 1.0 }};
        const mres = try @import("hlc_query_window.zig").materializeShardWindow(
            a,
            pinned_gen,
            sh2.bodyReader(),
            .{},
            null,
            &only_title,
            null,
            null,
            &cands,
            1,
            1_000_000,
            64 * 1024 * 1024,
            null,
        );
        defer {
            qt.freeSearchHits(a, mres.hits);
            if (mres.feature_arena) |ar| {
                ar.deinit();
                a.destroy(ar);
            }
        }
        try std.testing.expectEqual(@as(usize, 1), mres.feature_rows.len);
        try std.testing.expectEqual(@as(usize, 1), mres.feature_rows[0].values[0].text.len);
        try std.testing.expectEqualStrings("shared other", mres.feature_rows[0].values[0].text[0]);

        // Release `pinned_gen`; the very next idle `saveCheckpointDisk()` prunes the
        // retired snapshot slot and unlinks superseded `.brb` parts cleanly!
        pinned_gen.release();
        gen_released = true;
        _ = try w2.saveCheckpointDisk();
        {
            w2.lock.lockUncancelable(io);
            defer w2.lock.unlock(io);
            try std.testing.expect(w2.engine.canGarbageCollectBodyParts());
            try std.testing.expect(!w2.engine.hasUnreferencedOrFragmentedBodyParts());
        }
    }

    // 2b. Zero-feature `model_rerank` stage (`features = &.{}`) over 0-local-shard remote RPC!
    {
        const zero_feat_stages = [_]search_model.Stage{.{
            .name = "cross-rerank",
            .version = 1,
            .context = &.{3},
            .features = &.{},
            .keep = 2,
        }};
        var zreq: ?*sdk.Request = try sdk.Request.search(client.environment(), .{
            .kinds = &.{"menu"},
            .query = .match_all,
            .mode = .fresh,
            .limit = 2,
            .window = .{ .branches = &branches, .fusion = .{ .rrf = 60.0 }, .size = 3, .rerank = &zero_feat_stages },
        }, 256 * 1024);
        defer if (zreq) |r| r.release();
        const zres = try Exchange.call(io, client, &zreq);
        defer zres.release();
        try std.testing.expect(zres.value() == .search);
        try std.testing.expectEqual(@as(usize, 2), zres.value().search.hits.len);
    }

    // 3. Error contract verification over live SDK:
    //    (a) Unknown model version (`version = 99`) -> `.invalid_input`
    //    (b) Non-finite `NaN` model score (`context = &.{0}`) -> `.invalid_input`
    //    (c) `FieldTypeMismatch` in `model_rerank` feature on 0-local-shard coordinator (even when 0 docs match!) -> `.invalid_input`
    {
        const bad_ver_stages = [_]search_model.Stage{.{
            .name = "cross-rerank",
            .version = 99,
            .features = &.{.{ .stored = "title" }},
            .keep = 1,
        }};
        var req_ver: ?*sdk.Request = try sdk.Request.search(client.environment(), .{
            .kinds = &.{"menu"},
            .query = .match_all,
            .mode = .nrt,
            .limit = 1,
            .window = .{ .branches = &branches, .fusion = .{ .rrf = 60.0 }, .size = 2, .rerank = &bad_ver_stages },
        }, 256 * 1024);
        defer if (req_ver) |r| r.release();
        const res_ver = try Exchange.call(io, client, &req_ver);
        defer res_ver.release();
        try std.testing.expect(res_ver.value() == .failure);
        try std.testing.expectEqual(wire.types.Code.invalid_input, res_ver.value().failure.code);

        const nan_stages = [_]search_model.Stage{.{
            .name = "cross-rerank",
            .version = 1,
            .context = &.{0},
            .features = &m_features,
            .keep = 1,
        }};
        var req_nan: ?*sdk.Request = try sdk.Request.search(client.environment(), .{
            .kinds = &.{"menu"},
            .query = .match_all,
            .relations = rel_plan,
            .mode = .fresh,
            .limit = 1,
            .window = .{ .branches = &branches, .fusion = .{ .rrf = 60.0 }, .size = 2, .rerank = &nan_stages },
        }, 256 * 1024);
        defer if (req_nan) |r| r.release();
        const res_nan = try Exchange.call(io, client, &req_nan);
        defer res_nan.release();
        try std.testing.expect(res_nan.value() == .failure);
        try std.testing.expectEqual(wire.types.Code.invalid_input, res_nan.value().failure.code);

        // `note` is `.string` (NOT `.vector`), and outer query matches 0 docs (`term = "nonexistent"`):
        // coordinator `retain_schema` validation MUST still reject with `.invalid_input`!
        const mismatch_stages = [_]search_model.Stage{.{
            .name = "cross-rerank",
            .version = 1,
            .context = &.{1},
            .features = &.{.{ .vector = "note" }},
            .keep = 1,
        }};
        var req_mm: ?*sdk.Request = try sdk.Request.search(client.environment(), .{
            .kinds = &.{"menu"},
            .query = .{ .term = .{ .field = "title", .value = "nonexistent_term_xyz" } },
            .mode = .nrt,
            .limit = 1,
            .window = .{ .branches = &branches, .fusion = .{ .rrf = 60.0 }, .size = 2, .rerank = &mismatch_stages },
        }, 256 * 1024);
        defer if (req_mm) |r| r.release();
        const res_mm = try Exchange.call(io, client, &req_mm);
        defer res_mm.release();
        try std.testing.expect(res_mm.value() == .failure);
        try std.testing.expectEqual(wire.types.Code.invalid_input, res_mm.value().failure.code);

        // (d) Invalid `stage.values` (`price` on `brand` is `.u64`, declared as `.string`)
        //     when outer query matches 0 root docs -> MUST still reject with `.invalid_input`!
        const bad_rel_plan = rels.Plan{
            .stages = &.{.{
                .field = "brand",
                .target_kind = "brand",
                .values = .{ .fields = &.{.{ .name = "price", .kind = .string }}, .projection = &.{.{ .field = 0 }} },
            }},
            .conditions = &.{.{ .exists = .{ .stage = 0 } }},
            .root = 0,
            .slots = &.{.{ .stage = 0, .kind = .string, .reducer = .min }},
        };
        var req_br: ?*sdk.Request = try sdk.Request.search(client.environment(), .{
            .kinds = &.{"menu"},
            .query = .{ .term = .{ .field = "title", .value = "nonexistent_root_doc_xyz" } },
            .relations = bad_rel_plan,
            .mode = .nrt,
            .limit = 1,
        }, 256 * 1024);
        defer if (req_br) |r| r.release();
        const res_br = try Exchange.call(io, client, &req_br);
        defer res_br.release();
        try std.testing.expect(res_br.value() == .failure);
        try std.testing.expectEqual(wire.types.Code.invalid_input, res_br.value().failure.code);
    }
}

test "hlc_query_rerank: >=64KiB BodyStore compaction Anchor rebind across Warm Restart + 2D point slots with all-null shard + lookup budget exhaustion" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    const ShardWorker = @import("shard_worker.zig").ShardWorker;
    const shard_state = @import("../shard/shard_state.zig");

    const root_env = try envs.Environment.create(a, io, null);
    defer root_env.destroy() catch unreachable;
    const mem_env = try budget.Budget.createEnvironment(root_env, 128 * 1024 * 1024);
    defer mem_env.destroy() catch unreachable;

    // Part A: `>= 64 KiB` sealed `.brb` part fragmentation compaction + `Anchor.bodyRef`
    // rebind in `ShardIndexer.current` & `BRIMAGE5` across Warm Restart!
    {
        var w_dir = std.testing.tmpDir(.{});
        defer w_dir.cleanup();
        var raw_s = model_schema.Schema.init(a);
        defer raw_s.deinit();
        _ = try raw_s.addField(.{ .name = "body", .type = .text, .indexed = true, .stored = true });

        const s_schema = try source_schema.Schema.create(mem_env, "article", &raw_s, &.{});
        defer s_schema.release();
        const limits = LaneLimits{ .heap = 32 * 1024 * 1024, .disk = 128 * 1024 * 1024, .mapping = 128 * 1024 * 1024 };
        const domain: [16]u8 = @splat(0x42);

        var worker = try ShardWorker.open(mem_env, mem_env, w_dir.dir, domain, 901, 0, std.math.maxInt(u64), @splat(0x41), s_schema, limits, 72 * 1024);
        var worker_open = true;
        defer if (worker_open) worker.destroy();

        // Write 12 entities with ~8 KiB pseudo-random hex payloads so compressed `part_id = 1`
        // exceeds 64 KiB and rolls over into `part_id = 2`.
        var prng = std.Random.DefaultPrng.init(0xC0FFEE1234);
        const rnd = prng.random();
        var expected_e0_text: []u8 = &.{};
        defer if (expected_e0_text.len != 0) a.free(expected_e0_text);

        var log_idx: u64 = 1;
        for (0..18) |i| {
            var raw_bytes: [4200]u8 = undefined;
            rnd.bytes(&raw_bytes);
            const hex_str = std.fmt.bytesToHex(raw_bytes, .lower);
            const full_text = try std.fmt.allocPrint(a, "keepword-{d} {s}", .{ i, &hex_str });
            defer a.free(full_text);
            if (i == 0) expected_e0_text = try a.dupe(u8, full_text);

            const cbody = try shard_codec.encodeCanonicalEntity(a, &.{
                .{ .name = "body", .type_tag = "text", .values = &.{full_text} },
            }, &.{});
            defer a.free(cbody);
            var kbuf: [32]u8 = undefined;
            const key = try std.fmt.bufPrint(&kbuf, "art-{d:0>2}", .{i});
            var req_dig: [32]u8 = @splat(0);
            std.mem.writeInt(u64, req_dig[0..8], i + 1, .little);
            const batch = try shard_state.encodeBatch(a, 901, &.{.{
                .op = .put,
                .key = key,
                .request_id = "",
                .request_digest = req_dig,
                .body = cbody,
            }});
            defer batch.release();
            var outs: std.ArrayList(shard_state.ItemOutcome) = .empty;
            defer outs.deinit(a);
            try worker.applyCommitted(a, log_idx, 1, log_idx * 100, batch.bytes(), &outs, null);
            log_idx += 1;
        }
        try worker.engine.bodies.flush();
        try std.testing.expect(worker.engine.bodies.parts.items.len >= 2);
        try std.testing.expect(worker.engine.bodies.partDiskBytes(1) >= 64 * 1024);
        try std.testing.expectEqual(@as(u32, 1), worker.engine.state.entities.get("art-00").?.body_ref.part_id);

        // Delete `art-01`..`art-16` so `part_id = 1` drops well below 50% live ratio!
        for (1..17) |i| {
            var kbuf: [32]u8 = undefined;
            const key = try std.fmt.bufPrint(&kbuf, "art-{d:0>2}", .{i});
            var req_dig: [32]u8 = @splat(0xEE);
            std.mem.writeInt(u64, req_dig[0..8], i + 100, .little);
            const batch = try shard_state.encodeBatch(a, 901, &.{.{
                .op = .delete,
                .key = key,
                .request_id = "",
                .request_digest = req_dig,
                .body = &.{},
            }});
            defer batch.release();
            var outs: std.ArrayList(shard_state.ItemOutcome) = .empty;
            defer outs.deinit(a);
            try worker.applyCommitted(a, log_idx, 1, log_idx * 100, batch.bytes(), &outs, null);
            log_idx += 1;
        }

        // Run `saveCheckpointDisk()`: `part_id = 1` MUST be compacted into active part and unlinked!
        _ = try worker.saveCheckpointDisk();
        const new_part = worker.engine.state.entities.get("art-00").?.body_ref.part_id;
        try std.testing.expect(new_part > 1);
        for (worker.engine.bodies.parts.items) |pid| {
            try std.testing.expect(pid != 1);
        }

        const only_body = [_]search_model.Feature{.{ .stored = "body" }};
        const cands = [_]qt.WindowCandidateInput{.{ .key = "art-00", .score = 1.0 }};

        // 1) Live `ShardIndexer.current` reads relocated `art-00` body cleanly!
        {
            const sh = worker.shardHandle();
            const gen = switch (try sh.acquireGenerationAt(worker.currentClosedTs())) {
                .ready => |g| g,
                else => unreachable,
            };
            defer gen.release();
            const mres = try @import("hlc_query_window.zig").materializeShardWindow(a, gen, sh.bodyReader(), .{}, null, &only_body, null, null, &cands, 1, 5_000_000, 64 * 1024 * 1024, null);
            defer {
                qt.freeSearchHits(a, mres.hits);
                if (mres.feature_arena) |ar| {
                    ar.deinit();
                    a.destroy(ar);
                }
            }
            try std.testing.expectEqualStrings(expected_e0_text, mres.feature_rows[0].values[0].text[0]);
        }

        // 2) Close and reopen `ShardWorker` via Warm Restart (`BRIMAGE5` adopted without re-index):
        //    persisted `BRIMAGE5` MUST also carry the rebound `BodyRef`!
        worker.destroy();
        worker_open = false;

        var reopened = try ShardWorker.open(mem_env, mem_env, w_dir.dir, domain, 901, 0, std.math.maxInt(u64), @splat(0x42), s_schema, limits, 72 * 1024);
        var reopened_open = true;
        defer if (reopened_open) reopened.destroy();
        try std.testing.expect(reopened.adopted_restart_image);
        {
            const sh = reopened.shardHandle();
            const gen = switch (try sh.acquireGenerationAt(reopened.currentClosedTs())) {
                .ready => |g| g,
                else => unreachable,
            };
            defer gen.release();
            const mres = try @import("hlc_query_window.zig").materializeShardWindow(a, gen, sh.bodyReader(), .{}, null, &only_body, null, null, &cands, 1, 5_000_000, 64 * 1024 * 1024, null);
            defer {
                qt.freeSearchHits(a, mres.hits);
                if (mres.feature_arena) |ar| {
                    ar.deinit();
                    a.destroy(ar);
                }
            }
            try std.testing.expectEqualStrings(expected_e0_text, mres.feature_rows[0].values[0].text[0]);
        }

        // 3) Simulate a crash between Phase B `BRIMAGE5` and Phase C `shard.ckpt` at unchanged
        //    `(applied_index, live_count)` by saving a `BRIMAGE5` stamped with a mismatched
        //    `body_refs_digest`, then reopening `ShardWorker` — `open` MUST detect the digest
        //    mismatch and rebuild deterministically from canonical `BodyStore`!
        {
            const io_buf = try a.alloc(u8, 64 * 1024);
            defer a.free(io_buf);
            const mismatched_digest = reopened.engine.state.bodyRefsDigest() ^ 0xDEAD_BEEF_CAFE_BABE;
            try @import("../storage/restart.zig").save(
                mem_env,
                .{ .store = reopened.restart_store, .scope = 901, .identity = reopened.restart_identity, .body_refs_digest = mismatched_digest },
                w_dir.dir,
                reopened.indexer.account,
                reopened.indexer.current,
                reopened.currentClosedTs(),
                reopened.engine.state.applied_index,
                io_buf,
                null,
            );
        }
        reopened.destroy();
        reopened_open = false;

        var recovered = try ShardWorker.open(mem_env, mem_env, w_dir.dir, domain, 901, 0, std.math.maxInt(u64), @splat(0x43), s_schema, limits, 72 * 1024);
        defer recovered.destroy();
        try std.testing.expect(!recovered.adopted_restart_image);
        {
            const sh = recovered.shardHandle();
            const gen = switch (try sh.acquireGenerationAt(recovered.currentClosedTs())) {
                .ready => |g| g,
                else => unreachable,
            };
            defer gen.release();
            const mres = try @import("hlc_query_window.zig").materializeShardWindow(a, gen, sh.bodyReader(), .{}, null, &only_body, null, null, &cands, 1, 5_000_000, 64 * 1024 * 1024, null);
            defer {
                qt.freeSearchHits(a, mres.hits);
                if (mres.feature_arena) |ar| {
                    ar.deinit();
                    a.destroy(ar);
                }
            }
            try std.testing.expectEqualStrings(expected_e0_text, mres.feature_rows[0].values[0].text[0]);
        }
    }

    // Part B: 2D `.point` `min`/`max` `relations.slots` where Shard 2 has ONLY dangling/missing
    // targets (all-`null` shard slice!) + `work_units` exhaustion mid-`lookup` -> `QueryTooComplex`!
    {
        var wal_dir = std.testing.tmpDir(.{});
        defer wal_dir.cleanup();
        var s1_dir = std.testing.tmpDir(.{});
        defer s1_dir.cleanup();
        var s2_dir = std.testing.tmpDir(.{});
        defer s2_dir.cleanup();
        var t_dir = std.testing.tmpDir(.{});
        defer t_dir.cleanup();

        var opened = try raft_host.RaftHost.open(a, io, wal_dir.dir, 1, 64 * 1024);
        defer opened.recovery.deinit();
        var rh = opened.host;
        defer rh.deinit();

        var item_raw = model_schema.Schema.init(a);
        defer item_raw.deinit();
        _ = try item_raw.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true });
        const item_schema = try source_schema.Schema.create(mem_env, "item", &item_raw, &.{.{ .name = "store", .target_kind = "store" }});
        defer item_schema.release();

        var store_raw = model_schema.Schema.init(a);
        defer store_raw.deinit();
        _ = try store_raw.addField(.{ .name = "coords", .type = .point, .dimensions = 2, .indexed = true, .stored = true, .fast = true });
        const store_schema = try source_schema.Schema.create(mem_env, "store", &store_raw, &.{});
        defer store_schema.release();

        const limits = LaneLimits{ .heap = 16 * 1024 * 1024, .disk = 32 * 1024 * 1024, .mapping = 32 * 1024 * 1024 };
        var eng1 = try ShardEngine.open(a, io, s1_dir.dir, 911, 64 * 1024);
        defer eng1.deinit();
        var idx1 = try ShardIndexer.create(mem_env, s1_dir.dir, 911, @splat(0x91), item_schema, limits, &eng1);
        defer idx1.deinit();

        var eng2 = try ShardEngine.open(a, io, s2_dir.dir, 912, 64 * 1024);
        defer eng2.deinit();
        var idx2 = try ShardIndexer.create(mem_env, s2_dir.dir, 912, @splat(0x92), item_schema, limits, &eng2);
        defer idx2.deinit();

        var eng_t = try ShardEngine.open(a, io, t_dir.dir, 913, 64 * 1024);
        defer eng_t.deinit();
        var idx_t = try ShardIndexer.create(mem_env, t_dir.dir, 913, @splat(0x93), store_schema, limits, &eng_t);
        defer idx_t.deinit();

        const mid: u64 = std.math.maxInt(u64) / 2;
        var k1: ?[]u8 = null;
        defer if (k1) |k| a.free(k);
        var k2: ?[]u8 = null;
        defer if (k2) |k| a.free(k);
        var n: usize = 0;
        while (k1 == null or k2 == null) : (n += 1) {
            const k = try std.fmt.allocPrint(a, "it-{d}", .{n});
            const dig = try ids.entityDigest(.{ .kind = "item", .key = k });
            const h = std.mem.readInt(u64, dig[0..8], .big);
            if (h <= mid and k1 == null) k1 = k else if (h > mid and k2 == null) k2 = k else a.free(k);
        }

        const ts = try rh.clock.now();
        // Shard 911 (`k1`) points to live `"S1"`; Shard 912 (`k2`) points ONLY to dangling `"S_MISSING"` -> all-null 2D `.point` slice on Shard 912!
        _ = try idx1.indexBatch(&eng1, ts, &.{.{
            .key = k1.?,
            .op = .put,
            .incarnation = @splat(1),
            .revision = @splat(1),
            .fields = &.{.{ .field = 0, .value = .{ .string = "alpha" } }},
            .references = &.{.{ .field = "store", .target_kind = "store", .target_key = "S1" }},
        }}, &.{});
        _ = try idx2.indexBatch(&eng2, ts, &.{.{
            .key = k2.?,
            .op = .put,
            .incarnation = @splat(2),
            .revision = @splat(2),
            .fields = &.{.{ .field = 0, .value = .{ .string = "alpha" } }},
            .references = &.{.{ .field = "store", .target_kind = "store", .target_key = "S_MISSING" }},
        }}, &.{});
        _ = try idx_t.indexBatch(&eng_t, ts, &.{.{
            .key = "S1",
            .op = .put,
            .incarnation = @splat(3),
            .revision = @splat(3),
            .fields = &.{.{ .field = 0, .value = .{ .point = &.{ 12.5, 34.5 } } }},
        }}, &.{.{
            .field = "store",
            .target_key = "S1",
            .source_kind = "item",
            .source_key = k1.?,
            .source_incarnation = @splat(1),
            .source_revision = @splat(1),
            .present = true,
        }});

        const voters = [_]t.NodeId{1};
        var meta = meta_state.MetaState.init(a);
        defer meta.deinit();
        {
            const p1 = try meta_state.encodeCommand(a, .{ .put_placement = .{ .shard_id = 911, .kind = "item", .range_first = 0, .range_last = mid, .voters = &voters, .epoch = 1 } });
            defer p1.release();
            try meta.apply(1, 1, p1.bytes());
            const p2 = try meta_state.encodeCommand(a, .{ .put_placement = .{ .shard_id = 912, .kind = "item", .range_first = mid + 1, .range_last = std.math.maxInt(u64), .voters = &voters, .epoch = 1 } });
            defer p2.release();
            try meta.apply(2, 1, p2.bytes());
            const p3 = try meta_state.encodeCommand(a, .{ .put_placement = .{ .shard_id = 913, .kind = "store", .range_first = 0, .range_last = std.math.maxInt(u64), .voters = &voters, .epoch = 1 } });
            defer p3.release();
            try meta.apply(3, 1, p3.bytes());
        }
        var router = hlc_snapshot.SnapshotRouter.init(a, 1, &rh.clock);
        defer router.deinit();
        try router.observeClosed(911, ts);
        try router.observeClosed(912, ts);
        try router.observeClosed(913, ts);

        const handles = [_]qt.ShardHandle{
            .{ .shard_id = 911, .engine = &eng1 },
            .{ .shard_id = 912, .engine = &eng2 },
            .{ .shard_id = 913, .engine = &eng_t },
        };
        const qenv = qt.ExecutionEnv{ .router = &router, .meta = &meta, .local_shards = &handles };

        // Encode a 16-byte 2D point bound (`[0.0, 0.0]` in Core's big-endian order-preserving float encoding)!
        const float_enc = @import("wimble_kernel").values.float.encode;
        var pt_zero: [16]u8 = undefined;
        std.mem.writeInt(u64, pt_zero[0..8], float_enc(0.0), .big);
        std.mem.writeInt(u64, pt_zero[8..16], float_enc(0.0), .big);

        const pt_rel = rels.Plan{
            .stages = &.{.{
                .field = "store",
                .target_kind = "store",
                .values = .{ .fields = &.{.{ .name = "coords", .kind = .point }}, .projection = &.{.{ .field = 0 }} },
            }},
            .slots = &.{.{ .stage = 0, .kind = .point, .reducer = .min }},
        };
        const pt_req = wire.types.Search{
            .kinds = &.{"item"},
            .query = .match_all,
            .relations = pt_rel,
            .mode = .nrt,
            .limit = 4,
            .analytics = .{
                .predicates = &.{.{ .compare = .{ .left = .{ .slot = 0 }, .right = .{ .bytes = &pt_zero }, .op = .gt } }},
                .order = &.{.{ .key = .{ .value = .{ .slot = 0 } }, .desc = true }},
                .projection = &.{.{ .slot = 0 }},
            },
        };
        var pt_out = try hlc_query.executeSearch(a, qenv, pt_req);
        defer pt_out.deinit();
        try std.testing.expectEqual(@as(u64, 1), pt_out.total_count);
        try std.testing.expectEqualStrings(k1.?, pt_out.hits[0].key);
        try std.testing.expectEqual(@as(usize, 16), pt_out.hits[0].values[0].?.bytes.len);

        // Tiny `work_units` budget exhausting mid-`lookup` MUST return `error.QueryTooComplex` (NEVER `IncompleteLookup` or silent truncation)!
        var tiny_env = qenv;
        tiny_env.work_units = 6;
        try std.testing.expectError(error.QueryTooComplex, hlc_query.executeSearch(a, tiny_env, pt_req));
    }
}
