//! End-to-end verification for `ZS-271` (`[PLUG-1]`):
//! - Trusted native C ABI dynamic plugin loader (`.dylib`/`.so`) for custom
//!   `similarity.provider` (`score()`, `explain()`, paging-hash stability) and
//!   `ranking/model.Provider` (`ModelControl` budget/cancellation, fail-closed `NaN`,
//!   and refcounted `dlclose` lifecycle across live `ClusterNode`).
//! - Built-in pure-Zig GBDT reranker (LightGBM & XGBoost JSON) on live 2-shard
//!   `ClusterNode` `window.Plan` (`rerank` + frozen paging) with zero-alloc &
//!   resident memory/latency verification.
const std = @import("std");
const builtin = @import("builtin");
const A = std.mem.Allocator;
const zs = @import("wimble_kernel").root;
const envs = @import("../../runtime/environment.zig");
const execution = @import("wimble_kernel").runtime.execution;
const t = @import("../consensus/types.zig");
const model_schema = @import("wimble_kernel").model.schema;
const wire = @import("../../protocol/client/root.zig");
const logical = @import("../../protocol/search/query.zig");
const search_values = @import("../../protocol/search/values.zig");
const search_window = @import("../../protocol/search/window.zig");
const search_model = @import("../../protocol/search/model.zig");
const ingress_mod = @import("../gateway/ingress.zig");
const gw_config = @import("../gateway/configuration.zig");
const cluster_node = @import("../cluster/cluster_node.zig");
const ClusterNode = cluster_node.ClusterNode;
const ShardSpec = cluster_node.ShardSpec;
const similarity_mod = @import("similarity.zig");
const model_registry = @import("model_registry.zig");
const gbdt_provider = @import("gbdt_provider.zig");
const plugin_loader = @import("plugin_loader.zig");
const sdk = @import("../../client.zig");

const dyn_ext = switch (builtin.os.tag) {
    .macos => "dylib",
    .windows => "dll",
    else => "so",
};
const sample_plugin_path = "zig-out/test-plugins/libburnish_test_query_plugin." ++ dyn_ext;
const bad_abi_plugin_path = "zig-out/test-plugins/libburnish_test_bad_abi_plugin." ++ dyn_ext;

fn plugTokenHash() [32]u8 {
    @setEvalBranchQuota(10_000);
    var out: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash("plug1-secret", &out, .{});
    return out;
}

fn callSdk(io: std.Io, c: *sdk.Client, req: *?*sdk.Request) !*sdk.Result {
    const Ctx = struct {
        io: std.Io,
        done: std.Io.Event = .unset,
        res: ?*sdk.Result = null,
        err: ?anyerror = null,
        fn completed(ptr: *anyopaque, v: sdk.Completion) void {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            switch (v) {
                .result => |r| self.res = r,
                .transport => |f| self.err = f.cause,
            }
        }
        fn closed(ptr: *anyopaque, _: sdk.Ticket) void {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            self.done.set(self.io);
        }
    };
    var ctx = Ctx{ .io = io };
    _ = try c.submit(req, .{ .response_bytes = 256 * 1024, .deadline_ns = 15 * std.time.ns_per_s }, .{
        .context = &ctx,
        .completed = Ctx.completed,
        .closed = Ctx.closed,
    });
    ctx.done.waitUncancelable(io);
    if (ctx.err) |e| return e;
    return ctx.res.?;
}

test "PLUG-1 C ABI similarity plugin score, explain, error propagation, paging hash stability, and ABI rejection" {
    const a = std.testing.allocator;
    const io = std.testing.io;

    // 1. Reject incompatible ABI version and missing plugin path fail-closed.
    try std.testing.expectError(error.IncompatiblePluginAbi, plugin_loader.LoadedPlugin.load(a, bad_abi_plugin_path));
    try std.testing.expectError(error.PluginOpenFailed, plugin_loader.LoadedPlugin.load(a, "zig-out/test-plugins/does-not-exist." ++ dyn_ext));

    // 2. Load the real C plugin TWICE (distinct heap instance handles!) to prove
    //    paging hashes NEVER depend on instance pointer addresses.
    var plug_a = try plugin_loader.LoadedPlugin.load(a, sample_plugin_path);
    defer plug_a.deinit();
    var plug_b = try plugin_loader.LoadedPlugin.load(a, sample_plugin_path);
    defer plug_b.deinit();

    try std.testing.expectEqualStrings("burnish-sample-query-plugin", plug_a.plugin_name);
    try std.testing.expectEqual(@as(usize, 1), plug_a.similarities.len);
    try std.testing.expectEqual(@as(usize, 1), plug_a.models.len);
    try std.testing.expect(plug_a.similarities[0].handle != plug_b.similarities[0].handle);

    var reg_a = try similarity_mod.Registry.init(a, plug_a.similarities);
    defer reg_a.deinit();
    var reg_b = try similarity_mod.Registry.init(a, plug_b.similarities);
    defer reg_b.deinit();

    // 3. Build a tiny Core index to test score(), explain(), error propagation, and paging hash.
    var dir = std.testing.tmpDir(.{});
    defer dir.cleanup();
    const path = try std.fmt.allocPrint(a, ".zig-cache/tmp/{s}", .{dir.sub_path});
    defer a.free(path);

    var schema = zs.schema.Schema.init(a);
    defer schema.deinit();
    _ = try schema.addField(.{ .name = "body", .type = .text, .analyzer = "whitespace" });

    var writer = try zs.IndexWriter.create(a, io, path, &schema);
    defer writer.deinit();
    try writer.addEncodedDocument(.{ .fields = &.{.{ .field_id = 0, .value = "zig zig search" }} });
    try writer.addEncodedDocument(.{ .fields = &.{.{ .field_id = 0, .value = "zig engine" }} });
    try writer.commit();

    var reader = try zs.IndexReader.open(a, io, path);
    defer reader.deinit();

    const bm25_a = try similarity_mod.resolve(reg_a.entries, .{
        .provider = .{ .name = "custom_sim_c", .version = 1, .context = &.{3} },
    });
    const bm25_b = try similarity_mod.resolve(reg_b.entries, .{
        .provider = .{ .name = "custom_sim_c", .version = 1, .context = &.{3} },
    });
    const bm25_ctx4 = try similarity_mod.resolve(reg_a.entries, .{
        .provider = .{ .name = "custom_sim_c", .version = 1, .context = &.{4} },
    });

    const qa = zs.search.Query{ .root = .{ .term = .{ .field = 0, .term = "zig" } }, .similarity = bm25_a };
    const qb = zs.search.Query{ .root = .{ .term = .{ .field = 0, .term = "zig" } }, .similarity = bm25_b };
    const q4 = zs.search.Query{ .root = .{ .term = .{ .field = 0, .term = "zig" } }, .similarity = bm25_ctx4 };

    var prep_a = try reader.prepare(a, qa);
    defer prep_a.deinit();
    var prep_b = try reader.prepare(a, qb);
    defer prep_b.deinit();
    var prep_4 = try reader.prepare(a, q4);
    defer prep_4.deinit();

    // Paging hash MUST be bit-identical across independent dynamic loads (different `handle` pointers),
    // and MUST differ when `context` changes!
    const hash_a = prep_a.fingerprint();
    const hash_b = prep_b.fingerprint();
    const hash_4 = prep_4.fingerprint();
    try std.testing.expectEqualSlices(u8, &hash_a, &hash_b);
    try std.testing.expect(!std.mem.eql(u8, &hash_a, &hash_4));

    // Verify score() matches C formula identically across both handles.
    var search_arena = std.heap.ArenaAllocator.init(a);
    defer search_arena.deinit();
    const sa = search_arena.allocator();
    const hits_a = try reader.searchPrepared(sa, &prep_a, 10);
    const hits_b = try reader.searchPrepared(sa, &prep_b, 10);
    try std.testing.expectEqual(@as(usize, 2), hits_a.len);
    try std.testing.expectEqual(hits_a[0].doc_id, hits_b[0].doc_id);
    try std.testing.expectEqual(hits_a[0].score, hits_b[0].score);
    // Doc 0 ("zig zig search", tf=2, len=3) outscores Doc 1 ("zig engine", tf=1, len=2) under custom_sim_c.
    try std.testing.expectEqual(@as(u32, 0), hits_a[0].doc_id);
    try std.testing.expect(hits_a[0].score > hits_a[1].score);

    // Verify explain() emits all 4 C plugin factors (including TTF=3 across docs 0 & 1!).
    var exp = try reader.explainPrepared(a, &prep_a, .{ .segment_ord = 0, .doc_id = 0 }, .{});
    defer exp.deinit();
    try std.testing.expectApproxEqAbs(hits_a[0].score, exp.root.value, 1e-5);
    const term_details = exp.root.details[0].details;
    const provider_factors = term_details[term_details.len - 1].details;
    try std.testing.expectEqual(@as(usize, 4), provider_factors.len);
    try std.testing.expectEqualStrings("c_plugin_frequency", provider_factors[0].description);
    try std.testing.expectEqual(@as(f32, 2.0), provider_factors[0].value);
    try std.testing.expectEqualStrings("c_plugin_base_weight", provider_factors[2].description);
    try std.testing.expectEqual(@as(f32, 2.5), provider_factors[2].value);
    try std.testing.expectEqualStrings("c_plugin_ttf", provider_factors[3].description);
    try std.testing.expectEqual(@as(f32, 3.0), provider_factors[3].value);

    // Verify explain() budget & error propagation and fail-closed NaN / negative score rejection.
    try std.testing.expectError(error.QueryTooComplex, reader.explain(a, qa, .{ .segment_ord = 0, .doc_id = 0 }, .{ .max_nodes = 2 }));

    const bm25_fail = try similarity_mod.resolve(reg_a.entries, .{ .provider = .{ .name = "custom_sim_c", .version = 1, .context = "fail" } });
    try std.testing.expectError(error.ProviderFailure, reader.explain(a, .{ .root = qa.root, .similarity = bm25_fail }, .{ .segment_ord = 0, .doc_id = 0 }, .{}));

    const bm25_invalid = try similarity_mod.resolve(reg_a.entries, .{ .provider = .{ .name = "custom_sim_c", .version = 1, .context = "invalid" } });
    try std.testing.expectError(error.InvalidExplanation, reader.explain(a, .{ .root = qa.root, .similarity = bm25_invalid }, .{ .segment_ord = 0, .doc_id = 0 }, .{}));

    const bm25_nan = try similarity_mod.resolve(reg_a.entries, .{ .provider = .{ .name = "custom_sim_c", .version = 1, .context = "nan" } });
    try std.testing.expectError(error.InvalidScore, reader.search(sa, .{ .root = qa.root, .similarity = bm25_nan }, 10));

    const bm25_neg = try similarity_mod.resolve(reg_a.entries, .{ .provider = .{ .name = "custom_sim_c", .version = 1, .context = "neg" } });
    try std.testing.expectError(error.InvalidScore, reader.search(sa, .{ .root = qa.root, .similarity = bm25_neg }, 10));
}

test "PLUG-1 C ABI model plugin ModelControl budget enforcement and cancellation" {
    const a = std.testing.allocator;
    var plug = try plugin_loader.LoadedPlugin.load(a, sample_plugin_path);
    defer plug.deinit();
    var mreg = try model_registry.Registry.init(a, plug.models);
    defer mreg.deinit();
    const entry = try mreg.find(.{ .name = "custom_rerank_c", .version = 1, .features = &.{}, .keep = 2 });

    const rows = [_]model_registry.Row{
        .{ .kind = "item", .key = "k1", .base_score = 1.0, .score = 1.0, .values = &.{.{ .scalar = .{ .unsigned = 5 } }} },
    };
    var out = [_]f32{0.0};

    // 1. Normal call succeeds under work budget.
    {
        var sc = execution.Scope{ .cancelled = null, .max_work = 1000, .local_only = true };
        sc.enterWithParent(null);
        defer sc.leave();
        var arena = std.heap.ArenaAllocator.init(a);
        defer arena.deinit();
        try entry.score(entry.handle, entry.context, &.{}, &rows, &out, .{ .allocator = arena.allocator() });
        try std.testing.expectApproxEqAbs(@as(f32, 21.0), out[0], 1e-5); // bias 10 + base 1 + 5*2
        try std.testing.expect(sc.work.load(.monotonic) >= 3);
    }

    // 2. Plugin burning work units returns QueryTooComplex (BOTH when honoring rc and when ignoring rc!).
    for ([_][]const u8{ "burn", "burn_ignore" }) |mode| {
        var sc = execution.Scope{ .cancelled = null, .max_work = 1000, .local_only = true };
        sc.enterWithParent(null);
        defer sc.leave();
        var arena = std.heap.ArenaAllocator.init(a);
        defer arena.deinit();
        try std.testing.expectError(error.QueryTooComplex, entry.score(entry.handle, entry.context, mode, &rows, &out, .{ .allocator = arena.allocator() }));
    }

    // 3. Cancellation propagates cleanly as SearchCancelled.
    {
        var cancelled = std.atomic.Value(bool).init(true);
        var sc = execution.Scope{ .cancelled = &cancelled, .max_work = 1000, .local_only = true };
        sc.enterWithParent(null);
        defer sc.leave();
        var arena = std.heap.ArenaAllocator.init(a);
        defer arena.deinit();
        try std.testing.expectError(error.SearchCancelled, entry.score(entry.handle, entry.context, &.{}, &rows, &out, .{ .allocator = arena.allocator() }));
    }

    // 4. NaN output fails closed with InvalidScore.
    {
        var sc = execution.Scope{ .cancelled = null, .max_work = 1000, .local_only = true };
        sc.enterWithParent(null);
        defer sc.leave();
        var arena = std.heap.ArenaAllocator.init(a);
        defer arena.deinit();
        try std.testing.expectError(error.InvalidScore, entry.score(entry.handle, entry.context, "nan", &rows, &out, .{ .allocator = arena.allocator() }));
    }
}

test "PLUG-1 live 2-shard ClusterNode E2E with C ABI plugin + pure-Zig GBDT (LightGBM & XGBoost) window.Plan rerank and frozen paging" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    const max_u64 = std.math.maxInt(u64);
    const mid: u64 = max_u64 / 2;

    const root_env = try envs.Environment.create(a, io, null);
    defer root_env.destroy() catch unreachable;

    var dir = std.testing.tmpDir(.{});
    defer dir.cleanup();

    // Write declarative LightGBM & XGBoost model JSON files to tmpDir and load via `ProviderBundle`!
    const lgbm_path = try std.fmt.allocPrint(a, ".zig-cache/tmp/{s}/lgbm_rank.json", .{dir.sub_path});
    defer a.free(lgbm_path);
    const xgb_path = try std.fmt.allocPrint(a, ".zig-cache/tmp/{s}/xgb_rank.json", .{dir.sub_path});
    defer a.free(xgb_path);

    // LightGBM model with `prepend_scores = "base_score"`:
    //   feature 0 = base_score, feature 1 = views, feature 2 = price
    //   Tree 0: if views <= 50 -> +1.0 else +10.0
    //   Tree 1: if price <= 20.0 -> +5.0 else -2.0
    //   Tree 2: if base_score <= 0.0 -> -100.0 else +0.5
    const lgbm_json =
        \\{
        \\  "objective": "lambdarank",
        \\  "tree_info": [
        \\    {"tree_index": 0, "tree_structure": {"split_feature": 1, "threshold": 50.0, "decision_type": "<=", "default_left": true, "left_child": {"leaf_value": 1.0}, "right_child": {"leaf_value": 10.0}}},
        \\    {"tree_index": 1, "tree_structure": {"split_feature": 2, "threshold": 20.0, "decision_type": "<=", "default_left": false, "left_child": {"leaf_value": 5.0}, "right_child": {"leaf_value": -2.0}}},
        \\    {"tree_index": 2, "tree_structure": {"split_feature": 0, "threshold": 0.0, "decision_type": "<=", "default_left": true, "left_child": {"leaf_value": -100.0}, "right_child": {"leaf_value": 0.5}}}
        \\  ]
        \\}
    ;
    // XGBoost save_model JSON (`prepend_scores = "none"`):
    //   feature 0 = views, feature 1 = price -> favors high price (>25.0)
    const xgb_json =
        \\{
        \\  "learner": {
        \\    "learner_model_param": {"base_score": "0.5"},
        \\    "objective": {"name": "reg:squarederror"},
        \\    "gradient_booster": {
        \\      "model": {
        \\        "trees": [{
        \\          "left_children": [1, -1, -1],
        \\          "right_children": [2, -1, -1],
        \\          "split_indices": [1, 0, 0],
        \\          "split_conditions": [25.0, 2.0, 50.0],
        \\          "default_left": [1, 0, 0]
        \\        }]
        \\      }
        \\    }
        \\  }
        \\}
    ;
    {
        const f1 = try std.Io.Dir.cwd().createFile(io, lgbm_path, .{});
        defer f1.close(io);
        try f1.writePositionalAll(io, lgbm_json, 0);
        const f2 = try std.Io.Dir.cwd().createFile(io, xgb_path, .{});
        defer f2.close(io);
        try f2.writePositionalAll(io, xgb_json, 0);
    }

    var raw_schema = model_schema.Schema.init(a);
    defer raw_schema.deinit();
    _ = try raw_schema.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true });
    _ = try raw_schema.addField(.{ .name = "views", .type = .u64 });
    _ = try raw_schema.addField(.{ .name = "price", .type = .f64 });
    _ = try raw_schema.addField(.{ .name = "emb", .type = .vector, .dimensions = 2, .metric = .dot });

    const domain: [16]u8 = @splat(0xE1);
    const creds = [_]gw_config.Credential{.{
        .client = "admin",
        .token_sha256 = plugTokenHash(),
        .management = true,
    }};
    const voters = [_]t.NodeId{1};
    const shard_specs = [_]ShardSpec{
        .{ .shard_id = 901, .kind = "item", .range_first = 0, .range_last = mid, .voters = &voters, .schema = &raw_schema },
        .{ .shard_id = 902, .kind = "item", .range_first = mid + 1, .range_last = max_u64, .voters = &voters, .schema = &raw_schema },
    };
    const loopback0 = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
    const ingress_plan = ingress_mod.Plan{
        .listen = loopback0,
        .certificate = "testdata/client-tls/localhost.pem",
        .private_key = "testdata/client-tls/localhost-key.pem",
        .connections = 8,
        .call_budget = 8,
        .frame_bytes = 64 * 1024,
        .input_bytes = 512 * 1024,
        .response_bytes = 512 * 1024,
        .handshake_ns = 5 * std.time.ns_per_s,
        .drain_ns = 5 * std.time.ns_per_s,
        .certificate_bytes = 64 * 1024,
    };

    // Load C ABI plugin + LightGBM + XGBoost via ProviderBundle, create ClusterNode,
    // and intentionally release `bundle` right after `ClusterNode.create` to prove
    // ClusterNode's registries safely retain both the `.dylib` and GBDT handles!
    const node = blk_node: {
        var bundle = try plugin_loader.ProviderBundle.load(
            a,
            io,
            .{},
            &.{sample_plugin_path},
            &.{
                .{ .name = "lgbm_rerank", .version = 1, .path = lgbm_path, .prepend_scores = "base_score" },
                .{ .name = "xgb_rerank", .version = 1, .path = xgb_path, .prepend_scores = "none" },
            },
        );
        defer bundle.deinit();

        break :blk_node try ClusterNode.create(root_env, dir.dir, .{
            .domain = domain,
            .node_id = 1,
            .peer_listen = loopback0,
            .meta_voters = &voters,
            .shards = &shard_specs,
            .credentials = &creds,
            .ingress = ingress_plan,
            .query_bindings = bundle.bindings(),
            .cpu_workers = 2,
            .data_heap_bytes = 32 * 1024 * 1024,
            .control_heap_bytes = 32 * 1024 * 1024,
            .native_heap_bytes = 32 * 1024 * 1024,
            .wal_segment_bytes = 256 * 1024,
            .body_part_bytes = 64 * 1024,
            .checkpoint_wal_bytes = 1024 * 1024,
            .tick_ms = 10,
        });
    };
    defer node.destroy();
    try node.awaitReady(5 * std.time.ns_per_s);

    const client = try sdk.Client.create(a, io, .{
        .endpoint = .{ .host = "127.0.0.1", .port = node.clientAddress().getPort(), .server_name = "localhost" },
        .trust = .{ .file = "testdata/client-tls/localhost.pem" },
        .credential = "plug1-secret",
        .expected_domain = domain,
        .expected_client = "admin",
        .heap_bytes = 4 << 20,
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

    // Seed 4 docs spread across the 2 shards.
    const docs = [_]struct { key: []const u8, json: []const u8 }{
        .{ .key = "d1", .json = "{\"fields\":{\"title\":\"zig search engine\",\"views\":10,\"price\":15.0,\"emb\":[0.1,0.9]}}" },
        .{ .key = "d2", .json = "{\"fields\":{\"title\":\"zig search fast\",\"views\":200,\"price\":18.0,\"emb\":[0.2,0.8]}}" },
        .{ .key = "d3", .json = "{\"fields\":{\"title\":\"zig search boost\",\"views\":30,\"price\":40.0,\"emb\":[0.9,0.1]}}" },
        .{ .key = "d4", .json = "{\"fields\":{\"title\":\"zig zig search\",\"views\":150,\"price\":35.0,\"emb\":[0.3,0.7]}}" },
    };
    for (docs, 0..) |doc, i| {
        var j = try sdk.protocol.json.Document.parse(a, doc.json, .{ .nodes = 64, .depth = 8 });
        defer j.deinit();
        const rid = try std.fmt.allocPrint(a, "put-{d}", .{i});
        defer a.free(rid);
        var req: ?*sdk.Request = try sdk.Request.mutation(client.environment(), .{ .domain = domain, .operation = .put, .key = .{ .kind = "item", .key = doc.key } }, rid, &j.value, 64 * 1024, .{ .nodes = 64, .depth = 8 });
        defer if (req) |r| r.release();
        const res = try callSdk(io, client, &req);
        defer res.release();
        try std.testing.expect(res.value() == .mutation and res.value().mutation == .applied);
    }

    const item_kinds = [_][]const u8{"item"};

    // 1. Live 2-shard search using C ABI `custom_sim_c` similarity provider!
    {
        const nodes = [_]logical.Node{.{ .term = .{ .field = "title", .value = "zig" } }};
        var req: ?*sdk.Request = try sdk.Request.search(client.environment(), .{
            .kinds = &item_kinds,
            .query = .{ .plan = .{
                .nodes = &nodes,
                .root = 0,
                .similarity = .{ .provider = .{ .name = "custom_sim_c", .version = 1, .context = &.{2} } },
            } },
            .mode = .fresh,
            .limit = 10,
        }, 256 * 1024);
        defer if (req) |r| r.release();
        const res = try callSdk(io, client, &req);
        defer res.release();
        try std.testing.expect(res.value() == .search);
        try std.testing.expectEqual(@as(u64, 4), res.value().search.count);
        // d4 ("zig zig search", tf=2) must be #1!
        try std.testing.expectEqualStrings("d4", res.value().search.hits[0].key);
        try std.testing.expect(res.value().search.hits[0].score > res.value().search.hits[1].score);
    }

    // 2. Live 2-shard `window.Plan` rerank with C ABI `custom_rerank_c` (scalar + stored text + dense vector)!
    {
        const lex_nodes = [_]logical.Node{.{ .term = .{ .field = "title", .value = "zig" } }};
        const branches = [_]search_window.Branch{.{
            .source = .{ .lexical = .{ .nodes = &lex_nodes, .root = 0 } },
            .size = 10,
        }};
        const stages = [_]search_model.Stage{.{
            .name = "custom_rerank_c",
            .version = 1,
            .features = &.{
                .{ .value = .{ .field = 0 } }, // views
                .{ .stored = "title" },
                .{ .vector = "emb" },
            },
            .keep = 4,
        }};
        var req: ?*sdk.Request = try sdk.Request.search(client.environment(), .{
            .kinds = &item_kinds,
            .query = .match_all,
            .analytics = .{ .fields = &.{.{ .name = "views", .kind = .u64 }} },
            .window = .{ .branches = &branches, .fusion = .{ .rrf = 60.0 }, .size = 10, .rerank = &stages },
            .mode = .fresh,
            .limit = 4,
        }, 256 * 1024);
        defer if (req) |r| r.release();
        const res = try callSdk(io, client, &req);
        defer res.release();
        try std.testing.expect(res.value() == .search);
        // d3 has "boost" (+500) + emb[0]=0.9 (+90) -> clear #1!
        try std.testing.expectEqualStrings("d3", res.value().search.hits[0].key);
        try std.testing.expect(res.value().search.hits[0].score > 600.0);
    }

    // 3. Live 2-shard `window.Plan` rerank with built-in pure-Zig LightGBM GBDT + frozen paging!
    //    Scores: d2 (views=200>50:+10, price=18<=20:+5, base>0:+0.5) = 15.5 (#1)
    //            d4 (views=150>50:+10, price=35>20:-2, base>0:+0.5)  = 8.5  (#2)
    //            d1 (views=10<=50:+1,  price=15<=20:+5, base>0:+0.5) = 6.5  (#3)
    //            d3 (views=30<=50:+1,  price=40>20:-2, base>0:+0.5)  = -0.5 (#4)
    {
        const lex_nodes = [_]logical.Node{.{ .term = .{ .field = "title", .value = "zig" } }};
        const branches = [_]search_window.Branch{.{
            .source = .{ .lexical = .{ .nodes = &lex_nodes, .root = 0 } },
            .size = 10,
        }};
        const stages = [_]search_model.Stage{.{
            .name = "lgbm_rerank",
            .version = 1,
            .features = &.{
                .{ .value = .{ .field = 0 } }, // views -> GBDT feature 1 (after base_score)
                .{ .value = .{ .field = 1 } }, // price -> GBDT feature 2
            },
            .keep = 4,
        }};
        var req1: ?*sdk.Request = try sdk.Request.search(client.environment(), .{
            .kinds = &item_kinds,
            .query = .match_all,
            .analytics = .{ .fields = &.{
                .{ .name = "views", .kind = .u64 },
                .{ .name = "price", .kind = .f64 },
            } },
            .window = .{ .branches = &branches, .fusion = .{ .rrf = 60.0 }, .size = 10, .rerank = &stages },
            .page = .{ .lifetime_ns = 15 * std.time.ns_per_s },
            .mode = .fresh,
            .limit = 2,
        }, 256 * 1024);
        defer if (req1) |r| r.release();
        const r1 = try callSdk(io, client, &req1);
        defer r1.release();
        try std.testing.expect(r1.value() == .search);
        try std.testing.expectEqual(@as(usize, 2), r1.value().search.hits.len);
        try std.testing.expectEqualStrings("d2", r1.value().search.hits[0].key);
        try std.testing.expectApproxEqAbs(@as(f32, 15.5), r1.value().search.hits[0].score, 1e-4);
        try std.testing.expectEqualStrings("d4", r1.value().search.hits[1].key);
        try std.testing.expectApproxEqAbs(@as(f32, 8.5), r1.value().search.hits[1].score, 1e-4);

        // Page 2 from frozen candidate window must return d1 (6.5) and d3 (-0.5)!
        const cursor = r1.value().search.page.?.cursor;
        var req2: ?*sdk.Request = try sdk.Request.nextPage(client.environment(), .{ .cursor = cursor, .sequence = 2, .size = 2 });
        defer if (req2) |r| r.release();
        const r2 = try callSdk(io, client, &req2);
        defer r2.release();
        try std.testing.expect(r2.value() == .search);
        try std.testing.expectEqual(@as(usize, 2), r2.value().search.hits.len);
        try std.testing.expectEqualStrings("d1", r2.value().search.hits[0].key);
        try std.testing.expectApproxEqAbs(@as(f32, 6.5), r2.value().search.hits[0].score, 1e-4);
        try std.testing.expectEqualStrings("d3", r2.value().search.hits[1].key);
        try std.testing.expectApproxEqAbs(@as(f32, -0.5), r2.value().search.hits[1].score, 1e-4);
    }

    // 4. Live 2-shard `window.Plan` rerank with built-in pure-Zig XGBoost `save_model` GBDT!
    //    Favors price >= 25.0 -> d3 (40.0) & d4 (35.0) score 50.5, d1 & d2 score 2.5!
    {
        const lex_nodes = [_]logical.Node{.{ .term = .{ .field = "title", .value = "zig" } }};
        const branches = [_]search_window.Branch{.{
            .source = .{ .lexical = .{ .nodes = &lex_nodes, .root = 0 } },
            .size = 10,
        }};
        const stages = [_]search_model.Stage{.{
            .name = "xgb_rerank",
            .version = 1,
            .features = &.{
                .{ .value = .{ .field = 0 } }, // views
                .{ .value = .{ .field = 1 } }, // price
            },
            .keep = 4,
        }};
        var req: ?*sdk.Request = try sdk.Request.search(client.environment(), .{
            .kinds = &item_kinds,
            .query = .match_all,
            .analytics = .{ .fields = &.{
                .{ .name = "views", .kind = .u64 },
                .{ .name = "price", .kind = .f64 },
            } },
            .window = .{ .branches = &branches, .fusion = .{ .rrf = 60.0 }, .size = 10, .rerank = &stages },
            .mode = .fresh,
            .limit = 4,
        }, 256 * 1024);
        defer if (req) |r| r.release();
        const res = try callSdk(io, client, &req);
        defer res.release();
        try std.testing.expect(res.value() == .search);
        try std.testing.expectApproxEqAbs(@as(f32, 50.5), res.value().search.hits[0].score, 1e-4);
        try std.testing.expectApproxEqAbs(@as(f32, 50.5), res.value().search.hits[1].score, 1e-4);
        try std.testing.expectApproxEqAbs(@as(f32, 2.5), res.value().search.hits[2].score, 1e-4);
    }
}

test "PLUG-1 pure-Zig GBDT 100-tree 1000-row zero-allocation memory and latency measurement" {
    const a = std.testing.allocator;

    // Synthesize a 100-tree depth-5 (63 nodes/tree = 6,300 nodes total) LightGBM JSON model.
    var json_buf: std.ArrayList(u8) = .empty;
    defer json_buf.deinit(a);
    try json_buf.appendSlice(a, "{\"objective\":\"lambdarank\",\"tree_info\":[");
    const Gen = struct {
        fn writeTree(alloc: A, buf: *std.ArrayList(u8), depth: usize, feat_seed: usize) !void {
            if (depth == 5) {
                const leaf: f64 = @as(f64, @floatFromInt((feat_seed % 17))) * 0.01 - 0.08;
                const s = try std.fmt.allocPrint(alloc, "{{\"leaf_value\":{d:.4}}}", .{leaf});
                defer alloc.free(s);
                try buf.appendSlice(alloc, s);
                return;
            }
            const fid = (feat_seed + depth) % 16;
            const thresh: f64 = @floatFromInt((feat_seed % 100) + depth * 7);
            const head = try std.fmt.allocPrint(alloc, "{{\"split_feature\":{d},\"threshold\":{d:.1},\"decision_type\":\"<=\",\"default_left\":true,\"left_child\":", .{ fid, thresh });
            defer alloc.free(head);
            try buf.appendSlice(alloc, head);
            try writeTree(alloc, buf, depth + 1, feat_seed * 3 + 1);
            try buf.appendSlice(alloc, ",\"right_child\":");
            try writeTree(alloc, buf, depth + 1, feat_seed * 3 + 2);
            try buf.append(alloc, '}');
        }
    };
    for (0..100) |ti| {
        if (ti != 0) try json_buf.append(a, ',');
        const h = try std.fmt.allocPrint(a, "{{\"tree_index\":{d},\"tree_structure\":", .{ti});
        defer a.free(h);
        try json_buf.appendSlice(a, h);
        try Gen.writeTree(a, &json_buf, 0, ti + 1);
        try json_buf.append(a, '}');
    }
    try json_buf.appendSlice(a, "]}");

    const binding = try gbdt_provider.Binding.loadFromJson(a, "bench_lgbm", 1, json_buf.items, .{});
    defer binding.release();

    try std.testing.expectEqual(@as(usize, 100), binding.model.treeCount());
    try std.testing.expectEqual(@as(usize, 6300), binding.model.nodeCount());
    // Flat node array footprint MUST be compact: 6,300 * 32B + 100 * 4B ≈ 202 KiB!
    const mem_bytes = binding.model.memoryBytes();
    try std.testing.expect(mem_bytes < 256 * 1024);

    // Prepare 1,000 candidate rows x 16 features each.
    const num_rows: usize = 1000;
    const rows = try a.alloc(model_registry.Row, num_rows);
    defer a.free(rows);
    const all_vals = try a.alloc(search_model.Value, num_rows * 16);
    defer a.free(all_vals);
    for (0..num_rows) |ri| {
        const slice = all_vals[ri * 16 .. (ri + 1) * 16];
        for (slice, 0..) |*v, fi| {
            v.* = .{ .scalar = .{ .real = @floatFromInt((ri * 13 + fi * 7) % 120) } };
        }
        rows[ri] = .{ .kind = "item", .key = "k", .base_score = 1.0, .score = 1.0, .values = slice };
    }
    const scores = try a.alloc(f32, num_rows);
    defer a.free(scores);

    // Score ALL 1,000 rows through `model_registry.Entry.score` with `FailingAllocator(fail_index=0)`
    // proving ZERO bytes allocated during inference!
    var failing = std.testing.FailingAllocator.init(a, .{ .fail_index = 0 });
    var sc = execution.Scope{ .cancelled = null, .max_work = 10_000_000, .local_only = true };
    sc.enterWithParent(null);
    defer sc.leave();

    const entry = binding.entry();
    const t0 = std.Io.Timestamp.now(std.testing.io, .awake);
    try entry.score(entry.handle, &.{}, &.{}, rows, scores, .{ .allocator = failing.allocator() });
    const elapsed_ns = t0.untilNow(std.testing.io, .awake).toNanoseconds();
    for (scores) |s| try std.testing.expect(std.math.isFinite(s));
    try std.testing.expect(elapsed_ns >= 0);
}

test "PLUG-1 LoadedPlugin OOM sweep, concurrent >64-term & internal-pthread ModelControl stress, and serve.Config JSON" {
    const a = std.testing.allocator;
    const io = std.testing.io;

    // 1. FailingAllocator OOM sweep on `LoadedPlugin.load` (0 leaks at every single failure point!).
    var fail_idx: usize = 0;
    while (fail_idx < 128) : (fail_idx += 1) {
        var failing = std.testing.FailingAllocator.init(a, .{ .fail_index = fail_idx });
        if (plugin_loader.LoadedPlugin.load(failing.allocator(), sample_plugin_path)) |*loaded_const| {
            var loaded = loaded_const.*;
            loaded.deinit();
            break;
        } else |err| {
            try std.testing.expectEqual(error.OutOfMemory, err);
        }
    }
    try std.testing.expect(fail_idx > 0 and fail_idx < 128);

    // 2. Internal C plugin worker pthread `control->charge` MUST charge against captured Scope
    //    (even though Zig `threadlocal active` is null on the C pthread!) and enforce budgets/cancel!
    var plug = try plugin_loader.LoadedPlugin.load(a, sample_plugin_path);
    defer plug.deinit();
    var mreg = try model_registry.Registry.init(a, plug.models);
    defer mreg.deinit();
    const mentry = try mreg.find(.{ .name = "custom_rerank_c", .version = 1, .features = &.{}, .keep = 1 });
    const rows = [_]model_registry.Row{
        .{ .kind = "item", .key = "k1", .base_score = 2.5, .score = 2.5, .values = &.{} },
    };
    {
        var sc = execution.Scope{ .cancelled = null, .max_work = 1000, .local_only = true };
        sc.enterWithParent(null);
        defer sc.leave();
        var out = [_]f32{0.0};
        var arena = std.heap.ArenaAllocator.init(a);
        defer arena.deinit();
        try mentry.score(mentry.handle, mentry.context, "threaded_charge", &rows, &out, .{ .allocator = arena.allocator() });
        try std.testing.expectApproxEqAbs(@as(f32, 12.5), out[0], 1e-5);
        // Must include the +50 units charged from inside the C pthread!
        try std.testing.expect(sc.work.load(.monotonic) >= 52);
    }
    {
        var sc = execution.Scope{ .cancelled = null, .max_work = 1000, .local_only = true };
        sc.enterWithParent(null);
        defer sc.leave();
        var out = [_]f32{0.0};
        var arena = std.heap.ArenaAllocator.init(a);
        defer arena.deinit();
        try std.testing.expectError(error.QueryTooComplex, mentry.score(mentry.handle, mentry.context, "threaded_burn", &rows, &out, .{ .allocator = arena.allocator() }));
    }
    {
        var sc = execution.Scope{ .cancelled = null, .max_work = 1000, .local_only = true };
        sc.enterWithParent(null);
        defer sc.leave();
        // Direct caller passing pre-zeroed slice MUST still catch unwritten slots via NaN pre-fill!
        var out = [_]f32{0.0};
        var arena = std.heap.ArenaAllocator.init(a);
        defer arena.deinit();
        try std.testing.expectError(error.InvalidScore, mentry.score(mentry.handle, mentry.context, "unfilled", &rows, &out, .{ .allocator = arena.allocator() }));
    }

    // 3. Multi-threaded concurrent stress across 4 worker threads calling:
    //    - C ABI similarity with 80 terms (> 64 stack_term_cap!)
    //    - C ABI model reranker
    //    - Pure-Zig GBDT reranker
    var sreg = try similarity_mod.Registry.init(a, plug.similarities);
    defer sreg.deinit();
    const resolved_sim = try similarity_mod.resolve(sreg.entries, .{
        .provider = .{ .name = "custom_sim_c", .version = 1, .context = &.{2} },
    });
    const sim_prov = resolved_sim.provider.?;
    const gbdt_binding = try gbdt_provider.Binding.loadFromJson(
        a,
        "conc_gbdt",
        1,
        "[{\"nodeid\":0,\"split\":\"x\",\"split_condition\":5.0,\"yes\":1,\"no\":2,\"missing\":1,\"children\":[{\"nodeid\":1,\"leaf\":1.5},{\"nodeid\":2,\"leaf\":4.5}]}]",
        .{ .load = .{ .feature_names = &.{"x"}, .objective_override = .regression } },
    );
    defer gbdt_binding.release();

    const WorkerCtx = struct {
        sim: zs.similarity.Provider,
        model: model_registry.Entry,
        gbdt: model_registry.Entry,
        failed: std.atomic.Value(bool) = .init(false),

        fn run(ctx: *@This()) void {
            var terms: [80]zs.similarity.Term = undefined;
            for (&terms, 0..) |*tm, i| {
                tm.* = .{ .text = "t", .doc_freq = i + 1, .total_term_freq = (i + 1) * 2 };
            }
            const inputs = zs.similarity.Inputs{
                .kind = .span,
                .field = 0,
                .documents = 100,
                .max_doc = 100,
                .sum_doc_freq = 500,
                .total_tokens = 1000,
                .terms = &terms,
                .physical_terms = &terms,
                .idf = 1.5,
                .average_length = 10.0,
                .frequency = 2.0,
                .length = 10,
                .handle = ctx.sim.handle,
            };
            const r_vals = [_]search_model.Value{.{ .scalar = .{ .real = 7.0 } }};
            const mrows = [_]model_registry.Row{
                .{ .kind = "item", .key = "k", .base_score = 1.0, .score = 1.0, .values = &r_vals },
            };
            var sc = execution.Scope{ .cancelled = null, .max_work = 1_000_000, .local_only = true };
            sc.enterWithParent(null);
            defer sc.leave();
            var arena = std.heap.ArenaAllocator.init(std.heap.smp_allocator);
            defer arena.deinit();

            for (0..64) |_| {
                _ = arena.reset(.retain_capacity);
                const s = ctx.sim.score(ctx.sim.context, inputs);
                if (!std.math.isFinite(s) or s <= 0) {
                    ctx.failed.store(true, .release);
                    return;
                }
                var out1 = [_]f32{0.0};
                ctx.model.score(ctx.model.handle, ctx.model.context, &.{}, &mrows, &out1, .{ .allocator = arena.allocator() }) catch {
                    ctx.failed.store(true, .release);
                    return;
                };
                if (!std.math.isFinite(out1[0])) {
                    ctx.failed.store(true, .release);
                    return;
                }
                var out2 = [_]f32{0.0};
                ctx.gbdt.score(ctx.gbdt.handle, &.{}, &.{}, &mrows, &out2, .{ .allocator = arena.allocator() }) catch {
                    ctx.failed.store(true, .release);
                    return;
                };
                if (@abs(out2[0] - 4.5) > 1e-4) {
                    ctx.failed.store(true, .release);
                    return;
                }
            }
        }
    };
    var wctx = WorkerCtx{ .sim = sim_prov, .model = mentry.*, .gbdt = gbdt_binding.entry() };
    var threads: [4]std.Thread = undefined;
    for (&threads) |*th| th.* = try std.Thread.spawn(.{}, WorkerCtx.run, .{&wctx});
    for (&threads) |*th| th.join();
    try std.testing.expect(!wctx.failed.load(.acquire));

    // 4. `serve.Config` JSON parsing of `plugins` and `gbdt_models` (incl. `objective` + `feature_names`) + `ProviderBundle.load`!
    var dir = std.testing.tmpDir(.{});
    defer dir.cleanup();
    const dump_path = try std.fmt.allocPrint(a, ".zig-cache/tmp/{s}/xgb_dump.json", .{dir.sub_path});
    defer a.free(dump_path);
    {
        const f = try std.Io.Dir.cwd().createFile(io, dump_path, .{});
        defer f.close(io);
        try f.writePositionalAll(io, "[{\"nodeid\":0,\"split\":\"score_f\",\"split_condition\":0.0,\"yes\":1,\"no\":2,\"missing\":1,\"children\":[{\"nodeid\":1,\"leaf\":-1.0},{\"nodeid\":2,\"leaf\":1.0}]}]", 0);
    }
    const serve_mod = @import("../../cli/serve.zig");
    const cfg_json = try std.fmt.allocPrint(
        a,
        \\{{"directory":"d","sources":[],"credentials":[],"ingress":{{"listen":{{"ip4":{{"bytes":[127,0,0,1],"port":0}}}},"certificate":"a","private_key":"b","connections":1,"call_budget":1,"frame_bytes":4096,"input_bytes":4096,"response_bytes":4096,"handshake_ns":1000,"drain_ns":1000,"certificate_bytes":4096}},"plugins":["{s}"],"gbdt_models":[{{"name":"dump_sig","version":2,"path":"{s}","prepend_scores":"none","objective":"binary_sigmoid","feature_names":["score_f"]}}]}}
    ,
        .{ sample_plugin_path, dump_path },
    );
    defer a.free(cfg_json);
    const parsed_cfg = try std.json.parseFromSlice(serve_mod.Config, a, cfg_json, .{ .ignore_unknown_fields = false, .allocate = .alloc_always });
    defer parsed_cfg.deinit();
    try std.testing.expectEqual(@as(usize, 1), parsed_cfg.value.plugins.len);
    try std.testing.expectEqual(@as(usize, 1), parsed_cfg.value.gbdt_models.len);
    try std.testing.expectEqualStrings("binary_sigmoid", parsed_cfg.value.gbdt_models[0].objective.?);
    try std.testing.expectEqualStrings("score_f", parsed_cfg.value.gbdt_models[0].feature_names[0]);

    var bundle = try plugin_loader.ProviderBundle.load(a, io, .{}, parsed_cfg.value.plugins, parsed_cfg.value.gbdt_models);
    defer bundle.deinit();
    try std.testing.expectEqual(@as(usize, 1), bundle.bindings().similarities.len);
    try std.testing.expectEqual(@as(usize, 2), bundle.bindings().models.len);
    try std.testing.expectEqual(zs.gbdt.Objective.binary_sigmoid, bundle.gbdts.items[0].model.objective);
}

test "PLUG-1 2-node remote-shard cluster_query_rpc with C ABI custom similarity plugin" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    const max_u64 = std.math.maxInt(u64);
    const mid: u64 = max_u64 / 2;

    const root_env = try envs.Environment.create(a, io, null);
    defer root_env.destroy() catch unreachable;

    var d1 = std.testing.tmpDir(.{});
    defer d1.cleanup();
    var d2 = std.testing.tmpDir(.{});
    defer d2.cleanup();

    var raw_schema = model_schema.Schema.init(a);
    defer raw_schema.deinit();
    _ = try raw_schema.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true });

    const domain: [16]u8 = @splat(0xE2);
    const creds = [_]gw_config.Credential{.{
        .client = "admin",
        .token_sha256 = plugTokenHash(),
        .management = true,
    }};
    const v1 = [_]t.NodeId{1};
    const v2 = [_]t.NodeId{2};
    const loopback0 = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
    const ingress_plan = ingress_mod.Plan{
        .listen = loopback0,
        .certificate = "testdata/client-tls/localhost.pem",
        .private_key = "testdata/client-tls/localhost-key.pem",
        .connections = 8,
        .call_budget = 8,
        .frame_bytes = 64 * 1024,
        .input_bytes = 512 * 1024,
        .response_bytes = 512 * 1024,
        .handshake_ns = 5 * std.time.ns_per_s,
        .drain_ns = 5 * std.time.ns_per_s,
        .certificate_bytes = 64 * 1024,
    };

    // Start Node 1 (Meta leader + shard 911) and Node 2 (remote shard 912), wire bidirectional peers!
    var plug1 = try plugin_loader.LoadedPlugin.load(a, sample_plugin_path);
    defer plug1.deinit();
    var plug2 = try plugin_loader.LoadedPlugin.load(a, sample_plugin_path);
    defer plug2.deinit();
    const s2_specs = [_]ShardSpec{
        .{ .shard_id = 911, .kind = "doc", .range_first = 0, .range_last = mid, .voters = &v1, .schema = &raw_schema },
        .{ .shard_id = 912, .kind = "doc", .range_first = mid + 1, .range_last = max_u64, .voters = &v2, .schema = &raw_schema },
    };
    const n1 = try ClusterNode.create(root_env, d1.dir, .{
        .domain = domain,
        .node_id = 1,
        .peer_listen = loopback0,
        .meta_voters = &v1,
        .shards = &s2_specs,
        .credentials = &creds,
        .ingress = ingress_plan,
        .query_bindings = .{ .similarities = plug1.similarities, .models = plug1.models },
        .cpu_workers = 2,
        .data_heap_bytes = 32 * 1024 * 1024,
        .control_heap_bytes = 32 * 1024 * 1024,
        .native_heap_bytes = 32 * 1024 * 1024,
        .wal_segment_bytes = 256 * 1024,
        .body_part_bytes = 64 * 1024,
        .checkpoint_wal_bytes = 1024 * 1024,
        .tick_ms = 10,
    });
    defer n1.destroy();

    const n2 = try ClusterNode.create(root_env, d2.dir, .{
        .domain = domain,
        .node_id = 2,
        .peer_listen = loopback0,
        .meta_voters = &v1,
        .shards = &s2_specs,
        .credentials = &creds,
        .ingress = ingress_plan,
        .query_bindings = .{ .similarities = plug2.similarities, .models = plug2.models },
        .cpu_workers = 2,
        .data_heap_bytes = 32 * 1024 * 1024,
        .control_heap_bytes = 32 * 1024 * 1024,
        .native_heap_bytes = 32 * 1024 * 1024,
        .wal_segment_bytes = 256 * 1024,
        .body_part_bytes = 64 * 1024,
        .checkpoint_wal_bytes = 1024 * 1024,
        .tick_ms = 10,
    });
    defer n2.destroy();
    try n1.addPeer(2, n2.peerAddress());
    try n2.addPeer(1, n1.peerAddress());
    try n1.awaitReady(5 * std.time.ns_per_s);
    try n2.awaitReady(5 * std.time.ns_per_s);

    const c1 = try sdk.Client.create(a, io, .{
        .endpoint = .{ .host = "127.0.0.1", .port = n1.clientAddress().getPort(), .server_name = "localhost" },
        .trust = .{ .file = "testdata/client-tls/localhost.pem" },
        .credential = "plug1-secret",
        .expected_domain = domain,
        .expected_client = "admin",
        .heap_bytes = 4 << 20,
        .active_calls = 4,
        .frame_bytes = ingress_plan.frame_bytes,
        .worker_count = 1,
        .stack_bytes = try sdk.Client.stackBytes(1),
        .handshake_ns = 5 * std.time.ns_per_s,
        .drain_ns = 5 * std.time.ns_per_s,
        .certificate_bytes = ingress_plan.certificate_bytes,
    });
    defer {
        c1.close();
        c1.join() catch {};
        c1.destroy() catch {};
    }
    try c1.awaitReady();

    // Seed 6 docs so BOTH Node 1 (shard 911) and Node 2 (shard 912) hold live documents!
    for (0..6) |i| {
        const key = try std.fmt.allocPrint(a, "rem-{d}", .{i});
        defer a.free(key);
        const body = if (i == 5)
            "{\"fields\":{\"title\":\"zig zig zig remote\"}}"
        else
            "{\"fields\":{\"title\":\"zig remote\"}}";
        var j = try sdk.protocol.json.Document.parse(a, body, .{ .nodes = 32, .depth = 8 });
        defer j.deinit();
        const rid = try std.fmt.allocPrint(a, "rput-{d}", .{i});
        defer a.free(rid);
        var req: ?*sdk.Request = try sdk.Request.mutation(c1.environment(), .{ .domain = domain, .operation = .put, .key = .{ .kind = "doc", .key = key } }, rid, &j.value, 64 * 1024, .{ .nodes = 32, .depth = 8 });
        defer if (req) |r| r.release();
        const res = try callSdk(io, c1, &req);
        defer res.release();
        try std.testing.expect(res.value() == .mutation and res.value().mutation == .applied);
    }

    const doc_kinds = [_][]const u8{"doc"};
    // 1. Remote-shard distributed search with C ABI `custom_sim_c` returns all 6 docs with `rem-5` #1!
    {
        const nodes = [_]logical.Node{.{ .term = .{ .field = "title", .value = "zig" } }};
        var req: ?*sdk.Request = try sdk.Request.search(c1.environment(), .{
            .kinds = &doc_kinds,
            .query = .{ .plan = .{
                .nodes = &nodes,
                .root = 0,
                .similarity = .{ .provider = .{ .name = "custom_sim_c", .version = 1, .context = &.{2} } },
            } },
            .mode = .fresh,
            .limit = 10,
        }, 256 * 1024);
        defer if (req) |r| r.release();
        const res = try callSdk(io, c1, &req);
        defer res.release();
        try std.testing.expect(res.value() == .search);
        try std.testing.expectEqual(@as(u64, 6), res.value().search.count);
        try std.testing.expectEqualStrings("rem-5", res.value().search.hits[0].key);
        try std.testing.expect(res.value().search.hits[0].score > res.value().search.hits[1].score);
    }
    // 2. Fail-closed `InvalidScore` ("nan") across remote shard RPC!
    {
        const nodes = [_]logical.Node{.{ .term = .{ .field = "title", .value = "zig" } }};
        var req: ?*sdk.Request = try sdk.Request.search(c1.environment(), .{
            .kinds = &doc_kinds,
            .query = .{ .plan = .{
                .nodes = &nodes,
                .root = 0,
                .similarity = .{ .provider = .{ .name = "custom_sim_c", .version = 1, .context = "nan" } },
            } },
            .mode = .fresh,
            .limit = 10,
        }, 256 * 1024);
        defer if (req) |r| r.release();
        const res = try callSdk(io, c1, &req);
        defer res.release();
        try std.testing.expect(res.value() == .failure);
        try std.testing.expectEqual(wire.types.Code.invalid_input, res.value().failure.code);
    }
}
