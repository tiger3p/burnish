const std = @import("std");
const envs = @import("../runtime/environment.zig");
const sdk = @import("../client.zig");
const wire = sdk.protocol;
const builder = sdk.builder;

test "DX-1 QueryBuilder produces byte-identical wire encoding for complex Boolean, Phrase, DisMax, Expansion, NumericRange, and Similarity" {
    const a = std.testing.allocator;
    const env = try envs.Environment.create(a, std.testing.io, null);
    defer env.destroy() catch unreachable;

    var term_buf = [_]u8{ 'b', 'u', 'r', 'n', 'i', 's', 'h' };
    var qb = builder.QueryBuilder.init(a);
    defer qb.deinit();

    const n_term = try qb.term("title", &term_buf);
    const n_phrase = try qb.phrase("body", &.{ "fast", "search" }, .{ .positions = &.{ 0, 1 }, .slop = 2 });
    const n_boost = try qb.boost(n_term, 2.5);
    const n_dismax = try qb.disjunctionMax(&.{ n_boost, n_phrase }, 0.3);
    const n_prefix = try qb.prefix("tag", "zig", 16);
    const n_const = try qb.constantScore(n_prefix);
    const n_num = try qb.numericRange(.{
        .field = "price",
        .min = .{ .u64 = 10 },
        .max = .{ .u64 = 500 },
    });
    const n_not = try qb.exists("archived");
    const n_root = try qb.boolean(.{
        .must = &.{ n_dismax, n_num },
        .should = &.{n_const},
        .must_not = &.{n_not},
        .minimum_should_match = 1,
    });
    qb.setBm25(1.5, 0.6);
    try qb.setSimilarityProvider("custom_bm25", 2, "ctx-v2");
    try qb.setRoot(n_root);

    var sb = builder.SearchBuilder.init(a);
    defer sb.deinit();
    try sb.setKinds(&.{"article"});
    try sb.setQueryPlan(try qb.buildPlan());
    sb.setMode(.fresh);
    sb.setLimit(25);

    // Mutate caller stack buffer after builder capture to verify deep ownership.
    @memset(&term_buf, 'x');

    const built_req = try sb.buildRequest(env, 64 * 1024);
    defer built_req.release();

    // Equivalent manual flat-index `Request.search` encoding.
    const manual_nodes = [_]wire.types.QueryNode{
        .{ .term = .{ .field = "title", .value = "burnish" } },
        .{ .phrase = .{ .field = "body", .terms = &.{ "fast", "search" }, .positions = &.{ 0, 1 }, .slop = 2 } },
        .{ .boost = .{ .input = 0, .factor = 2.5 } },
        .{ .disjunction_max = .{ .inputs = &.{ 2, 1 }, .tie_breaker = 0.3 } },
        .{ .expansion = .{ .field = "tag", .kind = .prefix, .text = "zig", .limit = 16 } },
        .{ .constant_score = 4 },
        .{ .numeric_range = .{
            .field = "price",
            .min = .{ .u64 = 10 },
            .max = .{ .u64 = 500 },
        } },
        .{ .exists = "archived" },
        .{ .boolean = .{ .must = &.{ 3, 6 }, .should = &.{5}, .must_not = &.{7}, .minimum_should_match = 1 } },
    };
    const manual_req = try sdk.Request.search(env, .{
        .kinds = &.{"article"},
        .query = .{ .plan = .{
            .nodes = &manual_nodes,
            .root = 8,
            .similarity = .{
                .k1 = 1.5,
                .b = 0.6,
                .provider = .{ .name = "custom_bm25", .version = 2, .context = "ctx-v2" },
            },
        } },
        .mode = .fresh,
        .limit = 25,
    }, 64 * 1024);
    defer manual_req.release();

    try std.testing.expectEqualSlices(u8, manual_req.bytes(), built_req.bytes());
    try std.testing.expectEqual(manual_req.descriptor().required_features, built_req.descriptor().required_features);
}

test "DX-1 RelationBuilder + AnalyticsBuilder + WindowBuilder match manual wire bytes for 2-hop join, slot projection, score expression, and RRF rerank" {
    const a = std.testing.allocator;
    const env = try envs.Environment.create(a, std.testing.io, null);
    defer env.destroy() catch unreachable;

    var sb = builder.SearchBuilder.init(a);
    defer sb.deinit();

    // Build and immediately `deinit()` all sub-builders BEFORE `sb.buildRequest`
    // to prove `SearchBuilder` owns deep copies with zero dangling references.
    var slot_count: builder.SlotId = undefined;
    var slot_rating_sum: builder.SlotId = undefined;
    {
        var rb = builder.RelationBuilder.init(a);
        defer rb.deinit();

        // Hop 1: article -> author (project `rating` for slot reduction).
        var author_vals = builder.AnalyticsBuilder.init(a);
        defer author_vals.deinit();
        const f_rating = try author_vals.field("rating", .f64);
        const p_rating = try author_vals.project(f_rating.ref());

        var author_q = builder.QueryBuilder.init(a);
        defer author_q.deinit();
        _ = try author_q.term("country", "KR");

        const st_author = try rb.outgoing(null, "by_author", "author", try author_q.buildPlan(), try author_vals.build());

        // Hop 2: author <- award (incoming reverse join chained from hop 1).
        const st_award = try rb.incoming(st_author, "winner", "award", null, .{});
        const c_award = try rb.condExists(st_award, null);
        const c_author = try rb.condExists(st_author, c_award);
        try rb.setRoot(c_author);

        slot_count = try rb.addSlot(.{
            .stage = st_author,
            .kind = .integer,
            .reducer = .count_targets,
        });
        slot_rating_sum = try rb.addSlot(.{
            .stage = st_author,
            .projection = p_rating,
            .kind = .f64,
            .reducer = .sum,
        });

        try sb.setRelations(try rb.build());
    }

    {
        var ab = builder.AnalyticsBuilder.init(a);
        defer ab.deinit();

        const f_views = try ab.field("views", .u64);
        const e_views = try ab.exprValue(f_views.ref());
        const e_ten = try ab.exprConstant(.u64, .{ .unsigned = 10 });
        const e_boosted = try ab.exprArith(.add, e_views, e_ten);

        const s_base = try ab.scoreBase();
        const s_slot = try ab.scoreValue(slot_rating_sum.ref());
        const s_final = try ab.scoreArith(.add, s_base, s_slot);
        try ab.setScoreResult(s_final);

        const p_ge = try ab.predCompare(f_views.ref(), .ge, .{ .unsigned = 100 });
        const p_slot_exists = try ab.predExists(slot_count.ref());
        _ = try ab.predAnd(p_ge, p_slot_exists);

        try ab.orderByScore(true);
        try ab.orderByValue(e_boosted.ref(), true, false);
        _ = try ab.project(slot_count.ref());
        _ = try ab.project(slot_rating_sum.ref());
        try ab.aggregate(.sum, f_views.ref(), .selected);

        try sb.setAnalytics(try ab.build());
    }

    {
        var wb = builder.WindowBuilder.init(a);
        defer wb.deinit();

        var lex_q = builder.QueryBuilder.init(a);
        defer lex_q.deinit();
        _ = try lex_q.term("title", "hybrid");

        try wb.addLexicalBranch(try lex_q.buildPlan(), 64, 1.0);
        try wb.addDenseAnnBranch("emb", &.{ 0.25, 0.75, 0.5 }, 48, 1.5, .{
            .mode = .ann,
            .ef_search = 96,
            .visit_limit = 500,
        });
        wb.setRrf(60.0);
        wb.setSize(40);
        try wb.addRerank(.{
            .name = "gbdt_v1",
            .version = 3,
            .context = "shop",
            .features = &.{
                .{ .value = slot_rating_sum.ref().toBinding() },
                .{ .stored = "title" },
            },
            .keep = 15,
        });
        try sb.setWindow(try wb.build());
    }

    try sb.addKind("article");
    sb.setMatchAll();
    sb.setLimit(10);
    sb.setPage(30 * std.time.ns_per_s);

    const built_req = try sb.buildRequest(env, 128 * 1024);
    defer built_req.release();

    // Equivalent manual flat-array `Request.search` encoding.
    const manual_req = try sdk.Request.search(env, .{
        .kinds = &.{"article"},
        .query = .match_all,
        .limit = 10,
        .page = .{ .lifetime_ns = 30 * std.time.ns_per_s },
        .relations = .{
            .stages = &.{
                .{
                    .input = null,
                    .field = "by_author",
                    .direction = .outgoing,
                    .target_kind = "author",
                    .query = .{ .nodes = &.{.{ .term = .{ .field = "country", .value = "KR" } }}, .root = 0 },
                    .values = .{
                        .fields = &.{.{ .name = "rating", .kind = .f64 }},
                        .projection = &.{.{ .field = 0 }},
                    },
                },
                .{
                    .input = 0,
                    .field = "winner",
                    .direction = .incoming,
                    .target_kind = "award",
                    .query = null,
                    .values = .{},
                },
            },
            .conditions = &.{
                .{ .exists = .{ .stage = 1, .where = null } },
                .{ .exists = .{ .stage = 0, .where = 0 } },
            },
            .root = 1,
            .slots = &.{
                .{ .stage = 0, .projection = 0, .kind = .integer, .reducer = .count_targets, .population = .targets, .where = null },
                .{ .stage = 0, .projection = 0, .kind = .f64, .reducer = .sum, .population = .targets, .where = null },
            },
        },
        .analytics = .{
            .scoring = .{
                .expressions = &.{
                    .base_score,
                    .{ .value = .{ .slot = 1 } },
                    .{ .arithmetic = .{ .op = .add, .left = 0, .right = 1 } },
                },
                .result = 2,
            },
            .fields = &.{.{ .name = "views", .kind = .u64 }},
            .expressions = &.{
                .{ .value = .{ .field = 0 } },
                .{ .constant = .{ .kind = .u64, .value = .{ .unsigned = 10 } } },
                .{ .arithmetic = .{ .op = .add, .left = 0, .right = 1 } },
            },
            .predicates = &.{
                .{ .compare = .{ .left = .{ .field = 0 }, .right = .{ .unsigned = 100 }, .op = .ge } },
                .{ .exists = .{ .slot = 0 } },
                .{ .conjunction = .{ .left = 0, .right = 1 } },
            },
            .order = &.{
                .{ .key = .score, .desc = true },
                .{ .key = .{ .value = .{ .computed = 2 } }, .desc = true, .missing_first = false },
            },
            .projection = &.{ .{ .slot = 0 }, .{ .slot = 1 } },
            .aggregates = &.{.{ .kind = .sum, .binding = .{ .field = 0 }, .population = .selected }},
        },
        .window = .{
            .rerank = &.{.{
                .name = "gbdt_v1",
                .version = 3,
                .context = "shop",
                .features = &.{
                    .{ .value = .{ .slot = 1 } },
                    .{ .stored = "title" },
                },
                .keep = 15,
            }},
            .branches = &.{
                .{
                    .source = .{ .lexical = .{ .nodes = &.{.{ .term = .{ .field = "title", .value = "hybrid" } }}, .root = 0 } },
                    .size = 64,
                    .weight = 1.0,
                },
                .{
                    .source = .{ .vector = .{ .field = "emb", .scoring = .{ .nearest = .{ .dense = &.{ 0.25, 0.75, 0.5 } } } } },
                    .size = 48,
                    .weight = 1.5,
                    .navigation = .{ .mode = .ann, .ef_search = 96, .visit_limit = 500 },
                },
            },
            .fusion = .{ .rrf = 60.0 },
            .size = 40,
        },
    }, 128 * 1024);
    defer manual_req.release();

    try std.testing.expectEqualSlices(u8, manual_req.bytes(), built_req.bytes());
    try std.testing.expectEqual(manual_req.descriptor().required_features, built_req.descriptor().required_features);
}

test "DX-1 builders reject invalid handles, conflicting vector+window, and match MutationBuilder wire bytes" {
    const a = std.testing.allocator;
    const env = try envs.Environment.create(a, std.testing.io, null);
    defer env.destroy() catch unreachable;

    // Invalid handles fail cleanly before encoding.
    var qb = builder.QueryBuilder.init(a);
    defer qb.deinit();
    try std.testing.expectError(error.InvalidQueryGraph, qb.buildPlan());
    try std.testing.expectError(error.InvalidQueryGraph, qb.boost(@enumFromInt(99), 2.0));

    var ab = builder.AnalyticsBuilder.init(a);
    defer ab.deinit();
    const bad_field: builder.FieldId = @enumFromInt(5);
    try std.testing.expectError(error.InvalidValuePlan, ab.exprValue(bad_field.ref()));

    var rb = builder.RelationBuilder.init(a);
    defer rb.deinit();
    try std.testing.expectError(error.InvalidRelationPlan, rb.condExists(@enumFromInt(3), null));
    {
        var st_vals = builder.AnalyticsBuilder.init(a);
        defer st_vals.deinit();
        const f_r = try st_vals.field("rating", .u64);
        const p_r = try st_vals.project(f_r.ref());
        const st0 = try rb.outgoing(null, "by_author", "author", null, try st_vals.build());
        // Value reducers require an explicit valid projection handle.
        try std.testing.expectError(error.InvalidRelationPlan, rb.addSlot(.{
            .stage = st0,
            .projection = null,
            .kind = .u64,
            .reducer = .sum,
        }));
        // `count_targets` rejects extraneous projection handles.
        try std.testing.expectError(error.InvalidRelationPlan, rb.addSlot(.{
            .stage = st0,
            .projection = p_r,
            .kind = .integer,
            .reducer = .count_targets,
        }));
        _ = try rb.addSlot(.{
            .stage = st0,
            .projection = p_r,
            .kind = .u64,
            .reducer = .max,
        });
    }

    // `QueryBuilder.setSimilarity` and `setBm25` consistently reject NaN in `buildPlan()`.
    {
        var qb_nan = builder.QueryBuilder.init(a);
        defer qb_nan.deinit();
        _ = try qb_nan.term("title", "hello");
        try qb_nan.setSimilarity(.{ .k1 = std.math.nan(f32), .b = 0.75 });
        try std.testing.expectError(error.InvalidQueryGraph, qb_nan.buildPlan());
    }

    // Conflicting exact vector + candidate window fails cleanly on BOTH `build()` and `buildRequest()`.
    var sb = builder.SearchBuilder.init(a);
    defer sb.deinit();
    try sb.setVector(.{ .field = "emb", .scoring = .{ .nearest = .{ .dense = &.{ 1.0, 0.0 } } } });
    var wb = builder.WindowBuilder.init(a);
    defer wb.deinit();
    try wb.addDenseAnnBranch("emb", &.{ 1.0, 0.0 }, 10, 1.0, .{});
    wb.setDbsf();
    wb.setSize(10);
    try sb.setWindow(try wb.build());
    try std.testing.expectError(error.InvalidSearchRequest, sb.build());
    try std.testing.expectError(error.InvalidSearchRequest, sb.buildRequest(env, 64 * 1024));

    // Clearing vector resolves conflict and validates cleanly.
    sb.clearVector();
    _ = try sb.build();

    // Clearing window and validating kinds, page/limit, term, vector, raw window, and rerank bindings.
    sb.clearWindow();
    try sb.setKinds(&.{});
    try std.testing.expectError(error.InvalidSearchRequest, sb.build());
    try sb.setKinds(&.{""});
    try std.testing.expectError(error.InvalidSearchRequest, sb.build());
    sb.clearKinds();
    _ = try sb.build();

    sb.setPage(0);
    try std.testing.expectError(error.InvalidSearchRequest, sb.build());
    sb.setPage(1000);
    sb.setLimit(0);
    try std.testing.expectError(error.InvalidSearchRequest, sb.build());
    sb.clearPage();
    sb.setLimit(10);

    try sb.setTerm("", "hello");
    try std.testing.expectError(error.InvalidSearchRequest, sb.build());
    sb.setMatchAll();

    try sb.setVector(.{ .field = "", .scoring = .{ .nearest = .{ .dense = &.{1.0} } } });
    try std.testing.expectError(error.InvalidSearchRequest, sb.build());
    try sb.setVector(.{ .field = "emb", .scoring = .{ .nearest = .{ .dense = &.{} } } });
    try std.testing.expectError(error.InvalidSearchRequest, sb.build());
    sb.clearVector();

    // Invalid raw window plan passed directly to `setWindow` is rejected by `build()`.
    try sb.setWindow(.{ .branches = &.{}, .fusion = .{ .rrf = -1.0 }, .size = 0 });
    try std.testing.expectError(error.InvalidSearchRequest, sb.build());

    // Out-of-range rerank `.value` bindings (slot / field / computed) are rejected by `build()`.
    {
        var wb_bad = builder.WindowBuilder.init(a);
        defer wb_bad.deinit();
        try wb_bad.addDenseAnnBranch("emb", &.{ 1.0, 0.0 }, 10, 1.0, .{});
        wb_bad.setSize(10);
        try wb_bad.addRerank(.{
            .name = "m",
            .version = 1,
            .features = &.{.{ .value = .{ .slot = 5 } }},
            .keep = 5,
        });
        try sb.setWindow(try wb_bad.build());
        try std.testing.expectError(error.InvalidValuePlan, sb.build());
    }
    sb.clearWindow();

    // MutationBuilder JSON matches manual `Request.mutation` byte-for-byte.
    const domain: [16]u8 = @splat(0x42);
    const rev: [32]u8 = @splat(0x77);
    const raw_json = "{\"fields\":{\"title\":\"hello builder\",\"views\":42}}";
    const mb = builder.MutationBuilder.patch(domain, "article", "doc-1", "req-mb-1")
        .withExistence(.present)
        .withRevision(rev);
    const built_mut = try mb.buildFromJson(env, raw_json, 16 * 1024, .{ .nodes = 64, .depth = 8 });
    defer built_mut.release();

    var jdoc = try wire.json.Document.parse(a, raw_json, .{ .nodes = 64, .depth = 8 });
    defer jdoc.deinit();
    const manual_mut = try sdk.Request.mutation(env, .{
        .domain = domain,
        .operation = .patch,
        .key = .{ .kind = "article", .key = "doc-1" },
        .existence = .present,
        .revision = rev,
    }, "req-mb-1", &jdoc.value, 16 * 1024, .{ .nodes = 64, .depth = 8 });
    defer manual_mut.release();

    try std.testing.expectEqualSlices(u8, manual_mut.bytes(), built_mut.bytes());
    try std.testing.expectEqualSlices(u8, &manual_mut.descriptor().original_digest.?, &built_mut.descriptor().original_digest.?);

    // MutationBuilder delete + pre-JSON header/identity validation.
    const del_req = try builder.MutationBuilder.delete(domain, "article", "doc-1", "req-del-1")
        .buildFromJson(env, null, 16 * 1024, .{ .nodes = 64, .depth = 8 });
    defer del_req.release();
    const manual_del = try sdk.Request.mutation(env, .{
        .domain = domain,
        .operation = .delete,
        .key = .{ .kind = "article", .key = "doc-1" },
    }, "req-del-1", null, 16 * 1024, .{ .nodes = 64, .depth = 8 });
    defer manual_del.release();
    try std.testing.expectEqualSlices(u8, manual_del.bytes(), del_req.bytes());

    // Invalid JSON is not parsed when identity is empty or delete carries a body.
    try std.testing.expectError(
        error.MissingRequestIdentity,
        builder.MutationBuilder.put(domain, "article", "doc-1", "").buildFromJson(env, "{not json", 16 * 1024, .{ .nodes = 64, .depth = 8 }),
    );
    try std.testing.expectError(
        error.InvalidMutationBody,
        builder.MutationBuilder.delete(domain, "article", "doc-1", "req-bad-del").buildFromJson(env, "{not json", 16 * 1024, .{ .nodes = 64, .depth = 8 }),
    );
}

test "DX-1 refAllDecls verifies every public builder declaration compiles cleanly" {
    std.testing.refAllDecls(builder);
    std.testing.refAllDecls(builder.QueryBuilder);
    std.testing.refAllDecls(builder.AnalyticsBuilder);
    std.testing.refAllDecls(builder.RelationBuilder);
    std.testing.refAllDecls(builder.WindowBuilder);
    std.testing.refAllDecls(builder.SearchBuilder);
    std.testing.refAllDecls(builder.MutationBuilder);
}
