//! Standalone HTTP/JSON REST Gateway package built strictly on top of `burnish_client` SDK (`ZS-267`, `ZS-293`).
//!
//! Zero `src/core/` or `src/product/` imports.
const std = @import("std");
const sdk = @import("sdk_client.zig").sdk;
pub const dsl = sdk.dsl;
pub const json_out = @import("json_out.zig");
pub const compress = @import("compress.zig");
pub const security = @import("security.zig");
pub const admin = @import("admin.zig");
pub const http_parse = @import("http_parse.zig");
pub const router = @import("router.zig");
pub const handlers_ops = @import("handlers_ops.zig");
pub const handlers_data = @import("handlers_data.zig");
pub const collections = @import("collections.zig");
pub const auth = @import("auth.zig");
pub const openapi = @import("openapi.zig");
pub const static_files = @import("static_files.zig");
pub const server = @import("server.zig");
pub const Gateway = server.Gateway;
pub const Options = server.Options;

test {
    _ = json_out;
    _ = compress;
    _ = security;
    _ = admin;
    _ = http_parse;
    _ = router;
    _ = handlers_ops;
    _ = handlers_data;
    _ = collections;
    _ = auth;
    _ = openapi;
    _ = static_files;
    _ = server;
    std.testing.refAllDecls(json_out);
    std.testing.refAllDecls(compress);
    std.testing.refAllDecls(security);
    std.testing.refAllDecls(admin);
    std.testing.refAllDecls(http_parse);
    std.testing.refAllDecls(router);
    std.testing.refAllDecls(handlers_ops);
    std.testing.refAllDecls(handlers_data);
    std.testing.refAllDecls(collections);
    std.testing.refAllDecls(auth);
    std.testing.refAllDecls(openapi);
    std.testing.refAllDecls(static_files);
    std.testing.refAllDecls(server);
    std.testing.refAllDecls(Gateway);
}

test "Q-EXT DSL parses math/decay/clamp/conditional scoring, histogram/date_histogram/cardinality, collapse, suggests, and formats JSON output" {
    const wire = sdk.protocol;
    const search_values = wire.types.search_values;
    const a = std.testing.allocator;
    const dsl_json =
        \\{
        \\  "kinds": ["product"],
        \\  "query": "match_all",
        \\  "let": {
        \\    "views_log": { "clamp": { "of": { "log1p": { "field": "views", "type": "u64" } }, "min": 0.0, "max": 10.0 } },
        \\    "views_decay": { "decay": { "curve": "gauss", "of": { "field": "views", "type": "u64" }, "origin": 100.0, "scale": 50.0, "offset": 5.0, "decay": 0.5 } }
        \\  },
        \\  "score": {
        \\    "if": {
        \\      "when": { "op": "gt", "left": { "field": "views", "type": "u64" }, "right": 0 },
        \\      "then": { "add": [ { "var": "score" }, { "let": "views_log" } ] },
        \\      "else": { "let": "views_decay" }
        \\    }
        \\  },
        \\  "aggs": {
        \\    "price_hist": { "histogram": { "of": { "field": "price", "type": "f64" }, "interval": 10.0, "offset": 2.5 } },
        \\    "created_hist": { "date_histogram": { "of": { "field": "created_at", "type": "date" }, "interval": 3600000 } },
        \\    "unique_brands": { "cardinality": { "of": { "field": "brand", "type": "string" }, "precision": 10 } }
        \\  },
        \\  "collapse": { "by": { "field": "brand", "type": "string" }, "inner_hits": 2 },
        \\  "suggest": {
        \\    "auto": { "field": "title", "text": "lap", "mode": "fuzzy_prefix", "size": 5, "max_edits": 1 }
        \\  },
        \\  "limit": 10
        \\}
    ;
    var sb = try dsl.parseSearchRequest(a, dsl_json);
    defer sb.deinit();
    const s = try sb.build();
    try std.testing.expect(s.analytics.scoring != null);
    try std.testing.expect(s.analytics.expressions.len != 0);
    var saw_log1p = false;
    var saw_clamp = false;
    var saw_decay = false;
    for (s.analytics.expressions) |ex| {
        if (ex == .unary and ex.unary.op == .log1p) saw_log1p = true;
        if (ex == .clamp) saw_clamp = true;
        if (ex == .decay and ex.decay.kind == .gauss) saw_decay = true;
    }
    try std.testing.expect(saw_log1p and saw_clamp and saw_decay);
    try std.testing.expect(s.analytics.scoring.?.expressions[s.analytics.scoring.?.result] == .conditional);
    try std.testing.expectEqual(@as(usize, 3), s.analytics.aggregates.len);
    try std.testing.expectEqual(@as(?f64, 10.0), s.analytics.aggregates[0].interval);
    try std.testing.expectEqual(@as(f64, 2.5), s.analytics.aggregates[0].offset);
    try std.testing.expectEqual(@as(u8, 10), s.analytics.aggregates[2].precision);
    try std.testing.expectEqual(@as(usize, 3), s.agg_names.len);
    try std.testing.expectEqualStrings("price_hist", s.agg_names[0]);
    try std.testing.expectEqual(@as(u32, 2), s.analytics.collapse.?.inner_hits);
    try std.testing.expectEqual(@as(usize, 1), s.analytics.suggests.len);
    try std.testing.expectEqualStrings("auto", s.analytics.suggests[0].name);
    try std.testing.expectEqual(search_values.SuggestKind.fuzzy_prefix, s.analytics.suggests[0].kind);

    try std.testing.expectError(error.InvalidValuePlan, dsl.parseSearchRequest(a, "{\"aggs\":{\"h\":{\"histogram\":{\"field\":\"p\",\"interval\":0}}}}"));
    try std.testing.expectError(error.InvalidValuePlan, dsl.parseSearchRequest(a, "{\"aggs\":{\"h\":{\"histogram\":{\"field\":\"p\",\"interval\":10,\"precision\":10}}}}"));
    try std.testing.expectError(error.InvalidValuePlan, dsl.parseSearchRequest(a, "{\"aggs\":{\"d\":{\"date_histogram\":{\"field\":\"d\",\"interval\":1.5}}}}"));
    try std.testing.expectError(error.InvalidValuePlan, dsl.parseSearchRequest(a, "{\"aggs\":{\"c\":{\"cardinality\":{\"field\":\"b\",\"precision\":15}}}}"));
    try std.testing.expectError(error.InvalidValuePlan, dsl.parseSearchRequest(a, "{\"collapse\":{\"by\":{\"field\":\"b\"},\"inner_hits\":0}}"));
    try std.testing.expectError(error.DuplicateField, dsl.parseSearchRequest(a, "{\"suggest\":{\"s\":{\"field\":\"t\",\"text\":\"a\"},\"s\":{\"field\":\"t\",\"text\":\"b\"}}}"));

    var out_buf: std.Io.Writer.Allocating = .init(a);
    defer out_buf.deinit();
    const hits = [_]wire.types.Hit{.{
        .kind = "product",
        .key = "p1",
        .score = 4.5,
        .collapse_key = .{ .bytes = "acme" },
    }};
    const aggs = [_]search_values.AggregateResult{.{
        .documents = 10,
        .missing = 1,
        .count = 9,
        .min = null,
        .max = null,
        .sum = null,
        .average = null,
        .terms = &.{},
        .cardinality = 4,
    }};
    const opts = [_]search_values.Suggestion{.{ .text = "laptop", .score = 2.1, .doc_freq = 3 }};
    const sugs = [_]search_values.SuggestResult{.{ .name = "auto", .options = &opts }};
    try json_out.writeSearchResult(&out_buf.writer, .{
        .view = 1,
        .cut = 1,
        .count = 10,
        .hits = &hits,
        .aggregates = &aggs,
        .suggestions = &sugs,
    });
    const rendered = out_buf.written();
    try std.testing.expect(std.mem.indexOf(u8, rendered, "\"collapse_key\":\"acme\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, rendered, "\"cardinality\":4") != null);
    try std.testing.expect(std.mem.indexOf(u8, rendered, "\"suggestions\":[{\"name\":\"auto\",\"options\":[{\"text\":\"laptop\"") != null);
}
