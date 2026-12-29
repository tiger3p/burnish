//! Burnish Query DSL -> `burnish_client` Canonical Compiler (`DESIGN-QUERY-DSL`).
//!
//! Single-SSOT declarative DSL shared across `burnish_client`, `burnish-http`,
//! `c_client`, and `burnish remote/admin`. Strictly depends ONLY on `std`,
//! `../client.zig`, and sibling `dsl/*` modules (zero Core or product imports).
//!
//! Enforces 4 orthogonal Schema-First blocks (`Pipeline` / `Predicate` /
//! `Expression` / `Retrieve`), iterative JSON depth checking, strict unknown-key
//! and duplicate-key rejection, lossless `u64`/`i128` number parsing, and full
//! native wire protocol fidelity without exposing integer DAG indices.
const std = @import("std");
const common = @import("dsl/common.zig");
const expr_mod = @import("dsl/expr.zig");
const pred_mod = @import("dsl/pred.zig");
const retrieve_mod = @import("dsl/retrieve.zig");
const agg_mod = @import("dsl/agg.zig");

const A = common.A;
const sdk = common.sdk;
const json_fmt = common.json_fmt;
const wire = common.wire;
const PathScope = common.PathScope;

pub const max_dsl_depth = common.max_dsl_depth;
pub const max_json_depth = common.max_json_depth;
pub const DslError = common.DslError;
pub const Diagnostic = common.Diagnostic;
pub const parseSourceFilterValue = common.parseSourceFilterValue;
pub const default_value_limits: wire.values.Limits = .{ .nodes = 4096, .depth = 32 };

pub const ParsedGetEntityOptions = struct {
    mode: wire.types.Mode = .nrt,
    source: ?wire.types.SourceFilter = null,
};

pub fn parseGetEntityOptionsJson(sa: A, allocator: A, raw_json: []const u8) !ParsedGetEntityOptions {
    const diag_scope = common.DiagScope.enter(null);
    defer diag_scope.exit();
    var parse_arena = std.heap.ArenaAllocator.init(allocator);
    defer parse_arena.deinit();
    const val = common.json_fmt.parseStrictValueBorrowed(parse_arena.allocator(), raw_json) catch |err| {
        if (err == error.JsonTooDeep) return error.DslTooDeep;
        return err;
    };

    const root = try common.expectObject(val);
    try common.checkKeys(root, &.{ "mode", "source" });

    var out = ParsedGetEntityOptions{};
    if (root.get("mode")) |mv| {
        if (mv != .null) out.mode = try common.parseModeValue(mv);
    }
    if (root.get("source")) |sv| {
        if (sv != .null) out.source = try parseSourceFilterValue(sa, sv);
    }
    return out;
}

pub fn parseSearchRequest(allocator: A, raw_json: []const u8) !sdk.SearchBuilder {
    return parseSearchRequestWithDiag(allocator, raw_json, null);
}

pub fn parseSearchRequestWithDiag(allocator: A, raw_json: []const u8, diag: ?*Diagnostic) !sdk.SearchBuilder {
    const diag_scope = common.DiagScope.enter(diag);
    defer diag_scope.exit();

    // `raw_json` outlives `parse_arena` and `SearchBuilder` copies every retained slice, so
    // `parseStrictValueBorrowed` borrows unescaped strings/number_strings directly from
    // `raw_json` (truly eliminating ~768+ per-element heap allocs on dense vector queries)
    // while checking `max_json_depth` inline in a single pass.
    var parse_arena = std.heap.ArenaAllocator.init(allocator);
    defer parse_arena.deinit();
    const parsed_val = common.json_fmt.parseStrictValueBorrowed(parse_arena.allocator(), raw_json) catch |err| {
        if (err == error.JsonTooDeep) {
            common.recordDiag("JSON nesting exceeds maximum depth ({d})", .{max_json_depth});
            return error.DslTooDeep;
        }
        common.recordDiag("invalid JSON: {s}", .{@errorName(err)});
        return err;
    };

    const root = try common.expectObject(parsed_val);
    try common.checkKeys(root, &.{
        // Scope
        "kinds",
        "mode",
        // Bindings
        "let",
        // Population
        "query",
        "filter",
        "similarity",
        // Retrieval
        "retrieve",
        // Ranking
        "score",
        "sort",
        "collapse",
        "min_score",
        // Summary
        "aggs",
        "suggest",
        "exact_count",
        // Output
        "source",
        "select",
        "include",
        "highlight",
        "explain",
        "offset",
        "limit",
        "page",
    });

    var sb = sdk.SearchBuilder.init(allocator);
    errdefer sb.deinit();

    var scratch_arena = std.heap.ArenaAllocator.init(allocator);
    defer scratch_arena.deinit();
    const sa = scratch_arena.allocator();

    var c = common.Compiler.init(sa, .{ .allow_relations = true, .allow_value_preds = true });

    // 1. Scope: `kinds`, `mode`, `limit`, `offset`, `page`
    if (root.get("kinds")) |kv| {
        if (kv != .null) {
            const ps = PathScope.push("kinds");
            defer ps.pop();
            const karr = try common.expectArray(kv);
            if (karr.len == 0) {
                common.recordDiag("kinds must be a non-empty array (or omit 'kinds' to search all collections)", .{});
                return error.InvalidDsl;
            }
            const kinds = try sa.alloc([]const u8, karr.len);
            for (karr, kinds) |item, *dst| dst.* = try common.expectString(item);
            try sb.setKinds(kinds);
        }
    }

    if (root.get("mode")) |mv| {
        if (mv != .null) {
            const ps = PathScope.push("mode");
            defer ps.pop();
            sb.setMode(try common.parseModeValue(mv));
        }
    }

    var req_limit: u64 = 10;
    if (root.get("limit")) |lv| {
        if (lv != .null) {
            const ps = PathScope.push("limit");
            defer ps.pop();
            req_limit = try common.expectU64(lv);
            sb.setLimit(req_limit);
        }
    }

    var req_offset: u32 = 0;
    if (root.get("offset")) |ov| {
        if (ov != .null) {
            const ps = PathScope.push("offset");
            defer ps.pop();
            req_offset = try common.expectU32(ov);
            sb.setOffset(req_offset);
        }
    }

    if (root.get("page")) |pv| {
        if (pv != .null) {
            const ps = PathScope.push("page");
            defer ps.pop();
            const po = try common.expectObject(pv);
            try common.checkKeys(po, &.{ "lifetime_ns", "lifetime_ms" });
            if (po.get("lifetime_ns") != null and po.get("lifetime_ms") != null) {
                common.recordDiag("specify only one of 'lifetime_ns' or 'lifetime_ms'", .{});
                return error.InvalidDsl;
            }
            if (po.get("lifetime_ns")) |lns| {
                const lps = PathScope.push("lifetime_ns");
                defer lps.pop();
                sb.setPage(try common.expectU64(lns));
            } else if (po.get("lifetime_ms")) |lms| {
                const lps = PathScope.push("lifetime_ms");
                defer lps.pop();
                const ms = try common.expectU64(lms);
                sb.setPage(std.math.mul(u64, ms, std.time.ns_per_ms) catch {
                    common.recordDiag("lifetime_ms overflows u64 nanoseconds", .{});
                    return error.InvalidDsl;
                });
            } else {
                sb.setPage(30 * std.time.ns_per_s);
            }
        }
    }

    // 2. Bindings: register `let` definitions lazily (compiled on use & validated at end).
    if (root.get("let")) |lv| {
        if (lv != .null) {
            const ps = PathScope.push("let");
            defer ps.pop();
            try expr_mod.registerLetDefs(&c.root_values, lv);
        }
    }

    // 3. Population: `similarity`, `query`, `filter` (registers named `relation` aliases first).
    var sim = common.search_query.Similarity{};
    var has_sim = false;
    if (root.get("similarity")) |sv| {
        if (sv != .null) {
            const ps = PathScope.push("similarity");
            defer ps.pop();
            sim = try pred_mod.parseSimilarity(sa, sv);
            has_sim = true;
        }
    }

    var dag = pred_mod.QueryDag.init(sa);
    var query_root: ?u32 = null;
    if (root.get("query")) |qv| {
        if (qv != .null) {
            const ps = PathScope.push("query");
            defer ps.pop();
            c.current_pred_origin = "query";
            query_root = try pred_mod.compilePredicate(&c, &dag, qv, .root, true, 0);
        }
    }

    var filter_root: ?u32 = null;
    var has_filter = false;
    if (root.get("filter")) |fv| {
        if (fv != .null) {
            has_filter = true;
            const ps = PathScope.push("filter");
            defer ps.pop();
            c.current_pred_origin = "filter";
            filter_root = try pred_mod.compilePredicate(&c, &dag, fv, .root, true, 0);
        }
    }

    // Combine `query` + `filter` into `Search.query`.
    if (query_root == null and filter_root == null) {
        if (has_filter) {
            // Pure `filter`-only search whose clauses all lifted into `relations`/`cmp`:
            // emit `boolean { filter: [match_all] }` so score is consistently 0.0 (same as
            // index-backed `filter`-only searches) instead of 1.0 (`match_all`).
            const ma = try dag.emit(.match_all);
            const root_id = try dag.emit(.{ .boolean = .{ .filter = try sa.dupe(u32, &.{ma}) } });
            try sb.setQueryPlan(try dag.buildPlan(root_id, sim));
        } else if (has_sim) {
            const ma = try dag.emit(.match_all);
            try sb.setQueryPlan(try dag.buildPlan(ma, sim));
        } else {
            sb.setMatchAll();
        }
    } else if (query_root != null and filter_root == null) {
        const qr = query_root.?;
        if (dag.nodes.items.len == 1 and dag.nodes.items[0] == .match_all and !has_sim) {
            sb.setMatchAll();
        } else {
            try sb.setQueryPlan(try dag.buildPlan(qr, sim));
        }
    } else if (query_root == null and filter_root != null) {
        const fr = filter_root.?;
        const root_id = try dag.emit(.{ .boolean = .{ .filter = try sa.dupe(u32, &.{fr}) } });
        try sb.setQueryPlan(try dag.buildPlan(root_id, sim));
    } else {
        const qr = query_root.?;
        const fr = filter_root.?;
        const root_id = try dag.emit(.{ .boolean = .{
            .must = try sa.dupe(u32, &.{qr}),
            .filter = try sa.dupe(u32, &.{fr}),
        } });
        try sb.setQueryPlan(try dag.buildPlan(root_id, sim));
    }

    // Compile deferred pure-value `cmp` predicates now that all `relation` aliases exist.
    for (c.deferred_val_preds.items) |vp| {
        const ps = PathScope.push(vp.origin);
        defer ps.pop();
        if (try expr_mod.compileValuePredicate(&c, &c.root_values, vp.val, true, 0)) |pid| {
            try c.root_values.pred_roots.append(sa, pid);
        }
    }

    // 4. Retrieval: `retrieve` (`vector` | `lexical` | `branches` + `fuse` | `prefetch` + `rescore` + `rerank` + `mmr`).
    if (root.get("retrieve")) |rv| {
        if (rv != .null) {
            const ps = PathScope.push("retrieve");
            defer ps.pop();
            const compiled = try retrieve_mod.compileRetrieve(&c, rv, req_limit, req_offset, sb.page != null);
            switch (compiled.mode) {
                .exact_vector => |vec| try sb.setVector(vec),
                .window => |win| try sb.setWindow(win),
            }
            if (!compiled.ext.empty()) try sb.setRetrieveExt(compiled.ext);
        }
    }

    // 5. Ranking: `score`, `sort`, `collapse`, `min_score`.
    if (root.get("score")) |sv| {
        if (sv != .null) {
            const ps = PathScope.push("score");
            defer ps.pop();
            c.score_result = try expr_mod.compileScoreExpr(&c, sv, 0);
        }
    }
    if (root.get("sort")) |sv| {
        if (sv != .null) {
            const ps = PathScope.push("sort");
            defer ps.pop();
            try expr_mod.compileSort(&c, sv);
        }
    }
    if (root.get("collapse")) |cv| {
        if (cv != .null) {
            if (sb.retrieve_ext.mmr != null) {
                common.recordDiagKey("collapse", "collapse cannot be combined with retrieve.mmr", .{});
                return error.InvalidDsl;
            }
            const ps = PathScope.push("collapse");
            defer ps.pop();
            try expr_mod.compileCollapse(&c, cv);
        }
    }
    if (root.get("min_score")) |msv| {
        if (msv != .null) {
            const ps = PathScope.push("min_score");
            defer ps.pop();
            sb.setMinScore(try common.expectF32(msv));
        }
    }

    // 6. Summary: `aggs`, `suggest`, `exact_count`.
    if (root.get("aggs")) |av| {
        if (av != .null) {
            const ps = PathScope.push("aggs");
            defer ps.pop();
            try agg_mod.compileAggs(&c, av);
        }
    }
    if (root.get("suggest")) |sgv| {
        if (sgv != .null) {
            const ps = PathScope.push("suggest");
            defer ps.pop();
            try expr_mod.compileSuggest(&c, sgv);
        }
    }
    if (root.get("exact_count")) |ecv| {
        if (ecv != .null) {
            const ps = PathScope.push("exact_count");
            defer ps.pop();
            sb.setExactCount(try common.expectBool(ecv));
        }
    }

    // 7. Output: `source`, `select`, `include`, `highlight`, `explain`.
    if (root.get("source")) |sv| {
        if (sv != .null) {
            const ps = PathScope.push("source");
            defer ps.pop();
            try sb.setSource(try parseSourceFilterValue(sa, sv));
        }
    }
    if (root.get("select")) |sv| {
        if (sv != .null) {
            const ps = PathScope.push("select");
            defer ps.pop();
            try expr_mod.compileSelect(&c, sv);
        }
    }
    if (root.get("include")) |iv| {
        if (iv != .null) {
            const ps = PathScope.push("include");
            defer ps.pop();
            const specs = try pred_mod.compileIncludeSpecs(sa, iv, 0);
            if (specs.len != 0) try sb.setInclude(specs);
        }
    }
    if (root.get("highlight")) |hv| {
        if (hv != .null) {
            const ps = PathScope.push("highlight");
            defer ps.pop();
            if (try common.parseHighlightPlanValue(sa, hv)) |hp| {
                try sb.setHighlight(hp);
            }
        }
    }
    if (root.get("explain")) |ev| {
        if (ev != .null) {
            const ps = PathScope.push("explain");
            defer ps.pop();
            sb.setExplain(try common.expectBool(ev));
        }
    }

    // Validate unused `let` bindings so typos & cycles are always caught.
    if (c.root_values.let_defs.count() != 0) {
        const ps = PathScope.push("let");
        defer ps.pop();
        try expr_mod.validateUnusedLets(&c, &c.root_values, true, true);
    }

    // Finalize compiled `relations`, `analytics`, and named response metadata.
    const rplan = try c.buildRelationsPlan(allocator);
    if (!rplan.empty()) try sb.setRelations(rplan);

    const aplan = try c.buildAnalyticsPlan();
    if (!aplan.empty()) try sb.setAnalytics(aplan);

    if (c.select_names.items.len != 0) try sb.setSelectNames(c.select_names.items);
    if (c.agg_names.items.len != 0) try sb.setAggNames(c.agg_names.items);
    if (c.agg_tree.items.len != 0) try sb.setAggTree(c.agg_tree.items);
    if (c.inner_hits.items.len != 0) try sb.setInnerHits(c.inner_hits.items);

    _ = sb.build() catch |err| {
        common.recordDiag("invalid search request: {s}", .{@errorName(err)});
        return err;
    };
    return sb;
}

pub const ParsedByQueryDsl = struct {
    arena: std.heap.ArenaAllocator,
    input: wire.lifecycle.ByQueryInput,
    explicit_id: ?[16]u8 = null,

    pub fn deinit(self: *ParsedByQueryDsl) void {
        self.arena.deinit();
        self.* = undefined;
    }
};

/// Parse a `delete_by_query` or `update_by_query` JSON body into a validated `ParsedByQueryDsl`,
/// encoding `input.patch_body` directly from the parsed JSON tree (zero stringify/re-parse).
pub fn parseByQueryRequest(
    allocator: A,
    domain: [16]u8,
    id: [16]u8,
    is_update: bool,
    raw_json: []const u8,
    patch_limits: ?wire.values.Limits,
) !ParsedByQueryDsl {
    return parseByQueryRequestWithDiag(allocator, domain, id, is_update, raw_json, patch_limits, null);
}

pub fn parseByQueryRequestWithDiag(
    allocator: A,
    domain: [16]u8,
    id: [16]u8,
    is_update: bool,
    raw_json: []const u8,
    patch_limits: ?wire.values.Limits,
    diag: ?*Diagnostic,
) !ParsedByQueryDsl {
    const diag_scope = common.DiagScope.enter(diag);
    defer diag_scope.exit();

    var parse_arena = std.heap.ArenaAllocator.init(allocator);
    defer parse_arena.deinit();
    const parsed_val = common.json_fmt.parseStrictValueBorrowed(parse_arena.allocator(), raw_json) catch |err| {
        if (err == error.JsonTooDeep) {
            common.recordDiag("JSON nesting exceeds maximum depth ({d})", .{max_json_depth});
            return error.DslTooDeep;
        }
        common.recordDiag("invalid JSON: {s}", .{@errorName(err)});
        return err;
    };

    var arena = std.heap.ArenaAllocator.init(allocator);
    errdefer arena.deinit();
    const body = try compileByQueryValue(allocator, &arena, domain, id, is_update, parsed_val, patch_limits orelse default_value_limits);
    return .{
        .arena = arena,
        .input = body.input,
        .explicit_id = body.explicit_id,
    };
}

/// Zero-copy companion to `parseByQueryRequestWithDiag`: consumes an already-parsed
/// `std.json.Value` and encodes `input.patch_body` directly via `wire.json.convertValue`.
pub fn parseByQueryValueWithDiag(
    allocator: A,
    domain: [16]u8,
    id: [16]u8,
    is_update: bool,
    root_val: std.json.Value,
    patch_limits: ?wire.values.Limits,
    diag: ?*Diagnostic,
) !ParsedByQueryDsl {
    const diag_scope = common.DiagScope.enter(diag);
    defer diag_scope.exit();

    var arena = std.heap.ArenaAllocator.init(allocator);
    errdefer arena.deinit();
    const body = try compileByQueryValue(allocator, &arena, domain, id, is_update, root_val, patch_limits orelse default_value_limits);
    return .{
        .arena = arena,
        .input = body.input,
        .explicit_id = body.explicit_id,
    };
}

const CompiledByQueryBody = struct {
    input: wire.lifecycle.ByQueryInput,
    explicit_id: ?[16]u8,
};

fn compileByQueryValue(
    allocator: A,
    arena: *std.heap.ArenaAllocator,
    domain: [16]u8,
    id: [16]u8,
    is_update: bool,
    root_val: std.json.Value,
    patch_limits: wire.values.Limits,
) !CompiledByQueryBody {
    const aa = arena.allocator();
    const root = try common.expectObject(root_val);
    if (is_update) {
        try common.checkKeys(root, &.{
            "id",
            "kinds",
            "query",
            "filter",
            "similarity",
            "mode",
            "conflicts",
            "batch_size",
            "max_docs",
            "requests_per_second",
            "wait_terminal",
            "patch",
        });
    } else {
        try common.checkKeys(root, &.{
            "id",
            "kinds",
            "query",
            "filter",
            "similarity",
            "mode",
            "conflicts",
            "batch_size",
            "max_docs",
            "requests_per_second",
            "wait_terminal",
        });
    }

    var explicit_id: ?[16]u8 = null;
    if (root.get("id")) |iv| {
        if (iv != .null) {
            explicit_id = json_fmt.decodeHexFixed(16, try common.expectString(iv)) catch return error.InvalidDsl;
        }
    }

    var input = wire.lifecycle.ByQueryInput{
        .domain = domain,
        .id = id,
    };

    if (root.get("kinds")) |kv| {
        if (kv != .null) {
            const ps = PathScope.push("kinds");
            defer ps.pop();
            const karr = try common.expectArray(kv);
            if (karr.len == 0) {
                common.recordDiag("kinds must be a non-empty array", .{});
                return error.InvalidDsl;
            }
            const kinds = try aa.alloc([]const u8, karr.len);
            for (karr, kinds) |item, *dst| {
                const s = try common.expectString(item);
                if (s.len == 0) {
                    common.recordDiag("kind name must not be empty", .{});
                    return error.InvalidDsl;
                }
                dst.* = try aa.dupe(u8, s);
            }
            input.kinds = kinds;
        }
    }

    var c = common.Compiler.init(aa, .{ .allow_relations = true, .allow_value_preds = false });
    var sim = common.search_query.Similarity{};
    var has_sim = false;
    if (root.get("similarity")) |sv| {
        if (sv != .null) {
            const ps = PathScope.push("similarity");
            defer ps.pop();
            sim = try pred_mod.parseSimilarity(aa, sv);
            has_sim = true;
        }
    }

    var dag = pred_mod.QueryDag.init(aa);
    var query_root: ?u32 = null;
    if (root.get("query")) |qv| {
        if (qv != .null) {
            const ps = PathScope.push("query");
            defer ps.pop();
            query_root = try pred_mod.compilePredicate(&c, &dag, qv, .root, true, 0);
        }
    }
    var filter_root: ?u32 = null;
    if (root.get("filter")) |fv| {
        if (fv != .null) {
            const ps = PathScope.push("filter");
            defer ps.pop();
            filter_root = try pred_mod.compilePredicate(&c, &dag, fv, .root, true, 0);
        }
    }

    if (query_root == null and filter_root == null) {
        if (has_sim) {
            const ma = try dag.emit(.match_all);
            input.query = .{ .plan = try dag.buildPlan(ma, sim) };
        } else {
            input.query = .match_all;
        }
    } else if (query_root != null and filter_root == null) {
        const qr = query_root.?;
        if (dag.nodes.items.len == 1 and dag.nodes.items[0] == .match_all and !has_sim) {
            input.query = .match_all;
        } else {
            input.query = .{ .plan = try dag.buildPlan(qr, sim) };
        }
    } else if (query_root == null and filter_root != null) {
        const fr = filter_root.?;
        const root_id = try dag.emit(.{ .boolean = .{ .filter = try aa.dupe(u32, &.{fr}) } });
        input.query = .{ .plan = try dag.buildPlan(root_id, sim) };
    } else {
        const qr = query_root.?;
        const fr = filter_root.?;
        const root_id = try dag.emit(.{ .boolean = .{
            .must = try aa.dupe(u32, &.{qr}),
            .filter = try aa.dupe(u32, &.{fr}),
        } });
        input.query = .{ .plan = try dag.buildPlan(root_id, sim) };
    }

    input.relations = try c.buildRelationsPlan(aa);

    if (root.get("mode")) |mv| {
        if (mv != .null) {
            const ps = PathScope.push("mode");
            defer ps.pop();
            input.mode = try common.parseModeValue(mv);
        }
    }

    if (root.get("conflicts")) |cv| {
        if (cv != .null) {
            const ps = PathScope.push("conflicts");
            defer ps.pop();
            const cs = try common.expectString(cv);
            if (std.mem.eql(u8, cs, "proceed")) {
                input.conflicts = .proceed;
            } else if (std.mem.eql(u8, cs, "abort")) {
                input.conflicts = .abort;
            } else {
                common.recordDiag("invalid conflicts policy '{s}'; expected 'proceed' or 'abort'", .{cs});
                return error.InvalidDsl;
            }
        }
    }

    if (root.get("batch_size")) |bv| {
        if (bv != .null) {
            const ps = PathScope.push("batch_size");
            defer ps.pop();
            const b = try common.expectU32(bv);
            if (b == 0) {
                common.recordDiag("batch_size must be >= 1", .{});
                return error.InvalidDsl;
            }
            input.batch_size = b;
        }
    }
    if (root.get("max_docs")) |mv| {
        if (mv != .null) {
            const ps = PathScope.push("max_docs");
            defer ps.pop();
            input.max_docs = try common.expectU64(mv);
        }
    }
    if (root.get("requests_per_second")) |rv| {
        if (rv != .null) {
            const ps = PathScope.push("requests_per_second");
            defer ps.pop();
            input.requests_per_second = try common.expectU64(rv);
        }
    }
    if (root.get("wait_terminal")) |wv| {
        if (wv != .null) {
            const ps = PathScope.push("wait_terminal");
            defer ps.pop();
            input.wait_terminal = try common.expectBool(wv);
        }
    }

    if (is_update) {
        const ps = PathScope.push("patch");
        defer ps.pop();
        const pv = root.get("patch") orelse {
            common.recordDiag("missing required key 'patch'", .{});
            return error.InvalidDsl;
        };
        const po = try common.expectObject(pv);
        try common.checkKeys(po, &.{ "fields", "clear", "inc", "reference_edits", "ttl_ms", "expires_at_ms" });
        var scratch = std.heap.ArenaAllocator.init(allocator);
        defer scratch.deinit();
        const val = try wire.json.convertValue(scratch.allocator(), pv, patch_limits);
        const body_len = try wire.values.encodedSize(scratch.allocator(), &val, patch_limits);
        const buf = try aa.alloc(u8, body_len);
        var pw = wire.bytes.Writer{ .bytes = buf };
        try wire.values.write(scratch.allocator(), &pw, &val, patch_limits);
        input.patch_body = buf;
    }

    return .{
        .input = input,
        .explicit_id = explicit_id,
    };
}

pub const ParsedBulkValue = struct {
    header: wire.types.MutationHeader,
    body: ?wire.values.Value,
};

const canonical_bulk_body_keys = [_][]const u8{
    "clear",
    "expires_at_ms",
    "fields",
    "inc",
    "reference_edits",
    "references",
    "ttl_ms",
};

fn parseBulkHeader(
    domain: [16]u8,
    o: std.json.ObjectMap,
    default_kind: ?[]const u8,
) !wire.types.MutationHeader {
    const allowed_keys = [_][]const u8{
        "op",
        "kind",
        "key",
        "existence",
        "revision",
        "incarnation",
        "schema_constraint",
        "fields",
        "references",
        "clear",
        "inc",
        "reference_edits",
        "ttl_ms",
        "expires_at_ms",
    };
    var kit = o.iterator();
    while (kit.next()) |entry| {
        var found = false;
        for (allowed_keys) |ak| {
            if (std.mem.eql(u8, entry.key_ptr.*, ak)) {
                found = true;
                break;
            }
        }
        if (!found) {
            common.recordDiag("unknown bulk item key '{s}'", .{entry.key_ptr.*});
            return error.InvalidBulkItem;
        }
    }

    const op_s = if (o.get("op")) |v| blk_op: {
        if (v != .string) {
            common.recordDiag("field 'op' must be a string ('put', 'patch', or 'delete')", .{});
            return error.InvalidBulkItem;
        }
        break :blk_op v.string;
    } else "put";
    const op: wire.types.Operation = if (std.mem.eql(u8, op_s, "put"))
        .put
    else if (std.mem.eql(u8, op_s, "patch"))
        .patch
    else if (std.mem.eql(u8, op_s, "delete"))
        .delete
    else {
        common.recordDiag("invalid op '{s}'; expected 'put', 'patch', or 'delete'", .{op_s});
        return error.InvalidBulkItem;
    };

    const kind = if (o.get("kind")) |v| blk_k: {
        if (v != .string) {
            common.recordDiag("field 'kind' must be a non-empty string", .{});
            return error.InvalidBulkItem;
        }
        break :blk_k v.string;
    } else if (default_kind) |dk| dk else {
        common.recordDiag("missing required field 'kind' (or supply default_kind)", .{});
        return error.InvalidBulkItem;
    };
    const key = if (o.get("key")) |v| blk_key: {
        if (v != .string) {
            common.recordDiag("field 'key' must be a non-empty string", .{});
            return error.InvalidBulkItem;
        }
        break :blk_key v.string;
    } else {
        common.recordDiag("missing required field 'key'", .{});
        return error.InvalidBulkItem;
    };
    if (kind.len == 0 or !std.unicode.utf8ValidateSlice(kind)) {
        common.recordDiag("field 'kind' must be non-empty valid UTF-8", .{});
        return error.InvalidBulkItem;
    }
    if (key.len == 0 or !std.unicode.utf8ValidateSlice(key)) {
        common.recordDiag("field 'key' must be non-empty valid UTF-8", .{});
        return error.InvalidBulkItem;
    }

    var header = wire.types.MutationHeader{
        .domain = domain,
        .operation = op,
        .key = .{ .kind = kind, .key = key },
    };
    if (o.get("existence")) |ev| {
        if (ev != .string) {
            common.recordDiag("field 'existence' must be 'any', 'missing', or 'present'", .{});
            return error.InvalidBulkItem;
        }
        header.existence = if (std.mem.eql(u8, ev.string, "any"))
            .any
        else if (std.mem.eql(u8, ev.string, "missing"))
            .missing
        else if (std.mem.eql(u8, ev.string, "present"))
            .present
        else {
            common.recordDiag("invalid existence '{s}'; expected 'any', 'missing', or 'present'", .{ev.string});
            return error.InvalidBulkItem;
        };
    }
    if (o.get("revision")) |rv| {
        if (rv != .string) {
            common.recordDiag("field 'revision' must be a 64-char hex string", .{});
            return error.InvalidBulkItem;
        }
        header.revision = json_fmt.decodeHexFixed(32, rv.string) catch {
            common.recordDiag("field 'revision' must be a valid 64-char hex string", .{});
            return error.InvalidHex;
        };
    }
    if (o.get("incarnation")) |iv| {
        if (iv != .string) {
            common.recordDiag("field 'incarnation' must be a 64-char hex string", .{});
            return error.InvalidBulkItem;
        }
        header.incarnation = json_fmt.decodeHexFixed(32, iv.string) catch {
            common.recordDiag("field 'incarnation' must be a valid 64-char hex string", .{});
            return error.InvalidHex;
        };
    }
    if (o.get("schema_constraint")) |sv| {
        if (sv != .string) {
            common.recordDiag("field 'schema_constraint' must be a 64-char hex string", .{});
            return error.InvalidBulkItem;
        }
        header.schema_constraint = json_fmt.decodeHexFixed(32, sv.string) catch {
            common.recordDiag("field 'schema_constraint' must be a valid 64-char hex string", .{});
            return error.InvalidHex;
        };
    }

    if (op == .delete) {
        for (canonical_bulk_body_keys) |bk| {
            if (o.get(bk) != null) {
                common.recordDiag("delete item must not contain document body fields", .{});
                return error.InvalidMutationBody;
            }
        }
    }
    return header;
}

/// Zero-copy bulk/ingest item compiler: validates header + body keys and converts
/// directly from `std.json.Value` to canonical `wire.values.Value` inside `scratch`
/// (zero intermediate JSON stringify or re-parse!). Borrowed slices reference `val`.
pub fn parseBulkItemValue(
    scratch: A,
    domain: [16]u8,
    val: std.json.Value,
    default_kind: ?[]const u8,
    limits: wire.values.Limits,
    diag: ?*Diagnostic,
) !ParsedBulkValue {
    const diag_scope = common.DiagScope.enter(diag);
    defer diag_scope.exit();

    if (val != .object) {
        common.recordDiag("bulk item must be a JSON object", .{});
        return error.InvalidBulkItem;
    }
    const o = val.object;
    const header = try parseBulkHeader(domain, o, default_kind);
    if (header.operation == .delete) return .{ .header = header, .body = null };

    var present_count: usize = 0;
    for (canonical_bulk_body_keys) |bk| {
        if (o.get(bk) != null) present_count += 1;
    }
    if (present_count == 0) {
        common.recordDiag("put/patch item requires at least one body key (fields, references, clear, inc, reference_edits, ttl_ms, or expires_at_ms)", .{});
        return error.MissingBody;
    }
    if (limits.nodes == 0) return error.ValueLimitExceeded;
    var left_nodes = limits.nodes - 1;
    if (present_count > left_nodes) return error.ValueLimitExceeded;

    const entries = try scratch.alloc(wire.values.Entry, present_count);
    var ei: usize = 0;
    for (canonical_bulk_body_keys) |bk| {
        if (o.get(bk)) |bv| {
            entries[ei] = .{
                .key = bk,
                .value = try wire.json.convertValueWithBudget(scratch, bv, &left_nodes, 1, limits.depth, false),
            };
            ei += 1;
        }
    }
    return .{ .header = header, .body = .{ .object = .{ .entries = entries } } };
}

test "DSL compiles all 4 orthogonal blocks (Pipeline, Predicate, Expression, Retrieve) without wire indices" {
    const a = std.testing.allocator;
    const dsl_json =
        \\{
        \\  "kinds": ["article"],
        \\  "mode": "fresh",
        \\  "let": {
        \\    "discount": { "sub": [ { "field": "list_price" }, { "field": "price" } ] },
        \\    "author_rep": { "rel": "author", "reduce": "max", "field": "reputation" },
        \\    "boosted_score": { "add": [ { "var": "score" }, { "ln": { "add": [ { "let": "author_rep" }, 1 ] } } ] }
        \\  },
        \\  "query": {
        \\    "and": [
        \\      { "multi_match": { "fields": ["title^3", "body"], "text": "zig search", "type": "best_fields", "tie_breaker": 0.2 } },
        \\      { "relation": {
        \\        "as": "author",
        \\        "field": "author_id",
        \\        "direction": "outgoing",
        \\        "targets": ["users"],
        \\        "where": {
        \\          "and": [
        \\            { "term": { "field": "active", "value": true } },
        \\            { "relation": { "field": "org_id", "targets": ["orgs"], "where": { "term": { "field": "tier", "value": "pro" } } } }
        \\          ]
        \\        }
        \\      }}
        \\    ]
        \\  },
        \\  "filter": {
        \\    "and": [
        \\      { "range": { "field": "views", "gte": 10, "lte": 18446744073709551615 } },
        \\      { "terms": { "field": "status", "values": ["published", "featured"] } },
        \\      { "cmp": { "op": "gt", "left": { "let": "discount" }, "right": 0 } }
        \\    ]
        \\  },
        \\  "retrieve": {
        \\    "fuse": { "rrf": 60.0 },
        \\    "branches": [
        \\      { "lexical": { "match": { "field": "title", "text": "zig" } }, "size": 32, "weight": 1.0 },
        \\      { "vector": { "field": "emb", "nearest": { "dense": [0.5, 0.5] }, "nav": { "mode": "ann", "ef_search": 64 } }, "size": 32, "weight": 1.5 }
        \\    ],
        \\    "size": 25,
        \\    "rerank": [
        \\      { "name": "ltr_v1", "version": 2, "keep": 10, "features": [ { "field": "views" }, { "let": "author_rep" }, { "stored": "title" } ] }
        \\    ]
        \\  },
        \\  "score": { "let": "boosted_score" },
        \\  "sort": [
        \\    { "by": { "var": "score" }, "order": "desc" },
        \\    { "by": { "field": "views" }, "order": "desc", "missing": "last" }
        \\  ],
        \\  "collapse": { "by": { "field": "author_id" }, "inner_hits": 2 },
        \\  "min_score": 0.25,
        \\  "aggs": {
        \\    "total_views": { "sum": { "field": "views" } },
        \\    "avg_discount": { "avg": { "of": { "let": "discount" } } }
        \\  },
        \\  "suggest": {
        \\    "title_ac": { "field": "title", "text": "zi", "mode": "prefix", "size": 5 }
        \\  },
        \\  "source": { "includes": ["title", "body"], "excludes": ["secret"], "include_references": false },
        \\  "select": {
        \\    "discount": { "let": "discount" },
        \\    "author_rep": { "let": "author_rep" }
        \\  },
        \\  "include": {
        \\    "author": {
        \\      "field": "author_id",
        \\      "targets": ["users"],
        \\      "where": { "term": { "field": "active", "value": true } },
        \\      "limit": 1,
        \\      "source": ["name"],
        \\      "include": {
        \\        "org": { "field": "org_id", "targets": ["orgs"], "source": ["name"] }
        \\      }
        \\    }
        \\  },
        \\  "highlight": { "fields": ["body"], "max_passages": 2, "passage_mode": "sentence", "passage_scorer": "bm25" },
        \\  "explain": true,
        \\  "exact_count": false,
        \\  "limit": 5,
        \\  "page": { "lifetime_ms": 15000 }
        \\}
    ;
    var sb = try parseSearchRequest(a, dsl_json);
    defer sb.deinit();
    const s = try sb.build();

    try std.testing.expectEqual(@as(u64, 5), s.limit);
    try std.testing.expect(s.mode == .fresh);
    try std.testing.expectEqual(@as(u64, 15 * std.time.ns_per_s), s.page.?.lifetime_ns);
    try std.testing.expectEqual(@as(?f32, 0.25), s.min_score);
    try std.testing.expect(!s.exact_count);
    try std.testing.expect(s.explain);
    try std.testing.expectEqual(@as(usize, 2), s.relations.stages.len);
    try std.testing.expect(s.relations.root != null);
    try std.testing.expectEqual(@as(usize, 1), s.relations.slots.len);
    try std.testing.expectEqual(@as(usize, 2), s.window.?.branches.len);
    try std.testing.expectEqual(@as(usize, 1), s.window.?.rerank.len);
    try std.testing.expect(s.analytics.scoring != null);
    try std.testing.expectEqual(@as(usize, 2), s.analytics.order.len);
    try std.testing.expect(s.analytics.order[0].key == .score and s.analytics.order[0].desc);
    try std.testing.expectEqual(@as(usize, 1), s.analytics.predicates.len);
    try std.testing.expect(s.analytics.predicates[0] == .compare_bindings);
    try std.testing.expectEqual(@as(usize, 2), s.select_names.len);
    try std.testing.expectEqualStrings("discount", s.select_names[0]);
    try std.testing.expectEqual(@as(usize, 1), s.agg_tree.len);
    try std.testing.expectEqualStrings("total_views", s.agg_tree[0].name);
    try std.testing.expectEqual(@as(usize, 1), s.agg_names.len);
    try std.testing.expectEqualStrings("avg_discount", s.agg_names[0]);
    try std.testing.expectEqual(@as(usize, 1), s.analytics.suggests.len);
    try std.testing.expectEqual(@as(usize, 1), s.include.len);
    try std.testing.expectEqual(@as(usize, 1), s.include[0].children.len);
    // Verify lossless u64 max inside schema-inferred range
    try std.testing.expect(s.query == .plan);
    var saw_u64_max = false;
    for (s.query.plan.nodes) |nd| {
        if (nd == .range) {
            if (nd.range.upper) |ub| {
                if (ub.value == .unsigned and ub.value.unsigned == std.math.maxInt(u64)) saw_u64_max = true;
            }
        }
    }
    try std.testing.expect(saw_u64_max);
}

test "DSL compiles OR(local, relation) to relation_ref, recursive positions, recursive json_nested, and inline rel" {
    const a = std.testing.allocator;
    const raw =
        \\{
        \\  "kinds": ["article"],
        \\  "query": {
        \\    "or": [
        \\      { "positions": {
        \\        "field": "body",
        \\        "scoring": { "interval": { "pivot": 2.0, "exponent": 1.5 } },
        \\        "root": {
        \\          "near": {
        \\            "slop": 2,
        \\            "ordered": true,
        \\            "sources": [
        \\              { "analyzed": "zig systems" },
        \\              { "at_least": { "minimum": 1, "sources": [
        \\                { "pattern": { "kind": "prefix", "text": "fast" } },
        \\                { "term": "blazing" }
        \\              ]}}
        \\            ]
        \\          }
        \\        }
        \\      }},
        \\      { "relation": {
        \\        "field": "author_id",
        \\        "targets": ["users", "bots"],
        \\        "where": { "term": { "field": "vip", "value": true } }
        \\      }}
        \\    ]
        \\  },
        \\  "filter": {
        \\    "json_nested": {
        \\      "field": "meta",
        \\      "path": ["items"],
        \\      "where": {
        \\        "and": [
        \\          { "term": { "field": "sku", "value": "A-1" } },
        \\          { "range": { "field": "qty", "gt": 0, "lte": 10 } }
        \\        ]
        \\      }
        \\    }
        \\  },
        \\  "select": {
        \\    "citations": { "rel": { "field": "cited_by", "direction": "incoming", "targets": ["article"] }, "reduce": "count" }
        \\  },
        \\  "offset": 20,
        \\  "limit": 10
        \\}
    ;
    var sb = try parseSearchRequest(a, raw);
    defer sb.deinit();
    const s = try sb.build();

    // `OR(local, relation)` MUST emit `relation_ref` and leave `relations.root == null`!
    try std.testing.expect(s.relations.root == null);
    try std.testing.expectEqual(@as(usize, 2), s.relations.stages.len);
    try std.testing.expectEqual(@as(usize, 2), s.relations.stages[0].target_kinds.len);
    try std.testing.expectEqual(@as(usize, 1), s.relations.slots.len);
    try std.testing.expectEqual(@as(u32, 20), s.offset);
    var saw_rel_ref = false;
    var saw_pos = false;
    var saw_nested = false;
    for (s.query.plan.nodes) |nd| {
        if (nd == .relation_ref) saw_rel_ref = true;
        if (nd == .positions) saw_pos = true;
        if (nd == .json_nested) saw_nested = true;
    }
    try std.testing.expect(saw_rel_ref);
    try std.testing.expect(saw_pos);
    try std.testing.expect(saw_nested);
}

test "DSL enforces scope rules, let cycle detection, depth limits, unknown key rejection, and exact Diagnostics" {
    const a = std.testing.allocator;
    var diag: Diagnostic = .{};

    // 1. Unknown top-level keys and operators MUST be rejected cleanly.
    try std.testing.expectError(error.InvalidDsl, parseSearchRequestWithDiag(a, "{\"analytics\":{\"fields\":[]}}", &diag));
    try std.testing.expectEqualStrings("analytics", diag.path());
    try std.testing.expectError(error.InvalidDsl, parseSearchRequestWithDiag(a, "{\"_source\":true}", &diag));
    try std.testing.expectEqualStrings("_source", diag.path());
    try std.testing.expectError(error.InvalidDsl, parseSearchRequestWithDiag(a, "{\"relations\":{\"stages\":[]}}", &diag));
    try std.testing.expectError(error.InvalidDsl, parseSearchRequestWithDiag(a, "{\"vector\":{\"field\":\"emb\",\"nearest\":{\"dense\":[1.0]}}}", &diag));
    try std.testing.expectError(error.InvalidDsl, parseSearchRequestWithDiag(a, "{\"window\":{\"branches\":[{\"lexical\":\"match_all\",\"size\":10}],\"size\":10}}", &diag));
    try std.testing.expectError(error.InvalidDsl, parseSearchRequestWithDiag(a, "{\"query\":{\"boolean\":{\"must\":[]}}}", &diag));
    try std.testing.expectError(error.InvalidDsl, parseSearchRequestWithDiag(a, "{\"query\":{\"numeric_range\":{\"field\":\"a\",\"min\":1,\"max\":2}}}", &diag));

    // 2. `var: score` is forbidden in `filter`, `aggs`, `select`, and `collapse`.
    try std.testing.expectError(error.InvalidDsl, parseSearchRequestWithDiag(a, "{\"filter\":{\"cmp\":{\"op\":\"gt\",\"left\":{\"var\":\"score\"},\"right\":1.0}}}", &diag));
    try std.testing.expect(std.mem.indexOf(u8, diag.message(), "var: score") != null);
    try std.testing.expectError(error.InvalidDsl, parseSearchRequestWithDiag(a, "{\"select\":{\"s\":{\"var\":\"score\"}}}", &diag));
    try std.testing.expectError(error.InvalidDsl, parseSearchRequestWithDiag(a, "{\"aggs\":{\"a\":{\"sum\":{\"of\":{\"var\":\"score\"}}}}}", &diag));

    // 3. `let` cycle detection (even for unused let bindings).
    try std.testing.expectError(error.InvalidDsl, parseSearchRequestWithDiag(a, "{\"let\":{\"a\":{\"let\":\"b\"},\"b\":{\"let\":\"a\"}}}", &diag));
    try std.testing.expect(std.mem.indexOf(u8, diag.message(), "cyclic let") != null);

    // 4. `offset` + `page` conflict rejected.
    try std.testing.expectError(error.InvalidSearchRequest, parseSearchRequest(a, "{\"offset\":10,\"page\":{\"lifetime_ms\":5000}}"));

    // 5. Single vector defaults to 1-branch `.automatic` + `.none` passthrough window (HNSW/WAND
    //    with true scores), while cursor-paged single vector without nav/size preserves `.exact_vector`.
    var auto_vec_sb = try parseSearchRequest(a, "{\"retrieve\":{\"vector\":{\"field\":\"emb\",\"nearest\":{\"dense\":[0.1,0.2]}}}}");
    defer auto_vec_sb.deinit();
    const auto_vec_s = try auto_vec_sb.build();
    try std.testing.expect(auto_vec_s.vector == null and auto_vec_s.window != null);
    try std.testing.expect(auto_vec_s.window.?.fusion == .none);
    try std.testing.expectEqual(@as(@TypeOf(auto_vec_s.window.?.branches[0].navigation.mode), .automatic), auto_vec_s.window.?.branches[0].navigation.mode);

    var paged_vec_sb = try parseSearchRequest(a, "{\"retrieve\":{\"vector\":{\"field\":\"emb\",\"nearest\":{\"dense\":[0.1,0.2]}}},\"page\":{\"lifetime_ms\":5000}}");
    defer paged_vec_sb.deinit();
    const paged_vec_s = try paged_vec_sb.build();
    try std.testing.expect(paged_vec_s.vector != null and paged_vec_s.window == null);

    var ann_sb = try parseSearchRequest(a, "{\"retrieve\":{\"vector\":{\"field\":\"emb\",\"nearest\":{\"dense\":[0.1,0.2]},\"nav\":{\"mode\":\"ann\",\"ef_search\":32}}}}");
    defer ann_sb.deinit();
    const ann_s = try ann_sb.build();
    try std.testing.expect(ann_s.vector == null and ann_s.window != null);
    try std.testing.expect(ann_s.window.?.fusion == .none);

    // 6. Depth limit & duplicate field rejection & UTF-8 diagnostic boundary safety.
    var deep: std.ArrayList(u8) = .empty;
    defer deep.deinit(a);
    try deep.appendSlice(a, "{\"query\":");
    for (0..max_dsl_depth + 4) |_| try deep.appendSlice(a, "{\"constant_score\":{\"query\":");
    try deep.appendSlice(a, "\"match_all\"");
    for (0..max_dsl_depth + 4) |_| try deep.appendSlice(a, "}}");
    try deep.appendSlice(a, "}");
    try std.testing.expectError(error.DslTooDeep, parseSearchRequest(a, deep.items));

    var raw_deep: std.ArrayList(u8) = .empty;
    defer raw_deep.deinit(a);
    for (0..5000) |_| try raw_deep.append(a, '[');
    for (0..5000) |_| try raw_deep.append(a, ']');
    try std.testing.expectError(error.DslTooDeep, parseSearchRequest(a, raw_deep.items));

    try std.testing.expectError(error.DuplicateField, parseSearchRequest(a, "{\"limit\":5,\"limit\":10}"));

    try std.testing.expectError(error.InvalidDsl, parseSearchRequestWithDiag(a, "{\"limit\":\"ten\"}", &diag));
    try std.testing.expectEqualStrings("limit", diag.path());
    try std.testing.expect(std.mem.indexOf(u8, diag.message(), "expected unsigned 64-bit integer, got string") != null);

    try std.testing.expectError(error.InvalidDsl, parseSearchRequestWithDiag(a, "{\"query\":{\"typo_op\":{}}}", &diag));
    try std.testing.expectEqualStrings("query.typo_op", diag.path());
    try std.testing.expect(std.mem.indexOf(u8, diag.message(), "unknown query operator 'typo_op'") != null);

    // 7. `canUseFlatRoute` must NOT short-circuit `of` past tree-only keys (`size`, `calendar_interval`).
    //    Valid `of` expressions without tree-only keys still compile onto flat `values.Aggregate`.
    var flat_of_sb = try parseSearchRequest(a, "{\"aggs\":{\"rev\":{\"sum\":{\"of\":{\"mul\":[{\"field\":\"a\"},{\"field\":\"b\"}]}}}}}");
    defer flat_of_sb.deinit();
    const flat_of_s = try flat_of_sb.build();
    try std.testing.expectEqual(@as(usize, 1), flat_of_s.analytics.aggregates.len);
    try std.testing.expectEqual(@as(usize, 0), flat_of_s.agg_tree.len);
    try std.testing.expectError(error.InvalidDsl, parseSearchRequestWithDiag(a, "{\"aggs\":{\"t\":{\"terms\":{\"of\":{\"field\":\"a\"},\"size\":5}}}}", &diag));
    try std.testing.expect(std.mem.indexOf(u8, diag.message(), "unknown key 'of'") != null);
    try std.testing.expectError(error.InvalidDsl, parseSearchRequestWithDiag(a, "{\"aggs\":{\"d\":{\"date_histogram\":{\"of\":{\"field\":\"ts\"},\"calendar_interval\":\"month\"}}}}", &diag));
    try std.testing.expect(std.mem.indexOf(u8, diag.message(), "unknown key 'of'") != null);

    // `terms.shard_size` without `size`/`order` must route to `agg_tree` (not flat route).
    var shard_size_sb = try parseSearchRequest(a, "{\"aggs\":{\"c\":{\"terms\":{\"field\":\"cat\",\"shard_size\":50}}}}");
    defer shard_size_sb.deinit();
    const shard_size_s = try shard_size_sb.build();
    try std.testing.expectEqual(@as(usize, 0), shard_size_s.analytics.aggregates.len);
    try std.testing.expectEqual(@as(usize, 1), shard_size_s.agg_tree.len);
    try std.testing.expectEqual(@as(?u32, 50), shard_size_s.agg_tree[0].kind.terms.shard_size);
    try std.testing.expectError(error.InvalidDsl, parseSearchRequestWithDiag(a, "{\"aggs\":{\"c\":{\"terms\":{\"field\":\"cat\",\"shard_size\":0}}}}", &diag));

    var long_utf8: std.ArrayList(u8) = .empty;
    defer long_utf8.deinit(a);
    try long_utf8.appendSlice(a, "{\"");
    for (0..90) |_| try long_utf8.appendSlice(a, "한글");
    try long_utf8.appendSlice(a, "\":1}");
    try std.testing.expectError(error.InvalidDsl, parseSearchRequestWithDiag(a, long_utf8.items, &diag));
    try std.testing.expect(std.unicode.utf8ValidateSlice(diag.path()));
    try std.testing.expect(std.unicode.utf8ValidateSlice(diag.message()));

    // 7. `parseGetEntityOptionsJson` uses canonical `source` and rejects `_source`.
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const gopts = try parseGetEntityOptionsJson(arena.allocator(), a, "{\"mode\":\"fresh\",\"source\":[\"title\"]}");
    try std.testing.expect(gopts.mode == .fresh);
    try std.testing.expectEqualStrings("title", gopts.source.?.includes[0]);
    try std.testing.expectError(error.InvalidDsl, parseGetEntityOptionsJson(arena.allocator(), a, "{\"_source\":true}"));

    // 8. `parseByQueryRequest` compiles `filter` + `relation` + direct `patch_body` seamlessly.
    var byq = try parseByQueryRequest(a, @splat(1), @splat(2), true, "{\"kinds\":[\"article\"],\"query\":{\"match\":{\"field\":\"body\",\"text\":\"old\"}},\"filter\":{\"relation\":{\"field\":\"author_id\",\"targets\":[\"users\"]}},\"patch\":{\"fields\":{\"archived\":true}}}", null);
    defer byq.deinit();
    try std.testing.expect(byq.input.relations.root != null);
    try std.testing.expectEqual(@as(usize, 1), byq.input.relations.stages.len);
    try std.testing.expect(byq.input.patch_body.len != 0);
}

test "DSL regression guards: empty bool, memoized let DAG, unused let rollback, bool filter+should, alias where_cond" {
    const a = std.testing.allocator;

    // 1. Empty `bool` inside `or`/`not`/`and` MUST NOT panic (`match_all` cleanly),
    //    and `minimum_should_match > should.len` MUST return `InvalidDsl`.
    for ([_][]const u8{
        "{\"query\":{\"or\":[{\"bool\":{}}]}}",
        "{\"query\":{\"not\":{\"bool\":{}}}}",
        "{\"query\":{\"or\":[{\"and\":[{\"bool\":{}}]}]}}",
    }) |raw| {
        var sb = try parseSearchRequest(a, raw);
        defer sb.deinit();
        _ = try sb.build();
    }
    try std.testing.expectError(error.InvalidDsl, parseSearchRequest(a, "{\"query\":{\"bool\":{\"must\":[],\"minimum_should_match\":1}}}"));

    // 2. Memoized `let` DAG in score mode AND cyclic `let` DoS must stay strictly linear O(V+E).
    {
        var score_dag = try parseSearchRequest(a,
            \\{
            \\  "let": {
            \\    "a0": {"var": "score"},
            \\    "a1": {"add": [{"let":"a0"},{"let":"a0"},{"let":"a0"},{"let":"a0"}]},
            \\    "a2": {"add": [{"let":"a1"},{"let":"a1"},{"let":"a1"},{"let":"a1"}]},
            \\    "a3": {"add": [{"let":"a2"},{"let":"a2"},{"let":"a2"},{"let":"a2"}]},
            \\    "a4": {"add": [{"let":"a3"},{"let":"a3"},{"let":"a3"},{"let":"a3"}]},
            \\    "a5": {"add": [{"let":"a4"},{"let":"a4"},{"let":"a4"},{"let":"a4"}]},
            \\    "a6": {"add": [{"let":"a5"},{"let":"a5"},{"let":"a5"},{"let":"a5"}]},
            \\    "a7": {"add": [{"let":"a6"},{"let":"a6"},{"let":"a6"},{"let":"a6"}]},
            \\    "a8": {"add": [{"let":"a7"},{"let":"a7"},{"let":"a7"},{"let":"a7"}]},
            \\    "a9": {"add": [{"let":"a8"},{"let":"a8"},{"let":"a8"},{"let":"a8"}]},
            \\    "a10": {"add": [{"let":"a9"},{"let":"a9"},{"let":"a9"},{"let":"a9"}]},
            \\    "a11": {"add": [{"let":"a10"},{"let":"a10"},{"let":"a10"},{"let":"a10"}]},
            \\    "a12": {"add": [{"let":"a11"},{"let":"a11"},{"let":"a11"},{"let":"a11"}]},
            \\    "a13": {"add": [{"let":"a12"},{"let":"a12"},{"let":"a12"},{"let":"a12"}]},
            \\    "a14": {"add": [{"let":"a13"},{"let":"a13"},{"let":"a13"},{"let":"a13"}]},
            \\    "a15": {"add": [{"let":"a14"},{"let":"a14"},{"let":"a14"},{"let":"a14"}]}
            \\  },
            \\  "score": {"let": "a15"}
            \\}
        );
        defer score_dag.deinit();
        const s = try score_dag.build();
        try std.testing.expect(s.analytics.scoring.?.expressions.len < 128);
    }
    try std.testing.expectError(error.InvalidDsl, parseSearchRequest(a,
        \\{"let":{"a":{"add":[{"let":"a"},{"let":"a"},{"let":"a"},{"let":"a"},{"let":"a"},{"let":"a"},{"let":"a"},{"let":"a"}]}}}
    ));

    // 3. Unused `let` bindings MUST be validated AND rolled back with zero dead eager expressions or stages!
    {
        var sb = try parseSearchRequest(a,
            \\{"let":{"dead":{"div":[1,0]},"dead_rel":{"rel":{"field":"author_id","targets":["users"]},"reduce":"count"}},"query":"match_all"}
        );
        defer sb.deinit();
        const s = try sb.build();
        try std.testing.expectEqual(@as(usize, 0), s.analytics.expressions.len);
        try std.testing.expectEqual(@as(usize, 0), s.analytics.fields.len);
        try std.testing.expectEqual(@as(usize, 0), s.relations.stages.len);
        try std.testing.expectEqual(@as(usize, 0), s.relations.slots.len);
    }

    // 4. `bool` with lifted `filter: [relation]` + optional `should` MUST retain `filter = [match_all]`
    //    so `should` stays optional boost (`minimum_should_match = 0`) instead of mandatory!
    {
        var sb = try parseSearchRequest(a,
            \\{"query":{"bool":{"filter":[{"relation":{"field":"author_id","targets":["users"]}}],"should":[{"match":{"field":"title","text":"zig"}}]}}}
        );
        defer sb.deinit();
        const s = try sb.build();
        try std.testing.expect(s.relations.root != null);
        const root_node = s.query.plan.nodes[s.query.plan.root];
        try std.testing.expect(root_node == .boolean);
        try std.testing.expectEqual(@as(usize, 1), root_node.boolean.filter.len);
        try std.testing.expectEqual(@as(usize, 1), root_node.boolean.should.len);
        try std.testing.expect(root_node.boolean.minimum_should_match == null);
    }

    // 5. Named `relation.as` alias MUST propagate its nested `where_cond` into `slot.where`!
    {
        var sb = try parseSearchRequest(a,
            \\{
            \\  "query": {
            \\    "relation": {
            \\      "as": "author",
            \\      "field": "author_id",
            \\      "targets": ["users"],
            \\      "where": {
            \\        "and": [
            \\          {"term": {"field": "active", "value": true}},
            \\          {"relation": {"field": "org_id", "targets": ["orgs"], "where": {"term": {"field": "tier", "value": "pro"}}}}
            \\        ]
            \\      }
            \\    }
            \\  },
            \\  "select": {"rep": {"rel": "author", "reduce": "max", "field": "reputation"}}
            \\}
        );
        defer sb.deinit();
        const s = try sb.build();
        try std.testing.expectEqual(@as(usize, 1), s.relations.slots.len);
        try std.testing.expect(s.relations.slots[0].where != null);
    }

    // 6. Stage-local `let` referenced later in `select` via `{"rel": "alias", "expr": {"let": ...}}`
    //    MUST compile cleanly (no stale `let_cache` indices after `validateUnusedLets` rollback)!
    {
        var sb = try parseSearchRequest(a,
            \\{
            \\  "kinds": ["article"],
            \\  "filter": {
            \\    "relation": {
            \\      "as": "author",
            \\      "field": "author_id",
            \\      "targets": ["users"],
            \\      "let": { "rep_plus_one": { "add": [{ "field": "reputation" }, 1] } }
            \\    }
            \\  },
            \\  "select": {
            \\    "max_rep": { "rel": "author", "reduce": "max", "expr": { "let": "rep_plus_one" } }
            \\  }
            \\}
        );
        defer sb.deinit();
        const s = try sb.build();
        try std.testing.expectEqual(@as(usize, 1), s.relations.stages.len);
        try std.testing.expectEqual(@as(usize, 1), s.relations.stages[0].values.fields.len);
        try std.testing.expectEqual(@as(usize, 3), s.relations.stages[0].values.expressions.len);
        try std.testing.expectEqual(@as(usize, 1), s.relations.stages[0].values.projection.len);
        try std.testing.expectEqual(@as(usize, 1), s.relations.slots.len);
    }
}

test "DSL AggTree compiles all 12 Wimble Core aggregation kinds, nested sub-aggs, scripted_metric, and pipelines" {
    const a = std.testing.allocator;
    var diag: Diagnostic = .{};
    var sb = parseSearchRequestWithDiag(
        a,
        \\{
        \\  "kinds": ["orders"],
        \\  "limit": 0,
        \\  "aggs": {
        \\    "flat_margin": { "avg": { "of": { "sub": [{ "field": "price" }, { "field": "cost" }] } } },
        \\    "by_cat": {
        \\      "terms": {
        \\        "field": "category",
        \\        "size": 5,
        \\        "metric_order": { "child": "price_stats", "metric": "stddev_sample", "direction": "desc" }
        \\      },
        \\      "aggs": {
        \\        "price_stats": { "stats": { "field": "price", "extended": true } },
        \\        "margin_stats": { "stats": { "of": { "sub": [{ "field": "price" }, { "field": "cost" }] } } },
        \\        "p95": { "percentiles": { "field": "price", "percents": [50, 95, 99], "mode": "tdigest", "compression": 50 } },
        \\        "uniq_users": { "cardinality": { "field": "user_id", "mode": "exact" } },
        \\        "wavg": {
        \\          "scripted_metric": {
        \\            "inputs": { "p": "price", "w": "weight" },
        \\            "initial": { "num": 0, "den": 0 },
        \\            "map": {
        \\              "num": { "add": [{ "var": "num" }, { "mul": [{ "var": "p" }, { "var": "w" }] }] },
        \\              "den": { "add": [{ "var": "den" }, { "var": "w" }] }
        \\            },
        \\            "reduce": {
        \\              "num": { "add": [{ "var": "left.num" }, { "var": "right.num" }] },
        \\              "den": { "add": [{ "var": "left.den" }, { "var": "right.den" }] }
        \\            },
        \\            "finalize": { "div": [{ "var": "num" }, { "var": "den" }] }
        \\          }
        \\        },
        \\        "top": { "top_hits": { "size": 2, "sort": [{ "by": { "field": "price" }, "order": "desc" }], "fields": ["title"], "source": ["title"] } }
        \\      },
        \\      "pipelines": {
        \\        "avg_of_avgs": { "avg_bucket": { "source": { "child": "price_stats", "metric": "avg" } } }
        \\      }
        \\    },
        \\    "by_month": {
        \\      "date_histogram": {
        \\        "field": "created_at",
        \\        "calendar_interval": "month",
        \\        "time_zone": "Asia/Seoul",
        \\        "min_doc_count": 0
        \\      },
        \\      "aggs": { "rev": { "sum": { "field": "price" } } },
        \\      "pipelines": {
        \\        "cum_rev": { "cumulative_sum": { "source": { "child": "rev", "metric": "sum" }, "gap": "insert_zero" } },
        \\        "delta": { "derivative": { "source": { "pipeline": "cum_rev" } } },
        \\        "ma2": { "moving_average": { "source": "doc_count", "window": 2 } }
        \\      }
        \\    },
        \\    "price_ranges": { "ranges": { "field": "price", "ranges": [{ "key": "low", "to": 100 }, { "key": "high", "from": 100 }] } },
        \\    "segments": { "filters": { "vip": { "term": { "field": "tier", "value": "vip" } }, "all": "match_all" } },
        \\    "tree_path": { "facet": { "field": "path", "root": "/shop", "depth": 2, "encoding": "escaped" } },
        \\    "pairs": { "multi_terms": { "sources": [{ "field": "category" }, { "field": "region", "order": "desc" }], "size": 10 } },
        \\    "paged": { "composite": { "sources": [{ "field": "category" }, { "field": "created_at", "calendar_interval": "day" }], "size": 20 } }
        \\  }
        \\}
    ,
        &diag,
    ) catch |err| {
        std.debug.print("DSL diag: path={s} msg={s}\n", .{ diag.path(), diag.message() });
        return err;
    };
    defer sb.deinit();
    const s = try sb.build();
    try std.testing.expectEqual(@as(usize, 1), s.analytics.aggregates.len);
    try std.testing.expectEqualStrings("flat_margin", s.agg_names[0]);
    try std.testing.expectEqual(@as(usize, 7), s.agg_tree.len);
    try std.testing.expectEqualStrings("by_cat", s.agg_tree[0].name);
    try std.testing.expectEqual(@as(usize, 6), s.agg_tree[0].children.len);
    try std.testing.expectEqual(@as(usize, 1), s.agg_tree[0].pipelines.len);
    try std.testing.expectEqualStrings("by_month", s.agg_tree[1].name);
    try std.testing.expectEqual(@as(usize, 3), s.agg_tree[1].pipelines.len);
    try std.testing.expectEqualStrings("Asia/Seoul", s.agg_tree[1].kind.histogram.interval.calendar.time_zone.?);

    // Huge fixed duration offset must return InvalidDsl cleanly (no i64 @intCast panic).
    try std.testing.expectError(error.InvalidDsl, parseSearchRequest(a,
        \\{
        \\  "kinds": ["orders"],
        \\  "aggs": { "h": { "date_histogram": { "field": "created_at", "fixed_interval": "1h", "offset": "10000000000000s" } } }
        \\}
    ));
}

test "DSL inner_hits, nested aggs, multi-stage prefetch rescore, score_threshold, and mmr" {
    const a = std.testing.allocator;
    var diag = Diagnostic{};
    var sb = parseSearchRequestWithDiag(
        a,
        \\{
        \\  "kinds": ["catalog"],
        \\  "filter": {
        \\    "json_nested": {
        \\      "field": "meta",
        \\      "path": ["items"],
        \\      "where": { "term": { "field": "color", "value": "red" } },
        \\      "inner_hits": {
        \\        "name": "red_items",
        \\        "size": 5,
        \\        "offset": 1,
        \\        "sort": [{ "path": ["price"], "type": "i64", "order": "desc" }],
        \\        "source": ["sku", "price"]
        \\      }
        \\    }
        \\  },
        \\  "retrieve": {
        \\    "prefetch": {
        \\      "prefetch": [
        \\        { "vector": { "field": "emb_small", "nearest": { "dense": [1.0, 0.0] }, "score_threshold": 0.2 }, "size": 200 },
        \\        { "lexical": { "match": { "field": "title", "text": "shoe" } }, "size": 200, "score_threshold": 0.5 }
        \\      ],
        \\      "fuse": { "rrf": 60 },
        \\      "rescore": {
        \\        "vector": { "field": "emb_full", "nearest": { "dense": [1.0, 0.0, 0.5, 0.5] } },
        \\        "missing": "drop",
        \\        "score_threshold": 0.3
        \\      },
        \\      "size": 50
        \\    },
        \\    "rescore": {
        \\      "vector": { "field": "colbert", "nearest": { "multi_dense": { "values": [1.0, 0.0, 0.0, 1.0], "rows": 2 } } },
        \\      "missing": "zero"
        \\    },
        \\    "size": 20,
        \\    "mmr": { "field": "emb_full", "lambda": 0.65, "candidates": 20 }
        \\  },
        \\  "aggs": {
        \\    "items_nested": {
        \\      "nested": {
        \\        "field": "meta",
        \\        "path": ["items"],
        \\        "where": { "range": { "field": "price", "gte": 10 } }
        \\      },
        \\      "aggs": {
        \\        "by_color": {
        \\          "terms": { "path": "color", "type": "string", "size": 10 },
        \\          "aggs": {
        \\            "avg_price": { "stats": { "path": ["price"], "type": "i64" } }
        \\          }
        \\        },
        \\        "nested_sub": {
        \\          "nested": { "path": ["tags"] },
        \\          "aggs": {
        \\            "tag_names": { "terms": { "path": ["label"], "type": "string" } }
        \\          }
        \\        }
        \\      }
        \\    }
        \\  },
        \\  "limit": 10
        \\}
    ,
        &diag,
    ) catch |err| {
        std.debug.print("Phase 4 DSL diag: path={s} msg={s}\n", .{ diag.path(), diag.message() });
        return err;
    };
    defer sb.deinit();
    const s = try sb.build();

    try std.testing.expectEqual(@as(usize, 1), s.inner_hits.len);
    try std.testing.expectEqualStrings("red_items", s.inner_hits[0].name);
    try std.testing.expectEqual(@as(u32, 5), s.inner_hits[0].size);
    try std.testing.expectEqual(@as(u32, 1), s.inner_hits[0].offset);
    try std.testing.expectEqual(@as(usize, 1), s.inner_hits[0].sorts.len);
    try std.testing.expect(s.inner_hits[0].sorts[0].desc);

    try std.testing.expect(s.window != null);
    try std.testing.expectEqual(@as(usize, 2), s.window.?.branches.len);
    try std.testing.expectEqual(@as(usize, 2), s.retrieve_ext.branch_score_thresholds.len);
    try std.testing.expectEqual(@as(?f32, 0.2), s.retrieve_ext.branch_score_thresholds[0]);
    try std.testing.expectEqual(@as(?f32, 0.5), s.retrieve_ext.branch_score_thresholds[1]);
    try std.testing.expectEqual(@as(usize, 2), s.retrieve_ext.rescore_stages.len);
    try std.testing.expectEqualStrings("emb_full", s.retrieve_ext.rescore_stages[0].vector.field);
    try std.testing.expectEqual(@as(u32, 50), s.retrieve_ext.rescore_stages[0].size);
    try std.testing.expectEqualStrings("colbert", s.retrieve_ext.rescore_stages[1].vector.field);
    try std.testing.expectEqual(@as(u32, 20), s.retrieve_ext.rescore_stages[1].size);
    try std.testing.expectEqual(wire.types.search_retrieve_ext.MissingPolicy.zero, s.retrieve_ext.rescore_stages[1].missing);
    try std.testing.expectEqualStrings("emb_full", s.retrieve_ext.mmr.?.field);
    try std.testing.expectEqual(@as(u32, 20), s.retrieve_ext.mmr.?.candidates);

    try std.testing.expectEqual(@as(usize, 1), s.agg_tree.len);
    try std.testing.expect(s.agg_tree[0].kind == .nested);
    try std.testing.expectEqualStrings("meta", s.agg_tree[0].kind.nested.field);
    try std.testing.expect(s.agg_tree[0].kind.nested.where != null);
    // Relative shorthand resolved to full path `["items", "color"]` and nested-in-nested `["items", "tags"]`!
    const by_color = s.agg_tree[0].children[0];
    try std.testing.expectEqualStrings("meta", by_color.kind.terms.source.field);
    try std.testing.expectEqual(@as(usize, 2), by_color.kind.terms.source.json.?.path.len);
    try std.testing.expectEqualStrings("items", by_color.kind.terms.source.json.?.path[0]);
    try std.testing.expectEqualStrings("color", by_color.kind.terms.source.json.?.path[1]);
    const nested_sub = s.agg_tree[0].children[1];
    try std.testing.expectEqual(@as(usize, 2), nested_sub.kind.nested.path.len);
    try std.testing.expectEqualStrings("tags", nested_sub.kind.nested.path[1]);

    // Full wire Search round-trip (TLV ext 3, 4, 5)
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const aa = arena.allocator();
    var mw = wire.bytes.Writer{};
    try wire.methods.writeSearch(&mw, s);
    const buf = try aa.alloc(u8, mw.offset);
    var ww = wire.bytes.Writer{ .bytes = buf };
    try wire.methods.writeSearch(&ww, s);
    const dec = try wire.methods.readSearch(aa, buf, @splat(0x11));
    try std.testing.expectEqual(@as(usize, 1), dec.inner_hits.len);
    try std.testing.expectEqualStrings("red_items", dec.inner_hits[0].name);
    try std.testing.expectEqual(@as(usize, 2), dec.retrieve_ext.rescore_stages.len);
    try std.testing.expectEqual(@as(usize, 1), dec.agg_tree.len);
    try std.testing.expect(dec.agg_tree[0].kind == .nested);

    // Negative: prefetch depth 5 rejected, empty json.path rejected, collapse+mmr rejected
    try std.testing.expectError(error.InvalidDsl, parseSearchRequest(a,
        \\{
        \\  "retrieve": {
        \\    "prefetch": {
        \\      "prefetch": {
        \\        "prefetch": {
        \\          "prefetch": {
        \\            "prefetch": { "vector": { "field": "v", "nearest": { "dense": [1.0] } }, "size": 100 },
        \\            "rescore": { "vector": { "field": "v", "nearest": { "dense": [1.0] } } }, "size": 50
        \\          },
        \\          "rescore": { "vector": { "field": "v", "nearest": { "dense": [1.0] } } }, "size": 40
        \\        },
        \\        "rescore": { "vector": { "field": "v", "nearest": { "dense": [1.0] } } }, "size": 30
        \\      },
        \\      "rescore": { "vector": { "field": "v", "nearest": { "dense": [1.0] } } }, "size": 20
        \\    },
        \\    "rescore": { "vector": { "field": "v", "nearest": { "dense": [1.0] } } }, "size": 10
        \\  }
        \\}
    ));
    try std.testing.expectError(error.InvalidDsl, parseSearchRequest(a,
        \\{
        \\  "aggs": {
        \\    "bad_comp": {
        \\      "composite": {
        \\        "size": 10,
        \\        "sources": [{ "field": "meta", "json": { "path": [], "type": "string" } }]
        \\      }
        \\    }
        \\  }
        \\}
    ));
    try std.testing.expectError(error.InvalidDsl, parseSearchRequest(a,
        \\{
        \\  "retrieve": {
        \\    "vector": { "field": "emb", "nearest": { "dense": [1.0, 0.0] } },
        \\    "mmr": { "field": "emb", "lambda": 0.5, "candidates": 10 }
        \\  },
        \\  "collapse": { "field": "group_id" }
        \\}
    ));
}

test "ZS-378 DiagScope preserves diag_path_depth across nested parseBulkItemValue and WindowBuilder.initInArena validates single vector" {
    const a = std.testing.allocator;
    var outer_diag: Diagnostic = .{};
    const outer_scope = common.DiagScope.enter(&outer_diag);
    defer outer_scope.exit();
    const ps = PathScope.push("outer_segment");
    defer ps.pop();
    try std.testing.expectEqual(@as(usize, 1), common.diag_path_depth);

    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const bad_item = try common.json_fmt.parseStrictValueBorrowed(arena.allocator(), "{\"op\":\"put\",\"key\":\"k1\"}");
    var inner_diag: Diagnostic = .{};
    try std.testing.expectError(error.InvalidBulkItem, parseBulkItemValue(arena.allocator(), @splat(1), bad_item, null, default_value_limits, &inner_diag));
    // Inner diagnostic path must start cleanly at "$" (not "outer_segment"), and outer depth must be restored!
    try std.testing.expectEqualStrings("$", inner_diag.path());
    try std.testing.expectEqual(@as(usize, 1), common.diag_path_depth);

    // Reentrant inner parser pushing PathScope frames (e.g. "aggs.my_agg") must NOT overwrite outer `diag_path_segs[0]`.
    var inner_search_diag: Diagnostic = .{};
    try std.testing.expectError(error.InvalidDsl, parseSearchRequestWithDiag(
        a,
        "{\"aggs\":{\"my_agg\":{\"unknown_agg\":{}}}}",
        &inner_search_diag,
    ));
    try std.testing.expectEqualStrings("aggs.my_agg.unknown_agg", inner_search_diag.path());
    try std.testing.expectEqual(@as(usize, 1), common.diag_path_depth);
    common.recordDiag("outer failure", .{});
    try std.testing.expectEqualStrings("outer_segment", outer_diag.path());

    // Single vector retrieval now passes through WindowBuilder.initInArena and rejects invalid window size 0.
    try std.testing.expectError(error.InvalidSearchRequest, parseSearchRequest(a,
        \\{ "retrieve": { "vector": { "field": "emb", "nearest": { "dense": [1.0, 0.0] } }, "size": 0 } }
    ));
}

test "ZS-374 DSL blocks exponential let DAG DoS, empty relation targets, and by_query inner_hits" {
    const a = std.testing.allocator;

    // 1. 14-stage 4-way `let` diamond DAG (depth 28 <= max_dsl_depth 32, 4^14 = 268M ops
    //    without inline `max_script_code` bound) must fail fast inside `ScriptEmit.emitOp`
    //    with `error.InvalidDsl` instead of exhausting memory.
    {
        var json: std.ArrayList(u8) = .empty;
        defer json.deinit(a);
        try json.appendSlice(a, "{\"let\":{\"x0\":1");
        for (1..15) |i| {
            var buf: [128]u8 = undefined;
            const part = try std.fmt.bufPrint(
                &buf,
                ",\"x{d}\":{{\"add\":[{{\"let\":\"x{d}\"}},{{\"let\":\"x{d}\"}},{{\"let\":\"x{d}\"}},{{\"let\":\"x{d}\"}}]}}",
                .{ i, i - 1, i - 1, i - 1, i - 1 },
            );
            try json.appendSlice(a, part);
        }
        try json.appendSlice(a, "},\"aggs\":{\"boom\":{\"scripted_metric\":{\"initial\":[0],\"map\":[{\"let\":\"x14\"}],\"reduce\":[0],\"finalize\":0}}}}");
        var diag: Diagnostic = .{};
        try std.testing.expectError(error.InvalidDsl, parseSearchRequestWithDiag(a, json.items, &diag));
        try std.testing.expect(diag.has_error);
        try std.testing.expect(std.mem.indexOf(u8, diag.message(), "maximum 4096 instructions") != null);
    }

    // 2. Empty `targets: []` and empty-string `targets: [""]` are rejected (never coerced to all-collections join).
    try std.testing.expectError(error.InvalidDsl, parseSearchRequest(a,
        \\{"filter":{"relation":{"field":"author","targets":[]}}}
    ));
    try std.testing.expectError(error.InvalidDsl, parseSearchRequest(a,
        \\{"filter":{"relation":{"field":"author","targets":[""]}}}
    ));

    // 3. `json_nested.inner_hits` is rejected on `delete_by_query` / `update_by_query` (never silently dropped).
    var diag_bq: Diagnostic = .{};
    try std.testing.expectError(error.InvalidDsl, parseByQueryRequestWithDiag(
        a,
        @splat(1),
        @splat(2),
        false,
        \\{"filter":{"json_nested":{"field":"items","path":["items"],"where":{"eq":{"path":["sku"],"value":"A"}},"inner_hits":{"name":"ih"}}}}
        ,
        default_value_limits,
        &diag_bq,
    ));
}

test "ZS-390 DSL parseRangeBound, projection SSOT, include targets, and bool lifting validation" {
    const a = std.testing.allocator;

    // 1. `parseRangeBound`: JSON numbers compile to `.unsigned` / `.signed` / `.float` (NOT `.text`),
    //    and empty string range bounds are rejected cleanly.
    {
        var sb = try parseSearchRequest(a,
            \\{"aggs":{"r":{"ranges":{"field":"price","ranges":[
            \\  {"key":"neg","from":-50,"to":0},
            \\  {"key":"pos","from":10,"to":1e3},
            \\  {"key":"flt","from":100.5,"to":200.25},
            \\  {"key":"dt","from":"2026-01-01T00:00:00Z"}
            \\]}}}}
        );
        defer sb.deinit();
        const s = try sb.build();
        const ranges = s.agg_tree[0].kind.ranges.ranges;
        try std.testing.expectEqual(common.search_agg_tree.RangeBound{ .signed = -50 }, ranges[0].from.?);
        try std.testing.expectEqual(common.search_agg_tree.RangeBound{ .unsigned = 0 }, ranges[0].to.?);
        try std.testing.expectEqual(common.search_agg_tree.RangeBound{ .unsigned = 10 }, ranges[1].from.?);
        try std.testing.expectEqual(common.search_agg_tree.RangeBound{ .float = 1000.0 }, ranges[1].to.?);
        try std.testing.expectEqual(common.search_agg_tree.RangeBound{ .float = 100.5 }, ranges[2].from.?);
        try std.testing.expectEqual(common.search_agg_tree.RangeBound{ .float = 200.25 }, ranges[2].to.?);
        try std.testing.expectEqualStrings("2026-01-01T00:00:00Z", ranges[3].from.?.text);
    }
    try std.testing.expectError(error.InvalidDsl, parseSearchRequest(a,
        \\{"aggs":{"r":{"ranges":{"field":"price","ranges":[{"from":""}]}}}}
    ));

    // 2. Projection SSOT: `agg` and `expr` both accept unit-tag `{"ip":true}` / `{"tuple":{}}`,
    //    and both reject empty `json.path: []` and `geotile > 29`.
    {
        var sb = try parseSearchRequest(a,
            \\{"select":{"s1":{"field":"addr","spatial":{"ip":true}},"s2":{"field":"pt","spatial":{"tuple":{}}}},
            \\ "aggs":{"a1":{"terms":{"field":"addr","spatial":{"ip":true}}},"a2":{"terms":{"field":"pt","spatial":{"tuple":{}}}}}}
        );
        defer sb.deinit();
        const s = try sb.build();
        try std.testing.expect(s.analytics.fields[0].spatial.? == .ip);
        try std.testing.expect(s.analytics.fields[1].spatial.? == .tuple);
        try std.testing.expect(s.agg_tree[0].kind.terms.source.spatial.? == .ip);
        try std.testing.expect(s.agg_tree[1].kind.terms.source.spatial.? == .tuple);
    }
    try std.testing.expectError(error.InvalidDsl, parseSearchRequest(a,
        \\{"select":{"s1":{"field":"meta","json":{"path":[],"type":"string"}}}}
    ));
    try std.testing.expectError(error.InvalidDsl, parseSearchRequest(a,
        \\{"select":{"s1":{"field":"loc","spatial":{"geotile":30}}}}
    ));
    try std.testing.expectError(error.InvalidDsl, parseSearchRequest(a,
        \\{"aggs":{"g":{"terms":{"field":"loc","spatial":{"geotile":30}}}}}
    ));
    try std.testing.expectError(error.InvalidDsl, parseSearchRequest(a,
        \\{"filter":{"json_path":{"field":"meta","path":[],"predicate":"exists"}}}
    ));
    {
        var diag: Diagnostic = .{};
        try std.testing.expectError(error.InvalidDsl, parseSearchRequestWithDiag(a,
            \\{"filter":{"json_nested":{"field":"meta","path":["items"],"where":{"term":{"path":[],"value":"x"}}}}}
        , &diag));
        try std.testing.expect(std.mem.indexOf(u8, diag.message(), "must not be empty") != null);
    }

    // 3. `include` rejects explicit empty `targets: []`.
    {
        var diag: Diagnostic = .{};
        try std.testing.expectError(error.InvalidDsl, parseSearchRequestWithDiag(a,
            \\{"include":{"a":{"field":"author","targets":[]}}}
        , &diag));
        try std.testing.expect(std.mem.indexOf(u8, diag.message(), "targets") != null);
    }

    // 4. Pure-value & pure-relation `bool` lifting validates optional `should` and supports `msm: 0`.
    try std.testing.expectError(error.InvalidDsl, parseSearchRequest(a,
        \\{"filter":{"bool":{"must":[{"cmp":{"op":"gt","left":{"field":"a"},"right":1}}],"should":[{"cmp":"bogus"}]}}}
    ));
    try std.testing.expectError(error.InvalidDsl, parseSearchRequest(a,
        \\{"filter":{"bool":{"must":[{"relation":{"field":"author","targets":["user"]}}],"should":[{"relation":{"invalid":1}}]}}}
    ));
    {
        var sb = try parseSearchRequest(a,
            \\{"filter":{"bool":{"should":[{"cmp":{"op":"gt","left":{"field":"a"},"right":1}}],"minimum_should_match":0}}}
        );
        defer sb.deinit();
        const s = try sb.build();
        const root = s.query.plan.nodes[s.query.plan.root];
        try std.testing.expectEqual(@as(usize, 1), root.boolean.filter.len);
        try std.testing.expect(s.query.plan.nodes[root.boolean.filter[0]] == .match_all);
        try std.testing.expectEqual(@as(usize, 0), s.analytics.predicates.len);
    }
    {
        // `(a > 1) OR TRUE` and `bool.should(eff_msm=1)` with a later tautological branch MUST roll back
        // earlier children completely (0 leaked predicates/fields, not silently filtering by `a > 1`).
        var sb1 = try parseSearchRequest(a,
            \\{"filter":{"or":[{"cmp":{"op":"gt","left":{"field":"a"},"right":1}},{"bool":{"should":[{"cmp":{"op":"eq","left":{"field":"b"},"right":2}}],"minimum_should_match":0}}]}}
        );
        defer sb1.deinit();
        const s1 = try sb1.build();
        try std.testing.expectEqual(@as(usize, 1), s1.query.plan.nodes[s1.query.plan.root].boolean.filter.len);
        try std.testing.expectEqual(@as(usize, 0), s1.analytics.predicates.len);
        try std.testing.expectEqual(@as(usize, 0), s1.analytics.fields.len);

        var sb2 = try parseSearchRequest(a,
            \\{"filter":{"bool":{"should":[{"cmp":{"op":"gt","left":{"field":"a"},"right":1}},{"bool":{"should":[{"cmp":{"op":"eq","left":{"field":"b"},"right":2}}],"minimum_should_match":0}}]}}}
        );
        defer sb2.deinit();
        const s2 = try sb2.build();
        try std.testing.expectEqual(@as(usize, 1), s2.query.plan.nodes[s2.query.plan.root].boolean.filter.len);
        try std.testing.expectEqual(@as(usize, 0), s2.analytics.predicates.len);
        try std.testing.expectEqual(@as(usize, 0), s2.analytics.fields.len);
    }
    {
        // Optional `should` inline `rel` with nested `"as": "leaked"` MUST NOT leak `"leaked"` into `stage_aliases`,
        // and optional `should` using a stage `let` MUST NOT corrupt pre-existing stage `let_cache`.
        try std.testing.expectError(error.InvalidDsl, parseSearchRequest(a,
            \\{"filter":{"bool":{"must":[{"cmp":{"op":"gt","left":{"field":"a"},"right":1}}],
            \\  "should":[{"cmp":{"op":"gt","left":{"rel":{"field":"author","targets":["user"],"where":{"relation":{"as":"leaked","field":"org","targets":["org"]}}},"reduce":"count"},"right":0}}]}},
            \\ "select":{"x":{"rel":"leaked","reduce":"count"}}}
        ));
        var sb_let = try parseSearchRequest(a,
            \\{"filter":{"and":[
            \\  {"relation":{"as":"au","field":"author","targets":["user"],"let":{"k":{"add":[{"field":"rep"},1]}}}},
            \\  {"bool":{"must":[{"cmp":{"op":"gt","left":{"field":"a"},"right":1}}],
            \\    "should":[{"cmp":{"op":"gt","left":{"rel":"au","reduce":"max","expr":{"let":"k"}},"right":0}}]}}
            \\]},
            \\ "select":{"m":{"rel":"au","reduce":"max","expr":{"let":"k"}}}}
        );
        defer sb_let.deinit();
        const s_let = try sb_let.build();
        try std.testing.expectEqual(@as(usize, 1), s_let.relations.stages[0].values.projection.len);
        try std.testing.expectEqual(@as(usize, 3), s_let.relations.stages[0].values.expressions.len);
        try std.testing.expectEqual(@as(u32, 2), s_let.relations.stages[0].values.projection[0].computed);
    }
    {
        var sb = try parseSearchRequest(a,
            \\{"filter":{"bool":{"must":[{"cmp":{"op":"gt","left":"a","right":1}}],"should":[{"cmp":{"op":"eq","left":"b","right":2}}]}}}
        );
        defer sb.deinit();
        const s = try sb.build();
        try std.testing.expectEqual(@as(usize, 1), s.analytics.predicates.len);
    }
    {
        // Pure-relation `bool` optional `should` registers `"as"` alias cleanly.
        var sb = try parseSearchRequest(a,
            \\{"filter":{"bool":{"must":[{"relation":{"field":"author","targets":["user"]}}],"should":[{"relation":{"as":"rev","field":"reviewer","targets":["user"]}}]}},
            \\ "select":{"rc":{"rel":"rev","reduce":"count"}}}
        );
        defer sb.deinit();
        const s = try sb.build();
        try std.testing.expectEqual(@as(usize, 2), s.relations.stages.len);
        try std.testing.expectEqual(@as(usize, 1), s.relations.slots.len);
    }
}

test "DSL bool minimum_should_match=0, bool must_not cmp lift, and retrieve.branches default size" {
    const a = std.testing.allocator;

    // 1. Explicit `minimum_should_match: 0` with empty `must`/`filter` injects `filter: [match_all]`.
    {
        var sb = try parseSearchRequest(a,
            \\{"query":{"bool":{"should":[{"term":{"field":"tag","value":"featured"}}],"minimum_should_match":0}}}
        );
        defer sb.deinit();
        const s = try sb.build();
        const root = s.query.plan.nodes[s.query.plan.root];
        try std.testing.expectEqual(@as(usize, 1), root.boolean.filter.len);
        try std.testing.expect(s.query.plan.nodes[root.boolean.filter[0]] == .match_all);
        try std.testing.expectEqual(@as(usize, 1), root.boolean.should.len);
    }

    // 2. Mixed `bool.must` (index) + `bool.must_not` (`cmp`) lifts `not(cmp)` into analytics.predicates.
    {
        var sb = try parseSearchRequest(a,
            \\{"filter":{"bool":{"must":[{"term":{"field":"status","value":"active"}}],"must_not":[{"cmp":{"op":"gt","left":{"field":"price"},"right":100}}]}}}
        );
        defer sb.deinit();
        const s = try sb.build();
        try std.testing.expectEqual(@as(usize, 2), s.analytics.predicates.len);
        const root = s.analytics.predicates[s.analytics.predicates.len - 1];
        try std.testing.expect(root == .not);
    }

    // 3. `retrieve.branches` with omitted `size` scales to `max(limit + offset, mmr.candidates, 100)`.
    {
        var sb = try parseSearchRequest(a,
            \\{"limit":150,"offset":20,"retrieve":{"branches":[{"lexical":"match_all","size":300},{"vector":{"field":"emb","nearest":{"dense":[1,0]}},"size":300}]}}
        );
        defer sb.deinit();
        const s = try sb.build();
        try std.testing.expectEqual(@as(u32, 170), s.window.?.size);
    }
    {
        var sb = try parseSearchRequest(a,
            \\{"limit":10,"retrieve":{"branches":[{"lexical":"match_all","size":300}],"mmr":{"field":"emb","candidates":220,"lambda":0.7}}}
        );
        defer sb.deinit();
        const s = try sb.build();
        try std.testing.expectEqual(@as(u32, 220), s.window.?.size);
    }

    // 4. Bulk & update_by_query DSL accept atomic `inc` on PATCH (`ZS-469`).
    {
        var arena = std.heap.ArenaAllocator.init(a);
        defer arena.deinit();
        const aa = arena.allocator();
        const parsed_json = try std.json.parseFromSlice(
            std.json.Value,
            aa,
            \\{"op":"patch","kind":"concept","key":"c1","inc":{"df":1,"tf":3}}
            ,
            .{},
        );
        const item = try parseBulkItemValue(aa, @splat(0x11), parsed_json.value, null, .{ .nodes = 64, .depth = 8 }, null);
        try std.testing.expectEqual(wire.types.Operation.patch, item.header.operation);
        try std.testing.expect(item.body != null);
        try std.testing.expectEqualStrings("inc", item.body.?.object.entries[0].key);

        const ubq_json = try std.json.parseFromSlice(
            std.json.Value,
            aa,
            \\{"kinds":["concept"],"query":"match_all","patch":{"inc":{"df":1}}}
            ,
            .{},
        );
        const ubq = try compileByQueryValue(a, &arena, @splat(0x11), @splat(0x22), true, ubq_json.value, .{ .nodes = 64, .depth = 8 });
        try std.testing.expect(ubq.input.patch_body.len != 0);
    }
}

test "ZS-485..488 unified DSL semantics: bare-string guards, agg unification, calendar offset, filters, MSM, range, nested, prefetch, and rel" {
    const a = std.testing.allocator;
    var diag: Diagnostic = .{};

    // B1: bare string in sort.by, collapse.by, and top_hits.sort.by MUST be rejected (Schema-First).
    try std.testing.expectError(error.InvalidDsl, parseSearchRequestWithDiag(a, "{\"sort\":[{\"by\":\"price\",\"order\":\"asc\"}]}", &diag));
    try std.testing.expectError(error.InvalidDsl, parseSearchRequestWithDiag(a, "{\"collapse\":{\"by\":\"brand\"}}", &diag));
    try std.testing.expectError(error.InvalidDsl, parseSearchRequestWithDiag(a, "{\"aggs\":{\"t\":{\"top_hits\":{\"sort\":[{\"by\":\"price\"}]}}}}", &diag));

    // B2 + B4 + B11 + B13: standard field aggs route to agg_tree; calendar_interval offset parses and rejects time_zone+offset;
    // filters allows a bucket literally named "filters"; cyclic let in ScriptEmit returns InvalidDsl; metric_order rejects direction+order.
    {
        var sb = try parseSearchRequestWithDiag(a,
            \\{
            \\  "kinds": ["orders"],
            \\  "limit": null,
            \\  "aggs": {
            \\    "cats": { "terms": { "field": "category" } },
            \\    "cal_off": { "date_histogram": { "field": "ts", "calendar_interval": "day", "offset": "+09:00" } },
            \\    "cal_dur": { "date_histogram": { "field": "ts", "calendar_interval": "day", "offset": "-30m" } },
            \\    "fix_neg": { "date_histogram": { "field": "ts", "fixed_interval": "1h", "offset": "-15m" } },
            \\    "buckets": { "filters": { "filters": { "term": { "field": "cat", "value": "filters" } } } }
            \\  }
            \\}
        , &diag);
        defer sb.deinit();
        const s = try sb.build();
        try std.testing.expectEqual(@as(u64, 10), s.limit);
        try std.testing.expectEqual(@as(usize, 1), s.analytics.aggregates.len);
        try std.testing.expectEqual(@as(usize, 4), s.agg_tree.len);
        try std.testing.expectEqual(@as(i16, 540), s.agg_tree[0].kind.histogram.interval.calendar.offset_minutes);
        try std.testing.expectEqual(@as(i16, -30), s.agg_tree[1].kind.histogram.interval.calendar.offset_minutes);
        try std.testing.expectEqual(@as(i64, -15 * 60 * 1_000_000), s.agg_tree[2].kind.histogram.interval.integer.offset);
        try std.testing.expectEqualStrings("filters", s.agg_tree[3].kind.filters[0].name);
    }
    try std.testing.expectError(error.InvalidDsl, parseSearchRequestWithDiag(a,
        \\{"aggs":{"d":{"date_histogram":{"field":"ts","calendar_interval":"day","time_zone":"UTC","offset":"+01:00"}}}}
    , &diag));
    try std.testing.expectError(error.InvalidDsl, parseSearchRequestWithDiag(a,
        \\{"let":{"a":{"add":[{"let":"b"},1]},"b":{"add":[{"let":"a"},1]}},"aggs":{"s":{"stats":{"of":{"let":"a"}}}}}
    , &diag));
    try std.testing.expectError(error.InvalidDsl, parseSearchRequestWithDiag(a,
        \\{"aggs":{"t":{"terms":{"field":"cat","metric_order":{"child":"s","metric":"avg","direction":"desc","order":"asc"}},"aggs":{"s":{"stats":{"field":"p"}}}}}}
    , &diag));

    // B6: polymorphic `rel` reduction (2+ targets, omitted targets, or polymorphic ancestor hop) rejected at DSL compile time.
    try std.testing.expectError(error.InvalidDsl, parseSearchRequestWithDiag(a,
        \\{"select":{"x":{"rel":{"field":"ref","targets":["users","bots"]},"reduce":"count"}}}
    , &diag));
    try std.testing.expectError(error.InvalidDsl, parseSearchRequestWithDiag(a,
        \\{"select":{"x":{"rel":{"field":"ref"},"reduce":"count"}}}
    , &diag));
    try std.testing.expectError(error.InvalidDsl, parseSearchRequestWithDiag(a,
        \\{"filter":{"relation":{"field":"ref","where":{"relation":{"as":"leaf","field":"org","targets":["orgs"]}}}},
        \\ "select":{"x":{"rel":"leaf","reduce":"count"}}}
    , &diag));

    // B7 + null bounds in json_nested.where: match/match_phrase emits `.analyzed_text` and range accepts `null` bounds.
    {
        var sb = try parseSearchRequestWithDiag(a,
            \\{"filter":{"json_nested":{"field":"meta","path":["items"],"where":{"and":[
            \\  {"match":{"field":"desc","text":"Fast, Reliable!"}},
            \\  {"range":{"field":"price","gte":10,"lte":null}}
            \\]}}}}
        , &diag);
        defer sb.deinit();
        const s = try sb.build();
        var saw_analyzed = false;
        for (s.query.plan.nodes) |nd| {
            if (nd == .json_nested) {
                for (nd.json_nested.nodes) |jn| {
                    if (jn == .analyzed_text) {
                        saw_analyzed = true;
                        try std.testing.expectEqualStrings("Fast, Reliable!", jn.analyzed_text.text);
                    }
                }
            }
        }
        try std.testing.expect(saw_analyzed);
    }

    // B8: `not` uses `.filter = [match_all]` (score 0.0, matching `bool.must_not`), and lifted `filter`-only uses `.filter = [match_all]`.
    {
        var sb = try parseSearchRequest(a, "{\"query\":{\"not\":{\"term\":{\"field\":\"status\",\"value\":\"archived\"}}}}");
        defer sb.deinit();
        const s = try sb.build();
        const root = s.query.plan.nodes[s.query.plan.root].boolean;
        try std.testing.expectEqual(@as(usize, 0), root.must.len);
        try std.testing.expectEqual(@as(usize, 1), root.filter.len);
        try std.testing.expectEqual(@as(usize, 1), root.must_not.len);
    }

    // B9: match/multi_match reject `minimum_should_match` with `operator: "and"` and reject `minimum_should_match: 0`.
    try std.testing.expectError(error.InvalidDsl, parseSearchRequest(a,
        \\{"query":{"match":{"field":"body","text":"a b","operator":"and","minimum_should_match":1}}}
    ));
    try std.testing.expectError(error.InvalidDsl, parseSearchRequest(a,
        \\{"query":{"match":{"field":"body","text":"a b","minimum_should_match":0}}}
    ));
    try std.testing.expectError(error.InvalidDsl, parseSearchRequest(a,
        \\{"query":{"multi_match":{"fields":["title","body"],"text":"a b","operator":"and","minimum_should_match":1}}}
    ));

    // B10 + E3 + E6: range accepts null bounds, point box arrays, and rejects non-concrete `integer`/`real` types.
    {
        var sb = try parseSearchRequest(a,
            \\{"filter":{"and":[
            \\  {"range":{"field":"price","gte":10,"lte":null}},
            \\  {"range":{"field":"coords","gte":[0.0,1.0],"lte":[5.0,6.0]}}
            \\]}}
        );
        defer sb.deinit();
        const s = try sb.build();
        var saw_pt = false;
        for (s.query.plan.nodes) |nd| if (nd == .point_range) {
            saw_pt = true;
        };
        try std.testing.expect(saw_pt);
    }
    try std.testing.expectError(error.InvalidDsl, parseSearchRequest(a,
        \\{"filter":{"range":{"field":"price","gte":1,"type":"integer"}}}
    ));

    // B12 + E4: prefetch honors mmr.candidates, branch leaf `size` is optional, and page+score_threshold without size is rejected.
    {
        var sb = try parseSearchRequest(a,
            \\{"limit":10,"retrieve":{
            \\  "prefetch":[{"vector":{"field":"emb_q","nearest":{"dense":[1,0]}}},{"lexical":"match_all"}],
            \\  "fuse":{"rrf":60},
            \\  "rescore":{"vector":{"field":"emb","nearest":{"dense":[1,0]}}},
            \\  "mmr":{"field":"emb","candidates":180,"lambda":0.6}
            \\}}
        );
        defer sb.deinit();
        const s = try sb.build();
        try std.testing.expectEqual(@as(u32, 180), s.retrieve_ext.rescore_stages[0].size);
        try std.testing.expectEqual(@as(u32, 180), s.window.?.branches[0].size);
    }
    try std.testing.expectError(error.InvalidDsl, parseSearchRequest(a,
        \\{"page":{"lifetime_ms":5000},"retrieve":{"vector":{"field":"emb","nearest":{"dense":[1,0]},"score_threshold":0.5}}}
    ));

    // E7: empty kinds rejected, and query-origin deferred `cmp` reports exact `"query"` diagnostic path.
    try std.testing.expectError(error.InvalidDsl, parseSearchRequestWithDiag(a, "{\"kinds\":[]}", &diag));
    try std.testing.expectEqualStrings("kinds", diag.path());
    try std.testing.expectError(error.InvalidDsl, parseSearchRequestWithDiag(a,
        \\{"query":{"cmp":{"op":"gt","left":{"rel":"missing_alias","reduce":"count"},"right":0}}}
    , &diag));
    try std.testing.expect(std.mem.startsWith(u8, diag.path(), "query."));
}
