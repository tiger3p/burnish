//! Retrieval algebra compiler (`vector`, `lexical`, multi-branch `fuse`, `rerank`)
//! for Burnish Query DSL (`DESIGN-QUERY-DSL §2.4`).
const std = @import("std");
const common = @import("common.zig");
const expr_mod = @import("expr.zig");
const pred_mod = @import("pred.zig");
const A = common.A;
const Compiler = common.Compiler;
const PathScope = common.PathScope;
const sdk = common.sdk;
const search_models = common.search_models;
const search_retrieve_ext = common.search_retrieve_ext;
const WindowPlan = common.WindowPlan;
const WindowNav = common.WindowNav;
const VectorExact = common.VectorExact;
const VectorInput = common.VectorInput;
const VectorPair = common.VectorPair;
const VectorFeedbackItem = common.VectorFeedbackItem;

pub const CompiledRetrieve = struct {
    mode: union(enum) {
        exact_vector: VectorExact,
        window: WindowPlan,
    },
    ext: search_retrieve_ext.Plan = .{},
};

fn parseVectorInput(a: A, val: std.json.Value) !VectorInput {
    const o = try common.expectObject(val);
    if (o.count() != 1) {
        common.recordDiag("vector input object must have exactly 1 key: 'dense', 'sparse', or 'multi_dense'", .{});
        return error.InvalidDsl;
    }
    if (o.get("dense")) |dv| {
        return .{ .dense = try common.parseF32Slice(a, dv) };
    }
    if (o.get("sparse")) |sv| {
        const so = try common.expectObject(sv);
        try common.checkKeys(so, &.{ "indices", "values" });
        const iarr = try common.expectArray(so.get("indices") orelse return error.InvalidDsl);
        const varr = try common.expectArray(so.get("values") orelse return error.InvalidDsl);
        const idx = try a.alloc(u32, iarr.len);
        for (iarr, idx) |it, *dst| dst.* = try common.expectU32(it);
        const vals = try a.alloc(f32, varr.len);
        for (varr, vals) |it, *dst| dst.* = try common.expectF32(it);
        return .{ .sparse = .{ .indices = idx, .values = vals } };
    }
    if (o.get("multi_dense")) |mv| {
        const mo = try common.expectObject(mv);
        try common.checkKeys(mo, &.{ "values", "rows" });
        return .{ .multi_dense = .{
            .values = try common.parseF32Slice(a, mo.get("values") orelse return error.InvalidDsl),
            .rows = try common.expectU32(mo.get("rows") orelse return error.InvalidDsl),
        } };
    }
    common.recordDiag("expected vector input: 'dense', 'sparse', or 'multi_dense'", .{});
    return error.InvalidDsl;
}

fn parseVectorInputSlice(a: A, val: std.json.Value) ![]const VectorInput {
    const arr = try common.expectArray(val);
    const out = try a.alloc(VectorInput, arr.len);
    for (arr, out) |it, *dst| dst.* = try parseVectorInput(a, it);
    return out;
}

fn parseVectorPairs(a: A, val: std.json.Value) ![]const VectorPair {
    const arr = try common.expectArray(val);
    const out = try a.alloc(VectorPair, arr.len);
    for (arr, out) |it, *dst| {
        const po = try common.expectObject(it);
        try common.checkKeys(po, &.{ "positive", "negative" });
        dst.* = .{
            .positive = try parseVectorInput(a, po.get("positive") orelse return error.InvalidDsl),
            .negative = try parseVectorInput(a, po.get("negative") orelse return error.InvalidDsl),
        };
    }
    return out;
}

fn parseNav(val: std.json.Value) !WindowNav {
    const no = try common.expectObject(val);
    try common.checkKeys(no, &.{ "mode", "ef_search", "visit_limit" });
    var nav = WindowNav{};
    if (no.get("mode")) |mv| {
        const ms = try common.expectString(mv);
        nav.mode = if (std.mem.eql(u8, ms, "automatic"))
            .automatic
        else if (std.mem.eql(u8, ms, "exact"))
            .exact
        else if (std.mem.eql(u8, ms, "ann"))
            .ann
        else {
            common.recordDiagKey("mode", "invalid nav mode '{s}'; expected automatic, exact, or ann", .{ms});
            return error.InvalidDsl;
        };
    }
    if (no.get("ef_search")) |ev| nav.ef_search = try common.expectU32(ev);
    if (no.get("visit_limit")) |vlv| nav.visit_limit = try common.expectU32(vlv);
    return nav;
}

const ParsedVectorSpec = struct {
    exact: VectorExact,
    nav: ?WindowNav,
    score_threshold: ?f32 = null,
};

fn parseVectorSpec(a: A, val: std.json.Value) !ParsedVectorSpec {
    const o = try common.expectObject(val);
    try common.checkKeys(o, &.{ "field", "nearest", "recommend_best_score", "recommend_sum_scores", "context", "discover", "feedback", "nav", "score_threshold" });
    const field = try a.dupe(u8, try common.expectString(o.get("field") orelse {
        common.recordDiagKey("field", "missing required key 'field'", .{});
        return error.InvalidDsl;
    }));
    const nav: ?WindowNav = if (o.get("nav")) |nv| blk: {
        if (nv == .null) break :blk null;
        const ps = PathScope.push("nav");
        defer ps.pop();
        break :blk try parseNav(nv);
    } else null;
    const score_threshold: ?f32 = if (o.get("score_threshold")) |sv| blk: {
        if (sv == .null) break :blk null;
        const ps = PathScope.push("score_threshold");
        defer ps.pop();
        break :blk try common.expectF32(sv);
    } else null;

    const expected_count: usize = 2 + @as(usize, @intFromBool(o.get("nav") != null)) + @as(usize, @intFromBool(o.get("score_threshold") != null));
    if (o.count() != expected_count) {
        common.recordDiag("vector spec must contain 'field', exactly 1 scoring mode, and optional 'nav'/'score_threshold'", .{});
        return error.InvalidDsl;
    }

    if (o.get("nearest")) |nv| {
        return .{ .exact = .{ .field = field, .scoring = .{ .nearest = try parseVectorInput(a, nv) } }, .nav = nav, .score_threshold = score_threshold };
    }
    if (o.get("recommend_best_score")) |rv| {
        const ro = try common.expectObject(rv);
        try common.checkKeys(ro, &.{ "positives", "negatives" });
        const pos: []const VectorInput = if (ro.get("positives")) |pv| try parseVectorInputSlice(a, pv) else &.{};
        const neg: []const VectorInput = if (ro.get("negatives")) |nv| try parseVectorInputSlice(a, nv) else &.{};
        return .{ .exact = .{ .field = field, .scoring = .{ .recommend_best_score = .{ .positives = pos, .negatives = neg } } }, .nav = nav, .score_threshold = score_threshold };
    }
    if (o.get("recommend_sum_scores")) |rv| {
        const ro = try common.expectObject(rv);
        try common.checkKeys(ro, &.{ "positives", "negatives" });
        const pos: []const VectorInput = if (ro.get("positives")) |pv| try parseVectorInputSlice(a, pv) else &.{};
        const neg: []const VectorInput = if (ro.get("negatives")) |nv| try parseVectorInputSlice(a, nv) else &.{};
        return .{ .exact = .{ .field = field, .scoring = .{ .recommend_sum_scores = .{ .positives = pos, .negatives = neg } } }, .nav = nav, .score_threshold = score_threshold };
    }
    if (o.get("context")) |cv| {
        const co = try common.expectObject(cv);
        try common.checkKeys(co, &.{"pairs"});
        return .{ .exact = .{ .field = field, .scoring = .{ .context = .{ .pairs = try parseVectorPairs(a, co.get("pairs") orelse return error.InvalidDsl) } } }, .nav = nav, .score_threshold = score_threshold };
    }
    if (o.get("discover")) |dv| {
        const dmap = try common.expectObject(dv);
        try common.checkKeys(dmap, &.{ "target", "pairs" });
        const pairs: []const VectorPair = if (dmap.get("pairs")) |pv| try parseVectorPairs(a, pv) else &.{};
        return .{ .exact = .{ .field = field, .scoring = .{ .discover = .{
            .target = try parseVectorInput(a, dmap.get("target") orelse return error.InvalidDsl),
            .pairs = pairs,
        } } }, .nav = nav, .score_threshold = score_threshold };
    }
    if (o.get("feedback")) |fv| {
        const fo = try common.expectObject(fv);
        try common.checkKeys(fo, &.{ "target", "coefficients", "items" });
        const coeff_o = try common.expectObject(fo.get("coefficients") orelse return error.InvalidDsl);
        try common.checkKeys(coeff_o, &.{ "a", "b", "c" });
        const iarr = try common.expectArray(fo.get("items") orelse return error.InvalidDsl);
        const items = try a.alloc(VectorFeedbackItem, iarr.len);
        for (iarr, items) |it, *dst| {
            const io_map = try common.expectObject(it);
            try common.checkKeys(io_map, &.{ "vector", "score" });
            dst.* = .{
                .vector = try parseVectorInput(a, io_map.get("vector") orelse return error.InvalidDsl),
                .score = try common.expectF32(io_map.get("score") orelse return error.InvalidDsl),
            };
        }
        return .{ .exact = .{ .field = field, .scoring = .{ .feedback = .{
            .target = try parseVectorInput(a, fo.get("target") orelse return error.InvalidDsl),
            .coefficients = .{
                .a = try common.expectF32(coeff_o.get("a") orelse return error.InvalidDsl),
                .b = try common.expectF32(coeff_o.get("b") orelse return error.InvalidDsl),
                .c = try common.expectF32(coeff_o.get("c") orelse return error.InvalidDsl),
            },
            .items = items,
        } } }, .nav = nav, .score_threshold = score_threshold };
    }
    common.recordDiag("expected vector scoring mode: nearest, recommend_best_score, recommend_sum_scores, context, discover, or feedback", .{});
    return error.InvalidDsl;
}

fn compileRerank(c: *Compiler, wb: *sdk.WindowBuilder, val: std.json.Value) !void {
    const ps = PathScope.push("rerank");
    defer ps.pop();
    for (try common.expectArray(val)) |item| {
        const ro = try common.expectObject(item);
        try common.checkKeys(ro, &.{ "name", "version", "context", "features", "keep" });
        const name = try c.sa.dupe(u8, try common.expectString(ro.get("name") orelse {
            common.recordDiagKey("name", "missing required key 'name'", .{});
            return error.InvalidDsl;
        }));
        const ver: u64 = if (ro.get("version")) |vv| try common.expectU64(vv) else 0;
        const ctx: []const u8 = if (ro.get("context")) |cv| try c.sa.dupe(u8, try common.expectString(cv)) else "";
        const keep = try common.expectU32(ro.get("keep") orelse {
            common.recordDiagKey("keep", "missing required key 'keep'", .{});
            return error.InvalidDsl;
        });
        const farr = try common.expectArray(ro.get("features") orelse {
            common.recordDiagKey("features", "missing required key 'features'", .{});
            return error.InvalidDsl;
        });
        const feats = try c.sa.alloc(search_models.Feature, farr.len);
        for (farr, feats) |fitem, *dst| {
            if (fitem == .object and fitem.object.count() == 1) {
                const fo = fitem.object;
                if (fo.get("stored")) |sv| {
                    dst.* = .{ .stored = try c.sa.dupe(u8, try common.expectString(sv)) };
                    continue;
                }
                if (fo.get("current_text")) |cv| {
                    dst.* = .{ .current_text = try c.sa.dupe(u8, try common.expectString(cv)) };
                    continue;
                }
                if (fo.get("vector")) |vv| {
                    dst.* = .{ .vector = try c.sa.dupe(u8, try common.expectString(vv)) };
                    continue;
                }
                if (fo.get("projected_text")) |pv| {
                    const pto = try common.expectObject(pv);
                    dst.* = .{ .projected_text = try expr_mod.parseFieldRefObject(c.sa, pto, .string) };
                    continue;
                }
            }
            // Any `<Expr>` compiles directly into a typed `Feature.value` binding (zero integer indices!).
            const b = try expr_mod.compileBinding(c, &c.root_values, fitem, true, 0);
            dst.* = .{ .value = b };
        }
        try wb.addRerank(.{
            .name = name,
            .version = ver,
            .context = ctx,
            .features = feats,
            .keep = keep,
        });
    }
}

fn parseMmrSpec(a: A, val: std.json.Value) !search_retrieve_ext.MmrSpec {
    const ps = PathScope.push("mmr");
    defer ps.pop();
    const mo = try common.expectObject(val);
    try common.checkKeys(mo, &.{ "field", "lambda", "candidates" });
    const field = try a.dupe(u8, try common.expectString(mo.get("field") orelse {
        common.recordDiagKey("field", "mmr requires 'field'", .{});
        return error.InvalidDsl;
    }));
    const lambda: f32 = if (mo.get("lambda")) |lv| try common.expectF32(lv) else 0.5;
    if (lambda < 0.0 or lambda > 1.0) {
        common.recordDiagKey("lambda", "mmr lambda must be in [0, 1]", .{});
        return error.InvalidDsl;
    }
    const candidates: u32 = if (mo.get("candidates")) |cv| try common.expectU32(cv) else 100;
    if (candidates == 0 or candidates > search_retrieve_ext.max_mmr_candidates) {
        common.recordDiagKey("candidates", "mmr candidates must be in 1..{d}", .{search_retrieve_ext.max_mmr_candidates});
        return error.InvalidDsl;
    }
    return .{ .field = field, .lambda = lambda, .candidates = candidates };
}

fn parseFuseValue(wb: *sdk.WindowBuilder, fv: std.json.Value) !void {
    const ps = PathScope.push("fuse");
    defer ps.pop();
    if (fv == .string) {
        if (std.mem.eql(u8, fv.string, "dbsf")) {
            wb.setDbsf();
        } else if (std.mem.eql(u8, fv.string, "none")) {
            wb.setPassthrough();
        } else {
            common.recordDiag("invalid fuse mode '{s}'; expected 'dbsf', 'none', or {{\"rrf\": k}}", .{fv.string});
            return error.InvalidDsl;
        }
    } else {
        const fo = try common.expectObject(fv);
        if (fo.count() != 1) {
            common.recordDiag("fuse object must have exactly 1 key ('rrf', 'dbsf', or 'none')", .{});
            return error.InvalidDsl;
        }
        if (fo.get("rrf")) |rv| {
            wb.setRrf(try common.expectF32(rv));
        } else if (fo.get("dbsf")) |dv| {
            try common.expectUnitTag(dv);
            wb.setDbsf();
        } else if (fo.get("none")) |nv| {
            try common.expectUnitTag(nv);
            wb.setPassthrough();
        } else {
            common.recordDiag("expected 'rrf', 'dbsf', or 'none' in fuse", .{});
            return error.InvalidDsl;
        }
    }
}

fn compileBranchEntry(c: *Compiler, wb: *sdk.WindowBuilder, thresholds: *std.ArrayList(?f32), item: std.json.Value, default_size: u32) !u32 {
    const bo = try common.expectObject(item);
    try common.checkKeys(bo, &.{ "lexical", "similarity", "vector", "size", "weight", "score_threshold" });
    const has_lex = bo.get("lexical") != null;
    const has_vec = bo.get("vector") != null;
    if (has_lex == has_vec) {
        common.recordDiag("each branch must specify exactly one of 'lexical' or 'vector'", .{});
        return error.InvalidDsl;
    }
    const bsize: u32 = if (bo.get("size")) |sv|
        (if (sv == .null) default_size else try common.expectU32(sv))
    else
        default_size;
    const weight: f32 = if (bo.get("weight")) |wv| try common.expectF32(wv) else 1.0;
    const branch_th: ?f32 = if (bo.get("score_threshold")) |sv| (if (sv == .null) null else try common.expectF32(sv)) else null;
    if (bo.get("lexical")) |lv| {
        const qplan = try pred_mod.compilePureQueryPlan(c.sa, lv, bo.get("similarity"));
        try wb.addLexicalBranch(qplan, bsize, weight);
        try thresholds.append(c.sa, branch_th);
    } else if (bo.get("vector")) |vv| {
        if (bo.get("similarity") != null) {
            common.recordDiagKey("similarity", "'similarity' is only valid on lexical branches", .{});
            return error.InvalidDsl;
        }
        const spec = try parseVectorSpec(c.sa, vv);
        if (branch_th != null and spec.score_threshold != null) {
            common.recordDiagKey("score_threshold", "specify 'score_threshold' either on the branch or inside 'vector', not both", .{});
            return error.InvalidDsl;
        }
        try wb.addVectorBranch(spec.exact, bsize, weight, spec.nav orelse .{});
        try thresholds.append(c.sa, branch_th orelse spec.score_threshold);
    }
    return bsize;
}

fn parseRescoreStage(a: A, val: std.json.Value, size: u32) !search_retrieve_ext.RescoreStage {
    const ps = PathScope.push("rescore");
    defer ps.pop();
    const ro = try common.expectObject(val);
    try common.checkKeys(ro, &.{ "vector", "missing", "score_threshold" });
    const vv = ro.get("vector") orelse {
        common.recordDiagKey("vector", "rescore requires 'vector'", .{});
        return error.InvalidDsl;
    };
    const vspec = blk: {
        const vps = PathScope.push("vector");
        defer vps.pop();
        break :blk try parseVectorSpec(a, vv);
    };
    if (vspec.nav != null) {
        common.recordDiagKey("vector", "'nav' is not applicable to exact rescore stages", .{});
        return error.InvalidDsl;
    }
    const missing: search_retrieve_ext.MissingPolicy = if (ro.get("missing")) |mv| blk: {
        const ms = try common.expectString(mv);
        if (std.mem.eql(u8, ms, "drop")) break :blk .drop;
        if (std.mem.eql(u8, ms, "zero")) break :blk .zero;
        common.recordDiagKey("missing", "invalid missing policy '{s}'; expected 'drop' or 'zero'", .{ms});
        return error.InvalidDsl;
    } else .drop;
    const ro_th: ?f32 = if (ro.get("score_threshold")) |sv| (if (sv == .null) null else try common.expectF32(sv)) else null;
    if (ro_th != null and vspec.score_threshold != null) {
        common.recordDiagKey("score_threshold", "specify 'score_threshold' either on 'rescore' or inside 'vector', not both", .{});
        return error.InvalidDsl;
    }
    return .{
        .vector = vspec.exact,
        .missing = missing,
        .size = size,
        .score_threshold = ro_th orelse vspec.score_threshold,
    };
}

fn finalizeThresholds(a: A, thresholds: []const ?f32) ![]const ?f32 {
    for (thresholds) |th| {
        if (th != null) return a.dupe(?f32, thresholds);
    }
    return &.{};
}

fn compilePrefetchPipeline(
    c: *Compiler,
    wb: *sdk.WindowBuilder,
    thresholds: *std.ArrayList(?f32),
    stages: *std.ArrayList(search_retrieve_ext.RescoreStage),
    val: std.json.Value,
    parent_fuse: ?std.json.Value,
    default_size: u32,
    depth: usize,
) anyerror!void {
    if (depth > search_retrieve_ext.max_rescore_stages) {
        common.recordDiag("prefetch rescore nesting exceeds maximum depth {d}", .{search_retrieve_ext.max_rescore_stages});
        return error.InvalidDsl;
    }
    // Array of branches inside `prefetch: [ ... ]`
    if (val == .array) {
        const arr = val.array.items;
        if (arr.len == 0) {
            common.recordDiag("prefetch array must not be empty", .{});
            return error.InvalidDsl;
        }
        var total_size: u64 = 0;
        for (arr) |item| {
            const bsize = try compileBranchEntry(c, wb, thresholds, item, default_size);
            total_size += bsize;
        }
        if (parent_fuse) |fv| {
            try parseFuseValue(wb, fv);
        } else if (arr.len == 1) {
            wb.setPassthrough();
        }
        wb.setSize(@intCast(@min(@max(total_size, 1), std.math.maxInt(u32))));
        return;
    }

    const o = try common.expectObject(val);
    if (o.get("prefetch") != null) {
        if (depth == search_retrieve_ext.max_rescore_stages) {
            common.recordDiag("prefetch rescore nesting exceeds maximum depth {d}", .{search_retrieve_ext.max_rescore_stages});
            return error.InvalidDsl;
        }
        if (depth == 0) {
            try common.checkKeys(o, &.{ "prefetch", "fuse", "rescore", "size", "rerank", "mmr" });
        } else {
            try common.checkKeys(o, &.{ "prefetch", "fuse", "rescore", "size" });
        }
        const rv = o.get("rescore") orelse {
            common.recordDiagKey("rescore", "prefetch stage requires 'rescore'", .{});
            return error.InvalidDsl;
        };
        const stage_size: u32 = if (o.get("size")) |sv|
            (if (sv == .null) default_size else try common.expectU32(sv))
        else
            default_size;
        const pv = o.get("prefetch").?;
        {
            const ps = PathScope.push("prefetch");
            defer ps.pop();
            const child_fuse = if (o.get("fuse")) |fv| (if (fv == .null) null else fv) else null;
            if (child_fuse != null and pv != .array) {
                common.recordDiag("'fuse' on a prefetch stage is only valid when 'prefetch' is an array of branches", .{});
                return error.InvalidDsl;
            }
            try compilePrefetchPipeline(c, wb, thresholds, stages, pv, child_fuse, default_size, depth + 1);
        }
        const stage = try parseRescoreStage(c.sa, rv, stage_size);
        try stages.append(c.sa, stage);
        return;
    }

    // Innermost base retrieval object (`branches`, `vector`, or `lexical`)
    if (o.get("branches") != null) {
        try common.checkKeys(o, &.{ "branches", "fuse", "size" });
        const barr = try common.expectArray(o.get("branches").?);
        if (barr.len == 0) {
            common.recordDiagKey("branches", "branches array must not be empty", .{});
            return error.InvalidDsl;
        }
        var total_size: u64 = 0;
        for (barr) |item| total_size += try compileBranchEntry(c, wb, thresholds, item, default_size);
        if (o.get("fuse")) |fv| {
            try parseFuseValue(wb, fv);
        } else if (barr.len == 1) {
            wb.setPassthrough();
        }
        const win_size: u32 = if (o.get("size")) |sv|
            (if (sv == .null) @intCast(@min(@max(total_size, 1), std.math.maxInt(u32))) else try common.expectU32(sv))
        else
            @intCast(@min(@max(total_size, 1), std.math.maxInt(u32)));
        wb.setSize(win_size);
        return;
    }
    if (o.get("vector") != null or o.get("lexical") != null) {
        const bsize = try compileBranchEntry(c, wb, thresholds, val, default_size);
        wb.setPassthrough();
        wb.setSize(bsize);
        return;
    }
    common.recordDiag("prefetch base must specify 'vector', 'lexical', 'branches', an array of branches, or nested 'prefetch'", .{});
    return error.InvalidDsl;
}

pub fn compileRetrieve(c: *Compiler, val: std.json.Value, req_limit: u64, req_offset: u32, has_page: bool) !CompiledRetrieve {
    const o = try common.expectObject(val);

    // Multi-stage `prefetch` + `rescore` (depth <= 4, with optional `rerank` & `mmr`).
    if (o.get("prefetch") != null) {
        var wb = sdk.WindowBuilder.initInArena(c.sa);
        var thresholds: std.ArrayList(?f32) = .empty;
        var stages: std.ArrayList(search_retrieve_ext.RescoreStage) = .empty;
        const mmr: ?search_retrieve_ext.MmrSpec = if (o.get("mmr")) |mv|
            (if (mv == .null) null else try parseMmrSpec(c.sa, mv))
        else
            null;
        const need_window = std.math.add(u64, req_limit, req_offset) catch std.math.maxInt(u32);
        const mmr_need: u64 = if (mmr) |m| m.candidates else 0;
        const default_size: u32 = @intCast(@min(@max(@max(need_window, mmr_need), 100), std.math.maxInt(u32)));
        try compilePrefetchPipeline(c, &wb, &thresholds, &stages, val, null, default_size, 0);
        if (o.get("rerank")) |rv| if (rv != .null) try compileRerank(c, &wb, rv);
        return .{
            .mode = .{ .window = try wb.build() },
            .ext = .{
                .branch_score_thresholds = try finalizeThresholds(c.sa, thresholds.items),
                .rescore_stages = stages.items,
                .mmr = mmr,
            },
        };
    }

    // Multi-branch fusion (`branches` + `fuse` + optional `rerank` + `mmr`).
    if (o.get("branches") != null) {
        try common.checkKeys(o, &.{ "branches", "fuse", "size", "rerank", "mmr" });
        var wb = sdk.WindowBuilder.initInArena(c.sa);
        var thresholds: std.ArrayList(?f32) = .empty;

        const mmr: ?search_retrieve_ext.MmrSpec = if (o.get("mmr")) |mv|
            (if (mv == .null) null else try parseMmrSpec(c.sa, mv))
        else
            null;
        const size_opt: ?u32 = if (o.get("size")) |sv| (if (sv == .null) null else try common.expectU32(sv)) else null;
        const need_window = std.math.add(u64, req_limit, req_offset) catch std.math.maxInt(u32);
        const mmr_need: u64 = if (mmr) |m| m.candidates else 0;
        const win_size: u32 = size_opt orelse @intCast(@min(@max(@max(need_window, mmr_need), 100), std.math.maxInt(u32)));

        const barr = try common.expectArray(o.get("branches").?);
        if (barr.len == 0) {
            common.recordDiagKey("branches", "branches array must not be empty", .{});
            return error.InvalidDsl;
        }
        for (barr) |item| {
            _ = try compileBranchEntry(c, &wb, &thresholds, item, win_size);
        }

        if (o.get("fuse")) |fv| {
            try parseFuseValue(&wb, fv);
        } else if (barr.len == 1) {
            wb.setPassthrough();
        }
        wb.setSize(win_size);
        if (o.get("rerank")) |rv| if (rv != .null) try compileRerank(c, &wb, rv);

        return .{
            .mode = .{ .window = try wb.build() },
            .ext = .{
                .branch_score_thresholds = try finalizeThresholds(c.sa, thresholds.items),
                .mmr = mmr,
            },
        };
    }

    // Single vector retrieval (`exact` if paginated without window controls, else 1-branch `WindowPlan`).
    if (o.get("vector")) |vv| {
        try common.checkKeys(o, &.{ "vector", "size", "rerank", "score_threshold", "mmr" });
        const spec = blk: {
            const ps = PathScope.push("vector");
            defer ps.pop();
            break :blk try parseVectorSpec(c.sa, vv);
        };
        const outer_th: ?f32 = if (o.get("score_threshold")) |sv| (if (sv == .null) null else try common.expectF32(sv)) else null;
        if (outer_th != null and spec.score_threshold != null) {
            common.recordDiagKey("score_threshold", "specify 'score_threshold' either at retrieve root or inside 'vector', not both", .{});
            return error.InvalidDsl;
        }
        const eff_th = outer_th orelse spec.score_threshold;
        const size_opt: ?u32 = if (o.get("size")) |sv| (if (sv == .null) null else try common.expectU32(sv)) else null;
        const rerank_opt: ?std.json.Value = if (o.get("rerank")) |rv| (if (rv == .null) null else rv) else null;
        const mmr: ?search_retrieve_ext.MmrSpec = if (o.get("mmr")) |mv|
            (if (mv == .null) null else try parseMmrSpec(c.sa, mv))
        else
            null;

        // Single vector retrieval defaults to a 1-branch `.automatic` + `.none` (passthrough)
        // `WindowPlan` so HNSW / multi-dense HNSW / sparse WAND activate automatically while
        // preserving exact raw similarity scores. Reserve `.exact_vector` only when full-corpus
        // cursor paging (`page != null`) is requested without explicit window controls.
        if (has_page and spec.nav == null and size_opt == null and rerank_opt == null and mmr == null) {
            if (eff_th != null) {
                common.recordDiagKey("score_threshold", "paginated vector search with 'score_threshold' requires explicit 'size' (bounded candidate window) or top-level 'min_score' for full-corpus pagination", .{});
                return error.InvalidDsl;
            }
            return .{ .mode = .{ .exact_vector = spec.exact } };
        }
        const need_window = std.math.add(u64, req_limit, req_offset) catch std.math.maxInt(u32);
        const mmr_need: u64 = if (mmr) |m| m.candidates else 0;
        const win_size: u32 = size_opt orelse @intCast(@min(@max(@max(need_window, mmr_need), 100), std.math.maxInt(u32)));
        var wb = sdk.WindowBuilder.initInArena(c.sa);
        try wb.addVectorBranch(spec.exact, win_size, 1.0, spec.nav orelse .{});
        wb.setPassthrough();
        wb.setSize(win_size);
        if (rerank_opt) |rv| try compileRerank(c, &wb, rv);
        return .{
            .mode = .{ .window = try wb.build() },
            .ext = .{
                .branch_score_thresholds = if (eff_th != null) try c.sa.dupe(?f32, &.{eff_th}) else &.{},
                .mmr = mmr,
            },
        };
    }

    // Single lexical candidate window (e.g. lexical top-K + score_threshold + rerank + mmr).
    if (o.get("lexical")) |lv| {
        try common.checkKeys(o, &.{ "lexical", "similarity", "size", "rerank", "score_threshold", "mmr" });
        var wb = sdk.WindowBuilder.initInArena(c.sa);
        const mmr: ?search_retrieve_ext.MmrSpec = if (o.get("mmr")) |mv|
            (if (mv == .null) null else try parseMmrSpec(c.sa, mv))
        else
            null;
        const eff_th: ?f32 = if (o.get("score_threshold")) |sv| (if (sv == .null) null else try common.expectF32(sv)) else null;
        const need_window = std.math.add(u64, req_limit, req_offset) catch std.math.maxInt(u32);
        const mmr_need: u64 = if (mmr) |m| m.candidates else 0;
        const win_size: u32 = if (o.get("size")) |sv|
            (if (sv == .null) @intCast(@min(@max(@max(need_window, mmr_need), 100), std.math.maxInt(u32))) else try common.expectU32(sv))
        else
            @intCast(@min(@max(@max(need_window, mmr_need), 100), std.math.maxInt(u32)));
        const qplan = try pred_mod.compilePureQueryPlan(c.sa, lv, o.get("similarity"));
        try wb.addLexicalBranch(qplan, win_size, 1.0);
        wb.setPassthrough();
        wb.setSize(win_size);
        if (o.get("rerank")) |rv| if (rv != .null) try compileRerank(c, &wb, rv);
        return .{
            .mode = .{ .window = try wb.build() },
            .ext = .{
                .branch_score_thresholds = if (eff_th != null) try c.sa.dupe(?f32, &.{eff_th}) else &.{},
                .mmr = mmr,
            },
        };
    }

    common.recordDiag("retrieve must specify 'vector', 'lexical', 'branches', or 'prefetch'", .{});
    return error.InvalidDsl;
}
