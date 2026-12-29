//! Pure Carbonell & Goldstein Maximal Marginal Relevance (MMR) Diversity Reranking
//! (`DESIGN-QUERY-DSL §2.4`).
//!
//! Single Responsibility:
//! - Computes bounded `O(M^2)` (`M <= 256`) greedy diversity reordering over top-M
//!   post-relevance candidates using pairwise cosine similarity across `.dense`,
//!   `.sparse`, and `.multi_dense` vectors.
//! - Zero Raft, network, storage, or cluster dependencies; charges Core's active
//!   `execution.Scope` on every pairwise vector evaluation.
const std = @import("std");
const A = std.mem.Allocator;
const execution = @import("wimble_kernel").runtime.execution;
const search_vector = @import("../../protocol/search/vector.zig");
const search_retrieve_ext = @import("../../protocol/search/retrieve_ext.zig");
const Key = @import("../source/identity.zig").EntityKey;
const KeyHash = @import("frontier.zig").Hash;

pub const VectorMap = std.HashMapUnmanaged(Key, ?search_vector.Input, KeyHash, std.hash_map.default_max_load_percentage);

fn denseCosine(a_vec: []const f32, b_vec: []const f32) !f64 {
    if (a_vec.len == 0 or a_vec.len != b_vec.len) return 0.0;
    try execution.charge(a_vec.len);
    var dot: f64 = 0.0;
    var na: f64 = 0.0;
    var nb: f64 = 0.0;
    for (a_vec, b_vec) |x, y| {
        const fx: f64 = x;
        const fy: f64 = y;
        dot += fx * fy;
        na += fx * fx;
        nb += fy * fy;
    }
    const denom = @sqrt(na * nb);
    if (denom <= 0.0 or !std.math.isFinite(denom)) return 0.0;
    return std.math.clamp(dot / denom, -1.0, 1.0);
}

const SparseInput = @FieldType(search_vector.Input, "sparse");
const MultiDenseInput = @FieldType(search_vector.Input, "multi_dense");

fn sparseCosine(sa: SparseInput, sb: SparseInput) !f64 {
    if (sa.indices.len == 0 or sb.indices.len == 0) return 0.0;
    try execution.charge(sa.indices.len + sb.indices.len);
    var na: f64 = 0.0;
    for (sa.values) |v| {
        const fv: f64 = v;
        na += fv * fv;
    }
    var nb: f64 = 0.0;
    for (sb.values) |v| {
        const fv: f64 = v;
        nb += fv * fv;
    }
    const denom = @sqrt(na * nb);
    if (denom <= 0.0 or !std.math.isFinite(denom)) return 0.0;

    var dot: f64 = 0.0;
    var i: usize = 0;
    var j: usize = 0;
    while (i < sa.indices.len and j < sb.indices.len) {
        const ia = sa.indices[i];
        const ib = sb.indices[j];
        if (ia == ib) {
            dot += @as(f64, sa.values[i]) * @as(f64, sb.values[j]);
            i += 1;
            j += 1;
        } else if (ia < ib) {
            i += 1;
        } else {
            j += 1;
        }
    }
    return std.math.clamp(dot / denom, -1.0, 1.0);
}

fn multiDenseSymmetricCosine(ma: MultiDenseInput, mb: MultiDenseInput) !f64 {
    if (ma.rows == 0 or mb.rows == 0 or ma.values.len == 0 or mb.values.len == 0) return 0.0;
    const dim_a = ma.values.len / ma.rows;
    const dim_b = mb.values.len / mb.rows;
    if (dim_a == 0 or dim_a != dim_b) return 0.0;

    var sum_ab: f64 = 0.0;
    for (0..ma.rows) |ra| {
        const va = ma.values[ra * dim_a ..][0..dim_a];
        var best: f64 = -1.0;
        for (0..mb.rows) |rb| {
            const vb = mb.values[rb * dim_b ..][0..dim_b];
            const sim = try denseCosine(va, vb);
            if (sim > best) best = sim;
        }
        sum_ab += best;
    }
    var sum_ba: f64 = 0.0;
    for (0..mb.rows) |rb| {
        const vb = mb.values[rb * dim_b ..][0..dim_b];
        var best: f64 = -1.0;
        for (0..ma.rows) |ra| {
            const va = ma.values[ra * dim_a ..][0..dim_a];
            const sim = try denseCosine(vb, va);
            if (sim > best) best = sim;
        }
        sum_ba += best;
    }
    const avg = 0.5 * (sum_ab / @as(f64, @floatFromInt(ma.rows)) + sum_ba / @as(f64, @floatFromInt(mb.rows)));
    return std.math.clamp(avg, -1.0, 1.0);
}

/// Pairwise vector similarity in `[-1.0, 1.0]`. Missing or mismatched vector kinds yield `0.0`.
pub fn similarity(lhs: ?search_vector.Input, rhs: ?search_vector.Input) !f64 {
    const a_in = lhs orelse return 0.0;
    const b_in = rhs orelse return 0.0;
    if (std.meta.activeTag(a_in) != std.meta.activeTag(b_in)) return 0.0;
    return switch (a_in) {
        .dense => |da| denseCosine(da, b_in.dense),
        .sparse => |sa| sparseCosine(sa, b_in.sparse),
        .multi_dense => |ma| multiDenseSymmetricCosine(ma, b_in.multi_dense),
    };
}

/// Reorder the top `M = min(spec.candidates, hits.len)` hits in-place using
/// Carbonell & Goldstein MMR:
///   `argmax_{i not in S} [ lambda * norm_rel(i) - (1 - lambda) * max_{j in S} sim(v_i, v_j) ]`
/// Preserves original relevance scores on each hit and leaves `hits[M..]` untouched.
/// When `lambda == 1.0` or `M <= 1`, preserves exact input order in O(1).
pub fn applyInPlace(
    comptime Hit: type,
    a: A,
    hits: []Hit,
    spec: search_retrieve_ext.MmrSpec,
    vectors: *const VectorMap,
) !void {
    const m = @min(@as(usize, spec.candidates), hits.len);
    if (m <= 1 or spec.lambda >= 1.0) return;

    var scratch = std.heap.ArenaAllocator.init(a);
    defer scratch.deinit();
    const sa = scratch.allocator();

    const vecs = try sa.alloc(?search_vector.Input, m);
    var min_s: f64 = std.math.inf(f64);
    var max_s: f64 = -std.math.inf(f64);
    for (hits[0..m], vecs) |h, *vdst| {
        const sc: f64 = if (std.math.isFinite(h.score)) h.score else 0.0;
        if (sc < min_s) min_s = sc;
        if (sc > max_s) max_s = sc;
        vdst.* = vectors.get(.{ .kind = h.kind, .key = h.key }) orelse null;
    }

    const rel = try sa.alloc(f64, m);
    const span = max_s - min_s;
    for (hits[0..m], rel) |h, *rdst| {
        const sc: f64 = if (std.math.isFinite(h.score)) h.score else 0.0;
        rdst.* = if (span > 0.0) (sc - min_s) / span else 1.0;
    }

    const selected = try sa.alloc(bool, m);
    @memset(selected, false);
    const max_sim = try sa.alloc(f64, m);
    @memset(max_sim, -std.math.inf(f64));
    const order = try sa.alloc(usize, m);

    const lambda: f64 = spec.lambda;
    const inv_lambda: f64 = 1.0 - lambda;

    // Step 0: always pick rank-0 (highest relevance with deterministic tie-break).
    selected[0] = true;
    order[0] = 0;

    for (1..m) |step| {
        const last = order[step - 1];
        const last_vec = vecs[last];
        var best_idx: usize = 0;
        var best_val: f64 = -std.math.inf(f64);
        var has_best = false;

        for (0..m) |i| {
            if (selected[i]) continue;
            try execution.charge(1);
            const sim = try similarity(vecs[i], last_vec);
            if (sim > max_sim[i]) max_sim[i] = sim;
            const val = lambda * rel[i] - inv_lambda * max_sim[i];
            if (!has_best or val > best_val) {
                best_val = val;
                best_idx = i;
                has_best = true;
            }
        }
        selected[best_idx] = true;
        order[step] = best_idx;
    }

    const tmp = try sa.alloc(Hit, m);
    for (order, tmp) |src_idx, *dst| dst.* = hits[src_idx];
    @memcpy(hits[0..m], tmp);
}

test "MMR diversifies clustered dense, sparse, and multi-dense hits and preserves lambda=1 order" {
    const a = std.testing.allocator;
    var scope = execution.Scope{ .cancelled = null, .max_work = 1_000_000, .local_only = true };
    scope.enterWithParent(null);
    defer scope.leave();

    const TestHit = struct { kind: []const u8, key: []const u8, score: f32 };
    var vecs = VectorMap.empty;
    defer vecs.deinit(a);

    // d1 and d2 are near-identical (cluster A); d3 is orthogonal (cluster B).
    try vecs.put(a, .{ .kind = "doc", .key = "d1" }, .{ .dense = &.{ 1.0, 0.0 } });
    try vecs.put(a, .{ .kind = "doc", .key = "d2" }, .{ .dense = &.{ 0.999, 0.044 } });
    try vecs.put(a, .{ .kind = "doc", .key = "d3" }, .{ .dense = &.{ 0.0, 1.0 } });

    var hits_diverse = [_]TestHit{
        .{ .kind = "doc", .key = "d1", .score = 0.99 },
        .{ .kind = "doc", .key = "d2", .score = 0.98 },
        .{ .kind = "doc", .key = "d3", .score = 0.80 },
    };
    try applyInPlace(TestHit, a, &hits_diverse, .{ .field = "emb", .lambda = 0.5, .candidates = 10 }, &vecs);
    try std.testing.expectEqualStrings("d1", hits_diverse[0].key);
    try std.testing.expectEqualStrings("d3", hits_diverse[1].key);
    try std.testing.expectEqualStrings("d2", hits_diverse[2].key);

    // lambda == 1.0 preserves exact relevance order.
    var hits_rel = [_]TestHit{
        .{ .kind = "doc", .key = "d1", .score = 0.99 },
        .{ .kind = "doc", .key = "d2", .score = 0.98 },
        .{ .kind = "doc", .key = "d3", .score = 0.80 },
    };
    try applyInPlace(TestHit, a, &hits_rel, .{ .field = "emb", .lambda = 1.0, .candidates = 10 }, &vecs);
    try std.testing.expectEqualStrings("d1", hits_rel[0].key);
    try std.testing.expectEqualStrings("d2", hits_rel[1].key);
    try std.testing.expectEqualStrings("d3", hits_rel[2].key);

    // Sparse and multi-dense similarity sanity checks.
    const sp_sim = try similarity(
        .{ .sparse = .{ .indices = &.{ 1, 5 }, .values = &.{ 1.0, 1.0 } } },
        .{ .sparse = .{ .indices = &.{ 1, 5 }, .values = &.{ 1.0, 1.0 } } },
    );
    try std.testing.expectApproxEqAbs(@as(f64, 1.0), sp_sim, 1e-6);

    const md_sim = try similarity(
        .{ .multi_dense = .{ .values = &.{ 1.0, 0.0, 0.0, 1.0 }, .rows = 2 } },
        .{ .multi_dense = .{ .values = &.{ 1.0, 0.0, 0.0, 1.0 }, .rows = 2 } },
    );
    try std.testing.expectApproxEqAbs(@as(f64, 1.0), md_sim, 1e-6);
}
