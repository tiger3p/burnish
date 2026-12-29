//! Advanced vector retrieval pipeline extension (`Search ext 5`, `DESIGN-QUERY-DSL §2.4 & §3.1`).
//!
//! Covers per-branch `score_threshold`, multi-stage `prefetch` exact rescoring
//! (dense / sparse / ColBERT multi-dense, depth <= 4), and coordinator Maximal
//! Marginal Relevance (`mmr`, candidates <= 256).
//! Pure protocol types with zero Core, storage, or server dependencies.
const std = @import("std");
const A = std.mem.Allocator;
const vector_mod = @import("vector.zig");
const values_mod = @import("values.zig");

pub const max_rescore_stages: usize = 4;
pub const max_mmr_candidates: u32 = 256;
pub const max_branch_thresholds: usize = 64;

pub const MissingPolicy = enum(u8) {
    drop = 1,
    zero = 2,
};

pub const RescoreStage = struct {
    vector: vector_mod.Exact,
    missing: MissingPolicy = .drop,
    size: u32,
    score_threshold: ?f32 = null,
};

pub const MmrSpec = struct {
    field: []const u8,
    lambda: f32 = 0.5,
    candidates: u32 = 100,
};

pub const Plan = struct {
    /// Optional per-branch minimum score thresholds parallel to `window.branches`
    /// (or length 1 for single exact `vector`). Empty when unused.
    branch_score_thresholds: []const ?f32 = &.{},
    /// Sequential exact vector rescore stages (inner-to-outer execution order, <= 4).
    rescore_stages: []const RescoreStage = &.{},
    /// Optional Maximal Marginal Relevance diversity reranking on top-M final candidates.
    mmr: ?MmrSpec = null,

    pub fn empty(self: Plan) bool {
        return self.branch_score_thresholds.len == 0 and self.rescore_stages.len == 0 and self.mmr == null;
    }
};

fn validateFieldName(name: []const u8) !void {
    if (name.len == 0 or name.len > 256 or !std.unicode.utf8ValidateSlice(name)) return error.InvalidSearchRequest;
}

pub fn validate(plan: Plan, branch_count: ?usize) !void {
    if (plan.branch_score_thresholds.len > max_branch_thresholds) return error.InvalidSearchRequest;
    if (plan.branch_score_thresholds.len != 0) {
        if (branch_count) |bc| {
            if (plan.branch_score_thresholds.len != bc) return error.InvalidSearchRequest;
        }
        for (plan.branch_score_thresholds) |th| {
            if (th) |v| if (!std.math.isFinite(v)) return error.InvalidSearchRequest;
        }
    }
    if (plan.rescore_stages.len > max_rescore_stages) return error.InvalidSearchRequest;
    for (plan.rescore_stages) |st| {
        if (st.size == 0) return error.InvalidSearchRequest;
        try st.vector.validate();
        if (st.score_threshold) |th| if (!std.math.isFinite(th)) return error.InvalidSearchRequest;
    }
    if (plan.mmr) |m| {
        try validateFieldName(m.field);
        if (!std.math.isFinite(m.lambda) or m.lambda < 0.0 or m.lambda > 1.0) return error.InvalidSearchRequest;
        if (m.candidates == 0 or m.candidates > max_mmr_candidates) return error.InvalidSearchRequest;
    }
}

pub fn write(w: anytype, plan: Plan) !void {
    try validate(plan, null);
    try values_mod.write(w, plan);
}

pub fn read(a: A, r: anytype) !Plan {
    const plan = try values_mod.read(Plan, a, r);
    try validate(plan, null);
    return plan;
}

pub fn clone(a: A, plan: Plan) !Plan {
    if (plan.empty()) return .{};
    return values_mod.copy(Plan, a, plan);
}

test "retrieve_ext wire round-trip and negative validation" {
    const bytes_mod = @import("../client/bytes.zig");
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const aa = arena.allocator();

    const plan = Plan{
        .branch_score_thresholds = &.{ 0.25, null },
        .rescore_stages = &.{
            .{
                .vector = .{ .field = "emb_full", .scoring = .{ .nearest = .{ .dense = &.{ 1.0, 0.0 } } } },
                .missing = .drop,
                .size = 50,
                .score_threshold = 0.4,
            },
            .{
                .vector = .{ .field = "colbert", .scoring = .{ .nearest = .{ .multi_dense = .{ .values = &.{ 1.0, 0.0, 0.0, 1.0 }, .rows = 2 } } } },
                .missing = .zero,
                .size = 20,
            },
        },
        .mmr = .{ .field = "emb_full", .lambda = 0.65, .candidates = 64 },
    };

    var buf: [2048]u8 = undefined;
    var w = bytes_mod.Writer{ .bytes = &buf };
    try write(&w, plan);
    var r = bytes_mod.Reader{ .bytes = buf[0..w.offset] };
    const decoded = try read(aa, &r);
    try r.end();
    try validate(decoded, 2);
    try std.testing.expectEqual(@as(usize, 2), decoded.branch_score_thresholds.len);
    try std.testing.expectEqual(@as(?f32, 0.25), decoded.branch_score_thresholds[0]);
    try std.testing.expectEqual(@as(usize, 2), decoded.rescore_stages.len);
    try std.testing.expectEqual(MissingPolicy.zero, decoded.rescore_stages[1].missing);
    try std.testing.expectEqual(@as(u32, 64), decoded.mmr.?.candidates);

    // Negative: lambda out of range, candidates > 256, > 4 stages
    try std.testing.expectError(error.InvalidSearchRequest, validate(.{ .mmr = .{ .field = "e", .lambda = 1.5, .candidates = 10 } }, null));
    try std.testing.expectError(error.InvalidSearchRequest, validate(.{ .mmr = .{ .field = "e", .lambda = 0.5, .candidates = 257 } }, null));
    try std.testing.expectError(error.InvalidSearchRequest, validate(decoded, 3));
}
