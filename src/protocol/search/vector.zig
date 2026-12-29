//! Exhaustive vector scoring inputs. Candidate-window/ANN execution has a
//! distinct contract and is never substituted for this exact population.
const std = @import("std");
pub const Input = union(enum(u8)) {
    dense: []const f32 = 1,
    sparse: struct { indices: []const u32, values: []const f32 } = 2,
    multi_dense: struct { values: []const f32, rows: u32 } = 3,

    pub fn validate(self: Input) !void {
        switch (self) {
            .dense => |v| {
                if (v.len == 0) return error.InvalidSearchRequest;
                for (v) |x| if (!std.math.isFinite(x)) return error.InvalidSearchRequest;
            },
            .sparse => |sp| {
                if (sp.indices.len != sp.values.len) return error.InvalidSearchRequest;
                for (sp.values) |x| if (!std.math.isFinite(x)) return error.InvalidSearchRequest;
            },
            .multi_dense => |md| {
                if (md.rows == 0 or md.values.len == 0 or md.values.len % md.rows != 0) return error.InvalidSearchRequest;
                for (md.values) |x| if (!std.math.isFinite(x)) return error.InvalidSearchRequest;
            },
        }
    }
};
pub const Recommendation = struct { positives: []const Input, negatives: []const Input = &.{} };
pub const Pair = struct { positive: Input, negative: Input };
pub const Scoring = union(enum(u8)) {
    nearest: Input = 1,
    recommend_best_score: Recommendation = 2,
    recommend_sum_scores: Recommendation = 3,
    context: struct { pairs: []const Pair } = 4,
    discover: struct { target: Input, pairs: []const Pair } = 5,
    feedback: struct { target: Input, items: []const struct { vector: Input, score: f32 }, coefficients: struct { a: f32, b: f32, c: f32 } } = 6,
};
pub const Exact = struct {
    field: []const u8,
    scoring: Scoring,

    pub fn validate(self: Exact) !void {
        if (self.field.len == 0 or self.field.len > 256 or !std.unicode.utf8ValidateSlice(self.field)) {
            return error.InvalidSearchRequest;
        }
        switch (self.scoring) {
            .nearest => |in| try in.validate(),
            .recommend_best_score, .recommend_sum_scores => |rec| {
                if (rec.positives.len == 0 and rec.negatives.len == 0) return error.InvalidSearchRequest;
                for (rec.positives) |in| try in.validate();
                for (rec.negatives) |in| try in.validate();
            },
            .context => |ctx| {
                if (ctx.pairs.len == 0) return error.InvalidSearchRequest;
                for (ctx.pairs) |p| {
                    try p.positive.validate();
                    try p.negative.validate();
                }
            },
            .discover => |d| {
                try d.target.validate();
                for (d.pairs) |p| {
                    try p.positive.validate();
                    try p.negative.validate();
                }
            },
            .feedback => |fb| {
                try fb.target.validate();
                if (!std.math.isFinite(fb.coefficients.a) or !std.math.isFinite(fb.coefficients.b) or !std.math.isFinite(fb.coefficients.c)) {
                    return error.InvalidSearchRequest;
                }
                for (fb.items) |it| {
                    try it.vector.validate();
                    if (!std.math.isFinite(it.score)) return error.InvalidSearchRequest;
                }
            },
        }
    }
};
