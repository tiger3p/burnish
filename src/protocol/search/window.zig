//! Candidate-window retrieval is explicit and separate from exhaustive ranking.
const std = @import("std");
const logical = @import("query.zig");
const vector = @import("vector.zig");
pub const Navigation = struct {
    mode: enum(u8) { automatic = 1, exact = 2, ann = 3 } = .automatic,
    ef_search: ?u32 = null,
    visit_limit: ?u32 = null,
};
pub const Source = union(enum(u8)) { lexical: logical.Plan = 1, vector: vector.Exact = 2 };
pub const Branch = struct { source: Source, size: u32, weight: f32 = 1, navigation: Navigation = .{} };
pub const Fusion = union(enum(u8)) { rrf: f32 = 1, dbsf: void = 2, none: void = 3 };
pub const Plan = struct {
    rerank: []const @import("model.zig").Stage = &.{},
    branches: []const Branch,
    fusion: Fusion,
    size: u32,
    pub fn validate(self: Plan) !void {
        try @import("model.zig").validate(self.rerank);
        if (self.branches.len == 0 or self.size == 0) return error.InvalidSearchRequest;
        if (self.fusion == .none and self.branches.len > 1) return error.InvalidSearchRequest;
        if (self.fusion == .rrf and (!std.math.isFinite(self.fusion.rrf) or self.fusion.rrf <= 0)) return error.InvalidSearchRequest;
        for (self.branches) |b| {
            if (b.size == 0 or !std.math.isFinite(b.weight) or b.weight < 0) return error.InvalidSearchRequest;
            if (b.navigation.ef_search) |n| if (n == 0) return error.InvalidSearchRequest;
            if (b.navigation.visit_limit) |n| if (n == 0) return error.InvalidSearchRequest;
            switch (b.source) {
                .lexical => |q| try logical.validate(q),
                .vector => |v| try v.validate(),
            }
        }
    }
};
