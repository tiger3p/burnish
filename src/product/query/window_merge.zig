//! Query-owned global branch windows. Fusion sees global ranks, never local ranks.
const std = @import("std");
const A = std.mem.Allocator;
const raw = @import("../../protocol/search/window.zig");
const source = @import("window_source.zig");
const Key = @import("../source/identity.zig").EntityKey;
const Hash = @import("frontier.zig").Hash;
const execution = @import("wimble_kernel").runtime.execution;
const fusion = @import("wimble_kernel").root.fusion;
const topk = @import("window_topk.zig");
pub const Location = topk.Location;
pub const Candidate = topk.Candidate;
const compare = topk.compare;
pub const Merge = struct {
    allocator: A,
    plan: raw.Plan,
    branches: []topk.TopK,
    report: @import("../../protocol/client/types.zig").WindowReport = .{ .candidates = 0, .ann_segments = 0, .exact_segments = 0, .fallback_segments = 0, .visited_nodes = 0, .distance_evaluations = 0 },
    pub fn init(a: A, plan: raw.Plan) !Merge {
        try plan.validate();
        const branches = try a.alloc(topk.TopK, plan.branches.len);
        for (branches, plan.branches) |*branch, definition| branch.* = .init(a, definition.size);
        return .{ .allocator = a, .plan = plan, .branches = branches };
    }
    fn free(self: *Merge, candidate: Candidate) void {
        self.allocator.free(candidate.kind);
        self.allocator.free(candidate.key);
    }
    pub fn deinit(self: *Merge) void {
        for (self.branches) |*branch| {
            branch.deinit();
        }
        self.allocator.free(self.branches);
    }
    pub fn add(self: *Merge, root: usize, kind: []const u8, results: []const source.BranchResult) !void {
        if (results.len != self.branches.len) return error.InvalidReadResult;
        for (results, self.branches, self.plan.branches) |result, *branch, definition| {
            self.report.ann_segments = try std.math.add(u64, self.report.ann_segments, result.ann_segments);
            self.report.exact_segments = try std.math.add(u64, self.report.exact_segments, result.exact_segments);
            self.report.fallback_segments = try std.math.add(u64, self.report.fallback_segments, result.fallback_segments);
            self.report.visited_nodes = try std.math.add(u64, self.report.visited_nodes, result.visited_nodes);
            self.report.distance_evaluations = try std.math.add(u64, self.report.distance_evaluations, result.distance_evaluations);
            if (result.hits.len > definition.size) return error.InvalidReadResult;
            for (result.hits) |hit| {
                try branch.add(.{ .location = .{ .root = root, .unit = hit.unit, .ordinal = hit.ordinal }, .kind = kind, .key = hit.key, .score = hit.score });
            }
        }
    }
    /// One-shot global fusion. Output belongs to caller arena, including keys.
    pub fn finish(self: *Merge, a: A) ![]Candidate {
        if (self.plan.fusion == .none and self.branches.len == 1) {
            const branch = &self.branches[0];
            const definition = self.plan.branches[0];
            const sorted = try a.alloc(Candidate, branch.count());
            var at = sorted.len;
            while (branch.pop()) |candidate| {
                at -= 1;
                sorted[at] = candidate;
            }
            defer for (sorted) |candidate| self.free(candidate);
            const take = @min(sorted.len, self.plan.size);
            const out_len = if (definition.weight == 1.0) take else sorted.len;
            const candidates = try a.alloc(Candidate, out_len);
            for (sorted[0..out_len], candidates) |candidate, *out| {
                try execution.charge(1 + candidate.kind.len + candidate.key.len);
                var owned = candidate;
                owned.kind = try a.dupe(u8, candidate.kind);
                owned.key = try a.dupe(u8, candidate.key);
                if (definition.weight != 1.0) {
                    const scaled: f32 = @floatCast(@as(f64, candidate.score) * @as(f64, definition.weight));
                    if (!std.math.isFinite(scaled)) return error.InvalidScore;
                    owned.score = if (scaled == 0) 0 else scaled;
                } else {
                    owned.score = if (candidate.score == 0) 0 else candidate.score;
                }
                out.* = owned;
            }
            if (definition.weight != 1.0) {
                try @import("wimble_kernel").values.selection.sortBy(Candidate, candidates, {}, struct {
                    fn less(_: void, l: Candidate, r: Candidate) !bool {
                        try execution.charge(1 + @min(l.kind.len, r.kind.len) + @min(l.key.len, r.key.len));
                        return compare(l, r) == .lt;
                    }
                }.less);
            }
            self.report.candidates = take;
            return candidates[0..take];
        }
        var sums: std.ArrayList(struct { candidate: Candidate, sum: f128 = 0 }) = .empty;
        var index: std.HashMapUnmanaged(Key, usize, Hash, std.hash_map.default_max_load_percentage) = .empty;
        for (self.branches, self.plan.branches) |*branch, definition| {
            const sorted = try a.alloc(Candidate, branch.count());
            var at = sorted.len;
            while (branch.pop()) |candidate| {
                at -= 1;
                sorted[at] = candidate;
            }
            defer for (sorted) |candidate| self.free(candidate);
            var moments = fusion.Moments{};
            if (self.plan.fusion == .dbsf) for (sorted) |candidate| {
                try execution.charge(1);
                moments.add(candidate.score);
            };
            const distribution = moments.finish();
            for (sorted, 1..) |candidate, rank| {
                try execution.charge(1 + candidate.kind.len + candidate.key.len);
                const entry = try index.getOrPut(a, .{ .kind = candidate.kind, .key = candidate.key });
                if (!entry.found_existing) {
                    var owned = candidate;
                    owned.kind = try a.dupe(u8, candidate.kind);
                    owned.key = try a.dupe(u8, candidate.key);
                    entry.key_ptr.* = .{ .kind = owned.kind, .key = owned.key };
                    entry.value_ptr.* = sums.items.len;
                    try sums.append(a, .{ .candidate = owned });
                }
                const sum = &sums.items[entry.value_ptr.*];
                if (!std.meta.eql(sum.candidate.location, candidate.location)) return error.DuplicateEntity;
                switch (self.plan.fusion) {
                    .rrf => |k| sum.sum += fusion.reciprocalRank(definition.weight, k, rank),
                    .dbsf => {
                        const rounded: f32 = @floatCast(@as(f64, @floatCast(sum.sum)) + distribution.normalize(candidate.score) * @as(f64, definition.weight));
                        if (!std.math.isFinite(rounded)) return error.InvalidScore;
                        sum.sum = rounded;
                    },
                    .none => {
                        const scaled: f32 = @floatCast(@as(f64, candidate.score) * @as(f64, definition.weight));
                        if (!std.math.isFinite(scaled)) return error.InvalidScore;
                        sum.sum += scaled;
                    },
                }
            }
        }
        const candidates = try a.alloc(Candidate, sums.items.len);
        for (sums.items, candidates) |sum, *out| {
            out.* = sum.candidate;
            const score: f32 = @floatCast(sum.sum);
            if (!std.math.isFinite(score)) return error.InvalidScore;
            out.score = if (score == 0) 0 else score;
        }
        try @import("wimble_kernel").values.selection.sortBy(Candidate, candidates, {}, struct {
            fn less(_: void, l: Candidate, r: Candidate) !bool {
                try execution.charge(1 + @min(l.kind.len, r.kind.len) + @min(l.key.len, r.key.len));
                return compare(l, r) == .lt;
            }
        }.less);
        self.report.candidates = @min(candidates.len, self.plan.size);
        return candidates[0..@min(candidates.len, self.plan.size)];
    }
};
