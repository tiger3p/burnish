//! One model evaluation of the global window. Immutable feature rows are owned
//! here until the frozen result is built; page replay never invokes a model.
const std = @import("std");
const A = std.mem.Allocator;
const raw = @import("../../protocol/search/model.zig");
const values = @import("../../protocol/search/values.zig");
const registry = @import("model_registry.zig");
const Key = @import("../source/identity.zig").EntityKey;
const Hash = @import("frontier.zig").Hash;
const execution = @import("wimble_kernel").runtime.execution;
const collector = @import("collector.zig");
const Bound = struct { stage: raw.Stage, provider: *const registry.Entry, inputs: []const usize };
pub const State = struct {
    storage: *std.heap.ArenaAllocator,
    features: []const raw.Feature,
    stages: []const Bound,
    rows: std.HashMapUnmanaged(Key, []const raw.Value, Hash, std.hash_map.default_max_load_percentage) = .empty,
    pub fn init(a: A, stages: []const raw.Stage, providers: *const registry.Registry) !State {
        const storage = try a.create(std.heap.ArenaAllocator);
        errdefer a.destroy(storage);
        storage.* = .init(a);
        errdefer storage.deinit();
        const owned = storage.allocator();
        const bound = try owned.alloc(Bound, stages.len);
        var features: std.ArrayList(raw.Feature) = .empty;
        var identities: std.AutoHashMapUnmanaged([32]u8, usize) = .empty;
        for (stages, bound) |stage, *out| {
            const provider = try providers.find(stage);
            const inputs = try owned.alloc(usize, stage.features.len);
            for (stage.features, inputs) |feature, *index| {
                var w = @import("../codec.zig").Writer{ .allocator = a };
                defer w.deinit();
                try values.write(&w, feature);
                try execution.charge(1 + w.bytes.items.len);
                var hash: [32]u8 = undefined;
                std.crypto.hash.sha2.Sha256.hash(w.bytes.items, &hash, .{});
                const entry = try identities.getOrPut(owned, hash);
                if (!entry.found_existing) {
                    entry.value_ptr.* = features.items.len;
                    try features.append(owned, try values.copy(raw.Feature, owned, feature));
                }
                index.* = entry.value_ptr.*;
            }
            out.* = .{ .stage = stage, .provider = provider, .inputs = inputs };
        }
        return .{ .storage = storage, .features = features.items, .stages = bound };
    }
    pub fn deinit(self: *State, a: A) void {
        self.storage.deinit();
        a.destroy(self.storage);
        self.* = undefined;
    }
    pub fn add(self: *State, row: raw.Row) !void {
        if (row.values.len != self.features.len) return error.InvalidReadResult;
        const a = self.storage.allocator();
        const entry = try self.rows.getOrPut(a, .{ .kind = row.kind, .key = row.key });
        if (entry.found_existing) return error.DuplicateEntity;
        const owned = try values.copy(raw.Row, a, row);
        entry.key_ptr.* = .{ .kind = owned.kind, .key = owned.key };
        entry.value_ptr.* = owned.values;
    }
    pub fn apply(self: *const State, a: A, result: *collector.Result, order: []const values.Order) !void {
        var bases: std.HashMapUnmanaged(Key, f32, Hash, std.hash_map.default_max_load_percentage) = .empty;
        defer bases.deinit(a);
        for (result.hits) |hit| try bases.put(a, .{ .kind = hit.kind, .key = hit.key }, hit.score);
        for (self.stages) |bound| {
            if (result.hits.len == 0) break;
            var scratch = std.heap.ArenaAllocator.init(a);
            defer scratch.deinit();
            const temp = scratch.allocator();
            const rows = try temp.alloc(registry.Row, result.hits.len);
            const scores = try temp.alloc(f32, rows.len);
            @memset(scores, std.math.nan(f32));
            for (result.hits, rows) |hit, *row| {
                try execution.charge(1 + bound.inputs.len);
                const key = Key{ .kind = hit.kind, .key = hit.key };
                const features = self.rows.get(key) orelse return error.IncompleteLookup;
                const inputs = try temp.alloc(raw.Value, bound.inputs.len);
                for (bound.inputs, inputs) |index, *input| input.* = features[index];
                row.* = .{ .kind = hit.kind, .key = hit.key, .score = hit.score, .base_score = bases.get(key).?, .values = inputs };
            }
            try execution.charge(1);
            try bound.provider.score(bound.provider.handle, bound.provider.context, bound.stage.context, rows, scores, .{ .allocator = temp });
            try execution.charge(1);
            for (result.hits, scores) |*hit, score| {
                if (!std.math.isFinite(score)) return error.InvalidScore;
                hit.score = if (score == 0) 0 else score;
            }
            try sort(result.hits, &.{});
            result.hits = result.hits[0..@min(result.hits.len, bound.stage.keep)];
        }
        try sort(result.hits, order);
    }
    fn sort(hits: []collector.Hit, order: []const values.Order) !void {
        if (hits.len != 0) try execution.charge(std.math.mul(usize, hits.len, 1 + std.math.log2_int(usize, hits.len)) catch return error.QueryTooComplex);
        std.mem.sort(collector.Hit, hits, order, struct {
            fn less(terms: []const values.Order, l: collector.Hit, r: collector.Hit) bool {
                return collector.compare(terms, l, r) == .lt;
            }
        }.less);
    }
};
