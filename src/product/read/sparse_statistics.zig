//! Sparse document/dimension frequencies. Weights are not corpus frequencies;
//! one live document contributes once per field and distinct dimension.
const std = @import("std");
const A = std.mem.Allocator;
const Document = @import("wimble_kernel").model.document.Document;
const RunMap = @import("run_map.zig").RunMap;
const Dimension = struct { field: u16, dimension: u32 };
const Contribution = struct { fields: []u16, dimensions: []Dimension };
pub const Delta = struct {
    fields: std.AutoHashMapUnmanaged(u16, i64) = .empty,
    dimensions: std.AutoHashMapUnmanaged(Dimension, i64) = .empty,
    pub fn deinit(self: *Delta, a: A) void {
        self.fields.deinit(a);
        self.dimensions.deinit(a);
    }
    pub fn add(self: *Delta, a: A, before: ?Document, after: ?Document) !void {
        var update = try Update.create(a, before, after);
        defer update.deinit();
        while (!try update.advance(self, a)) {}
    }
};
/// Captured support sets survive a refused map allocation. Only the successful
/// current entry advances; previously accumulated dimensions are never added twice.
pub const Update = struct {
    arena: std.heap.ArenaAllocator,
    before: Contribution,
    after: Contribution,
    phase: enum { before_fields, after_fields, before_dimensions, after_dimensions, done } = .before_fields,
    index: usize = 0,
    pub fn create(a: A, before: ?Document, after: ?Document) !Update {
        var arena = std.heap.ArenaAllocator.init(a);
        errdefer arena.deinit();
        const b = try collect(arena.allocator(), before);
        const n = try collect(arena.allocator(), after);
        return .{ .arena = arena, .before = b, .after = n };
    }
    pub fn deinit(self: *Update) void {
        self.arena.deinit();
    }
    pub fn advance(self: *Update, delta: *Delta, a: A) !bool {
        switch (self.phase) {
            .done => return true,
            .before_fields, .after_fields => {
                const before = self.phase == .before_fields;
                const fields = if (before) self.before.fields else self.after.fields;
                if (self.index == fields.len) {
                    self.index = 0;
                    self.phase = if (before) .after_fields else .before_dimensions;
                    return false;
                }
                try accumulate(u16, &delta.fields, a, fields[self.index], if (before) -1 else 1);
            },
            .before_dimensions, .after_dimensions => {
                const before = self.phase == .before_dimensions;
                const dimensions = if (before) self.before.dimensions else self.after.dimensions;
                if (self.index == dimensions.len) {
                    self.index = 0;
                    self.phase = if (before) .after_dimensions else .done;
                    return self.phase == .done;
                }
                try accumulate(Dimension, &delta.dimensions, a, dimensions[self.index], if (before) -1 else 1);
            },
        }
        self.index += 1;
        return false;
    }
};
fn accumulate(comptime K: type, map: *std.AutoHashMapUnmanaged(K, i64), a: A, key: K, amount: i64) !void {
    const entry = try map.getOrPut(a, key);
    if (!entry.found_existing) entry.value_ptr.* = 0;
    entry.value_ptr.* = try std.math.add(i64, entry.value_ptr.*, amount);
}
pub const Sparse = struct {
    documents: RunMap = .{},
    dimensions: RunMap = .{},
    pub fn fork(self: Sparse) !Sparse {
        var out: Sparse = .{};
        errdefer out.deinit();
        out.documents = try self.documents.fork();
        out.dimensions = try self.dimensions.fork();
        return out;
    }
    pub fn deinit(self: *Sparse) void {
        self.documents.deinit();
        self.dimensions.deinit();
    }
    pub fn count(self: *const Sparse, fid: u16) !u64 {
        var key: [2]u8 = undefined;
        std.mem.writeInt(u16, &key, fid, .big);
        const v = try self.documents.get(&key);
        defer if (v) |val| val.deinit();
        return value(if (v) |val| val.bytes else null);
    }
    pub fn df(self: *const Sparse, fid: u16, dim: u32) !u64 {
        const key = dimensionKey(.{ .field = fid, .dimension = dim });
        const v = try self.dimensions.get(&key);
        defer if (v) |val| val.deinit();
        return value(if (v) |val| val.bytes else null);
    }
    /// Batch dimension-frequency lookup reusing ONE `RunMap.Search` cursor across
    /// all `dims` (zero-copy mmap on `.raw` stat maps; cursor-local block reuse on
    /// compressed or encrypted paged runs).
    pub fn lookupDfs(self: *const Sparse, fid: u16, dims: []const u32, out: []u64) !void {
        std.debug.assert(dims.len == out.len);
        if (dims.len == 0) return;
        var search = RunMap.Search.init(self.dimensions);
        defer search.deinit();
        for (dims, out) |dim, *dst| {
            const key = dimensionKey(.{ .field = fid, .dimension = dim });
            dst.* = try value(try search.get(&key));
        }
    }
    pub fn apply(self: *Sparse, a: A, before: ?Document, after: ?Document) !bool {
        var changes: Delta = .{};
        defer changes.deinit(a);
        try changes.add(a, before, after);
        return self.applyDelta(a, &changes);
    }
    pub const Apply = struct {
        changes: *const Delta,
        phase: enum { fields, dimensions, done } = .fields,
        fields: ?@FieldType(Delta, "fields").Iterator = null,
        dimensions: ?@FieldType(Delta, "dimensions").Iterator = null,
        field_pending: ?struct { id: u16, amount: i64 } = null,
        dimension_pending: ?struct { id: Dimension, amount: i64 } = null,
        changed: bool = false,
        pub fn advance(self: *Apply, target: *Sparse, a: A) !bool {
            switch (self.phase) {
                .fields => {
                    if (self.field_pending == null) {
                        if (self.fields == null) self.fields = self.changes.fields.iterator();
                        const entry = self.fields.?.next() orelse {
                            self.phase = .dimensions;
                            return false;
                        };
                        if (entry.value_ptr.* == 0) return false;
                        self.field_pending = .{ .id = entry.key_ptr.*, .amount = entry.value_ptr.* };
                    }
                    const pending = self.field_pending.?;
                    var key: [2]u8 = undefined;
                    std.mem.writeInt(u16, &key, pending.id, .big);
                    _ = try set(&target.documents, a, &key, pending.amount, null);
                    self.field_pending = null;
                    self.changed = true;
                },
                .dimensions => {
                    if (self.dimension_pending == null) {
                        if (self.dimensions == null) self.dimensions = self.changes.dimensions.iterator();
                        const entry = self.dimensions.?.next() orelse {
                            self.phase = .done;
                            return true;
                        };
                        if (entry.value_ptr.* == 0) return false;
                        self.dimension_pending = .{ .id = entry.key_ptr.*, .amount = entry.value_ptr.* };
                    }
                    try @import("wimble_kernel").runtime.execution.charge(1);
                    const pending = self.dimension_pending.?;
                    const key = dimensionKey(pending.id);
                    _ = try set(&target.dimensions, a, &key, pending.amount, try target.count(pending.id.field));
                    self.dimension_pending = null;
                    self.changed = true;
                },
                .done => return true,
            }
            return false;
        }
    };
    pub fn applyDelta(self: *Sparse, a: A, changes: *const Delta) !bool {
        var cursor = Apply{ .changes = changes };
        while (!try cursor.advance(self, a)) {}
        return cursor.changed;
    }
};
fn value(bytes: ?[]const u8) error{CorruptMap}!u64 {
    const b = bytes orelse return 0;
    if (b.len != 8) return error.CorruptMap;
    return std.mem.readInt(u64, b[0..8], .little);
}
fn set(map: *RunMap, a: A, key: []const u8, change: i64, max_documents: ?u64) !u64 {
    var edit = CounterChange{ .amount = change, .max_documents = max_documents };
    try map.update(a, key, &edit, CounterChange.apply);
    return edit.result;
}
const CounterChange = struct {
    amount: i64,
    max_documents: ?u64 = null,
    result: u64 = 0,
    bytes: [8]u8 = undefined,
    fn apply(self: *CounterChange, old: ?[]const u8) ![]const u8 {
        self.result = try @import("statistics_delta.zig").absolute(try value(old), self.amount);
        if (self.max_documents) |limit| if (self.result > limit) return error.InvalidStatisticsDelta;
        std.mem.writeInt(u64, &self.bytes, self.result, .little);
        return &self.bytes;
    }
};
fn dimensionKey(d: Dimension) [6]u8 {
    var key: [6]u8 = undefined;
    std.mem.writeInt(u16, key[0..2], d.field, .big);
    std.mem.writeInt(u32, key[2..6], d.dimension, .big);
    return key;
}
fn compare(x: Dimension, y: Dimension) std.math.Order {
    return if (x.field == y.field) std.math.order(x.dimension, y.dimension) else std.math.order(x.field, y.field);
}
fn collect(a: A, doc: ?Document) !Contribution {
    var fields: std.ArrayList(u16) = .empty;
    var dims: std.ArrayList(Dimension) = .empty;
    if (doc) |document| for (document.fields) |field| {
        if (field.value != .vector or field.value.vector != .sparse) continue;
        try fields.append(a, field.field);
        for (field.value.vector.sparse.indices) |dim| try dims.append(a, .{ .field = field.field, .dimension = dim });
    };
    std.mem.sort(u16, fields.items, {}, struct {
        fn less(_: void, x: u16, y: u16) bool {
            return x < y;
        }
    }.less);
    std.mem.sort(Dimension, dims.items, {}, struct {
        fn less(_: void, x: Dimension, y: Dimension) bool {
            return compare(x, y) == .lt;
        }
    }.less);
    var nf: usize = 0;
    for (fields.items) |fid| if (nf == 0 or fields.items[nf - 1] != fid) {
        fields.items[nf] = fid;
        nf += 1;
    };
    var nd: usize = 0;
    for (dims.items) |dim| if (nd == 0 or compare(dims.items[nd - 1], dim) != .eq) {
        dims.items[nd] = dim;
        nd += 1;
    };
    return .{ .fields = fields.items[0..nf], .dimensions = dims.items[0..nd] };
}

test "read sparse statistics count distinct live support and preserve old roots" {
    const a = std.testing.allocator;
    const doc = Document{ .fields = &.{.{ .field = 1, .value = .{ .vector = .{ .sparse = .{ .indices = &.{ 2, 7 }, .values = &.{ 0.3, 0.4 } } } } }} };
    var stats: Sparse = .{};
    defer stats.deinit();
    try std.testing.expect(try stats.apply(a, null, doc));
    var old = try stats.fork();
    defer old.deinit();
    try std.testing.expectEqual(@as(u64, 1), stats.count(1));
    try std.testing.expectEqual(@as(u64, 1), stats.df(1, 7));
    try std.testing.expect(!try stats.apply(a, doc, doc));
    try std.testing.expect(try stats.apply(a, doc, null));
    try std.testing.expectEqual(@as(u64, 0), stats.df(1, 7));
    try std.testing.expectEqual(@as(u64, 1), old.df(1, 7));
    var batch: Delta = .{};
    defer batch.deinit(a);
    for (0..10) |_| try batch.add(a, null, doc);
    try std.testing.expectEqual(@as(usize, 2), batch.dimensions.count());
    try std.testing.expect(try stats.applyDelta(a, &batch));
    try std.testing.expectEqual(@as(u64, 10), stats.count(1));
    try std.testing.expectEqual(@as(u64, 10), stats.df(1, 7));
    var batch_dfs: [3]u64 = undefined;
    try stats.lookupDfs(1, &.{ 2, 5, 7 }, &batch_dfs);
    try std.testing.expectEqualSlices(u64, &.{ 10, 0, 10 }, &batch_dfs);
}
