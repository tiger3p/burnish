//! Flat immutable file inventory. Newer values, including empty tombstones,
//! shadow older runs. No inventory retains a parent inventory.
const std = @import("std");
const physical = @import("map.zig");
const blk_codec = @import("sorted_block.zig");
const order = @import("byte_order.zig").order;
const A = std.mem.Allocator;

pub const Runs = struct {
    allocator: A,
    references: std.atomic.Value(usize) = .init(1),
    maps: []const *physical.Map,
    // Generous cap above search.zig's max_runs_before_merge=16 while keeping
    // stack-allocated Runs.Iterator compact (~12 KiB).
    pub const capacity = 32;

    pub fn create(a: A, maps: []const *physical.Map) !*Runs {
        if (maps.len == 0 or maps.len > capacity) return error.InvalidMapRuns;
        const binding = maps[0].descriptor;
        for (maps, 0..) |map, i| {
            const descriptor = map.descriptor;
            if (descriptor.role != binding.role or descriptor.binding.scope != binding.binding.scope or !std.mem.eql(u8, &descriptor.binding.schema, &binding.binding.schema)) return error.InvalidMapRuns;
            if (i != 0 and descriptor.binding.cut > maps[i - 1].descriptor.binding.cut) return error.InvalidMapRuns;
            for (maps[0..i]) |earlier| if (earlier == map) return error.InvalidMapRuns;
        }
        const self = try a.create(Runs);
        errdefer a.destroy(self);
        const owned = try a.alloc(*physical.Map, maps.len);
        errdefer a.free(owned);
        var acquired: usize = 0;
        errdefer for (owned[0..acquired]) |map| map.release();
        for (maps, owned) |map, *out| {
            out.* = try map.retain();
            acquired += 1;
        }
        self.* = .{ .allocator = a, .maps = owned };
        return self;
    }
    pub fn prepend(a: A, before: ?*Runs, removed: usize, map: *physical.Map) !*Runs {
        const prior = if (before) |runs| runs.maps else &.{};
        if (removed > prior.len or prior.len - removed >= capacity) return error.InvalidMapRuns;
        var selected: [capacity]*physical.Map = undefined;
        selected[0] = map;
        @memcpy(selected[1..][0 .. prior.len - removed], prior[removed..]);
        return create(a, selected[0 .. 1 + prior.len - removed]);
    }
    pub fn retain(self: *Runs) error{TooManyReaders}!*Runs {
        var n = self.references.load(.monotonic);
        while (true) {
            if (n == 0 or n == std.math.maxInt(usize)) return error.TooManyReaders;
            if (self.references.cmpxchgWeak(n, n + 1, .monotonic, .monotonic)) |actual| n = actual else return self;
        }
    }
    pub fn release(self: *Runs) void {
        const n = self.references.fetchSub(1, .acq_rel);
        std.debug.assert(n != 0);
        if (n != 1) return;
        for (self.maps) |map| map.release();
        const a = self.allocator;
        a.free(self.maps);
        a.destroy(self);
    }
    pub fn get(self: *const Runs, key: []const u8) physical.ReadError!?physical.Value {
        for (self.maps) |map| if (try map.get(key)) |value| return value;
        return null;
    }
    pub fn contains(self: *const Runs, key: []const u8) physical.ReadError!bool {
        for (self.maps) |map| if (try map.contains(key)) return true;
        return false;
    }
    pub fn iterator(self: *const Runs, from: []const u8) Iterator {
        return self.prefixIterator(from, self.maps.len);
    }
    pub fn prefixIterator(self: *const Runs, from: []const u8, count: usize) Iterator {
        std.debug.assert(count <= self.maps.len);
        var out: Iterator = .{ .count = count };
        for (self.maps[0..count], 0..) |map, i| out.cursors[i] = map.iterator(from);
        return out;
    }
    pub fn physicalRecords(self: *const Runs) u64 {
        var n: u64 = 0;
        for (self.maps) |map| n +|= map.descriptor.plan.records;
        return n;
    }
    pub fn single(self: *const Runs) ?*physical.Map {
        return if (self.maps.len == 1) self.maps[0] else null;
    }
    /// Per-run hints are mutable only within one borrowed batch lookup.
    pub const Search = struct {
        runs: *const Runs,
        hints: [capacity]physical.Map.Search = undefined,
        pub fn init(runs: *const Runs) Search {
            var out = Search{ .runs = runs };
            for (runs.maps, 0..) |map, i| out.hints[i] = physical.Map.Search.init(map);
            return out;
        }
        pub fn deinit(self: *Search) void {
            for (self.hints[0..self.runs.maps.len]) |*hint| hint.deinit();
        }
        pub fn get(self: *Search, key: []const u8) physical.ReadError!?[]const u8 {
            for (self.hints[0..self.runs.maps.len]) |*hint| if (try hint.get(key)) |value| return value;
            return null;
        }
        pub fn iterator(self: *Search, from: []const u8) Iterator {
            var out: Iterator = .{ .count = self.runs.maps.len };
            for (self.hints[0..self.runs.maps.len], 0..) |*hint, i| out.cursors[i] = hint.iterator(from);
            return out;
        }
    };
    pub const Iterator = struct {
        cursors: [capacity]physical.Map.Iterator = undefined,
        pending: [capacity]?physical.Entry = undefined,
        heap: [capacity]u8 = undefined,
        /// Stable copy of the winning compressed key while advancing cursors.
        /// Keys > max_prefix_key_bytes borrow immutable mapping memory verbatim.
        current_key: [blk_codec.max_prefix_key_bytes]u8 = undefined,
        count: usize = 0,
        len: usize = 0,
        initialized: bool = false,
        pending_advance: ?u8 = null,

        pub fn deinit(self: *Iterator) void {
            for (0..self.count) |i| self.cursors[i].deinit();
            self.count = 0;
            self.len = 0;
            self.pending_advance = null;
        }

        fn earlier(self: *const Iterator, a: u8, b: u8) bool {
            const ordering = order(self.pending[a].?.key, self.pending[b].?.key);
            return ordering == .lt or (ordering == .eq and a < b);
        }
        fn push(self: *Iterator, index: u8) void {
            var at = self.len;
            self.len += 1;
            while (at != 0) {
                const parent = (at - 1) / 2;
                if (!self.earlier(index, self.heap[parent])) break;
                self.heap[at] = self.heap[parent];
                at = parent;
            }
            self.heap[at] = index;
        }
        fn pop(self: *Iterator) u8 {
            const result = self.heap[0];
            self.len -= 1;
            if (self.len != 0) {
                const last = self.heap[self.len];
                var at: usize = 0;
                while (at * 2 + 1 < self.len) {
                    var child = at * 2 + 1;
                    if (child + 1 < self.len and self.earlier(self.heap[child + 1], self.heap[child])) child += 1;
                    if (!self.earlier(self.heap[child], last)) break;
                    self.heap[at] = self.heap[child];
                    at = child;
                }
                self.heap[at] = last;
            }
            return result;
        }
        pub fn next(self: *Iterator) physical.ReadError!?physical.Entry {
            if (self.count == 0) return null;
            if (self.count == 1) return self.cursors[0].next();
            if (!self.initialized) {
                for (0..self.count) |i| {
                    self.pending[i] = try self.cursors[i].next();
                    if (self.pending[i] != null) self.push(@intCast(i));
                }
                self.initialized = true;
            } else if (self.pending_advance) |idx| {
                self.pending_advance = null;
                self.pending[idx] = try self.cursors[idx].next();
                if (self.pending[idx] != null) self.push(idx);
            }
            if (self.len == 0) return null;
            const winner = self.pop();
            var value = self.pending[winner].?;
            if (value.key.len <= blk_codec.max_prefix_key_bytes) {
                @memcpy(self.current_key[0..value.key.len], value.key);
                value.key = self.current_key[0..value.key.len];
            }
            // Advance shadowed older runs now; defer advancing `winner` until
            // the next call so `value.value` stays valid in its decompressed block.
            while (self.len != 0 and std.mem.eql(u8, value.key, self.pending[self.heap[0]].?.key)) {
                const i = self.pop();
                self.pending[i] = try self.cursors[i].next();
                if (self.pending[i] != null) self.push(i);
            }
            self.pending_advance = winner;
            return value;
        }
    };
};

test "search map runs shadow old values and preserve mapped reader leases" {
    const a = std.testing.allocator;
    var temporary = std.testing.tmpDir(.{});
    defer temporary.cleanup();
    const Rows = struct {
        rows: []const physical.Entry,
        pub fn iterator(self: @This(), from: []const u8) Cursor {
            var at: usize = 0;
            while (at < self.rows.len and order(self.rows[at].key, from) == .lt) : (at += 1) {}
            return .{ .rows = self.rows, .at = at };
        }
        const Cursor = struct {
            rows: []const physical.Entry,
            at: usize,
            pub fn next(self: *@This()) ?physical.Entry {
                if (self.at == self.rows.len) return null;
                const row = self.rows[self.at];
                self.at += 1;
                return row;
            }
        };
        fn write(self: @This(), dir: std.Io.Dir, name: []const u8, cut: u64) !*physical.Map {
            const file = try dir.createFile(std.testing.io, name, .{ .read = true, .exclusive = true });
            defer file.close(std.testing.io);
            var buffer: [4096]u8 = undefined;
            var cleanup: ?physical.Cleanup = null;
            return physical.writeMapped(std.testing.allocator, self, try physical.Plan.create(self), .entities, .l0_flush, .{ .schema = @splat(1), .scope = 1, .cut = cut, .content = @splat(2), .stats = @splat(3) }, std.testing.io, file, &buffer, &cleanup);
        }
    };
    const long: [512]u8 = @splat('x');
    const older = try (Rows{ .rows = &.{
        .{ .key = "a", .value = &long },
        .{ .key = "b", .value = &long },
        .{ .key = "c", .value = &long },
        .{ .key = "d", .value = &long },
    } }).write(temporary.dir, "old", 1);
    defer older.release();
    const newer = try (Rows{ .rows = &.{
        .{ .key = "a", .value = "replacement" },
        .{ .key = "b", .value = "" },
        .{ .key = "e", .value = "inserted" },
    } }).write(temporary.dir, "new", 2);
    defer newer.release();
    const held_old = try Runs.create(a, &.{older});
    defer held_old.release();
    const runs = try Runs.prepend(a, held_old, 0, newer);
    defer runs.release();
    try std.testing.expectError(error.InvalidMapRuns, Runs.create(a, &.{ older, newer }));
    try std.testing.expectError(error.InvalidMapRuns, Runs.create(a, &.{ newer, newer }));
    var search = Runs.Search.init(runs);
    defer search.deinit();
    for ([_][]const u8{ "e", "b", "a", "d", "c" }) |key| {
        const expected = if (std.mem.eql(u8, key, "a")) "replacement" else if (std.mem.eql(u8, key, "b")) "" else if (std.mem.eql(u8, key, "e")) "inserted" else &long;
        const g = (try runs.get(key)).?;
        defer g.deinit();
        try std.testing.expectEqualStrings(expected, g.bytes);
        try std.testing.expectEqualStrings(expected, (try search.get(key)).?);
    }
    try std.testing.expect((try runs.get("f")) == null);
    var cursor = runs.iterator("");
    defer cursor.deinit();
    for ([_][]const u8{ "a", "b", "c", "d", "e" }) |expected| try std.testing.expectEqualStrings(expected, (try cursor.next()).?.key);
    try std.testing.expect((try cursor.next()) == null);
    var from = search.iterator("c");
    defer from.deinit();
    try std.testing.expectEqualStrings("c", (try from.next()).?.key);
    const held_g = (try held_old.get("a")).?;
    defer held_g.deinit();
    try std.testing.expectEqualStrings(&long, held_g.bytes);
}
