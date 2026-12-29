//! Tree-free immutable additive sorted run stack for corpus term statistics.
//! Inspired by RocksDB MergeHelper additive delta runs: each cohort delta packs
//! directly into one flat prefix-compressed `MemRun` (zero per-term `Blob`
//! allocations, zero B-tree mutations). Lookups sum zigzag `(df, tf)` deltas
//! across `<= 8` runs in microseconds; `fork()` is an O(1) refcount retain.
const std = @import("std");
const A = std.mem.Allocator;
const byte_order = @import("../storage/byte_order.zig");
const blk = @import("../storage/sorted_block.zig");
const disk = @import("../storage/map.zig");
const Runs = @import("../storage/map_runs.zig").Runs;
const MemRun = @import("mem_run.zig").MemRun;

pub const Error = A.Error || disk.ReadError || error{ TooManyReaders, InvalidStatisticsDelta, MapRecordTooLarge, UnrelatedMapBase };

pub const DeltaPair = struct {
    documents: i64 = 0,
    frequency: i64 = 0,
};

pub const max_ram_runs: usize = 32;

inline fn zigzagEncode(v: i64) u64 {
    return @bitCast((v << 1) ^ (v >> 63));
}

inline fn zigzagDecode(u: u64) i64 {
    return @as(i64, @bitCast(u >> 1)) ^ -@as(i64, @intCast(u & 1));
}

fn encodeVarint64(dst: []u8, v: u64) usize {
    var x = v;
    var i: usize = 0;
    while (x >= 0x80) : (i += 1) {
        dst[i] = @as(u8, @truncate(x)) | 0x80;
        x >>= 7;
    }
    dst[i] = @truncate(x);
    return i + 1;
}

fn decodeVarint64(bytes: []const u8, at: *usize) disk.ReadError!u64 {
    var result: u64 = 0;
    var shift: u6 = 0;
    var i: usize = 0;
    while (i < 10) : (i += 1) {
        if (at.* >= bytes.len) return error.CorruptMap;
        const b = bytes[at.*];
        at.* += 1;
        if (i == 9 and b > 1) return error.CorruptMap;
        result |= @as(u64, b & 0x7f) << shift;
        if ((b & 0x80) == 0) return result;
        shift += 7;
    }
    return error.CorruptMap;
}

pub fn encodeDelta(dst: *[20]u8, delta: DeltaPair) []const u8 {
    var n: usize = 0;
    n += encodeVarint64(dst[n..], zigzagEncode(delta.documents));
    n += encodeVarint64(dst[n..], zigzagEncode(delta.frequency));
    return dst[0..n];
}

pub fn decodeDelta(bytes: []const u8) disk.ReadError!DeltaPair {
    var at: usize = 0;
    const d = try decodeVarint64(bytes, &at);
    const f = try decodeVarint64(bytes, &at);
    if (at != bytes.len) return error.CorruptMap;
    return .{ .documents = zigzagDecode(d), .frequency = zigzagDecode(f) };
}

pub const TermTable = struct {
    /// Newest-first flat in-memory additive delta runs.
    ram: [max_ram_runs]*MemRun = undefined,
    ram_len: usize = 0,
    /// Newest-first immutable `ZSBLK001` `.lexical_terms` additive delta files.
    disk_runs: ?*Runs = null,

    pub fn fromOwnedBacking(runs: *Runs) TermTable {
        return .{ .disk_runs = runs };
    }

    pub fn hasChanges(self: TermTable) bool {
        return self.ram_len != 0;
    }

    pub fn backing(self: TermTable) ?*Runs {
        return self.disk_runs;
    }

    pub fn isEmpty(self: *const TermTable) disk.ReadError!bool {
        var it = self.iterator("");
        defer it.deinit();
        return (try it.next()) == null;
    }

    pub fn fork(self: TermTable) Error!TermTable {
        var out: TermTable = .{};
        errdefer out.deinit();
        for (self.ram[0..self.ram_len]) |run| {
            out.ram[out.ram_len] = try run.retain();
            out.ram_len += 1;
        }
        if (self.disk_runs) |b| out.disk_runs = try b.retain();
        return out;
    }

    pub fn forkPinned(self: TermTable) Error!TermTable {
        var out: TermTable = .{};
        errdefer out.deinitPinned();
        for (self.ram[0..self.ram_len]) |run| {
            out.ram[out.ram_len] = try run.retainCheckpoint();
            out.ram_len += 1;
        }
        if (self.disk_runs) |b| out.disk_runs = try b.retain();
        return out;
    }

    pub fn deinit(self: *TermTable) void {
        for (self.ram[0..self.ram_len]) |run| run.release();
        if (self.disk_runs) |b| b.release();
        self.* = .{};
    }

    pub fn deinitPinned(self: *TermTable) void {
        for (self.ram[0..self.ram_len]) |run| run.releaseCheckpoint();
        if (self.disk_runs) |b| b.release();
        self.* = .{};
    }

    /// Sums additive `(df, tf)` deltas across all RAM and disk runs.
    pub fn sum(self: *const TermTable, key: []const u8) Error!DeltaPair {
        var df: i128 = 0;
        var tf: i128 = 0;
        for (self.ram[0..self.ram_len]) |run| {
            if (run.get(key)) |raw| {
                const pair = try decodeDelta(raw);
                df += pair.documents;
                tf += pair.frequency;
            }
        }
        if (self.disk_runs) |runs| {
            for (runs.maps) |map| {
                if (try map.get(key)) |raw| {
                    defer raw.deinit();
                    const pair = try decodeDelta(raw.bytes);
                    df += pair.documents;
                    tf += pair.frequency;
                }
            }
        }
        return .{
            .documents = std.math.cast(i64, df) orelse return error.InvalidStatisticsDelta,
            .frequency = std.math.cast(i64, tf) orelse return error.InvalidStatisticsDelta,
        };
    }

    /// Reusable block-cached searcher over one immutable `TermTable` snapshot.
    /// Keeps one `Map.Search` per disk run so clustered/sorted probes (such as
    /// FST-driven prefix/fuzzy expansion) reuse decompressed blocks in O(1).
    pub const Searcher = struct {
        table: *const TermTable,
        disk_searches: []disk.Map.Search = &.{},

        pub fn init(a: A, table: *const TermTable) A.Error!Searcher {
            if (table.disk_runs) |runs| {
                if (runs.maps.len != 0) {
                    const ds = try a.alloc(disk.Map.Search, runs.maps.len);
                    for (runs.maps, ds) |map, *s| s.* = disk.Map.Search.init(map);
                    return .{ .table = table, .disk_searches = ds };
                }
            }
            return .{ .table = table };
        }

        pub fn deinit(self: *Searcher, a: A) void {
            for (self.disk_searches) |*s| s.deinit();
            if (self.disk_searches.len != 0) a.free(self.disk_searches);
            self.disk_searches = &.{};
        }

        pub fn sum(self: *Searcher, key: []const u8) Error!DeltaPair {
            var df: i128 = 0;
            var tf: i128 = 0;
            for (self.table.ram[0..self.table.ram_len]) |run| {
                if (run.get(key)) |raw| {
                    const pair = try decodeDelta(raw);
                    df += pair.documents;
                    tf += pair.frequency;
                }
            }
            for (self.disk_searches) |*s| {
                if (try s.get(key)) |raw| {
                    const pair = try decodeDelta(raw);
                    df += pair.documents;
                    tf += pair.frequency;
                }
            }
            return .{
                .documents = std.math.cast(i64, df) orelse return error.InvalidStatisticsDelta,
                .frequency = std.math.cast(i64, tf) orelse return error.InvalidStatisticsDelta,
            };
        }
    };

    /// Takes ownership of `run` (refcount already 1) and coalesces adjacent
    /// unpinned RAM runs using size-tiered merging so duplicate terms across
    /// cohorts collapse immediately without breaking active checkpoint rebases.
    pub fn pushOwnedRun(self: *TermTable, a: A, run: *MemRun) Error!void {
        if (run.records == 0) {
            run.release();
            return;
        }
        if (self.ram_len == max_ram_runs) {
            const compactable = self.unpinnedPrefix();
            try self.mergeSmallestPair(a, if (compactable >= 2) compactable else self.ram_len);
        }
        std.mem.copyBackwards(*MemRun, self.ram[1 .. self.ram_len + 1], self.ram[0..self.ram_len]);
        self.ram[0] = run;
        self.ram_len += 1;
        self.maybeCompactRam(a);
    }

    /// Convenience single-key delta append (used by tests and small mutations).
    pub fn addSingle(self: *TermTable, a: A, key: []const u8, delta: DeltaPair) Error!void {
        if (delta.documents == 0 and delta.frequency == 0) return;
        var b = MemRun.Builder.init(a);
        defer b.deinit();
        var buf: [20]u8 = undefined;
        try b.add(key, encodeDelta(&buf, delta));
        const run = try b.finish();
        errdefer run.release();
        try self.pushOwnedRun(a, run);
    }

    fn unpinnedPrefix(self: *const TermTable) usize {
        var n: usize = 0;
        while (n < self.ram_len and !self.ram[n].isCheckpointPinned()) : (n += 1) {}
        return n;
    }

    fn maybeCompactRam(self: *TermTable, a: A) void {
        if (self.ram_len < 2) return;
        // Never merge across a checkpoint-pinned run so in-flight checkpoints
        // always rebase in O(1). Published Generations use normal refcounts and
        // never block RAM deduplication.
        const compactable = self.unpinnedPrefix();
        if (compactable < 2) return;

        // Strict binary-carry geometric tiering (ratio 1x): only absorb older
        // runs whose size is <= the accumulated prefix, keeping <= log2(N) runs
        // in RAM with O(log N) amortized write amplification instead of O(N^2)
        // full-vocabulary rewrites on every cohort push.
        var merge_count: usize = 1;
        var acc_bytes: usize = self.ram[0].byteLen();
        while (merge_count < compactable) : (merge_count += 1) {
            const next_bytes = self.ram[merge_count].byteLen();
            if (next_bytes > acc_bytes) break;
            acc_bytes +|= next_bytes;
        }
        if (merge_count < 2) return;
        // Best-effort compaction: on OOM, keep the unmerged runs intact.
        self.mergeRamPrefix(a, merge_count) catch {};
    }

    fn mergeSmallestPair(self: *TermTable, a: A, limit: usize) Error!void {
        std.debug.assert(limit >= 2 and limit <= self.ram_len);
        var best: usize = 0;
        var best_cost: usize = std.math.maxInt(usize);
        for (0..limit - 1) |i| {
            const cost = self.ram[i].byteLen() +| self.ram[i + 1].byteLen();
            if (cost < best_cost) {
                best_cost = cost;
                best = i;
            }
        }
        const drop_zero = self.ram_len == 2 and self.disk_runs == null;
        var iter = Iterator.initRuns(self.ram[best .. best + 2], null, 0, "", drop_zero);
        var b = MemRun.Builder.init(a);
        defer b.deinit();
        while (try iter.next()) |entry| {
            try b.add(entry.key, entry.value);
        }
        const merged = if (b.records > 0) try b.finish() else null;
        self.ram[best].release();
        self.ram[best + 1].release();
        const after = self.ram_len - (best + 2);
        if (merged) |m| {
            self.ram[best] = m;
            std.mem.copyForwards(*MemRun, self.ram[best + 1 .. best + 1 + after], self.ram[best + 2 .. self.ram_len]);
            self.ram_len -= 1;
        } else {
            std.mem.copyForwards(*MemRun, self.ram[best .. best + after], self.ram[best + 2 .. self.ram_len]);
            self.ram_len -= 2;
        }
    }

    fn mergeRamPrefix(self: *TermTable, a: A, count: usize) Error!void {
        std.debug.assert(count >= 2 and count <= self.ram_len);
        const drop_zero = count == self.ram_len and self.disk_runs == null;
        var iter = Iterator.initRuns(self.ram[0..count], null, 0, "", drop_zero);
        var b = MemRun.Builder.init(a);
        defer b.deinit();
        while (try iter.next()) |entry| {
            try b.add(entry.key, entry.value);
        }
        const merged = if (b.records > 0) try b.finish() else null;
        for (self.ram[0..count]) |old| old.release();
        const tail = self.ram_len - count;
        if (merged) |m| {
            self.ram[0] = m;
            std.mem.copyForwards(*MemRun, self.ram[1 .. 1 + tail], self.ram[count..self.ram_len]);
            self.ram_len = 1 + tail;
        } else {
            std.mem.copyForwards(*MemRun, self.ram[0..tail], self.ram[count..self.ram_len]);
            self.ram_len = tail;
        }
    }

    pub fn canRebaseFrom(self: TermTable, captured: TermTable) bool {
        return self.disk_runs == captured.disk_runs;
    }

    fn hasExactSuffix(self: TermTable, captured: TermTable) bool {
        if (captured.ram_len > self.ram_len) return false;
        const newer = self.ram_len - captured.ram_len;
        for (0..captured.ram_len) |i| {
            if (self.ram[newer + i] != captured.ram[i]) return false;
        }
        return true;
    }

    /// O(1) rebase when the captured suffix is intact; exact additive
    /// difference (`self.ram - captured.ram`) if `self` compacted before
    /// `captured` was pinned, preventing any double-counting.
    pub fn rebase(self: TermTable, a: A, captured: TermTable, new_backing: *Runs) Error!TermTable {
        if (self.disk_runs != captured.disk_runs) return error.UnrelatedMapBase;
        var out = TermTable{ .disk_runs = try new_backing.retain() };
        errdefer out.deinit();
        if (self.hasExactSuffix(captured)) {
            const newer = self.ram_len - captured.ram_len;
            for (0..newer) |i| {
                out.ram[out.ram_len] = try self.ram[i].retain();
                out.ram_len += 1;
            }
            return out;
        }
        var cur_it = Iterator.initRuns(self.ram[0..self.ram_len], null, 0, "", false);
        var cap_it = Iterator.initRuns(captured.ram[0..captured.ram_len], null, 0, "", false);
        var cur = try cur_it.nextSummed();
        var cap = try cap_it.nextSummed();
        var builder = MemRun.Builder.init(a);
        defer builder.deinit();
        var val_buf: [20]u8 = undefined;
        while (cur != null or cap != null) {
            if (cur != null and (cap == null or byte_order.order(cur.?.key, cap.?.key) == .lt)) {
                const d = cur.?.delta;
                if (d.documents != 0 or d.frequency != 0) try builder.add(cur.?.key, encodeDelta(&val_buf, d));
                cur = try cur_it.nextSummed();
            } else if (cap != null and (cur == null or byte_order.order(cap.?.key, cur.?.key) == .lt)) {
                const d = DeltaPair{ .documents = -cap.?.delta.documents, .frequency = -cap.?.delta.frequency };
                if (d.documents != 0 or d.frequency != 0) try builder.add(cap.?.key, encodeDelta(&val_buf, d));
                cap = try cap_it.nextSummed();
            } else {
                const d = DeltaPair{
                    .documents = cur.?.delta.documents - cap.?.delta.documents,
                    .frequency = cur.?.delta.frequency - cap.?.delta.frequency,
                };
                if (d.documents != 0 or d.frequency != 0) try builder.add(cur.?.key, encodeDelta(&val_buf, d));
                cur = try cur_it.nextSummed();
                cap = try cap_it.nextSummed();
            }
        }
        if (builder.records > 0) {
            const run = try builder.finish();
            errdefer run.release();
            out.ram[0] = run;
            out.ram_len = 1;
        }
        return out;
    }

    /// K-way additive merge iterator across RAM runs + selected disk runs.
    /// Sums zigzag `(df, tf)` for equal keys. When `drop_zero` is true (full
    /// scan / full compaction), omits keys whose summed `df == 0 and tf == 0`.
    pub const Iterator = struct {
        const max_sources = max_ram_runs + Runs.capacity;
        comptime {
            std.debug.assert(max_sources <= std.math.maxInt(u8) + 1);
        }

        const Source = union(enum) {
            ram: MemRun.Iterator,
            disk: disk.Map.Iterator,

            fn deinit(self: *Source) void {
                switch (self.*) {
                    .ram => {},
                    .disk => |*it| it.deinit(),
                }
            }

            fn next(self: *Source) disk.ReadError!?blk.Entry {
                return switch (self.*) {
                    .ram => |*it| it.next(),
                    .disk => |*it| try it.next(),
                };
            }
        };

        sources: [max_sources]Source = undefined,
        pending: [max_sources]?blk.Entry = undefined,
        heap: [max_sources]u8 = undefined,
        val_buf: [20]u8 = undefined,
        source_count: usize = 0,
        heap_len: usize = 0,
        pending_advance: ?u8 = null,
        initialized: bool = false,
        drop_zero: bool = true,

        pub fn deinit(self: *Iterator) void {
            for (0..self.source_count) |i| self.sources[i].deinit();
            self.source_count = 0;
            self.heap_len = 0;
        }

        fn initRuns(ram_slice: []const *MemRun, disk_runs: ?*Runs, disk_count: usize, from: []const u8, drop_zero: bool) Iterator {
            var out = Iterator{ .drop_zero = drop_zero };
            for (ram_slice) |run| {
                out.sources[out.source_count] = .{ .ram = run.iterator(from) };
                out.source_count += 1;
            }
            if (disk_runs) |runs| {
                for (runs.maps[0..disk_count]) |map| {
                    out.sources[out.source_count] = .{ .disk = map.iterator(from) };
                    out.source_count += 1;
                }
            }
            return out;
        }

        fn earlier(self: *const Iterator, a: u8, b: u8) bool {
            const ord = byte_order.order(self.pending[a].?.key, self.pending[b].?.key);
            return ord == .lt or (ord == .eq and a < b);
        }

        fn push(self: *Iterator, idx: u8) void {
            var at = self.heap_len;
            self.heap_len += 1;
            while (at != 0) {
                const parent = (at - 1) / 2;
                if (!self.earlier(idx, self.heap[parent])) break;
                self.heap[at] = self.heap[parent];
                at = parent;
            }
            self.heap[at] = idx;
        }

        fn pop(self: *Iterator) u8 {
            const res = self.heap[0];
            self.heap_len -= 1;
            if (self.heap_len != 0) {
                const last = self.heap[self.heap_len];
                var at: usize = 0;
                while (at * 2 + 1 < self.heap_len) {
                    var child = at * 2 + 1;
                    if (child + 1 < self.heap_len and self.earlier(self.heap[child + 1], self.heap[child])) child += 1;
                    if (!self.earlier(self.heap[child], last)) break;
                    self.heap[at] = self.heap[child];
                    at = child;
                }
                self.heap[at] = last;
            }
            return res;
        }

        pub const Summed = struct {
            key: []const u8,
            delta: DeltaPair,
        };

        pub fn nextSummed(self: *Iterator) disk.ReadError!?Summed {
            if (!self.initialized) {
                for (0..self.source_count) |i| {
                    self.pending[i] = try self.sources[i].next();
                    if (self.pending[i] != null) self.push(@intCast(i));
                }
                self.initialized = true;
            } else if (self.pending_advance) |winner| {
                self.pending_advance = null;
                self.pending[winner] = try self.sources[winner].next();
                if (self.pending[winner] != null) self.push(winner);
            }
            while (self.heap_len != 0) {
                // Defer advancing `winner` until the NEXT `nextSummed()` call (matching
                // `RunMap.Iterator.next`) so `sources[winner].decompressed` keeps `key`
                // alive across duplicate summation AND caller consumption for ANY key
                // length (> 256 bytes, up to 32 KiB+) with zero heap allocations (`S07#1`/`S07#7`).
                const winner = self.pop();
                const first = self.pending[winner].?;
                const key = first.key;
                const first_pair = try decodeDelta(first.value);
                var df: i128 = first_pair.documents;
                var tf: i128 = first_pair.frequency;
                while (self.heap_len != 0 and std.mem.eql(u8, key, self.pending[self.heap[0]].?.key)) {
                    const idx = self.pop();
                    const pair = try decodeDelta(self.pending[idx].?.value);
                    df += pair.documents;
                    tf += pair.frequency;
                    self.pending[idx] = try self.sources[idx].next();
                    if (self.pending[idx] != null) self.push(idx);
                }
                if (self.drop_zero and df == 0 and tf == 0) {
                    self.pending[winner] = try self.sources[winner].next();
                    if (self.pending[winner] != null) self.push(winner);
                    continue;
                }
                const df64 = std.math.cast(i64, df) orelse return error.CorruptMap;
                const tf64 = std.math.cast(i64, tf) orelse return error.CorruptMap;
                self.pending_advance = winner;
                return .{ .key = key, .delta = .{ .documents = df64, .frequency = tf64 } };
            }
            return null;
        }

        /// Yields `disk.Entry` with zigzag-encoded summed delta for `storage/map.zig` writers.
        pub fn next(self: *Iterator) disk.ReadError!?disk.Entry {
            const summed = try self.nextSummed() orelse return null;
            const val = encodeDelta(&self.val_buf, summed.delta);
            return .{ .key = summed.key, .value = val };
        }
    };

    /// Full merged view across all RAM and disk runs, omitting zero-sum entries.
    pub fn iterator(self: TermTable, from: []const u8) Iterator {
        const dcount = if (self.disk_runs) |r| r.maps.len else 0;
        return Iterator.initRuns(self.ram[0..self.ram_len], self.disk_runs, dcount, from, true);
    }

    /// Partial flush view across RAM runs + newest `count` disk runs.
    /// Preserves non-zero negative deltas when older disk runs remain behind `count`.
    pub fn prefixIterator(self: TermTable, from: []const u8, count: usize) Iterator {
        const total_disk = if (self.disk_runs) |r| r.maps.len else 0;
        std.debug.assert(count <= total_disk);
        const drop_zero = count == total_disk;
        return Iterator.initRuns(self.ram[0..self.ram_len], self.disk_runs, count, from, drop_zero);
    }
};

test "term table sums additive runs, merges unique tiers, and rebases in O(1)" {
    const a = std.testing.allocator;
    var tbl: TermTable = .{};
    defer tbl.deinit();

    // Push 10 small runs so size-tiered merge activates.
    for (0..10) |_| {
        var b = MemRun.Builder.init(a);
        defer b.deinit();
        var buf: [20]u8 = undefined;
        try b.add("\x00\x00alpha", encodeDelta(&buf, .{ .documents = 1, .frequency = 2 }));
        try b.add("\x00\x00beta", encodeDelta(&buf, .{ .documents = 1, .frequency = 1 }));
        try tbl.pushOwnedRun(a, try b.finish());
    }
    try std.testing.expect(tbl.ram_len <= 6);
    try std.testing.expectEqual(DeltaPair{ .documents = 10, .frequency = 20 }, try tbl.sum("\x00\x00alpha"));
    try std.testing.expectEqual(DeltaPair{ .documents = 10, .frequency = 10 }, try tbl.sum("\x00\x00beta"));

    // Checkpoint-pinned fork preserves exact suffix for O(1) rebase; subsequent
    // negative deltas do not corrupt old snapshot.
    var old = try tbl.forkPinned();
    defer old.deinitPinned();
    try tbl.addSingle(a, "\x00\x00beta", .{ .documents = -10, .frequency = -10 });
    try std.testing.expectEqual(DeltaPair{ .documents = 0, .frequency = 0 }, try tbl.sum("\x00\x00beta"));
    try std.testing.expectEqual(DeltaPair{ .documents = 10, .frequency = 10 }, try old.sum("\x00\x00beta"));

    // Full iterator drops beta (zero sum) and keeps alpha.
    var it = tbl.iterator("");
    defer it.deinit();
    const first = (try it.nextSummed()).?;
    try std.testing.expectEqualStrings("\x00\x00alpha", first.key);
    try std.testing.expectEqual(@as(i64, 10), first.delta.documents);
    try std.testing.expect((try it.nextSummed()) == null);
    try std.testing.expect(tbl.canRebaseFrom(old));
}

test "ZS-366 TermTable.Iterator.nextSummed preserves >256-byte keys across compressed disk block boundaries" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    // Build two Zstd-compressed (`.compacted`) disk runs with 400-byte keys (> 256B
    // `max_prefix_key_bytes`) and enough entries to cross compressed 16 KiB block boundaries
    // so `advanceBlock()` reallocates/overwrites `decompressed` immediately if eagerly advanced!
    var long_a: [400]u8 = @splat('a');
    long_a[0] = 0;
    long_a[1] = 0;
    var long_b: [400]u8 = @splat('b');
    long_b[0] = 0;
    long_b[1] = 0;

    const bind = disk.Binding{
        .scope = 1,
        .schema = @splat(0x11),
        .content = @splat(0x22),
        .stats = @splat(0x33),
        .cut = 1,
    };
    const makeRun = struct {
        fn run(alloc: A, sio: std.Io, dir: std.Io.Dir, name: []const u8, b_in: disk.Binding, k_a: []const u8, k_b: []const u8, delta: DeltaPair) !*disk.Map {
            var builder = MemRun.Builder.init(alloc);
            defer builder.deinit();
            var vbuf: [20]u8 = undefined;
            const val = encodeDelta(&vbuf, delta);
            try builder.add(k_a, val);
            // Insert filler keys between `long_a` and `long_b` so `long_a` sits at a block boundary!
            for (0..80) |i| {
                var fk: [300]u8 = @splat('a');
                fk[0] = 0;
                fk[1] = 0;
                fk[2] = 'm';
                _ = std.fmt.bufPrint(fk[3..11], "{d:0>8}", .{i}) catch unreachable;
                try builder.add(&fk, val);
            }
            try builder.add(k_b, val);
            const mr = try builder.finish();
            defer mr.release();

            var sizer: disk.Plan.Sizer = .{};
            var pit = mr.iterator("");
            while (pit.next()) |e| try sizer.add(e);
            const plan = try sizer.finish();

            const file = try dir.createFile(sio, name, .{ .read = true, .truncate = true });
            defer file.close(sio);
            var io_buf: [64 * 1024]u8 = undefined;
            var cleanup: ?disk.Cleanup = null;
            return disk.writeMappedInDir(alloc, mr, plan, .lexical_terms, .compacted, b_in, sio, dir, name, file, &io_buf, &cleanup);
        }
    }.run;

    const m1 = try makeRun(a, io, tmp.dir, "t1.map", bind, &long_a, &long_b, .{ .documents = 2, .frequency = 5 });
    errdefer m1.release();
    const m2 = try makeRun(a, io, tmp.dir, "t2.map", bind, &long_a, &long_b, .{ .documents = 3, .frequency = 7 });
    errdefer m2.release();
    const runs = try Runs.create(a, &.{ m1, m2 });
    m1.release();
    m2.release();

    var tbl: TermTable = .{ .disk_runs = runs };
    defer tbl.deinit();
    var it = tbl.iterator("");
    defer it.deinit();

    const first = (try it.nextSummed()).?;
    try std.testing.expectEqualSlices(u8, &long_a, first.key);
    try std.testing.expectEqual(DeltaPair{ .documents = 5, .frequency = 12 }, first.delta);
    var count: usize = 1;
    var saw_b = false;
    while (try it.nextSummed()) |item| {
        count += 1;
        if (std.mem.eql(u8, item.key, &long_b)) {
            saw_b = true;
            try std.testing.expectEqual(DeltaPair{ .documents = 5, .frequency = 12 }, item.delta);
        }
    }
    try std.testing.expect(saw_b);
    try std.testing.expectEqual(@as(usize, 82), count);
}
