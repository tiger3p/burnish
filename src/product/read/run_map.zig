//! Immutable last-write-wins sorted run stack (`MemRun` + `ZSBLK001` `Runs`).
//! Single-responsibility replacement for legacy per-entry `Tree` B-trees and
//! `ReverseIndex`: zero per-key heap `Blob`s, O(1) COW `fork()`, O(1) checkpoint
//! `rebase()`, exact `ram_bytes` tracking, and contiguous `Batch` builders.
const std = @import("std");
const A = std.mem.Allocator;
const byte_order = @import("../storage/byte_order.zig");
const blk = @import("../storage/sorted_block.zig");
const disk = @import("../storage/map.zig");
const Runs = @import("../storage/map_runs.zig").Runs;
const MemRun = @import("mem_run.zig").MemRun;

pub const Error = A.Error || disk.ReadError || error{ TooManyReaders, MapRecordTooLarge, UnrelatedMapBase };
pub const max_ram_runs: usize = 32;

pub const RunMap = struct {
    /// Newest-first immutable prefix-compressed in-memory sorted runs.
    ram: [max_ram_runs]*MemRun = undefined,
    ram_len: usize = 0,
    ram_bytes: usize = 0,
    /// Newest-first immutable `ZSBLK001` mmap'd disk files.
    disk_runs: ?*Runs = null,

    pub fn fromOwnedBacking(runs: *Runs) RunMap {
        return .{ .disk_runs = runs };
    }

    pub fn hasChanges(self: RunMap) bool {
        return self.ram_len != 0;
    }

    pub fn backing(self: RunMap) ?*Runs {
        return self.disk_runs;
    }

    pub fn isEmpty(self: *const RunMap) disk.ReadError!bool {
        var it = self.iterator("");
        defer it.deinit();
        return (try it.next()) == null;
    }

    pub fn fork(self: RunMap) Error!RunMap {
        var out: RunMap = .{ .ram_bytes = self.ram_bytes };
        errdefer out.deinit();
        for (self.ram[0..self.ram_len]) |run| {
            out.ram[out.ram_len] = try run.retain();
            out.ram_len += 1;
        }
        if (self.disk_runs) |b| out.disk_runs = try b.retain();
        return out;
    }

    /// Captures a checkpoint-pinned view so in-memory compaction preserves the
    /// exact captured suffix for O(1) `rebase()` while the checkpoint writes.
    pub fn forkPinned(self: RunMap) Error!RunMap {
        var out: RunMap = .{ .ram_bytes = self.ram_bytes };
        errdefer out.deinitPinned();
        for (self.ram[0..self.ram_len]) |run| {
            out.ram[out.ram_len] = try run.retainCheckpoint();
            out.ram_len += 1;
        }
        if (self.disk_runs) |b| out.disk_runs = try b.retain();
        return out;
    }

    pub fn deinit(self: *RunMap) void {
        for (self.ram[0..self.ram_len]) |run| run.release();
        if (self.disk_runs) |b| b.release();
        self.* = .{};
    }

    pub fn deinitPinned(self: *RunMap) void {
        for (self.ram[0..self.ram_len]) |run| run.releaseCheckpoint();
        if (self.disk_runs) |b| b.release();
        self.* = .{};
    }

    pub fn get(self: *const RunMap, key: []const u8) disk.ReadError!?disk.Value {
        for (self.ram[0..self.ram_len]) |run| {
            if (run.get(key)) |v| return .{ .bytes = v };
        }
        if (self.disk_runs) |runs| return try runs.get(key);
        return null;
    }

    pub fn contains(self: *const RunMap, key: []const u8) disk.ReadError!bool {
        for (self.ram[0..self.ram_len]) |run| {
            if (run.get(key) != null) return true;
        }
        if (self.disk_runs) |runs| return try runs.contains(key);
        return false;
    }

    pub fn pushOwnedRun(self: *RunMap, a: A, run: *MemRun) Error!void {
        if (run.records == 0) {
            run.release();
            return;
        }
        if (self.ram_len == max_ram_runs) {
            const compactable = self.unpinnedPrefix();
            if (compactable >= 2) {
                try self.mergeSmallestPair(a, compactable);
            } else {
                try self.mergeSmallestPair(a, self.ram_len);
            }
        }
        std.mem.copyBackwards(*MemRun, self.ram[1 .. self.ram_len + 1], self.ram[0..self.ram_len]);
        self.ram[0] = run;
        self.ram_len += 1;
        self.ram_bytes +|= run.ramBytes();
        self.maybeCompactRam(a);
    }

    pub fn put(self: *RunMap, a: A, key: []const u8, value: []const u8) Error!void {
        var b = MemRun.Builder.init(a);
        defer b.deinit();
        try b.add(key, value);
        const run = try b.finish();
        errdefer run.release();
        try self.pushOwnedRun(a, run);
    }

    pub fn assign(self: *RunMap, a: A, key: []const u8, value: []const u8) Error!void {
        try self.put(a, key, value);
    }

    /// Read-modify-write helper for small low-frequency tables (`Statistics.fields`,
    /// `Sparse`). `applyFn(ctx, old_bytes) ![]const u8` returns the replacement bytes.
    pub fn update(self: *RunMap, a: A, key: []const u8, ctx: anytype, comptime applyFn: anytype) !void {
        const old = try self.get(key);
        defer if (old) |v| v.deinit();
        const next = try applyFn(ctx, if (old) |v| v.bytes else null);
        try self.put(a, key, next);
    }

    fn unpinnedPrefix(self: *const RunMap) usize {
        var n: usize = 0;
        while (n < self.ram_len and !self.ram[n].isCheckpointPinned()) : (n += 1) {}
        return n;
    }

    fn maybeCompactRam(self: *RunMap, a: A) void {
        if (self.ram_len < 2) return;
        const compactable = self.unpinnedPrefix();
        if (compactable < 2) return;

        // Strict binary-carry geometric tiering (ratio 1x): absorb older runs
        // only while they are <= the accumulated prefix so write amplification
        // stays O(log N) instead of re-merging large runs on every push.
        var merge_count: usize = 1;
        var acc_bytes: usize = self.ram[0].byteLen();
        while (merge_count < compactable) : (merge_count += 1) {
            const next_bytes = self.ram[merge_count].byteLen();
            if (next_bytes > acc_bytes) break;
            acc_bytes +|= next_bytes;
        }
        if (merge_count < 2) return;
        self.mergeRamPrefix(a, merge_count) catch {};
    }

    fn mergeSmallestPair(self: *RunMap, a: A, limit: usize) Error!void {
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
        var iter = Iterator.initRuns(self.ram[best .. best + 2], null, 0, "");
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
        self.recomputeRamBytes();
    }

    fn mergeRamPrefix(self: *RunMap, a: A, count: usize) Error!void {
        std.debug.assert(count >= 2 and count <= self.ram_len);
        var iter = Iterator.initRuns(self.ram[0..count], null, 0, "");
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
        self.recomputeRamBytes();
    }

    fn recomputeRamBytes(self: *RunMap) void {
        var total: usize = 0;
        for (self.ram[0..self.ram_len]) |run| total +|= run.ramBytes();
        self.ram_bytes = total;
    }

    pub fn canRebaseFrom(self: RunMap, captured: RunMap) bool {
        return self.disk_runs == captured.disk_runs;
    }

    fn hasExactSuffix(self: RunMap, captured: RunMap) bool {
        if (captured.ram_len > self.ram_len) return false;
        const newer = self.ram_len - captured.ram_len;
        for (0..captured.ram_len) |i| {
            if (self.ram[newer + i] != captured.ram[i]) return false;
        }
        return true;
    }

    pub fn rebase(self: RunMap, captured: RunMap, new_backing: *Runs) Error!RunMap {
        if (self.disk_runs != captured.disk_runs) return error.UnrelatedMapBase;
        var out = RunMap{ .disk_runs = try new_backing.retain() };
        errdefer out.deinit();
        // Fast path: when captured suffix is intact (normal checkpoint flow),
        // retain only strictly newer post-cut runs in O(1). If `self` already
        // compacted runs before `captured` was pinned, keep `self.ram` on top
        // of `new_backing` (exact last-write-wins semantics).
        const keep = if (self.hasExactSuffix(captured)) self.ram_len - captured.ram_len else self.ram_len;
        for (0..keep) |i| {
            out.ram[out.ram_len] = try self.ram[i].retain();
            out.ram_bytes +|= out.ram[out.ram_len].ramBytes();
            out.ram_len += 1;
        }
        return out;
    }

    /// Reusable cursor-hinted lookup over one immutable `RunMap` (for query scans).
    pub const Search = struct {
        map: RunMap,
        disk_search: ?Runs.Search = null,

        pub fn init(map: RunMap) Search {
            return .{
                .map = map,
                .disk_search = if (map.disk_runs) |runs| Runs.Search.init(runs) else null,
            };
        }

        pub fn deinit(self: *Search) void {
            if (self.disk_search) |*ds| ds.deinit();
            self.disk_search = null;
        }

        pub const Hit = struct {
            bytes: []const u8,
            /// `true` when `bytes` points into `disk_search`'s reusable scratch buffer
            /// (must be copied if retained across subsequent lookups); `false` for immutable `MemRun`.
            ephemeral: bool,
        };

        pub fn getTagged(self: *Search, key: []const u8) disk.ReadError!?Hit {
            for (self.map.ram[0..self.map.ram_len]) |run| {
                if (run.get(key)) |v| return .{ .bytes = v, .ephemeral = false };
            }
            if (self.disk_search) |*ds| {
                if (try ds.get(key)) |v| return .{ .bytes = v, .ephemeral = true };
            }
            return null;
        }

        pub fn get(self: *Search, key: []const u8) disk.ReadError!?[]const u8 {
            return if (try self.getTagged(key)) |h| h.bytes else null;
        }
    };

    /// Contiguous staging buffer that accumulates writes without per-key heap
    /// allocations, supports optional O(1) read-your-own-writes lookup, and
    /// flushes into ONE flat sorted `*MemRun`.
    pub const Batch = struct {
        const Entry = struct {
            k_off: u32,
            k_len: u32,
            v_off: u32,
            v_len: u32,
            seq: u32,
        };

        const HashCtx = struct {
            keys: []const u8,
            entries: []const Entry,

            pub fn hash(self: @This(), idx: u32) u64 {
                const e = self.entries[idx];
                return std.hash.Wyhash.hash(0x9e3779b97f4a7c15, self.keys[e.k_off..][0..e.k_len]);
            }
            pub fn eql(self: @This(), a_: u32, b_: u32) bool {
                const ea = self.entries[a_];
                const eb = self.entries[b_];
                return std.mem.eql(u8, self.keys[ea.k_off..][0..ea.k_len], self.keys[eb.k_off..][0..eb.k_len]);
            }
        };

        const KeyAdapter = struct {
            keys: []const u8,
            entries: []const Entry,

            pub fn hash(_: @This(), key: []const u8) u64 {
                return std.hash.Wyhash.hash(0x9e3779b97f4a7c15, key);
            }
            pub fn eql(self: @This(), key: []const u8, idx: u32) bool {
                const e = self.entries[idx];
                return std.mem.eql(u8, key, self.keys[e.k_off..][0..e.k_len]);
            }
        };

        key_bytes: std.ArrayList(u8) = .empty,
        val_bytes: std.ArrayList(u8) = .empty,
        entries: std.ArrayList(Entry) = .empty,
        /// Maps unique keys to their latest entry index in `entries` when `indexed == true`.
        latest: std.HashMapUnmanaged(u32, void, HashCtx, 80) = .empty,
        indexed: bool = false,

        pub fn initIndexed() Batch {
            return .{ .indexed = true };
        }

        pub fn deinit(self: *Batch, a: A) void {
            self.latest.deinit(a);
            self.entries.deinit(a);
            self.val_bytes.deinit(a);
            self.key_bytes.deinit(a);
        }

        pub fn clearRetainingCapacity(self: *Batch) void {
            self.latest.clearRetainingCapacity();
            self.entries.clearRetainingCapacity();
            self.val_bytes.clearRetainingCapacity();
            self.key_bytes.clearRetainingCapacity();
        }

        pub fn byteLen(self: *const Batch) usize {
            return self.key_bytes.items.len + self.val_bytes.items.len + self.entries.items.len * @sizeOf(Entry);
        }

        pub fn get(self: *const Batch, key: []const u8) ?[]const u8 {
            std.debug.assert(self.indexed);
            if (self.latest.count() == 0) return null;
            const adapter = KeyAdapter{ .keys = self.key_bytes.items, .entries = self.entries.items };
            const idx = self.latest.getKeyAdapted(key, adapter) orelse return null;
            const e = self.entries.items[idx];
            return self.val_bytes.items[e.v_off..][0..e.v_len];
        }

        pub fn append(self: *Batch, a: A, key: []const u8, value: []const u8) !void {
            const k_off = std.math.cast(u32, self.key_bytes.items.len) orelse return error.MapRecordTooLarge;
            const k_len = std.math.cast(u32, key.len) orelse return error.MapRecordTooLarge;
            const v_off = std.math.cast(u32, self.val_bytes.items.len) orelse return error.MapRecordTooLarge;
            const v_len = std.math.cast(u32, value.len) orelse return error.MapRecordTooLarge;
            const seq = std.math.cast(u32, self.entries.items.len) orelse return error.MapRecordTooLarge;

            try self.entries.ensureUnusedCapacity(a, 1);
            try self.key_bytes.ensureUnusedCapacity(a, key.len);
            try self.val_bytes.ensureUnusedCapacity(a, value.len);
            if (self.indexed) {
                const ctx = HashCtx{ .keys = self.key_bytes.items, .entries = self.entries.items };
                try self.latest.ensureUnusedCapacityContext(a, 1, ctx);
            }

            self.key_bytes.appendSliceAssumeCapacity(key);
            self.val_bytes.appendSliceAssumeCapacity(value);
            self.entries.appendAssumeCapacity(.{
                .k_off = k_off,
                .k_len = k_len,
                .v_off = v_off,
                .v_len = v_len,
                .seq = seq,
            });

            if (self.indexed) {
                const ctx = HashCtx{ .keys = self.key_bytes.items, .entries = self.entries.items };
                const slot = self.latest.getOrPutAssumeCapacityContext(seq, ctx);
                slot.key_ptr.* = seq;
            }
        }

        /// Sorts pending entries once and packs them into one immutable `*MemRun`.
        /// On OOM, all buffered entries stay intact so callers can spill and retry.
        pub fn flushInto(self: *Batch, map: *RunMap, a: A) !void {
            if (self.entries.items.len == 0) return;
            const kbuf = self.key_bytes.items;
            const vbuf = self.val_bytes.items;
            var builder = MemRun.Builder.init(a);
            defer builder.deinit();

            if (self.indexed) {
                const unique_count = self.latest.count();
                const indices = try a.alloc(u32, unique_count);
                defer a.free(indices);
                var it = self.latest.keyIterator();
                var n: usize = 0;
                while (it.next()) |k| : (n += 1) indices[n] = k.*;
                const Ctx = struct { keys: []const u8, entries: []const Entry };
                std.sort.pdq(u32, indices, Ctx{ .keys = kbuf, .entries = self.entries.items }, struct {
                    fn less(ctx: Ctx, l: u32, r: u32) bool {
                        const el = ctx.entries[l];
                        const er = ctx.entries[r];
                        return byte_order.order(ctx.keys[el.k_off..][0..el.k_len], ctx.keys[er.k_off..][0..er.k_len]) == .lt;
                    }
                }.less);
                for (indices) |idx| {
                    const e = self.entries.items[idx];
                    try builder.add(kbuf[e.k_off..][0..e.k_len], vbuf[e.v_off..][0..e.v_len]);
                }
            } else {
                const items = self.entries.items;
                std.sort.pdq(Entry, items, kbuf, struct {
                    fn less(buf: []const u8, l: Entry, r: Entry) bool {
                        const ord = byte_order.order(buf[l.k_off..][0..l.k_len], buf[r.k_off..][0..r.k_len]);
                        return if (ord == .eq) l.seq < r.seq else ord == .lt;
                    }
                }.less);
                var i: usize = 0;
                while (i < items.len) {
                    var last = i;
                    const key = kbuf[items[last].k_off..][0..items[last].k_len];
                    while (last + 1 < items.len and std.mem.eql(u8, key, kbuf[items[last + 1].k_off..][0..items[last + 1].k_len])) {
                        last += 1;
                    }
                    const e = items[last];
                    try builder.add(key, vbuf[e.v_off..][0..e.v_len]);
                    i = last + 1;
                }
            }

            const run = try builder.finish();
            errdefer run.release();
            try map.pushOwnedRun(a, run);
            self.clearRetainingCapacity();
        }
    };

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
        current_key: [blk.max_prefix_key_bytes]u8 = undefined,
        source_count: usize = 0,
        heap_len: usize = 0,
        initialized: bool = false,
        pending_advance: ?u8 = null,

        pub fn deinit(self: *Iterator) void {
            for (0..self.source_count) |i| self.sources[i].deinit();
            self.source_count = 0;
            self.heap_len = 0;
            self.pending_advance = null;
        }

        fn initRuns(ram_slice: []const *MemRun, disk_runs: ?*Runs, disk_count: usize, from: []const u8) Iterator {
            var out = Iterator{};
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

        pub fn next(self: *Iterator) disk.ReadError!?blk.Entry {
            if (self.source_count == 0) return null;
            if (self.source_count == 1) return try self.sources[0].next();
            if (!self.initialized) {
                for (0..self.source_count) |i| {
                    self.pending[i] = try self.sources[i].next();
                    if (self.pending[i] != null) self.push(@intCast(i));
                }
                self.initialized = true;
            } else if (self.pending_advance) |idx| {
                self.pending_advance = null;
                self.pending[idx] = try self.sources[idx].next();
                if (self.pending[idx] != null) self.push(idx);
            }
            if (self.heap_len == 0) return null;
            const winner = self.pop();
            var value = self.pending[winner].?;
            if (value.key.len <= blk.max_prefix_key_bytes) {
                @memcpy(self.current_key[0..value.key.len], value.key);
                value.key = self.current_key[0..value.key.len];
            }
            while (self.heap_len != 0 and std.mem.eql(u8, value.key, self.pending[self.heap[0]].?.key)) {
                const idx = self.pop();
                self.pending[idx] = try self.sources[idx].next();
                if (self.pending[idx] != null) self.push(idx);
            }
            self.pending_advance = winner;
            return value;
        }
    };

    pub fn iterator(self: RunMap, from: []const u8) Iterator {
        const dcount = if (self.disk_runs) |r| r.maps.len else 0;
        return Iterator.initRuns(self.ram[0..self.ram_len], self.disk_runs, dcount, from);
    }

    pub fn prefixIterator(self: RunMap, from: []const u8, count: usize) Iterator {
        const total_disk = if (self.disk_runs) |r| r.maps.len else 0;
        std.debug.assert(count <= total_disk);
        return Iterator.initRuns(self.ram[0..self.ram_len], self.disk_runs, count, from);
    }

    /// Iterates only resident RAM runs (ignoring disk runs), used by address
    /// relocation after O(1) checkpoint rebase.
    pub fn ramIterator(self: RunMap, from: []const u8) Iterator {
        return Iterator.initRuns(self.ram[0..self.ram_len], null, 0, from);
    }
};

test "run map shadows older runs, compacts across normal snapshots, and preserves pinned checkpoints" {
    const a = std.testing.allocator;
    var map: RunMap = .{};
    defer map.deinit();

    var batch = RunMap.Batch.initIndexed();
    defer batch.deinit(a);
    try batch.append(a, "b", "1");
    try batch.append(a, "a", "old");
    try batch.append(a, "a", "new");
    try std.testing.expectEqualStrings("new", batch.get("a").?);
    try batch.flushInto(&map, a);

    // Normal snapshot fork does NOT block RAM compaction.
    var snap = try map.fork();
    defer snap.deinit();
    for (0..8) |i| {
        var kbuf: [8]u8 = undefined;
        const k = std.fmt.bufPrint(&kbuf, "k{d}", .{i}) catch unreachable;
        try map.put(a, k, "v");
    }
    try std.testing.expect(map.ram_len <= 6);
    const g1 = (try snap.get("a")).?;
    defer g1.deinit();
    try std.testing.expectEqualStrings("new", g1.bytes);
    try std.testing.expect((try snap.get("k0")) == null);

    // Checkpoint-pinned fork preserves exact suffix for O(1) rebase.
    var pinned = try map.forkPinned();
    defer pinned.deinitPinned();
    try map.put(a, "z", "after-cut");
    try std.testing.expect(map.canRebaseFrom(pinned));
    const g2 = (try map.get("z")).?;
    defer g2.deinit();
    try std.testing.expectEqualStrings("after-cut", g2.bytes);
    try std.testing.expect((try pinned.get("z")) == null);
}
