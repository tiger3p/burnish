//! Flat immutable refcounted in-memory sorted run using `sorted_block.zig`.
//! Replaces per-key heap `Blob`s and B-tree nodes for all read indexes
//! (`RunMap` and `TermTable`). One single contiguous allocation per run;
//! `retain`/`release` provide O(1) COW snapshot sharing.
const std = @import("std");
const A = std.mem.Allocator;
const byte_order = @import("../storage/byte_order.zig");
const blk = @import("../storage/sorted_block.zig");

pub const Entry = blk.Entry;

pub const MemRun = struct {
    allocator: A,
    references: std.atomic.Value(usize) = .init(1),
    /// Active physical checkpoint pins. Normal published `Generation` snapshots
    /// increment only `references`, letting RAM compaction coalesce cohorts
    /// freely while still protecting any in-flight checkpoint's O(1) rebase.
    checkpoint_pins: std.atomic.Value(usize) = .init(0),
    records: u64,
    num_blocks: u32,
    index_offset: usize,
    offsets_offset: usize,
    /// Single contiguous backing slice:
    ///   [block_len: u32][block_bytes]...  (0 .. index_offset)
    ///   [block_offset: u32][fkey_len: u32][fkey]... (index_offset .. offsets_offset)
    ///   [rel_idx_offset: u32] * num_blocks (offsets_offset .. data.len)
    data: []u8,

    pub fn retain(self: *MemRun) error{TooManyReaders}!*MemRun {
        var old = self.references.load(.monotonic);
        while (true) {
            if (old == std.math.maxInt(usize)) return error.TooManyReaders;
            if (self.references.cmpxchgWeak(old, old + 1, .monotonic, .monotonic)) |actual| old = actual else return self;
        }
    }

    pub fn retainCheckpoint(self: *MemRun) error{TooManyReaders}!*MemRun {
        _ = try self.retain();
        _ = self.checkpoint_pins.fetchAdd(1, .acq_rel);
        return self;
    }

    pub fn releaseCheckpoint(self: *MemRun) void {
        const old = self.checkpoint_pins.fetchSub(1, .acq_rel);
        std.debug.assert(old != 0);
        self.release();
    }

    pub fn isCheckpointPinned(self: *const MemRun) bool {
        return self.checkpoint_pins.load(.acquire) != 0;
    }

    pub fn release(self: *MemRun) void {
        const old = self.references.fetchSub(1, .acq_rel);
        std.debug.assert(old != 0);
        if (old != 1) return;
        std.debug.assert(self.checkpoint_pins.load(.acquire) == 0);
        const a = self.allocator;
        a.free(self.data);
        a.destroy(self);
    }

    pub fn byteLen(self: *const MemRun) usize {
        return self.data.len;
    }

    pub fn ramBytes(self: *const MemRun) usize {
        return @sizeOf(MemRun) + self.data.len;
    }

    const IndexEntry = struct {
        block_offset: usize,
        first_key: []const u8,
    };

    inline fn indexEntry(self: *const MemRun, idx: usize) IndexEntry {
        const rel: usize = std.mem.readInt(u32, self.data[self.offsets_offset + idx * 4 ..][0..4], .little);
        const pos = self.index_offset + rel;
        const block_off: usize = std.mem.readInt(u32, self.data[pos..][0..4], .little);
        const fkey_len: usize = std.mem.readInt(u32, self.data[pos + 4 ..][0..4], .little);
        return .{ .block_offset = block_off, .first_key = self.data[pos + 8 ..][0..fkey_len] };
    }

    inline fn blockSlice(self: *const MemRun, block_offset: usize) []const u8 {
        const blen: usize = std.mem.readInt(u32, self.data[block_offset..][0..4], .little);
        return self.data[block_offset + 4 ..][0..blen];
    }

    fn findBlock(self: *const MemRun, key: []const u8) ?usize {
        if (self.num_blocks == 0) return null;
        if (byte_order.order(key, self.indexEntry(0).first_key) == .lt) return null;
        var lo: usize = 0;
        var hi: usize = self.num_blocks - 1;
        while (lo < hi) {
            const mid = lo + (hi - lo + 1) / 2;
            if (byte_order.order(self.indexEntry(mid).first_key, key) != .gt) lo = mid else hi = mid - 1;
        }
        return lo;
    }

    pub fn get(self: *const MemRun, key: []const u8) ?[]const u8 {
        const bidx = self.findBlock(key) orelse return null;
        const slice = self.blockSlice(self.indexEntry(bidx).block_offset);
        return blk.get(slice, key) catch unreachable;
    }

    pub const Iterator = struct {
        run: ?*const MemRun = null,
        block_idx: usize = 0,
        block_iter: blk.BlockIterator = .{},

        fn advanceBlock(self: *Iterator) void {
            const run = self.run orelse return;
            self.block_idx += 1;
            if (self.block_idx >= run.num_blocks) {
                self.run = null;
                return;
            }
            const slice = run.blockSlice(run.indexEntry(self.block_idx).block_offset);
            self.block_iter = blk.BlockIterator.initStart(slice) catch unreachable;
        }

        pub fn next(self: *Iterator) ?Entry {
            if (self.run == null) return null;
            if (self.block_iter.next() catch unreachable) |entry| return entry;
            self.advanceBlock();
            if (self.run == null) return null;
            return self.block_iter.next() catch unreachable;
        }
    };

    pub fn iterator(self: *const MemRun, from: []const u8) Iterator {
        if (self.num_blocks == 0) return .{};
        if (from.len == 0) {
            const slice = self.blockSlice(self.indexEntry(0).block_offset);
            return .{ .run = self, .block_idx = 0, .block_iter = blk.BlockIterator.initStart(slice) catch unreachable };
        }
        const bidx = self.findBlock(from) orelse {
            const slice = self.blockSlice(self.indexEntry(0).block_offset);
            return .{ .run = self, .block_idx = 0, .block_iter = blk.BlockIterator.initStart(slice) catch unreachable };
        };
        const slice = self.blockSlice(self.indexEntry(bidx).block_offset);
        var out = Iterator{ .run = self, .block_idx = bidx, .block_iter = blk.BlockIterator.seek(slice, from) catch unreachable };
        if (out.block_iter.pos >= out.block_iter.entries_end) out.advanceBlock();
        return out;
    }

    /// Streams strictly sorted `(key, value)` pairs into one immutable flat `MemRun`.
    pub const Builder = struct {
        allocator: A,
        body: std.ArrayList(u8) = .empty,
        index_data: std.ArrayList(u8) = .empty,
        index_offsets: std.ArrayList(u32) = .empty,
        block_buf: [blk.target_block_bytes]u8 = undefined,
        block_used: usize = 0,
        restarts: [blk.max_restarts_per_block]u32 = undefined,
        state: blk.BlockState = .{},
        first_key_buf: [blk.max_prefix_key_bytes]u8 = undefined,
        first_key_len: usize = 0,
        first_key_in_buf: bool = false,
        records: u64 = 0,

        pub fn init(a: A) Builder {
            return .{ .allocator = a };
        }

        pub fn deinit(self: *Builder) void {
            self.body.deinit(self.allocator);
            self.index_data.deinit(self.allocator);
            self.index_offsets.deinit(self.allocator);
        }

        fn pushIndex(self: *Builder, block_off: usize, fkey: []const u8) !void {
            const off_u32 = std.math.cast(u32, block_off) orelse return error.OutOfMemory;
            const rel = std.math.cast(u32, self.index_data.items.len) orelse return error.OutOfMemory;
            const klen = std.math.cast(u32, fkey.len) orelse return error.OutOfMemory;
            try self.index_offsets.append(self.allocator, rel);
            try self.index_data.ensureUnusedCapacity(self.allocator, 8 + fkey.len);
            var hdr: [8]u8 = undefined;
            std.mem.writeInt(u32, hdr[0..4], off_u32, .little);
            std.mem.writeInt(u32, hdr[4..8], klen, .little);
            self.index_data.appendSliceAssumeCapacity(&hdr);
            self.index_data.appendSliceAssumeCapacity(fkey);
        }

        fn flushBlock(self: *Builder) !void {
            const block_off = self.body.items.len;
            if (self.first_key_in_buf) {
                try self.pushIndex(block_off, self.first_key_buf[0..self.first_key_len]);
                self.first_key_in_buf = false;
            }
            const blen = self.state.finishedBytes();
            try self.body.ensureUnusedCapacity(self.allocator, 4 + blen);
            var len_bytes: [4]u8 = undefined;
            std.mem.writeInt(u32, &len_bytes, @intCast(blen), .little);
            self.body.appendSliceAssumeCapacity(&len_bytes);
            self.body.appendSliceAssumeCapacity(self.block_buf[0..self.block_used]);
            for (self.restarts[0..self.state.restarts]) |off| {
                var rb: [4]u8 = undefined;
                std.mem.writeInt(u32, &rb, off, .little);
                self.body.appendSliceAssumeCapacity(&rb);
            }
            var nb: [4]u8 = undefined;
            std.mem.writeInt(u32, &nb, @intCast(self.state.restarts), .little);
            self.body.appendSliceAssumeCapacity(&nb);
            self.block_used = 0;
            self.state.reset();
        }

        pub fn add(self: *Builder, key: []const u8, value: []const u8) !void {
            const decision = try self.state.decide(key, value.len);
            if (decision.split_first) try self.flushBlock();

            if (self.state.entries == 0) {
                if (decision.entry_bytes + 8 > blk.target_block_bytes) {
                    const block_off = self.body.items.len;
                    try self.pushIndex(block_off, key);
                    const blen = std.math.cast(u32, decision.entry_bytes + 8) orelse return error.OutOfMemory;
                    try self.body.ensureUnusedCapacity(self.allocator, 4 + blen);
                    var len_bytes: [4]u8 = undefined;
                    std.mem.writeInt(u32, &len_bytes, blen, .little);
                    self.body.appendSliceAssumeCapacity(&len_bytes);
                    var ehdr: [15]u8 = undefined;
                    var n: usize = 0;
                    n += blk.encodeVarint(ehdr[n..], 0);
                    n += blk.encodeVarint(ehdr[n..], @intCast(key.len));
                    n += blk.encodeVarint(ehdr[n..], @intCast(value.len));
                    self.body.appendSliceAssumeCapacity(ehdr[0..n]);
                    self.body.appendSliceAssumeCapacity(key);
                    self.body.appendSliceAssumeCapacity(value);
                    var tail: [8]u8 = undefined;
                    std.mem.writeInt(u32, tail[0..4], 0, .little);
                    std.mem.writeInt(u32, tail[4..8], 1, .little);
                    self.body.appendSliceAssumeCapacity(&tail);
                    self.records += 1;
                    return;
                }
                if (key.len <= blk.max_prefix_key_bytes) {
                    @memcpy(self.first_key_buf[0..key.len], key);
                    self.first_key_len = key.len;
                    self.first_key_in_buf = true;
                } else {
                    try self.pushIndex(self.body.items.len, key);
                    self.first_key_in_buf = false;
                }
            }

            if (decision.is_restart) self.restarts[self.state.restarts] = @intCast(self.block_used);
            var n = self.block_used;
            n += blk.encodeVarint(self.block_buf[n..], decision.shared);
            n += blk.encodeVarint(self.block_buf[n..], decision.unshared);
            n += blk.encodeVarint(self.block_buf[n..], @intCast(value.len));
            @memcpy(self.block_buf[n..][0..decision.unshared], key[decision.shared..]);
            n += decision.unshared;
            @memcpy(self.block_buf[n..][0..value.len], value);
            n += value.len;
            self.block_used = n;
            self.state.record(key, decision);
            self.records += 1;
        }

        pub fn finish(self: *Builder) !*MemRun {
            if (self.state.entries > 0) try self.flushBlock();
            const index_offset = self.body.items.len;
            const offsets_offset = index_offset + self.index_data.items.len;
            const offsets_bytes = self.index_offsets.items.len * 4;
            // Append index + offsets directly onto `self.body` and take ownership
            // without allocating a second full-sized copy of the payload.
            try self.body.ensureUnusedCapacity(self.allocator, self.index_data.items.len + offsets_bytes);
            self.body.appendSliceAssumeCapacity(self.index_data.items);
            for (self.index_offsets.items) |off| {
                var b: [4]u8 = undefined;
                std.mem.writeInt(u32, &b, off, .little);
                self.body.appendSliceAssumeCapacity(&b);
            }
            const data = try self.body.toOwnedSlice(self.allocator);
            errdefer self.allocator.free(data);
            const run = try self.allocator.create(MemRun);
            run.* = .{
                .allocator = self.allocator,
                .records = self.records,
                .num_blocks = @intCast(self.index_offsets.items.len),
                .index_offset = index_offset,
                .offsets_offset = offsets_offset,
                .data = data,
            };
            return run;
        }
    };
};

test "mem run packs multiple blocks with prefix compression and supports lookup and seek" {
    const a = std.testing.allocator;
    var b = MemRun.Builder.init(a);
    defer b.deinit();
    var kbuf: [64]u8 = undefined;
    var vbuf: [16]u8 = undefined;
    for (0..2000) |i| {
        const k = std.fmt.bufPrint(&kbuf, "field00/term-prefix-{d:0>6}", .{i}) catch unreachable;
        const v = std.fmt.bufPrint(&vbuf, "v{d}", .{i}) catch unreachable;
        try b.add(k, v);
    }
    const run = try b.finish();
    defer run.release();
    try std.testing.expectEqual(@as(u64, 2000), run.records);
    try std.testing.expect(run.num_blocks >= 2);
    // Prefix compression should make 2000 entries (~60 KiB uncompressed) fit in < 25 KiB.
    try std.testing.expect(run.byteLen() < 25000);

    for (0..2000) |i| {
        const k = std.fmt.bufPrint(&kbuf, "field00/term-prefix-{d:0>6}", .{i}) catch unreachable;
        const v = std.fmt.bufPrint(&vbuf, "v{d}", .{i}) catch unreachable;
        try std.testing.expectEqualStrings(v, run.get(k).?);
    }
    try std.testing.expect(run.get("field00/term-prefix-999999") == null);
    try std.testing.expect(run.get("aaa") == null);

    var it = run.iterator("field00/term-prefix-001500");
    var seen: usize = 0;
    while (it.next()) |e| : (seen += 1) {
        const k = std.fmt.bufPrint(&kbuf, "field00/term-prefix-{d:0>6}", .{1500 + seen}) catch unreachable;
        try std.testing.expectEqualStrings(k, e.key);
    }
    try std.testing.expectEqual(@as(usize, 500), seen);
}
