//! Prefix-compressed sorted key-value block codec (RocksDB BlockBuilder model).
//! Shared by immutable on-disk `ZSBLK001` map files and flat in-memory `MemRun`s.
//!
//! Invariant: entries with `key.len > max_prefix_key_bytes` (or immediately
//! following one) always force a restart point (`shared == 0`), so:
//! - Every `shared == 0` key lives verbatim in the backing slice (zero-copy).
//! - Every `shared > 0` key has total length `<= max_prefix_key_bytes` and
//!   reconstructs into a fixed inline buffer with zero heap allocation.
//! - Every value slice ALWAYS borrows the backing slice zero-copy.
const std = @import("std");
const byte_order = @import("byte_order.zig");

pub const target_block_bytes: usize = 16384;
pub const restart_interval: u32 = 16;
pub const max_restarts_per_block: usize = 1024;
pub const max_prefix_key_bytes: usize = 256;

pub const Entry = struct {
    key: []const u8,
    value: []const u8,
};

pub const BlockError = error{CorruptMap};

pub inline fn varintLen(v: u32) usize {
    var x = v;
    var n: usize = 1;
    while (x >= 0x80) : (n += 1) x >>= 7;
    return n;
}

pub inline fn encodeVarint(dst: []u8, v: u32) usize {
    var x = v;
    var i: usize = 0;
    while (x >= 0x80) : (i += 1) {
        dst[i] = @as(u8, @truncate(x)) | 0x80;
        x >>= 7;
    }
    dst[i] = @truncate(x);
    return i + 1;
}

pub inline fn decodeVarint(bytes: []const u8, at: *usize) BlockError!u32 {
    var result: u32 = 0;
    var shift: u5 = 0;
    var i: usize = 0;
    while (i < 5) : (i += 1) {
        if (at.* >= bytes.len) return error.CorruptMap;
        const b = bytes[at.*];
        at.* += 1;
        if (i == 4 and (b & 0xf0) != 0) return error.CorruptMap;
        result |= @as(u32, b & 0x7f) << shift;
        if ((b & 0x80) == 0) return result;
        shift += 7;
    }
    return error.CorruptMap;
}

pub inline fn commonPrefix(a: []const u8, b: []const u8) usize {
    const n = @min(a.len, b.len);
    return std.mem.findDiff(u8, a[0..n], b[0..n]) orelse n;
}

/// Exact deterministic block-packing state machine shared by Sizer, disk writer,
/// and MemRun builder so planned byte sizes always match emitted bytes 1:1.
pub const BlockState = struct {
    entries: u32 = 0,
    since_restart: u32 = 0,
    restarts: usize = 0,
    entries_bytes: usize = 0,
    last_key_buf: [max_prefix_key_bytes]u8 = undefined,
    last_key_len: u16 = 0,
    last_key_large: bool = false,

    pub const Decision = struct {
        split_first: bool,
        is_restart: bool,
        shared: u32,
        unshared: u32,
        entry_bytes: usize,
    };

    pub fn decide(self: *const BlockState, key: []const u8, value_len: usize) error{MapRecordTooLarge}!Decision {
        const key_len = std.math.cast(u32, key.len) orelse return error.MapRecordTooLarge;
        const val_len = std.math.cast(u32, value_len) orelse return error.MapRecordTooLarge;
        const key_large = key.len > max_prefix_key_bytes;

        if (self.entries == 0) {
            const eb = try entryWireBytes(0, key_len, val_len);
            return .{ .split_first = false, .is_restart = true, .shared = 0, .unshared = key_len, .entry_bytes = eb };
        }

        const is_restart = self.since_restart >= restart_interval or key_large or self.last_key_large;
        const shared: u32 = if (is_restart) 0 else @intCast(commonPrefix(self.last_key_buf[0..self.last_key_len], key));
        const unshared: u32 = key_len - shared;
        const eb = try entryWireBytes(shared, unshared, val_len);
        const next_restarts = self.restarts + @intFromBool(is_restart);
        const projected = self.entries_bytes +| eb +| next_restarts * 4 +| 4;
        if (projected > target_block_bytes or next_restarts > max_restarts_per_block) {
            const fresh_eb = try entryWireBytes(0, key_len, val_len);
            return .{ .split_first = true, .is_restart = true, .shared = 0, .unshared = key_len, .entry_bytes = fresh_eb };
        }
        return .{ .split_first = false, .is_restart = is_restart, .shared = shared, .unshared = unshared, .entry_bytes = eb };
    }

    pub fn finishedBytes(self: *const BlockState) usize {
        std.debug.assert(self.entries > 0);
        return self.entries_bytes + self.restarts * 4 + 4;
    }

    pub fn reset(self: *BlockState) void {
        self.entries = 0;
        self.since_restart = 0;
        self.restarts = 0;
        self.entries_bytes = 0;
        self.last_key_len = 0;
        self.last_key_large = false;
    }

    pub fn record(self: *BlockState, key: []const u8, decision: Decision) void {
        if (decision.is_restart) {
            self.restarts += 1;
            self.since_restart = 1;
        } else {
            self.since_restart += 1;
        }
        self.entries += 1;
        self.entries_bytes += decision.entry_bytes;
        if (key.len <= max_prefix_key_bytes) {
            @memcpy(self.last_key_buf[0..key.len], key);
            self.last_key_len = @intCast(key.len);
            self.last_key_large = false;
        } else {
            self.last_key_len = 0;
            self.last_key_large = true;
        }
    }
};

pub fn entryWireBytes(shared: u32, unshared: u32, val_len: u32) error{MapRecordTooLarge}!usize {
    const header = varintLen(shared) + varintLen(unshared) + varintLen(val_len);
    const payload = std.math.add(usize, unshared, val_len) catch return error.MapRecordTooLarge;
    return std.math.add(usize, header, payload) catch return error.MapRecordTooLarge;
}

/// Decodes raw block header/footer geometry: returns `[entries_end, num_restarts]`.
pub inline fn blockMeta(block: []const u8) BlockError!struct { entries_end: usize, num_restarts: usize } {
    if (block.len < 8) return error.CorruptMap;
    const num_restarts: usize = std.mem.readInt(u32, block[block.len - 4 ..][0..4], .little);
    if (num_restarts == 0) return error.CorruptMap;
    const trailer = std.math.mul(usize, num_restarts, 4) catch return error.CorruptMap;
    if (trailer + 4 > block.len) return error.CorruptMap;
    return .{ .entries_end = block.len - trailer - 4, .num_restarts = num_restarts };
}

inline fn restartOffset(block: []const u8, entries_end: usize, index: usize) usize {
    return std.mem.readInt(u32, block[entries_end + index * 4 ..][0..4], .little);
}

const RawEntry = struct {
    shared: u32,
    key_suffix: []const u8,
    value: []const u8,
    next_at: usize,
};

inline fn decodeEntry(block: []const u8, entries_end: usize, at: usize) BlockError!RawEntry {
    var pos = at;
    const shared = try decodeVarint(block[0..entries_end], &pos);
    const unshared = try decodeVarint(block[0..entries_end], &pos);
    const val_len = try decodeVarint(block[0..entries_end], &pos);
    const needed = std.math.add(usize, unshared, val_len) catch return error.CorruptMap;
    if (needed > entries_end - pos) return error.CorruptMap;
    const key_suffix = block[pos..][0..unshared];
    const value = block[pos + unshared ..][0..val_len];
    return .{ .shared = shared, .key_suffix = key_suffix, .value = value, .next_at = pos + needed };
}

/// Zero-allocation point lookup inside one prefix-compressed block.
/// Returns a zero-copy value slice borrowing `block`.
pub fn get(block: []const u8, target: []const u8) BlockError!?[]const u8 {
    const meta = try blockMeta(block);
    const entries_end = meta.entries_end;
    const num_restarts = meta.num_restarts;

    // Binary search restarts for the largest restart index whose key <= target.
    var lo: usize = 0;
    var hi: usize = num_restarts - 1;
    while (lo < hi) {
        const mid = lo + (hi - lo + 1) / 2;
        const off = restartOffset(block, entries_end, mid);
        if (off >= entries_end) return error.CorruptMap;
        const e = try decodeEntry(block, entries_end, off);
        if (e.shared != 0) return error.CorruptMap;
        switch (byte_order.order(e.key_suffix, target)) {
            .lt => lo = mid,
            .eq => return e.value,
            .gt => hi = mid - 1,
        }
    }

    const start_off = restartOffset(block, entries_end, lo);
    if (start_off >= entries_end) return error.CorruptMap;
    const limit_off = if (lo + 1 < num_restarts) blk: {
        const next_off = restartOffset(block, entries_end, lo + 1);
        if (next_off > entries_end or next_off <= start_off) return error.CorruptMap;
        break :blk next_off;
    } else entries_end;

    // Linear scan inside the restart group (<= restart_interval entries).
    // Uses RocksDB's matched-prefix comparison so no key reconstruction buffer is needed!
    var pos = start_off;
    var key_buf: [max_prefix_key_bytes]u8 = undefined;
    var key_len: usize = 0;
    while (pos < limit_off) {
        const e = try decodeEntry(block, limit_off, pos);
        pos = e.next_at;
        const full_key: []const u8 = if (e.shared == 0) blk: {
            if (e.key_suffix.len <= max_prefix_key_bytes) {
                @memcpy(key_buf[0..e.key_suffix.len], e.key_suffix);
                key_len = e.key_suffix.len;
            } else {
                key_len = 0;
            }
            break :blk e.key_suffix;
        } else blk: {
            if (e.shared > key_len or e.shared + e.key_suffix.len > max_prefix_key_bytes) return error.CorruptMap;
            @memcpy(key_buf[e.shared..][0..e.key_suffix.len], e.key_suffix);
            key_len = e.shared + e.key_suffix.len;
            break :blk key_buf[0..key_len];
        };
        switch (byte_order.order(full_key, target)) {
            .lt => continue,
            .eq => return e.value,
            .gt => return null,
        }
    }
    return null;
}

/// Zero-allocation forward iterator over a single prefix-compressed block.
/// `Entry.key` stays valid until the next `next()` call on this iterator;
/// `Entry.value` borrows the underlying block directly.
pub const BlockIterator = struct {
    block: []const u8 = &.{},
    entries_end: usize = 0,
    pos: usize = 0,
    key_buf: [max_prefix_key_bytes]u8 = undefined,
    key_len: usize = 0,

    pub fn initStart(block: []const u8) BlockError!BlockIterator {
        const meta = try blockMeta(block);
        return .{ .block = block, .entries_end = meta.entries_end, .pos = 0 };
    }

    /// Positions the iterator at the first entry with `key >= target`.
    /// Sets `pos = entries_end` if all entries in the block are `< target`.
    pub fn seek(block: []const u8, target: []const u8) BlockError!BlockIterator {
        const meta = try blockMeta(block);
        const entries_end = meta.entries_end;
        const num_restarts = meta.num_restarts;

        var lo: usize = 0;
        var hi: usize = num_restarts - 1;
        while (lo < hi) {
            const mid = lo + (hi - lo + 1) / 2;
            const off = restartOffset(block, entries_end, mid);
            if (off >= entries_end) return error.CorruptMap;
            const e = try decodeEntry(block, entries_end, off);
            if (e.shared != 0) return error.CorruptMap;
            if (byte_order.order(e.key_suffix, target) == .lt) lo = mid else hi = mid - 1;
        }

        const start_off = restartOffset(block, entries_end, lo);
        if (start_off >= entries_end) return error.CorruptMap;
        var it = BlockIterator{ .block = block, .entries_end = entries_end, .pos = start_off };

        // Advance until we reach the first entry >= target, preserving prev key_buf state.
        var prev_buf: [max_prefix_key_bytes]u8 = undefined;
        var prev_len: usize = 0;
        while (it.pos < entries_end) {
            const saved_pos = it.pos;
            const e = try decodeEntry(block, entries_end, it.pos);
            const full_key: []const u8 = if (e.shared == 0) blk: {
                break :blk e.key_suffix;
            } else blk: {
                if (e.shared > prev_len or e.shared + e.key_suffix.len > max_prefix_key_bytes) return error.CorruptMap;
                @memcpy(it.key_buf[0..e.shared], prev_buf[0..e.shared]);
                @memcpy(it.key_buf[e.shared..][0..e.key_suffix.len], e.key_suffix);
                break :blk it.key_buf[0 .. e.shared + e.key_suffix.len];
            };
            if (byte_order.order(full_key, target) != .lt) {
                // Rewind to saved_pos with prev_buf intact so next() decodes this exact entry.
                it.pos = saved_pos;
                @memcpy(it.key_buf[0..prev_len], prev_buf[0..prev_len]);
                it.key_len = prev_len;
                return it;
            }
            if (full_key.len <= max_prefix_key_bytes) {
                @memcpy(prev_buf[0..full_key.len], full_key);
                prev_len = full_key.len;
            } else {
                prev_len = 0;
            }
            it.pos = e.next_at;
        }
        it.key_len = prev_len;
        return it;
    }

    pub fn next(self: *BlockIterator) BlockError!?Entry {
        if (self.pos >= self.entries_end) return null;
        const e = try decodeEntry(self.block, self.entries_end, self.pos);
        self.pos = e.next_at;
        const full_key: []const u8 = if (e.shared == 0) blk: {
            if (e.key_suffix.len <= max_prefix_key_bytes) {
                @memcpy(self.key_buf[0..e.key_suffix.len], e.key_suffix);
                self.key_len = e.key_suffix.len;
            } else {
                self.key_len = 0;
            }
            break :blk e.key_suffix;
        } else blk: {
            if (e.shared > self.key_len or e.shared + e.key_suffix.len > max_prefix_key_bytes) return error.CorruptMap;
            @memcpy(self.key_buf[e.shared..][0..e.key_suffix.len], e.key_suffix);
            self.key_len = e.shared + e.key_suffix.len;
            break :blk self.key_buf[0..self.key_len];
        };
        return .{ .key = full_key, .value = e.value };
    }
};

/// Decodes the first key (always shared == 0) from the start of a valid block.
pub fn firstKey(block: []const u8) BlockError![]const u8 {
    const meta = try blockMeta(block);
    const e = try decodeEntry(block, meta.entries_end, 0);
    if (e.shared != 0) return error.CorruptMap;
    return e.key_suffix;
}

test "sorted block prefix compression roundtrips small, shared, and huge keys" {
    const a = std.testing.allocator;
    var raw: std.ArrayList(u8) = .empty;
    defer raw.deinit(a);
    var state: BlockState = .{};
    var restarts: [max_restarts_per_block]u32 = undefined;

    var keys: std.ArrayList([]u8) = .empty;
    defer {
        for (keys.items) |k| a.free(k);
        keys.deinit(a);
    }

    // Build 40 keys: shared prefixes + one 400B huge key in the middle + post-huge keys.
    for (0..40) |i| {
        const k = if (i == 20) blk: {
            const big = try a.alloc(u8, 400);
            @memset(big, 'm');
            std.mem.writeInt(u16, big[398..400], @intCast(i), .big);
            break :blk big;
        } else try std.fmt.allocPrint(a, "prefix/article/item-{d:0>4}", .{i});
        try keys.append(a, k);
    }
    // Sort keys strictly.
    std.mem.sort([]u8, keys.items, {}, struct {
        fn less(_: void, l: []u8, r: []u8) bool {
            return byte_order.order(l, r) == .lt;
        }
    }.less);

    for (keys.items, 0..) |k, i| {
        const val = if (i % 3 == 0) "" else "val-payload";
        const d = try state.decide(k, val.len);
        try std.testing.expect(!d.split_first);
        if (d.is_restart) restarts[state.restarts] = @intCast(raw.items.len);
        var hdr: [15]u8 = undefined;
        var n: usize = 0;
        n += encodeVarint(hdr[n..], d.shared);
        n += encodeVarint(hdr[n..], d.unshared);
        n += encodeVarint(hdr[n..], @intCast(val.len));
        try raw.appendSlice(a, hdr[0..n]);
        try raw.appendSlice(a, k[d.shared..]);
        try raw.appendSlice(a, val);
        state.record(k, d);
    }
    for (restarts[0..state.restarts]) |off| {
        var b: [4]u8 = undefined;
        std.mem.writeInt(u32, &b, off, .little);
        try raw.appendSlice(a, &b);
    }
    var nb: [4]u8 = undefined;
    std.mem.writeInt(u32, &nb, @intCast(state.restarts), .little);
    try raw.appendSlice(a, &nb);
    try std.testing.expectEqual(state.finishedBytes(), raw.items.len);

    // Point lookups: every present key + absent keys before, between, and after.
    for (keys.items, 0..) |k, i| {
        const expected = if (i % 3 == 0) "" else "val-payload";
        try std.testing.expectEqualStrings(expected, (try get(raw.items, k)).?);
    }
    for ([_][]const u8{ "", "a", "prefix/article/item-0019x", "zzz" }) |missing| {
        try std.testing.expect((try get(raw.items, missing)) == null);
    }

    // Full scan & seek checks.
    var it = try BlockIterator.initStart(raw.items);
    for (keys.items, 0..) |k, i| {
        const row = (try it.next()).?;
        try std.testing.expectEqualStrings(k, row.key);
        try std.testing.expectEqualStrings(if (i % 3 == 0) "" else "val-payload", row.value);
    }
    try std.testing.expect((try it.next()) == null);

    // Seek to every key and check exact match.
    for (keys.items) |k| {
        var s = try BlockIterator.seek(raw.items, k);
        const row = (try s.next()).?;
        try std.testing.expectEqualStrings(k, row.key);
    }
    // Seek past end.
    var past = try BlockIterator.seek(raw.items, "zzzzzzzz");
    try std.testing.expect((try past.next()) == null);
}
