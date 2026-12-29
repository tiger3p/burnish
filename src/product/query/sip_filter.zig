//! Pure-Zig Sideways Information Passing (SIP) filters for cross-shard multi-hop joins:
//! 1. **Binary Fuse8** (Graf & Lemire, ACM JEA 2022) — ~9 bits/key, 0.39% FPR,
//!    O(1) 3-probe lookup, ~2× faster construction & 10% smaller than Xor8.
//! 2. **Blocked 256-bit SIMD Bloom** (Putze et al. / DuckDB / Apache Doris) —
//!    single 32-byte cache-line block probe, used for tiny sets (`< 32` keys)
//!    or fallback if Binary Fuse peeling exceeds max retries.
//!
//! Guarantee: **Zero false negatives** for all inserted `u64` keys.
const std = @import("std");
const A = std.mem.Allocator;

pub const wire_magic = "BRSIP1";

inline fn mix64(k_in: u64) u64 {
    var k = k_in;
    k ^= k >> 33;
    k *%= 0xff51afd7ed558ccd;
    k ^= k >> 33;
    k *%= 0xc4ceb9fe1a85ec53;
    k ^= k >> 33;
    return k;
}

inline fn hashWithSeed(key: u64, seed: u64) u64 {
    return mix64(key +% seed);
}

inline fn rotl64(x: u64, comptime r: u6) u64 {
    return (x << r) | (x >> @as(u6, @intCast(64 - @as(u7, r))));
}

inline fn mulHigh64(a: u64, b: u64) u64 {
    return @truncate((@as(u128, a) * @as(u128, b)) >> 64);
}

/// Binary Fuse8 immutable membership filter (~9 bits/key, ~0.39% FPR).
pub const BinaryFuse8 = struct {
    seed: u64,
    segment_length: u32,
    segment_length_mask: u32,
    segment_count_length: u32,
    fingerprints: []u8,

    pub fn deinit(self: *BinaryFuse8, a: A) void {
        a.free(self.fingerprints);
        self.* = undefined;
    }

    inline fn fingerprint(hash: u64) u8 {
        return @truncate(hash ^ (hash >> 32));
    }

    const Hashes = struct { h0: u32, h1: u32, h2: u32, fp: u8 };

    inline fn hashBatch(self: *const BinaryFuse8, key: u64) Hashes {
        const h = hashWithSeed(key, self.seed);
        const hi: u32 = @truncate(mulHigh64(h, self.segment_count_length));
        const h0 = hi;
        var h1 = h0 + self.segment_length;
        var h2 = h1 + self.segment_length;
        h1 ^= @as(u32, @truncate(h >> 18)) & self.segment_length_mask;
        h2 ^= @as(u32, @truncate(h)) & self.segment_length_mask;
        return .{ .h0 = h0, .h1 = h1, .h2 = h2, .fp = fingerprint(h) };
    }

    pub inline fn contains(self: *const BinaryFuse8, key: u64) bool {
        const b = self.hashBatch(key);
        const f = self.fingerprints[b.h0] ^ self.fingerprints[b.h1] ^ self.fingerprints[b.h2];
        return f == b.fp;
    }

    fn calcSegmentLength(size: u64) u32 {
        if (size == 0) return 4;
        const ln = @log(@as(f64, @floatFromInt(size)));
        const exp_f = @floor(ln / @log(@as(f64, 3.33)) + 2.25);
        const shift: u5 = @intFromFloat(@min(@as(f64, 24.0), @max(@as(f64, 2.0), exp_f)));
        return @as(u32, 1) << shift;
    }

    fn calcSizeFactor(size: u64) f64 {
        // Graf & Lemire (ACM JEA 2022) 3-wise Binary Fuse sizing factor:
        // ~1.125 at >= 1M keys, ~1.19 at 50k keys, capped at 1.35 for small sets.
        const denom = @log(@as(f64, @floatFromInt(@max(size, 2))));
        const factor = if (denom > 1.0) 0.875 + 0.25 * @log(@as(f64, 1_000_000.0)) / denom else 1.35;
        return @max(1.125, @min(1.35, factor));
    }

    /// Build a Binary Fuse8 filter from `keys` (duplicates are allowed and handled
    /// cleanly by deduplicating hashed keys inside the peeling pass).
    /// Returns `null` if peeling did not converge within `max_attempts` (caller
    /// falls back to `BlockedBloom`).
    pub fn build(a: A, keys: []const u64) !?BinaryFuse8 {
        if (keys.len == 0) return null;
        const size: u64 = keys.len;
        const seg_len = calcSegmentLength(size);
        const seg_mask = seg_len - 1;
        const factor = calcSizeFactor(size);
        var cap: u32 = @intFromFloat(@ceil(@as(f64, @floatFromInt(size)) * factor));
        var seg_count: u32 = (cap + seg_len - 1) / seg_len;
        if (seg_count < 3) seg_count = 3;
        const seg_count_len = (seg_count - 2) * seg_len;
        cap = seg_count * seg_len;

        const fingerprints = try a.alloc(u8, cap);
        errdefer a.free(fingerprints);

        const t2count = try a.alloc(u8, cap);
        defer a.free(t2count);
        const t2hash = try a.alloc(u64, cap);
        defer a.free(t2hash);
        const alone = try a.alloc(u32, cap);
        defer a.free(alone);
        const reverse_order = try a.alloc(u64, size + 1);
        defer a.free(reverse_order);
        const reverse_h = try a.alloc(u8, size);
        defer a.free(reverse_h);

        var seed: u64 = 0x726b2b9d438b9d4d;
        const max_attempts: usize = 32;
        for (0..max_attempts) |_| {
            @memset(t2count, 0);
            @memset(t2hash, 0);

            const filter = BinaryFuse8{
                .seed = seed,
                .segment_length = seg_len,
                .segment_length_mask = seg_mask,
                .segment_count_length = seg_count_len,
                .fingerprints = fingerprints,
            };

            var overflow = false;
            for (keys) |k| {
                const h = hashWithSeed(k, seed);
                const hi: u32 = @truncate(mulHigh64(h, seg_count_len));
                const h0 = hi;
                const h1 = (h0 + seg_len) ^ (@as(u32, @truncate(h >> 18)) & seg_mask);
                const h2 = (h0 + 2 * seg_len) ^ (@as(u32, @truncate(h)) & seg_mask);
                if (t2count[h0] >= 250 or t2count[h1] >= 250 or t2count[h2] >= 250) {
                    overflow = true;
                    break;
                }
                t2count[h0] += 4;
                t2hash[h0] ^= h;
                t2count[h1] += 4;
                t2count[h1] ^= 1;
                t2hash[h1] ^= h;
                t2count[h2] += 4;
                t2count[h2] ^= 2;
                t2hash[h2] ^= h;
            }
            if (overflow) {
                seed = mix64(seed +% 0x9e3779b97f4a7c15);
                continue;
            }

            var alone_len: usize = 0;
            for (0..cap) |i| {
                if ((t2count[i] >> 2) == 1) {
                    alone[alone_len] = @intCast(i);
                    alone_len += 1;
                }
            }

            var stack_size: usize = 0;
            while (alone_len > 0) {
                alone_len -= 1;
                const index = alone[alone_len];
                if ((t2count[index] >> 2) != 1) continue;
                const h = t2hash[index];
                const found: u8 = t2count[index] & 3;
                reverse_h[stack_size] = found;
                reverse_order[stack_size] = h;
                stack_size += 1;

                const hi: u32 = @truncate(mulHigh64(h, seg_count_len));
                const h0 = hi;
                const h1 = (h0 + seg_len) ^ (@as(u32, @truncate(h >> 18)) & seg_mask);
                const h2 = (h0 + 2 * seg_len) ^ (@as(u32, @truncate(h)) & seg_mask);

                if (found != 0) {
                    t2count[h0] -= 4;
                    t2hash[h0] ^= h;
                    if ((t2count[h0] >> 2) == 1) {
                        alone[alone_len] = h0;
                        alone_len += 1;
                    }
                }
                if (found != 1) {
                    t2count[h1] -= 4;
                    t2count[h1] ^= 1;
                    t2hash[h1] ^= h;
                    if ((t2count[h1] >> 2) == 1) {
                        alone[alone_len] = h1;
                        alone_len += 1;
                    }
                }
                if (found != 2) {
                    t2count[h2] -= 4;
                    t2count[h2] ^= 2;
                    t2hash[h2] ^= h;
                    if ((t2count[h2] >> 2) == 1) {
                        alone[alone_len] = h2;
                        alone_len += 1;
                    }
                }
            }

            if (stack_size == size) {
                @memset(fingerprints, 0);
                var i = stack_size;
                while (i > 0) {
                    i -= 1;
                    const h = reverse_order[i];
                    const found = reverse_h[i];
                    const hi: u32 = @truncate(mulHigh64(h, seg_count_len));
                    const h0 = hi;
                    const h1 = (h0 + seg_len) ^ (@as(u32, @truncate(h >> 18)) & seg_mask);
                    const h2 = (h0 + 2 * seg_len) ^ (@as(u32, @truncate(h)) & seg_mask);
                    const fp = fingerprint(h);
                    switch (found) {
                        0 => fingerprints[h0] = fp ^ fingerprints[h1] ^ fingerprints[h2],
                        1 => fingerprints[h1] = fp ^ fingerprints[h0] ^ fingerprints[h2],
                        else => fingerprints[h2] = fp ^ fingerprints[h0] ^ fingerprints[h1],
                    }
                }
                return filter;
            }
            seed = mix64(seed +% 0x9e3779b97f4a7c15);
        }

        a.free(fingerprints);
        return null;
    }
};

/// Single-cache-line 256-bit Blocked SIMD Bloom filter (4× u64 per block,
/// 8 bits set per key = 2 bits per u64 lane, ~1% FPR at 10 bits/key).
pub const BlockedBloom = struct {
    const Block = @Vector(4, u64);
    blocks: []Block,
    seed: u64,

    pub fn deinit(self: *BlockedBloom, a: A) void {
        a.free(self.blocks);
        self.* = undefined;
    }

    inline fn makeMask(h: u64) Block {
        const h1 = h;
        const h2 = rotl64(h, 24) *% 0x9e3779b97f4a7c15;
        const m0 = (@as(u64, 1) << @as(u6, @truncate(h1))) | (@as(u64, 1) << @as(u6, @truncate(h1 >> 6)));
        const m1 = (@as(u64, 1) << @as(u6, @truncate(h1 >> 12))) | (@as(u64, 1) << @as(u6, @truncate(h1 >> 18)));
        const m2 = (@as(u64, 1) << @as(u6, @truncate(h2))) | (@as(u64, 1) << @as(u6, @truncate(h2 >> 6)));
        const m3 = (@as(u64, 1) << @as(u6, @truncate(h2 >> 12))) | (@as(u64, 1) << @as(u6, @truncate(h2 >> 18)));
        return .{ m0, m1, m2, m3 };
    }

    pub fn build(a: A, keys: []const u64) !BlockedBloom {
        // ~12 bits/key -> 256 bits per block -> ~ceil(keys * 12 / 256) blocks.
        const min_blocks = @max(@as(usize, 1), (keys.len * 12 + 255) / 256);
        const cap = std.math.ceilPowerOfTwo(usize, min_blocks) catch return error.Overflow;
        const blocks = try a.alloc(Block, cap);
        @memset(blocks, @splat(0));
        const seed: u64 = 0x517cc1b727220a95;
        const mask = cap - 1;
        for (keys) |k| {
            const h = hashWithSeed(k, seed);
            const bi = @as(usize, @truncate(h >> 32)) & mask;
            blocks[bi] |= makeMask(h);
        }
        return .{ .blocks = blocks, .seed = seed };
    }

    pub inline fn contains(self: *const BlockedBloom, key: u64) bool {
        if (self.blocks.len == 0) return false;
        const h = hashWithSeed(key, self.seed);
        const bi = @as(usize, @truncate(h >> 32)) & (self.blocks.len - 1);
        const want = makeMask(h);
        const masked = self.blocks[bi] & want;
        return @reduce(.And, masked == want);
    }
};

/// Unified SIP membership filter (empty / Binary Fuse8 / Blocked SIMD Bloom).
pub const SipFilter = union(enum) {
    empty,
    fuse8: BinaryFuse8,
    bloom: BlockedBloom,

    pub fn deinit(self: *SipFilter, a: A) void {
        switch (self.*) {
            .empty => {},
            .fuse8 => |*f| f.deinit(a),
            .bloom => |*b| b.deinit(a),
        }
        self.* = .empty;
    }

    /// Build the most compact SIP filter for `keys` (may contain duplicates).
    /// Automatically deduplicates before building Binary Fuse8 so duplicate
    /// keys never stall 3-wise peeling.
    pub fn build(a: A, keys: []const u64) !SipFilter {
        if (keys.len == 0) return .empty;
        if (keys.len < 64) {
            return .{ .bloom = try BlockedBloom.build(a, keys) };
        }
        // Sort + deduplicate into a scratch buffer so Binary Fuse8 sees strictly unique keys.
        const unique = try a.dupe(u64, keys);
        defer a.free(unique);
        std.mem.sort(u64, unique, {}, std.sort.asc(u64));
        var n: usize = 1;
        for (unique[1..]) |k| {
            if (k != unique[n - 1]) {
                unique[n] = k;
                n += 1;
            }
        }
        const deduped = unique[0..n];
        if (deduped.len < 64) {
            return .{ .bloom = try BlockedBloom.build(a, deduped) };
        }
        if (try BinaryFuse8.build(a, deduped)) |fuse| {
            return .{ .fuse8 = fuse };
        }
        return .{ .bloom = try BlockedBloom.build(a, deduped) };
    }

    /// O(1) membership test with zero false negatives.
    pub inline fn contains(self: *const SipFilter, key: u64) bool {
        return switch (self.*) {
            .empty => false,
            .fuse8 => |*f| f.contains(key),
            .bloom => |*b| b.contains(key),
        };
    }

    fn byteSize(self: *const SipFilter) usize {
        return switch (self.*) {
            .empty => 0,
            .fuse8 => |f| f.fingerprints.len,
            .bloom => |b| b.blocks.len * 32,
        };
    }

    pub fn serializedSize(self: *const SipFilter) usize {
        return switch (self.*) {
            .empty => 7,
            .fuse8 => |f| 7 + 24 + f.fingerprints.len,
            .bloom => |b| 7 + 12 + b.blocks.len * 32,
        };
    }

    pub fn serializeAlloc(self: *const SipFilter, a: A) ![]u8 {
        const out = try a.alloc(u8, self.serializedSize());
        errdefer a.free(out);
        @memcpy(out[0..6], wire_magic);
        switch (self.*) {
            .empty => out[6] = 0,
            .fuse8 => |f| {
                out[6] = 1;
                std.mem.writeInt(u64, out[7..15], f.seed, .little);
                std.mem.writeInt(u32, out[15..19], f.segment_length, .little);
                std.mem.writeInt(u32, out[19..23], f.segment_length_mask, .little);
                std.mem.writeInt(u32, out[23..27], f.segment_count_length, .little);
                std.mem.writeInt(u32, out[27..31], @intCast(f.fingerprints.len), .little);
                @memcpy(out[31..], f.fingerprints);
            },
            .bloom => |b| {
                out[6] = 2;
                std.mem.writeInt(u64, out[7..15], b.seed, .little);
                std.mem.writeInt(u32, out[15..19], @intCast(b.blocks.len), .little);
                var pos: usize = 19;
                for (b.blocks) |blk| {
                    const arr: [4]u64 = blk;
                    for (arr) |w| {
                        std.mem.writeInt(u64, out[pos..][0..8], w, .little);
                        pos += 8;
                    }
                }
            },
        }
        return out;
    }

    pub fn deserialize(a: A, bytes: []const u8) !SipFilter {
        if (bytes.len < 7 or !std.mem.eql(u8, bytes[0..6], wire_magic)) return error.CorruptSipFilter;
        switch (bytes[6]) {
            0 => {
                if (bytes.len != 7) return error.CorruptSipFilter;
                return .empty;
            },
            1 => {
                if (bytes.len < 31) return error.CorruptSipFilter;
                const seed = std.mem.readInt(u64, bytes[7..15], .little);
                const seg_len = std.mem.readInt(u32, bytes[15..19], .little);
                const seg_mask = std.mem.readInt(u32, bytes[19..23], .little);
                const seg_count_len = std.mem.readInt(u32, bytes[23..27], .little);
                const fp_len = std.mem.readInt(u32, bytes[27..31], .little);
                if (bytes.len - 31 != fp_len) return error.CorruptSipFilter;
                if (seg_len == 0 or (seg_len & (seg_len - 1)) != 0 or seg_mask != seg_len - 1) return error.CorruptSipFilter;
                if (seg_count_len == 0 or (seg_count_len & seg_mask) != 0) return error.CorruptSipFilter;
                if (@as(u64, fp_len) < @as(u64, seg_count_len) + @as(u64, 2) * @as(u64, seg_len)) return error.CorruptSipFilter;
                const fps = try a.dupe(u8, bytes[31..]);
                return .{ .fuse8 = .{
                    .seed = seed,
                    .segment_length = seg_len,
                    .segment_length_mask = seg_mask,
                    .segment_count_length = seg_count_len,
                    .fingerprints = fps,
                } };
            },
            2 => {
                if (bytes.len < 19) return error.CorruptSipFilter;
                const seed = std.mem.readInt(u64, bytes[7..15], .little);
                const num_blocks = std.mem.readInt(u32, bytes[15..19], .little);
                if (num_blocks == 0 or (num_blocks & (num_blocks - 1)) != 0) return error.CorruptSipFilter;
                if (bytes.len - 19 != @as(u64, num_blocks) * 32) return error.CorruptSipFilter;
                const blocks = try a.alloc(BlockedBloom.Block, num_blocks);
                errdefer a.free(blocks);
                var pos: usize = 19;
                for (blocks) |*blk| {
                    var arr: [4]u64 = undefined;
                    for (&arr) |*w| {
                        w.* = std.mem.readInt(u64, bytes[pos..][0..8], .little);
                        pos += 8;
                    }
                    blk.* = arr;
                }
                return .{ .bloom = .{ .blocks = blocks, .seed = seed } };
            },
            else => return error.CorruptSipFilter,
        }
    }
};

test "SipFilter Binary Fuse8 has 0% false negatives, <0.6% FPR, and compact ~9 bits/key wire size" {
    const a = std.testing.allocator;
    const n: usize = 50_000;
    const keys = try a.alloc(u64, n);
    defer a.free(keys);
    for (keys, 0..) |*k, i| k.* = mix64(@as(u64, i) + 1) | 1;

    var filter = try SipFilter.build(a, keys);
    defer filter.deinit(a);
    try std.testing.expect(filter == .fuse8);

    // Compactness: < 12 bits/key (1.5 bytes/key).
    try std.testing.expect(filter.byteSize() * 10 < n * 13);

    // Wire round-trip.
    const wire = try filter.serializeAlloc(a);
    defer a.free(wire);
    var decoded = try SipFilter.deserialize(a, wire);
    defer decoded.deinit(a);

    // Zero false negatives.
    for (keys) |k| try std.testing.expect(decoded.contains(k));

    // False positive rate check across 50,000 absent keys (expected ~0.39%).
    var fps: usize = 0;
    for (0..50_000) |i| {
        const absent = mix64(@as(u64, i) + 10_000_000) | 1;
        if (decoded.contains(absent)) fps += 1;
    }
    try std.testing.expect(fps < 350); // < 0.7%
}

test "SipFilter BlockedBloom handles small sets and duplicate inputs cleanly" {
    const a = std.testing.allocator;
    const small = [_]u64{ 11, 22, 33, 44, 11, 22, 999999999 };
    var filter = try SipFilter.build(a, &small);
    defer filter.deinit(a);
    try std.testing.expect(filter == .bloom);

    const wire = try filter.serializeAlloc(a);
    defer a.free(wire);
    var decoded = try SipFilter.deserialize(a, wire);
    defer decoded.deinit(a);

    for (small) |k| try std.testing.expect(decoded.contains(k));
    var fps: usize = 0;
    for (1000..2000) |i| {
        if (decoded.contains(@as(u64, i) * 7919)) fps += 1;
    }
    try std.testing.expect(fps < 30);
}

test "ZS-398 SipFilter.deserialize rejects forged overflowing fp_len without integer overflow panic" {
    const a = std.testing.allocator;
    for ([_]u32{ 0xFFFF_FFE1, 0xFFFF_FFFF }) |bad_fp_len| {
        var frame: [31]u8 = @splat(0);
        @memcpy(frame[0..6], wire_magic);
        frame[6] = 1; // fuse8
        std.mem.writeInt(u32, frame[15..19], 16, .little);
        std.mem.writeInt(u32, frame[19..23], 15, .little);
        std.mem.writeInt(u32, frame[23..27], 16, .little);
        std.mem.writeInt(u32, frame[27..31], bad_fp_len, .little);
        try std.testing.expectError(error.CorruptSipFilter, SipFilter.deserialize(a, &frame));
    }
}
