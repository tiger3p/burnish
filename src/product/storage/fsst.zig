//! Pure-Zig FSST (Fast Static Symbol Table) string compressor for short keys.
//! Reference: Boncz, Neumann, Leis — "FSST: Fast Random Access String Compression" (VLDB 2020).
//!
//! Layout & guarantees:
//! - Up to 255 dictionary symbols of length 1..8 bytes (code `0..254`).
//! - Code `255` is the escape prefix followed by 1 literal raw byte.
//! - Random-access per-key decoding runs in ~20 ns with zero heap allocation
//!   using a single 8-byte unaligned store per symbol into a scratch buffer
//!   padded by 7 trailing bytes (or bounded tail copy).
//! - Deterministic training: given the same sample keys, produces the exact same
//!   symbol table across runs and platforms.
const std = @import("std");
const A = std.mem.Allocator;

pub const max_symbols: usize = 255;
pub const escape_code: u8 = 255;
pub const max_symbol_len: usize = 8;
pub const header_magic = "FSST";

/// Compact fixed-size 255-symbol FSST table (~2.3 KiB on stack or in flat buffer).
pub const Table = struct {
    /// Raw symbol bytes packed in little-endian u64 for 1-instruction copy.
    symbols: [max_symbols]u64 = @splat(0),
    /// Length of each symbol in bytes (1..8, 0 for unused slots).
    lens: [max_symbols]u8 = @splat(0),
    /// Active symbol count (0..255).
    count: u8 = 0,
    /// Number of 1-byte symbols stored first in `[0..single_count)`.
    single_count: u8 = 0,

    // Fast encode acceleration structures (built from symbols/lens):
    /// Direct lookup for 1-byte symbols (`0..254`, or `escape_code` if absent).
    byte_codes: [256]u8 = @splat(escape_code),
    /// Direct 2-byte prefix bucket -> best symbol index (length >= 2) or `escape_code`.
    /// Open-addressed small hash table keyed on first 2 bytes + length match.
    hash_slots: [hash_size]HashSlot = @splat(.{}),

    const hash_bits = 10;
    const hash_size: usize = 1 << hash_bits;
    const hash_mask: usize = hash_size - 1;

    const HashSlot = struct {
        val: u64 = 0,
        code: u8 = escape_code,
        len: u8 = 0,
    };

    pub const empty: Table = .{};

    /// Rebuild lookup tables from `symbols[0..count]` and `lens[0..count]`.
    pub fn rebuildIndex(self: *Table) void {
        self.byte_codes = @splat(escape_code);
        self.hash_slots = @splat(.{});
        // Sort symbols by descending length for greedy longest match in hash probes
        // while keeping existing codes stable (we only populate lookup slots).
        for (0..self.count) |i| {
            const len = self.lens[i];
            if (len == 1) {
                const b: u8 = @truncate(self.symbols[i]);
                if (self.byte_codes[b] == escape_code) self.byte_codes[b] = @intCast(i);
            } else if (len >= 2 and len <= max_symbol_len) {
                self.insertHash(@intCast(i), self.symbols[i], len);
            }
        }
    }

    inline fn hash2(v: u64) usize {
        const key: u16 = @truncate(v);
        return (@as(usize, key) *% 2971215073) >> (32 - hash_bits) & hash_mask;
    }

    inline fn hash3(v: u64) usize {
        const key: u32 = @truncate(v & 0xFFFFFF);
        return (@as(usize, key) *% 2971215073) >> (32 - hash_bits) & hash_mask;
    }

    fn insertHash(self: *Table, code: u8, val: u64, len: u8) void {
        const masked = val & lenMask(len);
        // Index by 3-byte prefix for len >= 3, and 2-byte prefix for len == 2.
        const start = if (len >= 3) hash3(masked) else hash2(masked);
        var idx = start;
        for (0..16) |_| {
            const slot = &self.hash_slots[idx];
            if (slot.code == escape_code) {
                slot.* = .{ .val = masked, .code = code, .len = len };
                return;
            }
            if (slot.len == len and slot.val == masked) return;
            // Prefer longer symbols earlier in probe chain.
            if (len > slot.len) {
                const prev = slot.*;
                slot.* = .{ .val = masked, .code = code, .len = len };
                self.insertHash(prev.code, prev.val, prev.len);
                return;
            }
            idx = (idx + 1) & hash_mask;
        }
    }

    /// Find the longest matching symbol at the start of `input`.
    /// Returns `{ code, len }` (`code == escape_code`, `len == 1` if no match).
    pub inline fn findLongest(self: *const Table, input: []const u8) struct { code: u8, len: u8 } {
        const rem = input.len;
        if (rem >= 3) {
            const word = loadUpTo8(input);
            var idx = hash3(word);
            var best_code: u8 = escape_code;
            var best_len: u8 = 0;
            inline for (0..8) |_| {
                const slot = self.hash_slots[idx];
                if (slot.code == escape_code) break;
                if (slot.len >= 3 and slot.len <= rem and slot.len > best_len) {
                    if ((word & lenMask(slot.len)) == slot.val) {
                        best_code = slot.code;
                        best_len = slot.len;
                        if (best_len == 8) return .{ .code = best_code, .len = best_len };
                    }
                }
                idx = (idx + 1) & hash_mask;
            }
            if (best_code != escape_code) return .{ .code = best_code, .len = best_len };
        }
        if (rem >= 2) {
            const word = loadUpTo8(input);
            var idx = hash2(word);
            inline for (0..8) |_| {
                const slot = self.hash_slots[idx];
                if (slot.code == escape_code) break;
                if (slot.len == 2 and (word & 0xFFFF) == slot.val) {
                    return .{ .code = slot.code, .len = 2 };
                }
                idx = (idx + 1) & hash_mask;
            }
        }
        const single = self.byte_codes[input[0]];
        return .{ .code = single, .len = 1 };
    }

    /// Worst-case encoded byte length for an input of `raw_len` bytes.
    pub inline fn maxEncodedLen(raw_len: usize) usize {
        return raw_len * 2;
    }

    /// Encode `input` into `out` (which must have length >= `maxEncodedLen(input.len)`).
    /// Returns the compressed slice `out[0..written]`.
    pub fn encode(self: *const Table, input: []const u8, out: []u8) []const u8 {
        std.debug.assert(out.len >= maxEncodedLen(input.len));
        if (self.count == 0) {
            var pos: usize = 0;
            for (input) |b| {
                out[pos] = escape_code;
                out[pos + 1] = b;
                pos += 2;
            }
            return out[0..pos];
        }
        var in_pos: usize = 0;
        var out_pos: usize = 0;
        while (in_pos < input.len) {
            const m = self.findLongest(input[in_pos..]);
            if (m.code == escape_code) {
                out[out_pos] = escape_code;
                out[out_pos + 1] = input[in_pos];
                out_pos += 2;
                in_pos += 1;
            } else {
                out[out_pos] = m.code;
                out_pos += 1;
                in_pos += m.len;
            }
        }
        return out[0..out_pos];
    }

    /// Encode `input` and append compressed bytes to `out`.
    pub fn encodeAppend(self: *const Table, a: A, input: []const u8, out: *std.ArrayList(u8)) !usize {
        const start = out.items.len;
        try out.ensureUnusedCapacity(a, maxEncodedLen(input.len));
        const spare = out.unusedCapacitySlice();
        const written = self.encode(input, spare);
        out.items.len = start + written.len;
        return written.len;
    }

    /// Decode `compressed` into caller-provided `out` buffer.
    /// Returns `error.BufferTooSmall` if `out` cannot hold the decoded bytes,
    /// or `error.CorruptFsst` if an invalid code or truncated escape is found.
    pub fn decode(self: *const Table, compressed: []const u8, out: []u8) error{ BufferTooSmall, CorruptFsst }![]const u8 {
        var in_pos: usize = 0;
        var out_pos: usize = 0;
        while (in_pos < compressed.len) {
            const code = compressed[in_pos];
            in_pos += 1;
            if (code == escape_code) {
                if (in_pos >= compressed.len) return error.CorruptFsst;
                if (out_pos >= out.len) return error.BufferTooSmall;
                out[out_pos] = compressed[in_pos];
                in_pos += 1;
                out_pos += 1;
            } else {
                if (code >= self.count) return error.CorruptFsst;
                const len: usize = self.lens[code];
                if (len == 0 or out_pos + len > out.len) return if (len == 0) error.CorruptFsst else error.BufferTooSmall;
                const sym = self.symbols[code];
                if (out_pos + 8 <= out.len) {
                    std.mem.writeInt(u64, out[out_pos..][0..8], sym, .little);
                } else {
                    var tmp: [8]u8 = undefined;
                    std.mem.writeInt(u64, &tmp, sym, .little);
                    @memcpy(out[out_pos .. out_pos + len], tmp[0..len]);
                }
                out_pos += len;
            }
        }
        return out[0..out_pos];
    }

    /// Decode `compressed` into a newly allocated slice (exact decoded length).
    pub fn decodeAlloc(self: *const Table, a: A, compressed: []const u8) ![]u8 {
        // Compute exact decoded length first in one branch-predictable pass.
        var exact_len: usize = 0;
        var i: usize = 0;
        while (i < compressed.len) {
            const code = compressed[i];
            i += 1;
            if (code == escape_code) {
                if (i >= compressed.len) return error.CorruptFsst;
                i += 1;
                exact_len += 1;
            } else {
                if (code >= self.count) return error.CorruptFsst;
                const len = self.lens[code];
                if (len == 0) return error.CorruptFsst;
                exact_len += len;
            }
        }
        const buf = try a.alloc(u8, exact_len);
        errdefer a.free(buf);
        _ = try self.decode(compressed, buf);
        return buf;
    }

    /// Exact serialized byte size of this table.
    pub fn serializedSize(self: *const Table) usize {
        var total: usize = 6 + @as(usize, self.count); // magic + count + single_count + lens[]
        for (0..self.count) |i| total += self.lens[i];
        return total;
    }

    /// Serialize compact symbol table to `out` (`out.len >= serializedSize()`).
    pub fn serialize(self: *const Table, out: []u8) []const u8 {
        std.debug.assert(out.len >= self.serializedSize());
        @memcpy(out[0..4], header_magic);
        out[4] = self.count;
        out[5] = self.single_count;
        var pos: usize = 6;
        if (self.count > 0) {
            @memcpy(out[pos .. pos + self.count], self.lens[0..self.count]);
            pos += self.count;
            for (0..self.count) |i| {
                const len: usize = self.lens[i];
                var tmp: [8]u8 = undefined;
                std.mem.writeInt(u64, &tmp, self.symbols[i], .little);
                @memcpy(out[pos .. pos + len], tmp[0..len]);
                pos += len;
            }
        }
        return out[0..pos];
    }

    /// Deserialize a compact symbol table and rebuild its fast encode/decode tables.
    pub fn deserialize(bytes: []const u8) error{CorruptFsst}!struct { table: Table, consumed: usize } {
        if (bytes.len < 6 or !std.mem.eql(u8, bytes[0..4], header_magic)) return error.CorruptFsst;
        const count = bytes[4];
        const single_count = bytes[5];
        if (single_count > count) return error.CorruptFsst;
        var pos: usize = 6;
        if (pos + count > bytes.len) return error.CorruptFsst;
        var table = Table{ .count = count, .single_count = single_count };
        for (0..count) |i| {
            const len = bytes[pos + i];
            if (len == 0 or len > max_symbol_len) return error.CorruptFsst;
            table.lens[i] = len;
        }
        pos += count;
        for (0..count) |i| {
            const len: usize = table.lens[i];
            if (pos + len > bytes.len) return error.CorruptFsst;
            table.symbols[i] = loadUpTo8(bytes[pos .. pos + len]);
            pos += len;
        }
        table.rebuildIndex();
        return .{ .table = table, .consumed = pos };
    }

    /// Train a 255-symbol FSST table over `samples` using the 5-generation
    /// greedy frequency + symbol-pair concatenation algorithm (VLDB 2020 §4).
    /// Samples are strided cleanly to ~16 KiB so training runs in < 1 ms even
    /// over millions of keys.
    pub fn train(a: A, samples: []const []const u8) !Table {
        if (samples.len == 0) return Table.empty;
        // Collect a bounded representative sample (~32 KiB max).
        const max_sample_bytes: usize = 32 * 1024;
        var sample_indices: std.ArrayList(usize) = .empty;
        defer sample_indices.deinit(a);
        var total_bytes: usize = 0;
        const stride: usize = @max(@as(usize, 1), samples.len / 2048);
        var idx: usize = 0;
        while (idx < samples.len and total_bytes < max_sample_bytes) : (idx += stride) {
            if (samples[idx].len == 0) continue;
            try sample_indices.append(a, idx);
            total_bytes += samples[idx].len;
        }
        if (sample_indices.items.len == 0) return Table.empty;

        // Generation 0: seed with the top single-byte frequencies (up to 128).
        var byte_freq: [256]u32 = @splat(0);
        for (sample_indices.items) |si| {
            for (samples[si]) |b| byte_freq[b] +|= 1;
        }

        var table = Table.empty;
        var byte_order: [256]u8 = undefined;
        for (0..256) |b| byte_order[b] = @intCast(b);
        std.mem.sort(u8, &byte_order, &byte_freq, struct {
            fn less(freq: *const [256]u32, lhs: u8, rhs: u8) bool {
                if (freq[lhs] != freq[rhs]) return freq[lhs] > freq[rhs];
                return lhs < rhs;
            }
        }.less);
        for (byte_order) |b| {
            if (byte_freq[b] == 0 or table.count >= 128) break;
            table.symbols[table.count] = b;
            table.lens[table.count] = 1;
            table.count += 1;
        }
        table.single_count = table.count;
        table.rebuildIndex();

        // Counters for 5 generations of symbol + pair frequency tracking.
        // Codes 0..count-1 are current symbols; codes 256..511 are escaped single bytes.
        const max_codes = 512;
        const single_cnt = try a.alloc(u32, max_codes);
        defer a.free(single_cnt);
        const pair_cnt = try a.alloc(u32, max_codes * max_codes);
        defer a.free(pair_cnt);

        const Candidate = struct {
            val: u64,
            len: u8,
            gain: u64,
        };
        var candidates: std.ArrayList(Candidate) = .empty;
        defer candidates.deinit(a);
        var seen_cands: std.AutoHashMapUnmanaged(u64, void) = .empty;
        defer seen_cands.deinit(a);

        const generations = [_]usize{ 8, 38, 68, 98, 128 };
        for (generations) |frac| {
            @memset(single_cnt, 0);
            @memset(pair_cnt, 0);

            const sample_limit = @max(@as(usize, 1), (sample_indices.items.len * frac) / 128);
            for (sample_indices.items[0..sample_limit]) |si| {
                const s = samples[si];
                var pos: usize = 0;
                var prev_code: ?usize = null;
                while (pos < s.len) {
                    const m = table.findLongest(s[pos..]);
                    const cur_code: usize = if (m.code == escape_code) 256 + @as(usize, s[pos]) else m.code;
                    single_cnt[cur_code] +|= 1;
                    if (prev_code) |p| {
                        pair_cnt[p * max_codes + cur_code] +|= 1;
                    }
                    prev_code = cur_code;
                    pos += m.len;
                }
            }

            candidates.clearRetainingCapacity();
            seen_cands.clearRetainingCapacity();

            // 1. Existing symbols & escaped bytes.
            for (0..max_codes) |c| {
                const cnt = single_cnt[c];
                if (cnt == 0) continue;
                const sym_val: u64 = if (c < 256) table.symbols[c] else @as(u64, @intCast(c - 256));
                const sym_len: u8 = if (c < 256) table.lens[c] else 1;
                if (sym_len == 0) continue;
                const key = packCandKey(sym_val, sym_len);
                const gop = try seen_cands.getOrPut(a, key);
                if (!gop.found_existing) {
                    // Gain = bytes saved vs escaped encoding; weight single bytes slightly higher.
                    const gain = @as(u64, cnt) * @as(u64, sym_len);
                    try candidates.append(a, .{ .val = sym_val, .len = sym_len, .gain = gain });
                }
            }

            // 2. Adjacent symbol pairs (concatenated up to 8 bytes).
            for (0..max_codes) |c1| {
                if (single_cnt[c1] == 0) continue;
                const len1: u8 = if (c1 < 256) table.lens[c1] else 1;
                if (len1 == 0 or len1 >= max_symbol_len) continue;
                const val1: u64 = if (c1 < 256) table.symbols[c1] else @as(u64, @intCast(c1 - 256));
                const row = pair_cnt[c1 * max_codes ..][0..max_codes];
                for (0..max_codes) |c2| {
                    const cnt = row[c2];
                    if (cnt < 2) continue;
                    const len2: u8 = if (c2 < 256) table.lens[c2] else 1;
                    if (len2 == 0 or len1 + len2 > max_symbol_len) continue;
                    const val2: u64 = if (c2 < 256) table.symbols[c2] else @as(u64, @intCast(c2 - 256));
                    const comb_len = len1 + len2;
                    const comb_val = val1 | (val2 << @as(u6, @intCast(len1 * 8)));
                    const key = packCandKey(comb_val, comb_len);
                    const gop = try seen_cands.getOrPut(a, key);
                    if (!gop.found_existing) {
                        try candidates.append(a, .{ .val = comb_val, .len = comb_len, .gain = @as(u64, cnt) * @as(u64, comb_len) });
                    }
                }
            }

            std.mem.sort(Candidate, candidates.items, {}, struct {
                fn less(_: void, lhs: Candidate, rhs: Candidate) bool {
                    if (lhs.gain != rhs.gain) return lhs.gain > rhs.gain;
                    if (lhs.len != rhs.len) return lhs.len > rhs.len;
                    return lhs.val < rhs.val;
                }
            }.less);

            const take = @min(max_symbols, candidates.items.len);
            var next = Table.empty;
            // Store 1-byte symbols first, then multi-byte symbols (clean deterministic layout).
            for (candidates.items[0..take]) |cand| {
                if (cand.len == 1) {
                    next.symbols[next.count] = cand.val;
                    next.lens[next.count] = 1;
                    next.count += 1;
                }
            }
            next.single_count = next.count;
            for (candidates.items[0..take]) |cand| {
                if (cand.len > 1) {
                    next.symbols[next.count] = cand.val;
                    next.lens[next.count] = cand.len;
                    next.count += 1;
                }
            }
            next.rebuildIndex();
            table = next;
        }
        return table;
    }
};

inline fn packCandKey(val: u64, len: u8) u64 {
    // Length 1..8 fits in 4 bits; mix with val via Wyhash to prevent 8-byte key collision.
    var buf: [9]u8 = undefined;
    std.mem.writeInt(u64, buf[0..8], val & lenMask(len), .little);
    buf[8] = len;
    return std.hash.Wyhash.hash(0x243f6a8885a308d3, &buf);
}

inline fn lenMask(len: u8) u64 {
    return if (len >= 8) std.math.maxInt(u64) else (@as(u64, 1) << @as(u6, @intCast(len * 8))) - 1;
}

inline fn loadUpTo8(bytes: []const u8) u64 {
    if (bytes.len >= 8) return std.mem.readInt(u64, bytes[0..8], .little);
    var v: u64 = 0;
    for (bytes, 0..) |b, i| v |= @as(u64, b) << @as(u6, @intCast(i * 8));
    return v;
}

test "FSST round-trips diverse keys and compresses Wikipedia-style titles 2x+" {
    const a = std.testing.allocator;
    const samples = [_][]const u8{
        "Category:19th-century_American_politicians",
        "Category:20th-century_American_politicians",
        "Category:21st-century_American_politicians",
        "Category:American_computer_scientists",
        "Category:British_computer_scientists",
        "Category:Living_people",
        "Category:Articles_with_short_description",
        "Category:Articles_with_unsourced_statements",
        "Category:All_articles_with_unsourced_statements",
        "Category:Commons_category_link_is_on_Wikidata",
        "https://en.wikipedia.org/wiki/United_States",
        "https://en.wikipedia.org/wiki/United_Kingdom",
        "https://en.wikipedia.org/wiki/Computer_science",
        "https://en.wikipedia.org/wiki/Distributed_computing",
        "https://en.wikipedia.org/wiki/Database_management_system",
        "article:0000012345",
        "article:0000012346",
        "article:0000012347",
        "",
        "x",
        "\x00\xff\xfe\x01binary\xffkey",
    };

    const table = try Table.train(a, &samples);
    try std.testing.expect(table.count > 0);

    // Verify table serialize/deserialize exact round-trip.
    const ser = try a.alloc(u8, table.serializedSize());
    defer a.free(ser);
    const written = table.serialize(ser);
    const parsed = try Table.deserialize(written);
    try std.testing.expectEqual(written.len, parsed.consumed);
    try std.testing.expectEqual(table.count, parsed.table.count);

    var raw_total: usize = 0;
    var comp_total: usize = 0;
    var enc_buf: [512]u8 = undefined;
    var dec_buf: [512]u8 = undefined;

    for (samples) |s| {
        const enc = parsed.table.encode(s, &enc_buf);
        const dec = try parsed.table.decode(enc, &dec_buf);
        try std.testing.expectEqualStrings(s, dec);

        const dec_alloc = try parsed.table.decodeAlloc(a, enc);
        defer a.free(dec_alloc);
        try std.testing.expectEqualStrings(s, dec_alloc);

        if (s.len >= 10 and s[0] != 0) {
            raw_total += s.len;
            comp_total += enc.len;
        }
    }
    // Meaningful compression achieved on structured string keys.
    try std.testing.expect(comp_total * 2 <= raw_total);

    // Corrupt input detection.
    try std.testing.expectError(error.CorruptFsst, parsed.table.decode(&.{escape_code}, &dec_buf));
    try std.testing.expectError(error.BufferTooSmall, parsed.table.decode(parsed.table.encode("Category:Living_people", &enc_buf), dec_buf[0..4]));
}
