//! Immutable derived search map (`BRBLK003`).
//! Prefix-compressed 16 KiB sorted blocks with per-role optimal compression
//! (LZ4 for hot random-lookup roles, Zstandard level 1 for cold bulk roles,
//! raw fallback for incompressible/oversized blocks), restart points, and a
//! sparse block index support fast point lookups and range scans with compact disk IO.
//! This file is not canonical source or journal coverage.
const std = @import("std");
const A = std.mem.Allocator;
const Hash = @import("../../protocol/sha256.zig").Sha256;
const byte_order = @import("byte_order.zig");
const integrity = @import("block_integrity.zig");
const blk_codec = @import("sorted_block.zig");
const lz4 = @import("wimble_kernel").storage.lz4;
const zstd = @import("zstd.zig");
const encrypted_io = @import("encrypted_io.zig");

pub const ReadError = error{ CorruptMap, CorruptVerifiedFile, CorruptVerifiedBlock, OutOfMemory };
const magic = "BRBLK003";
const header_bytes = 136;
const block_header_bytes = 8;
const index_footer_bytes = 20;
const digest_bytes = 32;
const Codec = enum(u2) { raw = 0, lz4 = 1, zstd = 2 };
const codec_shift: u5 = 30;
const max_stored_len: usize = 0x3fff_ffff;
const lz4_block_bound: usize = blk_codec.target_block_bytes + (blk_codec.target_block_bytes / 255) + 16;

/// Structural LSM lifecycle tier of the map being written.
/// - `l0_flush`: fresh RAM-only delta flush on the ingest path (fast LZ4).
/// - `compacted`: merged/bottommost run consolidating prior disk runs (Zstd
///   on cold bulk roles, LZ4 on hot random-lookup roles).
pub const WriteTier = enum { l0_flush, compacted };

fn roleCodec(role: Role, tier: WriteTier) Codec {
    // Tiny/hot corpus-statistics maps stay uncompressed (`.raw`) across both L0 and
    // compacted tiers so mmap lookups borrow blocks zero-copy with zero decompression
    // and zero per-Map heap cache (`ZS-377`).
    return switch (role) {
        .lexical_fields, .sparse_documents, .sparse_dimensions => .raw,
        // Cold bulk roles use Zstd L1 on compacted tiers (~200+ MiB disk savings,
        // ~295 MiB/s compress, ~835 MiB/s decode); `.lexical_terms` stays on LZ4
        // for fast random Phase-1 corpus lookups (`ZS-453`).
        .reverse, .forward => if (tier == .compacted) .zstd else .lz4,
        else => .lz4,
    };
}

const BlockHeader = struct {
    raw_len: usize,
    codec: Codec,
    stored_len: usize,
};

inline fn decodeBlockHeader(hdr: *const [block_header_bytes]u8, avail: usize) ReadError!BlockHeader {
    const raw_len: usize = read(u32, hdr, 0);
    const word = read(u32, hdr, 4);
    const ckind = try decodeCodec(word);
    const stored_len: usize = word & max_stored_len;
    if (raw_len < 8 or stored_len == 0 or stored_len > avail) return error.CorruptMap;
    if (ckind == .raw and stored_len != raw_len) return error.CorruptMap;
    if (ckind != .raw and stored_len >= raw_len) return error.CorruptMap;
    return .{ .raw_len = raw_len, .codec = ckind, .stored_len = stored_len };
}

inline fn decodeCodec(word: u32) ReadError!Codec {
    return switch (@as(u2, @truncate(word >> codec_shift))) {
        0 => .raw,
        1 => .lz4,
        2 => .zstd,
        3 => error.CorruptMap,
    };
}

inline fn decompressBlock(a: A, dec: *?zstd.Decompressor, codec_kind: Codec, payload: []const u8, dst: []u8) ReadError!void {
    switch (codec_kind) {
        .raw => unreachable,
        .lz4 => lz4.lz4Decompress(payload, dst) catch return error.CorruptMap,
        .zstd => {
            if (dec.* == null) dec.* = try zstd.Decompressor.init(a);
            dec.*.?.decompress(payload, dst) catch return error.CorruptMap;
        },
    }
}

inline fn decompressBlockOnce(a: A, codec_kind: Codec, payload: []const u8, dst: []u8) ReadError!void {
    switch (codec_kind) {
        .raw => unreachable,
        .lz4 => lz4.lz4Decompress(payload, dst) catch return error.CorruptMap,
        .zstd => zstd.decompress(a, payload, dst) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.CorruptStream => return error.CorruptMap,
        },
    }
}

pub const Role = enum(u16) { entities = 1, forward, reverse, sources, lexical_fields, lexical_terms, sparse_documents, sparse_dimensions, addresses };
pub const Binding = struct { schema: [32]u8, scope: u64, cut: u64, content: [32]u8, stats: [32]u8 };
pub const Entry = blk_codec.Entry;
pub const Cleanup = struct { context: *anyopaque, run: *const fn (*anyopaque) void };

/// Result of a stateless `get()` lookup. Borrows the backing run/mmap zero-copy
/// when the entry lives in RAM or an uncompressed block; owns a small copy of
/// the value slice when decoded from an LZ4-compressed disk block.
pub const Value = struct {
    bytes: []const u8,
    owned: ?struct { a: A, slice: []u8 } = null,

    pub inline fn deinit(self: Value) void {
        if (self.owned) |o| o.a.free(o.slice);
    }
};

fn next(cursor: anytype) !?Entry {
    const result = cursor.next();
    return if (@typeInfo(@TypeOf(result)) == .error_union) try result else result;
}

fn deinitIfPresent(cursor: anytype) void {
    const T = @TypeOf(cursor.*);
    if (@hasDecl(T, "deinit")) cursor.deinit();
}

pub const Plan = struct {
    records: u64,
    index_offset: u64,
    bytes: u64,

    /// Computes exact worst-case uncompressed byte bound before LZ4 compression.
    /// Actual on-disk size is recorded in the returned `Descriptor.plan` after write.
    pub const Sizer = struct {
        records: u64 = 0,
        offset: u64 = header_bytes,
        block: blk_codec.BlockState = .{},
        first_key_len: u32 = 0,
        index_entries_bytes: u64 = 0,
        num_blocks: u32 = 0,

        fn closeBlock(self: *Sizer) !void {
            const blen = self.block.finishedBytes();
            // On disk each block is framed by [raw_len: u32][stored_len_and_flag: u32].
            self.offset = try std.math.add(u64, self.offset, block_header_bytes + @as(u64, blen));
            // Index entry: [block_offset: u64][first_key_len: u32][first_key]
            const idx_entry: u64 = 8 + 4 + @as(u64, self.first_key_len);
            self.index_entries_bytes = try std.math.add(u64, self.index_entries_bytes, idx_entry);
            self.num_blocks = try std.math.add(u32, self.num_blocks, 1);
            self.block.reset();
        }

        pub fn add(self: *Sizer, row: Entry) !void {
            const decision = try self.block.decide(row.key, row.value.len);
            if (decision.split_first) try self.closeBlock();
            if (self.block.entries == 0) {
                self.first_key_len = std.math.cast(u32, row.key.len) orelse return error.MapRecordTooLarge;
            }
            self.block.record(row.key, decision);
            self.records = try std.math.add(u64, self.records, 1);
        }

        pub fn finish(self: Sizer) !Plan {
            var copy = self;
            if (copy.block.entries > 0) try copy.closeBlock();
            // Index section: [entries...][entry_offsets: num_blocks * u32][num_blocks: u32][index_offset: u64][total_bytes: u64]
            const offsets_bytes = try std.math.mul(u64, copy.num_blocks, 4);
            const index_bytes = try std.math.add(u64, try std.math.add(u64, copy.index_entries_bytes, offsets_bytes), index_footer_bytes);
            const total = try std.math.add(u64, try std.math.add(u64, copy.offset, index_bytes), digest_bytes);
            return .{ .records = copy.records, .index_offset = copy.offset, .bytes = total };
        }
    };

    pub fn create(input: anytype) !Plan {
        var size: Sizer = .{};
        var cursor = input.iterator("");
        defer deinitIfPresent(&cursor);
        while (try next(&cursor)) |row| try size.add(row);
        return size.finish();
    }
};

pub const Descriptor = struct { role: Role, binding: Binding, plan: Plan, digest: [32]u8 };
const Written = struct { descriptor: Descriptor, file_digest: [32]u8, checksums: ?[]u32 = null, checksum_count: usize = 0 };

/// Fresh immutable output consumes the writer's preparation proof directly;
/// local restart manifests reopen via `openIndexed`.
pub fn writeMapped(a: A, input: anytype, plan: Plan, role: Role, tier: WriteTier, binding: Binding, io: std.Io, file: std.Io.File, buffer: []u8, cleanup: *?Cleanup) !*Map {
    return writeMappedImpl(a, input, plan, role, tier, binding, io, null, null, file, buffer, cleanup);
}

/// Same as `writeMapped`, opening a paged read-only file handle directly from
/// `(dir, sub_path)` when `io` is `EncryptedStorageIo` so encrypted maps never
/// materialize whole-file anonymous mappings.
pub fn writeMappedInDir(a: A, input: anytype, plan: Plan, role: Role, tier: WriteTier, binding: Binding, io: std.Io, dir: std.Io.Dir, sub_path: []const u8, file: std.Io.File, buffer: []u8, cleanup: *?Cleanup) !*Map {
    return writeMappedImpl(a, input, plan, role, tier, binding, io, dir, sub_path, file, buffer, cleanup);
}

fn writeMappedImpl(a: A, input: anytype, plan: Plan, role: Role, tier: WriteTier, binding: Binding, io: std.Io, open_dir: ?std.Io.Dir, open_path: ?[]const u8, file: std.Io.File, buffer: []u8, cleanup: *?Cleanup) !*Map {
    const written = try writeFile(a, input, plan, role, tier, binding, io, file, buffer);
    defer if (written.checksums) |c| a.free(c);
    const size = std.math.cast(usize, written.descriptor.plan.bytes) orelse return error.MapTooLarge;
    const proof = try integrity.Index.create(a, written.descriptor.digest, size, written.checksums.?[0..written.checksum_count]);
    for (proof.checked) |*flag| flag.store(1, .release);
    proof.remaining.store(0, .release);
    proof.complete.store(true, .release);
    errdefer proof.destroy();

    if (encrypted_io.EncryptedStorageIo.isEncryptedIo(io) and open_dir != null and open_path != null) {
        const index_start = std.math.cast(usize, written.descriptor.plan.index_offset) orelse return error.MapTooLarge;
        const rf = try open_dir.?.openFile(io, open_path.?, .{ .mode = .read_only });
        errdefer rf.close(io);
        const idx_len = size - index_start;
        const idx_bytes = try a.alloc(u8, idx_len);
        errdefer a.free(idx_bytes);
        if (try rf.readPositionalAll(io, idx_bytes, index_start) != idx_len) return error.CorruptMap;
        const self = try a.create(Map);
        self.* = .{
            .allocator = a,
            .io = io,
            .backing = .{ .paged = .{
                .file = rf,
                .owns_file = true,
                .size = size,
                .index_start = index_start,
                .index_bytes = idx_bytes,
            } },
            .descriptor = written.descriptor,
            .file_digest = written.file_digest,
            .cleanup = cleanup.*,
            .verification = proof,
        };
        cleanup.* = null;
        return self;
    }

    var mapping = try file.createMemoryMap(io, .{ .len = size, .protection = .{ .read = true, .write = false } });
    errdefer mapping.destroy(io);
    const self = try a.create(Map);
    self.* = .{ .allocator = a, .io = io, .backing = .{ .mapped = mapping }, .descriptor = written.descriptor, .file_digest = written.file_digest, .cleanup = cleanup.*, .verification = proof };
    cleanup.* = null;
    return self;
}

fn writeFile(a: A, input: anytype, plan: Plan, role: Role, tier: WriteTier, binding: Binding, io: std.Io, file: std.Io.File, buffer: []u8) !Written {
    if (buffer.len == 0) return error.EmptyIOBuffer;
    const crc_buf = try a.alloc(u32, try integrity.Index.count(plan.bytes));
    errdefer a.free(crc_buf);
    var sink = Sink{ .io = io, .file = file, .buffer = buffer, .checksums = crc_buf };
    var header: [header_bytes]u8 = @splat(0);
    @memcpy(header[0..8], magic);
    std.mem.writeInt(u16, header[8..10], @backingInt(role), .little);
    @memcpy(header[16..48], &binding.schema);
    std.mem.writeInt(u64, header[48..56], binding.scope, .little);
    std.mem.writeInt(u64, header[56..64], binding.cut, .little);
    @memcpy(header[64..96], &binding.content);
    @memcpy(header[96..128], &binding.stats);
    std.mem.writeInt(u64, header[128..136], plan.records, .little);
    try sink.put(&header);

    var index_data: std.ArrayList(u8) = .empty;
    defer index_data.deinit(a);
    var index_offsets: std.ArrayList(u32) = .empty;
    defer index_offsets.deinit(a);
    var use_mem_index = true;

    var block_buf: [blk_codec.target_block_bytes]u8 = undefined;
    var comp_buf: [lz4_block_bound]u8 = undefined;
    const block_codec = roleCodec(role, tier);
    var block_used: usize = 0;
    var restarts: [blk_codec.max_restarts_per_block]u32 = undefined;
    var state: blk_codec.BlockState = .{};
    var cur_block_offset: u64 = header_bytes;
    var first_key_buf: [blk_codec.max_prefix_key_bytes]u8 = undefined;
    var first_key_len: usize = 0;
    var first_key_in_mem: bool = false;

    const recordIndex = struct {
        fn push(alloc: A, mem_flag: *bool, idx_data: *std.ArrayList(u8), idx_offs: *std.ArrayList(u32), block_off: u64, fkey: []const u8) void {
            if (!mem_flag.*) return;
            const rel = std.math.cast(u32, idx_data.items.len) orelse {
                mem_flag.* = false;
                return;
            };
            idx_offs.append(alloc, rel) catch {
                mem_flag.* = false;
                return;
            };
            var hdr: [12]u8 = undefined;
            std.mem.writeInt(u64, hdr[0..8], block_off, .little);
            std.mem.writeInt(u32, hdr[8..12], @intCast(fkey.len), .little);
            idx_data.ensureUnusedCapacity(alloc, 12 + fkey.len) catch {
                mem_flag.* = false;
                return;
            };
            idx_data.appendSliceAssumeCapacity(&hdr);
            idx_data.appendSliceAssumeCapacity(fkey);
        }
    }.push;

    var zstd_comp: ?zstd.Compressor = null;
    defer if (zstd_comp) |*c| c.deinit();

    const flushBufferedBlock = struct {
        fn run(alloc: ?A, comp: *?zstd.Compressor, s: *Sink, st: *blk_codec.BlockState, bbuf: *[blk_codec.target_block_bytes]u8, cbuf: *[lz4_block_bound]u8, bused: *usize, rbuf: []const u32, codec_kind: Codec) !void {
            const blen = st.finishedBytes();
            std.debug.assert(bused.* == st.entries_bytes and blen <= blk_codec.target_block_bytes);
            var pos = bused.*;
            for (rbuf[0..st.restarts]) |off| {
                std.mem.writeInt(u32, bbuf[pos..][0..4], off, .little);
                pos += 4;
            }
            std.mem.writeInt(u32, bbuf[pos..][0..4], @intCast(st.restarts), .little);
            pos += 4;
            std.debug.assert(pos == blen);

            const raw = bbuf[0..blen];
            if (blen >= 64) {
                const comp_written: ?usize = switch (codec_kind) {
                    .raw => null,
                    .lz4 => blk_c: {
                        const n = lz4.lz4Compress(raw, cbuf).written;
                        break :blk_c if (n < blen) n else null;
                    },
                    .zstd => blk_z: {
                        const a_val = alloc orelse break :blk_z null;
                        if (comp.* == null) comp.* = zstd.Compressor.init(a_val) catch break :blk_z null;
                        break :blk_z comp.*.?.compressBlock(raw, cbuf[0..blen]);
                    },
                };
                if (comp_written) |n| {
                    try s.int(u32, @intCast(blen));
                    try s.int(u32, @as(u32, @intCast(n)) | (@as(u32, @intFromEnum(codec_kind)) << codec_shift));
                    try s.put(cbuf[0..n]);
                    bused.* = 0;
                    st.reset();
                    return;
                }
            }
            try s.int(u32, @intCast(blen));
            try s.int(u32, @intCast(blen));
            try s.put(raw);
            bused.* = 0;
            st.reset();
        }
    }.run;

    var rows = input.iterator("");
    defer deinitIfPresent(&rows);
    var count: u64 = 0;
    var num_blocks: u32 = 0;
    while (try next(&rows)) |row| {
        const decision = try state.decide(row.key, row.value.len);
        if (decision.split_first) {
            if (first_key_in_mem) {
                recordIndex(a, &use_mem_index, &index_data, &index_offsets, cur_block_offset, first_key_buf[0..first_key_len]);
            }
            try flushBufferedBlock(a, &zstd_comp, &sink, &state, &block_buf, &comp_buf, &block_used, &restarts, block_codec);
            num_blocks += 1;
            first_key_in_mem = false;
        }

        if (state.entries == 0) {
            cur_block_offset = sink.position();
            // Handle single oversized entry (> target_block_bytes) by streaming raw directly.
            if (decision.entry_bytes + 8 > blk_codec.target_block_bytes) {
                const blen: u32 = std.math.cast(u32, decision.entry_bytes + 8) orelse return error.MapRecordTooLarge;
                if (blen > max_stored_len) return error.MapRecordTooLarge;
                recordIndex(a, &use_mem_index, &index_data, &index_offsets, cur_block_offset, row.key);
                try sink.int(u32, blen);
                try sink.int(u32, blen); // raw uncompressed
                var ehdr: [15]u8 = undefined;
                var n: usize = 0;
                n += blk_codec.encodeVarint(ehdr[n..], 0);
                n += blk_codec.encodeVarint(ehdr[n..], @intCast(row.key.len));
                n += blk_codec.encodeVarint(ehdr[n..], @intCast(row.value.len));
                try sink.put(ehdr[0..n]);
                try sink.put(row.key);
                try sink.put(row.value);
                try sink.int(u32, 0); // restart[0] = 0
                try sink.int(u32, 1); // num_restarts = 1
                num_blocks += 1;
                count += 1;
                continue;
            }
            if (row.key.len <= blk_codec.max_prefix_key_bytes) {
                @memcpy(first_key_buf[0..row.key.len], row.key);
                first_key_len = row.key.len;
                first_key_in_mem = true;
            } else {
                recordIndex(a, &use_mem_index, &index_data, &index_offsets, cur_block_offset, row.key);
                first_key_in_mem = false;
            }
        }

        if (decision.is_restart) {
            restarts[state.restarts] = @intCast(block_used);
        }
        var n = block_used;
        n += blk_codec.encodeVarint(block_buf[n..], decision.shared);
        n += blk_codec.encodeVarint(block_buf[n..], decision.unshared);
        n += blk_codec.encodeVarint(block_buf[n..], @intCast(row.value.len));
        @memcpy(block_buf[n..][0..decision.unshared], row.key[decision.shared..]);
        n += decision.unshared;
        @memcpy(block_buf[n..][0..row.value.len], row.value);
        n += row.value.len;
        block_used = n;
        state.record(row.key, decision);
        count += 1;
    }

    if (state.entries > 0) {
        if (first_key_in_mem) {
            recordIndex(a, &use_mem_index, &index_data, &index_offsets, cur_block_offset, first_key_buf[0..first_key_len]);
        }
        try flushBufferedBlock(a, &zstd_comp, &sink, &state, &block_buf, &comp_buf, &block_used, &restarts, block_codec);
        num_blocks += 1;
    }

    const actual_index_offset = sink.position();
    if (count != plan.records or actual_index_offset > plan.index_offset) return error.ChangedMapInput;

    // Emit sparse block index.
    if (use_mem_index and index_offsets.items.len == num_blocks) {
        try sink.put(index_data.items);
        for (index_offsets.items) |off| try sink.int(u32, off);
    } else if (num_blocks > 0) {
        // Positional streaming fallback: scan written blocks without whole-file `mmap`
        // (keeps both plaintext and `BREAT002` encrypted writes bounded in RAM).
        try sink.flush();
        const body_size = actual_index_offset;
        var fallback_dec: ?zstd.Decompressor = null;
        defer if (fallback_dec) |*d| d.deinit();

        const readFirstKey = struct {
            fn nextBlock(
                alloc: A,
                dec: *?zstd.Decompressor,
                io_: std.Io,
                f: std.Io.File,
                bsize: u64,
                off: u64,
                bbuf: *[blk_codec.target_block_bytes]u8,
                cbuf: *[lz4_block_bound]u8,
                oversized_out: *?[]u8,
            ) !struct { fkey: []const u8, next_off: u64 } {
                oversized_out.* = null;
                if (bsize - off < block_header_bytes) return error.ChangedMapInput;
                var hdr: [block_header_bytes]u8 = undefined;
                if ((f.readPositionalAll(io_, &hdr, off) catch return error.ChangedMapInput) != block_header_bytes) return error.ChangedMapInput;
                const raw_len: usize = read(u32, &hdr, 0);
                const word = read(u32, &hdr, 4);
                const ckind = decodeCodec(word) catch return error.ChangedMapInput;
                const stored_len: usize = word & max_stored_len;
                if (stored_len == 0 or stored_len > bsize - off - block_header_bytes) return error.ChangedMapInput;
                const next_off = off + block_header_bytes + stored_len;

                const payload: []const u8 = if (stored_len <= cbuf.len) blk_s: {
                    if ((f.readPositionalAll(io_, cbuf[0..stored_len], off + block_header_bytes) catch return error.ChangedMapInput) != stored_len) return error.ChangedMapInput;
                    break :blk_s cbuf[0..stored_len];
                } else {
                    if (ckind != .raw) return error.ChangedMapInput;
                    // Oversized raw block: decode first-entry varint header + key directly.
                    var ehdr: [15]u8 = undefined;
                    const want_hdr: usize = @min(stored_len, ehdr.len);
                    if ((f.readPositionalAll(io_, ehdr[0..want_hdr], off + block_header_bytes) catch return error.ChangedMapInput) != want_hdr) return error.ChangedMapInput;
                    var pos: usize = 0;
                    const shared = blk_codec.decodeVarint(ehdr[0..want_hdr], &pos) catch return error.ChangedMapInput;
                    const unshared = blk_codec.decodeVarint(ehdr[0..want_hdr], &pos) catch return error.ChangedMapInput;
                    _ = blk_codec.decodeVarint(ehdr[0..want_hdr], &pos) catch return error.ChangedMapInput;
                    if (shared != 0 or unshared > stored_len - pos) return error.ChangedMapInput;
                    const key_buf = try alloc.alloc(u8, unshared);
                    errdefer alloc.free(key_buf);
                    if ((f.readPositionalAll(io_, key_buf, off + block_header_bytes + pos) catch return error.ChangedMapInput) != unshared) return error.ChangedMapInput;
                    oversized_out.* = key_buf;
                    return .{ .fkey = key_buf, .next_off = next_off };
                };

                const block_slice: []const u8 = if (ckind != .raw) blk_d: {
                    if (raw_len > blk_codec.target_block_bytes) return error.ChangedMapInput;
                    if (ckind == .zstd) {
                        decompressBlock(alloc, dec, ckind, payload, bbuf[0..raw_len]) catch return error.ChangedMapInput;
                    } else {
                        lz4.lz4Decompress(payload, bbuf[0..raw_len]) catch return error.ChangedMapInput;
                    }
                    break :blk_d bbuf[0..raw_len];
                } else payload;
                const fkey = blk_codec.firstKey(block_slice) catch return error.ChangedMapInput;
                return .{ .fkey = fkey, .next_off = next_off };
            }
        }.nextBlock;

        // Pass 1: emit index entries.
        var off: u64 = header_bytes;
        var seen: u32 = 0;
        while (off < body_size) {
            var big: ?[]u8 = null;
            defer if (big) |b| a.free(b);
            const rec = try readFirstKey(a, &fallback_dec, io, file, body_size, off, &block_buf, &comp_buf, &big);
            try sink.int(u64, off);
            try sink.int(u32, @intCast(rec.fkey.len));
            try sink.put(rec.fkey);
            off = rec.next_off;
            seen += 1;
        }
        if (seen != num_blocks or off != body_size) return error.ChangedMapInput;

        // Pass 2: emit relative u32 offsets of each index entry.
        off = header_bytes;
        var rel: u32 = 0;
        while (off < body_size) {
            var big: ?[]u8 = null;
            defer if (big) |b| a.free(b);
            const rec = try readFirstKey(a, &fallback_dec, io, file, body_size, off, &block_buf, &comp_buf, &big);
            try sink.int(u32, rel);
            rel += @intCast(12 + rec.fkey.len);
            off = rec.next_off;
        }
    }

    const actual_bytes = try std.math.add(u64, try std.math.add(u64, sink.position(), index_footer_bytes), digest_bytes);
    if (actual_bytes > plan.bytes) return error.ChangedMapInput;
    try sink.int(u32, num_blocks);
    try sink.int(u64, actual_index_offset);
    try sink.int(u64, actual_bytes);
    const digest = sink.bodyDigest();
    try sink.put(&digest);
    try sink.flush();
    const crc_count = sink.finishCrcs();
    try file.setLength(io, actual_bytes);
    const actual_plan = Plan{ .records = count, .index_offset = actual_index_offset, .bytes = actual_bytes };
    return .{
        .descriptor = .{ .role = role, .binding = binding, .plan = actual_plan, .digest = digest },
        .file_digest = sink.hash.finalResult(),
        .checksums = crc_buf,
        .checksum_count = crc_count,
    };
}

pub const Map = struct {
    /// Borrowed on-disk source for zero-copy hardlink ingestion into restart
    /// bundles. Valid only while the map's `cleanup` lease pins the owning Files.
    pub const FileSource = struct {
        directory: std.Io.Dir,
        path: []const u8,
    };
    const Paged = struct {
        file: std.Io.File,
        owns_file: bool,
        size: usize,
        index_start: usize,
        /// Heap-owned copy of `file[index_start..size]` (sparse block index + footer + digest).
        index_bytes: []u8,
    };
    const Backing = union(enum) {
        mapped: std.Io.File.MemoryMap,
        paged: Paged,
    };

    allocator: A,
    references: std.atomic.Value(usize) = .init(1),
    io: std.Io,
    backing: Backing,
    descriptor: Descriptor,
    /// The local writer's identity for the entire immutable file, including its footer.
    file_digest: ?[32]u8 = null,
    file_source: ?FileSource = null,
    store_backed: bool = false,
    cleanup: ?Cleanup,
    verification: ?*integrity.Index = null,
    registration: @import("component_receipt.zig").Slot = .{},

    pub fn mappedBytes(self: *const Map) ?[]const u8 {
        return switch (self.backing) {
            .mapped => |m| m.memory,
            .paged => null,
        };
    }

    pub fn pagedFile(self: *const Map) ?std.Io.File {
        return switch (self.backing) {
            .mapped => null,
            .paged => |p| p.file,
        };
    }

    /// The local manifest owns the builder's shape proof and range checksums.
    /// Every touched range is authenticated before offsets or payload are consumed.
    /// When `io` is `EncryptedStorageIo`, reads only the tiny sparse block index
    /// into RAM and serves data blocks via positional reads through the bounded chunk cache.
    pub fn openIndexed(a: A, io: std.Io, file: std.Io.File, expected: Descriptor, checksums: []const u32, cleanup: *?Cleanup) !*Map {
        const size = std.math.cast(usize, expected.plan.bytes) orelse return error.MapTooLarge;
        if (size < header_bytes + index_footer_bytes + digest_bytes or try file.length(io) != size) return error.CorruptMap;
        const proof = try integrity.Index.create(a, expected.digest, size, checksums);
        errdefer proof.destroy();

        if (encrypted_io.EncryptedStorageIo.isEncryptedIo(io)) {
            const index_start = std.math.cast(usize, expected.plan.index_offset) orelse return error.CorruptMap;
            if (index_start < header_bytes or index_start > size - digest_bytes - index_footer_bytes) return error.CorruptMap;
            try proof.verifyFile(io, file, 0, header_bytes);
            var hdr_buf: [header_bytes]u8 = undefined;
            if (try file.readPositionalAll(io, &hdr_buf, 0) != header_bytes) return error.CorruptMap;
            try verifyHeaderSlice(&hdr_buf, size, expected);
            try proof.verifyFile(io, file, size - digest_bytes - index_footer_bytes, index_footer_bytes + digest_bytes);
            const idx_len = size - index_start;
            const idx_bytes = try a.alloc(u8, idx_len);
            errdefer a.free(idx_bytes);
            if (try file.readPositionalAll(io, idx_bytes, index_start) != idx_len) return error.CorruptMap;
            if (!std.mem.eql(u8, &expected.digest, idx_bytes[idx_len - digest_bytes ..])) return error.CorruptMap;
            const footer_at = idx_len - digest_bytes - index_footer_bytes;
            const num_blocks: usize = read(u32, idx_bytes, footer_at);
            const blocks_end = read(u64, idx_bytes, footer_at + 4);
            const total_bytes = read(u64, idx_bytes, footer_at + 12);
            if (blocks_end != expected.plan.index_offset or total_bytes != expected.plan.bytes) return error.CorruptMap;
            if ((expected.plan.records == 0) != (num_blocks == 0)) return error.CorruptMap;
            const self = try a.create(Map);
            self.* = .{
                .allocator = a,
                .io = io,
                .backing = .{ .paged = .{
                    .file = file,
                    .owns_file = false,
                    .size = size,
                    .index_start = index_start,
                    .index_bytes = idx_bytes,
                } },
                .descriptor = expected,
                .cleanup = cleanup.*,
                .verification = proof,
            };
            cleanup.* = null;
            return self;
        }

        var mapping = try file.createMemoryMap(io, .{ .len = size, .protection = .{ .read = true, .write = false } });
        errdefer mapping.destroy(io);
        try proof.verifyMapping(&mapping, 0, header_bytes);
        try verifyHeaderSlice(mapping.memory, mapping.memory.len, expected);
        try proof.verifyMapping(&mapping, size - digest_bytes - index_footer_bytes, index_footer_bytes + digest_bytes);
        if (!std.mem.eql(u8, &expected.digest, mapping.memory[size - digest_bytes ..])) return error.CorruptMap;
        const footer_at = size - digest_bytes - index_footer_bytes;
        const num_blocks: usize = read(u32, mapping.memory, footer_at);
        const blocks_end = read(u64, mapping.memory, footer_at + 4);
        const total_bytes = read(u64, mapping.memory, footer_at + 12);
        if (blocks_end != expected.plan.index_offset or total_bytes != expected.plan.bytes) return error.CorruptMap;
        if ((expected.plan.records == 0) != (num_blocks == 0)) return error.CorruptMap;
        const self = try a.create(Map);
        self.* = .{ .allocator = a, .io = io, .backing = .{ .mapped = mapping }, .descriptor = expected, .cleanup = cleanup.*, .verification = proof };
        cleanup.* = null;
        return self;
    }

    pub fn retain(self: *Map) error{TooManyReaders}!*Map {
        var old = self.references.load(.monotonic);
        while (true) {
            if (old == std.math.maxInt(usize)) return error.TooManyReaders;
            if (self.references.cmpxchgWeak(old, old + 1, .monotonic, .monotonic)) |actual| old = actual else return self;
        }
    }

    /// IO/reclaim worker, after the last actual query borrow.
    pub fn release(self: *Map) void {
        const old = self.references.fetchSub(1, .acq_rel);
        std.debug.assert(old != 0);
        if (old != 1) return;
        self.registration.deinit();
        switch (self.backing) {
            .mapped => |*m| m.destroy(self.io),
            .paged => |p| {
                self.allocator.free(p.index_bytes);
                if (p.owns_file) p.file.close(self.io);
            },
        }
        if (self.verification) |index| index.destroy();
        if (self.cleanup) |cleanup| cleanup.run(cleanup.context);
        self.allocator.destroy(self);
    }

    const IndexMeta = struct {
        index_start: usize,
        offsets_start: usize,
        num_blocks: usize,
    };

    inline fn indexMeta(self: *const Map) ReadError!IndexMeta {
        const footer_at: usize = switch (self.backing) {
            .mapped => |m| m.memory.len - digest_bytes - index_footer_bytes,
            .paged => |p| p.size - digest_bytes - index_footer_bytes,
        };
        const num_blocks: usize = switch (self.backing) {
            .mapped => |m| read(u32, m.memory, footer_at),
            .paged => |p| read(u32, p.index_bytes, footer_at - p.index_start),
        };
        const index_start: usize = @intCast(self.descriptor.plan.index_offset);
        const offsets_bytes = std.math.mul(usize, num_blocks, 4) catch return error.CorruptMap;
        if (offsets_bytes > footer_at - index_start) return error.CorruptMap;
        return .{ .index_start = index_start, .offsets_start = footer_at - offsets_bytes, .num_blocks = num_blocks };
    }

    const IndexEntry = struct {
        block_offset: usize,
        first_key: []const u8,
    };

    inline fn verifyRange(self: *const Map, at: u64, length: u64) ReadError!void {
        if (self.verification) |proof| if (!proof.complete.load(.acquire)) {
            switch (self.backing) {
                .mapped => |*m| try proof.verifyMapping(m, at, length),
                .paged => |p| proof.verifyFile(self.io, p.file, at, length) catch |err| return switch (err) {
                    error.CorruptVerifiedFile => error.CorruptVerifiedFile,
                    error.CorruptVerifiedBlock => error.CorruptVerifiedBlock,
                    else => error.CorruptMap,
                },
            }
        };
    }

    inline fn readIndexEntry(self: *const Map, meta: IndexMeta, idx: usize, comptime trusted: bool) ReadError!IndexEntry {
        const off_pos = meta.offsets_start + idx * 4;
        if (!trusted) try self.verifyRange(off_pos, 4);
        const slice: []const u8 = switch (self.backing) {
            .mapped => |m| m.memory,
            .paged => |p| p.index_bytes,
        };
        const base_off: usize = switch (self.backing) {
            .mapped => 0,
            .paged => |p| p.index_start,
        };
        const rel: usize = read(u32, slice, off_pos - base_off);
        if (rel > meta.offsets_start - meta.index_start or meta.offsets_start - meta.index_start - rel < 12) return error.CorruptMap;
        const pos = meta.index_start + rel;
        if (!trusted) try self.verifyRange(pos, 12);
        const block_off: usize = std.math.cast(usize, read(u64, slice, pos - base_off)) orelse return error.CorruptMap;
        const key_len: usize = read(u32, slice, pos - base_off + 8);
        if (key_len > meta.offsets_start - (pos + 12)) return error.CorruptMap;
        if (!trusted) try self.verifyRange(pos + 12, key_len);
        return .{ .block_offset = block_off, .first_key = slice[pos - base_off + 12 ..][0..key_len] };
    }

    const BlockFrame = struct {
        raw_len: usize,
        codec: Codec,
        payload: []const u8,
        paged_scratch: bool = false,
    };

    const paged_stack_bytes: usize = 24 * 1024;

    inline fn readBlockFrame(
        self: *const Map,
        block_offset: usize,
        comptime trusted: bool,
        stack_buf: *[paged_stack_bytes]u8,
        heap_buf: *?[]u8,
    ) ReadError!BlockFrame {
        const body_end: usize = @intCast(self.descriptor.plan.index_offset);
        if (block_offset < header_bytes or block_offset > body_end or body_end - block_offset < block_header_bytes) return error.CorruptMap;
        if (!trusted) try self.verifyRange(block_offset, block_header_bytes);

        const avail = body_end - block_offset - block_header_bytes;
        switch (self.backing) {
            .mapped => |m| {
                const data = m.memory;
                const bh = try decodeBlockHeader(data[block_offset..][0..block_header_bytes], avail);
                if (!trusted) try self.verifyRange(block_offset + block_header_bytes, bh.stored_len);
                return .{
                    .raw_len = bh.raw_len,
                    .codec = bh.codec,
                    .payload = data[block_offset + block_header_bytes ..][0..bh.stored_len],
                    .paged_scratch = false,
                };
            },
            .paged => |p| {
                var hdr: [block_header_bytes]u8 = undefined;
                if ((p.file.readPositionalAll(self.io, &hdr, block_offset) catch return error.CorruptMap) != block_header_bytes) return error.CorruptMap;
                const bh = try decodeBlockHeader(&hdr, avail);
                if (!trusted) try self.verifyRange(block_offset + block_header_bytes, bh.stored_len);
                const dst: []u8 = if (bh.stored_len <= stack_buf.len) stack_buf[0..bh.stored_len] else blk_h: {
                    heap_buf.* = try self.allocator.alloc(u8, bh.stored_len);
                    break :blk_h heap_buf.*.?;
                };
                if ((p.file.readPositionalAll(self.io, dst, block_offset + block_header_bytes) catch return error.CorruptMap) != bh.stored_len) return error.CorruptMap;
                return .{
                    .raw_len = bh.raw_len,
                    .codec = bh.codec,
                    .payload = dst,
                    .paged_scratch = true,
                };
            },
        }
    }

    fn decodeBlockInto(self: *const Map, frame: BlockFrame, scratch_buf: *?[]u8, zstd_dec: *?zstd.Decompressor) ReadError![]const u8 {
        if (frame.codec == .raw and !frame.paged_scratch) return frame.payload;
        if (scratch_buf.* == null or scratch_buf.*.?.len < frame.raw_len) {
            if (scratch_buf.*) |old| self.allocator.free(old);
            scratch_buf.* = null;
            const alloc_len = @max(frame.raw_len, blk_codec.target_block_bytes);
            scratch_buf.* = try self.allocator.alloc(u8, alloc_len);
        }
        const dst = scratch_buf.*.?.ptr[0..frame.raw_len];
        if (frame.codec == .raw) {
            @memcpy(dst, frame.payload);
            return dst;
        }
        try decompressBlock(self.allocator, zstd_dec, frame.codec, frame.payload, dst);
        return dst;
    }

    /// Finds the index of the last block whose `first_key <= key`, or `null` if
    /// the map is empty or `key < block[0].first_key`.
    fn findBlock(self: *const Map, meta: IndexMeta, key: []const u8, comptime trusted: bool) ReadError!?usize {
        if (meta.num_blocks == 0) return null;
        const first = try self.readIndexEntry(meta, 0, trusted);
        if (byte_order.order(key, first.first_key) == .lt) return null;
        var lo: usize = 0;
        var hi: usize = meta.num_blocks - 1;
        while (lo < hi) {
            const mid = lo + (hi - lo + 1) / 2;
            const entry = try self.readIndexEntry(meta, mid, trusted);
            if (byte_order.order(entry.first_key, key) != .gt) lo = mid else hi = mid - 1;
        }
        return lo;
    }

    pub fn get(self: *const Map, key: []const u8) ReadError!?Value {
        const verified = if (self.verification) |proof| proof.complete.load(.acquire) else true;
        return if (verified) self.lookupMode(true, key, true) else self.lookupMode(false, key, true);
    }

    pub fn contains(self: *const Map, key: []const u8) ReadError!bool {
        const verified = if (self.verification) |proof| proof.complete.load(.acquire) else true;
        return if (verified) self.lookupMode(true, key, false) else self.lookupMode(false, key, false);
    }

    fn decodeBlockFrame(
        self: *const Map,
        frame: BlockFrame,
        stack_buf: *[blk_codec.target_block_bytes]u8,
        heap_buf: *?[]u8,
    ) ReadError!struct { bytes: []const u8, borrowed: bool } {
        if (frame.codec == .raw) {
            return .{ .bytes = frame.payload, .borrowed = !frame.paged_scratch };
        }
        const dst: []u8 = if (frame.raw_len <= stack_buf.len) stack_buf[0..frame.raw_len] else blk_h: {
            heap_buf.* = try self.allocator.alloc(u8, frame.raw_len);
            break :blk_h heap_buf.*.?;
        };
        try decompressBlockOnce(self.allocator, frame.codec, frame.payload, dst);
        return .{ .bytes = dst, .borrowed = false };
    }

    fn lookupMode(self: *const Map, comptime trusted: bool, key: []const u8, comptime want_value: bool) ReadError!(if (want_value) ?Value else bool) {
        if (self.descriptor.plan.records == 0) return if (want_value) null else false;
        const meta = try self.indexMeta();
        const bidx = try self.findBlock(meta, key, trusted) orelse return if (want_value) null else false;
        const entry = try self.readIndexEntry(meta, bidx, trusted);
        var paged_stack: [paged_stack_bytes]u8 = undefined;
        var paged_heap: ?[]u8 = null;
        defer if (paged_heap) |hb| self.allocator.free(hb);
        const frame = try self.readBlockFrame(entry.block_offset, trusted, &paged_stack, &paged_heap);
        var decomp_stack: [blk_codec.target_block_bytes]u8 = undefined;
        var decomp_heap: ?[]u8 = null;
        defer if (decomp_heap) |hb| self.allocator.free(hb);
        const decoded = try self.decodeBlockFrame(frame, &decomp_stack, &decomp_heap);
        const found = try blk_codec.get(decoded.bytes, key) orelse return if (want_value) null else false;
        if (!want_value) return true;
        if (decoded.borrowed or found.len == 0) return .{ .bytes = found };
        const dup = try self.allocator.dupe(u8, found);
        return .{ .bytes = dup, .owned = .{ .a = self.allocator, .slice = dup } };
    }

    /// Job-local search position borrowing one immutable map. Caches the last
    /// accessed (decompressed) block so clustered/sorted probes bypass both the
    /// sparse block index and LZ4 decompression completely.
    pub const Search = struct {
        map: *const Map,
        verified: bool = false,
        cached_block_idx: ?usize = null,
        cached_block: []const u8 = &.{},
        cached_first_key: []const u8 = &.{},
        cached_next_first_key: ?[]const u8 = null,
        decompressed: ?[]u8 = null,
        zstd_dec: ?zstd.Decompressor = null,

        pub fn init(map: *const Map) Search {
            const verified = if (map.verification) |proof| proof.complete.load(.acquire) else true;
            return .{ .map = map, .verified = verified };
        }

        pub fn deinit(self: *Search) void {
            if (self.zstd_dec) |*d| {
                d.deinit();
                self.zstd_dec = null;
            }
            if (self.decompressed) |buf| self.map.allocator.free(buf);
            self.decompressed = null;
            self.cached_block_idx = null;
            self.cached_block = &.{};
        }

        fn selectBlock(self: *Search, key: []const u8) ReadError!?usize {
            if (self.map.descriptor.plan.records == 0) return null;
            if (!self.verified) if (self.map.verification) |proof| if (proof.complete.load(.acquire)) {
                self.verified = true;
            };
            if (self.cached_block_idx) |bidx| {
                if (byte_order.order(key, self.cached_first_key) != .lt) {
                    if (self.cached_next_first_key == null or byte_order.order(key, self.cached_next_first_key.?) == .lt) {
                        return bidx;
                    }
                }
            }
            const meta = try self.map.indexMeta();
            const bidx = if (self.verified)
                (try self.map.findBlock(meta, key, true)) orelse return null
            else
                (try self.map.findBlock(meta, key, false)) orelse return null;
            const entry = if (self.verified) try self.map.readIndexEntry(meta, bidx, true) else try self.map.readIndexEntry(meta, bidx, false);
            var paged_stack: [paged_stack_bytes]u8 = undefined;
            var paged_heap: ?[]u8 = null;
            defer if (paged_heap) |hb| self.map.allocator.free(hb);
            const frame = if (self.verified)
                try self.map.readBlockFrame(entry.block_offset, true, &paged_stack, &paged_heap)
            else
                try self.map.readBlockFrame(entry.block_offset, false, &paged_stack, &paged_heap);
            const next_first: ?[]const u8 = if (bidx + 1 < meta.num_blocks)
                (if (self.verified) try self.map.readIndexEntry(meta, bidx + 1, true) else try self.map.readIndexEntry(meta, bidx + 1, false)).first_key
            else
                null;
            self.cached_block_idx = null;
            self.cached_block = &.{};
            const slice = try self.map.decodeBlockInto(frame, &self.decompressed, &self.zstd_dec);
            self.cached_block_idx = bidx;
            self.cached_block = slice;
            self.cached_first_key = entry.first_key;
            self.cached_next_first_key = next_first;
            return bidx;
        }

        pub fn get(self: *Search, key: []const u8) ReadError!?[]const u8 {
            if ((try self.selectBlock(key)) == null) return null;
            return try blk_codec.get(self.cached_block, key);
        }

        pub fn iterator(self: *Search, from: []const u8) Iterator {
            return self.map.iterator(from);
        }
    };

    pub const Iterator = struct {
        map: ?*const Map = null,
        meta: IndexMeta = .{ .index_start = 0, .offsets_start = 0, .num_blocks = 0 },
        block_idx: usize = 0,
        block_iter: blk_codec.BlockIterator = .{},
        decompressed: ?[]u8 = null,
        zstd_dec: ?zstd.Decompressor = null,
        owner_allocator: ?A = null,
        verified: bool = false,
        failure: ?ReadError = null,

        pub fn deinit(self: *Iterator) void {
            if (self.zstd_dec) |*d| {
                d.deinit();
                self.zstd_dec = null;
            }
            if (self.decompressed) |buf| {
                self.owner_allocator.?.free(buf);
                self.decompressed = null;
            }
            self.map = null;
        }

        fn loadCurrentBlock(self: *Iterator, from: ?[]const u8) ReadError!void {
            const map = self.map orelse return;
            const entry = if (self.verified) try map.readIndexEntry(self.meta, self.block_idx, true) else try map.readIndexEntry(self.meta, self.block_idx, false);
            var paged_stack: [paged_stack_bytes]u8 = undefined;
            var paged_heap: ?[]u8 = null;
            defer if (paged_heap) |hb| map.allocator.free(hb);
            const frame = if (self.verified)
                try map.readBlockFrame(entry.block_offset, true, &paged_stack, &paged_heap)
            else
                try map.readBlockFrame(entry.block_offset, false, &paged_stack, &paged_heap);
            const slice = try map.decodeBlockInto(frame, &self.decompressed, &self.zstd_dec);
            if (from) |target| {
                self.block_iter = try blk_codec.BlockIterator.seek(slice, target);
                if (self.block_iter.pos >= self.block_iter.entries_end) {
                    try self.advanceBlock();
                }
            } else {
                self.block_iter = try blk_codec.BlockIterator.initStart(slice);
            }
        }

        fn advanceBlock(self: *Iterator) ReadError!void {
            const map = self.map orelse return;
            self.block_idx += 1;
            if (self.block_idx >= self.meta.num_blocks) {
                self.map = null;
                return;
            }
            const entry = if (self.verified) try map.readIndexEntry(self.meta, self.block_idx, true) else try map.readIndexEntry(self.meta, self.block_idx, false);
            var paged_stack: [paged_stack_bytes]u8 = undefined;
            var paged_heap: ?[]u8 = null;
            defer if (paged_heap) |hb| map.allocator.free(hb);
            const frame = if (self.verified)
                try map.readBlockFrame(entry.block_offset, true, &paged_stack, &paged_heap)
            else
                try map.readBlockFrame(entry.block_offset, false, &paged_stack, &paged_heap);
            const slice = try map.decodeBlockInto(frame, &self.decompressed, &self.zstd_dec);
            self.block_iter = try blk_codec.BlockIterator.initStart(slice);
        }

        pub fn next(self: *Iterator) ReadError!?Entry {
            if (self.failure) |err| return err;
            if (self.map == null) return null;
            if (try self.block_iter.next()) |entry| return entry;
            try self.advanceBlock();
            if (self.map == null) return null;
            return try self.block_iter.next();
        }
    };

    fn iteratorStart(self: *const Map) Iterator {
        if (self.descriptor.plan.records == 0) return .{};
        const verified = if (self.verification) |proof| proof.complete.load(.acquire) else true;
        const meta = self.indexMeta() catch |err| return .{ .failure = err };
        if (meta.num_blocks == 0) return .{};
        var out = Iterator{
            .map = self,
            .meta = meta,
            .block_idx = 0,
            .owner_allocator = self.allocator,
            .verified = verified,
        };
        out.loadCurrentBlock(null) catch |err| {
            out.deinit();
            return .{ .failure = err };
        };
        return out;
    }

    pub fn iterator(self: *const Map, from: []const u8) Iterator {
        if (self.descriptor.plan.records == 0) return .{};
        if (from.len == 0) return self.iteratorStart();
        const verified = if (self.verification) |proof| proof.complete.load(.acquire) else true;
        const meta = self.indexMeta() catch |err| return .{ .failure = err };
        const bidx = (if (verified) self.findBlock(meta, from, true) else self.findBlock(meta, from, false)) catch |err| return .{ .failure = err };
        if (bidx == null) return self.iteratorStart();
        var out = Iterator{
            .map = self,
            .meta = meta,
            .block_idx = bidx.?,
            .owner_allocator = self.allocator,
            .verified = verified,
        };
        out.loadCurrentBlock(from) catch |err| {
            out.deinit();
            return .{ .failure = err };
        };
        return out;
    }
};

fn verifyHeaderSlice(bytes: []const u8, total_len: usize, expected: Descriptor) !void {
    const p = expected.plan;
    if (!std.mem.eql(u8, bytes[0..8], magic) or read(u16, bytes, 8) != @backingInt(expected.role) or !std.mem.allEqual(u8, bytes[10..16], 0)) return error.CorruptMap;
    const binding = Binding{ .schema = bytes[16..48].*, .scope = read(u64, bytes, 48), .cut = read(u64, bytes, 56), .content = bytes[64..96].*, .stats = bytes[96..128].* };
    if (!std.meta.eql(binding, expected.binding)) return error.WrongMapBinding;
    if (read(u64, bytes, 128) != p.records) return error.CorruptMap;
    if (p.index_offset < header_bytes or p.index_offset > total_len - digest_bytes - index_footer_bytes) return error.CorruptMap;
}

fn read(comptime T: type, bytes: []const u8, at: usize) T {
    return std.mem.readInt(T, bytes[at..][0..@sizeOf(T)], .little);
}

const Crc32 = @import("wimble_kernel").storage.checksum.Crc32;

const Sink = struct {
    io: std.Io,
    file: std.Io.File,
    buffer: []u8,
    used: usize = 0,
    offset: u64 = 0,
    hash: Hash = .init(.{}),
    checksums: ?[]u32 = null,
    crc: Crc32 = Crc32.init(),
    crc_used: usize = 0,
    crc_ordinal: usize = 0,

    fn position(self: *const Sink) u64 {
        return self.offset + self.used;
    }
    fn updateCrcs(self: *Sink, bytes: []const u8) void {
        const out = self.checksums orelse return;
        var at: usize = 0;
        while (at < bytes.len) {
            const part = @min(bytes.len - at, integrity.block_bytes - self.crc_used);
            self.crc.update(bytes[at..][0..part]);
            self.crc_used += part;
            at += part;
            if (self.crc_used == integrity.block_bytes) {
                out[self.crc_ordinal] = self.crc.final();
                self.crc_ordinal += 1;
                self.crc_used = 0;
                self.crc = Crc32.init();
            }
        }
    }
    fn finishCrcs(self: *Sink) usize {
        const out = self.checksums orelse return 0;
        if (self.crc_used != 0) {
            out[self.crc_ordinal] = self.crc.final();
            self.crc_ordinal += 1;
            self.crc_used = 0;
        }
        std.debug.assert(self.crc_ordinal <= out.len);
        return self.crc_ordinal;
    }
    fn flush(self: *Sink) !void {
        if (self.used == 0) return;
        const slice = self.buffer[0..self.used];
        try self.file.writePositionalAll(self.io, slice, self.offset);
        self.hash.update(slice);
        self.updateCrcs(slice);
        self.offset += self.used;
        self.used = 0;
    }
    fn bodyDigest(self: *const Sink) [32]u8 {
        var body = self.hash;
        body.update(self.buffer[0..self.used]);
        return body.finalResult();
    }
    fn put(self: *Sink, bytes: []const u8) !void {
        var pending = bytes;
        while (pending.len != 0) {
            const n = @min(pending.len, self.buffer.len - self.used);
            @memcpy(self.buffer[self.used..][0..n], pending[0..n]);
            self.used += n;
            pending = pending[n..];
            if (self.used == self.buffer.len) try self.flush();
        }
    }
    fn int(self: *Sink, comptime T: type, value: T) !void {
        var bytes: [@sizeOf(T)]u8 = undefined;
        std.mem.writeInt(T, &bytes, value, .little);
        try self.put(&bytes);
    }
};

test "ZS-377 Map stores stat roles raw zero-copy and decodes compressed roles via unified decodeBlockFrame without BlockCache" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const Row = struct { k: [8]u8, v: [8]u8 };
    const n_rows = 2000;
    const rows = try a.alloc(Row, n_rows);
    defer a.free(rows);
    for (rows, 0..) |*r, i| {
        std.mem.writeInt(u64, &r.k, @intCast(i), .big);
        std.mem.writeInt(u64, &r.v, @intCast(i * 17 + 3), .little);
    }

    const Input = struct {
        rows: []const Row,
        const Iter = struct {
            rows: []const Row,
            idx: usize = 0,
            pub fn next(self: *@This()) !?Entry {
                if (self.idx >= self.rows.len) return null;
                const r = &self.rows[self.idx];
                self.idx += 1;
                return .{ .key = &r.k, .value = &r.v };
            }
        };
        pub fn iterator(self: @This(), _: []const u8) Iter {
            return .{ .rows = self.rows };
        }
    };
    const input = Input{ .rows = rows };
    const plan = try Plan.create(input);
    const binding = Binding{ .schema = @splat(1), .scope = 1, .cut = 1, .content = @splat(2), .stats = @splat(3) };
    // 1. `.sparse_dimensions` writes `.raw` blocks -> `get()` borrows mmap zero-copy (`owned == null`) with 0 heap allocs.
    {
        const file = try tmp.dir.createFile(io, "stats.map", .{ .read = true });
        defer file.close(io);
        var sink_buf: [16 * 1024]u8 = undefined;
        var cleanup: ?Cleanup = null;
        const written = try writeMapped(a, input, plan, .sparse_dimensions, .compacted, binding, io, file, &sink_buf, &cleanup);
        defer written.release();
        var fa = std.testing.FailingAllocator.init(a, .{ .fail_index = std.math.maxInt(usize) });
        const m = try Map.openIndexed(fa.allocator(), io, file, written.descriptor, written.verification.?.checksums, &cleanup);
        defer m.release();
        fa.fail_index = fa.alloc_index; // Fail ANY subsequent heap allocation!
        for ([_]usize{ 0, 17, 512, 1024, 1999 }) |idx| {
            const val = (try m.get(&rows[idx].k)).?;
            defer val.deinit();
            try std.testing.expectEqualSlices(u8, &rows[idx].v, val.bytes);
            try std.testing.expect(val.owned == null);
            try std.testing.expect(try m.contains(&rows[idx].k));
        }
        var search = Map.Search.init(m);
        defer search.deinit();
        for ([_]usize{ 0, 1, 2, 512, 513, 1999 }) |idx| {
            const found = (try search.get(&rows[idx].k)).?;
            try std.testing.expectEqualSlices(u8, &rows[idx].v, found);
        }
        var missing: [8]u8 = undefined;
        std.mem.writeInt(u64, &missing, 999_999, .big);
        try std.testing.expect((try m.get(&missing)) == null);
        try std.testing.expect(!(try m.contains(&missing)));
    }

    // 2. Compressed `.entities` (`lz4`): `contains()` succeeds with 0 heap allocs via stack decompression,
    //    `get()` returns exact value, and `Map.Search` reuses cursor-local block across clustered probes.
    {
        const file = try tmp.dir.createFile(io, "entities.map", .{ .read = true });
        defer file.close(io);
        var sink_buf: [16 * 1024]u8 = undefined;
        var cleanup: ?Cleanup = null;
        const written = try writeMapped(a, input, plan, .entities, .compacted, binding, io, file, &sink_buf, &cleanup);
        defer written.release();
        var fa = std.testing.FailingAllocator.init(a, .{ .fail_index = std.math.maxInt(usize) });
        const m = try Map.openIndexed(fa.allocator(), io, file, written.descriptor, written.verification.?.checksums, &cleanup);
        defer m.release();
        fa.fail_index = fa.alloc_index; // 0 heap allocations allowed for `contains()`!
        try std.testing.expect(try m.contains(&rows[17].k));
        fa.fail_index = std.math.maxInt(usize);
        const val = (try m.get(&rows[512].k)).?;
        defer val.deinit();
        try std.testing.expectEqualSlices(u8, &rows[512].v, val.bytes);
        var search = Map.Search.init(m);
        defer search.deinit();
        for (510..520) |idx| {
            const found = (try search.get(&rows[idx].k)).?;
            try std.testing.expectEqualSlices(u8, &rows[idx].v, found);
        }
    }
}

test "Map.Search.selectBlock clears stale cache before decodeBlockInto frees previous buffer on OOM" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    // Row 0 fits inside a normal 16 KiB block; Row 1 is a single huge compressed row (> target_block_bytes)
    // so decoding Row 1 frees `search.decompressed` and allocates a larger buffer.
    var small_val: [64]u8 = undefined;
    @memset(&small_val, 'a');
    const big_val = try a.alloc(u8, blk_codec.target_block_bytes + 4096);
    defer a.free(big_val);
    @memset(big_val, 'b');

    const Row = struct { k: []const u8, v: []const u8 };
    const rows = [_]Row{
        .{ .k = "k0", .v = &small_val },
        .{ .k = "k1", .v = big_val },
    };
    const Input = struct {
        rows: []const Row,
        pub const Iterator = struct {
            rows: []const Row,
            i: usize = 0,
            pub fn next(self: *Iterator) !?Entry {
                if (self.i == self.rows.len) return null;
                defer self.i += 1;
                return .{ .key = self.rows[self.i].k, .value = self.rows[self.i].v };
            }
            pub fn deinit(_: *Iterator) void {}
        };
        pub fn iterator(self: @This(), _: []const u8) Iterator {
            return .{ .rows = self.rows };
        }
    };

    const cipher_mod = @import("at_rest_cipher.zig");
    const kek: [32]u8 = @splat(0x5A);
    const dek = cipher_mod.ActiveKey{ .algorithm = .xchacha20_poly1305, .key_id = 1, .dek = @splat(0x33) };
    const handle = try cipher_mod.CipherHandle.create(a, io, kek, cipher_mod.OwnedKeyring.initSingle(a, dek));
    defer handle.destroy();
    const enc_wrapper = try encrypted_io.EncryptedStorageIo.create(a, io, handle);
    defer enc_wrapper.destroy();
    const eio = enc_wrapper.io();

    const input = Input{ .rows = &rows };
    const plan = try Plan.create(input);
    const binding = Binding{ .schema = @splat(1), .scope = 9, .cut = 1, .content = @splat(2), .stats = @splat(3) };
    const file = try tmp.dir.createFile(eio, "oom.map", .{ .read = true });
    defer file.close(eio);
    var sink_buf: [16 * 1024]u8 = undefined;
    var cleanup: ?Cleanup = null;
    const written = try writeMappedInDir(a, input, plan, .entities, .compacted, binding, eio, tmp.dir, "oom.map", file, &sink_buf, &cleanup);
    defer written.release();

    var fa = std.testing.FailingAllocator.init(a, .{ .fail_index = std.math.maxInt(usize) });
    const m = try Map.openIndexed(fa.allocator(), eio, file, written.descriptor, written.verification.?.checksums, &cleanup);
    defer m.release();

    var search = Map.Search.init(m);
    defer search.deinit();
    // Populate cache with paged block 0 (`k0`), allocating `search.decompressed` (target_block_bytes).
    try std.testing.expectEqualSlices(u8, &small_val, (try search.get("k0")).?);
    try std.testing.expect(search.cached_block_idx != null);
    try std.testing.expect(search.decompressed != null);

    // `big_val` (20 KiB) fits inside `paged_stack_bytes` (24 KiB) so `readBlockFrame` does 0 heap allocs;
    // the very next allocation (+0) is `decodeBlockInto`'s reallocation immediately after freeing `old`!
    fa.fail_index = fa.alloc_index;
    try std.testing.expectError(error.OutOfMemory, search.get("k1"));
    try std.testing.expect(search.decompressed == null);
    try std.testing.expect(search.cached_block_idx == null);
    try std.testing.expectEqual(@as(usize, 0), search.cached_block.len);

    // Restoring allocations lets subsequent lookups cleanly re-decode block 0 without UAF.
    fa.fail_index = std.math.maxInt(usize);
    try std.testing.expectEqualSlices(u8, &small_val, (try search.get("k0")).?);
    try std.testing.expectEqualSlices(u8, big_val, (try search.get("k1")).?);
}
