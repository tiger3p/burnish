//! Unified Multi-Group WAL framing (`BRWAL005`). Completed corrupt frames are
//! errors, never truncated tails. Carries `group: u64` in every frame header so
//! both single-group and Per-Shard Multi-Raft shared WALs share one zero-copy
//! framing codec with Zstandard L2 payload compression and hardware CRC32C.
const std = @import("std");
const t = @import("../consensus/types.zig");
const codec = @import("../codec.zig");
const zstd = @import("../storage/zstd.zig");
const cipher_mod = @import("../storage/at_rest_cipher.zig");
const A = std.mem.Allocator;
pub const header_size = 38;
pub const trailer_size = 12;
pub const enc_trailer_size = 24;
pub const magic = "BRWAL005";
pub const enc_magic = "BRWAL006";
pub const marker = "BRCOMMIT";
const compressed_kind_flag: u16 = 0x8000;
const Crc32 = @import("wimble_kernel").storage.checksum.Crc32;
pub fn checksum(bytes: []const u8) u32 {
    return Crc32.hash(bytes);
}
pub const Encoded = struct {
    allocator: A,
    bytes: []u8,
    locations: []Location,
    pub fn deinit(self: *Encoded) void {
        self.allocator.free(self.bytes);
        self.allocator.free(self.locations);
        self.* = undefined;
    }
};

pub fn encodePreparedWithCipher(
    a: A,
    io: ?std.Io,
    record: t.Persist,
    known_crcs: ?[]const u32,
    seg_cipher: ?cipher_mod.WalSegmentCipher,
    frame_offset: u64,
) !Encoded {
    if (known_crcs) |crcs| std.debug.assert(crcs.len == record.entries.len);
    const enc_extra: usize = if (seg_cipher != null)
        (enc_trailer_size - trailer_size) + record.entries.len * cipher_mod.zswal_entry_overhead_bytes
    else
        0;
    const worst_total = try std.math.add(usize, try encodedSize(record), enc_extra);
    var body = codec.Writer{ .allocator = a };
    errdefer body.deinit();
    try body.bytes.ensureTotalCapacityPrecise(a, worst_total);
    body.bytes.items.len = header_size;
    const locations = try a.alloc(Location, record.entries.len);
    errdefer a.free(locations);
    try body.int(u8, 1);
    try body.int(u64, record.hard.term);
    try body.int(u64, record.hard.vote);
    try body.int(u64, record.hard.commit);
    try body.int(u8, @intFromBool(record.truncate_from != null));
    if (record.truncate_from) |index| try body.int(u64, index);
    try body.int(u32, @intCast(record.entries.len));
    var zstd_comp: ?zstd.Compressor = null;
    defer if (zstd_comp) |*c| c.deinit();
    const enc_oh: usize = if (seg_cipher != null) cipher_mod.zswal_entry_overhead_bytes else 0;
    for (record.entries, locations, 0..) |entry, *location, idx| {
        const payload = if (entry.payload) |p| p.bytes() else "";
        const payload_crc = if (known_crcs) |crcs| crcs[idx] else checksum(payload);
        try body.int(u64, entry.index);
        try body.int(u64, entry.term);
        const kind_raw: u16 = @backingInt(entry.kind);
        if (entry.payload) |p| if (p.walTail()) |tail| {
            const prefix = payload[0..tail.offset];
            const comp_tail = tail.compressed.bytes();
            const prefix_stored = zstd.rawFramePrefixBytes(prefix.len);
            const comp_len = prefix_stored + comp_tail.len;
            if (comp_len + 8 < payload.len) {
                const stored_len = comp_len + enc_oh;
                try body.bytes.ensureUnusedCapacity(a, 14 + stored_len);
                const dst = body.bytes.unusedCapacitySlice();
                const wire_kind = kind_raw | compressed_kind_flag;
                std.mem.writeInt(u16, dst[0..2], wire_kind, .little);
                std.mem.writeInt(u32, dst[2..6], @intCast(8 + stored_len), .little);
                std.mem.writeInt(u32, dst[6..10], @intCast(payload.len), .little);
                std.mem.writeInt(u32, dst[10..14], payload_crc, .little);
                if (seg_cipher) |sc| {
                    const plain_comp = dst[14 + enc_oh ..][0..comp_len];
                    const written_prefix = zstd.writeRawFramePrefix(prefix, plain_comp);
                    std.debug.assert(written_prefix == prefix_stored);
                    @memcpy(plain_comp[written_prefix..][0..comp_tail.len], comp_tail);
                    try cipher_mod.encryptWalEntryPayload(
                        io.?,
                        sc,
                        record.group,
                        entry.index,
                        entry.term,
                        wire_kind,
                        plain_comp,
                        dst[14..][0..stored_len],
                    );
                } else {
                    const written_prefix = zstd.writeRawFramePrefix(prefix, dst[14..]);
                    std.debug.assert(written_prefix == prefix_stored);
                    @memcpy(dst[14 + written_prefix ..][0..comp_tail.len], comp_tail);
                }
                const comp_offset = body.bytes.items.len + 14;
                body.bytes.items.len += 14 + stored_len;
                location.* = .{
                    .index = entry.index,
                    .term = entry.term,
                    .kind = entry.kind,
                    .payload_offset = comp_offset,
                    .payload_bytes = @intCast(payload.len),
                    .stored_bytes = @intCast(stored_len),
                    .compressed = true,
                    .payload_crc = payload_crc,
                };
                continue;
            }
        };
        if (payload.len >= 128) {
            const max_comp = payload.len - 9;
            try body.bytes.ensureUnusedCapacity(a, 14 + enc_oh + max_comp);
            const dst = body.bytes.unusedCapacitySlice();
            if (zstd_comp == null) zstd_comp = zstd.Compressor.init(a) catch null;
            if (if (zstd_comp) |*c| c.compressWal(payload, dst[14 + enc_oh ..][0..max_comp]) else null) |comp_len| {
                const stored_len = comp_len + enc_oh;
                const wire_kind = kind_raw | compressed_kind_flag;
                std.mem.writeInt(u16, dst[0..2], wire_kind, .little);
                std.mem.writeInt(u32, dst[2..6], @intCast(8 + stored_len), .little);
                std.mem.writeInt(u32, dst[6..10], @intCast(payload.len), .little);
                std.mem.writeInt(u32, dst[10..14], payload_crc, .little);
                if (seg_cipher) |sc| {
                    try cipher_mod.encryptWalEntryPayload(
                        io.?,
                        sc,
                        record.group,
                        entry.index,
                        entry.term,
                        wire_kind,
                        dst[14 + enc_oh ..][0..comp_len],
                        dst[14..][0..stored_len],
                    );
                }
                const comp_offset = body.bytes.items.len + 14;
                body.bytes.items.len += 14 + stored_len;
                location.* = .{
                    .index = entry.index,
                    .term = entry.term,
                    .kind = entry.kind,
                    .payload_offset = comp_offset,
                    .payload_bytes = @intCast(payload.len),
                    .stored_bytes = @intCast(stored_len),
                    .compressed = true,
                    .payload_crc = payload_crc,
                };
                continue;
            }
        }
        try body.int(u16, kind_raw);
        if (seg_cipher != null and payload.len != 0) {
            const sc = seg_cipher.?;
            const stored_len = payload.len + enc_oh;
            try body.int(u32, @intCast(stored_len));
            try body.bytes.ensureUnusedCapacity(a, stored_len);
            const dst = body.bytes.unusedCapacitySlice()[0..stored_len];
            try cipher_mod.encryptWalEntryPayload(io.?, sc, record.group, entry.index, entry.term, kind_raw, payload, dst);
            const p_off = body.bytes.items.len;
            body.bytes.items.len += stored_len;
            location.* = .{
                .index = entry.index,
                .term = entry.term,
                .kind = entry.kind,
                .payload_offset = p_off,
                .payload_bytes = @intCast(payload.len),
                .stored_bytes = @intCast(stored_len),
                .compressed = false,
                .payload_crc = payload_crc,
            };
        } else {
            try body.blob(payload);
            location.* = .{
                .index = entry.index,
                .term = entry.term,
                .kind = entry.kind,
                .payload_offset = body.bytes.items.len - payload.len,
                .payload_bytes = @intCast(payload.len),
                .stored_bytes = @intCast(payload.len),
                .compressed = false,
                .payload_crc = payload_crc,
            };
        }
    }
    try body.int(u8, @intFromBool(record.snapshot != null));
    if (record.snapshot) |snapshot| {
        try body.int(u64, snapshot.index);
        try body.int(u64, snapshot.term);
        try body.config(snapshot.configuration);
        try body.bytes.appendSlice(a, &snapshot.manifest);
    }
    const body_len = body.bytes.items.len - header_size;
    const t_size: usize = if (seg_cipher != null) enc_trailer_size else trailer_size;
    const total = body.bytes.items.len + t_size;
    std.debug.assert(total <= worst_total);
    try body.bytes.ensureUnusedCapacity(a, t_size);
    body.bytes.items.len = total;
    const raw_bytes = body.bytes.items;
    if (seg_cipher) |sc| {
        @memcpy(raw_bytes[0..8], enc_magic);
        std.mem.writeInt(u16, raw_bytes[8..10], 6, .little);
        std.mem.writeInt(u64, raw_bytes[10..18], record.group, .little);
        std.mem.writeInt(u64, raw_bytes[18..26], record.id, .little);
        std.mem.writeInt(u64, raw_bytes[26..34], body_len, .little);
        std.mem.writeInt(u32, raw_bytes[34..38], checksum(raw_bytes[0..34]), .little);
        const mac = cipher_mod.computeWalFrameMac(sc, frame_offset, raw_bytes[0 .. total - t_size]);
        @memcpy(raw_bytes[total - t_size ..][0..16], &mac);
        @memcpy(raw_bytes[total - 8 ..], marker);
    } else {
        @memcpy(raw_bytes[0..8], magic);
        std.mem.writeInt(u16, raw_bytes[8..10], 5, .little);
        std.mem.writeInt(u64, raw_bytes[10..18], record.group, .little);
        std.mem.writeInt(u64, raw_bytes[18..26], record.id, .little);
        std.mem.writeInt(u64, raw_bytes[26..34], body_len, .little);
        std.mem.writeInt(u32, raw_bytes[34..38], checksum(raw_bytes[0..34]), .little);
        std.mem.writeInt(u32, raw_bytes[total - t_size ..][0..4], checksum(raw_bytes[header_size .. total - t_size]), .little);
        @memcpy(raw_bytes[total - 8 ..], marker);
    }
    const final_bytes = try body.bytes.toOwnedSlice(a);
    return .{ .allocator = a, .bytes = final_bytes, .locations = locations };
}
pub fn bodyLengthMode(encrypted: bool, header: []const u8, max_frame_bytes: usize) !usize {
    const exp_magic = if (encrypted) enc_magic else magic;
    const exp_ver: u16 = if (encrypted) 6 else 5;
    const t_size: usize = if (encrypted) enc_trailer_size else trailer_size;
    if (header.len != header_size or !std.mem.eql(u8, header[0..8], exp_magic) or std.mem.readInt(u16, header[8..10], .little) != exp_ver or checksum(header[0..34]) != std.mem.readInt(u32, header[34..38], .little)) return error.CorruptLog;
    const length = std.math.cast(usize, std.mem.readInt(u64, header[26..34], .little)) orelse return error.RecordTooLarge;
    if (length > max_frame_bytes -| (header_size + t_size)) return error.RecordTooLarge;
    return length;
}
pub const Location = struct {
    index: u64,
    term: u64,
    kind: t.Kind,
    segment_id: u64 = 0,
    payload_offset: u64,
    payload_bytes: u32,
    stored_bytes: u32 = 0,
    compressed: bool = false,
    payload_crc: u32,
};
pub const Decoded = struct {
    turn: t.Turn,
    record: t.Persist,
    locations: []const Location,
    pub fn deinit(self: *Decoded) void {
        self.turn.deinit();
        self.* = undefined;
    }
};
pub fn verifyFrameWithCipher(
    bytes: []const u8,
    max_frame_bytes: usize,
    seg_cipher: ?cipher_mod.WalSegmentCipher,
    frame_offset: u64,
) !usize {
    const t_size: usize = if (seg_cipher != null) enc_trailer_size else trailer_size;
    if (bytes.len < header_size + t_size) return error.CorruptLog;
    const body_size = try bodyLengthMode(seg_cipher != null, bytes[0..header_size], max_frame_bytes);
    if (body_size != bytes.len - header_size - t_size or !std.mem.eql(u8, bytes[bytes.len - 8 ..], marker)) {
        return error.CorruptLog;
    }
    if (seg_cipher) |sc| {
        const exp_mac = cipher_mod.computeWalFrameMac(sc, frame_offset, bytes[0 .. bytes.len - t_size]);
        if (!std.crypto.timing_safe.eql([16]u8, exp_mac, bytes[bytes.len - t_size ..][0..16].*)) {
            return error.CorruptLog;
        }
    } else {
        if (checksum(bytes[header_size..][0..body_size]) != std.mem.readInt(u32, bytes[bytes.len - t_size ..][0..4], .little)) {
            return error.CorruptLog;
        }
    }
    return body_size;
}
pub fn decodeWithCipher(
    a: A,
    bytes: []const u8,
    max_frame_bytes: usize,
    seg_cipher: ?cipher_mod.WalSegmentCipher,
    frame_offset: u64,
) !Decoded {
    const body_size = try verifyFrameWithCipher(bytes, max_frame_bytes, seg_cipher, frame_offset);
    const group_id = std.mem.readInt(u64, bytes[10..18], .little);
    var turn = t.Turn.init(a);
    errdefer turn.deinit();
    const arena = turn.arena.allocator();
    var reader = codec.Reader{ .bytes = bytes[header_size..][0..body_size] };
    var hard = t.HardState{};
    const hard_present = try reader.int(u8);
    if (hard_present != 1) return error.CorruptLog;
    if (hard_present == 1) hard = .{ .term = try reader.int(u64), .vote = try reader.int(u64), .commit = try reader.int(u64) };
    const truncate_present = try reader.int(u8);
    if (truncate_present > 1) return error.CorruptLog;
    const truncate = if (truncate_present == 1) try reader.int(u64) else null;
    const count = try reader.count(22);
    const entries = try arena.alloc(t.Entry, count);
    const locations = try arena.alloc(Location, count);
    var zstd_dec: ?zstd.Decompressor = null;
    defer if (zstd_dec) |*d| d.deinit();
    const enc_oh: usize = if (seg_cipher != null) cipher_mod.zswal_entry_overhead_bytes else 0;
    for (entries, locations) |*entry, *location| {
        const index = try reader.int(u64);
        const term = try reader.int(u64);
        const raw_kind = try reader.int(u16);
        const is_comp = (raw_kind & compressed_kind_flag) != 0;
        const kind = std.enums.fromInt(t.Kind, raw_kind & ~compressed_kind_flag) orelse return error.CorruptLog;
        const payload = try reader.blob();
        if (is_comp) {
            if (payload.len < 8 + enc_oh) return error.CorruptLog;
            const raw_len = std.mem.readInt(u32, payload[0..4], .little);
            const raw_crc = std.mem.readInt(u32, payload[4..8], .little);
            const stored = payload[8..];
            const comp_len = stored.len - enc_oh;
            if (raw_len <= comp_len + 8 or raw_len > @as(u64, comp_len) * zstd.max_expansion_ratio) return error.CorruptLog;
            try turn.buffers.ensureUnusedCapacity(a, 1);
            var pending = try t.Buffer.output(a, raw_len);
            errdefer pending.deinit();
            if (zstd_dec == null) zstd_dec = try zstd.Decompressor.init(a);
            if (seg_cipher) |sc| {
                const comp_plain = try a.alloc(u8, comp_len);
                defer {
                    std.crypto.secureZero(u8, comp_plain);
                    a.free(comp_plain);
                }
                try cipher_mod.decryptWalEntryPayload(sc, group_id, index, term, raw_kind, stored, comp_plain);
                zstd_dec.?.decompress(comp_plain, pending.bytes()) catch return error.CorruptLog;
            } else {
                zstd_dec.?.decompress(stored, pending.bytes()) catch return error.CorruptLog;
            }
            if (checksum(pending.bytes()) != raw_crc) return error.CorruptLog;
            const owned = pending.finish();
            turn.buffers.appendAssumeCapacity(owned);
            entry.* = .{ .index = index, .term = term, .kind = kind, .payload = owned };
            location.* = .{
                .index = index,
                .term = term,
                .kind = kind,
                .payload_offset = header_size + reader.at - stored.len,
                .payload_bytes = raw_len,
                .stored_bytes = @intCast(stored.len),
                .compressed = true,
                .payload_crc = raw_crc,
            };
        } else {
            if (seg_cipher != null and payload.len != 0) {
                if (payload.len < enc_oh) return error.CorruptLog;
                const plain_len = payload.len - enc_oh;
                const sc = seg_cipher.?;
                const plain_tmp = try a.alloc(u8, plain_len);
                defer {
                    std.crypto.secureZero(u8, plain_tmp);
                    a.free(plain_tmp);
                }
                try cipher_mod.decryptWalEntryPayload(sc, group_id, index, term, raw_kind, payload, plain_tmp);
                const raw_crc = checksum(plain_tmp);
                try turn.buffers.ensureUnusedCapacity(a, 1);
                const owned = try t.Buffer.copy(a, plain_tmp);
                turn.buffers.appendAssumeCapacity(owned);
                entry.* = .{ .index = index, .term = term, .kind = kind, .payload = owned };
                location.* = .{
                    .index = index,
                    .term = term,
                    .kind = kind,
                    .payload_offset = header_size + reader.at - payload.len,
                    .payload_bytes = @intCast(plain_len),
                    .stored_bytes = @intCast(payload.len),
                    .compressed = false,
                    .payload_crc = raw_crc,
                };
            } else {
                try turn.buffers.ensureUnusedCapacity(a, 1);
                const owned = try t.Buffer.copy(a, payload);
                turn.buffers.appendAssumeCapacity(owned);
                entry.* = .{ .index = index, .term = term, .kind = kind, .payload = owned };
                location.* = .{
                    .index = index,
                    .term = term,
                    .kind = kind,
                    .payload_offset = header_size + reader.at - payload.len,
                    .payload_bytes = @intCast(payload.len),
                    .stored_bytes = @intCast(payload.len),
                    .compressed = false,
                    .payload_crc = checksum(payload),
                };
            }
        }
    }
    const snapshot_present = try reader.int(u8);
    if (snapshot_present > 1) return error.CorruptLog;
    const snapshot: ?t.Snapshot = if (snapshot_present == 1) snapshot: {
        const index = try reader.int(u64);
        const term = try reader.int(u64);
        const configuration = try reader.config(arena);
        var hash: [32]u8 = undefined;
        @memcpy(&hash, try reader.take(32));
        break :snapshot .{ .index = index, .term = term, .configuration = configuration, .manifest = hash };
    } else null;
    try reader.end();
    return .{ .turn = turn, .record = .{ .group = std.mem.readInt(u64, bytes[10..18], .little), .id = std.mem.readInt(u64, bytes[18..26], .little), .hard = hard, .truncate_from = truncate, .entries = entries, .snapshot = snapshot }, .locations = locations };
}

/// Exact worst-case uncompressed bytes, before allocating an encoding buffer.
pub fn encodedSize(record: t.Persist) !usize {
    var size: usize = header_size + trailer_size + 1 + 24 + 1 + 4 + 1;
    if (record.truncate_from != null) size = try std.math.add(usize, size, 8);
    _ = std.math.cast(u32, record.entries.len) orelse return error.RecordTooLarge;
    for (record.entries) |entry| {
        if (entry.kind != .noop and entry.payload == null) return error.MissingPayload;
        if (entry.payload) |payload| _ = std.math.cast(u32, payload.bytes().len) orelse return error.RecordTooLarge;
        size = try std.math.add(usize, size, entry.size());
    }
    if (record.snapshot) |snapshot| {
        size = try std.math.add(usize, size, 16 + 32 + 12);
        for ([_][]const u64{ snapshot.configuration.incoming, snapshot.configuration.outgoing, snapshot.configuration.learners }) |list| size = try std.math.add(usize, size, try std.math.mul(usize, list.len, 8));
    }
    return size;
}
