//! Shared Group-Commit Multi-Group Segmented WAL (`BRWAL005`).
//! Reference: CockroachDB Pebble WAL + TiKV `raft-engine` (`6f66094d`).
//!
//! Design:
//! - All Raft groups hosted on a node (`Meta-Raft group=0` + `N` independent
//!   `Shard-Raft group=scope`) interleave their `t.Persist` frames into ONE
//!   rolling segmented WAL (`shared-wal-0000000000000001.log`, 64 MiB default).
//! - `commitBatch(records)` encodes all ready groups' persists and executes
//!   **EXACTLY ONE `F_FULLFSYNC`** across the entire batch, amortizing fsync
//!   latency across 10–100+ shards.
//! - Each segment tracks `max_index` per group present in that segment. Once
//!   every group in an older sealed segment has compacted past that segment's
//!   `max_index`, `reclaimPrefix()` unlinks the entire segment in O(1) without
//!   rewriting live frames.
//! - Uses the unified `wal.zig` (`BRWAL005`) frame codec (Zstd L2 compression +
//!   hardware CRC32C). Partial uncommitted tail frames stop recovery cleanly;
//!   corrupt completed frames fail loudly with `error.CorruptLog`.
const std = @import("std");
const A = std.mem.Allocator;
const t = @import("../consensus/types.zig");
const wal = @import("wal.zig");
const durability = @import("durability.zig");
const zstd = @import("../storage/zstd.zig");
const cipher_mod = @import("../storage/at_rest_cipher.zig");
const histogram_mod = @import("../../runtime/observation/histogram.zig");

pub const default_segment_bytes: u64 = 64 * 1024 * 1024;
/// Upper bound on a single encoded WAL frame (20 MiB): accommodates a full 16 MiB
/// `Core.limits.message_bytes` `AppendEntries` batch plus WAL headers/AEAD overhead
/// while rejecting corrupted multi-GiB lengths before allocation (`ZS-365`, `ZS-372`).
pub const default_max_frame_bytes: usize = 20 * 1024 * 1024;

/// Compact on-disk byte location for one Raft log entry payload inside `SharedWal`.
/// Allows `RaftHost` to evict applied entry payloads from RAM immediately while
/// serving lagging follower `.fetch` requests via O(1) positional `pread`.
pub const EntryLoc = struct {
    segment_id: u64,
    payload_offset: u64,
    payload_bytes: u32,
    stored_bytes: u32,
    term: u64,
    kind: t.Kind,
    compressed: bool,
    payload_crc: u32,
};

pub const GroupKey = struct {
    group: t.GroupId,
    index: u64,
};

pub const SegmentMeta = struct {
    id: u64,
    bytes: u64 = 0,
    seg_cipher: ?cipher_mod.WalSegmentCipher = null,
    /// True if this segment contains a durable `resetGroup` tombstone; it cannot be
    /// unlinked while any older segment remains on disk (which could hold pre-reset frames).
    has_tombstone: bool = false,
    /// Highest log index persisted per group inside this segment.
    group_max_index: std.AutoHashMapUnmanaged(t.GroupId, u64) = .empty,

    fn deinit(self: *SegmentMeta, a: A) void {
        if (self.seg_cipher) |*sc| sc.wipe();
        self.group_max_index.deinit(a);
        self.* = undefined;
    }

    fn note(self: *SegmentMeta, a: A, group: t.GroupId, max_index: u64) !void {
        const gop = try self.group_max_index.getOrPut(a, group);
        if (!gop.found_existing or max_index > gop.value_ptr.*) {
            gop.value_ptr.* = max_index;
        }
    }
};

/// Recovered per-group Raft state reconstructed from a `SharedWal` scan.
pub const RecoveredGroup = struct {
    group: t.GroupId,
    hard: t.HardState = .{},
    snapshot: ?t.Snapshot = null,
    snapshot_arena: ?*std.heap.ArenaAllocator = null,
    entries: std.AutoHashMapUnmanaged(u64, t.Entry) = .empty,
    first_index: u64 = 1,
    last_index: u64 = 0,

    pub fn deinit(self: *RecoveredGroup, a: A) void {
        var it = self.entries.valueIterator();
        while (it.next()) |e| {
            var copy = e.*;
            copy.deinit();
        }
        self.entries.deinit(a);
        if (self.snapshot_arena) |ar| {
            ar.deinit();
            a.destroy(ar);
        }
        self.* = undefined;
    }

    fn applyRecord(self: *RecoveredGroup, a: A, rec: t.Persist) !void {
        self.hard = rec.hard;
        if (rec.snapshot) |snap| {
            const ar = try a.create(std.heap.ArenaAllocator);
            ar.* = .init(a);
            var ar_owned = true;
            errdefer if (ar_owned) {
                ar.deinit();
                a.destroy(ar);
            };
            const cloned_cfg = try snap.configuration.clone(ar.allocator());
            if (self.snapshot_arena) |old_ar| {
                old_ar.deinit();
                a.destroy(old_ar);
            }
            self.snapshot_arena = ar;
            ar_owned = false;
            self.snapshot = .{
                .index = snap.index,
                .term = snap.term,
                .configuration = cloned_cfg,
                .manifest = snap.manifest,
            };
            // Drop all entries <= snap.index.
            var to_drop: std.ArrayList(u64) = .empty;
            defer to_drop.deinit(a);
            var it = self.entries.keyIterator();
            while (it.next()) |k| if (k.* <= snap.index) try to_drop.append(a, k.*);
            for (to_drop.items) |k| {
                if (self.entries.fetchRemove(k)) |kv| {
                    var e = kv.value;
                    e.deinit();
                }
            }
            self.first_index = snap.index + 1;
            if (self.last_index < snap.index) self.last_index = snap.index;
        }
        if (rec.truncate_from) |from| {
            var to_drop: std.ArrayList(u64) = .empty;
            defer to_drop.deinit(a);
            var it = self.entries.keyIterator();
            while (it.next()) |k| if (k.* >= from) try to_drop.append(a, k.*);
            for (to_drop.items) |k| {
                if (self.entries.fetchRemove(k)) |kv| {
                    var e = kv.value;
                    e.deinit();
                }
            }
            if (from == 0) {
                if (self.snapshot_arena) |old_ar| {
                    old_ar.deinit();
                    a.destroy(old_ar);
                    self.snapshot_arena = null;
                }
                self.snapshot = null;
                self.first_index = 1;
                self.last_index = 0;
            } else if (self.last_index >= from) {
                self.last_index = from - 1;
            }
        }
        for (rec.entries) |entry| {
            var cloned = try entry.clone();
            errdefer cloned.deinit();
            const gop = try self.entries.getOrPut(a, entry.index);
            if (gop.found_existing) {
                var old = gop.value_ptr.*;
                old.deinit();
            }
            gop.value_ptr.* = cloned;
            if (entry.index > self.last_index) self.last_index = entry.index;
        }
    }
};

pub const Recovery = struct {
    allocator: A,
    groups: std.AutoHashMapUnmanaged(t.GroupId, RecoveredGroup) = .empty,
    frames_recovered: u64 = 0,
    truncated_tail_bytes: u64 = 0,

    pub fn deinit(self: *Recovery) void {
        var it = self.groups.valueIterator();
        while (it.next()) |g| g.deinit(self.allocator);
        self.groups.deinit(self.allocator);
        self.* = undefined;
    }
};

pub const SharedWal = struct {
    allocator: A,
    io: std.Io,
    dir: std.Io.Dir,
    cipher: ?*cipher_mod.CipherHandle = null,
    segment_bytes: u64 = default_segment_bytes,
    max_frame_bytes: usize = default_max_frame_bytes,
    /// Optional total disk quota in bytes (0 = unbounded). When exceeded,
    /// `commitBatch` returns `error.JournalSpaceExhausted` without writing.
    max_disk_bytes: u64 = 0,
    total_disk_bytes: u64 = 0,
    segments: std.ArrayList(SegmentMeta) = .empty,
    /// O(1) on-disk entry index backing bounded-cache `RaftHost.fetch` reads.
    locations: std.AutoHashMapUnmanaged(GroupKey, EntryLoc) = .empty,
    /// Per-group durable checkpoint watermark for automatic O(1) segment unlink.
    compacted_by_group: std.AutoHashMapUnmanaged(t.GroupId, u64) = .empty,
    /// Most recent segment ID holding a durable `HardState(term, vote)` per group.
    /// `reclaimPrefix` NEVER unlinks a segment that holds a group's sole latest HardState!
    latest_hard_seg: std.AutoHashMapUnmanaged(t.GroupId, u64) = .empty,
    /// Most recent segment ID holding a durable `Snapshot` per group.
    /// `reclaimPrefix` NEVER unlinks a segment that holds a group's sole latest Snapshot!
    latest_snap_seg: std.AutoHashMapUnmanaged(t.GroupId, u64) = .empty,
    active_file: ?std.Io.File = null,
    active_segment_id: u64 = 0,
    active_offset: u64 = 0,
    /// True when `active_file` holds un-fsynced `appendBuffered` bytes or an unsynced
    /// error-recovery truncation; `rollSegment` seals it durably before opening the next segment.
    active_dirty: bool = false,
    /// True when one or more older segments were unlinked without a subsequent durable
    /// `durability.directory` barrier; enforced before unlinking any `has_tombstone` segment.
    dir_unlink_dirty: bool = false,
    next_segment_id: u64 = 1,
    /// Observable counters for group-commit amortization & reclamation audits.
    fsync_count: u64 = 0,
    batch_count: u64 = 0,
    frame_count: u64 = 0,
    reclaimed_segments: u64 = 0,
    disk_reads: u64 = 0,
    fsync_hist: histogram_mod.LatencyHistogram = .{},

    pub const Opened = struct { wal: SharedWal, recovery: Recovery };

    pub fn open(a: A, io: std.Io, dir: std.Io.Dir, segment_bytes: u64) !Opened {
        return openWithCipher(a, io, dir, segment_bytes, null);
    }

    pub fn openWithCipher(
        a: A,
        io: std.Io,
        dir: std.Io.Dir,
        segment_bytes: u64,
        cipher: ?*cipher_mod.CipherHandle,
    ) !Opened {
        var self = SharedWal{
            .allocator = a,
            .io = io,
            .dir = dir,
            .cipher = cipher,
            .segment_bytes = if (segment_bytes == 0) default_segment_bytes else segment_bytes,
        };
        errdefer self.deinit();

        var rec = Recovery{ .allocator = a };
        errdefer rec.deinit();

        // Discover existing `shared-wal-<16-digit>.log` files in ascending ID order.
        // Reopen `"."` with `.iterate = true` so Linux `O_PATH` directory handles can iterate.
        var seg_ids: std.ArrayList(u64) = .empty;
        defer seg_ids.deinit(a);
        var it_dir = try dir.openDir(io, ".", .{ .iterate = true });
        defer it_dir.close(io);
        var dit = it_dir.iterate();
        while (try dit.next(io)) |entry| {
            if (entry.kind != .file) continue;
            if (parseSegmentName(entry.name)) |sid| {
                try seg_ids.append(a, sid);
            }
        }
        std.mem.sort(u64, seg_ids.items, {}, std.sort.asc(u64));

        for (seg_ids.items, 0..) |sid, idx| {
            const is_last = idx + 1 == seg_ids.items.len;
            var name_buf: [40]u8 = undefined;
            const name = formatSegmentName(&name_buf, sid);
            const f = try dir.openFile(io, name, .{ .mode = .read_write });
            defer f.close(io);
            const raw_len = (try f.stat(io)).size;
            const bytes = try a.alloc(u8, @intCast(raw_len));
            defer {
                if (cipher != null) std.crypto.secureZero(u8, bytes);
                a.free(bytes);
            }
            if (bytes.len != 0) {
                const n = try f.readPositionalAll(io, bytes, 0);
                if (n != bytes.len) return error.CorruptLog;
            }

            var meta = SegmentMeta{ .id = sid };
            errdefer meta.deinit(a);

            var pos: usize = 0;
            var skip_tail_truncate = false;
            if (cipher) |ch| {
                if (bytes.len < cipher_mod.zswal_seg_header_bytes) {
                    if (bytes.len >= wal.magic.len and std.mem.eql(u8, bytes[0..wal.magic.len], wal.magic)) {
                        ch.noteFailure(.plaintext_in_encrypted_store);
                        return error.PlaintextWalInEncryptedStore;
                    }
                    if (!is_last) return error.CorruptLog;
                    const prefix_len = @min(bytes.len, cipher_mod.brwal_seg_magic.len);
                    if (prefix_len != 0 and !std.mem.eql(u8, bytes[0..prefix_len], cipher_mod.brwal_seg_magic[0..prefix_len])) {
                        ch.noteFailure(.plaintext_in_encrypted_store);
                        return error.PlaintextWalInEncryptedStore;
                    }
                    // Newly created or header-torn last segment: initialize fresh `BRWALSG1` header.
                    var pkey = ch.primaryKey();
                    defer pkey.wipe();
                    var hdr_bytes: [cipher_mod.zswal_seg_header_bytes]u8 = undefined;
                    meta.seg_cipher = try cipher_mod.initWalSegmentCipher(io, sid, pkey, &hdr_bytes);
                    try f.setLength(io, 0);
                    try f.writePositionalAll(io, &hdr_bytes, 0);
                    try durability.file(io, f);
                    rec.truncated_tail_bytes += bytes.len;
                    pos = cipher_mod.zswal_seg_header_bytes;
                    skip_tail_truncate = true;
                } else {
                    // Fail-closed header authentication BEFORE touching or truncating any bytes!
                    meta.seg_cipher = try cipher_mod.verifyWalSegmentHeader(ch, sid, bytes[0..cipher_mod.zswal_seg_header_bytes]);
                    pos = cipher_mod.zswal_seg_header_bytes;
                }
            } else {
                if (bytes.len >= cipher_mod.brwal_seg_magic.len and std.mem.eql(u8, bytes[0..cipher_mod.brwal_seg_magic.len], cipher_mod.brwal_seg_magic)) {
                    return error.MissingEncryptionKey;
                }
            }

            const is_enc = meta.seg_cipher != null;
            const t_size: usize = if (is_enc) wal.enc_trailer_size else wal.trailer_size;
            while (!skip_tail_truncate and pos < bytes.len) {
                if (bytes.len - pos < wal.header_size) {
                    if (!is_last) return error.CorruptLog;
                    rec.truncated_tail_bytes += bytes.len - pos;
                    break;
                }
                const body_len = wal.bodyLengthMode(is_enc, bytes[pos..][0..wal.header_size], self.max_frame_bytes) catch |err| {
                    // Reject plaintext `BRWAL005` frame spliced into an encrypted `BRWALSG1` segment!
                    if (is_enc and std.mem.eql(u8, bytes[pos..][0..wal.magic.len], wal.magic)) {
                        return error.CorruptLog;
                    }
                    // Never silently truncate an oversized frame or mid-segment header bitrot
                    // when completed `BRCOMMIT` frames still exist in the remaining tail!
                    if (!is_last or err == error.RecordTooLarge or std.mem.indexOf(u8, bytes[pos..], wal.marker) != null) {
                        return if (err == error.RecordTooLarge) error.RecordTooLarge else error.CorruptLog;
                    }
                    rec.truncated_tail_bytes += bytes.len - pos;
                    break;
                };
                const frame_len = wal.header_size + body_len + t_size;
                if (pos + frame_len > bytes.len) {
                    if (!is_last or std.mem.indexOf(u8, bytes[pos + wal.header_size ..], wal.marker) != null) {
                        return error.CorruptLog;
                    }
                    rec.truncated_tail_bytes += bytes.len - pos;
                    break;
                }
                var decoded = wal.decodeWithCipher(a, bytes[pos..][0..frame_len], self.max_frame_bytes, meta.seg_cipher, pos) catch |err| {
                    // Never truncate valid WAL data on transient allocator exhaustion!
                    if (err == error.OutOfMemory) return err;
                    // Check if marker is absent on last segment (incomplete torn tail write).
                    // Never truncate mid-segment trailer bitrot if a completed `BRCOMMIT`
                    // frame still exists later in the segment!
                    const has_marker = std.mem.eql(u8, bytes[pos + frame_len - 8 ..][0..8], wal.marker);
                    const has_trailing_commit = std.mem.indexOf(u8, bytes[pos + frame_len ..], wal.marker) != null;
                    if (is_last and !has_marker and !has_trailing_commit) {
                        rec.truncated_tail_bytes += bytes.len - pos;
                        break;
                    }
                    return err;
                };
                defer decoded.deinit();

                const is_reset_tombstone = (decoded.record.truncate_from != null and
                    decoded.record.truncate_from.? == 0 and
                    decoded.record.snapshot == null and
                    decoded.record.entries.len == 0 and
                    decoded.record.hard.term == 0 and
                    decoded.record.hard.vote == 0 and
                    decoded.record.hard.commit == 0);
                if (is_reset_tombstone) {
                    if (rec.groups.fetchRemove(decoded.record.group)) |kv| {
                        var old_g = kv.value;
                        old_g.deinit(a);
                    }
                    self.forgetGroup(decoded.record.group);
                    _ = self.compacted_by_group.remove(decoded.record.group);
                    for (self.segments.items) |*prev_seg| {
                        _ = prev_seg.group_max_index.remove(decoded.record.group);
                    }
                    _ = meta.group_max_index.remove(decoded.record.group);
                    meta.has_tombstone = true;
                    rec.frames_recovered += 1;
                    pos += frame_len;
                    continue;
                }

                const gop = try rec.groups.getOrPut(a, decoded.record.group);
                if (!gop.found_existing) gop.value_ptr.* = .{ .group = decoded.record.group };
                try gop.value_ptr.applyRecord(a, decoded.record);

                if (decoded.record.truncate_from) |from| {
                    self.dropLocationsFrom(decoded.record.group, from);
                }
                if (decoded.record.snapshot) |snap| {
                    self.dropLocationsThrough(decoded.record.group, snap.index);
                    const cg = try self.compacted_by_group.getOrPut(a, decoded.record.group);
                    if (!cg.found_existing or snap.index > cg.value_ptr.*) cg.value_ptr.* = snap.index;
                    try self.latest_snap_seg.put(a, decoded.record.group, sid);
                }
                try self.latest_hard_seg.put(a, decoded.record.group, sid);
                for (decoded.locations) |loc| {
                    try self.locations.put(a, .{ .group = decoded.record.group, .index = loc.index }, .{
                        .segment_id = sid,
                        .payload_offset = @as(u64, pos) + loc.payload_offset,
                        .payload_bytes = loc.payload_bytes,
                        .stored_bytes = loc.stored_bytes,
                        .term = loc.term,
                        .kind = loc.kind,
                        .compressed = loc.compressed,
                        .payload_crc = loc.payload_crc,
                    });
                }

                var max_idx: u64 = if (decoded.record.snapshot) |s| s.index else 0;
                for (decoded.record.entries) |e| if (e.index > max_idx) {
                    max_idx = e.index;
                };
                try meta.note(a, decoded.record.group, max_idx);
                rec.frames_recovered += 1;
                pos += frame_len;
            }
            if (is_last and !skip_tail_truncate) {
                if (pos < bytes.len) {
                    // Truncate incomplete tail cleanly before appending future frames.
                    try f.setLength(io, pos);
                }
                if (bytes.len != 0) {
                    // Durably sync any previously un-fsynced `appendBuffered` bytes on startup so
                    // recovered `latest_hard_seg`/`latest_snap_seg` pins and any subsequent
                    // `rollSegment` / `reclaimPrefix` cannot lose HardState or leave a torn sealed tail.
                    try durability.file(io, f);
                }
            }
            meta.bytes = pos;
            self.total_disk_bytes += pos;
            try self.segments.append(a, meta);
            self.next_segment_id = sid + 1;
        }

        // Open active segment (reuse last if below roll limit AND matching current primary key_id, else create new).
        const reuse_last: bool = if (self.segments.items.len != 0) blk_reuse: {
            const last = self.segments.items[self.segments.items.len - 1];
            if (last.bytes >= self.segment_bytes) break :blk_reuse false;
            if (cipher) |ch| {
                var pkey = ch.primaryKey();
                defer pkey.wipe();
                if (last.seg_cipher == null or last.seg_cipher.?.key_id != pkey.key_id or last.seg_cipher.?.alg != pkey.algorithm) {
                    break :blk_reuse false;
                }
            }
            break :blk_reuse true;
        } else false;

        if (reuse_last) {
            const last = self.segments.items[self.segments.items.len - 1];
            var name_buf: [40]u8 = undefined;
            const name = formatSegmentName(&name_buf, last.id);
            self.active_file = try dir.openFile(io, name, .{ .mode = .read_write });
            self.active_segment_id = last.id;
            self.active_offset = last.bytes;
        } else {
            try self.rollSegment();
        }

        return .{ .wal = self, .recovery = rec };
    }

    pub fn deinit(self: *SharedWal) void {
        if (self.active_file) |f| {
            f.close(self.io);
            self.active_file = null;
        }
        for (self.segments.items) |*s| s.deinit(self.allocator);
        self.segments.deinit(self.allocator);
        self.locations.deinit(self.allocator);
        self.compacted_by_group.deinit(self.allocator);
        self.latest_hard_seg.deinit(self.allocator);
        self.latest_snap_seg.deinit(self.allocator);
        self.* = undefined;
    }

    fn rollSegment(self: *SharedWal) !void {
        // Seal any unsynced `appendBuffered` bytes or failed-write truncation on the
        // outgoing segment BEFORE creating the next segment so no sealed (`!is_last`)
        // segment can ever present a torn tail (`CorruptLog`) after sudden power loss.
        if (self.active_dirty) {
            if (self.active_file) |prev| {
                try durability.file(self.io, prev);
                self.active_dirty = false;
            }
        }
        const sid = self.next_segment_id;
        var name_buf: [40]u8 = undefined;
        const name = formatSegmentName(&name_buf, sid);
        const f = try self.dir.createFile(self.io, name, .{ .read = true, .truncate = true });
        errdefer {
            f.close(self.io);
            self.dir.deleteFile(self.io, name) catch {};
        }
        var init_off: u64 = 0;
        var seg_cipher: ?cipher_mod.WalSegmentCipher = null;
        errdefer if (seg_cipher) |*sc| sc.wipe();
        if (self.cipher) |ch| {
            var pkey = ch.primaryKey();
            defer pkey.wipe();
            var hdr_bytes: [cipher_mod.zswal_seg_header_bytes]u8 = undefined;
            seg_cipher = try cipher_mod.initWalSegmentCipher(self.io, sid, pkey, &hdr_bytes);
            try f.writePositionalAll(self.io, &hdr_bytes, 0);
            try durability.file(self.io, f);
            init_off = cipher_mod.zswal_seg_header_bytes;
        }
        try durability.directory(self.io, self.dir);
        try self.segments.append(self.allocator, .{ .id = sid, .bytes = init_off, .seg_cipher = seg_cipher });
        seg_cipher = null; // owned by `self.segments`
        // Only close & replace the prior active segment AFTER the new segment is
        // durably created and tracked (ENOSPC/OOM never leaves `active_file == null`).
        if (self.active_file) |prev| {
            prev.close(self.io);
        }
        self.active_file = f;
        self.active_segment_id = sid;
        self.active_offset = init_off;
        self.total_disk_bytes += init_off;
        self.next_segment_id = sid + 1;
    }

    /// Force-roll to a fresh active segment when the current active segment is
    /// non-empty, allowing callers (e.g. disk reclamation after checkpoint) to
    /// re-persist tiny HardState/Snapshot records and unlink the prior oversized segment.
    pub fn forceRollSegment(self: *SharedWal) !bool {
        const min_off: u64 = if (self.cipher != null) cipher_mod.zswal_seg_header_bytes else 0;
        if (self.active_offset <= min_off) return false;
        try self.rollSegment();
        return true;
    }

    /// Roll active WAL segment immediately so subsequent commits use `self.cipher`'s rotated primary DEK.
    pub fn rotateActiveKey(self: *SharedWal) !bool {
        const ch = self.cipher orelse return false;
        if (self.segments.items.len != 0) {
            const last = self.segments.items[self.segments.items.len - 1];
            var pkey = ch.primaryKey();
            defer pkey.wipe();
            if (last.seg_cipher != null and last.seg_cipher.?.key_id == pkey.key_id and last.seg_cipher.?.alg == pkey.algorithm) {
                return false;
            }
        }
        try self.rollSegment();
        return true;
    }

    fn findSegmentCipher(self: *const SharedWal, seg_id: u64) ?cipher_mod.WalSegmentCipher {
        for (self.segments.items) |seg| {
            if (seg.id == seg_id) return seg.seg_cipher;
        }
        return null;
    }

    /// Group-commit `records` from one or more independent Raft groups into the
    /// shared WAL with **EXACTLY ONE `F_FULLFSYNC`**.
    pub fn commitBatch(self: *SharedWal, records: []const t.Persist) !void {
        return self.writeBatch(records, true);
    }

    /// Append volatile commit-watermark-only records without issuing a redundant
    /// `F_FULLFSYNC` (per Raft Fig. 2, `commitIndex` is volatile; all log entries,
    /// terms, votes, and snapshots always use `commitBatch` with `F_FULLFSYNC`).
    pub fn appendBuffered(self: *SharedWal, records: []const t.Persist) !void {
        return self.writeBatch(records, false);
    }

    fn writeBatch(self: *SharedWal, records: []const t.Persist, sync: bool) !void {
        if (records.len == 0) return;

        // Pre-check worst-case segment roll BEFORE encoding so encrypted frame MACs
        // bind to the exact target `(seg_id, seg_prk, base_off + frame_rel_off)`!
        const min_off: u64 = if (self.cipher != null) cipher_mod.zswal_seg_header_bytes else 0;
        if (self.active_offset > min_off) {
            var worst_batch: u64 = 0;
            for (records) |rec| {
                const raw_sz = try wal.encodedSize(rec);
                const extra: usize = if (self.cipher != null)
                    (wal.enc_trailer_size - wal.trailer_size) + rec.entries.len * cipher_mod.zswal_entry_overhead_bytes
                else
                    0;
                worst_batch +|= @as(u64, raw_sz) + extra;
            }
            if (self.active_offset +| worst_batch > self.segment_bytes) {
                try self.rollSegment();
            }
        }

        const base_off = self.active_offset;
        const active_sc = self.segments.items[self.segments.items.len - 1].seg_cipher;

        // Encode all records into one contiguous buffer so we issue ONE write (+ ONE fsync when durable),
        // capturing exact per-entry offsets for O(1) disk reads after RAM cache eviction.
        var combined: std.ArrayList(u8) = .empty;
        defer combined.deinit(self.allocator);
        const PendingLoc = struct { rec_idx: usize, group: t.GroupId, frame_rel_off: u64, loc: wal.Location };
        var pending_locs: std.ArrayList(PendingLoc) = .empty;
        defer pending_locs.deinit(self.allocator);

        var snap_records: usize = 0;
        for (records, 0..) |rec, rec_idx| {
            const frame_rel_off: u64 = combined.items.len;
            var enc = try wal.encodePreparedWithCipher(
                self.allocator,
                self.io,
                rec,
                null,
                active_sc,
                base_off + frame_rel_off,
            );
            defer enc.deinit();
            if (enc.bytes.len > self.max_frame_bytes) return error.RecordTooLarge;
            if (rec.snapshot != null) snap_records += 1;
            try combined.appendSlice(self.allocator, enc.bytes);
            for (enc.locations) |loc| {
                try pending_locs.append(self.allocator, .{ .rec_idx = rec_idx, .group = rec.group, .frame_rel_off = frame_rel_off, .loc = loc });
            }
        }

        if (self.max_disk_bytes != 0 and self.total_disk_bytes +| combined.items.len > self.max_disk_bytes) {
            return error.JournalSpaceExhausted;
        }

        // Pre-reserve all in-memory metadata maps BEFORE writing to disk so OOM
        // can never desynchronize durable WAL bytes from `locations` / segment watermarks.
        const active_meta = &self.segments.items[self.segments.items.len - 1];
        const snap_cap = std.math.cast(u32, snap_records) orelse return error.OutOfMemory;
        const rec_cap = std.math.cast(u32, records.len) orelse return error.OutOfMemory;
        const loc_cap = std.math.cast(u32, pending_locs.items.len) orelse return error.OutOfMemory;
        if (sync) {
            if (snap_cap != 0) try self.latest_snap_seg.ensureUnusedCapacity(self.allocator, snap_cap);
            try self.latest_hard_seg.ensureUnusedCapacity(self.allocator, rec_cap);
        }
        try active_meta.group_max_index.ensureUnusedCapacity(self.allocator, rec_cap);
        try self.locations.ensureUnusedCapacity(self.allocator, loc_cap);

        const f = self.active_file.?;
        f.writePositionalAll(self.io, combined.items, base_off) catch |err| {
            // Strip any partially written bytes on ENOSPC/IO error so the active
            // WAL segment stays uncorrupted and consistent with in-memory offsets.
            f.setLength(self.io, base_off) catch {};
            self.active_dirty = true;
            return err;
        };
        if (sync) {
            const fsync_start_ns = std.Io.Clock.awake.now(self.io).nanoseconds;
            durability.file(self.io, f) catch |err| {
                f.setLength(self.io, base_off) catch {};
                self.active_dirty = true;
                return err;
            };
            const fsync_done_ns = std.Io.Clock.awake.now(self.io).nanoseconds;
            const fsync_ns: u64 = if (fsync_done_ns > fsync_start_ns) @intCast(fsync_done_ns - fsync_start_ns) else 0;
            self.fsync_hist.recordNs(fsync_ns);
            self.active_dirty = false;
        } else {
            self.active_dirty = true;
        }

        self.active_offset += combined.items.len;
        self.total_disk_bytes += combined.items.len;
        active_meta.bytes = self.active_offset;
        var loc_cursor: usize = 0;
        for (records, 0..) |rec, rec_idx| {
            if (rec.truncate_from) |from| self.dropLocationsFrom(rec.group, from);
            if (rec.snapshot) |snap| {
                self.dropLocationsThrough(rec.group, snap.index);
                if (sync) self.latest_snap_seg.putAssumeCapacity(rec.group, self.active_segment_id);
            }
            // Only advance `latest_hard_seg` on durable (`sync`) writes so `reclaimPrefix`
            // never unlinks the last fsynced HardState segment based on a buffered record.
            if (sync) self.latest_hard_seg.putAssumeCapacity(rec.group, self.active_segment_id);
            var max_idx: u64 = if (rec.snapshot) |s| s.index else 0;
            for (rec.entries) |e| if (e.index > max_idx) {
                max_idx = e.index;
            };
            const mgop = active_meta.group_max_index.getOrPutAssumeCapacity(rec.group);
            if (!mgop.found_existing or max_idx > mgop.value_ptr.*) mgop.value_ptr.* = max_idx;
            while (loc_cursor < pending_locs.items.len and pending_locs.items[loc_cursor].rec_idx == rec_idx) : (loc_cursor += 1) {
                const pl = pending_locs.items[loc_cursor];
                self.locations.putAssumeCapacity(.{ .group = pl.group, .index = pl.loc.index }, .{
                    .segment_id = self.active_segment_id,
                    .payload_offset = base_off + pl.frame_rel_off + pl.loc.payload_offset,
                    .payload_bytes = pl.loc.payload_bytes,
                    .stored_bytes = pl.loc.stored_bytes,
                    .term = pl.loc.term,
                    .kind = pl.loc.kind,
                    .compressed = pl.loc.compressed,
                    .payload_crc = pl.loc.payload_crc,
                });
            }
        }

        if (sync) {
            self.fsync_count += 1;
            self.batch_count += 1;
        }
        self.frame_count += records.len;
    }

    /// O(1) positional disk read of one Raft log entry (decrypting AEAD if enabled + decompressing Zstd + verifying CRC32C).
    /// Returns `null` if `(group, index)` was compacted or does not exist.
    pub fn readEntry(self: *SharedWal, a: A, group: t.GroupId, index: u64) !?t.Entry {
        const loc = self.locations.get(.{ .group = group, .index = index }) orelse return null;
        if (loc.kind == .noop or loc.payload_bytes == 0) {
            return .{ .index = index, .term = loc.term, .kind = loc.kind, .payload = null };
        }
        const seg_sc: ?cipher_mod.WalSegmentCipher = if (self.cipher != null)
            (self.findSegmentCipher(loc.segment_id) orelse return error.CorruptLog)
        else
            null;

        const stored = try a.alloc(u8, loc.stored_bytes);
        defer {
            if (seg_sc != null) std.crypto.secureZero(u8, stored);
            a.free(stored);
        }

        if (loc.segment_id == self.active_segment_id and self.active_file != null) {
            const n = try self.active_file.?.readPositionalAll(self.io, stored, loc.payload_offset);
            if (n != stored.len) return error.CorruptLog;
        } else {
            var name_buf: [40]u8 = undefined;
            const name = formatSegmentName(&name_buf, loc.segment_id);
            const f = try self.dir.openFile(self.io, name, .{ .mode = .read_only });
            defer f.close(self.io);
            const n = try f.readPositionalAll(self.io, stored, loc.payload_offset);
            if (n != stored.len) return error.CorruptLog;
        }
        self.disk_reads += 1;

        const plain_stored: []const u8 = if (seg_sc) |sc| blk_dec: {
            if (stored.len < cipher_mod.zswal_entry_overhead_bytes) return error.CorruptLog;
            const wire_kind: u16 = @as(u16, @backingInt(loc.kind)) | (if (loc.compressed) @as(u16, 0x8000) else 0);
            const plain_dst = stored[cipher_mod.zswal_entry_overhead_bytes..];
            try cipher_mod.decryptWalEntryPayload(sc, group, index, loc.term, wire_kind, stored, plain_dst);
            break :blk_dec plain_dst;
        } else stored;

        if (loc.compressed) {
            var pending = try t.Buffer.output(a, loc.payload_bytes);
            errdefer pending.deinit();
            var dec = try zstd.Decompressor.init(a);
            defer dec.deinit();
            dec.decompress(plain_stored, pending.bytes()) catch return error.CorruptLog;
            if (wal.checksum(pending.bytes()) != loc.payload_crc) return error.CorruptLog;
            return .{ .index = index, .term = loc.term, .kind = loc.kind, .payload = pending.finish() };
        } else {
            if (wal.checksum(plain_stored) != loc.payload_crc) return error.CorruptLog;
            const buf = try t.Buffer.copy(a, plain_stored);
            return .{ .index = index, .term = loc.term, .kind = loc.kind, .payload = buf };
        }
    }

    fn dropLocationsThrough(self: *SharedWal, group: t.GroupId, through: u64) void {
        // Stack-batched removal: zero heap allocations, 100% infallible under OOM.
        var batch: [256]GroupKey = undefined;
        while (true) {
            var n: usize = 0;
            var it = self.locations.keyIterator();
            while (it.next()) |k| {
                if (k.group == group and k.index <= through) {
                    batch[n] = k.*;
                    n += 1;
                    if (n == batch.len) break;
                }
            }
            if (n == 0) break;
            for (batch[0..n]) |k| _ = self.locations.remove(k);
        }
    }

    fn dropLocationsFrom(self: *SharedWal, group: t.GroupId, from: u64) void {
        var batch: [256]GroupKey = undefined;
        while (true) {
            var n: usize = 0;
            var it = self.locations.keyIterator();
            while (it.next()) |k| {
                if (k.group == group and k.index >= from) {
                    batch[n] = k.*;
                    n += 1;
                    if (n == batch.len) break;
                }
            }
            if (n == 0) break;
            for (batch[0..n]) |k| _ = self.locations.remove(k);
        }
    }

    /// Release a removed group's segment pins so sealed WAL segments can reclaim.
    pub fn forgetGroup(self: *SharedWal, group: t.GroupId) void {
        _ = self.latest_hard_seg.remove(group);
        _ = self.latest_snap_seg.remove(group);
        self.dropLocationsFrom(group, 0);
    }

    /// Durably tombstone a removed/aborted group (`truncate_from = 0`, zero hard state)
    /// so older WAL segments immediately unpin and future reuse of the same `GroupId`
    /// never collides with pre-removal entries/HardState across crashes.
    pub fn resetGroup(self: *SharedWal, group: t.GroupId) !usize {
        const tombstone = [_]t.Persist{.{
            .group = group,
            .id = 0,
            .hard = .{},
            .truncate_from = 0,
            .entries = &.{},
        }};
        try self.commitBatch(&tombstone);
        self.forgetGroup(group);
        _ = self.compacted_by_group.remove(group);
        for (self.segments.items) |*seg| {
            _ = seg.group_max_index.remove(group);
        }
        self.segments.items[self.segments.items.len - 1].has_tombstone = true;
        return self.reclaimPrefix(&self.compacted_by_group);
    }

    /// Record durable checkpoint `through_index` for `group`, prune obsolete
    /// location entries, and immediately unlink any sealed older segments O(1).
    pub fn compactGroup(self: *SharedWal, group: t.GroupId, through_index: u64) !usize {
        const gop = try self.compacted_by_group.getOrPut(self.allocator, group);
        if (!gop.found_existing or through_index > gop.value_ptr.*) {
            gop.value_ptr.* = through_index;
        }
        self.dropLocationsThrough(group, gop.value_ptr.*);
        return self.reclaimPrefix(&self.compacted_by_group);
    }

    /// O(1) prefix segment reclamation: unlinks every sealed older segment whose
    /// groups have ALL compacted past that segment's `max_index` AND whose sole
    /// latest `HardState` or `Snapshot` is NOT pinned in this segment (zero WAL
    /// rewrite and 100% Raft double-vote / snapshot-loss safety!).
    pub fn reclaimPrefix(self: *SharedWal, compacted_by_group: *const std.AutoHashMapUnmanaged(t.GroupId, u64)) !usize {
        if (self.segments.items.len <= 1) return 0;
        var removed: usize = 0;
        {
            var keep: usize = 0;
            var older_kept = false;
            const last_idx = self.segments.items.len - 1;
            var cur: usize = 0;
            errdefer {
                // Compact unprocessed tail `cur..` down to `keep` so mid-loop I/O
                // errors never leave freed/`undefined` slots or aliased `SegmentMeta`s.
                while (cur < self.segments.items.len) : (cur += 1) {
                    self.segments.items[keep] = self.segments.items[cur];
                    keep += 1;
                }
                self.segments.items.len = keep;
            }
            while (cur < self.segments.items.len) : (cur += 1) {
                const seg = &self.segments.items[cur];
                var can_unlink = (cur < last_idx);
                if (can_unlink and seg.has_tombstone and older_kept) {
                    can_unlink = false;
                }
                if (can_unlink) {
                    var it = seg.group_max_index.iterator();
                    while (it.next()) |kv| {
                        const g = kv.key_ptr.*;
                        const compacted = compacted_by_group.get(g) orelse 0;
                        if (kv.value_ptr.* > compacted) {
                            can_unlink = false;
                            break;
                        }
                        if (self.latest_hard_seg.get(g) == seg.id or self.latest_snap_seg.get(g) == seg.id) {
                            can_unlink = false;
                            break;
                        }
                    }
                }
                if (can_unlink) {
                    // Before unlinking a segment holding a `resetGroup` tombstone, durably
                    // fsync the directory if any older segment unlink is still unsynced
                    // (including across an earlier failed trailing dirSync).
                    if (seg.has_tombstone and self.dir_unlink_dirty) {
                        try durability.directory(self.io, self.dir);
                        self.dir_unlink_dirty = false;
                    }
                    var name_buf: [40]u8 = undefined;
                    const name = formatSegmentName(&name_buf, seg.id);
                    try self.dir.deleteFile(self.io, name);
                    self.dir_unlink_dirty = true;
                    self.total_disk_bytes -|= seg.bytes;
                    seg.deinit(self.allocator);
                    removed += 1;
                    self.reclaimed_segments += 1;
                } else {
                    older_kept = true;
                    self.segments.items[keep] = seg.*;
                    keep += 1;
                }
            }
            self.segments.items.len = keep;
        }
        if (self.dir_unlink_dirty) {
            try durability.directory(self.io, self.dir);
            self.dir_unlink_dirty = false;
        }
        return removed;
    }
};

fn formatSegmentName(buf: *[40]u8, id: u64) []const u8 {
    return std.fmt.bufPrint(buf, "shared-wal-{d:0>16}.log", .{id}) catch unreachable;
}

fn parseSegmentName(name: []const u8) ?u64 {
    const prefix = "shared-wal-";
    const suffix = ".log";
    if (!std.mem.startsWith(u8, name, prefix) or !std.mem.endsWith(u8, name, suffix)) return null;
    const digits = name[prefix.len .. name.len - suffix.len];
    if (digits.len != 16) return null;
    return std.fmt.parseInt(u64, digits, 10) catch null;
}

test "SharedWal BRWAL005 group-commits 16 Raft groups in 1 F_FULLFSYNC, recovers crash tails, and reclaims segments O(1)" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    // Small 4 KiB segment size to exercise multi-segment rolling + O(1) unlink.
    var active_id: u64 = 0;
    var active_off: u64 = 0;
    {
        var opened = try SharedWal.open(a, io, tmp.dir, 4096);
        defer opened.recovery.deinit();
        var w = opened.wal;
        defer w.deinit();

        // Batch 16 distinct Raft groups (group 0 = Meta-Raft, groups 1..15 = Shard-Rafts) into 1 fsync!
        var batch: [16]t.Persist = undefined;
        var entries: [16]t.Entry = undefined;
        var payloads: [16]*t.Buffer = undefined;
        defer for (payloads) |p| p.release();
        for (0..16) |g| {
            var txt: [256]u8 = undefined;
            @memset(&txt, @as(u8, 'A') + @as(u8, @intCast(g)));
            payloads[g] = try t.Buffer.copy(a, &txt);
            entries[g] = .{ .index = 1, .term = 1, .kind = .command, .payload = payloads[g] };
            batch[g] = .{ .group = @intCast(g), .id = @intCast(g + 1), .hard = .{ .term = 1, .vote = 1, .commit = 1 }, .entries = entries[g .. g + 1] };
        }
        try w.commitBatch(&batch);
        try std.testing.expectEqual(@as(u64, 1), w.fsync_count);
        try std.testing.expectEqual(@as(u64, 16), w.frame_count);

        // Push a second round large enough to roll to a second segment.
        for (0..4) |round| {
            for (0..16) |g| {
                entries[g].index = @intCast(round + 2);
                batch[g].id = @intCast((round + 1) * 16 + g + 1);
                batch[g].hard.commit = entries[g].index;
            }
            try w.commitBatch(&batch);
        }
        try std.testing.expectEqual(@as(u64, 5), w.fsync_count);
        try std.testing.expect(w.segments.items.len >= 2);

        // Compact all groups through index 5 -> older sealed segments unlink in O(1)!
        var compacted: std.AutoHashMapUnmanaged(t.GroupId, u64) = .empty;
        defer compacted.deinit(a);
        for (0..16) |g| try compacted.put(a, @intCast(g), 5);
        const unlinked = try w.reclaimPrefix(&compacted);
        try std.testing.expect(unlinked >= 1);
        try std.testing.expectEqual(@as(usize, 1), w.segments.items.len);

        active_id = w.segments.items[0].id;
        active_off = w.active_offset;
    }
    // Append torn partial bytes at the tail of the active segment to simulate power loss.
    {
        var name_buf: [40]u8 = undefined;
        const name = formatSegmentName(&name_buf, active_id);
        const f = try tmp.dir.openFile(io, name, .{ .mode = .read_write });
        defer f.close(io);
        try f.writePositionalAll(io, "BRWAL005partial_torn", active_off);
    }

    // Reopen and verify clean tail truncation + exact per-group recovery.
    var reopened = try SharedWal.open(a, io, tmp.dir, 4096);
    defer reopened.wal.deinit();
    defer reopened.recovery.deinit();
    try std.testing.expectEqual(@as(u64, 20), reopened.recovery.truncated_tail_bytes);
    try std.testing.expectEqual(@as(usize, 16), reopened.recovery.groups.count());
    for (0..16) |g| {
        const rg = reopened.recovery.groups.get(@intCast(g)).?;
        try std.testing.expectEqual(@as(u64, 5), rg.hard.commit);
        try std.testing.expectEqual(@as(u64, 5), rg.last_index);
        // Verify O(1) positional disk readEntry works after reopen across active/sealed segments.
        var entry = (try reopened.wal.readEntry(a, @intCast(g), 5)).?;
        defer entry.deinit();
        try std.testing.expectEqual(@as(u64, 5), entry.index);
        try std.testing.expectEqual(@as(usize, 256), entry.payload.?.bytes().len);
        try std.testing.expectEqual(@as(u8, 'A') + @as(u8, @intCast(g)), entry.payload.?.bytes()[0]);
    }
    try std.testing.expectEqual(@as(u64, 16), reopened.wal.disk_reads);
}

test "SharedWal compactGroup decrements total_disk_bytes, drops locations, and unlinks sealed segments O(1)" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var opened = try SharedWal.open(a, io, tmp.dir, 2048);
    defer opened.recovery.deinit();
    var w = opened.wal;
    defer w.deinit();

    var prng = std.Random.DefaultPrng.init(0x5eed1234);
    var idx: u64 = 1;
    while (idx <= 20) : (idx += 1) {
        var raw: [512]u8 = undefined;
        prng.random().bytes(&raw);
        raw[0] = @truncate(idx);
        const p = try t.Buffer.copy(a, &raw);
        defer p.release();
        const ents = [_]t.Entry{.{ .index = idx, .term = 1, .kind = .command, .payload = p }};
        try w.commitBatch(&.{.{ .group = 101, .id = idx, .hard = .{ .term = 1, .vote = 1, .commit = idx }, .entries = &ents }});
    }
    try std.testing.expect(w.segments.items.len >= 3);
    const bytes_before = w.total_disk_bytes;

    // Read an old entry from a sealed earlier segment directly off disk!
    {
        var e1 = (try w.readEntry(a, 101, 1)).?;
        defer e1.deinit();
        try std.testing.expectEqual(@as(u8, 1), e1.payload.?.bytes()[0]);
    }

    // Compact group 101 through index 18 -> sealed older segments unlink & total_disk_bytes drops!
    const unlinked = try w.compactGroup(101, 18);
    try std.testing.expect(unlinked >= 1);
    try std.testing.expect(w.total_disk_bytes < bytes_before);
    try std.testing.expect((try w.readEntry(a, 101, 1)) == null);
    {
        var e20 = (try w.readEntry(a, 101, 20)).?;
        defer e20.deinit();
        try std.testing.expectEqual(@as(u8, 20), e20.payload.?.bytes()[0]);
    }
}

test "SharedWal reclaimPrefix preserves idle group sole HardState and Snapshot segments across busy group compaction" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    {
        var opened = try SharedWal.open(a, io, tmp.dir, 2048);
        defer opened.recovery.deinit();
        var w = opened.wal;
        defer w.deinit();

        // Group 0 writes HardState(term=5, vote=2) ONCE in segment 1 and stays idle!
        try w.commitBatch(&.{.{ .group = 0, .id = 1, .hard = .{ .term = 5, .vote = 2, .commit = 0 }, .entries = &.{} }});
        const seg1_id = w.segments.items[0].id;

        // Busy group 101 writes enough entries to roll multiple segments.
        var prng = std.Random.DefaultPrng.init(0x12345678);
        var idx: u64 = 1;
        while (idx <= 16) : (idx += 1) {
            var raw: [512]u8 = undefined;
            prng.random().bytes(&raw);
            const p = try t.Buffer.copy(a, &raw);
            defer p.release();
            const ents = [_]t.Entry{.{ .index = idx, .term = 1, .kind = .command, .payload = p }};
            try w.commitBatch(&.{.{ .group = 101, .id = idx, .hard = .{ .term = 1, .vote = 1, .commit = idx }, .entries = &ents }});
        }
        try std.testing.expect(w.segments.items.len >= 3);

        // Compact group 101 completely: segment 1 MUST remain pinned because it holds Group 0's sole HardState!
        _ = try w.compactGroup(101, 16);
        try std.testing.expectEqual(seg1_id, w.segments.items[0].id);
    }

    // Reopen and verify Group 0's HardState(term=5, vote=2) survived!
    var reopened = try SharedWal.open(a, io, tmp.dir, 2048);
    defer reopened.wal.deinit();
    defer reopened.recovery.deinit();
    const g0 = reopened.recovery.groups.get(0).?;
    try std.testing.expectEqual(@as(u64, 5), g0.hard.term);
    try std.testing.expectEqual(@as(u64, 2), g0.hard.vote);
}

test "SharedWal resetGroup durably tombstones removed group across pinned older segments and legal GroupId reuse" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var seg1_id: u64 = 0;
    {
        var opened = try SharedWal.open(a, io, tmp.dir, 2048);
        defer opened.recovery.deinit();
        var w = opened.wal;
        defer w.deinit();

        // Group 0 pins Segment 1 with its sole HardState.
        try w.commitBatch(&.{.{ .group = 0, .id = 1, .hard = .{ .term = 5, .vote = 2, .commit = 0 }, .entries = &.{} }});
        seg1_id = w.segments.items[0].id;

        // Group 501 writes entries across multiple segments with high term=7.
        var prng = std.Random.DefaultPrng.init(0x501501);
        var idx: u64 = 1;
        while (idx <= 8) : (idx += 1) {
            var raw: [512]u8 = undefined;
            prng.random().bytes(&raw);
            const p = try t.Buffer.copy(a, &raw);
            defer p.release();
            const ents = [_]t.Entry{.{ .index = idx, .term = 7, .kind = .command, .payload = p }};
            try w.commitBatch(&.{.{ .group = 501, .id = idx, .hard = .{ .term = 7, .vote = 3, .commit = idx }, .entries = &ents }});
        }
        try std.testing.expect(w.segments.items.len >= 3);

        // Tombstone Group 501 in the active segment (`has_tombstone = true`).
        _ = try w.resetGroup(501);

        // Write busy Group 201 to roll past the tombstone segment and compact Group 201 completely:
        // the tombstone segment MUST stay pinned as long as Segment 1 (holding old 501 frames) exists!
        var j: u64 = 1;
        while (j <= 10) : (j += 1) {
            var raw: [512]u8 = undefined;
            prng.random().bytes(&raw);
            const p = try t.Buffer.copy(a, &raw);
            defer p.release();
            const ents = [_]t.Entry{.{ .index = j, .term = 1, .kind = .command, .payload = p }};
            try w.commitBatch(&.{.{ .group = 201, .id = j, .hard = .{ .term = 1, .vote = 1, .commit = j }, .entries = &ents }});
        }
        _ = try w.compactGroup(201, 10);
        try std.testing.expectEqual(seg1_id, w.segments.items[0].id);
    }

    // Reopen: Group 501 MUST be completely absent (shadowed by durable tombstone)!
    {
        var reopened = try SharedWal.open(a, io, tmp.dir, 2048);
        defer reopened.recovery.deinit();
        var w = reopened.wal;
        defer w.deinit();
        try std.testing.expect(reopened.recovery.groups.get(501) == null);
        try std.testing.expectEqual(@as(u64, 5), reopened.recovery.groups.get(0).?.hard.term);

        // Reuse Group 501 with fresh term=1, index=1!
        const p = try t.Buffer.copy(a, "fresh-reused-501");
        defer p.release();
        const ents = [_]t.Entry{.{ .index = 1, .term = 1, .kind = .command, .payload = p }};
        try w.commitBatch(&.{.{ .group = 501, .id = 1, .hard = .{ .term = 1, .vote = 1, .commit = 1 }, .entries = &ents }});
    }

    // Reopen again: Group 501 MUST contain ONLY fresh term=1, entry 1 (zero old term=7 / entries 2..8)!
    {
        var reopened = try SharedWal.open(a, io, tmp.dir, 2048);
        defer reopened.recovery.deinit();
        var w = reopened.wal;
        defer w.deinit();
        const g501 = reopened.recovery.groups.get(501).?;
        try std.testing.expectEqual(@as(u64, 1), g501.hard.term);
        try std.testing.expectEqual(@as(usize, 1), g501.entries.count());
        const e1 = g501.entries.get(1).?;
        try std.testing.expectEqual(@as(u64, 1), e1.index);
        try std.testing.expectEqualStrings("fresh-reused-501", e1.payload.?.bytes());

        // Now move Group 0's HardState into the active segment -> Segment 1 AND the tombstone segment reclaim!
        try w.commitBatch(&.{.{ .group = 0, .id = 2, .hard = .{ .term = 6, .vote = 2, .commit = 0 }, .entries = &.{} }});
        const unlinked = try w.compactGroup(201, 10);
        try std.testing.expect(unlinked >= 2);
        try std.testing.expect(w.segments.items[0].id > seg1_id);
    }
}

test "SharedWal BRWALSG1 + BRWAL006 encrypted WAL: zero plaintext on disk, O(1) readEntry, key rotation, and fail-closed" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const kek: [32]u8 = @splat(0x77);
    const ring1 = try cipher_mod.loadOrInitKeyringFileWithDomain(a, io, tmp.dir, "encryption.key", kek, @splat(0x12), .xchacha20_poly1305, true);
    const handle = try cipher_mod.CipherHandle.create(a, io, kek, ring1);
    defer handle.destroy();

    const secret_small = "SMALL-WAL-SECRET-PAYLOAD-1234";
    var secret_large_buf: [360]u8 = undefined;
    for (0..12) |i| @memcpy(secret_large_buf[i * 30 ..][0..30], "LARGE-COMPRESSIBLE-WAL-SECRET-");
    const secret_large: []const u8 = &secret_large_buf;

    var last_seg_id: u64 = 0;
    {
        var opened = try SharedWal.openWithCipher(a, io, tmp.dir, 2048, handle);
        defer opened.recovery.deinit();
        var w = opened.wal;
        defer w.deinit();

        const p1 = try t.Buffer.copy(a, secret_small);
        defer p1.release();
        const p2 = try t.Buffer.copy(a, secret_large);
        defer p2.release();
        const e1 = [_]t.Entry{.{ .index = 1, .term = 1, .kind = .command, .payload = p1 }};
        const e2 = [_]t.Entry{.{ .index = 1, .term = 1, .kind = .command, .payload = p2 }};
        try w.commitBatch(&.{
            .{ .group = 0, .id = 1, .hard = .{ .term = 1, .vote = 1, .commit = 1 }, .entries = &e1 },
            .{ .group = 101, .id = 1, .hard = .{ .term = 1, .vote = 1, .commit = 1 }, .entries = &e2 },
        });
        try std.testing.expectEqual(@as(u64, 1), w.fsync_count);

        // Rotate active DEK (`key_id = 1 -> 2` AES-256-GCM) and commit under new segment!
        var next_ring = try handle.snapshotOwned(a);
        _ = try next_ring.rotate(io, .aes_256_gcm);
        _ = try handle.installOwnedRing(next_ring, tmp.dir, "encryption.key");
        try std.testing.expect(try w.rotateActiveKey());

        const p3 = try t.Buffer.copy(a, "POST-ROTATION-AES-SECRET");
        defer p3.release();
        const e3 = [_]t.Entry{.{ .index = 2, .term = 2, .kind = .command, .payload = p3 }};
        try w.commitBatch(&.{.{ .group = 101, .id = 2, .hard = .{ .term = 2, .vote = 1, .commit = 2 }, .entries = &e3 }});

        // O(1) `readEntry` reads BOTH pre-rotation (`key_id = 1`) and post-rotation (`key_id = 2`) entries!
        var r1 = (try w.readEntry(a, 0, 1)).?;
        defer r1.deinit();
        try std.testing.expectEqualStrings(secret_small, r1.payload.?.bytes());
        var r2 = (try w.readEntry(a, 101, 1)).?;
        defer r2.deinit();
        try std.testing.expectEqualStrings(secret_large, r2.payload.?.bytes());
        var r3 = (try w.readEntry(a, 101, 2)).?;
        defer r3.deinit();
        try std.testing.expectEqualStrings("POST-ROTATION-AES-SECRET", r3.payload.?.bytes());
        last_seg_id = w.active_segment_id;
    }

    // Verify ZERO plaintext appears in any raw WAL segment on disk!
    for ([_]u64{ 1, last_seg_id }) |sid| {
        var name_buf: [40]u8 = undefined;
        const f = try tmp.dir.openFile(io, formatSegmentName(&name_buf, sid), .{ .mode = .read_only });
        defer f.close(io);
        const sz = (try f.stat(io)).size;
        const raw = try a.alloc(u8, @intCast(sz));
        defer a.free(raw);
        _ = try f.readPositionalAll(io, raw, 0);
        try std.testing.expectEqualStrings("BRWALSG1", raw[0..8]);
        try std.testing.expect(std.mem.indexOf(u8, raw, secret_small) == null);
        try std.testing.expect(std.mem.indexOf(u8, raw, "LARGE-COMPRESSIBLE-WAL-SECRET-") == null);
        try std.testing.expect(std.mem.indexOf(u8, raw, "POST-ROTATION-AES-SECRET") == null);
    }

    // Fail-closed: opening encrypted WAL without key -> `MissingEncryptionKey`!
    try std.testing.expectError(error.MissingEncryptionKey, SharedWal.open(a, io, tmp.dir, 2048));

    // Fail-closed: opening encrypted WAL with wrong DEK -> `InvalidEncryptionKey` WITHOUT truncating!
    {
        const bad_ring = cipher_mod.OwnedKeyring.initSingle(a, .{ .algorithm = .xchacha20_poly1305, .key_id = 1, .dek = @splat(0xEE) });
        const bad_handle = try cipher_mod.CipherHandle.create(a, io, @splat(0xEE), bad_ring);
        defer bad_handle.destroy();
        try std.testing.expectError(error.InvalidEncryptionKey, SharedWal.openWithCipher(a, io, tmp.dir, 2048, bad_handle));
    }

    // Reopen with valid keyring recovers 100% of entries!
    {
        var reopened = try SharedWal.openWithCipher(a, io, tmp.dir, 2048, handle);
        defer reopened.recovery.deinit();
        var w = reopened.wal;
        defer w.deinit();
        try std.testing.expectEqualStrings(secret_small, reopened.recovery.groups.get(0).?.entries.get(1).?.payload.?.bytes());
        try std.testing.expectEqualStrings(secret_large, reopened.recovery.groups.get(101).?.entries.get(1).?.payload.?.bytes());
        try std.testing.expectEqualStrings("POST-ROTATION-AES-SECRET", reopened.recovery.groups.get(101).?.entries.get(2).?.payload.?.bytes());
    }
}

test "SharedWal seals dirty appendBuffered bytes before segment roll and never advances latest_hard_seg unsynced" {
    const a = std.testing.allocator;
    const SimIo = @import("sim_io.zig").SimIo;

    var sim = SimIo.init(a, 15);
    defer sim.deinit();
    var prng = std.Random.DefaultPrng.init(15);

    {
        var opened = try SharedWal.open(a, sim.io(), sim.rootDir(), 256);
        defer opened.recovery.deinit();
        var w = opened.wal;
        defer w.deinit();

        const p1 = try t.Buffer.copy(a, "durable-entry-1");
        defer p1.release();
        const e1 = [_]t.Entry{.{ .index = 1, .term = 3, .kind = .command, .payload = p1 }};
        try w.commitBatch(&.{.{ .group = 7, .id = 1, .hard = .{ .term = 3, .vote = 2, .commit = 0 }, .entries = &e1 }});
        const seg1 = w.active_segment_id;
        try std.testing.expectEqual(seg1, w.latest_hard_seg.get(7).?);

        // Write a volatile commitIndex update via `appendBuffered` (no fsync).
        try w.appendBuffered(&.{.{ .group = 7, .id = 2, .hard = .{ .term = 3, .vote = 2, .commit = 1 }, .entries = &.{} }});
        try std.testing.expect(w.active_dirty);

        // Force-roll to seg2: must seal seg1 durably BEFORE creating seg2!
        const syncs_before_roll = sim.file_sync_count;
        try std.testing.expect(try w.forceRollSegment());
        try std.testing.expect(sim.file_sync_count > syncs_before_roll);
        try std.testing.expect(!w.active_dirty);
        try std.testing.expect(w.active_segment_id > seg1);

        // Now write another `appendBuffered` on seg2 without fsyncing: `latest_hard_seg` must STILL stay pinned to seg1!
        try w.appendBuffered(&.{.{ .group = 7, .id = 3, .hard = .{ .term = 3, .vote = 2, .commit = 1 }, .entries = &.{} }});
        try std.testing.expectEqual(seg1, w.latest_hard_seg.get(7).?);
    }

    // Sudden power loss with torn-tail injection enabled must recover cleanly without `CorruptLog`!
    try sim.crashPowerLoss(prng.random(), true);
    {
        var reopened = try SharedWal.open(a, sim.io(), sim.rootDir(), 256);
        defer reopened.recovery.deinit();
        var w = reopened.wal;
        defer w.deinit();
        const g7 = reopened.recovery.groups.get(7).?;
        try std.testing.expectEqual(@as(u64, 3), g7.hard.term);
        try std.testing.expectEqual(@as(u64, 2), g7.hard.vote);
        try std.testing.expectEqualStrings("durable-entry-1", g7.entries.get(1).?.payload.?.bytes());
    }
}

test "SharedWal startup open durably seals unsynced appendBuffered tail before roll or reclaim" {
    const a = std.testing.allocator;
    const SimIo = @import("sim_io.zig").SimIo;

    var sim = SimIo.init(a, 151);
    defer sim.deinit();
    var prng = std.Random.DefaultPrng.init(151);

    // 1. Write durable HardState + snapshot into seg1, roll to seg2, write ONLY unsynced `appendBuffered` into seg2,
    //    then exit cleanly WITHOUT power loss (OS page cache still holds dirty bytes of seg2).
    {
        var opened = try SharedWal.open(a, sim.io(), sim.rootDir(), 256);
        defer opened.recovery.deinit();
        var w = opened.wal;
        defer w.deinit();

        const p1 = try t.Buffer.copy(a, "v1");
        defer p1.release();
        const e1 = [_]t.Entry{.{ .index = 1, .term = 4, .kind = .command, .payload = p1 }};
        try w.commitBatch(&.{.{
            .group = 9,
            .id = 1,
            .hard = .{ .term = 4, .vote = 3, .commit = 1 },
            .entries = &e1,
        }});
        try std.testing.expect(try w.forceRollSegment());
        try w.appendBuffered(&.{.{
            .group = 9,
            .id = 2,
            .hard = .{ .term = 4, .vote = 3, .commit = 1 },
            .entries = &.{},
        }});
    }

    // 2. Process restarts without power loss: `open` must fsync seg2's recovered tail BEFORE
    //    any roll (`forceRollSegment`) or segment unlink (`compactGroup`), so a later power loss
    //    with torn-tail injection cannot corrupt seg2 or drop Group 9's HardState!
    {
        var reopened = try SharedWal.open(a, sim.io(), sim.rootDir(), 256);
        defer reopened.recovery.deinit();
        var w = reopened.wal;
        defer w.deinit();

        _ = try w.compactGroup(9, 1);
        try std.testing.expect(try w.forceRollSegment());
    }

    try sim.crashPowerLoss(prng.random(), true);
    {
        var after_crash = try SharedWal.open(a, sim.io(), sim.rootDir(), 256);
        defer after_crash.recovery.deinit();
        var w = after_crash.wal;
        defer w.deinit();
        const g9 = after_crash.recovery.groups.get(9).?;
        try std.testing.expectEqual(@as(u64, 4), g9.hard.term);
        try std.testing.expectEqual(@as(u64, 3), g9.hard.vote);
    }
}

test "ZS-365 SharedWal enforces max_frame_bytes, recovers 9..63B torn encrypted header, and fails closed on mid-segment header bitrot" {
    const a = std.testing.allocator;
    const io = std.testing.io;

    // 1. Oversized frame (> max_frame_bytes) rejected BEFORE disk write with error.RecordTooLarge.
    {
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        var opened = try SharedWal.open(a, io, tmp.dir, 64 * 1024);
        defer opened.recovery.deinit();
        var w = opened.wal;
        defer w.deinit();
        w.max_frame_bytes = 256;

        const big = try a.alloc(u8, 4096);
        defer a.free(big);
        var prng = std.Random.DefaultPrng.init(0x365001);
        prng.random().bytes(big);
        const buf = try t.Buffer.copy(a, big);
        defer buf.release();
        const ents = [_]t.Entry{.{ .index = 1, .term = 1, .kind = .command, .payload = buf }};
        try std.testing.expectError(error.RecordTooLarge, w.commitBatch(&.{.{
            .group = 1,
            .id = 1,
            .hard = .{ .term = 1, .vote = 1, .commit = 1 },
            .entries = &ents,
        }}));
        try std.testing.expectEqual(@as(u64, 0), w.active_offset);
    }

    // 2. Encrypted WAL header torn write (20 bytes of BRWALSG1 header -> 9..63B range) recovers cleanly!
    {
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        const dek: [32]u8 = @splat(0x42);
        const ring = cipher_mod.OwnedKeyring.initSingle(a, .{ .algorithm = .xchacha20_poly1305, .key_id = 1, .dek = dek });
        const ch = try cipher_mod.CipherHandle.create(a, io, dek, ring);
        defer ch.destroy();

        var name_buf: [40]u8 = undefined;
        const seg_name = formatSegmentName(&name_buf, 1);
        const f = try tmp.dir.createFile(io, seg_name, .{ .read = true, .truncate = true });
        var torn_hdr: [20]u8 = @splat(0xaa);
        @memcpy(torn_hdr[0..cipher_mod.brwal_seg_magic.len], cipher_mod.brwal_seg_magic);
        try f.writePositionalAll(io, &torn_hdr, 0);
        f.close(io);

        var opened = try SharedWal.openWithCipher(a, io, tmp.dir, 64 * 1024, ch);
        defer opened.recovery.deinit();
        var w = opened.wal;
        defer w.deinit();
        try std.testing.expectEqual(@as(u64, 20), opened.recovery.truncated_tail_bytes);
    }

    // 3. Mid-segment header corruption followed by a completed BRCOMMIT frame fails closed (CorruptLog),
    //    never silently truncating the committed suffix!
    {
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        {
            var opened = try SharedWal.open(a, io, tmp.dir, 64 * 1024);
            defer opened.recovery.deinit();
            var w = opened.wal;
            defer w.deinit();
            const b1 = try t.Buffer.copy(a, "frame-one");
            defer b1.release();
            const b2 = try t.Buffer.copy(a, "frame-two-must-not-truncate");
            defer b2.release();
            const e1 = [_]t.Entry{.{ .index = 1, .term = 1, .kind = .command, .payload = b1 }};
            const e2 = [_]t.Entry{.{ .index = 2, .term = 1, .kind = .command, .payload = b2 }};
            try w.commitBatch(&.{.{ .group = 7, .id = 1, .hard = .{ .term = 1, .vote = 1, .commit = 1 }, .entries = &e1 }});
            try w.commitBatch(&.{.{ .group = 7, .id = 2, .hard = .{ .term = 1, .vote = 1, .commit = 2 }, .entries = &e2 }});
        }
        var name_buf: [40]u8 = undefined;
        const seg_name = formatSegmentName(&name_buf, 1);
        const f = try tmp.dir.openFile(io, seg_name, .{ .mode = .read_write });
        var hdr_byte: [1]u8 = undefined;
        _ = try f.readPositionalAll(io, &hdr_byte, 0);
        hdr_byte[0] ^= 0xff; // Corrupt frame 1 header magic while frame 2 + BRCOMMIT remain intact!
        try f.writePositionalAll(io, &hdr_byte, 0);
        f.close(io);

        try std.testing.expectError(error.CorruptLog, SharedWal.open(a, io, tmp.dir, 64 * 1024));
    }

    // 4. Mid-segment `BRCOMMIT` trailer bitrot on the last segment with an intact committed
    //    frame behind it MUST fail closed with `error.CorruptLog` (never silently truncate both!).
    {
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        var frame1_end: u64 = 0;
        {
            var opened = try SharedWal.open(a, io, tmp.dir, 64 * 1024);
            defer opened.recovery.deinit();
            var w = opened.wal;
            defer w.deinit();
            const b1 = try t.Buffer.copy(a, "frame-one-trailer-bitrot");
            defer b1.release();
            const b2 = try t.Buffer.copy(a, "frame-two-intact-after-bitrot");
            defer b2.release();
            const e1 = [_]t.Entry{.{ .index = 1, .term = 1, .kind = .command, .payload = b1 }};
            const e2 = [_]t.Entry{.{ .index = 2, .term = 1, .kind = .command, .payload = b2 }};
            try w.commitBatch(&.{.{ .group = 7, .id = 1, .hard = .{ .term = 1, .vote = 1, .commit = 1 }, .entries = &e1 }});
            frame1_end = w.active_offset;
            try w.commitBatch(&.{.{ .group = 7, .id = 2, .hard = .{ .term = 1, .vote = 1, .commit = 2 }, .entries = &e2 }});
        }
        var name_buf: [40]u8 = undefined;
        const seg_name = formatSegmentName(&name_buf, 1);
        const f = try tmp.dir.openFile(io, seg_name, .{ .mode = .read_write });
        var trailer_byte: [1]u8 = undefined;
        _ = try f.readPositionalAll(io, &trailer_byte, frame1_end - 1);
        trailer_byte[0] ^= 0x01; // Flip 1 bit inside frame 1's BRCOMMIT marker while frame 2 remains intact!
        try f.writePositionalAll(io, &trailer_byte, frame1_end - 1);
        f.close(io);

        try std.testing.expectError(error.CorruptLog, SharedWal.open(a, io, tmp.dir, 64 * 1024));
    }
}

test "ZS-383 SharedWal.writeBatch interleaves drops and locations and reclaimPrefix survives mid-loop delete error" {
    const a = std.testing.allocator;
    const io = std.testing.io;

    // 1. Same-batch append followed by truncate_from must not resurrect truncated entry in `locations`.
    {
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        var opened = try SharedWal.open(a, io, tmp.dir, 64 * 1024);
        defer opened.recovery.deinit();
        var w = opened.wal;
        defer w.deinit();

        const b1 = try t.Buffer.copy(a, "keep-1");
        defer b1.release();
        const b2 = try t.Buffer.copy(a, "truncate-2");
        defer b2.release();
        const e_rec1 = [_]t.Entry{
            .{ .index = 1, .term = 1, .kind = .command, .payload = b1 },
            .{ .index = 2, .term = 1, .kind = .command, .payload = b2 },
        };
        try w.commitBatch(&.{
            .{ .group = 5, .id = 1, .hard = .{ .term = 1, .vote = 1, .commit = 1 }, .entries = &e_rec1 },
            .{ .group = 5, .id = 2, .hard = .{ .term = 2, .vote = 1, .commit = 1 }, .truncate_from = 2, .entries = &.{} },
        });
        var r1 = (try w.readEntry(a, 5, 1)) orelse return error.TestUnexpectedResult;
        defer r1.deinit();
        try std.testing.expectEqualStrings("keep-1", r1.payload.?.bytes());
        try std.testing.expectEqual(@as(?t.Entry, null), try w.readEntry(a, 5, 2));
    }

    // 2. Mid-loop deleteFile error during reclaimPrefix compacts tail cleanly without double-free or undefined holes.
    {
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        var opened = try SharedWal.open(a, io, tmp.dir, 128);
        defer opened.recovery.deinit();
        var w = opened.wal;
        defer w.deinit();

        const pad_bytes: [96]u8 = @splat('x');
        const pad = try t.Buffer.copy(a, &pad_bytes);
        defer pad.release();
        for (1..5) |i| {
            const ents = [_]t.Entry{.{ .index = i, .term = 1, .kind = .command, .payload = pad }};
            try w.commitBatch(&.{.{ .group = 9, .id = i, .hard = .{ .term = 1, .vote = 1, .commit = i }, .entries = &ents }});
        }
        try std.testing.expect(w.segments.items.len >= 3);
        // Remove segment 2 on disk externally so `deleteFile` fails on segment 2 AFTER segment 1 is unlinked!
        var name_buf: [40]u8 = undefined;
        const seg2_name = formatSegmentName(&name_buf, w.segments.items[1].id);
        try tmp.dir.deleteFile(io, seg2_name);

        var comp: std.AutoHashMapUnmanaged(t.GroupId, u64) = .empty;
        defer comp.deinit(a);
        try comp.put(a, 9, 100);
        try std.testing.expectError(error.FileNotFound, w.reclaimPrefix(&comp));
        // `w.segments` must remain valid and leak/double-free-free on subsequent deinit.
        try std.testing.expect(w.segments.items.len >= 2);
        try std.testing.expect(w.dir_unlink_dirty);
    }
}
