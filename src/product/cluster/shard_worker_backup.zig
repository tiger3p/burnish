//! Per-Shard Online Backup Capture, Chunk Reading & Outgoing Relation Scan (`ZS-320`).
const std = @import("std");
const A = std.mem.Allocator;
const hlc = @import("../journal/hlc.zig");
const ids = @import("../source/identity.zig");
const shard_state = @import("../shard/shard_state.zig");
const shard_codec = @import("shard_codec.zig");
const shard_worker = @import("shard_worker.zig");
const ShardWorker = shard_worker.ShardWorker;
const OutgoingReverseDelta = shard_worker.OutgoingReverseDelta;
const PinnedPartChunks = ShardWorker.PinnedPartChunks;

pub const BackupPhase1Info = struct {
    closed_ts: hlc.Timestamp,
    applied_index: u64,
    applied_term: u64,
    schema_fingerprint: [32]u8,
};

pub const CapturedChunkMeta = struct {
    blob_id: [32]u8,
    raw_len: u32,
};

pub const CapturedPartMeta = struct {
    part_id: u32,
    total_bytes: u64,
    chunks: []CapturedChunkMeta,

    pub fn deinit(self: *CapturedPartMeta, a: A) void {
        a.free(self.chunks);
        self.* = undefined;
    }
};

pub const CapturedShardBackup = struct {
    applied_index: u64,
    applied_term: u64,
    live_count: u64,
    tombstone_count: u64,
    state_blob_id: [32]u8,
    state_raw_len: u64,
    parts: []CapturedPartMeta,

    pub fn deinit(self: *CapturedShardBackup, a: A) void {
        for (self.parts) |*p| p.deinit(a);
        a.free(self.parts);
        self.* = undefined;
    }
};

pub fn waitBackupCutReady(self: *ShardWorker, min_applied_index: u64, read_ts: hlc.Timestamp, timeout_ns: u64) !void {
    self.lock.lockUncancelable(self.io);
    defer self.lock.unlock(self.io);
    const deadline = std.Io.Clock.awake.now(self.io).nanoseconds + @as(i96, @intCast(timeout_ns));
    while (self.engine.state.applied_index < min_applied_index or self.engine.closed_ts < read_ts) {
        if (self.stopping.load(.acquire)) return error.NodeStopped;
        if (self.unmounted.load(.acquire)) return error.ShardNotLocal;
        if (self.lock_apply_failed) |ferr| return ferr;
        if ((self.bulk.docs.items.len != 0 or self.bulk.rev_edges.items.len != 0) and
            (self.bulk.last_ts >= read_ts or self.engine.state.applied_index >= min_applied_index))
        {
            try self.flushBulkLocked();
            if (self.engine.state.applied_index >= min_applied_index and self.engine.closed_ts >= read_ts) return;
        }
        const now = std.Io.Clock.awake.now(self.io).nanoseconds;
        if (now >= deadline) return error.DeadlineExceeded;
        const rem: u64 = @intCast(deadline - now);
        self.closed_cond.waitTimeout(self.io, &self.lock, .{ .duration = .{ .raw = .fromNanoseconds(@intCast(rem)), .clock = .awake } }) catch |err| switch (err) {
            error.Timeout => return error.DeadlineExceeded,
            else => return err,
        };
    }
}

/// Phase 1 of 2-phase cluster-consistent HLC backup (`"BKPR"`):
/// Flushes any pending bulk buffer, arms a bounded eviction-freeze lease on
/// `ShardEngine.snapshots` + `BodyStore` GC, and returns current `closed_ts` +
/// `schema.fingerprint` in O(1) under `self.lock`.
pub fn prepareBackupCut(self: *ShardWorker, backup_id: [16]u8, lease_ns: u64) !BackupPhase1Info {
    self.waitApplyIdle();
    if (self.applyFailure()) |ferr| return ferr;

    self.lock.lockUncancelable(self.io);
    defer self.lock.unlock(self.io);
    if (self.unmounted.load(.acquire)) return error.ShardNotLocal;
    if (self.lock_apply_failed) |ferr| return ferr;
    if (self.engine.state.topology_frozen or self.topology_fenced.load(.acquire)) return error.TopologyFrozen;

    const now = std.Io.Clock.awake.now(self.io).nanoseconds;
    self.reapExpiredBackupPinLocked(now);
    self.clearBackupPinLocked();

    if (self.bulk.docs.items.len != 0 or self.bulk.rev_edges.items.len != 0) {
        try self.flushBulkLocked();
    }
    const exp = now + @as(i96, @intCast(lease_ns));
    self.backup.lease_id = backup_id;
    self.backup.phase1_until_ns = exp;
    self.engine.backup_freeze_eviction_until_ns = exp;

    return .{
        .closed_ts = self.engine.closed_ts,
        .applied_index = self.engine.state.applied_index,
        .applied_term = self.engine.state.applied_term,
        .schema_fingerprint = self.schema.fingerprint,
    };
}

/// Phase 2 of 2-phase cluster-consistent HLC backup (`"BKPN"`):
/// Waits for `applied_index >= expected_min_applied_index` and `closed_ts >= backup_ts`,
/// pins the exact `*Generation` covering `backup_ts`, flushes `BodyStore` to page cache
/// (zero `F_FULLFSYNC` under `self.lock`), resumes normal snapshot ring eviction, and
/// materializes `BRSHARD2@backup_ts` + canonical 4 MiB `.brb` chunk digests OUTSIDE `self.lock`.
pub fn captureBackupAtTs(
    self: *ShardWorker,
    a: A,
    backup_id: [16]u8,
    expected_min_applied_index: u64,
    expected_min_closed_ts: hlc.Timestamp,
    backup_ts: hlc.Timestamp,
    expected_fp: [32]u8,
    hmac_subkey: ?[32]u8,
) !CapturedShardBackup {
    const backup_repo = @import("../backup/backup_repo.zig");
    const at_rest_cipher = @import("../storage/at_rest_cipher.zig");
    const EntitiesAnchor = @import("../read/entities.zig").Anchor;
    const BodyStore = @import("../shard/body_store.zig").BodyStore;

    try self.waitBackupCutReady(expected_min_applied_index, @max(backup_ts, expected_min_closed_ts), 15 * std.time.ns_per_s);

    const LiveHint = struct {
        revision: [32]u8,
        ref_count: u32,
        updated_index: u64,
    };
    var hints_arena = std.heap.ArenaAllocator.init(a);
    defer hints_arena.deinit();
    var live_hints: std.StringHashMapUnmanaged(LiveHint) = .empty;

    var snap_state = shard_state.ShardState.init(a, self.shard_id);
    defer snap_state.deinit();

    var gen_ref: *@import("../read/generation.zig").Generation = undefined;
    var has_relations = false;
    var body_epoch: u64 = 0;
    {
        self.lock.lockUncancelable(self.io);
        defer self.lock.unlock(self.io);
        const now_lock = std.Io.Clock.awake.now(self.io).nanoseconds;
        self.reapExpiredBackupPinLocked(now_lock);
        if (self.unmounted.load(.acquire)) return error.ShardNotLocal;
        if (self.lock_apply_failed) |ferr| return ferr;
        if (!std.mem.eql(u8, &self.schema.fingerprint, &expected_fp)) return error.SchemaChanged;
        if (!std.mem.eql(u8, &self.backup.lease_id, &backup_id)) return error.BackupLeaseMismatch;

        const slot = switch (self.engine.snapshotAt(backup_ts)) {
            .ready => |s| s,
            .wait => return error.SnapshotNotReady,
            .stale => return error.StaleSnapshot,
        };
        const g_opaque = slot.generation orelse return error.SnapshotNotReady;
        const raw_gen: *@import("../read/generation.zig").Generation = @ptrCast(@alignCast(g_opaque));
        const held_for_pin = try raw_gen.retain();
        errdefer held_for_pin.release();
        gen_ref = try raw_gen.retain();
        errdefer gen_ref.release();

        try self.engine.bodies.flushToPageCache();
        body_epoch = self.body_gate.currentInstallEpoch();

        snap_state.applied_index = slot.shard_index;
        snap_state.applied_term = self.engine.state.applied_term;
        snap_state.last_hlc = backup_ts;
        snap_state.topology_frozen = false;
        snap_state.freeze_epoch = 0;
        has_relations = self.schema.relations.len != 0;

        if (has_relations and self.engine.state.entities.count() > 0) {
            const ha = hints_arena.allocator();
            try live_hints.ensureTotalCapacity(ha, self.engine.state.entities.count());
            var eit = self.engine.state.entities.iterator();
            while (eit.next()) |kv| {
                const kc = try ha.dupe(u8, kv.key_ptr.*);
                live_hints.putAssumeCapacity(kc, .{
                    .revision = kv.value_ptr.revision,
                    .ref_count = kv.value_ptr.ref_count,
                    .updated_index = kv.value_ptr.updated_index,
                });
            }
        }

        const active_idem = self.engine.state.idempotency_order.items[self.engine.state.idempotency_head..];
        for (active_idem) |req_id| {
            const rec = self.engine.state.idempotency.get(req_id) orelse continue;
            if (rec.hlc_ts <= backup_ts and rec.shard_index <= slot.shard_index) {
                try snap_state.idempotency.ensureUnusedCapacity(a, 1);
                try snap_state.idempotency_order.ensureUnusedCapacity(a, 1);
                const rk = try a.dupe(u8, req_id);
                snap_state.idempotency.putAssumeCapacity(rk, rec);
                snap_state.idempotency_order.appendAssumeCapacity(rk);
            }
        }

        self.clearBackupPinLocked();
        self.backup.captured_gen = held_for_pin;
        self.backup.install_epoch = body_epoch;
        self.backup.phase1_until_ns = 0;
        self.engine.backup_freeze_eviction_until_ns = 0;
        self.engine.backup_pin_active = true;
        self.engine.backup_pin_until_ns = now_lock + @as(i96, 600 * std.time.ns_per_s);
    }
    defer gen_ref.release();
    errdefer {
        self.lock.lockUncancelable(self.io);
        if (std.mem.eql(u8, &self.backup.lease_id, &backup_id)) {
            self.clearBackupPinLocked();
            self.backup.lease_id = @splat(0);
        }
        self.lock.unlock(self.io);
    }

    // Materialize exact point-in-time `BRSHARD2` entities & referenced `.brb` part spans OUTSIDE `self.lock`.
    var max_block_by_part: std.AutoHashMapUnmanaged(u32, u32) = .empty;
    defer max_block_by_part.deinit(a);

    var live_count: u64 = 0;
    const tombstone_count: u64 = 0;
    {
        var mit = gen_ref.entities().keys.iterator("");
        defer mit.deinit();
        while (try mit.next()) |entry| {
            var kr = @import("../codec.zig").Reader{ .bytes = entry.key };
            const ek = try ids.readEntity(&kr);
            try kr.end();
            var vr = @import("../codec.zig").Reader{ .bytes = entry.value };
            const anchor = try EntitiesAnchor.read(&vr);

            if (!anchor.metadata.present) continue;
            const bref = anchor.bodyRef();
            var ref_cnt: u32 = 0;
            var upd_idx: u64 = snap_state.applied_index;
            if (has_relations) {
                if (live_hints.get(ek.key)) |hint| {
                    if (std.mem.eql(u8, &hint.revision, &anchor.metadata.revision)) {
                        ref_cnt = hint.ref_count;
                        upd_idx = @min(hint.updated_index, snap_state.applied_index);
                    } else if (!bref.isEmpty()) {
                        const raw = try BodyStore.readGated(&self.body_gate, self.io, &self.engine.bodies, a, bref, body_epoch);
                        defer a.free(raw);
                        if (raw.len >= shard_codec.canonical_body_magic.len) {
                            var dec = try shard_codec.decodeCanonicalEntity(a, raw);
                            defer dec.deinit();
                            var rc: u32 = 0;
                            for (dec.references) |rr| rc +|= @intCast(rr.targets.len);
                            ref_cnt = rc;
                        }
                    }
                } else if (!bref.isEmpty()) {
                    const raw = try BodyStore.readGated(&self.body_gate, self.io, &self.engine.bodies, a, bref, body_epoch);
                    defer a.free(raw);
                    if (raw.len >= shard_codec.canonical_body_magic.len) {
                        var dec = try shard_codec.decodeCanonicalEntity(a, raw);
                        defer dec.deinit();
                        var rc: u32 = 0;
                        for (dec.references) |rr| rc +|= @intCast(rr.targets.len);
                        ref_cnt = rc;
                    }
                }
            }

            live_count += 1;
            if (!bref.isEmpty()) {
                const gop = try max_block_by_part.getOrPut(a, bref.part_id);
                if (!gop.found_existing or bref.block_offset > gop.value_ptr.*) {
                    gop.value_ptr.* = bref.block_offset;
                }
            }

            const owned_k = try a.dupe(u8, ek.key);
            errdefer a.free(owned_k);
            const exp_ms: u64 = anchor.expires_at_ms;
            if (exp_ms > 0) {
                try snap_state.ensureTtlCapacity(1);
            }
            try snap_state.entities.put(a, owned_k, .{
                .incarnation = anchor.metadata.incarnation[0..16].*,
                .revision = anchor.metadata.revision,
                .alive = true,
                .body_ref = bref,
                .ref_count = ref_cnt,
                .expires_at_ms = exp_ms,
                .updated_hlc = @min(anchor.version, backup_ts),
                .updated_index = upd_idx,
            });
            if (exp_ms > 0) {
                snap_state.recordTtlDeadlineAssumeCapacity(owned_k, true, exp_ms);
            }
        }
    }
    snap_state.live_count = live_count;

    // Stream `BRSHARD4` state directly to a private staging file via `self.io`
    // (`EncryptedStorageIo` when at-rest encryption is enabled!) while computing
    // `state_blob_id` and `state_raw_len` incrementally — zero full-checkpoint RAM buffer (`ZS-355`).
    var state_name_buf: [64]u8 = undefined;
    var nonce_b: [8]u8 = undefined;
    try self.raw_io.randomSecure(&nonce_b);
    const state_name = std.fmt.bufPrint(&state_name_buf, "backup-state-{s}.tmp", .{std.fmt.bytesToHex(nonce_b, .lower)}) catch unreachable;
    var state_file_transferred = false;
    errdefer if (!state_file_transferred) {
        self.dir.deleteFile(self.raw_io, state_name) catch {};
    };

    const BackupStateSink = struct {
        io: std.Io,
        file: std.Io.File,
        pos: u64 = 0,
        buf: [64 * 1024]u8 = undefined,
        buf_len: usize = 0,
        hmac: ?std.crypto.auth.hmac.sha2.HmacSha256 = null,
        sha: ?@import("../../protocol/sha256.zig").Sha256 = null,

        fn flush(s: *@This()) !void {
            if (s.buf_len == 0) return;
            try s.file.writePositionalAll(s.io, s.buf[0..s.buf_len], s.pos);
            s.pos += s.buf_len;
            s.buf_len = 0;
        }

        pub fn writeAll(s: *@This(), bytes: []const u8) !void {
            if (bytes.len == 0) return;
            if (s.hmac) |*hm| hm.update(bytes) else s.sha.?.update(bytes);
            var rem = bytes;
            if (s.buf_len > 0) {
                const take = @min(s.buf.len - s.buf_len, rem.len);
                @memcpy(s.buf[s.buf_len .. s.buf_len + take], rem[0..take]);
                s.buf_len += take;
                rem = rem[take..];
                if (s.buf_len == s.buf.len) try s.flush();
            }
            while (rem.len >= s.buf.len) {
                try s.file.writePositionalAll(s.io, rem[0..s.buf.len], s.pos);
                s.pos += s.buf.len;
                rem = rem[s.buf.len..];
            }
            if (rem.len > 0) {
                @memcpy(s.buf[0..rem.len], rem);
                s.buf_len = rem.len;
            }
        }
    };

    var state_blob_id: [32]u8 = undefined;
    var state_raw_len: u64 = 0;
    {
        const sf = try self.dir.createFile(self.io, state_name, .{ .read = true, .truncate = true });
        defer sf.close(self.io);
        var sink = BackupStateSink{
            .io = self.io,
            .file = sf,
            .hmac = if (hmac_subkey) |sk| std.crypto.auth.hmac.sha2.HmacSha256.init(&sk) else null,
            .sha = if (hmac_subkey == null) blk_sh: {
                var h = @import("../../protocol/sha256.zig").Sha256.init(.{});
                h.update("ZSBCK-BLOB-V1\x00");
                break :blk_sh h;
            } else null,
        };
        defer {
            if (sink.hmac) |*hm| std.crypto.secureZero(u8, std.mem.asBytes(hm));
            std.crypto.secureZero(u8, &sink.buf);
        }
        try snap_state.writeCheckpointStream(a, &sink, .{});
        try sink.flush();
        state_raw_len = sink.pos;
        if (sink.hmac) |*hm| hm.final(&state_blob_id) else sink.sha.?.final(&state_blob_id);
    }

    var pids: std.ArrayList(u32) = .empty;
    defer pids.deinit(a);
    var pit = max_block_by_part.keyIterator();
    while (pit.next()) |p_ptr| try pids.append(a, p_ptr.*);
    std.mem.sort(u32, pids.items, {}, std.sort.asc(u32));

    const parts = try a.alloc(CapturedPartMeta, pids.items.len);
    var built_parts: usize = 0;
    errdefer {
        for (parts[0..built_parts]) |*pm| pm.deinit(a);
        a.free(parts);
    }

    const pinned_parts = try self.allocator.alloc(PinnedPartChunks, pids.items.len);
    var built_pinned: usize = 0;
    var pinned_transferred = false;
    errdefer if (!pinned_transferred) {
        for (pinned_parts[0..built_pinned]) |pp| self.allocator.free(pp.first_block_offsets);
        self.allocator.free(pinned_parts);
    };

    for (pids.items, 0..) |pid, idx| {
        const max_blk_off = max_block_by_part.get(pid).?;
        const exact_len = try BodyStore.computeExactPartEndGated(&self.body_gate, self.io, &self.engine.bodies, pid, max_blk_off, body_epoch);
        if (exact_len == 0) return error.CorruptBodyBlock;

        const chunk_sz: u64 = backup_repo.canonical_chunk_bytes;
        const n_chunks: usize = @intCast((exact_len + chunk_sz - 1) / chunk_sz);
        const first_blk_offs = try self.allocator.alloc(u32, n_chunks);
        errdefer self.allocator.free(first_blk_offs);
        try BodyStore.scanChunkFirstBlockOffsetsGated(
            &self.body_gate,
            self.io,
            &self.engine.bodies,
            pid,
            exact_len,
            chunk_sz,
            first_blk_offs,
            body_epoch,
        );

        const chunks = try a.alloc(CapturedChunkMeta, n_chunks);
        errdefer a.free(chunks);

        var off: u64 = 0;
        for (chunks, 0..) |*cm, c_idx| {
            const rem = exact_len - off;
            const clen: usize = @intCast(@min(rem, chunk_sz));
            const slice = try BodyStore.readCanonicalPartSliceGated(
                &self.body_gate,
                self.io,
                &self.engine.bodies,
                a,
                pid,
                off,
                clen,
                first_blk_offs[c_idx],
                body_epoch,
            );
            defer {
                std.crypto.secureZero(u8, slice);
                a.free(slice);
            }
            cm.* = .{
                .blob_id = if (hmac_subkey) |sk|
                    at_rest_cipher.hmacBlobIdWithSubkey(sk, slice)
                else
                    backup_repo.computePlainBlobId(slice),
                .raw_len = @intCast(clen),
            };
            off += clen;
        }
        parts[idx] = .{
            .part_id = pid,
            .total_bytes = exact_len,
            .chunks = chunks,
        };
        built_parts += 1;
        pinned_parts[idx] = .{
            .part_id = pid,
            .total_bytes = exact_len,
            .first_block_offsets = first_blk_offs,
        };
        built_pinned += 1;
    }

    {
        self.lock.lockUncancelable(self.io);
        defer self.lock.unlock(self.io);
        if (self.unmounted.load(.acquire)) return error.ShardNotLocal;
        if (!std.mem.eql(u8, &self.backup.lease_id, &backup_id) or !self.engine.backup_pin_active) {
            return error.BackupLeaseMismatch;
        }
        if (self.body_gate.currentInstallEpoch() != body_epoch or self.backup.install_epoch != body_epoch) {
            return error.StaleSnapshot;
        }
        if (self.backup.state_name_len != 0) {
            self.dir.deleteFile(self.raw_io, self.backup.state_name_buf[0..self.backup.state_name_len]) catch {};
        }
        @memcpy(self.backup.state_name_buf[0..state_name.len], state_name);
        self.backup.state_name_len = state_name.len;
        self.backup.state_len = state_raw_len;
        state_file_transferred = true;
        self.clearBackupPinnedPartsLocked();
        self.backup.pinned_parts = pinned_parts;
        pinned_transferred = true;
    }

    return .{
        .applied_index = snap_state.applied_index,
        .applied_term = snap_state.applied_term,
        .live_count = live_count,
        .tombstone_count = tombstone_count,
        .state_blob_id = state_blob_id,
        .state_raw_len = state_raw_len,
        .parts = parts,
    };
}

/// Read one canonical `.brb` chunk (`part_id > 0`) or `BRSHARD2` state slice (`part_id == 0`)
/// for `"BKCH"` pull under `BodyGate` reader pin + `expected_install_epoch`.
pub fn readBackupChunk(
    self: *ShardWorker,
    a: A,
    backup_id: [16]u8,
    part_id: u32,
    offset: u64,
    len: usize,
) ![]u8 {
    const backup_repo = @import("../backup/backup_repo.zig");
    const BodyStore = @import("../shard/body_store.zig").BodyStore;
    var expected_epoch: u64 = 0;
    var first_blk_off: u32 = 0;
    var state_rf: ?std.Io.File = null;
    defer if (state_rf) |f| f.close(self.io);
    {
        self.lock.lockUncancelable(self.io);
        defer self.lock.unlock(self.io);
        const now = std.Io.Clock.awake.now(self.io).nanoseconds;
        self.reapExpiredBackupPinLocked(now);
        if (self.unmounted.load(.acquire)) return error.ShardNotLocal;
        if (!std.mem.eql(u8, &self.backup.lease_id, &backup_id) or !self.engine.backup_pin_active) {
            return error.BackupLeaseMismatch;
        }
        // Refresh sliding pin lease while coordinator actively streams chunks.
        self.engine.backup_pin_until_ns = now + @as(i96, 600 * std.time.ns_per_s);
        if (part_id == 0) {
            if (self.backup.state_name_len == 0) return error.BackupLeaseMismatch;
            const end = std.math.add(u64, offset, len) catch return error.InvalidPeerBackupRpc;
            if (end > self.backup.state_len) return error.InvalidPeerBackupRpc;
            state_rf = try self.dir.openFile(self.io, self.backup.state_name_buf[0..self.backup.state_name_len], .{ .mode = .read_only });
        } else {
            expected_epoch = self.backup.install_epoch;
            var found_part = false;
            for (self.backup.pinned_parts) |pp| {
                if (pp.part_id == part_id) {
                    const end = std.math.add(u64, offset, len) catch return error.InvalidPeerBackupRpc;
                    if (end > pp.total_bytes) return error.InvalidPeerBackupRpc;
                    const c_idx: usize = @intCast(offset / backup_repo.canonical_chunk_bytes);
                    if (c_idx < pp.first_block_offsets.len) {
                        first_blk_off = pp.first_block_offsets[c_idx];
                    }
                    found_part = true;
                    break;
                }
            }
            if (!found_part) return error.InvalidPeerBackupRpc;
        }
    }
    if (state_rf) |rf| {
        const out = try a.alloc(u8, len);
        errdefer {
            std.crypto.secureZero(u8, out);
            a.free(out);
        }
        if (len != 0 and try rf.readPositionalAll(self.io, out, offset) != len) {
            return error.CorruptBackupBlob;
        }
        return out;
    }
    return BodyStore.readCanonicalPartSliceGated(&self.body_gate, self.io, &self.engine.bodies, a, part_id, offset, len, first_blk_off, expected_epoch);
}

/// Release the backup pin (`"BKRL"`) so `BodyStore` GC can reclaim superseded parts.
pub fn releaseBackupCapture(self: *ShardWorker, backup_id: [16]u8) void {
    self.lock.lockUncancelable(self.io);
    defer self.lock.unlock(self.io);
    self.reapExpiredBackupPinLocked(std.Io.Clock.awake.now(self.io).nanoseconds);
    if (!std.mem.eql(u8, &self.backup.lease_id, &backup_id)) return;
    self.clearBackupPinLocked();
    self.backup.phase1_until_ns = 0;
    self.engine.backup_freeze_eviction_until_ns = 0;
    self.backup.lease_id = @splat(0);
}

/// Lock-free snapshot scan of live outgoing references targeting any kind in `target_kinds`
/// (used during selected-`kind` restore to reconstruct incoming reverse CSR edges from
/// non-restored live sibling shards onto restored target shards!).
pub fn scanLiveOutgoingEdgesToKinds(
    self: *ShardWorker,
    a: A,
    target_kinds: []const []const u8,
    out: *std.ArrayList(OutgoingReverseDelta),
) !void {
    const EntitiesAnchor = @import("../read/entities.zig").Anchor;
    const BodyStore = @import("../shard/body_store.zig").BodyStore;

    if (!self.hasReferences()) return;
    var body_epoch: u64 = 0;
    var gen_ref: *@import("../read/generation.zig").Generation = undefined;
    var kind_copy: []u8 = &.{};
    defer if (kind_copy.len != 0) a.free(kind_copy);
    {
        self.lock.lockUncancelable(self.io);
        defer self.lock.unlock(self.io);
        if (self.unmounted.load(.acquire)) return error.ShardNotLocal;
        if (self.lock_apply_failed) |ferr| return ferr;
        if (self.schema.relations.len == 0) return;
        if (self.bulk.docs.items.len != 0 or self.bulk.rev_edges.items.len != 0) {
            try self.flushBulkLocked();
        }
        kind_copy = try a.dupe(u8, self.schema.kind);
        body_epoch = self.body_gate.currentInstallEpoch();
        gen_ref = try self.indexer.current.retain();
        self.body_gate.pinSnapshot();
    }
    defer self.body_gate.unpinSnapshot();
    defer gen_ref.release();

    var mit = gen_ref.entities().keys.iterator("");
    defer mit.deinit();
    while (try mit.next()) |entry| {
        var kr = @import("../codec.zig").Reader{ .bytes = entry.key };
        const ek = try ids.readEntity(&kr);
        try kr.end();
        var vr = @import("../codec.zig").Reader{ .bytes = entry.value };
        const anchor = try EntitiesAnchor.read(&vr);
        if (!anchor.metadata.present) continue;
        const bref = anchor.bodyRef();
        if (bref.isEmpty()) continue;

        const raw = try BodyStore.readGated(&self.body_gate, self.io, &self.engine.bodies, a, bref, body_epoch);
        defer a.free(raw);
        if (raw.len < shard_codec.canonical_body_magic.len) continue;
        var dec = try shard_codec.decodeCanonicalEntity(a, raw);
        defer dec.deinit();

        for (dec.references) |rr| {
            for (rr.targets) |tgt| {
                var matches_kind = false;
                for (target_kinds) |tk| {
                    if (std.mem.eql(u8, tgt.kind, tk)) {
                        matches_kind = true;
                        break;
                    }
                }
                if (!matches_kind) continue;
                const tk_copy = try a.dupe(u8, tgt.kind);
                errdefer a.free(tk_copy);
                const tkey_copy = try a.dupe(u8, tgt.key);
                errdefer a.free(tkey_copy);
                const field_copy = try a.dupe(u8, rr.name);
                errdefer a.free(field_copy);
                const edge_tkey_copy = try a.dupe(u8, tgt.key);
                errdefer a.free(edge_tkey_copy);
                const skind_copy = try a.dupe(u8, kind_copy);
                errdefer a.free(skind_copy);
                const skey_copy = try a.dupe(u8, ek.key);
                errdefer a.free(skey_copy);
                try out.append(a, .{
                    .target_kind = tk_copy,
                    .target_key = tkey_copy,
                    .source_shard_id = self.shard_id,
                    .source_index = 0,
                    .edge = .{
                        .field = field_copy,
                        .target_key = edge_tkey_copy,
                        .source_kind = skind_copy,
                        .source_key = skey_copy,
                        .source_incarnation = anchor.metadata.incarnation[0..16].*,
                        .source_revision = anchor.metadata.revision,
                        .source_hlc = anchor.version,
                        .source_index = 0,
                        .source_alive = true,
                        .present = true,
                    },
                });
            }
        }
    }
    if (self.body_gate.currentInstallEpoch() != body_epoch) return error.StaleSnapshot;
}
