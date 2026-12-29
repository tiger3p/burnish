//! Single Canonical Per-Shard Zstd Block Body Store (`BRBODY02`).
//!
//! Invariant (`ARCH-MULTIRAFT §3` + `ZS-295`/`ZS-297`):
//! - Each shard stores raw entity bodies ONCE in immutable zstd-compressed
//!   64 KiB blocks inside rolling part files (`body-<10-digit>.brb`).
//! - Fixed 64-byte cache-aligned `BRBODY02` header (`magic[8] + raw_len[4] +
//!   comp_len[4] + raw_crc32c[4] + cipher_meta[4] + nonce[24] + aead_tag[16]`)
//!   keeps block byte lengths (`64 + payload_len`) and all 16-byte `BodyRef`
//!   offsets (`part_id, block_offset, in_block_offset, raw_len`) 100% invariant
//!   across plaintext (`mode=0`), AEAD Encryption-at-Rest (`mode=1/2`), key
//!   rotation, and content-addressed incremental backup/restore.
//! - Hardware CRC32C verifies every decompressed block end-to-end on read.
const std = @import("std");
const A = std.mem.Allocator;
const zstd = @import("../storage/zstd.zig");
const at_rest_cipher = @import("../storage/at_rest_cipher.zig");
const durability = @import("../journal/durability.zig");
const Crc32 = @import("wimble_kernel").storage.checksum.Crc32;

pub const block_magic = "BRBODY02";
pub const block_header_bytes: usize = 64;
pub const target_block_bytes: usize = 64 * 1024;
pub const default_part_bytes: u64 = 64 * 1024 * 1024;
/// Hard upper bound on a single `BRBODY02` uncompressed block (matches `default_part_bytes`
/// and prevents corrupt headers from triggering multi-GiB RAM allocations, `ZS-367`).
pub const max_block_raw_bytes: u32 = 64 * 1024 * 1024;

/// Validate `(raw_len, comp_len)` in a `BRBODY02` header and return the on-disk payload length.
pub fn validateBlockLengths(raw_len: u32, comp_len: u32) error{CorruptBodyBlock}!usize {
    if (raw_len == 0 or raw_len > max_block_raw_bytes or comp_len >= raw_len) {
        return error.CorruptBodyBlock;
    }
    if (comp_len != 0 and @as(u64, raw_len) > @as(u64, comp_len) * zstd.max_expansion_ratio) {
        return error.CorruptBodyBlock;
    }
    return if (comp_len == 0) raw_len else comp_len;
}
const cache_slots: usize = 64;
const max_cache_bytes: usize = 16 * 1024 * 1024;
const max_cached_block_bytes: usize = 1 * 1024 * 1024;
const max_cached_read_fds: usize = 64;
const dctx_pool_size: usize = 4;

/// Compact 16-byte canonical locator for one entity body inside a shard's `BodyStore`.
pub const BodyRef = extern struct {
    part_id: u32 = 0,
    block_offset: u32 = 0,
    in_block_offset: u32 = 0,
    raw_len: u32 = 0,

    pub const empty: BodyRef = .{};

    pub inline fn isEmpty(self: BodyRef) bool {
        return self.part_id == 0 and self.raw_len == 0;
    }
};

const CachedBlock = struct {
    part_id: u32 = 0,
    block_offset: u32 = 0,
    stamp: u64 = 0,
    /// Active cached slice (`backing[0..len]`) when occupied; empty otherwise.
    raw: []u8 = &.{},
    /// Owned slab allocation retained across LRU evictions so steady-state
    /// flushes and reads reuse buffers in-place without allocator `madvise` churn.
    backing: []u8 = &.{},
};

/// Pure-leaf synchronization gate protecting `BodyStore` reads against
/// concurrent writes, `deleteUnreferencedParts`, and hot snapshot reinstalls
/// (`w.engine.deinit(); w.engine = installed;` on `ShardWorker`).
///
/// Ownership & Lock Order (`ZS-301`):
/// - Owned by `ShardWorker` (NEVER inside `BodyStore`/`ShardEngine`), so in-place
///   engine replacement during hot snapshot reinstall never overwrites the mutex/cond.
/// - Strict lock order: `ShardWorker.ckpt_lock` -> `ShardWorker.lock` -> `BodyGate.lock`.
/// - `BodyGate.lock` is a PURE LEAF: NEVER acquires `ShardWorker.lock` and NEVER
///   submits/helps on `work_exec`, eliminating `work_exec.helpOneProgress()` deadlocks.
pub const BodyGate = struct {
    lock: std.Io.Mutex = .init,
    cond: std.Io.Condition = .init,
    active_readers: usize = 0,
    reinstalling: bool = false,
    /// Monotonic counter bumped on `deleteUnreferencedParts` and `beginReinstall`
    /// to reject stale LRU cache insertions from unlocked disk reads.
    cache_epoch: u64 = 0,
    /// Atomic monotonic counter bumped ONLY on `beginReinstall` (`w.engine` replacement)
    /// so pre-reinstall `Generation` readers deterministically receive `StaleSnapshot`
    /// and coordinator snapshot capture reads `currentInstallEpoch` with zero mutex lock.
    install_epoch: std.atomic.Value(u64) = .init(0),
    /// Active streaming snapshot pull sessions pinning `.brb` parts against GC (`ZS-356`).
    snapshot_pins: std.atomic.Value(u32) = .init(0),

    pub fn currentInstallEpoch(self: *const BodyGate) u64 {
        return self.install_epoch.load(.acquire);
    }

    pub fn pinSnapshot(self: *BodyGate) void {
        _ = self.snapshot_pins.fetchAdd(1, .acq_rel);
    }

    pub fn unpinSnapshot(self: *BodyGate) void {
        const prev = self.snapshot_pins.fetchSub(1, .acq_rel);
        std.debug.assert(prev > 0);
    }

    pub fn snapshotPins(self: *const BodyGate) u32 {
        return self.snapshot_pins.load(.acquire);
    }

    pub fn activeReaders(self: *BodyGate, io: std.Io) usize {
        self.lock.lockUncancelable(io);
        defer self.lock.unlock(io);
        return self.active_readers;
    }

    /// Enter exclusive reinstall mode: waits for all unlocked disk readers to drain,
    /// bumps `install_epoch` and `cache_epoch`, and blocks new readers until `endReinstall`.
    /// Caller MUST call `endReinstall` BEFORE calling any `work_exec`-touching rebuild.
    pub fn beginReinstall(self: *BodyGate, io: std.Io) void {
        self.lock.lockUncancelable(io);
        defer self.lock.unlock(io);
        while (self.reinstalling) self.cond.waitUncancelable(io, &self.lock);
        self.reinstalling = true;
        while (self.active_readers > 0) self.cond.waitUncancelable(io, &self.lock);
        _ = self.install_epoch.fetchAdd(1, .acq_rel);
        self.cache_epoch +%= 1;
    }

    pub fn endReinstall(self: *BodyGate, io: std.Io) void {
        self.lock.lockUncancelable(io);
        defer self.lock.unlock(io);
        self.reinstalling = false;
        self.cond.broadcast(io);
    }

    /// Exclusive keyring swap guard for online DEK rotation (`ZS-297`): drains active
    /// unlocked readers borrowing `owned_historical` WITHOUT bumping `install_epoch`
    /// so concurrent searches proceed with zero `StaleSnapshot` errors!
    pub fn beginCipherSwap(self: *BodyGate, io: std.Io) void {
        self.lock.lockUncancelable(io);
        defer self.lock.unlock(io);
        while (self.reinstalling) self.cond.waitUncancelable(io, &self.lock);
        self.reinstalling = true;
        while (self.active_readers > 0) self.cond.waitUncancelable(io, &self.lock);
    }

    pub fn endCipherSwap(self: *BodyGate, io: std.Io) void {
        self.endReinstall(io);
    }

    /// Non-blocking exclusive GC guard for `deleteUnreferencedParts`.
    /// Returns false immediately if any reader is active or a reinstall is running.
    pub fn tryBeginGc(self: *BodyGate, io: std.Io) bool {
        self.lock.lockUncancelable(io);
        defer self.lock.unlock(io);
        if (self.reinstalling or self.active_readers > 0 or self.snapshot_pins.load(.acquire) != 0) return false;
        self.reinstalling = true;
        self.cache_epoch +%= 1;
        return true;
    }

    pub fn endGc(self: *BodyGate, io: std.Io) void {
        self.endReinstall(io);
    }
};

pub const BodyStore = struct {
    allocator: A,
    io: std.Io,
    dir: std.Io.Dir,
    part_bytes: u64 = default_part_bytes,
    active_part_id: u32 = 1,
    active_file: ?std.Io.File = null,
    active_offset: u32 = 0,
    /// Unflushed staging buffer for the current 64 KiB zstd block.
    staging: std.ArrayList(u8) = .empty,
    /// Reusable compressed block output buffer (eliminates per-block heap alloc/free).
    out_buf: std.ArrayList(u8) = .empty,
    /// Pending block offset for items currently sitting in `staging`.
    staging_block_offset: u32 = 0,
    /// Tracked part IDs on disk for O(1) GC/export.
    parts: std.ArrayList(u32) = .empty,
    total_disk_bytes: u64 = 0,
    /// Bounded LRU cache of decompressed blocks (`<= 64` slots AND `<= 16 MiB` total).
    cache: [cache_slots]CachedBlock = @splat(.{}),
    cache_bytes: usize = 0,
    cache_clock: u64 = 0,
    /// Cached read-only file descriptors keyed by `part_id` (zero `open`/`close` on reads;
    /// closed exclusively under `BodyGate` GC/reinstall/deinit when `active_readers == 0`).
    read_fds: std.AutoHashMapUnmanaged(u32, std.Io.File) = .empty,
    /// Reusable Zstd decompression contexts checked out under `gate.lock` and freed in `deinit`.
    dctx_pool: [dctx_pool_size]?zstd.Decompressor = @splat(null),
    comp: ?zstd.Compressor = null,
    /// Optional pure-leaf gate owned by `ShardWorker` (`ZS-301`).
    gate: ?*BodyGate = null,
    /// Optional at-rest AEAD keyring (`ZS-297`; `null` = plaintext `mode=0`).
    cipher: ?at_rest_cipher.Keyring = null,
    /// Owned mutable copy of `cipher.historical` so `BodyStore.deinit()` wipes/frees
    /// only its own memory without `@constCast` or aliasing caller slices.
    owned_historical: []at_rest_cipher.ActiveKey = &.{},

    pub fn open(a: A, io: std.Io, dir: std.Io.Dir, part_bytes: u64) !BodyStore {
        return openWithCipherOpts(a, io, dir, part_bytes, null, null);
    }

    pub fn openWithCipher(
        a: A,
        io: std.Io,
        dir: std.Io.Dir,
        part_bytes: u64,
        cipher: ?at_rest_cipher.Keyring,
    ) !BodyStore {
        return openWithCipherOpts(a, io, dir, part_bytes, cipher, null);
    }

    pub fn openWithCipherOpts(
        a: A,
        io: std.Io,
        dir: std.Io.Dir,
        part_bytes: u64,
        cipher: ?at_rest_cipher.Keyring,
        durable_max_block_by_part: ?*const std.AutoHashMapUnmanaged(u32, u32),
    ) !BodyStore {
        var self = BodyStore{
            .allocator = a,
            .io = io,
            .dir = dir,
            .part_bytes = if (part_bytes == 0) default_part_bytes else part_bytes,
        };
        errdefer self.deinit();
        try self.setCipher(cipher);

        var it_dir = try dir.openDir(io, ".", .{ .iterate = true });
        defer it_dir.close(io);
        var dit = it_dir.iterate();
        while (try dit.next(io)) |entry| {
            if (entry.kind != .file) continue;
            if (parsePartName(entry.name)) |pid| {
                try self.parts.append(a, pid);
                const st = try dir.statFile(io, entry.name, .{});
                self.total_disk_bytes += st.size;
            }
        }
        std.mem.sort(u32, self.parts.items, {}, std.sort.asc(u32));

        if (durable_max_block_by_part) |dmap| {
            var d_it = dmap.keyIterator();
            while (d_it.next()) |req_pid_ptr| {
                const req_pid = req_pid_ptr.*;
                var found = false;
                for (self.parts.items) |pid| {
                    if (pid == req_pid) {
                        found = true;
                        break;
                    }
                }
                if (!found) return error.CorruptBodyRef;
            }
        }

        if (self.parts.items.len != 0) {
            if (self.parts.items.len > 1) {
                for (self.parts.items[0 .. self.parts.items.len - 1]) |sealed_pid| {
                    var sname_buf: [32]u8 = undefined;
                    const sname = formatPartName(&sname_buf, sealed_pid);
                    const sst = try dir.statFile(io, sname, .{});
                    if (durable_max_block_by_part) |dmap| {
                        if (dmap.get(sealed_pid)) |max_blk| {
                            if (sst.size < @as(u64, max_blk) + block_header_bytes) return error.CorruptBodyBlock;
                        }
                    }
                    if (sst.size > 0) {
                        const sf = try dir.openFile(io, sname, .{ .mode = .read_only });
                        defer sf.close(io);
                        try validateFirstBlockHeaderAndKey(io, sf, sealed_pid, sst.size, self.cipher);
                    }
                }
            }

            const last_id = self.parts.items[self.parts.items.len - 1];
            var name_buf: [32]u8 = undefined;
            const name = formatPartName(&name_buf, last_id);
            const st = try dir.statFile(io, name, .{});
            const f = try dir.openFile(io, name, .{ .mode = .read_write });
            var transferred = false;
            defer if (!transferred) f.close(io);

            const min_durable_blk: ?u32 = if (durable_max_block_by_part) |dmap| dmap.get(last_id) else null;
            // Scan & truncate any uncheckpointed torn tail bytes left by a crash during an
            // unsynced `flushBlock(false)` while failing closed on wrong keys or checkpointed blocks.
            const valid_end = try scanAndTruncateTornTailBlocks(a, io, f, last_id, st.size, self.cipher, min_durable_blk);
            if (valid_end < st.size) {
                self.total_disk_bytes -|= (st.size - valid_end);
            }
            if (valid_end < self.part_bytes and valid_end <= std.math.maxInt(u32) - target_block_bytes) {
                transferred = true;
                self.active_part_id = last_id;
                self.active_file = f;
                self.active_offset = @intCast(valid_end);
                self.staging_block_offset = self.active_offset;
                return self;
            }
            self.active_part_id = last_id + 1;
        }
        try self.openNewPart(self.active_part_id);
        return self;
    }

    /// Install or rotate `self.cipher` with deep-copied `historical` keys (zero slice aliasing).
    pub fn setCipher(self: *BodyStore, ring_opt: ?at_rest_cipher.Keyring) !void {
        var new_hist: []at_rest_cipher.ActiveKey = &.{};
        if (ring_opt) |r| {
            if (r.historical.len != 0) {
                new_hist = try self.allocator.alloc(at_rest_cipher.ActiveKey, r.historical.len);
                @memcpy(new_hist, r.historical);
            }
        }
        if (self.gate) |g| g.beginCipherSwap(self.io);
        defer if (self.gate) |g| g.endCipherSwap(self.io);

        self.wipeOwnedCipher();
        self.owned_historical = new_hist;
        if (ring_opt) |r| {
            self.cipher = .{
                .primary = r.primary,
                .historical = self.owned_historical,
            };
        }
    }

    fn wipeOwnedCipher(self: *BodyStore) void {
        if (self.cipher) |*kr| {
            kr.wipe();
            self.cipher = null;
        }
        for (self.owned_historical) |*hk| hk.wipe();
        if (self.owned_historical.len != 0) {
            self.allocator.free(self.owned_historical);
            self.owned_historical = &.{};
        }
    }

    pub fn deinit(self: *BodyStore) void {
        if (self.active_file) |f| {
            f.close(self.io);
            self.active_file = null;
        }
        if (self.comp) |*c| c.deinit();
        for (&self.dctx_pool) |*slot| {
            if (slot.*) |*d| d.deinit();
            slot.* = null;
        }
        var fd_it = self.read_fds.valueIterator();
        while (fd_it.next()) |rf| rf.close(self.io);
        self.read_fds.deinit(self.allocator);
        for (&self.cache) |*slot| {
            if (slot.backing.len != 0) self.allocator.free(slot.backing);
            slot.* = .{};
        }
        self.cache_bytes = 0;
        self.staging.deinit(self.allocator);
        self.out_buf.deinit(self.allocator);
        self.parts.deinit(self.allocator);
        self.wipeOwnedCipher();
        self.* = undefined;
    }

    fn openNewPart(self: *BodyStore, pid: u32) !void {
        // Durably sync the sealed previous part BEFORE rolling to a new active part
        // so checkpoints (which sync only `active_file`) never leave rolled parts unsynced
        // before WAL compaction deletes the corresponding log entries (`ZS-365`).
        if (self.active_file) |old_active| {
            try durability.file(self.io, old_active);
        }
        var name_buf: [32]u8 = undefined;
        const name = formatPartName(&name_buf, pid);
        const f = try self.dir.createFile(self.io, name, .{ .read = true, .truncate = true });
        errdefer {
            f.close(self.io);
            self.dir.deleteFile(self.io, name) catch {};
        }
        try durability.directory(self.io, self.dir);
        const prev: ?std.Io.File = blk_swap: {
            if (self.gate) |g| g.lock.lockUncancelable(self.io);
            defer if (self.gate) |g| g.lock.unlock(self.io);
            try self.parts.append(self.allocator, pid);
            const old = self.active_file;
            self.active_part_id = pid;
            self.active_file = f;
            self.active_offset = 0;
            self.staging_block_offset = 0;
            break :blk_swap old;
        };
        if (prev) |old| old.close(self.io);
    }

    /// Roll to a fresh 0-byte active part when no live entities reference the
    /// current non-empty active part (called only AFTER `shard.ckpt` durably
    /// commits `live_count == 0`, so `deleteUnreferencedParts` reclaims 100%
    /// of deleted body bytes including the previous active part).
    pub fn rollEmptyPartForGc(self: *BodyStore) !void {
        if (self.active_offset == 0 and self.staging.items.len == 0) return;
        if (self.staging.items.len != 0) return;
        try self.openNewPart(self.active_part_id + 1);
    }

    /// Append one canonical entity body and return its stable `BodyRef`.
    /// Bodies larger than `target_block_bytes` flush into their own block cleanly.
    pub fn append(self: *BodyStore, raw: []const u8) !BodyRef {
        if (raw.len == 0) return BodyRef.empty;
        if (raw.len > max_block_raw_bytes) return error.BodyTooLarge;

        if (self.staging.items.len != 0) {
            const projected_staging = self.staging.items.len + raw.len;
            const projected_part = @as(u64, self.staging_block_offset) + projected_staging + block_header_bytes;
            if (projected_staging > target_block_bytes or projected_part > self.part_bytes or projected_part > std.math.maxInt(u32)) {
                try self.flushBlock(false);
            }
        }
        if (self.staging.items.len == 0) {
            const needed = @as(u64, self.active_offset) + raw.len + block_header_bytes;
            if (self.active_offset != 0 and (needed > self.part_bytes or needed > std.math.maxInt(u32))) {
                try self.openNewPart(self.active_part_id + 1);
            }
        }
        var prev_staging_len: usize = 0;
        const ref: BodyRef = blk_stage: {
            if (self.gate) |g| g.lock.lockUncancelable(self.io);
            defer if (self.gate) |g| g.lock.unlock(self.io);
            prev_staging_len = self.staging.items.len;
            if (prev_staging_len == 0) {
                self.staging_block_offset = self.active_offset;
            }
            const in_off: u32 = @intCast(prev_staging_len);
            try self.staging.appendSlice(self.allocator, raw);
            break :blk_stage BodyRef{
                .part_id = self.active_part_id,
                .block_offset = self.staging_block_offset,
                .in_block_offset = in_off,
                .raw_len = @intCast(raw.len),
            };
        };
        if (self.staging.items.len >= target_block_bytes) {
            self.flushBlock(false) catch |err| {
                // Roll back the just-appended bytes on `flushBlock` failure (e.g. ENOSPC/OOM)
                // so subsequent appends never observe shifted `in_block_offset`s (`ZS-366`).
                if (self.gate) |g| g.lock.lockUncancelable(self.io);
                defer if (self.gate) |g| g.lock.unlock(self.io);
                self.staging.items.len = prev_staging_len;
                if (prev_staging_len == 0) self.staging_block_offset = self.active_offset;
                return err;
            };
        }
        return ref;
    }

    /// Flush any buffered staging block to disk and sync the active part file.
    pub fn flush(self: *BodyStore) !void {
        try self.flushBlock(true);
    }

    /// Flush any buffered staging block to the OS page cache without `F_FULLFSYNC`
    /// (used by online backup capture so `pread` sees all bytes without stalling `ShardWorker.lock`).
    pub fn flushToPageCache(self: *BodyStore) !void {
        try self.flushBlock(false);
    }

    fn flushBlock(self: *BodyStore, sync: bool) !void {
        if (self.staging.items.len == 0) {
            if (sync) if (self.active_file) |f| try durability.file(self.io, f);
            return;
        }
        // Writers are serialized by `ShardWorker.lock`, so `self.staging.items`
        // remains immutable across compression + positional write + fsync while
        // concurrent readers still read hot records from `staging` under `gate.lock`.
        const raw = self.staging.items;
        const raw_len: u32 = @intCast(raw.len);
        const crc = Crc32.hash(raw);

        if (self.comp == null) self.comp = try zstd.Compressor.init(self.allocator);
        const max_comp = raw.len;
        try self.out_buf.resize(self.allocator, block_header_bytes + max_comp);
        const out_buf = self.out_buf.items;
        defer {
            if (self.out_buf.capacity > 256 * 1024) {
                self.out_buf.clearAndFree(self.allocator);
            } else {
                self.out_buf.clearRetainingCapacity();
            }
        }

        // Compress with Zstd level 1 (`compressBlock`, ~295 MiB/s/core, ~34-36% ratio)
        // for stronger on-disk compaction (`ZS-443`) while keeping 4-shard parallel ingest >1 GiB/s.
        var comp_len: u32 = 0;
        var payload_len: usize = raw.len;
        if (raw.len >= 64) {
            if (self.comp.?.compressBlock(raw, out_buf[block_header_bytes..])) |clen| {
                if (clen > 0 and clen < raw.len) {
                    comp_len = @intCast(clen);
                    payload_len = clen;
                }
            }
        }
        if (comp_len == 0) {
            @memcpy(out_buf[block_header_bytes..][0..raw.len], raw);
        }

        @memset(out_buf[0..block_header_bytes], 0);
        @memcpy(out_buf[0..8], block_magic);
        std.mem.writeInt(u32, out_buf[8..12], raw_len, .little);
        std.mem.writeInt(u32, out_buf[12..16], comp_len, .little);
        std.mem.writeInt(u32, out_buf[16..20], crc, .little);

        const total_written = block_header_bytes + payload_len;
        if (self.cipher) |ring| {
            try at_rest_cipher.encryptBodyBlockInPlace(
                self.io,
                ring.primary,
                self.active_part_id,
                self.staging_block_offset,
                out_buf[0..total_written],
            );
        }

        const f = self.active_file.?;
        f.writePositionalAll(self.io, out_buf[0..total_written], self.staging_block_offset) catch |err| {
            f.setLength(self.io, self.staging_block_offset) catch {};
            return err;
        };
        if (sync) {
            durability.file(self.io, f) catch |err| {
                f.setLength(self.io, self.staging_block_offset) catch {};
                return err;
            };
        }

        // Atomically expose the newly durable block (< `active_offset`), warm the
        // LRU cache, and clear `staging` under `gate.lock` (microseconds).
        {
            if (self.gate) |g| g.lock.lockUncancelable(self.io);
            defer if (self.gate) |g| g.lock.unlock(self.io);
            self.putCache(self.active_part_id, self.staging_block_offset, raw) catch {};
            self.active_offset = self.staging_block_offset + @as(u32, @intCast(total_written));
            self.staging_block_offset = self.active_offset;
            self.total_disk_bytes += total_written;
            self.staging.clearRetainingCapacity();
        }
    }

    /// Thread-safe, zero-`ShardWorker.lock` read through an optional `BodyGate`
    /// (`ZS-301`). Locks `gate` BEFORE dereferencing `store_ptr` so hot snapshot
    /// reinstalls (`w.engine.deinit(); w.engine = installed;`) never race with
    /// readers, and performs disk I/O + Zstd decompression + CRC32C fully unlocked.
    pub fn readGated(
        gate: ?*BodyGate,
        io: std.Io,
        store_ptr: *BodyStore,
        a: A,
        ref: BodyRef,
        expected_install_epoch: ?u64,
    ) ![]u8 {
        var dir: std.Io.Dir = undefined;
        var captured_cipher: ?at_rest_cipher.Keyring = null;
        defer if (captured_cipher) |*kr| kr.wipe();
        var captured_cache_epoch: u64 = 0;
        var borrowed_fd: ?std.Io.File = null;
        var pooled_dctx: ?zstd.Decompressor = null;
        var reader_pinned = false;
        defer if (reader_pinned) {
            const g = gate.?;
            g.lock.lockUncancelable(io);
            if (pooled_dctx) |*d| {
                var stored = false;
                if (!g.reinstalling) {
                    for (&store_ptr.dctx_pool) |*slot| {
                        if (slot.* == null) {
                            slot.* = d.*;
                            stored = true;
                            break;
                        }
                    }
                }
                if (!stored) d.deinit();
                pooled_dctx = null;
            }
            g.active_readers -= 1;
            if (g.active_readers == 0) g.cond.broadcast(io);
            g.lock.unlock(io);
        } else if (pooled_dctx) |*d| {
            var stored = false;
            for (&store_ptr.dctx_pool) |*slot| {
                if (slot.* == null) {
                    slot.* = d.*;
                    stored = true;
                    break;
                }
            }
            if (!stored) d.deinit();
            pooled_dctx = null;
        };

        {
            if (gate) |g| {
                g.lock.lockUncancelable(io);
                while (g.reinstalling) g.cond.waitUncancelable(io, &g.lock);
            } else {
                // Worker-owned `BodyStore`s MUST always enter through `ShardWorker.body_gate`;
                // ungated reads are valid ONLY on standalone single-threaded test engines.
                std.debug.assert(store_ptr.gate == null);
            }
            errdefer if (gate) |g| g.lock.unlock(io);

            if (gate) |g| {
                if (expected_install_epoch) |exp| {
                    if (g.install_epoch.load(.monotonic) != exp) return error.StaleSnapshot;
                }
            }
            if (ref.isEmpty()) {
                if (gate) |g| g.lock.unlock(io);
                return a.alloc(u8, 0);
            }
            // 1. Check unflushed staging buffer first (zero-I/O hot path).
            if (ref.part_id == store_ptr.active_part_id and ref.block_offset == store_ptr.staging_block_offset and store_ptr.staging.items.len != 0) {
                const end = @as(usize, ref.in_block_offset) + ref.raw_len;
                if (end > store_ptr.staging.items.len) return error.CorruptBodyRef;
                const out = try a.dupe(u8, store_ptr.staging.items[ref.in_block_offset..end]);
                if (gate) |g| g.lock.unlock(io);
                return out;
            }
            // 2. Check decoded block LRU cache.
            for (&store_ptr.cache) |*slot| {
                if (slot.raw.len != 0 and slot.part_id == ref.part_id and slot.block_offset == ref.block_offset) {
                    store_ptr.cache_clock += 1;
                    slot.stamp = store_ptr.cache_clock;
                    const end = @as(usize, ref.in_block_offset) + ref.raw_len;
                    if (end > slot.raw.len) return error.CorruptBodyRef;
                    const out = try a.dupe(u8, slot.raw[ref.in_block_offset..end]);
                    if (gate) |g| g.lock.unlock(io);
                    return out;
                }
            }
            // 3. Reject reads past the durable `active_offset` of the active part
            //    (protects against reading an unflushed / failed-flush tail).
            if (ref.part_id == store_ptr.active_part_id and ref.block_offset >= store_ptr.active_offset) {
                return error.CorruptBodyRef;
            }
            dir = store_ptr.dir;
            captured_cipher = store_ptr.cipher;
            borrowed_fd = store_ptr.read_fds.get(ref.part_id);
            for (&store_ptr.dctx_pool) |*slot| {
                if (slot.*) |d| {
                    pooled_dctx = d;
                    slot.* = null;
                    break;
                }
            }
            if (gate) |g| {
                captured_cache_epoch = g.cache_epoch;
                g.active_readers += 1;
                reader_pinned = true;
                g.lock.unlock(io);
            }
        }

        // 4. Unlocked O(1) positional disk read + optional AEAD decrypt + pooled Zstd decompress + CRC32C.
        //    Never borrows `store_ptr.active_file` (which `openNewPart` closes on roll).
        var owned_fd: ?std.Io.File = null;
        defer if (owned_fd) |of| of.close(io);
        const f: std.Io.File = borrowed_fd orelse blk_open: {
            var name_buf: [32]u8 = undefined;
            const name = formatPartName(&name_buf, ref.part_id);
            const opened = try dir.openFile(io, name, .{ .mode = .read_only });
            owned_fd = opened;
            break :blk_open opened;
        };

        var hdr: [block_header_bytes]u8 = undefined;
        if (try f.readPositionalAll(io, &hdr, ref.block_offset) != block_header_bytes) return error.CorruptBodyBlock;
        if (!std.mem.eql(u8, hdr[0..8], block_magic)) return error.CorruptBodyBlock;
        const raw_len = std.mem.readInt(u32, hdr[8..12], .little);
        const comp_len = std.mem.readInt(u32, hdr[12..16], .little);
        const expected_crc = std.mem.readInt(u32, hdr[16..20], .little);
        const cipher_meta = std.mem.readInt(u32, hdr[20..24], .little);
        const meta_info = at_rest_cipher.unpackCipherMeta(cipher_meta) catch return error.CorruptBodyBlock;
        _ = try validateBlockLengths(raw_len, comp_len);
        if (captured_cipher != null) {
            if (meta_info.alg == .plaintext) return error.CorruptBodyBlock;
        } else {
            if (meta_info.alg != .plaintext) return error.MissingEncryptionKey;
            if (meta_info.key_id != 0 or !std.mem.allEqual(u8, hdr[24..64], 0)) {
                return error.CorruptBodyBlock;
            }
        }

        const raw_block = if (comp_len == 0) blk_u: {
            const buf = try a.alloc(u8, raw_len);
            errdefer a.free(buf);
            if (try f.readPositionalAll(io, buf, @as(u64, ref.block_offset) + block_header_bytes) != raw_len) {
                return error.CorruptBodyBlock;
            }
            if (meta_info.alg != .plaintext) {
                at_rest_cipher.decryptBodyBlockPayload(captured_cipher.?, ref.part_id, ref.block_offset, &hdr, buf, buf) catch {
                    return error.CorruptBodyBlock;
                };
            }
            break :blk_u buf;
        } else blk_c: {
            const comp_buf = try a.alloc(u8, comp_len);
            defer a.free(comp_buf);
            if (try f.readPositionalAll(io, comp_buf, @as(u64, ref.block_offset) + block_header_bytes) != comp_len) {
                return error.CorruptBodyBlock;
            }
            if (meta_info.alg != .plaintext) {
                at_rest_cipher.decryptBodyBlockPayload(captured_cipher.?, ref.part_id, ref.block_offset, &hdr, comp_buf, comp_buf) catch {
                    return error.CorruptBodyBlock;
                };
            }
            const fcs = zstd.frameContentSize(comp_buf) orelse return error.CorruptBodyBlock;
            if (fcs != raw_len) return error.CorruptBodyBlock;
            const buf = try a.alloc(u8, raw_len);
            errdefer a.free(buf);
            if (pooled_dctx == null) {
                if (gate) |g| {
                    g.lock.lockUncancelable(io);
                    pooled_dctx = zstd.Decompressor.init(store_ptr.allocator) catch null;
                    g.lock.unlock(io);
                } else {
                    pooled_dctx = zstd.Decompressor.init(store_ptr.allocator) catch null;
                }
            }
            if (pooled_dctx) |*d| {
                d.decompress(comp_buf, buf) catch return error.CorruptBodyBlock;
            } else {
                zstd.decompress(a, comp_buf, buf) catch |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    error.CorruptStream => return error.CorruptBodyBlock,
                };
            }
            break :blk_c buf;
        };
        defer a.free(raw_block);
        if (Crc32.hash(raw_block) != expected_crc) return error.CorruptBodyBlock;

        const end = @as(usize, ref.in_block_offset) + ref.raw_len;
        if (end > raw_block.len) return error.CorruptBodyRef;
        const out = try a.dupe(u8, raw_block[ref.in_block_offset..end]);
        errdefer a.free(out);

        // 5. Best-effort epoch-checked LRU cache + read-only FD cache insert.
        if (gate) |g| {
            g.lock.lockUncancelable(io);
            if (g.cache_epoch == captured_cache_epoch and !g.reinstalling) {
                store_ptr.putCache(ref.part_id, ref.block_offset, raw_block) catch {};
                if (owned_fd) |of| {
                    if (store_ptr.read_fds.count() < max_cached_read_fds and !store_ptr.read_fds.contains(ref.part_id)) {
                        if (store_ptr.read_fds.put(store_ptr.allocator, ref.part_id, of)) |_| {
                            owned_fd = null;
                        } else |_| {}
                    }
                }
            }
            g.lock.unlock(io);
        } else {
            store_ptr.putCache(ref.part_id, ref.block_offset, raw_block) catch {};
            if (owned_fd) |of| {
                if (store_ptr.read_fds.count() < max_cached_read_fds and !store_ptr.read_fds.contains(ref.part_id)) {
                    if (store_ptr.read_fds.put(store_ptr.allocator, ref.part_id, of)) |_| {
                        owned_fd = null;
                    } else |_| {}
                }
            }
        }
        return out;
    }

    /// Read the exact canonical body slice for `ref` (caller frees returned slice).
    pub fn read(self: *BodyStore, a: A, ref: BodyRef) ![]u8 {
        return readGated(self.gate, self.io, self, a, ref, null);
    }

    /// Return disk size of part `pid`, or 0 if not present.
    pub fn partDiskBytes(self: *const BodyStore, pid: u32) u64 {
        var name_buf: [32]u8 = undefined;
        const name = formatPartName(&name_buf, pid);
        const st = self.dir.statFile(self.io, name, .{}) catch return 0;
        return st.size;
    }

    pub const CanonicalBlockHeader = struct {
        raw_len: u32,
        comp_len: u32,
        expected_crc: u32,
        payload_len: usize,
    };

    /// Parse and validate a plaintext (`mode = 0`) 64-byte `BRBODY02` canonical block header.
    pub fn parseCanonicalBlockHeader(hdr: *const [block_header_bytes]u8) !CanonicalBlockHeader {
        if (!std.mem.eql(u8, hdr[0..8], block_magic)) return error.CorruptBodyBlock;
        const raw_len = std.mem.readInt(u32, hdr[8..12], .little);
        const comp_len = std.mem.readInt(u32, hdr[12..16], .little);
        const expected_crc = std.mem.readInt(u32, hdr[16..20], .little);
        const meta = std.mem.readInt(u32, hdr[20..24], .little);
        const minfo = at_rest_cipher.unpackCipherMeta(meta) catch return error.CorruptBodyBlock;
        if (minfo.alg != .plaintext or minfo.key_id != 0 or !std.mem.allEqual(u8, hdr[24..64], 0)) {
            return error.CorruptBodyBlock;
        }
        const payload_len = try validateBlockLengths(raw_len, comp_len);
        return .{
            .raw_len = raw_len,
            .comp_len = comp_len,
            .expected_crc = expected_crc,
            .payload_len = payload_len,
        };
    }

    /// Decompress and CRC32C-verify one canonical `BRBODY02` block payload (caller zeroes & frees).
    pub fn decodeCanonicalBlock(a: A, hdr: CanonicalBlockHeader, payload: []const u8) ![]u8 {
        if (payload.len != hdr.payload_len) return error.CorruptBodyBlock;
        if (hdr.comp_len != 0) {
            const fcs = zstd.frameContentSize(payload) orelse return error.CorruptBodyBlock;
            if (fcs != hdr.raw_len) return error.CorruptBodyBlock;
        }
        const raw_block = try a.alloc(u8, hdr.raw_len);
        errdefer {
            std.crypto.secureZero(u8, raw_block);
            a.free(raw_block);
        }
        if (hdr.comp_len == 0) {
            @memcpy(raw_block, payload);
        } else {
            zstd.decompress(a, payload, raw_block) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.CorruptBodyBlock,
            };
        }
        if (Crc32.hash(raw_block) != hdr.expected_crc) return error.CorruptBodyBlock;
        return raw_block;
    }

    pub fn formatPartFileName(buf: *[32]u8, id: u32) []const u8 {
        return formatPartName(buf, id);
    }

    /// Resolve the exact byte end (`max_block_offset + 64 + disk_payload_len`) of the
    /// highest `BRBODY02` block referenced at `backup_ts` inside `part_id`, pinned under
    /// `BodyGate` so concurrent GC/reinstall cannot delete or replace the part mid-read.
    pub fn computeExactPartEndGated(
        gate: ?*BodyGate,
        io: std.Io,
        store_ptr: *BodyStore,
        part_id: u32,
        max_block_offset: u32,
        expected_install_epoch: ?u64,
    ) !u64 {
        var dir: std.Io.Dir = undefined;
        var reader_pinned = false;
        defer if (reader_pinned) {
            const g = gate.?;
            g.lock.lockUncancelable(io);
            g.active_readers -= 1;
            if (g.active_readers == 0) g.cond.broadcast(io);
            g.lock.unlock(io);
        };
        {
            if (gate) |g| {
                g.lock.lockUncancelable(io);
                while (g.reinstalling) g.cond.waitUncancelable(io, &g.lock);
                if (expected_install_epoch) |exp| {
                    if (g.install_epoch.load(.acquire) != exp) {
                        g.lock.unlock(io);
                        return error.StaleSnapshot;
                    }
                }
                if (part_id == store_ptr.active_part_id and max_block_offset >= store_ptr.active_offset) {
                    g.lock.unlock(io);
                    return error.CorruptBodyRef;
                }
                dir = store_ptr.dir;
                g.active_readers += 1;
                reader_pinned = true;
                g.lock.unlock(io);
            } else {
                std.debug.assert(store_ptr.gate == null);
                if (part_id == store_ptr.active_part_id and max_block_offset >= store_ptr.active_offset) {
                    return error.CorruptBodyRef;
                }
                dir = store_ptr.dir;
            }
        }

        var name_buf: [32]u8 = undefined;
        const name = formatPartName(&name_buf, part_id);
        const f = try dir.openFile(io, name, .{ .mode = .read_only });
        defer f.close(io);

        var hdr: [block_header_bytes]u8 = undefined;
        if (try f.readPositionalAll(io, &hdr, max_block_offset) != block_header_bytes) return error.CorruptBodyBlock;
        if (!std.mem.eql(u8, hdr[0..8], block_magic)) return error.CorruptBodyBlock;
        const raw_len = std.mem.readInt(u32, hdr[8..12], .little);
        const comp_len = std.mem.readInt(u32, hdr[12..16], .little);
        const payload_len: u64 = try validateBlockLengths(raw_len, comp_len);
        return @as(u64, max_block_offset) + block_header_bytes + payload_len;
    }

    /// Read a `[offset .. offset + len]` byte slice of `part_id` in canonical `mode = 0`
    /// form under `BodyGate` reader pin (`ZS-295`). When `store.cipher == null` (plaintext),
    /// performs a direct positional read; when encrypted (`ZS-297`), authenticates and
    /// decrypts overlapping `BRBODY02` blocks starting from `first_block_offset` (`O(1)` seek
    /// per 4 MiB chunk) into canonical `mode = 0` while keeping every `block_offset` identical!
    pub fn readCanonicalPartSliceGated(
        gate: ?*BodyGate,
        io: std.Io,
        store_ptr: *BodyStore,
        a: A,
        part_id: u32,
        offset: u64,
        len: usize,
        first_block_offset: u32,
        expected_install_epoch: ?u64,
    ) ![]u8 {
        if (len == 0) return a.alloc(u8, 0);
        var dir: std.Io.Dir = undefined;
        var captured_cipher: ?at_rest_cipher.Keyring = null;
        defer if (captured_cipher) |*kr| kr.wipe();
        var reader_pinned = false;
        defer if (reader_pinned) {
            const g = gate.?;
            g.lock.lockUncancelable(io);
            g.active_readers -= 1;
            if (g.active_readers == 0) g.cond.broadcast(io);
            g.lock.unlock(io);
        };
        {
            if (gate) |g| {
                g.lock.lockUncancelable(io);
                while (g.reinstalling) g.cond.waitUncancelable(io, &g.lock);
                if (expected_install_epoch) |exp| {
                    if (g.install_epoch.load(.acquire) != exp) {
                        g.lock.unlock(io);
                        return error.StaleSnapshot;
                    }
                }
                dir = store_ptr.dir;
                captured_cipher = store_ptr.cipher;
                g.active_readers += 1;
                reader_pinned = true;
                g.lock.unlock(io);
            } else {
                std.debug.assert(store_ptr.gate == null);
                dir = store_ptr.dir;
                captured_cipher = store_ptr.cipher;
            }
        }

        var name_buf: [32]u8 = undefined;
        const name = formatPartName(&name_buf, part_id);
        const f = try dir.openFile(io, name, .{ .mode = .read_only });
        defer f.close(io);

        if (captured_cipher == null) {
            const out = try a.alloc(u8, len);
            errdefer a.free(out);
            if (try f.readPositionalAll(io, out, offset) != len) return error.CorruptBodyBlock;
            return out;
        }

        // Encrypted `BodyStore`: walk complete `BRBODY02` blocks starting at `first_block_offset`
        // covering `[offset .. offset + len]`, strictly rejecting any plaintext-downgrade block!
        const out = try a.alloc(u8, len);
        errdefer a.free(out);
        const req_end = offset + len;
        var blk_off: u64 = if (first_block_offset <= offset) first_block_offset else 0;
        while (blk_off < req_end) {
            if (blk_off > std.math.maxInt(u32)) return error.CorruptBodyBlock;
            var hdr: [block_header_bytes]u8 = undefined;
            if (try f.readPositionalAll(io, &hdr, blk_off) != block_header_bytes) return error.CorruptBodyBlock;
            if (!std.mem.eql(u8, hdr[0..8], block_magic)) return error.CorruptBodyBlock;
            const raw_len = std.mem.readInt(u32, hdr[8..12], .little);
            const comp_len = std.mem.readInt(u32, hdr[12..16], .little);
            const expected_crc = std.mem.readInt(u32, hdr[16..20], .little);
            const payload_len: usize = try validateBlockLengths(raw_len, comp_len);
            const blk_total: u64 = block_header_bytes + payload_len;
            const blk_end = blk_off + blk_total;
            if (blk_end <= offset) {
                blk_off = blk_end;
                continue;
            }
            const meta = std.mem.readInt(u32, hdr[20..24], .little);
            const minfo = at_rest_cipher.unpackCipherMeta(meta) catch return error.CorruptBodyBlock;
            if (minfo.alg == .plaintext) return error.CorruptBodyBlock;

            const blk_buf = try a.alloc(u8, @intCast(blk_total));
            defer {
                std.crypto.secureZero(u8, blk_buf);
                a.free(blk_buf);
            }
            @memcpy(blk_buf[0..block_header_bytes], &hdr);
            if (try f.readPositionalAll(io, blk_buf[block_header_bytes..], blk_off + block_header_bytes) != payload_len) {
                return error.CorruptBodyBlock;
            }
            at_rest_cipher.decryptBodyBlockPayload(
                captured_cipher.?,
                part_id,
                @intCast(blk_off),
                &hdr,
                blk_buf[block_header_bytes..],
                blk_buf[block_header_bytes..],
            ) catch return error.CorruptBodyBlock;
            if (comp_len == 0) {
                if (Crc32.hash(blk_buf[block_header_bytes..]) != expected_crc) return error.CorruptBodyBlock;
            }
            @memset(blk_buf[20..64], 0);
            const copy_start = @max(offset, blk_off);
            const copy_end = @min(req_end, blk_end);
            const dst_off: usize = @intCast(copy_start - offset);
            const src_off: usize = @intCast(copy_start - blk_off);
            const copy_len: usize = @intCast(copy_end - copy_start);
            @memcpy(out[dst_off .. dst_off + copy_len], blk_buf[src_off .. src_off + copy_len]);
            blk_off = blk_end;
        }
        return out;
    }

    /// Scan `BRBODY02` block headers in `[0 .. exact_len]` when `cipher != null` to populate
    /// `out_first_block_offsets[c_idx]` (largest `block_offset <= c_idx * chunk_bytes`),
    /// enabling O(1) seek per 4 MiB chunk. In plaintext mode (`cipher == null`), fills `0` in O(1).
    pub fn scanChunkFirstBlockOffsetsGated(
        gate: ?*BodyGate,
        io: std.Io,
        store_ptr: *BodyStore,
        part_id: u32,
        exact_len: u64,
        chunk_bytes: u64,
        out_first_block_offsets: []u32,
        expected_install_epoch: ?u64,
    ) !void {
        if (out_first_block_offsets.len == 0) return;
        @memset(out_first_block_offsets, 0);
        var dir: std.Io.Dir = undefined;
        var has_cipher = false;
        var reader_pinned = false;
        defer if (reader_pinned) {
            const g = gate.?;
            g.lock.lockUncancelable(io);
            g.active_readers -= 1;
            if (g.active_readers == 0) g.cond.broadcast(io);
            g.lock.unlock(io);
        };
        if (gate) |g| {
            g.lock.lockUncancelable(io);
            while (g.reinstalling) g.cond.waitUncancelable(io, &g.lock);
            if (expected_install_epoch) |exp| {
                if (g.install_epoch.load(.acquire) != exp) {
                    g.lock.unlock(io);
                    return error.StaleSnapshot;
                }
            }
            has_cipher = store_ptr.cipher != null;
            if (!has_cipher) {
                g.lock.unlock(io);
                return;
            }
            dir = store_ptr.dir;
            g.active_readers += 1;
            reader_pinned = true;
            g.lock.unlock(io);
        } else {
            std.debug.assert(store_ptr.gate == null);
            if (store_ptr.cipher == null) return;
            dir = store_ptr.dir;
        }

        var name_buf: [32]u8 = undefined;
        const name = formatPartName(&name_buf, part_id);
        const f = try dir.openFile(io, name, .{ .mode = .read_only });
        defer f.close(io);

        var blk_off: u64 = 0;
        var next_chunk: usize = 0;
        while (blk_off < exact_len and next_chunk < out_first_block_offsets.len) {
            if (blk_off > std.math.maxInt(u32)) return error.CorruptBodyBlock;
            var hdr: [block_header_bytes]u8 = undefined;
            if (try f.readPositionalAll(io, &hdr, blk_off) != block_header_bytes) return error.CorruptBodyBlock;
            if (!std.mem.eql(u8, hdr[0..8], block_magic)) return error.CorruptBodyBlock;
            const raw_len = std.mem.readInt(u32, hdr[8..12], .little);
            const comp_len = std.mem.readInt(u32, hdr[12..16], .little);
            const payload_len: u64 = try validateBlockLengths(raw_len, comp_len);
            const blk_end = blk_off + block_header_bytes + payload_len;
            while (next_chunk < out_first_block_offsets.len and @as(u64, next_chunk) * chunk_bytes < blk_end) : (next_chunk += 1) {
                out_first_block_offsets[next_chunk] = @intCast(blk_off);
            }
            blk_off = blk_end;
        }
        if (blk_off != exact_len and next_chunk < out_first_block_offsets.len) return error.CorruptBodyBlock;
    }

    /// Stream-validate and optionally transcode a canonical (`mode = 0`) `.brb` file
    /// block-by-block from `src_file` (`src_io`) into `dst_file` (`dst_io`) under `local_cipher`
    /// with bounded single-block RAM (eliminating 64 MiB+ full-part RAM buffers, `ZS-356`).
    pub fn verifyAndTranscodeCanonicalPartFile(
        a: A,
        src_io: std.Io,
        src_file: std.Io.File,
        total_bytes: u64,
        dst_io: std.Io,
        dst_file: std.Io.File,
        part_id: u32,
        local_cipher: ?at_rest_cipher.ActiveKey,
        valid_blocks_out: ?*std.AutoHashMapUnmanaged(u64, u32),
    ) !void {
        var blk_buf: std.ArrayList(u8) = .empty;
        defer {
            std.crypto.secureZero(u8, blk_buf.items);
            blk_buf.deinit(a);
        }
        var blk_off: u64 = 0;
        while (blk_off < total_bytes) {
            if (blk_off > std.math.maxInt(u32) or total_bytes - blk_off < block_header_bytes) {
                return error.CorruptBodyBlock;
            }
            var hdr: [block_header_bytes]u8 = undefined;
            if (try src_file.readPositionalAll(src_io, &hdr, blk_off) != block_header_bytes) {
                return error.CorruptBodyBlock;
            }
            const parsed = try parseCanonicalBlockHeader(&hdr);
            if (total_bytes - blk_off - block_header_bytes < parsed.payload_len) {
                return error.CorruptBodyBlock;
            }
            const blk_total = block_header_bytes + parsed.payload_len;
            try blk_buf.resize(a, blk_total);
            @memcpy(blk_buf.items[0..block_header_bytes], &hdr);
            const payload_slice = blk_buf.items[block_header_bytes..];
            if (try src_file.readPositionalAll(src_io, payload_slice, blk_off + block_header_bytes) != parsed.payload_len) {
                return error.CorruptBodyBlock;
            }
            if (parsed.comp_len == 0) {
                if (Crc32.hash(payload_slice) != parsed.expected_crc) return error.CorruptBodyBlock;
            } else {
                const raw_buf = try decodeCanonicalBlock(a, parsed, payload_slice);
                std.crypto.secureZero(u8, raw_buf);
                a.free(raw_buf);
            }
            if (valid_blocks_out) |vb| {
                try vb.put(a, (@as(u64, part_id) << 32) | @as(u32, @intCast(blk_off)), parsed.raw_len);
            }
            if (local_cipher) |lkey| {
                try at_rest_cipher.encryptBodyBlockInPlace(dst_io, lkey, part_id, @intCast(blk_off), blk_buf.items);
            }
            try dst_file.writePositionalAll(dst_io, blk_buf.items, blk_off);
            blk_off += blk_total;
        }
    }

    /// Delete any older sealed parts whose IDs are NOT present in `live_parts`.
    pub fn deleteUnreferencedParts(self: *BodyStore, live_parts: *const std.AutoHashMapUnmanaged(u32, void)) !usize {
        if (self.gate) |g| {
            if (!g.tryBeginGc(self.io)) return 0;
        }
        defer if (self.gate) |g| g.endGc(self.io);

        var removed: usize = 0;
        var keep: usize = 0;
        for (self.parts.items) |pid| {
            if (pid != self.active_part_id and !live_parts.contains(pid)) {
                var name_buf: [32]u8 = undefined;
                const name = formatPartName(&name_buf, pid);
                if (self.dir.statFile(self.io, name, .{})) |st| {
                    self.total_disk_bytes -|= st.size;
                } else |_| {}
                try self.dir.deleteFile(self.io, name);
                if (self.read_fds.fetchRemove(pid)) |kv| {
                    kv.value.close(self.io);
                }
                for (&self.cache) |*slot| {
                    if (slot.part_id == pid and slot.backing.len != 0) {
                        self.cache_bytes -|= slot.backing.len;
                        self.allocator.free(slot.backing);
                        slot.* = .{};
                    }
                }
                removed += 1;
            } else {
                self.parts.items[keep] = pid;
                keep += 1;
            }
        }
        self.parts.items.len = keep;
        if (removed != 0) try durability.directory(self.io, self.dir);
        return removed;
    }

    fn putCache(self: *BodyStore, part_id: u32, block_offset: u32, raw: []const u8) !void {
        if (raw.len == 0 or raw.len > max_cached_block_bytes) return;
        for (&self.cache) |*slot| {
            if (slot.raw.len != 0 and slot.part_id == part_id and slot.block_offset == block_offset) {
                self.cache_clock += 1;
                slot.stamp = self.cache_clock;
                return;
            }
        }
        var victim: usize = 0;
        var min_stamp: u64 = std.math.maxInt(u64);
        for (&self.cache, 0..) |*slot, i| {
            if (slot.raw.len == 0) {
                victim = i;
                break;
            }
            if (slot.stamp < min_stamp) {
                min_stamp = slot.stamp;
                victim = i;
            }
        }
        // Fast path: overwrite victim's existing slab in-place (zero alloc/free/madvise).
        const v_cap = self.cache[victim].backing.len;
        if (v_cap >= raw.len and v_cap <= @max(raw.len * 2, 128 * 1024) and self.cache_bytes <= max_cache_bytes) {
            @memcpy(self.cache[victim].backing[0..raw.len], raw);
            self.cache_clock += 1;
            self.cache[victim].part_id = part_id;
            self.cache[victim].block_offset = block_offset;
            self.cache[victim].stamp = self.cache_clock;
            self.cache[victim].raw = self.cache[victim].backing[0..raw.len];
            return;
        }
        // Round slab up to >= 96 KiB so normal 64–96 KiB flushed blocks reuse slabs in steady state.
        const alloc_len = @min(max_cached_block_bytes, @max(raw.len, 96 * 1024));
        const backing = try self.allocator.alloc(u8, alloc_len);
        @memcpy(backing[0..raw.len], raw);

        if (self.cache[victim].backing.len != 0) {
            self.cache_bytes -|= self.cache[victim].backing.len;
            self.allocator.free(self.cache[victim].backing);
            self.cache[victim] = .{};
        }
        while (self.cache_bytes + backing.len > max_cache_bytes) {
            var oldest: ?usize = null;
            var min_st: u64 = std.math.maxInt(u64);
            for (&self.cache, 0..) |*slot, i| {
                if (slot.backing.len != 0 and slot.stamp < min_st) {
                    min_st = slot.stamp;
                    oldest = i;
                }
            }
            const idx = oldest orelse break;
            self.cache_bytes -|= self.cache[idx].backing.len;
            self.allocator.free(self.cache[idx].backing);
            self.cache[idx] = .{};
        }

        self.cache_clock += 1;
        self.cache_bytes += backing.len;
        self.cache[victim] = .{
            .part_id = part_id,
            .block_offset = block_offset,
            .stamp = self.cache_clock,
            .raw = backing[0..raw.len],
            .backing = backing,
        };
    }
};

fn validateFirstBlockHeaderAndKey(
    io: std.Io,
    f: std.Io.File,
    part_id: u32,
    file_size: u64,
    cipher: ?at_rest_cipher.Keyring,
) !void {
    if (file_size < block_header_bytes) return error.CorruptBodyBlock;
    var hdr: [block_header_bytes]u8 = undefined;
    if ((try f.readPositionalAll(io, &hdr, 0)) != block_header_bytes) return error.CorruptBodyBlock;
    if (!std.mem.eql(u8, hdr[0..8], block_magic)) return error.CorruptBodyBlock;
    const raw_len = std.mem.readInt(u32, hdr[8..12], .little);
    const comp_len = std.mem.readInt(u32, hdr[12..16], .little);
    _ = try validateBlockLengths(raw_len, comp_len);
    const meta = std.mem.readInt(u32, hdr[20..24], .little);
    const minfo = at_rest_cipher.unpackCipherMeta(meta) catch return error.CorruptBodyBlock;
    if (cipher) |ring| {
        if (minfo.alg == .plaintext) return error.CorruptBodyBlock;
        try at_rest_cipher.verifyBodyBlockHeader(ring, part_id, 0, &hdr);
    } else {
        if (minfo.alg != .plaintext) return error.MissingEncryptionKey;
        if (minfo.key_id != 0 or !std.mem.allEqual(u8, hdr[24..64], 0)) return error.CorruptBodyBlock;
    }
}

fn scanAndTruncateTornTailBlocks(
    a: A,
    io: std.Io,
    f: std.Io.File,
    part_id: u32,
    file_size: u64,
    cipher: ?at_rest_cipher.Keyring,
    min_durable_block_offset: ?u32,
) !u64 {
    var blk_off: u64 = 0;
    var last_hdr: [block_header_bytes]u8 = undefined;
    var last_blk_off: u64 = 0;
    var has_last = false;

    while (blk_off < file_size) {
        const must_be_valid = if (min_durable_block_offset) |md| blk_off <= md else false;
        if (blk_off > std.math.maxInt(u32) or file_size - blk_off < block_header_bytes) {
            if (must_be_valid) return error.CorruptBodyBlock;
            break;
        }
        var hdr: [block_header_bytes]u8 = undefined;
        const hdr_read = try f.readPositionalAll(io, &hdr, blk_off);
        if (hdr_read != block_header_bytes) {
            if (must_be_valid) return error.CorruptBodyBlock;
            break;
        }
        if (!std.mem.eql(u8, hdr[0..8], block_magic)) {
            if (must_be_valid) return error.CorruptBodyBlock;
            break;
        }
        const raw_len = std.mem.readInt(u32, hdr[8..12], .little);
        const comp_len = std.mem.readInt(u32, hdr[12..16], .little);
        const payload_len: u64 = validateBlockLengths(raw_len, comp_len) catch {
            if (must_be_valid) return error.CorruptBodyBlock;
            break;
        };
        const meta = std.mem.readInt(u32, hdr[20..24], .little);
        const minfo = at_rest_cipher.unpackCipherMeta(meta) catch {
            if (must_be_valid) return error.CorruptBodyBlock;
            break;
        };
        const has_full_payload = (file_size - blk_off - block_header_bytes >= payload_len);
        if (cipher) |ring| {
            if (minfo.alg == .plaintext) {
                if (must_be_valid or has_full_payload) return error.CorruptBodyBlock;
                break;
            }
            at_rest_cipher.verifyBodyBlockHeader(ring, part_id, @intCast(blk_off), &hdr) catch |herr| switch (herr) {
                error.UnknownEncryptionKey, error.UnsupportedCipher => return herr,
                error.PlaintextBlockInEncryptedStore => return error.CorruptBodyBlock,
                else => {
                    if (must_be_valid or has_full_payload) return herr;
                    break;
                },
            };
        } else {
            if (minfo.alg != .plaintext) {
                if (must_be_valid or has_full_payload) return error.MissingEncryptionKey;
                break;
            }
            if (minfo.key_id != 0 or !std.mem.allEqual(u8, hdr[24..64], 0)) {
                if (must_be_valid) return error.CorruptBodyBlock;
                break;
            }
        }
        if (!has_full_payload) {
            if (must_be_valid) return error.CorruptBodyBlock;
            break;
        }

        last_hdr = hdr;
        last_blk_off = blk_off;
        has_last = true;
        blk_off += block_header_bytes + payload_len;
    }

    if (min_durable_block_offset) |md| {
        if (!has_last or last_blk_off < md) return error.CorruptBodyBlock;
    }

    // Verify full payload CRC32C / AEAD on the final candidate block:
    // - If `last_blk_off <= min_durable_block_offset`, ANY payload error MUST fail closed (`CorruptBodyBlock`).
    // - Otherwise, `last_hdr` ALREADY authenticated `verifyBodyBlockHeader` (proving the DEK is authentic),
    //   so an AEAD/CRC mismatch on the uncheckpointed tail block is a genuine crash mid-payload write.
    if (has_last) {
        const last_must_be_valid = if (min_durable_block_offset) |md| last_blk_off <= md else false;
        const raw_len = std.mem.readInt(u32, last_hdr[8..12], .little);
        const comp_len = std.mem.readInt(u32, last_hdr[12..16], .little);
        const expected_crc = std.mem.readInt(u32, last_hdr[16..20], .little);
        const payload_len: usize = if (comp_len == 0) raw_len else comp_len;
        var last_ok = true;
        if (a.alloc(u8, payload_len)) |pbuf| {
            defer {
                std.crypto.secureZero(u8, pbuf);
                a.free(pbuf);
            }
            const payload_read = try f.readPositionalAll(io, pbuf, last_blk_off + block_header_bytes);
            if (payload_read != payload_len) {
                last_ok = false;
            } else {
                if (cipher) |ring| {
                    at_rest_cipher.decryptBodyBlockPayload(ring, part_id, @intCast(last_blk_off), &last_hdr, pbuf, pbuf) catch {
                        last_ok = false;
                    };
                }
                if (last_ok) {
                    if (comp_len == 0) {
                        if (Crc32.hash(pbuf) != expected_crc) last_ok = false;
                    } else if ((zstd.frameContentSize(pbuf) orelse 0) != raw_len) {
                        last_ok = false;
                    } else if (a.alloc(u8, raw_len)) |rbuf| {
                        defer {
                            std.crypto.secureZero(u8, rbuf);
                            a.free(rbuf);
                        }
                        if (zstd.decompress(a, pbuf, rbuf)) |_| {
                            if (Crc32.hash(rbuf) != expected_crc) last_ok = false;
                        } else |derr| switch (derr) {
                            error.OutOfMemory => return error.OutOfMemory,
                            else => last_ok = false,
                        }
                    } else |_| {
                        return error.OutOfMemory;
                    }
                }
            }
        } else |_| {
            return error.OutOfMemory;
        }
        if (!last_ok) {
            if (last_must_be_valid) return error.CorruptBodyBlock;
            blk_off = last_blk_off;
        }
    }

    if (blk_off < file_size) {
        try f.setLength(io, blk_off);
        try durability.file(io, f);
    }
    return blk_off;
}

fn formatPartName(buf: *[32]u8, id: u32) []const u8 {
    return std.fmt.bufPrint(buf, "body-{d:0>10}.brb", .{id}) catch unreachable;
}

fn parsePartName(name: []const u8) ?u32 {
    const prefix = "body-";
    const suffix = ".brb";
    if (!std.mem.startsWith(u8, name, prefix) or !std.mem.endsWith(u8, name, suffix)) return null;
    const digits = name[prefix.len .. name.len - suffix.len];
    if (digits.len != 10) return null;
    return std.fmt.parseInt(u32, digits, 10) catch null;
}

test "BodyStore appends, compresses with Zstd, persists across reopen, reads O(1), and reclaims unreferenced parts" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var refs: [40]BodyRef = undefined;
    var expected: [40][]u8 = undefined;
    defer for (expected) |e| a.free(e);

    {
        var store = try BodyStore.open(a, io, tmp.dir, 16 * 1024);
        defer store.deinit();

        for (0..40) |i| {
            expected[i] = try std.fmt.allocPrint(a, "article-{d}-body: Burnish single canonical body store eliminates 3x disk duplication across WAL, recovery, and derived segments. payload_repeat={d}", .{ i, i });
            refs[i] = try store.append(expected[i]);
        }
        // Verify hot read BEFORE flush works from staging buffer.
        const hot = try store.read(a, refs[39]);
        defer a.free(hot);
        try std.testing.expectEqualStrings(expected[39], hot);

        try store.flush();
        try std.testing.expect(store.parts.items.len >= 1);
    }

    // Reopen cold from disk and verify every single BodyRef decodes bit-identically!
    {
        var reopened = try BodyStore.open(a, io, tmp.dir, 16 * 1024);
        defer reopened.deinit();
        for (0..40) |i| {
            const got = try reopened.read(a, refs[i]);
            defer a.free(got);
            try std.testing.expectEqualStrings(expected[i], got);
        }
        // Verify Zstd actually compressed the repeated text substantially.
        var raw_total: usize = 0;
        for (expected) |e| raw_total += e.len;
        try std.testing.expect(reopened.total_disk_bytes < raw_total);
    }
}

test "BodyStore rejects plaintext-downgrade blocks in encrypted mode and truncates torn tail blocks on reopen" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var dek_bytes: [32]u8 = undefined;
    try io.randomSecure(&dek_bytes);
    const ring = at_rest_cipher.Keyring{
        .primary = .{ .algorithm = .xchacha20_poly1305, .key_id = 1, .dek = dek_bytes },
    };

    var r1: BodyRef = undefined;
    {
        var bs = try BodyStore.openWithCipher(a, io, tmp.dir, 64 * 1024, ring);
        defer bs.deinit();
        r1 = try bs.append("encrypted-block-one-payload");
        try bs.flush();
    }

    var pname_buf: [32]u8 = undefined;
    const pname = formatPartName(&pname_buf, r1.part_id);

    // Append 24 torn garbage bytes at tail -> `openWithCipher` MUST truncate cleanly and append block 2 aligned!
    var r2: BodyRef = undefined;
    {
        const f = try tmp.dir.openFile(io, pname, .{ .mode = .read_write });
        const sz_before = (try f.stat(io)).size;
        try f.writePositionalAll(io, "BRBODY02-torn-tail-bytes", sz_before);
        f.close(io);

        var bs = try BodyStore.openWithCipher(a, io, tmp.dir, 64 * 1024, ring);
        defer bs.deinit();
        try std.testing.expectEqual(@as(u32, @intCast(sz_before)), bs.active_offset);
        r2 = try bs.append("encrypted-block-two-after-torn-tail");
        try bs.flush();

        const got1 = try bs.read(a, r1);
        defer a.free(got1);
        try std.testing.expectEqualStrings("encrypted-block-one-payload", got1);
        const got2 = try bs.read(a, r2);
        defer a.free(got2);
        try std.testing.expectEqualStrings("encrypted-block-two-after-torn-tail", got2);

        const canon = try BodyStore.readCanonicalPartSliceGated(null, io, &bs, a, r1.part_id, 0, bs.active_offset, 0, null);
        defer a.free(canon);
        try std.testing.expectEqual(@as(usize, bs.active_offset), canon.len);
    }

    // Opening an encrypted `.brb` part with `cipher = null`, a wrong DEK, or an unknown `key_id`
    // MUST fail closed WITHOUT truncating a single byte of ciphertext!
    const sz_two_blocks = (try tmp.dir.statFile(io, pname, .{})).size;
    try std.testing.expectError(error.MissingEncryptionKey, BodyStore.open(a, io, tmp.dir, 64 * 1024));
    {
        var wrong_dek = dek_bytes;
        wrong_dek[0] ^= 0xff;
        const wrong_ring = at_rest_cipher.Keyring{
            .primary = .{ .algorithm = .xchacha20_poly1305, .key_id = 1, .dek = wrong_dek },
        };
        try std.testing.expectError(error.InvalidEncryptionKey, BodyStore.openWithCipher(a, io, tmp.dir, 64 * 1024, wrong_ring));
        const unknown_id_ring = at_rest_cipher.Keyring{
            .primary = .{ .algorithm = .xchacha20_poly1305, .key_id = 99, .dek = dek_bytes },
        };
        try std.testing.expectError(error.UnknownEncryptionKey, BodyStore.openWithCipher(a, io, tmp.dir, 64 * 1024, unknown_id_ring));
        try std.testing.expectEqual(sz_two_blocks, (try tmp.dir.statFile(io, pname, .{})).size);
    }

    // Multi-part fail-closed check: roll an empty active part (`part 2`, 0 bytes) ->
    // opening with `cipher = null` or `wrong_ring` MUST STILL inspect sealed `part 1` and fail closed!
    {
        var bs_roll = try BodyStore.openWithCipher(a, io, tmp.dir, 64 * 1024, ring);
        try bs_roll.rollEmptyPartForGc();
        const rolled_pid = bs_roll.active_part_id;
        bs_roll.deinit();

        try std.testing.expectError(error.MissingEncryptionKey, BodyStore.open(a, io, tmp.dir, 64 * 1024));
        var wrong_dek2 = dek_bytes;
        wrong_dek2[0] ^= 0x55;
        const wrong_ring2 = at_rest_cipher.Keyring{
            .primary = .{ .algorithm = .xchacha20_poly1305, .key_id = 1, .dek = wrong_dek2 },
        };
        try std.testing.expectError(error.InvalidEncryptionKey, BodyStore.openWithCipher(a, io, tmp.dir, 64 * 1024, wrong_ring2));

        var rname_buf: [32]u8 = undefined;
        tmp.dir.deleteFile(io, formatPartName(&rname_buf, rolled_pid)) catch {};
    }

    // Plaintext-downgrade attack: overwrite block 1 on disk with `cipher_meta = 0` (`alg = .plaintext`)
    // and valid CRC32C -> `openWithCipher`, `read`, and `readCanonicalPartSliceGated` MUST ALL reject!
    {
        const forged_plain = "FORGED_PLAINTEXT_PAYLOAD___"; // 27 bytes == "encrypted-block-one-payload".len
        var forged_hdr: [block_header_bytes]u8 = @splat(0);
        @memcpy(forged_hdr[0..8], block_magic);
        std.mem.writeInt(u32, forged_hdr[8..12], forged_plain.len, .little);
        std.mem.writeInt(u32, forged_hdr[12..16], 0, .little);
        std.mem.writeInt(u32, forged_hdr[16..20], Crc32.hash(forged_plain), .little);
        std.mem.writeInt(u32, forged_hdr[20..24], 0, .little); // cipher_meta = 0 (plaintext downgrade!)

        const f = try tmp.dir.openFile(io, pname, .{ .mode = .read_write });
        try f.writePositionalAll(io, &forged_hdr, 0);
        try f.writePositionalAll(io, forged_plain, block_header_bytes);
        try f.setLength(io, block_header_bytes + forged_plain.len);
        f.close(io);

        try std.testing.expectError(error.CorruptBodyBlock, BodyStore.openWithCipher(a, io, tmp.dir, 64 * 1024, ring));

        var bs = try BodyStore.open(a, io, tmp.dir, 64 * 1024);
        try bs.setCipher(ring);
        defer bs.deinit();
        try std.testing.expectError(error.CorruptBodyBlock, bs.read(a, r1));
        try std.testing.expectError(error.CorruptBodyBlock, BodyStore.readCanonicalPartSliceGated(null, io, &bs, a, r1.part_id, 0, block_header_bytes + forged_plain.len, 0, null));
    }
}

test "ZS-365 BodyStore openNewPart durably syncs rolled part before power loss" {
    const a = std.testing.allocator;
    const sim_io = @import("../journal/sim_io.zig");
    var sim = sim_io.SimIo.init(a, 0x365002);
    defer sim.deinit();
    var prng = std.Random.DefaultPrng.init(0x365003);

    var r1: BodyRef = undefined;
    var r2: BodyRef = undefined;
    {
        var bs = try BodyStore.open(a, sim.io(), sim.rootDir(), 256);
        defer bs.deinit();
        const syncs_before = sim.file_sync_count;
        const payload1: [200]u8 = @splat('A');
        const payload2: [200]u8 = @splat('B');
        r1 = try bs.append(&payload1);
        // Appending payload2 exceeds part_bytes=256 -> flushes payload1 and rolls to part 2,
        // which MUST call durability.file on part 1 BEFORE creating part 2!
        r2 = try bs.append(&payload2);
        try std.testing.expect(r2.part_id > r1.part_id);
        try std.testing.expect(sim.file_sync_count > syncs_before);
        // Simulate checkpoint syncing ONLY active_file (part 2) via flush().
        try bs.flush();
    }

    // Sudden power loss after checkpoint: BOTH rolled part 1 and active part 2 MUST survive!
    try sim.crashPowerLoss(prng.random(), false);
    {
        var bs = try BodyStore.open(a, sim.io(), sim.rootDir(), 256);
        defer bs.deinit();
        const got1 = try bs.read(a, r1);
        defer a.free(got1);
        const got2 = try bs.read(a, r2);
        defer a.free(got2);
        const exp1: [200]u8 = @splat('A');
        const exp2: [200]u8 = @splat('B');
        try std.testing.expectEqualStrings(&exp1, got1);
        try std.testing.expectEqualStrings(&exp2, got2);
    }
}

test "ZS-366 BodyStore append rolls back staging bytes when flushBlock fails" {
    const a = std.testing.allocator;
    const sim_io = @import("../journal/sim_io.zig");
    var sim = sim_io.SimIo.init(a, 0x366001);
    defer sim.deinit();

    var bs = try BodyStore.open(a, sim.io(), sim.rootDir(), 1024 * 1024);
    defer bs.deinit();

    // 1. `prev_staging_len > 0`: keep `r1` staged, then append a second record pushing
    //    `staging.len >= target_block_bytes` while `flushBlock` fails with ENOSPC.
    //    `r1` MUST remain intact in `staging` and the failed record's bytes MUST roll back!
    const r1 = try bs.append("small-first");
    try std.testing.expectEqual(@as(u32, 0), r1.in_block_offset);
    const staged_r1_len = bs.staging.items.len;
    const big = try a.alloc(u8, target_block_bytes);
    defer a.free(big);
    @memset(big, 'Z');

    sim.fault.write_err = .no_space;
    try std.testing.expectError(error.NoSpaceLeft, bs.append(big));
    try std.testing.expectEqual(staged_r1_len, bs.staging.items.len);
    sim.fault.write_err = .none;
    const r_mid = try bs.append("after-mid-enospc");
    try std.testing.expectEqual(@as(u32, @intCast(staged_r1_len)), r_mid.in_block_offset);

    // 2. `prev_staging_len == 0`: flush cleanly, then fail an oversized append -> rolls back to 0!
    try bs.flush();
    try std.testing.expectEqual(@as(usize, 0), bs.staging.items.len);
    const off_before = bs.active_offset;

    sim.fault.write_err = .no_space;
    try std.testing.expectError(error.NoSpaceLeft, bs.append(big));
    try std.testing.expectEqual(@as(usize, 0), bs.staging.items.len);
    try std.testing.expectEqual(off_before, bs.staging_block_offset);

    // Clear fault: next append lands at exact `off_before` and all prior records read back identically!
    sim.fault.write_err = .none;
    const r2 = try bs.append("after-enospc");
    try std.testing.expectEqual(off_before, r2.block_offset);
    try std.testing.expectEqual(@as(u32, 0), r2.in_block_offset);
    const got1 = try bs.read(a, r1);
    defer a.free(got1);
    const got_mid = try bs.read(a, r_mid);
    defer a.free(got_mid);
    const got2 = try bs.read(a, r2);
    defer a.free(got2);
    try std.testing.expectEqualStrings("small-first", got1);
    try std.testing.expectEqualStrings("after-mid-enospc", got_mid);
    try std.testing.expectEqualStrings("after-enospc", got2);
}
