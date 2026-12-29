//! Transparent `std.Io` VTable AEAD Wrapper (`BREAT002` Random-Access 64 KiB Chunked AEAD).
//!
//! Architectural Contract (`ZS-297`, `AGENTS.md §1, §3`):
//! - Lives strictly in `src/product/storage/` so `src/core/` remains 100% pure Zig
//!   with zero encryption awareness and zero C dependencies.
//! - Attached to `native_env.io` and `restart_store` ONLY when Encryption-at-Rest
//!   is enabled (`cipher != null`); plaintext clusters use raw `base_io` with 0.0%
//!   overhead on every read, write, and `mmap`.
//! - Encrypts Core segments (`.term`, `.idx`, `.pos`, `.store`, `.vector`, `.hnsw`,
//!   `meta.json`, ...), derived LSM maps (`BRBLK003`), CSR files (`BRCSR002`), and
//!   restart manifests (`ZSIMAGE*`, `restart-*`) from byte 0 on disk, including
//!   temporary staging files in `tmp/`.
//! - Supports streaming writes, arbitrary random-offset `pwrite` RMW patches
//!   (`FileSink.finish()` skip-table backpatching), `pread`, `setLength`, `stat` /
//!   `statFile` logical byte reporting, `Dir.copyFile`, `hardLink`, and `PROT_READ`
//!   anonymous `MemoryMap` materialization (`section == null`, safe against Linux
//!   `MADV_DONTNEED` anonymous zero-fill).
const std = @import("std");
const builtin = @import("builtin");
const A = std.mem.Allocator;
const cipher_mod = @import("at_rest_cipher.zig");

const Io = std.Io;
const Dir = Io.Dir;
const File = Io.File;

pub const EncryptedStorageIo = struct {
    pub const default_chunk_cache_bytes: usize = 32 * 1024 * 1024;
    const num_cache_shards: usize = 8;

    allocator: A,
    base_io: Io,
    cipher: *cipher_mod.CipherHandle,
    table_mutex: Io.Mutex = .init,
    tracked: std.AutoHashMapUnmanaged(File.Handle, *TrackedFile) = .empty,
    anon_maps: std.AutoHashMapUnmanaged(usize, AnonMapMeta) = .empty,
    mapped_anon_bytes: std.atomic.Value(usize) = .init(0),
    max_anon_map_bytes: usize = std.math.maxInt(usize) / 2,
    cache_shards: [num_cache_shards]ChunkCacheShard = @splat(.{}),
    active_cache_shards: usize = 0,
    cache_hits: std.atomic.Value(u64) = .init(0),
    cache_misses: std.atomic.Value(u64) = .init(0),

    const ChunkKey = struct {
        file_salt: [24]u8,
        chunk_idx: u64,
    };

    const ChunkSlot = struct {
        key: ChunkKey = .{ .file_salt = @splat(0), .chunk_idx = 0 },
        plain: []u8,
        plain_len: usize = 0,
        used: bool = false,
        valid: bool = false,
    };

    const ChunkCacheShard = struct {
        mutex: Io.Mutex = .init,
        max_slots: usize = 0,
        clock_hand: usize = 0,
        slots: std.ArrayList(ChunkSlot) = .empty,
        index: std.AutoHashMapUnmanaged(ChunkKey, usize) = .empty,

        fn deinit(self: *ChunkCacheShard, a: A) void {
            for (self.slots.items) |*slot| {
                std.crypto.secureZero(u8, slot.plain);
                a.free(slot.plain);
            }
            self.slots.deinit(a);
            self.index.deinit(a);
            self.* = undefined;
        }
    };

    const AnonMapMeta = struct {
        writable: bool,
        len: usize,
    };

    const TrackedFile = struct {
        refs: usize = 1,
        writable: bool,
        corrupt: bool = false,
        header_dirty: bool = false,
        pending_logical_len: u64 = 0,
        mutex: Io.Mutex = .init,
        hdr: cipher_mod.Zseat2FileHeader,
        stream_pos: u64 = 0,

        fn wipeAndDestroy(self: *TrackedFile, a: A) void {
            self.hdr.wipe();
            self.* = undefined;
            a.destroy(self);
        }
    };

    pub fn isEncryptedIo(io_val: Io) bool {
        return io_val.vtable == &vtable;
    }

    pub fn create(a: A, base_io: Io, cipher: *cipher_mod.CipherHandle) !*EncryptedStorageIo {
        return createWithCaps(a, base_io, cipher, std.math.maxInt(usize) / 2, default_chunk_cache_bytes);
    }

    pub fn createWithCap(a: A, base_io: Io, cipher: *cipher_mod.CipherHandle, max_anon_map_bytes: usize) !*EncryptedStorageIo {
        const eff_anon = if (max_anon_map_bytes > 0) max_anon_map_bytes else 512 * 1024 * 1024;
        const cache_cap = @min(default_chunk_cache_bytes, @max(@as(usize, 4 * 1024 * 1024), eff_anon / 4));
        return createWithCaps(a, base_io, cipher, eff_anon, cache_cap);
    }

    pub fn createWithCaps(a: A, base_io: Io, cipher: *cipher_mod.CipherHandle, max_anon_map_bytes: usize, max_chunk_cache_bytes: usize) !*EncryptedStorageIo {
        const self = try a.create(EncryptedStorageIo);
        self.* = .{
            .allocator = a,
            .base_io = base_io,
            .cipher = cipher,
            .max_anon_map_bytes = if (max_anon_map_bytes > 0) max_anon_map_bytes else 512 * 1024 * 1024,
        };
        const total_slots = max_chunk_cache_bytes / cipher_mod.zseat_chunk_plain_bytes;
        const active = @min(num_cache_shards, total_slots);
        self.active_cache_shards = active;
        if (active > 0) {
            for (self.cache_shards[0..active], 0..) |*shard, i| {
                const per = total_slots / active + @intFromBool(i < (total_slots % active));
                shard.* = .{ .max_slots = per };
            }
        }
        return self;
    }

    pub fn destroy(self: *EncryptedStorageIo) void {
        const a = self.allocator;
        for (&self.cache_shards) |*shard| shard.deinit(a);
        var it = self.tracked.valueIterator();
        while (it.next()) |tf_ptr| {
            tf_ptr.*.wipeAndDestroy(a);
        }
        self.tracked.deinit(a);
        self.anon_maps.deinit(a);
        self.* = undefined;
        a.destroy(self);
    }

    inline fn cacheShardIndex(self: *const EncryptedStorageIo, key: ChunkKey) usize {
        const s0 = std.mem.readInt(u64, key.file_salt[0..8], .little);
        const h = s0 ^ (key.chunk_idx *% 0x9E3779B97F4A7C15);
        return @intCast((h ^ (h >> 32)) % self.active_cache_shards);
    }

    fn copyIntoVecs(data: []const []u8, vec_idx: *usize, vec_off: *usize, src: []const u8) usize {
        var src_pos: usize = 0;
        while (src_pos < src.len) {
            while (vec_idx.* < data.len and vec_off.* == data[vec_idx.*].len) {
                vec_idx.* += 1;
                vec_off.* = 0;
            }
            const dst = data[vec_idx.*][vec_off.*..];
            const step = @min(dst.len, src.len - src_pos);
            @memcpy(dst[0..step], src[src_pos .. src_pos + step]);
            src_pos += step;
            vec_off.* += step;
        }
        return src.len;
    }

    fn cacheReadIntoVecs(
        self: *EncryptedStorageIo,
        key: ChunkKey,
        c_in_off: usize,
        want: usize,
        expected_plain_len: usize,
        data: []const []u8,
        vec_idx: *usize,
        vec_off: *usize,
    ) bool {
        if (self.active_cache_shards == 0) return false;
        const shard = &self.cache_shards[self.cacheShardIndex(key)];
        if (shard.max_slots == 0) return false;
        shard.mutex.lockUncancelable(self.base_io);
        defer shard.mutex.unlock(self.base_io);
        const slot_idx = shard.index.get(key) orelse return false;
        const slot = &shard.slots.items[slot_idx];
        if (!slot.valid or slot.plain_len != expected_plain_len or c_in_off + want > slot.plain_len) return false;
        slot.used = true;
        _ = copyIntoVecs(data, vec_idx, vec_off, slot.plain[c_in_off .. c_in_off + want]);
        _ = self.cache_hits.fetchAdd(1, .monotonic);
        return true;
    }

    fn cachePut(self: *EncryptedStorageIo, key: ChunkKey, plain: []const u8) void {
        if (self.active_cache_shards == 0 or plain.len > cipher_mod.zseat_chunk_plain_bytes) return;
        const shard = &self.cache_shards[self.cacheShardIndex(key)];
        if (shard.max_slots == 0) return;
        shard.mutex.lockUncancelable(self.base_io);
        defer shard.mutex.unlock(self.base_io);

        if (shard.index.get(key)) |slot_idx| {
            const slot = &shard.slots.items[slot_idx];
            if (slot.plain_len > 0) std.crypto.secureZero(u8, slot.plain[0..slot.plain_len]);
            @memcpy(slot.plain[0..plain.len], plain);
            slot.plain_len = plain.len;
            slot.used = true;
            slot.valid = true;
            return;
        }

        // Reuse an invalidated slot if available.
        for (shard.slots.items, 0..) |*slot, idx| {
            if (!slot.valid) {
                shard.index.put(self.allocator, key, idx) catch return;
                @memcpy(slot.plain[0..plain.len], plain);
                slot.key = key;
                slot.plain_len = plain.len;
                slot.used = true;
                slot.valid = true;
                return;
            }
        }

        // Grow lazily up to `shard.max_slots`.
        if (shard.slots.items.len < shard.max_slots) {
            const buf = self.allocator.alloc(u8, cipher_mod.zseat_chunk_plain_bytes) catch return;
            const new_idx = shard.slots.items.len;
            shard.slots.append(self.allocator, .{ .key = key, .plain = buf, .plain_len = plain.len, .used = true, .valid = true }) catch {
                self.allocator.free(buf);
                return;
            };
            shard.index.put(self.allocator, key, new_idx) catch {
                _ = shard.slots.pop();
                self.allocator.free(buf);
                return;
            };
            @memcpy(buf[0..plain.len], plain);
            return;
        }

        // Clock eviction with mandatory `secureZero` of evicted plaintext.
        const n = shard.slots.items.len;
        var victim: usize = shard.clock_hand % n;
        var steps: usize = 0;
        while (steps < n * 2) : (steps += 1) {
            const slot = &shard.slots.items[victim];
            if (!slot.used) break;
            slot.used = false;
            victim = (victim + 1) % n;
        }
        shard.clock_hand = (victim + 1) % n;
        const slot = &shard.slots.items[victim];
        if (slot.valid) _ = shard.index.remove(slot.key);
        if (slot.plain_len > 0) std.crypto.secureZero(u8, slot.plain[0..slot.plain_len]);
        slot.valid = false;
        slot.plain_len = 0;
        shard.index.put(self.allocator, key, victim) catch return;
        @memcpy(slot.plain[0..plain.len], plain);
        slot.key = key;
        slot.plain_len = plain.len;
        slot.used = true;
        slot.valid = true;
    }

    fn cacheInvalidate(self: *EncryptedStorageIo, file_salt: [24]u8, chunk_idx: u64) void {
        if (self.active_cache_shards == 0) return;
        const key = ChunkKey{ .file_salt = file_salt, .chunk_idx = chunk_idx };
        const shard = &self.cache_shards[self.cacheShardIndex(key)];
        if (shard.max_slots == 0) return;
        shard.mutex.lockUncancelable(self.base_io);
        defer shard.mutex.unlock(self.base_io);
        if (shard.index.fetchRemove(key)) |kv| {
            const slot = &shard.slots.items[kv.value];
            if (slot.plain_len > 0) std.crypto.secureZero(u8, slot.plain[0..slot.plain_len]);
            slot.plain_len = 0;
            slot.used = false;
            slot.valid = false;
        }
    }

    fn cacheInvalidateFrom(self: *EncryptedStorageIo, file_salt: [24]u8, start_chunk: u64, end_chunk_excl: u64) void {
        var c = start_chunk;
        while (c < end_chunk_excl) : (c += 1) {
            self.cacheInvalidate(file_salt, c);
        }
    }

    fn classifyDomain(sub_path: []const u8) cipher_mod.Zseat2FileDomain {
        const base = std.fs.path.basename(sub_path);
        if (std.mem.eql(u8, base, "meta.json") or std.mem.eql(u8, base, "meta.json.tmp")) return .manifest;
        if (std.mem.startsWith(u8, base, "restart-")) return .restart_head;
        return .generic;
    }

    pub fn io(self: *EncryptedStorageIo) Io {
        return .{
            .userdata = self,
            .vtable = &vtable,
        };
    }

    inline fn fromUserdata(userdata: ?*anyopaque) *EncryptedStorageIo {
        return @ptrCast(@alignCast(userdata.?));
    }

    fn shouldBypassPath(dir: Dir, sub_path: []const u8) bool {
        if (dir.handle == Dir.cwd().handle) return true;
        if (sub_path.len == 0 or std.mem.eql(u8, sub_path, ".")) return true;
        if (std.mem.endsWith(u8, sub_path, ".lock")) return true;
        // Guard against any accidental overlap with `ShardEngine` / `SharedWal` files,
        // which manage their own `BRBODY02` / `BREAT001` / `BRWALSG1` envelopes on `base_io`.
        const base = std.fs.path.basename(sub_path);
        if (std.mem.endsWith(u8, base, ".brb") or std.mem.endsWith(u8, base, ".brb.tmp")) return true;
        if (std.mem.eql(u8, base, "shard.ckpt") or std.mem.eql(u8, base, "shard.ckpt.tmp")) return true;
        if (std.mem.eql(u8, base, "meta.ckpt") or std.mem.eql(u8, base, "meta.ckpt.tmp")) return true;
        if (std.mem.eql(u8, base, "encryption.key") or std.mem.eql(u8, base, "encryption.key.tmp")) return true;
        if (std.mem.startsWith(u8, base, "schema-") and (std.mem.endsWith(u8, base, ".bin") or std.mem.endsWith(u8, base, ".bin.tmp"))) return true;
        return false;
    }

    fn insertTracked(self: *EncryptedStorageIo, handle: File.Handle, writable: bool, corrupt: bool, hdr: cipher_mod.Zseat2FileHeader) !void {
        const tf = try self.allocator.create(TrackedFile);
        tf.* = .{
            .refs = 1,
            .writable = writable,
            .corrupt = corrupt,
            .pending_logical_len = hdr.logical_len,
            .hdr = hdr,
            .stream_pos = 0,
        };
        errdefer tf.wipeAndDestroy(self.allocator);

        var evicted: ?*TrackedFile = null;
        {
            self.table_mutex.lockUncancelable(self.base_io);
            defer self.table_mutex.unlock(self.base_io);
            const gop = try self.tracked.getOrPut(self.allocator, handle);
            if (gop.found_existing) {
                const prev = gop.value_ptr.*;
                prev.refs -= 1;
                if (prev.refs == 0) evicted = prev;
            }
            gop.value_ptr.* = tf;
        }
        if (evicted) |old| old.wipeAndDestroy(self.allocator);
    }

    fn retainTracked(self: *EncryptedStorageIo, handle: File.Handle) ?*TrackedFile {
        self.table_mutex.lockUncancelable(self.base_io);
        defer self.table_mutex.unlock(self.base_io);
        const tf = self.tracked.get(handle) orelse return null;
        tf.refs += 1;
        return tf;
    }

    fn isTracked(self: *EncryptedStorageIo, handle: File.Handle) bool {
        self.table_mutex.lockUncancelable(self.base_io);
        defer self.table_mutex.unlock(self.base_io);
        return self.tracked.contains(handle);
    }

    fn releaseTracked(self: *EncryptedStorageIo, tf: *TrackedFile) void {
        var destroy_now = false;
        {
            self.table_mutex.lockUncancelable(self.base_io);
            defer self.table_mutex.unlock(self.base_io);
            std.debug.assert(tf.refs > 0);
            tf.refs -= 1;
            if (tf.refs == 0) destroy_now = true;
        }
        if (destroy_now) tf.wipeAndDestroy(self.allocator);
    }

    fn removeTrackedHandle(self: *EncryptedStorageIo, handle: File.Handle) void {
        var destroy_now: ?*TrackedFile = null;
        {
            self.table_mutex.lockUncancelable(self.base_io);
            defer self.table_mutex.unlock(self.base_io);
            if (self.tracked.fetchRemove(handle)) |kv| {
                const tf = kv.value;
                std.debug.assert(tf.refs > 0);
                tf.refs -= 1;
                if (tf.refs == 0) destroy_now = tf;
            }
        }
        if (destroy_now) |tf| tf.wipeAndDestroy(self.allocator);
    }

    fn rawReadAll(self: *EncryptedStorageIo, file: File, buf: []u8, offset: u64) File.ReadPositionalError!usize {
        var idx: usize = 0;
        while (idx < buf.len) {
            const amt = try self.base_io.vtable.fileReadPositional(
                self.base_io.userdata,
                file,
                &.{buf[idx..]},
                offset + idx,
            );
            if (amt == 0) break;
            idx += amt;
        }
        return idx;
    }

    fn rawWriteAll(self: *EncryptedStorageIo, file: File, bytes: []const u8, offset: u64) File.WritePositionalError!void {
        var idx: usize = 0;
        while (idx < bytes.len) {
            idx += try self.base_io.vtable.fileWritePositional(
                self.base_io.userdata,
                file,
                &.{},
                &.{bytes[idx..]},
                1,
                offset + idx,
            );
        }
    }

    fn initFreshFileHeader(self: *EncryptedStorageIo, file: File, domain: cipher_mod.Zseat2FileDomain) File.OpenError!cipher_mod.Zseat2FileHeader {
        var key = self.cipher.primaryKey();
        defer key.wipe();
        if (key.algorithm == .plaintext or key.key_id == 0) return error.AccessDenied;

        var salt: [24]u8 = undefined;
        self.base_io.randomSecure(&salt) catch return error.SystemResources;
        const prk = cipher_mod.deriveZseat2FilePrk(key.dek, salt);
        const hdr = cipher_mod.Zseat2FileHeader{
            .logical_len = 0,
            .alg = key.algorithm,
            .file_domain = domain,
            .key_id = key.key_id,
            .file_salt = salt,
            .file_prk = prk,
        };
        var hdr_bytes: [cipher_mod.zseat2_header_bytes]u8 = undefined;
        cipher_mod.encodeZseat2Header(&hdr_bytes, hdr);
        self.rawWriteAll(file, &hdr_bytes, 0) catch |err| return switch (err) {
            error.NoSpaceLeft => error.NoSpaceLeft,
            error.AccessDenied => error.AccessDenied,
            error.PermissionDenied => error.PermissionDenied,
            error.SystemResources => error.SystemResources,
            error.DeviceBusy => error.DeviceBusy,
            error.FileBusy => error.FileBusy,
            error.NoDevice => error.NoDevice,
            error.WouldBlock => error.WouldBlock,
            error.Canceled => error.Canceled,
            else => error.Unexpected,
        };
        return hdr;
    }

    const OpenedHeader = struct {
        hdr: cipher_mod.Zseat2FileHeader,
        corrupt: bool,
    };

    fn readAndVerifyFileHeader(self: *EncryptedStorageIo, file: File, phys_size: u64, writable: bool, expected_domain: cipher_mod.Zseat2FileDomain) File.OpenError!OpenedHeader {
        if (phys_size == 0 and !writable) {
            // Torn 0-byte derived/staging file after power loss right after `createFile`:
            // contains 0 bytes of plaintext; expose as 0-byte corrupt so `restart.zig` /
            // `artifacts.zig` cleanly retires & reconstructs from canonical `BodyStore` + `WAL`.
            return .{
                .hdr = .{
                    .logical_len = 0,
                    .alg = .xchacha20_poly1305,
                    .file_domain = expected_domain,
                    .key_id = 0,
                    .file_salt = @splat(0),
                    .file_prk = @splat(0),
                },
                .corrupt = true,
            };
        }
        if (phys_size < cipher_mod.zseat2_header_bytes) {
            self.cipher.noteFailure(.plaintext_in_encrypted_store);
            return error.AccessDenied;
        }
        var raw_hdr: [cipher_mod.zseat2_header_bytes]u8 = undefined;
        const n = self.rawReadAll(file, &raw_hdr, 0) catch |err| return switch (err) {
            error.AccessDenied => error.AccessDenied,
            error.SystemResources => error.SystemResources,
            error.IsDir => error.IsDir,
            error.WouldBlock => error.WouldBlock,
            error.Canceled => error.Canceled,
            else => error.AccessDenied,
        };
        if (n != cipher_mod.zseat2_header_bytes) {
            self.cipher.noteFailure(.corrupt_envelope);
            return error.AccessDenied;
        }
        if (writable) {
            var hdr = cipher_mod.verifyZseat2Header(self.cipher, &raw_hdr, phys_size) catch return error.AccessDenied;
            if (hdr.file_domain != expected_domain) {
                hdr.wipe();
                self.cipher.noteFailure(.corrupt_envelope);
                return error.AccessDenied;
            }
            return .{ .hdr = hdr, .corrupt = false };
        }
        // Read-only open: wrong magic, unknown key_id, wrong `file_domain`, or wrong `hdr_mac`
        // ALWAYS fails closed with `error.AccessDenied` + `noteFailure`. If `hdr_mac` is
        // 100% authentic under our DEK and ONLY `phys_size` tore mid-write before power
        // loss, mark `.corrupt = true` (`logical_len = 0`) so higher-level readers report
        // `InvalidImage` / `CorruptRestartHead` / `CorruptMap` and rebuild cleanly!
        var chk = cipher_mod.verifyZseat2HeaderAllowTorn(self.cipher, &raw_hdr, phys_size) catch return error.AccessDenied;
        if (chk.hdr.file_domain != expected_domain) {
            chk.hdr.wipe();
            self.cipher.noteFailure(.corrupt_envelope);
            return error.AccessDenied;
        }
        if (chk.phys_size_mismatch) {
            chk.hdr.logical_len = 0;
            return .{ .hdr = chk.hdr, .corrupt = true };
        }
        return .{ .hdr = chk.hdr, .corrupt = false };
    }

    fn chunkPlainLenAt(logical_len: u64, chunk_idx: u64) usize {
        const start = chunk_idx * cipher_mod.zseat_chunk_plain_bytes;
        if (start >= logical_len) return 0;
        return @intCast(@min(@as(u64, cipher_mod.zseat_chunk_plain_bytes), logical_len - start));
    }

    fn chunkPhysOffset(chunk_idx: u64) u64 {
        return cipher_mod.zseat2_header_bytes + chunk_idx * cipher_mod.zseat2_chunk_disk_bytes;
    }

    fn readEncryptedBody(
        self: *EncryptedStorageIo,
        file: File,
        hdr: cipher_mod.Zseat2FileHeader,
        data: []const []u8,
        offset: u64,
    ) File.ReadPositionalError!usize {
        if (offset >= hdr.logical_len) return 0;
        var want: usize = 0;
        for (data) |buf| want +|= buf.len;
        if (want == 0) return 0;
        const max_avail: usize = @intCast(@min(@as(u64, want), hdr.logical_len - offset));
        if (max_avail == 0) return 0;

        var disk_buf: [cipher_mod.zseat2_chunk_disk_bytes]u8 = undefined;
        var plain_buf: [cipher_mod.zseat_chunk_plain_bytes]u8 = undefined;
        defer std.crypto.secureZero(u8, &plain_buf);

        var copied: usize = 0;
        var vec_idx: usize = 0;
        var vec_off: usize = 0;
        var cur_off: u64 = offset;
        const end_off: u64 = offset + max_avail;

        while (cur_off < end_off) {
            const c_idx = cur_off / cipher_mod.zseat_chunk_plain_bytes;
            const c_in_off: usize = @intCast(cur_off % cipher_mod.zseat_chunk_plain_bytes);
            const c_plain_len = chunkPlainLenAt(hdr.logical_len, c_idx);
            std.debug.assert(c_plain_len > c_in_off);
            const avail_in_chunk: usize = @intCast(@min(@as(u64, c_plain_len - c_in_off), end_off - cur_off));
            const key = ChunkKey{ .file_salt = hdr.file_salt, .chunk_idx = c_idx };

            if (self.cacheReadIntoVecs(key, c_in_off, avail_in_chunk, c_plain_len, data, &vec_idx, &vec_off)) {
                copied += avail_in_chunk;
                cur_off += avail_in_chunk;
                continue;
            }
            _ = self.cache_misses.fetchAdd(1, .monotonic);

            const c_disk_len = cipher_mod.zseat2_chunk_overhead_bytes + c_plain_len;
            const nr = try self.rawReadAll(file, disk_buf[0..c_disk_len], chunkPhysOffset(c_idx));
            if (nr != c_disk_len) {
                // Header MAC was already authenticated under our DEK on open; a short
                // physical chunk read indicates an uncheckpointed crash-torn tail ->
                // return `copied` (short read / EOF) so derived readers trigger
                // `TruncatedImage` / `CorruptRestartHead` / `CorruptMap` reconstruction!
                return copied;
            }
            cipher_mod.decryptZseat2Chunk(
                hdr,
                c_idx,
                disk_buf[0..c_disk_len],
                plain_buf[0..c_plain_len],
            ) catch {
                self.cipher.noteFailure(.invalid_key_or_tampered);
                return error.InputOutput;
            };
            self.cachePut(key, plain_buf[0..c_plain_len]);

            copied += copyIntoVecs(data, &vec_idx, &vec_off, plain_buf[c_in_off .. c_in_off + avail_in_chunk]);
            cur_off += avail_in_chunk;
        }
        return copied;
    }

    fn flushUpdatedHeaderLocked(self: *EncryptedStorageIo, file: File, tf: *TrackedFile, new_logical_len: u64) File.WritePositionalError!void {
        var next_hdr = tf.hdr;
        next_hdr.logical_len = new_logical_len;
        var hdr_bytes: [cipher_mod.zseat2_header_bytes]u8 = undefined;
        cipher_mod.encodeZseat2Header(&hdr_bytes, next_hdr);
        self.rawWriteAll(file, &hdr_bytes, 0) catch |err| {
            tf.header_dirty = true;
            tf.pending_logical_len = new_logical_len;
            return err;
        };
        tf.hdr.logical_len = new_logical_len;
        tf.header_dirty = false;
        tf.pending_logical_len = new_logical_len;
    }

    fn zeroExtendLocked(
        self: *EncryptedStorageIo,
        file: File,
        tf: *TrackedFile,
        target_len: u64,
        disk_buf: []u8,
        plain_buf: []u8,
    ) File.WritePositionalError!void {
        if (target_len <= tf.hdr.logical_len) return;
        var cur = tf.hdr.logical_len;
        while (cur < target_len) {
            const c_idx = cur / cipher_mod.zseat_chunk_plain_bytes;
            const old_c_len = chunkPlainLenAt(cur, c_idx);
            const new_c_end = @min((c_idx + 1) * cipher_mod.zseat_chunk_plain_bytes, target_len);
            const new_c_len: usize = @intCast(new_c_end - c_idx * cipher_mod.zseat_chunk_plain_bytes);

            if (old_c_len > 0) {
                const old_disk_len = cipher_mod.zseat2_chunk_overhead_bytes + old_c_len;
                const nr = self.rawReadAll(file, disk_buf[0..old_disk_len], chunkPhysOffset(c_idx)) catch return error.InputOutput;
                if (nr != old_disk_len) return error.InputOutput;
                cipher_mod.decryptZseat2Chunk(
                    tf.hdr,
                    c_idx,
                    disk_buf[0..old_disk_len],
                    plain_buf[0..old_c_len],
                ) catch return error.InputOutput;
            }
            @memset(plain_buf[old_c_len..new_c_len], 0);
            const new_disk_len = cipher_mod.zseat2_chunk_overhead_bytes + new_c_len;
            cipher_mod.encryptZseat2Chunk(
                self.base_io,
                tf.hdr,
                c_idx,
                plain_buf[0..new_c_len],
                disk_buf[0..new_disk_len],
            ) catch return error.SystemResources;
            try self.rawWriteAll(file, disk_buf[0..new_disk_len], chunkPhysOffset(c_idx));
            self.cacheInvalidate(tf.hdr.file_salt, c_idx);
            cur = new_c_end;
        }
        try self.flushUpdatedHeaderLocked(file, tf, target_len);
    }

    fn writeContiguousUnlocked(
        self: *EncryptedStorageIo,
        file: File,
        tf: *TrackedFile,
        bytes: []const u8,
        offset: u64,
        disk_buf: []u8,
        plain_buf: []u8,
    ) File.WritePositionalError!void {
        if (tf.header_dirty) {
            try self.flushUpdatedHeaderLocked(file, tf, tf.pending_logical_len);
        }
        if (bytes.len == 0) return;
        if (offset > tf.hdr.logical_len) {
            try self.zeroExtendLocked(file, tf, offset, disk_buf, plain_buf);
        }
        var written: usize = 0;
        var cur_off: u64 = offset;
        var max_len: u64 = tf.hdr.logical_len;

        while (written < bytes.len) {
            const c_idx = cur_off / cipher_mod.zseat_chunk_plain_bytes;
            const c_in_off: usize = @intCast(cur_off % cipher_mod.zseat_chunk_plain_bytes);
            const step = @min(cipher_mod.zseat_chunk_plain_bytes - c_in_off, bytes.len - written);
            const old_c_len = chunkPlainLenAt(max_len, c_idx);
            const new_c_len = @max(old_c_len, c_in_off + step);

            const is_full_overwrite = (c_in_off == 0 and step == new_c_len);
            const plain_slice: []const u8 = if (is_full_overwrite)
                bytes[written .. written + step]
            else blk: {
                if (old_c_len > 0) {
                    const old_disk_len = cipher_mod.zseat2_chunk_overhead_bytes + old_c_len;
                    const nr = self.rawReadAll(file, disk_buf[0..old_disk_len], chunkPhysOffset(c_idx)) catch return error.InputOutput;
                    if (nr != old_disk_len) return error.InputOutput;
                    cipher_mod.decryptZseat2Chunk(
                        tf.hdr,
                        c_idx,
                        disk_buf[0..old_disk_len],
                        plain_buf[0..old_c_len],
                    ) catch return error.InputOutput;
                }
                if (c_in_off > old_c_len) {
                    @memset(plain_buf[old_c_len..c_in_off], 0);
                }
                @memcpy(plain_buf[c_in_off .. c_in_off + step], bytes[written .. written + step]);
                break :blk plain_buf[0..new_c_len];
            };

            const new_disk_len = cipher_mod.zseat2_chunk_overhead_bytes + new_c_len;
            cipher_mod.encryptZseat2Chunk(
                self.base_io,
                tf.hdr,
                c_idx,
                plain_slice,
                disk_buf[0..new_disk_len],
            ) catch {
                if (max_len != tf.hdr.logical_len) {
                    // Best-effort commit of already-written prior chunks; on failure
                    // `flushUpdatedHeaderLocked` leaves `tf.hdr.logical_len` unchanged
                    // and marks `tf.header_dirty = true` so the next write/sync retries.
                    self.flushUpdatedHeaderLocked(file, tf, max_len) catch {};
                }
                return error.SystemResources;
            };
            self.rawWriteAll(file, disk_buf[0..new_disk_len], chunkPhysOffset(c_idx)) catch |werr| {
                if (max_len != tf.hdr.logical_len) {
                    self.flushUpdatedHeaderLocked(file, tf, max_len) catch {};
                }
                return werr;
            };
            self.cacheInvalidate(tf.hdr.file_salt, c_idx);

            cur_off += step;
            written += step;
            if (cur_off > max_len) max_len = cur_off;
        }
        if (max_len != tf.hdr.logical_len) {
            try self.flushUpdatedHeaderLocked(file, tf, max_len);
        }
    }

    fn writeVectoredLocked(
        self: *EncryptedStorageIo,
        file: File,
        tf: *TrackedFile,
        header: []const u8,
        data: []const []const u8,
        splat: usize,
        offset: u64,
    ) File.WritePositionalError!usize {
        if (!tf.writable) return error.NotOpenForWriting;
        var total: usize = header.len;
        if (data.len > 0) {
            for (data[0 .. data.len - 1]) |s| total = std.math.add(usize, total, s.len) catch return error.FileTooBig;
            const tail_len = std.math.mul(usize, data[data.len - 1].len, splat) catch return error.FileTooBig;
            total = std.math.add(usize, total, tail_len) catch return error.FileTooBig;
        }
        if (total == 0) return 0;

        var disk_buf: [cipher_mod.zseat2_chunk_disk_bytes]u8 = undefined;
        var plain_buf: [cipher_mod.zseat_chunk_plain_bytes]u8 = undefined;
        defer std.crypto.secureZero(u8, &plain_buf);

        // Fast single-slice path (`FileSink` 256 KiB flush or `writePositionalAll`) avoids extra copy!
        if (header.len == 0 and data.len == 1 and splat == 1) {
            try self.writeContiguousUnlocked(file, tf, data[0], offset, &disk_buf, &plain_buf);
            return data[0].len;
        }
        if (data.len == 0 or (data.len == 1 and (splat == 0 or data[0].len == 0))) {
            try self.writeContiguousUnlocked(file, tf, header, offset, &disk_buf, &plain_buf);
            return header.len;
        }

        // Coalesce multi-slice vector (`header` + `data` + `splat`) so boundary chunks aren't encrypted twice.
        const coalesced = self.allocator.alloc(u8, total) catch return error.SystemResources;
        defer {
            std.crypto.secureZero(u8, coalesced);
            self.allocator.free(coalesced);
        }
        var at: usize = 0;
        @memcpy(coalesced[at .. at + header.len], header);
        at += header.len;
        if (data.len > 0) {
            for (data[0 .. data.len - 1]) |s| {
                @memcpy(coalesced[at .. at + s.len], s);
                at += s.len;
            }
            const last = data[data.len - 1];
            if (last.len != 0) {
                for (0..splat) |_| {
                    @memcpy(coalesced[at .. at + last.len], last);
                    at += last.len;
                }
            }
        }
        std.debug.assert(at == total);
        try self.writeContiguousUnlocked(file, tf, coalesced, offset, &disk_buf, &plain_buf);
        return total;
    }

    // ========================================================================
    // VTable Implementations
    // ========================================================================

    fn vtOperate(userdata: ?*anyopaque, operation: Io.Operation) Io.Cancelable!Io.Operation.Result {
        const self = fromUserdata(userdata);
        switch (operation) {
            .file_write_streaming => |op| {
                if (self.retainTracked(op.file.handle)) |tf| {
                    defer self.releaseTracked(tf);
                    tf.mutex.lockUncancelable(self.base_io);
                    defer tf.mutex.unlock(self.base_io);
                    const n = self.writeVectoredLocked(op.file, tf, op.header, op.data, op.splat, tf.stream_pos) catch |err| switch (err) {
                        error.Canceled => return error.Canceled,
                        error.Unseekable => return .{ .file_write_streaming = error.InputOutput },
                        else => |e| return .{ .file_write_streaming = e },
                    };
                    tf.stream_pos += n;
                    return .{ .file_write_streaming = n };
                }
            },
            .file_read_streaming => |op| {
                if (self.retainTracked(op.file.handle)) |tf| {
                    defer self.releaseTracked(tf);
                    tf.mutex.lockUncancelable(self.base_io);
                    defer tf.mutex.unlock(self.base_io);
                    var requested: usize = 0;
                    for (op.data) |b| requested +|= b.len;
                    if (requested > 0 and tf.stream_pos >= tf.hdr.logical_len) {
                        return .{ .file_read_streaming = error.EndOfStream };
                    }
                    const n = self.readEncryptedBody(op.file, tf.hdr, op.data, tf.stream_pos) catch |err| switch (err) {
                        error.Canceled => return error.Canceled,
                        error.Unseekable => return .{ .file_read_streaming = error.InputOutput },
                        else => |e| return .{ .file_read_streaming = e },
                    };
                    if (requested > 0 and n == 0) {
                        return .{ .file_read_streaming = error.EndOfStream };
                    }
                    tf.stream_pos += n;
                    return .{ .file_read_streaming = n };
                }
            },
            else => {},
        }
        return self.base_io.vtable.operate(self.base_io.userdata, operation);
    }

    fn vtDirCreateFile(userdata: ?*anyopaque, dir: Dir, sub_path: []const u8, options: Dir.CreateFileOptions) File.OpenError!File {
        const self = fromUserdata(userdata);
        if (shouldBypassPath(dir, sub_path)) {
            return self.base_io.vtable.dirCreateFile(self.base_io.userdata, dir, sub_path, options);
        }
        var raw_opts = options;
        raw_opts.read = true;
        if (comptime builtin.os.tag != .windows) {
            if (raw_opts.permissions.toMode() == File.Permissions.default_file.toMode()) {
                raw_opts.permissions = .fromMode(0o600);
            }
        }
        const file = try self.base_io.vtable.dirCreateFile(self.base_io.userdata, dir, sub_path, raw_opts);
        var ok = false;
        errdefer if (!ok) self.base_io.vtable.fileClose(self.base_io.userdata, (&file)[0..1]);

        const domain = classifyDomain(sub_path);
        const st = self.base_io.vtable.fileStat(self.base_io.userdata, file) catch return error.AccessDenied;
        var opened_hdr: OpenedHeader = if (options.truncate or st.size == 0)
            .{ .hdr = try self.initFreshFileHeader(file, domain), .corrupt = false }
        else
            try self.readAndVerifyFileHeader(file, st.size, true, domain);
        errdefer opened_hdr.hdr.wipe();

        self.insertTracked(file.handle, true, opened_hdr.corrupt, opened_hdr.hdr) catch return error.SystemResources;
        ok = true;
        return file;
    }

    fn vtDirCreateFileAtomic(userdata: ?*anyopaque, dir: Dir, sub_path: []const u8, options: Dir.CreateFileAtomicOptions) Dir.CreateFileAtomicError!File.Atomic {
        const self = fromUserdata(userdata);
        var af = try self.base_io.vtable.dirCreateFileAtomic(self.base_io.userdata, dir, sub_path, options);
        if (shouldBypassPath(dir, sub_path)) return af;

        var ok = false;
        errdefer if (!ok) af.deinit(self.base_io);
        if (af.file_exists) {
            const tmp_sub_path = std.fmt.hex(af.file_basename_hex);
            const rw_file = self.base_io.vtable.dirOpenFile(self.base_io.userdata, af.dir, &tmp_sub_path, .{ .mode = .read_write, .allow_directory = false }) catch return error.AccessDenied;
            self.base_io.vtable.fileClose(self.base_io.userdata, (&af.file)[0..1]);
            af.file = rw_file;
        }
        var hdr = self.initFreshFileHeader(af.file, classifyDomain(sub_path)) catch |err| return switch (err) {
            error.NoSpaceLeft => error.NoSpaceLeft,
            error.AccessDenied => error.AccessDenied,
            error.PermissionDenied => error.PermissionDenied,
            error.SystemResources => error.SystemResources,
            error.WouldBlock => error.WouldBlock,
            error.Canceled => error.Canceled,
            else => error.Unexpected,
        };
        errdefer hdr.wipe();
        self.insertTracked(af.file.handle, true, false, hdr) catch return error.SystemResources;
        ok = true;
        return af;
    }

    fn vtDirOpenFile(userdata: ?*anyopaque, dir: Dir, sub_path: []const u8, options: Dir.OpenFileOptions) File.OpenError!File {
        const self = fromUserdata(userdata);
        if (shouldBypassPath(dir, sub_path) or options.path_only) {
            return self.base_io.vtable.dirOpenFile(self.base_io.userdata, dir, sub_path, options);
        }
        var raw_opts = options;
        if (raw_opts.mode == .write_only) raw_opts.mode = .read_write;
        const file = try self.base_io.vtable.dirOpenFile(self.base_io.userdata, dir, sub_path, raw_opts);
        var ok = false;
        errdefer if (!ok) self.base_io.vtable.fileClose(self.base_io.userdata, (&file)[0..1]);

        const st = self.base_io.vtable.fileStat(self.base_io.userdata, file) catch return error.AccessDenied;
        if (st.kind != .file) {
            ok = true;
            return file;
        }
        const writable = options.mode != .read_only;
        var opened_hdr = try self.readAndVerifyFileHeader(file, st.size, writable, classifyDomain(sub_path));
        errdefer opened_hdr.hdr.wipe();
        self.insertTracked(file.handle, writable, opened_hdr.corrupt, opened_hdr.hdr) catch return error.SystemResources;
        ok = true;
        return file;
    }

    fn vtDirStatFile(userdata: ?*anyopaque, dir: Dir, sub_path: []const u8, options: Dir.StatFileOptions) Dir.StatFileError!File.Stat {
        const self = fromUserdata(userdata);
        var st = try self.base_io.vtable.dirStatFile(self.base_io.userdata, dir, sub_path, options);
        if (st.kind != .file or shouldBypassPath(dir, sub_path)) return st;

        // Exact O(1) physical->logical size bijection avoids open+read+HKDF+HMAC+close
        // amplification on every `statFile` for intact encrypted files and torn 0-byte files.
        if (st.size == 0) return st;
        if (cipher_mod.zseat2LogicalSizeFromPhysical(st.size)) |logical_len| {
            st.size = logical_len;
            return st;
        }

        // Abnormal physical size (torn mid-write or forged plaintext): authenticate header.
        const file = self.base_io.vtable.dirOpenFile(self.base_io.userdata, dir, sub_path, .{ .mode = .read_only, .allow_directory = false }) catch |err| return switch (err) {
            error.FileNotFound => error.FileNotFound,
            error.AccessDenied => error.AccessDenied,
            error.PermissionDenied => error.PermissionDenied,
            error.SymLinkLoop => error.SymLinkLoop,
            error.NameTooLong => error.NameTooLong,
            error.BadPathName => error.BadPathName,
            error.NotDir => error.NotDir,
            error.SystemResources => error.SystemResources,
            error.Canceled => error.Canceled,
            else => error.AccessDenied,
        };
        defer self.base_io.vtable.fileClose(self.base_io.userdata, (&file)[0..1]);
        var opened_hdr = self.readAndVerifyFileHeader(file, st.size, false, classifyDomain(sub_path)) catch return error.AccessDenied;
        defer opened_hdr.hdr.wipe();
        st.size = opened_hdr.hdr.logical_len;
        return st;
    }

    fn vtFileClose(userdata: ?*anyopaque, files: []const File) void {
        const self = fromUserdata(userdata);
        // Remove handles from `tracked` BEFORE closing OS file descriptors so a racing
        // open on another thread can never reuse an fd integer before `tracked` clears!
        for (files) |f| self.removeTrackedHandle(f.handle);
        self.base_io.vtable.fileClose(self.base_io.userdata, files);
    }

    fn vtFileStat(userdata: ?*anyopaque, file: File) File.StatError!File.Stat {
        const self = fromUserdata(userdata);
        var st = try self.base_io.vtable.fileStat(self.base_io.userdata, file);
        if (self.retainTracked(file.handle)) |tf| {
            defer self.releaseTracked(tf);
            if (tf.writable) {
                tf.mutex.lockUncancelable(self.base_io);
                defer tf.mutex.unlock(self.base_io);
                st.size = tf.hdr.logical_len;
            } else {
                st.size = tf.hdr.logical_len;
            }
        }
        return st;
    }

    fn vtFileLength(userdata: ?*anyopaque, file: File) File.LengthError!u64 {
        const self = fromUserdata(userdata);
        if (self.retainTracked(file.handle)) |tf| {
            defer self.releaseTracked(tf);
            if (tf.writable) {
                tf.mutex.lockUncancelable(self.base_io);
                defer tf.mutex.unlock(self.base_io);
                return tf.hdr.logical_len;
            }
            return tf.hdr.logical_len;
        }
        return self.base_io.vtable.fileLength(self.base_io.userdata, file);
    }

    fn vtFileReadPositional(userdata: ?*anyopaque, file: File, data: []const []u8, offset: u64) File.ReadPositionalError!usize {
        const self = fromUserdata(userdata);
        if (self.retainTracked(file.handle)) |tf| {
            defer self.releaseTracked(tf);
            if (tf.writable) {
                tf.mutex.lockUncancelable(self.base_io);
                defer tf.mutex.unlock(self.base_io);
                return self.readEncryptedBody(file, tf.hdr, data, offset);
            }
            // Read-only immutable segment/map handles require zero per-file mutex locking!
            return self.readEncryptedBody(file, tf.hdr, data, offset);
        }
        return self.base_io.vtable.fileReadPositional(self.base_io.userdata, file, data, offset);
    }

    fn vtFileWritePositional(userdata: ?*anyopaque, file: File, header: []const u8, data: []const []const u8, splat: usize, offset: u64) File.WritePositionalError!usize {
        const self = fromUserdata(userdata);
        if (self.retainTracked(file.handle)) |tf| {
            defer self.releaseTracked(tf);
            tf.mutex.lockUncancelable(self.base_io);
            defer tf.mutex.unlock(self.base_io);
            return self.writeVectoredLocked(file, tf, header, data, splat, offset);
        }
        return self.base_io.vtable.fileWritePositional(self.base_io.userdata, file, header, data, splat, offset);
    }

    fn vtFileWriteFileStreaming(userdata: ?*anyopaque, file: File, header: []const u8, reader: *Io.File.Reader, limit: Io.Limit) File.Writer.WriteFileError!usize {
        const self = fromUserdata(userdata);
        if (self.isTracked(file.handle) or self.isTracked(reader.file.handle)) {
            return error.Unimplemented;
        }
        return self.base_io.vtable.fileWriteFileStreaming(self.base_io.userdata, file, header, reader, limit);
    }

    fn vtFileWriteFilePositional(userdata: ?*anyopaque, file: File, header: []const u8, reader: *Io.File.Reader, limit: Io.Limit, offset: u64) File.WriteFilePositionalError!usize {
        const self = fromUserdata(userdata);
        if (self.isTracked(file.handle) or self.isTracked(reader.file.handle)) {
            return error.Unimplemented;
        }
        return self.base_io.vtable.fileWriteFilePositional(self.base_io.userdata, file, header, reader, limit, offset);
    }

    fn vtFileSeekTo(userdata: ?*anyopaque, file: File, absolute_offset: u64) File.SeekError!void {
        const self = fromUserdata(userdata);
        if (self.retainTracked(file.handle)) |tf| {
            defer self.releaseTracked(tf);
            tf.mutex.lockUncancelable(self.base_io);
            defer tf.mutex.unlock(self.base_io);
            tf.stream_pos = absolute_offset;
            return;
        }
        return self.base_io.vtable.fileSeekTo(self.base_io.userdata, file, absolute_offset);
    }

    fn vtFileSeekBy(userdata: ?*anyopaque, file: File, relative_offset: i64) File.SeekError!void {
        const self = fromUserdata(userdata);
        if (self.retainTracked(file.handle)) |tf| {
            defer self.releaseTracked(tf);
            tf.mutex.lockUncancelable(self.base_io);
            defer tf.mutex.unlock(self.base_io);
            if (relative_offset >= 0) {
                tf.stream_pos = std.math.add(u64, tf.stream_pos, @intCast(relative_offset)) catch return error.Unseekable;
            } else {
                const sub: u64 = @intCast(-@as(i128, relative_offset));
                if (sub > tf.stream_pos) return error.Unseekable;
                tf.stream_pos -= sub;
            }
            return;
        }
        return self.base_io.vtable.fileSeekBy(self.base_io.userdata, file, relative_offset);
    }

    fn vtFileSetLength(userdata: ?*anyopaque, file: File, new_len: u64) File.SetLengthError!void {
        const self = fromUserdata(userdata);
        if (self.retainTracked(file.handle)) |tf| {
            defer self.releaseTracked(tf);
            tf.mutex.lockUncancelable(self.base_io);
            defer tf.mutex.unlock(self.base_io);
            if (!tf.writable) return error.AccessDenied;
            if (new_len == tf.hdr.logical_len and !tf.header_dirty) return;
            const cur_len = if (tf.header_dirty) tf.pending_logical_len else tf.hdr.logical_len;
            if (new_len == cur_len) {
                self.flushUpdatedHeaderLocked(file, tf, new_len) catch return error.InputOutput;
                return;
            }

            var disk_buf: [cipher_mod.zseat2_chunk_disk_bytes]u8 = undefined;
            var plain_buf: [cipher_mod.zseat_chunk_plain_bytes]u8 = undefined;
            defer std.crypto.secureZero(u8, &plain_buf);

            if (new_len > cur_len) {
                if (tf.header_dirty) {
                    self.flushUpdatedHeaderLocked(file, tf, cur_len) catch return error.InputOutput;
                }
                self.zeroExtendLocked(file, tf, new_len, &disk_buf, &plain_buf) catch |err| return switch (err) {
                    error.FileTooBig => error.FileTooBig,
                    error.AccessDenied => error.AccessDenied,
                    error.PermissionDenied => error.PermissionDenied,
                    error.FileBusy => error.FileBusy,
                    error.Canceled => error.Canceled,
                    else => error.InputOutput,
                };
                return;
            }

            // Shrinking (`new_len < cur_len`): re-encrypt partial tail chunk if needed,
            // truncate physical file, invalidate truncated/rewritten chunks, and commit 64B header.
            const max_cached_len = @max(tf.hdr.logical_len, cur_len);
            const old_chunks = (max_cached_len + cipher_mod.zseat_chunk_plain_bytes - 1) / cipher_mod.zseat_chunk_plain_bytes;
            const first_invalid = new_len / cipher_mod.zseat_chunk_plain_bytes;
            if (new_len > 0 and (new_len % cipher_mod.zseat_chunk_plain_bytes) != 0) {
                const last_c = (new_len - 1) / cipher_mod.zseat_chunk_plain_bytes;
                const old_c_len = chunkPlainLenAt(cur_len, last_c);
                const new_c_len: usize = @intCast(new_len - last_c * cipher_mod.zseat_chunk_plain_bytes);
                const old_disk_len = cipher_mod.zseat2_chunk_overhead_bytes + old_c_len;
                const nr = self.rawReadAll(file, disk_buf[0..old_disk_len], chunkPhysOffset(last_c)) catch return error.InputOutput;
                if (nr != old_disk_len) return error.InputOutput;
                cipher_mod.decryptZseat2Chunk(
                    tf.hdr,
                    last_c,
                    disk_buf[0..old_disk_len],
                    plain_buf[0..old_c_len],
                ) catch return error.InputOutput;

                const new_disk_len = cipher_mod.zseat2_chunk_overhead_bytes + new_c_len;
                cipher_mod.encryptZseat2Chunk(
                    self.base_io,
                    tf.hdr,
                    last_c,
                    plain_buf[0..new_c_len],
                    disk_buf[0..new_disk_len],
                ) catch return error.InputOutput;
                self.rawWriteAll(file, disk_buf[0..new_disk_len], chunkPhysOffset(last_c)) catch return error.InputOutput;
            }
            try self.base_io.vtable.fileSetLength(self.base_io.userdata, file, cipher_mod.zseat2PhysicalSize(new_len));
            self.cacheInvalidateFrom(tf.hdr.file_salt, first_invalid, old_chunks);
            self.flushUpdatedHeaderLocked(file, tf, new_len) catch return error.InputOutput;
            return;
        }
        return self.base_io.vtable.fileSetLength(self.base_io.userdata, file, new_len);
    }

    fn vtFileMemoryMapCreate(userdata: ?*anyopaque, file: File, options: File.MemoryMap.CreateOptions) File.MemoryMap.CreateError!File.MemoryMap {
        const self = fromUserdata(userdata);
        if (self.retainTracked(file.handle)) |tf| {
            defer self.releaseTracked(tf);
            if (options.len == 0) return error.AccessDenied;
            if ((options.offset % std.heap.pageSize()) != 0) return error.AccessDenied;
            if (options.protection.write and !tf.writable) return error.AccessDenied;
            if (comptime builtin.os.tag == .windows) return error.AccessDenied;

            // Enforce bounded anonymous mapping budget (`[H-3]`): never allocate
            // untracked physical RAM beyond `max_anon_map_bytes`.
            var cur_mapped = self.mapped_anon_bytes.load(.acquire);
            while (true) {
                if (options.len > self.max_anon_map_bytes -| cur_mapped) return error.OutOfMemory;
                if (self.mapped_anon_bytes.cmpxchgWeak(cur_mapped, cur_mapped + options.len, .acq_rel, .acquire)) |actual| {
                    cur_mapped = actual;
                } else break;
            }
            var reserved_anon = true;
            errdefer if (reserved_anon) {
                _ = self.mapped_anon_bytes.fetchSub(options.len, .acq_rel);
            };

            const mem = std.posix.mmap(
                null,
                options.len,
                .{ .READ = true, .WRITE = true },
                .{ .TYPE = .PRIVATE, .ANONYMOUS = true },
                -1,
                0,
            ) catch return error.OutOfMemory;
            var map_writable = true;
            errdefer zeroAndUnmapAnon(mem, map_writable);

            if (!options.undefined_contents) {
                if (tf.corrupt) return error.AccessDenied;
                const hdr = blk_hdr: {
                    if (tf.writable) {
                        tf.mutex.lockUncancelable(self.base_io);
                        defer tf.mutex.unlock(self.base_io);
                        break :blk_hdr tf.hdr;
                    }
                    break :blk_hdr tf.hdr;
                };
                const end_off = std.math.add(u64, options.offset, options.len) catch return error.AccessDenied;
                if (end_off > hdr.logical_len) return error.AccessDenied;
                const got = self.readEncryptedBody(file, hdr, &.{mem[0..options.len]}, options.offset) catch |rerr| return switch (rerr) {
                    error.Canceled => error.Canceled,
                    else => error.AccessDenied,
                };
                if (got != options.len) return error.AccessDenied;
            }

            if (!options.protection.write) {
                std.process.protectMemory(mem, options.protection) catch return error.PermissionDenied;
                map_writable = false;
            }

            {
                self.table_mutex.lockUncancelable(self.base_io);
                defer self.table_mutex.unlock(self.base_io);
                try self.anon_maps.put(self.allocator, @intFromPtr(mem.ptr), .{
                    .writable = options.protection.write,
                    .len = options.len,
                });
            }
            reserved_anon = false;

            return .{
                .file = file,
                .offset = options.offset,
                .memory = mem[0..options.len],
                .section = null,
            };
        }
        return self.base_io.vtable.fileMemoryMapCreate(self.base_io.userdata, file, options);
    }

    fn zeroAndUnmapAnon(mem: []align(std.heap.page_size_min) u8, writable: bool) void {
        if (comptime builtin.os.tag != .windows) {
            const can_zero = writable or blk: {
                std.process.protectMemory(mem, .{ .read = true, .write = true }) catch break :blk false;
                break :blk true;
            };
            if (can_zero) std.crypto.secureZero(u8, mem);
            std.posix.munmap(mem);
        }
    }

    fn vtFileMemoryMapDestroy(userdata: ?*anyopaque, mm: *File.MemoryMap) void {
        const self = fromUserdata(userdata);
        var removed_meta: ?AnonMapMeta = null;
        {
            self.table_mutex.lockUncancelable(self.base_io);
            defer self.table_mutex.unlock(self.base_io);
            if (self.anon_maps.fetchRemove(@intFromPtr(mm.memory.ptr))) |kv| {
                removed_meta = kv.value;
            }
        }
        if (removed_meta) |meta| {
            zeroAndUnmapAnon(mm.memory, meta.writable);
            _ = self.mapped_anon_bytes.fetchSub(meta.len, .acq_rel);
            mm.* = undefined;
            return;
        }
        self.base_io.vtable.fileMemoryMapDestroy(self.base_io.userdata, mm);
    }

    fn vtFileMemoryMapSetLength(userdata: ?*anyopaque, mm: *File.MemoryMap, new_len: usize) File.MemoryMap.SetLengthError!void {
        const self = fromUserdata(userdata);
        {
            self.table_mutex.lockUncancelable(self.base_io);
            defer self.table_mutex.unlock(self.base_io);
            if (self.anon_maps.contains(@intFromPtr(mm.memory.ptr))) {
                return error.OperationUnsupported;
            }
        }
        return self.base_io.vtable.fileMemoryMapSetLength(self.base_io.userdata, mm, new_len);
    }

    fn vtFileMemoryMapRead(userdata: ?*anyopaque, mm: *File.MemoryMap) File.ReadPositionalError!void {
        const self = fromUserdata(userdata);
        var meta_opt: ?AnonMapMeta = null;
        {
            self.table_mutex.lockUncancelable(self.base_io);
            defer self.table_mutex.unlock(self.base_io);
            meta_opt = self.anon_maps.get(@intFromPtr(mm.memory.ptr));
        }
        if (meta_opt) |meta| {
            const tf = self.retainTracked(mm.file.handle) orelse return error.InputOutput;
            defer self.releaseTracked(tf);
            if (!meta.writable and builtin.os.tag != .windows) {
                std.process.protectMemory(mm.memory, .{ .read = true, .write = true }) catch return error.AccessDenied;
            }
            defer if (!meta.writable and builtin.os.tag != .windows) {
                std.process.protectMemory(mm.memory, .{ .read = true, .write = false }) catch {};
            };
            if (tf.corrupt and mm.memory.len > 0) return error.InputOutput;
            @memset(mm.memory, 0);
            const hdr = if (tf.writable) blk: {
                tf.mutex.lockUncancelable(self.base_io);
                defer tf.mutex.unlock(self.base_io);
                break :blk tf.hdr;
            } else tf.hdr;
            const end_off = std.math.add(u64, mm.offset, mm.memory.len) catch return error.InputOutput;
            if (end_off > hdr.logical_len) return error.InputOutput;
            const got = try self.readEncryptedBody(mm.file, hdr, &.{mm.memory}, mm.offset);
            if (got != mm.memory.len) return error.InputOutput;
            return;
        }
        return self.base_io.vtable.fileMemoryMapRead(self.base_io.userdata, mm);
    }

    fn vtFileMemoryMapWrite(userdata: ?*anyopaque, mm: *File.MemoryMap) File.WritePositionalError!void {
        const self = fromUserdata(userdata);
        var is_anon = false;
        {
            self.table_mutex.lockUncancelable(self.base_io);
            defer self.table_mutex.unlock(self.base_io);
            is_anon = self.anon_maps.contains(@intFromPtr(mm.memory.ptr));
        }
        if (is_anon) {
            const tf = self.retainTracked(mm.file.handle) orelse return error.InputOutput;
            defer self.releaseTracked(tf);
            tf.mutex.lockUncancelable(self.base_io);
            defer tf.mutex.unlock(self.base_io);
            _ = try self.writeVectoredLocked(mm.file, tf, &.{}, &.{mm.memory}, 1, mm.offset);
            return;
        }
        return self.base_io.vtable.fileMemoryMapWrite(self.base_io.userdata, mm);
    }

    fn makePassThrough(comptime field_name: []const u8, comptime FnPtr: type) FnPtr {
        const Fn = @typeInfo(FnPtr).pointer.child;
        const info = @typeInfo(Fn).@"fn";
        return &switch (info.param_types.len) {
            1 => struct {
                fn call(u: ?*anyopaque) info.return_type.? {
                    const s = fromUserdata(u);
                    return @field(s.base_io.vtable, field_name)(s.base_io.userdata);
                }
            }.call,
            2 => struct {
                fn call(u: ?*anyopaque, a1: info.param_types[1].?) info.return_type.? {
                    const s = fromUserdata(u);
                    return @field(s.base_io.vtable, field_name)(s.base_io.userdata, a1);
                }
            }.call,
            3 => struct {
                fn call(u: ?*anyopaque, a1: info.param_types[1].?, a2: info.param_types[2].?) info.return_type.? {
                    const s = fromUserdata(u);
                    return @field(s.base_io.vtable, field_name)(s.base_io.userdata, a1, a2);
                }
            }.call,
            4 => struct {
                fn call(u: ?*anyopaque, a1: info.param_types[1].?, a2: info.param_types[2].?, a3: info.param_types[3].?) info.return_type.? {
                    const s = fromUserdata(u);
                    return @field(s.base_io.vtable, field_name)(s.base_io.userdata, a1, a2, a3);
                }
            }.call,
            5 => struct {
                fn call(u: ?*anyopaque, a1: info.param_types[1].?, a2: info.param_types[2].?, a3: info.param_types[3].?, a4: info.param_types[4].?) info.return_type.? {
                    const s = fromUserdata(u);
                    return @field(s.base_io.vtable, field_name)(s.base_io.userdata, a1, a2, a3, a4);
                }
            }.call,
            6 => struct {
                fn call(u: ?*anyopaque, a1: info.param_types[1].?, a2: info.param_types[2].?, a3: info.param_types[3].?, a4: info.param_types[4].?, a5: info.param_types[5].?) info.return_type.? {
                    const s = fromUserdata(u);
                    return @field(s.base_io.vtable, field_name)(s.base_io.userdata, a1, a2, a3, a4, a5);
                }
            }.call,
            else => @compileError("unsupported Io.VTable arity for " ++ field_name),
        };
    }

    fn vtFileSync(userdata: ?*anyopaque, file: File) File.SyncError!void {
        const self = fromUserdata(userdata);
        if (self.retainTracked(file.handle)) |tf| {
            defer self.releaseTracked(tf);
            tf.mutex.lockUncancelable(self.base_io);
            defer tf.mutex.unlock(self.base_io);
            if (tf.header_dirty) {
                self.flushUpdatedHeaderLocked(file, tf, tf.pending_logical_len) catch return error.InputOutput;
            }
        }
        return self.base_io.vtable.fileSync(self.base_io.userdata, file);
    }

    const vtable: Io.VTable = blk: {
        var vt: Io.VTable = undefined;
        const st = @typeInfo(Io.VTable).@"struct";
        for (st.field_names, st.field_types) |fname, ftype| {
            @field(vt, fname) = makePassThrough(fname, ftype);
        }
        vt.operate = &vtOperate;
        vt.dirCreateFile = &vtDirCreateFile;
        vt.dirCreateFileAtomic = &vtDirCreateFileAtomic;
        vt.dirOpenFile = &vtDirOpenFile;
        vt.dirStatFile = &vtDirStatFile;
        vt.fileClose = &vtFileClose;
        vt.fileStat = &vtFileStat;
        vt.fileSync = &vtFileSync;
        vt.fileLength = &vtFileLength;
        vt.fileReadPositional = &vtFileReadPositional;
        vt.fileWritePositional = &vtFileWritePositional;
        vt.fileWriteFileStreaming = &vtFileWriteFileStreaming;
        vt.fileWriteFilePositional = &vtFileWriteFilePositional;
        vt.fileSeekTo = &vtFileSeekTo;
        vt.fileSeekBy = &vtFileSeekBy;
        vt.fileSetLength = &vtFileSetLength;
        vt.fileMemoryMapCreate = &vtFileMemoryMapCreate;
        vt.fileMemoryMapDestroy = &vtFileMemoryMapDestroy;
        vt.fileMemoryMapSetLength = &vtFileMemoryMapSetLength;
        vt.fileMemoryMapRead = &vtFileMemoryMapRead;
        vt.fileMemoryMapWrite = &vtFileMemoryMapWrite;
        break :blk vt;
    };
};

test "EncryptedStorageIo BREAT002 streaming, RMW backpatch, anonymous mmap, copyFile, key rotation, and fail-closed" {
    const a = std.testing.allocator;
    const raw_io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const kek: [32]u8 = @splat(0x5A);
    const ring1 = try cipher_mod.loadOrInitKeyringFile(a, raw_io, tmp.dir, "encryption.key", kek, .xchacha20_poly1305, true);
    const handle = try cipher_mod.CipherHandle.create(a, raw_io, kek, ring1);
    defer handle.destroy();

    const enc_wrapper = try EncryptedStorageIo.create(a, raw_io, handle);
    defer enc_wrapper.destroy();
    const eio = enc_wrapper.io();

    // 1. Streaming write (> 2 chunks = ~150 KiB) + cross-chunk RMW skip-table backpatches (`FileSink.finish` pattern!)
    const logical_len: usize = 150 * 1024 + 333;
    const expected = try a.alloc(u8, logical_len);
    defer a.free(expected);
    for (expected, 0..) |*b, idx| b.* = @truncate(idx *% 19 + 3);
    const secret_marker = "TOP-SECRET-CORE-SEGMENT-TOKEN-998877";
    @memcpy(expected[1000 .. 1000 + secret_marker.len], secret_marker);

    {
        const f = try tmp.dir.createFile(eio, "seg1.term", .{ .exclusive = true });
        defer f.close(eio);
        try f.writeStreamingAll(eio, expected);
        // Backpatch across chunk 0 -> chunk 1 boundary (65530..65550)
        const patch = "PATCHED-SKIP-TABLE!!";
        @memcpy(expected[65530 .. 65530 + patch.len], patch);
        try f.writePositionalAll(eio, patch, 65530);
        try f.sync(eio);
    }

    // 2. Verify raw physical file on disk starts with `BREAT002`, has ZERO plaintext leakage, and statFile reports logical_len!
    {
        const raw_f = try tmp.dir.openFile(raw_io, "seg1.term", .{ .mode = .read_only });
        defer raw_f.close(raw_io);
        const raw_st = try raw_f.stat(raw_io);
        try std.testing.expectEqual(cipher_mod.zseat2PhysicalSize(logical_len), raw_st.size);
        const raw_bytes = try a.alloc(u8, @intCast(raw_st.size));
        defer a.free(raw_bytes);
        try std.testing.expectEqual(raw_bytes.len, try raw_f.readPositionalAll(raw_io, raw_bytes, 0));
        try std.testing.expectEqualStrings("BREAT002", raw_bytes[0..8]);
        try std.testing.expect(std.mem.indexOf(u8, raw_bytes, secret_marker) == null);
        try std.testing.expect(std.mem.indexOf(u8, raw_bytes, "PATCHED-SKIP-TABLE!!") == null);
    }
    try std.testing.expectEqual(@as(u64, logical_len), (try tmp.dir.statFile(eio, "seg1.term", .{})).size);

    // 3. Read-only `createMemoryMap` returns exact decrypted bytes with `section == null`!
    {
        const f = try tmp.dir.openFile(eio, "seg1.term", .{ .mode = .read_only });
        defer f.close(eio);
        try std.testing.expectEqual(@as(u64, logical_len), try f.length(eio));
        var mm = try f.createMemoryMap(eio, .{ .len = logical_len, .protection = .{ .read = true, .write = false } });
        defer mm.destroy(eio);
        try std.testing.expect(mm.section == null);
        try std.testing.expectEqualSlices(u8, expected, mm.memory);
    }

    // 4. Rotate DEK (`key_id = 1 -> 2`), `Dir.copyFile` re-encrypts under `key_id = 2`, while `seg1.term` (`key_id = 1`) still reads!
    {
        var next_ring = try handle.snapshotOwned(a);
        const new_primary = try next_ring.rotate(raw_io, .aes_256_gcm);
        try std.testing.expectEqual(@as(u24, 2), new_primary.key_id);
        _ = try handle.installOwnedRing(next_ring, tmp.dir, "encryption.key");

        try tmp.dir.copyFile("seg1.term", tmp.dir, "seg2.term", eio, .{ .replace = false });
        const f2 = try tmp.dir.openFile(eio, "seg2.term", .{ .mode = .read_only });
        defer f2.close(eio);
        const read2 = try a.alloc(u8, logical_len);
        defer a.free(read2);
        try std.testing.expectEqual(logical_len, try f2.readPositionalAll(eio, read2, 0));
        try std.testing.expectEqualSlices(u8, expected, read2);

        // Verify `seg2.term` raw header uses `key_id == 2` and `aes_256_gcm`!
        const raw_f2 = try tmp.dir.openFile(raw_io, "seg2.term", .{ .mode = .read_only });
        defer raw_f2.close(raw_io);
        var hdr2: [64]u8 = undefined;
        _ = try raw_f2.readPositionalAll(raw_io, &hdr2, 0);
        try std.testing.expectEqual(@as(u8, @intFromEnum(cipher_mod.Algorithm.aes_256_gcm)), hdr2[16]);
        try std.testing.expectEqual(@as(u32, 2), std.mem.readInt(u32, hdr2[20..24], .little));
    }

    // 5. Fail-closed on wrong key & plaintext downgrade injection!
    {
        const plain_inj = try tmp.dir.createFile(raw_io, "injected.term", .{ .truncate = true });
        try plain_inj.writePositionalAll(raw_io, "UNENCRYPTED-FORGED-SEGMENT-BYTES-0123456789ABCDEF0123456789ABCDEF0123456789", 0);
        plain_inj.close(raw_io);
        try std.testing.expectError(error.AccessDenied, tmp.dir.openFile(eio, "injected.term", .{ .mode = .read_only }));

        const wrong_ring = cipher_mod.OwnedKeyring.initSingle(a, .{ .algorithm = .xchacha20_poly1305, .key_id = 1, .dek = @splat(0x11) });
        const wrong_handle = try cipher_mod.CipherHandle.create(a, raw_io, @splat(0x22), wrong_ring);
        defer wrong_handle.destroy();
        const wrong_wrapper = try EncryptedStorageIo.create(a, raw_io, wrong_handle);
        defer wrong_wrapper.destroy();
        try std.testing.expectError(error.AccessDenied, tmp.dir.openFile(wrong_wrapper.io(), "seg1.term", .{ .mode = .read_only }));
    }

    // 6. Bounded anonymous mmap cap (`[H-3]`) & crash-torn `BREAT002` derived-file graceful short-read (`[H-1]`)!
    {
        const capped = try EncryptedStorageIo.createWithCap(a, raw_io, handle, 200 * 1024);
        defer capped.destroy();
        const cio = capped.io();

        const f = try tmp.dir.openFile(cio, "seg1.term", .{ .mode = .read_only });
        defer f.close(cio);
        var mm1 = try f.createMemoryMap(cio, .{ .len = logical_len, .protection = .{ .read = true, .write = false } });
        // Second map exceeds 200 KiB cap -> returns `OutOfMemory` cleanly without leaking!
        try std.testing.expectError(
            error.OutOfMemory,
            f.createMemoryMap(cio, .{ .len = logical_len, .protection = .{ .read = true, .write = false } }),
        );
        mm1.destroy(cio);
        // After freeing `mm1`, mapping succeeds again!
        var mm2 = try f.createMemoryMap(cio, .{ .len = logical_len, .protection = .{ .read = true, .write = false } });
        mm2.destroy(cio);

        // Simulate crash-torn 0-byte and truncated `BREAT002` derived files with authentic header MAC:
        // opening via `eio` MUST expose `logical_len == 0` (triggering clean rebuild) WITHOUT setting `lastAuthFailure()`!
        const clean_ring = try handle.snapshotOwned(a);
        const clean_handle = try cipher_mod.CipherHandle.create(a, raw_io, kek, clean_ring);
        defer clean_handle.destroy();
        const clean_wrapper = try EncryptedStorageIo.create(a, raw_io, clean_handle);
        defer clean_wrapper.destroy();
        const cl_io = clean_wrapper.io();

        const zero_f = try tmp.dir.createFile(raw_io, "torn0.map", .{ .truncate = true });
        zero_f.close(raw_io);
        try std.testing.expectEqual(@as(u64, 0), (try tmp.dir.statFile(cl_io, "torn0.map", .{})).size);

        try tmp.dir.copyFile("seg1.term", tmp.dir, "torn_trunc.map", raw_io, .{});
        const trunc_f = try tmp.dir.openFile(raw_io, "torn_trunc.map", .{ .mode = .read_write });
        try trunc_f.setLength(raw_io, 100); // Valid 64-byte header + truncated chunk 0
        trunc_f.close(raw_io);
        const open_torn = try tmp.dir.openFile(cl_io, "torn_trunc.map", .{ .mode = .read_only });
        defer open_torn.close(cl_io);
        try std.testing.expectEqual(@as(u64, 0), try open_torn.length(cl_io));
        try std.testing.expectError(
            error.AccessDenied,
            open_torn.createMemoryMap(cl_io, .{ .len = 64, .protection = .{ .read = true, .write = false } }),
        );
        try std.testing.expect(clean_handle.lastFailure() == .none);

        // Bit-flip in chunk 1 (`offset >= 64 KiB`) of an intact-size `BREAT002` file MUST fail closed
        // on BOTH `createMemoryMap` and `readPositionalAll` AND record `.invalid_key_or_tampered`!
        try tmp.dir.copyFile("seg1.term", tmp.dir, "tampered_chunk1.term", raw_io, .{});
        {
            const tf = try tmp.dir.openFile(raw_io, "tampered_chunk1.term", .{ .mode = .read_write });
            defer tf.close(raw_io);
            const chunk1_off = cipher_mod.zseat2_header_bytes + cipher_mod.zseat2_chunk_disk_bytes + 32;
            var flip: [1]u8 = undefined;
            _ = try tf.readPositionalAll(raw_io, &flip, chunk1_off);
            flip[0] ^= 0xff;
            try tf.writePositionalAll(raw_io, &flip, chunk1_off);
        }
        const open_tampered = try tmp.dir.openFile(cl_io, "tampered_chunk1.term", .{ .mode = .read_only });
        defer open_tampered.close(cl_io);
        try std.testing.expectError(
            error.AccessDenied,
            open_tampered.createMemoryMap(cl_io, .{ .len = logical_len, .protection = .{ .read = true, .write = false } }),
        );
        try std.testing.expect(clean_handle.lastFailure() == .invalid_key_or_tampered);
        const rbuf = try a.alloc(u8, logical_len);
        defer a.free(rbuf);
        try std.testing.expectError(error.InputOutput, open_tampered.readPositionalAll(cl_io, rbuf, 0));
    }
}

test "EncryptedStorageIo bounded ChunkCache hits/evicts/invalidates, O(1) statFile, and AAD binds domain and file_salt" {
    const a = std.testing.allocator;
    const raw_io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    // 1. Exact physical<->logical bijection across chunk boundaries.
    for ([_]u64{ 0, 1, 17, 65535, 65536, 65537, 131072, 196607, 196608, 196609, 10_000_000 }) |sz| {
        const phys = cipher_mod.zseat2PhysicalSize(sz);
        try std.testing.expectEqual(@as(?u64, sz), cipher_mod.zseat2LogicalSizeFromPhysical(phys));
    }
    try std.testing.expect(cipher_mod.zseat2LogicalSizeFromPhysical(0) == null);
    try std.testing.expect(cipher_mod.zseat2LogicalSizeFromPhysical(63) == null);
    try std.testing.expect(cipher_mod.zseat2LogicalSizeFromPhysical(64 + 1) == null);
    try std.testing.expect(cipher_mod.zseat2LogicalSizeFromPhysical(64 + 32) == null);

    const kek: [32]u8 = @splat(0x7C);
    const ring = try cipher_mod.loadOrInitKeyringFile(a, raw_io, tmp.dir, "encryption.key", kek, .xchacha20_poly1305, true);
    const handle = try cipher_mod.CipherHandle.create(a, raw_io, kek, ring);
    defer handle.destroy();

    // Tight 128 KiB chunk cache (2 slots total) while reading a 5-chunk (320 KiB) file.
    const enc = try EncryptedStorageIo.createWithCaps(a, raw_io, handle, 64 * 1024, 128 * 1024);
    defer enc.destroy();
    const eio = enc.io();
    try std.testing.expect(EncryptedStorageIo.isEncryptedIo(eio));
    try std.testing.expect(!EncryptedStorageIo.isEncryptedIo(raw_io));

    const big_len: usize = 5 * 64 * 1024 + 123;
    const payload = try a.alloc(u8, big_len);
    defer a.free(payload);
    for (payload, 0..) |*b, idx| b.* = @truncate(idx *% 29 + 11);

    {
        const f = try tmp.dir.createFile(eio, "big.map", .{ .exclusive = true });
        defer f.close(eio);
        try f.writeStreamingAll(eio, payload);
    }
    // O(1) statFile reports exact logical length without decrypting.
    try std.testing.expectEqual(@as(u64, big_len), (try tmp.dir.statFile(eio, "big.map", .{})).size);

    {
        const rf = try tmp.dir.openFile(eio, "big.map", .{ .mode = .read_only });
        defer rf.close(eio);
        var buf: [4096]u8 = undefined;
        // First read of chunk 0 misses cache, second read hits cache!
        _ = try rf.readPositionalAll(eio, &buf, 100);
        const hits_before = enc.cache_hits.load(.acquire);
        _ = try rf.readPositionalAll(eio, &buf, 200);
        try std.testing.expect(enc.cache_hits.load(.acquire) > hits_before);
        try std.testing.expectEqualSlices(u8, payload[200 .. 200 + buf.len], &buf);

        // Reading all 5 chunks exercises clock eviction safely with exact data.
        const full = try a.alloc(u8, big_len);
        defer a.free(full);
        try std.testing.expectEqual(big_len, try rf.readPositionalAll(eio, full, 0));
        try std.testing.expectEqualSlices(u8, payload, full);
    }

    // 2. RMW write invalidates cached chunk so readers see updated plaintext immediately.
    {
        const rw = try tmp.dir.openFile(eio, "big.map", .{ .mode = .read_write });
        defer rw.close(eio);
        var probe: [16]u8 = undefined;
        _ = try rw.readPositionalAll(eio, &probe, 0);
        try std.testing.expectEqualSlices(u8, payload[0..16], &probe);
        const updated = "UPDATED-CHUNK-0!";
        try rw.writePositionalAll(eio, updated, 0);
        _ = try rw.readPositionalAll(eio, &probe, 0);
        try std.testing.expectEqualStrings(updated, &probe);
    }

    // 3. Cross-domain file swap (`meta.json` copied raw to `restart-1`) MUST fail closed!
    {
        const mf = try tmp.dir.createFile(eio, "meta.json", .{ .truncate = true });
        defer mf.close(eio);
        try mf.writeStreamingAll(eio, "{\"segments\":[]}");
    }
    try tmp.dir.copyFile("meta.json", tmp.dir, "restart-1", raw_io, .{});
    try std.testing.expectError(error.AccessDenied, tmp.dir.openFile(eio, "restart-1", .{ .mode = .read_only }));

    // 4. Cross-file chunk splice (chunk 0 of `segA.term` spliced into `segB.term`) MUST fail closed!
    {
        const fa = try tmp.dir.createFile(eio, "segA.term", .{ .exclusive = true });
        defer fa.close(eio);
        try fa.writeStreamingAll(eio, "AAAAAAAAAAAAAAAA");
        const fb = try tmp.dir.createFile(eio, "segB.term", .{ .exclusive = true });
        defer fb.close(eio);
        try fb.writeStreamingAll(eio, "BBBBBBBBBBBBBBBB");
    }
    {
        const raw_a = try tmp.dir.openFile(raw_io, "segA.term", .{ .mode = .read_only });
        defer raw_a.close(raw_io);
        const raw_b = try tmp.dir.openFile(raw_io, "segB.term", .{ .mode = .read_write });
        defer raw_b.close(raw_io);
        var chunk_a: [cipher_mod.zseat2_chunk_overhead_bytes + 16]u8 = undefined;
        try std.testing.expectEqual(chunk_a.len, try raw_a.readPositionalAll(raw_io, &chunk_a, cipher_mod.zseat2_header_bytes));
        try raw_b.writePositionalAll(raw_io, &chunk_a, cipher_mod.zseat2_header_bytes);
    }
    {
        const open_b = try tmp.dir.openFile(eio, "segB.term", .{ .mode = .read_only });
        defer open_b.close(eio);
        var out: [16]u8 = undefined;
        try std.testing.expectError(error.InputOutput, open_b.readPositionalAll(eio, &out, 0));
    }
}
