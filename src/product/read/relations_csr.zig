//! Immutable shard-local dense `u32` ID directory and per-field CSR reverse
//! adjacency index. Split into a ref-counted `CoreGraph` (bound to
//! `reverse.disk_runs` + `sources.disk_runs`) and a thin `DenseReverse` view
//! carrying `base_target_live` + precomputed per-`(field, source_kind)` live
//! source bitsets (bound to `entities.keys.disk_runs`).
//!
//! When only `entities.keys.disk_runs` advances (e.g. target entities arriving
//! after reverse edges were already flushed), `refreshTargets()` retains the
//! immutable `CoreGraph` in O(1) and updates only the compact liveness bitsets
//! via one sequential pass over `entities.keys` (~2 ms).
//!
//! Invariants preserved with zero `src/core/` edits:
//! - Dangling targets get dense `target_id`s with `base_target_live = 0` and
//!   reconnect in O(1) via `entities.keys.ram` delta or `refreshTargets()`.
//! - Target delete / delete+recreate flips `target_live[tid]` per snapshot
//!   without mutating any older snapshot's view.
//! - Source delete / replacement updates `source_live[sid]` against
//!   `base_source_epoch[sid]` (every edge kept in CSR belongs to its source's
//!   base epoch, eliminating per-edge 8-byte epoch storage).
//! - Post-checkpoint edge additions and tombstones in `relations.reverse.ram`
//!   apply as an exact last-write-wins overlay on top of the immutable CSR.
const std = @import("std");
const A = std.mem.Allocator;
const codec = @import("../codec.zig");
const ids = @import("../source/identity.zig");
const RunMap = @import("run_map.zig").RunMap;
const Runs = @import("../storage/map_runs.zig").Runs;
const Entities = @import("entities.zig").Entities;
const Relations = @import("relations.zig").Relations;
const blk = @import("../storage/sorted_block.zig");
const fsst = @import("../storage/fsst.zig");
const key_dict = @import("key_dict.zig");
const sip_mod = @import("../query/sip_filter.zig");
const zstd = @import("../storage/zstd.zig");
const Crc32c = @import("wimble_kernel").storage.checksum.Crc32;
const execution = @import("wimble_kernel").runtime.execution;

const csr_magic = "BRCSR002";
const csr_envelope_bytes: usize = 20;
const csr_header_bytes: usize = 80;

const empty_slot: u32 = std.math.maxInt(u32);
const source_value_bytes: usize = 1 + 32 + 32 + 8;

/// Minimum RAM bytes in a pure-RAM `Relations.reverse` before building a
/// non-inheritable generation-local CSR (32 KiB): below 32 KiB, direct RAM
/// `RunMap` scans finish in <0.1 ms with zero build/FSST overhead, whereas
/// sharded graphs (e.g. 4–44 shard multi-hop trees & M:N graphs) benefit
/// immediately and checkpointed `disk_runs != null` graphs inherit CSR in O(1).
pub const min_ram_csr_bytes: usize = 32 << 10;

inline fn bitWords(n: usize) usize {
    return (n + 63) / 64;
}

inline fn bitGet(words: []const u64, index: usize) bool {
    return (words[index >> 6] & (@as(u64, 1) << @as(u6, @truncate(index)))) != 0;
}

inline fn bitSet(words: []u64, index: usize) void {
    words[index >> 6] |= (@as(u64, 1) << @as(u6, @truncate(index)));
}

inline fn bitClear(words: []u64, index: usize) void {
    words[index >> 6] &= ~(@as(u64, 1) << @as(u6, @truncate(index)));
}

inline fn hashKey(bytes: []const u8) u64 {
    return std.hash.Wyhash.hash(0x9e3779b97f4a7c15, bytes);
}

inline fn hashSource(kind_idx: u16, key: []const u8) u64 {
    var h = std.hash.Wyhash.init(0x517cc1b727220a95 ^ @as(u64, kind_idx));
    h.update(key);
    return h.final();
}

inline fn readSourceEpoch(source_value: []const u8) u64 {
    return std.mem.readInt(u64, source_value[65..73], .little);
}

pub const PartitionRange = struct {
    first: u64,
    last: u64,
};

pub const PartitionedSources = struct {
    keys: []const []const u8,
    bucket_ends: []const u64,
};

pub const PartitionedStableIds = struct {
    ids: []const u64,
    bucket_ends: []const u64,
};

/// Kind-scoped source exclusion filter (e.g. TTL-expired entities of this shard's own
/// kind) so `want_source_kind == null` queries never drop live sources from another kind
/// sharing the same key string (`ZS-366`).
pub const SourceExclude = struct {
    kind: []const u8,
    keys: *const std.StringHashMapUnmanaged(void),

    pub inline fn excludes(self: SourceExclude, kind: []const u8, key: []const u8) bool {
        return std.mem.eql(u8, self.kind, kind) and self.keys.contains(key);
    }
};

pub const KindKey = struct {
    kind: []const u8,
    key: []const u8,
};

pub const KindKeyContext = struct {
    pub fn hash(_: @This(), k: KindKey) u64 {
        var h = std.hash.Wyhash.init(0x2d358dccaa6c78a5);
        h.update(k.kind);
        h.update(&.{0});
        h.update(k.key);
        return h.final();
    }
    pub fn eql(_: @This(), a: KindKey, b: KindKey) bool {
        return std.mem.eql(u8, a.kind, b.kind) and std.mem.eql(u8, a.key, b.key);
    }
};

pub const KindKeySet = std.HashMapUnmanaged(KindKey, void, KindKeyContext, std.hash_map.default_max_load_percentage);

pub const TargetFilter = union(enum) {
    none,
    keys: []const []const u8,
    stable_ids: []const u64,
};

pub const FieldCsr = struct {
    name: []const u8,
    offsets: []const u32,
    edges: []const u32,
};

/// Immutable ref-counted reverse-adjacency graph structure (independent of
/// `entities.keys` target liveness so target-only checkpoints never rebuild CSR).
const CoreGraph = struct {
    allocator: A,
    references: std.atomic.Value(usize) = .init(1),
    disk_backed: bool,
    reverse_disk_runs: ?*const Runs,
    sources_disk_runs: ?*const Runs,
    /// Immutable SHA-256 digests of the `reverse.disk_runs.maps` slice covered
    /// by this `CoreGraph` (newest-first). Allows O(1) suffix reuse when 1-2
    /// tiny delta maps are prepended on top of unchanged base maps.
    reverse_base_digests: []const [32]u8,
    base_records: u64,
    target_kind: []const u8,

    num_targets: u32,
    target_fsst: fsst.Table = fsst.Table.empty,
    target_compressed: bool = false,
    target_max_len: u32 = 0,
    target_keys: []const u8,
    target_offsets: []const u32,
    target_hash: []const u32,
    /// Precomputed deterministic 64-bit `StableKeyId` per target ID + open-addressing
    /// hash table (`stable_id -> tid`) for 0-string, 0-FSST-decode multi-hop CSR joins.
    target_stable_ids: []const u64,
    target_stable_hash: []const u32,

    num_sources: u32,
    source_fsst: fsst.Table = fsst.Table.empty,
    source_compressed: bool = false,
    source_max_len: u32 = 0,
    source_kinds: []const []const u8,
    source_kind_idx: []const u16,
    source_keys: []const u8,
    source_offsets: []const u32,
    source_hash: []const u32,
    base_source_epoch: []const u64,
    /// Precomputed 64-bit big-endian routing token (`entityDigest[0..8]`) per
    /// source ID. Eliminates per-query SHA-256 hashing during cross-shard joins.
    source_tokens: []const u64,
    /// Precomputed deterministic 64-bit `StableKeyId` per source ID for O(1)
    /// SIP filter probes and zero-string multi-hop joins.
    source_stable_ids: []const u64,

    /// Optional single contiguous 8-byte-aligned backing buffer when loaded from
    /// a persisted `BRCSR002` artifact (zero per-array heap allocations).
    flat_buf: ?[]align(8) u8 = null,

    fields: []const FieldCsr,

    fn retain(self: *CoreGraph) error{TooManyReaders}!*CoreGraph {
        var old = self.references.load(.monotonic);
        while (true) {
            if (old == 0 or old == std.math.maxInt(usize)) return error.TooManyReaders;
            if (self.references.cmpxchgWeak(old, old + 1, .monotonic, .monotonic)) |actual| {
                old = actual;
            } else {
                return self;
            }
        }
    }

    fn release(self: *CoreGraph) void {
        const old = self.references.fetchSub(1, .acq_rel);
        std.debug.assert(old != 0);
        if (old != 1) return;
        const a = self.allocator;
        if (self.flat_buf) |buf| {
            a.free(self.fields);
            a.free(self.source_kinds);
            a.free(buf);
            a.destroy(self);
            return;
        }
        for (self.fields) |f| {
            a.free(f.name);
            a.free(f.offsets);
            a.free(f.edges);
        }
        a.free(self.fields);
        a.free(self.source_stable_ids);
        a.free(self.source_tokens);
        a.free(self.base_source_epoch);
        a.free(self.source_hash);
        a.free(self.source_offsets);
        a.free(self.source_keys);
        a.free(self.source_kind_idx);
        for (self.source_kinds) |k| a.free(k);
        a.free(self.source_kinds);
        a.free(self.target_stable_hash);
        a.free(self.target_stable_ids);
        a.free(self.target_hash);
        a.free(self.target_offsets);
        a.free(self.target_keys);
        a.free(self.target_kind);
        a.free(self.reverse_base_digests);
        a.destroy(self);
    }

    inline fn targetRawSlice(self: *const CoreGraph, tid: u32) []const u8 {
        return self.target_keys[self.target_offsets[tid]..self.target_offsets[tid + 1]];
    }

    inline fn sourceRawSlice(self: *const CoreGraph, sid: u32) []const u8 {
        return self.source_keys[self.source_offsets[sid]..self.source_offsets[sid + 1]];
    }

    /// Emit source key `sid` into `out_arena` (zero-copy borrow when `!source_compressed`).
    inline fn emitSourceKey(self: *const CoreGraph, sid: u32, out_arena: A, scratch_buf: []u8) ![]const u8 {
        const raw = self.sourceRawSlice(sid);
        if (!self.source_compressed) return raw;
        if (self.source_max_len <= scratch_buf.len) {
            const dec = try self.source_fsst.decode(raw, scratch_buf);
            return try out_arena.dupe(u8, dec);
        }
        return try self.source_fsst.decodeAlloc(out_arena, raw);
    }

    fn targetKeyEql(self: *const CoreGraph, tid: u32, key: []const u8) !bool {
        const raw = self.targetRawSlice(tid);
        if (!self.target_compressed) return std.mem.eql(u8, raw, key);
        var stack_buf: [512]u8 = undefined;
        if (self.target_max_len <= stack_buf.len) {
            const dec = try self.target_fsst.decode(raw, &stack_buf);
            return std.mem.eql(u8, dec, key);
        }
        const heap_dec = try self.target_fsst.decodeAlloc(self.allocator, raw);
        defer self.allocator.free(heap_dec);
        return std.mem.eql(u8, heap_dec, key);
    }

    fn sourceKeyEql(self: *const CoreGraph, sid: u32, key: []const u8) !bool {
        const raw = self.sourceRawSlice(sid);
        if (!self.source_compressed) return std.mem.eql(u8, raw, key);
        var stack_buf: [512]u8 = undefined;
        if (self.source_max_len <= stack_buf.len) {
            const dec = try self.source_fsst.decode(raw, &stack_buf);
            return std.mem.eql(u8, dec, key);
        }
        const heap_dec = try self.source_fsst.decodeAlloc(self.allocator, raw);
        defer self.allocator.free(heap_dec);
        return std.mem.eql(u8, heap_dec, key);
    }

    fn lookupTarget(self: *const CoreGraph, key: []const u8) !?u32 {
        if (self.target_hash.len == 0) return null;
        const mask = self.target_hash.len - 1;
        var slot: usize = @intCast(hashKey(key) & mask);
        while (true) {
            const tid = self.target_hash[slot];
            if (tid == empty_slot) return null;
            if (try self.targetKeyEql(tid, key)) return tid;
            slot = (slot + 1) & mask;
        }
    }

    inline fn lookupTargetByStableId(self: *const CoreGraph, stable_id: u64) ?u32 {
        if (self.target_stable_hash.len == 0) return null;
        const mask = self.target_stable_hash.len - 1;
        var slot: usize = @intCast(stable_id & mask);
        while (true) {
            const tid = self.target_stable_hash[slot];
            if (tid == empty_slot) return null;
            if (self.target_stable_ids[tid] == stable_id) return tid;
            slot = (slot + 1) & mask;
        }
    }

    fn lookupSourceKind(self: *const CoreGraph, kind: []const u8) ?u16 {
        for (self.source_kinds, 0..) |k, i| {
            if (std.mem.eql(u8, k, kind)) return @intCast(i);
        }
        return null;
    }

    fn lookupSource(self: *const CoreGraph, kind_idx: u16, key: []const u8) !?u32 {
        if (self.source_hash.len == 0) return null;
        const mask = self.source_hash.len - 1;
        var slot: usize = @intCast(hashSource(kind_idx, key) & mask);
        while (true) {
            const sid = self.source_hash[slot];
            if (sid == empty_slot) return null;
            if (self.source_kind_idx[sid] == kind_idx and try self.sourceKeyEql(sid, key)) return sid;
            slot = (slot + 1) & mask;
        }
    }

    fn findFieldIndex(self: *const CoreGraph, name: []const u8) ?usize {
        for (self.fields, 0..) |f, i| {
            if (std.mem.eql(u8, f.name, name)) return i;
        }
        return null;
    }
};

pub const DenseReverse = struct {
    allocator: A,
    references: std.atomic.Value(usize) = .init(1),
    disk_backed: bool,
    core: *CoreGraph,
    /// Non-owning identity pointer for `entities.keys.disk_runs` used to verify
    /// whether `base_target_live` matches a descendant `Generation`.
    entities_disk_runs: ?*const Runs,
    base_target_live: []const u64,
    /// Precomputed per-field base live source bitsets (`fields.len` entries of
    /// `bitWords(num_sources)` words) for O(1) unconditional `EXISTS` sweeps.
    /// When `want_source_kind` is specified, filtered in O(num_sources / 64)
    /// against `source_kind_masks[want_kind_idx]`.
    base_field_live_sources: []const []const u64,
    /// Precomputed per-source-kind membership bitsets (`source_kinds.len` entries
    /// of `bitWords(num_sources)` words) so kind filtering is a single SIMD AND.
    source_kind_masks: []const []const u64,
    /// When true, `base_target_live` and the inner bitset slices point directly
    /// into `core.flat_buf` (loaded from `BRCSR002`), so `release()` frees only
    /// the outer slice headers.
    flat_bitsets: bool = false,

    pub fn retain(self: *DenseReverse) error{TooManyReaders}!*DenseReverse {
        var old = self.references.load(.monotonic);
        while (true) {
            if (old == 0 or old == std.math.maxInt(usize)) return error.TooManyReaders;
            if (self.references.cmpxchgWeak(old, old + 1, .monotonic, .monotonic)) |actual| {
                old = actual;
            } else {
                return self;
            }
        }
    }

    pub fn release(self: *DenseReverse) void {
        const old = self.references.fetchSub(1, .acq_rel);
        std.debug.assert(old != 0);
        if (old != 1) return;
        const a = self.allocator;
        if (self.flat_bitsets) {
            a.free(self.source_kind_masks);
            a.free(self.base_field_live_sources);
        } else {
            for (self.source_kind_masks) |m| a.free(m);
            a.free(self.source_kind_masks);
            for (self.base_field_live_sources) |b| a.free(b);
            a.free(self.base_field_live_sources);
            a.free(self.base_target_live);
        }
        self.core.release();
        a.destroy(self);
    }

    /// Returns the number of prepended delta disk maps (`0..=2`) above this
    /// `CoreGraph`'s immutable base suffix, or `null` when a full rebuild is needed.
    pub fn deltaMapCount(self: *const DenseReverse, relations: *const Relations) ?usize {
        if (!self.disk_backed) return null;
        if (self.core.reverse_disk_runs == relations.reverse.disk_runs and
            self.core.sources_disk_runs == relations.sources.disk_runs)
        {
            return 0;
        }
        if (relations.has_edge_deletes or relations.has_retired_sources) return null;
        const rev = relations.reverse.disk_runs orelse return null;
        const base_digests = self.core.reverse_base_digests;
        if (base_digests.len == 0 or rev.maps.len < base_digests.len) return null;
        const delta = rev.maps.len - base_digests.len;
        if (delta > 2) return null;
        for (base_digests, 0..) |digest, i| {
            if (!std.mem.eql(u8, &rev.maps[delta + i].descriptor.digest, &digest)) return null;
        }
        var delta_records: u64 = 0;
        for (rev.maps[0..delta]) |m| delta_records +|= m.descriptor.plan.records;
        if (delta_records > @max(self.core.base_records / 4, 4096)) return null;
        return delta;
    }

    pub fn matchesGraph(self: *const DenseReverse, relations: *const Relations) bool {
        return self.deltaMapCount(relations) != null;
    }

    pub fn matchesDiskRuns(self: *const DenseReverse, relations: *const Relations, entities: *const Entities) bool {
        return self.matchesGraph(relations) and self.entities_disk_runs == entities.keys.disk_runs;
    }

    /// True only when `CoreGraph` covers 100% of `relations.reverse.disk_runs`
    /// with zero unmaterialized delta maps (`delta == 0`). Required before
    /// persisting `BRCSR002` as an exact cache for `BRIMAGE6`.
    pub fn matchesExactDiskRuns(self: *const DenseReverse, relations: *const Relations, entities: *const Entities) bool {
        if (!self.disk_backed) return false;
        if (self.entities_disk_runs != entities.keys.disk_runs) return false;
        if (self.core.reverse_disk_runs != relations.reverse.disk_runs or
            self.core.sources_disk_runs != relations.sources.disk_runs) return false;
        const rev = relations.reverse.disk_runs orelse return false;
        if (self.core.reverse_base_digests.len != rev.maps.len) return false;
        for (self.core.reverse_base_digests, rev.maps) |d, m| {
            if (!std.mem.eql(u8, &d, &m.descriptor.digest)) return false;
        }
        return true;
    }

    /// Cheap O(entities) target-liveness refresh when `reverse` and `sources`
    /// disk runs are unchanged and only `entities.keys.disk_runs` advanced.
    pub fn refreshTargets(self: *DenseReverse, a: A, entities: *const Entities) !*DenseReverse {
        std.debug.assert(self.disk_backed);
        const core = try self.core.retain();
        errdefer core.release();
        return createFromCore(a, core, entities, true);
    }

    inline fn align8(n: usize) usize {
        return (n + 7) & ~@as(usize, 7);
    }

    /// Serialize this `DenseReverse` (both `CoreGraph` and precomputed liveness
    /// bitsets) into a compact Zstd-compressed `BRCSR002` artifact whose inner
    /// payload is an 8-byte-aligned flat layout directly sliceable on load with
    /// zero graph reconstruction, zero hashing, and zero edge sorting.
    pub fn serialize(self: *const DenseReverse, a: A) ![]u8 {
        comptime std.debug.assert(@import("builtin").cpu.arch.endian() == .little);
        const core = self.core;
        const target_words = bitWords(core.num_targets);
        const src_words = bitWords(core.num_sources);
        std.debug.assert(self.base_target_live.len == target_words);
        std.debug.assert(self.base_field_live_sources.len == core.fields.len);
        std.debug.assert(self.source_kind_masks.len == core.source_kinds.len);

        const target_fsst_bytes: usize = if (core.target_compressed) core.target_fsst.serializedSize() else 0;
        const source_fsst_bytes: usize = if (core.source_compressed) core.source_fsst.serializedSize() else 0;

        var raw_len: usize = csr_header_bytes;
        raw_len = try std.math.add(usize, raw_len, align8(target_fsst_bytes));
        raw_len = try std.math.add(usize, raw_len, align8(source_fsst_bytes));
        raw_len = try std.math.add(usize, raw_len, align8(core.reverse_base_digests.len * 32));
        raw_len = try std.math.add(usize, raw_len, align8(core.target_kind.len));
        raw_len = try std.math.add(usize, raw_len, align8(core.target_offsets.len * @sizeOf(u32)));
        raw_len = try std.math.add(usize, raw_len, align8(core.target_hash.len * @sizeOf(u32)));
        raw_len = try std.math.add(usize, raw_len, align8(core.target_stable_ids.len * @sizeOf(u64)));
        raw_len = try std.math.add(usize, raw_len, align8(core.target_stable_hash.len * @sizeOf(u32)));
        raw_len = try std.math.add(usize, raw_len, align8(core.target_keys.len));
        for (core.source_kinds) |sk| {
            raw_len = try std.math.add(usize, raw_len, align8(4 + sk.len));
        }
        raw_len = try std.math.add(usize, raw_len, align8(core.source_kind_idx.len * @sizeOf(u16)));
        raw_len = try std.math.add(usize, raw_len, align8(core.source_offsets.len * @sizeOf(u32)));
        raw_len = try std.math.add(usize, raw_len, align8(core.source_hash.len * @sizeOf(u32)));
        raw_len = try std.math.add(usize, raw_len, align8(core.base_source_epoch.len * @sizeOf(u64)));
        raw_len = try std.math.add(usize, raw_len, align8(core.source_tokens.len * @sizeOf(u64)));
        raw_len = try std.math.add(usize, raw_len, align8(core.source_stable_ids.len * @sizeOf(u64)));
        raw_len = try std.math.add(usize, raw_len, align8(core.source_keys.len));
        for (core.fields) |f| {
            raw_len = try std.math.add(usize, raw_len, align8(8 + f.name.len));
            raw_len = try std.math.add(usize, raw_len, align8(f.offsets.len * @sizeOf(u32)));
            raw_len = try std.math.add(usize, raw_len, align8(f.edges.len * @sizeOf(u32)));
        }
        raw_len = try std.math.add(usize, raw_len, target_words * @sizeOf(u64));
        raw_len = try std.math.add(usize, raw_len, core.fields.len * src_words * @sizeOf(u64));
        raw_len = try std.math.add(usize, raw_len, core.source_kinds.len * src_words * @sizeOf(u64));
        const raw_len_u32 = std.math.cast(u32, raw_len) orelse return error.CsrTooLarge;

        const flat = try a.alloc(u8, raw_len);
        defer a.free(flat);
        @memset(flat, 0);

        // 80-byte aligned inner header (BRCSR002).
        const flags: u32 = (@as(u32, @intFromBool(core.target_compressed))) | (@as(u32, @intFromBool(core.source_compressed)) << 1);
        @memcpy(flat[0..8], csr_magic);
        std.mem.writeInt(u32, flat[8..12], core.num_targets, .little);
        std.mem.writeInt(u32, flat[12..16], core.num_sources, .little);
        std.mem.writeInt(u32, flat[16..20], @intCast(core.fields.len), .little);
        std.mem.writeInt(u32, flat[20..24], @intCast(core.source_kinds.len), .little);
        std.mem.writeInt(u32, flat[24..28], @intCast(core.target_hash.len), .little);
        std.mem.writeInt(u32, flat[28..32], @intCast(core.source_hash.len), .little);
        std.mem.writeInt(u32, flat[32..36], @intCast(core.target_keys.len), .little);
        std.mem.writeInt(u32, flat[36..40], @intCast(core.source_keys.len), .little);
        std.mem.writeInt(u32, flat[40..44], @intCast(core.target_kind.len), .little);
        std.mem.writeInt(u32, flat[44..48], @intCast(core.reverse_base_digests.len), .little);
        std.mem.writeInt(u64, flat[48..56], core.base_records, .little);
        std.mem.writeInt(u32, flat[56..60], flags, .little);
        std.mem.writeInt(u32, flat[60..64], @intCast(target_fsst_bytes), .little);
        std.mem.writeInt(u32, flat[64..68], @intCast(source_fsst_bytes), .little);
        std.mem.writeInt(u32, flat[68..72], core.target_max_len, .little);
        std.mem.writeInt(u32, flat[72..76], core.source_max_len, .little);
        std.mem.writeInt(u32, flat[76..80], Crc32c.hash(flat[0..76]), .little);

        var pos: usize = csr_header_bytes;
        const putSlice = struct {
            fn write(buf: []u8, at: *usize, src: []const u8) void {
                if (src.len != 0) @memcpy(buf[at.*..][0..src.len], src);
                at.* = align8(at.* + src.len);
            }
        }.write;

        if (target_fsst_bytes != 0) {
            _ = core.target_fsst.serialize(flat[pos .. pos + target_fsst_bytes]);
            pos = align8(pos + target_fsst_bytes);
        }
        if (source_fsst_bytes != 0) {
            _ = core.source_fsst.serialize(flat[pos .. pos + source_fsst_bytes]);
            pos = align8(pos + source_fsst_bytes);
        }
        putSlice(flat, &pos, std.mem.sliceAsBytes(core.reverse_base_digests));
        putSlice(flat, &pos, core.target_kind);
        putSlice(flat, &pos, std.mem.sliceAsBytes(core.target_offsets));
        putSlice(flat, &pos, std.mem.sliceAsBytes(core.target_hash));
        putSlice(flat, &pos, std.mem.sliceAsBytes(core.target_stable_ids));
        putSlice(flat, &pos, std.mem.sliceAsBytes(core.target_stable_hash));
        putSlice(flat, &pos, core.target_keys);
        for (core.source_kinds) |sk| {
            std.mem.writeInt(u32, flat[pos..][0..4], @intCast(sk.len), .little);
            if (sk.len != 0) @memcpy(flat[pos + 4 ..][0..sk.len], sk);
            pos = align8(pos + 4 + sk.len);
        }
        putSlice(flat, &pos, std.mem.sliceAsBytes(core.source_kind_idx));
        putSlice(flat, &pos, std.mem.sliceAsBytes(core.source_offsets));
        putSlice(flat, &pos, std.mem.sliceAsBytes(core.source_hash));
        putSlice(flat, &pos, std.mem.sliceAsBytes(core.base_source_epoch));
        putSlice(flat, &pos, std.mem.sliceAsBytes(core.source_tokens));
        putSlice(flat, &pos, std.mem.sliceAsBytes(core.source_stable_ids));
        putSlice(flat, &pos, core.source_keys);
        for (core.fields) |f| {
            std.mem.writeInt(u32, flat[pos..][0..4], @intCast(f.name.len), .little);
            std.mem.writeInt(u32, flat[pos + 4 ..][0..4], @intCast(f.edges.len), .little);
            if (f.name.len != 0) @memcpy(flat[pos + 8 ..][0..f.name.len], f.name);
            pos = align8(pos + 8 + f.name.len);
            putSlice(flat, &pos, std.mem.sliceAsBytes(f.offsets));
            putSlice(flat, &pos, std.mem.sliceAsBytes(f.edges));
        }
        putSlice(flat, &pos, std.mem.sliceAsBytes(self.base_target_live));
        for (self.base_field_live_sources) |bits| putSlice(flat, &pos, std.mem.sliceAsBytes(bits));
        for (self.source_kind_masks) |bits| putSlice(flat, &pos, std.mem.sliceAsBytes(bits));
        std.debug.assert(pos == raw_len);

        // Compress inner flat payload with Zstd L1 when it saves space.
        const out = try a.alloc(u8, csr_envelope_bytes + raw_len);
        errdefer a.free(out);
        var codec_tag: u32 = 0;
        var payload_len: usize = raw_len;
        if (zstd.compressBlock(a, flat, out[csr_envelope_bytes..])) |comp_n| {
            codec_tag = 1;
            payload_len = comp_n;
        } else {
            @memcpy(out[csr_envelope_bytes..][0..raw_len], flat);
        }
        @memcpy(out[0..8], csr_magic);
        std.mem.writeInt(u32, out[8..12], raw_len_u32, .little);
        std.mem.writeInt(u32, out[12..16], codec_tag, .little);
        std.mem.writeInt(u32, out[16..20], Crc32c.hash(out[csr_envelope_bytes..][0..payload_len]), .little);

        const final_len = csr_envelope_bytes + payload_len;
        if (final_len == out.len) return out;
        const shrunk = try a.dupe(u8, out[0..final_len]);
        a.free(out);
        return shrunk;
    }

    /// Load a persisted `BRCSR002` artifact directly into one contiguous 8-byte
    /// aligned flat buffer. Performs zero graph construction or hashing.
    pub fn deserialize(
        a: A,
        bytes: []const u8,
        reverse_disk_runs: ?*const Runs,
        sources_disk_runs: ?*const Runs,
        entities_disk_runs: ?*const Runs,
    ) !*DenseReverse {
        comptime std.debug.assert(@import("builtin").cpu.arch.endian() == .little);
        if (bytes.len < csr_envelope_bytes) return error.CorruptCsr;
        if (!std.mem.eql(u8, bytes[0..8], csr_magic)) return error.CorruptCsr;
        const raw_len = std.mem.readInt(u32, bytes[8..12], .little);
        const codec_tag = std.mem.readInt(u32, bytes[12..16], .little);
        const expected_crc = std.mem.readInt(u32, bytes[16..20], .little);
        const payload = bytes[csr_envelope_bytes..];
        if (raw_len < csr_header_bytes or (raw_len & 7) != 0) return error.CorruptCsr;
        // Validate codec, exact/bounded length, and Zstd frame content size BEFORE allocating `flat` (`ZS-367`).
        switch (codec_tag) {
            0 => {
                if (payload.len != raw_len) return error.CorruptCsr;
            },
            1 => {
                if (payload.len == 0 or @as(u64, raw_len) > @as(u64, payload.len) * zstd.max_expansion_ratio) {
                    return error.CorruptCsr;
                }
                const fcs = zstd.frameContentSize(payload) orelse return error.CorruptCsr;
                if (fcs != raw_len) return error.CorruptCsr;
            },
            else => return error.CorruptCsr,
        }
        if (Crc32c.hash(payload) != expected_crc) return error.CorruptCsr;

        const flat = try a.alignedAlloc(u8, .@"8", raw_len);
        var core_owned = false;
        errdefer if (!core_owned) a.free(flat);

        switch (codec_tag) {
            0 => @memcpy(flat, payload),
            1 => {
                zstd.decompress(a, payload, flat) catch |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    error.CorruptStream => return error.CorruptCsr,
                };
            },
            else => unreachable,
        }

        if (!std.mem.eql(u8, flat[0..8], csr_magic)) return error.CorruptCsr;
        if (Crc32c.hash(flat[0..76]) != std.mem.readInt(u32, flat[76..80], .little)) return error.CorruptCsr;

        const num_targets = std.mem.readInt(u32, flat[8..12], .little);
        const num_sources = std.mem.readInt(u32, flat[12..16], .little);
        const num_fields = std.mem.readInt(u32, flat[16..20], .little);
        const num_source_kinds = std.mem.readInt(u32, flat[20..24], .little);
        const target_hash_len = std.mem.readInt(u32, flat[24..28], .little);
        const source_hash_len = std.mem.readInt(u32, flat[28..32], .little);
        const target_keys_len = std.mem.readInt(u32, flat[32..36], .little);
        const source_keys_len = std.mem.readInt(u32, flat[36..40], .little);
        const target_kind_len = std.mem.readInt(u32, flat[40..44], .little);
        const num_reverse_digests = std.mem.readInt(u32, flat[44..48], .little);
        const base_records = std.mem.readInt(u64, flat[48..56], .little);
        const flags = std.mem.readInt(u32, flat[56..60], .little);
        const target_fsst_bytes = std.mem.readInt(u32, flat[60..64], .little);
        const source_fsst_bytes = std.mem.readInt(u32, flat[64..68], .little);
        const target_max_len = std.mem.readInt(u32, flat[68..72], .little);
        const source_max_len = std.mem.readInt(u32, flat[72..76], .little);
        const target_compressed = (flags & 1) != 0;
        const source_compressed = (flags & 2) != 0;

        const validateOpenHash = struct {
            fn check(table: []const u32, count: u32) error{CorruptCsr}!void {
                if (count == 0) {
                    if (table.len != 0) return error.CorruptCsr;
                    return;
                }
                if (table.len <= count or (table.len & (table.len - 1)) != 0) return error.CorruptCsr;
                var has_empty = false;
                for (table) |slot| {
                    if (slot == empty_slot) {
                        has_empty = true;
                    } else if (slot >= count) {
                        return error.CorruptCsr;
                    }
                }
                if (!has_empty) return error.CorruptCsr;
            }
        }.check;
        const validateMonotonicOffsets = struct {
            fn check(offsets: []const u32, count: u32, limit: u32) error{CorruptCsr}!void {
                if (offsets.len != @as(usize, count) + 1) return error.CorruptCsr;
                if (offsets[0] != 0 or offsets[count] != limit) return error.CorruptCsr;
                for (0..count) |i| {
                    if (offsets[i] > offsets[i + 1]) return error.CorruptCsr;
                }
            }
        }.check;

        if (num_targets == 0) {
            if (target_hash_len != 0) return error.CorruptCsr;
        } else if (target_hash_len <= num_targets or (target_hash_len & (target_hash_len - 1)) != 0) {
            return error.CorruptCsr;
        }
        if (num_sources == 0) {
            if (source_hash_len != 0) return error.CorruptCsr;
        } else if (source_hash_len <= num_sources or (source_hash_len & (source_hash_len - 1)) != 0) {
            return error.CorruptCsr;
        }

        const validateTrailingBits = struct {
            fn check(words: []const u64, count: u32) error{CorruptCsr}!void {
                if (words.len == 0) return;
                const rem_bits: u6 = @intCast(count & 63);
                if (rem_bits != 0) {
                    const keep_mask = (@as(u64, 1) << rem_bits) - 1;
                    if ((words[words.len - 1] & ~keep_mask) != 0) return error.CorruptCsr;
                }
            }
        }.check;

        if (num_source_kinds > @as(u32, std.math.maxInt(u16)) + 1) return error.CorruptCsr;

        var pos: usize = csr_header_bytes;
        const takeRaw = struct {
            fn next(buf: []align(8) const u8, at: *usize, byte_len: usize) error{CorruptCsr}![]align(8) const u8 {
                const end = std.math.add(usize, at.*, byte_len) catch return error.CorruptCsr;
                if (end > buf.len) return error.CorruptCsr;
                const next_pos = align8(end);
                if (next_pos > buf.len) return error.CorruptCsr;
                const slice: []align(8) const u8 = @alignCast(buf[at.*..end]);
                at.* = next_pos;
                return slice;
            }
        }.next;

        var target_fsst = fsst.Table.empty;
        if (target_compressed) {
            const raw_t = try takeRaw(flat, &pos, target_fsst_bytes);
            const parsed = fsst.Table.deserialize(raw_t) catch return error.CorruptCsr;
            if (parsed.consumed != target_fsst_bytes) return error.CorruptCsr;
            target_fsst = parsed.table;
        } else if (target_fsst_bytes != 0) return error.CorruptCsr;

        var source_fsst = fsst.Table.empty;
        if (source_compressed) {
            const raw_s = try takeRaw(flat, &pos, source_fsst_bytes);
            const parsed = fsst.Table.deserialize(raw_s) catch return error.CorruptCsr;
            if (parsed.consumed != source_fsst_bytes) return error.CorruptCsr;
            source_fsst = parsed.table;
        } else if (source_fsst_bytes != 0) return error.CorruptCsr;

        const rev_dig_bytes = try takeRaw(flat, &pos, @as(usize, num_reverse_digests) * 32);
        const reverse_base_digests: []const [32]u8 = @ptrCast(rev_dig_bytes);
        const target_kind = try takeRaw(flat, &pos, target_kind_len);
        const target_offsets: []const u32 = std.mem.bytesAsSlice(u32, try takeRaw(flat, &pos, (@as(usize, num_targets) + 1) * @sizeOf(u32)));
        const target_hash: []const u32 = std.mem.bytesAsSlice(u32, try takeRaw(flat, &pos, @as(usize, target_hash_len) * @sizeOf(u32)));
        const target_stable_ids: []const u64 = std.mem.bytesAsSlice(u64, try takeRaw(flat, &pos, @as(usize, num_targets) * @sizeOf(u64)));
        const target_stable_hash: []const u32 = std.mem.bytesAsSlice(u32, try takeRaw(flat, &pos, @as(usize, target_hash_len) * @sizeOf(u32)));
        const target_keys = try takeRaw(flat, &pos, target_keys_len);

        // Bound `num_source_kinds` by remaining payload (min 8B aligned record each) before allocating.
        if (num_source_kinds > (flat.len - pos) / 8) return error.CorruptCsr;
        const source_kinds = try a.alloc([]const u8, num_source_kinds);
        errdefer if (!core_owned) a.free(source_kinds);
        for (source_kinds) |*sk| {
            if (flat.len - pos < 4) return error.CorruptCsr;
            const len = std.mem.readInt(u32, flat[pos..][0..4], .little);
            const end = std.math.add(usize, pos + 4, len) catch return error.CorruptCsr;
            if (end > flat.len) return error.CorruptCsr;
            const next_pos = align8(end);
            if (next_pos > flat.len) return error.CorruptCsr;
            sk.* = flat[pos + 4 .. end];
            pos = next_pos;
        }

        const source_kind_idx: []const u16 = std.mem.bytesAsSlice(u16, try takeRaw(flat, &pos, @as(usize, num_sources) * @sizeOf(u16)));
        const source_offsets: []const u32 = std.mem.bytesAsSlice(u32, try takeRaw(flat, &pos, (@as(usize, num_sources) + 1) * @sizeOf(u32)));
        const source_hash: []const u32 = std.mem.bytesAsSlice(u32, try takeRaw(flat, &pos, @as(usize, source_hash_len) * @sizeOf(u32)));
        const base_source_epoch: []const u64 = std.mem.bytesAsSlice(u64, try takeRaw(flat, &pos, @as(usize, num_sources) * @sizeOf(u64)));
        const source_tokens: []const u64 = std.mem.bytesAsSlice(u64, try takeRaw(flat, &pos, @as(usize, num_sources) * @sizeOf(u64)));
        const source_stable_ids: []const u64 = std.mem.bytesAsSlice(u64, try takeRaw(flat, &pos, @as(usize, num_sources) * @sizeOf(u64)));
        const source_keys = try takeRaw(flat, &pos, source_keys_len);

        // Bound `num_fields` by remaining payload (min 8B header + 8B aligned offsets each) before allocating.
        if (num_fields > (flat.len - pos) / 16) return error.CorruptCsr;
        const fields = try a.alloc(FieldCsr, num_fields);
        errdefer if (!core_owned) a.free(fields);
        for (fields) |*f| {
            if (flat.len - pos < 8) return error.CorruptCsr;
            const name_len = std.mem.readInt(u32, flat[pos..][0..4], .little);
            const edges_len = std.mem.readInt(u32, flat[pos + 4 ..][0..4], .little);
            const name_end = std.math.add(usize, pos + 8, name_len) catch return error.CorruptCsr;
            if (name_end > flat.len) return error.CorruptCsr;
            const after_name = align8(name_end);
            if (after_name > flat.len) return error.CorruptCsr;
            const name = flat[pos + 8 .. name_end];
            pos = after_name;
            const f_offsets: []const u32 = std.mem.bytesAsSlice(u32, try takeRaw(flat, &pos, (@as(usize, num_targets) + 1) * @sizeOf(u32)));
            const f_edges: []const u32 = std.mem.bytesAsSlice(u32, try takeRaw(flat, &pos, @as(usize, edges_len) * @sizeOf(u32)));
            try validateMonotonicOffsets(f_offsets, num_targets, edges_len);
            for (f_edges) |sid| if (sid >= num_sources) return error.CorruptCsr;
            f.* = .{ .name = name, .offsets = f_offsets, .edges = f_edges };
        }

        const target_words = bitWords(num_targets);
        const src_words = bitWords(num_sources);
        const base_target_live: []const u64 = std.mem.bytesAsSlice(u64, try takeRaw(flat, &pos, target_words * @sizeOf(u64)));
        try validateTrailingBits(base_target_live, num_targets);

        const base_field_live = try a.alloc([]const u64, num_fields);
        errdefer a.free(base_field_live);
        for (base_field_live) |*slot| {
            slot.* = std.mem.bytesAsSlice(u64, try takeRaw(flat, &pos, src_words * @sizeOf(u64)));
            try validateTrailingBits(slot.*, num_sources);
        }

        const source_kind_masks = try a.alloc([]const u64, num_source_kinds);
        errdefer a.free(source_kind_masks);
        for (source_kind_masks) |*slot| {
            slot.* = std.mem.bytesAsSlice(u64, try takeRaw(flat, &pos, src_words * @sizeOf(u64)));
            try validateTrailingBits(slot.*, num_sources);
        }
        if (pos != flat.len) return error.CorruptCsr;

        // Structural validation of offsets, indices, and open-addressing hash tables (`ZS-367`):
        // guarantees query-time unchecked indexing and linear-probe loops always stay in bounds and terminate.
        try validateMonotonicOffsets(target_offsets, num_targets, target_keys_len);
        try validateMonotonicOffsets(source_offsets, num_sources, source_keys_len);
        for (source_kind_idx) |kidx| if (kidx >= num_source_kinds) return error.CorruptCsr;
        try validateOpenHash(target_hash, num_targets);
        try validateOpenHash(target_stable_hash, num_targets);
        try validateOpenHash(source_hash, num_sources);

        const core = try a.create(CoreGraph);
        errdefer if (!core_owned) a.destroy(core);
        const disk_backed = reverse_disk_runs != null and sources_disk_runs != null;
        const exact_rev = if (reverse_disk_runs) |rev| blk_ex: {
            if (reverse_base_digests.len != rev.maps.len) break :blk_ex false;
            for (reverse_base_digests, rev.maps) |d, m| {
                if (!std.mem.eql(u8, &d, &m.descriptor.digest)) break :blk_ex false;
            }
            break :blk_ex true;
        } else false;
        core.* = .{
            .allocator = a,
            .disk_backed = disk_backed,
            .reverse_disk_runs = if (exact_rev) reverse_disk_runs else null,
            .sources_disk_runs = if (exact_rev) sources_disk_runs else null,
            .reverse_base_digests = reverse_base_digests,
            .base_records = base_records,
            .target_kind = target_kind,
            .num_targets = num_targets,
            .target_fsst = target_fsst,
            .target_compressed = target_compressed,
            .target_max_len = target_max_len,
            .target_keys = target_keys,
            .target_offsets = target_offsets,
            .target_hash = target_hash,
            .target_stable_ids = target_stable_ids,
            .target_stable_hash = target_stable_hash,
            .num_sources = num_sources,
            .source_fsst = source_fsst,
            .source_compressed = source_compressed,
            .source_max_len = source_max_len,
            .source_kinds = source_kinds,
            .source_kind_idx = source_kind_idx,
            .source_keys = source_keys,
            .source_offsets = source_offsets,
            .source_hash = source_hash,
            .base_source_epoch = base_source_epoch,
            .source_tokens = source_tokens,
            .source_stable_ids = source_stable_ids,
            .flat_buf = flat,
            .fields = fields,
        };
        core_owned = true;
        errdefer core.release();

        const self = try a.create(DenseReverse);
        self.* = .{
            .allocator = a,
            .disk_backed = disk_backed,
            .core = core,
            .entities_disk_runs = entities_disk_runs,
            .base_target_live = base_target_live,
            .base_field_live_sources = base_field_live,
            .source_kind_masks = source_kind_masks,
            .flat_bitsets = true,
        };
        return self;
    }

    /// Build a `DenseReverse` index for `target_kind`.
    /// When `reverse.disk_runs != null` and `sources.disk_runs != null`, builds
    /// strictly from disk runs so child generations inherit it in O(1) (even when
    /// `entities.keys.disk_runs` is still null because targets haven't arrived yet).
    /// When `reverse.disk_runs == null` and `reverse.ram_bytes >= min_ram_csr_bytes`,
    /// builds a generation-local CSR from RAM runs.
    pub fn build(a: A, target_kind: []const u8, relations: *const Relations, entities: *const Entities) !?*DenseReverse {
        return buildWithThreshold(a, target_kind, relations, entities, min_ram_csr_bytes);
    }

    pub fn buildWithThreshold(a: A, target_kind: []const u8, relations: *const Relations, entities: *const Entities, min_ram_bytes: usize) !?*DenseReverse {
        const disk_backed = relations.reverse.disk_runs != null and
            relations.sources.disk_runs != null;
        if (!disk_backed) {
            if (relations.reverse.disk_runs != null) return null;
            if (relations.reverse.ram_bytes < min_ram_bytes) return null;
        }

        var scratch_arena = std.heap.ArenaAllocator.init(a);
        defer scratch_arena.deinit();
        const scratch = scratch_arena.allocator();

        const EdgePair = struct { field_idx: u16, tid: u32, sid: u32 };
        var edge_pairs: std.ArrayList(EdgePair) = .empty;
        if (disk_backed) {
            const est_edges = @min(relations.reverse.disk_runs.?.physicalRecords(), @as(u64, 16_000_000));
            try edge_pairs.ensureTotalCapacity(scratch, @intCast(est_edges));
        }

        var field_names: std.ArrayList([]const u8) = .empty;
        var field_map: std.StringHashMapUnmanaged(u16) = .empty;

        var target_keys_buf: std.ArrayList(u8) = .empty;
        var target_offsets: std.ArrayList(u32) = .empty;
        try target_offsets.append(scratch, 0);
        const TargetKeyRef = struct { start: u32, end: u32 };
        const TargetMapCtx = struct {
            buf: *const std.ArrayList(u8),
            pub fn hash(ctx: @This(), k: TargetKeyRef) u64 {
                return hashKey(ctx.buf.items[k.start..k.end]);
            }
            pub fn eql(ctx: @This(), x: TargetKeyRef, y: TargetKeyRef) bool {
                return std.mem.eql(u8, ctx.buf.items[x.start..x.end], ctx.buf.items[y.start..y.end]);
            }
        };
        const TargetLookupAdapter = struct {
            buf: *const std.ArrayList(u8),
            pub fn hash(_: @This(), k: []const u8) u64 {
                return hashKey(k);
            }
            pub fn eql(ctx: @This(), k: []const u8, existing: TargetKeyRef) bool {
                return std.mem.eql(u8, k, ctx.buf.items[existing.start..existing.end]);
            }
        };
        var target_map: std.HashMapUnmanaged(TargetKeyRef, u32, TargetMapCtx, 80) = .empty;

        var source_kinds: std.ArrayList([]const u8) = .empty;
        var source_kind_map: std.StringHashMapUnmanaged(u16) = .empty;
        var source_kind_idx: std.ArrayList(u16) = .empty;
        var source_keys_buf: std.ArrayList(u8) = .empty;
        var source_offsets: std.ArrayList(u32) = .empty;
        try source_offsets.append(scratch, 0);
        var source_epochs: std.ArrayList(u64) = .empty;

        const SourceKeyRef = struct { kind_idx: u16, start: u32, end: u32 };
        const SourceMapCtx = struct {
            buf: *const std.ArrayList(u8),
            pub fn hash(ctx: @This(), k: SourceKeyRef) u64 {
                return hashSource(k.kind_idx, ctx.buf.items[k.start..k.end]);
            }
            pub fn eql(ctx: @This(), x: SourceKeyRef, y: SourceKeyRef) bool {
                return x.kind_idx == y.kind_idx and
                    std.mem.eql(u8, ctx.buf.items[x.start..x.end], ctx.buf.items[y.start..y.end]);
            }
        };
        const SourceLookupKey = struct { kind_idx: u16, key: []const u8 };
        const SourceLookupAdapter = struct {
            buf: *const std.ArrayList(u8),
            pub fn hash(_: @This(), k: SourceLookupKey) u64 {
                return hashSource(k.kind_idx, k.key);
            }
            pub fn eql(ctx: @This(), k: SourceLookupKey, existing: SourceKeyRef) bool {
                return k.kind_idx == existing.kind_idx and
                    std.mem.eql(u8, k.key, ctx.buf.items[existing.start..existing.end]);
            }
        };
        const SourceEntry = struct { sid: u32, epoch: u64 };
        var source_map: std.HashMapUnmanaged(SourceKeyRef, SourceEntry, SourceMapCtx, 80) = .empty;
        var dead_sources: std.StringHashMapUnmanaged(void) = .empty;

        if (disk_backed) {
            const est_sources: u32 = @intCast(@min(relations.sources.disk_runs.?.physicalRecords(), @as(u64, 4_000_000)));
            if (est_sources != 0) try source_map.ensureTotalCapacityContext(scratch, est_sources, .{ .buf = &source_keys_buf });
            if (entities.keys.disk_runs) |eruns| {
                const est_targets: u32 = @intCast(@min(eruns.physicalRecords(), @as(u64, 4_000_000)));
                if (est_targets != 0) try target_map.ensureTotalCapacityContext(scratch, est_targets, .{ .buf = &target_keys_buf });
            }
        }

        var disk_sources_search = if (disk_backed) Runs.Search.init(relations.sources.disk_runs.?) else undefined;
        defer if (disk_backed) disk_sources_search.deinit();
        var ram_sources_search = if (!disk_backed) RunMap.Search.init(relations.sources) else undefined;
        defer if (!disk_backed) ram_sources_search.deinit();
        const check_sources = relations.has_retired_sources;

        var last_target_buf: [blk.max_prefix_key_bytes]u8 = undefined;
        var last_target_len: usize = 0;
        var has_last_target = false;
        var last_tid: u32 = 0;

        const Consumer = struct {
            fn process(
                entry: blk.Entry,
                target_kind_arg: []const u8,
                disk_backed_arg: bool,
                check_sources_arg: bool,
                scratch_arg: A,
                disk_sources_arg: *Runs.Search,
                ram_sources_arg: *RunMap.Search,
                edge_pairs_arg: *std.ArrayList(EdgePair),
                field_names_arg: *std.ArrayList([]const u8),
                field_map_arg: *std.StringHashMapUnmanaged(u16),
                target_keys_arg: *std.ArrayList(u8),
                target_offsets_arg: *std.ArrayList(u32),
                target_map_arg: *std.HashMapUnmanaged(TargetKeyRef, u32, TargetMapCtx, 80),
                source_kinds_arg: *std.ArrayList([]const u8),
                source_kind_map_arg: *std.StringHashMapUnmanaged(u16),
                source_kind_idx_arg: *std.ArrayList(u16),
                source_keys_arg: *std.ArrayList(u8),
                source_offsets_arg: *std.ArrayList(u32),
                source_epochs_arg: *std.ArrayList(u64),
                source_map_arg: *std.HashMapUnmanaged(SourceKeyRef, SourceEntry, SourceMapCtx, 80),
                dead_sources_arg: *std.StringHashMapUnmanaged(void),
                last_target_buf_arg: *[blk.max_prefix_key_bytes]u8,
                last_target_len_arg: *usize,
                has_last_target_arg: *bool,
                last_tid_arg: *u32,
            ) !bool {
                if (entry.value.len != 1) return error.CorruptReadImage;
                if (entry.value[0] == 0) return true;

                var r = codec.Reader{ .bytes = entry.key };
                const field_name = try r.blob();
                const target_start = r.at;
                const tk = try r.blob();
                const target_key = try r.blob();
                const target_end = r.at;
                if (!std.mem.eql(u8, tk, target_kind_arg)) return true;

                const source_start = r.at;
                const source_kind = try r.blob();
                const source_key = try r.blob();
                const source_end = r.at;
                const epoch_bytes = try r.take(8);
                try r.end();
                const edge_epoch = std.mem.readInt(u64, epoch_bytes[0..8], .big);

                // Source kind ID.
                const sk_idx: u16 = if (source_kind_map_arg.get(source_kind)) |idx| idx else blk_sk: {
                    const idx = std.math.cast(u16, source_kinds_arg.items.len) orelse return false;
                    const dup = try scratch_arg.dupe(u8, source_kind);
                    try source_kinds_arg.append(scratch_arg, dup);
                    try source_kind_map_arg.put(scratch_arg, dup, idx);
                    break :blk_sk idx;
                };

                // Source ID & epoch check.
                const adapter = SourceLookupAdapter{ .buf = source_keys_arg };
                const sid: u32 = if (source_map_arg.getAdapted(SourceLookupKey{ .kind_idx = sk_idx, .key = source_key }, adapter)) |existing| blk_ex: {
                    if (check_sources_arg and existing.epoch != edge_epoch) return true;
                    break :blk_ex existing.sid;
                } else blk_s: {
                    var src_live = true;
                    var src_epoch = edge_epoch;
                    if (check_sources_arg) {
                        const source_entity = entry.key[source_start..source_end];
                        if (dead_sources_arg.contains(source_entity)) return true;
                        const found_src = if (disk_backed_arg)
                            try disk_sources_arg.get(source_entity)
                        else
                            try ram_sources_arg.get(source_entity);
                        if (found_src) |src| {
                            if (src.len < source_value_bytes) return error.CorruptReadImage;
                            src_live = src[0] == 1;
                            src_epoch = readSourceEpoch(src);
                        } else {
                            return false;
                        }
                        if (!src_live) {
                            const dead_dup = try scratch_arg.dupe(u8, source_entity);
                            try dead_sources_arg.put(scratch_arg, dead_dup, {});
                            return true;
                        }
                    }
                    const next_sid = std.math.cast(u32, source_offsets_arg.items.len - 1) orelse return false;
                    const start = std.math.cast(u32, source_keys_arg.items.len) orelse return false;
                    try source_keys_arg.appendSlice(scratch_arg, source_key);
                    const end = std.math.cast(u32, source_keys_arg.items.len) orelse return false;
                    try source_offsets_arg.append(scratch_arg, end);
                    try source_kind_idx_arg.append(scratch_arg, sk_idx);
                    try source_epochs_arg.append(scratch_arg, src_epoch);
                    try source_map_arg.putContext(scratch_arg, .{ .kind_idx = sk_idx, .start = start, .end = end }, .{ .sid = next_sid, .epoch = src_epoch }, .{ .buf = source_keys_arg });
                    if (src_epoch != edge_epoch) return true;
                    break :blk_s next_sid;
                };

                // Field ID.
                const field_idx: u16 = if (field_map_arg.get(field_name)) |idx| idx else blk_f: {
                    const idx = std.math.cast(u16, field_names_arg.items.len) orelse return false;
                    const dup = try scratch_arg.dupe(u8, field_name);
                    try field_names_arg.append(scratch_arg, dup);
                    try field_map_arg.put(scratch_arg, dup, idx);
                    break :blk_f idx;
                };

                // Target ID (target liveness is populated in a single sequential
                // pass over `entities.keys` after `target_hash` is built — zero
                // random binary searches across disk runs!).
                const target_entity = entry.key[target_start..target_end];
                const tid: u32 = if (has_last_target_arg.* and target_entity.len == last_target_len_arg.* and std.mem.eql(u8, last_target_buf_arg[0..last_target_len_arg.*], target_entity))
                    last_tid_arg.*
                else blk_t: {
                    const t_adapter = TargetLookupAdapter{ .buf = target_keys_arg };
                    const resolved_tid: u32 = if (target_map_arg.getAdapted(target_key, t_adapter)) |existing| existing else blk_new: {
                        const next_tid = std.math.cast(u32, target_offsets_arg.items.len - 1) orelse return false;
                        const key_start = std.math.cast(u32, target_keys_arg.items.len) orelse return false;
                        try target_keys_arg.appendSlice(scratch_arg, target_key);
                        const key_end = std.math.cast(u32, target_keys_arg.items.len) orelse return false;
                        try target_offsets_arg.append(scratch_arg, key_end);
                        try target_map_arg.putContext(scratch_arg, .{ .start = key_start, .end = key_end }, next_tid, .{ .buf = target_keys_arg });
                        break :blk_new next_tid;
                    };
                    if (target_entity.len <= blk.max_prefix_key_bytes) {
                        @memcpy(last_target_buf_arg[0..target_entity.len], target_entity);
                        last_target_len_arg.* = target_entity.len;
                        last_tid_arg.* = resolved_tid;
                        has_last_target_arg.* = true;
                    } else {
                        has_last_target_arg.* = false;
                    }
                    break :blk_t resolved_tid;
                };

                try edge_pairs_arg.append(scratch_arg, .{ .field_idx = field_idx, .tid = tid, .sid = sid });
                return true;
            }
        };

        var build_ok = true;
        if (disk_backed) {
            if (!relations.has_edge_deletes and !relations.has_retired_sources) {
                for (relations.reverse.disk_runs.?.maps) |map| {
                    var it = map.iterator("");
                    defer it.deinit();
                    while (try it.next()) |entry| {
                        if (!try Consumer.process(
                            entry,
                            target_kind,
                            true,
                            check_sources,
                            scratch,
                            &disk_sources_search,
                            &ram_sources_search,
                            &edge_pairs,
                            &field_names,
                            &field_map,
                            &target_keys_buf,
                            &target_offsets,
                            &target_map,
                            &source_kinds,
                            &source_kind_map,
                            &source_kind_idx,
                            &source_keys_buf,
                            &source_offsets,
                            &source_epochs,
                            &source_map,
                            &dead_sources,
                            &last_target_buf,
                            &last_target_len,
                            &has_last_target,
                            &last_tid,
                        )) {
                            build_ok = false;
                            break;
                        }
                    }
                    if (!build_ok) break;
                }
            } else {
                var it = relations.reverse.disk_runs.?.iterator("");
                defer it.deinit();
                while (try it.next()) |entry| {
                    if (!try Consumer.process(
                        entry,
                        target_kind,
                        true,
                        check_sources,
                        scratch,
                        &disk_sources_search,
                        &ram_sources_search,
                        &edge_pairs,
                        &field_names,
                        &field_map,
                        &target_keys_buf,
                        &target_offsets,
                        &target_map,
                        &source_kinds,
                        &source_kind_map,
                        &source_kind_idx,
                        &source_keys_buf,
                        &source_offsets,
                        &source_epochs,
                        &source_map,
                        &dead_sources,
                        &last_target_buf,
                        &last_target_len,
                        &has_last_target,
                        &last_tid,
                    )) {
                        build_ok = false;
                        break;
                    }
                }
            }
        } else {
            var it = relations.reverse.iterator("");
            defer it.deinit();
            while (try it.next()) |entry| {
                if (!try Consumer.process(
                    entry,
                    target_kind,
                    false,
                    check_sources,
                    scratch,
                    &disk_sources_search,
                    &ram_sources_search,
                    &edge_pairs,
                    &field_names,
                    &field_map,
                    &target_keys_buf,
                    &target_offsets,
                    &target_map,
                    &source_kinds,
                    &source_kind_map,
                    &source_kind_idx,
                    &source_keys_buf,
                    &source_offsets,
                    &source_epochs,
                    &source_map,
                    &dead_sources,
                    &last_target_buf,
                    &last_target_len,
                    &has_last_target,
                    &last_tid,
                )) {
                    build_ok = false;
                    break;
                }
            }
        }
        if (!build_ok) return null;

        const num_targets: u32 = @intCast(target_offsets.items.len - 1);
        const num_sources: u32 = @intCast(source_offsets.items.len - 1);
        const num_fields = field_names.items.len;

        var core_owned = false;
        const core = try a.create(CoreGraph);
        errdefer if (!core_owned) a.destroy(core);

        const owned_target_kind = try a.dupe(u8, target_kind);
        errdefer if (!core_owned) a.free(owned_target_kind);

        // Open-addressed target lookup table (<= 50% load factor) built over raw keys
        // before optional FSST compression of `target_keys`.
        const target_hash_len = hashTableLen(num_targets);
        const owned_target_hash = try a.alloc(u32, target_hash_len);
        errdefer if (!core_owned) a.free(owned_target_hash);
        @memset(owned_target_hash, empty_slot);
        const owned_target_stable_ids = try a.alloc(u64, num_targets);
        errdefer if (!core_owned) a.free(owned_target_stable_ids);
        const owned_target_stable_hash = try a.alloc(u32, target_hash_len);
        errdefer if (!core_owned) a.free(owned_target_stable_hash);
        @memset(owned_target_stable_hash, empty_slot);
        var target_max_len: u32 = 0;
        if (target_hash_len != 0) {
            const mask = target_hash_len - 1;
            for (0..num_targets) |i| {
                const tid: u32 = @intCast(i);
                const k = target_keys_buf.items[target_offsets.items[i]..target_offsets.items[i + 1]];
                if (k.len > target_max_len) target_max_len = @intCast(k.len);
                var slot: usize = @intCast(hashKey(k) & mask);
                while (owned_target_hash[slot] != empty_slot) slot = (slot + 1) & mask;
                owned_target_hash[slot] = tid;

                const stid = key_dict.stableKeyId(target_kind, k);
                owned_target_stable_ids[i] = stid;
                var sslot: usize = @intCast(stid & mask);
                while (owned_target_stable_hash[sslot] != empty_slot) sslot = (sslot + 1) & mask;
                owned_target_stable_hash[sslot] = tid;
            }
        }

        // Compress target key slab with FSST when it reduces bytes by >= 15%.
        var target_fsst = fsst.Table.empty;
        var target_compressed = false;
        var owned_target_keys: []u8 = undefined;
        var owned_target_offsets: []u32 = undefined;
        if (target_keys_buf.items.len >= (if (disk_backed) @as(usize, 4096) else @as(usize, 64 * 1024)) and num_targets >= 64) blk_tfsst: {
            const sample_n = @min(@as(usize, num_targets), 2048);
            const samples = try scratch.alloc([]const u8, sample_n);
            const stride = @max(@as(usize, 1), @as(usize, num_targets) / sample_n);
            var si: usize = 0;
            var idx: usize = 0;
            while (si < sample_n and idx < num_targets) : ({
                si += 1;
                idx += stride;
            }) {
                samples[si] = target_keys_buf.items[target_offsets.items[idx]..target_offsets.items[idx + 1]];
            }
            const trained = try fsst.Table.train(scratch, samples[0..si]);
            if (trained.count == 0) break :blk_tfsst;
            var comp_buf: std.ArrayList(u8) = .empty;
            defer comp_buf.deinit(a);
            try comp_buf.ensureTotalCapacity(a, target_keys_buf.items.len);
            const comp_offs = try a.alloc(u32, @as(usize, num_targets) + 1);
            errdefer a.free(comp_offs);
            for (0..num_targets) |i| {
                comp_offs[i] = @intCast(comp_buf.items.len);
                const k = target_keys_buf.items[target_offsets.items[i]..target_offsets.items[i + 1]];
                _ = try trained.encodeAppend(a, k, &comp_buf);
            }
            comp_offs[num_targets] = @intCast(comp_buf.items.len);
            if ((comp_buf.items.len + trained.serializedSize()) * 100 < target_keys_buf.items.len * 85) {
                target_fsst = trained;
                target_compressed = true;
                owned_target_keys = try comp_buf.toOwnedSlice(a);
                owned_target_offsets = comp_offs;
            } else {
                a.free(comp_offs);
            }
        }
        if (!target_compressed) {
            owned_target_keys = try a.dupe(u8, target_keys_buf.items);
            errdefer a.free(owned_target_keys);
            owned_target_offsets = try a.dupe(u32, target_offsets.items);
        }
        errdefer if (!core_owned) a.free(owned_target_keys);
        errdefer if (!core_owned) a.free(owned_target_offsets);

        const owned_source_kinds = try a.alloc([]const u8, source_kinds.items.len);
        var kinds_done: usize = 0;
        errdefer if (!core_owned) {
            for (owned_source_kinds[0..kinds_done]) |k| a.free(k);
            a.free(owned_source_kinds);
        };
        for (source_kinds.items, owned_source_kinds) |k, *dst| {
            dst.* = try a.dupe(u8, k);
            kinds_done += 1;
        }
        const owned_source_kind_idx = try a.dupe(u16, source_kind_idx.items);
        errdefer if (!core_owned) a.free(owned_source_kind_idx);
        const owned_source_epochs = try a.dupe(u64, source_epochs.items);
        errdefer if (!core_owned) a.free(owned_source_epochs);

        const owned_source_tokens = try a.alloc(u64, num_sources);
        errdefer if (!core_owned) a.free(owned_source_tokens);
        const owned_source_stable_ids = try a.alloc(u64, num_sources);
        errdefer if (!core_owned) a.free(owned_source_stable_ids);
        var source_max_len: u32 = 0;
        for (0..num_sources) |i| {
            const k = source_keys_buf.items[source_offsets.items[i]..source_offsets.items[i + 1]];
            if (k.len > source_max_len) source_max_len = @intCast(k.len);
            const skind = owned_source_kinds[owned_source_kind_idx[i]];
            const digest = try ids.entityDigest(.{ .kind = skind, .key = k });
            owned_source_tokens[i] = std.mem.readInt(u64, digest[0..8], .big);
            owned_source_stable_ids[i] = key_dict.stableKeyId(skind, k);
        }

        const source_hash_len = hashTableLen(num_sources);
        const owned_source_hash = try a.alloc(u32, source_hash_len);
        errdefer if (!core_owned) a.free(owned_source_hash);
        @memset(owned_source_hash, empty_slot);
        if (source_hash_len != 0) {
            const mask = source_hash_len - 1;
            for (0..num_sources) |i| {
                const sid: u32 = @intCast(i);
                const k = source_keys_buf.items[source_offsets.items[i]..source_offsets.items[i + 1]];
                var slot: usize = @intCast(hashSource(owned_source_kind_idx[i], k) & mask);
                while (owned_source_hash[slot] != empty_slot) slot = (slot + 1) & mask;
                owned_source_hash[slot] = sid;
            }
        }

        // Compress source key slab with FSST when it reduces bytes by >= 15%.
        var source_fsst = fsst.Table.empty;
        var source_compressed = false;
        var owned_source_keys: []u8 = undefined;
        var owned_source_offsets: []u32 = undefined;
        if (source_keys_buf.items.len >= (if (disk_backed) @as(usize, 4096) else @as(usize, 64 * 1024)) and num_sources >= 64) blk_sfsst: {
            const sample_n = @min(@as(usize, num_sources), 2048);
            const samples = try scratch.alloc([]const u8, sample_n);
            const stride = @max(@as(usize, 1), @as(usize, num_sources) / sample_n);
            var si: usize = 0;
            var idx: usize = 0;
            while (si < sample_n and idx < num_sources) : ({
                si += 1;
                idx += stride;
            }) {
                samples[si] = source_keys_buf.items[source_offsets.items[idx]..source_offsets.items[idx + 1]];
            }
            const trained = try fsst.Table.train(scratch, samples[0..si]);
            if (trained.count == 0) break :blk_sfsst;
            var comp_buf: std.ArrayList(u8) = .empty;
            defer comp_buf.deinit(a);
            try comp_buf.ensureTotalCapacity(a, source_keys_buf.items.len);
            const comp_offs = try a.alloc(u32, @as(usize, num_sources) + 1);
            errdefer a.free(comp_offs);
            for (0..num_sources) |i| {
                comp_offs[i] = @intCast(comp_buf.items.len);
                const k = source_keys_buf.items[source_offsets.items[i]..source_offsets.items[i + 1]];
                _ = try trained.encodeAppend(a, k, &comp_buf);
            }
            comp_offs[num_sources] = @intCast(comp_buf.items.len);
            if ((comp_buf.items.len + trained.serializedSize()) * 100 < source_keys_buf.items.len * 85) {
                source_fsst = trained;
                source_compressed = true;
                owned_source_keys = try comp_buf.toOwnedSlice(a);
                owned_source_offsets = comp_offs;
            } else {
                a.free(comp_offs);
            }
        }
        if (!source_compressed) {
            owned_source_keys = try a.dupe(u8, source_keys_buf.items);
            errdefer a.free(owned_source_keys);
            owned_source_offsets = try a.dupe(u32, source_offsets.items);
        }
        errdefer if (!core_owned) a.free(owned_source_keys);
        errdefer if (!core_owned) a.free(owned_source_offsets);

        // Build per-field CSRs (2-pass counting sort over `edge_pairs`).
        const owned_fields = try a.alloc(FieldCsr, num_fields);
        var fields_done: usize = 0;
        errdefer if (!core_owned) {
            for (owned_fields[0..fields_done]) |f| {
                a.free(f.name);
                a.free(f.offsets);
                a.free(f.edges);
            }
            a.free(owned_fields);
        };

        const counts_per_field = try scratch.alloc([]u32, num_fields);
        const totals_per_field = try scratch.alloc(usize, num_fields);
        @memset(totals_per_field, 0);
        for (counts_per_field) |*c| {
            c.* = try scratch.alloc(u32, @as(usize, num_targets) + 1);
            @memset(c.*, 0);
        }
        for (edge_pairs.items) |ep| {
            counts_per_field[ep.field_idx][ep.tid] += 1;
            totals_per_field[ep.field_idx] += 1;
        }

        const write_cursors = try scratch.alloc([]u32, num_fields);
        const edge_bufs = try scratch.alloc([]u32, num_fields);
        for (0..num_fields) |fi| {
            const name_dup = try a.dupe(u8, field_names.items[fi]);
            errdefer a.free(name_dup);
            const offsets = try a.alloc(u32, @as(usize, num_targets) + 1);
            errdefer a.free(offsets);
            const edges = try a.alloc(u32, totals_per_field[fi]);
            errdefer a.free(edges);

            var acc: u32 = 0;
            for (0..num_targets) |tid| {
                offsets[tid] = acc;
                acc += counts_per_field[fi][tid];
            }
            offsets[num_targets] = acc;

            write_cursors[fi] = try scratch.dupe(u32, offsets[0..num_targets]);
            edge_bufs[fi] = edges;
            owned_fields[fi] = .{ .name = name_dup, .offsets = offsets, .edges = edges };
            fields_done += 1;
        }

        for (edge_pairs.items) |ep| {
            const pos = write_cursors[ep.field_idx][ep.tid];
            write_cursors[ep.field_idx][ep.tid] = pos + 1;
            edge_bufs[ep.field_idx][pos] = ep.sid;
        }
        // Keep each target's adjacency list sorted ascending by dense `sid`
        // for O(min) Leapfrog Triejoin (WCOJ) intersections across targets.
        for (0..num_fields) |fi| {
            const f_offs = owned_fields[fi].offsets;
            for (0..num_targets) |tid| {
                const s = f_offs[tid];
                const e = f_offs[tid + 1];
                if (e - s > 1) std.mem.sort(u32, edge_bufs[fi][s..e], {}, std.sort.asc(u32));
            }
        }

        const owned_base_digests: []const [32]u8 = if (disk_backed) blk_bd: {
            const rmaps = relations.reverse.disk_runs.?.maps;
            const buf = try a.alloc([32]u8, rmaps.len);
            for (rmaps, buf) |m, *dst| dst.* = m.descriptor.digest;
            break :blk_bd buf;
        } else &.{};
        errdefer if (!core_owned) a.free(owned_base_digests);
        const base_records: u64 = if (disk_backed) relations.reverse.disk_runs.?.physicalRecords() else 0;

        core.* = .{
            .allocator = a,
            .disk_backed = disk_backed,
            .reverse_disk_runs = relations.reverse.disk_runs,
            .sources_disk_runs = relations.sources.disk_runs,
            .reverse_base_digests = owned_base_digests,
            .base_records = base_records,
            .target_kind = owned_target_kind,
            .num_targets = num_targets,
            .target_fsst = target_fsst,
            .target_compressed = target_compressed,
            .target_max_len = target_max_len,
            .target_keys = owned_target_keys,
            .target_offsets = owned_target_offsets,
            .target_hash = owned_target_hash,
            .target_stable_ids = owned_target_stable_ids,
            .target_stable_hash = owned_target_stable_hash,
            .num_sources = num_sources,
            .source_fsst = source_fsst,
            .source_compressed = source_compressed,
            .source_max_len = source_max_len,
            .source_kinds = owned_source_kinds,
            .source_kind_idx = owned_source_kind_idx,
            .source_keys = owned_source_keys,
            .source_offsets = owned_source_offsets,
            .source_hash = owned_source_hash,
            .base_source_epoch = owned_source_epochs,
            .source_tokens = owned_source_tokens,
            .source_stable_ids = owned_source_stable_ids,
            .fields = owned_fields,
        };
        core_owned = true;
        errdefer core.release();

        return try createFromCore(a, core, entities, disk_backed);
    }

    /// Populates `base_target_live` via ONE sequential forward scan of `entities.keys`
    /// (prefix = `blob(target_kind)`) and precomputes `base_field_live_sources` +
    /// `source_kind_masks`. Takes ownership of `core` on success.
    fn createFromCore(a: A, core: *CoreGraph, entities: *const Entities, disk_backed: bool) !*DenseReverse {
        const self = try a.create(DenseReverse);
        errdefer a.destroy(self);

        const target_words = bitWords(core.num_targets);
        const target_live = try a.alloc(u64, target_words);
        errdefer a.free(target_live);
        @memset(target_live, 0);

        if (core.num_targets != 0) {
            var prefix_buf: [blk.max_prefix_key_bytes + 4]u8 = undefined;
            const prefix: []const u8 = if (core.target_kind.len <= blk.max_prefix_key_bytes) blk_p: {
                std.mem.writeInt(u32, prefix_buf[0..4], @intCast(core.target_kind.len), .little);
                @memcpy(prefix_buf[4..][0..core.target_kind.len], core.target_kind);
                break :blk_p prefix_buf[0 .. 4 + core.target_kind.len];
            } else "";

            if (disk_backed) {
                if (entities.keys.disk_runs) |eruns| {
                    var it = eruns.iterator(prefix);
                    defer it.deinit();
                    while (try it.next()) |entry| {
                        if (prefix.len != 0 and !std.mem.startsWith(u8, entry.key, prefix)) break;
                        if (entry.value.len == 0 or entry.value[0] != 1) continue;
                        var r = codec.Reader{ .bytes = entry.key };
                        const kind = try r.blob();
                        const key = try r.blob();
                        try r.end();
                        if (!std.mem.eql(u8, kind, core.target_kind)) continue;
                        if (try core.lookupTarget(key)) |tid| bitSet(target_live, tid);
                    }
                }
            } else {
                var it = entities.keys.iterator(prefix);
                defer it.deinit();
                while (try it.next()) |entry| {
                    if (prefix.len != 0 and !std.mem.startsWith(u8, entry.key, prefix)) break;
                    if (entry.value.len == 0 or entry.value[0] != 1) continue;
                    var r = codec.Reader{ .bytes = entry.key };
                    const kind = try r.blob();
                    const key = try r.blob();
                    try r.end();
                    if (!std.mem.eql(u8, kind, core.target_kind)) continue;
                    if (try core.lookupTarget(key)) |tid| bitSet(target_live, tid);
                }
            }
        }

        const src_words = bitWords(core.num_sources);
        const field_live = try a.alloc([]const u64, core.fields.len);
        var fl_done: usize = 0;
        errdefer {
            for (field_live[0..fl_done]) |b| a.free(b);
            a.free(field_live);
        }
        for (core.fields, 0..) |csr, fi| {
            const bits = try a.alloc(u64, src_words);
            errdefer a.free(bits);
            @memset(bits, 0);
            for (0..core.num_targets) |tid| {
                if (!bitGet(target_live, tid)) continue;
                const start = csr.offsets[tid];
                const end = csr.offsets[tid + 1];
                for (csr.edges[start..end]) |sid| bitSet(bits, sid);
            }
            field_live[fi] = bits;
            fl_done += 1;
        }

        const kind_masks = try a.alloc([]const u64, core.source_kinds.len);
        var km_done: usize = 0;
        errdefer {
            for (kind_masks[0..km_done]) |m| a.free(m);
            a.free(kind_masks);
        }
        for (0..core.source_kinds.len) |ki| {
            const bits = try a.alloc(u64, src_words);
            errdefer a.free(bits);
            @memset(bits, 0);
            const ki16: u16 = @intCast(ki);
            for (core.source_kind_idx, 0..) |sk, sid| {
                if (sk == ki16) bitSet(bits, sid);
            }
            kind_masks[ki] = bits;
            km_done += 1;
        }

        self.* = .{
            .allocator = a,
            .disk_backed = disk_backed,
            .core = core,
            .entities_disk_runs = entities.keys.disk_runs,
            .base_target_live = target_live,
            .base_field_live_sources = field_live,
            .source_kind_masks = kind_masks,
        };
        return self;
    }

    fn hashTableLen(n: u32) usize {
        if (n == 0) return 0;
        var cap: usize = 16;
        const target = @as(usize, n) * 2;
        while (cap < target) cap <<= 1;
        return cap;
    }

    /// Collect all deduplicated live incoming source keys for `field` (optionally
    /// restricted to `want_source_kind` and/or `filter_targets`).
    /// Returned key slices borrow `self` (pinned by `Generation`) for CSR sources
    /// and `out_arena` for post-checkpoint RAM-only sources.
    pub fn collectIncomingSources(
        self: *const DenseReverse,
        relations: *const Relations,
        entities: *const Entities,
        field: []const u8,
        want_source_kind: ?[]const u8,
        filter_targets: ?[]const []const u8,
        scratch: A,
        out_arena: A,
    ) ![]const []const u8 {
        const res = try self.collectIncomingSourcesPartitioned(relations, entities, field, want_source_kind, filter_targets, &.{}, scratch, out_arena);
        return res.keys;
    }

    /// Collect all deduplicated live incoming source keys, optionally bucketed
    /// into contiguous root-shard ranges using precomputed `CoreGraph.source_tokens`
    /// (zero per-query SHA-256 hashing on flushed CSR sources).
    pub fn collectIncomingSourcesPartitioned(
        self: *const DenseReverse,
        relations: *const Relations,
        entities: *const Entities,
        field: []const u8,
        want_source_kind: ?[]const u8,
        filter_targets: ?[]const []const u8,
        partition_ranges: []const PartitionRange,
        scratch: A,
        out_arena: A,
    ) !PartitionedSources {
        return self.collectIncomingSourcesPartitionedWithSip(relations, entities, field, want_source_kind, filter_targets, null, partition_ranges, null, scratch, out_arena);
    }

    /// Collect deduplicated live incoming source keys with optional Sideways
    /// Information Passing (`sip_filter`) pruning BEFORE decoding FSST keys or
    /// materializing wire slices.
    pub fn collectIncomingSourcesPartitionedWithSip(
        self: *const DenseReverse,
        relations: *const Relations,
        entities: *const Entities,
        field: []const u8,
        want_source_kind: ?[]const u8,
        filter_targets: ?[]const []const u8,
        sip: ?*const sip_mod.SipFilter,
        partition_ranges: []const PartitionRange,
        exclude_source: ?SourceExclude,
        scratch: A,
        out_arena: A,
    ) !PartitionedSources {
        return self.collectIncomingSourcesFilteredWithSip(
            relations,
            entities,
            field,
            want_source_kind,
            if (filter_targets) |ft| .{ .keys = ft } else .none,
            sip,
            partition_ranges,
            exclude_source,
            scratch,
            out_arena,
        );
    }

    /// Collect deduplicated live incoming source keys using either raw string
    /// target filters or zero-FSST-decode `StableKeyId(u64)` target filters,
    /// with optional SIP pruning and kind-scoped `exclude_source` filtering.
    /// Builds a target-liveness bitset patched with RAM entity deltas scoped to `core.target_kind`.
    fn resolveTargetLiveBitset(
        self: *const DenseReverse,
        entities: *const Entities,
        scratch: A,
    ) ![]const u64 {
        const core = self.core;
        if (!(self.disk_backed and entities.keys.ram_len != 0 and core.num_targets != 0)) {
            return self.base_target_live;
        }
        const patched = try scratch.dupe(u64, self.base_target_live);
        var prefix_buf: [blk.max_prefix_key_bytes + 4]u8 = undefined;
        const prefix: []const u8 = if (core.target_kind.len <= blk.max_prefix_key_bytes) blk_p: {
            std.mem.writeInt(u32, prefix_buf[0..4], @intCast(core.target_kind.len), .little);
            @memcpy(prefix_buf[4..][0..core.target_kind.len], core.target_kind);
            break :blk_p prefix_buf[0 .. 4 + core.target_kind.len];
        } else "";
        var it = entities.keys.ramIterator(prefix);
        while (try it.next()) |entry| {
            if (prefix.len != 0 and !std.mem.startsWith(u8, entry.key, prefix)) break;
            var r = codec.Reader{ .bytes = entry.key };
            const kind = try r.blob();
            if (!std.mem.eql(u8, kind, core.target_kind)) continue;
            const key = try r.blob();
            try r.end();
            const tid = (try core.lookupTarget(key)) orelse continue;
            if (entry.value.len >= 1 and entry.value[0] == 1) {
                bitSet(patched, tid);
            } else {
                bitClear(patched, tid);
            }
        }
        return patched;
    }

    /// Builds a source-liveness bitset for base CSR edges when sources were retired in RAM.
    fn resolveSourceLiveBitset(
        self: *const DenseReverse,
        relations: *const Relations,
        scratch: A,
    ) !?[]const u64 {
        const core = self.core;
        if (!(self.disk_backed and relations.has_retired_sources and relations.sources.ram_len != 0 and core.num_sources != 0)) {
            return null;
        }
        const words = try scratch.alloc(u64, bitWords(core.num_sources));
        @memset(words, ~@as(u64, 0));
        var it = relations.sources.ramIterator("");
        while (try it.next()) |entry| {
            var r = codec.Reader{ .bytes = entry.key };
            const kind = try r.blob();
            const key = try r.blob();
            try r.end();
            const sk_idx = core.lookupSourceKind(kind) orelse continue;
            const sid = (try core.lookupSource(sk_idx, key)) orelse continue;
            if (entry.value.len < source_value_bytes) return error.CorruptReadImage;
            if (entry.value[0] != 1 or readSourceEpoch(entry.value) != core.base_source_epoch[sid]) {
                bitClear(words, sid);
            }
        }
        return words;
    }

    pub fn collectIncomingSourcesFilteredWithSip(
        self: *const DenseReverse,
        relations: *const Relations,
        entities: *const Entities,
        field: []const u8,
        want_source_kind: ?[]const u8,
        target_filter: TargetFilter,
        sip: ?*const sip_mod.SipFilter,
        partition_ranges: []const PartitionRange,
        exclude_source: ?SourceExclude,
        scratch: A,
        out_arena: A,
    ) !PartitionedSources {
        const core = self.core;
        const want_kind_idx: ?u16 = if (want_source_kind) |wk| core.lookupSourceKind(wk) else null;
        const fidx = core.findFieldIndex(field);

        // 1. Target liveness bitset (zero-copy when no RAM entity deltas).
        const target_live = try self.resolveTargetLiveBitset(entities, scratch);

        // 2. Source liveness bitset for base CSR edges (only needed when sources retired in RAM).
        const source_live = try self.resolveSourceLiveBitset(relations, scratch);

        const seen_sources = try scratch.alloc(u64, bitWords(core.num_sources));
        @memset(seen_sources, 0);

        // 3. Delta overlay: prepended tiny disk delta maps (suffix-reused CoreGraph)
        //    plus live RAM reverse entries (`reverse.ram_len > 0`).
        var suppressed: std.AutoHashMapUnmanaged(u64, void) = .empty;
        var extra_dedup: KindKeySet = .empty;
        var extra_keys: std.ArrayList([]const u8) = .empty;
        var extra_tokens: std.ArrayList(u64) = .empty;

        const delta_disk_count: usize = self.deltaMapCount(relations) orelse 0;
        var target_filter_set: ?std.StringHashMapUnmanaged(void) = null;
        var target_id_filter_set: ?std.AutoHashMapUnmanaged(u64, void) = null;
        if (self.disk_backed and (delta_disk_count != 0 or relations.reverse.ram_len != 0)) {
            switch (target_filter) {
                .none => {},
                .keys => |targets| {
                    var set: std.StringHashMapUnmanaged(void) = .empty;
                    try set.ensureTotalCapacity(scratch, @intCast(@min(targets.len, std.math.maxInt(u32))));
                    for (targets) |tk| try set.put(scratch, tk, {});
                    target_filter_set = set;
                },
                .stable_ids => |tids| {
                    var set: std.AutoHashMapUnmanaged(u64, void) = .empty;
                    try set.ensureTotalCapacity(scratch, @intCast(@min(tids.len, std.math.maxInt(u32))));
                    for (tids) |id| try set.put(scratch, id, {});
                    target_id_filter_set = set;
                },
            }
            var prefix_w = codec.Writer{ .allocator = scratch };
            try prefix_w.blob(field);
            const field_blob_len = prefix_w.bytes.items.len;
            try prefix_w.blob(core.target_kind);
            const prefix = prefix_w.bytes.items;

            var entities_search = RunMap.Search.init(entities.keys);
            defer entities_search.deinit();
            var sources_search = RunMap.Search.init(relations.sources);
            defer sources_search.deinit();
            var last_tkey_buf: [blk.max_prefix_key_bytes]u8 = undefined;
            var last_tkey_len: usize = 0;
            var has_last_tkey = false;
            var last_tkey_live = false;

            const Overlay = struct {
                fn handle(
                    entry: blk.Entry,
                    prefix_arg: []const u8,
                    field_blob_len_arg: usize,
                    core_arg: *const CoreGraph,
                    target_live_arg: []const u64,
                    want_source_kind_arg: ?[]const u8,
                    exclude_source_arg: ?SourceExclude,
                    target_filter_arg: *?std.StringHashMapUnmanaged(void),
                    target_id_filter_arg: *?std.AutoHashMapUnmanaged(u64, void),
                    has_retired_sources_arg: bool,
                    entities_search_arg: *RunMap.Search,
                    sources_search_arg: *RunMap.Search,
                    last_tkey_buf_arg: *[blk.max_prefix_key_bytes]u8,
                    last_tkey_len_arg: *usize,
                    has_last_tkey_arg: *bool,
                    last_tkey_live_arg: *bool,
                    suppressed_arg: *std.AutoHashMapUnmanaged(u64, void),
                    seen_sources_arg: []u64,
                    extra_dedup_arg: *KindKeySet,
                    extra_keys_arg: *std.ArrayList([]const u8),
                    extra_tokens_arg: *std.ArrayList(u64),
                    sip_arg: ?*const sip_mod.SipFilter,
                    need_tokens: bool,
                    scratch_arg: A,
                    out_arena_arg: A,
                ) !void {
                    if (entry.value.len != 1) return error.CorruptReadImage;
                    var r = codec.Reader{ .bytes = entry.key[prefix_arg.len..] };
                    const tkey = try r.blob();
                    const target_end = prefix_arg.len + r.at;
                    const source_start = target_end;
                    const skind = try r.blob();
                    const skey = try r.blob();
                    const source_end = prefix_arg.len + r.at;
                    const epoch_bytes = try r.take(8);
                    try r.end();
                    const edge_epoch = std.mem.readInt(u64, epoch_bytes[0..8], .big);

                    if (entry.value[0] == 0) {
                        if (try core_arg.lookupTarget(tkey)) |tid| {
                            if (core_arg.lookupSourceKind(skind)) |sk_idx| {
                                if (try core_arg.lookupSource(sk_idx, skey)) |sid| {
                                    if (edge_epoch == core_arg.base_source_epoch[sid]) {
                                        try suppressed_arg.put(scratch_arg, (@as(u64, tid) << 32) | sid, {});
                                    }
                                }
                            }
                        }
                        return;
                    }

                    if (want_source_kind_arg) |wk| if (!std.mem.eql(u8, skind, wk)) return;
                    if (exclude_source_arg) |ex| if (ex.excludes(skind, skey)) return;
                    if (target_filter_arg.*) |*set| if (!set.contains(tkey)) return;
                    if (target_id_filter_arg.*) |*id_set| {
                        if (!id_set.contains(key_dict.stableKeyId(core_arg.target_kind, tkey))) return;
                    }

                    // Reverse keys are sorted by `(field, target_kind, target_key, ...)`,
                    // so the same target repeats consecutively. Check O(1) `target_live`
                    // first and cache the last target decision.
                    const target_is_live: bool = if (has_last_tkey_arg.* and std.mem.eql(u8, tkey, last_tkey_buf_arg[0..last_tkey_len_arg.*]))
                        last_tkey_live_arg.*
                    else blk_live: {
                        const live = if (try core_arg.lookupTarget(tkey)) |tid|
                            bitGet(target_live_arg, tid)
                        else blk_ent: {
                            const target_entity = entry.key[field_blob_len_arg..target_end];
                            const raw_anchor = try entities_search_arg.get(target_entity);
                            break :blk_ent raw_anchor != null and raw_anchor.?.len >= 1 and raw_anchor.?[0] == 1;
                        };
                        if (tkey.len <= last_tkey_buf_arg.len) {
                            @memcpy(last_tkey_buf_arg[0..tkey.len], tkey);
                            last_tkey_len_arg.* = tkey.len;
                            has_last_tkey_arg.* = true;
                            last_tkey_live_arg.* = live;
                        } else {
                            has_last_tkey_arg.* = false;
                        }
                        break :blk_live live;
                    };
                    if (!target_is_live) return;

                    if (has_retired_sources_arg) {
                        const source_entity = entry.key[source_start..source_end];
                        const src = try sources_search_arg.get(source_entity) orelse return;
                        if (src.len < source_value_bytes or src[0] != 1 or readSourceEpoch(src) != edge_epoch) return;
                    }

                    if (core_arg.lookupSourceKind(skind)) |sk_idx| {
                        if (try core_arg.lookupSource(sk_idx, skey)) |sid| {
                            if (sip_arg) |f| if (!f.contains(core_arg.source_stable_ids[sid])) return;
                            bitSet(seen_sources_arg, sid);
                            return;
                        }
                    }
                    if (sip_arg) |f| if (!f.contains(key_dict.stableKeyId(skind, skey))) return;
                    if (!extra_dedup_arg.contains(.{ .kind = skind, .key = skey })) {
                        const owned = try out_arena_arg.dupe(u8, skey);
                        const owned_kind = if (want_source_kind_arg) |wk| wk else try scratch_arg.dupe(u8, skind);
                        try extra_dedup_arg.put(scratch_arg, .{ .kind = owned_kind, .key = owned }, {});
                        try extra_keys_arg.append(out_arena_arg, owned);
                        if (need_tokens) {
                            const digest = try ids.entityDigest(.{ .kind = skind, .key = skey });
                            try extra_tokens_arg.append(scratch_arg, std.mem.readInt(u64, digest[0..8], .big));
                        }
                    }
                }
            };

            const need_tokens = partition_ranges.len != 0;
            if (delta_disk_count != 0) {
                for (relations.reverse.disk_runs.?.maps[0..delta_disk_count]) |m| {
                    var dit = m.iterator(prefix);
                    defer dit.deinit();
                    while (try dit.next()) |entry| {
                        if (!std.mem.startsWith(u8, entry.key, prefix)) break;
                        try Overlay.handle(entry, prefix, field_blob_len, core, target_live, want_source_kind, exclude_source, &target_filter_set, &target_id_filter_set, relations.has_retired_sources, &entities_search, &sources_search, &last_tkey_buf, &last_tkey_len, &has_last_tkey, &last_tkey_live, &suppressed, seen_sources, &extra_dedup, &extra_keys, &extra_tokens, sip, need_tokens, scratch, out_arena);
                    }
                }
            }
            if (relations.reverse.ram_len != 0) {
                var it = relations.reverse.ramIterator(prefix);
                defer it.deinit();
                while (try it.next()) |entry| {
                    if (!std.mem.startsWith(u8, entry.key, prefix)) break;
                    try Overlay.handle(entry, prefix, field_blob_len, core, target_live, want_source_kind, exclude_source, &target_filter_set, &target_id_filter_set, relations.has_retired_sources, &entities_search, &sources_search, &last_tkey_buf, &last_tkey_len, &has_last_tkey, &last_tkey_live, &suppressed, seen_sources, &extra_dedup, &extra_keys, &extra_tokens, sip, need_tokens, scratch, out_arena);
                }
            }
        }

        // 4. O(1) precomputed bitset sweep for unconditional base queries, or
        //    L1-bitset CSR scan when target filters or RAM deltas apply.
        const has_suppressed = suppressed.count() != 0;
        const can_scan_csr = fidx != null and (want_source_kind == null or want_kind_idx != null);
        if (can_scan_csr) {
            const fi = fidx.?;
            const csr = &core.fields[fi];
            if (target_filter == .none and target_live.ptr == self.base_target_live.ptr and source_live == null and !has_suppressed) {
                const pre = self.base_field_live_sources[fi];
                if (want_kind_idx) |wk| {
                    const km = self.source_kind_masks[wk];
                    for (seen_sources, pre, km) |*dst, p, m| dst.* |= (p & m);
                } else {
                    for (seen_sources, pre) |*dst, p| dst.* |= p;
                }
                try execution.charge(@max(@as(usize, 1), seen_sources.len));
            } else {
                var pending_charge: usize = 0;
                switch (target_filter) {
                    .keys => |targets| {
                        for (targets) |tkey| {
                            const tid = (try core.lookupTarget(tkey)) orelse continue;
                            if (!bitGet(target_live, tid)) continue;
                            const start = csr.offsets[tid];
                            const end = csr.offsets[tid + 1];
                            if (start == end) continue;
                            pending_charge += (end - start);
                            if (pending_charge >= 256) {
                                try execution.charge(pending_charge);
                                pending_charge = 0;
                            }
                            for (csr.edges[start..end]) |sid| {
                                if (bitGet(seen_sources, sid)) continue;
                                if (want_kind_idx) |wk| if (core.source_kind_idx[sid] != wk) continue;
                                if (source_live) |sl| if (!bitGet(sl, sid)) continue;
                                if (has_suppressed and suppressed.contains((@as(u64, tid) << 32) | sid)) continue;
                                bitSet(seen_sources, sid);
                            }
                        }
                    },
                    .stable_ids => |tids| {
                        if (tids.len * 4 >= core.num_targets and core.num_targets >= 256) {
                            const target_mask = try scratch.alloc(u64, bitWords(core.num_targets));
                            @memset(target_mask, 0);
                            for (tids) |target_stable_id| {
                                const tid = core.lookupTargetByStableId(target_stable_id) orelse continue;
                                if (bitGet(target_live, tid)) bitSet(target_mask, tid);
                            }
                            for (target_mask, 0..) |word_init, wi| {
                                var word = word_init;
                                const base_tid: u32 = @intCast(wi << 6);
                                while (word != 0) {
                                    const tz: u32 = @intCast(@ctz(word));
                                    const tid = base_tid + tz;
                                    word &= word - 1;
                                    const start = csr.offsets[tid];
                                    const end = csr.offsets[tid + 1];
                                    if (start == end) continue;
                                    pending_charge += (end - start);
                                    if (pending_charge >= 256) {
                                        try execution.charge(pending_charge);
                                        pending_charge = 0;
                                    }
                                    for (csr.edges[start..end]) |sid| {
                                        if (bitGet(seen_sources, sid)) continue;
                                        if (want_kind_idx) |wk| if (core.source_kind_idx[sid] != wk) continue;
                                        if (source_live) |sl| if (!bitGet(sl, sid)) continue;
                                        if (has_suppressed and suppressed.contains((@as(u64, tid) << 32) | sid)) continue;
                                        bitSet(seen_sources, sid);
                                    }
                                }
                            }
                        } else {
                            for (tids) |target_stable_id| {
                                const tid = core.lookupTargetByStableId(target_stable_id) orelse continue;
                                if (!bitGet(target_live, tid)) continue;
                                const start = csr.offsets[tid];
                                const end = csr.offsets[tid + 1];
                                if (start == end) continue;
                                pending_charge += (end - start);
                                if (pending_charge >= 256) {
                                    try execution.charge(pending_charge);
                                    pending_charge = 0;
                                }
                                for (csr.edges[start..end]) |sid| {
                                    if (bitGet(seen_sources, sid)) continue;
                                    if (want_kind_idx) |wk| if (core.source_kind_idx[sid] != wk) continue;
                                    if (source_live) |sl| if (!bitGet(sl, sid)) continue;
                                    if (has_suppressed and suppressed.contains((@as(u64, tid) << 32) | sid)) continue;
                                    bitSet(seen_sources, sid);
                                }
                            }
                        }
                    },
                    .none => {
                        for (0..core.num_targets) |tid_usize| {
                            const tid: u32 = @intCast(tid_usize);
                            if (!bitGet(target_live, tid_usize)) continue;
                            const start = csr.offsets[tid_usize];
                            const end = csr.offsets[tid_usize + 1];
                            if (start == end) continue;
                            pending_charge += (end - start);
                            if (pending_charge >= 256) {
                                try execution.charge(pending_charge);
                                pending_charge = 0;
                            }
                            for (csr.edges[start..end]) |sid| {
                                if (bitGet(seen_sources, sid)) continue;
                                if (want_kind_idx) |wk| if (core.source_kind_idx[sid] != wk) continue;
                                if (source_live) |sl| if (!bitGet(sl, sid)) continue;
                                if (has_suppressed and suppressed.contains((@as(u64, tid) << 32) | sid)) continue;
                                bitSet(seen_sources, sid);
                            }
                        }
                    },
                }
                if (pending_charge != 0) try execution.charge(pending_charge);
            }
        }

        // 5. Optional SIP filter pruning on `seen_sources` bitset BEFORE decoding FSST keys!
        if (sip) |f| {
            for (seen_sources, 0..) |*word_ptr, wi| {
                var word = word_ptr.*;
                if (word == 0) continue;
                var kept: u64 = 0;
                const base_sid: u32 = @intCast(wi << 6);
                while (word != 0) {
                    const tz: u6 = @intCast(@ctz(word));
                    const sid = base_sid + @as(u32, tz);
                    if (f.contains(core.source_stable_ids[sid])) {
                        kept |= (@as(u64, 1) << tz);
                    }
                    word &= word - 1;
                }
                word_ptr.* = kept;
            }
        }

        // 5b. Exclude kind-scoped expired sources directly on `seen_sources` in O(|expired|),
        //     never dropping live sources from other kinds sharing the same key string (`ZS-366`).
        if (exclude_source) |ex| {
            if (core.lookupSourceKind(ex.kind)) |ex_kidx| {
                var ex_it = ex.keys.keyIterator();
                while (ex_it.next()) |ek| {
                    if (try core.lookupSource(ex_kidx, ek.*)) |sid| {
                        bitClear(seen_sources, sid);
                    }
                }
            }
        }

        // 6. Sweep `seen_sources` bitset with @ctz (zero-copy when raw, fast FSST decode when compressed).
        var decode_buf: [512]u8 = undefined;
        if (partition_ranges.len != 0) {
            const R = partition_ranges.len;
            const counts = try scratch.alloc(usize, R);
            @memset(counts, 0);
            const findBucket = struct {
                inline fn run(ranges: []const PartitionRange, token: u64) ?usize {
                    for (ranges, 0..) |rng, bi| {
                        if (rng.first <= token and token <= rng.last) return bi;
                    }
                    return null;
                }
            }.run;

            // Pass 1: count matches per root-shard bucket via precomputed `source_tokens`.
            for (seen_sources, 0..) |word_init, wi| {
                var word = word_init;
                const base_sid: u32 = @intCast(wi << 6);
                while (word != 0) {
                    const tz: u32 = @intCast(@ctz(word));
                    const sid = base_sid + tz;
                    if (findBucket(partition_ranges, core.source_tokens[sid])) |bi| counts[bi] += 1;
                    word &= word - 1;
                }
            }
            for (extra_tokens.items) |tok| {
                if (findBucket(partition_ranges, tok)) |bi| counts[bi] += 1;
            }

            const cursors = try scratch.alloc(usize, R);
            const bucket_ends = try out_arena.alloc(u64, R);
            var acc: usize = 0;
            for (0..R) |bi| {
                cursors[bi] = acc;
                acc += counts[bi];
                bucket_ends[bi] = acc;
            }

            // Pass 2: scatter keys directly into contiguous per-shard buckets.
            const result = try out_arena.alloc([]const u8, acc);
            for (seen_sources, 0..) |word_init, wi| {
                var word = word_init;
                const base_sid: u32 = @intCast(wi << 6);
                while (word != 0) {
                    const tz: u32 = @intCast(@ctz(word));
                    const sid = base_sid + tz;
                    if (findBucket(partition_ranges, core.source_tokens[sid])) |bi| {
                        result[cursors[bi]] = try core.emitSourceKey(sid, out_arena, &decode_buf);
                        cursors[bi] += 1;
                    }
                    word &= word - 1;
                }
            }
            for (extra_keys.items, extra_tokens.items) |k, tok| {
                if (findBucket(partition_ranges, tok)) |bi| {
                    result[cursors[bi]] = k;
                    cursors[bi] += 1;
                }
            }
            return .{ .keys = result, .bucket_ends = bucket_ends };
        }

        var base_count: usize = 0;
        for (seen_sources) |w| base_count += @popCount(w);

        const total = base_count + extra_keys.items.len;
        const result = try out_arena.alloc([]const u8, total);
        var out_i: usize = 0;
        for (seen_sources, 0..) |word_init, wi| {
            var word = word_init;
            const base_sid: u32 = @intCast(wi << 6);
            while (word != 0) {
                const tz: u32 = @intCast(@ctz(word));
                const sid = base_sid + tz;
                result[out_i] = try core.emitSourceKey(sid, out_arena, &decode_buf);
                out_i += 1;
                word &= word - 1;
            }
        }
        @memcpy(result[out_i..][0..extra_keys.items.len], extra_keys.items);
        return .{ .keys = result, .bucket_ends = &.{} };
    }

    /// Zero-string, zero-FSST-decode, zero-SHA-256 multi-hop reverse CSR expansion
    /// in `StableKeyId(u64)` space. Preserves full RAM/delta overlay exactness
    /// (tombstones, retired source epochs, dangling targets, delete-recreate reconnect).
    /// Returns deduplicated `u64` IDs (flat or partitioned by precomputed `source_tokens`).
    pub fn collectLiveIncomingStableIds(
        self: *const DenseReverse,
        relations: *const Relations,
        entities: *const Entities,
        field: []const u8,
        want_source_kind: ?[]const u8,
        filter_target_ids: ?[]const u64,
        filter_source_ids: ?*const std.AutoHashMapUnmanaged(u64, void),
        partition_ranges: []const PartitionRange,
        scratch: A,
        out_arena: A,
    ) !PartitionedStableIds {
        return self.collectLiveIncomingStableIdsWithSip(
            relations,
            entities,
            field,
            want_source_kind,
            filter_target_ids,
            filter_source_ids,
            null,
            partition_ranges,
            scratch,
            out_arena,
        );
    }

    pub fn collectLiveIncomingStableIdsWithSip(
        self: *const DenseReverse,
        relations: *const Relations,
        entities: *const Entities,
        field: []const u8,
        want_source_kind: ?[]const u8,
        filter_target_ids: ?[]const u64,
        filter_source_ids: ?*const std.AutoHashMapUnmanaged(u64, void),
        sip: ?*const sip_mod.SipFilter,
        partition_ranges: []const PartitionRange,
        scratch: A,
        out_arena: A,
    ) !PartitionedStableIds {
        const core = self.core;
        const fidx = core.findFieldIndex(field);
        const want_kind_idx: ?u16 = if (want_source_kind) |wk| core.lookupSourceKind(wk) else null;

        // 1. Target liveness bitset (O(1) base bitset or RAM overlay patch).
        const target_live = try self.resolveTargetLiveBitset(entities, scratch);

        // 2. Source liveness bitset for base CSR edges when sources retired in RAM.
        const source_live = try self.resolveSourceLiveBitset(relations, scratch);

        const seen_sources = try scratch.alloc(u64, bitWords(core.num_sources));
        @memset(seen_sources, 0);

        // 3. Delta overlay (tiny prepended disk delta maps + live RAM reverse entries).
        var suppressed: std.AutoHashMapUnmanaged(u64, void) = .empty;
        var extra_dedup: std.AutoHashMapUnmanaged(u64, void) = .empty;
        var extra_ids: std.ArrayList(u64) = .empty;
        var extra_tokens: std.ArrayList(u64) = .empty;

        const delta_disk_count: usize = self.deltaMapCount(relations) orelse 0;
        var target_id_filter: ?std.AutoHashMapUnmanaged(u64, void) = null;
        if (self.disk_backed and (delta_disk_count != 0 or relations.reverse.ram_len != 0)) {
            if (filter_target_ids) |tids| {
                var set: std.AutoHashMapUnmanaged(u64, void) = .empty;
                try set.ensureTotalCapacity(scratch, @intCast(@min(tids.len, std.math.maxInt(u32))));
                for (tids) |id| try set.put(scratch, id, {});
                target_id_filter = set;
            }
            var prefix_w = codec.Writer{ .allocator = scratch };
            try prefix_w.blob(field);
            const field_blob_len = prefix_w.bytes.items.len;
            try prefix_w.blob(core.target_kind);
            const prefix = prefix_w.bytes.items;

            var entities_search = RunMap.Search.init(entities.keys);
            defer entities_search.deinit();
            var sources_search = RunMap.Search.init(relations.sources);
            defer sources_search.deinit();
            var last_tkey_buf: [blk.max_prefix_key_bytes]u8 = undefined;
            var last_tkey_len: usize = 0;
            var has_last_tkey = false;
            var last_tkey_live = false;

            const Overlay = struct {
                fn handle(
                    entry: blk.Entry,
                    prefix_arg: []const u8,
                    field_blob_len_arg: usize,
                    core_arg: *const CoreGraph,
                    target_live_arg: []const u64,
                    want_source_kind_arg: ?[]const u8,
                    target_filter_arg: *?std.AutoHashMapUnmanaged(u64, void),
                    source_filter_arg: ?*const std.AutoHashMapUnmanaged(u64, void),
                    sip_arg: ?*const sip_mod.SipFilter,
                    has_retired_sources_arg: bool,
                    entities_search_arg: *RunMap.Search,
                    sources_search_arg: *RunMap.Search,
                    last_tkey_buf_arg: *[blk.max_prefix_key_bytes]u8,
                    last_tkey_len_arg: *usize,
                    has_last_tkey_arg: *bool,
                    last_tkey_live_arg: *bool,
                    suppressed_arg: *std.AutoHashMapUnmanaged(u64, void),
                    seen_sources_arg: []u64,
                    extra_dedup_arg: *std.AutoHashMapUnmanaged(u64, void),
                    extra_ids_arg: *std.ArrayList(u64),
                    extra_tokens_arg: *std.ArrayList(u64),
                    need_tokens: bool,
                    scratch_arg: A,
                ) !void {
                    if (entry.value.len != 1) return error.CorruptReadImage;
                    var r = codec.Reader{ .bytes = entry.key[prefix_arg.len..] };
                    const tkey = try r.blob();
                    const target_end = prefix_arg.len + r.at;
                    const source_start = target_end;
                    const skind = try r.blob();
                    const skey = try r.blob();
                    const source_end = prefix_arg.len + r.at;
                    const epoch_bytes = try r.take(8);
                    try r.end();
                    const edge_epoch = std.mem.readInt(u64, epoch_bytes[0..8], .big);

                    if (entry.value[0] == 0) {
                        if (try core_arg.lookupTarget(tkey)) |tid| {
                            if (core_arg.lookupSourceKind(skind)) |sk_idx| {
                                if (try core_arg.lookupSource(sk_idx, skey)) |sid| {
                                    if (edge_epoch == core_arg.base_source_epoch[sid]) {
                                        try suppressed_arg.put(scratch_arg, (@as(u64, tid) << 32) | sid, {});
                                    }
                                }
                            }
                        }
                        return;
                    }

                    if (want_source_kind_arg) |wk| if (!std.mem.eql(u8, skind, wk)) return;
                    if (target_filter_arg.*) |*set| {
                        const tid_stable = key_dict.stableKeyId(core_arg.target_kind, tkey);
                        if (!set.contains(tid_stable)) return;
                    }

                    const target_is_live: bool = if (has_last_tkey_arg.* and std.mem.eql(u8, tkey, last_tkey_buf_arg[0..last_tkey_len_arg.*]))
                        last_tkey_live_arg.*
                    else blk_live: {
                        const live = if (try core_arg.lookupTarget(tkey)) |tid|
                            bitGet(target_live_arg, tid)
                        else blk_ent: {
                            const target_entity = entry.key[field_blob_len_arg..target_end];
                            const raw_anchor = try entities_search_arg.get(target_entity);
                            break :blk_ent raw_anchor != null and raw_anchor.?.len >= 1 and raw_anchor.?[0] == 1;
                        };
                        if (tkey.len <= last_tkey_buf_arg.len) {
                            @memcpy(last_tkey_buf_arg[0..tkey.len], tkey);
                            last_tkey_len_arg.* = tkey.len;
                            has_last_tkey_arg.* = true;
                            last_tkey_live_arg.* = live;
                        } else {
                            has_last_tkey_arg.* = false;
                        }
                        break :blk_live live;
                    };
                    if (!target_is_live) return;

                    if (has_retired_sources_arg) {
                        const source_entity = entry.key[source_start..source_end];
                        const src = try sources_search_arg.get(source_entity) orelse return;
                        if (src.len < source_value_bytes or src[0] != 1 or readSourceEpoch(src) != edge_epoch) return;
                    }

                    if (core_arg.lookupSourceKind(skind)) |sk_idx| {
                        if (try core_arg.lookupSource(sk_idx, skey)) |sid| {
                            const s_stid = core_arg.source_stable_ids[sid];
                            if (source_filter_arg) |sf| if (!sf.contains(s_stid)) return;
                            if (sip_arg) |f| if (!f.contains(s_stid)) return;
                            bitSet(seen_sources_arg, sid);
                            return;
                        }
                    }
                    const stable_id = key_dict.stableKeyId(skind, skey);
                    if (source_filter_arg) |sf| if (!sf.contains(stable_id)) return;
                    if (sip_arg) |f| if (!f.contains(stable_id)) return;
                    if (!extra_dedup_arg.contains(stable_id)) {
                        try extra_dedup_arg.put(scratch_arg, stable_id, {});
                        try extra_ids_arg.append(scratch_arg, stable_id);
                        if (need_tokens) {
                            const digest = try ids.entityDigest(.{ .kind = skind, .key = skey });
                            try extra_tokens_arg.append(scratch_arg, std.mem.readInt(u64, digest[0..8], .big));
                        }
                    }
                }
            };

            const single_full_range = partition_ranges.len == 1 and
                partition_ranges[0].first == 0 and
                partition_ranges[0].last == std.math.maxInt(u64);
            const need_tokens = partition_ranges.len != 0 and !single_full_range;
            if (delta_disk_count != 0) {
                for (relations.reverse.disk_runs.?.maps[0..delta_disk_count]) |m| {
                    var dit = m.iterator(prefix);
                    defer dit.deinit();
                    while (try dit.next()) |entry| {
                        if (!std.mem.startsWith(u8, entry.key, prefix)) break;
                        try Overlay.handle(entry, prefix, field_blob_len, core, target_live, want_source_kind, &target_id_filter, filter_source_ids, sip, relations.has_retired_sources, &entities_search, &sources_search, &last_tkey_buf, &last_tkey_len, &has_last_tkey, &last_tkey_live, &suppressed, seen_sources, &extra_dedup, &extra_ids, &extra_tokens, need_tokens, scratch);
                    }
                }
            }
            if (relations.reverse.ram_len != 0) {
                var it = relations.reverse.ramIterator(prefix);
                defer it.deinit();
                while (try it.next()) |entry| {
                    if (!std.mem.startsWith(u8, entry.key, prefix)) break;
                    try Overlay.handle(entry, prefix, field_blob_len, core, target_live, want_source_kind, &target_id_filter, filter_source_ids, sip, relations.has_retired_sources, &entities_search, &sources_search, &last_tkey_buf, &last_tkey_len, &has_last_tkey, &last_tkey_live, &suppressed, seen_sources, &extra_dedup, &extra_ids, &extra_tokens, need_tokens, scratch);
                }
            }
        }

        // 4. L1-bitset CSR scan using O(1) `lookupTargetByStableId` (zero FSST decode!).
        const has_suppressed = suppressed.count() != 0;
        const can_scan_csr = fidx != null and (want_source_kind == null or want_kind_idx != null);
        if (can_scan_csr) {
            const fi = fidx.?;
            const csr = &core.fields[fi];
            if (filter_target_ids == null and target_live.ptr == self.base_target_live.ptr and source_live == null and !has_suppressed) {
                const pre = self.base_field_live_sources[fi];
                if (want_kind_idx) |wk| {
                    const km = self.source_kind_masks[wk];
                    for (seen_sources, pre, km) |*dst, p, m| dst.* |= (p & m);
                } else {
                    for (seen_sources, pre) |*dst, p| dst.* |= p;
                }
                try execution.charge(@max(@as(usize, 1), seen_sources.len));
            } else {
                var pending_charge: usize = 0;
                if (filter_target_ids) |tids| {
                    if (tids.len * 4 >= core.num_targets and core.num_targets >= 256) {
                        // Dense target filter: mark a tiny L1 target bitset and scan
                        // `tid = 0..num_targets` sequentially so `csr.edges` streams
                        // in contiguous memory order instead of random cache-missing jumps!
                        const target_mask = try scratch.alloc(u64, bitWords(core.num_targets));
                        @memset(target_mask, 0);
                        for (tids) |target_stable_id| {
                            const tid = core.lookupTargetByStableId(target_stable_id) orelse continue;
                            if (bitGet(target_live, tid)) bitSet(target_mask, tid);
                        }
                        for (target_mask, 0..) |word_init, wi| {
                            var word = word_init;
                            const base_tid: u32 = @intCast(wi << 6);
                            while (word != 0) {
                                const tz: u32 = @intCast(@ctz(word));
                                const tid = base_tid + tz;
                                word &= word - 1;
                                const start = csr.offsets[tid];
                                const end = csr.offsets[tid + 1];
                                if (start == end) continue;
                                pending_charge += (end - start);
                                if (pending_charge >= 256) {
                                    try execution.charge(pending_charge);
                                    pending_charge = 0;
                                }
                                for (csr.edges[start..end]) |sid| {
                                    if (bitGet(seen_sources, sid)) continue;
                                    if (want_kind_idx) |wk| if (core.source_kind_idx[sid] != wk) continue;
                                    if (source_live) |sl| if (!bitGet(sl, sid)) continue;
                                    if (has_suppressed and suppressed.contains((@as(u64, tid) << 32) | sid)) continue;
                                    bitSet(seen_sources, sid);
                                }
                            }
                        }
                    } else {
                        for (tids) |target_stable_id| {
                            const tid = core.lookupTargetByStableId(target_stable_id) orelse continue;
                            if (!bitGet(target_live, tid)) continue;
                            const start = csr.offsets[tid];
                            const end = csr.offsets[tid + 1];
                            if (start == end) continue;
                            pending_charge += (end - start);
                            if (pending_charge >= 256) {
                                try execution.charge(pending_charge);
                                pending_charge = 0;
                            }
                            for (csr.edges[start..end]) |sid| {
                                if (bitGet(seen_sources, sid)) continue;
                                if (want_kind_idx) |wk| if (core.source_kind_idx[sid] != wk) continue;
                                if (source_live) |sl| if (!bitGet(sl, sid)) continue;
                                if (has_suppressed and suppressed.contains((@as(u64, tid) << 32) | sid)) continue;
                                bitSet(seen_sources, sid);
                            }
                        }
                    }
                } else {
                    for (0..core.num_targets) |tid_usize| {
                        const tid: u32 = @intCast(tid_usize);
                        if (!bitGet(target_live, tid_usize)) continue;
                        const start = csr.offsets[tid_usize];
                        const end = csr.offsets[tid_usize + 1];
                        if (start == end) continue;
                        pending_charge += (end - start);
                        if (pending_charge >= 256) {
                            try execution.charge(pending_charge);
                            pending_charge = 0;
                        }
                        for (csr.edges[start..end]) |sid| {
                            if (bitGet(seen_sources, sid)) continue;
                            if (want_kind_idx) |wk| if (core.source_kind_idx[sid] != wk) continue;
                            if (source_live) |sl| if (!bitGet(sl, sid)) continue;
                            if (has_suppressed and suppressed.contains((@as(u64, tid) << 32) | sid)) continue;
                            bitSet(seen_sources, sid);
                        }
                    }
                }
                if (pending_charge != 0) try execution.charge(pending_charge);
            }
        }

        // 5. Optional early source-ID filter + SIP filter pruning.
        if (filter_source_ids != null or sip != null) {
            for (seen_sources, 0..) |*word_ptr, wi| {
                var word = word_ptr.*;
                if (word == 0) continue;
                var kept: u64 = 0;
                const base_sid: u32 = @intCast(wi << 6);
                while (word != 0) {
                    const tz: u6 = @intCast(@ctz(word));
                    const sid = base_sid + @as(u32, tz);
                    const stid = core.source_stable_ids[sid];
                    const keep_sf = if (filter_source_ids) |sf| sf.contains(stid) else true;
                    const keep_sip = if (sip) |f| f.contains(stid) else true;
                    if (keep_sf and keep_sip) {
                        kept |= (@as(u64, 1) << tz);
                    }
                    word &= word - 1;
                }
                word_ptr.* = kept;
            }
        }

        // 6. Emit raw `u64 StableKeyId`s directly (zero FSST decode, zero SHA-256!).
        const is_single_full_range = partition_ranges.len == 1 and
            partition_ranges[0].first == 0 and
            partition_ranges[0].last == std.math.maxInt(u64);
        if (partition_ranges.len != 0 and !is_single_full_range) {
            const R = partition_ranges.len;
            const counts = try scratch.alloc(usize, R);
            @memset(counts, 0);
            const findBucket = struct {
                inline fn run(ranges: []const PartitionRange, token: u64) ?usize {
                    for (ranges, 0..) |rng, bi| {
                        if (rng.first <= token and token <= rng.last) return bi;
                    }
                    return null;
                }
            }.run;
            for (seen_sources, 0..) |word_init, wi| {
                var word = word_init;
                const base_sid: u32 = @intCast(wi << 6);
                while (word != 0) {
                    const tz: u32 = @intCast(@ctz(word));
                    const sid = base_sid + tz;
                    if (findBucket(partition_ranges, core.source_tokens[sid])) |bi| counts[bi] += 1;
                    word &= word - 1;
                }
            }
            for (extra_tokens.items) |tok| {
                if (findBucket(partition_ranges, tok)) |bi| counts[bi] += 1;
            }
            const cursors = try scratch.alloc(usize, R);
            const bucket_ends = try out_arena.alloc(u64, R);
            var acc: usize = 0;
            for (0..R) |bi| {
                cursors[bi] = acc;
                acc += counts[bi];
                bucket_ends[bi] = acc;
            }
            const result = try out_arena.alloc(u64, acc);
            for (seen_sources, 0..) |word_init, wi| {
                var word = word_init;
                const base_sid: u32 = @intCast(wi << 6);
                while (word != 0) {
                    const tz: u32 = @intCast(@ctz(word));
                    const sid = base_sid + tz;
                    if (findBucket(partition_ranges, core.source_tokens[sid])) |bi| {
                        result[cursors[bi]] = core.source_stable_ids[sid];
                        cursors[bi] += 1;
                    }
                    word &= word - 1;
                }
            }
            for (extra_ids.items, extra_tokens.items) |id, tok| {
                if (findBucket(partition_ranges, tok)) |bi| {
                    result[cursors[bi]] = id;
                    cursors[bi] += 1;
                }
            }
            return .{ .ids = result, .bucket_ends = bucket_ends };
        }

        var base_count: usize = 0;
        for (seen_sources) |w| base_count += @popCount(w);
        const total = base_count + extra_ids.items.len;
        const result = try out_arena.alloc(u64, total);
        var out_i: usize = 0;
        for (seen_sources, 0..) |word_init, wi| {
            var word = word_init;
            const base_sid: u32 = @intCast(wi << 6);
            while (word != 0) {
                const tz: u32 = @intCast(@ctz(word));
                const sid = base_sid + tz;
                result[out_i] = core.source_stable_ids[sid];
                out_i += 1;
                word &= word - 1;
            }
        }
        @memcpy(result[out_i..][0..extra_ids.items.len], extra_ids.items);
        if (is_single_full_range) {
            const ends = try out_arena.alloc(u64, 1);
            ends[0] = total;
            return .{ .ids = result, .bucket_ends = ends };
        }
        return .{ .ids = result, .bucket_ends = &.{} };
    }

    /// Leapfrog Triejoin (WCOJ) k-way intersection over sorted CSR edge lists:
    /// returns all base live source keys that have an edge in `field` to EVERY
    /// target in `required_targets` in O(min(|E_i|) * log(max/|E_i|)) time with
    /// zero hash tables.
    pub fn intersectTargetSources(
        self: *const DenseReverse,
        field: []const u8,
        want_source_kind: ?[]const u8,
        required_targets: []const []const u8,
        scratch: A,
        out_arena: A,
    ) ![]const []const u8 {
        return self.intersectTargetSourcesWithSip(field, want_source_kind, required_targets, null, scratch, out_arena);
    }

    pub fn intersectTargetSourcesWithSip(
        self: *const DenseReverse,
        field: []const u8,
        want_source_kind: ?[]const u8,
        required_targets: []const []const u8,
        sip: ?*const sip_mod.SipFilter,
        scratch: A,
        out_arena: A,
    ) ![]const []const u8 {
        if (required_targets.len == 0) return &.{};
        const core = self.core;
        const fidx = core.findFieldIndex(field) orelse return &.{};
        const want_kind_idx: ?u16 = if (want_source_kind) |wk| core.lookupSourceKind(wk) orelse return &.{} else null;
        const csr = &core.fields[fidx];

        const Slice = struct {
            edges: []const u32,
            pos: usize = 0,
        };
        const lists = try scratch.alloc(Slice, required_targets.len);
        for (required_targets, lists) |tkey, *slot| {
            const tid = (try core.lookupTarget(tkey)) orelse return &.{};
            if (!bitGet(self.base_target_live, tid)) return &.{};
            const s = csr.offsets[tid];
            const e = csr.offsets[tid + 1];
            if (s == e) return &.{};
            slot.* = .{ .edges = csr.edges[s..e] };
        }
        // Order lists by ascending cardinality so the smallest list leads the leapfrog.
        std.mem.sort(Slice, lists, {}, struct {
            fn less(_: void, a_s: Slice, b_s: Slice) bool {
                return a_s.edges.len < b_s.edges.len;
            }
        }.less);

        var matched: std.ArrayList(u32) = .empty;
        // Standard Leapfrog seek with galloping binary search.
        var max_val: u32 = lists[0].edges[0];
        for (lists[1..]) |l| {
            if (l.edges[0] > max_val) max_val = l.edges[0];
        }
        var p: usize = 0;
        const k = lists.len;
        var pending_charge: usize = 0;
        while (true) {
            pending_charge += 1;
            if (pending_charge >= 256) {
                try execution.charge(pending_charge);
                pending_charge = 0;
            }
            // Advance list `p` to first element >= max_val via exponential galloping.
            const cur = &lists[p];
            if (cur.edges[cur.pos] < max_val) {
                var step: usize = 1;
                var lo = cur.pos;
                var hi = cur.edges.len;
                while (lo + step < hi and cur.edges[lo + step] < max_val) {
                    lo += step;
                    step <<= 1;
                }
                hi = @min(hi, lo + step + 1);
                while (lo < hi) {
                    const mid = lo + (hi - lo) / 2;
                    if (cur.edges[mid] < max_val) lo = mid + 1 else hi = mid;
                }
                cur.pos = lo;
                if (cur.pos >= cur.edges.len) break;
            }
            const v = cur.edges[cur.pos];
            if (v == max_val) {
                // Check if every other list is also positioned at `v` (all aligned).
                var all_eq = true;
                for (lists) |*l| {
                    if (l.edges[l.pos] != v) {
                        all_eq = false;
                        break;
                    }
                }
                if (all_eq) {
                    if ((want_kind_idx == null or core.source_kind_idx[v] == want_kind_idx.?) and
                        (sip == null or sip.?.contains(core.source_stable_ids[v])))
                    {
                        try matched.append(scratch, v);
                    }
                    while (cur.pos < cur.edges.len and cur.edges[cur.pos] == v) cur.pos += 1;
                    if (cur.pos >= cur.edges.len) break;
                    max_val = cur.edges[cur.pos];
                }
                p = (p + 1) % k;
            } else {
                max_val = v;
                p = (p + 1) % k;
            }
        }
        if (pending_charge != 0) try execution.charge(pending_charge);

        var decode_buf: [512]u8 = undefined;
        const result = try out_arena.alloc([]const u8, matched.items.len);
        for (matched.items, result) |sid, *dst| {
            dst.* = try core.emitSourceKey(sid, out_arena, &decode_buf);
        }
        return result;
    }
};

/// Encapsulated fallback scan over `Relations.reverse` `RunMap` when no `DenseReverse`
/// CSR is available (e.g. tiny pure-RAM generation or tight-memory OOM).
pub fn collectLiveIncomingFallback(
    relations: *const Relations,
    entities: *const Entities,
    target_kind: []const u8,
    field: []const u8,
    want_source_kind: ?[]const u8,
    scratch: A,
    out_arena: A,
) ![]const []const u8 {
    return collectLiveIncomingFallbackFilteredWithSip(relations, entities, target_kind, field, want_source_kind, .none, null, null, scratch, out_arena);
}

/// Encapsulated fallback scan over `Relations.reverse` `RunMap` supporting
/// optional `TargetFilter` (`.none`, `.keys`, `.stable_ids`), `SipFilter`, and `SourceExclude`.
pub fn collectLiveIncomingFallbackFilteredWithSip(
    relations: *const Relations,
    entities: *const Entities,
    target_kind: []const u8,
    field: []const u8,
    want_source_kind: ?[]const u8,
    target_filter: TargetFilter,
    sip: ?*const sip_mod.SipFilter,
    exclude_source: ?SourceExclude,
    scratch: A,
    out_arena: A,
) ![]const []const u8 {
    var prefix_w = codec.Writer{ .allocator = scratch };
    try prefix_w.blob(field);
    const field_blob_len = prefix_w.bytes.items.len;
    try prefix_w.blob(target_kind);
    const prefix = prefix_w.bytes.items;

    var key_filter: ?std.StringHashMapUnmanaged(void) = null;
    var id_filter: ?std.AutoHashMapUnmanaged(u64, void) = null;
    switch (target_filter) {
        .none => {},
        .keys => |ks| {
            var set: std.StringHashMapUnmanaged(void) = .empty;
            try set.ensureTotalCapacity(scratch, @intCast(@min(ks.len, std.math.maxInt(u32))));
            for (ks) |k| try set.put(scratch, k, {});
            key_filter = set;
        },
        .stable_ids => |ids_in| {
            var set: std.AutoHashMapUnmanaged(u64, void) = .empty;
            try set.ensureTotalCapacity(scratch, @intCast(@min(ids_in.len, std.math.maxInt(u32))));
            for (ids_in) |id| try set.put(scratch, id, {});
            id_filter = set;
        },
    }

    var entities_search = RunMap.Search.init(entities.keys);
    defer entities_search.deinit();
    var sources_search = RunMap.Search.init(relations.sources);
    defer sources_search.deinit();
    var dedup: KindKeySet = .empty;
    var keys: std.ArrayList([]const u8) = .empty;

    const Scanner = struct {
        prefix: []const u8,
        target_kind: []const u8,
        field_blob_len: usize,
        want_kind: ?[]const u8,
        exclude_source: ?SourceExclude,
        key_filter: ?*const std.StringHashMapUnmanaged(void),
        id_filter: ?*const std.AutoHashMapUnmanaged(u64, void),
        sip: ?*const sip_mod.SipFilter,
        check_sources: bool,
        entities: *RunMap.Search,
        sources: *RunMap.Search,
        dedup: *KindKeySet,
        keys: *std.ArrayList([]const u8),
        scratch: A,
        out: A,
        last_target: [blk.max_prefix_key_bytes]u8 = undefined,
        last_target_len: usize = 0,
        has_last_target: bool = false,
        last_target_live: bool = false,
        pending_charge: usize = 0,

        inline fn flushCharge(self: *@This()) !void {
            if (self.pending_charge != 0) {
                const c = self.pending_charge;
                self.pending_charge = 0;
                try execution.charge(c);
            }
        }

        fn consume(self: *@This(), entry: blk.Entry) !bool {
            if (!std.mem.startsWith(u8, entry.key, self.prefix)) return false;
            self.pending_charge += 1;
            if (self.pending_charge >= 64) try self.flushCharge();
            if (entry.value.len != 1) return error.CorruptReadImage;
            if (entry.value[0] == 0) return true;

            var r = codec.Reader{ .bytes = entry.key[self.prefix.len..] };
            const tkey = try r.blob();
            const target_end = self.prefix.len + r.at;
            const source_start = target_end;
            const source_kind = try r.blob();
            const source_key = try r.blob();
            const source_end = self.prefix.len + r.at;
            const epoch_bytes = try r.take(8);
            try r.end();

            if (self.want_kind) |wk| if (!std.mem.eql(u8, source_kind, wk)) return true;
            if (self.exclude_source) |ex| if (ex.excludes(source_kind, source_key)) return true;
            if (self.key_filter) |kf| if (!kf.contains(tkey)) return true;
            if (self.id_filter) |idf| if (!idf.contains(key_dict.stableKeyId(self.target_kind, tkey))) return true;
            if (self.sip) |f| if (!f.contains(key_dict.stableKeyId(source_kind, source_key))) return true;
            if (self.dedup.contains(.{ .kind = source_kind, .key = source_key })) return true;

            const target_entity = entry.key[self.field_blob_len..target_end];
            const target_live = if (self.has_last_target and target_entity.len == self.last_target_len and std.mem.eql(u8, self.last_target[0..self.last_target_len], target_entity))
                self.last_target_live
            else blk_t: {
                const raw_anchor = try self.entities.get(target_entity);
                const live = if (raw_anchor) |bytes| (bytes.len >= 1 and bytes[0] == 1) else false;
                if (target_entity.len <= blk.max_prefix_key_bytes) {
                    @memcpy(self.last_target[0..target_entity.len], target_entity);
                    self.last_target_len = target_entity.len;
                    self.last_target_live = live;
                    self.has_last_target = true;
                } else {
                    self.has_last_target = false;
                }
                break :blk_t live;
            };
            if (!target_live) return true;

            if (self.check_sources) {
                const epoch = std.mem.readInt(u64, epoch_bytes[0..8], .big);
                const source_entity = entry.key[source_start..source_end];
                const src = try self.sources.get(source_entity) orelse return true;
                if (src.len < source_value_bytes or src[0] != 1 or readSourceEpoch(src) != epoch) return true;
            }

            const owned = try self.out.dupe(u8, source_key);
            const owned_kind = if (self.want_kind) |wk| wk else try self.scratch.dupe(u8, source_kind);
            try self.dedup.put(self.scratch, .{ .kind = owned_kind, .key = owned }, {});
            try self.keys.append(self.out, owned);
            return true;
        }
    };

    var scanner = Scanner{
        .prefix = prefix,
        .target_kind = target_kind,
        .field_blob_len = field_blob_len,
        .want_kind = want_source_kind,
        .exclude_source = exclude_source,
        .key_filter = if (key_filter) |*kf| kf else null,
        .id_filter = if (id_filter) |*idf| idf else null,
        .sip = sip,
        .check_sources = relations.has_retired_sources,
        .entities = &entities_search,
        .sources = &sources_search,
        .dedup = &dedup,
        .keys = &keys,
        .scratch = scratch,
        .out = out_arena,
    };

    if (!relations.has_edge_deletes and !relations.has_retired_sources) {
        for (relations.reverse.ram[0..relations.reverse.ram_len]) |run| {
            var it = run.iterator(prefix);
            while (it.next()) |entry| {
                if (!try scanner.consume(entry)) break;
            }
        }
        if (relations.reverse.disk_runs) |runs| {
            for (runs.maps) |map| {
                var it = map.iterator(prefix);
                defer it.deinit();
                while (try it.next()) |entry| {
                    if (!try scanner.consume(entry)) break;
                }
            }
        }
    } else {
        var it = relations.reverse.iterator(prefix);
        defer it.deinit();
        while (try it.next()) |entry| {
            if (!try scanner.consume(entry)) break;
        }
    }
    try scanner.flushCharge();
    return try keys.toOwnedSlice(out_arena);
}

pub fn collectLiveIncomingStableIdsFallbackWithSip(
    relations: *const Relations,
    entities: *const Entities,
    target_kind: []const u8,
    field: []const u8,
    want_source_kind: ?[]const u8,
    filter_target_ids: ?[]const u64,
    filter_source_ids: ?*const std.AutoHashMapUnmanaged(u64, void),
    sip: ?*const sip_mod.SipFilter,
    partition_ranges: []const PartitionRange,
    scratch: A,
    out_arena: A,
) !PartitionedStableIds {
    var prefix_w = codec.Writer{ .allocator = scratch };
    try prefix_w.blob(field);
    const field_blob_len = prefix_w.bytes.items.len;
    try prefix_w.blob(target_kind);
    const prefix = prefix_w.bytes.items;

    var target_filter: ?std.AutoHashMapUnmanaged(u64, void) = null;
    if (filter_target_ids) |tids| {
        var set: std.AutoHashMapUnmanaged(u64, void) = .empty;
        try set.ensureTotalCapacity(scratch, @intCast(@min(tids.len, std.math.maxInt(u32))));
        for (tids) |id| try set.put(scratch, id, {});
        target_filter = set;
    }

    var entities_search = RunMap.Search.init(entities.keys);
    defer entities_search.deinit();
    var sources_search = RunMap.Search.init(relations.sources);
    defer sources_search.deinit();
    var dedup: std.AutoHashMapUnmanaged(u64, void) = .empty;
    var out_ids: std.ArrayList(u64) = .empty;
    var out_tokens: std.ArrayList(u64) = .empty;
    const is_single_full_range = partition_ranges.len == 1 and
        partition_ranges[0].first == 0 and
        partition_ranges[0].last == std.math.maxInt(u64);
    const need_tokens = partition_ranges.len != 0 and !is_single_full_range;

    var it = relations.reverse.iterator(prefix);
    defer it.deinit();
    var pending_charge: usize = 0;
    while (try it.next()) |entry| {
        if (!std.mem.startsWith(u8, entry.key, prefix)) break;
        pending_charge += 1;
        if (pending_charge >= 64) {
            try execution.charge(pending_charge);
            pending_charge = 0;
        }
        if (entry.value.len != 1) return error.CorruptReadImage;
        if (entry.value[0] == 0) continue;

        var r = codec.Reader{ .bytes = entry.key[prefix.len..] };
        const tkey = try r.blob();
        const target_end = prefix.len + r.at;
        const source_start = target_end;
        const skind = try r.blob();
        const skey = try r.blob();
        const source_end = prefix.len + r.at;
        const epoch_bytes = try r.take(8);
        try r.end();

        if (want_source_kind) |wk| if (!std.mem.eql(u8, skind, wk)) continue;
        if (target_filter) |*tf| {
            if (!tf.contains(key_dict.stableKeyId(target_kind, tkey))) continue;
        }
        const stable_id = key_dict.stableKeyId(skind, skey);
        if (filter_source_ids) |sf| if (!sf.contains(stable_id)) continue;
        if (sip) |f| if (!f.contains(stable_id)) continue;
        if (dedup.contains(stable_id)) continue;

        const target_entity = entry.key[field_blob_len..target_end];
        const raw_anchor = try entities_search.get(target_entity);
        if (raw_anchor == null or raw_anchor.?.len < 1 or raw_anchor.?[0] != 1) continue;

        if (relations.has_retired_sources) {
            const epoch = std.mem.readInt(u64, epoch_bytes[0..8], .big);
            const source_entity = entry.key[source_start..source_end];
            const src = try sources_search.get(source_entity) orelse continue;
            if (src.len < source_value_bytes or src[0] != 1 or readSourceEpoch(src) != epoch) continue;
        }

        try dedup.put(scratch, stable_id, {});
        try out_ids.append(scratch, stable_id);
        if (need_tokens) {
            const digest = try ids.entityDigest(.{ .kind = skind, .key = skey });
            try out_tokens.append(scratch, std.mem.readInt(u64, digest[0..8], .big));
        }
    }
    if (pending_charge != 0) try execution.charge(pending_charge);

    if (!need_tokens) {
        const duped = try out_arena.dupe(u64, out_ids.items);
        if (is_single_full_range) {
            const ends = try out_arena.alloc(u64, 1);
            ends[0] = duped.len;
            return .{ .ids = duped, .bucket_ends = ends };
        }
        return .{ .ids = duped, .bucket_ends = &.{} };
    }
    const R = partition_ranges.len;
    const counts = try scratch.alloc(usize, R);
    @memset(counts, 0);
    for (out_tokens.items) |tok| {
        for (partition_ranges, 0..) |rng, bi| {
            if (rng.first <= tok and tok <= rng.last) {
                counts[bi] += 1;
                break;
            }
        }
    }
    const cursors = try scratch.alloc(usize, R);
    const bucket_ends = try out_arena.alloc(u64, R);
    var acc: usize = 0;
    for (0..R) |bi| {
        cursors[bi] = acc;
        acc += counts[bi];
        bucket_ends[bi] = acc;
    }
    const result = try out_arena.alloc(u64, acc);
    for (out_ids.items, out_tokens.items) |id, tok| {
        for (partition_ranges, 0..) |rng, bi| {
            if (rng.first <= tok and tok <= rng.last) {
                result[cursors[bi]] = id;
                cursors[bi] += 1;
                break;
            }
        }
    }
    return .{ .ids = result, .bucket_ends = bucket_ends };
}

test "DenseReverse CSR preserves dangling targets, delete/recreate, source epochs, and filtered targets" {
    const a = std.testing.allocator;
    const envs = @import("../../runtime/environment.zig");
    const model = @import("wimble_kernel").model.schema;
    const Schema = @import("../source/schema.zig").Schema;
    const effect = @import("../source/effect.zig");

    const env = try envs.Environment.create(a, std.testing.io, null);
    defer env.destroy() catch unreachable;
    var sm = model.Schema.init(a);
    defer sm.deinit();
    const schema = try Schema.create(env, "target", &sm, &.{});
    defer schema.release();

    var entities: Entities = .{};
    defer entities.deinit();
    var relations: Relations = .{};
    defer relations.deinit();

    const domain: [16]u8 = @splat(1);
    const t_live = ids.EntityKey{ .kind = "target", .key = "T-live" };
    const t_dangling = ids.EntityKey{ .kind = "target", .key = "T-dangling" };
    const s1 = ids.EntityKey{ .kind = "article", .key = "A-1" };
    const s2 = ids.EntityKey{ .kind = "article", .key = "A-2" };

    const meta = ids.Metadata{ .present = true, .incarnation = @splat(1), .revision = @splat(2) };
    const gen_id: [32]u8 = @splat(3);
    const putEnt = struct {
        fn put(alloc: A, ents: *Entities, ek: ids.EntityKey, m: ids.Metadata, g: [32]u8) !void {
            var kw = codec.Writer{ .allocator = alloc };
            defer kw.deinit();
            try ids.writeEntity(&kw, ek);
            var vw = codec.Writer{ .allocator = alloc };
            defer vw.deinit();
            try (@import("entities.zig").Anchor{ .metadata = m, .generation = g, .version = 1 }).write(&vw);
            try ents.keys.put(alloc, kw.bytes.items, vw.bytes.items);
        }
        fn putSrc(alloc: A, rels: *Relations, ek: ids.EntityKey, m: ids.Metadata, g: [32]u8) !void {
            var kw = codec.Writer{ .allocator = alloc };
            defer kw.deinit();
            try ids.writeEntity(&kw, ek);
            _ = try rels.putSource(alloc, kw.bytes.items, m, g);
        }
    };
    try putEnt.put(a, &entities, t_live, meta, gen_id);

    try putEnt.putSrc(a, &relations, s1, meta, gen_id);
    try relations.restoreEdges(a, s1, gen_id, "links", &.{ t_live, t_dangling }, true, true);
    try putEnt.putSrc(a, &relations, s2, meta, gen_id);
    try relations.restoreEdges(a, s2, gen_id, "links", &.{t_dangling}, true, true);

    var filler_buf: [64]u8 = undefined;
    for (0..600) |i| {
        const name = std.fmt.bufPrint(&filler_buf, "filler-source-entity-key-{d:0>6}", .{i}) catch unreachable;
        const fk = ids.EntityKey{ .kind = "article", .key = name };
        try putEnt.putSrc(a, &relations, fk, meta, gen_id);
        try relations.restoreEdges(a, fk, gen_id, "links", &.{t_dangling}, true, true);
    }

    try std.testing.expect((try DenseReverse.build(a, "target", &relations, &entities)) == null);
    const csr = (try DenseReverse.buildWithThreshold(a, "target", &relations, &entities, 0)).?;
    defer csr.release();

    var scratch = std.heap.ArenaAllocator.init(a);
    defer scratch.deinit();
    var out = std.heap.ArenaAllocator.init(a);
    defer out.deinit();

    // Only T-live is live -> only A-1 should be returned (hits precomputed base_field_live_sources!).
    const live1 = try csr.collectIncomingSources(&relations, &entities, "links", "article", null, scratch.allocator(), out.allocator());
    try std.testing.expectEqual(@as(usize, 1), live1.len);
    try std.testing.expectEqualStrings("A-1", live1[0]);

    // Filtered target query for T-dangling returns empty while dangling.
    const filt1 = try csr.collectIncomingSources(&relations, &entities, "links", "article", &.{"T-dangling"}, scratch.allocator(), out.allocator());
    try std.testing.expectEqual(@as(usize, 0), filt1.len);

    // Filtered target query for T-live returns A-1.
    const filt2 = try csr.collectIncomingSources(&relations, &entities, "links", "article", &.{"T-live"}, scratch.allocator(), out.allocator());
    try std.testing.expectEqual(@as(usize, 1), filt2.len);
    try std.testing.expectEqualStrings("A-1", filt2[0]);

    // Fallback scan matches CSR identically.
    const fb = try collectLiveIncomingFallback(&relations, &entities, "target", "links", "article", scratch.allocator(), out.allocator());
    try std.testing.expectEqual(@as(usize, 1), fb.len);
    try std.testing.expectEqualStrings("A-1", fb[0]);

    // Verify source retirement suppresses old edges in rebuilt CSR.
    var del_meta = meta;
    del_meta.present = false;
    try putEnt.putSrc(a, &relations, s1, del_meta, @splat(9));
    const csr2 = (try DenseReverse.buildWithThreshold(a, "target", &relations, &entities, 0)).?;
    defer csr2.release();
    const live2 = try csr2.collectIncomingSources(&relations, &entities, "links", "article", null, scratch.allocator(), out.allocator());
    try std.testing.expectEqual(@as(usize, 0), live2.len);

    // Verify BRCSR002 flat binary serialize -> deserialize round-trip and corruption rejection.
    const wire = try csr.serialize(a);
    defer a.free(wire);
    const loaded = try DenseReverse.deserialize(a, wire, null, null, null);
    defer loaded.release();
    const loaded_live = try loaded.collectIncomingSources(&relations, &entities, "links", "article", null, scratch.allocator(), out.allocator());
    try std.testing.expectEqual(@as(usize, 1), loaded_live.len);
    try std.testing.expectEqualStrings("A-1", loaded_live[0]);
    const loaded_filt = try loaded.collectIncomingSources(&relations, &entities, "links", "article", &.{"T-dangling"}, scratch.allocator(), out.allocator());
    try std.testing.expectEqual(@as(usize, 0), loaded_filt.len);

    const wire2 = try csr2.serialize(a);
    defer a.free(wire2);
    const loaded2 = try DenseReverse.deserialize(a, wire2, null, null, null);
    defer loaded2.release();
    const loaded2_live = try loaded2.collectIncomingSources(&relations, &entities, "links", "article", null, scratch.allocator(), out.allocator());
    try std.testing.expectEqual(@as(usize, 0), loaded2_live.len);

    // Bit-flip corruption must fail cleanly.
    var bad = try a.dupe(u8, wire);
    defer a.free(bad);
    bad[bad.len - 1] ^= 0xFF;
    try std.testing.expectError(error.CorruptCsr, DenseReverse.deserialize(a, bad, null, null, null));

    // Verify SIP filter pruning and Leapfrog WCOJ intersection over BRCSR002.
    var sip_keep = try sip_mod.SipFilter.build(a, &.{key_dict.stableKeyId("article", "A-1")});
    defer sip_keep.deinit(a);
    const sip_hit = try loaded.collectIncomingSourcesPartitionedWithSip(&relations, &entities, "links", "article", null, &sip_keep, &.{}, null, scratch.allocator(), out.allocator());
    try std.testing.expectEqual(@as(usize, 1), sip_hit.keys.len);
    try std.testing.expectEqualStrings("A-1", sip_hit.keys[0]);

    var sip_miss = try sip_mod.SipFilter.build(a, &.{key_dict.stableKeyId("article", "A-NONEXISTENT")});
    defer sip_miss.deinit(a);
    const sip_empty = try loaded.collectIncomingSourcesPartitionedWithSip(&relations, &entities, "links", "article", null, &sip_miss, &.{}, null, scratch.allocator(), out.allocator());
    try std.testing.expectEqual(@as(usize, 0), sip_empty.keys.len);

    const wcoj = try loaded.intersectTargetSources("links", "article", &.{"T-live"}, scratch.allocator(), out.allocator());
    try std.testing.expectEqual(@as(usize, 1), wcoj.len);
    try std.testing.expectEqualStrings("A-1", wcoj[0]);

    // ZS-367: Corrupt BRCSR002 pre-alloc bombs, full open-addressing hash table, OOB hash slot,
    // and trailing bitset bits MUST all fail deterministically with `CorruptCsr`!
    {
        // (a) 24-byte 4 GiB pre-alloc bomb (codec=0 and codec=1) fails BEFORE allocating `flat`!
        var bomb_wire: [24]u8 = @splat(0);
        @memcpy(bomb_wire[0..8], csr_magic);
        std.mem.writeInt(u32, bomb_wire[8..12], 0xFFFFFFF8, .little);
        std.mem.writeInt(u32, bomb_wire[12..16], 0, .little);
        std.mem.writeInt(u32, bomb_wire[16..20], Crc32c.hash(bomb_wire[20..24]), .little);
        try std.testing.expectError(error.CorruptCsr, DenseReverse.deserialize(a, &bomb_wire, null, null, null));
        std.mem.writeInt(u32, bomb_wire[12..16], 1, .little);
        try std.testing.expectError(error.CorruptCsr, DenseReverse.deserialize(a, &bomb_wire, null, null, null));

        const raw_len = std.mem.readInt(u32, wire[8..12], .little);
        const comp_len = std.mem.readInt(u32, wire[12..16], .little);
        const flat_orig = try a.alloc(u8, raw_len);
        defer a.free(flat_orig);
        if (comp_len == 0) {
            @memcpy(flat_orig, wire[20..]);
        } else {
            var dec = try zstd.Decompressor.init(a);
            defer dec.deinit();
            try dec.decompress(wire[20..], flat_orig);
        }

        const wrapFlat = struct {
            fn wrap(alloc: A, flat_buf: []const u8) ![]u8 {
                const out_w = try alloc.alloc(u8, 20 + flat_buf.len);
                @memcpy(out_w[0..8], csr_magic);
                std.mem.writeInt(u32, out_w[8..12], @intCast(flat_buf.len), .little);
                std.mem.writeInt(u32, out_w[12..16], 0, .little);
                std.mem.writeInt(u32, out_w[16..20], Crc32c.hash(flat_buf), .little);
                @memcpy(out_w[20..], flat_buf);
                return out_w;
            }
        }.wrap;

        // Baseline sanity check: unwrapped & re-wrapped `flat_orig` deserializes cleanly.
        {
            const valid_w = try wrapFlat(a, flat_orig);
            defer a.free(valid_w);
            const ok_csr = try DenseReverse.deserialize(a, valid_w, null, null, null);
            ok_csr.release();
        }

        // Exact header offsets (`relations_csr.zig:617-632`):
        // [8..12]=num_targets, [24..28]=target_hash_len, [40..44]=target_kind_len,
        // [44..48]=num_reverse_digests, [60..64]=target_fsst_bytes, [64..68]=source_fsst_bytes.
        const n_targets = std.mem.readInt(u32, flat_orig[8..12], .little);
        const t_hash_len = std.mem.readInt(u32, flat_orig[24..28], .little);
        const tk_len = std.mem.readInt(u32, flat_orig[40..44], .little);
        const n_rev_dig = std.mem.readInt(u32, flat_orig[44..48], .little);
        const t_fsst = std.mem.readInt(u32, flat_orig[60..64], .little);
        const s_fsst = std.mem.readInt(u32, flat_orig[64..68], .little);
        var th_off: usize = csr_header_bytes;
        if (t_fsst != 0) th_off = DenseReverse.align8(th_off + t_fsst);
        if (s_fsst != 0) th_off = DenseReverse.align8(th_off + s_fsst);
        th_off = DenseReverse.align8(th_off + @as(usize, n_rev_dig) * 32);
        th_off = DenseReverse.align8(th_off + tk_len);
        th_off = DenseReverse.align8(th_off + (@as(usize, n_targets) + 1) * @sizeOf(u32));

        // Verify `th_off` actually points to `target_hash` (contains at least one `empty_slot`).
        var saw_empty = false;
        for (0..t_hash_len) |hi| {
            if (std.mem.readInt(u32, flat_orig[th_off + hi * 4 ..][0..4], .little) == empty_slot) {
                saw_empty = true;
                break;
            }
        }
        try std.testing.expect(saw_empty);

        const flat_mut = try a.dupe(u8, flat_orig);
        defer a.free(flat_mut);

        // (b) Full open-addressing `target_hash` (0 empty slots -> would infinite-loop) fails with `CorruptCsr`.
        for (0..t_hash_len) |hi| {
            std.mem.writeInt(u32, flat_mut[th_off + hi * 4 ..][0..4], 0, .little);
        }
        {
            const forged = try wrapFlat(a, flat_mut);
            defer a.free(forged);
            try std.testing.expectError(error.CorruptCsr, DenseReverse.deserialize(a, forged, null, null, null));
        }

        // (c) Out-of-bounds slot (`num_targets`) with empty slots present fails with `CorruptCsr`.
        @memcpy(flat_mut, flat_orig);
        std.mem.writeInt(u32, flat_mut[th_off..][0..4], n_targets, .little);
        std.mem.writeInt(u32, flat_mut[th_off + 4 ..][0..4], empty_slot, .little);
        {
            const forged = try wrapFlat(a, flat_mut);
            defer a.free(forged);
            try std.testing.expectError(error.CorruptCsr, DenseReverse.deserialize(a, forged, null, null, null));
        }

        // (d) Unbounded `num_source_kinds` (65537 / 0xFFFFFFFF) fails BEFORE allocating huge slice.
        @memcpy(flat_mut, flat_orig);
        std.mem.writeInt(u32, flat_mut[20..24], 0xFFFFFFFF, .little);
        std.mem.writeInt(u32, flat_mut[76..80], Crc32c.hash(flat_mut[0..76]), .little);
        {
            const forged = try wrapFlat(a, flat_mut);
            defer a.free(forged);
            try std.testing.expectError(error.CorruptCsr, DenseReverse.deserialize(a, forged, null, null, null));
        }

        // (e) Trailing unused high bit set in final bitset word (`source_kind_masks` at tail of `flat`) fails with `CorruptCsr`.
        @memcpy(flat_mut, flat_orig);
        const tail_word_off = flat_mut.len - @sizeOf(u64);
        const orig_word = std.mem.readInt(u64, flat_mut[tail_word_off..][0..8], .little);
        std.mem.writeInt(u64, flat_mut[tail_word_off..][0..8], orig_word | (@as(u64, 1) << 63), .little);
        {
            const forged = try wrapFlat(a, flat_mut);
            defer a.free(forged);
            try std.testing.expectError(error.CorruptCsr, DenseReverse.deserialize(a, forged, null, null, null));
        }
    }

    _ = domain;
    _ = effect;
}
