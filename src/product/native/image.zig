//! Immutable key/address map and retained native parts.
//! - `parts`: refcounted sorted `PartSet` (flat array, binary search, O(1) fork).
//! - `layouts`: refcounted sorted `LayoutTable` (`tag: u64 -> [part: 32B][layout: 32B]`).
//! - `mapping`: `RunMap` (`MemRun` + `ZSBLK001` `Runs`), storing 12-byte
//!   `[layout_tag: u64][doc: u32]` values with zero per-doc heap `Blob`s.
const std = @import("std");
const A = std.mem.Allocator;
const Environment = @import("../../runtime/environment.zig").Environment;
const codec = @import("../codec.zig");
const ids = @import("../source/identity.zig");
const RunMap = @import("../read/run_map.zig").RunMap;
const Part = @import("part.zig").Part;
const core = @import("wimble_kernel").values.image;

pub const encoded_address_bytes = 12;
pub const Address = struct { part: [32]u8, layout: [32]u8, doc: u32 };
pub const Receipt = struct { key: ids.EntityKey, layout: [32]u8, doc: u32 };
pub const Located = struct { part: *Part, address: core.Address, identity: Address };
pub const FieldUpdate = struct { field: u16, row: *const @import("wimble_kernel").values.prepared_row.PreparedRow };

/// Deterministic 64-bit tag for `(part_id, layout_id)`. Both inputs are 256-bit
/// cryptographic digests, so XORing their leading 64-bit words gives full 64-bit
/// entropy in one instruction with zero coordination across concurrent checkpoints.
pub inline fn addressTag(part_id: [32]u8, layout_id: [32]u8) u64 {
    return std.mem.readInt(u64, part_id[0..8], .little) ^ std.mem.readInt(u64, layout_id[0..8], .little);
}

pub inline fn encodeCompactAddress(part_id: [32]u8, layout_id: [32]u8, doc: u32) [encoded_address_bytes]u8 {
    var out: [encoded_address_bytes]u8 = undefined;
    std.mem.writeInt(u64, out[0..8], addressTag(part_id, layout_id), .little);
    std.mem.writeInt(u32, out[8..12], doc, .little);
    return out;
}

const PartEntry = struct {
    id: [32]u8,
    part: *Part,
};

const PartSet = struct {
    allocator: A,
    references: std.atomic.Value(usize) = .init(1),
    items: []PartEntry,

    fn create(a: A, entries: []const PartEntry) !*PartSet {
        const self = try a.create(PartSet);
        errdefer a.destroy(self);
        const owned = try a.alloc(PartEntry, entries.len);
        errdefer a.free(owned);
        var retained: usize = 0;
        errdefer for (owned[0..retained]) |e| e.part.release();
        for (entries, owned) |src, *dst| {
            dst.* = .{ .id = src.id, .part = try src.part.retain() };
            retained += 1;
        }
        self.* = .{ .allocator = a, .items = owned };
        return self;
    }

    fn retain(self: *PartSet) error{TooManyReaders}!*PartSet {
        var old = self.references.load(.monotonic);
        while (true) {
            if (old == std.math.maxInt(usize)) return error.TooManyReaders;
            if (self.references.cmpxchgWeak(old, old + 1, .monotonic, .monotonic)) |actual| old = actual else return self;
        }
    }

    fn release(self: *PartSet) void {
        const old = self.references.fetchSub(1, .acq_rel);
        std.debug.assert(old != 0);
        if (old != 1) return;
        for (self.items) |e| e.part.release();
        const a = self.allocator;
        a.free(self.items);
        a.destroy(self);
    }

    fn find(self: *const PartSet, id: [32]u8) ?*Part {
        var lo: usize = 0;
        var hi: usize = self.items.len;
        while (lo < hi) {
            const mid = lo + (hi - lo) / 2;
            switch (std.mem.order(u8, &self.items[mid].id, &id)) {
                .lt => lo = mid + 1,
                .gt => hi = mid,
                .eq => return self.items[mid].part,
            }
        }
        return null;
    }

    fn lowerBound(self: *const PartSet, from: []const u8) usize {
        if (from.len == 0) return 0;
        var lo: usize = 0;
        var hi: usize = self.items.len;
        while (lo < hi) {
            const mid = lo + (hi - lo) / 2;
            if (std.mem.order(u8, &self.items[mid].id, from) == .lt) lo = mid + 1 else hi = mid;
        }
        return lo;
    }
};

const LayoutEntry = struct {
    tag: u64,
    part: [32]u8,
    layout: [32]u8,
};

const LayoutTable = struct {
    allocator: A,
    references: std.atomic.Value(usize) = .init(1),
    items: []LayoutEntry,

    fn create(a: A, entries: []const LayoutEntry) !*LayoutTable {
        const self = try a.create(LayoutTable);
        errdefer a.destroy(self);
        const owned = try a.dupe(LayoutEntry, entries);
        self.* = .{ .allocator = a, .items = owned };
        return self;
    }

    fn retain(self: *LayoutTable) error{TooManyReaders}!*LayoutTable {
        var old = self.references.load(.monotonic);
        while (true) {
            if (old == std.math.maxInt(usize)) return error.TooManyReaders;
            if (self.references.cmpxchgWeak(old, old + 1, .monotonic, .monotonic)) |actual| old = actual else return self;
        }
    }

    fn release(self: *LayoutTable) void {
        const old = self.references.fetchSub(1, .acq_rel);
        std.debug.assert(old != 0);
        if (old != 1) return;
        const a = self.allocator;
        a.free(self.items);
        a.destroy(self);
    }

    fn find(self: *const LayoutTable, tag: u64) ?LayoutEntry {
        var lo: usize = 0;
        var hi: usize = self.items.len;
        while (lo < hi) {
            const mid = lo + (hi - lo) / 2;
            switch (std.math.order(self.items[mid].tag, tag)) {
                .lt => lo = mid + 1,
                .gt => hi = mid,
                .eq => return self.items[mid],
            }
        }
        return null;
    }
};

pub const Image = struct {
    parts: ?*PartSet = null,
    /// Tiny sorted flat table: `tag -> (part_id, layout_id)`, derived purely
    /// from `parts`, so restart manifests need zero extra metadata.
    layouts: ?*LayoutTable = null,
    mapping: RunMap = .{},

    pub fn fork(self: Image) !Image {
        var out: Image = .{};
        errdefer out.deinit();
        if (self.parts) |p| out.parts = try p.retain();
        if (self.layouts) |l| out.layouts = try l.retain();
        out.mapping = try self.mapping.fork();
        return out;
    }

    /// IO/reclaim worker. Each part set ends its real part pins once.
    pub fn deinit(self: *Image) void {
        self.mapping.deinit();
        if (self.layouts) |l| l.release();
        if (self.parts) |p| p.release();
        self.* = .{};
    }

    pub fn partCount(self: *const Image) usize {
        return if (self.parts) |p| p.items.len else 0;
    }

    pub fn livePartCount(self: *const Image) usize {
        const parts = self.parts orelse return 0;
        var live_parts: usize = 0;
        for (parts.items) |entry| {
            if (entry.part.liveDocuments() > 0) live_parts += 1;
        }
        return live_parts;
    }

    /// Binary live-document size tier (`floor(log2(live))`) so background
    /// compaction only merges parts within the same 2x size class and avoids
    /// burning foreground ingest CPU on premature cross-cohort merges.
    pub inline fn compactionTier(live: u64) usize {
        return std.math.log2_int(u64, live);
    }

    /// Minimum parts within one binary live-document size class to trigger an 8-way
    /// same-tier LSM merge (`ZS-264`).
    pub const default_tier_min_parts: usize = 8;

    /// Target steady-state live part ceiling per shard after post-bulk compaction (`ZS-264`).
    /// Keeps Warm Restart `native_open_ns` and query multi-part fan-out bounded without
    /// causing unnecessary 2x write amplification across already-merged top-level parts.
    pub const default_max_parts_per_shard: usize = 12;

    /// Idle steady-state target for shards with dense HNSW vector fields (`ZS-448`):
    /// converging multiple HNSW-bearing parts to 1 unified graph once writes go quiet.
    pub const dense_vector_max_parts_per_shard: usize = 1;

    /// Active-write part ceiling for dense HNSW vector shards (`ZS-471`):
    /// lets a large HNSW base coexist with up to 3 delta parts (which use fast SIMD
    /// exact scan below `dense_vector_hnsw_threshold`) so online batches never trigger
    /// O(N^2) full-graph HNSW rebuilds.
    pub const dense_vector_online_max_parts_per_shard: usize = 4;

    /// Minimum live documents in a part before Wimble builds an HNSW graph instead of
    /// using SIMD exact scan (matches `ShardIndexer.defer_vector_graph_below_docs`).
    pub const dense_vector_hnsw_threshold: u64 = 1024;

    /// Geometric LSM absorption ratio denominator (4 => accumulated smaller parts must
    /// reach >= 25% of a non-fragmented HNSW part's live docs before absorbing it).
    pub const dense_vector_absorb_ratio_denom: u64 = 4;

    /// Maximum parts combined in one dense-vector merge wave.
    pub const dense_vector_max_fanin: usize = 64;

    /// Maximum live documents combined in one dense-vector merge wave (`ZS-448`).
    pub const dense_vector_doc_cap: u64 = 250_000;

    pub const CompactionRange = struct {
        start: usize,
        end: usize,
    };

    pub fn hasDenseVectorSchema(schema: *const @import("../source/schema.zig").Schema) bool {
        const native = schema.native.borrow();
        const limit: usize = @min(schema.user_fields, native.numFields());
        for (0..limit) |fid| {
            const def = native.field(@intCast(fid));
            if (def.type == .vector and (def.vector_kind == .dense or (def.vector_kind == .multi_dense and def.vector_index.algorithm != .flat))) return true;
        }
        return false;
    }

    pub fn maxPartsForSchema(schema: *const @import("../source/schema.zig").Schema) usize {
        if (hasDenseVectorSchema(schema)) return dense_vector_max_parts_per_shard;
        return default_max_parts_per_shard;
    }

    pub fn onlineMaxPartsForSchema(schema: *const @import("../source/schema.zig").Schema) usize {
        if (hasDenseVectorSchema(schema)) return dense_vector_online_max_parts_per_shard;
        return default_max_parts_per_shard;
    }

    pub fn isPartFragmented(part: *const Part) bool {
        const live = part.liveDocuments();
        if (live == 0) return false;
        var physical: u64 = 0;
        for (part.base.layouts()) |layout| physical += layout.docs;
        return physical >= 16 and live * 2 < physical;
    }

    /// Returns true when any live part has >= 16 physical docs and > 50% deleted docs
    /// (e.g. after TTL reaping or `delete_by_query` when `livePartCount() <= 12`).
    pub fn hasFragmentedParts(self: *const Image) bool {
        const parts = self.parts orelse return false;
        for (parts.items) |entry| {
            if (isPartFragmented(entry.part)) return true;
        }
        return false;
    }

    /// Counts live parts large enough to carry their own HNSW graph (`>= 1024` docs).
    pub fn hnswPartCount(self: *const Image) usize {
        const parts = self.parts orelse return 0;
        var count: usize = 0;
        for (parts.items) |entry| {
            if (entry.part.liveDocuments() >= dense_vector_hnsw_threshold) count += 1;
        }
        return count;
    }

    /// Single source of truth for dense-vector merge selection (`ZS-471`).
    /// `live_counts` and `fragmented` MUST be sorted ascending by `live_counts`.
    /// - `unify == true`: idle 1-graph convergence (up to 64 parts / 250K docs).
    /// - `unify == false`: geometric 4:1 LSM compaction that merges smaller delta
    ///   cohorts without absorbing a large non-fragmented HNSW base until accumulated
    ///   deltas reach >= 25% of that base (prevents O(N^2) HNSW rebuild cascades).
    pub fn selectDenseVectorMergeRange(
        live_counts: []const u64,
        fragmented: []const bool,
        unify: bool,
    ) ?CompactionRange {
        std.debug.assert(live_counts.len == fragmented.len);
        const n = live_counts.len;
        if (n < 2) return null;

        if (unify) {
            var take: usize = 0;
            var docs_sum: u64 = 0;
            for (live_counts) |ld| {
                if (take >= dense_vector_max_fanin) break;
                if (take >= 2 and docs_sum +| ld > dense_vector_doc_cap) break;
                docs_sum +|= ld;
                take += 1;
            }
            return if (take >= 2) .{ .start = 0, .end = take } else null;
        }

        var start: usize = 0;
        while (start + 1 < n) : (start += 1) {
            var end: usize = start + 1;
            var docs_sum: u64 = live_counts[start];
            while (end < n and (end - start) < dense_vector_max_fanin) {
                const ld = live_counts[end];
                if ((end - start) >= 2 and docs_sum +| ld > dense_vector_doc_cap) break;
                if (ld >= dense_vector_hnsw_threshold and
                    !fragmented[end] and
                    (docs_sum *| dense_vector_absorb_ratio_denom) < ld)
                {
                    break;
                }
                docs_sum +|= ld;
                end += 1;
            }
            if (end - start >= 2) return .{ .start = start, .end = end };
        }
        return null;
    }

    /// Lock-free-compatible check (zero heap allocation for <= 64 live parts)
    /// verifying whether geometric dense-vector compaction can merge >= 2 parts.
    pub fn hasGeometricDenseVectorMerge(self: *const Image) bool {
        const parts = self.parts orelse return false;
        const cap = 64;
        var counts_buf: [cap]u64 = undefined;
        var frags_buf: [cap]bool = undefined;
        var n: usize = 0;
        for (parts.items) |entry| {
            const ld = entry.part.liveDocuments();
            if (ld == 0) continue;
            if (n >= cap) return true; // >64 live parts always has a mergeable cohort
            counts_buf[n] = ld;
            frags_buf[n] = isPartFragmented(entry.part);
            n += 1;
        }
        if (n < 2) return false;
        // Insertion sort small slice (n <= 64) ascending by live docs.
        for (1..n) |i| {
            const c = counts_buf[i];
            const f = frags_buf[i];
            var j = i;
            while (j > 0 and counts_buf[j - 1] > c) : (j -= 1) {
                counts_buf[j] = counts_buf[j - 1];
                frags_buf[j] = frags_buf[j - 1];
            }
            counts_buf[j] = c;
            frags_buf[j] = f;
        }
        return selectDenseVectorMergeRange(counts_buf[0..n], frags_buf[0..n], false) != null;
    }

    /// Schema-aware compaction predicate shared by online compaction and checkpoints.
    pub fn needsCompactionForSchema(
        self: *const Image,
        schema: *const @import("../source/schema.zig").Schema,
        allow_unify: bool,
    ) bool {
        if (!hasDenseVectorSchema(schema)) {
            return self.needsCompaction(default_max_parts_per_shard);
        }
        if (self.hasFragmentedParts()) return true;
        const live_parts = self.livePartCount();
        if (live_parts < 2) return false;
        if (allow_unify) {
            if (self.hnswPartCount() >= 2) return true;
            return self.hasGeometricDenseVectorMerge();
        }
        if (live_parts <= dense_vector_online_max_parts_per_shard) return false;
        return self.hasGeometricDenseVectorMerge();
    }

    /// Returns true when the image exceeds `max_total_parts` live parts across
    /// all tiers (`ZS-264`) OR any live part has > 50% deleted documents (`ZS-297`).
    pub fn needsCompaction(self: *const Image, max_total_parts: usize) bool {
        const live_parts = self.livePartCount();
        if (live_parts > max_total_parts and live_parts >= 2) return true;
        return self.hasFragmentedParts();
    }

    pub fn hasPart(self: *const Image, id: [32]u8) bool {
        return if (self.parts) |p| p.find(id) != null else false;
    }

    fn buildLayouts(a: A, entries: []const PartEntry) !?*LayoutTable {
        var total: usize = 0;
        for (entries) |e| total += e.part.base.layouts().len;
        if (total == 0) return null;
        var list = try std.ArrayList(LayoutEntry).initCapacity(a, total);
        defer list.deinit(a);
        for (entries) |e| {
            for (e.part.base.layouts()) |layout| {
                list.appendAssumeCapacity(.{
                    .tag = addressTag(e.id, layout.id),
                    .part = e.id,
                    .layout = layout.id,
                });
            }
        }
        std.sort.pdq(LayoutEntry, list.items, {}, struct {
            fn less(_: void, l: LayoutEntry, r: LayoutEntry) bool {
                return l.tag < r.tag;
            }
        }.less);
        var unique: usize = 0;
        for (list.items) |item| {
            if (unique != 0 and list.items[unique - 1].tag == item.tag) {
                const prev = list.items[unique - 1];
                if (!std.mem.eql(u8, &prev.part, &item.part) or !std.mem.eql(u8, &prev.layout, &item.layout)) {
                    return error.AddressTagCollision;
                }
                continue;
            }
            list.items[unique] = item;
            unique += 1;
        }
        return try LayoutTable.create(a, list.items[0..unique]);
    }

    fn installPartEntries(self: *Image, a: A, entries: []const PartEntry) !void {
        const next_layouts = try buildLayouts(a, entries);
        errdefer if (next_layouts) |l| l.release();
        const next_parts: ?*PartSet = if (entries.len == 0) null else try PartSet.create(a, entries);
        if (self.layouts) |old| old.release();
        if (self.parts) |old| old.release();
        self.parts = next_parts;
        self.layouts = next_layouts;
    }

    fn mergePartLayouts(a: A, existing: ?*const LayoutTable, part_id: [32]u8, part: *Part) !?*LayoutTable {
        const part_layouts = part.base.layouts();
        if (part_layouts.len == 0) return if (existing) |l| try @constCast(l).retain() else null;
        var added = try std.ArrayList(LayoutEntry).initCapacity(a, part_layouts.len);
        defer added.deinit(a);
        for (part_layouts) |layout| {
            added.appendAssumeCapacity(.{ .tag = addressTag(part_id, layout.id), .part = part_id, .layout = layout.id });
        }
        std.sort.pdq(LayoutEntry, added.items, {}, struct {
            fn less(_: void, l: LayoutEntry, r: LayoutEntry) bool {
                return l.tag < r.tag;
            }
        }.less);
        const old = if (existing) |l| l.items else &.{};
        var merged = try std.ArrayList(LayoutEntry).initCapacity(a, old.len + added.items.len);
        defer merged.deinit(a);
        var i: usize = 0;
        var j: usize = 0;
        while (i < old.len or j < added.items.len) {
            const next = if (i < old.len and (j >= added.items.len or old[i].tag <= added.items[j].tag)) blk: {
                const v = old[i];
                i += 1;
                break :blk v;
            } else blk: {
                const v = added.items[j];
                j += 1;
                break :blk v;
            };
            if (merged.items.len != 0 and merged.items[merged.items.len - 1].tag == next.tag) {
                const prev = merged.items[merged.items.len - 1];
                if (!std.mem.eql(u8, &prev.part, &next.part) or !std.mem.eql(u8, &prev.layout, &next.layout)) return error.AddressTagCollision;
                continue;
            }
            merged.appendAssumeCapacity(next);
        }
        return try LayoutTable.create(a, merged.items);
    }

    pub fn setPart(self: *Image, a: A, part: *Part) !void {
        const existing = if (self.parts) |p| p.items else &.{};
        var entries = try std.ArrayList(PartEntry).initCapacity(a, existing.len + 1);
        defer entries.deinit(a);
        var inserted = false;
        var replaced = false;
        for (existing) |e| {
            if (!inserted) {
                switch (std.mem.order(u8, &e.id, &part.id)) {
                    .lt => entries.appendAssumeCapacity(e),
                    .eq => {
                        entries.appendAssumeCapacity(.{ .id = part.id, .part = part });
                        inserted = true;
                        replaced = true;
                    },
                    .gt => {
                        entries.appendAssumeCapacity(.{ .id = part.id, .part = part });
                        entries.appendAssumeCapacity(e);
                        inserted = true;
                    },
                }
            } else {
                entries.appendAssumeCapacity(e);
            }
        }
        if (!inserted) entries.appendAssumeCapacity(.{ .id = part.id, .part = part });
        if (!replaced) {
            // O(P) incremental merge instead of O(P log P) full layout rebuild.
            const next_layouts = try mergePartLayouts(a, self.layouts, part.id, part);
            errdefer if (next_layouts) |l| l.release();
            const next_parts = try PartSet.create(a, entries.items);
            if (self.layouts) |old| old.release();
            if (self.parts) |old| old.release();
            self.parts = next_parts;
            self.layouts = next_layouts;
            return;
        }
        try self.installPartEntries(a, entries.items);
    }

    /// Candidate generation only. Replace exactly the captured input set with
    /// one owning output; unrelated and post-cut parts retain their own leases.
    /// The caller replaces key/address values in the same candidate generation.
    pub fn replaceParts(self: *Image, a: A, retired: []const [32]u8, output: *Part) !void {
        var retired_set: std.AutoHashMapUnmanaged([32]u8, void) = .empty;
        defer retired_set.deinit(a);
        try retired_set.ensureTotalCapacity(a, @intCast(retired.len));
        for (retired) |id| try retired_set.put(a, id, {});
        const existing = if (self.parts) |p| p.items else &.{};
        var entries = try std.ArrayList(PartEntry).initCapacity(a, existing.len + 1);
        defer entries.deinit(a);
        var inserted = false;
        for (existing) |e| {
            if (retired_set.contains(e.id)) continue;
            if (!inserted) {
                switch (std.mem.order(u8, &e.id, &output.id)) {
                    .lt => entries.appendAssumeCapacity(e),
                    .eq => {
                        entries.appendAssumeCapacity(.{ .id = output.id, .part = output });
                        inserted = true;
                    },
                    .gt => {
                        entries.appendAssumeCapacity(.{ .id = output.id, .part = output });
                        entries.appendAssumeCapacity(e);
                        inserted = true;
                    },
                }
            } else {
                entries.appendAssumeCapacity(e);
            }
        }
        if (!inserted) entries.appendAssumeCapacity(.{ .id = output.id, .part = output });
        try self.installPartEntries(a, entries.items);
    }

    /// Rebuild just the small part registry when complete parts are dead. No
    /// permanent tombstone/old-owner chain is left behind.
    pub fn pruneDeadParts(self: *Image, a: A) !void {
        const existing = if (self.parts) |p| p.items else return;
        var dead = false;
        for (existing) |e| if (e.part.liveDocuments() == 0) {
            dead = true;
            break;
        };
        if (!dead) return;
        var entries = try std.ArrayList(PartEntry).initCapacity(a, existing.len);
        defer entries.deinit(a);
        for (existing) |e| if (e.part.liveDocuments() != 0) entries.appendAssumeCapacity(e);
        try self.installPartEntries(a, entries.items);
    }

    pub fn getPart(self: *const Image, id: [32]u8) !*Part {
        const set = self.parts orelse return error.UnknownNativePart;
        return set.find(id) orelse return error.UnknownNativePart;
    }

    pub fn locate(self: *const Image, a: A, key: ids.EntityKey) !?Located {
        var w = codec.Writer{ .allocator = a };
        defer w.deinit();
        try ids.writeEntity(&w, key);
        const val = try self.mapping.get(w.bytes.items) orelse return null;
        defer val.deinit();
        const bytes = val.bytes;
        if (bytes.len == 0) return null;
        if (bytes.len != encoded_address_bytes) return error.InvalidNativeAddress;
        const tag = std.mem.readInt(u64, bytes[0..8], .little);
        const doc = std.mem.readInt(u32, bytes[8..12], .little);
        const layout_table = self.layouts orelse return error.UnknownNativePart;
        const resolved = layout_table.find(tag) orelse return error.UnknownNativePart;
        const id = Address{ .part = resolved.part, .layout = resolved.layout, .doc = doc };
        const part = try self.getPart(id.part);
        return .{ .part = part, .identity = id, .address = try part.address(id.layout, id.doc) };
    }

    pub fn install(self: *Image, a: A, part: *Part, receipts: []const Receipt) !void {
        if (self.hasPart(part.id)) return error.DuplicateNativePart;
        try self.setPart(a, part);
        if (receipts.len == 0) return;
        var batch: RunMap.Batch = .{};
        defer batch.deinit(a);
        var key = codec.Writer{ .allocator = a };
        defer key.deinit();
        for (receipts) |receipt| {
            _ = try part.address(receipt.layout, receipt.doc);
            key.bytes.clearRetainingCapacity();
            try ids.writeEntity(&key, receipt.key);
            const value = encodeCompactAddress(part.id, receipt.layout, receipt.doc);
            try batch.append(a, key.bytes.items, &value);
        }
        try batch.flushInto(&self.mapping, a);
    }

    pub const Change = struct { key: ids.EntityKey, fields: []const FieldUpdate, live: bool };

    pub fn change(self: *Image, environment: *Environment, key: ids.EntityKey, fields: []const FieldUpdate, live: bool) !void {
        try self.applyChanges(environment, &.{.{ .key = key, .fields = fields, .live = live }});
    }

    /// Already coalesced keys are grouped by physical part. One RAM image is
    /// derived per affected part, rather than once per document or field.
    pub fn applyChanges(self: *Image, environment: *Environment, changes: []const Change) !void {
        const a = environment.allocator;
        const Group = struct { source: *Part, rows: std.ArrayList(core.RowUpdate) = .empty, live: std.ArrayList(core.LiveUpdate) = .empty };
        var groups: std.AutoHashMapUnmanaged([32]u8, Group) = .empty;
        defer {
            var values = groups.valueIterator();
            while (values.next()) |g| {
                g.rows.deinit(a);
                g.live.deinit(a);
            }
            groups.deinit(a);
        }
        for (changes) |edit| {
            const old = try self.locate(a, edit.key) orelse return error.MissingNativeAddress;
            const entry = try groups.getOrPut(a, old.identity.part);
            if (!entry.found_existing) entry.value_ptr.* = .{ .source = old.part };
            const group = entry.value_ptr;
            for (edit.fields) |field| try group.rows.append(a, .{ .address = old.address, .field = field.field, .row = field.row });
            try group.live.append(a, .{ .address = old.address, .live = edit.live });
        }
        var values = groups.valueIterator();
        while (values.next()) |g| {
            const Less = struct {
                fn rows(_: void, x: core.RowUpdate, y: core.RowUpdate) bool {
                    if (x.address.segment != y.address.segment) return x.address.segment < y.address.segment;
                    if (x.field != y.field) return x.field < y.field;
                    return x.address.doc < y.address.doc;
                }
                fn live(_: void, x: core.LiveUpdate, y: core.LiveUpdate) bool {
                    return if (x.address.segment == y.address.segment) x.address.doc < y.address.doc else x.address.segment < y.address.segment;
                }
            };
            std.mem.sort(core.RowUpdate, g.rows.items, {}, Less.rows);
            std.mem.sort(core.LiveUpdate, g.live.items, {}, Less.live);
            const part = try g.source.changed(environment, g.rows.items, g.live.items);
            defer part.release();
            try self.setPart(a, part);
        }
        var batch: RunMap.Batch = .{};
        defer batch.deinit(a);
        var key = codec.Writer{ .allocator = a };
        defer key.deinit();
        for (changes) |edit| if (!edit.live) {
            key.bytes.clearRetainingCapacity();
            try ids.writeEntity(&key, edit.key);
            try batch.append(a, key.bytes.items, "");
        };
        try batch.flushInto(&self.mapping, a);
    }

    pub const Cursor = struct {
        items: []const PartEntry = &.{},
        index: usize = 0,

        pub fn next(self: *Cursor) ?*const Part {
            if (self.index >= self.items.len) return null;
            const part = self.items[self.index].part;
            self.index += 1;
            return part;
        }
    };

    pub fn iterator(self: *const Image) Cursor {
        return self.iteratorFrom("");
    }

    pub fn iteratorFrom(self: *const Image, from: []const u8) Cursor {
        const set = self.parts orelse return .{};
        return .{ .items = set.items, .index = set.lowerBound(from) };
    }
};

test "ZS-471: dense-vector geometric compaction prevents O(N^2) HNSW rebuilds and preserves idle unification" {
    // 1. Single small delta next to a large HNSW base: NEVER rebuild online.
    try std.testing.expectEqual(
        @as(?Image.CompactionRange, null),
        Image.selectDenseVectorMergeRange(&.{ 100, 45_000 }, &.{ false, false }, false),
    );

    // 2. Four small deltas + large HNSW base: merge ONLY the 4 deltas [0..4), leave 45_000 untouched.
    try std.testing.expectEqual(
        @as(?Image.CompactionRange, .{ .start = 0, .end = 4 }),
        Image.selectDenseVectorMergeRange(&.{ 100, 100, 100, 100, 45_000 }, &.{ false, false, false, false, false }, false),
    );

    // 3. Tiny outlier + adjacent medium parts reaching >=25% of base: skip outlier, merge [1..5).
    try std.testing.expectEqual(
        @as(?Image.CompactionRange, .{ .start = 1, .end = 5 }),
        Image.selectDenseVectorMergeRange(&.{ 400, 5_000, 6_000, 7_000, 45_000 }, &.{ false, false, false, false, false }, false),
    );

    // 4. Two HNSW parts (11% delta): skip in geometric mode, unify in idle unify mode.
    try std.testing.expectEqual(
        @as(?Image.CompactionRange, null),
        Image.selectDenseVectorMergeRange(&.{ 5_000, 45_000 }, &.{ false, false }, false),
    );
    try std.testing.expectEqual(
        @as(?Image.CompactionRange, .{ .start = 0, .end = 2 }),
        Image.selectDenseVectorMergeRange(&.{ 5_000, 45_000 }, &.{ false, false }, true),
    );

    // 5. Fragmented (>50% deleted) large HNSW base IS absorbed even by small delta.
    try std.testing.expectEqual(
        @as(?Image.CompactionRange, .{ .start = 0, .end = 2 }),
        Image.selectDenseVectorMergeRange(&.{ 100, 45_000 }, &.{ false, true }, false),
    );

    // 6. Simulate 100 batches x 500 docs = 50,000 docs under online geometric compaction:
    //    total merged docs MUST stay O(N log N) (< 5x N), never O(N^2) (~50x N).
    const a = std.testing.allocator;
    var parts: std.ArrayList(u64) = .empty;
    defer parts.deinit(a);
    var frags: std.ArrayList(bool) = .empty;
    defer frags.deinit(a);
    var total_merged_docs: u64 = 0;

    for (0..100) |_| {
        try parts.append(a, 500);
        try frags.append(a, false);
        while (parts.items.len > Image.dense_vector_online_max_parts_per_shard) {
            std.mem.sort(u64, parts.items, {}, std.sort.asc(u64));
            @memset(frags.items, false);
            const r = Image.selectDenseVectorMergeRange(parts.items, frags.items, false) orelse break;
            var merged: u64 = 0;
            for (parts.items[r.start..r.end]) |v| merged += v;
            total_merged_docs += merged;
            parts.items[r.start] = merged;
            const tail = parts.items.len - r.end;
            std.mem.copyForwards(u64, parts.items[r.start + 1 .. r.start + 1 + tail], parts.items[r.end..]);
            parts.shrinkRetainingCapacity(r.start + 1 + tail);
            frags.shrinkRetainingCapacity(parts.items.len);
        }
    }
    try std.testing.expect(parts.items.len <= Image.dense_vector_online_max_parts_per_shard);
    // 50,000 docs: O(N log_4 N) stays well under 4x (old O(N^2) rebuilt ~2,500,000 docs = 50x!).
    try std.testing.expect(total_merged_docs < 250_000);
}
