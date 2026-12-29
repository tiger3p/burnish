//! One immutable logical partition image. Every component is adopted at one
//! canonical prefix; physical native parts remain separately address-bound.
const std = @import("std");
const envs = @import("../../runtime/environment.zig");
const Schema = @import("../source/schema.zig").Schema;
const Entities = @import("entities.zig").Entities;
const Relations = @import("relations.zig").Relations;
const csr_mod = @import("relations_csr.zig");
const Statistics = @import("statistics.zig").Statistics;
const Native = @import("../native/image.zig").Image;
pub const Binding = struct { scope: u64, schema: [32]u8, content: [32]u8, stats: [32]u8, cut: u64 };
/// Existing readable content proves a physical replacement. A schema activation
/// may extend unchanged delivery coverage after its own durable-cut validation.
pub const EquivalentBacking = struct { source: *const Generation, through: ?u64 = null };
/// Authenticated restart metadata is the completion authority for reopened roots.
pub const RestoredImage = struct { binding: Binding };
pub fn statisticsStamp(schema: [32]u8, scope: u64, version: u64) [32]u8 {
    var h = std.crypto.hash.sha2.Sha256.init(.{});
    h.update("burnish-live-statistics-v1");
    h.update(&schema);
    var numbers: [16]u8 = undefined;
    std.mem.writeInt(u64, numbers[0..8], scope, .little);
    std.mem.writeInt(u64, numbers[8..16], version, .little);
    h.update(&numbers);
    return h.finalResult();
}
pub const TtlEntry = struct {
    expires_at_ms: u64,
    key_off: u32,
    key_len: u32,
    body_ref: @import("entities.zig").BodyRef,
};

pub const TtlIndex = struct {
    allocator: std.mem.Allocator,
    entries: []TtlEntry,
    key_bytes: []u8,

    pub fn build(a: std.mem.Allocator, entities: *const Entities) !*TtlIndex {
        const codec = @import("../codec.zig");
        const ids = @import("../source/identity.zig");
        const Anchor = @import("entities.zig").Anchor;

        const TempEntry = struct {
            expires_at_ms: u64,
            key: []u8,
            body_ref: @import("entities.zig").BodyRef,
        };
        var scratch_arena = std.heap.ArenaAllocator.init(a);
        defer scratch_arena.deinit();
        const sa = scratch_arena.allocator();

        var temp: std.ArrayList(TempEntry) = .empty;
        var total_key_bytes: usize = 0;

        var it = entities.keys.iterator("");
        defer it.deinit();
        while (try it.next()) |entry| {
            if (entry.value.len != Anchor.encoded_bytes or entry.value[0] != 1) continue;
            const exp_ms = std.mem.readInt(u64, entry.value[105..113], .little);
            if (exp_ms == 0) continue;
            var kr = codec.Reader{ .bytes = entry.key };
            const ek = try ids.readEntity(&kr);
            var vr = codec.Reader{ .bytes = entry.value };
            const anc = try Anchor.read(&vr);
            const kdup = try sa.dupe(u8, ek.key);
            total_key_bytes = try std.math.add(usize, total_key_bytes, kdup.len);
            try temp.append(sa, .{
                .expires_at_ms = exp_ms,
                .key = kdup,
                .body_ref = anc.bodyRef(),
            });
        }

        std.mem.sort(TempEntry, temp.items, {}, struct {
            fn less(_: void, x: TempEntry, y: TempEntry) bool {
                if (x.expires_at_ms != y.expires_at_ms) return x.expires_at_ms < y.expires_at_ms;
                return std.mem.order(u8, x.key, y.key) == .lt;
            }
        }.less);

        const entries: []TtlEntry = if (temp.items.len != 0) try a.alloc(TtlEntry, temp.items.len) else &.{};
        errdefer if (entries.len != 0) a.free(entries);
        const key_buf: []u8 = if (total_key_bytes != 0) try a.alloc(u8, total_key_bytes) else &.{};
        errdefer if (key_buf.len != 0) a.free(key_buf);

        var koff: usize = 0;
        for (temp.items, entries) |te, *dst| {
            @memcpy(key_buf[koff .. koff + te.key.len], te.key);
            dst.* = .{
                .expires_at_ms = te.expires_at_ms,
                .key_off = @intCast(koff),
                .key_len = @intCast(te.key.len),
                .body_ref = te.body_ref,
            };
            koff += te.key.len;
        }

        const idx = try a.create(TtlIndex);
        idx.* = .{
            .allocator = a,
            .entries = entries,
            .key_bytes = key_buf,
        };
        return idx;
    }

    pub fn destroy(self: *TtlIndex) void {
        const a = self.allocator;
        if (self.entries.len != 0) a.free(self.entries);
        if (self.key_bytes.len != 0) a.free(self.key_bytes);
        self.* = undefined;
        a.destroy(self);
    }

    pub inline fn keyAt(self: *const TtlIndex, e: TtlEntry) []const u8 {
        return self.key_bytes[e.key_off .. e.key_off + e.key_len];
    }

    /// Upper-bound binary search returning all entries with `expires_at_ms <= eval_ms` in O(log K).
    pub fn expiredPrefix(self: *const TtlIndex, eval_ms: u64) []const TtlEntry {
        var lo: usize = 0;
        var hi: usize = self.entries.len;
        while (lo < hi) {
            const mid = lo + (hi - lo) / 2;
            if (self.entries[mid].expires_at_ms <= eval_ms) {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        return self.entries[0..lo];
    }
};

pub const ExpiredStatsSnapshot = struct {
    allocator: std.mem.Allocator,
    refs: std.atomic.Value(usize) = .init(1),
    expired_count: usize,
    stats: Statistics,

    fn create(a: std.mem.Allocator, expired_count: usize, stats: Statistics, initial_refs: usize) !*ExpiredStatsSnapshot {
        const snap = try a.create(ExpiredStatsSnapshot);
        snap.* = .{
            .allocator = a,
            .refs = .init(initial_refs),
            .expired_count = expired_count,
            .stats = stats,
        };
        return snap;
    }

    fn retain(self: *ExpiredStatsSnapshot) !*ExpiredStatsSnapshot {
        var old = self.refs.load(.monotonic);
        while (true) {
            if (old == std.math.maxInt(usize)) return error.TooManyReaders;
            if (self.refs.cmpxchgWeak(old, old + 1, .monotonic, .monotonic)) |actual| old = actual else return self;
        }
    }

    fn release(self: *ExpiredStatsSnapshot) void {
        const old = self.refs.fetchSub(1, .acq_rel);
        std.debug.assert(old != 0);
        if (old != 1) return;
        const a = self.allocator;
        self.stats.deinit();
        self.* = undefined;
        a.destroy(self);
    }
};

pub const Generation = opaque {
    const Data = struct {
        environment: ?envs.Lease,
        references: std.atomic.Value(usize) = .init(1),
        schema: *Schema,
        binding: Binding,
        entities: Entities,
        relations: Relations,
        dense_reverse: std.atomic.Value(?*csr_mod.DenseReverse) = .init(null),
        csr_attempted: std.atomic.Value(bool) = .init(false),
        ttl_index: std.atomic.Value(?*TtlIndex) = .init(null),
        csr_mutex: std.Io.Mutex = .init,
        expired_stats_mutex: std.Io.Mutex = .init,
        expired_stats_cache: ?*ExpiredStatsSnapshot = null,
        statistics: Statistics,
        native: Native,
        min_expires_at_ms: u64 = std.math.maxInt(u64),
        tracked_account: ?*@import("../native/account.zig").Account = null,
    };
    fn data(self: *const Generation) *Data {
        return @ptrCast(@alignCast(@constCast(self)));
    }
    pub fn binding(self: *const Generation) Binding {
        return self.data().binding;
    }
    pub fn schema(self: *const Generation) *const Schema {
        return self.data().schema;
    }
    pub fn entities(self: *const Generation) *const Entities {
        return &self.data().entities;
    }
    pub fn relations(self: *const Generation) *const Relations {
        return &self.data().relations;
    }
    pub fn minExpiresAtMs(self: *const Generation) u64 {
        return self.data().min_expires_at_ms;
    }
    pub inline fn hasExpiredAt(self: *const Generation, eval_ms: u64) bool {
        return eval_ms >= self.data().min_expires_at_ms;
    }
    /// Returns `true` if this generation has disk-backed reverse runs that can
    /// inherit a `DenseReverse` CSR across subsequent generations in O(1), and
    /// does not yet have one attached.
    pub fn needsDiskCsrPrewarm(self: *const Generation) bool {
        const d = self.data();
        if (d.dense_reverse.load(.acquire) != null) return false;
        return d.relations.reverse.disk_runs != null and d.relations.sources.disk_runs != null;
    }
    /// Returns `true` if this generation has enough reverse edges to benefit from
    /// a `DenseReverse` CSR and does not yet have one attached (used for one-shot
    /// post-bulk/post-restore prewarm; online mutations use `needsDiskCsrPrewarm`).
    pub fn needsCsrPrewarm(self: *const Generation) bool {
        const d = self.data();
        if (d.dense_reverse.load(.acquire) != null) return false;
        if (d.relations.reverse.disk_runs != null and d.relations.sources.disk_runs != null) return true;
        return d.relations.reverse.disk_runs == null and d.relations.reverse.ram_bytes >= csr_mod.min_ram_csr_bytes;
    }
    /// Non-blocking accessor for an already-installed `DenseReverse` CSR.
    pub fn currentCsr(self: *const Generation) ?*csr_mod.DenseReverse {
        return self.data().dense_reverse.load(.acquire);
    }
    /// Background eager CSR prewarm helper (non-fatal on transient OOM/errors).
    /// When `hint` shares the same immutable `reverse` + `sources` disk runs,
    /// refreshes `base_target_live` in O(entities) (~3 ms) instead of rescanning
    /// the entire reverse graph.
    pub fn prewarmCsrWithHint(self: *const Generation, hint: ?*csr_mod.DenseReverse) void {
        const d = self.data();
        if (d.dense_reverse.load(.acquire) != null) return;
        const io = d.environment.?.io();
        d.csr_mutex.lockUncancelable(io);
        defer d.csr_mutex.unlock(io);
        if (d.dense_reverse.load(.acquire) != null) return;
        if (hint) |prev| {
            if (prev.matchesDiskRuns(&d.relations, &d.entities)) {
                const retained = prev.retain() catch return;
                if (d.dense_reverse.cmpxchgStrong(null, retained, .acq_rel, .acquire) != null) retained.release();
                return;
            }
            if (prev.matchesGraph(&d.relations)) {
                const a = d.environment.?.allocator();
                const refreshed = prev.refreshTargets(a, &d.entities) catch return;
                if (d.dense_reverse.cmpxchgStrong(null, refreshed, .acq_rel, .acquire) != null) refreshed.release();
                return;
            }
        }
        const a = d.environment.?.allocator();
        const built = csr_mod.DenseReverse.build(a, d.schema.kind, &d.relations, &d.entities) catch return;
        if (built) |csr| {
            if (d.dense_reverse.cmpxchgStrong(null, csr, .acq_rel, .acquire) != null) csr.release();
        }
    }
    /// O(1) CSR handoff when a background prewarm finished on an immediately
    /// prior generation sharing identical immutable disk runs.
    pub fn adoptCsrFrom(self: *const Generation, source: *const Generation) void {
        const d = self.data();
        if (d.dense_reverse.load(.acquire) != null) return;
        const csr = source.data().dense_reverse.load(.acquire) orelse return;
        if (!csr.matchesDiskRuns(&d.relations, &d.entities)) return;
        const retained = csr.retain() catch return;
        if (d.dense_reverse.cmpxchgStrong(null, retained, .acq_rel, .acquire) != null) {
            retained.release();
        }
    }
    /// Lazily build and cache the immutable shard-local CSR reverse adjacency
    /// index for this `Generation`. Single-flight via `csr_mutex` so a query
    /// thread never duplicates an in-flight background prewarm build.
    pub fn denseReverse(self: *const Generation) !?*csr_mod.DenseReverse {
        const d = self.data();
        if (d.dense_reverse.load(.acquire)) |existing| return existing;
        if (d.csr_attempted.load(.acquire)) return null;
        const io = d.environment.?.io();
        d.csr_mutex.lockUncancelable(io);
        defer d.csr_mutex.unlock(io);
        if (d.dense_reverse.load(.acquire)) |existing| return existing;
        if (d.csr_attempted.load(.acquire)) return null;
        const a = d.environment.?.allocator();
        const built = csr_mod.DenseReverse.build(a, d.schema.kind, &d.relations, &d.entities) catch |err| switch (err) {
            error.OutOfMemory => return null,
            else => return err,
        };
        const csr = built orelse {
            d.csr_attempted.store(true, .release);
            return null;
        };
        if (d.dense_reverse.cmpxchgStrong(null, csr, .acq_rel, .acquire)) |winner| {
            csr.release();
            return winner;
        }
        return csr;
    }
    /// Encapsulated reverse adjacency query: returns deduplicated live incoming
    /// source keys for `field` (optionally restricted to `want_source_kind` and
    /// `filter_targets`). Returned slices borrow `self` (for CSR sources) or
    /// `out_arena` (for delta/fallback sources).
    pub fn collectLiveIncomingSources(
        self: *const Generation,
        field: []const u8,
        want_source_kind: ?[]const u8,
        filter_targets: ?[]const []const u8,
        scratch: std.mem.Allocator,
        out_arena: std.mem.Allocator,
    ) ![]const []const u8 {
        const res = try self.collectLiveIncomingSourcesPartitioned(field, want_source_kind, filter_targets, &.{}, scratch, out_arena);
        return res.keys;
    }

    pub fn collectLiveIncomingSourcesPartitioned(
        self: *const Generation,
        field: []const u8,
        want_source_kind: ?[]const u8,
        filter_targets: ?[]const []const u8,
        partition_ranges: []const csr_mod.PartitionRange,
        scratch: std.mem.Allocator,
        out_arena: std.mem.Allocator,
    ) !csr_mod.PartitionedSources {
        return self.collectLiveIncomingSourcesPartitionedWithSip(field, want_source_kind, filter_targets, null, partition_ranges, scratch, out_arena);
    }

    pub fn collectLiveIncomingSourcesPartitionedWithSip(
        self: *const Generation,
        field: []const u8,
        want_source_kind: ?[]const u8,
        filter_targets: ?[]const []const u8,
        sip: ?*const @import("../query/sip_filter.zig").SipFilter,
        partition_ranges: []const csr_mod.PartitionRange,
        scratch: std.mem.Allocator,
        out_arena: std.mem.Allocator,
    ) !csr_mod.PartitionedSources {
        return self.collectLiveIncomingSourcesPartitionedWithSipEx(field, want_source_kind, filter_targets, sip, partition_ranges, null, scratch, out_arena);
    }

    fn collectLiveIncomingSourcesPartitionedWithSipEx(
        self: *const Generation,
        field: []const u8,
        want_source_kind: ?[]const u8,
        filter_targets: ?[]const []const u8,
        sip: ?*const @import("../query/sip_filter.zig").SipFilter,
        partition_ranges: []const csr_mod.PartitionRange,
        exclude_source: ?csr_mod.SourceExclude,
        scratch: std.mem.Allocator,
        out_arena: std.mem.Allocator,
    ) !csr_mod.PartitionedSources {
        const d = self.data();
        if (try self.denseReverse()) |csr| {
            return csr.collectIncomingSourcesPartitionedWithSip(&d.relations, &d.entities, field, want_source_kind, filter_targets, sip, partition_ranges, exclude_source, scratch, out_arena);
        }
        const key_dict = @import("key_dict.zig");
        const raw_keys: []const []const u8 = if (filter_targets == null)
            try csr_mod.collectLiveIncomingFallbackFilteredWithSip(&d.relations, &d.entities, d.schema.kind, field, want_source_kind, .none, sip, exclude_source, scratch, out_arena)
        else blk_scan: {
            var scan = Scan.init(scratch, self);
            defer scan.deinit();
            var dedup: csr_mod.KindKeySet = .empty;
            var keys: std.ArrayList([]const u8) = .empty;
            for (filter_targets.?) |tkey| {
                if (try scan.entity(tkey) == null) continue;
                const entity_key = @import("../source/identity.zig").EntityKey{ .kind = d.schema.kind, .key = tkey };
                var cursor = try scan.adjacency.incoming(field, entity_key, want_source_kind);
                defer cursor.deinit();
                while (try cursor.next()) |edge| {
                    if (want_source_kind) |wk| if (!std.mem.eql(u8, edge.kind, wk)) continue;
                    if (exclude_source) |ex| if (ex.excludes(edge.kind, edge.key)) continue;
                    if (sip) |f| if (!f.contains(key_dict.entityStableId(edge))) continue;
                    if (dedup.contains(.{ .kind = edge.kind, .key = edge.key })) continue;
                    const owned = try out_arena.dupe(u8, edge.key);
                    const owned_kind = if (want_source_kind) |wk| wk else try scratch.dupe(u8, edge.kind);
                    try dedup.put(scratch, .{ .kind = owned_kind, .key = owned }, {});
                    try keys.append(out_arena, owned);
                }
            }
            break :blk_scan try keys.toOwnedSlice(out_arena);
        };
        if (partition_ranges.len == 0) return .{ .keys = raw_keys, .bucket_ends = &.{} };
        return try partitionKeySlice(raw_keys, want_source_kind, partition_ranges, scratch, out_arena);
    }

    pub fn collectLiveIncomingSourcesByStableIdsWithSip(
        self: *const Generation,
        field: []const u8,
        want_source_kind: ?[]const u8,
        filter_target_ids: []const u64,
        sip: ?*const @import("../query/sip_filter.zig").SipFilter,
        scratch: std.mem.Allocator,
        out_arena: std.mem.Allocator,
    ) ![]const []const u8 {
        return self.collectLiveIncomingSourcesByStableIdsWithSipEx(field, want_source_kind, filter_target_ids, sip, null, scratch, out_arena);
    }

    fn collectLiveIncomingSourcesByStableIdsWithSipEx(
        self: *const Generation,
        field: []const u8,
        want_source_kind: ?[]const u8,
        filter_target_ids: []const u64,
        sip: ?*const @import("../query/sip_filter.zig").SipFilter,
        exclude_source: ?csr_mod.SourceExclude,
        scratch: std.mem.Allocator,
        out_arena: std.mem.Allocator,
    ) ![]const []const u8 {
        if (filter_target_ids.len == 0) return &.{};
        const d = self.data();
        if (try self.denseReverse()) |csr| {
            const res = try csr.collectIncomingSourcesFilteredWithSip(
                &d.relations,
                &d.entities,
                field,
                want_source_kind,
                .{ .stable_ids = filter_target_ids },
                sip,
                &.{},
                exclude_source,
                scratch,
                out_arena,
            );
            return res.keys;
        }
        return csr_mod.collectLiveIncomingFallbackFilteredWithSip(
            &d.relations,
            &d.entities,
            d.schema.kind,
            field,
            want_source_kind,
            .{ .stable_ids = filter_target_ids },
            sip,
            exclude_source,
            scratch,
            out_arena,
        );
    }

    pub fn collectLiveIncomingStableIdsWithSip(
        self: *const Generation,
        field: []const u8,
        want_source_kind: ?[]const u8,
        filter_target_ids: ?[]const u64,
        filter_source_ids: ?*const std.AutoHashMapUnmanaged(u64, void),
        sip: ?*const @import("../query/sip_filter.zig").SipFilter,
        partition_ranges: []const csr_mod.PartitionRange,
        scratch: std.mem.Allocator,
        out_arena: std.mem.Allocator,
    ) !csr_mod.PartitionedStableIds {
        const d = self.data();
        if (try self.denseReverse()) |csr| {
            return csr.collectLiveIncomingStableIdsWithSip(
                &d.relations,
                &d.entities,
                field,
                want_source_kind,
                filter_target_ids,
                filter_source_ids,
                sip,
                partition_ranges,
                scratch,
                out_arena,
            );
        }
        return csr_mod.collectLiveIncomingStableIdsFallbackWithSip(
            &d.relations,
            &d.entities,
            d.schema.kind,
            field,
            want_source_kind,
            filter_target_ids,
            filter_source_ids,
            sip,
            partition_ranges,
            scratch,
            out_arena,
        );
    }

    pub fn partitionKeySlice(
        raw_keys: []const []const u8,
        kind_opt: ?[]const u8,
        partition_ranges: []const csr_mod.PartitionRange,
        scratch: std.mem.Allocator,
        out_arena: std.mem.Allocator,
    ) !csr_mod.PartitionedSources {
        const R = partition_ranges.len;
        const bucket_ends = try out_arena.alloc(u64, R);
        if (R == 0) return .{ .keys = raw_keys, .bucket_ends = bucket_ends };
        if (R == 1 and partition_ranges[0].first == 0 and partition_ranges[0].last == std.math.maxInt(u64)) {
            bucket_ends[0] = raw_keys.len;
            return .{ .keys = raw_keys, .bucket_ends = bucket_ends };
        }
        const kind = kind_opt orelse return error.InvalidReadRequest;
        const counts = try scratch.alloc(usize, R);
        @memset(counts, 0);
        const assigned = try scratch.alloc(?usize, raw_keys.len);
        for (raw_keys, assigned) |k, *dst| {
            const digest = try @import("../source/identity.zig").entityDigest(.{ .kind = kind, .key = k });
            const token = std.mem.readInt(u64, digest[0..8], .big);
            var hit: ?usize = null;
            for (partition_ranges, 0..) |rng, bi| {
                if (rng.first <= token and token <= rng.last) {
                    hit = bi;
                    counts[bi] += 1;
                    break;
                }
            }
            dst.* = hit;
        }
        const cursors = try scratch.alloc(usize, R);
        var acc: usize = 0;
        for (0..R) |bi| {
            cursors[bi] = acc;
            acc += counts[bi];
            bucket_ends[bi] = acc;
        }
        const out_keys = try out_arena.alloc([]const u8, acc);
        for (raw_keys, assigned) |k, maybe_bi| {
            if (maybe_bi) |bi| {
                out_keys[cursors[bi]] = k;
                cursors[bi] += 1;
            }
        }
        return .{ .keys = out_keys, .bucket_ends = bucket_ends };
    }
    /// A synchronous entity view borrows this pinned image and the input key.
    /// Identity and adjacency share one canonical anchor from this image.
    pub const Entity = struct {
        image: *const Generation,
        source: @import("../source/identity.zig").EntityKey,
        anchor: @import("entities.zig").Anchor,
        pub fn outgoing(self: Entity, a: std.mem.Allocator, field: []const u8, kind: ?[]const u8) !Relations.Cursor {
            return self.image.relations().outgoingResolved(a, self.source, self.anchor, field, kind, null);
        }
    };
    pub fn entity(self: *const Generation, a: std.mem.Allocator, key: []const u8) !?Entity {
        const source = @import("../source/identity.zig").EntityKey{ .kind = self.schema().kind, .key = key };
        const anchor = try self.entities().anchor(a, source) orelse return null;
        if (!anchor.metadata.present) return null;
        return .{ .image = self, .source = source, .anchor = anchor };
    }
    pub fn entityAt(self: *const Generation, a: std.mem.Allocator, key: []const u8, eval_ms: u64) !?Entity {
        const source = @import("../source/identity.zig").EntityKey{ .kind = self.schema().kind, .key = key };
        const anchor = try self.entities().anchor(a, source) orelse return null;
        if (!anchor.metadata.present or anchor.isExpiredAt(eval_ms)) return null;
        return .{ .image = self, .source = source, .anchor = anchor };
    }
    /// One CPU page owns its search positions and relation scan. The caller
    /// retains this image until scan destruction and all cursors have ended.
    pub const Scan = struct {
        image: *const Generation,
        identities: Entities.Scan,
        adjacency: Relations.Scan,
        pub fn init(a: std.mem.Allocator, image: *const Generation) Scan {
            return .{ .image = image, .identities = .{ .keys = @import("run_map.zig").RunMap.Search.init(image.entities().keys), .address = .{ .allocator = a } }, .adjacency = .{ .allocator = a, .owner = image.relations() } };
        }
        pub fn deinit(self: *Scan) void {
            self.identities.deinit();
            self.adjacency.deinit();
        }
        pub fn entity(self: *Scan, key: []const u8) !?Entity {
            const source = @import("../source/identity.zig").EntityKey{ .kind = self.image.schema().kind, .key = key };
            const anchor = try self.identities.anchor(source) orelse return null;
            if (!anchor.metadata.present) return null;
            return .{ .image = self.image, .source = source, .anchor = anchor };
        }
        pub fn entityAt(self: *Scan, key: []const u8, eval_ms: u64) !?Entity {
            const source = @import("../source/identity.zig").EntityKey{ .kind = self.image.schema().kind, .key = key };
            const anchor = try self.identities.anchor(source) orelse return null;
            if (!anchor.metadata.present or anchor.isExpiredAt(eval_ms)) return null;
            return .{ .image = self.image, .source = source, .anchor = anchor };
        }
        pub fn outgoing(self: *Scan, view: Entity, field: []const u8, kind: ?[]const u8) !Relations.Cursor {
            std.debug.assert(view.image == self.image);
            return self.adjacency.outgoingResolved(view.source, view.anchor, field, kind);
        }
    };

    pub fn ttlIndex(self: *const Generation) !*const TtlIndex {
        const d = self.data();
        if (d.ttl_index.load(.acquire)) |existing| return existing;
        const io = d.environment.?.io();
        d.csr_mutex.lockUncancelable(io);
        defer d.csr_mutex.unlock(io);
        if (d.ttl_index.load(.acquire)) |existing| return existing;
        const a = d.environment.?.allocator();
        const built = try TtlIndex.build(a, &d.entities);
        d.ttl_index.store(built, .release);
        return built;
    }

    /// Build a compact `O(E)` set of ONLY the expired entity keys at `eval_ms`
    /// (key slices borrow `self`'s immutable `TtlIndex.key_bytes`, zero full-shard scan!).
    pub fn collectExpiredKeysAt(
        self: *const Generation,
        a: std.mem.Allocator,
        eval_ms: u64,
    ) !?std.StringHashMapUnmanaged(void) {
        if (!self.hasExpiredAt(eval_ms)) return null;
        const tidx = try self.ttlIndex();
        const expired = tidx.expiredPrefix(eval_ms);
        if (expired.len == 0) return null;
        var out_map: std.StringHashMapUnmanaged(void) = .empty;
        errdefer out_map.deinit(a);
        try out_map.ensureTotalCapacity(a, @intCast(expired.len));
        for (expired) |ex| {
            out_map.putAssumeCapacity(tidx.keyAt(ex), {});
        }
        return out_map;
    }

    /// TTL-aware reverse adjacency query at `eval_ms = hlc.physicalMs(read_ts)`.
    /// Zero overhead when `!self.hasExpiredAt(eval_ms)`.
    pub fn collectLiveIncomingSourcesWithSipAt(
        self: *const Generation,
        field: []const u8,
        want_source_kind: ?[]const u8,
        filter_targets: ?[]const []const u8,
        sip: ?*const @import("../query/sip_filter.zig").SipFilter,
        eval_ms: u64,
        scratch: std.mem.Allocator,
        out_arena: std.mem.Allocator,
    ) ![]const []const u8 {
        if (!self.hasExpiredAt(eval_ms)) {
            const res = try self.collectLiveIncomingSourcesPartitionedWithSip(field, want_source_kind, filter_targets, sip, &.{}, scratch, out_arena);
            return res.keys;
        }
        const expired_opt = try self.collectExpiredKeysAt(scratch, eval_ms);
        if (expired_opt == null) {
            const res = try self.collectLiveIncomingSourcesPartitionedWithSip(field, want_source_kind, filter_targets, sip, &.{}, scratch, out_arena);
            return res.keys;
        }
        const expired_set = expired_opt.?;

        var effective_targets: ?[]const []const u8 = filter_targets;
        if (filter_targets) |ft| {
            var targets: std.ArrayList([]const u8) = .empty;
            for (ft) |tkey| {
                if (!expired_set.contains(tkey)) try targets.append(scratch, tkey);
            }
            if (targets.items.len == 0) return &.{};
            effective_targets = targets.items;
        } else {
            var targets: std.ArrayList([]const u8) = .empty;
            var parts = self.native().iterator();
            while (parts.next()) |part| {
                const reader = part.snapshot.reader();
                for (reader.segments, 0..) |*segment, seg_idx| {
                    const sk = part.key_order.segmentKeys(@intCast(seg_idx));
                    for (sk.entries) |entry| {
                        if (segment.isDeleted(entry.address.doc)) continue;
                        if (!expired_set.contains(entry.key)) {
                            try targets.append(scratch, entry.key);
                        }
                    }
                }
            }
            std.mem.sort([]const u8, targets.items, {}, struct {
                fn less(_: void, x: []const u8, y: []const u8) bool {
                    return std.mem.order(u8, x, y) == .lt;
                }
            }.less);
            var w_idx: usize = 0;
            for (targets.items) |k| {
                if (w_idx == 0 or !std.mem.eql(u8, targets.items[w_idx - 1], k)) {
                    targets.items[w_idx] = k;
                    w_idx += 1;
                }
            }
            targets.items.len = w_idx;
            if (targets.items.len == 0) return &.{};
            effective_targets = targets.items;
        }
        const my_kind = self.schema().kind;
        const exclude_src: ?csr_mod.SourceExclude = if (want_source_kind == null or std.mem.eql(u8, want_source_kind.?, my_kind))
            .{ .kind = my_kind, .keys = &expired_set }
        else
            null;
        return (try self.collectLiveIncomingSourcesPartitionedWithSipEx(field, want_source_kind, effective_targets, sip, &.{}, exclude_src, scratch, out_arena)).keys;
    }

    pub fn collectLiveIncomingSourcesByStableIdsWithSipAt(
        self: *const Generation,
        field: []const u8,
        want_source_kind: ?[]const u8,
        filter_target_ids: []const u64,
        sip: ?*const @import("../query/sip_filter.zig").SipFilter,
        eval_ms: u64,
        scratch: std.mem.Allocator,
        out_arena: std.mem.Allocator,
    ) ![]const []const u8 {
        if (filter_target_ids.len == 0) return &.{};
        if (!self.hasExpiredAt(eval_ms)) {
            return self.collectLiveIncomingSourcesByStableIdsWithSip(field, want_source_kind, filter_target_ids, sip, scratch, out_arena);
        }
        const expired_opt = try self.collectExpiredKeysAt(scratch, eval_ms);
        if (expired_opt == null) {
            return self.collectLiveIncomingSourcesByStableIdsWithSip(field, want_source_kind, filter_target_ids, sip, scratch, out_arena);
        }
        const expired_set = expired_opt.?;
        const key_dict = @import("key_dict.zig");
        const my_kind = self.schema().kind;
        var expired_ids: std.AutoHashMapUnmanaged(u64, void) = .empty;
        try expired_ids.ensureTotalCapacity(scratch, expired_set.count());
        var ex_it = expired_set.keyIterator();
        while (ex_it.next()) |k| expired_ids.putAssumeCapacity(key_dict.stableKeyId(my_kind, k.*), {});

        var kept_tids: std.ArrayList(u64) = .empty;
        for (filter_target_ids) |tid| {
            if (!expired_ids.contains(tid)) try kept_tids.append(scratch, tid);
        }
        if (kept_tids.items.len == 0) return &.{};

        const exclude_src: ?csr_mod.SourceExclude = if (want_source_kind == null or std.mem.eql(u8, want_source_kind.?, my_kind))
            .{ .kind = my_kind, .keys = &expired_set }
        else
            null;
        return self.collectLiveIncomingSourcesByStableIdsWithSipEx(field, want_source_kind, kept_tids.items, sip, exclude_src, scratch, out_arena);
    }

    pub fn collectLiveIncomingStableIdsWithSipAt(
        self: *const Generation,
        field: []const u8,
        want_source_kind: ?[]const u8,
        filter_target_ids: ?[]const u64,
        sip: ?*const @import("../query/sip_filter.zig").SipFilter,
        partition_ranges: []const csr_mod.PartitionRange,
        eval_ms: u64,
        scratch: std.mem.Allocator,
        out_arena: std.mem.Allocator,
    ) !csr_mod.PartitionedStableIds {
        if (!self.hasExpiredAt(eval_ms)) {
            return self.collectLiveIncomingStableIdsWithSip(field, want_source_kind, filter_target_ids, null, sip, partition_ranges, scratch, out_arena);
        }
        const expired_opt = try self.collectExpiredKeysAt(scratch, eval_ms);
        if (expired_opt == null) {
            return self.collectLiveIncomingStableIdsWithSip(field, want_source_kind, filter_target_ids, null, sip, partition_ranges, scratch, out_arena);
        }
        const expired_set = expired_opt.?;
        const key_dict = @import("key_dict.zig");
        const my_kind = self.schema().kind;
        var expired_ids: std.AutoHashMapUnmanaged(u64, void) = .empty;
        try expired_ids.ensureTotalCapacity(scratch, expired_set.count());
        var ex_it = expired_set.keyIterator();
        while (ex_it.next()) |k| expired_ids.putAssumeCapacity(key_dict.stableKeyId(my_kind, k.*), {});

        const emptyPartitioned = struct {
            fn make(oa: std.mem.Allocator, rlen: usize) !csr_mod.PartitionedStableIds {
                if (rlen == 0) return .{ .ids = &.{}, .bucket_ends = &.{} };
                const ends = try oa.alloc(u64, rlen);
                @memset(ends, 0);
                return .{ .ids = &.{}, .bucket_ends = ends };
            }
        }.make;

        var eff_tids_list: std.ArrayList(u64) = .empty;
        if (filter_target_ids) |ft| {
            for (ft) |tid| {
                if (!expired_ids.contains(tid)) try eff_tids_list.append(scratch, tid);
            }
            if (eff_tids_list.items.len == 0) return emptyPartitioned(out_arena, partition_ranges.len);
        } else {
            var seen_tids: std.AutoHashMapUnmanaged(u64, void) = .empty;
            var parts = self.native().iterator();
            while (parts.next()) |part| {
                const reader = part.snapshot.reader();
                for (reader.segments, 0..) |*segment, seg_idx| {
                    const sk = part.key_order.segmentKeys(@intCast(seg_idx));
                    for (sk.entries) |entry| {
                        if (segment.isDeleted(entry.address.doc)) continue;
                        if (expired_set.contains(entry.key)) continue;
                        const stid = key_dict.stableKeyId(my_kind, entry.key);
                        if (!(try seen_tids.getOrPut(scratch, stid)).found_existing) {
                            try eff_tids_list.append(scratch, stid);
                        }
                    }
                }
            }
            if (eff_tids_list.items.len == 0) return emptyPartitioned(out_arena, partition_ranges.len);
        }

        const raw = try self.collectLiveIncomingStableIdsWithSip(field, want_source_kind, eff_tids_list.items, null, sip, partition_ranges, scratch, out_arena);
        if (want_source_kind == null or std.mem.eql(u8, want_source_kind.?, my_kind)) {
            if (raw.bucket_ends.len != 0) {
                const out_buf = try out_arena.alloc(u64, raw.ids.len);
                const new_ends = try out_arena.alloc(u64, raw.bucket_ends.len);
                var out_w: usize = 0;
                var prev_end: usize = 0;
                for (raw.bucket_ends, 0..) |end_u64, bi| {
                    const end: usize = @intCast(end_u64);
                    for (raw.ids[prev_end..end]) |sid| {
                        if (!expired_ids.contains(sid)) {
                            out_buf[out_w] = sid;
                            out_w += 1;
                        }
                    }
                    new_ends[bi] = out_w;
                    prev_end = end;
                }
                return .{ .ids = out_buf[0..out_w], .bucket_ends = new_ends };
            }
            var kept: std.ArrayList(u64) = .empty;
            for (raw.ids) |sid| {
                if (!expired_ids.contains(sid)) try kept.append(out_arena, sid);
            }
            return .{ .ids = try kept.toOwnedSlice(out_arena), .bucket_ends = &.{} };
        }
        return raw;
    }

    /// Safe Leapfrog Triejoin (WCOJ) k-way CSR intersection when `self` has a
    /// clean `DenseReverse` with zero unmaterialized RAM/delta/TTL overlays.
    /// Returns `null` when any overlay requires the general SIP-pushed path.
    pub fn tryIntersectLiveIncomingSourcesAt(
        self: *const Generation,
        field: []const u8,
        want_source_kind: ?[]const u8,
        required_targets: []const []const u8,
        sip: ?*const @import("../query/sip_filter.zig").SipFilter,
        eval_ms: u64,
        scratch: std.mem.Allocator,
        out_arena: std.mem.Allocator,
    ) !?[]const []const u8 {
        if (required_targets.len < 2) return null;
        if (self.hasExpiredAt(eval_ms)) return null;
        const csr = (try self.denseReverse()) orelse return null;
        const d = self.data();
        if (csr.disk_backed) {
            if (d.entities.keys.ram_len != 0) return null;
            if (d.relations.reverse.ram_len != 0) return null;
            if (d.relations.has_retired_sources and d.relations.sources.ram_len != 0) return null;
            if (d.entities.keys.disk_runs != csr.entities_disk_runs) return null;
            const delta = csr.deltaMapCount(&d.relations) orelse return null;
            if (delta != 0) return null;
        }
        return try csr.intersectTargetSourcesWithSip(field, want_source_kind, required_targets, sip, scratch, out_arena);
    }

    pub const EffectiveStats = struct {
        stats: Statistics,
        owned: bool,
        cached_snapshot: ?*ExpiredStatsSnapshot = null,
        pub fn deinit(self: *EffectiveStats) void {
            if (self.cached_snapshot) |snap| {
                snap.release();
            } else if (self.owned) {
                self.stats.deinit();
            }
            self.* = undefined;
        }
    };

    fn applyExpiredSliceToStats(
        self: *const Generation,
        stats_alloc: std.mem.Allocator,
        scratch_alloc: std.mem.Allocator,
        tidx: *const TtlIndex,
        slice: []const TtlEntry,
        body_reader: ?@import("../query/model_features.zig").BodyReader,
        eff: *Statistics,
    ) !void {
        if (slice.len == 0) return;
        const execution = @import("wimble_kernel").runtime.execution;
        const has_exec_scope = execution.current() != null;
        const doc_stats = @import("wimble_kernel").index.prepare.term_stats;
        const sparse_stats = @import("sparse_statistics.zig");
        const shard_codec = @import("../cluster/shard_codec.zig");

        var lex_delta = @import("statistics_delta.zig").Delta.init(scratch_alloc);
        defer lex_delta.deinit();
        var sparse_delta: sparse_stats.Delta = .{};
        defer sparse_delta.deinit(scratch_alloc);
        var has_sparse = false;

        const mut_schema = self.data().schema;
        var doc_arena = std.heap.ArenaAllocator.init(scratch_alloc);
        defer doc_arena.deinit();

        for (slice) |ex| {
            if (has_exec_scope) {
                try execution.charge(16 + (ex.body_ref.raw_len / 64));
            }
            _ = doc_arena.reset(.retain_capacity);
            const da = doc_arena.allocator();
            const ekey = tidx.keyAt(ex);
            const ek = @import("../source/identity.zig").EntityKey{ .kind = mut_schema.kind, .key = ekey };
            const doc = if (!ex.body_ref.isEmpty() and body_reader != null) blk_doc: {
                const raw = try body_reader.?.read_fn(body_reader.?.ctx, scratch_alloc, ex.body_ref);
                defer scratch_alloc.free(raw);
                const slices = try shard_codec.decodeCanonicalEntityInto(da, raw);
                break :blk_doc try mut_schema.documentFromRows(da, ek, slices.fields);
            } else try mut_schema.documentFromRows(da, ek, &.{});

            var old_stats = try doc_stats.DocumentStats.analyze(scratch_alloc, mut_schema.native, doc);
            defer old_stats.deinit();
            try lex_delta.add(&old_stats, null, eff.version);
            if (mut_schema.has_sparse) {
                try sparse_delta.add(scratch_alloc, doc, null);
                has_sparse = true;
            }
        }
        if (!lex_delta.hasLexicalChanges()) lex_delta.version = eff.version;
        try eff.applyDelta(stats_alloc, &lex_delta);
        if (has_sparse) {
            _ = try eff.sparse.applyDelta(stats_alloc, &sparse_delta);
        }
    }

    /// Exact snapshot-isolated `Statistics` at `eval_ms = hlc.physicalMs(read_ts)`.
    /// - Fast path (`!self.hasExpiredAt(eval_ms)` or `expired.len == 0`): O(1) borrow (`owned = false`).
    /// - Incremental cache (`ZS-316`): caches a refcounted `ExpiredStatsSnapshot` keyed by the
    ///   monotonic `TtlIndex.expiredPrefix(eval_ms).len` watermark. Equal counts hit in O(1) with
    ///   zero body reads or forks; advancing counts fold ONLY `expired[prev..cur]` incrementally;
    ///   historical snapshots (`expired.len < cached`) compute exact uncached stats without
    ///   disturbing the forward cache.
    pub fn effectiveStatisticsAt(
        self: *const Generation,
        a: std.mem.Allocator,
        eval_ms: u64,
        body_reader: ?@import("../query/model_features.zig").BodyReader,
    ) !EffectiveStats {
        if (!self.hasExpiredAt(eval_ms)) {
            return .{ .stats = self.statistics().*, .owned = false };
        }
        const tidx = try self.ttlIndex();
        const expired = tidx.expiredPrefix(eval_ms);
        if (expired.len == 0) {
            return .{ .stats = self.statistics().*, .owned = false };
        }

        const d = self.data();
        if (body_reader != null and d.environment != null) {
            const io = d.environment.?.io();
            const cache_alloc = d.environment.?.allocator();
            d.expired_stats_mutex.lockUncancelable(io);
            var locked = true;
            defer if (locked) d.expired_stats_mutex.unlock(io);

            if (d.expired_stats_cache) |cached| {
                if (cached.expired_count == expired.len) {
                    const held = try cached.retain();
                    return .{ .stats = held.stats, .owned = false, .cached_snapshot = held };
                }
                if (expired.len > cached.expired_count) {
                    var eff = try cached.stats.fork();
                    errdefer eff.deinit();
                    try self.applyExpiredSliceToStats(cache_alloc, a, tidx, expired[cached.expired_count..], body_reader, &eff);
                    // One reference for `d.expired_stats_cache`, one reference returned to caller.
                    const next_snap = try ExpiredStatsSnapshot.create(cache_alloc, expired.len, eff, 2);
                    d.expired_stats_cache = next_snap;
                    cached.release();
                    return .{ .stats = next_snap.stats, .owned = false, .cached_snapshot = next_snap };
                }
                // Historical snapshot at an earlier timestamp (`expired.len < cached.expired_count`):
                // release mutex and compute exact stats from base without downgrading forward cache.
                d.expired_stats_mutex.unlock(io);
                locked = false;
            } else {
                var eff = try self.statistics().fork();
                errdefer eff.deinit();
                try self.applyExpiredSliceToStats(cache_alloc, a, tidx, expired, body_reader, &eff);
                // One reference for `d.expired_stats_cache`, one reference returned to caller.
                const next_snap = try ExpiredStatsSnapshot.create(cache_alloc, expired.len, eff, 2);
                d.expired_stats_cache = next_snap;
                return .{ .stats = next_snap.stats, .owned = false, .cached_snapshot = next_snap };
            }
        }

        var eff = try self.statistics().fork();
        errdefer eff.deinit();
        try self.applyExpiredSliceToStats(a, a, tidx, expired, body_reader, &eff);
        return .{ .stats = eff, .owned = true };
    }
    pub fn statistics(self: *const Generation) *const Statistics {
        return &self.data().statistics;
    }
    pub fn native(self: *const Generation) *const Native {
        return &self.data().native;
    }
    pub fn refCount(self: *const Generation) usize {
        return self.data().references.load(.acquire);
    }
    /// Bind this `Generation`'s lifetime to `account.live_generations` once so
    /// `ShardEngine.canGarbageCollectBodyParts` accounts for all live `*Generation`s,
    /// including any historical or schema-superseded snapshots detached from the ring.
    pub fn trackOnAccount(self: *Generation, account: *@import("../native/account.zig").Account) !void {
        const d = self.data();
        if (d.tracked_account != null) return;
        const held = try account.retain();
        _ = held.live_generations.fetchAdd(1, .acq_rel);
        d.tracked_account = held;
    }
    pub fn retain(self: *const Generation) !*Generation {
        const d = self.data();
        var old = d.references.load(.monotonic);
        while (true) {
            if (old == std.math.maxInt(usize)) return error.TooManyReaders;
            if (d.references.cmpxchgWeak(old, old + 1, .monotonic, .monotonic)) |actual| old = actual else return @ptrCast(d);
        }
    }
    /// Reclaim/IO, after actual worker borrows end, not merely cancellation.
    pub fn release(self: *Generation) void {
        const d = self.data();
        const old = d.references.fetchSub(1, .acq_rel);
        std.debug.assert(old != 0);
        if (old != 1) return;
        destroy(d);
    }
    fn destroy(d: *Data) void {
        if (d.expired_stats_cache) |snap| {
            snap.release();
            d.expired_stats_cache = null;
        }
        d.native.deinit();
        d.statistics.deinit();
        if (d.dense_reverse.load(.acquire)) |csr| csr.release();
        if (d.ttl_index.load(.acquire)) |tidx| tidx.destroy();
        d.relations.deinit();
        d.entities.deinit();
        d.schema.release();
        if (d.tracked_account) |acct| {
            _ = acct.live_generations.fetchSub(1, .acq_rel);
            acct.release();
            d.tracked_account = null;
        }
        const a = d.environment.?.allocator();
        var lease = d.environment;
        a.destroy(d);
        envs.Lease.release(&lease);
    }
};
pub const Builder = struct {
    environment: ?envs.Lease,
    schema: ?*Schema,
    scope: u64,
    cursor: u64,
    content: [32]u8,
    entities: Entities = .{},
    relations: Relations = .{},
    inherited_csr: ?*csr_mod.DenseReverse = null,
    statistics: Statistics = .{},
    native: Native = .{},
    min_expires_at_ms: u64 = std.math.maxInt(u64),
    pub fn create(environment: *envs.Environment, scope: u64, schema: *Schema, base: ?*const Generation) !Builder {
        var lease: ?envs.Lease = try environment.retain();
        errdefer envs.Lease.release(&lease);
        const held = try schema.retain();
        errdefer held.release();
        var h = std.crypto.hash.sha2.Sha256.init(.{});
        h.update("burnish-partition-content-v1");
        var id: [8]u8 = undefined;
        std.mem.writeInt(u64, &id, scope, .little);
        h.update(&id);
        h.update(&schema.fingerprint);
        var out = Builder{ .environment = lease, .schema = held, .scope = scope, .cursor = 0, .content = h.finalResult() };
        errdefer {
            if (out.inherited_csr) |csr| csr.release();
            out.native.deinit();
            out.statistics.deinit();
            out.relations.deinit();
            out.entities.deinit();
        }
        if (base) |prior| {
            const b = prior.binding();
            if (b.scope != scope or !std.mem.eql(u8, &b.schema, &schema.fingerprint)) return error.WrongGenerationBinding;
            out.cursor = b.cut;
            out.content = b.content;
            out.entities = try prior.entities().fork();
            out.relations = try prior.relations().fork();
            if (prior.data().dense_reverse.load(.acquire)) |csr| {
                if (csr.disk_backed) out.inherited_csr = try csr.retain();
            }
            out.statistics = try prior.statistics().fork();
            out.native = try prior.native().fork();
            out.min_expires_at_ms = prior.minExpiresAtMs();
        }
        return out;
    }
    /// O(1) schema-rebind fork for lightweight schema evolutions where Core `NativeSchema`
    /// (`user_fields`, `kind_field`, `key_field`, native fingerprint) and existing entity
    /// bodies are unchanged (`ZS-357`). Retains all Core `Native` parts, `Entities`,
    /// `Relations`, `DenseReverse` CSR, and `Statistics` under `next_schema` without
    /// scanning or re-indexing a single document.
    pub fn createReboundSchema(environment: *envs.Environment, scope: u64, next_schema: *Schema, prior: *const Generation) !Builder {
        const b = prior.binding();
        const old_schema = prior.schema();
        if (b.scope != scope or
            !std.mem.eql(u8, old_schema.kind, next_schema.kind) or
            old_schema.user_fields != next_schema.user_fields or
            old_schema.kind_field != next_schema.kind_field or
            old_schema.key_field != next_schema.key_field or
            !std.mem.eql(u8, &old_schema.native.fingerprint(), &next_schema.native.fingerprint()))
        {
            return error.WrongGenerationBinding;
        }
        var out = try create(environment, scope, next_schema, null);
        errdefer out.deinit();
        out.cursor = b.cut;
        out.entities = try prior.entities().fork();
        out.relations = try prior.relations().fork();
        if (prior.data().dense_reverse.load(.acquire)) |csr| {
            if (csr.disk_backed) out.inherited_csr = try csr.retain();
        }
        out.statistics = try prior.statistics().fork();
        out.native = try prior.native().fork();
        out.min_expires_at_ms = prior.minExpiresAtMs();
        return out;
    }
    pub fn binding(self: *const Builder) Binding {
        return .{ .scope = self.scope, .schema = self.schema.?.fingerprint, .content = self.content, .stats = statisticsStamp(self.schema.?.fingerprint, self.scope, self.statistics.version), .cut = self.cursor };
    }
    pub fn deinit(self: *Builder) void {
        self.native.deinit();
        self.statistics.deinit();
        if (self.inherited_csr) |csr| csr.release();
        self.inherited_csr = null;
        self.relations.deinit();
        self.entities.deinit();
        if (self.schema) |s| s.release();
        self.schema = null;
        envs.Lease.release(&self.environment);
    }
    pub fn finishEquivalent(self: *Builder, proof: EquivalentBacking) !*Generation {
        if (self.environment == null) return error.GenerationAlreadyFinished;
        var expected = proof.source.binding();
        if (proof.through) |through| {
            if (through < expected.cut) return error.WrongEquivalentBacking;
            expected.cut = through;
        }
        if (!std.meta.eql(expected, self.binding())) return error.WrongEquivalentBacking;
        return self.finishOwned();
    }
    pub fn finishRestored(self: *Builder, proof: RestoredImage) !*Generation {
        if (self.environment == null or !std.meta.eql(proof.binding, self.binding())) return error.WrongRestoredImage;
        return self.finishOwned();
    }
    /// Seal an immutable per-shard HLC-stamped Generation directly (zero global
    /// `Publisher` / `Manifest` barrier; `binding.cut` carries `hlc_ts`).
    pub fn finishHlc(self: *Builder, hlc_ts: u64) !*Generation {
        if (self.environment == null) return error.GenerationAlreadyFinished;
        self.cursor = hlc_ts;
        return self.finishOwned();
    }
    pub fn finishInitial(self: *Builder) !*Generation {
        if (self.environment == null or self.cursor != 0 or self.statistics.documents != 0 or self.statistics.version != 0) return error.NonemptyInitialGeneration;
        for ([_]@import("run_map.zig").RunMap{ self.entities.keys, self.relations.forward, self.relations.reverse, self.relations.sources, self.statistics.fields, self.statistics.sparse.documents, self.statistics.sparse.dimensions, self.native.mapping }) |map| {
            if (!try map.isEmpty()) return error.NonemptyInitialGeneration;
        }
        if (!try self.statistics.terms.isEmpty()) return error.NonemptyInitialGeneration;
        var parts = self.native.iterator();
        if (parts.next() != null) return error.NonemptyInitialGeneration;
        return self.finishOwned();
    }
    pub fn finishFixture(self: *Builder) !*Generation {
        if (!@import("builtin").is_test) @compileError("fixture generation construction is test-only");
        return self.finishOwned();
    }
    fn finishOwned(self: *Builder) !*Generation {
        const a = self.environment.?.allocator();
        const d = try a.create(Generation.Data);
        var attached_csr: ?*csr_mod.DenseReverse = null;
        if (self.inherited_csr) |csr| {
            if (csr.matchesDiskRuns(&self.relations, &self.entities)) {
                attached_csr = csr;
            } else if (csr.matchesGraph(&self.relations)) {
                // Reverse + sources disk runs unchanged; only `entities.keys`
                // advanced (e.g. target entities checkpointing after incoming
                // edges). Refresh liveness bitsets in O(entities) (~2 ms) while
                // sharing the immutable `CoreGraph`.
                if (csr.refreshTargets(a, &self.entities)) |refreshed| {
                    attached_csr = refreshed;
                } else |_| {}
                csr.release();
            } else {
                csr.release();
            }
            self.inherited_csr = null;
        }
        d.* = .{ .environment = self.environment, .schema = self.schema.?, .binding = .{ .scope = self.scope, .schema = self.schema.?.fingerprint, .content = self.content, .stats = statisticsStamp(self.schema.?.fingerprint, self.scope, self.statistics.version), .cut = self.cursor }, .entities = self.entities, .relations = self.relations, .dense_reverse = .init(attached_csr), .statistics = self.statistics, .native = self.native, .min_expires_at_ms = self.min_expires_at_ms };
        self.environment = null;
        self.schema = null;
        self.entities = .{};
        self.relations = .{};
        self.statistics = .{};
        self.native = .{};
        return @ptrCast(d);
    }
};
