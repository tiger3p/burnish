//! Snapshot adjacency — all three maps (`forward`, `reverse`, `sources`) live
//! on flat immutable `RunMap` stacks (`MemRun` + `ZSBLK001` `Runs`), with zero
//! per-entry heap `Blob`s or B-tree mutations:
//! - `forward`: packed per-source adjacency lists (1 key per source entity,
//!   grouped by field/kind with prefix-compressed sorted target keys).
//! - `reverse`: keyed by `[field][target][source][epoch: 8B BE]` with
//!   shard-local monotonic `u64` source epochs instead of 64B SHA tokens.
//! - `sources`: 1 directory entry per source entity (`[present:1B][inc:32B][gen:32B][epoch:8B]`).
const std = @import("std");
const A = std.mem.Allocator;
const codec = @import("../codec.zig");
const effect = @import("../source/effect.zig");
const ids = @import("../source/identity.zig");
const RunMap = @import("run_map.zig").RunMap;
const ForwardPack = @import("forward_pack.zig");
const blk = @import("../storage/sorted_block.zig");

const source_value_bytes = 1 + 32 + 32 + 8;

inline fn readEpoch(source_value: []const u8) u64 {
    return std.mem.readInt(u64, source_value[65..73], .little);
}

inline fn encodeSourceValue(present: bool, incarnation: [32]u8, generation: [32]u8, epoch: u64) [source_value_bytes]u8 {
    var out: [source_value_bytes]u8 = undefined;
    out[0] = @intFromBool(present);
    @memcpy(out[1..33], &incarnation);
    @memcpy(out[33..65], &generation);
    std.mem.writeInt(u64, out[65..73], epoch, .little);
    return out;
}

pub const Relations = struct {
    forward: RunMap = .{},
    reverse: RunMap = .{},
    sources: RunMap = .{},
    /// Shard-local monotonic source generation epoch. Each source creation or
    /// replacement acquires a fresh epoch; PATCH on the same generation reuses
    /// its existing epoch so untouched reverse edges remain live.
    next_epoch: u64 = 1,
    /// True once any entity deletion or replacement has retired a previous
    /// source epoch. While false, every live reverse edge (`value[0] == 1`) is
    /// guaranteed to belong to its source's sole active epoch, letting queries
    /// and compaction skip per-edge `sources` lookups completely.
    has_retired_sources: bool = false,
    /// True once any individual reverse edge tombstone (`present == false`)
    /// has been written. While both `has_retired_sources` and `has_edge_deletes`
    /// are false, every reverse entry is live and has no tombstone shadowing.
    has_edge_deletes: bool = false,

    pub fn fork(self: Relations) !Relations {
        var out: Relations = .{ .next_epoch = self.next_epoch, .has_retired_sources = self.has_retired_sources, .has_edge_deletes = self.has_edge_deletes };
        errdefer out.deinit();
        out.forward = try self.forward.fork();
        out.reverse = try self.reverse.fork();
        out.sources = try self.sources.fork();
        return out;
    }

    pub fn deinit(self: *Relations) void {
        self.forward.deinit();
        self.reverse.deinit();
        self.sources.deinit();
    }

    /// Full checkpoint compaction filter for reverse edges. Copies the last
    /// checked source key into an inline buffer so it never depends on cursor
    /// key-slice lifetime across prefix-compressed block iterations.
    pub const EdgeFilter = struct {
        sources: RunMap,
        reversed: bool,
        has_retired_sources: bool = true,
        previous_key_buf: [blk.max_prefix_key_bytes]u8 = undefined,
        previous_key_len: usize = 0,
        has_previous: bool = false,
        previous_source: [source_value_bytes]u8 = undefined,

        pub fn keep(self: *EdgeFilter, encoded: []const u8, value: []const u8) !bool {
            if (!self.reversed) {
                // Packed forward rows have zero stale generations; non-empty is live.
                return value.len != 0;
            }
            if (value.len != 1) return error.CorruptReadImage;
            if (value[0] == 0) return false;
            if (!self.has_retired_sources) return true;
            var r = codec.Reader{ .bytes = encoded };
            _ = try r.blob();
            _ = try ids.readEntity(&r);
            const start = r.at;
            _ = try ids.readEntity(&r);
            const key = encoded[start..r.at];
            const epoch_bytes = try r.take(8);
            const epoch = std.mem.readInt(u64, epoch_bytes[0..8], .big);
            const found_val = if (self.has_previous and key.len == self.previous_key_len and std.mem.eql(u8, self.previous_key_buf[0..self.previous_key_len], key))
                null
            else
                try self.sources.get(key) orelse return error.MissingSourceMetadata;
            defer if (found_val) |v| v.deinit();
            const source: []const u8 = if (found_val) |v| blk_src: {
                const found = v.bytes;
                if (found.len < source_value_bytes) return error.CorruptReadImage;
                if (key.len <= blk.max_prefix_key_bytes) {
                    @memcpy(self.previous_key_buf[0..key.len], key);
                    self.previous_key_len = key.len;
                    @memcpy(&self.previous_source, found[0..source_value_bytes]);
                    self.has_previous = true;
                } else {
                    self.has_previous = false;
                }
                break :blk_src found;
            } else &self.previous_source;
            return source[0] == 1 and readEpoch(source) == epoch;
        }
    };

    pub fn putSource(self: *Relations, a: A, key: []const u8, metadata: ids.Metadata, generation: [32]u8) !u64 {
        const prior_val = try self.sources.get(key);
        defer if (prior_val) |v| v.deinit();
        const prior: ?[]const u8 = if (prior_val) |v| v.bytes else null;
        const same_gen = if (prior) |p|
            p.len >= source_value_bytes and std.mem.eql(u8, p[1..33], &metadata.incarnation) and std.mem.eql(u8, p[33..65], &generation)
        else
            false;
        if (!metadata.present or (prior != null and !same_gen)) self.has_retired_sources = true;
        const epoch: u64 = if (same_gen) readEpoch(prior.?) else blk_ep: {
            const ep = self.next_epoch;
            self.next_epoch = try std.math.add(u64, self.next_epoch, 1);
            break :blk_ep ep;
        };
        const value = encodeSourceValue(metadata.present, metadata.incarnation, generation, epoch);
        try self.sources.assign(a, key, &value);
        // If source became absent or switched generation directly via restoreSource,
        // clear any stale forward adjacency list for this entity.
        if (!metadata.present or (prior != null and !same_gen)) {
            if (try self.forward.contains(key)) try self.forward.assign(a, key, "");
        }
        return epoch;
    }

    /// Writes forward + reverse adjacency for a source's targets under `field`
    /// for unit-test fixture construction.
    pub fn restoreEdges(self: *Relations, a: A, key: ids.EntityKey, generation: [32]u8, field: []const u8, targets: []const ids.EntityKey, source_here: bool, reverse_here: bool) !void {
        var kw = codec.Writer{ .allocator = a };
        defer kw.deinit();
        try ids.writeEntity(&kw, key);
        const dir_val = try self.sources.get(kw.bytes.items) orelse return error.MissingSourceMetadata;
        defer dir_val.deinit();
        const directory = dir_val.bytes;
        if (directory.len < source_value_bytes) return error.CorruptReadImage;
        if (directory[0] != 1 or !std.mem.eql(u8, directory[33..65], &generation)) return error.ObsoleteSourceRecord;
        const epoch = readEpoch(directory);
        if (source_here) {
            var packed_fwd: std.ArrayList(u8) = .empty;
            defer packed_fwd.deinit(a);
            const row = [_]effect.ReferenceRow{.{ .name = field, .targets = targets }};
            try ForwardPack.encodeReplacement(a, &row, &packed_fwd);
            try self.forward.assign(a, kw.bytes.items, packed_fwd.items);
        }
        if (reverse_here) {
            var rw = codec.Writer{ .allocator = a };
            defer rw.deinit();
            var epoch_be: [8]u8 = undefined;
            std.mem.writeInt(u64, &epoch_be, epoch, .big);
            for (targets) |target| {
                rw.bytes.clearRetainingCapacity();
                try rw.blob(field);
                try ids.writeEntity(&rw, target);
                try rw.bytes.appendSlice(a, kw.bytes.items);
                try rw.bytes.appendSlice(a, &epoch_be);
                try self.reverse.put(a, rw.bytes.items, &.{1});
            }
        }
    }

    /// Source identity belongs to this exact image. Target existence is checked
    /// by the query's target fragment at the same E, not by an insertion RPC.
    pub fn outgoing(self: *const Relations, a: A, source: ids.EntityKey, field: []const u8) !Cursor {
        return self.outgoingKind(a, source, field, null, null);
    }

    fn outgoingKind(self: *const Relations, a: A, source: ids.EntityKey, field: []const u8, kind: ?[]const u8, scan: ?*Scan) !Cursor {
        var key = if (scan) |page| page.writer() else codec.Writer{ .allocator = a };
        defer if (scan) |page| page.recycle(&key.bytes) else key.deinit();
        try ids.writeEntity(&key, source);
        if (scan) |page| {
            if (page.forward == null) page.forward = RunMap.Search.init(self.forward);
            if (try page.forward.?.getTagged(key.bytes.items)) |hit| if (hit.bytes.len != 0) {
                if (!hit.ephemeral) {
                    return Cursor.initForward(a, self, hit.bytes, .empty, null, field, kind, scan);
                }
                // Disk-run bytes live in `page.forward`'s mutable decompression buffer;
                // copy into `Cursor.storage` (reusing `key.bytes`, recycled via `page.recycle`)
                // so overlapping `Scan.outgoing` cursors never alias/UAF (`ZS-387`).
                key.bytes.clearRetainingCapacity();
                try key.bytes.appendSlice(key.allocator, hit.bytes);
                var storage = key.bytes;
                key.bytes = .empty;
                errdefer page.recycle(&storage);
                return Cursor.initForward(a, self, storage.items, storage, null, field, kind, scan);
            };
        } else {
            if (try self.forward.get(key.bytes.items)) |val| {
                if (val.bytes.len != 0) {
                    errdefer val.deinit();
                    return Cursor.initForward(a, self, val.bytes, .empty, val, field, kind, null);
                }
                val.deinit();
            }
        }
        return Cursor.empty(a, self);
    }

    /// The Generation owner supplies its already resolved local entity anchor.
    pub fn outgoingResolved(self: *const Relations, a: A, source: ids.EntityKey, anchor: @import("entities.zig").Anchor, field: []const u8, kind: ?[]const u8, scan: ?*Scan) !Cursor {
        if (!anchor.metadata.present) return Cursor.empty(a, self);
        return self.outgoingKind(a, source, field, kind, scan);
    }

    pub fn incoming(self: *const Relations, a: A, field: []const u8, target: ids.EntityKey) !Cursor {
        return self.incomingKind(a, field, target, null, null);
    }

    fn incomingKind(self: *const Relations, a: A, field: []const u8, target: ids.EntityKey, kind: ?[]const u8, scan: ?*Scan) !Cursor {
        var key = if (scan) |page| page.writer() else codec.Writer{ .allocator = a };
        defer key.deinit();
        try key.blob(field);
        try ids.writeEntity(&key, target);
        return Cursor.initReverse(self, &key, kind, scan);
    }

    /// One synchronous lookup page borrows one immutable image. Repeated
    /// reverse records share source-epoch lookup, never a liveness decision
    /// across images. Keys and metadata borrow the pinned image.
    pub const Scan = struct {
        allocator: A,
        owner: *const Relations,
        sources: std.StringHashMapUnmanaged(?@import("../storage/map.zig").Value) = .empty,
        forward: ?RunMap.Search = null,
        spare: std.ArrayList(u8) = .empty,

        fn writer(self: *Scan) codec.Writer {
            const bytes = self.spare;
            self.spare = .empty;
            return .{ .allocator = self.allocator, .bytes = bytes };
        }
        fn recycle(self: *Scan, bytes: *std.ArrayList(u8)) void {
            if (bytes.capacity > self.spare.capacity) std.mem.swap(std.ArrayList(u8), bytes, &self.spare);
            bytes.deinit(self.allocator);
            bytes.* = .empty;
            self.spare.clearRetainingCapacity();
        }
        pub fn deinit(self: *Scan) void {
            if (self.forward) |*f| f.deinit();
            self.forward = null;
            var it = self.sources.iterator();
            while (it.next()) |e| {
                self.allocator.free(e.key_ptr.*);
                if (e.value_ptr.*) |v| v.deinit();
            }
            self.sources.deinit(self.allocator);
            self.spare.deinit(self.allocator);
        }
        pub fn incoming(self: *Scan, field: []const u8, target: ids.EntityKey, kind: ?[]const u8) !Cursor {
            return self.owner.incomingKind(self.allocator, field, target, kind, self);
        }
        pub fn outgoing(self: *Scan, source_key: ids.EntityKey, field: []const u8, kind: ?[]const u8) !Cursor {
            return self.owner.outgoingKind(self.allocator, source_key, field, kind, self);
        }
        pub fn outgoingResolved(self: *Scan, key: ids.EntityKey, anchor: @import("entities.zig").Anchor, field: []const u8, kind: ?[]const u8) !Cursor {
            return self.owner.outgoingResolved(self.allocator, key, anchor, field, kind, self);
        }
        fn source(self: *Scan, encoded: []const u8) !?[]const u8 {
            if (self.sources.get(encoded)) |cached| return if (cached) |v| v.bytes else null;
            const found = try self.owner.sources.get(encoded);
            errdefer if (found) |v| v.deinit();
            const owned = try self.allocator.dupe(u8, encoded);
            errdefer self.allocator.free(owned);
            try self.sources.put(self.allocator, owned, found);
            return if (found) |v| v.bytes else null;
        }
    };

    pub const Cursor = struct {
        allocator: A,
        owner: *const Relations,
        scan: ?*Scan = null,
        reversed: bool,
        storage: std.ArrayList(u8) = .empty,
        position_offset: usize = 0,
        filter_kind: ?[]const u8 = null,
        forward_cursor: ?ForwardPack.Cursor = null,
        forward_val: ?@import("../storage/map.zig").Value = null,
        reverse_iter: ?RunMap.Iterator = null,
        pos_buf: std.ArrayList(u8) = .empty,

        fn initForward(a: A, owner: *const Relations, packed_bytes: []const u8, storage: std.ArrayList(u8), forward_val: ?@import("../storage/map.zig").Value, field: []const u8, kind: ?[]const u8, scan: ?*Scan) !Cursor {
            const fc = try ForwardPack.Cursor.init(packed_bytes, field, kind);
            return .{
                .allocator = a,
                .owner = owner,
                .scan = scan,
                .reversed = false,
                .storage = storage,
                .filter_kind = kind,
                .forward_cursor = fc,
                .forward_val = forward_val,
            };
        }

        fn initReverse(owner: *const Relations, encoded: *codec.Writer, kind: ?[]const u8, scan: ?*Scan) !Cursor {
            const offset = encoded.bytes.items.len;
            if (kind) |value| try encoded.blob(value);
            const range = encoded.bytes.items;
            const iter = owner.reverse.iterator(range);
            const storage = encoded.bytes;
            encoded.bytes = .empty;
            return .{
                .allocator = encoded.allocator,
                .owner = owner,
                .scan = scan,
                .reversed = true,
                .storage = storage,
                .position_offset = offset,
                .filter_kind = kind,
                .reverse_iter = iter,
            };
        }

        fn empty(a: A, owner: *const Relations) Cursor {
            return .{ .allocator = a, .owner = owner, .reversed = false };
        }

        pub fn deinit(self: *Cursor) void {
            if (self.reverse_iter) |*it| it.deinit();
            if (self.forward_val) |v| v.deinit();
            self.pos_buf.deinit(self.allocator);
            if (self.scan) |page| page.recycle(&self.storage) else self.storage.deinit(self.allocator);
            self.* = undefined;
        }

        /// Resume inclusively at an unread encoded record suffix.
        pub fn seekPosition(self: *Cursor, position: []const u8) !void {
            var check = codec.Reader{ .bytes = position };
            const entity = try ids.readEntity(&check);
            if (self.filter_kind) |wanted| {
                if (!std.mem.eql(u8, entity.kind, wanted)) return error.InvalidReadRequest;
            }
            if (self.reversed) {
                if (self.storage.items.len == 0) return error.InvalidReadRequest;
                _ = try check.take(8);
                try check.end();
                var start = codec.Writer{ .allocator = self.allocator };
                defer start.deinit();
                try start.bytes.appendSlice(self.allocator, self.storage.items[0..self.position_offset]);
                try start.bytes.appendSlice(self.allocator, position);
                if (self.reverse_iter) |*old| old.deinit();
                self.reverse_iter = self.owner.reverse.iterator(start.bytes.items);
            } else {
                try check.end();
                if (self.forward_cursor) |*fc| try fc.seek(entity) else return error.InvalidReadRequest;
            }
        }

        pub const Step = union(enum) {
            done,
            edge: struct { key: ids.EntityKey, position: []const u8 },
            paused: struct { position: []const u8, progressed: bool },
        };

        pub fn nextPage(self: *Cursor, available: usize) !Step {
            return self.advance(available);
        }

        pub fn next(self: *Cursor) !?ids.EntityKey {
            return switch (try self.advance(null)) {
                .done => null,
                .edge => |found| found.key,
                .paused => unreachable,
            };
        }

        fn advance(self: *Cursor, budget: ?usize) !Step {
            if (!self.reversed) {
                const fc = if (self.forward_cursor) |*c| c else return .done;
                const remaining = budget orelse std.math.maxInt(usize);
                const key = try fc.next() orelse {
                    self.forward_cursor = null;
                    return .done;
                };
                self.pos_buf.clearRetainingCapacity();
                var pw = codec.Writer{ .allocator = self.allocator, .bytes = self.pos_buf };
                defer self.pos_buf = pw.bytes;
                try ids.writeEntity(&pw, key);
                const position = pw.bytes.items;
                const cost = 1 + position.len + if (budget != null) 1 + key.kind.len + key.key.len else @as(usize, 0);
                if (budget != null and cost > remaining) return .{ .paused = .{ .position = position, .progressed = false } };
                try @import("wimble_kernel").runtime.execution.charge(cost);
                return .{ .edge = .{ .key = key, .position = position } };
            }

            const it = if (self.reverse_iter) |*i| i else return .done;
            var remaining = budget orelse std.math.maxInt(usize);
            const check_sources = self.owner.has_retired_sources;
            while (try it.next()) |entry| {
                if (!std.mem.startsWith(u8, entry.key, self.storage.items)) {
                    it.deinit();
                    self.reverse_iter = null;
                    return .done;
                }
                const position = entry.key[self.position_offset..];
                var r = codec.Reader{ .bytes = position };
                const key = try ids.readEntity(&r);
                const cost = 1 + entry.key.len + if (budget != null) 1 + key.kind.len + key.key.len else @as(usize, 0);
                if (budget != null and cost > remaining) return .{ .paused = .{ .position = position, .progressed = remaining != budget.? } };
                try @import("wimble_kernel").runtime.execution.charge(cost);
                remaining -|= cost;
                if (entry.value.len != 1) return error.CorruptReadImage;
                if (entry.value[0] == 0) continue;
                const epoch_bytes = try r.take(8);
                try r.end();
                if (check_sources) {
                    const epoch = std.mem.readInt(u64, epoch_bytes[0..8], .big);
                    const encoded = position[0 .. r.at - 8];
                    if (self.scan) |scan| {
                        const source = try scan.source(encoded) orelse continue;
                        if (source.len < source_value_bytes or source[0] != 1 or readEpoch(source) != epoch) continue;
                    } else {
                        const source_val = try self.owner.sources.get(encoded) orelse continue;
                        defer source_val.deinit();
                        const source = source_val.bytes;
                        if (source.len < source_value_bytes or source[0] != 1 or readEpoch(source) != epoch) continue;
                    }
                }
                return .{ .edge = .{ .key = key, .position = position } };
            }
            return .done;
        }
    };
};

test "read relations scan retains active cursor prefixes while recycling completed buffers" {
    const a = std.testing.allocator;
    var image: Relations = .{};
    defer image.deinit();
    const first = ids.EntityKey{ .kind = "item", .key = "first" };
    const second = ids.EntityKey{ .kind = "item", .key = "second-longer" };
    const target = ids.EntityKey{ .kind = "target", .key = "shared" };
    const meta = ids.Metadata{ .present = true, .incarnation = @splat(1), .revision = @splat(2) };
    const gen_id: [32]u8 = @splat(3);
    for ([_]ids.EntityKey{ first, second }) |key| {
        var kw = codec.Writer{ .allocator = a };
        defer kw.deinit();
        try ids.writeEntity(&kw, key);
        _ = try image.putSource(a, kw.bytes.items, meta, gen_id);
        try image.restoreEdges(a, key, gen_id, "ref", &.{target}, true, true);
    }
    var scan = Relations.Scan{ .allocator = a, .owner = &image };
    defer scan.deinit();
    var one = try scan.outgoing(first, "ref", "target");
    defer one.deinit();
    {
        var two = try scan.outgoing(second, "ref", "target");
        defer two.deinit();
        try std.testing.expectEqualStrings(target.key, (try two.next()).?.key);
    }
    var incoming = try scan.incoming("ref", target, "item");
    defer incoming.deinit();
    try std.testing.expectEqualStrings(target.key, (try one.next()).?.key);
    try std.testing.expect(try one.next() == null);
    try std.testing.expectEqualStrings(first.key, (try incoming.next()).?.key);
    try std.testing.expectEqualStrings(second.key, (try incoming.next()).?.key);
    try std.testing.expect(try incoming.next() == null);
}

test "incoming existence evidence is snapshot bound across deletion and recreation" {
    const a = std.testing.allocator;
    var current: Relations = .{};
    defer current.deinit();
    const source = ids.EntityKey{ .kind = "menu", .key = "M" };
    const target = ids.EntityKey{ .kind = "shop", .key = "S" };
    var meta = ids.Metadata{ .present = true, .incarnation = @splat(1), .revision = @splat(2) };
    var gen_id: [32]u8 = @splat(3);
    var kw = codec.Writer{ .allocator = a };
    defer kw.deinit();
    try ids.writeEntity(&kw, source);
    _ = try current.putSource(a, kw.bytes.items, meta, gen_id);
    try current.restoreEdges(a, source, gen_id, "owner", &.{target}, true, true);
    var old = try current.fork();
    defer old.deinit();
    meta.present = false;
    gen_id = @splat(5);
    _ = try current.putSource(a, kw.bytes.items, meta, gen_id);
    var deleted = try current.incoming(a, "owner", target);
    defer deleted.deinit();
    try std.testing.expect(try deleted.next() == null);
    meta.present = true;
    meta.incarnation = @splat(6);
    gen_id = @splat(7);
    _ = try current.putSource(a, kw.bytes.items, meta, gen_id);
    var recreated = try current.incoming(a, "owner", target);
    defer recreated.deinit();
    try std.testing.expect(try recreated.next() == null);
    var prior = try old.incoming(a, "owner", target);
    defer prior.deinit();
    try std.testing.expectEqualStrings(source.key, (try prior.next()).?.key);
    try current.restoreEdges(a, source, gen_id, "owner", &.{target}, true, true);
    var connected = try current.incoming(a, "owner", target);
    defer connected.deinit();
    try std.testing.expectEqualStrings(source.key, (try connected.next()).?.key);
    try std.testing.expect(try connected.next() == null);
    var outgoing = try current.outgoing(a, source, "owner");
    defer outgoing.deinit();
    try std.testing.expectEqualStrings(target.key, (try outgoing.next()).?.key);
}

test "checkpoint edge filter shares source lookup without sharing edge identity or newer roots" {
    const a = std.testing.allocator;
    var sources: RunMap = .{};
    defer sources.deinit();
    var key = codec.Writer{ .allocator = a };
    defer key.deinit();
    try ids.writeEntity(&key, .{ .kind = "item", .key = "one" });
    const meta1 = encodeSourceValue(true, @splat(7), @splat(7), 42);
    try sources.put(a, key.bytes.items, &meta1);
    var encoded = codec.Writer{ .allocator = a };
    defer encoded.deinit();
    try encoded.blob("ref");
    try ids.writeEntity(&encoded, .{ .kind = "target", .key = "one" });
    try encoded.bytes.appendSlice(a, key.bytes.items);
    const epoch_start = encoded.bytes.items.len;
    var ep: [8]u8 = undefined;
    std.mem.writeInt(u64, &ep, 42, .big);
    try encoded.bytes.appendSlice(a, &ep);
    var old = try sources.fork();
    defer old.deinit();
    var filter = Relations.EdgeFilter{ .sources = old, .reversed = true };
    try std.testing.expect(try filter.keep(encoded.bytes.items, &.{1}));
    std.mem.writeInt(u64, encoded.bytes.items[epoch_start..][0..8], 99, .big);
    try std.testing.expect(!try filter.keep(encoded.bytes.items, &.{1}));
    std.mem.writeInt(u64, encoded.bytes.items[epoch_start..][0..8], 42, .big);
    const meta2 = encodeSourceValue(true, @splat(8), @splat(8), 43);
    try sources.put(a, key.bytes.items, &meta2);
    try std.testing.expect(try filter.keep(encoded.bytes.items, &.{1}));
    var fresh = Relations.EdgeFilter{ .sources = sources, .reversed = true };
    try std.testing.expect(!try fresh.keep(encoded.bytes.items, &.{1}));
    try std.testing.expectError(error.CorruptReadImage, filter.keep(encoded.bytes.items, &.{ 1, 1 }));
}

test "relation work pages advance over stale tokens without skipping the live record" {
    const a = std.testing.allocator;
    var image: Relations = .{};
    defer image.deinit();
    const source = ids.EntityKey{ .kind = "menu", .key = "M" };
    const target = ids.EntityKey{ .kind = "shop", .key = "S" };
    const meta = ids.Metadata{ .present = true, .incarnation = @splat(1), .revision = @splat(2) };
    var kw = codec.Writer{ .allocator = a };
    defer kw.deinit();
    try ids.writeEntity(&kw, source);
    for (0..6) |generation| {
        const gen_id: [32]u8 = @splat(@intCast(generation));
        _ = try image.putSource(a, kw.bytes.items, meta, gen_id);
        try image.restoreEdges(a, source, gen_id, "owner", &.{target}, true, true);
    }
    var storage = std.heap.ArenaAllocator.init(a);
    defer storage.deinit();
    var position: ?[]const u8 = null;
    var pages: usize = 0;
    var found: usize = 0;
    while (true) {
        pages += 1;
        try std.testing.expect(pages <= 6);
        var scope = @import("wimble_kernel").runtime.execution.Scope{ .cancelled = null, .max_work = 90 };
        scope.enterWithParent(null);
        defer scope.leave();
        var scan = Relations.Scan{ .allocator = a, .owner = &image };
        defer scan.deinit();
        var cursor = try scan.incoming("owner", target, null);
        defer cursor.deinit();
        if (position) |p| try cursor.seekPosition(p);
        while (true) {
            switch (try cursor.nextPage(scope.max_work - scope.work.load(.monotonic))) {
                .done => {
                    try std.testing.expect(pages > 1);
                    try std.testing.expectEqual(@as(usize, 1), found);
                    return;
                },
                .edge => |value| {
                    try std.testing.expectEqualStrings(source.key, value.key.key);
                    found += 1;
                },
                .paused => |boundary| {
                    if (position) |previous| try std.testing.expect(std.mem.order(u8, previous, boundary.position) == .lt);
                    position = try storage.allocator().dupe(u8, boundary.position);
                    break;
                },
            }
        }
    }
}

test "relation scan proof cache belongs to one immutable image" {
    const a = std.testing.allocator;
    var image: Relations = .{};
    defer image.deinit();
    const source = ids.EntityKey{ .kind = "menu", .key = "M" };
    const target = ids.EntityKey{ .kind = "shop", .key = "S" };
    var meta = ids.Metadata{ .present = true, .incarnation = @splat(1), .revision = @splat(2) };
    const gen_id: [32]u8 = @splat(3);
    var kw = codec.Writer{ .allocator = a };
    defer kw.deinit();
    try ids.writeEntity(&kw, source);
    _ = try image.putSource(a, kw.bytes.items, meta, gen_id);
    try image.restoreEdges(a, source, gen_id, "owner", &.{target}, true, true);
    var old = try image.fork();
    defer old.deinit();
    var prior = Relations.Scan{ .allocator = a, .owner = &old };
    defer prior.deinit();
    {
        var cursor = try prior.incoming("owner", target, null);
        defer cursor.deinit();
        try std.testing.expect(try cursor.next() != null);
    }
    meta.present = false;
    _ = try image.putSource(a, kw.bytes.items, meta, gen_id);
    var current = Relations.Scan{ .allocator = a, .owner = &image };
    defer current.deinit();
    var removed = try current.incoming("owner", target, null);
    defer removed.deinit();
    try std.testing.expect(try removed.next() == null);
    var again = try prior.incoming("owner", target, null);
    defer again.deinit();
    try std.testing.expectEqualStrings(source.key, (try again.next()).?.key);
}

test "ZS-387 Relations.Cursor fails closed on empty reverse value and Scan.outgoing isolates overlapping disk cursors" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    const maps = @import("../storage/map.zig");
    const Runs = @import("../storage/map_runs.zig").Runs;

    // 1. Corrupt 0-byte reverse-map value returns `error.CorruptReadImage` instead of OOB panic.
    {
        var image: Relations = .{};
        defer image.deinit();
        const source = ids.EntityKey{ .kind = "menu", .key = "M1" };
        const target = ids.EntityKey{ .kind = "shop", .key = "S1" };
        var rw = codec.Writer{ .allocator = a };
        defer rw.deinit();
        try rw.blob("owner");
        try ids.writeEntity(&rw, target);
        try ids.writeEntity(&rw, source);
        try rw.int(u64, 1);
        try image.reverse.put(a, rw.bytes.items, &.{});

        var cur = try image.incoming(a, "owner", target);
        defer cur.deinit();
        try std.testing.expectError(error.CorruptReadImage, cur.next());
    }

    // 2. Overlapping `Scan.outgoing` cursors over a disk-backed `RunMap` must NOT alias
    //    `RunMap.Search`'s shared decompression buffer.
    {
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();

        const src_a = ids.EntityKey{ .kind = "art", .key = "a-first" };
        const src_b = ids.EntityKey{ .kind = "art", .key = "b-second" };
        const tgt_a1 = ids.EntityKey{ .kind = "tag", .key = "ta-one" };
        const tgt_a2 = ids.EntityKey{ .kind = "tag", .key = "ta-two" };
        const tgt_b1 = ids.EntityKey{ .kind = "tag", .key = "tb-one" };
        const tgt_b2 = ids.EntityKey{ .kind = "tag", .key = "tb-two" };

        var ram_rel: Relations = .{};
        defer ram_rel.deinit();
        var pack_a: std.ArrayList(u8) = .empty;
        defer pack_a.deinit(a);
        try ForwardPack.encodeReplacement(a, &.{.{ .name = "tags", .targets = &.{ tgt_a1, tgt_a2 } }}, &pack_a);
        var pack_b: std.ArrayList(u8) = .empty;
        defer pack_b.deinit(a);
        try ForwardPack.encodeReplacement(a, &.{.{ .name = "tags", .targets = &.{ tgt_b1, tgt_b2 } }}, &pack_b);

        var ka = codec.Writer{ .allocator = a };
        defer ka.deinit();
        try ids.writeEntity(&ka, src_a);
        try ram_rel.forward.put(a, ka.bytes.items, pack_a.items);
        var kb = codec.Writer{ .allocator = a };
        defer kb.deinit();
        try ids.writeEntity(&kb, src_b);
        try ram_rel.forward.put(a, kb.bytes.items, pack_b.items);

        // Write `ram_rel.forward` to a real disk-backed `maps.Map`!
        const plan = try maps.Plan.create(ram_rel.forward);
        const f = try tmp.dir.createFile(io, "fwd.map", .{ .read = true, .truncate = true });
        defer f.close(io);
        var buf: [64 * 1024]u8 = undefined;
        var cleanup: ?maps.Cleanup = null;
        const m = try maps.writeMapped(a, ram_rel.forward, plan, .forward, .l0_flush, .{
            .schema = @splat(1),
            .scope = 1,
            .cut = 1,
            .content = @splat(2),
            .stats = @splat(3),
        }, io, f, &buf, &cleanup);
        defer m.release();
        const runs = try Runs.create(a, &.{m});
        defer runs.release();

        var disk_rel: Relations = .{ .forward = RunMap.fromOwnedBacking(try runs.retain()) };
        defer disk_rel.deinit();

        var scan = Relations.Scan{ .allocator = a, .owner = &disk_rel };
        defer scan.deinit();

        var ca = try scan.outgoing(src_a, "tags", null);
        defer ca.deinit();
        var cb = try scan.outgoing(src_b, "tags", null);
        defer cb.deinit();

        // Advance `ca` AFTER `cb` was opened from the same `scan.forward`: MUST yield `ta-one`/`ta-two`!
        const a1 = (try ca.next()).?;
        try std.testing.expectEqualStrings("ta-one", a1.key);
        const b1 = (try cb.next()).?;
        try std.testing.expectEqualStrings("tb-one", b1.key);
        const a2 = (try ca.next()).?;
        try std.testing.expectEqualStrings("ta-two", a2.key);
        const b2 = (try cb.next()).?;
        try std.testing.expectEqualStrings("tb-two", b2.key);
        try std.testing.expect((try ca.next()) == null);
        try std.testing.expect((try cb.next()) == null);
    }
}
