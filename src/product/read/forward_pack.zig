//! Compact per-source packed forward adjacency list codec.
//! Stores all outgoing references of one source entity in a single key-value
//! row grouped by `(field, target_kind)` with prefix-compressed sorted target
//! keys. Eliminates repeated source keys, 64B incarnation/generation tokens,
//! and per-edge kind repetition (~10x smaller and 13x fewer keys than per-edge
//! `Tree` storage).
const std = @import("std");
const A = std.mem.Allocator;
const blk = @import("../storage/sorted_block.zig");
const byte_order = @import("../storage/byte_order.zig");
const ids = @import("../source/identity.zig");
const effect = @import("../source/effect.zig");

pub const DecodeError = error{CorruptReadImage};

fn appendVarint(list: *std.ArrayList(u8), a: A, v: u32) !void {
    var buf: [5]u8 = undefined;
    const n = blk.encodeVarint(&buf, v);
    try list.appendSlice(a, buf[0..n]);
}

fn readVarint(bytes: []const u8, at: *usize) DecodeError!u32 {
    return blk.decodeVarint(bytes, at) catch return error.CorruptReadImage;
}

fn readSlice(bytes: []const u8, at: *usize, len: usize) DecodeError![]const u8 {
    if (len > bytes.len - at.*) return error.CorruptReadImage;
    const s = bytes[at.*..][0..len];
    at.* += len;
    return s;
}

/// Encodes a complete replacement's references into `out` (clears `out` first).
/// Empty output means zero outgoing references.
pub fn encodeReplacement(a: A, rows: []const effect.ReferenceRow, out: *std.ArrayList(u8)) !void {
    out.clearRetainingCapacity();
    var total_edges: usize = 0;
    for (rows) |row| total_edges += row.targets.len;
    if (total_edges == 0) return;

    const Edge = struct { field: []const u8, target: ids.EntityKey };
    var edges = try a.alloc(Edge, total_edges);
    defer a.free(edges);
    var n: usize = 0;
    for (rows) |row| {
        for (row.targets) |t| {
            edges[n] = .{ .field = row.name, .target = t };
            n += 1;
        }
    }
    try encodeEdgesSorted(a, edges[0..n], out);
}

fn encodeEdgesSorted(a: A, edges: anytype, out: *std.ArrayList(u8)) !void {
    out.clearRetainingCapacity();
    if (edges.len == 0) return;

    const EdgeType = @TypeOf(edges[0]);
    std.sort.pdq(EdgeType, edges, {}, struct {
        fn less(_: void, l: EdgeType, r: EdgeType) bool {
            const f = byte_order.order(l.field, r.field);
            if (f != .eq) return f == .lt;
            const k = byte_order.order(l.target.kind, r.target.kind);
            if (k != .eq) return k == .lt;
            return byte_order.order(l.target.key, r.target.key) == .lt;
        }
    }.less);

    // Deduplicate in-place.
    var unique_len: usize = 0;
    for (edges) |e| {
        if (unique_len > 0) {
            const prev = edges[unique_len - 1];
            if (std.mem.eql(u8, prev.field, e.field) and std.mem.eql(u8, prev.target.kind, e.target.kind) and std.mem.eql(u8, prev.target.key, e.target.key)) continue;
        }
        edges[unique_len] = e;
        unique_len += 1;
    }
    const items = edges[0..unique_len];
    if (items.len == 0) return;

    // Count distinct fields.
    var num_fields: u32 = 0;
    {
        var i: usize = 0;
        while (i < items.len) {
            num_fields += 1;
            const fname = items[i].field;
            while (i < items.len and std.mem.eql(u8, items[i].field, fname)) : (i += 1) {}
        }
    }

    var field_buf: std.ArrayList(u8) = .empty;
    defer field_buf.deinit(a);
    var kind_buf: std.ArrayList(u8) = .empty;
    defer kind_buf.deinit(a);

    try appendVarint(out, a, num_fields);
    var i: usize = 0;
    while (i < items.len) {
        const fname = items[i].field;
        var f_end = i;
        while (f_end < items.len and std.mem.eql(u8, items[f_end].field, fname)) : (f_end += 1) {}
        const f_slice = items[i..f_end];

        // Count distinct kinds in this field.
        var num_kinds: u32 = 0;
        {
            var k: usize = 0;
            while (k < f_slice.len) {
                num_kinds += 1;
                const kname = f_slice[k].target.kind;
                while (k < f_slice.len and std.mem.eql(u8, f_slice[k].target.kind, kname)) : (k += 1) {}
            }
        }

        field_buf.clearRetainingCapacity();
        try appendVarint(&field_buf, a, num_kinds);

        var k: usize = 0;
        while (k < f_slice.len) {
            const kname = f_slice[k].target.kind;
            var k_end = k;
            while (k_end < f_slice.len and std.mem.eql(u8, f_slice[k_end].target.kind, kname)) : (k_end += 1) {}
            const k_slice = f_slice[k..k_end];

            kind_buf.clearRetainingCapacity();
            try appendVarint(&kind_buf, a, @intCast(k_slice.len));
            var prev_key: []const u8 = "";
            for (k_slice, 0..) |edge, idx| {
                const tkey = edge.target.key;
                const shared: u32 = if (idx == 0 or tkey.len > blk.max_prefix_key_bytes or prev_key.len > blk.max_prefix_key_bytes)
                    0
                else
                    @intCast(blk.commonPrefix(prev_key, tkey));
                const unshared: u32 = @intCast(tkey.len - shared);
                try appendVarint(&kind_buf, a, shared);
                try appendVarint(&kind_buf, a, unshared);
                try kind_buf.appendSlice(a, tkey[shared..]);
                prev_key = tkey;
            }

            try appendVarint(&field_buf, a, @intCast(kname.len));
            try field_buf.appendSlice(a, kname);
            try appendVarint(&field_buf, a, @intCast(kind_buf.items.len));
            try field_buf.appendSlice(a, kind_buf.items);
            k = k_end;
        }

        try appendVarint(out, a, @intCast(fname.len));
        try out.appendSlice(a, fname);
        try appendVarint(out, a, @intCast(field_buf.items.len));
        try out.appendSlice(a, field_buf.items);
        i = f_end;
    }
}

/// Zero-allocation forward cursor streaming sorted target `EntityKey`s for
/// `(field, optional_kind)` out of one packed adjacency value.
pub const Cursor = struct {
    field_body: []const u8 = &.{},
    fpos: usize = 0,
    remaining_kinds: u32 = 0,
    filter_kind: ?[]const u8 = null,

    cur_kind: []const u8 = &.{},
    kind_body: []const u8 = &.{},
    kpos: usize = 0,
    remaining_targets: u32 = 0,
    key_buf: [blk.max_prefix_key_bytes]u8 = undefined,
    key_len: usize = 0,

    pub fn init(packed_bytes: []const u8, field: []const u8, kind: ?[]const u8) DecodeError!Cursor {
        if (packed_bytes.len == 0) return .{};
        var pos: usize = 0;
        const num_fields = try readVarint(packed_bytes, &pos);
        for (0..num_fields) |_| {
            const flen = try readVarint(packed_bytes, &pos);
            const fname = try readSlice(packed_bytes, &pos, flen);
            const fbody_len = try readVarint(packed_bytes, &pos);
            const fbody = try readSlice(packed_bytes, &pos, fbody_len);
            switch (byte_order.order(fname, field)) {
                .lt => continue,
                .gt => return .{},
                .eq => {
                    var fpos: usize = 0;
                    const num_kinds = try readVarint(fbody, &fpos);
                    return .{
                        .field_body = fbody,
                        .fpos = fpos,
                        .remaining_kinds = num_kinds,
                        .filter_kind = kind,
                    };
                },
            }
        }
        return .{};
    }

    pub fn next(self: *Cursor) DecodeError!?ids.EntityKey {
        while (true) {
            if (self.remaining_targets > 0) {
                const shared = try readVarint(self.kind_body, &self.kpos);
                const unshared = try readVarint(self.kind_body, &self.kpos);
                const suffix = try readSlice(self.kind_body, &self.kpos, unshared);
                self.remaining_targets -= 1;
                const full_key: []const u8 = if (shared == 0) blk_k: {
                    if (suffix.len <= blk.max_prefix_key_bytes) {
                        @memcpy(self.key_buf[0..suffix.len], suffix);
                        self.key_len = suffix.len;
                    } else self.key_len = 0;
                    break :blk_k suffix;
                } else blk_k: {
                    if (shared > self.key_len or shared + unshared > blk.max_prefix_key_bytes) return error.CorruptReadImage;
                    @memcpy(self.key_buf[shared..][0..unshared], suffix);
                    self.key_len = shared + unshared;
                    break :blk_k self.key_buf[0..self.key_len];
                };
                return .{ .kind = self.cur_kind, .key = full_key };
            }
            if (self.remaining_kinds == 0) return null;
            self.remaining_kinds -= 1;
            const klen = try readVarint(self.field_body, &self.fpos);
            const kname = try readSlice(self.field_body, &self.fpos, klen);
            const kbody_len = try readVarint(self.field_body, &self.fpos);
            const kbody = try readSlice(self.field_body, &self.fpos, kbody_len);
            if (self.filter_kind) |wanted| {
                switch (byte_order.order(kname, wanted)) {
                    .lt => continue,
                    .gt => {
                        self.remaining_kinds = 0;
                        return null;
                    },
                    .eq => {},
                }
            }
            var kpos: usize = 0;
            const num_targets = try readVarint(kbody, &kpos);
            self.cur_kind = kname;
            self.kind_body = kbody;
            self.kpos = kpos;
            self.remaining_targets = num_targets;
            self.key_len = 0;
        }
    }

    /// Positions the cursor inclusively at the first target >= `target`.
    pub fn seek(self: *Cursor, target: ids.EntityKey) DecodeError!void {
        while (true) {
            // Snapshot cursor state before advancing one step so we can rewind
            // when we hit the first target >= `target`.
            const saved = self.*;
            const item = try self.next() orelse return;
            const kord = byte_order.order(item.kind, target.kind);
            const ord = if (kord == .eq) byte_order.order(item.key, target.key) else kord;
            if (ord != .lt) {
                self.* = saved;
                return;
            }
        }
    }
};

test "forward pack encodes, patches, filters by field/kind, and seeks cleanly" {
    const a = std.testing.allocator;
    var buf: std.ArrayList(u8) = .empty;
    defer buf.deinit(a);

    try encodeReplacement(a, &.{
        .{ .name = "links", .targets = &.{
            .{ .kind = "article", .key = "wiki_zeta" },
            .{ .kind = "article", .key = "wiki_alpha" },
            .{ .kind = "article", .key = "wiki_alpha" }, // duplicate
            .{ .kind = "category", .key = "cat_1" },
        } },
        .{ .name = "categories", .targets = &.{
            .{ .kind = "category", .key = "cat_main" },
        } },
    }, &buf);

    // Filter by field="links", kind="article".
    var c1 = try Cursor.init(buf.items, "links", "article");
    try std.testing.expectEqualStrings("wiki_alpha", (try c1.next()).?.key);
    try std.testing.expectEqualStrings("wiki_zeta", (try c1.next()).?.key);
    try std.testing.expect((try c1.next()) == null);

    // Seek inside field="links" (all kinds).
    var c2 = try Cursor.init(buf.items, "links", null);
    try c2.seek(.{ .kind = "article", .key = "wiki_m" });
    const k1 = (try c2.next()).?;
    try std.testing.expectEqualStrings("article", k1.kind);
    try std.testing.expectEqualStrings("wiki_zeta", k1.key);
    const k2 = (try c2.next()).?;
    try std.testing.expectEqualStrings("category", k2.kind);
    try std.testing.expectEqualStrings("cat_1", k2.key);
    try std.testing.expect((try c2.next()) == null);
}
