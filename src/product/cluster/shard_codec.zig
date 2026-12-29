//! Stateless Shard-Raft & Canonical Storage Codecs (`BREBDY01` Canonical Body,
//! `BRPAT001` Patch Diff, `BRSHDREV` Cross-Shard Reverse Batch, `BRSHDSCH`
//! Schema Evolution Barrier, `BRSHDW02` Self-Contained Snapshot Bundle, and SDK
//! Wire Mutation Preparation).
//!
//! Single Responsibility (`ARCH-MULTIRAFT §3`):
//! - Owns ONLY binary wire/storage layouts, deterministic patch merging, paired
//!   `schema-<applied_index>.bin` persistence, and SDK `Mutation` preparation.
//! - Zero locks, zero mutable shard state, and zero dependency on `ShardWorker`
//!   or query execution.
const std = @import("std");
const A = std.mem.Allocator;
const envs = @import("../../runtime/environment.zig");
const codec = @import("../codec.zig");
const t = @import("../consensus/types.zig");
const ids = @import("../source/identity.zig");
const effect = @import("../source/effect.zig");
const input_digest = @import("../source/input_digest.zig");
const Schema = @import("../source/schema.zig").Schema;
const IncomingReverseEdge = @import("../shard/shard_indexer.zig").IncomingReverseEdge;
const shard_state = @import("../shard/shard_state.zig");
const wire_methods = @import("../../protocol/client/methods.zig");
const schema_def = @import("schema_def.zig");
const Provider = @import("wimble_kernel").analysis.analyzer.Provider;
const durability = @import("../journal/durability.zig");

pub const canonical_body_magic = "BREBDY01";
pub const patch_body_magic = "BRPAT001";
pub const reverse_batch_magic = "BRSHDREV";
pub const schema_change_magic = "BRSHDSCH";
pub const freeze_barrier_magic = "BRSHDFRZ";
pub const backup_barrier_magic = "BRSHDBAR";
pub const purge_reverse_magic = "BRSHDPRG";
pub const shard_bundle_with_schema_magic = "BRSHDW02";

/// Decoded canonical entity (`FieldRow`s + `ReferenceRow`s) owning an arena.
pub const DecodedEntity = struct {
    arena: std.heap.ArenaAllocator,
    fields: []effect.FieldRow,
    references: []effect.ReferenceRow,

    pub fn deinit(self: *DecodedEntity) void {
        self.arena.deinit();
        self.* = undefined;
    }
};

/// Decoded patch (`FieldEdit`s + `ReferenceEdit`s) owning an arena.
pub const DecodedPatch = struct {
    arena: std.heap.ArenaAllocator,
    fields: []effect.FieldEdit,
    references: []effect.ReferenceEdit,

    pub fn deinit(self: *DecodedPatch) void {
        self.arena.deinit();
        self.* = undefined;
    }
};

/// Encode canonical entity rows + references into `BREBDY01` (stored ONCE in `BodyStore`).
pub fn encodeCanonicalEntity(a: A, fields: []const effect.FieldRow, refs: []const effect.ReferenceRow) ![]u8 {
    var w = codec.Writer{ .allocator = a };
    errdefer w.deinit();
    try w.bytes.appendSlice(a, canonical_body_magic);
    try w.int(u32, @intCast(fields.len));
    for (fields) |f| {
        try w.blob(f.name);
        try w.blob(f.type_tag);
        try w.int(u32, @intCast(f.values.len));
        for (f.values) |v| try w.blob(v);
    }
    try w.int(u32, @intCast(refs.len));
    for (refs) |r| {
        try w.blob(r.name);
        try w.int(u32, @intCast(r.targets.len));
        for (r.targets) |tgt| {
            try w.blob(tgt.kind);
            try w.blob(tgt.key);
        }
    }
    return w.bytes.toOwnedSlice(a);
}

pub const DecodedCanonicalSlices = struct {
    fields: []effect.FieldRow,
    references: []effect.ReferenceRow,
};

/// Decode `BREBDY01` into a caller-supplied arena allocator `aa`, borrowing
/// field names, type tags, values, and reference keys directly from `raw`.
/// Caller guarantees `raw` outlives the returned slices.
pub fn decodeCanonicalEntityBorrowed(aa: A, raw: []const u8) !DecodedCanonicalSlices {
    if (raw.len < canonical_body_magic.len or !std.mem.eql(u8, raw[0..canonical_body_magic.len], canonical_body_magic)) {
        return error.CorruptCanonicalBody;
    }
    var r = codec.Reader{ .bytes = raw[canonical_body_magic.len..] };
    const fcount = try r.count(4);
    const fields = try aa.alloc(effect.FieldRow, fcount);
    for (fields) |*f| {
        const name = try r.blob();
        const tag = try r.blob();
        const vcount = try r.count(4);
        const vals = try aa.alloc([]const u8, vcount);
        for (vals) |*v| v.* = try r.blob();
        f.* = .{ .name = name, .type_tag = tag, .values = vals };
    }
    const rcount = try r.count(4);
    const refs = try aa.alloc(effect.ReferenceRow, rcount);
    for (refs) |*ref| {
        const name = try r.blob();
        const tcount = try r.count(4);
        const tgts = try aa.alloc(ids.EntityKey, tcount);
        for (tgts) |*tgt| {
            tgt.* = .{
                .kind = try r.blob(),
                .key = try r.blob(),
            };
        }
        ref.* = .{ .name = name, .targets = tgts };
    }
    try r.end();
    return .{ .fields = fields, .references = refs };
}

/// Decode `BREBDY01` directly into a caller-supplied arena allocator `aa` in a
/// single pass (zero intermediate `ArenaAllocator`, zero second copy).
pub fn decodeCanonicalEntityInto(aa: A, raw: []const u8) !DecodedCanonicalSlices {
    if (raw.len < canonical_body_magic.len or !std.mem.eql(u8, raw[0..canonical_body_magic.len], canonical_body_magic)) {
        return error.CorruptCanonicalBody;
    }
    var r = codec.Reader{ .bytes = raw[canonical_body_magic.len..] };
    const fcount = try r.count(4);
    const fields = try aa.alloc(effect.FieldRow, fcount);
    for (fields) |*f| {
        const name = try aa.dupe(u8, try r.blob());
        const tag = try aa.dupe(u8, try r.blob());
        const vcount = try r.count(4);
        const vals = try aa.alloc([]const u8, vcount);
        for (vals) |*v| v.* = try aa.dupe(u8, try r.blob());
        f.* = .{ .name = name, .type_tag = tag, .values = vals };
    }
    const rcount = try r.count(4);
    const refs = try aa.alloc(effect.ReferenceRow, rcount);
    for (refs) |*ref| {
        const name = try aa.dupe(u8, try r.blob());
        const tcount = try r.count(4);
        const tgts = try aa.alloc(ids.EntityKey, tcount);
        for (tgts) |*tgt| {
            tgt.* = .{
                .kind = try aa.dupe(u8, try r.blob()),
                .key = try aa.dupe(u8, try r.blob()),
            };
        }
        ref.* = .{ .name = name, .targets = tgts };
    }
    try r.end();
    return .{ .fields = fields, .references = refs };
}

pub fn decodeCanonicalEntity(a: A, raw: []const u8) !DecodedEntity {
    var arena = std.heap.ArenaAllocator.init(a);
    errdefer arena.deinit();
    const res = try decodeCanonicalEntityInto(arena.allocator(), raw);
    return .{ .arena = arena, .fields = res.fields, .references = res.references };
}

/// Zero-allocation visitor over every referenced target `EntityKey` inside either
/// a canonical `BREBDY01` body or a `BRPAT001` patch body (`ZS-358`).
/// Stops early and returns `true` as soon as `cb(ctx, target)` returns `true`.
pub fn anyBodyTarget(
    raw: []const u8,
    ctx: anytype,
    comptime cb: fn (@TypeOf(ctx), ids.EntityKey) bool,
) bool {
    if (raw.len >= canonical_body_magic.len and std.mem.eql(u8, raw[0..canonical_body_magic.len], canonical_body_magic)) {
        var r = codec.Reader{ .bytes = raw[canonical_body_magic.len..] };
        const fcount = r.count(4) catch return false;
        for (0..fcount) |_| {
            _ = r.blob() catch return false;
            _ = r.blob() catch return false;
            const vcount = r.count(4) catch return false;
            for (0..vcount) |_| _ = r.blob() catch return false;
        }
        const rcount = r.count(4) catch return false;
        for (0..rcount) |_| {
            _ = r.blob() catch return false;
            const tcount = r.count(4) catch return false;
            for (0..tcount) |_| {
                const tk = r.blob() catch return false;
                const key = r.blob() catch return false;
                if (cb(ctx, .{ .kind = tk, .key = key })) return true;
            }
        }
        return false;
    }
    if (raw.len >= patch_body_magic.len and std.mem.eql(u8, raw[0..patch_body_magic.len], patch_body_magic)) {
        var r = codec.Reader{ .bytes = raw[patch_body_magic.len..] };
        const fcount = r.count(1) catch return false;
        for (0..fcount) |_| {
            const tag = r.int(u8) catch return false;
            if (tag == 1) {
                _ = r.blob() catch return false;
                _ = r.blob() catch return false;
                const vcount = r.count(4) catch return false;
                for (0..vcount) |_| _ = r.blob() catch return false;
            } else if (tag == 2) {
                _ = r.blob() catch return false;
            } else if (tag == 3) {
                _ = r.blob() catch return false;
                _ = r.blob() catch return false;
                const dkind = r.int(u8) catch return false;
                switch (dkind) {
                    1, 2, 3, 4 => _ = r.int(u64) catch return false,
                    5 => _ = r.int(u32) catch return false,
                    else => return false,
                }
            } else {
                return false;
            }
        }
        const rcount = r.count(4) catch return false;
        for (0..rcount) |_| {
            _ = r.blob() catch return false;
            const tk = r.blob() catch return false;
            const key = r.blob() catch return false;
            const present = (r.int(u8) catch return false) != 0;
            // Only enforce write backpressure on reference additions (`present == true`);
            // clearing references (`present == false`) behaves like delete and is never blocked.
            if (present and cb(ctx, .{ .kind = tk, .key = key })) return true;
        }
        return false;
    }
    return false;
}

/// Encode a `PATCH` diff (`FieldEdit`s + `ReferenceEdit`s) into `BRPAT001` so it
/// can be proposed through `Shard-Raft` and merged sequentially on apply.
pub fn encodePatchBody(a: A, fields: []const effect.FieldEdit, refs: []const effect.ReferenceEdit) ![]u8 {
    var w = codec.Writer{ .allocator = a };
    errdefer w.deinit();
    try w.bytes.appendSlice(a, patch_body_magic);
    try w.int(u32, @intCast(fields.len));
    for (fields) |fe| switch (fe) {
        .set => |row| {
            try w.int(u8, 1);
            try w.blob(row.name);
            try w.blob(row.type_tag);
            try w.int(u32, @intCast(row.values.len));
            for (row.values) |v| try w.blob(v);
        },
        .clear => |name| {
            try w.int(u8, 2);
            try w.blob(name);
        },
        .inc => |inc| {
            try w.int(u8, 3);
            try w.blob(inc.name);
            try w.blob(inc.type_tag);
            switch (inc.delta) {
                .i64 => |v| {
                    try w.int(u8, 1);
                    try w.int(u64, @bitCast(v));
                },
                .u64_add => |v| {
                    try w.int(u8, 2);
                    try w.int(u64, v);
                },
                .u64_sub => |v| {
                    try w.int(u8, 3);
                    try w.int(u64, v);
                },
                .f64 => |v| {
                    try w.int(u8, 4);
                    try w.int(u64, @bitCast(v));
                },
                .f32 => |v| {
                    try w.int(u8, 5);
                    try w.int(u32, @bitCast(v));
                },
            }
        },
    };
    try w.int(u32, @intCast(refs.len));
    for (refs) |re| {
        try w.blob(re.field);
        try w.blob(re.target.kind);
        try w.blob(re.target.key);
        try w.int(u8, @intFromBool(re.present));
    }
    return w.bytes.toOwnedSlice(a);
}

pub fn decodePatchBody(a: A, raw: []const u8) !DecodedPatch {
    if (raw.len < patch_body_magic.len or !std.mem.eql(u8, raw[0..patch_body_magic.len], patch_body_magic)) {
        return error.CorruptPatchBody;
    }
    var arena = std.heap.ArenaAllocator.init(a);
    errdefer arena.deinit();
    const aa = arena.allocator();
    var r = codec.Reader{ .bytes = raw[patch_body_magic.len..] };

    const fcount = try r.count(1);
    const fields = try aa.alloc(effect.FieldEdit, fcount);
    for (fields) |*fe| {
        const tag = try r.int(u8);
        if (tag == 1) {
            const name = try aa.dupe(u8, try r.blob());
            const ttag = try aa.dupe(u8, try r.blob());
            const vcount = try r.count(4);
            const vals = try aa.alloc([]const u8, vcount);
            for (vals) |*v| v.* = try aa.dupe(u8, try r.blob());
            fe.* = .{ .set = .{ .name = name, .type_tag = ttag, .values = vals } };
        } else if (tag == 2) {
            fe.* = .{ .clear = try aa.dupe(u8, try r.blob()) };
        } else if (tag == 3) {
            const name = try aa.dupe(u8, try r.blob());
            const ttag = try aa.dupe(u8, try r.blob());
            const dkind = try r.int(u8);
            const delta: effect.NumericDelta = switch (dkind) {
                1 => .{ .i64 = @bitCast(try r.int(u64)) },
                2 => .{ .u64_add = try r.int(u64) },
                3 => .{ .u64_sub = try r.int(u64) },
                4 => blk_f64: {
                    const v: f64 = @bitCast(try r.int(u64));
                    if (!std.math.isFinite(v)) return error.CorruptPatchBody;
                    break :blk_f64 .{ .f64 = v };
                },
                5 => blk_f32: {
                    const v: f32 = @bitCast(try r.int(u32));
                    if (!std.math.isFinite(v)) return error.CorruptPatchBody;
                    break :blk_f32 .{ .f32 = v };
                },
                else => return error.CorruptPatchBody,
            };
            fe.* = .{ .inc = .{ .name = name, .type_tag = ttag, .delta = delta } };
        } else return error.CorruptPatchBody;
    }

    const rcount = try r.count(4);
    const refs = try aa.alloc(effect.ReferenceEdit, rcount);
    for (refs) |*re| {
        const field = try aa.dupe(u8, try r.blob());
        const tkind = try aa.dupe(u8, try r.blob());
        const tkey = try aa.dupe(u8, try r.blob());
        const pres = try r.int(u8);
        if (pres > 1) return error.CorruptPatchBody;
        re.* = .{ .field = field, .target = .{ .kind = tkind, .key = tkey }, .present = pres != 0 };
    }
    try r.end();
    return .{ .arena = arena, .fields = fields, .references = refs };
}

/// Apply a `DecodedPatch` onto `prior` canonical entity, returning merged `BREBDY01` bytes.
pub fn mergePatchToCanonical(
    a: A,
    prior_fields: []const effect.FieldRow,
    prior_refs: []const effect.ReferenceRow,
    patch: DecodedPatch,
) ![]u8 {
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const aa = arena.allocator();

    // 1. Merge fields.
    var fmap: std.StringHashMapUnmanaged(effect.FieldRow) = .empty;
    for (prior_fields) |f| try fmap.put(aa, f.name, f);
    for (patch.fields) |fe| switch (fe) {
        .set => |row| try fmap.put(aa, row.name, row),
        .clear => |name| _ = fmap.remove(name),
        .inc => |inc| {
            const cur_bytes: ?[]const u8 = if (fmap.get(inc.name)) |existing| blk_ex: {
                if (existing.values.len == 0) break :blk_ex null;
                if (existing.values.len != 1 or !std.mem.eql(u8, existing.type_tag, inc.type_tag)) {
                    return error.InvalidPatchIncrement;
                }
                break :blk_ex existing.values[0];
            } else null;

            const next_str: []u8 = switch (inc.delta) {
                .i64 => |delta| blk_i64: {
                    const cur: i64 = if (cur_bytes) |cb|
                        (std.fmt.parseInt(i64, cb, 10) catch return error.InvalidPatchIncrement)
                    else
                        0;
                    const next = std.math.add(i64, cur, delta) catch return error.NumericOverflow;
                    break :blk_i64 try std.fmt.allocPrint(aa, "{d}", .{next});
                },
                .u64_add => |delta| blk_ua: {
                    const cur: u64 = if (cur_bytes) |cb|
                        (std.fmt.parseInt(u64, cb, 10) catch return error.InvalidPatchIncrement)
                    else
                        0;
                    const next = std.math.add(u64, cur, delta) catch return error.NumericOverflow;
                    break :blk_ua try std.fmt.allocPrint(aa, "{d}", .{next});
                },
                .u64_sub => |delta| blk_us: {
                    const cur: u64 = if (cur_bytes) |cb|
                        (std.fmt.parseInt(u64, cb, 10) catch return error.InvalidPatchIncrement)
                    else
                        0;
                    const next = std.math.sub(u64, cur, delta) catch return error.NumericUnderflow;
                    break :blk_us try std.fmt.allocPrint(aa, "{d}", .{next});
                },
                .f64 => |delta| blk_f64: {
                    const cur: f64 = if (cur_bytes) |cb|
                        (std.fmt.parseFloat(f64, cb) catch return error.InvalidPatchIncrement)
                    else
                        0.0;
                    if (!std.math.isFinite(cur)) return error.InvalidPatchIncrement;
                    const raw_next = cur + delta;
                    if (!std.math.isFinite(raw_next)) return error.NumericOverflow;
                    const next: f64 = if (raw_next == 0.0) 0.0 else raw_next;
                    break :blk_f64 try std.fmt.allocPrint(aa, "{d}", .{next});
                },
                .f32 => |delta| blk_f32: {
                    const cur: f32 = if (cur_bytes) |cb|
                        (std.fmt.parseFloat(f32, cb) catch return error.InvalidPatchIncrement)
                    else
                        0.0;
                    if (!std.math.isFinite(cur)) return error.InvalidPatchIncrement;
                    const raw_next = cur + delta;
                    if (!std.math.isFinite(raw_next)) return error.NumericOverflow;
                    const next: f32 = if (raw_next == 0.0) 0.0 else raw_next;
                    break :blk_f32 try std.fmt.allocPrint(aa, "{d}", .{next});
                },
            };
            const vals = try aa.alloc([]const u8, 1);
            vals[0] = next_str;
            try fmap.put(aa, inc.name, .{
                .name = inc.name,
                .type_tag = inc.type_tag,
                .values = vals,
            });
        },
    };
    var merged_fields: std.ArrayList(effect.FieldRow) = .empty;
    var fit = fmap.valueIterator();
    while (fit.next()) |row| try merged_fields.append(aa, row.*);
    std.mem.sort(effect.FieldRow, merged_fields.items, {}, struct {
        fn less(_: void, x: effect.FieldRow, y: effect.FieldRow) bool {
            return std.mem.order(u8, x.name, y.name) == .lt;
        }
    }.less);

    // 2. Merge references.
    const RefList = std.ArrayList(ids.EntityKey);
    var rmap: std.StringHashMapUnmanaged(RefList) = .empty;
    for (prior_refs) |r| {
        var list: RefList = .empty;
        try list.appendSlice(aa, r.targets);
        try rmap.put(aa, r.name, list);
    }
    for (patch.references) |re| {
        const gop = try rmap.getOrPut(aa, re.field);
        if (!gop.found_existing) gop.value_ptr.* = .empty;
        if (re.present) {
            var exists = false;
            for (gop.value_ptr.items) |tgt| {
                if (ids.order(tgt, re.target) == .eq) {
                    exists = true;
                    break;
                }
            }
            if (!exists) try gop.value_ptr.append(aa, re.target);
        } else {
            var i: usize = 0;
            while (i < gop.value_ptr.items.len) {
                if (ids.order(gop.value_ptr.items[i], re.target) == .eq) {
                    _ = gop.value_ptr.orderedRemove(i);
                } else i += 1;
            }
        }
    }
    var merged_refs: std.ArrayList(effect.ReferenceRow) = .empty;
    var rit = rmap.iterator();
    while (rit.next()) |kv| {
        if (kv.value_ptr.items.len == 0) continue;
        std.mem.sort(ids.EntityKey, kv.value_ptr.items, {}, struct {
            fn less(_: void, x: ids.EntityKey, y: ids.EntityKey) bool {
                return ids.order(x, y) == .lt;
            }
        }.less);
        try merged_refs.append(aa, .{ .name = kv.key_ptr.*, .targets = kv.value_ptr.items });
    }
    std.mem.sort(effect.ReferenceRow, merged_refs.items, {}, struct {
        fn less(_: void, x: effect.ReferenceRow, y: effect.ReferenceRow) bool {
            return std.mem.order(u8, x.name, y.name) == .lt;
        }
    }.less);

    return encodeCanonicalEntity(a, merged_fields.items, merged_refs.items);
}

/// Encode incoming cross-shard reverse edges (`BRSHDREV`) for direct replication
/// on the target shard's `Shard-Raft` (zero body bytes, zero learners).
pub fn encodeReverseBatch(a: A, shard_id: u64, edges: []const IncomingReverseEdge) !*t.Buffer {
    return encodeReverseBatchWithMode(a, shard_id, edges, false);
}

/// Encode `BRSHDREV` with an optional trailing bulk-ingest flag byte (`0x01` when
/// `is_bulk_ingest == true`, omitted when `false` for 100% wire compatibility).
pub fn encodeReverseBatchWithMode(a: A, shard_id: u64, edges: []const IncomingReverseEdge, is_bulk_ingest: bool) !*t.Buffer {
    var w = codec.Writer{ .allocator = a };
    defer w.deinit();
    try w.bytes.appendSlice(a, reverse_batch_magic);
    try w.int(u64, shard_id);
    try w.int(u32, @intCast(edges.len));
    for (edges) |e| {
        try w.blob(e.field);
        try w.blob(e.target_key);
        try w.blob(e.source_kind);
        try w.blob(e.source_key);
        try w.bytes.appendSlice(a, &e.source_incarnation);
        try w.bytes.appendSlice(a, &e.source_revision);
        try w.int(u64, e.source_hlc);
        try w.int(u64, e.source_index);
        try w.int(u8, (@as(u8, @intFromBool(e.source_alive))) | (@as(u8, @intFromBool(e.present)) << 1));
    }
    if (is_bulk_ingest) try w.int(u8, 1);
    return t.Buffer.copy(a, w.bytes.items);
}

pub fn isReversePayload(bytes: []const u8) bool {
    return bytes.len >= reverse_batch_magic.len and std.mem.eql(u8, bytes[0..reverse_batch_magic.len], reverse_batch_magic);
}

pub fn decodeReverseBatch(a: A, bytes: []const u8) !struct { shard_id: u64, edges: []IncomingReverseEdge, is_bulk_ingest: bool } {
    if (!isReversePayload(bytes)) return error.InvalidReverseBatch;
    var r = codec.Reader{ .bytes = bytes[reverse_batch_magic.len..] };
    const shard_id = try r.int(u64);
    const count = try r.count(8);
    const edges = try a.alloc(IncomingReverseEdge, count);
    errdefer a.free(edges);
    for (edges) |*e| {
        const field = try r.blob();
        const tkey = try r.blob();
        const skind = try r.blob();
        const skey = try r.blob();
        const inc = (try r.take(16))[0..16].*;
        const rev = (try r.take(32))[0..32].*;
        const shlc = try r.int(u64);
        const sidx = try r.int(u64);
        const flags = try r.int(u8);
        e.* = .{
            .field = field,
            .target_key = tkey,
            .source_kind = skind,
            .source_key = skey,
            .source_incarnation = inc,
            .source_revision = rev,
            .source_hlc = shlc,
            .source_index = sidx,
            .source_alive = (flags & 1) != 0,
            .present = (flags & 2) != 0,
        };
    }
    const is_bulk_ingest = if (r.at < r.bytes.len) (try r.int(u8)) != 0 else false;
    try r.end();
    return .{ .shard_id = shard_id, .edges = edges, .is_bulk_ingest = is_bulk_ingest };
}

/// Encode an ordered schema-evolution barrier (`BRSHDSCH`) replicated through
/// `Shard-Raft` so the leader and ALL followers execute the exact same canonical
/// entity transformation at the exact same Raft log index.
pub fn encodeSchemaChange(a: A, shard_id: u64, def_bytes: []const u8) !*t.Buffer {
    var w = codec.Writer{ .allocator = a };
    defer w.deinit();
    try w.bytes.appendSlice(a, schema_change_magic);
    try w.int(u64, shard_id);
    try w.blob(def_bytes);
    return t.Buffer.copy(a, w.bytes.items);
}

pub fn isSchemaChangePayload(bytes: []const u8) bool {
    return bytes.len >= schema_change_magic.len and std.mem.eql(u8, bytes[0..schema_change_magic.len], schema_change_magic);
}

pub fn decodeSchemaChange(bytes: []const u8) !struct { shard_id: u64, def_bytes: []const u8 } {
    if (!isSchemaChangePayload(bytes)) return error.InvalidSchemaDefinition;
    var r = codec.Reader{ .bytes = bytes[schema_change_magic.len..] };
    const shard_id = try r.int(u64);
    const def_bytes = try r.blob();
    try r.end();
    return .{ .shard_id = shard_id, .def_bytes = def_bytes };
}

/// Encode a durable Shard-Raft topology write-freeze barrier (`BRSHDFRZ`) so
/// every majority-backed leader and restarted voter enforces the freeze monotonically.
pub fn encodeFreezeBarrier(a: A, shard_id: u64, frozen: bool, fence_epoch: u64) !*t.Buffer {
    var w = codec.Writer{ .allocator = a };
    defer w.deinit();
    try w.bytes.appendSlice(a, freeze_barrier_magic);
    try w.int(u64, shard_id);
    try w.int(u8, @intFromBool(frozen));
    try w.int(u64, fence_epoch);
    return t.Buffer.copy(a, w.bytes.items);
}

pub fn isFreezeBarrierPayload(bytes: []const u8) bool {
    return bytes.len >= freeze_barrier_magic.len and std.mem.eql(u8, bytes[0..freeze_barrier_magic.len], freeze_barrier_magic);
}

pub const DecodedFreezeBarrier = struct {
    shard_id: u64,
    frozen: bool,
    fence_epoch: u64,
};

pub fn decodeFreezeBarrier(bytes: []const u8) !DecodedFreezeBarrier {
    if (!isFreezeBarrierPayload(bytes)) return error.WrongShardCommand;
    var r = codec.Reader{ .bytes = bytes[freeze_barrier_magic.len..] };
    const sid = try r.int(u64);
    const frozen_b = try r.int(u8);
    if (frozen_b > 1) return error.WrongShardCommand;
    const epoch = try r.int(u64);
    try r.end();
    return .{ .shard_id = sid, .frozen = frozen_b != 0, .fence_epoch = epoch };
}

/// Encode a 0-mutation linearizable Shard-Raft HLC backup cut barrier (`BRSHDBAR`)
/// that returns its exact committed `(shard_index, hlc_ts)` in `ItemOutcome`.
pub fn encodeBackupBarrier(a: A, shard_id: u64) !*t.Buffer {
    var w = codec.Writer{ .allocator = a };
    defer w.deinit();
    try w.bytes.appendSlice(a, backup_barrier_magic);
    try w.int(u64, shard_id);
    return t.Buffer.copy(a, w.bytes.items);
}

pub fn isBackupBarrierPayload(bytes: []const u8) bool {
    return bytes.len >= backup_barrier_magic.len and std.mem.eql(u8, bytes[0..backup_barrier_magic.len], backup_barrier_magic);
}

pub fn decodeBackupBarrier(bytes: []const u8) !u64 {
    if (!isBackupBarrierPayload(bytes)) return error.WrongShardCommand;
    var r = codec.Reader{ .bytes = bytes[backup_barrier_magic.len..] };
    const sid = try r.int(u64);
    try r.end();
    return sid;
}

/// Encode a replicated cross-shard incoming-reverse purge barrier (`BRSHDPRG`)
/// submitted to surviving target shards when `source_kind` is dropped (`ZS-371`).
pub fn encodePurgeReverseSourceKind(a: A, shard_id: u64, source_kind: []const u8) !*t.Buffer {
    if (source_kind.len == 0) return error.WrongShardCommand;
    var w = codec.Writer{ .allocator = a };
    defer w.deinit();
    try w.bytes.appendSlice(a, purge_reverse_magic);
    try w.int(u64, shard_id);
    try w.blob(source_kind);
    return t.Buffer.copy(a, w.bytes.items);
}

/// Encode a range- and watermark-scoped `BRSHDPRG` barrier used after an overflow
/// resync (`ZS-358`): retires ONLY live incoming reverse edges whose source belongs to
/// `(source_kind, [source_range_first, source_range_last])` AND whose `(source_hlc,
/// source_index)` is strictly older than `(before_hlc, before_index)`.
pub fn encodePurgeReverseRangeBefore(
    a: A,
    shard_id: u64,
    source_kind: []const u8,
    source_range_first: u64,
    source_range_last: u64,
    before_hlc: u64,
    before_index: u64,
) !*t.Buffer {
    if (source_kind.len == 0) return error.WrongShardCommand;
    if (source_range_first > source_range_last) return error.WrongShardCommand;
    if (before_hlc == 0 and before_index == 0) return error.WrongShardCommand;
    var w = codec.Writer{ .allocator = a };
    defer w.deinit();
    try w.bytes.appendSlice(a, purge_reverse_magic);
    try w.int(u64, shard_id);
    try w.blob(source_kind);
    try w.int(u64, source_range_first);
    try w.int(u64, source_range_last);
    try w.int(u64, before_hlc);
    try w.int(u64, before_index);
    return t.Buffer.copy(a, w.bytes.items);
}

pub fn isPurgeReversePayload(bytes: []const u8) bool {
    return bytes.len >= purge_reverse_magic.len and std.mem.eql(u8, bytes[0..purge_reverse_magic.len], purge_reverse_magic);
}

pub const DecodedPurgeReverse = struct {
    shard_id: u64,
    source_kind: []const u8,
    source_range_first: u64 = 0,
    source_range_last: u64 = std.math.maxInt(u64),
    before_hlc: u64 = 0,
    before_index: u64 = 0,
};

pub fn decodePurgeReverseSourceKind(bytes: []const u8) !DecodedPurgeReverse {
    if (!isPurgeReversePayload(bytes)) return error.WrongShardCommand;
    var r = codec.Reader{ .bytes = bytes[purge_reverse_magic.len..] };
    const sid = try r.int(u64);
    const sk = try r.blob();
    if (sk.len == 0) return error.WrongShardCommand;
    var out = DecodedPurgeReverse{
        .shard_id = sid,
        .source_kind = sk,
    };
    if (r.at < r.bytes.len) {
        out.source_range_first = try r.int(u64);
        out.source_range_last = try r.int(u64);
        out.before_hlc = try r.int(u64);
        out.before_index = try r.int(u64);
        if (out.source_range_first > out.source_range_last) return error.WrongShardCommand;
        if (out.before_hlc == 0 and out.before_index == 0) return error.WrongShardCommand;
    }
    try r.end();
    return out;
}

/// True iff committing `bytes` on a shard can emit outbound cross-shard `BRSHDREV`
/// reverse deltas (`BRSHD001` entity batches and `BRSHDSCH` schema evolutions).
pub fn emitsCrossShardReverse(bytes: []const u8) bool {
    return shard_state.isShardPayload(bytes) or isSchemaChangePayload(bytes);
}

/// Write & fsync the exact schema paired with `shard.ckpt`'s `applied_index`
/// (`schema-<applied_index>.bin`). MUST be called BEFORE `shard.ckpt` atomic
/// rename so a crash never boots an old `BodyStore` under a future schema (`[C1-R2]`).
pub fn writeShardSchemaForIndexWithCipher(
    a: A,
    io: std.Io,
    dir: std.Io.Dir,
    applied_index: u64,
    schema: *Schema,
    cipher_handle: ?*@import("../storage/at_rest_cipher.zig").CipherHandle,
) !void {
    const raw = try schema_def.Definition.encodeSingleSchema(a, schema);
    defer {
        if (cipher_handle != null) std.crypto.secureZero(u8, raw);
        a.free(raw);
    }
    var name_buf: [64]u8 = undefined;
    const name = std.fmt.bufPrint(&name_buf, "schema-{d}.bin", .{applied_index}) catch unreachable;
    if (cipher_handle) |ch| {
        var idx_le: [8]u8 = undefined;
        std.mem.writeInt(u64, &idx_le, applied_index, .little);
        try ch.writeZseatFileAtomic(a, dir, name, "shard.schema", &idx_le, raw);
        return;
    }
    var tmp_buf: [72]u8 = undefined;
    const tmp = std.fmt.bufPrint(&tmp_buf, "schema-{d}.bin.tmp", .{applied_index}) catch unreachable;
    errdefer dir.deleteFile(io, tmp) catch {};
    {
        const f = try dir.createFile(io, tmp, .{ .read = true, .truncate = true });
        errdefer f.close(io);
        try f.writePositionalAll(io, raw, 0);
        try durability.file(io, f);
        f.close(io);
    }
    try dir.rename(tmp, dir, name, io);
    try durability.directory(io, dir);
}

pub fn readShardSchemaForIndexWithCipher(
    env: *envs.Environment,
    raw_io: std.Io,
    dir: std.Io.Dir,
    applied_index: u64,
    providers: []const Provider,
    cipher_handle: ?*@import("../storage/at_rest_cipher.zig").CipherHandle,
) !?*Schema {
    const at_rest_cipher = @import("../storage/at_rest_cipher.zig");
    var name_buf: [64]u8 = undefined;
    const name = std.fmt.bufPrint(&name_buf, "schema-{d}.bin", .{applied_index}) catch unreachable;
    if (cipher_handle) |ch| {
        var idx_le: [8]u8 = undefined;
        std.mem.writeInt(u64, &idx_le, applied_index, .little);
        const raw = ch.readZseatFileAlloc(env.allocator, dir, name, "shard.schema", &idx_le, 32 * 1024 * 1024) catch |err| switch (err) {
            error.FileNotFound => return null,
            else => return err,
        };
        defer {
            std.crypto.secureZero(u8, raw);
            env.allocator.free(raw);
        }
        return try schema_def.Definition.decodeSingleSchema(env, raw, providers);
    }
    const f = dir.openFile(raw_io, name, .{ .mode = .read_only }) catch |err| switch (err) {
        error.FileNotFound => return null,
        else => return err,
    };
    defer f.close(raw_io);
    const sz = (try f.stat(raw_io)).size;
    const raw = try env.allocator.alloc(u8, @intCast(sz));
    defer env.allocator.free(raw);
    if (try f.readPositionalAll(raw_io, raw, 0) != raw.len) return error.InvalidSchemaDefinition;
    if (raw.len >= at_rest_cipher.zseat_magic.len and std.mem.eql(u8, raw[0..at_rest_cipher.zseat_magic.len], at_rest_cipher.zseat_magic)) {
        return error.MissingEncryptionKey;
    }
    return try schema_def.Definition.decodeSingleSchema(env, raw, providers);
}

/// Encode a self-contained shard snapshot bundle (`BRSHDW02`):
/// canonical `BRSCHM01` schema + `BRSHDSB1` (`shard.ckpt` & live `BodyStore` parts)
/// + `BRSHDREV` live incoming reverse edges.
pub fn encodeShardBundleRaw(a: A, schema_bytes: []const u8, raw_bundle: []const u8, reverse_bytes: []const u8) ![]u8 {
    if (schema_bytes.len == 0 or raw_bundle.len == 0) return error.CorruptShardCheckpoint;
    var w = codec.Writer{ .allocator = a };
    defer w.deinit();
    try w.bytes.appendSlice(a, shard_bundle_with_schema_magic);
    try w.blob(schema_bytes);
    try w.blob(raw_bundle);
    try w.blob(reverse_bytes);
    return w.bytes.toOwnedSlice(a);
}

pub fn encodeShardBundleWithSchema(a: A, schema: *Schema, raw_bundle: []const u8, reverse_bytes: []const u8) ![]u8 {
    const sbytes = try schema_def.Definition.encodeSingleSchema(a, schema);
    defer a.free(sbytes);
    return encodeShardBundleRaw(a, sbytes, raw_bundle, reverse_bytes);
}

pub const DecodedShardBundle = struct {
    schema_bytes: []const u8,
    raw_bundle: []const u8,
    reverse_bytes: []const u8,
};

pub fn decodeShardBundleWithSchema(bytes: []const u8) !DecodedShardBundle {
    if (bytes.len < shard_bundle_with_schema_magic.len or
        !std.mem.eql(u8, bytes[0..shard_bundle_with_schema_magic.len], shard_bundle_with_schema_magic))
    {
        return error.CorruptShardCheckpoint;
    }
    var r = codec.Reader{ .bytes = bytes[shard_bundle_with_schema_magic.len..] };
    const sbytes = try r.blob();
    const raw_bundle = try r.blob();
    const reverse_bytes = try r.blob();
    try r.end();
    if (sbytes.len == 0 or raw_bundle.len == 0) return error.CorruptShardCheckpoint;
    return .{
        .schema_bytes = sbytes,
        .raw_bundle = raw_bundle,
        .reverse_bytes = reverse_bytes,
    };
}

pub const PreparedSdkMutation = struct {
    item: shard_state.MutationItem,
    body_owned: []u8,
};

/// Prepare one raw SDK wire `Mutation` into a `ShardState.MutationItem` ready
/// for `Shard-Raft` proposal. Caller owns returned `body_owned`.
pub fn prepareSdkMutation(
    a: A,
    schema: *Schema,
    domain: [16]u8,
    request_id: []const u8,
    raw_mutation_wire: []const u8,
    native_bytes_limit: usize,
) !PreparedSdkMutation {
    return prepareSdkMutationWithScratch(a, a, schema, domain, request_id, raw_mutation_wire, native_bytes_limit);
}

/// Same as `prepareSdkMutation`, separating transient decode/validation scratch
/// (`scratch_alloc`, e.g. a per-page reused arena) from the returned `body_owned`
/// allocation (`out_alloc`) to avoid per-document heap churn in bulk ingest.
pub fn prepareSdkMutationWithScratch(
    out_alloc: A,
    scratch_alloc: A,
    schema: *Schema,
    domain: [16]u8,
    request_id: []const u8,
    raw_mutation_wire: []const u8,
    native_bytes_limit: usize,
) !PreparedSdkMutation {
    const parsed = try wire_methods.readMutation(raw_mutation_wire);
    return prepareParsedSdkMutationWithScratch(out_alloc, scratch_alloc, schema, domain, request_id, parsed, native_bytes_limit, true);
}

pub fn prepareParsedSdkMutationWithScratch(
    out_alloc: A,
    scratch_alloc: A,
    schema: *Schema,
    domain: [16]u8,
    request_id: []const u8,
    parsed: wire_methods.Mutation,
    native_bytes_limit: usize,
    compute_digest: bool,
) !PreparedSdkMutation {
    if (!std.mem.eql(u8, &parsed.header.domain, &domain)) return error.WrongDomain;
    if (!std.mem.eql(u8, parsed.header.key.kind, schema.kind)) return error.WrongEntityKind;

    const header = input_digest.Header{
        .domain = parsed.header.domain,
        .operation = switch (parsed.header.operation) {
            .put => .put,
            .patch => .patch,
            .delete => .delete,
        },
        .key = .{ .kind = parsed.header.key.kind, .key = parsed.header.key.key },
        .existence = switch (parsed.header.existence) {
            .any => .any,
            .missing => .missing,
            .present => .present,
        },
        .incarnation = parsed.header.incarnation,
        .revision = parsed.header.revision,
        .schema_constraint = parsed.header.schema_constraint,
    };

    var body_obj: ?*input_digest.PreparedBody = null;
    defer if (body_obj) |b| b.destroy();
    if (parsed.body) |raw_body| {
        body_obj = try input_digest.PreparedBody.create(scratch_alloc, raw_body);
    }

    var prep = try schema.prepare(scratch_alloc, header, body_obj, header.operation == .patch, native_bytes_limit);
    defer prep.deinit();

    const req_digest: [32]u8 = if (compute_digest)
        try input_digest.computePrepared(scratch_alloc, header, body_obj)
    else
        @splat(0);

    var ref_count: u32 = 0;
    var ttl_mode: shard_state.TtlMode = .inherit;
    var ttl_value_ms: u64 = 0;
    const body_bytes: []u8 = switch (prep.change) {
        .delete => try out_alloc.dupe(u8, &.{}),
        .replacement => |rep| blk: {
            for (rep.references) |rr| ref_count +|= @intCast(rr.targets.len);
            switch (rep.ttl) {
                .inherit => {
                    if (schema.default_ttl_ms > 0) {
                        ttl_mode = .ttl_ms;
                        ttl_value_ms = schema.default_ttl_ms;
                    } else {
                        ttl_mode = .never;
                    }
                },
                .never => ttl_mode = .never,
                .expires_at_ms => |t_ms| {
                    ttl_mode = .expires_at_ms;
                    ttl_value_ms = t_ms;
                },
                .ttl_ms => |d_ms| {
                    ttl_mode = .ttl_ms;
                    ttl_value_ms = d_ms;
                },
            }
            break :blk try encodeCanonicalEntity(out_alloc, rep.fields, rep.references);
        },
        .patch => |pat| blk: {
            ref_count = @intCast(pat.references.len);
            switch (pat.ttl) {
                .inherit => ttl_mode = .inherit,
                .never => ttl_mode = .never,
                .expires_at_ms => |t_ms| {
                    ttl_mode = .expires_at_ms;
                    ttl_value_ms = t_ms;
                },
                .ttl_ms => |d_ms| {
                    ttl_mode = .ttl_ms;
                    ttl_value_ms = d_ms;
                },
            }
            break :blk try encodePatchBody(out_alloc, pat.fields, pat.references);
        },
    };
    errdefer out_alloc.free(body_bytes);

    return .{
        .item = .{
            .op = switch (parsed.header.operation) {
                .put => .put,
                .patch => .patch,
                .delete => .delete,
            },
            .key = parsed.header.key.key,
            .request_id = request_id,
            .request_digest = req_digest,
            .existence = switch (parsed.header.existence) {
                .any => .any,
                .missing => .missing,
                .present => .present,
            },
            .expected_revision = parsed.header.revision,
            .expected_incarnation = parsed.header.incarnation,
            .schema_fingerprint = schema.fingerprint,
            .body = body_bytes,
            .ref_count = ref_count,
            .ttl_mode = ttl_mode,
            .ttl_value_ms = ttl_value_ms,
        },
        .body_owned = body_bytes,
    };
}
