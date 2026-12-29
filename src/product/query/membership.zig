//! Unified key-filtered `PreparedMembership` and embedded `membership_slot` bitset
//! builders shared across `fragment.zig`, `hlc_query_window.zig`, and `hlc_query_agg_tree.zig`.
//!
//! Enforces uniform 256-batched `execution.charge` budget & cancellation checks,
//! live/deleted filtering, TTL exclusion, and optional `SipFilter` pushdown in one place.
const std = @import("std");
const A = std.mem.Allocator;
const IndexReader = @import("wimble_kernel").index.read.reader.IndexReader;
const Frame = @import("wimble_kernel").query.frame.api;
const membership_core = @import("wimble_kernel").query.membership;
const execution = @import("wimble_kernel").runtime.execution;
const key_dict = @import("../read/key_dict.zig");
const sip_mod = @import("sip_filter.zig");

pub const KeyFilteredResult = struct {
    mask: *membership_core.PreparedMembership,
    count: u64,
};

pub fn buildKeyFiltered(
    a: A,
    scratch: A,
    reader: *const IndexReader,
    key_order: *const Frame.PreparedTieOrder,
    kind: []const u8,
    allowed: ?*const std.StringHashMapUnmanaged(void),
    excluded: ?*const std.StringHashMapUnmanaged(void),
    sip_filter: ?*const sip_mod.SipFilter,
) !KeyFilteredResult {
    const inputs = try scratch.alloc(membership_core.Input, reader.segments.len);
    var total_matched: u64 = 0;
    var pending_charge: usize = 0;

    // Sparse O(|allowed| log N) lookup over native sorted key_order avoids scanning
    // every document in the shard when allowed_keys is much smaller than the part.
    var total_docs: usize = 0;
    for (reader.segments) |*segment| total_docs += segment.meta.num_docs;
    if (allowed != null and sip_filter == null and key_order.isNative() and allowed.?.count() * 8 < total_docs) {
        const al = allowed.?;
        const per_seg = try scratch.alloc(std.ArrayList(u32), reader.segments.len);
        @memset(per_seg, .empty);
        var kit = al.keyIterator();
        while (kit.next()) |kptr| {
            pending_charge += 1;
            if (pending_charge >= 256) {
                try execution.charge(pending_charge);
                pending_charge = 0;
            }
            const k = kptr.*;
            if (excluded) |ex| if (ex.contains(k)) continue;
            const addr = key_order.findNativeKey(k) orelse continue;
            if (addr.segment >= reader.segments.len) continue;
            if (reader.segments[addr.segment].isDeleted(addr.doc)) continue;
            try per_seg[addr.segment].append(scratch, addr.doc);
            total_matched += 1;
        }
        if (pending_charge != 0) try execution.charge(pending_charge);
        for (reader.segments, inputs, per_seg) |*segment, *out, *ids_list| {
            if (ids_list.items.len > 1) std.mem.sort(u32, ids_list.items, {}, std.sort.asc(u32));
            out.* = .{ .docs = segment.meta.num_docs, .values = .{ .ids = ids_list.items } };
        }
        var domain: ?membership_core.OwnedDomain = try membership_core.OwnedDomain.create(a, inputs);
        defer if (domain) |*d| d.deinit();
        return .{
            .mask = try reader.adoptMembership(a, &domain),
            .count = total_matched,
        };
    }

    for (reader.segments, inputs, 0..) |*segment, *out, seg_idx| {
        const bits = try scratch.alloc(u8, (@as(usize, segment.meta.num_docs) + 7) / 8);
        @memset(bits, 0);
        const sk = key_order.segmentKeys(@intCast(seg_idx));
        for (sk.entries) |entry| {
            pending_charge += 1;
            if (pending_charge >= 256) {
                try execution.charge(pending_charge);
                pending_charge = 0;
            }
            const doc = entry.address.doc;
            if (segment.isDeleted(doc)) continue;
            if (allowed) |al| {
                if (!al.contains(entry.key)) continue;
            }
            if (excluded) |ex| {
                if (ex.contains(entry.key)) continue;
            }
            if (sip_filter) |sf| {
                if (!sf.contains(key_dict.stableKeyId(kind, entry.key))) continue;
            }
            bits[doc / 8] |= @as(u8, 1) << @as(u3, @truncate(doc));
            total_matched += 1;
        }
        out.* = .{ .docs = segment.meta.num_docs, .values = .{ .dense = bits } };
    }
    if (pending_charge != 0) try execution.charge(pending_charge);
    var domain: ?membership_core.OwnedDomain = try membership_core.OwnedDomain.create(a, inputs);
    defer if (domain) |*d| d.deinit();
    return .{
        .mask = try reader.adoptMembership(a, &domain),
        .count = total_matched,
    };
}

pub const SlotMasks = struct {
    owned: []?*membership_core.PreparedMembership = &.{},
    view: []?*const membership_core.PreparedMembership = &.{},

    pub fn release(self: SlotMasks) void {
        for (self.owned) |sm| if (sm) |m| m.release();
    }
};

pub fn buildSlotMasks(
    a: A,
    scratch: A,
    reader: *const IndexReader,
    key_order: *const Frame.PreparedTieOrder,
    kind: []const u8,
    membership_sets: []const ?*const std.StringHashMapUnmanaged(void),
    excluded: ?*const std.StringHashMapUnmanaged(void),
) !SlotMasks {
    if (membership_sets.len == 0) return .{};
    const owned = try scratch.alloc(?*membership_core.PreparedMembership, membership_sets.len);
    @memset(owned, null);
    errdefer for (owned) |sm| if (sm) |m| m.release();
    const view = try scratch.alloc(?*const membership_core.PreparedMembership, membership_sets.len);
    for (membership_sets, owned, view) |mset_opt, *dst, *cdst| {
        if (mset_opt) |mset| {
            if (mset.count() != 0) {
                const built = try buildKeyFiltered(a, scratch, reader, key_order, kind, mset, excluded, null);
                dst.* = built.mask;
                cdst.* = built.mask;
                continue;
            }
        }
        dst.* = null;
        cdst.* = null;
    }
    return .{ .owned = owned, .view = view };
}
