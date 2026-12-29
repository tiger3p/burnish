//! Query-local `relations.slots` (`Column`) to `Core.PreparedColumns` adapter.
//!
//! Single Responsibility:
//! - Maps sorted entity keys `table.keys` + per-slot reduced scalar vectors
//!   `table.columns` (`Frontier.columns`) onto segment-ordered `Core.PreparedColumns`
//!   for either an entire `Part` (`buildPartColumns`) or a deduplicated post-fusion
//!   candidate slice (`buildCandidateColumns`).
const std = @import("std");
const A = std.mem.Allocator;
const Frame = @import("wimble_kernel").query.frame.api;
const IndexReader = @import("wimble_kernel").index.read.reader.IndexReader;
const execution = @import("wimble_kernel").runtime.execution;
const values = @import("../../protocol/search/values.zig");
const bridge = @import("value_plan.zig");

pub const Column = struct { slot: u32, kind: values.Kind, dimensions: u16 = 0, values: []const ?values.Scalar };

pub const Table = struct {
    /// Strictly ascending entity keys (`std.mem.order(u8, keys[i-1], keys[i]) == .lt`).
    keys: []const []const u8 = &.{},
    /// Strictly ascending `slot: u32`; each `col.values.len == keys.len`.
    columns: []const Column = &.{},
};

pub fn findKeyIndex(sorted_keys: []const []const u8, target: []const u8) ?usize {
    var low: usize = 0;
    var high: usize = sorted_keys.len;
    while (low < high) {
        const mid = low + (high - low) / 2;
        switch (std.mem.order(u8, sorted_keys[mid], target)) {
            .lt => low = mid + 1,
            .gt => high = mid,
            .eq => return mid,
        }
    }
    return null;
}

fn inferPointDimensions(col: Column) u16 {
    switch (col.kind) {
        .point, .i64_point, .u64_point => {
            for (col.values) |val_opt| {
                if (val_opt) |val| {
                    if (val == .bytes and val.bytes.len >= 8 and val.bytes.len <= 128 and (val.bytes.len & 7) == 0) {
                        return @intCast(val.bytes.len / 8);
                    }
                }
            }
            return 1;
        },
        else => return 0,
    }
}

fn adoptRowIndices(
    a: A,
    scratch: A,
    reader: *const IndexReader,
    domain: []const Frame.model.Address,
    row_indices: []const ?usize,
    table: Table,
) !?*Frame.PreparedColumns {
    if (table.columns.len == 0) return null;
    std.debug.assert(domain.len == row_indices.len);
    for (table.columns) |col| {
        if (col.values.len != table.keys.len) return error.InvalidReadRequest;
    }

    const inputs = try scratch.alloc(Frame.model.values.Column, table.columns.len);
    for (table.columns, inputs) |col, *input| {
        try execution.charge(1 + domain.len);
        const rows = try scratch.alloc(Frame.model.values.Row, domain.len);
        for (row_indices, rows) |maybe_idx, *row| {
            const val_opt = if (maybe_idx) |idx| col.values[idx] else null;
            row.* = .{
                .values = if (val_opt) |v| try scratch.dupe(Frame.model.Scalar, &.{bridge.scalar(v)}) else &.{},
            };
        }
        input.* = .{
            .slot = col.slot,
            .type = .{
                .kind = bridge.kind(col.kind),
                .dimensions = if (col.dimensions != 0) col.dimensions else inferPointDimensions(col),
            },
            .rows = rows,
        };
    }

    var raw: ?Frame.OwnedColumnSet = try Frame.OwnedColumnSet.create(a, domain, inputs);
    defer if (raw) |*r| r.deinit();
    return try Frame.PreparedColumns.adopt(a, reader, &raw);
}

/// Build `*PreparedColumns` covering all non-deleted (and `allowed_keys`-permitted)
/// documents of `reader` for exhaustive `fragment.execute` or `executeShardWindow`.
pub fn buildPartColumns(
    a: A,
    scratch: A,
    reader: *const IndexReader,
    key_order: *const Frame.PreparedTieOrder,
    allowed_keys: ?*const std.StringHashMapUnmanaged(void),
    excluded_keys: ?*const std.StringHashMapUnmanaged(void),
    table: Table,
) !?*Frame.PreparedColumns {
    if (table.columns.len == 0) return null;

    const DocMap = struct {
        address: Frame.model.Address,
        row_idx: ?usize,
    };
    var mapped: std.ArrayList(DocMap) = .empty;
    var pending_charge: usize = 0;
    for (reader.segments, 0..) |*segment, seg_idx| {
        const sk = key_order.segmentKeys(@intCast(seg_idx));
        for (sk.entries) |entry| {
            pending_charge += 1;
            if (pending_charge >= 256) {
                try execution.charge(pending_charge);
                pending_charge = 0;
            }
            const doc = entry.address.doc;
            if (segment.isDeleted(doc)) continue;
            if (allowed_keys) |ak| {
                if (!ak.contains(entry.key)) continue;
            }
            if (excluded_keys) |ek| {
                if (ek.contains(entry.key)) continue;
            }
            try mapped.append(scratch, .{
                .address = .{ .segment = @intCast(seg_idx), .doc = doc },
                .row_idx = findKeyIndex(table.keys, entry.key),
            });
        }
    }
    if (pending_charge != 0) try execution.charge(pending_charge);

    if (mapped.items.len > 1) {
        try execution.charge(std.math.mul(usize, mapped.items.len, 1 + std.math.log2_int(usize, mapped.items.len)) catch return error.QueryTooComplex);
        std.mem.sort(DocMap, mapped.items, {}, struct {
            fn less(_: void, l: DocMap, r: DocMap) bool {
                return Frame.model.values.addressOrder(l.address, r.address) == .lt;
            }
        }.less);
    }

    const domain = try scratch.alloc(Frame.model.Address, mapped.items.len);
    const row_indices = try scratch.alloc(?usize, mapped.items.len);
    for (mapped.items, domain, row_indices) |m, *d_out, *r_out| {
        d_out.* = m.address;
        r_out.* = m.row_idx;
    }
    return adoptRowIndices(a, scratch, reader, domain, row_indices, table);
}

/// Build `*PreparedColumns` for a pre-sorted, deduplicated slice of post-fusion
/// candidate addresses (`sorted_addrs` & `sorted_keys` ordered by `addressOrder`).
pub fn buildCandidateColumns(
    a: A,
    scratch: A,
    reader: *const IndexReader,
    sorted_addrs: []const Frame.model.Address,
    sorted_keys: []const []const u8,
    table: Table,
) !?*Frame.PreparedColumns {
    if (table.columns.len == 0) return null;
    std.debug.assert(sorted_addrs.len == sorted_keys.len);
    const row_indices = try scratch.alloc(?usize, sorted_keys.len);
    for (sorted_keys, row_indices) |k, *r_out| {
        try execution.charge(1);
        r_out.* = findKeyIndex(table.keys, k);
    }
    return adoptRowIndices(a, scratch, reader, sorted_addrs, row_indices, table);
}
