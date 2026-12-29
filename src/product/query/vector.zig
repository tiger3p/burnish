//! Explicit vector corpus preparation. Sparse IDF uses logical live dimensions;
//! local result eligibility never changes these counters or reapplies IDF.
const std = @import("std");
const raw = @import("../../protocol/search/vector.zig");
const contract = @import("wimble_kernel").vector.search;
const Sparse = @import("wimble_kernel").vector.prepared_sparse;
const Schema = @import("../source/schema.zig").Schema;
const A = std.mem.Allocator;
const execution = @import("wimble_kernel").runtime.execution;
pub const Query = raw.Exact;
pub const Statistics = struct { field: u16, documents: u64, dimensions: []const Sparse.Dimension };
/// Adapter copies only descriptor tables; scalar/vector bytes remain borrowed
/// until the Core prepared owner has copied executable references.
pub fn lower(a: A, value: raw.Scoring) !contract.ScoringQuery {
    return convert(contract.ScoringQuery, a, value);
}
fn convert(comptime T: type, a: A, value: anytype) !T {
    if (T == @TypeOf(value)) return value;
    return switch (@typeInfo(T)) {
        .@"struct" => |s| blk: {
            var out: T = undefined;
            inline for (s.field_names) |name| @field(out, name) = try convert(@FieldType(T, name), a, @field(value, name));
            break :blk out;
        },
        .@"union" => switch (value) {
            inline else => |v, tag| @unionInit(T, @tagName(tag), try convert(@FieldType(T, @tagName(tag)), a, v)),
        },
        .pointer => |p| blk: {
            const out = try a.alloc(p.child, value.len);
            for (value, out) |v, *item| item.* = try convert(p.child, a, v);
            break :blk out;
        },
        else => @compileError("incompatible vector descriptor"),
    };
}
pub fn field(schema: *const Schema, query: Query) !?u16 {
    const fid = schema.native.borrow().fieldByName(query.field) orelse return null;
    if (fid >= schema.user_fields or schema.native.borrow().field(fid).type != .vector) return error.FieldTypeMismatch;
    return fid;
}
pub fn dimensions(a: A, source: contract.ScoringQuery) ![]Sparse.Dimension {
    var values: std.ArrayList(u32) = .empty;
    for (0..source.referenceCount()) |i| {
        try execution.charge(1);
        const ref = source.referenceAt(i);
        if (ref == .sparse) {
            try execution.charge(ref.sparse.indices.len);
            try values.appendSlice(a, ref.sparse.indices);
        }
    }
    if (values.items.len != 0) try execution.charge(std.math.mul(usize, values.items.len, 1 + std.math.log2_int(usize, values.items.len)) catch return error.QueryTooComplex);
    std.mem.sort(u32, values.items, {}, std.sort.asc(u32));
    var unique: usize = 0;
    for (values.items) |n| {
        if (unique != 0 and values.items[unique - 1] == n) continue;
        values.items[unique] = n;
        unique += 1;
    }
    const out = try a.alloc(Sparse.Dimension, unique);
    for (values.items[0..unique], out) |n, *item| item.* = .{ .dimension = n, .documents = 0 };
    return out;
}

/// Product preparation shared by direct frames and retained roots. Core owns
/// scoring kernels and effective sparse references; this owner fixes the corpus.
pub const Prepared = struct {
    a: A,
    storage: *std.heap.ArenaAllocator,
    fid: ?u16,
    scoring: contract.ScoringQuery,
    sparse: ?*Sparse.PreparedSparseQuery = null,
    limits: @import("wimble_kernel").query.frame.vector.PreparedVectorQuery.PreparationOptions,
    pub fn create(a: A, schema: *const Schema, query: Query, stats: ?Statistics, binding: [32]u8, workspace: usize, work: usize, cancelled: ?*const std.atomic.Value(bool)) !Prepared {
        const storage = try a.create(std.heap.ArenaAllocator);
        errdefer a.destroy(storage);
        storage.* = .init(a);
        errdefer storage.deinit();
        const fid = try field(schema, query);
        const scoring = try lower(storage.allocator(), query.scoring);
        var sparse: ?*Sparse.PreparedSparseQuery = null;
        const limits: @import("wimble_kernel").query.frame.vector.PreparedVectorQuery.PreparationOptions = .{ .max_workspace_bytes = workspace, .max_work = work, .cancelled = cancelled };
        if (fid) |id| {
            const def = schema.native.borrow().field(id);
            try @import("wimble_kernel").vector.extra.validateScoringQuery(scoring, def);
            if (def.vector_kind == .sparse and def.sparse_modifier == .idf) {
                const evidence = stats orelse return error.InvalidVectorCorpus;
                if (evidence.field != id) return error.InvalidVectorCorpus;
                sparse = try Sparse.PreparedSparseQuery.create(a, schema.native, id, scoring, .{ .binding = binding, .documents = evidence.documents, .dimensions = evidence.dimensions }, .{ .max_workspace_bytes = workspace, .max_work = work, .cancelled = cancelled });
            }
        }
        return .{ .a = a, .storage = storage, .fid = fid, .scoring = scoring, .sparse = sparse, .limits = limits };
    }
    pub fn forReader(self: *const Prepared, reader: *const @import("wimble_kernel").index.read.reader.IndexReader) !*@import("wimble_kernel").query.frame.vector.PreparedVectorQuery {
        return @import("wimble_kernel").query.frame.vector.PreparedVectorQuery.prepare(self.a, reader, if (self.sparse) |s| .{ .global_sparse = s } else .{ .local = .{ .field = self.fid.?, .query = self.scoring } }, self.limits);
    }
    pub fn deinit(self: *Prepared) void {
        if (self.sparse) |s| s.destroy();
        self.storage.deinit();
        self.a.destroy(self.storage);
    }
};
