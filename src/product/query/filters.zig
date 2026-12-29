//! Schema resolution and descriptor conversion only. Native prepare/evaluation
//! owns numeric encoding, JSON object correlation and geometric predicates.
const std = @import("std");
const raw = @import("../../protocol/search/filters.zig");
const model = @import("wimble_kernel").query.model;
const schema_mod = @import("wimble_kernel").model.schema;
const typed = @import("wimble_kernel").values.typed;
const nested = @import("wimble_kernel").json.nested;
const core_analysis = @import("wimble_kernel").analysis.analyzer;
const geo = @import("wimble_kernel").spatial.geo;
const shape = @import("wimble_kernel").spatial.shape;
const execution = @import("wimble_kernel").runtime.execution;
const Schema = @import("../source/schema.zig").Schema;
const A = std.mem.Allocator;
fn field(schema: *const Schema, name: []const u8, expected: schema_mod.FieldType) !?u16 {
    const id = schema.native.borrow().fieldByName(name) orelse return null;
    if (id >= schema.user_fields) return error.UnknownField;
    if (schema.native.borrow().field(id).type != expected) return error.FieldTypeMismatch;
    return id;
}
fn number(value: raw.Number) !u64 {
    return switch (value) {
        .u64 => |v| v,
        .i64, .date => |v| @as(u64, @bitCast(v)) ^ (@as(u64, 1) << 63),
        .boolean => |v| @intFromBool(v),
        inline .f64, .f32 => |v| blk: {
            if (!std.math.isFinite(v)) return error.InvalidSearchRequest;
            break :blk @import("wimble_kernel").values.float.encode(v);
        },
    };
}
fn convert(comptime T: type, a: A, value: anytype) anyerror!T {
    if (T == @TypeOf(value)) return value;
    return switch (@typeInfo(T)) {
        .@"enum" => switch (value) {
            inline else => |v| @field(T, @tagName(v)),
        },
        .optional => |o| if (value) |v| try convert(o.child, a, v) else null,
        .@"struct" => |s| blk: {
            var out: T = undefined;
            inline for (s.field_names) |name| @field(out, name) = try convert(@FieldType(T, name), a, @field(value, name));
            break :blk out;
        },
        .@"union" => switch (value) {
            inline else => |v, t| @unionInit(T, @tagName(t), try convert(@FieldType(T, @tagName(t)), a, v)),
        },
        .pointer => |p| blk: {
            try execution.charge(value.len);
            const out = try a.alloc(p.child, value.len);
            for (value, out) |v, *o| o.* = try convert(p.child, a, v);
            break :blk out;
        },
        else => @compileError("unsupported native filter descriptor"),
    };
}
fn children(a: A, nodes: []const nested.Filter, refs: []const u32) ![]const nested.Filter {
    try execution.charge(refs.len);
    const out = try a.alloc(nested.Filter, refs.len);
    for (refs, out) |ref, *v| v.* = nodes[ref];
    return out;
}
fn json(a: A, schema: *const Schema, q: raw.JsonNested, fid: u16) !model.Node {
    const used = try a.alloc(bool, q.nodes.len);
    @memset(used, false);
    used[q.root] = true;
    var n = q.nodes.len;
    while (n != 0) {
        n -= 1;
        if (!used[n]) continue;
        switch (q.nodes[n]) {
            .nested => |v| used[v.filter] = true,
            .boolean => |v| for ([_][]const u32{ v.musts, v.shoulds, v.must_nots }) |refs| {
                for (refs) |ref| used[ref] = true;
            },
            else => {},
        }
    }
    const ns = schema.native.borrow();
    const def = ns.field(fid);
    const nodes = try a.alloc(nested.Filter, q.nodes.len);
    for (q.nodes, used, nodes) |v, needed, *out| {
        try execution.charge(1);
        if (!needed) continue;
        out.* = switch (v) {
            .path => |p| .{ .path = try convert(nested.Path, a, p) },
            .text => |p| .{ .text = try convert(nested.Text, a, p) },
            .analyzed_text => |p| blk_at: {
                if (!def.json_options.analyzed_strings) return error.InvalidQuery;
                const analyzer = try ns.configureAnalyzer(a, def);
                const toks = try core_analysis.tokenizeAll(a, &analyzer, p.text);
                if (toks.len == 0) {
                    // Analyzer produced 0 tokens (e.g. punctuation/stopwords only): match nothing.
                    break :blk_at .{ .boolean = .{ .shoulds = &.{}, .minimum_should_match = 1 } };
                }
                const terms = try a.alloc([]const u8, toks.len);
                for (toks, terms) |tok, *dst| dst.* = try a.dupe(u8, tok.text);
                break :blk_at .{ .text = .{
                    .path = p.path,
                    .terms = terms,
                    .mode = switch (p.mode) {
                        .all => .all,
                        .any => .any,
                        .phrase => .phrase,
                    },
                } };
            },
            .nested => |p| .{ .nested = .{ .path = p.path, .filter = &nodes[p.filter] } },
            .boolean => |p| .{ .boolean = .{ .musts = try children(a, nodes, p.musts), .shoulds = try children(a, nodes, p.shoulds), .must_nots = try children(a, nodes, p.must_nots), .minimum_should_match = p.minimum_should_match } },
        };
    }
    return .{ .json_nested = .{ .field = fid, .path = q.path, .filter = nodes[q.root] } };
}
pub fn lowerJsonNested(a: A, schema: *const Schema, q: raw.JsonNested) !?nested.Query {
    const fid = (try field(schema, q.field, .json)) orelse return null;
    const node = try json(a, schema, q, fid);
    return node.json_nested;
}
pub fn lower(a: A, schema: *const Schema, node: @import("../../protocol/search/query.zig").Node) !model.Node {
    return switch (node) {
        .numeric_range => |v| blk: {
            if (std.meta.activeTag(v.min) != std.meta.activeTag(v.max)) return error.FieldTypeMismatch;
            const expected: schema_mod.FieldType = switch (v.min) {
                inline else => |_, tag| @field(schema_mod.FieldType, @tagName(tag)),
            };
            const fid = try field(schema, v.field, expected) orelse break :blk .match_none;
            break :blk .{ .range = .{ .field = fid, .min = try number(v.min), .max = try number(v.max) } };
        },
        .ip_range => |v| if (try field(schema, v.field, .ip)) |fid| .{ .ip_range = .{ .field = fid, .min = v.min, .max = v.max } } else .match_none,
        .point_range => |v| if (try field(schema, v.field, .point)) |fid| .{ .point_range = .{ .field = fid, .min = v.min, .max = v.max } } else .match_none,
        .i64_point_range => |v| if (try field(schema, v.field, .i64_point)) |fid| .{ .i64_point_range = .{ .field = fid, .min = v.min, .max = v.max } } else .match_none,
        .u64_point_range => |v| if (try field(schema, v.field, .u64_point)) |fid| .{ .u64_point_range = .{ .field = fid, .min = v.min, .max = v.max } } else .match_none,
        .geo_box => |v| if (try field(schema, v.field, .geo_point)) |fid| .{ .geo_box = .{ .field = fid, .min_lat = v.min_lat, .max_lat = v.max_lat, .min_lon = v.min_lon, .max_lon = v.max_lon } } else .match_none,
        .geo_distance => |v| if (try field(schema, v.field, .geo_point)) |fid| .{ .geo_distance = .{ .field = fid, .lat = v.lat, .lon = v.lon, .radius = v.radius } } else .match_none,
        .geo_polygons => |v| if (try field(schema, v.field, .geo_point)) |fid| .{ .geo_polygons = .{ .field = fid, .polygons = try convert([]const geo.Polygon, a, v.polygons) } } else .match_none,
        .geo_shape => |v| if (try field(schema, v.field, .geo_shape)) |fid| .{ .geo_shape = .{ .field = fid, .input = .{ .geometry = try convert(shape.Shape, a, v.geometry) }, .relation = try convert(shape.Relation, a, v.relation) } } else .match_none,
        .json_path => |v| if (try field(schema, v.field, .json)) |fid| .{ .json_path = .{ .field = fid, .path = v.path, .predicate = try convert(@import("wimble_kernel").json.fields.Predicate, a, v.predicate) } } else .match_none,
        .json_nested => |v| if (try field(schema, v.field, .json)) |fid| try json(a, schema, v, fid) else .match_none,
        else => unreachable,
    };
}
