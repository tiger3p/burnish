//! Typed native predicates, expressed without file IDs or prepared state.
const std = @import("std");
pub const Number = union(enum(u8)) { u64: u64 = 1, i64: i64 = 2, f64: f64 = 3, f32: f32 = 4, boolean: bool = 5, date: i64 = 6 };
pub const NumericRange = struct { field: []const u8, min: Number, max: Number };
pub const IpRange = struct { field: []const u8, min: [16]u8, max: [16]u8 };
pub fn PointRange(comptime T: type) type {
    return struct { field: []const u8, min: []const T, max: []const T };
}
pub const Point = struct { lat: f64, lon: f64 };
pub const Polygon = struct { shell: []const Point, holes: []const []const Point = &.{} };
pub const Box = struct { field: []const u8, min_lat: f64, max_lat: f64, min_lon: f64, max_lon: f64 };
pub const Distance = struct { field: []const u8, lat: f64, lon: f64, radius: f64 };
pub const Polygons = struct { field: []const u8, polygons: []const Polygon };
pub const Shape = struct {
    field: []const u8,
    geometry: union(enum(u8)) { point: Point = 1, line: []const Point = 2, polygon: Polygon = 3 },
    relation: enum(u8) { intersects = 1, disjoint = 2, covers = 3, covered_by = 4 } = .intersects,
};
pub const JsonValue = union(enum(u8)) { i64: i64 = 1, u64: u64 = 2, f64: f64 = 3, boolean: bool = 4, string: []const u8 = 5 };
pub const JsonPredicate = union(enum(u8)) {
    exists = 1,
    equal: JsonValue = 2,
    range: struct { min: ?JsonValue = null, max: ?JsonValue = null, include_min: bool = true, include_max: bool = true } = 3,
};
pub const JsonPath = struct { field: []const u8, path: []const []const u8, predicate: JsonPredicate = .exists };
pub const JsonNode = union(enum(u8)) {
    path: struct { path: []const []const u8, predicate: JsonPredicate = .exists } = 1,
    boolean: struct { musts: []const u32 = &.{}, shoulds: []const u32 = &.{}, must_nots: []const u32 = &.{}, minimum_should_match: ?u32 = null } = 2,
    nested: struct { path: []const []const u8, filter: u32 } = 3,
    text: struct { path: []const []const u8, terms: []const []const u8, mode: enum(u8) { all = 1, any = 2, phrase = 3 } = .all } = 4,
    analyzed_text: struct { path: []const []const u8, text: []const u8, mode: enum(u8) { all = 1, any = 2, phrase = 3 } = .all } = 5,
};
pub const JsonNested = struct { field: []const u8, path: []const []const u8 = &.{}, nodes: []const JsonNode, root: u32 };
pub fn validateNested(q: JsonNested) !void {
    if (q.nodes.len == 0 or q.root >= q.nodes.len) return error.InvalidQueryGraph;
    for (q.nodes, 0..) |node, i| switch (node) {
        .boolean => |b| {
            for ([_][]const u32{ b.musts, b.shoulds, b.must_nots }) |refs| for (refs) |ref| {
                if (ref >= i) return error.InvalidQueryGraph;
            };
            if (b.minimum_should_match) |n| if (n > b.shoulds.len) return error.InvalidQueryGraph;
        },
        .nested => |v| if (v.filter >= i) return error.InvalidQueryGraph,
        else => {},
    };
}
