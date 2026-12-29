//! Named positional algebra. Backward references keep the wire graph finite;
//! native field IDs and prepared pointers never cross the protocol boundary.
const std = @import("std");
pub const Pair = struct { big: u32, little: u32 };
pub const Pattern = struct {
    kind: @import("expansion.zig").Kind,
    json_path: ?[]const []const u8 = null,
    text: []const u8,
    upper: []const u8 = "",
    include_lower: bool = true,
    include_upper: bool = true,
    max_edits: u8 = 2,
    prefix_length: u32 = 0,
    transpositions: bool = true,
    max_expansions: u32 = 128,
};
pub const Analyzed = struct {
    text: []const u8,
    synonyms: bool = true,
    json_path: ?[]const []const u8 = null,
};
pub const AtLeast = struct {
    sources: []const u32,
    minimum: u32,
};
pub const Node = union(enum(u8)) {
    term: []const u8 = 1,
    or_sources: []const u32 = 2,
    near: struct { sources: []const u32, slop: u32 = 0, ordered: bool = true } = 3,
    phrase: []const u32 = 4,
    repeating: struct { source: u32, count: u16 } = 5,
    filter: struct { source: u32, max_gaps: ?u32 = null, max_width: ?u32 = null } = 6,
    position_range: struct { source: u32, start: u32 = 0, end: u32 } = 7,
    excluding: struct { include: u32, exclude: u32, pre: u32 = 0, post: u32 = 0 } = 8,
    containing: Pair = 9,
    within: Pair = 10,
    none = 11,
    relation: struct { source: u32, reference: u32, kind: enum(u8) { before = 1, after = 2, overlapping = 3, not_overlapping = 4, not_containing = 5, not_contained_by = 6 } } = 12,
    positioned: struct { terms: []const []const u8, positions: []const u32 } = 13,
    field_mask: struct { field: []const u8, source: u32 } = 14,
    extend: struct { source: u32, before: u32 = 0, after: u32 = 0 } = 15,
    analyzed: Analyzed = 16,
    pattern: Pattern = 17,
    at_least: AtLeast = 18,
};
pub const Query = struct {
    field: []const u8,
    nodes: []const Node,
    root: u32,
    scoring: union(enum(u8)) { span = 1, interval: struct { pivot: f32 = 1, exponent: f32 = 1 } = 2 } = .span,
};
pub fn validate(q: Query) !void {
    if (q.field.len == 0 or !std.unicode.utf8ValidateSlice(q.field) or q.nodes.len == 0 or q.root >= q.nodes.len) return error.InvalidQueryGraph;
    if (q.scoring == .interval) {
        const v = q.scoring.interval;
        if (!std.math.isFinite(v.pivot) or v.pivot <= 0 or !std.math.isFinite(v.exponent) or v.exponent <= 0) return error.InvalidQueryGraph;
    }
    for (q.nodes, 0..) |node, i| {
        var small: [2]u32 = undefined;
        for (children(node, &small)) |n| if (n >= i) return error.InvalidQueryGraph;
        switch (node) {
            .term => |t| if (!std.unicode.utf8ValidateSlice(t)) return error.InvalidQueryGraph,
            .field_mask => |v| if (v.field.len == 0 or !std.unicode.utf8ValidateSlice(v.field)) return error.InvalidQueryGraph,
            .positioned => |v| {
                if (v.terms.len == 0 or v.terms.len != v.positions.len or v.positions[0] != 0) return error.InvalidQueryGraph;
                for (v.terms, v.positions, 0..) |t, p, n| {
                    if (!std.unicode.utf8ValidateSlice(t) or p == std.math.maxInt(u32) or (n != 0 and p <= v.positions[n - 1])) return error.InvalidQueryGraph;
                }
            },
            .repeating => |v| if (v.count == 0) return error.InvalidQueryGraph,
            .position_range => |v| if (v.start > v.end) return error.InvalidQueryGraph,
            .analyzed => |v| {
                if (!std.unicode.utf8ValidateSlice(v.text)) return error.InvalidQueryGraph;
                if (v.json_path) |jp| for (jp) |seg| if (seg.len == 0 or !std.unicode.utf8ValidateSlice(seg)) return error.InvalidQueryGraph;
            },
            .pattern => |v| {
                if (v.max_expansions == 0 or !std.unicode.utf8ValidateSlice(v.text) or !std.unicode.utf8ValidateSlice(v.upper)) return error.InvalidQueryGraph;
                if (v.json_path) |jp| for (jp) |seg| if (seg.len == 0 or !std.unicode.utf8ValidateSlice(seg)) return error.InvalidQueryGraph;
            },
            .at_least => |v| {
                if (v.sources.len == 0 or v.sources.len > 16 or v.minimum == 0 or v.minimum > v.sources.len) return error.InvalidQueryGraph;
            },
            else => {},
        }
    }
}
pub fn children(node: Node, small: *[2]u32) []const u32 {
    switch (node) {
        .or_sources, .phrase => |v| return v,
        .near => |v| return v.sources,
        .at_least => |v| return v.sources,
        inline .repeating, .filter, .position_range, .field_mask, .extend => |v| {
            small[0] = v.source;
            return small[0..1];
        },
        .excluding => |v| {
            small.* = .{ v.include, v.exclude };
            return small;
        },
        .containing, .within => |v| {
            small.* = .{ v.big, v.little };
            return small;
        },
        .relation => |v| {
            small.* = .{ v.source, v.reference };
            return small;
        },
        else => return &.{},
    }
}
