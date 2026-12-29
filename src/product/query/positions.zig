//! Resolves the public position DAG without inventing a second position engine.
//! Statistics walk each (node, field) once; shared masks retain their own corpus.
const std = @import("std");
const raw = @import("../../protocol/search/positions.zig");
const spans = @import("wimble_kernel").query.spans;
const model = @import("wimble_kernel").query.model;
const execution = @import("wimble_kernel").runtime.execution;
const Schema = @import("../source/schema.zig").Schema;
const A = std.mem.Allocator;
fn field(schema: *const Schema, name: []const u8) !?u16 {
    const id = schema.native.borrow().fieldByName(name) orelse return null;
    if (id >= schema.user_fields) return error.UnknownField;
    const def = schema.native.borrow().field(id);
    if (!def.isLexical() or !def.positions) return error.FieldTypeMismatch;
    return id;
}
fn children(a: A, nodes: []const spans.Source, refs: []const u32) ![]const spans.Source {
    try execution.charge(refs.len);
    const out = try a.alloc(spans.Source, refs.len);
    for (refs, out) |ref, *v| v.* = nodes[ref];
    return out;
}
pub fn lower(a: A, schema: *const Schema, q: raw.Query) !model.Node {
    const fid = try field(schema, q.field) orelse return .match_none;
    const used = try a.alloc(bool, q.nodes.len);
    @memset(used, false);
    used[q.root] = true;
    var n = q.nodes.len;
    while (n != 0) {
        n -= 1;
        if (!used[n]) continue;
        var small: [2]u32 = undefined;
        for (raw.children(q.nodes[n], &small)) |ref| used[ref] = true;
    }
    const nodes = try a.alloc(spans.Source, q.nodes.len);
    for (q.nodes, used, nodes) |v, needed, *out| {
        try execution.charge(1);
        out.* = if (!needed) .none else switch (v) {
            .term => |t| .{ .term = t },
            .none => .none,
            .or_sources => |refs| .{ .or_sources = try children(a, nodes, refs) },
            .phrase => |refs| .{ .phrase = try children(a, nodes, refs) },
            .near => |x| .{ .near = .{ .sources = try children(a, nodes, x.sources), .slop = x.slop, .ordered = x.ordered } },
            .repeating => |x| .{ .repeating = .{ .source = &nodes[x.source], .count = x.count } },
            .filter => |x| .{ .filter = .{ .source = &nodes[x.source], .max_gaps = x.max_gaps, .max_width = x.max_width } },
            .position_range => |x| .{ .position_range = .{ .source = &nodes[x.source], .start = x.start, .end = x.end } },
            .excluding => |x| .{ .excluding = .{ .include = &nodes[x.include], .exclude = &nodes[x.exclude], .pre = x.pre, .post = x.post } },
            .containing => |x| .{ .containing = .{ .big = &nodes[x.big], .little = &nodes[x.little] } },
            .within => |x| .{ .within = .{ .big = &nodes[x.big], .little = &nodes[x.little] } },
            .relation => |x| .{ .relation = .{ .source = &nodes[x.source], .reference = &nodes[x.reference], .kind = switch (x.kind) {
                inline else => |k| @field(spans.RelationKind, @tagName(k)),
            } } },
            .positioned => |x| .{ .positioned = .{ .terms = x.terms, .positions = x.positions } },
            .field_mask => |x| if (try field(schema, x.field)) |id| .{ .field_mask = .{ .field = id, .source = &nodes[x.source] } } else .none,
            .extend => |x| .{ .extend = .{ .source = &nodes[x.source], .before = x.before, .after = x.after } },
            // `.analyzed`, `.at_least`, `.pattern` are lowered prior to native lowering.
            .analyzed, .at_least, .pattern => return error.InvalidQueryGraph,
        };
    }
    return switch (q.scoring) {
        .span => .{ .span = .{ .field = fid, .source = nodes[q.root] } },
        .interval => |v| .{ .interval = .{ .field = fid, .source = nodes[q.root], .pivot = v.pivot, .exponent = v.exponent } },
    };
}
