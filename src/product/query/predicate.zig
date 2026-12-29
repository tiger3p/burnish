//! Schema binding of logical predicates. Returned nodes and term requirements
//! belong to the query job arena; field names never become native addresses.
const std = @import("std");
const logical = @import("../../protocol/search/query.zig");
const model = @import("wimble_kernel").query.model;
const membership_core = @import("wimble_kernel").query.membership;
const execution = @import("wimble_kernel").runtime.execution;
const Schema = @import("../source/schema.zig").Schema;
const A = std.mem.Allocator;
pub fn lexical(schema: *const Schema, name: []const u8) ?u16 {
    const id = schema.native.borrow().fieldByName(name) orelse return null;
    return if (id < schema.user_fields and schema.native.borrow().field(id).isLexical()) id else null;
}
fn children(a: A, nodes: []const model.Node, refs: []const u32) ![]model.Node {
    try execution.charge(refs.len);
    const out = try a.alloc(model.Node, refs.len);
    for (refs, out) |ref, *node| node.* = nodes[ref];
    return out;
}
pub fn lowerWith(a: A, schema: *const Schema, query: logical.Query, providers: []const @import("similarity.zig").Entry) !model.Query {
    return lowerWithMemberships(a, schema, query, providers, &.{});
}
pub fn lowerWithMemberships(
    a: A,
    schema: *const Schema,
    raw_query: logical.Query,
    providers: []const @import("similarity.zig").Entry,
    memberships: []const ?*const membership_core.PreparedMembership,
) !model.Query {
    const query = try @import("analyzed.zig").lowerQuery(a, schema, raw_query);
    const plan = try logical.normalize(a, query);
    const similarity = try @import("similarity.zig").resolve(providers, plan.similarity);
    const used = try logical.reachable(a, plan);
    const nodes = try a.alloc(model.Node, plan.nodes.len);
    for (plan.nodes, used, nodes) |node, needed, *out| {
        try execution.charge(1);
        out.* = if (!needed) .match_none else switch (node) {
            .match_all => .match_all,
            .match_none => .match_none,
            .term => |v| if (lexical(schema, v.field)) |id| .{ .term = .{ .field = id, .term = v.value } } else .match_none,
            .phrase => |v| if (lexical(schema, v.field)) |id| .{ .phrase = .{ .field = id, .terms = v.terms, .positions = v.positions, .slop = v.slop } } else .match_none,
            .exists => |name| blk: {
                const id = schema.native.borrow().fieldByName(name) orelse break :blk .match_none;
                break :blk if (id < schema.user_fields) .{ .exists = id } else .match_none;
            },
            .boolean => |v| blk: {
                const total_must = v.must.len + v.filter.len;
                try execution.charge(total_must);
                const musts = try a.alloc(model.Node, total_must);
                for (v.must, 0..) |ref, mi| musts[mi] = nodes[ref];
                for (v.filter, 0..) |ref, fi| {
                    // Non-scoring required filter clause: exact 0.0 score contribution.
                    const cs = try a.create(model.Node);
                    cs.* = .{ .constant_score = &nodes[ref] };
                    musts[v.must.len + fi] = .{ .boost = .{ .query = cs, .factor = 0.0 } };
                }
                break :blk .{ .boolean = .{
                    .musts = musts,
                    .shoulds = try children(a, nodes, v.should),
                    .must_nots = try children(a, nodes, v.must_not),
                    .minimum_should_match = v.minimum_should_match,
                } };
            },
            .boost => |v| .{ .boost = .{ .query = &nodes[v.input], .factor = v.factor } },
            .constant_score => |ref| .{ .constant_score = &nodes[ref] },
            .disjunction_max => |v| .{ .disjunction_max = .{ .queries = try children(a, nodes, v.inputs), .tie_breaker = v.tie_breaker } },
            .numeric_range, .ip_range, .point_range, .i64_point_range, .u64_point_range, .geo_box, .geo_distance, .geo_polygons, .geo_shape, .json_path, .json_nested => try @import("filters.zig").lower(a, schema, node),
            .positions => |v| try @import("positions.zig").lower(a, schema, v),
            .expansion => |v| if (try @import("expansion.zig").lower(a, schema, v)) |q| .{ .multi_term = q } else .match_none,
            .blended_terms => |bt| blk: {
                const fid = lexical(schema, bt.field) orelse break :blk .match_none;
                if (bt.terms.len == 0) break :blk .match_none;
                const wt = try a.alloc(model.WeightedTerm, bt.terms.len);
                for (bt.terms, wt) |t, *dst| dst.* = .{ .term = t.term, .boost = t.boost };
                break :blk .{ .blended_terms = .{ .field = fid, .terms = wt } };
            },
            .membership_slot => |slot_id| blk: {
                if (slot_id >= memberships.len) return error.InvalidQueryGraph;
                const mask = memberships[slot_id] orelse break :blk .match_none;
                break :blk .{ .prepared_membership = mask };
            },
            .relation_ref => return error.InvalidQueryGraph,
            .analyzed_match, .analyzed_phrase, .multi_match, .query_string, .terms, .range => unreachable,
        };
    }
    return .{ .root = nodes[plan.root], .similarity = similarity };
}
