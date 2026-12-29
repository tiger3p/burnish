//! Pure relation condition DAG normalization.
const std = @import("std");
const raw = @import("../../protocol/search/relations.zig");

/// Borrow stage definitions; own normalized conditions/slots in the caller's
/// plan storage. Scratch is released before returning. Input is scope-validated.
pub fn normalize(storage: std.mem.Allocator, scratch: std.mem.Allocator, plan: raw.Plan) !raw.Plan {
    const mapping = try scratch.alloc(u32, plan.conditions.len);
    defer scratch.free(mapping);
    var nodes: std.ArrayList(raw.Condition) = .empty;
    defer nodes.deinit(scratch);
    var intern: std.AutoHashMapUnmanaged(raw.Condition, u32) = .empty;
    defer intern.deinit(scratch);
    for (plan.conditions, 0..) |input, i| {
        var term = input;
        var alias: ?u32 = null;
        switch (input) {
            .all => {},
            .exists => |e| {
                const child = if (e.where) |w| mapping[w] else null;
                term = .{ .exists = .{ .stage = e.stage, .where = if (child != null and nodes.items[child.?] == .all) null else child } };
            },
            .not => |n| {
                const child = mapping[n];
                if (nodes.items[child] == .not) alias = nodes.items[child].not else term = .{ .not = child };
            },
            .conjunction, .disjunction => |pair| {
                const left = mapping[pair.left];
                const right = mapping[pair.right];
                const conjunction = input == .conjunction;
                if (left == right) {
                    alias = left;
                } else if (constant(nodes.items, left)) |value| {
                    alias = if (value == conjunction) right else left;
                } else if (constant(nodes.items, right)) |value| {
                    alias = if (value == conjunction) left else right;
                } else {
                    const ordered = raw.Pair{ .left = @min(left, right), .right = @max(left, right) };
                    term = if (conjunction) .{ .conjunction = ordered } else .{ .disjunction = ordered };
                }
            },
        }
        if (alias) |n| {
            mapping[i] = n;
        } else {
            const entry = try intern.getOrPut(scratch, term);
            if (!entry.found_existing) {
                entry.value_ptr.* = @intCast(nodes.items.len);
                try nodes.append(scratch, term);
            }
            mapping[i] = entry.value_ptr.*;
        }
    }
    const conditions = try storage.dupe(raw.Condition, nodes.items);
    errdefer storage.free(conditions);
    const slots = try storage.dupe(raw.Slot, plan.slots);
    for (slots) |*slot| if (slot.where) |node| {
        slot.where = mapping[node];
    };
    return .{ .stages = plan.stages, .conditions = conditions, .slots = slots, .root = if (plan.root) |node| mapping[node] else null };
}
fn constant(nodes: []const raw.Condition, node: u32) ?bool {
    return switch (nodes[node]) {
        .all => true,
        .not => |child| if (nodes[child] == .all) false else null,
        else => null,
    };
}

test "relation normalization preserves scoped Boolean truth and slot references" {
    const a = std.testing.allocator;
    const plan = raw.Plan{ .stages = &.{.{ .field = "edge", .target_kind = "B" }}, .conditions = &.{
        .all,
        .{ .not = 0 },
        .{ .exists = .{ .stage = 0 } },
        .{ .exists = .{ .stage = 0, .where = 0 } },
        .{ .conjunction = .{ .left = 2, .right = 3 } },
        .{ .disjunction = .{ .left = 4, .right = 1 } },
        .{ .not = 5 },
        .{ .not = 6 },
    }, .root = 7, .slots = &.{.{ .stage = 0, .kind = .integer, .reducer = .count_targets, .where = 0 }} };
    try plan.validate(a);
    const result = try normalize(a, a, plan);
    defer a.free(result.conditions);
    defer a.free(result.slots);
    try result.validate(a);
    try std.testing.expectEqualDeep(raw.Condition{ .exists = .{ .stage = 0 } }, result.conditions[result.root.?]);
    try std.testing.expect(result.conditions[result.slots[0].where.?] == .all);
    // Source ownership and references are unchanged by normalization.
    try std.testing.expectEqual(@as(?u32, 7), plan.root);
}
