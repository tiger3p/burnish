//! Finite logical relation DAG. Scoped EXISTS keeps the same target/path
//! correlation explicit; stage count is bounded by request resources, not hops.
const std = @import("std");
const v = @import("values.zig");
const qmod = @import("query.zig");
pub const Direction = enum(u8) { outgoing = 1, incoming = 2 };
pub const max_polymorphic_targets: usize = 32;
pub const Stage = struct {
    input: ?u32 = null,
    field: []const u8,
    direction: Direction = .outgoing,
    /// Single target kind, or empty `""` when `target_kinds` is used (or both empty = schema/polymorphic).
    target_kind: []const u8 = "",
    query: ?qmod.Plan = null,
    values: v.Plan = .{},
    /// Optional explicit multi-target polymorphic list (only valid when `target_kind.len == 0`).
    target_kinds: []const []const u8 = &.{},

    pub fn isPolymorphic(self: Stage) bool {
        return self.target_kind.len == 0;
    }
};
pub const Pair = struct { left: u32, right: u32 };
pub const Condition = union(enum(u8)) {
    all = 1,
    exists: struct { stage: u32, where: ?u32 = null } = 2,
    conjunction: Pair = 3,
    disjunction: Pair = 4,
    not: u32 = 5,
};
pub const Reducer = enum(u8) { count_targets = 1, count_values = 2, min = 3, max = 4, sum = 5, avg = 6 };
pub const Slot = struct { stage: u32, projection: u32 = 0, kind: v.Kind, reducer: Reducer, population: enum(u8) { targets = 1, paths = 2 } = .targets, where: ?u32 = null };
pub const Plan = struct {
    stages: []const Stage = &.{},
    conditions: []const Condition = &.{},
    root: ?u32 = null,
    slots: []const Slot = &.{},
    pub fn empty(self: Plan) bool {
        return self.stages.len == 0 and self.conditions.len == 0 and self.root == null and self.slots.len == 0;
    }
    pub fn validateStages(self: Plan) !void {
        for (self.stages, 0..) |stage, i| {
            if (stage.query) |query| {
                try qmod.validate(query);
                try qmod.rejectExternalPlanNodes(query, false);
            }
            if (stage.input) |n| if (n >= i) return error.InvalidRelationPlan;
            if (stage.field.len == 0 or !std.unicode.utf8ValidateSlice(stage.field) or !std.unicode.utf8ValidateSlice(stage.target_kind)) return error.InvalidRelationPlan;
            if (stage.target_kind.len != 0 and stage.target_kinds.len != 0) return error.InvalidRelationPlan;
            if (stage.target_kinds.len > max_polymorphic_targets) return error.InvalidRelationPlan;
            for (stage.target_kinds, 0..) |tk, ti| {
                if (tk.len == 0 or !std.unicode.utf8ValidateSlice(tk)) return error.InvalidRelationPlan;
                for (stage.target_kinds[0..ti]) |prev| if (std.mem.eql(u8, prev, tk)) return error.InvalidRelationPlan;
            }
            if (stage.values.scoring != null or stage.values.order.len != 0 or stage.values.aggregates.len != 0 or stage.values.collapse != null or stage.values.suggests.len != 0 or stage.values.usesSlots()) return error.InvalidRelationPlan;
            try stage.values.validate();
        }
    }
    pub fn validate(self: Plan, a: std.mem.Allocator) !void {
        try self.validateStages();
        for (self.conditions, 0..) |node, i| switch (node) {
            .all => {},
            .exists => |e| {
                if (e.stage >= self.stages.len) return error.InvalidRelationPlan;
                if (e.where) |w| if (w >= i) return error.InvalidRelationPlan;
            },
            .conjunction, .disjunction => |b| if (b.left >= i or b.right >= i) return error.InvalidRelationPlan,
            .not => |n| if (n >= i) return error.InvalidRelationPlan,
        };
        if (self.root) |n| try self.validateScope(a, n, null);
        for (self.slots) |slot| {
            if (slot.stage >= self.stages.len) return error.InvalidRelationPlan;
            if (slot.reducer != .count_targets and slot.projection >= self.stages[slot.stage].values.projection.len) return error.InvalidRelationPlan;
            if (slot.where) |n| try self.validateScope(a, n, slot.stage);
            if ((slot.reducer == .sum or slot.reducer == .avg) and slot.kind != .auto and !numeric(slot.kind)) return error.InvalidRelationPlan;
        }
    }
    /// Verify every condition reachable from `node` obeys stage parent-scope rules starting at `stage` (`null` = root).
    pub fn validateScope(self: Plan, a: std.mem.Allocator, node: u32, stage: ?u32) !void {
        const Item = struct { node: u32, stage: ?u32 };
        var pending: std.ArrayList(Item) = .empty;
        defer pending.deinit(a);
        var seen: std.AutoHashMapUnmanaged(Item, void) = .empty;
        defer seen.deinit(a);
        try pending.append(a, .{ .node = node, .stage = stage });
        while (pending.pop()) |item| {
            if (item.node >= self.conditions.len) return error.InvalidRelationPlan;
            if ((try seen.getOrPut(a, item)).found_existing) continue;
            switch (self.conditions[item.node]) {
                .all => {},
                .exists => |e| {
                    if (e.stage >= self.stages.len) return error.InvalidRelationPlan;
                    if (self.stages[e.stage].input != item.stage) return error.InvalidRelationScope;
                    if (e.where) |w| try pending.append(a, .{ .node = w, .stage = e.stage });
                },
                .conjunction, .disjunction => |b| {
                    try pending.append(a, .{ .node = b.left, .stage = item.stage });
                    try pending.append(a, .{ .node = b.right, .stage = item.stage });
                },
                .not => |n| try pending.append(a, .{ .node = n, .stage = item.stage }),
            }
        }
    }
    /// Validate every `QueryNode.relation_ref` inside `plan` against root scope (`null`).
    /// When `scratch` is null, enforces condition index bounds without heap allocation.
    pub fn validatePlanRelationRefs(self: Plan, scratch: ?std.mem.Allocator, plan: qmod.Plan) !void {
        for (plan.nodes) |n| {
            if (n != .relation_ref) continue;
            if (scratch) |a| {
                try self.validateScope(a, n.relation_ref, null);
            } else if (n.relation_ref >= self.conditions.len) {
                return error.InvalidRelationPlan;
            }
        }
    }
    pub fn validateQueryRelationRefs(self: Plan, scratch: ?std.mem.Allocator, q: qmod.Query) !void {
        if (q == .plan) try self.validatePlanRelationRefs(scratch, q.plan);
    }
};
pub fn numeric(kind: v.Kind) bool {
    return switch (kind) {
        .u64, .i64, .date, .boolean, .integer, .f32, .f64, .real => true,
        else => false,
    };
}
pub fn outputKind(slot: Slot) v.Kind {
    return switch (slot.reducer) {
        .count_targets, .count_values => .integer,
        .sum => if (slot.kind == .f32 or slot.kind == .f64 or slot.kind == .real) .real else .integer,
        .avg => .real,
        .min, .max => slot.kind,
    };
}
