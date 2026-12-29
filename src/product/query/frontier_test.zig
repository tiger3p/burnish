const std = @import("std");
const raw = @import("../../protocol/search/relations.zig");
const impl = @import("frontier.zig");
const inc: [32]u8 = @splat(1);
test "relation frontier resolves verified incoming targets with shared paths and deduplication" {
    const a = std.testing.allocator;
    const stage = raw.Stage{ .field = "owners", .direction = .incoming, .target_kind = "menu" };
    const plan = raw.Plan{ .stages = &.{stage}, .conditions = &.{.{ .exists = .{ .stage = 0 } }}, .root = 0, .slots = &.{
        .{ .stage = 0, .kind = .integer, .reducer = .count_targets },
        .{ .stage = 0, .kind = .integer, .reducer = .count_targets, .population = .paths },
    } };
    try plan.validate(a);
    var f = try impl.Frontier.create(a, plan, &.{ .{ .kind = "shop", .key = "A" }, .{ .kind = "shop", .key = "B" }, .{ .kind = "shop", .key = "C" } });
    defer f.deinit();
    var sources = Rows{ .a = a };
    defer sources.deinit();
    // Shared target, duplicate paths, reverse arrival order and an empty root.
    try sources.put("shop", .{ .key = "A", .incarnation = &inc, .matched = true, .edges = &.{ .{ .kind = "menu", .key = "Y" }, .{ .kind = "menu", .key = "X" }, .{ .kind = "menu", .key = "X" } } });
    try sources.put("shop", .{ .key = "B", .incarnation = &inc, .matched = true, .edges = &.{.{ .kind = "menu", .key = "X" }} });
    try sources.put("shop", .{ .key = "C", .incarnation = &inc, .matched = true });
    try expandRows(&f, 0, &sources);
    try resolveAllPendingPresent(&f, 0);
    try std.testing.expectEqualStrings("X", f.stages[0].keys[0].key);
    const mask = try f.eligibility(f.arena());
    try std.testing.expectEqualSlices(bool, &.{ true, true, false }, mask);
    const columns = try f.columns(f.arena());
    try std.testing.expectEqual(@as(i128, 2), columns[0].values[0].?.signed);
    try std.testing.expectEqual(@as(i128, 3), columns[1].values[0].?.signed);
    try std.testing.expectEqual(@as(i128, 1), columns[1].values[1].?.signed);
}

test "relation frontier preserves same ancestor correlation distinct targets paths and finite self hops" {
    const a = std.testing.allocator;
    const plan = raw.Plan{
        .stages = &.{
            .{ .field = "shops", .target_kind = "shop", .values = .{ .fields = &.{.{ .name = "price", .kind = .u64 }}, .projection = &.{.{ .field = 0 }} } },
            .{ .input = 0, .field = "brand", .target_kind = "brand" },
            .{ .input = 0, .field = "tag", .target_kind = "tag" },
            .{ .input = 1, .field = "self", .target_kind = "brand" },
        },
        .conditions = &.{ .{ .exists = .{ .stage = 1 } }, .{ .exists = .{ .stage = 2 } }, .{ .conjunction = .{ .left = 0, .right = 1 } }, .{ .exists = .{ .stage = 0, .where = 2 } } },
        .root = 3,
        .slots = &.{ .{ .stage = 0, .projection = 0, .kind = .u64, .reducer = .avg }, .{ .stage = 3, .kind = .u64, .reducer = .count_targets }, .{ .stage = 3, .kind = .u64, .reducer = .count_targets, .population = .paths } },
    };
    try plan.validate(a);
    for ([_]bool{ false, true }) |both_shops_have_brand| {
        var f = try impl.Frontier.create(a, plan, &.{ .{ .kind = "menu", .key = "M" }, .{ .kind = "menu", .key = "N" } });
        defer f.deinit();
        const arena = f.arena();
        var sources = Rows{ .a = arena };
        try sources.put("menu", .{ .key = "M", .incarnation = &inc, .matched = true, .edges = &.{ .{ .kind = "shop", .key = "A" }, .{ .kind = "shop", .key = "B" } } });
        try sources.put("menu", .{ .key = "N", .incarnation = &inc, .matched = true, .edges = &.{.{ .kind = "shop", .key = "B" }} });
        try expandRows(&f, 0, &sources);
        var shops = Rows{ .a = arena };
        try shops.put("shop", .{ .key = "A", .incarnation = &inc, .matched = true, .values = &.{.{ .unsigned = 10 }} });
        try shops.put("shop", .{ .key = "B", .incarnation = &inc, .matched = true, .values = &.{.{ .unsigned = 30 }} });
        try resolveRows(&f, 0, &shops);
        var brands = Rows{ .a = arena };
        try brands.put("shop", .{ .key = "A", .incarnation = &inc, .matched = true, .edges = &.{.{ .kind = "brand", .key = "X" }} });
        try brands.put("shop", .{ .key = "B", .incarnation = &inc, .matched = true, .edges = if (both_shops_have_brand) &.{.{ .kind = "brand", .key = "X" }} else &.{} });
        try expandRows(&f, 1, &brands);
        var target = Rows{ .a = arena };
        try target.put("brand", .{ .key = "X", .incarnation = &inc, .matched = true });
        try resolveRows(&f, 1, &target);
        var tags = Rows{ .a = arena };
        try tags.put("shop", .{ .key = "A", .incarnation = &inc, .matched = true });
        try tags.put("shop", .{ .key = "B", .incarnation = &inc, .matched = true, .edges = &.{.{ .kind = "tag", .key = "T" }} });
        try expandRows(&f, 2, &tags);
        var tag = Rows{ .a = arena };
        try tag.put("tag", .{ .key = "T", .incarnation = &inc, .matched = true });
        try resolveRows(&f, 2, &tag);
        var self = Rows{ .a = arena };
        try self.put("brand", .{ .key = "X", .incarnation = &inc, .matched = true, .edges = &.{.{ .kind = "brand", .key = "X" }} });
        try expandRows(&f, 3, &self);
        const keys = try f.pendingKeys(arena);
        try std.testing.expectEqual(@as(usize, 1), keys.len);
        try resolveRows(&f, 3, &target);
        const eligible = try f.eligibility(arena);
        try std.testing.expectEqual(both_shops_have_brand, eligible[0]);
        try std.testing.expectEqual(both_shops_have_brand, eligible[1]);
        const columns = try f.columns(arena);
        try std.testing.expectEqual(@as(f128, 20), columns[0].values[0].?.real);
        try std.testing.expectEqual(@as(f128, 30), columns[0].values[1].?.real);
        try std.testing.expectEqual(@as(i128, @intFromBool(both_shops_have_brand)), columns[2].values[1].?.signed);
        try std.testing.expectEqual(@as(i128, 1), columns[1].values[0].?.signed);
        try std.testing.expectEqual(@as(i128, if (both_shops_have_brand) 2 else 1), columns[2].values[0].?.signed);
    }
}

test "relation frontier bounds converging self paths while retaining path multiplicity" {
    try convergingPaths(4);
    try convergingPaths(12);
}

fn convergingPaths(depth: usize) !void {
    const envs = @import("../../runtime/environment.zig");
    const Budget = @import("../../runtime/budget.zig").Budget;
    const parent = try envs.Environment.create(std.testing.allocator, std.testing.io, null);
    defer parent.destroy() catch unreachable;
    const quota = try Budget.createObservedEnvironment(parent, 8 << 20, true);
    defer quota.destroy() catch unreachable;
    var stages: [12]raw.Stage = undefined;
    var conditions: [12]raw.Condition = undefined;
    for (stages[0..depth], conditions[0..depth], 0..) |*stage, *condition, i| {
        stage.* = .{ .input = if (i == 0) null else @intCast(i - 1), .field = "next", .target_kind = "K" };
        condition.* = .{ .exists = .{ .stage = @intCast(depth - i - 1), .where = if (i == 0) null else @intCast(i - 1) } };
    }
    const plan = raw.Plan{
        .stages = stages[0..depth],
        .conditions = conditions[0..depth],
        .root = @intCast(depth - 1),
        .slots = &.{ .{ .stage = @intCast(depth - 1), .kind = .u64, .reducer = .count_targets }, .{ .stage = @intCast(depth - 1), .kind = .u64, .reducer = .count_targets, .population = .paths } },
    };
    try plan.validate(std.testing.allocator);
    var graph = try impl.Frontier.create(quota.allocator, plan, &.{.{ .kind = "K", .key = "root" }});
    defer graph.deinit();
    var labels: [64][1]u8 = undefined;
    var keys: [64]@import("../source/identity.zig").EntityKey = undefined;
    for (&labels, &keys, 0..) |*label, *key, i| {
        label[0] = @intCast(i);
        key.* = .{ .kind = "K", .key = label };
    }
    for (0..depth) |stage| {
        var scratch = std.heap.ArenaAllocator.init(quota.allocator);
        defer scratch.deinit();
        var sources = Rows{ .a = scratch.allocator() };
        if (stage == 0) try sources.put("K", .{ .key = "root", .incarnation = &inc, .matched = true, .edges = &keys }) else for (keys) |key| try sources.put("K", .{ .key = key.key, .incarnation = &inc, .matched = true, .edges = &keys });
        try expandRows(&graph, stage, &sources);
        var targets = Rows{ .a = scratch.allocator() };
        for (keys) |key| try targets.put("K", .{ .key = key.key, .incarnation = &inc, .matched = true });
        try resolveRows(&graph, stage, &targets);
    }
    var edge_count: usize = 0;
    for (graph.stages) |stage| edge_count += stage.edges.items.len;
    try std.testing.expectEqual(@as(usize, 64 + (depth - 1) * 64 * 64), edge_count);
    var result_memory = std.heap.ArenaAllocator.init(quota.allocator);
    defer result_memory.deinit();
    const eligible = try graph.eligibility(result_memory.allocator());
    try std.testing.expect(eligible[0]);
    const columns = try graph.columns(result_memory.allocator());
    try std.testing.expectEqual(@as(i128, 64), columns[0].values[0].?.signed);
    try std.testing.expectEqual(@as(i128, 1) << @as(u7, @intCast(depth * 6)), columns[1].values[0].?.signed);
}

test "relation frontier releases an unpublished edge buffer on quota failure" {
    const envs = @import("../../runtime/environment.zig");
    const Budget = @import("../../runtime/budget.zig").Budget;
    const parent = try envs.Environment.create(std.testing.allocator, std.testing.io, null);
    defer parent.destroy() catch unreachable;
    const quota = try Budget.createEnvironment(parent, 32 << 10);
    defer quota.destroy() catch unreachable;
    var graph = try impl.Frontier.create(quota.allocator, .{ .stages = &.{.{ .field = "next", .target_kind = "K" }} }, &.{.{ .kind = "K", .key = "root" }});
    defer graph.deinit();
    var memory = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer memory.deinit();
    var rows = Rows{ .a = memory.allocator() };
    var edges: [4096]@import("../source/identity.zig").EntityKey = undefined;
    @memset(&edges, .{ .kind = "K", .key = "target" });
    try rows.put("K", .{ .key = "root", .incarnation = &inc, .matched = true, .edges = &edges });
    try std.testing.expectError(error.OutOfMemory, expandRows(&graph, 0, &rows));
}

test "relation frontier streams reversed source pages and retains repeated root paths" {
    const a = std.testing.allocator;
    var f = try impl.Frontier.create(a, .{ .stages = &.{.{ .field = "ref", .direction = .incoming, .target_kind = "T" }}, .conditions = &.{.{ .exists = .{ .stage = 0 } }}, .root = 0 }, &.{ .{ .kind = "S", .key = "a" }, .{ .kind = "S", .key = "b" }, .{ .kind = "S", .key = "a" } });
    defer f.deinit();
    {
        var expansion = try impl.Expansion.init(&f, 0);
        defer expansion.deinit();
        try expansion.append("S", .{ .key = "b", .incarnation = &inc, .matched = true, .edges = &.{.{ .kind = "T", .key = "y" }} });
        try expansion.append("S", .{ .key = "a", .incarnation = &inc, .matched = true, .edges = &.{.{ .kind = "T", .key = "x" }} });
        try expansion.append("S", .{ .key = "a", .incarnation = &inc, .matched = true, .edges = &.{.{ .kind = "T", .key = "z" }} });
    }
    try resolveAllPendingPresent(&f, 0);
    const result = try f.eligibility(a);
    defer a.free(result);
    try std.testing.expectEqualSlices(bool, &.{ true, true, true }, result);
    try std.testing.expectEqual(@as(usize, 5), f.stages[0].edges.items.len);
}

fn resolveAllPendingPresent(frontier: *impl.Frontier, stage: usize) !void {
    const a = frontier.arena();
    const keys = try frontier.pendingKeys(a);
    var selected = try impl.Selection.init(a, keys.len);
    defer selected.deinit();
    for (keys, 0..) |key, i| try selected.capture(a, i, .{ .key = key.key, .incarnation = &inc, .matched = true });
    try frontier.resolve(stage, &selected);
}

fn resolveRows(frontier: *impl.Frontier, stage: usize, input: *const Rows) !void {
    const a = frontier.arena();
    const keys = try frontier.pendingKeys(a);
    var selected = try impl.Selection.init(a, keys.len);
    defer selected.deinit();
    for (keys, 0..) |key, i| try selected.capture(a, i, try input.get(key));
    try frontier.resolve(stage, &selected);
}

test "relation shared downstream conditions retain root correlation within bounded work" {
    const a = std.testing.allocator;
    var memory = std.heap.ArenaAllocator.init(a);
    defer memory.deinit();
    const heap = memory.allocator();
    const roots = try heap.alloc(Key, 40);
    const middle = try heap.alloc(Key, 100);
    const leaves = try heap.alloc(Key, 20);
    for (roots, 0..) |*key, i| key.* = .{ .kind = "A", .key = try std.fmt.allocPrint(heap, "a{d}", .{i}) };
    for (middle, 0..) |*key, i| key.* = .{ .kind = "B", .key = try std.fmt.allocPrint(heap, "b{d}", .{i}) };
    for (leaves, 0..) |*key, i| key.* = .{ .kind = "C", .key = try std.fmt.allocPrint(heap, "c{d}", .{i}) };
    const plan = raw.Plan{ .stages = &.{
        .{ .field = "ab", .direction = .incoming, .target_kind = "B" },
        .{ .input = 0, .field = "bc", .direction = .incoming, .target_kind = "C" },
        .{ .input = 1, .field = "cd", .direction = .incoming, .target_kind = "D" },
    }, .conditions = &.{
        .{ .exists = .{ .stage = 2 } },
        .{ .exists = .{ .stage = 1, .where = 0 } },
        .{ .exists = .{ .stage = 0, .where = 1 } },
    }, .root = 2 };
    try plan.validate(a);
    var frontier = try impl.Frontier.create(a, plan, roots);
    defer frontier.deinit();
    for (0..3) |stage| {
        var sources = Rows{ .a = a };
        defer sources.deinit();
        const keys = switch (stage) {
            0 => roots,
            1 => middle,
            else => leaves,
        };
        const edges: []const Key = switch (stage) {
            0 => middle,
            1 => leaves,
            else => &.{},
        };
        for (keys) |key| try sources.put(key.kind, .{ .key = key.key, .incarnation = &inc, .matched = true, .edges = edges });
        try expandRows(&frontier, stage, &sources);
        try resolveAllPendingPresent(&frontier, stage);
    }
    var scope = @import("wimble_kernel").runtime.execution.Scope{ .cancelled = null, .max_work = 6500 };
    scope.enterWithParent(null);
    defer scope.leave();
    const eligible = try frontier.eligibility(heap);
    for (eligible) |matched| try std.testing.expect(!matched);
    try std.testing.expect(frontier.condition_results.count() == 3);
}

const A = std.mem.Allocator;
const Key = @import("../source/identity.zig").EntityKey;
const lookup = @import("lookup.zig");
const Hash = impl.Hash;
const execution = @import("wimble_kernel").runtime.execution;
const Rows = struct {
    a: A,
    entries: std.HashMapUnmanaged(Key, lookup.Row, Hash, 80) = .empty,
    /// Row backing is owned by the caller's lookup-phase arena and survives
    /// this table. Frontier copies only the state needed after that phase.
    pub fn put(self: *Rows, kind: []const u8, row: lookup.Row) !void {
        try execution.charge(1 + row.key.len + row.edges.len + row.values.len);
        if (row.incarnation) |token| if (token.len != 32) return error.InvalidReadResult;
        if (row.incarnation == null and (row.matched or row.values.len != 0 or row.edges.len != 0)) return error.InvalidReadResult;
        const entry = try self.entries.getOrPut(self.a, .{ .kind = kind, .key = row.key });
        if (entry.found_existing) return error.DuplicateLookupResult;
        entry.value_ptr.* = row;
    }
    pub fn deinit(self: *Rows) void {
        self.entries.deinit(self.a);
        self.* = undefined;
    }
    pub fn get(self: *const Rows, key: Key) !lookup.Row {
        return self.entries.get(key) orelse error.IncompleteLookup;
    }
};

fn expandRows(frontier: *impl.Frontier, stage: usize, sources: *const Rows) !void {
    var expansion = try impl.Expansion.init(frontier, stage);
    defer expansion.deinit();
    var seen: std.HashMapUnmanaged(Key, void, Hash, 80) = .empty;
    defer seen.deinit(frontier.allocator);
    const inputs = if (frontier.plan.stages[stage].input) |parent| frontier.stages[parent].keys else frontier.roots;
    for (inputs) |key| {
        if ((try seen.getOrPut(frontier.allocator, key)).found_existing) continue;
        try expansion.append(key.kind, try sources.get(key));
    }
}

test "relation condition columns preserve complement union and intersection domains" {
    const a = std.testing.allocator;
    const plan = raw.Plan{ .stages = &.{.{ .field = "owner", .direction = .incoming, .target_kind = "B" }}, .conditions = &.{
        .{ .exists = .{ .stage = 0 } },
        .{ .not = 0 },
        .{ .disjunction = .{ .left = 0, .right = 1 } },
        .{ .conjunction = .{ .left = 0, .right = 1 } },
    }, .root = 0 };
    try plan.validate(a);
    var f = try impl.Frontier.create(a, plan, &.{ .{ .kind = "A", .key = "present" }, .{ .kind = "A", .key = "empty" } });
    defer f.deinit();
    {
        var expansion = try impl.Expansion.init(&f, 0);
        defer expansion.deinit();
        try expansion.append("A", .{ .key = "present", .incarnation = &inc, .matched = true, .edges = &.{.{ .kind = "B", .key = "one" }} });
        try expansion.append("A", .{ .key = "empty", .incarnation = &inc, .matched = true });
    }
    try resolveAllPendingPresent(&f, 0);
    const expected = [_][2]bool{ .{ true, false }, .{ false, true }, .{ true, true }, .{ false, false } };
    for (expected, 0..) |want, node| {
        f.plan.root = @intCast(node);
        const actual = try f.eligibility(a);
        defer a.free(actual);
        try std.testing.expectEqualSlices(bool, &want, actual);
    }
}

test "relation selective child propagates only its parent adjacency" {
    const a = std.testing.allocator;
    var memory = std.heap.ArenaAllocator.init(a);
    defer memory.deinit();
    const heap = memory.allocator();
    const roots = try heap.alloc(Key, 100);
    const middle = try heap.alloc(Key, 100);
    for (roots, 0..) |*key, i| key.* = .{ .kind = "A", .key = try std.fmt.allocPrint(heap, "a{d:0>3}", .{i}) };
    for (middle, 0..) |*key, i| key.* = .{ .kind = "B", .key = try std.fmt.allocPrint(heap, "b{d:0>3}", .{i}) };
    const plan = raw.Plan{ .stages = &.{
        .{ .field = "ab", .target_kind = "B" },
        .{ .input = 0, .field = "bc", .target_kind = "C" },
    }, .conditions = &.{ .{ .exists = .{ .stage = 1 } }, .{ .exists = .{ .stage = 0, .where = 0 } } }, .root = 1 };
    try plan.validate(a);
    var f = try impl.Frontier.create(a, plan, roots);
    defer f.deinit();
    var sources = Rows{ .a = heap };
    for (roots, 0..) |key, i| try sources.put("A", .{ .key = key.key, .incarnation = &inc, .matched = true, .edges = if (i == 0) &.{} else middle });
    try expandRows(&f, 0, &sources);
    var targets = Rows{ .a = heap };
    for (middle) |key| try targets.put("B", .{ .key = key.key, .incarnation = &inc, .matched = true });
    try resolveRows(&f, 0, &targets);
    var children = Rows{ .a = heap };
    for (middle, 0..) |key, i| try children.put("B", .{ .key = key.key, .incarnation = &inc, .matched = true, .edges = &.{.{ .kind = "C", .key = if (i == 99) "selected" else "rejected" }} });
    try expandRows(&f, 1, &children);
    var leaves = Rows{ .a = heap };
    try leaves.put("C", .{ .key = "selected", .incarnation = &inc, .matched = true });
    try leaves.put("C", .{ .key = "rejected", .incarnation = &inc, .matched = false });
    try resolveRows(&f, 1, &leaves);
    var scope = @import("wimble_kernel").runtime.execution.Scope{ .cancelled = null, .max_work = 500 };
    scope.enterWithParent(null);
    defer scope.leave();
    const eligible = try f.eligibility(heap);
    try std.testing.expect(!eligible[0]);
    for (eligible[1..]) |value| try std.testing.expect(value);
}
