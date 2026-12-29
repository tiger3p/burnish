//! A query-owned stage DAG. Shared entities retain parent adjacency and path
//! multiplicity without duplicating every ancestor path.
const std = @import("std");
const A = std.mem.Allocator;
const Key = @import("../source/identity.zig").EntityKey;
const raw = @import("../../protocol/search/relations.zig");
const v = @import("../../protocol/search/values.zig");
const lookup = @import("lookup.zig");
const execution = @import("wimble_kernel").runtime.execution;
const aggregate = @import("wimble_kernel").query.frame.aggregate;
const bridge = @import("value_plan.zig");
const column_wire = @import("slot_columns.zig");
pub const Hash = struct {
    pub fn hash(_: Hash, key: Key) u64 {
        var h = std.hash.Wyhash.init(0);
        std.hash.autoHash(&h, key.kind.len);
        h.update(key.kind);
        h.update(key.key);
        return h.final();
    }
    pub fn eql(_: Hash, l: Key, r: Key) bool {
        return std.mem.eql(u8, l.kind, r.kind) and std.mem.eql(u8, l.key, r.key);
    }
};
pub fn less(_: void, l: Key, r: Key) bool {
    const order = std.mem.order(u8, l.kind, r.kind);
    return if (order == .eq) std.mem.lessThan(u8, l.key, r.key) else order == .lt;
}
fn copy(a: A, key: Key) !Key {
    return .{ .kind = try a.dupe(u8, key.kind), .key = try a.dupe(u8, key.key) };
}
/// Target request ordinals own coverage. A completed row retains only its
/// selection and projected values; identities already belong to the frontier.
pub const Selection = struct {
    const Selected = struct { matched: bool, values: []const ?v.Scalar };
    const Fact = union(enum) { unseen, rejected, matched: []const ?v.Scalar };
    allocator: A,
    facts: []Fact,
    pub fn init(a: A, count: usize) !Selection {
        const facts = try a.alloc(Fact, count);
        @memset(facts, .unseen);
        return .{ .allocator = a, .facts = facts };
    }
    pub fn deinit(self: *Selection) void {
        self.allocator.free(self.facts);
        self.* = undefined;
    }
    /// The receiver has checked the row key against this request ordinal.
    /// The supplied arena owns accepted values through frontier resolution.
    pub fn capture(self: *Selection, storage: A, ordinal: usize, row: lookup.Row) !void {
        try execution.charge(1 + row.values.len);
        if (ordinal >= self.facts.len or self.facts[ordinal] != .unseen) return error.DuplicateLookupResult;
        if (row.edges.len != 0) return error.InvalidReadResult;
        if (row.incarnation) |inc| if (inc.len != 32) return error.InvalidReadResult;
        if (row.incarnation == null and (row.matched or row.values.len != 0)) return error.InvalidReadResult;
        if (!row.matched) {
            self.facts[ordinal] = .rejected;
            return;
        }
        const projected = try storage.alloc(?v.Scalar, row.values.len);
        for (row.values, projected) |value, *out| out.* = if (value) |scalar| try scalar.clone(storage) else null;
        self.facts[ordinal] = .{ .matched = projected };
    }
    fn get(self: *const Selection, ordinal: usize) !Selected {
        if (ordinal >= self.facts.len) return error.IncompleteLookup;
        return switch (self.facts[ordinal]) {
            .unseen => error.IncompleteLookup,
            .rejected => .{ .matched = false, .values = &.{} },
            .matched => |values| .{ .matched = true, .values = values },
        };
    }
};
const Edge = struct { parent: usize, target: usize };
const Stage = struct {
    keys: []const Key = &.{},
    values: []const []const ?v.Scalar = &.{},
    edges: std.ArrayList(Edge) = .empty,
    target_offsets: []const usize = &.{},
    parents_present: []const bool = &.{},
};
pub const Frontier = struct {
    const ConditionKey = struct { node: u32, stage: ?u32 };
    const ConditionResult = struct { values: []bool, matches: usize };
    condition_results: std.AutoHashMapUnmanaged(ConditionKey, ConditionResult) = .empty,
    storage: *std.heap.ArenaAllocator,
    allocator: A,
    plan: raw.Plan,
    roots: []const Key,
    stages: []Stage,
    pending_storage: std.heap.ArenaAllocator,
    pending_keys: std.ArrayList(Key) = .empty,
    pending_edges: std.ArrayList(Edge) = .empty,
    pending_order: []const usize = &.{},
    pub fn create(a: A, plan: raw.Plan, keys: []const Key) !Frontier {
        const storage = try a.create(std.heap.ArenaAllocator);
        errdefer a.destroy(storage);
        storage.* = .init(a);
        errdefer storage.deinit();
        const heap = storage.allocator();
        const roots = try heap.alloc(Key, keys.len);
        for (keys, roots) |key, *out| out.* = try copy(heap, key);
        const stages = try heap.alloc(Stage, plan.stages.len);
        @memset(stages, .{});
        return .{ .storage = storage, .allocator = a, .plan = plan, .roots = roots, .stages = stages, .pending_storage = .init(a) };
    }
    pub fn deinit(self: *Frontier) void {
        self.clearConditions();
        self.condition_results.deinit(self.allocator);
        self.pending_keys.deinit(self.allocator);
        self.pending_edges.deinit(self.allocator);
        for (self.stages) |*stage| stage.edges.deinit(self.allocator);
        self.pending_storage.deinit();
        self.storage.deinit();
        self.allocator.destroy(self.storage);
        self.* = undefined;
    }
    pub fn arena(self: *Frontier) A {
        return self.storage.allocator();
    }
    fn inputs(self: *const Frontier, stage: usize) []const Key {
        return if (self.plan.stages[stage].input) |parent| self.stages[parent].keys else self.roots;
    }
    fn distinct(a: A, input: []const Key) ![]Key {
        var seen: std.HashMapUnmanaged(Key, void, Hash, 80) = .empty;
        defer seen.deinit(a);
        var keys: std.ArrayList(Key) = .empty;
        errdefer keys.deinit(a);
        for (input) |key| {
            try execution.charge(1 + key.kind.len + key.key.len);
            if (!(try seen.getOrPut(a, key)).found_existing) try keys.append(a, key);
        }
        if (keys.items.len != 0) try execution.charge(std.math.mul(usize, keys.items.len, 1 + std.math.log2_int(usize, keys.items.len)) catch return error.QueryTooComplex);
        std.mem.sort(Key, keys.items, {}, less);
        return keys.toOwnedSlice(a);
    }
    fn ordered(self: *Frontier) ![]const usize {
        if (self.pending_order.len == self.pending_keys.items.len) return self.pending_order;
        const count = self.pending_keys.items.len;
        if (count != 0) try execution.charge(std.math.mul(usize, count, 1 + std.math.log2_int(usize, count)) catch return error.QueryTooComplex);
        const order = try self.pending_storage.allocator().alloc(usize, count);
        for (order, 0..) |*value, i| value.* = i;
        std.mem.sort(usize, order, self.pending_keys.items, struct {
            fn before(keys: []const Key, l: usize, r: usize) bool {
                return less({}, keys[l], keys[r]);
            }
        }.before);
        self.pending_order = order;
        return order;
    }
    pub fn inputKeys(self: *const Frontier, a: A, stage: usize) ![]const Key {
        return if (self.plan.stages[stage].input == null) distinct(a, self.roots) else self.inputs(stage);
    }
    pub fn pendingKeys(self: *Frontier, a: A) ![]Key {
        const order = try self.ordered();
        const keys = try a.alloc(Key, order.len);
        for (order, keys) |index, *key| key.* = self.pending_keys.items[index];
        return keys;
    }
    /// Group by accepted target so EXISTS propagates only selected adjacency.
    /// Parent identities and duplicate path edges remain in each bucket.
    fn groupTargets(self: *Frontier, stage: usize, count: usize, mapping: ?[]const usize) !struct { offsets: []const usize, parents: []const bool } {
        const a = self.allocator;
        const starts = try self.arena().alloc(usize, count + 1);
        @memset(starts, 0);
        const parents = try self.arena().alloc(bool, self.inputs(stage).len);
        @memset(parents, false);
        for (self.pending_edges.items) |edge| {
            const target = if (mapping) |indices| indices[edge.target] else edge.target;
            starts[target + 1] += 1;
            parents[edge.parent] = true;
        }
        for (starts[1..], 0..) |*value, i| value.* += starts[i];
        const next = try a.dupe(usize, starts[0 .. starts.len - 1]);
        defer a.free(next);
        for (next, 0..) |*cursor, bucket| while (cursor.* < starts[bucket + 1]) {
            try execution.charge(1);
            const raw_target = self.pending_edges.items[cursor.*].target;
            const target = if (mapping) |indices| indices[raw_target] else raw_target;
            const placed = if (target == bucket) cursor.* else next[target];
            if (target != bucket) std.mem.swap(Edge, &self.pending_edges.items[cursor.*], &self.pending_edges.items[placed]);
            // Each final slot is visited once. When every target survives,
            // canonical remapping needs no separate edge-compaction pass.
            if (mapping) |indices| self.pending_edges.items[placed].target = indices[self.pending_edges.items[placed].target];
            next[target] += 1;
        };
        return .{ .offsets = starts, .parents = parents };
    }
    /// Copies only retained matched keys/values. Lookup rows belong to the
    /// caller's phase storage and may be destroyed as soon as this returns.
    pub fn resolve(self: *Frontier, stage: usize, targets: *const Selection) !void {
        self.clearConditions();
        const a = self.arena();
        const absent = std.math.maxInt(usize);
        const mapping = try self.pending_storage.allocator().alloc(usize, self.pending_keys.items.len);
        const order = try self.ordered();
        var count: usize = 0;
        for (order, 0..) |index, ordinal| {
            const mapped = &mapping[index];
            const row = try targets.get(ordinal);
            mapped.* = if (row.matched) count else absent;
            if (row.matched) count += 1;
        }
        const all_matched = count == self.pending_keys.items.len;
        const keys = try a.alloc(Key, count);
        const values = try a.alloc([]const ?v.Scalar, count);
        for (order, 0..) |index, ordinal| {
            const key = self.pending_keys.items[index];
            const mapped = mapping[index];
            if (mapped == absent) continue;
            const row = try targets.get(ordinal);
            if (row.values.len != self.plan.stages[stage].values.projection.len) return error.InvalidReadResult;
            keys[mapped] = try copy(a, key);
            const owned = try a.alloc(?v.Scalar, row.values.len);
            for (row.values, owned) |value, *out| out.* = if (value) |n| try n.clone(a) else null;
            values[mapped] = owned;
        }
        const offsets = if (all_matched) blk: {
            const grouped = try self.groupTargets(stage, keys.len, mapping);
            self.pending_edges.shrinkAndFree(self.allocator, self.pending_edges.items.len);
            break :blk grouped;
        } else blk: {
            count = 0;
            for (self.pending_edges.items) |edge| {
                try execution.charge(1);
                if (mapping[edge.target] == absent) continue;
                self.pending_edges.items[count] = .{ .parent = edge.parent, .target = mapping[edge.target] };
                count += 1;
            }
            self.pending_edges.shrinkAndFree(self.allocator, count);
            break :blk try self.groupTargets(stage, keys.len, null);
        };
        self.stages[stage] = .{ .keys = keys, .values = values, .edges = self.pending_edges, .target_offsets = offsets.offsets, .parents_present = offsets.parents };
        self.pending_edges = .empty;
        self.pending_keys.deinit(self.allocator);
        self.pending_keys = .empty;
        self.pending_order = &.{};
        _ = self.pending_storage.reset(.free_all);
    }
    fn clearConditions(self: *Frontier) void {
        var values = self.condition_results.valueIterator();
        while (values.next()) |result| self.allocator.free(result.values);
        self.condition_results.clearRetainingCapacity();
    }
    /// Evaluate one scoped predicate over its complete entity domain. The
    /// dependency stack contains condition nodes, never one frame per path.
    /// EXISTS projects accepted child ordinals through the parent adjacency;
    /// AND/OR/NOT combine facts in that same domain, preserving correlation.
    fn condition(self: *Frontier, node: u32, stage: ?u32) ![]const bool {
        const requested = ConditionKey{ .node = node, .stage = stage };
        if (self.condition_results.get(requested)) |result| return result.values;
        var pending: std.ArrayList(ConditionKey) = .empty;
        defer pending.deinit(self.allocator);
        try pending.append(self.allocator, requested);
        while (pending.items.len != 0) {
            const key = pending.items[pending.items.len - 1];
            if (self.condition_results.contains(key)) {
                _ = pending.pop();
                continue;
            }
            const expression = self.plan.conditions[key.node];
            var dependencies: [2]ConditionKey = undefined;
            const count: usize = switch (expression) {
                .all => 0,
                .not => |child| blk: {
                    dependencies[0] = .{ .node = child, .stage = key.stage };
                    break :blk 1;
                },
                .conjunction, .disjunction => |pair| blk: {
                    dependencies[0] = .{ .node = pair.left, .stage = key.stage };
                    dependencies[1] = .{ .node = pair.right, .stage = key.stage };
                    break :blk 2;
                },
                .exists => |exists| blk: {
                    if (self.plan.stages[exists.stage].input != key.stage) return error.InvalidRelationScope;
                    if (exists.where) |child| {
                        dependencies[0] = .{ .node = child, .stage = exists.stage };
                        break :blk 1;
                    }
                    break :blk 0;
                },
            };
            var ready = true;
            for (dependencies[0..count]) |dependency| if (!self.condition_results.contains(dependency)) {
                try pending.append(self.allocator, dependency);
                ready = false;
                break;
            };
            if (!ready) continue;
            const length = if (key.stage) |scope| self.stages[scope].keys.len else self.roots.len;
            const result = try self.allocator.alloc(bool, length);
            errdefer self.allocator.free(result);
            var matches: usize = 0;
            switch (expression) {
                .all => {
                    try execution.charge(length);
                    @memset(result, true);
                    matches = length;
                },
                .not => {
                    const child = self.condition_results.get(dependencies[0]).?.values;
                    for (result, child) |*out, value| {
                        try execution.charge(1);
                        out.* = !value;
                        matches += @intFromBool(out.*);
                    }
                },
                .conjunction, .disjunction => {
                    const left = self.condition_results.get(dependencies[0]).?.values;
                    const right = self.condition_results.get(dependencies[1]).?.values;
                    for (result, left, right) |*out, l, r| {
                        try execution.charge(1);
                        out.* = if (expression == .conjunction) l and r else l or r;
                        matches += @intFromBool(out.*);
                    }
                },
                .exists => |exists| evaluate: {
                    const child = if (count == 1) self.condition_results.get(dependencies[0]).? else null;
                    if (child != null and child.?.matches == 0) {
                        try execution.charge(length);
                        @memset(result, false);
                        break :evaluate;
                    }
                    const links = self.stages[exists.stage];
                    try execution.charge(length);
                    if (child == null or child.?.matches == child.?.values.len) {
                        @memcpy(result, links.parents_present);
                        for (result) |value| matches += @intFromBool(value);
                        break :evaluate;
                    }
                    @memset(result, false);
                    for (child.?.values, 0..) |selected, target| {
                        try execution.charge(1);
                        if (!selected) continue;
                        const begin = links.target_offsets[target];
                        const end = links.target_offsets[target + 1];
                        for (links.edges.items[begin..end]) |edge| {
                            try execution.charge(1);
                            if (!result[edge.parent]) {
                                result[edge.parent] = true;
                                matches += 1;
                            }
                        }
                    }
                },
            }
            try self.condition_results.put(self.allocator, key, .{ .values = result, .matches = matches });
            _ = pending.pop();
        }
        return self.condition_results.get(requested).?.values;
    }
    pub fn eligibility(self: *Frontier, a: A) ![]bool {
        if (self.plan.root) |node| return a.dupe(bool, try self.condition(node, null));
        const out = try a.alloc(bool, self.roots.len);
        @memset(out, true);
        return out;
    }
    const ParentCsr = struct {
        offsets: []usize = &.{},
        targets: []usize = &.{},
        fn build(a: A, parent_count: usize, edges: []const Edge) !ParentCsr {
            const offsets = try a.alloc(usize, parent_count + 1);
            @memset(offsets, 0);
            for (edges) |edge| offsets[edge.parent + 1] += 1;
            for (offsets[1..], 0..) |*off, i| off.* += offsets[i];
            const targets = try a.alloc(usize, edges.len);
            const cursor = try a.dupe(usize, offsets[0..parent_count]);
            defer a.free(cursor);
            for (edges) |edge| {
                const pos = cursor[edge.parent];
                targets[pos] = edge.target;
                cursor[edge.parent] = pos + 1;
            }
            return .{ .offsets = offsets, .targets = targets };
        }
    };
    const SparseWeights = struct {
        counts: []u128,
        touched: std.ArrayList(usize) = .empty,
        fn reset(self: *SparseWeights) void {
            for (self.touched.items) |idx| self.counts[idx] = 0;
            self.touched.clearRetainingCapacity();
        }
        fn add(self: *SparseWeights, a: A, idx: usize, delta: u128) !void {
            if (self.counts[idx] == 0) try self.touched.append(a, idx);
            self.counts[idx] = std.math.add(u128, self.counts[idx], delta) catch return error.NumericOverflow;
        }
    };
    pub fn columns(self: *Frontier, a: A) ![]column_wire.Column {
        const out = try a.alloc(column_wire.Column, self.plan.slots.len);
        if (self.plan.slots.len == 0) return out;
        var csr_arena = std.heap.ArenaAllocator.init(self.allocator);
        defer csr_arena.deinit();
        const csr_a = csr_arena.allocator();
        // Build per-stage parent->target CSR once so per-root weight propagation
        // walks only the subgraph reachable from each root (O(reachable) vs O(R*E)).
        const csrs = try csr_a.alloc(?ParentCsr, self.stages.len);
        @memset(csrs, null);
        var max_keys: usize = 0;
        for (self.stages) |st| max_keys = @max(max_keys, st.keys.len);
        const buf0 = try csr_a.alloc(u128, max_keys);
        const buf1 = try csr_a.alloc(u128, max_keys);
        @memset(buf0, 0);
        @memset(buf1, 0);
        var cur_w = SparseWeights{ .counts = buf0 };
        var nxt_w = SparseWeights{ .counts = buf1 };
        var chain: std.ArrayList(usize) = .empty;
        var selected: std.ArrayList(usize) = .empty;
        var agg_scratch = std.heap.ArenaAllocator.init(self.allocator);
        defer agg_scratch.deinit();

        for (self.plan.slots, out, 0..) |slot, *column, id| {
            const selected_condition = if (slot.where) |node| try self.condition(node, slot.stage) else null;
            chain.clearRetainingCapacity();
            var at: ?usize = slot.stage;
            while (at) |s| {
                try chain.append(csr_a, s);
                if (csrs[s] == null) {
                    csrs[s] = try ParentCsr.build(csr_a, self.inputs(s).len, self.stages[s].edges.items);
                }
                at = if (self.plan.stages[s].input) |parent| parent else null;
            }
            const result = try a.alloc(?v.Scalar, self.roots.len);
            const target_stage = self.stages[slot.stage];
            for (result, 0..) |*cell, root| {
                cur_w.reset();
                nxt_w.reset();
                // Hop 0: directly from `root` in ancestor stage `chain[chain.len - 1]`.
                const first_s = chain.items[chain.items.len - 1];
                const first_csr = csrs[first_s].?;
                for (first_csr.targets[first_csr.offsets[root]..first_csr.offsets[root + 1]]) |tgt| {
                    try execution.charge(1);
                    try cur_w.add(csr_a, tgt, 1);
                }
                var ci = chain.items.len - 1;
                while (ci != 0) {
                    ci -= 1;
                    const s = chain.items[ci];
                    const csr = csrs[s].?;
                    nxt_w.reset();
                    for (cur_w.touched.items) |parent_idx| {
                        const pw = cur_w.counts[parent_idx];
                        for (csr.targets[csr.offsets[parent_idx]..csr.offsets[parent_idx + 1]]) |tgt| {
                            try execution.charge(1);
                            try nxt_w.add(csr_a, tgt, pw);
                        }
                    }
                    std.mem.swap(SparseWeights, &cur_w, &nxt_w);
                }
                // Preserve deterministic ascending target-key order for reducers.
                if (cur_w.touched.items.len > 1) {
                    std.mem.sortUnstable(usize, cur_w.touched.items, {}, std.sort.asc(usize));
                }
                selected.clearRetainingCapacity();
                for (cur_w.touched.items) |index| {
                    try execution.charge(1);
                    if (selected_condition != null and !selected_condition.?[index]) continue;
                    try selected.append(csr_a, index);
                }
                if (slot.reducer == .count_targets) {
                    var count: u128 = 0;
                    for (selected.items) |index| count = std.math.add(u128, count, if (slot.population == .targets) 1 else cur_w.counts[index]) catch return error.NumericOverflow;
                    cell.* = .{ .signed = std.math.cast(i128, count) orelse return error.NumericOverflow };
                    continue;
                }
                _ = agg_scratch.reset(.retain_capacity);
                const temp = agg_scratch.allocator();
                var inferred_dims: u16 = 0;
                if (slot.kind == .point or slot.kind == .i64_point or slot.kind == .u64_point) {
                    inferred_dims = 1;
                    for (selected.items) |index| {
                        if (target_stage.values[index][slot.projection]) |n| {
                            if (n == .bytes and n.bytes.len >= 8 and n.bytes.len <= 128 and (n.bytes.len & 7) == 0) {
                                inferred_dims = @intCast(n.bytes.len / 8);
                                break;
                            }
                        }
                    }
                }
                var state = aggregate.State{ .allocator = temp, .type = .{ .kind = bridge.kind(slot.kind), .dimensions = inferred_dims }, .kind = switch (slot.reducer) {
                    .count_values => .count,
                    .min => .min,
                    .max => .max,
                    .sum => .sum,
                    .avg => .avg,
                    .count_targets => unreachable,
                } };
                defer state.deinit();
                for (selected.items) |index| {
                    const value = target_stage.values[index][slot.projection];
                    if (value) |n| try @import("wimble_kernel").values.local.validate(state.type, bridge.scalar(n));
                    const count = if (slot.population == .targets) 1 else cur_w.counts[index];
                    // Repeated equal target values retain the canonical numeric
                    // reduction order. Large path populations still charge work.
                    var occurrence: u128 = 0;
                    while (occurrence < count) : (occurrence += 1) {
                        try execution.charge(1);
                        try state.document(.{ .values = if (value) |n| &.{bridge.scalar(n)} else &.{} }, temp);
                    }
                }
                const reduced = try state.finish(temp);
                cell.* = switch (slot.reducer) {
                    .count_values => .{ .signed = reduced.count },
                    .min => if (reduced.min) |n| try bridge.external(n).clone(a) else null,
                    .max => if (reduced.max) |n| try bridge.external(n).clone(a) else null,
                    .avg => if (reduced.average) |n| .{ .real = n } else null,
                    .sum => if (reduced.count == 0) null else switch (reduced.sum.?) {
                        .unsigned => |n| .{ .signed = std.math.cast(i128, n) orelse return error.NumericOverflow },
                        .signed => |n| .{ .signed = n },
                        .real => |n| .{ .real = n },
                    },
                    .count_targets => unreachable,
                };
            }
            column.* = .{ .slot = @intCast(id), .kind = raw.outputKind(slot), .values = result };
        }
        return out;
    }
};

/// Stage-owned interning state. Each received source page is consumed before
/// its decoder/RPC backing is released; only the final DAG adjacency survives.
pub const Expansion = struct {
    frontier: *Frontier,
    stage: usize,
    parents: std.HashMapUnmanaged(Key, usize, Hash, 80) = .empty,
    next_parent: []usize = &.{},
    targets: std.HashMapUnmanaged(Key, usize, Hash, 80) = .empty,
    pub fn init(frontier: *Frontier, stage: usize) !Expansion {
        var self = Expansion{ .frontier = frontier, .stage = stage };
        errdefer self.deinit();
        const a = frontier.allocator;
        const inputs_ = frontier.inputs(stage);
        self.next_parent = try a.alloc(usize, inputs_.len);
        for (inputs_, 0..) |key, parent| {
            const slot = try self.parents.getOrPut(a, key);
            self.next_parent[parent] = if (slot.found_existing) slot.value_ptr.* else std.math.maxInt(usize);
            slot.value_ptr.* = parent;
        }
        return self;
    }
    pub fn deinit(self: *Expansion) void {
        const a = self.frontier.allocator;
        self.parents.deinit(a);
        a.free(self.next_parent);
        self.targets.deinit(a);
    }
    pub fn append(self: *Expansion, kind: []const u8, row: lookup.Row) !void {
        if (row.incarnation) |inc| if (inc.len != 32) return error.InvalidReadResult;
        if (row.incarnation == null and (row.matched or row.edges.len != 0 or row.values.len != 0)) return error.InvalidReadResult;
        const first = self.parents.get(.{ .kind = kind, .key = row.key }) orelse return error.IncompleteLookup;
        if (!row.matched) return;
        const f = self.frontier;
        for (row.edges) |key| {
            try execution.charge(1);
            if (!std.mem.eql(u8, key.kind, f.plan.stages[self.stage].target_kind)) continue;
            const slot = try self.targets.getOrPut(f.allocator, key);
            if (!slot.found_existing) {
                const owned = try copy(f.pending_storage.allocator(), key);
                slot.key_ptr.* = owned;
                slot.value_ptr.* = f.pending_keys.items.len;
                try f.pending_keys.append(f.allocator, owned);
            }
            var parent = first;
            while (parent != std.math.maxInt(usize)) : (parent = self.next_parent[parent])
                try f.pending_edges.append(f.allocator, .{ .parent = parent, .target = slot.value_ptr.* });
        }
    }
};
