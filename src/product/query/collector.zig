//! One global total order and complete aggregate reduction, reused for native
//! units and remote partition outputs. Heap entries own only retained TopK data.
const std = @import("std");
const raw = @import("../../protocol/search/values.zig");
const reduce = @import("aggregate.zig");
const execution = @import("wimble_kernel").runtime.execution;
const A = std.mem.Allocator;
pub const Hit = @import("../../protocol/client/types.zig").Hit;
pub const Result = struct {
    window: ?@import("../../protocol/client/types.zig").WindowReport = null,
    allocator: A,
    storage: *std.heap.ArenaAllocator,
    hits: []Hit,
    count: u64,
    count_exact: bool = true,
    local_constant_terms: usize = 0,
    aggregates: []const raw.AggregateResult,
    suggestions: []const raw.SuggestResult = &.{},
    pub fn deinit(self: *Result) void {
        self.storage.deinit();
        self.allocator.destroy(self.storage);
        self.* = undefined;
    }
};
fn reverse(value: std.math.Order) std.math.Order {
    return switch (value) {
        .lt => .gt,
        .gt => .lt,
        .eq => .eq,
    };
}
/// Best first semantic order. Null placement is independent of direction.
pub fn compare(order: []const raw.Order, left: Hit, right: Hit) std.math.Order {
    if (order.len == 0) {
        const score = std.math.order(right.score, left.score);
        if (score != .eq) return score;
    }
    for (order, 0..) |term, i| {
        const l: ?raw.Scalar = if (term.key == .score) .{ .real = left.score } else left.sort[i];
        const r: ?raw.Scalar = if (term.key == .score) .{ .real = right.score } else right.sort[i];
        if (l == null or r == null) {
            if (l != null or r != null) return if ((l == null) == term.missing_first) .lt else .gt;
            continue;
        }
        const value = reduce.compare(l.?, r.?);
        if (value != .eq) return if (term.desc) reverse(value) else value;
    }
    const kind = std.mem.order(u8, left.kind, right.kind);
    return if (kind == .eq) std.mem.order(u8, left.key, right.key) else kind;
}
fn heapOrder(order: []const raw.Order, left: Hit, right: Hit) std.math.Order {
    return reverse(compare(order, left, right));
}
fn copyValues(a: A, values: []const ?raw.Scalar) ![]?raw.Scalar {
    const out = try a.alloc(?raw.Scalar, values.len);
    errdefer a.free(out);
    var n: usize = 0;
    errdefer for (out[0..n]) |v| if (v) |value| value.deinit(a);
    for (values, out) |v, *item| {
        item.* = if (v) |value| try value.clone(a) else null;
        n += 1;
    }
    return out;
}
fn freeValues(a: A, values: []const ?raw.Scalar) void {
    for (values) |v| if (v) |value| value.deinit(a);
    a.free(values);
}
fn clone(a: A, hit: Hit) !Hit {
    const kind = try a.dupe(u8, hit.kind);
    errdefer a.free(kind);
    const key = try a.dupe(u8, hit.key);
    errdefer a.free(key);
    const sort = try copyValues(a, hit.sort);
    errdefer freeValues(a, sort);
    const projection = try copyValues(a, hit.values);
    errdefer freeValues(a, projection);
    const ck: ?raw.Scalar = if (hit.collapse_key) |v| try v.clone(a) else null;
    return .{ .kind = kind, .key = key, .score = hit.score, .sort = sort, .values = projection, .collapse_key = ck };
}
fn free(a: A, hit: Hit) void {
    a.free(hit.kind);
    a.free(hit.key);
    freeValues(a, hit.sort);
    freeValues(a, hit.values);
    if (hit.collapse_key) |v| v.deinit(a);
}
pub const CollapsedSlice = struct {
    start: usize,
    end: usize,
    groups: usize,
};

fn sameCollapseGroup(a: ?raw.Scalar, b: ?raw.Scalar) bool {
    const av = a orelse return false;
    const bv = b orelse return false;
    return reduce.Hash.eql(.{}, av, bv);
}

/// Count contiguous collapsed groups in an already-collapsed slice (`null` keys
/// are independent singletons; adjacent equal non-null keys belong to one group).
pub fn countCollapsedGroups(
    comptime T: type,
    items: []const T,
    comptime toHit: fn (T) Hit,
) usize {
    var groups: usize = 0;
    var i: usize = 0;
    while (i < items.len) {
        groups += 1;
        const ck = toHit(items[i]).collapse_key;
        i += 1;
        if (ck != null) {
            while (i < items.len and sameCollapseGroup(ck, toHit(items[i]).collapse_key)) : (i += 1) {}
        }
    }
    return groups;
}

/// Slice `[skip_groups .. skip_groups + take_groups)` on exact collapsed group
/// boundaries so a group's `inner_hits` are never split across pages.
pub fn sliceCollapsedGroups(
    comptime T: type,
    items: []const T,
    skip_groups: usize,
    take_groups: usize,
    comptime toHit: fn (T) Hit,
) CollapsedSlice {
    if (take_groups == 0 or items.len == 0) return .{ .start = 0, .end = 0, .groups = 0 };
    const end_group = skip_groups +| take_groups;
    var group_idx: usize = 0;
    var start: usize = items.len;
    var end: usize = items.len;
    var returned_groups: usize = 0;
    var i: usize = 0;
    while (i < items.len) {
        if (group_idx == skip_groups) start = i;
        if (group_idx == end_group) {
            end = i;
            break;
        }
        const ck = toHit(items[i]).collapse_key;
        i += 1;
        if (ck != null) {
            while (i < items.len and sameCollapseGroup(ck, toHit(items[i]).collapse_key)) : (i += 1) {}
        }
        if (group_idx >= skip_groups) returned_groups += 1;
        group_idx += 1;
    }
    if (start > end) start = end;
    return .{ .start = start, .end = end, .groups = returned_groups };
}

/// Group already-cloned hits by `collapse_key` (missing keys remain independent
/// singletons), keeping top `inner_hits` per group and returning top `limit`
/// groups flattened in canonical group-head order. Never frees evicted items until
/// all fallible allocations succeed, preventing double-free on OOM.
pub fn collapseSlice(
    comptime T: type,
    a: A,
    items: *std.ArrayList(T),
    order: []const raw.Order,
    limit: usize,
    inner_hits: u32,
    comptime toHit: fn (T) Hit,
    comptime freeItem: fn (A, T) void,
) !void {
    if (items.items.len == 0 or limit == 0) {
        for (items.items) |it| freeItem(a, it);
        items.items.len = 0;
        return;
    }
    const work = std.math.mul(usize, items.items.len, 1 + std.math.log2_int(usize, items.items.len + 1)) catch return error.QueryTooComplex;
    try execution.charge(work);

    const inner_cap: usize = @max(@as(usize, 1), @as(usize, inner_hits));
    std.mem.sort(T, items.items, order, struct {
        fn less(ord: []const raw.Order, x: T, y: T) bool {
            return compare(ord, toHit(x), toHit(y)) == .lt;
        }
    }.less);

    var scratch = std.heap.ArenaAllocator.init(a);
    defer scratch.deinit();
    const sa = scratch.allocator();

    const Group = struct {
        indices: std.ArrayList(usize) = .empty,
    };
    const kept = try sa.alloc(bool, items.items.len);
    @memset(kept, false);
    var groups: std.ArrayList(Group) = .empty;
    var key_to_group: std.HashMapUnmanaged(raw.Scalar, usize, reduce.Hash, 80) = .empty;
    var kept_total: usize = 0;

    for (items.items, 0..) |item, idx| {
        const h = toHit(item);
        if (h.collapse_key) |ck| {
            if (key_to_group.get(ck)) |gidx| {
                const g = &groups.items[gidx];
                if (g.indices.items.len < inner_cap) {
                    try g.indices.append(sa, idx);
                    kept[idx] = true;
                    kept_total += 1;
                }
            } else if (groups.items.len < limit) {
                const gidx = groups.items.len;
                var g = Group{};
                try g.indices.append(sa, idx);
                try groups.append(sa, g);
                try key_to_group.put(sa, ck, gidx);
                kept[idx] = true;
                kept_total += 1;
            }
        } else if (groups.items.len < limit) {
            var g = Group{};
            try g.indices.append(sa, idx);
            try groups.append(sa, g);
            kept[idx] = true;
            kept_total += 1;
        }
    }

    // Build final compacted order in scratch BEFORE touching or freeing `items.items`.
    const compacted = try sa.alloc(T, kept_total);
    var out_idx: usize = 0;
    for (groups.items) |g| {
        for (g.indices.items) |src_idx| {
            compacted[out_idx] = items.items[src_idx];
            out_idx += 1;
        }
    }

    // Non-failing commit phase: free evicted items, then write compacted winners.
    for (items.items, kept) |item, is_kept| {
        if (!is_kept) freeItem(a, item);
    }
    @memcpy(items.items[0..out_idx], compacted);
    items.items.len = out_idx;
}
pub const Collector = struct {
    allocator: A,
    limit: usize,
    group_limit: usize,
    plan: raw.Plan,
    queue: std.PriorityQueue(Hit, []const raw.Order, heapOrder),
    collapse_hits: std.ArrayList(Hit) = .empty,
    states: []reduce.State = &.{},
    count: u64 = 0,
    count_exact: bool = true,
    sort_tags: []?std.meta.Tag(raw.Scalar) = &.{},
    pub fn initWith(a: A, limit: usize, plan: raw.Plan) Collector {
        return .{ .allocator = a, .limit = limit, .group_limit = limit, .plan = plan, .queue = .initContext(plan.order) };
    }
    pub fn deinit(self: *Collector) void {
        while (self.queue.pop()) |hit| free(self.allocator, hit);
        self.queue.deinit(self.allocator);
        for (self.collapse_hits.items) |hit| free(self.allocator, hit);
        self.collapse_hits.deinit(self.allocator);
        for (self.states) |*state| state.deinit();
        self.allocator.free(self.states);
        self.allocator.free(self.sort_tags);
    }
    pub fn add(self: *Collector, kind: []const u8, key: []const u8, score: f32) !void {
        try self.addHit(.{ .kind = kind, .key = key, .score = score });
    }
    /// Only rows that enter the heap are copied; input may end after this call.
    pub fn addHit(self: *Collector, hit: Hit) !void {
        if (!std.math.isFinite(hit.score) or hit.values.len != self.plan.projection.len or hit.sort.len != self.plan.order.len) return error.InvalidReadResult;
        var key_bytes: usize = hit.kind.len +| hit.key.len;
        if (self.sort_tags.len != self.plan.order.len) {
            self.sort_tags = try self.allocator.alloc(?std.meta.Tag(raw.Scalar), self.plan.order.len);
            @memset(self.sort_tags, null);
        }
        for (hit.sort, self.sort_tags) |value, *tag| if (value) |v| {
            if (tag.*) |prior| if (prior != std.meta.activeTag(v)) return error.InvalidReadResult;
            tag.* = std.meta.activeTag(v);
            key_bytes +|= if (v == .bytes) v.bytes.len else @as(usize, 1);
        };
        if (self.plan.collapse) |c| {
            try execution.charge(key_bytes +| 1);
            if (self.group_limit == 0) return;
            {
                const owned = try clone(self.allocator, hit);
                errdefer free(self.allocator, owned);
                try self.collapse_hits.append(self.allocator, owned);
            }
            if (c.inner_hits == 1) {
                const threshold = @max(self.group_limit *| 2, self.group_limit +| 64);
                if (self.collapse_hits.items.len > threshold) {
                    try collapseSlice(Hit, self.allocator, &self.collapse_hits, self.plan.order, self.group_limit, 1, hitIdentity, free);
                }
            }
            return;
        }
        try execution.charge(std.math.mul(usize, key_bytes, 2 + std.math.log2_int(usize, self.queue.count() + 1)) catch return error.QueryTooComplex);
        if (self.limit == 0 or (self.queue.count() == self.limit and compare(self.plan.order, hit, self.queue.peek().?) != .lt)) return;
        const owned = try clone(self.allocator, hit);
        errdefer free(self.allocator, owned);
        if (self.queue.count() == self.limit) free(self.allocator, self.queue.pop().?);
        try self.queue.push(self.allocator, owned);
    }
    fn hitIdentity(h: Hit) Hit {
        return h;
    }
    pub fn addAggregates(self: *Collector, parts: []const raw.AggregateResult) !void {
        if (parts.len != self.plan.aggregates.len) return error.InvalidAggregateResult;
        try self.prepareStates();
        for (parts, self.states) |part, *state| try state.add(part);
    }
    pub fn addRanked(self: *Collector, found: @import("wimble_kernel").query.frame.api.RankedRows) !void {
        var scratch = std.heap.ArenaAllocator.init(self.allocator);
        defer scratch.deinit();
        const temp = scratch.allocator();
        if (found.total_hits) |th| {
            self.count = try std.math.add(u64, self.count, th);
        } else {
            self.count_exact = false;
            self.count = try std.math.add(u64, self.count, found.entries.len);
        }
        for (found.entries) |entry| {
            const sort = try temp.alloc(?raw.Scalar, self.plan.order.len);
            for (entry.values[0..sort.len], sort) |v, *out| out.* = if (v) |value| @import("value_plan.zig").external(value) else null;
            const projection = try temp.alloc(?raw.Scalar, entry.projection.len);
            for (entry.projection, projection) |v, *out| out.* = if (v) |value| @import("value_plan.zig").external(value) else null;
            const ck: ?raw.Scalar = if (entry.collapse_key) |v| @import("value_plan.zig").external(v) else null;
            try self.addHit(.{ .kind = found.namespace, .key = entry.key, .score = entry.hit.score, .sort = sort, .values = projection, .collapse_key = ck });
            _ = scratch.reset(.retain_capacity);
        }
    }
    pub fn addCoreAggregates(self: *Collector, aggregates: []const @import("wimble_kernel").query.frame.api.AggregateResult) !void {
        var scratch = std.heap.ArenaAllocator.init(self.allocator);
        defer scratch.deinit();
        const temp = scratch.allocator();
        const partials = try temp.alloc(raw.AggregateResult, aggregates.len);
        for (aggregates, partials) |part, *out| out.* = try reduce.fromCore(temp, part);
        try self.addAggregates(partials);
    }
    fn prepareStates(self: *Collector) !void {
        if (self.states.len == self.plan.aggregates.len) return;
        self.states = try self.allocator.alloc(reduce.State, self.plan.aggregates.len);
        for (self.states, self.plan.aggregates) |*state, request| state.* = .{ .a = self.allocator, .request = request };
    }
    pub fn finish(self: *Collector) !Result {
        try self.prepareStates();
        const storage = try self.allocator.create(std.heap.ArenaAllocator);
        errdefer self.allocator.destroy(storage);
        storage.* = .init(self.allocator);
        errdefer storage.deinit();
        const a = storage.allocator();
        const hits = blk: {
            if (self.plan.collapse) |c| {
                try collapseSlice(Hit, self.allocator, &self.collapse_hits, self.plan.order, self.group_limit, c.inner_hits, hitIdentity, free);
                const out_hits = try a.alloc(Hit, self.collapse_hits.items.len);
                for (self.collapse_hits.items, out_hits) |hit, *out| out.* = try clone(a, hit);
                break :blk out_hits;
            }
            const out_hits = try a.alloc(Hit, self.queue.count());
            for (self.queue.items, out_hits) |hit, *out| out.* = try clone(a, hit);
            std.mem.sort(Hit, out_hits, self.plan.order, struct {
                fn less(order: []const raw.Order, l: Hit, r: Hit) bool {
                    return compare(order, l, r) == .lt;
                }
            }.less);
            break :blk out_hits;
        };
        const aggregates = try a.alloc(raw.AggregateResult, self.states.len);
        for (self.states, aggregates) |*state, *out| out.* = try state.finish(a);
        return .{ .allocator = self.allocator, .storage = storage, .hits = hits, .count = self.count, .count_exact = self.count_exact, .aggregates = aggregates };
    }
};
