//! Global reduction of complete native-unit/partition partials. Every partial
//! arrives in canonical partition order, independently of network arrival.
const std = @import("std");
const raw = @import("../../protocol/search/values.zig");
const local = @import("wimble_kernel").values.local;
const hll = @import("wimble_kernel").query.frame.hll;
const bridge = @import("value_plan.zig");
const execution = @import("wimble_kernel").runtime.execution;
const A = std.mem.Allocator;
pub const max_histogram_buckets: usize = @import("wimble_kernel").query.frame.aggregate.max_buckets;
pub fn compare(left: raw.Scalar, right: raw.Scalar) std.math.Order {
    return local.compare(bridge.scalar(left), bridge.scalar(right));
}
pub const Hash = struct {
    pub fn hash(_: Hash, value: raw.Scalar) u64 {
        return hll.hashScalar(bridge.scalar(value));
    }
    pub fn eql(_: Hash, left: raw.Scalar, right: raw.Scalar) bool {
        return std.meta.activeTag(left) == std.meta.activeTag(right) and compare(left, right) == .eq;
    }
};
pub const State = struct {
    a: A,
    request: raw.Aggregate,
    documents: u64 = 0,
    missing: u64 = 0,
    count: u64 = 0,
    min: ?raw.Scalar = null,
    max: ?raw.Scalar = null,
    sum: ?raw.Sum = null,
    correction: f128 = 0,
    term_tag: ?std.meta.Tag(raw.Scalar) = null,
    terms: std.HashMapUnmanaged(raw.Scalar, u64, Hash, 80) = .empty,
    hll_state: hll.State = .{},
    pub fn deinit(self: *State) void {
        if (self.min) |v| v.deinit(self.a);
        if (self.max) |v| v.deinit(self.a);
        var it = self.terms.keyIterator();
        while (it.next()) |v| v.deinit(self.a);
        self.terms.deinit(self.a);
        self.hll_state.deinit(self.a);
    }
    fn replace(self: *State, out: *?raw.Scalar, value: raw.Scalar) !void {
        const copy = try value.clone(self.a);
        if (out.*) |old| old.deinit(self.a);
        out.* = copy;
    }
    pub fn add(self: *State, part: raw.AggregateResult) !void {
        try execution.charge(1 + part.terms.len);
        if (part.missing > part.documents or (part.count == 0 and (part.min != null or part.max != null or part.terms.len != 0 or part.hll_registers.len != 0))) return error.InvalidAggregateResult;
        self.documents = try std.math.add(u64, self.documents, part.documents);
        self.missing = try std.math.add(u64, self.missing, part.missing);
        self.count = try std.math.add(u64, self.count, part.count);
        if (self.request.kind == .cardinality) {
            if (part.terms.len != 0 or part.min != null or part.max != null or part.sum != null or part.average != null) return error.InvalidAggregateResult;
            if (part.hll_registers.len != 0) {
                self.hll_state.precision = self.request.precision;
                self.hll_state.merge(self.a, part.hll_registers) catch |err| switch (err) {
                    error.InvalidQuery => return error.InvalidAggregateResult,
                    else => return err,
                };
            } else if (part.count != 0) {
                return error.InvalidAggregateResult;
            }
            return;
        }
        if (part.cardinality != null or part.hll_registers.len != 0) return error.InvalidAggregateResult;
        if (part.min) |v| if (self.min) |prior| if (std.meta.activeTag(v) != std.meta.activeTag(prior)) return error.InvalidAggregateResult;
        if (part.max) |v| if (self.max) |prior| if (std.meta.activeTag(v) != std.meta.activeTag(prior)) return error.InvalidAggregateResult;
        if (part.min) |v| if (self.min == null or compare(v, self.min.?) == .lt) {
            try self.replace(&self.min, v);
        };
        if (part.max) |v| if (self.max == null or compare(v, self.max.?) == .gt) {
            try self.replace(&self.max, v);
        };
        if (part.sum) |v| {
            if (self.sum == null) self.sum = switch (v) {
                .unsigned => .{ .unsigned = 0 },
                .signed => .{ .signed = 0 },
                .real => .{ .real = 0 },
            };
            if (std.meta.activeTag(self.sum.?) != std.meta.activeTag(v)) return error.InvalidAggregateResult;
            switch (v) {
                .unsigned => |n| self.sum.?.unsigned = std.math.add(u128, self.sum.?.unsigned, n) catch return error.NumericOverflow,
                .signed => |n| self.sum.?.signed = std.math.add(i128, self.sum.?.signed, n) catch return error.NumericOverflow,
                .real => |n| {
                    const old = self.sum.?.real;
                    const next = old + n;
                    self.correction += if (@abs(old) >= @abs(n)) (old - next) + n else (n - next) + old;
                    if (!std.math.isFinite(next) or !std.math.isFinite(self.correction)) return error.NumericOverflow;
                    self.sum.?.real = next;
                },
            }
        }
        const is_bucketed = self.request.kind == .terms or self.request.kind == .histogram or self.request.kind == .date_histogram;
        for (part.terms, 0..) |bucket, ordinal| {
            if (self.term_tag) |tag| if (tag != std.meta.activeTag(bucket.value)) return error.InvalidAggregateResult;
            self.term_tag = std.meta.activeTag(bucket.value);
            if (ordinal != 0 and compare(part.terms[ordinal - 1].value, bucket.value) != .lt) return error.InvalidAggregateResult;
            try execution.charge(if (bucket.value == .bytes) bucket.value.bytes.len else 1);
            if (!is_bucketed or bucket.documents == 0 or bucket.documents > part.documents) return error.InvalidAggregateResult;
            if ((self.request.kind == .histogram or self.request.kind == .date_histogram) and !self.terms.contains(bucket.value) and self.terms.count() >= max_histogram_buckets) {
                return error.QueryTooComplex;
            }
            const entry = try self.terms.getOrPut(self.a, bucket.value);
            if (!entry.found_existing) {
                entry.key_ptr.* = bucket.value.clone(self.a) catch |err| {
                    _ = self.terms.remove(bucket.value);
                    return err;
                };
                entry.value_ptr.* = 0;
            }
            entry.value_ptr.* = try std.math.add(u64, entry.value_ptr.*, bucket.documents);
        }
    }
    /// The caller's result arena owns every output byte. Retains HLL registers
    /// for intermediate partial transport; call `finishWithRegisters(a, false)` for client responses.
    pub fn finish(self: *const State, a: A) !raw.AggregateResult {
        return self.finishWithRegisters(a, true);
    }
    pub fn finishWithRegisters(self: *const State, a: A, include_registers: bool) !raw.AggregateResult {
        var sum = self.sum;
        if (self.count == 0) sum = null else if (sum) |*v| if (v.* == .real) {
            v.real += self.correction;
            if (!std.math.isFinite(v.real)) return error.NumericOverflow;
        };
        const average: ?f128 = if (self.request.kind != .avg or self.count == 0) null else if (sum) |s| switch (s) {
            .unsigned => |v| @as(f128, @floatFromInt(v)) / @as(f128, @floatFromInt(self.count)),
            .signed => |v| @as(f128, @floatFromInt(v)) / @as(f128, @floatFromInt(self.count)),
            .real => |v| v / @as(f128, @floatFromInt(self.count)),
        } else return error.InvalidAggregateResult;
        const buckets = try a.alloc(raw.Bucket, self.terms.count());
        var it = self.terms.iterator();
        var i: usize = 0;
        while (it.next()) |entry| : (i += 1) buckets[i] = .{ .value = try entry.key_ptr.clone(a), .documents = entry.value_ptr.* };
        std.mem.sort(raw.Bucket, buckets, {}, struct {
            fn less(_: void, l: raw.Bucket, r: raw.Bucket) bool {
                return compare(l.value, r.value) == .lt;
            }
        }.less);
        const cardinality: ?u64 = if (self.request.kind == .cardinality) self.hll_state.estimate() else null;
        const hll_registers: []const u8 = if (self.request.kind == .cardinality and include_registers) try self.hll_state.cloneRegisters(a) else &.{};
        return .{
            .documents = self.documents,
            .missing = self.missing,
            .count = self.count,
            .min = if (self.min) |v| try v.clone(a) else null,
            .max = if (self.max) |v| try v.clone(a) else null,
            .sum = sum,
            .average = average,
            .terms = buckets,
            .cardinality = cardinality,
            .hll_registers = hll_registers,
            .kind = self.request.kind,
        };
    }
};
pub fn fromCore(a: A, value: @import("wimble_kernel").query.frame.aggregate.Result) !raw.AggregateResult {
    const terms = try a.alloc(raw.Bucket, value.terms.len);
    for (value.terms, terms) |in, *out| out.* = .{ .value = bridge.external(in.value), .documents = in.documents };
    const hll_regs: []const u8 = if (value.hll_registers.len != 0) try a.dupe(u8, value.hll_registers) else &.{};
    return .{
        .documents = value.documents,
        .missing = value.missing,
        .count = value.count,
        .min = if (value.min) |v| bridge.external(v) else null,
        .max = if (value.max) |v| bridge.external(v) else null,
        .sum = if (value.sum) |s| switch (s) {
            inline else => |v, tag| @unionInit(raw.Sum, @tagName(tag), v),
        } else null,
        .average = value.average,
        .terms = terms,
        .cardinality = value.cardinality,
        .hll_registers = hll_regs,
    };
}
