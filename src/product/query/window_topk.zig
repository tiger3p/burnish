//! Bounded branch ranking shared by partition-local and global collection.
const std = @import("std");
const A = std.mem.Allocator;
const execution = @import("wimble_kernel").runtime.execution;
pub const Location = struct { root: usize, unit: u32, ordinal: u64 };
pub const Candidate = struct { location: Location, kind: []const u8, key: []const u8, score: f32 };
pub fn compare(left: Candidate, right: Candidate) std.math.Order {
    const score = std.math.order(right.score, left.score);
    if (score != .eq) return score;
    const kind = std.mem.order(u8, left.kind, right.kind);
    return if (kind != .eq) kind else std.mem.order(u8, left.key, right.key);
}
fn worstFirst(_: void, left: Candidate, right: Candidate) std.math.Order {
    return switch (compare(left, right)) {
        .lt => .gt,
        .gt => .lt,
        .eq => .eq,
    };
}
const Queue = std.PriorityQueue(Candidate, void, worstFirst);

pub const TopK = struct {
    allocator: A,
    limit: usize,
    queue: Queue = .initContext({}),
    pub fn init(a: A, limit: usize) TopK {
        return .{ .allocator = a, .limit = limit };
    }
    pub fn free(self: *const TopK, item: Candidate) void {
        self.allocator.free(item.kind);
        self.allocator.free(item.key);
    }
    pub fn deinit(self: *TopK) void {
        while (self.queue.pop()) |item| self.free(item);
        self.queue.deinit(self.allocator);
    }
    pub fn count(self: *const TopK) usize {
        return self.queue.count();
    }
    pub fn pop(self: *TopK) ?Candidate {
        return self.queue.pop();
    }
    pub fn add(self: *TopK, item: Candidate) !void {
        try execution.charge(1 + item.kind.len + item.key.len);
        if (!std.math.isFinite(item.score)) return error.InvalidReadResult;
        if (self.limit == 0 or (self.count() == self.limit and compare(item, self.queue.peek().?) != .lt)) return;
        const kind = try self.allocator.dupe(u8, item.kind);
        errdefer self.allocator.free(kind);
        const key = try self.allocator.dupe(u8, item.key);
        errdefer self.allocator.free(key);
        if (self.count() == self.limit) self.free(self.pop().?);
        var owned = item;
        owned.kind = kind;
        owned.key = key;
        try self.queue.push(self.allocator, owned);
    }
};
