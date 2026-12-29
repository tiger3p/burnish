//! Resident index/term metadata with explicitly evictable immutable entry payloads.
const std = @import("std");
const t = @import("types.zig");
pub const Log = struct {
    allocator: std.mem.Allocator,
    entries: std.ArrayList(t.Entry) = .empty,
    base_index: u64 = 0,
    base_term: u64 = 0,
    cached_bytes: usize = 0,
    last_configuration: ?u64 = null,
    entry_limit: usize = std.math.maxInt(usize),
    pub fn deinit(self: *Log) void {
        for (self.entries.items) |*entry| entry.deinit();
        self.entries.deinit(self.allocator);
    }
    pub fn last(self: *const Log) u64 {
        return if (self.entries.items.len == 0) self.base_index else self.entries.items[self.entries.items.len - 1].index;
    }
    pub fn term(self: *const Log, index: u64) ?u64 {
        if (index == self.base_index) return self.base_term;
        if (index < self.base_index or index > self.last()) return null;
        return self.entries.items[@intCast(index - self.base_index - 1)].term;
    }
    pub fn at(self: *Log, index: u64) !*t.Entry {
        if (index <= self.base_index or index > self.last()) return error.LogUnavailable;
        return &self.entries.items[@intCast(index - self.base_index - 1)];
    }
    pub const AppendPlan = struct { from: ?u64, retained: usize, skip: usize };
    /// The plan borrows this exact input and log state for the current turn.
    pub fn planAppend(self: *const Log, input: []const t.Entry, commit: u64) !AppendPlan {
        var conflict: ?u64 = null;
        for (input, 0..) |entry, i| {
            if (entry.index == 0 or entry.index == std.math.maxInt(u64) or entry.term == 0 or (i != 0 and entry.index != input[i - 1].index + 1)) return error.InvalidEntry;
            if (conflict != null) continue;
            if (self.term(entry.index)) |term_| {
                if (term_ != entry.term) {
                    if (entry.index <= commit) return error.CommittedConflict;
                    conflict = entry.index;
                }
            } else {
                if (entry.index != self.last() + 1) return error.LogGap;
                conflict = entry.index;
            }
        }
        const from = conflict orelse return .{ .from = null, .retained = self.entries.items.len, .skip = input.len };
        if (from <= self.base_index) return error.Compacted;
        const retained: usize = @intCast(from - self.base_index - 1);
        var skip: usize = 0;
        while (skip < input.len and input[skip].index < from) : (skip += 1) {}
        return .{ .from = from, .retained = retained, .skip = skip };
    }
    pub fn append(self: *Log, input: []const t.Entry, commit: u64) !?u64 {
        return self.appendPrepared(input, try self.planAppend(input, commit));
    }
    /// Consumes a plan before any intervening log mutation, with the same input.
    pub fn appendPrepared(self: *Log, input: []const t.Entry, plan: AppendPlan) !?u64 {
        const from = plan.from orelse return null;
        const retained = plan.retained;
        const skip = plan.skip;
        const count = retained + input.len - skip;
        if (count > self.entry_limit) return error.MetadataExhausted;
        if (self.entries.capacity < count) try self.entries.ensureTotalCapacityPrecise(self.allocator, @min(self.entry_limit, std.ArrayList(t.Entry).growCapacity(count)));
        for (self.entries.items[retained..]) |*entry| {
            if (entry.payload) |payload| self.cached_bytes -= payload.bytes().len;
            entry.deinit();
        }
        self.entries.shrinkRetainingCapacity(retained);
        if (self.last_configuration != null and self.last_configuration.? >= from) {
            self.last_configuration = null;
            var i = retained;
            while (i != 0) {
                i -= 1;
                if (self.entries.items[i].kind == .configuration) {
                    self.last_configuration = self.entries.items[i].index;
                    break;
                }
            }
        }
        for (input[skip..]) |entry| {
            self.entries.appendAssumeCapacity(try entry.clone());
            if (entry.payload) |payload| self.cached_bytes += payload.bytes().len;
            if (entry.kind == .configuration) self.last_configuration = entry.index;
        }
        return from;
    }
    pub fn restore(self: *Log, snapshot: t.Snapshot) void {
        for (self.entries.items) |*entry| entry.deinit();
        self.entries.clearRetainingCapacity();
        self.cached_bytes = 0;
        self.last_configuration = null;
        self.base_index = snapshot.index;
        self.base_term = snapshot.term;
    }
    pub fn compact(self: *Log, snapshot: t.Snapshot) !void {
        if (self.term(snapshot.index) == null or self.term(snapshot.index).? != snapshot.term) return error.InvalidSnapshot;
        const remove: usize = @intCast(snapshot.index - self.base_index);
        for (self.entries.items[0..remove]) |*entry| {
            if (entry.payload) |payload| self.cached_bytes -= payload.bytes().len;
            entry.deinit();
        }
        std.mem.copyForwards(t.Entry, self.entries.items[0 .. self.entries.items.len - remove], self.entries.items[remove..]);
        self.entries.shrinkRetainingCapacity(self.entries.items.len - remove);
        self.base_index = snapshot.index;
        self.base_term = snapshot.term;
        if (self.last_configuration != null and self.last_configuration.? <= snapshot.index) self.last_configuration = null;
    }
    pub fn evict(self: *Log, through: u64) void {
        for (self.entries.items) |*entry| {
            if (entry.index > through) break;
            if (entry.payload) |p| {
                self.cached_bytes -= p.bytes().len;
                p.release();
            }
            entry.payload = null;
        }
    }
    pub fn payloadBytes(self: *const Log) usize {
        return self.cached_bytes;
    }
    pub fn cachePayload(self: *Log, index: u64, payload: *const t.Buffer) !void {
        const entry = try self.at(index);
        if (entry.payload != null) return;
        const total = try std.math.add(usize, self.cached_bytes, payload.bytes().len);
        entry.payload = try payload.retain();
        self.cached_bytes = total;
    }
};
