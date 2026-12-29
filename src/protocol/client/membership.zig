//! Desired journal voter/learner sets. Replica placement is a separate contract.
const std = @import("std");
const bytes = @import("bytes.zig");
const Method = @import("types.zig").Method;
pub const Input = struct {
    domain: [16]u8,
    id: [16]u8,
    voters: []const u64 = &.{},
    learners: []const u64 = &.{},
    wait_terminal: bool = false,
    pub fn validate(self: Input, method: Method) !void {
        if (!method.isMembership()) return error.UnsupportedMethod;
        if (method == .begin_membership) {
            if (self.voters.len == 0 or self.wait_terminal) return error.InvalidMembershipRequest;
            for ([_][]const u64{ self.voters, self.learners }) |list| for (list, 0..) |id, i| if (id == 0 or (i != 0 and list[i - 1] >= id)) return error.InvalidMembershipRequest;
            for (self.learners) |id| for (self.voters) |voter| if (id == voter) return error.InvalidMembershipRequest;
        } else if (self.voters.len != 0 or self.learners.len != 0) return error.InvalidMembershipRequest;
    }
    pub fn write(self: Input, w: *bytes.Writer, method: Method) !void {
        try self.validate(method);
        try w.put(&self.domain);
        try w.put(&self.id);
        if (method == .begin_membership) {
            for ([_][]const u64{ self.voters, self.learners }) |list| {
                try w.int(u32, std.math.cast(u32, list.len) orelse return error.InputTooLarge);
                for (list) |id| try w.int(u64, id);
            }
        } else try w.int(u8, @intFromBool(self.wait_terminal));
    }
    /// The bounded caller arena owns decoded arrays.
    pub fn read(a: std.mem.Allocator, input: []const u8, method: Method, domain: [16]u8) !Input {
        var r = bytes.Reader{ .bytes = input };
        var value = Input{ .domain = (try r.take(16))[0..16].*, .id = (try r.take(16))[0..16].* };
        if (!std.mem.eql(u8, &value.domain, &domain)) return error.WrongDomain;
        if (method == .begin_membership) {
            value.voters = try readList(a, &r);
            value.learners = try readList(a, &r);
        } else value.wait_terminal = switch (try r.int(u8)) {
            0 => false,
            1 => true,
            else => return error.InvalidMembershipRequest,
        };
        try r.end();
        try value.validate(method);
        return value;
    }
};
fn readList(a: std.mem.Allocator, r: *bytes.Reader) ![]u64 {
    const count = try r.int(u32);
    const raw = try r.take(try std.math.mul(usize, count, 8));
    const list = try a.alloc(u64, count);
    for (list, 0..) |*id, i| id.* = std.mem.readInt(u64, raw[i * 8 ..][0..8], .little);
    return list;
}
pub const Decision = enum(u8) { accepted, occupied, collision, inactive, unsafe_target };
pub const Result = struct {
    id: [16]u8,
    decision: Decision,
    started: u64,
    completed: u64,
    pub fn write(self: Result, w: *bytes.Writer) !void {
        try w.put(&self.id);
        try w.int(u8, @backingInt(self.decision));
        try w.int(u64, self.started);
        try w.int(u64, self.completed);
    }
    pub fn read(input: []const u8) !Result {
        var r = bytes.Reader{ .bytes = input };
        const result = Result{ .id = (try r.take(16))[0..16].*, .decision = std.enums.fromInt(Decision, try r.int(u8)) orelse return error.InvalidMembershipResult, .started = try r.int(u64), .completed = try r.int(u64) };
        try r.end();
        if (result.completed != 0 and result.completed <= result.started) return error.InvalidMembershipResult;
        return result;
    }
};
