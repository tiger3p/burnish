//! Authenticated source authority handoff; independent of read replica layout.
const std = @import("std");
const bytes = @import("bytes.zig");
const Method = @import("types.zig").Method;
const routing = @import("routing.zig");
pub const Input = struct {
    domain: [16]u8,
    id: [16]u8,
    scope: u64 = 0,
    expected: ?u64 = null,
    target: ?routing.Target = null,
    wait_terminal: bool = false,
    pub fn validate(self: Input, method: Method) !void {
        if (!method.isOwner()) return error.UnsupportedMethod;
        if (method == .begin_owner) {
            if (self.scope == 0 or (self.expected != null and self.expected.? == 0) or self.target == null or self.target.?.node == 0 or self.wait_terminal) return error.InvalidOwnerRequest;
            try self.target.?.endpoint.validate();
        } else if (self.scope != 0 or self.expected != null or self.target != null) return error.InvalidOwnerRequest;
    }
    pub fn write(self: Input, w: *bytes.Writer, method: Method) !void {
        try self.validate(method);
        try w.put(&self.domain);
        try w.put(&self.id);
        if (method == .begin_owner) {
            try w.int(u64, self.scope);
            try w.int(u8, @intFromBool(self.expected != null));
            if (self.expected) |expected| try w.int(u64, expected);
            try w.int(u64, self.target.?.node);
            try self.target.?.endpoint.write(w);
        } else try w.int(u8, @intFromBool(self.wait_terminal));
    }
    pub fn read(_: std.mem.Allocator, input: []const u8, method: Method, domain: [16]u8) !Input {
        var r = bytes.Reader{ .bytes = input };
        var value = Input{ .domain = (try r.take(16))[0..16].*, .id = (try r.take(16))[0..16].* };
        if (!std.mem.eql(u8, &value.domain, &domain)) return error.WrongDomain;
        if (method == .begin_owner) {
            value.scope = try r.int(u64);
            value.expected = switch (try r.int(u8)) {
                0 => null,
                1 => try r.int(u64),
                else => return error.InvalidOwnerRequest,
            };
            value.target = .{ .node = try r.int(u64), .endpoint = try routing.Endpoint.read(&r) };
        } else value.wait_terminal = switch (try r.int(u8)) {
            0 => false,
            1 => true,
            else => return error.InvalidOwnerRequest,
        };
        try r.end();
        try value.validate(method);
        return value;
    }
};
pub const Decision = enum(u8) { accepted, collision, stale, inactive, occupied, invalid_target };
pub const Phase = enum(u8) { preparing, completed, superseded };
pub const Result = struct {
    id: [16]u8,
    decision: Decision,
    phase: Phase,
    owner: u64,
    started: u64,
    completed: u64,
    pub fn write(self: Result, w: *bytes.Writer) !void {
        try w.put(&self.id);
        try w.int(u8, @backingInt(self.decision));
        try w.int(u8, @backingInt(self.phase));
        try w.int(u64, self.owner);
        try w.int(u64, self.started);
        try w.int(u64, self.completed);
    }
    pub fn read(input: []const u8) !Result {
        var r = bytes.Reader{ .bytes = input };
        const value = Result{ .id = (try r.take(16))[0..16].*, .decision = std.enums.fromInt(Decision, try r.int(u8)) orelse return error.InvalidOwnerResult, .phase = std.enums.fromInt(Phase, try r.int(u8)) orelse return error.InvalidOwnerResult, .owner = try r.int(u64), .started = try r.int(u64), .completed = try r.int(u64) };
        try r.end();
        if ((value.phase != .preparing) != (value.completed != 0) or (value.completed != 0 and value.completed < value.started)) return error.InvalidOwnerResult;
        return value;
    }
};
