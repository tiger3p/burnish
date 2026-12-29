//! Physical layout & topology transitions (rebalance, online shard split/merge).
//! Scope identity and schema remain server-owned.
const std = @import("std");
const bytes = @import("bytes.zig");
const Method = @import("types.zig").Method;

pub const Partition = struct {
    scope: u64,
    nodes: []const u64,
};

pub const Split = struct {
    source_scope: u64,
    split_key: u64,
    left_scope: u64,
    left_nodes: []const u64,
    right_scope: u64,
    right_nodes: []const u64,
};

pub const Merge = struct {
    left_scope: u64,
    right_scope: u64,
    target_scope: u64,
    target_nodes: []const u64,
};

pub const Operation = union(enum(u8)) {
    rebalance: []const Partition = 1,
    split: Split = 2,
    merge: Merge = 3,
};

fn validateNodes(nodes: []const u64) !void {
    if (nodes.len == 0) return error.InvalidLayoutRequest;
    for (nodes, 0..) |id, j| {
        if (id == 0 or (j != 0 and nodes[j - 1] >= id)) return error.InvalidLayoutRequest;
    }
}

fn writeNodes(w: *bytes.Writer, nodes: []const u64) !void {
    try w.int(u32, std.math.cast(u32, nodes.len) orelse return error.InputTooLarge);
    for (nodes) |id| try w.int(u64, id);
}

fn readNodes(a: std.mem.Allocator, r: *bytes.Reader) ![]u64 {
    const n = try r.int(u32);
    if (n == 0) return error.InvalidLayoutRequest;
    const raw = try r.take(std.math.mul(usize, n, 8) catch return error.InvalidLayoutRequest);
    const nodes = try a.alloc(u64, n);
    for (nodes, 0..) |*id, j| id.* = std.mem.readInt(u64, raw[j * 8 ..][0..8], .little);
    return nodes;
}

pub const Input = struct {
    domain: [16]u8,
    id: [16]u8,
    operation: ?Operation = null,
    expected: ?[32]u8 = null,
    wait_terminal: bool = false,

    pub fn deinit(self: *const Input, a: std.mem.Allocator) void {
        if (self.operation) |op| switch (op) {
            .rebalance => |parts| {
                for (parts) |part| a.free(part.nodes);
                a.free(parts);
            },
            .split => |s| {
                a.free(s.left_nodes);
                a.free(s.right_nodes);
            },
            .merge => |m| {
                a.free(m.target_nodes);
            },
        };
    }

    pub fn validate(self: Input, method: Method) !void {
        if (!method.isLayout()) return error.UnsupportedMethod;
        if (method == .begin_layout) {
            if (self.wait_terminal) return error.InvalidLayoutRequest;
            const op = self.operation orelse return error.InvalidLayoutRequest;
            switch (op) {
                .rebalance => |parts| {
                    if (parts.len == 0) return error.InvalidLayoutRequest;
                    for (parts, 0..) |part, i| {
                        if (part.scope == 0 or (i != 0 and parts[i - 1].scope >= part.scope)) return error.InvalidLayoutRequest;
                        try validateNodes(part.nodes);
                    }
                },
                .split => |s| {
                    if (s.source_scope == 0 or s.left_scope == 0 or s.right_scope == 0) return error.InvalidLayoutRequest;
                    if (s.left_scope == s.right_scope or s.left_scope == s.source_scope or s.right_scope == s.source_scope) return error.InvalidLayoutRequest;
                    // Right child owns `[split_key + 1 .. range_last]`, so `maxInt(u64)` leaves an empty right range.
                    if (s.split_key == std.math.maxInt(u64)) return error.InvalidLayoutRequest;
                    try validateNodes(s.left_nodes);
                    try validateNodes(s.right_nodes);
                },
                .merge => |m| {
                    if (m.left_scope == 0 or m.right_scope == 0 or m.target_scope == 0) return error.InvalidLayoutRequest;
                    if (m.left_scope == m.right_scope or m.target_scope == m.left_scope or m.target_scope == m.right_scope) return error.InvalidLayoutRequest;
                    try validateNodes(m.target_nodes);
                },
            }
        } else if (self.operation != null or self.expected != null or (method == .cancel_layout and self.wait_terminal)) return error.InvalidLayoutRequest;
    }

    pub fn write(self: Input, w: *bytes.Writer, method: Method) !void {
        try self.validate(method);
        try w.put(&self.domain);
        try w.put(&self.id);
        if (method == .begin_layout) {
            try w.int(u8, @intFromBool(self.expected != null));
            if (self.expected) |expected| try w.put(&expected);
            const op = self.operation.?;
            try w.int(u8, @intFromEnum(op));
            switch (op) {
                .rebalance => |parts| {
                    try w.int(u32, std.math.cast(u32, parts.len) orelse return error.InputTooLarge);
                    for (parts) |part| {
                        try w.int(u64, part.scope);
                        try writeNodes(w, part.nodes);
                    }
                },
                .split => |s| {
                    try w.int(u64, s.source_scope);
                    try w.int(u64, s.split_key);
                    try w.int(u64, s.left_scope);
                    try writeNodes(w, s.left_nodes);
                    try w.int(u64, s.right_scope);
                    try writeNodes(w, s.right_nodes);
                },
                .merge => |m| {
                    try w.int(u64, m.left_scope);
                    try w.int(u64, m.right_scope);
                    try w.int(u64, m.target_scope);
                    try writeNodes(w, m.target_nodes);
                },
            }
        } else try w.int(u8, @intFromBool(self.wait_terminal));
    }

    pub fn read(a: std.mem.Allocator, input: []const u8, method: Method, domain: [16]u8) !Input {
        if (!method.isLayout()) return error.UnsupportedMethod;
        var r = bytes.Reader{ .bytes = input };
        var value = Input{ .domain = (try r.take(16))[0..16].*, .id = (try r.take(16))[0..16].* };
        if (!std.mem.eql(u8, &value.domain, &domain)) return error.WrongDomain;
        errdefer value.deinit(a);
        if (method == .begin_layout) {
            value.expected = switch (try r.int(u8)) {
                0 => null,
                1 => (try r.take(32))[0..32].*,
                else => return error.InvalidLayoutRequest,
            };
            const op_tag = std.enums.fromInt(std.meta.Tag(Operation), try r.int(u8)) orelse return error.InvalidLayoutRequest;
            switch (op_tag) {
                .rebalance => {
                    const count = try r.int(u32);
                    // Every scope needs its 8B id, 4B node count, and at least one 8B node id (20 bytes).
                    if (count == 0 or count > (r.bytes.len - r.offset) / 20) return error.InvalidLayoutRequest;
                    const parts = try a.alloc(Partition, count);
                    var decoded: usize = 0;
                    errdefer {
                        for (parts[0..decoded]) |p| a.free(p.nodes);
                        a.free(parts);
                    }
                    for (parts, 0..) |*part, i| {
                        const scope = try r.int(u64);
                        const nodes = try readNodes(a, &r);
                        part.* = .{ .scope = scope, .nodes = nodes };
                        decoded = i + 1;
                    }
                    value.operation = .{ .rebalance = parts };
                },
                .split => {
                    const source_scope = try r.int(u64);
                    const split_key = try r.int(u64);
                    const left_scope = try r.int(u64);
                    const left_nodes = try readNodes(a, &r);
                    errdefer a.free(left_nodes);
                    const right_scope = try r.int(u64);
                    const right_nodes = try readNodes(a, &r);
                    value.operation = .{ .split = .{
                        .source_scope = source_scope,
                        .split_key = split_key,
                        .left_scope = left_scope,
                        .left_nodes = left_nodes,
                        .right_scope = right_scope,
                        .right_nodes = right_nodes,
                    } };
                },
                .merge => {
                    const left_scope = try r.int(u64);
                    const right_scope = try r.int(u64);
                    const target_scope = try r.int(u64);
                    const target_nodes = try readNodes(a, &r);
                    value.operation = .{ .merge = .{
                        .left_scope = left_scope,
                        .right_scope = right_scope,
                        .target_scope = target_scope,
                        .target_nodes = target_nodes,
                    } };
                },
            }
        } else value.wait_terminal = switch (try r.int(u8)) {
            0 => false,
            1 => true,
            else => return error.InvalidLayoutRequest,
        };
        try r.end();
        try value.validate(method);
        return value;
    }
};

pub const Decision = enum(u8) { accepted, occupied, collision, inactive, stale, invalid_target, incomplete, retired };
pub const Phase = enum(u8) { preparing, finishing, completed, cancelled };
pub const Result = struct {
    id: [16]u8,
    decision: Decision,
    phase: Phase,
    started: u64,
    activated: u64,
    completed: u64,
    pub fn write(self: Result, w: *bytes.Writer) !void {
        try w.put(&self.id);
        try w.int(u8, @backingInt(self.decision));
        try w.int(u8, @backingInt(self.phase));
        try w.int(u64, self.started);
        try w.int(u64, self.activated);
        try w.int(u64, self.completed);
    }
    pub fn read(input: []const u8) !Result {
        var r = bytes.Reader{ .bytes = input };
        const value = Result{ .id = (try r.take(16))[0..16].*, .decision = std.enums.fromInt(Decision, try r.int(u8)) orelse return error.InvalidLayoutResult, .phase = std.enums.fromInt(Phase, try r.int(u8)) orelse return error.InvalidLayoutResult, .started = try r.int(u64), .activated = try r.int(u64), .completed = try r.int(u64) };
        try r.end();
        if ((value.completed != 0 and value.completed < value.activated) or (value.activated != 0 and value.activated < value.started)) return error.InvalidLayoutResult;
        if ((value.phase == .completed or value.phase == .cancelled) != (value.completed != 0)) return error.InvalidLayoutResult;
        return value;
    }
};

test "layout wire roundtrips rebalance, split, merge, get, and cancel with strict validation" {
    const a = std.testing.allocator;
    const domain: [16]u8 = @splat(0x11);
    const id: [16]u8 = @splat(0x22);
    const exp: [32]u8 = @splat(0x33);

    var buf: [512]u8 = undefined;

    // 1. Rebalance roundtrip
    {
        const parts = [_]Partition{
            .{ .scope = 101, .nodes = &.{ 1, 2, 3 } },
            .{ .scope = 102, .nodes = &.{ 2, 3, 4 } },
        };
        const req = Input{
            .domain = domain,
            .id = id,
            .operation = .{ .rebalance = &parts },
            .expected = exp,
        };
        var w = bytes.Writer{ .bytes = &buf };
        try req.write(&w, .begin_layout);
        const dec = try Input.read(a, buf[0..w.offset], .begin_layout, domain);
        defer dec.deinit(a);
        try std.testing.expectEqualSlices(u8, &exp, &dec.expected.?);
        try std.testing.expectEqual(@as(usize, 2), dec.operation.?.rebalance.len);
        try std.testing.expectEqual(@as(u64, 101), dec.operation.?.rebalance[0].scope);
        try std.testing.expectEqualSlices(u64, &.{ 2, 3, 4 }, dec.operation.?.rebalance[1].nodes);
    }

    // 2. Split roundtrip
    {
        const req = Input{
            .domain = domain,
            .id = id,
            .operation = .{ .split = .{
                .source_scope = 101,
                .split_key = 0x7fff_ffff_ffff_ffff,
                .left_scope = 201,
                .left_nodes = &.{ 1, 2, 3 },
                .right_scope = 202,
                .right_nodes = &.{ 2, 3, 4 },
            } },
        };
        var w = bytes.Writer{ .bytes = &buf };
        try req.write(&w, .begin_layout);
        const dec = try Input.read(a, buf[0..w.offset], .begin_layout, domain);
        defer dec.deinit(a);
        try std.testing.expect(dec.expected == null);
        const s = dec.operation.?.split;
        try std.testing.expectEqual(@as(u64, 101), s.source_scope);
        try std.testing.expectEqual(@as(u64, 0x7fff_ffff_ffff_ffff), s.split_key);
        try std.testing.expectEqual(@as(u64, 201), s.left_scope);
        try std.testing.expectEqualSlices(u64, &.{ 1, 2, 3 }, s.left_nodes);
        try std.testing.expectEqual(@as(u64, 202), s.right_scope);
        try std.testing.expectEqualSlices(u64, &.{ 2, 3, 4 }, s.right_nodes);
    }

    // 3. Merge roundtrip
    {
        const req = Input{
            .domain = domain,
            .id = id,
            .operation = .{ .merge = .{
                .left_scope = 201,
                .right_scope = 202,
                .target_scope = 301,
                .target_nodes = &.{ 1, 3, 4 },
            } },
            .expected = exp,
        };
        var w = bytes.Writer{ .bytes = &buf };
        try req.write(&w, .begin_layout);
        const dec = try Input.read(a, buf[0..w.offset], .begin_layout, domain);
        defer dec.deinit(a);
        const m = dec.operation.?.merge;
        try std.testing.expectEqual(@as(u64, 201), m.left_scope);
        try std.testing.expectEqual(@as(u64, 202), m.right_scope);
        try std.testing.expectEqual(@as(u64, 301), m.target_scope);
        try std.testing.expectEqualSlices(u64, &.{ 1, 3, 4 }, m.target_nodes);
    }

    // 4. get_layout & cancel_layout roundtrip
    {
        var w = bytes.Writer{ .bytes = &buf };
        try (Input{ .domain = domain, .id = id, .wait_terminal = true }).write(&w, .get_layout);
        const dec = try Input.read(a, buf[0..w.offset], .get_layout, domain);
        defer dec.deinit(a);
        try std.testing.expect(dec.operation == null and dec.wait_terminal);

        w.offset = 0;
        try (Input{ .domain = domain, .id = id }).write(&w, .cancel_layout);
        const dec_c = try Input.read(a, buf[0..w.offset], .cancel_layout, domain);
        defer dec_c.deinit(a);
        try std.testing.expect(dec_c.operation == null and !dec_c.wait_terminal);
    }

    // 5. Validation & malformed wire rejections (verifying zero leaks under std.testing.allocator)
    try std.testing.expectError(error.InvalidLayoutRequest, (Input{ .domain = domain, .id = id }).validate(.begin_layout));
    try std.testing.expectError(error.InvalidLayoutRequest, (Input{
        .domain = domain,
        .id = id,
        .operation = .{ .split = .{
            .source_scope = 101,
            .split_key = std.math.maxInt(u64),
            .left_scope = 201,
            .left_nodes = &.{1},
            .right_scope = 202,
            .right_nodes = &.{2},
        } },
    }).validate(.begin_layout));
    try std.testing.expectError(error.InvalidLayoutRequest, (Input{
        .domain = domain,
        .id = id,
        .operation = .{ .split = .{
            .source_scope = 101,
            .split_key = 10,
            .left_scope = 101, // collides with source_scope
            .left_nodes = &.{1},
            .right_scope = 202,
            .right_nodes = &.{2},
        } },
    }).validate(.begin_layout));
    try std.testing.expectError(error.InvalidLayoutRequest, (Input{
        .domain = domain,
        .id = id,
        .operation = .{ .merge = .{
            .left_scope = 201,
            .right_scope = 201, // duplicate left/right
            .target_scope = 301,
            .target_nodes = &.{1},
        } },
    }).validate(.begin_layout));
    try std.testing.expectError(error.InvalidLayoutRequest, (Input{
        .domain = domain,
        .id = id,
        .operation = .{ .merge = .{
            .left_scope = 201,
            .right_scope = 202,
            .target_scope = 202, // collides with right_scope
            .target_nodes = &.{1},
        } },
    }).validate(.begin_layout));
    try std.testing.expectError(error.InvalidLayoutRequest, (Input{
        .domain = domain,
        .id = id,
        .operation = .{ .merge = .{
            .left_scope = 201,
            .right_scope = 202,
            .target_scope = 301,
            .target_nodes = &.{ 2, 1 }, // unsorted
        } },
    }).validate(.begin_layout));

    // Malformed split payload (valid left_nodes allocated, then fails validate due to unsorted right_nodes) must NOT leak!
    {
        var w = bytes.Writer{ .bytes = &buf };
        try w.put(&domain);
        try w.put(&id);
        try w.int(u8, 0); // no expected
        try w.int(u8, 2); // split
        try w.int(u64, 101);
        try w.int(u64, 50);
        try w.int(u64, 201);
        try writeNodes(&w, &.{ 1, 2 });
        try w.int(u64, 202);
        try writeNodes(&w, &.{ 3, 2 }); // unsorted!
        try std.testing.expectError(error.InvalidLayoutRequest, Input.read(a, buf[0..w.offset], .begin_layout, domain));
    }

    // Malformed rebalance payload with huge count must fail BEFORE allocation.
    {
        var w = bytes.Writer{ .bytes = &buf };
        try w.put(&domain);
        try w.put(&id);
        try w.int(u8, 0); // no expected
        try w.int(u8, 1); // rebalance
        try w.int(u32, 0xFFFF_FFFF);
        try std.testing.expectError(error.InvalidLayoutRequest, Input.read(a, buf[0..w.offset], .begin_layout, domain));
    }
}
