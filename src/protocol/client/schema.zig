//! Native administrative schema-task messages. Definition bytes contain the
//! complete canonical transform recipe; no worker receipt is client supplied.
const std = @import("std");
const bytes = @import("bytes.zig");
pub const Method = @import("types.zig").Method;
pub const Input = struct {
    domain: [16]u8,
    id: [16]u8,
    definition: []const u8 = &.{},
    wait_terminal: bool = false,
    pub fn write(self: Input, w: *bytes.Writer, method: Method) !void {
        if (!method.isSchema() or (method == .begin_schema) != (self.definition.len != 0)) return error.InvalidSchemaRequest;
        if (self.wait_terminal and method != .get_schema) return error.InvalidSchemaRequest;
        try w.put(&self.domain);
        try w.put(&self.id);
        if (method == .begin_schema) try w.blob(self.definition);
        if (method == .get_schema) try w.int(u8, @intFromBool(self.wait_terminal));
    }
    pub fn read(input: []const u8, method: Method, domain: [16]u8) !Input {
        if (!method.isSchema()) return error.UnsupportedMethod;
        var r = bytes.Reader{ .bytes = input };
        const value = Input{ .domain = (try r.take(16))[0..16].*, .id = (try r.take(16))[0..16].*, .definition = if (method == .begin_schema) try r.blob() else &.{}, .wait_terminal = if (method == .get_schema) switch (try r.int(u8)) {
            0 => false,
            1 => true,
            else => return error.InvalidSchemaRequest,
        } else false };
        if (!std.mem.eql(u8, &value.domain, &domain)) return error.WrongDomain;
        if (method == .begin_schema and value.definition.len == 0) return error.InvalidSchemaRequest;
        try r.end();
        return value;
    }
};
pub const Phase = enum(u8) { preparing, closed, aborted, activated, checkpointed };
pub const Decision = enum(u8) { accepted, stale, occupied, collision, inactive, retired, no_baseline, too_large, incomplete };
pub const Cut = struct { index: u64, visible: u64 };
pub const Result = struct {
    id: [16]u8,
    decision: Decision,
    epoch: u64,
    phase: Phase,
    cut: Cut,
    closed: ?Cut,
    activated: ?Cut,
    pub fn write(self: Result, w: *bytes.Writer) !void {
        try w.put(&self.id);
        try w.int(u8, @backingInt(self.decision));
        try w.int(u64, self.epoch);
        try w.int(u8, @backingInt(self.phase));
        try writeCut(w, self.cut);
        for ([_]?Cut{ self.closed, self.activated }) |cut| {
            try w.int(u8, @intFromBool(cut != null));
            if (cut) |value| try writeCut(w, value);
        }
    }
    pub fn read(input: []const u8) !Result {
        var r = bytes.Reader{ .bytes = input };
        const result = Result{ .id = (try r.take(16))[0..16].*, .decision = std.enums.fromInt(Decision, try r.int(u8)) orelse return error.InvalidSchemaResult, .epoch = try r.int(u64), .phase = std.enums.fromInt(Phase, try r.int(u8)) orelse return error.InvalidSchemaResult, .cut = try readCut(&r), .closed = try optionalCut(&r), .activated = try optionalCut(&r) };
        try r.end();
        return result;
    }
};
fn writeCut(w: *bytes.Writer, cut: Cut) !void {
    try w.int(u64, cut.index);
    try w.int(u64, cut.visible);
}
fn readCut(r: *bytes.Reader) !Cut {
    const cut = Cut{ .index = try r.int(u64), .visible = try r.int(u64) };
    if (cut.visible > cut.index) return error.InvalidSchemaResult;
    return cut;
}
fn optionalCut(r: *bytes.Reader) !?Cut {
    return switch (try r.int(u8)) {
        0 => null,
        1 => try readCut(r),
        else => error.InvalidSchemaResult,
    };
}
