//! Public ingestion records. Entity mutations use the ordinary typed encoding;
//! receipt/progress are independent of connection and server process identities.
const std = @import("std");
const bytes = @import("bytes.zig");
const types = @import("types.zig");
pub const Id = [16]u8;
pub const Handle = struct { id: Id, epoch: u64 };
pub const AppendHeader = struct { handle: Handle, page: u64, first: u64 };
pub fn writeAppendPrefix(w: *bytes.Writer, h: AppendHeader, count: usize) !void {
    if (count == 0) return error.EmptyInputPage;
    try w.put(&h.handle.id);
    try w.int(u64, h.handle.epoch);
    try w.int(u64, h.page);
    try w.int(u64, h.first);
    try w.int(u32, std.math.cast(u32, count) orelse return error.InputTooLarge);
}
/// Derived from this fixed-width wire prefix, not an SDK batch policy.
pub const append_prefix_bytes: usize = blk: {
    var measured = bytes.Writer{};
    writeAppendPrefix(&measured, .{ .handle = .{ .id = @splat(0), .epoch = 0 }, .page = 0, .first = 0 }, 1) catch unreachable;
    break :blk measured.offset;
};
pub const Input = union(enum) {
    begin: struct { id: Id, kinds: []const []const u8 },
    append: struct { handle: Handle, page: u64, first: u64, mutations: []const []const u8 },
    seal: struct { handle: Handle, pages: u64, items: u64, digest: [32]u8 },
    get: struct { id: Id, from: u64, wait_for_terminal: ?u64 = null },
    cancel: Handle,
    pub fn method(self: Input) types.Method {
        return switch (self) {
            .begin => .begin_ingest,
            .append => .append_ingest,
            .seal => .seal_ingest,
            .get => .get_ingest,
            .cancel => .cancel_ingest,
        };
    }
    pub fn id(self: Input) Id {
        return switch (self) {
            inline .begin, .get => |v| v.id,
            inline .append, .seal => |v| v.handle.id,
            .cancel => |v| v.id,
        };
    }
    pub fn write(self: Input, w: *bytes.Writer) !void {
        try w.put(&self.id());
        switch (self) {
            .begin => |v| {
                if (v.kinds.len == 0) return error.EmptyIngestKinds;
                try w.int(u32, std.math.cast(u32, v.kinds.len) orelse return error.InputTooLarge);
                for (v.kinds) |kind| {
                    if (kind.len == 0) return error.EmptyIngestKind;
                    try w.blob(kind);
                }
            },
            .append => |v| {
                if (v.mutations.len == 0) return error.EmptyInputPage;
                try w.int(u64, v.handle.epoch);
                try w.int(u64, v.page);
                try w.int(u64, v.first);
                try w.int(u32, std.math.cast(u32, v.mutations.len) orelse return error.InputTooLarge);
                for (v.mutations) |mutation| try w.blob(mutation);
            },
            .seal => |v| {
                try w.int(u64, v.handle.epoch);
                try w.int(u64, v.pages);
                try w.int(u64, v.items);
                try w.put(&v.digest);
            },
            .get => |v| {
                try w.int(u64, v.from);
                try w.int(u8, @intFromBool(v.wait_for_terminal != null));
                if (v.wait_for_terminal) |n| try w.int(u64, n);
            },
            .cancel => |v| try w.int(u64, v.epoch),
        }
    }
    /// All returned slices borrow raw input except the bounded slice tables.
    pub fn read(a: std.mem.Allocator, method_: types.Method, raw: []const u8) !Input {
        var r = bytes.Reader{ .bytes = raw };
        const identity = (try r.take(16))[0..16].*;
        const value: Input = switch (method_) {
            .begin_ingest => .{ .begin = .{ .id = identity, .kinds = try blobs(a, &r) } },
            .append_ingest => .{ .append = .{ .handle = .{ .id = identity, .epoch = try r.int(u64) }, .page = try r.int(u64), .first = try r.int(u64), .mutations = try blobs(a, &r) } },
            .seal_ingest => .{ .seal = .{ .handle = .{ .id = identity, .epoch = try r.int(u64) }, .pages = try r.int(u64), .items = try r.int(u64), .digest = (try r.take(32))[0..32].* } },
            .get_ingest => .{ .get = .{ .id = identity, .from = try r.int(u64), .wait_for_terminal = switch (try r.int(u8)) {
                0 => null,
                1 => try r.int(u64),
                else => return error.InvalidIngestInput,
            } } },
            .cancel_ingest => .{ .cancel = .{ .id = identity, .epoch = try r.int(u64) } },
            else => return error.UnsupportedMethod,
        };
        try r.end();
        return value;
    }
};
fn blobs(a: std.mem.Allocator, r: *bytes.Reader) ![]const []const u8 {
    const n = try r.int(u32);
    if (n == 0 or n > (r.bytes.len - r.offset) / 4) return error.InvalidIngestInput;
    const out = try a.alloc([]const u8, n);
    errdefer a.free(out);
    for (out) |*v| {
        v.* = try r.blob();
        if (v.len == 0) return error.InvalidIngestInput;
    }
    return out;
}
pub const Decision = enum(u8) { accepted = 0, stale = 1, collision = 2, missing = 3, sealed = 4, cancelled = 5, gap = 6, capacity = 7 };
pub const Phase = enum(u8) { open = 1, sealed = 2, cancelled = 3, failed = 4 };
pub const Failure = enum(u8) { none = 0, schema_changed = 1, invalid_input = 2, item_too_large = 3 };
pub const Item = struct {
    ordinal: u64,
    status: enum(u8) { pending = 0, applied = 1, rejected = 2, cancelled = 3, failed = 4 },
    digest: ?[32]u8 = null,
    version: ?u64 = null,
    /// Canonical entity result: applied flag + entity metadata, or rejection.
    result: []const u8 = &.{},
    pub const Outcome = union(enum) {
        applied: struct { incarnation: [32]u8, revision: [32]u8, version: types.WriteVersion },
        rejected: types.Rejection,
    };
    pub fn outcome(self: Item, domain: [16]u8) !?Outcome {
        if (self.status != .applied and self.status != .rejected) return null;
        if (self.status == .applied and self.result.len == 0) return null;
        var r = bytes.Reader{ .bytes = self.result };
        const value: Outcome = switch (try r.int(u8)) {
            0 => .{ .rejected = std.enums.fromInt(types.Rejection, try r.int(u8)) orelse return error.InvalidIngestResult },
            1 => .{ .applied = .{ .incarnation = (try r.take(32))[0..32].*, .revision = (try r.take(32))[0..32].*, .version = .{ .domain = domain, .sequence = self.version orelse return error.InvalidIngestResult } } },
            else => return error.InvalidIngestResult,
        };
        try r.end();
        if ((value == .applied) != (self.status == .applied)) return error.InvalidIngestResult;
        return value;
    }
};
pub const Progress = struct {
    handle: Handle,
    append_slots: u32,
    decision: Decision = .accepted,
    phase: Phase,
    failure: Failure = .none,
    pages: u64,
    received: u64,
    terminal: u64,
    succeeded: u64,
    pending_bytes: u64,
    chain: [32]u8,
    last_version: u64,
    next: u64 = 0,
    results: []const Item = &.{},
    pub fn complete(self: Progress) bool {
        return self.phase == .sealed and self.terminal == self.received;
    }
    pub fn write(self: Progress, w: *bytes.Writer) !void {
        try w.put(&self.handle.id);
        try w.int(u64, self.handle.epoch);
        try w.int(u32, self.append_slots);
        try w.int(u8, @backingInt(self.decision));
        try w.int(u8, @backingInt(self.phase));
        try w.int(u8, @backingInt(self.failure));
        for ([_]u64{ self.pages, self.received, self.terminal, self.succeeded, self.pending_bytes }) |v| try w.int(u64, v);
        try w.put(&self.chain);
        try w.int(u64, self.last_version);
        try w.int(u64, self.next);
        try w.int(u32, std.math.cast(u32, self.results.len) orelse return error.OutputTooLarge);
        for (self.results) |item| {
            try w.int(u64, item.ordinal);
            try w.int(u8, @backingInt(item.status));
            try w.int(u8, @intFromBool(item.digest != null));
            if (item.digest) |digest| try w.put(&digest);
            try w.int(u8, @intFromBool(item.version != null));
            if (item.version) |version| try w.int(u64, version);
            try w.blob(item.result);
        }
    }
    pub fn read(a: std.mem.Allocator, input: []const u8) !Progress {
        var r = bytes.Reader{ .bytes = input };
        var p = Progress{ .handle = .{ .id = (try r.take(16))[0..16].*, .epoch = try r.int(u64) }, .append_slots = try r.int(u32), .decision = std.enums.fromInt(Decision, try r.int(u8)) orelse return error.InvalidIngestResult, .phase = std.enums.fromInt(Phase, try r.int(u8)) orelse return error.InvalidIngestResult, .failure = std.enums.fromInt(Failure, try r.int(u8)) orelse return error.InvalidIngestResult, .pages = try r.int(u64), .received = try r.int(u64), .terminal = try r.int(u64), .succeeded = try r.int(u64), .pending_bytes = try r.int(u64), .chain = (try r.take(32))[0..32].*, .last_version = try r.int(u64), .next = try r.int(u64) };
        const n = try r.int(u32);
        if (p.append_slots == 0 or n > (r.bytes.len - r.offset) / 15 or p.succeeded > p.terminal or p.terminal > p.received or p.next > p.received) return error.InvalidIngestResult;
        const items = try a.alloc(Item, n);
        errdefer a.free(items);
        for (items) |*item| {
            item.* = .{ .ordinal = try r.int(u64), .status = std.enums.fromInt(@FieldType(Item, "status"), try r.int(u8)) orelse return error.InvalidIngestResult };
            item.digest = switch (try r.int(u8)) {
                0 => null,
                1 => (try r.take(32))[0..32].*,
                else => return error.InvalidIngestResult,
            };
            item.version = switch (try r.int(u8)) {
                0 => null,
                1 => try r.int(u64),
                else => return error.InvalidIngestResult,
            };
            item.result = try r.blob();
        }
        p.results = items;
        try r.end();
        return p;
    }
};
