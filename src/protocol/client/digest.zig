//! Canonical original-input identity, shared by native SDK and source owner.
//! Input values are already prepared/validated; no schema or runtime is read.
const std = @import("std");
const values = @import("value.zig");
const types = @import("types.zig");
const Hash = @import("../sha256.zig").Sha256;
const A = std.mem.Allocator;
fn blob(hash: *Hash, bytes: []const u8) void {
    var length: [8]u8 = undefined;
    std.mem.writeInt(u64, &length, @intCast(bytes.len), .little);
    hash.update(&length);
    hash.update(bytes);
}
fn optional(hash: *Hash, value: ?[32]u8) void {
    hash.update(&.{@intFromBool(value != null)});
    if (value) |bytes| hash.update(&bytes);
}
const Token = union(enum) { value: *const values.Value, key: []const u8 };
fn number(hash: *Hash, value: values.Decimal) void {
    hash.update(&.{ 'n', @intFromBool(value.negative) });
    blob(hash, value.coefficient);
    blob(hash, value.exponent);
}
fn array(hash: *Hash, count: usize) void {
    hash.update("a");
    var n: [8]u8 = undefined;
    std.mem.writeInt(u64, &n, count, .little);
    hash.update(&n);
}
/// Only fixed-width packed numbers enter here. Their bounded decimal exponent
/// and significand fit these width-derived stack buffers, with no heap per item.
fn packedNumber(hash: *Hash, p: values.Packed, index: usize) !void {
    var scratch: values.NumberScratch = .{};
    number(hash, try scratch.get(p, index / p.element.width()));
}
fn bodyTokens(hash: *Hash, a: A, root: *const values.Value) !void {
    var stack: std.ArrayList(Token) = .empty;
    defer stack.deinit(a);
    try stack.append(a, .{ .value = root });
    while (stack.pop()) |token| switch (token) {
        .key => |key| {
            hash.update("k");
            blob(hash, key);
        },
        .value => |pointer| switch (pointer.*) {
            .null => hash.update("z"),
            .bool => |b| hash.update(if (b) "t" else "f"),
            .string => |str| {
                hash.update("s");
                blob(hash, str);
            },
            .decimal => |n| number(hash, n),
            .binary => |data| {
                hash.update("s");
                var size: [8]u8 = undefined;
                std.mem.writeInt(u64, &size, std.base64.standard.Encoder.calcSize(data.len), .little);
                hash.update(&size);
                var offset: usize = 0;
                while (offset < data.len) {
                    const n = @min(@as(usize, 3), data.len - offset);
                    var text: [4]u8 = undefined;
                    hash.update(std.base64.standard.Encoder.encode(&text, data[offset..][0..n]));
                    offset += n;
                }
            },
            .packed_numbers => |p| {
                array(hash, p.count);
                var index: usize = 0;
                while (index < p.bytes.len) : (index += p.element.width()) try packedNumber(hash, p, index);
            },
            .array => |list| {
                array(hash, list.items.len);
                var i = list.items.len;
                while (i != 0) {
                    i -= 1;
                    try stack.append(a, .{ .value = &list.items[i] });
                }
            },
            .object => |object| {
                hash.update("o");
                var length: [8]u8 = undefined;
                std.mem.writeInt(u64, &length, object.count(), .little);
                hash.update(&length);
                var i = object.entries.len;
                while (i != 0) {
                    i -= 1;
                    try stack.append(a, .{ .value = &object.entries[i].value });
                    try stack.append(a, .{ .key = object.entries[i].key });
                }
            },
        },
    };
}
pub fn compute(a: A, envelope: types.MutationHeader, body: ?*const values.Value) ![32]u8 {
    if (envelope.key.kind.len == 0 or envelope.key.key.len == 0 or envelope.key.kind.len > std.math.maxInt(u32) or envelope.key.key.len > std.math.maxInt(u32)) return error.InvalidEntityKey;
    var hash = Hash.init(.{});
    updateEnvelope(&hash, envelope, body != null);
    if (body) |input| try bodyTokens(&hash, a, input);
    return hash.finalResult();
}
fn updateEnvelope(hash: *Hash, envelope: types.MutationHeader, has_body: bool) void {
    hash.update("burnish-original-input-v1");
    hash.update(&envelope.domain);
    hash.update(&.{@backingInt(envelope.operation)});
    blob(hash, envelope.key.kind);
    blob(hash, envelope.key.key);
    hash.update(&.{@backingInt(envelope.existence)});
    optional(hash, envelope.incarnation);
    optional(hash, envelope.revision);
    optional(hash, envelope.schema_constraint);
    hash.update(&.{@intFromBool(has_body)});
}
/// Streaming validation and canonical digest directly over encoded Value wire
/// bytes without copying the payload or constructing an intermediate Value AST.
pub fn computeRaw(a: A, envelope: types.MutationHeader, raw_body: ?[]const u8) ![32]u8 {
    if (envelope.key.kind.len == 0 or envelope.key.key.len == 0 or envelope.key.kind.len > std.math.maxInt(u32) or envelope.key.key.len > std.math.maxInt(u32)) return error.InvalidEntityKey;
    var hash = Hash.init(.{});
    updateEnvelope(&hash, envelope, raw_body != null);
    if (raw_body) |input| try streamRawBody(&hash, a, input, .{ .nodes = input.len, .depth = input.len });
    return hash.finalResult();
}
const StreamFrame = union(enum) {
    array: u32,
    object: struct { remaining: u32, previous_key: ?[]const u8 },
};
fn streamRawBody(hash: *Hash, a: A, input: []const u8, limits: values.Limits) !void {
    if (limits.nodes == 0) return error.ValueLimitExceeded;
    var remaining = limits.nodes - 1;
    var r = @import("bytes.zig").Reader{ .bytes = input };
    var inline_stack: [64]StreamFrame = undefined;
    var inline_len: usize = 0;
    var spill: std.ArrayList(StreamFrame) = .empty;
    defer spill.deinit(a);
    var root_done = false;
    while (!root_done) {
        const depth = inline_len + spill.items.len;
        if (depth > limits.depth) return error.ValueLimitExceeded;
        if (depth != 0) {
            const top: *StreamFrame = if (spill.items.len != 0) &spill.items[spill.items.len - 1] else &inline_stack[inline_len - 1];
            if (top.* == .object) {
                const key = try values.utf8(try r.blob());
                try values.ordered(top.object.previous_key, key);
                top.object.previous_key = key;
                hash.update("k");
                blob(hash, key);
            }
        }
        const tag = try r.int(u8);
        var pushed = false;
        switch (tag) {
            0 => hash.update("z"),
            1 => hash.update("f"),
            2 => hash.update("t"),
            3 => {
                const str = try values.utf8(try r.blob());
                hash.update("s");
                blob(hash, str);
            },
            4 => {
                const sign = try r.int(u8);
                if (sign > 1) return error.InvalidDecimal;
                const d = values.Decimal{ .negative = sign == 1, .coefficient = try r.blob(), .exponent = try r.blob() };
                try d.validate();
                number(hash, d);
            },
            5, 6 => {
                const n = try r.int(u32);
                const minimum: usize = if (tag == 5) 1 else 5;
                if (n > remaining or n > (input.len - r.offset) / minimum) return error.ValueLimitExceeded;
                remaining -= n;
                const next_depth = try std.math.add(usize, depth, 1);
                if (n != 0 and next_depth > limits.depth) return error.ValueLimitExceeded;
                if (tag == 5) {
                    array(hash, n);
                } else {
                    hash.update("o");
                    var length: [8]u8 = undefined;
                    std.mem.writeInt(u64, &length, n, .little);
                    hash.update(&length);
                }
                if (n != 0) {
                    const frame: StreamFrame = if (tag == 5) .{ .array = n } else .{ .object = .{ .remaining = n, .previous_key = null } };
                    if (spill.items.len == 0 and inline_len < inline_stack.len) {
                        inline_stack[inline_len] = frame;
                        inline_len += 1;
                    } else {
                        try spill.append(a, frame);
                    }
                    pushed = true;
                }
            },
            7 => {
                const data = try r.blob();
                hash.update("s");
                var size: [8]u8 = undefined;
                std.mem.writeInt(u64, &size, std.base64.standard.Encoder.calcSize(data.len), .little);
                hash.update(&size);
                var offset: usize = 0;
                while (offset < data.len) {
                    const n = @min(@as(usize, 3), data.len - offset);
                    var text: [4]u8 = undefined;
                    hash.update(std.base64.standard.Encoder.encode(&text, data[offset..][0..n]));
                    offset += n;
                }
            },
            8 => {
                const element = std.enums.fromInt(values.NumberType, try r.int(u8)) orelse return error.InvalidPackedNumbers;
                const n = try r.int(u32);
                if (n > remaining or (n != 0 and depth >= limits.depth)) return error.ValueLimitExceeded;
                remaining -= n;
                const p = values.Packed{ .element = element, .count = n, .bytes = try r.take(try std.math.mul(usize, n, element.width())) };
                try p.validate();
                array(hash, p.count);
                var index: usize = 0;
                while (index < p.bytes.len) : (index += p.element.width()) try packedNumber(hash, p, index);
            },
            else => return error.InvalidValueTag,
        }
        if (pushed) continue;
        while (true) {
            const cur_depth = inline_len + spill.items.len;
            if (cur_depth == 0) {
                root_done = true;
                break;
            }
            const top: *StreamFrame = if (spill.items.len != 0) &spill.items[spill.items.len - 1] else &inline_stack[inline_len - 1];
            const left = switch (top.*) {
                .array => |*c| blk: {
                    c.* -= 1;
                    break :blk c.*;
                },
                .object => |*o| blk: {
                    o.remaining -= 1;
                    break :blk o.remaining;
                },
            };
            if (left != 0) break;
            if (spill.items.len != 0) _ = spill.pop() else inline_len -= 1;
        }
    }
    try r.end();
}

test "streaming computeRaw matches full decode digest across all value tags and rejects corrupt input" {
    const a = std.testing.allocator;
    var packed_nums: [16]u8 = undefined;
    std.mem.writeInt(u64, packed_nums[0..8], 42, .little);
    std.mem.writeInt(u64, packed_nums[8..16], 99, .little);
    var arr_items = [_]values.Value{ .null, .{ .bool = false }, .{ .bool = true }, .{ .string = "hello world 1234567890 UTF8-한글" }, .{ .decimal = .{ .negative = true, .coefficient = "123", .exponent = "0" } }, .{ .binary = "raw\x00bin" }, .{ .packed_numbers = .{ .element = .u64, .count = 2, .bytes = &packed_nums } } };
    var inner_entries = [_]values.Entry{ .{ .key = "a", .value = .{ .array = .{ .items = &.{} } } }, .{ .key = "b", .value = .{ .object = .{ .entries = &.{} } } } };
    var root_entries = [_]values.Entry{
        .{ .key = "arr", .value = .{ .array = .{ .items = &arr_items } } },
        .{ .key = "nested", .value = .{ .object = .{ .entries = &inner_entries } } },
    };
    const root = values.Value{ .object = .{ .entries = &root_entries } };
    var measure = @import("bytes.zig").Writer{};
    try values.write(a, &measure, &root, .{ .nodes = 1024, .depth = 64 });
    const raw = try a.alloc(u8, measure.offset);
    defer a.free(raw);
    var w = @import("bytes.zig").Writer{ .bytes = raw };
    try values.write(a, &w, &root, .{ .nodes = 1024, .depth = 64 });
    const header = types.MutationHeader{ .domain = @splat(7), .key = .{ .kind = "article", .key = "42" }, .operation = .put };
    const expected = try compute(a, header, &root);
    const actual = try computeRaw(a, header, raw);
    try std.testing.expectEqualSlices(u8, &expected, &actual);
    try std.testing.expectEqualSlices(u8, &try compute(a, header, null), &try computeRaw(a, header, null));
    // Trailing garbage is rejected.
    var bad = try a.alloc(u8, raw.len + 1);
    defer a.free(bad);
    @memcpy(bad[0..raw.len], raw);
    bad[raw.len] = 0;
    try std.testing.expectError(error.TrailingInput, computeRaw(a, header, bad));
}
