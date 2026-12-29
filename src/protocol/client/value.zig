//! Schema-independent external values. Decoding borrows byte slices and owns
//! only tree/stack allocations in the caller's admitted allocator.
const std = @import("std");
const codec = @import("bytes.zig");
const A = std.mem.Allocator;
pub const Decimal = struct {
    negative: bool,
    coefficient: []const u8,
    exponent: []const u8,
    pub fn validate(self: Decimal) !void {
        if (!digits(self.coefficient) or !integer(self.exponent)) return error.InvalidDecimal;
        if (self.coefficient.len > 1 and (self.coefficient[0] == '0' or self.coefficient[self.coefficient.len - 1] == '0')) return error.InvalidDecimal;
        if (std.mem.eql(u8, self.coefficient, "0") and !std.mem.eql(u8, self.exponent, "0")) return error.InvalidDecimal;
    }
    pub fn integerBytes(self: Decimal, a: A, max_digits: usize) ![]const u8 {
        if (self.exponent.len == 0 or self.exponent[0] == '-') return error.NonIntegralNumber;
        const zeroes = std.fmt.parseInt(usize, self.exponent, 10) catch return error.Overflow;
        if (self.coefficient.len > max_digits or zeroes > max_digits - self.coefficient.len) return error.Overflow;
        const out = try a.alloc(u8, @intFromBool(self.negative) + self.coefficient.len + zeroes);
        if (self.negative) out[0] = '-';
        @memcpy(out[@intFromBool(self.negative)..][0..self.coefficient.len], self.coefficient);
        @memset(out[@intFromBool(self.negative) + self.coefficient.len ..], '0');
        return out;
    }
    fn digits(text: []const u8) bool {
        if (text.len == 0) return false;
        for (text) |c| if (c < '0' or c > '9') return false;
        return true;
    }
    fn integer(text: []const u8) bool {
        if (text.len == 0) return false;
        const unsigned = text[@intFromBool(text[0] == '-')..];
        if (!digits(unsigned) or (unsigned.len > 1 and unsigned[0] == '0')) return false;
        return text[0] != '-' or !std.mem.eql(u8, unsigned, "0");
    }
};
pub const NumberType = enum(u8) {
    i64 = 1,
    u64 = 2,
    f32 = 3,
    f64 = 4,
    pub fn width(self: NumberType) usize {
        return if (self == .f32) 4 else 8;
    }
};
pub const Packed = struct {
    element: NumberType,
    count: u32,
    bytes: []const u8,
    pub fn validate(self: Packed) !void {
        if (self.bytes.len != try std.math.mul(usize, self.count, self.element.width())) return error.InvalidPackedNumbers;
        if (self.element == .f32) {
            var i: usize = 0;
            while (i < self.bytes.len) : (i += 4) {
                const n: f32 = @bitCast(std.mem.readInt(u32, self.bytes[i..][0..4], .little));
                if (!std.math.isFinite(n)) return error.InvalidNumber;
            }
        } else if (self.element == .f64) {
            var i: usize = 0;
            while (i < self.bytes.len) : (i += 8) {
                const n: f64 = @bitCast(std.mem.readInt(u64, self.bytes[i..][0..8], .little));
                if (!std.math.isFinite(n)) return error.InvalidNumber;
            }
        }
    }
};
pub const Tag = enum(u8) { null = 0, false = 1, true = 2, string = 3, decimal = 4, array = 5, object = 6, binary = 7, packed_numbers = 8 };
pub const Value = union(enum) {
    null,
    bool: bool,
    string: []const u8,
    decimal: Decimal,
    array: List,
    object: Object,
    binary: []const u8,
    packed_numbers: Packed,
    pub fn text(self: Value, a: A) ![]const u8 {
        return switch (self) {
            .string => |str| str,
            .binary => |data| blk: {
                const out = try a.alloc(u8, std.base64.standard.Encoder.calcSize(data.len));
                break :blk std.base64.standard.Encoder.encode(out, data);
            },
            else => error.ExpectedString,
        };
    }
    pub fn textEquals(self: Value, expected: []const u8) bool {
        return switch (self) {
            .string => |str| std.mem.eql(u8, str, expected),
            .binary => |data| blk: {
                if (expected.len != std.base64.standard.Encoder.calcSize(data.len)) break :blk false;
                var source: usize = 0;
                var target: usize = 0;
                while (source < data.len) {
                    const n = @min(@as(usize, 3), data.len - source);
                    var block: [4]u8 = undefined;
                    const part = std.base64.standard.Encoder.encode(&block, data[source..][0..n]);
                    if (!std.mem.eql(u8, part, expected[target..][0..part.len])) break :blk false;
                    source += n;
                    target += part.len;
                }
                break :blk true;
            },
            else => false,
        };
    }
};
pub const List = struct { items: []Value };
pub const Entry = struct { key: []const u8, value: Value };
pub const Object = struct {
    entries: []Entry,
    pub fn count(self: Object) usize {
        return self.entries.len;
    }
    pub fn get(self: Object, key: []const u8) ?Value {
        var low: usize = 0;
        var high = self.entries.len;
        while (low < high) {
            const mid = low + (high - low) / 2;
            switch (std.mem.order(u8, self.entries[mid].key, key)) {
                .lt => low = mid + 1,
                .gt => high = mid,
                .eq => return self.entries[mid].value,
            }
        }
        return null;
    }
    pub const Iterator = struct {
        entries: []Entry,
        index: usize = 0,
        pub fn next(self: *Iterator) ?struct { key_ptr: *[]const u8, value_ptr: *Value } {
            if (self.index == self.entries.len) return null;
            const e = &self.entries[self.index];
            self.index += 1;
            return .{ .key_ptr = &e.key, .value_ptr = &e.value };
        }
    };
    pub fn iterator(self: Object) Iterator {
        return .{ .entries = self.entries };
    }
};
pub const Limits = struct { nodes: usize, depth: usize };
const Task = struct { value: *Value, depth: usize };
const DecodeTask = union(enum) { value: Task, entry: struct { entry: *Entry, previous: ?*const Entry, depth: usize } };
pub fn isValidUtf8(text: []const u8) bool {
    var i: usize = 0;
    const Vec = @Vector(16, u8);
    const high: Vec = @splat(0x80);
    while (i + 16 <= text.len) : (i += 16) {
        const chunk: Vec = text[i..][0..16].*;
        if (@reduce(.Or, chunk & high) != 0) return std.unicode.utf8ValidateSlice(text[i..]);
    }
    return std.unicode.utf8ValidateSlice(text[i..]);
}
pub fn utf8(text: []const u8) ![]const u8 {
    if (!isValidUtf8(text)) return error.InvalidUtf8;
    return text;
}
pub fn ordered(previous: ?[]const u8, key: []const u8) !void {
    _ = try utf8(key);
    if (previous) |last| if (std.mem.order(u8, last, key) != .lt) return error.InvalidObjectOrder;
}
/// On failure the caller returns its admitted scratch as a unit. All byte
/// slices in the result borrow input; keep its owner through every consumer.
pub fn decode(a: A, input: []const u8, limits: Limits) !Value {
    if (limits.nodes == 0) return error.ValueLimitExceeded;
    var remaining = limits.nodes - 1;
    var r = codec.Reader{ .bytes = input };
    var root: Value = undefined;
    var stack: std.ArrayList(DecodeTask) = .empty;
    defer stack.deinit(a);
    try stack.append(a, .{ .value = .{ .value = &root, .depth = 0 } });
    while (stack.pop()) |pending| {
        const task: Task = switch (pending) {
            .value => |v| v,
            .entry => |e| blk: {
                e.entry.key = try utf8(try r.blob());
                try ordered(if (e.previous) |p| p.key else null, e.entry.key);
                break :blk .{ .value = &e.entry.value, .depth = e.depth };
            },
        };
        if (task.depth > limits.depth) return error.ValueLimitExceeded;
        const tag = try r.int(u8);
        task.value.* = switch (tag) {
            0 => .null,
            1 => .{ .bool = false },
            2 => .{ .bool = true },
            3 => .{ .string = try utf8(try r.blob()) },
            4 => blk: {
                const sign = try r.int(u8);
                if (sign > 1) return error.InvalidDecimal;
                const d = Decimal{ .negative = sign == 1, .coefficient = try r.blob(), .exponent = try r.blob() };
                try d.validate();
                break :blk .{ .decimal = d };
            },
            5, 6 => blk: {
                const n = try r.int(u32);
                const minimum: usize = if (tag == 5) 1 else 5;
                if (n > remaining or n > (input.len - r.offset) / minimum) return error.ValueLimitExceeded;
                remaining -= n;
                const depth = try std.math.add(usize, task.depth, 1);
                if (n != 0 and depth > limits.depth) return error.ValueLimitExceeded;
                if (tag == 5) {
                    const list = try a.alloc(Value, n);
                    var i: usize = n;
                    while (i != 0) {
                        i -= 1;
                        try stack.append(a, .{ .value = .{ .value = &list[i], .depth = depth } });
                    }
                    break :blk .{ .array = .{ .items = list } };
                }
                const entries = try a.alloc(Entry, n);
                var i: usize = n;
                while (i != 0) {
                    i -= 1;
                    try stack.append(a, .{ .entry = .{ .entry = &entries[i], .previous = if (i == 0) null else &entries[i - 1], .depth = depth } });
                }
                break :blk .{ .object = .{ .entries = entries } };
            },
            7 => .{ .binary = try r.blob() },
            8 => blk: {
                const element = std.enums.fromInt(NumberType, try r.int(u8)) orelse return error.InvalidPackedNumbers;
                const n = try r.int(u32);
                if (n > remaining or (n != 0 and task.depth >= limits.depth)) return error.ValueLimitExceeded;
                remaining -= n;
                const p = Packed{ .element = element, .count = n, .bytes = try r.take(try std.math.mul(usize, n, element.width())) };
                try p.validate();
                break :blk .{ .packed_numbers = p };
            },
            else => return error.InvalidValueTag,
        };
    }
    try r.end();
    return root;
}
const EncodeValue = struct { node: *const Value, depth: usize };
const EncodeTask = union(enum) { value: EncodeValue, entry: struct { node: *const Entry, depth: usize } };
pub fn write(a: A, w: *codec.Writer, root: *const Value, limits: Limits) !void {
    var stack: std.ArrayList(EncodeTask) = .empty;
    defer stack.deinit(a);
    try stack.append(a, .{ .value = .{ .node = root, .depth = 0 } });
    var remaining = limits.nodes;
    while (stack.pop()) |task| {
        const pending: EncodeValue = switch (task) {
            .value => |v| v,
            .entry => |e| blk: {
                try w.blob(e.node.key);
                break :blk .{ .node = &e.node.value, .depth = e.depth };
            },
        };
        if (remaining == 0 or pending.depth > limits.depth) return error.ValueLimitExceeded;
        remaining -= 1;
        const v = pending.node;
        const tag: Tag = switch (v.*) {
            .null => .null,
            .bool => |b| if (b) .true else .false,
            .string => .string,
            .decimal => .decimal,
            .array => .array,
            .object => .object,
            .binary => .binary,
            .packed_numbers => .packed_numbers,
        };
        try w.int(u8, @backingInt(tag));
        switch (v.*) {
            .null, .bool => {},
            .string => |s| try w.blob(try utf8(s)),
            .binary => |b| try w.blob(b),
            .decimal => |d| {
                try d.validate();
                try w.int(u8, @intFromBool(d.negative));
                try w.blob(d.coefficient);
                try w.blob(d.exponent);
            },
            .array => |list| {
                const items = list.items;
                if (items.len > remaining) return error.ValueLimitExceeded;
                try w.int(u32, std.math.cast(u32, items.len) orelse return error.InputTooLarge);
                var i = items.len;
                while (i != 0) {
                    i -= 1;
                    try stack.append(a, .{ .value = .{ .node = &items[i], .depth = try std.math.add(usize, pending.depth, 1) } });
                }
            },
            .object => |object| {
                const entries = object.entries;
                if (entries.len > remaining) return error.ValueLimitExceeded;
                try w.int(u32, std.math.cast(u32, entries.len) orelse return error.InputTooLarge);
                for (entries, 0..) |e, i| try ordered(if (i == 0) null else entries[i - 1].key, e.key);
                var i = entries.len;
                while (i != 0) {
                    i -= 1;
                    try stack.append(a, .{ .entry = .{ .node = &entries[i], .depth = try std.math.add(usize, pending.depth, 1) } });
                }
            },
            .packed_numbers => |p| {
                if (p.count > remaining or (p.count != 0 and pending.depth >= limits.depth)) return error.ValueLimitExceeded;
                remaining -= p.count;
                try p.validate();
                try w.int(u8, @backingInt(p.element));
                try w.int(u32, p.count);
                try w.put(p.bytes);
            },
        }
    }
}
pub fn encodedSize(a: A, root: *const Value, limits: Limits) !usize {
    var w = codec.Writer{};
    try write(a, &w, root, limits);
    return w.offset;
}
pub fn encode(a: A, root: *const Value, output: []u8, limits: Limits) ![]const u8 {
    var w = codec.Writer{ .bytes = output };
    try write(a, &w, root, limits);
    return output[0..w.offset];
}
/// Convenience owner for independently retained input/results. Internal workers
/// can use decode with an existing admitted arena instead of copying again.
pub const Document = struct {
    arena: std.heap.ArenaAllocator,
    value: Value,
    pub fn create(a: A, input: []const u8, limits: Limits) !Document {
        var arena = std.heap.ArenaAllocator.init(a);
        errdefer arena.deinit();
        const owned = try arena.allocator().dupe(u8, input);
        const result = try decode(arena.allocator(), owned, limits);
        return .{ .arena = arena, .value = result };
    }
    pub fn deinit(self: *Document) void {
        self.arena.deinit();
        self.* = undefined;
    }
};
test "external values preserve exact decimals and borrow only owned document bytes" {
    var entries = [_]Entry{
        .{ .key = "n", .value = .{ .decimal = .{ .negative = false, .coefficient = "18446744073709551615", .exponent = "0" } } },
        .{ .key = "raw", .value = .{ .binary = &.{ 0, 255, 7 } } },
    };
    const root = Value{ .object = .{ .entries = &entries } };
    var buffer: [128]u8 = undefined;
    const wire = try encode(std.testing.allocator, &root, &buffer, .{ .nodes = 3, .depth = 1 });
    try std.testing.expectEqual(wire.len, try encodedSize(std.testing.allocator, &root, .{ .nodes = 3, .depth = 1 }));
    var owned = try Document.create(std.testing.allocator, wire, .{ .nodes = 3, .depth = 1 });
    defer owned.deinit();
    @memset(buffer[0..wire.len], 0);
    try std.testing.expectEqualStrings("18446744073709551615", owned.value.object.entries[0].value.decimal.coefficient);
    try std.testing.expectEqualSlices(u8, &.{ 0, 255, 7 }, owned.value.object.entries[1].value.binary);
}
test "external values reject incomplete oversized and unordered input" {
    try std.testing.expectError(error.InvalidDecimal, (Decimal{ .negative = false, .coefficient = "10", .exponent = "0" }).validate());
    try std.testing.expectError(error.InvalidDecimal, (Decimal{ .negative = true, .coefficient = "0", .exponent = "-1" }).validate());
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    try std.testing.expectError(error.ValueLimitExceeded, decode(arena.allocator(), &.{ 5, 255, 255, 255, 255 }, .{ .nodes = 5, .depth = 3 }));
    const packed_wire = [_]u8{ 8, 3, 1, 0, 0, 0, 0, 0, 128, 127 };
    try std.testing.expectError(error.InvalidNumber, decode(arena.allocator(), &packed_wire, .{ .nodes = 2, .depth = 1 }));
    var entries = [_]Entry{ .{ .key = "z", .value = .null }, .{ .key = "a", .value = .null } };
    const root = Value{ .object = .{ .entries = &entries } };
    try std.testing.expectError(error.InvalidObjectOrder, encodedSize(std.testing.allocator, &root, .{ .nodes = 3, .depth = 1 }));
}

/// The returned Decimal borrows this scratch until the next read. Fixed-width
/// numeric values require no per-element heap allocation or Value graph.
pub const NumberScratch = struct {
    const digits_max = std.fmt.count("{d}", .{std.math.maxInt(u64)});
    const exponent_max = 1 + std.fmt.count("{d}", .{std.math.maxInt(i16)});
    digits: [digits_max]u8 = undefined,
    power: [exponent_max]u8 = undefined,
    text: [1 + digits_max + 2 + exponent_max]u8 = undefined,
    pub fn get(self: *NumberScratch, p: Packed, ordinal: usize) !Decimal {
        if (ordinal >= p.count) return error.InvalidNumberIndex;
        const index = try std.math.mul(usize, ordinal, p.element.width());
        if (index > p.bytes.len or p.element.width() > p.bytes.len - index) return error.InvalidPackedNumbers;
        const text = &self.text;
        const raw = p.bytes[index..];
        const literal = switch (p.element) {
            .i64 => try std.fmt.bufPrint(text, "{d}", .{std.mem.readInt(i64, raw[0..8], .little)}),
            .u64 => try std.fmt.bufPrint(text, "{d}", .{std.mem.readInt(u64, raw[0..8], .little)}),
            .f32 => try std.fmt.bufPrint(text, "{e}", .{@as(f32, @bitCast(std.mem.readInt(u32, raw[0..4], .little)))}),
            .f64 => try std.fmt.bufPrint(text, "{e}", .{@as(f64, @bitCast(std.mem.readInt(u64, raw[0..8], .little)))}),
        };
        const negative = literal[0] == '-';
        const unsigned = literal[@intFromBool(negative)..];
        const e = std.mem.indexOfAny(u8, unsigned, "eE") orelse unsigned.len;
        const dot = std.mem.indexOfScalar(u8, unsigned[0..e], '.');
        const digits = &self.digits;
        var count: usize = 0;
        for (unsigned[0..e]) |d| if (d != '.') {
            digits[count] = d;
            count += 1;
        };
        var first: usize = 0;
        while (first < count and digits[first] == '0') : (first += 1) {}
        if (first == count) {
            return .{ .negative = negative, .coefficient = "0", .exponent = "0" };
        }
        var end = count;
        while (digits[end - 1] == '0') : (end -= 1) {}
        const exponent = (if (e == unsigned.len) @as(i16, 0) else try std.fmt.parseInt(i16, unsigned[e + 1 ..], 10)) - @as(i16, @intCast(if (dot) |d| e - d - 1 else 0)) + @as(i16, @intCast(count - end));
        const power = &self.power;
        return .{ .negative = negative, .coefficient = digits[first..end], .exponent = try std.fmt.bufPrint(power, "{d}", .{exponent}) };
    }
};
