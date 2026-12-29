//! Optional JSON value adapter for applications/CLI and JSON-valued fields.
//! The native listener never parses a JSON request or builds a JSON envelope.
const std = @import("std");
const values = @import("value.zig");
const canonical = @import("canonical_decimal.zig");
const A = std.mem.Allocator;
const Value = values.Value;
const Convert = struct { source: std.json.Value, target: *Value, depth: usize };

/// Default upper bound on JSON container nesting (`{` / `[`) enforced iteratively
/// with a zero-heap inline frame stack in `scanValue`.
pub const max_json_depth: usize = 64;

/// Wrapper around `scanner.nextAllocMax(..., .alloc_if_needed, max_value_len)` that
/// enforces `max_value_len` on borrowed unescaped `.string`/`.number` slices too
/// (matching `skipScalarToken` so `.parse` and `.skip` never diverge).
inline fn nextAllocChecked(allocator: A, scanner: *std.json.Scanner, max_value_len: usize) !std.json.Token {
    const tok = try scanner.nextAllocMax(allocator, .alloc_if_needed, max_value_len);
    switch (tok) {
        .string, .number => |s| if (s.len > max_value_len) return error.ValueTooLong,
        else => {},
    }
    return tok;
}

fn skipScalarToken(scanner: *std.json.Scanner, max_value_len: usize) !void {
    var total_len: usize = 0;
    while (true) {
        const tok = scanner.next() catch |err| switch (err) {
            error.BufferUnderrun => unreachable,
            else => |e| return e,
        };
        const piece: usize = switch (tok) {
            .partial_string, .partial_number => |s| s.len,
            .partial_string_escaped_1 => 1,
            .partial_string_escaped_2 => 2,
            .partial_string_escaped_3 => 3,
            .partial_string_escaped_4 => 4,
            .string, .number => |s| {
                total_len = std.math.add(usize, total_len, s.len) catch return error.ValueTooLong;
                if (total_len > max_value_len) return error.ValueTooLong;
                return;
            },
            else => return error.SyntaxError,
        };
        total_len = std.math.add(usize, total_len, piece) catch return error.ValueTooLong;
        if (total_len > max_value_len) return error.ValueTooLong;
    }
}

fn scanValue(
    comptime mode: enum { parse, skip },
    allocator: A,
    scanner: *std.json.Scanner,
    max_depth: usize,
    max_value_len: usize,
) !(if (mode == .parse) std.json.Value else void) {
    const Frame = if (mode == .parse) union(enum) {
        object: struct {
            map: std.json.ObjectMap,
            key: []const u8,
        },
        array: std.json.Array,
    } else union(enum) {
        object: std.StringHashMapUnmanaged(void),
        array: void,
    };

    // Zero-heap fixed inline stack for all normal nesting <= `max_json_depth`;
    // dynamic overflow is touched only when a caller explicitly raises `max_depth > 64`.
    var inline_stack: [max_json_depth]Frame = undefined;
    var overflow: std.ArrayList(Frame) = .empty;
    defer overflow.deinit(allocator);
    var sp: usize = 0;

    const StackOps = struct {
        inline fn push(inl: *[max_json_depth]Frame, ovf: *std.ArrayList(Frame), depth: *usize, a: A, frame: Frame) !void {
            if (depth.* < max_json_depth) {
                inl[depth.*] = frame;
            } else {
                try ovf.append(a, frame);
            }
            depth.* += 1;
        }
        inline fn topPtr(inl: *[max_json_depth]Frame, ovf: *std.ArrayList(Frame), depth: usize) *Frame {
            const idx = depth - 1;
            return if (idx < max_json_depth) &inl[idx] else &ovf.items[idx - max_json_depth];
        }
        inline fn pop(inl: *[max_json_depth]Frame, ovf: *std.ArrayList(Frame), depth: *usize) Frame {
            depth.* -= 1;
            return if (depth.* < max_json_depth) inl[depth.*] else ovf.pop().?;
        }
    };

    while (true) {
        const completed: if (mode == .parse) std.json.Value else void = blk_read: {
            if (mode == .skip) {
                const tt = scanner.peekNextTokenType() catch |err| switch (err) {
                    error.BufferUnderrun => unreachable,
                    else => |e| return e,
                };
                if (tt == .string or tt == .number) {
                    try skipScalarToken(scanner, max_value_len);
                    break :blk_read {};
                }
                const tok = scanner.next() catch |err| switch (err) {
                    error.BufferUnderrun => unreachable,
                    else => |e| return e,
                };
                switch (tok) {
                    .null, .true, .false => break :blk_read {},
                    .object_begin => {
                        if (scanner.stackHeight() > max_depth) return error.JsonTooDeep;
                        switch (try nextAllocChecked(allocator, scanner, max_value_len)) {
                            .object_end => break :blk_read {},
                            .string, .allocated_string => |key| {
                                var seen: std.StringHashMapUnmanaged(void) = .empty;
                                try seen.put(allocator, key, {});
                                try StackOps.push(&inline_stack, &overflow, &sp, allocator, .{ .object = seen });
                                continue;
                            },
                            else => return error.SyntaxError,
                        }
                    },
                    .array_begin => {
                        if (scanner.stackHeight() > max_depth) return error.JsonTooDeep;
                        try StackOps.push(&inline_stack, &overflow, &sp, allocator, .{ .array = {} });
                        continue;
                    },
                    .array_end => {
                        if (sp == 0) return error.SyntaxError;
                        const frame = StackOps.pop(&inline_stack, &overflow, &sp);
                        if (frame != .array) return error.SyntaxError;
                        break :blk_read {};
                    },
                    else => return error.SyntaxError,
                }
            } else {
                const tok = try nextAllocChecked(allocator, scanner, max_value_len);
                switch (tok) {
                    .string, .allocated_string => |s| break :blk_read .{ .string = s },
                    .number, .allocated_number => |s| break :blk_read .{ .number_string = s },
                    .null => break :blk_read .null,
                    .true => break :blk_read .{ .bool = true },
                    .false => break :blk_read .{ .bool = false },
                    .object_begin => {
                        if (scanner.stackHeight() > max_depth) return error.JsonTooDeep;
                        switch (try nextAllocChecked(allocator, scanner, max_value_len)) {
                            .object_end => break :blk_read .{ .object = .empty },
                            .string, .allocated_string => |key| {
                                try StackOps.push(&inline_stack, &overflow, &sp, allocator, .{
                                    .object = .{ .map = .empty, .key = key },
                                });
                                continue;
                            },
                            else => return error.SyntaxError,
                        }
                    },
                    .array_begin => {
                        if (scanner.stackHeight() > max_depth) return error.JsonTooDeep;
                        try StackOps.push(&inline_stack, &overflow, &sp, allocator, .{
                            .array = std.json.Array.init(allocator),
                        });
                        continue;
                    },
                    .array_end => {
                        if (sp == 0) return error.SyntaxError;
                        const frame = StackOps.pop(&inline_stack, &overflow, &sp);
                        if (frame != .array) return error.SyntaxError;
                        break :blk_read .{ .array = frame.array };
                    },
                    else => return error.SyntaxError,
                }
            }
        };

        var value = completed;
        if (sp == 0) return value;
        while (true) {
            const top = StackOps.topPtr(&inline_stack, &overflow, sp);
            switch (top.*) {
                .object => |*obj| {
                    if (mode == .parse) {
                        const gop = try obj.map.getOrPut(allocator, obj.key);
                        if (gop.found_existing) return error.DuplicateField;
                        gop.value_ptr.* = value;
                    }
                    switch (try nextAllocChecked(allocator, scanner, max_value_len)) {
                        .object_end => {
                            const popped = StackOps.pop(&inline_stack, &overflow, &sp);
                            if (mode == .parse) value = .{ .object = popped.object.map };
                            if (sp == 0) return value;
                            continue;
                        },
                        .string, .allocated_string => |next_key| {
                            if (mode == .parse) {
                                if (obj.map.contains(next_key)) return error.DuplicateField;
                                obj.key = next_key;
                            } else {
                                const gop = try obj.getOrPut(allocator, next_key);
                                if (gop.found_existing) return error.DuplicateField;
                            }
                            break;
                        },
                        else => return error.SyntaxError,
                    }
                },
                .array => |*arr| {
                    if (mode == .parse) try arr.append(value);
                    break;
                },
            }
        }
    }
}

/// Parses one complete JSON value directly from `scanner` using `.alloc_if_needed`
/// (borrowing unescaped strings and raw number slices directly from `scanner.input`),
/// rejecting duplicate object keys and enforcing `max_depth` and `max_value_len`
/// iteratively with a zero-heap fixed inline stack up to `max_json_depth`.
///
/// Lifetime: caller must pass an arena `allocator` (container maps/arrays and escaped
/// strings live in `allocator`; unescaped slices borrow `scanner.input`).
pub fn parseValueFromScanner(
    allocator: A,
    scanner: *std.json.Scanner,
    max_depth: usize,
    max_value_len: usize,
) !std.json.Value {
    return scanValue(.parse, allocator, scanner, max_depth, max_value_len);
}

/// Skips one complete JSON value from `scanner` with full strict parity to
/// `parseValueFromScanner` — enforcing RFC 8259 syntax, `max_depth`, `max_value_len`,
/// and duplicate-key rejection at every nested object without materializing DOM values.
///
/// Lifetime: caller must pass an arena `scratch` allocator (temporary duplicate-key
/// maps and escaped keys live in `scratch` until arena reset/deinit).
pub fn skipStrictValue(
    scratch: A,
    scanner: *std.json.Scanner,
    max_depth: usize,
    max_value_len: usize,
) !void {
    return scanValue(.skip, scratch, scanner, max_depth, max_value_len);
}

/// Parses a complete strict JSON document with borrowed slices (`.alloc_if_needed`),
/// iterative `max_depth` enforcement, exact number strings, and duplicate-key rejection.
pub fn parseStrictValueBorrowedWithMaxDepth(allocator: A, raw: []const u8, max_depth: usize) !std.json.Value {
    var scanner = std.json.Scanner.initCompleteInput(allocator, raw);
    defer scanner.deinit();
    const val = try parseValueFromScanner(allocator, &scanner, max_depth, raw.len);
    const tail = scanner.next() catch |err| switch (err) {
        error.BufferUnderrun => unreachable,
        else => |e| return e,
    };
    if (tail != .end_of_document) return error.SyntaxError;
    return val;
}

/// Parses a complete strict JSON document with default `max_json_depth`.
pub fn parseStrictValueBorrowed(allocator: A, raw: []const u8) !std.json.Value {
    return parseStrictValueBorrowedWithMaxDepth(allocator, raw, max_json_depth);
}

/// Minimum array length to pack homogeneous lossless numeric arrays directly
/// into `wire.values.Value.packed_numbers` (`.f64`), bypassing per-element
/// `canonical.Decimal.parse` and `[]Value` boxing on dense vector embeddings.
const pack_numeric_array_min_len: usize = 16;

/// Single-pass validator + IEEE-754 binary64 parser for RFC 8259 decimal strings
/// with <= 14 significant digits and exponent in [-250, 250]. Uses Clinger's exact
/// fast-path (`mantissa <= 2^53 - 1`, `|exp10| <= 22`) and falls back to `parseFloat`
/// for extreme exponents while remaining 100% lossless and bit-identical.
fn parseLosslessF64Decimal(s: []const u8) ?f64 {
    const pow10_exact = [23]f64{
        1e0,  1e1,  1e2,  1e3,  1e4,  1e5,  1e6,  1e7,
        1e8,  1e9,  1e10, 1e11, 1e12, 1e13, 1e14, 1e15,
        1e16, 1e17, 1e18, 1e19, 1e20, 1e21, 1e22,
    };
    if (s.len == 0 or s.len > 48) return null;
    var i: usize = 0;
    var neg = false;
    if (s[i] == '-') {
        neg = true;
        i += 1;
        if (i == s.len) return null;
    }
    var first_sig: ?usize = null;
    var last_sig: usize = 0;
    var digit_pos: usize = 0;
    var mantissa: u64 = 0;
    var mantissa_digits: usize = 0;
    var frac_digits: i32 = 0;
    // Integer part
    if (s[i] == '0') {
        i += 1;
        digit_pos += 1;
    } else if (s[i] >= '1' and s[i] <= '9') {
        while (i < s.len and s[i] >= '0' and s[i] <= '9') : (i += 1) {
            const d: u64 = s[i] - '0';
            if (d != 0) {
                if (first_sig == null) first_sig = digit_pos;
                last_sig = digit_pos;
            }
            if (first_sig != null and mantissa_digits < 15) {
                mantissa = mantissa * 10 + d;
                mantissa_digits += 1;
            }
            digit_pos += 1;
        }
    } else return null;
    const int_digits = digit_pos;
    // Fraction part
    if (i < s.len and s[i] == '.') {
        i += 1;
        const frac_start = i;
        while (i < s.len and s[i] >= '0' and s[i] <= '9') : (i += 1) {
            const d: u64 = s[i] - '0';
            if (d != 0) {
                if (first_sig == null) first_sig = digit_pos;
                last_sig = digit_pos;
            }
            if (first_sig != null and mantissa_digits < 15) {
                mantissa = mantissa * 10 + d;
                mantissa_digits += 1;
            }
            digit_pos += 1;
        }
        if (i == frac_start) return null;
        frac_digits = @intCast(digit_pos - int_digits);
    }
    // Exponent part
    var exp_val: i32 = 0;
    if (i < s.len and (s[i] == 'e' or s[i] == 'E')) {
        i += 1;
        if (i == s.len) return null;
        var neg_exp = false;
        if (s[i] == '+' or s[i] == '-') {
            neg_exp = (s[i] == '-');
            i += 1;
            if (i == s.len) return null;
        }
        const exp_start = i;
        while (i < s.len and s[i] >= '0' and s[i] <= '9') : (i += 1) {
            exp_val = exp_val * 10 + @as(i32, s[i] - '0');
            if (exp_val > 250) return null;
        }
        if (i == exp_start) return null;
        if (neg_exp) exp_val = -exp_val;
    }
    if (i != s.len) return null;
    if (exp_val < -250 or exp_val > 250) return null;
    const fs = first_sig orelse return if (neg) -0.0 else 0.0;
    if (last_sig - fs + 1 > 14) return null;
    // Compute exact Clinger fast path when all significant digits fit in `mantissa`
    // (`mantissa_digits <= 14 < 15`, so no significant digits were truncated) and
    // net decimal shift `total_exp` is within exact IEEE-754 powers of 10 (`[-22, 22]`).
    const total_exp: i32 = exp_val - frac_digits + @as(i32, @intCast(digit_pos - fs - mantissa_digits));
    if (mantissa_digits <= 14 and total_exp >= -22 and total_exp <= 22) {
        const base: f64 = @floatFromInt(mantissa);
        const scaled: f64 = if (total_exp >= 0)
            base * pow10_exact[@intCast(total_exp)]
        else
            base / pow10_exact[@intCast(-total_exp)];
        return if (neg) -scaled else scaled;
    }
    const fv = std.fmt.parseFloat(f64, s) catch return null;
    if (!std.math.isFinite(fv)) return null;
    return fv;
}

fn tryPackNumericArray(scratch: A, items: []const std.json.Value, left_nodes: *usize, depth: usize, max_depth: usize) !?Value {
    if (items.len < pack_numeric_array_min_len or items.len > std.math.maxInt(u32)) return null;
    switch (items[0]) {
        .float, .integer, .number_string => {},
        else => return null,
    }
    if (items.len > left_nodes.* or depth >= max_depth) return error.ValueLimitExceeded;
    const raw = try scratch.alloc(u8, try std.math.mul(usize, items.len, 8));
    var packed_ok = false;
    defer if (!packed_ok) scratch.free(raw);
    for (items, 0..) |it, idx| {
        const fv: f64 = switch (it) {
            .float => |f| blk_f: {
                if (!std.math.isFinite(f)) return null;
                break :blk_f f;
            },
            .integer => |iv| blk_i: {
                if (iv > 9_007_199_254_740_992 or iv < -9_007_199_254_740_992) return null;
                break :blk_i @floatFromInt(iv);
            },
            .number_string => |s| parseLosslessF64Decimal(s) orelse return null,
            else => return null,
        };
        std.mem.writeInt(u64, raw[idx * 8 ..][0..8], @bitCast(fv), .little);
    }
    packed_ok = true;
    left_nodes.* -= items.len;
    return .{ .packed_numbers = .{ .element = .f64, .count = @intCast(items.len), .bytes = raw } };
}

/// Converts a parsed `std.json.Value` tree directly into canonical `wire.values.Value`
/// without re-serializing or re-parsing JSON text. Handles `.number_string` (lossless),
/// `.integer`, and `.float` (rejecting NaN/Inf). When `copy_strings` is `false`, string
/// slices and object keys borrow directly from `input` (caller must keep `input` alive).
pub fn convertValueWithBudget(
    scratch: A,
    input: std.json.Value,
    left_nodes: *usize,
    start_depth: usize,
    max_depth: usize,
    copy_strings: bool,
) !Value {
    var root: Value = undefined;
    var stack: std.ArrayList(Convert) = .empty;
    defer stack.deinit(scratch);
    try stack.append(scratch, .{ .source = input, .target = &root, .depth = start_depth });
    while (stack.pop()) |task| {
        if (left_nodes.* == 0 or task.depth > max_depth) return error.ValueLimitExceeded;
        left_nodes.* -= 1;
        task.target.* = switch (task.source) {
            .null => .null,
            .bool => |b| .{ .bool = b },
            .string => |s| .{ .string = if (copy_strings) try scratch.dupe(u8, s) else s },
            .number_string => |s| blk: {
                const n = try canonical.Decimal.parse(scratch, s);
                break :blk .{ .decimal = .{ .negative = n.negative, .coefficient = n.coefficient(), .exponent = n.power() } };
            },
            .integer => |iv| blk: {
                var num_buf: [32]u8 = undefined;
                const s = std.fmt.bufPrint(&num_buf, "{d}", .{iv}) catch unreachable;
                const n = try canonical.Decimal.parse(scratch, s);
                break :blk .{ .decimal = .{ .negative = n.negative, .coefficient = n.coefficient(), .exponent = n.power() } };
            },
            .float => |fv| blk: {
                if (!std.math.isFinite(fv)) return error.InvalidNumber;
                var num_buf: [64]u8 = undefined;
                const s = std.fmt.bufPrint(&num_buf, "{e}", .{fv}) catch return error.InvalidNumber;
                const n = try canonical.Decimal.parse(scratch, s);
                break :blk .{ .decimal = .{ .negative = n.negative, .coefficient = n.coefficient(), .exponent = n.power() } };
            },
            .array => |items| blk: {
                if (items.items.len > left_nodes.*) return error.ValueLimitExceeded;
                if (try tryPackNumericArray(scratch, items.items, left_nodes, task.depth, max_depth)) |packed_val| {
                    break :blk packed_val;
                }
                const out = try scratch.alloc(Value, items.items.len);
                const depth = try std.math.add(usize, task.depth, 1);
                for (out, items.items) |*target, source| try stack.append(scratch, .{ .source = source, .target = target, .depth = depth });
                break :blk .{ .array = .{ .items = out } };
            },
            .object => |object| blk: {
                if (object.count() > left_nodes.*) return error.ValueLimitExceeded;
                const Pair = struct { key: []const u8, value: std.json.Value };
                const pairs = try scratch.alloc(Pair, object.count());
                for (pairs, object.keys(), object.values()) |*p, key, v| p.* = .{ .key = key, .value = v };
                std.mem.sort(Pair, pairs, {}, struct {
                    fn less(_: void, x: Pair, y: Pair) bool {
                        return std.mem.order(u8, x.key, y.key) == .lt;
                    }
                }.less);
                const out = try scratch.alloc(values.Entry, pairs.len);
                const depth = try std.math.add(usize, task.depth, 1);
                for (out, pairs) |*target, pair| {
                    target.key = if (copy_strings) try scratch.dupe(u8, pair.key) else pair.key;
                    try stack.append(scratch, .{ .source = pair.value, .target = &target.value, .depth = depth });
                }
                break :blk .{ .object = .{ .entries = out } };
            },
        };
    }
    return root;
}

pub fn convertValue(scratch: A, input: std.json.Value, limits: values.Limits) !Value {
    var left = limits.nodes;
    return convertValueWithBudget(scratch, input, &left, 0, limits.depth, false);
}

/// Parses a single RFC 8259 numeric string directly into a canonical `wire.values.Value.decimal`
/// without constructing or parsing a JSON document.
pub fn parseNumberValue(scratch: A, text: []const u8) !Value {
    const n = try canonical.Decimal.parse(scratch, text);
    return .{ .decimal = .{ .negative = n.negative, .coefficient = n.coefficient(), .exponent = n.power() } };
}

pub const Document = struct {
    arena: std.heap.ArenaAllocator,
    value: Value,
    pub fn parse(a: A, text: []const u8, limits: values.Limits) !Document {
        var parse_arena = std.heap.ArenaAllocator.init(a);
        defer parse_arena.deinit();
        const input = parseStrictValueBorrowedWithMaxDepth(parse_arena.allocator(), text, limits.depth +| 1) catch |err| switch (err) {
            error.JsonTooDeep => return error.ValueLimitExceeded,
            else => |e| return e,
        };
        var arena = std.heap.ArenaAllocator.init(a);
        errdefer arena.deinit();
        var left = limits.nodes;
        const root = try convertValueWithBudget(arena.allocator(), input, &left, 0, limits.depth, true);
        return .{ .arena = arena, .value = root };
    }
    pub fn deinit(self: *Document) void {
        self.arena.deinit();
        self.* = undefined;
    }
};
const Emit = union(enum) { value: *const Value, field: *const values.Entry, end_array, end_object };
pub fn stringify(a: A, root: *const Value) ![]u8 {
    var out: std.Io.Writer.Allocating = .init(a);
    defer out.deinit();
    var json = std.json.Stringify{ .writer = &out.writer };
    var stack: std.ArrayList(Emit) = .empty;
    defer stack.deinit(a);
    try stack.append(a, .{ .value = root });
    while (stack.pop()) |task| {
        const value = switch (task) {
            .end_array => {
                try json.endArray();
                continue;
            },
            .end_object => {
                try json.endObject();
                continue;
            },
            .field => |e| blk: {
                try json.objectField(e.key);
                break :blk &e.value;
            },
            .value => |v| v,
        };
        switch (value.*) {
            .null => try json.write(null),
            .bool => |b| try json.write(b),
            .string => |s| try json.write(s),
            .binary => |data| {
                try json.beginWriteRaw();
                try out.writer.writeByte('"');
                var offset: usize = 0;
                while (offset < data.len) {
                    const n = @min(@as(usize, 3), data.len - offset);
                    var text: [4]u8 = undefined;
                    try out.writer.writeAll(std.base64.standard.Encoder.encode(&text, data[offset..][0..n]));
                    offset += n;
                }
                try out.writer.writeByte('"');
                json.endWriteRaw();
            },
            .decimal => |d| {
                try d.validate();
                try json.print("{s}{s}e{s}", .{ if (d.negative) "-" else "", d.coefficient, d.exponent });
            },
            .array => |items| {
                try json.beginArray();
                try stack.append(a, .end_array);
                var i = items.items.len;
                while (i != 0) {
                    i -= 1;
                    try stack.append(a, .{ .value = &items.items[i] });
                }
            },
            .object => |object| {
                try json.beginObject();
                try stack.append(a, .end_object);
                var i = object.entries.len;
                while (i != 0) {
                    i -= 1;
                    try stack.append(a, .{ .field = &object.entries[i] });
                }
            },
            .packed_numbers => |p| {
                try p.validate();
                try json.beginArray();
                var i: usize = 0;
                while (i < p.bytes.len) : (i += p.element.width()) {
                    const data = p.bytes[i..];
                    switch (p.element) {
                        .i64 => try json.write(std.mem.readInt(i64, data[0..8], .little)),
                        .u64 => try json.write(std.mem.readInt(u64, data[0..8], .little)),
                        .f32 => try json.print("{e}", .{@as(f32, @bitCast(std.mem.readInt(u32, data[0..4], .little)))}),
                        .f64 => try json.print("{e}", .{@as(f64, @bitCast(std.mem.readInt(u64, data[0..8], .little)))}),
                    }
                }
                try json.endArray();
            },
        }
    }
    return out.toOwnedSlice();
}
test "JSON adapter keeps exact numbers and canonical object order" {
    var doc = try Document.parse(std.testing.allocator, "{\"z\":18446744073709551615,\"a\":[-0,1e-3]}", .{ .nodes = 5, .depth = 2 });
    defer doc.deinit();
    try std.testing.expectEqualStrings("18446744073709551615", doc.value.object.get("z").?.decimal.coefficient);
    const text = try stringify(std.testing.allocator, &doc.value);
    defer std.testing.allocator.free(text);
    try std.testing.expectEqualStrings("{\"a\":[-0e0,1e-3],\"z\":18446744073709551615e0}", text);
}

test "convertValueWithBudget converts parsed std.json.Value (integer, float, number_string) without re-parsing" {
    const a = std.testing.allocator;
    // 1. Standard parsed numbers (`.integer` / `.float`, including extreme finite exponents)
    var parsed = try std.json.parseFromSlice(std.json.Value, a, "{\"b\":3.25,\"a\":-42,\"big\":1e100,\"tiny\":-1.5e-100,\"c\":[true,null,\"hi\"]}", .{});
    defer parsed.deinit();
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    var left: usize = 16;
    const val = try convertValueWithBudget(arena.allocator(), parsed.value, &left, 0, 4, true);
    try std.testing.expectEqualStrings("42", val.object.get("a").?.decimal.coefficient);
    try std.testing.expect(val.object.get("a").?.decimal.negative);
    try std.testing.expectEqualStrings("325", val.object.get("b").?.decimal.coefficient);
    try std.testing.expectEqualStrings("-2", val.object.get("b").?.decimal.exponent);
    try std.testing.expectEqualStrings("1", val.object.get("big").?.decimal.coefficient);
    try std.testing.expectEqualStrings("100", val.object.get("big").?.decimal.exponent);
    try std.testing.expect(val.object.get("tiny").?.decimal.negative);
    try std.testing.expectEqualStrings("hi", val.object.get("c").?.array.items[2].string);

    // 2. Non-finite float rejected cleanly
    var left2: usize = 4;
    try std.testing.expectError(error.InvalidNumber, convertValueWithBudget(arena.allocator(), .{ .float = std.math.nan(f64) }, &left2, 0, 2, true));
    left2 = 4;
    try std.testing.expectError(error.InvalidNumber, convertValueWithBudget(arena.allocator(), .{ .float = std.math.inf(f64) }, &left2, 0, 2, true));

    // 3. Limits enforced identically to `Document.parse`
    var left3: usize = 3;
    try std.testing.expectError(error.ValueLimitExceeded, convertValueWithBudget(arena.allocator(), parsed.value, &left3, 0, 4, true));
}

test "Document.parse packs 16+ lossless float arrays into packed_numbers while preserving precision and limits" {
    const a = std.testing.allocator;
    // 1. 32-dim vector array packs into `.packed_numbers(.f64)` with exact length & values
    var buf: std.ArrayList(u8) = .empty;
    defer buf.deinit(a);
    try buf.appendSlice(a, "{\"emb\":[");
    for (0..32) |i| {
        if (i != 0) try buf.append(a, ',');
        var nb: [32]u8 = undefined;
        const s = try std.fmt.bufPrint(&nb, "{d:.4}", .{@as(f64, @floatFromInt(@as(i32, @intCast(i)) - 16)) * 0.0625});
        try buf.appendSlice(a, s);
    }
    try buf.appendSlice(a, "]}");
    var doc = try Document.parse(a, buf.items, .{ .nodes = 64, .depth = 4 });
    defer doc.deinit();
    const emb = doc.value.object.get("emb").?;
    try std.testing.expect(emb == .packed_numbers);
    try std.testing.expectEqual(values.NumberType.f64, emb.packed_numbers.element);
    try std.testing.expectEqual(@as(u32, 32), emb.packed_numbers.count);
    // Node budget and depth limit still enforced on packed arrays
    try std.testing.expectError(error.ValueLimitExceeded, Document.parse(a, buf.items, .{ .nodes = 10, .depth = 4 }));
    try std.testing.expectError(error.ValueLimitExceeded, Document.parse(a, buf.items, .{ .nodes = 64, .depth = 1 }));

    // 2. High-precision 19-digit decimal or u64 > 2^53 inside 16+ array falls back losslessly to `.array`
    var hi: std.ArrayList(u8) = .empty;
    defer hi.deinit(a);
    try hi.appendSlice(a, "{\"vals\":[");
    for (0..15) |i| {
        if (i != 0) try hi.append(a, ',');
        try hi.appendSlice(a, "1.5");
    }
    try hi.appendSlice(a, ",18446744073709551615]}");
    var hi_doc = try Document.parse(a, hi.items, .{ .nodes = 64, .depth = 4 });
    defer hi_doc.deinit();
    const vals = hi_doc.value.object.get("vals").?;
    try std.testing.expect(vals == .array);
    try std.testing.expectEqualStrings("18446744073709551615", vals.array.items[15].decimal.coefficient);

    // 3. Packed f64 stringify uses scientific notation (never decimal-expanding 1e20/1e250)
    var sci_buf: std.ArrayList(u8) = .empty;
    defer sci_buf.deinit(a);
    try sci_buf.appendSlice(a, "[1e20,1e250,1e-250");
    for (0..13) |_| try sci_buf.appendSlice(a, ",0");
    try sci_buf.append(a, ']');
    var sci_doc = try Document.parse(a, sci_buf.items, .{ .nodes = 64, .depth = 4 });
    defer sci_doc.deinit();
    try std.testing.expect(sci_doc.value == .packed_numbers);
    const sci_str = try stringify(a, &sci_doc.value);
    defer a.free(sci_str);
    try std.testing.expect(sci_str.len < 256);
    try std.testing.expect(std.mem.indexOf(u8, sci_str, "1e20") != null);
    try std.testing.expect(std.mem.indexOf(u8, sci_str, "1e250") != null);

    // 4. Depth limit takes precedence over non-finite float inside 16+ array
    var nan_arr = std.json.Array.init(a);
    defer nan_arr.deinit();
    try nan_arr.append(.{ .float = std.math.nan(f64) });
    for (0..15) |_| try nan_arr.append(.{ .string = "x" });
    var depth_arena = std.heap.ArenaAllocator.init(a);
    defer depth_arena.deinit();
    var depth_left: usize = 64;
    try std.testing.expectError(error.ValueLimitExceeded, convertValueWithBudget(depth_arena.allocator(), .{ .array = nan_arr }, &depth_left, 0, 0, true));

    // 5. ZS-378: Deep nesting (10,000 levels) rejected iteratively with zero stack recursion,
    //    and `Document.parse` owns all strings independently after `text` is freed.
    {
        var deep_buf: std.ArrayList(u8) = .empty;
        defer deep_buf.deinit(a);
        for (0..10_000) |_| try deep_buf.append(a, '[');
        for (0..10_000) |_| try deep_buf.append(a, ']');
        try std.testing.expectError(error.ValueLimitExceeded, Document.parse(a, deep_buf.items, .{ .nodes = 64, .depth = 32 }));

        const owned_in = try a.dupe(u8, "{\"msg\":\"hello-owned\",\"n\":42}");
        var owned_doc = try Document.parse(a, owned_in, .{ .nodes = 16, .depth = 4 });
        a.free(owned_in);
        defer owned_doc.deinit();
        try std.testing.expectEqualStrings("hello-owned", owned_doc.value.object.get("msg").?.string);
    }
}
