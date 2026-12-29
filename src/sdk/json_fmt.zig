//! Shared strict JSON / hex parsing and formatting primitives (`ZS-315`).
//!
//! Single-SSOT utility module used across `burnish_client` SDK (`dsl`, `result_json`),
//! `c_client`, `http_gateway`, and `cli`.
const std = @import("std");
const protocol_json = @import("../protocol/client/json.zig");
const A = std.mem.Allocator;

pub const hex_alphabet = "0123456789abcdef";

/// Single-SSOT strict borrowed JSON parser primitives (`protocol/client/json.zig`).
pub const max_json_depth = protocol_json.max_json_depth;
pub const parseValueFromScanner = protocol_json.parseValueFromScanner;
pub const parseStrictValueBorrowedWithMaxDepth = protocol_json.parseStrictValueBorrowedWithMaxDepth;
pub const parseStrictValueBorrowed = protocol_json.parseStrictValueBorrowed;
pub const skipStrictValue = protocol_json.skipStrictValue;

/// Strict unsigned base-10 integer parser accepting ONLY `1*DIGIT` (ASCII `'0'..'9'`).
/// Rejects signs (`+`/`-`), Zig underscores (`_`), whitespace, and empty strings.
pub fn parseStrictDecimal(comptime T: type, s: []const u8) !T {
    if (s.len == 0) return error.InvalidNumber;
    for (s) |ch| {
        if (ch < '0' or ch > '9') return error.InvalidNumber;
    }
    return std.fmt.parseInt(T, s, 10) catch return error.InvalidNumber;
}

/// Strict signed base-10 integer parser accepting optional leading `'-'` + `1*DIGIT`.
pub fn parseStrictSignedDecimal(comptime T: type, s: []const u8) !T {
    if (s.len == 0) return error.InvalidNumber;
    const digits = if (s[0] == '-') s[1..] else s;
    if (digits.len == 0) return error.InvalidNumber;
    for (digits) |ch| {
        if (ch < '0' or ch > '9') return error.InvalidNumber;
    }
    return std.fmt.parseInt(T, s, 10) catch return error.InvalidNumber;
}

pub fn jsonToUnsigned(comptime T: type, val: std.json.Value) !T {
    return switch (val) {
        .integer => |i| std.math.cast(T, i) orelse error.InvalidNumber,
        .number_string => |s| parseStrictDecimal(T, s),
        else => error.InvalidNumber,
    };
}

pub fn jsonToSigned(comptime T: type, val: std.json.Value) !T {
    return switch (val) {
        .integer => |i| std.math.cast(T, i) orelse error.InvalidNumber,
        .number_string => |s| parseStrictSignedDecimal(T, s),
        else => error.InvalidNumber,
    };
}

pub fn jsonToF64(val: std.json.Value) !f64 {
    const f: f64 = switch (val) {
        .float => |x| x,
        .integer => |i| @floatFromInt(i),
        .number_string => |s| blk: {
            if (s.len == 0) return error.InvalidNumber;
            // Reject Zig underscores or non-JSON float syntax (e.g. inf/nan/hex).
            for (s) |ch| {
                const ok = (ch >= '0' and ch <= '9') or ch == '-' or ch == '+' or ch == '.' or ch == 'e' or ch == 'E';
                if (!ok) return error.InvalidNumber;
            }
            break :blk std.fmt.parseFloat(f64, s) catch return error.InvalidNumber;
        },
        else => return error.InvalidNumber,
    };
    if (!std.math.isFinite(f)) return error.InvalidNumber;
    return f;
}

pub fn jsonToF32(val: std.json.Value) !f32 {
    const f = try jsonToF64(val);
    const f32v: f32 = @floatCast(f);
    if (!std.math.isFinite(f32v)) return error.InvalidNumber;
    return f32v;
}

pub fn checkAllowedKeys(obj: std.json.ObjectMap, allowed: []const []const u8) !void {
    var it = obj.iterator();
    while (it.next()) |entry| {
        const k = entry.key_ptr.*;
        var found = false;
        for (allowed) |ak| {
            if (std.mem.eql(u8, k, ak)) {
                found = true;
                break;
            }
        }
        if (!found) return error.UnknownField;
    }
}

pub fn encodeHexBuf(out: []u8, src: []const u8) []const u8 {
    std.debug.assert(out.len >= src.len * 2);
    for (src, 0..) |b, i| {
        out[i * 2] = hex_alphabet[b >> 4];
        out[i * 2 + 1] = hex_alphabet[b & 0x0f];
    }
    return out[0 .. src.len * 2];
}

pub fn writeHexString(w: *std.Io.Writer, src: []const u8) !void {
    try w.writeByte('"');
    for (src) |b| {
        try w.writeByte(hex_alphabet[b >> 4]);
        try w.writeByte(hex_alphabet[b & 0x0f]);
    }
    try w.writeByte('"');
}

pub fn hexNibble(ch: u8) !u4 {
    return switch (ch) {
        '0'...'9' => @intCast(ch - '0'),
        'a'...'f' => @intCast(ch - 'a' + 10),
        'A'...'F' => @intCast(ch - 'A' + 10),
        else => error.InvalidHex,
    };
}

pub fn decodeHexFixed(comptime N: usize, text: []const u8) ![N]u8 {
    if (text.len != N * 2) return error.InvalidHex;
    var out: [N]u8 = undefined;
    for (0..N) |i| {
        const hi = try hexNibble(text[i * 2]);
        const lo = try hexNibble(text[i * 2 + 1]);
        out[i] = (@as(u8, hi) << 4) | @as(u8, lo);
    }
    return out;
}

pub fn decodeHexAlloc(a: A, text: []const u8) ![]u8 {
    if (text.len % 2 != 0) return error.InvalidHex;
    const out = try a.alloc(u8, text.len / 2);
    errdefer a.free(out);
    for (0..out.len) |i| {
        const hi = try hexNibble(text[i * 2]);
        const lo = try hexNibble(text[i * 2 + 1]);
        out[i] = (@as(u8, hi) << 4) | @as(u8, lo);
    }
    return out;
}

pub fn writeJsonString(w: *std.Io.Writer, value: []const u8) !void {
    try std.json.Stringify.encodeJsonString(value, .{}, w);
}

test "sdk.json_fmt hex, strict numbers, and depth checks" {
    const a = std.testing.allocator;
    const raw = [16]u8{ 0, 1, 2, 15, 16, 255, 0xab, 0xcd, 1, 2, 3, 4, 5, 6, 7, 8 };
    var hex_buf: [32]u8 = undefined;
    const hex = encodeHexBuf(&hex_buf, &raw);
    const decoded = try decodeHexFixed(16, hex);
    try std.testing.expectEqualSlices(u8, &raw, &decoded);
    try std.testing.expectError(error.InvalidHex, decodeHexFixed(16, "zz"));

    const dyn = try decodeHexAlloc(a, "deAD");
    defer a.free(dyn);
    try std.testing.expectEqualSlices(u8, &.{ 0xde, 0xad }, dyn);
    try std.testing.expectError(error.InvalidHex, decodeHexAlloc(a, "abc"));

    try std.testing.expectEqual(@as(u64, 42), try parseStrictDecimal(u64, "42"));
    try std.testing.expectError(error.InvalidNumber, parseStrictDecimal(u64, "4_2"));
    try std.testing.expectError(error.InvalidNumber, parseStrictDecimal(u64, "+1"));
    try std.testing.expectEqual(@as(i64, -7), try parseStrictSignedDecimal(i64, "-7"));
    try std.testing.expectError(error.InvalidNumber, parseStrictSignedDecimal(i64, "-"));
    try std.testing.expectError(error.InvalidNumber, jsonToF64(.{ .number_string = "NaN" }));
}

test "ZS-352 sdk.json_fmt parseStrictValueBorrowed borrows slices and enforces duplicate/depth/syntax contracts" {
    const a = std.testing.allocator;
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const aa = arena.allocator();

    const raw = "{\"key\":\"plain\",\"esc\":\"a\\nb\",\"nums\":[1,2.5,-3e2],\"empty_arr\":[],\"empty_obj\":{},\"flags\":[true,false,null]}";
    const v = try parseStrictValueBorrowed(aa, raw);
    const o = v.object;
    // Unescaped strings and raw number strings must point directly into `raw` (zero copy!).
    const key_s = o.get("key").?.string;
    try std.testing.expect(@intFromPtr(key_s.ptr) >= @intFromPtr(raw.ptr) and @intFromPtr(key_s.ptr) < @intFromPtr(raw.ptr) + raw.len);
    try std.testing.expectEqualStrings("plain", key_s);
    try std.testing.expectEqualStrings("a\nb", o.get("esc").?.string);
    const nums = o.get("nums").?.array.items;
    try std.testing.expectEqual(@as(usize, 3), nums.len);
    try std.testing.expectEqualStrings("2.5", nums[1].number_string);
    try std.testing.expect(@intFromPtr(nums[1].number_string.ptr) >= @intFromPtr(raw.ptr) and @intFromPtr(nums[1].number_string.ptr) < @intFromPtr(raw.ptr) + raw.len);
    try std.testing.expectEqual(@as(usize, 0), o.get("empty_arr").?.array.items.len);
    try std.testing.expectEqual(@as(usize, 0), o.get("empty_obj").?.object.count());

    // Duplicate keys (plain and unicode-escaped) must be rejected.
    try std.testing.expectError(error.DuplicateField, parseStrictValueBorrowed(aa, "{\"a\":1,\"a\":2}"));
    try std.testing.expectError(error.DuplicateField, parseStrictValueBorrowed(aa, "{\"a\":1,\"\\u0061\":2}"));
    // Trailing garbage and invalid syntax must be rejected.
    try std.testing.expectError(error.SyntaxError, parseStrictValueBorrowed(aa, "{\"a\":1} trailing"));
    try std.testing.expectError(error.UnexpectedEndOfInput, parseStrictValueBorrowed(aa, ""));

    // Depth limit enforced inline.
    var deep: std.ArrayList(u8) = .empty;
    defer deep.deinit(a);
    for (0..max_json_depth + 1) |_| try deep.append(a, '[');
    for (0..max_json_depth + 1) |_| try deep.append(a, ']');
    try std.testing.expectError(error.JsonTooDeep, parseStrictValueBorrowed(aa, deep.items));

    // ZS-378: skipStrictValue enforces full duplicate-key, max_value_len, and max_depth parity.
    {
        var sc_ok = std.json.Scanner.initCompleteInput(a, raw);
        defer sc_ok.deinit();
        try skipStrictValue(aa, &sc_ok, max_json_depth, std.json.default_max_value_len);
        try std.testing.expectEqual(std.json.Token.end_of_document, try sc_ok.next());

        var sc_dup = std.json.Scanner.initCompleteInput(a, "{\"outer\":[{\"a\":1,\"\\u0061\":2}]}");
        defer sc_dup.deinit();
        try std.testing.expectError(error.DuplicateField, skipStrictValue(aa, &sc_dup, max_json_depth, std.json.default_max_value_len));

        var sc_len = std.json.Scanner.initCompleteInput(a, "{\"k\":\"0123456789\"}");
        defer sc_len.deinit();
        try std.testing.expectError(error.ValueTooLong, skipStrictValue(aa, &sc_len, max_json_depth, 5));

        var sc_parse_len = std.json.Scanner.initCompleteInput(a, "{\"k\":\"0123456789\"}");
        defer sc_parse_len.deinit();
        try std.testing.expectError(error.ValueTooLong, parseValueFromScanner(aa, &sc_parse_len, max_json_depth, 5));

        var sc_key_len = std.json.Scanner.initCompleteInput(a, "{\"0123456789\":1}");
        defer sc_key_len.deinit();
        try std.testing.expectError(error.ValueTooLong, parseValueFromScanner(aa, &sc_key_len, max_json_depth, 5));

        var sc_deep = std.json.Scanner.initCompleteInput(a, "[[[[1]]]]");
        defer sc_deep.deinit();
        try std.testing.expectError(error.JsonTooDeep, skipStrictValue(aa, &sc_deep, 3, std.json.default_max_value_len));
    }
}

/// Allocator wrapper that zeroes every released buffer via `std.crypto.secureZero`
/// before returning it to `child`. Rejects in-place shrinking and `remap` so any
/// growth copy or shrink falls back to `alloc + memcpy + free`, ensuring old secret
/// bytes are never left unzeroed in backing slabs (e.g. `ArenaAllocator` slabs).
pub const ScrubbingAllocator = struct {
    child: A,

    pub fn init(child: A) ScrubbingAllocator {
        return .{ .child = child };
    }

    pub fn allocator(self: *ScrubbingAllocator) A {
        return .{
            .ptr = self,
            .vtable = &vtable,
        };
    }

    const vtable: A.VTable = .{
        .alloc = allocFn,
        .resize = resizeFn,
        .remap = remapFn,
        .free = freeFn,
    };

    fn allocFn(ctx: *anyopaque, len: usize, alignment: std.mem.Alignment, ret_addr: usize) ?[*]u8 {
        const self: *ScrubbingAllocator = @ptrCast(@alignCast(ctx));
        return self.child.rawAlloc(len, alignment, ret_addr);
    }

    fn resizeFn(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) bool {
        if (new_len < memory.len) return false;
        const self: *ScrubbingAllocator = @ptrCast(@alignCast(ctx));
        return self.child.rawResize(memory, alignment, new_len, ret_addr);
    }

    fn remapFn(_: *anyopaque, _: []u8, _: std.mem.Alignment, _: usize, _: usize) ?[*]u8 {
        return null;
    }

    fn freeFn(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, ret_addr: usize) void {
        const self: *ScrubbingAllocator = @ptrCast(@alignCast(ctx));
        std.crypto.secureZero(u8, memory);
        self.child.rawFree(memory, alignment, ret_addr);
    }
};

test "ZS-391 ScrubbingAllocator zeroes backing slabs on free and arena deinit" {
    var backing: [4096]u8 = undefined;
    @memset(&backing, 0xAA);
    var fba = std.heap.FixedBufferAllocator.init(&backing);
    var scrub = ScrubbingAllocator.init(fba.allocator());
    {
        var arena = std.heap.ArenaAllocator.init(scrub.allocator());
        defer arena.deinit();
        const s = try arena.allocator().dupe(u8, "super-secret-password-12345");
        try std.testing.expect(std.mem.indexOf(u8, &backing, "super-secret-password-12345") != null);
        _ = s;
    }
    try std.testing.expect(std.mem.indexOf(u8, &backing, "super-secret-password-12345") == null);
}
