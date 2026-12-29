//! Exact JSON decimal decomposition shared by input identity and typed integers.
const std = @import("std");
const A = std.mem.Allocator;

/// Maximum significant base-10 digits permitted in a JSON decimal exponent.
/// Bounds BigInt parsing/formatting to at most 4 limbs (constant time), preventing
/// O(N^2) BigInt CPU/memory DoS while preserving huge canonical exponents (e.g. 10^40).
pub const max_exponent_digits: usize = 64;

pub const Decimal = struct {
    allocator: A,
    negative: bool,
    digits: []u8,
    first: usize,
    end: usize,
    exponent: ?[]u8,
    pub fn coefficient(self: Decimal) []const u8 {
        return if (self.first == self.end) "0" else self.digits[self.first..self.end];
    }
    pub fn power(self: Decimal) []const u8 {
        return self.exponent orelse "0";
    }
    pub fn deinit(self: *Decimal) void {
        self.allocator.free(self.digits);
        if (self.exponent) |exponent| self.allocator.free(exponent);
    }
    /// Strictly validates RFC 8259 number grammar without f64 conversion and bounds
    /// exponent digit count to prevent O(N^2) BigInt DoS.
    pub fn parse(a: A, text: []const u8) !Decimal {
        if (text.len == 0) return error.InvalidNumber;
        var pos: usize = 0;
        const negative = text[pos] == '-';
        if (negative) {
            pos += 1;
            if (pos == text.len) return error.InvalidNumber;
        }
        const mantissa_start = pos;
        // Integer part: "0" / ( digit1-9 *DIGIT )
        if (text[pos] == '0') {
            pos += 1;
        } else if (text[pos] >= '1' and text[pos] <= '9') {
            while (pos < text.len and text[pos] >= '0' and text[pos] <= '9') : (pos += 1) {}
        } else {
            return error.InvalidNumber;
        }
        // Optional fraction part: "." 1*DIGIT
        var fractional: usize = 0;
        var has_point = false;
        if (pos < text.len and text[pos] == '.') {
            has_point = true;
            pos += 1;
            const frac_start = pos;
            while (pos < text.len and text[pos] >= '0' and text[pos] <= '9') : (pos += 1) {}
            if (pos == frac_start) return error.InvalidNumber;
            fractional = pos - frac_start;
        }
        const mantissa = text[mantissa_start..pos];
        // Optional exponent part: ("e" / "E") [ "-" / "+" ] 1*DIGIT
        var exp_neg = false;
        var exp_sig: []const u8 = "";
        if (pos < text.len and (text[pos] == 'e' or text[pos] == 'E')) {
            pos += 1;
            if (pos == text.len) return error.InvalidNumber;
            if (text[pos] == '+') {
                pos += 1;
            } else if (text[pos] == '-') {
                exp_neg = true;
                pos += 1;
            }
            const exp_start = pos;
            while (pos < text.len and text[pos] >= '0' and text[pos] <= '9') : (pos += 1) {}
            if (pos == exp_start) return error.InvalidNumber;
            var nz = exp_start;
            while (nz < pos and text[nz] == '0') : (nz += 1) {}
            exp_sig = text[nz..pos];
            if (exp_sig.len > max_exponent_digits) return error.InputTooLarge;
        }
        if (pos != text.len) return error.InvalidNumber;

        const digits = try a.alloc(u8, mantissa.len - @intFromBool(has_point));
        errdefer a.free(digits);
        var count: usize = 0;
        for (mantissa) |digit| if (digit != '.') {
            digits[count] = digit;
            count += 1;
        };
        var first: usize = 0;
        while (first < count and digits[first] == '0') : (first += 1) {}
        if (first == count) {
            return .{ .allocator = a, .negative = negative, .digits = digits, .first = first, .end = first, .exponent = null };
        }
        var end = count;
        while (digits[end - 1] == '0') : (end -= 1) {}

        const trailing = std.math.cast(isize, count - end) orelse return error.InputTooLarge;
        const fraction = std.math.cast(isize, fractional) orelse return error.InputTooLarge;
        const delta: i128 = @as(i128, trailing) - @as(i128, fraction);

        const exp_slice: ?[]u8 = if (exp_sig.len <= 18) blk: {
            const mag: i128 = if (exp_sig.len == 0) 0 else std.fmt.parseInt(i128, exp_sig, 10) catch unreachable;
            const total: i128 = (if (exp_neg) -mag else mag) + delta;
            break :blk if (total == 0) null else try std.fmt.allocPrint(a, "{d}", .{total});
        } else blk: {
            var exponent = try std.math.big.int.Managed.initSet(a, 0);
            defer exponent.deinit();
            try exponent.setString(10, exp_sig);
            if (exp_neg) exponent.negate();
            try exponent.addScalar(&exponent, trailing - fraction);
            break :blk if (exponent.eqlZero()) null else try exponent.toString(a, 10, .lower);
        };
        return .{ .allocator = a, .negative = negative, .digits = digits, .first = first, .end = end, .exponent = exp_slice };
    }
};

test "Decimal.parse enforces strict RFC 8259 grammar and bounds exponent size" {
    const a = std.testing.allocator;
    for ([_][]const u8{
        "",
        "-",
        "+1",
        "00",
        "01",
        "-01",
        "1.",
        ".5",
        "-.5",
        "1..2",
        "1e",
        "1e+",
        "1e-",
        "0e",
        "0e+",
        "1e1.5",
        "1e1a",
        "1a",
    }) |bad| {
        try std.testing.expectError(error.InvalidNumber, Decimal.parse(a, bad));
    }

    // Huge exponent > max_exponent_digits rejected in O(1) without BigInt DoS.
    var huge_exp: [2 + max_exponent_digits + 1]u8 = undefined;
    huge_exp[0] = '1';
    huge_exp[1] = 'e';
    @memset(huge_exp[2..], '9');
    try std.testing.expectError(error.InputTooLarge, Decimal.parse(a, &huge_exp));
    huge_exp[0] = '0';
    try std.testing.expectError(error.InputTooLarge, Decimal.parse(a, &huge_exp));

    // Leading zeros on exponent strip linearly and valid 39-digit exponents stay exact.
    const exp39 = "100000000000000000000000000000000000000"; // 10^38 (39 digits)
    var padded_exp: [2 + 100 + exp39.len]u8 = undefined;
    padded_exp[0] = '1';
    padded_exp[1] = 'e';
    @memset(padded_exp[2 .. 2 + 100], '0');
    @memcpy(padded_exp[2 + 100 ..], exp39);
    var d1 = try Decimal.parse(a, &padded_exp);
    defer d1.deinit();
    var d2 = try Decimal.parse(a, "10e99999999999999999999999999999999999999");
    defer d2.deinit();
    try std.testing.expectEqualStrings(d1.coefficient(), d2.coefficient());
    try std.testing.expectEqualStrings(d1.power(), d2.power());

    var d3 = try Decimal.parse(a, "-0.000e-000");
    defer d3.deinit();
    try std.testing.expect(d3.negative);
    try std.testing.expectEqualStrings("0", d3.coefficient());
    try std.testing.expectEqualStrings("0", d3.power());
}
