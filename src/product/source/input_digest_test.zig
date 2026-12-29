const std = @import("std");
const input = @import("input_digest.zig");
const digest_proto = @import("../../protocol/client/digest.zig");
const Envelope = struct { header: input.Header, body: ?[]const u8 = null };
const computePrepared = input.computePrepared;

fn makeBody(a: std.mem.Allocator, json_str: []const u8) !*input.PreparedBody {
    const json_mod = @import("../../protocol/client/json.zig");
    const val_mod = @import("../../protocol/client/value.zig");
    const bytes_mod = @import("../../protocol/client/bytes.zig");
    const lim = val_mod.Limits{ .nodes = json_str.len + 16, .depth = 64 };
    var doc = try json_mod.Document.parse(a, json_str, lim);
    defer doc.deinit();
    var w = bytes_mod.Writer{};
    try val_mod.write(a, &w, &doc.value, lim);
    const raw = try a.alloc(u8, w.offset);
    defer a.free(raw);
    var w2 = bytes_mod.Writer{ .bytes = raw };
    try val_mod.write(a, &w2, &doc.value, lim);
    return input.PreparedBody.create(a, raw);
}

fn compute(a: std.mem.Allocator, env: Envelope) ![32]u8 {
    if (env.body) |j| {
        const b = try makeBody(a, j);
        defer b.destroy();
        return computePrepared(a, env.header, b);
    }
    return computePrepared(a, env.header, null);
}
test "source input digest is schema independent lossless and ignores JSON presentation" {
    const base = Envelope{ .header = .{ .domain = @splat(1), .operation = .put, .key = .{ .kind = "item", .key = "one" } } };
    var one = base;
    one.body = "{\"price\":100,\"stock\":2,\"name\":\"A\"}";
    var two = base;
    two.body = "{ \"name\":\"\\u0041\", \"stock\":2.00, \"price\":1e+2 }";
    try std.testing.expectEqual(try compute(std.testing.allocator, one), try compute(std.testing.allocator, two));
    for ([_][]const u8{ "1", "1e-0", "1e+000", "1.000" }) |literal| {
        var equivalent = base;
        equivalent.body = literal;
        var unit = base;
        unit.body = "1";
        try std.testing.expectEqual(try compute(std.testing.allocator, unit), try compute(std.testing.allocator, equivalent));
    }
    const raw = try std.testing.allocator.dupe(u8, one.body.?);
    const prepared = try makeBody(std.testing.allocator, raw);
    std.testing.allocator.free(raw);
    defer prepared.destroy();
    try std.testing.expectEqual(try compute(std.testing.allocator, one), try computePrepared(std.testing.allocator, one.header, prepared));
    try std.testing.expectEqualStrings("1", prepared.value().object.get("price").?.decimal.coefficient);
    two.header.schema_constraint = @splat(2);
    try std.testing.expect(!std.mem.eql(u8, &(try compute(std.testing.allocator, one)), &(try compute(std.testing.allocator, two))));
    const pairs = [_][2][]const u8{ .{ "9007199254740992", "9007199254740993" }, .{ "[1,2]", "[2,1]" }, .{ "{}", "{\"x\":null}" }, .{ "-0", "0" } };
    for (pairs) |pair| {
        one.body = pair[0];
        two = base;
        two.body = pair[1];
        try std.testing.expect(!std.mem.eql(u8, &(try compute(std.testing.allocator, one)), &(try compute(std.testing.allocator, two))));
    }
    one.body = "{\"x\":1,\"x\":2}";
    try std.testing.expectError(error.DuplicateField, compute(std.testing.allocator, one));
    one.body = "1e100000000000000000000000000000000000000";
    two = base;
    two.body = "10e99999999999999999999999999999999999999";
    try std.testing.expectEqual(try compute(std.testing.allocator, one), try compute(std.testing.allocator, two));
}

test "source native digest preserves historical canonical identity across packed values" {
    const a = std.testing.allocator;
    const header = input.Header{ .domain = @splat(1), .operation = .put, .key = .{ .kind = "item", .key = "one" } };
    const legacy = try compute(a, .{ .header = header, .body = "{\"price\":100,\"stock\":2,\"name\":\"A\"}" });
    try std.testing.expectEqualStrings("58c8631fe31f53e471f43cd030785d9d27ac479a5e7690716b8f45d2615e8b83", &std.fmt.bytesToHex(legacy, .lower));
    const values = @import("../../protocol/client/value.zig");
    var data: [24]u8 = undefined;
    for ([_]f64{ 0.1, -0.0, 10000000000 }, 0..) |n, i| std.mem.writeInt(u64, data[i * 8 ..][0..8], @bitCast(n), .little);
    const root = values.Value{ .packed_numbers = .{ .element = .f64, .count = 3, .bytes = &data } };
    var buffer: [64]u8 = undefined;
    const bytes = try values.encode(a, &root, &buffer, .{ .nodes = 4, .depth = 1 });
    const actual = try digest_proto.computeRaw(a, header, bytes);
    try std.testing.expectEqual(try compute(a, .{ .header = header, .body = "[0.1,-0,10000000000]" }), actual);
    const binary = values.Value{ .binary = &.{ 0, 255, 7 } };
    const encoded = try values.encode(a, &binary, &buffer, .{ .nodes = 1, .depth = 0 });
    try std.testing.expectEqual(try compute(a, .{ .header = header, .body = "\"AP8H\"" }), try digest_proto.computeRaw(a, header, encoded));
}
