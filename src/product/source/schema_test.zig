const std = @import("std");
const schema = @import("schema.zig");
const model = @import("wimble_kernel").model.schema;
const input = @import("input_digest.zig");
const Environment = @import("../../runtime/environment.zig").Environment;
const a = std.testing.allocator;

fn parseBody(alloc: std.mem.Allocator, json_str: []const u8) !*@import("input_digest.zig").PreparedBody {
    const json_mod = @import("../../protocol/client/json.zig");
    const val_mod = @import("../../protocol/client/value.zig");
    const bytes_mod = @import("../../protocol/client/bytes.zig");
    const lim = val_mod.Limits{ .nodes = json_str.len + 16, .depth = 64 };
    var doc = try json_mod.Document.parse(alloc, json_str, lim);
    defer doc.deinit();
    var w = bytes_mod.Writer{};
    try val_mod.write(alloc, &w, &doc.value, lim);
    const raw = try alloc.alloc(u8, w.offset);
    defer alloc.free(raw);
    var w2 = bytes_mod.Writer{ .bytes = raw };
    try val_mod.write(alloc, &w2, &doc.value, lim);
    return @import("input_digest.zig").PreparedBody.create(alloc, raw);
}

test "source schema raw input uses Core native measurement and owns schema parse lifetimes" {
    const env = try Environment.create(a, std.testing.io, null);
    defer env.destroy() catch unreachable;
    var native = model.Schema.init(a);
    defer native.deinit();
    _ = try native.addField(.{ .name = "title", .type = .text });
    _ = try native.addField(.{ .name = "price", .type = .u64 });
    _ = try native.addField(.{ .name = "tags", .type = .string, .indexed = false, .fast = true, .multi_valued = true });
    const binding = try schema.Schema.create(env, "menu", &native, &.{.{ .name = "brand", .target_kind = "brand" }});
    const header = input.Header{ .domain = @splat(1), .operation = .put, .key = .{ .kind = "menu", .key = "A" } };
    const body = try parseBody(a, "{\"fields\":{\"title\":\"hello world\",\"price\":29,\"tags\":[\"a\",\"b\"]},\"references\":{\"brand\":[{\"kind\":\"brand\",\"key\":\"B\"},{\"kind\":\"brand\",\"key\":\"B\"}]}}");
    var prepared = try binding.prepare(a, header, body, false, 1 << 20);
    defer prepared.deinit();
    body.destroy();
    binding.release();
    try std.testing.expectEqual(@as(usize, 1), prepared.change.replacement.references[0].targets.len);
    try std.testing.expectEqualStrings("B", prepared.change.replacement.references[0].targets[0].key);
    try std.testing.expectEqualStrings("price", prepared.change.replacement.fields[0].name);
    const patch_body = try parseBody(a, "{\"fields\":{\"price\":31},\"reference_edits\":[{\"field\":\"brand\",\"target\":{\"kind\":\"brand\",\"key\":\"missing\"},\"present\":true}]}");
    defer patch_body.destroy();
    var patch_header = header;
    patch_header.operation = .patch;
    var patch = try prepared.schema.prepare(a, patch_header, patch_body, true, 1 << 20);
    defer patch.deinit();
    try std.testing.expectEqualStrings("31", patch.change.patch.fields[0].set.values[0]);
    try std.testing.expectEqualStrings("missing", patch.change.patch.references[0].target.key);
    const wrong = try parseBody(a, "{\"fields\":{\"price\":-1}}");
    defer wrong.destroy();
    try std.testing.expectError(error.Overflow, prepared.schema.prepare(a, patch_header, wrong, true, 1 << 20));
    const indexed = try parseBody(a, "{\"fields\":{\"title\":\"new text\"}}");
    defer indexed.destroy();
    var rebuilt = try prepared.schema.prepare(a, patch_header, indexed, true, 1 << 20);
    defer rebuilt.deinit();
    try std.testing.expectEqualStrings("new text", rebuilt.change.patch.fields[0].set.values[0]);
    try std.testing.expectError(error.NativePlanTooLarge, prepared.schema.prepare(a, patch_header, indexed, true, 4));
}

test "source schema preparation retains the original fixed buffer after its input owner closes" {
    const env = try Environment.create(a, std.testing.io, null);
    defer env.destroy() catch unreachable;
    var native = model.Schema.init(a);
    defer native.deinit();
    _ = try native.addField(.{ .name = "price", .type = .u64 });
    const binding = try schema.Schema.create(env, "menu", &native, &.{});
    defer binding.release();
    const orig_body = try parseBody(a, "{\"fields\":{\"price\":18446744073709551615.0}}");
    var prepared = try binding.prepare(a, .{ .domain = @splat(1), .operation = .patch, .key = .{ .kind = "menu", .key = "A" } }, orig_body, true, 1 << 20);
    defer prepared.deinit();
    orig_body.destroy();
    try std.testing.expectEqualStrings("18446744073709551615", prepared.change.patch.fields[0].set.values[0]);
    try std.testing.expect(prepared.body.?.value().* == .object);
}

test "source reference binary identities retain exact bytes in replacement and independent patch" {
    const values = @import("../../protocol/client/value.zig");
    const env = try Environment.create(a, std.testing.io, null);
    defer env.destroy() catch unreachable;
    var native = model.Schema.init(a);
    defer native.deinit();
    const binding = try schema.Schema.create(env, "source", &native, &.{.{ .name = "target", .target_kind = "A" }});
    defer binding.release();
    const key = [_]u8{ 0, 255, 128, 0, 1, 2, 3, 4 };
    var target_fields = [_]values.Entry{ .{ .key = "key", .value = .{ .binary = &key } }, .{ .key = "kind", .value = .{ .binary = "A" } } };
    const target = values.Value{ .object = .{ .entries = &target_fields } };
    var targets = [_]values.Value{target};
    var references = [_]values.Entry{.{ .key = "target", .value = .{ .array = .{ .items = &targets } } }};
    var replacement = [_]values.Entry{.{ .key = "references", .value = .{ .object = .{ .entries = &references } } }};
    var edits = [_]values.Entry{ .{ .key = "field", .value = .{ .string = "target" } }, .{ .key = "present", .value = .{ .bool = false } }, .{ .key = "target", .value = target } };
    var edit_values = [_]values.Value{.{ .object = .{ .entries = &edits } }};
    var patch = [_]values.Entry{.{ .key = "reference_edits", .value = .{ .array = .{ .items = &edit_values } } }};
    for ([_]values.Value{ .{ .object = .{ .entries = &replacement } }, .{ .object = .{ .entries = &patch } } }, 0..) |root, i| {
        const bytes = try a.alloc(u8, try values.encodedSize(a, &root, .{ .nodes = 64, .depth = 8 }));
        defer a.free(bytes);
        _ = try values.encode(a, &root, bytes, .{ .nodes = 64, .depth = 8 });
        const body = try input.PreparedBody.create(a, bytes);
        var prepared = try binding.prepare(a, .{ .domain = @splat(1), .operation = if (i == 0) .put else .patch, .key = .{ .kind = "source", .key = "x" } }, body, i != 0, 1 << 20);
        defer prepared.deinit();
        body.destroy();
        const actual = if (i == 0) prepared.change.replacement.references[0].targets[0] else prepared.change.patch.references[0].target;
        try std.testing.expectEqualSlices(u8, &key, actual.key);
        try std.testing.expectEqualStrings("A", actual.kind);
    }
}
