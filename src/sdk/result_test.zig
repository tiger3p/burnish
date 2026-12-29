const std = @import("std");
const envs = @import("../runtime/environment.zig");
const results = @import("result.zig");
const wire = @import("../protocol/client/root.zig");
test "SDK typed result consumes network backing and survives caller buffers" {
    const a = std.testing.allocator;
    const environment = try envs.Environment.create(a, std.testing.io, null);
    var body: ?results.Body = .{ .memory = try a.alloc(u8, 4096), .used = 0 };
    var payload = wire.bytes.Writer{ .bytes = body.?.memory };
    const hits = [_]wire.types.Hit{.{ .kind = "menu", .key = "A", .score = 2.5, .sort = &.{.{ .bytes = "rank" }}, .values = &.{ .{ .bytes = "projection" }, .{ .signed = 0x1fffffffffffffff }, null } }};
    try wire.methods.writeSearchResult(&payload, .{ .view = 7, .cut = 42, .count = 100, .hits = &hits });
    body.?.used = payload.offset;
    var terminal: [64]u8 = undefined;
    var end = wire.bytes.Writer{ .bytes = &terminal };
    try (wire.negotiation.End{ .status = .observed, .code = .ok }).write(&end);
    const result = try results.Result.createTakeBody(environment, .{ .method = .search, .identity = null, .original_digest = null }, @splat(1), terminal[0..end.offset], &body);
    try std.testing.expect(body == null);
    @memset(&terminal, 0);
    try std.testing.expectError(error.EnvironmentInUse, environment.destroy());
    try std.testing.expectEqual(@as(u64, 100), result.value().search.count);
    try std.testing.expectEqualStrings("A", result.value().search.hits[0].key);
    try std.testing.expectEqualStrings("projection", result.value().search.hits[0].values[0].?.bytes);
    try std.testing.expectEqual(@as(i128, 0x1fffffffffffffff), result.value().search.hits[0].values[1].?.signed);
    try std.testing.expect(result.value().search.hits[0].values[2] == null);
    result.release();
    try environment.destroy();
}

test "ZS-375 Result.release securely zeroes iam_api_key_created raw body and secret before free" {
    const SecretAuditAlloc = struct {
        backing: std.mem.Allocator,
        secret: []const u8,
        leaked_on_free: bool = false,

        fn allocator(self: *@This()) std.mem.Allocator {
            return .{ .ptr = self, .vtable = &.{
                .alloc = allocFn,
                .resize = resizeFn,
                .remap = remapFn,
                .free = freeFn,
            } };
        }
        fn allocFn(ctx: *anyopaque, len: usize, alignment: std.mem.Alignment, ra: usize) ?[*]u8 {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            return self.backing.rawAlloc(len, alignment, ra);
        }
        fn resizeFn(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ra: usize) bool {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            return self.backing.rawResize(memory, alignment, new_len, ra);
        }
        fn remapFn(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ra: usize) ?[*]u8 {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            return self.backing.rawRemap(memory, alignment, new_len, ra);
        }
        fn freeFn(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, ra: usize) void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            if (std.mem.indexOf(u8, memory, self.secret) != null) {
                self.leaked_on_free = true;
            }
            self.backing.rawFree(memory, alignment, ra);
        }
    };

    const secret_literal = "brn_k1_deadbeefcafebabe0123456789abcdef";
    var spy = SecretAuditAlloc{ .backing = std.testing.allocator, .secret = secret_literal };
    const a = spy.allocator();

    const environment = try envs.Environment.create(a, std.testing.io, null);
    var body: ?results.Body = .{ .memory = try a.alloc(u8, 4096), .used = 0 };
    var payload = wire.bytes.Writer{ .bytes = body.?.memory };
    try (wire.iam.CreateApiKeyResult{
        .api_key = .{ .id = "k1", .name = "ci-key", .owner = "user:alice" },
        .secret = secret_literal,
    }).write(&payload);
    body.?.used = payload.offset;

    var terminal: [64]u8 = undefined;
    var end = wire.bytes.Writer{ .bytes = &terminal };
    try (wire.negotiation.End{ .status = .observed, .code = .ok }).write(&end);

    const result = try results.Result.createTakeBody(
        environment,
        .{ .method = .iam_create_api_key, .identity = null, .original_digest = null },
        @splat(1),
        terminal[0..end.offset],
        &body,
    );
    try std.testing.expectEqualStrings(secret_literal, result.value().iam_api_key_created.secret);
    result.release();
    try environment.destroy();
    try std.testing.expect(!spy.leaked_on_free);
}
