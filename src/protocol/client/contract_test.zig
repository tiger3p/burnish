const std = @import("std");
const bytes = @import("bytes.zig");
const records = @import("negotiation.zig");
const methods = @import("methods.zig");
const types = @import("types.zig");
const control = @import("control.zig");
test "native control records carry stable principal and bounded reservation identity" {
    var buffer: [512]u8 = undefined;
    var w = bytes.Writer{ .bytes = &buffer };
    try (control.Authenticate{ .token = "credential" }).write(&w);
    try std.testing.expectEqualStrings("credential", (try control.Authenticate.read(buffer[0..w.offset])).token);
    w.offset = 0;
    try (control.Authenticated{ .client = "stable-client", .revision = @splat(7) }).write(&w);
    try std.testing.expectEqualStrings("stable-client", (try control.Authenticated.read(buffer[0..w.offset])).client);
    w.offset = 0;
    try (control.Ready{ .input_bytes = 2048 }).write(&w);
    try std.testing.expectEqual(@as(u64, 2048), (try control.Ready.read(buffer[0..w.offset])).input_bytes);
    w.offset = 0;
    const credit = control.Credit{ .direction = .input, .stream = 0, .amount = 0, .permit = .{ .ordinal = 123, .input_bytes = 2048, .response_bytes = 4096 } };
    try credit.write(&w);
    try std.testing.expectEqualDeep(credit, try control.Credit.read(buffer[0..w.offset]));
    w.offset = 0;
    try (control.Cancel{ .code = .deadline_exceeded }).write(&w);
    try std.testing.expectEqual(control.Cancel{ .code = .deadline_exceeded }, try control.Cancel.read(buffer[0..w.offset]));
    w.offset = 0;
    try (control.Drain{ .last_stream = 999, .code = .unavailable }).write(&w);
    try std.testing.expectEqual(control.Drain{ .last_stream = 999, .code = .unavailable }, try control.Drain.read(buffer[0..w.offset]));
}
test "native call records preserve capability domain conditions and exact search results" {
    var storage: [512]u8 = undefined;
    var writer = bytes.Writer{ .bytes = &storage };
    const hello = records.Hello{ .optional_features = records.Features.mutation | records.Features.basic_search, .required_features = records.Features.mutation, .expected_domain = @splat(1), .frame_bytes = 128, .receive_bytes = 512, .active_calls = 2 };
    try hello.write(&writer);
    const offer = try records.Hello.read(storage[0..writer.offset]);
    var welcome = records.Welcome{ .features = records.Features.mutation, .domain = @splat(1), .server = 19, .nonce = @splat(2), .frame_bytes = 128, .receive_bytes = 512, .active_calls = 2, .route_revision = @splat(3) };
    try welcome.accept(offer);
    welcome.domain = @splat(9);
    try std.testing.expectError(error.WrongDomain, welcome.accept(offer));
    writer.offset = 0;
    try methods.writeMutation(&writer, .{ .header = .{ .domain = @splat(1), .operation = .patch, .key = .{ .kind = "menu", .key = "one" }, .revision = @splat(4) }, .body = &.{0} });
    const mutation = try methods.readMutation(storage[0..writer.offset]);
    try std.testing.expectEqualSlices(u8, &@as([32]u8, @splat(4)), &mutation.header.revision.?);
    try std.testing.expectEqualStrings("one", mutation.header.key.key);
    writer.offset = 0;
    try methods.writeSearch(&writer, .{ .query = .match_all, .mode = .{ .at_least = .{ .domain = @splat(1), .sequence = 42 } }, .limit = 0 });
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const search = try methods.readSearch(arena.allocator(), storage[0..writer.offset], @splat(1));
    try std.testing.expectEqual(@as(u64, 42), search.mode.at_least.sequence);
    writer.offset = 0;
    const hits = [_]types.Hit{.{ .kind = "menu", .key = "one", .score = 1.5 }};
    try methods.writeSearchResult(&writer, .{ .view = 7, .cut = 42, .count = 100, .hits = &hits });
    const result = try methods.readSearchResult(arena.allocator(), storage[0..writer.offset]);
    try std.testing.expectEqual(@as(u64, 100), result.count);
    try std.testing.expectEqual(@as(f32, 1.5), result.hits[0].score);
    writer.offset = 0;
    try (records.End{ .status = .applied, .code = .ok, .version = .{ .domain = @splat(1), .sequence = 42 } }).write(&writer);
    const final = try records.End.read(storage[0..writer.offset], @splat(1));
    try std.testing.expectEqual(@as(u64, 42), final.version.?.sequence);
}

test "native entity identities preserve non UTF8 key bytes and validate textual kinds" {
    var storage: [256]u8 = undefined;
    var writer = @import("bytes.zig").Writer{ .bytes = &storage };
    const raw = [_]u8{ 0, 128, 255, 1 };
    try methods.writeMutation(&writer, .{ .header = .{ .domain = @splat(1), .operation = .delete, .key = .{ .kind = "A", .key = &raw } }, .body = null });
    const parsed = try methods.readMutation(storage[0..writer.offset]);
    try std.testing.expectEqualSlices(u8, &raw, parsed.header.key.key);
    writer.offset = 0;
    try std.testing.expectError(error.InvalidEntityKey, methods.writeMutation(&writer, .{ .header = .{ .domain = @splat(1), .operation = .delete, .key = .{ .kind = &.{255}, .key = &raw } }, .body = null }));
}
