const std = @import("std");
const envs = @import("../runtime/environment.zig");
const request = @import("request.zig");
const wire = @import("../protocol/client/root.zig");
test "native SDK relation slots require their own server capability" {
    const env = try envs.Environment.create(std.testing.allocator, std.testing.io, null);
    defer env.destroy() catch unreachable;
    const owned = try request.Request.search(env, .{
        .query = .match_all,
        .limit = 1,
        .relations = .{
            .stages = &.{.{ .field = "author", .target_kind = "author" }},
            .slots = &.{.{ .stage = 0, .kind = .integer, .reducer = .count_targets }},
        },
        .analytics = .{ .projection = &.{.{ .slot = 0 }} },
    }, 4096);
    defer owned.release();
    try std.testing.expectEqual(wire.negotiation.Features.typed_values | wire.negotiation.Features.relation_values, owned.descriptor().required_features);
    try std.testing.expectError(
        error.InvalidValuePlan,
        request.Request.search(env, .{ .query = .match_all, .limit = 1, .analytics = .{ .projection = &.{.{ .slot = 9 }} } }, 4096),
    );
}
test "native SDK request owns input and preserves identity through retained retries" {
    const a = std.testing.allocator;
    const root = try envs.Environment.create(a, std.testing.io, null);
    var body = try wire.json.Document.parse(a, "{\"fields\":{\"price\":29}}", .{ .nodes = 3, .depth = 2 });
    const header = wire.types.MutationHeader{ .domain = @splat(1), .operation = .patch, .key = .{ .kind = "menu", .key = "A" }, .revision = @splat(2) };
    const prepared = try request.Request.mutation(root, header, "change-one", &body.value, 1024, .{ .nodes = 3, .depth = 2 });
    body.deinit();
    const retained = try prepared.retain();
    const digest = prepared.descriptor().original_digest.?;
    prepared.release();
    try std.testing.expectError(error.EnvironmentInUse, root.destroy());
    try std.testing.expectEqualStrings("change-one", retained.descriptor().identity.?);
    const input = try wire.methods.readMutation(retained.bytes());
    var document = try wire.values.Document.create(a, input.body.?, .{ .nodes = 3, .depth = 2 });
    defer document.deinit();
    try std.testing.expectEqual(digest, try @import("../protocol/client/digest.zig").compute(a, input.header, &document.value));
    retained.release();
    try root.destroy();
}

test "native SDK ingest page owns typed mutation inputs without online request identities" {
    const a = std.testing.allocator;
    const env = try envs.Environment.create(a, std.testing.io, null);
    defer env.destroy() catch unreachable;
    var body = try wire.json.Document.parse(a, "{\"fields\":{\"price\":29}}", .{ .nodes = 3, .depth = 2 });
    const page = try request.Request.appendIngest(env, .{ .handle = .{ .id = @splat(1), .epoch = 2 }, .page = 3, .first = 8 }, &.{
        .{ .header = .{ .domain = @splat(5), .operation = .patch, .key = .{ .kind = "menu", .key = "A" }, .revision = @splat(6) }, .body = &body.value },
        .{ .header = .{ .domain = @splat(5), .operation = .delete, .key = .{ .kind = "menu", .key = "B" } } },
    }, 4096, .{ .nodes = 3, .depth = 2 });
    body.deinit();
    defer page.release();
    try std.testing.expect(page.descriptor().identity == null);
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const input = (try wire.ingestion.Input.read(arena.allocator(), .append_ingest, page.bytes())).append;
    try std.testing.expectEqual(@as(u64, 8), input.first);
    try std.testing.expectEqual(@as(usize, 2), input.mutations.len);
    const patch = try wire.methods.readMutation(input.mutations[0]);
    try std.testing.expectEqualDeep(@as([32]u8, @splat(6)), patch.header.revision.?);
    var document = try wire.values.Document.create(a, patch.body.?, .{ .nodes = 3, .depth = 2 });
    defer document.deinit();
    try std.testing.expectEqual(.delete, (try wire.methods.readMutation(input.mutations[1])).header.operation);
    try std.testing.expectError(error.InputTooLarge, request.Request.appendIngest(env, .{ .handle = input.handle, .page = 3, .first = 8 }, &.{.{ .header = patch.header, .body = &document.value }}, 1, .{ .nodes = 3, .depth = 2 }));
}

test "native SDK query graph owns terms and rejects cycles before submission" {
    const a = std.testing.allocator;
    const env = try envs.Environment.create(a, std.testing.io, null);
    defer env.destroy() catch unreachable;
    var text = [_]u8{ 'r', 'e', 'd' };
    var nodes = [_]wire.types.QueryNode{
        .{ .term = .{ .field = "title", .value = &text } },
        .{ .phrase = .{ .field = "title", .terms = &.{ "red", "soup" }, .positions = &.{ 0, 1 } } },
        .{ .boolean = .{ .should = &.{ 0, 1 } } },
    };
    const owned = try request.Request.search(env, .{ .query = .{ .plan = .{ .nodes = &nodes, .root = 2 } }, .limit = 5 }, 4096);
    defer owned.release();
    try std.testing.expectEqual(wire.negotiation.Features.lexical_graph, owned.descriptor().required_features);
    @memset(&text, 'x');
    nodes[2] = .match_none;
    var memory = std.heap.ArenaAllocator.init(a);
    defer memory.deinit();
    const decoded = try wire.methods.readSearch(memory.allocator(), owned.bytes(), @splat(1));
    try std.testing.expectEqualStrings("red", decoded.query.plan.nodes[0].term.value);
    try std.testing.expectEqualSlices(u32, &.{ 0, 1 }, decoded.query.plan.nodes[1].phrase.positions);
    try std.testing.expectEqualSlices(u32, &.{ 0, 1 }, decoded.query.plan.nodes[2].boolean.should);
    nodes[2] = .{ .constant_score = 2 };
    try std.testing.expectError(error.InvalidQueryGraph, request.Request.search(env, .{ .query = .{ .plan = .{ .nodes = &nodes, .root = 2 } }, .limit = 5 }, 4096));
}

test "native SDK vector query owns nested references and requires exact capability" {
    const a = std.testing.allocator;
    const env = try envs.Environment.create(a, std.testing.io, null);
    defer env.destroy() catch unreachable;
    var values = [_]f32{ 2, 3 };
    const owned = try request.Request.search(env, .{ .query = .match_all, .limit = 5, .vector = .{ .field = "embedding", .scoring = .{ .discover = .{ .target = .{ .sparse = .{ .indices = &.{ 1, 4 }, .values = &values } }, .pairs = &.{.{ .positive = .{ .dense = &values }, .negative = .{ .multi_dense = .{ .rows = 1, .values = &values } } }} } } } }, 4096);
    defer owned.release();
    @memset(&values, 0);
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const decoded = try wire.methods.readSearch(arena.allocator(), owned.bytes(), @splat(1));
    try std.testing.expectEqual(wire.negotiation.Features.exact_vector, owned.descriptor().required_features);
    const scoring = decoded.vector.?.scoring.discover;
    try std.testing.expectEqualSlices(f32, &.{ 2, 3 }, scoring.target.sparse.values);
    try std.testing.expectEqualSlices(f32, &.{ 2, 3 }, scoring.pairs[0].positive.dense);
    try std.testing.expectEqualSlices(f32, &.{ 2, 3 }, scoring.pairs[0].negative.multi_dense.values);
}

test "native SDK global rewrite owns regex definitions and requires rewrite capability" {
    const a = std.testing.allocator;
    const env = try envs.Environment.create(a, std.testing.io, null);
    defer env.destroy() catch unreachable;
    var expression = [_]u8{ 's', 'h', '.', '*' };
    const owned = try request.Request.search(env, .{ .query = .{ .plan = .{ .nodes = &.{.{ .expansion = .{ .field = "title", .kind = .regex, .text = "<selected>", .limit = 5, .named = &.{.{ .name = "selected", .expression = &expression }} } }}, .root = 0 } }, .limit = 1 }, 4096);
    defer owned.release();
    @memset(&expression, 'x');
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const decoded = try wire.methods.readSearch(arena.allocator(), owned.bytes(), @splat(1));
    try std.testing.expectEqual(wire.negotiation.Features.lexical_graph | wire.negotiation.Features.global_rewrite, owned.descriptor().required_features);
    try std.testing.expectEqualStrings("sh.*", decoded.query.plan.nodes[0].expansion.named[0].expression);
}

test "native SDK relation DAG owns paths scoped conditions and reduction inputs" {
    const a = std.testing.allocator;
    const env = try envs.Environment.create(a, std.testing.io, null);
    defer env.destroy() catch unreachable;
    var field = [_]u8{ 'b', 'r', 'a', 'n', 'd' };
    const owned = try request.Request.search(env, .{ .query = .match_all, .limit = 3, .relations = .{
        .stages = &.{.{ .field = &field, .target_kind = "brand" }},
        .conditions = &.{.{ .exists = .{ .stage = 0 } }},
        .root = 0,
        .slots = &.{.{ .stage = 0, .kind = .integer, .reducer = .count_targets }},
    }, .analytics = .{ .projection = &.{.{ .slot = 0 }} } }, 4096);
    defer owned.release();
    @memset(&field, 'x');
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const decoded = try wire.methods.readSearch(arena.allocator(), owned.bytes(), @splat(1));
    try std.testing.expectEqualStrings("brand", decoded.relations.stages[0].field);
    try std.testing.expectEqual(@as(u32, 0), decoded.relations.conditions[0].exists.stage);
    try std.testing.expectEqual(.count_targets, decoded.relations.slots[0].reducer);
    try std.testing.expect(owned.descriptor().required_features & wire.negotiation.Features.relation_values != 0);
}

test "native SDK prepared ingest pages own bytes and keep a full page unchanged" {
    const a = std.testing.allocator;
    const env = try envs.Environment.create(a, std.testing.io, null);
    defer env.destroy() catch unreachable;
    var body = try wire.json.Document.parse(a, "{\"fields\":{\"price\":29}}", .{ .nodes = 3, .depth = 2 });
    defer body.deinit();
    const mutation = request.Request.MutationInput{ .header = .{ .domain = @splat(5), .operation = .patch, .key = .{ .kind = "menu", .key = "A" }, .revision = @splat(6) }, .body = &body.value };
    const online = try request.Request.mutation(env, mutation.header, "independent-input", mutation.body, 4096, .{ .nodes = 3, .depth = 2 });
    defer online.release();
    const header = wire.ingestion.AppendHeader{ .handle = .{ .id = @splat(1), .epoch = 2 }, .page = 3, .first = 8 };
    const expected = wire.ingestion.Input{ .append = .{ .handle = header.handle, .page = header.page, .first = header.first, .mutations = &.{online.bytes()} } };
    var measured = wire.bytes.Writer{};
    try expected.write(&measured);
    const bytes = try a.alloc(u8, measured.offset);
    defer a.free(bytes);
    var out = wire.bytes.Writer{ .bytes = bytes };
    try expected.write(&out);
    const prepared = try @import("ingest_page.zig").IngestPage.create(env, bytes.len, .{ .nodes = 3, .depth = 2 });
    defer prepared.destroy();
    try std.testing.expect(try prepared.append(mutation));
    try std.testing.expect(!(try prepared.append(mutation)));
    try std.testing.expectEqual(@as(u32, 1), prepared.count());
    const captured = try request.Request.fromIngestPage(prepared, header);
    defer captured.release();
    prepared.clear();
    try std.testing.expectEqual(@as(u32, 0), prepared.count());
    try std.testing.expect(try prepared.append(mutation));
    try std.testing.expectEqualSlices(u8, bytes, captured.bytes());
    try std.testing.expectEqual(bytes.len, prepared.bytes().len + wire.ingestion.append_prefix_bytes);
}

test "native SDK ingest sequence captures future pages and accepts out of order observations" {
    const env = try envs.Environment.create(std.testing.allocator, std.testing.io, null);
    defer env.destroy() catch unreachable;
    const initial = wire.ingestion.Progress{ .handle = .{ .id = @splat(1), .epoch = 1 }, .append_slots = 3, .phase = .open, .pages = 0, .received = 0, .terminal = 0, .succeeded = 0, .pending_bytes = 0, .chain = @splat(0), .last_version = 0 };
    var sequence = try @import("ingest_sequence.zig").IngestSequence.init(initial, 2);
    try std.testing.expectEqual(@as(usize, 2), sequence.window);
    const page = try @import("ingest_page.zig").IngestPage.create(env, 4096, .{ .nodes = 16, .depth = 8 });
    defer page.destroy();
    try std.testing.expect(try page.append(.{ .header = .{ .domain = @splat(3), .operation = .delete, .key = .{ .kind = "menu", .key = "A" } } }));
    const first = try sequence.capture(page);
    defer first.request.release();
    const second = try sequence.capture(page);
    defer second.request.release();
    try std.testing.expectEqual(@as(u64, 1), second.header.page);
    try std.testing.expectEqual(@as(u64, 1), second.header.first);
    var later = initial;
    later.pages = 2;
    later.received = 2;
    later.chain = @splat(2);
    try sequence.accepted(second, later);
    var earlier = initial;
    earlier.pages = 1;
    earlier.received = 1;
    earlier.chain = @splat(1);
    try sequence.accepted(first, earlier);
    try std.testing.expectEqual(@as(u64, 2), sequence.durable.pages);
    try std.testing.expectEqual(@as(u64, 0), sequence.durable.terminal);
}
