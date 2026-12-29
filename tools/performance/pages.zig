//! Untimed page-lifetime probes use the same public SDK and remain in their own
//! ledger. The producer waits for Closed; SDK callback threads never block.
const std = @import("std");
const sdk = @import("burnish_client");
const exchange = @import("exchange.zig");
const source = @import("source.zig");
pub fn run(load: anytype, path: []const u8) !void {
    const a = load.allocator;
    const name = try std.fmt.allocPrint(a, "{s}.pages", .{path});
    defer a.free(name);
    const file = try std.Io.Dir.cwd().createFile(load.io, name, .{});
    defer file.close(load.io);
    var buffer: [16 * 1024]u8 = undefined;
    var writer = file.writer(load.io, &buffer);
    const out = &writer.interface;
    for (load.config.page_cases, 0..) |query, case| {
        var initial = query;
        initial.mode = .fresh;
        initial.page = .{ .lifetime_ns = load.config.deadline_ns };
        var first_request: ?*sdk.Request = try sdk.Request.search(load.client.environment(), initial, load.config.input_bytes);
        defer if (first_request) |r| r.release();
        const first = try exchange.call(load.io, load.client, &first_request, load.config.response_bytes, load.config.deadline_ns);
        defer first.release();
        try emit(out, .{ .case = case, .step = "first", .query = initial, .value = first.value() });
        if (first.value() != .search or first.value().search.page == null or first.value().search.hits.len == 0) return error.PageProbeFirstFailed;
        const hit = first.value().search.hits[0];
        const identity = try std.fmt.allocPrint(a, "page-probe-{d}", .{case});
        defer a.free(identity);
        const record = source.Record{ .family = "page_probe", .mutation = .{ .operation = .patch, .key = .{ .kind = hit.kind, .key = hit.key }, .identity = identity, .body = .{ .json = "{\"fields\":{\"price\":1000001}}" } } };
        var mutation_request: ?*sdk.Request = try source.prepare(load.client, record, load.config.input_bytes);
        defer if (mutation_request) |r| r.release();
        const changed = try exchange.call(load.io, load.client, &mutation_request, load.config.response_bytes, load.config.deadline_ns);
        defer changed.release();
        try emit(out, .{ .case = case, .step = "mutation", .mutation = record.mutation, .value = changed.value() });
        if (changed.value() != .mutation or changed.value().mutation != .applied) return error.PageProbeMutationFailed;
        load.version = changed.value().mutation.applied.version;
        initial.page = null;
        var fresh_request: ?*sdk.Request = try sdk.Request.search(load.client.environment(), initial, load.config.input_bytes);
        defer if (fresh_request) |r| r.release();
        const fresh = try exchange.call(load.io, load.client, &fresh_request, load.config.response_bytes, load.config.deadline_ns);
        defer fresh.release();
        try emit(out, .{ .case = case, .step = "fresh", .query = initial, .value = fresh.value() });
        if (fresh.value() != .search or fresh.value().search.cut < load.version.?.sequence) return error.PageProbeFreshFailed;
        const cursor = first.value().search.page.?.cursor;
        for ([_][]const u8{ "next", "replay" }) |step| {
            var next_request: ?*sdk.Request = try sdk.Request.nextPage(load.client.environment(), .{ .cursor = cursor, .sequence = 2, .size = query.limit });
            defer if (next_request) |r| r.release();
            const next = try exchange.call(load.io, load.client, &next_request, load.config.response_bytes, load.config.deadline_ns);
            defer next.release();
            try emit(out, .{ .case = case, .step = step, .value = next.value() });
            if (next.value() != .search or next.value().search.cut != first.value().search.cut or next.value().search.view != first.value().search.view) return error.PageProbeViewChanged;
        }
        var close_request: ?*sdk.Request = try sdk.Request.closePage(load.client.environment(), cursor);
        defer if (close_request) |r| r.release();
        const closed = try exchange.call(load.io, load.client, &close_request, load.config.response_bytes, load.config.deadline_ns);
        defer closed.release();
        try emit(out, .{ .case = case, .step = "close", .value = closed.value() });
        if (closed.value() != .page_closed) return error.PageProbeCloseFailed;
        var stale_request: ?*sdk.Request = try sdk.Request.nextPage(load.client.environment(), .{ .cursor = cursor, .sequence = 3, .size = query.limit });
        defer if (stale_request) |r| r.release();
        const stale = try exchange.call(load.io, load.client, &stale_request, load.config.response_bytes, load.config.deadline_ns);
        defer stale.release();
        try emit(out, .{ .case = case, .step = "stale", .value = stale.value() });
        if (stale.value() != .failure or stale.value().failure.code != .stale_page) return error.PageProbeStaleFailed;
    }
    try out.flush();
}
fn emit(out: *std.Io.Writer, event: anytype) !void {
    try std.json.Stringify.value(event, .{ .emit_strings_as_arrays = true }, out);
    try out.writeByte('\n');
    try out.flush();
}
