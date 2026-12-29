//! Offline fixture consumer. Server receipts own durable progress; restarting
//! scans the immutable input to the received ordinal, never inventing a cursor.
const std = @import("std");
const sdk = @import("burnish_client");
const source = @import("fixture_source");
const exchange = @import("fixture_exchange");
const Config = struct {
    client: sdk.Options,
    input: []const u8,
    input_sha256: [32]u8,
    session: []const u8,
    items: u64,
    kinds: []const []const u8,
    line_bytes: usize,
    input_bytes: usize,
    response_bytes: usize,
    deadline_ns: u64,
    append_mode: enum { serial, negotiated } = .serial,
    verify_version: ?u64 = null,
    settle_prefix: bool = false,
    checks: []const struct { name: []const u8, search: sdk.protocol.types.Search, count: u64 },
};
const Runner = struct {
    client: *sdk.Client,
    io: std.Io,
    config: Config,
    fn call(self: Runner, input: sdk.protocol.ingestion.Input) !*sdk.Result {
        var request: ?*sdk.Request = try sdk.Request.ingest(self.client.environment(), input, self.config.input_bytes);
        defer if (request) |r| r.release();
        return exchange.call(self.io, self.client, &request, self.config.response_bytes, self.config.deadline_ns);
    }
    fn receipt(result: *sdk.Result) !sdk.protocol.ingestion.Progress {
        if (result.value() != .ingest) {
            if (result.value() == .failure) std.debug.print("ingest failure: {s} {s}\n", .{ @tagName(result.value().failure.code), result.value().failure.detail orelse "" });
            return error.IngestFailed;
        }
        var p = result.value().ingest;
        if (p.failure != .none or p.phase == .cancelled or p.phase == .failed) {
            std.debug.print("ingest phase={s} failure={s} received={d} terminal={d} succeeded={d}\n", .{ @tagName(p.phase), @tagName(p.failure), p.received, p.terminal, p.succeeded });
            return error.IngestFailed;
        }
        p.results = &.{}; // No result-owned borrow escapes its owner.
        return p;
    }
    fn wait(self: Runner, p: sdk.protocol.ingestion.Progress) !sdk.protocol.ingestion.Progress {
        const result = try self.call(.{ .get = .{ .id = p.handle.id, .from = 0, .wait_for_terminal = p.received } });
        defer result.release();
        const next = try receipt(result);
        if (next.terminal != next.received or next.succeeded != next.received) {
            std.debug.print("ingest incomplete: received={d} terminal={d} succeeded={d}\n", .{ next.received, next.terminal, next.succeeded });
            for (result.value().ingest.results) |item| {
                if (item.status == .rejected or item.status == .failed or item.status == .cancelled) {
                    std.debug.print("item ordinal={d} status={s}\n", .{ item.ordinal, @tagName(item.status) });
                    if (try item.outcome(try self.client.domain())) |outcome| switch (outcome) {
                        .rejected => |reason| std.debug.print("rejection={s}\n", .{@tagName(reason)}),
                        .applied => {},
                    };
                }
            }
            return error.ItemRejected;
        }
        return next;
    }
};
pub fn main(init: std.process.Init) !void {
    const a = init.gpa;
    const io = init.io;
    const args = try init.minimal.args.toSlice(a);
    defer a.free(args);
    if (args.len < 2 or args.len > 3) return error.Usage; // config.json [stop-after-durable-pages]
    const stop = if (args.len == 3) try std.fmt.parseInt(u64, args[2], 10) else 0;
    const raw = try std.Io.Dir.cwd().readFileAlloc(io, args[1], a, .limited(16 << 20));
    defer a.free(raw);
    const parsed = try std.json.parseFromSlice(Config, a, raw, .{});
    defer parsed.deinit();
    const c = parsed.value;
    // Bind the session to exact bytes and destination domain before any write.
    var hash = std.crypto.hash.sha2.Sha256.init(.{});
    const file = try std.Io.Dir.cwd().openFile(io, c.input, .{});
    defer file.close(io);
    var buffer: [65536]u8 = undefined;
    var reader = file.reader(io, &buffer);
    while (true) {
        const data = reader.interface.take(1) catch |err| switch (err) {
            error.EndOfStream => break,
            else => return err,
        };
        hash.update(data);
        const rest = reader.interface.buffered();
        hash.update(rest);
        reader.interface.toss(rest.len);
    }
    const digest = hash.finalResult();
    if (!std.mem.eql(u8, &digest, &c.input_sha256)) return error.InputHashMismatch;
    const client = try sdk.Client.create(a, io, c.client);
    defer {
        client.close();
        client.join() catch unreachable;
        client.destroy() catch unreachable;
    }
    try client.awaitReady();
    if (c.verify_version) |version| {
        const started = std.Io.Clock.awake.now(io).nanoseconds;
        const first_search_ms = try verify(io, client, c, version, started);
        var buffer_: [4096]u8 = undefined;
        var output = std.Io.File.Writer.init(.stdout(), io, &buffer_);
        try std.json.Stringify.value(.{ .mode = "recovery_search", .version = version, .checks = c.checks.len, .first_search_ms = first_search_ms, .verified_ms = @divTrunc(std.Io.Clock.awake.now(io).nanoseconds - started, 1000000), .process = @import("process_usage").read() }, .{}, &output.interface);
        try output.interface.writeByte('\n');
        try output.interface.flush();
        return;
    }
    var identity_hash = std.crypto.hash.sha2.Sha256.init(.{});
    identity_hash.update(&digest);
    identity_hash.update(&(try client.domain()));
    identity_hash.update(c.session);
    const id = identity_hash.finalResult()[0..16].*;
    const runner = Runner{ .client = client, .io = io, .config = c };
    const start = std.Io.Clock.awake.now(io).nanoseconds;
    var p = blk: {
        const result = try runner.call(.{ .begin = .{ .id = id, .kinds = c.kinds } });
        defer result.release();
        break :blk try Runner.receipt(result);
    };
    if (p.decision != .accepted or p.received > c.items) return error.InvalidReceipt;
    const resumed = p.received;
    std.debug.print("receipt phase={s} received={d} terminal={d} succeeded={d}\n", .{ @tagName(p.phase), p.received, p.terminal, p.succeeded });
    var input = try source.Source.open(a, io, c.input, c.line_bytes);
    defer input.close(io);
    for (0..@intCast(p.received)) |_| {
        const row = try input.next();
        row.deinit();
    }
    var append_window: ?usize = null;
    if (p.phase == .open) {
        const capacity = switch (c.append_mode) {
            .serial => @as(usize, 1),
            .negotiated => client.callCapacity(),
        };
        var window = try exchange.AppendWindow.init(a, io, client, p, capacity);
        defer window.deinit();
        append_window = window.slots.len;
        const page_limits = sdk.protocol.values.Limits{ .nodes = c.input_bytes, .depth = c.input_bytes };
        const page = try sdk.IngestPage.create(client.environment(), c.input_bytes, page_limits);
        defer page.destroy();
        const use_parallel = stop == 0 and c.append_mode == .negotiated;
        const parallel_pages: ?*source.ParallelPages = if (use_parallel)
            try source.ParallelPages.create(a, io, &input, try client.domain(), c.items, c.input_bytes, page_limits)
        else
            null;
        defer if (parallel_pages) |pp| pp.destroy();
        var serial_pages = source.Pages{ .input = &input, .domain = try client.domain(), .end = c.items };
        defer serial_pages.deinit();
        while (true) {
            while (!window.full() and (stop == 0 or window.sequence.pages < stop)) {
                const filled = if (parallel_pages) |pp| try pp.fill(page) else try serial_pages.fill(page);
                if (!filled) break;
                const slot = try window.capture(page);
                try slot.send(c.response_bytes, c.deadline_ns, null);
            }
            const slot = window.first() orelse break;
            const result = try slot.pending.wait(null);
            defer result.release();
            const next = try Runner.receipt(result);
            if (next.decision == .capacity) {
                const header = slot.page.?.header;
                if (next.pages != header.page or next.received != header.first or next.received == next.terminal) return error.PageExceedsAvailableIngestCapacity;
                const drained = try runner.wait(next);
                if (drained.pending_bytes >= next.pending_bytes) return error.IngestCapacityWithoutProgress;
                try slot.send(c.response_bytes, c.deadline_ns, null);
                continue;
            }
            const previous = window.sequence.durable.pages;
            try window.accepted(next);
            const durable = window.sequence.durable;
            if (durable.pages / 100 > previous / 100) std.debug.print("durable pages={d} items={d} terminal={d}\n", .{ durable.pages, durable.received, durable.terminal });
        }
        p = try window.finish();
        if (stop != 0 and p.pages >= stop) {
            std.debug.print("Stopped after durable receipt: pages={d} items={d}; rerun same configuration to resume\n", .{ p.pages, p.received });
            if (c.settle_prefix) {
                const received_at = std.Io.Clock.awake.now(io).nanoseconds;
                p = try runner.wait(p);
                const terminal_at = std.Io.Clock.awake.now(io).nanoseconds;
                var prefix = c;
                const checks = [_]@typeInfo(@TypeOf(c.checks)).pointer.child{.{ .name = "prefix_all_documents", .search = .{ .query = .match_all, .limit = 5 }, .count = p.succeeded }};
                prefix.checks = &checks;
                const searchable_ms = (try verify(io, client, prefix, p.last_version, start)).?;
                var prefix_buffer: [4096]u8 = undefined;
                var report = std.Io.File.Writer.init(.stdout(), io, &prefix_buffer);
                try std.json.Stringify.value(.{ .mode = "settled_prefix", .items = p.received, .succeeded = p.succeeded, .pages = p.pages, .append_window = append_window, .last_version = p.last_version, .receipt_ms = @divTrunc(received_at - start, 1000000), .terminal_ms = @divTrunc(terminal_at - start, 1000000), .searchable_ms = searchable_ms, .checks = checks.len }, .{}, &report.interface);
                try report.interface.writeByte('\n');
                try report.interface.flush();
            }
            return;
        }
        try input.finish();
        const result = try runner.call(.{ .seal = .{ .handle = p.handle, .pages = p.pages, .items = p.received, .digest = p.chain } });
        defer result.release();
        p = try Runner.receipt(result);
    } else {
        if (p.received != c.items) return error.InvalidSealedReceipt;
        try input.finish();
    }
    p = try runner.wait(p);
    if (!p.complete() or p.received != c.items) return error.IncompleteIngest;
    const durable = std.Io.Clock.awake.now(io).nanoseconds;
    std.debug.print("durable complete items={d} version={d} elapsed_ms={d}; checking searchable results\n", .{ p.succeeded, p.last_version, @divTrunc(durable - start, 1000000) });
    const first_search_ms = try verify(io, client, c, p.last_version, start);
    var out_buffer: [4096]u8 = undefined;
    var out = std.Io.File.Writer.init(.stdout(), io, &out_buffer);
    try std.json.Stringify.value(.{ .items = p.received, .resumed_items = resumed, .pages = p.pages, .append_window = append_window, .last_version = p.last_version, .durable_ms = @divTrunc(durable - start, 1000000), .first_search_ms = first_search_ms, .verified_ms = @divTrunc(std.Io.Clock.awake.now(io).nanoseconds - start, 1000000), .checks = c.checks.len, .process = @import("process_usage").read() }, .{}, &out.interface);
    try out.interface.writeByte('\n');
    try out.interface.flush();
}

fn verify(io: std.Io, client: *sdk.Client, c: Config, version: u64, origin: i96) !?i96 {
    var first_ms: ?i96 = null;
    for (c.checks) |check| {
        const started = std.Io.Clock.awake.now(io).nanoseconds;
        var query = check.search;
        query.mode = .{ .at_least = .{ .domain = try client.domain(), .sequence = version } };
        var request: ?*sdk.Request = try sdk.Request.search(client.environment(), query, c.input_bytes);
        defer if (request) |r| r.release();
        const result = try exchange.call(io, client, &request, c.response_bytes, c.deadline_ns);
        defer result.release();
        if (result.value() != .search) {
            std.debug.print("Search check failed: {s}\n", .{check.name});
            if (result.value() == .failure) std.debug.print("search failure: {s} {s}\n", .{ @tagName(result.value().failure.code), result.value().failure.detail orelse "" });
            return error.SearchFailed;
        }
        const found = result.value().search;
        if (found.count != check.count or found.cut < version) {
            std.debug.print("{s}: expected={d} actual={d}\n", .{ check.name, check.count, found.count });
            return error.SearchMismatch;
        }
        const finished = std.Io.Clock.awake.now(io).nanoseconds;
        if (first_ms == null) first_ms = @divTrunc(finished - origin, std.time.ns_per_ms);
        var digest = std.crypto.hash.sha2.Sha256.init(.{});
        for (found.hits) |hit| {
            var header: [16]u8 = undefined;
            std.mem.writeInt(u64, header[0..8], hit.kind.len, .little);
            std.mem.writeInt(u32, header[8..12], @intCast(hit.key.len), .little);
            std.mem.writeInt(u32, header[12..16], @bitCast(hit.score), .little);
            digest.update(&header);
            digest.update(hit.kind);
            digest.update(hit.key);
        }
        const elapsed = finished - started;
        std.debug.print("checked {s}: {d} elapsed_ms={d} elapsed_ns={d} hits={d} top_sha256={x}\n", .{
            check.name, found.count, @divTrunc(elapsed, std.time.ns_per_ms), elapsed, found.hits.len, &digest.finalResult(),
        });
    }
    return first_ms;
}
