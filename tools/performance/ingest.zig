//! Streaming typed pages wait for durable intake receipts. Source execution
//! overlaps later input; only actual capacity or sealed input drains outcomes.
const std = @import("std");
const sdk = @import("burnish_client");
const source = @import("source.zig");
const exchange = @import("exchange.zig");
const wire = sdk.protocol;
fn observeSend(load: anytype, bytes: usize) ?wire.negotiation.ObservationContext {
    load.ingest_calls += 1;
    load.ingest_input_bytes += bytes;
    const observation = load.traceContext(load.ingest_calls, true);
    load.last_ingest_trace_id = if (observation) |context| context.trace_id else null;
    return observation;
}
fn sendPage(load: anytype, slot: *exchange.AppendWindow.Slot) !void {
    const observation = observeSend(load, slot.page.?.request.bytes().len);
    try slot.send(load.config.response_bytes, try exchange.remaining(load.io, load.origin, load.config.run_deadline_ns), observation);
}
fn finish(load: anytype, pending: *exchange.Pending) !*sdk.Result {
    var diagnosis = exchange.Failure{};
    return pending.wait(&diagnosis) catch |err| {
        if (diagnosis.outcome_unknown) load.uncertain = true;
        return err;
    };
}
fn send(load: anytype, handle: *?*sdk.Request) !*sdk.Result {
    defer if (handle.*) |request| request.release();
    var pending = exchange.Pending{ .io = load.io, .client = load.client };
    defer pending.deinit();
    const observation = observeSend(load, handle.*.?.bytes().len);
    try pending.start(handle, load.config.response_bytes, try exchange.remaining(load.io, load.origin, load.config.run_deadline_ns), observation);
    return finish(load, &pending);
}
fn observed(load: anytype, result: *sdk.Result) !wire.ingestion.Progress {
    if (result.value() != .ingest) {
        if (result.value() == .failure) {
            load.ingest_error = result.value().failure.code;
            load.uncertain = result.value().failure.outcome_unknown;
            std.debug.print("ingest observation code={s} outcome_unknown={} detail={s}\n", .{ @tagName(result.value().failure.code), load.uncertain, result.value().failure.detail orelse "" });
        }
        return error.IngestObservationFailed;
    }
    return result.value().ingest;
}
fn progress(value: wire.ingestion.Progress) !wire.ingestion.Progress {
    if (value.decision != .accepted or value.failure != .none or value.phase == .failed or value.phase == .cancelled) {
        std.debug.print("ingest receipt decision={s} phase={s} failure={s} received={d} terminal={d} next={d}\n", .{ @tagName(value.decision), @tagName(value.phase), @tagName(value.failure), value.received, value.terminal, value.next });
        return error.IngestRejected;
    }
    return value;
}
fn drain(load: anytype, current: *wire.ingestion.Progress, cursor: *u64) !void {
    const target = current.received;
    const dom = try load.client.domain();
    while (cursor.* < target) {
        // terminal is a count, not an ordinal prefix. Waiting for every
        // accepted item makes the following bounded result cursor safe.
        var request: ?*sdk.Request = try sdk.Request.ingest(load.client.environment(), .{ .get = .{ .id = current.handle.id, .from = cursor.*, .wait_for_terminal = target } }, load.config.input_bytes);
        const result = try send(load, &request);
        defer result.release();
        var value = try progress(try observed(load, result));
        if (value.received != target or value.terminal != target) return error.InvalidIngestCompletion;
        const at = std.Io.Clock.awake.now(load.io).nanoseconds - load.origin;
        if (value.succeeded != target) {
            for (value.results) |item| {
                if (item.status != .applied and item.ordinal < load.used) {
                    const sample = &load.samples[@intCast(item.ordinal)];
                    sample.completed_ns = at;
                    sample.closed_ns = at;
                    sample.failure = "IngestItemRejected";
                }
            }
            return error.IngestItemRejected;
        }
        if (target > load.used) return error.InvalidIngestOutcomeCursor;
        const before = cursor.*;
        if (value.results.len == 0) {
            // Multi-Raft bulk ingest or Meta-Raft fallback without retained ring entries:
            // all accepted items succeeded through `value.last_version`.
            const ver = wire.types.WriteVersion{ .domain = dom, .sequence = value.last_version };
            while (cursor.* < target) : (cursor.* += 1) {
                const sample = &load.samples[@intCast(cursor.*)];
                sample.completed_ns = at;
                sample.closed_ns = at;
                sample.success = true;
                sample.status = .applied;
                sample.version = value.last_version;
            }
            if (load.version == null or load.version.?.sequence < ver.sequence) load.version = ver;
            value.results = &.{};
            current.* = value;
            continue;
        }
        // `ClusterNode`'s bounded `ResultRing` (2,048 items) may evict older applied ordinals
        // `[cursor..first_retained)` once `value.succeeded == target`.
        const first_retained = value.results[0].ordinal;
        if (first_retained > target) return error.InvalidIngestOutcomeCursor;
        while (cursor.* < first_retained) : (cursor.* += 1) {
            const sample = &load.samples[@intCast(cursor.*)];
            sample.completed_ns = at;
            sample.closed_ns = at;
            sample.success = true;
            sample.status = .applied;
            sample.version = value.last_version;
        }
        if (first_retained > before) {
            const ver = wire.types.WriteVersion{ .domain = dom, .sequence = value.last_version };
            if (load.version == null or load.version.?.sequence < ver.sequence) load.version = ver;
        }
        for (value.results) |item| {
            if (item.ordinal < cursor.*) continue;
            if (item.ordinal != cursor.* or item.ordinal >= target) return error.InvalidIngestOutcomeCursor;
            const sample = &load.samples[@intCast(item.ordinal)];
            sample.completed_ns = at;
            sample.closed_ns = at; // This result observation's Closed, not an item Work.
            if (item.status != .applied) {
                sample.failure = "IngestItemRejected";
                return error.IngestItemRejected;
            }
            // `durable_only` bulk outcomes omit the 65-byte per-item receipt payload (`item.outcome()` == null)
            // while carrying `item.status == .applied` and `item.version` (or session `last_version`).
            var ver_seq: u64 = item.version orelse value.last_version;
            if (try item.outcome(dom)) |outcome| switch (outcome) {
                .applied => |ap| ver_seq = ap.version.sequence,
                .rejected => {
                    sample.failure = "IngestItemRejected";
                    return error.IngestItemRejected;
                },
            };
            const ver = wire.types.WriteVersion{ .domain = dom, .sequence = ver_seq };
            sample.success = true;
            sample.status = .applied;
            sample.version = ver_seq;
            if (load.version == null or load.version.?.sequence < ver.sequence) load.version = ver;
            cursor.* += 1;
        }
        if (value.next <= before or value.next != cursor.* or value.next > target) return error.InvalidIngestOutcomeCursor;
        value.results = &.{};
        current.* = value;
    }
}
pub fn seed(load: anytype) !void {
    const env = load.client.environment();
    const a = load.allocator;
    const id: [16]u8 = @splat(61); // Isolated run identity, never a product limit.
    var begin: ?*sdk.Request = try sdk.Request.ingest(env, .{ .begin = .{ .id = id, .kinds = load.config.ingest_kinds } }, load.config.input_bytes);
    var current = blk: {
        const opened = try send(load, &begin);
        defer opened.release();
        break :blk try progress(try observed(load, opened));
    };
    if (current.received != 0) return error.ExpectedEmptyIngest;
    var pages = source.Pages{ .input = &load.seed_input.?, .domain = try load.client.domain(), .end = load.seed };
    defer pages.deinit();
    var cursor: u64 = 0;
    const active_queries = if (load.config.overlap) |config| config.active else 0;
    var window = try exchange.AppendWindow.init(a, load.io, load.client, current, load.client.callCapacity() - active_queries);
    defer window.deinit();
    const page = try sdk.IngestPage.create(env, load.config.input_bytes, .{ .nodes = load.config.input_bytes, .depth = load.config.input_bytes });
    defer page.destroy();
    while (true) {
        while (!window.full()) {
            const ready = pages.fill(page) catch |err| return if (err == error.ItemTooLarge) error.IngestItemTooLarge else err;
            if (!ready) break;
            const slot = try window.capture(page);
            const captured = slot.page.?;
            const submitted = std.Io.Clock.awake.now(load.io).nanoseconds - load.origin;
            try sendPage(load, slot);
            for (@as(usize, @intCast(captured.header.first))..@as(usize, @intCast(captured.header.first + captured.count))) |ordinal| {
                load.samples[ordinal] = .{ .family = try a.dupe(u8, "seed"), .record_scope = .ingest_item, .trace_id = load.last_ingest_trace_id, .ordinal = ordinal, .kind = .seed, .measured = false, .due_ns = submitted, .started_ns = submitted, .submitted_ns = submitted };
                load.used = ordinal + 1;
            }
        }
        const slot = window.first() orelse break;
        const captured = slot.page.?;
        const result = try finish(load, &slot.pending);
        defer result.release();
        const value = try observed(load, result);
        if (value.decision == .capacity and value.failure == .none and value.phase == .open) {
            if (value.received != captured.header.first or value.pages != captured.header.page or cursor == value.received) return error.IngestCapacityWithoutProgress;
            const pending_before = value.pending_bytes;
            current = value;
            load.ingest_capacity_waits += 1;
            try drain(load, &current, &cursor);
            if (current.pending_bytes >= pending_before) return error.IngestCapacityWithoutProgress;
            // Same immutable input, after actual accepted-input drain. Later
            // captured pages keep their ordinals and wait at the server owner.
            try sendPage(load, slot);
            continue;
        }
        try window.accepted(try progress(value));
    }
    current = try window.finish();
    var seal: ?*sdk.Request = try sdk.Request.ingest(env, .{ .seal = .{ .handle = current.handle, .pages = current.pages, .items = current.received, .digest = current.chain } }, load.config.input_bytes);
    current = blk: {
        const sealed = try send(load, &seal);
        defer sealed.release();
        break :blk try progress(try observed(load, sealed));
    };
    try drain(load, &current, &cursor);
    if (!current.complete() or cursor != load.seed) return error.IngestNotComplete;
}
