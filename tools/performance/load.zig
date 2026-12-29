//! Persistent native SDK diagnostic. Pacing waits are workload arrival times;
//! capacity waits use callback completion, never a normal RPC retry loop.
const std = @import("std");
const sdk = @import("burnish_client");
const source = @import("source.zig");
const Config = struct { reuse_seed: bool = false, overlap: ?@import("overlap.zig").Config = null, profile_online_gate: bool = false, events: ?struct { run_id: [16]u8, cpu: bool } = null, run_deadline_ns: u64, page_cases: []const sdk.protocol.types.Search = &.{}, seed_mode: enum { single, set } = .single, ingest_kinds: []const []const u8 = &.{}, families: []const []const u8 = &.{}, seed_input: ?[]const u8 = null, load_input: ?[]const u8 = null, oracle_every: usize = 100, oracle_bytes: usize = 64 << 20, client: sdk.Options, input_bytes: usize, response_bytes: usize, deadline_ns: u64, consistency: enum { nrt, fresh, at_least } = .nrt };
const Kind = enum { scenario, seed, insert, value, relation, read, fresh, at_least, barrier };
const Sample = struct {
    trace_id: ?[16]u8 = null,
    record_scope: enum { call, ingest_item } = .call,
    family: ?[]const u8 = null,
    oracle_selected: bool = false,
    ordinal: usize,
    kind: Kind,
    measured: bool,
    due_ns: i96,
    started_ns: i96,
    submitted_ns: i96 = 0,
    completed_ns: i96 = 0,
    closed_ns: i96 = 0,
    success: bool = false,
    status: ?sdk.protocol.types.Status = null,
    code: ?sdk.protocol.types.Code = null,
    failure: ?[]const u8 = null,
    outcome_unknown: bool = false,
    resolution: enum { none, applied, rejected, unresolved, failed } = .none,
    resolved_version: ?u64 = null,
    resolved_ns: ?i96 = null,
    resolution_failure: ?[]const u8 = null,
    version: ?u64 = null,
    count: ?u64 = null,
    cut: ?u64 = null,
    minimum_cut: u64 = 0,
};
const Work = struct {
    owner: *Load,
    free: bool = true,
    index: usize = 0,
    fn completed(pointer: *anyopaque, completion: sdk.Completion) void {
        const self: *Work = @ptrCast(@alignCast(pointer));
        const owner = self.owner;
        owner.lock.lockUncancelable(owner.io);
        const sample = &owner.samples[self.index];
        sample.completed_ns = now(owner.io) - owner.origin;
        switch (completion) {
            .transport => |failure| {
                sample.failure = @errorName(failure.cause);
                sample.outcome_unknown = failure.outcome_unknown;
            },
            .result => |result| {
                defer result.release();
                if (sample.oracle_selected) owner.captures[self.index] = result.retain() catch null;
                switch (result.value()) {
                    .mutation => |mutation| switch (mutation) {
                        .applied => |applied| {
                            sample.success = true;
                            sample.status = .applied;
                            sample.version = applied.version.sequence;
                            if (owner.version == null or owner.version.?.sequence < applied.version.sequence) owner.version = applied.version;
                            if (sample.kind == .insert) owner.inserted += 1;
                        },
                        .rejected => {
                            sample.status = .rejected;
                            sample.failure = "UnexpectedConditionRejection";
                        },
                    },
                    .search => |search| {
                        sample.status = .observed;
                        sample.count = search.count;
                        sample.cut = search.cut;
                        sample.success = (owner.config.seed_input != null or search.count == owner.expectedCount()) and search.cut >= sample.minimum_cut;
                        if (!sample.success) sample.failure = if (owner.config.seed_input == null and search.count != owner.expectedCount()) "CountMismatch" else "RequiredVersionMissing";
                    },
                    .failure => |failure| {
                        sample.status = failure.status;
                        sample.code = failure.code;
                        sample.outcome_unknown = failure.outcome_unknown;
                    },
                    else => sample.failure = "UnexpectedResultKind",
                }
            },
        }
        if (sample.outcome_unknown) owner.uncertain = true;
        owner.lock.unlock(owner.io);
    }
    fn closed(pointer: *anyopaque, _: sdk.Ticket) void {
        const self: *Work = @ptrCast(@alignCast(pointer));
        const owner = self.owner;
        owner.lock.lockUncancelable(owner.io);
        owner.samples[self.index].closed_ns = now(owner.io) - owner.origin;
        self.free = true;
        owner.active -= 1;
        owner.changed.broadcast(owner.io);
        owner.lock.unlock(owner.io);
    }
};
const Load = struct {
    io: std.Io,
    allocator: std.mem.Allocator,
    client: *sdk.Client,
    config: Config,
    origin: i96,
    seed: usize,
    inserted: usize = 0,
    version: ?sdk.protocol.types.WriteVersion = null,
    works: []Work,
    samples: []Sample,
    captures: []?*sdk.Result,
    ingest_error: ?sdk.protocol.types.Code = null,
    ingest_calls: usize = 0,
    last_ingest_trace_id: ?[16]u8 = null,
    ingest_capacity_waits: usize = 0,
    ingest_input_bytes: usize = 0,
    family_ordinals: std.StringHashMapUnmanaged(usize) = .empty,
    seed_input: ?source.Source = null,
    load_input: ?source.Source = null,
    used: usize = 0,
    active: usize = 0,
    ordinals: std.EnumArray(Kind, usize) = .initFill(0),
    uncertain: bool = false,
    planned: usize = 0,
    phase: enum { seed, initial_view, load, final_view, finished } = .seed,
    started: i96 = 0,
    nominal_ns: i96 = 0,
    measured_end_ns: i96 = 0,
    lock: std.Io.Mutex = .init,
    changed: std.Io.Condition = .init,
    fn expectedCount(self: *const Load) u64 {
        return @intCast(self.seed + self.inserted);
    }
    fn wait(self: *Load) void {
        self.lock.lockUncancelable(self.io);
        defer self.lock.unlock(self.io);
        while (self.active != 0) self.changed.waitUncancelable(self.io, &self.lock);
    }
    fn issue(self: *Load, kind: Kind, ordinal: usize, measured: bool, due: i96, mode: sdk.protocol.types.Mode) !void {
        self.lock.lockUncancelable(self.io);
        const work = available: while (true) {
            for (self.works) |*work| if (work.free) break :available work;
            self.changed.waitUncancelable(self.io, &self.lock);
        };
        if (self.used == self.samples.len) {
            self.lock.unlock(self.io);
            return error.SampleCapacity;
        }
        const index = self.used;
        self.used += 1;
        self.samples[index] = .{ .ordinal = ordinal, .kind = kind, .measured = measured, .due_ns = due - self.origin, .started_ns = now(self.io) - self.origin };
        if (kind == .fresh or kind == .at_least or kind == .barrier or mode != .nrt) self.samples[index].minimum_cut = if (self.version) |v| v.sequence else 0;
        if (mode == .at_least) self.samples[index].minimum_cut = mode.at_least.sequence;
        self.lock.unlock(self.io);
        if (self.config.seed_input != null and (kind == .seed or kind == .scenario)) {
            var record = try (if (kind == .seed) &self.seed_input.? else &self.load_input.?).next();
            defer record.deinit();
            if (self.config.reuse_seed and record.value.search == null) return error.ReusedFixtureRequiresSearch;
            self.samples[index].family = try self.allocator.dupe(u8, record.value.family);
            if (kind == .scenario) {
                var known = false;
                for (self.config.families) |family| if (std.mem.eql(u8, family, record.value.family)) {
                    known = true;
                    break;
                };
                if (!known) return error.UnknownWorkloadFamily;
                const entry = try self.family_ordinals.getOrPut(self.allocator, self.samples[index].family.?);
                if (!entry.found_existing) entry.value_ptr.* = 0;
                self.samples[index].oracle_selected = record.value.search != null and entry.value_ptr.* % self.config.oracle_every == 0;
                entry.value_ptr.* += 1;
            }
            var input: ?*sdk.Request = try source.prepare(self.client, record.value, self.config.input_bytes);
            defer if (input) |value| value.release();
            return self.submit(work, index, &input);
        }
        const kind_ordinal = self.ordinals.get(kind);
        self.ordinals.set(kind, kind_ordinal + 1);
        var request: ?*sdk.Request = self.prepare(kind, ordinal, kind_ordinal, mode) catch |err| {
            self.samples[index].failure = @errorName(err);
            self.samples[index].completed_ns = now(self.io) - self.origin;
            self.samples[index].closed_ns = self.samples[index].completed_ns;
            return;
        };
        defer if (request) |owned| owned.release();
        return self.submit(work, index, &request);
    }
    pub fn traceContext(self: *Load, sequence: u64, ingestion: bool) ?sdk.protocol.negotiation.ObservationContext {
        const config = self.config.events orelse return null;
        const id = sequence | (if (ingestion) @as(u64, 1) << 63 else @as(u64, 0));
        var bytes: [8]u8 = undefined;
        std.mem.writeInt(u64, &bytes, id, .little);
        var hash = std.crypto.hash.sha2.Sha256.init(.{});
        hash.update(&config.run_id);
        hash.update(&bytes);
        return .{ .trace_id = hash.finalResult()[0..16].*, .origin_boot = config.run_id, .span_id = id, .cpu = config.cpu };
    }
    fn submit(self: *Load, work: *Work, index: usize, request: *?*sdk.Request) !void {
        if (now(self.io) - self.origin - self.samples[index].due_ns >= self.config.deadline_ns) {
            self.samples[index].failure = "ArrivalExpired";
            self.samples[index].completed_ns = now(self.io) - self.origin;
            return;
        }
        const deadline = if (self.samples[index].kind == .barrier) @import("exchange.zig").remaining(self.io, self.origin, self.config.run_deadline_ns) catch |err| {
            self.samples[index].failure = @errorName(err);
            self.samples[index].completed_ns = now(self.io) - self.origin;
            self.samples[index].closed_ns = self.samples[index].completed_ns;
            return err;
        } else self.config.deadline_ns;
        self.lock.lockUncancelable(self.io);
        work.free = false;
        work.index = index;
        self.active += 1;
        self.samples[index].submitted_ns = now(self.io) - self.origin;
        self.lock.unlock(self.io);
        const observation = self.traceContext(index + 1, false);
        self.samples[index].trace_id = if (observation) |context| context.trace_id else null;
        _ = self.client.submit(request, .{ .response_bytes = self.config.response_bytes, .deadline_ns = deadline, .observation = observation }, .{ .context = work, .completed = Work.completed, .closed = Work.closed }) catch |err| {
            self.lock.lockUncancelable(self.io);
            self.samples[index].failure = @errorName(err);
            self.samples[index].completed_ns = now(self.io) - self.origin;
            self.samples[index].closed_ns = self.samples[index].completed_ns;
            work.free = true;
            self.active -= 1;
            self.lock.unlock(self.io);
        };
    }
    fn prepare(self: *Load, kind: Kind, ordinal: usize, kind_ordinal: usize, requested_mode: sdk.protocol.types.Mode) !*sdk.Request {
        const wire = sdk.protocol;
        if (kind == .read or kind == .fresh or kind == .at_least or kind == .barrier) {
            const mode: wire.types.Mode = switch (kind) {
                .fresh, .barrier => .fresh,
                .at_least => blk: {
                    self.lock.lockUncancelable(self.io);
                    const version = self.version;
                    self.lock.unlock(self.io);
                    break :blk .{ .at_least = version orelse return error.MissingWriteVersion };
                },
                else => requested_mode,
            };
            return sdk.Request.search(self.client.environment(), .{ .query = if (kind_ordinal % 2 == 0 or kind == .barrier) .match_all else .{ .term = .{ .field = "title", .value = "hello" } }, .mode = mode, .limit = 10 }, self.config.input_bytes);
        }
        var key_buffer: [64]u8 = undefined;
        const key_number = if (kind == .seed) ordinal else kind_ordinal % self.seed;
        const key = if (kind == .insert) try std.fmt.bufPrint(&key_buffer, "new-{d}", .{ordinal}) else try std.fmt.bufPrint(&key_buffer, "{d}", .{key_number});
        var target_buffer: [64]u8 = undefined;
        const target = try std.fmt.bufPrint(&target_buffer, "{d}", .{(key_number + 1) % self.seed});
        var identity_buffer: [96]u8 = undefined;
        const identity = try std.fmt.bufPrint(&identity_buffer, "native-{s}-{d}", .{ @tagName(kind), ordinal });
        var numeric: [8]u8 = undefined;
        std.mem.writeInt(u64, &numeric, @intCast(if (kind == .value) ordinal + 1000 else ordinal), .little);
        var scratch: wire.values.NumberScratch = undefined;
        const decimal = try scratch.get(.{ .element = .u64, .count = 1, .bytes = &numeric }, 0);
        var fields = [_]wire.values.Entry{ .{ .key = "price", .value = .{ .decimal = decimal } }, .{ .key = "title", .value = .{ .string = "hello diagnostic token" } } };
        var target_fields = [_]wire.values.Entry{ .{ .key = "key", .value = .{ .string = target } }, .{ .key = "kind", .value = .{ .string = "item" } } };
        var target_values = [_]wire.values.Value{.{ .object = .{ .entries = &target_fields } }};
        var references = [_]wire.values.Entry{.{ .key = "related", .value = .{ .array = .{ .items = &target_values } } }};
        var edits = [_]wire.values.Entry{ .{ .key = "field", .value = .{ .string = "related" } }, .{ .key = "present", .value = .{ .bool = (kind_ordinal / self.seed) % 2 == 1 } }, .{ .key = "target", .value = .{ .object = .{ .entries = &target_fields } } } };
        var edit_values = [_]wire.values.Value{.{ .object = .{ .entries = &edits } }};
        var root_fields = [_]wire.values.Entry{ .{ .key = if (kind == .relation) "reference_edits" else "fields", .value = if (kind == .relation) .{ .array = .{ .items = &edit_values } } else .{ .object = .{ .entries = fields[0..if (kind == .value) 1 else 2] } } }, .{ .key = "references", .value = .{ .object = .{ .entries = &references } } } };
        const body = wire.values.Value{ .object = .{ .entries = root_fields[0..if (kind == .seed) 2 else 1] } };
        return sdk.Request.mutation(self.client.environment(), .{ .domain = try self.client.domain(), .operation = if (kind == .seed or kind == .insert) .put else .patch, .key = .{ .kind = "item", .key = key } }, identity, &body, self.config.input_bytes, .{ .nodes = self.config.input_bytes, .depth = self.config.input_bytes });
    }
};
fn now(io: std.Io) i96 {
    return std.Io.Clock.awake.now(io).nanoseconds;
}
pub fn main(init: std.process.Init) !void {
    const a = init.gpa;
    const io = init.io;
    const args = try init.minimal.args.toSlice(a);
    defer a.free(args);
    if (args.len == 2 and std.mem.eql(u8, args[1], "--layout")) {
        var buffer: [4096]u8 = undefined;
        var output = std.Io.File.Writer.init(.stdout(), io, &buffer);
        try std.json.Stringify.value(.{ .build = @tagName(@import("builtin").mode), .sample_bytes = @sizeOf(Sample), .capture_slot_bytes = @sizeOf(?*sdk.Result), .work_bytes = @sizeOf(Work) }, .{}, &output.interface);
        try output.interface.writeByte('\n');
        try output.interface.flush();
        return;
    }
    if (args.len != 9) return error.Usage; // client.json profile rate warmup duration seed inflight samples.jsonl
    const file = try std.Io.Dir.cwd().openFile(io, args[1], .{});
    defer file.close(io);
    const bytes = try a.alloc(u8, std.math.cast(usize, try file.length(io)) orelse return error.InputTooLarge);
    defer a.free(bytes);
    if (try file.readPositionalAll(io, bytes, 0) != bytes.len) return error.ConfigurationChanged;
    const parsed = try std.json.parseFromSlice(Config, a, bytes, .{});
    defer parsed.deinit();
    const profile = std.meta.stringToEnum(Kind, args[2]) orelse if (std.mem.eql(u8, args[2], "mixed")) Kind.read else return error.Usage;
    const mixed = std.mem.eql(u8, args[2], "mixed");
    const rate = try std.fmt.parseInt(usize, args[3], 10);
    const warmup = try std.fmt.parseInt(usize, args[4], 10);
    const duration = try std.fmt.parseInt(usize, args[5], 10);
    const seed = try std.fmt.parseInt(usize, args[6], 10);
    const cap = try std.fmt.parseInt(usize, args[7], 10);
    if (rate == 0 or duration == 0 or seed < 2 or cap == 0 or cap > parsed.value.client.active_calls) return error.InvalidLoadPlan;
    const count = try std.math.mul(usize, rate, try std.math.add(usize, warmup, duration));
    const total = try std.math.add(usize, try std.math.add(usize, count, seed), 2);
    const client = try sdk.Client.create(a, io, parsed.value.client);
    defer {
        client.close();
        client.join() catch unreachable;
        client.destroy() catch unreachable;
    }
    try client.awaitReady();
    const works = try a.alloc(Work, cap);
    defer a.free(works);
    if (parsed.value.oracle_every == 0 or ((count / parsed.value.oracle_every + parsed.value.families.len + 2) * parsed.value.response_bytes > parsed.value.oracle_bytes)) return error.InsufficientOracleBudget;
    const captures = try a.alloc(?*sdk.Result, total);
    @memset(captures, null);
    defer {
        for (captures) |capture| if (capture) |result| result.release();
        a.free(captures);
    }
    const samples = try a.alloc(Sample, total);
    defer a.free(samples);
    var load = Load{ .io = io, .allocator = a, .client = client, .config = parsed.value, .origin = now(io), .seed = seed, .works = works, .samples = samples, .captures = captures };
    defer {
        if (load.seed_input) |*input| input.close(io);
        if (load.load_input) |*input| input.close(io);
        load.family_ordinals.deinit(a);
        for (samples[0..load.used]) |sample| if (sample.family) |family| a.free(family);
    }
    if (parsed.value.seed_input) |path| {
        load.seed_input = try source.Source.open(a, io, path, parsed.value.input_bytes);
        load.load_input = try source.Source.open(a, io, parsed.value.load_input orelse return error.MissingWorkloadInput, parsed.value.input_bytes);
    }
    for (works) |*work| work.* = .{ .owner = &load };
    load.planned = duration * rate;
    load.nominal_ns = @as(i96, @intCast(duration)) * std.time.ns_per_s;
    var reported = false;
    defer if (!reported) {
        load.wait();
        report(&load, args[8], args[2], rate) catch |err| std.debug.print("report failed: {s}\n", .{@errorName(err)});
    };
    const overlap = if (load.config.overlap) |config| try @import("overlap.zig").Runner.create(a, io, client, config, load.config.input_bytes, load.config.response_bytes, load.config.deadline_ns, load.config.run_deadline_ns) else null;
    defer if (overlap) |runner| runner.destroy();
    var overlap_reported = false;
    errdefer if (!overlap_reported) if (overlap) |runner| {
        runner.stop();
        runner.report(args[8]) catch |err| std.debug.print("overlap report failed: {s}\n", .{@errorName(err)});
    };
    if (overlap) |runner| try runner.start();
    if (load.config.reuse_seed) {
        if (load.seed_input == null or profile != .scenario or overlap != null) return error.InvalidReusedFixture;
    } else if (load.config.seed_mode == .set) {
        if (load.seed_input == null or load.config.ingest_kinds.len == 0) return error.MissingIngestInput;
        try @import("ingest.zig").seed(&load);
    } else for (0..seed) |i| try load.issue(.seed, i, false, now(io), .nrt);
    if (!load.config.reuse_seed) if (load.seed_input) |*input| try input.finish();
    try checkpoint(&load, args[8]);
    load.wait();
    try checkpoint(&load, args[8]);
    for (samples[0..load.used]) |sample| if (!sample.success) return error.SeedFailed;
    load.phase = .initial_view;
    try load.issue(.barrier, 0, false, now(io), .fresh);
    load.wait();
    if (!samples[load.used - 1].success) return error.InitialViewFailed;
    if (load.config.reuse_seed and samples[load.used - 1].count != seed) return error.ReusedFixtureCountMismatch;
    if (overlap) |runner| runner.stop();
    // Diagnostic setup precedes all scheduled arrivals. A pipe completion,
    // not a timed sleep, starts the measured load after Xcode is recording.
    if (load.config.profile_online_gate) {
        std.debug.print("profile-online-ready\n", .{});
        var gate: [1]u8 = undefined;
        var input = std.Io.File.stdin().reader(io, &gate);
        if (try input.interface.takeByte() != 1) return error.InvalidProfileGate;
    }
    if (overlap) |runner| {
        try runner.report(args[8]);
        overlap_reported = true;
    }
    const start = now(io);
    load.started = start + @as(i96, @intCast(warmup)) * std.time.ns_per_s;
    load.phase = .load;
    // This cycle is the diagnostic workload: 50 value + 50 relation + 500
    // search calls/s at rate=600. It is not a runtime scheduling coefficient.
    const cycle = [_]Kind{ .value, .relation, .read, .read, .read, .read, .read, .read, .read, .read, .read, .read };
    for (0..count) |i| {
        const due = start + @as(i96, @intCast((@as(u128, i) * std.time.ns_per_s) / rate));
        try (std.Io.Clock.Timestamp{ .clock = .awake, .raw = .{ .nanoseconds = due } }).wait(io);
        load.lock.lockUncancelable(io);
        const uncertain = load.uncertain;
        load.lock.unlock(io);
        // Frozen scenarios do not derive later input from returned state.
        // Keep their scheduled failures/missing outcomes and reconcile after
        // the run; only the count-dependent synthetic source must stop here.
        if (uncertain and load.load_input == null) return error.UncertainMutation;
        const selected = if (mixed) cycle[i % cycle.len] else profile;
        const mode: sdk.protocol.types.Mode = switch (load.config.consistency) {
            .nrt => .nrt,
            .fresh => .fresh,
            .at_least => blk: {
                load.lock.lockUncancelable(io);
                const v = load.version;
                load.lock.unlock(io);
                break :blk .{ .at_least = v orelse return error.MissingWriteVersion };
            },
        };
        try load.issue(selected, i, i >= warmup * rate, due, mode);
    }
    try (std.Io.Clock.Timestamp{ .clock = .awake, .raw = .{ .nanoseconds = start + @as(i96, @intCast(warmup + duration)) * std.time.ns_per_s } }).wait(io);
    try checkpoint(&load, args[8]);
    load.wait();
    if (load.uncertain and load.load_input == null) return error.UncertainMutation;
    if (load.load_input) |*input| try input.finish();
    load.measured_end_ns = now(io) - load.started;
    if (load.config.page_cases.len != 0) try @import("pages.zig").run(&load, args[8]);
    load.phase = .final_view;
    try load.issue(.barrier, count, false, now(io), .fresh);
    load.wait();
    if (!samples[load.used - 1].success) return error.FinalViewFailed;
    for (samples[0..load.used]) |sample| if (sample.measured and !sample.success) return error.LoadFailed;
    load.phase = .finished;
    reported = true;
    try report(&load, args[8], args[2], rate);
}
/// Host-thread snapshot: never performs file IO in an SDK callback or holds
/// the callback mutex while encoding/writing. A killed load keeps prior rows.
fn checkpoint(load: *Load, path: []const u8) !void {
    load.lock.lockUncancelable(load.io);
    const snapshot = load.allocator.dupe(Sample, load.samples[0..load.used]) catch |err| {
        load.lock.unlock(load.io);
        return err;
    };
    load.lock.unlock(load.io);
    defer load.allocator.free(snapshot);
    var output = try std.Io.Dir.cwd().createFile(load.io, path, .{});
    defer output.close(load.io);
    var buffer: [16 * 1024]u8 = undefined;
    var writer = output.writer(load.io, &buffer);
    for (snapshot) |sample| {
        try std.json.Stringify.value(sample, .{}, &writer.interface);
        try writer.interface.writeByte('\n');
    }
    try writer.interface.flush();
}
fn report(load: *Load, path: []const u8, profile: []const u8, rate: usize) !void {
    const io = load.io;
    try @import("resolve.zig").run(load);
    load.client.close();
    try load.client.join();
    const statistics = try load.client.statistics();
    var output = try std.Io.Dir.cwd().createFile(io, path, .{});
    defer output.close(io);
    var buffer: [16 * 1024]u8 = undefined;
    var writer = output.writer(io, &buffer);
    var success: usize = 0;
    var failed: usize = 0;
    for (load.samples[0..load.used]) |sample| {
        try std.json.Stringify.value(sample, .{}, &writer.interface);
        try writer.interface.writeByte('\n');
        if (sample.measured) {
            if (sample.success) success += 1 else failed += 1;
        }
    }
    try writer.interface.flush();
    const capture_path = try std.fmt.allocPrint(load.allocator, "{s}.results", .{path});
    defer load.allocator.free(capture_path);
    var capture_file = try std.Io.Dir.cwd().createFile(io, capture_path, .{});
    defer capture_file.close(io);
    var capture_buffer: [16384]u8 = undefined;
    var capture_writer = capture_file.writer(io, &capture_buffer);
    for (load.captures, 0..) |capture, index| if (capture) |result| {
        try std.json.Stringify.value(.{ .sample = index, .value = result.value() }, .{ .emit_strings_as_arrays = true }, &capture_writer.interface);
        try capture_writer.interface.writeByte('\n');
    };
    try capture_writer.interface.flush();
    var stdout_buffer: [4096]u8 = undefined;
    var stdout = std.Io.File.Writer.init(.stdout(), io, &stdout_buffer);
    try std.json.Stringify.value(.{ .scope = "native SDK diagnostic", .process = @import("process_usage").read(), .statistics = statistics, .ingest_calls = load.ingest_calls, .ingest_capacity_waits = load.ingest_capacity_waits, .ingest_error = load.ingest_error, .ingest_input_bytes = load.ingest_input_bytes, .profile = profile, .offered = rate, .phase = load.phase, .planned = load.planned, .success = success, .failed = failed, .omitted = load.planned - success - failed, .samples = load.used, .uncertain = load.uncertain, .final_count = if (load.used != 0) load.samples[load.used - 1].count else null, .expected_count = load.expectedCount(), .nominal_ns = load.nominal_ns, .wall_ns = if (load.measured_end_ns != 0) load.measured_end_ns else @as(?i96, null) }, .{}, &stdout.interface);
    try stdout.interface.writeByte('\n');
    try stdout.interface.flush();
}
