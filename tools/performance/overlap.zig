//! Independent open-loop search arrivals during ingestion. Owns samples and
//! callback slots until Closed; never changes the ingest producer's state.
//! Frozen fields-only 100k fixture: body w0000042 has 2343 final matches.
const std = @import("std");
const sdk = @import("burnish_client");
pub const Config = struct { rate: usize, active: usize };
const Sample = struct { due_ns: i96, started_ns: i96, completed_ns: i96 = 0, count: ?u64 = null, failure: ?[]const u8 = null };
const Slot = struct {
    owner: *Runner,
    index: ?usize = null,
    fn completed(pointer: *anyopaque, completion: sdk.Completion) void {
        const self: *Slot = @ptrCast(@alignCast(pointer));
        const o = self.owner;
        o.lock.lockUncancelable(o.io);
        defer o.lock.unlock(o.io);
        const row = &o.samples[self.index.?];
        row.completed_ns = o.now() - o.origin;
        switch (completion) {
            .transport => |f| row.failure = @errorName(f.cause),
            .result => |r| {
                defer r.release();
                switch (r.value()) {
                    .search => |s| {
                        row.count = s.count;
                        if (s.count > 2343 or s.hits.len > 10) row.failure = "InvalidSearchResult";
                    },
                    .failure => |f| row.failure = @tagName(f.code),
                    else => row.failure = "UnexpectedResult",
                }
            },
        }
    }
    fn closed(pointer: *anyopaque, _: sdk.Ticket) void {
        const self: *Slot = @ptrCast(@alignCast(pointer));
        const o = self.owner;
        o.lock.lockUncancelable(o.io);
        self.index = null;
        o.active -= 1;
        o.changed.broadcast(o.io);
        o.lock.unlock(o.io);
    }
};
pub const Runner = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    client: *sdk.Client,
    config: Config,
    input_bytes: usize,
    response_bytes: usize,
    deadline_ns: u64,
    samples: []Sample,
    slots: []Slot,
    used: usize = 0,
    active: usize = 0,
    origin: i96 = 0,
    ended_ns: i96 = 0,
    stop_flag: std.atomic.Value(bool) = .init(false),
    thread: ?std.Thread = null,
    failure: ?anyerror = null,
    lock: std.Io.Mutex = .init,
    changed: std.Io.Condition = .init,
    pub fn create(a: std.mem.Allocator, io: std.Io, client: *sdk.Client, config: Config, input: usize, response: usize, deadline: u64, run_deadline: u64) !*Runner {
        if (config.rate == 0 or config.rate > std.time.ns_per_s or config.active == 0 or config.active >= client.callCapacity()) return error.InvalidOverlapConfig;
        const capacity = std.math.cast(usize, (@as(u128, run_deadline) * config.rate) / std.time.ns_per_s + 1) orelse return error.SampleCapacity;
        const self = try a.create(Runner);
        errdefer a.destroy(self);
        const samples = try a.alloc(Sample, capacity);
        errdefer a.free(samples);
        const slots = try a.alloc(Slot, config.active);
        self.* = .{ .allocator = a, .io = io, .client = client, .config = config, .input_bytes = input, .response_bytes = response, .deadline_ns = deadline, .samples = samples, .slots = slots };
        for (slots) |*s| s.* = .{ .owner = self };
        return self;
    }
    fn now(self: *Runner) i96 {
        return std.Io.Clock.awake.now(self.io).nanoseconds;
    }
    pub fn start(self: *Runner) !void {
        self.origin = self.now();
        self.thread = try std.Thread.spawn(.{}, run, .{self});
    }
    pub fn stop(self: *Runner) void {
        if (self.stop_flag.load(.acquire)) return;
        self.ended_ns = self.now() - self.origin;
        self.stop_flag.store(true, .release);
    }
    fn run(self: *Runner) void {
        self.arrivals() catch |err| {
            self.failure = err;
        };
    }
    fn arrivals(self: *Runner) !void {
        var ordinal: usize = 0;
        while (!self.stop_flag.load(.acquire)) : (ordinal += 1) {
            const due = self.origin + @as(i96, @intCast((@as(u128, ordinal) * std.time.ns_per_s) / self.config.rate));
            try (std.Io.Clock.Timestamp{ .clock = .awake, .raw = .{ .nanoseconds = due } }).wait(self.io);
            if (self.stop_flag.load(.acquire)) break;
            self.lock.lockUncancelable(self.io);
            if (self.used == self.samples.len) {
                self.lock.unlock(self.io);
                return error.SampleCapacity;
            }
            const index = self.used;
            self.used += 1;
            self.samples[index] = .{ .due_ns = due - self.origin, .started_ns = self.now() - self.origin };
            var available: ?*Slot = null;
            for (self.slots) |*slot| if (slot.index == null) {
                available = slot;
                break;
            };
            if (available) |slot| {
                slot.index = index;
                self.active += 1;
            }
            self.lock.unlock(self.io);
            if (available) |slot| {
                self.submit(slot) catch |err| {
                    self.lock.lockUncancelable(self.io);
                    self.samples[index].failure = @errorName(err);
                    self.samples[index].completed_ns = self.now() - self.origin;
                    slot.index = null;
                    self.active -= 1;
                    self.changed.broadcast(self.io);
                    self.lock.unlock(self.io);
                };
            } else {
                self.samples[index].failure = "ClientCapacity";
                self.samples[index].completed_ns = self.now() - self.origin;
            }
        }
    }
    fn submit(self: *Runner, slot: *Slot) !void {
        var request: ?*sdk.Request = try sdk.Request.search(self.client.environment(), .{ .query = .{ .term = .{ .field = "body", .value = "w0000042" } }, .mode = .nrt, .limit = 10 }, self.input_bytes);
        defer if (request) |r| r.release();
        _ = try self.client.submit(&request, .{ .response_bytes = self.response_bytes, .deadline_ns = self.deadline_ns }, .{ .context = slot, .completed = Slot.completed, .closed = Slot.closed });
    }
    fn join(self: *Runner) void {
        if (self.thread) |thread| {
            thread.join();
            self.thread = null;
        }
        self.lock.lockUncancelable(self.io);
        defer self.lock.unlock(self.io);
        while (self.active != 0) self.changed.waitUncancelable(self.io, &self.lock);
    }
    pub fn report(self: *Runner, path: []const u8) !void {
        self.join();
        const filename = try std.fmt.allocPrint(self.allocator, "{s}.overlap.json", .{path});
        defer self.allocator.free(filename);
        var file = try std.Io.Dir.cwd().createFile(self.io, filename, .{});
        defer file.close(self.io);
        var buffer: [16384]u8 = undefined;
        var output = file.writer(self.io, &buffer);
        try std.json.Stringify.value(.{ .rate = self.config.rate, .active = self.config.active, .window_ns = self.ended_ns, .failure = if (self.failure) |err| @errorName(err) else null, .samples = self.samples[0..self.used] }, .{}, &output.interface);
        try output.interface.flush();
        if (self.failure) |err| return err;
    }
    pub fn destroy(self: *Runner) void {
        self.stop_flag.store(true, .release);
        self.join();
        const a = self.allocator;
        a.free(self.slots);
        a.free(self.samples);
        a.destroy(self);
    }
};
