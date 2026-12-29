//! Producer-thread join for setup/ingest orchestration. SDK reactor workers
//! only publish a result and Closed; the observer never waits or writes files.
const std = @import("std");
const sdk = @import("burnish_client");
pub const Failure = struct { cause: ?anyerror = null, outcome_unknown: bool = false };
pub fn remaining(io: std.Io, origin: i96, budget: u64) !u64 {
    const elapsed = std.Io.Clock.awake.now(io).nanoseconds - origin;
    if (elapsed < 0 or elapsed >= budget) return error.RunDeadlineExceeded;
    return @intCast(@as(i96, budget) - elapsed);
}
pub fn call(io: std.Io, client: *sdk.Client, request: *?*sdk.Request, response_bytes: usize, deadline_ns: u64) !*sdk.Result {
    return callObserved(io, client, request, response_bytes, deadline_ns, null);
}
pub fn callObserved(io: std.Io, client: *sdk.Client, request: *?*sdk.Request, response_bytes: usize, deadline_ns: u64, diagnosis: ?*Failure) !*sdk.Result {
    return callTraced(io, client, request, response_bytes, deadline_ns, diagnosis, null);
}
/// Stable caller-owned observer state from submit through actual Closed.
/// Producer work may run before wait; callbacks only transfer result ownership.
pub const Pending = struct {
    client: *sdk.Client,
    io: std.Io,
    done: std.Io.Event = .unset,
    value: ?*sdk.Result = null,
    failure: ?anyerror = null,
    unknown: bool = false,
    ticket: ?sdk.Ticket = null,
    pub fn start(self: *Pending, request: *?*sdk.Request, response_bytes: usize, deadline_ns: u64, observation: ?sdk.protocol.negotiation.ObservationContext) !void {
        std.debug.assert(self.ticket == null and self.value == null);
        self.done = .unset;
        self.failure = null;
        self.unknown = false;
        self.ticket = try self.client.submit(request, .{ .response_bytes = response_bytes, .deadline_ns = deadline_ns, .observation = observation }, .{ .context = self, .completed = completed, .closed = closed });
    }
    pub fn wait(self: *Pending, diagnosis: ?*Failure) !*sdk.Result {
        std.debug.assert(self.ticket != null);
        self.done.waitUncancelable(self.io);
        self.ticket = null;
        if (self.failure) |err| {
            if (diagnosis) |out| out.* = .{ .cause = err, .outcome_unknown = self.unknown };
            return err;
        }
        const result = self.value.?;
        self.value = null;
        return result;
    }
    pub fn deinit(self: *Pending) void {
        if (self.ticket) |ticket| {
            self.client.cancel(ticket);
            self.done.waitUncancelable(self.io);
        }
        if (self.value) |result| result.release();
        self.ticket = null;
        self.value = null;
    }
    fn completed(pointer: *anyopaque, completion: sdk.Completion) void {
        const self: *Pending = @ptrCast(@alignCast(pointer));
        switch (completion) {
            .result => |result| self.value = result,
            .transport => |failure| {
                self.failure = failure.cause;
                self.unknown = failure.outcome_unknown;
            },
        }
    }
    fn closed(pointer: *anyopaque, _: sdk.Ticket) void {
        const self: *Pending = @ptrCast(@alignCast(pointer));
        self.done.set(self.io);
    }
};

/// Producer-owned input requests. A slot has a stable callback address and
/// retains its original page through receipts, capacity retries and shutdown.
pub const AppendWindow = struct {
    allocator: std.mem.Allocator,
    sequence: sdk.IngestSequence,
    slots: []Slot,
    head: usize = 0,
    live: usize = 0,

    pub const Slot = struct {
        pending: Pending,
        page: ?sdk.IngestSequence.Captured = null,

        pub fn send(self: *Slot, response_bytes: usize, deadline_ns: u64, observation: ?sdk.protocol.negotiation.ObservationContext) !void {
            var request: ?*sdk.Request = try self.page.?.request.retain();
            defer if (request) |input| input.release();
            try self.pending.start(&request, response_bytes, deadline_ns, observation);
        }
    };

    pub fn init(a: std.mem.Allocator, io: std.Io, client: *sdk.Client, progress: sdk.protocol.ingestion.Progress, call_capacity: usize) !AppendWindow {
        const sequence = try sdk.IngestSequence.init(progress, call_capacity);
        const slots = try a.alloc(Slot, sequence.window);
        for (slots) |*slot| slot.* = .{ .pending = .{ .io = io, .client = client } };
        return .{ .allocator = a, .sequence = sequence, .slots = slots };
    }

    pub fn deinit(self: *AppendWindow) void {
        for (self.slots) |*slot| {
            slot.pending.deinit();
            if (slot.page) |page| page.request.release();
        }
        self.allocator.free(self.slots);
    }

    pub fn full(self: *const AppendWindow) bool {
        return self.live == self.slots.len;
    }

    pub fn capture(self: *AppendWindow, page: *const sdk.IngestPage) !*Slot {
        std.debug.assert(!self.full());
        const slot = &self.slots[(self.head + self.live) % self.slots.len];
        slot.page = try self.sequence.capture(page);
        self.live += 1;
        return slot;
    }

    pub fn first(self: *AppendWindow) ?*Slot {
        return if (self.live == 0) null else &self.slots[self.head];
    }

    pub fn accepted(self: *AppendWindow, receipt: sdk.protocol.ingestion.Progress) !void {
        const slot = self.first().?;
        const page = slot.page.?;
        try self.sequence.accepted(page, receipt);
        page.request.release();
        slot.page = null;
        self.head = (self.head + 1) % self.slots.len;
        self.live -= 1;
    }

    /// Sealing requires a durable receipt covering every captured ordinal.
    pub fn finish(self: *const AppendWindow) !sdk.protocol.ingestion.Progress {
        const durable = self.sequence.durable;
        if (self.live != 0 or durable.pages != self.sequence.pages or durable.received != self.sequence.items) return error.InvalidIngestReceipt;
        return durable;
    }
};

pub fn callTraced(io: std.Io, client: *sdk.Client, request: *?*sdk.Request, response_bytes: usize, deadline_ns: u64, diagnosis: ?*Failure, observation: ?sdk.protocol.negotiation.ObservationContext) !*sdk.Result {
    var pending = Pending{ .io = io, .client = client };
    defer pending.deinit();
    try pending.start(request, response_bytes, deadline_ns, observation);
    return pending.wait(diagnosis);
}
