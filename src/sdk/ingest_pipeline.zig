//! Bounded pipelined `append_ingest` slot ring shared across `http_gateway` and `cli/import` (`ZS-378`).
//!
//! Owns the fixed `max_slots`-slot `Observer` ring, FIFO page-order draining,
//! `ActiveCallLimit` backpressure signaling, `handle`/`chain`/`wrote_durable`
//! tracking, and cancel-before-wait unwind safety (preventing dangling stack
//! observer callbacks, `*sdk.Result` leaks, or 30s server page-order stalls on error).
//!
//! Address stability: `IngestPipeline` stores observer pointers into its inline
//! `slots` array, so callers must keep it at a stable stack/heap address once
//! `trySubmit` has been called and always invoke `deinit()` before unwinding.
const std = @import("std");
const wire = @import("../protocol/client/root.zig");
const Client = @import("client.zig").Client;
const session = @import("session.zig");
const Completion = session.Completion;
const Observer = session.Observer;
const Ticket = session.Ticket;
const CallOptions = session.Options;
const Request = @import("request.zig").Request;
const Result = @import("result.zig").Result;

pub const IngestPipeline = struct {
    pub const max_slots: usize = 6;

    const Slot = struct {
        io: std.Io,
        active: bool = false,
        ticket: ?Ticket = null,
        done: std.Io.Event = .unset,
        completion: ?Completion = null,

        fn completed(ptr: *anyopaque, val: Completion) void {
            const slot: *@This() = @ptrCast(@alignCast(ptr));
            slot.completion = val;
        }

        fn closed(ptr: *anyopaque, _: Ticket) void {
            const slot: *@This() = @ptrCast(@alignCast(ptr));
            slot.done.set(slot.io);
        }
    };

    pub const DrainEvent = union(enum) {
        /// Accepted `append_ingest` receipt; `handle`, `chain`, and `wrote_durable`
        /// have already been updated. Caller MUST call `result.release()`.
        accepted: struct {
            result: *Result,
            progress: wire.ingestion.Progress,
        },
        /// Non-accepted `.ingest` receipt (e.g. `.capacity`, `.stale`, `.failed`).
        /// `handle` and `chain` have been updated. Caller MUST call `result.release()`.
        rejected_progress: struct {
            result: *Result,
            progress: wire.ingestion.Progress,
        },
        /// Transport failure, protocol `.failure`, or unexpected result variant.
        /// If `.result`, caller MUST call `result.release()`.
        completion: Completion,
        /// Ticket closed without delivering a completion.
        missing_completion,
    };

    io: std.Io,
    client: *Client,
    window: usize,
    slots: [max_slots]Slot,
    head: usize = 0,
    in_flight: usize = 0,
    handle: wire.ingestion.Handle,
    chain: [32]u8,
    wrote_durable: bool,

    pub fn init(
        io: std.Io,
        client: *Client,
        handle: wire.ingestion.Handle,
        chain: [32]u8,
        window: usize,
        wrote_durable: bool,
    ) IngestPipeline {
        var slots: [max_slots]Slot = undefined;
        for (&slots) |*s| s.* = .{ .io = io };
        return .{
            .io = io,
            .client = client,
            .window = @min(@max(window, 1), max_slots),
            .slots = slots,
            .handle = handle,
            .chain = chain,
            .wrote_durable = wrote_durable,
        };
    }

    pub fn setWindow(self: *IngestPipeline, window: usize) void {
        self.window = @min(@max(window, 1), max_slots);
    }

    pub fn isFull(self: *const IngestPipeline) bool {
        return self.in_flight >= self.window;
    }

    pub fn hasInFlight(self: *const IngestPipeline) bool {
        return self.in_flight > 0;
    }

    /// Submits `req_ptr` into the next free slot. Returns `false` (leaving `req_ptr`
    /// intact for retry) when the client reports `error.ActiveCallLimit` while at
    /// least one slot is already in flight so the caller can `drainOldest()` and retry.
    pub fn trySubmit(self: *IngestPipeline, req_ptr: *?*Request, opts: CallOptions) !bool {
        std.debug.assert(self.in_flight < max_slots);
        const tail_idx = (self.head + self.in_flight) % max_slots;
        const slot = &self.slots[tail_idx];
        slot.* = .{ .io = self.io, .active = true };
        const obs_cb = Observer{
            .context = slot,
            .completed = Slot.completed,
            .closed = Slot.closed,
        };
        if (self.client.submit(req_ptr, opts, obs_cb)) |tk| {
            slot.ticket = tk;
            self.in_flight += 1;
            return true;
        } else |err| {
            slot.active = false;
            if (err == error.ActiveCallLimit and self.in_flight > 0) return false;
            return err;
        }
    }

    /// Blocks until the oldest in-flight slot completes in strict FIFO page order.
    pub fn drainOldest(self: *IngestPipeline) DrainEvent {
        std.debug.assert(self.in_flight > 0);
        const slot = &self.slots[self.head];
        slot.done.waitUncancelable(self.io);
        const comp_opt = slot.completion;
        slot.completion = null;
        slot.ticket = null;
        slot.active = false;
        self.head = (self.head + 1) % max_slots;
        self.in_flight -= 1;

        const comp = comp_opt orelse return .missing_completion;
        switch (comp) {
            .transport => return .{ .completion = comp },
            .result => |res| switch (res.value()) {
                .ingest => |prog| {
                    self.handle = prog.handle;
                    self.chain = prog.chain;
                    if (prog.decision != .accepted) {
                        return .{ .rejected_progress = .{ .result = res, .progress = prog } };
                    }
                    self.wrote_durable = true;
                    return .{ .accepted = .{ .result = res, .progress = prog } };
                },
                else => return .{ .completion = comp },
            },
        }
    }

    /// Drains all remaining in-flight slots, optionally cancelling them first so an
    /// earlier page failure never stalls 30s waiting on server page-order sequencing.
    /// Preserves `wrote_durable`, `handle`, and `chain` across any completing receipts.
    pub fn drainRemaining(self: *IngestPipeline, cancel_inflight: bool) void {
        if (cancel_inflight and self.in_flight > 0) {
            // Remaining pages were already submitted and may commit durably on Shard-Raft.
            self.wrote_durable = true;
            var k: usize = 0;
            while (k < self.in_flight) : (k += 1) {
                const s = &self.slots[(self.head + k) % max_slots];
                if (s.ticket) |tk| self.client.cancel(tk);
            }
        }
        while (self.in_flight > 0) {
            const slot = &self.slots[self.head];
            slot.done.waitUncancelable(self.io);
            if (slot.completion) |comp| {
                switch (comp) {
                    .transport => |fail| {
                        if (fail.outcome_unknown) self.wrote_durable = true;
                    },
                    .result => |res| {
                        defer res.release();
                        switch (res.value()) {
                            .ingest => |prog| {
                                self.handle = prog.handle;
                                self.chain = prog.chain;
                                if (prog.decision == .accepted) self.wrote_durable = true;
                            },
                            .failure => |fail| {
                                if (fail.outcome_unknown) self.wrote_durable = true;
                            },
                            else => {},
                        }
                    },
                }
                slot.completion = null;
            }
            slot.ticket = null;
            slot.active = false;
            self.head = (self.head + 1) % max_slots;
            self.in_flight -= 1;
        }
    }

    /// Unwind safety: cancels and drains any remaining in-flight slots before stack frame exit.
    pub fn deinit(self: *IngestPipeline) void {
        if (self.in_flight > 0) {
            self.drainRemaining(true);
        }
    }
};
