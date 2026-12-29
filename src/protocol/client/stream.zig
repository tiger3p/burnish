//! One duplex call's wire state. The connection owner serializes all access.
//! Observation timeout is deliberately absent: it cannot release wire state.
const std = @import("std");
const frame = @import("frame.zig");
pub const Direction = enum { client, server };
pub const Stream = struct {
    id: u64,
    input_bytes: u64,
    input_at: u64 = 0,
    input_credit: u64 = 0,
    result_credit: u64,
    result_limit: u64,
    client_sequence: u64 = 0,
    server_sequence: u64 = 0,
    opened: bool = false,
    ready: bool = false,
    input_finished: bool = false,
    input_closed: bool = false,
    cancelled: bool = false,
    ended: bool = false,

    pub fn init(id: u64, input_bytes: u64, result_limit: u64, prepaid_input: ?u64) !Stream {
        if (id == 0 or result_limit == 0) return error.InvalidStream;
        if (prepaid_input) |n| if (n < input_bytes) return error.InsufficientPermit;
        return .{ .id = id, .input_bytes = input_bytes, .result_credit = result_limit, .result_limit = result_limit, .input_credit = if (prepaid_input != null) input_bytes else 0, .ready = prepaid_input != null };
    }
    /// Called exactly once at header admission, before payload buffering. On
    /// failure the connection closes; partial records cannot be skipped safely.
    pub fn accept(self: *Stream, direction: Direction, h: frame.Header) !void {
        if (h.stream != self.id or h.kind.control()) return error.InvalidStream;
        const sequence = if (direction == .client) &self.client_sequence else &self.server_sequence;
        if (sequence.* != h.sequence) return error.InvalidSequence;
        if (sequence.* > std.math.maxInt(u32)) return error.SequenceExhausted;
        switch (direction) {
            .client => switch (h.kind) {
                .open => {
                    if (self.opened or h.sequence != 0) return error.InvalidStreamState;
                    self.opened = true;
                },
                .input => {
                    if (!self.opened or !self.ready or self.input_finished or self.input_closed or self.cancelled) return error.InvalidStreamState;
                    if (h.payload_bytes == 0 or h.payload_bytes > self.input_credit or h.payload_bytes > self.input_bytes - self.input_at) return error.CreditExceeded;
                    self.input_credit -= h.payload_bytes;
                    self.input_at += h.payload_bytes;
                },
                .finish_input => {
                    if (!self.opened or self.input_finished or self.input_closed or self.cancelled or h.payload_bytes != 0 or self.input_at != self.input_bytes) return error.InvalidStreamState;
                    self.input_finished = true;
                },
                .cancel => {
                    if (!self.opened or self.cancelled or self.input_closed) return error.InvalidStreamState;
                    self.cancelled = true;
                },
                .input_closed => {
                    if (!self.opened or self.input_closed or h.payload_bytes != 0) return error.InvalidStreamState;
                    self.input_closed = true;
                },
                else => return error.InvalidDirection,
            },
            .server => switch (h.kind) {
                .ready => {
                    if (!self.opened or self.ready or self.ended) return error.InvalidStreamState;
                    // The Ready payload producer supplies the byte reservation
                    // with grantInput after decoding/allocating the backing.
                    self.ready = true;
                },
                .result => {
                    if (!self.opened or self.ended or !self.input_finished) return error.InvalidStreamState;
                    if (h.payload_bytes == 0 or h.payload_bytes > self.result_credit) return error.CreditExceeded;
                    self.result_credit -= h.payload_bytes;
                },
                .end => {
                    if (!self.opened or self.ended) return error.InvalidStreamState;
                    self.ended = true;
                },
                else => return error.InvalidDirection,
            },
        }
        sequence.* += 1; // u64 sentinel prevents wrapping the on-wire u32.
    }
    pub fn next(self: *const Stream, direction: Direction, kind: frame.Kind, payload_bytes: u32) !frame.Header {
        const sequence = if (direction == .client) self.client_sequence else self.server_sequence;
        return .{ .kind = kind, .stream = self.id, .sequence = std.math.cast(u32, sequence) orelse return error.SequenceExhausted, .payload_bytes = payload_bytes };
    }
    /// Only an actual receiver reservation may be granted. A consumed input
    /// prefix is never re-opened as space for bytes beyond the declared input.
    pub fn grantInput(self: *Stream, amount: u64) !void {
        if (!self.ready or self.input_finished or self.input_closed or self.ended) return error.InvalidStreamState;
        if (amount > self.input_bytes - self.input_at - self.input_credit) return error.CreditExceeded;
        self.input_credit += amount;
    }
    pub fn returnResult(self: *Stream, amount: u64) !void {
        if (self.ended or amount == 0 or amount > self.result_limit - self.result_credit) return error.CreditExceeded;
        self.result_credit += amount;
    }
    /// Both wire boundaries are necessary, not sufficient: the caller must
    /// separately finish captured sends, decoders, callbacks and server Work.
    pub fn wireClosed(self: *const Stream) bool {
        return self.ended and (self.input_finished or self.input_closed);
    }
};
