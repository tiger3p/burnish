//! Producer-owned numbering and durable prefix for bounded concurrent input.
//! Client/Ticket owns network lifetimes; this value retains no request/result.
const std = @import("std");
const wire = @import("../protocol/client/root.zig");
const Page = @import("ingest_page.zig").IngestPage;
const Request = @import("request.zig").Request;
pub const IngestSequence = struct {
    handle: wire.ingestion.Handle,
    pages: u64,
    items: u64,
    durable: wire.ingestion.Progress,
    window: usize,
    pub const Captured = struct { request: *Request, header: wire.ingestion.AppendHeader, count: u32 };

    pub fn init(progress: wire.ingestion.Progress, call_capacity: usize) !IngestSequence {
        if (progress.decision != .accepted or progress.phase != .open or progress.failure != .none or progress.append_slots == 0 or call_capacity == 0) return error.InvalidIngestSequence;
        var durable = progress;
        durable.results = &.{};
        return .{ .handle = progress.handle, .pages = progress.pages, .items = progress.received, .durable = durable, .window = @min(call_capacity, progress.append_slots) };
    }
    /// Capture precedes numbering advance. Caller must retain at most window
    /// live input calls and join every Ticket before releasing observer state.
    pub fn capture(self: *IngestSequence, page: *const Page) !Captured {
        const count = page.count();
        const pages = try std.math.add(u64, self.pages, 1);
        const items = try std.math.add(u64, self.items, count);
        const header = wire.ingestion.AppendHeader{ .handle = self.handle, .page = self.pages, .first = self.items };
        const request = try Request.fromIngestPage(page, header);
        self.pages = pages;
        self.items = items;
        return .{ .request = request, .header = header, .count = count };
    }
    /// A response may describe a later durable prefix. Earlier completions
    /// cannot regress it. Input acceptance never claims item terminal success.
    pub fn accepted(self: *IngestSequence, captured: Captured, progress: wire.ingestion.Progress) !void {
        if (!std.meta.eql(progress.handle, self.handle) or progress.decision != .accepted or progress.failure != .none or progress.phase == .failed or progress.phase == .cancelled) return error.IngestRejected;
        if (progress.pages <= captured.header.page or progress.received < captured.header.first + captured.count or progress.pages > self.pages or progress.received > self.items) return error.InvalidIngestReceipt;
        if (progress.pages < self.durable.pages) return;
        if (progress.pages == self.durable.pages and (progress.received != self.durable.received or !std.mem.eql(u8, &progress.chain, &self.durable.chain))) return error.InvalidIngestReceipt;
        self.durable = progress;
        self.durable.results = &.{};
    }
};
