//! Bounded owned mutation bytes, independent of a session's next receipt.
//! The producer exclusively appends/clears; Request copies the page on capture.
const std = @import("std");
const envs = @import("../runtime/environment.zig");
const wire = @import("../protocol/client/root.zig");
pub const MutationInput = struct { header: wire.types.MutationHeader, body: ?*const wire.values.Value = null };
pub const IngestPage = opaque {
    const Data = struct {
        environment: ?envs.Lease,
        limit: usize,
        limits: wire.values.Limits,
        payload: std.ArrayList(u8) = .empty,
        count: u32 = 0,
    };
    fn data(self: *const IngestPage) *Data {
        return @ptrCast(@alignCast(@constCast(self)));
    }
    pub fn create(environment_: *envs.Environment, input_limit: usize, limits: wire.values.Limits) !*IngestPage {
        if (input_limit < wire.ingestion.append_prefix_bytes) return error.InputTooLarge;
        var lease: ?envs.Lease = try environment_.retain();
        errdefer envs.Lease.release(&lease);
        const owner = try lease.?.allocator().create(Data);
        owner.* = .{ .environment = lease, .limit = input_limit, .limits = limits };
        return @ptrCast(owner);
    }
    const MeasuredItem = struct {
        body_bytes: ?usize,
        width: u32,
        item_len: usize,
    };

    fn measureItem(a: std.mem.Allocator, input: MutationInput, limits: wire.values.Limits) !MeasuredItem {
        const body_bytes = if (input.body) |value| try wire.values.encodedSize(a, value, limits) else null;
        var measured = wire.bytes.Writer{};
        try wire.methods.writeMutationPrefix(&measured, input.header, body_bytes);
        const size = try std.math.add(usize, measured.offset, body_bytes orelse 0);
        const width = std.math.cast(u32, size) orelse return error.InputTooLarge;
        const item_len = try std.math.add(usize, 4, size);
        return .{ .body_bytes = body_bytes, .width = width, .item_len = item_len };
    }

    fn writeItemInto(a: std.mem.Allocator, dest: []u8, input: MutationInput, m: MeasuredItem, limits: wire.values.Limits) !void {
        var writer = wire.bytes.Writer{ .bytes = dest };
        try writer.int(u32, m.width);
        try wire.methods.writeMutationPrefix(&writer, input.header, m.body_bytes);
        if (input.body) |value| try wire.values.write(a, &writer, value, limits);
        if (writer.offset != m.item_len) return error.InputChanged;
    }

    /// Encodes one mutation into `[u32 width][MutationPrefix][body]` wire bytes
    /// into caller-owned `out`. Safe to run concurrently across producer threads.
    pub fn encodeItem(a: std.mem.Allocator, input: MutationInput, limits: wire.values.Limits, out: *std.ArrayList(u8)) !usize {
        const m = try measureItem(a, input, limits);
        const old_len = out.items.len;
        try out.ensureUnusedCapacity(a, m.item_len);
        out.items.len = old_len + m.item_len;
        errdefer out.items.len = old_len;
        try writeItemInto(a, out.items[old_len..], input, m, limits);
        return m.item_len;
    }
    /// Pre-reserves payload capacity up to the page's input limit so bulk callers
    /// that know approximate input size avoid repeated growth copies.
    pub fn ensureCapacity(self: *IngestPage, wanted: usize) !void {
        const d = self.data();
        const capacity = d.limit - wire.ingestion.append_prefix_bytes;
        const target = @min(capacity, wanted);
        if (d.payload.capacity < target) {
            try d.payload.ensureTotalCapacityPrecise(d.environment.?.allocator(), target);
        }
    }
    /// Appends one pre-encoded item produced by `encodeItem`. Returns `false`
    /// without mutating the page if appending would exceed `inputLimit()`.
    pub fn appendEncoded(self: *IngestPage, encoded: []const u8) !bool {
        const d = self.data();
        const a = d.environment.?.allocator();
        const length = try std.math.add(usize, d.payload.items.len, encoded.len);
        const capacity = d.limit - wire.ingestion.append_prefix_bytes;
        if (length > capacity) return false;
        const next_count = try std.math.add(u32, d.count, 1);
        const old_len = d.payload.items.len;
        if (d.payload.capacity < length) {
            try d.payload.ensureTotalCapacityPrecise(a, @min(capacity, std.ArrayList(u8).growCapacity(length)));
        }
        d.payload.items.len = length;
        @memcpy(d.payload.items[old_len..], encoded);
        d.count = next_count;
        return true;
    }
    /// Encodes before returning. false and errors preserve the previous bytes
    /// and item count; no borrow of input/body survives this operation.
    pub fn append(self: *IngestPage, input: MutationInput) !bool {
        const d = self.data();
        const a = d.environment.?.allocator();
        const m = try measureItem(a, input, d.limits);
        const length = try std.math.add(usize, d.payload.items.len, m.item_len);
        const capacity = d.limit - wire.ingestion.append_prefix_bytes;
        if (length > capacity) return false;
        const next_count = try std.math.add(u32, d.count, 1);
        const old_len = d.payload.items.len;
        if (d.payload.capacity < length) {
            try d.payload.ensureTotalCapacityPrecise(a, @min(capacity, std.ArrayList(u8).growCapacity(length)));
        }
        d.payload.items.len = length;
        errdefer d.payload.items.len = old_len;
        try writeItemInto(a, d.payload.items[old_len..], input, m, d.limits);
        d.count = next_count;
        return true;
    }
    pub fn clear(self: *IngestPage) void {
        const d = self.data();
        d.payload.clearRetainingCapacity();
        d.count = 0;
    }
    pub fn count(self: *const IngestPage) u32 {
        return self.data().count;
    }
    /// Borrowed until append, clear or destroy. Request capture consumes no
    /// ownership and must finish its copy before the page is reused.
    pub fn bytes(self: *const IngestPage) []const u8 {
        return self.data().payload.items;
    }
    pub fn inputLimit(self: *const IngestPage) usize {
        return self.data().limit;
    }
    pub fn environment(self: *const IngestPage) *envs.Environment {
        return self.data().environment.?.environment;
    }
    pub fn destroy(self: *IngestPage) void {
        const d = self.data();
        const a = d.environment.?.allocator();
        d.payload.deinit(a);
        var lease = d.environment;
        a.destroy(d);
        envs.Lease.release(&lease);
    }
};
