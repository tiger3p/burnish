//! Encapsulated subsystem state components owned by `ShardWorker`.
//!
//! Each component owns its fields, synchronization primitives (when applicable),
//! and teardown lifecycle so `ShardWorker` stays a clean coordinator rather than
//! a flat 90-field god struct. See `LOCK_ORDER.md` for global lock ranks.
const std = @import("std");
const A = std.mem.Allocator;
const hlc = @import("../journal/hlc.zig");
const t = @import("../consensus/types.zig");
const Generation = @import("../read/generation.zig").Generation;

pub const default_follower_rev_max_bytes: usize = 4 * 1024 * 1024;
pub const default_bulk_flush_bytes: usize = 24 * 1024 * 1024; // 24 MiB contiguous Core segment batch (12 MiB x 2 parallel lanes)

pub const PinnedPartChunks = struct {
    part_id: u32,
    total_bytes: u64,
    first_block_offsets: []u32,
};

/// Two-phase HLC backup lease & captured `*Generation` pin (guarded by `ShardWorker.lock`).
pub const BackupLeaseState = struct {
    lease_id: [16]u8 = @splat(0),
    phase1_until_ns: i96 = 0,
    install_epoch: u64 = 0,
    captured_gen: ?*Generation = null,
    state_name_buf: [64]u8 = undefined,
    state_name_len: usize = 0,
    state_len: u64 = 0,
    pinned_parts: []PinnedPartChunks = &.{},

    pub fn freePinnedParts(self: *BackupLeaseState, a: A) void {
        for (self.pinned_parts) |pp| a.free(pp.first_block_offsets);
        if (self.pinned_parts.len != 0) a.free(self.pinned_parts);
        self.pinned_parts = &.{};
    }

    pub fn clearPin(self: *BackupLeaseState, a: A, dir: std.Io.Dir, raw_io: std.Io) void {
        if (self.captured_gen) |g| {
            g.release();
            self.captured_gen = null;
        }
        if (self.state_name_len != 0) {
            dir.deleteFile(raw_io, self.state_name_buf[0..self.state_name_len]) catch {};
            self.state_name_len = 0;
            self.state_len = 0;
        }
        self.freePinnedParts(a);
        self.install_epoch = 0;
    }
};

/// Pure-leaf follower reverse delta buffer & bounded overflow watermark tracker.
/// Lock rank 7 (Leaf): never acquires any other mutex while `lock` is held.
pub fn FollowerRevBuffer(comptime OutgoingReverseDelta: type) type {
    return struct {
        const Self = @This();
        lock: std.Io.Mutex = .init,
        log: std.ArrayList(OutgoingReverseDelta) = .empty,
        bytes: usize = 0,
        max_bytes: usize = default_follower_rev_max_bytes,
        count: std.atomic.Value(usize) = .init(0),
        overflow_min: u64 = 0,
        overflow_max: u64 = 0,
        overflow_min_atomic: std.atomic.Value(u64) = .init(0),

        pub fn clearRetainingCapacity(self: *Self, a: A) void {
            for (self.log.items) |*d| d.deinit(a);
            self.log.clearRetainingCapacity();
            self.bytes = 0;
            self.overflow_min = 0;
            self.overflow_max = 0;
            self.count.store(0, .release);
            self.overflow_min_atomic.store(0, .release);
        }

        pub fn deinit(self: *Self, a: A) void {
            self.clearRetainingCapacity(a);
            self.log.deinit(a);
        }
    };
}

/// Data-driven per-shard bulk coalescing buffer (guarded by `ShardWorker.lock`).
pub fn BulkCoalesceState(comptime BufferedDoc: type, comptime IncomingReverseEdge: type) type {
    return struct {
        const Self = @This();
        flush_bytes: std.atomic.Value(usize) = .init(default_bulk_flush_bytes),
        arena: std.heap.ArenaAllocator,
        docs: std.ArrayList(BufferedDoc) = .empty,
        rev_edges: std.ArrayList(IncomingReverseEdge) = .empty,
        bytes: usize = 0,
        first_ts: hlc.Timestamp = 0,
        last_ts: hlc.Timestamp = 0,
        defer_atomic: std.atomic.Value(bool) = .init(false),
        last_ns: std.atomic.Value(i64) = .init(0),
        idle_flush_scheduled: std.atomic.Value(bool) = .init(false),

        pub fn init(backing: A) Self {
            return .{ .arena = std.heap.ArenaAllocator.init(backing) };
        }

        pub inline fn hasBuffered(self: *const Self) bool {
            return self.docs.items.len != 0 or self.rev_edges.items.len != 0;
        }

        pub fn deinit(self: *Self, a: A) void {
            self.docs.deinit(a);
            self.rev_edges.deinit(a);
            self.arena.deinit();
            self.bytes = 0;
            self.first_ts = 0;
            self.last_ts = 0;
        }
    };
}

/// Per-shard strict FIFO commit apply queue.
/// Lock rank 3: `apply.lock` -> `ShardWorker.lock` (NEVER reverse).
pub fn ApplyQueueState(comptime QueuedCommit: type, comptime ApplyDrainer: type) type {
    return struct {
        const Self = @This();
        lock: std.Io.Mutex = .init,
        cond: std.Io.Condition = .init,
        queue: std.ArrayList(QueuedCommit) = .empty,
        head: usize = 0,
        running: bool = false,
        drainer: ?ApplyDrainer = null,
        failed: ?anyerror = null,
        pending_bytes: usize = 0,

        pub fn wake(self: *Self, io: std.Io) void {
            self.lock.lockUncancelable(io);
            self.cond.broadcast(io);
            self.lock.unlock(io);
        }

        pub fn deinit(self: *Self, a: A) void {
            while (self.head < self.queue.items.len) {
                if (self.queue.items[self.head].payload) |b| b.release();
                self.head += 1;
            }
            self.queue.deinit(a);
            self.head = 0;
            self.pending_bytes = 0;
        }
    };
}
