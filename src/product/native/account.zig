//! Shared derived-file capacity, held until the actual run directory is gone.
//! Disk admission and virtual mapping lifetime are distinct. Mapped bytes are
//! address-space accounting, not a reservation of resident physical memory.
const std = @import("std");
const envs = @import("../../runtime/environment.zig");
pub const Needs = struct { disk: u64 = 0, mapping: u64 = 0 };
pub const Capacity = struct { disk: u64 };
pub const Account = struct {
    environment: ?envs.Lease,
    references: std.atomic.Value(usize) = .init(1),
    capacity: Capacity,
    disk: std.atomic.Value(u64) = .init(0),
    mapping: std.atomic.Value(u64) = .init(0),
    orphaned_disk: std.atomic.Value(u64) = .init(0),
    namespace_removals: std.atomic.Value(u64) = .init(0),
    namespace_failures: std.atomic.Value(u64) = .init(0),
    removed_disk_charge: std.atomic.Value(u64) = .init(0),
    returned_mapping_credit: std.atomic.Value(u64) = .init(0),
    live_generations: std.atomic.Value(usize) = .init(0),
    failed: std.atomic.Value(bool) = .init(false),
    pub fn create(environment: *envs.Environment, capacity: Capacity) !*Account {
        var lease: ?envs.Lease = try environment.retain();
        errdefer envs.Lease.release(&lease);
        const self = try lease.?.allocator().create(Account);
        self.* = .{ .environment = lease, .capacity = capacity };
        return self;
    }
    fn acquire(used: *std.atomic.Value(u64), limit: u64, bytes: u64) !void {
        var old = used.load(.acquire);
        while (true) {
            if (bytes > limit -| old) return error.NativeCapacity;
            if (used.cmpxchgWeak(old, old + bytes, .acq_rel, .acquire)) |actual| old = actual else return;
        }
    }
    pub fn reserve(self: *Account, needs: Needs) !Reservation {
        if (self.failed.load(.acquire)) return error.NativeAccountFailed;
        try acquire(&self.disk, self.capacity.disk, needs.disk);
        errdefer _ = self.disk.fetchSub(needs.disk, .acq_rel);
        acquire(&self.mapping, std.math.maxInt(u64), needs.mapping) catch return error.NativeMappingOverflow;
        errdefer _ = self.mapping.fetchSub(needs.mapping, .acq_rel);
        if (self.failed.load(.acquire)) return error.NativeAccountFailed;
        const held = try self.retain();
        return .{ .account = held, .needs = needs };
    }
    pub fn retain(self: *Account) !*Account {
        var old = self.references.load(.monotonic);
        while (true) {
            if (old == std.math.maxInt(usize)) return error.TooManyReaders;
            if (self.references.cmpxchgWeak(old, old + 1, .monotonic, .monotonic)) |actual| old = actual else return self;
        }
    }
    pub fn release(self: *Account) void {
        const old = self.references.fetchSub(1, .acq_rel);
        std.debug.assert(old != 0);
        if (old != 1) return;
        std.debug.assert(self.disk.load(.acquire) == self.orphaned_disk.load(.acquire) and self.mapping.load(.acquire) == 0);
        const a = self.environment.?.allocator();
        var lease = self.environment;
        a.destroy(self);
        envs.Lease.release(&lease);
    }
};
pub const Reservation = struct {
    account: *Account,
    needs: Needs,
    /// Move charged capacity between existing owners of the same account.
    /// The caller exclusively owns both reservations; neither owner reference
    /// nor shared available capacity changes. Failure leaves both unchanged.
    pub fn transfer(self: *Reservation, target: *Reservation, needs: Needs) !void {
        if (self == target or self.account != target.account) return error.NativeAccountMismatch;
        if (needs.disk > self.needs.disk or needs.mapping > self.needs.mapping) return error.NativeReservationExceeded;
        const disk = try std.math.add(u64, target.needs.disk, needs.disk);
        const mapping = try std.math.add(u64, target.needs.mapping, needs.mapping);
        self.needs.disk -= needs.disk;
        self.needs.mapping -= needs.mapping;
        target.needs = .{ .disk = disk, .mapping = mapping };
    }
    /// Transfer part of an already admitted bundle to an independent file
    /// lifetime. Neither total usage nor available capacity changes here.
    pub fn split(self: *Reservation, needs: Needs) !Reservation {
        if (needs.disk > self.needs.disk or needs.mapping > self.needs.mapping) return error.NativeReservationExceeded;
        const held = try self.account.retain();
        self.needs.disk -= needs.disk;
        self.needs.mapping -= needs.mapping;
        return .{ .account = held, .needs = needs };
    }
    /// Return only resources whose physical lifetime has actually ended.
    /// The reservation's owner reference remains; this cannot allocate/retain.
    pub fn releasePart(self: *Reservation, needs: Needs) !void {
        if (needs.disk > self.needs.disk or needs.mapping > self.needs.mapping) return error.NativeReservationExceeded;
        self.needs.disk -= needs.disk;
        self.needs.mapping -= needs.mapping;
        _ = self.account.disk.fetchSub(needs.disk, .acq_rel);
        _ = self.account.mapping.fetchSub(needs.mapping, .acq_rel);
    }
    pub fn release(handle: *?Reservation) void {
        const self = handle.* orelse return;
        handle.* = null;
        _ = self.account.disk.fetchSub(self.needs.disk, .acq_rel);
        _ = self.account.mapping.fetchSub(self.needs.mapping, .acq_rel);
        self.account.release();
    }
    /// Mappings have actually closed, but namespace removal failed. Keep the
    /// unreclaimed disk charge and fence admission until storage is reconciled;
    /// a cleanup error is not free disk. No allocation is needed on this path.
    pub fn quarantine(handle: *?Reservation) void {
        const self = handle.* orelse return;
        handle.* = null;
        self.account.failed.store(true, .release);
        _ = self.account.orphaned_disk.fetchAdd(self.needs.disk, .acq_rel);
        _ = self.account.mapping.fetchSub(self.needs.mapping, .acq_rel);
        self.account.release();
    }
};

test "prepaid transfer preserves file credit after producer release and refusal" {
    const env = try envs.Environment.create(std.testing.allocator, std.testing.io, null);
    defer env.destroy() catch unreachable;
    const book = try Account.create(env, .{ .disk = 8192 });
    defer book.release();
    var producer: ?Reservation = try book.reserve(.{ .disk = 8192, .mapping = 4096 });
    defer Reservation.release(&producer);
    var file: ?Reservation = try book.reserve(.{});
    defer Reservation.release(&file);
    try producer.?.transfer(&file.?, .{ .disk = 4096, .mapping = 2048 });
    try std.testing.expectError(error.NativeReservationExceeded, producer.?.transfer(&file.?, .{ .disk = 1, .mapping = 2049 }));
    try std.testing.expectEqualDeep(Needs{ .disk = 4096, .mapping = 2048 }, producer.?.needs);
    try std.testing.expectEqualDeep(producer.?.needs, file.?.needs);
    Reservation.release(&producer);
    try std.testing.expectEqual(@as(u64, 4096), book.disk.load(.acquire));
    try std.testing.expectEqual(@as(u64, 2048), book.mapping.load(.acquire));
    try file.?.releasePart(.{ .mapping = 2048 });
    try std.testing.expectEqual(@as(u64, 0), book.mapping.load(.acquire));
    try std.testing.expectEqual(@as(u64, 4096), book.disk.load(.acquire));
}

test "failed physical cleanup keeps disk charged and fences new file admission" {
    const env = try envs.Environment.create(std.testing.allocator, std.testing.io, null);
    defer env.destroy() catch unreachable;
    const book = try Account.create(env, .{ .disk = 8192 });
    defer book.release();
    var lost: ?Reservation = try book.reserve(.{ .disk = 4096, .mapping = 4096 });
    var live: ?Reservation = try book.reserve(.{ .disk = 2048, .mapping = 2048 });
    Reservation.quarantine(&lost);
    try std.testing.expectEqual(@as(u64, 6144), book.disk.load(.acquire));
    try std.testing.expectEqual(@as(u64, 2048), book.mapping.load(.acquire));
    try std.testing.expectEqual(@as(u64, 4096), book.orphaned_disk.load(.acquire));
    try std.testing.expectError(error.NativeAccountFailed, book.reserve(.{ .disk = 1 }));
    Reservation.release(&live);
    try std.testing.expectEqual(@as(u64, 4096), book.disk.load(.acquire));
    try std.testing.expectEqual(@as(u64, 0), book.mapping.load(.acquire));
}

test "native account tracks virtual mappings beyond disk capacity with overflow rollback" {
    const env = try envs.Environment.create(std.testing.allocator, std.testing.io, null);
    defer env.destroy() catch unreachable;
    const book = try Account.create(env, .{ .disk = 4096 });
    defer book.release();
    var held: ?Reservation = try book.reserve(.{ .disk = 2048, .mapping = 16384 });
    defer Reservation.release(&held);
    try std.testing.expectError(error.NativeMappingOverflow, book.reserve(.{ .disk = 1024, .mapping = std.math.maxInt(u64) }));
    try std.testing.expectEqual(@as(u64, 2048), book.disk.load(.acquire));
    try std.testing.expectEqual(@as(u64, 16384), book.mapping.load(.acquire));
    try held.?.releasePart(.{ .mapping = 8192 });
    try std.testing.expectEqual(@as(u64, 2048), book.disk.load(.acquire));
    try std.testing.expectEqual(@as(u64, 8192), book.mapping.load(.acquire));
}
