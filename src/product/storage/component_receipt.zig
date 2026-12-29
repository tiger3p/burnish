//! Registration of one actual immutable owner. Receipts are bounded by that
//! owner's lifetime; the prior manifest decides whether a checkpoint reuses it.
const std = @import("std");
const A = std.mem.Allocator;
const artifacts = @import("artifacts.zig");
pub const Receipt = struct {
    allocator: A,
    references: std.atomic.Value(usize) = .init(1),
    store: *artifacts.Store,
    owner: artifacts.Store.Reference,
    descriptor: [32]u8,
    files: [][32]u8,
    pub fn create(a: A, store: *artifacts.Store, descriptor: [32]u8, ids: []const [32]u8) !*Receipt {
        const self = try a.create(Receipt);
        errdefer a.destroy(self);
        const files = try a.dupe([32]u8, ids);
        errdefer a.free(files);
        self.* = .{ .allocator = a, .store = store, .owner = try store.reference(), .descriptor = descriptor, .files = files };
        return self;
    }
    fn retain(self: *Receipt) !*Receipt {
        var n = self.references.load(.monotonic);
        while (true) {
            if (n == 0 or n == std.math.maxInt(usize)) return error.TooManyReaders;
            if (self.references.cmpxchgWeak(n, n + 1, .monotonic, .monotonic)) |actual| n = actual else return self;
        }
    }
    pub fn release(self: *Receipt) void {
        const n = self.references.fetchSub(1, .acq_rel);
        std.debug.assert(n != 0);
        if (n != 1) return;
        self.owner.deinit();
        self.allocator.free(self.files);
        self.allocator.destroy(self);
    }
    pub fn matches(self: *const Receipt, store: *artifacts.Store, descriptor: [32]u8, ids: []const [32]u8) bool {
        if (self.store != store or !std.mem.eql(u8, &self.descriptor, &descriptor) or ids.len != self.files.len) return false;
        for (ids, self.files) |id, recorded| if (!std.mem.eql(u8, &id, &recorded)) return false;
        return true;
    }
};
/// No IO under this lock. A borrow retains the immutable receipt; replacing it
/// releases the old Store identity reference outside the owner lock. Actual
/// component protection belongs to ReuseSet's manifest/dependencies.
pub const Slot = struct {
    mutex: std.Io.Mutex = .init,
    current: ?*Receipt = null,
    pub fn acquire(self: *Slot, io: std.Io) !?*Receipt {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        return if (self.current) |receipt| try receipt.retain() else null;
    }
    pub fn install(self: *Slot, io: std.Io, receipt: *Receipt) void {
        self.mutex.lockUncancelable(io);
        const old = self.current;
        self.current = receipt;
        self.mutex.unlock(io);
        if (old) |prior| prior.release();
    }
    pub fn deinit(self: *Slot) void {
        if (self.current) |receipt| receipt.release();
        self.current = null;
    }
};
