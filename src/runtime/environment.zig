//! Root environment owns allocator/IO context lifetime. Retained handles are
//! acquired before worker/Core dispatch and survive every returned borrowed API.
const std = @import("std");
const A = std.mem.Allocator;
pub const Cleanup = struct { context: *anyopaque, run: *const fn (*anyopaque) void };
pub const Lease = struct {
    environment: *Environment,
    pub fn allocator(self: Lease) A {
        return self.environment.allocator;
    }
    pub fn io(self: Lease) std.Io {
        return self.environment.io;
    }
    pub fn retain(self: Lease) !Lease {
        return self.environment.retain();
    }
    pub fn release(handle: *?Lease) void {
        const lease = handle.* orelse return;
        handle.* = null;
        const env = lease.environment;
        const old = env.references.fetchSub(1, .acq_rel);
        std.debug.assert(old & Environment.count_mask > 1);
    }
};
pub const Environment = struct {
    allocator: A,
    io: std.Io,
    cleanup: ?Cleanup,
    /// Construction-only diagnostic clock policy, inherited by child budgets.
    /// Operational deadlines always use io directly.
    diagnostic_time: bool = true,
    references: std.atomic.Value(usize) = .init(1),
    const closed_bit: usize = @as(usize, 1) << (@bitSizeOf(usize) - 1);
    const count_mask = closed_bit - 1;
    /// Cleanup ownership transfers on success. Context and backing allocator
    /// must be stable storage; cleanup runs after the root itself is freed.
    pub fn create(a: A, io: std.Io, cleanup: ?Cleanup) !*Environment {
        const self = try a.create(Environment);
        self.* = .{ .allocator = a, .io = io, .cleanup = cleanup };
        return self;
    }
    pub fn retain(self: *Environment) !Lease {
        var old = self.references.load(.acquire);
        while (true) {
            if (old & closed_bit != 0) return error.EnvironmentClosing;
            if (old & count_mask == count_mask) return error.TooManyEnvironmentLeases;
            if (self.references.cmpxchgWeak(old, old + 1, .acq_rel, .acquire)) |actual| old = actual else return .{ .environment = self };
        }
    }
    pub fn close(self: *Environment) void {
        _ = self.references.fetchOr(closed_bit, .acq_rel);
    }
    /// Supervisor calls after actual child Finished/reclaim and thread joins.
    /// An outstanding lease is a diagnostic, not a condition to poll or spin.
    pub fn destroy(self: *Environment) !void {
        self.close();
        if (self.references.load(.acquire) & count_mask != 1) return error.EnvironmentInUse;
        const cleanup = self.cleanup;
        const a = self.allocator;
        a.destroy(self);
        if (cleanup) |owned| owned.run(owned.context);
    }
};
