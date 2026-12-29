//! Thread-safe requested-heap quota with unified soft-floor pooling.
//! Stack, mapping and backing-allocator overhead are separate deployment
//! accounts; this is never reported as RSS.
//!
//! Design:
//! - A `Pool` owns one total heap ceiling (`limit`) shared across views of
//!   different `Class`es (`.control`, `.general`, `.maintenance`).
//! - Each class may declare a soft minimum floor (`min_floor`). Any class `c`
//!   can dynamically allocate up to:
//!     `effective_limit(c) = limit - sum_{k != c} max(0, min_floor[k] - live[k])`
//!   so idle control/maintenance headroom is immediately usable by general work
//!   without ever starving protected control or maintenance progress.
//! - Hot atomic counters are cache-line isolated (`align(std.atomic.cache_line)`).
//! - Worker turns on `Executor` use a 64 KiB thread-local `ThreadCache` to
//!   amortize small alloc/free pairs with zero global atomics, flushed at turn end.
//! - `Reservation` is lock-free (single-word atomic state + refcount; no mutex).
const std = @import("std");
const envs = @import("environment.zig");
const A = std.mem.Allocator;

pub const Class = enum(u2) {
    control = 0,
    data = 1,
    native = 2,
};

const class_count = 3;

const AlignedUsize = struct {
    value: std.atomic.Value(usize) align(std.atomic.cache_line) = .init(0),
};

const AlignedU64 = struct {
    value: std.atomic.Value(u64) align(std.atomic.cache_line) = .init(0),
};

/// 64 KiB per-worker-turn batching slab (matches 16x 4 KiB OS pages / L1-L2
/// cache footprint) so short-lived scratch alloc/free pairs touch zero shared
/// cache lines. Always flushed at the end of every Executor turn and on usage().
const thread_cache_max_bytes: usize = 64 << 10;

const ThreadCache = struct {
    enabled: bool = false,
    budget: ?*Budget = null,
    credit: usize = 0,
    acquired: u64 = 0,
    released: u64 = 0,
    live_delta: isize = 0,
    peak_delta: isize = 0,

    fn flush(self: *ThreadCache) void {
        const b = self.budget orelse return;
        const credit = self.credit;
        const acq = self.acquired;
        const rel = self.released;
        const delta = self.live_delta;
        const peak_delta = self.peak_delta;
        self.budget = null;
        self.credit = 0;
        self.acquired = 0;
        self.released = 0;
        self.live_delta = 0;
        self.peak_delta = 0;
        if (acq != 0 or rel != 0 or delta != 0) b.commitStats(acq, rel, delta, peak_delta);
        if (credit != 0) b.pool.refund(b.class, credit);
    }
};

threadlocal var worker_cache: ThreadCache = .{};

pub const Pool = struct {
    parent: ?envs.Lease,
    limit: usize,
    measure_allocations: bool = false,
    /// Only long-lived unified node pools (which strictly outlive all Executor
    /// threads) may populate the thread-local `ThreadCache`. Short-lived
    /// per-query quota pools can be destroyed on a reclaim worker before a
    /// sibling CPU worker finishes its turn.
    cacheable: bool = false,
    views: std.atomic.Value(usize) = .init(0),

    used: std.atomic.Value(usize) align(std.atomic.cache_line) = .init(0),
    peak: std.atomic.Value(usize) align(std.atomic.cache_line) = .init(0),
    class_live: [class_count]AlignedUsize = @splat(.{}),
    class_peak: [class_count]AlignedUsize = @splat(.{}),
    /// Per-class soft minimum floors. Updated only at startup before concurrent work.
    class_floor: [class_count]usize = .{ 0, 0, 0 },

    denial_lock: std.Io.Mutex = .init,
    denials: Budget.Denials = .{},
    /// Always-on cold-path denial counter (zero overhead on successful allocations).
    denial_count: AlignedU64 = .{},

    fn create(parent: *envs.Environment, limit: usize, measure: bool) !*Pool {
        var lease: ?envs.Lease = try parent.retain();
        errdefer envs.Lease.release(&lease);
        const self = try lease.?.allocator().create(Pool);
        self.* = .{ .parent = lease, .limit = limit, .measure_allocations = measure, .views = .init(1) };
        return self;
    }

    fn retainView(self: *Pool) void {
        _ = self.views.fetchAdd(1, .monotonic);
    }

    fn releaseView(self: *Pool) void {
        if (self.views.fetchSub(1, .acq_rel) != 1) return;
        std.debug.assert(self.used.load(.acquire) == 0);
        var lease = self.parent;
        const a = lease.?.allocator();
        a.destroy(self);
        envs.Lease.release(&lease);
    }

    /// Bytes reserved exclusively for OTHER classes' soft floors:
    /// `.control` and `.data` use soft floors (`max(0, floor - live)`), so
    /// idle control/data headroom flows freely to `.native` indexing while
    /// foreground writes/queries and control turns are never starved at 100%
    /// native saturation.
    fn otherFloorReserve(self: *const Pool, class: Class) usize {
        var reserve: usize = 0;
        inline for ([_]Class{ .control, .data }) |c| {
            if (class != c) {
                const floor = self.class_floor[@intFromEnum(c)];
                if (floor != 0) {
                    const live = self.class_live[@intFromEnum(c)].value.load(.monotonic);
                    reserve +|= floor -| live;
                }
            }
        }
        return reserve;
    }

    /// Dynamic ceiling currently available to `class` (soft-floor model).
    fn effectiveLimit(self: *const Pool, class: Class) usize {
        return self.limit -| self.otherFloorReserve(class);
    }

    fn reserveLimitAt(self: *Pool, class: Class, n: usize, limit: usize, address: usize, record_denial: bool) bool {
        if (n == 0) return true;
        var used = self.used.load(.acquire);
        while (true) {
            if (n > limit -| used) {
                if (record_denial) {
                    _ = self.denial_count.value.fetchAdd(1, .monotonic);
                    if (self.measure_allocations) self.quotaDenied(n, used, limit, address);
                }
                return false;
            }
            if (self.used.cmpxchgWeak(used, used + n, .acq_rel, .acquire)) |actual| {
                used = actual;
            } else break;
        }
        const class_now = self.class_live[@intFromEnum(class)].value.fetchAdd(n, .monotonic) + n;
        var cpeak = self.class_peak[@intFromEnum(class)].value.load(.monotonic);
        while (cpeak < class_now) {
            if (self.class_peak[@intFromEnum(class)].value.cmpxchgWeak(cpeak, class_now, .monotonic, .monotonic)) |actual| cpeak = actual else break;
        }
        var peak = self.peak.load(.monotonic);
        while (peak < used + n) {
            if (self.peak.cmpxchgWeak(peak, used + n, .monotonic, .monotonic)) |actual| peak = actual else break;
        }
        return true;
    }

    fn reserveClassAt(self: *Pool, class: Class, n: usize, address: usize) bool {
        return self.reserveLimitAt(class, n, self.effectiveLimit(class), address, true);
    }

    fn refund(self: *Pool, class: Class, bytes: usize) void {
        if (bytes == 0) return;
        _ = self.class_live[@intFromEnum(class)].value.fetchSub(bytes, .monotonic);
        _ = self.used.fetchSub(bytes, .acq_rel);
    }

    fn denialSnapshot(self: *Pool) Budget.Denials {
        const io = self.parent.?.io();
        self.denial_lock.lockUncancelable(io);
        defer self.denial_lock.unlock(io);
        return self.denials;
    }

    pub noinline fn quotaDenied(self: *Pool, requested: usize, used: usize, limit: usize, caller: usize) callconv(.c) void {
        const io = self.parent.?.io();
        self.denial_lock.lockUncancelable(io);
        defer self.denial_lock.unlock(io);
        const value = Budget.QuotaDenial{ .requested = requested, .used = used, .limit = limit, .caller = caller, .thread = std.Thread.getCurrentId() };
        if (self.denials.count == 0) self.denials.first = value;
        self.denials.last = value;
        self.denials.count +|= 1;
    }
};

pub const Budget = struct {
    /// Enter/leave an Executor worker turn to enable zero-atomic thread-local
    /// batching and guarantee deterministic flush at the end of every task.
    pub fn enterWorkerTurn() void {
        worker_cache.enabled = true;
    }

    pub fn leaveWorkerTurn() void {
        worker_cache.flush();
        worker_cache.enabled = false;
    }

    pub fn flushThreadCache() void {
        worker_cache.flush();
    }

    /// A synchronous allocator capability backed by capacity acquired before
    /// dispatch. The owner may move it between workers only after the previous
    /// turn left. Allocations retain their ordinary allocator: escaped output
    /// never borrows this handle. Unused capacity returns at finish.
    pub const Workspace = struct {
        pub const Failure = union(enum) { none, workspace: usize, backing };
        /// Upper bound on speculative ahead-of-need reservation and retained
        /// freed slack inside one turn (4 x 64 KiB slabs = 256 KiB) so small
        /// allocations are amortized without hoarding megabytes from siblings.
        pub const max_growth_slack: usize = 256 << 10;
        budget: ?*Budget = null,
        available: usize = 0,
        capacity: usize = 0,
        floor: usize = 0,
        ceiling: usize = 0,
        failure: Failure = .none,
        entered: bool = false,
        pending_foreign_refund: usize = 0,
        local_live_delta: isize = 0,
        local_peak_delta: isize = 0,
        local_acquired: u64 = 0,
        local_released: u64 = 0,
        threadlocal var current: ?*Workspace = null;

        /// Temporarily suspend any active thread-local `Workspace` before running
        /// an unrelated cooperatively helped task (`Executor.helpOneProgress`),
        /// preventing cross-request workspace charging/failure leakage (`ZS-262`).
        pub fn suspendCurrent() ?*Workspace {
            const prev = current;
            current = null;
            return prev;
        }

        pub fn resumeCurrent(prev: ?*Workspace) void {
            current = prev;
        }

        fn flushForeignRefund(self: *Workspace) void {
            const b = self.budget orelse return;
            if (self.pending_foreign_refund != 0) {
                const bytes = self.pending_foreign_refund;
                self.pending_foreign_refund = 0;
                b.pool.refund(b.class, bytes);
            }
        }

        fn flushStats(self: *Workspace) void {
            const b = self.budget orelse return;
            if (self.local_acquired == 0 and self.local_released == 0 and self.local_live_delta == 0) return;
            const acq = self.local_acquired;
            const rel = self.local_released;
            const delta = self.local_live_delta;
            const peak_delta = self.local_peak_delta;
            self.local_acquired = 0;
            self.local_released = 0;
            self.local_live_delta = 0;
            self.local_peak_delta = 0;
            b.commitStats(acq, rel, delta, peak_delta);
        }

        fn flushLocal(self: *Workspace) void {
            self.flushForeignRefund();
            self.flushStats();
        }

        pub fn acquire(self: *Workspace, environment: *envs.Environment, bytes: usize, ceiling: usize) !void {
            std.debug.assert(self.budget == null);
            worker_cache.flush();
            const b = try fromEnvironment(environment);
            if (bytes > ceiling or ceiling > b.pool.limit) return error.StageTooLarge;
            if (!b.pool.reserveClassAt(b.class, bytes, @returnAddress())) return error.HeapPressure;
            self.* = .{ .budget = b, .available = bytes, .capacity = bytes, .floor = bytes, .ceiling = ceiling };
        }

        pub const Turn = struct {
            workspace: *Workspace,
            previous: ?*Workspace,
            ceiling: usize,
            floor: usize,
            pub fn leave(self: Turn) void {
                std.debug.assert(current == self.workspace);
                self.workspace.flushLocal();
                current = self.previous;
                self.workspace.entered = false;
                self.workspace.ceiling = self.ceiling;
                self.workspace.floor = self.floor;
            }
        };

        pub fn enter(self: *Workspace) Turn {
            std.debug.assert(self.budget != null and !self.entered);
            worker_cache.flush();
            self.entered = true;
            const previous = current;
            current = self;
            return .{ .workspace = self, .previous = previous, .ceiling = self.ceiling, .floor = self.floor };
        }

        pub fn finish(self: *Workspace) void {
            std.debug.assert(!self.entered);
            self.flushLocal();
            const b = self.budget orelse return;
            const bytes = self.available;
            self.* = .{};
            b.pool.refund(b.class, bytes);
        }

        pub fn require(self: *Workspace, bytes: usize) !void {
            try self.requireInternal(bytes);
            if (bytes > self.floor) self.floor = bytes;
        }

        fn requireInternal(self: *Workspace, bytes: usize) !void {
            if (bytes <= self.available) return;
            self.flushForeignRefund();
            const need = bytes - self.available;
            const required = self.capacity +| need;
            if (required <= self.ceiling) {
                const b = self.budget.?;
                const pool = b.pool;
                const limit = pool.effectiveLimit(b.class);
                const headroom_left = limit -| pool.used.load(.acquire);
                const slack = @min(@min(self.capacity, max_growth_slack), headroom_left / 2);
                const target = @min(self.ceiling, @max(required, self.capacity +| slack));
                var added = target - self.capacity;
                const acquired = if (target != required)
                    (if (pool.reserveLimitAt(b.class, added, limit, @returnAddress(), false)) true else exact: {
                        added = required - self.capacity;
                        break :exact pool.reserveLimitAt(b.class, added, limit, @returnAddress(), true);
                    })
                else
                    pool.reserveLimitAt(b.class, added, limit, @returnAddress(), true);
                if (acquired) {
                    self.capacity += added;
                    self.available += added;
                    return;
                }
            }
            self.failure = .{ .workspace = required };
            return error.OutOfMemory;
        }

        pub fn currentFailure(environment: *envs.Environment) Failure {
            const b = fromEnvironment(environment) catch return .none;
            if (current) |w| if (w.budget == b) return w.failure;
            return .none;
        }

        pub fn remaining(environment: *envs.Environment) usize {
            const b = fromEnvironment(environment) catch return 0;
            if (current) |w| if (w.budget == b) return w.available;
            return 0;
        }

        pub fn active(environment: *envs.Environment) bool {
            const b = fromEnvironment(environment) catch return false;
            if (current) |w| return w.budget == b;
            return false;
        }

        pub fn ensureCurrent(environment: *envs.Environment, bytes: usize) !void {
            try ensureAllocator(environment.allocator, bytes);
        }

        pub fn ensureAllocator(target_allocator: A, bytes: usize) !void {
            if (target_allocator.vtable != &vtable) return;
            const b: *Budget = @ptrCast(@alignCast(target_allocator.ptr));
            if (current) |w| if (w.budget == b) try w.require(bytes);
        }

        /// Drop any temporary floor ratcheted by `ensureCurrent()` and immediately
        /// refund unused slack above `max_growth_slack` back to the shared Pool.
        pub fn releaseFloor(environment: *envs.Environment) void {
            const b = fromEnvironment(environment) catch return;
            const w = current orelse return;
            if (w.budget != b) return;
            w.floor = @min(w.floor, max_growth_slack);
            if (w.available > max_growth_slack) {
                const excess = w.available - max_growth_slack;
                w.available = max_growth_slack;
                w.capacity -|= excess;
                b.pool.refund(b.class, excess);
            }
        }
    };

    fn workspace(self: *Budget) ?*Workspace {
        const w = Workspace.current orelse return null;
        return if (w.budget == self) w else null;
    }

    fn chargeAllocation(self: *Budget, n: usize, address: usize) bool {
        if (n == 0) return true;
        if (self.workspace()) |w| {
            w.requireInternal(n) catch return false;
            w.available -= n;
            return true;
        }
        if (worker_cache.enabled and worker_cache.budget == self and n <= worker_cache.credit) {
            worker_cache.credit -= n;
            return true;
        }
        return self.pool.reserveClassAt(self.class, n, address);
    }

    fn returnAllocation(self: *Budget, bytes: usize) void {
        if (bytes == 0) return;
        if (self.workspace()) |w| {
            const own_live = w.capacity -| w.available;
            const own = @min(bytes, own_live);
            const foreign = bytes - own;
            if (own != 0) {
                w.available += own;
                const keep = @max(w.floor, Workspace.max_growth_slack);
                if (w.available > keep) {
                    const excess = w.available - keep;
                    w.available = keep;
                    w.capacity -|= excess;
                    self.pool.refund(self.class, excess);
                }
            }
            if (foreign != 0) {
                w.pending_foreign_refund += foreign;
                if (w.pending_foreign_refund >= thread_cache_max_bytes) w.flushForeignRefund();
            }
            return;
        }
        if (worker_cache.enabled and self.pool.cacheable and bytes < thread_cache_max_bytes) {
            if (worker_cache.budget != self) {
                worker_cache.flush();
                worker_cache.budget = self;
            }
            worker_cache.credit += bytes;
            if (worker_cache.credit >= thread_cache_max_bytes) worker_cache.flush();
            return;
        }
        self.pool.refund(self.class, bytes);
    }

    /// Lock-free working-space admission. Bit (usize_bits-1) of `state` marks
    /// closed (`!open`); the remaining bits hold available credit. `refs` starts
    /// at 1 (open handle) + 1 per live allocation so `finish()` and `free()`
    /// reclaim deterministically without any mutex.
    pub const Reservation = struct {
        pub const Denial = enum(u8) { workspace = 1, backing = 2 };
        const closed_bit: usize = @as(usize, 1) << (@bitSizeOf(usize) - 1);
        const avail_mask: usize = ~closed_bit;

        owner: ?envs.Lease,
        budget: *Budget,
        metadata_allocator: A,
        state: std.atomic.Value(usize),
        refs: std.atomic.Value(usize) = .init(1),
        denial_code: std.atomic.Value(u8) = .init(0),

        pub fn acquire(environment: *envs.Environment, bytes: usize) !*Reservation {
            if (bytes > avail_mask) return error.OutOfMemory;
            const b = try Budget.fromEnvironment(environment);
            var owner: ?envs.Lease = try environment.retain();
            errdefer envs.Lease.release(&owner);
            const a: A = .{ .ptr = b, .vtable = &Budget.vtable };
            const self = try a.create(Reservation);
            errdefer a.destroy(self);
            if (!b.chargeAllocation(bytes, @returnAddress())) return error.OutOfMemory;
            self.* = .{ .owner = owner, .budget = b, .metadata_allocator = a, .state = .init(bytes) };
            return self;
        }

        pub fn allocator(self: *Reservation) A {
            return .{ .ptr = self, .vtable = &reserved_vtable };
        }

        pub fn lastDenial(self: *Reservation) ?Denial {
            return switch (self.denial_code.load(.acquire)) {
                1 => .workspace,
                2 => .backing,
                else => null,
            };
        }

        pub fn finish(handle: *?*Reservation) void {
            const self = handle.* orelse return;
            handle.* = null;
            const prev = self.state.swap(closed_bit, .acq_rel);
            std.debug.assert((prev & closed_bit) == 0);
            const unused = prev & avail_mask;
            if (unused != 0) self.budget.returnAllocation(unused);
            if (self.refs.fetchSub(1, .acq_rel) == 1) self.destroy();
        }

        fn destroy(self: *Reservation) void {
            var owner = self.owner;
            self.metadata_allocator.destroy(self);
            envs.Lease.release(&owner);
        }

        fn take(self: *Reservation, n: usize, address: usize) bool {
            if (n == 0) return true;
            var cur = self.state.load(.acquire);
            while (true) {
                if ((cur & closed_bit) != 0) {
                    // Closed reservation: new allocations pay the ordinary budget directly.
                    if (self.budget.pool.reserveClassAt(self.budget.class, n, address)) return true;
                    self.denial_code.store(@intFromEnum(Denial.backing), .release);
                    return false;
                }
                if (n > cur) {
                    self.denial_code.store(@intFromEnum(Denial.workspace), .release);
                    return false;
                }
                if (self.state.cmpxchgWeak(cur, cur - n, .acq_rel, .acquire)) |actual| {
                    cur = actual;
                } else return true;
            }
        }

        fn give(self: *Reservation, n: usize) void {
            if (n == 0) return;
            var cur = self.state.load(.acquire);
            while (true) {
                if ((cur & closed_bit) != 0) {
                    self.budget.returnAllocation(n);
                    return;
                }
                if (self.state.cmpxchgWeak(cur, cur + n, .acq_rel, .acquire)) |actual| {
                    cur = actual;
                } else return;
            }
        }

        const reserved_vtable = A.VTable{ .alloc = Reservation.alloc, .resize = Reservation.resize, .remap = Reservation.remap, .free = Reservation.free };

        fn alloc(pointer: *anyopaque, n: usize, alignment: std.mem.Alignment, address: usize) ?[*]u8 {
            const self: *Reservation = @ptrCast(@alignCast(pointer));
            if (!self.take(n, address)) return null;
            const result = self.budget.pool.parent.?.allocator().rawAlloc(n, alignment, address) orelse {
                self.give(n);
                self.denial_code.store(@intFromEnum(Denial.backing), .release);
                return null;
            };
            _ = self.refs.fetchAdd(1, .monotonic);
            self.budget.allocated(n);
            return result;
        }

        fn resize(pointer: *anyopaque, bytes: []u8, alignment: std.mem.Alignment, n: usize, address: usize) bool {
            const self: *Reservation = @ptrCast(@alignCast(pointer));
            const added = n -| bytes.len;
            if (!self.take(added, address)) return false;
            if (!self.budget.pool.parent.?.allocator().rawResize(bytes, alignment, n, address)) {
                self.give(added);
                return false;
            }
            self.give(bytes.len -| n);
            self.budget.resized(bytes.len, n);
            return true;
        }

        fn remap(pointer: *anyopaque, bytes: []u8, alignment: std.mem.Alignment, n: usize, address: usize) ?[*]u8 {
            const self: *Reservation = @ptrCast(@alignCast(pointer));
            const added = n -| bytes.len;
            if (!self.take(added, address)) return null;
            const result = self.budget.pool.parent.?.allocator().rawRemap(bytes, alignment, n, address) orelse {
                self.give(added);
                return null;
            };
            self.give(bytes.len -| n);
            self.budget.resized(bytes.len, n);
            return result;
        }

        fn free(pointer: *anyopaque, bytes: []u8, alignment: std.mem.Alignment, address: usize) void {
            const self: *Reservation = @ptrCast(@alignCast(pointer));
            self.budget.pool.parent.?.allocator().rawFree(bytes, alignment, address);
            self.budget.freed(bytes.len);
            self.give(bytes.len);
            if (self.refs.fetchSub(1, .acq_rel) == 1) self.destroy();
        }
    };

    /// Charge immutable backing owned by another allocator while this budget's
    /// work retains it.
    pub const Hold = struct {
        owner: ?envs.Lease,
        budget: *Budget,
        bytes: usize,
        pub fn acquire(environment: *envs.Environment, bytes: usize) !Hold {
            if (environment.allocator.vtable != &vtable) return error.UnmeteredEnvironment;
            var owner: ?envs.Lease = try environment.retain();
            errdefer envs.Lease.release(&owner);
            const self: *Budget = @ptrCast(@alignCast(environment.allocator.ptr));
            if (!self.pool.reserveClassAt(self.class, bytes, @returnAddress())) return error.OutOfMemory;
            return .{ .owner = owner, .budget = self, .bytes = bytes };
        }
        pub fn release(handle: *?Hold) void {
            var hold = handle.* orelse return;
            handle.* = null;
            hold.budget.pool.refund(hold.budget.class, hold.bytes);
            envs.Lease.release(&hold.owner);
        }
    };

    pub const AllocationUsage = struct { live_bytes: usize, peak_live_bytes: usize, acquired_bytes: u64, released_bytes: u64 };
    pub const QuotaDenial = struct { requested: usize, used: usize, limit: usize, caller: usize, thread: u64 };
    pub const Denials = struct { count: u64 = 0, first: ?QuotaDenial = null, last: ?QuotaDenial = null };
    pub const Usage = struct {
        used: usize,
        peak: usize,
        limit: usize,
        ordinary_limit: usize,
        class_used: usize = 0,
        class_peak: usize = 0,
        allocations: ?AllocationUsage,
        denials: ?Denials,
        denial_count: u64 = 0,
    };

    pub fn usage(environment: *envs.Environment) !Usage {
        worker_cache.flush();
        const self = try fromEnvironment(environment);
        if (self.workspace()) |w| w.flushLocal();
        const pool = self.pool;
        const cidx = @intFromEnum(self.class);
        return .{
            .used = pool.used.load(.acquire),
            .peak = pool.peak.load(.monotonic),
            .limit = pool.limit,
            .ordinary_limit = pool.effectiveLimit(self.class),
            .class_used = pool.class_live[cidx].value.load(.acquire),
            .class_peak = pool.class_peak[cidx].value.load(.monotonic),
            .allocations = if (pool.measure_allocations) .{
                .live_bytes = @intCast(@max(@as(isize, 0), self.live_bytes.load(.monotonic))),
                .peak_live_bytes = self.peak_live_bytes.load(.monotonic),
                .acquired_bytes = self.acquired_bytes.load(.monotonic),
                .released_bytes = self.released_bytes.load(.monotonic),
            } else null,
            .denials = if (pool.measure_allocations) pool.denialSnapshot() else null,
            .denial_count = pool.denial_count.value.load(.monotonic),
        };
    }

    pub fn sharesPool(a_env: *envs.Environment, b_env: *envs.Environment) bool {
        const ba = fromEnvironment(a_env) catch return false;
        const bb = fromEnvironment(b_env) catch return false;
        return ba.pool == bb.pool;
    }

    pub fn isCacheable(environment: *envs.Environment) bool {
        const b = fromEnvironment(environment) catch return false;
        return b.pool.cacheable;
    }

    fn fromEnvironment(environment: *envs.Environment) !*Budget {
        if (environment.allocator.vtable != &vtable) return error.UnmeteredEnvironment;
        return @ptrCast(@alignCast(environment.allocator.ptr));
    }

    /// Create a standalone single-view metered Environment.
    pub fn createEnvironment(parent: *envs.Environment, limit: usize) !*envs.Environment {
        return createObservedEnvironment(parent, limit, false);
    }

    pub fn createObservedEnvironment(parent: *envs.Environment, limit: usize, measure: bool) !*envs.Environment {
        const pool = try Pool.create(parent, limit, measure);
        defer pool.releaseView();
        return createView(pool, parent.diagnostic_time, .native);
    }

    /// Unified 1-Pool deployment setup: `data`, `control`, and `native` share
    /// ONE total `limit` with soft minimum floors for `.control` and `.data` so
    /// idle headroom flows freely to `.native` indexing without ever starving
    /// control turns or foreground durable writes/searches.
    pub const Unified = struct {
        data: *envs.Environment,
        control: *envs.Environment,
        native: *envs.Environment,
    };

    pub fn createUnified(parent: *envs.Environment, total_limit: usize, control_floor: usize, data_floor: usize, measure: bool) !Unified {
        const pool = try Pool.create(parent, total_limit, measure);
        defer pool.releaseView();
        pool.cacheable = true;
        // Bound soft floors so native/maintenance always retain room on small test nodes.
        pool.class_floor[@intFromEnum(Class.control)] = @min(control_floor, total_limit / 4);
        pool.class_floor[@intFromEnum(Class.data)] = @min(data_floor, total_limit / 3);
        const data = try createView(pool, parent.diagnostic_time, .data);
        errdefer data.destroy() catch unreachable;
        const control = try createView(pool, parent.diagnostic_time, .control);
        errdefer control.destroy() catch unreachable;
        const native = try createView(pool, parent.diagnostic_time, .native);
        return .{ .data = data, .control = control, .native = native };
    }

    fn createView(pool: *Pool, diagnostic_time: bool, class: Class) !*envs.Environment {
        const a = pool.parent.?.allocator();
        const self = try a.create(Budget);
        errdefer a.destroy(self);
        self.* = .{ .pool = pool, .class = class };
        pool.retainView();
        errdefer pool.releaseView();
        const child = try envs.Environment.create(self.allocator(), pool.parent.?.io(), .{ .context = self, .run = destroy });
        child.diagnostic_time = diagnostic_time;
        return child;
    }

    fn destroy(pointer: *anyopaque) void {
        worker_cache.flush();
        const self: *Budget = @ptrCast(@alignCast(pointer));
        const pool = self.pool;
        std.debug.assert(!pool.measure_allocations or self.live_bytes.load(.monotonic) == 0);
        const a = pool.parent.?.allocator();
        a.destroy(self);
        pool.releaseView();
    }

    pool: *Pool,
    class: Class = .native,
    live_bytes: std.atomic.Value(isize) = .init(0),
    peak_live_bytes: std.atomic.Value(usize) = .init(0),
    acquired_bytes: std.atomic.Value(u64) = .init(0),
    released_bytes: std.atomic.Value(u64) = .init(0),

    fn allocator(self: *Budget) A {
        return .{ .ptr = self, .vtable = &vtable };
    }

    fn commitStats(self: *Budget, acq: u64, rel: u64, delta: isize, peak_delta: isize) void {
        if (!self.pool.measure_allocations) return;
        if (acq != 0) _ = self.acquired_bytes.fetchAdd(acq, .monotonic);
        if (rel != 0) _ = self.released_bytes.fetchAdd(rel, .monotonic);
        const before: isize = if (delta != 0) self.live_bytes.fetchAdd(delta, .monotonic) else self.live_bytes.load(.monotonic);
        const high_signed: isize = before +| @max(peak_delta, delta);
        if (high_signed > 0) {
            const high: usize = @intCast(high_signed);
            var peak = self.peak_live_bytes.load(.monotonic);
            while (peak < high) peak = self.peak_live_bytes.cmpxchgWeak(peak, high, .monotonic, .monotonic) orelse break;
        }
    }

    fn allocated(self: *Budget, n: usize) void {
        if (!self.pool.measure_allocations or n == 0) return;
        if (self.workspace()) |w| {
            w.local_acquired += n;
            w.local_live_delta += @intCast(n);
            if (w.local_live_delta > w.local_peak_delta) w.local_peak_delta = w.local_live_delta;
            if (w.local_acquired + w.local_released >= 1 << 20) w.flushStats();
            return;
        }
        if (worker_cache.enabled and worker_cache.budget == self) {
            worker_cache.acquired += n;
            worker_cache.live_delta += @intCast(n);
            if (worker_cache.live_delta > worker_cache.peak_delta) worker_cache.peak_delta = worker_cache.live_delta;
            return;
        }
        const n_signed: isize = std.math.cast(isize, n) orelse std.math.maxInt(isize);
        const now_signed: isize = self.live_bytes.fetchAdd(n_signed, .monotonic) +| n_signed;
        _ = self.acquired_bytes.fetchAdd(n, .monotonic);
        if (now_signed > 0) {
            const now: usize = @intCast(now_signed);
            var peak = self.peak_live_bytes.load(.monotonic);
            while (peak < now) peak = self.peak_live_bytes.cmpxchgWeak(peak, now, .monotonic, .monotonic) orelse break;
        }
    }

    fn freed(self: *Budget, n: usize) void {
        if (!self.pool.measure_allocations or n == 0) return;
        if (self.workspace()) |w| {
            w.local_released += n;
            w.local_live_delta -= @intCast(n);
            if (w.local_acquired + w.local_released >= 1 << 20) w.flushStats();
            return;
        }
        if (worker_cache.enabled and worker_cache.budget == self) {
            worker_cache.released += n;
            worker_cache.live_delta -= @intCast(n);
            return;
        }
        const n_signed: isize = std.math.cast(isize, n) orelse std.math.maxInt(isize);
        _ = self.live_bytes.fetchSub(n_signed, .monotonic);
        _ = self.released_bytes.fetchAdd(n, .monotonic);
    }

    fn resized(self: *Budget, old: usize, new: usize) void {
        if (new > old) self.allocated(new - old) else self.freed(old - new);
    }

    const vtable = A.VTable{ .alloc = alloc, .resize = resize, .remap = remap, .free = free };

    fn alloc(pointer: *anyopaque, n: usize, alignment: std.mem.Alignment, address: usize) ?[*]u8 {
        const self: *Budget = @ptrCast(@alignCast(pointer));
        if (!self.chargeAllocation(n, address)) return null;
        const result = self.pool.parent.?.allocator().rawAlloc(n, alignment, address) orelse {
            self.returnAllocation(n);
            if (self.workspace()) |w| w.failure = .backing;
            return null;
        };
        self.allocated(n);
        return result;
    }
    fn resize(pointer: *anyopaque, bytes: []u8, alignment: std.mem.Alignment, n: usize, address: usize) bool {
        const self: *Budget = @ptrCast(@alignCast(pointer));
        const added = n -| bytes.len;
        if (!self.chargeAllocation(added, address)) return false;
        if (!self.pool.parent.?.allocator().rawResize(bytes, alignment, n, address)) {
            self.returnAllocation(added);
            return false;
        }
        self.returnAllocation(bytes.len -| n);
        self.resized(bytes.len, n);
        return true;
    }
    fn remap(pointer: *anyopaque, bytes: []u8, alignment: std.mem.Alignment, n: usize, address: usize) ?[*]u8 {
        const self: *Budget = @ptrCast(@alignCast(pointer));
        const added = n -| bytes.len;
        if (!self.chargeAllocation(added, address)) return null;
        const out = self.pool.parent.?.allocator().rawRemap(bytes, alignment, n, address) orelse {
            self.returnAllocation(added);
            return null;
        };
        self.returnAllocation(bytes.len -| n);
        self.resized(bytes.len, n);
        return out;
    }
    fn free(pointer: *anyopaque, bytes: []u8, alignment: std.mem.Alignment, address: usize) void {
        const self: *Budget = @ptrCast(@alignCast(pointer));
        self.pool.parent.?.allocator().rawFree(bytes, alignment, address);
        self.freed(bytes.len);
        self.returnAllocation(bytes.len);
    }
};

test "workspace transfers reserved capacity once and the new owner outlives its turn" {
    const parent = try envs.Environment.create(std.testing.allocator, std.testing.io, null);
    defer parent.destroy() catch unreachable;
    const env = try Budget.createObservedEnvironment(parent, 16384, true);
    defer env.destroy() catch unreachable;
    const baseline = (try Budget.usage(env)).used;
    var workspace: Budget.Workspace = .{};
    try workspace.acquire(env, 8192, 16384);
    const pressure = try env.allocator.alloc(u8, 16384 - (try Budget.usage(env)).used);
    defer env.allocator.free(pressure);
    var reservation: ?*Budget.Reservation = null;
    var output: []u8 = undefined;
    var allocator: A = undefined;
    {
        const turn = workspace.enter();
        defer turn.leave();
        const before = (try Budget.usage(env)).used;
        reservation = try Budget.Reservation.acquire(env, 4096);
        allocator = reservation.?.allocator();
        output = try allocator.alloc(u8, 4096);
        try std.testing.expectEqual(before, (try Budget.usage(env)).used);
    }
    workspace.finish();
    Budget.Reservation.finish(&reservation);
    try std.testing.expectEqual(@as(usize, 4096), (try Budget.usage(env)).allocations.?.live_bytes - pressure.len - baseline - @sizeOf(Budget.Reservation));
    allocator.free(output);
    try std.testing.expectEqual(baseline + pressure.len, (try Budget.usage(env)).used);
}

test "workspace owns capacity across turns and output outlives its reservation" {
    const parent = try envs.Environment.create(std.testing.allocator, std.testing.io, null);
    defer parent.destroy() catch unreachable;
    const env = try Budget.createObservedEnvironment(parent, 16384, true);
    defer env.destroy() catch unreachable;
    const baseline = (try Budget.usage(env)).used;
    var workspace: Budget.Workspace = .{};
    defer workspace.finish();
    try workspace.acquire(env, 8192, 8192);
    var output: ?[]u8 = null;
    defer if (output) |bytes| env.allocator.free(bytes);
    {
        const turn = workspace.enter();
        defer turn.leave();
        output = try env.allocator.alloc(u8, 2048);
        const scratch = try env.allocator.alloc(u8, 4096);
        env.allocator.free(scratch);
        try std.testing.expectEqual(@as(usize, 6144), workspace.available);
        try std.testing.expectError(error.OutOfMemory, env.allocator.alloc(u8, 7000));
        try std.testing.expectEqual(@as(usize, 9048), workspace.failure.workspace);
        try std.testing.expect(workspace.failure != .backing);
        try std.testing.expectEqual(baseline + 8192, (try Budget.usage(env)).used);
    }
    {
        const turn = workspace.enter();
        defer turn.leave();
        const scratch = try env.allocator.alloc(u8, 6144);
        env.allocator.free(scratch);
    }
    workspace.finish();
    try std.testing.expectEqual(baseline + 2048, (try Budget.usage(env)).used);
    @memset(output.?, 42);
    env.allocator.free(output.?);
    output = null;
    try std.testing.expectEqual(baseline, (try Budget.usage(env)).used);
}

test "observation separates live allocator bytes from reserved capacity" {
    const parent = try envs.Environment.create(std.testing.allocator, std.testing.io, null);
    defer parent.destroy() catch unreachable;
    const env = try Budget.createObservedEnvironment(parent, 32768, true);
    defer env.destroy() catch unreachable;
    var reservation: ?*Budget.Reservation = try Budget.Reservation.acquire(env, 8192);
    defer Budget.Reservation.finish(&reservation);
    const a = reservation.?.allocator();
    const admitted = try Budget.usage(env);
    var output = try a.alloc(u8, 4096);
    const allocated = try Budget.usage(env);
    try std.testing.expectEqual(admitted.used, allocated.used);
    try std.testing.expectEqual(admitted.allocations.?.live_bytes + 4096, allocated.allocations.?.live_bytes);
    try std.testing.expectError(error.OutOfMemory, a.alloc(u8, 4097));
    try std.testing.expectEqual(Budget.Reservation.Denial.workspace, reservation.?.lastDenial().?);
    try std.testing.expectEqual(allocated.allocations.?.acquired_bytes, (try Budget.usage(env)).allocations.?.acquired_bytes);
    output = try a.realloc(output, 2048);
    const shrunk = try Budget.usage(env);
    try std.testing.expectEqual(allocated.allocations.?.live_bytes - 2048, shrunk.allocations.?.live_bytes);
    Budget.Reservation.finish(&reservation);
    const finished = try Budget.usage(env);
    try std.testing.expect(finished.used < shrunk.used);
    try std.testing.expectEqual(shrunk.allocations.?, finished.allocations.?);
    a.free(output[0..2048]);
    const freed = try Budget.usage(env);
    try std.testing.expectEqual(@sizeOf(envs.Environment), freed.allocations.?.live_bytes);
    try std.testing.expectEqual(freed.allocations.?.acquired_bytes - freed.allocations.?.released_bytes, freed.allocations.?.live_bytes);
    try std.testing.expect(freed.allocations.?.peak_live_bytes >= allocated.allocations.?.live_bytes);
    try std.testing.expectError(error.OutOfMemory, env.allocator.alloc(u8, 32768));
    const denied = try Budget.usage(env);
    try std.testing.expectEqual(freed.used, denied.used);
    try std.testing.expectEqual(@as(u64, 1), denied.denials.?.count);
    try std.testing.expectEqual(@as(usize, 32768), denied.denials.?.first.?.requested);
    try std.testing.expectEqual(freed.used, denied.denials.?.first.?.used);
    try std.testing.expectEqual(denied.ordinary_limit, denied.denials.?.first.?.limit);
    try std.testing.expect(denied.denials.?.first.?.caller != 0);
}

test "reserved workspace transfers only live allocations after completion" {
    const parent = try envs.Environment.create(std.testing.allocator, std.testing.io, null);
    defer parent.destroy() catch unreachable;
    const env = try Budget.createEnvironment(parent, 32768);
    defer env.destroy() catch unreachable;
    const baseline = (try Budget.usage(env)).used;
    var reservation: ?*Budget.Reservation = try Budget.Reservation.acquire(env, 8192);
    defer Budget.Reservation.finish(&reservation);
    const a = reservation.?.allocator();
    const admitted = (try Budget.usage(env)).used;
    const output = try a.alloc(u8, 4096);
    try std.testing.expectEqual(admitted, (try Budget.usage(env)).used);
    try std.testing.expectError(error.OutOfMemory, a.alloc(u8, 4097));
    const scratch = try a.alloc(u8, 2048);
    a.free(scratch);
    Budget.Reservation.finish(&reservation);
    try std.testing.expectEqual(admitted - 4096, (try Budget.usage(env)).used);
    const reader = try a.alloc(u8, 512);
    try std.testing.expectEqual(admitted - 4096 + 512, (try Budget.usage(env)).used);
    a.free(reader);
    a.free(output);
    try std.testing.expectEqual(baseline, (try Budget.usage(env)).used);
    var empty: ?*Budget.Reservation = try Budget.Reservation.acquire(env, 1024);
    Budget.Reservation.finish(&empty);
    try std.testing.expectEqual(baseline, (try Budget.usage(env)).used);
    try std.testing.expectError(error.OutOfMemory, Budget.Reservation.acquire(env, 32768));
    try std.testing.expectEqual(baseline, (try Budget.usage(env)).used);
}

test "reserved workspace distinguishes backing allocation failure from its own limit" {
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    const parent = try envs.Environment.create(failing.allocator(), std.testing.io, null);
    defer parent.destroy() catch unreachable;
    const env = try Budget.createEnvironment(parent, 32768);
    defer env.destroy() catch unreachable;
    var reservation: ?*Budget.Reservation = try Budget.Reservation.acquire(env, 8192);
    defer Budget.Reservation.finish(&reservation);
    failing.fail_index = failing.alloc_index;
    try std.testing.expectError(error.OutOfMemory, reservation.?.allocator().alloc(u8, 1));
    try std.testing.expectEqual(Budget.Reservation.Denial.backing, reservation.?.lastDenial().?);
}

test "workspace bounds speculative growth slack and refunds excess freed memory immediately" {
    const parent = try envs.Environment.create(std.testing.allocator, std.testing.io, null);
    defer parent.destroy() catch unreachable;
    const limit: usize = 32 << 20;
    const env = try Budget.createObservedEnvironment(parent, limit, true);
    defer env.destroy() catch unreachable;
    const baseline = (try Budget.usage(env)).used;
    var workspace: Budget.Workspace = .{};
    defer workspace.finish();
    try workspace.acquire(env, 128 << 10, limit);
    {
        const turn = workspace.enter();
        defer turn.leave();
        const big = try env.allocator.alloc(u8, 12 << 20);
        try std.testing.expect(workspace.available <= Budget.Workspace.max_growth_slack);
        const extra = try env.allocator.alloc(u8, 64);
        try std.testing.expect(workspace.available <= Budget.Workspace.max_growth_slack);
        try std.testing.expectEqual(@as(u64, 0), (try Budget.usage(env)).denials.?.count);
        env.allocator.free(big);
        try std.testing.expect(workspace.available <= Budget.Workspace.max_growth_slack);
        try std.testing.expect((try Budget.usage(env)).used <= baseline + Budget.Workspace.max_growth_slack + 64);
        env.allocator.free(extra);
    }
    workspace.finish();
    try std.testing.expectEqual(baseline, (try Budget.usage(env)).used);
}

test "workspace ensureCurrent preserves pre-reserved headroom across frees" {
    const parent = try envs.Environment.create(std.testing.allocator, std.testing.io, null);
    defer parent.destroy() catch unreachable;
    const limit: usize = 32 << 20;
    const env = try Budget.createObservedEnvironment(parent, limit, true);
    defer env.destroy() catch unreachable;
    const baseline = (try Budget.usage(env)).used;
    const ordinary = (try Budget.usage(env)).ordinary_limit;
    var workspace: Budget.Workspace = .{};
    defer workspace.finish();
    try workspace.acquire(env, 0, ordinary);
    {
        const turn = workspace.enter();
        defer turn.leave();
        try Budget.Workspace.ensureCurrent(env, 12 << 20);
        const first = try env.allocator.alloc(u8, 8 << 20);
        env.allocator.free(first);
        try std.testing.expect(workspace.available >= 12 << 20);
        const second = try env.allocator.alloc(u8, 12 << 20);
        env.allocator.free(second);
    }
    workspace.finish();
    try std.testing.expectEqual(baseline, (try Budget.usage(env)).used);
}

test "unified soft-floor pool shares idle headroom while protecting control and data floors" {
    const parent = try envs.Environment.create(std.testing.allocator, std.testing.io, null);
    defer parent.destroy() catch unreachable;
    const unified = try Budget.createUnified(parent, 64 << 10, 12 << 10, 12 << 10, true);
    defer unified.native.destroy() catch unreachable;
    defer unified.control.destroy() catch unreachable;
    defer unified.data.destroy() catch unreachable;

    // Native can saturate up to total - (control_floor + data_floor).
    const u_nat = try Budget.usage(unified.native);
    const nat_buf = try unified.native.allocator.alloc(u8, u_nat.ordinary_limit - u_nat.used);
    defer unified.native.allocator.free(nat_buf);
    try std.testing.expectError(error.OutOfMemory, unified.native.allocator.alloc(u8, 1));

    // Even at 100% native saturation, foreground data writes and control retain
    // their protected soft floors.
    const data_buf = try unified.data.allocator.alloc(u8, 8 << 10);
    defer unified.data.allocator.free(data_buf);
    const ctrl_buf = try unified.control.allocator.alloc(u8, 8 << 10);
    defer unified.control.allocator.free(ctrl_buf);

    // Worker-turn thread cache returns all credit cleanly on leaveWorkerTurn().
    Budget.enterWorkerTurn();
    const scratch = try unified.control.allocator.alloc(u8, 512);
    unified.control.allocator.free(scratch);
    Budget.leaveWorkerTurn();
    const final_u = try Budget.usage(unified.native);
    try std.testing.expectEqual(final_u.ordinary_limit, final_u.used);
    try std.testing.expect(final_u.used > u_nat.ordinary_limit);
}

test "ZS-375 Budget signed live_bytes survives cross-thread free before producer turn flush without underflow or peak corruption" {
    const parent = try envs.Environment.create(std.testing.allocator, std.testing.io, null);
    defer parent.destroy() catch unreachable;
    const env = try Budget.createObservedEnvironment(parent, 1 << 20, true);
    defer env.destroy() catch unreachable;

    const base_live = (try Budget.usage(env)).allocations.?.live_bytes;

    // Producer allocates inside a Workspace turn (live_delta stays buffered locally),
    // while another thread frees the escaped slice before the turn exits.
    var workspace: Budget.Workspace = .{};
    defer workspace.finish();
    try workspace.acquire(env, 0, 128 << 10);
    {
        const turn = workspace.enter();
        defer turn.leave();
        const escaped = try env.allocator.alloc(u8, 4096);
        const Ctx = struct {
            a: A,
            slice: []u8,
            fn run(ctx: *@This()) void {
                ctx.a.free(ctx.slice);
            }
        };
        var ctx = Ctx{ .a = env.allocator, .slice = escaped };
        const th = try std.Thread.spawn(.{}, Ctx.run, .{&ctx});
        th.join();

        // Another unbatched allocation + usage observation on a second thread while
        // atomic `live_bytes` is temporarily negative must clamp to 0 without
        // integer underflow or poisoning `peak_live_bytes`.
        const Ctx2 = struct {
            env: *envs.Environment,
            observed_live: usize = std.math.maxInt(usize),
            fn run(c: *@This()) void {
                const tmp = c.env.allocator.alloc(u8, 128) catch unreachable;
                c.observed_live = (Budget.usage(c.env) catch unreachable).allocations.?.live_bytes;
                c.env.allocator.free(tmp);
            }
        };
        var ctx2 = Ctx2{ .env = env };
        const th2 = try std.Thread.spawn(.{}, Ctx2.run, .{&ctx2});
        th2.join();
        try std.testing.expectEqual(@as(usize, 0), ctx2.observed_live);
    }
    workspace.finish();
    const stats = (try Budget.usage(env)).allocations.?;
    try std.testing.expectEqual(base_live, stats.live_bytes);
    try std.testing.expect(stats.peak_live_bytes <= base_live + 8192);
}
