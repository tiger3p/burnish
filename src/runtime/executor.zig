//! Resident execution lane over caller-reserved intrusive nodes. Separate lane
//! instances isolate state/control, file IO, CPU work and reclamation progress.
const std = @import("std");
const builtin = @import("builtin");
const A = std.mem.Allocator;
const environments = @import("environment.zig");
const budget = @import("budget.zig");
threadlocal var active_executor: ?*Executor = null;

extern "c" fn pthread_set_qos_class_self_np(qos_class: c_uint, relative_priority: c_int) c_int;

fn applyThreadQoS(lane: Lane) void {
    if (comptime !builtin.os.tag.isDarwin()) return;
    // Darwin QoS classes (from <sys/qos.h>):
    // QOS_CLASS_USER_INITIATED = 0x19 (steers CPU/state/IO work to P-cores)
    // QOS_CLASS_UTILITY        = 0x11 (steers background reclaim to E-cores)
    const qos: c_uint = switch (lane) {
        .reclaim => 0x11,
        .state, .cpu, .journal_io, .native_io => 0x19,
    };
    _ = pthread_set_qos_class_self_np(qos, 0);
}
pub const Lane = enum { state, cpu, journal_io, native_io, reclaim };
pub const Priority = enum { data, progress };
pub const Node = struct {
    next: ?*Node = null,
    credit: ?*Credit = null,
    context: *anyopaque,
    run: *const fn (*anyopaque) void,
    state: enum { idle, queued } = .idle,
};
/// Stable ticket for one queued node. Capacity remains reserved while the
/// associated Work is waiting, so its completion cannot lose queue admission.
pub const Credit = struct {
    executor: ?*Executor = null,
    priority: Priority = .data,
    ready: bool = true,
    pub fn release(self: *Credit) void {
        const executor = self.executor orelse return;
        executor.lock.lockUncancelable(executor.io);
        defer executor.lock.unlock(executor.io);
        std.debug.assert(self.ready);
        executor.reserved[@backingInt(self.priority)] -= 1;
        self.executor = null;
    }
};
pub const WorkerHook = struct {
    enter: *const fn (A) ?*anyopaque,
    leave: *const fn (A, ?*anyopaque) void,
};
pub const Plan = struct {
    lane: Lane,
    workers: usize,
    /// Optional eager worker count at `create()`; when `null`, all `workers`
    /// start eagerly. When `< workers`, additional threads spawn lazily on
    /// demand up to `workers`.
    initial_workers: ?usize = null,
    /// Queue nodes themselves belong to admitted Work/Completion owners.
    data_nodes: usize,
    progress_nodes: usize,
    worker_hook: ?WorkerHook = null,
    pub fn stackBytes(self: Plan) !usize {
        if (self.workers == 0 or (self.lane == .state and self.workers != 1)) return error.InvalidThreadPlan;
        if (self.initial_workers) |init_n| if (init_n > self.workers) return error.InvalidThreadPlan;
        return std.math.mul(usize, self.workers, std.Thread.SpawnConfig.default_stack_size);
    }
};
pub const Executor = struct {
    allocator: A,
    io: std.Io,
    plan: Plan,
    environment: ?environments.Lease,
    threads: []std.Thread,
    spawned: usize = 0,
    lock: std.Io.Mutex = .init,
    changed: std.Io.Condition = .init,
    idle: std.Io.Condition = .init,
    queues: [2]Queue = .{ .{}, .{} },
    reserved: [2]usize = .{ 0, 0 },
    unreserved_queued: [2]usize = .{ 0, 0 },
    outstanding: usize = 0,
    outstanding_atomic: std.atomic.Value(usize) = .init(0),
    idle_workers: usize = 0,
    stopping: bool = false,
    const Queue = struct {
        head: ?*Node = null,
        tail: ?*Node = null,
        count: usize = 0,
        fn push(q: *Queue, node: *Node) void {
            node.next = null;
            if (q.tail) |tail| tail.next = node else q.head = node;
            q.tail = node;
            q.count += 1;
        }
        fn pop(q: *Queue) ?*Node {
            const node = q.head orelse return null;
            q.head = node.next;
            if (q.head == null) q.tail = null;
            node.next = null;
            q.count -= 1;
            return node;
        }
    };
    /// Caller reserves stack_bytes and keeps allocator/IO alive through destroy.
    /// A successful submit consumes a node only through its callback invocation.
    pub fn create(environment: *environments.Environment, plan: Plan, stack_bytes: usize) !*Executor {
        if (try plan.stackBytes() > stack_bytes) return error.StackBudgetExceeded;
        if (plan.data_nodes == 0 and plan.progress_nodes == 0) return error.MissingQueueCapacity;
        var lease: ?environments.Lease = try environment.retain();
        errdefer environments.Lease.release(&lease);
        const a = lease.?.allocator();
        const io = lease.?.io();
        const self = try a.create(Executor);
        errdefer a.destroy(self);
        const threads = try a.alloc(std.Thread, plan.workers);
        errdefer a.free(threads);
        self.* = .{ .allocator = a, .io = io, .plan = plan, .environment = lease, .threads = threads };
        const eager = plan.initial_workers orelse plan.workers;
        errdefer {
            self.close();
            for (threads[0..self.spawned]) |thread| thread.join();
        }
        for (0..eager) |_| {
            threads[self.spawned] = try std.Thread.spawn(.{}, worker, .{self});
            self.spawned += 1;
        }
        return self;
    }

    pub fn spawnedWorkers(self: *Executor) usize {
        self.lock.lockUncancelable(self.io);
        defer self.lock.unlock(self.io);
        return self.spawned;
    }

    /// Lock-free count of queued + actively executing tasks on this executor.
    pub inline fn activeCount(self: *const Executor) usize {
        return self.outstanding_atomic.load(.monotonic);
    }

    /// Submit `handle` ONLY if this executor has idle CPU budget after accounting
    /// for `external_busy` active threads on a sibling pool sharing the same cores
    /// (`outstanding + external_busy < plan.workers`). Lock-free fast reject avoids
    /// lock contention under full query concurrency (`ZS-377`).
    pub fn trySubmitIfIdle(self: *Executor, handle: *?*Node, priority: Priority, external_busy: usize) bool {
        if (self.outstanding_atomic.load(.monotonic) +| external_busy >= self.plan.workers) return false;
        const node = handle.* orelse return false;
        self.lock.lockUncancelable(self.io);
        defer self.lock.unlock(self.io);
        if (self.stopping or node.state != .idle) return false;
        if (self.outstanding +| external_busy >= self.plan.workers) return false;
        const i = @backingInt(priority);
        const capacity = if (priority == .data) self.plan.data_nodes else self.plan.progress_nodes;
        if (self.unreserved_queued[i] + self.reserved[i] == capacity) return false;
        if (self.spawned == 0) {
            self.spawnWorkerLocked() catch return false;
        }
        self.unreserved_queued[i] += 1;
        node.state = .queued;
        self.queues[i].push(node);
        self.outstanding += 1;
        self.outstanding_atomic.store(self.outstanding, .monotonic);
        handle.* = null;
        if (self.idle_workers != 0) {
            self.changed.signal(self.io);
        }
        if (self.spawned < self.plan.workers and self.outstanding > self.spawned) {
            self.spawnWorkerLocked() catch {};
        }
        return true;
    }

    fn spawnWorkerLocked(self: *Executor) !void {
        std.debug.assert(self.spawned < self.plan.workers);
        const th = try std.Thread.spawn(.{}, worker, .{self});
        self.threads[self.spawned] = th;
        self.spawned += 1;
    }

    pub fn submit(self: *Executor, handle: *?*Node, priority: Priority) !void {
        const node = handle.* orelse return error.MissingNode;
        self.lock.lockUncancelable(self.io);
        defer self.lock.unlock(self.io);
        if (self.stopping) return error.ExecutorClosed;
        if (node.state != .idle) return error.NodeAlreadyQueued;
        const i = @backingInt(priority);
        const capacity = if (priority == .data) self.plan.data_nodes else self.plan.progress_nodes;
        if (self.unreserved_queued[i] + self.reserved[i] == capacity) return error.QueueCreditExceeded;
        if (self.spawned == 0) try self.spawnWorkerLocked();
        self.unreserved_queued[i] += 1;
        node.state = .queued;
        self.queues[i].push(node);
        self.outstanding += 1;
        self.outstanding_atomic.store(self.outstanding, .monotonic);
        handle.* = null;
        if (self.idle_workers != 0) {
            self.changed.signal(self.io);
        }
        // Check scaling independently of `idle_workers`: a freshly-signalled idle
        // worker has not yet decremented `idle_workers`, and whenever
        // `outstanding > spawned` total active+sleeping threads are strictly fewer
        // than queued+running tasks, so bursting after an idle sleep must still
        // scale up to `plan.workers` without starving coupled tasks (e.g. pipelined ingest).
        if (self.spawned < self.plan.workers and self.outstanding > self.spawned) {
            self.spawnWorkerLocked() catch {};
        }
    }
    pub fn reserve(self: *Executor, ticket: *Credit, priority: Priority) !void {
        self.lock.lockUncancelable(self.io);
        defer self.lock.unlock(self.io);
        if (self.stopping) return error.ExecutorClosed;
        if (ticket.executor != null) return error.CreditAlreadyReserved;
        const i = @backingInt(priority);
        const capacity = if (priority == .data) self.plan.data_nodes else self.plan.progress_nodes;
        if (self.unreserved_queued[i] + self.reserved[i] == capacity) return error.QueueCreditExceeded;
        if (priority == .progress and self.spawned == 0) try self.spawnWorkerLocked();
        self.reserved[i] += 1;
        ticket.* = .{ .executor = self, .priority = priority };
    }
    pub fn submitReserved(self: *Executor, ticket: *Credit, handle: *?*Node) !void {
        const node = handle.* orelse return error.MissingNode;
        self.lock.lockUncancelable(self.io);
        defer self.lock.unlock(self.io);
        if (self.stopping) return error.ExecutorClosed;
        if (ticket.executor != self or !ticket.ready) return error.InvalidQueueCredit;
        if (node.state != .idle) return error.NodeAlreadyQueued;
        if (self.spawned == 0) try self.spawnWorkerLocked();
        ticket.ready = false;
        node.credit = ticket;
        node.state = .queued;
        self.queues[@backingInt(ticket.priority)].push(node);
        self.outstanding += 1;
        self.outstanding_atomic.store(self.outstanding, .monotonic);
        handle.* = null;
        if (self.idle_workers != 0) {
            self.changed.signal(self.io);
        }
        // Check scaling independently of `idle_workers`: a freshly-signalled idle
        // worker has not yet decremented `idle_workers`, and whenever
        // `outstanding > spawned` total active+sleeping threads are strictly fewer
        // than queued+running tasks, so bursting after an idle sleep must still
        // scale up to `plan.workers` without starving coupled tasks (e.g. pipelined ingest).
        if (self.spawned < self.plan.workers and self.outstanding > self.spawned) {
            self.spawnWorkerLocked() catch {};
        }
    }
    fn worker(self: *Executor) void {
        applyThreadQoS(self.plan.lane);
        active_executor = self;
        const hook_state = if (self.plan.worker_hook) |hook| hook.enter(self.allocator) else null;
        defer {
            if (self.plan.worker_hook) |hook| hook.leave(self.allocator, hook_state);
            budget.Budget.flushThreadCache();
            active_executor = null;
        }
        self.lock.lockUncancelable(self.io);
        while (true) {
            const progress = self.queues[1].head != null;
            const node = self.queues[1].pop() orelse self.queues[0].pop() orelse {
                if (self.stopping) break;
                self.idle_workers += 1;
                self.changed.waitUncancelable(self.io, &self.lock);
                self.idle_workers -= 1;
                continue;
            };
            if (node.credit) |credit| {
                credit.ready = true;
                node.credit = null;
            } else {
                self.unreserved_queued[@intFromBool(progress)] -= 1;
            }
            const run = node.run;
            const context = node.context;
            // No node access after callback: it may hand off or destroy its owner.
            node.state = .idle;
            self.lock.unlock(self.io);
            budget.Budget.enterWorkerTurn();
            run(context);
            budget.Budget.leaveWorkerTurn();
            self.lock.lockUncancelable(self.io);
            self.outstanding -= 1;
            self.outstanding_atomic.store(self.outstanding, .monotonic);
            if (self.outstanding == 0) self.idle.broadcast(self.io);
        }
        self.lock.unlock(self.io);
    }
    pub fn isCurrent(self: *const Executor) bool {
        return active_executor == self;
    }

    /// Cooperatively pop and execute ONE pure-leaf `.progress` task inline on
    /// the calling thread (`ZS-262`).
    ///
    /// Invariant (strictly deadlock-free & bounded stack depth `<= 1`):
    /// - ONLY pops from `queues[1]` (`.progress`, pure-leaf CPU sub-tasks that
    ///   never acquire outer locks or call `helpOneProgress`), NEVER from
    ///   `queues[0]` (`.data`, outer tasks that may hold locks).
    /// - Preserves outer `active_executor` and `budget.Budget` worker-turn state
    ///   when invoked from inside an existing worker turn.
    pub fn helpOneProgress(self: *Executor) bool {
        self.lock.lockUncancelable(self.io);
        const node = self.queues[1].pop() orelse {
            self.lock.unlock(self.io);
            return false;
        };
        if (node.credit) |credit| {
            credit.ready = true;
            node.credit = null;
        } else {
            self.unreserved_queued[1] -= 1;
        }
        const run = node.run;
        const context = node.context;
        node.state = .idle;
        self.lock.unlock(self.io);

        {
            const prev_exec = active_executor;
            const prev_workspace = budget.Budget.Workspace.suspendCurrent();
            active_executor = self;
            if (prev_exec == null) budget.Budget.enterWorkerTurn();
            defer {
                if (prev_exec == null) budget.Budget.leaveWorkerTurn() else if (prev_exec != self) budget.Budget.flushThreadCache();
                active_executor = prev_exec;
                budget.Budget.Workspace.resumeCurrent(prev_workspace);
            }
            run(context);
        }

        self.lock.lockUncancelable(self.io);
        self.outstanding -= 1;
        self.outstanding_atomic.store(self.outstanding, .monotonic);
        if (self.outstanding == 0) self.idle.broadcast(self.io);
        self.lock.unlock(self.io);
        return true;
    }

    /// Supervisor-only barrier. Never call from any callback on this executor.
    pub fn drain(self: *Executor) void {
        self.lock.lockUncancelable(self.io);
        defer self.lock.unlock(self.io);
        while (self.outstanding != 0) self.idle.waitUncancelable(self.io, &self.lock);
    }
    pub fn close(self: *Executor) void {
        self.lock.lockUncancelable(self.io);
        self.stopping = true;
        self.changed.broadcast(self.io);
        self.lock.unlock(self.io);
    }
    /// Supervisor must stop producers/children before destroy; queued work drains.
    pub fn destroy(self: *Executor) void {
        self.close();
        self.lock.lockUncancelable(self.io);
        const count = self.spawned;
        self.lock.unlock(self.io);
        for (self.threads[0..count]) |thread| thread.join();
        // Wait for any external `helpOneProgress()` caller to finish decrementing
        // `outstanding` and unlock `self.lock` BEFORE freeing `self` (`[High-1]`)!
        self.drain();
        std.debug.assert(self.outstanding == 0);
        std.debug.assert(self.reserved[0] == 0 and self.reserved[1] == 0);
        const a = self.allocator;
        var lease = self.environment;
        a.free(self.threads);
        a.destroy(self);
        environments.Lease.release(&lease);
    }
};

test "Executor lazy initial_workers=0 spawns 0 idle threads and scales on demand up to plan.workers" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    const env = try environments.Environment.create(a, io, null);
    defer env.destroy() catch unreachable;

    const plan = Plan{ .lane = .cpu, .workers = 3, .initial_workers = 0, .progress_nodes = 4, .data_nodes = 8 };
    const exec = try Executor.create(env, plan, try plan.stackBytes());
    defer {
        exec.close();
        exec.destroy();
    }
    try std.testing.expectEqual(@as(usize, 0), exec.spawnedWorkers());

    const Gate = struct {
        entered: std.atomic.Value(usize) = .init(0),
        release: std.Io.Event = .unset,
        io: std.Io,
        fn run(ptr: *anyopaque) void {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            _ = self.entered.fetchAdd(1, .acq_rel);
            self.release.waitUncancelable(self.io);
        }
    };
    var gate = Gate{ .io = io };
    var nodes: [4]Node = undefined;
    for (&nodes) |*n| {
        n.* = .{ .context = &gate, .run = Gate.run };
        var h: ?*Node = n;
        try exec.submit(&h, .data);
    }
    // Scaling caps cleanly at `plan.workers == 3`.
    try std.testing.expectEqual(@as(usize, 3), exec.spawnedWorkers());
    gate.release.set(io);
    exec.drain();
    try std.testing.expectEqual(@as(usize, 4), gate.entered.load(.acquire));
}

test "Executor lazy initial_workers=0 scales on burst even while prior worker is waking from idle sleep" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    const env = try environments.Environment.create(a, io, null);
    defer env.destroy() catch unreachable;

    const plan = Plan{ .lane = .cpu, .workers = 4, .initial_workers = 0, .progress_nodes = 4, .data_nodes = 8 };
    const exec = try Executor.create(env, plan, try plan.stackBytes());
    defer {
        exec.close();
        exec.destroy();
    }

    // 1. Run one warmup task so exactly 1 worker is spawned and returns to idle sleep.
    const Warmup = struct {
        ran: std.atomic.Value(bool) = .init(false),
        fn run(ptr: *anyopaque) void {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            self.ran.store(true, .release);
        }
    };
    var warmup = Warmup{};
    var wnode = Node{ .context = &warmup, .run = Warmup.run };
    var wh: ?*Node = &wnode;
    try exec.submit(&wh, .data);
    exec.drain();
    try std.testing.expect(warmup.ran.load(.acquire));
    try std.testing.expectEqual(@as(usize, 1), exec.spawnedWorkers());

    // Wait until the single worker is actually parked in `changed.wait` (`idle_workers == 1`).
    while (true) {
        exec.lock.lockUncancelable(io);
        const parked = exec.idle_workers == 1;
        exec.lock.unlock(io);
        if (parked) break;
        std.Thread.yield() catch {};
    }

    // 2. Submit a tight burst where the first task waits on the second task (mirrors
    //    out-of-order pipelined ingest pages arriving right after `begin_ingest`).
    const Pair = struct {
        peer_ready: std.Io.Event = .unset,
        both_done: std.atomic.Value(usize) = .init(0),
        io: std.Io,
        fn waitForPeer(ptr: *anyopaque) void {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            self.peer_ready.waitUncancelable(self.io);
            _ = self.both_done.fetchAdd(1, .acq_rel);
        }
        fn signalPeer(ptr: *anyopaque) void {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            self.peer_ready.set(self.io);
            _ = self.both_done.fetchAdd(1, .acq_rel);
        }
    };
    var pair = Pair{ .io = io };
    var n1 = Node{ .context = &pair, .run = Pair.waitForPeer };
    var n2 = Node{ .context = &pair, .run = Pair.signalPeer };
    var h1: ?*Node = &n1;
    var h2: ?*Node = &n2;
    try exec.submit(&h1, .data);
    try exec.submit(&h2, .data);
    try std.testing.expect(exec.spawnedWorkers() >= 2);
    exec.drain();
    try std.testing.expectEqual(@as(usize, 2), pair.both_done.load(.acquire));
}

test "Executor helpOneProgress executes same-pool .data -> .progress fan-out without deadlock even at workers=1" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    const env = try environments.Environment.create(a, io, null);
    defer env.destroy() catch unreachable;

    const plan = Plan{ .lane = .cpu, .workers = 1, .progress_nodes = 8, .data_nodes = 4 };
    const exec = try Executor.create(env, plan, try plan.stackBytes());
    defer {
        exec.close();
        exec.destroy();
    }

    const Child = struct {
        val: usize,
        sum: *std.atomic.Value(usize),
        lock: *std.Io.Mutex,
        cond: *std.Io.Condition,
        rem: *usize,
        io: std.Io,
        node: Node = undefined,
        fn run(ptr: *anyopaque) void {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            _ = self.sum.fetchAdd(self.val, .monotonic);
            self.lock.lockUncancelable(self.io);
            self.rem.* -= 1;
            if (self.rem.* == 0) self.cond.broadcast(self.io);
            self.lock.unlock(self.io);
        }
    };
    const Parent = struct {
        exec: *Executor,
        io: std.Io,
        sum: std.atomic.Value(usize) = .init(0),
        done: std.Io.Event = .unset,
        node: Node = undefined,
        fn run(ptr: *anyopaque) void {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            var lock: std.Io.Mutex = .init;
            var cond: std.Io.Condition = .init;
            var rem: usize = 4;
            var children: [4]Child = undefined;
            for (0..4) |i| {
                children[i] = .{ .val = i + 1, .sum = &self.sum, .lock = &lock, .cond = &cond, .rem = &rem, .io = self.io };
                children[i].node = .{ .context = &children[i], .run = Child.run };
                var h: ?*Node = &children[i].node;
                self.exec.submit(&h, .progress) catch unreachable;
            }
            while (true) {
                lock.lockUncancelable(self.io);
                const r = rem;
                lock.unlock(self.io);
                if (r == 0) break;
                if (self.exec.helpOneProgress()) continue;
                lock.lockUncancelable(self.io);
                if (rem > 0) cond.waitUncancelable(self.io, &lock);
                lock.unlock(self.io);
            }
            self.done.set(self.io);
        }
    };
    var parent = Parent{ .exec = exec, .io = io };
    parent.node = .{ .context = &parent, .run = Parent.run };
    var ph: ?*Node = &parent.node;
    try exec.submit(&ph, .data);
    parent.done.waitUncancelable(io);
    try std.testing.expectEqual(@as(usize, 10), parent.sum.load(.acquire));
}

test "ZS-382 helpOneProgress flushes Budget worker turn before broadcasting idle" {
    const io = std.testing.io;
    const root = try environments.Environment.create(std.testing.allocator, io, null);
    defer root.destroy() catch unreachable;
    const b_env = try budget.Budget.createObservedEnvironment(root, 1 << 20, true);
    defer b_env.destroy() catch unreachable;
    const baseline = (try budget.Budget.usage(b_env)).used;
    const plan = Plan{ .lane = .cpu, .workers = 1, .progress_nodes = 4, .data_nodes = 4 };
    const exec = try Executor.create(root, plan, try plan.stackBytes());
    defer {
        exec.close();
        exec.destroy();
    }

    // Hold the single worker busy so our `.progress` task stays queued for `helpOneProgress`.
    const Blocker = struct {
        started: std.Io.Event = .unset,
        release: std.Io.Event = .unset,
        io: std.Io,
        node: Node = undefined,
        fn run(ptr: *anyopaque) void {
            const s: *@This() = @ptrCast(@alignCast(ptr));
            s.started.set(s.io);
            s.release.waitUncancelable(s.io);
        }
    };
    var blocker = Blocker{ .io = io };
    blocker.node = .{ .context = &blocker, .run = Blocker.run };
    var bh: ?*Node = &blocker.node;
    try exec.submit(&bh, .data);
    blocker.started.waitUncancelable(io);

    // Submit a `.progress` task that allocates and frees through `Budget` (populating ThreadCache).
    const AllocTask = struct {
        b_env: *environments.Environment,
        node: Node = undefined,
        fn run(ptr: *anyopaque) void {
            const s: *@This() = @ptrCast(@alignCast(ptr));
            const buf = s.b_env.allocator.alloc(u8, 4096) catch unreachable;
            s.b_env.allocator.free(buf);
        }
    };
    var task = AllocTask{ .b_env = b_env };
    task.node = .{ .context = &task, .run = AllocTask.run };
    var th: ?*Node = &task.node;
    try exec.submit(&th, .progress);

    // Execute inline on non-worker thread (`prev_exec == null`).
    try std.testing.expect(exec.helpOneProgress());
    // ThreadCache must already be flushed back to `b_env` before `helpOneProgress` decrements `outstanding` / returns.
    try std.testing.expectEqual(baseline, (try budget.Budget.usage(b_env)).used);

    blocker.release.set(io);
    exec.drain();
}
