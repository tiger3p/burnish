//! Cooperative fork-join `ParallelGroup` over a bounded `Executor` lane (`ZS-377`).
//!
//! Single runtime primitive shared across query fan-out, shard indexing, parallel
//! shard boot, checkpoints, and bulk completion:
//! - Supports both unconditional `dispatch` (all tasks offloaded) and idle-aware
//!   `dispatchStealable` (offloads only while `exec.outstanding + external_busy < workers`,
//!   running overflow tasks inline with zero mutex contention under full concurrency).
//! - For `.progress` leaf tasks, `join()` cooperatively drains `.progress` items via
//!   `Executor.helpOneProgress()` so same-pool fan-out never deadlocks even at `workers = 1`.
//! - For `.data` tasks, `join()` sleeps on `cond` without touching `.progress` tasks.
//! - `cond.broadcast` always runs under `lock` before `unlock` to prevent stack UAF.
//! - Callers MUST place `defer group.join();` AFTER allocating/defer-freeing `tasks`
//!   so LIFO `defer` joins all workers BEFORE freeing `tasks` or unwinding stack.
const std = @import("std");
const executor = @import("executor.zig");
const environments = @import("environment.zig");

/// Default no-op worker scope hook for tasks that do not need per-worker TLS guards.
pub const NoopScope = struct {
    pub const Guard = void;
    pub inline fn enter(_: *void) void {}
    pub inline fn leave(_: *void) void {}
};

pub fn ParallelGroup(comptime Task: type) type {
    return ParallelGroupWithScope(Task, NoopScope);
}

pub fn ParallelGroupWithScope(comptime Task: type, comptime ScopeHook: type) type {
    return struct {
        const Self = @This();
        exec: *executor.Executor,
        priority: executor.Priority = .progress,
        lock: std.Io.Mutex = .init,
        cond: std.Io.Condition = .init,
        remaining: usize = 0,
        steal_tasks: []Task = &.{},
        steal_start: usize = 0,
        next_steal: std.atomic.Value(usize) = .init(0),

        fn runWrapper(ptr: *anyopaque) void {
            const task: *Task = @ptrCast(@alignCast(ptr));
            const g = task.group;
            const io = g.exec.io;
            var scope_guard: ScopeHook.Guard = undefined;
            ScopeHook.enter(&scope_guard);
            defer ScopeHook.leave(&scope_guard);
            Task.execute(task);
            g.lock.lockUncancelable(io);
            g.remaining -= 1;
            if (g.remaining == 0) g.cond.broadcast(io);
            g.lock.unlock(io);
        }

        fn stealWrapper(ptr: *anyopaque) void {
            const task: *Task = @ptrCast(@alignCast(ptr));
            const g = task.group;
            const io = g.exec.io;
            var scope_guard: ScopeHook.Guard = undefined;
            ScopeHook.enter(&scope_guard);
            defer ScopeHook.leave(&scope_guard);
            while (true) {
                const idx = g.next_steal.fetchAdd(1, .acq_rel);
                if (idx >= g.steal_tasks.len) break;
                Task.execute(&g.steal_tasks[idx]);
            }
            g.lock.lockUncancelable(io);
            g.remaining -= 1;
            if (g.remaining == 0) g.cond.broadcast(io);
            g.lock.unlock(io);
        }

        /// Unconditionally submit `tasks[start_index..]` to `self.exec`; any task
        /// whose submission fails (e.g. queue full) remains `submitted == false`
        /// and executes inline inside `runUnsubmittedInline`.
        pub fn dispatch(self: *Self, tasks: []Task, start_index: usize) void {
            if (start_index >= tasks.len) return;
            const io = self.exec.io;
            for (tasks[start_index..]) |*tk| {
                tk.group = self;
                tk.work_node = .{ .context = tk, .run = runWrapper };
                self.lock.lockUncancelable(io);
                self.remaining += 1;
                self.lock.unlock(io);
                var wn: ?*executor.Node = &tk.work_node;
                if (self.exec.submit(&wn, self.priority)) |_| {
                    tk.submitted = true;
                } else |_| {
                    self.lock.lockUncancelable(io);
                    self.remaining -= 1;
                    self.lock.unlock(io);
                }
            }
        }

        /// Opportunistically submit `tasks[start_index..]` ONLY while `self.exec`
        /// has idle CPU worker capacity (`outstanding + external_busy < plan.workers`).
        /// When `tasks.len - start_index` exceeds idle capacity, admitted workers
        /// dynamically work-steal across `tasks[start_index..]` via `next_steal`
        /// alongside the caller (`runInline` / `join`) instead of dumping all overflow
        /// tasks onto the caller thread sequentially (`ZS-448`).
        pub fn dispatchStealable(self: *Self, tasks: []Task, start_index: usize, external_busy: usize) void {
            if (start_index >= tasks.len) return;
            const active = self.exec.activeCount() +| external_busy;
            if (active >= self.exec.plan.workers) return;
            const idle_cap = self.exec.plan.workers - active;
            const work_len = tasks.len - start_index;
            const io = self.exec.io;
            if (work_len <= idle_cap) {
                for (tasks[start_index..]) |*tk| {
                    tk.group = self;
                    tk.work_node = .{ .context = tk, .run = runWrapper };
                    self.lock.lockUncancelable(io);
                    self.remaining += 1;
                    self.lock.unlock(io);
                    var wn: ?*executor.Node = &tk.work_node;
                    if (self.exec.trySubmitIfIdle(&wn, self.priority, external_busy)) {
                        tk.submitted = true;
                    } else {
                        self.lock.lockUncancelable(io);
                        self.remaining -= 1;
                        self.lock.unlock(io);
                        break;
                    }
                }
                return;
            }
            self.steal_tasks = tasks;
            self.steal_start = start_index;
            self.next_steal.store(start_index, .release);
            var admitted: usize = 0;
            for (tasks[start_index .. start_index + idle_cap]) |*tk| {
                tk.group = self;
                tk.work_node = .{ .context = tk, .run = stealWrapper };
                self.lock.lockUncancelable(io);
                self.remaining += 1;
                self.lock.unlock(io);
                var wn: ?*executor.Node = &tk.work_node;
                if (self.exec.trySubmitIfIdle(&wn, self.priority, external_busy)) {
                    tk.submitted = true;
                    admitted += 1;
                } else {
                    self.lock.lockUncancelable(io);
                    self.remaining -= 1;
                    self.lock.unlock(io);
                    break;
                }
            }
            if (admitted == 0) {
                self.steal_tasks = &.{};
                self.steal_start = 0;
            }
        }

        pub fn runInline(self: *Self, tasks: []Task) void {
            if (self.steal_tasks.len != 0) {
                for (tasks[0..self.steal_start]) |*tk| Task.execute(tk);
                while (true) {
                    const idx = self.next_steal.fetchAdd(1, .acq_rel);
                    if (idx >= self.steal_tasks.len) break;
                    Task.execute(&self.steal_tasks[idx]);
                }
                return;
            }
            runUnsubmittedInline(tasks);
        }

        pub fn runUnsubmittedInline(tasks: []Task) void {
            for (tasks) |*tk| {
                if (!tk.submitted) Task.execute(tk);
            }
        }

        pub fn join(self: *Self) void {
            if (self.steal_tasks.len != 0) {
                while (true) {
                    const idx = self.next_steal.fetchAdd(1, .acq_rel);
                    if (idx >= self.steal_tasks.len) break;
                    Task.execute(&self.steal_tasks[idx]);
                }
            }
            const io = self.exec.io;
            const help_progress = (self.priority == .progress);
            while (true) {
                self.lock.lockUncancelable(io);
                const rem = self.remaining;
                self.lock.unlock(io);
                if (rem == 0) break;
                if (help_progress and self.exec.helpOneProgress()) continue;
                self.lock.lockUncancelable(io);
                if (self.remaining > 0) self.cond.waitUncancelable(io, &self.lock);
                self.lock.unlock(io);
            }
        }
    };
}

test "ZS-377 ParallelGroup dispatches, steals based on idle capacity, and joins cleanly" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    const env = try environments.Environment.create(a, io, null);
    defer env.destroy() catch unreachable;

    const plan = executor.Plan{ .lane = .cpu, .workers = 3, .initial_workers = 0, .progress_nodes = 16, .data_nodes = 16 };
    const exec = try executor.Executor.create(env, plan, try plan.stackBytes());
    defer {
        exec.close();
        exec.destroy();
    }

    const Gate = struct {
        io: std.Io,
        mu: std.Io.Mutex = .init,
        cv: std.Io.Condition = .init,
        released: bool = false,

        fn wait(self: *@This()) void {
            self.mu.lockUncancelable(self.io);
            defer self.mu.unlock(self.io);
            while (!self.released) self.cv.waitUncancelable(self.io, &self.mu);
        }

        fn release(self: *@This()) void {
            self.mu.lockUncancelable(self.io);
            self.released = true;
            self.mu.unlock(self.io);
            self.cv.broadcast(self.io);
        }
    };

    const Task = struct {
        value: usize,
        out: usize = 0,
        gate: ?*Gate = null,
        group: *ParallelGroup(@This()) = undefined,
        work_node: executor.Node = undefined,
        submitted: bool = false,

        pub fn execute(self: *@This()) void {
            if (self.gate) |g| g.wait();
            self.out = self.value * 3 + 1;
        }
    };

    // 1. Unconditional dispatch across 6 tasks on 3 workers.
    {
        var tasks: [6]Task = undefined;
        for (&tasks, 0..) |*tk, i| tk.* = .{ .value = i };
        var g = ParallelGroup(Task){ .exec = exec, .priority = .progress };
        defer g.join();
        g.dispatch(&tasks, 1);
        ParallelGroup(Task).runUnsubmittedInline(&tasks);
        g.join();
        for (tasks, 0..) |tk, i| {
            try std.testing.expectEqual(i * 3 + 1, tk.out);
        }
    }

    // 2. Stealable dispatch with `external_busy >= plan.workers` submits 0 tasks and runs all inline.
    {
        var tasks: [4]Task = undefined;
        for (&tasks, 0..) |*tk, i| tk.* = .{ .value = i + 10 };
        var g = ParallelGroup(Task){ .exec = exec, .priority = .progress };
        defer g.join();
        g.dispatchStealable(&tasks, 1, 3);
        for (tasks) |tk| try std.testing.expect(!tk.submitted);
        ParallelGroup(Task).runUnsubmittedInline(&tasks);
        g.join();
        for (tasks, 0..) |tk, i| {
            try std.testing.expectEqual((i + 10) * 3 + 1, tk.out);
        }
    }

    // 3. Stealable dispatch with `external_busy = 1` on `workers = 3` admits at most 2 concurrent tasks.
    exec.drain();
    {
        var gate = Gate{ .io = std.testing.io };
        var tasks: [5]Task = undefined;
        for (&tasks, 0..) |*tk, i| tk.* = .{ .value = i + 20, .gate = &gate };
        var g = ParallelGroup(Task){ .exec = exec, .priority = .data };
        defer g.join();
        defer gate.release();
        g.dispatchStealable(&tasks, 1, 1);
        var sub_n: usize = 0;
        for (tasks) |tk| if (tk.submitted) {
            sub_n += 1;
        };
        try std.testing.expectEqual(@as(usize, 2), sub_n);
        gate.release();
        g.runInline(&tasks);
        g.join();
        for (tasks, 0..) |tk, i| {
            try std.testing.expectEqual((i + 20) * 3 + 1, tk.out);
        }
    }
}
