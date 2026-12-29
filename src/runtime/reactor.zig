//! Socket readiness, pre-reserved commands and one-shot monotonic deadlines.
//! Native readiness waits sleep until fd/wakeup/deadline; no interval tick exists.
//! Uses kqueue (EVFILT_USER wakeup + incremental filter updates) on Darwin,
//! epoll (eventfd wakeup + incremental epoll_ctl updates) on Linux, and
//! poll(2) elsewhere, draining queued commands and expired timers in batches.
const std = @import("std");
const builtin = @import("builtin");
const environments = @import("environment.zig");
const A = std.mem.Allocator;

pub const Backend = enum { kqueue, epoll, poll };
const use_kqueue = builtin.os.tag.isDarwin();
const use_epoll = builtin.os.tag == .linux;
const use_poll = !use_kqueue and !use_epoll;
pub const backend: Backend = if (use_kqueue) .kqueue else if (use_epoll) .epoll else .poll;

const user_wake_ident: usize = 1;
const epoll_wake_data: u64 = std.math.maxInt(u64);

pub const Ready = struct { read: bool = false, write: bool = false, failed: bool = false, cancelled: bool = false };
pub const Watch = struct {
    fd: std.posix.fd_t,
    read: bool = true,
    write: bool = false,
    context: *anyopaque,
    handle: *const fn (*anyopaque, *Reactor, Ready) void,
    slot: ?usize = null,
};
pub const TimerEvent = enum { fired, cancelled };
pub const Timer = struct {
    due: i96 = 0,
    context: *anyopaque,
    handle: *const fn (*anyopaque, *Reactor, TimerEvent) void,
    index: ?usize = null,
};
pub const Command = struct {
    next: ?*Command = null,
    reactor: ?*Reactor = null,
    queued: bool = false,
    context: *anyopaque,
    run: *const fn (*anyopaque, *Reactor) void,
};
pub const Plan = struct { watches: usize, timers: usize, commands: usize, stack_bytes: usize };

pub const Reactor = struct {
    allocator: A,
    io: std.Io,
    environment: ?environments.Lease,
    thread: ?std.Thread = null,
    id: std.atomic.Value(std.Thread.Id) = .init(0),
    kq: if (use_kqueue) std.posix.fd_t else void = if (use_kqueue) -1 else {},
    epfd: if (use_epoll) std.posix.fd_t else void = if (use_epoll) -1 else {},
    wake_fd: if (use_epoll) std.posix.fd_t else void = if (use_epoll) -1 else {},
    wake_fds: if (use_poll) [2]std.posix.fd_t else void = if (use_poll) undefined else {},
    lock: std.Io.Mutex = .init,
    changed: std.Io.Condition = .init,
    first: ?*Command = null,
    last: ?*Command = null,
    command_limit: usize,
    reserved_commands: usize = 0,
    stopping: bool = false,
    shutdown_sent: bool = false,
    failure: ?anyerror = null,
    slots: []Slot,
    active_slots: []usize,
    active_count: usize = 0,
    // Backend-specific scratch buffers allocated once at create().
    changes: if (use_kqueue) []std.c.Kevent else void = if (use_kqueue) &.{} else {},
    events: if (use_kqueue) []std.c.Kevent else void = if (use_kqueue) &.{} else {},
    ready_flags: if (use_kqueue) []Ready else void = if (use_kqueue) &.{} else {},
    ready_indices: if (use_kqueue) []Token else void = if (use_kqueue) &.{} else {},
    epoll_events: if (use_epoll) []std.os.linux.epoll_event else void = if (use_epoll) &.{} else {},
    epoll_ready: if (use_epoll) []EpollReady else void = if (use_epoll) &.{} else {},
    polls: if (use_poll) []std.c.pollfd else void = if (use_poll) &.{} else {},
    tokens: if (use_poll) []Token else void = if (use_poll) &.{} else {},
    timers: []*Timer,
    timer_count: usize = 0,

    const Slot = struct {
        watch: ?*Watch = null,
        generation: u64 = 0,
        active_pos: usize = 0,
        armed_fd: std.posix.fd_t = -1,
        armed_read: bool = false,
        armed_write: bool = false,
    };
    const Token = struct { slot: usize, generation: u64 };
    const EpollReady = struct { token: Token, ready: Ready };

    pub fn create(environment: *environments.Environment, plan: Plan) !*Reactor {
        if (plan.stack_bytes < std.Thread.SpawnConfig.default_stack_size or plan.commands == 0) return error.InvalidReactorPlan;
        var lease: ?environments.Lease = try environment.retain();
        errdefer environments.Lease.release(&lease);
        const a = lease.?.allocator();
        const r = try a.create(Reactor);
        errdefer a.destroy(r);
        const slots = try a.alloc(Slot, plan.watches);
        errdefer a.free(slots);
        @memset(slots, .{});
        const active_slots = try a.alloc(usize, plan.watches);
        errdefer a.free(active_slots);
        const timers = try a.alloc(*Timer, plan.timers);
        errdefer a.free(timers);

        if (comptime use_kqueue) {
            const max_filters = try std.math.add(usize, try std.math.mul(usize, plan.watches, 2), 1);
            const changes = try a.alloc(std.c.Kevent, max_filters);
            errdefer a.free(changes);
            const events = try a.alloc(std.c.Kevent, max_filters);
            errdefer a.free(events);
            const ready_flags = try a.alloc(Ready, plan.watches);
            errdefer a.free(ready_flags);
            @memset(ready_flags, .{});
            const ready_indices = try a.alloc(Token, plan.watches);
            errdefer a.free(ready_indices);

            const kq = std.c.kqueue();
            if (kq < 0) return error.WakeupSocketFailed;
            errdefer _ = std.c.close(kq);
            const reg = [_]std.c.Kevent{.{
                .ident = user_wake_ident,
                .filter = std.c.EVFILT.USER,
                .flags = std.c.EV.ADD | std.c.EV.CLEAR,
                .fflags = 0,
                .data = 0,
                .udata = std.math.maxInt(usize),
            }};
            var dummy: [1]std.c.Kevent = undefined;
            if (std.c.kevent(kq, &reg, 1, &dummy, 0, null) < 0) return error.WakeupSocketFailed;

            r.* = .{
                .allocator = a,
                .io = lease.?.io(),
                .environment = lease,
                .kq = kq,
                .command_limit = plan.commands,
                .slots = slots,
                .active_slots = active_slots,
                .changes = changes,
                .events = events,
                .ready_flags = ready_flags,
                .ready_indices = ready_indices,
                .timers = timers,
            };
        } else if (comptime use_epoll) {
            const max_events = try std.math.add(usize, plan.watches, 1);
            if (max_events > std.math.maxInt(i32)) return error.InvalidReactorPlan;
            const epoll_events = try a.alloc(std.os.linux.epoll_event, max_events);
            errdefer a.free(epoll_events);
            const epoll_ready = try a.alloc(EpollReady, plan.watches);
            errdefer a.free(epoll_ready);

            const epfd_rc = std.os.linux.epoll_create1(std.os.linux.EPOLL.CLOEXEC);
            if (std.os.linux.errno(epfd_rc) != .SUCCESS) return error.WakeupSocketFailed;
            const epfd: std.posix.fd_t = @intCast(epfd_rc);
            errdefer _ = std.c.close(epfd);

            const wake_rc = std.os.linux.eventfd(0, std.os.linux.EFD.NONBLOCK | std.os.linux.EFD.CLOEXEC);
            if (std.os.linux.errno(wake_rc) != .SUCCESS) return error.WakeupSocketFailed;
            const wake_fd: std.posix.fd_t = @intCast(wake_rc);
            errdefer _ = std.c.close(wake_fd);

            var wake_ev = std.os.linux.epoll_event{
                .events = std.os.linux.EPOLL.IN,
                .data = .{ .u64 = epoll_wake_data },
            };
            if (std.os.linux.errno(std.os.linux.epoll_ctl(epfd, std.os.linux.EPOLL.CTL_ADD, wake_fd, &wake_ev)) != .SUCCESS) {
                return error.WakeupSocketFailed;
            }

            r.* = .{
                .allocator = a,
                .io = lease.?.io(),
                .environment = lease,
                .epfd = epfd,
                .wake_fd = wake_fd,
                .command_limit = plan.commands,
                .slots = slots,
                .active_slots = active_slots,
                .epoll_events = epoll_events,
                .epoll_ready = epoll_ready,
                .timers = timers,
            };
        } else {
            const polls = try a.alloc(std.c.pollfd, try std.math.add(usize, plan.watches, 1));
            errdefer a.free(polls);
            const tokens = try a.alloc(Token, plan.watches);
            errdefer a.free(tokens);
            var fds: [2]std.posix.fd_t = undefined;
            if (std.c.socketpair(std.c.AF.UNIX, std.c.SOCK.STREAM, 0, &fds) != 0) return error.WakeupSocketFailed;
            errdefer {
                _ = std.c.close(fds[0]);
                _ = std.c.close(fds[1]);
            }
            r.* = .{
                .allocator = a,
                .io = lease.?.io(),
                .environment = lease,
                .wake_fds = fds,
                .command_limit = plan.commands,
                .slots = slots,
                .active_slots = active_slots,
                .polls = polls,
                .tokens = tokens,
                .timers = timers,
            };
        }
        errdefer r.deinitBackend();
        r.thread = try std.Thread.spawn(.{}, run, .{r});
        return r;
    }

    pub fn now(self: *Reactor) i96 {
        return std.Io.Clock.awake.now(self.io).nanoseconds;
    }

    fn assertThread(self: *Reactor) void {
        std.debug.assert(self.id.load(.acquire) == std.Thread.getCurrentId());
    }

    pub fn reserve(self: *Reactor, command: *Command) !void {
        self.lock.lockUncancelable(self.io);
        defer self.lock.unlock(self.io);
        if (self.stopping) return error.ReactorClosing;
        if (command.reactor != null) return error.CommandAlreadyReserved;
        if (self.reserved_commands == self.command_limit) return error.CommandCapacityExceeded;
        self.reserved_commands += 1;
        command.reactor = self;
    }

    pub fn release(self: *Reactor, command: *Command) void {
        self.lock.lockUncancelable(self.io);
        defer self.lock.unlock(self.io);
        std.debug.assert(command.reactor == self and !command.queued);
        self.reserved_commands -= 1;
        command.reactor = null;
        if (self.stopping and self.reserved_commands == 0) {
            self.changed.signal(self.io);
            self.wake();
        }
    }

    /// Existing reservations remain valid during shutdown so issued workers can
    /// return Finished. Handle transfers only on success; no queue allocation.
    pub fn post(self: *Reactor, handle: *?*Command) !void {
        const command = handle.* orelse return error.MissingCommand;
        self.lock.lockUncancelable(self.io);
        defer self.lock.unlock(self.io);
        if (command.reactor != self or command.queued) return error.InvalidCommand;
        const was_empty = self.first == null;
        command.queued = true;
        command.next = null;
        if (self.last) |last| last.next = command else self.first = command;
        self.last = command;
        handle.* = null;
        // A nonempty queue already prevents a blocking wait. The same lock
        // covers the loop's readiness check, so the empty transition cannot
        // race past it without leaving either work or a pending wake event.
        if (was_empty) {
            self.changed.signal(self.io);
            self.wake();
        }
    }

    fn wake(self: *Reactor) void {
        if (self.id.load(.acquire) == std.Thread.getCurrentId()) return;
        if (comptime use_kqueue) {
            const trigger = [_]std.c.Kevent{.{
                .ident = user_wake_ident,
                .filter = std.c.EVFILT.USER,
                .flags = 0,
                .fflags = std.c.NOTE.TRIGGER,
                .data = 0,
                .udata = std.math.maxInt(usize),
            }};
            var dummy: [1]std.c.Kevent = undefined;
            while (true) {
                const rc = std.c.kevent(self.kq, &trigger, 1, &dummy, 0, null);
                if (rc >= 0) return;
                if (std.posix.errno(rc) == .INTR) continue;
                @panic("reactor wakeup lifetime violation");
            }
        } else if (comptime use_epoll) {
            const one: u64 = 1;
            const bytes = std.mem.asBytes(&one);
            while (true) {
                const rc = std.os.linux.write(self.wake_fd, bytes.ptr, bytes.len);
                switch (std.os.linux.errno(rc)) {
                    .SUCCESS => return,
                    .INTR => continue,
                    .AGAIN => return, // Counter already saturated; wakeup pending.
                    else => @panic("reactor wakeup lifetime violation"),
                }
            }
        } else {
            while (true) {
                const sent = std.c.send(self.wake_fds[1], "w", 1, std.c.MSG.DONTWAIT | std.c.MSG.NOSIGNAL);
                if (sent == 1) return;
                switch (std.posix.errno(sent)) {
                    .INTR => continue,
                    .AGAIN => return, // Existing unread wake bytes already signal readiness.
                    else => @panic("reactor wakeup lifetime violation"),
                }
            }
        }
    }

    /// Steal the entire queued FIFO list in one lock acquisition so bursts drain
    /// without repeated mutex locks or intermediate readiness syscalls.
    fn popAll(self: *Reactor) ?*Command {
        self.lock.lockUncancelable(self.io);
        defer self.lock.unlock(self.io);
        const head = self.first orelse return null;
        self.first = null;
        self.last = null;
        return head;
    }

    pub fn watch(self: *Reactor, registration: *Watch) !void {
        self.assertThread();
        if (self.isStopping()) return error.ReactorClosing;
        if (registration.slot != null) return error.WatchAlreadyRegistered;
        for (self.slots, 0..) |*slot, i| if (slot.watch == null) {
            slot.generation = try std.math.add(u64, slot.generation, 1);
            slot.watch = registration;
            slot.active_pos = self.active_count;
            slot.armed_fd = registration.fd;
            slot.armed_read = false;
            slot.armed_write = false;
            self.active_slots[self.active_count] = i;
            self.active_count += 1;
            registration.slot = i;
            return;
        };
        return error.WatchCapacityExceeded;
    }

    pub fn unwatch(self: *Reactor, registration: *Watch) void {
        self.assertThread();
        const i = registration.slot orelse return;
        const slot = &self.slots[i];
        std.debug.assert(slot.watch == registration);
        if (comptime use_kqueue) {
            // Disarm immediately while registration.fd is still open so closing
            // or reusing the fd before the next kevent() never delivers stale events.
            var del: [2]std.c.Kevent = undefined;
            var n: usize = 0;
            if (slot.armed_read) {
                del[n] = .{ .ident = @intCast(slot.armed_fd), .filter = std.c.EVFILT.READ, .flags = std.c.EV.DELETE, .fflags = 0, .data = 0, .udata = 0 };
                n += 1;
                slot.armed_read = false;
            }
            if (slot.armed_write) {
                del[n] = .{ .ident = @intCast(slot.armed_fd), .filter = std.c.EVFILT.WRITE, .flags = std.c.EV.DELETE, .fflags = 0, .data = 0, .udata = 0 };
                n += 1;
                slot.armed_write = false;
            }
            if (n != 0) {
                var dummy: [1]std.c.Kevent = undefined;
                _ = std.c.kevent(self.kq, &del, @intCast(n), &dummy, 0, null);
            }
        } else if (comptime use_epoll) {
            // Disarm immediately while registration.fd is still open so closing
            // or reusing the fd before the next epoll_wait() never delivers stale events.
            if (slot.armed_read or slot.armed_write) {
                _ = std.os.linux.epoll_ctl(self.epfd, std.os.linux.EPOLL.CTL_DEL, slot.armed_fd, null);
                slot.armed_read = false;
                slot.armed_write = false;
            }
        }
        const pos = slot.active_pos;
        self.active_count -= 1;
        if (pos != self.active_count) {
            const moved = self.active_slots[self.active_count];
            self.active_slots[pos] = moved;
            self.slots[moved].active_pos = pos;
        }
        slot.watch = null;
        slot.armed_fd = -1;
        registration.slot = null;
    }

    pub fn arm(self: *Reactor, timer: *Timer, due: i96) !void {
        self.assertThread();
        if (self.isStopping()) return error.ReactorClosing;
        if (timer.index) |i| {
            timer.due = due;
            self.fix(i);
            return;
        }
        if (self.timer_count == self.timers.len) return error.TimerCapacityExceeded;
        timer.due = due;
        timer.index = self.timer_count;
        self.timers[self.timer_count] = timer;
        self.timer_count += 1;
        self.up(timer.index.?);
    }

    fn swap(self: *Reactor, a: usize, b: usize) void {
        std.mem.swap(*Timer, &self.timers[a], &self.timers[b]);
        self.timers[a].index = a;
        self.timers[b].index = b;
    }

    fn up(self: *Reactor, initial: usize) void {
        var i = initial;
        while (i != 0) {
            const parent = (i - 1) / 2;
            if (self.timers[parent].due <= self.timers[i].due) break;
            self.swap(i, parent);
            i = parent;
        }
    }

    fn fix(self: *Reactor, initial: usize) void {
        if (initial != 0 and self.timers[initial].due < self.timers[(initial - 1) / 2].due) {
            self.up(initial);
            return;
        }
        var i = initial;
        while (i < self.timer_count / 2) {
            var child = 2 * i + 1;
            if (child + 1 < self.timer_count and self.timers[child + 1].due < self.timers[child].due) child += 1;
            if (self.timers[i].due <= self.timers[child].due) break;
            self.swap(i, child);
            i = child;
        }
    }

    pub fn cancel(self: *Reactor, timer: *Timer) void {
        self.assertThread();
        const i = timer.index orelse return;
        self.timer_count -= 1;
        timer.index = null;
        if (i != self.timer_count) {
            self.timers[i] = self.timers[self.timer_count];
            self.timers[i].index = i;
            self.fix(i);
        }
    }

    fn isStopping(self: *Reactor) bool {
        self.lock.lockUncancelable(self.io);
        defer self.lock.unlock(self.io);
        return self.stopping;
    }

    pub fn stop(self: *Reactor) void {
        self.lock.lockUncancelable(self.io);
        defer self.lock.unlock(self.io);
        self.stopping = true;
        self.changed.broadcast(self.io);
        self.wake();
    }

    fn shutdown(self: *Reactor) void {
        if (self.shutdown_sent) return;
        self.shutdown_sent = true;
        for (self.slots) |*slot| if (slot.watch) |registration| {
            const context = registration.context;
            const callback = registration.handle;
            callback(context, self, .{ .cancelled = true });
            std.debug.assert(slot.watch == null);
        };
        while (self.timer_count != 0) {
            const timer = self.timers[0];
            self.cancel(timer);
            timer.handle(timer.context, self, .cancelled);
        }
    }

    fn drainCommands(self: *Reactor) usize {
        var cursor = self.popAll();
        var drained: usize = 0;
        while (cursor) |command| {
            cursor = command.next;
            self.lock.lockUncancelable(self.io);
            command.next = null;
            command.queued = false;
            self.lock.unlock(self.io);
            const callback = command.run;
            const ctx = command.context;
            callback(ctx, self);
            drained += 1;
        }
        return drained;
    }

    fn drainTimers(self: *Reactor) void {
        if (self.timer_count == 0) return;
        const current = self.now();
        while (self.timer_count != 0 and self.timers[0].due <= current) {
            const timer = self.timers[0];
            self.cancel(timer);
            timer.handle(timer.context, self, .fired);
        }
    }

    fn run(self: *Reactor) void {
        self.id.store(std.Thread.getCurrentId(), .release);
        self.loop() catch |err| {
            self.failure = err;
            self.stop();
            self.shutdown();
            // On a readiness-driver fault, admitted worker completions still
            // drain by condition notification before the environment is freed.
            while (true) {
                if (self.drainCommands() != 0) continue;
                self.lock.lockUncancelable(self.io);
                if (self.reserved_commands == 0) {
                    self.lock.unlock(self.io);
                    break;
                }
                if (self.first == null) self.changed.waitUncancelable(self.io, &self.lock);
                self.lock.unlock(self.io);
            }
        };
    }

    fn loop(self: *Reactor) !void {
        // Library-backed socket writes must report EPIPE, never terminate the
        // embedding process. This dedicated IO thread owns its signal mask;
        // neither the host's dispositions nor its other threads are changed.
        var blocked = std.posix.sigemptyset();
        std.posix.sigaddset(&blocked, .PIPE);
        var previous: std.posix.sigset_t = undefined;
        if (std.c.pthread_sigmask(@intCast(std.posix.SIG.BLOCK), &blocked, &previous) != 0) return error.SignalMaskFailed;
        // Keep SIGPIPE blocked through exit; a pending thread-directed signal
        // must not become deliverable while tearing down this IO thread.
        while (true) {
            if (self.isStopping()) self.shutdown();
            _ = self.drainCommands();
            self.drainTimers();

            self.lock.lockUncancelable(self.io);
            const ready_commands = self.first != null;
            const stopping_now = self.stopping;
            const done = self.shutdown_sent and self.reserved_commands == 0 and !ready_commands;
            self.lock.unlock(self.io);
            if (done) return;
            if (stopping_now and !self.shutdown_sent) continue;

            if (comptime use_kqueue) {
                try self.waitKqueue(ready_commands);
            } else if (comptime use_epoll) {
                try self.waitEpoll(ready_commands);
            } else {
                try self.waitPoll(ready_commands);
            }
        }
    }

    fn epollMask(read: bool, write: bool) u32 {
        var mask: u32 = 0;
        // EPOLLRDHUP signals peer write-half shutdown (read-side EOF), so arm it only
        // on read watches. Fatal write/socket errors (EPOLLERR, EPOLLHUP) are always
        // delivered by epoll_wait without subscribing to EPOLLRDHUP.
        if (read) mask |= std.os.linux.EPOLL.IN | std.os.linux.EPOLL.RDHUP;
        if (write) mask |= std.os.linux.EPOLL.OUT;
        return mask;
    }

    fn fdHasUnreadBytes(fd: std.posix.fd_t) bool {
        var avail: c_int = 0;
        if (comptime builtin.os.tag == .linux) {
            const rc = std.os.linux.ioctl(fd, std.os.linux.T.FIONREAD, @intFromPtr(&avail));
            return std.os.linux.errno(rc) == .SUCCESS and avail > 0;
        } else if (comptime use_kqueue) {
            // Darwin/BSD FIONREAD = _IOR('f', 127, int) = 0x4004667f.
            return std.c.ioctl(fd, 0x4004667f, &avail) == 0 and avail > 0;
        } else {
            return false;
        }
    }

    fn waitEpoll(self: *Reactor, ready_commands: bool) !void {
        var ready_count: usize = 0;
        for (self.active_slots[0..self.active_count]) |slot_idx| {
            const slot = &self.slots[slot_idx];
            const reg = slot.watch orelse continue;
            const was_armed = slot.armed_read or slot.armed_write;
            const want_armed = reg.read or reg.write;
            if (was_armed and (!want_armed or reg.fd != slot.armed_fd)) {
                _ = std.os.linux.epoll_ctl(self.epfd, std.os.linux.EPOLL.CTL_DEL, slot.armed_fd, null);
                slot.armed_read = false;
                slot.armed_write = false;
            }
            const is_armed = slot.armed_read or slot.armed_write;
            if (want_armed and (!is_armed or reg.read != slot.armed_read or reg.write != slot.armed_write)) {
                var ev = std.os.linux.epoll_event{
                    .events = epollMask(reg.read, reg.write),
                    .data = .{ .u64 = @intCast(slot_idx) },
                };
                const op: u32 = if (is_armed) std.os.linux.EPOLL.CTL_MOD else std.os.linux.EPOLL.CTL_ADD;
                const rc = std.os.linux.epoll_ctl(self.epfd, op, reg.fd, &ev);
                switch (std.os.linux.errno(rc)) {
                    .SUCCESS => {
                        slot.armed_fd = reg.fd;
                        slot.armed_read = reg.read;
                        slot.armed_write = reg.write;
                    },
                    .NOMEM, .NOSPC => return error.ReadinessFailed,
                    else => {
                        if (is_armed) {
                            _ = std.os.linux.epoll_ctl(self.epfd, std.os.linux.EPOLL.CTL_DEL, slot.armed_fd, null);
                            slot.armed_read = false;
                            slot.armed_write = false;
                        }
                        if (ready_count < self.epoll_ready.len) {
                            self.epoll_ready[ready_count] = .{
                                .token = .{ .slot = slot_idx, .generation = slot.generation },
                                .ready = .{ .failed = true },
                            };
                            ready_count += 1;
                        }
                    },
                }
            }
        }

        var timeout_ms: i32 = -1;
        if (ready_commands or ready_count != 0) {
            timeout_ms = 0;
        } else if (self.timer_count != 0) {
            const remaining = self.timers[0].due -| self.now();
            if (remaining <= 0) {
                timeout_ms = 0;
            } else {
                const ms = @divFloor(remaining +| (std.time.ns_per_ms - 1), std.time.ns_per_ms);
                timeout_ms = @intCast(@min(@as(i96, std.math.maxInt(i32)), ms));
            }
        }

        const rc = std.os.linux.epoll_wait(self.epfd, self.epoll_events.ptr, @intCast(self.epoll_events.len), timeout_ms);
        switch (std.os.linux.errno(rc)) {
            .SUCCESS => {
                const count: usize = @intCast(rc);
                for (self.epoll_events[0..count]) |ev| {
                    if (ev.data.u64 == epoll_wake_data) {
                        var counter: u64 = 0;
                        const bytes = std.mem.asBytes(&counter);
                        while (true) {
                            const rrc = std.os.linux.read(self.wake_fd, bytes.ptr, bytes.len);
                            switch (std.os.linux.errno(rrc)) {
                                .SUCCESS, .AGAIN => break,
                                .INTR => continue,
                                else => return error.ReadinessFailed,
                            }
                        }
                        continue;
                    }
                    if (ev.data.u64 >= self.slots.len) continue;
                    const slot_idx: usize = @intCast(ev.data.u64);
                    const slot = &self.slots[slot_idx];
                    if (slot.watch == null) continue;
                    const is_read = (ev.events & std.os.linux.EPOLL.IN) != 0;
                    const is_write = (ev.events & std.os.linux.EPOLL.OUT) != 0;
                    var is_failed = (ev.events & std.os.linux.EPOLL.ERR) != 0;
                    if (!is_failed and (ev.events & (std.os.linux.EPOLL.HUP | std.os.linux.EPOLL.RDHUP)) != 0) {
                        // Mirror kqueue's `EV.EOF and ev.data == 0` invariant: Linux sets
                        // `EPOLLHUP` on peer `close()` (including AF_UNIX sockets) even while
                        // unread bytes remain queued; let readers drain before signaling failure.
                        if (!is_read or !fdHasUnreadBytes(slot.armed_fd)) is_failed = true;
                    }
                    if ((is_read or is_write or is_failed) and ready_count < self.epoll_ready.len) {
                        self.epoll_ready[ready_count] = .{
                            .token = .{ .slot = slot_idx, .generation = slot.generation },
                            .ready = .{ .read = is_read, .write = is_write, .failed = is_failed },
                        };
                        ready_count += 1;
                    }
                }
            },
            .INTR => if (ready_count == 0) return,
            else => return error.ReadinessFailed,
        }

        for (self.epoll_ready[0..ready_count]) |item| {
            const slot = &self.slots[item.token.slot];
            if (slot.generation != item.token.generation) continue;
            const registration = slot.watch orelse continue;
            const context = registration.context;
            const callback = registration.handle;
            callback(context, self, item.ready);
        }
    }

    fn waitKqueue(self: *Reactor, ready_commands: bool) !void {
        var nchanges: usize = 0;
        for (self.active_slots[0..self.active_count]) |slot_idx| {
            const slot = &self.slots[slot_idx];
            const reg = slot.watch orelse continue;
            if (reg.read != slot.armed_read) {
                self.changes[nchanges] = .{
                    .ident = @intCast(reg.fd),
                    .filter = std.c.EVFILT.READ,
                    .flags = if (reg.read) (std.c.EV.ADD | std.c.EV.ENABLE) else std.c.EV.DELETE,
                    .fflags = 0,
                    .data = 0,
                    .udata = slot_idx,
                };
                nchanges += 1;
                slot.armed_read = reg.read;
            }
            if (reg.write != slot.armed_write) {
                self.changes[nchanges] = .{
                    .ident = @intCast(reg.fd),
                    .filter = std.c.EVFILT.WRITE,
                    .flags = if (reg.write) (std.c.EV.ADD | std.c.EV.ENABLE) else std.c.EV.DELETE,
                    .fflags = 0,
                    .data = 0,
                    .udata = slot_idx,
                };
                nchanges += 1;
                slot.armed_write = reg.write;
            }
        }

        var ts: std.c.timespec = undefined;
        var timeout_ptr: ?*const std.c.timespec = null;
        if (ready_commands) {
            ts = .{ .sec = 0, .nsec = 0 };
            timeout_ptr = &ts;
        } else if (self.timer_count != 0) {
            const remaining = self.timers[0].due -| self.now();
            if (remaining <= 0) {
                ts = .{ .sec = 0, .nsec = 0 };
            } else {
                const ns: u64 = @intCast(@min(remaining, std.math.maxInt(i64)));
                ts = .{ .sec = @intCast(ns / std.time.ns_per_s), .nsec = @intCast(ns % std.time.ns_per_s) };
            }
            timeout_ptr = &ts;
        }

        const rc = std.c.kevent(self.kq, self.changes.ptr, @intCast(nchanges), self.events.ptr, @intCast(self.events.len), timeout_ptr);
        if (rc < 0) {
            if (std.posix.errno(rc) == .INTR) return;
            return error.ReadinessFailed;
        }
        const count: usize = @intCast(rc);
        var ready_count: usize = 0;
        for (self.events[0..count]) |ev| {
            if (ev.filter == std.c.EVFILT.USER or ev.udata >= self.slots.len) continue;
            const slot_idx = ev.udata;
            const slot = &self.slots[slot_idx];
            const reg = slot.watch orelse continue;
            if (ev.flags & std.c.EV.ERROR != 0) {
                // Ignore harmless ENOENT returned for an already-deleted filter,
                // or EBADF returned when deleting a filter for an already-closed fd.
                const is_delete_err = (ev.filter == std.c.EVFILT.READ and !reg.read) or
                    (ev.filter == std.c.EVFILT.WRITE and !reg.write);
                if (ev.data == @intFromEnum(std.posix.E.NOENT) or (ev.data == @intFromEnum(std.posix.E.BADF) and is_delete_err)) {
                    if (ev.filter == std.c.EVFILT.READ) slot.armed_read = false;
                    if (ev.filter == std.c.EVFILT.WRITE) slot.armed_write = false;
                    continue;
                }
                // Filter ADD/ENABLE failed (including EBADF on an active watch): disarm tracking
                // and deliver `.failed` so callers never hang on an invalid fd.
                if (ev.filter == std.c.EVFILT.READ) slot.armed_read = false;
                if (ev.filter == std.c.EVFILT.WRITE) slot.armed_write = false;
            }
            const flags = &self.ready_flags[slot_idx];
            const first = !flags.read and !flags.write and !flags.failed;
            if (ev.flags & std.c.EV.ERROR != 0) {
                flags.failed = true;
            } else if (ev.filter == std.c.EVFILT.READ) {
                flags.read = true;
                if (ev.flags & std.c.EV.EOF != 0 and ev.data == 0) flags.failed = true;
            } else if (ev.filter == std.c.EVFILT.WRITE) {
                flags.write = true;
                if (ev.flags & std.c.EV.EOF != 0 and (!reg.read or !fdHasUnreadBytes(slot.armed_fd))) flags.failed = true;
            }
            if (first and (flags.read or flags.write or flags.failed)) {
                self.ready_indices[ready_count] = .{ .slot = slot_idx, .generation = slot.generation };
                ready_count += 1;
            }
        }
        for (self.ready_indices[0..ready_count]) |token| {
            const ready = self.ready_flags[token.slot];
            self.ready_flags[token.slot] = .{};
            const slot = &self.slots[token.slot];
            if (slot.generation != token.generation) continue;
            const registration = slot.watch orelse continue;
            const context = registration.context;
            const callback = registration.handle;
            callback(context, self, ready);
        }
    }

    fn waitPoll(self: *Reactor, ready_commands: bool) !void {
        var count: usize = 1;
        self.polls[0] = .{ .fd = self.wake_fds[0], .events = std.c.POLL.IN, .revents = 0 };
        for (self.active_slots[0..self.active_count]) |slot_idx| {
            const slot = self.slots[slot_idx];
            const registration = slot.watch orelse continue;
            if (!registration.read and !registration.write) continue;
            self.polls[count] = .{
                .fd = registration.fd,
                .events = @as(i16, if (registration.read) std.c.POLL.IN else 0) | @as(i16, if (registration.write) std.c.POLL.OUT else 0),
                .revents = 0,
            };
            self.tokens[count - 1] = .{ .slot = slot_idx, .generation = slot.generation };
            count += 1;
        }
        var timeout: c_int = -1;
        if (ready_commands) timeout = 0 else if (self.timer_count != 0) {
            const remaining = self.timers[0].due -| self.now();
            timeout = @intCast(@min(std.math.maxInt(c_int), @max(0, @divFloor(remaining +| (std.time.ns_per_ms - 1), std.time.ns_per_ms))));
        }
        const rc = std.c.poll(self.polls.ptr, @intCast(count), timeout);
        if (rc < 0) {
            if (std.posix.errno(rc) == .INTR) return;
            return error.ReadinessFailed;
        }
        if (self.polls[0].revents != 0) {
            var buffer: [256]u8 = undefined;
            while (std.c.recv(self.wake_fds[0], &buffer, buffer.len, std.c.MSG.DONTWAIT) > 0) {}
        }
        for (self.polls[1..count], self.tokens[0 .. count - 1]) |event, token| {
            if (event.revents == 0) continue;
            const slot = &self.slots[token.slot];
            if (slot.generation != token.generation) continue;
            const registration = slot.watch orelse continue;
            const context = registration.context;
            const callback = registration.handle;
            const is_read = event.revents & std.c.POLL.IN != 0;
            const is_write = event.revents & std.c.POLL.OUT != 0;
            var is_failed = event.revents & (std.c.POLL.ERR | std.c.POLL.NVAL) != 0;
            if (!is_failed and (event.revents & std.c.POLL.HUP) != 0) {
                if (!is_read or !fdHasUnreadBytes(registration.fd)) is_failed = true;
            }
            callback(context, self, .{
                .read = is_read,
                .write = is_write,
                .failed = is_failed,
            });
        }
    }

    fn deinitBackend(self: *Reactor) void {
        const a = self.allocator;
        if (comptime use_kqueue) {
            _ = std.c.close(self.kq);
            a.free(self.changes);
            a.free(self.events);
            a.free(self.ready_flags);
            a.free(self.ready_indices);
        } else if (comptime use_epoll) {
            _ = std.c.close(self.epfd);
            _ = std.c.close(self.wake_fd);
            a.free(self.epoll_events);
            a.free(self.epoll_ready);
        } else {
            _ = std.c.close(self.wake_fds[0]);
            _ = std.c.close(self.wake_fds[1]);
            a.free(self.polls);
            a.free(self.tokens);
        }
    }

    pub fn destroy(self: *Reactor) void {
        std.debug.assert(self.id.load(.acquire) != std.Thread.getCurrentId());
        self.stop();
        if (self.thread) |thread| thread.join();
        const a = self.allocator;
        var lease = self.environment;
        self.deinitBackend();
        a.free(self.slots);
        a.free(self.active_slots);
        a.free(self.timers);
        a.destroy(self);
        environments.Lease.release(&lease);
    }
};
