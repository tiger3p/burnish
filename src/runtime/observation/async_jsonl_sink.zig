//! Shared Non-Blocking Ring-Buffered JSONL Sink (`ZS-315`).
//!
//! Unifies `AuditLog`, `ObsLog`, and `http_gateway` `AccessLog`:
//! - Lazy 256 KiB ring + background writer thread: when initialized with
//!   `file_path == null`, allocates 0 ring bytes and spawns 0 OS threads until
//!   either a file path is configured via `reopen` or a fallback record arrives.
//! - Never blocks callers on disk I/O; slices strictly on `'\n'` boundaries
//!   (`<= 32 KiB` drain chunks) and counts ring saturation explicitly via
//!   `dropped_records`.
//! - Two-phase `lockReopen` -> `prepareReopenLocked` -> `commitReopenLocked`
//!   enforces `0o600` (`O_APPEND | O_CLOEXEC`) and preserves the active fd on
//!   open error.
const std = @import("std");
const A = std.mem.Allocator;

pub const ring_capacity: usize = 256 * 1024;
pub const drain_chunk_bytes: usize = 32 * 1024;
pub const default_recent_capacity: usize = 128 * 1024;

pub const Fallback = enum {
    none,
    stderr,
    std_log_audit,
};

pub const Stats = struct {
    dropped_records: u64,
    write_errors: u64,
};

pub const PreparedFile = struct {
    fd: std.posix.fd_t = -1,

    pub fn discard(self: *PreparedFile) void {
        if (self.fd >= 0) {
            _ = std.c.close(self.fd);
            self.fd = -1;
        }
    }
};

fn openLogFd(a: A, path: []const u8) error{ InvalidLogPath, LogOpenFailed, OutOfMemory }!std.posix.fd_t {
    if (path.len == 0 or std.mem.indexOfScalar(u8, path, 0) != null) return error.InvalidLogPath;
    const path_z = try a.dupeSentinel(u8, path, 0);
    defer a.free(path_z);
    const flags: std.posix.O = .{
        .ACCMODE = .WRONLY,
        .CREAT = true,
        .APPEND = true,
        .CLOEXEC = true,
    };
    var fd: std.posix.fd_t = -1;
    while (true) {
        const rc = std.c.open(path_z.ptr, flags, @as(std.c.mode_t, 0o600));
        if (rc >= 0) {
            fd = @intCast(rc);
            break;
        }
        if (std.posix.errno(rc) == .INTR) continue;
        return error.LogOpenFailed;
    }
    while (true) {
        const crc = std.c.fchmod(fd, @as(std.c.mode_t, 0o600));
        if (crc == 0 or std.posix.errno(crc) != .INTR) break;
    }
    return fd;
}

const Inner = struct {
    allocator: A,
    io: std.Io,
    fallback: Fallback,

    ring_lock: std.Io.Mutex = .init,
    ring_cond: std.Io.Condition = .init,
    flush_cond: std.Io.Condition = .init,
    ring: ?[]u8 = null,
    head: usize = 0,
    len: usize = 0,
    queued_seq: u64 = 0,
    written_seq: u64 = 0,
    stopping: bool = false,
    writer_thread: ?std.Thread = null,

    /// Optional fixed-size in-memory ring of recent `\n`-delimited lines for
    /// admin log inspection (`GET /v1/admin/logs/{audit,slow}`). Guarded by
    /// `ring_lock`, lazily allocated on first retained line when `recent_cap > 0`.
    recent_cap: usize = 0,
    recent_buf: ?[]u8 = null,
    recent_head: usize = 0,
    recent_len: usize = 0,

    io_lock: std.Io.Mutex = .init,
    reopen_lock: std.Io.Mutex = .init,
    fd: std.posix.fd_t = -1,
    has_file: std.atomic.Value(bool) = .init(false),

    dropped_records: std.atomic.Value(u64) = .init(0),
    write_errors: std.atomic.Value(u64) = .init(0),

    /// Must be called with `ring_lock` held. Ensures both `ring` and
    /// `writer_thread` are live before enqueuing or committing a file fd.
    fn ensureStartedLocked(self: *Inner) !void {
        if (self.stopping) return error.SinkStopped;
        if (self.ring == null) {
            self.ring = try self.allocator.alloc(u8, ring_capacity);
        }
        if (self.writer_thread == null) {
            self.writer_thread = try std.Thread.spawn(.{}, writerLoop, .{self});
        }
    }

    /// Must be called with `ring_lock` held. Appends a complete `\n`-terminated
    /// line into the fixed in-memory recent buffer, evicting oldest complete
    /// lines as needed so `recent_buf` always begins on a line boundary.
    fn appendRecentLocked(self: *Inner, bytes: []const u8) void {
        if (self.recent_cap == 0 or bytes.len == 0 or bytes.len > self.recent_cap) return;
        const rbuf = self.recent_buf orelse blk: {
            const alloced = self.allocator.alloc(u8, self.recent_cap) catch return;
            self.recent_buf = alloced;
            break :blk alloced;
        };
        while (self.recent_cap - self.recent_len < bytes.len and self.recent_len > 0) {
            // Evict one full `\n`-terminated line from `recent_head`.
            var adv: usize = 0;
            while (adv < self.recent_len) {
                const b = rbuf[(self.recent_head + adv) % self.recent_cap];
                adv += 1;
                if (b == '\n') break;
            }
            self.recent_head = (self.recent_head + adv) % self.recent_cap;
            self.recent_len -= adv;
        }
        if (self.recent_cap - self.recent_len < bytes.len) return;
        const tail = (self.recent_head + self.recent_len) % self.recent_cap;
        const first = @min(bytes.len, self.recent_cap - tail);
        @memcpy(rbuf[tail .. tail + first], bytes[0..first]);
        if (first < bytes.len) {
            @memcpy(rbuf[0 .. bytes.len - first], bytes[first..]);
        }
        self.recent_len += bytes.len;
    }

    fn writerLoop(self: *Inner) void {
        var chunk: [drain_chunk_bytes]u8 = undefined;
        while (true) {
            self.ring_lock.lockUncancelable(self.io);
            while (self.len == 0 and !self.stopping) {
                self.ring_cond.waitUncancelable(self.io, &self.ring_lock);
            }
            if (self.len == 0 and self.stopping) {
                self.ring_lock.unlock(self.io);
                break;
            }
            const ring = self.ring.?;
            const raw_take = @min(self.len, chunk.len);
            const first = @min(raw_take, ring_capacity - self.head);
            @memcpy(chunk[0..first], ring[self.head .. self.head + first]);
            if (first < raw_take) {
                @memcpy(chunk[first..raw_take], ring[0 .. raw_take - first]);
            }
            // Every enqueued record is `<= drain_chunk_bytes` and ends with `'\n'`.
            const take: usize = if (raw_take == self.len)
                raw_take
            else
                (std.mem.lastIndexOfScalar(u8, chunk[0..raw_take], '\n') orelse unreachable) + 1;
            self.head = (self.head + take) % ring_capacity;
            self.len -= take;
            self.ring_lock.unlock(self.io);

            self.writeChunk(chunk[0..take]);

            self.ring_lock.lockUncancelable(self.io);
            self.written_seq += take;
            self.flush_cond.broadcast(self.io);
            self.ring_lock.unlock(self.io);
        }
    }

    fn writeChunk(self: *Inner, data: []const u8) void {
        self.io_lock.lockUncancelable(self.io);
        defer self.io_lock.unlock(self.io);
        if (self.fd >= 0) {
            self.writeAllFd(self.fd, data);
            return;
        }
        switch (self.fallback) {
            .none => {},
            .stderr => self.writeAllFd(std.posix.STDERR_FILENO, data),
            .std_log_audit => {
                var it = std.mem.splitScalar(u8, data, '\n');
                while (it.next()) |line| {
                    if (line.len != 0) std.log.info("AUDIT {s}", .{line});
                }
            },
        }
    }

    fn writeAllFd(self: *Inner, fd: std.posix.fd_t, data: []const u8) void {
        var written: usize = 0;
        while (written < data.len) {
            const n = std.c.write(fd, data[written..].ptr, data.len - written);
            if (n > 0) {
                written += @intCast(n);
                continue;
            }
            if (n < 0 and std.posix.errno(n) == .INTR) continue;
            _ = self.write_errors.fetchAdd(1, .monotonic);
            break;
        }
    }
};

pub const AsyncJsonlSink = struct {
    /// Heap-stable context so moving `AsyncJsonlSink` by value never invalidates
    /// the background writer thread's pointer.
    inner: *Inner,

    pub fn init(a: A, io: std.Io, file_path: ?[]const u8, fallback: Fallback) !AsyncJsonlSink {
        return initWithRecent(a, io, file_path, fallback, 0);
    }

    pub fn initWithRecent(a: A, io: std.Io, file_path: ?[]const u8, fallback: Fallback, recent_cap: usize) !AsyncJsonlSink {
        var fd: std.posix.fd_t = -1;
        if (file_path) |path| {
            fd = try openLogFd(a, path);
        }
        errdefer if (fd >= 0) {
            _ = std.c.close(fd);
        };

        const inner = try a.create(Inner);
        errdefer a.destroy(inner);
        inner.* = .{
            .allocator = a,
            .io = io,
            .fallback = fallback,
            .fd = fd,
            .has_file = .init(fd >= 0),
            .recent_cap = recent_cap,
        };
        if (fd >= 0) {
            errdefer {
                if (inner.ring) |r| a.free(r);
            }
            inner.ring = try a.alloc(u8, ring_capacity);
            inner.writer_thread = try std.Thread.spawn(.{}, Inner.writerLoop, .{inner});
        }
        return .{ .inner = inner };
    }

    pub fn deinit(self: *AsyncJsonlSink) void {
        const inner = self.inner;
        inner.ring_lock.lockUncancelable(inner.io);
        inner.stopping = true;
        inner.ring_cond.broadcast(inner.io);
        const th = inner.writer_thread;
        inner.writer_thread = null;
        inner.ring_lock.unlock(inner.io);

        if (th) |t| t.join();
        if (inner.fd >= 0) {
            _ = std.c.close(inner.fd);
            inner.fd = -1;
        }
        const a = inner.allocator;
        if (inner.ring) |r| {
            a.free(r);
            inner.ring = null;
        }
        if (inner.recent_buf) |rb| {
            a.free(rb);
            inner.recent_buf = null;
        }
        a.destroy(inner);
        self.* = undefined;
    }

    pub fn isWriterRunning(self: *const AsyncJsonlSink) bool {
        const inner = self.inner;
        inner.ring_lock.lockUncancelable(inner.io);
        defer inner.ring_lock.unlock(inner.io);
        return inner.writer_thread != null;
    }

    pub inline fn hasFileSink(self: *const AsyncJsonlSink) bool {
        return self.inner.has_file.load(.acquire);
    }

    pub fn stats(self: *const AsyncJsonlSink) Stats {
        return .{
            .dropped_records = self.inner.dropped_records.load(.acquire),
            .write_errors = self.inner.write_errors.load(.acquire),
        };
    }

    pub fn noteWriteError(self: *const AsyncJsonlSink) void {
        _ = self.inner.write_errors.fetchAdd(1, .monotonic);
    }

    pub fn noteDroppedRecord(self: *const AsyncJsonlSink) void {
        _ = self.inner.dropped_records.fetchAdd(1, .monotonic);
    }

    pub fn enqueueLine(self: *const AsyncJsonlSink, bytes: []const u8) bool {
        return self.enqueueLineEx(bytes, true);
    }

    pub fn enqueueLineEx(self: *const AsyncJsonlSink, bytes: []const u8, retain_recent: bool) bool {
        const inner = self.inner;
        if (bytes.len == 0 or bytes.len > drain_chunk_bytes or bytes[bytes.len - 1] != '\n') {
            _ = inner.dropped_records.fetchAdd(1, .monotonic);
            return false;
        }
        inner.ring_lock.lockUncancelable(inner.io);
        if (inner.stopping) {
            inner.ring_lock.unlock(inner.io);
            _ = inner.dropped_records.fetchAdd(1, .monotonic);
            return false;
        }
        if (retain_recent and inner.recent_cap > 0) {
            inner.appendRecentLocked(bytes);
        }
        if (inner.ring == null or inner.writer_thread == null) {
            if (!inner.has_file.load(.acquire) and inner.fallback == .none) {
                inner.ring_lock.unlock(inner.io);
                return false;
            }
            inner.ensureStartedLocked() catch {
                inner.ring_lock.unlock(inner.io);
                _ = inner.dropped_records.fetchAdd(1, .monotonic);
                return false;
            };
        }
        if ((ring_capacity - inner.len) < bytes.len) {
            inner.ring_lock.unlock(inner.io);
            _ = inner.dropped_records.fetchAdd(1, .monotonic);
            return false;
        }
        const ring = inner.ring.?;
        const tail = (inner.head + inner.len) % ring_capacity;
        const first = @min(bytes.len, ring_capacity - tail);
        @memcpy(ring[tail .. tail + first], bytes[0..first]);
        if (first < bytes.len) {
            @memcpy(ring[0 .. bytes.len - first], bytes[first..]);
        }
        inner.len += bytes.len;
        inner.queued_seq += bytes.len;
        inner.ring_cond.signal(inner.io);
        inner.ring_lock.unlock(inner.io);
        return true;
    }

    /// Snapshot up to `max_lines` most recent JSON lines (newest-first, `\n` stripped).
    /// Performs zero allocations while holding `ring_lock`.
    pub fn copyRecentLines(self: *const AsyncJsonlSink, a: A, max_lines: usize) ![][]u8 {
        const inner = self.inner;
        if (inner.recent_cap == 0 or max_lines == 0) return a.alloc([]u8, 0);

        const scratch = try a.alloc(u8, inner.recent_cap);
        defer a.free(scratch);

        var snap_len: usize = 0;
        {
            inner.ring_lock.lockUncancelable(inner.io);
            defer inner.ring_lock.unlock(inner.io);
            if (inner.recent_buf) |rbuf| {
                snap_len = inner.recent_len;
                if (snap_len > 0) {
                    const first = @min(snap_len, inner.recent_cap - inner.recent_head);
                    @memcpy(scratch[0..first], rbuf[inner.recent_head .. inner.recent_head + first]);
                    if (first < snap_len) {
                        @memcpy(scratch[first..snap_len], rbuf[0 .. snap_len - first]);
                    }
                }
            }
        }
        if (snap_len == 0) return a.alloc([]u8, 0);

        const raw = scratch[0..snap_len];
        var out: std.ArrayList([]u8) = .empty;
        errdefer {
            for (out.items) |line| a.free(line);
            out.deinit(a);
        }
        var end: usize = raw.len;
        while (end > 0 and out.items.len < max_lines) {
            if (raw[end - 1] == '\n') end -= 1;
            const start = if (std.mem.lastIndexOfScalar(u8, raw[0..end], '\n')) |nl| nl + 1 else 0;
            if (end > start) {
                const duped = try a.dupe(u8, raw[start..end]);
                errdefer a.free(duped);
                try out.append(a, duped);
            }
            if (start == 0) break;
            end = start;
        }
        return out.toOwnedSlice(a);
    }

    pub fn flush(self: *const AsyncJsonlSink) void {
        const inner = self.inner;
        inner.ring_lock.lockUncancelable(inner.io);
        const target = inner.queued_seq;
        if (inner.len > 0) inner.ring_cond.signal(inner.io);
        while (inner.written_seq < target) {
            inner.flush_cond.waitUncancelable(inner.io, &inner.ring_lock);
        }
        inner.ring_lock.unlock(inner.io);
    }

    pub fn lockReopen(self: *const AsyncJsonlSink) void {
        self.inner.reopen_lock.lockUncancelable(self.inner.io);
    }

    pub fn unlockReopen(self: *const AsyncJsonlSink) void {
        self.inner.reopen_lock.unlock(self.inner.io);
    }

    pub fn lockIo(self: *const AsyncJsonlSink) void {
        self.inner.io_lock.lockUncancelable(self.inner.io);
    }

    pub fn unlockIo(self: *const AsyncJsonlSink) void {
        self.inner.io_lock.unlock(self.inner.io);
    }

    /// Phase 1 of prepare-then-commit reload: opens and `0o600`s `file_path`
    /// and ensures the writer thread is running before mutating the live fd.
    /// Caller MUST hold `lockReopen()`.
    pub fn prepareReopenLocked(self: *const AsyncJsonlSink, file_path: ?[]const u8) !PreparedFile {
        const inner = self.inner;
        var new_fd: std.posix.fd_t = -1;
        if (file_path) |path| {
            new_fd = openLogFd(inner.allocator, path) catch |err| {
                _ = inner.write_errors.fetchAdd(1, .monotonic);
                return err;
            };
            errdefer _ = std.c.close(new_fd);
            inner.ring_lock.lockUncancelable(inner.io);
            defer inner.ring_lock.unlock(inner.io);
            try inner.ensureStartedLocked();
        }
        return .{ .fd = new_fd };
    }

    /// Phase 2 of prepare-then-commit reload: flushes pre-rotation records to
    /// the old descriptor, swaps in `prepared.fd`, and closes the old fd.
    /// Caller MUST hold `lockReopen()`.
    pub fn commitReopenLocked(self: *const AsyncJsonlSink, prepared: *PreparedFile) void {
        const inner = self.inner;
        self.flush();

        const new_fd = prepared.fd;
        prepared.fd = -1;

        inner.io_lock.lockUncancelable(inner.io);
        const old_fd = inner.fd;
        inner.fd = new_fd;
        inner.has_file.store(new_fd >= 0, .release);
        inner.io_lock.unlock(inner.io);

        if (old_fd >= 0) {
            _ = std.c.close(old_fd);
        }
    }
};

test "AsyncJsonlSink starts with 0 threads when path is null and activates lazily on reopen or fallback" {
    const a = std.testing.allocator;
    const io = std.testing.io;

    var sink = try AsyncJsonlSink.init(a, io, null, .none);
    defer sink.deinit();
    try std.testing.expect(!sink.isWriterRunning());
    try std.testing.expect(!sink.hasFileSink());
    try std.testing.expect(!sink.enqueueLine("{\"a\":1}\n"));
    try std.testing.expect(!sink.isWriterRunning());
    sink.flush();

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const dir_path = try tmp.dir.realPathFileAlloc(io, ".", a);
    defer a.free(dir_path);
    const p = try std.fmt.allocPrint(a, "{s}/lazy.jsonl", .{dir_path});
    defer a.free(p);

    sink.lockReopen();
    defer sink.unlockReopen();
    var prep = try sink.prepareReopenLocked(p);
    errdefer prep.discard();
    sink.commitReopenLocked(&prep);
    try std.testing.expect(sink.isWriterRunning());
    try std.testing.expect(sink.hasFileSink());
    try std.testing.expect(sink.enqueueLine("{\"ok\":true}\n"));
    sink.flush();

    const f = try tmp.dir.openFile(io, "lazy.jsonl", .{});
    defer f.close(io);
    var buf: [32]u8 = undefined;
    const n = try f.readPositionalAll(io, &buf, 0);
    try std.testing.expectEqualStrings("{\"ok\":true}\n", buf[0..n]);
}

test "AsyncJsonlSink recent ring evicts on line boundaries and returns newest-first" {
    const a = std.testing.allocator;
    const io = std.testing.io;

    // Small 64B recent ring forces multiple wrap-around line evictions with 0 writer threads.
    var sink = try AsyncJsonlSink.initWithRecent(a, io, null, .none, 64);
    defer sink.deinit();
    try std.testing.expect(!sink.isWriterRunning());

    for (0..10) |i| {
        var b: [32]u8 = undefined;
        const line = try std.fmt.bufPrint(&b, "{{\"seq\":{d}}}\n", .{i});
        _ = sink.enqueueLineEx(line, i != 7); // skip seq 7 from recent retention
    }
    try std.testing.expect(!sink.isWriterRunning());

    const lines = try sink.copyRecentLines(a, 5);
    defer {
        for (lines) |l| a.free(l);
        a.free(lines);
    }
    try std.testing.expectEqual(@as(usize, 5), lines.len);
    try std.testing.expectEqualStrings("{\"seq\":9}", lines[0]);
    try std.testing.expectEqualStrings("{\"seq\":8}", lines[1]);
    try std.testing.expectEqualStrings("{\"seq\":6}", lines[2]);
    try std.testing.expectEqualStrings("{\"seq\":5}", lines[3]);
    try std.testing.expectEqualStrings("{\"seq\":4}", lines[4]);
}
