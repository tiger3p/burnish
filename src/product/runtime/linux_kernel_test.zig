//! Linux kernel & memory boundary verification (`ZS-290` / `[GA-LINUX-1]`).
//! Exercises `durability.file` (`fdatasync`), `durability.directory` (`O_PATH`-safe
//! `fsync`), `process.read()` (`ru_maxrss` KiB scaling), `madvise(MADV_DONTNEED)`,
//! `MSG_NOSIGNAL` broken-pipe safety, and glibc `mallopt`/`malloc_trim` reclamation.
const std = @import("std");
const builtin = @import("builtin");
const durability = @import("../journal/durability.zig");
const process_obs = @import("../../runtime/observation/process.zig");
const heap_tune = @import("../../runtime/heap_tune.zig");

fn sendNoSigpipe(fd: std.posix.fd_t, bytes: []const u8) !?usize {
    while (true) {
        const n = std.c.send(fd, bytes.ptr, bytes.len, std.c.MSG.DONTWAIT | std.c.MSG.NOSIGNAL);
        if (n >= 0) return @intCast(n);
        switch (std.posix.errno(n)) {
            .INTR => continue,
            .AGAIN => return null,
            else => return error.ConnectionWriteFailed,
        }
    }
}

fn readLinuxStatmResidentBytes(io: std.Io) !u64 {
    const f = try std.Io.Dir.openFileAbsolute(io, "/proc/self/statm", .{});
    defer f.close(io);
    var buf: [256]u8 = undefined;
    const n = try f.readPositionalAll(io, &buf, 0);
    var it = std.mem.tokenizeScalar(u8, std.mem.trimEnd(u8, buf[0..n], "\r\n"), ' ');
    _ = it.next() orelse return error.InvalidProcStatm; // total program size
    const resident_pages_str = it.next() orelse return error.InvalidProcStatm;
    const pages = try std.fmt.parseInt(u64, resident_pages_str, 10);
    return pages * std.heap.pageSize();
}

fn readLinuxStatusVmHwmBytes(io: std.Io) !u64 {
    const f = try std.Io.Dir.openFileAbsolute(io, "/proc/self/status", .{});
    defer f.close(io);
    var buf: [4096]u8 = undefined;
    const n = try f.readPositionalAll(io, &buf, 0);
    var lines = std.mem.splitScalar(u8, buf[0..n], '\n');
    while (lines.next()) |line| {
        if (std.mem.startsWith(u8, line, "VmHWM:")) {
            var it = std.mem.tokenizeAny(u8, line["VmHWM:".len..], " \t");
            const kib_str = it.next() orelse return error.InvalidProcStatus;
            const kib = try std.fmt.parseInt(u64, kib_str, 10);
            return kib * 1024;
        }
    }
    return error.InvalidProcStatus;
}

test "durability file fdatasync and O_PATH-safe directory fsync round-trip" {
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    {
        const f = try tmp.dir.createFile(io, "wal.log", .{ .read = true, .truncate = true });
        defer f.close(io);
        try f.writePositionalAll(io, "burnish-durability-check", 0);
        try durability.file(io, f);
    }
    // `tmp.dir` on Linux is opened without `.iterate = true` (`O_PATH`); verify reopen+fsync succeeds.
    try durability.directory(io, tmp.dir);
}

test "MSG_NOSIGNAL send on peer-closed socket returns ConnectionWriteFailed without SIGPIPE" {
    var pair: [2]std.posix.fd_t = undefined;
    if (std.c.socketpair(std.c.AF.UNIX, std.c.SOCK.STREAM, 0, &pair) != 0) return error.SocketPairFailed;
    defer _ = std.c.close(pair[0]);
    _ = std.c.close(pair[1]);

    // Must return error.ConnectionWriteFailed (EPIPE) instead of terminating with SIGPIPE.
    try std.testing.expectError(error.ConnectionWriteFailed, sendNoSigpipe(pair[0], "broken-pipe"));
}

test "process observation ru_maxrss scales KiB to bytes accurately on Linux" {
    const snap = process_obs.read();
    if (builtin.os.tag == .linux or builtin.os.tag == .macos) {
        try std.testing.expect(snap.available);
        try std.testing.expect(snap.max_rss_bytes != null);
        try std.testing.expect(snap.max_rss_bytes.? > 1024 * 1024);
    }
    if (builtin.os.tag == .linux) {
        const vm_hwm = try readLinuxStatusVmHwmBytes(std.testing.io);
        const ru_bytes = snap.max_rss_bytes.?;
        // Both originate from Linux mm high-water RSS in KiB; verify same order of magnitude
        // (rules out missing *1024 KiB scaling which would be off by 1024x).
        try std.testing.expect(ru_bytes * 2 >= vm_hwm);
        try std.testing.expect(vm_hwm * 2 >= ru_bytes);
    }
}

test "Linux madvise MADV_DONTNEED evicts clean file mmap pages from process RSS" {
    if (builtin.os.tag != .linux) return;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const file_bytes: usize = 8 * 1024 * 1024;
    const chunk: [64 * 1024]u8 = @splat(0x3c);
    {
        const f = try tmp.dir.createFile(io, "cold.bin", .{ .read = true, .truncate = true });
        defer f.close(io);
        var off: u64 = 0;
        while (off < file_bytes) : (off += chunk.len) {
            try f.writePositionalAll(io, &chunk, off);
        }
    }

    const f = try tmp.dir.openFile(io, "cold.bin", .{});
    defer f.close(io);
    var mapping = try f.createMemoryMap(io, .{ .len = file_bytes, .protection = .{ .read = true, .write = false } });
    defer mapping.destroy(io);

    // Touch every page so all 8 MiB fault into process PTEs/RSS.
    const page = std.heap.pageSize();
    var sum: u64 = 0;
    var i: usize = 0;
    while (i < mapping.memory.len) : (i += page) {
        sum +%= mapping.memory[i];
    }
    std.mem.doNotOptimizeAway(sum);
    const rss_touched = try readLinuxStatmResidentBytes(io);

    try std.posix.madvise(@alignCast(mapping.memory.ptr), mapping.memory.len, std.posix.MADV.DONTNEED);
    const rss_after = try readLinuxStatmResidentBytes(io);
    try std.testing.expect(rss_touched >= rss_after + 4 * 1024 * 1024);
}

test "Linux glibc heap tuning and malloc_trim reclaim multi-thread worker arena RSS" {
    heap_tune.configureProcessAllocator();
    if (!heap_tune.supported) return;

    const Barrier = struct {
        ready: std.atomic.Value(usize) = .init(0),
        all_ready: std.Io.Event = .unset,
        release: std.Io.Event = .unset,
    };
    const Worker = struct {
        fn run(b: *Barrier) void {
            const c_alloc = std.heap.c_allocator;
            // Allocate 64 x 64 KiB (4 MiB per worker = 16 MiB total) in non-main glibc arenas.
            var bufs: [64][]u8 = undefined;
            var n: usize = 0;
            for (&bufs) |*slot| {
                slot.* = c_alloc.alloc(u8, 64 * 1024) catch break;
                @memset(slot.*, 0x77);
                n += 1;
            }
            if (b.ready.fetchAdd(1, .acq_rel) + 1 == 4) {
                b.all_ready.set(std.testing.io);
            }
            b.release.waitUncancelable(std.testing.io);
            for (bufs[0..n]) |buf| c_alloc.free(buf);
        }
    };

    var barrier = Barrier{};
    var threads: [4]std.Thread = undefined;
    for (&threads) |*th| th.* = try std.Thread.spawn(.{}, Worker.run, .{&barrier});
    barrier.all_ready.waitUncancelable(std.testing.io);

    // Sample RSS while all 16 MiB across 4 worker arenas are live and resident.
    const rss_peak = try readLinuxStatmResidentBytes(std.testing.io);
    barrier.release.set(std.testing.io);
    for (&threads) |th| th.join();

    _ = heap_tune.trimProcessHeapNow();
    const rss_after = try readLinuxStatmResidentBytes(std.testing.io);
    // Reclaiming 16 MiB of freed worker arenas must drop resident memory by at least 8 MiB.
    try std.testing.expect(rss_peak >= rss_after + 8 * 1024 * 1024);
}

test "heap_tune trimProcessHeap CAS rate limiter enforces 1-second interval" {
    var last: std.atomic.Value(i64) = .init(0);
    const t0: i96 = 10 * std.time.ns_per_s;
    try std.testing.expect(heap_tune.shouldTriggerTrim(&last, t0));
    // Within 1s window: throttled.
    try std.testing.expect(!heap_tune.shouldTriggerTrim(&last, t0));
    try std.testing.expect(!heap_tune.shouldTriggerTrim(&last, t0 + heap_tune.min_trim_interval_ns - 1));
    // At or past 1s window: triggers again.
    try std.testing.expect(heap_tune.shouldTriggerTrim(&last, t0 + heap_tune.min_trim_interval_ns));
    // Immediately after second trigger: throttled again.
    try std.testing.expect(!heap_tune.shouldTriggerTrim(&last, t0 + heap_tune.min_trim_interval_ns + 100));
    // Non-monotonic / zero timestamps clamp safely and never underflow or trigger early.
    try std.testing.expect(!heap_tune.shouldTriggerTrim(&last, 0));
    try std.testing.expect(!heap_tune.shouldTriggerTrim(&last, -500));
}
