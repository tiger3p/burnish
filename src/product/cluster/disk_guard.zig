//! Two-stage disk watermark guard (`ok` -> `warning` -> `flood_stage`),
//! `(st_dev, st_ino)` hardlink-aware byte accounting, background monitor thread,
//! and `ENOSPC` latch for `ClusterNode` (`ZS-291`, `ZS-302`).
//!
//! Single responsibility (`AGENTS.md §3, §5`):
//! - Queries live host filesystem capacity via POSIX `fstatvfs(2)` directly on
//!   the node's open data directory descriptor (zero path races, works identically
//!   on macOS and Linux).
//! - Recursively measures physical on-disk bytes under the node's data directory
//!   (`wal/`, `shards/`, `meta.ckpt`, etc.) using `AT_SYMLINK_NOFOLLOW` (`fstatat`
//!   on Darwin, `statx` on Linux) and deduplicates `(st_dev, st_ino)` whenever
//!   `st_nlink > 1` so hardlinked `BRIMAGE6` / `part-*` Core segments are counted
//!   1x instead of 2x.
//! - Runs periodic directory scanning on a dedicated background monitor thread
//!   (never on single-threaded `raftLoop`!), keeping `isFloodStage()`, `stage()`,
//!   `requestRefresh()`, and `snapshot()` O(1) and non-blocking.
const std = @import("std");
const builtin = @import("builtin");

const StatVfs = if (builtin.os.tag.isDarwin()) extern struct {
    f_bsize: c_ulong,
    f_frsize: c_ulong,
    f_blocks: u32,
    f_bfree: u32,
    f_bavail: u32,
    f_files: u32,
    f_ffree: u32,
    f_favail: u32,
    f_fsid: c_ulong,
    f_flag: c_ulong,
    f_namemax: c_ulong,
} else extern struct {
    // Matches both glibc and musl `struct statvfs` on 64-bit Linux.
    f_bsize: c_ulong,
    f_frsize: c_ulong,
    f_blocks: u64,
    f_bfree: u64,
    f_bavail: u64,
    f_files: u64,
    f_ffree: u64,
    f_favail: u64,
    f_fsid: c_ulong,
    f_flag: c_ulong,
    f_namemax: c_ulong,
    f_type: u32,
    __f_spare: [5]c_int,
};

extern "c" fn fstatvfs(fd: std.posix.fd_t, buf: *StatVfs) c_int;

pub const default_warn_percent: u8 = 85;
pub const default_flood_percent: u8 = 92;
pub const default_min_free_bytes: u64 = 16 * 1024 * 1024; // 16 MiB hard OS headroom floor
const fs_warn_headroom_cap_bytes: u64 = 256 * 1024 * 1024; // 256 MiB host-FS safety cap for warning
const fs_flood_headroom_cap_bytes: u64 = 128 * 1024 * 1024; // 128 MiB host-FS safety cap for flood_stage
const max_dir_walk_depth: u8 = 8;
/// Cap transient `(st_dev, st_ino)` dedup table at 262,144 hardlinked inodes (~6 MiB max
/// transient RAM per scan, freed immediately on return; 0 retained RSS).
const max_tracked_hardlinks: u32 = 262_144;

pub const Stage = enum(u8) {
    ok = 0,
    warning = 1,
    flood_stage = 2,

    pub fn label(self: Stage) []const u8 {
        return switch (self) {
            .ok => "ok",
            .warning => "warning",
            .flood_stage => "flood_stage",
        };
    }
};

pub const Config = struct {
    /// Configured node disk ceiling in bytes (`0` means derive solely from filesystem capacity).
    limit_bytes: u64 = 4 * 1024 * 1024 * 1024,
    /// Usage percentage (`1..99`) that raises `.warning` and triggers proactive checkpoint/WAL reclaim.
    warn_percent: u8 = default_warn_percent,
    /// Usage percentage (`warn_percent+1..100`) that raises `.flood_stage` (rejecting PUT/PATCH/ingest
    /// with `Code.resource_exhausted` while permitting reads, DELETE, checkpoint, and WAL compaction).
    flood_percent: u8 = default_flood_percent,
    /// Minimum OS filesystem free bytes required before entering `.flood_stage` regardless of node quota.
    /// Automatically capped to `limit_bytes / 16` when `limit_bytes` is small (e.g. tight quotas/tests).
    min_free_bytes: u64 = default_min_free_bytes,

    pub fn validate(self: Config) !void {
        if (self.warn_percent == 0 or self.warn_percent >= self.flood_percent or self.flood_percent > 100) {
            return error.InvalidDiskWatermark;
        }
    }
};

pub const FsStats = struct {
    avail_bytes: u64,
    total_bytes: u64,
};

pub const Snapshot = struct {
    stage: Stage,
    used_bytes: u64,
    limit_bytes: u64,
    effective_limit_bytes: u64,
    fs_avail_bytes: u64,
    fs_total_bytes: u64,
    warn_percent: u8,
    flood_percent: u8,
    flood_rejections: u64,
    enospc_trips: u64,
};

/// Pure deterministic watermark evaluation (exposed for thorough unit testing).
pub fn evaluate(cfg: Config, used_bytes: u64, fs: FsStats) Stage {
    const reachable = used_bytes +| fs.avail_bytes;
    const effective_limit: u64 = if (cfg.limit_bytes != 0)
        @min(cfg.limit_bytes, reachable)
    else
        reachable;

    // 1. Hard OS emergency floor (prevents hitting raw kernel ENOSPC even if node usage is tiny).
    const eff_min_free: u64 = if (cfg.limit_bytes != 0)
        @min(cfg.min_free_bytes, cfg.limit_bytes / 16)
    else
        cfg.min_free_bytes;
    if (fs.total_bytes > 0 and fs.avail_bytes < eff_min_free) {
        return .flood_stage;
    }

    // 2. Node quota / effective capacity watermark.
    var stage: Stage = .ok;
    if (effective_limit == 0) {
        return .flood_stage;
    }
    const used_pct_num: u128 = @as(u128, used_bytes) * 100;
    if (used_pct_num >= @as(u128, effective_limit) * cfg.flood_percent) {
        return .flood_stage;
    }
    if (used_pct_num >= @as(u128, effective_limit) * cfg.warn_percent) {
        stage = .warning;
    }

    // 3. Shared host-filesystem low-headroom safety net (protects against external
    //    processes filling the partition while avoiding false trips on large disks
    //    that still have gigabytes of free space).
    if (fs.total_bytes > 0) {
        const fs_used = fs.total_bytes -| fs.avail_bytes;
        const fs_used_num: u128 = @as(u128, fs_used) * 100;
        const flood_headroom = @min(cfg.min_free_bytes *| 8, fs_flood_headroom_cap_bytes);
        if (fs.avail_bytes < flood_headroom and fs_used_num >= @as(u128, fs.total_bytes) * cfg.flood_percent) {
            return .flood_stage;
        }
        const warn_headroom = @min(cfg.min_free_bytes *| 16, fs_warn_headroom_cap_bytes);
        if (stage == .ok and fs.avail_bytes < warn_headroom and fs_used_num >= @as(u128, fs.total_bytes) * cfg.warn_percent) {
            stage = .warning;
        }
    }
    return stage;
}

/// Query filesystem available & total bytes for an open directory handle via `fstatvfs(2)`.
pub fn queryFsStats(dir: std.Io.Dir) !FsStats {
    var sv: StatVfs = std.mem.zeroes(StatVfs);
    if (fstatvfs(dir.handle, &sv) != 0) {
        return error.StatVfsFailed;
    }
    const unit: u64 = if (sv.f_frsize != 0) @intCast(sv.f_frsize) else @intCast(sv.f_bsize);
    const avail_blocks: u64 = @intCast(sv.f_bavail);
    const total_blocks: u64 = @intCast(sv.f_blocks);
    return .{
        .avail_bytes = avail_blocks *| unit,
        .total_bytes = total_blocks *| unit,
    };
}

const FileId = struct {
    dev: u64,
    ino: u64,
};

const EntryStat = struct {
    kind: enum { file, directory, other },
    dev: u64,
    ino: u64,
    nlink: u64,
    size: u64,
};

fn statEntryNoFollow(dir: std.Io.Dir, name: []const u8) ?EntryStat {
    if (name.len == 0 or name.len >= 512 or std.mem.indexOfScalar(u8, name, 0) != null) return null;
    var name_buf: [512]u8 = undefined;
    @memcpy(name_buf[0..name.len], name);
    name_buf[name.len] = 0;
    const name_z: [*:0]const u8 = name_buf[0..name.len :0];

    if (comptime builtin.os.tag.isDarwin()) {
        var st: std.c.Stat = undefined;
        while (true) {
            const rc = std.c.fstatat(dir.handle, name_z, &st, std.posix.AT.SYMLINK_NOFOLLOW);
            if (rc == 0) break;
            if (std.posix.errno(rc) == .INTR) continue;
            return null;
        }
        const ftype = st.mode & std.c.S.IFMT;
        return .{
            .kind = if (ftype == std.c.S.IFREG) .file else if (ftype == std.c.S.IFDIR) .directory else .other,
            .dev = @as(u64, @as(u32, @bitCast(st.dev))),
            .ino = st.ino,
            .nlink = st.nlink,
            .size = @intCast(@max(st.size, 0)),
        };
    } else if (comptime builtin.os.tag == .linux) {
        const linux = std.os.linux;
        var stx: linux.Statx = std.mem.zeroes(linux.Statx);
        const flags: u32 = linux.AT.NO_AUTOMOUNT | linux.AT.SYMLINK_NOFOLLOW;
        const mask: linux.STATX = .{ .TYPE = true, .INO = true, .NLINK = true, .SIZE = true };
        while (true) {
            const rc = linux.statx(dir.handle, name_z, flags, mask, &stx);
            switch (linux.errno(rc)) {
                .SUCCESS => break,
                .INTR => continue,
                else => return null,
            }
        }
        if (!stx.mask.TYPE or !stx.mask.SIZE) return null;
        const ftype = stx.mode & linux.S.IFMT;
        return .{
            .kind = if (ftype == linux.S.IFREG) .file else if (ftype == linux.S.IFDIR) .directory else .other,
            .dev = (@as(u64, stx.dev_major) << 32) | @as(u64, stx.dev_minor),
            .ino = if (stx.mask.INO) stx.ino else 0,
            .nlink = if (stx.mask.NLINK) stx.nlink else 1,
            .size = stx.size,
        };
    } else {
        return null;
    }
}

/// Recursively sum physical on-disk file sizes under `dir` (bounded depth,
/// `AT_SYMLINK_NOFOLLOW`, deduplicating `(st_dev, st_ino)` when `st_nlink > 1`,
/// and tolerating concurrent WAL segment unlinks and `.tmp` renames).
/// Fails closed (returns error) on root `openDir`, iterator I/O, or non-ephemeral
/// subdirectory open errors so `DiskGuard` never mistakes a scan error for `0` bytes.
pub fn computeDirBytes(io: std.Io, dir: std.Io.Dir) !u64 {
    const alloc = std.heap.page_allocator;
    var seen_hardlinks: std.AutoHashMapUnmanaged(FileId, void) = .empty;
    defer seen_hardlinks.deinit(alloc);
    return computeDirBytesDepth(io, dir, 0, alloc, &seen_hardlinks);
}

fn accountFileStat(
    st: EntryStat,
    alloc: std.mem.Allocator,
    seen_hardlinks: *std.AutoHashMapUnmanaged(FileId, void),
) u64 {
    if (st.nlink > 1 and st.ino != 0) {
        const id = FileId{ .dev = st.dev, .ino = st.ino };
        if (seen_hardlinks.contains(id)) return 0;
        if (seen_hardlinks.count() < max_tracked_hardlinks) {
            seen_hardlinks.put(alloc, id, {}) catch {};
        }
    }
    return st.size;
}

fn computeDirBytesDepth(
    io: std.Io,
    dir: std.Io.Dir,
    depth: u8,
    alloc: std.mem.Allocator,
    seen_hardlinks: *std.AutoHashMapUnmanaged(FileId, void),
) !u64 {
    if (depth >= max_dir_walk_depth) return 0;
    var iter_dir = try dir.openDir(io, ".", .{ .iterate = true });
    defer iter_dir.close(io);

    var total: u64 = 0;
    var it = iter_dir.iterate();
    while (try it.next(io)) |entry| {
        switch (entry.kind) {
            .file => {
                if (statEntryNoFollow(dir, entry.name)) |st| {
                    if (st.kind == .file) {
                        total +|= accountFileStat(st, alloc, seen_hardlinks);
                    }
                }
            },
            .directory => {
                if (dir.openDir(io, entry.name, .{ .iterate = true })) |sub_val| {
                    var sub = sub_val;
                    defer sub.close(io);
                    total +|= try computeDirBytesDepth(io, sub, depth + 1, alloc, seen_hardlinks);
                } else |err| switch (err) {
                    error.FileNotFound, error.NotDir => {},
                    else => return err,
                }
            },
            .unknown => {
                // Filesystems returning `DT_UNKNOWN` (e.g. XFS/overlayfs on Linux)
                // require `statEntryNoFollow` to distinguish regular files from subdirectories
                // without ever chasing symlinks.
                if (statEntryNoFollow(dir, entry.name)) |st| {
                    switch (st.kind) {
                        .file => total +|= accountFileStat(st, alloc, seen_hardlinks),
                        .directory => {
                            if (dir.openDir(io, entry.name, .{ .iterate = true })) |sub_val| {
                                var sub = sub_val;
                                defer sub.close(io);
                                total +|= try computeDirBytesDepth(io, sub, depth + 1, alloc, seen_hardlinks);
                            } else |err| switch (err) {
                                error.FileNotFound, error.NotDir => {},
                                else => return err,
                            }
                        },
                        .other => {},
                    }
                }
            },
            else => {},
        }
    }
    return total;
}

pub const DiskGuard = struct {
    io: std.Io,
    dir: std.Io.Dir,
    config: Config,

    stage_atomic: std.atomic.Value(u8) = .init(@intFromEnum(Stage.ok)),
    /// Generation-tagged `ENOSPC` latch (`0` = unlatched; `> 0` = trip sequence `seq`).
    ///Cleared ONLY via `cmpxchgStrong(trips_before, 0)` so a concurrent `tripEnospc()`
    /// advancing `enospc_trips` after `refreshInner` starts can NEVER be clobbered.
    latched_trip_seq: std.atomic.Value(u64) = .init(0),
    used_bytes_atomic: std.atomic.Value(u64) = .init(0),
    effective_limit_atomic: std.atomic.Value(u64) = .init(0),
    fs_avail_atomic: std.atomic.Value(u64) = .init(0),
    fs_total_atomic: std.atomic.Value(u64) = .init(0),
    flood_rejections: std.atomic.Value(u64) = .init(0),
    enospc_trips: std.atomic.Value(u64) = .init(0),
    last_enospc_ns: std.atomic.Value(i64) = .init(0),
    /// Set by local WAL/body/checkpoint/shard mutations so the background monitor
    /// skips recursive directory walks completely while the node is idle.
    dirty: std.atomic.Value(bool) = .init(false),
    dir_scan_count: std.atomic.Value(u64) = .init(0),

    /// Serializes `refresh()` across the background monitor thread and explicit callers.
    refresh_lock: std.Io.Mutex = .init,
    wake_lock: std.Io.Mutex = .init,
    wake_cond: std.Io.Condition = .init,
    wake_requested: bool = false,
    stopping: bool = false,
    monitor_thread: ?std.Thread = null,

    pub fn init(io: std.Io, dir: std.Io.Dir, config: Config) !DiskGuard {
        try config.validate();
        var self = DiskGuard{
            .io = io,
            .dir = dir,
            .config = config,
            .effective_limit_atomic = .init(config.limit_bytes),
        };
        _ = self.refresh();
        return self;
    }

    /// Spawn the dedicated background monitor thread on a heap-stable `*DiskGuard`
    /// so `raftLoop` never blocks on recursive directory scans (`ZS-302`).
    pub fn start(self: *DiskGuard) !void {
        std.debug.assert(self.monitor_thread == null);
        self.stopping = false;
        self.wake_requested = false;
        self.monitor_thread = try std.Thread.spawn(.{}, monitorLoop, .{self});
    }

    /// Stop and join the background monitor thread (idempotent).
    pub fn stop(self: *DiskGuard) void {
        if (self.monitor_thread) |th| {
            self.wake_lock.lockUncancelable(self.io);
            self.stopping = true;
            self.wake_cond.broadcast(self.io);
            self.wake_lock.unlock(self.io);
            th.join();
            self.monitor_thread = null;
        }
    }

    /// Lock-free O(1) hint that local disk state changed (WAL flush, checkpoint,
    /// shard mount/reap, body flush) so the next background cycle runs a dir walk.
    pub inline fn noteActivity(self: *DiskGuard) void {
        self.dirty.store(true, .release);
    }

    /// Non-blocking O(1) wakeup requesting an immediate background `refresh()`.
    pub fn requestRefresh(self: *DiskGuard) void {
        self.dirty.store(true, .release);
        self.wake_lock.lockUncancelable(self.io);
        self.wake_requested = true;
        self.wake_cond.signal(self.io);
        self.wake_lock.unlock(self.io);
    }

    fn monitorLoop(self: *DiskGuard) void {
        const idle_fs_check_interval_ns: i96 = 5 * std.time.ns_per_s;
        var last_fs_check_ns: i96 = std.Io.Clock.awake.now(self.io).nanoseconds;
        while (true) {
            self.wake_lock.lockUncancelable(self.io);
            if (self.stopping) {
                self.wake_lock.unlock(self.io);
                break;
            }
            var explicit_wake = self.wake_requested;
            if (!explicit_wake) {
                const interval_ns: u64 = if (self.stage() != .ok)
                    200 * std.time.ns_per_ms
                else
                    1000 * std.time.ns_per_ms;
                self.wake_cond.waitTimeout(self.io, &self.wake_lock, .{
                    .duration = .{ .raw = .fromNanoseconds(@intCast(interval_ns)), .clock = .awake },
                }) catch {};
                explicit_wake = self.wake_requested;
            }
            const stop_now = self.stopping;
            self.wake_requested = false;
            self.wake_lock.unlock(self.io);
            if (stop_now) break;

            const is_dirty = self.dirty.swap(false, .acq_rel);
            if (explicit_wake or is_dirty or self.stage() != .ok) {
                _ = self.refreshInner(true);
                last_fs_check_ns = std.Io.Clock.awake.now(self.io).nanoseconds;
            } else {
                // Idle node: skip recursive directory walks completely; only run an O(1)
                // `statfs` check every 5s so host filesystem exhaustion by external
                // processes still trips `flood_stage`.
                const now_ns = std.Io.Clock.awake.now(self.io).nanoseconds;
                if (now_ns - last_fs_check_ns >= idle_fs_check_interval_ns) {
                    _ = self.refreshFsOnly();
                    last_fs_check_ns = now_ns;
                }
            }
        }
    }

    /// O(1) `statfs` check reusing the last known node `used_bytes` (zero directory walk).
    fn refreshFsOnly(self: *DiskGuard) Stage {
        self.refresh_lock.lockUncancelable(self.io);
        defer self.refresh_lock.unlock(self.io);
        const fs = queryFsStats(self.dir) catch return self.stage();
        const used = self.used_bytes_atomic.load(.acquire);
        const reachable = used +| fs.avail_bytes;
        const eff_limit: u64 = if (self.config.limit_bytes != 0)
            @min(self.config.limit_bytes, reachable)
        else
            reachable;
        self.effective_limit_atomic.store(eff_limit, .release);
        self.fs_avail_atomic.store(fs.avail_bytes, .release);
        self.fs_total_atomic.store(fs.total_bytes, .release);
        const evaluated = evaluate(self.config, used, fs);
        if (evaluated != .ok and self.latched_trip_seq.load(.acquire) == 0) {
            _ = self.stage_atomic.swap(@intFromEnum(evaluated), .acq_rel);
        }
        return self.stage();
    }

    pub inline fn stage(self: *const DiskGuard) Stage {
        if (self.latched_trip_seq.load(.acquire) != 0) return .flood_stage;
        const raw = self.stage_atomic.load(.acquire);
        return std.enums.fromInt(Stage, raw) orelse .flood_stage;
    }

    pub inline fn isFloodStage(self: *const DiskGuard) bool {
        return self.stage() == .flood_stage;
    }

    pub fn recordFloodRejection(self: *DiskGuard) void {
        _ = self.flood_rejections.fetchAdd(1, .monotonic);
    }

    /// Latch `.flood_stage` immediately upon observing a real `NoSpaceLeft` /
    /// `JournalSpaceExhausted` error from WAL, BodyStore, or checkpoint I/O.
    /// Periodic background scans hold the latch for at least 1s (preventing tight
    /// `ENOSPC` oscillation on inode/snapshot exhaustion), while explicit post-reclaim
    /// `refresh()` calls clear it immediately once usage drops below `flood_percent`.
    pub fn tripEnospc(self: *DiskGuard) void {
        const now_ns: i64 = @intCast(@min(@max(std.Io.Clock.awake.now(self.io).nanoseconds, 0), std.math.maxInt(i64)));
        self.last_enospc_ns.store(now_ns, .release);
        const seq = self.enospc_trips.fetchAdd(1, .acq_rel) + 1;
        var cur = self.latched_trip_seq.load(.acquire);
        var was_unlatched = (cur == 0);
        while (cur < seq) {
            if (self.latched_trip_seq.cmpxchgWeak(cur, seq, .acq_rel, .acquire)) |actual| {
                cur = actual;
                was_unlatched = (cur == 0);
            } else break;
        }
        self.stage_atomic.store(@intFromEnum(Stage.flood_stage), .release);
        if (was_unlatched) {
            std.log.warn("DiskGuard tripped ENOSPC latch: entering read-only flood_stage (reads/DELETE/compaction remain enabled)", .{});
        }
    }

    /// Refresh live disk & filesystem usage outside `raft_lock` and update the
    /// atomic watermark stage. Serialized by `refresh_lock` and linearizable against
    /// concurrent `tripEnospc()` calls.
    pub fn refresh(self: *DiskGuard) Stage {
        return self.refreshInner(false);
    }

    fn refreshInner(self: *DiskGuard, is_periodic_bg: bool) Stage {
        self.refresh_lock.lockUncancelable(self.io);
        defer self.refresh_lock.unlock(self.io);

        // Snapshot `enospc_trips` BEFORE scanning so a scan started prior to a
        // concurrent `tripEnospc()` can NEVER clear the new latch (`ZS-302`).
        const trips_before = self.enospc_trips.load(.acquire);
        _ = self.dir_scan_count.fetchAdd(1, .monotonic);
        var scan_failed = false;
        const used = computeDirBytes(self.io, self.dir) catch |err| blk_u: {
            scan_failed = true;
            std.log.warn("DiskGuard directory scan failed (failing closed): {s}", .{@errorName(err)});
            break :blk_u self.used_bytes_atomic.load(.acquire);
        };
        var fs_failed = false;
        const fs = queryFsStats(self.dir) catch |err| blk_fs: {
            fs_failed = true;
            std.log.warn("DiskGuard fstatvfs failed (failing closed): {s}", .{@errorName(err)});
            break :blk_fs FsStats{
                .avail_bytes = self.fs_avail_atomic.load(.monotonic),
                .total_bytes = self.fs_total_atomic.load(.monotonic),
            };
        };
        const reachable = used +| fs.avail_bytes;
        const eff_limit: u64 = if (self.config.limit_bytes != 0)
            @min(self.config.limit_bytes, reachable)
        else
            reachable;

        if (!scan_failed) self.used_bytes_atomic.store(used, .release);
        self.effective_limit_atomic.store(eff_limit, .release);
        if (!fs_failed) {
            self.fs_avail_atomic.store(fs.avail_bytes, .release);
            self.fs_total_atomic.store(fs.total_bytes, .release);
        }

        const evaluated = evaluate(self.config, used, fs);
        const allow_downgrade = !scan_failed and !fs_failed;
        if (allow_downgrade and evaluated != .flood_stage and trips_before != 0 and self.enospc_trips.load(.acquire) == trips_before) {
            const allow_clear = if (!is_periodic_bg) true else blk_hold: {
                const now_ns: i64 = @intCast(@min(@max(std.Io.Clock.awake.now(self.io).nanoseconds, 0), std.math.maxInt(i64)));
                const tripped_at = self.last_enospc_ns.load(.acquire);
                break :blk_hold (now_ns -| tripped_at) >= std.time.ns_per_s;
            };
            if (allow_clear) {
                _ = self.latched_trip_seq.cmpxchgStrong(trips_before, 0, .acq_rel, .acquire);
            }
        }
        const still_latched = (self.latched_trip_seq.load(.acquire) != 0) or (self.enospc_trips.load(.acquire) != trips_before);
        const cur_stage: Stage = @enumFromInt(self.stage_atomic.load(.acquire));
        var effective_stage: Stage = if (still_latched) .flood_stage else evaluated;
        if (!allow_downgrade and @intFromEnum(effective_stage) < @intFromEnum(cur_stage)) {
            effective_stage = cur_stage;
        }
        const prev_raw = self.stage_atomic.swap(@intFromEnum(effective_stage), .acq_rel);
        if (self.latched_trip_seq.load(.acquire) != 0) {
            self.stage_atomic.store(@intFromEnum(Stage.flood_stage), .release);
            effective_stage = .flood_stage;
        }
        const prev = std.enums.fromInt(Stage, prev_raw) orelse .ok;
        if (prev != effective_stage) {
            switch (effective_stage) {
                .flood_stage => std.log.warn(
                    "DiskGuard entered flood_stage: used={d}B effective_limit={d}B fs_avail={d}B (flood={d}%); blocking PUT/PATCH/ingest while allowing reads/DELETE/compaction",
                    .{ used, eff_limit, fs.avail_bytes, self.config.flood_percent },
                ),
                .warning => std.log.warn(
                    "DiskGuard entered warning stage: used={d}B effective_limit={d}B fs_avail={d}B (warn={d}%)",
                    .{ used, eff_limit, fs.avail_bytes, self.config.warn_percent },
                ),
                .ok => std.log.info(
                    "DiskGuard recovered to ok: used={d}B effective_limit={d}B fs_avail={d}B",
                    .{ used, eff_limit, fs.avail_bytes },
                ),
            }
        }
        return effective_stage;
    }

    pub fn snapshot(self: *const DiskGuard) Snapshot {
        return .{
            .stage = self.stage(),
            .used_bytes = self.used_bytes_atomic.load(.acquire),
            .limit_bytes = self.config.limit_bytes,
            .effective_limit_bytes = self.effective_limit_atomic.load(.acquire),
            .fs_avail_bytes = self.fs_avail_atomic.load(.acquire),
            .fs_total_bytes = self.fs_total_atomic.load(.acquire),
            .warn_percent = self.config.warn_percent,
            .flood_percent = self.config.flood_percent,
            .flood_rejections = self.flood_rejections.load(.monotonic),
            .enospc_trips = self.enospc_trips.load(.monotonic),
        };
    }
};

test "DiskGuard evaluate handles quota watermarks, large host disks, and OS headroom exhaustion" {
    const cfg = Config{
        .limit_bytes = 1000 * 1024, // 1000 KiB
        .warn_percent = 85,
        .flood_percent = 92,
    };
    try cfg.validate();

    // Large host disk at 91% used (42 GiB free / 460 GiB total) must NOT false-trip when node usage is low.
    const dev_fs = FsStats{
        .avail_bytes = 42 * 1024 * 1024 * 1024,
        .total_bytes = 460 * 1024 * 1024 * 1024,
    };
    try std.testing.expectEqual(Stage.ok, evaluate(cfg, 100 * 1024, dev_fs));
    try std.testing.expectEqual(Stage.ok, evaluate(cfg, 849 * 1024, dev_fs));
    try std.testing.expectEqual(Stage.warning, evaluate(cfg, 850 * 1024, dev_fs));
    try std.testing.expectEqual(Stage.warning, evaluate(cfg, 919 * 1024, dev_fs));
    try std.testing.expectEqual(Stage.flood_stage, evaluate(cfg, 920 * 1024, dev_fs));

    // Host filesystem exhaustion (< min_free_bytes) trips flood_stage even when node usage is tiny.
    const almost_full_fs = FsStats{
        .avail_bytes = 8 * 1024 * 1024, // 8 MiB free
        .total_bytes = 100 * 1024 * 1024 * 1024,
    };
    const big_cfg = Config{ .limit_bytes = 4 * 1024 * 1024 * 1024 };
    try std.testing.expectEqual(Stage.flood_stage, evaluate(big_cfg, 1024, almost_full_fs));

    // Invalid watermark ordering is rejected.
    try std.testing.expectError(error.InvalidDiskWatermark, (Config{ .warn_percent = 92, .flood_percent = 85 }).validate());
    try std.testing.expectError(error.InvalidDiskWatermark, (Config{ .warn_percent = 0, .flood_percent = 90 }).validate());
    try std.testing.expectError(error.InvalidDiskWatermark, (Config{ .warn_percent = 85, .flood_percent = 101 }).validate());
}

test "DiskGuard measures real tmpDir growth, deduplicates hardlinks 1x, runs background monitor, and auto-recovers" {
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var guard = try DiskGuard.init(io, tmp.dir, .{
        .limit_bytes = 64 * 1024, // 64 KiB (warn=54.4 KiB, flood=58.88 KiB)
        .warn_percent = 85,
        .flood_percent = 92,
    });
    try guard.start();
    defer guard.stop();

    try std.testing.expectEqual(Stage.ok, guard.stage());
    try std.testing.expect(guard.snapshot().fs_total_bytes > 0);

    // 1. Hardlink a 40 KiB segment across `restart/` and `segments/`: without `(dev, ino)`
    //    dedup this would be double-counted as 80 KiB (`flood_stage`) instead of 40 KiB (`ok`)!
    {
        var restart_dir = try tmp.dir.createDirPathOpen(io, "shards/shard-1/restart", .{});
        defer restart_dir.close(io);
        var seg_dir = try tmp.dir.createDirPathOpen(io, "shards/shard-1/part-0/segments", .{});
        defer seg_dir.close(io);

        const f = try restart_dir.createFile(io, "seg-0001.bin", .{ .truncate = true });
        defer f.close(io);
        const buf: [40 * 1024]u8 = @splat(0xCC);
        try f.writePositionalAll(io, &buf, 0);

        if (comptime builtin.os.tag.isDarwin()) {
            try std.testing.expectEqual(@as(c_int, 0), std.c.linkat(restart_dir.handle, "seg-0001.bin", seg_dir.handle, "seg-0001.bin", 0));
        } else if (comptime builtin.os.tag == .linux) {
            try std.testing.expectEqual(@as(usize, 0), std.os.linux.linkat(restart_dir.handle, "seg-0001.bin", seg_dir.handle, "seg-0001.bin", 0));
        }
        try std.testing.expectEqual(@as(u64, 40 * 1024), try computeDirBytes(io, tmp.dir));
        try std.testing.expectEqual(Stage.ok, guard.refresh());
        try tmp.dir.deleteTree(io, "shards");
        try std.testing.expectEqual(Stage.ok, guard.refresh());
    }

    // 2. Write 56 KiB -> background `requestRefresh()` transitions to `warning`.
    {
        const f = try tmp.dir.createFile(io, "blob1.bin", .{ .truncate = true });
        defer f.close(io);
        const buf: [56 * 1024]u8 = @splat(0xAA);
        try f.writePositionalAll(io, &buf, 0);
    }
    guard.requestRefresh();
    for (0..40) |_| {
        if (guard.stage() == .warning) break;
        try io.sleep(.fromMilliseconds(10), .awake);
    }
    try std.testing.expectEqual(Stage.warning, guard.stage());

    // 3. Write +6 KiB (62 KiB >= 92%) -> `flood_stage`.
    {
        const f = try tmp.dir.createFile(io, "blob2.bin", .{ .truncate = true });
        defer f.close(io);
        const buf: [6 * 1024]u8 = @splat(0xBB);
        try f.writePositionalAll(io, &buf, 0);
    }
    try std.testing.expectEqual(Stage.flood_stage, guard.refresh());
    try std.testing.expect(guard.isFloodStage());

    // 4. Trip ENOSPC latch explicitly; deleting files + refresh releases latch & recovers to ok.
    guard.tripEnospc();
    try std.testing.expectEqual(@as(u64, 1), guard.snapshot().enospc_trips);
    try tmp.dir.deleteFile(io, "blob1.bin");
    try tmp.dir.deleteFile(io, "blob2.bin");
    try std.testing.expectEqual(Stage.ok, guard.refresh());
    try std.testing.expect(!guard.isFloodStage());

    // 5. Simulate concurrent `tripEnospc()` firing while `refreshInner` is mid-flight:
    //    periodic background refresh (`refreshInner(true)`) MUST preserve the fresh latch
    //    inside the 1s protective hold, and mismatched `trips_before` CAS never clobbers a newer seq!
    guard.tripEnospc();
    try std.testing.expectEqual(@as(u64, 2), guard.latched_trip_seq.load(.acquire));
    try std.testing.expectEqual(Stage.flood_stage, guard.refreshInner(true));
    try std.testing.expectEqual(@as(u64, 2), guard.latched_trip_seq.load(.acquire));
    try std.testing.expect(guard.latched_trip_seq.cmpxchgStrong(1, 0, .acq_rel, .acquire) != null);
    try std.testing.expectEqual(@as(u64, 2), guard.latched_trip_seq.load(.acquire));
    try std.testing.expectEqual(Stage.ok, guard.refresh());
    try std.testing.expectEqual(@as(u64, 0), guard.latched_trip_seq.load(.acquire));

    // 6. Idle node MUST skip recursive directory walks completely while `ok`.
    const scans_idle_start = guard.dir_scan_count.load(.acquire);
    try io.sleep(.fromMilliseconds(1200), .awake);
    try std.testing.expectEqual(scans_idle_start, guard.dir_scan_count.load(.acquire));

    // Marking activity triggers a scan on the next background cycle (or immediate requestRefresh).
    guard.requestRefresh();
    for (0..40) |_| {
        if (guard.dir_scan_count.load(.acquire) > scans_idle_start) break;
        try io.sleep(.fromMilliseconds(10), .awake);
    }
    try std.testing.expect(guard.dir_scan_count.load(.acquire) > scans_idle_start);
}
