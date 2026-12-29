//! File and namespace barriers run only on storage workers, never a Raft turn.
const std = @import("std");
const builtin = @import("builtin");
const sim_io = @import("sim_io.zig");

pub fn file(io: std.Io, value: std.Io.File) !void {
    if (sim_io.isSimIo(io)) return value.sync(io);
    if (comptime builtin.os.tag.isDarwin()) {
        // F_FULLFSYNC includes fsync and the drive-cache flush. A preceding
        // fsync repeats the filesystem barrier without adding durability.
        while (true) switch (std.posix.errno(std.posix.system.fcntl(value.handle, std.posix.F.FULLFSYNC, @as(c_int, 0)))) {
            .SUCCESS => return,
            .INTR => continue,
            .NOSPC => return error.NoSpaceLeft,
            .DQUOT => return error.DiskQuota,
            .IO => return error.InputOutput,
            else => return error.StableBarrierFailed,
        };
    } else if (comptime builtin.os.tag == .linux) {
        // fdatasync(2) guarantees file data and retrieval-essential metadata
        // (file size and allocated extents) reach stable storage while avoiding
        // redundant inode mtime-only journal flushes on WAL/segment appends.
        while (true) switch (std.os.linux.errno(std.os.linux.fdatasync(value.handle))) {
            .SUCCESS => return,
            .INTR => continue,
            .NOSPC => return error.NoSpaceLeft,
            .DQUOT => return error.DiskQuota,
            .IO => return error.InputOutput,
            else => return error.StableBarrierFailed,
        };
    } else try value.sync(io);
}

pub fn directory(io: std.Io, value: std.Io.Dir) !void {
    if (sim_io.isSimIo(io)) {
        const handle = std.Io.File{ .handle = value.handle, .flags = .{ .nonblocking = false } };
        return handle.sync(io);
    }
    if (comptime builtin.os.tag == .linux) {
        // On Linux, `openDir`/`createDirPathOpen` without `.iterate = true` opens an
        // `O_PATH` descriptor which rejects `fsync(2)` with `EBADF`; reopen `"."` with
        // `.iterate = true` (`O_RDONLY | O_DIRECTORY`) so metadata barriers succeed.
        // Directory entry durability always uses full `fsync(2)`, never `fdatasync(2)`.
        var sync_dir = try value.openDir(io, ".", .{ .iterate = true });
        defer sync_dir.close(io);
        const handle = std.Io.File{ .handle = sync_dir.handle, .flags = .{ .nonblocking = false } };
        try handle.sync(io);
        return;
    }
    const handle = std.Io.File{ .handle = value.handle, .flags = .{ .nonblocking = false } };
    try handle.sync(io);
}
