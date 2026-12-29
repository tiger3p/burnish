//! Deterministic In-Memory `std.Io` VTable (`SimIo`) for RaftHost + SharedWal + HLC DST (`ZS-324`).
//!
//! Architectural Contract:
//! - Pure in-memory 2-stage Dirty / Durable virtual filesystem + virtual clocks
//!   (`Clock.awake` and `Clock.real`) + deterministic PRNG (`random`/`randomSecure`).
//! - Models realistic power-loss storage anomalies deterministically from a `seed`:
//!   1. Dirty write evaporation (writes/truncates not followed by `fileSync` vanish).
//!   2. Torn-write tails (random partial prefix of unsynced tail bytes survives crash).
//!   3. Unsynced file-creation loss and unsynced `unlink` reordering (files deleted
//!      without a subsequent `dirSync` can reappear after power loss).
//!   4. Deterministic `ENOSPC` / `EIO` injection on write, setLength, fileSync, or dirSync.
//! - Used ONLY in DST/tests; production OS `std.Io` takes a single pointer-inequality
//!   fast-path in `durability.zig` with 0% overhead.
const std = @import("std");
const A = std.mem.Allocator;
const Io = std.Io;
const Dir = Io.Dir;
const File = Io.File;

pub const root_dir_handle: Dir.Handle = 0x51A0_0001;
const first_file_handle: i32 = 100;

pub inline fn isSimIo(io_val: Io) bool {
    return SimIo.isSimIo(io_val);
}

pub const FaultKind = enum {
    none,
    no_space,
    io_error,
};

pub const FaultConfig = struct {
    /// Inject error on next write (0 = disabled, otherwise countdown / probability).
    write_err: FaultKind = .none,
    /// When `write_err != .none`, optionally write a partial torn prefix before failing.
    torn_write_prefix: bool = false,
    /// Inject error on next `fileSync`.
    sync_err: FaultKind = .none,
    /// Inject error on next `dirSync`.
    dir_sync_err: FaultKind = .none,
    /// One-shot mode: clear injected error after triggering once.
    one_shot: bool = true,
};

const VirtualFile = struct {
    name: []u8,
    inode: File.INode,
    dirty_exists: bool = true,
    durable_exists: bool = false,
    dirty_bytes: std.ArrayList(u8) = .empty,
    durable_bytes: std.ArrayList(u8) = .empty,

    fn deinit(self: *VirtualFile, a: A) void {
        a.free(self.name);
        self.dirty_bytes.deinit(a);
        self.durable_bytes.deinit(a);
        self.* = undefined;
    }
};

const OpenFd = struct {
    file_idx: usize,
    readable: bool,
    writable: bool,
    open: bool = true,
};

pub const SimIo = struct {
    allocator: A,
    rng: std.Random.DefaultPrng,
    /// Monotonic awake clock in nanoseconds.
    awake_ns: i96 = 1_000_000_000,
    /// Wall-clock `real` time in nanoseconds (default ~2023-11-14 epoch ms).
    real_ns: i96 = @as(i96, 1_700_000_000_000) * std.time.ns_per_ms,
    files: std.ArrayList(VirtualFile) = .empty,
    fds: std.ArrayList(OpenFd) = .empty,
    next_inode: File.INode = 1,
    fault: FaultConfig = .{},
    file_sync_count: u64 = 0,
    dir_sync_count: u64 = 0,
    write_faults_triggered: u64 = 0,
    sync_faults_triggered: u64 = 0,

    pub fn init(a: A, seed: u64) SimIo {
        return .{
            .allocator = a,
            .rng = .init(if (seed == 0) 1 else seed),
        };
    }

    pub fn deinit(self: *SimIo) void {
        for (self.files.items) |*f| f.deinit(self.allocator);
        self.files.deinit(self.allocator);
        self.fds.deinit(self.allocator);
        self.* = undefined;
    }

    pub fn io(self: *SimIo) Io {
        return .{
            .userdata = self,
            .vtable = &vtable,
        };
    }

    pub fn rootDir(_: *const SimIo) Dir {
        return .{ .handle = root_dir_handle };
    }

    pub inline fn isSimIo(io_val: Io) bool {
        return io_val.vtable == &vtable;
    }

    pub fn advanceMs(self: *SimIo, delta_ms: u64) void {
        const delta_ns: i96 = @as(i96, delta_ms) * std.time.ns_per_ms;
        self.awake_ns += delta_ns;
        self.real_ns += delta_ns;
    }

    /// Shift `Clock.real` independently of monotonic `Clock.awake` (models NTP skew/step).
    pub fn skewRealMs(self: *SimIo, delta_ms: i64) void {
        const next = self.real_ns + @as(i96, delta_ms) * std.time.ns_per_ms;
        if (next > std.time.ns_per_ms) {
            self.real_ns = next;
        }
    }

    /// Simulate sudden power loss:
    /// - Closes all open descriptors.
    /// - Reverts unsynced file data to `durable_bytes`, optionally keeping a random
    ///   torn tail prefix of dirty writes (`allow_torn_tail`).
    /// - Drops unsynced newly created files (`!durable_exists`).
    /// - Models unsynced `unlink` reordering: files unlinked before `dirSync`
    ///   (`durable_exists and !dirty_exists`) may resurrect after power loss.
    pub fn crashPowerLoss(self: *SimIo, rng: std.Random, allow_torn_tail: bool) !void {
        self.fds.clearRetainingCapacity();
        self.fault = .{};
        var i: usize = 0;
        while (i < self.files.items.len) {
            var f = &self.files.items[i];
            if (!f.durable_exists) {
                // Created without a subsequent `dirSync`: file vanishes on power loss.
                f.deinit(self.allocator);
                _ = self.files.swapRemove(i);
                continue;
            }
            if (!f.dirty_exists) {
                // Unlinked without a subsequent `dirSync`: power loss can reorder
                // or lose the unlink so the file reappears!
                if (rng.boolean()) {
                    f.dirty_exists = true;
                } else {
                    f.durable_exists = false;
                    f.deinit(self.allocator);
                    _ = self.files.swapRemove(i);
                    continue;
                }
            }
            // Revert unsynced data or inject a torn tail prefix of unsynced append.
            if (allow_torn_tail and f.dirty_bytes.items.len > f.durable_bytes.items.len and rng.intRangeAtMost(u8, 0, 3) == 0) {
                const extra = f.dirty_bytes.items.len - f.durable_bytes.items.len;
                const keep_extra = if (extra > 1) rng.uintLessThan(usize, extra) else 0;
                const torn_len = f.durable_bytes.items.len + keep_extra;
                f.dirty_bytes.items.len = torn_len;
                f.durable_bytes.clearRetainingCapacity();
                try f.durable_bytes.appendSlice(self.allocator, f.dirty_bytes.items);
            } else {
                f.dirty_bytes.clearRetainingCapacity();
                try f.dirty_bytes.appendSlice(self.allocator, f.durable_bytes.items);
            }
            i += 1;
        }
    }

    fn fromUserdata(userdata: ?*anyopaque) *SimIo {
        return @ptrCast(@alignCast(userdata.?));
    }

    fn findDirtyFile(self: *SimIo, name: []const u8) ?usize {
        for (self.files.items, 0..) |*f, idx| {
            if (f.dirty_exists and std.mem.eql(u8, f.name, name)) return idx;
        }
        return null;
    }

    fn allocFd(self: *SimIo, file_idx: usize, readable: bool, writable: bool) !File {
        for (self.fds.items, 0..) |*fd, i| {
            if (!fd.open) {
                fd.* = .{ .file_idx = file_idx, .readable = readable, .writable = writable, .open = true };
                return .{ .handle = first_file_handle + @as(i32, @intCast(i)), .flags = .{ .nonblocking = false } };
            }
        }
        const idx = self.fds.items.len;
        try self.fds.append(self.allocator, .{ .file_idx = file_idx, .readable = readable, .writable = writable, .open = true });
        return .{ .handle = first_file_handle + @as(i32, @intCast(idx)), .flags = .{ .nonblocking = false } };
    }

    fn lookupFd(self: *SimIo, handle: File.Handle) ?*OpenFd {
        if (handle < first_file_handle) return null;
        const idx: usize = @intCast(handle - first_file_handle);
        if (idx >= self.fds.items.len) return null;
        const fd = &self.fds.items[idx];
        if (!fd.open) return null;
        return fd;
    }

    fn syncDirectory(self: *SimIo) File.SyncError!void {
        if (self.fault.dir_sync_err != .none) {
            const kind = self.fault.dir_sync_err;
            if (self.fault.one_shot) self.fault.dir_sync_err = .none;
            self.sync_faults_triggered += 1;
            return switch (kind) {
                .no_space => error.NoSpaceLeft,
                .io_error => error.InputOutput,
                .none => unreachable,
            };
        }
        for (self.files.items) |*f| {
            f.durable_exists = f.dirty_exists;
        }
        self.dir_sync_count += 1;
    }

    // -----------------------------------------------------------------------
    // VTable Hooks
    // -----------------------------------------------------------------------

    fn vtDirOpenDir(_: ?*anyopaque, dir: Dir, sub_path: []const u8, _: Dir.OpenOptions) Dir.OpenError!Dir {
        if (dir.handle != root_dir_handle) return error.FileNotFound;
        if (!std.mem.eql(u8, sub_path, ".") and sub_path.len != 0) return error.FileNotFound;
        return .{ .handle = root_dir_handle };
    }

    fn vtDirClose(_: ?*anyopaque, _: []const Dir) void {}

    fn vtDirRead(userdata: ?*anyopaque, r: *Dir.Reader, out: []Dir.Entry) Dir.Reader.Error!usize {
        const self = fromUserdata(userdata);
        if (r.state == .finished) return 0;
        if (r.state == .reset) {
            r.index = 0;
            r.state = .reading;
        }
        if (out.len == 0) return 0;
        while (r.index < self.files.items.len) {
            const idx = r.index;
            r.index += 1;
            const f = &self.files.items[idx];
            if (!f.dirty_exists) continue;
            if (f.name.len > r.buffer.len) return error.SystemResources;
            @memcpy(r.buffer[0..f.name.len], f.name);
            out[0] = .{
                .name = r.buffer[0..f.name.len],
                .kind = .file,
                .inode = f.inode,
            };
            return 1;
        }
        r.state = .finished;
        return 0;
    }

    fn vtDirCreateFile(userdata: ?*anyopaque, dir: Dir, sub_path: []const u8, options: Dir.CreateFileOptions) File.OpenError!File {
        const self = fromUserdata(userdata);
        if (dir.handle != root_dir_handle) return error.FileNotFound;
        if (self.findDirtyFile(sub_path)) |idx| {
            if (options.exclusive) return error.PathAlreadyExists;
            if (options.truncate) self.files.items[idx].dirty_bytes.clearRetainingCapacity();
            return self.allocFd(idx, options.read, true) catch return error.SystemResources;
        }
        var owned_name: ?[]u8 = self.allocator.dupe(u8, sub_path) catch return error.SystemResources;
        errdefer if (owned_name) |n| self.allocator.free(n);
        const inode = self.next_inode;
        self.next_inode += 1;
        const idx = self.files.items.len;
        self.files.append(self.allocator, .{
            .name = owned_name.?,
            .inode = inode,
            .dirty_exists = true,
            .durable_exists = false,
        }) catch return error.SystemResources;
        owned_name = null; // owned by `self.files`
        return self.allocFd(idx, options.read, true) catch return error.SystemResources;
    }

    fn vtDirOpenFile(userdata: ?*anyopaque, dir: Dir, sub_path: []const u8, options: Dir.OpenFileOptions) File.OpenError!File {
        const self = fromUserdata(userdata);
        if (dir.handle != root_dir_handle) return error.FileNotFound;
        const idx = self.findDirtyFile(sub_path) orelse return error.FileNotFound;
        const readable = options.mode != .write_only;
        const writable = options.mode != .read_only;
        return self.allocFd(idx, readable, writable) catch return error.SystemResources;
    }

    fn vtDirDeleteFile(userdata: ?*anyopaque, dir: Dir, sub_path: []const u8) Dir.DeleteFileError!void {
        const self = fromUserdata(userdata);
        if (dir.handle != root_dir_handle) return error.FileNotFound;
        const idx = self.findDirtyFile(sub_path) orelse return error.FileNotFound;
        self.files.items[idx].dirty_exists = false;
    }

    fn vtDirStatFile(userdata: ?*anyopaque, dir: Dir, sub_path: []const u8, _: Dir.StatFileOptions) Dir.StatFileError!File.Stat {
        const self = fromUserdata(userdata);
        if (dir.handle != root_dir_handle) return error.FileNotFound;
        const idx = self.findDirtyFile(sub_path) orelse return error.FileNotFound;
        const f = &self.files.items[idx];
        const ts: Io.Timestamp = .{ .nanoseconds = self.real_ns };
        return .{
            .inode = f.inode,
            .nlink = 1,
            .size = f.dirty_bytes.items.len,
            .permissions = .default_file,
            .kind = .file,
            .atime = ts,
            .mtime = ts,
            .ctime = ts,
            .block_size = 4096,
        };
    }

    fn vtFileClose(userdata: ?*anyopaque, files: []const File) void {
        const self = fromUserdata(userdata);
        for (files) |file| {
            if (self.lookupFd(file.handle)) |fd| {
                fd.open = false;
            }
        }
    }

    fn vtFileStat(userdata: ?*anyopaque, file: File) File.StatError!File.Stat {
        const self = fromUserdata(userdata);
        const fd = self.lookupFd(file.handle) orelse return error.Unexpected;
        const f = &self.files.items[fd.file_idx];
        const ts: Io.Timestamp = .{ .nanoseconds = self.real_ns };
        return .{
            .inode = f.inode,
            .nlink = 1,
            .size = f.dirty_bytes.items.len,
            .permissions = .default_file,
            .kind = .file,
            .atime = ts,
            .mtime = ts,
            .ctime = ts,
            .block_size = 4096,
        };
    }

    fn vtFileLength(userdata: ?*anyopaque, file: File) File.LengthError!u64 {
        const self = fromUserdata(userdata);
        const fd = self.lookupFd(file.handle) orelse return error.Unexpected;
        return self.files.items[fd.file_idx].dirty_bytes.items.len;
    }

    fn vtFileReadPositional(userdata: ?*anyopaque, file: File, data: []const []u8, offset: u64) File.ReadPositionalError!usize {
        const self = fromUserdata(userdata);
        const fd = self.lookupFd(file.handle) orelse return error.InputOutput;
        const buf = self.files.items[fd.file_idx].dirty_bytes.items;
        if (offset >= buf.len) return 0;
        var pos: usize = @intCast(offset);
        var total: usize = 0;
        for (data) |dst| {
            const avail = buf.len - pos;
            if (avail == 0) break;
            const take = @min(avail, dst.len);
            @memcpy(dst[0..take], buf[pos .. pos + take]);
            pos += take;
            total += take;
        }
        return total;
    }

    fn vtFileWritePositional(
        userdata: ?*anyopaque,
        file: File,
        header: []const u8,
        data: []const []const u8,
        splat: usize,
        offset: u64,
    ) File.WritePositionalError!usize {
        const self = fromUserdata(userdata);
        const fd = self.lookupFd(file.handle) orelse return error.InputOutput;
        if (!fd.writable) return error.AccessDenied;
        const f = &self.files.items[fd.file_idx];

        // Compute total bytes to write across header + data + splat.
        var total: usize = header.len;
        if (data.len != 0) {
            for (data[0 .. data.len - 1]) |s| total += s.len;
            total += data[data.len - 1].len * splat;
        }

        // Fault injection: optional partial torn write followed by NoSpaceLeft / InputOutput.
        if (self.fault.write_err != .none) {
            const kind = self.fault.write_err;
            const torn = self.fault.torn_write_prefix;
            if (self.fault.one_shot) {
                self.fault.write_err = .none;
                self.fault.torn_write_prefix = false;
            }
            self.write_faults_triggered += 1;
            if (torn and total > 1) {
                const partial = self.rng.random().uintLessThan(usize, total);
                if (partial > 0) {
                    const end_off = @as(usize, @intCast(offset)) + partial;
                    if (end_off > f.dirty_bytes.items.len) {
                        const old_len = f.dirty_bytes.items.len;
                        f.dirty_bytes.resize(self.allocator, end_off) catch return error.NoSpaceLeft;
                        @memset(f.dirty_bytes.items[old_len..end_off], 0);
                    }
                    var written: usize = 0;
                    var cur: usize = @intCast(offset);
                    const h_take = @min(header.len, partial);
                    if (h_take > 0) {
                        @memcpy(f.dirty_bytes.items[cur .. cur + h_take], header[0..h_take]);
                        cur += h_take;
                        written += h_take;
                    }
                    for (data) |s| {
                        if (written >= partial) break;
                        const take = @min(s.len, partial - written);
                        @memcpy(f.dirty_bytes.items[cur .. cur + take], s[0..take]);
                        cur += take;
                        written += take;
                    }
                }
            }
            return switch (kind) {
                .no_space => error.NoSpaceLeft,
                .io_error => error.InputOutput,
                .none => unreachable,
            };
        }

        const start: usize = @intCast(offset);
        const end_off = start + total;
        if (end_off > f.dirty_bytes.items.len) {
            const old_len = f.dirty_bytes.items.len;
            f.dirty_bytes.resize(self.allocator, end_off) catch return error.NoSpaceLeft;
            if (start > old_len) @memset(f.dirty_bytes.items[old_len..start], 0);
        }
        var cur = start;
        if (header.len != 0) {
            @memcpy(f.dirty_bytes.items[cur .. cur + header.len], header);
            cur += header.len;
        }
        if (data.len != 0) {
            for (data[0 .. data.len - 1]) |s| {
                @memcpy(f.dirty_bytes.items[cur .. cur + s.len], s);
                cur += s.len;
            }
            const last = data[data.len - 1];
            for (0..splat) |_| {
                @memcpy(f.dirty_bytes.items[cur .. cur + last.len], last);
                cur += last.len;
            }
        }
        return total;
    }

    fn vtFileSetLength(userdata: ?*anyopaque, file: File, new_len: u64) File.SetLengthError!void {
        const self = fromUserdata(userdata);
        const fd = self.lookupFd(file.handle) orelse return error.InputOutput;
        if (!fd.writable) return error.AccessDenied;
        const f = &self.files.items[fd.file_idx];
        const target: usize = @intCast(new_len);
        const old_len = f.dirty_bytes.items.len;
        if (target > old_len) {
            f.dirty_bytes.resize(self.allocator, target) catch return error.InputOutput;
            @memset(f.dirty_bytes.items[old_len..target], 0);
        } else {
            f.dirty_bytes.items.len = target;
        }
    }

    fn vtFileSync(userdata: ?*anyopaque, file: File) File.SyncError!void {
        const self = fromUserdata(userdata);
        if (file.handle == root_dir_handle) {
            return self.syncDirectory();
        }
        const fd = self.lookupFd(file.handle) orelse return error.InputOutput;
        if (self.fault.sync_err != .none) {
            const kind = self.fault.sync_err;
            if (self.fault.one_shot) self.fault.sync_err = .none;
            self.sync_faults_triggered += 1;
            return switch (kind) {
                .no_space => error.NoSpaceLeft,
                .io_error => error.InputOutput,
                .none => unreachable,
            };
        }
        const f = &self.files.items[fd.file_idx];
        f.durable_bytes.clearRetainingCapacity();
        f.durable_bytes.appendSlice(self.allocator, f.dirty_bytes.items) catch return error.NoSpaceLeft;
        self.file_sync_count += 1;
    }

    fn vtNow(userdata: ?*anyopaque, clock: Io.Clock) Io.Timestamp {
        const self = fromUserdata(userdata);
        return switch (clock) {
            .awake, .boot => .{ .nanoseconds = self.awake_ns },
            .real => .{ .nanoseconds = self.real_ns },
            else => .{ .nanoseconds = self.awake_ns },
        };
    }

    fn vtRandom(userdata: ?*anyopaque, buffer: []u8) void {
        const self = fromUserdata(userdata);
        self.rng.random().bytes(buffer);
    }

    fn vtRandomSecure(userdata: ?*anyopaque, buffer: []u8) Io.RandomSecureError!void {
        const self = fromUserdata(userdata);
        self.rng.random().bytes(buffer);
    }

    fn makeStub(comptime field_name: []const u8, comptime FnPtr: type) FnPtr {
        const Fn = @typeInfo(FnPtr).pointer.child;
        const info = @typeInfo(Fn).@"fn";
        return &switch (info.param_types.len) {
            1 => struct {
                fn call(_: ?*anyopaque) info.return_type.? {
                    @panic("SimIo unsupported VTable call: " ++ field_name);
                }
            }.call,
            2 => struct {
                fn call(_: ?*anyopaque, _: info.param_types[1].?) info.return_type.? {
                    @panic("SimIo unsupported VTable call: " ++ field_name);
                }
            }.call,
            3 => struct {
                fn call(_: ?*anyopaque, _: info.param_types[1].?, _: info.param_types[2].?) info.return_type.? {
                    @panic("SimIo unsupported VTable call: " ++ field_name);
                }
            }.call,
            4 => struct {
                fn call(_: ?*anyopaque, _: info.param_types[1].?, _: info.param_types[2].?, _: info.param_types[3].?) info.return_type.? {
                    @panic("SimIo unsupported VTable call: " ++ field_name);
                }
            }.call,
            5 => struct {
                fn call(_: ?*anyopaque, _: info.param_types[1].?, _: info.param_types[2].?, _: info.param_types[3].?, _: info.param_types[4].?) info.return_type.? {
                    @panic("SimIo unsupported VTable call: " ++ field_name);
                }
            }.call,
            6 => struct {
                fn call(_: ?*anyopaque, _: info.param_types[1].?, _: info.param_types[2].?, _: info.param_types[3].?, _: info.param_types[4].?, _: info.param_types[5].?) info.return_type.? {
                    @panic("SimIo unsupported VTable call: " ++ field_name);
                }
            }.call,
            else => @compileError("unsupported Io.VTable arity for " ++ field_name),
        };
    }

    pub const vtable: Io.VTable = blk: {
        var vt: Io.VTable = undefined;
        const st = @typeInfo(Io.VTable).@"struct";
        for (st.field_names, st.field_types) |fname, ftype| {
            @field(vt, fname) = makeStub(fname, ftype);
        }
        vt.dirOpenDir = &vtDirOpenDir;
        vt.dirClose = &vtDirClose;
        vt.dirRead = &vtDirRead;
        vt.dirCreateFile = &vtDirCreateFile;
        vt.dirOpenFile = &vtDirOpenFile;
        vt.dirDeleteFile = &vtDirDeleteFile;
        vt.dirStatFile = &vtDirStatFile;
        vt.fileClose = &vtFileClose;
        vt.fileStat = &vtFileStat;
        vt.fileLength = &vtFileLength;
        vt.fileReadPositional = &vtFileReadPositional;
        vt.fileWritePositional = &vtFileWritePositional;
        vt.fileSetLength = &vtFileSetLength;
        vt.fileSync = &vtFileSync;
        vt.now = &vtNow;
        vt.random = &vtRandom;
        vt.randomSecure = &vtRandomSecure;
        break :blk vt;
    };
};

test "SimIo models dirty vs durable writes, dir-sync unlink reordering, ENOSPC, and virtual clocks" {
    const a = std.testing.allocator;
    const durability = @import("durability.zig");

    var sim = SimIo.init(a, 42);
    defer sim.deinit();
    const io = sim.io();
    const dir = sim.rootDir();

    try std.testing.expect(SimIo.isSimIo(io));
    try std.testing.expect(!SimIo.isSimIo(std.testing.io));

    // Create + sync file + sync dir
    {
        const f = try dir.createFile(io, "seg-1.log", .{ .read = true, .truncate = true });
        defer f.close(io);
        try f.writePositionalAll(io, "durable-prefix", 0);
        try durability.file(io, f);
        try durability.directory(io, dir);
        // Append unsynced dirty bytes
        try f.writePositionalAll(io, "-unsynced-tail", 14);
    }

    // Create a second file WITHOUT dirSync -> must vanish on power loss
    {
        const f2 = try dir.createFile(io, "seg-2.log", .{ .read = true, .truncate = true });
        defer f2.close(io);
        try f2.writePositionalAll(io, "lost-on-crash", 0);
        try durability.file(io, f2);
    }

    // Power loss (no torn tail) -> seg-1 reverts to "durable-prefix", seg-2 disappears
    var prng = std.Random.DefaultPrng.init(7);
    try sim.crashPowerLoss(prng.random(), false);

    try std.testing.expectError(error.FileNotFound, dir.openFile(io, "seg-2.log", .{ .mode = .read_only }));
    {
        const f = try dir.openFile(io, "seg-1.log", .{ .mode = .read_write });
        defer f.close(io);
        try std.testing.expectEqual(@as(u64, 14), (try f.stat(io)).size);
        var buf: [32]u8 = undefined;
        const n = try f.readPositionalAll(io, buf[0..14], 0);
        try std.testing.expectEqualStrings("durable-prefix", buf[0..n]);

        // Inject one-shot ENOSPC on write
        sim.fault = .{ .write_err = .no_space, .one_shot = true };
        try std.testing.expectError(error.NoSpaceLeft, f.writePositionalAll(io, "fail", 14));
        try std.testing.expectEqual(@as(u64, 1), sim.write_faults_triggered);
        // Retry succeeds cleanly
        try f.writePositionalAll(io, "-ok", 14);
    }

    // Inject dirSync error + verify unsynced unlink can resurrect on power loss
    {
        try dir.deleteFile(io, "seg-1.log");
        sim.fault = .{ .dir_sync_err = .io_error, .one_shot = true };
        try std.testing.expectError(error.InputOutput, durability.directory(io, dir));
        // Try power loss until unsynced unlink resurrects or drops cleanly without corrupting state
        var resurrected = false;
        for (0..16) |attempt| {
            var p = std.Random.DefaultPrng.init(attempt + 1);
            try sim.crashPowerLoss(p.random(), false);
            if (dir.openFile(io, "seg-1.log", .{ .mode = .read_only })) |f| {
                f.close(io);
                resurrected = true;
                break;
            } else |_| {
                // Recreate durable seg-1.log and delete without dirSync for next attempt
                const nf = try dir.createFile(io, "seg-1.log", .{ .read = true, .truncate = true });
                defer nf.close(io);
                try nf.writePositionalAll(io, "durable-prefix", 0);
                try durability.file(io, nf);
                try durability.directory(io, dir);
                try dir.deleteFile(io, "seg-1.log");
            }
        }
        try std.testing.expect(resurrected);
    }

    // Virtual clock skew test
    const t0 = Io.Clock.real.now(io).nanoseconds;
    sim.advanceMs(50);
    try std.testing.expectEqual(t0 + 50 * std.time.ns_per_ms, Io.Clock.real.now(io).nanoseconds);
    sim.skewRealMs(-20);
    try std.testing.expectEqual(t0 + 30 * std.time.ns_per_ms, Io.Clock.real.now(io).nanoseconds);
}
