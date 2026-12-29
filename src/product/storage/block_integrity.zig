//! Immutable file verification index. The owner retains the same file/mapping;
//! an index never certifies another inode or mutable input.
const std = @import("std");
const A = std.mem.Allocator;
const Hash = @import("../../protocol/sha256.zig").Sha256;
const Crc32 = @import("wimble_kernel").storage.checksum.Crc32;
/// Format unit: four 16KiB pages, bounding first-read verification amplification.
pub const block_bytes = 64 * 1024;
pub const Index = struct {
    allocator: A,
    identity: [32]u8,
    bytes: u64,
    checksums: []u32,
    checked: []std.atomic.Value(u8),
    failed: std.atomic.Value(bool) = .init(false),
    complete: std.atomic.Value(bool) = .init(false),
    remaining: std.atomic.Value(usize),

    pub fn count(bytes: u64) !usize {
        return std.math.cast(usize, bytes / block_bytes + @intFromBool(bytes % block_bytes != 0)) orelse error.IntegrityIndexTooLarge;
    }
    pub fn create(a: A, identity: [32]u8, bytes: u64, checksums: []const u32) !*Index {
        if (checksums.len != try count(bytes)) return error.CorruptIntegrityIndex;
        const self = try a.create(Index);
        errdefer a.destroy(self);
        const copied = try a.dupe(u32, checksums);
        errdefer a.free(copied);
        const checked = try a.alloc(std.atomic.Value(u8), checksums.len);
        for (checked) |*flag| flag.* = .init(0);
        self.* = .{ .allocator = a, .identity = identity, .bytes = bytes, .checksums = copied, .checked = checked, .remaining = .init(checksums.len) };
        return self;
    }
    pub fn destroy(self: *Index) void {
        const a = self.allocator;
        a.free(self.checked);
        a.free(self.checksums);
        a.destroy(self);
    }
    /// Fixed-input builder: one sequential pass computes full identity and
    /// range checksums. IO batches remain independent of checksum block size.
    pub fn captureBuilt(a: A, io: std.Io, file: std.Io.File, bytes: u64, buffer: []u8) !*Index {
        var work = try Capture.create(a, io, file, bytes, buffer);
        defer work.deinit();
        while (true) if (try work.advance()) |index| return index;
    }
    /// Owns only output-file state. Each turn authenticates one caller IO window;
    /// uses read-only mmap when available to avoid pread kernel-to-user copies.
    pub const Capture = struct {
        allocator: A,
        io: std.Io,
        file: std.Io.File,
        mapping: ?std.Io.File.MemoryMap = null,
        bytes: u64,
        buffer: []u8,
        checksums: []u32,
        whole: Hash = Hash.init(.{}),
        at: u64 = 0,
        crc: Crc32 = Crc32.init(),
        used: usize = 0,
        ordinal: usize = 0,
        pub fn create(a: A, io: std.Io, file: std.Io.File, bytes: u64, buffer: []u8) !Capture {
            if (buffer.len == 0) return error.EmptyIOBuffer;
            if (try file.length(io) != bytes) return error.CorruptVerifiedFile;
            const checksums = try a.alloc(u32, try count(bytes));
            errdefer a.free(checksums);
            const encrypted_io = @import("encrypted_io.zig").EncryptedStorageIo;
            const mapping: ?std.Io.File.MemoryMap = if (bytes > 0 and !encrypted_io.isEncryptedIo(io)) blk: {
                const len = std.math.cast(usize, bytes) orelse break :blk null;
                break :blk file.createMemoryMap(io, .{ .len = len, .protection = .{ .read = true, .write = false } }) catch null;
            } else null;
            return .{ .allocator = a, .io = io, .file = file, .mapping = mapping, .bytes = bytes, .buffer = buffer, .checksums = checksums };
        }
        pub fn advance(self: *Capture) !?*Index {
            if (self.at < self.bytes) {
                const n: usize = @intCast(@min(self.buffer.len, self.bytes - self.at));
                const slice: []const u8 = if (self.mapping) |m| blk: {
                    const start: usize = @intCast(self.at);
                    break :blk m.memory[start..][0..n];
                } else blk: {
                    if (try self.file.readPositionalAll(self.io, self.buffer[0..n], self.at) != n) return error.CorruptVerifiedFile;
                    break :blk self.buffer[0..n];
                };
                self.whole.update(slice);
                var offset: usize = 0;
                while (offset < n) {
                    const part = @min(n - offset, block_bytes - self.used);
                    self.crc.update(slice[offset..][0..part]);
                    self.used += part;
                    offset += part;
                    if (self.used == block_bytes or self.at + offset == self.bytes) {
                        self.checksums[self.ordinal] = self.crc.final();
                        self.ordinal += 1;
                        self.used = 0;
                        self.crc = Crc32.init();
                    }
                }
                self.at += n;
                return null;
            }
            const out = try Index.create(self.allocator, self.whole.finalResult(), self.bytes, self.checksums);
            for (out.checked) |*flag| flag.store(1, .release);
            out.remaining.store(0, .release);
            out.complete.store(true, .release);
            return out;
        }
        pub fn deinit(self: *Capture) void {
            if (self.mapping) |*m| m.destroy(self.io);
            self.allocator.free(self.checksums);
            self.* = undefined;
        }
    };
    /// An already authenticated fixed-input builder owns the mapped bytes.
    /// This computes ranges; it does not upgrade arbitrary external bytes.
    pub fn captureMapped(a: A, identity: [32]u8, bytes: []const u8) !*Index {
        const checksums = try a.alloc(u32, try count(bytes.len));
        defer a.free(checksums);
        for (checksums, 0..) |*hash, i| {
            const at = i * block_bytes;
            hash.* = Crc32.hash(bytes[at..@min(bytes.len, at + block_bytes)]);
        }
        const self = try create(a, identity, bytes.len, checksums);
        for (self.checked) |*flag| flag.store(1, .release);
        self.remaining.store(0, .release);
        self.complete.store(true, .release);
        return self;
    }
    fn bounds(self: *const Index, at: u64, length: u64) !void {
        if (at > self.bytes or length > self.bytes - at) return error.CorruptVerifiedFile;
    }
    fn check(self: *Index, i: usize, bytes: []const u8) !void {
        if (Crc32.hash(bytes) != self.checksums[i]) {
            self.failed.store(true, .release);
            return error.CorruptVerifiedBlock;
        }
        if (self.checked[i].swap(1, .acq_rel) == 0) {
            if (self.remaining.fetchSub(1, .acq_rel) == 1) self.complete.store(true, .release);
        }
    }
    /// The range is about to be consumed by CRC. Advise that bounded range,
    /// never the remainder of a file or an anonymous testing allocation.
    pub fn verifyMapping(self: *Index, mapping: *const std.Io.File.MemoryMap, at: u64, length: u64) !void {
        return self.verifyRange(mapping.memory, at, length, mapping.section != null);
    }
    fn verifyRange(self: *Index, bytes: []const u8, at: u64, length: u64, read_ahead: bool) !void {
        if (bytes.len != self.bytes) return error.CorruptVerifiedFile;
        try self.bounds(at, length);
        if (self.failed.load(.acquire)) return error.CorruptVerifiedBlock;
        if (length == 0 or self.complete.load(.acquire)) return;
        const begin: usize = @intCast(at / block_bytes);
        const end: usize = @intCast((at + length - 1) / block_bytes + 1);
        for (begin..end) |i| {
            if (self.checked[i].load(.acquire) != 0) continue;
            const start = i * block_bytes;
            const end_ = @min(bytes.len, start + block_bytes);
            if (comptime @import("builtin").os.tag == .macos or @import("builtin").os.tag == .linux) {
                if (read_ahead) std.posix.madvise(@alignCast(@constCast(bytes.ptr + start)), end_ - start, std.posix.MADV.WILLNEED) catch {};
            }
            try self.check(i, bytes[start..end_]);
        }
    }
    noinline fn verifyBlock(self: *Index, io: std.Io, file: std.Io.File, i: usize) !void {
        var buffer: [block_bytes]u8 = undefined;
        const start: u64 = @as(u64, i) * block_bytes;
        const n: usize = @intCast(@min(block_bytes, self.bytes - start));
        if (try file.readPositionalAll(io, buffer[0..n], start) != n) return error.CorruptVerifiedFile;
        try self.check(i, buffer[0..n]);
    }
    pub fn verifyFile(self: *Index, io: std.Io, file: std.Io.File, at: u64, length: u64) !void {
        try self.bounds(at, length);
        if (self.failed.load(.acquire)) return error.CorruptVerifiedBlock;
        if (length == 0 or self.complete.load(.acquire)) return;
        const begin: usize = @intCast(at / block_bytes);
        const end: usize = @intCast((at + length - 1) / block_bytes + 1);
        for (begin..end) |i| if (self.checked[i].load(.acquire) == 0) try self.verifyBlock(io, file, i);
    }
};

test "file integrity index binds checksums and rejects unread corrupted blocks via verifyMapping" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const bytes = try a.alloc(u8, block_bytes + 17);
    defer a.free(bytes);
    @memset(bytes, 19);
    const built = try Index.captureMapped(a, @splat(3), bytes);
    defer built.destroy();
    const opened = try Index.create(a, @splat(3), bytes.len, built.checksums);
    defer opened.destroy();
    const file = try tmp.dir.createFile(io, "mapped", .{ .read = true });
    defer file.close(io);
    try file.writePositionalAll(io, bytes, 0);
    var mapping = try file.createMemoryMap(io, .{ .len = bytes.len, .protection = .{ .read = true, .write = false } });
    defer mapping.destroy(io);
    try opened.verifyMapping(&mapping, 0, 8);
    try file.writePositionalAll(io, &.{19 ^ 1}, block_bytes);
    var damaged = try file.createMemoryMap(io, .{ .len = bytes.len, .protection = .{ .read = true, .write = false } });
    defer damaged.destroy(io);
    try std.testing.expectError(error.CorruptVerifiedBlock, opened.verifyMapping(&damaged, block_bytes, 1));
    try std.testing.expectError(error.CorruptVerifiedFile, opened.verifyMapping(&damaged, bytes.len, 1));
    try std.testing.expectError(error.CorruptIntegrityIndex, Index.create(a, @splat(3), bytes.len, built.checksums[0..1]));
}

test "file integrity captureBuilt streams across small buffers and verifyFile rejects damaged IO" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const file = try tmp.dir.createFile(io, "immutable", .{ .read = true });
    defer file.close(io);
    const input = try a.alloc(u8, block_bytes + 17);
    defer a.free(input);
    @memset(input, 31);
    try file.writePositionalAll(io, input, 0);
    var identity: [32]u8 = undefined;
    Hash.hash(input, &identity, .{});
    var scratch: [4093]u8 = undefined;
    const captured = try Index.captureBuilt(a, io, file, input.len, &scratch);
    defer captured.destroy();
    try std.testing.expectEqualSlices(u8, &identity, &captured.identity);
    const opened = try Index.create(a, identity, input.len, captured.checksums);
    defer opened.destroy();
    try opened.verifyFile(io, file, 0, 4);
    try file.writePositionalAll(io, &.{99}, block_bytes + 5);
    try std.testing.expectError(error.CorruptVerifiedBlock, opened.verifyFile(io, file, block_bytes + 3, 4));
}
