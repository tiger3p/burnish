//! Derived run directory lifetime, independent of the mutable Writer lifetime.
//! Release runs on IO/reclaim after every physical image borrow has ended.
const std = @import("std");
const envs = @import("../../runtime/environment.zig");
const account = @import("account.zig");
const RamStore = @import("wimble_kernel").index.catalog.directory.RamStore;
pub const Files = struct {
    environment: ?envs.Lease,
    references: std.atomic.Value(usize) = .init(1),
    directory: std.Io.Dir,
    name: []u8,
    parent: ?*Files = null,
    /// Temporary namespaces are deleted here. Borrowed namespaces belong to
    /// an external persistent owner; children pin their parent, the root owns
    /// the external lease. Memory namespaces own a Core `RamStore` (charged
    /// directly to heap `Budget`, never `Account.disk`) released once every
    /// Unit, Part, and NativeBase borrowing it ends.
    namespace: union(enum) { temporary, borrowed: ?envs.Cleanup, memory: *RamStore } = .temporary,
    reservation: ?account.Reservation = null,
    prepaid: ?account.Reservation = null,
    resource_mutex: std.Io.Mutex = .init,
    /// Exclusive NativeLane turn, before append. Final file owner returns the
    /// charge only after every physical image using the run has ended.
    pub fn charge(self: *Files, reservation: *?account.Reservation) !void {
        const next = reservation.*.?;
        if (self.namespace == .borrowed and next.needs.disk != 0) return error.ImmutableFileNamespace;
        if (self.reservation) |*held| {
            if (held.account != next.account) return error.NativeAccountMismatch;
            const disk = try std.math.add(u64, held.needs.disk, next.needs.disk);
            const mapping = try std.math.add(u64, held.needs.mapping, next.needs.mapping);
            held.needs = .{ .disk = disk, .mapping = mapping };
            // Both reservations are already charged. Merge their release
            // obligation, returning only the redundant account owner reference.
            next.account.release();
        } else self.reservation = next;
        reservation.* = null;
    }
    /// For incrementally generated immutable output. Each write/map obtains
    /// real credit before touching that resource. Namespace destruction owns
    /// disk rollback; mapping release follows actual unmap in Core.
    pub fn admission(self: *Files, book: *account.Account) !@import("wimble_kernel").index.catalog.directory.Admission {
        if (self.namespace == .borrowed) return error.ImmutableFileNamespace;
        var initial: ?account.Reservation = try book.reserve(.{});
        defer account.Reservation.release(&initial);
        try self.charge(&initial);
        return .{ .context = self, .acquire = acquireResource, .release_mapping = releaseMapping };
    }
    /// Exclusive producer reserves a whole bounded stage before IO. Callbacks
    /// transfer only real growth into the file lifetime; unused credit is not
    /// a file and is returned when that producer finishes, including failure.
    pub fn prepay(self: *Files, reservation: *?account.Reservation) !void {
        if (self.namespace == .borrowed) return error.ImmutableFileNamespace;
        self.resource_mutex.lockUncancelable(self.environment.?.io());
        defer self.resource_mutex.unlock(self.environment.?.io());
        if (self.prepaid != null) return error.NativeStageInUse;
        const next = reservation.* orelse return error.MissingNativeReservation;
        if (self.reservation == null or self.reservation.?.account != next.account) return error.NativeAccountMismatch;
        self.prepaid = next;
        reservation.* = null;
    }
    pub fn finishPrepaid(self: *Files) void {
        self.resource_mutex.lockUncancelable(self.environment.?.io());
        defer self.resource_mutex.unlock(self.environment.?.io());
        account.Reservation.release(&self.prepaid);
    }
    fn acquireResource(pointer: *anyopaque, kind: @import("wimble_kernel").index.catalog.directory.Admission.Kind, bytes: u64) !void {
        const self: *Files = @ptrCast(@alignCast(pointer));
        self.resource_mutex.lockUncancelable(self.environment.?.io());
        defer self.resource_mutex.unlock(self.environment.?.io());
        const needs: account.Needs = switch (kind) {
            .disk => .{ .disk = bytes },
            .mapping => .{ .mapping = bytes },
        };
        if (self.prepaid) |*prepaid| {
            if (needs.disk <= prepaid.needs.disk and needs.mapping <= prepaid.needs.mapping) {
                return prepaid.transfer(&self.reservation.?, needs);
            }
        }
        var next: ?account.Reservation = try self.reservation.?.account.reserve(needs);
        defer account.Reservation.release(&next);
        try self.charge(&next);
    }
    fn releaseMapping(pointer: *anyopaque, bytes: u64) void {
        const self: *Files = @ptrCast(@alignCast(pointer));
        self.resource_mutex.lockUncancelable(self.environment.?.io());
        defer self.resource_mutex.unlock(self.environment.?.io());
        self.reservation.?.releasePart(.{ .mapping = bytes }) catch @panic("native mapping credit ownership");
        _ = self.reservation.?.account.returned_mapping_credit.fetchAdd(bytes, .monotonic);
    }
    /// Successful compaction has closed and removed every intermediate file.
    /// Keep only the final descriptor's disk bytes; live mappings are separate.
    pub fn compacted(self: *Files, bytes: u64) !void {
        self.resource_mutex.lockUncancelable(self.environment.?.io());
        defer self.resource_mutex.unlock(self.environment.?.io());
        if (bytes > self.reservation.?.needs.disk) return error.NativeReservationExceeded;
        try self.reservation.?.releasePart(.{ .disk = self.reservation.?.needs.disk - bytes });
    }
    /// Shrinks both disk and mapping reservations on a newly written compressed
    /// map file from its worst-case uncompressed plan bound to exact on-disk size.
    pub fn shrinkMapped(self: *Files, actual_bytes: u64) !void {
        self.resource_mutex.lockUncancelable(self.environment.?.io());
        defer self.resource_mutex.unlock(self.environment.?.io());
        const held = &self.reservation.?;
        if (actual_bytes > held.needs.disk or actual_bytes > held.needs.mapping) return error.NativeReservationExceeded;
        const release_disk = held.needs.disk - actual_bytes;
        const release_map = held.needs.mapping - actual_bytes;
        if (release_disk != 0 or release_map != 0) {
            try held.releasePart(.{ .disk = release_disk, .mapping = release_map });
        }
    }
    pub fn create(environment: *envs.Environment, directory: std.Io.Dir, name: []const u8) !*Files {
        var lease: ?envs.Lease = try environment.retain();
        errdefer envs.Lease.release(&lease);
        const a = lease.?.allocator();
        const self = try a.create(Files);
        errdefer a.destroy(self);
        self.* = .{ .environment = lease, .directory = directory, .name = try a.dupe(u8, name) };
        return self;
    }
    pub fn createInMemory(environment: *envs.Environment, name: []const u8, ram_store: *RamStore) !*Files {
        const self = try create(environment, std.Io.Dir.cwd(), name);
        self.namespace = .{ .memory = ram_store };
        return self;
    }
    pub fn ramStore(self: *const Files) ?*RamStore {
        return switch (self.namespace) {
            .memory => |m| m,
            else => null,
        };
    }
    pub fn retain(self: *Files) !*Files {
        var old = self.references.load(.monotonic);
        while (true) {
            if (old == std.math.maxInt(usize)) return error.TooManyReaders;
            if (self.references.cmpxchgWeak(old, old + 1, .monotonic, .monotonic)) |actual| old = actual else return self;
        }
    }
    pub fn borrow(environment: *envs.Environment, directory: std.Io.Dir, name: []const u8, cleanup: envs.Cleanup) !*Files {
        const self = try create(environment, directory, name);
        self.namespace = .{ .borrowed = cleanup };
        return self;
    }
    /// A child owns just its file/subdirectory and its own capacity. It pins
    /// the enclosing namespace, not any sibling's body or reservation.
    pub fn child(self: *Files, name: []const u8) !*Files {
        if (name.len == 0 or std.mem.indexOfScalar(u8, name, '/') != null or std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "..")) return error.InvalidFileChild;
        const held = try self.retain();
        errdefer held.release() catch unreachable;
        const a = self.environment.?.allocator();
        const path = try std.fmt.allocPrint(a, "{s}/{s}", .{ self.name, name });
        defer a.free(path);
        const out = try create(self.environment.?.environment, self.directory, path);
        out.parent = held;
        if (self.namespace == .borrowed) out.namespace = .{ .borrowed = null };
        return out;
    }
    pub fn release(self: *Files) !void {
        const old = self.references.fetchSub(1, .acq_rel);
        std.debug.assert(old != 0);
        if (old != 1) return;
        std.debug.assert(self.prepaid == null);
        const a = self.environment.?.allocator();
        const charged = if (self.reservation) |r| r.needs else account.Needs{};
        const deleted: anyerror!void = switch (self.namespace) {
            .temporary => self.directory.deleteTree(self.environment.?.io(), self.name),
            .borrowed => {},
            .memory => |ram_store| blk_mem: {
                ram_store.release();
                break :blk_mem {};
            },
        };
        if (self.reservation) |r| {
            if (deleted) |_| {
                if (self.namespace == .temporary) {
                    _ = r.account.namespace_removals.fetchAdd(1, .monotonic);
                    _ = r.account.removed_disk_charge.fetchAdd(charged.disk, .monotonic);
                }
            } else |_| {
                _ = r.account.namespace_failures.fetchAdd(1, .monotonic);
            }
        }
        if (deleted) |_| account.Reservation.release(&self.reservation) else |_| account.Reservation.quarantine(&self.reservation);
        const parent = self.parent;
        const external = if (self.namespace == .borrowed) self.namespace.borrowed else null;
        a.free(self.name);
        var lease = self.environment;
        a.destroy(self);
        envs.Lease.release(&lease);
        if (parent) |p| try p.release();
        if (external) |cleanup| cleanup.run(cleanup.context);
        try deleted;
    }
};

test "checkpoint sibling file leases return only their own actual credit" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const env = try envs.Environment.create(a, io, null);
    defer env.destroy() catch unreachable;
    const book = try account.Account.create(env, .{ .disk = 8192 });
    defer book.release();
    var bundle: ?account.Reservation = try book.reserve(.{ .disk = 8192, .mapping = 8192 });
    defer account.Reservation.release(&bundle);
    try tmp.dir.createDir(io, "checkpoint", .default_dir);
    const root = try Files.create(env, tmp.dir, "checkpoint");
    const first = try root.child("first");
    const second = try root.child("second");
    const f1 = try tmp.dir.createFile(io, "checkpoint/first", .{});
    f1.close(io);
    const f2 = try tmp.dir.createFile(io, "checkpoint/second", .{});
    f2.close(io);
    var c1: ?account.Reservation = try bundle.?.split(.{ .disk = 4096, .mapping = 4096 });
    defer account.Reservation.release(&c1);
    var c2: ?account.Reservation = try bundle.?.split(.{ .disk = 4096, .mapping = 4096 });
    defer account.Reservation.release(&c2);
    try first.charge(&c1);
    try second.charge(&c2);
    try root.release();
    const held_reader = try first.retain();
    try first.release();
    try std.testing.expectEqual(@as(u64, 8192), book.disk.load(.acquire));
    try second.release();
    try std.testing.expectEqual(@as(u64, 4096), book.disk.load(.acquire));
    try std.testing.expectError(error.FileNotFound, tmp.dir.openFile(io, "checkpoint/second", .{}));
    const still_present = try tmp.dir.openFile(io, "checkpoint/first", .{});
    still_present.close(io);
    try held_reader.release();
    try std.testing.expectEqual(@as(u64, 2), book.namespace_removals.load(.monotonic));
    try std.testing.expectEqual(@as(u64, 8192), book.removed_disk_charge.load(.monotonic));
    try std.testing.expectEqual(@as(u64, 0), book.disk.load(.acquire));
    try std.testing.expectEqual(@as(u64, 0), book.mapping.load(.acquire));
    try std.testing.expectError(error.FileNotFound, tmp.dir.openDir(io, "checkpoint", .{}));
}

test "persistent file namespace borrows do not grant writes or delete durable files" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const env = try envs.Environment.create(a, io, null);
    defer env.destroy() catch unreachable;
    const book = try account.Account.create(env, .{ .disk = 1 });
    defer book.release();
    try tmp.dir.createDir(io, "persistent", .default_dir);
    const file = try tmp.dir.createFile(io, "persistent/data", .{});
    file.close(io);
    const Notice = struct {
        releases: usize = 0,
        fn release(pointer: *anyopaque) void {
            const self: *@This() = @ptrCast(@alignCast(pointer));
            self.releases += 1;
        }
    };
    var notice: Notice = .{};
    const root = try Files.borrow(env, tmp.dir, "persistent", .{ .context = &notice, .run = Notice.release });
    const child = try root.child("data");
    try std.testing.expectError(error.ImmutableFileNamespace, child.admission(book));
    var disk: ?account.Reservation = try book.reserve(.{ .disk = 1 });
    defer account.Reservation.release(&disk);
    try std.testing.expectError(error.ImmutableFileNamespace, child.charge(&disk));
    var mapping: ?account.Reservation = try book.reserve(.{ .mapping = 1 });
    defer account.Reservation.release(&mapping);
    try child.charge(&mapping);
    try root.release();
    try std.testing.expectEqual(@as(usize, 0), notice.releases);
    try child.release();
    try std.testing.expectEqual(@as(usize, 1), notice.releases);
    try std.testing.expectEqual(@as(u64, 0), book.mapping.load(.acquire));
    const durable = try tmp.dir.openFile(io, "persistent/data", .{});
    durable.close(io);
}
