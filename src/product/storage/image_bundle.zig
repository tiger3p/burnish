//! Exact missing-component admission before copying an immutable search image.
//! The caller pins map bytes and native namespaces through the bundle lifetime.
const std = @import("std");
const artifacts = @import("artifacts.zig");
const core = @import("wimble_kernel").index.checkpoint.@"export";
const directory = @import("wimble_kernel").index.catalog.directory;
const NativeBase = @import("wimble_kernel").index.read.native_base.NativeBase;
const Map = @import("map.zig").Map;
const Hash = @import("../../protocol/sha256.zig").Sha256;
const A = std.mem.Allocator;
const Source = union(enum) {
    bytes: []const u8,
    file: struct { inventory: usize, ordinal: usize },
    map_file: struct { io: std.Io, bytes: []const u8, source: Map.FileSource },
    map_paged: struct { io: std.Io, file: std.Io.File, source: ?Map.FileSource },
};
const Component = struct { id: [32]u8, bytes: u64, source: ?Source, guard: ?artifacts.Guard };
pub const Bundle = struct {
    allocator: A,
    store: *artifacts.Store,
    buffer: []u8,
    cancelled: ?*const std.atomic.Value(bool),
    inventory: std.ArrayList(core.FileSet) = .empty,
    components: std.ArrayList(Component) = .empty,
    identities: std.AutoHashMapUnmanaged([32]u8, usize) = .empty,
    missing_bytes: u64 = 0,

    pub fn deinit(self: *Bundle) void {
        for (self.components.items) |*item| if (item.guard) |*guard| {
            guard.deinit();
            self.store.discardUnused(item.id) catch |err| std.log.err("unreferenced image file: {s}", .{@errorName(err)});
        };
        self.components.deinit(self.allocator);
        self.identities.deinit(self.allocator);
        for (self.inventory.items) |*files| files.deinit();
        self.inventory.deinit(self.allocator);
        self.* = undefined;
    }
    pub fn capture(self: *Bundle, base: *const NativeBase) !usize {
        var files = try core.FileSet.capture(self.allocator, base);
        errdefer files.deinit();
        try self.inventory.append(self.allocator, files);
        return self.inventory.items.len - 1;
    }
    pub fn descriptor(self: *const Bundle, index: usize) core.Descriptor {
        return self.inventory.items[index].descriptor();
    }
    /// Consume an existing proof's claim even on allocation failure.
    pub fn hold(self: *Bundle, value: artifacts.Guard) ![32]u8 {
        var guard = value;
        var owned = true;
        defer if (owned) guard.deinit();
        const id = guard.digest();
        if (self.identities.contains(id)) return id;
        try self.append(.{ .id = id, .bytes = 0, .source = null, .guard = guard });
        owned = false;
        return id;
    }
    pub fn addMap(self: *Bundle, map: *const Map) ![32]u8 {
        if (map.mappedBytes()) |bytes| {
            const src: Source = if (map.file_source) |fs| .{ .map_file = .{ .io = map.io, .bytes = bytes, .source = fs } } else .{ .bytes = bytes };
            if (map.file_digest) |id| {
                try check(self.cancelled);
                return self.add(id, bytes.len, src);
            }
            try check(self.cancelled);
            var id: [32]u8 = undefined;
            Hash.hash(bytes, &id, .{});
            return self.add(id, bytes.len, src);
        }
        const pf = map.pagedFile() orelse return error.InvalidImage;
        const bytes = map.descriptor.plan.bytes;
        const src: Source = .{ .map_paged = .{ .io = map.io, .file = pf, .source = map.file_source } };
        if (map.file_digest) |id| {
            try check(self.cancelled);
            return self.add(id, bytes, src);
        }
        const id = try fileDigest(map.io, pf, bytes, self.buffer, self.cancelled);
        return self.add(id, bytes, src);
    }
    pub fn addBytes(self: *Bundle, bytes: []const u8) ![32]u8 {
        try check(self.cancelled);
        var id: [32]u8 = undefined;
        Hash.hash(bytes, &id, .{});
        return self.add(id, bytes.len, .{ .bytes = bytes });
    }
    pub fn addFile(self: *Bundle, inventory: usize, ordinal: usize) ![32]u8 {
        const files = &self.inventory.items[inventory];
        var opened = try files.openFile(ordinal);
        defer opened.close();
        const bytes = files.descriptor().files[ordinal].bytes;
        const id = if (opened.slice()) |slice| blk: {
            try check(self.cancelled);
            if (slice.len != bytes) return error.ChangedImageFile;
            var digest: [32]u8 = undefined;
            Hash.hash(slice, &digest, .{});
            break :blk digest;
        } else try segmentFileDigest(&opened, bytes, self.buffer, self.cancelled);
        return self.add(id, bytes, .{ .file = .{ .inventory = inventory, .ordinal = ordinal } });
    }
    fn append(self: *Bundle, item: Component) !void {
        try self.components.ensureUnusedCapacity(self.allocator, 1);
        try self.identities.put(self.allocator, item.id, self.components.items.len);
        self.components.appendAssumeCapacity(item);
    }
    fn add(self: *Bundle, id: [32]u8, bytes: u64, source: Source) ![32]u8 {
        if (self.identities.contains(id)) return id;
        if (try self.existing(id, bytes)) |guard| return self.hold(guard);
        const total = try std.math.add(u64, self.missing_bytes, bytes);
        try self.append(.{ .id = id, .bytes = bytes, .source = source, .guard = null });
        self.missing_bytes = total;
        return id;
    }
    fn existing(self: *Bundle, id: [32]u8, bytes: u64) !?artifacts.Guard {
        var lease = self.store.acquire(id) catch |err| switch (err) {
            error.ArtifactMissing => return null,
            else => return err,
        };
        defer lease.deinit() catch |err| std.log.err("image file close: {s}", .{@errorName(err)});
        if (!std.mem.eql(u8, &id, &try fileDigest(self.store.io, lease.file, bytes, self.buffer, self.cancelled))) return error.CorruptImageFile;
        return try self.store.protect(id);
    }
    /// No output is opened before the entire missing union is admitted.
    /// The caller consumes the remaining manifest credit from the same Space.
    pub fn materialize(self: *Bundle, manifest_bytes: u64) !artifacts.Space {
        try check(self.cancelled);
        if (self.buffer.len == 0) return error.EmptyIOBuffer;
        var space = try self.store.reserveImage(try std.math.add(u64, self.missing_bytes, manifest_bytes));
        errdefer space.deinit();
        var wrote_any = false;
        for (self.components.items) |*item| {
            const source = item.source orelse continue;
            try check(self.cancelled);
            switch (source) {
                .file => |file| {
                    const files = &self.inventory.items[file.inventory];
                    var path_buf: [std.fs.max_path_bytes]u8 = undefined;
                    if (files.linkSource(file.ordinal, &path_buf)) |ls| {
                        if (ls.io.vtable == self.store.io.vtable) {
                            if (space.hardLinkBodyStagedProtected(ls.dir, ls.sub_path, item.bytes, item.id)) |guard| {
                                item.guard = guard;
                                item.source = null;
                                wrote_any = true;
                                continue;
                            } else |_| {}
                        }
                    }
                },
                .map_file => |mf| {
                    if (mf.io.vtable == self.store.io.vtable) {
                        if (space.hardLinkBodyStagedProtected(mf.source.directory, mf.source.path, item.bytes, item.id)) |guard| {
                            item.guard = guard;
                            item.source = null;
                            wrote_any = true;
                            continue;
                        } else |_| {}
                    }
                },
                .map_paged => |mp| {
                    if (mp.source) |fs| {
                        if (mp.io.vtable == self.store.io.vtable) {
                            if (space.hardLinkBodyStagedProtected(fs.directory, fs.path, item.bytes, item.id)) |guard| {
                                item.guard = guard;
                                item.source = null;
                                wrote_any = true;
                                continue;
                            } else |_| {}
                        }
                    }
                },
                .bytes => {},
            }
            var output = try space.receiveBody(item.bytes);
            defer output.deinit() catch |err| std.log.err("image component cleanup: {s}", .{@errorName(err)});
            switch (source) {
                .bytes => |bytes| {
                    var at: usize = 0;
                    while (at < bytes.len) {
                        try check(self.cancelled);
                        const n = @min(self.buffer.len, bytes.len - at);
                        try output.write(bytes[at..][0..n]);
                        at += n;
                    }
                },
                .map_file => |mf| {
                    var at: usize = 0;
                    while (at < mf.bytes.len) {
                        try check(self.cancelled);
                        const n = @min(self.buffer.len, mf.bytes.len - at);
                        try output.write(mf.bytes[at..][0..n]);
                        at += n;
                    }
                },
                .map_paged => |mp| {
                    var at: u64 = 0;
                    while (at < item.bytes) {
                        try check(self.cancelled);
                        const n: usize = @intCast(@min(self.buffer.len, item.bytes - at));
                        if (try mp.file.readPositionalAll(mp.io, self.buffer[0..n], at) != n) return error.TruncatedImage;
                        try output.write(self.buffer[0..n]);
                        at += n;
                    }
                },
                .file => |file| {
                    var opened = try self.inventory.items[file.inventory].openFile(file.ordinal);
                    defer opened.close();
                    if (opened.slice()) |slice| {
                        if (slice.len != item.bytes) return error.TruncatedImage;
                        var at: usize = 0;
                        while (at < slice.len) {
                            try check(self.cancelled);
                            const n = @min(self.buffer.len, slice.len - at);
                            try output.write(slice[at..][0..n]);
                            at += n;
                        }
                    } else {
                        var at: u64 = 0;
                        while (at < item.bytes) {
                            try check(self.cancelled);
                            const n: usize = @intCast(@min(self.buffer.len, item.bytes - at));
                            if (try opened.readPositionalAll(self.buffer[0..n], at) != n) return error.TruncatedImage;
                            try output.write(self.buffer[0..n]);
                            at += n;
                        }
                    }
                },
            }
            item.guard = try output.finishStagedProtected(item.id);
            item.source = null;
            wrote_any = true;
        }
        if (wrote_any) try self.store.syncDirectory();
        return space;
    }
};
fn check(cancelled: ?*const std.atomic.Value(bool)) !void {
    if (cancelled) |flag| if (flag.load(.acquire)) return error.ObservationCancelled;
}
fn segmentFileDigest(file: *const directory.SegmentFile, bytes: u64, buffer: []u8, cancelled: ?*const std.atomic.Value(bool)) ![32]u8 {
    if (buffer.len == 0) return error.EmptyIOBuffer;
    if (try file.length() != bytes) return error.ChangedImageFile;
    var hash = Hash.init(.{});
    var offset: u64 = 0;
    while (offset < bytes) {
        try check(cancelled);
        const n: usize = @intCast(@min(buffer.len, bytes - offset));
        if (try file.readPositionalAll(buffer[0..n], offset) != n) return error.TruncatedImage;
        hash.update(buffer[0..n]);
        offset += n;
    }
    return hash.finalResult();
}
fn fileDigest(io: std.Io, file: std.Io.File, bytes: u64, buffer: []u8, cancelled: ?*const std.atomic.Value(bool)) ![32]u8 {
    if (buffer.len == 0) return error.EmptyIOBuffer;
    if (try file.length(io) != bytes) return error.ChangedImageFile;
    var hash = Hash.init(.{});
    // Stream through the caller's reusable scratch buffer via pread instead of
    // temporary mmap: hits the OS unified buffer cache directly without
    // polluting process pmap/ru_maxrss or incurring mmap/munmap page faults.
    var offset: u64 = 0;
    while (offset < bytes) {
        try check(cancelled);
        const n: usize = @intCast(@min(buffer.len, bytes - offset));
        if (try file.readPositionalAll(io, buffer[0..n], offset) != n) return error.TruncatedImage;
        hash.update(buffer[0..n]);
        offset += n;
    }
    return hash.finalResult();
}

test "image bundle reserves the missing union and manifest before any body copy" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const store = try artifacts.Store.open(a, io, tmp.dir);
    defer store.close();
    var prev_sp = try store.reserveImage(3);
    var previous = try prev_sp.receiveBody(3);
    try previous.write("old");
    var old = try previous.finishProtected(null);
    defer old.deinit();
    try previous.deinit();
    prev_sp.deinit();
    var buffer: [2]u8 = undefined;
    var bundle = Bundle{ .allocator = a, .store = store, .buffer = &buffer, .cancelled = null };
    defer bundle.deinit();
    const before = store.usage().bytes;
    try store.setLimit(before + 7);
    try std.testing.expectEqual(old.digest(), try bundle.addBytes("old"));
    const next = try bundle.addBytes("new");
    try std.testing.expectEqual(next, try bundle.addBytes("new"));
    try std.testing.expectEqual(@as(u64, 3), bundle.missing_bytes);
    try std.testing.expectError(error.ArtifactCapacity, bundle.materialize(5));
    try std.testing.expectEqual(before, store.usage().bytes);
    try std.testing.expectEqual(@as(u64, 0), store.usage().reserved);
    try std.testing.expectEqual(.image_bundle, store.usage().last_denial.?.operation);
    try std.testing.expectEqual(@as(u64, 8), store.usage().last_denial.?.requested);
    try std.testing.expectError(error.ArtifactMissing, store.acquire(next));
    try store.setLimit(before + 8);
    var space = try bundle.materialize(5);
    defer space.deinit();
    try std.testing.expectEqual(@as(u64, 5), space.bytes);
    // Another producer cannot steal the admitted manifest's completion space.
    try std.testing.expectError(error.ArtifactCapacity, store.reserveImage(1));
    var manifest = try space.receiveImage(5);
    defer manifest.deinit() catch unreachable;
    try manifest.write("image");
    var root = try manifest.finishProtected(null);
    defer root.deinit();
    try store.bindFiles(root.digest(), &.{ old.digest(), next, next });
    var reused = try store.acquire(old.digest());
    defer reused.deinit() catch unreachable;
    var written = try store.acquire(next);
    defer written.deinit() catch unreachable;
    var read: [3]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 3), try written.file.readPositionalAll(io, &read, 0));
    try std.testing.expectEqualStrings("new", &read);
    try std.testing.expectEqual(before + 8, store.usage().bytes);
    try std.testing.expectEqual(@as(u64, 0), space.bytes);
}

test "image bundle cancellation preserves existing components without output" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const store = try artifacts.Store.open(a, io, tmp.dir);
    defer store.close();
    var cancelled: std.atomic.Value(bool) = .init(false);
    var buffer: [2]u8 = undefined;
    var bundle = Bundle{ .allocator = a, .store = store, .buffer = &buffer, .cancelled = &cancelled };
    defer bundle.deinit();
    const id = try bundle.addBytes("new");
    cancelled.store(true, .release);
    try std.testing.expectError(error.ObservationCancelled, bundle.materialize(5));
    try std.testing.expectEqual(@as(u64, 0), store.usage().bytes);
    try std.testing.expectEqual(@as(u64, 0), store.usage().reserved);
    try std.testing.expectError(error.ArtifactMissing, store.acquire(id));
}
