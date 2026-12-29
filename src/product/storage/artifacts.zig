//! Immutable content-addressed recovery and restart image files.
//! Admission accounts for receiving, durable, and retired-but-open bytes.
//! Derived admission recycles only unreferenced orphan bodies, preserving every
//! live image and active reader. Ordinary shutdown preserves durable names.
const std = @import("std");
const barrier = @import("../journal/durability.zig");
const Hash = @import("../../protocol/sha256.zig").Sha256;
const A = std.mem.Allocator;

const Kind = enum { body, image };
const FileDependencies = struct { storage: []*Entry, count: usize };

const Entry = struct {
    digest: [32]u8,
    bytes: u64,
    readers: usize = 0,
    claims: usize = 0,
    dependents: usize = 0,
    kind: Kind = .body,
    files: ?FileDependencies = null,
    phase: enum { installing, live, retired, deleting, uncertain } = .installing,
};

pub const Denial = struct {
    operation: enum { image_bundle },
    requested: u64,
    limit: u64,
    used: u64,
    reserved: u64,
};

pub const Usage = struct {
    reserved: u64 = 0,
    bytes: u64,
    reclaimed: u64,
    failed: bool,
    available: u64,
    reclaimable: u64 = 0,
    admission_denials: u64 = 0,
    last_denial: ?Denial = null,
    derived_reclaimed_bytes: u64 = 0,
};

pub const Store = struct {
    /// Pins this Store instance, not any body or disk reservation. Immutable
    /// provenance can compare instance identity without retaining old data.
    pub const Reference = struct {
        store: *Store,
        pub fn deinit(self: *Reference) void {
            const store = self.store;
            self.* = undefined;
            store.release();
        }
    };

    pub fn reference(self: *Store) !Reference {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        try self.retainLocked();
        return .{ .store = self };
    }

    allocator: A,
    io: std.Io,
    directory: std.Io.Dir,
    mutex: std.Io.Mutex = .init,
    entries: std.AutoHashMapUnmanaged([32]u8, *Entry) = .empty,
    references: usize = 1,
    accepting: bool = true,
    limit: u64 = std.math.maxInt(u64),
    used: u64 = 0,
    reserved: u64 = 0,
    reclaimed: u64 = 0,
    admission_denials: u64 = 0,
    last_denial: ?Denial = null,
    derived_reclaimed_bytes: u64 = 0,
    failed: bool = false,

    /// A local image owns a set of immutable leaf files, never another image.
    /// Input may repeat a shared file; each physical dependency is counted once.
    pub fn bindFiles(self: *Store, image: [32]u8, digests: []const [32]u8) !void {
        const all = try self.allocator.alloc(*Entry, digests.len);
        var owned = true;
        defer if (owned) self.allocator.free(all);
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        const root = self.entries.get(image) orelse return error.ArtifactMissing;
        if (root.phase != .live or root.kind != .image) return error.ArtifactUnavailable;
        for (digests, all) |id, *item| {
            const leaf = self.entries.get(id) orelse return error.ArtifactMissing;
            if (leaf.kind != .body or leaf.phase != .live) return error.InvalidArtifactDependency;
            item.* = leaf;
        }
        std.mem.sort(*Entry, all, {}, struct {
            fn less(_: void, left: *Entry, right: *Entry) bool {
                return std.mem.order(u8, &left.digest, &right.digest) == .lt;
            }
        }.less);
        var count: usize = 0;
        for (all) |leaf| {
            if (count != 0 and all[count - 1] == leaf) continue;
            if (leaf.dependents == std.math.maxInt(usize)) return error.TooManyReaders;
            all[count] = leaf;
            count += 1;
        }
        if (root.files) |existing| {
            if (!std.mem.eql(*Entry, existing.storage[0..existing.count], all[0..count])) return error.ArtifactDependencyMismatch;
            return;
        }
        for (all[0..count]) |leaf| leaf.dependents += 1;
        root.files = .{ .storage = all, .count = count };
        owned = false;
    }

    pub fn discardUnused(self: *Store, digest: [32]u8) !void {
        self.mutex.lockUncancelable(self.io);
        const entry = self.entries.get(digest);
        const collect = if (entry) |e| evictable(e) else false;
        if (collect) entry.?.phase = .deleting;
        self.mutex.unlock(self.io);
        if (collect) try self.remove(entry.?);
    }

    /// Startup under the deployment's exclusive writer lock. Allocator and IO
    /// outlive returned file/receive leases. Unknown names are never removed.
    pub fn open(a: A, io: std.Io, directory: std.Io.Dir) !*Store {
        var owned = try directory.openDir(io, ".", .{ .iterate = true });
        errdefer owned.close(io);
        const self = try a.create(Store);
        errdefer a.destroy(self);
        self.* = .{ .allocator = a, .io = io, .directory = owned };
        errdefer {
            var values = self.entries.valueIterator();
            while (values.next()) |entry| {
                if (entry.*.files) |files| a.free(files.storage);
                a.destroy(entry.*);
            }
            self.entries.deinit(a);
        }
        var scan = owned.iterate();
        var cleaned = false;
        while (try scan.next(io)) |item| {
            if (stageName(item.name)) {
                if (item.kind != .file) return error.InvalidArtifactNamespace;
                try owned.deleteFile(io, item.name);
                cleaned = true;
                continue;
            }
            const kind: Kind = if (item.name.len == 69 and std.mem.startsWith(u8, item.name, "body-") and hex(item.name[5..])) .body else if (item.name.len == 70 and std.mem.startsWith(u8, item.name, "image-") and hex(item.name[6..])) .image else continue;
            if (item.kind != .file) return error.InvalidArtifactNamespace;
            var digest: [32]u8 = undefined;
            _ = try std.fmt.hexToBytes(&digest, item.name[item.name.len - 64 ..]);
            if (self.entries.contains(digest)) return error.InvalidArtifactNamespace;
            const file = try owned.openFile(io, item.name, .{});
            defer file.close(io);
            const bytes = try file.length(io);
            const entry = try a.create(Entry);
            errdefer a.destroy(entry);
            entry.* = .{ .digest = digest, .bytes = bytes, .phase = .live, .kind = kind };
            self.used = try std.math.add(u64, self.used, bytes);
            try self.entries.put(a, digest, entry);
        }
        if (cleaned) try barrier.directory(io, owned);
        return self;
    }

    pub fn setLimit(self: *Store, bytes: u64) !void {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        if (bytes < self.used or self.reserved > bytes - self.used) return error.InsufficientArtifactDisk;
        self.limit = bytes;
    }

    pub fn usage(self: *Store) Usage {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        var reclaimable: u64 = 0;
        var values = self.entries.valueIterator();
        while (values.next()) |entry| {
            if (evictable(entry.*)) reclaimable += entry.*.bytes;
        }
        return .{
            .reserved = self.reserved,
            .bytes = self.used,
            .reclaimed = self.reclaimed,
            .failed = self.failed,
            .available = (self.limit -| self.used -| self.reserved) + reclaimable,
            .reclaimable = reclaimable,
            .admission_denials = self.admission_denials,
            .last_denial = self.last_denial,
            .derived_reclaimed_bytes = self.derived_reclaimed_bytes,
        };
    }

    pub fn capacity(self: *Store) u64 {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        return self.limit;
    }

    /// Flush pending directory renames for staged optional image components
    /// before the caller's final durable head barrier.
    pub fn syncDirectory(self: *Store) !void {
        try barrier.directory(self.io, self.directory);
    }

    fn evictable(entry: *const Entry) bool {
        return entry.phase == .live and entry.readers == 0 and entry.claims == 0 and entry.dependents == 0;
    }

    fn evictFor(self: *Store, bytes: u64, limit: u64) !void {
        var need_barrier = false;
        defer if (need_barrier) {
            barrier.directory(self.io, self.directory) catch self.quarantine();
        };
        while (true) {
            self.mutex.lockUncancelable(self.io);
            if (!self.accepting or self.failed or (self.used <= limit and self.reserved <= limit - self.used and bytes <= limit - self.used - self.reserved) or bytes > limit) {
                self.mutex.unlock(self.io);
                return;
            }
            if (bytes != 0) {
                var max_evictable: u64 = 0;
                var scan = self.entries.valueIterator();
                while (scan.next()) |entry| {
                    const e = entry.*;
                    if (e.phase != .live) continue;
                    if (evictable(e) and e.kind == .body) max_evictable +|= e.bytes;
                }
                if (bytes > limit -| (self.used -| max_evictable) -| self.reserved) {
                    self.mutex.unlock(self.io);
                    return;
                }
            }
            var selected: ?*Entry = null;
            var values = self.entries.valueIterator();
            while (values.next()) |entry| if (evictable(entry.*) and entry.*.kind == .body and (selected == null or entry.*.bytes > selected.?.bytes)) {
                selected = entry.*;
            };
            const entry = selected orelse {
                self.mutex.unlock(self.io);
                return;
            };
            self.retainLocked() catch |err| {
                self.mutex.unlock(self.io);
                return err;
            };
            entry.phase = .deleting;
            const reclaimed_bytes = entry.bytes;
            self.mutex.unlock(self.io);
            {
                defer self.release();
                try self.removeUnlinkOnly(entry, &need_barrier);
                self.mutex.lockUncancelable(self.io);
                self.derived_reclaimed_bytes +|= reclaimed_bytes;
                self.mutex.unlock(self.io);
            }
        }
    }

    fn retainLocked(self: *Store) !void {
        if (!self.accepting) return error.ArtifactStoreClosed;
        if (self.failed) return error.ArtifactStoreUnreconciled;
        if (self.references == std.math.maxInt(usize)) return error.TooManyReaders;
        self.references += 1;
    }

    fn release(self: *Store) void {
        self.mutex.lockUncancelable(self.io);
        self.references -= 1;
        const last = self.references == 0;
        self.mutex.unlock(self.io);
        if (!last) return;
        std.debug.assert(self.reserved == 0);
        var values = self.entries.valueIterator();
        while (values.next()) |entry| {
            std.debug.assert(entry.*.readers == 0 and entry.*.claims == 0);
            if (entry.*.files) |files| self.allocator.free(files.storage);
            self.allocator.destroy(entry.*);
        }
        self.entries.deinit(self.allocator);
        self.directory.close(self.io);
        self.allocator.destroy(self);
    }

    pub fn close(self: *Store) void {
        self.mutex.lockUncancelable(self.io);
        std.debug.assert(self.accepting);
        self.accepting = false;
        self.mutex.unlock(self.io);
        self.release();
    }

    /// One immutable search image's missing bodies and manifest. Existing
    /// components must already be protected before reclaiming orphan bodies.
    pub fn reserveImage(self: *Store, bytes: u64) !Space {
        try self.evictFor(bytes, self.capacity());
        return self.reserveFor(bytes, .image_bundle);
    }

    fn reserveFor(self: *Store, bytes: u64, operation: @FieldType(Denial, "operation")) !Space {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        if (bytes > self.limit -| self.used -| self.reserved) {
            self.deniedLocked(bytes, operation);
            return error.ArtifactCapacity;
        }
        try self.retainLocked();
        self.reserved += bytes;
        return .{ .store = self, .bytes = bytes };
    }

    fn deniedLocked(self: *Store, bytes: u64, operation: @FieldType(Denial, "operation")) void {
        self.admission_denials +|= 1;
        self.last_denial = .{ .operation = operation, .requested = bytes, .limit = self.limit, .used = self.used, .reserved = self.reserved };
    }

    fn refund(self: *Store, bytes: u64) void {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        std.debug.assert(self.used >= bytes);
        self.used -= bytes;
    }

    fn quarantine(self: *Store) void {
        self.mutex.lockUncancelable(self.io);
        self.failed = true;
        self.mutex.unlock(self.io);
    }

    /// Opens a counted immutable file, retaining its name through the actual
    /// last close. Content validation belongs to the consuming raw decoder.
    pub fn acquire(self: *Store, digest: [32]u8) !Lease {
        self.mutex.lockUncancelable(self.io);
        const held = self.pinLocked(digest);
        self.mutex.unlock(self.io);
        const entry = try held;
        errdefer self.unpin(entry) catch {};
        var path: [70]u8 = undefined;
        const file = try self.directory.openFile(self.io, fileName(entry.kind, digest, &path), .{});
        return .{ .store = self, .entry = entry, .file = file };
    }

    fn pinLocked(self: *Store, digest: [32]u8) !*Entry {
        const entry = self.entries.get(digest) orelse return error.ArtifactMissing;
        if (entry.phase != .live) return error.ArtifactUnavailable;
        if (entry.readers == std.math.maxInt(usize)) return error.TooManyReaders;
        try self.retainLocked();
        entry.readers += 1;
        return entry;
    }

    /// Protects future file acquisitions without opening a descriptor.
    pub fn protect(self: *Store, digest: [32]u8) !Guard {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        const entry = self.entries.get(digest) orelse return error.ArtifactMissing;
        if (entry.phase != .live) return error.ArtifactUnavailable;
        return self.protectLocked(entry);
    }

    fn protectLocked(self: *Store, entry: *Entry) !Guard {
        if (entry.claims == std.math.maxInt(usize)) return error.TooManyReaders;
        try self.retainLocked();
        entry.claims += 1;
        return .{ .store = self, .entry = entry };
    }

    /// Recovery authority calls this only after journal/copy/replay obligations
    /// have moved. New readers are fenced; existing readers remain valid.
    pub fn retire(self: *Store, digest: [32]u8) !void {
        self.mutex.lockUncancelable(self.io);
        const target = self.retireLocked(digest);
        self.mutex.unlock(self.io);
        if (try target) |entry| try self.remove(entry);
    }

    fn retireLocked(self: *Store, digest: [32]u8) !?*Entry {
        if (!self.accepting) return error.ArtifactStoreClosed;
        if (self.failed) return error.ArtifactStoreUnreconciled;
        const entry = self.entries.get(digest) orelse return null;
        if (entry.phase == .retired or entry.phase == .deleting) return null;
        if (entry.phase != .live) return error.ArtifactUnavailable;
        if (entry.claims != 0 or entry.dependents != 0) return error.ArtifactProtected;
        entry.phase = if (entry.readers == 0) .deleting else .retired;
        return if (entry.phase == .deleting) entry else null;
    }

    fn unpin(self: *Store, entry: *Entry) !void {
        defer self.release();
        self.mutex.lockUncancelable(self.io);
        std.debug.assert(entry.readers > 0);
        entry.readers -= 1;
        const collect = self.accepting and entry.readers == 0 and entry.phase == .retired;
        if (collect) entry.phase = .deleting;
        self.mutex.unlock(self.io);
        if (collect) try self.remove(entry);
    }

    fn remove(self: *Store, entry: *Entry) !void {
        var need_barrier = false;
        try self.removeUnlinkOnly(entry, &need_barrier);
        if (need_barrier) try barrier.directory(self.io, self.directory);
    }

    fn removeUnlinkOnly(self: *Store, entry: *Entry, need_barrier: *bool) !void {
        var removed = false;
        errdefer if (!removed) {
            self.mutex.lockUncancelable(self.io);
            entry.phase = .uncertain;
            self.failed = true;
            self.mutex.unlock(self.io);
        };
        if (entry.kind == .image) {
            var namespace: [70]u8 = undefined;
            try self.directory.deleteTree(self.io, try std.fmt.bufPrint(&namespace, "files-{s}", .{std.fmt.bytesToHex(entry.digest, .lower)}));
        }
        var path: [70]u8 = undefined;
        try self.directory.deleteFile(self.io, fileName(entry.kind, entry.digest, &path));
        need_barrier.* = true;
        self.mutex.lockUncancelable(self.io);
        std.debug.assert(self.entries.remove(entry.digest));
        self.used -= entry.bytes;
        self.reclaimed +|= entry.bytes;
        const files = entry.files;
        var collect: usize = 0;
        if (files) |set| for (set.storage[0..set.count]) |leaf| {
            std.debug.assert(leaf.dependents != 0);
            leaf.dependents -= 1;
            if (evictable(leaf)) {
                leaf.phase = .deleting;
                set.storage[collect] = leaf;
                collect += 1;
            }
        };
        self.mutex.unlock(self.io);
        removed = true;
        self.allocator.destroy(entry);
        if (files) |set| {
            defer self.allocator.free(set.storage);
            for (set.storage[0..collect]) |leaf| try self.removeUnlinkOnly(leaf, need_barrier);
        }
    }
};

pub const Guard = struct {
    store: *Store,
    entry: *Entry,

    /// Formats the stable filename inside `store.directory` protected by this claim.
    pub fn filePath(self: *const Guard, buffer: []u8) ![]const u8 {
        if (buffer.len < 70) return error.NoSpaceLeft;
        return fileName(self.entry.kind, self.entry.digest, buffer[0..70]);
    }

    /// Opens a read-only file handle directly to the protected artifact in `store.directory`.
    pub fn openRead(self: *const Guard) !std.Io.File {
        var buffer: [70]u8 = undefined;
        return self.store.directory.openFile(self.store.io, fileName(self.entry.kind, self.entry.digest, &buffer), .{ .mode = .read_only });
    }

    pub fn digest(self: Guard) [32]u8 {
        return self.entry.digest;
    }

    pub fn deinit(self: *Guard) void {
        const store = self.store;
        store.mutex.lockUncancelable(store.io);
        std.debug.assert(self.entry.claims != 0);
        self.entry.claims -= 1;
        store.mutex.unlock(store.io);
        store.release();
        self.* = undefined;
    }
};

pub const Lease = struct {
    store: *Store,
    entry: *Entry,
    file: std.Io.File,

    /// IO/reclaim worker. Closing the descriptor precedes credit return.
    pub fn deinit(self: *Lease) !void {
        self.file.close(self.store.io);
        const store = self.store;
        const entry = self.entry;
        self.* = undefined;
        try store.unpin(entry);
    }
};

/// Move-only future disk capacity. Owns no file and retains the Store until
/// all unused bytes have returned.
pub const Space = struct {
    store: *Store,
    bytes: u64,

    pub fn receiveBody(self: *Space, bytes: u64) !Receive {
        return self.receiveFor(bytes, .body);
    }

    /// Zero-copy ingestion of an already immutable, already SHA-256 verified file
    /// from the same filesystem (e.g. Core native segment files during restart.save).
    pub fn hardLinkBodyStagedProtected(self: *Space, src_dir: std.Io.Dir, src_path: []const u8, bytes: u64, digest: [32]u8) !Guard {
        if (bytes > self.bytes) return error.ArtifactReservationExceeded;
        const store = self.store;
        var nonce: [16]u8 = undefined;
        try store.io.randomSecure(&nonce);
        var name: [47]u8 = undefined;
        _ = try std.fmt.bufPrint(&name, "artifact-{s}.stage", .{std.fmt.bytesToHex(nonce, .lower)});
        var transferred = false;
        try src_dir.hardLink(src_path, store.directory, &name, store.io, .{});
        errdefer if (!transferred) store.directory.deleteFile(store.io, &name) catch store.quarantine();
        const file = try store.directory.openFile(store.io, &name, .{});
        errdefer if (!transferred) file.close(store.io);
        if (try file.length(store.io) != bytes) return error.ArtifactLengthMismatch;
        store.mutex.lockUncancelable(store.io);
        store.retainLocked() catch |err| {
            store.mutex.unlock(store.io);
            return err;
        };
        std.debug.assert(bytes <= store.reserved);
        store.reserved -= bytes;
        store.used += bytes;
        self.bytes -= bytes;
        store.mutex.unlock(store.io);

        var rec = Receive{
            .store = store,
            .file = file,
            .name = name,
            .bytes = bytes,
            .kind = .body,
            .staged_barrier = true,
            .protect_output = true,
        };
        transferred = true;
        defer rec.deinit() catch |err| std.log.err("hardlink body cleanup: {s}", .{@errorName(err)});
        return try rec.finishBuiltProtected(digest);
    }

    pub fn receiveImage(self: *Space, bytes: u64) !Receive {
        return self.receiveFor(bytes, .image);
    }

    fn receiveFor(self: *Space, bytes: u64, kind: Kind) !Receive {
        if (bytes > self.bytes) return error.ArtifactReservationExceeded;
        const store = self.store;
        var nonce: [16]u8 = undefined;
        try store.io.randomSecure(&nonce);
        var name: [47]u8 = undefined;
        _ = try std.fmt.bufPrint(&name, "artifact-{s}.stage", .{std.fmt.bytesToHex(nonce, .lower)});
        const file = try store.directory.createFile(store.io, &name, .{ .read = true, .exclusive = true });
        errdefer {
            file.close(store.io);
            store.directory.deleteFile(store.io, &name) catch store.quarantine();
        }
        store.mutex.lockUncancelable(store.io);
        defer store.mutex.unlock(store.io);
        try store.retainLocked();
        std.debug.assert(bytes <= store.reserved);
        store.reserved -= bytes;
        store.used += bytes;
        self.bytes -= bytes;
        return .{ .store = store, .file = file, .name = name, .bytes = bytes, .kind = kind };
    }

    pub fn deinit(self: *Space) void {
        const store = self.store;
        store.mutex.lockUncancelable(store.io);
        std.debug.assert(self.bytes <= store.reserved);
        store.reserved -= self.bytes;
        store.mutex.unlock(store.io);
        self.* = undefined;
        store.release();
    }
};

pub const Receive = struct {
    store: *Store,
    file: std.Io.File,
    name: [47]u8,
    bytes: u64,
    kind: Kind = .body,
    written: u64 = 0,
    hash: Hash = Hash.init(.{}),
    entry: ?*Entry = null,
    finished: bool = false,
    poisoned: bool = false,
    protect_output: bool = false,
    guard: ?Guard = null,
    staged_barrier: bool = false,

    pub fn write(self: *Receive, bytes: []const u8) !void {
        if (self.finished or self.poisoned) return error.ArtifactReceiveClosed;
        if (bytes.len > self.bytes - self.written) return error.ArtifactLengthExceeded;
        self.file.writePositionalAll(self.store.io, bytes, self.written) catch |err| {
            self.poisoned = true;
            return err;
        };
        self.hash.update(bytes);
        self.written += bytes.len;
    }

    /// Receipt exists only after body AND namespace barriers. A failure after
    /// rename keeps the name and charge and fences further admission.
    pub fn finish(self: *Receive, expected: ?[32]u8) ![32]u8 {
        if (self.finished or self.poisoned) return error.ArtifactReceiveClosed;
        if (self.written != self.bytes) return error.ArtifactTruncated;
        const digest = self.hash.finalResult();
        if (expected) |value| if (!std.mem.eql(u8, &value, &digest)) return error.ArtifactDigestMismatch;
        return self.seal(digest);
    }

    pub fn finishBuilt(self: *Receive, digest: [32]u8) ![32]u8 {
        if (self.finished or self.poisoned or self.written != 0) return error.ArtifactReceiveClosed;
        if (try self.file.length(self.store.io) != self.bytes) return error.ArtifactLengthMismatch;
        self.written = self.bytes;
        return self.seal(digest);
    }

    pub fn finishProtected(self: *Receive, expected: ?[32]u8) !Guard {
        self.protect_output = true;
        _ = try self.finish(expected);
        const guard = self.guard.?;
        self.guard = null;
        return guard;
    }

    /// Optional derived image component: flushes file data and installs the
    /// name while deferring directory barriers to the caller's single head commit.
    pub fn finishStagedProtected(self: *Receive, expected: ?[32]u8) !Guard {
        self.staged_barrier = true;
        return self.finishProtected(expected);
    }

    pub fn finishBuiltProtected(self: *Receive, digest: [32]u8) !Guard {
        self.protect_output = true;
        _ = try self.finishBuilt(digest);
        const guard = self.guard.?;
        self.guard = null;
        return guard;
    }

    fn seal(self: *Receive, digest: [32]u8) ![32]u8 {
        const store = self.store;
        if (self.staged_barrier) try self.file.sync(store.io) else try barrier.file(store.io, self.file);
        store.mutex.lockUncancelable(store.io);
        const inserted = self.claimLocked(digest);
        store.mutex.unlock(store.io);
        const fresh = try inserted;
        if (fresh == null) {
            var existing = try store.acquire(digest);
            defer existing.deinit() catch |err| std.log.err("artifact lease cleanup: {s}", .{@errorName(err)});
            const buffer = try store.allocator.alloc(u8, std.heap.pageSize());
            defer store.allocator.free(buffer);
            try verify(store.io, existing.file, digest, self.bytes, buffer);
            if (self.staged_barrier) {
                try existing.file.sync(store.io);
            } else {
                try barrier.file(store.io, existing.file);
                try barrier.directory(store.io, store.directory);
            }
            self.finished = true;
            return digest;
        }
        const entry = fresh.?;
        var renamed = false;
        errdefer {
            store.mutex.lockUncancelable(store.io);
            if (renamed) {
                entry.phase = .uncertain;
                store.failed = true;
            } else {
                _ = store.entries.remove(digest);
                store.allocator.destroy(entry);
            }
            store.mutex.unlock(store.io);
            self.poisoned = true;
        }
        var final_name: [70]u8 = undefined;
        try store.directory.renamePreserve(&self.name, store.directory, fileName(self.kind, digest, &final_name), store.io);
        renamed = true;
        self.entry = entry;
        if (!self.staged_barrier) try barrier.directory(store.io, store.directory);
        store.mutex.lockUncancelable(store.io);
        if (self.protect_output) self.guard = store.protectLocked(entry) catch |err| {
            store.mutex.unlock(store.io);
            return err;
        };
        entry.phase = .live;
        store.mutex.unlock(store.io);
        self.finished = true;
        return digest;
    }

    fn claimLocked(self: *Receive, digest: [32]u8) !?*Entry {
        const store = self.store;
        if (!store.accepting) return error.ArtifactStoreClosed;
        if (store.failed) return error.ArtifactStoreUnreconciled;
        if (store.entries.get(digest)) |entry| {
            if (entry.phase != .live) return error.ArtifactUnavailable;
            if (entry.bytes != self.bytes or entry.kind != self.kind) return error.ArtifactDigestMismatch;
            if (self.protect_output) self.guard = try store.protectLocked(entry);
            return null;
        }
        const entry = try store.allocator.create(Entry);
        errdefer store.allocator.destroy(entry);
        entry.* = .{ .digest = digest, .bytes = self.bytes, .readers = 1, .kind = self.kind };
        try store.entries.put(store.allocator, digest, entry);
        return entry;
    }

    pub fn deinit(self: *Receive) !void {
        const store = self.store;
        if (self.guard) |*guard| guard.deinit();
        self.file.close(store.io);
        if (self.entry) |entry| {
            self.* = undefined;
            return store.unpin(entry);
        }
        defer store.release();
        defer self.* = undefined;
        store.directory.deleteFile(store.io, &self.name) catch |err| {
            store.quarantine();
            return err;
        };
        store.refund(self.bytes);
    }
};

fn fileName(kind: Kind, digest: [32]u8, buffer: []u8) []const u8 {
    return std.fmt.bufPrint(buffer, "{s}{s}", .{ switch (kind) {
        .body => "body-",
        .image => "image-",
    }, std.fmt.bytesToHex(digest, .lower) }) catch unreachable;
}

fn hex(bytes: []const u8) bool {
    for (bytes) |ch| if (!(ch >= '0' and ch <= '9') and !(ch >= 'a' and ch <= 'f')) return false;
    return true;
}

fn stageName(name: []const u8) bool {
    return name.len == 47 and std.mem.startsWith(u8, name, "artifact-") and std.mem.endsWith(u8, name, ".stage") and hex(name[9..41]);
}

fn verify(io: std.Io, file: std.Io.File, digest: [32]u8, bytes: u64, buffer: []u8) !void {
    if (try file.length(io) != bytes) return error.ArtifactLengthMismatch;
    var sum = Hash.init(.{});
    var offset: u64 = 0;
    while (offset < bytes) {
        const n: usize = @intCast(@min(buffer.len, bytes - offset));
        if (try file.readPositionalAll(io, buffer[0..n], offset) != n) return error.ArtifactTruncated;
        sum.update(buffer[0..n]);
        offset += n;
    }
    if (!std.mem.eql(u8, &sum.finalResult(), &digest)) return error.ArtifactDigestMismatch;
}

fn putTestImage(store: *Store, bytes: []const u8) ![32]u8 {
    var sp = try store.reserveImage(bytes.len);
    defer sp.deinit();
    var rec = try sp.receiveImage(bytes.len);
    defer rec.deinit() catch unreachable;
    try rec.write(bytes);
    return rec.finish(null);
}

fn putTestBody(store: *Store, bytes: []const u8) ![32]u8 {
    var sp = try store.reserveImage(bytes.len);
    defer sp.deinit();
    var rec = try sp.receiveBody(bytes.len);
    defer rec.deinit() catch unreachable;
    try rec.write(bytes);
    return rec.finish(null);
}

test "derived images retain retired bytes through the last reader and restart" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try Store.open(a, io, tmp.dir);
    var live = true;
    defer if (live) store.close();
    try store.setLimit(12);
    const first = try putTestImage(store, "first");
    const second = try putTestImage(store, "second");
    try std.testing.expectEqual(@as(u64, 11), store.usage().bytes);
    try std.testing.expectError(error.ArtifactCapacity, store.reserveImage(2));
    var reader = try store.acquire(first);
    try store.retire(first);
    try std.testing.expectEqual(@as(u64, 11), store.usage().bytes);
    try std.testing.expectError(error.ArtifactUnavailable, store.acquire(first));
    var bytes: [5]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 5), try reader.file.readPositionalAll(io, &bytes, 0));
    try std.testing.expectEqualStrings("first", &bytes);
    try reader.deinit();
    try std.testing.expectEqual(@as(u64, 6), store.usage().bytes);
    try std.testing.expectEqual(@as(u64, 5), store.usage().reclaimed);
    try std.testing.expectEqual(second, try putTestImage(store, "second"));
    try std.testing.expectEqual(@as(u64, 6), store.usage().bytes);
    store.close();
    live = false;
    store = try Store.open(a, io, tmp.dir);
    live = true;
    try std.testing.expectError(error.InsufficientArtifactDisk, store.setLimit(5));
    try store.setLimit(6);
    try std.testing.expectEqual(@as(u64, 6), store.usage().bytes);
    try std.testing.expectError(error.ArtifactMissing, store.acquire(first));
    var surviving = try store.acquire(second);
    store.close();
    live = false;
    var text_: [6]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 6), try surviving.file.readPositionalAll(io, &text_, 0));
    try std.testing.expectEqualStrings("second", &text_);
    try surviving.deinit();
    var name_buf: [70]u8 = undefined;
    const file = try tmp.dir.openFile(io, fileName(.image, second, &name_buf), .{});
    file.close(io);
}

test "artifact receiving rejects incomplete corrupt and overlength input" {
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const store = try Store.open(std.testing.allocator, io, tmp.dir);
    defer store.close();
    try store.setLimit(8);
    {
        var sp = try store.reserveImage(4);
        defer sp.deinit();
        var input = try sp.receiveBody(4);
        try input.write("ab");
        try std.testing.expectError(error.ArtifactTruncated, input.finish(null));
        try std.testing.expectError(error.ArtifactLengthExceeded, input.write("cde"));
        try input.write("cd");
        try std.testing.expectError(error.ArtifactDigestMismatch, input.finish(@splat(0)));
        try input.deinit();
    }
    try std.testing.expectEqual(@as(u64, 0), store.usage().bytes);
    {
        var sp = try store.reserveImage(4);
        defer sp.deinit();
        var input = try sp.receiveBody(4);
        try input.write("abcd");
        const digest = try input.finish(null);
        try store.retire(digest);
        try std.testing.expectEqual(@as(u64, 4), store.usage().bytes);
        try input.deinit();
    }
    try std.testing.expectEqual(@as(u64, 0), store.usage().bytes);
}

test "artifact failed cleanup keeps capacity charged" {
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const store = try Store.open(std.testing.allocator, io, tmp.dir);
    defer store.close();
    try store.setLimit(8);
    var sp = try store.reserveImage(4);
    defer sp.deinit();
    var input = try sp.receiveBody(4);
    try input.write("data");
    try tmp.dir.deleteFile(io, &input.name);
    try std.testing.expectError(error.FileNotFound, input.deinit());
    try std.testing.expectEqual(@as(u64, 4), store.usage().bytes);
    try std.testing.expect(store.usage().failed);
    try std.testing.expectError(error.ArtifactStoreUnreconciled, store.reserveImage(1));
}

test "artifact future acquisition guard spans duplicate publication and retirement" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const store = try Store.open(a, io, tmp.dir);
    defer store.close();
    var sp = try store.reserveImage(8);
    defer sp.deinit();
    var first = try sp.receiveBody(4);
    try first.write("same");
    var protected = try first.finishProtected(null);
    const digest = protected.digest();
    try first.deinit();
    var duplicate = try sp.receiveBody(4);
    try duplicate.write("same");
    var also = try duplicate.finishProtected(digest);
    try duplicate.deinit();
    try std.testing.expectEqual(@as(u64, 4), store.usage().bytes);
    try std.testing.expectError(error.ArtifactProtected, store.retire(digest));
    protected.deinit();
    try std.testing.expectError(error.ArtifactProtected, store.retire(digest));
    var reader = try store.acquire(digest);
    also.deinit();
    try store.retire(digest);
    try std.testing.expectError(error.ArtifactUnavailable, store.acquire(digest));
    var buffer: [4]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 4), try reader.file.readPositionalAll(io, &buffer, 0));
    try std.testing.expectEqualStrings("same", &buffer);
    try std.testing.expectEqual(@as(u64, 4), store.usage().bytes);
    try reader.deinit();
    try std.testing.expectEqual(@as(u64, 0), store.usage().bytes);
}

test "derived artifact admission recycles orphan bodies without evicting images or readers" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const store = try Store.open(a, io, tmp.dir);
    defer store.close();
    try store.setLimit(9);
    const body_id = try putTestBody(store, "body");
    const image_id = try putTestImage(store, "i");
    try store.bindFiles(image_id, &.{body_id});
    const unused_id = try putTestBody(store, "junk");
    var reader = try store.acquire(unused_id);
    try std.testing.expectError(error.ArtifactCapacity, store.reserveImage(2));
    const denial = store.usage().last_denial.?;
    try std.testing.expectEqual(.image_bundle, denial.operation);
    try std.testing.expectEqual(@as(u64, 2), denial.requested);
    try std.testing.expectEqual(@as(u64, 9), denial.used);
    try reader.deinit();
    _ = try putTestImage(store, "ok");
    try std.testing.expectError(error.ArtifactMissing, store.acquire(unused_id));
    var saved = try store.acquire(image_id);
    defer saved.deinit() catch unreachable;
    var component = try store.acquire(body_id);
    defer component.deinit() catch unreachable;
    try std.testing.expectEqual(@as(u64, 4), store.usage().derived_reclaimed_bytes);
    try std.testing.expectEqual(@as(u64, 7), store.usage().bytes);
    try std.testing.expectEqual(@as(u64, 1), store.usage().admission_denials);
}

test "search image dependencies share physical disk and retire after the final reader" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const store = try Store.open(a, io, tmp.dir);
    defer store.close();
    var sp = try store.reserveImage(6);
    defer sp.deinit();
    var body: Guard = body: {
        var output = try sp.receiveBody(4);
        defer output.deinit() catch unreachable;
        try output.write("data");
        break :body try output.finishProtected(null);
    };
    var roots: [2][32]u8 = undefined;
    for (&roots, 0..) |*id, i| {
        var output = try sp.receiveImage(1);
        defer output.deinit() catch unreachable;
        try output.write(if (i == 0) "a" else "b");
        var root = try output.finishProtected(null);
        defer root.deinit();
        id.* = root.digest();
        var namespace: [70]u8 = undefined;
        try tmp.dir.createDir(io, try std.fmt.bufPrint(&namespace, "files-{s}", .{std.fmt.bytesToHex(id.*, .lower)}), .default_dir);
        try store.bindFiles(id.*, &.{ body.digest(), body.digest() });
    }
    const component = body.digest();
    body.deinit();
    try std.testing.expectEqual(@as(u64, 6), store.usage().bytes);
    var first = try store.acquire(roots[0]);
    try store.retire(roots[0]);
    try std.testing.expectEqual(@as(u64, 6), store.usage().bytes);
    try first.deinit();
    try std.testing.expectEqual(@as(u64, 5), store.usage().bytes);
    var shared = try store.acquire(component);
    try shared.deinit();
    try store.retire(roots[1]);
    try std.testing.expectEqual(@as(u64, 0), store.usage().bytes);
    try std.testing.expectError(error.ArtifactMissing, store.acquire(component));
}

test "staged optional artifact barrier persists bodies after syncDirectory" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const store = try Store.open(a, io, tmp.dir);
    defer store.close();
    var sp = try store.reserveImage(5);
    defer sp.deinit();
    var body = try sp.receiveBody(5);
    defer body.deinit() catch {};
    try body.write("hello");
    var guard = try body.finishStagedProtected(null);
    defer guard.deinit();
    try store.syncDirectory();
    var lease = try store.acquire(guard.digest());
    defer lease.deinit() catch {};
    var buf: [5]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 5), try lease.file.readPositionalAll(io, &buf, 0));
    try std.testing.expectEqualStrings("hello", &buf);
}

test "hardLinkBodyStagedProtected ingests immutable files with zero copy and exact quota accounting" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const store = try Store.open(a, io, tmp.dir);
    defer store.close();
    const payload = "immutable-native-segment-bytes";
    {
        const f = try tmp.dir.createFile(io, "src-seg", .{});
        defer f.close(io);
        try f.writePositionalAll(io, payload, 0);
    }
    var digest: [32]u8 = undefined;
    Hash.hash(payload, &digest, .{});
    var space = try store.reserveImage(payload.len);
    defer space.deinit();
    var guard = try space.hardLinkBodyStagedProtected(tmp.dir, "src-seg", payload.len, digest);
    defer guard.deinit();
    try store.syncDirectory();
    try tmp.dir.deleteFile(io, "src-seg");
    try std.testing.expectEqual(@as(u64, payload.len), store.usage().bytes);
    var lease = try store.acquire(digest);
    defer lease.deinit() catch {};
    var buf: [payload.len]u8 = undefined;
    try std.testing.expectEqual(payload.len, try lease.file.readPositionalAll(io, &buf, 0));
    try std.testing.expectEqualStrings(payload, &buf);
}
