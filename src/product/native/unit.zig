//! Exclusive native run owner. Construction happens on startup IO; source
//! preflight uses pure Core costs and never borrows this mutable Writer.
const std = @import("std");
const envs = @import("../../runtime/environment.zig");
const schema = @import("../source/schema.zig");
const Tracked = @import("wimble_kernel").index.write.tracked.TrackedWriter;
const Files = @import("files.zig").Files;
const RamStore = @import("wimble_kernel").index.catalog.directory.RamStore;
const encrypted_io = @import("../storage/encrypted_io.zig");
pub const Unit = struct {
    environment: ?envs.Lease,
    files: *Files,
    writer: *Tracked,
    pub fn create(environment: *envs.Environment, directory: std.Io.Dir, scope: u64, boot: [16]u8, definition: *schema.Schema, flush_bytes: usize, account: *@import("account.zig").Account) !*Unit {
        var lease: ?envs.Lease = try environment.retain();
        errdefer envs.Lease.release(&lease);
        const a = lease.?.allocator();
        const io = lease.?.io();
        const self = try a.create(Unit);
        errdefer a.destroy(self);
        const name = try std.fmt.allocPrint(a, "native-{d}-{s}", .{ scope, std.fmt.bytesToHex(boot, .lower) });
        errdefer a.free(name);
        var parent: [std.fs.max_path_bytes]u8 = undefined;
        const n = try directory.realPath(io, &parent);
        const path = try std.fmt.allocPrint(a, "{s}/{s}", .{ parent[0..n], name });
        defer a.free(path);
        errdefer directory.deleteTree(io, name) catch |err| std.log.err("native startup cleanup: {s}", .{@errorName(err)});
        const files = try Files.create(environment, directory, name);
        errdefer files.release() catch |err| std.log.err("native startup files: {s}", .{@errorName(err)});
        const writer = try Tracked.createWithOptions(a, io, path, definition.native.borrow(), .{
            .flush_bytes = flush_bytes,
            .admission = try files.admission(account),
            .output_persistence = .rebuildable,
            .paged_blocks = encrypted_io.EncryptedStorageIo.isEncryptedIo(io),
            .seal_scope = .appended,
            .collect_stats = true,
        });
        errdefer writer.destroy();
        a.free(name);
        self.* = .{ .environment = lease, .files = files, .writer = writer };
        return self;
    }
    /// Ephemeral in-memory native unit backed directly by Core `Directory.RamStore`
    /// (exact 1-byte-aligned slices accounted to heap `Budget`, zero OS syscalls,
    /// zero `Account.disk` distortion). `restart.save` and `tier_compact` materialize
    /// segments to durable disk transparently.
    pub fn createInMemory(environment: *envs.Environment, scope: u64, boot: [16]u8, definition: *schema.Schema, flush_bytes: usize) !*Unit {
        var lease: ?envs.Lease = try environment.retain();
        errdefer envs.Lease.release(&lease);
        const a = lease.?.allocator();
        const base_io = lease.?.io();
        const self = try a.create(Unit);
        errdefer a.destroy(self);
        const name = try std.fmt.allocPrint(a, "native-mem-{d}-{s}", .{ scope, std.fmt.bytesToHex(boot, .lower) });
        defer a.free(name);
        const ram_store = try RamStore.create(a, base_io);
        var ram_owned = true;
        errdefer if (ram_owned) ram_store.release();
        const files = try Files.createInMemory(environment, name, ram_store);
        ram_owned = false;
        errdefer files.release() catch |err| std.log.err("native mem files: {s}", .{@errorName(err)});
        const writer = try Tracked.createInMemory(a, base_io, ram_store, definition.native.borrow(), .{
            .flush_bytes = flush_bytes,
            .admission = null,
            .output_persistence = .rebuildable,
            .paged_blocks = encrypted_io.EncryptedStorageIo.isEncryptedIo(base_io),
            .seal_scope = .appended,
            .collect_stats = true,
        });
        errdefer writer.destroy();
        self.* = .{ .environment = lease, .files = files, .writer = writer };
        return self;
    }
    /// After native Writer users and every run/base borrow have ended. This
    /// startup run is derived; canonical recovery never relies on its files.
    pub fn destroy(self: *Unit) !void {
        const a = self.environment.?.allocator();
        self.writer.destroy();
        const deleted = self.files.release();
        var lease = self.environment;
        a.destroy(self);
        envs.Lease.release(&lease);
        try deleted;
    }
};
