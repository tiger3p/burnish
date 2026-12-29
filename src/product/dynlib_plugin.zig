//! Shared Product-layer C ABI dynamic library (`dlopen` / `std.DynLib`) lifetime
//! primitives (`ZS-316`).
//!
//! Boundary invariant (`AGENTS.md §1`):
//! - Strictly confined to `src/product/` so `src/core/` stays 100% pure Zig with
//!   0 C dependencies.
//! - Provides atomic refcounting for both loaded `std.DynLib` handles and opaque
//!   plugin instance handles so `dlclose` (`std.DynLib.close`) NEVER executes while
//!   any registry, `Schema`, `IndexReader`, or active query retains an instance.
const std = @import("std");
const A = std.mem.Allocator;

/// Atomic refcounted wrapper around an open `std.DynLib`.
pub const LibraryHandle = struct {
    allocator: A,
    refs: std.atomic.Value(usize),
    lib: std.DynLib,

    pub fn create(a: A, lib: std.DynLib) !*LibraryHandle {
        const self = try a.create(LibraryHandle);
        self.* = .{
            .allocator = a,
            .refs = .init(1),
            .lib = lib,
        };
        return self;
    }

    pub fn retain(self: *LibraryHandle) void {
        const prev = self.refs.fetchAdd(1, .monotonic);
        std.debug.assert(prev > 0);
    }

    pub fn release(self: *LibraryHandle) void {
        if (self.refs.fetchSub(1, .acq_rel) == 1) {
            const a = self.allocator;
            self.lib.close();
            a.destroy(self);
        }
    }
};

/// Atomic refcounted plugin instance tied to a parent `LibraryHandle`.
/// `VTable` must expose optional `create_instance` and `destroy_instance` C callbacks.
pub fn Instance(comptime VTable: type) type {
    return struct {
        const Self = @This();

        allocator: A,
        refs: std.atomic.Value(usize),
        library: *LibraryHandle,
        vtable: *const VTable,
        instance: ?*anyopaque,

        pub fn create(a: A, library: *LibraryHandle, vtable: *const VTable) !*Self {
            const inst_ptr: ?*anyopaque = if (vtable.create_instance) |ctor|
                ctor() orelse return error.PluginInitFailed
            else
                null;
            errdefer if (vtable.create_instance != null) if (vtable.destroy_instance) |dtor| dtor(inst_ptr);
            const self = try a.create(Self);
            library.retain();
            self.* = .{
                .allocator = a,
                .refs = .init(1),
                .library = library,
                .vtable = vtable,
                .instance = inst_ptr,
            };
            return self;
        }

        pub fn retain(ptr: ?*anyopaque) void {
            const self: *Self = @ptrCast(@alignCast(ptr.?));
            const prev = self.refs.fetchAdd(1, .monotonic);
            std.debug.assert(prev > 0);
        }

        pub fn release(ptr: ?*anyopaque) void {
            const self: *Self = @ptrCast(@alignCast(ptr.?));
            if (self.refs.fetchSub(1, .acq_rel) == 1) {
                const a = self.allocator;
                const lib = self.library;
                if (self.vtable.create_instance != null) if (self.vtable.destroy_instance) |dtor| dtor(self.instance);
                a.destroy(self);
                lib.release();
            }
        }
    };
}

/// Validate a NUL-terminated UTF-8 plugin name or identifier within `max_len`.
pub fn validateIdentifier(zptr: ?[*:0]const u8, max_len: usize) ![]const u8 {
    const p = zptr orelse return error.InvalidPluginDescriptor;
    const slice = std.mem.sliceTo(p, 0);
    if (slice.len == 0 or slice.len > max_len or !std.unicode.utf8ValidateSlice(slice)) {
        return error.InvalidPluginDescriptor;
    }
    return slice;
}
