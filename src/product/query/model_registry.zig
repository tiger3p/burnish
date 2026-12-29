//! Coordinator-owned model registrations. Handles outlive all active queries,
//! callbacks and frozen pages. Runtime bindings are not deployment JSON data.
const std = @import("std");
const raw = @import("../../protocol/search/model.zig");
pub const Control = @import("wimble_kernel").root.gbdt.ModelControl;
pub const Row = struct { kind: []const u8, key: []const u8, base_score: f32, score: f32, values: []const raw.Value };
pub const Entry = struct {
    name: []const u8,
    version: u64,
    context: []const u8 = &.{},
    handle: ?*anyopaque = null,
    retain: *const fn (?*anyopaque) void,
    release: *const fn (?*anyopaque) void,
    /// Thread-safe; every output must be finite. Borrowed inputs/allocator end
    /// at return. Use control.check for cooperative work/cancellation bounds.
    score: *const fn (?*anyopaque, []const u8, []const u8, []const Row, []f32, Control) anyerror!void,
};
pub const Registry = struct {
    storage: std.heap.ArenaAllocator,
    entries: []const Entry,
    pub fn init(a: std.mem.Allocator, entries: []const Entry) !Registry {
        var storage = std.heap.ArenaAllocator.init(a);
        errdefer storage.deinit();
        const owned = try storage.allocator().alloc(Entry, entries.len);
        var retained: usize = 0;
        errdefer for (owned[0..retained]) |entry| entry.release(entry.handle);
        for (entries, owned, 0..) |entry, *copy, i| {
            if (entry.name.len == 0 or !std.unicode.utf8ValidateSlice(entry.name)) return error.InvalidQueryPlan;
            for (owned[0..i]) |prior| if (prior.version == entry.version and std.mem.eql(u8, prior.name, entry.name)) return error.DuplicateModel;
            copy.* = entry;
            copy.name = try storage.allocator().dupe(u8, entry.name);
            copy.context = try storage.allocator().dupe(u8, entry.context);
            entry.retain(entry.handle);
            retained += 1;
        }
        return .{ .storage = storage, .entries = owned };
    }
    pub fn deinit(self: *Registry) void {
        for (self.entries) |entry| entry.release(entry.handle);
        self.storage.deinit();
        self.* = undefined;
    }
    pub fn find(self: *const Registry, stage: raw.Stage) !*const Entry {
        for (self.entries) |*entry| if (entry.version == stage.version and std.mem.eql(u8, entry.name, stage.name)) return entry;
        return error.UnknownModel;
    }
};
