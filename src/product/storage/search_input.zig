//! File export borrows no future WAL lookup capability. These immutable roots
//! own exactly the map/native backing consumed by physical checkpoint work.
const std = @import("std");
const envs = @import("../../runtime/environment.zig");
const generations = @import("../read/generation.zig");
const RunMap = @import("../read/run_map.zig").RunMap;
const TermTable = @import("../read/term_stats.zig").TermTable;
const Schema = @import("../source/schema.zig").Schema;
const Native = @import("../native/image.zig").Image;
const format = @import("map.zig");
const Runs = @import("map_runs.zig").Runs;
const roles = std.enums.values(format.Role);

pub const RoleStore = union(enum) {
    map: RunMap,
    terms: TermTable,

    pub const Iterator = union(enum) {
        map: RunMap.Iterator,
        terms: TermTable.Iterator,

        pub fn deinit(self: *Iterator) void {
            switch (self.*) {
                .map => |*it| it.deinit(),
                .terms => |*it| it.deinit(),
            }
        }

        pub fn next(self: *Iterator) format.ReadError!?format.Entry {
            return switch (self.*) {
                .map => |*it| it.next(),
                .terms => |*it| it.next(),
            };
        }
    };

    pub fn forkPinned(self: RoleStore) !RoleStore {
        return switch (self) {
            .map => |m| .{ .map = try m.forkPinned() },
            .terms => |t| .{ .terms = try t.forkPinned() },
        };
    }

    pub fn deinitPinned(self: *RoleStore) void {
        switch (self.*) {
            .map => |*m| m.deinitPinned(),
            .terms => |*t| t.deinitPinned(),
        }
    }

    pub fn hasChanges(self: RoleStore) bool {
        return switch (self) {
            .map => |m| m.hasChanges(),
            .terms => |t| t.hasChanges(),
        };
    }

    pub fn backing(self: RoleStore) ?*Runs {
        return switch (self) {
            .map => |m| m.backing(),
            .terms => |t| t.backing(),
        };
    }

    pub fn iterator(self: RoleStore, from: []const u8) Iterator {
        return switch (self) {
            .map => |m| .{ .map = m.iterator(from) },
            .terms => |t| .{ .terms = t.iterator(from) },
        };
    }

    pub fn prefixIterator(self: RoleStore, from: []const u8, count: usize) Iterator {
        return switch (self) {
            .map => |m| .{ .map = m.prefixIterator(from, count) },
            .terms => |t| .{ .terms = t.prefixIterator(from, count) },
        };
    }

    pub fn canRebaseFrom(self: RoleStore, captured: RoleStore) bool {
        return switch (self) {
            .map => |m| m.canRebaseFrom(captured.map),
            .terms => |t| t.canRebaseFrom(captured.terms),
        };
    }
};

pub const Input = struct {
    const Self = @This();
    environment: ?envs.Lease,
    references: std.atomic.Value(usize) = .init(1),
    definition: *Schema,
    bound: generations.Binding,
    maps: [roles.len]RoleStore = undefined,
    maps_len: usize = 0,
    parts: Native = .{},
    has_retired_sources: bool = true,
    live_documents: u64 = 0,

    pub fn capture(environment: *envs.Environment, generation: *const generations.Generation) !*Self {
        var stores: [roles.len]RoleStore = undefined;
        for (roles, &stores) |role, *store| store.* = mapOf(generation, role);
        var lease: ?envs.Lease = try environment.retain();
        errdefer envs.Lease.release(&lease);
        const a = environment.allocator;
        const self = try a.create(Self);
        errdefer a.destroy(self);
        const definition = try @constCast(generation.schema()).retain();
        self.* = .{
            .environment = lease,
            .definition = definition,
            .bound = generation.binding(),
            .has_retired_sources = generation.relations().has_retired_sources,
            .live_documents = generation.statistics().documents,
        };
        errdefer self.releaseBacking();
        for (stores) |store| {
            self.maps[self.maps_len] = try store.forkPinned();
            self.maps_len += 1;
        }
        self.parts = try generation.native().fork();
        return self;
    }
    pub fn retain(self: *Self) !*Self {
        var count = self.references.load(.monotonic);
        while (true) {
            if (count == std.math.maxInt(usize)) return error.TooManyReaders;
            if (self.references.cmpxchgWeak(count, count + 1, .monotonic, .monotonic)) |actual| count = actual else return self;
        }
    }
    fn releaseBacking(self: *Self) void {
        self.parts.deinit();
        for (self.maps[0..self.maps_len]) |*map_| map_.deinitPinned();
        self.maps_len = 0;
        self.definition.release();
    }
    /// IO/reclaim worker. Live generations and active readers retain their own
    /// source pins independently; destroying this input never fences them.
    pub fn release(self: *Self) void {
        const old = self.references.fetchSub(1, .acq_rel);
        std.debug.assert(old != 0);
        if (old != 1) return;
        self.releaseBacking();
        const a = self.environment.?.allocator();
        var lease = self.environment;
        a.destroy(self);
        envs.Lease.release(&lease);
    }
    pub fn binding(self: *const Self) generations.Binding {
        return self.bound;
    }
    pub fn schema(self: *const Self) *const Schema {
        return self.definition;
    }
    pub fn native(self: *const Self) *const Native {
        return &self.parts;
    }
    pub fn map(self: *const Self, role: format.Role) RoleStore {
        return self.maps[@backingInt(role) - 1];
    }
    pub fn edgeFilter(self: *const Self, reverse: bool) @import("../read/relations.zig").Relations.EdgeFilter {
        return .{ .sources = self.map(.sources).map, .reversed = reverse, .has_retired_sources = self.has_retired_sources };
    }
};

pub fn mapOf(image: *const generations.Generation, role: format.Role) RoleStore {
    return switch (role) {
        .entities => .{ .map = image.entities().keys },
        .forward => .{ .map = image.relations().forward },
        .reverse => .{ .map = image.relations().reverse },
        .sources => .{ .map = image.relations().sources },
        .lexical_fields => .{ .map = image.statistics().fields },
        .lexical_terms => .{ .terms = image.statistics().terms },
        .sparse_documents => .{ .map = image.statistics().sparse.documents },
        .sparse_dimensions => .{ .map = image.statistics().sparse.dimensions },
        .addresses => .{ .map = image.native().mapping },
    };
}

/// `RunMap` selector for all last-write-wins roles (everything except `.lexical_terms`).
pub fn builderMap(builder: *generations.Builder, role: format.Role) *RunMap {
    return switch (role) {
        .entities => &builder.entities.keys,
        .forward => &builder.relations.forward,
        .reverse => &builder.relations.reverse,
        .sources => &builder.relations.sources,
        .lexical_fields => &builder.statistics.fields,
        .sparse_documents => &builder.statistics.sparse.documents,
        .sparse_dimensions => &builder.statistics.sparse.dimensions,
        .addresses => &builder.native.mapping,
        .lexical_terms => unreachable,
    };
}

test "physical search input preserves export roots independently of source generation lifetime" {
    const a = std.testing.allocator;
    const environment = try envs.Environment.create(a, std.testing.io, null);
    defer environment.destroy() catch unreachable;
    var model = @import("wimble_kernel").model.schema.Schema.init(a);
    defer model.deinit();
    const schema = try Schema.create(environment, "menu", &model, &.{});
    defer schema.release();
    var builder = try generations.Builder.create(environment, 1, schema, null);
    defer builder.deinit();
    try builder.entities.keys.put(a, "export-key", "export-value");
    var image: ?*generations.Generation = try builder.finishFixture();
    defer if (image) |held| held.release();
    const input = try Input.capture(environment, image.?);
    defer input.release();
    image.?.release();
    image = null;
    const g = (try input.map(.entities).map.get("export-key")).?;
    defer g.deinit();
    try std.testing.expectEqualStrings("export-value", g.bytes);
}
