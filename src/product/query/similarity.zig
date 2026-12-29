//! Immutable deployment bindings for pure native lexical scorers. Callback code
//! remains loaded for the server lifetime; no mutable plugin state crosses Core.
const std = @import("std");
const native = @import("wimble_kernel").query.score.similarity;
const logical = @import("../../protocol/search/query.zig");
const A = std.mem.Allocator;
pub const Entry = struct {
    name: []const u8,
    version: u64,
    requires_ttf: bool = false,
    requires_collection_stats: bool = false,
    handle: ?*anyopaque = null,
    retain: ?*const fn (?*anyopaque) void = null,
    release: ?*const fn (?*anyopaque) void = null,
    score: @FieldType(native.Provider, "score"),
    explain: @FieldType(native.Provider, "explain") = null,
};
pub const Registry = struct {
    storage: std.heap.ArenaAllocator,
    entries: []const Entry,
    pub fn init(a: A, entries: []const Entry) !Registry {
        var storage = std.heap.ArenaAllocator.init(a);
        errdefer storage.deinit();
        const owned = try storage.allocator().alloc(Entry, entries.len);
        var retained: usize = 0;
        errdefer for (owned[0..retained]) |entry| {
            if (entry.release) |rel| rel(entry.handle);
        };
        for (entries, owned, 0..) |entry, *copy, i| {
            try (logical.Similarity{ .provider = .{ .name = entry.name, .version = entry.version } }).validate();
            for (owned[0..i]) |prior| if (prior.version == entry.version and std.mem.eql(u8, prior.name, entry.name)) return error.DuplicateSimilarity;
            copy.* = entry;
            copy.name = try storage.allocator().dupe(u8, entry.name);
            if (entry.retain) |ret| ret(entry.handle);
            retained += 1;
        }
        return .{ .storage = storage, .entries = owned };
    }
    pub fn deinit(self: *Registry) void {
        for (self.entries) |entry| {
            if (entry.release) |rel| rel(entry.handle);
        }
        self.storage.deinit();
        self.* = undefined;
    }
};
pub fn resolve(entries: []const Entry, input: logical.Similarity) !native.BM25 {
    var result = native.BM25{ .k1 = input.k1, .b = input.b };
    const requested = input.provider orelse return result;
    for (entries) |entry| {
        if (entry.version != requested.version or !std.mem.eql(u8, entry.name, requested.name)) continue;
        result.provider = .{
            .name = entry.name,
            .version = entry.version,
            .context = requested.context,
            .handle = entry.handle,
            .requires_ttf = entry.requires_ttf,
            .requires_collection_stats = entry.requires_collection_stats,
            .score = entry.score,
            .explain = entry.explain,
        };
        return result;
    }
    return error.UnknownSimilarity;
}
