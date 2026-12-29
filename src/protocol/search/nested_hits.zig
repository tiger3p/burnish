//! Post-Top-K JSON Nested `inner_hits` wire contract (`DESIGN-QUERY-DSL §2.2 & §3.1`).
//!
//! Pure protocol types with zero Core, storage, or server dependencies.
//! Piggybacks on post-Top-K `op=9` shard hydration with bounded window & sort limits.
const std = @import("std");
const A = std.mem.Allocator;
const filters_mod = @import("filters.zig");
const values_mod = @import("values.zig");
const inspect_mod = @import("inspect.zig");

pub const max_specs: usize = 32;
pub const max_size: u32 = 100;
pub const max_window: u32 = 1000;
pub const max_sorts: usize = 8;
pub const max_path_segments: usize = 64;

pub const JsonType = @FieldType(values_mod.JsonProjection, "type");

pub const Sort = struct {
    /// Path segments relative to the matched nested object scope.
    path: []const []const u8,
    kind: JsonType,
    desc: bool = false,
    missing_first: bool = false,
    selector: values_mod.Selector = .min,
};

pub const Spec = struct {
    name: []const u8,
    query: filters_mod.JsonNested,
    size: u32 = 3,
    offset: u32 = 0,
    sorts: []const Sort = &.{},
    source: ?inspect_mod.SourceFilter = null,
};

pub const InnerHit = struct {
    /// Multi-valued JSON field row ordinal (0 for single-valued JSON fields).
    row_index: u32 = 0,
    /// 0-based pre-order occurrence ordinal of the matched nested object within that row.
    offset: u32,
    sort: []const ?values_mod.Scalar = &.{},
    source_json: ?[]const u8 = null,
};

pub const Group = struct {
    name: []const u8,
    total: u64,
    hits: []const InnerHit = &.{},
};

fn validateIdent(s: []const u8, err: anyerror) !void {
    if (s.len == 0 or s.len > 256 or !std.unicode.utf8ValidateSlice(s)) return err;
}

pub fn validateSpecs(specs: []const Spec) !void {
    if (specs.len > max_specs) return error.InvalidSearchRequest;
    for (specs, 0..) |spec, i| {
        try validateIdent(spec.name, error.InvalidSearchRequest);
        for (specs[0..i]) |prev| {
            if (std.mem.eql(u8, prev.name, spec.name)) return error.InvalidSearchRequest;
        }
        try validateIdent(spec.query.field, error.InvalidSearchRequest);
        if (spec.query.path.len > max_path_segments) return error.InvalidSearchRequest;
        for (spec.query.path) |seg| try validateIdent(seg, error.InvalidSearchRequest);
        try filters_mod.validateNested(spec.query);
        if (spec.size > max_size) return error.InvalidSearchRequest;
        const win = std.math.add(u32, spec.offset, spec.size) catch return error.InvalidSearchRequest;
        if (win > max_window) return error.InvalidSearchRequest;
        if (spec.sorts.len > max_sorts) return error.InvalidSearchRequest;
        for (spec.sorts) |s| {
            if (s.path.len == 0 or s.path.len > max_path_segments) return error.InvalidSearchRequest;
            for (s.path) |seg| try validateIdent(seg, error.InvalidSearchRequest);
        }
        if (spec.source) |sf| try sf.validate();
    }
}

pub fn validateHitGroups(hit_groups: []const []const Group, expected_hits: usize) !void {
    if (hit_groups.len != expected_hits) return error.InvalidSearchResult;
    for (hit_groups) |groups| {
        if (groups.len > max_specs) return error.InvalidSearchResult;
        for (groups, 0..) |g, gi| {
            try validateIdent(g.name, error.InvalidSearchResult);
            for (groups[0..gi]) |prev| {
                if (std.mem.eql(u8, prev.name, g.name)) return error.InvalidSearchResult;
            }
            if (g.hits.len > max_size) return error.InvalidSearchResult;
            for (g.hits) |h| {
                if (h.sort.len > max_sorts) return error.InvalidSearchResult;
                if (h.source_json) |src| try inspect_mod.validateSourceJson(src);
            }
        }
    }
}

pub fn writeSpecs(w: anytype, specs: []const Spec) !void {
    try validateSpecs(specs);
    try values_mod.write(w, specs);
}

pub fn readSpecs(a: A, r: anytype) ![]const Spec {
    const specs = try values_mod.read([]const Spec, a, r);
    try validateSpecs(specs);
    return specs;
}

pub fn readHitGroups(a: A, r: anytype, expected_hits: usize) ![]const []const Group {
    const groups = try values_mod.read([]const []const Group, a, r);
    try validateHitGroups(groups, expected_hits);
    return groups;
}

pub fn cloneSpecs(a: A, specs: []const Spec) ![]const Spec {
    if (specs.len == 0) return &.{};
    return values_mod.copy([]const Spec, a, specs);
}

test "nested_hits specs and results wire round-trip and negative validation" {
    const bytes_mod = @import("../client/bytes.zig");
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const aa = arena.allocator();

    const specs = [_]Spec{.{
        .name = "red_items",
        .query = .{
            .field = "meta",
            .path = &.{"items"},
            .nodes = &.{.{ .path = .{ .path = &.{"color"}, .predicate = .{ .equal = .{ .string = "red" } } } }},
            .root = 0,
        },
        .size = 5,
        .offset = 1,
        .sorts = &.{.{ .path = &.{"price"}, .kind = .i64, .desc = true }},
        .source = .{ .enabled = true, .includes = &.{ "sku", "price" } },
    }};

    var buf: [2048]u8 = undefined;
    var w = bytes_mod.Writer{ .bytes = &buf };
    try writeSpecs(&w, &specs);
    var r = bytes_mod.Reader{ .bytes = buf[0..w.offset] };
    const decoded = try readSpecs(aa, &r);
    try r.end();
    try std.testing.expectEqual(@as(usize, 1), decoded.len);
    try std.testing.expectEqualStrings("red_items", decoded[0].name);
    try std.testing.expectEqual(@as(u32, 5), decoded[0].size);
    try std.testing.expectEqual(@as(u32, 1), decoded[0].offset);

    const groups = [_][]const Group{
        &.{.{
            .name = "red_items",
            .total = 3,
            .hits = &.{.{
                .row_index = 0,
                .offset = 2,
                .sort = &.{.{ .signed = 30 }},
                .source_json = "{\"sku\":\"A\",\"price\":30}",
            }},
        }},
    };
    var rbuf: [2048]u8 = undefined;
    var rw = bytes_mod.Writer{ .bytes = &rbuf };
    try validateHitGroups(&groups, groups.len);
    try values_mod.write(&rw, @as([]const []const Group, &groups));
    var rr = bytes_mod.Reader{ .bytes = rbuf[0..rw.offset] };
    const dec_groups = try readHitGroups(aa, &rr, 1);
    try rr.end();
    try std.testing.expectEqual(@as(u64, 3), dec_groups[0][0].total);
    try std.testing.expectEqualStrings("{\"sku\":\"A\",\"price\":30}", dec_groups[0][0].hits[0].source_json.?);

    // Negative: size > 100 rejected
    var bad = specs[0];
    bad.size = 101;
    try std.testing.expectError(error.InvalidSearchRequest, validateSpecs(&.{bad}));
}
