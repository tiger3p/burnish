//! Low-level same-HLC Top-K relational join hydration (`include`) wire contract (`DESIGN-QUERY-DSL §2.5`).
//!
//! Pure protocol types with zero Core, storage, or server dependencies.
//! Iterative/depth-bounded validation and wire serialization prevent untrusted recursion.
const std = @import("std");
const A = std.mem.Allocator;
const query_mod = @import("query.zig");
const relations_mod = @import("relations.zig");
const inspect_mod = @import("inspect.zig");
const values_mod = @import("values.zig");

pub const max_depth: usize = 4;
pub const max_specs_per_level: usize = 16;
pub const max_total_specs: usize = 64;
pub const max_targets_per_spec: usize = 32;
pub const max_limit_per_hit: u32 = 100;
pub const max_total_entities: usize = 1000;

pub const Spec = struct {
    alias: []const u8,
    field: []const u8,
    direction: relations_mod.Direction = .outgoing,
    /// Empty means polymorphic across all permitted target kinds.
    targets: []const []const u8 = &.{},
    where: ?query_mod.Plan = null,
    limit: u32 = 10,
    source: ?inspect_mod.SourceFilter = null,
    children: []const Spec = &.{},
};

pub const EntityRef = struct {
    kind: []const u8,
    key: []const u8,
};

pub const AliasLinks = struct {
    alias: []const u8,
    refs: []const EntityRef,
};

pub const Entity = struct {
    kind: []const u8,
    key: []const u8,
    source_json: ?[]const u8 = null,
    links: []const AliasLinks = &.{},
};

pub const Table = struct {
    entities: []const Entity = &.{},
    /// Parallel to `SearchResult.hits`: `hit_links[i]` holds the alias links for `hits[i]`.
    hit_links: []const []const AliasLinks = &.{},

    pub fn empty(self: Table) bool {
        return self.entities.len == 0 and self.hit_links.len == 0;
    }
};

fn validateIdent(s: []const u8) !void {
    if (s.len == 0 or s.len > 256 or !std.unicode.utf8ValidateSlice(s)) return error.InvalidSearchRequest;
}

pub fn validateSpecs(specs: []const Spec) !void {
    var total: usize = 0;
    try validateSpecsDepth(specs, 0, &total);
}

fn validateSpecsDepth(specs: []const Spec, depth: usize, total: *usize) !void {
    if (depth >= max_depth and specs.len != 0) return error.InvalidSearchRequest;
    if (specs.len > max_specs_per_level) return error.InvalidSearchRequest;
    for (specs, 0..) |spec, i| {
        total.* += 1;
        if (total.* > max_total_specs) return error.InvalidSearchRequest;
        try validateIdent(spec.alias);
        try validateIdent(spec.field);
        for (specs[0..i]) |prev| {
            if (std.mem.eql(u8, prev.alias, spec.alias)) return error.InvalidSearchRequest;
        }
        if (spec.targets.len > max_targets_per_spec) return error.InvalidSearchRequest;
        for (spec.targets, 0..) |tk, ti| {
            try validateIdent(tk);
            for (spec.targets[0..ti]) |prev| {
                if (std.mem.eql(u8, prev, tk)) return error.InvalidSearchRequest;
            }
        }
        if (spec.where) |wp| {
            try query_mod.validate(wp);
            try query_mod.rejectExternalPlanNodes(wp, false);
        }
        if (spec.limit == 0 or spec.limit > max_limit_per_hit) return error.InvalidSearchRequest;
        if (spec.source) |sf| try sf.validate();
        if (spec.children.len != 0) try validateSpecsDepth(spec.children, depth + 1, total);
    }
}

fn validateAliasLinks(links: []const AliasLinks) !void {
    if (links.len > max_total_specs) return error.InvalidSearchResult;
    for (links, 0..) |al, i| {
        if (al.alias.len == 0 or !std.unicode.utf8ValidateSlice(al.alias)) return error.InvalidSearchResult;
        for (links[0..i]) |prev| {
            if (std.mem.eql(u8, prev.alias, al.alias)) return error.InvalidSearchResult;
        }
        if (al.refs.len > max_limit_per_hit) return error.InvalidSearchResult;
        for (al.refs) |ref| {
            if (ref.kind.len == 0 or ref.key.len == 0 or !std.unicode.utf8ValidateSlice(ref.kind) or !std.unicode.utf8ValidateSlice(ref.key)) {
                return error.InvalidSearchResult;
            }
        }
    }
}

pub fn validateTable(table: Table, expected_hits: ?usize) !void {
    if (table.entities.len > max_total_entities) return error.InvalidSearchResult;
    for (table.entities, 0..) |ent, ei| {
        if (ent.kind.len == 0 or ent.key.len == 0 or !std.unicode.utf8ValidateSlice(ent.kind) or !std.unicode.utf8ValidateSlice(ent.key)) {
            return error.InvalidSearchResult;
        }
        if (ei != 0) {
            const prev = table.entities[ei - 1];
            const kord = std.mem.order(u8, prev.kind, ent.kind);
            if (kord == .gt or (kord == .eq and std.mem.order(u8, prev.key, ent.key) != .lt)) {
                return error.InvalidSearchResult;
            }
        }
        if (ent.source_json) |src| try inspect_mod.validateSourceJson(src);
        try validateAliasLinks(ent.links);
    }
    if (expected_hits) |n| {
        if (table.hit_links.len != 0 and table.hit_links.len != n) return error.InvalidSearchResult;
    }
    for (table.hit_links) |hl| try validateAliasLinks(hl);
}

pub fn writeSpecs(w: anytype, specs: []const Spec) !void {
    try validateSpecs(specs);
    try writeSpecsDepth(w, specs, 0);
}

fn writeSpecsDepth(w: anytype, specs: []const Spec, depth: usize) !void {
    if (depth >= max_depth and specs.len != 0) return error.InvalidSearchRequest;
    try w.int(u32, std.math.cast(u32, specs.len) orelse return error.InputTooLarge);
    for (specs) |spec| {
        try w.blob(spec.alias);
        try w.blob(spec.field);
        try w.int(u8, @backingInt(spec.direction));
        try w.int(u32, std.math.cast(u32, spec.targets.len) orelse return error.InputTooLarge);
        for (spec.targets) |tk| try w.blob(tk);
        if (spec.where) |wp| {
            try w.int(u8, 1);
            try query_mod.write(w, .{ .plan = wp });
        } else {
            try w.int(u8, 0);
        }
        try w.int(u32, spec.limit);
        try values_mod.write(w, spec.source);
        try writeSpecsDepth(w, spec.children, depth + 1);
    }
}

pub fn readSpecs(a: A, r: anytype) ![]const Spec {
    var total: usize = 0;
    const specs = try readSpecsDepth(a, r, 0, &total);
    try validateSpecs(specs);
    return specs;
}

fn readSpecsDepth(a: A, r: anytype, depth: usize, total: *usize) ![]const Spec {
    const n = try r.count(4);
    if (n == 0) return &.{};
    if (depth >= max_depth or n > max_specs_per_level) return error.InvalidSearchRequest;
    if (total.* + n > max_total_specs) return error.InvalidSearchRequest;
    total.* += n;
    const out = try a.alloc(Spec, n);
    for (out) |*spec| {
        const alias = try r.blob();
        const field = try r.blob();
        const dir = std.enums.fromInt(relations_mod.Direction, try r.int(u8)) orelse return error.InvalidSearchRequest;
        const tn = try r.count(4);
        if (tn > max_targets_per_spec) return error.InvalidSearchRequest;
        const targets = if (tn == 0) &.{} else blk: {
            const arr = try a.alloc([]const u8, tn);
            for (arr) |*tk| tk.* = try r.blob();
            break :blk arr;
        };
        const where: ?query_mod.Plan = switch (try r.int(u8)) {
            0 => null,
            1 => blk: {
                const q = try query_mod.read(a, r);
                break :blk switch (q) {
                    .plan => |p| p,
                    else => return error.InvalidSearchRequest,
                };
            },
            else => return error.InvalidOptional,
        };
        const limit = try r.int(u32);
        const source = try inspect_mod.readSourceFilterOpt(a, r);
        const children = try readSpecsDepth(a, r, depth + 1, total);
        spec.* = .{
            .alias = alias,
            .field = field,
            .direction = dir,
            .targets = targets,
            .where = where,
            .limit = limit,
            .source = source,
            .children = children,
        };
    }
    return out;
}

pub fn copySpecs(a: A, specs: []const Spec) ![]const Spec {
    return copySpecsDepth(a, specs, 0);
}

fn copySpecsDepth(a: A, specs: []const Spec, depth: usize) ![]const Spec {
    if (specs.len == 0) return &.{};
    if (depth >= max_depth or specs.len > max_specs_per_level) return error.InvalidSearchRequest;
    const out = try a.alloc(Spec, specs.len);
    for (specs, out) |spec, *dst| {
        const targets = if (spec.targets.len == 0) &.{} else blk: {
            const arr = try a.alloc([]const u8, spec.targets.len);
            for (spec.targets, arr) |tk, *tdst| tdst.* = try a.dupe(u8, tk);
            break :blk arr;
        };
        dst.* = .{
            .alias = try a.dupe(u8, spec.alias),
            .field = try a.dupe(u8, spec.field),
            .direction = spec.direction,
            .targets = targets,
            .where = if (spec.where) |wp| try values_mod.copy(query_mod.Plan, a, wp) else null,
            .limit = spec.limit,
            .source = if (spec.source) |sf| try values_mod.copy(inspect_mod.SourceFilter, a, sf) else null,
            .children = try copySpecsDepth(a, spec.children, depth + 1),
        };
    }
    return out;
}

pub fn writeTable(w: anytype, table: Table) !void {
    try validateTable(table, null);
    try values_mod.write(w, table);
}

pub fn readTable(a: A, r: anytype, expected_hits: ?usize) !Table {
    const table = try values_mod.read(Table, a, r);
    try validateTable(table, expected_hits);
    return table;
}
