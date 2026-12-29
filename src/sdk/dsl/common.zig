//! Shared diagnostics, strict JSON extractors, scalar/geo/source parsers,
//! and per-request compilation state for Burnish Query DSL (`DESIGN-QUERY-DSL`).
//!
//! Strictly depends ONLY on `std`, `../client.zig`, and `../json_fmt.zig`
//! (zero `src/core/` or `src/product/` imports).
const std = @import("std");
pub const A = std.mem.Allocator;
pub const sdk = @import("../../client.zig");
pub const json_fmt = @import("../json_fmt.zig");
pub const wire = sdk.protocol;
pub const search_query = wire.types.search_query;
pub const QueryPlan = wire.types.QueryPlan;
pub const QueryNode = wire.types.QueryNode;
pub const search_values = wire.types.search_values;
pub const search_relations = wire.types.search_relations;
pub const search_include = wire.types.search_include;
pub const search_inspect = wire.types.search_inspect;
pub const search_agg_tree = wire.types.search_agg_tree;
pub const search_nested_hits = wire.types.search_nested_hits;
pub const search_retrieve_ext = wire.types.search_retrieve_ext;
pub const search_models = wire.types.search_models;
pub const WindowPlan = wire.types.CandidateWindow;
pub const WindowBranch = @typeInfo(@FieldType(WindowPlan, "branches")).pointer.child;
pub const WindowNav = @FieldType(WindowBranch, "navigation");
pub const VectorExact = wire.types.ExactVector;
pub const VectorScoring = @FieldType(VectorExact, "scoring");
pub const VectorInput = @FieldType(VectorScoring, "nearest");
pub const VectorPair = @typeInfo(@FieldType(@FieldType(VectorScoring, "context"), "pairs")).pointer.child;
pub const VectorFeedbackItem = @typeInfo(@FieldType(@FieldType(VectorScoring, "feedback"), "items")).pointer.child;
pub const ExpansionQuery = @FieldType(QueryNode, "expansion");
pub const ExpansionKind = @FieldType(ExpansionQuery, "kind");
pub const ExpansionRewrite = @FieldType(ExpansionQuery, "rewrite");
pub const ExpansionNamed = @typeInfo(@FieldType(ExpansionQuery, "named")).pointer.child;
pub const PositionsQuery = @FieldType(QueryNode, "positions");
pub const PositionsNode = @typeInfo(@FieldType(PositionsQuery, "nodes")).pointer.child;
pub const PositionsRelationKind = @FieldType(@FieldType(PositionsNode, "relation"), "kind");
pub const GeoPolygons = @FieldType(QueryNode, "geo_polygons");
pub const GeoPolygon = @typeInfo(@FieldType(GeoPolygons, "polygons")).pointer.child;
pub const GeoPoint = @typeInfo(@FieldType(GeoPolygon, "shell")).pointer.child;
pub const GeoShape = @FieldType(QueryNode, "geo_shape");
pub const GeoShapeRelation = @FieldType(GeoShape, "relation");
pub const JsonPathQuery = @FieldType(QueryNode, "json_path");
pub const JsonPredicate = @FieldType(JsonPathQuery, "predicate");
pub const JsonValue = @FieldType(JsonPredicate, "equal");
pub const JsonNestedQuery = @FieldType(QueryNode, "json_nested");
pub const JsonNode = @typeInfo(@FieldType(JsonNestedQuery, "nodes")).pointer.child;
pub const JsonTextMode = @FieldType(@FieldType(JsonNode, "text"), "mode");

pub const max_dsl_depth: usize = 32;
pub const max_json_depth = json_fmt.max_json_depth;

pub const DslError = error{
    InvalidDsl,
    DslTooDeep,
};

/// Human-readable structured diagnostic produced by `parseSearchRequestWithDiag`
/// and `parseByQueryRequestWithDiag`.
pub const Diagnostic = struct {
    path_buf: [192]u8 = undefined,
    path_len: usize = 0,
    msg_buf: [256]u8 = undefined,
    msg_len: usize = 0,
    has_error: bool = false,

    pub fn path(self: *const Diagnostic) []const u8 {
        return if (self.path_len == 0) "$" else self.path_buf[0..self.path_len];
    }

    pub fn message(self: *const Diagnostic) []const u8 {
        return self.msg_buf[0..self.msg_len];
    }

    pub fn set(self: *Diagnostic, comptime fmt: []const u8, args: anytype) void {
        var mw: std.Io.Writer = .fixed(&self.msg_buf);
        mw.print(fmt, args) catch {};
        self.msg_len = trimUtf8Boundary(mw.buffered());
        self.has_error = true;
    }
};

/// RAII scope guard that saves/isolates/restores `active_diag`, `diag_path_base`,
/// and `diag_path_depth` atomically across every DSL entrypoint so reentrant calls
/// never overwrite outer `diag_path_segs[0..prev_depth]`.
pub const DiagScope = struct {
    prev_diag: ?*Diagnostic,
    prev_base: usize,
    prev_depth: usize,

    pub fn enter(diag: ?*Diagnostic) DiagScope {
        if (diag) |d| d.* = .{};
        const scope = DiagScope{
            .prev_diag = active_diag,
            .prev_base = diag_path_base,
            .prev_depth = diag_path_depth,
        };
        active_diag = diag;
        diag_path_base = diag_path_depth;
        return scope;
    }

    pub fn exit(self: DiagScope) void {
        active_diag = self.prev_diag;
        diag_path_base = self.prev_base;
        diag_path_depth = self.prev_depth;
    }
};

pub threadlocal var active_diag: ?*Diagnostic = null;
pub threadlocal var diag_path_segs: [24][]const u8 = undefined;
pub threadlocal var diag_path_base: usize = 0;
pub threadlocal var diag_path_depth: usize = 0;

pub const PathScope = struct {
    pushed: bool,

    pub inline fn push(seg: []const u8) PathScope {
        if (active_diag != null and diag_path_depth < diag_path_segs.len) {
            diag_path_segs[diag_path_depth] = seg;
            diag_path_depth += 1;
            return .{ .pushed = true };
        }
        return .{ .pushed = false };
    }

    pub inline fn pop(self: PathScope) void {
        if (self.pushed and diag_path_depth > diag_path_base) {
            diag_path_depth -= 1;
        }
    }
};

fn trimUtf8Boundary(written: []const u8) usize {
    var cap = written.len;
    while (cap > 0 and !std.unicode.utf8ValidateSlice(written[0..cap])) {
        cap -= 1;
    }
    return cap;
}

fn formatCurrentPath(dst: []u8, extra_key: ?[]const u8) usize {
    var w: std.Io.Writer = .fixed(dst);
    var wrote = false;
    for (diag_path_segs[diag_path_base..diag_path_depth]) |seg| {
        if (wrote) w.writeByte('.') catch break;
        w.writeAll(seg) catch break;
        wrote = true;
    }
    if (extra_key) |ek| {
        if (wrote) w.writeByte('.') catch {} else {}
        w.writeAll(ek) catch {};
    }
    return trimUtf8Boundary(w.buffered());
}

pub fn recordDiagKey(extra_key: ?[]const u8, comptime fmt: []const u8, args: anytype) void {
    const d = active_diag orelse return;
    if (d.has_error) return;
    d.path_len = formatCurrentPath(&d.path_buf, extra_key);
    var mw: std.Io.Writer = .fixed(&d.msg_buf);
    mw.print(fmt, args) catch {};
    d.msg_len = trimUtf8Boundary(mw.buffered());
    d.has_error = true;
}

pub fn recordDiag(comptime fmt: []const u8, args: anytype) void {
    recordDiagKey(null, fmt, args);
}

pub fn jsonValueKind(val: std.json.Value) []const u8 {
    return switch (val) {
        .null => "null",
        .bool => "boolean",
        .integer, .float, .number_string => "number",
        .string => "string",
        .array => "array",
        .object => "object",
    };
}

pub fn expectObject(val: std.json.Value) !std.json.ObjectMap {
    return switch (val) {
        .object => |obj| obj,
        else => {
            recordDiag("expected object, got {s}", .{jsonValueKind(val)});
            return error.InvalidDsl;
        },
    };
}

pub fn expectArray(val: std.json.Value) ![]const std.json.Value {
    return switch (val) {
        .array => |arr| arr.items,
        else => {
            recordDiag("expected array, got {s}", .{jsonValueKind(val)});
            return error.InvalidDsl;
        },
    };
}

pub fn expectString(val: std.json.Value) ![]const u8 {
    return switch (val) {
        .string => |s| s,
        else => {
            recordDiag("expected string, got {s}", .{jsonValueKind(val)});
            return error.InvalidDsl;
        },
    };
}

pub fn expectBool(val: std.json.Value) !bool {
    return switch (val) {
        .bool => |b| b,
        else => {
            recordDiag("expected boolean, got {s}", .{jsonValueKind(val)});
            return error.InvalidDsl;
        },
    };
}

pub fn expectU64(val: std.json.Value) !u64 {
    return json_fmt.jsonToUnsigned(u64, val) catch {
        recordDiag("expected unsigned 64-bit integer, got {s}", .{jsonValueKind(val)});
        return error.InvalidDsl;
    };
}

pub fn expectU32(val: std.json.Value) !u32 {
    return json_fmt.jsonToUnsigned(u32, val) catch {
        recordDiag("expected unsigned 32-bit integer, got {s}", .{jsonValueKind(val)});
        return error.InvalidDsl;
    };
}

pub fn expectU16(val: std.json.Value) !u16 {
    return json_fmt.jsonToUnsigned(u16, val) catch {
        recordDiag("expected unsigned 16-bit integer, got {s}", .{jsonValueKind(val)});
        return error.InvalidDsl;
    };
}

pub fn expectU8(val: std.json.Value) !u8 {
    return json_fmt.jsonToUnsigned(u8, val) catch {
        recordDiag("expected unsigned 8-bit integer, got {s}", .{jsonValueKind(val)});
        return error.InvalidDsl;
    };
}

pub fn expectI64(val: std.json.Value) !i64 {
    return json_fmt.jsonToSigned(i64, val) catch {
        recordDiag("expected signed 64-bit integer, got {s}", .{jsonValueKind(val)});
        return error.InvalidDsl;
    };
}

pub fn expectF64(val: std.json.Value) !f64 {
    return json_fmt.jsonToF64(val) catch {
        recordDiag("expected finite number, got {s}", .{jsonValueKind(val)});
        return error.InvalidDsl;
    };
}

pub fn expectF32(val: std.json.Value) !f32 {
    return json_fmt.jsonToF32(val) catch {
        recordDiag("expected finite float, got {s}", .{jsonValueKind(val)});
        return error.InvalidDsl;
    };
}

pub fn checkKeys(obj: std.json.ObjectMap, allowed: []const []const u8) !void {
    var it = obj.iterator();
    while (it.next()) |entry| {
        const k = entry.key_ptr.*;
        var found = false;
        for (allowed) |ak| {
            if (std.mem.eql(u8, k, ak)) {
                found = true;
                break;
            }
        }
        if (!found) {
            if (active_diag) |d| {
                if (!d.has_error) {
                    d.path_len = formatCurrentPath(&d.path_buf, k);
                    var mw: std.Io.Writer = .fixed(&d.msg_buf);
                    mw.print("unknown key '{s}'; allowed: ", .{k}) catch {};
                    for (allowed, 0..) |ak, idx| {
                        if (idx != 0) mw.writeAll(", ") catch break;
                        mw.writeAll(ak) catch break;
                    }
                    d.msg_len = trimUtf8Boundary(mw.buffered());
                    d.has_error = true;
                }
            }
            return error.InvalidDsl;
        }
    }
}

pub fn parseStringSlice(a: A, val: std.json.Value) ![]const []const u8 {
    const arr = try expectArray(val);
    const out = try a.alloc([]const u8, arr.len);
    for (arr, out) |item, *dst| dst.* = try a.dupe(u8, try expectString(item));
    return out;
}

/// Split a non-empty dot-separated JSON path string (`"a.b.c"`) into validated UTF-8 segments.
pub fn splitDotPath(a: A, raw: []const u8) ![]const []const u8 {
    if (raw.len == 0) {
        recordDiag("path must not be empty", .{});
        return error.InvalidDsl;
    }
    if (!std.unicode.utf8ValidateSlice(raw)) {
        recordDiag("path must be valid UTF-8", .{});
        return error.InvalidDsl;
    }
    var parts: std.ArrayList([]const u8) = .empty;
    var it = std.mem.splitScalar(u8, raw, '.');
    while (it.next()) |seg| {
        if (seg.len == 0) {
            recordDiag("empty path segment in '{s}'", .{raw});
            return error.InvalidDsl;
        }
        try parts.append(a, try a.dupe(u8, seg));
    }
    return parts.items;
}

/// Parse a non-empty JSON path array (`["a", "b"]`), rejecting empty arrays and empty/non-UTF-8 segments.
pub fn parseNonEmptyPathSlice(a: A, val: std.json.Value) ![]const []const u8 {
    const out = try parseStringSlice(a, val);
    if (out.len == 0) {
        recordDiag("path array must not be empty", .{});
        return error.InvalidDsl;
    }
    for (out) |seg| {
        if (seg.len == 0 or !std.unicode.utf8ValidateSlice(seg)) {
            recordDiag("path segment must be non-empty UTF-8", .{});
            return error.InvalidDsl;
        }
    }
    return out;
}

/// Canonical single-SSOT parser for `search_values.JsonProjection` shared across `expr.zig` and `agg.zig`.
pub fn parseJsonProjection(a: A, val: std.json.Value) !search_values.JsonProjection {
    const jo = try expectObject(val);
    try checkKeys(jo, &.{ "path", "type" });
    const pv = jo.get("path") orelse {
        recordDiagKey("path", "missing required key 'path'", .{});
        return error.InvalidDsl;
    };
    const path = blk: {
        const ps = PathScope.push("path");
        defer ps.pop();
        break :blk try parseNonEmptyPathSlice(a, pv);
    };
    const tv = jo.get("type") orelse {
        recordDiagKey("type", "missing required key 'type'", .{});
        return error.InvalidDsl;
    };
    const ts = try expectString(tv);
    const JType = @FieldType(search_values.JsonProjection, "type");
    const jt = std.meta.stringToEnum(JType, ts) orelse {
        recordDiagKey("type", "invalid json projection type '{s}'; expected u64, i64, f64, boolean, string, or date", .{ts});
        return error.InvalidDsl;
    };
    const proj = search_values.JsonProjection{ .path = path, .type = jt };
    if (!proj.isValid()) {
        recordDiagKey("path", "json projection path exceeds limits (1..64 segments, <= 256 bytes each)", .{});
        return error.InvalidDsl;
    }
    return proj;
}

/// Canonical single-SSOT parser for `search_values.SpatialProjection` shared across `expr.zig` and `agg.zig`.
pub fn parseSpatialProjection(val: std.json.Value) !search_values.SpatialProjection {
    if (val == .string) {
        if (std.mem.eql(u8, val.string, "ip")) return .ip;
        if (std.mem.eql(u8, val.string, "tuple")) return .tuple;
        recordDiag("invalid spatial projection '{s}'; expected 'ip', 'tuple', or object", .{val.string});
        return error.InvalidDsl;
    }
    const spo = try expectObject(val);
    if (spo.count() != 1) {
        recordDiag("spatial projection object must have exactly 1 key (axis, distance, ip, tuple, or geotile)", .{});
        return error.InvalidDsl;
    }
    if (spo.get("axis")) |av| {
        return .{ .axis = try expectU16(av) };
    } else if (spo.get("distance")) |dv| {
        const dmap = try expectObject(dv);
        try checkKeys(dmap, &.{ "lat", "lon" });
        return .{ .distance = .{
            .lat = try expectF64(dmap.get("lat") orelse {
                recordDiagKey("lat", "missing required key 'lat'", .{});
                return error.InvalidDsl;
            }),
            .lon = try expectF64(dmap.get("lon") orelse {
                recordDiagKey("lon", "missing required key 'lon'", .{});
                return error.InvalidDsl;
            }),
        } };
    } else if (spo.get("ip")) |iv| {
        try expectUnitTag(iv);
        return .ip;
    } else if (spo.get("tuple")) |tv| {
        try expectUnitTag(tv);
        return .tuple;
    } else if (spo.get("geotile")) |gv| {
        const p = try expectU8(gv);
        if (p > 29) {
            recordDiagKey("geotile", "geotile precision must be <= 29, got {d}", .{p});
            return error.InvalidDsl;
        }
        return .{ .geotile = p };
    }
    recordDiag("invalid spatial projection; expected axis, distance, ip, tuple, or geotile", .{});
    return error.InvalidDsl;
}

pub fn parseU32Slice(a: A, val: std.json.Value) ![]const u32 {
    const arr = try expectArray(val);
    const out = try a.alloc(u32, arr.len);
    for (arr, out) |item, *dst| dst.* = try expectU32(item);
    return out;
}

pub fn parseF64Slice(a: A, val: std.json.Value) ![]const f64 {
    const arr = try expectArray(val);
    const out = try a.alloc(f64, arr.len);
    for (arr, out) |item, *dst| dst.* = try expectF64(item);
    return out;
}

pub fn parseF32Slice(a: A, val: std.json.Value) ![]const f32 {
    const arr = try expectArray(val);
    const out = try a.alloc(f32, arr.len);
    for (arr, out) |item, *dst| dst.* = try expectF32(item);
    return out;
}

pub fn parseI64Slice(a: A, val: std.json.Value) ![]const i64 {
    const arr = try expectArray(val);
    const out = try a.alloc(i64, arr.len);
    for (arr, out) |item, *dst| dst.* = try expectI64(item);
    return out;
}

pub fn parseU64Slice(a: A, val: std.json.Value) ![]const u64 {
    const arr = try expectArray(val);
    const out = try a.alloc(u64, arr.len);
    for (arr, out) |item, *dst| dst.* = try expectU64(item);
    return out;
}

pub fn parseIpBytes(val: std.json.Value) ![16]u8 {
    const s = try expectString(val);
    if (s.len == 32) {
        if (json_fmt.decodeHexFixed(16, s)) |bytes| return bytes else |_| {}
    }
    const addr = std.Io.net.IpAddress.parse(s, 0) catch {
        recordDiag("invalid IP address '{s}'", .{s});
        return error.InvalidDsl;
    };
    return switch (addr) {
        .ip4 => |v4| .{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, v4.bytes[0], v4.bytes[1], v4.bytes[2], v4.bytes[3] },
        .ip6 => |v6| v6.bytes,
    };
}

pub fn parseGeoPoint(val: std.json.Value) !GeoPoint {
    const o = try expectObject(val);
    try checkKeys(o, &.{ "lat", "lon" });
    return .{
        .lat = try expectF64(o.get("lat") orelse {
            recordDiagKey("lat", "missing required key 'lat'", .{});
            return error.InvalidDsl;
        }),
        .lon = try expectF64(o.get("lon") orelse {
            recordDiagKey("lon", "missing required key 'lon'", .{});
            return error.InvalidDsl;
        }),
    };
}

pub fn parseGeoPointSlice(a: A, val: std.json.Value) ![]const GeoPoint {
    const arr = try expectArray(val);
    const out = try a.alloc(GeoPoint, arr.len);
    for (arr, out) |item, *dst| dst.* = try parseGeoPoint(item);
    return out;
}

pub fn parseGeoPolygon(a: A, val: std.json.Value) !GeoPolygon {
    const o = try expectObject(val);
    try checkKeys(o, &.{ "shell", "holes" });
    const shell = try parseGeoPointSlice(a, o.get("shell") orelse {
        recordDiagKey("shell", "missing required key 'shell'", .{});
        return error.InvalidDsl;
    });
    const holes: []const []const GeoPoint = if (o.get("holes")) |hv| blk: {
        const harr = try expectArray(hv);
        const hout = try a.alloc([]const GeoPoint, harr.len);
        for (harr, hout) |hitem, *dst| dst.* = try parseGeoPointSlice(a, hitem);
        break :blk hout;
    } else &.{};
    return .{ .shell = shell, .holes = holes };
}

pub fn parseJsonValue(a: A, val: std.json.Value) !JsonValue {
    return switch (val) {
        .bool => |b| .{ .boolean = b },
        .string => |s| .{ .string = try a.dupe(u8, s) },
        .integer => |i| if (i >= 0) .{ .u64 = @intCast(i) } else .{ .i64 = i },
        .float => |f| if (std.math.isFinite(f)) .{ .f64 = f } else {
            recordDiag("non-finite float in JSON predicate", .{});
            return error.InvalidDsl;
        },
        .number_string => |s| blk: {
            if (json_fmt.parseStrictDecimal(u64, s)) |u| break :blk .{ .u64 = u } else |_| {}
            if (json_fmt.parseStrictSignedDecimal(i64, s)) |i| break :blk .{ .i64 = i } else |_| {}
            const f = json_fmt.jsonToF64(val) catch {
                recordDiag("invalid number '{s}'", .{s});
                return error.InvalidDsl;
            };
            break :blk .{ .f64 = f };
        },
        else => {
            recordDiag("expected JSON primitive (string, number, or boolean), got {s}", .{jsonValueKind(val)});
            return error.InvalidDsl;
        },
    };
}

pub fn parseJsonPredicate(a: A, val: std.json.Value) !JsonPredicate {
    if (val == .string and std.mem.eql(u8, val.string, "exists")) return .exists;
    const o = try expectObject(val);
    if (o.count() != 1) {
        recordDiag("JSON predicate object must have exactly 1 operator key", .{});
        return error.InvalidDsl;
    }
    if (o.get("exists")) |v| {
        try expectUnitTag(v);
        return .exists;
    }
    if (o.get("equal")) |ev| {
        return .{ .equal = try parseJsonValue(a, ev) };
    }
    if (o.get("range")) |rv| {
        const ro = try expectObject(rv);
        try checkKeys(ro, &.{ "gt", "gte", "lt", "lte" });
        if (ro.get("gt") != null and ro.get("gte") != null) {
            recordDiag("specify only one of 'gt' or 'gte'", .{});
            return error.InvalidDsl;
        }
        if (ro.get("lt") != null and ro.get("lte") != null) {
            recordDiag("specify only one of 'lt' or 'lte'", .{});
            return error.InvalidDsl;
        }
        var min_v: ?JsonValue = null;
        var inc_min = true;
        if (ro.get("gte")) |v| {
            min_v = try parseJsonValue(a, v);
            inc_min = true;
        } else if (ro.get("gt")) |v| {
            min_v = try parseJsonValue(a, v);
            inc_min = false;
        }
        var max_v: ?JsonValue = null;
        var inc_max = true;
        if (ro.get("lte")) |v| {
            max_v = try parseJsonValue(a, v);
            inc_max = true;
        } else if (ro.get("lt")) |v| {
            max_v = try parseJsonValue(a, v);
            inc_max = false;
        }
        if (min_v == null and max_v == null) {
            recordDiag("range predicate requires at least one of gt, gte, lt, lte", .{});
            return error.InvalidDsl;
        }
        return .{ .range = .{ .min = min_v, .max = max_v, .include_min = inc_min, .include_max = inc_max } };
    }
    recordDiag("expected JSON predicate: 'exists', 'equal', or 'range'", .{});
    return error.InvalidDsl;
}

pub fn expectUnitTag(val: std.json.Value) !void {
    switch (val) {
        .object => |o| if (o.count() != 0) {
            recordDiag("expected empty object {{}}", .{});
            return error.InvalidDsl;
        },
        .bool => |b| if (!b) {
            recordDiag("expected true or {{}}", .{});
            return error.InvalidDsl;
        },
        else => {
            recordDiag("expected empty object {{}} or true", .{});
            return error.InvalidDsl;
        },
    }
}

pub fn parseValueKind(name: []const u8) !search_values.Kind {
    return std.meta.stringToEnum(search_values.Kind, name) orelse {
        recordDiag("invalid value type '{s}'", .{name});
        return error.InvalidDsl;
    };
}

pub fn parseSelector(name: []const u8) !search_values.Selector {
    return std.meta.stringToEnum(search_values.Selector, name) orelse {
        recordDiag("invalid selector '{s}'; expected min, max, middle_min, or middle_max", .{name});
        return error.InvalidDsl;
    };
}

pub fn parseModeValue(mv: std.json.Value) !wire.types.Mode {
    if (mv == .string) {
        if (std.mem.eql(u8, mv.string, "nrt")) return .nrt;
        if (std.mem.eql(u8, mv.string, "fresh")) return .fresh;
        recordDiag("invalid mode '{s}'; expected 'nrt', 'fresh', or {{\"at_least\": ...}}", .{mv.string});
        return error.InvalidDsl;
    }
    const mo = try expectObject(mv);
    if (mo.count() != 1) {
        recordDiag("mode object must contain only 'at_least'", .{});
        return error.InvalidDsl;
    }
    const al = try expectObject(mo.get("at_least") orelse {
        recordDiag("mode object missing 'at_least'", .{});
        return error.InvalidDsl;
    });
    const ps = PathScope.push("at_least");
    defer ps.pop();
    try checkKeys(al, &.{ "domain", "sequence" });
    const dom_hex = try expectString(al.get("domain") orelse {
        recordDiagKey("domain", "missing required key 'domain'", .{});
        return error.InvalidDsl;
    });
    const seq = try expectU64(al.get("sequence") orelse {
        recordDiagKey("sequence", "missing required key 'sequence'", .{});
        return error.InvalidDsl;
    });
    return .{ .at_least = .{
        .domain = json_fmt.decodeHexFixed(16, dom_hex) catch {
            recordDiagKey("domain", "expected 32-char hex domain", .{});
            return error.InvalidDsl;
        },
        .sequence = seq,
    } };
}

pub fn parseSourceFilterValue(sa: A, val: std.json.Value) !wire.types.SourceFilter {
    switch (val) {
        .bool => |b| return .{ .enabled = b },
        .array => {
            const inc = try parseStringSlice(sa, val);
            if (inc.len == 0) {
                recordDiag("source field list must not be empty", .{});
                return error.InvalidDsl;
            }
            const sf = wire.types.SourceFilter{ .enabled = true, .includes = inc };
            sf.validate() catch return error.InvalidDsl;
            return sf;
        },
        .object => {
            const o = val.object;
            try checkKeys(o, &.{ "enabled", "includes", "excludes", "include_references" });
            var sf = wire.types.SourceFilter{};
            if (o.get("enabled")) |ev| sf.enabled = try expectBool(ev);
            if (o.get("includes")) |iv| {
                sf.includes = try parseStringSlice(sa, iv);
                if (sf.includes.len == 0) {
                    recordDiagKey("includes", "includes list must not be empty", .{});
                    return error.InvalidDsl;
                }
            }
            if (o.get("excludes")) |xv| sf.excludes = try parseStringSlice(sa, xv);
            if (o.get("include_references")) |rv| sf.include_references = try expectBool(rv);
            sf.validate() catch return error.InvalidDsl;
            return sf;
        },
        else => {
            recordDiag("expected boolean, string array, or source filter object, got {s}", .{jsonValueKind(val)});
            return error.InvalidDsl;
        },
    }
}

pub fn parseHighlightPlanValue(sa: A, val: std.json.Value) !?wire.types.HighlightPlan {
    switch (val) {
        .bool => |b| return if (b) wire.types.HighlightPlan{} else null,
        .object => |o| {
            try checkKeys(o, &.{ "fields", "max_passages", "passage_chars", "passage_mode", "passage_scorer" });
            var hp = wire.types.HighlightPlan{};
            if (o.get("fields")) |fv| hp.fields = try parseStringSlice(sa, fv);
            if (o.get("max_passages")) |mv| hp.max_passages = try expectU32(mv);
            if (o.get("passage_chars")) |cv| hp.passage_chars = try expectU32(cv);
            if (o.get("passage_mode")) |pmv| {
                const s = try expectString(pmv);
                hp.passage_mode = if (std.mem.eql(u8, s, "window"))
                    .window
                else if (std.mem.eql(u8, s, "sentence"))
                    .sentence
                else if (std.mem.eql(u8, s, "unicode_sentence"))
                    .unicode_sentence
                else {
                    recordDiagKey("passage_mode", "invalid passage_mode '{s}'", .{s});
                    return error.InvalidDsl;
                };
            }
            if (o.get("passage_scorer")) |psv| {
                const s = try expectString(psv);
                hp.passage_scorer = if (std.mem.eql(u8, s, "match_count"))
                    .match_count
                else if (std.mem.eql(u8, s, "bm25"))
                    .bm25
                else {
                    recordDiagKey("passage_scorer", "invalid passage_scorer '{s}'", .{s});
                    return error.InvalidDsl;
                };
            }
            hp.validate() catch return error.InvalidDsl;
            return hp;
        },
        else => {
            recordDiag("expected boolean or highlight object, got {s}", .{jsonValueKind(val)});
            return error.InvalidDsl;
        },
    }
}

/// Structural equality for `search_values.Field` deduplication.
pub fn fieldEql(a: search_values.Field, b: search_values.Field) bool {
    if (!std.mem.eql(u8, a.name, b.name) or a.kind != b.kind or a.selector != b.selector) return false;
    if ((a.json == null) != (b.json == null)) return false;
    if (a.json) |aj| {
        const bj = b.json.?;
        if (aj.type != bj.type or aj.path.len != bj.path.len) return false;
        for (aj.path, bj.path) |ap, bp| if (!std.mem.eql(u8, ap, bp)) return false;
    }
    if ((a.spatial == null) != (b.spatial == null)) return false;
    if (a.spatial) |as| {
        const bs = b.spatial.?;
        if (std.meta.activeTag(as) != std.meta.activeTag(bs)) return false;
        switch (as) {
            .axis => |v| if (v != bs.axis) return false,
            .distance => |v| if (v.lat != bs.distance.lat or v.lon != bs.distance.lon) return false,
            .ip, .tuple => {},
            .geotile => |v| if (v != bs.geotile) return false,
        }
    }
    return true;
}

/// Arena-backed per-scope value accumulator shared between root `analytics` and
/// each `relation` stage's `values` plan.
pub const ValueScope = struct {
    sa: A,
    fields: std.ArrayList(search_values.Field) = .empty,
    expressions: std.ArrayList(search_values.Expression) = .empty,
    predicates: std.ArrayList(search_values.Predicate) = .empty,
    pred_roots: std.ArrayList(u32) = .empty,
    projection: std.ArrayList(search_values.Binding) = .empty,
    let_defs: std.StringHashMapUnmanaged(std.json.Value) = .empty,
    let_cache: std.StringHashMapUnmanaged(search_values.Binding) = .empty,
    let_visiting: std.StringHashMapUnmanaged(void) = .empty,
    let_uses_score: std.StringHashMapUnmanaged(bool) = .empty,
    let_score_visiting: std.StringHashMapUnmanaged(void) = .empty,

    pub fn init(sa: A) ValueScope {
        return .{ .sa = sa };
    }

    pub fn addField(self: *ValueScope, f: search_values.Field) !u32 {
        for (self.fields.items, 0..) |prev, i| {
            if (fieldEql(prev, f)) return @intCast(i);
        }
        const idx = std.math.cast(u32, self.fields.items.len) orelse return error.InvalidDsl;
        try self.fields.append(self.sa, f);
        return idx;
    }

    pub fn addExpr(self: *ValueScope, e: search_values.Expression) !u32 {
        const idx = std.math.cast(u32, self.expressions.items.len) orelse return error.InvalidDsl;
        try self.expressions.append(self.sa, e);
        return idx;
    }

    pub fn addPred(self: *ValueScope, p: search_values.Predicate) !u32 {
        const idx = std.math.cast(u32, self.predicates.items.len) orelse return error.InvalidDsl;
        try self.predicates.append(self.sa, p);
        return idx;
    }

    pub fn addProjection(self: *ValueScope, b: search_values.Binding) !u32 {
        for (self.projection.items, 0..) |prev, i| {
            if (std.meta.eql(prev, b)) return @intCast(i);
        }
        const idx = std.math.cast(u32, self.projection.items.len) orelse return error.InvalidDsl;
        try self.projection.append(self.sa, b);
        return idx;
    }

    /// Combine all collected root predicates via `.conjunction` so the final
    /// element of `predicates[]` represents the AND of every root predicate.
    pub fn finalizePredicates(self: *ValueScope) !void {
        if (self.pred_roots.items.len == 0) {
            self.predicates.shrinkRetainingCapacity(0);
            return;
        }
        var acc = self.pred_roots.items[0];
        for (self.pred_roots.items[1..]) |next| {
            acc = try self.addPred(.{ .conjunction = .{ .left = acc, .right = next } });
        }
        // If `acc` is not already the last predicate (e.g., single root emitted before dead/sub nodes),
        // guarantee it sits at `predicates.len - 1` by conjoining with itself if needed.
        if (acc + 1 != self.predicates.items.len) {
            _ = try self.addPred(.{ .conjunction = .{ .left = acc, .right = acc } });
        }
    }
};

pub const StageState = struct {
    input: ?u32 = null,
    field: []const u8,
    direction: search_relations.Direction = .outgoing,
    target_kind: []const u8 = "",
    target_kinds: []const []const u8 = &.{},
    query: ?QueryPlan = null,
    values: ValueScope,
};

pub const DeferredValPred = struct {
    origin: []const u8,
    val: std.json.Value,
};

pub const StageAlias = struct {
    stage_idx: u32,
    where_cond: ?u32 = null,
};

/// Single-request DSL compiler state backed by request scratch arena `sa`.
pub const Compiler = struct {
    sa: A,
    allow_relations: bool = true,
    allow_value_preds: bool = true,
    current_pred_origin: []const u8 = "filter",

    root_values: ValueScope,
    score_expressions: std.ArrayList(search_values.ScoreExpression) = .empty,
    let_score_cache: std.StringHashMapUnmanaged(u32) = .empty,
    score_result: ?u32 = null,
    order: std.ArrayList(search_values.Order) = .empty,
    select_bindings: std.ArrayList(search_values.Binding) = .empty,
    select_names: std.ArrayList([]const u8) = .empty,
    aggregates: std.ArrayList(search_values.Aggregate) = .empty,
    agg_names: std.ArrayList([]const u8) = .empty,
    agg_tree: std.ArrayList(search_agg_tree.Request) = .empty,
    inner_hits: std.ArrayList(search_nested_hits.Spec) = .empty,
    collapse: ?search_values.Collapse = null,
    suggests: std.ArrayList(search_values.Suggest) = .empty,

    stages: std.ArrayList(StageState) = .empty,
    stage_aliases: std.StringHashMapUnmanaged(StageAlias) = .empty,
    rel_conds: std.ArrayList(search_relations.Condition) = .empty,
    rel_root_conjuncts: std.ArrayList(u32) = .empty,
    rel_slots: std.ArrayList(search_relations.Slot) = .empty,

    /// Top-level pure-value predicates deferred until after structural `relation`
    /// stages are registered so `cmp` can reference `{"rel": "alias", ...}` regardless
    /// of JSON clause order.
    deferred_val_preds: std.ArrayList(DeferredValPred) = .empty,

    pub fn init(sa: A, opts: struct { allow_relations: bool = true, allow_value_preds: bool = true }) Compiler {
        return .{
            .sa = sa,
            .allow_relations = opts.allow_relations,
            .allow_value_preds = opts.allow_value_preds,
            .root_values = ValueScope.init(sa),
        };
    }

    pub fn addScoreExpr(self: *Compiler, e: search_values.ScoreExpression) !u32 {
        const idx = std.math.cast(u32, self.score_expressions.items.len) orelse return error.InvalidDsl;
        try self.score_expressions.append(self.sa, e);
        return idx;
    }

    pub fn addRelCond(self: *Compiler, c: search_relations.Condition) !u32 {
        const idx = std.math.cast(u32, self.rel_conds.items.len) orelse return error.InvalidDsl;
        try self.rel_conds.append(self.sa, c);
        return idx;
    }

    pub fn addRelSlot(self: *Compiler, s: search_relations.Slot) !u32 {
        for (self.rel_slots.items, 0..) |prev, i| {
            if (std.meta.eql(prev, s)) return @intCast(i);
        }
        const idx = std.math.cast(u32, self.rel_slots.items.len) orelse return error.InvalidDsl;
        try self.rel_slots.append(self.sa, s);
        return idx;
    }

    pub fn buildRelationsPlan(self: *Compiler, scratch: A) !search_relations.Plan {
        if (self.stages.items.len == 0 and self.rel_conds.items.len == 0 and self.rel_slots.items.len == 0) {
            return .{};
        }
        var root_cond: ?u32 = null;
        if (self.rel_root_conjuncts.items.len != 0) {
            var acc = self.rel_root_conjuncts.items[0];
            for (self.rel_root_conjuncts.items[1..]) |next| {
                acc = try self.addRelCond(.{ .conjunction = .{ .left = acc, .right = next } });
            }
            root_cond = acc;
        }
        const wire_stages = try self.sa.alloc(search_relations.Stage, self.stages.items.len);
        for (self.stages.items, wire_stages) |*st, *dst| {
            try st.values.finalizePredicates();
            dst.* = .{
                .input = st.input,
                .field = st.field,
                .direction = st.direction,
                .target_kind = st.target_kind,
                .target_kinds = st.target_kinds,
                .query = st.query,
                .values = .{
                    .fields = st.values.fields.items,
                    .expressions = st.values.expressions.items,
                    .predicates = st.values.predicates.items,
                    .projection = st.values.projection.items,
                },
            };
        }
        const plan = search_relations.Plan{
            .stages = wire_stages,
            .conditions = self.rel_conds.items,
            .root = root_cond,
            .slots = self.rel_slots.items,
        };
        try plan.validate(scratch);
        return plan;
    }

    pub fn buildAnalyticsPlan(self: *Compiler) !search_values.Plan {
        try self.root_values.finalizePredicates();
        const scoring: ?search_values.Scoring = if (self.score_result) |res|
            .{ .expressions = self.score_expressions.items, .result = res }
        else
            null;
        const plan = search_values.Plan{
            .scoring = scoring,
            .fields = self.root_values.fields.items,
            .expressions = self.root_values.expressions.items,
            .predicates = self.root_values.predicates.items,
            .order = self.order.items,
            .projection = self.select_bindings.items,
            .aggregates = self.aggregates.items,
            .collapse = self.collapse,
            .suggests = self.suggests.items,
        };
        if (!plan.empty()) try plan.validate();
        return plan;
    }
};
