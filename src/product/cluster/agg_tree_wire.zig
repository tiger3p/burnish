//! Portable wire types, timezone cache, and bounded-depth codecs for distributed
//! Wimble Core `AggTree` partial collection and 2-pass `composite` discovery (`op = 14`).
const std = @import("std");
const A = std.mem.Allocator;
const codec = @import("../codec.zig");
const wire = @import("../../protocol/client/root.zig");
const logical = @import("../../protocol/search/query.zig");
const search_values = @import("../../protocol/search/values.zig");
const search_agg_tree = @import("../../protocol/search/agg_tree.zig");
const slot_columns = @import("../query/slot_columns.zig");
const corpus_mod = @import("hlc_query_corpus.zig");
const Corpus = @import("wimble_kernel").query.corpus;
const core_schema = @import("wimble_kernel").model.schema;
const core_tz = @import("wimble_kernel").time.timezone;
const core_dt = @import("wimble_kernel").time.datetime;
const core_float = @import("wimble_kernel").values.float;
const core_typed = @import("wimble_kernel").values.typed;
const core_ranges = @import("wimble_kernel").aggregation.ranges;
const core_hist = @import("wimble_kernel").aggregation.histogram;
const core_script = @import("wimble_kernel").script.bindings;
const core_vb = @import("wimble_kernel").query.prepare.value_binding;

pub const Mode = enum(u8) { collect = 1, discover = 2 };

pub const PageKeyEntry = struct {
    scope: [32]u8,
    keys: []const []const u8,
};

pub const WireSortVal = struct {
    present: bool,
    encoded: u64,
    text: []const u8 = "",
};

pub const WireTopHit = struct {
    kind: []const u8,
    key: []const u8,
    score: ?f32 = null,
    sort_vals: []const WireSortVal = &.{},
    sort_scalars: []const ?search_values.Scalar = &.{},
    fields: []const search_agg_tree.TopHitField = &.{},
};

pub const WirePartialKey = union(enum(u8)) {
    filter: []const u8 = 1,
    term: []const u8 = 2,
    tuple: []const u8 = 3,
    range: u32 = 4,
    histogram_int: struct { index: i128, key: i128 } = 5,
    histogram_float: struct { index: i128, key: f64 } = 6,
};

pub const WireStatsPartial = struct {
    kind: u8,
    extended: bool,
    matched: u64,
    missing: u64,
    count: u64,
    min: ?u64,
    max: ?u64,
    unsigned_sum: u128,
    signed_sum: i128,
    float_sum: f128,
    correction: f128,
    mean: f128,
    m2: f128,
};

pub const WireTDigestCentroid = struct {
    mean: f128,
    weight: u64,
};

pub const WirePercentilesPartial = union(enum(u8)) {
    exact: struct { kind: u8, values: []const u64 } = 1,
    tdigest: struct {
        compression: u16,
        count: u64,
        minimum: ?f128,
        maximum: ?f128,
        centroids: []const WireTDigestCentroid,
    } = 2,
};

pub const WireCardinalityPartial = union(enum(u8)) {
    exact: []const []const u8 = 1,
    hll: struct { precision: u8, registers: []const u8 } = 2,
};

pub const WirePartialBucket = struct {
    key: WirePartialKey,
    doc_count: u64,
    value_count: u64,
    children: []const WirePartialNode = &.{},
};

pub const WireSortedTerms = struct {
    blob: []const u8,
    ends: []const u32,
    docs: []const u64,
    truncated_docs: u64 = 0,
    max_dropped_count: u64 = 0,
};

pub const WirePartialPayload = union(enum(u8)) {
    stats: WireStatsPartial = 1,
    scripted_metric: []const ?f128 = 2,
    cardinality: WireCardinalityPartial = 3,
    percentiles: WirePercentilesPartial = 4,
    top_hits: []const WireTopHit = 5,
    buckets: []const WirePartialBucket = 6,
    sorted_terms: WireSortedTerms = 7,
};

pub const WirePartialNode = struct {
    name: []const u8,
    matched_docs: u64,
    missing_docs: u64,
    payload: WirePartialPayload,
};

pub const WireDiscoveryEntry = struct {
    scope: [32]u8,
    size: u32 = 0,
    keys: []const []const u8,
};

pub const RemoteAggTreeReq = struct {
    mode: Mode = .collect,
    depth: u32 = 0,
    query_hash: [32]u8,
    query: logical.Query,
    analytics: search_values.Plan = .{},
    agg_tree: []const search_agg_tree.Request,
    corpus_live_documents: u64 = 0,
    corpus_fields: []const corpus_mod.FieldStat = &.{},
    corpus_terms: []const corpus_mod.TermQuery = &.{},
    corpus_term_stats: []const corpus_mod.TermStat = &.{},
    corpus_rewrites: []const Corpus.Rewrite = &.{},
    allowed_keys: ?[]const []const u8 = null,
    membership_sets: []const []const []const u8 = &.{},
    slot_table: ?slot_columns.Table = null,
    page_keys: []const PageKeyEntry = &.{},
    allow_missing_fields: bool = false,
    work_units: usize = 500_000_000,
    workspace_bytes: usize = 64 * 1024 * 1024,
};

pub const RemoteAggTreeReply = struct {
    allocator: A,
    arena: *std.heap.ArenaAllocator,
    partials: []const WirePartialNode = &.{},
    discoveries: []const WireDiscoveryEntry = &.{},

    pub fn deinit(self: *RemoteAggTreeReply) void {
        self.arena.deinit();
        self.allocator.destroy(self.arena);
        self.* = undefined;
    }
};

// ---------------------------------------------------------------------------
// Request-scoped TZif Cache (Zero global mutable TZ state, Zero libc)
// ---------------------------------------------------------------------------

pub const ResolvedZone = struct {
    zone: ?*const core_tz.Zone = null,
    offset_minutes: i16 = 0,
};

pub const ZoneCache = struct {
    allocator: A,
    io: std.Io,
    zoneinfo_dir: []const u8 = "/usr/share/zoneinfo",
    zones: std.StringHashMapUnmanaged(*core_tz.Zone) = .empty,

    pub fn init(a: A, io: std.Io) ZoneCache {
        return .{ .allocator = a, .io = io };
    }

    pub fn deinit(self: *ZoneCache) void {
        var it = self.zones.iterator();
        while (it.next()) |e| {
            self.allocator.free(e.key_ptr.*);
            e.value_ptr.*.deinit();
            self.allocator.destroy(e.value_ptr.*);
        }
        self.zones.deinit(self.allocator);
        self.* = undefined;
    }

    pub fn resolve(self: *ZoneCache, tz_name: ?[]const u8, offset_minutes: i16) !ResolvedZone {
        const name = tz_name orelse return .{ .zone = null, .offset_minutes = offset_minutes };
        if (offset_minutes != 0) return error.InvalidQuery;
        if (std.mem.eql(u8, name, "Z") or std.mem.eql(u8, name, "UTC") or std.mem.eql(u8, name, "Etc/UTC")) {
            return .{ .zone = null, .offset_minutes = 0 };
        }
        // Parse RFC3339 fixed offset `+HH:MM` or `-HH:MM`.
        if (name.len == 6 and (name[0] == '+' or name[0] == '-') and name[3] == ':') {
            const hh = std.fmt.parseInt(i16, name[1..3], 10) catch return error.InvalidTimezoneName;
            const mm = std.fmt.parseInt(i16, name[4..6], 10) catch return error.InvalidTimezoneName;
            if (hh < 0 or hh > 23 or mm < 0 or mm > 59) return error.InvalidTimezoneName;
            const total: i16 = hh * 60 + mm;
            if (name[0] == '-' and total == 0) return error.InvalidTimezoneName;
            return .{ .zone = null, .offset_minutes = if (name[0] == '-') -total else total };
        }
        if (self.zones.get(name)) |cached| return .{ .zone = cached, .offset_minutes = 0 };

        const z = try self.allocator.create(core_tz.Zone);
        errdefer self.allocator.destroy(z);
        z.* = try core_tz.Zone.load(self.allocator, self.io, self.zoneinfo_dir, name);
        errdefer z.deinit();
        const key = try self.allocator.dupe(u8, name);
        errdefer self.allocator.free(key);
        try self.zones.put(self.allocator, key, z);
        return .{ .zone = z, .offset_minutes = 0 };
    }
};

// ---------------------------------------------------------------------------
// Core <-> Protocol Conversion Helpers
// ---------------------------------------------------------------------------

pub fn coreJsonBinding(jp: ?search_values.JsonProjection) ?core_vb.JsonBinding {
    const v = jp orelse return null;
    return .{
        .path = v.path,
        .type = switch (v.type) {
            inline else => |t| @field(core_vb.JsonBinding.Type, @tagName(t)),
        },
    };
}

pub fn coreSpatialBinding(sp: ?search_values.SpatialProjection) ?core_vb.SpatialBinding {
    const v = sp orelse return null;
    return switch (v) {
        .axis => |n| .{ .axis = n },
        .distance => |d| .{ .distance = .{ .lat = d.lat, .lon = d.lon } },
        .ip => .ip,
        .tuple => .tuple,
        .geotile => |n| .{ .geotile = n },
    };
}

pub fn coreSelector(s: search_values.Selector) @import("wimble_kernel").values.strings.Field.Selector {
    return switch (s) {
        inline else => |v| @field(@import("wimble_kernel").values.strings.Field.Selector, @tagName(v)),
    };
}

pub fn coreScriptProgram(a: A, p: search_agg_tree.ScriptProgram) !core_script.Program {
    const code = try a.alloc(core_script.Instruction, p.code.len);
    for (p.code, code) |ins, *dst| {
        dst.* = switch (ins) {
            .constant => |x| .{ .constant = x },
            .input => |i| .{ .input = i },
            .missing => .missing,
            .add => .add,
            .sub => .sub,
            .mul => .mul,
            .div => .div,
            .min => .min,
            .max => .max,
            .coalesce => .coalesce,
            .negate => .negate,
            .abs => .abs,
            .ln => .ln,
            .log10 => .log10,
            .log1p => .log1p,
            .exp => .exp,
            .sqrt => .sqrt,
        };
    }
    return .{ .code = code };
}

pub fn coreHistogramInterval(iv: search_agg_tree.HistogramInterval, zones: *ZoneCache) !core_hist.Interval {
    return coreHistogramIntervalForField(null, iv, zones);
}

pub fn coreHistogramIntervalForField(ft: ?core_schema.FieldType, iv: search_agg_tree.HistogramInterval, zones: *ZoneCache) !core_hist.Interval {
    return switch (iv) {
        .integer => |v| blk: {
            if (ft) |kind| {
                if (kind == .f64 or kind == .f32) {
                    const wf: f64 = @floatFromInt(v.width);
                    const of: f64 = @floatFromInt(v.offset);
                    if (!std.math.isFinite(wf) or wf <= 0 or !std.math.isFinite(of)) return error.InvalidQuery;
                    break :blk .{ .float = .{ .width = wf, .offset = of } };
                }
            }
            break :blk .{ .integer = .{ .width = v.width, .offset = v.offset } };
        },
        .float => |v| blk: {
            if (ft) |kind| {
                if (kind == .u64 or kind == .i64 or kind == .date) {
                    if (std.math.isFinite(v.width) and v.width > 0 and @trunc(v.width) == v.width and
                        std.math.isFinite(v.offset) and @trunc(v.offset) == v.offset and
                        v.width < 18446744073709551616.0 and
                        v.offset >= -9223372036854775808.0 and v.offset < 9223372036854775808.0)
                    {
                        break :blk .{ .integer = .{ .width = @intFromFloat(v.width), .offset = @intFromFloat(v.offset) } };
                    }
                }
            }
            break :blk .{ .float = .{ .width = v.width, .offset = v.offset } };
        },
        .calendar => |v| blk: {
            const rz = try zones.resolve(v.time_zone, v.offset_minutes);
            break :blk .{ .calendar = .{
                .unit = switch (v.unit) {
                    inline else => |u| @field(core_dt.Unit, @tagName(u)),
                },
                .zone = rz.zone,
                .offset_minutes = rz.offset_minutes,
            } };
        },
    };
}

pub fn encodeRangeBound(kind: core_schema.FieldType, bound: search_agg_tree.RangeBound) !u64 {
    return switch (bound) {
        .text => |s| core_ranges.parseBoundary(kind, s),
        .unsigned => |u| switch (kind) {
            .u64 => u,
            .boolean => if (u <= 1) u else error.InvalidNumber,
            .i64, .date => blk: {
                const sv = std.math.cast(i64, u) orelse return error.InvalidNumber;
                break :blk @as(u64, @bitCast(sv)) ^ (@as(u64, 1) << 63);
            },
            .f64 => core_float.encode(@floatFromInt(u)),
            .f32 => blk: {
                const f: f32 = @floatFromInt(u);
                if (!std.math.isFinite(f)) return error.InvalidNumber;
                break :blk core_float.encode(@as(f64, f));
            },
            else => error.NotNumericField,
        },
        .signed => |s| switch (kind) {
            .i64, .date => @as(u64, @bitCast(s)) ^ (@as(u64, 1) << 63),
            .u64 => if (s >= 0) @intCast(s) else error.InvalidNumber,
            .boolean => if (s == 0 or s == 1) @intCast(s) else error.InvalidNumber,
            .f64 => core_float.encode(@floatFromInt(s)),
            .f32 => blk: {
                const f: f32 = @floatFromInt(s);
                if (!std.math.isFinite(f)) return error.InvalidNumber;
                break :blk core_float.encode(@as(f64, f));
            },
            else => error.NotNumericField,
        },
        .float => |f| switch (kind) {
            .f64 => if (std.math.isFinite(f)) core_float.encode(f) else error.InvalidNumber,
            .f32 => blk: {
                const f32v: f32 = @floatCast(f);
                if (!std.math.isFinite(f32v)) return error.InvalidNumber;
                break :blk core_float.encode(@as(f64, f32v));
            },
            .i64, .date => blk: {
                if (!std.math.isFinite(f) or @trunc(f) != f) return error.InvalidNumber;
                if (f < -9223372036854775808.0 or f >= 9223372036854775808.0) return error.InvalidNumber;
                const sv: i64 = @intFromFloat(f);
                break :blk @as(u64, @bitCast(sv)) ^ (@as(u64, 1) << 63);
            },
            .u64 => blk: {
                if (!std.math.isFinite(f) or @trunc(f) != f or f < 0 or f >= 18446744073709551616.0) return error.InvalidNumber;
                break :blk @intFromFloat(f);
            },
            else => error.NotNumericField,
        },
    };
}

pub fn decodeNumericToScalar(kind: core_schema.FieldType, encoded: u64) !search_values.Scalar {
    if (!core_typed.validNumericEncoding(kind, encoded)) return error.CorruptFile;
    return switch (kind) {
        .u64 => .{ .unsigned = encoded },
        .boolean => .{ .boolean = encoded != 0 },
        .i64, .date => .{ .signed = @as(i64, @bitCast(encoded ^ (@as(u64, 1) << 63))) },
        .f64, .f32 => .{ .real = core_float.decode(encoded) },
        else => error.NotNumericField,
    };
}

pub fn rangeBoundToScalar(bound: search_agg_tree.RangeBound) search_values.Scalar {
    return switch (bound) {
        .unsigned => |u| .{ .unsigned = u },
        .signed => |s| .{ .signed = s },
        .float => |f| .{ .real = f },
        .text => |t| .{ .bytes = t },
    };
}

// ---------------------------------------------------------------------------
// Bounded-Depth Wire Codecs (`op = 14`)
// ---------------------------------------------------------------------------

fn checkedU32(n: usize) !u32 {
    return std.math.cast(u32, n) orelse error.RecordTooLarge;
}

pub fn writePageKeys(w: *codec.Writer, entries: []const PageKeyEntry) !void {
    try w.int(u32, try checkedU32(entries.len));
    for (entries) |e| {
        try w.bytes.appendSlice(w.allocator, &e.scope);
        try w.int(u32, try checkedU32(e.keys.len));
        for (e.keys) |k| try w.blob(k);
    }
}

pub fn readPageKeys(a: A, r: *codec.Reader) ![]const PageKeyEntry {
    const n = try r.count(36);
    if (n == 0) return &.{};
    if (n > 4096) return error.InvalidReadRequest;
    const out = try a.alloc(PageKeyEntry, n);
    for (out) |*e| {
        const scope = (try r.take(32))[0..32].*;
        const kn = try r.count(4);
        if (kn > search_agg_tree.max_buckets_wire + 1) return error.InvalidReadRequest;
        const keys = try a.alloc([]const u8, kn);
        for (keys) |*k| k.* = try a.dupe(u8, try r.blob());
        e.* = .{ .scope = scope, .keys = keys };
    }
    return out;
}

pub fn writeWireDiscoveries(w: *codec.Writer, entries: []const WireDiscoveryEntry) !void {
    try w.int(u32, try checkedU32(entries.len));
    for (entries) |e| {
        try w.bytes.appendSlice(w.allocator, &e.scope);
        try w.int(u32, e.size);
        try w.int(u32, try checkedU32(e.keys.len));
        for (e.keys) |k| try w.blob(k);
    }
}

pub fn readWireDiscoveries(a: A, r: *codec.Reader) ![]const WireDiscoveryEntry {
    const n = try r.count(40);
    if (n == 0) return &.{};
    if (n > 4096) return error.CorruptReply;
    const owned_buf = try a.dupe(u8, r.bytes[r.at..]);
    var sub = codec.Reader{ .bytes = owned_buf };
    const out = try a.alloc(WireDiscoveryEntry, n);
    for (out) |*e| {
        const scope = (try sub.take(32))[0..32].*;
        const sz = try sub.int(u32);
        const kn = try sub.count(4);
        if (kn > search_agg_tree.max_buckets_wire + 1) return error.CorruptReply;
        const keys = try a.alloc([]const u8, kn);
        for (keys) |*k| k.* = try sub.blob();
        e.* = .{ .scope = scope, .size = sz, .keys = keys };
    }
    r.at += sub.at;
    return out;
}

fn writeWireValBlob(w: *codec.Writer, value: anytype) !void {
    var sz = wire.bytes.Writer{ .bytes = null };
    try search_values.write(&sz, value);
    try w.int(u32, try checkedU32(sz.offset));
    if (sz.offset == 0) return;
    const old_len = w.bytes.items.len;
    try w.bytes.resize(w.allocator, old_len + sz.offset);
    var bw = wire.bytes.Writer{ .bytes = w.bytes.items[old_len..] };
    try search_values.write(&bw, value);
}

pub fn writeWirePartials(w: *codec.Writer, a: A, nodes: []const WirePartialNode) !void {
    _ = a;
    try writeWirePartialsDepth(w, nodes, 0);
}

fn writeWirePartialsDepth(w: *codec.Writer, nodes: []const WirePartialNode, depth: usize) !void {
    if (depth >= search_agg_tree.max_depth and nodes.len != 0) return error.OutputTooLarge;
    try w.int(u32, try checkedU32(nodes.len));
    for (nodes) |node| {
        try w.blob(node.name);
        try w.int(u64, node.matched_docs);
        try w.int(u64, node.missing_docs);
        try w.int(u8, @intFromEnum(node.payload));
        switch (node.payload) {
            .buckets => |buckets| {
                try w.int(u32, try checkedU32(buckets.len));
                for (buckets) |b| {
                    try writeWireValBlob(w, b.key);
                    try w.int(u64, b.doc_count);
                    try w.int(u64, b.value_count);
                    try writeWirePartialsDepth(w, b.children, depth + 1);
                }
            },
            .sorted_terms => |st| {
                try w.blob(st.blob);
                try w.int(u32, try checkedU32(st.ends.len));
                try w.bytes.ensureUnusedCapacity(w.allocator, st.ends.len * 12 + 16);
                for (st.ends) |e| try w.int(u32, e);
                for (st.docs) |d| try w.int(u64, d);
                try w.int(u64, st.truncated_docs);
                try w.int(u64, st.max_dropped_count);
            },
            inline else => |v| {
                try writeWireValBlob(w, v);
            },
        }
    }
}

pub fn readWirePartials(a: A, r: *codec.Reader) ![]const WirePartialNode {
    const saved = r.at;
    const n0 = try r.count(4);
    if (n0 == 0) return &.{};
    r.at = saved;
    // Dupe remaining unread bytes ONCE into the reply arena so all nested blobs
    // (node names, bucket keys, HLL registers, top_hits strings) borrow directly
    // with zero per-bucket heap copies!
    const owned_buf = try a.dupe(u8, r.bytes[r.at..]);
    var sub = codec.Reader{ .bytes = owned_buf };
    var total_nodes: usize = 0;
    const res = try readWirePartialsDepth(a, &sub, 0, &total_nodes);
    r.at += sub.at;
    return res;
}

fn readWirePartialsDepth(a: A, r: *codec.Reader, depth: usize, total_nodes: *usize) ![]const WirePartialNode {
    const n = try r.count(4);
    if (n == 0) return &.{};
    if (depth >= search_agg_tree.max_depth or total_nodes.* + n > search_agg_tree.max_buckets_wire * 4) return error.CorruptReply;
    total_nodes.* += n;
    const out = try a.alloc(WirePartialNode, n);
    for (out) |*node| {
        const name = try r.blob();
        const matched = try r.int(u64);
        const missing = try r.int(u64);
        const Tag = std.meta.Tag(WirePartialPayload);
        const tag = std.enums.fromInt(Tag, try r.int(u8)) orelse return error.CorruptReply;
        const payload: WirePartialPayload = switch (tag) {
            .buckets => blk: {
                const bn = try r.count(20);
                if (bn > search_agg_tree.max_buckets_wire) return error.CorruptReply;
                const buckets = try a.alloc(WirePartialBucket, bn);
                for (buckets) |*b| {
                    const kraw = try r.blob();
                    var kr = wire.bytes.Reader{ .bytes = kraw };
                    const key = try search_values.read(WirePartialKey, a, &kr);
                    try kr.end();
                    const dc = try r.int(u64);
                    const vc = try r.int(u64);
                    const children = try readWirePartialsDepth(a, r, depth + 1, total_nodes);
                    b.* = .{ .key = key, .doc_count = dc, .value_count = vc, .children = children };
                }
                break :blk .{ .buckets = buckets };
            },
            .sorted_terms => blk: {
                const blob = try r.blob();
                const kn = try r.count(12);
                if (kn > search_agg_tree.max_buckets_wire) return error.CorruptReply;
                const ends = try a.alloc(u32, kn);
                var prev: u32 = 0;
                var prev_term: []const u8 = "";
                for (ends, 0..) |*e, idx| {
                    const v = try r.int(u32);
                    if (v < prev or v > blob.len) return error.CorruptReply;
                    const cur_term = blob[prev..v];
                    if (idx > 0 and !std.mem.lessThan(u8, prev_term, cur_term)) return error.CorruptReply;
                    prev_term = cur_term;
                    prev = v;
                    e.* = v;
                }
                const docs = try a.alloc(u64, kn);
                for (docs) |*d| d.* = try r.int(u64);
                const truncated_docs = try r.int(u64);
                const max_dropped_count = try r.int(u64);
                break :blk .{ .sorted_terms = .{
                    .blob = blob,
                    .ends = ends,
                    .docs = docs,
                    .truncated_docs = truncated_docs,
                    .max_dropped_count = max_dropped_count,
                } };
            },
            inline else => |t| blk: {
                const vraw = try r.blob();
                var vr = wire.bytes.Reader{ .bytes = vraw };
                const val = try search_values.read(@FieldType(WirePartialPayload, @tagName(t)), a, &vr);
                try vr.end();
                break :blk @unionInit(WirePartialPayload, @tagName(t), val);
            },
        };
        node.* = .{ .name = name, .matched_docs = matched, .missing_docs = missing, .payload = payload };
    }
    return out;
}
