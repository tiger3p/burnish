//! Typed search values and flat expression inputs. This module owns the wire
//! schema; it has no dependency on native fields, snapshots or product owners.
const std = @import("std");
const A = std.mem.Allocator;
pub const Kind = enum(u8) { auto = 0, u64 = 1, i64 = 2, f64 = 3, f32 = 4, boolean = 5, date = 6, integer = 7, real = 8, string = 9, binary = 10, ip = 11, point = 12, i64_point = 13, u64_point = 14, geo_point = 15, geo_shape = 16, json = 17 };
pub const Selector = enum(u8) { min = 1, max = 2, middle_min = 3, middle_max = 4 };
pub const Scalar = union(enum(u8)) {
    unsigned: u64 = 1,
    signed: i128 = 2,
    real: f128 = 3,
    boolean: bool = 4,
    bytes: []const u8 = 5,
    pub fn clone(self: Scalar, a: A) !Scalar {
        return switch (self) {
            .bytes => |b| .{ .bytes = try a.dupe(u8, b) },
            else => self,
        };
    }
    pub fn deinit(self: Scalar, a: A) void {
        if (self == .bytes) a.free(self.bytes);
    }
};
pub const JsonProjection = struct {
    path: []const []const u8,
    type: enum(u8) { u64 = 1, i64 = 2, f64 = 3, boolean = 4, string = 5, date = 6 },
    pub fn isValid(self: JsonProjection) bool {
        if (self.path.len == 0 or self.path.len > 64) return false;
        for (self.path) |p| {
            if (p.len == 0 or p.len > 256 or !std.unicode.utf8ValidateSlice(p)) return false;
        }
        return true;
    }
};
pub const SpatialProjection = union(enum(u8)) {
    axis: u16 = 1,
    distance: struct { lat: f64, lon: f64 } = 2,
    ip = 3,
    tuple = 4,
    geotile: u8 = 5,
    pub fn isValid(self: SpatialProjection) bool {
        return switch (self) {
            .distance => |d| std.math.isFinite(d.lat) and std.math.isFinite(d.lon),
            .geotile => |p| p <= 29,
            else => true,
        };
    }
};
pub const Field = struct { name: []const u8, kind: Kind, selector: ?Selector = null, json: ?JsonProjection = null, spatial: ?SpatialProjection = null };
pub const Binding = union(enum(u8)) { field: u32 = 1, computed: u32 = 2, slot: u32 = 3 };
pub const Boundary = struct { values: []const ?Scalar, kind: []const u8, key: []const u8 };
pub const UnaryOp = enum(u8) { negate = 1, abs = 2, ln = 3, log10 = 4, log1p = 5, exp = 6, sqrt = 7 };
pub const DecayKind = enum(u8) { exp = 1, gauss = 2, linear = 3 };
pub const Decay = struct { kind: DecayKind, input: u32, origin: f64, scale: f64, offset: f64 = 0.0, decay: f64 = 0.5 };
pub const Clamp = struct { input: u32, min: f64, max: f64 };
pub const ConditionOp = enum(u8) { eq = 1, ne = 2, lt = 3, le = 4, gt = 5, ge = 6 };
pub const Conditional = struct { left: u32, op: ConditionOp, right: u32, then_expr: u32, else_expr: u32 };
pub const Expression = union(enum(u8)) {
    value: Binding = 1,
    constant: struct { kind: Kind, value: ?Scalar } = 2,
    unary: struct { op: UnaryOp, input: u32 } = 4,
    arithmetic: struct { op: enum(u8) { add = 1, sub = 2, mul = 3, div = 4, min = 5, max = 6, coalesce = 7 }, left: u32, right: u32 } = 3,
    clamp: Clamp = 5,
    decay: Decay = 6,
    conditional: Conditional = 7,
};
/// Scoring is a terminal stage. Common predicates/aggregates cannot depend on
/// the fused candidate score; their population stays independent of retrieval.
pub const ScoreExpression = union(enum(u8)) {
    base_score = 1,
    value: Binding = 2,
    constant: @FieldType(Expression, "constant") = 3,
    arithmetic: @FieldType(Expression, "arithmetic") = 4,
    unary: @FieldType(Expression, "unary") = 5,
    clamp: Clamp = 6,
    decay: Decay = 7,
    conditional: Conditional = 8,
};
pub const Scoring = struct { expressions: []const ScoreExpression, result: u32 };
pub const Predicate = union(enum(u8)) {
    exists: Binding = 1,
    compare: struct { left: Binding, right: Scalar, op: ConditionOp } = 2,
    not: u32 = 3,
    conjunction: struct { left: u32, right: u32 } = 4,
    disjunction: struct { left: u32, right: u32 } = 5,
    compare_bindings: struct { left: Binding, right: Binding, op: ConditionOp } = 6,
};
pub const Order = struct { key: union(enum(u8)) { score = 1, value: Binding = 2 }, desc: bool = false, missing_first: bool = false };
pub const AggregateKind = enum(u8) { count = 1, sum = 2, min = 3, max = 4, avg = 5, terms = 6, histogram = 7, date_histogram = 8, cardinality = 9 };
pub const Aggregate = struct {
    kind: AggregateKind,
    binding: Binding,
    population: enum(u8) { selected = 1, all_values = 2 } = .selected,
    interval: ?f64 = null,
    offset: f64 = 0.0,
    precision: u8 = 12,
};
pub const max_collapse_inner_hits: u32 = 16;
pub const Collapse = struct {
    binding: Binding,
    inner_hits: u32 = 1,
};
pub const max_suggest_count: usize = 32;
pub const max_suggest_size: u32 = 100;
pub const SuggestKind = enum(u8) { prefix = 1, fuzzy = 2, fuzzy_prefix = 3 };
pub const Suggest = struct {
    name: []const u8,
    field: []const u8,
    text: []const u8,
    kind: SuggestKind = .prefix,
    size: u32 = 5,
    max_edits: u8 = 1,
    prefix_length: u32 = 0,
    transpositions: bool = true,
};
pub const Suggestion = struct {
    text: []const u8,
    score: f32,
    doc_freq: u64,
};
pub const SuggestResult = struct {
    name: []const u8,
    options: []const Suggestion,
};
pub const Plan = struct {
    scoring: ?Scoring = null,
    fields: []const Field = &.{},
    expressions: []const Expression = &.{},
    predicates: []const Predicate = &.{},
    order: []const Order = &.{},
    projection: []const Binding = &.{},
    aggregates: []const Aggregate = &.{},
    collapse: ?Collapse = null,
    suggests: []const Suggest = &.{},
    pub fn usesSlots(self: Plan) bool {
        if (self.scoring) |s| for (s.expressions) |e| {
            if (e == .value and e.value == .slot) return true;
        };
        for (self.expressions) |e| if (e == .value and e.value == .slot) return true;
        for (self.predicates) |p| switch (p) {
            .exists => |b| if (b == .slot) return true,
            .compare => |c| if (c.left == .slot) return true,
            .compare_bindings => |c| if (c.left == .slot or c.right == .slot) return true,
            else => {},
        };
        for (self.order) |o| if (o.key == .value and o.key.value == .slot) return true;
        for (self.projection) |b| if (b == .slot) return true;
        for (self.aggregates) |g| if (g.binding == .slot) return true;
        if (self.collapse) |c| if (c.binding == .slot) return true;
        return false;
    }
    pub fn validateSlots(self: Plan, count: usize) !void {
        if (self.scoring) |s| for (s.expressions) |e| {
            if (e == .value) try slot(e.value, count);
        };
        for (self.expressions) |e| if (e == .value) try slot(e.value, count);
        for (self.predicates) |p| switch (p) {
            .exists => |b| try slot(b, count),
            .compare => |c| try slot(c.left, count),
            .compare_bindings => |c| {
                try slot(c.left, count);
                try slot(c.right, count);
            },
            else => {},
        };
        for (self.order) |o| if (o.key == .value) try slot(o.key.value, count);
        for (self.projection) |b| try slot(b, count);
        for (self.aggregates) |g| try slot(g.binding, count);
        if (self.collapse) |c| try slot(c.binding, count);
    }
    fn slot(b: Binding, count: usize) !void {
        if (b == .slot and b.slot >= count) return error.InvalidValuePlan;
    }
    pub fn empty(self: Plan) bool {
        return self.scoring == null and self.fields.len == 0 and self.expressions.len == 0 and self.predicates.len == 0 and self.order.len == 0 and self.projection.len == 0 and self.aggregates.len == 0 and self.collapse == null and self.suggests.len == 0;
    }
    fn validateClamp(c: Clamp, i: usize) !void {
        if (c.input >= i or !std.math.isFinite(c.min) or !std.math.isFinite(c.max) or c.min > c.max) return error.InvalidValuePlan;
    }
    fn validateDecay(d: Decay, i: usize) !void {
        if (d.input >= i or !std.math.isFinite(d.origin) or !std.math.isFinite(d.scale) or d.scale <= 0 or !std.math.isFinite(d.offset) or d.offset < 0 or !std.math.isFinite(d.decay) or d.decay <= 0 or d.decay >= 1) return error.InvalidValuePlan;
    }
    fn validateConditional(c: Conditional, i: usize) !void {
        if (c.left >= i or c.right >= i or c.then_expr >= i or c.else_expr >= i) return error.InvalidValuePlan;
    }
    pub fn validate(self: Plan) !void {
        if (self.scoring) |s| {
            if (s.expressions.len == 0 or s.result >= s.expressions.len) return error.InvalidValuePlan;
            for (s.expressions, 0..) |e, i| switch (e) {
                .base_score => {},
                .value => |b| try self.binding(b, self.expressions.len),
                .constant => |v| {
                    if (v.kind == .auto) return error.InvalidValuePlan;
                    if (v.value) |x| try finite(x);
                },
                .arithmetic => |v| if (v.left >= i or v.right >= i) return error.InvalidValuePlan,
                .unary => |v| if (v.input >= i) return error.InvalidValuePlan,
                .clamp => |v| try validateClamp(v, i),
                .decay => |v| try validateDecay(v, i),
                .conditional => |v| try validateConditional(v, i),
            };
        }
        for (self.fields) |f| {
            if (f.name.len == 0 or !std.unicode.utf8ValidateSlice(f.name) or (f.json != null and f.spatial != null)) return error.InvalidValuePlan;
            if (f.json) |jp| if (!jp.isValid()) return error.InvalidValuePlan;
            if (f.spatial) |sp| if (!sp.isValid()) return error.InvalidValuePlan;
        }
        for (self.expressions, 0..) |e, i| switch (e) {
            .value => |v| try self.binding(v, i),
            .constant => |v| {
                if (v.kind == .auto) return error.InvalidValuePlan;
                if (v.value) |x| try finite(x);
            },
            .unary => |v| {
                if (v.input >= i) return error.InvalidValuePlan;
            },
            .arithmetic => |v| {
                if (v.left >= i or v.right >= i) return error.InvalidValuePlan;
            },
            .clamp => |v| try validateClamp(v, i),
            .decay => |v| try validateDecay(v, i),
            .conditional => |v| try validateConditional(v, i),
        };
        for (self.predicates, 0..) |p, i| switch (p) {
            .exists => |v| try self.binding(v, self.expressions.len),
            .compare => |v| {
                try self.binding(v.left, self.expressions.len);
                try finite(v.right);
            },
            .compare_bindings => |v| {
                try self.binding(v.left, self.expressions.len);
                try self.binding(v.right, self.expressions.len);
            },
            .not => |v| {
                if (v >= i) return error.InvalidValuePlan;
            },
            inline .conjunction, .disjunction => |v| {
                if (v.left >= i or v.right >= i) return error.InvalidValuePlan;
            },
        };
        for (self.order) |v| if (v.key == .value) {
            try self.binding(v.key.value, self.expressions.len);
        };
        for (self.projection) |v| try self.binding(v, self.expressions.len);
        for (self.aggregates) |v| {
            try self.binding(v.binding, self.expressions.len);
            if (!std.math.isFinite(v.offset)) return error.InvalidValuePlan;
            switch (v.kind) {
                .histogram => {
                    const iv = v.interval orelse return error.InvalidValuePlan;
                    if (!std.math.isFinite(iv) or iv <= 0 or v.precision != 12) return error.InvalidValuePlan;
                },
                .date_histogram => {
                    const iv = v.interval orelse return error.InvalidValuePlan;
                    if (!std.math.isFinite(iv) or iv < 1 or @trunc(iv) != iv or iv > 1e18 or @trunc(v.offset) != v.offset or @abs(v.offset) > 1e18 or v.precision != 12) return error.InvalidValuePlan;
                },
                .cardinality => {
                    if (v.interval != null or v.offset != 0 or v.precision < 4 or v.precision > 14) return error.InvalidValuePlan;
                },
                else => {
                    if (v.interval != null or v.offset != 0 or v.precision != 12) return error.InvalidValuePlan;
                },
            }
        }
        if (self.collapse) |c| {
            try self.binding(c.binding, self.expressions.len);
            if (c.inner_hits == 0 or c.inner_hits > max_collapse_inner_hits) return error.InvalidValuePlan;
        }
        if (self.suggests.len > max_suggest_count) return error.InvalidValuePlan;
        for (self.suggests, 0..) |sg, i| {
            if (sg.name.len == 0 or sg.field.len == 0 or !std.unicode.utf8ValidateSlice(sg.name) or !std.unicode.utf8ValidateSlice(sg.field) or !std.unicode.utf8ValidateSlice(sg.text)) return error.InvalidValuePlan;
            if (sg.size == 0 or sg.size > max_suggest_size or sg.max_edits > 2) return error.InvalidValuePlan;
            for (self.suggests[0..i]) |prev| {
                if (std.mem.eql(u8, prev.name, sg.name)) return error.InvalidValuePlan;
            }
        }
    }
    fn binding(self: Plan, value: Binding, before: usize) !void {
        switch (value) {
            .field => |n| if (n >= self.fields.len) return error.InvalidValuePlan,
            .computed => |n| if (n >= before) return error.InvalidValuePlan,
            .slot => {}, // The supplying ColumnChunk validates ID/type/coverage.
        }
    }
};
pub fn finite(value: Scalar) !void {
    if (value == .real and !std.math.isFinite(value.real)) return error.InvalidValuePlan;
}
pub const Sum = union(enum(u8)) { unsigned: u128 = 1, signed: i128 = 2, real: f128 = 3 };
pub const Bucket = struct { value: Scalar, documents: u64 };
pub const AggregateResult = struct {
    documents: u64,
    missing: u64,
    count: u64,
    min: ?Scalar,
    max: ?Scalar,
    sum: ?Sum,
    average: ?f128,
    terms: []const Bucket,
    cardinality: ?u64 = null,
    /// Optional HLL register sketch carried on internal shard partials for exact
    /// distributed coordinator merging; stripped on final external client output.
    hll_registers: []const u8 = &.{},
    /// Aggregate kind so JSON serialization emits exact unified schema (`buckets: []`,
    /// `value`, or stats) even when 0 documents match.
    kind: ?AggregateKind = null,
};
/// The concrete declarations above are the complete schema. All enum/union tags
/// have explicit numbers. Struct fields are encoded in declaration order; no
/// padding, pointer or host layout reaches the wire. Variable arrays are bounded
/// by remaining bytes before allocation and by the caller's decode arena.
pub fn write(w: anytype, value: anytype) !void {
    const T = @TypeOf(value);
    switch (@typeInfo(T)) {
        .int => try w.int(T, value),
        .float => |v| {
            if (!std.math.isFinite(value)) return error.InvalidValuePlan;
            try w.int(@Int(.unsigned, v.bits), @bitCast(value));
        },
        .bool => try w.int(u8, @intFromBool(value)),
        .array => for (value) |item| try write(w, item),
        .@"enum" => try w.int(u8, @backingInt(value)),
        .optional => {
            try w.int(u8, @intFromBool(value != null));
            if (value) |v| try write(w, v);
        },
        .pointer => |p| {
            if (p.size != .slice) @compileError("search schema only permits slices");
            if (p.child == u8) {
                try w.blob(value);
            } else {
                try w.int(u32, std.math.cast(u32, value.len) orelse return error.InputTooLarge);
                for (value) |v| try write(w, v);
            }
        },
        .@"struct" => |s| inline for (s.field_names) |name| try write(w, @field(value, name)),
        .@"union" => {
            try w.int(u8, @backingInt(value));
            switch (value) {
                inline else => |v| if (@TypeOf(v) != void) {
                    try write(w, v);
                },
            }
        },
        else => @compileError("not a search wire type"),
    }
}
fn minWireBytes(comptime T: type) usize {
    return switch (@typeInfo(T)) {
        .int, .float => @sizeOf(T),
        .bool, .@"enum", .optional, .@"union" => 1,
        .array => |v| v.len * minWireBytes(v.child),
        .pointer => |p| if (p.size == .slice) 4 else @compileError("search schema only permits slices"),
        .@"struct" => |s| comptime blk: {
            var sum: usize = 0;
            for (s.field_names) |name| sum += minWireBytes(@FieldType(T, name));
            break :blk @max(@as(usize, 1), sum);
        },
        else => 1,
    };
}

pub fn read(comptime T: type, a: A, r: anytype) !T {
    return switch (@typeInfo(T)) {
        .int => try r.int(T),
        .array => |v| blk: {
            var out: T = undefined;
            for (&out) |*item| item.* = try read(v.child, a, r);
            break :blk out;
        },
        .float => |v| blk: {
            const n: T = @bitCast(try r.int(@Int(.unsigned, v.bits)));
            if (!std.math.isFinite(n)) return error.InvalidValuePlan;
            break :blk n;
        },
        .bool => switch (try r.int(u8)) {
            0 => false,
            1 => true,
            else => error.InvalidValuePlan,
        },
        .@"enum" => std.enums.fromInt(T, try r.int(u8)) orelse error.InvalidValuePlan,
        .optional => |v| switch (try r.int(u8)) {
            0 => null,
            1 => try read(v.child, a, r),
            else => error.InvalidValuePlan,
        },
        .pointer => |p| blk: {
            if (p.size != .slice) @compileError("search schema only permits slices");
            if (p.child == u8) break :blk try r.blob();
            const values = try a.alloc(p.child, try r.count(@max(@as(usize, 1), comptime minWireBytes(p.child))));
            for (values) |*v| v.* = try read(p.child, a, r);
            break :blk values;
        },
        .@"struct" => |s| blk: {
            var out: T = undefined;
            inline for (s.field_names) |name| @field(out, name) = try read(@FieldType(T, name), a, r);
            break :blk out;
        },
        .@"union" => |u| blk: {
            const tag = std.enums.fromInt(u.tag_type.?, try r.int(u8)) orelse return error.InvalidValuePlan;
            switch (tag) {
                inline else => |t| {
                    const Child = @FieldType(T, @tagName(t));
                    break :blk @unionInit(T, @tagName(t), if (Child == void) {} else try read(Child, a, r));
                },
            }
        },
        else => @compileError("not a search wire type"),
    };
}
/// Direct structural deep-clone into `a` (typically an ArenaAllocator),
/// avoiding wire serialization -> allocation -> deserialization round-trips.
pub fn copy(comptime T: type, a: A, value: T) !T {
    return switch (@typeInfo(T)) {
        .int, .bool, .@"enum", .void => value,
        .float => blk: {
            if (!std.math.isFinite(value)) return error.InvalidValuePlan;
            break :blk value;
        },
        .array => |v| blk: {
            var out: T = undefined;
            for (value, &out) |item, *dst| dst.* = try copy(v.child, a, item);
            break :blk out;
        },
        .optional => |v| if (value) |inner| try copy(v.child, a, inner) else null,
        .pointer => |p| blk: {
            if (p.size != .slice) @compileError("search schema only permits slices");
            if (value.len == 0) break :blk &.{};
            const Child = p.child;
            if (Child == u8 or @typeInfo(Child) == .int or @typeInfo(Child) == .@"enum" or @typeInfo(Child) == .bool) {
                break :blk try a.dupe(Child, value);
            }
            const out = try a.alloc(Child, value.len);
            for (value, out) |item, *dst| dst.* = try copy(Child, a, item);
            break :blk out;
        },
        .@"struct" => |s| blk: {
            var out: T = undefined;
            inline for (s.field_names) |name| @field(out, name) = try copy(@FieldType(T, name), a, @field(value, name));
            break :blk out;
        },
        .@"union" => switch (value) {
            inline else => |inner, tag| @unionInit(T, @tagName(tag), if (@TypeOf(inner) == void) {} else try copy(@TypeOf(inner), a, inner)),
        },
        else => @compileError("not a search wire type"),
    };
}
