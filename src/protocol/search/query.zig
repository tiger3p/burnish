//! Logical predicates use names and backward node references. The flat DAG
//! bounds decoding by input bytes and never recurses on an untrusted call stack.
const std = @import("std");
const A = std.mem.Allocator;
pub const Term = struct { field: []const u8, value: []const u8 };
pub const Phrase = struct { field: []const u8, terms: []const []const u8, positions: []const u32 = &.{}, slop: u32 = 0 };
pub const Boolean = struct { must: []const u32 = &.{}, filter: []const u32 = &.{}, should: []const u32 = &.{}, must_not: []const u32 = &.{}, minimum_should_match: ?u32 = null };
pub const MatchOperator = enum(u8) { or_op = 1, and_op = 2 };
pub const MultiMatchMode = enum(u8) { best_fields = 1, most_fields = 2, cross_fields = 3 };
pub const WeightedField = struct { field: []const u8, boost: f32 = 1.0 };
pub const WeightedTerm = struct { term: []const u8, boost: f32 = 1.0 };
pub const AnalyzedMatch = struct {
    field: []const u8,
    text: []const u8,
    operator: MatchOperator = .or_op,
    minimum_should_match: ?u32 = null,
    fuzziness: u8 = 0,
    prefix_length: u32 = 0,
    synonyms: bool = true,
};
pub const AnalyzedPhrase = struct {
    field: []const u8,
    text: []const u8,
    slop: u32 = 0,
    synonyms: bool = true,
};
pub const MultiMatch = struct {
    fields: []const WeightedField,
    text: []const u8,
    mode: MultiMatchMode = .best_fields,
    tie_breaker: f32 = 0.0,
    operator: MatchOperator = .or_op,
    minimum_should_match: ?u32 = null,
    fuzziness: u8 = 0,
    prefix_length: u32 = 0,
    synonyms: bool = true,
};
pub const QueryString = struct {
    text: []const u8,
    fields: []const WeightedField = &.{},
    default_operator: MatchOperator = .or_op,
    tie_breaker: ?f32 = null,
    synonyms: bool = true,
    fuzzy_max_expansions: u32 = 1024,
};
pub const Terms = struct {
    field: []const u8,
    values: []const []const u8,
};
pub const RangeValue = union(enum(u8)) {
    unsigned: u64 = 1,
    signed: i64 = 2,
    float: f64 = 3,
    string: []const u8 = 4,
    boolean: bool = 5,
};
pub const RangeBound = struct {
    value: RangeValue,
    inclusive: bool = true,
};
pub const Range = struct {
    field: []const u8,
    lower: ?RangeBound = null,
    upper: ?RangeBound = null,
    explicit_kind: ?@import("values.zig").Kind = null,
};
pub const BlendedTerms = struct {
    field: []const u8,
    terms: []const WeightedTerm,
};
pub const Node = union(enum(u8)) {
    match_all = 1,
    term: Term = 2,
    match_none = 3,
    phrase: Phrase = 4,
    boolean: Boolean = 5,
    boost: struct { input: u32, factor: f32 } = 6,
    constant_score: u32 = 7,
    exists: []const u8 = 8,
    disjunction_max: struct { inputs: []const u32, tie_breaker: f32 = 0 } = 9,
    expansion: @import("expansion.zig").Query = 10,
    positions: @import("positions.zig").Query = 11,
    numeric_range: @import("filters.zig").NumericRange = 12,
    ip_range: @import("filters.zig").IpRange = 13,
    point_range: @import("filters.zig").PointRange(f64) = 14,
    i64_point_range: @import("filters.zig").PointRange(i64) = 15,
    u64_point_range: @import("filters.zig").PointRange(u64) = 16,
    geo_box: @import("filters.zig").Box = 17,
    geo_distance: @import("filters.zig").Distance = 18,
    geo_polygons: @import("filters.zig").Polygons = 19,
    geo_shape: @import("filters.zig").Shape = 20,
    json_path: @import("filters.zig").JsonPath = 21,
    json_nested: @import("filters.zig").JsonNested = 22,
    analyzed_match: AnalyzedMatch = 23,
    analyzed_phrase: AnalyzedPhrase = 24,
    multi_match: MultiMatch = 25,
    query_string: QueryString = 26,
    terms: Terms = 27,
    range: Range = 28,
    blended_terms: BlendedTerms = 29,
    /// References a condition index inside `Search.relations.conditions[]` for arbitrary `AND`/`OR`/`NOT` composition.
    relation_ref: u32 = 30,
    /// Internal shard-RPC leaf substituted by the coordinator for each evaluated `relation_ref`.
    membership_slot: u32 = 31,
};
pub const Similarity = struct {
    k1: f32 = 1.2,
    b: f32 = 0.75,
    provider: ?struct { name: []const u8, version: u64, context: []const u8 = &.{} } = null,
    pub fn validate(self: Similarity) !void {
        if (!std.math.isFinite(self.k1) or self.k1 < 0 or !std.math.isFinite(self.b) or self.b < 0 or self.b > 1) return error.InvalidQueryGraph;
        if (self.provider) |p| {
            try field(p.name);
            // Native prepared similarity's name/context bounds.
            if (p.name.len > 1024 or p.context.len > 1024 * 1024) return error.InvalidQueryGraph;
        }
    }
};
pub const Plan = struct { nodes: []const Node, root: u32, similarity: Similarity = .{} };
/// Simple constructors lower to the same plan as an explicit graph.
pub const Query = union(enum) { match_all, term: Term, plan: Plan };
pub fn normalize(a: A, q: Query) !Plan {
    const p: Plan = switch (q) {
        .plan => |p| p,
        else => blk: {
            const nodes = try a.alloc(Node, 1);
            nodes[0] = switch (q) {
                .match_all => .match_all,
                .term => |t| .{ .term = t },
                else => unreachable,
            };
            break :blk .{ .nodes = nodes, .root = 0 };
        },
    };
    try validate(p);
    return p;
}
pub fn validate(p: Plan) !void {
    try p.similarity.validate();
    if (p.nodes.len == 0 or p.root >= p.nodes.len) return error.InvalidQueryGraph;
    for (p.nodes, 0..) |node, i| switch (node) {
        .match_all, .match_none => {},
        .term => |t| {
            try field(t.field);
            if (!std.unicode.utf8ValidateSlice(t.value)) return error.InvalidSearchRequest;
        },
        .exists => |name| try field(name),
        .phrase => |v| {
            try field(v.field);
            if (v.terms.len == 0 or (v.positions.len != 0 and v.positions.len != v.terms.len)) return error.InvalidQueryGraph;
            for (v.terms) |t| if (!std.unicode.utf8ValidateSlice(t)) return error.InvalidSearchRequest;
            for (v.positions, 0..) |pos, n| if (n != 0 and pos < v.positions[n - 1]) return error.InvalidQueryGraph;
        },
        .boolean => |v| {
            try refs(v.must, i);
            try refs(v.filter, i);
            try refs(v.should, i);
            try refs(v.must_not, i);
            if (v.minimum_should_match) |n| if (n > v.should.len) return error.InvalidQueryGraph;
        },
        .boost => |v| {
            if (v.input >= i or !std.math.isFinite(v.factor) or v.factor < 0) return error.InvalidQueryGraph;
        },
        .constant_score => |v| {
            if (v >= i) return error.InvalidQueryGraph;
        },
        .disjunction_max => |v| {
            try refs(v.inputs, i);
            if (v.inputs.len == 0 or !std.math.isFinite(v.tie_breaker) or v.tie_breaker < 0 or v.tie_breaker > 1) return error.InvalidQueryGraph;
        },
        inline .numeric_range, .ip_range, .point_range, .i64_point_range, .u64_point_range, .geo_box, .geo_distance, .geo_polygons, .geo_shape, .json_path, .json_nested => |v| {
            try field(v.field);
            if (@TypeOf(v) == @import("filters.zig").JsonNested) try @import("filters.zig").validateNested(v);
        },
        .positions => |v| try @import("positions.zig").validate(v),
        .expansion => |v| {
            try field(v.field);
            if (v.limit == 0 or v.regex_flags & 192 != 0 or !std.unicode.utf8ValidateSlice(v.text) or !std.unicode.utf8ValidateSlice(v.upper)) return error.InvalidQueryGraph;
        },
        .analyzed_match => |v| {
            try field(v.field);
            if (!std.unicode.utf8ValidateSlice(v.text) or v.fuzziness > 2) return error.InvalidQueryGraph;
        },
        .analyzed_phrase => |v| {
            try field(v.field);
            if (!std.unicode.utf8ValidateSlice(v.text)) return error.InvalidQueryGraph;
        },
        .multi_match => |v| {
            if (v.fields.len == 0 or v.fields.len > 64 or !std.unicode.utf8ValidateSlice(v.text) or !std.math.isFinite(v.tie_breaker) or v.tie_breaker < 0 or v.tie_breaker > 1 or v.fuzziness > 2) return error.InvalidQueryGraph;
            for (v.fields) |wf| {
                try field(wf.field);
                if (!std.math.isFinite(wf.boost) or wf.boost < 0) return error.InvalidQueryGraph;
            }
        },
        .query_string => |v| {
            if (!std.unicode.utf8ValidateSlice(v.text) or v.fields.len > 64 or v.fuzzy_max_expansions == 0) return error.InvalidQueryGraph;
            if (v.tie_breaker) |tb| if (!std.math.isFinite(tb) or tb < 0 or tb > 1) return error.InvalidQueryGraph;
            for (v.fields) |wf| {
                try field(wf.field);
                if (!std.math.isFinite(wf.boost) or wf.boost < 0) return error.InvalidQueryGraph;
            }
        },
        .terms => |v| {
            try field(v.field);
            for (v.values) |val| if (!std.unicode.utf8ValidateSlice(val)) return error.InvalidSearchRequest;
        },
        .range => |v| {
            try field(v.field);
            if (v.lower == null and v.upper == null) return error.InvalidQueryGraph;
            if (v.lower) |lb| switch (lb.value) {
                .float => |f| if (!std.math.isFinite(f)) return error.InvalidQueryGraph,
                .string => |s| if (!std.unicode.utf8ValidateSlice(s)) return error.InvalidSearchRequest,
                else => {},
            };
            if (v.upper) |ub| switch (ub.value) {
                .float => |f| if (!std.math.isFinite(f)) return error.InvalidQueryGraph,
                .string => |s| if (!std.unicode.utf8ValidateSlice(s)) return error.InvalidSearchRequest,
                else => {},
            };
        },
        .blended_terms => |v| {
            try field(v.field);
            for (v.terms) |wt| {
                if (!std.unicode.utf8ValidateSlice(wt.term) or !std.math.isFinite(wt.boost) or wt.boost < 0) return error.InvalidQueryGraph;
            }
        },
        .relation_ref, .membership_slot => {},
    };
}
fn field(name: []const u8) !void {
    if (name.len == 0 or !std.unicode.utf8ValidateSlice(name)) return error.InvalidSearchRequest;
}
fn refs(values: []const u32, before: usize) !void {
    for (values) |v| if (v >= before) return error.InvalidQueryGraph;
}
/// Reachability excludes unused graph nodes from statistics and schema work.
pub fn reachable(a: A, p: Plan) ![]bool {
    const used = try a.alloc(bool, p.nodes.len);
    @memset(used, false);
    used[p.root] = true;
    var n = p.nodes.len;
    while (n != 0) {
        n -= 1;
        if (!used[n]) continue;
        switch (p.nodes[n]) {
            .boolean => |v| {
                for (v.must) |x| used[x] = true;
                for (v.filter) |x| used[x] = true;
                for (v.should) |x| used[x] = true;
                for (v.must_not) |x| used[x] = true;
            },
            .boost => |v| used[v.input] = true,
            .constant_score => |v| used[v] = true,
            .disjunction_max => |v| {
                for (v.inputs) |x| used[x] = true;
            },
            else => {},
        }
    }
    return used;
}
pub fn validateQuery(q: Query) !void {
    switch (q) {
        .match_all => {},
        .term => |t| {
            try field(t.field);
            if (!std.unicode.utf8ValidateSlice(t.value)) return error.InvalidSearchRequest;
        },
        .plan => |p| try validate(p),
    }
}
pub fn rejectExternalPlanNodes(p: Plan, allow_relation_ref: bool) !void {
    for (p.nodes) |n| switch (n) {
        .membership_slot => return error.InvalidQueryGraph,
        .relation_ref => if (!allow_relation_ref) return error.InvalidQueryGraph,
        else => {},
    };
}
pub fn rejectExternalNodes(q: Query, allow_relation_ref: bool) !void {
    switch (q) {
        .plan => |p| try rejectExternalPlanNodes(p, allow_relation_ref),
        else => {},
    }
}
pub fn write(w: anytype, q: Query) !void {
    switch (q) {
        .match_all => try w.int(u8, 1),
        .term => |t| {
            try field(t.field);
            if (!std.unicode.utf8ValidateSlice(t.value)) return error.InvalidSearchRequest;
            try w.int(u8, 2);
            try w.blob(t.field);
            try w.blob(t.value);
        },
        .plan => |p| {
            try validate(p);
            try w.int(u8, 3);
            try w.int(u32, std.math.cast(u32, p.nodes.len) orelse return error.InputTooLarge);
            try w.int(u32, p.root);
            try @import("values.zig").write(w, p.similarity);
            for (p.nodes) |node| {
                if (node == .boolean and node.boolean.filter.len != 0) {
                    // Tag 32 encodes Boolean with `filter[]`, preserving exact N-1 tag 5 bytes when `filter` is empty.
                    try w.int(u8, 32);
                    try writeRefs(w, node.boolean.must);
                    try writeRefs(w, node.boolean.filter);
                    try writeRefs(w, node.boolean.should);
                    try writeRefs(w, node.boolean.must_not);
                    try w.int(u8, @intFromBool(node.boolean.minimum_should_match != null));
                    if (node.boolean.minimum_should_match) |x| try w.int(u32, x);
                    continue;
                }
                if (node == .expansion) {
                    // Tag 10 preserves exact N-1 wire bytes (`field_normalized == false`);
                    // Tag 33 encodes `field_normalized == true` with identical payload.
                    try w.int(u8, if (node.expansion.field_normalized) 33 else 10);
                    try writeExpansionWire(w, node.expansion);
                    continue;
                }
                try w.int(u8, @backingInt(node));
                switch (node) {
                    .match_all, .match_none => {},
                    .term => |t| {
                        try w.blob(t.field);
                        try w.blob(t.value);
                    },
                    .exists => |v| try w.blob(v),
                    .phrase => |v| {
                        try w.blob(v.field);
                        try w.int(u32, std.math.cast(u32, v.terms.len) orelse return error.InputTooLarge);
                        for (v.terms) |t| try w.blob(t);
                        try writeRefs(w, v.positions);
                        try w.int(u32, v.slop);
                    },
                    .boolean => |v| {
                        try writeRefs(w, v.must);
                        try writeRefs(w, v.should);
                        try writeRefs(w, v.must_not);
                        try w.int(u8, @intFromBool(v.minimum_should_match != null));
                        if (v.minimum_should_match) |x| try w.int(u32, x);
                    },
                    .boost => |v| {
                        try w.int(u32, v.input);
                        try w.int(u32, @bitCast(v.factor));
                    },
                    .constant_score => |v| try w.int(u32, v),
                    .disjunction_max => |v| {
                        try writeRefs(w, v.inputs);
                        try w.int(u32, @bitCast(v.tie_breaker));
                    },
                    .expansion => unreachable,
                    inline .positions, .numeric_range, .ip_range, .point_range, .i64_point_range, .u64_point_range, .geo_box, .geo_distance, .geo_polygons, .geo_shape, .json_path, .json_nested, .analyzed_match, .analyzed_phrase, .multi_match, .query_string, .terms, .range, .blended_terms, .relation_ref, .membership_slot => |v| try @import("values.zig").write(w, v),
                }
            }
        },
    }
}
fn writeRefs(w: anytype, values: []const u32) !void {
    try w.int(u32, std.math.cast(u32, values.len) orelse return error.InputTooLarge);
    for (values) |v| try w.int(u32, v);
}
const ExpansionWire = struct {
    field: []const u8,
    kind: @import("expansion.zig").Kind,
    limit: u32,
    text: []const u8,
    upper: []const u8,
    json_path: ?[]const []const u8,
    include_lower: bool,
    include_upper: bool,
    max_edits: u8,
    transpositions: bool,
    prefix_length: u32,
    lower_unbounded: bool,
    upper_unbounded: bool,
    rewrite: @import("expansion.zig").Rewrite,
    regex_flags: u8,
    ascii_case_insensitive: bool,
    named: @FieldType(@import("expansion.zig").Query, "named"),
};
fn writeExpansionWire(w: anytype, q: @import("expansion.zig").Query) !void {
    const wire_q = ExpansionWire{
        .field = q.field,
        .kind = q.kind,
        .limit = q.limit,
        .text = q.text,
        .upper = q.upper,
        .json_path = q.json_path,
        .include_lower = q.include_lower,
        .include_upper = q.include_upper,
        .max_edits = q.max_edits,
        .transpositions = q.transpositions,
        .prefix_length = q.prefix_length,
        .lower_unbounded = q.lower_unbounded,
        .upper_unbounded = q.upper_unbounded,
        .rewrite = q.rewrite,
        .regex_flags = q.regex_flags,
        .ascii_case_insensitive = q.ascii_case_insensitive,
        .named = q.named,
    };
    try @import("values.zig").write(w, wire_q);
}
fn readExpansionWire(a: A, r: anytype, field_normalized: bool) !@import("expansion.zig").Query {
    const wq = try @import("values.zig").read(ExpansionWire, a, r);
    return .{
        .field = wq.field,
        .kind = wq.kind,
        .limit = wq.limit,
        .text = wq.text,
        .upper = wq.upper,
        .json_path = wq.json_path,
        .include_lower = wq.include_lower,
        .include_upper = wq.include_upper,
        .max_edits = wq.max_edits,
        .transpositions = wq.transpositions,
        .prefix_length = wq.prefix_length,
        .lower_unbounded = wq.lower_unbounded,
        .upper_unbounded = wq.upper_unbounded,
        .rewrite = wq.rewrite,
        .regex_flags = wq.regex_flags,
        .ascii_case_insensitive = wq.ascii_case_insensitive,
        .named = wq.named,
        .field_normalized = field_normalized,
    };
}
fn count(r: anytype, width: usize) !usize {
    return r.count(width);
}
fn readRefs(a: A, r: anytype) ![]u32 {
    const values = try a.alloc(u32, try count(r, 4));
    for (values) |*v| v.* = try r.int(u32);
    return values;
}
/// Slice tables use the caller's bounded decode arena; strings borrow input.
pub fn read(a: A, r: anytype) !Query {
    return switch (try r.int(u8)) {
        1 => .match_all,
        2 => blk: {
            const t = Term{ .field = try r.blob(), .value = try r.blob() };
            try field(t.field);
            if (!std.unicode.utf8ValidateSlice(t.value)) return error.InvalidSearchRequest;
            break :blk .{ .term = t };
        },
        3 => blk: {
            const n = try count(r, 1);
            const root = try r.int(u32);
            const similarity = try @import("values.zig").read(Similarity, a, r);
            const nodes = try a.alloc(Node, n);
            for (nodes) |*node| node.* = switch (try r.int(u8)) {
                1 => .match_all,
                3 => .match_none,
                2 => .{ .term = .{ .field = try r.blob(), .value = try r.blob() } },
                8 => .{ .exists = try r.blob() },
                4 => phrase: {
                    const name = try r.blob();
                    const terms = try a.alloc([]const u8, try count(r, 4));
                    for (terms) |*t| t.* = try r.blob();
                    break :phrase .{ .phrase = .{ .field = name, .terms = terms, .positions = try readRefs(a, r), .slop = try r.int(u32) } };
                },
                5 => .{ .boolean = .{ .must = try readRefs(a, r), .should = try readRefs(a, r), .must_not = try readRefs(a, r), .minimum_should_match = switch (try r.int(u8)) {
                    0 => null,
                    1 => try r.int(u32),
                    else => return error.InvalidOptional,
                } } },
                6 => .{ .boost = .{ .input = try r.int(u32), .factor = @bitCast(try r.int(u32)) } },
                7 => .{ .constant_score = try r.int(u32) },
                9 => .{ .disjunction_max = .{ .inputs = try readRefs(a, r), .tie_breaker = @bitCast(try r.int(u32)) } },
                10 => .{ .expansion = try readExpansionWire(a, r, false) },
                11 => .{ .positions = try @import("values.zig").read(@import("positions.zig").Query, a, r) },
                12 => .{ .numeric_range = try @import("values.zig").read(@import("filters.zig").NumericRange, a, r) },
                13 => .{ .ip_range = try @import("values.zig").read(@import("filters.zig").IpRange, a, r) },
                14 => .{ .point_range = try @import("values.zig").read(@import("filters.zig").PointRange(f64), a, r) },
                15 => .{ .i64_point_range = try @import("values.zig").read(@import("filters.zig").PointRange(i64), a, r) },
                16 => .{ .u64_point_range = try @import("values.zig").read(@import("filters.zig").PointRange(u64), a, r) },
                17 => .{ .geo_box = try @import("values.zig").read(@import("filters.zig").Box, a, r) },
                18 => .{ .geo_distance = try @import("values.zig").read(@import("filters.zig").Distance, a, r) },
                19 => .{ .geo_polygons = try @import("values.zig").read(@import("filters.zig").Polygons, a, r) },
                20 => .{ .geo_shape = try @import("values.zig").read(@import("filters.zig").Shape, a, r) },
                21 => .{ .json_path = try @import("values.zig").read(@import("filters.zig").JsonPath, a, r) },
                22 => .{ .json_nested = try @import("values.zig").read(@import("filters.zig").JsonNested, a, r) },
                23 => .{ .analyzed_match = try @import("values.zig").read(AnalyzedMatch, a, r) },
                24 => .{ .analyzed_phrase = try @import("values.zig").read(AnalyzedPhrase, a, r) },
                25 => .{ .multi_match = try @import("values.zig").read(MultiMatch, a, r) },
                26 => .{ .query_string = try @import("values.zig").read(QueryString, a, r) },
                27 => .{ .terms = try @import("values.zig").read(Terms, a, r) },
                28 => .{ .range = try @import("values.zig").read(Range, a, r) },
                29 => .{ .blended_terms = try @import("values.zig").read(BlendedTerms, a, r) },
                30 => .{ .relation_ref = try r.int(u32) },
                31 => .{ .membership_slot = try r.int(u32) },
                32 => .{ .boolean = .{ .must = try readRefs(a, r), .filter = try readRefs(a, r), .should = try readRefs(a, r), .must_not = try readRefs(a, r), .minimum_should_match = switch (try r.int(u8)) {
                    0 => null,
                    1 => try r.int(u32),
                    else => return error.InvalidOptional,
                } } },
                33 => .{ .expansion = try readExpansionWire(a, r, true) },
                else => return error.UnsupportedQuery,
            };
            const p = Plan{ .nodes = nodes, .root = root, .similarity = similarity };
            try validate(p);
            break :blk .{ .plan = p };
        },
        else => error.UnsupportedQuery,
    };
}
