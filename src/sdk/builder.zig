//! Type-safe handle-based query, relation, analytics, candidate-window, and mutation
//! builders for the Zig native SDK.
//!
//! Eliminates manual flat-array index wiring while encoding byte-for-byte identical
//! wire payloads with zero server or Core dependencies. Arena-backed builders
//! (`QueryBuilder`, `AnalyticsBuilder`, `RelationBuilder`, `WindowBuilder`,
//! `SearchBuilder`) deep-copy caller slices into an internal arena so stack buffers
//! never dangle across builder calls; `build()` returns slices borrowing the builder
//! arena until subsequent builder mutation or `deinit()`, while `buildRequest` /
//! `buildForClient` encodes a standalone immutable `*Request`. `MutationBuilder` is a
//! lightweight stack value borrowing `kind`/`key`/`identity` slices until encoded.
const std = @import("std");
const A = std.mem.Allocator;
const envs = @import("../runtime/environment.zig");
const wire = @import("../protocol/client/root.zig");
const search_query = @import("../protocol/search/query.zig");
const search_expansion = @import("../protocol/search/expansion.zig");
const search_positions = @import("../protocol/search/positions.zig");
const search_filters = @import("../protocol/search/filters.zig");
const search_values = wire.types.search_values;
const search_relations = wire.types.search_relations;
const search_window = @import("../protocol/search/window.zig");
const search_vector = @import("../protocol/search/vector.zig");
const search_models = wire.types.search_models;
const requests = @import("request.zig");
const clients = @import("client.zig");

/// Opaque typed handles preventing index confusion across DAG node tables.
pub const NodeId = enum(u32) { _ };
pub const FieldId = enum(u32) {
    _,
    pub fn ref(self: FieldId) ValueRef {
        return .{ .field = self };
    }
};
pub const ExprId = enum(u32) {
    _,
    pub fn ref(self: ExprId) ValueRef {
        return .{ .computed = self };
    }
};
pub const ScoreExprId = enum(u32) { _ };
pub const PredId = enum(u32) { _ };
pub const ProjectionId = enum(u32) { _ };
pub const StageId = enum(u32) { _ };
pub const CondId = enum(u32) { _ };
pub const SlotId = enum(u32) {
    _,
    pub fn ref(self: SlotId) ValueRef {
        return .{ .slot = self };
    }
};

pub const ValueRef = union(enum) {
    field: FieldId,
    computed: ExprId,
    slot: SlotId,

    pub fn toBinding(self: ValueRef) search_values.Binding {
        return switch (self) {
            .field => |id| .{ .field = @intFromEnum(id) },
            .computed => |id| .{ .computed = @intFromEnum(id) },
            .slot => |id| .{ .slot = @intFromEnum(id) },
        };
    }
};

/// Handle-based logical query DAG builder (`wire.types.QueryPlan`).
pub const QueryBuilder = struct {
    arena: std.heap.ArenaAllocator,
    nodes: std.ArrayList(search_query.Node) = .empty,
    similarity: search_query.Similarity = .{},
    root: ?NodeId = null,

    pub const PhraseOptions = struct {
        positions: []const u32 = &.{},
        slop: u32 = 0,
    };

    pub const BooleanSpec = struct {
        must: []const NodeId = &.{},
        should: []const NodeId = &.{},
        must_not: []const NodeId = &.{},
        minimum_should_match: ?u32 = null,
    };

    pub const FuzzyOptions = struct {
        limit: u32 = 50,
        max_edits: u8 = 2,
        transpositions: bool = true,
        prefix_length: u32 = 0,
        rewrite: search_expansion.Rewrite = .constant_score,
    };

    pub fn init(allocator: A) QueryBuilder {
        return .{ .arena = std.heap.ArenaAllocator.init(allocator) };
    }

    pub fn deinit(self: *QueryBuilder) void {
        self.arena.deinit();
        self.* = undefined;
    }

    fn aa(self: *QueryBuilder) A {
        return self.arena.allocator();
    }

    fn appendNode(self: *QueryBuilder, node: search_query.Node) !NodeId {
        const idx = std.math.cast(u32, self.nodes.items.len) orelse return error.InputTooLarge;
        try self.nodes.append(self.aa(), node);
        return @enumFromInt(idx);
    }

    fn checkNode(self: *const QueryBuilder, id: NodeId) !u32 {
        const raw = @intFromEnum(id);
        if (raw >= self.nodes.items.len) return error.InvalidQueryGraph;
        return raw;
    }

    fn copyNodeIds(self: *QueryBuilder, ids: []const NodeId) ![]const u32 {
        if (ids.len == 0) return &.{};
        const out = try self.aa().alloc(u32, ids.len);
        for (ids, out) |id, *dst| dst.* = try self.checkNode(id);
        return out;
    }

    pub fn matchAll(self: *QueryBuilder) !NodeId {
        return self.appendNode(.match_all);
    }

    pub fn matchNone(self: *QueryBuilder) !NodeId {
        return self.appendNode(.match_none);
    }

    pub fn term(self: *QueryBuilder, field_name: []const u8, value: []const u8) !NodeId {
        return self.appendNode(.{ .term = .{
            .field = try self.aa().dupe(u8, field_name),
            .value = try self.aa().dupe(u8, value),
        } });
    }

    pub fn exists(self: *QueryBuilder, field_name: []const u8) !NodeId {
        return self.appendNode(.{ .exists = try self.aa().dupe(u8, field_name) });
    }

    pub fn phrase(self: *QueryBuilder, field_name: []const u8, terms_in: []const []const u8, opts: PhraseOptions) !NodeId {
        const terms = try self.aa().alloc([]const u8, terms_in.len);
        for (terms_in, terms) |t, *dst| dst.* = try self.aa().dupe(u8, t);
        const pos_copy = if (opts.positions.len != 0) try self.aa().dupe(u32, opts.positions) else &.{};
        return self.appendNode(.{ .phrase = .{
            .field = try self.aa().dupe(u8, field_name),
            .terms = terms,
            .positions = pos_copy,
            .slop = opts.slop,
        } });
    }

    pub fn boolean(self: *QueryBuilder, spec: BooleanSpec) !NodeId {
        return self.appendNode(.{ .boolean = .{
            .must = try self.copyNodeIds(spec.must),
            .should = try self.copyNodeIds(spec.should),
            .must_not = try self.copyNodeIds(spec.must_not),
            .minimum_should_match = spec.minimum_should_match,
        } });
    }

    pub fn boost(self: *QueryBuilder, input: NodeId, factor: f32) !NodeId {
        return self.appendNode(.{ .boost = .{ .input = try self.checkNode(input), .factor = factor } });
    }

    pub fn constantScore(self: *QueryBuilder, input: NodeId) !NodeId {
        return self.appendNode(.{ .constant_score = try self.checkNode(input) });
    }

    pub fn disjunctionMax(self: *QueryBuilder, inputs: []const NodeId, tie_breaker: f32) !NodeId {
        return self.appendNode(.{ .disjunction_max = .{
            .inputs = try self.copyNodeIds(inputs),
            .tie_breaker = tie_breaker,
        } });
    }

    pub fn expansion(self: *QueryBuilder, q: search_expansion.Query) !NodeId {
        return self.appendNode(.{ .expansion = try search_values.copy(search_expansion.Query, self.aa(), q) });
    }

    pub fn prefix(self: *QueryBuilder, field_name: []const u8, text: []const u8, limit: u32) !NodeId {
        return self.expansion(.{ .field = field_name, .kind = .prefix, .text = text, .limit = limit });
    }

    pub fn wildcard(self: *QueryBuilder, field_name: []const u8, pattern: []const u8, limit: u32) !NodeId {
        return self.expansion(.{ .field = field_name, .kind = .wildcard, .text = pattern, .limit = limit });
    }

    pub fn fuzzy(self: *QueryBuilder, field_name: []const u8, text: []const u8, opts: FuzzyOptions) !NodeId {
        return self.expansion(.{
            .field = field_name,
            .kind = .fuzzy,
            .text = text,
            .limit = opts.limit,
            .max_edits = opts.max_edits,
            .transpositions = opts.transpositions,
            .prefix_length = opts.prefix_length,
            .rewrite = opts.rewrite,
        });
    }

    pub fn positions(self: *QueryBuilder, q: search_positions.Query) !NodeId {
        return self.appendNode(.{ .positions = try search_values.copy(search_positions.Query, self.aa(), q) });
    }

    pub fn numericRange(self: *QueryBuilder, r: search_filters.NumericRange) !NodeId {
        return self.appendNode(.{ .numeric_range = try search_values.copy(search_filters.NumericRange, self.aa(), r) });
    }

    pub fn ipRange(self: *QueryBuilder, r: search_filters.IpRange) !NodeId {
        return self.appendNode(.{ .ip_range = try search_values.copy(search_filters.IpRange, self.aa(), r) });
    }

    pub fn pointRange(self: *QueryBuilder, r: search_filters.PointRange(f64)) !NodeId {
        return self.appendNode(.{ .point_range = try search_values.copy(search_filters.PointRange(f64), self.aa(), r) });
    }

    pub fn i64PointRange(self: *QueryBuilder, r: search_filters.PointRange(i64)) !NodeId {
        return self.appendNode(.{ .i64_point_range = try search_values.copy(search_filters.PointRange(i64), self.aa(), r) });
    }

    pub fn u64PointRange(self: *QueryBuilder, r: search_filters.PointRange(u64)) !NodeId {
        return self.appendNode(.{ .u64_point_range = try search_values.copy(search_filters.PointRange(u64), self.aa(), r) });
    }

    pub fn geoBox(self: *QueryBuilder, b: search_filters.Box) !NodeId {
        return self.appendNode(.{ .geo_box = try search_values.copy(search_filters.Box, self.aa(), b) });
    }

    pub fn geoDistance(self: *QueryBuilder, d: search_filters.Distance) !NodeId {
        return self.appendNode(.{ .geo_distance = try search_values.copy(search_filters.Distance, self.aa(), d) });
    }

    pub fn geoPolygons(self: *QueryBuilder, p: search_filters.Polygons) !NodeId {
        return self.appendNode(.{ .geo_polygons = try search_values.copy(search_filters.Polygons, self.aa(), p) });
    }

    pub fn geoShape(self: *QueryBuilder, s: search_filters.Shape) !NodeId {
        return self.appendNode(.{ .geo_shape = try search_values.copy(search_filters.Shape, self.aa(), s) });
    }

    pub fn jsonPath(self: *QueryBuilder, p: search_filters.JsonPath) !NodeId {
        return self.appendNode(.{ .json_path = try search_values.copy(search_filters.JsonPath, self.aa(), p) });
    }

    pub fn jsonNested(self: *QueryBuilder, n: search_filters.JsonNested) !NodeId {
        return self.appendNode(.{ .json_nested = try search_values.copy(search_filters.JsonNested, self.aa(), n) });
    }

    pub fn setBm25(self: *QueryBuilder, k1: f32, b: f32) void {
        self.similarity.k1 = k1;
        self.similarity.b = b;
    }

    pub fn setSimilarityProvider(self: *QueryBuilder, name: []const u8, version: u64, context: []const u8) !void {
        self.similarity.provider = .{
            .name = try self.aa().dupe(u8, name),
            .version = version,
            .context = try self.aa().dupe(u8, context),
        };
    }

    pub fn setSimilarity(self: *QueryBuilder, sim: search_query.Similarity) !void {
        const provider: @FieldType(search_query.Similarity, "provider") = if (sim.provider) |p| .{
            .name = try self.aa().dupe(u8, p.name),
            .version = p.version,
            .context = try self.aa().dupe(u8, p.context),
        } else null;
        self.similarity = .{
            .k1 = sim.k1,
            .b = sim.b,
            .provider = provider,
        };
    }

    pub fn setRoot(self: *QueryBuilder, root: NodeId) !void {
        _ = try self.checkNode(root);
        self.root = root;
    }

    /// Build a validated `QueryPlan` rooted at `root`. Returned slices borrow
    /// the builder arena until further builder mutation or `deinit()`.
    pub fn build(self: *const QueryBuilder, root: NodeId) !search_query.Plan {
        const root_idx = try self.checkNode(root);
        const plan = search_query.Plan{
            .nodes = self.nodes.items,
            .root = root_idx,
            .similarity = self.similarity,
        };
        try search_query.validate(plan);
        return plan;
    }

    /// Build a validated `QueryPlan` rooted at `setRoot` (or the last added node).
    /// Returned slices borrow the builder arena until further mutation or `deinit()`.
    pub fn buildPlan(self: *const QueryBuilder) !search_query.Plan {
        if (self.nodes.items.len == 0) return error.InvalidQueryGraph;
        const root_id: NodeId = self.root orelse @enumFromInt(@as(u32, @intCast(self.nodes.items.len - 1)));
        return self.build(root_id);
    }
};

/// Handle-based typed values, expressions, predicates, sort, projection, aggregates,
/// and terminal score-expression builder (`wire.types.search_values.Plan`).
pub const AnalyticsBuilder = struct {
    arena: std.heap.ArenaAllocator,
    fields: std.ArrayList(search_values.Field) = .empty,
    expressions: std.ArrayList(search_values.Expression) = .empty,
    score_expressions: std.ArrayList(search_values.ScoreExpression) = .empty,
    score_result: ?ScoreExprId = null,
    predicates: std.ArrayList(search_values.Predicate) = .empty,
    order: std.ArrayList(search_values.Order) = .empty,
    projection: std.ArrayList(search_values.Binding) = .empty,
    aggregates: std.ArrayList(search_values.Aggregate) = .empty,
    collapse_val: ?search_values.Collapse = null,
    suggests: std.ArrayList(search_values.Suggest) = .empty,

    pub const UnaryOp = search_values.UnaryOp;
    pub const DecayKind = search_values.DecayKind;
    pub const ArithOp = @FieldType(@FieldType(search_values.Expression, "arithmetic"), "op");
    pub const CompareOp = search_values.ConditionOp;
    pub const AggregateKind = search_values.AggregateKind;
    pub const AggregatePopulation = @FieldType(search_values.Aggregate, "population");
    pub const SuggestKind = search_values.SuggestKind;

    pub fn init(allocator: A) AnalyticsBuilder {
        return .{ .arena = std.heap.ArenaAllocator.init(allocator) };
    }

    pub fn deinit(self: *AnalyticsBuilder) void {
        self.arena.deinit();
        self.* = undefined;
    }

    fn aa(self: *AnalyticsBuilder) A {
        return self.arena.allocator();
    }

    fn checkRef(self: *const AnalyticsBuilder, vref: ValueRef) !search_values.Binding {
        switch (vref) {
            .field => |id| if (@intFromEnum(id) >= self.fields.items.len) return error.InvalidValuePlan,
            .computed => |id| if (@intFromEnum(id) >= self.expressions.items.len) return error.InvalidValuePlan,
            .slot => {},
        }
        return vref.toBinding();
    }

    fn checkExpr(self: *const AnalyticsBuilder, id: ExprId) !u32 {
        const raw = @intFromEnum(id);
        if (raw >= self.expressions.items.len) return error.InvalidValuePlan;
        return raw;
    }

    fn checkScoreExpr(self: *const AnalyticsBuilder, id: ScoreExprId) !u32 {
        const raw = @intFromEnum(id);
        if (raw >= self.score_expressions.items.len) return error.InvalidValuePlan;
        return raw;
    }

    fn checkPred(self: *const AnalyticsBuilder, id: PredId) !u32 {
        const raw = @intFromEnum(id);
        if (raw >= self.predicates.items.len) return error.InvalidValuePlan;
        return raw;
    }

    pub fn addField(self: *AnalyticsBuilder, f: search_values.Field) !FieldId {
        const idx = std.math.cast(u32, self.fields.items.len) orelse return error.InputTooLarge;
        try self.fields.append(self.aa(), try search_values.copy(search_values.Field, self.aa(), f));
        return @enumFromInt(idx);
    }

    pub fn field(self: *AnalyticsBuilder, name: []const u8, kind: search_values.Kind) !FieldId {
        return self.addField(.{ .name = name, .kind = kind });
    }

    pub fn exprValue(self: *AnalyticsBuilder, vref: ValueRef) !ExprId {
        const binding = try self.checkRef(vref);
        const idx = std.math.cast(u32, self.expressions.items.len) orelse return error.InputTooLarge;
        try self.expressions.append(self.aa(), .{ .value = binding });
        return @enumFromInt(idx);
    }

    pub fn exprConstant(self: *AnalyticsBuilder, kind: search_values.Kind, value: ?search_values.Scalar) !ExprId {
        const cloned: ?search_values.Scalar = if (value) |s| try s.clone(self.aa()) else null;
        const idx = std.math.cast(u32, self.expressions.items.len) orelse return error.InputTooLarge;
        try self.expressions.append(self.aa(), .{ .constant = .{ .kind = kind, .value = cloned } });
        return @enumFromInt(idx);
    }

    pub fn exprUnary(self: *AnalyticsBuilder, op: UnaryOp, input: ExprId) !ExprId {
        const idx = std.math.cast(u32, self.expressions.items.len) orelse return error.InputTooLarge;
        try self.expressions.append(self.aa(), .{ .unary = .{ .op = op, .input = try self.checkExpr(input) } });
        return @enumFromInt(idx);
    }

    pub fn exprArith(self: *AnalyticsBuilder, op: ArithOp, left: ExprId, right: ExprId) !ExprId {
        const idx = std.math.cast(u32, self.expressions.items.len) orelse return error.InputTooLarge;
        try self.expressions.append(self.aa(), .{ .arithmetic = .{
            .op = op,
            .left = try self.checkExpr(left),
            .right = try self.checkExpr(right),
        } });
        return @enumFromInt(idx);
    }

    pub fn exprClamp(self: *AnalyticsBuilder, input: ExprId, min: f64, max: f64) !ExprId {
        const idx = std.math.cast(u32, self.expressions.items.len) orelse return error.InputTooLarge;
        try self.expressions.append(self.aa(), .{ .clamp = .{ .input = try self.checkExpr(input), .min = min, .max = max } });
        return @enumFromInt(idx);
    }

    pub fn exprDecay(self: *AnalyticsBuilder, kind: DecayKind, input: ExprId, origin: f64, scale: f64, offset: f64, decay: f64) !ExprId {
        const idx = std.math.cast(u32, self.expressions.items.len) orelse return error.InputTooLarge;
        try self.expressions.append(self.aa(), .{ .decay = .{
            .kind = kind,
            .input = try self.checkExpr(input),
            .origin = origin,
            .scale = scale,
            .offset = offset,
            .decay = decay,
        } });
        return @enumFromInt(idx);
    }

    pub fn exprConditional(self: *AnalyticsBuilder, left: ExprId, op: CompareOp, right: ExprId, then_expr: ExprId, else_expr: ExprId) !ExprId {
        const idx = std.math.cast(u32, self.expressions.items.len) orelse return error.InputTooLarge;
        try self.expressions.append(self.aa(), .{ .conditional = .{
            .left = try self.checkExpr(left),
            .op = op,
            .right = try self.checkExpr(right),
            .then_expr = try self.checkExpr(then_expr),
            .else_expr = try self.checkExpr(else_expr),
        } });
        return @enumFromInt(idx);
    }

    pub fn scoreBase(self: *AnalyticsBuilder) !ScoreExprId {
        const idx = std.math.cast(u32, self.score_expressions.items.len) orelse return error.InputTooLarge;
        try self.score_expressions.append(self.aa(), .base_score);
        return @enumFromInt(idx);
    }

    pub fn scoreValue(self: *AnalyticsBuilder, vref: ValueRef) !ScoreExprId {
        const binding = try self.checkRef(vref);
        const idx = std.math.cast(u32, self.score_expressions.items.len) orelse return error.InputTooLarge;
        try self.score_expressions.append(self.aa(), .{ .value = binding });
        return @enumFromInt(idx);
    }

    pub fn scoreConstant(self: *AnalyticsBuilder, kind: search_values.Kind, value: ?search_values.Scalar) !ScoreExprId {
        const cloned: ?search_values.Scalar = if (value) |s| try s.clone(self.aa()) else null;
        const idx = std.math.cast(u32, self.score_expressions.items.len) orelse return error.InputTooLarge;
        try self.score_expressions.append(self.aa(), .{ .constant = .{ .kind = kind, .value = cloned } });
        return @enumFromInt(idx);
    }

    pub fn scoreUnary(self: *AnalyticsBuilder, op: UnaryOp, input: ScoreExprId) !ScoreExprId {
        const idx = std.math.cast(u32, self.score_expressions.items.len) orelse return error.InputTooLarge;
        try self.score_expressions.append(self.aa(), .{ .unary = .{ .op = op, .input = try self.checkScoreExpr(input) } });
        return @enumFromInt(idx);
    }

    pub fn scoreArith(self: *AnalyticsBuilder, op: ArithOp, left: ScoreExprId, right: ScoreExprId) !ScoreExprId {
        const idx = std.math.cast(u32, self.score_expressions.items.len) orelse return error.InputTooLarge;
        try self.score_expressions.append(self.aa(), .{ .arithmetic = .{
            .op = op,
            .left = try self.checkScoreExpr(left),
            .right = try self.checkScoreExpr(right),
        } });
        return @enumFromInt(idx);
    }

    pub fn scoreClamp(self: *AnalyticsBuilder, input: ScoreExprId, min: f64, max: f64) !ScoreExprId {
        const idx = std.math.cast(u32, self.score_expressions.items.len) orelse return error.InputTooLarge;
        try self.score_expressions.append(self.aa(), .{ .clamp = .{ .input = try self.checkScoreExpr(input), .min = min, .max = max } });
        return @enumFromInt(idx);
    }

    pub fn scoreDecay(self: *AnalyticsBuilder, kind: DecayKind, input: ScoreExprId, origin: f64, scale: f64, offset: f64, decay: f64) !ScoreExprId {
        const idx = std.math.cast(u32, self.score_expressions.items.len) orelse return error.InputTooLarge;
        try self.score_expressions.append(self.aa(), .{ .decay = .{
            .kind = kind,
            .input = try self.checkScoreExpr(input),
            .origin = origin,
            .scale = scale,
            .offset = offset,
            .decay = decay,
        } });
        return @enumFromInt(idx);
    }

    pub fn scoreConditional(self: *AnalyticsBuilder, left: ScoreExprId, op: CompareOp, right: ScoreExprId, then_expr: ScoreExprId, else_expr: ScoreExprId) !ScoreExprId {
        const idx = std.math.cast(u32, self.score_expressions.items.len) orelse return error.InputTooLarge;
        try self.score_expressions.append(self.aa(), .{ .conditional = .{
            .left = try self.checkScoreExpr(left),
            .op = op,
            .right = try self.checkScoreExpr(right),
            .then_expr = try self.checkScoreExpr(then_expr),
            .else_expr = try self.checkScoreExpr(else_expr),
        } });
        return @enumFromInt(idx);
    }

    pub fn setScoreResult(self: *AnalyticsBuilder, result: ScoreExprId) !void {
        _ = try self.checkScoreExpr(result);
        self.score_result = result;
    }

    /// Append an existence predicate. When multiple predicates are added, the
    /// final predicate in the table is evaluated as the root filter; combine
    /// independent filters with `predAnd` / `predOr`.
    pub fn predExists(self: *AnalyticsBuilder, vref: ValueRef) !PredId {
        const binding = try self.checkRef(vref);
        const idx = std.math.cast(u32, self.predicates.items.len) orelse return error.InputTooLarge;
        try self.predicates.append(self.aa(), .{ .exists = binding });
        return @enumFromInt(idx);
    }

    pub fn predCompare(self: *AnalyticsBuilder, left: ValueRef, op: CompareOp, right: search_values.Scalar) !PredId {
        const binding = try self.checkRef(left);
        const cloned = try right.clone(self.aa());
        const idx = std.math.cast(u32, self.predicates.items.len) orelse return error.InputTooLarge;
        try self.predicates.append(self.aa(), .{ .compare = .{ .left = binding, .right = cloned, .op = op } });
        return @enumFromInt(idx);
    }

    pub fn predNot(self: *AnalyticsBuilder, input: PredId) !PredId {
        const idx = std.math.cast(u32, self.predicates.items.len) orelse return error.InputTooLarge;
        try self.predicates.append(self.aa(), .{ .not = try self.checkPred(input) });
        return @enumFromInt(idx);
    }

    pub fn predAnd(self: *AnalyticsBuilder, left: PredId, right: PredId) !PredId {
        const idx = std.math.cast(u32, self.predicates.items.len) orelse return error.InputTooLarge;
        try self.predicates.append(self.aa(), .{ .conjunction = .{
            .left = try self.checkPred(left),
            .right = try self.checkPred(right),
        } });
        return @enumFromInt(idx);
    }

    pub fn predOr(self: *AnalyticsBuilder, left: PredId, right: PredId) !PredId {
        const idx = std.math.cast(u32, self.predicates.items.len) orelse return error.InputTooLarge;
        try self.predicates.append(self.aa(), .{ .disjunction = .{
            .left = try self.checkPred(left),
            .right = try self.checkPred(right),
        } });
        return @enumFromInt(idx);
    }

    pub fn orderByScore(self: *AnalyticsBuilder, desc: bool) !void {
        try self.order.append(self.aa(), .{ .key = .score, .desc = desc });
    }

    pub fn orderByValue(self: *AnalyticsBuilder, vref: ValueRef, desc: bool, missing_first: bool) !void {
        const binding = try self.checkRef(vref);
        try self.order.append(self.aa(), .{ .key = .{ .value = binding }, .desc = desc, .missing_first = missing_first });
    }

    pub fn project(self: *AnalyticsBuilder, vref: ValueRef) !ProjectionId {
        const binding = try self.checkRef(vref);
        const idx = std.math.cast(u32, self.projection.items.len) orelse return error.InputTooLarge;
        try self.projection.append(self.aa(), binding);
        return @enumFromInt(idx);
    }

    pub fn aggregate(self: *AnalyticsBuilder, kind: AggregateKind, vref: ValueRef, population: AggregatePopulation) !void {
        const binding = try self.checkRef(vref);
        try self.aggregates.append(self.aa(), .{ .kind = kind, .binding = binding, .population = population });
    }

    pub fn histogram(self: *AnalyticsBuilder, vref: ValueRef, interval: f64, offset: f64, population: AggregatePopulation) !void {
        const binding = try self.checkRef(vref);
        try self.aggregates.append(self.aa(), .{ .kind = .histogram, .binding = binding, .population = population, .interval = interval, .offset = offset });
    }

    pub fn dateHistogram(self: *AnalyticsBuilder, vref: ValueRef, interval: f64, offset: f64, population: AggregatePopulation) !void {
        const binding = try self.checkRef(vref);
        try self.aggregates.append(self.aa(), .{ .kind = .date_histogram, .binding = binding, .population = population, .interval = interval, .offset = offset });
    }

    pub fn cardinality(self: *AnalyticsBuilder, vref: ValueRef, precision: u8, population: AggregatePopulation) !void {
        const binding = try self.checkRef(vref);
        try self.aggregates.append(self.aa(), .{ .kind = .cardinality, .binding = binding, .population = population, .precision = precision });
    }

    pub fn collapse(self: *AnalyticsBuilder, vref: ValueRef, inner_hits: u32) !void {
        const binding = try self.checkRef(vref);
        self.collapse_val = .{ .binding = binding, .inner_hits = inner_hits };
    }

    pub fn suggest(self: *AnalyticsBuilder, spec: search_values.Suggest) !void {
        try self.suggests.append(self.aa(), try search_values.copy(search_values.Suggest, self.aa(), spec));
    }

    /// Build a validated `AnalyticsPlan`. Returned slices borrow the builder
    /// arena until further builder mutation or `deinit()`.
    pub fn build(self: *const AnalyticsBuilder) !search_values.Plan {
        const scoring: ?search_values.Scoring = if (self.score_expressions.items.len != 0) .{
            .expressions = self.score_expressions.items,
            .result = if (self.score_result) |r| try self.checkScoreExpr(r) else @intCast(self.score_expressions.items.len - 1),
        } else null;
        const plan = search_values.Plan{
            .scoring = scoring,
            .fields = self.fields.items,
            .expressions = self.expressions.items,
            .predicates = self.predicates.items,
            .order = self.order.items,
            .projection = self.projection.items,
            .aggregates = self.aggregates.items,
            .collapse = self.collapse_val,
            .suggests = self.suggests.items,
        };
        try plan.validate();
        return plan;
    }
};

/// Handle-based multi-hop relation DAG builder (`wire.types.search_relations.Plan`).
pub const RelationBuilder = struct {
    arena: std.heap.ArenaAllocator,
    stages: std.ArrayList(search_relations.Stage) = .empty,
    conditions: std.ArrayList(search_relations.Condition) = .empty,
    slots: std.ArrayList(search_relations.Slot) = .empty,
    root: ?CondId = null,

    pub const StageSpec = struct {
        parent: ?StageId = null,
        field: []const u8,
        direction: search_relations.Direction = .outgoing,
        target_kind: []const u8,
        query: ?search_query.Plan = null,
        values: search_values.Plan = .{},
    };

    pub const SlotPopulation = @FieldType(search_relations.Slot, "population");

    pub const SlotSpec = struct {
        stage: StageId,
        projection: ?ProjectionId = null,
        kind: search_values.Kind,
        reducer: search_relations.Reducer,
        population: SlotPopulation = .targets,
        where: ?CondId = null,
    };

    pub fn init(allocator: A) RelationBuilder {
        return .{ .arena = std.heap.ArenaAllocator.init(allocator) };
    }

    pub fn deinit(self: *RelationBuilder) void {
        self.arena.deinit();
        self.* = undefined;
    }

    fn aa(self: *RelationBuilder) A {
        return self.arena.allocator();
    }

    fn checkStage(self: *const RelationBuilder, id: StageId) !u32 {
        const raw = @intFromEnum(id);
        if (raw >= self.stages.items.len) return error.InvalidRelationPlan;
        return raw;
    }

    fn checkCond(self: *const RelationBuilder, id: CondId) !u32 {
        const raw = @intFromEnum(id);
        if (raw >= self.conditions.items.len) return error.InvalidRelationPlan;
        return raw;
    }

    pub fn addStage(self: *RelationBuilder, spec: StageSpec) !StageId {
        const parent_idx: ?u32 = if (spec.parent) |p| try self.checkStage(p) else null;
        const idx = std.math.cast(u32, self.stages.items.len) orelse return error.InputTooLarge;
        const cloned_query: ?search_query.Plan = if (spec.query) |q| try search_values.copy(search_query.Plan, self.aa(), q) else null;
        const cloned_values = try search_values.copy(search_values.Plan, self.aa(), spec.values);
        try self.stages.append(self.aa(), .{
            .input = parent_idx,
            .field = try self.aa().dupe(u8, spec.field),
            .direction = spec.direction,
            .target_kind = try self.aa().dupe(u8, spec.target_kind),
            .query = cloned_query,
            .values = cloned_values,
        });
        return @enumFromInt(idx);
    }

    pub fn outgoing(self: *RelationBuilder, parent: ?StageId, field: []const u8, target_kind: []const u8, query: ?search_query.Plan, values: search_values.Plan) !StageId {
        return self.addStage(.{
            .parent = parent,
            .field = field,
            .direction = .outgoing,
            .target_kind = target_kind,
            .query = query,
            .values = values,
        });
    }

    pub fn incoming(self: *RelationBuilder, parent: ?StageId, field: []const u8, target_kind: []const u8, query: ?search_query.Plan, values: search_values.Plan) !StageId {
        return self.addStage(.{
            .parent = parent,
            .field = field,
            .direction = .incoming,
            .target_kind = target_kind,
            .query = query,
            .values = values,
        });
    }

    pub fn condAll(self: *RelationBuilder) !CondId {
        const idx = std.math.cast(u32, self.conditions.items.len) orelse return error.InputTooLarge;
        try self.conditions.append(self.aa(), .all);
        return @enumFromInt(idx);
    }

    pub fn condExists(self: *RelationBuilder, stage: StageId, where: ?CondId) !CondId {
        const s_idx = try self.checkStage(stage);
        const w_idx: ?u32 = if (where) |w| try self.checkCond(w) else null;
        const idx = std.math.cast(u32, self.conditions.items.len) orelse return error.InputTooLarge;
        try self.conditions.append(self.aa(), .{ .exists = .{ .stage = s_idx, .where = w_idx } });
        return @enumFromInt(idx);
    }

    pub fn condAnd(self: *RelationBuilder, left: CondId, right: CondId) !CondId {
        const idx = std.math.cast(u32, self.conditions.items.len) orelse return error.InputTooLarge;
        try self.conditions.append(self.aa(), .{ .conjunction = .{
            .left = try self.checkCond(left),
            .right = try self.checkCond(right),
        } });
        return @enumFromInt(idx);
    }

    pub fn condOr(self: *RelationBuilder, left: CondId, right: CondId) !CondId {
        const idx = std.math.cast(u32, self.conditions.items.len) orelse return error.InputTooLarge;
        try self.conditions.append(self.aa(), .{ .disjunction = .{
            .left = try self.checkCond(left),
            .right = try self.checkCond(right),
        } });
        return @enumFromInt(idx);
    }

    pub fn condNot(self: *RelationBuilder, input: CondId) !CondId {
        const idx = std.math.cast(u32, self.conditions.items.len) orelse return error.InputTooLarge;
        try self.conditions.append(self.aa(), .{ .not = try self.checkCond(input) });
        return @enumFromInt(idx);
    }

    pub fn setRoot(self: *RelationBuilder, root: CondId) !void {
        _ = try self.checkCond(root);
        self.root = root;
    }

    pub fn addSlot(self: *RelationBuilder, spec: SlotSpec) !SlotId {
        const s_idx = try self.checkStage(spec.stage);
        const w_idx: ?u32 = if (spec.where) |w| try self.checkCond(w) else null;
        const proj_idx: u32 = switch (spec.reducer) {
            .count_targets => blk: {
                if (spec.projection != null) return error.InvalidRelationPlan;
                break :blk 0;
            },
            else => blk: {
                const p = spec.projection orelse return error.InvalidRelationPlan;
                const raw = @intFromEnum(p);
                if (raw >= self.stages.items[s_idx].values.projection.len) {
                    return error.InvalidRelationPlan;
                }
                break :blk raw;
            },
        };
        const idx = std.math.cast(u32, self.slots.items.len) orelse return error.InputTooLarge;
        try self.slots.append(self.aa(), .{
            .stage = s_idx,
            .projection = proj_idx,
            .kind = spec.kind,
            .reducer = spec.reducer,
            .population = spec.population,
            .where = w_idx,
        });
        return @enumFromInt(idx);
    }

    /// Build a validated `RelationPlan`. Returned slices borrow the builder
    /// arena until further builder mutation or `deinit()`.
    pub fn build(self: *const RelationBuilder) !search_relations.Plan {
        const root_idx: ?u32 = if (self.root) |r| try self.checkCond(r) else null;
        const plan = search_relations.Plan{
            .stages = self.stages.items,
            .conditions = self.conditions.items,
            .root = root_idx,
            .slots = self.slots.items,
        };
        try plan.validate(self.arena.child_allocator);
        return plan;
    }
};

/// Candidate-window hybrid retrieval, fusion (RRF / DBSF), and model rerank builder
/// (`wire.types.CandidateWindow`).
pub const WindowBuilder = struct {
    owned_arena: ?std.heap.ArenaAllocator,
    target_allocator: A,
    copy_inputs: bool = true,
    branches: std.ArrayList(search_window.Branch) = .empty,
    rerank: std.ArrayList(search_models.Stage) = .empty,
    fusion: search_window.Fusion = .{ .rrf = 60.0 },
    size: u32 = 100,

    pub fn init(allocator: A) WindowBuilder {
        return .{
            .owned_arena = std.heap.ArenaAllocator.init(allocator),
            .target_allocator = allocator,
            .copy_inputs = true,
        };
    }

    /// Allocates directly into caller-owned arena `arena_alloc` without re-cloning
    /// already-arena-owned branch plans, vectors, or rerank stages.
    pub fn initInArena(arena_alloc: A) WindowBuilder {
        return .{
            .owned_arena = null,
            .target_allocator = arena_alloc,
            .copy_inputs = false,
        };
    }

    pub fn deinit(self: *WindowBuilder) void {
        if (self.owned_arena) |*a| a.deinit();
        self.* = undefined;
    }

    fn aa(self: *WindowBuilder) A {
        return if (self.owned_arena) |*a| a.allocator() else self.target_allocator;
    }

    pub fn addLexicalBranch(self: *WindowBuilder, plan: search_query.Plan, size: u32, weight: f32) !void {
        const stored = if (self.copy_inputs) try search_values.copy(search_query.Plan, self.aa(), plan) else plan;
        try self.branches.append(self.aa(), .{
            .source = .{ .lexical = stored },
            .size = size,
            .weight = weight,
        });
    }

    pub fn addVectorBranch(self: *WindowBuilder, vec: search_vector.Exact, size: u32, weight: f32, navigation: search_window.Navigation) !void {
        const stored = if (self.copy_inputs) try search_values.copy(search_vector.Exact, self.aa(), vec) else vec;
        try self.branches.append(self.aa(), .{
            .source = .{ .vector = stored },
            .size = size,
            .weight = weight,
            .navigation = navigation,
        });
    }

    pub fn addDenseAnnBranch(self: *WindowBuilder, field_name: []const u8, vector: []const f32, size: u32, weight: f32, navigation: search_window.Navigation) !void {
        return self.addVectorBranch(.{
            .field = field_name,
            .scoring = .{ .nearest = .{ .dense = vector } },
        }, size, weight, navigation);
    }

    pub fn addRerank(self: *WindowBuilder, stage: search_models.Stage) !void {
        const stored = if (self.copy_inputs) try search_values.copy(search_models.Stage, self.aa(), stage) else stage;
        try self.rerank.append(self.aa(), stored);
    }

    pub fn setRrf(self: *WindowBuilder, k: f32) void {
        self.fusion = .{ .rrf = k };
    }

    pub fn setDbsf(self: *WindowBuilder) void {
        self.fusion = .dbsf;
    }

    pub fn setPassthrough(self: *WindowBuilder) void {
        self.fusion = .none;
    }

    pub fn setFusion(self: *WindowBuilder, fusion: search_window.Fusion) void {
        self.fusion = fusion;
    }

    pub fn setSize(self: *WindowBuilder, size: u32) void {
        self.size = size;
    }

    /// Build a validated `CandidateWindow`. Returned slices borrow the builder
    /// arena until further builder mutation or `deinit()`.
    pub fn build(self: *const WindowBuilder) !search_window.Plan {
        const plan = search_window.Plan{
            .rerank = self.rerank.items,
            .branches = self.branches.items,
            .fusion = self.fusion,
            .size = self.size,
        };
        try plan.validate();
        return plan;
    }
};

/// Top-level fluent search request builder (`wire.types.Search` -> `*Request`).
pub const SearchBuilder = struct {
    arena: std.heap.ArenaAllocator,
    kinds: std.ArrayList([]const u8) = .empty,
    has_kinds: bool = false,
    query: wire.types.Query = .match_all,
    relations: search_relations.Plan = .{},
    analytics: search_values.Plan = .{},
    vector: ?search_vector.Exact = null,
    window: ?search_window.Plan = null,
    mode: wire.types.Mode = .nrt,
    limit: u64 = 10,
    page: ?wire.types.PageOptions = null,
    source: ?wire.types.SourceFilter = null,
    highlight: ?wire.types.HighlightPlan = null,
    explain: bool = false,
    exact_count: bool = true,
    min_score: ?f32 = null,
    offset: u32 = 0,
    include: []const wire.types.search_include.Spec = &.{},
    agg_tree: []const wire.types.search_agg_tree.Request = &.{},
    inner_hits: []const wire.types.search_nested_hits.Spec = &.{},
    retrieve_ext: wire.types.search_retrieve_ext.Plan = .{},
    select_names: []const []const u8 = &.{},
    agg_names: []const []const u8 = &.{},

    pub fn init(allocator: A) SearchBuilder {
        return .{ .arena = std.heap.ArenaAllocator.init(allocator) };
    }

    pub fn deinit(self: *SearchBuilder) void {
        self.arena.deinit();
        self.* = undefined;
    }

    fn aa(self: *SearchBuilder) A {
        return self.arena.allocator();
    }

    pub fn addKind(self: *SearchBuilder, kind: []const u8) !void {
        const duped = try self.aa().dupe(u8, kind);
        try self.kinds.append(self.aa(), duped);
        self.has_kinds = true;
    }

    pub fn setKinds(self: *SearchBuilder, kinds: []const []const u8) !void {
        var next: std.ArrayList([]const u8) = .empty;
        try next.ensureTotalCapacity(self.aa(), kinds.len);
        for (kinds) |k| next.appendAssumeCapacity(try self.aa().dupe(u8, k));
        self.kinds = next;
        self.has_kinds = true;
    }

    pub fn clearKinds(self: *SearchBuilder) void {
        self.kinds.clearRetainingCapacity();
        self.has_kinds = false;
    }

    pub fn setMatchAll(self: *SearchBuilder) void {
        self.query = .match_all;
    }

    pub fn setTerm(self: *SearchBuilder, field_name: []const u8, value: []const u8) !void {
        self.query = .{ .term = .{
            .field = try self.aa().dupe(u8, field_name),
            .value = try self.aa().dupe(u8, value),
        } };
    }

    pub fn setQueryPlan(self: *SearchBuilder, plan: search_query.Plan) !void {
        self.query = .{ .plan = try search_values.copy(search_query.Plan, self.aa(), plan) };
    }

    pub fn setQuery(self: *SearchBuilder, q: wire.types.Query) !void {
        self.query = switch (q) {
            .match_all => .match_all,
            .term => |t| .{ .term = .{
                .field = try self.aa().dupe(u8, t.field),
                .value = try self.aa().dupe(u8, t.value),
            } },
            .plan => |p| .{ .plan = try search_values.copy(search_query.Plan, self.aa(), p) },
        };
    }

    pub fn setRelations(self: *SearchBuilder, plan: search_relations.Plan) !void {
        self.relations = try search_values.copy(search_relations.Plan, self.aa(), plan);
    }

    pub fn setAnalytics(self: *SearchBuilder, plan: search_values.Plan) !void {
        self.analytics = try search_values.copy(search_values.Plan, self.aa(), plan);
    }

    pub fn setVector(self: *SearchBuilder, vec: search_vector.Exact) !void {
        self.vector = try search_values.copy(search_vector.Exact, self.aa(), vec);
    }

    pub fn clearVector(self: *SearchBuilder) void {
        self.vector = null;
    }

    pub fn setWindow(self: *SearchBuilder, win: search_window.Plan) !void {
        self.window = try search_values.copy(search_window.Plan, self.aa(), win);
    }

    pub fn clearWindow(self: *SearchBuilder) void {
        self.window = null;
    }

    pub fn setMode(self: *SearchBuilder, mode: wire.types.Mode) void {
        self.mode = mode;
    }

    pub fn setLimit(self: *SearchBuilder, limit: u64) void {
        self.limit = limit;
    }

    pub fn setPage(self: *SearchBuilder, lifetime_ns: u64) void {
        self.page = .{ .lifetime_ns = lifetime_ns };
    }

    pub fn clearPage(self: *SearchBuilder) void {
        self.page = null;
    }

    pub fn setSource(self: *SearchBuilder, filter: wire.types.SourceFilter) !void {
        self.source = try search_values.copy(wire.types.SourceFilter, self.aa(), filter);
    }

    pub fn setSourceAll(self: *SearchBuilder) void {
        self.source = .{ .enabled = true };
    }

    pub fn clearSource(self: *SearchBuilder) void {
        self.source = null;
    }

    pub fn setHighlight(self: *SearchBuilder, plan: wire.types.HighlightPlan) !void {
        self.highlight = try search_values.copy(wire.types.HighlightPlan, self.aa(), plan);
    }

    pub fn clearHighlight(self: *SearchBuilder) void {
        self.highlight = null;
    }

    pub fn setExplain(self: *SearchBuilder, enabled: bool) void {
        self.explain = enabled;
    }

    pub fn setExactCount(self: *SearchBuilder, enabled: bool) void {
        self.exact_count = enabled;
    }

    pub fn setMinScore(self: *SearchBuilder, min_score: ?f32) void {
        self.min_score = min_score;
    }

    pub fn setOffset(self: *SearchBuilder, offset: u32) void {
        self.offset = offset;
    }

    pub fn setInclude(self: *SearchBuilder, specs: []const wire.types.search_include.Spec) !void {
        self.include = try wire.types.search_include.copySpecs(self.aa(), specs);
    }

    pub fn setAggTree(self: *SearchBuilder, reqs: []const wire.types.search_agg_tree.Request) !void {
        self.agg_tree = try wire.types.search_agg_tree.cloneRequests(self.aa(), reqs);
    }

    pub fn setInnerHits(self: *SearchBuilder, specs: []const wire.types.search_nested_hits.Spec) !void {
        self.inner_hits = try wire.types.search_nested_hits.cloneSpecs(self.aa(), specs);
    }

    pub fn setRetrieveExt(self: *SearchBuilder, ext: wire.types.search_retrieve_ext.Plan) !void {
        self.retrieve_ext = try wire.types.search_retrieve_ext.clone(self.aa(), ext);
    }

    pub fn setSelectNames(self: *SearchBuilder, names: []const []const u8) !void {
        const out = try self.aa().alloc([]const u8, names.len);
        for (names, out) |nm, *dst| dst.* = try self.aa().dupe(u8, nm);
        self.select_names = out;
    }

    pub fn setAggNames(self: *SearchBuilder, names: []const []const u8) !void {
        const out = try self.aa().alloc([]const u8, names.len);
        for (names, out) |nm, *dst| dst.* = try self.aa().dupe(u8, nm);
        self.agg_names = out;
    }

    /// Build a validated `wire.types.Search`. Returned slices borrow the builder
    /// arena until further builder mutation or `deinit()`.
    pub fn build(self: *const SearchBuilder) !wire.types.Search {
        const s = wire.types.Search{
            .window = self.window,
            .page = self.page,
            .relations = self.relations,
            .vector = self.vector,
            .analytics = self.analytics,
            .kinds = if (self.has_kinds) self.kinds.items else null,
            .query = self.query,
            .mode = self.mode,
            .limit = self.limit,
            .source = self.source,
            .highlight = self.highlight,
            .explain = self.explain,
            .exact_count = self.exact_count,
            .min_score = self.min_score,
            .offset = self.offset,
            .include = self.include,
            .agg_tree = self.agg_tree,
            .inner_hits = self.inner_hits,
            .retrieve_ext = self.retrieve_ext,
            .select_names = self.select_names,
            .agg_names = self.agg_names,
        };
        try s.validate(self.arena.child_allocator);
        return s;
    }

    /// Encode into an owned immutable `*sdk.Request` (builder may be `deinit()`ed immediately).
    pub fn buildRequest(self: *const SearchBuilder, environment: *envs.Environment, input_limit: usize) !*requests.Request {
        const s = try self.build();
        return requests.Request.search(environment, s, input_limit);
    }

    /// Encode using `client.environment()` and `client.defaultInputLimit()`.
    pub fn buildForClient(self: *const SearchBuilder, client: *clients.Client) !*requests.Request {
        return self.buildRequest(client.environment(), client.defaultInputLimit());
    }
};

/// Ergonomic fluent builder for atomic `PUT` / `PATCH` / `DELETE` mutation requests.
///
/// Unlike the arena-backed query builders, `MutationBuilder` is a lightweight stack
/// value that borrows `kind`, `key`, and `identity` slices until `buildRequest` /
/// `buildFromJson` / `buildForClient` / `buildJsonForClient` encodes them into an
/// owned immutable `*Request`.
pub const MutationBuilder = struct {
    header: wire.types.MutationHeader,
    identity: []const u8,

    pub fn put(domain: [16]u8, kind: []const u8, key: []const u8, identity: []const u8) MutationBuilder {
        return .{
            .header = .{ .domain = domain, .operation = .put, .key = .{ .kind = kind, .key = key } },
            .identity = identity,
        };
    }

    pub fn patch(domain: [16]u8, kind: []const u8, key: []const u8, identity: []const u8) MutationBuilder {
        return .{
            .header = .{ .domain = domain, .operation = .patch, .key = .{ .kind = kind, .key = key } },
            .identity = identity,
        };
    }

    pub fn delete(domain: [16]u8, kind: []const u8, key: []const u8, identity: []const u8) MutationBuilder {
        return .{
            .header = .{ .domain = domain, .operation = .delete, .key = .{ .kind = kind, .key = key } },
            .identity = identity,
        };
    }

    pub fn withExistence(self: MutationBuilder, existence: wire.types.Existence) MutationBuilder {
        var next = self;
        next.header.existence = existence;
        return next;
    }

    pub fn withIncarnation(self: MutationBuilder, incarnation: [32]u8) MutationBuilder {
        var next = self;
        next.header.incarnation = incarnation;
        return next;
    }

    pub fn withRevision(self: MutationBuilder, revision: [32]u8) MutationBuilder {
        var next = self;
        next.header.revision = revision;
        return next;
    }

    pub fn withSchemaConstraint(self: MutationBuilder, schema_constraint: [32]u8) MutationBuilder {
        var next = self;
        next.header.schema_constraint = schema_constraint;
        return next;
    }

    pub fn buildRequest(
        self: MutationBuilder,
        environment: *envs.Environment,
        body: ?*const wire.values.Value,
        input_limit: usize,
        limits: wire.values.Limits,
    ) !*requests.Request {
        return requests.Request.mutation(environment, self.header, self.identity, body, input_limit, limits);
    }

    pub fn buildFromJson(
        self: MutationBuilder,
        environment: *envs.Environment,
        json_body: ?[]const u8,
        input_limit: usize,
        limits: wire.values.Limits,
    ) !*requests.Request {
        if (self.identity.len == 0) return error.MissingRequestIdentity;
        var probe = wire.bytes.Writer{};
        try wire.methods.writeMutationPrefix(&probe, self.header, if (json_body != null) 0 else null);
        if (json_body) |raw| {
            var doc = try wire.json.Document.parse(environment.allocator, raw, limits);
            defer doc.deinit();
            return requests.Request.mutation(environment, self.header, self.identity, &doc.value, input_limit, limits);
        }
        return requests.Request.mutation(environment, self.header, self.identity, null, input_limit, limits);
    }

    pub fn buildForClient(self: MutationBuilder, client: *clients.Client, body: ?*const wire.values.Value) !*requests.Request {
        return self.buildRequest(client.environment(), body, client.defaultInputLimit(), client.defaultValueLimits());
    }

    pub fn buildJsonForClient(self: MutationBuilder, client: *clients.Client, json_body: ?[]const u8) !*requests.Request {
        return self.buildFromJson(client.environment(), json_body, client.defaultInputLimit(), client.defaultValueLimits());
    }
};
