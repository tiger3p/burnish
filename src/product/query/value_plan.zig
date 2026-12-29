//! Resolves public field names and expression references to the existing typed
//! Core frame. Query-local missing fields are typed nulls, not fake native IDs.
const std = @import("std");
const raw = @import("../../protocol/search/values.zig");
const core = @import("wimble_kernel").query.frame.model;
const Schema = @import("../source/schema.zig").Schema;
const A = std.mem.Allocator;
pub fn scalar(value: raw.Scalar) core.Scalar {
    return switch (value) {
        inline else => |v, tag| @unionInit(core.Scalar, @tagName(tag), v),
    };
}
pub fn external(value: core.Scalar) raw.Scalar {
    return switch (value) {
        inline else => |v, tag| @unionInit(raw.Scalar, @tagName(tag), v),
    };
}
pub fn kind(value: raw.Kind) core.values.Kind {
    return switch (value) {
        .auto => .string, // Fallback for missing `.auto` field (binds typed null).
        inline else => |v| @field(core.values.Kind, @tagName(v)),
    };
}
pub fn rawKindFromCore(k: core.values.Kind) raw.Kind {
    return switch (k) {
        inline else => |v| @field(raw.Kind, @tagName(v)),
    };
}
/// Resolve any `.auto` field kinds in `plan` against `schema` into concrete wire kinds
/// (and coerce scalar compare literals if needed). Multi-kind callers can pass a slice
/// of schemas via `resolveAutoKindsAcrossSchemas`.
pub fn resolveAutoKinds(a: A, schemas: []const *const Schema, plan: raw.Plan) !raw.Plan {
    var has_auto = false;
    for (plan.fields) |f| if (f.kind == .auto) {
        has_auto = true;
        break;
    };
    if (!has_auto) return plan;

    const binding_mod = @import("wimble_kernel").query.prepare.value_binding;
    const fields = try a.alloc(raw.Field, plan.fields.len);
    for (plan.fields, fields) |f, *dst| {
        dst.* = f;
        if (f.kind != .auto) continue;
        var resolved: ?raw.Kind = null;
        for (schemas) |sch| {
            const ns = sch.native.borrow();
            const id = ns.fieldByName(f.name) orelse continue;
            if (id >= sch.user_fields) return error.UnknownField;
            const json: ?binding_mod.JsonBinding = if (f.json) |v| .{ .path = v.path, .type = switch (v.type) {
                inline else => |t| @field(binding_mod.JsonBinding.Type, @tagName(t)),
            } } else null;
            const spatial: ?binding_mod.SpatialBinding = if (f.spatial) |v| switch (v) {
                .axis => |n| .{ .axis = n },
                .distance => |x| .{ .distance = .{ .lat = x.lat, .lon = x.lon } },
                .ip => .ip,
                .tuple => .tuple,
                .geotile => |n| .{ .geotile = n },
            } else null;
            const def = try binding_mod.field(ns, id, json, spatial);
            const actual = try core.Type.fromField(def);
            const rk = rawKindFromCore(actual.kind);
            if (resolved) |prev| {
                if (prev != rk) return error.FieldTypeMismatch;
            } else {
                resolved = rk;
            }
        }
        dst.kind = resolved orelse .string;
    }
    var out = plan;
    out.fields = fields;
    return out;
}
pub const Prepared = struct {
    score: ?core.Binding = null,
    expressions: []const core.Expression,
    predicates: []const core.Predicate,
    order: []const core.OrderTerm,
    projection: []const core.Binding,
    aggregates: []const core.ValueAggregate,
    collapse: ?core.Collapse = null,
};
const Resolver = struct {
    fields: []const core.Binding,
    offset: u32,
    fn bind(self: Resolver, value: raw.Binding) core.Binding {
        return switch (value) {
            .field => |n| self.fields[n],
            .computed => |n| .{ .value = .{ .computed = self.offset + n } },
            .slot => |n| .{ .value = .{ .local = n } },
        };
    }
};
pub fn prepare(a: A, schema: *const Schema, plan: raw.Plan) !Prepared {
    try plan.validate();
    const fields = try a.alloc(core.Binding, plan.fields.len);
    var expressions: std.ArrayList(core.Expression) = .empty;
    for (plan.fields, fields) |field, *bound| {
        if (schema.native.borrow().fieldByName(field.name)) |id| {
            if (id >= schema.user_fields) return error.UnknownField;
            const binding = @import("wimble_kernel").query.prepare.value_binding;
            const json: ?binding.JsonBinding = if (field.json) |v| .{ .path = v.path, .type = switch (v.type) {
                inline else => |t| @field(binding.JsonBinding.Type, @tagName(t)),
            } } else null;
            const spatial: ?binding.SpatialBinding = if (field.spatial) |v| switch (v) {
                .axis => |n| .{ .axis = n },
                .distance => |x| .{ .distance = .{ .lat = x.lat, .lon = x.lon } },
                .ip => .ip,
                .tuple => .tuple,
                .geotile => |n| .{ .geotile = n },
            } else null;
            const def = try binding.field(schema.native.borrow(), id, json, spatial);
            const actual = try core.Type.fromField(def);
            if (field.kind != .auto and actual.kind != kind(field.kind)) return error.FieldTypeMismatch;
            bound.* = .{ .value = .{ .native = .{ .field = id, .json = json, .spatial = spatial } }, .selector = if (field.selector) |v| switch (v) {
                inline else => |s| @field(@import("wimble_kernel").values.selection.Selector, @tagName(s)),
            } else null };
        } else {
            bound.* = .{ .value = .{ .computed = std.math.cast(u32, expressions.items.len) orelse return error.QueryTooComplex } };
            try expressions.append(a, .{ .constant = .{ .type = .{ .kind = kind(field.kind) }, .value = null } });
        }
    }
    const resolver = Resolver{ .fields = fields, .offset = std.math.cast(u32, expressions.items.len) orelse return error.QueryTooComplex };
    _ = std.math.add(u32, resolver.offset, std.math.cast(u32, plan.expressions.len) orelse return error.QueryTooComplex) catch return error.QueryTooComplex;
    for (plan.expressions) |expression| {
        if (expression == .constant) if (expression.constant.value) |value| try core.values.validate(.{ .kind = kind(expression.constant.kind) }, scalar(value));
        try expressions.append(a, switch (expression) {
            .value => |v| .{ .value = resolver.bind(v) },
            .constant => |v| .{ .constant = .{ .type = .{ .kind = kind(v.kind) }, .value = if (v.value) |x| scalar(x) else null } },
            .unary => |v| .{ .unary = .{ .input = resolver.offset + v.input, .op = switch (v.op) {
                inline else => |op| @field(core.UnaryOp, @tagName(op)),
            } } },
            .arithmetic => |v| .{ .arithmetic = .{ .op = switch (v.op) {
                inline else => |op| @field(@FieldType(@FieldType(core.Expression, "arithmetic"), "op"), @tagName(op)),
            }, .left = resolver.offset + v.left, .right = resolver.offset + v.right } },
            .clamp => |v| .{ .clamp = .{ .input = resolver.offset + v.input, .min = v.min, .max = v.max } },
            .decay => |v| .{ .decay = .{
                .kind = switch (v.kind) {
                    inline else => |k| @field(core.DecayKind, @tagName(k)),
                },
                .input = resolver.offset + v.input,
                .origin = v.origin,
                .scale = v.scale,
                .offset = v.offset,
                .decay = v.decay,
            } },
            .conditional => |v| .{ .conditional = .{
                .left = resolver.offset + v.left,
                .op = switch (v.op) {
                    inline else => |op| @field(core.ConditionOp, @tagName(op)),
                },
                .right = resolver.offset + v.right,
                .then_expr = resolver.offset + v.then_expr,
                .else_expr = resolver.offset + v.else_expr,
            } },
        });
    }
    var score: ?core.Binding = null;
    if (plan.scoring) |scoring| {
        const offset = std.math.cast(u32, expressions.items.len) orelse return error.QueryTooComplex;
        _ = std.math.add(u32, offset, std.math.cast(u32, scoring.expressions.len) orelse return error.QueryTooComplex) catch return error.QueryTooComplex;
        for (scoring.expressions) |expression| {
            if (expression == .constant) if (expression.constant.value) |value| try core.values.validate(.{ .kind = kind(expression.constant.kind) }, scalar(value));
            try expressions.append(a, switch (expression) {
                .base_score => .score,
                .value => |v| .{ .value = resolver.bind(v) },
                .constant => |v| .{ .constant = .{ .type = .{ .kind = kind(v.kind) }, .value = if (v.value) |x| scalar(x) else null } },
                .unary => |v| .{ .unary = .{ .input = offset + v.input, .op = switch (v.op) {
                    inline else => |op| @field(core.UnaryOp, @tagName(op)),
                } } },
                .arithmetic => |v| .{ .arithmetic = .{ .left = offset + v.left, .right = offset + v.right, .op = switch (v.op) {
                    inline else => |op| @field(@FieldType(@FieldType(core.Expression, "arithmetic"), "op"), @tagName(op)),
                } } },
                .clamp => |v| .{ .clamp = .{ .input = offset + v.input, .min = v.min, .max = v.max } },
                .decay => |v| .{ .decay = .{
                    .kind = switch (v.kind) {
                        inline else => |k| @field(core.DecayKind, @tagName(k)),
                    },
                    .input = offset + v.input,
                    .origin = v.origin,
                    .scale = v.scale,
                    .offset = v.offset,
                    .decay = v.decay,
                } },
                .conditional => |v| .{ .conditional = .{
                    .left = offset + v.left,
                    .op = switch (v.op) {
                        inline else => |op| @field(core.ConditionOp, @tagName(op)),
                    },
                    .right = offset + v.right,
                    .then_expr = offset + v.then_expr,
                    .else_expr = offset + v.else_expr,
                } },
            });
        }
        score = .{ .value = .{ .computed = offset + scoring.result } };
    }
    const predicates = try a.alloc(core.Predicate, plan.predicates.len);
    for (plan.predicates, predicates) |p, *out| out.* = switch (p) {
        .exists => |v| .{ .exists = resolver.bind(v) },
        .compare => |v| .{ .compare = .{ .left = resolver.bind(v.left), .right = scalar(v.right), .op = switch (v.op) {
            inline else => |op| @field(core.ConditionOp, @tagName(op)),
        } } },
        .compare_bindings => |v| .{ .compare_bindings = .{ .left = resolver.bind(v.left), .right = resolver.bind(v.right), .op = switch (v.op) {
            inline else => |op| @field(core.ConditionOp, @tagName(op)),
        } } },
        .not => |v| .{ .not = v },
        .conjunction => |v| .{ .conjunction = .{ .left = v.left, .right = v.right } },
        .disjunction => |v| .{ .disjunction = .{ .left = v.left, .right = v.right } },
    };
    const order = try a.alloc(core.OrderTerm, if (plan.order.len == 0) 1 else plan.order.len);
    if (plan.order.len == 0) order[0] = .{ .key = .score, .desc = true } else for (plan.order, order) |v, *out| {
        out.* = .{ .key = switch (v.key) {
            .score => .score,
            .value => |b| .{ .value = resolver.bind(b) },
        }, .desc = v.desc, .missing_first = v.missing_first };
    }
    const projection = try a.alloc(core.Binding, plan.projection.len);
    for (plan.projection, projection) |v, *out| out.* = resolver.bind(v);
    const aggregates = try a.alloc(core.ValueAggregate, plan.aggregates.len);
    for (plan.aggregates, aggregates) |v, *out| {
        var bound = resolver.bind(v.binding);
        if (v.population == .all_values) bound.selector = null;
        out.* = .{
            .kind = switch (v.kind) {
                inline else => |k| @field(@FieldType(core.ValueAggregate, "kind"), @tagName(k)),
            },
            .binding = bound,
            .population = switch (v.population) {
                inline else => |p| @field(@FieldType(core.ValueAggregate, "population"), @tagName(p)),
            },
            .interval = v.interval,
            .offset = v.offset,
            .precision = v.precision,
        };
    }
    const collapse: ?core.Collapse = if (plan.collapse) |c| .{
        .binding = resolver.bind(c.binding),
        .inner_hits = c.inner_hits,
    } else null;
    return .{ .score = score, .expressions = expressions.items, .predicates = predicates, .order = order, .projection = projection, .aggregates = aggregates, .collapse = collapse };
}
