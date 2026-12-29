//! Expression, `let`, `score`, `sort`, `collapse`, `select`, `aggs`, `suggest`,
//! relation reduction (`rel`), and pure-value `cmp` compiler for Burnish Query DSL.
const std = @import("std");
const common = @import("common.zig");
const pred_mod = @import("pred.zig");
const A = common.A;
const Compiler = common.Compiler;
const ValueScope = common.ValueScope;
const PathScope = common.PathScope;
const search_values = common.search_values;
const search_relations = common.search_relations;

pub fn registerLetDefs(scope: *ValueScope, val: std.json.Value) !void {
    const o = try common.expectObject(val);
    var it = o.iterator();
    while (it.next()) |entry| {
        const name = entry.key_ptr.*;
        if (name.len == 0 or !std.unicode.utf8ValidateSlice(name)) {
            common.recordDiagKey(name, "let binding name must be non-empty UTF-8", .{});
            return error.InvalidDsl;
        }
        try scope.let_defs.put(scope.sa, try scope.sa.dupe(u8, name), entry.value_ptr.*);
    }
}

pub fn parseFieldRefObject(sa: A, fo: std.json.ObjectMap, default_kind: search_values.Kind) !search_values.Field {
    try common.checkKeys(fo, &.{ "field", "type", "selector", "json", "spatial" });
    const name_val = fo.get("field") orelse {
        common.recordDiagKey("field", "missing required key 'field'", .{});
        return error.InvalidDsl;
    };
    const name_s = blk: {
        const ps = PathScope.push("field");
        defer ps.pop();
        break :blk try common.expectString(name_val);
    };
    if (name_s.len == 0 or !std.unicode.utf8ValidateSlice(name_s)) {
        common.recordDiagKey("field", "field name must be non-empty UTF-8", .{});
        return error.InvalidDsl;
    }
    const kind: search_values.Kind = if (fo.get("type")) |tv| blk: {
        const ps = PathScope.push("type");
        defer ps.pop();
        break :blk try common.parseValueKind(try common.expectString(tv));
    } else default_kind;

    const sel: ?search_values.Selector = if (fo.get("selector")) |sv| blk: {
        if (sv == .null) break :blk null;
        const ps = PathScope.push("selector");
        defer ps.pop();
        break :blk try common.parseSelector(try common.expectString(sv));
    } else null;

    const json_proj: ?search_values.JsonProjection = if (fo.get("json")) |jv| blk: {
        if (jv == .null) break :blk null;
        const ps = PathScope.push("json");
        defer ps.pop();
        break :blk try common.parseJsonProjection(sa, jv);
    } else null;

    const spatial_proj: ?search_values.SpatialProjection = if (fo.get("spatial")) |spv| blk: {
        if (spv == .null) break :blk null;
        const ps = PathScope.push("spatial");
        defer ps.pop();
        break :blk try common.parseSpatialProjection(spv);
    } else null;

    if (json_proj != null and spatial_proj != null) {
        common.recordDiag("cannot specify both 'json' and 'spatial' on the same field reference", .{});
        return error.InvalidDsl;
    }

    return .{
        .name = try sa.dupe(u8, name_s),
        .kind = kind,
        .selector = sel,
        .json = json_proj,
        .spatial = spatial_proj,
    };
}

fn parseLiteralConstant(sa: A, val: std.json.Value) !@FieldType(search_values.Expression, "constant") {
    return switch (val) {
        .null => .{ .kind = .real, .value = null },
        .bool => |b| .{ .kind = .boolean, .value = .{ .boolean = b } },
        .integer => |i| if (i >= 0)
            .{ .kind = .u64, .value = .{ .unsigned = @intCast(i) } }
        else
            .{ .kind = .i64, .value = .{ .signed = i } },
        .float => |f| if (std.math.isFinite(f))
            .{ .kind = .f64, .value = .{ .real = @floatCast(f) } }
        else {
            common.recordDiag("non-finite floating-point literal", .{});
            return error.InvalidDsl;
        },
        .number_string => |s| blk: {
            if (common.json_fmt.parseStrictDecimal(u64, s)) |u| {
                break :blk .{ .kind = .u64, .value = .{ .unsigned = u } };
            } else |_| {}
            if (common.json_fmt.parseStrictSignedDecimal(i64, s)) |i| {
                break :blk .{ .kind = .i64, .value = .{ .signed = i } };
            } else |_| {}
            if (common.json_fmt.parseStrictSignedDecimal(i128, s)) |i| {
                break :blk .{ .kind = .integer, .value = .{ .signed = i } };
            } else |_| {}
            const f = common.json_fmt.jsonToF64(val) catch {
                common.recordDiag("invalid numeric literal '{s}'", .{s});
                return error.InvalidDsl;
            };
            break :blk .{ .kind = .f64, .value = .{ .real = @floatCast(f) } };
        },
        .string => |s| .{ .kind = .string, .value = .{ .bytes = try sa.dupe(u8, s) } },
        else => unreachable,
    };
}

fn parseArithOp(tag: []const u8) ?@FieldType(@FieldType(search_values.Expression, "arithmetic"), "op") {
    if (std.mem.eql(u8, tag, "add")) return .add;
    if (std.mem.eql(u8, tag, "sub")) return .sub;
    if (std.mem.eql(u8, tag, "mul")) return .mul;
    if (std.mem.eql(u8, tag, "div")) return .div;
    if (std.mem.eql(u8, tag, "min")) return .min;
    if (std.mem.eql(u8, tag, "max")) return .max;
    if (std.mem.eql(u8, tag, "coalesce")) return .coalesce;
    return null;
}

fn parseUnaryOp(tag: []const u8) ?search_values.UnaryOp {
    if (std.mem.eql(u8, tag, "neg")) return .negate;
    if (std.mem.eql(u8, tag, "abs")) return .abs;
    if (std.mem.eql(u8, tag, "ln")) return .ln;
    if (std.mem.eql(u8, tag, "log10")) return .log10;
    if (std.mem.eql(u8, tag, "log1p")) return .log1p;
    if (std.mem.eql(u8, tag, "exp")) return .exp;
    if (std.mem.eql(u8, tag, "sqrt")) return .sqrt;
    return null;
}

pub fn isScoreVarExpr(val: std.json.Value) bool {
    if (val != .object or val.object.count() != 1) return false;
    const vv = val.object.get("var") orelse return false;
    return vv == .string and std.mem.eql(u8, vv.string, "score");
}

fn exprUsesScoreVar(scope: *ValueScope, val: std.json.Value, depth: usize) !bool {
    if (depth > common.max_dsl_depth) {
        common.recordDiag("expression nesting exceeds maximum depth ({d})", .{common.max_dsl_depth});
        return error.DslTooDeep;
    }
    switch (val) {
        .object => |o| {
            if (isScoreVarExpr(val)) return true;
            if (o.count() == 1) {
                if (o.get("let")) |lv| {
                    if (lv == .string) {
                        const name = lv.string;
                        if (scope.let_uses_score.get(name)) |cached| return cached;
                        if (scope.let_score_visiting.contains(name)) {
                            common.recordDiag("cyclic let reference '{s}'", .{name});
                            return error.InvalidDsl;
                        }
                        const def = scope.let_defs.get(name) orelse return false;
                        try scope.let_score_visiting.put(scope.sa, name, {});
                        defer _ = scope.let_score_visiting.remove(name);
                        const uses = try exprUsesScoreVar(scope, def, depth + 1);
                        try scope.let_uses_score.put(scope.sa, name, uses);
                        return uses;
                    }
                    return false;
                }
            }
            if (o.get("rel") != null or o.get("field") != null) return false;
            var it = o.iterator();
            while (it.next()) |e| {
                if (try exprUsesScoreVar(scope, e.value_ptr.*, depth + 1)) return true;
            }
            return false;
        },
        .array => |arr| {
            // Do not double-count JSON array wrappers against `max_dsl_depth` so
            // depth accounting matches `compileBinding` / `compileScoreExpr` 1-to-1.
            for (arr.items) |it| if (try exprUsesScoreVar(scope, it, depth)) return true;
            return false;
        },
        else => return false,
    }
}

/// Compile a relation reduction expression (`{"rel": "alias" | {...}, "reduce": ..., ...}`)
/// into a `search_relations.Slot` index (only permitted in root scope).
fn compileRelExpr(c: *Compiler, o: std.json.ObjectMap, allow_rel: bool, depth: usize) anyerror!search_values.Binding {
    if (!allow_rel or !c.allow_relations) {
        common.recordDiag("'rel' reduction is only permitted in root expressions", .{});
        return error.InvalidDsl;
    }
    try common.checkKeys(o, &.{ "rel", "reduce", "field", "expr", "population", "where" });

    const red_val = o.get("reduce") orelse {
        common.recordDiagKey("reduce", "missing required key 'reduce'", .{});
        return error.InvalidDsl;
    };
    const red_s = blk: {
        const ps = PathScope.push("reduce");
        defer ps.pop();
        break :blk try common.expectString(red_val);
    };
    const reducer: search_relations.Reducer = if (std.mem.eql(u8, red_s, "count"))
        .count_targets
    else if (std.mem.eql(u8, red_s, "count_values"))
        .count_values
    else if (std.mem.eql(u8, red_s, "min"))
        .min
    else if (std.mem.eql(u8, red_s, "max"))
        .max
    else if (std.mem.eql(u8, red_s, "sum"))
        .sum
    else if (std.mem.eql(u8, red_s, "avg"))
        .avg
    else {
        common.recordDiagKey("reduce", "invalid reducer '{s}'; expected count, count_values, min, max, sum, or avg", .{red_s});
        return error.InvalidDsl;
    };

    const rel_val = o.get("rel").?;
    var stage_idx: u32 = 0;
    var base_where_cond: ?u32 = null;
    switch (rel_val) {
        .string => |alias| {
            const entry = c.stage_aliases.get(alias) orelse {
                common.recordDiagKey("rel", "unknown relation alias '{s}'; define it with 'as' in a relation predicate or pass an inline relation object", .{alias});
                return error.InvalidDsl;
            };
            stage_idx = entry.stage_idx;
            base_where_cond = entry.where_cond;
        },
        .object => |ro| {
            const ps = PathScope.push("rel");
            defer ps.pop();
            const st = try pred_mod.compileInlineRelStage(c, ro, depth + 1);
            stage_idx = st.stage_idx;
            base_where_cond = st.where_cond;
        },
        else => {
            common.recordDiagKey("rel", "expected relation alias string or inline relation object", .{});
            return error.InvalidDsl;
        },
    }

    {
        var cur: ?u32 = stage_idx;
        while (cur) |si| {
            const st = c.stages.items[si];
            if (st.target_kind.len == 0) {
                if (st.target_kinds.len > 1) {
                    common.recordDiagKey("rel", "'rel' reduction requires a single explicit target kind on every hop; narrow 'targets' to 1 kind (e.g. \"targets\": [\"{s}\"])", .{st.target_kinds[0]});
                } else {
                    common.recordDiagKey("rel", "'rel' reduction requires an explicit single target kind on every hop (e.g. \"targets\": [\"<kind>\"])", .{});
                }
                return error.InvalidDsl;
            }
            cur = st.input;
        }
    }

    const pop: @FieldType(search_relations.Slot, "population") = if (o.get("population")) |pv| blk: {
        const ps = PathScope.push("population");
        defer ps.pop();
        const ps_s = try common.expectString(pv);
        break :blk std.meta.stringToEnum(@FieldType(search_relations.Slot, "population"), ps_s) orelse {
            common.recordDiag("invalid population '{s}'; expected 'targets' or 'paths'", .{ps_s});
            return error.InvalidDsl;
        };
    } else .targets;

    // Optional scoped child relation condition (`slot.where`), compiled BEFORE taking a pointer
    // to `c.stages.items[stage_idx]` since child relations append to `c.stages`.
    const outer_where: ?u32 = if (o.get("where")) |wv| blk: {
        if (wv == .null) break :blk null;
        const ps = PathScope.push("where");
        defer ps.pop();
        break :blk try pred_mod.compileScopedRelCondition(c, wv, stage_idx, depth + 1);
    } else null;
    const slot_where: ?u32 = if (base_where_cond) |bw|
        (if (outer_where) |ow| try c.addRelCond(.{ .conjunction = .{ .left = bw, .right = ow } }) else bw)
    else
        outer_where;

    const has_field = o.get("field") != null;
    const has_expr = o.get("expr") != null;
    if (reducer == .count_targets) {
        if (has_field or has_expr) {
            common.recordDiag("'reduce: count' counts target entities and must not specify 'field' or 'expr' (use 'count_values' to count values)", .{});
            return error.InvalidDsl;
        }
        const slot_idx = try c.addRelSlot(.{
            .stage = stage_idx,
            .projection = 0,
            .kind = .integer,
            .reducer = .count_targets,
            .population = pop,
            .where = slot_where,
        });
        return .{ .slot = slot_idx };
    }

    if (has_field == has_expr) {
        common.recordDiag("reducer '{s}' requires exactly one of 'field' or 'expr'", .{red_s});
        return error.InvalidDsl;
    }

    const stage_scope = &c.stages.items[stage_idx].values;
    var proj_idx: u32 = 0;
    var slot_kind: search_values.Kind = .auto;
    if (o.get("field")) |fv| {
        const ps = PathScope.push("field");
        defer ps.pop();
        const fspec: search_values.Field = switch (fv) {
            .string => |s| blk_s: {
                if (s.len == 0 or !std.unicode.utf8ValidateSlice(s)) {
                    common.recordDiag("field name must be non-empty UTF-8", .{});
                    return error.InvalidDsl;
                }
                break :blk_s .{ .name = try c.sa.dupe(u8, s), .kind = .auto };
            },
            .object => |fo| try parseFieldRefObject(c.sa, fo, .auto),
            else => {
                common.recordDiag("expected field name string or field projection object", .{});
                return error.InvalidDsl;
            },
        };
        const fid = try stage_scope.addField(fspec);
        proj_idx = try stage_scope.addProjection(.{ .field = fid });
        slot_kind = fspec.kind;
    } else if (o.get("expr")) |ev| {
        const ps = PathScope.push("expr");
        defer ps.pop();
        const b = try compileBinding(c, stage_scope, ev, false, depth + 1);
        proj_idx = try stage_scope.addProjection(b);
        slot_kind = .auto;
    }

    const slot_idx = try c.addRelSlot(.{
        .stage = stage_idx,
        .projection = proj_idx,
        .kind = slot_kind,
        .reducer = reducer,
        .population = pop,
        .where = slot_where,
    });
    return .{ .slot = slot_idx };
}

/// Compile any `<Expr>` into a `search_values.Binding` (`.field`, `.computed`, or `.slot`)
/// in `scope` (`value` mode — `{"var": "score"}` is rejected).
pub fn compileBinding(c: *Compiler, scope: *ValueScope, val: std.json.Value, allow_rel: bool, depth: usize) anyerror!search_values.Binding {
    if (depth > common.max_dsl_depth) {
        common.recordDiag("expression nesting exceeds maximum depth ({d})", .{common.max_dsl_depth});
        return error.DslTooDeep;
    }
    switch (val) {
        .null, .bool, .integer, .float, .number_string, .string => {
            const con = try parseLiteralConstant(c.sa, val);
            return .{ .computed = try scope.addExpr(.{ .constant = con }) };
        },
        .array => {
            common.recordDiag("unexpected array in expression; wrap in an operator like {{\"add\": [...]}}", .{});
            return error.InvalidDsl;
        },
        .object => |o| {
            if (o.count() == 0) {
                common.recordDiag("empty expression object", .{});
                return error.InvalidDsl;
            }
            if (o.get("rel") != null) {
                return compileRelExpr(c, o, allow_rel, depth);
            }
            if (o.get("field") != null) {
                const f = try parseFieldRefObject(c.sa, o, .auto);
                return .{ .field = try scope.addField(f) };
            }
            if (o.count() != 1) {
                common.recordDiag("expression operator object must have exactly 1 key (or 'field'/'rel' reference), got {d}", .{o.count()});
                return error.InvalidDsl;
            }
            var it = o.iterator();
            const entry = it.next().?;
            const tag = entry.key_ptr.*;
            const body = entry.value_ptr.*;
            const ps = PathScope.push(tag);
            defer ps.pop();

            if (std.mem.eql(u8, tag, "let")) {
                const name = try common.expectString(body);
                if (scope.let_cache.get(name)) |cached| return cached;
                const def = scope.let_defs.get(name) orelse {
                    common.recordDiag("unknown let binding '{s}'", .{name});
                    return error.InvalidDsl;
                };
                if (scope.let_visiting.contains(name)) {
                    common.recordDiag("cyclic let reference '{s}'", .{name});
                    return error.InvalidDsl;
                }
                try scope.let_visiting.put(c.sa, name, {});
                defer _ = scope.let_visiting.remove(name);
                const compiled = try compileBinding(c, scope, def, allow_rel, depth + 1);
                try scope.let_cache.put(c.sa, try c.sa.dupe(u8, name), compiled);
                return compiled;
            }
            if (std.mem.eql(u8, tag, "var")) {
                const vname = try common.expectString(body);
                if (std.mem.eql(u8, vname, "score")) {
                    common.recordDiag("'var: score' is only allowed in 'score' and as a direct 'sort' key", .{});
                    return error.InvalidDsl;
                }
                common.recordDiag("unknown variable '{s}'; only 'score' is supported", .{vname});
                return error.InvalidDsl;
            }
            const expr_idx = try compileExprNode(c, scope, tag, body, allow_rel, depth);
            return .{ .computed = expr_idx };
        },
    }
}

/// Compile any `<Expr>` directly into an index in `scope.expressions[]`.
pub fn compileExprId(c: *Compiler, scope: *ValueScope, val: std.json.Value, allow_rel: bool, depth: usize) anyerror!u32 {
    const b = try compileBinding(c, scope, val, allow_rel, depth);
    return switch (b) {
        .computed => |idx| idx,
        .field, .slot => scope.addExpr(.{ .value = b }),
    };
}

fn compileExprNode(c: *Compiler, scope: *ValueScope, tag: []const u8, body: std.json.Value, allow_rel: bool, depth: usize) anyerror!u32 {
    if (parseArithOp(tag)) |op| {
        const items = try common.expectArray(body);
        if (items.len < 2) {
            common.recordDiag("operator '{s}' requires at least 2 operands", .{tag});
            return error.InvalidDsl;
        }
        var acc = try compileExprId(c, scope, items[0], allow_rel, depth + 1);
        for (items[1..]) |item| {
            const rhs = try compileExprId(c, scope, item, allow_rel, depth + 1);
            acc = try scope.addExpr(.{ .arithmetic = .{ .op = op, .left = acc, .right = rhs } });
        }
        return acc;
    }
    if (parseUnaryOp(tag)) |op| {
        const input = try compileExprId(c, scope, body, allow_rel, depth + 1);
        return scope.addExpr(.{ .unary = .{ .op = op, .input = input } });
    }
    if (std.mem.eql(u8, tag, "clamp")) {
        const co = try common.expectObject(body);
        try common.checkKeys(co, &.{ "of", "min", "max" });
        const input = blk: {
            const ps = PathScope.push("of");
            defer ps.pop();
            break :blk try compileExprId(c, scope, co.get("of") orelse {
                common.recordDiag("missing required key 'of'", .{});
                return error.InvalidDsl;
            }, allow_rel, depth + 1);
        };
        const min_v = try common.expectF64(co.get("min") orelse {
            common.recordDiagKey("min", "missing required key 'min'", .{});
            return error.InvalidDsl;
        });
        const max_v = try common.expectF64(co.get("max") orelse {
            common.recordDiagKey("max", "missing required key 'max'", .{});
            return error.InvalidDsl;
        });
        return scope.addExpr(.{ .clamp = .{ .input = input, .min = min_v, .max = max_v } });
    }
    if (std.mem.eql(u8, tag, "decay")) {
        const do_map = try common.expectObject(body);
        try common.checkKeys(do_map, &.{ "curve", "of", "origin", "scale", "offset", "decay" });
        const curve_s = try common.expectString(do_map.get("curve") orelse {
            common.recordDiagKey("curve", "missing required key 'curve'", .{});
            return error.InvalidDsl;
        });
        const kind = std.meta.stringToEnum(search_values.DecayKind, curve_s) orelse {
            common.recordDiagKey("curve", "invalid decay curve '{s}'; expected exp, gauss, or linear", .{curve_s});
            return error.InvalidDsl;
        };
        const input = blk: {
            const ps = PathScope.push("of");
            defer ps.pop();
            break :blk try compileExprId(c, scope, do_map.get("of") orelse {
                common.recordDiag("missing required key 'of'", .{});
                return error.InvalidDsl;
            }, allow_rel, depth + 1);
        };
        const origin = try common.expectF64(do_map.get("origin") orelse {
            common.recordDiagKey("origin", "missing required key 'origin'", .{});
            return error.InvalidDsl;
        });
        const scale = try common.expectF64(do_map.get("scale") orelse {
            common.recordDiagKey("scale", "missing required key 'scale'", .{});
            return error.InvalidDsl;
        });
        const offset: f64 = if (do_map.get("offset")) |v| try common.expectF64(v) else 0.0;
        const decay_v: f64 = if (do_map.get("decay")) |v| try common.expectF64(v) else 0.5;
        return scope.addExpr(.{ .decay = .{
            .kind = kind,
            .input = input,
            .origin = origin,
            .scale = scale,
            .offset = offset,
            .decay = decay_v,
        } });
    }
    if (std.mem.eql(u8, tag, "if")) {
        const io_map = try common.expectObject(body);
        try common.checkKeys(io_map, &.{ "when", "then", "else" });
        const when_o = blk: {
            const ps = PathScope.push("when");
            defer ps.pop();
            break :blk try common.expectObject(io_map.get("when") orelse {
                common.recordDiag("missing required key 'when'", .{});
                return error.InvalidDsl;
            });
        };
        try common.checkKeys(when_o, &.{ "op", "left", "right" });
        const op_s = try common.expectString(when_o.get("op") orelse {
            common.recordDiagKey("when.op", "missing required key 'op'", .{});
            return error.InvalidDsl;
        });
        const op = std.meta.stringToEnum(search_values.ConditionOp, op_s) orelse {
            common.recordDiagKey("when.op", "invalid comparison op '{s}'; expected eq, ne, lt, le, gt, or ge", .{op_s});
            return error.InvalidDsl;
        };
        const left = try compileExprId(c, scope, when_o.get("left") orelse {
            common.recordDiagKey("when.left", "missing required key 'left'", .{});
            return error.InvalidDsl;
        }, allow_rel, depth + 1);
        const right = try compileExprId(c, scope, when_o.get("right") orelse {
            common.recordDiagKey("when.right", "missing required key 'right'", .{});
            return error.InvalidDsl;
        }, allow_rel, depth + 1);
        const then_expr = try compileExprId(c, scope, io_map.get("then") orelse {
            common.recordDiagKey("then", "missing required key 'then'", .{});
            return error.InvalidDsl;
        }, allow_rel, depth + 1);
        const else_expr = try compileExprId(c, scope, io_map.get("else") orelse {
            common.recordDiagKey("else", "missing required key 'else'", .{});
            return error.InvalidDsl;
        }, allow_rel, depth + 1);
        return scope.addExpr(.{ .conditional = .{
            .left = left,
            .op = op,
            .right = right,
            .then_expr = then_expr,
            .else_expr = else_expr,
        } });
    }
    common.recordDiag("unknown expression operator '{s}'", .{tag});
    return error.InvalidDsl;
}

/// Compile `<Expr>` in terminal `score` mode (where `{"var": "score"}` is valid).
pub fn compileScoreExpr(c: *Compiler, val: std.json.Value, depth: usize) anyerror!u32 {
    if (depth > common.max_dsl_depth) {
        common.recordDiag("score expression nesting exceeds maximum depth ({d})", .{common.max_dsl_depth});
        return error.DslTooDeep;
    }
    switch (val) {
        .null, .bool, .integer, .float, .number_string, .string => {
            const con = try parseLiteralConstant(c.sa, val);
            return c.addScoreExpr(.{ .constant = con });
        },
        .array => {
            common.recordDiag("unexpected array in score expression", .{});
            return error.InvalidDsl;
        },
        .object => |o| {
            if (o.count() == 0) {
                common.recordDiag("empty score expression object", .{});
                return error.InvalidDsl;
            }
            if (o.get("rel") != null) {
                const b = try compileRelExpr(c, o, true, depth);
                return c.addScoreExpr(.{ .value = b });
            }
            if (o.get("field") != null) {
                const f = try parseFieldRefObject(c.sa, o, .auto);
                const fid = try c.root_values.addField(f);
                return c.addScoreExpr(.{ .value = .{ .field = fid } });
            }
            if (o.count() != 1) {
                common.recordDiag("score expression operator must have exactly 1 key", .{});
                return error.InvalidDsl;
            }
            var it = o.iterator();
            const entry = it.next().?;
            const tag = entry.key_ptr.*;
            const body = entry.value_ptr.*;
            const ps = PathScope.push(tag);
            defer ps.pop();

            if (std.mem.eql(u8, tag, "var")) {
                const vname = try common.expectString(body);
                if (std.mem.eql(u8, vname, "score")) return c.addScoreExpr(.base_score);
                common.recordDiag("unknown variable '{s}'; only 'score' is supported", .{vname});
                return error.InvalidDsl;
            }
            if (std.mem.eql(u8, tag, "let")) {
                const name = try common.expectString(body);
                if (c.let_score_cache.get(name)) |cached_idx| {
                    return cached_idx;
                }
                if (c.root_values.let_cache.get(name)) |cached| {
                    const idx = try c.addScoreExpr(.{ .value = cached });
                    try c.let_score_cache.put(c.sa, try c.sa.dupe(u8, name), idx);
                    return idx;
                }
                const def = c.root_values.let_defs.get(name) orelse {
                    common.recordDiag("unknown let binding '{s}'", .{name});
                    return error.InvalidDsl;
                };
                if (c.root_values.let_visiting.contains(name)) {
                    common.recordDiag("cyclic let reference '{s}'", .{name});
                    return error.InvalidDsl;
                }
                try c.root_values.let_visiting.put(c.sa, name, {});
                defer _ = c.root_values.let_visiting.remove(name);
                if (try exprUsesScoreVar(&c.root_values, def, depth + 1)) {
                    const idx = try compileScoreExpr(c, def, depth + 1);
                    try c.let_score_cache.put(c.sa, try c.sa.dupe(u8, name), idx);
                    return idx;
                }
                const compiled = try compileBinding(c, &c.root_values, def, true, depth + 1);
                try c.root_values.let_cache.put(c.sa, try c.sa.dupe(u8, name), compiled);
                const idx = try c.addScoreExpr(.{ .value = compiled });
                try c.let_score_cache.put(c.sa, try c.sa.dupe(u8, name), idx);
                return idx;
            }
            if (parseArithOp(tag)) |op| {
                const items = try common.expectArray(body);
                if (items.len < 2) {
                    common.recordDiag("operator '{s}' requires at least 2 operands", .{tag});
                    return error.InvalidDsl;
                }
                var acc = try compileScoreExpr(c, items[0], depth + 1);
                for (items[1..]) |item| {
                    const rhs = try compileScoreExpr(c, item, depth + 1);
                    acc = try c.addScoreExpr(.{ .arithmetic = .{ .op = op, .left = acc, .right = rhs } });
                }
                return acc;
            }
            if (parseUnaryOp(tag)) |op| {
                const input = try compileScoreExpr(c, body, depth + 1);
                return c.addScoreExpr(.{ .unary = .{ .op = op, .input = input } });
            }
            if (std.mem.eql(u8, tag, "clamp")) {
                const co = try common.expectObject(body);
                try common.checkKeys(co, &.{ "of", "min", "max" });
                const input = try compileScoreExpr(c, co.get("of") orelse return error.InvalidDsl, depth + 1);
                return c.addScoreExpr(.{ .clamp = .{
                    .input = input,
                    .min = try common.expectF64(co.get("min") orelse return error.InvalidDsl),
                    .max = try common.expectF64(co.get("max") orelse return error.InvalidDsl),
                } });
            }
            if (std.mem.eql(u8, tag, "decay")) {
                const do_map = try common.expectObject(body);
                try common.checkKeys(do_map, &.{ "curve", "of", "origin", "scale", "offset", "decay" });
                const curve_s = try common.expectString(do_map.get("curve") orelse return error.InvalidDsl);
                const kind = std.meta.stringToEnum(search_values.DecayKind, curve_s) orelse return error.InvalidDsl;
                const input = try compileScoreExpr(c, do_map.get("of") orelse return error.InvalidDsl, depth + 1);
                return c.addScoreExpr(.{ .decay = .{
                    .kind = kind,
                    .input = input,
                    .origin = try common.expectF64(do_map.get("origin") orelse return error.InvalidDsl),
                    .scale = try common.expectF64(do_map.get("scale") orelse return error.InvalidDsl),
                    .offset = if (do_map.get("offset")) |v| try common.expectF64(v) else 0.0,
                    .decay = if (do_map.get("decay")) |v| try common.expectF64(v) else 0.5,
                } });
            }
            if (std.mem.eql(u8, tag, "if")) {
                const io_map = try common.expectObject(body);
                try common.checkKeys(io_map, &.{ "when", "then", "else" });
                const when_o = try common.expectObject(io_map.get("when") orelse return error.InvalidDsl);
                try common.checkKeys(when_o, &.{ "op", "left", "right" });
                const op = std.meta.stringToEnum(search_values.ConditionOp, try common.expectString(when_o.get("op") orelse return error.InvalidDsl)) orelse return error.InvalidDsl;
                const left = try compileScoreExpr(c, when_o.get("left") orelse return error.InvalidDsl, depth + 1);
                const right = try compileScoreExpr(c, when_o.get("right") orelse return error.InvalidDsl, depth + 1);
                const then_e = try compileScoreExpr(c, io_map.get("then") orelse return error.InvalidDsl, depth + 1);
                const else_e = try compileScoreExpr(c, io_map.get("else") orelse return error.InvalidDsl, depth + 1);
                return c.addScoreExpr(.{ .conditional = .{ .left = left, .op = op, .right = right, .then_expr = then_e, .else_expr = else_e } });
            }
            common.recordDiag("unknown score expression operator '{s}'", .{tag});
            return error.InvalidDsl;
        },
    }
}

/// Captures all mutable compiler & value-scope state so speculative validation
/// (`validateUnusedLets`, optional `bool.should`, or tautological `or`/`should` rollback)
/// leaves zero leaked fields, expressions, predicates, stages, slots, aliases, or `let` caches.
const CompilerSnapshot = struct {
    const StageSaved = struct {
        fields: usize,
        exprs: usize,
        preds: usize,
        proj: usize,
        let_cache: std.StringHashMapUnmanaged(search_values.Binding),
    };

    scope_fields: usize,
    scope_exprs: usize,
    scope_preds: usize,
    scope_let_cache: std.StringHashMapUnmanaged(search_values.Binding),
    score_exprs: usize,
    let_score_cache: std.StringHashMapUnmanaged(u32),
    stages: usize,
    rel_conds: usize,
    rel_slots: usize,
    stage_aliases: std.StringHashMapUnmanaged(common.StageAlias),
    stage_saved: []StageSaved,

    fn capture(c: *Compiler, scope: *const ValueScope) !CompilerSnapshot {
        const saved_stages = c.stages.items.len;
        const stage_saved = try c.sa.alloc(StageSaved, saved_stages);
        for (c.stages.items[0..saved_stages], stage_saved) |*st, *dst| {
            dst.* = .{
                .fields = st.values.fields.items.len,
                .exprs = st.values.expressions.items.len,
                .preds = st.values.predicates.items.len,
                .proj = st.values.projection.items.len,
                .let_cache = try st.values.let_cache.clone(c.sa),
            };
        }
        return .{
            .scope_fields = scope.fields.items.len,
            .scope_exprs = scope.expressions.items.len,
            .scope_preds = scope.predicates.items.len,
            .scope_let_cache = try scope.let_cache.clone(c.sa),
            .score_exprs = c.score_expressions.items.len,
            .let_score_cache = try c.let_score_cache.clone(c.sa),
            .stages = saved_stages,
            .rel_conds = c.rel_conds.items.len,
            .rel_slots = c.rel_slots.items.len,
            .stage_aliases = try c.stage_aliases.clone(c.sa),
            .stage_saved = stage_saved,
        };
    }

    fn restore(self: CompilerSnapshot, c: *Compiler, scope: *ValueScope) void {
        c.score_expressions.shrinkRetainingCapacity(self.score_exprs);
        c.let_score_cache = self.let_score_cache;
        c.stages.shrinkRetainingCapacity(self.stages);
        c.rel_conds.shrinkRetainingCapacity(self.rel_conds);
        c.rel_slots.shrinkRetainingCapacity(self.rel_slots);
        c.stage_aliases = self.stage_aliases;
        for (c.stages.items[0..self.stages], self.stage_saved) |*st, saved| {
            st.values.fields.shrinkRetainingCapacity(saved.fields);
            st.values.expressions.shrinkRetainingCapacity(saved.exprs);
            st.values.predicates.shrinkRetainingCapacity(saved.preds);
            st.values.projection.shrinkRetainingCapacity(saved.proj);
            st.values.let_cache = saved.let_cache;
        }
        scope.fields.shrinkRetainingCapacity(self.scope_fields);
        scope.expressions.shrinkRetainingCapacity(self.scope_exprs);
        scope.predicates.shrinkRetainingCapacity(self.scope_preds);
        scope.let_cache = self.scope_let_cache;
    }
};

/// Validate every `let` binding in `scope` (even if unreferenced by `filter`/`score`/`sort`/`select`)
/// and roll back all speculative compiler side effects afterwards so malformed unused `let`s are
/// always caught without leaking dead eager expressions, fields, or extra joins
/// into the compiled wire plan.
pub fn validateUnusedLets(c: *Compiler, scope: *ValueScope, allow_rel: bool, allow_score: bool) !void {
    const snap = try CompilerSnapshot.capture(c, scope);
    defer snap.restore(c, scope);

    var it = scope.let_defs.iterator();
    while (it.next()) |entry| {
        const name = entry.key_ptr.*;
        if (scope.let_cache.contains(name)) continue;
        if (allow_score and c.let_score_cache.contains(name)) continue;
        const ps = PathScope.push(name);
        defer ps.pop();
        if (scope.let_visiting.contains(name)) {
            common.recordDiag("cyclic let reference '{s}'", .{name});
            return error.InvalidDsl;
        }
        try scope.let_visiting.put(c.sa, name, {});
        defer _ = scope.let_visiting.remove(name);
        if (allow_score and try exprUsesScoreVar(scope, entry.value_ptr.*, 0)) {
            const idx = try compileScoreExpr(c, entry.value_ptr.*, 0);
            try c.let_score_cache.put(c.sa, name, idx);
        } else {
            const b = try compileBinding(c, scope, entry.value_ptr.*, allow_rel, 0);
            try scope.let_cache.put(c.sa, name, b);
        }
    }
}

/// Returns true iff `val` is a pure-value predicate tree (`cmp`, or boolean
/// combinations of `cmp`/`exists` containing at least one `cmp`).
pub fn isPureValuePredicate(val: std.json.Value, has_cmp: *bool, depth: usize) bool {
    if (depth > common.max_dsl_depth) return false;
    if (val != .object or val.object.count() != 1) return false;
    var it = val.object.iterator();
    const entry = it.next().?;
    const tag = entry.key_ptr.*;
    const body = entry.value_ptr.*;
    if (std.mem.eql(u8, tag, "cmp")) {
        has_cmp.* = true;
        return true;
    }
    if (std.mem.eql(u8, tag, "exists")) return true;
    if (std.mem.eql(u8, tag, "not")) {
        return isPureValuePredicate(body, has_cmp, depth + 1);
    }
    if (std.mem.eql(u8, tag, "and") or std.mem.eql(u8, tag, "or")) {
        if (body != .array or body.array.items.len == 0) return false;
        for (body.array.items) |item| {
            if (!isPureValuePredicate(item, has_cmp, depth + 1)) return false;
        }
        return true;
    }
    if (std.mem.eql(u8, tag, "bool")) {
        if (body != .object) return false;
        const bo = body.object;
        var has_req = false;
        var should_len: usize = 0;
        if (bo.get("must")) |v| {
            if (v != .array) return false;
            if (v.array.items.len != 0) has_req = true;
            for (v.array.items) |item| if (!isPureValuePredicate(item, has_cmp, depth + 1)) return false;
        }
        if (bo.get("filter")) |v| {
            if (v != .array) return false;
            if (v.array.items.len != 0) has_req = true;
            for (v.array.items) |item| if (!isPureValuePredicate(item, has_cmp, depth + 1)) return false;
        }
        if (bo.get("should")) |v| {
            if (v != .array) return false;
            should_len = v.array.items.len;
            for (v.array.items) |item| if (!isPureValuePredicate(item, has_cmp, depth + 1)) return false;
        }
        if (bo.get("must_not")) |v| {
            if (v != .array) return false;
            for (v.array.items) |item| if (!isPureValuePredicate(item, has_cmp, depth + 1)) return false;
        }
        const msm_opt: ?u32 = if (bo.get("minimum_should_match")) |mv|
            (if (mv == .null) null else common.json_fmt.jsonToUnsigned(u32, mv) catch return false)
        else
            null;
        if (msm_opt) |m| if (m > should_len) return false;
        const eff_msm: u32 = msm_opt orelse (if (has_req) 0 else if (should_len != 0) 1 else 0);
        if (eff_msm > 1) return false;
        return true;
    }
    return false;
}

/// Validate a non-filtering optional value predicate (e.g. `bool.should` when `eff_msm == 0`)
/// without emitting unused predicates, fields, expressions, stages, aliases, slots, or `let` caches.
fn validateOptionalValuePredicate(c: *Compiler, scope: *ValueScope, val: std.json.Value, allow_rel: bool, depth: usize) anyerror!void {
    const snap = try CompilerSnapshot.capture(c, scope);
    defer snap.restore(c, scope);
    _ = try compileValuePredicate(c, scope, val, allow_rel, depth);
}

/// Compile a pure-value predicate tree (`cmp`, `exists`, `and`, `or`, `not`, `bool`)
/// into `scope.predicates[]`, returning its root predicate index, or `null` when
/// the subtree is tautological (always true, e.g. `bool` with `minimum_should_match: 0`).
pub fn compileValuePredicate(c: *Compiler, scope: *ValueScope, val: std.json.Value, allow_rel: bool, depth: usize) anyerror!?u32 {
    if (depth > common.max_dsl_depth) {
        common.recordDiag("predicate nesting exceeds maximum depth ({d})", .{common.max_dsl_depth});
        return error.DslTooDeep;
    }
    const o = try common.expectObject(val);
    if (o.count() != 1) {
        common.recordDiag("predicate object must have exactly 1 operator key", .{});
        return error.InvalidDsl;
    }
    var it = o.iterator();
    const entry = it.next().?;
    const tag = entry.key_ptr.*;
    const body = entry.value_ptr.*;
    const ps = PathScope.push(tag);
    defer ps.pop();

    if (std.mem.eql(u8, tag, "cmp")) {
        const co = try common.expectObject(body);
        try common.checkKeys(co, &.{ "op", "left", "right" });
        const op_s = try common.expectString(co.get("op") orelse {
            common.recordDiagKey("op", "missing required key 'op'", .{});
            return error.InvalidDsl;
        });
        const op = std.meta.stringToEnum(search_values.ConditionOp, op_s) orelse {
            common.recordDiagKey("op", "invalid comparison op '{s}'; expected eq, ne, lt, le, gt, or ge", .{op_s});
            return error.InvalidDsl;
        };
        const left = blk: {
            const lps = PathScope.push("left");
            defer lps.pop();
            break :blk try compileBinding(c, scope, co.get("left") orelse {
                common.recordDiag("missing required key 'left'", .{});
                return error.InvalidDsl;
            }, allow_rel, depth + 1);
        };
        const right = blk: {
            const rps = PathScope.push("right");
            defer rps.pop();
            break :blk try compileBinding(c, scope, co.get("right") orelse {
                common.recordDiag("missing required key 'right'", .{});
                return error.InvalidDsl;
            }, allow_rel, depth + 1);
        };
        return try scope.addPred(.{ .compare_bindings = .{ .left = left, .right = right, .op = op } });
    }
    if (std.mem.eql(u8, tag, "exists")) {
        const b: search_values.Binding = switch (body) {
            .string => |s| blk: {
                if (s.len == 0 or !std.unicode.utf8ValidateSlice(s)) return error.InvalidDsl;
                break :blk .{ .field = try scope.addField(.{ .name = try c.sa.dupe(u8, s), .kind = .auto }) };
            },
            .object => try compileBinding(c, scope, body, allow_rel, depth + 1),
            else => {
                common.recordDiag("expected field name string or expression in 'exists'", .{});
                return error.InvalidDsl;
            },
        };
        return try scope.addPred(.{ .exists = b });
    }
    if (std.mem.eql(u8, tag, "not")) {
        if (try compileValuePredicate(c, scope, body, allow_rel, depth + 1)) |child| {
            return try scope.addPred(.{ .not = child });
        }
        // `NOT(tautology)` is unsatisfiable (`0 == 1`).
        const zero = try scope.addExpr(.{ .constant = .{ .kind = .integer, .value = .{ .signed = 0 } } });
        return try scope.addPred(.{ .compare = .{ .left = .{ .computed = zero }, .right = .{ .signed = 1 }, .op = .eq } });
    }
    if (std.mem.eql(u8, tag, "and")) {
        const arr = try common.expectArray(body);
        if (arr.len == 0) {
            common.recordDiag("'and' inside value filter must not be empty", .{});
            return error.InvalidDsl;
        }
        var acc: ?u32 = null;
        for (arr) |item| {
            if (try compileValuePredicate(c, scope, item, allow_rel, depth + 1)) |rhs| {
                acc = if (acc) |lhs| try scope.addPred(.{ .conjunction = .{ .left = lhs, .right = rhs } }) else rhs;
            }
        }
        return acc;
    }
    if (std.mem.eql(u8, tag, "or")) {
        const arr = try common.expectArray(body);
        if (arr.len == 0) {
            common.recordDiag("'or' inside value filter must not be empty", .{});
            return error.InvalidDsl;
        }
        const snap = try CompilerSnapshot.capture(c, scope);
        var acc: ?u32 = null;
        var tautological = false;
        for (arr) |item| {
            if (tautological) {
                try validateOptionalValuePredicate(c, scope, item, allow_rel, depth + 1);
                continue;
            }
            if (try compileValuePredicate(c, scope, item, allow_rel, depth + 1)) |rhs| {
                acc = if (acc) |lhs| try scope.addPred(.{ .disjunction = .{ .left = lhs, .right = rhs } }) else rhs;
            } else {
                snap.restore(c, scope);
                tautological = true;
            }
        }
        return if (tautological) null else acc;
    }
    if (std.mem.eql(u8, tag, "bool")) {
        const bo = try common.expectObject(body);
        try common.checkKeys(bo, &.{ "must", "filter", "should", "must_not", "minimum_should_match" });
        var parts: std.ArrayList(u32) = .empty;
        var has_req = false;
        inline for (.{ "must", "filter" }) |k| {
            if (bo.get(k)) |v| {
                const kps = PathScope.push(k);
                defer kps.pop();
                const arr = try common.expectArray(v);
                if (arr.len != 0) has_req = true;
                for (arr) |item| {
                    if (try compileValuePredicate(c, scope, item, allow_rel, depth + 1)) |pid| {
                        try parts.append(c.sa, pid);
                    }
                }
            }
        }
        const sarr: []const std.json.Value = if (bo.get("should")) |sv| try common.expectArray(sv) else &.{};
        const msm_opt: ?u32 = if (bo.get("minimum_should_match")) |mv|
            (if (mv == .null) null else try common.expectU32(mv))
        else
            null;
        if (msm_opt) |m| if (m > sarr.len) {
            common.recordDiagKey("minimum_should_match", "minimum_should_match ({d}) exceeds should clause count ({d})", .{ m, sarr.len });
            return error.InvalidDsl;
        };
        const eff_msm: u32 = msm_opt orelse (if (has_req) 0 else if (sarr.len != 0) 1 else 0);
        if (eff_msm > 1) {
            common.recordDiagKey("minimum_should_match", "minimum_should_match > 1 is unsupported inside pure-value filter", .{});
            return error.InvalidDsl;
        }
        if (sarr.len != 0) {
            const sps = PathScope.push("should");
            defer sps.pop();
            if (eff_msm == 1) {
                const snap = try CompilerSnapshot.capture(c, scope);
                var disj: ?u32 = null;
                var tautological = false;
                for (sarr) |item| {
                    if (tautological) {
                        try validateOptionalValuePredicate(c, scope, item, allow_rel, depth + 1);
                        continue;
                    }
                    if (try compileValuePredicate(c, scope, item, allow_rel, depth + 1)) |rhs| {
                        disj = if (disj) |lhs| try scope.addPred(.{ .disjunction = .{ .left = lhs, .right = rhs } }) else rhs;
                    } else {
                        snap.restore(c, scope);
                        tautological = true;
                    }
                }
                if (!tautological) if (disj) |d| try parts.append(c.sa, d);
            } else {
                // Validate optional `should` clauses even when `eff_msm == 0` so malformed
                // clauses fail DSL compilation without polluting `scope.predicates`.
                for (sarr) |item| try validateOptionalValuePredicate(c, scope, item, allow_rel, depth + 1);
            }
        }
        if (bo.get("must_not")) |mnv| {
            const mnps = PathScope.push("must_not");
            defer mnps.pop();
            for (try common.expectArray(mnv)) |item| {
                if (try compileValuePredicate(c, scope, item, allow_rel, depth + 1)) |sub| {
                    try parts.append(c.sa, try scope.addPred(.{ .not = sub }));
                } else {
                    const zero = try scope.addExpr(.{ .constant = .{ .kind = .integer, .value = .{ .signed = 0 } } });
                    try parts.append(c.sa, try scope.addPred(.{ .compare = .{ .left = .{ .computed = zero }, .right = .{ .signed = 1 }, .op = .eq } }));
                }
            }
        }
        if (parts.items.len == 0) return null;
        var acc = parts.items[0];
        for (parts.items[1..]) |p| {
            acc = try scope.addPred(.{ .conjunction = .{ .left = acc, .right = p } });
        }
        return acc;
    }
    common.recordDiag("unexpected operator '{s}' in value predicate", .{tag});
    return error.InvalidDsl;
}

pub fn compileSort(c: *Compiler, val: std.json.Value) !void {
    const arr = try common.expectArray(val);
    for (arr) |item| {
        const so = try common.expectObject(item);
        try common.checkKeys(so, &.{ "by", "order", "missing" });
        const by_val = so.get("by") orelse {
            common.recordDiagKey("by", "missing required key 'by'", .{});
            return error.InvalidDsl;
        };
        const is_score = isScoreVarExpr(by_val);
        const desc: bool = if (so.get("order")) |ov| blk: {
            const ps = PathScope.push("order");
            defer ps.pop();
            const os = try common.expectString(ov);
            if (std.mem.eql(u8, os, "asc")) break :blk false;
            if (std.mem.eql(u8, os, "desc")) break :blk true;
            common.recordDiag("invalid sort order '{s}'; expected 'asc' or 'desc'", .{os});
            return error.InvalidDsl;
        } else is_score;

        const missing_first: bool = if (so.get("missing")) |mv| blk: {
            const ps = PathScope.push("missing");
            defer ps.pop();
            const ms = try common.expectString(mv);
            if (std.mem.eql(u8, ms, "first")) break :blk true;
            if (std.mem.eql(u8, ms, "last")) break :blk false;
            common.recordDiag("invalid missing placement '{s}'; expected 'first' or 'last'", .{ms});
            return error.InvalidDsl;
        } else false;

        if (is_score) {
            try c.order.append(c.sa, .{ .key = .score, .desc = desc, .missing_first = missing_first });
        } else {
            const ps = PathScope.push("by");
            defer ps.pop();
            if (by_val != .object) {
                common.recordDiag("sort.by requires a field or expression object such as {{\"field\": \"price\"}} or {{\"var\": \"score\"}}", .{});
                return error.InvalidDsl;
            }
            const b = try compileBinding(c, &c.root_values, by_val, true, 0);
            try c.order.append(c.sa, .{ .key = .{ .value = b }, .desc = desc, .missing_first = missing_first });
        }
    }
}

pub fn compileCollapse(c: *Compiler, val: std.json.Value) !void {
    const co = try common.expectObject(val);
    try common.checkKeys(co, &.{ "by", "inner_hits" });
    const by_val = co.get("by") orelse {
        common.recordDiagKey("by", "missing required key 'by'", .{});
        return error.InvalidDsl;
    };
    const b = blk: {
        const ps = PathScope.push("by");
        defer ps.pop();
        if (by_val != .object) {
            common.recordDiag("collapse.by requires a field or expression object such as {{\"field\": \"author_id\"}}", .{});
            return error.InvalidDsl;
        }
        break :blk try compileBinding(c, &c.root_values, by_val, true, 0);
    };
    const inner_hits: u32 = if (co.get("inner_hits")) |ih| try common.expectU32(ih) else 1;
    c.collapse = .{ .binding = b, .inner_hits = inner_hits };
}

pub fn compileSelect(c: *Compiler, val: std.json.Value) !void {
    const so = try common.expectObject(val);
    if (so.count() > 256) {
        common.recordDiag("select exceeds maximum 256 projected fields", .{});
        return error.InvalidDsl;
    }
    var it = so.iterator();
    while (it.next()) |entry| {
        const name = entry.key_ptr.*;
        if (name.len == 0 or name.len > 256 or !std.unicode.utf8ValidateSlice(name)) {
            common.recordDiagKey(name, "select output name must be 1..256 bytes of valid UTF-8", .{});
            return error.InvalidDsl;
        }
        const ps = PathScope.push(name);
        defer ps.pop();
        const b = try compileBinding(c, &c.root_values, entry.value_ptr.*, true, 0);
        try c.select_names.append(c.sa, try c.sa.dupe(u8, name));
        try c.select_bindings.append(c.sa, b);
    }
}

pub fn compileSuggest(c: *Compiler, val: std.json.Value) !void {
    const so = try common.expectObject(val);
    var it = so.iterator();
    while (it.next()) |entry| {
        const name = entry.key_ptr.*;
        if (name.len == 0 or !std.unicode.utf8ValidateSlice(name)) {
            common.recordDiagKey(name, "suggest name must be non-empty UTF-8", .{});
            return error.InvalidDsl;
        }
        const ps = PathScope.push(name);
        defer ps.pop();
        const sgo = try common.expectObject(entry.value_ptr.*);
        try common.checkKeys(sgo, &.{ "field", "text", "mode", "size", "max_edits", "prefix_length", "transpositions" });
        const kind: search_values.SuggestKind = if (sgo.get("mode")) |mv| blk: {
            const ms = try common.expectString(mv);
            break :blk std.meta.stringToEnum(search_values.SuggestKind, ms) orelse {
                common.recordDiagKey("mode", "invalid suggest mode '{s}'; expected prefix, fuzzy, or fuzzy_prefix", .{ms});
                return error.InvalidDsl;
            };
        } else .prefix;
        try c.suggests.append(c.sa, .{
            .name = try c.sa.dupe(u8, name),
            .field = try c.sa.dupe(u8, try common.expectString(sgo.get("field") orelse {
                common.recordDiagKey("field", "missing required key 'field'", .{});
                return error.InvalidDsl;
            })),
            .text = try c.sa.dupe(u8, try common.expectString(sgo.get("text") orelse {
                common.recordDiagKey("text", "missing required key 'text'", .{});
                return error.InvalidDsl;
            })),
            .kind = kind,
            .size = if (sgo.get("size")) |sz| try common.expectU32(sz) else 5,
            .max_edits = if (sgo.get("max_edits")) |me| try common.expectU8(me) else 1,
            .prefix_length = if (sgo.get("prefix_length")) |pl| try common.expectU32(pl) else 0,
            .transpositions = if (sgo.get("transpositions")) |tr| try common.expectBool(tr) else true,
        });
    }
}
