//! Per-kind schema lowering for analyzed natural-language queries, `query_string`,
//! `multi_match`, `terms`, schema-inferred open/closed `range`, and `positions.{analyzed,at_least}`
//! (`DESIGN-QUERY-DSL §2.2, §5`).
//!
//! Runs on the coordinator per target kind BEFORE Phase-1 `gatherKindCorpusStats`
//! so every expanded token participates in exact distributed global BM25/IDF and
//! propagates identically to Phase-2 execution, highlighting, and score explanation.
//! Zero Core duplication: reuses `core/query/parser.zig`, `core/analysis/synonyms.zig`,
//! `core/query/prepare/token_graph.zig`, `core/time/datetime.zig`, and `core/values/typed.zig`.
const std = @import("std");
const A = std.mem.Allocator;
const logical = @import("../../protocol/search/query.zig");
const raw_filters = @import("../../protocol/search/filters.zig");
const raw_positions = @import("../../protocol/search/positions.zig");
const raw_expansion = @import("../../protocol/search/expansion.zig");
const raw_values = @import("../../protocol/search/values.zig");
const core_model = @import("wimble_kernel").query.model;
const core_parser = @import("wimble_kernel").query.parser;
const core_schema = @import("wimble_kernel").model.schema;
const core_analysis = @import("wimble_kernel").analysis.analyzer;
const core_synonyms = @import("wimble_kernel").analysis.synonyms;
const core_token_graph = @import("wimble_kernel").query.prepare.token_graph;
const core_datetime = @import("wimble_kernel").time.datetime;
const core_typed = @import("wimble_kernel").values.typed;
const core_float = @import("wimble_kernel").values.float;
const core_json_text = @import("wimble_kernel").json.text;
const core_json_fields = @import("wimble_kernel").json.fields;
const execution = @import("wimble_kernel").runtime.execution;
const core_corpus = @import("wimble_kernel").query.corpus;
const expansion_mod = @import("expansion.zig");
const Schema = @import("../source/schema.zig").Schema;

const DagBuilder = struct {
    a: A,
    nodes: std.ArrayList(logical.Node) = .empty,

    fn emit(self: *DagBuilder, node: logical.Node) !u32 {
        try execution.charge(1);
        const idx = std.math.cast(u32, self.nodes.items.len) orelse return error.QueryTooComplex;
        try self.nodes.append(self.a, node);
        return idx;
    }
};

fn isTypedNonLexicalTermField(schema: *const Schema, field_name: []const u8) bool {
    const found = lookupUserField(schema, field_name) orelse return false;
    return switch (found.def.type) {
        .u64, .i64, .date, .f64, .f32, .boolean, .ip => true,
        else => false,
    };
}

pub fn queryNeedsSchemaLowering(schema: *const Schema, q: logical.Query) bool {
    switch (q) {
        .term => |t| return isTypedNonLexicalTermField(schema, t.field),
        .plan => |p| {
            for (p.nodes) |node| {
                switch (node) {
                    .analyzed_match, .analyzed_phrase, .multi_match, .query_string, .terms, .range => return true,
                    .term => |t| if (isTypedNonLexicalTermField(schema, t.field)) return true,
                    .positions => |pos| {
                        for (pos.nodes) |pn| switch (pn) {
                            .analyzed, .at_least => return true,
                            else => {},
                        };
                    },
                    else => {},
                }
            }
            return false;
        },
        else => return false,
    }
}

/// Lower high-level logical query nodes against `schema` into primitive wire nodes
/// (`term`, `phrase`, `blended_terms`, `expansion`, `numeric_range`, `ip_range`, `boolean`, ...).
/// Allocations belong to the caller's query arena `a`.
pub fn lowerQuery(a: A, schema: *const Schema, q: logical.Query) !logical.Query {
    if (!queryNeedsSchemaLowering(schema, q)) return q;
    if (q == .term) {
        var b = DagBuilder{ .a = a };
        const root = try lowerTerm(&b, schema, q.term);
        const out_plan = logical.Plan{ .nodes = b.nodes.items, .root = root };
        try logical.validate(out_plan);
        return .{ .plan = out_plan };
    }
    const plan = q.plan;
    try logical.validate(plan);
    const used = try logical.reachable(a, plan);
    defer a.free(used);

    var b = DagBuilder{ .a = a };
    const map = try a.alloc(u32, plan.nodes.len);
    for (plan.nodes, used, map) |node, needed, *dst| {
        try execution.charge(1);
        if (!needed) {
            dst.* = try b.emit(.match_none);
            continue;
        }
        dst.* = switch (node) {
            .match_all, .match_none, .phrase, .exists, .expansion, .numeric_range, .ip_range, .point_range, .i64_point_range, .u64_point_range, .geo_box, .geo_distance, .geo_polygons, .geo_shape, .json_path, .json_nested, .blended_terms, .relation_ref, .membership_slot => try b.emit(node),
            .term => |t| try lowerTerm(&b, schema, t),
            .boolean => |v| blk: {
                const must = try remapRefs(a, map, v.must);
                const filter = try remapRefs(a, map, v.filter);
                const should = try remapRefs(a, map, v.should);
                const must_not = try remapRefs(a, map, v.must_not);
                break :blk try b.emit(.{ .boolean = .{
                    .must = must,
                    .filter = filter,
                    .should = should,
                    .must_not = must_not,
                    .minimum_should_match = v.minimum_should_match,
                } });
            },
            .boost => |v| try b.emit(.{ .boost = .{ .input = map[v.input], .factor = v.factor } }),
            .constant_score => |ref| try b.emit(.{ .constant_score = map[ref] }),
            .disjunction_max => |v| try b.emit(.{ .disjunction_max = .{
                .inputs = try remapRefs(a, map, v.inputs),
                .tie_breaker = v.tie_breaker,
            } }),
            .positions => |pos| try b.emit(.{ .positions = try lowerPositions(a, schema, pos) }),
            .analyzed_match => |am| try lowerAnalyzedMatch(&b, schema, am),
            .analyzed_phrase => |ap| try lowerAnalyzedPhrase(&b, schema, ap),
            .multi_match => |mm| try lowerMultiMatch(&b, schema, mm),
            .query_string => |qs| try lowerQueryString(&b, schema, qs),
            .terms => |tm| try lowerTerms(&b, schema, tm),
            .range => |rg| try lowerRange(&b, schema, rg),
        };
    }
    const out_plan = logical.Plan{
        .nodes = b.nodes.items,
        .root = map[plan.root],
        .similarity = plan.similarity,
    };
    try logical.validate(out_plan);
    return .{ .plan = out_plan };
}

fn remapRefs(a: A, map: []const u32, refs: []const u32) ![]const u32 {
    if (refs.len == 0) return &.{};
    const out = try a.alloc(u32, refs.len);
    for (refs, out) |r, *dst| dst.* = map[r];
    return out;
}

fn lookupUserField(schema: *const Schema, name: []const u8) ?struct { id: u16, def: core_schema.FieldDef } {
    const ns = schema.native.borrow();
    const id = ns.fieldByName(name) orelse return null;
    if (id >= schema.user_fields) return null;
    return .{ .id = id, .def = ns.field(id) };
}

fn analyzeFieldTokens(
    a: A,
    ns: *const core_schema.Schema,
    fid: u16,
    def: core_schema.FieldDef,
    text: []const u8,
    use_synonyms: bool,
) !struct { tokens: []const core_analysis.PositionedToken, expanded: bool } {
    const analyzer = try ns.configureAnalyzer(a, def);
    const raw = try core_analysis.tokenizeAll(a, &analyzer, text);
    if (raw.len == 0) return .{ .tokens = &.{}, .expanded = false };
    if (use_synonyms) {
        if (ns.synonymMap(fid)) |syn_map| {
            const exp = try syn_map.expandRequest(a, raw, def.synonym_keep_original, .{});
            return .{ .tokens = exp.tokens, .expanded = exp.changed };
        }
    }
    return .{ .tokens = raw, .expanded = false };
}

fn lowerAnalyzedMatch(b: *DagBuilder, schema: *const Schema, am: logical.AnalyzedMatch) !u32 {
    const found = lookupUserField(schema, am.field) orelse return b.emit(.match_none);
    const ns = schema.native.borrow();
    if (!found.def.indexed) return b.emit(.match_none);

    if (found.def.type == .string) {
        if (am.text.len == 0) return b.emit(.match_none);
        if (am.fuzziness > 0) {
            return b.emit(.{ .expansion = .{
                .field = am.field,
                .kind = .fuzzy,
                .text = am.text,
                .max_edits = am.fuzziness,
                .prefix_length = am.prefix_length,
                .limit = 50,
                .rewrite = .top_terms_blended,
            } });
        }
        return b.emit(.{ .term = .{ .field = am.field, .value = am.text } });
    }
    if (found.def.type != .text) return error.FieldTypeMismatch;

    const analyzed = try analyzeFieldTokens(b.a, ns, found.id, found.def, am.text, am.synonyms);
    if (analyzed.tokens.len == 0) return b.emit(.match_none);

    // Synonym-expanded token graph: delegate to Core `token_graph` or `parser.matchText`
    // when fuzziness == 0 and no custom MSM is required so multi-token synonyms stay exact.
    if (analyzed.expanded and am.fuzziness == 0 and am.minimum_should_match == null) {
        const core_q = try core_parser.matchText(b.a, ns, found.id, am.text, .{
            .mode = if (am.operator == .and_op) .all else .any,
        });
        return convertCoreNode(b, schema, core_q.root);
    }

    // Group tokens by position so stacked tokens (e.g. synonyms or compound outputs) blend at the same slot.
    var pos_nodes: std.ArrayList(u32) = .empty;
    var i: usize = 0;
    while (i < analyzed.tokens.len) {
        const pos = analyzed.tokens[i].pos;
        var j = i + 1;
        while (j < analyzed.tokens.len and analyzed.tokens[j].pos == pos) : (j += 1) {}
        const group = analyzed.tokens[i..j];
        const slot_id = if (am.fuzziness > 0) blk_f: {
            if (group.len == 1) {
                break :blk_f try b.emit(.{ .expansion = .{
                    .field = am.field,
                    .kind = .fuzzy,
                    .text = try b.a.dupe(u8, group[0].text),
                    .max_edits = am.fuzziness,
                    .prefix_length = am.prefix_length,
                    .limit = 50,
                    .rewrite = .top_terms_blended,
                } });
            }
            const sub = try b.a.alloc(u32, group.len);
            for (group, sub) |tok, *dst| {
                dst.* = try b.emit(.{ .expansion = .{
                    .field = am.field,
                    .kind = .fuzzy,
                    .text = try b.a.dupe(u8, tok.text),
                    .max_edits = am.fuzziness,
                    .prefix_length = am.prefix_length,
                    .limit = 50,
                    .rewrite = .top_terms_blended,
                } });
            }
            break :blk_f try b.emit(.{ .boolean = .{ .should = sub } });
        } else if (group.len == 1)
            try b.emit(.{ .term = .{ .field = am.field, .value = try b.a.dupe(u8, group[0].text) } })
        else blk_b: {
            const wterms = try b.a.alloc(logical.WeightedTerm, group.len);
            for (group, wterms) |tok, *dst| dst.* = .{ .term = try b.a.dupe(u8, tok.text), .boost = 1.0 };
            break :blk_b try b.emit(.{ .blended_terms = .{ .field = am.field, .terms = wterms } });
        };
        try pos_nodes.append(b.a, slot_id);
        i = j;
    }

    if (am.operator == .and_op) {
        if (am.minimum_should_match != null) return error.InvalidQuery;
        if (pos_nodes.items.len == 1) return pos_nodes.items[0];
        return b.emit(.{ .boolean = .{ .must = pos_nodes.items } });
    }
    if (am.minimum_should_match) |m| {
        if (m == 0) {
            const ma = try b.emit(.match_all);
            return b.emit(.{ .boolean = .{
                .filter = try b.a.dupe(u32, &.{ma}),
                .should = pos_nodes.items,
                .minimum_should_match = 0,
            } });
        }
        if (m > pos_nodes.items.len) return b.emit(.match_none);
    }
    if (pos_nodes.items.len == 1) return pos_nodes.items[0];
    return b.emit(.{ .boolean = .{ .should = pos_nodes.items, .minimum_should_match = am.minimum_should_match } });
}

fn lowerAnalyzedPhrase(b: *DagBuilder, schema: *const Schema, ap: logical.AnalyzedPhrase) !u32 {
    const found = lookupUserField(schema, ap.field) orelse return b.emit(.match_none);
    const ns = schema.native.borrow();
    if (!found.def.indexed) return b.emit(.match_none);
    if (found.def.type == .string) {
        if (ap.text.len == 0) return b.emit(.match_none);
        return b.emit(.{ .term = .{ .field = ap.field, .value = ap.text } });
    }
    if (found.def.type != .text) return error.FieldTypeMismatch;
    if (!found.def.positions) return error.FieldTypeMismatch;

    const analyzed = try analyzeFieldTokens(b.a, ns, found.id, found.def, ap.text, ap.synonyms);
    if (analyzed.tokens.len == 0) return b.emit(.match_none);
    const core_node = try core_token_graph.phrase(b.a, found.id, analyzed.tokens, ap.slop, .{});
    return convertCoreNode(b, schema, core_node);
}

fn lowerMultiMatch(b: *DagBuilder, schema: *const Schema, mm: logical.MultiMatch) !u32 {
    if (mm.mode == .cross_fields) {
        return lowerCrossFieldsMultiMatch(b, schema, mm);
    }
    var branch_ids: std.ArrayList(u32) = .empty;
    for (mm.fields) |wf| {
        const sub = try lowerAnalyzedMatch(b, schema, .{
            .field = wf.field,
            .text = mm.text,
            .operator = mm.operator,
            .minimum_should_match = mm.minimum_should_match,
            .fuzziness = mm.fuzziness,
            .prefix_length = mm.prefix_length,
            .synonyms = mm.synonyms,
        });
        if (b.nodes.items[sub] == .match_none) continue;
        const boosted = if (wf.boost != 1.0)
            try b.emit(.{ .boost = .{ .input = sub, .factor = wf.boost } })
        else
            sub;
        try branch_ids.append(b.a, boosted);
    }
    if (branch_ids.items.len == 0) return b.emit(.match_none);
    if (branch_ids.items.len == 1) return branch_ids.items[0];
    return switch (mm.mode) {
        .best_fields => b.emit(.{ .disjunction_max = .{ .inputs = branch_ids.items, .tie_breaker = mm.tie_breaker } }),
        .most_fields => b.emit(.{ .boolean = .{ .should = branch_ids.items } }),
        .cross_fields => unreachable,
    };
}

/// Term-centric `cross_fields` lowering: each query token position can match in ANY target field
/// (using per-term `disjunction_max` across fields), then term positions combine via `AND` or `OR`/`MSM`.
fn lowerCrossFieldsMultiMatch(b: *DagBuilder, schema: *const Schema, mm: logical.MultiMatch) !u32 {
    const ns = schema.native.borrow();
    const FieldToks = struct {
        wf: logical.WeightedField,
        tokens: []const core_analysis.PositionedToken,
        is_string: bool,
    };
    var active: std.ArrayList(FieldToks) = .empty;
    var max_slots: usize = 0;
    for (mm.fields) |wf| {
        const found = lookupUserField(schema, wf.field) orelse continue;
        if (!found.def.indexed) continue;
        if (found.def.type == .string) {
            if (mm.text.len == 0) continue;
            const single = try b.a.alloc(core_analysis.PositionedToken, 1);
            single[0] = .{ .text = mm.text, .pos = 0, .position_length = 1, .start = 0, .end = @intCast(mm.text.len) };
            try active.append(b.a, .{ .wf = wf, .tokens = single, .is_string = true });
            max_slots = @max(max_slots, 1);
        } else if (found.def.type == .text) {
            const analyzed = try analyzeFieldTokens(b.a, ns, found.id, found.def, mm.text, mm.synonyms);
            if (analyzed.tokens.len == 0) continue;
            var slots: usize = 0;
            var prev_pos: ?u32 = null;
            for (analyzed.tokens) |tok| {
                if (prev_pos == null or tok.pos != prev_pos.?) {
                    slots += 1;
                    prev_pos = tok.pos;
                }
            }
            try active.append(b.a, .{ .wf = wf, .tokens = analyzed.tokens, .is_string = false });
            max_slots = @max(max_slots, slots);
        } else {
            return error.FieldTypeMismatch;
        }
    }
    if (active.items.len == 0 or max_slots == 0) return b.emit(.match_none);

    var term_clauses: std.ArrayList(u32) = .empty;
    for (0..max_slots) |slot_ord| {
        var per_field: std.ArrayList(u32) = .empty;
        for (active.items) |ft| {
            // Find tokens belonging to `slot_ord`-th distinct position in `ft.tokens`.
            var cur_ord: usize = 0;
            var i: usize = 0;
            while (i < ft.tokens.len) {
                const pos = ft.tokens[i].pos;
                var j = i + 1;
                while (j < ft.tokens.len and ft.tokens[j].pos == pos) : (j += 1) {}
                if (cur_ord == slot_ord) {
                    const group = ft.tokens[i..j];
                    const leaf = if (mm.fuzziness > 0) blk_f: {
                        const sub = try b.a.alloc(u32, group.len);
                        for (group, sub) |tok, *dst| {
                            dst.* = try b.emit(.{ .expansion = .{
                                .field = ft.wf.field,
                                .kind = .fuzzy,
                                .text = try b.a.dupe(u8, tok.text),
                                .max_edits = mm.fuzziness,
                                .prefix_length = mm.prefix_length,
                                .limit = 50,
                                .rewrite = .top_terms_blended,
                            } });
                        }
                        break :blk_f if (sub.len == 1) sub[0] else try b.emit(.{ .boolean = .{ .should = sub } });
                    } else if (group.len == 1)
                        try b.emit(.{ .term = .{ .field = ft.wf.field, .value = try b.a.dupe(u8, group[0].text) } })
                    else blk_b: {
                        const wterms = try b.a.alloc(logical.WeightedTerm, group.len);
                        for (group, wterms) |tok, *dst| dst.* = .{ .term = try b.a.dupe(u8, tok.text), .boost = 1.0 };
                        break :blk_b try b.emit(.{ .blended_terms = .{ .field = ft.wf.field, .terms = wterms } });
                    };
                    const boosted = if (ft.wf.boost != 1.0)
                        try b.emit(.{ .boost = .{ .input = leaf, .factor = ft.wf.boost } })
                    else
                        leaf;
                    try per_field.append(b.a, boosted);
                    break;
                }
                cur_ord += 1;
                i = j;
            }
        }
        if (per_field.items.len == 0) continue;
        const clause = if (per_field.items.len == 1)
            per_field.items[0]
        else
            try b.emit(.{ .disjunction_max = .{ .inputs = per_field.items, .tie_breaker = mm.tie_breaker } });
        try term_clauses.append(b.a, clause);
    }

    if (term_clauses.items.len == 0) return b.emit(.match_none);
    if (mm.operator == .and_op) {
        if (mm.minimum_should_match != null) return error.InvalidQuery;
        if (term_clauses.items.len == 1) return term_clauses.items[0];
        return b.emit(.{ .boolean = .{ .must = term_clauses.items } });
    }
    if (mm.minimum_should_match) |m| {
        if (m == 0) {
            const ma = try b.emit(.match_all);
            return b.emit(.{ .boolean = .{
                .filter = try b.a.dupe(u32, &.{ma}),
                .should = term_clauses.items,
                .minimum_should_match = 0,
            } });
        }
        if (m > term_clauses.items.len) return b.emit(.match_none);
    }
    if (term_clauses.items.len == 1) return term_clauses.items[0];
    return b.emit(.{ .boolean = .{ .should = term_clauses.items, .minimum_should_match = mm.minimum_should_match } });
}

fn lowerQueryString(b: *DagBuilder, schema: *const Schema, qs: logical.QueryString) !u32 {
    const ns = schema.native.borrow();
    const DefaultField = @typeInfo(@FieldType(core_parser.Options, "default_fields")).pointer.child;
    var default_fields: std.ArrayList(DefaultField) = .empty;
    if (qs.fields.len != 0) {
        for (qs.fields) |wf| {
            const found = lookupUserField(schema, wf.field) orelse continue;
            if (!found.def.indexed or (found.def.type != .text and found.def.type != .string)) continue;
            try default_fields.append(b.a, .{ .field = found.id, .boost = wf.boost });
        }
        if (default_fields.items.len == 0) return b.emit(.match_none);
    } else {
        // Restrict default fields strictly to user lexical fields (exclude internal `_key` etc.).
        var fid: u16 = 0;
        while (fid < schema.user_fields) : (fid += 1) {
            const def = ns.field(fid);
            if (def.indexed and (def.type == .text or def.type == .string)) {
                try default_fields.append(b.a, .{ .field = fid, .boost = 1.0 });
            }
        }
    }
    var empty_syn_map = try core_synonyms.Map.init(b.a, &.{}, .{});
    defer empty_syn_map.deinit();
    var syn_overrides: std.ArrayList(core_parser.SynonymBinding) = .empty;
    if (!qs.synonyms) {
        var fid: u16 = 0;
        while (fid < schema.user_fields) : (fid += 1) {
            if (ns.synonymMap(fid) != null) {
                try syn_overrides.append(b.a, .{ .field = fid, .map = &empty_syn_map, .keep_original = true });
            }
        }
    }
    const core_q = try core_parser.parseWithOptions(b.a, ns, qs.text, .{
        .default_operator = if (qs.default_operator == .and_op) .all else .any,
        .default_fields = default_fields.items,
        .field_tie_breaker = qs.tie_breaker,
        .fuzzy_max_expansions = qs.fuzzy_max_expansions,
        .synonyms = syn_overrides.items,
    });
    return convertCoreNode(b, schema, core_q.root);
}

fn lowerTypedTermValue(b: *DagBuilder, field: []const u8, ft: core_schema.FieldType, val: []const u8) !u32 {
    return switch (ft) {
        .string, .text => b.emit(.{ .term = .{ .field = field, .value = val } }),
        .u64 => blk: {
            const n = std.fmt.parseInt(u64, val, 10) catch return error.InvalidSearchRequest;
            break :blk b.emit(.{ .numeric_range = .{ .field = field, .min = .{ .u64 = n }, .max = .{ .u64 = n } } });
        },
        .i64 => blk: {
            const n = std.fmt.parseInt(i64, val, 10) catch return error.InvalidSearchRequest;
            break :blk b.emit(.{ .numeric_range = .{ .field = field, .min = .{ .i64 = n }, .max = .{ .i64 = n } } });
        },
        .date => blk: {
            const n = std.fmt.parseInt(i64, val, 10) catch (core_datetime.parse(val) catch return error.InvalidSearchRequest);
            break :blk b.emit(.{ .numeric_range = .{ .field = field, .min = .{ .date = n }, .max = .{ .date = n } } });
        },
        .f64 => blk: {
            const n = std.fmt.parseFloat(f64, val) catch return error.InvalidSearchRequest;
            if (!std.math.isFinite(n)) return error.InvalidSearchRequest;
            break :blk b.emit(.{ .numeric_range = .{ .field = field, .min = .{ .f64 = n }, .max = .{ .f64 = n } } });
        },
        .f32 => blk: {
            const n = std.fmt.parseFloat(f32, val) catch return error.InvalidSearchRequest;
            if (!std.math.isFinite(n)) return error.InvalidSearchRequest;
            break :blk b.emit(.{ .numeric_range = .{ .field = field, .min = .{ .f32 = n }, .max = .{ .f32 = n } } });
        },
        .boolean => blk: {
            const bv = if (std.mem.eql(u8, val, "true")) true else if (std.mem.eql(u8, val, "false")) false else return error.InvalidSearchRequest;
            break :blk b.emit(.{ .numeric_range = .{ .field = field, .min = .{ .boolean = bv }, .max = .{ .boolean = bv } } });
        },
        .ip => blk: {
            const addr = core_typed.ip(val) catch return error.InvalidSearchRequest;
            break :blk b.emit(.{ .ip_range = .{ .field = field, .min = addr, .max = addr } });
        },
        else => error.FieldTypeMismatch,
    };
}

fn lowerTerm(b: *DagBuilder, schema: *const Schema, t: logical.Term) !u32 {
    const found = lookupUserField(schema, t.field) orelse return b.emit(.{ .term = t });
    return switch (found.def.type) {
        .u64, .i64, .date, .f64, .f32, .boolean, .ip => lowerTypedTermValue(b, t.field, found.def.type, t.value),
        else => b.emit(.{ .term = t }),
    };
}

fn lowerTerms(b: *DagBuilder, schema: *const Schema, tm: logical.Terms) !u32 {
    const found = lookupUserField(schema, tm.field) orelse return b.emit(.match_none);
    if (tm.values.len == 0) return b.emit(.match_none);

    var clauses: std.ArrayList(u32) = .empty;
    for (tm.values) |val| {
        const node_id = try lowerTypedTermValue(b, tm.field, found.def.type, val);
        try clauses.append(b.a, node_id);
    }
    const inner = if (clauses.items.len == 1) clauses.items[0] else try b.emit(.{ .boolean = .{ .should = clauses.items } });
    return b.emit(.{ .constant_score = inner });
}

fn lowerU64Bound(v: logical.RangeValue, is_lower: bool, inclusive: bool) !?u64 {
    switch (v) {
        .unsigned => |u| {
            if (is_lower) {
                if (inclusive) return u;
                if (u == std.math.maxInt(u64)) return null;
                return u + 1;
            } else {
                if (inclusive) return u;
                if (u == 0) return null;
                return u - 1;
            }
        },
        .signed => |s| {
            if (s < 0) return if (is_lower) 0 else null;
            const u: u64 = @intCast(s);
            return lowerU64Bound(.{ .unsigned = u }, is_lower, inclusive);
        },
        .float => |f| {
            if (!std.math.isFinite(f)) return error.InvalidSearchRequest;
            const max_u64_f: f64 = 18446744073709551616.0; // 2^64 exact in IEEE-754
            if (is_lower) {
                if (f < 0.0) return 0;
                if (f >= max_u64_f) return null;
                if (inclusive) {
                    const c = @ceil(f);
                    if (c >= max_u64_f) return null;
                    return @intFromFloat(c);
                } else {
                    const fl = @floor(f);
                    if (fl >= 18446744073709551615.0) return null;
                    const base: u64 = @intFromFloat(fl);
                    if (base == std.math.maxInt(u64)) return null;
                    return base + 1;
                }
            } else {
                if (f < 0.0) return null;
                if (f >= max_u64_f) return std.math.maxInt(u64);
                if (inclusive) {
                    const fl = @floor(f);
                    if (fl >= max_u64_f) return std.math.maxInt(u64);
                    return @intFromFloat(fl);
                } else {
                    const c = @ceil(f);
                    if (c <= 0.0) return null;
                    if (c >= max_u64_f) return std.math.maxInt(u64);
                    return @as(u64, @intFromFloat(c)) - 1;
                }
            }
        },
        .string => |s| {
            if (std.fmt.parseInt(u64, s, 10)) |u| {
                return lowerU64Bound(.{ .unsigned = u }, is_lower, inclusive);
            } else |_| {}
            if (std.fmt.parseInt(i64, s, 10)) |si| {
                return lowerU64Bound(.{ .signed = si }, is_lower, inclusive);
            } else |_| return error.InvalidSearchRequest;
        },
        else => return error.FieldTypeMismatch,
    }
}

fn lowerI64Bound(v: logical.RangeValue, is_lower: bool, inclusive: bool, allow_rfc3339: bool) !?i64 {
    switch (v) {
        .signed => |s| {
            if (is_lower) {
                if (inclusive) return s;
                if (s == std.math.maxInt(i64)) return null;
                return s + 1;
            } else {
                if (inclusive) return s;
                if (s == std.math.minInt(i64)) return null;
                return s - 1;
            }
        },
        .unsigned => |u| {
            if (u > @as(u64, std.math.maxInt(i64))) {
                return if (is_lower) null else std.math.maxInt(i64);
            }
            return lowerI64Bound(.{ .signed = @intCast(u) }, is_lower, inclusive, allow_rfc3339);
        },
        .float => |f| {
            if (!std.math.isFinite(f)) return error.InvalidSearchRequest;
            const min_i64_f: f64 = -9223372036854775808.0; // -2^63 exact
            const max_i64_plus1_f: f64 = 9223372036854775808.0; // +2^63 exact
            if (is_lower) {
                if (f < min_i64_f) return std.math.minInt(i64);
                if (f >= max_i64_plus1_f) return null;
                if (inclusive) {
                    const c = @ceil(f);
                    if (c >= max_i64_plus1_f) return null;
                    return @intFromFloat(c);
                } else {
                    const fl = @floor(f);
                    if (fl >= max_i64_plus1_f) return null;
                    const base: i64 = @intFromFloat(fl);
                    if (base == std.math.maxInt(i64)) return null;
                    return base + 1;
                }
            } else {
                if (f < min_i64_f) return null;
                if (f >= max_i64_plus1_f) return std.math.maxInt(i64);
                if (inclusive) {
                    const fl = @floor(f);
                    if (fl >= max_i64_plus1_f) return std.math.maxInt(i64);
                    return @intFromFloat(fl);
                } else {
                    const c = @ceil(f);
                    if (c <= min_i64_f) return null;
                    if (c >= max_i64_plus1_f) return std.math.maxInt(i64);
                    return @as(i64, @intFromFloat(c)) - 1;
                }
            }
        },
        .string => |s| {
            if (std.fmt.parseInt(i64, s, 10)) |si| {
                return lowerI64Bound(.{ .signed = si }, is_lower, inclusive, allow_rfc3339);
            } else |_| {}
            if (allow_rfc3339) {
                const dt = core_datetime.parse(s) catch return error.InvalidSearchRequest;
                return lowerI64Bound(.{ .signed = dt }, is_lower, inclusive, false);
            }
            return error.InvalidSearchRequest;
        },
        else => return error.FieldTypeMismatch,
    }
}

fn coerceF64(v: logical.RangeValue) !f64 {
    const out: f64 = switch (v) {
        .float => |f| f,
        .signed => |s| @floatFromInt(s),
        .unsigned => |u| @floatFromInt(u),
        .string => |s| std.fmt.parseFloat(f64, s) catch return error.InvalidSearchRequest,
        else => return error.FieldTypeMismatch,
    };
    if (!std.math.isFinite(out)) return error.InvalidSearchRequest;
    return out;
}

fn lowerF64Bound(v: logical.RangeValue, is_lower: bool, inclusive: bool) !?f64 {
    switch (v) {
        .signed => |s| {
            var f: f64 = @floatFromInt(s);
            const fi: i128 = @intFromFloat(f);
            const cmp = std.math.order(fi, @as(i128, s));
            if (is_lower) {
                if (cmp == .lt or (cmp == .eq and !inclusive)) {
                    f = nextUpF64(f) orelse return null;
                }
            } else {
                if (cmp == .gt or (cmp == .eq and !inclusive)) {
                    f = nextDownF64(f) orelse return null;
                }
            }
            return f;
        },
        .unsigned => |u| {
            var f: f64 = @floatFromInt(u);
            const fu: u128 = @intFromFloat(f);
            const cmp = std.math.order(fu, @as(u128, u));
            if (is_lower) {
                if (cmp == .lt or (cmp == .eq and !inclusive)) {
                    f = nextUpF64(f) orelse return null;
                }
            } else {
                if (cmp == .gt or (cmp == .eq and !inclusive)) {
                    f = nextDownF64(f) orelse return null;
                }
            }
            return f;
        },
        else => {
            const f = try coerceF64(v);
            if (inclusive) return f;
            return if (is_lower) nextUpF64(f) else nextDownF64(f);
        },
    }
}

fn lowerF32Bound(v: logical.RangeValue, is_lower: bool, inclusive: bool) !?f32 {
    switch (v) {
        .signed => |s| {
            var f: f32 = @floatFromInt(s);
            const fi: i128 = @intFromFloat(f);
            const cmp = std.math.order(fi, @as(i128, s));
            if (is_lower) {
                if (cmp == .lt or (cmp == .eq and !inclusive)) {
                    f = nextUpF32(f) orelse return null;
                }
            } else {
                if (cmp == .gt or (cmp == .eq and !inclusive)) {
                    f = nextDownF32(f) orelse return null;
                }
            }
            return f;
        },
        .unsigned => |u| {
            var f: f32 = @floatFromInt(u);
            const fu: u128 = @intFromFloat(f);
            const cmp = std.math.order(fu, @as(u128, u));
            if (is_lower) {
                if (cmp == .lt or (cmp == .eq and !inclusive)) {
                    f = nextUpF32(f) orelse return null;
                }
            } else {
                if (cmp == .gt or (cmp == .eq and !inclusive)) {
                    f = nextDownF32(f) orelse return null;
                }
            }
            return f;
        },
        else => {
            const d = try coerceF64(v);
            const max_f32: f64 = std.math.floatMax(f32);
            if (is_lower) {
                if (d > max_f32 or (d == max_f32 and !inclusive)) return null;
                if (d < -max_f32) return -std.math.floatMax(f32);
                var f: f32 = @floatCast(d);
                const fd: f64 = f;
                if (fd < d or (fd == d and !inclusive)) {
                    f = nextUpF32(f) orelse return null;
                }
                return f;
            } else {
                if (d < -max_f32 or (d == -max_f32 and !inclusive)) return null;
                if (d > max_f32) return std.math.floatMax(f32);
                var f: f32 = @floatCast(d);
                const fd: f64 = f;
                if (fd > d or (fd == d and !inclusive)) {
                    f = nextDownF32(f) orelse return null;
                }
                return f;
            }
        },
    }
}

fn nextUpF64(x: f64) ?f64 {
    if (x == std.math.floatMax(f64)) return null;
    if (x == 0.0) return std.math.floatTrueMin(f64);
    const enc = core_float.encode(x);
    const next = core_float.decode(enc + 1);
    return if (std.math.isFinite(next)) next else null;
}

fn nextDownF64(x: f64) ?f64 {
    if (x == -std.math.floatMax(f64)) return null;
    if (x == 0.0) return -std.math.floatTrueMin(f64);
    const enc = core_float.encode(x);
    const prev = core_float.decode(enc - 1);
    return if (std.math.isFinite(prev)) prev else null;
}

fn nextUpF32(x: f32) ?f32 {
    if (x == std.math.floatMax(f32)) return null;
    if (x == 0.0) return std.math.floatTrueMin(f32);
    const bits: u32 = @bitCast(x);
    const next: f32 = @bitCast(if (x > 0) bits + 1 else bits - 1);
    return if (std.math.isFinite(next)) next else null;
}

fn nextDownF32(x: f32) ?f32 {
    if (x == -std.math.floatMax(f32)) return null;
    if (x == 0.0) return -std.math.floatTrueMin(f32);
    const bits: u32 = @bitCast(x);
    const prev: f32 = @bitCast(if (x > 0) bits - 1 else bits + 1);
    return if (std.math.isFinite(prev)) prev else null;
}

fn incIp(ip: [16]u8) ?[16]u8 {
    var out = ip;
    var i: usize = 16;
    while (i > 0) {
        i -= 1;
        if (out[i] < 255) {
            out[i] += 1;
            return out;
        }
        out[i] = 0;
    }
    return null;
}

fn decIp(ip: [16]u8) ?[16]u8 {
    var out = ip;
    var i: usize = 16;
    while (i > 0) {
        i -= 1;
        if (out[i] > 0) {
            out[i] -= 1;
            return out;
        }
        out[i] = 255;
    }
    return null;
}

fn lowerRange(b: *DagBuilder, schema: *const Schema, rg: logical.Range) !u32 {
    const found = lookupUserField(schema, rg.field) orelse return b.emit(.match_none);
    if (rg.explicit_kind) |ek| {
        if (ek != .auto and !kindMatchesFieldType(ek, found.def.type)) return error.FieldTypeMismatch;
    }
    switch (found.def.type) {
        .u64 => {
            var min_v: u64 = 0;
            var max_v: u64 = std.math.maxInt(u64);
            if (rg.lower) |lb| {
                min_v = (try lowerU64Bound(lb.value, true, lb.inclusive)) orelse return b.emit(.match_none);
            }
            if (rg.upper) |ub| {
                max_v = (try lowerU64Bound(ub.value, false, ub.inclusive)) orelse return b.emit(.match_none);
            }
            if (min_v > max_v) return b.emit(.match_none);
            return b.emit(.{ .numeric_range = .{ .field = rg.field, .min = .{ .u64 = min_v }, .max = .{ .u64 = max_v } } });
        },
        .i64 => {
            var min_v: i64 = std.math.minInt(i64);
            var max_v: i64 = std.math.maxInt(i64);
            if (rg.lower) |lb| {
                min_v = (try lowerI64Bound(lb.value, true, lb.inclusive, false)) orelse return b.emit(.match_none);
            }
            if (rg.upper) |ub| {
                max_v = (try lowerI64Bound(ub.value, false, ub.inclusive, false)) orelse return b.emit(.match_none);
            }
            if (min_v > max_v) return b.emit(.match_none);
            return b.emit(.{ .numeric_range = .{ .field = rg.field, .min = .{ .i64 = min_v }, .max = .{ .i64 = max_v } } });
        },
        .date => {
            var min_v: i64 = std.math.minInt(i64);
            var max_v: i64 = std.math.maxInt(i64);
            if (rg.lower) |lb| {
                min_v = (try lowerI64Bound(lb.value, true, lb.inclusive, true)) orelse return b.emit(.match_none);
            }
            if (rg.upper) |ub| {
                max_v = (try lowerI64Bound(ub.value, false, ub.inclusive, true)) orelse return b.emit(.match_none);
            }
            if (min_v > max_v) return b.emit(.match_none);
            return b.emit(.{ .numeric_range = .{ .field = rg.field, .min = .{ .date = min_v }, .max = .{ .date = max_v } } });
        },
        .f64 => {
            var min_v: f64 = -std.math.floatMax(f64);
            var max_v: f64 = std.math.floatMax(f64);
            if (rg.lower) |lb| {
                min_v = (try lowerF64Bound(lb.value, true, lb.inclusive)) orelse return b.emit(.match_none);
            }
            if (rg.upper) |ub| {
                max_v = (try lowerF64Bound(ub.value, false, ub.inclusive)) orelse return b.emit(.match_none);
            }
            if (min_v > max_v) return b.emit(.match_none);
            return b.emit(.{ .numeric_range = .{ .field = rg.field, .min = .{ .f64 = min_v }, .max = .{ .f64 = max_v } } });
        },
        .f32 => {
            var min_v: f32 = -std.math.floatMax(f32);
            var max_v: f32 = std.math.floatMax(f32);
            if (rg.lower) |lb| {
                min_v = (try lowerF32Bound(lb.value, true, lb.inclusive)) orelse return b.emit(.match_none);
            }
            if (rg.upper) |ub| {
                max_v = (try lowerF32Bound(ub.value, false, ub.inclusive)) orelse return b.emit(.match_none);
            }
            if (min_v > max_v) return b.emit(.match_none);
            return b.emit(.{ .numeric_range = .{ .field = rg.field, .min = .{ .f32 = min_v }, .max = .{ .f32 = max_v } } });
        },
        .boolean => {
            var min_v: u8 = 0;
            var max_v: u8 = 1;
            if (rg.lower) |lb| {
                if (lb.value != .boolean) return error.FieldTypeMismatch;
                const v: u8 = @intFromBool(lb.value.boolean);
                min_v = if (lb.inclusive) v else v + 1;
            }
            if (rg.upper) |ub| {
                if (ub.value != .boolean) return error.FieldTypeMismatch;
                const v: u8 = @intFromBool(ub.value.boolean);
                if (!ub.inclusive and v == 0) return b.emit(.match_none);
                max_v = if (ub.inclusive) v else v - 1;
            }
            if (min_v > max_v or min_v > 1) return b.emit(.match_none);
            return b.emit(.{ .numeric_range = .{ .field = rg.field, .min = .{ .boolean = min_v != 0 }, .max = .{ .boolean = max_v != 0 } } });
        },
        .ip => {
            var min_v: [16]u8 = @splat(0);
            var max_v: [16]u8 = @splat(0xff);
            if (rg.lower) |lb| {
                if (lb.value != .string) return error.FieldTypeMismatch;
                const v = core_typed.ip(lb.value.string) catch return error.InvalidSearchRequest;
                min_v = if (lb.inclusive) v else (incIp(v) orelse return b.emit(.match_none));
            }
            if (rg.upper) |ub| {
                if (ub.value != .string) return error.FieldTypeMismatch;
                const v = core_typed.ip(ub.value.string) catch return error.InvalidSearchRequest;
                max_v = if (ub.inclusive) v else (decIp(v) orelse return b.emit(.match_none));
            }
            if (std.mem.order(u8, &min_v, &max_v) == .gt) return b.emit(.match_none);
            return b.emit(.{ .ip_range = .{ .field = rg.field, .min = min_v, .max = max_v } });
        },
        .string, .text => {
            const lo_s: []const u8 = if (rg.lower) |lb| switch (lb.value) {
                .string => |s| s,
                else => return error.FieldTypeMismatch,
            } else "";
            const hi_s: []const u8 = if (rg.upper) |ub| switch (ub.value) {
                .string => |s| s,
                else => return error.FieldTypeMismatch,
            } else "";
            return b.emit(.{ .expansion = .{
                .field = rg.field,
                .kind = .range,
                .limit = 1024,
                .text = lo_s,
                .upper = hi_s,
                .include_lower = if (rg.lower) |lb| lb.inclusive else true,
                .include_upper = if (rg.upper) |ub| ub.inclusive else true,
                .lower_unbounded = rg.lower == null,
                .upper_unbounded = rg.upper == null,
                .rewrite = .constant_score,
            } });
        },
        else => return error.FieldTypeMismatch,
    }
}

fn kindMatchesFieldType(k: raw_values.Kind, ft: core_schema.FieldType) bool {
    return switch (ft) {
        .u64 => k == .u64,
        .i64 => k == .i64,
        .f64 => k == .f64,
        .f32 => k == .f32,
        .boolean => k == .boolean,
        .date => k == .date,
        .string, .text => k == .string,
        .ip => k == .ip,
        else => false,
    };
}

const max_positions_lowered_nodes: usize = 4096;

const PosFieldKey = struct {
    idx: u32,
    field: []const u8,
};

const PosFieldCtx = struct {
    pub fn hash(_: @This(), k: PosFieldKey) u64 {
        var h = std.hash.Wyhash.init(k.idx);
        h.update(k.field);
        return h.final();
    }
    pub fn eql(_: @This(), a_k: PosFieldKey, b_k: PosFieldKey) bool {
        return a_k.idx == b_k.idx and std.mem.eql(u8, a_k.field, b_k.field);
    }
};

/// Lower `.analyzed` and `.at_least` nodes inside `positions.Query` into primitive
/// `positions.Node`s (`.term`, `.positioned`, `.phrase`, `.or_sources`, `.near`),
/// propagating enclosing `.field_mask` field context top-down and capping total
/// lowered nodes at `max_positions_lowered_nodes` (matching Core).
fn lowerPositions(a: A, schema: *const Schema, q: raw_positions.Query) !raw_positions.Query {
    const ns = schema.native.borrow();
    const Lowerer = struct {
        a: A,
        schema: *const Schema,
        ns: *const core_schema.Schema,
        q: raw_positions.Query,
        out_nodes: std.ArrayList(raw_positions.Node) = .empty,
        memo: std.HashMapUnmanaged(PosFieldKey, u32, PosFieldCtx, 80) = .empty,

        fn emit(self: *@This(), node: raw_positions.Node) !u32 {
            try execution.charge(1);
            if (self.out_nodes.items.len >= max_positions_lowered_nodes) return error.QueryTooComplex;
            const idx = std.math.cast(u32, self.out_nodes.items.len) orelse return error.QueryTooComplex;
            try self.out_nodes.append(self.a, node);
            return idx;
        }

        fn lowerSlice(self: *@This(), refs: []const u32, active_field: []const u8) anyerror![]const u32 {
            const out = try self.a.alloc(u32, refs.len);
            for (refs, out) |r, *dst| dst.* = try self.lowerNode(r, active_field);
            return out;
        }

        fn lowerNode(self: *@This(), orig_idx: u32, active_field: []const u8) anyerror!u32 {
            const key = PosFieldKey{ .idx = orig_idx, .field = active_field };
            if (self.memo.get(key)) |cached| return cached;
            try execution.charge(1);
            const pn = self.q.nodes[orig_idx];
            const out_idx: u32 = switch (pn) {
                .term, .none, .positioned, .pattern => try self.emit(pn),
                .or_sources => |refs| try self.emit(.{ .or_sources = try self.lowerSlice(refs, active_field) }),
                .phrase => |refs| try self.emit(.{ .phrase = try self.lowerSlice(refs, active_field) }),
                .near => |x| try self.emit(.{ .near = .{ .sources = try self.lowerSlice(x.sources, active_field), .slop = x.slop, .ordered = x.ordered } }),
                .repeating => |x| try self.emit(.{ .repeating = .{ .source = try self.lowerNode(x.source, active_field), .count = x.count } }),
                .filter => |x| try self.emit(.{ .filter = .{ .source = try self.lowerNode(x.source, active_field), .max_gaps = x.max_gaps, .max_width = x.max_width } }),
                .position_range => |x| try self.emit(.{ .position_range = .{ .source = try self.lowerNode(x.source, active_field), .start = x.start, .end = x.end } }),
                .excluding => |x| try self.emit(.{ .excluding = .{
                    .include = try self.lowerNode(x.include, active_field),
                    .exclude = try self.lowerNode(x.exclude, active_field),
                    .pre = x.pre,
                    .post = x.post,
                } }),
                .containing => |x| try self.emit(.{ .containing = .{
                    .big = try self.lowerNode(x.big, active_field),
                    .little = try self.lowerNode(x.little, active_field),
                } }),
                .within => |x| try self.emit(.{ .within = .{
                    .big = try self.lowerNode(x.big, active_field),
                    .little = try self.lowerNode(x.little, active_field),
                } }),
                .relation => |x| try self.emit(.{ .relation = .{
                    .source = try self.lowerNode(x.source, active_field),
                    .reference = try self.lowerNode(x.reference, active_field),
                    .kind = x.kind,
                } }),
                .field_mask => |x| try self.emit(.{ .field_mask = .{
                    .field = x.field,
                    .source = try self.lowerNode(x.source, x.field),
                } }),
                .extend => |x| try self.emit(.{ .extend = .{
                    .source = try self.lowerNode(x.source, active_field),
                    .before = x.before,
                    .after = x.after,
                } }),
                .analyzed => |an| blk: {
                    const found = lookupUserField(self.schema, active_field) orelse break :blk try self.emit(.none);
                    const prefix: []const u8 = if (an.json_path) |jp| blk_jp: {
                        if (found.def.type != .json or !found.def.json_options.analyzed_strings) return error.FieldTypeMismatch;
                        break :blk_jp try core_json_text.prefix(self.a, jp, found.def.json_options);
                    } else blk_nojp: {
                        if (found.def.type == .json) return error.FieldTypeMismatch;
                        break :blk_nojp "";
                    };
                    const analyzed = try analyzeFieldTokens(self.a, self.ns, found.id, found.def, an.text, an.synonyms);
                    if (analyzed.tokens.len == 0) break :blk try self.emit(.none);
                    const core_phrase = try core_token_graph.phrase(self.a, found.id, analyzed.tokens, 0, .{});
                    break :blk try emitCorePhraseToPositions(self.a, &self.out_nodes, core_phrase, prefix);
                },
                .at_least => |al| blk: {
                    const remapped = try self.lowerSlice(al.sources, active_field);
                    if (al.minimum == 1) break :blk try self.emit(.{ .or_sources = remapped });
                    if (al.minimum == remapped.len) {
                        break :blk try self.emit(.{ .near = .{ .sources = remapped, .slop = std.math.maxInt(u32), .ordered = false } });
                    }
                    // Enumerate C(n, m) subsets matching `core/query/positions.zig:245-265`,
                    // enforcing the same `max_positions_lowered_nodes` cap.
                    var combos: std.ArrayList(u32) = .empty;
                    var chosen: [16]u32 = undefined;
                    try emitAtLeastCombos(self.a, &self.out_nodes, &combos, remapped, al.minimum, 0, &chosen, 0);
                    break :blk try self.emit(.{ .or_sources = combos.items });
                },
            };
            try self.memo.put(self.a, key, out_idx);
            return out_idx;
        }
    };

    var lowerer = Lowerer{ .a = a, .schema = schema, .ns = ns, .q = q };
    const new_root = try lowerer.lowerNode(q.root, q.field);
    const out = raw_positions.Query{
        .field = q.field,
        .nodes = lowerer.out_nodes.items,
        .root = new_root,
        .scoring = q.scoring,
    };
    try raw_positions.validate(out);
    return out;
}

fn emitCorePhraseToPositions(
    a: A,
    out_nodes: *std.ArrayList(raw_positions.Node),
    node: core_model.Node,
    prefix: []const u8,
) anyerror!u32 {
    switch (node) {
        .match_none => {
            if (out_nodes.items.len >= max_positions_lowered_nodes) return error.QueryTooComplex;
            const idx = std.math.cast(u32, out_nodes.items.len) orelse return error.QueryTooComplex;
            try out_nodes.append(a, .none);
            return idx;
        },
        .term => |t| {
            if (out_nodes.items.len >= max_positions_lowered_nodes) return error.QueryTooComplex;
            const text = if (prefix.len != 0) try std.mem.concat(a, u8, &.{ prefix, t.term }) else try a.dupe(u8, t.term);
            const idx = std.math.cast(u32, out_nodes.items.len) orelse return error.QueryTooComplex;
            try out_nodes.append(a, .{ .term = text });
            return idx;
        },
        .phrase => |p| {
            if (out_nodes.items.len >= max_positions_lowered_nodes) return error.QueryTooComplex;
            const terms = try a.alloc([]const u8, p.terms.len);
            for (p.terms, terms) |t, *dst| {
                dst.* = if (prefix.len != 0) try std.mem.concat(a, u8, &.{ prefix, t }) else try a.dupe(u8, t);
            }
            const pos = if (p.positions.len != 0) try a.dupe(u32, p.positions) else blk: {
                const seq = try a.alloc(u32, terms.len);
                for (seq, 0..) |*v, idx_p| v.* = @intCast(idx_p);
                break :blk seq;
            };
            const idx = std.math.cast(u32, out_nodes.items.len) orelse return error.QueryTooComplex;
            try out_nodes.append(a, .{ .positioned = .{ .terms = terms, .positions = pos } });
            return idx;
        },
        .boolean => |bl| {
            const children = try a.alloc(u32, bl.shoulds.len);
            for (bl.shoulds, children) |ch, *dst| dst.* = try emitCorePhraseToPositions(a, out_nodes, ch, prefix);
            if (out_nodes.items.len >= max_positions_lowered_nodes) return error.QueryTooComplex;
            const idx = std.math.cast(u32, out_nodes.items.len) orelse return error.QueryTooComplex;
            try out_nodes.append(a, .{ .or_sources = children });
            return idx;
        },
        else => return error.InvalidQuery,
    }
}

fn emitAtLeastCombos(
    a: A,
    out_nodes: *std.ArrayList(raw_positions.Node),
    combos: *std.ArrayList(u32),
    sources: []const u32,
    minimum: u32,
    start: usize,
    chosen: *[16]u32,
    depth: usize,
) anyerror!void {
    if (depth == minimum) {
        try execution.charge(1);
        if (out_nodes.items.len >= max_positions_lowered_nodes) return error.QueryTooComplex;
        const slice = try a.dupe(u32, chosen[0..depth]);
        const idx = std.math.cast(u32, out_nodes.items.len) orelse return error.QueryTooComplex;
        try out_nodes.append(a, .{ .near = .{ .sources = slice, .slop = std.math.maxInt(u32), .ordered = false } });
        try combos.append(a, idx);
        return;
    }
    const remaining = minimum - depth;
    var i = start;
    while (i + remaining <= sources.len) : (i += 1) {
        chosen[depth] = sources[i];
        try emitAtLeastCombos(a, out_nodes, combos, sources, minimum, i + 1, chosen, depth + 1);
    }
}

/// Convert a Core `model.Node` (produced by `core/query/parser.zig` or `token_graph.zig`)
/// back into a wire `logical.Node` inside `DagBuilder`.
fn convertCoreNode(b: *DagBuilder, schema: *const Schema, node: core_model.Node) anyerror!u32 {
    const ns = schema.native.borrow();
    try execution.charge(1);
    return switch (node) {
        .match_all => b.emit(.match_all),
        .match_none => b.emit(.match_none),
        .term => |t| blk: {
            if (t.field) |fid| {
                if (fid >= schema.user_fields) break :blk b.emit(.match_none);
                break :blk b.emit(.{ .term = .{ .field = ns.field(fid).name, .value = try b.a.dupe(u8, t.term) } });
            }
            var refs: std.ArrayList(u32) = .empty;
            var fid: u16 = 0;
            while (fid < schema.user_fields) : (fid += 1) {
                const def = ns.field(fid);
                if (def.indexed and (def.type == .text or def.type == .string)) {
                    try refs.append(b.a, try b.emit(.{ .term = .{ .field = def.name, .value = try b.a.dupe(u8, t.term) } }));
                }
            }
            if (refs.items.len == 0) break :blk b.emit(.match_none);
            if (refs.items.len == 1) break :blk refs.items[0];
            break :blk b.emit(.{ .boolean = .{ .should = refs.items } });
        },
        .phrase => |p| blk: {
            const terms = try b.a.alloc([]const u8, p.terms.len);
            for (p.terms, terms) |t, *dst| dst.* = try b.a.dupe(u8, t);
            const positions = if (p.positions.len != 0) try b.a.dupe(u32, p.positions) else &.{};
            if (p.field) |fid| {
                if (fid >= schema.user_fields) break :blk b.emit(.match_none);
                break :blk b.emit(.{ .phrase = .{ .field = ns.field(fid).name, .terms = terms, .positions = positions, .slop = p.slop } });
            }
            var refs: std.ArrayList(u32) = .empty;
            var fid: u16 = 0;
            while (fid < schema.user_fields) : (fid += 1) {
                const def = ns.field(fid);
                if (def.indexed and def.positions and def.type == .text) {
                    try refs.append(b.a, try b.emit(.{ .phrase = .{ .field = def.name, .terms = terms, .positions = positions, .slop = p.slop } }));
                }
            }
            if (refs.items.len == 0) break :blk b.emit(.match_none);
            if (refs.items.len == 1) break :blk refs.items[0];
            break :blk b.emit(.{ .boolean = .{ .should = refs.items } });
        },
        .exists => |fid| if (fid < schema.user_fields) b.emit(.{ .exists = ns.field(fid).name }) else b.emit(.match_none),
        .boost => |v| blk: {
            const child = try convertCoreNode(b, schema, v.query.*);
            break :blk b.emit(.{ .boost = .{ .input = child, .factor = v.factor } });
        },
        .constant_score => |child_ptr| blk: {
            const child = try convertCoreNode(b, schema, child_ptr.*);
            break :blk b.emit(.{ .constant_score = child });
        },
        .boolean => |bl| blk: {
            const must = try b.a.alloc(u32, bl.musts.len);
            for (bl.musts, must) |ch, *dst| dst.* = try convertCoreNode(b, schema, ch);
            const should = try b.a.alloc(u32, bl.shoulds.len);
            for (bl.shoulds, should) |ch, *dst| dst.* = try convertCoreNode(b, schema, ch);
            const must_not = try b.a.alloc(u32, bl.must_nots.len);
            for (bl.must_nots, must_not) |ch, *dst| dst.* = try convertCoreNode(b, schema, ch);
            break :blk b.emit(.{ .boolean = .{
                .must = must,
                .should = should,
                .must_not = must_not,
                .minimum_should_match = bl.minimum_should_match,
            } });
        },
        .disjunction_max => |dm| blk: {
            const inputs = try b.a.alloc(u32, dm.queries.len);
            for (dm.queries, inputs) |ch, *dst| dst.* = try convertCoreNode(b, schema, ch);
            break :blk b.emit(.{ .disjunction_max = .{ .inputs = inputs, .tie_breaker = dm.tie_breaker } });
        },
        .blended_terms => |bt| blk: {
            if (bt.field >= schema.user_fields) break :blk b.emit(.match_none);
            const wterms = try b.a.alloc(logical.WeightedTerm, bt.terms.len);
            for (bt.terms, wterms) |wt, *dst| dst.* = .{ .term = try b.a.dupe(u8, wt.term), .boost = wt.boost };
            break :blk b.emit(.{ .blended_terms = .{ .field = ns.field(bt.field).name, .terms = wterms } });
        },
        .range => |r| blk: {
            if (r.field >= schema.user_fields) break :blk b.emit(.match_none);
            if (r.min > r.max) break :blk b.emit(.match_none);
            const def = ns.field(r.field);
            const sign = @as(u64, 1) << 63;
            const neg_zero_hole = sign - 1;
            switch (def.type) {
                .u64 => break :blk b.emit(.{ .numeric_range = .{ .field = def.name, .min = .{ .u64 = r.min }, .max = .{ .u64 = r.max } } }),
                .i64 => break :blk b.emit(.{ .numeric_range = .{ .field = def.name, .min = .{ .i64 = @bitCast(r.min ^ sign) }, .max = .{ .i64 = @bitCast(r.max ^ sign) } } }),
                .date => break :blk b.emit(.{ .numeric_range = .{ .field = def.name, .min = .{ .date = @bitCast(r.min ^ sign) }, .max = .{ .date = @bitCast(r.max ^ sign) } } }),
                .f64 => {
                    const min_u = core_float.encode(-std.math.floatMax(f64));
                    const max_u = core_float.encode(std.math.floatMax(f64));
                    var lo = @max(r.min, min_u);
                    var hi = @min(r.max, max_u);
                    if (lo == neg_zero_hole) lo += 1;
                    if (hi == neg_zero_hole) hi -= 1;
                    if (lo > hi) break :blk b.emit(.match_none);
                    break :blk b.emit(.{ .numeric_range = .{
                        .field = def.name,
                        .min = .{ .f64 = core_float.decode(lo) },
                        .max = .{ .f64 = core_float.decode(hi) },
                    } });
                },
                .f32 => {
                    const min_u = core_float.encode(-std.math.floatMax(f32));
                    const max_u = core_float.encode(std.math.floatMax(f32));
                    var lo = @max(r.min, min_u);
                    var hi = @min(r.max, max_u);
                    if (lo == neg_zero_hole) lo += 1;
                    if (hi == neg_zero_hole) hi -= 1;
                    if (lo > hi) break :blk b.emit(.match_none);
                    var lo_f: f32 = @floatCast(core_float.decode(lo));
                    if (lo_f == 0.0) lo_f = 0.0;
                    if (core_float.encode(@as(f64, lo_f)) < lo) {
                        lo_f = nextUpF32(lo_f) orelse break :blk b.emit(.match_none);
                    }
                    var hi_f: f32 = @floatCast(core_float.decode(hi));
                    if (hi_f == 0.0) hi_f = 0.0;
                    if (core_float.encode(@as(f64, hi_f)) > hi) {
                        hi_f = nextDownF32(hi_f) orelse break :blk b.emit(.match_none);
                    }
                    if (lo_f > hi_f) break :blk b.emit(.match_none);
                    break :blk b.emit(.{ .numeric_range = .{
                        .field = def.name,
                        .min = .{ .f32 = lo_f },
                        .max = .{ .f32 = hi_f },
                    } });
                },
                .boolean => {
                    if (r.min > 1) break :blk b.emit(.match_none);
                    break :blk b.emit(.{ .numeric_range = .{
                        .field = def.name,
                        .min = .{ .boolean = r.min != 0 },
                        .max = .{ .boolean = @min(r.max, 1) != 0 },
                    } });
                },
                else => return error.FieldTypeMismatch,
            }
        },
        .ip_range => |r| if (r.field < schema.user_fields) b.emit(.{ .ip_range = .{ .field = ns.field(r.field).name, .min = r.min, .max = r.max } }) else b.emit(.match_none),
        .i64_point_range => |pr| blk: {
            if (pr.field >= schema.user_fields) break :blk b.emit(.match_none);
            break :blk b.emit(.{ .i64_point_range = .{
                .field = ns.field(pr.field).name,
                .min = try b.a.dupe(i64, pr.min),
                .max = try b.a.dupe(i64, pr.max),
            } });
        },
        .u64_point_range => |pr| blk: {
            if (pr.field >= schema.user_fields) break :blk b.emit(.match_none);
            break :blk b.emit(.{ .u64_point_range = .{
                .field = ns.field(pr.field).name,
                .min = try b.a.dupe(u64, pr.min),
                .max = try b.a.dupe(u64, pr.max),
            } });
        },
        .geo_box => |gb| blk: {
            if (gb.field >= schema.user_fields) break :blk b.emit(.match_none);
            break :blk b.emit(.{ .geo_box = .{
                .field = ns.field(gb.field).name,
                .min_lat = gb.min_lat,
                .max_lat = gb.max_lat,
                .min_lon = gb.min_lon,
                .max_lon = gb.max_lon,
            } });
        },
        .geo_distance => |gd| blk: {
            if (gd.field >= schema.user_fields) break :blk b.emit(.match_none);
            break :blk b.emit(.{ .geo_distance = .{
                .field = ns.field(gd.field).name,
                .lat = gd.lat,
                .lon = gd.lon,
                .radius = gd.radius,
            } });
        },
        .geo_polygons => |gp| blk: {
            if (gp.field >= schema.user_fields) break :blk b.emit(.match_none);
            const polys = try b.a.alloc(raw_filters.Polygon, gp.polygons.len);
            for (gp.polygons, polys) |poly, *dst| {
                try execution.charge(poly.shell.len);
                const shell = try b.a.alloc(raw_filters.Point, poly.shell.len);
                for (poly.shell, shell) |pt, *dp| dp.* = .{ .lat = pt.lat, .lon = pt.lon };
                const holes = try b.a.alloc([]const raw_filters.Point, poly.holes.len);
                for (poly.holes, holes) |hole, *dh| {
                    try execution.charge(hole.len);
                    const hpts = try b.a.alloc(raw_filters.Point, hole.len);
                    for (hole, hpts) |pt, *dp| dp.* = .{ .lat = pt.lat, .lon = pt.lon };
                    dh.* = hpts;
                }
                dst.* = .{ .shell = shell, .holes = holes };
            }
            break :blk b.emit(.{ .geo_polygons = .{
                .field = ns.field(gp.field).name,
                .polygons = polys,
            } });
        },
        .multi_term => |mt| blk: {
            if (mt.field >= schema.user_fields) break :blk b.emit(.match_none);
            const named = try b.a.alloc(@typeInfo(@FieldType(raw_expansion.Query, "named")).pointer.child, mt.regex_options.named.len);
            for (mt.regex_options.named, named) |nm, *dst| dst.* = .{
                .name = try b.a.dupe(u8, nm.name),
                .expression = try b.a.dupe(u8, nm.expression),
            };
            break :blk b.emit(.{ .expansion = .{
                .field = ns.field(mt.field).name,
                .kind = switch (mt.kind) {
                    inline else => |k| @field(raw_expansion.Kind, @tagName(k)),
                },
                .limit = std.math.cast(u32, mt.max_expansions) orelse 1024,
                .text = try b.a.dupe(u8, mt.text),
                .upper = try b.a.dupe(u8, mt.upper),
                .json_path = if (mt.json_path) |jp| blk_jp: {
                    const out = try b.a.alloc([]const u8, jp.len);
                    for (jp, out) |seg, *dst| dst.* = try b.a.dupe(u8, seg);
                    break :blk_jp out;
                } else null,
                .include_lower = mt.include_lower,
                .include_upper = mt.include_upper,
                .max_edits = mt.max_edits,
                .transpositions = mt.transpositions,
                .prefix_length = std.math.cast(u32, mt.prefix_length) orelse 0,
                .lower_unbounded = mt.lower_unbounded,
                .upper_unbounded = mt.upper_unbounded,
                .rewrite = switch (mt.rewrite) {
                    inline else => |rw| @field(raw_expansion.Rewrite, @tagName(rw)),
                },
                .regex_flags = @bitCast(mt.regex_options.flags),
                .ascii_case_insensitive = mt.regex_options.ascii_case_insensitive,
                .named = named,
                .field_normalized = mt.regex_options.normalization_chain != null or mt.regex_options.normalization_provider != null,
            } });
        },
        .json_path => |jp| blk: {
            if (jp.field >= schema.user_fields) break :blk b.emit(.match_none);
            const path = try b.a.alloc([]const u8, jp.path.len);
            for (jp.path, path) |seg, *dst| dst.* = try b.a.dupe(u8, seg);
            break :blk b.emit(.{ .json_path = .{
                .field = ns.field(jp.field).name,
                .path = path,
                .predicate = try convertJsonPredicate(b.a, jp.predicate),
            } });
        },
        else => error.InvalidQuery,
    };
}

fn convertJsonValue(a: A, v: core_json_fields.Value) !raw_filters.JsonValue {
    return switch (v) {
        .i64 => |x| .{ .i64 = x },
        .u64 => |x| .{ .u64 = x },
        .f64 => |x| .{ .f64 = x },
        .boolean => |x| .{ .boolean = x },
        .string => |s| .{ .string = try a.dupe(u8, s) },
    };
}

fn convertJsonPredicate(a: A, p: core_json_fields.Predicate) !raw_filters.JsonPredicate {
    return switch (p) {
        .exists => .exists,
        .equal => |v| .{ .equal = try convertJsonValue(a, v) },
        .range => |r| .{ .range = .{
            .min = if (r.min) |v| try convertJsonValue(a, v) else null,
            .max = if (r.max) |v| try convertJsonValue(a, v) else null,
            .include_min = r.include_min,
            .include_max = r.include_max,
        } },
    };
}

pub const PositionsPatternRef = struct {
    query_node_idx: u32,
    pos_node_idx: u32,
    field: []const u8,
    expansion: raw_expansion.Query,
};

pub fn queryHasPositionsPattern(q: logical.Query) bool {
    const plan = switch (q) {
        .plan => |p| p,
        else => return false,
    };
    for (plan.nodes) |n| {
        if (n == .positions) {
            for (n.positions.nodes) |pn| if (pn == .pattern) return true;
        }
    }
    return false;
}

/// Extract synthetic 1-node `.expansion` plans for every reachable `.pattern` inside any
/// `positions.Query`, honoring enclosing `.field_mask` contexts so Phase-1
/// `gatherKindCorpusStats` expands each pattern against its true target field dictionary.
pub fn collectPositionsPatterns(
    a: A,
    q: logical.Query,
    exp_plans: *std.ArrayList(logical.Query),
) ![]PositionsPatternRef {
    if (!queryHasPositionsPattern(q)) return &.{};
    const plan = q.plan;
    const used = try logical.reachable(a, plan);
    defer a.free(used);
    var refs: std.ArrayList(PositionsPatternRef) = .empty;
    for (plan.nodes, used, 0..) |node, needed, qidx| {
        if (!needed or node != .positions) continue;
        const pq = node.positions;
        var visited: std.HashMapUnmanaged(PosFieldKey, void, PosFieldCtx, 80) = .empty;
        defer visited.deinit(a);
        var pending: std.ArrayList(PosFieldKey) = .empty;
        defer pending.deinit(a);
        try pending.append(a, .{ .idx = pq.root, .field = pq.field });
        while (pending.pop()) |item| {
            try execution.charge(1);
            const gop = try visited.getOrPut(a, item);
            if (gop.found_existing) continue;
            const pn = pq.nodes[item.idx];
            switch (pn) {
                .pattern => |pat| {
                    const syn_exp = raw_expansion.Query{
                        .field = item.field,
                        .kind = pat.kind,
                        .limit = pat.max_expansions,
                        .text = pat.text,
                        .upper = pat.upper,
                        .json_path = pat.json_path,
                        .include_lower = pat.include_lower,
                        .include_upper = pat.include_upper,
                        .max_edits = pat.max_edits,
                        .transpositions = pat.transpositions,
                        .prefix_length = pat.prefix_length,
                        .rewrite = .constant_score,
                    };
                    const syn_nodes = try a.alloc(logical.Node, 1);
                    syn_nodes[0] = .{ .expansion = syn_exp };
                    try exp_plans.append(a, .{ .plan = .{ .nodes = syn_nodes, .root = 0 } });
                    try refs.append(a, .{
                        .query_node_idx = @intCast(qidx),
                        .pos_node_idx = item.idx,
                        .field = item.field,
                        .expansion = syn_exp,
                    });
                },
                .field_mask => |fm| try pending.append(a, .{ .idx = fm.source, .field = fm.field }),
                else => {
                    var small: [2]u32 = undefined;
                    for (raw_positions.children(pn, &small)) |child_idx| {
                        try pending.append(a, .{ .idx = child_idx, .field = item.field });
                    }
                },
            }
        }
    }
    return refs.items;
}

fn lookupRewriteByKey(rewrites: []const core_corpus.Rewrite, key: [32]u8) ?[]const []const u8 {
    var lo: usize = 0;
    var hi: usize = rewrites.len;
    while (lo < hi) {
        const mid = lo + (hi - lo) / 2;
        switch (std.mem.order(u8, &rewrites[mid].key, &key)) {
            .lt => lo = mid + 1,
            .gt => hi = mid,
            .eq => return rewrites[mid].terms,
        }
    }
    return null;
}

/// Replace every reachable `.pattern` node inside `positions.Query` with `.or_sources`
/// of the globally selected `.term`s (or `.none` if 0 terms matched) looked up by exact
/// `(pos_node_idx, effective_field)` and `corpus.rewriteKey` in sorted `rewrites`.
pub fn rewritePositionsPatterns(
    a: A,
    schema_opt: ?*const Schema,
    q: logical.Query,
    pattern_refs: []const PositionsPatternRef,
    rewrites: []const core_corpus.Rewrite,
) !logical.Query {
    if (pattern_refs.len == 0) return q;
    const plan = q.plan;
    const out_nodes = try a.dupe(logical.Node, plan.nodes);

    const Rewriter = struct {
        a: A,
        schema_opt: ?*const Schema,
        pq: raw_positions.Query,
        group_refs: []const PositionsPatternRef,
        rewrites: []const core_corpus.Rewrite,
        out_pnodes: std.ArrayList(raw_positions.Node) = .empty,
        memo: std.HashMapUnmanaged(PosFieldKey, u32, PosFieldCtx, 80) = .empty,

        fn emit(self: *@This(), node: raw_positions.Node) !u32 {
            try execution.charge(1);
            const idx = std.math.cast(u32, self.out_pnodes.items.len) orelse return error.QueryTooComplex;
            try self.out_pnodes.append(self.a, node);
            return idx;
        }

        fn rewriteSlice(self: *@This(), refs: []const u32, active_field: []const u8) anyerror![]const u32 {
            const out = try self.a.alloc(u32, refs.len);
            for (refs, out) |r, *dst| dst.* = try self.rewriteNode(r, active_field);
            return out;
        }

        fn rewriteNode(self: *@This(), pidx: u32, active_field: []const u8) anyerror!u32 {
            const key = PosFieldKey{ .idx = pidx, .field = active_field };
            if (self.memo.get(key)) |cached| return cached;
            const pn = self.pq.nodes[pidx];
            const out_idx: u32 = switch (pn) {
                .pattern => blk: {
                    var matched_terms: []const []const u8 = &.{};
                    if (self.schema_opt) |sch| {
                        for (self.group_refs) |pr| {
                            if (pr.pos_node_idx == pidx and std.mem.eql(u8, pr.field, active_field)) {
                                if (try expansion_mod.lower(self.a, sch, pr.expansion)) |mq| {
                                    const rkey = core_corpus.rewriteKey(mq);
                                    if (lookupRewriteByKey(self.rewrites, rkey)) |ts| {
                                        matched_terms = ts;
                                    }
                                }
                                break;
                            }
                        }
                    }
                    if (matched_terms.len == 0) {
                        break :blk try self.emit(.none);
                    } else if (matched_terms.len == 1) {
                        break :blk try self.emit(.{ .term = try self.a.dupe(u8, matched_terms[0]) });
                    } else {
                        const term_refs = try self.a.alloc(u32, matched_terms.len);
                        for (matched_terms, term_refs) |t, *tr| {
                            tr.* = try self.emit(.{ .term = try self.a.dupe(u8, t) });
                        }
                        break :blk try self.emit(.{ .or_sources = term_refs });
                    }
                },
                .term, .none, .positioned, .analyzed => try self.emit(pn),
                .or_sources => |rs| try self.emit(.{ .or_sources = try self.rewriteSlice(rs, active_field) }),
                .phrase => |rs| try self.emit(.{ .phrase = try self.rewriteSlice(rs, active_field) }),
                .near => |x| try self.emit(.{ .near = .{ .sources = try self.rewriteSlice(x.sources, active_field), .slop = x.slop, .ordered = x.ordered } }),
                .repeating => |x| try self.emit(.{ .repeating = .{ .source = try self.rewriteNode(x.source, active_field), .count = x.count } }),
                .filter => |x| try self.emit(.{ .filter = .{ .source = try self.rewriteNode(x.source, active_field), .max_gaps = x.max_gaps, .max_width = x.max_width } }),
                .position_range => |x| try self.emit(.{ .position_range = .{ .source = try self.rewriteNode(x.source, active_field), .start = x.start, .end = x.end } }),
                .excluding => |x| try self.emit(.{ .excluding = .{
                    .include = try self.rewriteNode(x.include, active_field),
                    .exclude = try self.rewriteNode(x.exclude, active_field),
                    .pre = x.pre,
                    .post = x.post,
                } }),
                .containing => |x| try self.emit(.{ .containing = .{
                    .big = try self.rewriteNode(x.big, active_field),
                    .little = try self.rewriteNode(x.little, active_field),
                } }),
                .within => |x| try self.emit(.{ .within = .{
                    .big = try self.rewriteNode(x.big, active_field),
                    .little = try self.rewriteNode(x.little, active_field),
                } }),
                .relation => |x| try self.emit(.{ .relation = .{
                    .source = try self.rewriteNode(x.source, active_field),
                    .reference = try self.rewriteNode(x.reference, active_field),
                    .kind = x.kind,
                } }),
                .field_mask => |x| try self.emit(.{ .field_mask = .{
                    .field = x.field,
                    .source = try self.rewriteNode(x.source, x.field),
                } }),
                .extend => |x| try self.emit(.{ .extend = .{
                    .source = try self.rewriteNode(x.source, active_field),
                    .before = x.before,
                    .after = x.after,
                } }),
                .at_least => |x| try self.emit(.{ .at_least = .{
                    .sources = try self.rewriteSlice(x.sources, active_field),
                    .minimum = x.minimum,
                } }),
            };
            try self.memo.put(self.a, key, out_idx);
            return out_idx;
        }
    };

    // Group pattern replacements by `query_node_idx`.
    var i: usize = 0;
    while (i < pattern_refs.len) {
        const qidx = pattern_refs[i].query_node_idx;
        var j = i + 1;
        while (j < pattern_refs.len and pattern_refs[j].query_node_idx == qidx) : (j += 1) {}
        const pq = out_nodes[qidx].positions;
        var rw = Rewriter{
            .a = a,
            .schema_opt = schema_opt,
            .pq = pq,
            .group_refs = pattern_refs[i..j],
            .rewrites = rewrites,
        };
        const new_root = try rw.rewriteNode(pq.root, pq.field);
        out_nodes[qidx] = .{ .positions = .{
            .field = pq.field,
            .nodes = rw.out_pnodes.items,
            .root = new_root,
            .scoring = pq.scoring,
        } };
        i = j;
    }

    var out_plan = plan;
    out_plan.nodes = out_nodes;
    return .{ .plan = out_plan };
}

test "ZS-373 positions field_mask honors masked field for analyzed/pattern, caps at_least combos, and query_string regex preserves normalization" {
    const a = std.testing.allocator;
    const envs = @import("../../runtime/environment.zig");
    const core_multi = @import("wimble_kernel").query.multiterm;

    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const aa = arena.allocator();

    const root_env = try envs.Environment.create(a, std.testing.io, null);
    defer root_env.destroy() catch unreachable;

    var raw_sch = core_schema.Schema.init(a);
    defer raw_sch.deinit();
    _ = try raw_sch.addField(.{
        .name = "body",
        .type = .text,
        .positions = true,
        .analyzer = "whitespace",
    });
    _ = try raw_sch.addField(.{
        .name = "title",
        .type = .text,
        .positions = true,
        .analysis_chain = .{
            .tokenizer = .standard,
            .filters = &.{ .unicode_full_casefold_16 },
        },
    });
    const sch = try Schema.create(root_env, "article", &raw_sch, &.{});
    defer sch.release();

    // 1. `field_mask(title)` wrapping `.analyzed` + `.pattern`:
    //    - `lowerPositions` must analyze "Straße" with `title`'s full casefold chain -> "strasse" (NOT whitespace "Straße")!
    //    - `collectPositionsPatterns` must emit synthetic expansion on `"title"` (NOT outer `"body"`)!
    const pnodes = [_]raw_positions.Node{
        .{ .analyzed = .{ .text = "Straße" } },
        .{ .pattern = .{ .kind = .prefix, .text = "zig", .max_expansions = 16 } },
        .{ .near = .{ .sources = &.{ 0, 1 }, .slop = 1, .ordered = true } },
        .{ .field_mask = .{ .field = "title", .source = 2 } },
    };
    const qnodes = [_]logical.Node{
        .{ .positions = .{ .field = "body", .nodes = &pnodes, .root = 3, .scoring = .span } },
    };
    const lowered = try lowerQuery(aa, sch, .{ .plan = .{ .nodes = &qnodes, .root = 0 } });
    var found_folded = false;
    for (lowered.plan.nodes[0].positions.nodes) |pn| {
        if (pn == .term and std.mem.eql(u8, pn.term, "strasse")) found_folded = true;
    }
    try std.testing.expect(found_folded);

    var exp_plans: std.ArrayList(logical.Query) = .empty;
    const prefs = try collectPositionsPatterns(aa, lowered, &exp_plans);
    try std.testing.expectEqual(@as(usize, 1), prefs.len);
    try std.testing.expectEqualStrings("title", prefs[0].field);
    try std.testing.expectEqualStrings("title", prefs[0].expansion.field);
    try std.testing.expectEqualStrings("title", exp_plans.items[0].plan.nodes[0].expansion.field);

    // Rewrite using `title`'s rewriteKey replaces `.pattern` with `.term("ziglang")`.
    const mq = (try expansion_mod.lower(aa, sch, prefs[0].expansion)).?;
    const rws = [_]core_corpus.Rewrite{.{ .key = core_corpus.rewriteKey(mq), .terms = &.{"ziglang"} }};
    const rewritten = try rewritePositionsPatterns(aa, sch, lowered, prefs, &rws);
    var found_ziglang = false;
    for (rewritten.plan.nodes[0].positions.nodes) |pn| {
        if (pn == .term and std.mem.eql(u8, pn.term, "ziglang")) found_ziglang = true;
    }
    try std.testing.expect(found_ziglang);

    // 2. `at_least` combinatorial explosion (C(16, 8) = 12870 > 4096) fails closed with `QueryTooComplex`.
    var big_pnodes: [17]raw_positions.Node = undefined;
    var big_refs: [16]u32 = undefined;
    for (0..16) |k| {
        big_pnodes[k] = .{ .term = "t" };
        big_refs[k] = @intCast(k);
    }
    big_pnodes[16] = .{ .at_least = .{ .sources = &big_refs, .minimum = 8 } };
    const big_qnodes = [_]logical.Node{
        .{ .positions = .{ .field = "body", .nodes = &big_pnodes, .root = 16, .scoring = .{ .interval = .{} } } },
    };
    try std.testing.expectError(error.QueryTooComplex, lowerQuery(aa, sch, .{ .plan = .{ .nodes = &big_qnodes, .root = 0 } }));

    // 3. `query_string` `/regex/` on `title` (full casefold) preserves `field_normalized = true`
    //    through wire roundtrip (tag 33) and matches normalized index term `"strasse"` via `expansion.lower`!
    const qs_nodes = [_]logical.Node{
        .{ .query_string = .{ .text = "title:/Str[aA]ße/" } },
    };
    const qs_low = try lowerQuery(aa, sch, .{ .plan = .{ .nodes = &qs_nodes, .root = 0 } });
    const exp_node = qs_low.plan.nodes[qs_low.plan.root].expansion;
    try std.testing.expect(exp_node.field_normalized);

    // Wire roundtrip preserves `field_normalized = true`.
    const wire_bytes = @import("../../protocol/client/bytes.zig");
    var wc = wire_bytes.Writer{};
    try logical.write(&wc, qs_low);
    const wbuf = try aa.alloc(u8, wc.offset);
    var ww = wire_bytes.Writer{ .bytes = wbuf };
    try logical.write(&ww, qs_low);
    var wr = wire_bytes.Reader{ .bytes = wbuf };
    const rt_q = try logical.read(aa, &wr);
    try std.testing.expect(rt_q.plan.nodes[rt_q.plan.root].expansion.field_normalized);

    const lowered_mt = (try expansion_mod.lower(aa, sch, rt_q.plan.nodes[rt_q.plan.root].expansion)).?;
    try std.testing.expect(lowered_mt.regex_options.normalization_chain != null);
    var matcher = try core_multi.Matcher.init(a, lowered_mt);
    defer matcher.deinit();
    for ("strasse") |b| try std.testing.expect(try matcher.push(b));
    try std.testing.expect(matcher.accept());
}

test "nextUpF64/nextDownF64 avoid -0.0 hole around zero" {
    try std.testing.expect(nextDownF64(0.0).? < 0.0);
    try std.testing.expectEqual(-std.math.floatTrueMin(f64), nextDownF64(0.0).?);
    try std.testing.expect(nextUpF64(0.0).? > 0.0);
    try std.testing.expectEqual(std.math.floatTrueMin(f64), nextUpF64(0.0).?);
    try std.testing.expect(nextDownF32(0.0).? < 0.0);
    try std.testing.expect(nextUpF32(0.0).? > 0.0);
}

test "ZS-398 query_string converts f64/f32/boolean ranges accurately and supports spatial and integer-point clauses" {
    const a = std.testing.allocator;
    const envs = @import("../../runtime/environment.zig");
    const filters_mod = @import("filters.zig");

    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const aa = arena.allocator();

    const root_env = try envs.Environment.create(a, std.testing.io, null);
    defer root_env.destroy() catch unreachable;

    var raw_sch = core_schema.Schema.init(a);
    defer raw_sch.deinit();
    _ = try raw_sch.addField(.{ .name = "price", .type = .f64, .fast = true });
    _ = try raw_sch.addField(.{ .name = "temp", .type = .f32, .fast = true });
    _ = try raw_sch.addField(.{ .name = "active", .type = .boolean, .fast = true });
    _ = try raw_sch.addField(.{ .name = "ip", .type = .ip, .fast = true });
    _ = try raw_sch.addField(.{ .name = "ts", .type = .date, .fast = true });
    _ = try raw_sch.addField(.{ .name = "title", .type = .text });
    _ = try raw_sch.addField(.{ .name = "loc", .type = .geo_point, .fast = true });
    _ = try raw_sch.addField(.{ .name = "ipt", .type = .i64_point, .dimensions = 2, .fast = true });
    _ = try raw_sch.addField(.{ .name = "upt", .type = .u64_point, .dimensions = 2, .fast = true });
    const sch = try Schema.create(root_env, "item", &raw_sch, &.{});
    defer sch.release();

    const lowerQs = struct {
        fn run(al: A, s: *const Schema, text: []const u8) !logical.Node {
            const nodes = [_]logical.Node{.{ .query_string = .{ .text = text } }};
            const q = try lowerQuery(al, s, .{ .plan = .{ .nodes = &nodes, .root = 0 } });
            return q.plan.nodes[q.plan.root];
        }
    }.run;

    // 1. Open-ended `.f64` ranges clamp to finite floatMax and round-trip through `filters.lower`.
    {
        const n1 = try lowerQs(aa, sch, "price:[10.0 TO *]");
        try std.testing.expectEqual(@as(f64, 10.0), n1.numeric_range.min.f64);
        try std.testing.expectEqual(std.math.floatMax(f64), n1.numeric_range.max.f64);
        _ = try filters_mod.lower(aa, sch, n1);

        const n2 = try lowerQs(aa, sch, "price:[* TO 0.0}");
        try std.testing.expectEqual(-std.math.floatMax(f64), n2.numeric_range.min.f64);
        try std.testing.expectEqual(-std.math.floatTrueMin(f64), n2.numeric_range.max.f64);
        const lowered2 = try filters_mod.lower(aa, sch, n2);
        try std.testing.expect(lowered2.range.max < core_float.encode(0.0));
    }

    // 2. Exclusive `.f32` ranges step by exact f32 ULP (not rounded back to inclusive) and open bounds stay finite.
    {
        const n1 = try lowerQs(aa, sch, "temp:{1.0 TO 2.0}");
        try std.testing.expectEqual(nextUpF32(1.0).?, n1.numeric_range.min.f32);
        try std.testing.expectEqual(nextDownF32(2.0).?, n1.numeric_range.max.f32);
        _ = try filters_mod.lower(aa, sch, n1);

        const n2 = try lowerQs(aa, sch, "temp:[* TO 0.0}");
        try std.testing.expectEqual(-std.math.floatMax(f32), n2.numeric_range.min.f32);
        try std.testing.expectEqual(-std.math.floatTrueMin(f32), n2.numeric_range.max.f32);

        const n3 = try lowerQs(aa, sch, "temp:{1.0 TO 1.0000001192092896}");
        try std.testing.expect(n3 == .match_none);

        const n4 = try lowerQs(aa, sch, "temp:{3.4028234663852886e38 TO *]");
        try std.testing.expect(n4 == .match_none);
    }

    // 3. `.boolean` exclusive range `{true TO *]` produces `.match_none`, while `{false TO *]` produces `[true, true]`.
    {
        try std.testing.expect((try lowerQs(aa, sch, "active:{true TO *]")) == .match_none);
        const n = try lowerQs(aa, sch, "active:{false TO *]");
        try std.testing.expectEqual(true, n.numeric_range.min.boolean);
        try std.testing.expectEqual(true, n.numeric_range.max.boolean);
    }

    // 4. Spatial (`.geo_box`, `.geo_distance`, `.geo_polygons`) and integer-point (`.i64_point_range`, `.u64_point_range`).
    {
        const gb = try lowerQs(aa, sch, "loc:[10.0,20.0 TO 30.0,40.0]");
        try std.testing.expectEqualStrings("loc", gb.geo_box.field);
        try std.testing.expectEqual(@as(f64, 10.0), gb.geo_box.min_lat);
        try std.testing.expectEqual(@as(f64, 40.0), gb.geo_box.max_lon);
        _ = try filters_mod.lower(aa, sch, gb);

        const gd = try lowerQs(aa, sch, "loc:\"distance:37.5,127.0,5000\"");
        try std.testing.expectEqualStrings("loc", gd.geo_distance.field);
        try std.testing.expectEqual(@as(f64, 5000.0), gd.geo_distance.radius);
        _ = try filters_mod.lower(aa, sch, gd);

        const gp = try lowerQs(aa, sch, "loc:\"polygon:{\\\"shell\\\":[[0,0],[0,10],[10,10],[10,0],[0,0]]}\"");
        try std.testing.expectEqualStrings("loc", gp.geo_polygons.field);
        try std.testing.expectEqual(@as(usize, 1), gp.geo_polygons.polygons.len);
        try std.testing.expectEqual(@as(usize, 5), gp.geo_polygons.polygons[0].shell.len);
        _ = try filters_mod.lower(aa, sch, gp);

        const ip = try lowerQs(aa, sch, "ipt:[-5,-10 TO 5,10]");
        try std.testing.expectEqualStrings("ipt", ip.i64_point_range.field);
        try std.testing.expectEqualSlices(i64, &.{ -5, -10 }, ip.i64_point_range.min);
        try std.testing.expectEqualSlices(i64, &.{ 5, 10 }, ip.i64_point_range.max);
        _ = try filters_mod.lower(aa, sch, ip);

        const up = try lowerQs(aa, sch, "upt:{0,0 TO 5,5}");
        try std.testing.expectEqualStrings("upt", up.u64_point_range.field);
        try std.testing.expectEqualSlices(u64, &.{ 1, 1 }, up.u64_point_range.min);
        try std.testing.expectEqualSlices(u64, &.{ 4, 4 }, up.u64_point_range.max);
        _ = try filters_mod.lower(aa, sch, up);
    }

    // 5. Typed string `.term` lowers on non-lexical fields (ip/date/u64/i64/f32/f64/boolean)
    //    while skipping schema lowering on lexical fields.
    {
        const ip_q = try lowerQuery(aa, sch, .{ .term = .{ .field = "ip", .value = "10.0.0.1" } });
        try std.testing.expect(ip_q == .plan);
        const ip_node = ip_q.plan.nodes[ip_q.plan.root];
        try std.testing.expect(ip_node == .ip_range);
        try std.testing.expectEqualSlices(u8, &ip_node.ip_range.min, &ip_node.ip_range.max);

        const dt_q = try lowerQuery(aa, sch, .{ .term = .{ .field = "ts", .value = "2025-01-01T00:00:00Z" } });
        try std.testing.expect(dt_q == .plan);
        const dt_node = dt_q.plan.nodes[dt_q.plan.root];
        try std.testing.expect(dt_node == .numeric_range);
        try std.testing.expectEqual(dt_node.numeric_range.min.date, dt_node.numeric_range.max.date);

        const act_q = try lowerQuery(aa, sch, .{ .term = .{ .field = "active", .value = "true" } });
        try std.testing.expect(act_q == .plan);
        try std.testing.expectEqual(true, act_q.plan.nodes[act_q.plan.root].numeric_range.min.boolean);

        const lex_q = logical.Query{ .term = .{ .field = "title", .value = "hello" } };
        try std.testing.expect(!queryNeedsSchemaLowering(sch, lex_q));
    }

    // 6. Directional rounding for `.f32` and large-integer `.f64` ranges (zero false pos/neg).
    {
        // f32: 16777216.0 and 16777218.0 are adjacent f32 values; 16777217 is not representable.
        const gt_q = try lowerQuery(aa, sch, .{ .plan = .{
            .nodes = &.{.{ .range = .{ .field = "temp", .lower = .{ .value = .{ .signed = 16777217 }, .inclusive = false } } }},
            .root = 0,
        } });
        try std.testing.expectEqual(@as(f32, 16777218.0), gt_q.plan.nodes[gt_q.plan.root].numeric_range.min.f32);

        const lte_q = try lowerQuery(aa, sch, .{ .plan = .{
            .nodes = &.{.{ .range = .{ .field = "temp", .upper = .{ .value = .{ .signed = 16777217 }, .inclusive = true } } }},
            .root = 0,
        } });
        try std.testing.expectEqual(@as(f32, 16777216.0), lte_q.plan.nodes[lte_q.plan.root].numeric_range.max.f32);

        const gte_half = try lowerQuery(aa, sch, .{ .plan = .{
            .nodes = &.{.{ .range = .{ .field = "temp", .lower = .{ .value = .{ .float = 16777216.5 }, .inclusive = true } } }},
            .root = 0,
        } });
        try std.testing.expectEqual(@as(f32, 16777218.0), gte_half.plan.nodes[gte_half.plan.root].numeric_range.min.f32);

        const lt_half = try lowerQuery(aa, sch, .{ .plan = .{
            .nodes = &.{.{ .range = .{ .field = "temp", .upper = .{ .value = .{ .float = 16777216.5 }, .inclusive = false } } }},
            .root = 0,
        } });
        try std.testing.expectEqual(@as(f32, 16777216.0), lt_half.plan.nodes[lt_half.plan.root].numeric_range.max.f32);

        // Finite f64 above floatMax(f32) saturates upper bound and empties lower bound cleanly.
        const sat_hi = try lowerQuery(aa, sch, .{ .plan = .{
            .nodes = &.{.{ .range = .{ .field = "temp", .upper = .{ .value = .{ .float = 1e40 }, .inclusive = true } } }},
            .root = 0,
        } });
        try std.testing.expectEqual(std.math.floatMax(f32), sat_hi.plan.nodes[sat_hi.plan.root].numeric_range.max.f32);

        const empty_lo = try lowerQuery(aa, sch, .{ .plan = .{
            .nodes = &.{.{ .range = .{ .field = "temp", .lower = .{ .value = .{ .float = 1e40 }, .inclusive = true } } }},
            .root = 0,
        } });
        try std.testing.expect(empty_lo.plan.nodes[empty_lo.plan.root] == .match_none);

        // f64: 2^53 = 9007199254740992; gte 2^53+1 must exclude 2^53 and lt 2^53+1 must include 2^53.
        const f64_gte = try lowerQuery(aa, sch, .{ .plan = .{
            .nodes = &.{.{ .range = .{ .field = "price", .lower = .{ .value = .{ .signed = 9007199254740993 }, .inclusive = true } } }},
            .root = 0,
        } });
        try std.testing.expect(f64_gte.plan.nodes[f64_gte.plan.root].numeric_range.min.f64 > 9007199254740992.0);

        const f64_lt = try lowerQuery(aa, sch, .{ .plan = .{
            .nodes = &.{.{ .range = .{ .field = "price", .upper = .{ .value = .{ .signed = 9007199254740993 }, .inclusive = false } } }},
            .root = 0,
        } });
        try std.testing.expectEqual(@as(f64, 9007199254740992.0), f64_lt.plan.nodes[f64_lt.plan.root].numeric_range.max.f64);
    }
}
