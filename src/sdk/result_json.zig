//! Pure SDK `Result` and wire-type JSON serializers (`ZS-315`).
//!
//! Single-SSOT response serialization shared across `burnish_client`, `c_client`,
//! and `http_gateway` (breaking the inverted `c_client -> http_gateway` dependency).
//! Strictly depends ONLY on `std`, `json_fmt`, `result`, and `protocol/client`.
const std = @import("std");
const json_fmt = @import("json_fmt.zig");
const result_mod = @import("result.zig");
const wire = @import("../protocol/client/root.zig");

const writeHexString = json_fmt.writeHexString;
const writeJsonString = json_fmt.writeJsonString;

pub const ResultValue = @typeInfo(@TypeOf(result_mod.Result.value)).@"fn".return_type.?;
pub const FailureValue = @FieldType(ResultValue, "failure");

pub fn writeScalar(w: *std.Io.Writer, sc: wire.types.search_values.Scalar) !void {
    switch (sc) {
        .unsigned => |v| try w.print("{d}", .{v}),
        .signed => |v| try w.print("{d}", .{v}),
        .real => |v| {
            const f: f64 = @floatCast(v);
            if (!std.math.isFinite(f)) {
                try w.writeAll("null");
            } else {
                try w.print("{d}", .{f});
            }
        },
        .boolean => |v| try w.writeAll(if (v) "true" else "false"),
        .bytes => |b| {
            if (std.unicode.utf8ValidateSlice(b)) {
                try writeJsonString(w, b);
            } else {
                try w.writeAll("{\"bytes_hex\":");
                try writeHexString(w, b);
                try w.writeByte('}');
            }
        },
    }
}

pub fn writeOptScalar(w: *std.Io.Writer, sc: ?wire.types.search_values.Scalar) !void {
    if (sc) |v| try writeScalar(w, v) else try w.writeAll("null");
}

pub fn writeSum(w: *std.Io.Writer, sum: wire.types.search_values.Sum) !void {
    switch (sum) {
        .unsigned => |v| try w.print("{d}", .{v}),
        .signed => |v| try w.print("{d}", .{v}),
        .real => |v| {
            const f: f64 = @floatCast(v);
            if (!std.math.isFinite(f)) {
                try w.writeAll("null");
            } else {
                try w.print("{d}", .{f});
            }
        },
    }
}

pub fn writeFailure(w: *std.Io.Writer, fail: FailureValue, request_key: ?[]const u8) !void {
    try w.writeAll("{\"status\":");
    try writeJsonString(w, @tagName(fail.status));
    try w.writeAll(",\"code\":");
    try writeJsonString(w, @tagName(fail.code));
    try w.print(",\"outcome_unknown\":{s}", .{if (fail.outcome_unknown) "true" else "false"});
    if (request_key) |rk| {
        try w.writeAll(",\"request_key\":");
        try writeJsonString(w, rk);
    }
    if (fail.detail) |d| {
        try w.writeAll(",\"detail\":");
        try writeJsonString(w, d);
    }
    if (fail.moved) |m| {
        try w.print(",\"moved\":{{\"node\":{d},\"host\":", .{m.node});
        try writeJsonString(w, m.endpoint.host);
        try w.print(",\"port\":{d},\"server_name\":", .{m.endpoint.port});
        try writeJsonString(w, m.endpoint.server_name);
        try w.writeByte('}');
    }
    try w.writeAll("}\n");
}

pub fn writeTransportError(w: *std.Io.Writer, cause: anyerror, outcome_unknown: bool, request_key: ?[]const u8) !void {
    try w.writeAll("{\"error\":");
    try writeJsonString(w, @errorName(cause));
    try w.print(",\"outcome_unknown\":{s}", .{if (outcome_unknown) "true" else "false"});
    if (request_key) |rk| {
        try w.writeAll(",\"request_key\":");
        try writeJsonString(w, rk);
    }
    try w.writeAll("}\n");
}

pub fn writeMutationResult(w: *std.Io.Writer, mut: wire.types.MutationResult, request_key: []const u8) !void {
    switch (mut) {
        .applied => |ap| {
            try w.writeAll("{\"status\":\"applied\",\"request_key\":");
            try writeJsonString(w, request_key);
            try w.print(",\"entity\":{{\"present\":{s},\"incarnation\":", .{if (ap.entity.present) "true" else "false"});
            try writeHexString(w, &ap.entity.incarnation);
            try w.writeAll(",\"revision\":");
            try writeHexString(w, &ap.entity.revision);
            try w.writeAll("},\"version\":{\"domain\":");
            try writeHexString(w, &ap.version.domain);
            try w.print(",\"sequence\":{d}}}}}\n", .{ap.version.sequence});
        },
        .rejected => |rej| {
            try w.writeAll("{\"status\":\"rejected\",\"request_key\":");
            try writeJsonString(w, request_key);
            try w.writeAll(",\"rejection\":");
            try writeJsonString(w, @tagName(rej));
            try w.writeAll("}\n");
        },
    }
}

fn writeEntityKeyField(w: *std.Io.Writer, field_name: []const u8, hex_name: []const u8, raw: []const u8, leading_comma: bool) !void {
    if (leading_comma) try w.writeByte(',');
    try w.writeByte('"');
    try w.writeAll(field_name);
    try w.writeAll("\":");
    if (std.unicode.utf8ValidateSlice(raw)) {
        try writeJsonString(w, raw);
    } else {
        try w.writeAll("null,\"");
        try w.writeAll(hex_name);
        try w.writeAll("\":");
        try writeHexString(w, raw);
    }
}

fn writeEntityKeyFields(w: *std.Io.Writer, kind: ?[]const u8, key: ?[]const u8, leading_comma: bool) !void {
    var need_comma = leading_comma;
    if (kind) |k| {
        try writeEntityKeyField(w, "kind", "kind_hex", k, need_comma);
        need_comma = true;
    }
    if (key) |k| {
        try writeEntityKeyField(w, "key", "key_hex", k, need_comma);
    }
}

pub fn writeGetEntityResult(w: *std.Io.Writer, res: wire.types.GetEntityResult, kind: ?[]const u8, key: ?[]const u8) !void {
    try w.print("{{\"found\":{s},\"view\":{d},\"cut\":{d}", .{
        if (res.found) "true" else "false",
        res.view,
        res.cut,
    });
    try writeEntityKeyFields(w, kind, key, true);
    if (res.found != res.entity.present) return error.InvalidEntityMetadata;
    if (!res.found and res.source_json != null) return error.InvalidSearchResult;
    if (res.source_json) |src| try wire.types.search_inspect.validateSourceJson(src);

    try w.print(",\"entity\":{{\"present\":{s},\"incarnation\":", .{if (res.entity.present) "true" else "false"});
    try writeHexString(w, &res.entity.incarnation);
    try w.writeAll(",\"revision\":");
    try writeHexString(w, &res.entity.revision);
    try w.writeByte('}');
    if (res.source_json) |src| {
        try w.writeAll(",\"source\":");
        try w.writeAll(src);
    }
    try w.writeAll("}\n");
}

pub fn writeExplainTree(w: *std.Io.Writer, tree: wire.types.ExplainTree) !void {
    if (tree.nodes.len == 0) {
        try w.writeAll("null");
        return;
    }
    // Enforce acyclicity, bounded depth (<= 64), and bounded total node expansion
    // (<= 4096) BEFORE formatting so DAG/cyclic inputs can never spin.
    try tree.validate();
    const Frame = struct { idx: u32, next_child: usize, opened: bool };
    var stack: [wire.types.search_inspect.max_explain_depth + 1]Frame = undefined;
    var sp: usize = 0;
    stack[sp] = .{ .idx = tree.root, .next_child = 0, .opened = false };
    sp += 1;

    while (sp > 0) {
        var top = &stack[sp - 1];
        const node = tree.nodes[top.idx];
        if (!top.opened) {
            top.opened = true;
            const val_f: f64 = @floatCast(node.value);
            try w.print("{{\"matched\":{s},\"value\":", .{if (node.matched) "true" else "false"});
            if (std.math.isFinite(val_f)) {
                try w.print("{d}", .{val_f});
            } else {
                try w.writeAll("0");
            }
            try w.writeAll(",\"description\":");
            try writeJsonString(w, node.description);
            try w.writeAll(",\"relation\":");
            try writeJsonString(w, @tagName(node.relation));
            try w.writeAll(",\"details\":[");
        }
        if (top.next_child < node.children.len and sp < stack.len) {
            if (top.next_child != 0) try w.writeByte(',');
            const cid = node.children[top.next_child];
            top.next_child += 1;
            if (cid < tree.nodes.len) {
                stack[sp] = .{ .idx = cid, .next_child = 0, .opened = false };
                sp += 1;
            } else {
                try w.writeAll("null");
            }
        } else {
            try w.writeAll("]}");
            sp -= 1;
        }
    }
}

pub fn writeSearchResult(w: *std.Io.Writer, sr: wire.types.SearchResult) !void {
    return writeSearchResultImpl(w, sr, true);
}

/// Same JSON output as `writeSearchResult` when the caller has already
/// validated `sr` via `wire.methods.readSearchResult`, avoiding a duplicate
/// full JSON parse over large `_source` payloads.
pub fn writeSearchResultValidated(w: *std.Io.Writer, sr: wire.types.SearchResult) !void {
    return writeSearchResultImpl(w, sr, false);
}

fn writeSearchResultImpl(w: *std.Io.Writer, sr: wire.types.SearchResult, comptime validate_source: bool) !void {
    try w.print("{{\"view\":{d},\"cut\":{d},\"count\":{d},\"total_relation\":\"{s}\",\"hits\":[", .{
        sr.view,
        sr.cut,
        sr.count,
        if (sr.count_exact) "eq" else "gte",
    });
    for (sr.hits, 0..) |hit, i| {
        if (i != 0) try w.writeByte(',');
        try w.writeByte('{');
        try writeEntityKeyFields(w, hit.kind, hit.key, false);
        const sc: f64 = @floatCast(hit.score);
        if (std.math.isFinite(sc)) {
            try w.print(",\"score\":{d}", .{sc});
        } else {
            try w.writeAll(",\"score\":0");
        }
        if (hit.sort.len != 0) {
            try w.writeAll(",\"sort\":[");
            for (hit.sort, 0..) |sv, si| {
                if (si != 0) try w.writeByte(',');
                try writeOptScalar(w, sv);
            }
            try w.writeByte(']');
        }
        if (hit.values.len != 0) {
            if (sr.select_names.len == hit.values.len) {
                try w.writeAll(",\"values\":{");
                for (sr.select_names, hit.values, 0..) |nm, vv, vi| {
                    if (vi != 0) try w.writeByte(',');
                    try writeJsonString(w, nm);
                    try w.writeByte(':');
                    try writeOptScalar(w, vv);
                }
                try w.writeByte('}');
            } else {
                try w.writeAll(",\"values\":[");
                for (hit.values, 0..) |vv, vi| {
                    if (vi != 0) try w.writeByte(',');
                    try writeOptScalar(w, vv);
                }
                try w.writeByte(']');
            }
        }
        if (hit.collapse_key) |ck| {
            try w.writeAll(",\"collapse_key\":");
            try writeScalar(w, ck);
        }
        if (hit.source_json) |src| {
            if (comptime validate_source) try wire.types.search_inspect.validateSourceJson(src);
            try w.writeAll(",\"source\":");
            try w.writeAll(src);
        }
        if (hit.highlights.len != 0) {
            try wire.types.search_inspect.validateFieldHighlights(hit.highlights);
            try w.writeAll(",\"highlight\":{");
            for (hit.highlights, 0..) |fh, hi| {
                if (hi != 0) try w.writeByte(',');
                try writeJsonString(w, fh.field);
                try w.writeAll(":[");
                for (fh.passages, 0..) |p, pi| {
                    if (pi != 0) try w.writeByte(',');
                    const psc: f64 = @floatCast(p.score);
                    try w.print("{{\"start\":{d},\"end\":{d},\"matches\":{d},\"score\":", .{ p.start, p.end, p.matches });
                    if (std.math.isFinite(psc)) {
                        try w.print("{d}", .{psc});
                    } else {
                        try w.writeAll("0");
                    }
                    try w.writeAll(",\"html\":");
                    try writeJsonString(w, p.html);
                    try w.writeByte('}');
                }
                try w.writeByte(']');
            }
            try w.writeByte('}');
        }
        if (hit.explanation) |exp| {
            try w.writeAll(",\"explanation\":");
            try writeExplainTree(w, exp);
        }
        if (hit.links.len != 0) {
            try w.writeAll(",\"links\":");
            try writeAliasLinks(w, hit.links);
        }
        if (hit.inner_hits.len != 0) {
            try w.writeAll(",\"inner_hits\":{");
            for (hit.inner_hits, 0..) |grp, gi| {
                if (gi != 0) try w.writeByte(',');
                try writeJsonString(w, grp.name);
                try w.print(":{{\"total\":{d},\"hits\":[", .{grp.total});
                for (grp.hits, 0..) |ih, hi| {
                    if (hi != 0) try w.writeByte(',');
                    try w.print("{{\"offset\":{d}", .{ih.offset});
                    if (ih.row_index != 0) try w.print(",\"row_index\":{d}", .{ih.row_index});
                    if (ih.sort.len != 0) {
                        try w.writeAll(",\"sort\":[");
                        for (ih.sort, 0..) |sv, si| {
                            if (si != 0) try w.writeByte(',');
                            try writeOptScalar(w, sv);
                        }
                        try w.writeByte(']');
                    }
                    if (ih.source_json) |src| {
                        try wire.types.search_inspect.validateSourceJson(src);
                        try w.writeAll(",\"source\":");
                        try w.writeAll(src);
                    }
                    try w.writeByte('}');
                }
                try w.writeAll("]}");
            }
            try w.writeByte('}');
        }
        try w.writeByte('}');
    }
    try w.writeByte(']');

    if (sr.aggregates.len != 0 or sr.agg_tree.len != 0) {
        const named_aggs = sr.agg_tree.len != 0 or (sr.agg_names.len == sr.aggregates.len and sr.agg_names.len != 0);
        if (named_aggs) {
            try w.writeAll(",\"aggs\":{");
        } else {
            try w.writeAll(",\"aggregates\":[");
        }
        var wrote_any = false;
        for (sr.aggregates, 0..) |ag, i| {
            if (wrote_any) try w.writeByte(',');
            wrote_any = true;
            if (named_aggs) {
                if (i < sr.agg_names.len) {
                    try writeJsonString(w, sr.agg_names[i]);
                } else {
                    try w.print("\"_agg_{d}\"", .{i});
                }
                try w.writeByte(':');
                // Emit unified agg_tree-compatible JSON keys for all named DSL `aggs` entries.
                try w.print("{{\"matched_docs\":{d},\"missing_docs\":{d}", .{ ag.documents, ag.missing });
                const is_card = if (ag.kind) |k| k == .cardinality else ag.cardinality != null;
                const is_bucketed = if (ag.kind) |k|
                    (k == .terms or k == .histogram or k == .date_histogram)
                else
                    ag.terms.len != 0;
                if (is_card) {
                    try w.print(",\"value\":{d},\"approximate\":true", .{ag.cardinality orelse 0});
                } else if (is_bucketed) {
                    try w.writeAll(",\"buckets\":[");
                    for (ag.terms, 0..) |tb, ti| {
                        if (ti != 0) try w.writeByte(',');
                        try w.writeAll("{\"key\":");
                        try writeScalar(w, tb.value);
                        try w.print(",\"doc_count\":{d}}}", .{tb.documents});
                    }
                    try w.writeByte(']');
                } else {
                    try w.print(",\"count\":{d},\"min\":", .{ag.count});
                    try writeOptScalar(w, ag.min);
                    try w.writeAll(",\"max\":");
                    try writeOptScalar(w, ag.max);
                    try w.writeAll(",\"sum\":");
                    if (ag.sum) |s| try writeSum(w, s) else try w.writeAll("null");
                    try w.writeAll(",\"avg\":");
                    if (ag.average) |avg| {
                        const af: f64 = @floatCast(avg);
                        if (std.math.isFinite(af)) try w.print("{d}", .{af}) else try w.writeAll("null");
                    } else {
                        try w.writeAll("null");
                    }
                }
                try w.writeByte('}');
            } else {
                try w.print("{{\"documents\":{d},\"missing\":{d},\"count\":{d},\"min\":", .{ ag.documents, ag.missing, ag.count });
                try writeOptScalar(w, ag.min);
                try w.writeAll(",\"max\":");
                try writeOptScalar(w, ag.max);
                try w.writeAll(",\"sum\":");
                if (ag.sum) |s| try writeSum(w, s) else try w.writeAll("null");
                try w.writeAll(",\"average\":");
                if (ag.average) |avg| {
                    const af: f64 = @floatCast(avg);
                    if (std.math.isFinite(af)) try w.print("{d}", .{af}) else try w.writeAll("null");
                } else {
                    try w.writeAll("null");
                }
                try w.writeAll(",\"terms\":[");
                for (ag.terms, 0..) |tb, ti| {
                    if (ti != 0) try w.writeByte(',');
                    try w.writeAll("{\"value\":");
                    try writeScalar(w, tb.value);
                    try w.print(",\"documents\":{d}}}", .{tb.documents});
                }
                try w.writeByte(']');
                if (ag.cardinality) |card| {
                    try w.print(",\"cardinality\":{d}", .{card});
                }
                try w.writeByte('}');
            }
        }
        for (sr.agg_tree) |node| {
            if (wrote_any) try w.writeByte(',');
            wrote_any = true;
            try writeJsonString(w, node.name);
            try w.writeByte(':');
            try writeAggTreeNode(w, node);
        }
        try w.writeByte(if (named_aggs) '}' else ']');
    }

    if (sr.suggestions.len != 0) {
        try w.writeAll(",\"suggestions\":[");
        for (sr.suggestions, 0..) |sg, i| {
            if (i != 0) try w.writeByte(',');
            try w.writeAll("{\"name\":");
            try writeJsonString(w, sg.name);
            try w.writeAll(",\"options\":[");
            for (sg.options, 0..) |opt, oi| {
                if (oi != 0) try w.writeByte(',');
                try w.writeAll("{\"text\":");
                try writeJsonString(w, opt.text);
                const osc: f64 = @floatCast(opt.score);
                if (std.math.isFinite(osc)) {
                    try w.print(",\"score\":{d}", .{osc});
                } else {
                    try w.writeAll(",\"score\":0");
                }
                try w.print(",\"doc_freq\":{d}}}", .{opt.doc_freq});
            }
            try w.writeAll("]}");
        }
        try w.writeByte(']');
    }

    if (sr.window) |win| {
        try w.print(
            ",\"window\":{{\"candidates\":{d},\"ann_segments\":{d},\"exact_segments\":{d},\"fallback_segments\":{d},\"visited_nodes\":{d},\"distance_evaluations\":{d}}}",
            .{ win.candidates, win.ann_segments, win.exact_segments, win.fallback_segments, win.visited_nodes, win.distance_evaluations },
        );
    }

    if (sr.page) |pg| {
        try w.writeAll(",\"page\":{\"cursor\":");
        try writeHexString(w, pg.cursor);
        try w.print(",\"sequence\":{d}}}", .{pg.sequence});
    }

    if (sr.included) |inc| {
        if (inc.entities.len != 0) {
            try w.writeAll(",\"included\":{");
            var idx: usize = 0;
            var first_kind = true;
            while (idx < inc.entities.len) {
                const kind = inc.entities[idx].kind;
                if (!first_kind) try w.writeByte(',');
                first_kind = false;
                try writeJsonString(w, kind);
                try w.writeAll(":{");
                var first_key = true;
                while (idx < inc.entities.len and std.mem.eql(u8, inc.entities[idx].kind, kind)) : (idx += 1) {
                    const ent = inc.entities[idx];
                    if (!first_key) try w.writeByte(',');
                    first_key = false;
                    try writeJsonString(w, ent.key);
                    try w.writeAll(":{");
                    var wrote_field = false;
                    if (ent.source_json) |src| {
                        try wire.types.search_inspect.validateSourceJson(src);
                        try w.writeAll("\"source\":");
                        try w.writeAll(src);
                        wrote_field = true;
                    }
                    if (ent.links.len != 0) {
                        if (wrote_field) try w.writeByte(',');
                        try w.writeAll("\"links\":");
                        try writeAliasLinks(w, ent.links);
                    }
                    try w.writeByte('}');
                }
                try w.writeByte('}');
            }
            try w.writeByte('}');
        }
    }

    try w.writeAll("}\n");
}

fn writeOptFiniteF64(w: *std.Io.Writer, val: ?f64) !void {
    if (val) |v| {
        if (std.math.isFinite(v)) {
            try w.print("{d}", .{v});
            return;
        }
    }
    try w.writeAll("null");
}

fn writeAggTreeBucketKey(w: *std.Io.Writer, key: wire.types.search_agg_tree.BucketKey) !void {
    switch (key) {
        .filter => |s| try writeJsonString(w, s),
        .term => |s| {
            if (std.unicode.utf8ValidateSlice(s)) {
                try writeJsonString(w, s);
            } else {
                try w.writeAll("{\"bytes_hex\":");
                try writeHexString(w, s);
                try w.writeByte('}');
            }
        },
        .tuple => |items| {
            try w.writeByte('{');
            for (items, 0..) |item, i| {
                if (i != 0) try w.writeByte(',');
                try writeJsonString(w, item.name);
                try w.writeByte(':');
                try writeOptScalar(w, item.value);
            }
            try w.writeByte('}');
        },
        .range => |rg| {
            if (rg.key) |k| {
                try writeJsonString(w, k);
            } else {
                try w.print("{{\"index\":{d},\"from\":", .{rg.index});
                try writeOptScalar(w, rg.from);
                try w.writeAll(",\"to\":");
                try writeOptScalar(w, rg.to);
                try w.writeByte('}');
            }
        },
        .histogram_int => |n| try w.print("{d}", .{n}),
        .histogram_float => |f| try writeOptFiniteF64(w, f),
        .histogram_date => |us| try w.print("{d}", .{us}),
    }
}

fn writeAggTreeNode(w: *std.Io.Writer, node: wire.types.search_agg_tree.ResultNode) anyerror!void {
    try w.print("{{\"matched_docs\":{d},\"missing_docs\":{d}", .{ node.matched_docs, node.missing_docs });
    switch (node.payload) {
        .stats => |st| {
            try w.print(",\"count\":{d},\"min\":", .{st.count});
            try writeOptScalar(w, st.min);
            try w.writeAll(",\"max\":");
            try writeOptScalar(w, st.max);
            try w.writeAll(",\"sum\":");
            try writeSum(w, st.sum);
            try w.writeAll(",\"avg\":");
            try writeOptFiniteF64(w, st.average);
            if (st.variance_population != null or st.variance_sample != null or st.stddev_population != null or st.stddev_sample != null) {
                try w.writeAll(",\"variance_population\":");
                try writeOptFiniteF64(w, st.variance_population);
                try w.writeAll(",\"variance_sample\":");
                try writeOptFiniteF64(w, st.variance_sample);
                try w.writeAll(",\"stddev_population\":");
                try writeOptFiniteF64(w, st.stddev_population);
                try w.writeAll(",\"stddev_sample\":");
                try writeOptFiniteF64(w, st.stddev_sample);
            }
        },
        .scripted_metric => |sm| {
            try w.writeAll(",\"value\":");
            try writeOptFiniteF64(w, sm.value);
            if (sm.state.len != 0) {
                try w.writeAll(",\"state\":[");
                for (sm.state, 0..) |sv, i| {
                    if (i != 0) try w.writeByte(',');
                    try writeOptFiniteF64(w, sv);
                }
                try w.writeByte(']');
            }
        },
        .cardinality => |c| {
            try w.print(",\"value\":{d},\"approximate\":{s}", .{ c.value, if (c.approximate) "true" else "false" });
        },
        .percentiles => |p| {
            try w.print(",\"value_count\":{d},\"approximate\":{s},\"values\":[", .{ p.value_count, if (p.approximate) "true" else "false" });
            for (p.values, 0..) |pv, i| {
                if (i != 0) try w.writeByte(',');
                try w.print("{{\"percent\":{d},\"value\":", .{pv.percent});
                try writeOptFiniteF64(w, pv.value);
                try w.writeByte('}');
            }
            try w.writeByte(']');
        },
        .top_hits => |hits| {
            try w.writeAll(",\"hits\":[");
            for (hits, 0..) |h, i| {
                if (i != 0) try w.writeByte(',');
                try w.writeByte('{');
                try writeEntityKeyFields(w, h.kind, h.key, false);
                if (h.score) |sc| {
                    try w.writeAll(",\"score\":");
                    try writeOptFiniteF64(w, @floatCast(sc));
                }
                if (h.sort.len != 0) {
                    try w.writeAll(",\"sort\":[");
                    for (h.sort, 0..) |sv, si| {
                        if (si != 0) try w.writeByte(',');
                        try writeOptScalar(w, sv);
                    }
                    try w.writeByte(']');
                }
                if (h.fields.len != 0) {
                    try w.writeAll(",\"fields\":{");
                    for (h.fields, 0..) |fld, fi| {
                        if (fi != 0) try w.writeByte(',');
                        try writeJsonString(w, fld.name);
                        try w.writeAll(":[");
                        for (fld.values, 0..) |fv, vi| {
                            if (vi != 0) try w.writeByte(',');
                            try writeScalar(w, fv);
                        }
                        try w.writeByte(']');
                    }
                    try w.writeByte('}');
                }
                if (h.source_json) |src| {
                    try wire.types.search_inspect.validateSourceJson(src);
                    try w.writeAll(",\"source\":");
                    try w.writeAll(src);
                }
                try w.writeByte('}');
            }
            try w.writeByte(']');
        },
        .buckets => |buckets| {
            if (node.other_docs != 0 or !node.other_docs_exact) {
                try w.print(",\"other_docs\":{d},\"other_docs_exact\":{s}", .{ node.other_docs, if (node.other_docs_exact) "true" else "false" });
                if (!node.other_docs_exact) {
                    try w.print(",\"doc_count_error_upper_bound\":{d}", .{node.doc_count_error_upper_bound});
                }
            }
            if (node.after_key_hex) |hex| {
                try w.writeAll(",\"after_key\":");
                try writeJsonString(w, hex);
            }
            try w.writeAll(",\"buckets\":[");
            for (buckets, 0..) |b, i| {
                if (i != 0) try w.writeByte(',');
                try w.writeAll("{\"key\":");
                try writeAggTreeBucketKey(w, b.key);
                if (b.key == .range) {
                    if (b.key.range.key != null) {
                        try w.writeAll(",\"from\":");
                        try writeOptScalar(w, b.key.range.from);
                        try w.writeAll(",\"to\":");
                        try writeOptScalar(w, b.key.range.to);
                    }
                }
                try w.print(",\"doc_count\":{d},\"value_count\":{d}", .{ b.doc_count, b.value_count });
                if (b.children.len != 0) {
                    try w.writeAll(",\"aggs\":{");
                    for (b.children, 0..) |ch, ci| {
                        if (ci != 0) try w.writeByte(',');
                        try writeJsonString(w, ch.name);
                        try w.writeByte(':');
                        try writeAggTreeNode(w, ch);
                    }
                    try w.writeByte('}');
                }
                try w.writeByte('}');
            }
            try w.writeByte(']');
        },
        .nested => |n| {
            try w.print(",\"doc_count\":{d}", .{n.doc_count});
            if (n.children.len != 0) {
                try w.writeAll(",\"aggs\":{");
                for (n.children, 0..) |ch, ci| {
                    if (ci != 0) try w.writeByte(',');
                    try writeJsonString(w, ch.name);
                    try w.writeByte(':');
                    try writeAggTreeNode(w, ch);
                }
                try w.writeByte('}');
            }
        },
    }
    if (node.pipelines.len != 0) {
        try w.writeAll(",\"pipelines\":{");
        for (node.pipelines, 0..) |p, i| {
            if (i != 0) try w.writeByte(',');
            try writeJsonString(w, p.name);
            try w.writeAll(":{");
            if (p.values.len != 0) {
                try w.writeAll("\"values\":[");
                for (p.values, 0..) |mv, vi| {
                    if (vi != 0) try w.writeByte(',');
                    try writeOptFiniteF64(w, mv);
                }
                try w.writeByte(']');
            } else {
                try w.writeAll("\"value\":");
                try writeOptFiniteF64(w, p.value);
            }
            try w.writeByte('}');
        }
        try w.writeByte('}');
    }
    try w.writeByte('}');
}

pub fn writeIngestProgress(w: *std.Io.Writer, p: wire.ingestion.Progress, domain: [16]u8) !void {
    try w.writeAll("{\"handle\":{\"id\":");
    try writeHexString(w, &p.handle.id);
    try w.print(",\"epoch\":{d}}},\"append_slots\":{d},\"decision\":", .{ p.handle.epoch, p.append_slots });
    try writeJsonString(w, @tagName(p.decision));
    try w.writeAll(",\"phase\":");
    try writeJsonString(w, @tagName(p.phase));
    try w.writeAll(",\"failure\":");
    try writeJsonString(w, @tagName(p.failure));
    try w.print(
        ",\"pages\":{d},\"received\":{d},\"terminal\":{d},\"succeeded\":{d},\"pending_bytes\":{d},\"chain\":",
        .{ p.pages, p.received, p.terminal, p.succeeded, p.pending_bytes },
    );
    try writeHexString(w, &p.chain);
    try w.print(",\"last_version\":{d},\"next\":{d},\"complete\":{s}", .{
        p.last_version,
        p.next,
        if (p.complete()) "true" else "false",
    });
    if (p.results.len != 0) {
        try w.writeAll(",\"results\":[");
        for (p.results, 0..) |it, i| {
            if (i != 0) try w.writeByte(',');
            try w.print("{{\"ordinal\":{d},\"status\":", .{it.ordinal});
            try writeJsonString(w, @tagName(it.status));
            if (it.version) |v| try w.print(",\"version\":{d}", .{v});
            if (try it.outcome(domain)) |oc| {
                switch (oc) {
                    .applied => |ap| {
                        try w.writeAll(",\"incarnation\":");
                        try writeHexString(w, &ap.incarnation);
                        try w.writeAll(",\"revision\":");
                        try writeHexString(w, &ap.revision);
                    },
                    .rejected => |rej| {
                        try w.writeAll(",\"rejection\":");
                        try writeJsonString(w, @tagName(rej));
                    },
                }
            }
            try w.writeByte('}');
        }
        try w.writeByte(']');
    }
    try w.writeAll("}\n");
}

pub fn writeRoutesProjection(w: *std.Io.Writer, proj: wire.routing.Projection) !void {
    try w.writeAll("{\"revision\":");
    try writeHexString(w, &proj.revision);
    try w.writeAll(",\"routes\":[");
    for (proj.routes, 0..) |entry, i| {
        if (i != 0) try w.writeByte(',');
        try w.writeAll("{\"kind\":");
        try writeJsonString(w, entry.kind);
        try w.print(",\"first\":{d},\"last\":{d},\"destination\":", .{ entry.first, entry.last });
        if (entry.destination) |d| {
            try w.print("{{\"node\":{d},\"host\":", .{d.node});
            try writeJsonString(w, d.endpoint.host);
            try w.print(",\"port\":{d},\"server_name\":", .{d.endpoint.port});
            try writeJsonString(w, d.endpoint.server_name);
            try w.writeByte('}');
        } else {
            try w.writeAll("null");
        }
        try w.writeByte('}');
    }
    try w.writeAll("]}\n");
}

pub fn writeBackupResult(w: *std.Io.Writer, res: wire.backup.BackupResult) !void {
    try w.writeAll("{\"id\":");
    try writeHexString(w, &res.id);
    try w.writeAll(",\"decision\":");
    try writeJsonString(w, @tagName(res.decision));
    try w.writeAll(",\"phase\":");
    try writeJsonString(w, @tagName(res.phase));
    try w.print(
        ",\"backup_ts\":{d},\"shards\":{d},\"total_blobs\":{d},\"new_blobs\":{d},\"reused_blobs\":{d},\"total_bytes\":{d},\"new_bytes\":{d},\"started\":{d},\"completed\":{d},\"message\":",
        .{ res.backup_ts, res.shards, res.total_blobs, res.new_blobs, res.reused_blobs, res.total_bytes, res.new_bytes, res.started, res.completed },
    );
    try writeJsonString(w, res.message);
    try w.print(",\"terminal\":{s}}}\n", .{if (res.isTerminal()) "true" else "false"});
}

pub fn writeVerifyBackupResult(w: *std.Io.Writer, res: wire.backup.VerifyResult) !void {
    try w.print("{{\"valid\":{s},\"backup_id\":", .{if (res.valid) "true" else "false"});
    try writeHexString(w, &res.backup_id);
    try w.print(",\"backup_ts\":{d},\"shards\":{d},\"verified_blobs\":{d},\"verified_bytes\":{d},\"message\":", .{
        res.backup_ts,
        res.shards,
        res.verified_blobs,
        res.verified_bytes,
    });
    try writeJsonString(w, res.message);
    try w.writeAll("}\n");
}

pub fn writeRestoreResult(w: *std.Io.Writer, res: wire.backup.RestoreResult) !void {
    try w.writeAll("{\"id\":");
    try writeHexString(w, &res.id);
    try w.writeAll(",\"decision\":");
    try writeJsonString(w, @tagName(res.decision));
    try w.writeAll(",\"phase\":");
    try writeJsonString(w, @tagName(res.phase));
    try w.writeAll(",\"backup_id\":");
    try writeHexString(w, &res.backup_id);
    try w.print(",\"backup_ts\":{d},\"restored_shards\":{d},\"restored_entities\":{d},\"started\":{d},\"completed\":{d},\"message\":", .{
        res.backup_ts,
        res.restored_shards,
        res.restored_entities,
        res.started,
        res.completed,
    });
    try writeJsonString(w, res.message);
    try w.print(",\"terminal\":{s}}}\n", .{if (res.isTerminal()) "true" else "false"});
}

pub fn writeByQueryResult(w: *std.Io.Writer, res: wire.lifecycle.ByQueryResult) !void {
    try w.writeAll("{\"id\":");
    try writeHexString(w, &res.id);
    try w.writeAll(",\"op\":");
    try writeJsonString(w, @tagName(res.op));
    try w.writeAll(",\"decision\":");
    try writeJsonString(w, @tagName(res.decision));
    try w.writeAll(",\"phase\":");
    try writeJsonString(w, @tagName(res.phase));
    try w.writeAll(",\"conflicts_policy\":");
    try writeJsonString(w, @tagName(res.conflicts_policy));
    try w.print(",\"cancel_requested\":{s},\"snapshot_hlc\":{d},\"version\":", .{
        if (res.cancel_requested) "true" else "false",
        res.snapshot_hlc,
    });
    if (res.version) |ver| {
        try w.writeAll("{\"domain\":");
        try writeHexString(w, &ver.domain);
        try w.print(",\"sequence\":{d}}}", .{ver.sequence});
    } else {
        try w.writeAll("null");
    }
    try w.print(
        ",\"matched\":{d},\"succeeded\":{d},\"version_conflicts\":{d},\"batches\":{d},\"started\":{d},\"completed\":{d},\"message\":",
        .{ res.matched, res.succeeded, res.version_conflicts, res.batches, res.started, res.completed },
    );
    try writeJsonString(w, res.message);
    try w.print(",\"terminal\":{s}}}\n", .{if (res.isTerminal()) "true" else "false"});
}

pub fn writeRotateKeyResult(w: *std.Io.Writer, res: wire.lifecycle.RotateKeyResult) !void {
    try w.print("{{\"active_key_id\":{d},\"keyring_revision\":{d},\"historical_keys\":{d},\"algorithm\":", .{
        res.active_key_id,
        res.keyring_revision,
        res.historical_keys,
    });
    try writeJsonString(w, res.algorithm);
    try w.writeAll("}\n");
}

pub fn writeSchemaCut(w: *std.Io.Writer, cut: wire.schema.Cut) !void {
    try w.print("{{\"index\":{d},\"visible\":{d}}}", .{ cut.index, cut.visible });
}

pub fn writeSchemaResultObject(w: *std.Io.Writer, res: wire.schema.Result) !void {
    try w.writeAll("{\"id\":");
    try writeHexString(w, &res.id);
    try w.writeAll(",\"decision\":");
    try writeJsonString(w, @tagName(res.decision));
    try w.print(",\"epoch\":{d},\"phase\":", .{res.epoch});
    try writeJsonString(w, @tagName(res.phase));
    try w.writeAll(",\"cut\":");
    try writeSchemaCut(w, res.cut);
    try w.writeAll(",\"closed\":");
    if (res.closed) |c| try writeSchemaCut(w, c) else try w.writeAll("null");
    try w.writeAll(",\"activated\":");
    if (res.activated) |c| try writeSchemaCut(w, c) else try w.writeAll("null");
    const terminal = (res.phase == .aborted or res.phase == .activated or res.phase == .checkpointed);
    try w.print(",\"terminal\":{s}}}", .{if (terminal) "true" else "false"});
}

pub fn writeSchemaResult(w: *std.Io.Writer, res: wire.schema.Result) !void {
    try writeSchemaResultObject(w, res);
    try w.writeByte('\n');
}

pub fn writeLayoutResult(w: *std.Io.Writer, res: wire.layout.Result) !void {
    try w.writeAll("{\"id\":");
    try writeHexString(w, &res.id);
    try w.writeAll(",\"decision\":");
    try writeJsonString(w, @tagName(res.decision));
    try w.writeAll(",\"phase\":");
    try writeJsonString(w, @tagName(res.phase));
    const terminal = (res.phase == .completed or res.phase == .cancelled);
    try w.print(",\"started\":{d},\"activated\":{d},\"completed\":{d},\"terminal\":{s}}}\n", .{
        res.started,
        res.activated,
        res.completed,
        if (terminal) "true" else "false",
    });
}

pub fn writeMembershipResult(w: *std.Io.Writer, res: wire.membership.Result) !void {
    try w.writeAll("{\"id\":");
    try writeHexString(w, &res.id);
    try w.writeAll(",\"decision\":");
    try writeJsonString(w, @tagName(res.decision));
    const terminal = (res.completed != 0);
    try w.print(",\"started\":{d},\"completed\":{d},\"terminal\":{s}}}\n", .{
        res.started,
        res.completed,
        if (terminal) "true" else "false",
    });
}

pub fn writeOwnerResult(w: *std.Io.Writer, res: wire.owner.Result) !void {
    try w.writeAll("{\"id\":");
    try writeHexString(w, &res.id);
    try w.writeAll(",\"decision\":");
    try writeJsonString(w, @tagName(res.decision));
    try w.writeAll(",\"phase\":");
    try writeJsonString(w, @tagName(res.phase));
    const terminal = (res.phase != .preparing);
    try w.print(",\"owner\":{d},\"started\":{d},\"completed\":{d},\"terminal\":{s}}}\n", .{
        res.owner,
        res.started,
        res.completed,
        if (terminal) "true" else "false",
    });
}

pub fn writeCollectionInfoObject(w: *std.Io.Writer, col: wire.collection.CollectionInfo) !void {
    try wire.types.search_inspect.validateSourceJson(col.schema_json);
    try w.writeAll("{\"kind\":");
    try writeJsonString(w, col.kind);
    try w.writeAll(",\"fingerprint\":");
    try writeHexString(w, &col.fingerprint);
    try w.print(",\"revision\":{d},\"default_ttl_ms\":{d},\"total_docs\":{d},\"schema\":{s},\"shards\":[", .{
        col.revision,
        col.default_ttl_ms,
        col.total_docs,
        col.schema_json,
    });
    for (col.shards, 0..) |sh, i| {
        if (i != 0) try w.writeByte(',');
        try w.print("{{\"shard_id\":{d},\"range_first\":{d},\"range_last\":{d},\"epoch\":{d},\"leader_node\":{d},\"live_docs\":{d},\"voters\":[", .{
            sh.shard_id,
            sh.range_first,
            sh.range_last,
            sh.epoch,
            sh.leader_node,
            sh.live_docs,
        });
        for (sh.voters, 0..) |v, vi| {
            if (vi != 0) try w.writeByte(',');
            try w.print("{d}", .{v});
        }
        try w.writeAll("]}");
    }
    try w.writeAll("]}");
}

pub fn writeCollectionInfo(w: *std.Io.Writer, col: wire.collection.CollectionInfo) !void {
    try writeCollectionInfoObject(w, col);
    try w.writeByte('\n');
}

pub fn writeCollectionList(w: *std.Io.Writer, list: wire.collection.ListResult) !void {
    try w.writeAll("{\"collections\":[");
    for (list.collections, 0..) |col, i| {
        if (i != 0) try w.writeByte(',');
        try writeCollectionInfoObject(w, col);
    }
    try w.writeAll("]}\n");
}

pub fn writeCollectionGet(w: *std.Io.Writer, gr: wire.collection.GetResult) !void {
    if (!gr.found) {
        try w.writeAll("{\"found\":false}\n");
        return;
    }
    try w.writeAll("{\"found\":true,\"collection\":");
    try writeCollectionInfoObject(w, gr.collection.?);
    try w.writeAll("}\n");
}

pub fn writeCollectionUpdate(w: *std.Io.Writer, ur: wire.collection.UpdateResult) !void {
    if (!ur.found) {
        try w.writeAll("{\"found\":false}\n");
        return;
    }
    try w.writeAll("{\"collection\":");
    try writeCollectionInfoObject(w, ur.collection.?);
    try w.writeAll(",\"task\":");
    try writeSchemaResultObject(w, ur.task.?);
    try w.writeAll("}\n");
}

pub fn writeCollectionDrop(w: *std.Io.Writer, dr: wire.collection.DropResult) !void {
    try w.print("{{\"dropped\":{s},\"kind\":", .{if (dr.found) "true" else "false"});
    try writeJsonString(w, dr.kind);
    try w.print(",\"dropped_shards\":{d}}}\n", .{dr.dropped_shards});
}

pub fn writeAnalyzeResult(w: *std.Io.Writer, ar: wire.collection.AnalyzeResult) !void {
    try w.writeAll("{\"analyzer\":");
    try writeJsonString(w, ar.analyzer);
    try w.writeAll(",\"tokens\":[");
    for (ar.tokens, 0..) |tok, i| {
        if (i != 0) try w.writeByte(',');
        try w.writeAll("{\"text\":");
        try writeJsonString(w, tok.text);
        try w.print(",\"position\":{d},\"position_length\":{d},\"start_offset\":{d},\"end_offset\":{d}}}", .{
            tok.position,
            tok.position_length,
            tok.start_offset,
            tok.end_offset,
        });
    }
    try w.writeAll("]}\n");
}

pub fn writeClusterPermsArray(w: *std.Io.Writer, mask: u32) !void {
    try w.writeByte('[');
    var first = true;
    for (wire.iam.ClusterPerms.named) |entry| {
        if ((mask & entry.bit) != 0) {
            if (!first) try w.writeByte(',');
            first = false;
            try writeJsonString(w, entry.name);
        }
    }
    try w.writeByte(']');
}

pub fn writeKindRulesArray(w: *std.Io.Writer, rules: []const wire.iam.KindRule) !void {
    try w.writeByte('[');
    for (rules, 0..) |r, i| {
        if (i != 0) try w.writeByte(',');
        try w.writeAll("{\"pattern\":");
        try writeJsonString(w, r.pattern);
        try w.writeAll(",\"actions\":[");
        var first = true;
        for (wire.iam.KindActions.named) |act| {
            if ((r.actions & act.bit) != 0) {
                if (!first) try w.writeByte(',');
                first = false;
                try writeJsonString(w, act.name);
            }
        }
        try w.writeAll("]}");
    }
    try w.writeByte(']');
}

pub fn writePrincipalInfoObject(w: *std.Io.Writer, p: wire.iam.PrincipalInfo) !void {
    try w.writeAll("{\"principal\":");
    try writeJsonString(w, p.principal);
    try w.writeAll(",\"principal_type\":");
    try writeJsonString(w, p.principal_type.label());
    try w.writeAll(",\"roles\":[");
    for (p.roles, 0..) |rn, i| {
        if (i != 0) try w.writeByte(',');
        try writeJsonString(w, rn);
    }
    try w.writeAll("],\"cluster_perms\":");
    try writeClusterPermsArray(w, p.cluster_perms);
    try w.writeAll(",\"kinds\":");
    try writeKindRulesArray(w, p.kind_rules);
    try w.print(",\"expires_at_ms\":{d}}}", .{p.expires_at_ms});
}

pub fn writePrincipalInfo(w: *std.Io.Writer, p: wire.iam.PrincipalInfo) !void {
    try writePrincipalInfoObject(w, p);
    try w.writeByte('\n');
}

pub fn writeIamAuthResult(w: *std.Io.Writer, ar: wire.iam.AuthResult) !void {
    try w.print("{{\"authenticated\":{s}", .{if (ar.authenticated) "true" else "false"});
    if (ar.principal) |p| {
        try w.writeAll(",\"principal\":");
        try writePrincipalInfoObject(w, p);
    }
    try w.writeAll("}\n");
}

pub fn writeRoleViewObject(w: *std.Io.Writer, rv: wire.iam.RoleView) !void {
    try w.writeAll("{\"name\":");
    try writeJsonString(w, rv.name);
    try w.print(",\"builtin\":{s},\"description\":", .{if (rv.builtin) "true" else "false"});
    try writeJsonString(w, rv.description);
    try w.writeAll(",\"cluster_perms\":");
    try writeClusterPermsArray(w, rv.cluster_perms);
    try w.writeAll(",\"kinds\":");
    try writeKindRulesArray(w, rv.kind_rules);
    try w.writeByte('}');
}

fn writeAliasLinks(w: *std.Io.Writer, links: []const wire.types.search_include.AliasLinks) !void {
    try w.writeByte('{');
    for (links, 0..) |al, ai| {
        if (ai != 0) try w.writeByte(',');
        try writeJsonString(w, al.alias);
        try w.writeAll(":[");
        for (al.refs, 0..) |ref, ri| {
            if (ri != 0) try w.writeByte(',');
            try w.writeAll("{\"kind\":");
            try writeJsonString(w, ref.kind);
            try w.writeAll(",\"key\":");
            try writeJsonString(w, ref.key);
            try w.writeByte('}');
        }
        try w.writeByte(']');
    }
    try w.writeByte('}');
}

pub fn writeRoleView(w: *std.Io.Writer, rv: wire.iam.RoleView) !void {
    try writeRoleViewObject(w, rv);
    try w.writeByte('\n');
}

pub fn writeRoleList(w: *std.Io.Writer, list: wire.iam.RoleListResult) !void {
    try w.writeAll("{\"roles\":[");
    for (list.roles, 0..) |rv, i| {
        if (i != 0) try w.writeByte(',');
        try writeRoleViewObject(w, rv);
    }
    try w.writeAll("]}\n");
}

pub fn writeUserViewObject(w: *std.Io.Writer, uv: wire.iam.UserView) !void {
    try w.writeAll("{\"username\":");
    try writeJsonString(w, uv.username);
    try w.print(",\"enabled\":{s},\"principal_type\":", .{if (uv.enabled) "true" else "false"});
    try writeJsonString(w, uv.principal_type.label());
    try w.writeAll(",\"roles\":[");
    for (uv.roles, 0..) |rn, i| {
        if (i != 0) try w.writeByte(',');
        try writeJsonString(w, rn);
    }
    try w.print("],\"created_at_ms\":{d},\"updated_at_ms\":{d}}}", .{ uv.created_at_ms, uv.updated_at_ms });
}

pub fn writeUserView(w: *std.Io.Writer, uv: wire.iam.UserView) !void {
    try writeUserViewObject(w, uv);
    try w.writeByte('\n');
}

pub fn writeUserList(w: *std.Io.Writer, list: wire.iam.UserListResult) !void {
    try w.writeAll("{\"users\":[");
    for (list.users, 0..) |uv, i| {
        if (i != 0) try w.writeByte(',');
        try writeUserViewObject(w, uv);
    }
    try w.writeAll("]}\n");
}

pub fn writeApiKeyViewObject(w: *std.Io.Writer, kv: wire.iam.ApiKeyView) !void {
    try w.writeAll("{\"id\":");
    try writeJsonString(w, kv.id);
    try w.writeAll(",\"name\":");
    try writeJsonString(w, kv.name);
    try w.writeAll(",\"owner\":");
    try writeJsonString(w, kv.owner);
    try w.writeAll(",\"cluster_perms\":");
    try writeClusterPermsArray(w, kv.cluster_perms);
    try w.writeAll(",\"kinds\":");
    try writeKindRulesArray(w, kv.kind_rules);
    try w.print(",\"created_at_ms\":{d},\"expires_at_ms\":{d},\"revoked\":{s}}}", .{
        kv.created_at_ms,
        kv.expires_at_ms,
        if (kv.revoked) "true" else "false",
    });
}

pub fn writeApiKeyList(w: *std.Io.Writer, list: wire.iam.ApiKeyListResult) !void {
    try w.writeAll("{\"api_keys\":[");
    for (list.api_keys, 0..) |kv, i| {
        if (i != 0) try w.writeByte(',');
        try writeApiKeyViewObject(w, kv);
    }
    try w.writeAll("]}\n");
}

pub fn writeCreateApiKeyResult(w: *std.Io.Writer, res: wire.iam.CreateApiKeyResult) !void {
    try w.writeAll("{\"api_key\":");
    try writeApiKeyViewObject(w, res.api_key);
    try w.writeAll(",\"secret\":");
    try writeJsonString(w, res.secret);
    try w.writeAll("}\n");
}

pub fn writeIamDeleteResult(w: *std.Io.Writer, dr: wire.iam.DeleteResult) !void {
    try w.print("{{\"deleted\":{s},\"name\":", .{if (dr.deleted) "true" else "false"});
    try writeJsonString(w, dr.name);
    try w.writeAll("}\n");
}

fn writeFiniteF64(w: *std.Io.Writer, v: f64) !void {
    if (std.math.isFinite(v)) {
        try w.print("{d:.3}", .{v});
    } else {
        try w.writeAll("0");
    }
}

pub fn writeClusterOverview(w: *std.Io.Writer, ov: wire.admin_obs.ClusterOverviewResult) !void {
    try w.writeAll("{\"domain\":");
    try writeHexString(w, &ov.domain);
    try w.writeAll(",\"status\":");
    try writeJsonString(w, ov.status.label());
    try w.print(",\"meta_leader\":{d},\"topology_epoch\":{d},\"nodes\":[", .{ ov.meta_leader, ov.topology_epoch });
    for (ov.nodes, 0..) |n, i| {
        if (i != 0) try w.writeByte(',');
        try w.print("{{\"node_id\":{d},\"peer_addr\":", .{n.node_id});
        try writeJsonString(w, n.peer_addr);
        try w.writeAll(",\"endpoint\":");
        try writeJsonString(w, n.endpoint);
        try w.print(
            ",\"alive\":{s},\"ready\":{s},\"draining\":{s},\"meta_leader\":{d},\"meta_applied_index\":{d}",
            .{
                if (n.alive) "true" else "false",
                if (n.ready) "true" else "false",
                if (n.draining) "true" else "false",
                n.meta_leader,
                n.meta_applied_index,
            },
        );
        try w.print(
            ",\"cpu\":{{\"user_us\":{d},\"sys_us\":{d}}},\"rss_bytes\":{d}",
            .{ n.cpu_user_us, n.cpu_sys_us, n.rss_bytes },
        );
        try w.print(
            ",\"memory\":{{\"data_used\":{d},\"data_limit\":{d},\"control_used\":{d},\"control_limit\":{d},\"native_used\":{d},\"native_limit\":{d}}}",
            .{ n.data_heap_used, n.data_heap_limit, n.control_heap_used, n.control_heap_limit, n.native_heap_used, n.native_heap_limit },
        );
        try w.print(",\"disk\":{{\"used_bytes\":{d},\"limit_bytes\":{d},\"stage\":", .{ n.disk_used_bytes, n.disk_limit_bytes });
        try writeJsonString(w, wire.admin_obs.diskStageLabel(n.disk_stage));
        try w.writeAll("},\"latency\":{\"search\":{\"p50_ms\":");
        try writeFiniteF64(w, n.search_p50_ms);
        try w.writeAll(",\"p95_ms\":");
        try writeFiniteF64(w, n.search_p95_ms);
        try w.print(",\"count\":{d}}},\"write\":{{\"p50_ms\":", .{n.search_count});
        try writeFiniteF64(w, n.write_p50_ms);
        try w.writeAll(",\"p95_ms\":");
        try writeFiniteF64(w, n.write_p95_ms);
        try w.print(",\"count\":{d}}}}},\"live_docs\":{d},\"mounted_shards\":{d},\"fenced_shards\":{d}}}", .{
            n.write_count,
            n.live_docs,
            n.mounted_shards,
            n.fenced_shards,
        });
    }
    try w.writeAll("],\"shards\":[");
    for (ov.shards, 0..) |sh, i| {
        if (i != 0) try w.writeByte(',');
        try w.print("{{\"shard_id\":{d},\"kind\":", .{sh.shard_id});
        try writeJsonString(w, sh.kind);
        try w.print(",\"range_first\":{d},\"range_last\":{d},\"voters\":[", .{ sh.range_first, sh.range_last });
        for (sh.voters, 0..) |v, vi| {
            if (vi != 0) try w.writeByte(',');
            try w.print("{d}", .{v});
        }
        try w.print("],\"leader\":{d},\"live_docs\":{d},\"applied_index\":{d},\"fenced\":{s},\"frozen\":{s}}}", .{
            sh.leader,
            sh.live_docs,
            sh.applied_index,
            if (sh.fenced) "true" else "false",
            if (sh.frozen) "true" else "false",
        });
    }
    try w.writeAll("]}\n");
}

pub fn writeJobList(w: *std.Io.Writer, list: wire.admin_obs.JobListResult) !void {
    try w.writeAll("{\"jobs\":[");
    for (list.jobs, 0..) |j, i| {
        if (i != 0) try w.writeByte(',');
        try w.writeAll("{\"id\":");
        try writeHexString(w, &j.id);
        try w.writeAll(",\"type\":");
        try writeJsonString(w, j.job_type.label());
        try w.writeAll(",\"phase\":");
        try writeJsonString(w, j.phase);
        try w.writeAll(",\"decision\":");
        try writeJsonString(w, j.decision);
        try w.print(",\"terminal\":{s},\"started\":{d},\"completed\":{d},\"detail\":", .{
            if (j.terminal) "true" else "false",
            j.started,
            j.completed,
        });
        try writeJsonString(w, j.detail);
        try w.writeByte('}');
    }
    try w.writeAll("]}\n");
}

pub fn writeBackupList(w: *std.Io.Writer, list: wire.admin_obs.BackupListResult) !void {
    try w.writeAll("{\"repo_path\":");
    try writeJsonString(w, list.repo_path);
    try w.print(",\"encrypted\":{s},\"backups\":[", .{if (list.encrypted) "true" else "false"});
    for (list.backups, 0..) |b, i| {
        if (i != 0) try w.writeByte(',');
        try w.writeAll("{\"backup_id\":");
        try writeHexString(w, &b.backup_id);
        try w.writeAll(",\"parent_backup_id\":");
        if (b.parent_backup_id) |pid| {
            try writeHexString(w, &pid);
        } else {
            try w.writeAll("null");
        }
        try w.print(
            ",\"backup_ts\":{d},\"created_unix_ns\":{d},\"meta_epoch\":{d},\"shards\":{d},\"total_blobs\":{d},\"total_bytes\":{d},\"new_bytes\":{d},\"encrypted\":{s},\"kinds\":[",
            .{ b.backup_ts, b.created_unix_ns, b.meta_epoch, b.shards, b.total_blobs, b.total_bytes, b.new_bytes, if (b.encrypted) "true" else "false" },
        );
        for (b.kinds, 0..) |k, ki| {
            if (ki != 0) try w.writeByte(',');
            try writeJsonString(w, k);
        }
        try w.writeAll("]}");
    }
    try w.writeAll("]}\n");
}

pub fn writeLogList(w: *std.Io.Writer, list: wire.admin_obs.LogListResult) !void {
    try w.writeAll("{\"stream\":");
    try writeJsonString(w, list.stream.label());
    try w.print(",\"count\":{d},\"entries\":[", .{list.entries.len});
    for (list.entries, 0..) |raw, i| {
        if (i != 0) try w.writeByte(',');
        if (wire.types.search_inspect.validateSourceJson(raw)) |_| {
            try w.writeAll(raw);
        } else |_| {
            try w.writeAll("{\"raw\":");
            try writeJsonString(w, raw);
            try w.writeByte('}');
        }
    }
    try w.writeAll("]}\n");
}

test "sdk.result_json search/entity/inspect serialization and adversarial guards" {
    const a = std.testing.allocator;

    var out: std.Io.Writer.Allocating = .init(a);
    defer out.deinit();
    try writeSearchResult(&out.writer, .{
        .view = 10,
        .cut = 42,
        .count = 1,
        .hits = &.{.{
            .kind = "article",
            .key = "k\"1",
            .score = 1.5,
            .values = &.{.{ .unsigned = 99 }},
        }},
        .page = .{ .cursor = &.{ 0xde, 0xad }, .sequence = 1 },
    });
    const text = out.written();
    try std.testing.expect(std.mem.indexOf(u8, text, "\"count\":1") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "\"total_relation\":\"eq\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "\"key\":\"k\\\"1\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "\"cursor\":\"dead\"") != null);

    var gte_out: std.Io.Writer.Allocating = .init(a);
    defer gte_out.deinit();
    try writeSearchResult(&gte_out.writer, .{
        .view = 10,
        .cut = 42,
        .count = 5,
        .count_exact = false,
        .hits = &.{.{ .kind = "article", .key = "k1", .score = 1.0 }},
    });
    try std.testing.expect(std.mem.indexOf(u8, gte_out.written(), "\"total_relation\":\"gte\"") != null);

    // Non-UTF-8 binary key from native SDK emits valid UTF-8 JSON via `key_hex`.
    var bin_out: std.Io.Writer.Allocating = .init(a);
    defer bin_out.deinit();
    try writeSearchResult(&bin_out.writer, .{
        .view = 1,
        .cut = 2,
        .count = 1,
        .hits = &.{.{ .kind = "art", .key = "\xff\xfe", .score = 1.0 }},
    });
    try std.testing.expect(std.unicode.utf8ValidateSlice(bin_out.written()));
    try std.testing.expect(std.mem.indexOf(u8, bin_out.written(), "\"key\":null,\"key_hex\":\"fffe\"") != null);

    // GA-QUERY-1: _source, highlight, explanation, and GetEntityResult formatting.
    var inspect_out: std.Io.Writer.Allocating = .init(a);
    defer inspect_out.deinit();
    const exp_nodes = [_]wire.types.ExplainNode{
        .{ .matched = true, .value = 2.5, .description = "bm25", .relation = .root, .children = &.{1} },
        .{ .matched = true, .value = 1.25, .description = "idf", .relation = .factor, .children = &.{} },
    };
    const hl_passages = [_]wire.types.HighlightPassage{
        .{ .start = 0, .end = 10, .matches = 1, .score = 1.5, .html = "<mark>zig</mark> search" },
    };
    const hls = [_]wire.types.FieldHighlight{.{ .field = "body", .passages = &hl_passages }};
    try writeSearchResult(&inspect_out.writer, .{
        .view = 5,
        .cut = 5,
        .count = 1,
        .hits = &.{.{
            .kind = "article",
            .key = "a1",
            .score = 2.5,
            .source_json = "{\"fields\":{\"title\":\"Hello\"}}",
            .highlights = &hls,
            .explanation = .{ .nodes = &exp_nodes, .root = 0 },
        }},
    });
    var parsed_sr = try std.json.parseFromSlice(std.json.Value, a, inspect_out.written(), .{});
    defer parsed_sr.deinit();
    const h0 = parsed_sr.value.object.get("hits").?.array.items[0].object;
    try std.testing.expectEqualStrings("Hello", h0.get("source").?.object.get("fields").?.object.get("title").?.string);
    try std.testing.expectEqualStrings("<mark>zig</mark> search", h0.get("highlight").?.object.get("body").?.array.items[0].object.get("html").?.string);
    const exp_obj = h0.get("explanation").?.object;
    try std.testing.expectEqualStrings("bm25", exp_obj.get("description").?.string);
    try std.testing.expectEqualStrings("idf", exp_obj.get("details").?.array.items[0].object.get("description").?.string);

    var ge_out: std.Io.Writer.Allocating = .init(a);
    defer ge_out.deinit();
    try writeGetEntityResult(&ge_out.writer, .{
        .found = true,
        .view = 9,
        .cut = 9,
        .entity = .{ .present = true, .incarnation = @splat(0xaa), .revision = @splat(0xbb) },
        .source_json = "{\"fields\":{\"title\":\"Point\"}}",
    }, "article", "a1");
    var parsed_ge = try std.json.parseFromSlice(std.json.Value, a, ge_out.written(), .{});
    defer parsed_ge.deinit();
    try std.testing.expectEqual(true, parsed_ge.value.object.get("found").?.bool);
    try std.testing.expectEqualStrings("Point", parsed_ge.value.object.get("source").?.object.get("fields").?.object.get("title").?.string);

    // Adversarial guards: reject injected `source_json` and cyclic `ExplainTree`.
    var bad_out: std.Io.Writer.Allocating = .init(a);
    defer bad_out.deinit();
    try std.testing.expectError(error.InvalidSearchResult, writeGetEntityResult(&bad_out.writer, .{
        .found = true,
        .view = 1,
        .cut = 1,
        .entity = .{ .present = true, .incarnation = @splat(0), .revision = @splat(0) },
        .source_json = "{}},\"injected\":true",
    }, "article", "a1"));

    const cyc_nodes = [_]wire.types.ExplainNode{
        .{ .matched = true, .value = 1.0, .description = "a", .relation = .root, .children = &.{1} },
        .{ .matched = true, .value = 1.0, .description = "b", .relation = .child, .children = &.{0} },
    };
    try std.testing.expectError(error.InvalidSearchResult, writeSearchResult(&bad_out.writer, .{
        .view = 1,
        .cut = 1,
        .count = 1,
        .hits = &.{.{ .kind = "article", .key = "a1", .score = 1.0, .explanation = .{ .nodes = &cyc_nodes, .root = 0 } }},
    }));

    // ZS-375: Non-UTF-8 binary entity keys in agg_tree `top_hits` and binary `terms` bucket keys emit valid JSON with hex fallback.
    var agg_bin_out: std.Io.Writer.Allocating = .init(a);
    defer agg_bin_out.deinit();
    const bin_key = "\xff\xfe\x00\x01";
    const th_hits = [_]wire.types.search_agg_tree.TopHit{.{ .kind = "article", .key = bin_key, .score = 1.5 }};
    const sub_nodes = [_]wire.types.search_agg_tree.ResultNode{.{ .name = "top", .matched_docs = 1, .missing_docs = 0, .payload = .{ .top_hits = &th_hits } }};
    const buckets = [_]wire.types.search_agg_tree.BucketResult{.{ .key = .{ .term = bin_key }, .doc_count = 1, .value_count = 1, .children = &sub_nodes }};
    const root_nodes = [_]wire.types.search_agg_tree.ResultNode{.{ .name = "by_bin", .matched_docs = 1, .missing_docs = 0, .payload = .{ .buckets = &buckets } }};
    try writeSearchResult(&agg_bin_out.writer, .{
        .view = 1,
        .cut = 1,
        .count = 1,
        .hits = &.{},
        .agg_tree = &root_nodes,
    });
    var parsed_bin = try std.json.parseFromSlice(std.json.Value, a, agg_bin_out.written(), .{});
    defer parsed_bin.deinit();
    const b0 = parsed_bin.value.object.get("aggs").?.object.get("by_bin").?.object.get("buckets").?.array.items[0].object;
    try std.testing.expectEqualStrings("fffe0001", b0.get("key").?.object.get("bytes_hex").?.string);
    const th0 = b0.get("aggs").?.object.get("top").?.object.get("hits").?.array.items[0].object;
    try std.testing.expect(th0.get("key").? == .null);
    try std.testing.expectEqualStrings("fffe0001", th0.get("key_hex").?.string);

    // ZS-486: Empty named flat bucketed/cardinality aggs preserve unified schema (`buckets: []`, `value: 0`).
    var empty_agg_out: std.Io.Writer.Allocating = .init(a);
    defer empty_agg_out.deinit();
    const empty_aggs = [_]wire.types.search_values.AggregateResult{
        .{ .documents = 0, .missing = 0, .count = 0, .min = null, .max = null, .sum = null, .average = null, .terms = &.{}, .kind = .terms },
        .{ .documents = 0, .missing = 0, .count = 0, .min = null, .max = null, .sum = null, .average = null, .terms = &.{}, .cardinality = 0, .kind = .cardinality },
    };
    try writeSearchResult(&empty_agg_out.writer, .{
        .view = 1,
        .cut = 1,
        .count = 0,
        .hits = &.{},
        .aggregates = &empty_aggs,
        .agg_names = &.{ "by_year", "uniq_brand" },
    });
    var parsed_ea = try std.json.parseFromSlice(std.json.Value, a, empty_agg_out.written(), .{});
    defer parsed_ea.deinit();
    const ea_obj = parsed_ea.value.object.get("aggs").?.object;
    const by_yr = ea_obj.get("by_year").?.object;
    try std.testing.expectEqual(@as(usize, 0), by_yr.get("buckets").?.array.items.len);
    try std.testing.expect(by_yr.get("avg") == null);
    const uniq_b = ea_obj.get("uniq_brand").?.object;
    try std.testing.expectEqual(@as(i64, 0), uniq_b.get("value").?.integer);
    try std.testing.expectEqual(true, uniq_b.get("approximate").?.bool);
}
