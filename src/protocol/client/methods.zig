//! Method payload codecs. Return slices borrow their input; callers transfer or
//! copy them before capture completion. No schema/owner/query execution here.
const std = @import("std");
const b = @import("bytes.zig");
const t = @import("types.zig");
const A = std.mem.Allocator;
pub const Mutation = struct { header: t.MutationHeader, body: ?[]const u8 };
fn optional(w: *b.Writer, value: ?[32]u8) !void {
    try w.int(u8, @intFromBool(value != null));
    if (value) |v| try w.put(&v);
}
fn readOptional(r: *b.Reader) !?[32]u8 {
    return switch (try r.int(u8)) {
        0 => null,
        1 => (try r.take(32))[0..32].*,
        else => error.InvalidOptional,
    };
}
fn key(r: *b.Reader) !t.EntityKey {
    const out = t.EntityKey{ .kind = try r.blob(), .key = try r.blob() };
    if (out.kind.len == 0 or out.key.len == 0 or !std.unicode.utf8ValidateSlice(out.kind)) return error.InvalidEntityKey;
    return out;
}
pub fn writeMutationPrefix(w: *b.Writer, h: t.MutationHeader, body_bytes: ?usize) !void {
    if ((h.operation == .delete) != (body_bytes == null)) return error.InvalidMutationBody;
    if (h.key.kind.len == 0 or h.key.key.len == 0 or !std.unicode.utf8ValidateSlice(h.key.kind)) return error.InvalidEntityKey;
    if (h.revision != null and h.existence == .missing) return error.InvalidCondition;
    try w.put(&h.domain);
    try w.int(u8, @backingInt(h.operation));
    try w.blob(h.key.kind);
    try w.blob(h.key.key);
    try w.int(u8, @backingInt(h.existence));
    try optional(w, h.incarnation);
    try optional(w, h.revision);
    try optional(w, h.schema_constraint);
    try w.int(u8, @intFromBool(body_bytes != null));
    if (body_bytes) |n| try w.int(u32, std.math.cast(u32, n) orelse return error.InputTooLarge);
}
pub fn writeMutation(w: *b.Writer, value: Mutation) !void {
    try writeMutationPrefix(w, value.header, if (value.body) |body| body.len else null);
    if (value.body) |body| try w.put(body);
}
pub fn readMutation(input: []const u8) !Mutation {
    var r = b.Reader{ .bytes = input };
    const domain = (try r.take(16))[0..16].*;
    const operation = std.enums.fromInt(t.Operation, try r.int(u8)) orelse return error.InvalidOperation;
    const entity = try key(&r);
    const existence = std.enums.fromInt(t.Existence, try r.int(u8)) orelse return error.InvalidCondition;
    const incarnation = try readOptional(&r);
    const revision = try readOptional(&r);
    const schema = try readOptional(&r);
    const body = switch (try r.int(u8)) {
        0 => null,
        1 => try r.blob(),
        else => return error.InvalidOptional,
    };
    try r.end();
    if ((operation == .delete) != (body == null)) return error.InvalidMutationBody;
    if (revision != null and existence == .missing) return error.InvalidCondition;
    return .{ .header = .{ .domain = domain, .operation = operation, .key = entity, .existence = existence, .incarnation = incarnation, .revision = revision, .schema_constraint = schema }, .body = body };
}
const search_ext_marker: u8 = 0xFE;
const search_ext_options: u16 = 1;
const search_ext_include: u16 = 2;
const search_ext_agg_tree: u16 = 3;
const search_ext_inner_hits: u16 = 4;
const search_ext_retrieve_ext: u16 = 5;
const search_ext_names: u16 = 6;
const result_ext_included: u16 = 1;
const result_ext_agg_tree: u16 = 2;
const result_ext_inner_hits: u16 = 3;
const result_ext_names: u16 = 4;
fn writeNameList(w: *b.Writer, names: []const []const u8) !void {
    try w.int(u32, std.math.cast(u32, names.len) orelse return error.InputTooLarge);
    for (names) |nm| try w.blob(nm);
}

fn readNameList(a: A, r: *b.Reader, err_val: anyerror) ![]const []const u8 {
    const n = try r.int(u32);
    if (n > t.max_response_names or n > (r.bytes.len - r.offset) / 4) return err_val;
    if (n == 0) return &.{};
    const out = try a.alloc([]const u8, n);
    for (out) |*dst| dst.* = try r.blob();
    try t.validateNameList(out, err_val);
    return out;
}

const TlvSlot = struct {
    len_pos: usize,
    payload_start: usize,
};

fn beginTlv(w: *b.Writer, ext_id: u16) !TlvSlot {
    try w.int(u16, ext_id);
    const len_pos = w.offset;
    try w.int(u32, 0);
    return .{ .len_pos = len_pos, .payload_start = w.offset };
}

fn finishTlv(w: *b.Writer, slot: TlvSlot) !void {
    const payload_len = std.math.cast(u32, w.offset - slot.payload_start) orelse return error.InputTooLarge;
    if (w.bytes) |out| std.mem.writeInt(u32, out[slot.len_pos..][0..4], payload_len, .little);
}

pub fn writeSearch(w: *b.Writer, value: t.Search) !void {
    try value.validate(null);
    try w.int(u8, @intFromBool(value.kinds != null));
    if (value.kinds) |kinds| {
        try w.int(u32, std.math.cast(u32, kinds.len) orelse return error.InputTooLarge);
        for (kinds) |kind| try w.blob(kind);
    }
    try @import("../search/query.zig").write(w, value.query);
    switch (value.mode) {
        .nrt => try w.int(u8, 1),
        .fresh => try w.int(u8, 2),
        .at_least => |v| {
            try w.int(u8, 3);
            try w.put(&v.encode());
        },
    }
    try w.int(u64, value.limit);
    try t.search_values.write(w, value.analytics);
    try t.search_values.write(w, value.vector);
    try t.search_values.write(w, value.relations);
    try t.search_values.write(w, value.page);
    try t.search_values.write(w, value.window);
    const has_options_ext = value.min_score != null or value.offset != 0;
    const has_include_ext = value.include.len != 0;
    const has_agg_tree_ext = value.agg_tree.len != 0;
    const has_inner_hits_ext = value.inner_hits.len != 0;
    const has_retrieve_ext = !value.retrieve_ext.empty();
    const has_names_ext = value.select_names.len != 0 or value.agg_names.len != 0;
    const has_ext = has_options_ext or has_include_ext or has_agg_tree_ext or has_inner_hits_ext or has_retrieve_ext or has_names_ext;
    // Preserve exact N-1 wire framing when no inspect/exact_count/TLV extensions are set.
    if (value.source != null or value.highlight != null or value.explain or !value.exact_count or has_ext) {
        try t.search_values.write(w, value.source);
        try t.search_values.write(w, value.highlight);
        try t.search_values.write(w, value.explain);
        if (!value.exact_count or has_ext) {
            try t.search_values.write(w, value.exact_count);
        }
        if (has_ext) {
            try w.int(u8, search_ext_marker);
            const ext_count: u16 = @as(u16, @intFromBool(has_options_ext)) +
                @as(u16, @intFromBool(has_include_ext)) +
                @as(u16, @intFromBool(has_agg_tree_ext)) +
                @as(u16, @intFromBool(has_inner_hits_ext)) +
                @as(u16, @intFromBool(has_retrieve_ext)) +
                @as(u16, @intFromBool(has_names_ext));
            try w.int(u16, ext_count);
            if (has_options_ext) {
                const slot = try beginTlv(w, search_ext_options);
                try t.search_values.write(w, value.min_score);
                try w.int(u32, value.offset);
                try finishTlv(w, slot);
            }
            if (has_include_ext) {
                const slot = try beginTlv(w, search_ext_include);
                try t.search_include.writeSpecs(w, value.include);
                try finishTlv(w, slot);
            }
            if (has_agg_tree_ext) {
                const slot = try beginTlv(w, search_ext_agg_tree);
                try t.search_agg_tree.writeRequests(w, value.agg_tree);
                try finishTlv(w, slot);
            }
            if (has_inner_hits_ext) {
                const slot = try beginTlv(w, search_ext_inner_hits);
                try t.search_nested_hits.writeSpecs(w, value.inner_hits);
                try finishTlv(w, slot);
            }
            if (has_retrieve_ext) {
                const slot = try beginTlv(w, search_ext_retrieve_ext);
                try t.search_retrieve_ext.write(w, value.retrieve_ext);
                try finishTlv(w, slot);
            }
            if (has_names_ext) {
                const slot = try beginTlv(w, search_ext_names);
                try writeNameList(w, value.select_names);
                try writeNameList(w, value.agg_names);
                try finishTlv(w, slot);
            }
        }
    }
}
pub fn readSearch(a: A, input: []const u8, domain: [16]u8) !t.Search {
    var r = b.Reader{ .bytes = input };
    const kinds: ?[]const []const u8 = switch (try r.int(u8)) {
        0 => null,
        1 => blk: {
            const n = try r.int(u32);
            if (n > (input.len - r.offset) / 4) return error.InputTooLarge;
            const out = try a.alloc([]const u8, n);
            for (out) |*kind| kind.* = try r.blob();
            break :blk out;
        },
        else => return error.InvalidOptional,
    };
    const query = try @import("../search/query.zig").read(a, &r);
    const mode: t.Mode = switch (try r.int(u8)) {
        1 => .nrt,
        2 => .fresh,
        3 => .{ .at_least = try t.WriteVersion.decode(try r.take(24), domain) },
        else => return error.InvalidSearchMode,
    };
    const limit = try r.int(u64);
    const analytics = try t.search_values.read(t.search_values.Plan, a, &r);
    const vector = try t.search_values.read(?t.ExactVector, a, &r);
    const relations = try t.search_values.read(t.search_relations.Plan, a, &r);
    const page = try t.search_values.read(?t.PageOptions, a, &r);
    const window = try t.search_values.read(?t.CandidateWindow, a, &r);
    var source: ?t.SourceFilter = null;
    var highlight: ?t.HighlightPlan = null;
    var explain = false;
    var exact_count = true;
    var min_score: ?f32 = null;
    var offset: u32 = 0;
    var include: []const t.search_include.Spec = &.{};
    var agg_tree: []const t.search_agg_tree.Request = &.{};
    var inner_hits: []const t.search_nested_hits.Spec = &.{};
    var retrieve_ext: t.search_retrieve_ext.Plan = .{};
    var select_names: []const []const u8 = &.{};
    var agg_names: []const []const u8 = &.{};
    if (r.offset < input.len) {
        source = try t.search_inspect.readSourceFilterOpt(a, &r);
        highlight = try t.search_inspect.readHighlightPlanOpt(a, &r);
        explain = try t.search_values.read(bool, a, &r);
        if (r.offset < input.len) {
            exact_count = try t.search_values.read(bool, a, &r);
            if (r.offset < input.len) {
                if (try r.int(u8) != search_ext_marker) return error.TrailingInput;
                const ext_count = try r.int(u16);
                if (ext_count == 0) return error.TrailingInput;
                var prev_id: u16 = 0;
                for (0..ext_count) |ei| {
                    const ext_id = try r.int(u16);
                    if (ei != 0 and ext_id <= prev_id) return error.InvalidSearchRequest;
                    prev_id = ext_id;
                    const ext_len = try r.int(u32);
                    const payload = try r.take(ext_len);
                    var er = b.Reader{ .bytes = payload };
                    switch (ext_id) {
                        search_ext_options => {
                            min_score = try t.search_values.read(?f32, a, &er);
                            offset = try er.int(u32);
                            try er.end();
                        },
                        search_ext_include => {
                            include = try t.search_include.readSpecs(a, &er);
                            try er.end();
                        },
                        search_ext_agg_tree => {
                            agg_tree = try t.search_agg_tree.readRequests(a, &er);
                            try er.end();
                        },
                        search_ext_inner_hits => {
                            inner_hits = try t.search_nested_hits.readSpecs(a, &er);
                            try er.end();
                        },
                        search_ext_retrieve_ext => {
                            retrieve_ext = try t.search_retrieve_ext.read(a, &er);
                            try er.end();
                        },
                        search_ext_names => {
                            select_names = try readNameList(a, &er, error.InvalidSearchRequest);
                            agg_names = try readNameList(a, &er, error.InvalidSearchRequest);
                            try er.end();
                        },
                        else => return error.UnsupportedQuery,
                    }
                }
            } else if (exact_count) {
                return error.TrailingInput;
            }
        } else if (source == null and highlight == null and !explain) {
            return error.TrailingInput;
        }
    }
    try r.end();
    const res = t.Search{ .kinds = kinds, .query = query, .mode = mode, .limit = limit, .analytics = analytics, .vector = vector, .relations = relations, .page = page, .window = window, .source = source, .highlight = highlight, .explain = explain, .exact_count = exact_count, .min_score = min_score, .offset = offset, .include = include, .agg_tree = agg_tree, .inner_hits = inner_hits, .retrieve_ext = retrieve_ext, .select_names = select_names, .agg_names = agg_names };
    try res.validate(a);
    return res;
}
/// N-1 base hit wire layout (0 extra bytes when no `search_inspect` data is present).
const WireBaseHit = struct {
    kind: []const u8,
    key: []const u8,
    score: f32,
    sort: []const ?t.search_values.Scalar = &.{},
    values: []const ?t.search_values.Scalar = &.{},
    collapse_key: ?t.search_values.Scalar = null,
};
const WireHitInspect = struct {
    source_json: ?[]const u8 = null,
    highlights: []const t.FieldHighlight = &.{},
    explanation: ?t.ExplainTree = null,
};
fn hitHasInspect(hit: t.Hit) bool {
    return hit.source_json != null or hit.highlights.len != 0 or hit.explanation != null;
}
fn validateExternalHit(hit: t.Hit, validate_source: bool) !void {
    if (validate_source) {
        if (hit.source_json) |src| try t.search_inspect.validateSourceJson(src);
    }
    try t.search_inspect.validateFieldHighlights(hit.highlights);
    if (hit.explanation) |exp| try exp.validate();
}
fn validateExternalSearchPayload(hits: []const t.Hit, aggregates: []const t.search_values.AggregateResult, suggestions: []const t.search_values.SuggestResult, validate_source: bool) !void {
    for (hits) |hit| try validateExternalHit(hit, validate_source);
    for (aggregates) |ag| {
        if (ag.hll_registers.len != 0) return error.InvalidSearchResult;
    }
    if (suggestions.len > t.search_values.max_suggest_count) return error.InvalidSearchResult;
    for (suggestions) |sg| {
        if (sg.name.len == 0 or !std.unicode.utf8ValidateSlice(sg.name)) return error.InvalidSearchResult;
        if (sg.options.len > t.search_values.max_suggest_size) return error.InvalidSearchResult;
        for (sg.options) |opt| {
            if (!std.unicode.utf8ValidateSlice(opt.text) or !std.math.isFinite(opt.score)) return error.InvalidSearchResult;
        }
    }
}
pub fn writeSearchResult(w: *b.Writer, result: t.SearchResult) !void {
    try validateExternalSearchPayload(result.hits, result.aggregates, result.suggestions, true);
    try writeSearchResultUnchecked(w, result);
}
/// Server-side serializer for results whose `source_json` was canonically produced
/// in-process by `inspect_source.formatCanonicalSourceJson`; skips redundant JSON
/// re-parsing while still validating highlights, explanations, HLL, suggestions, and TLVs.
pub fn writeSearchResultTrustedSource(w: *b.Writer, result: t.SearchResult) !void {
    try validateExternalSearchPayload(result.hits, result.aggregates, result.suggestions, false);
    try writeSearchResultUnchecked(w, result);
}
pub fn writeSearchResultUnchecked(w: *b.Writer, result: t.SearchResult) !void {
    try w.int(u64, result.view);
    try w.int(u64, result.cut);
    try w.int(u64, result.count);
    try w.int(u32, std.math.cast(u32, result.hits.len) orelse return error.OutputTooLarge);
    var any_inspect = false;
    for (result.hits) |hit| {
        if (hitHasInspect(hit)) any_inspect = true;
        try t.search_values.write(w, WireBaseHit{
            .kind = hit.kind,
            .key = hit.key,
            .score = hit.score,
            .sort = hit.sort,
            .values = hit.values,
            .collapse_key = hit.collapse_key,
        });
    }
    try t.search_values.write(w, result.aggregates);
    try t.search_values.write(w, result.suggestions);
    try t.search_values.write(w, result.page);
    try t.search_values.write(w, result.window);
    // Optional trailing `WireHitInspect` table (omitted completely on non-inspect results for N-1 compat).
    if (any_inspect) {
        for (result.hits) |hit| {
            try t.search_values.write(w, WireHitInspect{
                .source_json = hit.source_json,
                .highlights = hit.highlights,
                .explanation = hit.explanation,
            });
        }
    }
    // Optional trailing 1-byte marker (`0x02`) when `count_exact == false` (lower-bound `gte` count).
    // Disjoint from `WireHitInspect`'s leading optional tag (`0x00`/`0x01`), preserving exact N-1 framing.
    if (!result.count_exact) {
        try w.int(u8, 2);
    }
    const has_included = result.included != null and !result.included.?.empty();
    const has_agg_tree = result.agg_tree.len != 0;
    var has_inner_hits = false;
    for (result.hits) |h| {
        if (h.inner_hits.len != 0) {
            has_inner_hits = true;
            break;
        }
    }
    const has_names = result.select_names.len != 0 or result.agg_names.len != 0;
    if (has_names) {
        try t.validateNameList(result.select_names, error.InvalidSearchResult);
        try t.validateNameList(result.agg_names, error.InvalidSearchResult);
        if (result.select_names.len != 0) {
            for (result.hits) |h| if (result.select_names.len != h.values.len) return error.InvalidSearchResult;
        }
        if (result.agg_names.len != 0 and result.agg_names.len != result.aggregates.len) return error.InvalidSearchResult;
        for (result.agg_names) |an| {
            for (result.agg_tree) |at| if (std.mem.eql(u8, an, at.name)) return error.InvalidSearchResult;
        }
    }
    if (has_included or has_agg_tree or has_inner_hits or has_names) {
        if (has_included) try t.search_include.validateTable(result.included.?, result.hits.len);
        if (has_agg_tree) try t.search_agg_tree.validateResults(result.agg_tree);
        try w.int(u8, search_ext_marker);
        const ext_count: u16 = @as(u16, @intFromBool(has_included)) +
            @as(u16, @intFromBool(has_agg_tree)) +
            @as(u16, @intFromBool(has_inner_hits)) +
            @as(u16, @intFromBool(has_names));
        try w.int(u16, ext_count);
        if (has_included) {
            const slot = try beginTlv(w, result_ext_included);
            try t.search_include.writeTable(w, result.included.?);
            try finishTlv(w, slot);
        }
        if (has_agg_tree) {
            const slot = try beginTlv(w, result_ext_agg_tree);
            try t.search_agg_tree.writeResults(w, result.agg_tree);
            try finishTlv(w, slot);
        }
        if (has_inner_hits) {
            const slot = try beginTlv(w, result_ext_inner_hits);
            try w.int(u32, std.math.cast(u32, result.hits.len) orelse return error.OutputTooLarge);
            for (result.hits) |h| {
                try t.search_nested_hits.validateHitGroups(&.{h.inner_hits}, 1);
                try t.search_values.write(w, h.inner_hits);
            }
            try finishTlv(w, slot);
        }
        if (has_names) {
            const slot = try beginTlv(w, result_ext_names);
            try writeNameList(w, result.select_names);
            try writeNameList(w, result.agg_names);
            try finishTlv(w, slot);
        }
    }
}
pub fn readSearchResult(a: A, input: []const u8) !t.SearchResult {
    var r = b.Reader{ .bytes = input };
    const view = try r.int(u64);
    const cut = try r.int(u64);
    const count = try r.int(u64);
    const n = try r.int(u32);
    if (n > (input.len - r.offset) / 12 or n > count) return error.InvalidSearchResult;
    const hits = try a.alloc(t.Hit, n);
    for (hits) |*hit| {
        const base = try t.search_values.read(WireBaseHit, a, &r);
        hit.* = .{
            .kind = base.kind,
            .key = base.key,
            .score = base.score,
            .sort = base.sort,
            .values = base.values,
            .collapse_key = base.collapse_key,
        };
    }
    const aggregates = try t.search_values.read([]const t.search_values.AggregateResult, a, &r);
    const suggestions = try t.search_values.read([]const t.search_values.SuggestResult, a, &r);
    const page = try t.search_values.read(?t.PageResult, a, &r);
    const window = try t.search_values.read(?t.WindowReport, a, &r);
    if (page) |p| if (p.cursor.len != 32 or p.sequence == 0) return error.InvalidSearchResult;
    var count_exact = true;
    var included: ?t.search_include.Table = null;
    var agg_tree: []const t.search_agg_tree.ResultNode = &.{};
    var select_names: []const []const u8 = &.{};
    var agg_names: []const []const u8 = &.{};
    if (r.offset < input.len and input[r.offset] != 2 and input[r.offset] != search_ext_marker) {
        if (n == 0) return error.TrailingInput;
        var any_inspect = false;
        for (hits) |*hit| {
            hit.source_json = try t.search_values.read(?[]const u8, a, &r);
            hit.highlights = try t.search_inspect.readFieldHighlights(a, &r);
            hit.explanation = try t.search_inspect.readExplainTreeOpt(a, &r);
            if (hitHasInspect(hit.*)) any_inspect = true;
        }
        if (!any_inspect) return error.TrailingInput;
    }
    if (r.offset < input.len and input[r.offset] == 2) {
        r.offset += 1;
        count_exact = false;
    }
    if (r.offset < input.len) {
        if (try r.int(u8) != search_ext_marker) return error.TrailingInput;
        const ext_count = try r.int(u16);
        if (ext_count == 0) return error.TrailingInput;
        var prev_id: u16 = 0;
        for (0..ext_count) |ei| {
            const ext_id = try r.int(u16);
            if (ei != 0 and ext_id <= prev_id) return error.InvalidSearchResult;
            prev_id = ext_id;
            const ext_len = try r.int(u32);
            const payload = try r.take(ext_len);
            var er = b.Reader{ .bytes = payload };
            switch (ext_id) {
                result_ext_included => {
                    const tbl = try t.search_include.readTable(a, &er, n);
                    try er.end();
                    included = tbl;
                    if (tbl.hit_links.len == n) {
                        for (hits, tbl.hit_links) |*hit, hl| hit.links = hl;
                    }
                },
                result_ext_agg_tree => {
                    agg_tree = try t.search_agg_tree.readResults(a, &er);
                    try er.end();
                },
                result_ext_inner_hits => {
                    const hit_groups = try t.search_nested_hits.readHitGroups(a, &er, n);
                    try er.end();
                    for (hits, hit_groups) |*hit, grp| hit.inner_hits = grp;
                },
                result_ext_names => {
                    select_names = try readNameList(a, &er, error.InvalidSearchResult);
                    agg_names = try readNameList(a, &er, error.InvalidSearchResult);
                    try er.end();
                },
                else => return error.InvalidSearchResult,
            }
        }
    }
    if (select_names.len != 0) {
        for (hits) |h| if (select_names.len != h.values.len) return error.InvalidSearchResult;
    }
    if (agg_names.len != 0 and agg_names.len != aggregates.len) return error.InvalidSearchResult;
    for (agg_names) |an| {
        for (agg_tree) |at| if (std.mem.eql(u8, an, at.name)) return error.InvalidSearchResult;
    }
    try validateExternalSearchPayload(hits, aggregates, suggestions, true);
    try r.end();
    return .{ .view = view, .cut = cut, .count = count, .count_exact = count_exact, .hits = hits, .aggregates = aggregates, .suggestions = suggestions, .page = page, .window = window, .included = included, .agg_tree = agg_tree, .select_names = select_names, .agg_names = agg_names };
}

pub fn writeGetEntity(w: *b.Writer, value: t.GetEntity) !void {
    if (value.key.kind.len == 0 or value.key.key.len == 0 or !std.unicode.utf8ValidateSlice(value.key.kind)) return error.InvalidEntityKey;
    if (value.source) |sf| try sf.validate();
    try w.blob(value.key.kind);
    try w.blob(value.key.key);
    switch (value.mode) {
        .nrt => try w.int(u8, 1),
        .fresh => try w.int(u8, 2),
        .at_least => |v| {
            try w.int(u8, 3);
            try w.put(&v.encode());
        },
    }
    try t.search_values.write(w, value.source);
}
pub fn readGetEntity(a: A, input: []const u8, domain: [16]u8) !t.GetEntity {
    var r = b.Reader{ .bytes = input };
    const entity_key = try key(&r);
    const mode: t.Mode = switch (try r.int(u8)) {
        1 => .nrt,
        2 => .fresh,
        3 => .{ .at_least = try t.WriteVersion.decode(try r.take(24), domain) },
        else => return error.InvalidSearchMode,
    };
    const source = try t.search_inspect.readSourceFilterOpt(a, &r);
    try r.end();
    return .{ .key = entity_key, .mode = mode, .source = source };
}
pub fn writeGetEntityResult(w: *b.Writer, result: t.GetEntityResult) !void {
    if (result.found != result.entity.present) return error.InvalidEntityMetadata;
    if (!result.found and result.source_json != null) return error.InvalidSearchResult;
    if (result.source_json) |src| try t.search_inspect.validateSourceJson(src);
    try w.int(u8, @intFromBool(result.found));
    try w.int(u64, result.view);
    try w.int(u64, result.cut);
    try writeEntityMetadata(w, result.entity);
    try t.search_values.write(w, result.source_json);
}
pub fn readGetEntityResult(a: A, input: []const u8) !t.GetEntityResult {
    var r = b.Reader{ .bytes = input };
    const found_raw = try r.int(u8);
    if (found_raw > 1) return error.InvalidEntityMetadata;
    const view = try r.int(u64);
    const cut = try r.int(u64);
    const present_raw = try r.int(u8);
    if (present_raw > 1 or present_raw != found_raw) return error.InvalidEntityMetadata;
    const entity = t.EntityMetadata{
        .present = present_raw == 1,
        .incarnation = (try r.take(32))[0..32].*,
        .revision = (try r.take(32))[0..32].*,
    };
    const source_json = try t.search_values.read(?[]const u8, a, &r);
    if (found_raw == 0 and source_json != null) return error.InvalidSearchResult;
    if (source_json) |src| try t.search_inspect.validateSourceJson(src);
    try r.end();
    return .{ .found = found_raw == 1, .view = view, .cut = cut, .entity = entity, .source_json = source_json };
}

pub fn writeEntityMetadata(w: *b.Writer, metadata: t.EntityMetadata) !void {
    try w.int(u8, @intFromBool(metadata.present));
    try w.put(&metadata.incarnation);
    try w.put(&metadata.revision);
}
pub fn readEntityMetadata(input: []const u8) !t.EntityMetadata {
    var r = b.Reader{ .bytes = input };
    const present = try r.int(u8);
    if (present > 1) return error.InvalidEntityMetadata;
    const result = t.EntityMetadata{ .present = present == 1, .incarnation = (try r.take(32))[0..32].*, .revision = (try r.take(32))[0..32].* };
    try r.end();
    return result;
}

pub const Lookup = struct { original: Mutation, original_digest: [32]u8 };
pub fn readLookup(input: []const u8) !Lookup {
    if (input.len < 32) return error.TruncatedInput;
    return .{ .original = try readMutation(input[0 .. input.len - 32]), .original_digest = input[input.len - 32 ..][0..32].* };
}

pub fn writeTarget(w: *b.Writer, target: @import("routing.zig").Target) !void {
    if (target.node == 0) return error.InvalidEndpoint;
    try w.int(u64, target.node);
    try target.endpoint.write(w);
}
pub fn readTarget(input: []const u8) !@import("routing.zig").Target {
    var r = b.Reader{ .bytes = input };
    const target = @import("routing.zig").Target{ .node = try r.int(u64), .endpoint = try @import("routing.zig").Endpoint.read(&r) };
    try r.end();
    if (target.node == 0) return error.InvalidEndpoint;
    return target;
}

pub fn writePage(w: *b.Writer, value: t.PageRequest) !void {
    if (value.cursor.len != 32) return error.StaleCursor;
    try t.search_values.write(w, value);
}
pub fn readPage(input: []const u8, closing: bool) !t.PageRequest {
    var r = b.Reader{ .bytes = input };
    const value = t.PageRequest{ .cursor = try r.blob(), .sequence = try r.int(u64), .size = try r.int(u64) };
    try r.end();
    if (value.cursor.len != 32) return error.StaleCursor;
    if (!closing and (value.sequence == 0 or value.size == 0)) return error.InvalidPageSize;
    if (closing and (value.sequence != 0 or value.size != 0)) return error.InvalidPageSize;
    return value;
}

test "N-1 plain Search and SearchResult emit zero trailing inspect bytes and enforce strict validation" {
    const a = std.testing.allocator;
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const aa = arena.allocator();
    const dom: [16]u8 = @splat(0x11);

    // 1. Plain Search omits trailing inspect bytes; inspect Search appends & round-trips them.
    var buf1: [512]u8 = undefined;
    var w_plain = b.Writer{ .bytes = &buf1 };
    try writeSearch(&w_plain, .{ .query = .match_all, .limit = 10 });

    var buf2: [512]u8 = undefined;
    var w_insp = b.Writer{ .bytes = &buf2 };
    try writeSearch(&w_insp, .{ .query = .match_all, .limit = 10, .explain = true });
    try std.testing.expectEqual(w_plain.offset + 3, w_insp.offset);

    const r_plain = try readSearch(aa, buf1[0..w_plain.offset], dom);
    try std.testing.expect(r_plain.source == null and r_plain.highlight == null and !r_plain.explain);
    const r_insp = try readSearch(aa, buf2[0..w_insp.offset], dom);
    try std.testing.expect(r_insp.explain);

    // 2. Plain SearchResult omits trailing WireHitInspect table; inspect SearchResult appends & round-trips it.
    var buf3: [512]u8 = undefined;
    var wr_plain = b.Writer{ .bytes = &buf3 };
    try writeSearchResult(&wr_plain, .{
        .view = 1,
        .cut = 1,
        .count = 1,
        .hits = &.{.{ .kind = "doc", .key = "k1", .score = 1.0 }},
    });
    const decoded_plain = try readSearchResult(aa, buf3[0..wr_plain.offset]);
    try std.testing.expectEqual(@as(usize, 1), decoded_plain.hits.len);
    try std.testing.expect(decoded_plain.hits[0].source_json == null);

    var buf4: [512]u8 = undefined;
    var wr_insp = b.Writer{ .bytes = &buf4 };
    try writeSearchResult(&wr_insp, .{
        .view = 1,
        .cut = 1,
        .count = 1,
        .hits = &.{.{ .kind = "doc", .key = "k1", .score = 1.0, .source_json = "{\"fields\":{}}" }},
    });
    try std.testing.expect(wr_insp.offset > wr_plain.offset);
    const decoded_insp = try readSearchResult(aa, buf4[0..wr_insp.offset]);
    try std.testing.expectEqualStrings("{\"fields\":{}}", decoded_insp.hits[0].source_json.?);

    // 3. Reject JSON injection in `source_json`, duplicate highlight fields, and contradictory `GetEntityResult`.
    var buf5: [512]u8 = undefined;
    var w_bad = b.Writer{ .bytes = &buf5 };
    try std.testing.expectError(error.InvalidSearchResult, writeSearchResult(&w_bad, .{
        .view = 1,
        .cut = 1,
        .count = 1,
        .hits = &.{.{ .kind = "doc", .key = "k1", .score = 1.0, .source_json = "null,\"injected\":true" }},
    }));
    w_bad.offset = 0;
    try std.testing.expectError(error.InvalidEntityMetadata, writeGetEntityResult(&w_bad, .{
        .found = true,
        .view = 1,
        .cut = 1,
        .entity = .{ .present = false, .incarnation = @splat(0), .revision = @splat(0) },
    }));
    w_bad.offset = 0;
    try std.testing.expectError(error.InvalidSearchResult, writeGetEntityResult(&w_bad, .{
        .found = false,
        .view = 1,
        .cut = 1,
        .entity = .{ .present = false, .incarnation = @splat(0), .revision = @splat(0) },
        .source_json = "{\"fields\":{}}",
    }));

    // 4. ZS-321: exact_count=false Search & count_exact=false SearchResult (0 hits, plain hits, inspect hits)
    //    preserve N-1 zero-extra-byte default framing and reject non-canonical trailers.
    var buf6: [512]u8 = undefined;
    var w_approx = b.Writer{ .bytes = &buf6 };
    try writeSearch(&w_approx, .{ .query = .match_all, .limit = 10, .exact_count = false });
    try std.testing.expectEqual(w_plain.offset + 4, w_approx.offset);
    const r_approx = try readSearch(aa, buf6[0..w_approx.offset], dom);
    try std.testing.expect(!r_approx.exact_count);
    try std.testing.expect(!r_approx.explain);
    try std.testing.expect(r_approx.source == null and r_approx.highlight == null);

    // Non-canonical explicit exact_count=true trailing byte MUST be rejected.
    buf6[w_approx.offset - 1] = 1;
    try std.testing.expectError(error.TrailingInput, readSearch(aa, buf6[0..w_approx.offset], dom));

    // SearchResult count_exact=false with 0 hits, plain hits, and inspect hits.
    var buf7: [512]u8 = undefined;
    var wr_zero_gte = b.Writer{ .bytes = &buf7 };
    try writeSearchResult(&wr_zero_gte, .{ .view = 1, .cut = 1, .count = 0, .count_exact = false, .hits = &.{} });
    const d_zero_gte = try readSearchResult(aa, buf7[0..wr_zero_gte.offset]);
    try std.testing.expect(!d_zero_gte.count_exact);
    try std.testing.expectEqual(@as(usize, 0), d_zero_gte.hits.len);

    var wr_plain_gte = b.Writer{ .bytes = &buf7 };
    try writeSearchResult(&wr_plain_gte, .{
        .view = 1,
        .cut = 1,
        .count = 1,
        .count_exact = false,
        .hits = &.{.{ .kind = "doc", .key = "k1", .score = 1.0 }},
    });
    try std.testing.expectEqual(wr_plain.offset + 1, wr_plain_gte.offset);
    const d_plain_gte = try readSearchResult(aa, buf7[0..wr_plain_gte.offset]);
    try std.testing.expect(!d_plain_gte.count_exact);
    try std.testing.expect(d_plain_gte.hits[0].source_json == null);

    var wr_insp_gte = b.Writer{ .bytes = &buf7 };
    try writeSearchResult(&wr_insp_gte, .{
        .view = 1,
        .cut = 1,
        .count = 1,
        .count_exact = false,
        .hits = &.{.{ .kind = "doc", .key = "k1", .score = 1.0, .source_json = "{\"fields\":{}}" }},
    });
    try std.testing.expectEqual(wr_insp.offset + 1, wr_insp_gte.offset);
    const d_insp_gte = try readSearchResult(aa, buf7[0..wr_insp_gte.offset]);
    try std.testing.expect(!d_insp_gte.count_exact);
    try std.testing.expectEqualStrings("{\"fields\":{}}", d_insp_gte.hits[0].source_json.?);

    buf7[wr_insp_gte.offset - 1] = 3;
    try std.testing.expectError(error.TrailingInput, readSearchResult(aa, buf7[0..wr_insp_gte.offset]));
}

test "ZS-334 Phase 1B wire round-trip: analyzed/range/terms/relation_ref/include/min_score/offset TLV" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const aa = arena.allocator();
    const dom: [16]u8 = @splat(0x22);

    const nodes = [_]t.QueryNode{
        .{ .analyzed_match = .{ .field = "body", .text = "분산 검색", .operator = .and_op, .fuzziness = 1 } },
        .{ .analyzed_phrase = .{ .field = "title", .text = "zig engine", .slop = 2 } },
        .{ .multi_match = .{ .fields = &.{ .{ .field = "title", .boost = 3.0 }, .{ .field = "body" } }, .text = "burnish", .mode = .cross_fields } },
        .{ .query_string = .{ .text = "title:zig OR body:search", .default_operator = .and_op, .tie_breaker = 0.2 } },
        .{ .terms = .{ .field = "status", .values = &.{ "published", "featured" } } },
        .{ .range = .{ .field = "price", .lower = .{ .value = .{ .signed = 100 }, .inclusive = true }, .upper = null } },
        .{ .blended_terms = .{ .field = "title", .terms = &.{ .{ .term = "zig", .boost = 1.0 }, .{ .term = "lang", .boost = 0.5 } } } },
        .{ .relation_ref = 0 },
        .{ .boolean = .{ .must = &.{0}, .filter = &.{ 4, 5 }, .should = &.{ 1, 2, 3, 6, 7 }, .minimum_should_match = 1 } },
    };
    const inc_children = [_]t.search_include.Spec{
        .{ .alias = "org", .field = "org_id", .targets = &.{"orgs"}, .limit = 1 },
    };
    const inc_specs = [_]t.search_include.Spec{
        .{ .alias = "author", .field = "author_id", .targets = &.{}, .limit = 5, .children = &inc_children },
    };
    const rel_stages = [_]t.search_relations.Stage{
        .{ .field = "author_id", .target_kinds = &.{ "users", "bots" } },
    };
    const rel_conds = [_]t.search_relations.Condition{
        .{ .exists = .{ .stage = 0 } },
    };
    const req = t.Search{
        .kinds = &.{"articles"},
        .query = .{ .plan = .{ .nodes = &nodes, .root = 8 } },
        .relations = .{ .stages = &rel_stages, .conditions = &rel_conds, .root = 0 },
        .analytics = .{
            .fields = &.{ .{ .name = "price", .kind = .auto }, .{ .name = "list_price", .kind = .auto } },
            .predicates = &.{.{ .compare_bindings = .{ .left = .{ .field = 0 }, .right = .{ .field = 1 }, .op = .lt } }},
        },
        .limit = 20,
        .min_score = 0.45,
        .offset = 10,
        .include = &inc_specs,
    };

    var mw = b.Writer{};
    try writeSearch(&mw, req);
    const buf = try aa.alloc(u8, mw.offset);
    var ww = b.Writer{ .bytes = buf };
    try writeSearch(&ww, req);
    try std.testing.expectEqual(mw.offset, ww.offset);

    const dec = try readSearch(aa, buf, dom);
    try std.testing.expectEqual(@as(?f32, 0.45), dec.min_score);
    try std.testing.expectEqual(@as(u32, 10), dec.offset);
    try std.testing.expectEqual(@as(usize, 1), dec.include.len);
    try std.testing.expectEqualStrings("author", dec.include[0].alias);
    try std.testing.expectEqual(@as(usize, 1), dec.include[0].children.len);
    try std.testing.expectEqualStrings("org", dec.include[0].children[0].alias);
    try std.testing.expectEqual(@as(usize, 2), dec.query.plan.nodes[8].boolean.filter.len);
    try std.testing.expectEqual(@as(usize, 2), dec.relations.stages[0].target_kinds.len);
    try std.testing.expect(dec.analytics.fields[0].kind == .auto);

    // SearchResult TLV included table round-trip
    const hit_links = [_][]const t.search_include.AliasLinks{
        &.{.{ .alias = "author", .refs = &.{.{ .kind = "users", .key = "u1" }} }},
    };
    const res = t.SearchResult{
        .view = 9,
        .cut = 12,
        .count = 1,
        .hits = &.{.{ .kind = "articles", .key = "a1", .score = 2.5 }},
        .included = .{
            .entities = &.{.{ .kind = "users", .key = "u1", .source_json = "{\"fields\":{\"name\":\"Ada\"}}" }},
            .hit_links = &hit_links,
        },
    };
    var rmw = b.Writer{};
    try writeSearchResult(&rmw, res);
    const rbuf = try aa.alloc(u8, rmw.offset);
    var rww = b.Writer{ .bytes = rbuf };
    try writeSearchResult(&rww, res);
    const rdec = try readSearchResult(aa, rbuf);
    try std.testing.expect(rdec.included != null);
    try std.testing.expectEqual(@as(usize, 1), rdec.included.?.entities.len);
    try std.testing.expectEqualStrings("u1", rdec.hits[0].links[0].refs[0].key);

    // Search + SearchResult TLV ext_id=4 (`select_names` / `agg_names`) round-trip & validation.
    const named_req = t.Search{
        .kinds = &.{"articles"},
        .query = .match_all,
        .limit = 10,
        .analytics = .{
            .fields = &.{ .{ .name = "price", .kind = .auto } },
            .projection = &.{ .{ .field = 0 } },
            .aggregates = &.{ .{ .kind = .sum, .binding = .{ .field = 0 } } },
        },
        .select_names = &.{"unit_price"},
        .agg_names = &.{"total_price"},
    };
    var nmw = b.Writer{};
    try writeSearch(&nmw, named_req);
    const nbuf = try aa.alloc(u8, nmw.offset);
    var nww = b.Writer{ .bytes = nbuf };
    try writeSearch(&nww, named_req);
    const ndec = try readSearch(aa, nbuf, dom);
    try std.testing.expectEqual(@as(usize, 1), ndec.select_names.len);
    try std.testing.expectEqualStrings("unit_price", ndec.select_names[0]);
    try std.testing.expectEqual(@as(usize, 1), ndec.agg_names.len);
    try std.testing.expectEqualStrings("total_price", ndec.agg_names[0]);

    var bad_req = named_req;
    bad_req.select_names = &.{ "a", "b" };
    var bad_w = b.Writer{};
    try std.testing.expectError(error.InvalidSearchRequest, writeSearch(&bad_w, bad_req));

    const named_res = t.SearchResult{
        .view = 1,
        .cut = 2,
        .count = 1,
        .hits = &.{.{ .kind = "articles", .key = "a1", .score = 1.0, .values = &.{.{ .unsigned = 42 }} }},
        .aggregates = &.{.{ .documents = 1, .missing = 0, .count = 1, .min = null, .max = null, .sum = .{ .unsigned = 42 }, .average = null, .terms = &.{} }},
        .select_names = &.{"unit_price"},
        .agg_names = &.{"total_price"},
    };
    var nrmw = b.Writer{};
    try writeSearchResult(&nrmw, named_res);
    const nrbuf = try aa.alloc(u8, nrmw.offset);
    var nrww = b.Writer{ .bytes = nrbuf };
    try writeSearchResult(&nrww, named_res);
    const nrdec = try readSearchResult(aa, nrbuf);
    try std.testing.expectEqualStrings("unit_price", nrdec.select_names[0]);
    try std.testing.expectEqualStrings("total_price", nrdec.agg_names[0]);
}
