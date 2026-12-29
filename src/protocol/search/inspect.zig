//! Wire schemas and validation for Point-GET `_source` projection, distributed
//! search snippet highlighting, and score explanation trees (`ZS-292`).
//!
//! Pure protocol types with zero server, Core, or storage dependencies.
const std = @import("std");

pub const max_source_fields: usize = 256;
/// Covers Core `.json` max depth (`128`) plus canonical `{"fields":{"f":[...]}}` container wrapper (`+3`).
pub const max_source_json_depth: usize = 136;
pub const max_highlight_fields: usize = 64;
pub const max_highlight_passages: u32 = 32;
pub const max_highlight_passage_chars: u32 = 4096;
pub const max_explain_nodes: usize = 4096;
pub const max_explain_depth: usize = 64;

/// Zero-allocation, single-pass, depth-bounded RFC 8259 UTF-8 JSON object validator
/// with 8-byte SWAR string body skipping (`ZS-453`). Proves `src` is a single complete
/// valid RFC 8259 UTF-8 JSON object (`{...}`) with nesting depth `<= max_source_json_depth`
/// and zero trailing tokens.
pub fn validateSourceJson(src: []const u8) !void {
    var i: usize = 0;
    const n = src.len;
    while (i < n and isJsonWs(src[i])) : (i += 1) {}
    if (i >= n or src[i] != '{') return error.InvalidSearchResult;
    i += 1;

    // Bitmask stack of open containers (`0` = object, `1` = array).
    var stack: [max_source_json_depth]u8 = undefined;
    stack[0] = 0;
    var depth: usize = 1;
    // State: 0 = expect obj key or '}', 1 = expect value or ']', 2 = expect value (after ':' or ','), 3 = expect ',' or closing delim.
    var state: u8 = 0;

    while (depth > 0) {
        while (i < n and isJsonWs(src[i])) : (i += 1) {}
        if (i >= n) return error.InvalidSearchResult;
        const c = src[i];
        switch (state) {
            0 => {
                if (c == '}') {
                    i += 1;
                    depth -= 1;
                    state = 3;
                } else if (c == '"') {
                    i = try skipJsonString(src, i);
                    while (i < n and isJsonWs(src[i])) : (i += 1) {}
                    if (i >= n or src[i] != ':') return error.InvalidSearchResult;
                    i += 1;
                    state = 2;
                } else return error.InvalidSearchResult;
            },
            1 => {
                if (c == ']') {
                    i += 1;
                    depth -= 1;
                    state = 3;
                } else {
                    state = 2;
                }
            },
            2 => {
                switch (c) {
                    '"' => {
                        i = try skipJsonString(src, i);
                        state = 3;
                    },
                    '{' => {
                        if (depth >= max_source_json_depth) return error.InvalidSearchResult;
                        stack[depth] = 0;
                        depth += 1;
                        i += 1;
                        state = 0;
                    },
                    '[' => {
                        if (depth >= max_source_json_depth) return error.InvalidSearchResult;
                        stack[depth] = 1;
                        depth += 1;
                        i += 1;
                        state = 1;
                    },
                    't' => {
                        if (i + 4 > n or !std.mem.eql(u8, src[i..][0..4], "true")) return error.InvalidSearchResult;
                        i += 4;
                        state = 3;
                    },
                    'f' => {
                        if (i + 5 > n or !std.mem.eql(u8, src[i..][0..5], "false")) return error.InvalidSearchResult;
                        i += 5;
                        state = 3;
                    },
                    'n' => {
                        if (i + 4 > n or !std.mem.eql(u8, src[i..][0..4], "null")) return error.InvalidSearchResult;
                        i += 4;
                        state = 3;
                    },
                    '-', '0'...'9' => {
                        i = try skipJsonNumber(src, i);
                        state = 3;
                    },
                    else => return error.InvalidSearchResult,
                }
            },
            3 => {
                const in_array = stack[depth - 1] == 1;
                if (c == ',') {
                    i += 1;
                    if (in_array) {
                        state = 2;
                    } else {
                        while (i < n and isJsonWs(src[i])) : (i += 1) {}
                        if (i >= n or src[i] != '"') return error.InvalidSearchResult;
                        i = try skipJsonString(src, i);
                        while (i < n and isJsonWs(src[i])) : (i += 1) {}
                        if (i >= n or src[i] != ':') return error.InvalidSearchResult;
                        i += 1;
                        state = 2;
                    }
                } else if (c == (if (in_array) @as(u8, ']') else '}')) {
                    i += 1;
                    depth -= 1;
                    state = 3;
                } else return error.InvalidSearchResult;
            },
            else => unreachable,
        }
    }
    while (i < n and isJsonWs(src[i])) : (i += 1) {}
    if (i != n) return error.InvalidSearchResult;
}

inline fn isJsonWs(c: u8) bool {
    return c == ' ' or c == '\t' or c == '\n' or c == '\r';
}

inline fn hasByte(w: u64, comptime b: u8) bool {
    const x = w ^ (@as(u64, 0x0101_0101_0101_0101) * b);
    return ((x -% 0x0101_0101_0101_0101) & ~x & 0x8080_8080_8080_8080) != 0;
}

fn parseHex4(s: []const u8) !u16 {
    var v: u16 = 0;
    inline for (0..4) |k| {
        const ch = s[k];
        const d: u16 = switch (ch) {
            '0'...'9' => ch - '0',
            'a'...'f' => ch - 'a' + 10,
            'A'...'F' => ch - 'A' + 10,
            else => return error.InvalidSearchResult,
        };
        v = (v << 4) | d;
    }
    return v;
}

fn skipJsonString(src: []const u8, start: usize) !usize {
    var i = start + 1;
    const n = src.len;
    while (i < n) {
        while (i + 8 <= n) {
            const w = std.mem.readInt(u64, src[i..][0..8], .little);
            // Any byte >= 0x80, < 0x20, '"', or '\\' exits the 8-byte fast loop.
            const non_ascii_or_ctrl = (w & 0x8080_8080_8080_8080) | ((w -% 0x2020_2020_2020_2020) & ~w & 0x8080_8080_8080_8080);
            if (non_ascii_or_ctrl != 0 or hasByte(w, '"') or hasByte(w, '\\')) break;
            i += 8;
        }
        if (i >= n) return error.InvalidSearchResult;
        const c = src[i];
        if (c == '"') return i + 1;
        if (c == '\\') {
            i += 1;
            if (i >= n) return error.InvalidSearchResult;
            switch (src[i]) {
                '"', '\\', '/', 'b', 'f', 'n', 'r', 't' => i += 1,
                'u' => {
                    if (i + 5 > n) return error.InvalidSearchResult;
                    const cp = try parseHex4(src[i + 1 ..][0..4]);
                    i += 5;
                    if (cp >= 0xD800 and cp <= 0xDBFF) {
                        if (i + 6 > n or src[i] != '\\' or src[i + 1] != 'u') return error.InvalidSearchResult;
                        const lo = try parseHex4(src[i + 2 ..][0..4]);
                        if (lo < 0xDC00 or lo > 0xDFFF) return error.InvalidSearchResult;
                        i += 6;
                    } else if (cp >= 0xDC00 and cp <= 0xDFFF) {
                        return error.InvalidSearchResult;
                    }
                },
                else => return error.InvalidSearchResult,
            }
        } else if (c < 0x20) {
            return error.InvalidSearchResult;
        } else if (c < 0x80) {
            i += 1;
        } else {
            const seq_len = std.unicode.utf8ByteSequenceLength(c) catch return error.InvalidSearchResult;
            if (i + seq_len > n) return error.InvalidSearchResult;
            _ = std.unicode.utf8Decode(src[i .. i + seq_len]) catch return error.InvalidSearchResult;
            i += seq_len;
        }
    }
    return error.InvalidSearchResult;
}

fn skipJsonNumber(src: []const u8, start: usize) !usize {
    var i = start;
    const n = src.len;
    if (src[i] == '-') {
        i += 1;
        if (i >= n) return error.InvalidSearchResult;
    }
    if (src[i] == '0') {
        i += 1;
    } else if (src[i] >= '1' and src[i] <= '9') {
        i += 1;
        while (i < n and src[i] >= '0' and src[i] <= '9') : (i += 1) {}
    } else return error.InvalidSearchResult;
    if (i < n and src[i] == '.') {
        i += 1;
        if (i >= n or src[i] < '0' or src[i] > '9') return error.InvalidSearchResult;
        while (i < n and src[i] >= '0' and src[i] <= '9') : (i += 1) {}
    }
    if (i < n and (src[i] == 'e' or src[i] == 'E')) {
        i += 1;
        if (i < n and (src[i] == '+' or src[i] == '-')) i += 1;
        if (i >= n or src[i] < '0' or src[i] > '9') return error.InvalidSearchResult;
        while (i < n and src[i] >= '0' and src[i] <= '9') : (i += 1) {}
    }
    return i;
}

/// Validate a slice of `FieldHighlight`s, enforcing count bounds, per-passage
/// invariants, and unique field names (preventing duplicate JSON object keys).
pub fn validateFieldHighlights(hls: []const FieldHighlight) !void {
    if (hls.len > max_highlight_fields) return error.InvalidSearchResult;
    for (hls, 0..) |fh, i| {
        try fh.validate();
        for (hls[0..i]) |prev| {
            if (std.mem.eql(u8, prev.field, fh.field)) return error.InvalidSearchResult;
        }
    }
}

/// Bounded wire decoders checking protocol max limits BEFORE allocating slices
/// to prevent pre-validation heap amplification.
fn readBool(r: anytype) !bool {
    return switch (try r.int(u8)) {
        0 => false,
        1 => true,
        else => error.InvalidValuePlan,
    };
}

fn readF32(r: anytype) !f32 {
    const val: f32 = @bitCast(try r.int(u32));
    if (!std.math.isFinite(val)) return error.InvalidValuePlan;
    return val;
}

fn readStringSliceBounded(a: std.mem.Allocator, r: anytype, max_len: usize, comptime err_kind: anytype) ![]const []const u8 {
    const n = try r.count(4);
    if (n > max_len) return err_kind;
    if (n == 0) return &.{};
    const out = try a.alloc([]const u8, n);
    for (out) |*s| s.* = try r.blob();
    return out;
}

pub fn readSourceFilter(a: std.mem.Allocator, r: anytype) !SourceFilter {
    const enabled = try readBool(r);
    const includes = try readStringSliceBounded(a, r, max_source_fields, error.InvalidSearchRequest);
    const excludes = try readStringSliceBounded(a, r, max_source_fields, error.InvalidSearchRequest);
    const include_references = try readBool(r);
    const sf = SourceFilter{
        .enabled = enabled,
        .includes = includes,
        .excludes = excludes,
        .include_references = include_references,
    };
    try sf.validate();
    return sf;
}

pub fn readSourceFilterOpt(a: std.mem.Allocator, r: anytype) !?SourceFilter {
    return switch (try r.int(u8)) {
        0 => null,
        1 => try readSourceFilter(a, r),
        else => error.InvalidValuePlan,
    };
}

pub fn readHighlightPlan(a: std.mem.Allocator, r: anytype) !HighlightPlan {
    const fields = try readStringSliceBounded(a, r, max_highlight_fields, error.InvalidSearchRequest);
    const max_passages = try r.int(u32);
    const passage_chars = try r.int(u32);
    const passage_mode = std.enums.fromInt(PassageMode, try r.int(u8)) orelse return error.InvalidValuePlan;
    const passage_scorer = std.enums.fromInt(PassageScorer, try r.int(u8)) orelse return error.InvalidValuePlan;
    const hp = HighlightPlan{
        .fields = fields,
        .max_passages = max_passages,
        .passage_chars = passage_chars,
        .passage_mode = passage_mode,
        .passage_scorer = passage_scorer,
    };
    try hp.validate();
    return hp;
}

pub fn readHighlightPlanOpt(a: std.mem.Allocator, r: anytype) !?HighlightPlan {
    return switch (try r.int(u8)) {
        0 => null,
        1 => try readHighlightPlan(a, r),
        else => error.InvalidValuePlan,
    };
}

pub fn readFieldHighlights(a: std.mem.Allocator, r: anytype) ![]const FieldHighlight {
    const n = try r.count(8);
    if (n > max_highlight_fields) return error.InvalidSearchResult;
    if (n == 0) return &.{};
    const out = try a.alloc(FieldHighlight, n);
    for (out) |*fh| {
        const field = try r.blob();
        const pn = try r.count(20);
        if (pn > max_highlight_passages) return error.InvalidSearchResult;
        const passages = if (pn == 0) @as([]HighlightPassage, &.{}) else try a.alloc(HighlightPassage, pn);
        for (passages) |*p| {
            p.* = .{
                .start = try r.int(u32),
                .end = try r.int(u32),
                .matches = try r.int(u32),
                .score = try readF32(r),
                .html = try r.blob(),
            };
        }
        fh.* = .{ .field = field, .passages = passages };
    }
    try validateFieldHighlights(out);
    return out;
}

pub fn readExplainTree(a: std.mem.Allocator, r: anytype) !ExplainTree {
    const n = try r.count(14);
    if (n == 0 or n > max_explain_nodes) return error.InvalidSearchResult;
    const nodes = try a.alloc(ExplainNode, n);
    var total_edges: usize = 0;
    for (nodes) |*node| {
        const matched = try readBool(r);
        const value = try readF32(r);
        const description = try r.blob();
        const relation = std.enums.fromInt(ExplainRelation, try r.int(u8)) orelse return error.InvalidValuePlan;
        const cn = try r.count(4);
        if (cn > max_explain_nodes or total_edges + cn > max_explain_nodes) return error.InvalidSearchResult;
        total_edges += cn;
        const children = if (cn == 0) @as([]u32, &.{}) else try a.alloc(u32, cn);
        for (children) |*cid| cid.* = try r.int(u32);
        node.* = .{
            .matched = matched,
            .value = value,
            .description = description,
            .relation = relation,
            .children = children,
        };
    }
    const root = try r.int(u32);
    const tree = ExplainTree{ .nodes = nodes, .root = root };
    try tree.validate();
    return tree;
}

pub fn readExplainTreeOpt(a: std.mem.Allocator, r: anytype) !?ExplainTree {
    return switch (try r.int(u8)) {
        0 => null,
        1 => try readExplainTree(a, r),
        else => error.InvalidValuePlan,
    };
}

/// Controls canonical `_source` projection on Point-GET and Search hits.
pub const SourceFilter = struct {
    /// When false, `_source` is omitted from the response.
    enabled: bool = true,
    /// When non-empty, only fields (and matching relations) listed here are included.
    includes: []const []const u8 = &.{},
    /// Fields (and matching relations) excluded after applying `includes`.
    excludes: []const []const u8 = &.{},
    /// Whether canonical `"references"` are included when present on the document.
    include_references: bool = true,

    pub fn validate(self: SourceFilter) !void {
        if (self.includes.len > max_source_fields or self.excludes.len > max_source_fields) {
            return error.InvalidSearchRequest;
        }
        for (self.includes, 0..) |name, i| {
            if (name.len == 0 or !std.unicode.utf8ValidateSlice(name)) return error.InvalidSearchRequest;
            for (self.includes[0..i]) |prev| {
                if (std.mem.eql(u8, prev, name)) return error.InvalidSearchRequest;
            }
        }
        for (self.excludes, 0..) |name, i| {
            if (name.len == 0 or !std.unicode.utf8ValidateSlice(name)) return error.InvalidSearchRequest;
            for (self.excludes[0..i]) |prev| {
                if (std.mem.eql(u8, prev, name)) return error.InvalidSearchRequest;
            }
        }
    }

    pub fn allowsField(self: SourceFilter, name: []const u8) bool {
        if (!self.enabled) return false;
        if (self.includes.len != 0) {
            var matched = false;
            for (self.includes) |inc| {
                if (std.mem.eql(u8, inc, name)) {
                    matched = true;
                    break;
                }
            }
            if (!matched) return false;
        }
        for (self.excludes) |exc| {
            if (std.mem.eql(u8, exc, name)) return false;
        }
        return true;
    }
};

pub const PassageMode = enum(u8) {
    window = 0,
    sentence = 1,
    unicode_sentence = 2,
};

pub const PassageScorer = enum(u8) {
    match_count = 0,
    bm25 = 1,
};

/// Distributed search highlight configuration backed by Core `query/inspect/highlight.zig`.
pub const HighlightPlan = struct {
    /// Explicit fields to highlight (each must have `stored = true` and `offsets = true`).
    /// When empty, automatically highlights all `stored && offsets` fields of each target kind.
    fields: []const []const u8 = &.{},
    max_passages: u32 = 3,
    passage_chars: u32 = 160,
    passage_mode: PassageMode = .window,
    passage_scorer: PassageScorer = .match_count,

    pub fn validate(self: HighlightPlan) !void {
        if (self.fields.len > max_highlight_fields) return error.InvalidSearchRequest;
        if (self.max_passages == 0 or self.max_passages > max_highlight_passages) return error.InvalidSearchRequest;
        if (self.passage_chars == 0 or self.passage_chars > max_highlight_passage_chars) return error.InvalidSearchRequest;
        for (self.fields, 0..) |name, i| {
            if (name.len == 0 or !std.unicode.utf8ValidateSlice(name)) return error.InvalidSearchRequest;
            for (self.fields[0..i]) |prev| {
                if (std.mem.eql(u8, prev, name)) return error.InvalidSearchRequest;
            }
        }
    }
};

pub const HighlightPassage = struct {
    start: u32,
    end: u32,
    matches: u32,
    score: f32,
    html: []const u8,
};

pub const FieldHighlight = struct {
    field: []const u8,
    passages: []const HighlightPassage,

    pub fn validate(self: FieldHighlight) !void {
        if (self.field.len == 0 or !std.unicode.utf8ValidateSlice(self.field)) return error.InvalidSearchResult;
        if (self.passages.len > max_highlight_passages) return error.InvalidSearchResult;
        for (self.passages) |p| {
            if (p.start > p.end or !std.math.isFinite(p.score) or !std.unicode.utf8ValidateSlice(p.html)) {
                return error.InvalidSearchResult;
            }
        }
    }
};

pub const ExplainRelation = enum(u8) {
    root = 0,
    must = 1,
    should = 2,
    must_not = 3,
    child = 4,
    factor = 5,
    field = 6,
};

pub const ExplainNode = struct {
    matched: bool,
    value: f32,
    description: []const u8,
    relation: ExplainRelation = .child,
    /// Indices into `ExplainTree.nodes`.
    children: []const u32 = &.{},
};

/// Flat indexed explanation tree (zero wire recursion risk; renders to nested JSON).
pub const ExplainTree = struct {
    nodes: []const ExplainNode = &.{},
    root: u32 = 0,

    pub fn validate(self: ExplainTree) !void {
        if (self.nodes.len == 0 or self.nodes.len > max_explain_nodes) return error.InvalidSearchResult;
        if (self.root >= self.nodes.len) return error.InvalidSearchResult;
        for (self.nodes) |n| {
            if (!std.math.isFinite(n.value) or !std.unicode.utf8ValidateSlice(n.description)) {
                return error.InvalidSearchResult;
            }
            for (n.children) |cid| {
                if (cid >= self.nodes.len) return error.InvalidSearchResult;
            }
        }
        // Iterative DFS verifying bounded depth, acyclicity, and bounded tree expansion
        // (prevents shared-node exponential blowup during JSON formatting).
        const Frame = struct { idx: u32, next_child: usize };
        var stack: [max_explain_depth + 1]Frame = undefined;
        var sp: usize = 0;
        var visited_total: usize = 0;
        stack[sp] = .{ .idx = self.root, .next_child = 0 };
        sp += 1;
        visited_total += 1;

        while (sp > 0) {
            var top = &stack[sp - 1];
            const node = self.nodes[top.idx];
            if (top.next_child < node.children.len) {
                const cid = node.children[top.next_child];
                top.next_child += 1;
                // Cycle check against active ancestor stack.
                for (stack[0..sp]) |anc| {
                    if (anc.idx == cid) return error.InvalidSearchResult;
                }
                if (sp >= stack.len) return error.InvalidSearchResult;
                visited_total += 1;
                if (visited_total > max_explain_nodes) return error.InvalidSearchResult;
                stack[sp] = .{ .idx = cid, .next_child = 0 };
                sp += 1;
            } else {
                sp -= 1;
            }
        }
    }
};

test "inspect SourceFilter, HighlightPlan, and ExplainTree validation" {
    const sf = SourceFilter{ .includes = &.{ "title", "tags" }, .excludes = &.{"secret"} };
    try sf.validate();
    try std.testing.expect(sf.allowsField("title"));
    try std.testing.expect(!sf.allowsField("secret"));
    try std.testing.expect(!sf.allowsField("other"));

    const dup_sf = SourceFilter{ .includes = &.{ "a", "a" } };
    try std.testing.expectError(error.InvalidSearchRequest, dup_sf.validate());

    const hp = HighlightPlan{ .fields = &.{"body"}, .max_passages = 2, .passage_chars = 120, .passage_mode = .sentence, .passage_scorer = .bm25 };
    try hp.validate();
    try std.testing.expectError(error.InvalidSearchRequest, (HighlightPlan{ .max_passages = 0 }).validate());
    try std.testing.expectError(error.InvalidSearchRequest, (HighlightPlan{ .fields = &.{ "x", "x" } }).validate());

    const valid_tree = ExplainTree{
        .nodes = &.{
            .{ .matched = true, .value = 1.5, .description = "root", .relation = .root, .children = &.{1} },
            .{ .matched = true, .value = 1.5, .description = "term", .relation = .child, .children = &.{} },
        },
        .root = 0,
    };
    try valid_tree.validate();

    const cyclic_tree = ExplainTree{
        .nodes = &.{
            .{ .matched = true, .value = 1.0, .description = "a", .relation = .root, .children = &.{1} },
            .{ .matched = true, .value = 1.0, .description = "b", .relation = .child, .children = &.{0} },
        },
        .root = 0,
    };
    try std.testing.expectError(error.InvalidSearchResult, cyclic_tree.validate());

    // Zero-allocation `validateSourceJson` rejects injection, non-object, empty, trailing, and over-deep JSON.
    try validateSourceJson("{\"fields\":{\"title\":\"escaped \\\"quote\\\"\\nline\",\"n\":42}}");
    try std.testing.expectError(error.InvalidSearchResult, validateSourceJson(""));
    try std.testing.expectError(error.InvalidSearchResult, validateSourceJson("null"));
    try std.testing.expectError(error.InvalidSearchResult, validateSourceJson("[]"));
    try std.testing.expectError(error.InvalidSearchResult, validateSourceJson("null,\"injected\":true"));
    try std.testing.expectError(error.InvalidSearchResult, validateSourceJson("{},{\"injected\":1}"));
    try std.testing.expectError(error.InvalidSearchResult, validateSourceJson("{} trailing"));
    try std.testing.expectError(error.InvalidSearchResult, validateSourceJson("{\"bad\":\xff}"));

    var deep_ok: [300]u8 = undefined;
    var pos: usize = 0;
    @memcpy(deep_ok[0..5], "{\"a\":");
    pos = 5;
    for (0..max_source_json_depth - 1) |_| {
        deep_ok[pos] = '[';
        pos += 1;
    }
    deep_ok[pos] = '1';
    pos += 1;
    for (0..max_source_json_depth - 1) |_| {
        deep_ok[pos] = ']';
        pos += 1;
    }
    deep_ok[pos] = '}';
    pos += 1;
    try validateSourceJson(deep_ok[0..pos]);

    var deep_bad: [300]u8 = undefined;
    @memcpy(deep_bad[0..5], "{\"a\":");
    pos = 5;
    for (0..max_source_json_depth) |_| {
        deep_bad[pos] = '[';
        pos += 1;
    }
    deep_bad[pos] = '1';
    pos += 1;
    for (0..max_source_json_depth) |_| {
        deep_bad[pos] = ']';
        pos += 1;
    }
    deep_bad[pos] = '}';
    pos += 1;
    try std.testing.expectError(error.InvalidSearchResult, validateSourceJson(deep_bad[0..pos]));

    // `validateFieldHighlights` rejects duplicate field keys.
    const dup_hls = [_]FieldHighlight{
        .{ .field = "body", .passages = &.{} },
        .{ .field = "body", .passages = &.{} },
    };
    try std.testing.expectError(error.InvalidSearchResult, validateFieldHighlights(&dup_hls));
}
