//! Pure-Zig strict `burnish.yaml` + `BURNISH_*` environment configuration loader.
//!
//! Ownership & boundary contract (`AGENTS.md §1, §3`):
//! - 100% pure Zig, 0 C dependencies (no `libyaml`), 0 `src/core/` edits.
//! - Owns all parsed strings/slices inside a single `LoadedConfig` arena (`deinit()` frees all).
//! - Rejects unknown keys, duplicate keys, tab indentation, malformed sizes/addresses/hex,
//!   and contradictory security fields strictly.
//! - Supports both `burnish.yaml` (new node-infrastructure format without `sources` or
//!   manual 64-bit shard hash ranges) and legacy `.json` configs (100% backwards-compatible),
//!   with uniform `BURNISH_*` environment variable overrides.
const std = @import("std");
const builtin = @import("builtin");
const A = std.mem.Allocator;
const serve = @import("serve.zig");
const sdk = @import("../client.zig");
const peer_rpc = @import("../product/cluster/peer_rpc.zig");
const gw_config = @import("../product/gateway/configuration.zig");
const ingress_mod = @import("../product/gateway/ingress.zig");
const plugin_loader = @import("../product/query/plugin_loader.zig");
const disk_guard = @import("../product/cluster/disk_guard.zig");

pub const max_config_bytes: usize = 4 * 1024 * 1024;
const max_yaml_depth: usize = 32;

pub const EnvLookup = struct {
    context: *anyopaque = undefined,
    get: *const fn (ctx: *anyopaque, name: [:0]const u8) ?[]const u8,

    pub fn processEnv() EnvLookup {
        return .{ .context = undefined, .get = processGetEnv };
    }

    pub fn empty() EnvLookup {
        return .{ .context = undefined, .get = emptyGetEnv };
    }

    pub fn lookup(self: EnvLookup, name: [:0]const u8) ?[]const u8 {
        return self.get(self.context, name);
    }

    fn processGetEnv(_: *anyopaque, name: [:0]const u8) ?[]const u8 {
        if (comptime builtin.os.tag == .windows) return null;
        const ptr = std.c.getenv(name.ptr) orelse return null;
        return std.mem.span(ptr);
    }

    fn emptyGetEnv(_: *anyopaque, _: [:0]const u8) ?[]const u8 {
        return null;
    }
};

pub const LoadedConfig = struct {
    arena: std.heap.ArenaAllocator,
    value: serve.Config,

    pub fn deinit(self: *LoadedConfig) void {
        self.arena.deinit();
        self.* = undefined;
    }
};

pub const Format = enum {
    json,
    yaml,
};

pub fn detectFormat(path_opt: ?[]const u8, raw: []const u8) Format {
    if (path_opt) |p| {
        if (std.mem.endsWith(u8, p, ".json")) return .json;
        if (std.mem.endsWith(u8, p, ".yaml") or std.mem.endsWith(u8, p, ".yml")) return .yaml;
    }
    const trimmed = std.mem.trimStart(u8, stripUtf8Bom(raw), " \t\r\n");
    if (trimmed.len != 0 and trimmed[0] == '{') return .json;
    return .yaml;
}

/// Load a `serve.Config` from an optional config file path (`.yaml`, `.yml`, or legacy `.json`)
/// overlaid with `BURNISH_*` environment variables.
pub fn loadFromFileAndEnv(a: A, io: std.Io, path_opt: ?[]const u8, env: EnvLookup) !LoadedConfig {
    if (path_opt) |path| {
        const file = try std.Io.Dir.cwd().openFile(io, path, .{});
        defer file.close(io);
        const length = std.math.cast(usize, try file.length(io)) orelse return error.ConfigurationTooLarge;
        if (length > max_config_bytes) return error.ConfigurationTooLarge;
        const raw = try a.alloc(u8, length);
        defer {
            std.crypto.secureZero(u8, raw);
            a.free(raw);
        }
        if (try file.readPositionalAll(io, raw, 0) != length or try file.length(io) != length) return error.ConfigurationChanged;
        return loadFromSlice(a, path, raw, env);
    }
    return loadFromSlice(a, null, "", env);
}

/// Parse raw YAML or JSON bytes (or empty string for env-only mode) and apply `BURNISH_*` overrides.
pub fn loadFromSlice(a: A, path_opt: ?[]const u8, raw: []const u8, env: EnvLookup) !LoadedConfig {
    if (raw.len > max_config_bytes) return error.ConfigurationTooLarge;
    const fmt = detectFormat(path_opt, raw);
    var arena = std.heap.ArenaAllocator.init(a);
    errdefer arena.deinit();
    const aa = arena.allocator();

    if (fmt == .json) {
        const parsed = try std.json.parseFromSliceLeaky(serve.Config, aa, raw, .{
            .ignore_unknown_fields = false,
            .allocate = .alloc_always,
        });
        var cfg = parsed;
        try applyEnvOverridesToConfig(aa, &cfg, env);
        return .{ .arena = arena, .value = cfg };
    }

    var state = YamlBuildState{};
    if (std.mem.trim(u8, stripUtf8Bom(raw), " \t\r\n").len != 0) {
        // Parse the temporary YAML AST in a short-lived scrubbing scratch arena so `LoadedConfig.arena`
        // retains ONLY finalized `serve.Config` values and all AST/flow buffers (including plaintext tokens)
        // are zeroized on both happy and error exits.
        var scrub = sdk.json_fmt.ScrubbingAllocator.init(a);
        var scratch = std.heap.ArenaAllocator.init(scrub.allocator());
        defer scratch.deinit();
        const root = try parseYaml(scratch.allocator(), raw);
        try decodeYamlRoot(aa, root, &state);
    }
    try applyEnvOverridesToState(aa, &state, env);
    const cfg = try finalizeState(aa, &state, env);
    return .{ .arena = arena, .value = cfg };
}

// ============================================================================
// Pure-Zig Strict YAML Subset Parser
// ============================================================================

pub const YamlEntry = struct {
    key: []const u8,
    value: YamlValue,
};

pub const YamlValue = union(enum) {
    null_val: void,
    bool_val: bool,
    /// Quoted string (`"..."` or `'...'`): always treated as a string.
    string: []u8,
    /// Unquoted scalar (trimmed): may be decoded as string, integer, size, etc.
    scalar: []u8,
    sequence: []const YamlValue,
    mapping: []const YamlEntry,

    pub fn asString(self: YamlValue) ![]const u8 {
        return switch (self) {
            .string => |s| s,
            .scalar => |s| s,
            else => error.InvalidYamlType,
        };
    }

    pub fn asMutableString(self: YamlValue) ![]u8 {
        return switch (self) {
            .string => |s| s,
            .scalar => |s| s,
            else => error.InvalidYamlType,
        };
    }

    pub fn asBool(self: YamlValue) !bool {
        return switch (self) {
            .bool_val => |b| b,
            else => error.InvalidYamlType,
        };
    }

    pub fn asUnsigned(self: YamlValue, comptime T: type) !T {
        return switch (self) {
            .scalar => |s| parseUnsignedWithUnderscores(T, s),
            else => error.InvalidYamlType,
        };
    }

    pub fn asByteSize(self: YamlValue, comptime T: type) !T {
        return switch (self) {
            .scalar, .string => |s| parseByteSize(T, s),
            else => error.InvalidYamlType,
        };
    }

    pub fn asMapping(self: YamlValue) ![]const YamlEntry {
        return switch (self) {
            .mapping => |m| m,
            .null_val => &.{},
            else => error.InvalidYamlType,
        };
    }

    pub fn asSequence(self: YamlValue) ![]const YamlValue {
        return switch (self) {
            .sequence => |seq| seq,
            .null_val => &.{},
            else => error.InvalidYamlType,
        };
    }
};

const YamlLine = struct {
    indent: usize,
    text: []const u8,
};

const YamlParser = struct {
    a: A,
    lines: []const YamlLine,
    pos: usize = 0,

    fn peek(self: *const YamlParser) ?YamlLine {
        if (self.pos >= self.lines.len) return null;
        return self.lines[self.pos];
    }

    fn parseBlock(self: *YamlParser, min_indent: usize, depth: usize) anyerror!YamlValue {
        if (depth > max_yaml_depth) return error.YamlDepthExceeded;
        const first = self.peek() orelse return .null_val;
        if (first.indent < min_indent) return .null_val;
        if (isSeqPrefix(first.text)) {
            return self.parseBlockSequence(first.indent, depth + 1);
        }
        if (findUnquotedMappingColon(first.text) != null) {
            return self.parseBlockMapping(first.indent, depth + 1);
        }
        self.pos += 1;
        return try self.parseInlineOrFlow(first.text, depth + 1);
    }

    fn parseBlockMapping(self: *YamlParser, map_indent: usize, depth: usize) anyerror!YamlValue {
        if (depth > max_yaml_depth) return error.YamlDepthExceeded;
        var entries: std.ArrayList(YamlEntry) = .empty;
        while (self.peek()) |line| {
            if (line.indent < map_indent) break;
            if (line.indent > map_indent) return error.InvalidYamlIndentation;
            if (isSeqPrefix(line.text)) break;
            const colon = findUnquotedMappingColon(line.text) orelse return error.InvalidYaml;
            const key = try parseKeyToken(self.a, std.mem.trim(u8, line.text[0..colon], " "));
            if (key.len == 0) return error.InvalidYaml;
            for (entries.items) |prev| {
                if (std.mem.eql(u8, prev.key, key)) return error.DuplicateField;
            }
            const rest = std.mem.trim(u8, line.text[colon + 1 ..], " ");
            self.pos += 1;
            const val: YamlValue = if (rest.len != 0)
                try self.parseInlineOrFlow(rest, depth + 1)
            else blk_child: {
                const next = self.peek() orelse break :blk_child .null_val;
                if (next.indent > map_indent) {
                    break :blk_child try self.parseBlock(next.indent, depth + 1);
                }
                if (next.indent == map_indent and isSeqPrefix(next.text)) {
                    break :blk_child try self.parseBlockSequence(map_indent, depth + 1);
                }
                break :blk_child .null_val;
            };
            try entries.append(self.a, .{ .key = key, .value = val });
        }
        return .{ .mapping = try entries.toOwnedSlice(self.a) };
    }

    fn parseBlockSequence(self: *YamlParser, seq_indent: usize, depth: usize) anyerror!YamlValue {
        if (depth > max_yaml_depth) return error.YamlDepthExceeded;
        var items: std.ArrayList(YamlValue) = .empty;
        while (self.peek()) |line| {
            if (line.indent < seq_indent) break;
            if (line.indent > seq_indent) return error.InvalidYamlIndentation;
            if (!isSeqPrefix(line.text)) break;

            const after_dash = line.text[1..];
            var ws: usize = 0;
            while (ws < after_dash.len and after_dash[ws] == ' ') : (ws += 1) {}
            const rest = std.mem.trimEnd(u8, after_dash[ws..], " ");
            self.pos += 1;

            if (rest.len == 0) {
                const next = self.peek();
                if (next != null and next.?.indent > seq_indent) {
                    try items.append(self.a, try self.parseBlock(next.?.indent, depth + 1));
                } else {
                    try items.append(self.a, .null_val);
                }
                continue;
            }

            // Compact inline mapping inside sequence item: `- client: admin` followed by sibling keys.
            if (rest[0] != '[' and rest[0] != '{' and findUnquotedMappingColon(rest) != null) {
                const item_col = seq_indent + 1 + ws;
                const val = try self.parseCompactSeqMapping(rest, item_col, depth + 1);
                try items.append(self.a, val);
                continue;
            }

            try items.append(self.a, try self.parseInlineOrFlow(rest, depth + 1));
        }
        return .{ .sequence = try items.toOwnedSlice(self.a) };
    }

    fn parseCompactSeqMapping(self: *YamlParser, first_line_rest: []const u8, item_col: usize, depth: usize) anyerror!YamlValue {
        if (depth > max_yaml_depth) return error.YamlDepthExceeded;
        var entries: std.ArrayList(YamlEntry) = .empty;

        const first_colon = findUnquotedMappingColon(first_line_rest) orelse return error.InvalidYaml;
        const first_key = try parseKeyToken(self.a, std.mem.trim(u8, first_line_rest[0..first_colon], " "));
        if (first_key.len == 0) return error.InvalidYaml;
        const first_val_str = std.mem.trim(u8, first_line_rest[first_colon + 1 ..], " ");
        const first_val: YamlValue = if (first_val_str.len != 0)
            try self.parseInlineOrFlow(first_val_str, depth + 1)
        else blk_fc: {
            const next = self.peek() orelse break :blk_fc .null_val;
            if (next.indent > item_col) break :blk_fc try self.parseBlock(next.indent, depth + 1);
            if (next.indent == item_col and isSeqPrefix(next.text)) break :blk_fc try self.parseBlockSequence(item_col, depth + 1);
            break :blk_fc .null_val;
        };
        try entries.append(self.a, .{ .key = first_key, .value = first_val });

        while (self.peek()) |line| {
            if (line.indent < item_col) break;
            if (line.indent > item_col) return error.InvalidYamlIndentation;
            if (isSeqPrefix(line.text)) break;
            const colon = findUnquotedMappingColon(line.text) orelse return error.InvalidYaml;
            const key = try parseKeyToken(self.a, std.mem.trim(u8, line.text[0..colon], " "));
            if (key.len == 0) return error.InvalidYaml;
            for (entries.items) |prev| {
                if (std.mem.eql(u8, prev.key, key)) return error.DuplicateField;
            }
            const rest = std.mem.trim(u8, line.text[colon + 1 ..], " ");
            self.pos += 1;
            const val: YamlValue = if (rest.len != 0)
                try self.parseInlineOrFlow(rest, depth + 1)
            else blk_child: {
                const next = self.peek() orelse break :blk_child .null_val;
                if (next.indent > item_col) break :blk_child try self.parseBlock(next.indent, depth + 1);
                if (next.indent == item_col and isSeqPrefix(next.text)) break :blk_child try self.parseBlockSequence(item_col, depth + 1);
                break :blk_child .null_val;
            };
            try entries.append(self.a, .{ .key = key, .value = val });
        }
        return .{ .mapping = try entries.toOwnedSlice(self.a) };
    }

    fn parseInlineOrFlow(self: *YamlParser, text: []const u8, depth: usize) anyerror!YamlValue {
        const trimmed = std.mem.trim(u8, text, " ");
        if (trimmed.len == 0) return .null_val;
        if (trimmed[0] == '[' or trimmed[0] == '{') {
            // Collect multi-line flow collection if delimiters are not yet balanced on this line.
            var combined: std.ArrayList(u8) = .empty;
            try combined.appendSlice(self.a, trimmed);
            while (!isFlowBalanced(combined.items)) {
                const next = self.peek() orelse return error.InvalidYaml;
                self.pos += 1;
                try combined.append(self.a, ' ');
                try combined.appendSlice(self.a, next.text);
            }
            var fp = FlowParser{ .a = self.a, .buf = combined.items };
            const val = try fp.parseValue(depth);
            fp.skipWs();
            if (fp.pos != fp.buf.len) return error.InvalidYaml;
            return val;
        }
        return parseScalarToken(self.a, trimmed);
    }
};

const FlowParser = struct {
    a: A,
    buf: []const u8,
    pos: usize = 0,

    fn skipWs(self: *FlowParser) void {
        while (self.pos < self.buf.len and (self.buf[self.pos] == ' ' or self.buf[self.pos] == '\t')) : (self.pos += 1) {}
    }

    fn parseValue(self: *FlowParser, depth: usize) anyerror!YamlValue {
        if (depth > max_yaml_depth) return error.YamlDepthExceeded;
        self.skipWs();
        if (self.pos >= self.buf.len) return error.InvalidYaml;
        return switch (self.buf[self.pos]) {
            '[' => self.parseSequence(depth + 1),
            '{' => self.parseMapping(depth + 1),
            '"' => .{ .string = try self.parseDoubleQuoted() },
            '\'' => .{ .string = try self.parseSingleQuoted() },
            else => self.parseFlowScalar(false),
        };
    }

    fn parseSequence(self: *FlowParser, depth: usize) anyerror!YamlValue {
        std.debug.assert(self.buf[self.pos] == '[');
        self.pos += 1;
        var items: std.ArrayList(YamlValue) = .empty;
        self.skipWs();
        if (self.pos < self.buf.len and self.buf[self.pos] == ']') {
            self.pos += 1;
            return .{ .sequence = &.{ } };
        }
        while (true) {
            try items.append(self.a, try self.parseValue(depth));
            self.skipWs();
            if (self.pos >= self.buf.len) return error.InvalidYaml;
            if (self.buf[self.pos] == ']') {
                self.pos += 1;
                return .{ .sequence = try items.toOwnedSlice(self.a) };
            }
            if (self.buf[self.pos] != ',') return error.InvalidYaml;
            self.pos += 1;
            self.skipWs();
            if (self.pos < self.buf.len and self.buf[self.pos] == ']') return error.InvalidYaml;
        }
    }

    fn parseMapping(self: *FlowParser, depth: usize) anyerror!YamlValue {
        std.debug.assert(self.buf[self.pos] == '{');
        self.pos += 1;
        var entries: std.ArrayList(YamlEntry) = .empty;
        self.skipWs();
        if (self.pos < self.buf.len and self.buf[self.pos] == '}') {
            self.pos += 1;
            return .{ .mapping = &.{} };
        }
        while (true) {
            self.skipWs();
            if (self.pos >= self.buf.len) return error.InvalidYaml;
            const key: []const u8 = switch (self.buf[self.pos]) {
                '"' => try self.parseDoubleQuoted(),
                '\'' => try self.parseSingleQuoted(),
                else => switch (try self.parseFlowScalar(true)) {
                    .scalar => |s| s,
                    else => return error.InvalidYaml,
                },
            };
            if (key.len == 0) return error.InvalidYaml;
            for (entries.items) |prev| {
                if (std.mem.eql(u8, prev.key, key)) return error.DuplicateField;
            }
            self.skipWs();
            if (self.pos >= self.buf.len or self.buf[self.pos] != ':') return error.InvalidYaml;
            self.pos += 1;
            const val = try self.parseValue(depth);
            try entries.append(self.a, .{ .key = key, .value = val });
            self.skipWs();
            if (self.pos >= self.buf.len) return error.InvalidYaml;
            if (self.buf[self.pos] == '}') {
                self.pos += 1;
                return .{ .mapping = try entries.toOwnedSlice(self.a) };
            }
            if (self.buf[self.pos] != ',') return error.InvalidYaml;
            self.pos += 1;
            self.skipWs();
            if (self.pos < self.buf.len and self.buf[self.pos] == '}') return error.InvalidYaml;
        }
    }

    fn parseDoubleQuoted(self: *FlowParser) ![]u8 {
        const res = try unescapeDoubleQuoted(self.a, self.buf[self.pos..]);
        self.pos += res.consumed;
        return res.text;
    }

    fn parseSingleQuoted(self: *FlowParser) ![]u8 {
        const res = try unescapeSingleQuoted(self.a, self.buf[self.pos..]);
        self.pos += res.consumed;
        return res.text;
    }

    fn parseFlowScalar(self: *FlowParser, stop_on_colon: bool) !YamlValue {
        const start = self.pos;
        while (self.pos < self.buf.len) : (self.pos += 1) {
            const c = self.buf[self.pos];
            if (c == ',' or c == ']' or c == '}') break;
            if (stop_on_colon and c == ':') break;
        }
        const raw = std.mem.trim(u8, self.buf[start..self.pos], " \t");
        if (raw.len == 0) return error.InvalidYaml;
        if (stop_on_colon) return .{ .scalar = try self.a.dupe(u8, raw) };
        return classifyUnquotedScalar(self.a, raw);
    }
};

pub fn parseYaml(a: A, raw_input: []const u8) !YamlValue {
    const input = stripUtf8Bom(raw_input);
    if (!std.unicode.utf8ValidateSlice(input)) return error.InvalidUtf8;

    var lines: std.ArrayList(YamlLine) = .empty;
    var doc_started = false;
    var doc_ended = false;

    var it = std.mem.splitScalar(u8, input, '\n');
    while (it.next()) |raw_line| {
        const no_cr = if (raw_line.len != 0 and raw_line[raw_line.len - 1] == '\r')
            raw_line[0 .. raw_line.len - 1]
        else
            raw_line;

        var indent: usize = 0;
        while (indent < no_cr.len) : (indent += 1) {
            if (no_cr[indent] == ' ') continue;
            if (no_cr[indent] == '\t') return error.YamlTabIndentation;
            break;
        }
        const body = stripInlineComment(no_cr[indent..]);
        const trimmed = std.mem.trimEnd(u8, body, " \t");
        if (trimmed.len == 0) continue;

        if (indent == 0 and std.mem.eql(u8, trimmed, "---")) {
            if (doc_started or lines.items.len != 0) return error.YamlMultiDocumentUnsupported;
            doc_started = true;
            continue;
        }
        if (indent == 0 and std.mem.eql(u8, trimmed, "...")) {
            doc_ended = true;
            continue;
        }
        if (doc_ended) return error.YamlMultiDocumentUnsupported;
        try lines.append(a, .{ .indent = indent, .text = trimmed });
    }

    if (lines.items.len == 0) return .null_val;
    var parser = YamlParser{ .a = a, .lines = lines.items };
    const root = try parser.parseBlock(0, 0);
    if (parser.pos != parser.lines.len) return error.InvalidYaml;
    return root;
}

fn stripUtf8Bom(s: []const u8) []const u8 {
    if (s.len >= 3 and s[0] == 0xEF and s[1] == 0xBB and s[2] == 0xBF) return s[3..];
    return s;
}

fn isQuoteBoundary(s: []const u8, i: usize) bool {
    if (i == 0) return true;
    return switch (s[i - 1]) {
        ' ', '\t', ':', ',', '[', '{' => true,
        else => false,
    };
}

fn stripInlineComment(s: []const u8) []const u8 {
    var in_single = false;
    var in_double = false;
    var i: usize = 0;
    while (i < s.len) : (i += 1) {
        const c = s[i];
        if (in_double) {
            if (c == '\\' and i + 1 < s.len) {
                i += 1;
            } else if (c == '"') {
                in_double = false;
            }
        } else if (in_single) {
            if (c == '\'' and i + 1 < s.len and s[i + 1] == '\'') {
                i += 1;
            } else if (c == '\'') {
                in_single = false;
            }
        } else {
            if (c == '"' and isQuoteBoundary(s, i)) {
                in_double = true;
            } else if (c == '\'' and isQuoteBoundary(s, i)) {
                in_single = true;
            } else if (c == '#' and (i == 0 or s[i - 1] == ' ' or s[i - 1] == '\t')) {
                return s[0..i];
            }
        }
    }
    return s;
}

fn isSeqPrefix(s: []const u8) bool {
    return s.len >= 1 and s[0] == '-' and (s.len == 1 or s[1] == ' ');
}

fn findUnquotedMappingColon(s: []const u8) ?usize {
    var in_single = false;
    var in_double = false;
    var bracket_depth: usize = 0;
    var brace_depth: usize = 0;
    var i: usize = 0;
    while (i < s.len) : (i += 1) {
        const c = s[i];
        if (in_double) {
            if (c == '\\' and i + 1 < s.len) {
                i += 1;
            } else if (c == '"') {
                in_double = false;
            }
        } else if (in_single) {
            if (c == '\'' and i + 1 < s.len and s[i + 1] == '\'') {
                i += 1;
            } else if (c == '\'') {
                in_single = false;
            }
        } else {
            switch (c) {
                '"' => if (isQuoteBoundary(s, i)) {
                    in_double = true;
                },
                '\'' => if (isQuoteBoundary(s, i)) {
                    in_single = true;
                },
                '[' => bracket_depth += 1,
                ']' => if (bracket_depth > 0) {
                    bracket_depth -= 1;
                },
                '{' => brace_depth += 1,
                '}' => if (brace_depth > 0) {
                    brace_depth -= 1;
                },
                ':' => if (bracket_depth == 0 and brace_depth == 0) {
                    if (i + 1 == s.len or s[i + 1] == ' ') return i;
                },
                else => {},
            }
        }
    }
    return null;
}

fn isFlowBalanced(s: []const u8) bool {
    var in_single = false;
    var in_double = false;
    var depth: isize = 0;
    var i: usize = 0;
    while (i < s.len) : (i += 1) {
        const c = s[i];
        if (in_double) {
            if (c == '\\' and i + 1 < s.len) {
                i += 1;
            } else if (c == '"') {
                in_double = false;
            }
        } else if (in_single) {
            if (c == '\'' and i + 1 < s.len and s[i + 1] == '\'') {
                i += 1;
            } else if (c == '\'') {
                in_single = false;
            }
        } else {
            switch (c) {
                '"' => if (isQuoteBoundary(s, i)) {
                    in_double = true;
                },
                '\'' => if (isQuoteBoundary(s, i)) {
                    in_single = true;
                },
                '[', '{' => depth += 1,
                ']', '}' => depth -= 1,
                else => {},
            }
        }
    }
    return !in_single and !in_double and depth <= 0;
}

fn parseKeyToken(a: A, raw: []const u8) ![]const u8 {
    if (raw.len == 0) return error.InvalidYaml;
    if (raw[0] == '"') {
        const r = try unescapeDoubleQuoted(a, raw);
        if (r.consumed != raw.len) return error.InvalidYaml;
        return r.text;
    }
    if (raw[0] == '\'') {
        const r = try unescapeSingleQuoted(a, raw);
        if (r.consumed != raw.len) return error.InvalidYaml;
        return r.text;
    }
    return try a.dupe(u8, raw);
}

fn parseScalarToken(a: A, raw: []const u8) !YamlValue {
    if (raw.len == 0) return .null_val;
    if (raw[0] == '"') {
        const r = try unescapeDoubleQuoted(a, raw);
        if (r.consumed != raw.len) return error.InvalidYaml;
        return .{ .string = r.text };
    }
    if (raw[0] == '\'') {
        const r = try unescapeSingleQuoted(a, raw);
        if (r.consumed != raw.len) return error.InvalidYaml;
        return .{ .string = r.text };
    }
    return classifyUnquotedScalar(a, raw);
}

fn classifyUnquotedScalar(a: A, raw: []const u8) !YamlValue {
    if (std.mem.eql(u8, raw, "null") or std.mem.eql(u8, raw, "~")) return .null_val;
    if (std.mem.eql(u8, raw, "true")) return .{ .bool_val = true };
    if (std.mem.eql(u8, raw, "false")) return .{ .bool_val = false };
    return .{ .scalar = try a.dupe(u8, raw) };
}

const UnquotedRes = struct { text: []u8, consumed: usize };

fn unescapeDoubleQuoted(a: A, s: []const u8) !UnquotedRes {
    if (s.len < 2 or s[0] != '"') return error.InvalidYaml;
    var out: std.ArrayList(u8) = .empty;
    var i: usize = 1;
    while (i < s.len) : (i += 1) {
        const c = s[i];
        if (c == '"') return .{ .text = try out.toOwnedSlice(a), .consumed = i + 1 };
        if (c == '\\') {
            i += 1;
            if (i >= s.len) return error.InvalidYaml;
            switch (s[i]) {
                '"' => try out.append(a, '"'),
                '\\' => try out.append(a, '\\'),
                '/' => try out.append(a, '/'),
                'n' => try out.append(a, '\n'),
                'r' => try out.append(a, '\r'),
                't' => try out.append(a, '\t'),
                '0' => try out.append(a, 0),
                'u' => {
                    if (i + 4 >= s.len) return error.InvalidYaml;
                    const cp = std.fmt.parseInt(u21, s[i + 1 .. i + 5], 16) catch return error.InvalidYaml;
                    var ubuf: [4]u8 = undefined;
                    const n = std.unicode.utf8Encode(cp, &ubuf) catch return error.InvalidYaml;
                    try out.appendSlice(a, ubuf[0..n]);
                    i += 4;
                },
                else => return error.InvalidYaml,
            }
        } else {
            try out.append(a, c);
        }
    }
    return error.InvalidYaml;
}

fn unescapeSingleQuoted(a: A, s: []const u8) !UnquotedRes {
    if (s.len < 2 or s[0] != '\'') return error.InvalidYaml;
    var out: std.ArrayList(u8) = .empty;
    var i: usize = 1;
    while (i < s.len) : (i += 1) {
        const c = s[i];
        if (c == '\'') {
            if (i + 1 < s.len and s[i + 1] == '\'') {
                try out.append(a, '\'');
                i += 1;
            } else {
                return .{ .text = try out.toOwnedSlice(a), .consumed = i + 1 };
            }
        } else {
            try out.append(a, c);
        }
    }
    return error.InvalidYaml;
}

// ============================================================================
// Typed Value Parsers (Sizes, Addresses, Seeds, Hex, StatefulSet Node ID)
// ============================================================================

pub fn parseUnsignedWithUnderscores(comptime T: type, raw: []const u8) !T {
    const s = std.mem.trim(u8, raw, " \t");
    if (s.len == 0) return error.InvalidNumber;
    var buf: [64]u8 = undefined;
    var n: usize = 0;
    for (s) |c| {
        if (c == '_') continue;
        if (c < '0' or c > '9') return error.InvalidNumber;
        if (n >= buf.len) return error.InvalidNumber;
        buf[n] = c;
        n += 1;
    }
    if (n == 0) return error.InvalidNumber;
    return std.fmt.parseInt(T, buf[0..n], 10) catch return error.InvalidNumber;
}

pub fn parseByteSize(comptime T: type, raw: []const u8) !T {
    const s = std.mem.trim(u8, raw, " \t");
    if (s.len == 0) return error.InvalidByteSize;
    var digit_end: usize = 0;
    while (digit_end < s.len and ((s[digit_end] >= '0' and s[digit_end] <= '9') or s[digit_end] == '_')) : (digit_end += 1) {}
    if (digit_end == 0) return error.InvalidByteSize;
    const base = parseUnsignedWithUnderscores(u64, s[0..digit_end]) catch return error.InvalidByteSize;
    const unit = std.mem.trim(u8, s[digit_end..], " \t");
    const mult: u64 = if (unit.len == 0 or std.ascii.eqlIgnoreCase(unit, "b"))
        1
    else if (std.ascii.eqlIgnoreCase(unit, "ki") or std.ascii.eqlIgnoreCase(unit, "kib"))
        1024
    else if (std.ascii.eqlIgnoreCase(unit, "mi") or std.ascii.eqlIgnoreCase(unit, "mib"))
        1024 * 1024
    else if (std.ascii.eqlIgnoreCase(unit, "gi") or std.ascii.eqlIgnoreCase(unit, "gib"))
        1024 * 1024 * 1024
    else if (std.ascii.eqlIgnoreCase(unit, "ti") or std.ascii.eqlIgnoreCase(unit, "tib"))
        1024 * 1024 * 1024 * 1024
    else if (std.ascii.eqlIgnoreCase(unit, "k") or std.ascii.eqlIgnoreCase(unit, "kb"))
        1000
    else if (std.ascii.eqlIgnoreCase(unit, "m") or std.ascii.eqlIgnoreCase(unit, "mb"))
        1000 * 1000
    else if (std.ascii.eqlIgnoreCase(unit, "g") or std.ascii.eqlIgnoreCase(unit, "gb"))
        1000 * 1000 * 1000
    else if (std.ascii.eqlIgnoreCase(unit, "t") or std.ascii.eqlIgnoreCase(unit, "tb"))
        1000 * 1000 * 1000 * 1000
    else
        return error.InvalidByteSize;

    const total = std.math.mul(u64, base, mult) catch return error.InvalidByteSize;
    return std.math.cast(T, total) orelse return error.InvalidByteSize;
}

pub const HostPort = sdk.HostPort;
const validateUnbracketedHost = sdk.common.validateUnbracketedHost;

pub fn parseHostPort(spec: []const u8) !HostPort {
    return sdk.parseHostPort(std.mem.trim(u8, spec, " \t"));
}

pub fn parseBindAddress(spec: []const u8) !std.Io.net.IpAddress {
    const hp = try parseHostPort(spec);
    if (hp.is_ipv6_literal) {
        const ip6 = std.Io.net.Ip6Address.parse(hp.host, hp.port) catch return error.InvalidAddress;
        return .{ .ip6 = ip6 };
    }
    const ip4 = std.Io.net.Ip4Address.parse(hp.host, hp.port) catch return error.InvalidAddress;
    return .{ .ip4 = ip4 };
}

pub fn parseHexFixed(comptime N: usize, raw: []const u8) ![N]u8 {
    const s = std.mem.trim(u8, raw, " \t");
    if (s.len != N * 2) return error.InvalidHex;
    var out: [N]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, s) catch return error.InvalidHex;
    return out;
}

/// Derive a deterministic 16-byte cluster domain from `cluster.name` when `cluster.domain` is omitted.
pub fn deriveClusterDomain(cluster_name: []const u8) [16]u8 {
    var hasher = std.crypto.hash.sha2.Sha256.init(.{});
    hasher.update("burnish-cluster-domain-v1:");
    hasher.update(cluster_name);
    const digest = hasher.finalResult();
    return digest[0..16].*;
}

/// Infer a 1-based node ID from a K8s StatefulSet hostname (e.g., `burnish-0` -> `1`,
/// `burnish-2.burnish-headless.default.svc.cluster.local` -> `3`). Returns `null` if no numeric suffix.
pub fn inferNodeIdFromHostname(hostname: []const u8) ?u64 {
    const trimmed = std.mem.trim(u8, hostname, " \t\r\n");
    if (trimmed.len == 0) return null;
    const first_label = if (std.mem.indexOfScalar(u8, trimmed, '.')) |dot| trimmed[0..dot] else trimmed;
    const dash = std.mem.lastIndexOfScalar(u8, first_label, '-') orelse return null;
    const suffix = first_label[dash + 1 ..];
    if (suffix.len == 0) return null;
    for (suffix) |c| if (c < '0' or c > '9') return null;
    const ordinal = std.fmt.parseInt(u64, suffix, 10) catch return null;
    return std.math.add(u64, ordinal, 1) catch null;
}

/// Parse a seed string `"<node_id>=<host>:<port>"` (or StatefulSet `"<name>-<ord>[.domain]:<port>"`).
pub fn parseSeedString(a: A, raw: []const u8) !serve.PeerConfig {
    const s = std.mem.trim(u8, raw, " \t");
    if (s.len == 0) return error.InvalidSeed;
    var node_id: u64 = 0;
    var explicit_id = false;
    var addr_part: []const u8 = s;
    if (std.mem.indexOfScalar(u8, s, '=')) |eq| {
        explicit_id = true;
        node_id = parseUnsignedWithUnderscores(u64, s[0..eq]) catch return error.InvalidSeed;
        if (node_id == 0) return error.InvalidSeed;
        addr_part = std.mem.trim(u8, s[eq + 1 ..], " \t");
    }
    const hp = parseHostPort(addr_part) catch return error.InvalidSeed;
    if (hp.port == 0) return error.InvalidSeed;
    if (!explicit_id) {
        if (hp.is_ipv6_literal) return error.InvalidSeed;
        node_id = inferNodeIdFromHostname(hp.host) orelse return error.InvalidSeed;
    }
    if (hp.is_ipv6_literal) {
        const ip6 = std.Io.net.Ip6Address.parse(hp.host, hp.port) catch return error.InvalidSeed;
        return .{ .node_id = node_id, .address = .{ .ip6 = ip6 } };
    }
    if (std.Io.net.Ip4Address.parse(hp.host, hp.port)) |ip4| {
        return .{ .node_id = node_id, .address = .{ .ip4 = ip4 } };
    } else |_| {
        return .{ .node_id = node_id, .host = try a.dupe(u8, hp.host), .port = hp.port };
    }
}

fn dupeNoNul(a: A, s: []const u8) ![]u8 {
    if (s.len == 0 or std.mem.indexOfScalar(u8, s, 0) != null) return error.InvalidPath;
    return a.dupe(u8, s);
}

fn dupePathZ(a: A, s: []const u8) ![:0]u8 {
    if (s.len == 0 or std.mem.indexOfScalar(u8, s, 0) != null) return error.InvalidPath;
    return a.dupeSentinel(u8, s, 0);
}

fn parseBoolStr(raw: []const u8) !bool {
    const s = std.mem.trim(u8, raw, " \t");
    if (std.ascii.eqlIgnoreCase(s, "true") or std.mem.eql(u8, s, "1")) return true;
    if (std.ascii.eqlIgnoreCase(s, "false") or std.mem.eql(u8, s, "0")) return false;
    return error.InvalidBool;
}

// ============================================================================
// Intermediate YAML Build State -> Final `serve.Config`
// ============================================================================

const TlsSpec = struct {
    cert: ?[:0]const u8 = null,
    key: ?[:0]const u8 = null,
    ca: ?[]const u8 = null,
    server_name: ?[]const u8 = null,
    certificate_bytes: ?usize = null,
};

const YamlBuildState = struct {
    cluster_name: []const u8 = "burnish",
    explicit_domain: ?[16]u8 = null,
    explicit_voters: ?[]const u64 = null,
    seeds: []const serve.PeerConfig = &.{},

    node_id_auto: bool = true,
    node_id: u64 = 1,
    data_dir: []const u8 = "./data",

    native_bind: ?std.Io.net.IpAddress = null,
    peer_bind: ?std.Io.net.IpAddress = null,
    metrics_bind: ?std.Io.net.IpAddress = null,
    http_bind: ?std.Io.net.IpAddress = null,
    http_workers: usize = 8,
    http_console_dir: ?[]const u8 = null,
    http_require_auth: bool = false,

    ingress_connections: usize = 64,
    ingress_call_budget: ?usize = null,
    ingress_frame_bytes: usize = 2 * 1024 * 1024,
    ingress_input_bytes: ?usize = null,
    ingress_response_bytes: usize = 32 * 1024 * 1024,
    ingress_handshake_ns: u64 = 10 * std.time.ns_per_s,
    ingress_drain_ns: u64 = 5 * std.time.ns_per_s,

    cpu_workers: usize = 4,
    memory_limit_bytes: ?usize = null,
    data_heap_bytes: ?usize = null,
    control_heap_bytes: ?usize = null,
    native_heap_bytes: ?usize = null,
    disk_limit_bytes: ?u64 = null,
    disk_warn_percent: u8 = disk_guard.default_warn_percent,
    disk_flood_percent: u8 = disk_guard.default_flood_percent,
    wal_segment_bytes: u64 = 64 * 1024 * 1024,
    body_part_bytes: u64 = 64 * 1024 * 1024,
    checkpoint_wal_bytes: u64 = 512 * 1024 * 1024,
    shutdown_ns: u64 = 5 * std.time.ns_per_s,

    tls: TlsSpec = .{},
    peer_tls: ?TlsSpec = null,
    credentials: []const gw_config.Credential = &.{},
    security_enabled: bool = false,
    encryption_key_file: ?[]const u8 = null,
    encryption_cipher: []const u8 = "xchacha20-poly1305",

    audit_log_path: ?[]const u8 = null,
    obs_log_path: ?[]const u8 = null,
    slow_query_ms: u64 = 0,
    slow_write_ms: u64 = 0,
    slow_query_us: u64 = 0,
    slow_write_us: u64 = 0,
    redact_sensitive: bool = true,

    plugins: []const []const u8 = &.{},
    tokenizer_plugins: []const []const u8 = &.{},
    gbdt_models: []const plugin_loader.GbdtSpec = &.{},
    host_resources: ?serve.HostResourcesConfig = null,
};

fn decodeYamlRoot(a: A, root: YamlValue, state: *YamlBuildState) !void {
    if (root == .null_val) return;
    const entries = try root.asMapping();
    for (entries) |e| {
        if (std.mem.eql(u8, e.key, "cluster")) {
            try decodeClusterSection(a, e.value, state);
        } else if (std.mem.eql(u8, e.key, "node")) {
            try decodeNodeSection(a, e.value, state);
        } else if (std.mem.eql(u8, e.key, "network")) {
            try decodeNetworkSection(a, e.value, state);
        } else if (std.mem.eql(u8, e.key, "resources")) {
            try decodeResourcesSection(e.value, state);
        } else if (std.mem.eql(u8, e.key, "security")) {
            try decodeSecuritySection(a, e.value, state);
        } else if (std.mem.eql(u8, e.key, "logging")) {
            try decodeLoggingSection(a, e.value, state);
        } else if (std.mem.eql(u8, e.key, "plugins")) {
            state.plugins = try decodeStringList(a, e.value);
        } else if (std.mem.eql(u8, e.key, "tokenizer_plugins")) {
            state.tokenizer_plugins = try decodeStringList(a, e.value);
        } else if (std.mem.eql(u8, e.key, "gbdt_models")) {
            state.gbdt_models = try decodeGbdtModels(a, e.value);
        } else if (std.mem.eql(u8, e.key, "host_resources")) {
            state.host_resources = if (e.value == .null_val) null else try decodeHostResources(a, e.value);
        } else {
            return error.UnknownField;
        }
    }
}

fn decodeClusterSection(a: A, val: YamlValue, state: *YamlBuildState) !void {
    for (try val.asMapping()) |e| {
        if (std.mem.eql(u8, e.key, "name")) {
            const name = try e.value.asString();
            if (name.len == 0) return error.InvalidConfiguration;
            state.cluster_name = try a.dupe(u8, name);
        } else if (std.mem.eql(u8, e.key, "domain")) {
            if (e.value == .null_val) {
                state.explicit_domain = null;
            } else {
                state.explicit_domain = try decodeFixedBytes(16, e.value);
            }
        } else if (std.mem.eql(u8, e.key, "voters")) {
            if (e.value == .null_val) {
                state.explicit_voters = null;
            } else {
                const seq = try e.value.asSequence();
                const out = try a.alloc(u64, seq.len);
                for (seq, out) |item, *dst| {
                    const id = try item.asUnsigned(u64);
                    if (id == 0) return error.InvalidConfiguration;
                    dst.* = id;
                }
                state.explicit_voters = out;
            }
        } else if (std.mem.eql(u8, e.key, "seeds")) {
            const seq = try e.value.asSequence();
            const out = try a.alloc(serve.PeerConfig, seq.len);
            for (seq, out) |item, *dst| {
                dst.* = try decodeSeedItem(a, item);
            }
            state.seeds = out;
        } else {
            return error.UnknownField;
        }
    }
}

fn decodeSeedItem(a: A, val: YamlValue) !serve.PeerConfig {
    return switch (val) {
        .string, .scalar => |s| parseSeedString(a, s),
        .mapping => |entries| blk: {
            var node_id: u64 = 0;
            var address_str: ?[]const u8 = null;
            var host: ?[]const u8 = null;
            var port: u16 = 0;
            var server_name: ?[]const u8 = null;
            for (entries) |e| {
                if (std.mem.eql(u8, e.key, "node_id")) {
                    node_id = try e.value.asUnsigned(u64);
                } else if (std.mem.eql(u8, e.key, "address")) {
                    address_str = try e.value.asString();
                } else if (std.mem.eql(u8, e.key, "host")) {
                    host = try e.value.asString();
                } else if (std.mem.eql(u8, e.key, "port")) {
                    port = try e.value.asUnsigned(u16);
                } else if (std.mem.eql(u8, e.key, "server_name")) {
                    server_name = if (e.value == .null_val) null else try dupeNoNul(a, try e.value.asString());
                } else {
                    return error.UnknownField;
                }
            }
            if (node_id == 0) return error.InvalidSeed;
            if (address_str) |as| {
                if (host != null or port != 0) return error.InvalidSeed;
                const hp = parseHostPort(as) catch return error.InvalidSeed;
                if (hp.port == 0) return error.InvalidSeed;
                if (hp.is_ipv6_literal) {
                    const ip6 = std.Io.net.Ip6Address.parse(hp.host, hp.port) catch return error.InvalidSeed;
                    break :blk .{ .node_id = node_id, .address = .{ .ip6 = ip6 }, .server_name = server_name };
                }
                if (std.Io.net.Ip4Address.parse(hp.host, hp.port)) |ip4| {
                    break :blk .{ .node_id = node_id, .address = .{ .ip4 = ip4 }, .server_name = server_name };
                } else |_| {
                    break :blk .{ .node_id = node_id, .host = try a.dupe(u8, hp.host), .port = hp.port, .server_name = server_name };
                }
            }
            const h = host orelse return error.InvalidSeed;
            if (port == 0) return error.InvalidSeed;
            if (std.Io.net.IpAddress.parse(h, port)) |ip| {
                break :blk .{ .node_id = node_id, .address = ip, .server_name = server_name };
            } else |_| {
                validateUnbracketedHost(h) catch return error.InvalidSeed;
                break :blk .{ .node_id = node_id, .host = try a.dupe(u8, h), .port = port, .server_name = server_name };
            }
        },
        else => error.InvalidSeed,
    };
}

fn decodeNodeSection(a: A, val: YamlValue, state: *YamlBuildState) !void {
    for (try val.asMapping()) |e| {
        if (std.mem.eql(u8, e.key, "id")) {
            switch (e.value) {
                .null_val => state.node_id_auto = true,
                .string, .scalar => |s| {
                    if (std.ascii.eqlIgnoreCase(s, "auto")) {
                        state.node_id_auto = true;
                    } else {
                        const id = parseUnsignedWithUnderscores(u64, s) catch return error.InvalidNodeId;
                        if (id == 0) return error.InvalidNodeId;
                        state.node_id_auto = false;
                        state.node_id = id;
                    }
                },
                else => return error.InvalidNodeId,
            }
        } else if (std.mem.eql(u8, e.key, "data_dir")) {
            state.data_dir = try dupeNoNul(a, try e.value.asString());
        } else {
            return error.UnknownField;
        }
    }
}

fn decodeNetworkSection(a: A, val: YamlValue, state: *YamlBuildState) !void {
    for (try val.asMapping()) |e| {
        if (std.mem.eql(u8, e.key, "native")) {
            state.native_bind = try parseBindAddress(try e.value.asString());
        } else if (std.mem.eql(u8, e.key, "peer")) {
            state.peer_bind = try parseBindAddress(try e.value.asString());
        } else if (std.mem.eql(u8, e.key, "metrics")) {
            state.metrics_bind = if (e.value == .null_val) null else try parseBindAddress(try e.value.asString());
        } else if (std.mem.eql(u8, e.key, "http")) {
            if (e.value == .null_val) {
                state.http_bind = null;
            } else {
                const s = try e.value.asString();
                state.http_bind = if (std.ascii.eqlIgnoreCase(s, "none") or std.ascii.eqlIgnoreCase(s, "off"))
                    null
                else
                    try parseBindAddress(s);
            }
        } else if (std.mem.eql(u8, e.key, "http_workers")) {
            const w = try e.value.asUnsigned(usize);
            if (w == 0) return error.InvalidConfiguration;
            state.http_workers = w;
        } else if (std.mem.eql(u8, e.key, "http_console_dir")) {
            state.http_console_dir = if (e.value == .null_val) null else try dupeNoNul(a, try e.value.asString());
        } else if (std.mem.eql(u8, e.key, "http_require_auth")) {
            state.http_require_auth = try e.value.asBool();
        } else if (std.mem.eql(u8, e.key, "ingress")) {
            var seen_handshake = false;
            var seen_drain = false;
            for (try e.value.asMapping()) |ie| {
                if (std.mem.eql(u8, ie.key, "connections")) {
                    state.ingress_connections = try ie.value.asUnsigned(usize);
                } else if (std.mem.eql(u8, ie.key, "call_budget")) {
                    state.ingress_call_budget = try ie.value.asUnsigned(usize);
                } else if (std.mem.eql(u8, ie.key, "frame_bytes")) {
                    state.ingress_frame_bytes = try ie.value.asByteSize(usize);
                } else if (std.mem.eql(u8, ie.key, "input_bytes")) {
                    state.ingress_input_bytes = try ie.value.asByteSize(usize);
                } else if (std.mem.eql(u8, ie.key, "response_bytes")) {
                    state.ingress_response_bytes = try ie.value.asByteSize(usize);
                } else if (std.mem.eql(u8, ie.key, "handshake_ms")) {
                    if (seen_handshake) return error.DuplicateField;
                    seen_handshake = true;
                    state.ingress_handshake_ns = std.math.mul(u64, try ie.value.asUnsigned(u64), std.time.ns_per_ms) catch return error.InvalidConfiguration;
                } else if (std.mem.eql(u8, ie.key, "handshake_ns")) {
                    if (seen_handshake) return error.DuplicateField;
                    seen_handshake = true;
                    state.ingress_handshake_ns = try ie.value.asUnsigned(u64);
                } else if (std.mem.eql(u8, ie.key, "drain_ms")) {
                    if (seen_drain) return error.DuplicateField;
                    seen_drain = true;
                    state.ingress_drain_ns = std.math.mul(u64, try ie.value.asUnsigned(u64), std.time.ns_per_ms) catch return error.InvalidConfiguration;
                } else if (std.mem.eql(u8, ie.key, "drain_ns")) {
                    if (seen_drain) return error.DuplicateField;
                    seen_drain = true;
                    state.ingress_drain_ns = try ie.value.asUnsigned(u64);
                } else {
                    return error.UnknownField;
                }
            }
        } else {
            return error.UnknownField;
        }
    }
}

fn decodeResourcesSection(val: YamlValue, state: *YamlBuildState) !void {
    var seen_shutdown = false;
    for (try val.asMapping()) |e| {
        if (std.mem.eql(u8, e.key, "cpu_workers")) {
            state.cpu_workers = try e.value.asUnsigned(usize);
        } else if (std.mem.eql(u8, e.key, "memory_limit")) {
            state.memory_limit_bytes = if (e.value == .null_val) null else try e.value.asByteSize(usize);
        } else if (std.mem.eql(u8, e.key, "data_heap")) {
            state.data_heap_bytes = if (e.value == .null_val) null else try e.value.asByteSize(usize);
        } else if (std.mem.eql(u8, e.key, "control_heap")) {
            state.control_heap_bytes = if (e.value == .null_val) null else try e.value.asByteSize(usize);
        } else if (std.mem.eql(u8, e.key, "native_heap")) {
            state.native_heap_bytes = if (e.value == .null_val) null else try e.value.asByteSize(usize);
        } else if (std.mem.eql(u8, e.key, "disk_limit")) {
            state.disk_limit_bytes = if (e.value == .null_val) null else try e.value.asByteSize(u64);
        } else if (std.mem.eql(u8, e.key, "disk_warn_percent")) {
            state.disk_warn_percent = try e.value.asUnsigned(u8);
        } else if (std.mem.eql(u8, e.key, "disk_flood_percent")) {
            state.disk_flood_percent = try e.value.asUnsigned(u8);
        } else if (std.mem.eql(u8, e.key, "wal_segment_size")) {
            state.wal_segment_bytes = try e.value.asByteSize(u64);
        } else if (std.mem.eql(u8, e.key, "body_part_size")) {
            state.body_part_bytes = try e.value.asByteSize(u64);
        } else if (std.mem.eql(u8, e.key, "checkpoint_wal_size")) {
            state.checkpoint_wal_bytes = try e.value.asByteSize(u64);
        } else if (std.mem.eql(u8, e.key, "shutdown_ms")) {
            if (seen_shutdown) return error.DuplicateField;
            seen_shutdown = true;
            state.shutdown_ns = std.math.mul(u64, try e.value.asUnsigned(u64), std.time.ns_per_ms) catch return error.InvalidConfiguration;
        } else if (std.mem.eql(u8, e.key, "shutdown_ns")) {
            if (seen_shutdown) return error.DuplicateField;
            seen_shutdown = true;
            state.shutdown_ns = try e.value.asUnsigned(u64);
        } else {
            return error.UnknownField;
        }
    }
}

fn decodeTlsSpec(a: A, val: YamlValue) !TlsSpec {
    var spec = TlsSpec{};
    for (try val.asMapping()) |e| {
        if (std.mem.eql(u8, e.key, "cert")) {
            spec.cert = if (e.value == .null_val) null else try dupePathZ(a, try e.value.asString());
        } else if (std.mem.eql(u8, e.key, "key")) {
            spec.key = if (e.value == .null_val) null else try dupePathZ(a, try e.value.asString());
        } else if (std.mem.eql(u8, e.key, "ca")) {
            spec.ca = if (e.value == .null_val) null else try dupeNoNul(a, try e.value.asString());
        } else if (std.mem.eql(u8, e.key, "server_name")) {
            spec.server_name = if (e.value == .null_val) null else try dupeNoNul(a, try e.value.asString());
        } else if (std.mem.eql(u8, e.key, "certificate_bytes")) {
            spec.certificate_bytes = try e.value.asByteSize(usize);
        } else {
            return error.UnknownField;
        }
    }
    return spec;
}

fn decodeSecuritySection(a: A, val: YamlValue, state: *YamlBuildState) !void {
    for (try val.asMapping()) |e| {
        if (std.mem.eql(u8, e.key, "tls")) {
            state.tls = try decodeTlsSpec(a, e.value);
        } else if (std.mem.eql(u8, e.key, "peer_tls")) {
            state.peer_tls = if (e.value == .null_val) null else try decodeTlsSpec(a, e.value);
        } else if (std.mem.eql(u8, e.key, "credentials")) {
            const seq = try e.value.asSequence();
            const out = try a.alloc(gw_config.Credential, seq.len);
            for (seq, out) |item, *dst| {
                dst.* = try decodeCredential(a, item);
            }
            state.credentials = out;
        } else if (std.mem.eql(u8, e.key, "enabled")) {
            state.security_enabled = try e.value.asBool();
        } else if (std.mem.eql(u8, e.key, "http_require_auth")) {
            state.http_require_auth = try e.value.asBool();
        } else if (std.mem.eql(u8, e.key, "encryption_key_file")) {
            state.encryption_key_file = if (e.value == .null_val) null else try dupeNoNul(a, try e.value.asString());
        } else if (std.mem.eql(u8, e.key, "encryption_cipher")) {
            state.encryption_cipher = try a.dupe(u8, try e.value.asString());
        } else {
            return error.UnknownField;
        }
    }
}

fn decodeCredential(a: A, val: YamlValue) !gw_config.Credential {
    var client: ?[]const u8 = null;
    var management: bool = false;
    var permissions: ?gw_config.Permissions = null;
    var digest: ?[32]u8 = null;
    var has_plain = false;
    var has_hash = false;
    var kinds: ?[]const []const u8 = null;

    for (try val.asMapping()) |e| {
        if (std.mem.eql(u8, e.key, "client")) {
            client = try a.dupe(u8, try e.value.asString());
        } else if (std.mem.eql(u8, e.key, "management")) {
            management = try e.value.asBool();
        } else if (std.mem.eql(u8, e.key, "permissions")) {
            if (e.value == .null_val) {
                permissions = null;
            } else {
                var p = gw_config.Permissions{};
                for (try e.value.asMapping()) |pe| {
                    if (std.mem.eql(u8, pe.key, "read")) {
                        p.read = try pe.value.asBool();
                    } else if (std.mem.eql(u8, pe.key, "write")) {
                        p.write = try pe.value.asBool();
                    } else if (std.mem.eql(u8, pe.key, "admin")) {
                        p.admin = try pe.value.asBool();
                    } else {
                        return error.UnknownField;
                    }
                }
                permissions = p;
            }
        } else if (std.mem.eql(u8, e.key, "token_sha256")) {
            has_hash = true;
            digest = try decodeFixedBytes(32, e.value);
        } else if (std.mem.eql(u8, e.key, "token")) {
            has_plain = true;
            const tok_mut = try e.value.asMutableString();
            defer std.crypto.secureZero(u8, tok_mut);
            if (tok_mut.len == 0) return error.InvalidCredentials;
            var d: [32]u8 = undefined;
            std.crypto.hash.sha2.Sha256.hash(tok_mut, &d, .{});
            digest = d;
        } else if (std.mem.eql(u8, e.key, "kinds")) {
            kinds = if (e.value == .null_val) null else try decodeStringList(a, e.value);
        } else {
            return error.UnknownField;
        }
    }
    if (has_plain and has_hash) return error.InvalidCredentials;
    const c = client orelse return error.InvalidCredentials;
    if (c.len == 0) return error.InvalidCredentials;
    const tok_hash = digest orelse return error.InvalidCredentials;
    const cred = gw_config.Credential{
        .client = c,
        .management = management,
        .permissions = permissions,
        .token_sha256 = tok_hash,
        .kinds = kinds,
    };
    _ = try cred.effectivePermissions();
    return cred;
}

fn decodeLoggingSection(a: A, val: YamlValue, state: *YamlBuildState) !void {
    for (try val.asMapping()) |e| {
        if (std.mem.eql(u8, e.key, "audit_path")) {
            state.audit_log_path = if (e.value == .null_val) null else try dupeNoNul(a, try e.value.asString());
        } else if (std.mem.eql(u8, e.key, "obs_path")) {
            state.obs_log_path = if (e.value == .null_val) null else try dupeNoNul(a, try e.value.asString());
        } else if (std.mem.eql(u8, e.key, "slow_query_ms")) {
            state.slow_query_ms = try e.value.asUnsigned(u64);
        } else if (std.mem.eql(u8, e.key, "slow_write_ms")) {
            state.slow_write_ms = try e.value.asUnsigned(u64);
        } else if (std.mem.eql(u8, e.key, "slow_query_us")) {
            state.slow_query_us = try e.value.asUnsigned(u64);
        } else if (std.mem.eql(u8, e.key, "slow_write_us")) {
            state.slow_write_us = try e.value.asUnsigned(u64);
        } else if (std.mem.eql(u8, e.key, "redact_sensitive")) {
            state.redact_sensitive = try e.value.asBool();
        } else {
            return error.UnknownField;
        }
    }
}

fn decodeGbdtModels(a: A, val: YamlValue) ![]const plugin_loader.GbdtSpec {
    const seq = try val.asSequence();
    const out = try a.alloc(plugin_loader.GbdtSpec, seq.len);
    for (seq, out) |item, *dst| {
        var name: ?[]const u8 = null;
        var version: u64 = 1;
        var path: ?[]const u8 = null;
        var prepend_scores: []const u8 = "none";
        var objective: ?[]const u8 = null;
        var feature_names: []const []const u8 = &.{};
        for (try item.asMapping()) |e| {
            if (std.mem.eql(u8, e.key, "name")) {
                name = try a.dupe(u8, try e.value.asString());
            } else if (std.mem.eql(u8, e.key, "version")) {
                version = try e.value.asUnsigned(u64);
            } else if (std.mem.eql(u8, e.key, "path")) {
                path = try a.dupe(u8, try e.value.asString());
            } else if (std.mem.eql(u8, e.key, "prepend_scores")) {
                prepend_scores = try a.dupe(u8, try e.value.asString());
            } else if (std.mem.eql(u8, e.key, "objective")) {
                objective = if (e.value == .null_val) null else try a.dupe(u8, try e.value.asString());
            } else if (std.mem.eql(u8, e.key, "feature_names")) {
                feature_names = try decodeStringList(a, e.value);
            } else {
                return error.UnknownField;
            }
        }
        dst.* = .{
            .name = name orelse return error.InvalidConfiguration,
            .version = version,
            .path = path orelse return error.InvalidConfiguration,
            .prepend_scores = prepend_scores,
            .objective = objective,
            .feature_names = feature_names,
        };
    }
    return out;
}

fn decodeHostResources(a: A, val: YamlValue) !serve.HostResourcesConfig {
    var limits_opt: ?serve.HostLimitsConfig = null;
    var processes_opt: ?[]const serve.HostProcessConfig = null;
    for (try val.asMapping()) |e| {
        if (std.mem.eql(u8, e.key, "limits")) {
            var mem: ?u64 = null;
            var disk: ?u64 = null;
            var out_mem: u64 = 0;
            var out_disk: u64 = 0;
            for (try e.value.asMapping()) |le| {
                if (std.mem.eql(u8, le.key, "memory_bytes")) {
                    mem = try le.value.asByteSize(u64);
                } else if (std.mem.eql(u8, le.key, "disk_bytes")) {
                    disk = try le.value.asByteSize(u64);
                } else if (std.mem.eql(u8, le.key, "outside_memory_bytes")) {
                    out_mem = try le.value.asByteSize(u64);
                } else if (std.mem.eql(u8, le.key, "outside_disk_bytes")) {
                    out_disk = try le.value.asByteSize(u64);
                } else {
                    return error.UnknownField;
                }
            }
            limits_opt = .{
                .memory_bytes = mem orelse return error.InvalidHostResources,
                .disk_bytes = disk orelse return error.InvalidHostResources,
                .outside_memory_bytes = out_mem,
                .outside_disk_bytes = out_disk,
            };
        } else if (std.mem.eql(u8, e.key, "processes")) {
            const seq = try e.value.asSequence();
            const out = try a.alloc(serve.HostProcessConfig, seq.len);
            for (seq, out) |item, *dst| {
                var dom: ?[16]u8 = null;
                var node_opt: ?u64 = null;
                var acc_mem: ?u64 = null;
                var disk_b: ?u64 = null;
                var heap_b: u64 = 0;
                var data_b: u64 = 0;
                var ctrl_b: u64 = 0;
                var nat_b: u64 = 0;
                var cpus: usize = 0;
                for (try item.asMapping()) |pe| {
                    if (std.mem.eql(u8, pe.key, "domain")) {
                        dom = if (pe.value == .null_val) null else try decodeFixedBytes(16, pe.value);
                    } else if (std.mem.eql(u8, pe.key, "node")) {
                        node_opt = try pe.value.asUnsigned(u64);
                    } else if (std.mem.eql(u8, pe.key, "accounted_memory_bytes")) {
                        acc_mem = try pe.value.asByteSize(u64);
                    } else if (std.mem.eql(u8, pe.key, "disk_bytes")) {
                        disk_b = try pe.value.asByteSize(u64);
                    } else if (std.mem.eql(u8, pe.key, "heap_bytes")) {
                        heap_b = try pe.value.asByteSize(u64);
                    } else if (std.mem.eql(u8, pe.key, "data_heap_bytes")) {
                        data_b = try pe.value.asByteSize(u64);
                    } else if (std.mem.eql(u8, pe.key, "control_heap_bytes")) {
                        ctrl_b = try pe.value.asByteSize(u64);
                    } else if (std.mem.eql(u8, pe.key, "native_heap_bytes")) {
                        nat_b = try pe.value.asByteSize(u64);
                    } else if (std.mem.eql(u8, pe.key, "cpu_workers")) {
                        cpus = try pe.value.asUnsigned(usize);
                    } else {
                        return error.UnknownField;
                    }
                }
                dst.* = .{
                    .domain = dom,
                    .node = node_opt orelse return error.InvalidHostResources,
                    .accounted_memory_bytes = acc_mem orelse return error.InvalidHostResources,
                    .disk_bytes = disk_b orelse return error.InvalidHostResources,
                    .heap_bytes = heap_b,
                    .data_heap_bytes = data_b,
                    .control_heap_bytes = ctrl_b,
                    .native_heap_bytes = nat_b,
                    .cpu_workers = cpus,
                };
            }
            processes_opt = out;
        } else {
            return error.UnknownField;
        }
    }
    return .{
        .limits = limits_opt orelse return error.InvalidHostResources,
        .processes = processes_opt orelse return error.InvalidHostResources,
    };
}

fn decodeStringList(a: A, val: YamlValue) ![]const []const u8 {
    const seq = try val.asSequence();
    const out = try a.alloc([]const u8, seq.len);
    for (seq, out) |item, *dst| {
        dst.* = try a.dupe(u8, try item.asString());
    }
    return out;
}

fn decodeFixedBytes(comptime N: usize, val: YamlValue) ![N]u8 {
    return switch (val) {
        .string, .scalar => |s| parseHexFixed(N, s),
        .sequence => |seq| blk: {
            if (seq.len != N) return error.InvalidByteArrayLength;
            var out: [N]u8 = undefined;
            for (seq, &out) |item, *dst| {
                dst.* = try item.asUnsigned(u8);
            }
            break :blk out;
        },
        else => error.InvalidYamlType,
    };
}

// ============================================================================
// Environment Variable Overrides (`BURNISH_*`)
// ============================================================================

fn envNonEmpty(env: EnvLookup, name: [:0]const u8) ?[]const u8 {
    const v = env.lookup(name) orelse return null;
    const t = std.mem.trim(u8, v, " \t\r\n");
    return if (t.len == 0) null else t;
}

fn parseCsvSeeds(a: A, csv: []const u8) ![]const serve.PeerConfig {
    var list: std.ArrayList(serve.PeerConfig) = .empty;
    var it = std.mem.splitScalar(u8, csv, ',');
    while (it.next()) |part| {
        const trimmed = std.mem.trim(u8, part, " \t");
        if (trimmed.len == 0) continue;
        try list.append(a, try parseSeedString(a, trimmed));
    }
    return list.toOwnedSlice(a);
}

fn parseCsvVoters(a: A, csv: []const u8) ![]const u64 {
    var list: std.ArrayList(u64) = .empty;
    var it = std.mem.splitScalar(u8, csv, ',');
    while (it.next()) |part| {
        const trimmed = std.mem.trim(u8, part, " \t");
        if (trimmed.len == 0) continue;
        const id = try parseUnsignedWithUnderscores(u64, trimmed);
        if (id == 0) return error.InvalidConfiguration;
        try list.append(a, id);
    }
    return list.toOwnedSlice(a);
}

const NodeIdOverride = union(enum) {
    auto,
    fixed: u64,
};

const OptionalBindOverride = union(enum) {
    disable,
    bind: std.Io.net.IpAddress,
};

const OptionalPathOverride = union(enum) {
    disable,
    path: []const u8,
};

/// Single canonical `BURNISH_*` environment override table shared identically by YAML
/// (`applyEnvOverridesToState`) and JSON (`applyEnvOverridesToConfig`) loaders (`ZS-376`).
const EnvOverrides = struct {
    cluster_name: ?[]const u8 = null,
    cluster_domain: ?[16]u8 = null,
    cluster_seeds: ?[]const serve.PeerConfig = null,
    cluster_voters: ?[]const u64 = null,
    node_id: ?NodeIdOverride = null,
    data_dir: ?[]const u8 = null,

    native_bind: ?std.Io.net.IpAddress = null,
    peer_bind: ?std.Io.net.IpAddress = null,
    metrics_bind: ?OptionalBindOverride = null,
    http_bind: ?OptionalBindOverride = null,
    http_workers: ?usize = null,
    http_console_dir: ?OptionalPathOverride = null,
    http_require_auth: ?bool = null,

    cpu_workers: ?usize = null,
    memory_limit_bytes: ?usize = null,
    data_heap_bytes: ?usize = null,
    control_heap_bytes: ?usize = null,
    native_heap_bytes: ?usize = null,
    disk_limit_bytes: ?u64 = null,
    disk_warn_percent: ?u8 = null,
    disk_flood_percent: ?u8 = null,

    tls_cert: ?[:0]const u8 = null,
    tls_key: ?[:0]const u8 = null,
    tls_ca: ?[]const u8 = null,
    tls_server_name: ?[]const u8 = null,
    peer_tls_cert: ?[:0]const u8 = null,
    peer_tls_key: ?[:0]const u8 = null,
    peer_tls_ca: ?[]const u8 = null,
    peer_tls_server_name: ?[]const u8 = null,

    security_enabled: ?bool = null,
    encryption_key_file: ?[]const u8 = null,
    encryption_cipher: ?[]const u8 = null,

    audit_log_path: ?[]const u8 = null,
    obs_log_path: ?[]const u8 = null,
    slow_query_ms: ?u64 = null,
    slow_write_ms: ?u64 = null,
    slow_query_us: ?u64 = null,
    slow_write_us: ?u64 = null,
    redact_sensitive: ?bool = null,
    tokenizer_plugins: ?[]const []const u8 = null,
};

fn parseCsvPaths(a: A, raw: []const u8) ![]const []const u8 {
    if (std.ascii.eqlIgnoreCase(raw, "none") or std.ascii.eqlIgnoreCase(raw, "off")) return &.{};
    var out: std.ArrayList([]const u8) = .empty;
    var it = std.mem.splitScalar(u8, raw, ',');
    while (it.next()) |part| {
        const trimmed = std.mem.trim(u8, part, " \t\r\n");
        if (trimmed.len == 0) continue;
        try out.append(a, try dupeNoNul(a, trimmed));
    }
    return out.toOwnedSlice(a);
}

fn parseOptionalBindEnv(v: []const u8) !OptionalBindOverride {
    if (std.ascii.eqlIgnoreCase(v, "none") or std.ascii.eqlIgnoreCase(v, "off")) return .disable;
    return .{ .bind = try parseBindAddress(v) };
}

fn parseEnvOverrides(a: A, env: EnvLookup) !EnvOverrides {
    var ov = EnvOverrides{};
    if (envNonEmpty(env, "BURNISH_CLUSTER_NAME")) |v| ov.cluster_name = try a.dupe(u8, v);
    if (envNonEmpty(env, "BURNISH_CLUSTER_DOMAIN")) |v| ov.cluster_domain = try parseHexFixed(16, v);
    if (envNonEmpty(env, "BURNISH_CLUSTER_SEEDS")) |v| ov.cluster_seeds = try parseCsvSeeds(a, v);
    if (envNonEmpty(env, "BURNISH_CLUSTER_VOTERS")) |v| ov.cluster_voters = try parseCsvVoters(a, v);

    if (envNonEmpty(env, "BURNISH_NODE_ID")) |v| {
        if (std.ascii.eqlIgnoreCase(v, "auto")) {
            ov.node_id = .auto;
        } else {
            const id = parseUnsignedWithUnderscores(u64, v) catch return error.InvalidNodeId;
            if (id == 0) return error.InvalidNodeId;
            ov.node_id = .{ .fixed = id };
        }
    }
    if (envNonEmpty(env, "BURNISH_DATA_DIR")) |v| ov.data_dir = try dupeNoNul(a, v);

    if (envNonEmpty(env, "BURNISH_NETWORK_NATIVE")) |v| ov.native_bind = try parseBindAddress(v);
    if (envNonEmpty(env, "BURNISH_NETWORK_PEER")) |v| ov.peer_bind = try parseBindAddress(v);
    if (envNonEmpty(env, "BURNISH_NETWORK_METRICS")) |v| ov.metrics_bind = try parseOptionalBindEnv(v);
    if (envNonEmpty(env, "BURNISH_NETWORK_HTTP")) |v| ov.http_bind = try parseOptionalBindEnv(v);
    if (envNonEmpty(env, "BURNISH_HTTP_WORKERS")) |v| {
        const w = try parseUnsignedWithUnderscores(usize, v);
        if (w == 0) return error.InvalidConfiguration;
        ov.http_workers = w;
    }
    if (envNonEmpty(env, "BURNISH_CONSOLE_DIR")) |v| {
        ov.http_console_dir = if (std.ascii.eqlIgnoreCase(v, "none") or std.ascii.eqlIgnoreCase(v, "off"))
            .disable
        else
            .{ .path = try dupeNoNul(a, v) };
    }
    if (envNonEmpty(env, "BURNISH_HTTP_REQUIRE_AUTH")) |v| ov.http_require_auth = try parseBoolStr(v);

    if (envNonEmpty(env, "BURNISH_CPU_WORKERS")) |v| ov.cpu_workers = try parseUnsignedWithUnderscores(usize, v);
    if (envNonEmpty(env, "BURNISH_MEMORY_LIMIT")) |v| ov.memory_limit_bytes = try parseByteSize(usize, v);
    if (envNonEmpty(env, "BURNISH_DATA_HEAP")) |v| ov.data_heap_bytes = try parseByteSize(usize, v);
    if (envNonEmpty(env, "BURNISH_CONTROL_HEAP")) |v| ov.control_heap_bytes = try parseByteSize(usize, v);
    if (envNonEmpty(env, "BURNISH_NATIVE_HEAP")) |v| ov.native_heap_bytes = try parseByteSize(usize, v);
    if (envNonEmpty(env, "BURNISH_DISK_LIMIT")) |v| ov.disk_limit_bytes = try parseByteSize(u64, v);
    if (envNonEmpty(env, "BURNISH_DISK_WARN_PERCENT")) |v| ov.disk_warn_percent = try parseUnsignedWithUnderscores(u8, v);
    if (envNonEmpty(env, "BURNISH_DISK_FLOOD_PERCENT")) |v| ov.disk_flood_percent = try parseUnsignedWithUnderscores(u8, v);

    if (envNonEmpty(env, "BURNISH_TLS_CERT")) |v| ov.tls_cert = try dupePathZ(a, v);
    if (envNonEmpty(env, "BURNISH_TLS_KEY")) |v| ov.tls_key = try dupePathZ(a, v);
    if (envNonEmpty(env, "BURNISH_TLS_CA")) |v| ov.tls_ca = try dupeNoNul(a, v);
    if (envNonEmpty(env, "BURNISH_TLS_SERVER_NAME")) |v| ov.tls_server_name = try dupeNoNul(a, v);
    if (envNonEmpty(env, "BURNISH_PEER_TLS_CERT")) |v| ov.peer_tls_cert = try dupePathZ(a, v);
    if (envNonEmpty(env, "BURNISH_PEER_TLS_KEY")) |v| ov.peer_tls_key = try dupePathZ(a, v);
    if (envNonEmpty(env, "BURNISH_PEER_TLS_CA")) |v| ov.peer_tls_ca = try dupeNoNul(a, v);
    if (envNonEmpty(env, "BURNISH_PEER_TLS_SERVER_NAME")) |v| ov.peer_tls_server_name = try dupeNoNul(a, v);

    if (envNonEmpty(env, "BURNISH_SECURITY_ENABLED")) |v| ov.security_enabled = try parseBoolStr(v);
    if (envNonEmpty(env, "BURNISH_ENCRYPTION_KEY_FILE")) |v| ov.encryption_key_file = try dupeNoNul(a, v);
    if (envNonEmpty(env, "BURNISH_ENCRYPTION_CIPHER")) |v| ov.encryption_cipher = try a.dupe(u8, v);

    if (envNonEmpty(env, "BURNISH_AUDIT_LOG_PATH")) |v| ov.audit_log_path = try dupeNoNul(a, v);
    if (envNonEmpty(env, "BURNISH_OBS_LOG_PATH")) |v| ov.obs_log_path = try dupeNoNul(a, v);
    if (envNonEmpty(env, "BURNISH_SLOW_QUERY_MS")) |v| ov.slow_query_ms = try parseUnsignedWithUnderscores(u64, v);
    if (envNonEmpty(env, "BURNISH_SLOW_WRITE_MS")) |v| ov.slow_write_ms = try parseUnsignedWithUnderscores(u64, v);
    if (envNonEmpty(env, "BURNISH_SLOW_QUERY_US")) |v| ov.slow_query_us = try parseUnsignedWithUnderscores(u64, v);
    if (envNonEmpty(env, "BURNISH_SLOW_WRITE_US")) |v| ov.slow_write_us = try parseUnsignedWithUnderscores(u64, v);
    if (envNonEmpty(env, "BURNISH_REDACT_SENSITIVE")) |v| ov.redact_sensitive = try parseBoolStr(v);
    if (envNonEmpty(env, "BURNISH_TOKENIZER_PLUGINS")) |v| ov.tokenizer_plugins = try parseCsvPaths(a, v);
    return ov;
}

fn applyEnvOverridesToState(a: A, state: *YamlBuildState, env: EnvLookup) !void {
    const ov = try parseEnvOverrides(a, env);
    if (ov.cluster_name) |v| state.cluster_name = v;
    if (ov.cluster_domain) |v| state.explicit_domain = v;
    if (ov.cluster_seeds) |v| state.seeds = v;
    if (ov.cluster_voters) |v| state.explicit_voters = v;
    if (ov.node_id) |nid| switch (nid) {
        .auto => state.node_id_auto = true,
        .fixed => |id| {
            state.node_id_auto = false;
            state.node_id = id;
        },
    };
    if (ov.data_dir) |v| state.data_dir = v;

    if (ov.native_bind) |v| state.native_bind = v;
    if (ov.peer_bind) |v| state.peer_bind = v;
    if (ov.metrics_bind) |v| state.metrics_bind = switch (v) {
        .disable => null,
        .bind => |addr| addr,
    };
    if (ov.http_bind) |v| state.http_bind = switch (v) {
        .disable => null,
        .bind => |addr| addr,
    };
    if (ov.http_workers) |v| state.http_workers = v;
    if (ov.http_console_dir) |v| state.http_console_dir = switch (v) {
        .disable => null,
        .path => |p| p,
    };
    if (ov.http_require_auth) |v| state.http_require_auth = v;

    if (ov.cpu_workers) |v| state.cpu_workers = v;
    if (ov.memory_limit_bytes) |v| {
        state.memory_limit_bytes = v;
        // Env `BURNISH_MEMORY_LIMIT` supersedes file-level per-pool overrides unless
        // an explicit `BURNISH_*_HEAP` env var is also provided (`ZS-376`).
        state.data_heap_bytes = null;
        state.control_heap_bytes = null;
        state.native_heap_bytes = null;
    }
    if (ov.data_heap_bytes) |v| state.data_heap_bytes = v;
    if (ov.control_heap_bytes) |v| state.control_heap_bytes = v;
    if (ov.native_heap_bytes) |v| state.native_heap_bytes = v;
    if (ov.disk_limit_bytes) |v| state.disk_limit_bytes = v;
    if (ov.disk_warn_percent) |v| state.disk_warn_percent = v;
    if (ov.disk_flood_percent) |v| state.disk_flood_percent = v;

    if (ov.tls_cert) |v| state.tls.cert = v;
    if (ov.tls_key) |v| state.tls.key = v;
    if (ov.tls_ca) |v| state.tls.ca = v;
    if (ov.tls_server_name) |v| state.tls.server_name = v;

    if (ov.peer_tls_cert != null or ov.peer_tls_key != null or ov.peer_tls_ca != null or ov.peer_tls_server_name != null) {
        var pt = state.peer_tls orelse TlsSpec{};
        if (ov.peer_tls_cert) |v| pt.cert = v;
        if (ov.peer_tls_key) |v| pt.key = v;
        if (ov.peer_tls_ca) |v| pt.ca = v;
        if (ov.peer_tls_server_name) |v| pt.server_name = v;
        state.peer_tls = pt;
    }

    if (ov.security_enabled) |v| state.security_enabled = v;
    if (ov.encryption_key_file) |v| state.encryption_key_file = v;
    if (ov.encryption_cipher) |v| state.encryption_cipher = v;

    if (ov.audit_log_path) |v| state.audit_log_path = v;
    if (ov.obs_log_path) |v| state.obs_log_path = v;
    if (ov.slow_query_ms) |v| state.slow_query_ms = v;
    if (ov.slow_write_ms) |v| state.slow_write_ms = v;
    if (ov.slow_query_us) |v| state.slow_query_us = v;
    if (ov.slow_write_us) |v| state.slow_write_us = v;
    if (ov.redact_sensitive) |v| state.redact_sensitive = v;
    if (ov.tokenizer_plugins) |v| state.tokenizer_plugins = v;
}

fn validateAndFilterSeeds(a: A, seeds: []const serve.PeerConfig, self_node_id: u64) ![]serve.PeerConfig {
    for (seeds, 0..) |s, idx| {
        if (s.node_id == 0) return error.InvalidSeed;
        for (seeds[0..idx]) |prev| {
            if (prev.node_id == s.node_id) return error.DuplicatePeer;
        }
        try (peer_rpc.PeerEndpoint{
            .node_id = s.node_id,
            .address = s.address,
            .host = s.host,
            .port = s.port,
            .server_name = s.server_name,
        }).validate();
    }
    var peer_list: std.ArrayList(serve.PeerConfig) = .empty;
    for (seeds) |s| {
        if (s.node_id == self_node_id) continue;
        try peer_list.append(a, s);
    }
    return peer_list.toOwnedSlice(a);
}

fn validateVoters(voters: []const u64) !void {
    if (voters.len == 0) return error.InvalidConfiguration;
    for (voters, 0..) |v, i| {
        if (v == 0) return error.InvalidConfiguration;
        for (voters[0..i]) |prev| if (prev == v) return error.DuplicateVoter;
    }
}

fn deriveVotersFromSeeds(a: A, seeds: []const serve.PeerConfig, self_node_id: u64) ![]u64 {
    var vlist: std.ArrayList(u64) = .empty;
    try vlist.append(a, self_node_id);
    for (seeds) |s| {
        if (std.mem.indexOfScalar(u64, vlist.items, s.node_id) == null) {
            try vlist.append(a, s.node_id);
        }
    }
    std.mem.sort(u64, vlist.items, {}, std.sort.asc(u64));
    return vlist.toOwnedSlice(a);
}

fn applyEnvOverridesToConfig(a: A, cfg: *serve.Config, env: EnvLookup) !void {
    const ov = try parseEnvOverrides(a, env);
    const default_domain = (serve.IdentityConfig{}).domain;
    if (ov.cluster_domain) |dom| {
        cfg.journal.identity.domain = dom;
    } else if (ov.cluster_name) |v| {
        // Only derive domain from `BURNISH_CLUSTER_NAME` when JSON did not pin an explicit
        // non-default `journal.identity.domain` (matching YAML `cluster.domain` precedence).
        if (std.mem.eql(u8, &cfg.journal.identity.domain, &default_domain)) {
            cfg.journal.identity.domain = deriveClusterDomain(v);
        }
    }
    if (ov.node_id) |nid| switch (nid) {
        .auto => {
            cfg.journal.identity.node = if (envNonEmpty(env, "HOSTNAME")) |hn|
                (inferNodeIdFromHostname(hn) orelse 1)
            else
                1;
        },
        .fixed => |id| cfg.journal.identity.node = id,
    };
    if (ov.cluster_seeds) |seeds| {
        cfg.peers = try validateAndFilterSeeds(a, seeds, cfg.journal.identity.node);
    }
    if (ov.cluster_voters) |voters| {
        try validateVoters(voters);
        cfg.journal.voters = voters;
    } else if (ov.cluster_seeds) |seeds| {
        if (seeds.len != 0 and cfg.journal.voters == null) {
            cfg.journal.voters = try deriveVotersFromSeeds(a, seeds, cfg.journal.identity.node);
        }
    }

    if (ov.data_dir) |v| cfg.directory = v;
    if (ov.native_bind) |v| cfg.ingress.listen = v;
    if (ov.peer_bind) |v| cfg.peer_listen = v;
    if (ov.metrics_bind) |v| cfg.metrics_bind = switch (v) {
        .disable => null,
        .bind => |addr| addr,
    };
    if (ov.http_bind) |v| cfg.http_listen = switch (v) {
        .disable => null,
        .bind => |addr| addr,
    };
    if (ov.http_workers) |v| cfg.http_workers = v;
    if (ov.http_console_dir) |v| cfg.http_console_dir = switch (v) {
        .disable => null,
        .path => |p| p,
    };
    if (ov.http_require_auth) |v| cfg.http_require_auth = v;

    if (ov.cpu_workers) |v| cfg.cpu_workers = v;
    if (ov.memory_limit_bytes) |ml| {
        const split = try splitMemoryPools(ml);
        cfg.data_heap_bytes = split.data;
        cfg.control_heap_bytes = split.control;
        cfg.native_heap_bytes = split.native;
    }
    if (ov.data_heap_bytes) |v| cfg.data_heap_bytes = v;
    if (ov.control_heap_bytes) |v| cfg.control_heap_bytes = v;
    if (ov.native_heap_bytes) |v| cfg.native_heap_bytes = v;
    if (ov.memory_limit_bytes != null or ov.control_heap_bytes != null) {
        // Keep `ingress.input_bytes` consistent with scaled `control_heap_bytes` (matching YAML `finalizeState`).
        const scaled_cap = @max(cfg.control_heap_bytes / 4, 64 * 1024);
        if (cfg.ingress.input_bytes > scaled_cap) cfg.ingress.input_bytes = scaled_cap;
    }
    if (ov.disk_limit_bytes) |v| cfg.disk_limit_bytes = v;
    if (ov.disk_warn_percent) |v| cfg.disk_warn_percent = v;
    if (ov.disk_flood_percent) |v| cfg.disk_flood_percent = v;

    if (ov.tls_cert) |v| cfg.ingress.certificate = v;
    if (ov.tls_key) |v| cfg.ingress.private_key = v;
    if (ov.tls_ca != null or ov.tls_server_name != null or ov.peer_tls_cert != null or ov.peer_tls_key != null or ov.peer_tls_ca != null or ov.peer_tls_server_name != null) {
        const base = cfg.peer_tls;
        const pcert: []const u8 = ov.peer_tls_cert orelse (if (base) |b| b.certificate else cfg.ingress.certificate);
        const pkey: []const u8 = ov.peer_tls_key orelse (if (base) |b| b.private_key else cfg.ingress.private_key);
        const pca: []const u8 = ov.peer_tls_ca orelse ov.tls_ca orelse (if (base) |b| b.ca_certificate else return error.MissingPeerTlsCa);
        cfg.peer_tls = .{
            .certificate = pcert,
            .private_key = pkey,
            .ca_certificate = pca,
            .server_name = ov.peer_tls_server_name orelse ov.tls_server_name orelse (if (base) |b| b.server_name else null),
            .certificate_bytes = if (base) |b| b.certificate_bytes else cfg.ingress.certificate_bytes,
        };
    }

    if (ov.security_enabled) |v| cfg.security_enabled = v;
    if (ov.encryption_key_file) |v| cfg.encryption_key_file = v;
    if (ov.encryption_cipher) |v| cfg.encryption_cipher = v;
    if (ov.audit_log_path) |v| cfg.audit_log_path = v;
    if (ov.obs_log_path) |v| cfg.obs_log_path = v;
    if (ov.slow_query_ms) |v| cfg.slow_query_ms = v;
    if (ov.slow_write_ms) |v| cfg.slow_write_ms = v;
    if (ov.slow_query_us) |v| cfg.slow_query_us = v;
    if (ov.slow_write_us) |v| cfg.slow_write_us = v;
    if (ov.redact_sensitive) |v| cfg.slow_log_redact_sensitive = v;
    if (ov.tokenizer_plugins) |v| cfg.tokenizer_plugins = v;
}

pub const MemoryPools = struct {
    data: usize,
    control: usize,
    native: usize,
};

/// Auto-partition `memory_limit` into `data` (25%) / `control` (15%) / `native` (60%) heap pools.
/// Requires `memory_limit >= 48 MiB` so every pool remains functional under admission checks.
pub fn splitMemoryPools(memory_limit: usize) !MemoryPools {
    const min_total: usize = 48 * 1024 * 1024;
    if (memory_limit < min_total) return error.InvalidConfiguration;
    const min_pool: usize = 16 * 1024 * 1024;
    const control = @max((memory_limit / 100) * 15, min_pool);
    const data = @max((memory_limit / 100) * 25, min_pool);
    if (control + data + min_pool > memory_limit) {
        const third = memory_limit / 3;
        return .{ .data = third, .control = third, .native = memory_limit - 2 * third };
    }
    return .{
        .data = data,
        .control = control,
        .native = memory_limit - data - control,
    };
}

fn finalizeState(a: A, state: *const YamlBuildState, env: EnvLookup) !serve.Config {
    // 1. Resolve node ID (`auto` -> StatefulSet HOSTNAME ordinal + 1, fallback 1).
    const node_id: u64 = if (state.node_id_auto) blk_id: {
        if (envNonEmpty(env, "HOSTNAME")) |hn| {
            if (inferNodeIdFromHostname(hn)) |inferred| break :blk_id inferred;
        }
        break :blk_id 1;
    } else state.node_id;
    if (node_id == 0) return error.InvalidNodeId;

    // 2. Resolve cluster domain (explicit `cluster.domain` or deterministic from `cluster.name`).
    const domain = state.explicit_domain orelse deriveClusterDomain(state.cluster_name);

    // 3. Validate EVERY seed (including self!) before filtering out self from `peers`,
    //    and derive `voters` if unspecified.
    const peers = try validateAndFilterSeeds(a, state.seeds, node_id);

    const voters: ?[]const u64 = if (state.explicit_voters) |ev| blk_ev: {
        try validateVoters(ev);
        break :blk_ev ev;
    } else if (state.seeds.len != 0)
        try deriveVotersFromSeeds(a, state.seeds, node_id)
    else
        null;

    // 4. Resolve 3 memory pools from `memory_limit` and/or explicit overrides.
    var data_heap: usize = 512 * 1024 * 1024;
    var control_heap: usize = 128 * 1024 * 1024;
    var native_heap: usize = 512 * 1024 * 1024;
    if (state.memory_limit_bytes) |ml| {
        const pools = try splitMemoryPools(ml);
        data_heap = pools.data;
        control_heap = pools.control;
        native_heap = pools.native;
    }
    if (state.data_heap_bytes) |v| data_heap = v;
    if (state.control_heap_bytes) |v| control_heap = v;
    if (state.native_heap_bytes) |v| native_heap = v;

    // 5. Resolve TLS (ingress required; peer_tls optional or auto-derived when `security.tls.ca` is set).
    const cert = state.tls.cert orelse return error.MissingTlsConfig;
    const key = state.tls.key orelse return error.MissingTlsConfig;
    if (cert.len == 0 or key.len == 0) return error.MissingTlsConfig;
    const cert_bytes = state.tls.certificate_bytes orelse (64 * 1024);

    const peer_tls: ?peer_rpc.TlsConfig = if (state.peer_tls) |pt| blk_pt: {
        const pcert = pt.cert orelse cert;
        const pkey = pt.key orelse key;
        const pca = pt.ca orelse state.tls.ca orelse return error.MissingPeerTlsCa;
        if (pcert.len == 0 or pkey.len == 0 or pca.len == 0) return error.MissingPeerTlsCa;
        break :blk_pt .{
            .certificate = pcert,
            .private_key = pkey,
            .ca_certificate = pca,
            .server_name = pt.server_name orelse state.tls.server_name,
            .certificate_bytes = pt.certificate_bytes orelse cert_bytes,
        };
    } else if (state.tls.ca) |ca| blk_ca: {
        if (ca.len == 0) return error.MissingPeerTlsCa;
        break :blk_ca .{
            .certificate = cert,
            .private_key = key,
            .ca_certificate = ca,
            .server_name = state.tls.server_name,
            .certificate_bytes = cert_bytes,
        };
    } else null;

    // 6. Resolve ingress defaults (cap default `input_bytes` cleanly on tiny memory limits
    //    so `control_heap_bytes / 2 >= input_bytes + 4096` always holds by default).
    const native_bind = state.native_bind orelse try std.Io.net.IpAddress.parse("127.0.0.1", 9000);
    const default_input_cap = @min(@as(usize, 16 * 1024 * 1024), @max(control_heap / 4, 64 * 1024));
    const input_bytes = state.ingress_input_bytes orelse default_input_cap;
    const default_budget = @max(std.math.mul(usize, state.ingress_connections, 4) catch return error.InvalidConfiguration, 256);
    const call_budget = state.ingress_call_budget orelse default_budget;

    const ingress = ingress_mod.Plan{
        .listen = native_bind,
        .connections = state.ingress_connections,
        .call_budget = call_budget,
        .frame_bytes = state.ingress_frame_bytes,
        .input_bytes = input_bytes,
        .response_bytes = state.ingress_response_bytes,
        .handshake_ns = state.ingress_handshake_ns,
        .drain_ns = state.ingress_drain_ns,
        .certificate = cert,
        .private_key = key,
        .certificate_bytes = cert_bytes,
    };
    _ = try ingress.session();

    return .{
        .directory = state.data_dir,
        .journal = .{
            .identity = .{ .domain = domain, .node = node_id },
            .voters = voters,
            .wal_segment_bytes = state.wal_segment_bytes,
        },
        .peer_listen = state.peer_bind,
        .peers = peers,
        .peer_tls = peer_tls,
        .sources = &.{},
        .credentials = state.credentials,
        .ingress = ingress,
        .shutdown_ns = state.shutdown_ns,
        .cpu_workers = state.cpu_workers,
        .data_heap_bytes = data_heap,
        .control_heap_bytes = control_heap,
        .native_heap_bytes = native_heap,
        .body_part_bytes = state.body_part_bytes,
        .checkpoint_wal_bytes = state.checkpoint_wal_bytes,
        .disk_limit_bytes = state.disk_limit_bytes,
        .disk_warn_percent = state.disk_warn_percent,
        .disk_flood_percent = state.disk_flood_percent,
        .host_resources = state.host_resources,
        .metrics_bind = state.metrics_bind,
        .http_listen = state.http_bind,
        .http_workers = state.http_workers,
        .http_require_auth = state.http_require_auth,
        .http_console_dir = state.http_console_dir,
        .plugins = state.plugins,
        .tokenizer_plugins = state.tokenizer_plugins,
        .gbdt_models = state.gbdt_models,
        .audit_log_path = state.audit_log_path,
        .obs_log_path = state.obs_log_path,
        .slow_query_ms = state.slow_query_ms,
        .slow_write_ms = state.slow_write_ms,
        .slow_query_us = state.slow_query_us,
        .slow_write_us = state.slow_write_us,
        .slow_log_redact_sensitive = state.redact_sensitive,
        .encryption_key_file = state.encryption_key_file,
        .encryption_cipher = state.encryption_cipher,
        .security_enabled = state.security_enabled,
    };
}

// ============================================================================
// Unit Tests (`ZS-328`)
// ============================================================================

const MapEnv = struct {
    entries: []const [2][]const u8,

    fn lookup(self: *const MapEnv) EnvLookup {
        return .{ .context = @constCast(self), .get = getFn };
    }

    fn getFn(ctx: *anyopaque, name: [:0]const u8) ?[]const u8 {
        const self: *const MapEnv = @ptrCast(@alignCast(ctx));
        for (self.entries) |kv| {
            if (std.mem.eql(u8, kv[0], name)) return kv[1];
        }
        return null;
    }
};

test "ZS-328 minimal 15-line burnish.yaml parses cleanly with empty sources and derived domain/pools" {
    const a = std.testing.allocator;
    const yaml =
        \\# Minimal single-node burnish.yaml (no sources, no shard hash ranges)
        \\cluster:
        \\  name: prod-search
        \\node:
        \\  id: 1
        \\  data_dir: /var/lib/burnish
        \\network:
        \\  native: "0.0.0.0:9000"
        \\  peer: "0.0.0.0:9101"
        \\  metrics: "0.0.0.0:9100"
        \\resources:
        \\  cpu_workers: 4
        \\  memory_limit: 2Gi
        \\  disk_limit: 20Gi
        \\security:
        \\  tls:
        \\    cert: /etc/burnish/tls/node.crt
        \\    key: /etc/burnish/tls/node.key
        \\    ca: /etc/burnish/tls/ca.crt
    ;
    var loaded = try loadFromSlice(a, "burnish.yaml", yaml, EnvLookup.empty());
    defer loaded.deinit();
    const cfg = loaded.value;

    _ = try serve.validateConfig(cfg);
    try std.testing.expectEqualStrings("/var/lib/burnish", cfg.directory);
    try std.testing.expectEqual(@as(u64, 1), cfg.journal.identity.node);
    try std.testing.expectEqualSlices(u8, &deriveClusterDomain("prod-search"), &cfg.journal.identity.domain);
    try std.testing.expectEqual(@as(usize, 0), cfg.sources.len);
    try std.testing.expectEqual(@as(usize, 0), cfg.credentials.len);
    try std.testing.expectEqual(@as(u16, 9000), cfg.ingress.listen.getPort());
    try std.testing.expectEqual(@as(u16, 9101), cfg.peer_listen.?.getPort());
    try std.testing.expectEqual(@as(u16, 9100), cfg.metrics_bind.?.getPort());
    try std.testing.expectEqual(@as(usize, 4), cfg.cpu_workers);
    try std.testing.expectEqual(@as(u64, 20 * 1024 * 1024 * 1024), cfg.disk_limit_bytes.?);
    try std.testing.expectEqual(@as(usize, 2 * 1024 * 1024 * 1024), cfg.data_heap_bytes + cfg.control_heap_bytes + cfg.native_heap_bytes);
    try std.testing.expectEqualStrings("/etc/burnish/tls/node.crt", cfg.ingress.certificate);
    try std.testing.expectEqualStrings("/etc/burnish/tls/node.key", cfg.ingress.private_key);
    // `security.tls.ca` auto-populates peer mTLS!
    try std.testing.expect(cfg.peer_tls != null);
    try std.testing.expectEqualStrings("/etc/burnish/tls/ca.crt", cfg.peer_tls.?.ca_certificate);
}

test "ZS-328 multi-node seeds, StatefulSet auto node.id, compact credentials, and BURNISH_* env overrides" {
    const a = std.testing.allocator;
    const yaml =
        \\cluster:
        \\  name: k8s-cluster
        \\  seeds:
        \\    - "burnish-0.burnish-headless:9101"
        \\    - "burnish-1.burnish-headless:9101"
        \\    - "burnish-2.burnish-headless:9101"
        \\node:
        \\  id: auto
        \\  data_dir: /data
        \\network:
        \\  native: "[::]:9000"
        \\  peer: "[::]:9101"
        \\resources:
        \\  memory_limit: 512Mi
        \\security:
        \\  tls:
        \\    cert: /tls/node.crt
        \\    key: /tls/node.key
        \\    ca: /tls/ca.crt
        \\  credentials:
        \\    - client: admin
        \\      token: "break-glass-secret"
        \\      permissions:
        \\        read: true
        \\        write: true
        \\        admin: true
        \\    - client: reader
        \\      token_sha256: "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
        \\      permissions: { read: true }
        \\      kinds: [article, author]
        \\logging:
        \\  audit_path: /data/audit.jsonl
        \\  slow_query_ms: 250
        \\  redact_sensitive: false
    ;
    const env_map = MapEnv{ .entries = &.{
        .{ "HOSTNAME", "burnish-1" },
        .{ "BURNISH_CPU_WORKERS", "8" },
        .{ "BURNISH_DISK_LIMIT", "50GB" },
        .{ "BURNISH_SLOW_WRITE_MS", "500" },
    } };
    var loaded = try loadFromSlice(a, "burnish.yaml", yaml, env_map.lookup());
    defer loaded.deinit();
    const cfg = loaded.value;

    _ = try serve.validateConfig(cfg);
    // StatefulSet `burnish-1` -> node_id = 2!
    try std.testing.expectEqual(@as(u64, 2), cfg.journal.identity.node);
    // Derived voters = [1, 2, 3], peers excludes self (node 2) -> [1, 3]!
    try std.testing.expectEqualSlices(u64, &.{ 1, 2, 3 }, cfg.journal.voters.?);
    try std.testing.expectEqual(@as(usize, 2), cfg.peers.len);
    try std.testing.expectEqual(@as(u64, 1), cfg.peers[0].node_id);
    try std.testing.expectEqualStrings("burnish-0.burnish-headless", cfg.peers[0].host.?);
    try std.testing.expectEqual(@as(u64, 3), cfg.peers[1].node_id);
    try std.testing.expectEqualStrings("burnish-2.burnish-headless", cfg.peers[1].host.?);

    // Env overrides took effect.
    try std.testing.expectEqual(@as(usize, 8), cfg.cpu_workers);
    try std.testing.expectEqual(@as(u64, 50 * 1000 * 1000 * 1000), cfg.disk_limit_bytes.?);
    try std.testing.expectEqual(@as(u64, 250), cfg.slow_query_ms);
    try std.testing.expectEqual(@as(u64, 500), cfg.slow_write_ms);
    try std.testing.expect(!cfg.slow_log_redact_sensitive);

    // Credentials: plain `token` hashed with SHA-256, hex `token_sha256` decoded cleanly.
    try std.testing.expectEqual(@as(usize, 2), cfg.credentials.len);
    var want_hash: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash("break-glass-secret", &want_hash, .{});
    try std.testing.expectEqualSlices(u8, &want_hash, &cfg.credentials[0].token_sha256);
    try std.testing.expect((try cfg.credentials[0].effectivePermissions()).admin);
    try std.testing.expectEqual(@as(u8, 0x01), cfg.credentials[1].token_sha256[0]);
    try std.testing.expectEqual(@as(u8, 0x20), cfg.credentials[1].token_sha256[31]);
    try std.testing.expectEqual(@as(usize, 2), cfg.credentials[1].kinds.?.len);
    try std.testing.expectEqualStrings("article", cfg.credentials[1].kinds.?[0]);
    try std.testing.expectEqualStrings("author", cfg.credentials[1].kinds.?[1]);
}

test "ZS-328 pure env-only boot (no config file) builds valid Config" {
    const a = std.testing.allocator;
    const env_map = MapEnv{ .entries = &.{
        .{ "BURNISH_CLUSTER_NAME", "env-only" },
        .{ "BURNISH_NODE_ID", "3" },
        .{ "BURNISH_DATA_DIR", "/tmp/zs-env" },
        .{ "BURNISH_CLUSTER_SEEDS", "1=10.0.0.1:9101,2=10.0.0.2:9101,3=10.0.0.3:9101" },
        .{ "BURNISH_NETWORK_NATIVE", "0.0.0.0:9000" },
        .{ "BURNISH_NETWORK_PEER", "0.0.0.0:9101" },
        .{ "BURNISH_MEMORY_LIMIT", "128Mi" },
        .{ "BURNISH_TLS_CERT", "/tls/c.pem" },
        .{ "BURNISH_TLS_KEY", "/tls/k.pem" },
        .{ "BURNISH_TLS_CA", "/tls/ca.pem" },
    } };
    var loaded = try loadFromSlice(a, null, "", env_map.lookup());
    defer loaded.deinit();
    const cfg = loaded.value;
    _ = try serve.validateConfig(cfg);
    try std.testing.expectEqual(@as(u64, 3), cfg.journal.identity.node);
    try std.testing.expectEqualSlices(u64, &.{ 1, 2, 3 }, cfg.journal.voters.?);
    try std.testing.expectEqual(@as(usize, 2), cfg.peers.len);
    try std.testing.expect(cfg.peers[0].address != null);
    // Small 128Mi memory_limit caps default `ingress.input_bytes` cleanly so `control_heap/2 >= input_bytes + 4096`.
    try std.testing.expect(cfg.control_heap_bytes / 2 >= cfg.ingress.input_bytes + 4096);
}

test "ZS-328 strict YAML validation rejects unknown keys, duplicate keys, tabs, and bad sizes/seeds" {
    const a = std.testing.allocator;

    // 1. Unknown key rejected
    try std.testing.expectError(error.UnknownField, loadFromSlice(a, "burnish.yaml",
        \\node:
        \\  id: 1
        \\  unknown_knob: true
        \\security:
        \\  tls: { cert: c, key: k }
    , EnvLookup.empty()));

    // 2. Duplicate key rejected (block & flow)
    try std.testing.expectError(error.DuplicateField, loadFromSlice(a, "burnish.yaml",
        \\node:
        \\  id: 1
        \\  id: 2
        \\security:
        \\  tls: { cert: c, key: k }
    , EnvLookup.empty()));
    try std.testing.expectError(error.DuplicateField, loadFromSlice(a, "burnish.yaml",
        \\security:
        \\  tls: { cert: a, cert: b, key: k }
    , EnvLookup.empty()));

    // 3. Tab indentation rejected
    try std.testing.expectError(error.YamlTabIndentation, loadFromSlice(a, "burnish.yaml", "node:\n\tid: 1\n", EnvLookup.empty()));

    // 4. Invalid byte size rejected
    try std.testing.expectError(error.InvalidByteSize, parseByteSize(u64, "12XB"));
    try std.testing.expectError(error.InvalidByteSize, parseByteSize(u64, "abc"));

    // 5. Missing TLS rejected
    try std.testing.expectError(error.MissingTlsConfig, loadFromSlice(a, "burnish.yaml", "node:\n  id: 1\n", EnvLookup.empty()));

    // 6. Both token and token_sha256 rejected
    try std.testing.expectError(error.InvalidCredentials, loadFromSlice(a, "burnish.yaml",
        \\security:
        \\  tls: { cert: c, key: k }
        \\  credentials:
        \\    - client: dup
        \\      token: "abc"
        \\      token_sha256: "0000000000000000000000000000000000000000000000000000000000000000"
    , EnvLookup.empty()));

    // 7. Legacy JSON stays 100% backwards-compatible (and allows omitting `sources`)
    const legacy_json =
        \\{
        \\  "directory": "/tmp/legacy",
        \\  "ingress": {
        \\    "listen": {"ip4": {"bytes": [127, 0, 0, 1], "port": 9000}},
        \\    "certificate": "cert.pem",
        \\    "private_key": "key.pem",
        \\    "connections": 4,
        \\    "call_budget": 16,
        \\    "frame_bytes": 4096,
        \\    "input_bytes": 65536,
        \\    "response_bytes": 65536,
        \\    "handshake_ns": 1000000000,
        \\    "drain_ns": 1000000000,
        \\    "certificate_bytes": 65536
        \\  }
        \\}
    ;
    var loaded_json = try loadFromSlice(a, "node.json", legacy_json, EnvLookup.empty());
    defer loaded_json.deinit();
    try std.testing.expectEqualStrings("/tmp/legacy", loaded_json.value.directory);
    try std.testing.expectEqual(@as(usize, 0), loaded_json.value.sources.len);
    try std.testing.expectEqual(@as(usize, 0), loaded_json.value.credentials.len);
}

test "ZS-328 reviewer regressions: strict IPv6/port/seed, mid-scalar quotes, NUL paths, duplicate units, overflow, and JSON env overrides" {
    const a = std.testing.allocator;

    // 1. Strict seed & IPv6/port parsing
    try std.testing.expectError(error.InvalidSeed, parseSeedString(a, "0=burnish-0:9101"));
    try std.testing.expectError(error.InvalidSeed, parseSeedString(a, "1=2001:db8::1"));
    try std.testing.expectError(error.InvalidSeed, parseSeedString(a, "1=[not-an-ip]:9101"));
    try std.testing.expectError(error.InvalidSeed, parseSeedString(a, "1=foo:bar:9101"));
    try std.testing.expectError(error.InvalidSeed, parseSeedString(a, "1=10.0.0.1 :9101"));
    try std.testing.expectError(error.InvalidAddress, parseBindAddress("2001:db8::1:9000"));
    try std.testing.expectError(error.InvalidAddress, parseBindAddress("127.0.0.1:+9000"));
    try std.testing.expectError(error.InvalidAddress, parseBindAddress("127.0.0.1:9_000"));
    const good_v6_bind = try parseBindAddress("[::1]:9000");
    try std.testing.expectEqual(@as(u16, 9000), good_v6_bind.getPort());
    const good_v6_seed = try parseSeedString(a, "2=[2001:db8::1]:9101");
    try std.testing.expectEqual(@as(u64, 2), good_v6_seed.node_id);
    try std.testing.expect(good_v6_seed.address != null and good_v6_seed.address.?.getPort() == 9101);

    // 2. Malformed self-seed is rejected even on node 1!
    try std.testing.expectError(error.InvalidSeed, loadFromSlice(a, "burnish.yaml",
        \\cluster:
        \\  seeds:
        \\    - { node_id: 1, host: "", port: 9101 }
        \\node:
        \\  id: 1
        \\security:
        \\  tls: { cert: c, key: k }
    , EnvLookup.empty()));

    // 3. Mid-scalar apostrophe does not swallow inline comment!
    {
        var loaded = try loadFromSlice(a, "burnish.yaml",
            \\security:
            \\  tls: { cert: c, key: k }
            \\  credentials:
            \\    - client: ops
            \\      token: abc'def # inline comment must be stripped
        , EnvLookup.empty());
        defer loaded.deinit();
        var want_hash: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash("abc'def", &want_hash, .{});
        try std.testing.expectEqualSlices(u8, &want_hash, &loaded.value.credentials[0].token_sha256);
    }

    // 4. Duplicate unit pairs (`handshake_ms` + `handshake_ns`, `shutdown_ms` + `shutdown_ns`) rejected!
    try std.testing.expectError(error.DuplicateField, loadFromSlice(a, "burnish.yaml",
        \\network:
        \\  ingress:
        \\    handshake_ms: 1000
        \\    handshake_ns: 2000
        \\security:
        \\  tls: { cert: c, key: k }
    , EnvLookup.empty()));
    try std.testing.expectError(error.DuplicateField, loadFromSlice(a, "burnish.yaml",
        \\resources:
        \\  shutdown_ms: 1000
        \\  shutdown_ns: 2000
        \\security:
        \\  tls: { cert: c, key: k }
    , EnvLookup.empty()));

    // 5. Interior NUL in TLS paths rejected (no OpenSSL C-string truncation)!
    try std.testing.expectError(error.InvalidPath, loadFromSlice(a, "burnish.yaml",
        \\security:
        \\  tls:
        \\    cert: "good.pem\u0000evil"
        \\    key: key.pem
    , EnvLookup.empty()));

    // 6. Huge `connections` does not panic on multiply overflow!
    try std.testing.expectError(error.InvalidConfiguration, loadFromSlice(a, "burnish.yaml",
        \\network:
        \\  ingress:
        \\    connections: 18446744073709551615
        \\security:
        \\  tls: { cert: c, key: k }
    , EnvLookup.empty()));

    // 7. Legacy `.json` supports full `BURNISH_*` overrides (including `auto` node_id, seeds, voters, cluster name, peer TLS)!
    const legacy_json =
        \\{
        \\  "directory": "/tmp/legacy",
        \\  "ingress": {
        \\    "listen": {"ip4": {"bytes": [127, 0, 0, 1], "port": 9000}},
        \\    "certificate": "cert.pem",
        \\    "private_key": "key.pem",
        \\    "connections": 4,
        \\    "call_budget": 16,
        \\    "frame_bytes": 4096,
        \\    "input_bytes": 65536,
        \\    "response_bytes": 65536,
        \\    "handshake_ns": 1000000000,
        \\    "drain_ns": 1000000000,
        \\    "certificate_bytes": 65536
        \\  }
        \\}
    ;
    const env_map = MapEnv{ .entries = &.{
        .{ "HOSTNAME", "burnish-2" },
        .{ "BURNISH_CLUSTER_NAME", "json-override" },
        .{ "BURNISH_NODE_ID", "auto" },
        .{ "BURNISH_CLUSTER_SEEDS", "1=10.0.0.1:9101,2=10.0.0.2:9101,3=10.0.0.3:9101" },
        .{ "BURNISH_PEER_TLS_CA", "/tls/peer-ca.pem" },
        .{ "BURNISH_PEER_TLS_SERVER_NAME", "mesh.internal" },
    } };
    var loaded_json = try loadFromSlice(a, "node.json", legacy_json, env_map.lookup());
    defer loaded_json.deinit();
    try std.testing.expectEqual(@as(u64, 3), loaded_json.value.journal.identity.node);
    try std.testing.expectEqualSlices(u8, &deriveClusterDomain("json-override"), &loaded_json.value.journal.identity.domain);
    try std.testing.expectEqualSlices(u64, &.{ 1, 2, 3 }, loaded_json.value.journal.voters.?);
    try std.testing.expectEqual(@as(usize, 2), loaded_json.value.peers.len);
    try std.testing.expect(loaded_json.value.peer_tls != null);
    try std.testing.expectEqualStrings("/tls/peer-ca.pem", loaded_json.value.peer_tls.?.ca_certificate);
    try std.testing.expectEqualStrings("mesh.internal", loaded_json.value.peer_tls.?.server_name.?);
}

test "ZS-376 unified YAML/JSON env overrides handle HTTP options, memory_limit precedence, and explicit JSON domain" {
    const a = std.testing.allocator;

    // 1. YAML `http_workers`, `http_console_dir`, `http_require_auth` + `BURNISH_NETWORK_HTTP` / `BURNISH_MEMORY_LIMIT`
    //    clearing YAML file-level `data_heap` unless explicit `BURNISH_DATA_HEAP` is set.
    const y =
        \\network:
        \\  http: 127.0.0.1:8080
        \\  http_workers: 4
        \\  http_console_dir: /opt/ui
        \\  http_require_auth: false
        \\resources:
        \\  data_heap: 256Mi
        \\security:
        \\  tls: { cert: c.pem, key: k.pem }
    ;
    const env_y = MapEnv{ .entries = &.{
        .{ "BURNISH_NETWORK_HTTP", "none" },
        .{ "BURNISH_HTTP_WORKERS", "12" },
        .{ "BURNISH_CONSOLE_DIR", "/srv/console" },
        .{ "BURNISH_HTTP_REQUIRE_AUTH", "true" },
        .{ "BURNISH_MEMORY_LIMIT", "128Mi" },
        .{ "BURNISH_TOKENIZER_PLUGINS", "/opt/plugins/libburnish_bmo_ko.so, /opt/plugins/libextra.so" },
    } };
    var loaded_y = try loadFromSlice(a, "burnish.yaml", y, env_y.lookup());
    defer loaded_y.deinit();
    try std.testing.expect(loaded_y.value.http_listen == null);
    try std.testing.expectEqual(@as(usize, 12), loaded_y.value.http_workers);
    try std.testing.expectEqualStrings("/srv/console", loaded_y.value.http_console_dir.?);
    try std.testing.expect(loaded_y.value.http_require_auth);
    try std.testing.expectEqual(@as(usize, 2), loaded_y.value.tokenizer_plugins.len);
    try std.testing.expectEqualStrings("/opt/plugins/libburnish_bmo_ko.so", loaded_y.value.tokenizer_plugins[0]);
    try std.testing.expectEqualStrings("/opt/plugins/libextra.so", loaded_y.value.tokenizer_plugins[1]);
    const expected_128 = try splitMemoryPools(128 * 1024 * 1024);
    try std.testing.expectEqual(expected_128.data, loaded_y.value.data_heap_bytes);
    try std.testing.expectEqual(expected_128.control, loaded_y.value.control_heap_bytes);
    try std.testing.expectEqual(expected_128.native, loaded_y.value.native_heap_bytes);

    // 2. JSON explicit non-default `journal.identity.domain` is NOT clobbered by `BURNISH_CLUSTER_NAME`,
    //    `BURNISH_NETWORK_HTTP` works identically, and `BURNISH_MEMORY_LIMIT` scales `ingress.input_bytes`.
    const explicit_json =
        \\{
        \\  "directory": "/tmp/j",
        \\  "journal": { "identity": { "domain": [9,9,9,9,9,9,9,9,9,9,9,9,9,9,9,9], "node": 1 } },
        \\  "ingress": {
        \\    "listen": {"ip4": {"bytes": [127, 0, 0, 1], "port": 9000}},
        \\    "certificate": "cert.pem",
        \\    "private_key": "key.pem",
        \\    "connections": 4,
        \\    "call_budget": 16,
        \\    "frame_bytes": 4096,
        \\    "input_bytes": 16777216,
        \\    "response_bytes": 65536,
        \\    "handshake_ns": 1000000000,
        \\    "drain_ns": 1000000000,
        \\    "certificate_bytes": 65536
        \\  }
        \\}
    ;
    const env_j = MapEnv{ .entries = &.{
        .{ "BURNISH_CLUSTER_NAME", "should-not-overwrite-explicit-domain" },
        .{ "BURNISH_NETWORK_HTTP", "127.0.0.1:9200" },
        .{ "BURNISH_HTTP_WORKERS", "6" },
        .{ "BURNISH_HTTP_REQUIRE_AUTH", "true" },
        .{ "BURNISH_MEMORY_LIMIT", "64Mi" },
    } };
    var loaded_j = try loadFromSlice(a, "node.json", explicit_json, env_j.lookup());
    defer loaded_j.deinit();
    const pinned_dom: [16]u8 = @splat(9);
    try std.testing.expectEqualSlices(u8, &pinned_dom, &loaded_j.value.journal.identity.domain);
    try std.testing.expect(loaded_j.value.http_listen != null);
    try std.testing.expectEqual(@as(u16, 9200), loaded_j.value.http_listen.?.getPort());
    try std.testing.expectEqual(@as(usize, 6), loaded_j.value.http_workers);
    try std.testing.expect(loaded_j.value.http_require_auth);
    try std.testing.expect(loaded_j.value.ingress.input_bytes + 4096 <= loaded_j.value.control_heap_bytes / 2);
}
