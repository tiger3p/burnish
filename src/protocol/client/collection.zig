//! Runtime collection management (`create_collection`, `list_collections`, `get_collection`,
//! `update_collection_schema`, `drop_collection`) and text analysis (`analyze_text`) wire DTOs
//! and canonical codecs (`ZS-329`).
//!
//! Pure client wire schema (`std` + sibling `protocol` modules only; zero server/core imports).
const std = @import("std");
const A = std.mem.Allocator;
const bytes = @import("bytes.zig");
const schema_wire = @import("schema.zig");

pub const max_collection_shards: u32 = 256;
pub const max_kind_len: usize = 128;
pub const max_schema_json_bytes: usize = 1024 * 1024;
pub const max_analyze_text_bytes: usize = 1024 * 1024;

pub fn validateKind(kind: []const u8) !void {
    if (kind.len == 0 or kind.len > max_kind_len) return error.InvalidEntityKind;
    if (!std.unicode.utf8ValidateSlice(kind)) return error.InvalidEntityKind;
    if (kind[0] == '_' or kind[0] == '.') return error.InvalidEntityKind;
    for (kind) |c| {
        if (c <= 0x20 or c == 0x7F or c == '/' or c == '\\' or c == '*' or c == '?') return error.InvalidEntityKind;
    }
}

pub const CreateInput = struct {
    domain: [16]u8,
    kind: []const u8,
    /// Number of shards (`0` defaults to `1`; max `max_collection_shards`).
    shards: u32 = 1,
    /// Replication factor (`0` = auto `min(3, available_nodes)`).
    replicas: u32 = 0,
    /// Strict JSON schema definition (`fields`, optional `analyzers`, `references`, `default_ttl_ms`).
    schema_json: []const u8,

    pub fn validate(self: CreateInput) !void {
        try validateKind(self.kind);
        if (self.shards > max_collection_shards) return error.InvalidCollectionRequest;
        if (self.replicas > 64) return error.InvalidCollectionRequest;
        if (self.schema_json.len == 0 or self.schema_json.len > max_schema_json_bytes) return error.InvalidCollectionRequest;
        if (!std.unicode.utf8ValidateSlice(self.schema_json)) return error.InvalidCollectionRequest;
    }

    pub fn write(self: CreateInput, w: *bytes.Writer) !void {
        try self.validate();
        try w.put(&self.domain);
        try w.blob(self.kind);
        try w.int(u32, self.shards);
        try w.int(u32, self.replicas);
        try w.blob(self.schema_json);
    }

    pub fn read(input: []const u8, expected_domain: [16]u8) !CreateInput {
        var r = bytes.Reader{ .bytes = input };
        const dom = (try r.take(16))[0..16].*;
        if (!std.mem.eql(u8, &dom, &expected_domain)) return error.WrongDomain;
        const out = CreateInput{
            .domain = dom,
            .kind = try r.blob(),
            .shards = try r.int(u32),
            .replicas = try r.int(u32),
            .schema_json = try r.blob(),
        };
        try r.end();
        try out.validate();
        return out;
    }
};

pub const ListInput = struct {
    domain: [16]u8,

    pub fn write(self: ListInput, w: *bytes.Writer) !void {
        try w.put(&self.domain);
    }

    pub fn read(input: []const u8, expected_domain: [16]u8) !ListInput {
        var r = bytes.Reader{ .bytes = input };
        const dom = (try r.take(16))[0..16].*;
        try r.end();
        if (!std.mem.eql(u8, &dom, &expected_domain)) return error.WrongDomain;
        return .{ .domain = dom };
    }
};

pub const GetInput = struct {
    domain: [16]u8,
    kind: []const u8,

    pub fn validate(self: GetInput) !void {
        try validateKind(self.kind);
    }

    pub fn write(self: GetInput, w: *bytes.Writer) !void {
        try self.validate();
        try w.put(&self.domain);
        try w.blob(self.kind);
    }

    pub fn read(input: []const u8, expected_domain: [16]u8) !GetInput {
        var r = bytes.Reader{ .bytes = input };
        const dom = (try r.take(16))[0..16].*;
        if (!std.mem.eql(u8, &dom, &expected_domain)) return error.WrongDomain;
        const out = GetInput{
            .domain = dom,
            .kind = try r.blob(),
        };
        try r.end();
        try out.validate();
        return out;
    }
};

pub const UpdateInput = struct {
    domain: [16]u8,
    id: [16]u8,
    kind: []const u8,
    schema_json: []const u8,

    pub fn validate(self: UpdateInput) !void {
        try validateKind(self.kind);
        if (self.schema_json.len == 0 or self.schema_json.len > max_schema_json_bytes) return error.InvalidCollectionRequest;
        if (!std.unicode.utf8ValidateSlice(self.schema_json)) return error.InvalidCollectionRequest;
    }

    pub fn write(self: UpdateInput, w: *bytes.Writer) !void {
        try self.validate();
        try w.put(&self.domain);
        try w.put(&self.id);
        try w.blob(self.kind);
        try w.blob(self.schema_json);
    }

    pub fn read(input: []const u8, expected_domain: [16]u8) !UpdateInput {
        var r = bytes.Reader{ .bytes = input };
        const dom = (try r.take(16))[0..16].*;
        if (!std.mem.eql(u8, &dom, &expected_domain)) return error.WrongDomain;
        const out = UpdateInput{
            .domain = dom,
            .id = (try r.take(16))[0..16].*,
            .kind = try r.blob(),
            .schema_json = try r.blob(),
        };
        try r.end();
        try out.validate();
        return out;
    }
};

pub const DropInput = struct {
    domain: [16]u8,
    kind: []const u8,

    pub fn validate(self: DropInput) !void {
        try validateKind(self.kind);
    }

    pub fn write(self: DropInput, w: *bytes.Writer) !void {
        try self.validate();
        try w.put(&self.domain);
        try w.blob(self.kind);
    }

    pub fn read(input: []const u8, expected_domain: [16]u8) !DropInput {
        var r = bytes.Reader{ .bytes = input };
        const dom = (try r.take(16))[0..16].*;
        if (!std.mem.eql(u8, &dom, &expected_domain)) return error.WrongDomain;
        const out = DropInput{
            .domain = dom,
            .kind = try r.blob(),
        };
        try r.end();
        try out.validate();
        return out;
    }
};

pub const AnalyzeInput = struct {
    domain: [16]u8,
    text: []const u8,
    kind: ?[]const u8 = null,
    field: ?[]const u8 = null,
    /// Built-in analyzer name (`"default"`, `"standard"`, `"english"`, `"keyword"`, etc.)
    /// OR JSON analyzer definition object (`{"tokenizer":..., "filters":[...]}`).
    analyzer: ?[]const u8 = null,
    use_query_analyzer: bool = false,

    pub fn validate(self: AnalyzeInput) !void {
        if (self.text.len > max_analyze_text_bytes or !std.unicode.utf8ValidateSlice(self.text)) return error.InvalidAnalyzeRequest;
        if (self.kind) |k| {
            try validateKind(k);
            const f = self.field orelse return error.InvalidAnalyzeRequest;
            if (f.len == 0 or !std.unicode.utf8ValidateSlice(f)) return error.InvalidAnalyzeRequest;
            if (self.analyzer != null) return error.InvalidAnalyzeRequest;
        } else {
            if (self.field != null or self.use_query_analyzer) return error.InvalidAnalyzeRequest;
            if (self.analyzer) |an| {
                if (an.len == 0 or an.len > 64 * 1024 or !std.unicode.utf8ValidateSlice(an)) return error.InvalidAnalyzeRequest;
            }
        }
    }

    pub fn write(self: AnalyzeInput, w: *bytes.Writer) !void {
        try self.validate();
        try w.put(&self.domain);
        try w.blob(self.text);
        try writeOptBlob(w, self.kind);
        try writeOptBlob(w, self.field);
        try writeOptBlob(w, self.analyzer);
        try w.int(u8, @intFromBool(self.use_query_analyzer));
    }

    pub fn read(input: []const u8, expected_domain: [16]u8) !AnalyzeInput {
        var r = bytes.Reader{ .bytes = input };
        const dom = (try r.take(16))[0..16].*;
        if (!std.mem.eql(u8, &dom, &expected_domain)) return error.WrongDomain;
        const out = AnalyzeInput{
            .domain = dom,
            .text = try r.blob(),
            .kind = try readOptBlob(&r),
            .field = try readOptBlob(&r),
            .analyzer = try readOptBlob(&r),
            .use_query_analyzer = switch (try r.int(u8)) {
                0 => false,
                1 => true,
                else => return error.InvalidAnalyzeRequest,
            },
        };
        try r.end();
        try out.validate();
        return out;
    }
};

pub const ShardInfo = struct {
    shard_id: u64,
    range_first: u64,
    range_last: u64,
    voters: []const u64,
    epoch: u64,
    leader_node: u64,
    live_docs: u64,

    pub fn write(self: ShardInfo, w: *bytes.Writer) !void {
        try w.int(u64, self.shard_id);
        try w.int(u64, self.range_first);
        try w.int(u64, self.range_last);
        try w.int(u32, std.math.cast(u32, self.voters.len) orelse return error.OutputTooLarge);
        for (self.voters) |v| try w.int(u64, v);
        try w.int(u64, self.epoch);
        try w.int(u64, self.leader_node);
        try w.int(u64, self.live_docs);
    }

    pub fn read(a: A, r: *bytes.Reader) !ShardInfo {
        const sid = try r.int(u64);
        const rf = try r.int(u64);
        const rl = try r.int(u64);
        const vc = try r.int(u32);
        if (vc > (r.bytes.len - r.offset) / 8) return error.TruncatedInput;
        const voters = try a.alloc(u64, vc);
        for (voters) |*v| v.* = try r.int(u64);
        return .{
            .shard_id = sid,
            .range_first = rf,
            .range_last = rl,
            .voters = voters,
            .epoch = try r.int(u64),
            .leader_node = try r.int(u64),
            .live_docs = try r.int(u64),
        };
    }
};

pub const CollectionInfo = struct {
    kind: []const u8,
    fingerprint: [32]u8,
    revision: u64,
    default_ttl_ms: u64,
    schema_json: []const u8,
    shards: []const ShardInfo,
    total_docs: u64,

    pub fn write(self: CollectionInfo, w: *bytes.Writer) !void {
        try w.blob(self.kind);
        try w.put(&self.fingerprint);
        try w.int(u64, self.revision);
        try w.int(u64, self.default_ttl_ms);
        try w.blob(self.schema_json);
        try w.int(u32, std.math.cast(u32, self.shards.len) orelse return error.OutputTooLarge);
        for (self.shards) |s| try s.write(w);
        try w.int(u64, self.total_docs);
    }

    pub fn readFrom(a: A, r: *bytes.Reader) !CollectionInfo {
        const kind = try r.blob();
        const fp = (try r.take(32))[0..32].*;
        const rev = try r.int(u64);
        const ttl = try r.int(u64);
        const sjson = try r.blob();
        const sc = try r.int(u32);
        if (sc > (r.bytes.len - r.offset) / 44) return error.TruncatedInput;
        const shards = try a.alloc(ShardInfo, sc);
        for (shards) |*s| s.* = try ShardInfo.read(a, r);
        const docs = try r.int(u64);
        return .{
            .kind = kind,
            .fingerprint = fp,
            .revision = rev,
            .default_ttl_ms = ttl,
            .schema_json = sjson,
            .shards = shards,
            .total_docs = docs,
        };
    }

    pub fn read(a: A, input: []const u8) !CollectionInfo {
        var r = bytes.Reader{ .bytes = input };
        const out = try readFrom(a, &r);
        try r.end();
        return out;
    }
};

pub const ListResult = struct {
    collections: []const CollectionInfo,

    pub fn write(self: ListResult, w: *bytes.Writer) !void {
        try w.int(u32, std.math.cast(u32, self.collections.len) orelse return error.OutputTooLarge);
        for (self.collections) |c| try c.write(w);
    }

    pub fn read(a: A, input: []const u8) !ListResult {
        var r = bytes.Reader{ .bytes = input };
        const n = try r.int(u32);
        if (n > (r.bytes.len - r.offset) / 48) return error.TruncatedInput;
        const cols = try a.alloc(CollectionInfo, n);
        for (cols) |*c| c.* = try CollectionInfo.readFrom(a, &r);
        try r.end();
        return .{ .collections = cols };
    }
};

pub const GetResult = struct {
    found: bool,
    collection: ?CollectionInfo = null,

    pub fn write(self: GetResult, w: *bytes.Writer) !void {
        try w.int(u8, @intFromBool(self.found));
        if (self.found) {
            const col = self.collection orelse return error.InvalidInput;
            try col.write(w);
        }
    }

    pub fn read(a: A, input: []const u8) !GetResult {
        var r = bytes.Reader{ .bytes = input };
        const found = switch (try r.int(u8)) {
            0 => false,
            1 => true,
            else => return error.InvalidInput,
        };
        const col: ?CollectionInfo = if (found) try CollectionInfo.readFrom(a, &r) else null;
        try r.end();
        return .{ .found = found, .collection = col };
    }
};

pub const UpdateResult = struct {
    found: bool,
    collection: ?CollectionInfo = null,
    task: ?schema_wire.Result = null,

    pub fn write(self: UpdateResult, w: *bytes.Writer) !void {
        try w.int(u8, @intFromBool(self.found));
        if (self.found) {
            const col = self.collection orelse return error.InvalidInput;
            const t = self.task orelse return error.InvalidInput;
            try col.write(w);
            try t.write(w);
        }
    }

    pub fn read(a: A, input: []const u8) !UpdateResult {
        var r = bytes.Reader{ .bytes = input };
        const found = switch (try r.int(u8)) {
            0 => false,
            1 => true,
            else => return error.InvalidInput,
        };
        if (!found) {
            try r.end();
            return .{ .found = false };
        }
        const col = try CollectionInfo.readFrom(a, &r);
        const task = try schema_wire.Result.read(r.bytes[r.offset..]);
        return .{ .found = true, .collection = col, .task = task };
    }
};

pub const DropResult = struct {
    found: bool,
    kind: []const u8,
    dropped_shards: u32,

    pub fn write(self: DropResult, w: *bytes.Writer) !void {
        try w.int(u8, @intFromBool(self.found));
        try w.blob(self.kind);
        try w.int(u32, self.dropped_shards);
    }

    pub fn read(input: []const u8) !DropResult {
        var r = bytes.Reader{ .bytes = input };
        const found = switch (try r.int(u8)) {
            0 => false,
            1 => true,
            else => return error.InvalidInput,
        };
        const kind = try r.blob();
        const dropped = try r.int(u32);
        try r.end();
        return .{ .found = found, .kind = kind, .dropped_shards = dropped };
    }
};

pub const TokenInfo = struct {
    text: []const u8,
    position: u32,
    position_length: u32,
    start_offset: u32,
    end_offset: u32,
};

pub const AnalyzeResult = struct {
    analyzer: []const u8,
    tokens: []const TokenInfo,

    pub fn write(self: AnalyzeResult, w: *bytes.Writer) !void {
        try w.blob(self.analyzer);
        try w.int(u32, std.math.cast(u32, self.tokens.len) orelse return error.OutputTooLarge);
        for (self.tokens) |tok| {
            try w.blob(tok.text);
            try w.int(u32, tok.position);
            try w.int(u32, tok.position_length);
            try w.int(u32, tok.start_offset);
            try w.int(u32, tok.end_offset);
        }
    }

    pub fn read(a: A, input: []const u8) !AnalyzeResult {
        var r = bytes.Reader{ .bytes = input };
        const an = try r.blob();
        const n = try r.int(u32);
        if (n > (r.bytes.len - r.offset) / 20) return error.TruncatedInput;
        const toks = try a.alloc(TokenInfo, n);
        for (toks) |*t| {
            t.* = .{
                .text = try r.blob(),
                .position = try r.int(u32),
                .position_length = try r.int(u32),
                .start_offset = try r.int(u32),
                .end_offset = try r.int(u32),
            };
        }
        try r.end();
        return .{ .analyzer = an, .tokens = toks };
    }
};

fn writeOptBlob(w: *bytes.Writer, v: ?[]const u8) !void {
    try w.int(u8, @intFromBool(v != null));
    if (v) |s| try w.blob(s);
}

fn readOptBlob(r: *bytes.Reader) !?[]const u8 {
    return switch (try r.int(u8)) {
        0 => null,
        1 => try r.blob(),
        else => error.InvalidInput,
    };
}

test "ZS-329 collection & analyze wire codecs roundtrip cleanly" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const aa = arena.allocator();
    const dom: [16]u8 = @splat(0x29);

    // CreateInput
    {
        const inp = CreateInput{ .domain = dom, .kind = "article", .shards = 3, .replicas = 3, .schema_json = "{\"fields\":[]}" };
        var mw = bytes.Writer{};
        try inp.write(&mw);
        const buf = try aa.alloc(u8, mw.offset);
        var w = bytes.Writer{ .bytes = buf };
        try inp.write(&w);
        const dec = try CreateInput.read(buf, dom);
        try std.testing.expectEqualStrings("article", dec.kind);
        try std.testing.expectEqual(@as(u32, 3), dec.shards);
        try std.testing.expectEqual(@as(u32, 3), dec.replicas);
        try std.testing.expectEqualStrings("{\"fields\":[]}", dec.schema_json);
    }

    // AnalyzeInput & AnalyzeResult
    {
        const inp = AnalyzeInput{ .domain = dom, .text = "Zig로 한국어 검색", .analyzer = "default" };
        var mw = bytes.Writer{};
        try inp.write(&mw);
        const buf = try aa.alloc(u8, mw.offset);
        var w = bytes.Writer{ .bytes = buf };
        try inp.write(&w);
        const dec = try AnalyzeInput.read(buf, dom);
        try std.testing.expectEqualStrings("Zig로 한국어 검색", dec.text);
        try std.testing.expectEqualStrings("default", dec.analyzer.?);

        const res = AnalyzeResult{
            .analyzer = "default",
            .tokens = &.{
                .{ .text = "zig", .position = 0, .position_length = 1, .start_offset = 0, .end_offset = 3 },
            },
        };
        var rmw = bytes.Writer{};
        try res.write(&rmw);
        const rbuf = try aa.alloc(u8, rmw.offset);
        var rw = bytes.Writer{ .bytes = rbuf };
        try res.write(&rw);
        const rdec = try AnalyzeResult.read(aa, rbuf);
        try std.testing.expectEqualStrings("default", rdec.analyzer);
        try std.testing.expectEqual(@as(usize, 1), rdec.tokens.len);
        try std.testing.expectEqualStrings("zig", rdec.tokens[0].text);
    }

    // CollectionInfo & ListResult
    {
        const shards = [_]ShardInfo{.{
            .shard_id = 101,
            .range_first = 0,
            .range_last = std.math.maxInt(u64),
            .voters = &.{ 1, 2, 3 },
            .epoch = 1,
            .leader_node = 2,
            .live_docs = 42,
        }};
        const col = CollectionInfo{
            .kind = "article",
            .fingerprint = @splat(0xAB),
            .revision = 1,
            .default_ttl_ms = 60_000,
            .schema_json = "{\"fields\":[]}",
            .shards = &shards,
            .total_docs = 42,
        };
        const list_res = ListResult{ .collections = &.{col} };
        var mw = bytes.Writer{};
        try list_res.write(&mw);
        const buf = try aa.alloc(u8, mw.offset);
        var w = bytes.Writer{ .bytes = buf };
        try list_res.write(&w);
        const dec = try ListResult.read(aa, buf);
        try std.testing.expectEqual(@as(usize, 1), dec.collections.len);
        try std.testing.expectEqual(@as(u64, 42), dec.collections[0].total_docs);
        try std.testing.expectEqualSlices(u64, &.{ 1, 2, 3 }, dec.collections[0].shards[0].voters);
    }
}
