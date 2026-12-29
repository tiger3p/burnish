//! Streaming CLI Bulk Importer (`burnish remote <client.json> import` / `burnish import`) (`ZS-338`).
//!
//! Streams arbitrarily large JSONL/NDJSON, CSV, and TSV files directly over the native TLS
//! `sdk.Client` ingest protocol (`begin_ingest` -> pipelined `append_ingest` -> `seal_ingest`)
//! using fixed 64 KiB read chunks and bounded `append_slots` concurrency (O(1) RAM, zero HTTP
//! body ceiling, RFC 4180 CRLF + escaped quote + quoted embedded newline support).
const std = @import("std");
const sdk = @import("../client.zig");
const wire = sdk.protocol;
const dsl = sdk.dsl;
const json_fmt = sdk.json_fmt;

pub const Format = enum {
    auto,
    jsonl,
    csv,
    tsv,
};

pub const ColumnType = enum {
    auto,
    string,
    int,
    float,
    boolean,
    json,
};

pub const TypeOverride = struct {
    column: []const u8,
    kind: ColumnType,
};

pub const ImportOptions = struct {
    path: []const u8,
    kind: ?[]const u8 = null,
    format: Format = .auto,
    key_field: []const u8 = "key",
    auto_key: bool = false,
    key_prefix: []const u8 = "row",
    delimiter: ?u8 = null,
    has_header: bool = true,
    batch_size: u32 = 250,
    concurrency: u32 = 4,
    default_op: wire.types.Operation = .put,
    default_existence: wire.types.Existence = .any,
    explicit_id: ?[16]u8 = null,
    type_overrides: []const TypeOverride = &.{},
};

pub const RejectedSample = struct {
    ordinal: u64,
    status: []const u8,
    rejection: ?[]const u8 = null,
};

const max_rejected_samples: usize = 50;
const max_pipe: usize = sdk.IngestPipeline.max_slots;
const read_chunk_bytes: usize = 64 * 1024;
const max_record_bytes: usize = 16 * 1024 * 1024;

pub fn parseArgs(a: std.mem.Allocator, args: []const []const u8, overrides_out: *std.ArrayList(TypeOverride)) !ImportOptions {
    if (args.len < 1) return error.Usage;
    var opts = ImportOptions{ .path = args[0] };
    var i: usize = 1;
    while (i < args.len) {
        const flag = args[i];
        if (std.mem.eql(u8, flag, "--auto-key")) {
            opts.auto_key = true;
            i += 1;
        } else if (std.mem.eql(u8, flag, "--no-header")) {
            opts.has_header = false;
            i += 1;
        } else {
            if (i + 1 >= args.len) return error.Usage;
            const val = args[i + 1];
            i += 2;
            if (std.mem.eql(u8, flag, "--kind")) {
                if (val.len == 0) return error.Usage;
                opts.kind = val;
            } else if (std.mem.eql(u8, flag, "--format")) {
                if (std.mem.eql(u8, val, "auto")) {
                    opts.format = .auto;
                } else if (std.mem.eql(u8, val, "jsonl") or std.mem.eql(u8, val, "ndjson")) {
                    opts.format = .jsonl;
                } else if (std.mem.eql(u8, val, "csv")) {
                    opts.format = .csv;
                } else if (std.mem.eql(u8, val, "tsv")) {
                    opts.format = .tsv;
                } else return error.Usage;
            } else if (std.mem.eql(u8, flag, "--key-field")) {
                if (val.len == 0) return error.Usage;
                opts.key_field = val;
            } else if (std.mem.eql(u8, flag, "--key-prefix")) {
                if (val.len == 0) return error.Usage;
                opts.key_prefix = val;
            } else if (std.mem.eql(u8, flag, "--delimiter")) {
                if (std.mem.eql(u8, val, "tab") or std.mem.eql(u8, val, "\\t")) {
                    opts.delimiter = '\t';
                } else if (val.len == 1 and val[0] != '\r' and val[0] != '\n' and val[0] != '"') {
                    opts.delimiter = val[0];
                } else return error.Usage;
            } else if (std.mem.eql(u8, flag, "--batch-size")) {
                const n = std.fmt.parseInt(u32, val, 10) catch return error.Usage;
                if (n == 0 or n > 10_000) return error.Usage;
                opts.batch_size = n;
            } else if (std.mem.eql(u8, flag, "--concurrency")) {
                const n = std.fmt.parseInt(u32, val, 10) catch return error.Usage;
                if (n == 0 or n > max_pipe) return error.Usage;
                opts.concurrency = n;
            } else if (std.mem.eql(u8, flag, "--op")) {
                if (std.mem.eql(u8, val, "put")) {
                    opts.default_op = .put;
                } else if (std.mem.eql(u8, val, "patch")) {
                    opts.default_op = .patch;
                } else if (std.mem.eql(u8, val, "delete")) {
                    opts.default_op = .delete;
                } else return error.Usage;
            } else if (std.mem.eql(u8, flag, "--existence")) {
                opts.default_existence = std.meta.stringToEnum(wire.types.Existence, val) orelse return error.Usage;
            } else if (std.mem.eql(u8, flag, "--id")) {
                opts.explicit_id = json_fmt.decodeHexFixed(16, val) catch return error.Usage;
            } else if (std.mem.eql(u8, flag, "--type")) {
                const colon = std.mem.indexOfScalar(u8, val, ':') orelse return error.Usage;
                const col = val[0..colon];
                const tname = val[colon + 1 ..];
                if (col.len == 0) return error.Usage;
                const ct: ColumnType = if (std.mem.eql(u8, tname, "auto"))
                    .auto
                else if (std.mem.eql(u8, tname, "string"))
                    .string
                else if (std.mem.eql(u8, tname, "int") or std.mem.eql(u8, tname, "integer"))
                    .int
                else if (std.mem.eql(u8, tname, "float") or std.mem.eql(u8, tname, "number"))
                    .float
                else if (std.mem.eql(u8, tname, "bool") or std.mem.eql(u8, tname, "boolean"))
                    .boolean
                else if (std.mem.eql(u8, tname, "json"))
                    .json
                else
                    return error.Usage;
                try overrides_out.append(a, .{ .column = col, .kind = ct });
            } else return error.Usage;
        }
    }
    opts.type_overrides = overrides_out.items;
    return opts;
}

pub fn detectFormat(opts: ImportOptions) Format {
    if (opts.format != .auto) return opts.format;
    if (std.ascii.endsWithIgnoreCase(opts.path, ".csv")) return .csv;
    if (std.ascii.endsWithIgnoreCase(opts.path, ".tsv")) return .tsv;
    return .jsonl;
}

/// Streaming RFC 4180 CSV/TSV parser that consumes arbitrarily sized byte chunks
/// and emits complete records (handling CRLF, LF, CR, escaped `""`, and quoted newlines).
pub const CsvStreamParser = struct {
    delimiter: u8,
    state: State = .start_field,
    cur_field: std.ArrayList(u8) = .empty,
    cur_fields: std.ArrayList([]u8) = .empty,
    record_bytes: usize = 0,
    saw_first_byte: bool = false,
    bom_buf: [3]u8 = undefined,
    bom_len: usize = 0,

    const State = enum { start_field, unquoted, quoted, after_quote, cr_pending };

    pub fn init(delimiter: u8) CsvStreamParser {
        return .{ .delimiter = delimiter };
    }

    pub fn deinit(self: *CsvStreamParser, a: std.mem.Allocator) void {
        self.clearCurrent(a);
        self.cur_field.deinit(a);
        self.cur_fields.deinit(a);
    }

    fn clearCurrent(self: *CsvStreamParser, a: std.mem.Allocator) void {
        for (self.cur_fields.items) |f| a.free(f);
        self.cur_fields.clearRetainingCapacity();
        self.cur_field.clearRetainingCapacity();
        self.record_bytes = 0;
    }

    fn finishField(self: *CsvStreamParser, a: std.mem.Allocator) !void {
        const owned = try self.cur_field.toOwnedSlice(a);
        errdefer a.free(owned);
        try self.cur_fields.append(a, owned);
    }

    pub fn feedByte(
        self: *CsvStreamParser,
        a: std.mem.Allocator,
        byte: u8,
        records_out: *std.ArrayList([][]u8),
    ) !void {
        // Strip optional UTF-8 BOM (`EF BB BF`) at start of stream.
        if (!self.saw_first_byte) {
            self.bom_buf[self.bom_len] = byte;
            self.bom_len += 1;
            if (self.bom_len == 1 and byte == 0xEF) return;
            if (self.bom_len == 2 and self.bom_buf[0] == 0xEF and byte == 0xBB) return;
            if (self.bom_len == 3 and self.bom_buf[0] == 0xEF and self.bom_buf[1] == 0xBB and byte == 0xBF) {
                self.bom_len = 0;
                self.saw_first_byte = true;
                return;
            }
            self.saw_first_byte = true;
            const buffered = self.bom_len;
            self.bom_len = 0;
            for (self.bom_buf[0..buffered]) |b| try self.processByte(a, b, records_out);
            return;
        }
        try self.processByte(a, byte, records_out);
    }

    fn emitRecord(self: *CsvStreamParser, a: std.mem.Allocator, records_out: *std.ArrayList([][]u8)) !void {
        try self.finishField(a);
        // Skip completely blank lines (single empty field).
        if (self.cur_fields.items.len == 1 and self.cur_fields.items[0].len == 0) {
            self.clearCurrent(a);
            self.state = .start_field;
            return;
        }
        const rec = try self.cur_fields.toOwnedSlice(a);
        errdefer {
            for (rec) |f| a.free(f);
            a.free(rec);
        }
        try records_out.append(a, rec);
        self.record_bytes = 0;
        self.state = .start_field;
    }

    fn chargeRecordByte(self: *CsvStreamParser) !void {
        self.record_bytes += 1;
        if (self.record_bytes > max_record_bytes) return error.RecordTooLarge;
    }

    fn appendFieldByte(self: *CsvStreamParser, a: std.mem.Allocator, b: u8) !void {
        try self.chargeRecordByte();
        try self.cur_field.append(a, b);
    }

    fn processByte(
        self: *CsvStreamParser,
        a: std.mem.Allocator,
        b: u8,
        records_out: *std.ArrayList([][]u8),
    ) !void {
        switch (self.state) {
            .cr_pending => {
                self.state = .start_field;
                if (b == '\n') return;
                return self.processByte(a, b, records_out);
            },
            .start_field => {
                if (b == '"') {
                    try self.chargeRecordByte();
                    self.state = .quoted;
                } else if (b == self.delimiter) {
                    try self.chargeRecordByte();
                    try self.finishField(a);
                } else if (b == '\n') {
                    try self.emitRecord(a, records_out);
                } else if (b == '\r') {
                    try self.emitRecord(a, records_out);
                    self.state = .cr_pending;
                } else {
                    try self.appendFieldByte(a, b);
                    self.state = .unquoted;
                }
            },
            .unquoted => {
                if (b == self.delimiter) {
                    try self.chargeRecordByte();
                    try self.finishField(a);
                    self.state = .start_field;
                } else if (b == '\n') {
                    try self.emitRecord(a, records_out);
                } else if (b == '\r') {
                    try self.emitRecord(a, records_out);
                    self.state = .cr_pending;
                } else {
                    try self.appendFieldByte(a, b);
                }
            },
            .quoted => {
                if (b == '"') {
                    try self.chargeRecordByte();
                    self.state = .after_quote;
                } else {
                    try self.appendFieldByte(a, b);
                }
            },
            .after_quote => {
                if (b == '"') {
                    try self.appendFieldByte(a, '"');
                    self.state = .quoted;
                } else if (b == self.delimiter) {
                    try self.chargeRecordByte();
                    try self.finishField(a);
                    self.state = .start_field;
                } else if (b == '\n') {
                    try self.emitRecord(a, records_out);
                } else if (b == '\r') {
                    try self.emitRecord(a, records_out);
                    self.state = .cr_pending;
                } else {
                    // Lenient fallback for unescaped quotes inside a cell.
                    try self.appendFieldByte(a, '"');
                    try self.appendFieldByte(a, b);
                    self.state = .unquoted;
                }
            },
        }
    }

    pub fn finish(self: *CsvStreamParser, a: std.mem.Allocator, records_out: *std.ArrayList([][]u8)) !void {
        if (!self.saw_first_byte and self.bom_len > 0) {
            self.saw_first_byte = true;
            const buffered = self.bom_len;
            self.bom_len = 0;
            for (self.bom_buf[0..buffered]) |b| try self.processByte(a, b, records_out);
        }
        if (self.state == .quoted) return error.UnterminatedCsvQuote;
        if (self.cur_fields.items.len > 0 or self.cur_field.items.len > 0) {
            try self.emitRecord(a, records_out);
        }
    }
};

pub fn freeRecords(a: std.mem.Allocator, records: *std.ArrayList([][]u8)) void {
    for (records.items) |rec| {
        for (rec) |f| a.free(f);
        a.free(rec);
    }
    records.clearRetainingCapacity();
}

fn columnTypeFor(opts: ImportOptions, col: []const u8) ColumnType {
    for (opts.type_overrides) |ov| {
        if (std.mem.eql(u8, ov.column, col)) return ov.kind;
    }
    return .auto;
}

/// Opportunistically fetches collection schema to infer CSV/TSV column types automatically
/// (explicit `--type` CLI overrides always win; silently falls back to `.auto` if unavailable).
fn inferSchemaColumnTypes(
    a: std.mem.Allocator,
    client: *sdk.Client,
    domain: [16]u8,
    kind: []const u8,
    call_opts: sdk.CallOptions,
    overrides: *std.ArrayList(TypeOverride),
    owned_names: *std.ArrayList([]u8),
) void {
    const res = client.getCollectionSync(.{ .domain = domain, .kind = kind }, call_opts) catch return;
    defer res.release();
    const col = switch (res.value()) {
        .collection_get => |cg| cg.collection orelse return,
        .collection => |ci| ci,
        else => return,
    };
    var parsed = std.json.parseFromSlice(std.json.Value, a, col.schema_json, .{}) catch return;
    defer parsed.deinit();
    if (parsed.value != .object) return;
    const fields_v = parsed.value.object.get("fields") orelse return;
    if (fields_v != .array) return;
    for (fields_v.array.items) |fv| {
        if (fv != .object) continue;
        const nv = fv.object.get("name") orelse continue;
        const tv = fv.object.get("type") orelse continue;
        if (nv != .string or tv != .string) continue;
        // Never override an explicit CLI `--type` flag.
        var exists = false;
        for (overrides.items) |ov| {
            if (std.mem.eql(u8, ov.column, nv.string)) {
                exists = true;
                break;
            }
        }
        if (exists) continue;
        const ct: ColumnType = if (std.mem.eql(u8, tv.string, "u64") or std.mem.eql(u8, tv.string, "i64"))
            .int
        else if (std.mem.eql(u8, tv.string, "f64") or std.mem.eql(u8, tv.string, "f32"))
            .float
        else if (std.mem.eql(u8, tv.string, "boolean"))
            .boolean
        else if (std.mem.eql(u8, tv.string, "json") or std.mem.eql(u8, tv.string, "vector"))
            .json
        else
            .string;
        const dup_name = a.dupe(u8, nv.string) catch return;
        owned_names.append(a, dup_name) catch {
            a.free(dup_name);
            return;
        };
        overrides.append(a, .{ .column = dup_name, .kind = ct }) catch return;
    }
}

/// Strict RFC 8259 JSON number grammar: `-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?`.
fn isStrictJsonNumber(s: []const u8) bool {
    if (s.len == 0) return false;
    var i: usize = 0;
    if (s[i] == '-') {
        i += 1;
        if (i >= s.len) return false;
    }
    if (s[i] == '0') {
        i += 1;
    } else if (s[i] >= '1' and s[i] <= '9') {
        i += 1;
        while (i < s.len and s[i] >= '0' and s[i] <= '9') : (i += 1) {}
    } else {
        return false;
    }
    if (i < s.len and s[i] == '.') {
        i += 1;
        const frac_start = i;
        while (i < s.len and s[i] >= '0' and s[i] <= '9') : (i += 1) {}
        if (i == frac_start) return false;
    }
    if (i < s.len and (s[i] == 'e' or s[i] == 'E')) {
        i += 1;
        if (i < s.len and (s[i] == '+' or s[i] == '-')) i += 1;
        const exp_start = i;
        while (i < s.len and s[i] >= '0' and s[i] <= '9') : (i += 1) {}
        if (i == exp_start) return false;
    }
    return i == s.len;
}

/// Direct zero-copy CSV/TSV cell -> canonical `wire.values.Value` converter (0 stringify/reparse).
fn csvCellToWireValue(
    scratch: std.mem.Allocator,
    raw: []const u8,
    col_type: ColumnType,
    left_nodes: *usize,
    max_depth: usize,
) !wire.values.Value {
    if (left_nodes.* == 0) return error.ValueLimitExceeded;
    const trimmed = std.mem.trim(u8, raw, " \t");
    switch (col_type) {
        .string => {
            left_nodes.* -= 1;
            return .{ .string = raw };
        },
        .boolean => {
            left_nodes.* -= 1;
            if (std.ascii.eqlIgnoreCase(trimmed, "true") or std.mem.eql(u8, trimmed, "1")) {
                return .{ .bool = true };
            } else if (std.ascii.eqlIgnoreCase(trimmed, "false") or std.mem.eql(u8, trimmed, "0")) {
                return .{ .bool = false };
            } else return error.InvalidCsvValue;
        },
        .int => {
            left_nodes.* -= 1;
            if (std.mem.indexOfScalar(u8, trimmed, '_') != null) return error.InvalidCsvValue;
            var nb: [32]u8 = undefined;
            if (std.fmt.parseInt(i64, trimmed, 10)) |v| {
                const s = std.fmt.bufPrint(&nb, "{d}", .{v}) catch unreachable;
                return wire.json.parseNumberValue(scratch, s);
            } else |_| if (std.fmt.parseInt(u64, trimmed, 10)) |v| {
                const s = std.fmt.bufPrint(&nb, "{d}", .{v}) catch unreachable;
                return wire.json.parseNumberValue(scratch, s);
            } else |_| return error.InvalidCsvValue;
        },
        .float => {
            left_nodes.* -= 1;
            if (std.mem.indexOfScalar(u8, trimmed, '_') != null) return error.InvalidCsvValue;
            if (std.mem.indexOf(u8, trimmed, "0x") != null or std.mem.indexOf(u8, trimmed, "0X") != null) return error.InvalidCsvValue;
            const fv = std.fmt.parseFloat(f64, trimmed) catch return error.InvalidCsvValue;
            if (!std.math.isFinite(fv)) return error.InvalidCsvValue;
            if (isStrictJsonNumber(trimmed)) {
                return wire.json.parseNumberValue(scratch, trimmed);
            }
            var nb: [64]u8 = undefined;
            const s = std.fmt.bufPrint(&nb, "{e}", .{fv}) catch return error.InvalidCsvValue;
            return wire.json.parseNumberValue(scratch, s);
        },
        .json => {
            if (trimmed.len == 0) {
                left_nodes.* -= 1;
                return .null;
            }
            const parsed = json_fmt.parseStrictValueBorrowed(scratch, trimmed) catch return error.InvalidCsvValue;
            return wire.json.convertValueWithBudget(scratch, parsed, left_nodes, 2, max_depth, false);
        },
        .auto => {
            left_nodes.* -= 1;
            if (trimmed.len == 0) return .{ .string = "" };
            if (std.mem.eql(u8, trimmed, "true")) return .{ .bool = true };
            if (std.mem.eql(u8, trimmed, "false")) return .{ .bool = false };
            if (isStrictJsonNumber(trimmed)) {
                if (std.fmt.parseInt(i64, trimmed, 10)) |_| {
                    return wire.json.parseNumberValue(scratch, trimmed);
                } else |_| if (std.fmt.parseInt(u64, trimmed, 10)) |_| {
                    return wire.json.parseNumberValue(scratch, trimmed);
                } else |_| {}
                if (std.mem.indexOfAny(u8, trimmed, ".eE") != null) {
                    if (std.fmt.parseFloat(f64, trimmed)) |fv| {
                        if (std.math.isFinite(fv)) {
                            return wire.json.parseNumberValue(scratch, trimmed);
                        }
                    } else |_| {}
                }
            }
            return .{ .string = raw };
        },
    }
}

/// Converts a single CSV/TSV record directly into `dsl.ParsedBulkValue` (`header` +
/// canonical `wire.values.Value`) inside `scratch` with zero JSON stringify/re-parse!
pub fn buildCsvBulkValue(
    scratch: std.mem.Allocator,
    domain: [16]u8,
    headers: []const []const u8,
    row: []const []const u8,
    row_num: u64,
    opts: ImportOptions,
    limits: wire.values.Limits,
    key_buf: *std.ArrayList(u8),
) !dsl.ParsedBulkValue {
    const kind = opts.kind orelse return error.MissingKind;
    key_buf.clearRetainingCapacity();

    var key_col_idx: ?usize = null;
    if (!opts.auto_key) {
        for (headers, 0..) |h, idx| {
            if (std.mem.eql(u8, h, opts.key_field)) {
                key_col_idx = idx;
                break;
            }
        }
        if (key_col_idx == null and std.mem.eql(u8, opts.key_field, "key")) {
            for (headers, 0..) |h, idx| {
                if (std.mem.eql(u8, h, "_key") or std.mem.eql(u8, h, "id")) {
                    key_col_idx = idx;
                    break;
                }
            }
        }
        if (key_col_idx) |ki| {
            if (ki >= row.len) return error.MissingKey;
            const raw_k = std.mem.trim(u8, row[ki], " \t");
            if (raw_k.len == 0) return error.MissingKey;
            try key_buf.appendSlice(scratch, raw_k);
        } else {
            return error.MissingKeyColumn;
        }
    } else {
        var kb: [96]u8 = undefined;
        const gen = std.fmt.bufPrint(&kb, "{s}-{d}", .{ opts.key_prefix, row_num }) catch return error.InvalidKey;
        try key_buf.appendSlice(scratch, gen);
    }

    const header = wire.types.MutationHeader{
        .domain = domain,
        .operation = opts.default_op,
        .key = .{ .kind = kind, .key = key_buf.items },
        .existence = opts.default_existence,
    };
    if (opts.default_op == .delete) {
        return .{ .header = header, .body = null };
    }

    if (limits.nodes < 2 or limits.depth < 2) return error.ValueLimitExceeded;
    var left_nodes = limits.nodes - 2; // root object + "fields" object
    const count = @min(headers.len, row.len);
    var field_entries: std.ArrayList(wire.values.Entry) = .empty;
    for (0..count) |ci| {
        if (key_col_idx != null and ci == key_col_idx.? and !std.mem.eql(u8, headers[ci], "id")) continue;
        const col_name = headers[ci];
        if (col_name.len == 0) continue;
        const raw_val = row[ci];
        const ct = columnTypeFor(opts, col_name);
        if (raw_val.len == 0 and ct != .string) continue;
        const val = try csvCellToWireValue(scratch, raw_val, ct, &left_nodes, limits.depth);
        try field_entries.append(scratch, .{ .key = col_name, .value = val });
    }
    if (field_entries.items.len == 0) return error.MissingBody;
    std.mem.sort(wire.values.Entry, field_entries.items, {}, struct {
        fn less(_: void, x: wire.values.Entry, y: wire.values.Entry) bool {
            return std.mem.order(u8, x.key, y.key) == .lt;
        }
    }.less);
    for (1..field_entries.items.len) |i| {
        if (std.mem.eql(u8, field_entries.items[i - 1].key, field_entries.items[i].key)) {
            return error.DuplicateKey;
        }
    }
    const root_entries = try scratch.alloc(wire.values.Entry, 1);
    root_entries[0] = .{ .key = "fields", .value = .{ .object = .{ .entries = field_entries.items } } };
    return .{ .header = header, .body = .{ .object = .{ .entries = root_entries } } };
}

fn isReservedBulkKey(k: []const u8) bool {
    const reserved = [_][]const u8{
        "op",
        "kind",
        "key",
        "existence",
        "revision",
        "incarnation",
        "schema_constraint",
        "fields",
        "references",
        "clear",
        "reference_edits",
        "ttl_ms",
        "expires_at_ms",
    };
    for (reserved) |rk| if (std.mem.eql(u8, k, rk)) return true;
    return false;
}

fn extractJsonlKey(
    alloc: std.mem.Allocator,
    o: std.json.ObjectMap,
    row_num: u64,
    opts: ImportOptions,
    key_buf: *std.ArrayList(u8),
    consumed_key_name: *?[]const u8,
) !void {
    key_buf.clearRetainingCapacity();
    consumed_key_name.* = null;
    if (opts.auto_key) {
        var kb: [96]u8 = undefined;
        const gen = std.fmt.bufPrint(&kb, "{s}-{d}", .{ opts.key_prefix, row_num }) catch return error.InvalidKey;
        try key_buf.appendSlice(alloc, gen);
        return;
    }
    const default_candidates = [_][]const u8{ "key", "_key", "id" };
    const explicit_candidates = [_][]const u8{opts.key_field};
    const candidates: []const []const u8 = if (std.mem.eql(u8, opts.key_field, "key"))
        &default_candidates
    else
        &explicit_candidates;
    for (candidates) |cname| {
        if (o.get(cname)) |kv| {
            switch (kv) {
                .string => |s| if (s.len > 0) {
                    try key_buf.appendSlice(alloc, s);
                    consumed_key_name.* = cname;
                    return;
                },
                .integer => |iv| {
                    var nb: [32]u8 = undefined;
                    const s = std.fmt.bufPrint(&nb, "{d}", .{iv}) catch return error.InvalidKey;
                    try key_buf.appendSlice(alloc, s);
                    consumed_key_name.* = cname;
                    return;
                },
                .number_string => |ns| if (ns.len > 0) {
                    try key_buf.appendSlice(alloc, ns);
                    consumed_key_name.* = cname;
                    return;
                },
                else => {},
            }
        }
    }
    return error.MissingKey;
}

fn hasCanonicalBulkBody(o: std.json.ObjectMap, op: wire.types.Operation) bool {
    if (op == .delete) return true;
    if (o.get("fields")) |fv| if (fv == .object) return true;
    if (o.get("references")) |rv| if (rv == .object) return true;
    if (o.get("clear")) |cv| if (cv == .array) return true;
    if (o.get("reference_edits")) |rev| if (rev == .array) return true;
    return false;
}

/// Zero-copy JSONL line -> `dsl.ParsedBulkValue` compiler (1 JSON parse, 0 stringify, 0 re-parse).
/// Supports BOTH canonical objects (`{key/_key, fields, references, clear, ...}`) AND flat
/// shorthand objects (`{_key: "doc-1", id: 99, title: "Hi", ttl_ms: 60000}`) losslessly!
pub fn buildJsonlBulkValue(
    scratch: std.mem.Allocator,
    domain: [16]u8,
    line: []const u8,
    row_num: u64,
    opts: ImportOptions,
    limits: wire.values.Limits,
    key_buf: *std.ArrayList(u8),
    kind_buf: *std.ArrayList(u8),
) !dsl.ParsedBulkValue {
    const parsed_val = try json_fmt.parseStrictValueBorrowed(scratch, line);
    if (parsed_val != .object) return error.InvalidBulkItem;
    const o = parsed_val.object;

    const op: wire.types.Operation = if (o.get("op")) |ov| blk_op: {
        if (ov != .string) return error.InvalidBulkItem;
        if (std.mem.eql(u8, ov.string, "put")) break :blk_op .put;
        if (std.mem.eql(u8, ov.string, "patch")) break :blk_op .patch;
        if (std.mem.eql(u8, ov.string, "delete")) break :blk_op .delete;
        return error.InvalidBulkItem;
    } else opts.default_op;

    const kind_s: []const u8 = if (o.get("kind")) |kv| blk_k: {
        if (kv != .string or kv.string.len == 0) return error.InvalidBulkItem;
        break :blk_k kv.string;
    } else opts.kind orelse return error.MissingKind;

    kind_buf.clearRetainingCapacity();
    try kind_buf.appendSlice(scratch, kind_s);

    var consumed_key_name: ?[]const u8 = null;
    try extractJsonlKey(scratch, o, row_num, opts, key_buf, &consumed_key_name);

    var header = wire.types.MutationHeader{
        .domain = domain,
        .operation = op,
        .key = .{ .kind = kind_buf.items, .key = key_buf.items },
        .existence = opts.default_existence,
    };
    if (o.get("existence")) |ev| {
        if (ev != .string) return error.InvalidBulkItem;
        header.existence = std.meta.stringToEnum(wire.types.Existence, ev.string) orelse return error.InvalidBulkItem;
    }
    if (o.get("revision")) |rv| {
        if (rv != .string) return error.InvalidBulkItem;
        header.revision = try json_fmt.decodeHexFixed(32, rv.string);
    }
    if (o.get("incarnation")) |iv| {
        if (iv != .string) return error.InvalidBulkItem;
        header.incarnation = try json_fmt.decodeHexFixed(32, iv.string);
    }
    if (o.get("schema_constraint")) |sv| {
        if (sv != .string) return error.InvalidBulkItem;
        header.schema_constraint = try json_fmt.decodeHexFixed(32, sv.string);
    }
    if (op == .delete) return .{ .header = header, .body = null };

    const canonical_keys = [_][]const u8{ "clear", "expires_at_ms", "fields", "reference_edits", "references", "ttl_ms" };
    if (limits.nodes == 0) return error.ValueLimitExceeded;
    var left_nodes = limits.nodes - 1;

    if (hasCanonicalBulkBody(o, op)) {
        var root_entries: std.ArrayList(wire.values.Entry) = .empty;
        for (canonical_keys) |bk| {
            if (o.get(bk)) |bv| {
                const converted = try wire.json.convertValueWithBudget(scratch, bv, &left_nodes, 1, limits.depth, false);
                try root_entries.append(scratch, .{ .key = bk, .value = converted });
            }
        }
        if (root_entries.items.len == 0) return error.MissingBody;
        return .{ .header = header, .body = .{ .object = .{ .entries = root_entries.items } } };
    }

    // Flat shorthand object: wrap all non-reserved properties directly under `"fields"` without dropping `id`.
    if (left_nodes == 0 or limits.depth < 1) return error.ValueLimitExceeded;
    left_nodes -= 1; // `"fields"` object node
    var field_entries: std.ArrayList(wire.values.Entry) = .empty;
    var it = o.iterator();
    while (it.next()) |entry| {
        const k = entry.key_ptr.*;
        if (isReservedBulkKey(k)) continue;
        // Strip the consumed key property consistently with CSV (`!eql(ck, "id")` preserves user `id`).
        if (consumed_key_name) |ck| {
            if (std.mem.eql(u8, k, ck) and !std.mem.eql(u8, ck, "id")) continue;
        }
        const converted = try wire.json.convertValueWithBudget(scratch, entry.value_ptr.*, &left_nodes, 2, limits.depth, false);
        try field_entries.append(scratch, .{ .key = k, .value = converted });
    }
    std.mem.sort(wire.values.Entry, field_entries.items, {}, struct {
        fn less(_: void, x: wire.values.Entry, y: wire.values.Entry) bool {
            return std.mem.order(u8, x.key, y.key) == .lt;
        }
    }.less);

    var root_entries: std.ArrayList(wire.values.Entry) = .empty;
    var has_extra = false;
    for (canonical_keys) |bk| {
        if (std.mem.eql(u8, bk, "fields")) {
            try root_entries.append(scratch, .{ .key = "fields", .value = .{ .object = .{ .entries = field_entries.items } } });
        } else if (o.get(bk)) |bv| {
            const converted = try wire.json.convertValueWithBudget(scratch, bv, &left_nodes, 1, limits.depth, false);
            try root_entries.append(scratch, .{ .key = bk, .value = converted });
            has_extra = true;
        }
    }
    if (field_entries.items.len == 0 and !has_extra) return error.MissingBody;
    return .{ .header = header, .body = .{ .object = .{ .entries = root_entries.items } } };
}

pub fn runImport(
    a: std.mem.Allocator,
    io: std.Io,
    client: *sdk.Client,
    input_bytes: usize,
    response_bytes: usize,
    deadline_ns: u64,
    args: []const []const u8,
    out: *std.Io.Writer,
) !void {
    var overrides: std.ArrayList(TypeOverride) = .empty;
    defer overrides.deinit(a);
    var inferred_names: std.ArrayList([]u8) = .empty;
    defer {
        for (inferred_names.items) |n| a.free(n);
        inferred_names.deinit(a);
    }
    var opts = try parseArgs(a, args, &overrides);
    const format = detectFormat(opts);
    const delimiter: u8 = opts.delimiter orelse (if (format == .tsv) '\t' else ',');

    const domain = try client.domain();
    const start_ns = std.Io.Clock.awake.now(io).nanoseconds;

    const file = try std.Io.Dir.cwd().openFile(io, opts.path, .{});
    defer file.close(io);

    var session_id: [16]u8 = undefined;
    if (opts.explicit_id) |eid| {
        session_id = eid;
    } else {
        try io.randomSecure(&session_id);
    }

    const call_opts = sdk.CallOptions{ .response_bytes = response_bytes, .deadline_ns = deadline_ns };
    var seen_kinds_owned: std.ArrayList([]u8) = .empty;
    defer {
        for (seen_kinds_owned.items) |k| a.free(k);
        seen_kinds_owned.deinit(a);
    }
    var seen_kinds_slices: std.ArrayList([]const u8) = .empty;
    defer seen_kinds_slices.deinit(a);

    if (format != .jsonl) {
        const csv_kind = opts.kind orelse return error.MissingKind;
        inferSchemaColumnTypes(a, client, domain, csv_kind, call_opts, &overrides, &inferred_names);
        opts.type_overrides = overrides.items;
        try seen_kinds_owned.ensureUnusedCapacity(a, 1);
        try seen_kinds_slices.ensureUnusedCapacity(a, 1);
        const kd = try a.dupe(u8, csv_kind);
        seen_kinds_owned.appendAssumeCapacity(kd);
        seen_kinds_slices.appendAssumeCapacity(kd);
    } else if (opts.kind) |k| {
        try seen_kinds_owned.ensureUnusedCapacity(a, 1);
        try seen_kinds_slices.ensureUnusedCapacity(a, 1);
        const kd = try a.dupe(u8, k);
        seen_kinds_owned.appendAssumeCapacity(kd);
        seen_kinds_slices.appendAssumeCapacity(kd);
    }

    var began = false;
    var sealed = false;
    var pipe = sdk.IngestPipeline.init(io, client, .{ .id = @splat(0), .epoch = 0 }, @splat(0), 1, false);

    // LIFO unwind order: `pipe.deinit()` runs FIRST to cancel/drain all in-flight slots
    // and refresh `pipe.handle` BEFORE sending synchronous `cancel_ingest` on error.
    defer if (began and !sealed and opts.explicit_id == null) {
        var creq: ?*sdk.Request = sdk.Request.ingest(client.environment(), .{ .cancel = pipe.handle }, input_bytes) catch null;
        if (creq != null) {
            defer if (creq) |r| r.release();
            if (client.callSync(&creq, call_opts)) |cres| cres.release() else |_| {}
        }
    };
    defer pipe.deinit();

    const page = try sdk.IngestPage.create(client.environment(), input_bytes, client.defaultValueLimits());
    defer page.destroy();

    var rejected_samples: std.ArrayList(RejectedSample) = .empty;
    defer rejected_samples.deinit(a);

    const Flusher = struct {
        a: std.mem.Allocator,
        client: *sdk.Client,
        domain: [16]u8,
        input_bytes: usize,
        session_id: [16]u8,
        concurrency: u32,
        call_opts: sdk.CallOptions,
        page: *sdk.IngestPage,
        pipe: *sdk.IngestPipeline,
        began: *bool,
        seen_kinds_owned: *std.ArrayList([]u8),
        seen_kinds_slices: *std.ArrayList([]const u8),
        page_ordinal: u64 = 0,
        page_first: u64 = 0,
        total_items: u64 = 0,
        rejected_samples: *std.ArrayList(RejectedSample),

        fn noteKind(f: *@This(), kind: []const u8) !void {
            if (f.began.*) return;
            for (f.seen_kinds_slices.items) |ek| {
                if (std.mem.eql(u8, ek, kind)) return;
            }
            if (f.seen_kinds_slices.items.len >= 16) return;
            try f.seen_kinds_owned.ensureUnusedCapacity(f.a, 1);
            try f.seen_kinds_slices.ensureUnusedCapacity(f.a, 1);
            const dup = try f.a.dupe(u8, kind);
            f.seen_kinds_owned.appendAssumeCapacity(dup);
            f.seen_kinds_slices.appendAssumeCapacity(dup);
        }

        fn ensureBegan(f: *@This()) !void {
            if (f.began.*) return;
            if (f.seen_kinds_slices.items.len == 0) return error.MissingKind;
            var req: ?*sdk.Request = try sdk.Request.ingest(
                f.client.environment(),
                .{ .begin = .{ .id = f.session_id, .kinds = f.seen_kinds_slices.items } },
                f.input_bytes,
            );
            defer if (req) |r| r.release();
            const res = try f.client.callSync(&req, f.call_opts);
            defer res.release();
            switch (res.value()) {
                .ingest => |prog| {
                    if (prog.decision != .accepted or prog.phase != .open) return error.IngestBeginRejected;
                    f.pipe.handle = prog.handle;
                    f.pipe.chain = prog.chain;
                    f.pipe.setWindow(@min(f.concurrency, @max(prog.append_slots, 1)));
                    f.began.* = true;
                },
                else => return error.IngestBeginRejected,
            }
        }

        fn drainOldest(f: *@This()) !void {
            switch (f.pipe.drainOldest()) {
                .accepted => |a_ev| {
                    defer a_ev.result.release();
                    if (a_ev.progress.phase == .failed or a_ev.progress.phase == .cancelled) {
                        return error.IngestAppendFailed;
                    }
                    for (a_ev.progress.results) |it| {
                        if (it.status == .applied) continue;
                        if (f.rejected_samples.items.len >= max_rejected_samples) break;
                        var rej_name: ?[]const u8 = null;
                        if (it.outcome(f.domain) catch null) |oc| {
                            if (oc == .rejected) rej_name = @tagName(oc.rejected);
                        }
                        try f.rejected_samples.append(f.a, .{
                            .ordinal = it.ordinal,
                            .status = @tagName(it.status),
                            .rejection = rej_name,
                        });
                    }
                },
                .rejected_progress => |r_ev| {
                    r_ev.result.release();
                    return error.IngestAppendFailed;
                },
                .completion => |comp| switch (comp) {
                    .transport => return error.RemoteTransportFailure,
                    .result => |res| {
                        res.release();
                        return error.IngestAppendFailed;
                    },
                },
                .missing_completion => return error.RemoteTransportFailure,
            }
        }

        fn flushPage(f: *@This()) !void {
            if (f.page.count() == 0) return;
            try f.ensureBegan();
            const flushed = f.page.count();
            var req: ?*sdk.Request = try sdk.Request.fromIngestPage(f.page, .{
                .handle = f.pipe.handle,
                .page = f.page_ordinal,
                .first = f.page_first,
            });
            defer if (req) |r| r.release();
            if (f.pipe.isFull()) try f.drainOldest();
            while (!try f.pipe.trySubmit(&req, f.call_opts)) {
                try f.drainOldest();
            }
            f.page_ordinal += 1;
            f.page_first += flushed;
            f.page.clear();
        }

        fn pushValue(f: *@This(), item: dsl.ParsedBulkValue, batch_size: u32) !void {
            try f.noteKind(item.header.key.kind);
            const mut = sdk.Request.MutationInput{
                .header = item.header,
                .body = if (item.body) |*v| v else null,
            };
            if (!try f.page.append(mut)) {
                if (f.page.count() == 0) return error.ItemTooLarge;
                try f.flushPage();
                if (!try f.page.append(mut)) return error.ItemTooLarge;
            }
            f.total_items += 1;
            if (f.page.count() >= batch_size) try f.flushPage();
        }
    };

    var flusher = Flusher{
        .a = a,
        .client = client,
        .domain = domain,
        .input_bytes = input_bytes,
        .session_id = session_id,
        .concurrency = opts.concurrency,
        .call_opts = call_opts,
        .page = page,
        .pipe = &pipe,
        .began = &began,
        .seen_kinds_owned = &seen_kinds_owned,
        .seen_kinds_slices = &seen_kinds_slices,
        .rejected_samples = &rejected_samples,
    };

    const vlimits = client.defaultValueLimits();
    var item_scratch = std.heap.ArenaAllocator.init(a);
    defer item_scratch.deinit();

    var chunk_buf: [read_chunk_bytes]u8 = undefined;
    var file_offset: u64 = 0;
    var row_num: u64 = 0;

    if (format == .jsonl) {
        var line_buf: std.ArrayList(u8) = .empty;
        defer line_buf.deinit(a);
        const emitJsonlLine = struct {
            fn run(
                scratch_arena: *std.heap.ArenaAllocator,
                dom: [16]u8,
                raw_line: []const u8,
                rn: *u64,
                imp_opts: ImportOptions,
                vl: wire.values.Limits,
                fl: *Flusher,
            ) !void {
                const tr = std.mem.trim(u8, raw_line, " \t\r");
                if (tr.len == 0) return;
                defer _ = scratch_arena.reset(.{ .retain_with_limit = 64 * 1024 });
                const sa = scratch_arena.allocator();
                var kb: std.ArrayList(u8) = .empty;
                var kind_b: std.ArrayList(u8) = .empty;
                rn.* += 1;
                const pv = try buildJsonlBulkValue(sa, dom, tr, rn.*, imp_opts, vl, &kb, &kind_b);
                try fl.pushValue(pv, imp_opts.batch_size);
            }
        }.run;

        while (true) {
            const n = try file.readPositional(io, &.{&chunk_buf}, file_offset);
            if (n == 0) break;
            file_offset += n;
            var rem: []const u8 = chunk_buf[0..n];
            // Strip optional UTF-8 BOM on the very first chunk.
            if (file_offset == n and rem.len >= 3 and rem[0] == 0xEF and rem[1] == 0xBB and rem[2] == 0xBF) {
                rem = rem[3..];
            }
            while (rem.len != 0) {
                if (std.mem.indexOfScalar(u8, rem, '\n')) |nl| {
                    const seg = rem[0..nl];
                    rem = rem[nl + 1 ..];
                    if (line_buf.items.len == 0) {
                        if (seg.len > max_record_bytes) return error.RecordTooLarge;
                        try emitJsonlLine(&item_scratch, domain, seg, &row_num, opts, vlimits, &flusher);
                    } else {
                        if (line_buf.items.len + seg.len > max_record_bytes) return error.RecordTooLarge;
                        try line_buf.appendSlice(a, seg);
                        try emitJsonlLine(&item_scratch, domain, line_buf.items, &row_num, opts, vlimits, &flusher);
                        line_buf.clearRetainingCapacity();
                    }
                } else {
                    if (line_buf.items.len + rem.len > max_record_bytes) return error.RecordTooLarge;
                    try line_buf.appendSlice(a, rem);
                    break;
                }
            }
        }
        if (line_buf.items.len != 0) {
            try emitJsonlLine(&item_scratch, domain, line_buf.items, &row_num, opts, vlimits, &flusher);
        }
    } else {
        var parser = CsvStreamParser.init(delimiter);
        defer parser.deinit(a);
        var records: std.ArrayList([][]u8) = .empty;
        defer {
            freeRecords(a, &records);
            records.deinit(a);
        }
        var headers: std.ArrayList([]u8) = .empty;
        defer {
            for (headers.items) |h| a.free(h);
            headers.deinit(a);
        }

        const processRecords = struct {
            fn run(
                alloc: std.mem.Allocator,
                scratch_arena: *std.heap.ArenaAllocator,
                dom: [16]u8,
                imp_opts: ImportOptions,
                vl: wire.values.Limits,
                hdrs: *std.ArrayList([]u8),
                recs: *std.ArrayList([][]u8),
                rn: *u64,
                fl: *Flusher,
            ) !void {
                for (recs.items) |rec| {
                    if (hdrs.items.len == 0) {
                        if (imp_opts.has_header) {
                            for (rec) |cell| {
                                try hdrs.append(alloc, try alloc.dupe(u8, std.mem.trim(u8, cell, " \t")));
                            }
                            continue;
                        } else {
                            for (0..rec.len) |ci| {
                                var cb: [24]u8 = undefined;
                                const cname = std.fmt.bufPrint(&cb, "col_{d}", .{ci}) catch unreachable;
                                try hdrs.append(alloc, try alloc.dupe(u8, cname));
                            }
                        }
                    }
                    defer _ = scratch_arena.reset(.{ .retain_with_limit = 64 * 1024 });
                    var kb: std.ArrayList(u8) = .empty;
                    rn.* += 1;
                    const pv = try buildCsvBulkValue(scratch_arena.allocator(), dom, hdrs.items, rec, rn.*, imp_opts, vl, &kb);
                    try fl.pushValue(pv, imp_opts.batch_size);
                }
                freeRecords(alloc, recs);
            }
        }.run;

        while (true) {
            const n = try file.readPositional(io, &.{&chunk_buf}, file_offset);
            if (n == 0) break;
            file_offset += n;
            for (chunk_buf[0..n]) |b| {
                try parser.feedByte(a, b, &records);
                if (records.items.len >= 64) {
                    try processRecords(a, &item_scratch, domain, opts, vlimits, &headers, &records, &row_num, &flusher);
                }
            }
        }
        try parser.finish(a, &records);
        try processRecords(a, &item_scratch, domain, opts, vlimits, &headers, &records, &row_num, &flusher);
    }

    if (flusher.total_items == 0) return error.EmptyInput;
    try flusher.flushPage();
    while (pipe.hasInFlight()) try flusher.drainOldest();

    var seal_req: ?*sdk.Request = try sdk.Request.ingest(
        client.environment(),
        .{ .seal = .{ .handle = pipe.handle, .pages = flusher.page_ordinal, .items = flusher.total_items, .digest = pipe.chain } },
        input_bytes,
    );
    defer if (seal_req) |r| r.release();
    const seal_res = try client.callSync(&seal_req, call_opts);
    defer seal_res.release();
    const final_prog = switch (seal_res.value()) {
        .ingest => |p| p,
        else => return error.IngestSealFailed,
    };
    sealed = true;

    const end_ns = std.Io.Clock.awake.now(io).nanoseconds;
    const elapsed_ms: u64 = if (end_ns > start_ns) @intCast(@divTrunc(end_ns - start_ns, std.time.ns_per_ms)) else 0;
    const rejected_count: u64 = final_prog.terminal -| final_prog.succeeded;

    var id_hex_buf: [32]u8 = undefined;
    const id_hex = json_fmt.encodeHexBuf(&id_hex_buf, &final_prog.handle.id);
    try out.print(
        "{{\"id\":\"{s}\",\"phase\":\"{s}\",\"decision\":\"{s}\",\"pages\":{d},\"received\":{d},\"terminal\":{d},\"succeeded\":{d},\"rejected\":{d},\"elapsed_ms\":{d}",
        .{
            id_hex,
            @tagName(final_prog.phase),
            @tagName(final_prog.decision),
            final_prog.pages,
            final_prog.received,
            final_prog.terminal,
            final_prog.succeeded,
            rejected_count,
            elapsed_ms,
        },
    );
    if (rejected_samples.items.len != 0) {
        try out.writeAll(",\"rejected_samples\":[");
        for (rejected_samples.items, 0..) |rs, ri| {
            if (ri != 0) try out.writeByte(',');
            try out.print("{{\"ordinal\":{d},\"status\":", .{rs.ordinal});
            try json_fmt.writeJsonString(out, rs.status);
            if (rs.rejection) |rj| {
                try out.writeAll(",\"rejection\":");
                try json_fmt.writeJsonString(out, rj);
            }
            try out.writeByte('}');
        }
        try out.writeByte(']');
    }
    try out.writeAll("}\n");

    if (final_prog.decision != .accepted or final_prog.phase != .sealed) return error.IngestSealFailed;
    if (rejected_count != 0) return error.IngestPartialFailure;
}

test "CLI import RFC 4180 CSV/TSV streaming parser handles BOM, CRLF, escaped quotes, embedded newlines, and lossless JSONL" {
    const a = std.testing.allocator;
    const dom: [16]u8 = @splat(0x55);

    // 1. Streaming RFC 4180 CSV fed 1 byte at a time (UTF-8 BOM + CRLF + quoted newline + escaped quote + leading-zero string)
    const csv_data = "\xEF\xBB\xBFkey,title,views,zip,active\r\n\"d1\",\"Hello, \"\"World\"\"\r\nLine2\",42,01234,true\r\nd2,Plain,0,94107,false\r\n";
    var parser = CsvStreamParser.init(',');
    defer parser.deinit(a);
    var recs: std.ArrayList([][]u8) = .empty;
    defer {
        freeRecords(a, &recs);
        recs.deinit(a);
    }
    for (csv_data) |b| try parser.feedByte(a, b, &recs);
    try parser.finish(a, &recs);

    try std.testing.expectEqual(@as(usize, 3), recs.items.len);
    try std.testing.expectEqualStrings("key", recs.items[0][0]);
    try std.testing.expectEqualStrings("d1", recs.items[1][0]);
    try std.testing.expectEqualStrings("Hello, \"World\"\r\nLine2", recs.items[1][1]);
    try std.testing.expectEqualStrings("01234", recs.items[1][3]);

    var scratch = std.heap.ArenaAllocator.init(a);
    defer scratch.deinit();
    const sa = scratch.allocator();
    const zlimits = wire.values.Limits{ .nodes = 128, .depth = 8 };
    var kb: std.ArrayList(u8) = .empty;
    var kind_b: std.ArrayList(u8) = .empty;

    // 1b. Zero-copy `buildCsvBulkValue` produces canonical sorted `wire.values.Value` without JSON stringify/reparse!
    const csv_opts = ImportOptions{ .path = "in.csv", .kind = "article" };
    const pv_csv = try buildCsvBulkValue(sa, dom, recs.items[0], recs.items[1], 1, csv_opts, zlimits, &kb);
    try std.testing.expectEqualStrings("article", pv_csv.header.key.kind);
    try std.testing.expectEqualStrings("d1", pv_csv.header.key.key);
    const csv_f = pv_csv.body.?.object.get("fields").?.object;
    try std.testing.expectEqualStrings("01234", csv_f.get("zip").?.string);
    try std.testing.expectEqualStrings("42", csv_f.get("views").?.decimal.coefficient);
    try std.testing.expectEqual(true, csv_f.get("active").?.bool);

    // 2. Strict RFC 8259 JSON number coercion: `+1234567890`, `2025_01`, `.5`, `5.`, `0x1p2`, `007`
    //    produce canonical typed wire values cleanly.
    {
        const headers = [_][]const u8{ "key", "phone", "code", "half", "dot_end", "hex", "int_pad", "flt_dot" };
        const row = [_][]const u8{ "k-edge", "+1234567890", "2025_01", ".5", "5.", "0x1p2", "007", ".5" };
        const ovs = [_]TypeOverride{
            .{ .column = "int_pad", .kind = .int },
            .{ .column = "flt_dot", .kind = .float },
        };
        const edge_opts = ImportOptions{ .path = "edge.csv", .kind = "article", .type_overrides = &ovs };
        const pv_edge = try buildCsvBulkValue(sa, dom, &headers, &row, 1, edge_opts, zlimits, &kb);
        const ef = pv_edge.body.?.object.get("fields").?.object;
        try std.testing.expectEqualStrings("+1234567890", ef.get("phone").?.string);
        try std.testing.expectEqualStrings("2025_01", ef.get("code").?.string);
        try std.testing.expectEqualStrings(".5", ef.get("half").?.string);
        try std.testing.expectEqualStrings("5.", ef.get("dot_end").?.string);
        try std.testing.expectEqualStrings("0x1p2", ef.get("hex").?.string);
        try std.testing.expectEqualStrings("7", ef.get("int_pad").?.decimal.coefficient);
        try std.testing.expectEqualStrings("5", ef.get("flt_dot").?.decimal.coefficient);
        try std.testing.expectEqualStrings("-1", ef.get("flt_dot").?.decimal.exponent);
    }

    // 3. Flat JSONL preserves user `id` field when `_key` is supplied, keeps TTL, and strips custom `--key-field` consistently with CSV (`ZS-378`).
    {
        const jline = "{\"_key\":\"doc-9\",\"id\":999,\"title\":\"Lossless\",\"ttl_ms\":60000}";
        const pv2 = try buildJsonlBulkValue(sa, dom, jline, 1, .{ .path = "in.jsonl", .kind = "article" }, zlimits, &kb, &kind_b);
        try std.testing.expectEqualStrings("doc-9", pv2.header.key.key);
        const f2 = pv2.body.?.object.get("fields").?.object;
        try std.testing.expectEqualStrings("999", f2.get("id").?.decimal.coefficient);
        try std.testing.expect(f2.get("_key") == null);
        try std.testing.expectEqualStrings("6", pv2.body.?.object.get("ttl_ms").?.decimal.coefficient);
        try std.testing.expectEqualStrings("4", pv2.body.?.object.get("ttl_ms").?.decimal.exponent);

        const custom_key_line = "{\"sku\":\"sku-42\",\"title\":\"Widget\"}";
        const pv_custom = try buildJsonlBulkValue(sa, dom, custom_key_line, 1, .{ .path = "in.jsonl", .kind = "article", .key_field = "sku" }, zlimits, &kb, &kind_b);
        try std.testing.expectEqualStrings("sku-42", pv_custom.header.key.key);
        const fc = pv_custom.body.?.object.get("fields").?.object;
        try std.testing.expect(fc.get("sku") == null);
        try std.testing.expectEqualStrings("Widget", fc.get("title").?.string);

        // ZS-401: explicit `--key-field sku` MUST NOT silently fall back to `key`/`_key`/`id`!
        const missing_custom_line = "{\"id\":\"should-not-use\",\"_key\":\"nope\",\"title\":\"NoSku\"}";
        try std.testing.expectError(
            error.MissingKey,
            buildJsonlBulkValue(sa, dom, missing_custom_line, 1, .{ .path = "in.jsonl", .kind = "article", .key_field = "sku" }, zlimits, &kb, &kind_b),
        );
    }

    // 4. Canonical `_key` + `fields` object NEVER drops `fields`!
    const canon_underscore_key = "{\"_key\":\"doc-canon\",\"fields\":{\"title\":\"Preserved\",\"views\":123},\"ttl_ms\":5000}";
    const pv_canon = try buildJsonlBulkValue(sa, dom, canon_underscore_key, 2, .{ .path = "in.jsonl", .kind = "article" }, zlimits, &kb, &kind_b);
    try std.testing.expectEqualStrings("doc-canon", pv_canon.header.key.key);
    const cf = pv_canon.body.?.object.get("fields").?.object;
    try std.testing.expectEqualStrings("Preserved", cf.get("title").?.string);
    try std.testing.expectEqualStrings("123", cf.get("views").?.decimal.coefficient);
    try std.testing.expectEqualStrings("5", pv_canon.body.?.object.get("ttl_ms").?.decimal.coefficient);
    try std.testing.expectEqualStrings("3", pv_canon.body.?.object.get("ttl_ms").?.decimal.exponent);

    // 5. ZS-375: CsvStreamParser accounts delimiter bytes against `max_record_bytes`
    //    so empty-field comma floods cannot bypass the record size limit.
    {
        var flood = CsvStreamParser.init(',');
        defer flood.deinit(a);
        var flood_recs: std.ArrayList([][]u8) = .empty;
        defer {
            freeRecords(a, &flood_recs);
            flood_recs.deinit(a);
        }
        // Start near the budget ceiling and verify comma delimiters trip `RecordTooLarge`.
        flood.record_bytes = max_record_bytes - 2;
        try flood.feedByte(a, ',', &flood_recs);
        try flood.feedByte(a, ',', &flood_recs);
        try std.testing.expectError(error.RecordTooLarge, flood.feedByte(a, ',', &flood_recs));
    }
}
