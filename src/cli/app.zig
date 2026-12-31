//! burnish CLI
//!
//!   burnish create   <dir> --field name:type[,flag]...   (flag: stored, notstored, positions, notindexed)
//!   burnish index    <dir> <docs.jsonl...>               (라인당 {"field": "value"} JSON)
//!   burnish search   <dir> [--top K] [+|-][field:]term...
//!   burnish delete   <dir> field:term
//!   burnish delete-query <dir> 'query'
//!   burnish info     <dir>
//!   burnish optimize <dir>

const std = @import("std");
const Io = std.Io;
const burnish = @import("wimble_kernel").root;
const cli_analysis = @import("analysis.zig");

const Schema = burnish.schema.Schema;
const FieldType = burnish.schema.FieldType;
const Document = burnish.schema.Document;
const DocField = burnish.schema.DocField;
const IndexWriter = burnish.IndexWriter;
const IndexReader = burnish.IndexReader;

pub fn main(init: std.process.Init) !void {
    // 프로세스 아레나는 해제가 없어 대량 색인에서 RSS 폭증(200k 문서 1.27GB 측정).
    // `heap_tune.processAllocator()`는 1 MiB 미만은 libc 할당자, 1 MiB 이상은
    // OS `mmap`/`munmap`(`page_allocator`)으로 직접 라우팅해 쿼리 TLB 비용 없이
    // macOS xzone 대용량 캐시와 Linux glibc 크로스-스레드 슬랩 고착을 모두 차단한다.
    const heap_tune = @import("../runtime/heap_tune.zig");
    heap_tune.configureProcessAllocator();
    const gpa = heap_tune.processAllocator();
    const io = init.io;
    const args = try init.minimal.args.toSlice(gpa);

    var stdout_buffer: [16 * 1024]u8 = undefined;
    var stdout_writer: Io.File.Writer = .init(.stdout(), io, &stdout_buffer);
    const out = &stdout_writer.interface;

    const result = dispatch(gpa, io, args[1..], out);
    try out.flush();
    const exit_code = result catch |e| {
        var stderr_buffer: [256]u8 = undefined;
        var stderr_writer: Io.File.Writer = .init(.stderr(), io, &stderr_buffer);
        if (e == error.Usage) {
            try stderr_writer.interface.writeAll("error: invalid usage (run 'burnish' with no arguments for help)\n");
        } else {
            try stderr_writer.interface.print("error: {s}\n", .{@errorName(e)});
        }
        try stderr_writer.interface.flush();
        std.process.exit(1);
    };
    if (exit_code != 0) std.process.exit(exit_code);
}

fn dispatch(gpa: std.mem.Allocator, io: Io, args: []const []const u8, out: *Io.Writer) !u8 {
    if (args.len == 0) {
        try printUsage(out);
        return 0;
    }
    if (args.len == 1 and std.mem.eql(u8, args[0], "build-info")) {
        try @import("serve.zig").writeBuildInfo(out);
        return 0;
    }
    var binding = try cli_analysis.Binding.init(gpa, io, args);
    defer binding.deinit();
    if (binding.remaining.len == 0) return error.Usage;
    const providers = binding.providers();
    const cmd = binding.remaining[0];
    const rest = binding.remaining[1..];

    if (std.mem.eql(u8, cmd, "admin")) {
        var stderr_buffer: [1024]u8 = undefined;
        var stderr_writer: Io.File.Writer = .init(.stderr(), io, &stderr_buffer);
        defer stderr_writer.interface.flush() catch {};
        const code = try @import("admin.zig").run(gpa, io, rest, providers, out, &stderr_writer.interface);
        try stderr_writer.interface.flush();
        return code;
    }

    try (if (std.mem.eql(u8, cmd, "up"))
        @import("up.zig").run(gpa, io, rest, providers, out, .stdout())
    else if (std.mem.eql(u8, cmd, "serve"))
        @import("serve.zig").run(gpa, io, rest, providers, out, .stdout())
    else if (std.mem.eql(u8, cmd, "admin-reset-password"))
        @import("serve.zig").runAdminResetPassword(gpa, io, rest, providers, out)
    else if (std.mem.eql(u8, cmd, "remote"))
        @import("remote.zig").run(gpa, io, rest, out)
    else if (std.mem.eql(u8, cmd, "import")) blk_imp: {
        if (rest.len < 2) break :blk_imp error.Usage;
        const fwd = try gpa.alloc([]const u8, rest.len + 1);
        defer gpa.free(fwd);
        fwd[0] = rest[0];
        fwd[1] = "import";
        @memcpy(fwd[2..], rest[1..]);
        break :blk_imp @import("remote.zig").run(gpa, io, fwd, out);
    } else if (std.mem.eql(u8, cmd, "create"))
        cmdCreate(gpa, io, rest, providers, out)
    else if (std.mem.eql(u8, cmd, "index"))
        cmdIndex(gpa, io, rest, providers, out)
    else if (std.mem.eql(u8, cmd, "search"))
        cmdSearch(gpa, io, rest, providers, out)
    else if (std.mem.eql(u8, cmd, "position-search"))
        cmdPositionSearch(gpa, io, rest, providers, out)
    else if (std.mem.eql(u8, cmd, "binary-values"))
        cmdBinaryValues(gpa, io, rest, providers, out)
    else if (std.mem.eql(u8, cmd, "json-values"))
        cmdJsonValues(gpa, io, rest, providers, out)
    else if (std.mem.eql(u8, cmd, "aggregate"))
        cmdAggregate(gpa, io, rest, providers, out)
    else if (std.mem.eql(u8, cmd, "histogram"))
        cmdHistogram(gpa, io, rest, providers, out)
    else if (std.mem.eql(u8, cmd, "ranges"))
        cmdRanges(gpa, io, rest, providers, out)
    else if (std.mem.eql(u8, cmd, "stats"))
        cmdStats(gpa, io, rest, providers, out)
    else if (std.mem.eql(u8, cmd, "terms-stats"))
        cmdTermsStats(gpa, io, rest, providers, out)
    else if (std.mem.eql(u8, cmd, "terms"))
        cmdTerms(gpa, io, rest, providers, out)
    else if (std.mem.eql(u8, cmd, "highlight"))
        cmdHighlight(gpa, io, rest, providers, out)
    else if (std.mem.eql(u8, cmd, "offsets"))
        cmdOffsets(gpa, io, rest, providers, out)
    else if (std.mem.eql(u8, cmd, "explain"))
        cmdExplain(gpa, io, rest, providers, out)
    else if (std.mem.eql(u8, cmd, "knn"))
        cmdVector(gpa, io, rest, providers, false, out)
    else if (std.mem.eql(u8, cmd, "hybrid"))
        cmdVector(gpa, io, rest, providers, true, out)
    else if (std.mem.eql(u8, cmd, "check")) blk: {
        if (rest.len != 1) break :blk error.Usage;
        try burnish.integrity.checkIndexWithProviders(gpa, io, rest[0], providers);
        try out.writeAll("index integrity: OK\n");
        break :blk @as(anyerror!void, {});
    } else if (std.mem.eql(u8, cmd, "delete"))
        cmdDelete(gpa, io, rest, providers, out)
    else if (std.mem.eql(u8, cmd, "delete-query"))
        cmdDeleteQuery(gpa, io, rest, providers, out)
    else if (std.mem.eql(u8, cmd, "info"))
        cmdInfo(gpa, io, rest, providers, out)
    else if (std.mem.eql(u8, cmd, "optimize"))
        cmdOptimize(gpa, io, rest, providers, out)
    else blk: {
        try out.print("unknown command: {s}\n\n", .{cmd});
        try printUsage(out);
        break :blk error.Usage;
    });
    return 0;
}

fn printUsage(out: *Io.Writer) !void {
    try out.writeAll(
        \\usage: burnish [Korean options] <command> [args]
        \\
        \\Korean options (before command): --korean | --korean-dictionary DIR
        \\  [--korean-options JSON] [--korean-user FILE] [--korean-max-asset-bytes N]
        \\  --korean uses ../share/burnish/korean beside the executable.
        \\
        \\commands:
        \\  up       [dir] [--http-port 8080] [--native-port 9000] [--bind 127.0.0.1] [--auth|--no-auth]
        \\                          zero-config local node + REST API + Admin Console (auto-bootstraps TLS & burnish.yaml)
        \\  build-info              executable optimization mode, compiler and architecture as JSON
        \\  admin    <client.json> status|routes|schema|layout|membership|owner|ingest ...
        \\  remote   <client.json> put|patch|delete|search|import ...
        \\  import   <client.json> <file.(jsonl|ndjson|csv|tsv)> [--kind K] [--format auto|jsonl|csv|tsv] [--key-field F|--auto-key] [--batch-size N] [--concurrency N]
        \\  serve    <burnish.yaml|config.json|--env>   foreground native TLS host; SIGINT/SIGTERM closes and drains
        \\  admin-reset-password <config|--env> [--username admin] (--password <pw> | --password-file <path>)
        \\  create   <dir> --field name:type[,flag]...   flags: stored, notstored, notpositions, notindexed, offsets, fast, multi
        \\  index    <dir> <docs.jsonl...>
        \\  search   <dir> [--top K] [+|-][field:]term...
        \\  position-search <dir> '{"field":"body","source":{"phrase":[{"term":"quick"},{"pattern":{"kind":"prefix","text":"fox"}}]}}' [K]
        \\           [--fuzzy-rewrite POLICY] [--fuzzy-expansions N]
        \\           [--fuzzy-prefix N] [--fuzzy-transpositions true|false] [--fuzzy-starts-with true|false]
        \\           [--sort field:asc|desc[:min|max|middle_min|middle_max],...] [--page] [--after HEX_CURSOR] [--count]
        \\           [--sort-json '[{"field":"meta","json":{"path":["n"],"type":"u64"}}]']
        \\  binary-values <dir> segment_ord doc_id field
        \\  json-values <dir> segment_ord doc_id field 'escaped.path'
        \\  aggregate <dir> 'query' '{"aggregations":[...],"options":{...}}'
        \\  ranges   <dir> field 'query' '[{"from":"0","to":"10"}]'
        \\  stats    <dir> field 'query' [--extended] [--max-bytes N] [--max-work N]
        \\  terms-stats <dir> bucket-field metric-field 'query' [--extended] [--limit N] [--order key_asc|count_desc]
        \\  terms    <dir> field 'query' [--limit N] [--order count_desc|key_asc]
        \\           [--max-buckets N] [--max-bytes N] [--max-work N]
        \\  knn      <dir> field '[vector]' [--top K] [--where 'filter']
        \\           [--vector-mode exact|automatic|ann] [--ef-search N] [--visit-limit N]
        \\           [--idf-corpus 'filter'] (Sparse field with modifier=idf)
        \\  hybrid   <dir> 'query' field '[vector]' [--top K] [--where 'filter']
        \\  offsets  <dir> segment_ord doc_id field
        \\  highlight <dir> 'query' segment_ord doc_id field
        \\  explain  <dir> 'query' segment_ord doc_id
        \\  check    <dir>
        \\  delete   <dir> field:term
        \\  delete-query <dir> 'query'
        \\  info     <dir>
        \\  optimize <dir>
        \\
    );
}

// ---------------------------------------------------------------------------
// create
// ---------------------------------------------------------------------------

const TopLevelCommaIter = struct {
    buf: []const u8,
    pos: usize = 0,
    done: bool = false,

    fn next(self: *TopLevelCommaIter) !?[]const u8 {
        if (self.done) return null;
        const start = self.pos;
        var depth: usize = 0;
        while (self.pos < self.buf.len) : (self.pos += 1) {
            const c = self.buf[self.pos];
            if (c == '(') {
                depth += 1;
            } else if (c == ')') {
                if (depth == 0) return error.InvalidAnalyzerConfig;
                depth -= 1;
            } else if (c == ',' and depth == 0) {
                const slice = self.buf[start..self.pos];
                self.pos += 1;
                return slice;
            }
        }
        if (depth != 0) return error.InvalidAnalyzerConfig;
        self.done = true;
        return self.buf[start..];
    }
};

fn parseFieldSpec(schema: *Schema, spec: []const u8) !void {
    // name:type[,flag]* (commas inside parentheses, e.g. edge_ngram(2,8), are preserved)
    var it = TopLevelCommaIter{ .buf = spec };
    const head = (try it.next()) orelse return error.Usage;
    const colon = std.mem.indexOfScalar(u8, head, ':') orelse return error.Usage;
    const name = head[0..colon];
    const type_str = head[colon + 1 ..];
    const ft: FieldType = if (std.mem.eql(u8, type_str, "text"))
        .text
    else if (std.mem.eql(u8, type_str, "string"))
        .string
    else if (std.mem.eql(u8, type_str, "u64"))
        .u64
    else if (std.mem.eql(u8, type_str, "i64"))
        .i64
    else if (std.mem.eql(u8, type_str, "f64"))
        .f64
    else if (std.mem.eql(u8, type_str, "f32"))
        .f32
    else if (std.mem.eql(u8, type_str, "boolean"))
        .boolean
    else if (std.mem.eql(u8, type_str, "ip"))
        .ip
    else if (std.mem.eql(u8, type_str, "json"))
        .json
    else if (std.mem.eql(u8, type_str, "geo_point"))
        .geo_point
    else if (std.mem.eql(u8, type_str, "u64_point"))
        .u64_point
    else if (std.mem.eql(u8, type_str, "i64_point"))
        .i64_point
    else if (std.mem.eql(u8, type_str, "point"))
        .point
    else if (std.mem.eql(u8, type_str, "date"))
        .date
    else if (std.mem.eql(u8, type_str, "binary"))
        .binary
    else if (std.mem.eql(u8, type_str, "vector"))
        .vector
    else
        return error.Usage;
    var chain_filters: std.ArrayList(burnish.analysis.FilterKind) = .empty;
    defer chain_filters.deinit(schema.gpa);
    var stop_words: std.ArrayList([]const u8) = .empty;
    defer stop_words.deinit(schema.gpa);
    var def = burnish.schema.FieldDef{ .name = name, .type = ft };
    def.stored = false;
    if (ft == .binary) {
        def.indexed = false;
        def.positions = false;
    }
    while (try it.next()) |flag| {
        if (std.mem.eql(u8, flag, "stored")) {
            def.stored = true;
        } else if (std.mem.eql(u8, flag, "notstored")) {
            def.stored = false;
        } else if (std.mem.eql(u8, flag, "positions")) {
            def.positions = true;
        } else if (std.mem.eql(u8, flag, "multi")) {
            def.multi_valued = true;
        } else if (std.mem.startsWith(u8, flag, "chain=")) {
            if (def.analysis_chain != null) return error.InvalidAnalyzerConfig;
            var components = std.mem.splitScalar(u8, flag[6..], '|');
            const tokenizer = std.meta.stringToEnum(burnish.analysis.TokenizerKind, components.next().?) orelse return error.InvalidAnalyzerConfig;
            var ngram_cfg: ?burnish.analysis.token_filters.NgramConfig = null;
            var edge_cfg: ?burnish.analysis.token_filters.NgramConfig = null;
            while (components.next()) |component| {
                if (std.mem.startsWith(u8, component, "ngram(") and std.mem.endsWith(u8, component, ")")) {
                    if (ngram_cfg != null) return error.InvalidAnalyzerConfig;
                    var nums = std.mem.splitScalar(u8, component[6 .. component.len - 1], ',');
                    const min_g = std.fmt.parseInt(u16, nums.next() orelse return error.InvalidAnalyzerConfig, 10) catch return error.InvalidAnalyzerConfig;
                    const max_g = std.fmt.parseInt(u16, nums.next() orelse return error.InvalidAnalyzerConfig, 10) catch return error.InvalidAnalyzerConfig;
                    if (nums.next() != null) return error.InvalidAnalyzerConfig;
                    ngram_cfg = .{ .min_gram = min_g, .max_gram = max_g };
                    try chain_filters.append(schema.gpa, .ngram);
                } else if (std.mem.startsWith(u8, component, "edge_ngram(") and std.mem.endsWith(u8, component, ")")) {
                    if (edge_cfg != null) return error.InvalidAnalyzerConfig;
                    var nums = std.mem.splitScalar(u8, component[11 .. component.len - 1], ',');
                    const min_g = std.fmt.parseInt(u16, nums.next() orelse return error.InvalidAnalyzerConfig, 10) catch return error.InvalidAnalyzerConfig;
                    const max_g = std.fmt.parseInt(u16, nums.next() orelse return error.InvalidAnalyzerConfig, 10) catch return error.InvalidAnalyzerConfig;
                    if (nums.next() != null) return error.InvalidAnalyzerConfig;
                    edge_cfg = .{ .min_gram = min_g, .max_gram = max_g };
                    try chain_filters.append(schema.gpa, .edge_ngram);
                } else {
                    try chain_filters.append(schema.gpa, std.meta.stringToEnum(burnish.analysis.FilterKind, component) orelse return error.InvalidAnalyzerConfig);
                }
            }
            def.analysis_chain = .{
                .tokenizer = tokenizer,
                .filters = chain_filters.items,
                .ngram = ngram_cfg,
                .edge_ngram = edge_cfg,
            };
        } else if (std.mem.startsWith(u8, flag, "stop=")) {
            var words = std.mem.splitScalar(u8, flag[5..], '|');
            while (words.next()) |word| try stop_words.append(schema.gpa, word);
            def.stop_words = stop_words.items;
        } else if (std.mem.startsWith(u8, flag, "offset_gap=")) {
            def.offset_gap = try std.fmt.parseInt(u32, flag["offset_gap=".len..], 10);
        } else if (std.mem.startsWith(u8, flag, "position_gap=")) {
            def.position_gap = try std.fmt.parseInt(u32, flag["position_gap=".len..], 10);
        } else if (std.mem.eql(u8, flag, "fast")) {
            def.fast = true;
        } else if (std.mem.eql(u8, flag, "offsets")) {
            def.offsets = true;
        } else if (std.mem.eql(u8, flag, "notpositions")) {
            def.positions = false;
        } else if (std.mem.startsWith(u8, flag, "dims=")) {
            def.dimensions = try std.fmt.parseInt(u16, flag[5..], 10);
        } else if (std.mem.startsWith(u8, flag, "index=")) {
            def.vector_index.algorithm = std.meta.stringToEnum(burnish.vector_config.Algorithm, flag[6..]) orelse return error.Usage;
        } else if (std.mem.startsWith(u8, flag, "quant=")) {
            def.vector_index.quantization = std.meta.stringToEnum(burnish.vector_config.Quantization, flag[6..]) orelse return error.Usage;
        } else if (std.mem.eql(u8, flag, "on_disk")) {
            def.vector_index.on_disk = true;
        } else if (std.mem.startsWith(u8, flag, "kind=")) {
            def.vector_kind = std.meta.stringToEnum(burnish.vector_config.Kind, flag[5..]) orelse return error.Usage;
        } else if (std.mem.startsWith(u8, flag, "modifier=")) {
            def.sparse_modifier = std.meta.stringToEnum(burnish.vector_config.SparseModifier, flag[9..]) orelse return error.Usage;
        } else if (std.mem.startsWith(u8, flag, "hnsw_m=")) {
            def.vector_index.hnsw.m = try std.fmt.parseInt(u8, flag[7..], 10);
        } else if (std.mem.startsWith(u8, flag, "hnsw_ef=")) {
            def.vector_index.hnsw.ef_construction = try std.fmt.parseInt(u16, flag[8..], 10);
        } else if (std.mem.startsWith(u8, flag, "metric=")) {
            def.metric = std.meta.stringToEnum(burnish.vectors.Metric, flag[7..]) orelse return error.Usage;
        } else if (std.mem.startsWith(u8, flag, "analyzer=")) {
            def.analyzer = flag["analyzer=".len..];
        } else if (std.mem.eql(u8, flag, "indexed")) {
            def.indexed = true;
        } else if (std.mem.eql(u8, flag, "notindexed")) {
            def.indexed = false;
        } else return error.Usage;
    }
    _ = try schema.addField(def);
}

fn cmdCreate(gpa: std.mem.Allocator, io: Io, args: []const []const u8, providers: []const burnish.analysis.Provider, out: *Io.Writer) !void {
    if (args.len < 3) {
        try out.writeAll("usage: burnish create <dir> --field name:type[,flag]...\n");
        return error.Usage;
    }
    const dir_path = args[0];
    var schema = Schema.init(gpa);
    defer schema.deinit();
    for (providers) |provider| try schema.registerProvider(provider);
    if (providers.len != 0) try schema.registerAnalyzer(.{ .name = "korean", .chain = .{ .tokenizer = .external, .external_tokenizer = providers[0].spec } });
    // Resolve definitions first, independent of CLI option order.
    var i: usize = 1;
    while (i < args.len) : (i += 2) {
        if (i + 1 >= args.len) return error.Usage;
        if (std.mem.eql(u8, args[i], "--analyzer")) {
            const definition = try std.json.parseFromSlice(burnish.schema.AnalyzerDefinition, gpa, args[i + 1], .{});
            defer definition.deinit();
            try schema.registerAnalyzer(definition.value);
        } else if (!std.mem.eql(u8, args[i], "--field") and !std.mem.eql(u8, args[i], "--field-json")) return error.Usage;
    }
    i = 1;
    while (i < args.len) : (i += 2) {
        if (std.mem.eql(u8, args[i], "--field")) try parseFieldSpec(&schema, args[i + 1]);
        if (std.mem.eql(u8, args[i], "--field-json")) {
            const parsed = try std.json.parseFromSlice(burnish.schema.FieldDef, gpa, args[i + 1], .{});
            defer parsed.deinit();
            _ = try schema.addField(parsed.value);
        }
    }
    var w = try IndexWriter.create(gpa, io, dir_path, &schema);
    defer w.deinit();
    try out.print("created index at {s} ({d} fields)\n", .{ dir_path, schema.numFields() });
}

// ---------------------------------------------------------------------------
// index
// ---------------------------------------------------------------------------

fn cmdTerms(gpa: std.mem.Allocator, io: Io, args: []const []const u8, providers: []const burnish.analysis.Provider, out: *Io.Writer) !void {
    if (args.len < 3) return error.Usage;
    var reader = try IndexReader.openWithProviders(gpa, io, args[0], providers);
    defer reader.deinit();
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const field = reader.schema.fieldByName(args[1]) orelse return error.UnknownField;
    const query = try burnish.query_parser.parseWithOptions(arena.allocator(), &reader.schema, args[2], .{});
    var options = burnish.aggregation.Options{};
    var i: usize = 3;
    while (i < args.len) : (i += 1) {
        const arg = args[i];
        const name = arg[0 .. std.mem.indexOfScalar(u8, arg, '=') orelse arg.len];
        if (std.mem.eql(u8, name, "--order")) {
            options.order = std.meta.stringToEnum(@TypeOf(options.order), try optionValue(args, &i)) orelse return error.Usage;
        } else if (std.mem.eql(u8, name, "--limit")) {
            options.limit = try std.fmt.parseInt(usize, try optionValue(args, &i), 10);
        } else if (std.mem.eql(u8, name, "--max-buckets")) {
            options.max_buckets = try std.fmt.parseInt(usize, try optionValue(args, &i), 10);
        } else if (std.mem.eql(u8, name, "--max-bytes")) {
            options.max_bytes = try std.fmt.parseInt(usize, try optionValue(args, &i), 10);
        } else if (std.mem.eql(u8, name, "--max-work")) {
            options.max_work = try std.fmt.parseInt(usize, try optionValue(args, &i), 10);
        } else return error.Usage;
    }
    var result = try reader.aggregateTerms(gpa, query, field, options);
    defer result.deinit();
    try out.print("{s}\n", .{try std.json.Stringify.valueAlloc(arena.allocator(), .{
        .matched_docs = result.matched_docs,
        .missing_docs = result.missing_docs,
        .other_docs = result.other_docs,
        .buckets = result.buckets,
    }, .{})});
}

fn numericText(a: std.mem.Allocator, kind: FieldType, value: ?u64) !?[]const u8 {
    const encoded = value orelse return null;
    const sign = @as(u64, 1) << 63;
    return switch (kind) {
        .boolean => try a.dupe(u8, if (encoded == 0) "false" else "true"),
        .u64 => try std.fmt.allocPrint(a, "{d}", .{encoded}),
        .i64, .date => try std.fmt.allocPrint(a, "{d}", .{@as(i64, @bitCast(encoded ^ sign))}),
        .f64, .f32 => try std.fmt.allocPrint(a, "{d}", .{@as(f64, @bitCast(if (encoded & sign != 0) encoded ^ sign else ~encoded))}),
        else => error.NotNumericField,
    };
}
fn calendarZone(a: std.mem.Allocator, io: Io, unit: ?burnish.datetime.Unit, offset: i16, name: ?[]const u8, directory: ?[]const u8) !?*const burnish.timezone.Zone {
    if (name == null) {
        if (directory != null) return error.InvalidQuery;
        return null;
    }
    if (unit == null or offset != 0) return error.InvalidQuery;
    const zone = try a.create(burnish.timezone.Zone);
    errdefer a.destroy(zone);
    zone.* = try burnish.timezone.Zone.load(a, io, directory orelse "/usr/share/zoneinfo", name.?);
    return zone; // CLI arena owns provider and arrays until output serialization finishes.
}
fn timezoneHash(a: std.mem.Allocator, zone: ?*const burnish.timezone.Zone) !?[]const u8 {
    return if (zone) |z| try a.dupe(u8, &std.fmt.bytesToHex(z.sha256, .lower)) else null;
}
fn cmdHistogram(gpa: std.mem.Allocator, io: Io, args: []const []const u8, providers: []const burnish.analysis.Provider, out: *Io.Writer) !void {
    if (args.len != 4) return error.Usage;
    var reader = try IndexReader.openWithProviders(gpa, io, args[0], providers);
    defer reader.deinit();
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const a = arena.allocator();
    const field = reader.schema.fieldByName(args[1]) orelse return error.UnknownField;
    const kind = reader.schema.field(field).type;
    const TextBounds = struct { min: []const u8, max: []const u8 };
    const Request = struct {
        interval: ?[]const u8 = null,
        calendar: ?burnish.datetime.Unit = null,
        offset_minutes: i16 = 0,
        time_zone: ?[]const u8 = null,
        tzif_directory: ?[]const u8 = null,
        offset: []const u8 = "0",
        min_doc_count: u64 = 1,
        hard_bounds: ?TextBounds = null,
        extended_bounds: ?TextBounds = null,
        max_buckets: usize = 100000,
        max_bytes: usize = 32 * 1024 * 1024,
        max_work: usize = 10000000,
    };
    const parsed = try std.json.parseFromSlice(Request, a, args[3], .{});
    const req = parsed.value;
    if ((req.interval == null) == (req.calendar == null)) return error.Usage;
    if (req.calendar != null and !std.mem.eql(u8, req.offset, "0")) return error.Usage;
    if (req.calendar == null and req.offset_minutes != 0) return error.Usage;
    const zone = try calendarZone(a, io, req.calendar, req.offset_minutes, req.time_zone, req.tzif_directory);
    var options = burnish.histogram.Options{
        .interval = if (req.calendar) |unit| .{ .calendar = .{ .unit = unit, .offset_minutes = req.offset_minutes, .zone = zone } } else if (kind == .f64 or kind == .f32) .{ .float = .{ .width = try std.fmt.parseFloat(f64, req.interval.?), .offset = try std.fmt.parseFloat(f64, req.offset) } } else .{ .integer = .{ .width = try std.fmt.parseInt(u64, req.interval.?, 10), .offset = try std.fmt.parseInt(i64, req.offset, 10) } },
        .min_doc_count = req.min_doc_count,
        .max_buckets = req.max_buckets,
        .max_bytes = req.max_bytes,
        .max_work = req.max_work,
    };
    if (req.hard_bounds) |bounds| options.hard_bounds = .{ .min = try burnish.range_aggregation.parseBoundary(kind, bounds.min), .max = try burnish.range_aggregation.parseBoundary(kind, bounds.max) };
    if (req.extended_bounds) |bounds| options.extended_bounds = .{ .min = try burnish.range_aggregation.parseBoundary(kind, bounds.min), .max = try burnish.range_aggregation.parseBoundary(kind, bounds.max) };
    const query = try burnish.query_parser.parse(a, &reader.schema, args[2]);
    var result = try reader.aggregateHistogram(gpa, query, field, options);
    defer result.deinit();
    const JsonBucket = struct { key: []const u8, doc_count: u64, value_count: u64 };
    const buckets = try a.alloc(JsonBucket, result.buckets.len);
    for (buckets, result.buckets) |*target, bucket| target.* = .{ .key = switch (bucket.key) {
        .integer => |v| try std.fmt.allocPrint(a, "{d}", .{v}),
        .float => |v| try std.fmt.allocPrint(a, "{d}", .{v}),
    }, .doc_count = bucket.doc_count, .value_count = bucket.value_count };
    try out.print("{s}\n", .{try std.json.Stringify.valueAlloc(a, .{ .field_type = kind.name(), .matched_docs = result.matched_docs, .missing_docs = result.missing_docs, .buckets = buckets, .time_zone_sha256 = try timezoneHash(a, zone) }, .{})});
}

fn cmdRanges(gpa: std.mem.Allocator, io: Io, args: []const []const u8, providers: []const burnish.analysis.Provider, out: *Io.Writer) !void {
    if (args.len < 4) return error.Usage;
    var reader = try IndexReader.openWithProviders(gpa, io, args[0], providers);
    defer reader.deinit();
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const a = arena.allocator();
    const field = reader.schema.fieldByName(args[1]) orelse return error.UnknownField;
    const kind = reader.schema.field(field).type;
    const TextRange = struct { from: ?[]const u8 = null, to: ?[]const u8 = null };
    const parsed = try std.json.parseFromSlice([]TextRange, a, args[3], .{});
    var options = burnish.range_aggregation.Options{};
    var i: usize = 4;
    while (i < args.len) : (i += 1) {
        const arg = args[i];
        const name = arg[0 .. std.mem.indexOfScalar(u8, arg, '=') orelse arg.len];
        if (std.mem.eql(u8, name, "--max-bytes")) options.max_bytes = try std.fmt.parseInt(usize, try optionValue(args, &i), 10) else if (std.mem.eql(u8, name, "--max-work")) options.max_work = try std.fmt.parseInt(usize, try optionValue(args, &i), 10) else if (std.mem.eql(u8, name, "--max-buckets")) options.max_buckets = try std.fmt.parseInt(usize, try optionValue(args, &i), 10) else return error.Usage;
    }
    if (parsed.value.len > options.max_buckets) return error.QueryTooComplex;
    const ranges = try a.alloc(burnish.range_aggregation.Range, parsed.value.len);
    for (ranges, parsed.value) |*range, input| range.* = try burnish.range_aggregation.Range.fromText(kind, input.from, input.to);
    const query = try burnish.query_parser.parse(a, &reader.schema, args[2]);
    var result = try reader.aggregateRanges(gpa, query, field, ranges, options);
    defer result.deinit();
    const JsonBucket = struct { from: ?[]const u8, to: ?[]const u8, doc_count: u64, value_count: u64 };
    const buckets = try a.alloc(JsonBucket, result.buckets.len);
    for (buckets, result.buckets) |*target, bucket| target.* = .{ .from = try numericText(a, kind, bucket.range.from), .to = try numericText(a, kind, bucket.range.to), .doc_count = bucket.doc_count, .value_count = bucket.value_count };
    try out.print("{s}\n", .{try std.json.Stringify.valueAlloc(a, .{ .field_type = kind.name(), .matched_docs = result.matched_docs, .missing_docs = result.missing_docs, .outside_docs = result.outside_docs, .buckets = buckets }, .{})});
}

fn cmdStats(gpa: std.mem.Allocator, io: Io, args: []const []const u8, providers: []const burnish.analysis.Provider, out: *Io.Writer) !void {
    if (args.len < 3) return error.Usage;
    var reader = try IndexReader.openWithProviders(gpa, io, args[0], providers);
    defer reader.deinit();
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const a = arena.allocator();
    const field = reader.schema.fieldByName(args[1]) orelse return error.UnknownField;
    const query = try burnish.query_parser.parse(a, &reader.schema, args[2]);
    var options = burnish.numeric_stats.Options{};
    var i: usize = 3;
    while (i < args.len) : (i += 1) {
        const arg = args[i];
        const name = arg[0 .. std.mem.indexOfScalar(u8, arg, '=') orelse arg.len];
        if (std.mem.eql(u8, arg, "--extended")) options.extended = true else if (std.mem.eql(u8, name, "--max-bytes")) options.max_bytes = try std.fmt.parseInt(usize, try optionValue(args, &i), 10) else if (std.mem.eql(u8, name, "--max-work")) options.max_work = try std.fmt.parseInt(usize, try optionValue(args, &i), 10) else return error.Usage;
    }
    const result = try reader.aggregateStats(gpa, query, field, options);
    const kind = reader.schema.field(field).type;
    try out.print("{s}\n", .{try std.json.Stringify.valueAlloc(a, try statsJson(a, kind, result), .{})});
}

const StatsJson = struct {
    field_type: []const u8,
    matched_docs: u64,
    missing_docs: u64,
    count: u64,
    min: ?[]const u8,
    max: ?[]const u8,
    sum: []const u8,
    average: ?f64,
    variance_population: ?f64,
    variance_sample: ?f64,
    stddev_population: ?f64,
    stddev_sample: ?f64,
};
fn statsJson(a: std.mem.Allocator, kind: FieldType, result: burnish.numeric_stats.Result) !StatsJson {
    const sum = switch (result.sum) {
        .unsigned => |v| try std.fmt.allocPrint(a, "{d}", .{v}),
        .signed => |v| try std.fmt.allocPrint(a, "{d}", .{v}),
        .float => |v| try std.fmt.allocPrint(a, "{d}", .{v}),
    };
    return .{
        .field_type = kind.name(),
        .matched_docs = result.matched_docs,
        .missing_docs = result.missing_docs,
        .count = result.count,
        .min = try numericText(a, kind, result.min_encoded),
        .max = try numericText(a, kind, result.max_encoded),
        .sum = sum,
        .average = result.average,
        .variance_population = result.variance_population,
        .variance_sample = result.variance_sample,
        .stddev_population = result.stddev_population,
        .stddev_sample = result.stddev_sample,
    };
}
fn cmdTermsStats(gpa: std.mem.Allocator, io: Io, args: []const []const u8, providers: []const burnish.analysis.Provider, out: *Io.Writer) !void {
    if (args.len < 4) return error.Usage;
    var reader = try IndexReader.openWithProviders(gpa, io, args[0], providers);
    defer reader.deinit();
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const a = arena.allocator();
    const bucket_field = reader.schema.fieldByName(args[1]) orelse return error.UnknownField;
    const metric_field = reader.schema.fieldByName(args[2]) orelse return error.UnknownField;
    const query = try burnish.query_parser.parseWithOptions(a, &reader.schema, args[3], .{});
    var options = burnish.terms_stats.Options{};
    var i: usize = 4;
    while (i < args.len) : (i += 1) {
        const arg = args[i];
        const name = arg[0 .. std.mem.indexOfScalar(u8, arg, '=') orelse arg.len];
        if (std.mem.eql(u8, arg, "--extended")) {
            options.extended = true;
        } else if (std.mem.eql(u8, name, "--order")) {
            options.order = std.meta.stringToEnum(@TypeOf(options.order), try optionValue(args, &i)) orelse return error.Usage;
        } else if (std.mem.eql(u8, name, "--limit")) {
            options.limit = try std.fmt.parseInt(usize, try optionValue(args, &i), 10);
        } else if (std.mem.eql(u8, name, "--max-buckets")) {
            options.max_buckets = try std.fmt.parseInt(usize, try optionValue(args, &i), 10);
        } else if (std.mem.eql(u8, name, "--max-bytes")) {
            options.max_bytes = try std.fmt.parseInt(usize, try optionValue(args, &i), 10);
        } else if (std.mem.eql(u8, name, "--max-work")) {
            options.max_work = try std.fmt.parseInt(usize, try optionValue(args, &i), 10);
        } else return error.Usage;
    }
    var result = try reader.aggregateTermsStats(gpa, query, bucket_field, metric_field, options);
    defer result.deinit();
    const JsonBucket = struct { key: []const u8, doc_count: u64, stats: StatsJson };
    const buckets = try a.alloc(JsonBucket, result.buckets.len);
    for (buckets, result.buckets) |*target, bucket| target.* = .{
        .key = bucket.key,
        .doc_count = bucket.doc_count,
        .stats = try statsJson(a, reader.schema.field(metric_field).type, bucket.stats),
    };
    try out.print("{s}\n", .{try std.json.Stringify.valueAlloc(a, .{
        .matched_docs = result.matched_docs,
        .missing_bucket_docs = result.missing_bucket_docs,
        .other_docs = result.other_docs,
        .buckets = buckets,
    }, .{})});
}

fn cmdHighlight(gpa: std.mem.Allocator, io: Io, args: []const []const u8, providers: []const burnish.analysis.Provider, out: *Io.Writer) !void {
    if (args.len != 5 and args.len != 6) return error.Usage;
    var reader = try IndexReader.openWithProviders(gpa, io, args[0], providers);
    defer reader.deinit();
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const query = try burnish.query_parser.parseWithOptions(arena.allocator(), &reader.schema, args[1], .{});
    const field = reader.schema.fieldByName(args[4]) orelse return error.UnknownField;
    const options = if (args.len == 6) (try std.json.parseFromSlice(burnish.highlight.Options, arena.allocator(), args[5], .{})).value else burnish.highlight.Options{};
    var result = try reader.highlight(gpa, query, .{ .segment_ord = try std.fmt.parseInt(u32, args[2], 10), .doc_id = try std.fmt.parseInt(u32, args[3], 10) }, field, options);
    defer result.deinit();
    try out.print("{s}\n", .{try std.json.Stringify.valueAlloc(arena.allocator(), .{ .matched = result.matched, .text = result.text, .ranges = result.ranges, .values = result.values, .passages = result.passages }, .{})});
}

fn cmdOffsets(gpa: std.mem.Allocator, io: Io, args: []const []const u8, providers: []const burnish.analysis.Provider, out: *Io.Writer) !void {
    if (args.len != 4) return error.Usage;
    var reader = try IndexReader.openWithProviders(gpa, io, args[0], providers);
    defer reader.deinit();
    const field = reader.schema.fieldByName(args[3]) orelse return error.UnknownField;
    var result = try reader.termOffsets(gpa, .{ .segment_ord = try std.fmt.parseInt(u32, args[1], 10), .doc_id = try std.fmt.parseInt(u32, args[2], 10) }, field, .{});
    defer result.deinit();
    const json = try std.json.Stringify.valueAlloc(gpa, result.entries, .{});
    defer gpa.free(json);
    try out.print("{s}\n", .{json});
}

fn cmdExplain(gpa: std.mem.Allocator, io: Io, args: []const []const u8, providers: []const burnish.analysis.Provider, out: *Io.Writer) !void {
    if (args.len != 4) return error.Usage;
    var reader = try IndexReader.openWithProviders(gpa, io, args[0], providers);
    defer reader.deinit();
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const query = try burnish.query_parser.parseWithOptions(arena.allocator(), &reader.schema, args[1], .{});
    var tree = try reader.explain(gpa, query, .{ .segment_ord = try std.fmt.parseInt(u32, args[2], 10), .doc_id = try std.fmt.parseInt(u32, args[3], 10) }, .{});
    defer tree.deinit();
    try out.print("{s}\n", .{try std.json.Stringify.valueAlloc(arena.allocator(), tree.root, .{})});
}

fn documentValue(allocator: std.mem.Allocator, def: burnish.schema.FieldDef, value: std.json.Value) ![]const u8 {
    if (def.type == .json) {
        if (value != .object) return error.InvalidDocument;
        return std.json.Stringify.valueAlloc(allocator, value, .{});
    }
    if (def.type == .binary) {
        if (value != .object or value.object.count() != 1) return error.InvalidBinaryValue;
        const encoded = value.object.get("hex") orelse return error.InvalidBinaryValue;
        if (encoded != .string or encoded.string.len % 2 != 0) return error.InvalidBinaryValue;
        const bytes = try allocator.alloc(u8, encoded.string.len / 2);
        errdefer allocator.free(bytes);
        _ = std.fmt.hexToBytes(bytes, encoded.string) catch return error.InvalidBinaryValue;
        return bytes;
    }
    // Keep the declared vector representation for the writer's shared parser.
    // Sparse uses an object; dense and multi-dense use their existing arrays.
    if (def.type == .vector and def.vector_kind == .sparse and value == .object) return std.json.Stringify.valueAlloc(allocator, value, .{});
    if (value == .array and (def.type == .vector or def.type == .point or def.type == .i64_point or def.type == .u64_point or def.type == .geo_point)) return std.json.Stringify.valueAlloc(allocator, value, .{});
    if (value == .bool and def.type == .boolean) return if (value.bool) "true" else "false";
    if (value == .string) return value.string;
    if (value == .number_string and def.type.isNumeric()) return value.number_string;
    return error.InvalidDocument;
}
fn printHex(out: *Io.Writer, bytes: []const u8) !void {
    for (bytes) |b| try out.print("{x:0>2}", .{b});
}
fn cmdBinaryValues(gpa: std.mem.Allocator, io: Io, args: []const []const u8, providers: []const burnish.analysis.Provider, out: *Io.Writer) !void {
    if (args.len != 4) return error.Usage;
    var r = try IndexReader.openWithProviders(gpa, io, args[0], providers);
    defer r.deinit();
    const fid = r.schema.fieldByName(args[3]) orelse return error.UnknownField;
    var values = try r.binaryValues(gpa, .{ .segment_ord = try std.fmt.parseInt(u32, args[1], 10), .doc_id = try std.fmt.parseInt(u32, args[2], 10) }, fid, .{});
    defer values.deinit();
    try out.writeAll("[");
    for (values.items, 0..) |value, i| {
        if (i != 0) try out.writeAll(",");
        try out.writeAll("{\"hex\":\"");
        try printHex(out, value);
        try out.writeAll("\"}");
    }
    try out.writeAll("]\n");
}

fn cmdJsonValues(gpa: std.mem.Allocator, io: Io, args: []const []const u8, providers: []const burnish.analysis.Provider, out: *Io.Writer) !void {
    if (args.len != 5) return error.Usage;
    var reader = try IndexReader.openWithProviders(gpa, io, args[0], providers);
    defer reader.deinit();
    const field = reader.schema.fieldByName(args[3]) orelse return error.UnknownField;
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const path = try burnish.json_fields.splitPath(arena.allocator(), args[4]);
    var values = try reader.jsonValues(gpa, .{ .segment_ord = try std.fmt.parseInt(u32, args[1], 10), .doc_id = try std.fmt.parseInt(u32, args[2], 10) }, field, path, .{});
    defer values.deinit();
    try out.print("{s}\n", .{try std.json.Stringify.valueAlloc(arena.allocator(), values.items, .{})});
}

fn cmdIndex(gpa: std.mem.Allocator, io: Io, args: []const []const u8, providers: []const burnish.analysis.Provider, out: *Io.Writer) !void {
    if (args.len < 2) {
        try out.writeAll("usage: burnish index <dir> <docs.jsonl...>\n");
        return error.Usage;
    }
    const dir_path = args[0];
    var w = try IndexWriter.openWithProviders(gpa, io, dir_path, providers);
    defer w.deinit();
    const schema = &w.mn.schema;

    var total: usize = 0;
    for (args[1..]) |file_path| {
        var cwd = Io.Dir.cwd();
        const file = try cwd.openFile(io, file_path, .{ .mode = .read_only });
        defer file.close(io);
        var read_buf: [64 * 1024]u8 = undefined;
        var reader = file.reader(io, &read_buf);

        var line_no: usize = 0;
        while (true) {
            // 주의: 0.16.0의 takeDelimiterExclusive는 EOF에서 빈 라인을 무한 반환한다.
            // null을 반환하는 takeDelimiter를 쓴다.
            const line = (reader.interface.takeDelimiter('\n') catch return error.ReadFailed) orelse break;
            line_no += 1;
            const trimmed = std.mem.trim(u8, line, " \t\r");
            if (trimmed.len == 0) continue;

            // Preserve number spelling/precision until the declared field type parses it.
            const parsed = std.json.parseFromSlice(std.json.Value, gpa, trimmed, .{ .parse_numbers = false }) catch {
                try out.print("{s}:{d}: invalid JSON line\n", .{ file_path, line_no });
                return error.InvalidDocument;
            };
            defer parsed.deinit();
            if (parsed.value != .object) return error.InvalidDocument;

            var doc_arena = std.heap.ArenaAllocator.init(gpa);
            defer doc_arena.deinit();
            const alloc = doc_arena.allocator();
            var doc_fields: std.ArrayList(DocField) = .empty;
            for (schema.fields.items, 0..) |f, fid| {
                const v = parsed.value.object.get(f.name) orelse continue;
                if (v == .null) continue;
                if (v == .array and f.multi_valued) {
                    for (v.array.items) |item| {
                        const value = try documentValue(alloc, f, item);
                        try doc_fields.append(alloc, .{ .field_id = @intCast(fid), .value = value });
                    }
                    continue;
                }
                const value_str = try documentValue(alloc, f, v);
                try doc_fields.append(alloc, .{ .field_id = @intCast(fid), .value = value_str });
            }
            try w.addEncodedDocument(.{ .fields = doc_fields.items });
            total += 1;
        }
    }
    try w.commit();
    try out.print("indexed {d} docs → {d} total, {d} segments\n", .{ total, w.numFlushedLiveDocs(), w.mn.segments.items.len });
}

// ---------------------------------------------------------------------------
// search
// ---------------------------------------------------------------------------

fn printHits(r: *IndexReader, arena: std.mem.Allocator, hits: []const burnish.search.Hit, out: *Io.Writer) !void {
    try out.print("{d} docs, {d} segments — top {d}:\n", .{ r.numDocs(), r.numSegments(), hits.len });
    for (hits) |hit| {
        try out.print("  {d:.4}\t", .{hit.score});
        for (try r.storedFieldsEncoded(arena, hit)) |f| {
            const def = r.schema.field(f.field_id);
            if (def.type == .binary) {
                try out.print("{s}=hex:", .{def.name});
                try printHex(out, f.value);
                try out.writeAll("  ");
            } else try out.print("{s}={s}  ", .{ def.name, f.value });
        }
        try out.writeAll("\n");
    }
}

fn optionValue(args: []const []const u8, i: *usize) ![]const u8 {
    if (std.mem.indexOfScalar(u8, args[i.*], '=')) |eq| return args[i.*][eq + 1 ..];
    i.* += 1;
    if (i.* >= args.len) return error.Usage;
    return args[i.*];
}

fn fuzzyOption(flag: []const u8, value: []const u8, options: *burnish.query_parser.Options) !void {
    const key = flag[0..(std.mem.indexOfScalar(u8, flag, '=') orelse flag.len)];
    if (std.mem.eql(u8, key, "--fuzzy-rewrite")) options.fuzzy_rewrite = std.meta.stringToEnum(burnish.multiterm.Rewrite, value) orelse return error.Usage else if (std.mem.eql(u8, key, "--fuzzy-expansions")) options.fuzzy_max_expansions = try std.fmt.parseInt(usize, value, 10) else if (std.mem.eql(u8, key, "--fuzzy-prefix")) options.fuzzy_prefix_length = try std.fmt.parseInt(usize, value, 10) else if (std.mem.eql(u8, key, "--fuzzy-transpositions") or std.mem.eql(u8, key, "--fuzzy-starts-with")) {
        if (!std.mem.eql(u8, value, "true") and !std.mem.eql(u8, value, "false")) return error.Usage;
        if (std.mem.eql(u8, key, "--fuzzy-starts-with")) options.fuzzy_starts_with = std.mem.eql(u8, value, "true") else options.fuzzy_transpositions = std.mem.eql(u8, value, "true");
    } else return error.Usage;
}

fn cmdPositionSearch(gpa: std.mem.Allocator, io: Io, args: []const []const u8, providers: []const burnish.analysis.Provider, out: *Io.Writer) !void {
    if (args.len < 2 or args.len > 3) return error.Usage;
    const top = if (args.len == 3) try std.fmt.parseInt(usize, args[2], 10) else 10;
    var reader = try IndexReader.openWithProviders(gpa, io, args[0], providers);
    defer reader.deinit();
    var query = try burnish.position_query.prepareJson(&reader, gpa, args[1]);
    defer query.deinit();
    var scratch = std.heap.ArenaAllocator.init(gpa);
    defer scratch.deinit();
    const arena = scratch.allocator();
    const hits = try reader.searchPrepared(arena, &query, top);
    try out.print("total_hits={d} exact\n", .{try reader.countPrepared(arena, &query)});
    try printHits(&reader, arena, hits, out);
    for (hits) |hit| {
        try out.print("intervals {d}:{d} ", .{ hit.segment_ord, hit.doc_id });
        try std.json.Stringify.value(try reader.matchingIntervalsPrepared(arena, &query, hit), .{}, out);
        try out.writeByte('\n');
    }
}

fn cmdSearch(gpa: std.mem.Allocator, io: Io, args: []const []const u8, providers: []const burnish.analysis.Provider, out: *Io.Writer) !void {
    if (args.len < 2) return error.Usage;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var r = try IndexReader.openWithProviders(gpa, io, args[0], providers);
    defer r.deinit();
    var top_k: usize = 10;
    var joined: std.ArrayList(u8) = .empty;
    var where: ?[]const u8 = null;
    var sorts: std.ArrayList(burnish.search.SortSpec) = .empty;
    var page_mode = false;
    var after: ?burnish.search.PageCursor = null;
    var exact_count = false;
    var parser_options = burnish.query_parser.Options{};
    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        const arg = args[i];
        if (std.mem.eql(u8, arg, "--top") or std.mem.startsWith(u8, arg, "--top=")) {
            top_k = try std.fmt.parseInt(usize, try optionValue(args, &i), 10);
        } else if (std.mem.eql(u8, arg, "--query-profile") or std.mem.startsWith(u8, arg, "--query-profile=")) {
            const Profile = struct {
                default_operator: @FieldType(burnish.query_parser.Options, "default_operator") = .any,
                fields: []const struct { name: []const u8, boost: f32 = 1 } = &.{},
                field_tie_breaker: ?f32 = null,
            };
            const profile = (try std.json.parseFromSlice(Profile, arena, try optionValue(args, &i), .{})).value;
            if (profile.fields.len > 64) return error.QueryTooComplex;
            const fields = try arena.alloc(@typeInfo(@FieldType(burnish.query_parser.Options, "default_fields")).pointer.child, profile.fields.len);
            for (fields, profile.fields) |*dst, source| dst.* = .{ .field = r.schema.fieldByName(source.name) orelse return error.UnknownField, .boost = source.boost };
            parser_options.default_fields = fields;
            parser_options.default_operator = profile.default_operator;
            parser_options.field_tie_breaker = profile.field_tie_breaker;
        } else if (std.mem.startsWith(u8, arg, "--fuzzy-")) {
            try fuzzyOption(arg, try optionValue(args, &i), &parser_options);
        } else if (std.mem.eql(u8, arg, "--where") or std.mem.startsWith(u8, arg, "--where=")) {
            where = try optionValue(args, &i);
        } else if (std.mem.eql(u8, arg, "--sort-json") or std.mem.startsWith(u8, arg, "--sort-json=")) {
            const Input = struct { field: []const u8, json: ?burnish.json_source.Binding = null, spatial: ?burnish.spatial_source.Binding = null, desc: bool = false, missing_first: bool = false, selector: @FieldType(burnish.search.SortSpec, "selector") = .min };
            const values = (try std.json.parseFromSlice([]const Input, arena, try optionValue(args, &i), .{})).value;
            if (values.len > 64 -| sorts.items.len) return error.QueryTooComplex;
            for (values) |value| {
                const fid = r.schema.fieldByName(value.field) orelse return error.UnknownField;
                const field = try burnish.value_source.field(&r.schema, fid, value.json, value.spatial);
                try sorts.append(arena, .{ .field = fid, .json = value.json, .spatial = value.spatial, .kind = if (field.type.isNumeric()) .numeric else .string, .desc = value.desc, .missing_first = value.missing_first, .selector = value.selector });
            }
        } else if (std.mem.eql(u8, arg, "--filter") or std.mem.startsWith(u8, arg, "--filter=")) {
            const spec = try optionValue(args, &i);
            const colon = std.mem.indexOfScalar(u8, spec, ':') orelse return error.Usage;
            const dash = std.mem.indexOfScalarPos(u8, spec, colon + 2, '-') orelse return error.Usage;
            where = try std.fmt.allocPrint(arena, "{s}:[{s} TO {s}]", .{ spec[0..colon], spec[colon + 1 .. dash], spec[dash + 1 ..] });
        } else if (std.mem.eql(u8, arg, "--sort") or std.mem.startsWith(u8, arg, "--sort=")) {
            var specs = std.mem.splitScalar(u8, try optionValue(args, &i), ',');
            while (specs.next()) |spec| {
                var parts = std.mem.splitScalar(u8, spec, ':');
                const field_name = parts.next().?;
                const direction = parts.next();
                const selector_name = parts.next();
                if (parts.next() != null) return error.Usage;
                if (direction) |dir| if (!std.mem.eql(u8, dir, "asc") and !std.mem.eql(u8, dir, "desc")) return error.Usage;
                const selector = if (selector_name) |name| std.meta.stringToEnum(burnish.string_values.Field.Selector, name) orelse return error.Usage else .min;
                const score_sort = std.mem.eql(u8, field_name, "_score");
                const field = if (score_sort) 0 else r.schema.fieldByName(field_name) orelse return error.UnknownField;
                const kind: @FieldType(burnish.search.SortSpec, "kind") = if (score_sort) .score else switch (r.schema.field(field).type) {
                    .text, .string => .string,
                    .u64, .i64, .f64, .date, .f32, .boolean => .numeric,
                    .vector, .binary, .ip, .point, .i64_point, .u64_point, .geo_point, .geo_shape, .json => return error.InvalidSortField,
                };
                try sorts.append(arena, .{ .kind = kind, .field = field, .desc = if (direction) |dir| std.mem.eql(u8, dir, "desc") else score_sort, .selector = selector });
                if (sorts.items.len > 64) return error.QueryTooComplex;
            }
        } else if (std.mem.eql(u8, arg, "--page")) {
            page_mode = true;
        } else if (std.mem.eql(u8, arg, "--after") or std.mem.startsWith(u8, arg, "--after=")) {
            const token = try optionValue(args, &i);
            if (token.len > 32768 or token.len % 2 != 0) return error.InvalidCursor;
            const bytes = try arena.alloc(u8, token.len / 2);
            _ = std.fmt.hexToBytes(bytes, token) catch return error.InvalidCursor;
            const parsed = std.json.parseFromSlice(burnish.search.PageCursor, arena, bytes, .{}) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.InvalidCursor,
            };
            after = parsed.value;
            page_mode = true;
        } else if (std.mem.eql(u8, arg, "--count")) {
            exact_count = true;
        } else if (std.mem.startsWith(u8, arg, "--")) return error.Usage else {
            if (joined.items.len > 0) try joined.append(arena, ' ');
            try joined.appendSlice(arena, arg);
        }
    }
    const q = if (joined.items.len == 0) burnish.search.Query{ .root = .match_all } else try burnish.query_parser.parseWithOptions(arena, &r.schema, joined.items, parser_options);
    const filter: ?burnish.search.Query = if (where) |w| try burnish.query_parser.parseWithOptions(arena, &r.schema, w, parser_options) else null;
    var execution = q;
    if (filter) |f| {
        const child = try arena.create(burnish.search.Node);
        child.* = f.root;
        execution.root = .{ .boolean = .{ .musts = try arena.dupe(burnish.search.Node, &.{ q.root, .{ .boost = .{ .query = child, .factor = 0 } } }) } };
    }
    const page: ?burnish.search.SearchPage = if (page_mode) try r.searchPage(arena, execution, sorts.items, top_k, after) else null;
    const hits = if (page) |result| result.hits else if (sorts.items.len > 0) try r.searchSortedMulti(arena, execution, sorts.items, top_k) else try r.search(arena, execution, top_k);
    // Validate the CLI transport bound before emitting partial results. The library
    // cursor has no CLI size restriction; callers may use their own transport.
    const cursor_bytes: ?[]const u8 = if (page) |result| if (result.next) |cursor| try std.json.Stringify.valueAlloc(arena, cursor, .{}) else null else null;
    if (cursor_bytes) |bytes| if (bytes.len > 16384) return error.CursorTooLarge;
    if (exact_count) try out.print("total_hits={d} exact\n", .{try r.count(arena, execution)});
    try printHits(&r, arena, hits, out);
    if (cursor_bytes) |bytes| try out.print("next_cursor={x}\n", .{bytes});
}

fn parseMultiDenseJson(arena: std.mem.Allocator, raw: []const u8, dims: u16, metric: burnish.vectors.Metric) !burnish.vector_search.MultiDense {
    if (dims == 0) return error.InvalidVector;
    const parsed = std.json.parseFromSlice(std.json.Value, arena, raw, .{}) catch return error.InvalidVector;
    switch (parsed.value) {
        .array => |rows| {
            if (rows.items.len == 0 or rows.items.len > std.math.maxInt(u32)) return error.InvalidVector;
            const total = std.math.mul(usize, rows.items.len, dims) catch return error.InvalidVector;
            const values = try arena.alloc(f32, total);
            for (rows.items, 0..) |row, r_idx| {
                if (row != .array or row.array.items.len != dims) return error.InvalidVector;
                const dst = values[r_idx * dims ..][0..dims];
                var sq_norm: f64 = 0;
                for (row.array.items, dst) |item, *out_v| {
                    const v: f32 = switch (item) {
                        .float => |f| @floatCast(f),
                        .integer => |n| @floatFromInt(n),
                        else => return error.InvalidVector,
                    };
                    if (!std.math.isFinite(v)) return error.InvalidVector;
                    out_v.* = v;
                    sq_norm += @as(f64, v) * @as(f64, v);
                }
                if (metric == .cosine and !(sq_norm > 0 and std.math.isFinite(sq_norm))) return error.InvalidVector;
            }
            return .{ .values = values, .rows = @intCast(rows.items.len) };
        },
        .object => |obj| {
            const rows_v = obj.get("rows") orelse return error.InvalidVector;
            const vals_v = obj.get("values") orelse return error.InvalidVector;
            if (rows_v != .integer or rows_v.integer <= 0 or rows_v.integer > std.math.maxInt(u32) or vals_v != .array) return error.InvalidVector;
            const rows: u32 = @intCast(rows_v.integer);
            const expected = std.math.mul(usize, rows, dims) catch return error.InvalidVector;
            if (vals_v.array.items.len != expected) return error.InvalidVector;
            const values = try arena.alloc(f32, expected);
            for (0..rows) |r_idx| {
                const dst = values[r_idx * dims ..][0..dims];
                var sq_norm: f64 = 0;
                for (0..dims) |d_idx| {
                    const item = vals_v.array.items[r_idx * dims + d_idx];
                    const v: f32 = switch (item) {
                        .float => |f| @floatCast(f),
                        .integer => |n| @floatFromInt(n),
                        else => return error.InvalidVector,
                    };
                    if (!std.math.isFinite(v)) return error.InvalidVector;
                    dst[d_idx] = v;
                    sq_norm += @as(f64, v) * @as(f64, v);
                }
                if (metric == .cosine and !(sq_norm > 0 and std.math.isFinite(sq_norm))) return error.InvalidVector;
            }
            return .{ .values = values, .rows = rows };
        },
        else => return error.InvalidVector,
    }
}

fn cmdVector(gpa: std.mem.Allocator, io: Io, args: []const []const u8, providers: []const burnish.analysis.Provider, hybrid_mode: bool, out: *Io.Writer) !void {
    const first_flag: usize = if (hybrid_mode) 4 else 3;
    if (args.len < first_flag) return error.Usage;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var r = try IndexReader.openWithProviders(gpa, io, args[0], providers);
    defer r.deinit();
    const fid = r.schema.fieldByName(args[if (hybrid_mode) @as(usize, 2) else 1]) orelse return error.UnknownField;
    const def = r.schema.field(fid);
    if (def.type != .vector) return error.NotVector;
    const input: burnish.vector_search.Input = switch (def.vector_kind) {
        .dense => .{ .dense = try burnish.vectors.parseJson(arena, args[first_flag - 1], def.dimensions, def.metric) },
        .sparse => .{ .sparse = (try std.json.parseFromSlice(burnish.vector_search.Sparse, arena, args[first_flag - 1], .{ .allocate = .alloc_always })).value },
        .multi_dense => .{ .multi_dense = try parseMultiDenseJson(arena, args[first_flag - 1], def.dimensions, def.metric) },
    };
    var top_k: usize = 10;
    var options = burnish.search.HybridOptions{};
    var where: ?[]const u8 = null;
    var idf_corpus: ?[]const u8 = null;
    var parser_options = burnish.query_parser.Options{};
    var i = first_flag;
    while (i < args.len) : (i += 1) {
        const flag = args[i];
        const value = try optionValue(args, &i);
        if (std.mem.eql(u8, flag, "--top") or std.mem.startsWith(u8, flag, "--top=")) {
            top_k = try std.fmt.parseInt(usize, value, 10);
        } else if (std.mem.eql(u8, flag, "--where") or std.mem.startsWith(u8, flag, "--where=")) {
            where = value;
        } else if (std.mem.eql(u8, flag, "--idf-corpus") or std.mem.startsWith(u8, flag, "--idf-corpus=")) {
            if (hybrid_mode) return error.Usage;
            idf_corpus = value;
        } else if (std.mem.startsWith(u8, flag, "--fuzzy-")) {
            try fuzzyOption(flag, value, &parser_options);
        } else if (std.mem.eql(u8, flag, "--candidates") or std.mem.startsWith(u8, flag, "--candidates=")) {
            const n = try std.fmt.parseInt(usize, value, 10);
            options.lexical_candidates = n;
            options.vector_candidates = n;
        } else if (std.mem.eql(u8, flag, "--vector-mode") or std.mem.startsWith(u8, flag, "--vector-mode=")) {
            options.vector_search.mode = std.meta.stringToEnum(burnish.ann.Mode, value) orelse return error.Usage;
        } else if (std.mem.eql(u8, flag, "--ef-search") or std.mem.startsWith(u8, flag, "--ef-search=")) {
            options.vector_search.ef_search = try std.fmt.parseInt(u32, value, 10);
        } else if (std.mem.eql(u8, flag, "--visit-limit") or std.mem.startsWith(u8, flag, "--visit-limit=")) {
            options.vector_search.visit_limit = try std.fmt.parseInt(u32, value, 10);
        } else if (std.mem.eql(u8, flag, "--max-distance-evaluations") or std.mem.startsWith(u8, flag, "--max-distance-evaluations=")) {
            options.vector_search.max_distance_evaluations = try std.fmt.parseInt(u64, value, 10);
        } else return error.Usage;
    }
    const filter: ?burnish.search.Query = if (where) |w| try burnish.query_parser.parseWithOptions(arena, &r.schema, w, parser_options) else null;
    const result: burnish.search.VectorSearchResult = if (hybrid_mode) blk: {
        const hybrid = try r.hybridInputSearch(arena, try burnish.query_parser.parseWithOptions(arena, &r.schema, args[1], parser_options), fid, input, top_k, filter, options);
        break :blk .{ .hits = hybrid.hits, .stats = hybrid.vector_stats };
    } else try r.vectorSearchWithFilters(arena, fid, input, top_k, .{ .result = filter, .idf_corpus = if (idf_corpus) |text| try burnish.query_parser.parseWithOptions(arena, &r.schema, text, parser_options) else null }, options.vector_search);
    try printHits(&r, arena, result.hits, out);
    if (options.vector_search.mode != .exact) try out.print("vector_execution={s}\n", .{try std.json.Stringify.valueAlloc(arena, result.stats, .{})});
}

// ---------------------------------------------------------------------------
// delete / info / optimize
// ---------------------------------------------------------------------------

fn cmdDelete(gpa: std.mem.Allocator, io: Io, args: []const []const u8, providers: []const burnish.analysis.Provider, out: *Io.Writer) !void {
    if (args.len < 2) {
        try out.writeAll("usage: burnish delete <dir> field:term\n");
        return error.Usage;
    }
    const dir_path = args[0];
    const expr = args[1];
    const colon = std.mem.indexOfScalar(u8, expr, ':') orelse return error.Usage;
    var w = try IndexWriter.openWithProviders(gpa, io, dir_path, providers);
    defer w.deinit();
    const n = try w.deleteTerm(expr[0..colon], expr[colon + 1 ..]);
    try w.commit();
    try out.print("deleted {d} docs ({d} remain)\n", .{ n, w.numFlushedLiveDocs() });
}

fn cmdDeleteQuery(gpa: std.mem.Allocator, io: Io, args: []const []const u8, providers: []const burnish.analysis.Provider, out: *Io.Writer) !void {
    if (args.len != 2) return error.Usage;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    var w = try IndexWriter.openWithProviders(gpa, io, args[0], providers);
    defer w.deinit();
    const query = try burnish.query_parser.parse(arena_state.allocator(), &w.mn.schema, args[1]);
    const deleted = try w.deleteQuery(query);
    try w.commit();
    try out.print("deleted {d} docs ({d} remain)\n", .{ deleted, w.numFlushedLiveDocs() });
}

fn cmdInfo(gpa: std.mem.Allocator, io: Io, args: []const []const u8, providers: []const burnish.analysis.Provider, out: *Io.Writer) !void {
    if (args.len < 1) {
        try out.writeAll("usage: burnish info <dir>\n");
        return error.Usage;
    }
    var r = try IndexReader.openWithProviders(gpa, io, args[0], providers);
    defer r.deinit();
    try out.print("index: {s}\n", .{args[0]});
    try out.print("schema:\n", .{});
    for (r.schema.fields.items) |f| {
        try out.print("  {s}: {s} indexed={} stored={} positions={}\n", .{ f.name, f.type.name(), f.indexed, f.stored, f.positions });
    }
    try out.print("docs: {d} (live)\n", .{r.numDocs()});
    try out.print("segments: {d}\n", .{r.numSegments()});
    for (r.segments) |s| {
        try out.print("  {s}: {d} docs, {d} deleted\n", .{ s.meta.idSlice(), s.meta.num_docs, s.meta.deleted });
    }
}

fn cmdOptimize(gpa: std.mem.Allocator, io: Io, args: []const []const u8, providers: []const burnish.analysis.Provider, out: *Io.Writer) !void {
    if (args.len < 1) {
        try out.writeAll("usage: burnish optimize <dir>\n");
        return error.Usage;
    }
    var w = try IndexWriter.openWithProviders(gpa, io, args[0], providers);
    defer w.deinit();
    try w.optimize();
    try out.print("optimized → {d} docs, {d} segments\n", .{ w.numFlushedLiveDocs(), w.mn.segments.items.len });
}

const Tree = burnish.aggregation_tree;
const TupleJsonOptions = struct {
    sources: []const struct {
        field: []const u8,
        json: ?burnish.json_source.Binding = null,
        spatial: ?burnish.spatial_source.Binding = null,
        desc: bool = false,
        missing_bucket: bool = false,
        missing_first: bool = true,
        histogram: ?struct {
            interval: ?[]const u8 = null,
            offset: []const u8 = "0",
            calendar: ?burnish.datetime.Unit = null,
            offset_minutes: i16 = 0,
            time_zone: ?[]const u8 = null,
            tzif_directory: ?[]const u8 = null,
        } = null,
    },
    size: usize = 10,
    after: ?Tree.Tuples.Cursor = null,
    after_by_parent: []const Tree.Tuples.Cursor = &.{},
    order: @FieldType(Tree.Tuples.Options, "order") = .key,
};
const TreeJsonRequest = struct {
    name: []const u8,
    field: ?[]const u8 = null,
    json: ?burnish.json_source.Binding = null,
    spatial: ?burnish.spatial_source.Binding = null,
    kind: union(enum) {
        filters: []const struct { name: []const u8, query: []const u8 },
        stats: struct { extended: bool = false, script: ?struct { program: burnish.script.Program, inputs: []const struct { field: []const u8, selector: @FieldType(burnish.script.Field, "selector") = .min, json: ?burnish.json_source.Binding = null, spatial: ?burnish.spatial_source.Binding = null } } = null },
        scripted_metric: struct {
            inputs: []const struct { field: []const u8, selector: @FieldType(burnish.script.Field, "selector") = .min, json: ?burnish.json_source.Binding = null, spatial: ?burnish.spatial_source.Binding = null } = &.{},
            initial: []const ?f64,
            map: []const burnish.script.Program,
            reduce: []const burnish.script.Program = &.{},
            finalize: burnish.script.Program,
            mergeable: bool = false,
        },
        cardinality: Tree.Cardinality.Options,
        percentiles: Tree.Percentiles.Options,
        top_hits: struct {
            sorts: []const struct { field: []const u8, json: ?burnish.json_source.Binding = null, spatial: ?burnish.spatial_source.Binding = null, desc: ?bool = null, missing_first: bool = false, selector: @FieldType(burnish.search.SortSpec, "selector") = .min } = &.{},
            fields: []const std.json.Value = &.{},
            size: usize = 3,
            from: usize = 0,
        },
        terms: Tree.TermsOptions,
        multi_terms: TupleJsonOptions,
        composite: TupleJsonOptions,
        facet: struct {
            root: ?[]const u8 = null,
            root_components: ?[]const []const u8 = null,
            depth: usize = 1,
            encoding: burnish.facet_path.Encoding = .raw,
            terms: Tree.TermsOptions = .{},
        },
        ranges: []const struct { from: ?[]const u8 = null, to: ?[]const u8 = null },
        histogram: struct {
            interval: ?[]const u8 = null,
            calendar: ?burnish.datetime.Unit = null,
            offset: []const u8 = "0",
            offset_minutes: i16 = 0,
            time_zone: ?[]const u8 = null,
            tzif_directory: ?[]const u8 = null,
            min_doc_count: u64 = 1,
            hard_bounds: ?struct { min: []const u8, max: []const u8 } = null,
            extended_bounds: ?struct { min: []const u8, max: []const u8 } = null,
        },
    },
    children: []const TreeJsonRequest = &.{},
    pipelines: []const Tree.Pipeline.Request = &.{},
};
fn treeRequests(a: std.mem.Allocator, io: Io, schema: *const Schema, input: []const TreeJsonRequest, options: Tree.Options, depth: usize, nodes: *usize) anyerror![]const Tree.Request {
    if (depth > @min(options.max_depth, 64) or input.len > options.max_nodes -| nodes.*) return error.QueryTooComplex;
    nodes.* += input.len;
    const result = try a.alloc(Tree.Request, input.len);
    for (result, input) |*target, source| {
        const field: u16 = if ((source.kind == .stats and source.kind.stats.script != null) or source.kind == .scripted_metric or source.kind == .filters or source.kind == .top_hits or source.kind == .multi_terms or source.kind == .composite) blk: {
            if (source.field != null) return error.InvalidQuery;
            break :blk 0;
        } else schema.fieldByName(source.field orelse return error.UnknownField) orelse return error.UnknownField;
        const ft: FieldType = if ((source.kind == .stats and source.kind.stats.script != null) or source.kind == .scripted_metric or source.kind == .filters or source.kind == .top_hits or source.kind == .multi_terms or source.kind == .composite) .u64 else (try burnish.value_source.field(schema, field, source.json, source.spatial)).type;
        target.* = .{ .name = source.name, .field = field, .json = source.json, .spatial = source.spatial, .pipelines = source.pipelines, .kind = switch (source.kind) {
            .multi_terms, .composite => |v| blk: {
                if (v.sources.len > 16) return error.QueryTooComplex;
                const sources = try a.alloc(Tree.Tuples.Source, v.sources.len);
                for (sources, v.sources) |*dst, src| {
                    dst.* = .{ .field = schema.fieldByName(src.field) orelse return error.UnknownField, .json = src.json, .spatial = src.spatial, .desc = src.desc, .missing_bucket = src.missing_bucket, .missing_first = src.missing_first };
                    if (src.histogram) |h| {
                        if ((h.interval == null) == (h.calendar == null) or (h.calendar != null and !std.mem.eql(u8, h.offset, "0")) or (h.calendar == null and h.offset_minutes != 0)) return error.InvalidQuery;
                        const zone = try calendarZone(a, io, h.calendar, h.offset_minutes, h.time_zone, h.tzif_directory);
                        const field_type = (try burnish.value_source.field(schema, dst.field, dst.json, dst.spatial)).type;
                        dst.transform = .{ .histogram = if (h.calendar) |unit| .{ .calendar = .{ .unit = unit, .offset_minutes = h.offset_minutes, .zone = zone } } else if (field_type == .f64 or field_type == .f32) .{ .float = .{ .width = try std.fmt.parseFloat(f64, h.interval.?), .offset = try std.fmt.parseFloat(f64, h.offset) } } else .{ .integer = .{ .width = try std.fmt.parseInt(u64, h.interval.?, 10), .offset = try std.fmt.parseInt(i64, h.offset, 10) } } };
                    }
                }
                const opts = Tree.Tuples.Options{ .sources = sources, .size = v.size, .after = v.after, .after_by_parent = v.after_by_parent, .order = v.order };
                break :blk if (source.kind == .multi_terms) .{ .multi_terms = opts } else .{ .composite = opts };
            },
            .filters => |values| blk: {
                if (values.len > options.max_buckets) return error.QueryTooComplex;
                const filters = try a.alloc(Tree.Filter, values.len);
                for (filters, values) |*filter, value| filter.* = .{ .name = value.name, .query = try burnish.query_parser.parse(a, schema, value.query) };
                break :blk .{ .filters = filters };
            },
            .stats => |v| blk: {
                var script: ?burnish.script.Document = null;
                if (v.script) |expression| {
                    if (expression.inputs.len > 64) return error.InvalidScript;
                    const fields = try a.alloc(burnish.script.Field, expression.inputs.len);
                    for (fields, expression.inputs) |*dst, src| dst.* = .{ .field = schema.fieldByName(src.field) orelse return error.UnknownField, .selector = src.selector, .json = src.json, .spatial = src.spatial };
                    script = .{ .program = expression.program, .inputs = fields };
                }
                break :blk .{ .stats = .{ .extended = v.extended, .script = script } };
            },
            .scripted_metric => |v| blk: {
                if (v.inputs.len > 63) return error.InvalidScript;
                const fields = try a.alloc(burnish.script.Field, v.inputs.len);
                for (fields, v.inputs) |*dst, src| dst.* = .{ .field = schema.fieldByName(src.field) orelse return error.UnknownField, .selector = src.selector, .json = src.json, .spatial = src.spatial };
                break :blk .{ .scripted_metric = .{ .inputs = fields, .initial = v.initial, .map = v.map, .reduce = v.reduce, .finalize = v.finalize, .mergeable = v.mergeable } };
            },

            .cardinality => |v| .{ .cardinality = v },
            .percentiles => |v| .{ .percentiles = v },
            .top_hits => |v| blk: {
                if (v.sorts.len > 64 or v.fields.len > 64) return error.InvalidQuery;
                const sorts = try a.alloc(burnish.search.SortSpec, v.sorts.len);
                for (sorts, v.sorts) |*target_sort, input_sort| {
                    if (std.mem.eql(u8, input_sort.field, "_score")) {
                        if (input_sort.json != null or input_sort.spatial != null) return error.InvalidQuery;
                        target_sort.* = .{ .kind = .score, .desc = input_sort.desc orelse true };
                        continue;
                    }
                    const fid = schema.fieldByName(input_sort.field) orelse return error.UnknownField;
                    target_sort.* = .{ .field = fid, .json = input_sort.json, .spatial = input_sort.spatial, .kind = if ((try burnish.value_source.field(schema, fid, input_sort.json, input_sort.spatial)).type.isNumeric()) .numeric else .string, .desc = input_sort.desc orelse false, .missing_first = input_sort.missing_first, .selector = input_sort.selector };
                }
                var projections: std.ArrayList(Tree.TopHits.Projection) = .empty;
                for (v.fields) |item| {
                    if (item == .string) {
                        try Tree.TopHits.expandFields(a, schema, &projections, item.string, null, false);
                    } else {
                        const input_field = try std.json.parseFromValueLeaky(struct { field: []const u8, json: ?burnish.json_source.Binding = null, spatial: ?burnish.spatial_source.Binding = null, stored: bool = false }, a, item, .{});
                        try Tree.TopHits.expandSources(a, schema, &projections, input_field.field, input_field.json, input_field.spatial, input_field.stored);
                    }
                }
                break :blk .{ .top_hits = .{ .sorts = sorts, .projections = projections.items, .size = v.size, .from = v.from } };
            },
            .terms => |v| .{ .terms = v },
            .facet => |v| blk: {
                if (v.root_components != null and (v.root != null or v.encoding != .escaped)) return error.InvalidQuery;
                const root = if (v.root_components) |components| try burnish.facet_path.encode(a, components) else v.root orelse "/";
                break :blk .{ .facet = .{ .root = root, .depth = v.depth, .encoding = v.encoding, .terms = v.terms } };
            },
            .ranges => |values| blk: {
                if (values.len > options.max_buckets) return error.QueryTooComplex;
                const ranges = try a.alloc(burnish.range_aggregation.Range, values.len);
                for (ranges, values) |*range, value| range.* = try burnish.range_aggregation.Range.fromText(ft, value.from, value.to);
                break :blk .{ .ranges = ranges };
            },
            .histogram => |v| blk: {
                if ((v.interval == null) == (v.calendar == null)) return error.InvalidQuery;
                if (v.calendar != null and !std.mem.eql(u8, v.offset, "0")) return error.InvalidQuery;
                if (v.calendar == null and v.offset_minutes != 0) return error.InvalidQuery;
                const zone = try calendarZone(a, io, v.calendar, v.offset_minutes, v.time_zone, v.tzif_directory);
                var h = burnish.histogram.Options{
                    .interval = if (v.calendar) |unit| .{ .calendar = .{ .unit = unit, .offset_minutes = v.offset_minutes, .zone = zone } } else if (ft == .f64 or ft == .f32) .{ .float = .{ .width = try std.fmt.parseFloat(f64, v.interval.?), .offset = try std.fmt.parseFloat(f64, v.offset) } } else .{ .integer = .{ .width = try std.fmt.parseInt(u64, v.interval.?, 10), .offset = try std.fmt.parseInt(i64, v.offset, 10) } },
                    .min_doc_count = v.min_doc_count,
                    .max_buckets = options.max_buckets,
                    .max_bytes = options.max_bytes,
                    .max_work = options.max_work,
                };
                if (v.hard_bounds) |b| h.hard_bounds = .{ .min = try burnish.range_aggregation.parseBoundary(ft, b.min), .max = try burnish.range_aggregation.parseBoundary(ft, b.max) };
                if (v.extended_bounds) |b| h.extended_bounds = .{ .min = try burnish.range_aggregation.parseBoundary(ft, b.min), .max = try burnish.range_aggregation.parseBoundary(ft, b.max) };
                break :blk .{ .histogram = h };
            },
        } };
        if (source.children.len != 0) target.children = try treeRequests(a, io, schema, source.children, options, depth + 1, nodes);
    }
    return result;
}
const TreeJsonOutput = struct {
    name: []const u8,
    field_type: []const u8,
    matched_docs: u64,
    missing_docs: u64,
    other_docs: u64,
    other_docs_exact: bool,
    stats: ?StatsJson,
    scripted_metric: ?struct { value: ?[]const u8, state: []const ?[]const u8 } = null,
    cardinality: ?u64 = null,
    cardinality_approximate: bool = false,
    pipelines: []const PipelineJson = &.{},
    percentiles: ?[]const PercentileJson = null,
    percentiles_approximate: bool = false,
    value_count: ?u64 = null,
    top_hits: ?[]const TopHitJson = null,
    snapshot: ?[]const u8 = null,
    next: ?Tree.Tuples.Cursor = null,
    time_zone_sha256: ?[]const u8,
    buckets: []const struct { key: []const u8, key_kind: []const u8, tuple: ?[]const struct { field: []const u8, field_type: []const u8, value: ?[]const u8 } = null, doc_count: u64, value_count: u64, children: []const TreeJsonOutput },
};
const PipelineJson = struct { name: []const u8, scope: []const u8, value: ?[]const u8, values: []const ?[]const u8, state: Tree.Pipeline.State };
fn pipelineJson(a: std.mem.Allocator, input: []const Tree.Pipeline.Output) ![]const PipelineJson {
    const output = try a.alloc(PipelineJson, input.len);
    for (output, input) |*target, source| {
        const values = try a.alloc(?[]const u8, source.values.len);
        for (values, source.values) |*value, x| value.* = if (x) |v| try std.fmt.allocPrint(a, "{d}", .{v}) else null;
        target.* = .{ .name = source.name, .scope = @tagName(source.scope), .value = if (source.value) |v| try std.fmt.allocPrint(a, "{d}", .{v}) else null, .values = values, .state = source.state };
    }
    return output;
}
const TopFieldJson = struct { field: []const u8, field_type: []const u8, json: ?burnish.json_source.Binding = null, spatial: ?burnish.spatial_source.Binding = null, stored: bool = false, values: []const []const u8 };
fn hexBytes(a: std.mem.Allocator, bytes: []const u8) ![]const u8 {
    const output = try a.alloc(u8, try std.math.mul(usize, bytes.len, 2));
    const hex = "0123456789abcdef";
    for (bytes, 0..) |byte, i| {
        output[i * 2] = hex[byte >> 4];
        output[i * 2 + 1] = hex[byte & 15];
    }
    return output;
}
const TopHitJson = struct { segment_ord: u32, doc_id: u32, score: ?f32 = null, sort_values: []const ?[]const u8, fields: []const TopFieldJson };
fn topHitsJson(a: std.mem.Allocator, schema: *const Schema, options: Tree.TopHits.Options, hits: []const Tree.TopHits.Hit) ![]const TopHitJson {
    const result = try a.alloc(TopHitJson, hits.len);
    for (result, hits) |*target, hit| {
        const sorts = try a.alloc(?[]const u8, hit.sort_values.len);
        for (sorts, hit.sort_values, options.sorts) |*value, v, spec| value.* = if (!v.present) null else if (spec.kind == .score) try std.fmt.allocPrint(a, "{d}", .{hit.score.?}) else if (spec.kind == .string) v.text else try numericText(a, (try burnish.value_source.field(schema, spec.field, spec.json, spec.spatial)).type, v.encoded);
        const fields = try a.alloc(TopFieldJson, hit.fields.len);
        for (fields, hit.fields) |*field, data| {
            const definition = try burnish.value_source.field(schema, data.field, data.json, data.spatial);
            const values = try a.alloc([]const u8, data.values.len);
            for (values, data.values) |*value, v| value.* = switch (v) {
                .text => |text| text,
                .numeric => |n| (try numericText(a, definition.type, n)).?,
                .binary => |bytes| try hexBytes(a, bytes),
            };
            field.* = .{ .field = definition.name, .field_type = definition.type.name(), .json = data.json, .spatial = data.spatial, .stored = data.stored, .values = values };
        }
        target.* = .{ .segment_ord = hit.segment_ord, .doc_id = hit.doc_id, .score = hit.score, .sort_values = sorts, .fields = fields };
    }
    return result;
}
const PercentileJson = struct { percent: f64, value: ?[]const u8 };
fn percentileJson(a: std.mem.Allocator, values: []const Tree.Percentiles.Value) ![]const PercentileJson {
    const output = try a.alloc(PercentileJson, values.len);
    for (output, values) |*target, value| target.* = .{ .percent = value.percent, .value = if (value.value) |v| try std.fmt.allocPrint(a, "{d}", .{v}) else null };
    return output;
}
fn treeOutput(a: std.mem.Allocator, schema: *const Schema, requests: []const Tree.Request, values: []const Tree.Output) anyerror![]const TreeJsonOutput {
    const result = try a.alloc(TreeJsonOutput, values.len);
    for (result, requests, values) |*target, request, value| {
        const ft: FieldType = if (request.kind == .scripted_metric or (request.kind == .stats and request.kind.stats.script != null)) .f64 else if (request.kind == .filters or request.kind == .top_hits or request.kind == .multi_terms or request.kind == .composite) .u64 else (try burnish.value_source.field(schema, request.field, request.json, request.spatial)).type;
        const buckets = try a.alloc(@typeInfo(@FieldType(TreeJsonOutput, "buckets")).pointer.child, value.buckets.len);
        for (buckets, value.buckets) |*bucket, source| bucket.* = .{
            .key = switch (source.key) {
                .filter, .term => |v| v,
                .tuple => |v| try std.fmt.allocPrint(a, "{x}", .{v}),
                .range => |v| try std.fmt.allocPrint(a, "{d}", .{v}),
                .histogram => |v| switch (v) {
                    .integer => |x| try std.fmt.allocPrint(a, "{d}", .{x}),
                    .float => |x| try std.fmt.allocPrint(a, "{d}", .{x}),
                },
            },
            .key_kind = @tagName(source.key),
            .doc_count = source.doc_count,
            .value_count = source.value_count,
            .children = try treeOutput(a, schema, request.children, source.children),
        };
        if (request.kind == .multi_terms or request.kind == .composite) {
            const sources = if (request.kind == .multi_terms) request.kind.multi_terms.sources else request.kind.composite.sources;
            for (buckets, value.buckets) |*bucket, source| {
                const decoded = try Tree.Tuples.decode(a, schema, sources, source.key.tuple);
                const entries = try a.alloc(@typeInfo(@typeInfo(@FieldType(@TypeOf(bucket.*), "tuple")).optional.child).pointer.child, sources.len);
                for (entries, sources, decoded) |*entry, spec, val| {
                    const field = try burnish.value_source.field(schema, spec.field, spec.json, spec.spatial);
                    entry.* = .{ .field = field.name, .field_type = field.type.name(), .value = switch (val) {
                        .missing => null,
                        .text => |s| s,
                        .numeric => |n| try numericText(a, field.type, n),
                        .bucket => |key| switch (key) {
                            .integer => |n| try std.fmt.allocPrint(a, "{d}", .{n}),
                            .float => |n| try std.fmt.allocPrint(a, "{d}", .{n}),
                        },
                    } };
                    if (spec.transform == .histogram) entry.field_type = if (spec.transform.histogram == .calendar) "date_bucket" else "histogram_bucket";
                }
                bucket.tuple = entries;
            }
        }
        const zone = if (request.kind == .histogram and request.kind.histogram.interval == .calendar) request.kind.histogram.interval.calendar.zone else null;
        target.* = .{ .name = value.name, .field_type = if (request.kind == .filters) "document" else ft.name(), .matched_docs = value.matched_docs, .missing_docs = value.missing_docs, .other_docs = value.other_docs, .other_docs_exact = value.other_docs_exact, .stats = if (value.stats) |v| try statsJson(a, ft, v) else null, .buckets = buckets, .time_zone_sha256 = try timezoneHash(a, zone) };
        if (value.scripted_metric) |metric| {
            const states = try a.alloc(?[]const u8, metric.state.len);
            for (states, metric.state) |*dst, src| dst.* = if (src) |x| try std.fmt.allocPrint(a, "{d}", .{x}) else null;
            target.scripted_metric = .{ .value = if (metric.value) |x| try std.fmt.allocPrint(a, "{d}", .{x}) else null, .state = states };
        }
        target.percentiles = if (value.percentiles) |v| try percentileJson(a, v) else null;
        target.percentiles_approximate = value.percentiles_approximate;
        target.value_count = value.value_count;
        target.cardinality = value.cardinality;
        target.cardinality_approximate = value.cardinality_approximate;
        target.pipelines = try pipelineJson(a, value.pipelines);
        target.next = value.next;
        if (request.kind == .multi_terms or request.kind == .composite) target.field_type = "tuple";
        if (value.top_hits) |hits| {
            target.field_type = "document";
            target.top_hits = try topHitsJson(a, schema, request.kind.top_hits, hits);
            target.snapshot = try a.dupe(u8, &std.fmt.bytesToHex(value.snapshot.?, .lower));
        }
    }
    return result;
}
fn cmdAggregate(gpa: std.mem.Allocator, io: Io, args: []const []const u8, providers: []const burnish.analysis.Provider, out: *Io.Writer) !void {
    if (args.len != 3) return error.Usage;
    // Bound input recursion before the typed JSON parser recurses. Escaped quotes are ignored.
    if (args[2].len > 1024 * 1024) return error.QueryTooComplex;
    var nesting: usize = 0;
    var quoted = false;
    var escaped = false;
    for (args[2]) |byte| {
        if (quoted) {
            if (escaped) {
                escaped = false;
            } else if (byte == '\\') {
                escaped = true;
            } else if (byte == '"') {
                quoted = false;
            }
        } else if (byte == '"') {
            quoted = true;
        } else if (byte == '{' or byte == '[') {
            nesting += 1;
            if (nesting > 256) return error.QueryTooComplex;
        } else if (byte == '}' or byte == ']') {
            if (nesting == 0) return error.InvalidQuery;
            nesting -= 1;
        }
    }
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    var budget = burnish.query_memory.Budget{ .backing = arena.allocator(), .max_bytes = 64 * 1024 * 1024 };
    const a = budget.allocator();
    var reader = try IndexReader.openWithProviders(gpa, io, args[0], providers);
    defer reader.deinit();
    const Input = struct { aggregations: []const TreeJsonRequest, options: Tree.Options = .{} };
    const parsed = try std.json.parseFromSlice(Input, a, args[2], .{});
    var nodes: usize = 0;
    const requests = try treeRequests(a, io, &reader.schema, parsed.value.aggregations, parsed.value.options, 1, &nodes);
    const query = try burnish.query_parser.parse(a, &reader.schema, args[1]);
    var result = try reader.aggregateTree(gpa, query, requests, parsed.value.options);
    defer result.deinit();
    const output = try treeOutput(a, &reader.schema, requests, result.aggregations);
    const json = try std.json.Stringify.valueAlloc(a, .{ .aggregations = output }, .{});
    try out.print("{s}\n", .{json});
}

test "ZS-323 CLI parseFieldSpec preserves commas inside ngram(min,max) and rejects duplicates" {
    const a = std.testing.allocator;
    var schema = Schema.init(a);
    defer schema.deinit();

    try parseFieldSpec(&schema, "title:text,offsets,chain=standard|word_delimiter|ascii_lowercase|edge_ngram(2,8),stored");
    try std.testing.expectEqual(@as(usize, 1), schema.numFields());
    const f = schema.field(0);
    try std.testing.expect(f.offsets);
    try std.testing.expect(f.stored);
    const chain = f.analysis_chain.?;
    try std.testing.expectEqual(@as(usize, 3), chain.filters.len);
    try std.testing.expectEqual(burnish.analysis.FilterKind.word_delimiter, chain.filters[0]);
    try std.testing.expectEqual(burnish.analysis.FilterKind.ascii_lowercase, chain.filters[1]);
    try std.testing.expectEqual(burnish.analysis.FilterKind.edge_ngram, chain.filters[2]);
    try std.testing.expectEqual(@as(u16, 2), chain.edge_ngram.?.min_gram);
    try std.testing.expectEqual(@as(u16, 8), chain.edge_ngram.?.max_gram);

    // Duplicate parameterized filter or unbalanced parens MUST fail closed.
    try std.testing.expectError(error.InvalidAnalyzerConfig, parseFieldSpec(&schema, "bad1:text,chain=standard|ngram(2,3)|ngram(3,4)"));
    try std.testing.expectError(error.InvalidAnalyzerConfig, parseFieldSpec(&schema, "bad2:text,chain=standard|edge_ngram(2,8"));
}
