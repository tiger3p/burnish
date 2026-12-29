//! End-to-end verification for `ZS-272` (`[LANG-1]`):
//! - Product-layer External Tokenizer C ABI dynamic plugin loader (`.dylib`/`.so`)
//!   strictly isolated in `src/product/analysis/` (`src/core/` stays 100% pure Zig).
//! - ABI rejection, OOM `FailingAllocator` sweep, ProviderGuard invariants, stack-copy
//!   isolation, custom C `normalize()`, and `rewriteKey` ASLR pointer-independence.
//! - 4-thread concurrent stress across C ABI + Japanese MeCab + Chinese Jieba + Snowball.
//! - `serve.Config` `tokenizer_plugins` parsing & live `ClusterNode` multilingual E2E
//!   with immediate plugin-set drop verifying atomic-refcounted `dlclose` safety.
const std = @import("std");
const builtin = @import("builtin");
const A = std.mem.Allocator;
const zs = @import("wimble_kernel").root;
const corpus = @import("wimble_kernel").query.corpus;
const fixtures = @import("wimble_kernel").testing.korean;
const envs = @import("../../runtime/environment.zig");
const model_schema = @import("wimble_kernel").model.schema;
const logical = @import("../../protocol/search/query.zig");
const ingress_mod = @import("../gateway/ingress.zig");
const gw_config = @import("../gateway/configuration.zig");
const cluster_node = @import("../cluster/cluster_node.zig");
const ClusterNode = cluster_node.ClusterNode;
const ShardSpec = cluster_node.ShardSpec;
const tokenizer_plugin = @import("tokenizer_plugin.zig");
const serve = @import("../../cli/serve.zig");
const sdk = @import("../../client.zig");

const dyn_ext = switch (builtin.os.tag) {
    .macos => "dylib",
    .windows => "dll",
    else => "so",
};
const sample_tok_plugin_path = "zig-out/test-plugins/libwimble_test_tokenizer_plugin." ++ dyn_ext;
const bad_abi_tok_plugin_path = "zig-out/test-plugins/libwimble_test_bad_abi_tokenizer_plugin." ++ dyn_ext;

fn lang1TokenHash() [32]u8 {
    @setEvalBranchQuota(10_000);
    var out: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash("lang1-secret", &out, .{});
    return out;
}

fn callSdk(io: std.Io, c: *sdk.Client, req: *?*sdk.Request) !*sdk.Result {
    const Ctx = struct {
        io: std.Io,
        done: std.Io.Event = .unset,
        res: ?*sdk.Result = null,
        err: ?anyerror = null,
        fn completed(ptr: *anyopaque, v: sdk.Completion) void {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            switch (v) {
                .result => |r| self.res = r,
                .transport => |f| self.err = f.cause,
            }
        }
        fn closed(ptr: *anyopaque, _: sdk.Ticket) void {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            self.done.set(self.io);
        }
    };
    var ctx = Ctx{ .io = io };
    _ = try c.submit(req, .{ .response_bytes = 256 * 1024, .deadline_ns = 15 * std.time.ns_per_s }, .{
        .context = &ctx,
        .completed = Ctx.completed,
        .closed = Ctx.closed,
    });
    ctx.done.waitUncancelable(io);
    if (ctx.err) |e| return e;
    return ctx.res.?;
}

fn buildSampleJapaneseHandle(a: A) !zs.japanese.Handle {
    const ipadic_sys = try fixtures.dictionary(a, 0, &.{
        .{ .text = "東京", .feature = "名詞,固有名詞,地域,一般,*,*,東京,トウキョウ,トーキョー", .cost = -1000 },
        .{ .text = "で", .feature = "助詞,格助詞,一般,*,*,*,で,デ,デ", .cost = -500 },
        .{ .text = "寿司", .feature = "名詞,一般,*,*,*,*,寿司,スシ,スシ", .cost = -1000 },
        .{ .text = "を", .feature = "助詞,格助詞,一般,*,*,*,を,ヲ,ヲ", .cost = -500 },
        .{ .text = "食べ", .feature = "動詞,自立,*,*,一段,連用形,食べる,タベ,タベ", .cost = -1000 },
        .{ .text = "た", .feature = "助動詞,*,*,*,特殊・タ,基本形,た,タ,タ", .cost = -500 },
        .{ .text = "食べる", .feature = "動詞,自立,*,*,一段,基本形,食べる,タベル,タベル", .cost = -1000 },
    });
    defer a.free(ipadic_sys);
    const unk = try fixtures.dictionary(a, 2, &.{
        .{ .text = "DEFAULT", .feature = "名詞,一般,*,*,*,*,*,*,*", .cost = 10000 },
        .{ .text = "SPACE", .feature = "空白,*,*,*,*,*,*,*,*", .cost = 10000 },
        .{ .text = "ALPHA", .feature = "名詞,固有名詞,*,*,*,*,*,*,*", .cost = 10000 },
        .{ .text = "BETA", .feature = "記号,一般,*,*,*,*,*,*,*", .cost = 10000 },
    });
    defer a.free(unk);
    var base_fix = try fixtures.Fixture.init(a);
    defer base_fix.deinit();
    return zs.japanese.Handle.init(a, .{
        .system = ipadic_sys,
        .unknown = unk,
        .characters = base_fix.characters,
        .matrix = &base_fix.matrix,
    }, .{ .format = .ipadic, .use_base_form = true });
}

test "LANG-1 C ABI external tokenizer plugin: ABI rejection, OOM safety, offsets, gaps, normalize, highlighting, and ASLR rewriteKey" {
    const a = std.testing.allocator;
    const io = std.testing.io;

    // 1. Fail-closed path / ABI / duplicate checks.
    try std.testing.expectError(error.InvalidPluginPath, tokenizer_plugin.LoadedTokenizerPlugin.load(a, ""));
    try std.testing.expectError(error.PluginOpenFailed, tokenizer_plugin.LoadedTokenizerPlugin.load(a, "zig-out/test-plugins/missing_tok." ++ dyn_ext));
    try std.testing.expectError(error.IncompatiblePluginAbi, tokenizer_plugin.LoadedTokenizerPlugin.load(a, bad_abi_tok_plugin_path));
    try std.testing.expectError(
        error.DuplicateAnalyzerProvider,
        tokenizer_plugin.TokenizerPluginSet.load(a, &.{}, &.{ sample_tok_plugin_path, sample_tok_plugin_path }),
    );

    // 2. FailingAllocator OOM sweep over LoadedTokenizerPlugin.load (0 leaks!).
    for (0..64) |fail_idx| {
        var fa = std.testing.FailingAllocator.init(a, .{ .fail_index = fail_idx });
        const loaded = tokenizer_plugin.LoadedTokenizerPlugin.load(fa.allocator(), sample_tok_plugin_path);
        if (loaded) |val| {
            var mut_val = val;
            mut_val.deinit();
            break;
        } else |err| {
            try std.testing.expectEqual(error.OutOfMemory, err);
        }
    }

    // 3. Load the C plugin TWICE (distinct heap TokenizerInstance handles) to prove
    //    `rewriteKey` SHA-256 never leaks ASLR heap addresses!
    var plug_a = try tokenizer_plugin.LoadedTokenizerPlugin.load(a, sample_tok_plugin_path);
    defer plug_a.deinit();
    var plug_b = try tokenizer_plugin.LoadedTokenizerPlugin.load(a, sample_tok_plugin_path);
    defer plug_b.deinit();

    try std.testing.expectEqualStrings("wimble-sample-tokenizer-plugin", plug_a.plugin_name);
    try std.testing.expectEqual(@as(usize, 1), plug_a.providers.len);
    try std.testing.expect(plug_a.providers[0].factory.ctx != plug_b.providers[0].factory.ctx);

    var sch_a = zs.schema.Schema.init(a);
    defer sch_a.deinit();
    try sch_a.registerProvider(plug_a.providers[0]);
    try sch_a.registerAnalyzer(.{
        .name = "patent",
        .chain = .{ .tokenizer = .external, .external_tokenizer = .{ .id = "domain_patent_c", .version = 1 } },
    });
    _ = try sch_a.addField(.{ .name = "code", .type = .text, .analyzer = "patent", .stored = true, .offsets = true });

    var sch_b = zs.schema.Schema.init(a);
    defer sch_b.deinit();
    try sch_b.registerProvider(plug_b.providers[0]);
    try sch_b.registerAnalyzer(.{
        .name = "patent",
        .chain = .{ .tokenizer = .external, .external_tokenizer = .{ .id = "domain_patent_c", .version = 1 } },
    });
    _ = try sch_b.addField(.{ .name = "code", .type = .text, .analyzer = "patent", .stored = true, .offsets = true });

    // Tokenization contract: exact byte offsets, stack-buffer poisoning copy safety,
    // `"SKIP"` position gap (both interior and trailing `EndState.increment`).
    {
        var arena = std.heap.ArenaAllocator.init(a);
        defer arena.deinit();
        const az = try sch_a.configureAnalyzer(arena.allocator(), sch_a.fields.items[0]);
        const sample = "PAT-2026/US12345;SKIP;Acetaminophen-500mg;SKIP";
        var ts = try az.tokenStream(arena.allocator(), sample);

        var texts: std.ArrayList([]const u8) = .empty;
        var incs: std.ArrayList(u32) = .empty;
        var starts: std.ArrayList(u32) = .empty;
        var ends: std.ArrayList(u32) = .empty;
        while (ts.next()) {
            try texts.append(arena.allocator(), try arena.allocator().dupe(u8, ts.token.text));
            try incs.append(arena.allocator(), ts.token.increment);
            try starts.append(arena.allocator(), ts.token.start);
            try ends.append(arena.allocator(), ts.token.end);
        }
        const final = try ts.end();
        try std.testing.expectEqual(@as(usize, 5), texts.items.len);
        try std.testing.expectEqualStrings("pat", texts.items[0]);
        try std.testing.expectEqual(@as(u32, 1), incs.items[0]);
        try std.testing.expectEqual(@as(u32, 0), starts.items[0]);
        try std.testing.expectEqual(@as(u32, 3), ends.items[0]);
        try std.testing.expectEqualStrings("2026", texts.items[1]);
        try std.testing.expectEqualStrings("us12345", texts.items[2]);
        try std.testing.expectEqualStrings("acetaminophen", texts.items[3]);
        // `"SKIP"` between `US12345` and `Acetaminophen` increments position gap to 2!
        try std.testing.expectEqual(@as(u32, 2), incs.items[3]);
        try std.testing.expectEqualStrings("500mg", texts.items[4]);
        try std.testing.expectEqual(@as(u32, @intCast(sample.len)), final.offset);
        // Trailing `;SKIP` preserved in `EndState.increment == 1`!
        try std.testing.expectEqual(@as(u32, 1), final.increment);

        // Fault injection triggers from C plugin MUST fail closed!
        try std.testing.expectError(error.ExternalAnalyzerFailure, az.tokenStream(arena.allocator(), "__fail__"));
        try std.testing.expectError(error.ExternalAnalyzerFailure, az.tokenStream(arena.allocator(), "__bad_offset__"));
        try std.testing.expectError(error.ExternalAnalyzerFailure, az.tokenStream(arena.allocator(), "__bad_utf8__"));
        try std.testing.expectError(error.ExternalAnalyzerFailure, sch_a.normalizeField(a, sch_a.fields.items[0], "__bad_utf8__"));
    }

    // Custom C `normalize()` strips `'-'` and lowercases!
    {
        const norm = try sch_a.normalizeField(a, sch_a.fields.items[0], "US-12345");
        defer a.free(norm);
        try std.testing.expectEqualStrings("us12345", norm);
    }

    // Core `IndexWriter` + `IndexReader` + highlighting + regex `rewriteKey` ASLR determinism!
    var dir = std.testing.tmpDir(.{});
    defer dir.cleanup();
    const idx_path = try std.fmt.allocPrint(a, ".zig-cache/tmp/{s}", .{dir.sub_path});
    defer a.free(idx_path);

    var writer = try zs.IndexWriter.create(a, io, idx_path, &sch_a);
    defer writer.deinit();
    try writer.addEncodedDocument(.{ .fields = &.{.{ .field_id = 0, .value = "PAT-2026/US12345;SKIP;Acetaminophen-500mg" }} });
    try writer.commit();

    // Open reader against `sch_b` (loaded from a SECOND independent `dlopen`!)
    var reader_a = try zs.IndexReader.openWithProviders(a, io, idx_path, plug_a.providers);
    defer reader_a.deinit();
    var reader_b = try zs.IndexReader.openWithProviders(a, io, idx_path, plug_b.providers);
    defer reader_b.deinit();

    var q_arena = std.heap.ArenaAllocator.init(a);
    defer q_arena.deinit();
    const qa = try zs.query_parser.parse(q_arena.allocator(), &sch_a, "code:/US-123.*/");
    const qb = try zs.query_parser.parse(q_arena.allocator(), &sch_b, "code:/US-123.*/");

    const key_a = corpus.rewriteKey(qa.root.multi_term);
    const key_b = corpus.rewriteKey(qb.root.multi_term);
    try std.testing.expectEqualSlices(u8, &key_a, &key_b);

    const hits = try reader_b.search(q_arena.allocator(), qb, 10);
    try std.testing.expectEqual(@as(usize, 1), hits.len);

    // Highlighting uses exact byte offsets preserved from C plugin ("US12345" = bytes 9..16)!
    var hl = try reader_b.highlight(a, qb, .{ .segment_ord = 0, .doc_id = 0 }, 0, .{});
    defer hl.deinit();
    try std.testing.expectEqual(@as(usize, 1), hl.ranges.len);
    try std.testing.expectEqual(@as(u32, 9), hl.ranges[0].start);
    try std.testing.expectEqual(@as(u32, 16), hl.ranges[0].end);

    // Critical UAF/dlclose regression test: parse a regex query against a temporary
    // `parsing_schema` backed by an independent `dlopen` (`plug_ephemeral`), IMMEDIATELY
    // unload BOTH `plug_ephemeral` and `parsing_schema` (triggering `destroy_instance` +
    // `dlclose`), and then execute `search`, `count`, and `highlight` against `reader_b`!
    {
        const q_detached = blk_det: {
            var plug_ephemeral = try tokenizer_plugin.LoadedTokenizerPlugin.load(a, sample_tok_plugin_path);
            defer plug_ephemeral.deinit();
            var parsing_schema = zs.schema.Schema.init(a);
            defer parsing_schema.deinit();
            try parsing_schema.registerProvider(plug_ephemeral.providers[0]);
            try parsing_schema.registerAnalyzer(.{
                .name = "patent",
                .chain = .{ .tokenizer = .external, .external_tokenizer = .{ .id = "domain_patent_c", .version = 1 } },
            });
            _ = try parsing_schema.addField(.{ .name = "code", .type = .text, .analyzer = "patent", .stored = true, .offsets = true });
            break :blk_det try zs.query_parser.parse(q_arena.allocator(), &parsing_schema, "code:/US-123.*/");
        };
        // `plug_ephemeral` and `parsing_schema` are BOTH completely destroyed & dlclosed!
        try std.testing.expect(q_detached.root.multi_term.regex_options.normalization_provider.?.bound_handle == null);
        try std.testing.expect(q_detached.root.multi_term.regex_options.normalization_provider.?.deferred_provider != null);

        // Direct `regex.Engine.init` without a live Schema MUST fail closed (never UAF).
        try std.testing.expectError(
            error.InvalidQuery,
            zs.regex.Engine.init(a, q_detached.root.multi_term.text, q_detached.root.multi_term.regex_options, 100_000),
        );

        // Executing against `reader_b` binds `reader_b.schema`'s live pinned provider cleanly!
        try std.testing.expectEqual(@as(u64, 1), try reader_b.count(q_arena.allocator(), q_detached));
        const det_hits = try reader_b.search(q_arena.allocator(), q_detached, 10);
        try std.testing.expectEqual(@as(usize, 1), det_hits.len);
        var det_hl = try reader_b.highlight(a, q_detached, .{ .segment_ord = 0, .doc_id = 0 }, 0, .{});
        defer det_hl.deinit();
        try std.testing.expectEqual(@as(u32, 9), det_hl.ranges[0].start);
        try std.testing.expectEqual(@as(u32, 16), det_hl.ranges[0].end);
    }
}

test "LANG-1 4-thread concurrent stress across C ABI, Japanese MeCab, Chinese Jieba, and Snowball analyzers" {
    const a = std.testing.allocator;

    var plug = try tokenizer_plugin.LoadedTokenizerPlugin.load(a, sample_tok_plugin_path);
    defer plug.deinit();
    var ja = try buildSampleJapaneseHandle(a);
    defer ja.deinit();
    var zh = try zs.chinese.Handle.initDefault(a, .{ .mode = .search, .use_default_stop_words = true });
    defer zh.deinit();

    var sch = zs.schema.Schema.init(a);
    defer sch.deinit();
    try sch.registerProvider(plug.providers[0]);
    try sch.registerProvider(ja.provider());
    try sch.registerProvider(zh.provider());
    try sch.registerAnalyzer(.{
        .name = "c_pat",
        .chain = .{ .tokenizer = .external, .external_tokenizer = plug.providers[0].spec },
    });
    try sch.registerAnalyzer(.{
        .name = "ja_ipadic",
        .chain = .{ .tokenizer = .external, .external_tokenizer = ja.provider().spec },
    });
    try sch.registerAnalyzer(.{
        .name = "zh_jieba",
        .chain = .{ .tokenizer = .external, .external_tokenizer = zh.provider().spec },
    });
    _ = try sch.addField(.{ .name = "code", .type = .text, .analyzer = "c_pat" });
    _ = try sch.addField(.{ .name = "ja", .type = .text, .analyzer = "ja_ipadic" });
    _ = try sch.addField(.{ .name = "zh", .type = .text, .analyzer = "zh_jieba" });
    _ = try sch.addField(.{ .name = "en", .type = .text, .analyzer = "english" });
    _ = try sch.addField(.{ .name = "de", .type = .text, .analyzer = "german" });

    const Worker = struct {
        schema: *const zs.schema.Schema,
        err: ?anyerror = null,

        fn run(self: *@This()) void {
            const alloc = std.heap.page_allocator;
            for (0..80) |_| {
                var arena = std.heap.ArenaAllocator.init(alloc);
                defer arena.deinit();
                const ar = arena.allocator();

                const az_c = self.schema.configureAnalyzer(ar, self.schema.fields.items[0]) catch |e| {
                    self.err = e;
                    return;
                };
                const tc = zs.analysis.tokenizeAll(ar, &az_c, "PAT-2026/US12345;SKIP;500mg") catch |e| {
                    self.err = e;
                    return;
                };
                if (tc.len != 4 or !std.mem.eql(u8, tc[2].text, "us12345")) {
                    self.err = error.UnexpectedToken;
                    return;
                }

                const az_ja = self.schema.configureAnalyzer(ar, self.schema.fields.items[1]) catch |e| {
                    self.err = e;
                    return;
                };
                const tja = zs.analysis.tokenizeAll(ar, &az_ja, "東京で寿司を食べた") catch |e| {
                    self.err = e;
                    return;
                };
                if (tja.len != 3 or !std.mem.eql(u8, tja[2].text, "食べる")) {
                    self.err = error.UnexpectedToken;
                    return;
                }

                const az_zh = self.schema.configureAnalyzer(ar, self.schema.fields.items[2]) catch |e| {
                    self.err = e;
                    return;
                };
                const tzh = zs.analysis.tokenizeAll(ar, &az_zh, "我在北京大学研究搜索引擎") catch |e| {
                    self.err = e;
                    return;
                };
                if (tzh.len < 5) {
                    self.err = error.UnexpectedToken;
                    return;
                }

                const ten = zs.analysis.tokenizeAll(ar, &zs.analysis.english_analyzer, "The running generalizations") catch |e| {
                    self.err = e;
                    return;
                };
                if (ten.len != 2 or !std.mem.eql(u8, ten[0].text, "run") or !std.mem.eql(u8, ten[1].text, "general")) {
                    self.err = error.UnexpectedToken;
                    return;
                }

                const tde = zs.analysis.tokenizeAll(ar, &zs.analysis.german_analyzer, "Die Häuser an der Straße") catch |e| {
                    self.err = e;
                    return;
                };
                if (tde.len != 2 or !std.mem.eql(u8, tde[0].text, "haus") or !std.mem.eql(u8, tde[1].text, "strass")) {
                    self.err = error.UnexpectedToken;
                    return;
                }
            }
        }
    };

    var workers: [4]Worker = undefined;
    var threads: [4]std.Thread = undefined;
    for (&workers, 0..) |*w, i| {
        w.* = .{ .schema = &sch };
        threads[i] = try std.Thread.spawn(.{}, Worker.run, .{w});
    }
    for (threads) |th| th.join();
    for (workers) |w| {
        if (w.err) |e| return e;
    }
}

test "LANG-1 serve.Config tokenizer_plugins JSON parsing and TokenizerPluginSet" {
    const a = std.testing.allocator;
    const cfg_json = try std.fmt.allocPrint(
        a,
        "{{\"directory\":\"/tmp/z\",\"sources\":[],\"credentials\":[],\"ingress\":{{\"listen\":{{\"ip4\":{{\"bytes\":[127,0,0,1],\"port\":0}}}},\"certificate\":\"a\",\"private_key\":\"b\",\"connections\":8,\"call_budget\":8,\"frame_bytes\":65536,\"input_bytes\":65536,\"response_bytes\":65536,\"handshake_ns\":1000,\"drain_ns\":1000,\"certificate_bytes\":65536}},\"tokenizer_plugins\":[\"{s}\"]}}",
        .{sample_tok_plugin_path},
    );
    defer a.free(cfg_json);

    const parsed = try std.json.parseFromSlice(serve.Config, a, cfg_json, .{ .ignore_unknown_fields = false, .allocate = .alloc_always });
    defer parsed.deinit();
    try std.testing.expectEqual(@as(usize, 1), parsed.value.tokenizer_plugins.len);
    try std.testing.expectEqualStrings(sample_tok_plugin_path, parsed.value.tokenizer_plugins[0]);

    var zh = try zs.chinese.Handle.initDefault(a, .{ .mode = .accurate });
    defer zh.deinit();
    var set = try tokenizer_plugin.TokenizerPluginSet.load(a, &.{zh.provider()}, parsed.value.tokenizer_plugins);
    defer set.deinit();
    try std.testing.expectEqual(@as(usize, 2), set.slice().len);
    try std.testing.expectEqualStrings("domain_patent_c", set.slice()[1].spec.id);
}

test "LANG-1 live ClusterNode E2E: Snowball EN/DE + Japanese MeCab + Chinese Jieba + C ABI plugin with early plugin unload" {
    const a = std.testing.allocator;
    const io = std.testing.io;

    var dir = std.testing.tmpDir(.{});
    defer dir.cleanup();

    const root_env = try envs.Environment.create(a, io, null);
    defer root_env.destroy() catch unreachable;

    const domain: [16]u8 = @splat(0x72);
    const loopback0 = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
    const ingress_plan = ingress_mod.Plan{
        .listen = loopback0,
        .certificate = "testdata/client-tls/localhost.pem",
        .private_key = "testdata/client-tls/localhost-key.pem",
        .connections = 8,
        .call_budget = 8,
        .frame_bytes = 64 * 1024,
        .input_bytes = 512 * 1024,
        .response_bytes = 512 * 1024,
        .handshake_ns = 5 * std.time.ns_per_s,
        .drain_ns = 5 * std.time.ns_per_s,
        .certificate_bytes = 64 * 1024,
    };
    const creds = [_]gw_config.Credential{.{
        .client = "admin",
        .token_sha256 = lang1TokenHash(),
        .management = true,
    }};
    const voters = [_]u64{1};

    // Create ClusterNode in an inner scope and IMMEDIATELY release `TokenizerPluginSet`,
    // `ja`, `zh`, and local `schema` after `ClusterNode.create()` returns — proving
    // `ClusterNode.owned_providers` + `self.schemas` keep all providers & `dlclose`
    // pinned cleanly until `ClusterNode.destroy()` completes!
    const node = blk: {
        var ja = try buildSampleJapaneseHandle(a);
        defer ja.deinit();
        var zh = try zs.chinese.Handle.initDefault(a, .{ .mode = .search, .use_default_stop_words = true });
        defer zh.deinit();
        var tok_set = try tokenizer_plugin.TokenizerPluginSet.load(
            a,
            &.{ ja.provider(), zh.provider() },
            &.{sample_tok_plugin_path},
        );
        defer tok_set.deinit();

        var schema = model_schema.Schema.init(a);
        defer schema.deinit();
        for (tok_set.slice()) |p| try schema.registerProvider(p);
        try schema.registerAnalyzer(.{
            .name = "ja_mecab",
            .chain = .{ .tokenizer = .external, .external_tokenizer = ja.provider().spec },
        });
        try schema.registerAnalyzer(.{
            .name = "zh_jieba",
            .chain = .{ .tokenizer = .external, .external_tokenizer = zh.provider().spec },
        });
        try schema.registerAnalyzer(.{
            .name = "patent_c",
            .chain = .{ .tokenizer = .external, .external_tokenizer = .{ .id = "domain_patent_c", .version = 1 } },
        });
        _ = try schema.addField(.{ .name = "en", .type = .text, .analyzer = "english", .stored = true });
        _ = try schema.addField(.{ .name = "de", .type = .text, .analyzer = "german", .stored = true });
        _ = try schema.addField(.{ .name = "ja", .type = .text, .analyzer = "ja_mecab", .stored = true });
        _ = try schema.addField(.{ .name = "zh", .type = .text, .analyzer = "zh_jieba", .stored = true });
        _ = try schema.addField(.{ .name = "code", .type = .text, .analyzer = "patent_c", .stored = true });

        const specs = [_]ShardSpec{.{
            .shard_id = 1,
            .kind = "doc",
            .range_first = 0,
            .range_last = std.math.maxInt(u64),
            .voters = &voters,
            .schema = &schema,
        }};

        break :blk try ClusterNode.create(root_env, dir.dir, .{
            .domain = domain,
            .node_id = 1,
            .peer_listen = loopback0,
            .meta_voters = &voters,
            .shards = &specs,
            .credentials = &creds,
            .ingress = ingress_plan,
            .providers = tok_set.slice(),
            .cpu_workers = 2,
            .data_heap_bytes = 32 * 1024 * 1024,
            .control_heap_bytes = 32 * 1024 * 1024,
            .native_heap_bytes = 32 * 1024 * 1024,
            .wal_segment_bytes = 256 * 1024,
            .body_part_bytes = 64 * 1024,
            .checkpoint_wal_bytes = 1024 * 1024,
            .tick_ms = 10,
        });
    };
    defer node.destroy();
    try node.awaitReady(5 * std.time.ns_per_s);

    const client = try sdk.Client.create(a, io, .{
        .endpoint = .{ .host = "127.0.0.1", .port = node.clientAddress().getPort(), .server_name = "localhost" },
        .trust = .{ .file = "testdata/client-tls/localhost.pem" },
        .credential = "lang1-secret",
        .expected_domain = domain,
        .expected_client = "admin",
        .heap_bytes = 4 << 20,
        .active_calls = 4,
        .frame_bytes = ingress_plan.frame_bytes,
        .worker_count = 1,
        .stack_bytes = try sdk.Client.stackBytes(1),
        .handshake_ns = 5 * std.time.ns_per_s,
        .drain_ns = 5 * std.time.ns_per_s,
        .certificate_bytes = ingress_plan.certificate_bytes,
    });
    defer {
        client.close();
        client.join() catch {};
        client.destroy() catch {};
    }
    try client.awaitReady();

    // Index 2 multilingual docs via TLS SDK!
    const docs = [_]struct { key: []const u8, json: []const u8 }{
        .{
            .key = "m1",
            .json = "{\"fields\":{\"en\":\"The running foxes made generalizations\",\"de\":\"Die Häuser an der Straße\",\"ja\":\"東京で寿司を食べた\",\"zh\":\"我在北京大学研究搜索引擎\",\"code\":\"PAT-2026/US12345;SKIP;Acetaminophen-500mg\"}}",
        },
        .{
            .key = "m2",
            .json = "{\"fields\":{\"en\":\"Quiet sleeping cats\",\"de\":\"Kleines Dorf\",\"ja\":\"東京\",\"zh\":\"上海数据库\",\"code\":\"EP-2025/WO99999\"}}",
        },
    };
    for (docs, 0..) |doc, i| {
        var j = try sdk.protocol.json.Document.parse(a, doc.json, .{ .nodes = 64, .depth = 8 });
        defer j.deinit();
        const rid = try std.fmt.allocPrint(a, "lang-put-{d}", .{i});
        defer a.free(rid);
        var req: ?*sdk.Request = try sdk.Request.mutation(client.environment(), .{ .domain = domain, .operation = .put, .key = .{ .kind = "doc", .key = doc.key } }, rid, &j.value, 64 * 1024, .{ .nodes = 64, .depth = 8 });
        defer if (req) |r| r.release();
        const res = try callSdk(io, client, &req);
        defer res.release();
        try std.testing.expect(res.value() == .mutation and res.value().mutation == .applied);
    }

    const kinds = [_][]const u8{"doc"};

    // 1. English Snowball stemming: "generalizations" indexed as "general" (and "running" as "run")!
    {
        const qnodes = [_]logical.Node{.{ .term = .{ .field = "en", .value = "general" } }};
        var req: ?*sdk.Request = try sdk.Request.search(client.environment(), .{
            .kinds = &kinds,
            .query = .{ .plan = .{ .nodes = &qnodes, .root = 0 } },
            .mode = .fresh,
            .limit = 10,
        }, 256 * 1024);
        defer if (req) |r| r.release();
        const res = try callSdk(io, client, &req);
        defer res.release();
        try std.testing.expect(res.value() == .search);
        try std.testing.expectEqual(@as(u64, 1), res.value().search.count);
        try std.testing.expectEqualStrings("m1", res.value().search.hits[0].key);
    }

    // 2. German Snowball stemming: "Häuser" indexed as "haus" and "Straße" as "strass"!
    {
        const qnodes = [_]logical.Node{.{ .term = .{ .field = "de", .value = "haus" } }};
        var req: ?*sdk.Request = try sdk.Request.search(client.environment(), .{
            .kinds = &kinds,
            .query = .{ .plan = .{ .nodes = &qnodes, .root = 0 } },
            .mode = .fresh,
            .limit = 10,
        }, 256 * 1024);
        defer if (req) |r| r.release();
        const res = try callSdk(io, client, &req);
        defer res.release();
        try std.testing.expect(res.value() == .search);
        try std.testing.expectEqual(@as(u64, 1), res.value().search.count);
        try std.testing.expectEqualStrings("m1", res.value().search.hits[0].key);
    }

    // 3. Japanese MeCab IPADIC lemmatization: inflected "食べた" indexed as base form "食べる"!
    {
        const qnodes = [_]logical.Node{.{ .term = .{ .field = "ja", .value = "食べる" } }};
        var req: ?*sdk.Request = try sdk.Request.search(client.environment(), .{
            .kinds = &kinds,
            .query = .{ .plan = .{ .nodes = &qnodes, .root = 0 } },
            .mode = .fresh,
            .limit = 10,
        }, 256 * 1024);
        defer if (req) |r| r.release();
        const res = try callSdk(io, client, &req);
        defer res.release();
        try std.testing.expect(res.value() == .search);
        try std.testing.expectEqual(@as(u64, 1), res.value().search.count);
        try std.testing.expectEqualStrings("m1", res.value().search.hits[0].key);
    }

    // 4. Chinese Jieba `.search` mode: sub-word "大学" matches "北京大学" in m1!
    {
        const qnodes = [_]logical.Node{.{ .term = .{ .field = "zh", .value = "大学" } }};
        var req: ?*sdk.Request = try sdk.Request.search(client.environment(), .{
            .kinds = &kinds,
            .query = .{ .plan = .{ .nodes = &qnodes, .root = 0 } },
            .mode = .fresh,
            .limit = 10,
        }, 256 * 1024);
        defer if (req) |r| r.release();
        const res = try callSdk(io, client, &req);
        defer res.release();
        try std.testing.expect(res.value() == .search);
        try std.testing.expectEqual(@as(u64, 1), res.value().search.count);
        try std.testing.expectEqualStrings("m1", res.value().search.hits[0].key);
    }

    // 5. C ABI `domain_patent_c` prefix expansion query on live dictionary ("us123" -> matches "us12345")!
    {
        const qnodes = [_]logical.Node{.{ .expansion = .{ .field = "code", .kind = .prefix, .limit = 16, .text = "us123" } }};
        var req: ?*sdk.Request = try sdk.Request.search(client.environment(), .{
            .kinds = &kinds,
            .query = .{ .plan = .{ .nodes = &qnodes, .root = 0 } },
            .mode = .fresh,
            .limit = 10,
        }, 256 * 1024);
        defer if (req) |r| r.release();
        const res = try callSdk(io, client, &req);
        defer res.release();
        try std.testing.expect(res.value() == .search);
        try std.testing.expectEqual(@as(u64, 1), res.value().search.count);
        try std.testing.expectEqualStrings("m1", res.value().search.hits[0].key);
    }

    // 6. C ABI `domain_patent_c` phrase gap proof: `"us12345 acetaminophen"` MUST NOT match across `SKIP` (slop=0),
    //    whereas `"pat 2026"` MUST match!
    {
        const gap_terms = [_][]const u8{ "us12345", "acetaminophen" };
        const gap_nodes = [_]logical.Node{.{ .phrase = .{ .field = "code", .terms = &gap_terms, .slop = 0 } }};
        var req_gap: ?*sdk.Request = try sdk.Request.search(client.environment(), .{
            .kinds = &kinds,
            .query = .{ .plan = .{ .nodes = &gap_nodes, .root = 0 } },
            .mode = .fresh,
            .limit = 10,
        }, 256 * 1024);
        defer if (req_gap) |r| r.release();
        const res_gap = try callSdk(io, client, &req_gap);
        defer res_gap.release();
        try std.testing.expect(res_gap.value() == .search);
        try std.testing.expectEqual(@as(u64, 0), res_gap.value().search.count);

        const adj_terms = [_][]const u8{ "pat", "2026" };
        const adj_nodes = [_]logical.Node{.{ .phrase = .{ .field = "code", .terms = &adj_terms, .slop = 0 } }};
        var req_adj: ?*sdk.Request = try sdk.Request.search(client.environment(), .{
            .kinds = &kinds,
            .query = .{ .plan = .{ .nodes = &adj_nodes, .root = 0 } },
            .mode = .fresh,
            .limit = 10,
        }, 256 * 1024);
        defer if (req_adj) |r| r.release();
        const res_adj = try callSdk(io, client, &req_adj);
        defer res_adj.release();
        try std.testing.expect(res_adj.value() == .search);
        try std.testing.expectEqual(@as(u64, 1), res_adj.value().search.count);
        try std.testing.expectEqualStrings("m1", res_adj.value().search.hits[0].key);
    }
}
