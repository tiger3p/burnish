//! Logical live dictionary rewrite. Selection uses the Core's Unicode matcher
//! and boost/term order. A global selected term is in every containing shard's
//! local top-K, so merging these partials also preserves its complete DF/TTF.
const std = @import("std");
const A = std.mem.Allocator;
const raw = @import("../../protocol/search/expansion.zig");
const logical = @import("../../protocol/search/query.zig");
const multi = @import("wimble_kernel").query.multiterm;
const corpus = @import("wimble_kernel").query.corpus;
const Selector = @import("wimble_kernel").query.prepare.term_selection.Selection;
const scoped = @import("wimble_kernel").json.text;
const analysis = @import("wimble_kernel").analysis.analyzer;
const execution = @import("wimble_kernel").runtime.execution;
const posting_codec = @import("wimble_kernel").storage.postings;
const Schema = @import("../source/schema.zig").Schema;
const stats_mod = @import("../read/statistics.zig");
const Statistics = stats_mod.Statistics;
const NativeImage = @import("../native/image.zig").Image;
pub const Partial = struct { node: u32, field: u16, terms: []const corpus.Term };
fn tag(comptime T: type, value: anytype) T {
    return switch (value) {
        inline else => |v| @field(T, @tagName(v)),
    };
}
pub fn lower(a: A, schema: *const Schema, q: raw.Query) !?multi.Query {
    const fid = @import("predicate.zig").lexical(schema, q.field) orelse return null;
    const ns = schema.native.borrow();
    var def = ns.field(fid);
    if (def.type == .json) {
        if (!def.json_options.analyzed_strings or q.json_path == null or q.kind == .range) return error.InvalidQuery;
        def.type = .text;
    } else if (q.json_path != null) return error.InvalidQuery;
    const named = try a.alloc(@import("wimble_kernel").text.regex.Named, q.named.len);
    for (q.named, named) |v, *out| out.* = .{ .name = v.name, .expression = v.expression };
    var norm_chain: ?analysis.Chain = null;
    var norm_provider: ?analysis.Normalizer = null;
    if (q.field_normalized and q.kind == .regex) {
        const normalizer = try ns.queryNormalizer(def);
        const structured = normalizer != null or analysis.hasNormalization(def.analysis_chain);
        if (structured) {
            const default_filters: []const analysis.FilterKind = if (analysis.usesUnicodeLowercase(def.analyzer, def.type != .text, null))
                &.{.unicode_simple_lowercase_16}
            else if (analysis.normalizesLowercase(def.analyzer, def.type != .text, null))
                &.{.ascii_lowercase}
            else
                &.{};
            const chain = def.analysis_chain orelse analysis.Chain{ .tokenizer = .keyword, .filters = default_filters };
            norm_chain = try chain.clone(a);
        }
        if (normalizer) |n| {
            // Preserve BOTH live callable hooks (for Phase-1 `Matcher.init` in `collect`/`merge`)
            // and ASLR-independent `deferred_provider` identity (for `corpus.rewriteKey` and Phase-2 `resolveRegexNormalizer`).
            var copied = try n.clone(a);
            if (def.analysis_chain) |ch| {
                if (ch.external_tokenizer) |sp| {
                    copied.deferred_provider = .{ .id = try a.dupe(u8, sp.id), .version = sp.version };
                }
            }
            norm_provider = copied;
        }
    }
    return .{
        .field = fid,
        .kind = tag(multi.Kind, q.kind),
        .text = q.text,
        .upper = q.upper,
        .json_path = q.json_path,
        .include_lower = q.include_lower,
        .include_upper = q.include_upper,
        .max_edits = q.max_edits,
        .transpositions = q.transpositions,
        .max_expansions = q.limit,
        .prefix_length = q.prefix_length,
        .lower_unbounded = q.lower_unbounded,
        .upper_unbounded = q.upper_unbounded,
        .rewrite = tag(multi.Rewrite, q.rewrite),
        .max_work = std.math.maxInt(usize),
        .regex_options = .{
            .normalization_provider = norm_provider,
            .normalization_chain = norm_chain,
            .flags = @bitCast(q.regex_flags),
            .ascii_case_insensitive = q.ascii_case_insensitive,
            .named = named,
        },
    };
}
fn selector(a: A, q: multi.Query) !Selector {
    return Selector.init(a, q.max_expansions, q.rewrite.selectsTopTerms(), q.max_expansions, std.math.maxInt(usize));
}
fn matches(matcher: *multi.Matcher, path: []const u8, text: []const u8) !bool {
    matcher.resetPath();
    var filter = scoped.ScopedMatcher{ .matcher = matcher, .path_prefix = path };
    for (text) |byte| if (!try filter.push(byte)) return false;
    return filter.accept();
}
fn pathPrefix(a: A, schema: *const Schema, q: multi.Query) ![]const u8 {
    return if (q.json_path) |path| scoped.prefix(a, path, schema.native.borrow().field(q.field).json_options) else "";
}
pub fn collect(a: A, workspace: A, schema: *const Schema, stats: *const Statistics, query: logical.Query) ![]Partial {
    return collectWithNative(a, workspace, schema, stats, null, query);
}

/// Enumerate candidate terms using Core's per-segment FSTs (with automaton
/// branch pruning for prefix/fuzzy/wildcard/regex) when `native` is supplied,
/// then resolve exact live `(df, ttf)` through a block-cached `TermSearcher`
/// (filtering out deleted/expired terms with `df == 0`). Falls back to
/// `stats.dictionary` when `native` is absent (e.g. unit tests).
pub fn collectWithNative(a: A, workspace: A, schema: *const Schema, stats: *const Statistics, native: ?*const NativeImage, query: logical.Query) ![]Partial {
    return collectWithNativeOpts(a, workspace, schema, stats, native, query, false);
}

pub fn collectWithNativeOpts(a: A, workspace: A, schema: *const Schema, stats: *const Statistics, native: ?*const NativeImage, query: logical.Query, no_expired: bool) ![]Partial {
    const plan = try logical.normalize(a, query);
    const used = try logical.reachable(a, plan);
    var out: std.ArrayList(Partial) = .empty;
    var term_searcher: ?Statistics.TermSearcher = null;
    defer if (term_searcher) |*ts| ts.deinit(workspace);
    const native_all_clean: bool = blk_clean: {
        if (!no_expired) break :blk_clean false;
        const img = native orelse break :blk_clean false;
        const parts = img.parts orelse break :blk_clean false;
        if (parts.items.len == 0) break :blk_clean false;
        for (parts.items) |part_entry| {
            for (part_entry.part.snapshot.reader().segments) |*seg| {
                if (seg.hasDeletions()) break :blk_clean false;
            }
        }
        break :blk_clean true;
    };
    for (plan.nodes, used, 0..) |node, needed, ordinal| {
        try execution.charge(1);
        if (!needed or node != .expansion) continue;
        const q = try lower(a, schema, node.expansion) orelse continue;
        var matcher = try multi.Matcher.init(workspace, q);
        defer matcher.deinit();
        var selection = try selector(workspace, q);
        defer selection.deinit();
        const path = try pathPrefix(a, schema, q);
        const prefix_buffer = try workspace.alloc(u8, @import("wimble_kernel").storage.terms.max_term_len);
        defer workspace.free(prefix_buffer);
        const literal = try matcher.literalPrefix(prefix_buffer);

        var seen_counts: std.StringHashMapUnmanaged(stats_mod.Term) = .empty;
        defer seen_counts.deinit(workspace);

        const use_native_fst = if (native) |img| (img.parts != null and img.parts.?.items.len != 0) else false;
        // For `.constant_score` expansions on deletion-free, expiration-free snapshots,
        // every term in Core's FST is guaranteed live (`df > 0`), and BM25/TTF are unused
        // (`constant_score` ignores IDF/TTF). Skip `.lexical_terms` block decompression!
        const skip_stats_lookup = use_native_fst and native_all_clean and q.rewrite == .constant_score;
        if (!skip_stats_lookup and term_searcher == null) {
            term_searcher = try Statistics.TermSearcher.init(workspace, stats);
        }
        if (use_native_fst) {
            var scoped_matcher = scoped.ScopedMatcher{ .matcher = &matcher, .path_prefix = path, .literal_prefix = literal };
            for (native.?.parts.?.items) |part_entry| {
                if (part_entry.part.liveDocuments() == 0) continue;
                for (part_entry.part.snapshot.reader().segments) |*seg| {
                    scoped_matcher.resetPath();
                    var it = seg.term_dict.iterateWithAllocator(q.field, workspace);
                    defer it.deinit();
                    if (q.kind == .prefix or path.len != 0 or literal.len != 0) {
                        try it.seekPrefixPartsFiltered(&.{ path, literal }, &scoped_matcher);
                    }
                    while (try it.nextFiltered(&scoped_matcher)) |entry| {
                        try execution.charge(entry.term.len + 1);
                        if (skip_stats_lookup) {
                            const seg_df: u64 = try posting_codec.postingsDocFreqSource(seg.idx_reader.byteSource(), entry.postings_offset);
                            if (seg_df == 0) continue;
                            if (seen_counts.getPtr(entry.term)) |existing| {
                                existing.documents += seg_df;
                                existing.frequency += seg_df;
                                continue;
                            }
                            const duped = try a.dupe(u8, entry.term);
                            try seen_counts.put(workspace, duped, .{ .documents = seg_df, .frequency = seg_df });
                            try selection.offer(duped, matcher.boost(), 0);
                            try execution.charge(selection.work());
                            continue;
                        }
                        if (seen_counts.contains(entry.term)) continue;
                        const counts = try term_searcher.?.term(workspace, q.field, entry.term);
                        const duped = try a.dupe(u8, entry.term);
                        try seen_counts.put(workspace, duped, counts);
                        if (counts.documents == 0) continue;
                        try selection.offer(duped, matcher.boost(), 0);
                        try execution.charge(selection.work());
                    }
                }
            }
        } else {
            const prefix = try std.mem.concat(a, u8, &.{ path, literal });
            var cursor = try stats.dictionary(a, q.field, prefix);
            defer cursor.deinit();
            while (try cursor.next()) |term| {
                try execution.charge(term.text.len + 1);
                if (!std.mem.startsWith(u8, term.text, prefix)) break;
                if (!try matches(&matcher, path, term.text)) continue;
                try selection.offer(term.text, matcher.boost(), 0);
                try execution.charge(selection.work());
                if (!seen_counts.contains(term.text)) {
                    try seen_counts.put(workspace, try a.dupe(u8, term.text), term.counts);
                }
            }
        }
        const selected = try selection.sorted(a);
        try execution.charge(selection.work());
        const terms = try a.alloc(corpus.Term, selected.len);
        for (selected, terms) |candidate, *term| {
            const counts = seen_counts.get(candidate.term) orelse blk_fb: {
                if (term_searcher == null) term_searcher = try Statistics.TermSearcher.init(workspace, stats);
                break :blk_fb try term_searcher.?.term(workspace, q.field, candidate.term);
            };
            term.* = .{ .field = q.field, .text = try a.dupe(u8, candidate.term), .df = counts.documents, .ttf = counts.frequency };
        }
        try out.append(a, .{ .node = @intCast(ordinal), .field = q.field, .terms = terms });
    }
    return out.items;
}
/// Each group contains exactly one partial list per selected logical partition.
/// Arrays and term bytes in the result belong to the caller's query arena.
pub const Merged = struct { rewrites: []corpus.Rewrite, terms: []corpus.Term };
pub fn merge(a: A, schema: *const Schema, query: logical.Query, lists: []const []const Partial) !Merged {
    const plan = try logical.normalize(a, query);
    const used = try logical.reachable(a, plan);
    var rewrites: std.ArrayList(corpus.Rewrite) = .empty;
    var terms: std.ArrayList(corpus.Term) = .empty;
    var ordinal: usize = 0;
    for (plan.nodes, used, 0..) |node, needed, node_id| {
        try execution.charge(1);
        if (!needed or node != .expansion) continue;
        const q = try lower(a, schema, node.expansion) orelse continue;
        var matcher = try multi.Matcher.init(a, q);
        defer matcher.deinit();
        const path = try pathPrefix(a, schema, q);
        var selection = try selector(a, q);
        defer selection.deinit();
        var counters: std.StringHashMapUnmanaged(corpus.Term) = .empty;
        for (lists) |list| {
            if (ordinal >= list.len or list[ordinal].node != node_id or list[ordinal].field != q.field) return error.StatisticsTermCoverage;
            const partial = list[ordinal];
            if (partial.terms.len > q.max_expansions) return error.InvalidCorpusCounters;
            for (partial.terms, 0..) |term, i| {
                try execution.charge(1 + term.text.len);
                if (term.field != q.field or term.df == 0 or (i != 0 and !std.mem.lessThan(u8, partial.terms[i - 1].text, term.text))) return error.InvalidCorpusCounters;
                if (!try matches(&matcher, path, term.text)) return error.StatisticsTermCoverage;
                try selection.offer(term.text, matcher.boost(), 0);
                try execution.charge(selection.work());
                const entry = try counters.getOrPut(a, term.text);
                if (!entry.found_existing) entry.value_ptr.* = .{ .field = q.field, .text = term.text, .df = 0, .ttf = 0 };
                entry.value_ptr.df = try std.math.add(u64, entry.value_ptr.df, term.df);
                entry.value_ptr.ttf = try std.math.add(u64, entry.value_ptr.ttf, term.ttf);
            }
        }
        const selected = try selection.sorted(a);
        try execution.charge(selection.work());
        const names = try a.alloc([]const u8, selected.len);
        for (selected, names) |candidate, *name| {
            const term = counters.get(candidate.term).?;
            name.* = term.text;
            try terms.append(a, term);
        }
        try rewrites.append(a, .{ .key = corpus.rewriteKey(q), .terms = names });
        ordinal += 1;
    }
    for (lists) |list| if (list.len != ordinal) return error.StatisticsTermCoverage;
    std.mem.sort(corpus.Rewrite, rewrites.items, {}, struct {
        fn less(_: void, l: corpus.Rewrite, r: corpus.Rewrite) bool {
            return std.mem.lessThan(u8, &l.key, &r.key);
        }
    }.less);
    var unique: usize = 0;
    for (rewrites.items) |rewrite| {
        if (unique != 0 and std.mem.eql(u8, &rewrites.items[unique - 1].key, &rewrite.key)) continue;
        rewrites.items[unique] = rewrite;
        unique += 1;
    }
    return .{ .rewrites = rewrites.items[0..unique], .terms = terms.items };
}
