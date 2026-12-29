//! Global & Local Corpus Statistics Descriptors and Builders for HLC Queries.
//!
//! Single Responsibility (`ARCH-MULTIRAFT §4`):
//! - Owns additive BM25/TF-IDF lexical statistics (`FieldStat`, `TermStat`),
//!   multi-branch Sparse IDF dimension statistics (`SparseVectorQuery`, `SparseFieldReply`),
//!   live dictionary multi-term expansion partials (`ExpansionTermReply`, `ExpansionPlanReply`),
//!   bounded/memoized $O(|V| + |E|)$ query term extraction (`TermCollector`),
//!   and sorted/deduplicated Core `Corpus.Input` construction.
const std = @import("std");
const A = std.mem.Allocator;
const fragment = @import("../query/fragment.zig");
const expansion = @import("../query/expansion.zig");
const logical = @import("../../protocol/search/query.zig");
const raw_positions = @import("../../protocol/search/positions.zig");
const Corpus = @import("wimble_kernel").query.corpus;
const sparse_core = @import("wimble_kernel").vector.prepared_sparse;
const execution = @import("wimble_kernel").runtime.execution;

pub const max_term_len = @import("wimble_kernel").storage.terms.max_term_len;

pub const SparseVectorQuery = struct {
    field: []const u8,
    dimensions: []const u32,
};

pub const SparseVectorStats = struct {
    documents: u64 = 0,
    dimensions: []const sparse_core.Dimension = &.{},
};

pub const SparseFieldReply = struct {
    active: bool = false,
    documents: u64 = 0,
    dimension_df: []u64 = &.{},

    pub fn deinit(self: *SparseFieldReply, a: A) void {
        if (self.dimension_df.len != 0) a.free(self.dimension_df);
        self.* = undefined;
    }
};

pub const ExpansionTermReply = struct {
    text: []u8,
    df: u64,
    ttf: u64,

    pub fn deinit(self: *ExpansionTermReply, a: A) void {
        a.free(self.text);
        self.* = undefined;
    }
};

pub const ExpansionNodeReply = struct {
    node: u32,
    field: u16,
    terms: []ExpansionTermReply,

    pub fn deinit(self: *ExpansionNodeReply, a: A) void {
        for (self.terms) |*t| t.deinit(a);
        if (self.terms.len != 0) a.free(self.terms);
        self.* = undefined;
    }
};

pub const ExpansionPlanReply = struct {
    partials: []ExpansionNodeReply,

    pub fn deinit(self: *ExpansionPlanReply, a: A) void {
        for (self.partials) |*p| p.deinit(a);
        if (self.partials.len != 0) a.free(self.partials);
        self.* = undefined;
    }
};

pub const TermQuery = struct {
    field: []const u8,
    term: []const u8,
};

pub const FieldStat = struct {
    documents: u64 = 0,
    tokens: u64 = 0,
    sum_doc_freq: u64 = 0,
};

pub const TermStat = struct {
    df: u64 = 0,
    ttf: u64 = 0,
};

pub const ShardStatsReply = struct {
    allocator: A,
    live_documents: u64,
    fields: []FieldStat,
    terms: []TermStat,
    sparse_fields: []SparseFieldReply = &.{},
    expansion_plans: []ExpansionPlanReply = &.{},
    /// Optional shard `Schema.fingerprint` at `read_ts` so multi-shard corpus
    /// gathering detects mid-evolution schema mismatches cleanly as `StaleSnapshot` (`ZS-357`).
    schema_fingerprint: ?[32]u8 = null,

    pub fn deinit(self: *ShardStatsReply) void {
        self.allocator.free(self.fields);
        self.allocator.free(self.terms);
        for (self.sparse_fields) |*sf| sf.deinit(self.allocator);
        if (self.sparse_fields.len != 0) self.allocator.free(self.sparse_fields);
        for (self.expansion_plans) |*ep| ep.deinit(self.allocator);
        if (self.expansion_plans.len != 0) self.allocator.free(self.expansion_plans);
        self.* = undefined;
    }
};

const TermKeyContext = struct {
    pub fn hash(_: @This(), k: TermQuery) u64 {
        var h = std.hash.Wyhash.init(0x9e3779b97f4a7c15);
        h.update(k.field);
        h.update(&[_]u8{0});
        h.update(k.term);
        return h.final();
    }
    pub fn eql(_: @This(), x: TermQuery, y: TermQuery) bool {
        return std.mem.eql(u8, x.field, y.field) and std.mem.eql(u8, x.term, y.term);
    }
};

/// Statistics collection demand mirrored 1:1 with Core `prepare/context.zig`.
/// `.collection` omits score-free `filter`/`must_not`/`constant_score` subtrees
/// whose nodes all satisfy `scoreCanBeDeferred`; `.membership` omits all
/// deferrable subtrees; `.full` collects every reachable term (explain/highlight/provider).
pub const CollectMode = enum { full, collection, membership };

/// Amortized $O(1)$ deduplicating `(field, term)` accumulator with `execution.charge`
/// accounting and memoized $O(|V| + |E|)$ `positions.Query` DAG traversal.
pub const TermCollector = struct {
    list: std.ArrayList(TermQuery) = .empty,
    seen: std.HashMapUnmanaged(TermQuery, void, TermKeyContext, 80) = .empty,

    pub fn deinit(self: *TermCollector, a: A) void {
        self.seen.deinit(a);
        self.list.deinit(a);
        self.* = undefined;
    }

    pub fn add(self: *TermCollector, a: A, field: []const u8, term: []const u8) !void {
        try execution.charge(1 + field.len + term.len);
        const key = TermQuery{ .field = field, .term = term };
        const gop = try self.seen.getOrPut(a, key);
        if (!gop.found_existing) {
            errdefer _ = self.seen.remove(key);
            try self.list.append(a, key);
        }
    }

    pub fn appendQuery(self: *TermCollector, a: A, query: fragment.Query) !void {
        return self.appendQueryForMode(a, query, .full);
    }

    pub fn appendQueryForMode(self: *TermCollector, a: A, query: fragment.Query, mode: CollectMode) !void {
        try execution.charge(1);
        switch (query) {
            .term => |trm| if (mode != .membership) try self.add(a, trm.field, trm.value),
            .plan => |p| {
                try logical.validate(p);
                try execution.charge(p.nodes.len);
                if (mode == .full) {
                    const used = try logical.reachable(a, p);
                    defer a.free(used);
                    for (p.nodes, used) |node, needed| {
                        try execution.charge(1);
                        if (!needed) continue;
                        try self.collectNodeTerms(a, node);
                    }
                    return;
                }
                const n = p.nodes.len;
                if (n == 0) return;
                // Bottom-up linear pass in exact topological order (`child < i` guaranteed by `logical.validate`):
                // mirrors Core `prepare/context.zig:scoreCanBeDeferred` 1:1 with zero recursion.
                const can_defer = try a.alloc(bool, n);
                defer a.free(can_defer);
                for (p.nodes, 0..) |node, i| {
                    try execution.charge(1);
                    can_defer[i] = switch (node) {
                        .match_all, .match_none, .term, .terms, .exists, .range, .numeric_range, .ip_range, .point_range, .i64_point_range, .u64_point_range, .geo_box, .geo_distance, .geo_polygons, .geo_shape, .json_path, .json_nested, .relation_ref, .membership_slot => true,
                        .constant_score => |ref| can_defer[ref],
                        .boolean => |b| blk_b: {
                            for (b.must) |c| if (!can_defer[c]) break :blk_b false;
                            for (b.filter) |c| if (!can_defer[c]) break :blk_b false;
                            for (b.should) |c| if (!can_defer[c]) break :blk_b false;
                            for (b.must_not) |c| if (!can_defer[c]) break :blk_b false;
                            break :blk_b true;
                        },
                        .disjunction_max => |d| blk_d: {
                            for (d.inputs) |c| if (!can_defer[c]) break :blk_d false;
                            break :blk_d true;
                        },
                        .phrase, .positions, .blended_terms, .expansion, .boost, .analyzed_match, .analyzed_phrase, .multi_match, .query_string => false,
                    };
                }
                // Top-down reverse topological pass (`i = n-1 .. 0`): track scored vs membership reachability.
                const scored = try a.alloc(bool, n);
                defer a.free(scored);
                @memset(scored, false);
                const member = try a.alloc(bool, n);
                defer a.free(member);
                @memset(member, false);
                if (mode == .membership) {
                    member[p.root] = true;
                } else {
                    scored[p.root] = true;
                }
                var rev: usize = n;
                while (rev > 0) {
                    rev -= 1;
                    const node = p.nodes[rev];
                    if (scored[rev]) {
                        switch (node) {
                            .constant_score => |ref| member[ref] = true,
                            .boolean => |b| {
                                for (b.must) |c| scored[c] = true;
                                for (b.should) |c| scored[c] = true;
                                for (b.filter) |c| member[c] = true;
                                for (b.must_not) |c| member[c] = true;
                            },
                            .disjunction_max => |d| for (d.inputs) |c| {
                                scored[c] = true;
                            },
                            .boost => |b| scored[b.input] = true,
                            else => {},
                        }
                    }
                    if (member[rev] and !can_defer[rev]) {
                        switch (node) {
                            .constant_score => |ref| member[ref] = true,
                            .boolean => |b| {
                                for (b.must) |c| member[c] = true;
                                for (b.should) |c| member[c] = true;
                                for (b.filter) |c| member[c] = true;
                                for (b.must_not) |c| member[c] = true;
                            },
                            .disjunction_max => |d| for (d.inputs) |c| {
                                member[c] = true;
                            },
                            .boost => |b| member[b.input] = true,
                            else => {},
                        }
                    }
                }
                for (p.nodes, 0..) |node, i| {
                    try execution.charge(1);
                    if (scored[i] or (member[i] and !can_defer[i])) {
                        try self.collectNodeTerms(a, node);
                    }
                }
            },
            else => {},
        }
    }

    fn collectNodeTerms(self: *TermCollector, a: A, node: logical.Node) !void {
        switch (node) {
            .term => |trm| try self.add(a, trm.field, trm.value),
            .phrase => |ph| {
                try execution.charge(ph.terms.len);
                for (ph.terms) |tv| try self.add(a, ph.field, tv);
            },
            .blended_terms => |bt| {
                try execution.charge(bt.terms.len);
                for (bt.terms) |wt| try self.add(a, bt.field, wt.term);
            },
            .positions => |pos| try self.appendPositions(a, pos),
            else => {},
        }
    }

    fn appendPositions(self: *TermCollector, a: A, q: raw_positions.Query) !void {
        const PosItem = struct { node: u32, field: []const u8 };
        const PosContext = struct {
            pub fn hash(_: @This(), k: PosItem) u64 {
                var h = std.hash.Wyhash.init(k.node);
                h.update(k.field);
                return h.final();
            }
            pub fn eql(_: @This(), x: PosItem, y: PosItem) bool {
                return x.node == y.node and std.mem.eql(u8, x.field, y.field);
            }
        };
        var visited: std.HashMapUnmanaged(PosItem, void, PosContext, 80) = .empty;
        defer visited.deinit(a);
        var pending: std.ArrayList(PosItem) = .empty;
        defer pending.deinit(a);

        try pending.append(a, .{ .node = q.root, .field = q.field });
        while (pending.pop()) |item| {
            try execution.charge(1);
            if (item.node >= q.nodes.len) continue;
            const gop = try visited.getOrPut(a, item);
            if (gop.found_existing) continue;

            const node = q.nodes[item.node];
            switch (node) {
                .term => |tv| try self.add(a, item.field, tv),
                .positioned => |pp| {
                    try execution.charge(pp.terms.len);
                    for (pp.terms) |tv| try self.add(a, item.field, tv);
                },
                .field_mask => |fm| {
                    try pending.append(a, .{ .node = fm.source, .field = fm.field });
                },
                else => {
                    var small: [2]u32 = undefined;
                    const refs = raw_positions.children(node, &small);
                    try execution.charge(refs.len);
                    for (refs) |ref| {
                        try pending.append(a, .{ .node = ref, .field = item.field });
                    }
                },
            }
        }
    }
};

/// Filter to lexical fields within `schema`, enforce `max_term_len`, merge any
/// expanded multi-term DF/TTFs, sort strictly ascending by `(field, text)`,
/// and deduplicate (required by `PreparedCorpus.create`).
pub fn buildCorpusTermsWithExtra(
    a: A,
    sch: anytype,
    term_queries: []const TermQuery,
    term_stats: []const TermStat,
    extra_terms: []const Corpus.Term,
) ![]Corpus.Term {
    var list: std.ArrayList(Corpus.Term) = .empty;
    errdefer list.deinit(a);
    const native_sch = sch.native.borrow();
    for (term_queries, term_stats) |tq, ts| {
        if (tq.term.len > max_term_len) continue;
        if (native_sch.fieldByName(tq.field)) |fid| {
            if (fid < native_sch.numFields() and native_sch.field(fid).isLexical()) {
                try list.append(a, .{ .field = fid, .text = tq.term, .df = ts.df, .ttf = ts.ttf });
            }
        }
    }
    for (extra_terms) |et| {
        if (et.text.len > max_term_len) continue;
        if (et.field < native_sch.numFields() and native_sch.field(et.field).isLexical()) {
            try list.append(a, et);
        }
    }
    sortAndDedupCorpusTerms(&list);
    return list.toOwnedSlice(a);
}

pub fn sortAndDedupCorpusTerms(list: *std.ArrayList(Corpus.Term)) void {
    std.mem.sort(Corpus.Term, list.items, {}, struct {
        fn less(_: void, x: Corpus.Term, y: Corpus.Term) bool {
            if (x.field != y.field) return x.field < y.field;
            return std.mem.order(u8, x.text, y.text) == .lt;
        }
    }.less);
    var write: usize = 0;
    for (list.items) |item| {
        if (write == 0 or list.items[write - 1].field != item.field or !std.mem.eql(u8, list.items[write - 1].text, item.text)) {
            list.items[write] = item;
            write += 1;
        } else if (item.df > list.items[write - 1].df or item.ttf > list.items[write - 1].ttf) {
            list.items[write - 1] = item;
        }
    }
    list.items.len = write;
}

pub fn sortAndDedupCorpusRewrites(list: *std.ArrayList(Corpus.Rewrite)) void {
    std.mem.sort(Corpus.Rewrite, list.items, {}, struct {
        fn less(_: void, l: Corpus.Rewrite, r: Corpus.Rewrite) bool {
            return std.mem.lessThan(u8, &l.key, &r.key);
        }
    }.less);
    var write: usize = 0;
    for (list.items) |item| {
        if (write == 0 or !std.mem.eql(u8, &list.items[write - 1].key, &item.key)) {
            list.items[write] = item;
            write += 1;
        }
    }
    list.items.len = write;
}

pub fn queryHasExpansion(a: A, query: fragment.Query) !bool {
    try execution.charge(1);
    switch (query) {
        .plan => |p| {
            try logical.validate(p);
            try execution.charge(p.nodes.len);
            const used = try logical.reachable(a, p);
            defer a.free(used);
            for (p.nodes, used) |node, needed| {
                try execution.charge(1);
                if (needed and node == .expansion) return true;
            }
            return false;
        },
        else => return false,
    }
}

/// Returns the minimum `limit` across reachable `.expansion` nodes when the query
/// contains at least one `.expansion` node and ALL reachable `.expansion` nodes
/// use `.constant_score` rewrite; otherwise returns `null`.
pub fn constantScoreExpansionMinLimit(a: A, query: fragment.Query) !?usize {
    switch (query) {
        .plan => |p| {
            try logical.validate(p);
            const used = try logical.reachable(a, p);
            defer a.free(used);
            var found = false;
            var min_lim: usize = std.math.maxInt(usize);
            for (p.nodes, used) |node, needed| {
                if (!needed) continue;
                if (node == .expansion) {
                    if (node.expansion.rewrite != .constant_score) return null;
                    found = true;
                    min_lim = @min(min_lim, node.expansion.limit);
                }
            }
            return if (found) min_lim else null;
        },
        else => return null,
    }
}

pub fn collectShardExpansionPlan(a: A, scratch: A, sch: anytype, stats: anytype, native: anytype, query: fragment.Query) !ExpansionPlanReply {
    var arena = std.heap.ArenaAllocator.init(scratch);
    defer arena.deinit();
    const raw_partials = try expansion.collectWithNative(arena.allocator(), scratch, sch, stats, native, query);
    const out = try a.alloc(ExpansionNodeReply, raw_partials.len);
    var filled: usize = 0;
    errdefer {
        for (out[0..filled]) |*p| p.deinit(a);
        a.free(out);
    }
    for (raw_partials, out) |rp, *dst| {
        const terms = try a.alloc(ExpansionTermReply, rp.terms.len);
        var tf: usize = 0;
        errdefer {
            for (terms[0..tf]) |*tr| tr.deinit(a);
            a.free(terms);
        }
        for (rp.terms, terms) |t, *tdst| {
            tdst.* = .{ .text = try a.dupe(u8, t.text), .df = t.df, .ttf = t.ttf };
            tf += 1;
        }
        dst.* = .{ .node = rp.node, .field = rp.field, .terms = terms };
        filled += 1;
    }
    return .{ .partials = out };
}

pub fn collectQueryTermNames(a: A, query: fragment.Query) !std.ArrayList(TermQuery) {
    return collectQueryTermNamesForMode(a, query, .full);
}

pub fn collectQueryTermNamesForMode(a: A, query: fragment.Query, mode: CollectMode) !std.ArrayList(TermQuery) {
    var tc: TermCollector = .{};
    errdefer tc.deinit(a);
    try tc.appendQueryForMode(a, query, mode);
    tc.seen.deinit(a);
    return tc.list;
}
