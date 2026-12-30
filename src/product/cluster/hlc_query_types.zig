//! Shared Types, Arena-Backed `KeySet`, Cooperative `ParallelGroup`, and Shard
//! Routing Primitives for Distributed HLC Queries.
//!
//! Single Responsibility (`ARCH-MULTIRAFT §4`):
//! - Acyclic shared execution primitives (within `cluster/`, depends ONLY on
//!   `meta_state` and `hlc_query_corpus`; never imports `hlc_query` or `hlc_query_relations`).
//! - Owns immutable snapshot handles (`ShardHandle`, `PinnedShard`), RPC contracts
//!   (`RemoteShardRpc`, `RemoteFragmentReq`, `RemoteRelationReq`, `RemoteWindowReq`,
//!   `RemoteWindowMaterializeReq`), `ExecutionEnv`, `KeySet`, key deduplication/routing
//!   helpers, `ParallelGroup`, and budget accounting.
const std = @import("std");
const A = std.mem.Allocator;
const hlc = @import("../journal/hlc.zig");
const meta_state = @import("meta_state.zig");
const hlc_snapshot = @import("../query/hlc_snapshot.zig");
const ids = @import("../source/identity.zig");
const Corpus = @import("wimble_kernel").query.corpus;
const execution = @import("wimble_kernel").runtime.execution;
const Generation = @import("../read/generation.zig").Generation;
const ShardEngine = @import("../shard/shard_engine.zig").ShardEngine;
const ShardIndexer = @import("../shard/shard_indexer.zig").ShardIndexer;
const executor = @import("../../runtime/executor.zig");
const runtime_parallel = @import("../../runtime/parallel.zig");
const logical = @import("../../protocol/search/query.zig");
const rels = @import("../../protocol/search/relations.zig");
const search_values = @import("../../protocol/search/values.zig");
const search_window = @import("../../protocol/search/window.zig");
const search_model = @import("../../protocol/search/model.zig");
const search_inspect = @import("../../protocol/search/inspect.zig");
const search_nested_hits = @import("../../protocol/search/nested_hits.zig");
const search_retrieve_ext = @import("../../protocol/search/retrieve_ext.zig");
const search_agg_tree = @import("../../protocol/search/agg_tree.zig");
const client_types = @import("../../protocol/client/types.zig");
const similarity = @import("../query/similarity.zig");
const model_registry = @import("../query/model_registry.zig");
const model_features = @import("../query/model_features.zig");
const inspect_source = @import("../query/inspect_source.zig");
const lookup = @import("../query/lookup.zig");
const slot_columns = @import("../query/slot_columns.zig");
const body_store = @import("../shard/body_store.zig");
const BodyRef = body_store.BodyRef;
const BodyGate = body_store.BodyGate;
const BodyStore = body_store.BodyStore;
const corpus_mod = @import("hlc_query_corpus.zig");
const agg_wire = @import("agg_tree_wire.zig");

const SparseVectorQuery = corpus_mod.SparseVectorQuery;
const SparseVectorStats = corpus_mod.SparseVectorStats;
const TermQuery = corpus_mod.TermQuery;
const FieldStat = corpus_mod.FieldStat;
const TermStat = corpus_mod.TermStat;
const ShardStatsReply = corpus_mod.ShardStatsReply;

pub const ShardHandle = struct {
    shard_id: u64,
    engine: *ShardEngine,
    lock: ?*std.Io.Mutex = null,
    io: ?std.Io = null,
    /// Pure-leaf gate owned by `ShardWorker` (`ZS-301`); `readBodyCallback`
    /// uses ONLY this gate and NEVER acquires `ShardWorker.lock` (eliminates
    /// `work_exec.helpOneProgress()` self/AB-BA deadlocks and write stalls).
    body_gate: ?*BodyGate = null,
    /// Expected `BodyGate.install_epoch` captured when this handle or pinned
    /// generation was acquired, turning post-reinstall reads into `StaleSnapshot`.
    body_install_epoch: ?u64 = null,
    /// Optional retained immutable `*Generation` pin (used by snapshot-bound
    /// cursor paging so `next_page` always reads the exact initial snapshot).
    pinned_gen: ?*Generation = null,

    pub fn acquireGenerationAt(self: ShardHandle, read_ts: hlc.Timestamp) !@typeInfo(@typeInfo(@TypeOf(ShardIndexer.acquireGenerationAt)).@"fn".return_type.?).error_union.payload {
        if (self.pinned_gen) |g| return .{ .ready = try g.retain() };
        if (self.lock) |lk| lk.lockUncancelable(self.io.?);
        defer if (self.lock) |lk| lk.unlock(self.io.?);
        return ShardIndexer.acquireGenerationAt(self.engine, read_ts);
    }

    fn readBodyCallback(ctx: *anyopaque, a: A, ref: BodyRef) anyerror![]u8 {
        const self: *const ShardHandle = @ptrCast(@alignCast(ctx));
        // NEVER acquire `self.lock` (`ShardWorker.lock`) here! `BodyStore.readGated`
        // synchronizes strictly via leaf `body_gate` and runs disk I/O + Zstd unlocked.
        const io = self.io orelse self.engine.bodies.io;
        return BodyStore.readGated(self.body_gate, io, &self.engine.bodies, a, ref, self.body_install_epoch) catch |err| switch (err) {
            error.FileNotFound => return error.StaleSnapshot,
            else => return err,
        };
    }

    pub fn bodyReader(self: *const ShardHandle) model_features.BodyReader {
        return .{
            .ctx = @constCast(self),
            .read_fn = readBodyCallback,
        };
    }
};

pub const PinnedShard = struct {
    shard_id: u64,
    gen: *Generation,
    body_install_epoch: ?u64 = null,
};

/// Optional batch-only remote shard RPC callbacks used when target shards are
/// owned by remote `RF=3` peers (not mounted locally on the coordinator node).
pub const RemoteShardRpc = struct {
    context: *anyopaque,
    /// Fetch shard-local corpus statistics (lexical + multi-branch sparse IDF + live dictionary expansions)
    /// across `shard_ids` in 1 parallel RTT at `read_ts`.
    fetch_stats: *const fn (
        ctx: *anyopaque,
        a: A,
        shard_ids: []const u64,
        read_ts: hlc.Timestamp,
        terms: []const TermQuery,
        sparse_queries: []const SparseVectorQuery,
        expansion_plans: []const logical.Query,
        work_units: usize,
        cancelled: ?*const std.atomic.Value(bool),
    ) anyerror![]ShardStatsReply,
    /// Execute Core `fragment.execute` across remote shards at `read_ts` with global corpus stats.
    execute_fragment: *const fn (ctx: *anyopaque, a: A, shard_ids: []const u64, read_ts: hlc.Timestamp, reqs: []const RemoteFragmentReq, cancelled: ?*const std.atomic.Value(bool)) anyerror![]RemoteFragmentReply,
    /// Execute a relation hop (`incoming` via CSR or `outgoing` via ForwardPack) across remote shards at `read_ts`.
    expand_relation: *const fn (ctx: *anyopaque, a: A, shard_ids: []const u64, read_ts: hlc.Timestamp, reqs: []const RemoteRelationReq, cancelled: ?*const std.atomic.Value(bool)) anyerror![][][]u8,
    /// Zero-string `StableKeyId(u64)` partitioned reverse CSR hop (`op = 13`).
    expand_relation_stable_ids: ?*const fn (ctx: *anyopaque, a: A, shard_ids: []const u64, read_ts: hlc.Timestamp, reqs: []const RemoteStableIdsReq, cancelled: ?*const std.atomic.Value(bool)) anyerror![]RemoteStableIdsReply = null,
    /// Candidate-window shard retrieval (`op = 5`) and post-fusion materialization (`op = 6`).
    execute_window: ?*const fn (ctx: *anyopaque, a: A, shard_ids: []const u64, read_ts: hlc.Timestamp, reqs: []const RemoteWindowReq, cancelled: ?*const std.atomic.Value(bool)) anyerror![]RemoteWindowReply = null,
    materialize_window: ?*const fn (ctx: *anyopaque, a: A, shard_ids: []const u64, read_ts: hlc.Timestamp, reqs: []const RemoteWindowMaterializeReq, cancelled: ?*const std.atomic.Value(bool)) anyerror![]RemoteWindowMaterializeReply = null,
    /// Point entity/relation/projection batch lookup (`op = 7`, for `relations.slots` `Frontier` DAG).
    execute_lookup: ?*const fn (ctx: *anyopaque, a: A, shard_ids: []const u64, read_ts: hlc.Timestamp, reqs: []const RemoteLookupReq, cancelled: ?*const std.atomic.Value(bool)) anyerror![]RemoteLookupReply = null,
    /// Post-Top-K hit inspection hydration (`op = 9`: `_source`, `highlight`, `explain`).
    hydrate_hits: ?*const fn (ctx: *anyopaque, a: A, shard_ids: []const u64, read_ts: hlc.Timestamp, reqs: []const RemoteHydrateReq, cancelled: ?*const std.atomic.Value(bool)) anyerror![]RemoteHydrateReply = null,
    /// Distributed Wimble Core `AggTree` partial collection / `composite` discovery (`op = 14`).
    execute_agg_tree: ?*const fn (ctx: *anyopaque, a: A, shard_ids: []const u64, read_ts: hlc.Timestamp, reqs: []const agg_wire.RemoteAggTreeReq, cancelled: ?*const std.atomic.Value(bool)) anyerror![]agg_wire.RemoteAggTreeReply = null,
};

pub const RemoteHydrateReq = struct {
    query: logical.Query,
    targets: []const inspect_source.HydrateTarget,
    source: ?search_inspect.SourceFilter = null,
    highlight: ?search_inspect.HighlightPlan = null,
    explain: bool = false,
    external_score_label: ?[]const u8 = null,
    has_corpus: bool = false,
    corpus_live_documents: u64 = 0,
    corpus_fields: []const FieldStat = &.{},
    corpus_terms: []const TermQuery = &.{},
    corpus_term_stats: []const TermStat = &.{},
    corpus_rewrites: []const Corpus.Rewrite = &.{},
    tolerate_missing_and_ttl: bool = false,
    eval_ms: ?u64 = null,
    inner_hits: []const search_nested_hits.Spec = &.{},
    work_units: usize = 500_000_000,
};

pub const RemoteHydrateReply = struct {
    allocator: A,
    arena: *std.heap.ArenaAllocator,
    items: []inspect_source.HydrateItem,
    work_used: usize = 0,
    matched_highlight_mask: u64 = 0,

    pub fn deinit(self: *RemoteHydrateReply) void {
        self.arena.deinit();
        self.allocator.destroy(self.arena);
        self.* = undefined;
    }
};

pub const RemoteLookupReq = struct {
    keys: []const []const u8,
    values: search_values.Plan = .{},
    relation: ?lookup.Relation = null,
    work_units: usize = 500_000_000,
};

pub const RemoteLookupReply = struct {
    allocator: A,
    arena: *std.heap.ArenaAllocator,
    rows: []const lookup.Row,

    pub fn deinit(self: *RemoteLookupReply) void {
        self.arena.deinit();
        self.allocator.destroy(self.arena);
        self.* = undefined;
    }
};

pub const RemoteFragmentReq = struct {
    query: logical.Query,
    analytics: search_values.Plan = .{},
    vector: ?client_types.ExactVector = null,
    vector_stats: ?SparseVectorStats = null,
    after: ?search_values.Boundary = null,
    limit: usize,
    corpus_live_documents: u64,
    corpus_fields: []const FieldStat,
    corpus_terms: []const TermQuery,
    corpus_term_stats: []const TermStat,
    corpus_rewrites: []const Corpus.Rewrite = &.{},
    allowed_keys: ?[]const []const u8 = null,
    /// Optional serialized `SipFilter` pushed down to filter keys on remote shard (`NOT EXISTS` / full-key scans).
    sip_filter: ?[]const u8 = null,
    /// Optional per-slot embedded membership keys for `.membership_slot` leaves (`OR(local, relation)`).
    membership_sets: []const []const []const u8 = &.{},
    slot_table: ?slot_columns.Table = null,
    exact_count: bool = true,
    min_score: ?f32 = null,
    agg_tree: []const search_agg_tree.Request = &.{},
    agg_tree_query_hash: [32]u8 = @splat(0),
    agg_tree_allow_missing_fields: bool = false,
    work_units: usize = 500_000_000,
    workspace_bytes: usize = 64 * 1024 * 1024,
};

pub const RemoteFragmentReply = struct {
    allocator: A,
    arena: ?*std.heap.ArenaAllocator = null,
    count: u64,
    count_exact: bool = true,
    hits: []SearchHit,
    aggregates: []const search_values.AggregateResult = &.{},
    suggestions: []const search_values.SuggestResult = &.{},
    agg_tree_partials: []const agg_wire.WirePartialNode = &.{},

    pub fn deinit(self: *RemoteFragmentReply) void {
        freeSearchHits(self.allocator, self.hits);
        if (self.arena) |ar| {
            ar.deinit();
            self.allocator.destroy(ar);
        }
        self.* = undefined;
    }
};

pub const RemoteWindowReq = struct {
    query: logical.Query,
    analytics: search_values.Plan = .{},
    branches: []const search_window.Branch,
    branch_vector_stats: []const ?SparseVectorStats,
    branch_score_thresholds: []const ?f32 = &.{},
    corpus_live_documents: u64,
    corpus_fields: []const FieldStat,
    corpus_terms: []const TermQuery,
    corpus_term_stats: []const TermStat,
    corpus_rewrites: []const Corpus.Rewrite = &.{},
    allowed_keys: ?[]const []const u8 = null,
    slot_table: ?slot_columns.Table = null,
    model_features_check: []const search_model.Feature = &.{},
    membership_sets: []const []const []const u8 = &.{},
    agg_tree: []const search_agg_tree.Request = &.{},
    agg_tree_query_hash: [32]u8 = @splat(0),
    agg_tree_allow_missing_fields: bool = false,
    work_units: usize = 500_000_000,
    workspace_bytes: usize = 64 * 1024 * 1024,
};

pub const RemoteWindowHit = struct {
    unit: u32,
    ordinal: u64,
    key: []const u8,
    score: f32,
};

pub const RemoteWindowBranchReply = struct {
    hits: []const RemoteWindowHit,
    ann_segments: u64 = 0,
    exact_segments: u64 = 0,
    visited_nodes: u64 = 0,
    fallback_segments: u64 = 0,
    distance_evaluations: u64 = 0,
};

pub const RemoteWindowReply = struct {
    allocator: A,
    arena: *std.heap.ArenaAllocator,
    count: u64,
    aggregates: []const search_values.AggregateResult = &.{},
    suggestions: []const search_values.SuggestResult = &.{},
    branches: []const RemoteWindowBranchReply = &.{},
    agg_tree_partials: []const agg_wire.WirePartialNode = &.{},

    pub fn deinit(self: *RemoteWindowReply) void {
        self.arena.deinit();
        self.allocator.destroy(self.arena);
        self.* = undefined;
    }
};

pub const WindowCandidateInput = struct {
    key: []const u8,
    score: f32,
    has_loc: bool = false,
    unit: u32 = 0,
    ordinal: u64 = 0,
};

pub const ShardRescoreSpec = struct {
    vector: client_types.ExactVector,
    vector_stats: ?SparseVectorStats = null,
    missing: search_retrieve_ext.MissingPolicy = .drop,
    score_threshold: ?f32 = null,
};

pub const RemoteWindowMaterializeReq = struct {
    analytics: search_values.Plan,
    candidates: []const WindowCandidateInput,
    slot_table: ?slot_columns.Table = null,
    features: []const search_model.Feature = &.{},
    rescore: ?ShardRescoreSpec = null,
    min_score: ?f32 = null,
    limit: usize,
    work_units: usize = 500_000_000,
    workspace_bytes: usize = 64 * 1024 * 1024,
};

pub const RemoteWindowMaterializeReply = struct {
    allocator: A,
    hits: []SearchHit,
    feature_arena: ?*std.heap.ArenaAllocator = null,
    feature_rows: []const search_model.Row = &.{},

    pub fn deinit(self: *RemoteWindowMaterializeReply) void {
        freeSearchHits(self.allocator, self.hits);
        if (self.feature_arena) |ar| {
            ar.deinit();
            self.allocator.destroy(ar);
        }
        self.* = undefined;
    }
};

pub const RemoteRelationReq = struct {
    field: []const u8,
    direction: rels.Direction,
    source_kind: []const u8,
    filter_keys: ?[]const []const u8 = null,
    filter_target_ids: ?[]const u64 = null,
    sip_filter: ?[]const u8 = null,
    stage_query: ?logical.Plan = null,
    work_units: usize = 500_000_000,
};

pub const RemoteStableIdsReq = struct {
    field: []const u8,
    source_kind: []const u8,
    filter_target_ids: ?[]const u64 = null,
    sip_filter: ?[]const u8 = null,
    partition_ranges: []const @import("../read/relations_csr.zig").PartitionRange = &.{},
    work_units: usize = 500_000_000,
};

pub const RemoteStableIdsReply = struct {
    ids: []u64,
    bucket_ends: []u64,

    pub fn deinit(self: *RemoteStableIdsReply, a: A) void {
        a.free(self.ids);
        a.free(self.bucket_ends);
        self.* = undefined;
    }
};

pub const SearchHit = struct {
    kind: []const u8,
    key: []const u8,
    score: f32,
    sort: []?search_values.Scalar = &.{},
    values: []?search_values.Scalar = &.{},
    collapse_key: ?search_values.Scalar = null,
    source_json: ?[]const u8 = null,
    highlights: []const search_inspect.FieldHighlight = &.{},
    explanation: ?search_inspect.ExplainTree = null,
    inner_hits: []const search_nested_hits.Group = &.{},
};

pub const SearchOutput = struct {
    allocator: A,
    agg_arena: ?*std.heap.ArenaAllocator = null,
    agg_tree_arena: ?*std.heap.ArenaAllocator = null,
    include_arena: ?*std.heap.ArenaAllocator = null,
    read_ts: hlc.Timestamp,
    total_count: u64,
    count_exact: bool = true,
    hits: []SearchHit,
    /// Full post-rerank window (`<= window.size`) populated when `env.freeze_window`
    /// is true (`req.window != null and req.page != null`), allowing `PageStore` to
    /// serve subsequent `next_page` slices without re-invoking ANN or model callbacks.
    frozen_hits: []SearchHit = &.{},
    aggregates: []const search_values.AggregateResult = &.{},
    agg_tree: []const client_types.search_agg_tree.ResultNode = &.{},
    suggestions: []const search_values.SuggestResult = &.{},
    window: ?client_types.WindowReport = null,
    included: ?client_types.search_include.Table = null,

    pub fn deinit(self: *SearchOutput) void {
        freeSearchHits(self.allocator, self.hits);
        freeSearchHits(self.allocator, self.frozen_hits);
        if (self.agg_arena) |ar| {
            ar.deinit();
            self.allocator.destroy(ar);
        }
        if (self.agg_tree_arena) |ar| {
            ar.deinit();
            self.allocator.destroy(ar);
        }
        if (self.include_arena) |ar| {
            ar.deinit();
            self.allocator.destroy(ar);
        }
        self.* = undefined;
    }
};

pub fn freeFieldHighlights(a: A, slice: []const search_inspect.FieldHighlight) void {
    for (slice) |fh| {
        a.free(fh.field);
        for (fh.passages) |p| a.free(p.html);
        if (fh.passages.len != 0) a.free(fh.passages);
    }
    if (slice.len != 0) a.free(slice);
}

pub fn cloneFieldHighlights(a: A, src: []const search_inspect.FieldHighlight) ![]search_inspect.FieldHighlight {
    if (src.len == 0) return &.{};
    const out = try a.alloc(search_inspect.FieldHighlight, src.len);
    var filled: usize = 0;
    errdefer {
        for (out[0..filled]) |fh| {
            a.free(fh.field);
            for (fh.passages) |p| a.free(p.html);
            if (fh.passages.len != 0) a.free(fh.passages);
        }
        a.free(out);
    }
    for (src, out) |fh, *dst| {
        const fname = try a.dupe(u8, fh.field);
        errdefer a.free(fname);
        const passages = if (fh.passages.len == 0)
            @as([]search_inspect.HighlightPassage, &.{})
        else blk: {
            const ps = try a.alloc(search_inspect.HighlightPassage, fh.passages.len);
            var pf: usize = 0;
            errdefer {
                for (ps[0..pf]) |p| a.free(p.html);
                a.free(ps);
            }
            for (fh.passages, ps) |p, *pdst| {
                pdst.* = .{
                    .start = p.start,
                    .end = p.end,
                    .matches = p.matches,
                    .score = p.score,
                    .html = try a.dupe(u8, p.html),
                };
                pf += 1;
            }
            break :blk ps;
        };
        dst.* = .{ .field = fname, .passages = passages };
        filled += 1;
    }
    return out;
}

pub fn freeExplainTree(a: A, tree: search_inspect.ExplainTree) void {
    for (tree.nodes) |n| {
        a.free(n.description);
        if (n.children.len != 0) a.free(n.children);
    }
    if (tree.nodes.len != 0) a.free(tree.nodes);
}

pub fn cloneExplainTree(a: A, tree: search_inspect.ExplainTree) !search_inspect.ExplainTree {
    if (tree.nodes.len == 0) return .{ .nodes = &.{}, .root = tree.root };
    const out = try a.alloc(search_inspect.ExplainNode, tree.nodes.len);
    var filled: usize = 0;
    errdefer {
        for (out[0..filled]) |n| {
            a.free(n.description);
            if (n.children.len != 0) a.free(n.children);
        }
        a.free(out);
    }
    for (tree.nodes, out) |n, *dst| {
        const desc = try a.dupe(u8, n.description);
        errdefer a.free(desc);
        const ch = if (n.children.len != 0) try a.dupe(u32, n.children) else &.{};
        dst.* = .{
            .matched = n.matched,
            .value = n.value,
            .description = desc,
            .relation = n.relation,
            .children = ch,
        };
        filled += 1;
    }
    return .{ .nodes = out, .root = tree.root };
}

pub fn freeInnerHitGroups(a: A, groups: []const search_nested_hits.Group) void {
    for (groups) |g| {
        a.free(g.name);
        for (g.hits) |h| {
            for (h.sort) |maybe| if (maybe) |sc| sc.deinit(a);
            if (h.sort.len != 0) a.free(h.sort);
            if (h.source_json) |src| a.free(src);
        }
        if (g.hits.len != 0) a.free(g.hits);
    }
    if (groups.len != 0) a.free(groups);
}

pub fn cloneInnerHitGroups(a: A, src: []const search_nested_hits.Group) ![]search_nested_hits.Group {
    if (src.len == 0) return &.{};
    const out = try a.alloc(search_nested_hits.Group, src.len);
    var g_filled: usize = 0;
    errdefer {
        for (out[0..g_filled]) |g| {
            a.free(g.name);
            for (g.hits) |h| {
                for (h.sort) |maybe| if (maybe) |sc| sc.deinit(a);
                if (h.sort.len != 0) a.free(h.sort);
                if (h.source_json) |s| a.free(s);
            }
            if (g.hits.len != 0) a.free(g.hits);
        }
        a.free(out);
    }
    for (src, out) |g, *gdst| {
        const gname = try a.dupe(u8, g.name);
        errdefer a.free(gname);
        const hits: []search_nested_hits.InnerHit = if (g.hits.len == 0) &.{} else blk_h: {
            const hs = try a.alloc(search_nested_hits.InnerHit, g.hits.len);
            var h_filled: usize = 0;
            errdefer {
                for (hs[0..h_filled]) |ih| {
                    for (ih.sort) |maybe| if (maybe) |sc| sc.deinit(a);
                    if (ih.sort.len != 0) a.free(ih.sort);
                    if (ih.source_json) |s| a.free(s);
                }
                a.free(hs);
            }
            for (g.hits, hs) |ih, *hdst| {
                const sort_copy = try cloneScalars(a, ih.sort);
                errdefer freeScalars(a, sort_copy);
                const src_copy: ?[]const u8 = if (ih.source_json) |s| try a.dupe(u8, s) else null;
                hdst.* = .{
                    .row_index = ih.row_index,
                    .offset = ih.offset,
                    .sort = sort_copy,
                    .source_json = src_copy,
                };
                h_filled += 1;
            }
            break :blk_h hs;
        };
        gdst.* = .{
            .name = gname,
            .total = g.total,
            .hits = hits,
        };
        g_filled += 1;
    }
    return out;
}

pub fn freeSearchHit(a: A, h: SearchHit) void {
    a.free(h.kind);
    a.free(h.key);
    freeScalars(a, h.sort);
    freeScalars(a, h.values);
    if (h.collapse_key) |ck| ck.deinit(a);
    if (h.source_json) |src| a.free(src);
    freeFieldHighlights(a, h.highlights);
    if (h.explanation) |exp| freeExplainTree(a, exp);
    freeInnerHitGroups(a, h.inner_hits);
}

pub fn freeSearchHits(a: A, slice: []SearchHit) void {
    for (slice) |h| freeSearchHit(a, h);
    if (slice.len != 0) a.free(slice);
}

pub fn cloneSearchHit(a: A, h: SearchHit) !SearchHit {
    const k_copy = try a.dupe(u8, h.kind);
    errdefer a.free(k_copy);
    const key_copy = try a.dupe(u8, h.key);
    errdefer a.free(key_copy);
    const sort_copy = try cloneScalars(a, h.sort);
    errdefer freeScalars(a, sort_copy);
    const val_copy = try cloneScalars(a, h.values);
    errdefer freeScalars(a, val_copy);
    const ck_copy: ?search_values.Scalar = if (h.collapse_key) |ck| try ck.clone(a) else null;
    errdefer if (ck_copy) |ck| ck.deinit(a);
    const src_copy: ?[]const u8 = if (h.source_json) |src| try a.dupe(u8, src) else null;
    errdefer if (src_copy) |src| a.free(src);
    const hl_copy = try cloneFieldHighlights(a, h.highlights);
    errdefer freeFieldHighlights(a, hl_copy);
    const exp_copy: ?search_inspect.ExplainTree = if (h.explanation) |exp| try cloneExplainTree(a, exp) else null;
    errdefer if (exp_copy) |exp| freeExplainTree(a, exp);
    const ih_copy = try cloneInnerHitGroups(a, h.inner_hits);
    return .{
        .kind = k_copy,
        .key = key_copy,
        .score = h.score,
        .sort = sort_copy,
        .values = val_copy,
        .collapse_key = ck_copy,
        .source_json = src_copy,
        .highlights = hl_copy,
        .explanation = exp_copy,
        .inner_hits = ih_copy,
    };
}

pub fn cloneSearchHits(a: A, src: []const SearchHit) ![]SearchHit {
    if (src.len == 0) return &.{};
    const out = try a.alloc(SearchHit, src.len);
    var filled: usize = 0;
    errdefer {
        for (out[0..filled]) |item| freeSearchHit(a, item);
        a.free(out);
    }
    for (src, out) |h, *dst| {
        dst.* = try cloneSearchHit(a, h);
        filled += 1;
    }
    return out;
}

pub fn freeScalars(a: A, slice: []?search_values.Scalar) void {
    for (slice) |maybe| {
        if (maybe) |sc| sc.deinit(a);
    }
    if (slice.len != 0) a.free(slice);
}

pub fn cloneScalars(a: A, src: []const ?search_values.Scalar) ![]?search_values.Scalar {
    if (src.len == 0) return &.{};
    const out = try a.alloc(?search_values.Scalar, src.len);
    var filled: usize = 0;
    errdefer {
        for (out[0..filled]) |maybe| if (maybe) |sc| sc.deinit(a);
        a.free(out);
    }
    for (src, out) |item, *dst| {
        dst.* = if (item) |sc| try sc.clone(a) else null;
        filled += 1;
    }
    return out;
}

/// Arena-backed deduplicated key set for relation-join pipelines (`ZS-259`).
/// Eliminates individual per-key heap allocations/frees and rehashes on
/// cross-shard joins while keeping 100% exact byte-key equality.
pub const KeySet = struct {
    arena: std.heap.ArenaAllocator,
    map: std.StringHashMapUnmanaged(void) = .empty,

    pub fn init(a: A) KeySet {
        return .{ .arena = std.heap.ArenaAllocator.init(a) };
    }

    pub fn deinit(self: *KeySet) void {
        self.arena.deinit();
        self.* = undefined;
    }

    pub inline fn count(self: *const KeySet) usize {
        return self.map.count();
    }

    pub inline fn contains(self: *const KeySet, k: []const u8) bool {
        return self.map.contains(k);
    }

    pub inline fn keyIterator(self: *const KeySet) std.StringHashMapUnmanaged(void).KeyIterator {
        return self.map.keyIterator();
    }

    pub fn ensureUnusedCapacity(self: *KeySet, additional: usize) !void {
        if (additional == 0) return;
        const cap = std.math.cast(u32, additional) orelse return error.OutOfMemory;
        try self.map.ensureUnusedCapacity(self.arena.allocator(), cap);
    }

    pub fn putDupedAssumeCapacity(self: *KeySet, k: []const u8) !void {
        const aa = self.arena.allocator();
        const gop = self.map.getOrPutAssumeCapacity(k);
        if (!gop.found_existing) {
            gop.key_ptr.* = aa.dupe(u8, k) catch |err| {
                _ = self.map.remove(k);
                return err;
            };
        }
    }
};

/// Optional shard waiter hook for `.fresh` / `.at_least` reads so queries wait
/// on a condition variable until `closed_ts >= read_ts` (zero polling).
pub const ShardWaiter = struct {
    context: *anyopaque,
    wait_closed: *const fn (ctx: *anyopaque, shard_id: u64, read_ts: hlc.Timestamp, timeout_ns: u64) anyerror!void,
    wait_reverse_barrier: ?*const fn (ctx: *anyopaque, shard_ids: []const u64, read_ts: hlc.Timestamp, timeout_ns: u64) anyerror!hlc.Timestamp = null,
};

/// Optional single-pass `agg_tree` partial sink passed through `ExecutionEnv`
/// when a non-composite `agg_tree` is fused directly into `op = 2` / `op = 5`.
pub const FusedAggSink = struct {
    ctx: *anyopaque,
    agg_tree: []const search_agg_tree.Request,
    query_hash: [32]u8,
    allow_missing_fields: bool = false,
    addSchema: *const fn (*anyopaque, *const @import("../source/schema.zig").Schema) anyerror!void,
    mergePartials: *const fn (*anyopaque, []const agg_wire.WirePartialNode) anyerror!void,
};

pub const ExecutionEnv = struct {
    router: *hlc_snapshot.SnapshotRouter,
    meta: *const meta_state.MetaState,
    local_shards: []const ShardHandle,
    remote_rpc: ?RemoteShardRpc = null,
    waiter: ?ShardWaiter = null,
    similarities: []const similarity.Entry = &.{},
    models: ?*const model_registry.Registry = null,
    schema_ctx: ?*anyopaque = null,
    retain_schema: ?*const fn (ctx: *anyopaque, kind: []const u8) anyerror!*@import("../source/schema.zig").Schema = null,
    /// Optional shared CPU compute pool (`work_exec`) for deadlock-free parallel
    /// multi-shard local search & relation join fan-out (`ZS-263`). When non-null,
    /// `a` passed to `executeSearch` must be thread-safe.
    local_exec: ?*executor.Executor = null,
    /// Optional outer request executor (`cpu_exec`) whose active workers count
    /// against the shared CPU core budget when stealing tasks onto `local_exec` (`ZS-377`).
    busy_exec: ?*const executor.Executor = null,
    work_units: usize = 500_000_000,
    /// Per-query vector preparation/scoring workspace budget (bytes, matches Core `vector/search.zig` default 64 MiB).
    workspace_bytes: usize = 64 * 1024 * 1024,
    cancelled: ?*const std.atomic.Value(bool) = null,
    /// Optional fixed snapshot timestamp for `next_page` continuations (bypasses
    /// `router.planRead` mode selection and executes strictly at `exact_read_ts`).
    exact_read_ts: ?hlc.Timestamp = null,
    /// Optional search-after boundary pushed into shard `fragment.execute` (`ZS-297`)
    /// so bounded multi-page snapshot scans (`<= 8,192` hits/page) stay `O(page_limit)`
    /// across all shards instead of `O(total_matched)` wire frames.
    after: ?search_values.Boundary = null,
    /// Optional output list populated with retained local `*Generation` pins at
    /// `read_ts` BEFORE executing page 1 so initial search and subsequent pages
    /// share the exact same immutable local snapshots with zero eviction race.
    pin_out: ?*std.ArrayList(PinnedShard) = null,
    /// When true (`req.window != null and req.page != null`), retains the complete
    /// post-rerank window in `SearchOutput.frozen_hits` so `PageStore` serves
    /// subsequent `next_page` slices without re-invoking ANN or model callbacks.
    freeze_window: bool = false,
    /// Number of leading hits (or collapsed groups when `analytics.collapse != null`)
    /// to skip during post-Top-K `_source`/`highlight`/`explain` hydration (used by
    /// non-window `next_page` so discarded prior pages incur 0 hydration work).
    hydrate_skip: usize = 0,
    /// Effective exact-count requirement propagated into local/remote shard fragments.
    exact_count: bool = true,
    /// Optional minimum final score cutoff propagated into fragment/window collectors.
    min_score: ?f32 = null,
    /// Optional per-slot relation membership sets for `.membership_slot` leaves (`OR(local, relation)`).
    membership_sets: []const ?*const KeySet = &.{},
    /// Optional caller-permitted read kinds (populated by `cluster_client` when principal is kind-restricted)
    /// so polymorphic `relations` and `include` never leak or query unauthorized kinds.
    permitted_kinds: ?[]const []const u8 = null,
    io: ?std.Io = null,
    /// Optional monotonic caller deadline (`Clock.awake.now().nanoseconds`) used
    /// to clamp local `waitClosed` timeouts so short-deadline reads fail promptly.
    deadline_ns: ?i96 = null,
    join_latency_hist: ?*@import("../../runtime/observation/histogram.zig").LatencyHistogram = null,
    /// Optional fused non-composite `agg_tree` sink (cleared on sub-queries, probes, and collapse Phase 2).
    fused_agg: ?FusedAggSink = null,
    /// When true, defers `_source`-only outer hit hydration so fused `agg_tree`
    /// combines outer hits and `top_hits` misses into a single `op = 9` wave.
    defer_source_hydration: bool = false,

    pub inline fn externalBusy(self: ExecutionEnv) usize {
        return if (self.busy_exec) |be| be.activeCount() else 0;
    }
};

/// Worker scope hook that detaches any outer TLS `execution.Scope` when a pure-leaf
/// query/index task executes on `work_exec` or via `Executor.helpOneProgress()`.
pub const DetachedExecutionScope = struct {
    pub const Guard = execution.Scope;
    pub inline fn enter(guard: *execution.Scope) void {
        guard.* = .{ .cancelled = null, .max_work = std.math.maxInt(usize), .local_only = true };
        guard.enterWithParent(null);
    }
    pub inline fn leave(guard: *execution.Scope) void {
        guard.leave();
    }
};

/// Deadlock-free cooperative pure-leaf parallel fan-out over `tasks[0..N]` on
/// `exec`'s `.progress` queue, delegating directly to `runtime/parallel.zig` (`ZS-377`).
pub fn ParallelGroup(comptime Task: type) type {
    return runtime_parallel.ParallelGroupWithScope(Task, DetachedExecutionScope);
}

pub fn chargeJoinWork(env: ExecutionEnv, work_used: *usize, pending_work: *usize) !void {
    if (env.cancelled) |flag| {
        if (flag.load(.acquire)) return error.SearchCancelled;
    }
    const delta = pending_work.*;
    pending_work.* = 0;
    if (env.work_units == 0) return error.InvalidQueryBudget;
    if (delta > env.work_units -| work_used.*) return error.QueryTooComplex;
    work_used.* += delta;
}

/// Thread-safe cross-shard complexity budget charge (`[High-3]`) so parallel
/// shard scans share a single `env.work_units` ceiling instead of amplifying it by `S`.
pub fn chargeJoinWorkShared(env: ExecutionEnv, shared_work_used: *std.atomic.Value(usize), pending_work: *usize) !void {
    if (env.cancelled) |flag| {
        if (flag.load(.acquire)) return error.SearchCancelled;
    }
    const delta = pending_work.*;
    pending_work.* = 0;
    if (env.work_units == 0) return error.InvalidQueryBudget;
    if (delta == 0) return;
    while (true) {
        const cur = shared_work_used.load(.monotonic);
        if (delta > env.work_units -| cur) return error.QueryTooComplex;
        if (shared_work_used.cmpxchgWeak(cur, cur + delta, .monotonic, .monotonic) == null) return;
    }
}

pub fn collectShardIdsForKinds(a: A, meta: *const meta_state.MetaState, kinds: []const []const u8) !std.ArrayList(u64) {
    var out: std.ArrayList(u64) = .empty;
    errdefer out.deinit(a);
    var seen: std.AutoHashMapUnmanaged(u64, void) = .empty;
    defer seen.deinit(a);
    var pit = meta.placements.valueIterator();
    while (pit.next()) |p| {
        var match = false;
        for (kinds) |k| {
            if (std.mem.eql(u8, p.kind, k)) {
                match = true;
                break;
            }
        }
        if (!match) continue;
        if (!seen.contains(p.shard_id)) {
            try seen.put(a, p.shard_id, {});
            try out.append(a, p.shard_id);
        }
    }
    std.mem.sort(u64, out.items, {}, std.sort.asc(u64));
    return out;
}

pub fn filterKeysForShard(
    a: A,
    meta: *const meta_state.MetaState,
    shard_id: u64,
    kind: []const u8,
    keys: []const []const u8,
) ![]const []const u8 {
    const p = meta.placements.get(shard_id) orelse return a.dupe([]const u8, keys);
    if (p.range_first == 0 and p.range_last == std.math.maxInt(u64)) {
        return a.dupe([]const u8, keys);
    }
    var out: std.ArrayList([]const u8) = .empty;
    errdefer out.deinit(a);
    for (keys) |k| {
        const digest = ids.entityDigest(.{ .kind = kind, .key = k }) catch continue;
        const h = std.mem.readInt(u64, digest[0..8], .big);
        if (h >= p.range_first and h <= p.range_last) {
            try out.append(a, k);
        }
    }
    return out.toOwnedSlice(a);
}

pub fn sliceSlotTableForShard(
    a: A,
    meta: *const meta_state.MetaState,
    shard_id: u64,
    kind: []const u8,
    table: slot_columns.Table,
) !slot_columns.Table {
    if (table.columns.len == 0 or table.keys.len == 0) return table;
    const p = meta.placements.get(shard_id) orelse return table;
    if (p.range_first == 0 and p.range_last == std.math.maxInt(u64)) return table;
    var keep: std.ArrayList(usize) = .empty;
    defer keep.deinit(a);
    for (table.keys, 0..) |k, i| {
        const digest = ids.entityDigest(.{ .kind = kind, .key = k }) catch continue;
        const h = std.mem.readInt(u64, digest[0..8], .big);
        if (h >= p.range_first and h <= p.range_last) try keep.append(a, i);
    }
    const out_keys = try a.alloc([]const u8, keep.items.len);
    for (keep.items, out_keys) |src_i, *dst| dst.* = table.keys[src_i];
    const out_cols = try a.alloc(slot_columns.Column, table.columns.len);
    for (table.columns, out_cols) |col, *dst| {
        const vals = try a.alloc(?search_values.Scalar, keep.items.len);
        for (keep.items, vals) |src_i, *dv| dv.* = col.values[src_i];
        dst.* = .{ .slot = col.slot, .kind = col.kind, .dimensions = col.dimensions, .values = vals };
    }
    return .{ .keys = out_keys, .columns = out_cols };
}

/// Zero-allocation routing lookup from `(kind, key)` to its owning `shard_id`.
pub fn findShardIdForEntity(meta: *const meta_state.MetaState, kind: []const u8, key: []const u8) !?u64 {
    const digest = try ids.entityDigest(.{ .kind = kind, .key = key });
    const h = std.mem.readInt(u64, digest[0..8], .big);
    var pit = meta.placements.valueIterator();
    while (pit.next()) |p| {
        if (std.mem.eql(u8, p.kind, kind) and h >= p.range_first and h <= p.range_last) {
            return p.shard_id;
        }
    }
    return null;
}

pub fn findShardHandle(shards: []const ShardHandle, shard_id: u64) ?ShardHandle {
    for (shards) |s| if (s.shard_id == shard_id) return s;
    return null;
}

pub fn sortAndDedupKeys(list: *std.ArrayList([]const u8)) void {
    std.mem.sort([]const u8, list.items, {}, struct {
        fn less(_: void, x: []const u8, y: []const u8) bool {
            return std.mem.order(u8, x, y) == .lt;
        }
    }.less);
    var write: usize = 0;
    for (list.items) |k| {
        if (write == 0 or !std.mem.eql(u8, list.items[write - 1], k)) {
            list.items[write] = k;
            write += 1;
        }
    }
    list.items.len = write;
}

/// Unified cooperative local-shard parallel fan-out with safe remote-RPC overlap.
///
/// Guarantees:
/// - Never overlaps remote RPCs when the caller is already running on `env.local_exec`
///   (prevents cooperative worker-pool deadlock).
/// - Always joins active background workers in `deinit()` (declare AFTER `tasks` so
///   LIFO `defer` joins before `tasks` is freed).
/// - Runs non-overlapped local tasks and validates their errors before any remote RPC.
pub fn LocalRemoteOverlap(comptime Task: type) type {
    return struct {
        const Self = @This();
        group: ?ParallelGroup(Task) = null,
        use_parallel: bool = false,
        overlap_remote: bool = false,

        /// Initializes and dispatches local shard tasks in-place.
        /// Takes `*Self` (never returns by value) because `ParallelGroup.dispatchStealable`
        /// stores a pointer to `&self.group.?` inside each queued task node.
        pub fn start(
            self: *Self,
            tasks: []Task,
            env: ExecutionEnv,
            has_remote: bool,
            force_inline: bool,
        ) void {
            const can_overlap = env.local_exec != null and !env.local_exec.?.isCurrent();
            const use_par = !force_inline and env.local_exec != null and
                (tasks.len >= 2 or (tasks.len == 1 and has_remote and can_overlap));
            const overlap = use_par and has_remote and can_overlap;
            self.* = .{
                .group = if (use_par) ParallelGroup(Task){ .exec = env.local_exec.? } else null,
                .use_parallel = use_par,
                .overlap_remote = overlap,
            };
            if (self.use_parallel) {
                const ext_busy = if (self.overlap_remote) env.externalBusy() -| 1 else env.externalBusy();
                self.group.?.dispatchStealable(tasks, if (self.overlap_remote) 0 else 1, ext_busy);
                if (!self.overlap_remote) {
                    self.group.?.runInline(tasks);
                    self.group.?.join();
                }
            } else {
                for (tasks) |*tk| Task.execute(tk);
            }
        }

        pub fn checkNonOverlappedErrors(self: *const Self, tasks: []const Task) !void {
            if (!self.overlap_remote) {
                for (tasks) |tk| if (tk.err) |e| return e;
            }
        }

        pub fn finish(self: *Self, tasks: []Task) !void {
            if (self.overlap_remote) {
                self.group.?.runInline(tasks);
                self.group.?.join();
            }
            for (tasks) |tk| if (tk.err) |e| return e;
        }

        pub fn deinit(self: *Self) void {
            if (self.group) |*g| g.join();
        }
    };
}

/// Builds a local shard `Corpus.Input` from aggregated kind-level field/term statistics.
pub fn buildLocalCorpusInput(
    a: A,
    sch: *const @import("../source/schema.zig").Schema,
    total_docs: u64,
    field_stats: []const FieldStat,
    term_queries: []const TermQuery,
    term_stats: []const TermStat,
    extra_terms: []const Corpus.Term,
    rewrites: []const Corpus.Rewrite,
) !Corpus.Input {
    const nf = sch.native.borrow().numFields();
    const c_fields = try a.alloc(Corpus.Field, nf);
    errdefer a.free(c_fields);
    for (0..nf) |fid| {
        const fs = if (fid < field_stats.len) field_stats[fid] else FieldStat{};
        c_fields[fid] = .{ .documents = fs.documents, .tokens = fs.tokens, .sum_doc_freq = fs.sum_doc_freq };
    }
    const c_terms = if (term_queries.len != 0 or extra_terms.len != 0)
        try corpus_mod.buildCorpusTermsWithExtra(a, sch, term_queries, term_stats, extra_terms)
    else
        &.{};
    return .{
        .binding = sch.native.fingerprint(),
        .live_documents = total_docs,
        .fields = c_fields,
        .terms = c_terms,
        .rewrites = rewrites,
    };
}

pub fn freeLocalCorpusInput(a: A, input: Corpus.Input) void {
    if (input.terms.len != 0) a.free(input.terms);
    if (input.fields.len != 0) a.free(input.fields);
}

/// Filters `hits` in-place to retain only entries with `score >= min_score`, freeing dropped hits.
pub fn filterHitsByMinScore(a: A, hits: *std.ArrayList(SearchHit), min_score: f32) void {
    var wi: usize = 0;
    for (hits.items) |h| {
        if (h.score >= min_score) {
            hits.items[wi] = h;
            wi += 1;
        } else {
            freeSearchHit(a, h);
        }
    }
    hits.items.len = wi;
}

test "ZS-388 cloneScalars frees exact allocated slice length on every OOM point" {
    const src = [_]?search_values.Scalar{
        .{ .bytes = "alpha" },
        null,
        .{ .bytes = "beta" },
        .{ .bytes = "gamma" },
    };
    var fail_at: usize = 0;
    while (fail_at < 8) : (fail_at += 1) {
        var fa = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = fail_at });
        if (cloneScalars(fa.allocator(), &src)) |cloned| {
            freeScalars(fa.allocator(), cloned);
            break;
        } else |err| {
            try std.testing.expectEqual(error.OutOfMemory, err);
        }
    }
    try std.testing.expect(fail_at >= 4);
}
