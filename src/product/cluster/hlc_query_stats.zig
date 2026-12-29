//! Shared Phase-1 Per-Kind Distributed Corpus, Sparse IDF & Live Dictionary
//! Expansion Collector (`hlc_query` + `hlc_query_window`).
//!
//! Single Responsibility (`ARCH-MULTIRAFT §4` + `client-protocol.md L123-130`):
//! - Gathers additive BM25/TF-IDF lexical statistics (`FieldStat`, `TermStat`),
//!   multi-branch Sparse IDF dimension DFs, and live dictionary multi-term
//!   expansion partials across all local `*Generation` pins and remote shards
//!   of one `kind` in 1 parallel RTT.
//! - Enforces exact `rep.terms.len == term_queries.len` (`StatisticsTermCoverage`),
//!   overflow-checked `u64` counter sums (`InvalidCorpus` / `InvalidVectorCorpus`),
//!   and cumulative `work_used` accounting against `env.work_units`.
const std = @import("std");
const A = std.mem.Allocator;
const hlc = @import("../journal/hlc.zig");
const Generation = @import("../read/generation.zig").Generation;
const Schema = @import("../source/schema.zig").Schema;
const Corpus = @import("wimble_kernel").query.corpus;
const sparse_core = @import("wimble_kernel").vector.prepared_sparse;
const execution = @import("wimble_kernel").runtime.execution;
const vector_query = @import("../query/vector.zig");
const expansion = @import("../query/expansion.zig");
const logical = @import("../../protocol/search/query.zig");
const client_types = @import("../../protocol/client/types.zig");
const corpus_mod = @import("hlc_query_corpus.zig");
const qt = @import("hlc_query_types.zig");

const ExecutionEnv = qt.ExecutionEnv;
const FieldStat = corpus_mod.FieldStat;
const TermQuery = corpus_mod.TermQuery;
const TermStat = corpus_mod.TermStat;
const SparseVectorQuery = corpus_mod.SparseVectorQuery;
const SparseVectorStats = corpus_mod.SparseVectorStats;
const ShardStatsReply = corpus_mod.ShardStatsReply;

pub const ShardGenSlot = struct {
    shard_id: u64,
    gen: ?*Generation,
    body_reader: ?@import("../query/model_features.zig").BodyReader = null,
};

pub const VectorBranchSpec = struct {
    vector: ?client_types.ExactVector = null,
    base_dims: []const u32 = &.{},
};

pub const KindCorpusEvidence = struct {
    arena: std.heap.ArenaAllocator,
    total_docs: u64,
    field_stats: []const FieldStat,
    term_stats: []const TermStat,
    rewrites: []const Corpus.Rewrite,
    extra_terms: []const Corpus.Term,
    full_term_queries: []const TermQuery,
    full_term_stats: []const TermStat,
    branch_vector_stats: []const ?SparseVectorStats,

    pub fn deinit(self: *KindCorpusEvidence) void {
        self.arena.deinit();
        self.* = undefined;
    }
};

fn addCorpusU64(x: u64, y: u64) !u64 {
    return std.math.add(u64, x, y) catch error.InvalidCorpus;
}

fn addVectorU64(x: u64, y: u64) !u64 {
    return std.math.add(u64, x, y) catch error.InvalidVectorCorpus;
}

pub fn gatherKindCorpusStats(
    backing: A,
    env: ExecutionEnv,
    kind: []const u8,
    read_ts: hlc.Timestamp,
    slots: []const ShardGenSlot,
    term_queries: []const TermQuery,
    vector_specs: []const VectorBranchSpec,
    expansion_plans: []const logical.Query,
    work_used: *usize,
) !KindCorpusEvidence {
    var arena = std.heap.ArenaAllocator.init(backing);
    errdefer arena.deinit();
    const aa = arena.allocator();

    var first_local_gen: ?*Generation = null;
    for (slots) |s| {
        if (s.gen) |g| {
            first_local_gen = g;
            break;
        }
    }

    var retained_schema: ?*Schema = null;
    defer if (retained_schema) |rs| rs.release();
    const kind_schema: ?*const Schema = if (first_local_gen) |g|
        g.schema()
    else if (env.retain_schema) |rf| blk: {
        retained_schema = try rf(env.schema_ctx.?, kind);
        break :blk retained_schema;
    } else null;

    // Build per-kind sparse IDF queries (`sparse_queries` maps `sq_idx -> spec_idx`).
    var sparse_queries: std.ArrayList(SparseVectorQuery) = .empty;
    var sq_spec_idx: std.ArrayList(usize) = .empty;
    const branch_sparse_dims = try aa.alloc([]sparse_core.Dimension, vector_specs.len);
    @memset(branch_sparse_dims, &.{});
    const branch_sparse_active = try aa.alloc(bool, vector_specs.len);
    @memset(branch_sparse_active, false);
    const branch_sparse_docs = try aa.alloc(u64, vector_specs.len);
    @memset(branch_sparse_docs, 0);

    for (vector_specs, 0..) |vs, bi| {
        const vec = vs.vector orelse continue;
        const need_idf: bool = if (kind_schema) |sch| blk: {
            if (try vector_query.field(sch, vec)) |fid| {
                const def = sch.native.borrow().field(fid);
                break :blk (def.vector_kind == .sparse and def.sparse_modifier == .idf);
            }
            break :blk false;
        } else true;
        if (need_idf) {
            const dims = try aa.alloc(sparse_core.Dimension, vs.base_dims.len);
            for (vs.base_dims, dims) |dim_id, *d| d.* = .{ .dimension = dim_id, .documents = 0 };
            branch_sparse_dims[bi] = dims;
            try sparse_queries.append(aa, .{ .field = vec.field, .dimensions = vs.base_dims });
            try sq_spec_idx.append(aa, bi);
        }
    }

    var total_docs: u64 = 0;
    var expected_schema_fp: ?[32]u8 = if (kind_schema) |s| s.fingerprint else null;
    var field_stats_list: std.ArrayList(FieldStat) = .empty;
    if (kind_schema) |sch| {
        const nf = sch.native.borrow().numFields();
        if (nf != 0) {
            try field_stats_list.resize(aa, nf);
            for (field_stats_list.items) |*fs| fs.* = .{};
        }
    }
    const term_stats = try aa.alloc(TermStat, term_queries.len);
    for (term_stats) |*ts| ts.* = .{};

    // Pure dense-vector / exact-filter / match_all queries with no lexical terms,
    // no sparse IDF dimensions, and no dictionary expansions need zero BM25 stats:
    // skip all local `effectiveStatisticsAt` traversals and remote `op = 1` RTTs.
    if (kind_schema != null and term_queries.len == 0 and sparse_queries.items.len == 0 and expansion_plans.len == 0) {
        if (env.cancelled) |c| if (c.load(.acquire)) return error.SearchCancelled;
        const empty_bvs = try aa.alloc(?SparseVectorStats, vector_specs.len);
        @memset(empty_bvs, null);
        return .{
            .arena = arena,
            .total_docs = 0,
            .field_stats = field_stats_list.items,
            .term_stats = term_stats,
            .rewrites = &.{},
            .extra_terms = &.{},
            .full_term_queries = &.{},
            .full_term_stats = &.{},
            .branch_vector_stats = empty_bvs,
        };
    }

    const exp_matrix = try aa.alloc([][]const expansion.Partial, expansion_plans.len);
    for (exp_matrix) |*row| row.* = try aa.alloc([]const expansion.Partial, slots.len);

    var remote_stats_sids: std.ArrayList(u64) = .empty;
    var remote_stats_slot_idxs: std.ArrayList(usize) = .empty;
    var pending_work: usize = 0;

    for (slots, 0..) |slot, si| {
        if (slot.gen) |g| {
            var eff_st = blk_eff: {
                const rem = env.work_units -| work_used.*;
                if (rem == 0) return error.QueryTooComplex;
                var esc = @import("wimble_kernel").runtime.execution.Scope{ .cancelled = env.cancelled, .max_work = rem, .local_only = true };
                esc.enterWithParent(null);
                defer esc.leave();
                const res = try g.effectiveStatisticsAt(backing, hlc.physicalMs(read_ts), slot.body_reader);
                work_used.* +|= esc.work.load(.monotonic);
                break :blk_eff res;
            };
            defer eff_st.deinit();
            const st = &eff_st.stats;
            const sch = g.schema();
            if (term_queries.len != 0 or expansion_plans.len != 0) {
                if (expected_schema_fp) |efp| {
                    if (!std.mem.eql(u8, &sch.fingerprint, &efp)) return error.StaleSnapshot;
                } else {
                    expected_schema_fp = sch.fingerprint;
                }
            }
            total_docs = try addCorpusU64(total_docs, st.documents);
            const nf = sch.native.borrow().numFields();
            if (nf > field_stats_list.items.len) {
                const old_len = field_stats_list.items.len;
                try field_stats_list.resize(aa, nf);
                for (field_stats_list.items[old_len..]) |*fs| fs.* = .{};
            }
            if (term_queries.len != 0 or expansion_plans.len != 0) {
                const ns = sch.native.borrow();
                for (0..nf) |fid| {
                    const def = ns.field(@intCast(fid));
                    if (def.type != .text and def.type != .string and def.type != .json) continue;
                    pending_work += 1;
                    if (pending_work >= 256) try qt.chargeJoinWork(env, work_used, &pending_work);
                    const f = try st.field(@intCast(fid));
                    field_stats_list.items[fid].documents = try addCorpusU64(field_stats_list.items[fid].documents, f.documents);
                    field_stats_list.items[fid].tokens = try addCorpusU64(field_stats_list.items[fid].tokens, f.tokens);
                    field_stats_list.items[fid].sum_doc_freq = try addCorpusU64(field_stats_list.items[fid].sum_doc_freq, f.sum_doc_freq);
                }
            }
            if (term_queries.len != 0) {
                var term_searcher: ?@import("../read/statistics.zig").Statistics.TermSearcher = null;
                defer if (term_searcher) |*ts_s| ts_s.deinit(backing);
                const native_parts = g.native().parts;
                for (term_queries, term_stats) |tq, *ts| {
                    pending_work += 1;
                    if (pending_work >= 256) try qt.chargeJoinWork(env, work_used, &pending_work);
                    if (sch.native.borrow().fieldByName(tq.field)) |fid| {
                        // Fast 100ns FST absence proof: if a term does not appear in ANY
                        // segment FST of this generation, its live (df, ttf) is guaranteed (0, 0).
                        if (native_parts) |parts| if (parts.items.len != 0) {
                            var found_in_fst = false;
                            for (parts.items) |part_entry| {
                                if (part_entry.part.liveDocuments() == 0) continue;
                                for (part_entry.part.snapshot.reader().segments) |*seg| {
                                    if (try seg.term_dict.lookup(fid, tq.term) != null) {
                                        found_in_fst = true;
                                        break;
                                    }
                                }
                                if (found_in_fst) break;
                            }
                            if (!found_in_fst) continue;
                        };
                        if (term_searcher == null) {
                            term_searcher = try @import("../read/statistics.zig").Statistics.TermSearcher.init(backing, st);
                        }
                        const local_ts = try term_searcher.?.term(backing, fid, tq.term);
                        ts.df = try addCorpusU64(ts.df, local_ts.documents);
                        ts.ttf = try addCorpusU64(ts.ttf, local_ts.frequency);
                    }
                }
            }
            if (pending_work != 0) try qt.chargeJoinWork(env, work_used, &pending_work);

            for (sq_spec_idx.items, sparse_queries.items) |bi, sq| {
                const vec_q = vector_specs[bi].vector.?;
                if (try vector_query.field(sch, vec_q)) |fid| {
                    const def = sch.native.borrow().field(fid);
                    if (def.vector_kind == .sparse and def.sparse_modifier == .idf) {
                        pending_work += 1 + sq.dimensions.len;
                        try qt.chargeJoinWork(env, work_used, &pending_work);
                        branch_sparse_active[bi] = true;
                        const shard_sp_docs = try st.sparse.count(fid);
                        branch_sparse_docs[bi] = try addVectorU64(branch_sparse_docs[bi], shard_sp_docs);
                        var stack_dfs: [256]u64 = undefined;
                        const dfs = if (sq.dimensions.len <= stack_dfs.len)
                            stack_dfs[0..sq.dimensions.len]
                        else
                            try aa.alloc(u64, sq.dimensions.len);
                        try st.sparse.lookupDfs(fid, sq.dimensions, dfs);
                        for (branch_sparse_dims[bi], dfs) |*d, df| {
                            if (df > shard_sp_docs) return error.InvalidVectorCorpus;
                            d.documents = try addVectorU64(d.documents, df);
                        }
                    }
                }
            }

            if (expansion_plans.len != 0 and (env.local_exec == null or slots.len <= 1)) {
                const rem_exp_work = env.work_units -| work_used.*;
                if (rem_exp_work == 0) return error.QueryTooComplex;
                var escope = execution.Scope{ .cancelled = env.cancelled, .max_work = rem_exp_work, .local_only = true };
                escope.enterWithParent(null);
                defer escope.leave();
                const no_exp = !g.hasExpiredAt(hlc.physicalMs(read_ts));
                for (expansion_plans, 0..) |ep, epi| {
                    exp_matrix[epi][si] = try expansion.collectWithNativeOpts(aa, backing, sch, st, g.native(), ep, no_exp);
                }
                work_used.* += escope.work.load(.monotonic);
            }
        } else {
            try remote_stats_sids.append(aa, slot.shard_id);
            try remote_stats_slot_idxs.append(aa, si);
        }
    }

    // Parallelize local shard FST expansions across `env.local_exec` (`ZS-441`):
    // avoids 4x serial FST scan latency on prefix/fuzzy/wildcard queries.
    if (expansion_plans.len != 0 and env.local_exec != null and slots.len > 1) {
        const LocalExpTask = struct {
            backing: A,
            gen: *@import("../read/generation.zig").Generation,
            body_reader: @TypeOf(slots[0].body_reader),
            read_ms: u64,
            plans: @TypeOf(expansion_plans),
            cancelled: ?*const std.atomic.Value(bool),
            max_work: usize,
            slot_idx: usize,
            task_arena: std.heap.ArenaAllocator,
            out: [][]const expansion.Partial = &.{},
            work: usize = 0,
            err: ?anyerror = null,
            group: *qt.ParallelGroup(@This()) = undefined,
            work_node: @import("../../runtime/executor.zig").Node = undefined,
            submitted: bool = false,

            pub fn execute(self: *@This()) void {
                var eff_st = blk_e: {
                    var esc = execution.Scope{ .cancelled = self.cancelled, .max_work = self.max_work, .local_only = true };
                    esc.enterWithParent(null);
                    defer esc.leave();
                    const res = self.gen.effectiveStatisticsAt(self.backing, self.read_ms, self.body_reader) catch |e| {
                        self.err = e;
                        return;
                    };
                    self.work +|= esc.work.load(.monotonic);
                    break :blk_e res;
                };
                defer eff_st.deinit();
                const rem = self.max_work -| self.work;
                if (rem == 0) {
                    self.err = error.QueryTooComplex;
                    return;
                }
                var escope = execution.Scope{ .cancelled = self.cancelled, .max_work = rem, .local_only = true };
                escope.enterWithParent(null);
                defer escope.leave();
                const ta = self.task_arena.allocator();
                const outs = ta.alloc([]const expansion.Partial, self.plans.len) catch |e| {
                    self.err = e;
                    return;
                };
                const no_exp = !self.gen.hasExpiredAt(self.read_ms);
                for (self.plans, outs) |ep, *dst| {
                    dst.* = expansion.collectWithNativeOpts(ta, self.backing, self.gen.schema(), &eff_st.stats, self.gen.native(), ep, no_exp) catch |e| {
                        self.err = e;
                        return;
                    };
                }
                self.out = outs;
                self.work +|= escope.work.load(.monotonic);
            }
        };
        var local_cnt: usize = 0;
        for (slots) |slot| if (slot.gen != null) {
            local_cnt += 1;
        };
        if (local_cnt != 0) {
            const rem_work = env.work_units -| work_used.*;
            if (rem_work == 0) return error.QueryTooComplex;
            const tasks = try backing.alloc(LocalExpTask, local_cnt);
            var inited: usize = 0;
            defer {
                for (tasks[0..inited]) |*tk| tk.task_arena.deinit();
                backing.free(tasks);
            }
            const read_ms = hlc.physicalMs(read_ts);
            for (slots, 0..) |slot, si| {
                if (slot.gen) |g| {
                    tasks[inited] = .{
                        .backing = backing,
                        .gen = g,
                        .body_reader = slot.body_reader,
                        .read_ms = read_ms,
                        .plans = expansion_plans,
                        .cancelled = env.cancelled,
                        .max_work = rem_work,
                        .slot_idx = si,
                        .task_arena = std.heap.ArenaAllocator.init(backing),
                    };
                    inited += 1;
                }
            }
            var pg = qt.ParallelGroup(LocalExpTask){ .exec = env.local_exec.? };
            defer pg.join();
            pg.dispatchStealable(tasks, 1, env.externalBusy());
            pg.runInline(tasks);
            pg.join();
            for (tasks) |*tk| {
                work_used.* +|= tk.work;
                if (tk.err) |e| return e;
                for (tk.out, 0..) |partials, epi| {
                    const cloned = try aa.alloc(expansion.Partial, partials.len);
                    for (partials, cloned) |p, *dp| {
                        const ct = try aa.alloc(@import("wimble_kernel").query.corpus.Term, p.terms.len);
                        for (p.terms, ct) |t, *dt| dt.* = .{ .field = t.field, .text = try aa.dupe(u8, t.text), .df = t.df, .ttf = t.ttf };
                        dp.* = .{ .node = p.node, .field = p.field, .terms = ct };
                    }
                    exp_matrix[epi][tk.slot_idx] = cloned;
                }
            }
            if (work_used.* > env.work_units) return error.QueryTooComplex;
        }
    }

    if (remote_stats_sids.items.len != 0) {
        const rpc = env.remote_rpc orelse return error.IncompleteCoverage;
        if (env.cancelled) |c| if (c.load(.acquire)) return error.SearchCancelled;
        pending_work += remote_stats_sids.items.len;
        try qt.chargeJoinWork(env, work_used, &pending_work);
        const rem_rpc_work = env.work_units -| work_used.*;
        if (rem_rpc_work == 0) return error.QueryTooComplex;

        const replies = try rpc.fetch_stats(rpc.context, backing, remote_stats_sids.items, read_ts, term_queries, sparse_queries.items, expansion_plans, rem_rpc_work, env.cancelled);
        defer {
            for (replies) |*rep| rep.deinit();
            backing.free(replies);
        }
        if (replies.len != remote_stats_sids.items.len) return error.RemoteRpcFailed;

        for (replies, remote_stats_slot_idxs.items) |rep, si| {
            if (rep.terms.len != term_stats.len) return error.StatisticsTermCoverage;
            if (rep.sparse_fields.len != sparse_queries.items.len) return error.InvalidVectorCorpus;
            if (rep.expansion_plans.len != expansion_plans.len) return error.InvalidCorpus;
            if (term_queries.len != 0 or expansion_plans.len != 0) {
                if (rep.schema_fingerprint) |rfp| {
                    if (expected_schema_fp) |efp| {
                        if (!std.mem.eql(u8, &rfp, &efp)) return error.StaleSnapshot;
                    } else {
                        expected_schema_fp = rfp;
                    }
                }
            }

            total_docs = try addCorpusU64(total_docs, rep.live_documents);
            if (rep.fields.len > field_stats_list.items.len) {
                const old_len = field_stats_list.items.len;
                try field_stats_list.resize(aa, rep.fields.len);
                for (field_stats_list.items[old_len..]) |*fs| fs.* = .{};
            }
            if (term_queries.len != 0 or expansion_plans.len != 0) {
                for (rep.fields, 0..) |rf, fid| {
                    pending_work += 1;
                    if (pending_work >= 256) try qt.chargeJoinWork(env, work_used, &pending_work);
                    field_stats_list.items[fid].documents = try addCorpusU64(field_stats_list.items[fid].documents, rf.documents);
                    field_stats_list.items[fid].tokens = try addCorpusU64(field_stats_list.items[fid].tokens, rf.tokens);
                    field_stats_list.items[fid].sum_doc_freq = try addCorpusU64(field_stats_list.items[fid].sum_doc_freq, rf.sum_doc_freq);
                }
            }
            for (rep.terms, term_stats) |rt, *ts| {
                pending_work += 1;
                if (pending_work >= 256) try qt.chargeJoinWork(env, work_used, &pending_work);
                ts.df = try addCorpusU64(ts.df, rt.df);
                ts.ttf = try addCorpusU64(ts.ttf, rt.ttf);
            }
            if (pending_work != 0) try qt.chargeJoinWork(env, work_used, &pending_work);

            for (rep.sparse_fields, sq_spec_idx.items) |sf, bi| {
                if (!sf.active) continue;
                if (sf.dimension_df.len != branch_sparse_dims[bi].len) return error.InvalidVectorCorpus;
                branch_sparse_active[bi] = true;
                branch_sparse_docs[bi] = try addVectorU64(branch_sparse_docs[bi], sf.documents);
                for (branch_sparse_dims[bi], sf.dimension_df) |*d, df| {
                    pending_work += 1;
                    if (pending_work >= 256) try qt.chargeJoinWork(env, work_used, &pending_work);
                    if (df > sf.documents) return error.InvalidVectorCorpus;
                    d.documents = try addVectorU64(d.documents, df);
                }
                if (pending_work != 0) try qt.chargeJoinWork(env, work_used, &pending_work);
            }

            for (rep.expansion_plans, 0..) |ep_rep, epi| {
                const pslice = try aa.alloc(expansion.Partial, ep_rep.partials.len);
                for (ep_rep.partials, pslice) |nr, *pdst| {
                    const cterms = try aa.alloc(Corpus.Term, nr.terms.len);
                    for (nr.terms, cterms) |tr, *tdst| {
                        pending_work += 1 + tr.text.len;
                        if (pending_work >= 256) try qt.chargeJoinWork(env, work_used, &pending_work);
                        tdst.* = .{ .field = nr.field, .text = try aa.dupe(u8, tr.text), .df = tr.df, .ttf = tr.ttf };
                    }
                    pdst.* = .{ .node = nr.node, .field = nr.field, .terms = cterms };
                }
                if (pending_work != 0) try qt.chargeJoinWork(env, work_used, &pending_work);
                exp_matrix[epi][si] = pslice;
            }
        }
    }

    var merged_rewrites: std.ArrayList(Corpus.Rewrite) = .empty;
    var merged_extra_terms: std.ArrayList(Corpus.Term) = .empty;
    if (expansion_plans.len != 0) {
        const sch = kind_schema orelse return error.IncompleteCoverage;
        const rem_m_work = env.work_units -| work_used.*;
        if (rem_m_work == 0) return error.QueryTooComplex;
        var mscope = execution.Scope{ .cancelled = env.cancelled, .max_work = rem_m_work, .local_only = true };
        mscope.enterWithParent(null);
        defer mscope.leave();
        for (expansion_plans, 0..) |ep, epi| {
            const m = try expansion.merge(aa, sch, ep, exp_matrix[epi]);
            try merged_rewrites.appendSlice(aa, m.rewrites);
            try merged_extra_terms.appendSlice(aa, m.terms);
        }
        corpus_mod.sortAndDedupCorpusRewrites(&merged_rewrites);
        work_used.* += mscope.work.load(.monotonic);
    }

    var full_tqs = try std.ArrayList(TermQuery).initCapacity(aa, term_queries.len + merged_extra_terms.items.len);
    var full_tss = try std.ArrayList(TermStat).initCapacity(aa, term_stats.len + merged_extra_terms.items.len);
    full_tqs.appendSliceAssumeCapacity(term_queries);
    full_tss.appendSliceAssumeCapacity(term_stats);
    if (merged_extra_terms.items.len != 0) {
        const sch = kind_schema.?;
        for (merged_extra_terms.items) |et| {
            const fname = try aa.dupe(u8, sch.native.borrow().field(et.field).name);
            full_tqs.appendAssumeCapacity(.{ .field = fname, .term = et.text });
            full_tss.appendAssumeCapacity(.{ .df = et.df, .ttf = et.ttf });
        }
    }

    const branch_vec_stats = try aa.alloc(?SparseVectorStats, vector_specs.len);
    for (branch_vec_stats, 0..) |*bvs, bi| {
        bvs.* = if (branch_sparse_active[bi])
            .{ .documents = branch_sparse_docs[bi], .dimensions = branch_sparse_dims[bi] }
        else
            null;
    }

    return .{
        .arena = arena,
        .total_docs = total_docs,
        .field_stats = field_stats_list.items,
        .term_stats = term_stats,
        .rewrites = merged_rewrites.items,
        .extra_terms = merged_extra_terms.items,
        .full_term_queries = full_tqs.items,
        .full_term_stats = full_tss.items,
        .branch_vector_stats = branch_vec_stats,
    };
}
