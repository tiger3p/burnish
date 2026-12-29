//! Native fragment kernel over one pinned logical generation. Product code
//! collects corpus evidence; Core owns matching, scoring, ties and collection.
const std = @import("std");
const A = std.mem.Allocator;
const Generation = @import("../read/generation.zig").Generation;
const Corpus = @import("wimble_kernel").query.corpus;
const Frame = @import("wimble_kernel").query.frame.api;
const membership_core = @import("wimble_kernel").query.membership;
const IndexReader = @import("wimble_kernel").index.read.reader.IndexReader;
const execution = @import("wimble_kernel").runtime.execution;
const membership_mod = @import("membership.zig");
const key_dict = @import("../read/key_dict.zig");
const sip_mod = @import("sip_filter.zig");
pub const Query = @import("../../protocol/search/query.zig").Query;
pub const values = @import("../../protocol/search/values.zig");
pub const Costs = struct {
    readers: u64 = 0,
    segments: u64 = 0,
    matches: u64 = 0,
    collected_rows: u64 = 0,
};
pub const PartVisitor = struct {
    ctx: *anyopaque,
    beginPart: *const fn (*anyopaque, *const @import("../native/part.zig").Part) anyerror!Frame.model.DocVisitor,
    endPart: *const fn (*anyopaque, *const @import("../native/part.zig").Part) anyerror!void,
    abortPart: *const fn (*anyopaque) void,
};
pub const Request = struct {
    costs: ?*Costs = null,
    similarities: []const @import("similarity.zig").Entry = &.{},
    vector: ?@import("vector.zig").Query = null,
    vector_stats: ?@import("vector.zig").Statistics = null,
    workspace_bytes: usize = 0,
    query: Query,
    analytics: values.Plan = .{},
    /// Optional relation-join allowlist of entity keys (`kind`-scoped).
    /// Pushed directly into Core as a zero-score `PreparedMembership` mask
    /// (or exact canonical key-cursor sweep for unrestricted `match_all`),
    /// guaranteeing bounded Top-K collection and exact joined counts/aggregates!
    allowed_keys: ?*const std.StringHashMapUnmanaged(void) = null,
    /// Optional Sideways Information Passing (`SipFilter`) pushed down to prune
    /// non-matching keys on the owning shard before collection / wire serialization.
    sip_filter: ?*const sip_mod.SipFilter = null,
    /// Optional embedded membership sets bound to `.membership_slot` leaves inside
    /// `query` (`OR(local, relation)` / `NOT relation`, `DESIGN-QUERY-DSL §4`).
    membership_sets: []const ?*const std.StringHashMapUnmanaged(void) = &.{},
    /// Optional `relations.slots` column values aligned to sorted entity keys.
    slot_table: ?@import("slot_columns.zig").Table = null,
    /// Optional HLC physical-millisecond evaluation deadline (`hlc.physicalMs(read_ts)`)
    /// for excluding TTL-expired entities (`ZS-297`, 0% overhead when `< gen.minExpiresAtMs()`).
    eval_ms: ?u64 = null,
    /// Optional keyset cursor boundary (`PreparedAfterKey`) for bounded multi-page sweeps.
    after: ?values.Boundary = null,
    /// Optional minimum final score cutoff for Top-K hit inclusion (`DESIGN-QUERY-DSL §2.1`).
    min_score: ?f32 = null,
    /// When false and query/analytics allow pure score-desc Top-K collection
    /// (no aggregates, collapse, cursor, vector, scripts, or non-score sort),
    /// enables Core Block-Max WAND early termination and returns a valid lower bound.
    exact_count: bool = true,
    /// Optional single-pass per-part document visitor hook (used to fuse non-composite
    /// `agg_tree` partial collection directly into `Frame.collect`).
    part_visitor: ?PartVisitor = null,
    limit: usize,
    work_units: usize,
};

pub const Hit = @import("collector.zig").Hit;
pub const Result = @import("collector.zig").Result;
pub const Collector = @import("collector.zig").Collector;
/// Corpus evidence covers the whole selected corpus before filters, and its
/// field ordinals are this generation's schema. Missing coverage is an error
/// in the caller; it must not supply local statistics as a global substitute.
pub fn execute(a: A, generation: *const Generation, request: Request, corpus_input: Corpus.Input, cancelled: ?*const std.atomic.Value(bool)) !Result {
    if (request.work_units == 0) return error.InvalidQueryBudget;
    if (request.min_score) |ms| if (!std.math.isFinite(ms)) return error.InvalidQuery;
    // This synchronous kernel owns both work counters. Core promotes them if
    // a provider publishes the active scope to joined workers.
    var scope = execution.Scope{ .cancelled = cancelled, .max_work = request.work_units, .local_only = true };
    scope.enterWithParent(null);
    defer scope.leave();
    const schema = generation.schema();
    var plan_memory = std.heap.ArenaAllocator.init(a);
    defer plan_memory.deinit();
    const has_embedded_memberships = request.membership_sets.len != 0;
    const lowered_logical = try @import("analyzed.zig").lowerQuery(plan_memory.allocator(), schema, request.query);
    const query: ?@import("wimble_kernel").query.model.Query = if (!has_embedded_memberships)
        try @import("predicate.zig").lowerWith(plan_memory.allocator(), schema, lowered_logical, request.similarities)
    else
        null;
    const corpus = try Corpus.PreparedCorpus.create(a, schema.native, corpus_input);
    defer corpus.destroy();
    const analytics = try @import("value_plan.zig").prepare(plan_memory.allocator(), schema, request.analytics);
    const shard_doc_cap: usize = std.math.cast(usize, generation.statistics().documents) orelse request.limit;
    const eff_limit: usize = if (request.analytics.collapse == null) @min(request.limit, shard_doc_cap) else request.limit;
    var collector = Collector.initWith(a, eff_limit, request.analytics);
    defer collector.deinit();
    var vector_prepared: ?@import("vector.zig").Prepared = if (request.vector) |v| try @import("vector.zig").Prepared.create(a, schema, v, request.vector_stats, corpus_input.binding, request.workspace_bytes, request.work_units, cancelled) else null;
    defer if (vector_prepared) |*v| v.deinit();
    if (vector_prepared != null and vector_prepared.?.fid == null) {
        var res = try collector.finish();
        errdefer res.deinit();
        if (request.analytics.suggests.len != 0) {
            res.suggestions = try @import("suggest.zig").collectForGeneration(res.storage.allocator(), a, generation, request.analytics.suggests);
        }
        return res;
    }
    var ttl_expired: ?std.StringHashMapUnmanaged(void) = if (request.eval_ms) |ems|
        try generation.collectExpiredKeysAt(a, ems)
    else
        null;
    defer if (ttl_expired) |*m| m.deinit(a);
    const ex_ptr: ?*const std.StringHashMapUnmanaged(void) = if (ttl_expired) |*m| m else null;
    const has_filter_mask = (request.allowed_keys != null or ex_ptr != null or request.sip_filter != null);

    const eff_exact_count = request.exact_count or
        request.limit == 0 or
        request.part_visitor != null or
        vector_prepared != null or
        request.after != null or
        analytics.aggregates.len != 0 or
        analytics.collapse != null or
        analytics.score != null or
        analytics.expressions.len != 0 or
        analytics.predicates.len != 0 or
        (analytics.order.len != 0 and (analytics.order[0].key != .score or !analytics.order[0].desc));

    if (request.allowed_keys) |allowed| {
        if (allowed.count() == 0) {
            var res = try collector.finish();
            errdefer res.deinit();
            if (request.analytics.suggests.len != 0) {
                res.suggestions = try @import("suggest.zig").collectForGeneration(res.storage.allocator(), a, generation, request.analytics.suggests);
            }
            return res;
        }
    }
    if (request.allowed_keys != null or request.sip_filter != null) {
        // Fast path for unrestricted `match_all` + relation-join allowlist or SIP filter
        // with no custom scoring, sort order, predicates, aggregates, projections, after cursor, or vector:
        if (!has_embedded_memberships and request.part_visitor == null and vector_prepared == null and request.after == null and query != null and query.?.root == .match_all and request.analytics.empty()) {
            var all_native_cursor = true;
            var check_parts = generation.native().iterator();
            while (check_parts.next()) |part| {
                if (part.key_order.nativeKeyCursor() == null) {
                    all_native_cursor = false;
                    break;
                }
            }
            if (all_native_cursor) {
                var transient = std.heap.ArenaAllocator.init(a);
                defer transient.deinit();
                var parts = generation.native().iterator();
                while (parts.next()) |part| {
                    defer _ = transient.reset(.retain_capacity);
                    const scratch = transient.allocator();
                    try execution.charge(1);
                    const reader = part.snapshot.reader();
                    if (request.costs) |costs| {
                        costs.readers +|= 1;
                        costs.segments +|= reader.segments.len;
                    }
                    var part_docs: usize = 0;
                    for (reader.segments) |*segment| part_docs += segment.meta.num_docs;
                    if (request.allowed_keys != null and request.sip_filter == null and part.key_order.isNative() and request.allowed_keys.?.count() * 8 < part_docs) {
                        const al = request.allowed_keys.?;
                        var part_count: u64 = 0;
                        var pending_charge: usize = 0;
                        const want_hits = request.limit != 0 and (request.min_score == null or 1.0 >= request.min_score.?);
                        var kit = al.keyIterator();
                        while (kit.next()) |kptr| {
                            pending_charge += 1;
                            if (pending_charge >= 256) {
                                try execution.charge(pending_charge);
                                pending_charge = 0;
                            }
                            const k = kptr.*;
                            if (ex_ptr) |ex| if (ex.contains(k)) continue;
                            const addr = part.key_order.findNativeKey(k) orelse continue;
                            if (addr.segment >= reader.segments.len) continue;
                            if (reader.segments[addr.segment].isDeleted(addr.doc)) continue;
                            part_count += 1;
                            if (want_hits) try collector.add(schema.kind, k, 1.0);
                        }
                        if (pending_charge != 0) try execution.charge(pending_charge);
                        collector.count = try std.math.add(u64, collector.count, part_count);
                        if (request.costs) |costs| costs.matches +|= part_count;
                        continue;
                    }
                    const seg_keys = try scratch.alloc(Frame.PreparedTieOrder.SegmentKeys, reader.segments.len);
                    var part_count: u64 = 0;
                    if (eff_exact_count) {
                        var pending_charge: usize = 0;
                        for (reader.segments, seg_keys, 0..) |*segment, *sk_out, seg_idx| {
                            const sk = part.key_order.segmentKeys(@intCast(seg_idx));
                            sk_out.* = sk;
                            for (sk.entries) |entry| {
                                pending_charge += 1;
                                if (pending_charge >= 256) {
                                    try execution.charge(pending_charge);
                                    pending_charge = 0;
                                }
                                if (segment.isDeleted(entry.address.doc)) continue;
                                if (request.allowed_keys) |al| if (!al.contains(entry.key)) continue;
                                if (ex_ptr) |ex| if (ex.contains(entry.key)) continue;
                                if (request.sip_filter) |sf| if (!sf.contains(key_dict.stableKeyId(schema.kind, entry.key))) continue;
                                part_count += 1;
                            }
                        }
                        if (pending_charge != 0) try execution.charge(pending_charge);
                        collector.count = try std.math.add(u64, collector.count, part_count);
                        if (request.costs) |costs| costs.matches +|= part_count;
                    } else {
                        for (reader.segments, seg_keys, 0..) |_, *sk_out, seg_idx| {
                            sk_out.* = part.key_order.segmentKeys(@intCast(seg_idx));
                        }
                        collector.count_exact = false;
                    }

                    if (request.limit != 0 and (!eff_exact_count or part_count != 0) and (request.min_score == null or 1.0 >= request.min_score.?)) {
                        const part_target: usize = if (eff_exact_count)
                            @min(request.limit, std.math.cast(usize, part_count) orelse request.limit)
                        else
                            request.limit;
                        var taken: usize = 0;
                        var cur = part.key_order.nativeKeyCursor().?;
                        var cur_charge: usize = 0;
                        while (cur.next()) |addr| {
                            cur_charge += 1;
                            if (cur_charge >= 256) {
                                try execution.charge(cur_charge);
                                cur_charge = 0;
                            }
                            if (reader.segments[addr.segment].isDeleted(addr.doc)) continue;
                            const key = try seg_keys[addr.segment].key(addr.doc);
                            if (request.allowed_keys) |al| if (!al.contains(key)) continue;
                            if (ex_ptr) |ex| if (ex.contains(key)) continue;
                            if (request.sip_filter) |sf| if (!sf.contains(key_dict.stableKeyId(schema.kind, key))) continue;
                            try collector.add(schema.kind, key, 1.0);
                            taken += 1;
                            if (taken >= part_target) break;
                        }
                        if (cur_charge != 0) try execution.charge(cur_charge);
                        if (!eff_exact_count) {
                            collector.count = try std.math.add(u64, collector.count, taken);
                            if (request.costs) |costs| costs.matches +|= taken;
                        }
                    }
                }
                if (request.costs) |costs| costs.collected_rows +|= collector.queue.count();
                return collector.finish();
            }
        }
    }
    var sought: []const IndexReader.ExactTermSeek = &.{};
    if (!has_embedded_memberships and vector_prepared == null and !has_filter_mask and query != null and query.?.root == .term) {
        const term = query.?.root.term;
        if (term.field) |field| {
            var parts = generation.native().iterator();
            var count: usize = 0;
            while (parts.next()) |part| {
                try part.snapshot.reader().prefetchTerm(field, term.term);
                count += 1;
            }
            const seeks = try plan_memory.allocator().alloc(IndexReader.ExactTermSeek, count);
            parts = generation.native().iterator();
            for (seeks) |*seek| seek.* = try parts.next().?.snapshot.reader().seekTerm(&plan_memory, field, term.term);
            sought = seeks;
        }
    }
    var visited_matches: u64 = 0;
    var local_constant_terms: usize = 0;
    const found = ranked: {
        var ranking = Frame.RankedCollector.init(a, .{
            .limit = eff_limit,
            .exact_count = eff_exact_count,
            .aggregates = analytics.aggregates,
            .projection = analytics.projection,
            .collapse = analytics.collapse,
            .min_score = request.min_score,
        });
        defer ranking.deinit();
        const Receiver = struct {
            collector: *Collector,
            allocator: A,
            pub fn accept(self: *@This(), partial: Frame.Partial) !void {
                var scratch = std.heap.ArenaAllocator.init(self.allocator);
                defer scratch.deinit();
                try self.collector.addCoreAggregates(try partial.aggregates(&scratch));
            }
        };
        var receiver = Receiver{ .collector = &collector, .allocator = a };
        var child = execution.Scope{ .cancelled = cancelled, .max_work = request.work_units, .local_only = true };
        // Input-bound preparation ends at append; heap rows are copied into
        // ranking ownership before the workspace is reused for the next part.
        var transient = std.heap.ArenaAllocator.init(a);
        defer transient.deinit();
        var parts = generation.native().iterator();
        while (parts.next()) |part| {
            defer _ = transient.reset(.retain_capacity);
            const scratch = transient.allocator();
            try execution.charge(1);
            const reader = part.snapshot.reader();
            if (request.costs) |costs| {
                costs.readers +|= 1;
                costs.segments +|= reader.segments.len;
            }
            const join_mask: ?*membership_core.PreparedMembership = if (has_filter_mask) blk_jm: {
                const built = try membership_mod.buildKeyFiltered(a, scratch, reader, part.key_order, schema.kind, request.allowed_keys, ex_ptr, request.sip_filter);
                if (built.count == 0) {
                    built.mask.release();
                    if (sought.len != 0) sought = sought[1..];
                    continue;
                }
                break :blk_jm built.mask;
            } else null;
            defer if (join_mask) |jm| jm.release();

            const slot_masks = try membership_mod.buildSlotMasks(a, scratch, reader, part.key_order, schema.kind, request.membership_sets, ex_ptr);
            defer slot_masks.release();

            const part_query = if (has_embedded_memberships)
                try @import("predicate.zig").lowerWithMemberships(scratch, schema, lowered_logical, request.similarities, slot_masks.view)
            else
                query.?;

            var prepared = if (sought.len != 0) prepared: {
                const seek = sought[0];
                sought = sought[1..];
                std.debug.assert(seek.reader == reader);
                break :prepared try seek.prepare(scratch, part_query.similarity, .{ .corpus = corpus });
            } else try reader.prepareWith(scratch, part_query, .{
                .corpus = corpus,
                .membership = join_mask,
                .allow_embedded_membership = has_embedded_memberships,
                .demand = if (request.vector != null) .membership else .collection,
            });
            defer prepared.deinit();
            local_constant_terms +|= prepared.localConstantTerms();
            const vector = if (vector_prepared) |*v| try v.forReader(reader) else null;
            defer if (vector) |v| v.release();
            const part_cols = if (request.slot_table) |st|
                try @import("slot_columns.zig").buildPartColumns(a, scratch, reader, part.key_order, request.allowed_keys, ex_ptr, st)
            else
                null;
            defer if (part_cols) |pc| pc.release();
            const use_vector_filter = vector != null and (part_query.root != .match_all or has_filter_mask or has_embedded_memberships);
            const frame = try Frame.ExecutionFrame.prepare(scratch, reader, .{
                .source = if (vector) |v| .{ .vector = v } else .{ .query = &prepared },
                .filter = if (use_vector_filter) &prepared else null,
                .membership = if (use_vector_filter) null else join_mask,
                .columns = part_cols,
                .score_context = corpus_input.binding,
                .tie = part.key_order,
                .score = analytics.score,
                .order = analytics.order,
                .expressions = analytics.expressions,
                .predicates = analytics.predicates,
            });
            defer frame.release();
            const after_boundary = if (request.after) |b| blk_ab: {
                const bridge = @import("value_plan.zig");
                const tuple = try scratch.alloc(?Frame.model.Scalar, b.values.len);
                for (b.values, tuple) |v, *out| out.* = if (v) |value| bridge.scalar(value) else null;
                break :blk_ab try Frame.PreparedAfterKey.prepare(a, frame, tuple, b.kind, b.key);
            } else null;
            defer if (after_boundary) |ab| ab.deinit();
            child.work.store(0, .monotonic);
            var active_pv = false;
            if (request.part_visitor) |pv| {
                ranking.setDocVisitor(try pv.beginPart(pv.ctx, part));
                active_pv = true;
            }
            errdefer if (active_pv) {
                ranking.setDocVisitor(null);
                request.part_visitor.?.abortPart(request.part_visitor.?.ctx);
            };
            const matched = try ranking.append(reader, frame, after_boundary, scratch, &child, &receiver);
            if (active_pv) {
                active_pv = false;
                ranking.setDocVisitor(null);
                try request.part_visitor.?.endPart(request.part_visitor.?.ctx, part);
            }
            visited_matches = try std.math.add(u64, visited_matches, matched);
            if (request.costs) |costs| costs.matches +|= matched;
        }
        break :ranked try ranking.finishInto(plan_memory.allocator(), &child);
    };
    if (request.costs) |costs| costs.collected_rows +|= found.entries.len;
    try collector.addRanked(found);
    if (!eff_exact_count) {
        collector.count_exact = false;
        collector.count = @max(collector.count, visited_matches);
    }
    var res = try collector.finish();
    errdefer res.deinit();
    res.local_constant_terms = local_constant_terms;
    if (request.analytics.suggests.len != 0) {
        res.suggestions = try @import("suggest.zig").collectForGeneration(res.storage.allocator(), a, generation, request.analytics.suggests);
    }
    return res;
}
