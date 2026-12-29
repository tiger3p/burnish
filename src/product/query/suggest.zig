//! Product-layer FST suggester execution across native generation parts and
//! distributed 2-phase coordinator merging (global live doc_freq + global score).
const std = @import("std");
const A = std.mem.Allocator;
const raw = @import("../../protocol/search/values.zig");
const core_suggest = @import("wimble_kernel").query.suggest;
const execution = @import("wimble_kernel").runtime.execution;
const Generation = @import("../read/generation.zig").Generation;

fn recoverBoost(kind: raw.SuggestKind, score: f32, doc_freq: u64) f64 {
    if (kind != .fuzzy) return 1.0;
    if (doc_freq == 0 or !std.math.isFinite(score) or score <= 0) return 0.0;
    const denom = 1.0 + @log(@as(f64, @floatFromInt(doc_freq)));
    const b = @as(f64, score) / denom;
    if (!std.math.isFinite(b) or b <= 0) return 0.0;
    // Core fuzzy boost is strictly 1 / (1 + edit_distance) with edit_distance in {0, 1, 2}.
    // Snap back to the exact discrete ratio so f32 rounding cannot cause cross-shard tie drift.
    const dist = std.math.clamp(@round((1.0 / @min(1.0, b)) - 1.0), 0.0, 2.0);
    return 1.0 / (1.0 + dist);
}

fn lowerKind(kind: raw.SuggestKind) core_suggest.Kind {
    return switch (kind) {
        .prefix => .prefix,
        .fuzzy => .fuzzy,
        .fuzzy_prefix => .fuzzy_prefix,
    };
}

const MergedEntry = struct {
    doc_freq: u64,
    boost: f64,
};

fn finalizeEntries(
    a: A,
    scratch: A,
    name: []const u8,
    limit: u32,
    map: *const std.StringHashMapUnmanaged(MergedEntry),
) !raw.SuggestResult {
    const owned_name = try a.dupe(u8, name);
    const total = map.count();
    if (total == 0) {
        return .{ .name = owned_name, .options = &.{} };
    }
    const all = try scratch.alloc(core_suggest.Option, total);
    var idx: usize = 0;
    var it = map.iterator();
    while (it.next()) |kv| : (idx += 1) {
        const entry = kv.value_ptr.*;
        all[idx] = .{
            .text = kv.key_ptr.*,
            .score = core_suggest.computeScore(@floatCast(entry.boost), entry.doc_freq),
            .doc_freq = entry.doc_freq,
        };
    }
    std.mem.sort(core_suggest.Option, all, {}, struct {
        fn less(_: void, lhs: core_suggest.Option, rhs: core_suggest.Option) bool {
            return core_suggest.betterOption(lhs, rhs);
        }
    }.less);

    const keep = @min(all.len, @as(usize, limit));
    const options = try a.alloc(raw.Suggestion, keep);
    for (all[0..keep], options) |opt, *dst| {
        dst.* = .{
            .text = try a.dupe(u8, opt.text),
            .score = opt.score,
            .doc_freq = opt.doc_freq,
        };
    }
    return .{ .name = owned_name, .options = options };
}

/// Evaluate all `reqs` against every native part of `generation`, combining exact
/// live document frequencies across parts. All returned bytes are allocated in `a`.
pub fn collectForGeneration(
    a: A,
    scratch_base: A,
    generation: *const Generation,
    reqs: []const raw.Suggest,
) ![]const raw.SuggestResult {
    if (reqs.len == 0) return &.{};
    const schema = generation.schema();
    const native_schema = schema.native.borrow();

    var scratch_state = std.heap.ArenaAllocator.init(scratch_base);
    defer scratch_state.deinit();

    const out = try a.alloc(raw.SuggestResult, reqs.len);
    for (reqs, out) |req, *dst| {
        _ = scratch_state.reset(.retain_capacity);
        const sa = scratch_state.allocator();
        try execution.charge(1);

        const fid = native_schema.fieldByName(req.field) orelse {
            dst.* = .{ .name = try a.dupe(u8, req.name), .options = &.{} };
            continue;
        };
        if (fid >= schema.user_fields) return error.UnknownField;
        const def = native_schema.field(fid);
        if (!def.indexed or (def.type != .text and def.type != .string)) return error.InvalidQuery;

        var map: std.StringHashMapUnmanaged(MergedEntry) = .empty;
        const part_size: u32 = @min(raw.max_suggest_size, @max(req.size * 4, 32));

        var parts = generation.native().iterator();
        while (parts.next()) |part| {
            var part_res = try core_suggest.suggest(part.snapshot.reader(), .{
                .field = fid,
                .text = req.text,
                .kind = lowerKind(req.kind),
                .size = part_size,
                .max_edits = req.max_edits,
                .prefix_length = req.prefix_length,
                .transpositions = req.transpositions,
            }, sa, scratch_base);
            defer part_res.deinit();

            for (part_res.options) |opt| {
                if (opt.doc_freq == 0) continue;
                try execution.charge(1 + opt.text.len);
                const boost = recoverBoost(req.kind, opt.score, opt.doc_freq);
                if (map.getPtr(opt.text)) |existing| {
                    existing.doc_freq = std.math.add(u64, existing.doc_freq, opt.doc_freq) catch return error.CorruptFile;
                    existing.boost = @max(existing.boost, boost);
                } else {
                    const key_copy = try sa.dupe(u8, opt.text);
                    try map.put(sa, key_copy, .{ .doc_freq = opt.doc_freq, .boost = boost });
                }
            }
        }
        dst.* = try finalizeEntries(a, sa, req.name, req.size, &map);
    }
    return out;
}

/// Merge shard/kind suggestion partials into a single global top-`req.size` list
/// with exact summed `doc_freq` and recomputed global score.
pub fn merge(
    a: A,
    scratch_base: A,
    reqs: []const raw.Suggest,
    partials: []const []const raw.SuggestResult,
) ![]const raw.SuggestResult {
    if (reqs.len == 0) return &.{};
    var scratch_state = std.heap.ArenaAllocator.init(scratch_base);
    defer scratch_state.deinit();

    const out = try a.alloc(raw.SuggestResult, reqs.len);
    for (reqs, out, 0..) |req, *dst, idx| {
        _ = scratch_state.reset(.retain_capacity);
        const sa = scratch_state.allocator();
        try execution.charge(1);

        var map: std.StringHashMapUnmanaged(MergedEntry) = .empty;
        for (partials) |list| {
            if (list.len == 0) continue;
            if (list.len != reqs.len) return error.InvalidReadResult;
            const part = list[idx];
            if (!std.mem.eql(u8, part.name, req.name)) return error.InvalidReadResult;
            for (part.options) |opt| {
                if (opt.doc_freq == 0 or !std.math.isFinite(opt.score)) continue;
                try execution.charge(1 + opt.text.len);
                const boost = recoverBoost(req.kind, opt.score, opt.doc_freq);
                if (map.getPtr(opt.text)) |existing| {
                    existing.doc_freq = std.math.add(u64, existing.doc_freq, opt.doc_freq) catch return error.NumericOverflow;
                    existing.boost = @max(existing.boost, boost);
                } else {
                    const key_copy = try sa.dupe(u8, opt.text);
                    try map.put(sa, key_copy, .{ .doc_freq = opt.doc_freq, .boost = boost });
                }
            }
        }
        dst.* = try finalizeEntries(a, sa, req.name, req.size, &map);
    }
    return out;
}

pub fn empty(a: A, reqs: []const raw.Suggest) ![]const raw.SuggestResult {
    if (reqs.len == 0) return &.{};
    const out = try a.alloc(raw.SuggestResult, reqs.len);
    for (reqs, out) |req, *dst| {
        dst.* = .{ .name = try a.dupe(u8, req.name), .options = &.{} };
    }
    return out;
}
