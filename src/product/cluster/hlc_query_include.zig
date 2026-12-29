//! Same-HLC 1-RTT Post-Top-K Relational Join Hydration (`include`) (`DESIGN-QUERY-DSL §2.5, §5`).
//!
//! Single Responsibility:
//! - Given finalized Top-K `SearchHit`s and recursive `search_include.Spec` trees,
//!   resolves outgoing/incoming edges via `op=7` (`lookup.executePageWith`) and
//!   hydrates deduplicated target entity `_source` JSON in 1 parallel RTT per hop
//!   via `op=9` (`inspect_source.hydrateShardHits` with `tolerate_missing_and_ttl = true`)
//!   strictly at the exact pinned HLC `read_ts`.
//! - Local shard `BodyStore` reads ALWAYS execute on the caller thread (never on
//!   `work_exec.progress`) to avoid `BodyGate` starvation/deadlock.
//! - Returns a normalized `search_include.Table` (`entities[kind, key]` + per-hit `AliasLinks`).
const std = @import("std");
const A = std.mem.Allocator;
const hlc = @import("../journal/hlc.zig");
const ids = @import("../source/identity.zig");
const execution = @import("wimble_kernel").runtime.execution;
const Generation = @import("../read/generation.zig").Generation;
const logical = @import("../../protocol/search/query.zig");
const rels = @import("../../protocol/search/relations.zig");
const search_inspect = @import("../../protocol/search/inspect.zig");
const search_include = @import("../../protocol/search/include.zig");
const search_values = @import("../../protocol/search/values.zig");
const lookup = @import("../query/lookup.zig");
const inspect_source = @import("../query/inspect_source.zig");
const qt = @import("hlc_query_types.zig");
const rel_exec = @import("hlc_query_relations.zig");

const ExecutionEnv = qt.ExecutionEnv;
const SearchHit = qt.SearchHit;
const KeySet = qt.KeySet;
const StageFilterFn = rel_exec.StageFilterFn;

const EntityKeyCtx = struct {
    pub fn hash(_: @This(), k: search_include.EntityRef) u64 {
        var h = std.hash.Wyhash.init(0x517cc1b727220a95);
        h.update(k.kind);
        h.update(&[_]u8{0});
        h.update(k.key);
        return h.final();
    }
    pub fn eql(_: @This(), x: search_include.EntityRef, y: search_include.EntityRef) bool {
        return std.mem.eql(u8, x.kind, y.kind) and std.mem.eql(u8, x.key, y.key);
    }
};

fn lessEntityRef(_: void, x: search_include.EntityRef, y: search_include.EntityRef) bool {
    const ko = std.mem.order(u8, x.kind, y.kind);
    if (ko != .eq) return ko == .lt;
    return std.mem.lessThan(u8, x.key, y.key);
}

const HydratedEntry = struct {
    source_json: ?[]const u8 = null,
    present: bool = false,
    hydrated: bool = false,
    source_filter: search_inspect.SourceFilter = .{ .enabled = false },
    links: std.ArrayList(search_include.AliasLinks) = .empty,
};

fn sliceContainsStr(list: []const []const u8, needle: []const u8) bool {
    for (list) |item| if (std.mem.eql(u8, item, needle)) return true;
    return false;
}

/// Returns true iff `have` already satisfies every field (and reference metadata) requested by `want`.
fn sourceFilterCovers(have: search_inspect.SourceFilter, want: search_inspect.SourceFilter) bool {
    if (!want.enabled) return true;
    if (!have.enabled) return false;
    if (want.include_references and !have.include_references) return false;
    if (have.includes.len == 0 and have.excludes.len == 0) return true;
    if (want.includes.len == 0 and want.excludes.len == 0) return false;
    if (have.includes.len != 0 and want.includes.len != 0 and have.excludes.len == 0 and want.excludes.len == 0) {
        for (want.includes) |w| if (!sliceContainsStr(have.includes, w)) return false;
        return true;
    }
    if (have.includes.len == 0 and want.includes.len == 0) {
        for (have.excludes) |hx| if (!sliceContainsStr(want.excludes, hx)) return false;
        return true;
    }
    return sourceFilterEql(have, want);
}

/// Returns the smallest canonical superset `SourceFilter` covering both `have` and `want`.
fn mergeSourceFilters(oa: A, have: search_inspect.SourceFilter, want: search_inspect.SourceFilter) !search_inspect.SourceFilter {
    if (!have.enabled) return want;
    if (!want.enabled) return have;
    const inc_refs = have.include_references or want.include_references;
    if ((have.includes.len == 0 and have.excludes.len == 0) or (want.includes.len == 0 and want.excludes.len == 0)) {
        return .{ .enabled = true, .include_references = inc_refs };
    }
    if (have.includes.len != 0 and want.includes.len != 0 and have.excludes.len == 0 and want.excludes.len == 0) {
        var merged: std.ArrayList([]const u8) = .empty;
        for (have.includes) |h| try merged.append(oa, h);
        for (want.includes) |w| if (!sliceContainsStr(merged.items, w)) try merged.append(oa, w);
        if (merged.items.len > search_inspect.max_source_fields) {
            return .{ .enabled = true, .include_references = inc_refs };
        }
        return .{ .enabled = true, .includes = merged.items, .include_references = inc_refs };
    }
    if (have.includes.len == 0 and want.includes.len == 0) {
        var inter: std.ArrayList([]const u8) = .empty;
        for (have.excludes) |hx| if (sliceContainsStr(want.excludes, hx)) try inter.append(oa, hx);
        return .{ .enabled = true, .excludes = inter.items, .include_references = inc_refs };
    }
    return .{ .enabled = true, .include_references = inc_refs };
}

fn sourceFilterEql(x: search_inspect.SourceFilter, y: search_inspect.SourceFilter) bool {
    if (x.enabled != y.enabled or x.include_references != y.include_references) return false;
    if (x.includes.len != y.includes.len or x.excludes.len != y.excludes.len) return false;
    for (x.includes, y.includes) |xi, yi| if (!std.mem.eql(u8, xi, yi)) return false;
    for (x.excludes, y.excludes) |xe, ye| if (!std.mem.eql(u8, xe, ye)) return false;
    return true;
}

fn kindPermitted(kind: []const u8, permitted_kinds: ?[]const []const u8) bool {
    const perms = permitted_kinds orelse return true;
    for (perms) |pk| if (std.mem.eql(u8, pk, kind)) return true;
    return false;
}

/// Append or merge `alias_link` into `dest` so repeated/cyclic/diamond visits to the same
/// entity never emit duplicate `alias` entries (enforced by `include.validateAliasLinks`).
fn upsertAliasLinks(
    a: A,
    oa: A,
    dest: *std.ArrayList(search_include.AliasLinks),
    alias: []const u8,
    refs: []const search_include.EntityRef,
    limit: usize,
) !void {
    for (dest.items) |*existing| {
        if (std.mem.eql(u8, existing.alias, alias)) {
            if (refs.len == 0) return;
            var merged: std.ArrayList(search_include.EntityRef) = .empty;
            defer merged.deinit(a);
            try merged.appendSlice(a, existing.refs);
            try merged.appendSlice(a, refs);
            std.mem.sort(search_include.EntityRef, merged.items, {}, lessEntityRef);
            var w: usize = 0;
            for (merged.items) |r| {
                if (w != 0 and EntityKeyCtx.eql(.{}, merged.items[w - 1], r)) continue;
                merged.items[w] = r;
                w += 1;
                if (w >= limit) break;
            }
            existing.refs = try oa.dupe(search_include.EntityRef, merged.items[0..w]);
            return;
        }
    }
    try dest.append(a, .{
        .alias = try oa.dupe(u8, alias),
        .refs = try oa.dupe(search_include.EntityRef, refs),
    });
}

fn checkBudgetAndCancel(env: ExecutionEnv, work_used: *usize, units: usize) !void {
    if (env.cancelled) |c| if (c.load(.acquire)) return error.SearchCancelled;
    work_used.* = work_used.* +| units;
    if (work_used.* > env.work_units) return error.QueryTooComplex;
}

pub const IncludeOutput = struct {
    arena: *std.heap.ArenaAllocator,
    table: search_include.Table,
};

/// Collect every explicit target `kind` mentioned anywhere in `specs` for snapshot
/// coverage (`all_kinds`), RBAC verification, and `PageStore` pinning.
/// Returns `true` if ANY spec omits `targets` (polymorphic — caller should pin all permitted kinds).
pub fn collectIncludeTargetKinds(
    a: A,
    specs: []const search_include.Spec,
    seen: *std.StringHashMapUnmanaged(void),
    out: *std.ArrayList([]const u8),
) !bool {
    var any_polymorphic = false;
    for (specs) |spec| {
        if (spec.targets.len == 0) {
            any_polymorphic = true;
        } else {
            for (spec.targets) |tk| {
                if (!seen.contains(tk)) {
                    try seen.put(a, tk, {});
                    try out.append(a, tk);
                }
            }
        }
        if (spec.children.len != 0) {
            if (try collectIncludeTargetKinds(a, spec.children, seen, out)) {
                any_polymorphic = true;
            }
        }
    }
    return any_polymorphic;
}

/// Hydrate all `specs` over `root_hits` at exact HLC `read_ts`.
pub fn hydrateIncludesAt(
    a: A,
    env: ExecutionEnv,
    read_ts: hlc.Timestamp,
    root_hits: []const SearchHit,
    specs: []const search_include.Spec,
    stage_filter: StageFilterFn,
) !IncludeOutput {
    try search_include.validateSpecs(specs);
    const out_arena = try a.create(std.heap.ArenaAllocator);
    errdefer a.destroy(out_arena);
    out_arena.* = .init(a);
    errdefer out_arena.deinit();
    const oa = out_arena.allocator();

    if (root_hits.len == 0 or specs.len == 0) {
        return .{ .arena = out_arena, .table = .{} };
    }

    var entities_map: std.HashMapUnmanaged(search_include.EntityRef, HydratedEntry, EntityKeyCtx, 80) = .empty;
    defer {
        var vit = entities_map.valueIterator();
        while (vit.next()) |v| v.links.deinit(a);
        entities_map.deinit(a);
    }

    const root_sources = try oa.alloc(search_include.EntityRef, root_hits.len);
    for (root_hits, root_sources) |h, *dst| {
        dst.* = .{ .kind = try oa.dupe(u8, h.kind), .key = try oa.dupe(u8, h.key) };
    }

    const hit_links = try oa.alloc([]const search_include.AliasLinks, root_hits.len);
    const root_links_acc = try a.alloc(std.ArrayList(search_include.AliasLinks), root_hits.len);
    defer {
        for (root_links_acc) |*al| al.deinit(a);
        a.free(root_links_acc);
    }
    for (root_links_acc) |*al| al.* = .empty;

    var work_used: usize = 0;
    var live_count: usize = 0;
    try expandLevel(
        a,
        oa,
        env,
        read_ts,
        root_sources,
        root_links_acc,
        null,
        specs,
        &entities_map,
        &live_count,
        stage_filter,
        0,
        &work_used,
    );

    for (root_links_acc, hit_links) |al, *dst| {
        dst.* = try oa.dupe(search_include.AliasLinks, al.items);
    }

    // Emit deterministically sorted `(kind, key)` entity table.
    var present_refs: std.ArrayList(search_include.EntityRef) = .empty;
    defer present_refs.deinit(a);
    var eit = entities_map.iterator();
    while (eit.next()) |kv| {
        if (kv.value_ptr.present) try present_refs.append(a, kv.key_ptr.*);
    }
    std.mem.sort(search_include.EntityRef, present_refs.items, {}, lessEntityRef);

    const out_entities = try oa.alloc(search_include.Entity, present_refs.items.len);
    for (present_refs.items, out_entities) |ref, *dst| {
        const entry = entities_map.getPtr(ref).?;
        dst.* = .{
            .kind = ref.kind,
            .key = ref.key,
            .source_json = entry.source_json,
            .links = try oa.dupe(search_include.AliasLinks, entry.links.items),
        };
    }

    return .{
        .arena = out_arena,
        .table = .{
            .entities = out_entities,
            .hit_links = hit_links,
        },
    };
}

fn expandLevel(
    a: A,
    oa: A,
    env: ExecutionEnv,
    read_ts: hlc.Timestamp,
    sources: []const search_include.EntityRef,
    root_links_opt: ?[]std.ArrayList(search_include.AliasLinks),
    parent_entities_map: ?*std.HashMapUnmanaged(search_include.EntityRef, HydratedEntry, EntityKeyCtx, 80),
    specs: []const search_include.Spec,
    entities_map: *std.HashMapUnmanaged(search_include.EntityRef, HydratedEntry, EntityKeyCtx, 80),
    live_count: *usize,
    stage_filter: StageFilterFn,
    depth: usize,
    work_used: *usize,
) anyerror!void {
    if (sources.len == 0 or specs.len == 0 or depth >= search_include.max_depth) return;

    for (specs) |spec| {
        try checkBudgetAndCancel(env, work_used, 1 + sources.len);
        // 1. Lookup edges for all `sources` in 1 parallel RTT (`op=7` / local `lookup.execute`).
        const edges_per_source = try lookupEdgesForSources(a, oa, env, read_ts, sources, spec, work_used);
        defer {
            for (edges_per_source) |*el| el.deinit(a);
            a.free(edges_per_source);
        }

        // 2. Filter edges by RBAC (`env.permitted_kinds`) and explicit `spec.targets`,
        //    sort + deduplicate, and collect candidate targets per kind.
        //    Note: `spec.limit` is enforced AFTER `spec.where` AND liveness/TTL filtering in step 6
        //    so dangling/deleted/expired edges ahead of live targets never steal limit slots!
        var by_kind: std.StringHashMapUnmanaged(KeySet) = .empty;
        defer {
            var kit = by_kind.valueIterator();
            while (kit.next()) |ks| ks.deinit();
            by_kind.deinit(a);
        }
        for (edges_per_source) |*el| {
            var w: usize = 0;
            for (el.items) |ref| {
                if (!kindPermitted(ref.kind, env.permitted_kinds)) continue;
                if (spec.targets.len != 0) {
                    var allowed = false;
                    for (spec.targets) |tk| {
                        if (std.mem.eql(u8, tk, ref.kind)) {
                            allowed = true;
                            break;
                        }
                    }
                    if (!allowed) continue;
                }
                el.items[w] = ref;
                w += 1;
            }
            el.items.len = w;
            // Canonical sort + dedup.
            std.mem.sort(search_include.EntityRef, el.items, {}, lessEntityRef);
            w = 0;
            for (el.items) |ref| {
                if (w != 0 and EntityKeyCtx.eql(.{}, el.items[w - 1], ref)) continue;
                el.items[w] = ref;
                w += 1;
            }
            el.items.len = w;
            try checkBudgetAndCancel(env, work_used, el.items.len);
            for (el.items) |ref| {
                const gop = try by_kind.getOrPut(a, ref.kind);
                if (!gop.found_existing) gop.value_ptr.* = KeySet.init(a);
                try gop.value_ptr.ensureUnusedCapacity(1);
                try gop.value_ptr.putDupedAssumeCapacity(ref.key);
            }
        }

        // 3. Optional `spec.where` filter evaluated per target kind at exact `read_ts`.
        var where_passed: ?std.HashMapUnmanaged(search_include.EntityRef, void, EntityKeyCtx, 80) = null;
        defer if (where_passed) |*wp| wp.deinit(a);
        if (spec.where) |wp_plan| {
            var passed: std.HashMapUnmanaged(search_include.EntityRef, void, EntityKeyCtx, 80) = .empty;
            errdefer passed.deinit(a);
            var kit = by_kind.iterator();
            while (kit.next()) |kv| {
                try checkBudgetAndCancel(env, work_used, 1);
                const tk = kv.key_ptr.*;
                const cand_set = kv.value_ptr;
                if (cand_set.count() == 0) continue;
                var filter_env = env;
                filter_env.work_units = env.work_units -| work_used.*;
                if (filter_env.work_units == 0) return error.QueryTooComplex;
                var res = try stage_filter(a, filter_env, tk, read_ts, .{ .plan = wp_plan }, .{}, cand_set);
                defer res.deinit();
                try checkBudgetAndCancel(env, work_used, cand_set.count());
                for (res.hits) |h| {
                    try passed.put(a, .{ .kind = try oa.dupe(u8, tk), .key = try oa.dupe(u8, h.key) }, {});
                }
            }
            where_passed = passed;
            for (edges_per_source) |*el| {
                var w: usize = 0;
                for (el.items) |ref| {
                    if (where_passed.?.contains(ref)) {
                        el.items[w] = ref;
                        w += 1;
                        if (w >= spec.limit) break; // `stage_filter` already proved liveness & TTL!
                    }
                }
                el.items.len = w;
            }
        }

        // 4-5. Collect targets to hydrate:
        //      (a) Already-live entries needing a broader `SourceFilter` (never consume new live slots).
        //      (b) Unseen candidate refs hydrated in bounded waves against `live_count < max_total_entities`
        //          so dangling/deleted/expired refs ahead of live targets never starve live includes!
        const HydrateItemReq = struct {
            ref: search_include.EntityRef,
            sf: search_inspect.SourceFilter,
        };
        var refresh_existing: std.ArrayList(HydrateItemReq) = .empty;
        defer refresh_existing.deinit(a);
        var refresh_seen: std.HashMapUnmanaged(search_include.EntityRef, usize, EntityKeyCtx, 80) = .empty;
        defer refresh_seen.deinit(a);
        var unseen_candidates: std.ArrayList(search_include.EntityRef) = .empty;
        defer unseen_candidates.deinit(a);
        var unseen_seen: std.HashMapUnmanaged(search_include.EntityRef, void, EntityKeyCtx, 80) = .empty;
        defer unseen_seen.deinit(a);
        var next_frontier: std.ArrayList(search_include.EntityRef) = .empty;
        defer next_frontier.deinit(a);
        var next_seen: std.HashMapUnmanaged(search_include.EntityRef, void, EntityKeyCtx, 80) = .empty;
        defer next_seen.deinit(a);

        const eff_sf = spec.source orelse search_inspect.SourceFilter{ .enabled = true };
        for (edges_per_source) |el| {
            for (el.items) |ref| {
                if (entities_map.getPtr(ref)) |ent| {
                    if (ent.hydrated and !ent.present) continue;
                    if (!ent.hydrated or !sourceFilterCovers(ent.source_filter, eff_sf)) {
                        const merged_sf = try mergeSourceFilters(oa, ent.source_filter, eff_sf);
                        ent.source_filter = merged_sf;
                        if (refresh_seen.get(ref)) |qidx| {
                            refresh_existing.items[qidx].sf = merged_sf;
                        } else {
                            try refresh_seen.put(a, ref, refresh_existing.items.len);
                            try refresh_existing.append(a, .{ .ref = ref, .sf = merged_sf });
                        }
                    }
                } else if (!unseen_seen.contains(ref)) {
                    try unseen_seen.put(a, ref, {});
                    try unseen_candidates.append(a, ref);
                }
            }
        }

        if (refresh_existing.items.len != 0) {
            try checkBudgetAndCancel(env, work_used, refresh_existing.items.len);
            try hydrateBatchEntities(a, oa, env, read_ts, refresh_existing.items, entities_map, work_used);
        }

        var unseen_cursor: usize = 0;
        var wave_buf: std.ArrayList(HydrateItemReq) = .empty;
        defer wave_buf.deinit(a);
        while (unseen_cursor < unseen_candidates.items.len and live_count.* < search_include.max_total_entities) {
            const rem_slots = search_include.max_total_entities - live_count.*;
            const take = @min(rem_slots, unseen_candidates.items.len - unseen_cursor);
            wave_buf.clearRetainingCapacity();
            try wave_buf.ensureTotalCapacity(a, take);
            for (unseen_candidates.items[unseen_cursor..][0..take]) |ref| {
                try entities_map.put(a, ref, .{ .source_filter = eff_sf });
                wave_buf.appendAssumeCapacity(.{ .ref = ref, .sf = eff_sf });
            }
            unseen_cursor += take;
            try checkBudgetAndCancel(env, work_used, wave_buf.items.len);
            try hydrateBatchEntities(a, oa, env, read_ts, wave_buf.items, entities_map, work_used);
            for (wave_buf.items) |it| {
                if (entities_map.get(it.ref)) |ent| {
                    if (ent.present) live_count.* += 1;
                }
            }
        }

        // 6. Attach live/surviving `AliasLinks` back to each source (omitting dangling/deleted/expired refs
        //    and enforcing `spec.limit` strictly over surviving live targets).
        for (sources, edges_per_source, 0..) |src_ref, el, si| {
            var live_refs: std.ArrayList(search_include.EntityRef) = .empty;
            defer live_refs.deinit(a);
            for (el.items) |ref| {
                if (live_refs.items.len >= spec.limit) break;
                if (entities_map.get(ref)) |ent| {
                    if (!ent.present) continue;
                    try live_refs.append(a, ref);
                    if (spec.children.len != 0 and !next_seen.contains(ref)) {
                        try next_seen.put(a, ref, {});
                        try next_frontier.append(a, ref);
                    }
                }
            }
            if (root_links_opt) |rl| {
                try upsertAliasLinks(a, oa, &rl[si], spec.alias, live_refs.items, spec.limit);
            } else if (parent_entities_map) |pmap| {
                if (pmap.getPtr(src_ref)) |pent| {
                    try upsertAliasLinks(a, oa, &pent.links, spec.alias, live_refs.items, spec.limit);
                }
            }
        }

        // 7. Recurse into nested `spec.children` if any surviving targets exist.
        if (spec.children.len != 0 and next_frontier.items.len != 0) {
            try expandLevel(
                a,
                oa,
                env,
                read_ts,
                next_frontier.items,
                null,
                entities_map,
                spec.children,
                entities_map,
                live_count,
                stage_filter,
                depth + 1,
                work_used,
            );
        }
    }
}

fn lookupEdgesForSources(
    a: A,
    oa: A,
    env: ExecutionEnv,
    read_ts: hlc.Timestamp,
    sources: []const search_include.EntityRef,
    spec: search_include.Spec,
    work_used: *usize,
) ![]std.ArrayList(search_include.EntityRef) {
    const out = try a.alloc(std.ArrayList(search_include.EntityRef), sources.len);
    for (out) |*el| el.* = .empty;
    errdefer {
        for (out) |*el| el.deinit(a);
        a.free(out);
    }

    const KeySrc = struct {
        key: []const u8,
        source_idx: usize,
        fn less(_: void, x: @This(), y: @This()) bool {
            const ord = std.mem.order(u8, x.key, y.key);
            if (ord != .eq) return ord == .lt;
            return x.source_idx < y.source_idx;
        }
    };
    const ShardBucket = struct {
        kind: []const u8,
        shard_id: u64,
        entries: std.ArrayList(KeySrc) = .empty,
        unique_keys: std.ArrayList([]const u8) = .empty,
    };
    var buckets: std.AutoHashMapUnmanaged(u64, ShardBucket) = .empty;
    defer {
        var bit = buckets.valueIterator();
        while (bit.next()) |b| {
            b.entries.deinit(a);
            b.unique_keys.deinit(a);
        }
        buckets.deinit(a);
    }

    for (sources, 0..) |src, si| {
        const sid = try qt.findShardIdForEntity(env.meta, src.kind, src.key) orelse continue;
        const gop = try buckets.getOrPut(a, sid);
        if (!gop.found_existing) {
            gop.value_ptr.* = .{ .kind = src.kind, .shard_id = sid };
        }
        try gop.value_ptr.entries.append(a, .{ .key = src.key, .source_idx = si });
    }

    // `lookup.execute` requires strictly sorted, deduplicated keys per shard.
    {
        var bit_s = buckets.valueIterator();
        while (bit_s.next()) |b| {
            std.mem.sort(KeySrc, b.entries.items, {}, KeySrc.less);
            for (b.entries.items) |ent| {
                if (b.unique_keys.items.len == 0 or !std.mem.eql(u8, b.unique_keys.items[b.unique_keys.items.len - 1], ent.key)) {
                    try b.unique_keys.append(a, ent.key);
                }
            }
        }
    }

    const rel_opt = lookup.Relation{
        .field = spec.field,
        .direction = if (spec.direction == .outgoing) .outgoing else .incoming,
        .kind = if (spec.targets.len == 1) spec.targets[0] else null,
    };

    const appendRows = struct {
        fn run(
            al: A,
            out_a: A,
            rows: []const lookup.Row,
            entries: []const KeySrc,
            dest: []std.ArrayList(search_include.EntityRef),
        ) !void {
            var ei: usize = 0;
            for (rows) |row| {
                while (ei < entries.len and std.mem.lessThan(u8, entries[ei].key, row.key)) : (ei += 1) {}
                const start_ei = ei;
                while (ei < entries.len and std.mem.eql(u8, entries[ei].key, row.key)) : (ei += 1) {}
                if (row.incarnation == null) continue;
                for (entries[start_ei..ei]) |src_ent| {
                    for (row.edges) |ent| {
                        try dest[src_ent.source_idx].append(al, .{
                            .kind = try out_a.dupe(u8, ent.kind),
                            .key = try out_a.dupe(u8, ent.key),
                        });
                    }
                }
            }
        }
    }.run;

    var remote_sids: std.ArrayList(u64) = .empty;
    defer remote_sids.deinit(a);
    var remote_reqs: std.ArrayList(qt.RemoteLookupReq) = .empty;
    defer remote_reqs.deinit(a);
    var remote_buckets: std.ArrayList(*ShardBucket) = .empty;
    defer remote_buckets.deinit(a);

    var bit = buckets.valueIterator();
    while (bit.next()) |b| {
        if (b.unique_keys.items.len == 0) continue;
        const rem_work = env.work_units -| work_used.*;
        if (rem_work == 0) return error.QueryTooComplex;
        if (qt.findShardHandle(env.local_shards, b.shard_id)) |sh| {
            const gen: *Generation = switch (try sh.acquireGenerationAt(read_ts)) {
                .ready => |g| g,
                .wait => return error.SnapshotNotReady,
                .stale => return error.StaleSnapshot,
            };
            defer gen.release();
            if (rel_opt.direction == .outgoing) {
                var known = false;
                for (gen.schema().relations) |sr| {
                    if (std.mem.eql(u8, sr.name, rel_opt.field)) {
                        known = true;
                        break;
                    }
                }
                if (!known) continue;
            }
            var lres = try lookup.execute(a, gen, .{
                .keys = b.unique_keys.items,
                .relation = rel_opt,
                .distinct_edges = false,
                .eval_ms = hlc.physicalMs(read_ts),
            }, rem_work, env.cancelled);
            defer lres.deinit();
            if (lres.next != null) return error.QueryTooComplex;
            try checkBudgetAndCancel(env, work_used, b.unique_keys.items.len);
            try appendRows(a, oa, lres.rows, b.entries.items, out);
        } else {
            if (rel_opt.direction == .outgoing) {
                if (env.retain_schema) |rs_fn| {
                    const sch = try rs_fn(env.schema_ctx.?, b.kind);
                    defer sch.release();
                    var known = false;
                    for (sch.relations) |sr| {
                        if (std.mem.eql(u8, sr.name, rel_opt.field)) {
                            known = true;
                            break;
                        }
                    }
                    if (!known) continue;
                }
            }
            try remote_sids.append(a, b.shard_id);
            try remote_reqs.append(a, .{
                .keys = b.unique_keys.items,
                .relation = rel_opt,
                .work_units = rem_work,
            });
            try remote_buckets.append(a, b);
        }
    }

    if (remote_sids.items.len != 0) {
        const rpc = env.remote_rpc orelse return error.IncompleteCoverage;
        const batch_fn = rpc.execute_lookup orelse return error.IncompleteCoverage;
        const replies = try batch_fn(rpc.context, a, remote_sids.items, read_ts, remote_reqs.items, env.cancelled);
        defer {
            for (replies) |*rep| rep.deinit();
            a.free(replies);
        }
        if (replies.len != remote_sids.items.len) return error.RemoteRpcFailed;
        for (replies, remote_buckets.items) |rep, b| {
            if (rep.rows.len != b.unique_keys.items.len) return error.IncompleteLookup;
            try appendRows(a, oa, rep.rows, b.entries.items, out);
        }
    }

    return out;
}

fn hydrateBatchEntities(
    a: A,
    oa: A,
    env: ExecutionEnv,
    read_ts: hlc.Timestamp,
    items: anytype,
    entities_map: *std.HashMapUnmanaged(search_include.EntityRef, HydratedEntry, EntityKeyCtx, 80),
    work_used: *usize,
) !void {
    if (items.len == 0) return;

    const ShardGroup = struct {
        shard_id: u64,
        kind: []const u8,
        sf: search_inspect.SourceFilter,
        targets: std.ArrayList(inspect_source.HydrateTarget) = .empty,
    };
    var groups: std.ArrayList(ShardGroup) = .empty;
    defer {
        for (groups.items) |*g| g.targets.deinit(a);
        groups.deinit(a);
    }

    for (items) |it| {
        const sid = try qt.findShardIdForEntity(env.meta, it.ref.kind, it.ref.key) orelse {
            if (entities_map.getPtr(it.ref)) |ent| ent.hydrated = true;
            continue;
        };
        var found: ?usize = null;
        for (groups.items, 0..) |g, gi| {
            if (g.shard_id == sid and sourceFilterEql(g.sf, it.sf)) {
                found = gi;
                break;
            }
        }
        const gi = found orelse blk_new: {
            const idx = groups.items.len;
            try groups.append(a, .{ .shard_id = sid, .kind = it.ref.kind, .sf = it.sf });
            break :blk_new idx;
        };
        try groups.items[gi].targets.append(a, .{ .key = it.ref.key, .score = 0 });
    }

    const eval_ms = hlc.physicalMs(read_ts);
    var remote_sids: std.ArrayList(u64) = .empty;
    defer remote_sids.deinit(a);
    var remote_reqs: std.ArrayList(qt.RemoteHydrateReq) = .empty;
    defer remote_reqs.deinit(a);
    var remote_group_idxs: std.ArrayList(usize) = .empty;
    defer remote_group_idxs.deinit(a);

    // Local shards run on caller thread (NEVER on `work_exec.progress` — BodyGate safety!).
    for (groups.items, 0..) |*g, gi| {
        const rem_work = env.work_units -| work_used.*;
        if (rem_work == 0) return error.QueryTooComplex;
        if (qt.findShardHandle(env.local_shards, g.shard_id)) |sh| {
            const gen: *Generation = switch (try sh.acquireGenerationAt(read_ts)) {
                .ready => |gn| gn,
                .wait => return error.SnapshotNotReady,
                .stale => return error.StaleSnapshot,
            };
            defer gen.release();
            var hres = try inspect_source.hydrateShardHits(
                a,
                gen,
                sh.bodyReader(),
                .{
                    .query = .match_all,
                    .targets = g.targets.items,
                    .source = g.sf,
                    .tolerate_missing_and_ttl = true,
                    .eval_ms = eval_ms,
                    .work_units = rem_work,
                },
                null,
                env.cancelled,
            );
            defer hres.deinit();
            try checkBudgetAndCancel(env, work_used, hres.work_used);
            for (g.targets.items, hres.items) |tgt, item| {
                if (entities_map.getPtr(.{ .kind = g.kind, .key = tgt.key })) |ent| {
                    ent.hydrated = true;
                    if (item.present) {
                        ent.present = true;
                        if (item.source_json) |src| ent.source_json = try oa.dupe(u8, src);
                    }
                }
            }
        } else {
            try remote_sids.append(a, g.shard_id);
            try remote_reqs.append(a, .{
                .query = .match_all,
                .targets = g.targets.items,
                .source = g.sf,
                .tolerate_missing_and_ttl = true,
                .eval_ms = eval_ms,
                .work_units = rem_work,
            });
            try remote_group_idxs.append(a, gi);
        }
    }

    if (remote_sids.items.len != 0) {
        const rpc = env.remote_rpc orelse return error.IncompleteCoverage;
        const batch_fn = rpc.hydrate_hits orelse return error.IncompleteCoverage;
        const replies = try batch_fn(rpc.context, a, remote_sids.items, read_ts, remote_reqs.items, env.cancelled);
        defer {
            for (replies) |*rep| rep.deinit();
            a.free(replies);
        }
        if (replies.len != remote_sids.items.len) return error.RemoteRpcFailed;
        for (replies, remote_group_idxs.items) |rep, gi| {
            const g = &groups.items[gi];
            try checkBudgetAndCancel(env, work_used, rep.work_used);
            for (g.targets.items, rep.items) |tgt, item| {
                if (entities_map.getPtr(.{ .kind = g.kind, .key = tgt.key })) |ent| {
                    ent.hydrated = true;
                    if (item.present) {
                        ent.present = true;
                        if (item.source_json) |src| ent.source_json = try oa.dupe(u8, src);
                    }
                }
            }
        }
    }
}
