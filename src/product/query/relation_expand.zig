//! Polymorphic `relations.Plan` desugaring & `relation_ref` AST extraction (`DESIGN-QUERY-DSL §2.2, §5`).
//!
//! Single Responsibility:
//! 1. Desugars polymorphic `Stage`s (`target_kinds: [...]` or omitted = schema-pruned
//!    permitted kinds) into equivalent monomorphic `relations.Plan` stages + `disjunction`
//!    nodes so every chained multi-hop stage knows its exact `(kind, key)` domain and
//!    reuses WCOJ, SIP pushdown, and `op=13` `StableKeyId` with zero key collisions.
//! 2. Detects and rewrites `QueryNode.relation_ref` leaves inside `QueryPlan` into
//!    `QueryNode.membership_slot` indices (`0..M-1`) while collecting the distinct
//!    `relations.conditions[]` indices to evaluate on the coordinator (`OR(local, relation)`).
const std = @import("std");
const A = std.mem.Allocator;
const logical = @import("../../protocol/search/query.zig");
const rels = @import("../../protocol/search/relations.zig");
const execution = @import("wimble_kernel").runtime.execution;
const Schema = @import("../source/schema.zig").Schema;

pub const RelationRefs = struct {
    /// Lowered query where every `.relation_ref` is replaced by `.membership_slot`.
    query: logical.Query,
    /// Distinct `relations.conditions[]` index for each slot `0..cond_indices.len-1`.
    cond_indices: []const u32,
};

pub fn queryHasRelationRef(q: logical.Query) bool {
    const plan = switch (q) {
        .plan => |p| p,
        else => return false,
    };
    for (plan.nodes) |n| if (n == .relation_ref) return true;
    return false;
}

/// Extract all reachable `.relation_ref` leaves from `q`, validating each against
/// `rel_plan.conditions.len`, and rewrite them to dense `.membership_slot` IDs.
pub fn rewriteRelationRefs(a: A, q: logical.Query, rel_plan: rels.Plan) !RelationRefs {
    if (!queryHasRelationRef(q)) return .{ .query = q, .cond_indices = &.{} };
    const plan = q.plan;
    try logical.validate(plan);
    const used = try logical.reachable(a, plan);
    defer a.free(used);

    var cond_to_slot: std.AutoHashMapUnmanaged(u32, u32) = .empty;
    defer cond_to_slot.deinit(a);
    var cond_list: std.ArrayList(u32) = .empty;

    const nodes = try a.dupe(logical.Node, plan.nodes);
    for (nodes, used) |*n, needed| {
        if (n.* != .relation_ref) continue;
        const cond_idx = n.relation_ref;
        if (cond_idx >= rel_plan.conditions.len) return error.InvalidRelationPlan;
        if (!needed) {
            try rel_plan.validateScope(a, cond_idx, null);
            n.* = .match_none;
            continue;
        }
        const slot_id = if (cond_to_slot.get(cond_idx)) |existing|
            existing
        else blk: {
            try rel_plan.validateScope(a, cond_idx, null);
            const next_id = std.math.cast(u32, cond_list.items.len) orelse return error.QueryTooComplex;
            try cond_list.append(a, cond_idx);
            try cond_to_slot.put(a, cond_idx, next_id);
            break :blk next_id;
        };
        n.* = .{ .membership_slot = slot_id };
    }
    var out_plan = plan;
    out_plan.nodes = nodes;
    return .{
        .query = .{ .plan = out_plan },
        .cond_indices = cond_list.items,
    };
}

/// Remap `.relation_ref` indices in `q` through `cond_remap` after polymorphic desugaring.
pub fn remapQueryRelationRefs(a: A, q: logical.Query, cond_remap: []const u32) !logical.Query {
    if (!queryHasRelationRef(q)) return q;
    const nodes = try a.dupe(logical.Node, q.plan.nodes);
    for (nodes) |*n| {
        if (n.* == .relation_ref) {
            if (n.relation_ref >= cond_remap.len) return error.InvalidRelationPlan;
            const mapped = cond_remap[n.relation_ref];
            if (mapped == std.math.maxInt(u32)) return error.InvalidRelationScope;
            n.* = .{ .relation_ref = mapped };
        }
    }
    var qp = q.plan;
    qp.nodes = nodes;
    return .{ .plan = qp };
}

/// Rewrite `.relation_ref` leaves in `q` using a shared `(cond_to_slot, cond_list)` table
/// so an outer query and all `.lexical` window branches share dense `membership_slot` IDs.
pub fn rewriteQueryRelationRefsShared(
    a: A,
    q: logical.Query,
    rel_plan: rels.Plan,
    cond_to_slot: *std.AutoHashMapUnmanaged(u32, u32),
    cond_list: *std.ArrayList(u32),
) !logical.Query {
    if (!queryHasRelationRef(q)) return q;
    const plan = q.plan;
    try logical.validate(plan);
    const used = try logical.reachable(a, plan);
    defer a.free(used);

    const nodes = try a.dupe(logical.Node, plan.nodes);
    for (nodes, used) |*n, needed| {
        if (n.* != .relation_ref) continue;
        const cond_idx = n.relation_ref;
        if (cond_idx >= rel_plan.conditions.len) return error.InvalidRelationPlan;
        if (!needed) {
            try rel_plan.validateScope(a, cond_idx, null);
            n.* = .match_none;
            continue;
        }
        const slot_id = if (cond_to_slot.get(cond_idx)) |existing|
            existing
        else blk: {
            try rel_plan.validateScope(a, cond_idx, null);
            const next_id = std.math.cast(u32, cond_list.items.len) orelse return error.QueryTooComplex;
            try cond_list.append(a, cond_idx);
            try cond_to_slot.put(a, cond_idx, next_id);
            break :blk next_id;
        };
        n.* = .{ .membership_slot = slot_id };
    }
    var out_plan = plan;
    out_plan.nodes = nodes;
    return .{ .plan = out_plan };
}

/// Replace `.relation_ref` and `.membership_slot` leaves with `.match_none` so
/// post-Top-K `_source`/`highlight`/`explain` hydration (which does not carry
/// per-shard relation bitsets) never rejects the query with `error.InvalidQueryGraph`.
pub fn stripRelationNodesForInspect(a: A, q: logical.Query) !struct { query: logical.Query, stripped: bool } {
    const plan = switch (q) {
        .plan => |p| p,
        else => return .{ .query = q, .stripped = false },
    };
    var found = false;
    for (plan.nodes) |n| {
        if (n == .relation_ref or n == .membership_slot) {
            found = true;
            break;
        }
    }
    if (!found) return .{ .query = q, .stripped = false };
    const nodes = try a.dupe(logical.Node, plan.nodes);
    for (nodes) |*n| {
        if (n.* == .relation_ref or n.* == .membership_slot) n.* = .match_none;
    }
    var out = plan;
    out.nodes = nodes;
    return .{ .query = .{ .plan = out }, .stripped = true };
}

pub fn planHasPolymorphicStage(plan: rels.Plan) bool {
    for (plan.stages) |st| if (st.isPolymorphic()) return true;
    return false;
}

/// Collect field names referenced directly by a stage's positive filter `query`
/// to prune candidate kinds when `target_kind` and `target_kinds` are both omitted.
/// Returns `null` when pruning cannot safely eliminate kinds (e.g., `st.query == null`,
/// `match_all`, `query_string`, `relation_ref`/`membership_slot`, or `boolean` clauses
/// with `must_not` or optional-only `should` where a kind lacking a field can match).
/// Projection fields in `st.values.fields` (used for `select`/`coalesce`/slots) are
/// intentionally excluded because a target kind lacking a projected field still matches.
fn collectStageFieldHints(a: A, st: rels.Stage) !?[]const []const u8 {
    const qp = st.query orelse return null;
    try logical.validate(qp);
    const used = try logical.reachable(a, qp);
    defer a.free(used);

    var set: std.StringHashMapUnmanaged(void) = .empty;
    defer set.deinit(a);
    var out: std.ArrayList([]const u8) = .empty;
    for (qp.nodes, used) |n, needed| {
        if (!needed) continue;
        switch (n) {
            .match_all, .query_string, .relation_ref, .membership_slot => return null,
            .boolean => |b| {
                if (b.must_not.len != 0) return null;
                const min_should = b.minimum_should_match orelse 1;
                if (b.must.len == 0 and b.filter.len == 0 and (b.should.len == 0 or min_should == 0)) return null;
                continue;
            },
            .multi_match => |mm| {
                for (mm.fields) |wf| {
                    if (!set.contains(wf.field)) {
                        try set.put(a, wf.field, {});
                        try out.append(a, wf.field);
                    }
                }
                continue;
            },
            else => {},
        }
        const fname: ?[]const u8 = switch (n) {
            .term => |v| v.field,
            .phrase => |v| v.field,
            .exists => |v| v,
            .expansion => |v| v.field,
            .positions => |v| v.field,
            .numeric_range => |v| v.field,
            .ip_range => |v| v.field,
            .point_range => |v| v.field,
            .i64_point_range => |v| v.field,
            .u64_point_range => |v| v.field,
            .geo_box => |v| v.field,
            .geo_distance => |v| v.field,
            .geo_polygons => |v| v.field,
            .geo_shape => |v| v.field,
            .json_path => |v| v.field,
            .json_nested => |v| v.field,
            .analyzed_match => |v| v.field,
            .analyzed_phrase => |v| v.field,
            .terms => |v| v.field,
            .range => |v| v.field,
            .blended_terms => |v| v.field,
            else => null,
        };
        if (fname) |f| {
            if (!set.contains(f)) {
                try set.put(a, f, {});
                try out.append(a, f);
            }
        }
    }
    if (out.items.len == 0) return null;
    return out.items;
}

pub const max_expanded_stages: usize = 128;
pub const max_expanded_conditions: usize = 512;

fn kindPermitted(kind: []const u8, permitted_kinds: ?[]const []const u8) bool {
    const perms = permitted_kinds orelse return true;
    for (perms) |pk| if (std.mem.eql(u8, pk, kind)) return true;
    return false;
}

pub const SchemaLookup = struct {
    ctx: ?*anyopaque = null,
    retain_fn: ?*const fn (ctx: *anyopaque, kind: []const u8) anyerror!*Schema = null,

    pub fn retain(self: SchemaLookup, kind: []const u8) !?*Schema {
        const f = self.retain_fn orelse return null;
        const c = self.ctx orelse return null;
        return try f(c, kind);
    }
};

/// Resolve the concrete candidate target kinds for a single stage `st`.
pub fn resolveStageTargets(
    a: A,
    st: rels.Stage,
    parent_kinds: []const []const u8,
    available_kinds: []const []const u8,
    permitted_kinds: ?[]const []const u8,
    schema_lookup: SchemaLookup,
) ![]const []const u8 {
    if (st.target_kind.len != 0) {
        if (!kindPermitted(st.target_kind, permitted_kinds)) return error.Forbidden;
        const one = try a.alloc([]const u8, 1);
        one[0] = st.target_kind;
        return one;
    }
    if (st.target_kinds.len != 0) {
        for (st.target_kinds) |tk| if (!kindPermitted(tk, permitted_kinds)) return error.Forbidden;
        return a.dupe([]const u8, st.target_kinds);
    }

    // Both `target_kind` and `target_kinds` omitted: inspect source schema reference
    // constraint first (for `.outgoing`), then fall back to all permitted available kinds
    // pruned safely by `st.query` / `st.values.fields` when schemas are available.
    if (st.direction == .outgoing and parent_kinds.len == 1) {
        if (try schema_lookup.retain(parent_kinds[0])) |psch| {
            defer psch.release();
            for (psch.relations) |ref| {
                if (std.mem.eql(u8, ref.name, st.field)) {
                    if (ref.target_kind) |tk| {
                        if (!kindPermitted(tk, permitted_kinds)) return &.{};
                        const one = try a.alloc([]const u8, 1);
                        one[0] = try a.dupe(u8, tk);
                        return one;
                    }
                    break;
                }
            }
        }
    }

    const hints_opt = try collectStageFieldHints(a, st);
    var out: std.ArrayList([]const u8) = .empty;
    for (available_kinds) |k| {
        if (!kindPermitted(k, permitted_kinds)) continue;
        if (hints_opt) |hints| {
            if (try schema_lookup.retain(k)) |ksch| {
                defer ksch.release();
                const ns = ksch.native.borrow();
                var any_match = false;
                for (hints) |h| {
                    if (ns.fieldByName(h)) |fid| {
                        if (fid < ksch.user_fields) {
                            any_match = true;
                            break;
                        }
                    }
                }
                if (!any_match) continue;
            }
        }
        try out.append(a, k);
        if (out.items.len > rels.max_polymorphic_targets) return error.QueryTooComplex;
    }
    return out.items;
}

/// Desugar all polymorphic stages in `plan` into a strictly monomorphic `rels.Plan`
/// where every stage has non-empty `target_kind` and empty `target_kinds`.
/// Also returns `cond_remap[old_cond_idx] -> new_cond_idx` so `relation_ref` indices
/// stay valid after expansion!
pub const ExpandedPlan = struct {
    plan: rels.Plan,
    cond_remap: []const u32,
};

pub fn expandPolymorphicPlan(
    a: A,
    plan: rels.Plan,
    root_kinds: []const []const u8,
    available_kinds: []const []const u8,
    permitted_kinds: ?[]const []const u8,
    schema_lookup: SchemaLookup,
) !ExpandedPlan {
    if (!planHasPolymorphicStage(plan)) {
        for (plan.stages) |st| {
            if (!kindPermitted(st.target_kind, permitted_kinds)) return error.Forbidden;
        }
        const identity = try a.alloc(u32, plan.conditions.len);
        for (identity, 0..) |*dst, i| dst.* = @intCast(i);
        return .{ .plan = plan, .cond_remap = identity };
    }

    const ConcreteStage = struct {
        orig_stage: u32,
        parent_concrete: ?u32,
        new_idx: u32,
        target_kind: []const u8,
    };
    var out_stages: std.ArrayList(rels.Stage) = .empty;
    var by_orig = try a.alloc(std.ArrayList(ConcreteStage), plan.stages.len);
    for (by_orig) |*list| list.* = .empty;

    for (plan.stages, 0..) |st, si| {
        try execution.charge(1);
        if (st.input) |parent_orig| {
            for (by_orig[parent_orig].items) |parent_cs| {
                const parent_ks = [_][]const u8{parent_cs.target_kind};
                const tks = try resolveStageTargets(a, st, &parent_ks, available_kinds, permitted_kinds, schema_lookup);
                for (tks) |tk| {
                    try execution.charge(1);
                    if (out_stages.items.len >= max_expanded_stages) return error.QueryTooComplex;
                    const new_idx = std.math.cast(u32, out_stages.items.len) orelse return error.QueryTooComplex;
                    var mono = st;
                    mono.input = parent_cs.new_idx;
                    mono.target_kind = tk;
                    mono.target_kinds = &.{};
                    try out_stages.append(a, mono);
                    try by_orig[si].append(a, .{
                        .orig_stage = @intCast(si),
                        .parent_concrete = parent_cs.new_idx,
                        .new_idx = new_idx,
                        .target_kind = tk,
                    });
                }
            }
        } else {
            const tks = try resolveStageTargets(a, st, root_kinds, available_kinds, permitted_kinds, schema_lookup);
            for (tks) |tk| {
                try execution.charge(1);
                if (out_stages.items.len >= max_expanded_stages) return error.QueryTooComplex;
                const new_idx = std.math.cast(u32, out_stages.items.len) orelse return error.QueryTooComplex;
                var mono = st;
                mono.input = null;
                mono.target_kind = tk;
                mono.target_kinds = &.{};
                try out_stages.append(a, mono);
                try by_orig[si].append(a, .{
                    .orig_stage = @intCast(si),
                    .parent_concrete = null,
                    .new_idx = new_idx,
                    .target_kind = tk,
                });
            }
        }
    }

    const MemoKey = struct {
        orig_idx: u32,
        parent_concrete: ?u32,
    };
    const CondExpander = struct {
        a: A,
        orig_plan: rels.Plan,
        by_orig: []const std.ArrayList(ConcreteStage),
        out_conds: std.ArrayList(rels.Condition) = .empty,
        memo: std.AutoHashMapUnmanaged(MemoKey, u32) = .empty,

        fn emit(self: *@This(), c: rels.Condition) !u32 {
            try execution.charge(1);
            if (self.out_conds.items.len >= max_expanded_conditions) return error.QueryTooComplex;
            const idx = std.math.cast(u32, self.out_conds.items.len) orelse return error.QueryTooComplex;
            try self.out_conds.append(self.a, c);
            return idx;
        }

        fn expandCond(self: *@This(), orig_idx: u32, expected_orig_parent: ?u32, parent_concrete: ?u32) anyerror!u32 {
            const key = MemoKey{ .orig_idx = orig_idx, .parent_concrete = parent_concrete };
            if (self.memo.get(key)) |cached| return cached;
            const c = self.orig_plan.conditions[orig_idx];
            const res: u32 = switch (c) {
                .all => try self.emit(.all),
                .not => |n| blk: {
                    const inner = try self.expandCond(n, expected_orig_parent, parent_concrete);
                    break :blk try self.emit(.{ .not = inner });
                },
                .conjunction => |p| blk: {
                    const l = try self.expandCond(p.left, expected_orig_parent, parent_concrete);
                    const r = try self.expandCond(p.right, expected_orig_parent, parent_concrete);
                    break :blk try self.emit(.{ .conjunction = .{ .left = l, .right = r } });
                },
                .disjunction => |p| blk: {
                    const l = try self.expandCond(p.left, expected_orig_parent, parent_concrete);
                    const r = try self.expandCond(p.right, expected_orig_parent, parent_concrete);
                    break :blk try self.emit(.{ .disjunction = .{ .left = l, .right = r } });
                },
                .exists => |ex| blk: {
                    if (self.orig_plan.stages[ex.stage].input != expected_orig_parent) {
                        return error.InvalidRelationScope;
                    }
                    var matching: std.ArrayList(u32) = .empty;
                    for (self.by_orig[ex.stage].items) |cs| {
                        if (cs.parent_concrete != parent_concrete) continue;
                        const w_idx: ?u32 = if (ex.where) |w| try self.expandCond(w, ex.stage, cs.new_idx) else null;
                        try matching.append(self.a, try self.emit(.{ .exists = .{ .stage = cs.new_idx, .where = w_idx } }));
                    }
                    if (matching.items.len == 0) {
                        // Zero candidate target kinds matched -> unsatisfiable (`NOT all`).
                        const all_i = try self.emit(.all);
                        break :blk try self.emit(.{ .not = all_i });
                    }
                    var acc = matching.items[0];
                    for (matching.items[1..]) |next_i| {
                        acc = try self.emit(.{ .disjunction = .{ .left = acc, .right = next_i } });
                    }
                    break :blk acc;
                },
            };
            try self.memo.put(self.a, key, res);
            return res;
        }
    };

    var expander = CondExpander{ .a = a, .orig_plan = plan, .by_orig = by_orig };
    const cond_remap = try a.alloc(u32, plan.conditions.len);
    // Remap top-level conditions (scope = null) for root & `relation_ref`.
    for (plan.conditions, cond_remap, 0..) |_, *dst, ci| {
        // Only expand conditions whose stage scope is valid at root (null); nested-only
        // conditions return `error.InvalidRelationScope` and are expanded inline when
        // reached from their enclosing `.exists`. Never swallow OOM/cancellation/budget errors!
        dst.* = expander.expandCond(@intCast(ci), null, null) catch |err| switch (err) {
            error.InvalidRelationScope => std.math.maxInt(u32),
            else => return err,
        };
    }
    const new_root: ?u32 = if (plan.root) |r| blk_r: {
        const mapped = cond_remap[r];
        if (mapped == std.math.maxInt(u32)) return error.InvalidRelationScope;
        break :blk_r mapped;
    } else null;

    var out_slots: []rels.Slot = &.{};
    if (plan.slots.len != 0) {
        out_slots = try a.alloc(rels.Slot, plan.slots.len);
        for (plan.slots, out_slots) |sl, *dst| {
            dst.* = sl;
            if (sl.stage >= by_orig.len or by_orig[sl.stage].items.len != 1) return error.InvalidRelationPlan;
            const cs = by_orig[sl.stage].items[0];
            dst.stage = cs.new_idx;
            if (sl.where) |w| dst.where = try expander.expandCond(w, sl.stage, cs.new_idx);
        }
    }

    const out_plan = rels.Plan{
        .stages = out_stages.items,
        .conditions = expander.out_conds.items,
        .root = new_root,
        .slots = out_slots,
    };
    try out_plan.validate(a);
    return .{ .plan = out_plan, .cond_remap = cond_remap };
}

test "ZS-373 collectStageFieldHints excludes projections/optional-should and expandPolymorphicPlan validates multi-hop slots post-expansion" {
    const a = std.testing.allocator;
    const core_schema = @import("wimble_kernel").model.schema;
    const envs = @import("../../runtime/environment.zig");
    const values_proto = @import("../../protocol/search/values.zig");

    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const aa = arena.allocator();

    const root_env = try envs.Environment.create(a, std.testing.io, null);
    defer root_env.destroy() catch unreachable;

    // Schema graph: article.author_id -> author (single target); author.org_id -> org (single target).
    var s_art = core_schema.Schema.init(a);
    defer s_art.deinit();
    _ = try s_art.addField(.{ .name = "title", .type = .text });
    const art_sch = try Schema.create(root_env, "article", &s_art, &.{.{ .name = "author_id", .target_kind = "author" }});
    defer art_sch.release();

    var s_auth = core_schema.Schema.init(a);
    defer s_auth.deinit();
    _ = try s_auth.addField(.{ .name = "name", .type = .string, .fast = true });
    const auth_sch = try Schema.create(root_env, "author", &s_auth, &.{.{ .name = "org_id", .target_kind = "org" }});
    defer auth_sch.release();

    var s_org = core_schema.Schema.init(a);
    defer s_org.deinit();
    _ = try s_org.addField(.{ .name = "tier", .type = .u64, .fast = true });
    const org_sch = try Schema.create(root_env, "org", &s_org, &.{});
    defer org_sch.release();

    const MapCtx = struct {
        art: *Schema,
        auth: *Schema,
        org: *Schema,
        fn retain(ctx: *anyopaque, kind: []const u8) anyerror!*Schema {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            const s = if (std.mem.eql(u8, kind, "article"))
                self.art
            else if (std.mem.eql(u8, kind, "author"))
                self.auth
            else if (std.mem.eql(u8, kind, "org"))
                self.org
            else
                return error.UnknownEntityKind;
            return try s.retain();
        }
    };
    var map_ctx = MapCtx{ .art = art_sch, .auth = auth_sch, .org = org_sch };
    const lookup = SchemaLookup{ .ctx = &map_ctx, .retain_fn = MapCtx.retain };
    const avail = [_][]const u8{ "article", "author", "org" };

    // 1. Projection-only `st.values.fields` (no filter query) must NOT prune target kinds lacking that field.
    const proj_fields = [_]values_proto.Field{.{ .name = "tier", .kind = .u64 }};
    const proj_stage = rels.Stage{
        .field = "ref",
        .direction = .incoming,
        .values = .{ .fields = &proj_fields },
    };
    try std.testing.expect((try collectStageFieldHints(aa, proj_stage)) == null);
    const proj_targets = try resolveStageTargets(aa, proj_stage, &.{"article"}, &avail, null, lookup);
    try std.testing.expectEqual(@as(usize, 3), proj_targets.len);

    // 2. Boolean query with `minimum_should_match = 0` (optional should) must NOT prune target kinds.
    const opt_nodes = [_]logical.Node{
        .{ .term = .{ .field = "tier", .value = "1" } },
        .{ .boolean = .{ .should = &.{0}, .minimum_should_match = 0 } },
    };
    const opt_stage = rels.Stage{
        .field = "ref",
        .direction = .incoming,
        .query = .{ .nodes = &opt_nodes, .root = 1 },
    };
    try std.testing.expect((try collectStageFieldHints(aa, opt_stage)) == null);

    // 3. 2-hop polymorphic stage (`article -> author -> org`) with scalar slot on hop 2 (`org.tier`)
    //    must resolve hop 2 against hop 1's target kind (`author`, NOT `root_kinds = ["article"]`)!
    const hop_stages = [_]rels.Stage{
        .{ .field = "author_id", .direction = .outgoing },
        .{ .input = 0, .field = "org_id", .direction = .outgoing, .values = .{ .fields = &proj_fields, .projection = &.{.{ .field = 0 }} } },
    };
    const hop_conds = [_]rels.Condition{
        .{ .exists = .{ .stage = 1 } },
        .{ .exists = .{ .stage = 0, .where = 0 } },
    };
    const hop_slots = [_]rels.Slot{.{
        .stage = 1,
        .projection = 0,
        .kind = .u64,
        .reducer = .max,
    }};
    const expanded = try expandPolymorphicPlan(aa, .{
        .stages = &hop_stages,
        .conditions = &hop_conds,
        .root = 1,
        .slots = &hop_slots,
    }, &.{"article"}, &avail, null, lookup);
    try std.testing.expectEqual(@as(usize, 2), expanded.plan.stages.len);
    try std.testing.expectEqualStrings("author", expanded.plan.stages[0].target_kind);
    try std.testing.expectEqualStrings("org", expanded.plan.stages[1].target_kind);
    try std.testing.expectEqual(@as(usize, 1), expanded.plan.slots.len);
    try std.testing.expectEqual(@as(u32, 1), expanded.plan.slots[0].stage);

    // 4. `ZS-390`: `rewriteRelationRefs` rejects child-stage `relation_ref` at root scope (`InvalidRelationScope`).
    const bad_q = logical.Query{ .plan = .{ .nodes = &.{.{ .relation_ref = 0 }}, .root = 0 } };
    try std.testing.expectError(error.InvalidRelationScope, rewriteRelationRefs(aa, bad_q, expanded.plan));
}
