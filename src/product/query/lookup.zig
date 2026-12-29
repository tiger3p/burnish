//! Same-view target batch kernel. The caller holds one real Generation pin
//! through encoding. Returned rows own their bytes; no network wait enters Core.
const std = @import("std");
const A = std.mem.Allocator;
const Frame = @import("wimble_kernel").query.frame.api;
const rows = @import("wimble_kernel").query.frame.rows;
const execution = @import("wimble_kernel").runtime.execution;
const Generation = @import("../read/generation.zig").Generation;
const bridge = @import("value_plan.zig");
const values = @import("../../protocol/search/values.zig");
const Key = @import("../source/identity.zig").EntityKey;
const key_dict = @import("../read/key_dict.zig");
const sip_mod = @import("sip_filter.zig");
pub const Direction = enum(u8) { outgoing = 1, incoming = 2 };
pub const Relation = struct { field: []const u8, direction: Direction, kind: ?[]const u8 = null };
pub const Cursor = struct { key: u64, position: ?[]const u8 = null };
pub const Predicate = struct { query: @import("../../protocol/search/query.zig").Plan, corpus: @import("wimble_kernel").query.corpus.Input };
pub const Request = struct {
    continuation: ?Cursor = null,
    keys: []const []const u8,
    values: values.Plan = .{},
    relation: ?Relation = null,
    predicate: ?Predicate = null,
    /// The consumer needs only the union of edge keys, not per-input paths.
    /// Later rows may omit witnesses already emitted in this response page.
    distinct_edges: bool = false,
    /// Optional serialized Binary Fuse8 / Blocked Bloom SIP filter over
    /// `StableKeyId(u64)`. Edges failing `sip.contains(entityStableId(edge))`
    /// are pruned on this shard before deduplication or wire serialization.
    sip_filter: ?[]const u8 = null,
    /// Optional HLC physical-millisecond evaluation deadline (`hlc.physicalMs(read_ts)`)
    /// for excluding TTL-expired entities on read (`ZS-297`).
    eval_ms: ?u64 = null,
};
pub const Row = struct {
    key: []const u8,
    /// Null means absent at this generation; a present incarnation is 32 bytes.
    incarnation: ?[]const u8 = null,
    matched: bool = false,
    values: []const ?values.Scalar = &.{},
    /// Outgoing edges are candidates requiring same-view target existence.
    /// Incoming edges have already passed the live source-token check; that
    /// evidence can satisfy existence-only stages, but not values/predicates.
    edges: []const Key = &.{},
};
pub const Result = struct {
    allocator: A,
    storage: *std.heap.ArenaAllocator,
    rows: []Row,
    next: ?Cursor = null,
    pub fn deinit(self: *Result) void {
        self.storage.deinit();
        self.allocator.destroy(self.storage);
        self.* = undefined;
    }
};
pub fn execute(a: A, generation: *const Generation, request: Request, work_units: usize, cancelled: ?*const std.atomic.Value(bool)) !Result {
    return executePageWith(a, generation, request, &.{}, std.math.maxInt(usize), work_units, cancelled);
}
pub fn executePageWith(a: A, generation: *const Generation, request: Request, similarities: []const @import("similarity.zig").Entry, byte_limit: usize, work_units: usize, cancelled: ?*const std.atomic.Value(bool)) !Result {
    var scope = execution.Scope{ .cancelled = cancelled, .max_work = work_units, .local_only = true };
    scope.enterWithParent(null);
    defer scope.leave();
    try scopeCheck(request);
    const owner = try a.create(std.heap.ArenaAllocator);
    errdefer a.destroy(owner);
    owner.* = .init(a);
    errdefer owner.deinit();
    const out = owner.allocator();
    var scratch = std.heap.ArenaAllocator.init(a);
    defer scratch.deinit();
    const temp = scratch.allocator();
    const schema = generation.schema();
    var scan = Generation.Scan.init(a, generation);
    defer scan.deinit();
    const plan = try bridge.prepare(temp, schema, request.values);
    var sip: ?sip_mod.SipFilter = if (request.sip_filter) |raw_sip|
        sip_mod.SipFilter.deserialize(temp, raw_sip) catch return error.InvalidReadRequest
    else
        null;
    defer if (sip) |*f| f.deinit(temp);
    const predicate_query: ?@import("wimble_kernel").query.model.Query = if (request.predicate) |predicate| try @import("predicate.zig").lowerWith(temp, schema, .{ .plan = predicate.query }, similarities) else null;
    if (request.relation) |r| if (r.direction == .outgoing) {
        var known = false;
        for (schema.relations) |relation| if (std.mem.eql(u8, relation.name, r.field)) {
            known = true;
            break;
        };
        if (!known) return error.UnknownField;
    };
    const start = if (request.continuation) |c| std.math.cast(usize, c.key) orelse return error.InvalidReadRequest else 0;
    if (start > request.keys.len or (start == request.keys.len and request.continuation != null)) return error.InvalidReadRequest;
    // Minimum wire row: key prefix, presence, matched, values and edges counts.
    // This bounds speculative native value preparation before exact sizing.
    const key_count = @min(request.keys.len - start, byte_limit / 14);
    if (key_count == 0 and start != request.keys.len) return error.ControlMessageTooLarge;
    const selected_keys = request.keys[start..][0..key_count];
    const result = try out.alloc(Row, selected_keys.len);
    const Part = @import("../native/part.zig").Part;
    const Group = struct { part: *const Part, addresses: std.ArrayList(Frame.model.Address) = .empty };
    const selection = !request.values.empty() or request.predicate != null;
    // Only a union consumer may discard repeated witnesses. Keys borrow the
    // pinned generation for this synchronous page; no state crosses pages.
    var emitted_edges: std.HashMapUnmanaged(Key, void, @import("frontier.zig").Hash, 80) = .empty;
    defer emitted_edges.deinit(a);
    var used: usize = 4; // row list prefix; continuation measured separately.
    var emitted: usize = 0;
    var next: ?Cursor = null;

    // When both native selection AND relation expansion are requested, evaluate
    // selection in mini-batches of 128 keys so a response page filled by early
    // edges never wastes O(K^2/P) work evaluating unreturned tail keys.
    const batch_step: usize = if (selection and request.relation != null) 128 else @max(@as(usize, 1), selected_keys.len);
    var batch_scratch = std.heap.ArenaAllocator.init(a);
    defer batch_scratch.deinit();
    var batch_begin: usize = 0;
    outer: while (batch_begin < selected_keys.len) : (batch_begin += batch_step) {
        const batch_end = @min(selected_keys.len, batch_begin + batch_step);
        if (selection) {
            _ = batch_scratch.reset(.retain_capacity);
            const btemp = batch_scratch.allocator();
            var groups: std.ArrayList(Group) = .empty;
            var group_index: std.AutoHashMapUnmanaged(*const Part, usize) = .empty;
            var index: std.StringHashMapUnmanaged(usize) = .empty;
            for (selected_keys[batch_begin..batch_end], result[batch_begin..batch_end], batch_begin..) |key, *row, i| {
                try execution.charge(key.len + 1);
                const eview = if (request.eval_ms) |ems|
                    (if (generation.hasExpiredAt(ems)) try scan.entityAt(key, ems) else try scan.entity(key))
                else
                    try scan.entity(key);
                row.* = try identityRow(out, key, eview);
                const entity = Key{ .kind = schema.kind, .key = key };
                if (row.incarnation == null) continue;
                const location = try generation.native().locate(a, entity) orelse return error.MissingNativeMapping;
                const entry = try group_index.getOrPut(btemp, location.part);
                if (!entry.found_existing) {
                    entry.value_ptr.* = groups.items.len;
                    try groups.append(btemp, .{ .part = location.part });
                }
                try groups.items[entry.value_ptr.*].addresses.append(btemp, .{ .segment = location.address.segment, .doc = location.address.doc });
                try index.put(btemp, key, i);
            }
            for (groups.items) |group| {
                const part = group.part;
                const addresses = group.addresses;
                try execution.charge(std.math.mul(usize, addresses.items.len, 1 + std.math.log2_int(usize, addresses.items.len)) catch return error.QueryTooComplex);
                std.mem.sort(Frame.model.Address, addresses.items, {}, struct {
                    fn less(_: void, l: Frame.model.Address, r: Frame.model.Address) bool {
                        return l.segment < r.segment or (l.segment == r.segment and l.doc < r.doc);
                    }
                }.less);
                const reader = part.snapshot.reader();
                const candidates = if (request.predicate == null) blk: {
                    var input: ?rows.OwnedRows = try rows.OwnedRows.create(a, addresses.items, null);
                    defer if (input) |*r| r.deinit();
                    break :blk try Frame.CandidateRows.adopt(a, reader, schema.fingerprint, generation.binding().stats, &input);
                } else null;
                defer if (candidates) |c| c.release();
                var lexical: ?@import("wimble_kernel").index.read.reader.PreparedQuery = null;
                defer if (lexical) |*q| q.deinit();
                if (request.predicate) |predicate| {
                    const membership = @import("wimble_kernel").query.membership;
                    const segments = try btemp.alloc(membership.Input, reader.segments.len);
                    var begin: usize = 0;
                    for (reader.segments, segments, 0..) |segment, *entry, ordinal| {
                        var end = begin;
                        while (end < addresses.items.len and addresses.items[end].segment == ordinal) : (end += 1) {}
                        const ids = try btemp.alloc(u32, end - begin);
                        for (addresses.items[begin..end], ids) |address, *id| id.* = address.doc;
                        entry.* = .{ .docs = segment.meta.num_docs, .values = .{ .ids = ids } };
                        begin = end;
                    }
                    var domain: ?membership.OwnedDomain = try membership.OwnedDomain.create(a, segments);
                    defer if (domain) |*d| d.deinit();
                    const mask = try reader.adoptMembership(a, &domain);
                    defer mask.release();
                    const corpus = try @import("wimble_kernel").query.corpus.PreparedCorpus.create(a, schema.native, predicate.corpus);
                    defer corpus.destroy();
                    lexical = try reader.prepareWith(a, predicate_query.?, .{ .membership = mask, .corpus = corpus });
                }
                const frame = try Frame.ExecutionFrame.prepare(a, reader, .{ .source = if (lexical) |*q| .{ .query = q } else .{ .rows = candidates.? }, .score_context = if (request.predicate) |p| p.corpus.binding else generation.binding().stats, .tie = part.key_order, .expressions = plan.expressions, .predicates = plan.predicates, .order = &.{} });
                defer frame.release();
                var child = execution.Scope{ .cancelled = cancelled, .max_work = work_units, .local_only = true };
                var selected = try Frame.collect(reader, frame, .{ .limit = addresses.items.len, .projection = plan.projection }, null, a, a, &child);
                defer selected.deinit();
                for (selected.entries) |entry| {
                    const row = &result[index.get(entry.key) orelse return error.InvalidReadResult];
                    if (row.matched) return error.InvalidReadResult;
                    row.matched = true;
                    const projected = try out.alloc(?values.Scalar, entry.projection.len);
                    for (entry.projection, projected) |value, *dest| dest.* = if (value) |v| try bridge.external(v).clone(out) else null;
                    row.values = projected;
                }
            }
        }
        for (result[batch_begin..batch_end], batch_begin..) |*row, i| {
            const ordinal = start + i;
            var entity_view: ?Generation.Entity = null;
            if (scope.work.load(.monotonic) == scope.max_work and emitted != 0) {
                next = .{ .key = ordinal };
                break :outer;
            }
            if (!selection) {
                const cost = selected_keys[i].len + 2; // identity and emission
                if (emitted != 0 and cost > scope.max_work -| scope.work.load(.monotonic)) {
                    next = .{ .key = ordinal };
                    break :outer;
                }
                try execution.charge(selected_keys[i].len + 1);
                entity_view = if (request.eval_ms) |ems|
                    (if (generation.hasExpiredAt(ems)) try scan.entityAt(selected_keys[i], ems) else try scan.entity(selected_keys[i]))
                else
                    try scan.entity(selected_keys[i]);
                row.* = try identityRow(out, selected_keys[i], entity_view);
                row.matched = row.incarnation != null;
            }
            try execution.charge(1);
            const continuation = if (i == 0 and request.continuation != null) request.continuation.?.position else null;
            var measure = @import("../../protocol/client/bytes.zig").Writer{};
            try values.write(&measure, row.*);
            const row_bytes = measure.offset;
            const after_row: ?Cursor = if (ordinal + 1 < request.keys.len) .{ .key = ordinal + 1 } else null;
            if (!try fits(byte_limit, used, row_bytes, after_row)) {
                if (emitted == 0) return error.ControlMessageTooLarge;
                next = .{ .key = ordinal };
                break :outer;
            }
            var edges: std.ArrayList(Key) = .empty;
            var edge_bytes: usize = 0;
            if (request.relation) |relation| if (row.matched) {
                const entity = Key{ .kind = schema.kind, .key = row.key };
                var cursor = switch (relation.direction) {
                    .outgoing => if (entity_view) |view| try scan.outgoing(view, relation.field, relation.kind) else try scan.adjacency.outgoing(entity, relation.field, relation.kind),
                    .incoming => try scan.adjacency.incoming(relation.field, entity, relation.kind),
                };
                defer cursor.deinit();
                if (continuation) |position| try cursor.seekPosition(position);
                while (true) {
                    const available = (scope.max_work -| scope.work.load(.monotonic)) -| @as(usize, @intFromBool(request.distinct_edges));
                    const step = try cursor.nextPage(available);
                    if (step == .done) break;
                    const position = switch (step) {
                        .edge => |edge| edge.position,
                        .paused => |at| at.position,
                        .done => unreachable,
                    };
                    if (step == .edge) {
                        if (relation.direction == .incoming) {
                            if (request.eval_ms) |ems| {
                                if (generation.hasExpiredAt(ems) and std.mem.eql(u8, step.edge.key.kind, schema.kind)) {
                                    if (try scan.identities.anchor(step.edge.key)) |anc| {
                                        if (anc.metadata.present and anc.isExpiredAt(ems)) continue;
                                    }
                                }
                            }
                        }
                        if (sip) |*f| {
                            if (!f.contains(key_dict.entityStableId(step.edge.key))) continue;
                        }
                        if (request.distinct_edges) {
                            try execution.charge(1);
                            if (emitted_edges.contains(step.edge.key)) continue;
                        }
                    }
                    var total = edge_bytes;
                    if (step == .edge) {
                        const key_wire = try std.math.add(usize, 8, try std.math.add(usize, step.edge.key.kind.len, step.edge.key.key.len));
                        total = try std.math.add(usize, total, key_wire);
                    }
                    // Both work and wire boundaries stop before an unread physical
                    // record. No live edge, stale token or tombstone is skipped.
                    if (step == .paused or !try fits(byte_limit, used, try std.math.add(usize, row_bytes, total), .{ .key = ordinal, .position = position })) {
                        const advanced = if (step == .paused) step.paused.progressed else continuation != null and !std.mem.eql(u8, continuation.?, position);
                        if (emitted == 0 and edges.items.len == 0 and !advanced) return error.QueryTooComplex;
                        if (!try fits(byte_limit, used, try std.math.add(usize, row_bytes, edge_bytes), .{ .key = ordinal, .position = position })) {
                            if (emitted == 0) return error.ControlMessageTooLarge;
                            next = .{ .key = ordinal, .position = continuation };
                        } else {
                            row.edges = edges.items;
                            emitted += 1;
                            next = .{ .key = ordinal, .position = try out.dupe(u8, position) };
                        }
                        return .{ .allocator = a, .storage = owner, .rows = result[0..emitted], .next = next };
                    }
                    const key = step.edge.key;
                    const owned_key = Key{ .kind = try out.dupe(u8, key.kind), .key = try out.dupe(u8, key.key) };
                    if (request.distinct_edges) try emitted_edges.put(a, owned_key, {});
                    try edges.append(out, owned_key);
                    edge_bytes = total;
                }
            };
            row.edges = edges.items;
            used = try std.math.add(usize, used, try std.math.add(usize, row_bytes, edge_bytes));
            emitted += 1;
            next = after_row;
        }
    }
    return .{ .allocator = a, .storage = owner, .rows = result[0..emitted], .next = next };
}
fn identityRow(out: A, key: []const u8, entity: ?Generation.Entity) !Row {
    var row = Row{ .key = try out.dupe(u8, key) };
    if (entity) |found| row.incarnation = try out.dupe(u8, &found.anchor.metadata.incarnation);
    return row;
}
fn fits(limit: usize, used: usize, row_bytes: usize, cursor: ?Cursor) !bool {
    // Wire layout of `?Cursor`: 1B tag + (if present: 8B key + 1B opt-pos + (if pos: 4B len + pos.len)).
    const cursor_bytes: usize = if (cursor) |c|
        1 + 8 + 1 + (if (c.position) |p| try std.math.add(usize, 4, p.len) else 0)
    else
        1;
    const total = try std.math.add(usize, try std.math.add(usize, used, row_bytes), cursor_bytes);
    return total <= limit;
}

fn scopeCheck(request: Request) !void {
    if (request.distinct_edges and request.relation == null) return error.InvalidReadRequest;
    if (request.values.order.len != 0 or request.values.aggregates.len != 0) return error.InvalidReadRequest;
    for (request.keys, 0..) |key, i| {
        try execution.charge(key.len + 1);
        if (key.len == 0 or (i != 0 and !std.mem.lessThan(u8, request.keys[i - 1], key))) return error.InvalidReadRequest;
    }
    if (request.relation) |r| {
        if (r.field.len == 0 or !std.unicode.utf8ValidateSlice(r.field)) return error.InvalidReadRequest;
        if (r.kind) |kind| if (kind.len == 0 or !std.unicode.utf8ValidateSlice(kind)) return error.InvalidReadRequest;
    }
}

test "same-view target batch identities are opaque ordered bytes" {
    const first = [_]u8{ 0, 128 };
    const second = [_]u8{ 0, 255 };
    try scopeCheck(.{ .keys = &.{ &first, &second } });
    try std.testing.expectError(error.InvalidReadRequest, scopeCheck(.{ .keys = &.{ &second, &first } }));
    try std.testing.expectError(error.InvalidReadRequest, scopeCheck(.{ .keys = &.{ &first, &first } }));
}
