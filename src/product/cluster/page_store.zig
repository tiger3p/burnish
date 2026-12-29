//! HLC-native Snapshot-Bound Cursor Paging Registry (`docs/product/requirements.md L83`).
//!
//! Each open page cursor binds an unforgeable 32-byte CSPRNG token (`node_id || boot[0..8] || rand[16]`) to:
//! - the originating authenticated principal (`client`) and authorized kind scope
//! - the exact HLC snapshot timestamp `read_ts`, topology placement digest, immutable retained local
//!   `*Generation` pins, and canonical wire `Search` request (query, sort, score, relations, vector, analytics)
//! - monotonic page sequence (`1` = initial `SEARCH`, `2..` = `next_page`) with idempotent replay of the
//!   current sequence, duplicate in-flight joining, and conflict detection (`PageIdentityConflict` / `InvalidPageSequence`)
//! - bounded cardinality, strict `max_bytes` replay-body cap with LRU eviction, and hard wall-clock TTL
//!   enforced across lookup, join-wait, finish, and abort (`StaleCursor` on expiry/eviction/topology drift)
const std = @import("std");
const A = std.mem.Allocator;
const hlc = @import("../journal/hlc.zig");
const Generation = @import("../read/generation.zig").Generation;
const gw_config = @import("../gateway/configuration.zig");
const qt = @import("hlc_query_types.zig");
const PinnedShard = qt.PinnedShard;
const ShardWorker = @import("shard_worker.zig").ShardWorker;
const search_values = @import("../../protocol/search/values.zig");
const client_types = @import("../../protocol/client/types.zig");

pub const WorkerZeroHook = struct {
    context: *anyopaque,
    reap: *const fn (*anyopaque) void,
};

/// Maximum concurrent active page cursors per node (bounds pinned `*Generation` fanout).
pub const max_active_cursors: usize = 64;
/// Maximum lifetime of any page cursor (5 minutes; prevents unbounded snapshot pinning).
pub const max_page_lifetime_ns: u64 = 300 * std.time.ns_per_s;
/// Maximum total cached wire replay + frozen window bytes across all active cursors on a node (16 MiB).
pub const max_cached_bytes: usize = 16 * 1024 * 1024;

fn scalarSliceBytes(slice: []const ?search_values.Scalar) usize {
    var total: usize = slice.len * @sizeOf(?search_values.Scalar);
    for (slice) |item| {
        if (item) |sc| {
            if (sc == .bytes) total +|= sc.bytes.len;
        }
    }
    return total;
}

pub const FrozenWindow = struct {
    hits: []qt.SearchHit,
    agg_arena: ?*std.heap.ArenaAllocator = null,
    aggregates: []const search_values.AggregateResult = &.{},
    agg_tree_arena: ?*std.heap.ArenaAllocator = null,
    agg_tree: []const client_types.search_agg_tree.ResultNode = &.{},
    suggestions: []const search_values.SuggestResult = &.{},
    window: client_types.WindowReport,
    byte_estimate: usize = 0,

    fn estimateAggTreeBytes(nodes: []const client_types.search_agg_tree.ResultNode) usize {
        var total: usize = 0;
        for (nodes) |n| {
            total +|= @sizeOf(client_types.search_agg_tree.ResultNode) + n.name.len;
            if (n.after_key_hex) |hk| total +|= hk.len;
            switch (n.payload) {
                .buckets => |bs| {
                    for (bs) |b| {
                        total +|= @sizeOf(client_types.search_agg_tree.BucketResult);
                        total +|= estimateAggTreeBytes(b.children);
                    }
                },
                .top_hits => |hs| {
                    for (hs) |h| {
                        total +|= @sizeOf(client_types.search_agg_tree.TopHit) + h.kind.len + h.key.len;
                        if (h.source_json) |sj| total +|= sj.len;
                    }
                },
                .percentiles => |p| total +|= p.values.len * @sizeOf(client_types.search_agg_tree.PercentileValue),
                .scripted_metric => |sm| total +|= sm.state.len * @sizeOf(?f64),
                .nested => |nr| total +|= estimateAggTreeBytes(nr.children),
                .stats, .cardinality => {},
            }
            for (n.pipelines) |p| total +|= @sizeOf(client_types.search_agg_tree.PipelineResult) + p.name.len + p.values.len * @sizeOf(?f64);
        }
        return total;
    }

    pub fn estimateBytes(
        hits: []const qt.SearchHit,
        aggregates: []const search_values.AggregateResult,
        agg_tree: []const client_types.search_agg_tree.ResultNode,
        suggestions: []const search_values.SuggestResult,
    ) usize {
        var total: usize = @sizeOf(client_types.WindowReport);
        for (hits) |h| {
            total +|= @sizeOf(qt.SearchHit) + h.kind.len + h.key.len;
            total +|= scalarSliceBytes(h.sort);
            total +|= scalarSliceBytes(h.values);
            if (h.collapse_key) |ck| {
                if (ck == .bytes) total +|= ck.bytes.len;
            }
        }
        for (aggregates) |ag| {
            total +|= @sizeOf(search_values.AggregateResult) + ag.hll_registers.len;
            if (ag.min) |mn| {
                if (mn == .bytes) total +|= mn.bytes.len;
            }
            if (ag.max) |mx| {
                if (mx == .bytes) total +|= mx.bytes.len;
            }
            for (ag.terms) |tb| {
                total +|= @sizeOf(search_values.Bucket);
                if (tb.value == .bytes) total +|= tb.value.bytes.len;
            }
        }
        total +|= estimateAggTreeBytes(agg_tree);
        for (suggestions) |sg| {
            total +|= @sizeOf(search_values.SuggestResult) + sg.name.len;
            for (sg.options) |opt| {
                total +|= @sizeOf(search_values.Suggestion) + opt.text.len;
            }
        }
        return total;
    }

    pub fn deinit(self: *FrozenWindow, a: A) void {
        qt.freeSearchHits(a, self.hits);
        if (self.agg_arena) |ar| {
            ar.deinit();
            a.destroy(ar);
        }
        if (self.agg_tree_arena) |ar| {
            ar.deinit();
            a.destroy(ar);
        }
        self.* = undefined;
    }
};

/// Self-owned keyset pagination cursor boundary `(order_values, kind, key)` captured
/// from the last hit returned on the preceding page (`ZS-327`).
/// Passed into `ExecutionEnv.after` so subsequent `next_page` calls keep per-shard heaps,
/// wire RPC replies, and coordinator merges bounded at `O(page_size)` regardless of page depth.
pub const OwnedBoundary = struct {
    values: []?search_values.Scalar = &.{},
    kind: []u8 = &.{},
    key: []u8 = &.{},
    byte_estimate: usize = 0,

    pub fn fromHit(a: A, hit: qt.SearchHit, order: []const search_values.Order) !OwnedBoundary {
        const n: usize = if (order.len == 0) 1 else order.len;
        if (order.len != 0 and hit.sort.len != order.len) return error.InvalidReadResult;
        const vals = try a.alloc(?search_values.Scalar, n);
        var filled: usize = 0;
        errdefer {
            for (vals[0..filled]) |v| if (v) |sv| sv.deinit(a);
            a.free(vals);
        }
        if (order.len == 0) {
            vals[0] = .{ .real = @as(f128, hit.score) };
            filled = 1;
        } else {
            for (order, hit.sort, vals) |term, sv, *dst| {
                if (term.key == .score) {
                    dst.* = .{ .real = @as(f128, hit.score) };
                } else if (sv) |v| {
                    dst.* = try v.clone(a);
                } else {
                    dst.* = null;
                }
                filled += 1;
            }
        }
        const kind_copy = try a.dupe(u8, hit.kind);
        errdefer a.free(kind_copy);
        const key_copy = try a.dupe(u8, hit.key);
        const bytes = scalarSliceBytes(vals) +| kind_copy.len +| key_copy.len;
        return .{
            .values = vals,
            .kind = kind_copy,
            .key = key_copy,
            .byte_estimate = bytes,
        };
    }

    pub fn clone(self: OwnedBoundary, a: A) !OwnedBoundary {
        const vals = try a.alloc(?search_values.Scalar, self.values.len);
        var filled: usize = 0;
        errdefer {
            for (vals[0..filled]) |v| if (v) |sv| sv.deinit(a);
            a.free(vals);
        }
        for (self.values, vals) |sv, *dst| {
            dst.* = if (sv) |v| try v.clone(a) else null;
            filled += 1;
        }
        const kind_copy = try a.dupe(u8, self.kind);
        errdefer a.free(kind_copy);
        const key_copy = try a.dupe(u8, self.key);
        return .{
            .values = vals,
            .kind = kind_copy,
            .key = key_copy,
            .byte_estimate = self.byte_estimate,
        };
    }

    pub fn asBoundary(self: *const OwnedBoundary) search_values.Boundary {
        return .{
            .values = self.values,
            .kind = self.kind,
            .key = self.key,
        };
    }

    pub fn deinit(self: *OwnedBoundary, a: A) void {
        for (self.values) |v| if (v) |sv| sv.deinit(a);
        if (self.values.len != 0) a.free(self.values);
        if (self.kind.len != 0) a.free(self.kind);
        if (self.key.len != 0) a.free(self.key);
        self.* = undefined;
    }
};

pub const PageEntry = struct {
    allocator: A,
    refs: std.atomic.Value(usize) = .init(1),

    token: [32]u8,
    principal: []u8,
    kinds: [][]u8,
    relation_target_kinds: [][]u8,
    raw_request: []u8,

    read_ts: hlc.Timestamp,
    topology_digest: [32]u8,
    total_count: u64,
    pins: []PinnedShard,
    pinned_workers: []*ShardWorker = &.{},
    on_worker_zero: ?WorkerZeroHook = null,
    frozen_window: ?FrozenWindow = null,
    expires_at: i96,

    // Protected by `PageStore.lock`:
    last_used_at: i96,
    last_seq: u64 = 1,
    last_size: u64 = 0,
    next_offset: usize = 0,
    exhausted: bool = false,
    last_boundary: ?OwnedBoundary = null,
    last_response_body: []u8 = &.{},

    in_flight: bool = false,
    in_flight_seq: u64 = 0,
    in_flight_size: u64 = 0,
    in_flight_err: ?anyerror = null,
    closed: bool = false,
    cond: std.Io.Condition = .init,

    pub inline fn frozenBytes(self: *const PageEntry) usize {
        return if (self.frozen_window) |fw| fw.byte_estimate else 0;
    }

    pub inline fn boundaryBytes(self: *const PageEntry) usize {
        return if (self.last_boundary) |lb| lb.byte_estimate else 0;
    }

    pub inline fn totalCachedBytes(self: *const PageEntry) usize {
        return self.last_response_body.len +| self.frozenBytes() +| self.boundaryBytes();
    }

    pub fn retain(self: *PageEntry) *PageEntry {
        _ = self.refs.fetchAdd(1, .monotonic);
        return self;
    }

    pub fn release(self: *PageEntry) void {
        if (self.refs.fetchSub(1, .acq_rel) == 1) {
            const a = self.allocator;
            const hook = self.on_worker_zero;
            for (self.pins) |p| p.gen.release();
            if (self.pins.len != 0) a.free(self.pins);
            var hit_zero = false;
            for (self.pinned_workers) |w| {
                if (w.releaseRef()) hit_zero = true;
            }
            if (self.pinned_workers.len != 0) a.free(self.pinned_workers);
            if (self.frozen_window) |*fw| fw.deinit(a);
            if (self.last_boundary) |*lb| lb.deinit(a);
            for (self.kinds) |k| a.free(k);
            if (self.kinds.len != 0) a.free(self.kinds);
            for (self.relation_target_kinds) |k| a.free(k);
            if (self.relation_target_kinds.len != 0) a.free(self.relation_target_kinds);
            if (self.principal.len != 0) a.free(self.principal);
            if (self.raw_request.len != 0) a.free(self.raw_request);
            if (self.last_response_body.len != 0) a.free(self.last_response_body);
            a.destroy(self);
            if (hit_zero) {
                if (hook) |h| h.reap(h.context);
            }
        }
    }
};

pub const NextDecision = union(enum) {
    /// Idempotent replay (either cached or joined an identical in-flight page).
    /// Caller owns `body` and must free it with `store.allocator`.
    replay: []u8,
    /// Caller holds one retained ref on `entry` with `entry.in_flight == true`.
    /// Caller MUST call either `finishNextPage`/`finishNextPageWithBoundary` or `abortNextPage`
    /// before releasing, and MUST `deinit` `after` if non-null!
    execute: struct {
        entry: *PageEntry,
        skip: usize,
        size: u64,
        sequence: u64,
        exhausted: bool = false,
        after: ?OwnedBoundary = null,
    },
};

pub const PageStore = struct {
    allocator: A,
    io: std.Io,
    node_id: u64,
    boot: [16]u8,
    max_cursors: usize = max_active_cursors,
    max_bytes: usize = max_cached_bytes,

    lock: std.Io.Mutex = .init,
    cached_bytes: usize = 0,
    entries: std.AutoHashMapUnmanaged([32]u8, *PageEntry) = .empty,
    on_worker_zero: ?WorkerZeroHook = null,

    pub fn init(a: A, io: std.Io, node_id: u64, boot: [16]u8) PageStore {
        return .{
            .allocator = a,
            .io = io,
            .node_id = node_id,
            .boot = boot,
        };
    }

    /// Evict every open page cursor that pins `shard_id` (called on `unmountLocalShard`)
    /// so retired shards do not stay pinned for the 5-minute cursor TTL.
    pub fn evictShard(self: *PageStore, shard_id: u64) void {
        // Zero-alloc fixed stack batches ensure OOM can never leave stale page cursors
        // pinning an unmounted shard while still releasing entries outside `self.lock` (`ZS-484`).
        while (true) {
            var keys: [32][32]u8 = undefined;
            var key_n: usize = 0;
            var batch_entries: [32]*PageEntry = undefined;
            var entry_n: usize = 0;

            self.lock.lockUncancelable(self.io);
            var it = self.entries.iterator();
            while (it.next()) |kv| {
                const e = kv.value_ptr.*;
                var hits = false;
                for (e.pins) |p| {
                    if (p.shard_id == shard_id) {
                        hits = true;
                        break;
                    }
                }
                if (hits) {
                    keys[key_n] = kv.key_ptr.*;
                    key_n += 1;
                    if (key_n == keys.len) break;
                }
            }
            for (keys[0..key_n]) |k| {
                if (self.entries.fetchRemove(k)) |kv| {
                    kv.value.closed = true;
                    self.cached_bytes -|= kv.value.totalCachedBytes();
                    kv.value.cond.broadcast(self.io);
                    batch_entries[entry_n] = kv.value;
                    entry_n += 1;
                }
            }
            self.lock.unlock(self.io);

            for (batch_entries[0..entry_n]) |e| e.release();
            if (key_n < keys.len) break;
        }
    }

    pub fn deinit(self: *PageStore) void {
        var to_release: std.ArrayList(*PageEntry) = .empty;
        defer to_release.deinit(self.allocator);

        self.lock.lockUncancelable(self.io);
        var it = self.entries.valueIterator();
        while (it.next()) |ep| {
            ep.*.closed = true;
            ep.*.cond.broadcast(self.io);
            to_release.append(self.allocator, ep.*) catch ep.*.release();
        }
        self.entries.clearRetainingCapacity();
        self.entries.deinit(self.allocator);
        self.cached_bytes = 0;
        self.lock.unlock(self.io);

        for (to_release.items) |e| e.release();
    }

    pub const Stats = struct {
        active_cursors: usize,
        cached_bytes: usize,
    };

    /// Capture active cursor count and cached bytes atomically under one lock.
    pub fn stats(self: *PageStore) Stats {
        self.lock.lockUncancelable(self.io);
        defer self.lock.unlock(self.io);
        return .{
            .active_cursors = self.entries.count(),
            .cached_bytes = self.cached_bytes,
        };
    }

    pub fn activeCount(self: *PageStore) usize {
        self.lock.lockUncancelable(self.io);
        defer self.lock.unlock(self.io);
        return self.entries.count();
    }

    pub fn currentCachedBytes(self: *PageStore) usize {
        self.lock.lockUncancelable(self.io);
        defer self.lock.unlock(self.io);
        return self.cached_bytes;
    }

    fn parseToken(self: *const PageStore, token: []const u8) ![32]u8 {
        if (token.len != 32) return error.StaleCursor;
        const tok_node = std.mem.readInt(u64, token[0..8], .little);
        if (tok_node != self.node_id or !std.mem.eql(u8, token[8..16], self.boot[0..8])) {
            return error.StaleCursor;
        }
        return token[0..32].*;
    }

    /// Mint a fresh cryptographically unforgeable 32-byte cursor token
    /// (`node_id[8] || boot[0..8] || csprng_secret[16]`).
    pub fn reserveToken(self: *PageStore) ![32]u8 {
        var token: [32]u8 = undefined;
        std.mem.writeInt(u64, token[0..8], self.node_id, .little);
        @memcpy(token[8..16], self.boot[0..8]);
        try self.io.randomSecure(token[16..32]);
        return token;
    }

    /// Register a newly created cursor after page 1 succeeds.
    /// Takes ownership of `pins` (caller transfers slice + `*Generation` refs on success;
    /// on error caller remains responsible for releasing `pins`).
    pub fn register(
        self: *PageStore,
        token: [32]u8,
        principal_client: []const u8,
        kinds: []const []const u8,
        relation_target_kinds: []const []const u8,
        raw_request: []const u8,
        read_ts: hlc.Timestamp,
        topology_digest: [32]u8,
        total_count: u64,
        page_size: u64,
        first_page_hits: usize,
        first_response_body: []const u8,
        lifetime_ns: u64,
        pins: []PinnedShard,
    ) !void {
        return self.registerWithWindow(
            token,
            principal_client,
            kinds,
            relation_target_kinds,
            raw_request,
            read_ts,
            topology_digest,
            total_count,
            page_size,
            first_page_hits,
            first_response_body,
            lifetime_ns,
            pins,
            null,
        );
    }

    pub fn registerWithWindow(
        self: *PageStore,
        token: [32]u8,
        principal_client: []const u8,
        kinds: []const []const u8,
        relation_target_kinds: []const []const u8,
        raw_request: []const u8,
        read_ts: hlc.Timestamp,
        topology_digest: [32]u8,
        total_count: u64,
        page_size: u64,
        first_page_hits: usize,
        first_response_body: []const u8,
        lifetime_ns: u64,
        pins: []PinnedShard,
        frozen_window: ?FrozenWindow,
    ) !void {
        return self.registerWithWindowAndWorkers(
            token,
            principal_client,
            kinds,
            relation_target_kinds,
            raw_request,
            read_ts,
            topology_digest,
            total_count,
            page_size,
            first_page_hits,
            first_response_body,
            lifetime_ns,
            pins,
            &.{},
            frozen_window,
            null,
        );
    }

    pub fn registerWithWindowAndWorkers(
        self: *PageStore,
        token: [32]u8,
        principal_client: []const u8,
        kinds: []const []const u8,
        relation_target_kinds: []const []const u8,
        raw_request: []const u8,
        read_ts: hlc.Timestamp,
        topology_digest: [32]u8,
        total_count: u64,
        page_size: u64,
        first_page_hits: usize,
        first_response_body: []const u8,
        lifetime_ns: u64,
        pins: []PinnedShard,
        pinned_workers: []*ShardWorker,
        frozen_window: ?FrozenWindow,
        last_boundary: ?OwnedBoundary,
    ) !void {
        if (lifetime_ns == 0) return error.InvalidInput;
        if (page_size == 0) return error.InvalidPageSize;
        const frozen_sz: usize = if (frozen_window) |fw| fw.byte_estimate else 0;
        const bound_sz: usize = if (last_boundary) |lb| lb.byte_estimate else 0;
        const body_plus_frozen = std.math.add(usize, first_response_body.len, frozen_sz) catch return error.QueryAdmissionCapacity;
        const total_entry_bytes = std.math.add(usize, body_plus_frozen, bound_sz) catch return error.QueryAdmissionCapacity;
        if (total_entry_bytes > self.max_bytes) return error.QueryAdmissionCapacity;

        const a = self.allocator;
        const entry = try a.create(PageEntry);
        errdefer a.destroy(entry);

        const p_copy = try a.dupe(u8, principal_client);
        errdefer a.free(p_copy);

        const req_copy = try a.dupe(u8, raw_request);
        errdefer a.free(req_copy);

        const body_copy = try a.dupe(u8, first_response_body);
        errdefer a.free(body_copy);

        const kinds_copy = try a.alloc([]u8, kinds.len);
        var kinds_filled: usize = 0;
        errdefer {
            for (kinds_copy[0..kinds_filled]) |k| a.free(k);
            a.free(kinds_copy);
        }
        for (kinds, kinds_copy) |k, *dst| {
            dst.* = try a.dupe(u8, k);
            kinds_filled += 1;
        }

        const rel_copy = try a.alloc([]u8, relation_target_kinds.len);
        var rel_filled: usize = 0;
        errdefer {
            for (rel_copy[0..rel_filled]) |k| a.free(k);
            a.free(rel_copy);
        }
        for (relation_target_kinds, rel_copy) |k, *dst| {
            dst.* = try a.dupe(u8, k);
            rel_filled += 1;
        }

        const now = std.Io.Clock.awake.now(self.io).nanoseconds;
        const capped_ttl = @min(lifetime_ns, max_page_lifetime_ns);
        const expires_at = now + @as(i96, @intCast(capped_ttl));

        entry.* = .{
            .allocator = a,
            .token = token,
            .principal = p_copy,
            .kinds = kinds_copy,
            .relation_target_kinds = rel_copy,
            .raw_request = req_copy,
            .read_ts = read_ts,
            .topology_digest = topology_digest,
            .total_count = total_count,
            .pins = pins,
            .pinned_workers = pinned_workers,
            .on_worker_zero = self.on_worker_zero,
            .frozen_window = frozen_window,
            .expires_at = expires_at,
            .last_used_at = now,
            .last_seq = 1,
            .last_size = page_size,
            .next_offset = first_page_hits,
            .exhausted = first_page_hits < page_size,
            .last_boundary = last_boundary,
            .last_response_body = body_copy,
        };

        var evicted: std.ArrayList(*PageEntry) = .empty;
        defer {
            for (evicted.items) |e| e.release();
            evicted.deinit(a);
        }

        self.lock.lockUncancelable(self.io);
        self.sweepExpiredLocked(now, &evicted);

        while (self.entries.count() >= self.max_cursors or self.cached_bytes +| total_entry_bytes > self.max_bytes) {
            const victim = self.findLruIdleLocked(null) orelse {
                self.lock.unlock(self.io);
                // Detach caller-owned payloads before unwinding so caller retains ownership on error!
                entry.pins = &.{};
                entry.pinned_workers = &.{};
                entry.frozen_window = null;
                entry.last_boundary = null;
                return error.QueryAdmissionCapacity;
            };
            _ = self.entries.remove(victim.token);
            victim.closed = true;
            self.cached_bytes -|= victim.totalCachedBytes();
            victim.cond.broadcast(self.io);
            evicted.append(a, victim) catch victim.release();
        }

        const gop = self.entries.getOrPut(a, token) catch |err| {
            self.lock.unlock(self.io);
            entry.pins = &.{};
            entry.pinned_workers = &.{};
            entry.frozen_window = null;
            entry.last_boundary = null;
            return err;
        };
        if (gop.found_existing) {
            self.lock.unlock(self.io);
            entry.pins = &.{};
            entry.pinned_workers = &.{};
            entry.frozen_window = null;
            entry.last_boundary = null;
            return error.QueryAdmissionCapacity;
        }
        gop.value_ptr.* = entry;
        self.cached_bytes += total_entry_bytes;
        self.lock.unlock(self.io);
    }

    pub fn beginNextPage(
        self: *PageStore,
        token: []const u8,
        principal: gw_config.Principal,
        sequence: u64,
        size: u64,
        cancelled: *const std.atomic.Value(bool),
    ) !NextDecision {
        if (!principal.allowsAction(.read)) return error.Forbidden;
        if (sequence == 0 or size == 0) return error.InvalidPageSize;
        const key = try self.parseToken(token);

        var evicted: std.ArrayList(*PageEntry) = .empty;
        defer {
            for (evicted.items) |e| e.release();
            evicted.deinit(self.allocator);
        }

        self.lock.lockUncancelable(self.io);
        var locked = true;
        defer if (locked) self.lock.unlock(self.io);

        const now = std.Io.Clock.awake.now(self.io).nanoseconds;
        self.sweepExpiredLocked(now, &evicted);

        const entry = self.entries.get(key) orelse return error.StaleCursor;
        if (!std.crypto.timing_safe.eql([32]u8, entry.token, key)) return error.StaleCursor;
        if (entry.closed or now >= entry.expires_at) {
            if (!entry.in_flight) {
                if (self.entries.fetchRemove(key)) |kv| {
                    kv.value.closed = true;
                    self.cached_bytes -|= kv.value.totalCachedBytes();
                    evicted.append(self.allocator, kv.value) catch kv.value.release();
                }
            }
            return error.StaleCursor;
        }
        if (!principal.allowsAction(.read)) return error.Forbidden;
        if (!std.mem.eql(u8, entry.principal, principal.client)) return error.Forbidden;
        for (entry.kinds) |k| if (!principal.allows(.read, k)) return error.Forbidden;
        for (entry.relation_target_kinds) |k| if (!principal.allows(.read, k)) return error.Forbidden;

        // If another call is currently executing this cursor, either join (identical
        // sequence + size) or reject mismatched sequence/size immediately.
        if (entry.in_flight) {
            if (sequence != entry.in_flight_seq) return error.InvalidPageSequence;
            if (size != entry.in_flight_size) return error.PageIdentityConflict;
            const held = entry.retain();
            while (held.in_flight and held.in_flight_seq == sequence and !held.closed) {
                if (cancelled.load(.acquire)) {
                    self.lock.unlock(self.io);
                    locked = false;
                    held.release();
                    return error.Cancelled;
                }
                const cur_now = std.Io.Clock.awake.now(self.io).nanoseconds;
                if (cur_now >= held.expires_at) {
                    held.closed = true;
                    if (self.entries.fetchRemove(held.token)) |kv| {
                        self.cached_bytes -|= kv.value.totalCachedBytes();
                        evicted.append(self.allocator, kv.value) catch kv.value.release();
                    }
                    held.cond.broadcast(self.io);
                    self.lock.unlock(self.io);
                    locked = false;
                    held.release();
                    return error.StaleCursor;
                }
                const rem: u64 = @min(@as(u64, @intCast(held.expires_at - cur_now)), 50 * std.time.ns_per_ms);
                held.cond.waitTimeout(self.io, &self.lock, .{
                    .duration = .{ .raw = .fromNanoseconds(@intCast(rem)), .clock = .awake },
                }) catch {};
            }
            const cur_now = std.Io.Clock.awake.now(self.io).nanoseconds;
            if (held.closed or cur_now >= held.expires_at) {
                self.lock.unlock(self.io);
                locked = false;
                held.release();
                return error.StaleCursor;
            }
            if (held.last_seq > sequence) {
                self.lock.unlock(self.io);
                locked = false;
                held.release();
                return error.InvalidPageSequence;
            }
            if (held.last_seq == sequence and held.last_size == size) {
                held.last_used_at = cur_now;
                const copy = self.allocator.dupe(u8, held.last_response_body) catch |err| {
                    self.lock.unlock(self.io);
                    locked = false;
                    held.release();
                    return err;
                };
                self.lock.unlock(self.io);
                locked = false;
                held.release();
                return .{ .replay = copy };
            }
            if (held.in_flight_err) |err| {
                self.lock.unlock(self.io);
                locked = false;
                held.release();
                return err;
            }
            self.lock.unlock(self.io);
            locked = false;
            held.release();
            return error.StaleCursor;
        }

        // Idle cursor: check sequence state machine!
        if (sequence == entry.last_seq) {
            if (size != entry.last_size) return error.PageIdentityConflict;
            entry.last_used_at = now;
            const copy = try self.allocator.dupe(u8, entry.last_response_body);
            return .{ .replay = copy };
        }
        if (entry.last_seq == std.math.maxInt(u64) or sequence != entry.last_seq + 1) {
            return error.InvalidPageSequence;
        }

        // Clone `last_boundary` BEFORE flipping `in_flight = true` so OOM never wedges the cursor.
        const after_copy: ?OwnedBoundary = if (entry.last_boundary) |lb|
            try lb.clone(self.allocator)
        else
            null;

        entry.in_flight = true;
        entry.in_flight_seq = sequence;
        entry.in_flight_size = size;
        entry.in_flight_err = null;
        return .{ .execute = .{
            .entry = entry.retain(),
            .skip = entry.next_offset,
            .size = size,
            .sequence = sequence,
            .exhausted = entry.exhausted,
            .after = after_copy,
        } };
    }

    pub fn finishNextPage(
        self: *PageStore,
        entry: *PageEntry,
        sequence: u64,
        size: u64,
        hits_returned: usize,
        response_body: []const u8,
    ) !void {
        return self.finishNextPageWithBoundary(entry, sequence, size, hits_returned, response_body, null);
    }

    /// Commit a completed `next_page` execution atomically under `PageStore.lock`.
    /// Takes ownership of `next_boundary` ONLY on success; on any error caller retains ownership.
    pub fn finishNextPageWithBoundary(
        self: *PageStore,
        entry: *PageEntry,
        sequence: u64,
        size: u64,
        hits_returned: usize,
        response_body: []const u8,
        next_boundary: ?OwnedBoundary,
    ) !void {
        const new_bound_len: usize = if (next_boundary) |nb| nb.byte_estimate else 0;
        const proposed_new = std.math.add(usize, response_body.len, new_bound_len) catch return error.QueryAdmissionCapacity;
        if (proposed_new > self.max_bytes) return error.QueryAdmissionCapacity;
        const body_copy = try self.allocator.dupe(u8, response_body);
        errdefer self.allocator.free(body_copy);

        var evicted: std.ArrayList(*PageEntry) = .empty;
        defer {
            for (evicted.items) |e| e.release();
            evicted.deinit(self.allocator);
        }

        self.lock.lockUncancelable(self.io);
        defer self.lock.unlock(self.io);

        const now = std.Io.Clock.awake.now(self.io).nanoseconds;
        if (entry.closed or now >= entry.expires_at) {
            entry.closed = true;
            if (self.entries.fetchRemove(entry.token)) |kv| {
                self.cached_bytes -|= kv.value.totalCachedBytes();
                evicted.append(self.allocator, kv.value) catch kv.value.release();
            }
            entry.in_flight = false;
            entry.in_flight_err = error.StaleCursor;
            entry.cond.broadcast(self.io);
            return error.StaleCursor;
        }

        // Enforce strict global `max_bytes` cap by sweeping expired cursors and
        // evicting LRU idle OTHER cursors before accepting the new replay body + boundary!
        self.sweepExpiredLocked(now, &evicted);
        const old_body_len = entry.last_response_body.len;
        const replace_boundary = next_boundary != null;
        const old_bound_len: usize = if (replace_boundary) entry.boundaryBytes() else 0;
        const keep_bound_len: usize = if (replace_boundary) new_bound_len else entry.boundaryBytes();
        const self_new_total = std.math.add(usize, entry.frozenBytes() +| body_copy.len, keep_bound_len) catch return error.QueryAdmissionCapacity;
        if (self_new_total > self.max_bytes) return error.QueryAdmissionCapacity;

        const old_replaced = old_body_len +| old_bound_len;
        const new_replaced = body_copy.len +| new_bound_len;
        while ((self.cached_bytes -| old_replaced) +| new_replaced > self.max_bytes) {
            const victim = self.findLruIdleLocked(entry) orelse {
                // Leave `entry` unmutated so caller's `abortNextPage` clears `in_flight` cleanly!
                return error.QueryAdmissionCapacity;
            };
            _ = self.entries.remove(victim.token);
            victim.closed = true;
            self.cached_bytes -|= victim.totalCachedBytes();
            victim.cond.broadcast(self.io);
            evicted.append(self.allocator, victim) catch victim.release();
        }

        self.cached_bytes -|= old_replaced;
        if (old_body_len != 0) self.allocator.free(entry.last_response_body);
        entry.last_response_body = body_copy;
        if (replace_boundary) {
            if (entry.last_boundary) |*old_lb| old_lb.deinit(self.allocator);
            entry.last_boundary = next_boundary;
        }
        self.cached_bytes += new_replaced;
        entry.last_used_at = now;
        entry.last_seq = sequence;
        entry.last_size = size;
        entry.next_offset += hits_returned;
        if (hits_returned < size) entry.exhausted = true;
        entry.in_flight = false;
        entry.in_flight_err = null;
        entry.cond.broadcast(self.io);
    }

    pub fn abortNextPage(self: *PageStore, entry: *PageEntry, err: anyerror, close_cursor: bool) void {
        var removed: ?*PageEntry = null;
        self.lock.lockUncancelable(self.io);
        const now = std.Io.Clock.awake.now(self.io).nanoseconds;
        const expired = now >= entry.expires_at;
        entry.in_flight = false;
        entry.in_flight_err = if (expired) error.StaleCursor else err;
        if (close_cursor or expired) {
            entry.closed = true;
            if (self.entries.fetchRemove(entry.token)) |kv| {
                self.cached_bytes -|= kv.value.totalCachedBytes();
                removed = kv.value;
            }
        }
        entry.cond.broadcast(self.io);
        self.lock.unlock(self.io);
        if (removed) |r| r.release();
    }

    pub fn closePage(self: *PageStore, token: []const u8, principal: gw_config.Principal) !void {
        if (!principal.allowsAction(.read)) return error.Forbidden;
        const key = try self.parseToken(token);
        var evicted: std.ArrayList(*PageEntry) = .empty;
        defer {
            for (evicted.items) |e| e.release();
            evicted.deinit(self.allocator);
        }

        var removed: ?*PageEntry = null;
        self.lock.lockUncancelable(self.io);
        const now = std.Io.Clock.awake.now(self.io).nanoseconds;
        self.sweepExpiredLocked(now, &evicted);

        const entry = self.entries.get(key) orelse {
            self.lock.unlock(self.io);
            return error.StaleCursor;
        };
        if (!std.crypto.timing_safe.eql([32]u8, entry.token, key)) {
            self.lock.unlock(self.io);
            return error.StaleCursor;
        }
        if (!principal.allowsAction(.read) or !std.mem.eql(u8, entry.principal, principal.client)) {
            self.lock.unlock(self.io);
            return error.Forbidden;
        }
        if (self.entries.fetchRemove(key)) |kv| {
            kv.value.closed = true;
            self.cached_bytes -|= kv.value.totalCachedBytes();
            kv.value.cond.broadcast(self.io);
            removed = kv.value;
        }
        self.lock.unlock(self.io);
        if (removed) |r| r.release();
    }

    fn sweepExpiredLocked(self: *PageStore, now: i96, out: *std.ArrayList(*PageEntry)) void {
        while (true) {
            var expired_keys: [32][32]u8 = undefined;
            var n: usize = 0;
            var it = self.entries.iterator();
            while (it.next()) |kv| {
                const e = kv.value_ptr.*;
                if (!e.in_flight and (e.closed or now >= e.expires_at)) {
                    expired_keys[n] = kv.key_ptr.*;
                    n += 1;
                    if (n == expired_keys.len) break;
                }
            }
            for (expired_keys[0..n]) |ek| {
                if (self.entries.fetchRemove(ek)) |kv| {
                    kv.value.closed = true;
                    self.cached_bytes -|= kv.value.totalCachedBytes();
                    kv.value.cond.broadcast(self.io);
                    out.append(self.allocator, kv.value) catch kv.value.release();
                }
            }
            if (n < expired_keys.len) break;
        }
    }

    fn findLruIdleLocked(self: *PageStore, exclude: ?*PageEntry) ?*PageEntry {
        var best: ?*PageEntry = null;
        var it = self.entries.valueIterator();
        while (it.next()) |ep| {
            const e = ep.*;
            if (e == exclude or e.in_flight) continue;
            if (best == null or e.last_used_at < best.?.last_used_at) {
                best = e;
            }
        }
        return best;
    }
};

test "PageStore enforces principal, CSPRNG tokens, sequence, replay, max_bytes, close-race, and TTL" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    const boot: [16]u8 = @splat(0xAB);
    var store = PageStore.init(a, io, 7, boot);
    defer store.deinit();

    const p1 = gw_config.Principal{ .client = "alice", .kinds = &.{"article"} };
    const p2 = gw_config.Principal{ .client = "bob", .kinds = &.{"article"} };
    const p1_restricted = gw_config.Principal{ .client = "alice", .kinds = &.{"other"} };
    const topo: [32]u8 = @splat(0x11);
    var cancelled = std.atomic.Value(bool).init(false);

    const tok = try store.reserveToken();
    const tok_other = try store.reserveToken();
    try std.testing.expect(!std.mem.eql(u8, &tok, &tok_other));

    try store.register(
        tok,
        p1.client,
        &.{"article"},
        &.{},
        "raw-search-req",
        1000,
        topo,
        25,
        10,
        10,
        "page-1-wire",
        5 * std.time.ns_per_s,
        &.{},
    );
    try std.testing.expectEqual(@as(usize, 1), store.activeCount());

    // Wrong principal with exact token -> Forbidden; perturbed/guessed token -> StaleCursor (no oracle!)
    try std.testing.expectError(error.Forbidden, store.beginNextPage(&tok, p2, 2, 10, &cancelled));
    var guessed = tok;
    guessed[31] ^= 0x01;
    try std.testing.expectError(error.StaleCursor, store.beginNextPage(&guessed, p2, 2, 10, &cancelled));
    try std.testing.expectError(error.Forbidden, store.beginNextPage(&tok, p1_restricted, 2, 10, &cancelled));

    // Idempotent replay of seq=1 with matching size=10
    switch (try store.beginNextPage(&tok, p1, 1, 10, &cancelled)) {
        .replay => |b| {
            defer a.free(b);
            try std.testing.expectEqualStrings("page-1-wire", b);
        },
        .execute => return error.TestUnexpectedResult,
    }
    try std.testing.expectError(error.PageIdentityConflict, store.beginNextPage(&tok, p1, 1, 5, &cancelled));
    try std.testing.expectError(error.InvalidPageSequence, store.beginNextPage(&tok, p1, 3, 10, &cancelled));

    // Valid seq=2 -> execute at skip=10
    {
        const dec = try store.beginNextPage(&tok, p1, 2, 10, &cancelled);
        const exec = switch (dec) {
            .execute => |ex| ex,
            .replay => return error.TestUnexpectedResult,
        };
        defer exec.entry.release();
        try std.testing.expectEqual(@as(usize, 10), exec.skip);
        try store.finishNextPage(exec.entry, 2, 10, 10, "page-2-wire");
    }

    // Interleaved close_page while seq=3 is in-flight -> finishNextPage MUST return StaleCursor with 0 double-free!
    {
        const dec = try store.beginNextPage(&tok, p1, 3, 10, &cancelled);
        const exec = switch (dec) {
            .execute => |ex| ex,
            .replay => return error.TestUnexpectedResult,
        };
        defer exec.entry.release();
        try store.closePage(&tok, p1);
        try std.testing.expectEqual(@as(usize, 0), store.activeCount());
        try std.testing.expectError(error.StaleCursor, store.finishNextPage(exec.entry, 3, 10, 5, "page-3-wire"));
    }

    // Strict `max_bytes` enforcement inside `finishNextPage` + LRU eviction
    {
        var small_store = PageStore.init(a, io, 7, boot);
        defer small_store.deinit();
        small_store.max_bytes = 32;

        const t1 = try small_store.reserveToken();
        const t2 = try small_store.reserveToken();
        try small_store.register(t1, p1.client, &.{"article"}, &.{}, "r1", 100, topo, 10, 2, 2, "1234567890123456", 5 * std.time.ns_per_s, &.{});
        try small_store.register(t2, p1.client, &.{"article"}, &.{}, "r2", 100, topo, 10, 2, 2, "abcdefgh", 5 * std.time.ns_per_s, &.{});
        try std.testing.expectEqual(@as(usize, 24), small_store.currentCachedBytes());

        const dec = try small_store.beginNextPage(&t2, p1, 2, 2, &cancelled);
        const exec = switch (dec) {
            .execute => |ex| ex,
            .replay => return error.TestUnexpectedResult,
        };
        defer exec.entry.release();

        // Exceeds total `max_bytes = 32` -> rejected cleanly without mutating cursor
        try std.testing.expectError(error.QueryAdmissionCapacity, small_store.finishNextPage(exec.entry, 2, 2, 2, "012345678901234567890123456789012"));
        // Fits within `max_bytes = 32` by evicting idle LRU `t1` (28 <= 32)!
        try small_store.finishNextPage(exec.entry, 2, 2, 2, "0123456789012345678901234567");
        try std.testing.expectEqual(@as(usize, 1), small_store.activeCount());
        try std.testing.expectEqual(@as(usize, 28), small_store.currentCachedBytes());
        try std.testing.expectError(error.StaleCursor, small_store.beginNextPage(&t1, p1, 2, 2, &cancelled));
    }

    // Hard TTL expiry enforced during in-flight `finishNextPage`
    {
        const tok2 = try store.reserveToken();
        try store.register(tok2, p1.client, &.{"article"}, &.{}, "req2", 2000, topo, 5, 2, 2, "p1", 5 * std.time.ns_per_ms, &.{});
        const dec = try store.beginNextPage(&tok2, p1, 2, 2, &cancelled);
        const exec = switch (dec) {
            .execute => |ex| ex,
            .replay => return error.TestUnexpectedResult,
        };
        defer exec.entry.release();
        std.Io.sleep(io, .fromMilliseconds(10), .awake) catch {};
        try std.testing.expectError(error.StaleCursor, store.finishNextPage(exec.entry, 2, 2, 2, "p2"));
        try std.testing.expectEqual(@as(usize, 0), store.activeCount());
    }
}

test "ZS-327 PageStore OwnedBoundary lifecycle: keyset advance, replay, abort recovery, and max_bytes accounting" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    const boot: [16]u8 = @splat(0xCD);
    var store = PageStore.init(a, io, 9, boot);
    defer store.deinit();

    const p1 = gw_config.Principal{ .client = "alice", .kinds = &.{"item"} };
    const topo: [32]u8 = @splat(0x22);
    var cancelled = std.atomic.Value(bool).init(false);

    // 1. `OwnedBoundary.fromHit` for default score order (`order.len == 0`)
    var b_score = try OwnedBoundary.fromHit(a, .{
        .kind = "item",
        .key = "k-10",
        .score = 3.25,
    }, &.{});
    defer b_score.deinit(a);
    try std.testing.expectEqual(@as(usize, 1), b_score.values.len);
    try std.testing.expectEqual(@as(f128, 3.25), b_score.values[0].?.real);
    try std.testing.expectEqualStrings("item", b_score.kind);
    try std.testing.expectEqualStrings("k-10", b_score.key);

    // 2. `OwnedBoundary.fromHit` for multi-term order (`field`, `.score`, nullable `.bytes`)
    const order = [_]search_values.Order{
        .{ .key = .{ .value = .{ .field = 0 } }, .desc = true },
        .{ .key = .score, .desc = true },
        .{ .key = .{ .value = .{ .field = 1 } }, .desc = false, .missing_first = true },
    };
    const sort1 = [_]?search_values.Scalar{ .{ .bytes = "alpha" }, .{ .real = 1.5 }, null };
    var b1 = try OwnedBoundary.fromHit(a, .{
        .kind = "item",
        .key = "k-01",
        .score = 1.5,
        .sort = @constCast(&sort1),
    }, &order);
    var b1_transferred = false;
    defer if (!b1_transferred) b1.deinit(a);
    const b1_bytes = b1.byte_estimate;
    try std.testing.expect(b1_bytes > 0);

    const tok = try store.reserveToken();
    try store.registerWithWindowAndWorkers(
        tok,
        p1.client,
        &.{"item"},
        &.{},
        "req",
        500,
        topo,
        30,
        10,
        10,
        "p1-body",
        5 * std.time.ns_per_s,
        &.{},
        &.{},
        null,
        b1,
    );
    b1_transferred = true;
    try std.testing.expectEqual(@as(usize, "p1-body".len + b1_bytes), store.currentCachedBytes());

    // 3. `beginNextPage` returns cloned `after` matching Page 1 boundary; `abortNextPage` preserves it!
    {
        const dec = try store.beginNextPage(&tok, p1, 2, 10, &cancelled);
        const exec = switch (dec) {
            .execute => |ex| ex,
            .replay => return error.TestUnexpectedResult,
        };
        defer exec.entry.release();
        var after = exec.after.?;
        defer after.deinit(a);
        try std.testing.expectEqualStrings("k-01", after.key);
        try std.testing.expectEqualStrings("alpha", after.values[0].?.bytes);
        try std.testing.expectEqual(@as(f128, 1.5), after.values[1].?.real);
        try std.testing.expectEqual(@as(?search_values.Scalar, null), after.values[2]);
        // Simulate transient execution failure: boundary and offset must remain unchanged.
        store.abortNextPage(exec.entry, error.RemoteRpcFailed, false);
    }

    // 4. Retry `seq=2` receives the EXACT same `after` boundary, then advances on `finishNextPageWithBoundary`!
    {
        const dec = try store.beginNextPage(&tok, p1, 2, 10, &cancelled);
        const exec = switch (dec) {
            .execute => |ex| ex,
            .replay => return error.TestUnexpectedResult,
        };
        defer exec.entry.release();
        var after = exec.after.?;
        defer after.deinit(a);
        try std.testing.expectEqualStrings("k-01", after.key);

        const sort2 = [_]?search_values.Scalar{ .{ .bytes = "beta-longer" }, .{ .real = 0.75 }, .{ .signed = -42 } };
        var b2 = try OwnedBoundary.fromHit(a, .{
            .kind = "item",
            .key = "k-02",
            .score = 0.75,
            .sort = @constCast(&sort2),
        }, &order);
        var b2_transferred = false;
        defer if (!b2_transferred) b2.deinit(a);
        const b2_bytes = b2.byte_estimate;
        try store.finishNextPageWithBoundary(exec.entry, 2, 10, 10, "p2-body-xyz", b2);
        b2_transferred = true;
        try std.testing.expectEqual(@as(usize, "p2-body-xyz".len + b2_bytes), store.currentCachedBytes());
    }

    // 5. Idempotent replay of `seq=2` returns cached body without disturbing `last_boundary`
    switch (try store.beginNextPage(&tok, p1, 2, 10, &cancelled)) {
        .replay => |body| {
            defer a.free(body);
            try std.testing.expectEqualStrings("p2-body-xyz", body);
        },
        .execute => return error.TestUnexpectedResult,
    }

    // 6. `seq=3` sees advanced `b2` boundary; trailing empty finish (`next_boundary = null`) preserves `b2` and exact accounting!
    {
        const dec = try store.beginNextPage(&tok, p1, 3, 10, &cancelled);
        const exec = switch (dec) {
            .execute => |ex| ex,
            .replay => return error.TestUnexpectedResult,
        };
        defer exec.entry.release();
        var after = exec.after.?;
        defer after.deinit(a);
        try std.testing.expectEqualStrings("k-02", after.key);
        try std.testing.expectEqualStrings("beta-longer", after.values[0].?.bytes);
        try std.testing.expectEqual(@as(i128, -42), after.values[2].?.signed);
        const b2_bytes = after.byte_estimate;
        try store.finishNextPageWithBoundary(exec.entry, 3, 10, 0, "p3-empty", null);
        try std.testing.expectEqual(@as(usize, "p3-empty".len + b2_bytes), store.currentCachedBytes());
    }

    try store.closePage(&tok, p1);
    try std.testing.expectEqual(@as(usize, 0), store.currentCachedBytes());

    // 7. Strict `max_bytes` eviction & rollback with `OwnedBoundary` (0 leaks, 0 double-free)
    {
        var tight = PageStore.init(a, io, 9, boot);
        defer tight.deinit();

        var tb1 = try OwnedBoundary.fromHit(a, .{ .kind = "item", .key = "k1", .score = 1.0 }, &.{});
        var tb1_moved = false;
        defer if (!tb1_moved) tb1.deinit(a);
        const tb1_sz = tb1.byte_estimate;
        tight.max_bytes = tb1_sz + 16;

        // Exceeding `max_bytes` on `registerWithWindowAndWorkers` leaves caller owning `tb1` (0 double-free).
        const t_fail = try tight.reserveToken();
        try std.testing.expectError(
            error.QueryAdmissionCapacity,
            tight.registerWithWindowAndWorkers(t_fail, p1.client, &.{"item"}, &.{}, "r", 1, topo, 10, 5, 5, "01234567890123456789", 5 * std.time.ns_per_s, &.{}, &.{}, null, tb1),
        );
        try std.testing.expectEqual(@as(usize, 0), tight.currentCachedBytes());

        // Succeeds when within `max_bytes`
        const t1 = try tight.reserveToken();
        try tight.registerWithWindowAndWorkers(t1, p1.client, &.{"item"}, &.{}, "r1", 1, topo, 10, 5, 5, "body1", 5 * std.time.ns_per_s, &.{}, &.{}, null, tb1);
        tb1_moved = true;
        try std.testing.expectEqual(@as(usize, "body1".len + tb1_sz), tight.currentCachedBytes());

        // Registering a second cursor that overflows `max_bytes` evicts idle `t1` cleanly!
        var tb2 = try OwnedBoundary.fromHit(a, .{ .kind = "item", .key = "k2", .score = 2.0 }, &.{});
        var tb2_moved = false;
        defer if (!tb2_moved) tb2.deinit(a);
        const tb2_sz = tb2.byte_estimate;
        const t2 = try tight.reserveToken();
        try tight.registerWithWindowAndWorkers(t2, p1.client, &.{"item"}, &.{}, "r2", 2, topo, 10, 5, 5, "body2", 5 * std.time.ns_per_s, &.{}, &.{}, null, tb2);
        tb2_moved = true;
        try std.testing.expectEqual(@as(usize, 1), tight.activeCount());
        try std.testing.expectEqual(@as(usize, "body2".len + tb2_sz), tight.currentCachedBytes());

        // `finishNextPageWithBoundary` exceeding `max_bytes` leaves `t2` intact and caller owning `tb_big`
        const dec = try tight.beginNextPage(&t2, p1, 2, 5, &cancelled);
        const exec = switch (dec) {
            .execute => |ex| ex,
            .replay => return error.TestUnexpectedResult,
        };
        defer exec.entry.release();
        var after = exec.after.?;
        defer after.deinit(a);

        var tb_big = try OwnedBoundary.fromHit(a, .{ .kind = "item", .key = "k-very-long-key-overflowing-max-bytes-cap", .score = 1.5 }, &.{});
        defer tb_big.deinit(a);
        try std.testing.expectError(
            error.QueryAdmissionCapacity,
            tight.finishNextPageWithBoundary(exec.entry, 2, 5, 5, "body3", tb_big),
        );
        tight.abortNextPage(exec.entry, error.QueryAdmissionCapacity, false);
        try std.testing.expectEqual(@as(usize, "body2".len + tb2_sz), tight.currentCachedBytes());
    }
}
