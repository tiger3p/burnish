//! Authoritative Per-Shard State Machine (`BRSHD002` command / `BRSHARD4` streaming checkpoint).
//!
//! Invariant (`ARCH-MULTIRAFT §3` + `PROD-REQUIREMENTS`):
//! - Every entity lives on ONE shard (`shard_id`).
//! - Single-entity `PUT`/`PATCH`/`DELETE` (with full CAS: `expected_revision`,
//!   `expected_incarnation`, `existence`) AND shard-partitioned bulk `ingest`
//!   batches pass through the EXACT same `ShardState.apply()` path.
//! - Stores ONLY compact live entity metadata + 16-byte `BodyRef` into the shard's
//!   single canonical `BodyStore` (ZERO raw body duplication, ZERO permanent tombstones).
//! - Recreate after delete/TTL expiry deterministically mints a collision-free fresh
//!   `incarnation` via `(shard_id, key, hlc_ts, index, ord)` so stale CAS targeting
//!   a deleted entity never mutates its recreated successor (`ZS-355`).
const std = @import("std");
const A = std.mem.Allocator;
const codec = @import("../codec.zig");
const ids = @import("../source/identity.zig");
const t = @import("../consensus/types.zig");
const hlc = @import("../journal/hlc.zig");
const BodyStore = @import("body_store.zig").BodyStore;
const BodyRef = @import("body_store.zig").BodyRef;
const Sha256 = @import("../../protocol/sha256.zig").Sha256;
const Crc32 = @import("wimble_kernel").storage.checksum.Crc32;
const zstd = @import("../storage/zstd.zig");

pub const cmd_magic = "BRSHD002";
pub const checkpoint_v3_magic = "BRSHARD3";
pub const checkpoint_magic = "BRSHARD4";
pub const checkpoint_v4_header_bytes: usize = 64;
pub const checkpoint_v4_chunk_header_bytes: usize = 13;
pub const checkpoint_v4_eof_raw_bytes: usize = 52;
pub const default_checkpoint_chunk_bytes: usize = 4 * 1024 * 1024;
pub const max_checkpoint_chunk_bytes: usize = 64 * 1024 * 1024;
const max_legacy_v3_raw_bytes: u32 = 512 * 1024 * 1024;

pub const CheckpointWriteOptions = struct {
    chunk_target_bytes: usize = default_checkpoint_chunk_bytes,
};

pub const Op = enum(u8) {
    put = 1,
    patch = 2,
    delete = 3,
};

pub const Existence = enum(u8) {
    any = 0,
    missing = 1,
    present = 2,
};

pub const TtlMode = enum(u8) {
    inherit = 0,
    never = 1,
    expires_at_ms = 2,
    ttl_ms = 3,
};

pub const OutcomeTag = enum(u8) {
    applied = 1,
    rejected_existence = 2,
    rejected_revision = 3,
    rejected_incarnation = 4,
    rejected_conflict = 5,
    rejected_schema = 6,
    rejected_frozen = 7,
    rejected_invalid_input = 8,
};

pub const MutationItem = struct {
    op: Op,
    key: []const u8,
    request_id: []const u8,
    request_digest: [32]u8,
    existence: Existence = .any,
    expected_revision: ?[32]u8 = null,
    expected_incarnation: ?[32]u8 = null,
    /// Schema fingerprint this mutation was prepared against (verified in
    /// Shard-Raft apply order before touching `ShardState`/`BodyStore` so
    /// concurrent `BRSHDSCH` transitions produce a deterministic non-fatal
    /// `.rejected_schema` instead of fencing or bricking WAL replay).
    schema_fingerprint: ?[32]u8 = null,
    /// Canonical encoded body bytes (empty on `.delete`). Stored ONCE in `BodyStore`.
    body: []const u8 = &.{},
    /// Count of relation references carried inside `body` (for fast metrics/audit).
    ref_count: u32 = 0,
    /// Optional per-mutation TTL directive resolved deterministically at Raft `hlc_ts`.
    ttl_mode: TtlMode = .inherit,
    ttl_value_ms: u64 = 0,
    /// Internal-only flag set by the leader background TTL reaper so `.delete`
    /// reaps ONLY when the entity is still physically alive, logically expired at
    /// `commit_ms`, and matches `expected_revision`.
    is_ttl_reap: bool = false,
    /// Set ONLY on `append_ingest` bulk page items so interactive `mutate` /
    /// `by_query` / `ttl_reap` batches bypass `bulk_docs` buffering and advance
    /// `closed_ts` immediately even while an ingest session is concurrently open.
    is_bulk_ingest: bool = false,
};

pub const EntityMeta = struct {
    incarnation: [16]u8,
    revision: [32]u8,
    alive: bool,
    body_ref: BodyRef,
    ref_count: u32,
    expires_at_ms: u64 = 0,
    updated_hlc: hlc.Timestamp,
    updated_index: u64,
};

pub const IdempotencyRecord = struct {
    request_digest: [32]u8,
    tag: OutcomeTag,
    incarnation: [16]u8,
    revision: [32]u8,
    hlc_ts: hlc.Timestamp,
    shard_index: u64,
};

pub const ItemOutcome = struct {
    key: []const u8,
    request_id: []const u8,
    tag: OutcomeTag,
    /// True when satisfied from the idempotency cache (caller MUST NOT re-index
    /// or re-emit reverse deltas!).
    replayed: bool = false,
    incarnation: [16]u8,
    revision: [32]u8,
    hlc_ts: hlc.Timestamp,
    shard_index: u64,
    body_ref: BodyRef,
    expires_at_ms: u64 = 0,
};

/// Encode 1 or more mutations targeting `shard_id` (both interactive scalar
/// mutations and shard-partitioned bulk ingest pages use this single wire format).
pub fn encodeBatch(a: A, shard_id: u64, items: []const MutationItem) !*t.Buffer {
    var w = codec.Writer{ .allocator = a };
    defer w.deinit();
    try w.bytes.appendSlice(a, cmd_magic);
    try w.int(u64, shard_id);
    try w.int(u32, @intCast(items.len));
    for (items) |it| {
        try w.int(u8, @intFromEnum(it.op));
        try w.blob(it.key);
        try w.blob(it.request_id);
        try w.bytes.appendSlice(a, &it.request_digest);
        try w.int(u8, @intFromEnum(it.existence));
        try w.int(u8, @intFromBool(it.expected_revision != null));
        if (it.expected_revision) |rev| try w.bytes.appendSlice(a, &rev);
        try w.int(u8, @intFromBool(it.expected_incarnation != null));
        if (it.expected_incarnation) |inc| try w.bytes.appendSlice(a, &inc);
        try w.int(u8, @intFromBool(it.schema_fingerprint != null));
        if (it.schema_fingerprint) |fp| try w.bytes.appendSlice(a, &fp);
        try w.int(u32, it.ref_count);
        const ttl_flags: u8 = @intFromEnum(it.ttl_mode) |
            (if (it.is_ttl_reap) @as(u8, 0x80) else 0) |
            (if (it.is_bulk_ingest) @as(u8, 0x40) else 0);
        try w.int(u8, ttl_flags);
        if (it.ttl_mode == .expires_at_ms or it.ttl_mode == .ttl_ms) {
            try w.int(u64, it.ttl_value_ms);
        }
        try w.blob(it.body);
    }
    return t.Buffer.copy(a, w.bytes.items);
}

pub inline fn isShardPayload(bytes: []const u8) bool {
    return bytes.len >= cmd_magic.len and std.mem.eql(u8, bytes[0..cmd_magic.len], cmd_magic);
}

/// Zero-allocation single-source-of-truth streaming reader for `BRSHD002` mutation
/// batches (`S06#10`). All inspectors and `decodeBatch` share this exact wire grammar.
pub const BatchReader = struct {
    shard_id: u64,
    remaining: usize,
    r: codec.Reader,

    pub fn init(bytes: []const u8) !BatchReader {
        if (!isShardPayload(bytes)) return error.InvalidShardCommand;
        var r = codec.Reader{ .bytes = bytes[cmd_magic.len..] };
        const shard_id = try r.int(u64);
        const count = try r.count(8);
        return .{ .shard_id = shard_id, .remaining = count, .r = r };
    }

    pub fn next(self: *BatchReader) !?MutationItem {
        if (self.remaining == 0) return null;
        const op = std.enums.fromInt(Op, try self.r.int(u8)) orelse return error.InvalidShardCommand;
        const key = try self.r.blob();
        const request_id = try self.r.blob();
        const request_digest = (try self.r.take(32))[0..32].*;
        const existence = std.enums.fromInt(Existence, try self.r.int(u8)) orelse return error.InvalidShardCommand;
        const has_rev = try self.r.int(u8);
        const expected_revision: ?[32]u8 = if (has_rev != 0) (try self.r.take(32))[0..32].* else null;
        const has_inc = try self.r.int(u8);
        const expected_incarnation: ?[32]u8 = if (has_inc != 0) (try self.r.take(32))[0..32].* else null;
        const has_fp = try self.r.int(u8);
        const schema_fingerprint: ?[32]u8 = if (has_fp != 0) (try self.r.take(32))[0..32].* else null;
        const ref_count = try self.r.int(u32);
        const ttl_flags = try self.r.int(u8);
        if ((ttl_flags & 0x3c) != 0) return error.InvalidShardCommand;
        const ttl_mode = std.enums.fromInt(TtlMode, ttl_flags & 0x03) orelse return error.InvalidShardCommand;
        const is_ttl_reap = (ttl_flags & 0x80) != 0;
        const is_bulk_ingest = (ttl_flags & 0x40) != 0;
        if (is_ttl_reap and (op != .delete or expected_revision == null)) return error.InvalidShardCommand;
        const ttl_value_ms: u64 = if (ttl_mode == .expires_at_ms or ttl_mode == .ttl_ms) try self.r.int(u64) else 0;
        const body = try self.r.blob();
        self.remaining -= 1;
        return .{
            .op = op,
            .key = key,
            .request_id = request_id,
            .request_digest = request_digest,
            .existence = existence,
            .expected_revision = expected_revision,
            .expected_incarnation = expected_incarnation,
            .schema_fingerprint = schema_fingerprint,
            .ref_count = ref_count,
            .ttl_mode = ttl_mode,
            .ttl_value_ms = ttl_value_ms,
            .is_ttl_reap = is_ttl_reap,
            .is_bulk_ingest = is_bulk_ingest,
            .body = body,
        };
    }

    pub fn end(self: *BatchReader) !void {
        if (self.remaining != 0) return error.InvalidShardCommand;
        try self.r.end();
    }
};

/// Zero-allocation inspection of a `BRSHD002` batch: returns `true` iff the batch
/// contains at least one `.put` or `.patch` item (or is malformed). Returns `false`
/// ONLY when every item in the batch is a `.delete`, allowing `DELETE` mutations and
/// background TTL reaping to proceed during read-only disk `flood_stage`.
pub fn batchContainsNonDelete(bytes: []const u8) bool {
    if (!isShardPayload(bytes)) return false;
    var br = BatchReader.init(bytes) catch return true;
    while (br.next() catch return true) |it| {
        if (it.op != .delete) return true;
    }
    br.end() catch return true;
    return false;
}

/// Returns `true` when `bytes` is a valid `BRSHD002` batch carrying at least one `is_ttl_reap` item.
pub fn batchContainsTtlReap(bytes: []const u8) bool {
    if (!isShardPayload(bytes)) return false;
    var br = BatchReader.init(bytes) catch return false;
    var has_reap = false;
    while (br.next() catch return false) |it| {
        if (it.is_ttl_reap) has_reap = true;
    }
    br.end() catch return false;
    return has_reap;
}

/// Returns `true` iff `bytes` is a valid non-empty `BRSHD002` batch where every item has `is_bulk_ingest == true`.
pub fn batchIsBulkIngest(bytes: []const u8) bool {
    if (!isShardPayload(bytes)) return false;
    var br = BatchReader.init(bytes) catch return false;
    if (br.remaining == 0) return false;
    while (br.next() catch return false) |it| {
        if (!it.is_bulk_ingest) return false;
    }
    br.end() catch return false;
    return true;
}

/// Returns `true` iff `bytes` is a non-empty `BRSHD002` batch for `expected_shard_id`
/// containing only unconditional `PUT` items (`existence == .any`, no revision/incarnation
/// preconditions, empty `request_id`, non-TTL-reap) whose optional `schema_fingerprint`s
/// all equal `live_fp`. Used in `drainCommittedLocked` (exact Raft log order) to guarantee
/// a `durable_only` fast-ack can NEVER silently drop `.rejected_schema` or conditional items (`ZS-370`).
pub fn batchEligibleForDurableAck(bytes: []const u8, expected_shard_id: u64, live_fp: [32]u8) bool {
    if (!isShardPayload(bytes)) return false;
    var br = BatchReader.init(bytes) catch return false;
    if (br.shard_id != expected_shard_id or br.remaining == 0) return false;
    while (br.next() catch return false) |it| {
        if (it.op != .put or it.request_id.len != 0 or it.existence != .any or
            it.expected_revision != null or it.expected_incarnation != null or it.is_ttl_reap)
        {
            return false;
        }
        if (it.schema_fingerprint) |fp| {
            if (!std.mem.eql(u8, &fp, &live_fp)) return false;
        }
    }
    br.end() catch return false;
    return true;
}

/// Zero-copy decode of a `BRSHD002` batch (slices borrow `bytes`; caller frees `items`).
pub fn decodeBatch(a: A, bytes: []const u8) !struct { shard_id: u64, items: []MutationItem } {
    var br = try BatchReader.init(bytes);
    const items = try a.alloc(MutationItem, br.remaining);
    errdefer a.free(items);
    for (items) |*it| {
        it.* = (try br.next()).?;
    }
    try br.end();
    return .{ .shard_id = br.shard_id, .items = items };
}

pub const TtlHeapNode = struct {
    expires_at_ms: u64,
    key: []const u8,
};

const TtlEntry = struct {
    expires_at_ms: u64,
    heap_idx: usize,
};

/// Durable per-source-range monotonic floor recorded by watermark `BRSHDPRG`
/// (`ZS-358`): rejects any delayed/out-of-order `BRSHDREV` edge from
/// `(source_kind, [range_first, range_last])` strictly older than
/// `(before_hlc, before_index)` so deleted entities can never resurrect.
pub const ReversePurgeFloor = struct {
    source_kind: []u8,
    range_first: u64,
    range_last: u64,
    before_hlc: u64,
    before_index: u64,
};

pub const ShardState = struct {
    allocator: A,
    shard_id: u64,
    applied_index: u64 = 0,
    applied_term: u64 = 0,
    last_hlc: hlc.Timestamp = 0,
    live_count: u64 = 0,
    /// Durable replicated topology write-freeze barrier (`BRSHDFRZ`). Persisted in
    /// `shard.ckpt` so any newly elected leader or restarted voter preserves the
    /// freeze across Phase 2 Split/Merge cutover until explicitly unfrozen or retired.
    topology_frozen: bool = false,
    freeze_epoch: u64 = 0,
    entities: std.StringHashMapUnmanaged(EntityMeta) = .empty,
    /// 1:1 indexed binary min-heap tracking ONLY live entities with `expires_at_ms > 0`.
    /// Keys borrow live slices owned by `self.entities` and are removed synchronously in
    /// O(log N) before `self.entities` frees a deleted key (zero dangling pointers, zero bloat).
    ttl_deadlines: std.StringHashMapUnmanaged(TtlEntry) = .empty,
    ttl_heap: std.ArrayList(TtlHeapNode) = .empty,
    idempotency: std.StringHashMapUnmanaged(IdempotencyRecord) = .empty,
    /// Ring buffer for O(1) bounded idempotency retention (evicts oldest once > max_idempotency).
    idempotency_order: std.ArrayList([]const u8) = .empty,
    idempotency_head: usize = 0,
    max_idempotency: usize = 65_536,
    /// Durable per-source-range monotonic purge floors committed by watermark `BRSHDPRG` (`ZS-358`).
    reverse_purge_floors: std.ArrayList(ReversePurgeFloor) = .empty,

    pub fn init(a: A, shard_id: u64) ShardState {
        return .{ .allocator = a, .shard_id = shard_id };
    }

    pub fn deinit(self: *ShardState) void {
        self.ttl_heap.deinit(self.allocator);
        self.ttl_deadlines.deinit(self.allocator);
        var eit = self.entities.keyIterator();
        while (eit.next()) |k| self.allocator.free(k.*);
        self.entities.deinit(self.allocator);

        var iit = self.idempotency.keyIterator();
        while (iit.next()) |k| self.allocator.free(k.*);
        self.idempotency.deinit(self.allocator);
        self.idempotency_order.deinit(self.allocator);

        for (self.reverse_purge_floors.items) |f| self.allocator.free(f.source_kind);
        self.reverse_purge_floors.deinit(self.allocator);
        self.* = undefined;
    }

    pub fn recordReversePurgeFloor(
        self: *ShardState,
        source_kind: []const u8,
        range_first: u64,
        range_last: u64,
        before_hlc: u64,
        before_index: u64,
    ) !void {
        if (source_kind.len == 0 or (before_hlc == 0 and before_index == 0)) return;
        for (self.reverse_purge_floors.items) |*f| {
            if (std.mem.eql(u8, f.source_kind, source_kind) and
                f.range_first == range_first and
                f.range_last == range_last)
            {
                const newer = (before_hlc > f.before_hlc) or
                    (before_hlc == f.before_hlc and before_index > f.before_index);
                if (newer) {
                    f.before_hlc = before_hlc;
                    f.before_index = before_index;
                }
                return;
            }
        }
        const sk = try self.allocator.dupe(u8, source_kind);
        errdefer self.allocator.free(sk);
        try self.reverse_purge_floors.append(self.allocator, .{
            .source_kind = sk,
            .range_first = range_first,
            .range_last = range_last,
            .before_hlc = before_hlc,
            .before_index = before_index,
        });
    }

    pub fn clearReversePurgeFloorsForKind(self: *ShardState, source_kind: []const u8) void {
        var write_i: usize = 0;
        for (self.reverse_purge_floors.items) |f| {
            if (std.mem.eql(u8, f.source_kind, source_kind)) {
                self.allocator.free(f.source_kind);
            } else {
                self.reverse_purge_floors.items[write_i] = f;
                write_i += 1;
            }
        }
        self.reverse_purge_floors.items.len = write_i;
    }

    pub fn isBelowReversePurgeFloor(
        self: *const ShardState,
        source_kind: []const u8,
        source_key: []const u8,
        source_hlc: u64,
        source_index: u64,
    ) bool {
        if (self.reverse_purge_floors.items.len == 0) return false;
        if (source_hlc == 0 and source_index == 0) return false;
        var hashed: ?u64 = null;
        for (self.reverse_purge_floors.items) |f| {
            if (!std.mem.eql(u8, f.source_kind, source_kind)) continue;
            const older = (source_hlc < f.before_hlc) or
                (source_hlc == f.before_hlc and source_index < f.before_index);
            if (!older) continue;
            if (f.range_first == 0 and f.range_last == std.math.maxInt(u64)) return true;
            const h = hashed orelse blk_h: {
                const digest = ids.entityDigest(.{ .kind = source_kind, .key = source_key }) catch return false;
                const val = std.mem.readInt(u64, digest[0..8], .big);
                hashed = val;
                break :blk_h val;
            };
            if (h >= f.range_first and h <= f.range_last) return true;
        }
        return false;
    }

    pub fn ensureTtlCapacity(self: *ShardState, extra: usize) !void {
        try self.ttl_deadlines.ensureUnusedCapacity(self.allocator, @intCast(extra));
        try self.ttl_heap.ensureUnusedCapacity(self.allocator, extra);
    }

    fn ttlSwap(self: *ShardState, i: usize, j: usize) void {
        const tmp = self.ttl_heap.items[i];
        self.ttl_heap.items[i] = self.ttl_heap.items[j];
        self.ttl_heap.items[j] = tmp;
        self.ttl_deadlines.getPtr(self.ttl_heap.items[i].key).?.heap_idx = i;
        self.ttl_deadlines.getPtr(self.ttl_heap.items[j].key).?.heap_idx = j;
    }

    fn ttlSiftUp(self: *ShardState, start_idx: usize) usize {
        var idx = start_idx;
        while (idx > 0) {
            const parent = (idx - 1) / 2;
            if (self.ttl_heap.items[idx].expires_at_ms >= self.ttl_heap.items[parent].expires_at_ms) break;
            self.ttlSwap(idx, parent);
            idx = parent;
        }
        return idx;
    }

    fn ttlSiftDown(self: *ShardState, start_idx: usize) void {
        var idx = start_idx;
        const n = self.ttl_heap.items.len;
        while (true) {
            const left = idx * 2 + 1;
            if (left >= n) break;
            var smallest = left;
            const right = left + 1;
            if (right < n and self.ttl_heap.items[right].expires_at_ms < self.ttl_heap.items[left].expires_at_ms) {
                smallest = right;
            }
            if (self.ttl_heap.items[idx].expires_at_ms <= self.ttl_heap.items[smallest].expires_at_ms) break;
            self.ttlSwap(idx, smallest);
            idx = smallest;
        }
    }

    pub fn recordTtlDeadlineAssumeCapacity(self: *ShardState, stable_key: []const u8, alive: bool, expires_at_ms: u64) void {
        if (alive and expires_at_ms > 0) {
            if (self.ttl_deadlines.getPtr(stable_key)) |cur| {
                const old_exp = cur.expires_at_ms;
                if (old_exp == expires_at_ms) return;
                cur.expires_at_ms = expires_at_ms;
                const idx = cur.heap_idx;
                self.ttl_heap.items[idx].expires_at_ms = expires_at_ms;
                if (expires_at_ms < old_exp) {
                    _ = self.ttlSiftUp(idx);
                } else {
                    self.ttlSiftDown(idx);
                }
            } else {
                const idx = self.ttl_heap.items.len;
                self.ttl_heap.appendAssumeCapacity(.{
                    .expires_at_ms = expires_at_ms,
                    .key = stable_key,
                });
                self.ttl_deadlines.putAssumeCapacity(stable_key, .{
                    .expires_at_ms = expires_at_ms,
                    .heap_idx = idx,
                });
                _ = self.ttlSiftUp(idx);
            }
        } else {
            if (self.ttl_deadlines.fetchRemove(stable_key)) |kv| {
                const idx = kv.value.heap_idx;
                const last_idx = self.ttl_heap.items.len - 1;
                if (idx != last_idx) {
                    const moved = self.ttl_heap.items[last_idx];
                    self.ttl_heap.items[idx] = moved;
                    self.ttl_deadlines.getPtr(moved.key).?.heap_idx = idx;
                    self.ttl_heap.items.len = last_idx;
                    const after_up = self.ttlSiftUp(idx);
                    self.ttlSiftDown(after_up);
                } else {
                    self.ttl_heap.items.len = last_idx;
                }
            }
        }
    }

    pub fn minExpiresAtMs(self: *const ShardState) u64 {
        if (self.ttl_heap.items.len == 0) return std.math.maxInt(u64);
        return self.ttl_heap.items[0].expires_at_ms;
    }

    pub const ExpiredCandidate = struct {
        key: []u8,
        revision: [32]u8,
    };

    /// Collect up to `limit` expired entities (`expires_at_ms <= now_ms`) in oldest-first
    /// order in O(B log B) WITHOUT mutating `self.ttl_heap` or `self.ttl_deadlines` (OOM-safe).
    pub fn collectExpiredCandidates(self: *const ShardState, a: A, now_ms: u64, limit: usize, out: *std.ArrayList(ExpiredCandidate)) !bool {
        const nodes = self.ttl_heap.items;
        if (nodes.len == 0 or nodes[0].expires_at_ms > now_ms) return false;
        const FrontierCtx = struct {
            nodes: []const TtlHeapNode,
            fn order(ctx: @This(), x: usize, y: usize) std.math.Order {
                const ord = std.math.order(ctx.nodes[x].expires_at_ms, ctx.nodes[y].expires_at_ms);
                return if (ord != .eq) ord else std.math.order(x, y);
            }
        };
        var frontier = std.PriorityQueue(usize, FrontierCtx, FrontierCtx.order).initContext(.{ .nodes = nodes });
        defer frontier.deinit(a);
        try frontier.push(a, 0);

        while (frontier.pop()) |idx| {
            const node = nodes[idx];
            if (out.items.len >= limit) return true;
            if (self.entities.get(node.key)) |em| {
                if (em.alive and em.expires_at_ms > 0 and em.expires_at_ms <= now_ms) {
                    const kdup = try a.dupe(u8, node.key);
                    errdefer a.free(kdup);
                    try out.append(a, .{
                        .key = kdup,
                        .revision = em.revision,
                    });
                }
            }
            const left = idx * 2 + 1;
            if (left < nodes.len and nodes[left].expires_at_ms <= now_ms) {
                try frontier.push(a, left);
            }
            const right = left + 1;
            if (right < nodes.len and nodes[right].expires_at_ms <= now_ms) {
                try frontier.push(a, right);
            }
        }
        return false;
    }

    /// Deterministically apply one committed `Shard-Raft` entry (`BRSHD002`),
    /// writing accepted entity bodies ONCE into `bodies` and returning per-item outcomes.
    pub fn apply(
        self: *ShardState,
        index: u64,
        term: u64,
        hlc_ts: hlc.Timestamp,
        payload: []const u8,
        bodies: *BodyStore,
        out_outcomes: *std.ArrayList(ItemOutcome),
    ) !void {
        if (index <= self.applied_index) return;
        if (!isShardPayload(payload)) return error.CorruptShardCommand;
        var r = codec.Reader{ .bytes = payload[cmd_magic.len..] };
        const target_shard = try r.int(u64);
        if (target_shard != self.shard_id) return error.WrongShardCommand;
        const count = try r.count(43);

        for (0..count) |item_ord| {
            const op = std.enums.fromInt(Op, try r.int(u8)) orelse return error.CorruptShardCommand;
            const key = try r.blob();
            const req_id = try r.blob();
            const req_digest = (try r.take(32))[0..32].*;
            const existence = std.enums.fromInt(Existence, try r.int(u8)) orelse return error.CorruptShardCommand;
            const has_rev = (try r.int(u8)) != 0;
            const exp_rev: ?[32]u8 = if (has_rev) (try r.take(32))[0..32].* else null;
            const has_inc = (try r.int(u8)) != 0;
            const exp_inc: ?[32]u8 = if (has_inc) (try r.take(32))[0..32].* else null;
            const has_fp = (try r.int(u8)) != 0;
            const schema_fp: ?[32]u8 = if (has_fp) (try r.take(32))[0..32].* else null;
            const ref_count = try r.int(u32);
            const ttl_flags = try r.int(u8);
            if ((ttl_flags & 0x3c) != 0) return error.CorruptShardCommand;
            const ttl_mode = std.enums.fromInt(TtlMode, ttl_flags & 0x03) orelse return error.CorruptShardCommand;
            const is_ttl_reap = (ttl_flags & 0x80) != 0;
            const is_bulk_ingest = (ttl_flags & 0x40) != 0;
            if (is_ttl_reap and (op != .delete or exp_rev == null)) return error.CorruptShardCommand;
            const ttl_value_ms: u64 = if (ttl_mode == .expires_at_ms or ttl_mode == .ttl_ms) try r.int(u64) else 0;
            const body = try r.blob();

            _ = try self.applySingleItem(index, item_ord, hlc_ts, .{
                .op = op,
                .key = key,
                .request_id = req_id,
                .request_digest = req_digest,
                .existence = existence,
                .expected_revision = exp_rev,
                .expected_incarnation = exp_inc,
                .schema_fingerprint = schema_fp,
                .ref_count = ref_count,
                .ttl_mode = ttl_mode,
                .ttl_value_ms = ttl_value_ms,
                .is_ttl_reap = is_ttl_reap,
                .is_bulk_ingest = is_bulk_ingest,
                .body = body,
            }, bodies, out_outcomes);
        }
        try r.end();
        self.finishBatch(index, term, hlc_ts);
    }

    /// Deterministically apply one decoded `MutationItem` inside Raft log `index`
    /// (allowing `ShardWorker` to resolve sequential intra-batch `PUT`/`PATCH`es
    /// against live `BodyStore` state without double-decoding or re-encoding!).
    /// Pure read-only precondition check (`existence`, `patch` liveness, `expected_incarnation`,
    /// `expected_revision`, `is_ttl_reap`) over an already-fetched `existing` entity metadata
    /// without redundant hash lookups or mutating `ShardState`/`BodyStore`.
    pub fn checkPreconditionsForEntity(existing: ?EntityMeta, item: MutationItem, commit_ms: u64) ?OutcomeTag {
        const phys_alive = if (existing) |e| e.alive else false;
        const expired_now = if (existing) |e| (e.alive and e.expires_at_ms != 0 and e.expires_at_ms <= commit_ms) else false;
        const is_alive = phys_alive and !expired_now;

        if (item.is_ttl_reap) {
            if (!phys_alive or !expired_now) return .rejected_existence;
            const want_rev = item.expected_revision orelse return .rejected_revision;
            if (!std.mem.eql(u8, &existing.?.revision, &want_rev)) return .rejected_revision;
            return null;
        }
        switch (item.existence) {
            .any => {},
            .missing => if (is_alive) return .rejected_existence,
            .present => if (!is_alive) return .rejected_existence,
        }
        if (item.op == .patch and !is_alive) return .rejected_existence;
        if (item.expected_incarnation) |want_inc32| {
            if (!is_alive) return .rejected_incarnation;
            var cur_inc32: [32]u8 = @splat(0);
            @memcpy(cur_inc32[0..16], &existing.?.incarnation);
            if (!std.mem.eql(u8, &cur_inc32, &want_inc32)) return .rejected_incarnation;
        }
        if (item.expected_revision) |want_rev| {
            if (!is_alive or !std.mem.eql(u8, &existing.?.revision, &want_rev)) return .rejected_revision;
        }
        return null;
    }

    /// Deterministically reject one item with `.rejected_invalid_input` (recording idempotency
    /// without mutating `entities`, `live_count`, `ttl_heap`, or `BodyStore`).
    pub fn rejectInvalidInput(
        self: *ShardState,
        index: u64,
        hlc_ts: hlc.Timestamp,
        item: MutationItem,
        out_outcomes: *std.ArrayList(ItemOutcome),
    ) !ItemOutcome {
        const existing = self.entities.get(item.key);
        const cur_inc: [16]u8 = if (existing) |e| e.incarnation else @splat(0);
        const cur_rev: [32]u8 = if (existing) |e| e.revision else @splat(0);
        if (item.request_id.len != 0) try self.recordIdempotency(item.request_id, .{
            .request_digest = item.request_digest,
            .tag = .rejected_invalid_input,
            .incarnation = cur_inc,
            .revision = cur_rev,
            .hlc_ts = hlc_ts,
            .shard_index = index,
        });
        const oc = ItemOutcome{
            .key = item.key,
            .request_id = item.request_id,
            .tag = .rejected_invalid_input,
            .replayed = false,
            .incarnation = cur_inc,
            .revision = cur_rev,
            .hlc_ts = hlc_ts,
            .shard_index = index,
            .body_ref = if (existing) |e| e.body_ref else BodyRef.empty,
            .expires_at_ms = if (existing) |e| e.expires_at_ms else 0,
        };
        try out_outcomes.append(self.allocator, oc);
        return oc;
    }

    pub fn applySingleItem(
        self: *ShardState,
        index: u64,
        item_ord: usize,
        hlc_ts: hlc.Timestamp,
        item: MutationItem,
        bodies: *BodyStore,
        out_outcomes: *std.ArrayList(ItemOutcome),
    ) !ItemOutcome {
        const key = item.key;
        const req_id = item.request_id;
        const req_digest = item.request_digest;
        const commit_ms = hlc.physicalMs(hlc_ts);

        // 1. Idempotency check (`PROD-REQUIREMENTS:25`).
        if (req_id.len != 0) {
            if (self.idempotency.get(req_id)) |prev| {
                const tag: OutcomeTag = if (std.mem.eql(u8, &prev.request_digest, &req_digest)) prev.tag else .rejected_conflict;
                const ent_opt = self.entities.get(key);
                const oc = ItemOutcome{
                    .key = key,
                    .request_id = req_id,
                    .tag = tag,
                    .replayed = true,
                    .incarnation = prev.incarnation,
                    .revision = prev.revision,
                    .hlc_ts = prev.hlc_ts,
                    .shard_index = prev.shard_index,
                    .body_ref = if (ent_opt) |e| e.body_ref else BodyRef.empty,
                    .expires_at_ms = if (ent_opt) |e| e.expires_at_ms else 0,
                };
                try out_outcomes.append(self.allocator, oc);
                return oc;
            }
        }

        // 2. Existence / CAS / Incarnation check (`PROD-REQUIREMENTS:24` + `ZS-297` TTL).
        const existing_entry = self.entities.getEntry(key);
        const existing: ?*EntityMeta = if (existing_entry) |en| en.value_ptr else null;
        const phys_alive = if (existing) |e| e.alive else false;
        const expired_now = if (existing) |e| (e.alive and e.expires_at_ms != 0 and e.expires_at_ms <= commit_ms) else false;
        const is_alive = phys_alive and !expired_now;

        const reject: ?OutcomeTag = checkPreconditionsForEntity(if (existing) |e| e.* else null, item, commit_ms);

        if (reject) |rtag| {
            const cur_inc: [16]u8 = if (existing) |e| e.incarnation else @splat(0);
            const cur_rev: [32]u8 = if (existing) |e| e.revision else @splat(0);
            if (req_id.len != 0) try self.recordIdempotency(req_id, .{
                .request_digest = req_digest,
                .tag = rtag,
                .incarnation = cur_inc,
                .revision = cur_rev,
                .hlc_ts = hlc_ts,
                .shard_index = index,
            });
            const oc = ItemOutcome{
                .key = key,
                .request_id = req_id,
                .tag = rtag,
                .replayed = false,
                .incarnation = cur_inc,
                .revision = cur_rev,
                .hlc_ts = hlc_ts,
                .shard_index = index,
                .body_ref = if (existing) |e| e.body_ref else BodyRef.empty,
                .expires_at_ms = if (existing) |e| e.expires_at_ms else 0,
            };
            try out_outcomes.append(self.allocator, oc);
            return oc;
        }

        // 3. Apply mutation atomically and persist canonical body ONCE to `BodyStore`.
        const resolved_expires_at_ms: u64 = if (item.op == .delete)
            0
        else switch (item.ttl_mode) {
            .inherit => if (item.op == .patch and is_alive) existing.?.expires_at_ms else 0,
            .never => 0,
            .expires_at_ms => item.ttl_value_ms,
            .ttl_ms => commit_ms +| item.ttl_value_ms,
        };
        if (item.op != .delete and resolved_expires_at_ms > 0) {
            try self.ensureTtlCapacity(1);
        }

        const new_inc: [16]u8 = if (item.op == .delete)
            (if (existing) |e| e.incarnation else deriveIncarnation(self.shard_id, key, hlc_ts, index, item_ord))
        else if (is_alive)
            existing.?.incarnation
        else
            // Fresh creation OR recreate-after-delete/expiry ALWAYS mints a brand-new incarnation!
            deriveIncarnation(self.shard_id, key, hlc_ts, index, item_ord);

        const new_rev = deriveRevision(self.shard_id, key, new_inc, hlc_ts, index, item_ord);
        const new_ref: BodyRef = if (item.op == .delete) BodyRef.empty else try bodies.append(item.body);

        if (existing_entry) |en| {
            const e = en.value_ptr;
            const stable_key = en.key_ptr.*;
            if (item.op == .delete) {
                if (e.alive) self.live_count -|= 1;
                // Remove from indexed TTL heap BEFORE freeing `stable_key` via `fetchRemove`
                // so deleted & TTL-reaped entities leave zero tombstones in RAM or `shard.ckpt` (`ZS-355`).
                self.recordTtlDeadlineAssumeCapacity(stable_key, false, 0);
                const removed = self.entities.fetchRemove(stable_key).?;
                self.allocator.free(removed.key);
            } else {
                if (!e.alive) self.live_count += 1;
                e.alive = true;
                e.incarnation = new_inc;
                e.body_ref = new_ref;
                e.ref_count = item.ref_count;
                e.expires_at_ms = resolved_expires_at_ms;
                e.revision = new_rev;
                e.updated_hlc = hlc_ts;
                e.updated_index = index;
                self.recordTtlDeadlineAssumeCapacity(stable_key, true, resolved_expires_at_ms);
            }
        } else if (item.op != .delete) {
            // Never insert permanent tombstones when deleting keys that never existed!
            const key_copy = try self.allocator.dupe(u8, key);
            errdefer self.allocator.free(key_copy);
            try self.entities.put(self.allocator, key_copy, .{
                .incarnation = new_inc,
                .revision = new_rev,
                .alive = true,
                .body_ref = new_ref,
                .ref_count = item.ref_count,
                .expires_at_ms = resolved_expires_at_ms,
                .updated_hlc = hlc_ts,
                .updated_index = index,
            });
            self.live_count += 1;
            self.recordTtlDeadlineAssumeCapacity(key_copy, true, resolved_expires_at_ms);
        }

        if (req_id.len != 0) try self.recordIdempotency(req_id, .{
            .request_digest = req_digest,
            .tag = .applied,
            .incarnation = new_inc,
            .revision = new_rev,
            .hlc_ts = hlc_ts,
            .shard_index = index,
        });
        const oc = ItemOutcome{
            .key = key,
            .request_id = req_id,
            .tag = .applied,
            .replayed = false,
            .incarnation = new_inc,
            .revision = new_rev,
            .hlc_ts = hlc_ts,
            .shard_index = index,
            .body_ref = new_ref,
            .expires_at_ms = resolved_expires_at_ms,
        };
        try out_outcomes.append(self.allocator, oc);
        return oc;
    }

    pub fn finishBatch(self: *ShardState, index: u64, term: u64, hlc_ts: hlc.Timestamp) void {
        self.applied_index = index;
        self.applied_term = term;
        if (hlc_ts > self.last_hlc) self.last_hlc = hlc_ts;
    }

    fn recordIdempotency(self: *ShardState, req_id: []const u8, rec: IdempotencyRecord) !void {
        if (self.idempotency.getPtr(req_id)) |ptr| {
            ptr.* = rec;
            return;
        }
        // O(1) ring-buffer eviction (eliminates O(N) 1 MiB memmove per op!).
        while (self.idempotency_order.items.len - self.idempotency_head >= self.max_idempotency and
            self.idempotency_head < self.idempotency_order.items.len)
        {
            const oldest = self.idempotency_order.items[self.idempotency_head];
            self.idempotency_head += 1;
            if (self.idempotency.fetchRemove(oldest)) |kv| self.allocator.free(kv.key);
        }
        // Compact head pointer amortized O(1) when wasted prefix exceeds half capacity.
        if (self.idempotency_head >= self.max_idempotency and self.idempotency_head * 2 >= self.idempotency_order.items.len) {
            const rem = self.idempotency_order.items.len - self.idempotency_head;
            if (rem != 0) {
                std.mem.copyForwards([]const u8, self.idempotency_order.items[0..rem], self.idempotency_order.items[self.idempotency_head..]);
            }
            self.idempotency_order.items.len = rem;
            self.idempotency_head = 0;
        }
        // Pre-reserve BOTH `idempotency` and `idempotency_order` BEFORE duplicating `req_id`
        // so OOM on `append` can never free a key already inserted into `idempotency` (`ZS-366`).
        try self.idempotency.ensureUnusedCapacity(self.allocator, 1);
        try self.idempotency_order.ensureUnusedCapacity(self.allocator, 1);
        const id_copy = try self.allocator.dupe(u8, req_id);
        self.idempotency.putAssumeCapacityNoClobber(id_copy, rec);
        self.idempotency_order.appendAssumeCapacity(id_copy);
    }

    /// Collect the set of `BodyStore` part IDs currently referenced by live entities.
    pub fn collectLiveBodyParts(self: *const ShardState, a: A) !std.AutoHashMapUnmanaged(u32, void) {
        var set: std.AutoHashMapUnmanaged(u32, void) = .empty;
        errdefer set.deinit(a);
        var it = self.entities.valueIterator();
        while (it.next()) |e| {
            if (e.alive and e.body_ref.part_id != 0) {
                try set.put(a, e.body_ref.part_id, {});
            }
        }
        return set;
    }

    /// Order-independent commutative 64-bit digest over all live `(key, body_ref)`
    /// pairs so `BRIMAGE6` Warm Restart authenticates exact `BodyRef` alignment
    /// against `shard.ckpt` even when `(applied_index, live_count)` did not change.
    pub fn bodyRefsDigest(self: *const ShardState) u64 {
        var acc: u64 = 0;
        var it = self.entities.iterator();
        while (it.next()) |kv| {
            const e = kv.value_ptr.*;
            if (!e.alive or e.body_ref.isEmpty()) continue;
            var h = std.hash.Wyhash.init(0x9e3779b97f4a7c15);
            h.update(kv.key_ptr.*);
            var ref_bytes: [24]u8 = undefined;
            std.mem.writeInt(u32, ref_bytes[0..4], e.body_ref.part_id, .little);
            std.mem.writeInt(u32, ref_bytes[4..8], e.body_ref.block_offset, .little);
            std.mem.writeInt(u32, ref_bytes[8..12], e.body_ref.in_block_offset, .little);
            std.mem.writeInt(u32, ref_bytes[12..16], e.body_ref.raw_len, .little);
            std.mem.writeInt(u64, ref_bytes[16..24], e.expires_at_ms, .little);
            h.update(&ref_bytes);
            acc +%= h.final();
        }
        return acc;
    }

    pub const CheckpointHeader = struct {
        shard_id: u64,
        applied_index: u64,
        applied_term: u64,
        last_hlc: u64,
        live_count: u64,
        topology_frozen: bool = false,
        freeze_epoch: u64 = 0,
    };

    const ChunkKind = enum(u8) {
        eof = 0,
        entities = 1,
        idempotency = 2,
        reverse_purge_floors = 3,
    };

    const SliceSource = struct {
        bytes: []const u8,
        pos: usize = 0,

        pub fn read(self: *@This(), dst: []u8) !usize {
            const rem = self.bytes.len - self.pos;
            if (rem == 0) return 0;
            const take = @min(rem, dst.len);
            @memcpy(dst[0..take], self.bytes[self.pos .. self.pos + take]);
            self.pos += take;
            return take;
        }
    };

    const ArrayListSink = struct {
        allocator: A,
        list: *std.ArrayList(u8),

        pub fn writeAll(self: *@This(), bytes: []const u8) !void {
            try self.list.appendSlice(self.allocator, bytes);
        }
    };

    fn readExactStream(source: anytype, dst: []u8) !void {
        var filled: usize = 0;
        while (filled < dst.len) {
            const n = try source.read(dst[filled..]);
            if (n == 0) return error.CorruptShardCheckpoint;
            filled += n;
        }
    }

    /// Read exact `expected_len` bytes incrementally from `source` into `out`,
    /// growing capacity from `<= 64 KiB` only as real bytes arrive so truncated or
    /// forged headers claiming large lengths never trigger pre-allocation OOM bombs.
    fn readExactIncremental(a: A, source: anytype, out: *std.ArrayList(u8), expected_len: usize) !void {
        out.clearRetainingCapacity();
        if (expected_len == 0) return;
        var filled: usize = 0;
        while (filled < expected_len) {
            const rem = expected_len - filled;
            const step = if (out.capacity >= expected_len)
                rem
            else blk_step: {
                const target = if (filled == 0)
                    @min(expected_len, 64 * 1024)
                else
                    @min(expected_len, @max(filled *| 2, 64 * 1024));
                try out.ensureTotalCapacity(a, target);
                break :blk_step @min(rem, out.capacity - filled);
            };
            out.items.len = filled + step;
            const n = try source.read(out.items[filled .. filled + step]);
            if (n == 0) {
                out.items.len = filled;
                return error.CorruptShardCheckpoint;
            }
            filled += n;
            out.items.len = filled;
        }
    }

    fn encodeV4Header(self: *const ShardState) [checkpoint_v4_header_bytes]u8 {
        var hdr: [checkpoint_v4_header_bytes]u8 = undefined;
        @memcpy(hdr[0..8], checkpoint_magic);
        std.mem.writeInt(u64, hdr[8..16], self.shard_id, .little);
        std.mem.writeInt(u64, hdr[16..24], self.applied_index, .little);
        std.mem.writeInt(u64, hdr[24..32], self.applied_term, .little);
        std.mem.writeInt(u64, hdr[32..40], self.last_hlc, .little);
        std.mem.writeInt(u64, hdr[40..48], self.live_count, .little);
        hdr[48] = @intFromBool(self.topology_frozen);
        hdr[49] = 0;
        hdr[50] = 0;
        hdr[51] = 0;
        std.mem.writeInt(u64, hdr[52..60], self.freeze_epoch, .little);
        std.mem.writeInt(u32, hdr[60..64], Crc32.hash(hdr[0..60]), .little);
        return hdr;
    }

    fn parseV4Header(hdr: *const [checkpoint_v4_header_bytes]u8) !CheckpointHeader {
        if (!std.mem.eql(u8, hdr[0..8], checkpoint_magic)) return error.CorruptShardCheckpoint;
        if (hdr[48] > 1 or hdr[49] != 0 or hdr[50] != 0 or hdr[51] != 0) return error.CorruptShardCheckpoint;
        const expected_crc = std.mem.readInt(u32, hdr[60..64], .little);
        if (Crc32.hash(hdr[0..60]) != expected_crc) return error.CorruptShardCheckpoint;
        return .{
            .shard_id = std.mem.readInt(u64, hdr[8..16], .little),
            .applied_index = std.mem.readInt(u64, hdr[16..24], .little),
            .applied_term = std.mem.readInt(u64, hdr[24..32], .little),
            .last_hlc = std.mem.readInt(u64, hdr[32..40], .little),
            .live_count = std.mem.readInt(u64, hdr[40..48], .little),
            .topology_frozen = hdr[48] != 0,
            .freeze_epoch = std.mem.readInt(u64, hdr[52..60], .little),
        };
    }

    fn flushV4Chunk(
        a: A,
        sink: anytype,
        comp: *zstd.Compressor,
        stream_hash: *Sha256,
        chunk_count: *u32,
        raw_buf: *std.ArrayList(u8),
        comp_buf: *std.ArrayList(u8),
        kind: ChunkKind,
        record_count: u32,
    ) !void {
        std.debug.assert(raw_buf.items.len >= 4 and record_count > 0);
        if (raw_buf.items.len > max_checkpoint_chunk_bytes) return error.CheckpointTooLarge;
        std.mem.writeInt(u32, raw_buf.items[0..4], record_count, .little);
        const raw = raw_buf.items;
        const raw_len: u32 = @intCast(raw.len);
        const crc = Crc32.hash(raw);

        var comp_len: u32 = 0;
        var payload: []const u8 = raw;
        if (raw.len >= 64) {
            if (comp_buf.items.len < raw.len) try comp_buf.resize(a, raw.len);
            if (comp.compressBlock(raw, comp_buf.items[0..raw.len])) |clen| {
                if (clen > 0 and clen < raw.len) {
                    comp_len = @intCast(clen);
                    payload = comp_buf.items[0..clen];
                }
            }
        }

        var chdr: [checkpoint_v4_chunk_header_bytes]u8 = undefined;
        chdr[0] = @intFromEnum(kind);
        std.mem.writeInt(u32, chdr[1..5], raw_len, .little);
        std.mem.writeInt(u32, chdr[5..9], comp_len, .little);
        std.mem.writeInt(u32, chdr[9..13], crc, .little);

        var digest_hdr: [9]u8 = undefined;
        digest_hdr[0] = chdr[0];
        std.mem.writeInt(u32, digest_hdr[1..5], raw_len, .little);
        std.mem.writeInt(u32, digest_hdr[5..9], crc, .little);
        stream_hash.update(&digest_hdr);
        stream_hash.update(raw);

        chunk_count.* = std.math.add(u32, chunk_count.*, 1) catch return error.CheckpointTooLarge;
        try sink.writeAll(&chdr);
        try sink.writeAll(payload);
        raw_buf.items.len = 4;
    }

    /// Stream CRC32C+SHA-256-authenticated chunked binary checkpoint (`BRSHARD4`) into `sink`
    /// with bounded scratch RAM (`<= 2 * chunk_target_bytes`, zero 512 MiB / 4 GiB single-frame ceiling).
    pub fn writeCheckpointStream(self: *const ShardState, a: A, sink: anytype, opts: CheckpointWriteOptions) !void {
        const target = @max(@as(usize, 256), @min(opts.chunk_target_bytes, max_checkpoint_chunk_bytes));
        const hdr = self.encodeV4Header();
        try sink.writeAll(&hdr);

        var stream_hash = Sha256.init(.{});
        stream_hash.update(hdr[0..60]);

        var comp = try zstd.Compressor.init(a);
        defer comp.deinit();
        var raw_buf: std.ArrayList(u8) = .empty;
        defer raw_buf.deinit(a);
        var comp_buf: std.ArrayList(u8) = .empty;
        defer comp_buf.deinit(a);

        try raw_buf.resize(a, 4);
        var chunk_count: u32 = 0;

        var total_entities: u64 = 0;
        var chunk_entities: u32 = 0;
        var eit = self.entities.iterator();
        while (eit.next()) |kv| {
            const e = kv.value_ptr.*;
            if (!e.alive) continue;
            const rec_bytes = 4 + kv.key_ptr.*.len + 16 + 32 + 1 + 16 + 4 + 8 + 8 + 8;
            if (chunk_entities > 0 and (raw_buf.items.len + rec_bytes > target or chunk_entities == std.math.maxInt(u32))) {
                try flushV4Chunk(a, sink, &comp, &stream_hash, &chunk_count, &raw_buf, &comp_buf, .entities, chunk_entities);
                chunk_entities = 0;
            }
            var w = codec.Writer{ .allocator = a, .bytes = raw_buf };
            errdefer raw_buf = w.bytes;
            try w.blob(kv.key_ptr.*);
            try w.bytes.appendSlice(a, &e.incarnation);
            try w.bytes.appendSlice(a, &e.revision);
            try w.int(u8, 1);
            try w.int(u32, e.body_ref.part_id);
            try w.int(u32, e.body_ref.block_offset);
            try w.int(u32, e.body_ref.in_block_offset);
            try w.int(u32, e.body_ref.raw_len);
            try w.int(u32, e.ref_count);
            try w.int(u64, e.expires_at_ms);
            try w.int(u64, e.updated_hlc);
            try w.int(u64, e.updated_index);
            raw_buf = w.bytes;
            chunk_entities += 1;
            total_entities += 1;
        }
        if (chunk_entities > 0) {
            try flushV4Chunk(a, sink, &comp, &stream_hash, &chunk_count, &raw_buf, &comp_buf, .entities, chunk_entities);
        }

        const active_idem = self.idempotency_order.items[self.idempotency_head..];
        var total_idem: u64 = 0;
        var chunk_idem: u32 = 0;
        for (active_idem) |req_id| {
            const rec = self.idempotency.get(req_id).?;
            const rec_bytes = 4 + req_id.len + 32 + 1 + 16 + 32 + 8 + 8;
            if (chunk_idem > 0 and (raw_buf.items.len + rec_bytes > target or chunk_idem == std.math.maxInt(u32))) {
                try flushV4Chunk(a, sink, &comp, &stream_hash, &chunk_count, &raw_buf, &comp_buf, .idempotency, chunk_idem);
                chunk_idem = 0;
            }
            var w = codec.Writer{ .allocator = a, .bytes = raw_buf };
            errdefer raw_buf = w.bytes;
            try w.blob(req_id);
            try w.bytes.appendSlice(a, &rec.request_digest);
            try w.int(u8, @intFromEnum(rec.tag));
            try w.bytes.appendSlice(a, &rec.incarnation);
            try w.bytes.appendSlice(a, &rec.revision);
            try w.int(u64, rec.hlc_ts);
            try w.int(u64, rec.shard_index);
            raw_buf = w.bytes;
            chunk_idem += 1;
            total_idem += 1;
        }
        if (chunk_idem > 0) {
            try flushV4Chunk(a, sink, &comp, &stream_hash, &chunk_count, &raw_buf, &comp_buf, .idempotency, chunk_idem);
        }

        if (self.reverse_purge_floors.items.len > 0) {
            var chunk_floors: u32 = 0;
            for (self.reverse_purge_floors.items) |f| {
                const rec_bytes = 4 + f.source_kind.len + 32;
                if (chunk_floors > 0 and (raw_buf.items.len + rec_bytes > target or chunk_floors == std.math.maxInt(u32))) {
                    try flushV4Chunk(a, sink, &comp, &stream_hash, &chunk_count, &raw_buf, &comp_buf, .reverse_purge_floors, chunk_floors);
                    chunk_floors = 0;
                }
                var w = codec.Writer{ .allocator = a, .bytes = raw_buf };
                errdefer raw_buf = w.bytes;
                try w.blob(f.source_kind);
                try w.int(u64, f.range_first);
                try w.int(u64, f.range_last);
                try w.int(u64, f.before_hlc);
                try w.int(u64, f.before_index);
                raw_buf = w.bytes;
                chunk_floors += 1;
            }
            if (chunk_floors > 0) {
                try flushV4Chunk(a, sink, &comp, &stream_hash, &chunk_count, &raw_buf, &comp_buf, .reverse_purge_floors, chunk_floors);
            }
        }

        var eof_payload: [checkpoint_v4_eof_raw_bytes]u8 = undefined;
        std.mem.writeInt(u64, eof_payload[0..8], total_entities, .little);
        std.mem.writeInt(u64, eof_payload[8..16], total_idem, .little);
        std.mem.writeInt(u32, eof_payload[16..20], chunk_count, .little);
        var stream_digest: [32]u8 = undefined;
        stream_hash.final(&stream_digest);
        @memcpy(eof_payload[20..52], &stream_digest);

        var eof_hdr: [checkpoint_v4_chunk_header_bytes]u8 = undefined;
        eof_hdr[0] = @intFromEnum(ChunkKind.eof);
        std.mem.writeInt(u32, eof_hdr[1..5], checkpoint_v4_eof_raw_bytes, .little);
        std.mem.writeInt(u32, eof_hdr[5..9], 0, .little);
        std.mem.writeInt(u32, eof_hdr[9..13], Crc32.hash(&eof_payload), .little);
        try sink.writeAll(&eof_hdr);
        try sink.writeAll(&eof_payload);
    }

    /// Encode chunked `BRSHARD4` binary per-shard checkpoint into an owned slice
    /// (thin wrapper over `writeCheckpointStream` for in-memory snapshot bundles and tests).
    pub fn encodeCheckpoint(self: *const ShardState, a: A) ![]u8 {
        return self.encodeCheckpointOpts(a, .{});
    }

    pub fn encodeCheckpointOpts(self: *const ShardState, a: A, opts: CheckpointWriteOptions) ![]u8 {
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(a);
        var sink = ArrayListSink{ .allocator = a, .list = &out };
        try self.writeCheckpointStream(a, &sink, opts);
        return out.toOwnedSlice(a);
    }

    fn decodeEntitySlice(self: *ShardState, a: A, r: *codec.Reader, ent_count: usize, decoded_live: *u64) !void {
        try self.entities.ensureUnusedCapacity(a, @intCast(ent_count));
        for (0..ent_count) |_| {
            const k_slice = try r.blob();
            const inc = (try r.take(16))[0..16].*;
            const rev = (try r.take(32))[0..32].*;
            const alive_b = try r.int(u8);
            if (alive_b > 1) return error.CorruptShardCheckpoint;
            const alive = alive_b != 0;
            const bref = BodyRef{
                .part_id = try r.int(u32),
                .block_offset = try r.int(u32),
                .in_block_offset = try r.int(u32),
                .raw_len = try r.int(u32),
            };
            const ref_cnt = try r.int(u32);
            const exp_ms = try r.int(u64);
            const uhlc = try r.int(u64);
            const uidx = try r.int(u64);
            if (!alive) {
                // Skip legacy `BRSHARD3` tombstones on decode so dead entries never resurrect.
                if (self.entities.contains(k_slice)) return error.CorruptShardCheckpoint;
                continue;
            }
            if (self.entities.contains(k_slice)) return error.CorruptShardCheckpoint;
            if (exp_ms > 0) try self.ensureTtlCapacity(1);
            const k = try a.dupe(u8, k_slice);
            errdefer a.free(k);
            self.entities.putAssumeCapacityNoClobber(k, .{
                .incarnation = inc,
                .revision = rev,
                .alive = true,
                .body_ref = bref,
                .ref_count = ref_cnt,
                .expires_at_ms = exp_ms,
                .updated_hlc = uhlc,
                .updated_index = uidx,
            });
            if (exp_ms > 0) {
                self.recordTtlDeadlineAssumeCapacity(k, true, exp_ms);
            }
            decoded_live.* += 1;
        }
    }

    fn decodeIdemSlice(self: *ShardState, a: A, r: *codec.Reader, idem_count: usize) !void {
        try self.idempotency.ensureUnusedCapacity(a, @intCast(idem_count));
        try self.idempotency_order.ensureUnusedCapacity(a, idem_count);
        for (0..idem_count) |_| {
            const req_slice = try r.blob();
            const rdig = (try r.take(32))[0..32].*;
            const tag = std.enums.fromInt(OutcomeTag, try r.int(u8)) orelse return error.CorruptShardCheckpoint;
            const inc = (try r.take(16))[0..16].*;
            const rev = (try r.take(32))[0..32].*;
            const hts = try r.int(u64);
            const sidx = try r.int(u64);
            if (self.idempotency.contains(req_slice)) return error.CorruptShardCheckpoint;
            const req_id = try a.dupe(u8, req_slice);
            errdefer a.free(req_id);
            self.idempotency.putAssumeCapacityNoClobber(req_id, .{
                .request_digest = rdig,
                .tag = tag,
                .incarnation = inc,
                .revision = rev,
                .hlc_ts = hts,
                .shard_index = sidx,
            });
            self.idempotency_order.appendAssumeCapacity(req_id);
        }
    }

    fn readLegacyV3AfterMagic(a: A, source: anytype) ![]u8 {
        var meta: [12]u8 = undefined;
        try readExactStream(source, &meta);
        const raw_len = std.mem.readInt(u32, meta[0..4], .little);
        const comp_len = std.mem.readInt(u32, meta[4..8], .little);
        const expected_crc = std.mem.readInt(u32, meta[8..12], .little);
        if (raw_len > max_legacy_v3_raw_bytes) return error.CorruptShardCheckpoint;

        if (comp_len == 0) {
            var raw_list: std.ArrayList(u8) = .empty;
            errdefer raw_list.deinit(a);
            try readExactIncremental(a, source, &raw_list, raw_len);
            var extra: [1]u8 = undefined;
            if (try source.read(&extra) != 0) return error.CorruptShardCheckpoint;
            if (Crc32.hash(raw_list.items) != expected_crc) return error.CorruptShardCheckpoint;
            return raw_list.toOwnedSlice(a);
        }
        if (comp_len >= raw_len) return error.CorruptShardCheckpoint;
        if (@as(u64, raw_len) > @as(u64, comp_len) * zstd.max_expansion_ratio) return error.CorruptShardCheckpoint;
        var comp_list: std.ArrayList(u8) = .empty;
        defer comp_list.deinit(a);
        try readExactIncremental(a, source, &comp_list, comp_len);
        var extra: [1]u8 = undefined;
        if (try source.read(&extra) != 0) return error.CorruptShardCheckpoint;
        const fcs = zstd.frameContentSize(comp_list.items) orelse return error.CorruptShardCheckpoint;
        if (fcs != raw_len) return error.CorruptShardCheckpoint;
        const raw = try a.alloc(u8, raw_len);
        errdefer a.free(raw);
        var dec = try zstd.Decompressor.init(a);
        defer dec.deinit();
        dec.decompress(comp_list.items, raw) catch return error.CorruptShardCheckpoint;
        if (Crc32.hash(raw) != expected_crc) return error.CorruptShardCheckpoint;
        return raw;
    }

    fn decodeLegacyV3Body(a: A, raw: []const u8) !ShardState {
        var r = codec.Reader{ .bytes = raw };
        const shard_id = try r.int(u64);
        var self = ShardState.init(a, shard_id);
        errdefer self.deinit();
        self.applied_index = try r.int(u64);
        self.applied_term = try r.int(u64);
        self.last_hlc = try r.int(u64);
        self.live_count = try r.int(u64);
        const frozen_b = try r.int(u8);
        if (frozen_b > 1) return error.CorruptShardCheckpoint;
        self.topology_frozen = frozen_b != 0;
        self.freeze_epoch = try r.int(u64);

        var decoded_live: u64 = 0;
        const ent_count = try r.count(88);
        try self.decodeEntitySlice(a, &r, ent_count, &decoded_live);
        if (decoded_live != self.live_count) return error.CorruptShardCheckpoint;

        const idem_count = try r.count(90);
        try self.decodeIdemSlice(a, &r, idem_count);
        try r.end();
        return self;
    }

    /// Stream-decode a `BRSHARD4` (or legacy `BRSHARD3`) checkpoint from `source`
    /// with bounded per-chunk scratch RAM and zero 512 MiB / 4 GiB framing ceiling.
    /// Upstream `source.read` errors (e.g. AEAD `AuthenticationFailed`, `OutOfMemory`)
    /// propagate verbatim without being masked as `CorruptShardCheckpoint`.
    pub fn readCheckpointStream(a: A, source: anytype) !ShardState {
        var magic: [8]u8 = undefined;
        try readExactStream(source, &magic);
        if (std.mem.eql(u8, &magic, checkpoint_v3_magic)) {
            const raw = try readLegacyV3AfterMagic(a, source);
            defer a.free(raw);
            return decodeLegacyV3Body(a, raw);
        }
        if (!std.mem.eql(u8, &magic, checkpoint_magic)) {
            return error.CorruptShardCheckpoint;
        }

        var hdr_bytes: [checkpoint_v4_header_bytes]u8 = undefined;
        @memcpy(hdr_bytes[0..8], &magic);
        try readExactStream(source, hdr_bytes[8..]);
        const hdr = try parseV4Header(&hdr_bytes);

        var self = ShardState.init(a, hdr.shard_id);
        errdefer self.deinit();
        self.applied_index = hdr.applied_index;
        self.applied_term = hdr.applied_term;
        self.last_hlc = hdr.last_hlc;
        self.live_count = hdr.live_count;
        self.topology_frozen = hdr.topology_frozen;
        self.freeze_epoch = hdr.freeze_epoch;

        var stream_hash = Sha256.init(.{});
        stream_hash.update(hdr_bytes[0..60]);

        var raw_buf: std.ArrayList(u8) = .empty;
        defer raw_buf.deinit(a);
        var comp_buf: std.ArrayList(u8) = .empty;
        defer comp_buf.deinit(a);
        var dec: ?zstd.Decompressor = null;
        defer if (dec) |*d| d.deinit();

        var decoded_entities: u64 = 0;
        var decoded_live: u64 = 0;
        var decoded_idem: u64 = 0;
        var chunk_count: u32 = 0;
        var saw_idem = false;

        while (true) {
            var chdr: [checkpoint_v4_chunk_header_bytes]u8 = undefined;
            try readExactStream(source, &chdr);
            const kind = std.enums.fromInt(ChunkKind, chdr[0]) orelse return error.CorruptShardCheckpoint;
            const raw_len = std.mem.readInt(u32, chdr[1..5], .little);
            const comp_len = std.mem.readInt(u32, chdr[5..9], .little);
            const expected_crc = std.mem.readInt(u32, chdr[9..13], .little);

            if (raw_len > max_checkpoint_chunk_bytes) return error.CorruptShardCheckpoint;
            if (kind == .eof) {
                if (comp_len != 0 or raw_len != checkpoint_v4_eof_raw_bytes) return error.CorruptShardCheckpoint;
                var eof_payload: [checkpoint_v4_eof_raw_bytes]u8 = undefined;
                try readExactStream(source, &eof_payload);
                if (Crc32.hash(&eof_payload) != expected_crc) return error.CorruptShardCheckpoint;
                var extra: [1]u8 = undefined;
                if (try source.read(&extra) != 0) return error.CorruptShardCheckpoint;

                const total_entities = std.mem.readInt(u64, eof_payload[0..8], .little);
                const total_idem = std.mem.readInt(u64, eof_payload[8..16], .little);
                const eof_chunks = std.mem.readInt(u32, eof_payload[16..20], .little);
                var actual_digest: [32]u8 = undefined;
                stream_hash.final(&actual_digest);
                if (total_entities != decoded_entities or
                    total_idem != decoded_idem or
                    eof_chunks != chunk_count or
                    decoded_live != self.live_count or
                    !std.mem.eql(u8, eof_payload[20..52], &actual_digest))
                {
                    return error.CorruptShardCheckpoint;
                }
                return self;
            }

            if (raw_len < 4) return error.CorruptShardCheckpoint;
            if (comp_len == 0) {
                try readExactIncremental(a, source, &raw_buf, raw_len);
            } else {
                if (comp_len >= raw_len) return error.CorruptShardCheckpoint;
                if (@as(u64, raw_len) > @as(u64, comp_len) * zstd.max_expansion_ratio) return error.CorruptShardCheckpoint;
                try readExactIncremental(a, source, &comp_buf, comp_len);
                const fcs = zstd.frameContentSize(comp_buf.items) orelse return error.CorruptShardCheckpoint;
                if (fcs != raw_len) return error.CorruptShardCheckpoint;
                try raw_buf.resize(a, raw_len);
                if (dec == null) dec = try zstd.Decompressor.init(a);
                dec.?.decompress(comp_buf.items, raw_buf.items) catch return error.CorruptShardCheckpoint;
            }

            if (Crc32.hash(raw_buf.items) != expected_crc) return error.CorruptShardCheckpoint;
            var digest_hdr: [9]u8 = undefined;
            digest_hdr[0] = chdr[0];
            std.mem.writeInt(u32, digest_hdr[1..5], raw_len, .little);
            std.mem.writeInt(u32, digest_hdr[5..9], expected_crc, .little);
            stream_hash.update(&digest_hdr);
            stream_hash.update(raw_buf.items);
            chunk_count = std.math.add(u32, chunk_count, 1) catch return error.CorruptShardCheckpoint;

            var r = codec.Reader{ .bytes = raw_buf.items };
            switch (kind) {
                .entities => {
                    if (saw_idem) return error.CorruptShardCheckpoint;
                    const cnt = try r.count(88);
                    if (cnt == 0) return error.CorruptShardCheckpoint;
                    try self.decodeEntitySlice(a, &r, cnt, &decoded_live);
                    try r.end();
                    decoded_entities += cnt;
                },
                .idempotency => {
                    saw_idem = true;
                    const cnt = try r.count(90);
                    if (cnt == 0) return error.CorruptShardCheckpoint;
                    try self.decodeIdemSlice(a, &r, cnt);
                    try r.end();
                    decoded_idem += cnt;
                },
                .reverse_purge_floors => {
                    saw_idem = true;
                    const cnt = try r.count(36);
                    if (cnt == 0) return error.CorruptShardCheckpoint;
                    for (0..cnt) |_| {
                        const sk = try r.blob();
                        const rf = try r.int(u64);
                        const rl = try r.int(u64);
                        const bhlc = try r.int(u64);
                        const bidx = try r.int(u64);
                        if (sk.len == 0 or rf > rl or (bhlc == 0 and bidx == 0)) return error.CorruptShardCheckpoint;
                        try self.recordReversePurgeFloor(sk, rf, rl, bhlc, bidx);
                    }
                    try r.end();
                },
                .eof => unreachable,
            }
        }
    }

    pub fn decodeCheckpoint(a: A, bytes: []const u8) !ShardState {
        var src = SliceSource{ .bytes = bytes };
        return readCheckpointStream(a, &src);
    }
};

fn deriveIncarnation(shard_id: u64, key: []const u8, hlc_ts: hlc.Timestamp, index: u64, ord: usize) [16]u8 {
    var h = Sha256.init(.{});
    h.update("burnish-shard-incarnation-v1");
    var buf: [32]u8 = undefined;
    std.mem.writeInt(u64, buf[0..8], shard_id, .little);
    std.mem.writeInt(u64, buf[8..16], hlc_ts, .little);
    std.mem.writeInt(u64, buf[16..24], index, .little);
    std.mem.writeInt(u64, buf[24..32], ord, .little);
    h.update(&buf);
    h.update(key);
    return h.finalResult()[0..16].*;
}

fn deriveRevision(shard_id: u64, key: []const u8, incarnation: [16]u8, hlc_ts: hlc.Timestamp, index: u64, ord: usize) [32]u8 {
    var h = Sha256.init(.{});
    h.update("burnish-shard-revision-v1");
    var buf: [32]u8 = undefined;
    std.mem.writeInt(u64, buf[0..8], shard_id, .little);
    std.mem.writeInt(u64, buf[8..16], hlc_ts, .little);
    std.mem.writeInt(u64, buf[16..24], index, .little);
    std.mem.writeInt(u64, buf[24..32], ord, .little);
    h.update(&buf);
    h.update(&incarnation);
    h.update(key);
    return h.finalResult();
}

test "ShardState enforces CAS, incarnation across delete-recreate, idempotency conflict, and checkpoint roundtrip" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var bodies = try BodyStore.open(a, io, tmp.dir, 64 * 1024);
    defer bodies.deinit();
    var st = ShardState.init(a, 101);
    defer st.deinit();

    var outcomes: std.ArrayList(ItemOutcome) = .empty;
    defer outcomes.deinit(a);

    // 1. PUT doc1
    const b1 = try encodeBatch(a, 101, &.{.{
        .op = .put,
        .key = "doc1",
        .request_id = "req-1",
        .request_digest = @splat(0x01),
        .existence = .missing,
        .body = "{\"title\":\"first\"}",
    }});
    defer b1.release();
    try st.apply(1, 1, 1000, b1.bytes(), &bodies, &outcomes);
    try std.testing.expectEqual(OutcomeTag.applied, outcomes.items[0].tag);
    const inc1 = outcomes.items[0].incarnation;
    const rev1 = outcomes.items[0].revision;

    // 2. Duplicate retry of req-1 with same digest returns cached applied result without re-applying;
    //    same req-1 with DIFFERENT digest returns rejected_conflict!
    outcomes.clearRetainingCapacity();
    const b2 = try encodeBatch(a, 101, &.{
        .{ .op = .put, .key = "doc1", .request_id = "req-1", .request_digest = @splat(0x01), .body = "{\"title\":\"first\"}" },
        .{ .op = .put, .key = "doc1", .request_id = "req-1", .request_digest = @splat(0x02), .body = "{\"title\":\"hijack\"}" },
    });
    defer b2.release();
    try st.apply(2, 1, 1001, b2.bytes(), &bodies, &outcomes);
    try std.testing.expectEqual(OutcomeTag.applied, outcomes.items[0].tag);
    try std.testing.expect(outcomes.items[0].replayed);
    try std.testing.expectEqual(OutcomeTag.rejected_conflict, outcomes.items[1].tag);
    try std.testing.expect(outcomes.items[1].replayed);

    // 2b. 32-byte incarnation check MUST reject non-zero trailing bytes [16..32]!
    var bad_inc32: [32]u8 = @splat(0);
    @memcpy(bad_inc32[0..16], &inc1);
    bad_inc32[31] = 0xFF;
    outcomes.clearRetainingCapacity();
    const b2b = try encodeBatch(a, 101, &.{
        .{ .op = .put, .key = "doc1", .request_id = "req-bad-inc32", .request_digest = @splat(0x09), .expected_incarnation = bad_inc32, .body = "{\"title\":\"bad\"}" },
    });
    defer b2b.release();
    try st.apply(3, 1, 1001, b2b.bytes(), &bodies, &outcomes);
    try std.testing.expectEqual(OutcomeTag.rejected_incarnation, outcomes.items[0].tag);

    // 3. DELETE doc1, then RECREATE doc1 -> brand-new incarnation minted; stale CAS on inc1 MUST reject!
    var inc1_32: [32]u8 = @splat(0);
    @memcpy(inc1_32[0..16], &inc1);
    outcomes.clearRetainingCapacity();
    const b3 = try encodeBatch(a, 101, &.{
        .{ .op = .delete, .key = "doc1", .request_id = "req-del", .request_digest = @splat(0x03), .expected_revision = rev1 },
        .{ .op = .put, .key = "doc1", .request_id = "req-recreate", .request_digest = @splat(0x04), .body = "{\"title\":\"reborn\"}" },
        .{ .op = .patch, .key = "doc1", .request_id = "req-stale-inc", .request_digest = @splat(0x05), .expected_incarnation = inc1_32, .body = "{\"title\":\"stale\"}" },
    });
    defer b3.release();
    try st.apply(4, 1, 1002, b3.bytes(), &bodies, &outcomes);
    try std.testing.expectEqual(OutcomeTag.applied, outcomes.items[0].tag);
    try std.testing.expectEqual(OutcomeTag.applied, outcomes.items[1].tag);
    try std.testing.expect(!std.mem.eql(u8, &inc1, &outcomes.items[1].incarnation));
    try std.testing.expectEqual(OutcomeTag.rejected_incarnation, outcomes.items[2].tag);

    // 4. Checkpoint roundtrip (CRC32C + Zstd) + bit-flip detection + canonical BodyStore read!
    try bodies.flush();
    const ckpt = try st.encodeCheckpoint(a);
    defer a.free(ckpt);
    var restored = try ShardState.decodeCheckpoint(a, ckpt);
    defer restored.deinit();
    try std.testing.expectEqual(@as(u64, 1), restored.live_count);
    const body_bytes = try bodies.read(a, restored.entities.get("doc1").?.body_ref);
    defer a.free(body_bytes);
    try std.testing.expectEqualStrings("{\"title\":\"reborn\"}", body_bytes);

    // Flip 1 byte in checkpoint payload -> CRC32C MUST catch corruption!
    ckpt[ckpt.len - 1] ^= 0x55;
    try std.testing.expectError(error.CorruptShardCheckpoint, ShardState.decodeCheckpoint(a, ckpt));

    // Deleting a non-existent key MUST NOT insert a permanent tombstone!
    outcomes.clearRetainingCapacity();
    const b4 = try encodeBatch(a, 101, &.{
        .{ .op = .delete, .key = "never-existed", .request_id = "req-del-missing", .request_digest = @splat(0x0A) },
    });
    defer b4.release();
    try st.apply(5, 1, 1003, b4.bytes(), &bodies, &outcomes);
    try std.testing.expectEqual(OutcomeTag.applied, outcomes.items[0].tag);
    try std.testing.expect(st.entities.get("never-existed") == null);
}

test "ZS-355 ShardState tombstone GC, indexed TTL heap, BRSHARD4 multi-chunk streaming, and BRSHARD3 compat" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var bodies = try BodyStore.open(a, io, tmp.dir, 64 * 1024);
    defer bodies.deinit();
    var st = ShardState.init(a, 202);
    defer st.deinit();

    var outcomes: std.ArrayList(ItemOutcome) = .empty;
    defer outcomes.deinit(a);

    // 1. Repeated create -> delete AND TTL-reap cycles keep entities.count() == 0, ttl_heap.len == 0,
    //    while CAS on old incarnation/revision rejects and recreate mints a fresh non-colliding incarnation.
    var idx: u64 = 1;
    var ts_ms: u64 = 10_000;
    for (0..64) |round| {
        var kbuf: [32]u8 = undefined;
        const key = std.fmt.bufPrint(&kbuf, "churn-{d}", .{round}) catch unreachable;

        outcomes.clearRetainingCapacity();
        const b_put = try encodeBatch(a, 202, &.{.{
            .op = .put,
            .key = key,
            .request_id = "",
            .request_digest = @splat(0),
            .ttl_mode = .expires_at_ms,
            .ttl_value_ms = ts_ms + 500 + (round % 7) * 10,
            .body = "{\"v\":1}",
        }});
        defer b_put.release();
        try st.apply(idx, 1, ts_ms << 16, b_put.bytes(), &bodies, &outcomes);
        idx += 1;
        const inc1 = outcomes.items[0].incarnation;
        const rev1 = outcomes.items[0].revision;
        try std.testing.expectEqual(@as(u64, 1), st.live_count);
        try std.testing.expectEqual(@as(usize, 1), st.entities.count());
        try std.testing.expectEqual(@as(usize, 1), st.ttl_heap.items.len);

        // Even rounds: regular DELETE; odd rounds: TTL reap after expiry.
        outcomes.clearRetainingCapacity();
        if (round % 2 == 0) {
            const b_del = try encodeBatch(a, 202, &.{.{
                .op = .delete,
                .key = key,
                .request_id = "",
                .request_digest = @splat(0),
                .expected_revision = rev1,
            }});
            defer b_del.release();
            try st.apply(idx, 1, (ts_ms + 10) << 16, b_del.bytes(), &bodies, &outcomes);
            idx += 1;
        } else {
            var expired: std.ArrayList(ShardState.ExpiredCandidate) = .empty;
            defer {
                for (expired.items) |cand| a.free(cand.key);
                expired.deinit(a);
            }
            const hit_cap = try st.collectExpiredCandidates(a, ts_ms + 1000, 16, &expired);
            try std.testing.expect(!hit_cap);
            try std.testing.expectEqual(@as(usize, 1), expired.items.len);
            const b_reap = try encodeBatch(a, 202, &.{.{
                .op = .delete,
                .key = expired.items[0].key,
                .request_id = "",
                .request_digest = @splat(0),
                .expected_revision = expired.items[0].revision,
                .is_ttl_reap = true,
            }});
            defer b_reap.release();
            try st.apply(idx, 1, (ts_ms + 1000) << 16, b_reap.bytes(), &bodies, &outcomes);
            idx += 1;
        }
        try std.testing.expectEqual(OutcomeTag.applied, outcomes.items[0].tag);
        try std.testing.expectEqual(@as(u64, 0), st.live_count);
        try std.testing.expectEqual(@as(usize, 0), st.entities.count());
        try std.testing.expectEqual(@as(usize, 0), st.ttl_heap.items.len);
        try std.testing.expectEqual(@as(usize, 0), st.ttl_deadlines.count());
        try std.testing.expectEqual(std.math.maxInt(u64), st.minExpiresAtMs());

        // CAS targeting deleted key MUST reject, and recreate MUST mint a brand-new incarnation!
        var inc1_32: [32]u8 = @splat(0);
        @memcpy(inc1_32[0..16], &inc1);
        outcomes.clearRetainingCapacity();
        const b_cas = try encodeBatch(a, 202, &.{
            .{ .op = .put, .key = key, .request_id = "", .request_digest = @splat(0), .existence = .present, .body = "{\"v\":2}" },
            .{ .op = .put, .key = key, .request_id = "", .request_digest = @splat(0), .expected_incarnation = inc1_32, .body = "{\"v\":2}" },
            .{ .op = .put, .key = key, .request_id = "", .request_digest = @splat(0), .body = "{\"v\":3}" },
            .{ .op = .delete, .key = key, .request_id = "", .request_digest = @splat(0) },
        });
        defer b_cas.release();
        try st.apply(idx, 1, (ts_ms + 2000) << 16, b_cas.bytes(), &bodies, &outcomes);
        idx += 1;
        try std.testing.expectEqual(OutcomeTag.rejected_existence, outcomes.items[0].tag);
        try std.testing.expectEqual(OutcomeTag.rejected_incarnation, outcomes.items[1].tag);
        try std.testing.expectEqual(OutcomeTag.applied, outcomes.items[2].tag);
        try std.testing.expect(!std.mem.eql(u8, &inc1, &outcomes.items[2].incarnation));
        try std.testing.expectEqual(OutcomeTag.applied, outcomes.items[3].tag);
        try std.testing.expectEqual(@as(usize, 0), st.entities.count());
        ts_ms += 3000;
    }

    // 2. Indexed TTL min-heap ordering + multi-chunk BRSHARD4 streaming round-trip + tamper checks.
    for (0..40) |i| {
        var kbuf: [32]u8 = undefined;
        var rbuf: [32]u8 = undefined;
        const key = std.fmt.bufPrint(&kbuf, "live-{d:0>3}", .{i}) catch unreachable;
        const req = std.fmt.bufPrint(&rbuf, "req-{d:0>3}", .{i}) catch unreachable;
        const exp_val: u64 = if (i % 2 == 0) ts_ms + 100 + (40 - i) * 5 else 0;
        outcomes.clearRetainingCapacity();
        const b = try encodeBatch(a, 202, &.{.{
            .op = .put,
            .key = key,
            .request_id = req,
            .request_digest = @splat(@as(u8, @truncate(i + 1))),
            .ttl_mode = if (exp_val > 0) .expires_at_ms else .never,
            .ttl_value_ms = exp_val,
            .body = "{\"payload\":\"multi-chunk\"}",
        }});
        defer b.release();
        try st.apply(idx, 1, ts_ms << 16, b.bytes(), &bodies, &outcomes);
        idx += 1;
    }
    try std.testing.expectEqual(@as(u64, 40), st.live_count);
    try std.testing.expectEqual(@as(usize, 20), st.ttl_heap.items.len);
    // Smallest deadline is i=38 -> ts_ms + 100 + 2*5 = ts_ms + 110.
    try std.testing.expectEqual(ts_ms + 110, st.minExpiresAtMs());

    // Verify oldest-first deterministic `collectExpiredCandidates` without mutating heap.
    {
        var expired: std.ArrayList(ShardState.ExpiredCandidate) = .empty;
        defer {
            for (expired.items) |cand| a.free(cand.key);
            expired.deinit(a);
        }
        const hit_cap = try st.collectExpiredCandidates(a, ts_ms + 10_000, 5, &expired);
        try std.testing.expect(hit_cap);
        try std.testing.expectEqual(@as(usize, 5), expired.items.len);
        try std.testing.expectEqualStrings("live-038", expired.items[0].key);
        try std.testing.expectEqualStrings("live-036", expired.items[1].key);
        try std.testing.expectEqual(@as(usize, 20), st.ttl_heap.items.len);
    }

    // Force ~15+ chunks using 512-byte chunk target; verify O(1) header + full stream decode.
    const ckpt = try st.encodeCheckpointOpts(a, .{ .chunk_target_bytes = 512 });
    defer a.free(ckpt);
    try std.testing.expectEqualStrings(checkpoint_magic, ckpt[0..8]);
    // O(1) v4 header decode succeeds from ONLY the first 64 bytes without touching any chunks!
    const hdr = try ShardState.parseV4Header(ckpt[0..checkpoint_v4_header_bytes]);
    try std.testing.expectEqual(@as(u64, 202), hdr.shard_id);
    try std.testing.expectEqual(@as(u64, 40), hdr.live_count);

    var restored = try ShardState.decodeCheckpoint(a, ckpt);
    defer restored.deinit();
    try std.testing.expectEqual(@as(u64, 40), restored.live_count);
    try std.testing.expectEqual(@as(usize, 40), restored.entities.count());
    try std.testing.expectEqual(@as(usize, 20), restored.ttl_heap.items.len);
    try std.testing.expectEqual(ts_ms + 110, restored.minExpiresAtMs());
    try std.testing.expectEqual(@as(usize, 40), restored.idempotency.count());

    // Tamper 1 byte in header, chunk payload, EOF trailer, and trailing garbage -> all rejected!
    var bad_hdr = try a.dupe(u8, ckpt);
    defer a.free(bad_hdr);
    bad_hdr[10] ^= 0x01;
    try std.testing.expectError(error.CorruptShardCheckpoint, ShardState.parseV4Header(bad_hdr[0..checkpoint_v4_header_bytes]));
    try std.testing.expectError(error.CorruptShardCheckpoint, ShardState.decodeCheckpoint(a, bad_hdr));

    const trunc = ckpt[0 .. ckpt.len - 10];
    try std.testing.expectError(error.CorruptShardCheckpoint, ShardState.decodeCheckpoint(a, trunc));

    var with_extra = try a.alloc(u8, ckpt.len + 1);
    defer a.free(with_extra);
    @memcpy(with_extra[0..ckpt.len], ckpt);
    with_extra[ckpt.len] = 0;
    try std.testing.expectError(error.CorruptShardCheckpoint, ShardState.decodeCheckpoint(a, with_extra));

    // 3. Legacy `BRSHARD3` read compatibility + skipping legacy `!alive` tombstones + duplicate-key / live_count rejection (`S06#8`).
    {
        var w = codec.Writer{ .allocator = a };
        defer w.deinit();
        try w.int(u64, 202);
        try w.int(u64, 7);
        try w.int(u64, 1);
        try w.int(u64, 999);
        try w.int(u64, 1); // live_count = 1
        try w.int(u8, 0);
        try w.int(u64, 0);
        try w.int(u32, 2); // 1 live + 1 legacy tombstone
        // Entity 1: live
        const inc1_v3: [16]u8 = @splat(1);
        const rev1_v3: [32]u8 = @splat(2);
        try w.blob("legacy-live");
        try w.bytes.appendSlice(a, &inc1_v3);
        try w.bytes.appendSlice(a, &rev1_v3);
        try w.int(u8, 1);
        try w.int(u32, 1);
        try w.int(u32, 0);
        try w.int(u32, 0);
        try w.int(u32, 10);
        try w.int(u32, 0);
        try w.int(u64, 0);
        try w.int(u64, 500);
        try w.int(u64, 6);
        // Entity 2: legacy tombstone (`alive == 0`) -> MUST be dropped on decode!
        const inc2_v3: [16]u8 = @splat(3);
        const rev2_v3: [32]u8 = @splat(4);
        try w.blob("legacy-dead");
        try w.bytes.appendSlice(a, &inc2_v3);
        try w.bytes.appendSlice(a, &rev2_v3);
        try w.int(u8, 0);
        try w.int(u32, 0);
        try w.int(u32, 0);
        try w.int(u32, 0);
        try w.int(u32, 0);
        try w.int(u32, 0);
        try w.int(u64, 0);
        try w.int(u64, 501);
        try w.int(u64, 7);
        try w.int(u32, 0); // 0 idempotency records

        const raw = w.bytes.items;
        const v3_frame = try a.alloc(u8, 20 + raw.len);
        defer a.free(v3_frame);
        @memcpy(v3_frame[0..8], checkpoint_v3_magic);
        std.mem.writeInt(u32, v3_frame[8..12], @intCast(raw.len), .little);
        std.mem.writeInt(u32, v3_frame[12..16], 0, .little);
        std.mem.writeInt(u32, v3_frame[16..20], Crc32.hash(raw), .little);
        @memcpy(v3_frame[20..], raw);

        var dec_v3 = try ShardState.decodeCheckpoint(a, v3_frame);
        defer dec_v3.deinit();
        try std.testing.expectEqual(@as(u64, 1), dec_v3.live_count);
        try std.testing.expectEqual(@as(usize, 1), dec_v3.entities.count());
        try std.testing.expect(dec_v3.entities.contains("legacy-live"));
        try std.testing.expect(!dec_v3.entities.contains("legacy-dead"));

        // Corrupt live_count mismatch (`live_count = 2` while only 1 live entity) -> rejected!
        std.mem.writeInt(u64, v3_frame[20 + 32 ..][0..8], 2, .little);
        std.mem.writeInt(u32, v3_frame[16..20], Crc32.hash(v3_frame[20..]), .little);
        try std.testing.expectError(error.CorruptShardCheckpoint, ShardState.decodeCheckpoint(a, v3_frame));
    }

    // 4. Pre-allocation bomb resistance on truncated/forged BRSHARD3 (4 GiB / 500 MiB) and BRSHARD4 (64 MiB chunk)!
    {
        var bomb_v3_4g: [20]u8 = @splat(0);
        @memcpy(bomb_v3_4g[0..8], checkpoint_v3_magic);
        std.mem.writeInt(u32, bomb_v3_4g[8..12], std.math.maxInt(u32), .little);
        try std.testing.expectError(error.CorruptShardCheckpoint, ShardState.decodeCheckpoint(a, &bomb_v3_4g));

        var bomb_v3_500m: [20]u8 = @splat(0);
        @memcpy(bomb_v3_500m[0..8], checkpoint_v3_magic);
        std.mem.writeInt(u32, bomb_v3_500m[8..12], 500 * 1024 * 1024, .little);
        std.mem.writeInt(u32, bomb_v3_500m[12..16], 400 * 1024 * 1024, .little);
        try std.testing.expectError(error.CorruptShardCheckpoint, ShardState.decodeCheckpoint(a, &bomb_v3_500m));

        // 77-byte BRSHARD4: valid 64B header + 13B chunk claiming 64 MiB uncompressed or compressed with 0 payload bytes.
        var bomb_v4: [checkpoint_v4_header_bytes + checkpoint_v4_chunk_header_bytes]u8 = @splat(0);
        @memcpy(bomb_v4[0..checkpoint_v4_header_bytes], ckpt[0..checkpoint_v4_header_bytes]);
        bomb_v4[checkpoint_v4_header_bytes] = 1; // entities chunk
        std.mem.writeInt(u32, bomb_v4[checkpoint_v4_header_bytes + 1 ..][0..4], max_checkpoint_chunk_bytes, .little);
        std.mem.writeInt(u32, bomb_v4[checkpoint_v4_header_bytes + 5 ..][0..4], 0, .little);
        // Use a tiny fixed 256 KiB arena to prove `readExactIncremental` never allocates 64 MiB!
        var fixed_mem: [256 * 1024]u8 = undefined;
        var fba = std.heap.FixedBufferAllocator.init(&fixed_mem);
        try std.testing.expectError(error.CorruptShardCheckpoint, ShardState.decodeCheckpoint(fba.allocator(), &bomb_v4));

        std.mem.writeInt(u32, bomb_v4[checkpoint_v4_header_bytes + 5 ..][0..4], max_checkpoint_chunk_bytes - 1, .little);
        fba.reset();
        try std.testing.expectError(error.CorruptShardCheckpoint, ShardState.decodeCheckpoint(fba.allocator(), &bomb_v4));
    }
}

test "ZS-366 ShardState recordIdempotency OOM safety and unified BatchReader strict flags" {
    const a = std.testing.allocator;

    // 1. OOM during `recordIdempotency` MUST leave zero dangling map keys or double-frees.
    var st = ShardState.init(a, 101);
    defer st.deinit();
    var failing = std.testing.FailingAllocator.init(a, .{ .fail_index = 2 });
    st.allocator = failing.allocator();
    const rec = IdempotencyRecord{
        .request_digest = @splat(0xaa),
        .tag = .applied,
        .incarnation = @splat(1),
        .revision = @splat(2),
        .hlc_ts = 100,
        .shard_index = 1,
    };
    const res = st.recordIdempotency("req-oom-1", rec);
    st.allocator = a;
    if (res) |_| {
        try std.testing.expectEqual(@as(usize, 1), st.idempotency.count());
        try std.testing.expectEqual(@as(usize, 1), st.idempotency_order.items.len);
    } else |err| {
        try std.testing.expectEqual(error.OutOfMemory, err);
        try std.testing.expectEqual(@as(usize, 0), st.idempotency.count());
        try std.testing.expectEqual(@as(usize, 0), st.idempotency_order.items.len);
    }

    // 2. Unified `BatchReader` rejects reserved `ttl_flags` bits (0x3c) and trailing garbage
    //    consistently across `batchContainsNonDelete`, `batchContainsTtlReap`, `batchIsBulkIngest`.
    const good_bulk = try encodeBatch(a, 101, &.{.{
        .op = .delete,
        .key = "k1",
        .request_id = "",
        .request_digest = @splat(0),
        .is_bulk_ingest = true,
    }});
    defer good_bulk.release();
    try std.testing.expect(!batchContainsNonDelete(good_bulk.bytes()));
    try std.testing.expect(batchIsBulkIngest(good_bulk.bytes()));

    // Append trailing garbage byte -> `batchContainsNonDelete` fails closed (`true`), `batchIsBulkIngest` returns `false`.
    const bad_trail = try a.alloc(u8, good_bulk.bytes().len + 1);
    defer a.free(bad_trail);
    @memcpy(bad_trail[0..good_bulk.bytes().len], good_bulk.bytes());
    bad_trail[good_bulk.bytes().len] = 0xff;
    try std.testing.expect(batchContainsNonDelete(bad_trail));
    try std.testing.expect(!batchIsBulkIngest(bad_trail));
}

test "ZS-358: reverse_purge_floors persist across BRSHARD4 checkpoint and enforce range+watermark" {
    const a = std.testing.allocator;
    var st = ShardState.init(a, 201);
    defer st.deinit();

    const mid: u64 = std.math.maxInt(u64) / 2;
    try st.recordReversePurgeFloor("art", 0, mid, 500, 10);
    // Non-monotonic older floor MUST NOT regress existing floor.
    try st.recordReversePurgeFloor("art", 0, mid, 400, 99);
    try std.testing.expectEqual(@as(usize, 1), st.reverse_purge_floors.items.len);
    try std.testing.expectEqual(@as(u64, 500), st.reverse_purge_floors.items[0].before_hlc);
    try std.testing.expectEqual(@as(u64, 10), st.reverse_purge_floors.items[0].before_index);

    // Round-trip through `BRSHARD4` checkpoint encoding/decoding.
    const ckpt = try st.encodeCheckpoint(a);
    defer a.free(ckpt);
    var st2 = try ShardState.decodeCheckpoint(a, ckpt);
    defer st2.deinit();
    try std.testing.expectEqual(@as(usize, 1), st2.reverse_purge_floors.items.len);

    // Find one key in `[0..mid]` and one sibling key in `[mid+1..max]`.
    var in_key: []u8 = &.{};
    defer a.free(in_key);
    var out_key: []u8 = &.{};
    defer a.free(out_key);
    var seq: usize = 0;
    while (in_key.len == 0 or out_key.len == 0) : (seq += 1) {
        const cand = try std.fmt.allocPrint(a, "k-{d}", .{seq});
        const d = try ids.entityDigest(.{ .kind = "art", .key = cand });
        const h = std.mem.readInt(u64, d[0..8], .big);
        if (h <= mid and in_key.len == 0) {
            in_key = cand;
        } else if (h > mid and out_key.len == 0) {
            out_key = cand;
        } else {
            a.free(cand);
        }
    }

    // In-range older `(hlc, idx) < (500, 10)` -> blocked; equal/newer -> allowed!
    try std.testing.expect(st2.isBelowReversePurgeFloor("art", in_key, 499, 999));
    try std.testing.expect(st2.isBelowReversePurgeFloor("art", in_key, 500, 9));
    try std.testing.expect(!st2.isBelowReversePurgeFloor("art", in_key, 500, 10));
    try std.testing.expect(!st2.isBelowReversePurgeFloor("art", in_key, 501, 1));
    // Sibling source shard out-of-range key & other kind -> NEVER blocked!
    try std.testing.expect(!st2.isBelowReversePurgeFloor("art", out_key, 100, 1));
    try std.testing.expect(!st2.isBelowReversePurgeFloor("other", in_key, 100, 1));

    // Full drop-collection clear removes floors for `"art"`.
    st2.clearReversePurgeFloorsForKind("art");
    try std.testing.expect(!st2.isBelowReversePurgeFloor("art", in_key, 100, 1));
}
