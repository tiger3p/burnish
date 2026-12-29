//! Self-Contained Per-Shard Search Indexer (`ShardEngine` + `Core` `Lane` +
//! `Generation` + `DenseReverse` `BRCSR002` + HLC Snapshot Publishing).
//!
//! Invariant (`ARCH-MULTIRAFT §3-4`):
//! - Consumes committed `Shard-Raft` mutations directly (single, batch, or
//!   shard-partitioned bulk `ingest`), storing raw bodies ONCE in `BodyStore`.
//! - Streams documents directly into `Core` via `native/lane.zig` (`TrackedWriter`),
//!   ingests pre-sorted `SegmentStats` into `Statistics` (`TermTable`), updates
//!   `Entities` and `Relations` (`ForwardPack` + `reverse` + `DenseReverse` CSR),
//!   and atomically publishes an immutable HLC-stamped `*Generation` into
//!   `ShardEngine.snapshots` — with **ZERO global `Publisher` or `ViewGrant`**.
//! - Supports cross-shard reverse edges (`applyReverseEdges`) so a shard mounted
//!   ONLY on its `RF=3` owner nodes maintains exact `DenseReverse` CSR for
//!   incoming edges from other shards without replicating other shards' logs!
const std = @import("std");
const A = std.mem.Allocator;
const envs = @import("../../runtime/environment.zig");
const executor = @import("../../runtime/executor.zig");
const runtime_parallel = @import("../../runtime/parallel.zig");
const codec = @import("../codec.zig");
const t = @import("../consensus/types.zig");
const hlc = @import("../journal/hlc.zig");
const ids = @import("../source/identity.zig");
const effect = @import("../source/effect.zig");
const Schema = @import("../source/schema.zig").Schema;
const model_doc = @import("wimble_kernel").model.document;
const generations = @import("../read/generation.zig");
const Generation = generations.Generation;
const Entities = @import("../read/entities.zig").Entities;
const Anchor = @import("../read/entities.zig").Anchor;
const Relations = @import("../read/relations.zig").Relations;
const RunMap = @import("../read/run_map.zig").RunMap;
const ForwardPack = @import("../read/forward_pack.zig");
const Lane = @import("../native/lane.zig").Lane;
const LaneLimits = @import("../native/lane.zig").Limits;
const LaneOutput = @import("../native/lane.zig").Output;
const DocumentInput = @import("../native/lane.zig").DocumentInput;
const Account = @import("../native/account.zig").Account;
const NativeImage = @import("../native/image.zig");
const ShardEngine = @import("shard_engine.zig").ShardEngine;
const SnapshotSlot = @import("shard_engine.zig").SnapshotSlot;
const shard_state = @import("shard_state.zig");
const raft_host = @import("../host/raft_host.zig");
const doc_stats = @import("wimble_kernel").index.prepare.term_stats;
const execution_mod = @import("wimble_kernel").runtime.execution;

/// Returns `true` iff `err` is strictly a deterministic per-document analysis,
/// inversion, or patch-value error (identical across all RF=3 replicas and WAL
/// replays) that must reject ONLY the offending document with 400 InvalidInput
/// rather than fencing the entire shard (`ZS-468`).
/// Infrastructure/OOM/disk/corruption errors ALWAYS return `false` so genuine
/// storage faults still fence the shard immediately.
pub fn isDeterministicDocError(err: anyerror) bool {
    return switch (err) {
        error.UnsupportedIndexTokenGraph,
        error.UnsupportedTokenGraph,
        error.InvalidTokenGraph,
        error.TooManyPositions,
        error.TooManyTokens,
        error.FieldTooLong,
        error.NormalizationTooLarge,
        error.QueryTooComplex,
        error.InvalidUtf8,
        error.ExternalAnalyzerFailure,
        error.TermTooLong,
        error.InvalidPatchIncrement,
        error.NumericOverflow,
        error.NumericUnderflow,
        => true,
        else => false,
    };
}

pub const ReferenceEdge = struct {
    field: []const u8,
    target_kind: []const u8,
    target_key: []const u8,
};

/// One entity write ready for `ShardIndexer` (values + outgoing references).
pub const IndexedDoc = struct {
    key: []const u8,
    op: shard_state.Op,
    incarnation: [16]u8,
    revision: [32]u8,
    /// Parsed `Core` document fields (for `.put`/`.patch`, empty on `.delete`).
    fields: []const model_doc.Field = &.{},
    /// Previous document's parsed `Core` fields (loaded from single `BodyStore`
    /// on overwrite/delete) for exact global BM25/TF-IDF subtraction.
    prior_fields: ?[]const model_doc.Field = null,
    /// Outgoing relation references belonging to this entity (atomically replaced on `.put`).
    references: []const ReferenceEdge = &.{},
    /// Snapshot-exact locator in `BodyStore` (`BREBDY01`) for deduplicated non-`.stored` text fields.
    body_ref: @import("body_store.zig").BodyRef = .{},
    /// Optional absolute HLC physical-millisecond expiration deadline (`0` = never expires).
    expires_at_ms: u64 = 0,
    /// Raw payload bytes size estimate for `Lane` admission.
    input_bytes: usize = 0,
    /// Optional pre-executed `LaneOutput` (built before `ShardState` mutation in
    /// `ShardWorker.applyCommitted` to isolate deterministic indexing errors without
    /// running text analysis twice). Owned by caller until consumed or cleaned up.
    prepared_output: ?LaneOutput = null,
    /// Non-null when this `.patch` modifies ONLY `canUpdateColumn()` fields (and/or
    /// relations/TTL) on an already-live document: updates Wimble's COW `ValueImage`
    /// in place via `NativeImage.applyChanges(..., live = true)` with ZERO text
    /// re-tokenization, ZERO vector rebuild, and ZERO new segment creation (`ZS-470`).
    column_updates: ?[]const NativeImage.FieldUpdate = null,
};

/// One incoming cross-shard reverse edge applied to a target shard's `Relations.reverse`
/// without replicating the source shard's document body or full log.
pub const IncomingReverseEdge = struct {
    field: []const u8,
    target_key: []const u8,
    source_kind: []const u8,
    source_key: []const u8,
    source_incarnation: [16]u8,
    source_revision: [32]u8,
    source_hlc: u64 = 0,
    source_index: u64 = 0,
    source_alive: bool = true,
    present: bool = true,
};

fn retainGenOpaque(ptr: *anyopaque) anyerror!*anyopaque {
    const g: *Generation = @ptrCast(@alignCast(ptr));
    return @ptrCast(try g.retain());
}

fn releaseGenOpaque(ptr: *anyopaque) void {
    const g: *Generation = @ptrCast(@alignCast(ptr));
    g.release();
}

fn refCountGenOpaque(ptr: *anyopaque) usize {
    const g: *Generation = @ptrCast(@alignCast(ptr));
    return g.refCount();
}

fn pad32(v16: [16]u8) [32]u8 {
    var out: [32]u8 = @splat(0);
    @memcpy(out[0..16], &v16);
    return out;
}

/// Arena-owned list of live incoming reverse edges extracted from `Generation.relations`.
pub const OwnedReverseEdges = struct {
    arena: std.heap.ArenaAllocator,
    edges: []IncomingReverseEdge,

    pub fn deinit(self: *OwnedReverseEdges) void {
        self.arena.deinit();
        self.* = undefined;
    }
};

pub const ShardIndexer = struct {
    allocator: A,
    env: *envs.Environment,
    dir: std.Io.Dir,
    boot: [16]u8,
    lane_limits: LaneLimits,
    shard_id: u64,
    range_first: u64 = 0,
    range_last: u64 = std.math.maxInt(u64),
    schema: *Schema,
    account: *Account,
    lane: *Lane,
    /// Optional pure-leaf executor for parallel intra-shard Core segment indexing.
    index_exec: ?*executor.Executor = null,
    max_index_workers: std.atomic.Value(usize) = std.atomic.Value(usize).init(1),
    extra_lanes: std.ArrayList(*Lane) = .empty,
    current: *Generation,
    /// During bulk ingest, defer `DenseReverse` CSR prewarming until `seal` /
    /// `checkpoint` / search to avoid rebuilding CSR on every intermediate flush.
    defer_csr_prewarm: bool = false,

    pub fn create(
        env: *envs.Environment,
        dir: std.Io.Dir,
        shard_id: u64,
        boot: [16]u8,
        schema: *Schema,
        limits: LaneLimits,
        engine: *ShardEngine,
    ) !ShardIndexer {
        const s = try schema.retain();
        errdefer s.release();
        const account = try Account.create(env, .{ .disk = limits.disk });
        errdefer account.release();
        const lane = try Lane.create(env, dir, shard_id, boot, s, limits, account);
        errdefer lane.destroy() catch unreachable;
        lane.enable_memory_delta = true;

        var init_builder = try generations.Builder.create(env, shard_id, s, null);
        defer init_builder.deinit();
        const gen = try init_builder.finishInitial();
        errdefer gen.release();
        try gen.trackOnAccount(account);
        try engine.bindIndexerAccount(account);

        // Attach initial empty Generation to the engine's bootstrap snapshot slot.
        if (engine.snapshots.items.len != 0) {
            const slot = &engine.snapshots.items[engine.snapshots.items.len - 1];
            slot.release();
            slot.generation = @ptrCast(try gen.retain());
            slot.retain_fn = retainGenOpaque;
            slot.release_fn = releaseGenOpaque;
            slot.ref_count_fn = refCountGenOpaque;
        }

        return .{
            .allocator = env.allocator,
            .env = env,
            .dir = dir,
            .boot = boot,
            .lane_limits = limits,
            .shard_id = shard_id,
            .schema = s,
            .account = account,
            .lane = lane,
            .current = gen,
        };
    }

    pub fn setIndexExecutor(self: *ShardIndexer, exec: *executor.Executor, workers: usize) void {
        self.index_exec = exec;
        self.max_index_workers.store(@max(@min(workers, 4), 1), .monotonic);
    }

    pub fn setMaxIndexWorkers(self: *ShardIndexer, workers: usize) void {
        self.max_index_workers.store(@max(@min(workers, 4), 1), .monotonic);
    }

    pub fn releaseUnits(self: *ShardIndexer) void {
        self.lane.releaseUnit();
        for (self.extra_lanes.items) |el| el.releaseUnit();
    }

    /// Atomically replace `engine.snapshots` with a single pre-allocated slot stamped
    /// at `effective_ts` (`>= old_closed_ts + 1`) and advance `engine.closed_ts` inside
    /// `engine.lockSnapshots()` so concurrent readers never observe heap UAF on
    /// `engine.snapshots`, unlocked `closed_ts` races, or pre-schema-change snapshots (`ZS-357`).
    fn commitSchemaSnapshotLocked(
        engine: *ShardEngine,
        fresh_slots: *std.ArrayList(SnapshotSlot),
        snap_gen: *Generation,
        effective_ts: hlc.Timestamp,
    ) void {
        fresh_slots.appendAssumeCapacity(.{
            .begin_ts = effective_ts,
            .end_ts = effective_ts,
            .shard_index = engine.state.applied_index,
            .live_count = engine.state.live_count,
            .generation = @ptrCast(snap_gen),
            .retain_fn = retainGenOpaque,
            .release_fn = releaseGenOpaque,
            .ref_count_fn = refCountGenOpaque,
        });
        var old_slots: std.ArrayList(SnapshotSlot) = .empty;
        defer {
            for (old_slots.items) |*slot| slot.release();
            old_slots.deinit(engine.allocator);
        }
        {
            engine.lockSnapshots();
            defer engine.unlockSnapshots();
            old_slots = engine.snapshots;
            engine.snapshots = fresh_slots.*;
            fresh_slots.* = .empty;
            if (effective_ts > engine.closed_ts) engine.closed_ts = effective_ts;
        }
    }

    /// Atomically exchange the active `*Schema` across the primary + auxiliary
    /// `Lane`s and install `fresh_gen` into `self.current` and `engine.snapshots`.
    fn commitExchangedGeneration(
        self: *ShardIndexer,
        engine: *ShardEngine,
        next_s: *Schema,
        fresh_gen: *Generation,
        effective_ts: hlc.Timestamp,
    ) !void {
        try fresh_gen.trackOnAccount(self.account);
        try engine.bindIndexerAccount(self.account);

        // Pre-retain snapshot ref, pre-allocate `fresh_slots`, and pre-retain one
        // schema ref per lane BEFORE mutating any pointer so commit is 100% infallible!
        const snap_gen = try fresh_gen.retain();
        var snap_transferred = false;
        errdefer if (!snap_transferred) snap_gen.release();

        var fresh_slots = try std.ArrayList(SnapshotSlot).initCapacity(engine.allocator, 1);
        errdefer fresh_slots.deinit(engine.allocator);

        const lane_refs = try self.allocator.alloc(*Schema, 1 + self.extra_lanes.items.len);
        defer self.allocator.free(lane_refs);
        var retained: usize = 0;
        errdefer for (lane_refs[0..retained]) |r| r.release();
        for (lane_refs) |*dst| {
            dst.* = try next_s.retain();
            retained += 1;
        }

        // === INFALLIBLE COMMIT PHASE (no `try` allowed below this line) ===
        var r0 = lane_refs[0];
        if (self.lane.exchangeSchema(&r0)) |u| u.destroy() catch {};
        r0.release();
        for (self.extra_lanes.items, 0..) |el, i| {
            var ri = lane_refs[1 + i];
            if (el.exchangeSchema(&ri)) |u| u.destroy() catch {};
            ri.release();
        }

        const old_schema = self.schema;
        self.schema = next_s;
        old_schema.release();

        const old_gen = self.current;
        self.current = fresh_gen;
        old_gen.release();

        commitSchemaSnapshotLocked(engine, &fresh_slots, snap_gen, effective_ts);
        snap_transferred = true;
    }

    /// Atomically exchange the active `*Schema` across the primary + auxiliary
    /// `Lane`s and reset `self.current` to a clean `*Generation` bound to
    /// `next_schema` ready for canonical `BodyStore` re-indexing.
    /// Pass `preserve_incoming_reverse = true` for in-place schema evolution, or
    /// `false` when installing an authoritative `BRSHDW02` snapshot bundle.
    pub fn exchangeSchema(
        self: *ShardIndexer,
        engine: *ShardEngine,
        next_schema: *Schema,
        effective_ts: hlc.Timestamp,
        preserve_incoming_reverse: bool,
    ) !void {
        const next_s = try next_schema.retain();
        var next_s_transferred = false;
        errdefer if (!next_s_transferred) next_s.release();

        var init_builder = try generations.Builder.create(self.env, self.shard_id, next_s, null);
        defer init_builder.deinit();
        if (preserve_incoming_reverse) {
            const prev_rels = self.current.relations();
            init_builder.relations.reverse = try prev_rels.reverse.fork();
            init_builder.relations.sources = try prev_rels.sources.fork();
            init_builder.relations.next_epoch = prev_rels.next_epoch;
            init_builder.relations.has_retired_sources = prev_rels.has_retired_sources;
            init_builder.relations.has_edge_deletes = prev_rels.has_edge_deletes;
        }
        const fresh_gen = try init_builder.finishHlc(effective_ts);
        var fresh_gen_transferred = false;
        errdefer if (!fresh_gen_transferred) fresh_gen.release();

        try self.commitExchangedGeneration(engine, next_s, fresh_gen, effective_ts);
        next_s_transferred = true;
        fresh_gen_transferred = true;
    }

    /// O(1) lightweight schema cutover (`ZS-357`) when Core `NativeSchema` and all
    /// canonical entity bodies/relations are unchanged: retains all Core `Native` parts,
    /// `Entities`, `Relations`, `DenseReverse` CSR, and `Statistics` under `next_schema`
    /// while atomically bumping `engine.snapshots` to `effective_ts` (`StalePage` safe).
    pub fn exchangeSchemaLightweight(
        self: *ShardIndexer,
        engine: *ShardEngine,
        next_schema: *Schema,
        effective_ts: hlc.Timestamp,
    ) !void {
        const next_s = try next_schema.retain();
        var next_s_transferred = false;
        errdefer if (!next_s_transferred) next_s.release();

        var rebound = try generations.Builder.createReboundSchema(self.env, self.shard_id, next_s, self.current);
        defer rebound.deinit();
        const fresh_gen = try rebound.finishHlc(effective_ts);
        var fresh_gen_transferred = false;
        errdefer if (!fresh_gen_transferred) fresh_gen.release();

        try self.commitExchangedGeneration(engine, next_s, fresh_gen, effective_ts);
        next_s_transferred = true;
        fresh_gen_transferred = true;
    }

    /// Off-snapshot streaming schema rebuild handle (`ZS-357`): builds the entire
    /// `v2` `*Generation` into a private `ShardIndexer` in bounded chunks so live
    /// concurrent readers keep serving the complete `v1` `engine.snapshots` with zero
    /// read stall, zero half-built index visibility, and zero partial state on error.
    pub const SchemaRebuildSession = struct {
        staging: ShardIndexer,

        pub fn indexChunk(
            self: *SchemaRebuildSession,
            engine: *ShardEngine,
            hlc_ts: hlc.Timestamp,
            docs: []const IndexedDoc,
        ) !void {
            if (docs.len == 0) return;
            _ = try self.staging.indexBatchRangeImpl(engine, hlc_ts, hlc_ts, docs, &.{}, null, false);
        }

        pub fn finishPrewarm(self: *SchemaRebuildSession, defer_csr_prewarm: bool) void {
            if (!defer_csr_prewarm and self.staging.current.needsCsrPrewarm()) {
                self.staging.current.prewarmCsrWithHint(null);
            }
        }

        pub fn deinit(self: *SchemaRebuildSession) void {
            self.staging.deinit();
            self.* = undefined;
        }
    };

    pub fn beginSchemaRebuild(
        self: *ShardIndexer,
        next_schema: *Schema,
        effective_ts: hlc.Timestamp,
        preserve_incoming_reverse: bool,
    ) !SchemaRebuildSession {
        const next_s = try next_schema.retain();
        errdefer next_s.release();
        const acct = try self.account.retain();
        errdefer acct.release();

        var stage_boot: [16]u8 = undefined;
        try self.env.io.randomSecure(&stage_boot);
        const stage_lane = try Lane.create(self.env, self.dir, self.shard_id, stage_boot, next_s, self.lane_limits, acct);
        errdefer stage_lane.destroy() catch unreachable;
        stage_lane.enable_memory_delta = true;

        var init_builder = try generations.Builder.create(self.env, self.shard_id, next_s, null);
        defer init_builder.deinit();
        if (preserve_incoming_reverse) {
            const prev_rels = self.current.relations();
            init_builder.relations.reverse = try prev_rels.reverse.fork();
            init_builder.relations.sources = try prev_rels.sources.fork();
            init_builder.relations.next_epoch = prev_rels.next_epoch;
            init_builder.relations.has_retired_sources = prev_rels.has_retired_sources;
            init_builder.relations.has_edge_deletes = prev_rels.has_edge_deletes;
        }
        const stage_gen = try init_builder.finishHlc(effective_ts);
        errdefer stage_gen.release();
        try stage_gen.trackOnAccount(acct);

        return .{
            .staging = .{
                .allocator = self.allocator,
                .env = self.env,
                .dir = self.dir,
                .boot = stage_boot,
                .lane_limits = self.lane_limits,
                .shard_id = self.shard_id,
                .range_first = self.range_first,
                .range_last = self.range_last,
                .schema = next_s,
                .account = acct,
                .lane = stage_lane,
                .index_exec = self.index_exec,
                .max_index_workers = std.atomic.Value(usize).init(self.max_index_workers.load(.monotonic)),
                .current = stage_gen,
                .defer_csr_prewarm = true,
            },
        };
    }

    /// Atomically swap a completed `SchemaRebuildSession` into `self` and
    /// `engine.snapshots`. All swapped-out `v1` lanes/schema/generation are placed
    /// back into `session` and cleaned up cleanly by `session.deinit()`.
    pub fn commitSchemaRebuild(
        self: *ShardIndexer,
        engine: *ShardEngine,
        session: *SchemaRebuildSession,
        effective_ts: hlc.Timestamp,
    ) !void {
        try engine.bindIndexerAccount(self.account);
        const snap_gen = try session.staging.current.retain();
        var snap_transferred = false;
        errdefer if (!snap_transferred) snap_gen.release();

        var fresh_slots = try std.ArrayList(SnapshotSlot).initCapacity(engine.allocator, 1);
        errdefer fresh_slots.deinit(engine.allocator);

        // === INFALLIBLE COMMIT PHASE (no `try` allowed below this line) ===
        std.mem.swap(*Lane, &self.lane, &session.staging.lane);
        std.mem.swap(std.ArrayList(*Lane), &self.extra_lanes, &session.staging.extra_lanes);
        std.mem.swap([16]u8, &self.boot, &session.staging.boot);
        std.mem.swap(*Schema, &self.schema, &session.staging.schema);
        std.mem.swap(*Generation, &self.current, &session.staging.current);

        commitSchemaSnapshotLocked(engine, &fresh_slots, snap_gen, effective_ts);
        snap_transferred = true;
    }

    /// Reset `self.current` to a fresh empty `*Generation` under the current
    /// schema (used before a forced snapshot reinstall so stale documents from
    /// a prior Raft snapshot/log are never mixed with the new snapshot).
    pub fn resetEmpty(self: *ShardIndexer, engine: *ShardEngine, preserve_incoming_reverse: bool) !void {
        var init_builder = try generations.Builder.create(self.env, self.shard_id, self.schema, null);
        defer init_builder.deinit();
        if (preserve_incoming_reverse) {
            const prev_rels = self.current.relations();
            init_builder.relations.reverse = try prev_rels.reverse.fork();
            init_builder.relations.sources = try prev_rels.sources.fork();
            init_builder.relations.next_epoch = prev_rels.next_epoch;
            init_builder.relations.has_retired_sources = prev_rels.has_retired_sources;
            init_builder.relations.has_edge_deletes = prev_rels.has_edge_deletes;
        }
        const fresh_gen = try init_builder.finishHlc(engine.closed_ts);
        errdefer fresh_gen.release();
        try fresh_gen.trackOnAccount(self.account);
        try engine.bindIndexerAccount(self.account);
        const snap_gen = try fresh_gen.retain();
        errdefer snap_gen.release();
        var fresh_slots = try std.ArrayList(@import("shard_engine.zig").SnapshotSlot).initCapacity(engine.allocator, 1);
        errdefer fresh_slots.deinit(engine.allocator);

        const old_gen = self.current;
        self.current = fresh_gen;
        old_gen.release();

        var old_slots: std.ArrayList(@import("shard_engine.zig").SnapshotSlot) = .empty;
        defer {
            for (old_slots.items) |*slot| slot.release();
            old_slots.deinit(engine.allocator);
        }
        {
            engine.lockSnapshots();
            defer engine.unlockSnapshots();
            old_slots = engine.snapshots;
            fresh_slots.appendAssumeCapacity(.{
                .begin_ts = engine.closed_ts,
                .end_ts = engine.closed_ts,
                .shard_index = engine.state.applied_index,
                .live_count = engine.state.live_count,
                .generation = @ptrCast(snap_gen),
                .retain_fn = retainGenOpaque,
                .release_fn = releaseGenOpaque,
                .ref_count_fn = refCountGenOpaque,
            });
            engine.snapshots = fresh_slots;
            fresh_slots = .empty;
        }
    }

    pub fn deinit(self: *ShardIndexer) void {
        self.current.release();
        for (self.extra_lanes.items) |el| el.destroy() catch unreachable;
        self.extra_lanes.deinit(self.allocator);
        self.lane.destroy() catch unreachable;
        self.account.release();
        self.schema.release();
        self.* = undefined;
    }

    fn slotHasExternalReaders(self: *const ShardIndexer, slot: @import("shard_engine.zig").SnapshotSlot) bool {
        const cur_ptr: *const anyopaque = @ptrCast(self.current);
        const baseline: usize = if (slot.generation == cur_ptr) 2 else 1;
        return slot.hasExternalReaders(baseline);
    }

    /// Adopt an already-restored immutable `*Generation` (e.g. from `BRIMAGE6` +
    /// `BRCSR002` via `restart.openHlc`) in O(1) on Warm Restart or checkpoint rebase.
    pub fn adoptRestored(self: *ShardIndexer, engine: *ShardEngine, restored: *Generation, hlc_ts: hlc.Timestamp) !void {
        try restored.trackOnAccount(self.account);
        try engine.bindIndexerAccount(self.account);
        const next_gen = try restored.retain();
        errdefer next_gen.release();
        const now = std.Io.Clock.awake.now(engine.io).nanoseconds;
        const frozen = engine.isBackupEvictionFrozen(now);
        // Zero-mutation storage rebase (Warm Restart / checkpoint / compaction):
        // preserve `begin_ts` of any live slot instead of fabricating a `[T_tick .. T_tick]`
        // or `[last_hlc .. eff_ts]` slot that would reject historical HLC cuts as stale!
        var evicted: std.ArrayList(@import("shard_engine.zig").SnapshotSlot) = .empty;
        defer {
            for (evicted.items) |*s| s.release();
            evicted.deinit(engine.allocator);
        }
        var need_bind = false;
        {
            const retained = try next_gen.retain();
            var retained_used = false;
            errdefer if (!retained_used) retained.release();

            engine.lockSnapshots();
            defer engine.unlockSnapshots();
            const eff_ts = @max(hlc_ts, engine.closed_ts);
            if (engine.snapshots.items.len <= 1) {
                const has_live_slot = engine.snapshots.items.len == 1 and engine.snapshots.items[0].generation != null;
                const preserved_begin = if (engine.snapshots.items.len == 1)
                    (if (frozen or has_live_slot)
                        engine.snapshots.items[0].begin_ts
                    else
                        @max(engine.snapshots.items[0].begin_ts, engine.state.last_hlc))
                else
                    engine.state.last_hlc;
                const pinned_prev = engine.snapshots.items.len == 1 and self.slotHasExternalReaders(engine.snapshots.items[0]);
                try engine.snapshots.ensureUnusedCapacity(engine.allocator, 1);
                if (!pinned_prev) {
                    evicted.appendSlice(engine.allocator, engine.snapshots.items) catch {
                        for (engine.snapshots.items) |*s| s.release();
                    };
                    engine.snapshots.clearRetainingCapacity();
                }
                engine.snapshots.appendAssumeCapacity(.{
                    .begin_ts = preserved_begin,
                    .end_ts = eff_ts,
                    .shard_index = engine.state.applied_index,
                    .live_count = engine.state.live_count,
                    .generation = @ptrCast(retained),
                    .retain_fn = retainGenOpaque,
                    .release_fn = releaseGenOpaque,
                    .ref_count_fn = refCountGenOpaque,
                });
                retained_used = true;
                engine.closed_ts = eff_ts;
            } else {
                const last = &engine.snapshots.items[engine.snapshots.items.len - 1];
                if (last.shard_index == engine.state.applied_index and !self.slotHasExternalReaders(last.*)) {
                    const prev_slot = last.*;
                    evicted.append(engine.allocator, prev_slot) catch {
                        var ps = prev_slot;
                        ps.release();
                    };
                    last.generation = @ptrCast(retained);
                    last.retain_fn = retainGenOpaque;
                    last.release_fn = releaseGenOpaque;
                    last.ref_count_fn = refCountGenOpaque;
                    last.end_ts = @max(last.end_ts, eff_ts);
                    last.live_count = engine.state.live_count;
                    retained_used = true;
                    engine.closed_ts = @max(engine.closed_ts, eff_ts);
                } else {
                    need_bind = true;
                }
            }
            if (!retained_used) retained.release();
        }
        if (need_bind) {
            const eff_ts = @max(hlc_ts, engine.closed_ts);
            try self.bindToEngine(engine, eff_ts, eff_ts, next_gen);
        }
        // Infallible commit point: swap `self.current` ONLY after snapshot/engine
        // publication succeeds so `errdefer next_gen.release()` can never UAF (`ZS-387`).
        const prev = self.current;
        self.current = next_gen;
        prev.release();
    }

    /// Acquire the immutable `*Generation` covering `read_ts` directly from
    /// `engine`'s HLC snapshot ring (zero `Publisher`, zero `ViewGrant`).
    pub fn acquireGenerationAt(engine: *const ShardEngine, read_ts: hlc.Timestamp) !union(enum) {
        ready: *Generation,
        wait: hlc.Timestamp,
        stale,
    } {
        switch (engine.snapshotAt(read_ts)) {
            .ready => |slot| {
                if (slot.generation) |raw| {
                    const g: *Generation = @ptrCast(@alignCast(raw));
                    return .{ .ready = try g.retain() };
                }
                // Fall back to the newest materialized Generation if a transient
                // bulk placeholder slot hasn't bound its Generation yet.
                var i = engine.snapshots.items.len;
                while (i > 0) {
                    i -= 1;
                    if (engine.snapshots.items[i].generation) |raw| {
                        const g: *Generation = @ptrCast(@alignCast(raw));
                        return .{ .ready = try g.retain() };
                    }
                }
                return error.MissingGeneration;
            },
            .wait => |cur| return .{ .wait = cur },
            .stale => return .stale,
        }
    }

    /// Apply a batch of committed shard mutations (`docs`) and optional incoming
    /// cross-shard reverse edges (`incoming_edges`) at `hlc_ts`, sealing a new
    /// immutable `*Generation` directly into `engine.snapshots`.
    pub fn indexBatch(
        self: *ShardIndexer,
        engine: *ShardEngine,
        hlc_ts: hlc.Timestamp,
        docs: []const IndexedDoc,
        incoming_edges: []const IncomingReverseEdge,
    ) !*Generation {
        return self.indexBatchRange(engine, hlc_ts, hlc_ts, docs, incoming_edges);
    }

    pub fn indexBatchRange(
        self: *ShardIndexer,
        engine: *ShardEngine,
        first_ts: hlc.Timestamp,
        hlc_ts: hlc.Timestamp,
        docs: []const IndexedDoc,
        incoming_edges: []const IncomingReverseEdge,
    ) !*Generation {
        return self.indexBatchRangeImpl(engine, first_ts, hlc_ts, docs, incoming_edges, null, true);
    }

    pub fn indexBatchWithPrepared(
        self: *ShardIndexer,
        engine: *ShardEngine,
        hlc_ts: hlc.Timestamp,
        docs: []const IndexedDoc,
        incoming_edges: []const IncomingReverseEdge,
        prepared_slices: ?[]LaneSliceResult,
    ) !*Generation {
        return self.indexBatchRangeImpl(engine, hlc_ts, hlc_ts, docs, incoming_edges, prepared_slices, true);
    }

    /// Build `DocumentInput` with injected internal `kind`/`key` fields in `fa`.
    pub fn makeDocumentInput(
        self: *const ShardIndexer,
        fa: A,
        key: []const u8,
        fields: []const model_doc.Field,
        input_bytes: usize,
        hlc_ts: hlc.Timestamp,
    ) !DocumentInput {
        const ek = ids.EntityKey{ .kind = self.schema.kind, .key = key };
        var has_kind = false;
        var has_key = false;
        for (fields) |f| {
            if (f.field == self.schema.kind_field) has_kind = true;
            if (f.field == self.schema.key_field) has_key = true;
        }
        const extra: usize = @as(usize, @intFromBool(!has_kind)) + @as(usize, @intFromBool(!has_key));
        const full_fields: []const model_doc.Field = if (extra == 0) fields else blk: {
            const ff = try fa.alloc(model_doc.Field, fields.len + extra);
            @memcpy(ff[0..fields.len], fields);
            var pos = fields.len;
            if (!has_kind) {
                ff[pos] = .{ .field = self.schema.kind_field, .value = .{ .string = ek.kind } };
                pos += 1;
            }
            if (!has_key) {
                ff[pos] = .{ .field = self.schema.key_field, .value = .{ .binary = ek.key } };
            }
            break :blk ff;
        };
        return .{
            .key = ek,
            .doc = .{ .fields = full_fields },
            .input_bytes = @max(input_bytes, 64),
            .version = hlc_ts,
        };
    }

    /// Execute `Lane` analysis + inversion for one live document BEFORE mutating
    /// `ShardState`/`BodyStore`, detaching any caller request execution scope.
    pub fn prepareSingleDocument(
        self: *ShardIndexer,
        fa: A,
        key: []const u8,
        fields: []const model_doc.Field,
        input_bytes: usize,
        hlc_ts: hlc.Timestamp,
    ) !LaneOutput {
        var detached_scope = execution_mod.Scope{ .cancelled = null, .max_work = std.math.maxInt(usize), .local_only = true };
        detached_scope.enterWithParent(null);
        defer detached_scope.leave();

        const doc_in = try self.makeDocumentInput(fa, key, fields, input_bytes, hlc_ts);
        return self.lane.executeDocuments(&.{doc_in});
    }

    /// Execute `Lane` analysis + inversion for a whole slice of live documents
    /// BEFORE mutating `ShardState`/`BodyStore` (optimistic 1-segment batch path,
    /// using parallel auxiliary `Lane`s automatically for large batches).
    pub fn prepareDocumentSlice(
        self: *ShardIndexer,
        a: A,
        items: []const DocumentInput,
        out: *std.ArrayList(LaneSliceResult),
    ) !void {
        var detached_scope = execution_mod.Scope{ .cancelled = null, .max_work = std.math.maxInt(usize), .local_only = true };
        detached_scope.enterWithParent(null);
        defer detached_scope.leave();

        var total_live_bytes: usize = 0;
        for (items) |in| total_live_bytes +|= in.input_bytes;
        const max_w = self.max_index_workers.load(.monotonic);
        const has_dense_vec = @import("../native/image.zig").Image.hasDenseVectorSchema(self.schema);
        const par_n: usize = if (self.index_exec != null and max_w > 1 and
            items.len >= 32 and total_live_bytes >= 512 * 1024 and
            (!has_dense_vec or items.len > 1024))
            @min(max_w, @min(items.len / 16, 4))
        else
            1;

        if (par_n > 1) {
            try self.prepareSliceParallel(a, items, total_live_bytes, par_n, out);
        } else {
            try executeSliceAll(self.lane, a, items, out);
        }
    }

    fn indexBatchRangeImpl(
        self: *ShardIndexer,
        engine: *ShardEngine,
        first_ts: hlc.Timestamp,
        hlc_ts: hlc.Timestamp,
        docs: []const IndexedDoc,
        incoming_edges: []const IncomingReverseEdge,
        prepared_slices: ?[]LaneSliceResult,
        publish_to_engine: bool,
    ) !*Generation {
        // Detach any caller request `execution.Scope` (e.g. a client `CallJob` flushing
        // bulk docs on `cpu_exec`) so committed indexing NEVER charges or cancels against
        // an unrelated client request (`[Critical-1]`, `ZS-262`)!
        var detached_scope = execution_mod.Scope{ .cancelled = null, .max_work = std.math.maxInt(usize), .local_only = true };
        detached_scope.enterWithParent(null);
        defer detached_scope.leave();

        const a = self.allocator;
        var builder = try generations.Builder.create(self.env, self.shard_id, self.schema, self.current);
        defer builder.deinit();

        const kind = self.schema.kind;
        var field_arena = std.heap.ArenaAllocator.init(a);
        defer field_arena.deinit();
        const fa = field_arena.allocator();

        var live_inputs: std.ArrayList(DocumentInput) = .empty;
        defer live_inputs.deinit(a);
        var key_buf = codec.Writer{ .allocator = a };
        defer key_buf.deinit();
        var val_buf = codec.Writer{ .allocator = a };
        defer val_buf.deinit();

        var retire_changes: std.ArrayList(NativeImage.Image.Change) = .empty;
        defer retire_changes.deinit(a);

        // Flat contiguous `RunMap.Batch` buffers — flush ONCE per `indexBatch` into
        // one sorted `*MemRun` per table instead of 1-entry `RunMap.put` per doc/edge!
        var entities_batch = RunMap.Batch{};
        defer entities_batch.deinit(a);
        var sources_batch = RunMap.Batch.initIndexed();
        defer sources_batch.deinit(a);
        var forward_batch = RunMap.Batch{};
        defer forward_batch.deinit(a);
        var reverse_batch = RunMap.Batch{};
        defer reverse_batch.deinit(a);

        // Coalesce repeated mutations to the same key within one batch / bulk buffer:
        // preserve the FIRST entry's `prior_fields` (matching `builder.native` pre-batch
        // state) and apply ONLY the FINAL op/fields/references/incarnation/revision!
        // Prevents phantom deleted docs and double-subtracted BM25 stats on `[PUT, DELETE]`
        // or `[PUT v1, PUT v2]`!
        var coalesced: std.ArrayList(IndexedDoc) = .empty;
        defer coalesced.deinit(a);
        var key_to_slot: std.StringHashMapUnmanaged(usize) = .empty;
        defer key_to_slot.deinit(a);
        try coalesced.ensureTotalCapacity(a, docs.len);
        try key_to_slot.ensureTotalCapacity(a, @intCast(docs.len));
        for (docs) |d| {
            const gop = try key_to_slot.getOrPut(a, d.key);
            if (!gop.found_existing) {
                gop.value_ptr.* = coalesced.items.len;
                coalesced.appendAssumeCapacity(d);
            } else {
                const slot = &coalesced.items[gop.value_ptr.*];
                const initial_prior = slot.prior_fields;
                const prev_was_col_only = (slot.op == .patch and slot.column_updates != null);
                slot.* = d;
                // A column-only PATCH intentionally omits `prior_fields` because lexical &
                // sparse fields are unchanged; keep the subsequent mutation's decoded
                // `prior_fields` (which carries the exact pre-batch lexical/sparse fields).
                if (!prev_was_col_only) {
                    slot.prior_fields = initial_prior;
                }
            }
        }

        const sparse_stats = @import("../read/sparse_statistics.zig");
        var sparse_delta: sparse_stats.Delta = .{};
        defer sparse_delta.deinit(a);
        var has_sparse_delta = false;

        // 1. Update Entities (`keys`), Relations (`sources`/`forward`/`reverse`),
        //    and collect live documents for single-pass `Core` indexing.
        for (coalesced.items) |d| {
            const ek = ids.EntityKey{ .kind = kind, .key = d.key };
            key_buf.bytes.clearRetainingCapacity();
            try ids.writeEntity(&key_buf, ek);

            // Check if this key previously had a live native document (for deletion/replacement/column-update).
            const prior_loc = try builder.native.locate(a, ek);
            const is_column_only_patch = (d.op == .patch and d.column_updates != null and prior_loc != null);
            const before_doc: ?model_doc.Document = if (!is_column_only_patch and prior_loc != null and d.prior_fields != null)
                .{ .fields = d.prior_fields.? }
            else
                null;
            if (is_column_only_patch) {
                const cu = d.column_updates.?;
                if (cu.len != 0) {
                    try retire_changes.append(a, .{ .key = ek, .fields = cu, .live = true });
                }
            } else if (prior_loc != null) {
                // Subtract old document's exact lexical stats before deleting/replacing!
                if (d.prior_fields) |prev_fields| {
                    var old_stats = try doc_stats.DocumentStats.analyze(a, self.schema.native, .{ .fields = prev_fields });
                    defer old_stats.deinit();
                    try builder.statistics.apply(a, &old_stats, null, hlc_ts);
                }
                try retire_changes.append(a, .{ .key = ek, .fields = &.{}, .live = false });
            }

            const inc32 = pad32(d.incarnation);
            const doc_exp: u64 = if (d.op != .delete) d.expires_at_ms else 0;
            if (doc_exp != 0 and doc_exp < builder.min_expires_at_ms) {
                builder.min_expires_at_ms = doc_exp;
            }
            const anchor = Anchor{
                .metadata = .{
                    .present = (d.op != .delete),
                    .incarnation = inc32,
                    .revision = d.revision,
                },
                .generation = Anchor.packBodyRef(d.revision, if (d.op != .delete) d.body_ref else .{}),
                .version = hlc_ts,
                .expires_at_ms = doc_exp,
            };
            val_buf.bytes.clearRetainingCapacity();
            try anchor.write(&val_buf);
            try entities_batch.append(a, key_buf.bytes.items, val_buf.bytes.items);

            // Update shard-local Relations (`sources` + `forward` + same-shard `reverse`).
            try self.applyEntityRelations(a, &builder.relations, &sources_batch, &forward_batch, &reverse_batch, ek, d, inc32, hlc_ts, engine.state.applied_index);

            var after_doc: ?model_doc.Document = null;
            if (d.op != .delete and !is_column_only_patch) {
                var has_kind = false;
                var has_key = false;
                for (d.fields) |f| {
                    if (f.field == self.schema.kind_field) has_kind = true;
                    if (f.field == self.schema.key_field) has_key = true;
                }
                const extra: usize = @as(usize, @intFromBool(!has_kind)) + @as(usize, @intFromBool(!has_key));
                const full_fields = if (extra == 0) d.fields else blk: {
                    const ff = try fa.alloc(model_doc.Field, d.fields.len + extra);
                    @memcpy(ff[0..d.fields.len], d.fields);
                    var pos = d.fields.len;
                    if (!has_kind) {
                        ff[pos] = .{ .field = self.schema.kind_field, .value = .{ .string = ek.kind } };
                        pos += 1;
                    }
                    if (!has_key) {
                        ff[pos] = .{ .field = self.schema.key_field, .value = .{ .binary = ek.key } };
                    }
                    break :blk ff;
                };
                after_doc = .{ .fields = full_fields };
                if (prepared_slices == null and d.prepared_output == null) {
                    try live_inputs.append(a, .{
                        .key = ek,
                        .doc = after_doc.?,
                        .input_bytes = @max(d.input_bytes, 64),
                        .version = hlc_ts,
                    });
                }
            }

            if (docHasSparse(before_doc) or docHasSparse(after_doc)) {
                try sparse_delta.add(a, before_doc, after_doc);
                has_sparse_delta = true;
            }
        }

        if (has_sparse_delta) {
            _ = try builder.statistics.sparse.applyDelta(a, &sparse_delta);
        }

        // COW-retire deleted/replaced documents (preserving all older HLC snapshots untouched!).
        if (retire_changes.items.len != 0) {
            try builder.native.applyChanges(self.env, retire_changes.items);
        }

        // 2. Apply any incoming cross-shard reverse edges (target lives on this shard).
        for (incoming_edges) |edge| {
            try self.applyIncomingReverseEdge(a, &engine.state, &builder.relations, &sources_batch, &reverse_batch, edge);
        }

        // Flush all 4 `RunMap.Batch` staging buffers into ONE sorted `*MemRun` each!
        try entities_batch.flushInto(&builder.entities.keys, a);
        try sources_batch.flushInto(&builder.relations.sources, a);
        try forward_batch.flushInto(&builder.relations.forward, a);
        try reverse_batch.flushInto(&builder.relations.reverse, a);

        // 3. Install any pre-built `LaneOutput`s (from pre-commit validation) and stream
        //    remaining live documents into Core via `Lane.executeDocuments`!
        if (prepared_slices) |pslices| {
            for (pslices) |*sr| {
                try installLaneOutput(a, &builder, hlc_ts, sr.slice, &sr.output);
            }
        } else {
            for (coalesced.items) |*d| {
                if (d.op != .delete) {
                    if (d.prepared_output) |*po| {
                        const ek = ids.EntityKey{ .kind = kind, .key = d.key };
                        const doc_in = DocumentInput{
                            .key = ek,
                            .doc = .{ .fields = d.fields },
                            .input_bytes = @max(d.input_bytes, 64),
                            .version = hlc_ts,
                        };
                        try installLaneOutput(a, &builder, hlc_ts, &.{doc_in}, po);
                    }
                }
            }
        }
        if (live_inputs.items.len != 0) {
            var total_live_bytes: usize = 0;
            for (live_inputs.items) |in| total_live_bytes +|= in.input_bytes;

            const max_w = self.max_index_workers.load(.monotonic);
            const has_dense_vec = @import("../native/image.zig").Image.hasDenseVectorSchema(self.schema);
            const par_n: usize = if (self.index_exec != null and max_w > 1 and
                live_inputs.items.len >= 32 and total_live_bytes >= 512 * 1024 and
                (!has_dense_vec or live_inputs.items.len > 1024))
                @min(max_w, @min(live_inputs.items.len / 16, 4))
            else
                1;

            if (par_n > 1) {
                try self.executeDocumentsParallel(a, &builder, hlc_ts, live_inputs.items, total_live_bytes, par_n);
            } else {
                const existing_docs = self.current.statistics().documents;
                self.lane.defer_vector_graph_below_docs = if (has_dense_vec and existing_docs >= 256) 1024 else 0;
                defer self.lane.defer_vector_graph_below_docs = 0;
                var pos: usize = 0;
                var chunk_len: usize = live_inputs.items.len;
                while (pos < live_inputs.items.len) {
                    const take = @min(chunk_len, live_inputs.items.len - pos);
                    const slice = live_inputs.items[pos..][0..take];
                    var output = self.lane.executeDocuments(slice) catch |err| {
                        if (err == error.NativeCohortTooLarge and take > 1) {
                            chunk_len = @max(take / 2, 1);
                            continue;
                        }
                        return err;
                    };
                    defer output.deinit();
                    try installLaneOutput(a, &builder, hlc_ts, slice, &output);
                    pos += take;
                }
            }
        }
        try builder.native.pruneDeadParts(a);
        if (builder.statistics.documents == engine.state.live_count and
            (engine.state.live_count == 0 or engine.state.entities.count() != 0))
        {
            builder.min_expires_at_ms = engine.state.minExpiresAtMs();
        }

        // 4. Seal immutable HLC-stamped `*Generation` and bind it to `engine.snapshots`!
        const next_gen = try builder.finishHlc(hlc_ts);
        errdefer next_gen.release();
        try next_gen.trackOnAccount(self.account);
        if (publish_to_engine) {
            try engine.bindIndexerAccount(self.account);
        }

        // Prewarm disk-backed DenseReverse CSR (`BRCSR002`) when disk runs changed
        // (deferred while buffering `is_bulk_ingest` batches until non-bulk write / 0-edge fence / `checkpoint`).
        // Never rebuild a non-inheritable RAM-only CSR synchronously on every online mutation.
        if (publish_to_engine and !self.defer_csr_prewarm and next_gen.needsDiskCsrPrewarm()) {
            next_gen.prewarmCsrWithHint(self.current.currentCsr());
        }

        if (publish_to_engine) {
            try self.bindToEngine(engine, first_ts, hlc_ts, next_gen);
        }
        const prev_gen = self.current;
        self.current = next_gen;
        prev_gen.release();
        return next_gen;
    }

    pub const LaneSliceResult = struct {
        slice: []const DocumentInput,
        output: LaneOutput,
    };

    fn installLaneOutput(
        a: A,
        builder: *generations.Builder,
        hlc_ts: hlc.Timestamp,
        slice: []const DocumentInput,
        output: *LaneOutput,
    ) !void {
        const addrs = output.seal.addresses();
        const receipts = try a.alloc(NativeImage.Receipt, addrs.len);
        defer a.free(receipts);
        for (addrs, receipts, 0..) |addr, *dst, i| {
            dst.* = .{
                .key = slice[i].key,
                .layout = addr.layout,
                .doc = addr.doc,
            };
        }
        try builder.native.install(a, output.part, receipts);
        for (output.seal.stats()) |*seg_stats| {
            try builder.statistics.applySegmentStats(a, seg_stats, hlc_ts);
        }
    }

    fn executeSliceAll(lane: *Lane, a: A, items: []const DocumentInput, out: *std.ArrayList(LaneSliceResult)) !void {
        var pos: usize = 0;
        var chunk_len: usize = items.len;
        while (pos < items.len) {
            const take = @min(chunk_len, items.len - pos);
            const slice = items[pos..][0..take];
            var output = lane.executeDocuments(slice) catch |err| {
                if (err == error.NativeCohortTooLarge and take > 1) {
                    chunk_len = @max(take / 2, 1);
                    continue;
                }
                return err;
            };
            errdefer output.deinit();
            try out.append(a, .{ .slice = slice, .output = output });
            pos += take;
        }
    }

    fn prepareSliceParallel(
        self: *ShardIndexer,
        a: A,
        items: []const DocumentInput,
        total_bytes: usize,
        par_n: usize,
        out: *std.ArrayList(LaneSliceResult),
    ) !void {
        const exec = self.index_exec.?;

        // Lazily create up to `par_n - 1` auxiliary `Lane`s sharing `self.account`.
        const aux_limits = LaneLimits{
            .heap = @max(self.lane_limits.heap / par_n, 32 * 1024 * 1024),
            .disk = self.lane_limits.disk,
            .mapping = self.lane_limits.mapping,
        };
        while (self.extra_lanes.items.len < par_n - 1) {
            const lane_idx: u64 = self.extra_lanes.items.len + 1;
            var bh = std.crypto.hash.sha2.Sha256.init(.{});
            bh.update(&self.boot);
            bh.update(&std.mem.toBytes(lane_idx));
            const lane_boot = bh.finalResult()[0..16].*;
            const el = try Lane.create(self.env, self.dir, self.shard_id, lane_boot, self.schema, aux_limits, self.account);
            errdefer el.destroy() catch unreachable;
            try self.extra_lanes.append(self.allocator, el);
        }

        // Partition `items` into `par_n` byte-balanced contiguous slices.
        var slices: [4][]const DocumentInput = undefined;
        var actual_n: usize = 0;
        {
            const target = @max(total_bytes / par_n, 1);
            var start: usize = 0;
            for (0..par_n) |p| {
                if (start >= items.len) break;
                if (p == par_n - 1) {
                    slices[actual_n] = items[start..];
                    actual_n += 1;
                    break;
                }
                var acc: usize = 0;
                var end: usize = start;
                while (end < items.len and (end == start or acc < target)) {
                    acc +|= items[end].input_bytes;
                    end += 1;
                }
                slices[actual_n] = items[start..end];
                actual_n += 1;
                start = end;
            }
        }

        const DetachedScope = struct {
            pub const Guard = execution_mod.Scope;
            pub inline fn enter(guard: *execution_mod.Scope) void {
                guard.* = .{ .cancelled = null, .max_work = std.math.maxInt(usize), .local_only = true };
                guard.enterWithParent(null);
            }
            pub inline fn leave(guard: *execution_mod.Scope) void {
                guard.leave();
            }
        };

        const WorkerState = struct {
            lane: *Lane,
            alloc: A,
            slice: []const DocumentInput,
            results: std.ArrayList(LaneSliceResult) = .empty,
            err: ?anyerror = null,
            group: *runtime_parallel.ParallelGroupWithScope(@This(), DetachedScope) = undefined,
            work_node: executor.Node = undefined,
            submitted: bool = false,

            pub fn execute(ws: *@This()) void {
                executeSliceAll(ws.lane, ws.alloc, ws.slice, &ws.results) catch |e| {
                    ws.err = e;
                };
            }
        };

        var states: [4]WorkerState = undefined;
        for (0..actual_n) |i| {
            states[i] = .{
                .lane = if (i == 0) self.lane else self.extra_lanes.items[i - 1],
                .alloc = self.allocator,
                .slice = slices[i],
            };
        }
        defer {
            for (0..actual_n) |i| {
                for (states[i].results.items) |*r| r.output.deinit();
                states[i].results.deinit(self.allocator);
            }
        }

        const Group = runtime_parallel.ParallelGroupWithScope(WorkerState, DetachedScope);
        var group = Group{ .exec = exec, .priority = .progress };
        defer group.join(); // LIFO: joins all workers BEFORE freeing `states[i].results`!
        group.dispatch(states[0..actual_n], 1);
        Group.runUnsubmittedInline(states[0..actual_n]);
        group.join();

        for (0..actual_n) |i| {
            if (states[i].err) |e| return e;
        }
        // Transfer produced parts in strict deterministic slice order `0..actual_n-1`!
        var total_res: usize = 0;
        for (0..actual_n) |i| total_res += states[i].results.items.len;
        try out.ensureUnusedCapacity(a, total_res);
        for (0..actual_n) |i| {
            for (states[i].results.items) |r| {
                out.appendAssumeCapacity(r);
            }
            states[i].results.clearRetainingCapacity(); // ownership transferred to `out`
        }
    }

    fn executeDocumentsParallel(
        self: *ShardIndexer,
        a: A,
        builder: *generations.Builder,
        hlc_ts: hlc.Timestamp,
        items: []const DocumentInput,
        total_bytes: usize,
        par_n: usize,
    ) !void {
        var slices_out: std.ArrayList(LaneSliceResult) = .empty;
        defer {
            for (slices_out.items) |*r| r.output.deinit();
            slices_out.deinit(self.allocator);
        }
        try self.prepareSliceParallel(self.allocator, items, total_bytes, par_n, &slices_out);
        for (slices_out.items) |*r| {
            try installLaneOutput(a, builder, hlc_ts, r.slice, &r.output);
        }
    }

    fn applyEntityRelations(
        self: *ShardIndexer,
        a: A,
        rels: *Relations,
        sources_batch: *RunMap.Batch,
        forward_batch: *RunMap.Batch,
        reverse_batch: *RunMap.Batch,
        source: ids.EntityKey,
        d: IndexedDoc,
        inc32: [32]u8,
        hlc_ts: hlc.Timestamp,
        source_index: u64,
    ) !void {
        var src_key = codec.Writer{ .allocator = a };
        defer src_key.deinit();
        try ids.writeEntity(&src_key, source);

        const prior_in_batch = sources_batch.get(src_key.bytes.items);
        const prior_src = if (prior_in_batch == null) try rels.sources.get(src_key.bytes.items) else null;
        defer if (prior_src) |v| v.deinit();
        const had_prior = prior_in_batch != null or prior_src != null;
        // Skip writing `.sources` entries for entities with zero outgoing references and no
        // prior source record (avoids leaking `.sources` tombstones on non-relation workloads).
        if (!had_prior and (d.op == .delete or d.references.len == 0)) return;
        if (had_prior) rels.has_retired_sources = true;

        const epoch = rels.next_epoch;
        rels.next_epoch += 1;
        // Unified 89-byte `sources` encoding (`S06#7`): carries `(hlc_ts, source_index)`
        // identically to `applyIncomingReverseEdge` so monotonic guards never drop on merge.
        var enc_src: [89]u8 = undefined;
        enc_src[0] = @intFromBool(d.op != .delete);
        @memcpy(enc_src[1..33], &inc32);
        @memcpy(enc_src[33..65], &d.revision);
        std.mem.writeInt(u64, enc_src[65..73], epoch, .little);
        std.mem.writeInt(u64, enc_src[73..81], hlc_ts, .little);
        std.mem.writeInt(u64, enc_src[81..89], source_index, .little);
        try sources_batch.append(a, src_key.bytes.items, &enc_src);

        if (d.op == .delete) {
            try forward_batch.append(a, src_key.bytes.items, "");
            return;
        }

        // Group outgoing references by field for `ForwardPack`.
        if (d.references.len == 0) {
            if (had_prior) try forward_batch.append(a, src_key.bytes.items, "");
            return;
        }
        var grouped: std.StringHashMapUnmanaged(std.ArrayList(ids.EntityKey)) = .empty;
        defer {
            var git = grouped.valueIterator();
            while (git.next()) |list| list.deinit(a);
            grouped.deinit(a);
        }
        for (d.references) |ref| {
            const gop = try grouped.getOrPut(a, ref.field);
            if (!gop.found_existing) gop.value_ptr.* = .empty;
            try gop.value_ptr.append(a, .{ .kind = ref.target_kind, .key = ref.target_key });
        }
        var rows: std.ArrayList(effect.ReferenceRow) = .empty;
        defer rows.deinit(a);
        var git = grouped.iterator();
        while (git.next()) |kv| {
            try rows.append(a, .{ .name = kv.key_ptr.*, .targets = kv.value_ptr.items });
        }
        var packed_fwd: std.ArrayList(u8) = .empty;
        defer packed_fwd.deinit(a);
        try ForwardPack.encodeReplacement(a, rows.items, &packed_fwd);
        try forward_batch.append(a, src_key.bytes.items, packed_fwd.items);

        // Also index reverse edges whose target belongs to THIS shard (matching kind AND hash range).
        // Cross-shard same-kind targets are routed via `BRSHDREV` only — never pollute local `reverse`!
        var rev_key = codec.Writer{ .allocator = a };
        defer rev_key.deinit();
        for (d.references) |ref| {
            if (!std.mem.eql(u8, ref.target_kind, self.schema.kind)) continue;
            const tgt = ids.EntityKey{ .kind = ref.target_kind, .key = ref.target_key };
            if (self.range_first != 0 or self.range_last != std.math.maxInt(u64)) {
                const digest = ids.entityDigest(tgt) catch continue;
                const h = std.mem.readInt(u64, digest[0..8], .big);
                if (h < self.range_first or h > self.range_last) continue;
            }
            rev_key.bytes.clearRetainingCapacity();
            try rev_key.blob(ref.field);
            try ids.writeEntity(&rev_key, tgt);
            try ids.writeEntity(&rev_key, source);
            var ep_be: [8]u8 = undefined;
            std.mem.writeInt(u64, &ep_be, epoch, .big);
            try rev_key.bytes.appendSlice(a, &ep_be);
            try reverse_batch.append(a, rev_key.bytes.items, &.{1});
        }
    }

    fn applyIncomingReverseEdge(
        self: *ShardIndexer,
        a: A,
        state: *const @import("shard_state.zig").ShardState,
        rels: *Relations,
        sources_batch: *RunMap.Batch,
        reverse_batch: *RunMap.Batch,
        edge: IncomingReverseEdge,
    ) !void {
        const source = ids.EntityKey{ .kind = edge.source_kind, .key = edge.source_key };
        // Ignore cross-shard `BRSHDREV` batches whose `source` is now owned locally by
        // this shard (e.g. delayed pre-merge `BRSHDREV` arriving after shard merge `2 -> 1`,
        // `S06#7`): local sources are authoritatively indexed by `applyEntityRelations`.
        if (std.mem.eql(u8, edge.source_kind, self.schema.kind)) {
            if (self.range_first == 0 and self.range_last == std.math.maxInt(u64)) return;
            if (ids.entityDigest(source)) |digest| {
                const h = std.mem.readInt(u64, digest[0..8], .big);
                if (h >= self.range_first and h <= self.range_last) return;
            } else |_| {}
        }
        // Reject delayed/out-of-order `BRSHDREV` edges strictly older than any committed
        // range-scoped watermark `BRSHDPRG` floor (`ZS-358`) so deleted entities cannot resurrect.
        if (state.isBelowReversePurgeFloor(edge.source_kind, edge.source_key, edge.source_hlc, edge.source_index)) {
            return;
        }
        const target = ids.EntityKey{ .kind = self.schema.kind, .key = edge.target_key };
        var src_key = codec.Writer{ .allocator = a };
        defer src_key.deinit();
        try ids.writeEntity(&src_key, source);

        const inc32 = pad32(edge.source_incarnation);
        const prior_in_batch = sources_batch.get(src_key.bytes.items);
        const prior_src = if (prior_in_batch == null) try rels.sources.get(src_key.bytes.items) else null;
        defer if (prior_src) |v| v.deinit();
        const prior_bytes: ?[]const u8 = prior_in_batch orelse if (prior_src) |v| v.bytes else null;

        // Monotonic `(source_hlc, source_index)` guard: strictly drop delayed or
        // out-of-order `BRSHDREV` deliveries so deleted/updated edges NEVER resurrect!
        if (prior_bytes) |pb| {
            if (pb.len >= 89 and (edge.source_hlc != 0 or edge.source_index != 0)) {
                const prev_hlc = std.mem.readInt(u64, pb[73..81], .little);
                const prev_idx = std.mem.readInt(u64, pb[81..89], .little);
                if (edge.source_hlc < prev_hlc or (edge.source_hlc == prev_hlc and edge.source_index < prev_idx)) {
                    return;
                }
            }
        }

        const same_gen = if (prior_bytes) |pb|
            pb.len >= 73 and std.mem.eql(u8, pb[1..33], &inc32) and std.mem.eql(u8, pb[33..65], &edge.source_revision)
        else
            false;
        const epoch: u64 = if (same_gen)
            std.mem.readInt(u64, prior_bytes.?[65..73], .little)
        else blk: {
            if (prior_bytes != null) rels.has_retired_sources = true;
            const ep = rels.next_epoch;
            rels.next_epoch += 1;
            break :blk ep;
        };
        var enc_src: [89]u8 = undefined;
        enc_src[0] = @intFromBool(edge.source_alive);
        @memcpy(enc_src[1..33], &inc32);
        @memcpy(enc_src[33..65], &edge.source_revision);
        std.mem.writeInt(u64, enc_src[65..73], epoch, .little);
        std.mem.writeInt(u64, enc_src[73..81], edge.source_hlc, .little);
        std.mem.writeInt(u64, enc_src[81..89], edge.source_index, .little);
        try sources_batch.append(a, src_key.bytes.items, &enc_src);

        if (!edge.present) rels.has_edge_deletes = true;
        var rev_key = codec.Writer{ .allocator = a };
        defer rev_key.deinit();
        try rev_key.blob(edge.field);
        try ids.writeEntity(&rev_key, target);
        try ids.writeEntity(&rev_key, source);
        var ep_be: [8]u8 = undefined;
        std.mem.writeInt(u64, &ep_be, epoch, .big);
        try rev_key.bytes.appendSlice(a, &ep_be);
        try reverse_batch.append(a, rev_key.bytes.items, &.{@intFromBool(edge.present)});
    }

    /// Export all currently live incoming reverse edges from an immutable pinned `*Generation`
    /// (filtering out tombstones, deleted sources, and retired source epochs) WITHOUT holding
    /// `ShardWorker.lock` (`ZS-356`).
    pub fn exportLiveReverseEdgesFromGeneration(
        a: A,
        gen: *const Generation,
        target_kind: []const u8,
        fallback_engine: ?*const ShardEngine,
    ) !OwnedReverseEdges {
        var arena = std.heap.ArenaAllocator.init(a);
        errdefer arena.deinit();
        const aa = arena.allocator();

        const rels = gen.relations();
        var sources_search = RunMap.Search.init(rels.sources);
        defer sources_search.deinit();
        var ent_search = RunMap.Search.init(gen.entities().keys);
        defer ent_search.deinit();

        var edges: std.ArrayList(IncomingReverseEdge) = .empty;
        var it = rels.reverse.iterator("");
        defer it.deinit();
        while (try it.next()) |entry| {
            if (entry.value.len != 1) return error.CorruptReadImage;
            if (entry.value[0] == 0) continue;

            var r = codec.Reader{ .bytes = entry.key };
            const field = try r.blob();
            const target = try ids.readEntity(&r);
            const source_start = r.at;
            const source = try ids.readEntity(&r);
            const source_end = r.at;
            const epoch_bytes = try r.take(8);
            try r.end();

            if (!std.mem.eql(u8, target.kind, target_kind)) continue;
            const epoch = std.mem.readInt(u64, epoch_bytes[0..8], .big);

            const src_val = (try sources_search.get(entry.key[source_start..source_end])) orelse continue;
            if (src_val.len < 73) return error.CorruptReadImage;
            if (src_val[0] == 0) continue;
            const active_epoch = std.mem.readInt(u64, src_val[65..73], .little);
            if (active_epoch != epoch) continue;

            var src_hlc: u64 = 0;
            var src_idx: u64 = 0;
            if (src_val.len >= 89) {
                src_hlc = std.mem.readInt(u64, src_val[73..81], .little);
                src_idx = std.mem.readInt(u64, src_val[81..89], .little);
            } else if (std.mem.eql(u8, source.kind, target_kind)) {
                if (fallback_engine) |engine| {
                    if (engine.state.entities.get(source.key)) |em| {
                        src_hlc = em.updated_hlc;
                        src_idx = em.updated_index;
                    }
                } else if (try ent_search.get(entry.key[source_start..source_end])) |anc_bytes| {
                    var ar = codec.Reader{ .bytes = anc_bytes };
                    if (Anchor.read(&ar)) |anc| {
                        src_hlc = anc.version;
                    } else |_| {}
                }
            }

            try edges.append(aa, .{
                .field = try aa.dupe(u8, field),
                .target_key = try aa.dupe(u8, target.key),
                .source_kind = try aa.dupe(u8, source.kind),
                .source_key = try aa.dupe(u8, source.key),
                .source_incarnation = src_val[1..17].*,
                .source_revision = src_val[33..65].*,
                .source_hlc = src_hlc,
                .source_index = src_idx,
                .source_alive = true,
                .present = true,
            });
        }
        return .{ .arena = arena, .edges = edges.items };
    }

    pub fn exportLiveReverseEdges(self: *const ShardIndexer, a: A, engine: *const ShardEngine) !OwnedReverseEdges {
        return exportLiveReverseEdgesFromGeneration(a, self.current, self.schema.kind, engine);
    }

    /// Rebind relocated `Anchor.bodyRef` locators inside `entities.keys` after
    /// `ShardEngine.compactFragmentedBodyPartsCollect` repacks fragmented `.brb`
    /// parts (O(relocated) COW update with zero Core re-indexing).
    pub fn rebindRelocatedBodyRefs(
        self: *ShardIndexer,
        engine: *ShardEngine,
        relocs: []const ShardEngine.RelocatedBody,
    ) !void {
        if (relocs.len == 0) return;
        const a = self.allocator;
        var detached_scope = execution_mod.Scope{ .cancelled = null, .max_work = std.math.maxInt(usize), .local_only = true };
        detached_scope.enterWithParent(null);
        defer detached_scope.leave();

        const cut = self.current.binding().cut;
        var builder = try generations.Builder.create(self.env, self.shard_id, self.schema, self.current);
        defer builder.deinit();

        var entities_batch = RunMap.Batch{};
        defer entities_batch.deinit(a);
        var key_buf = codec.Writer{ .allocator = a };
        defer key_buf.deinit();
        var val_buf = codec.Writer{ .allocator = a };
        defer val_buf.deinit();

        const kind = self.schema.kind;
        for (relocs) |r| {
            key_buf.bytes.clearRetainingCapacity();
            try ids.writeEntity(&key_buf, .{ .kind = kind, .key = r.key });
            const anchor = Anchor{
                .metadata = .{
                    .present = true,
                    .incarnation = pad32(r.incarnation),
                    .revision = r.revision,
                },
                .generation = Anchor.packBodyRef(r.revision, r.body_ref),
                .version = r.hlc_ts,
                .expires_at_ms = r.expires_at_ms,
            };
            val_buf.bytes.clearRetainingCapacity();
            try anchor.write(&val_buf);
            try entities_batch.append(a, key_buf.bytes.items, val_buf.bytes.items);
        }
        try entities_batch.flushInto(&builder.entities.keys, a);

        const next_gen = try builder.finishHlc(cut);
        defer next_gen.release();
        if (!self.defer_csr_prewarm and next_gen.needsDiskCsrPrewarm()) {
            next_gen.prewarmCsrWithHint(self.current.currentCsr());
        }
        try self.adoptRestored(engine, next_gen, engine.closed_ts);
    }

    fn bindToEngine(self: *ShardIndexer, engine: *ShardEngine, first_ts: hlc.Timestamp, hlc_ts: hlc.Timestamp, gen: *Generation) !void {
        const retained = try gen.retain();
        var retained_used = false;
        errdefer if (!retained_used) retained.release();

        var evicted: std.ArrayList(@import("shard_engine.zig").SnapshotSlot) = .empty;
        defer {
            for (evicted.items) |*s| s.release();
            evicted.deinit(engine.allocator);
        }

        const now = std.Io.Clock.awake.now(engine.io).nanoseconds;
        const frozen = engine.isBackupEvictionFrozen(now);

        engine.lockSnapshots();
        defer engine.unlockSnapshots();

        var eff_ts = @max(hlc_ts, engine.closed_ts);
        // Prune any unmaterialized bulk placeholder slots so every live slot owns a real `*Generation`.
        var keep: usize = 0;
        for (engine.snapshots.items) |slot| {
            if (slot.generation != null) {
                engine.snapshots.items[keep] = slot;
                keep += 1;
            }
        }
        engine.snapshots.items.len = keep;
        var span_begin = @min(first_ts, eff_ts);
        if (engine.snapshots.items.len != 0) {
            const last = &engine.snapshots.items[engine.snapshots.items.len - 1];
            const prev_end_ts: ?hlc.Timestamp = if (engine.snapshots.items.len >= 2)
                engine.snapshots.items[engine.snapshots.items.len - 2].end_ts
            else
                null;
            if (eff_ts < last.end_ts) eff_ts = last.end_ts;
            const can_replace_last = !frozen and span_begin <= last.begin_ts and !self.slotHasExternalReaders(last.*) and
                (prev_end_ts == null or span_begin > prev_end_ts.?);
            if (can_replace_last) {
                // Coalesced batch supersedes the last slot's interval without overlapping any earlier slot.
                const prev_slot = last.*;
                evicted.append(engine.allocator, prev_slot) catch {
                    var ps = prev_slot;
                    ps.release();
                };
                last.begin_ts = span_begin;
                last.end_ts = eff_ts;
                last.shard_index = engine.state.applied_index;
                last.live_count = engine.state.live_count;
                last.generation = @ptrCast(retained);
                last.retain_fn = retainGenOpaque;
                last.release_fn = releaseGenOpaque;
                last.ref_count_fn = refCountGenOpaque;
                retained_used = true;
                engine.closed_ts = eff_ts;
                return;
            }
            try engine.snapshots.ensureUnusedCapacity(engine.allocator, 1);
            const last_mut = &engine.snapshots.items[engine.snapshots.items.len - 1];
            if (span_begin > last_mut.end_ts) {
                // Monotonically extend the previous slot up to `span_begin - 1` (never shrink!).
                last_mut.end_ts = span_begin - 1;
            } else {
                // Never retroactively shrink `last_mut.end_ts` or create overlapping slots
                // (preserves snapshot isolation and backup-pinned slot immutability).
                if (eff_ts <= last_mut.end_ts) eff_ts = last_mut.end_ts + 1;
                span_begin = last_mut.end_ts + 1;
            }
        } else {
            try engine.snapshots.ensureUnusedCapacity(engine.allocator, 1);
        }
        const cap: usize = if (frozen) 65536 else if (self.defer_csr_prewarm) 1 else engine.max_snapshots;
        var evict_idx: usize = 0;
        while (engine.snapshots.items.len >= cap and evict_idx < engine.snapshots.items.len) {
            if (self.slotHasExternalReaders(engine.snapshots.items[evict_idx])) {
                evict_idx += 1;
                continue;
            }
            const oldest = engine.snapshots.orderedRemove(evict_idx);
            evicted.append(engine.allocator, oldest) catch {
                var o = oldest;
                o.release();
            };
        }
        engine.snapshots.appendAssumeCapacity(.{
            .begin_ts = span_begin,
            .end_ts = eff_ts,
            .shard_index = engine.state.applied_index,
            .live_count = engine.state.live_count,
            .generation = @ptrCast(retained),
            .retain_fn = retainGenOpaque,
            .release_fn = releaseGenOpaque,
            .ref_count_fn = refCountGenOpaque,
        });
        retained_used = true;
        engine.closed_ts = eff_ts;
    }
};

fn docHasSparse(doc: ?model_doc.Document) bool {
    const d = doc orelse return false;
    for (d.fields) |f| {
        if (f.value == .vector and f.value.vector == .sparse) return true;
    }
    return false;
}

test "ShardIndexer executeDocumentsParallel indexes multi-lane batch cleanly without collisions" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const root_env = try envs.Environment.create(a, io, null);
    defer root_env.destroy() catch unreachable;
    const env = try @import("../../runtime/budget.zig").Budget.createEnvironment(root_env, 128 * 1024 * 1024);
    defer env.destroy() catch unreachable;

    const index_plan = executor.Plan{ .lane = .cpu, .workers = 2, .progress_nodes = 8, .data_nodes = 64 };
    const index_exec = try executor.Executor.create(env, index_plan, try index_plan.stackBytes());
    defer {
        index_exec.close();
        index_exec.destroy();
    }

    var mschema = @import("wimble_kernel").model.schema.Schema.init(a);
    defer mschema.deinit();
    const f_title = try mschema.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true });
    const f_body = try mschema.addField(.{ .name = "body", .type = .text, .indexed = true, .stored = true });

    const schema = try Schema.create(env, "article", &mschema, &.{});
    defer schema.release();

    var engine = try ShardEngine.open(a, io, tmp.dir, 101, 4 * 1024 * 1024);
    defer engine.deinit();

    var boot: [16]u8 = @splat(0x5A);
    boot[0] = 7;
    var indexer = try ShardIndexer.create(env, tmp.dir, 101, boot, schema, .{
        .heap = 128 * 1024 * 1024,
        .disk = 128 * 1024 * 1024,
        .mapping = 128 * 1024 * 1024,
    }, &engine);
    defer indexer.deinit();
    indexer.setIndexExecutor(index_exec, 2);

    // 48 documents x ~12 KiB = ~576 KiB > 512 KiB parallel threshold.
    const n_docs = 48;
    const filler = try a.alloc(u8, 12000);
    defer a.free(filler);
    @memset(filler, 'a');
    for (0..filler.len) |i| {
        if (i % 12 == 11) filler[i] = ' ';
    }

    var keys = try a.alloc([]u8, n_docs);
    defer {
        for (keys) |k| a.free(k);
        a.free(keys);
    }
    var fields_arr = try a.alloc([2]model_doc.Field, n_docs);
    defer a.free(fields_arr);
    var docs = try a.alloc(IndexedDoc, n_docs);
    defer a.free(docs);

    for (0..n_docs) |i| {
        keys[i] = try std.fmt.allocPrint(a, "doc-{d}", .{i});
        fields_arr[i] = .{
            .{ .field = f_title, .value = .{ .string = keys[i] } },
            .{ .field = f_body, .value = .{ .string = filler } },
        };
        var inc: [16]u8 = @splat(0);
        std.mem.writeInt(u64, inc[0..8], @intCast(i + 1), .little);
        var rev: [32]u8 = @splat(0);
        std.mem.writeInt(u64, rev[0..8], @intCast(i + 1), .little);
        docs[i] = .{
            .key = keys[i],
            .op = .put,
            .incarnation = inc,
            .revision = rev,
            .fields = &fields_arr[i],
            .input_bytes = keys[i].len + filler.len,
        };
    }

    engine.state.applied_index = n_docs;
    engine.state.live_count = n_docs;
    const gen = try indexer.indexBatchRange(&engine, 1000, 1000 + n_docs, docs, &.{});
    try std.testing.expectEqual(@as(usize, 1), indexer.extra_lanes.items.len);
    try std.testing.expect(gen.native().partCount() >= 2);
    for (keys) |k| {
        const loc = try gen.native().locate(a, .{ .kind = "article", .key = k });
        try std.testing.expect(loc != null);
    }

    // Ensure releaseUnits + subsequent batch works cleanly without leaked dirs or handles.
    indexer.releaseUnits();
}

test "ShardIndexer Q3 same-pool .data -> .progress fan-out completes without deadlock on workers=1 Executor" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const root_env = try envs.Environment.create(a, io, null);
    defer root_env.destroy() catch unreachable;
    const env = try @import("../../runtime/budget.zig").Budget.createEnvironment(root_env, 128 * 1024 * 1024);
    defer env.destroy() catch unreachable;

    // Single-worker unified pool: outer `.data` task runs `indexBatchRange`, which submits
    // `.progress` chunk to the EXACT SAME 1-worker pool and drains it via `helpOneProgress()`!
    const work_plan = executor.Plan{ .lane = .cpu, .workers = 1, .progress_nodes = 16, .data_nodes = 16 };
    const work_exec = try executor.Executor.create(env, work_plan, try work_plan.stackBytes());
    defer {
        work_exec.close();
        work_exec.destroy();
    }

    var mschema = @import("wimble_kernel").model.schema.Schema.init(a);
    defer mschema.deinit();
    const f_title = try mschema.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true });
    const f_body = try mschema.addField(.{ .name = "body", .type = .text, .indexed = true, .stored = true });

    const schema = try Schema.create(env, "article", &mschema, &.{});
    defer schema.release();

    var engine = try ShardEngine.open(a, io, tmp.dir, 102, 4 * 1024 * 1024);
    defer engine.deinit();

    var boot: [16]u8 = @splat(0x5B);
    boot[0] = 8;
    var indexer = try ShardIndexer.create(env, tmp.dir, 102, boot, schema, .{
        .heap = 128 * 1024 * 1024,
        .disk = 128 * 1024 * 1024,
        .mapping = 128 * 1024 * 1024,
    }, &engine);
    defer indexer.deinit();
    indexer.setIndexExecutor(work_exec, 2);

    const n_docs: usize = 48;
    const filler = try a.alloc(u8, 12 * 1024);
    defer a.free(filler);
    @memset(filler, 'b');

    var keys = try a.alloc([]u8, n_docs);
    defer {
        for (keys) |k| a.free(k);
        a.free(keys);
    }
    var fields_arr = try a.alloc([2]model_doc.Field, n_docs);
    defer a.free(fields_arr);
    var docs = try a.alloc(IndexedDoc, n_docs);
    defer a.free(docs);
    for (0..n_docs) |i| {
        keys[i] = try std.fmt.allocPrint(a, "q3-doc-{d}", .{i});
        fields_arr[i] = .{
            .{ .field = f_title, .value = .{ .string = keys[i] } },
            .{ .field = f_body, .value = .{ .string = filler } },
        };
        var inc: [16]u8 = @splat(0);
        std.mem.writeInt(u64, inc[0..8], @intCast(i + 1), .little);
        var rev: [32]u8 = @splat(0);
        std.mem.writeInt(u64, rev[0..8], @intCast(i + 1), .little);
        docs[i] = .{
            .key = keys[i],
            .op = .put,
            .incarnation = inc,
            .revision = rev,
            .fields = &fields_arr[i],
            .input_bytes = keys[i].len + filler.len,
        };
    }

    const OuterJob = struct {
        indexer: *ShardIndexer,
        engine: *ShardEngine,
        docs: []const IndexedDoc,
        io: std.Io,
        err: ?anyerror = null,
        parts: usize = 0,
        done: std.Io.Event = .unset,
        node: executor.Node = undefined,
        fn run(ptr: *anyopaque) void {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            self.engine.state.applied_index = self.docs.len;
            self.engine.state.live_count = self.docs.len;
            if (self.indexer.indexBatchRange(self.engine, 2000, 2000 + self.docs.len, self.docs, &.{})) |gen| {
                self.parts = gen.native().partCount();
            } else |e| {
                self.err = e;
            }
            self.done.set(self.io);
        }
    };
    var job = OuterJob{ .indexer = &indexer, .engine = &engine, .docs = docs, .io = io };
    job.node = .{ .context = &job, .run = OuterJob.run };
    var handle: ?*executor.Node = &job.node;
    try work_exec.submit(&handle, .data);
    job.done.waitUncancelable(io);
    if (job.err) |e| return e;
    try std.testing.expectEqual(@as(usize, 1), indexer.extra_lanes.items.len);
    try std.testing.expect(job.parts >= 2);

    // `[Critical-1]` regression: a caller thread whose TLS `execution.Scope` is cancelled
    // AND has tiny `max_work = 1` calling `indexBatchRange` + `work_exec.helpOneProgress()`
    // MUST NOT fail or charge committed indexing against that caller's request scope!
    {
        var cancelled_flag = std.atomic.Value(bool).init(true);
        var caller_scope = execution_mod.Scope{ .cancelled = &cancelled_flag, .max_work = 1, .local_only = true };
        caller_scope.enterWithParent(null);
        defer caller_scope.leave();

        engine.state.applied_index = n_docs * 2;
        const gen2 = try indexer.indexBatchRange(&engine, 3000, 3000 + n_docs, docs, &.{});
        try std.testing.expect(gen2.native().partCount() >= 2);
        try std.testing.expectEqual(@as(usize, 0), caller_scope.work.load(.monotonic));
    }
}
