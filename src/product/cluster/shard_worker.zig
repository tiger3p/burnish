//! Self-Contained Per-Shard Live Worker (`ShardEngine` + `ShardIndexer` +
//! `BRIMAGE6`/`BRCSR002` Warm Restart + Cross-Shard Reverse Delta Emission +
//! Thread-Safe HLC Waiters).
//!
//! Invariant (`ARCH-MULTIRAFT §3-4`):
//! - Mounted ONLY on the `RF` (default 3) owner nodes of `shard_id`.
//! - Stores raw entity fields & references ONCE in `BodyStore` (`BREBDY01`).
//! - Resolves `PATCH`es sequentially in exact `Shard-Raft` commit order against
//!   canonical `BodyStore`, preserving linearizable read-modify-write semantics.
//! - Computes exact cross-shard `OutgoingReverseDelta`s (`present = true/false`)
//!   on `PUT`/`PATCH`/`DELETE` so target shards update `DenseReverse` CSR
//!   without replicating source shard bodies or mounting all-node learners.
//! - Supports coalesced bulk indexing (`bulk_flush_bytes`) so large `append_ingest`
//!   workloads stream contiguous segments into `Core` `Lane` with `spills = 0`.
//! - Independent per-shard `checkpoint()` saves `BRIMAGE6` + `BRCSR002` +
//!   `shard.ckpt` and calls `RaftHost.compactGroup()` to unlink sealed `SharedWal`
//!   segments immediately in O(1).
//! - `.fresh` / `.at_least` queries block on `std.Io.Condition` (zero polling/sleep).
const std = @import("std");
const A = std.mem.Allocator;
const envs = @import("../../runtime/environment.zig");
const t = @import("../consensus/types.zig");
const hlc = @import("../journal/hlc.zig");
const ids = @import("../source/identity.zig");
const effect = @import("../source/effect.zig");
const Schema = @import("../source/schema.zig").Schema;
const model_doc = @import("wimble_kernel").model.document;
const PreparedRow = @import("wimble_kernel").values.prepared_row.PreparedRow;
const native_image = @import("../native/image.zig");
const core_execution = @import("wimble_kernel").runtime.execution;
const LaneLimits = @import("../native/lane.zig").Limits;
const shard_engine = @import("../shard/shard_engine.zig");
const ShardEngine = shard_engine.ShardEngine;
const BodyStore = @import("../shard/body_store.zig").BodyStore;
const BodyRef = @import("../shard/body_store.zig").BodyRef;
const codec = @import("../codec.zig");
const Anchor = @import("../read/entities.zig").Anchor;
const at_rest_cipher = @import("../storage/at_rest_cipher.zig");
const shard_indexer = @import("../shard/shard_indexer.zig");
const ShardIndexer = shard_indexer.ShardIndexer;
const IndexedDoc = shard_indexer.IndexedDoc;
const ReferenceEdge = shard_indexer.ReferenceEdge;
const IncomingReverseEdge = shard_indexer.IncomingReverseEdge;
const shard_state = @import("../shard/shard_state.zig");
pub const ItemOutcome = shard_state.ItemOutcome;
const raft_host = @import("../host/raft_host.zig");
const artifacts = @import("../storage/artifacts.zig");
const restart = @import("../storage/restart.zig");
const schema_def = @import("schema_def.zig");
const shard_codec = @import("shard_codec.zig");
const hlc_query_types = @import("hlc_query_types.zig");
const Generation = @import("../read/generation.zig").Generation;
const Provider = @import("wimble_kernel").analysis.analyzer.Provider;
const shard_worker_backup = @import("shard_worker_backup.zig");
const sw_comp = @import("shard_worker_components.zig");

pub const default_bulk_flush_bytes: usize = sw_comp.default_bulk_flush_bytes;

/// One committed `Shard-Raft` entry queued for strict-order asynchronous
/// application on `ClusterNode.work_exec` (decoupling `raftLoop` from
/// `BodyStore` Zstd compression and `Core` full-text indexing!).
pub const QueuedCommit = struct {
    index: u64,
    term: u64,
    commit_ts: hlc.Timestamp,
    payload: ?*t.Buffer,
    emit_reverse: bool,
    waiter: ?*anyopaque = null,
    is_local_rev: bool = false,
    local_rev_source_shard: u64 = 0,
    local_rev_source_index: u64 = 0,
    /// Set when `payload` is a `BRSHDSCH` schema evolution entry tracked by
    /// `ShardWorker.pending_schema_changes` so `ShardApplyJob` always balances the counter.
    is_schema_change: bool = false,
    /// Set when `payload` is a `BRSHDFRZ` freeze barrier tracked by
    /// `ShardWorker.pending_freeze_barriers` so async `applyCommitted` never clobbers newer barriers.
    is_freeze_barrier: bool = false,
    /// Set `true` strictly when `drainCommittedLocked` fast-acked a `durable_only` waiter
    /// on the leader (never on followers or regular non-durable commits).
    was_durable_ack: bool = false,
};

/// Optional checkpoint safety fence checked under `ShardWorker.lock` right after
/// capturing `applied_index` (both Phase A and Phase C) before persisting
/// `shard.ckpt` or truncating WAL (`ZS-261`).
pub const CheckpointFence = struct {
    context: *anyopaque,
    is_safe: *const fn (ctx: *anyopaque, shard_id: u64, applied_index: u64) bool,
    /// Optional bounded condition-variable wait invoked OUTSIDE `ShardWorker.lock`
    /// to wake & drain in-flight local/healthy reverse deltas for `<= applied_index`
    /// so continuous bulk ingest never starves WAL compaction checkpoints (`ZS-264`).
    wait_safe: ?*const fn (ctx: *anyopaque, shard_id: u64, applied_index: u64, timeout_ns: u64) bool = null,
};

/// Cross-shard reverse edge emitted by a source shard when a reference targeting
/// another shard (or another kind) is added or removed.
pub const OutgoingReverseDelta = struct {
    target_kind: []u8,
    target_key: []u8,
    edge: IncomingReverseEdge,
    source_shard_id: u64 = 0,
    source_index: u64 = 0,
    /// `true` when this edge was added/removed or its source incarnation/liveness changed;
    /// `false` for unchanged carry-over edges that are only needed if their target shard
    /// has at least one `changed == true` edge for this mutation (preserving per-target-shard
    /// epoch-bump subsumption without shipping no-op `BRSHDREV` RPCs to untouched shards).
    changed: bool = true,

    pub fn initOwned(
        a: A,
        target_kind: []const u8,
        target_key: []const u8,
        edge: IncomingReverseEdge,
        source_shard_id: u64,
        source_index: u64,
        changed: bool,
    ) !OutgoingReverseDelta {
        const tk = try a.dupe(u8, target_kind);
        errdefer a.free(tk);
        const tkey = try a.dupe(u8, target_key);
        errdefer a.free(tkey);
        const ef = try a.dupe(u8, edge.field);
        errdefer a.free(ef);
        const etk = try a.dupe(u8, edge.target_key);
        errdefer a.free(etk);
        const esk = try a.dupe(u8, edge.source_kind);
        errdefer a.free(esk);
        const eskey = try a.dupe(u8, edge.source_key);
        errdefer a.free(eskey);
        var edge_copy = edge;
        edge_copy.field = ef;
        edge_copy.target_key = etk;
        edge_copy.source_kind = esk;
        edge_copy.source_key = eskey;
        return .{
            .target_kind = tk,
            .target_key = tkey,
            .edge = edge_copy,
            .source_shard_id = source_shard_id,
            .source_index = source_index,
            .changed = changed,
        };
    }

    pub fn clone(self: OutgoingReverseDelta, a: A) !OutgoingReverseDelta {
        return initOwned(
            a,
            self.target_kind,
            self.target_key,
            self.edge,
            self.source_shard_id,
            self.source_index,
            self.changed,
        );
    }

    pub fn deinit(self: *OutgoingReverseDelta, a: A) void {
        a.free(self.target_kind);
        a.free(self.target_key);
        a.free(self.edge.field);
        a.free(self.edge.target_key);
        a.free(self.edge.source_kind);
        a.free(self.edge.source_key);
    }

    pub fn approxBytes(self: OutgoingReverseDelta) usize {
        return @sizeOf(OutgoingReverseDelta) +
            self.target_kind.len +
            self.target_key.len +
            self.edge.field.len +
            self.edge.target_key.len +
            self.edge.source_kind.len +
            self.edge.source_key.len;
    }
};

/// Pending bulk-buffered document waiting to be flushed into `Core` `Lane` as
/// one contiguous segment batch (eliminating micro-segments during bulk ingest).
const BufferedDoc = struct {
    doc: IndexedDoc,
    hlc_ts: hlc.Timestamp,
};

/// Optional owner hook allowing `ShardWorker.waitApplyIdle()` on any non-`raftLoop`
/// thread to drain deferred commits directly when `scheduleShardApply` hit transient
/// saturation, preventing deadlocks on unmounted/reinstalled shards (`ZS-372`).
pub const ApplyDrainer = struct {
    context: *anyopaque,
    drain: *const fn (*anyopaque, *ShardWorker) void,
};

pub const ShardWorker = struct {
    /// Reference count for safe concurrent retirement (`1` = mounted in `ClusterNode.local_shards`).
    /// Concurrent readers/queries/page cursors/route cache entries retain before unlocking
    /// and release on exit; once `refs` reaches `0` after unmount, `ClusterNode.reapRetiredShards()`
    /// immediately destroys the worker, closes its dir fd, and deletes `shards/retired-*`.
    refs: std.atomic.Value(usize) = .init(1),
    allocator: A,
    data_allocator: A,
    env: *envs.Environment,
    io: std.Io,
    raw_io: std.Io,
    dir: std.Io.Dir,
    cipher_handle: ?*@import("../storage/at_rest_cipher.zig").CipherHandle = null,
    domain: [16]u8,
    shard_id: u64,
    /// Entity kind and shard hash range (protected by pure-leaf `snapshot_lock` on mutation
    /// in `rebindIdentityLocked` so concurrent `/metrics` and query range checks never race).
    range_first: u64,
    range_last: u64,
    kind_name: []u8,
    schema: *Schema,
    providers: []const Provider = &.{},
    engine: ShardEngine,
    indexer: ShardIndexer,
    restart_store: *artifacts.Store,
    restart_identity: [32]u8,
    /// Serializes `restart.save` / `restart.openHlc` and hot snapshot reinstall
    /// on this shard (strict lock order: `ckpt_lock` -> `lock` -> `body_gate` / `follower_rev_lock`).
    ckpt_lock: std.Io.Mutex = .init,
    /// Protects `closed_ts` reads/waits and snapshot ring transitions across
    /// concurrent query threads and the shard apply thread.
    lock: std.Io.Mutex = .init,
    closed_cond: std.Io.Condition = .init,
    /// Pure-leaf synchronization gate for lock-free concurrent `BodyStore` reads
    /// (`ZS-301`: owned by `ShardWorker`, never overwritten on hot snapshot reinstall,
    /// and never acquires `ShardWorker.lock`).
    body_gate: @import("../shard/body_store.zig").BodyGate = .{},
    /// Pure-leaf mutex protecting `engine.snapshots`, `engine.closed_ts` transitions,
    /// and `kind_name`/`range_first`/`range_last` identity rebinds (strict lock order:
    /// `lock`/`raft_lock` -> `snapshot_lock`; held for nanoseconds, NEVER across disk I/O,
    /// checkpoints, or Core indexing).
    snapshot_lock: std.Io.Mutex = .init,
    /// Lock-free atomic mirrors of shard operational state so `raftLoop` gossip/tick,
    /// `isReady()`, and `/metrics` + `/healthz` scrapes NEVER block on `worker.lock` or
    /// `worker.apply.lock` during Core indexing, checkpoints, or snapshot installs.
    closed_ts_atomic: std.atomic.Value(u64) = .init(0),
    applied_index_atomic: std.atomic.Value(u64) = .init(0),
    live_count_atomic: std.atomic.Value(u64) = .init(0),
    min_expires_at_ms_atomic: std.atomic.Value(u64) = .init(std.math.maxInt(u64)),
    native_parts_atomic: std.atomic.Value(usize) = .init(0),
    topology_frozen_atomic: std.atomic.Value(bool) = .init(false),
    snapshot_complete_atomic: std.atomic.Value(bool) = .init(true),
    pending_apply_bytes_atomic: std.atomic.Value(usize) = .init(0),
    apply_failed_atomic: std.atomic.Value(bool) = .init(false),

    /// Count of committed `BRSHDSCH` entries queued in `apply_queue` not yet applied.
    /// Incremented synchronously in `drainCommittedLocked`, decremented after `ShardApplyJob`
    /// publishes the updated `published_schema_fp`.
    pending_schema_changes: std.atomic.Value(u32) = .init(0),
    /// Count of committed `BRSHDFRZ` entries queued in `apply_queue` not yet applied.
    /// Incremented synchronously in `drainCommittedLocked`, decremented after `ShardApplyJob` applies.
    pending_freeze_barriers: std.atomic.Value(u32) = .init(0),
    /// Lock-free mirror of `self.schema.fingerprint` (4 x u64 words) read by
    /// `drainCommittedLocked` ONLY when `pending_schema_changes == 0`.
    published_schema_fp: [4]std.atomic.Value(u64) = .{ .init(0), .init(0), .init(0), .init(0) },
    /// Torn-read-free mirror of `self.schema.fingerprint` guarded by pure-leaf `snapshot_lock`.
    schema_fp_snapshot: [32]u8 = @splat(0),
    /// Counters tracking lightweight O(1) vs full-rebuild schema cutovers (`ZS-357`).
    lightweight_schema_exchanges: std.atomic.Value(u64) = .init(0),
    full_schema_exchanges: std.atomic.Value(u64) = .init(0),
    /// Atomic mirror of `schema.references.len != 0` so shards with no outgoing
    /// references skip reverse tracking & follower gossip fencing (`ZS-261`).
    has_refs_atomic: std.atomic.Value(bool) = .init(false),
    has_external_or_graph_text_atomic: std.atomic.Value(bool) = .init(false),
    /// Atomic part-count compaction ceiling & in-flight guard for online tier compaction (`ZS-447`, `ZS-471`).
    max_parts_atomic: std.atomic.Value(usize) = .init(@import("../native/image.zig").Image.default_max_parts_per_shard),
    hnsw_parts_atomic: std.atomic.Value(usize) = .init(0),
    needs_online_compact_atomic: std.atomic.Value(bool) = .init(false),
    compacting_atomic: std.atomic.Value(bool) = .init(false),
    /// Exponential backoff deadline (monotonic ns) and consecutive failure counter for
    /// failed online tier compaction so persistent I/O or ENOSPC errors never tight-loop (`ZS-484`).
    compact_backoff_until_ns: std.atomic.Value(i64) = .init(0),
    compact_consecutive_failures: std.atomic.Value(u32) = .init(0),
    /// Monotonic awake timestamp (ns) of the most recent committed write batch (`ZS-451`).
    /// Used to trigger idle 1-graph dense-vector unification only after sustained quiescence.
    last_write_ns: std.atomic.Value(i64) = .init(0),
    /// Atomic mirror of Raft leader role (maintained by `ClusterNode.raftLoop`).
    is_leader_atomic: std.atomic.Value(bool) = .init(false),
    /// Topology write-freeze barrier set during Phase 2 of online shard Split/Merge
    /// cutover: `raftLoop` rejects new mutations targeting this shard pre-proposal
    /// with `error.TopologyFrozen` while reads/searches continue uninterrupted.
    topology_fenced: std.atomic.Value(bool) = .init(false),
    /// Durable committed freeze mirror updated strictly in Raft log order by
    /// `BRSHDFRZ` / boot / snapshot reinstall (never cleared by out-of-order `"FRZE"` RPCs).
    durable_frozen_committed: std.atomic.Value(bool) = .init(false),
    /// Set by `unmountLocalShard` so any in-flight `waitClosed` wakes immediately
    /// with `error.ShardNotLocal` instead of hanging until deadline.
    unmounted: std.atomic.Value(bool) = .init(false),
    /// Set by `ClusterNode.finalizeStopInner` so any in-flight `waitClosed` or
    /// `waitBackupCutReady` wakes immediately with `error.NodeStopped` on shutdown.
    stopping: std.atomic.Value(bool) = .init(false),
    stop_woken: std.atomic.Value(bool) = .init(false),
    /// Monotonic count of items deterministically rejected with `.rejected_frozen`
    /// in `applyCommitted` after a durable `BRSHDFRZ` barrier committed.
    frozen_rejections: std.atomic.Value(u64) = .init(0),
    /// Monotonic count of `PATCH` mutations applied via Wimble COW `ValueImage`
    /// column-only path (`ZS-470`, zero text re-tokenization / vector rebuild / new segment).
    column_only_patches: std.atomic.Value(u64) = .init(0),
    /// Highest Raft index known (via leader gossip / snapshot install) to have all
    /// cross-shard reverse deltas durably committed on target shards (`ZS-261`).
    peer_reverse_acked_index: std.atomic.Value(u64) = .init(0),
    /// Pure-leaf follower reverse delta buffer & overflow watermark tracker (`LOCK_ORDER.md` rank 7).
    follower_rev: sw_comp.FollowerRevBuffer(OutgoingReverseDelta) = .{},
    /// True when mounted via snapshot staging/rebalance before `MetaState` placement
    /// commits (protected by `ClusterNode.raft_lock`); prevents periodic background
    /// shard reconciliation from prematurely unmounting an in-flight staged replica
    /// while `self.meta.topology_epoch <= staged_meta_topology_epoch` within grace window.
    staged_pending_meta: bool = false,
    staged_meta_topology_epoch: u64 = 0,
    staged_at_ns: i96 = 0,
    /// Per-shard strict FIFO commit apply queue (`LOCK_ORDER.md` rank 3: `apply.lock` -> `lock`).
    apply: sw_comp.ApplyQueueState(QueuedCommit, ApplyDrainer) = .{},
    /// Mirror of `apply.failed` protected by `self.lock` (avoids ever nesting `lock -> apply.lock`).
    lock_apply_failed: ?anyerror = null,
    /// Data-driven per-shard bulk coalescing buffer (guarded by `self.lock`).
    bulk: sw_comp.BulkCoalesceState(BufferedDoc, IncomingReverseEdge),
    /// Cumulative applied entries since last `checkpoint()` (for auto-checkpoint).
    entries_since_checkpoint: u64 = 0,
    /// Last cleanly persisted checkpoint receipt (protected by `self.lock`) for O(1) no-op checkpoints.
    last_clean_checkpoint: ?ShardEngine.CheckpointReceipt = null,
    last_clean_checkpoint_closed_ts: hlc.Timestamp = 0,
    last_clean_checkpoint_was_bulk: bool = true,
    /// True iff `openWithProvidersOpts` adopted a valid `BRIMAGE6` checkpoint in O(1)
    /// without rebuilding derived segments from `BodyStore`.
    adopted_restart_image: bool = false,
    /// Two-phase HLC backup lease & captured `*Generation` pin (guarded by `self.lock`).
    backup: sw_comp.BackupLeaseState = .{},

    pub const PinnedPartChunks = sw_comp.PinnedPartChunks;

    pub inline fn hasBufferedBulk(self: *const ShardWorker) bool {
        return self.bulk.hasBuffered();
    }

    pub const OpenOptions = struct {
        /// When false, skips automatic `BodyStore` re-indexing during `open`
        /// (used when staging a `BRSHDW02` snapshot so `rebuildIndexFromBodyStoreWithReverse`
        /// indexes docs and incoming reverse edges in a single pass).
        auto_rebuild: bool = true,
        cipher_handle: ?*@import("../storage/at_rest_cipher.zig").CipherHandle = null,
    };

    pub fn open(
        data_env: *envs.Environment,
        native_env: *envs.Environment,
        dir: std.Io.Dir,
        domain: [16]u8,
        shard_id: u64,
        range_first: u64,
        range_last: u64,
        boot: [16]u8,
        schema: *Schema,
        lane_limits: LaneLimits,
        body_part_bytes: u64,
    ) !*ShardWorker {
        return openWithProvidersOpts(data_env, native_env, dir, domain, shard_id, range_first, range_last, boot, schema, &.{}, lane_limits, body_part_bytes, .{});
    }

    pub fn openWithProviders(
        data_env: *envs.Environment,
        native_env: *envs.Environment,
        dir: std.Io.Dir,
        domain: [16]u8,
        shard_id: u64,
        range_first: u64,
        range_last: u64,
        boot: [16]u8,
        schema: *Schema,
        providers: []const Provider,
        lane_limits: LaneLimits,
        body_part_bytes: u64,
    ) !*ShardWorker {
        return openWithProvidersOpts(data_env, native_env, dir, domain, shard_id, range_first, range_last, boot, schema, providers, lane_limits, body_part_bytes, .{});
    }

    pub fn openWithProvidersOpts(
        data_env: *envs.Environment,
        native_env: *envs.Environment,
        dir: std.Io.Dir,
        domain: [16]u8,
        shard_id: u64,
        range_first: u64,
        range_last: u64,
        boot: [16]u8,
        schema: *Schema,
        providers: []const Provider,
        lane_limits: LaneLimits,
        body_part_bytes: u64,
        opts: OpenOptions,
    ) !*ShardWorker {
        const a = native_env.allocator;
        const da = data_env.allocator;
        const raw_io = data_env.io;
        const io = native_env.io;
        var transferred = false;
        const self = try a.create(ShardWorker);
        errdefer if (!transferred) a.destroy(self);

        var eng = try ShardEngine.openWithCipherHandle(da, raw_io, dir, shard_id, body_part_bytes, opts.cipher_handle);
        errdefer if (!transferred) eng.deinit();

        // Pair `BodyStore` + `shard.ckpt` with the exact schema persisted for
        // `eng.state.applied_index` (`schema-<applied_index>.bin`, `[C1-R2]`)!
        // Never boots an uncheckpointed v1 BodyStore under a future v2 schema!
        const s: *Schema = if (try shard_codec.readShardSchemaForIndexWithCipher(native_env, raw_io, dir, eng.state.applied_index, providers, opts.cipher_handle)) |paired_s|
            paired_s
        else blk_init: {
            const retained = try schema.retain();
            errdefer retained.release();
            try shard_codec.writeShardSchemaForIndexWithCipher(a, raw_io, dir, eng.state.applied_index, retained, opts.cipher_handle);
            break :blk_init retained;
        };
        errdefer if (!transferred) s.release();

        var rdir = try dir.createDirPathOpen(io, "restart", .{});
        defer rdir.close(io);
        const rstore = try artifacts.Store.open(a, io, rdir);
        errdefer if (!transferred) rstore.close();
        try restart.classifyStartup(rstore);
        try restart.cleanStartup(rstore, dir, &.{shard_id});

        // Clean up any orphaned `backup-state-*.tmp` staging files left behind by a prior crash.
        if (dir.openDir(raw_io, ".", .{ .iterate = true })) |d_it| {
            var iter_dir = d_it;
            defer iter_dir.close(raw_io);
            var orphan_names: std.ArrayList([]u8) = .empty;
            defer {
                for (orphan_names.items) |nm| a.free(nm);
                orphan_names.deinit(a);
            }
            var it = iter_dir.iterate();
            while (it.next(raw_io) catch null) |entry| {
                if (entry.kind == .file and std.mem.startsWith(u8, entry.name, "backup-state-") and std.mem.endsWith(u8, entry.name, ".tmp")) {
                    if (a.dupe(u8, entry.name)) |nm| {
                        orphan_names.append(a, nm) catch a.free(nm);
                    } else |_| {}
                }
            }
            for (orphan_names.items) |nm| dir.deleteFile(raw_io, nm) catch {};
        } else |_| {}

        var idx = try ShardIndexer.create(native_env, dir, shard_id, boot, s, lane_limits, &eng);
        errdefer if (!transferred) idx.deinit();
        idx.range_first = range_first;
        idx.range_last = range_last;

        const rid = restart.identity(domain, shard_id, range_first, range_last);

        // Warm Restart: adopt `BRIMAGE6` + `BRCSR002` in O(1) ONLY if its persisted
        // `canonical_index` and document count match `shard.ckpt` (`eng.state`)!
        // If a crash occurred between writing `BRIMAGE6` and `shard.ckpt`, discard
        // the mismatched derived image and rebuild deterministically from canonical
        // `BodyStore` so WAL replay NEVER double-counts BM25/document statistics.
        var adopted_restart = false;
        if (try restart.openHlc(native_env, .{ .store = rstore, .scope = shard_id, .identity = rid }, dir, idx.account, s)) |restored| {
            defer restored.image.release();
            const expected_body_digest = eng.state.bodyRefsDigest();
            if (restored.canonical_index == eng.state.applied_index and
                restored.image.statistics().documents == eng.state.live_count and
                restored.body_refs_digest == expected_body_digest)
            {
                try idx.adoptRestored(&eng, restored.image, @max(eng.closed_ts, restored.covered));
                adopted_restart = true;
            } else {
                std.log.warn("ShardWorker shard={d} BRIMAGE6 canonical_index={d}/docs={d}/bref=0x{x} mismatches shard.ckpt applied={d}/live={d}/bref=0x{x}; rebuilding from BodyStore", .{
                    shard_id,
                    restored.canonical_index,
                    restored.image.statistics().documents,
                    restored.body_refs_digest,
                    eng.state.applied_index,
                    eng.state.live_count,
                    expected_body_digest,
                });
            }
        }

        const kind_name = try a.dupe(u8, s.kind);
        errdefer if (!transferred) a.free(kind_name);

        self.* = .{
            .allocator = a,
            .data_allocator = da,
            .env = native_env,
            .io = io,
            .raw_io = raw_io,
            .dir = dir,
            .cipher_handle = opts.cipher_handle,
            .domain = domain,
            .shard_id = shard_id,
            .range_first = range_first,
            .range_last = range_last,
            .kind_name = kind_name,
            .schema = s,
            .providers = providers,
            .engine = eng,
            .indexer = idx,
            .restart_store = rstore,
            .restart_identity = rid,
            .bulk = sw_comp.BulkCoalesceState(BufferedDoc, IncomingReverseEdge).init(da),
            .closed_ts_atomic = .init(eng.closed_ts),
            .applied_index_atomic = .init(eng.state.applied_index),
            .has_refs_atomic = .init(s.relations.len != 0),
            .has_external_or_graph_text_atomic = .init(s.hasExternalOrGraphText()),
            .topology_fenced = .init(eng.state.topology_frozen),
            .durable_frozen_committed = .init(eng.state.topology_frozen),
            .peer_reverse_acked_index = .init(eng.state.applied_index),
            .adopted_restart_image = adopted_restart,
        };
        transferred = true;
        self.engine.bodies.gate = &self.body_gate;
        self.engine.snapshot_lock = &self.snapshot_lock;
        self.publishSchemaFingerprint(s.fingerprint);
        errdefer self.destroy();
        if (opts.auto_rebuild and !adopted_restart and self.engine.state.entities.count() > 0) {
            try self.rebuildIndexFromBodyStoreLocked(false);
        }
        self.syncMetricAtomicsLocked();
        return self;
    }

    pub fn retain(self: *ShardWorker) *ShardWorker {
        const prev = self.refs.fetchAdd(1, .monotonic);
        std.debug.assert(prev != 0);
        return self;
    }

    /// Decrements reference count and returns `true` iff this call dropped the final ref (`1 -> 0`).
    pub fn releaseRef(self: *ShardWorker) bool {
        const prev = self.refs.fetchSub(1, .acq_rel);
        std.debug.assert(prev != 0);
        return prev == 1;
    }

    /// Hot-swap this shard's `BodyStore` keyring after an online DEK rotation (`ZS-297`),
    /// flushing any pending staged block under the old DEK and rolling `.brb` so all
    /// subsequent blocks use the rotated primary DEK with zero read/write downtime!
    pub fn onCipherRotated(self: *ShardWorker) !void {
        const ch = self.cipher_handle orelse return;
        self.lock.lockUncancelable(self.raw_io);
        defer self.lock.unlock(self.raw_io);
        var snap = try ch.snapshotOwned(self.data_allocator);
        defer snap.deinit();
        if (self.engine.bodies.cipher) |cur| {
            if (cur.primary.key_id == snap.primary.key_id and cur.primary.algorithm == snap.primary.algorithm) {
                return;
            }
        }
        try self.engine.bodies.flushToPageCache();
        try self.engine.bodies.setCipher(snap.view());
        if (self.engine.bodies.active_offset > 0) {
            try self.engine.bodies.rollEmptyPartForGc();
        }
    }

    /// Construct a gated `ShardHandle` bound to `self.body_gate` and its current
    /// `install_epoch` so `BodyStore` reads never bypass `body_gate` or `ShardWorker.lock` order.
    pub fn shardHandle(self: *ShardWorker) hlc_query_types.ShardHandle {
        return self.shardHandlePinned(null, null);
    }

    pub fn setQueryEvictionLease(self: *ShardWorker, task_id: [16]u8, lease_ns: u64) void {
        self.lock.lockUncancelable(self.io);
        defer self.lock.unlock(self.io);
        if (self.unmounted.load(.acquire)) return;
        self.engine.setQueryEvictionLease(task_id, lease_ns);
    }

    pub fn shardHandlePinned(
        self: *ShardWorker,
        pinned_gen: ?*Generation,
        pinned_epoch: ?u64,
    ) hlc_query_types.ShardHandle {
        return .{
            .shard_id = self.shard_id,
            .engine = &self.engine,
            .lock = &self.snapshot_lock,
            .io = self.io,
            .body_gate = &self.body_gate,
            .body_install_epoch = pinned_epoch orelse self.body_gate.currentInstallEpoch(),
            .pinned_gen = pinned_gen,
        };
    }

    pub fn clearBackupPinnedPartsLocked(self: *ShardWorker) void {
        self.backup.freePinnedParts(self.allocator);
    }

    pub fn clearBackupPinLocked(self: *ShardWorker) void {
        self.backup.clearPin(self.allocator, self.dir, self.raw_io);
        self.engine.backup_pin_active = false;
        self.engine.backup_pin_until_ns = 0;
    }

    pub fn reapExpiredBackupPinLocked(self: *ShardWorker, now_ns: i96) void {
        if (self.backup.phase1_until_ns != 0 and now_ns >= self.backup.phase1_until_ns) {
            self.backup.phase1_until_ns = 0;
            self.engine.backup_freeze_eviction_until_ns = 0;
        }
        if (self.engine.backup_pin_active and now_ns >= self.engine.backup_pin_until_ns) {
            self.clearBackupPinLocked();
            self.backup.lease_id = @splat(0);
        }
    }

    /// Replace `self.engine` during a hot snapshot reinstall while keeping `self.body_gate`
    /// and `self.snapshot_lock` intact and rebound. Caller MUST hold `self.lock` AND be inside `body_gate.beginReinstall`.
    pub fn replaceEngineLocked(self: *ShardWorker, installed: ShardEngine) void {
        std.debug.assert(self.body_gate.reinstalling);
        self.clearBackupPinLocked();
        self.clearFollowerRevLogForRestore();
        self.backup.phase1_until_ns = 0;
        self.backup.lease_id = @splat(0);
        var old_engine: ShardEngine = undefined;
        {
            self.snapshot_lock.lockUncancelable(self.io);
            defer self.snapshot_lock.unlock(self.io);
            old_engine = self.engine;
            self.engine = installed;
            self.engine.bodies.gate = &self.body_gate;
            self.engine.snapshot_lock = &self.snapshot_lock;
        }
        old_engine.snapshot_lock = null;
        old_engine.deinit();
    }

    pub fn clearFollowerRevLogForRestore(self: *ShardWorker) void {
        self.follower_rev.lock.lockUncancelable(self.io);
        defer self.follower_rev.lock.unlock(self.io);
        self.follower_rev.clearRetainingCapacity(self.allocator);
    }

    pub fn destroy(self: *ShardWorker) void {
        self.clearBackupPinLocked();
        self.apply.deinit(self.allocator);
        self.follower_rev.deinit(self.allocator);
        self.bulk.deinit(self.data_allocator);
        self.indexer.deinit();
        self.engine.deinit();
        self.restart_store.close();
        self.schema.release();
        self.allocator.free(self.kind_name);
        self.allocator.destroy(self);
    }

    /// Enqueue one committed Raft entry for this shard in strict index order.
    /// Returns `true` iff the caller must schedule a `ShardApplyJob` on `apply_exec`.
    pub fn hasReferences(self: *const ShardWorker) bool {
        return self.has_refs_atomic.load(.acquire);
    }

    pub fn hasExternalOrGraphText(self: *const ShardWorker) bool {
        return self.has_external_or_graph_text_atomic.load(.acquire);
    }

    pub fn isLeader(self: *const ShardWorker) bool {
        return self.is_leader_atomic.load(.acquire);
    }

    pub fn setIsLeader(self: *ShardWorker, leader: bool) bool {
        return self.is_leader_atomic.swap(leader, .acq_rel);
    }

    pub fn minExpiresAtMs(self: *const ShardWorker) u64 {
        return self.min_expires_at_ms_atomic.load(.acquire);
    }

    /// Default per-shard memory cap for follower reverse delta buffering (4 MiB).
    /// When a target shard quorum is offline long enough to exceed this cap (or on OOM),
    /// buffered follower deltas are evicted and replaced with a 2-u64 overflow watermark
    /// range (`[overflow_min, overflow_max]`) so follower RAM stays strictly bounded
    /// and recovers cleanly via either gossip ack or leader resync.
    pub const default_follower_rev_max_bytes: usize = sw_comp.default_follower_rev_max_bytes;

    pub fn hasFollowerRevDeltas(self: *const ShardWorker) bool {
        // Load `count` BEFORE `overflow_min` to pair with `evictFollowerLogToOverflowLocked`
        // publishing `overflow_min` BEFORE clearing `count` to 0 (zero atomic visibility gap, `ZS-358`).
        if (self.follower_rev.count.load(.acquire) != 0) return true;
        return self.follower_rev.overflow_min_atomic.load(.acquire) != 0;
    }

    pub fn followerRevBufferedBytes(self: *ShardWorker) usize {
        self.follower_rev.lock.lockUncancelable(self.io);
        defer self.follower_rev.lock.unlock(self.io);
        return self.follower_rev.bytes;
    }

    pub fn setFollowerRevMaxBytes(self: *ShardWorker, max_bytes: usize) void {
        self.follower_rev.lock.lockUncancelable(self.io);
        defer self.follower_rev.lock.unlock(self.io);
        self.follower_rev.max_bytes = max_bytes;
    }

    /// Minimum `source_index` currently buffered in `follower_rev_log` or covered by
    /// the overflow watermark (`null` when empty and no overflow). Fast-path O(1) when empty.
    pub fn minFollowerRevIndex(self: *ShardWorker) ?u64 {
        // Load `count` BEFORE `overflow_min` to synchronize with eviction release order (`ZS-358`).
        const cnt = self.follower_rev.count.load(.acquire);
        const ov_min = self.follower_rev.overflow_min_atomic.load(.acquire);
        if (cnt == 0 and ov_min == 0) return null;
        if (cnt == 0 and ov_min != 0) return ov_min;
        self.follower_rev.lock.lockUncancelable(self.io);
        defer self.follower_rev.lock.unlock(self.io);
        var min_idx: ?u64 = if (self.follower_rev.overflow_min != 0) self.follower_rev.overflow_min else null;
        for (self.follower_rev.log.items) |d| {
            min_idx = if (min_idx) |m| @min(m, d.source_index) else d.source_index;
        }
        return min_idx;
    }

    fn recordFollowerOverflowLocked(self: *ShardWorker, min_idx: u64, max_idx: u64) void {
        if (min_idx == 0 or max_idx == 0) return;
        self.follower_rev.overflow_min = if (self.follower_rev.overflow_min == 0) min_idx else @min(self.follower_rev.overflow_min, min_idx);
        self.follower_rev.overflow_max = @max(self.follower_rev.overflow_max, max_idx);
        self.follower_rev.overflow_min_atomic.store(self.follower_rev.overflow_min, .release);
    }

    fn evictFollowerLogToOverflowLocked(self: *ShardWorker, extra_index: u64, acked: u64) void {
        var ov_min: u64 = extra_index;
        var ov_max: u64 = extra_index;
        for (self.follower_rev.log.items) |*d| {
            if (d.source_index > acked) {
                ov_min = @min(ov_min, d.source_index);
                ov_max = @max(ov_max, d.source_index);
            }
            d.deinit(self.allocator);
        }
        self.follower_rev.log.clearRetainingCapacity();
        self.follower_rev.bytes = 0;
        // Publish overflow watermark BEFORE zeroing `follower_rev_count` so lock-free
        // readers (`hasFollowerRevDeltas` / `minFollowerRevIndex`) never observe `(0, 0)`!
        self.recordFollowerOverflowLocked(ov_min, ov_max);
        self.follower_rev.count.store(0, .release);
    }

    fn pruneFollowerLocked(self: *ShardWorker, limit: u64) void {
        if (self.follower_rev.log.items.len != 0) {
            var write_i: usize = 0;
            var kept_bytes: usize = 0;
            for (self.follower_rev.log.items) |*d| {
                if (d.source_index <= limit) {
                    d.deinit(self.allocator);
                } else {
                    kept_bytes += d.approxBytes();
                    self.follower_rev.log.items[write_i] = d.*;
                    write_i += 1;
                }
            }
            self.follower_rev.log.items.len = write_i;
            self.follower_rev.bytes = kept_bytes;
            self.follower_rev.count.store(write_i, .release);
        }
        if (self.follower_rev.overflow_min != 0) {
            if (limit >= self.follower_rev.overflow_max) {
                self.follower_rev.overflow_min = 0;
                self.follower_rev.overflow_max = 0;
                self.follower_rev.overflow_min_atomic.store(0, .release);
            } else if (limit >= self.follower_rev.overflow_min) {
                self.follower_rev.overflow_min = limit + 1;
                self.follower_rev.overflow_min_atomic.store(self.follower_rev.overflow_min, .release);
            }
        }
    }

    /// Monotonically advance `peer_reverse_acked_index` from leader gossip or
    /// snapshot install, immediately pruning all buffered follower reverse deltas
    /// `<= acked_idx` and clearing any overflow watermark range once covered (`ZS-261`, `ZS-358`).
    pub fn observePeerReverseAcked(self: *ShardWorker, acked_idx: u64) void {
        var cur = self.peer_reverse_acked_index.load(.monotonic);
        while (acked_idx > cur) {
            if (self.peer_reverse_acked_index.cmpxchgWeak(cur, acked_idx, .acq_rel, .monotonic)) |actual| {
                cur = actual;
            } else {
                break;
            }
        }
        if (self.follower_rev.count.load(.acquire) == 0 and self.follower_rev.overflow_min_atomic.load(.acquire) == 0) return;
        self.follower_rev.lock.lockUncancelable(self.io);
        defer self.follower_rev.lock.unlock(self.io);
        self.pruneFollowerLocked(self.peer_reverse_acked_index.load(.acquire));
    }

    /// Clone and append cross-shard reverse deltas captured on a follower for `source_index`
    /// into `self.allocator`-owned `follower_rev_log` (strictly hermetic allocator ownership
    /// and bounded by `follower_rev_max_bytes`, `ZS-358`).
    pub fn appendFollowerRevDeltas(self: *ShardWorker, deltas: []const OutgoingReverseDelta, source_index: u64) void {
        if (deltas.len == 0) return;
        self.follower_rev.lock.lockUncancelable(self.io);
        defer self.follower_rev.lock.unlock(self.io);
        const acked = self.peer_reverse_acked_index.load(.acquire);
        if (source_index <= acked) return;
        if (self.follower_rev.overflow_min != 0) {
            // Already in bounded overflow mode for this outage window: extend the
            // watermark range with 0 heap allocations (`ZS-358`).
            self.recordFollowerOverflowLocked(source_index, source_index);
        } else {
            var incoming_bytes: usize = 0;
            for (deltas) |d| incoming_bytes +|= d.approxBytes();
            if (self.follower_rev.bytes +| incoming_bytes > self.follower_rev.max_bytes) {
                self.evictFollowerLogToOverflowLocked(source_index, acked);
            } else {
                var overflowed = false;
                for (deltas) |d| {
                    var copy = d.clone(self.allocator) catch {
                        self.evictFollowerLogToOverflowLocked(source_index, acked);
                        overflowed = true;
                        break;
                    };
                    copy.source_shard_id = self.shard_id;
                    copy.source_index = source_index;
                    self.follower_rev.log.append(self.allocator, copy) catch {
                        copy.deinit(self.allocator);
                        self.evictFollowerLogToOverflowLocked(source_index, acked);
                        overflowed = true;
                        break;
                    };
                    self.follower_rev.bytes += copy.approxBytes();
                }
                if (!overflowed) {
                    self.follower_rev.count.store(self.follower_rev.log.items.len, .release);
                }
            }
        }
        // Re-check `peer_reverse_acked_index` after publishing atomics to close any
        // concurrent `observePeerReverseAcked` fast-path race (`ZS-358`).
        const acked_after = self.peer_reverse_acked_index.load(.acquire);
        if (acked_after > acked) {
            self.pruneFollowerLocked(acked_after);
        }
    }

    /// Snapshot the current unbuffered follower overflow range `[min_index, max_index]`
    /// without clearing it so `takeoverFollowerDeltasLocked` can register `resync_pending`
    /// BEFORE releasing the follower watermark (`ZS-358`). Clears any stale watermark
    /// already covered by `peer_reverse_acked_index`.
    pub fn peekFollowerRevOverflow(self: *ShardWorker) struct { min_index: u64, max_index: u64 } {
        if (self.follower_rev.overflow_min_atomic.load(.acquire) == 0) return .{ .min_index = 0, .max_index = 0 };
        self.follower_rev.lock.lockUncancelable(self.io);
        defer self.follower_rev.lock.unlock(self.io);
        const acked = self.peer_reverse_acked_index.load(.acquire);
        if (self.follower_rev.overflow_min == 0) return .{ .min_index = 0, .max_index = 0 };
        if (self.follower_rev.overflow_max <= acked) {
            self.follower_rev.overflow_min = 0;
            self.follower_rev.overflow_max = 0;
            self.follower_rev.overflow_min_atomic.store(0, .release);
            return .{ .min_index = 0, .max_index = 0 };
        }
        return .{
            .min_index = @max(self.follower_rev.overflow_min, acked + 1),
            .max_index = self.follower_rev.overflow_max,
        };
    }

    /// Clear follower overflow watermark entries covered by `<= max_index` AFTER the
    /// newly elected leader has registered them in `ReverseCoordinator.resync_pending`.
    pub fn clearFollowerRevOverflowThrough(self: *ShardWorker, max_index: u64) void {
        self.follower_rev.lock.lockUncancelable(self.io);
        defer self.follower_rev.lock.unlock(self.io);
        if (self.follower_rev.overflow_min == 0) return;
        if (max_index >= self.follower_rev.overflow_max) {
            self.follower_rev.overflow_min = 0;
            self.follower_rev.overflow_max = 0;
            self.follower_rev.overflow_min_atomic.store(0, .release);
        } else if (max_index >= self.follower_rev.overflow_min) {
            self.follower_rev.overflow_min = max_index + 1;
            self.follower_rev.overflow_min_atomic.store(self.follower_rev.overflow_min, .release);
        }
    }

    /// Copy all buffered follower reverse deltas (`> peer_reverse_acked_index`)
    /// into `dst_alloc`-owned `dst` WITHOUT clearing `follower_rev_log` yet, so the
    /// caller can register `beginReverseOrigin` BEFORE calling
    /// `pruneFollowerRevDeltasThrough(res.max_index)` (zero takeover fence gap AND
    /// preserves any concurrently appended higher `source_index`, `[H-1]`).
    pub fn copyFollowerRevDeltas(self: *ShardWorker, dst_alloc: A, dst: *std.ArrayList(OutgoingReverseDelta)) struct { max_index: u64, ok: bool } {
        self.follower_rev.lock.lockUncancelable(self.io);
        defer self.follower_rev.lock.unlock(self.io);
        if (self.follower_rev.log.items.len == 0) return .{ .max_index = 0, .ok = true };
        const acked = self.peer_reverse_acked_index.load(.acquire);
        var ok = true;
        var max_idx: u64 = 0;
        for (self.follower_rev.log.items) |d| {
            if (d.source_index > max_idx) max_idx = d.source_index;
            if (d.source_index <= acked) continue;
            var cloned = d.clone(dst_alloc) catch {
                self.recordFollowerOverflowLocked(d.source_index, d.source_index);
                ok = false;
                continue;
            };
            dst.append(dst_alloc, cloned) catch {
                cloned.deinit(dst_alloc);
                self.recordFollowerOverflowLocked(d.source_index, d.source_index);
                ok = false;
                continue;
            };
        }
        return .{ .max_index = max_idx, .ok = ok };
    }

    /// Prune ONLY `follower_rev_log` entries `<= max_index` AFTER the caller has
    /// registered every copied delta's origin in `unacked_rev_origins`, retaining any
    /// concurrently appended entries with `source_index > max_index` (`[H-1]`).
    pub fn pruneFollowerRevDeltasThrough(self: *ShardWorker, max_index: u64) void {
        self.follower_rev.lock.lockUncancelable(self.io);
        defer self.follower_rev.lock.unlock(self.io);
        if (self.follower_rev.log.items.len == 0) return;
        var write_i: usize = 0;
        var kept_bytes: usize = 0;
        for (self.follower_rev.log.items) |*d| {
            if (d.source_index <= max_index) {
                d.deinit(self.allocator);
            } else {
                kept_bytes += d.approxBytes();
                self.follower_rev.log.items[write_i] = d.*;
                write_i += 1;
            }
        }
        self.follower_rev.log.items.len = write_i;
        self.follower_rev.bytes = kept_bytes;
        self.follower_rev.count.store(write_i, .release);
    }

    pub const MetricAtomics = struct {
        applied_index: u64,
        live_docs: u64,
        native_parts: usize,
        topology_frozen: bool,
        pending_apply_bytes: usize,
        closed_ts: u64,
        snapshot_complete: bool,
        apply_failed: bool,
    };

    /// Lock-free snapshot of shard operational counters safe to read under `raft_lock`
    /// without ever touching `self.lock` or `self.apply.lock`.
    pub fn metricSnapshot(self: *const ShardWorker) MetricAtomics {
        return .{
            .applied_index = self.applied_index_atomic.load(.acquire),
            .live_docs = self.live_count_atomic.load(.acquire),
            .native_parts = self.native_parts_atomic.load(.acquire),
            .topology_frozen = self.topology_frozen_atomic.load(.acquire) or self.topology_fenced.load(.acquire),
            .pending_apply_bytes = self.pending_apply_bytes_atomic.load(.acquire),
            .closed_ts = self.closed_ts_atomic.load(.acquire),
            .snapshot_complete = self.snapshot_complete_atomic.load(.acquire),
            .apply_failed = self.apply_failed_atomic.load(.acquire),
        };
    }

    pub fn hasApplyFailure(self: *const ShardWorker) bool {
        return self.apply_failed_atomic.load(.acquire);
    }

    fn syncMetricAtomicsLocked(self: *ShardWorker) void {
        const live = self.engine.state.live_count;
        self.closed_ts_atomic.store(self.engine.closed_ts, .release);
        self.applied_index_atomic.store(self.engine.state.applied_index, .release);
        self.live_count_atomic.store(live, .release);
        self.min_expires_at_ms_atomic.store(self.engine.state.minExpiresAtMs(), .release);
        const img = self.indexer.current.native();
        self.native_parts_atomic.store(img.partCount(), .release);
        self.max_parts_atomic.store(native_image.Image.onlineMaxPartsForSchema(self.schema), .release);
        self.hnsw_parts_atomic.store(if (native_image.Image.hasDenseVectorSchema(self.schema)) img.hnswPartCount() else 0, .release);
        self.needs_online_compact_atomic.store(img.needsCompactionForSchema(self.schema, false), .release);
        self.topology_frozen_atomic.store(self.engine.state.topology_frozen, .release);
        const complete = self.bulk.docs.items.len == 0 and
            self.bulk.rev_edges.items.len == 0 and
            self.indexer.current.statistics().documents == live;
        self.snapshot_complete_atomic.store(complete, .release);
    }

    pub fn enqueueCommit(self: *ShardWorker, qc: QueuedCommit) !bool {
        self.apply.lock.lockUncancelable(self.io);
        defer self.apply.lock.unlock(self.io);
        try self.apply.queue.append(self.allocator, qc);
        self.apply.pending_bytes +|= if (qc.payload) |p| p.bytes().len else 0;
        self.pending_apply_bytes_atomic.store(self.apply.pending_bytes, .release);
        if (!self.apply.running) {
            self.apply.running = true;
            return true;
        }
        return false;
    }

    /// Release byte accounting after one popped `QueuedCommit` finishes applying,
    /// waking any bounded-backpressure writers blocked in `waitApplyBudget`.
    pub fn finishCommitBytes(self: *ShardWorker, bytes: usize) void {
        if (bytes == 0) return;
        self.apply.lock.lockUncancelable(self.io);
        self.apply.pending_bytes -|= bytes;
        self.pending_apply_bytes_atomic.store(self.apply.pending_bytes, .release);
        self.apply.cond.broadcast(self.io);
        self.apply.lock.unlock(self.io);
    }

    /// Bounded memory backpressure (`requirements.md L53`): blocks on `apply_cond`
    /// when asynchronous apply backlog exceeds `max_bytes` until drained below half.
    pub fn waitApplyBudget(self: *ShardWorker, max_bytes: usize, stopping: *const std.atomic.Value(bool)) void {
        self.apply.lock.lockUncancelable(self.io);
        defer self.apply.lock.unlock(self.io);
        if (self.apply.pending_bytes <= max_bytes) return;
        const low_water = max_bytes / 2;
        while (self.apply.pending_bytes > low_water and !stopping.load(.acquire)) {
            self.apply.cond.waitTimeout(self.io, &self.apply.lock, .{
                .duration = .{ .raw = .fromNanoseconds(50 * std.time.ns_per_ms), .clock = .awake },
            }) catch {};
        }
    }

    /// Revert `apply_running = false` when async `ShardApplyJob` submission failed
    /// so `raftLoop` retries scheduling asynchronously without ever blocking inline (`ZS-372`).
    pub fn cancelApplySchedule(self: *ShardWorker) void {
        self.apply.lock.lockUncancelable(self.io);
        self.apply.running = false;
        self.apply.cond.broadcast(self.io);
        self.apply.lock.unlock(self.io);
    }

    /// Claim `apply_running = true` if `apply_queue` has pending commits and no apply
    /// job is currently scheduled (used by `raftLoop` retry scheduling, `ZS-372`).
    pub fn tryBeginPendingApply(self: *ShardWorker) bool {
        self.apply.lock.lockUncancelable(self.io);
        defer self.apply.lock.unlock(self.io);
        if (!self.apply.running and self.apply.head < self.apply.queue.items.len) {
            self.apply.running = true;
            return true;
        }
        return false;
    }

    /// Pop the next committed Raft entry in strict FIFO order. When empty, clears
    /// `apply_running` and wakes any `waitApplyIdle()` callers.
    pub fn popCommit(self: *ShardWorker) ?QueuedCommit {
        self.apply.lock.lockUncancelable(self.io);
        defer self.apply.lock.unlock(self.io);
        if (self.apply.head < self.apply.queue.items.len) {
            const item = self.apply.queue.items[self.apply.head];
            self.apply.head += 1;
            if (self.apply.head == self.apply.queue.items.len) {
                self.apply.queue.clearRetainingCapacity();
                self.apply.head = 0;
            }
            return item;
        }
        self.apply.running = false;
        self.apply.cond.broadcast(self.io);
        return null;
    }

    /// Block on `apply_cond` until all queued committed entries for this shard have applied.
    /// If `apply_running == false` while commits remain (e.g. `scheduleShardApply` deferred
    /// on transient `work_exec` saturation and the shard was then unmounted or reinstalled),
    /// atomically claims `apply_running` and drains via `apply_drainer` so no `waitApplyIdle`
    /// caller can ever deadlock (`ZS-372`).
    pub fn waitApplyIdle(self: *ShardWorker) void {
        while (true) {
            self.apply.lock.lockUncancelable(self.io);
            while (self.apply.running) {
                self.apply.cond.waitUncancelable(self.io, &self.apply.lock);
            }
            if (self.apply.head < self.apply.queue.items.len) {
                if (self.apply.drainer) |drainer| {
                    self.apply.running = true;
                    self.apply.lock.unlock(self.io);
                    drainer.drain(drainer.context, self);
                    continue;
                }
                self.apply.cond.waitUncancelable(self.io, &self.apply.lock);
                self.apply.lock.unlock(self.io);
                continue;
            }
            self.apply.lock.unlock(self.io);
            return;
        }
    }

    /// Non-blocking snapshot of whether `apply_queue` is completely drained and no
    /// async apply job is currently running. Safe to call under `raft_lock`
    /// (`raft_lock -> apply_lock` matches `drainCommittedLocked -> enqueueCommit`).
    pub fn isApplyIdle(self: *ShardWorker) bool {
        self.apply.lock.lockUncancelable(self.io);
        defer self.apply.lock.unlock(self.io);
        return !self.apply.running and self.apply.head == self.apply.queue.items.len;
    }

    /// Record a fatal async-apply error on this shard, fencing it against
    /// advancing past the failed Raft index or saving a partial checkpoint.
    pub fn recordApplyFailure(self: *ShardWorker, err: anyerror) void {
        self.apply_failed_atomic.store(true, .release);
        self.apply.lock.lockUncancelable(self.io);
        if (self.apply.failed == null or (self.apply.failed.? == error.ShardFenced and err != error.ShardFenced)) {
            self.apply.failed = err;
        }
        self.apply.cond.broadcast(self.io);
        self.apply.lock.unlock(self.io);
        self.lock.lockUncancelable(self.io);
        if (self.lock_apply_failed == null or (self.lock_apply_failed.? == error.ShardFenced and err != error.ShardFenced)) {
            self.lock_apply_failed = err;
        }
        self.closed_cond.broadcast(self.io);
        self.lock.unlock(self.io);
    }

    pub fn applyFailure(self: *ShardWorker) ?anyerror {
        self.apply.lock.lockUncancelable(self.io);
        defer self.apply.lock.unlock(self.io);
        return self.apply.failed;
    }

    /// Block on a real condition variable until `engine.closed_ts >= read_ts`
    /// (or `deadline_ns` expires). Zero `sleep` or polling (`AGENTS.md §5`)!
    pub fn waitClosed(self: *ShardWorker, read_ts: hlc.Timestamp, timeout_ns: u64) !void {
        self.lock.lockUncancelable(self.io);
        defer self.lock.unlock(self.io);
        const deadline = std.Io.Clock.awake.now(self.io).nanoseconds + @as(i96, @intCast(timeout_ns));
        while (self.engine.closed_ts < read_ts) {
            if (self.stopping.load(.acquire)) return error.NodeStopped;
            if (self.unmounted.load(.acquire)) return error.ShardNotLocal;
            if (self.lock_apply_failed) |ferr| return ferr;
            if (self.bulk.docs.items.len != 0 or self.bulk.rev_edges.items.len != 0) {
                try self.flushBulkLocked();
                if (self.engine.closed_ts >= read_ts) return;
            }
            const now = std.Io.Clock.awake.now(self.io).nanoseconds;
            if (now >= deadline) return error.DeadlineExceeded;
            const rem: u64 = @intCast(deadline - now);
            self.closed_cond.waitTimeout(self.io, &self.lock, .{ .duration = .{ .raw = .fromNanoseconds(@intCast(rem)), .clock = .awake } }) catch |err| switch (err) {
                error.Timeout => return error.DeadlineExceeded,
                else => return err,
            };
        }
    }

    pub fn publishSchemaFingerprint(self: *ShardWorker, fp: [32]u8) void {
        {
            self.snapshot_lock.lockUncancelable(self.io);
            defer self.snapshot_lock.unlock(self.io);
            self.schema_fp_snapshot = fp;
        }
        inline for (0..4) |i| {
            const w = std.mem.readInt(u64, fp[i * 8 ..][0..8], .little);
            self.published_schema_fp[i].store(w, .release);
        }
    }

    pub fn readPublishedSchemaFingerprint(self: *const ShardWorker) [32]u8 {
        var fp: [32]u8 = undefined;
        inline for (0..4) |i| {
            const w = self.published_schema_fp[i].load(.acquire);
            std.mem.writeInt(u64, fp[i * 8 ..][0..8], w, .little);
        }
        return fp;
    }

    /// Torn-read-free snapshot of `self.schema.fingerprint` under pure-leaf `snapshot_lock`
    /// (never acquires `self.lock` and never blocks behind `applyCommitted` / rebuilds).
    pub fn readSchemaFingerprintExact(self: *ShardWorker) [32]u8 {
        self.snapshot_lock.lockUncancelable(self.io);
        defer self.snapshot_lock.unlock(self.io);
        return self.schema_fp_snapshot;
    }

    pub const SchemaApplyStatus = enum(u8) {
        pending = 0,
        applied = 1,
        frozen = 2,
        failed = 3,
        not_queued = 4,
    };

    /// Non-blocking status check for an in-flight `BRSHDSCH` target fingerprint (`ZS-357`).
    /// Never acquires `self.lock` so multi-minute large-shard rebuilds report `.pending`
    /// immediately to coordinator `"SCHS"` probes without stalling.
    pub fn schemaApplyStatus(self: *ShardWorker, expected_fp: [32]u8) SchemaApplyStatus {
        if (self.apply_failed_atomic.load(.acquire)) return .failed;
        if (self.isDurablyFrozen()) return .frozen;
        const fp = self.readSchemaFingerprintExact();
        if (std.mem.eql(u8, &fp, &expected_fp)) {
            if (self.pending_schema_changes.load(.acquire) != 0) return .pending;
            return .applied;
        }
        if (self.pending_schema_changes.load(.acquire) != 0) return .pending;
        // Re-check after observing `pending_schema_changes == 0` so a concurrent
        // `ShardApplyJob` completion/failure right between loads is never missed.
        if (self.apply_failed_atomic.load(.acquire)) return .failed;
        if (self.isDurablyFrozen()) return .frozen;
        const fp2 = self.readSchemaFingerprintExact();
        if (std.mem.eql(u8, &fp2, &expected_fp)) return .applied;
        return .not_queued;
    }

    /// Wait on `apply_cond` (never holding `self.lock`) for up to `timeout_ns` until
    /// `schemaApplyStatus(expected_fp)` leaves `.pending` or shutdown/unmount fires.
    pub fn waitSchemaProgress(self: *ShardWorker, expected_fp: [32]u8, timeout_ns: u64) SchemaApplyStatus {
        const deadline = std.Io.Clock.awake.now(self.io).nanoseconds + @as(i96, @intCast(timeout_ns));
        while (true) {
            const st = self.schemaApplyStatus(expected_fp);
            if (st != .pending) return st;
            if (self.stopping.load(.acquire) or self.unmounted.load(.acquire)) return st;
            const now = std.Io.Clock.awake.now(self.io).nanoseconds;
            if (now >= deadline) return st;
            const rem: u64 = @intCast(deadline - now);
            self.apply.lock.lockUncancelable(self.io);
            const cur = self.schemaApplyStatus(expected_fp);
            if (cur == .pending and !self.stopping.load(.acquire) and !self.unmounted.load(.acquire)) {
                self.apply.cond.waitTimeout(self.io, &self.apply.lock, .{
                    .duration = .{ .raw = .fromNanoseconds(@intCast(rem)), .clock = .awake },
                }) catch {};
            }
            self.apply.lock.unlock(self.io);
        }
    }

    pub fn hasIdleBulkPending(self: *const ShardWorker, now_ns: i96, idle_ns: i96) bool {
        const last = self.bulk.last_ns.load(.acquire);
        if (last == 0) return false;
        return now_ns - @as(i96, last) >= idle_ns;
    }

    /// Flush buffered bulk docs/edges and clear deferred CSR prewarm on this shard
    /// (building `DenseReverse` CSR if needed). Used by idle-bulk flush and `cancel_ingest` cleanup.
    pub fn flushPendingBulkAndPrewarm(self: *ShardWorker) !void {
        self.lock.lockUncancelable(self.io);
        defer self.lock.unlock(self.io);
        self.indexer.defer_csr_prewarm = false;
        self.bulk.defer_atomic.store(false, .release);
        self.bulk.last_ns.store(0, .release);
        if (self.lock_apply_failed) |ferr| return ferr;
        if (self.bulk.docs.items.len != 0 or self.bulk.rev_edges.items.len != 0) {
            try self.flushBulkLocked();
        } else if (self.indexer.current.needsCsrPrewarm()) {
            self.indexer.current.prewarmCsrWithHint(null);
        }
        _ = self.bulk.arena.reset(.free_all);
        self.syncMetricAtomicsLocked();
    }

    /// Advance idle `closed_ts` (from `RaftHost.tickAll()` `<= 50ms`) and wake waiters.
    /// Never advances `closed_ts` ahead of unapplied committed Raft entries in `apply_queue`
    /// or unindexed `bulk_docs`, and NEVER blocks `raftLoop` behind `flushBulkLocked`!
    pub fn advanceClosedTs(self: *ShardWorker, ts: hlc.Timestamp) void {
        self.apply.lock.lockUncancelable(self.io);
        const busy = self.apply.running or self.apply.head < self.apply.queue.items.len;
        if (busy) {
            self.apply.lock.unlock(self.io);
            return;
        }
        const got_lock = self.lock.tryLock();
        self.apply.lock.unlock(self.io);
        if (!got_lock) return;
        defer self.lock.unlock(self.io);
        if (self.backup.captured_gen != null or self.backup.phase1_until_ns != 0 or self.engine.backup_pin_active) {
            self.reapExpiredBackupPinLocked(std.Io.Clock.awake.now(self.io).nanoseconds);
        }
        // Never advance `closed_ts` past unindexed buffered docs/edges and never block
        // `raftLoop` behind `flushBulkLocked()` (online flushes run on `work_exec`).
        if (self.bulk.docs.items.len == 0 and self.bulk.rev_edges.items.len == 0 and ts > self.engine.closed_ts) {
            self.engine.advanceClosedTs(ts);
            self.closed_ts_atomic.store(self.engine.closed_ts, .release);
            self.closed_cond.broadcast(self.io);
        }
    }

    pub fn currentClosedTs(self: *const ShardWorker) hlc.Timestamp {
        return self.closed_ts_atomic.load(.acquire);
    }

    pub fn currentAppliedIndex(self: *const ShardWorker) u64 {
        return self.applied_index_atomic.load(.acquire);
    }

    pub fn setTopologyFenced(self: *ShardWorker, fenced: bool) void {
        self.topology_fenced.store(fenced, .release);
    }

    pub fn isTopologyFenced(self: *const ShardWorker) bool {
        return self.topology_fenced.load(.acquire) or self.durable_frozen_committed.load(.acquire);
    }

    /// Thread-safe inline copy of `self.kind_name` under pure-leaf `snapshot_lock`
    /// (safe to call under `raft_lock` or unlocked without risking UAF on `rebindIdentityLocked`).
    pub fn copyKindName(self: *ShardWorker, dst: []u8) usize {
        self.snapshot_lock.lockUncancelable(self.io);
        defer self.snapshot_lock.unlock(self.io);
        const n = @min(self.kind_name.len, dst.len);
        @memcpy(dst[0..n], self.kind_name[0..n]);
        return n;
    }

    /// Thread-safe snapshot of `(range_first, range_last)` under pure-leaf `snapshot_lock`.
    pub fn rangeSnapshot(self: *ShardWorker) struct { first: u64, last: u64 } {
        self.snapshot_lock.lockUncancelable(self.io);
        defer self.snapshot_lock.unlock(self.io);
        return .{ .first = self.range_first, .last = self.range_last };
    }

    /// True iff this shard has a committed durable `BRSHDFRZ(frozen=true)` barrier
    /// (distinct from temporary volatile `"FRZE"` fencing used by schema evolution).
    pub fn isDurablyFrozen(self: *const ShardWorker) bool {
        return self.durable_frozen_committed.load(.acquire) or self.topology_frozen_atomic.load(.acquire);
    }

    pub fn markUnmounted(self: *ShardWorker) void {
        self.unmounted.store(true, .release);
        self.apply.lock.lockUncancelable(self.io);
        self.apply.cond.broadcast(self.io);
        self.apply.lock.unlock(self.io);
        self.lock.lockUncancelable(self.io);
        self.closed_cond.broadcast(self.io);
        self.lock.unlock(self.io);
    }

    pub fn markStopping(self: *ShardWorker) void {
        self.stopping.store(true, .release);
        self.apply.lock.lockUncancelable(self.io);
        self.apply.cond.broadcast(self.io);
        self.apply.lock.unlock(self.io);
        self.lock.lockUncancelable(self.io);
        self.closed_cond.broadcast(self.io);
        self.lock.unlock(self.io);
    }

    /// Thread-safe snapshot acquisition under leaf `worker.snapshot_lock` (never blocks
    /// behind `applyCommitted` Core indexing or checkpoint disk I/O while preventing UAF
    /// races with `bindToEngine` mutating `engine.snapshots`).
    pub fn acquireGenerationAt(self: *ShardWorker, read_ts: hlc.Timestamp) !@typeInfo(@typeInfo(@TypeOf(ShardIndexer.acquireGenerationAt)).@"fn".return_type.?).error_union.payload {
        self.snapshot_lock.lockUncancelable(self.io);
        defer self.snapshot_lock.unlock(self.io);
        return ShardIndexer.acquireGenerationAt(&self.engine, read_ts);
    }

    fn pruneRetiredSnapshotsLocked(self: *ShardWorker, now_ns: i96) void {
        if (self.engine.isBackupEvictionFrozen(now_ns)) return;
        var retired_list: std.ArrayList(@import("../shard/shard_engine.zig").SnapshotSlot) = .empty;
        defer {
            for (retired_list.items) |*s| s.release();
            retired_list.deinit(self.allocator);
        }
        self.engine.lockSnapshots();
        defer self.engine.unlockSnapshots();
        var s_idx: usize = 0;
        while (self.engine.snapshots.items.len > 1 and s_idx + 1 < self.engine.snapshots.items.len) {
            if (self.engine.snapshots.items[s_idx].hasExternalReaders(1)) {
                s_idx += 1;
                continue;
            }
            const oldest = self.engine.snapshots.orderedRemove(s_idx);
            retired_list.append(self.allocator, oldest) catch {
                var o = oldest;
                o.release();
            };
        }
    }

    pub fn retainSchema(self: *ShardWorker) !*Schema {
        self.lock.lockUncancelable(self.io);
        defer self.lock.unlock(self.io);
        return try self.schema.retain();
    }

    /// Atomically unfence a recovered shard AFTER both disk snapshot install AND
    /// `RaftHost.adoptRecoveredSnapshot` have durably committed (`[H3]`).
    /// Lock order: `apply_lock -> lock` (never nests `ckpt_lock`).
    pub fn clearApplyFailureAfterRecovery(self: *ShardWorker) void {
        self.apply.lock.lockUncancelable(self.io);
        defer self.apply.lock.unlock(self.io);
        self.lock.lockUncancelable(self.io);
        defer self.lock.unlock(self.io);
        self.lock_apply_failed = null;
        self.apply.failed = null;
        self.apply_failed_atomic.store(false, .release);
        self.follower_rev.lock.lockUncancelable(self.io);
        self.follower_rev.overflow_min = 0;
        self.follower_rev.overflow_max = 0;
        self.follower_rev.overflow_min_atomic.store(0, .release);
        self.follower_rev.lock.unlock(self.io);
        self.apply.cond.broadcast(self.io);
        self.closed_cond.broadcast(self.io);
    }

    pub fn rebuildIndexFromBodyStoreWithReverse(self: *ShardWorker, incoming_reverse: []const IncomingReverseEdge) !void {
        self.lock.lockUncancelable(self.io);
        defer self.lock.unlock(self.io);
        return self.rebuildIndexFromBodyStoreWithReverseImpl(true, incoming_reverse, false);
    }

    pub const HotReinstallRange = struct {
        kind: []const u8,
        range_first: u64,
        range_last: u64,
    };

    pub const HotReinstallOptions = struct {
        stage_dir: std.Io.Dir,
        part_specs: []const shard_engine.StagedPartSpec,
        target_schema: *Schema,
        rev_edges: []const IncomingReverseEdge,
        body_part_bytes: u64,
        rebind_range: ?HotReinstallRange = null,
        force_durable_freeze_epoch: ?hlc.Timestamp = null,
        /// When true, leaves `apply_failed_atomic`/`apply_failed`/`lock_apply_failed`
        /// latched on return so the caller MUST align `RaftHost` first and then call
        /// `clearApplyFailureAfterRecovery()`.
        keep_fenced_until_raft_align: bool = false,
    };

    pub const HotReinstallReceipt = struct {
        applied_index: u64,
        applied_term: u64,
        closed_ts: hlc.Timestamp,
        digest: [32]u8,
    };

    /// Rebind shard `(kind_name, range_first, range_last)` and `restart_identity`
    /// atomically under `self.lock -> self.snapshot_lock` so restore/rebalance range
    /// changes never trigger `StaleRestart` on reboot or race unlocked readers (`ZS-371`).
    pub fn rebindIdentityLocked(self: *ShardWorker, kind: []const u8, range_first: u64, range_last: u64) !void {
        const new_kind: ?[]u8 = if (!std.mem.eql(u8, self.kind_name, kind))
            try self.allocator.dupe(u8, kind)
        else
            null;
        var old_kind: ?[]u8 = null;
        {
            self.snapshot_lock.lockUncancelable(self.io);
            defer self.snapshot_lock.unlock(self.io);
            if (new_kind) |nk| {
                old_kind = self.kind_name;
                self.kind_name = nk;
            }
            self.range_first = range_first;
            self.range_last = range_last;
        }
        if (old_kind) |ok| self.allocator.free(ok);
        self.indexer.range_first = range_first;
        self.indexer.range_last = range_last;
        self.restart_identity = restart.identity(self.domain, self.shard_id, range_first, range_last);
    }

    /// Unified hot-reinstall path for follower snapshot install, rebalance refresh,
    /// fenced recovery, and `"BKIN"` backup restore (`ZS-371`).
    /// Latches visible fencing (`recordApplyFailure(error.ShardFenced)`) BEFORE draining
    /// `waitApplyIdle()` or touching live disk so no concurrent `ShardApplyJob` can slip
    /// in past the fence or trigger post-apply `raft_lock` hooks, and any mid-swap failure
    /// remains 100% visible to healthcheck, gossip, `waitClosed`, and `recoverFencedShard`.
    pub fn hotReinstallFromStage(self: *ShardWorker, opts: HotReinstallOptions) !HotReinstallReceipt {
        // Latch BOTH `apply_failed_atomic` and `lock_apply_failed` BEFORE `waitApplyIdle()`
        // and BEFORE touching disk (respecting strict lock order outside `ckpt_lock`).
        self.recordApplyFailure(error.ShardFenced);
        self.waitApplyIdle();

        var installed_applied: u64 = 0;
        var installed_term: u64 = 0;
        var ckpt_digest: [32]u8 = @splat(0);
        var install_err: ?anyerror = null;

        blk_inst: {
            self.ckpt_lock.lockUncancelable(self.io);
            defer self.ckpt_lock.unlock(self.io);
            {
                self.lock.lockUncancelable(self.io);
                defer self.lock.unlock(self.io);

                var saved_ring_owned: ?at_rest_cipher.OwnedKeyring = null;
                defer if (saved_ring_owned) |*sr| sr.deinit();
                if (self.engine.bodies.cipher) |c_view| {
                    saved_ring_owned = at_rest_cipher.OwnedKeyring.fromView(self.allocator, c_view) catch |err| {
                        install_err = err;
                        break :blk_inst;
                    };
                }
                const saved_cipher: ?at_rest_cipher.Keyring = if (saved_ring_owned) |*sr| sr.view() else null;
                {
                    self.body_gate.beginReinstall(self.io);
                    defer self.body_gate.endReinstall(self.io);

                    shard_engine.commitStagedSnapshotIntoShardDir(
                        self.data_allocator,
                        self.io,
                        opts.stage_dir,
                        self.dir,
                        self.shard_id,
                        opts.part_specs,
                    ) catch |err| {
                        install_err = err;
                        break :blk_inst;
                    };
                    const installed = ShardEngine.openWithCipherRingAndHandle(
                        self.data_allocator,
                        self.io,
                        self.dir,
                        self.shard_id,
                        opts.body_part_bytes,
                        saved_cipher,
                        self.cipher_handle,
                    ) catch |err| {
                        install_err = err;
                        break :blk_inst;
                    };
                    installed_applied = installed.state.applied_index;
                    installed_term = installed.state.applied_term;
                    self.replaceEngineLocked(installed);
                }

                if (opts.rebind_range) |rr| {
                    self.rebindIdentityLocked(rr.kind, rr.range_first, rr.range_last) catch |err| {
                        install_err = err;
                        break :blk_inst;
                    };
                }
                if (opts.force_durable_freeze_epoch) |f_ep| {
                    self.engine.state.topology_frozen = true;
                    self.engine.state.freeze_epoch = @max(self.engine.state.freeze_epoch, f_ep);
                    self.topology_frozen_atomic.store(true, .release);
                    self.topology_fenced.store(true, .release);
                    self.durable_frozen_committed.store(true, .release);
                } else {
                    self.topology_fenced.store(self.engine.state.topology_frozen, .release);
                    self.durable_frozen_committed.store(self.engine.state.topology_frozen, .release);
                }
                self.resetSchemaAndRebuildWithReverseLocked(opts.target_schema, opts.rev_edges) catch |err| {
                    install_err = err;
                    break :blk_inst;
                };
            }
            const receipt = self.saveCheckpointDiskForRecoveryLocked() catch |err| {
                install_err = err;
                break :blk_inst;
            };
            ckpt_digest = receipt.digest;
        }

        if (install_err) |err| {
            self.recordApplyFailure(err);
            return err;
        }
        if (!opts.keep_fenced_until_raft_align) {
            self.clearApplyFailureAfterRecovery();
        }
        return .{
            .applied_index = installed_applied,
            .applied_term = installed_term,
            .closed_ts = self.currentClosedTs(),
            .digest = ckpt_digest,
        };
    }

    /// Reinstall a freshly loaded `ShardEngine` snapshot under `next_schema`
    /// (called under `self.ckpt_lock` + `self.lock` by `handleFollowerInstall` /
    /// `installStagedRebalancedShardDir`). Discards any stale pre-snapshot bulk
    /// buffer and performs a single clean Generation reset before re-indexing.
    pub fn resetSchemaAndRebuildWithReverseLocked(
        self: *ShardWorker,
        next_schema: *Schema,
        incoming_reverse: ?[]const IncomingReverseEdge,
    ) !void {
        self.last_clean_checkpoint = null;
        self.indexer.defer_csr_prewarm = false;
        self.bulk.defer_atomic.store(false, .release);
        self.clearBulkBuffer();
        self.topology_fenced.store(self.engine.state.topology_frozen, .release);
        self.durable_frozen_committed.store(self.engine.state.topology_frozen, .release);
        const preserve_rev = (incoming_reverse == null);
        if (!std.mem.eql(u8, &self.schema.fingerprint, &next_schema.fingerprint)) {
            const next_s = try next_schema.retain();
            var swapped = false;
            errdefer if (!swapped) next_s.release();
            try self.indexer.exchangeSchema(&self.engine, next_s, @max(self.engine.state.last_hlc, self.engine.closed_ts), preserve_rev);
            const old_s = self.schema;
            self.schema = next_s;
            self.publishSchemaFingerprint(next_s.fingerprint);
            self.has_refs_atomic.store(next_s.relations.len != 0, .release);
            self.has_external_or_graph_text_atomic.store(next_s.hasExternalOrGraphText(), .release);
            swapped = true;
            old_s.release();
        } else {
            self.publishSchemaFingerprint(self.schema.fingerprint);
            self.has_external_or_graph_text_atomic.store(self.schema.hasExternalOrGraphText(), .release);
            try self.indexer.resetEmpty(&self.engine, preserve_rev);
        }
        try self.rebuildIndexFromBodyStoreWithReverseImpl(true, incoming_reverse, true);
    }

    pub const default_schema_validate_chunk_docs: usize = 2048;
    pub const default_schema_validate_chunk_ns: u64 = 500 * std.time.ns_per_ms;

    pub const SchemaValidateChunkResult = struct {
        done: bool,
        next_cursor: []u8 = &.{},
        snap_applied: u64 = 0,
        snap_hlc: u64 = 0,

        pub fn deinit(self: *SchemaValidateChunkResult, a: A) void {
            if (self.next_cursor.len != 0) a.free(self.next_cursor);
            self.next_cursor = &.{};
        }
    };

    /// Bounded, off-`ShardWorker.lock` read-only validation of one cursor chunk of live
    /// entities against `def` (`ZS-357`).
    /// - `.lightweight` evolutions return immediately in O(1) without scanning entities.
    /// - `.full_rebuild` briefly acquires `self.lock` only to flush pending bulk docs and
    ///   retain an immutable `*Generation` + `body_gate.pinSnapshot()`, then scans
    ///   `snap_gen.entities()` + `BodyStore.readGated` completely outside `self.lock` so
    ///   concurrent reads and writes never stall.
    /// - When `since_applied`/`since_hlc` are passed (Phase 1b fenced re-check), skips in
    ///   O(1) if `applied_index` did not advance or checks only entities with `version >= since_hlc`.
    pub fn validateSchemaChangeChunk(
        self: *ShardWorker,
        out_alloc: A,
        def: *const schema_def.Definition,
        cursor_key: []const u8,
        since_applied: u64,
        since_hlc: u64,
        max_docs: usize,
        max_ns: u64,
    ) !SchemaValidateChunkResult {
        if (self.stopping.load(.acquire)) return error.NodeStopped;
        if (self.unmounted.load(.acquire)) return error.ShardNotLocal;
        if (cursor_key.len == 0) self.waitApplyIdle();
        if (self.applyFailure()) |ferr| return ferr;

        var snap_gen: ?*Generation = null;
        var snap_applied: u64 = 0;
        var snap_hlc: u64 = 0;
        var body_epoch: u64 = 0;
        var body_pinned = false;
        defer {
            if (snap_gen) |g| g.release();
            if (body_pinned) self.body_gate.unpinSnapshot();
        }
        {
            self.lock.lockUncancelable(self.io);
            defer self.lock.unlock(self.io);
            if (self.lock_apply_failed) |ferr| return ferr;
            if (self.bulk.docs.items.len != 0 or self.bulk.rev_edges.items.len != 0) {
                try self.flushBulkLocked();
            }
            snap_applied = self.engine.state.applied_index;
            snap_hlc = self.indexer.current.binding().cut;
            if (std.mem.eql(u8, &self.schema.fingerprint, &def.next.fingerprint)) {
                return .{ .done = true, .snap_applied = snap_applied, .snap_hlc = snap_hlc };
            }
            if (!std.mem.eql(u8, &self.schema.fingerprint, &def.old.fingerprint)) {
                return error.SchemaChanged;
            }
            if (def.evolutionMode() == .lightweight) {
                return .{ .done = true, .snap_applied = snap_applied, .snap_hlc = snap_hlc };
            }
            if (cursor_key.len == 0 and since_applied != 0 and snap_applied == since_applied) {
                return .{ .done = true, .snap_applied = snap_applied, .snap_hlc = snap_hlc };
            }
            snap_gen = try self.indexer.current.retain();
            body_epoch = self.body_gate.currentInstallEpoch();
            self.body_gate.pinSnapshot();
            body_pinned = true;
        }

        // Completely outside `self.lock`: stream through immutable `snap_gen.entities()`.
        var it = snap_gen.?.entities().keys.iterator(cursor_key);
        defer it.deinit();

        var arena = std.heap.ArenaAllocator.init(self.allocator);
        defer arena.deinit();
        const aa = arena.allocator();

        var last_key_buf: std.ArrayList(u8) = .empty;
        defer last_key_buf.deinit(self.allocator);

        const started_ns = std.Io.Clock.awake.now(self.io).nanoseconds;
        var docs_checked: usize = 0;
        var entries_scanned: usize = 0;

        while (try it.next()) |entry| {
            if (cursor_key.len != 0 and entries_scanned == 0 and std.mem.eql(u8, entry.key, cursor_key)) {
                continue;
            }
            if (self.stopping.load(.acquire)) return error.NodeStopped;
            if (self.unmounted.load(.acquire)) return error.ShardNotLocal;

            // Yield chunk once budget reached AFTER scanning at least 1 entry (guaranteed progress).
            if (last_key_buf.items.len != 0) {
                const hit_docs = (max_docs != 0 and docs_checked >= max_docs);
                const hit_time = (max_ns != 0 and (entries_scanned & 31) == 0 and
                    @as(u64, @intCast(@max(std.Io.Clock.awake.now(self.io).nanoseconds - started_ns, 0))) >= max_ns);
                if (hit_docs or hit_time) {
                    return .{
                        .done = false,
                        .next_cursor = try out_alloc.dupe(u8, last_key_buf.items),
                        .snap_applied = snap_applied,
                        .snap_hlc = snap_hlc,
                    };
                }
            }

            last_key_buf.clearRetainingCapacity();
            try last_key_buf.appendSlice(self.allocator, entry.key);
            entries_scanned += 1;

            var vr = codec.Reader{ .bytes = entry.value };
            const anc = try Anchor.read(&vr);
            if (!anc.metadata.present) continue;
            if (since_hlc != 0 and anc.version < since_hlc) continue;

            var kr = codec.Reader{ .bytes = entry.key };
            const ek = try ids.readEntity(&kr);

            const raw = try BodyStore.readGated(&self.body_gate, self.io, &self.engine.bodies, self.allocator, anc.bodyRef(), body_epoch);
            defer self.allocator.free(raw);
            if (raw.len < shard_codec.canonical_body_magic.len) continue;
            const decoded = try shard_codec.decodeCanonicalEntityInto(aa, raw);

            const xf = try def.transformCanonicalEntity(aa, decoded.fields, decoded.references);
            _ = try def.next.validateCanonicalRows(aa, .{ .kind = def.next.kind, .key = ek.key }, xf.fields);
            _ = arena.reset(.retain_capacity);
            docs_checked += 1;
        }

        return .{ .done = true, .snap_applied = snap_applied, .snap_hlc = snap_hlc };
    }

    /// Execute an atomic schema cutover under `self.lock` (called by `applyCommitted`
    /// when a replicated `BRSHDSCH` entry commits in exact Shard-Raft log order).
    /// - `.lightweight` evolutions rebind the live `Generation` in O(1) without touching
    ///   `BodyStore` or rebuilding Core `Native` parts (`ZS-357`).
    /// - `.full_rebuild` evolutions stream canonical transforms in bounded 4096-doc chunks
    ///   into an off-snapshot `SchemaRebuildSession` (zero full-body RAM staging, zero
    ///   empty/half-built index visibility to concurrent readers) and cut over atomically
    ///   under `engine.lockSnapshots()` (`ZS-357`).
    fn exchangeSchemaLocked(
        self: *ShardWorker,
        out_alloc: A,
        index: u64,
        hlc_ts: hlc.Timestamp,
        def: *const schema_def.Definition,
        out_reverse_deltas: ?*std.ArrayList(OutgoingReverseDelta),
    ) !void {
        self.indexer.defer_csr_prewarm = false;
        self.bulk.defer_atomic.store(false, .release);
        self.bulk.last_ns.store(0, .release);
        if (self.bulk.docs.items.len != 0 or self.bulk.rev_edges.items.len != 0) {
            try self.flushBulkLocked();
        }
        if (std.mem.eql(u8, &self.schema.fingerprint, &def.next.fingerprint)) {
            if (hlc_ts > self.currentClosedTs()) self.engine.advanceClosedTs(hlc_ts);
            self.syncMetricAtomicsLocked();
            self.closed_cond.broadcast(self.io);
            return;
        }
        if (!std.mem.eql(u8, &self.schema.fingerprint, &def.old.fingerprint)) return error.SchemaChanged;

        // Advance `effective_ts >= old_closed_ts + 1` so any pre-`BRSHDSCH` historical read
        // or `next_page` cursor strictly receives `.stale` (`StaleSnapshot`) (`[H-1]`)!
        const effective_ts = @max(hlc_ts, self.currentClosedTs() + 1);

        // Fast Path: O(1) lightweight schema rebind (zero BodyStore I/O, zero Core rebuild).
        if (def.evolutionMode() == .lightweight) {
            const next_s = try def.next.retain();
            var swapped = false;
            errdefer if (!swapped) next_s.release();

            try self.indexer.exchangeSchemaLightweight(&self.engine, next_s, effective_ts);

            const old_s = self.schema;
            self.schema = next_s;
            self.publishSchemaFingerprint(next_s.fingerprint);
            self.has_refs_atomic.store(next_s.relations.len != 0, .release);
            self.has_external_or_graph_text_atomic.store(next_s.hasExternalOrGraphText(), .release);
            swapped = true;
            old_s.release();

            if (effective_ts > self.engine.state.last_hlc) self.engine.state.last_hlc = effective_ts;
            self.last_clean_checkpoint = null;
            _ = self.lightweight_schema_exchanges.fetchAdd(1, .monotonic);
            self.syncMetricAtomicsLocked();
            self.closed_cond.broadcast(self.io);
            return;
        }

        // Full Rebuild Path:
        // Pass 1 (O(1) RAM streaming pre-validation) when rules could fail on existing data,
        // ensuring invalid `missing == .fail` / narrowed relations / invalid values abort
        // BEFORE writing any bytes to `BodyStore`.
        if (def.needsEntityValidation()) {
            var val_arena = std.heap.ArenaAllocator.init(self.allocator);
            defer val_arena.deinit();
            const va = val_arena.allocator();
            var vit = self.engine.state.entities.iterator();
            while (vit.next()) |kv| {
                const ent = kv.value_ptr.*;
                if (!ent.alive) continue;
                const raw = try self.engine.bodies.read(self.allocator, ent.body_ref);
                defer self.allocator.free(raw);
                if (raw.len < shard_codec.canonical_body_magic.len) continue;
                const decoded = try shard_codec.decodeCanonicalEntityInto(va, raw);
                const xf = try def.transformCanonicalEntity(va, decoded.fields, decoded.references);
                _ = try def.next.validateCanonicalRows(va, .{ .kind = def.next.kind, .key = kv.key_ptr.* }, xf.fields);
                _ = val_arena.reset(.retain_capacity);
            }
        }

        // Pass 2: Single-pass bounded-chunk streaming transform + `BodyStore.append` (only
        // when canonical body bytes changed) + off-snapshot `SchemaRebuildSession` indexing.
        // Never stages full bodies in RAM and never exposes a half-built Generation to readers!
        var session = try self.indexer.beginSchemaRebuild(def.next, effective_ts, true);
        defer session.deinit();

        const BodyUpdate = struct { key: []const u8, body_ref: BodyRef };
        var body_updates: std.ArrayList(BodyUpdate) = .empty;
        defer body_updates.deinit(self.allocator);

        var staged_deltas: std.ArrayList(OutgoingReverseDelta) = .empty;
        defer {
            for (staged_deltas.items) |*d| d.deinit(out_alloc);
            staged_deltas.deinit(out_alloc);
        }

        var chunk_arena = std.heap.ArenaAllocator.init(self.allocator);
        defer chunk_arena.deinit();
        const ca = chunk_arena.allocator();

        var docs: std.ArrayList(IndexedDoc) = .empty;
        defer docs.deinit(self.allocator);

        var eit = self.engine.state.entities.iterator();
        while (eit.next()) |kv| {
            const ent = kv.value_ptr.*;
            if (!ent.alive) continue;
            const raw = try self.engine.bodies.read(self.allocator, ent.body_ref);
            defer self.allocator.free(raw);
            if (raw.len < shard_codec.canonical_body_magic.len) continue;
            const decoded = try shard_codec.decodeCanonicalEntityInto(ca, raw);

            const xf = try def.transformCanonicalEntity(ca, decoded.fields, decoded.references);
            const core_doc = try def.next.documentFromRows(ca, .{ .kind = def.next.kind, .key = kv.key_ptr.* }, xf.fields);
            const new_body = try shard_codec.encodeCanonicalEntity(ca, xf.fields, xf.references);

            var final_ref = ent.body_ref;
            if (!std.mem.eql(u8, raw, new_body)) {
                final_ref = try self.engine.bodies.append(new_body);
                try body_updates.append(self.allocator, .{ .key = kv.key_ptr.*, .body_ref = final_ref });
            }

            // Emit cross-shard `BRSHDREV` deltas whenever outgoing relations were dropped or renamed!
            if (out_reverse_deltas != null and !refRowsEqual(decoded.references, xf.references)) {
                try self.emitCrossShardReverseDeltas(
                    out_alloc,
                    kv.key_ptr.*,
                    ent.incarnation,
                    ent.revision,
                    hlc_ts,
                    index,
                    true,
                    true,
                    decoded.references,
                    xf.references,
                    &staged_deltas,
                );
            }

            var ref_edges: std.ArrayList(ReferenceEdge) = .empty;
            for (xf.references) |rr| {
                for (rr.targets) |tgt| {
                    try ref_edges.append(ca, .{
                        .field = rr.name,
                        .target_kind = tgt.kind,
                        .target_key = tgt.key,
                    });
                }
            }

            try docs.append(self.allocator, .{
                .key = kv.key_ptr.*,
                .op = .put,
                .incarnation = ent.incarnation,
                .revision = ent.revision,
                .fields = core_doc.fields,
                .prior_fields = null,
                .references = ref_edges.items,
                .body_ref = final_ref,
                .expires_at_ms = ent.expires_at_ms,
                .input_bytes = @max(new_body.len + kv.key_ptr.*.len, 64),
            });

            if (docs.items.len >= 4096) {
                try session.indexChunk(&self.engine, effective_ts, docs.items);
                docs.clearRetainingCapacity();
                _ = chunk_arena.reset(.retain_capacity);
            }
        }
        if (docs.items.len != 0) {
            try session.indexChunk(&self.engine, effective_ts, docs.items);
            docs.clearRetainingCapacity();
        }
        session.finishPrewarm(false);

        // Pass 3: Pre-retain `next_s` and pre-reserve `out_reverse_deltas`, then perform
        // an atomic infallible cutover from complete `v1` -> complete `v2`!
        const next_s = try def.next.retain();
        var swapped = false;
        errdefer if (!swapped) next_s.release();
        if (out_reverse_deltas) |rev_out| {
            try rev_out.ensureUnusedCapacity(out_alloc, staged_deltas.items.len);
        }

        // NOTE (`[C1-R2]`): NEVER write on-disk `schema-<idx>.bin` here before `shard.ckpt`
        // advances! `saveCheckpointDisk()` pairs `schema-<applied_index>.bin` atomically
        // right before `shard.ckpt` rename so uncheckpointed crashes replay `BRSHDSCH` cleanly.
        try self.indexer.commitSchemaRebuild(&self.engine, &session, effective_ts);

        for (body_updates.items) |u| {
            if (self.engine.state.entities.getPtr(u.key)) |ent| {
                ent.body_ref = u.body_ref;
            }
        }
        const old_s = self.schema;
        self.schema = next_s;
        self.publishSchemaFingerprint(next_s.fingerprint);
        self.has_refs_atomic.store(next_s.relations.len != 0, .release);
        self.has_external_or_graph_text_atomic.store(next_s.hasExternalOrGraphText(), .release);
        swapped = true;
        old_s.release();

        if (effective_ts > self.engine.state.last_hlc) self.engine.state.last_hlc = effective_ts;
        self.last_clean_checkpoint = null;
        _ = self.full_schema_exchanges.fetchAdd(1, .monotonic);

        if (out_reverse_deltas) |rev_out| {
            rev_out.appendSliceAssumeCapacity(staged_deltas.items);
            staged_deltas.clearRetainingCapacity(); // ownership transferred to caller
        }
        self.syncMetricAtomicsLocked();
        self.closed_cond.broadcast(self.io);
    }

    pub fn rebuildIndexFromBodyStoreLocked(self: *ShardWorker, force: bool) !void {
        return self.rebuildIndexFromBodyStoreWithReverseImpl(force, null, false);
    }

    fn rebuildIndexFromBodyStoreWithReverseImpl(
        self: *ShardWorker,
        force: bool,
        incoming_reverse: ?[]const IncomingReverseEdge,
        already_reset: bool,
    ) !void {
        self.last_clean_checkpoint = null;
        const hlc_ts = @max(self.engine.state.last_hlc, self.engine.closed_ts);

        // When `incoming_reverse != null` (authoritative `BRSHDW02` install), always
        // discard stale bulk buffers and wipe any prior Generation reverse edges cleanly.
        if (incoming_reverse != null) {
            self.clearBulkBuffer();
            if (!already_reset) try self.indexer.resetEmpty(&self.engine, false);
        } else if (self.engine.state.entities.count() == 0) {
            const keys_empty = self.indexer.current.entities().keys.isEmpty() catch false;
            if (!already_reset and force and (self.indexer.current.statistics().documents != 0 or !keys_empty)) {
                self.clearBulkBuffer();
                try self.indexer.resetEmpty(&self.engine, true);
            }
            if (self.engine.state.last_hlc > self.engine.closed_ts) {
                self.engine.advanceClosedTs(self.engine.state.last_hlc);
            }
            self.syncMetricAtomicsLocked();
            self.closed_cond.broadcast(self.io);
            return;
        } else {
            const keys_empty = self.indexer.current.entities().keys.isEmpty() catch true;
            if (!force and self.indexer.current.statistics().documents == self.engine.state.live_count and !keys_empty) {
                return;
            }
            if (!already_reset and force and (self.indexer.current.statistics().documents != 0 or !keys_empty)) {
                self.clearBulkBuffer();
                try self.indexer.resetEmpty(&self.engine, true);
            }
        }

        // Pre-validate and filter cross-shard incoming reverse edges before indexing.
        var filtered: std.ArrayList(IncomingReverseEdge) = .empty;
        defer filtered.deinit(self.allocator);
        if (incoming_reverse) |edges| {
            for (edges) |edge| {
                if (!edge.present or !edge.source_alive) continue;
                const tdig = try ids.entityDigest(.{ .kind = self.schema.kind, .key = edge.target_key });
                const thash = std.mem.readInt(u64, tdig[0..8], .big);
                if (thash < self.range_first or thash > self.range_last) return error.EntityOutsideShardRange;
                if (std.mem.eql(u8, edge.source_kind, self.schema.kind)) {
                    const sdig = try ids.entityDigest(.{ .kind = edge.source_kind, .key = edge.source_key });
                    const shash = std.mem.readInt(u64, sdig[0..8], .big);
                    if (shash >= self.range_first and shash <= self.range_last) continue;
                }
                try filtered.append(self.allocator, edge);
            }
        }

        // Defer `DenseReverse` CSR prewarm across multi-chunk rebuild batches so CSR is built ONCE at the end.
        const saved_defer_csr = self.indexer.defer_csr_prewarm;
        self.indexer.defer_csr_prewarm = true;
        defer self.indexer.defer_csr_prewarm = saved_defer_csr;

        if (self.engine.state.entities.count() > 0) {
            var arena = std.heap.ArenaAllocator.init(self.allocator);
            defer arena.deinit();
            const aa = arena.allocator();

            var docs: std.ArrayList(IndexedDoc) = .empty;
            defer docs.deinit(self.allocator);

            var eit = self.engine.state.entities.iterator();
            while (eit.next()) |kv| {
                const ent = kv.value_ptr.*;
                if (!ent.alive) continue;
                const raw = try self.engine.bodies.read(self.allocator, ent.body_ref);
                defer self.allocator.free(raw);
                if (raw.len < shard_codec.canonical_body_magic.len) continue;
                var decoded = try shard_codec.decodeCanonicalEntity(self.allocator, raw);
                defer decoded.deinit();

                const owned_key = try aa.dupe(u8, kv.key_ptr.*);
                const rows = try cloneFieldRows(aa, decoded.fields);
                const core_doc = try self.schema.documentFromRows(aa, .{ .kind = self.schema.kind, .key = owned_key }, rows);

                var ref_edges: std.ArrayList(ReferenceEdge) = .empty;
                for (decoded.references) |rr| {
                    for (rr.targets) |tgt| {
                        try ref_edges.append(aa, .{
                            .field = try aa.dupe(u8, rr.name),
                            .target_kind = try aa.dupe(u8, tgt.kind),
                            .target_key = try aa.dupe(u8, tgt.key),
                        });
                    }
                }

                try docs.append(self.allocator, .{
                    .key = owned_key,
                    .op = .put,
                    .incarnation = ent.incarnation,
                    .revision = ent.revision,
                    .fields = core_doc.fields,
                    .prior_fields = null,
                    .references = ref_edges.items,
                    .body_ref = ent.body_ref,
                    .expires_at_ms = ent.expires_at_ms,
                    .input_bytes = @max(raw.len + owned_key.len, 64),
                });

                if (docs.items.len >= 4096) {
                    _ = try self.indexer.indexBatch(&self.engine, hlc_ts, docs.items, &.{});
                    docs.clearRetainingCapacity();
                    _ = arena.reset(.retain_capacity);
                }
            }
            if (docs.items.len != 0) {
                if (filtered.items.len == 0) self.indexer.defer_csr_prewarm = saved_defer_csr;
                _ = try self.indexer.indexBatch(&self.engine, hlc_ts, docs.items, &.{});
            }
        }

        // Apply cross-shard incoming reverse edges (including dangling-target edges
        // even when `live_count == 0`), building DenseReverse CSR once on completion.
        self.indexer.defer_csr_prewarm = saved_defer_csr;
        if (filtered.items.len != 0) {
            _ = try self.indexer.indexBatch(&self.engine, hlc_ts, &.{}, filtered.items);
        } else if (!saved_defer_csr and self.indexer.current.needsCsrPrewarm()) {
            self.indexer.current.prewarmCsrWithHint(null);
        }

        if (self.engine.state.last_hlc > self.engine.closed_ts) {
            self.engine.advanceClosedTs(self.engine.state.last_hlc);
        }
        self.syncMetricAtomicsLocked();
        self.closed_cond.broadcast(self.io);
    }

    /// Attempt to prepare a `PATCH` as a Wimble COW `ValueImage` column-only update
    /// (`ZS-470`). Returns `null` when any edited field requires full document re-indexing
    /// (e.g. indexed text/string, vector, analyzed JSON) or when the target entity is not
    /// yet present in `self.indexer.current.native()`.
    /// On success, appends created `*PreparedRow` handles to `owned_rows` for caller cleanup
    /// after `indexBatchWithPrepared` (which retains them inside the derived `ValueImage`).
    fn tryPrepareColumnOnlyPatch(
        self: *ShardWorker,
        sa: A,
        key: []const u8,
        patch: shard_codec.DecodedPatch,
        merged_fields: []const effect.FieldRow,
        owned_rows: *std.ArrayList(*PreparedRow),
    ) !?[]const native_image.FieldUpdate {
        const ek = ids.EntityKey{ .kind = self.schema.kind, .key = key };
        if ((try self.indexer.current.native().locate(sa, ek)) == null) return null;

        const core_schema = self.schema.native.borrow();
        for (patch.fields) |fe| {
            const fname: []const u8 = switch (fe) {
                .set => |r| r.name,
                .clear => |n| n,
                .inc => |inc| inc.name,
            };
            const fid = core_schema.fieldByName(fname) orelse return null;
            if (fid >= self.schema.user_fields) return null;
            if (!core_schema.field(fid).canUpdateColumn()) return null;
        }
        if (patch.fields.len == 0) return &.{};

        var detached_scope = core_execution.Scope{ .cancelled = null, .max_work = std.math.maxInt(usize), .local_only = true };
        detached_scope.enterWithParent(null);
        defer detached_scope.leave();

        const updates = try sa.alloc(native_image.FieldUpdate, patch.fields.len);
        const start_owned = owned_rows.items.len;
        errdefer {
            for (owned_rows.items[start_owned..]) |pr| pr.release();
            owned_rows.shrinkRetainingCapacity(start_owned);
        }

        for (patch.fields, 0..) |fe, i| {
            const fname: []const u8 = switch (fe) {
                .set => |r| r.name,
                .clear => |n| n,
                .inc => |inc| inc.name,
            };
            const fid = core_schema.fieldByName(fname).?;
            const def = core_schema.field(fid);

            const typed_slice: []const model_doc.Field = if (fe == .clear)
                &.{}
            else blk_row: {
                var found_row: ?effect.FieldRow = null;
                for (merged_fields) |mr| {
                    if (std.mem.eql(u8, mr.name, fname)) {
                        found_row = mr;
                        break;
                    }
                }
                const row = found_row orelse break :blk_row &.{};
                const typed = try sa.alloc(model_doc.Field, row.values.len);
                for (row.values, typed) |raw_v, *dst| {
                    dst.* = .{
                        .field = fid,
                        .value = try model_doc.Value.fromStored(sa, def, raw_v),
                    };
                }
                break :blk_row typed;
            };

            const pr = try PreparedRow.prepare(self.indexer.env.allocator, self.schema.native, fid, typed_slice);
            errdefer pr.release();
            try owned_rows.append(self.allocator, pr);
            updates[i] = .{ .field = fid, .row = pr };
        }
        return updates;
    }

    /// Apply one committed `Shard-Raft` entry (`BRSHD001` entity batch OR `BRSHDREV`
    /// incoming cross-shard reverse edge batch). Appends item outcomes and any
    /// emitted cross-shard `OutgoingReverseDelta`s (caller frees deltas).
    pub fn applyCommitted(
        self: *ShardWorker,
        out_alloc: A,
        index: u64,
        term: u64,
        hlc_ts: hlc.Timestamp,
        payload: []const u8,
        out_outcomes: *std.ArrayList(ItemOutcome),
        out_reverse_deltas: ?*std.ArrayList(OutgoingReverseDelta),
    ) !void {
        self.lock.lockUncancelable(self.io);
        defer self.lock.unlock(self.io);

        if (index <= self.engine.state.applied_index) return;

        const now_batch = std.Io.Clock.awake.now(self.io).nanoseconds;
        self.last_write_ns.store(@intCast(@min(now_batch, @as(i96, std.math.maxInt(i64)))), .release);
        self.reapExpiredBackupPinLocked(now_batch);
        const backup_bypass_bulk = (now_batch < self.backup.phase1_until_ns);

        // Branch F: Durable replicated topology write-freeze barrier (`BRSHDFRZ`).
        // Raft log index order (`index > applied_index`) is the linearizable total order,
        // so every committed barrier supersedes earlier state regardless of wall-clock skew.
        if (shard_codec.isFreezeBarrierPayload(payload)) {
            const decoded = try shard_codec.decodeFreezeBarrier(payload);
            if (decoded.shard_id != self.shard_id) return error.WrongShardCommand;
            self.engine.state.topology_frozen = decoded.frozen;
            self.engine.state.freeze_epoch = decoded.fence_epoch;
            // On synchronous boot / direct unit calls (`pending_freeze_barriers == 0`), mirror
            // the durable freeze state here. On the async `ClusterNode` path, `drainCommittedLocked`
            // already updated both atomics in exact Raft commit order, so skip storing backward!
            if (self.pending_freeze_barriers.load(.acquire) == 0) {
                self.topology_fenced.store(decoded.frozen, .release);
                self.durable_frozen_committed.store(decoded.frozen, .release);
            }
            self.indexer.defer_csr_prewarm = false;
            self.bulk.defer_atomic.store(false, .release);
            self.bulk.last_ns.store(0, .release);
            if (self.bulk.docs.items.len != 0 or self.bulk.rev_edges.items.len != 0) {
                try self.flushBulkLocked();
            }
            self.engine.state.applied_index = index;
            self.engine.state.applied_term = term;
            self.engine.state.last_hlc = @max(self.engine.state.last_hlc, hlc_ts);
            self.engine.advanceClosedTs(hlc_ts);
            try out_outcomes.append(out_alloc, .{
                .key = "",
                .request_id = "",
                .tag = .applied,
                .replayed = false,
                .incarnation = @splat(0),
                .revision = @splat(0),
                .hlc_ts = hlc_ts,
                .shard_index = index,
                .body_ref = .{},
            });
            self.entries_since_checkpoint += 1;
            self.syncMetricAtomicsLocked();
            self.closed_cond.broadcast(self.io);
            return;
        }

        // Branch B: Replicated 0-mutation HLC backup cut barrier (`BRSHDBAR`).
        // Advances `applied_index` and `closed_ts` atomically in Raft log order so no
        // partitioned/deposed minority leader can ever satisfy `waitBackupCutReady`.
        if (shard_codec.isBackupBarrierPayload(payload)) {
            const b_sid = try shard_codec.decodeBackupBarrier(payload);
            if (b_sid != self.shard_id) return error.WrongShardCommand;
            self.indexer.defer_csr_prewarm = false;
            self.bulk.defer_atomic.store(false, .release);
            self.bulk.last_ns.store(0, .release);
            if (self.bulk.docs.items.len != 0 or self.bulk.rev_edges.items.len != 0) {
                try self.flushBulkLocked();
            }
            self.engine.state.applied_index = index;
            self.engine.state.applied_term = term;
            self.engine.state.last_hlc = @max(self.engine.state.last_hlc, hlc_ts);
            self.engine.advanceClosedTs(hlc_ts);
            try out_outcomes.append(out_alloc, .{
                .key = "",
                .request_id = "",
                .tag = .applied,
                .replayed = false,
                .incarnation = @splat(0),
                .revision = @splat(0),
                .hlc_ts = hlc_ts,
                .shard_index = index,
                .body_ref = .{},
            });
            self.entries_since_checkpoint += 1;
            self.syncMetricAtomicsLocked();
            self.closed_cond.broadcast(self.io);
            return;
        }

        // Branch P: Replicated dropped-source-kind incoming reverse purge (`BRSHDPRG`).
        // Durably retires all live incoming reverse edges whose `source_kind` was dropped
        // across leader, RF=3 followers, checkpoints, and restarts (`ZS-371`).
        if (shard_codec.isPurgeReversePayload(payload)) {
            const decoded = try shard_codec.decodePurgeReverseSourceKind(payload);
            if (decoded.shard_id != self.shard_id) return error.WrongShardCommand;
            if (self.engine.state.topology_frozen) {
                _ = self.frozen_rejections.fetchAdd(1, .release);
                try out_outcomes.append(out_alloc, .{
                    .key = "",
                    .request_id = "",
                    .tag = .rejected_frozen,
                    .replayed = false,
                    .incarnation = @splat(0),
                    .revision = @splat(0),
                    .hlc_ts = hlc_ts,
                    .shard_index = index,
                    .body_ref = .{},
                });
                self.engine.state.applied_index = index;
                self.engine.state.applied_term = term;
                self.engine.state.last_hlc = @max(self.engine.state.last_hlc, hlc_ts);
                self.engine.advanceClosedTs(hlc_ts);
                self.entries_since_checkpoint += 1;
                self.syncMetricAtomicsLocked();
                self.closed_cond.broadcast(self.io);
                return;
            }
            self.indexer.defer_csr_prewarm = false;
            self.bulk.defer_atomic.store(false, .release);
            self.bulk.last_ns.store(0, .release);
            if (self.bulk.docs.items.len != 0 or self.bulk.rev_edges.items.len != 0) {
                try self.flushBulkLocked();
            }
            var live_rev = try self.indexer.exportLiveReverseEdges(self.allocator, &self.engine);
            defer live_rev.deinit();
            var tombs: std.ArrayList(IncomingReverseEdge) = .empty;
            defer tombs.deinit(self.allocator);
            const is_watermark_purge = (decoded.before_hlc != 0 or decoded.before_index != 0);
            const has_range_filter = (decoded.source_range_first != 0 or decoded.source_range_last != std.math.maxInt(u64));
            var max_tomb_hlc: hlc.Timestamp = hlc_ts;
            for (live_rev.edges) |e| {
                if (!std.mem.eql(u8, e.source_kind, decoded.source_kind)) continue;
                if (has_range_filter) {
                    const src_digest = ids.entityDigest(.{ .kind = e.source_kind, .key = e.source_key }) catch continue;
                    const sh = std.mem.readInt(u64, src_digest[0..8], .big);
                    if (sh < decoded.source_range_first or sh > decoded.source_range_last) continue;
                }
                if (is_watermark_purge) {
                    const older = (e.source_hlc < decoded.before_hlc) or
                        (e.source_hlc == decoded.before_hlc and e.source_index < decoded.before_index);
                    if (!older) continue;
                }
                const tomb_hlc = if (is_watermark_purge) decoded.before_hlc else @max(hlc_ts, e.source_hlc +| 1);
                const tomb_idx = if (is_watermark_purge) decoded.before_index else (if (tomb_hlc > e.source_hlc) 0 else e.source_index +| 1);
                if (!is_watermark_purge and tomb_hlc > max_tomb_hlc) max_tomb_hlc = tomb_hlc;
                try tombs.append(self.allocator, .{
                    .field = e.field,
                    .target_key = e.target_key,
                    .source_kind = e.source_kind,
                    .source_key = e.source_key,
                    .source_incarnation = @splat(0),
                    .source_revision = @splat(0),
                    .source_hlc = tomb_hlc,
                    .source_index = tomb_idx,
                    .source_alive = false,
                    .present = false,
                });
            }
            if (is_watermark_purge) {
                try self.engine.state.recordReversePurgeFloor(
                    decoded.source_kind,
                    decoded.source_range_first,
                    decoded.source_range_last,
                    decoded.before_hlc,
                    decoded.before_index,
                );
            } else {
                // Full collection drop: clear any prior watermark purge floors for
                // `source_kind` so a future recreated collection starts fresh (`ZS-358`).
                self.engine.state.clearReversePurgeFloorsForKind(decoded.source_kind);
            }
            const batch_hlc = if (is_watermark_purge) hlc_ts else max_tomb_hlc;
            self.engine.state.applied_index = index;
            self.engine.state.applied_term = term;
            self.engine.state.last_hlc = @max(self.engine.state.last_hlc, batch_hlc);
            if (tombs.items.len != 0) {
                _ = try self.indexer.indexBatch(&self.engine, batch_hlc, &.{}, tombs.items);
            } else {
                self.engine.advanceClosedTs(batch_hlc);
            }
            try out_outcomes.append(out_alloc, .{
                .key = "",
                .request_id = "",
                .tag = .applied,
                .replayed = false,
                .incarnation = @splat(0),
                .revision = @splat(0),
                .hlc_ts = hlc_ts,
                .shard_index = index,
                .body_ref = .{},
            });
            self.entries_since_checkpoint += 1;
            self.syncMetricAtomicsLocked();
            self.closed_cond.broadcast(self.io);
            return;
        }

        // Branch S: Replicated schema evolution barrier (`BRSHDSCH`).
        if (shard_codec.isSchemaChangePayload(payload)) {
            const decoded = try shard_codec.decodeSchemaChange(payload);
            if (decoded.shard_id != self.shard_id) return error.WrongShardCommand;
            if (self.engine.state.topology_frozen) {
                _ = self.frozen_rejections.fetchAdd(1, .release);
                try out_outcomes.append(out_alloc, .{
                    .key = "",
                    .request_id = "",
                    .tag = .rejected_frozen,
                    .replayed = false,
                    .incarnation = @splat(0),
                    .revision = @splat(0),
                    .hlc_ts = hlc_ts,
                    .shard_index = index,
                    .body_ref = .{},
                });
                self.engine.state.applied_index = index;
                self.engine.state.applied_term = term;
                self.engine.state.last_hlc = @max(self.engine.state.last_hlc, hlc_ts);
                self.engine.advanceClosedTs(hlc_ts);
                self.entries_since_checkpoint += 1;
                self.syncMetricAtomicsLocked();
                self.closed_cond.broadcast(self.io);
                return;
            }
            var def = try schema_def.Definition.decode(self.env, decoded.def_bytes, self.providers);
            defer def.deinit();
            try self.exchangeSchemaLocked(out_alloc, index, hlc_ts, &def, out_reverse_deltas);
            self.engine.state.applied_index = index;
            self.engine.state.applied_term = term;
            self.engine.state.last_hlc = @max(self.engine.state.last_hlc, hlc_ts);
            self.engine.lockSnapshots();
            if (self.engine.snapshots.items.len != 0) {
                self.engine.snapshots.items[self.engine.snapshots.items.len - 1].shard_index = index;
            }
            self.engine.unlockSnapshots();
            self.entries_since_checkpoint += 1;
            self.syncMetricAtomicsLocked();
            self.closed_cond.broadcast(self.io);
            return;
        }

        // Branch A: Incoming cross-shard reverse edges (`BRSHDREV`).
        if (shard_codec.isReversePayload(payload)) {
            const decoded = try shard_codec.decodeReverseBatch(self.allocator, payload);
            defer self.allocator.free(decoded.edges);
            if (decoded.shard_id != self.shard_id) return error.WrongShardCommand;
            if (self.engine.state.topology_frozen) {
                _ = self.frozen_rejections.fetchAdd(@max(decoded.edges.len, 1), .release);
                try out_outcomes.append(out_alloc, .{
                    .key = "",
                    .request_id = "",
                    .tag = .rejected_frozen,
                    .replayed = false,
                    .incarnation = @splat(0),
                    .revision = @splat(0),
                    .hlc_ts = hlc_ts,
                    .shard_index = index,
                    .body_ref = .{},
                });
                self.engine.state.applied_index = index;
                self.engine.state.applied_term = term;
                self.engine.state.last_hlc = @max(self.engine.state.last_hlc, hlc_ts);
                self.engine.advanceClosedTs(hlc_ts);
                self.entries_since_checkpoint += 1;
                self.syncMetricAtomicsLocked();
                self.closed_cond.broadcast(self.io);
                return;
            }
            self.engine.state.applied_index = index;
            self.engine.state.applied_term = term;
            self.engine.state.last_hlc = @max(self.engine.state.last_hlc, hlc_ts);
            if (decoded.is_bulk_ingest and decoded.edges.len != 0 and !backup_bypass_bulk) {
                self.indexer.defer_csr_prewarm = true;
                self.bulk.defer_atomic.store(true, .release);
                const ba = self.bulk.arena.allocator();
                for (decoded.edges) |e| {
                    try self.bulk.rev_edges.append(self.data_allocator, .{
                        .field = try ba.dupe(u8, e.field),
                        .target_key = try ba.dupe(u8, e.target_key),
                        .source_kind = try ba.dupe(u8, e.source_kind),
                        .source_key = try ba.dupe(u8, e.source_key),
                        .source_incarnation = e.source_incarnation,
                        .source_revision = e.source_revision,
                        .source_hlc = e.source_hlc,
                        .source_index = e.source_index,
                        .source_alive = e.source_alive,
                        .present = e.present,
                    });
                }
                if (self.bulk.first_ts == 0) self.bulk.first_ts = hlc_ts;
                self.bulk.last_ts = @max(self.bulk.last_ts, hlc_ts);
                self.bulk.last_ns.store(@intCast(@min(@max(now_batch, 1), std.math.maxInt(i64))), .release);
                if (self.bulk.rev_edges.items.len >= 262_144) {
                    try self.flushBulkLocked();
                }
            } else {
                // Non-bulk `BRSHDREV` or 0-edge `seal_ingest` fence: flush any pending
                // bulk docs/edges and restore synchronous CSR prewarm in Raft log order.
                self.indexer.defer_csr_prewarm = false;
                self.bulk.defer_atomic.store(false, .release);
                self.bulk.last_ns.store(0, .release);
                if (self.bulk.docs.items.len != 0 or self.bulk.rev_edges.items.len != 0) try self.flushBulkLocked();
                if (decoded.edges.len != 0) {
                    _ = try self.indexer.indexBatch(&self.engine, hlc_ts, &.{}, decoded.edges);
                } else {
                    if (self.indexer.current.needsCsrPrewarm()) {
                        self.indexer.current.prewarmCsrWithHint(null);
                    }
                    self.engine.advanceClosedTs(hlc_ts);
                }
            }
            self.entries_since_checkpoint += 1;
            self.syncMetricAtomicsLocked();
            self.closed_cond.broadcast(self.io);
            return;
        }

        // Branch B: Entity mutation batch (`BRSHD001`).
        // Apply each item sequentially against `ShardState` + `BodyStore` so:
        //  1) Idempotent replays NEVER re-merge `PATCH`, NEVER re-index Core, and NEVER re-emit reverse deltas.
        //  2) Intra-batch same-key sequences (`[PUT k, PATCH k]`, `[PATCH k, PATCH k]`,
        //     `[PUT k (CAS rejected), PATCH k]`, `[PUT k, DELETE k]`) observe the exact
        //     live `BodyStore` state produced by accepted earlier items in the batch!
        const parsed = try shard_state.decodeBatch(self.allocator, payload);
        defer self.allocator.free(parsed.items);
        if (parsed.shard_id != self.shard_id) return error.WrongShardCommand;

        // Durable freeze guard: any mutation batch that slipped into the Raft log
        // after `BRSHDFRZ(frozen=true)` is deterministically rejected without
        // touching `ShardState`, `BodyStore`, or `ShardIndexer`.
        if (self.engine.state.topology_frozen) {
            _ = self.frozen_rejections.fetchAdd(parsed.items.len, .release);
            for (parsed.items) |it| {
                try out_outcomes.append(out_alloc, .{
                    .key = it.key,
                    .request_id = it.request_id,
                    .tag = .rejected_frozen,
                    .replayed = false,
                    .incarnation = @splat(0),
                    .revision = @splat(0),
                    .hlc_ts = hlc_ts,
                    .shard_index = index,
                    .body_ref = .{},
                });
            }
            self.engine.state.applied_index = index;
            self.engine.state.applied_term = term;
            self.engine.state.last_hlc = @max(self.engine.state.last_hlc, hlc_ts);
            self.engine.advanceClosedTs(hlc_ts);
            self.entries_since_checkpoint += 1;
            self.syncMetricAtomicsLocked();
            self.closed_cond.broadcast(self.io);
            return;
        }

        var is_ingest_batch = parsed.items.len != 0;
        for (parsed.items) |it| {
            if (!it.is_bulk_ingest) {
                is_ingest_batch = false;
                break;
            }
        }
        const bypass_entity_bulk = backup_bypass_bulk or !is_ingest_batch or self.schema.hasExternalOrGraphText();

        if (bypass_entity_bulk) {
            // Keep CSR prewarm deferred during bulk ingest even on external-tokenizer
            // schemas so multi-page Korean bulk loads don't rebuild CSR every page.
            self.indexer.defer_csr_prewarm = is_ingest_batch;
            self.bulk.defer_atomic.store(false, .release);
            self.bulk.last_ns.store(0, .release);
            if (self.bulk.docs.items.len != 0 or self.bulk.rev_edges.items.len != 0) {
                try self.flushBulkLocked();
            }
        }

        var scratch = std.heap.ArenaAllocator.init(self.allocator);
        defer scratch.deinit();
        const sa = scratch.allocator();

        var tmp_outcomes: std.ArrayList(ItemOutcome) = .empty;
        defer tmp_outcomes.deinit(self.data_allocator);
        var docs_to_index: std.ArrayList(IndexedDoc) = .empty;
        defer {
            for (docs_to_index.items) |*d| {
                if (d.prepared_output) |*po| po.deinit();
            }
            docs_to_index.deinit(self.allocator);
        }
        var prepared_slices: std.ArrayList(shard_indexer.ShardIndexer.LaneSliceResult) = .empty;
        defer {
            for (prepared_slices.items) |*sr| sr.output.deinit();
            prepared_slices.deinit(self.allocator);
        }
        var owned_col_rows: std.ArrayList(*PreparedRow) = .empty;
        defer {
            for (owned_col_rows.items) |pr| pr.release();
            owned_col_rows.deinit(self.allocator);
        }

        // Optimistic single-segment batch prepare for multi-item interactive/external-tokenizer
        // batches with unique keys: runs `Lane.executeDocuments` ONCE across the whole page
        // BEFORE mutating `ShardState`/`BodyStore`, and falls back to per-item isolation only
        // if a deterministic document error (`UnsupportedIndexTokenGraph`, etc.) occurs (`ZS-468`).
        var used_optimistic_slices = false;
        if (bypass_entity_bulk and parsed.items.len > 1) {
            blk_opt: {
            var seen_keys: std.StringHashMapUnmanaged(void) = .empty;
            var seen_rids: std.StringHashMapUnmanaged(void) = .empty;
            for (parsed.items) |it| {
                if ((try seen_keys.getOrPut(sa, it.key)).found_existing) break :blk_opt;
                if (it.request_id.len != 0) {
                    if ((try seen_rids.getOrPut(sa, it.request_id)).found_existing) break :blk_opt;
                }
            }

            const OptItemKind = enum { replay, rejected_schema, rejected_precond, rejected_invalid, live, delete };
            const OptPrepared = struct {
                kind: OptItemKind,
                item: shard_state.MutationItem,
                input_bytes: usize = 0,
                prior_decoded: ?shard_codec.DecodedEntity = null,
                prior_alive: bool = false,
                prior_incarnation: [16]u8 = @splat(0),
                owned_key: []const u8 = "",
                new_slices: ?shard_codec.DecodedCanonicalSlices = null,
                new_core_fields: []const model_doc.Field = &.{},
                column_updates: ?[]const native_image.FieldUpdate = null,
            };

            const opt_items = try sa.alloc(OptPrepared, parsed.items.len);
            var opt_built: usize = 0;
            defer for (opt_items[0..opt_built]) |*oi| {
                if (oi.prior_decoded) |*pd| pd.deinit();
            };

            var opt_inputs: std.ArrayList(@import("../native/lane.zig").DocumentInput) = .empty;
            const commit_ms_opt = hlc.physicalMs(hlc_ts);

            for (parsed.items, 0..) |orig_item, idx| {
                opt_items[idx] = .{ .kind = .replay, .item = orig_item };
                opt_built = idx + 1;

                if (orig_item.request_id.len != 0 and self.engine.state.idempotency.contains(orig_item.request_id)) {
                    opt_items[idx].kind = .replay;
                    continue;
                }
                if (orig_item.schema_fingerprint) |fp| {
                    if (!std.mem.eql(u8, &fp, &self.schema.fingerprint)) {
                        opt_items[idx].kind = .rejected_schema;
                        continue;
                    }
                }

                var item = orig_item;
                const input_bytes = item.body.len + item.key.len;
                const prior_ent = self.engine.state.entities.get(item.key);
                const prior_alive = if (prior_ent) |em|
                    (em.alive and (em.expires_at_ms == 0 or em.expires_at_ms > commit_ms_opt))
                else
                    false;
                const prior_inc: [16]u8 = if (prior_ent) |em| em.incarnation else @splat(0);

                if (item.op == .patch and !prior_alive) {
                    item.existence = .present;
                    item.body = &.{};
                }
                if (shard_state.ShardState.checkPreconditionsForEntity(prior_ent, item, commit_ms_opt) != null) {
                    opt_items[idx].item = item;
                    opt_items[idx].kind = .rejected_precond;
                    continue;
                }

                var prior_dec: ?shard_codec.DecodedEntity = null;
                if (try self.engine.readBody(self.allocator, item.key)) |prior_raw| {
                    defer self.allocator.free(prior_raw);
                    prior_dec = try shard_codec.decodeCanonicalEntity(self.allocator, prior_raw);
                }
                opt_items[idx].prior_decoded = prior_dec;
                opt_items[idx].prior_alive = prior_alive;
                opt_items[idx].prior_incarnation = prior_inc;
                opt_items[idx].input_bytes = input_bytes;

                var decoded_patch: ?shard_codec.DecodedPatch = null;
                defer if (decoded_patch) |*dp| dp.deinit();
                if (item.op == .patch) {
                    if (prior_alive and opt_items[idx].prior_decoded != null) {
                        var patch = try shard_codec.decodePatchBody(self.allocator, item.body);
                        errdefer patch.deinit();
                        const merged = shard_codec.mergePatchToCanonical(sa, opt_items[idx].prior_decoded.?.fields, opt_items[idx].prior_decoded.?.references, patch) catch |err| {
                            if (shard_indexer.isDeterministicDocError(err)) {
                                patch.deinit();
                                opt_items[idx].item = item;
                                opt_items[idx].kind = .rejected_invalid;
                                continue;
                            }
                            return err;
                        };
                        decoded_patch = patch;
                        item.body = merged;
                    } else {
                        item.existence = .present;
                        item.body = &.{};
                        opt_items[idx].item = item;
                        opt_items[idx].kind = .rejected_precond;
                        continue;
                    }
                }

                opt_items[idx].item = item;
                if (item.op == .delete) {
                    opt_items[idx].owned_key = try sa.dupe(u8, item.key);
                    opt_items[idx].kind = .delete;
                    continue;
                }

                const owned_key = try sa.dupe(u8, item.key);
                const new_slices: ?shard_codec.DecodedCanonicalSlices = if (item.body.len >= shard_codec.canonical_body_magic.len)
                    try shard_codec.decodeCanonicalEntityInto(sa, item.body)
                else
                    null;

                const col_updates: ?[]const native_image.FieldUpdate = if (decoded_patch) |dp| blk_cu: {
                    const mfields = if (new_slices) |ns| ns.fields else &.{};
                    break :blk_cu try self.tryPrepareColumnOnlyPatch(sa, owned_key, dp, mfields, &owned_col_rows);
                } else null;

                opt_items[idx].owned_key = owned_key;
                opt_items[idx].new_slices = new_slices;
                opt_items[idx].column_updates = col_updates;
                opt_items[idx].kind = .live;
                if (col_updates == null) {
                    const new_core_fields: []const model_doc.Field = if (new_slices) |ns| blk_cf: {
                        const d = try self.schema.documentFromRows(sa, .{ .kind = self.schema.kind, .key = owned_key }, ns.fields);
                        break :blk_cf d.fields;
                    } else &.{};
                    opt_items[idx].new_core_fields = new_core_fields;
                    try opt_inputs.append(sa, try self.indexer.makeDocumentInput(sa, owned_key, new_core_fields, input_bytes, hlc_ts));
                }
            }

            if (opt_inputs.items.len != 0) {
                self.indexer.prepareDocumentSlice(self.allocator, opt_inputs.items, &prepared_slices) catch |err| {
                    if (shard_indexer.isDeterministicDocError(err)) {
                        for (prepared_slices.items) |*sr| sr.output.deinit();
                        prepared_slices.clearRetainingCapacity();
                        break :blk_opt;
                    }
                    return err;
                };
            }

            // All live items in the batch passed deterministic analysis/inversion:
            // commit to `ShardState`, reverse deltas, and `docs_to_index` in exact order.
            for (opt_items, 0..) |*oi, item_ord| {
                switch (oi.kind) {
                    .replay, .rejected_precond => {
                        _ = try self.engine.state.applySingleItem(index, item_ord, hlc_ts, oi.item, &self.engine.bodies, &tmp_outcomes);
                    },
                    .rejected_schema => {
                        try tmp_outcomes.append(self.data_allocator, .{
                            .key = oi.item.key,
                            .request_id = oi.item.request_id,
                            .tag = .rejected_schema,
                            .replayed = false,
                            .incarnation = @splat(0),
                            .revision = @splat(0),
                            .hlc_ts = hlc_ts,
                            .shard_index = index,
                            .body_ref = .{},
                        });
                    },
                    .rejected_invalid => {
                        _ = try self.engine.state.rejectInvalidInput(index, hlc_ts, oi.item, &tmp_outcomes);
                    },
                    .live, .delete => {
                        const outcome = try self.engine.state.applySingleItem(index, item_ord, hlc_ts, oi.item, &self.engine.bodies, &tmp_outcomes);
                        if (outcome.tag != .applied or outcome.replayed) continue;

                        const prior_refs: []const effect.ReferenceRow = if (oi.prior_decoded) |*pd| pd.references else &.{};
                        const new_refs: []const effect.ReferenceRow = if (oi.new_slices) |ns| ns.references else &.{};
                        const same_live_incarnation = oi.prior_alive and oi.item.op != .delete and std.mem.eql(u8, &oi.prior_incarnation, &outcome.incarnation);
                        if (out_reverse_deltas) |rev_out| {
                            if (!same_live_incarnation or !refRowsEqual(prior_refs, new_refs)) {
                                try self.emitCrossShardReverseDeltas(
                                    out_alloc,
                                    oi.item.key,
                                    outcome.incarnation,
                                    outcome.revision,
                                    hlc_ts,
                                    index,
                                    oi.item.op != .delete,
                                    same_live_incarnation,
                                    prior_refs,
                                    new_refs,
                                    rev_out,
                                );
                            }
                        }

                        const prior_core_fields: ?[]const model_doc.Field = if (oi.column_updates == null)
                            (if (oi.prior_decoded) |*pd| blk_pf: {
                                const rows = try cloneFieldRows(sa, pd.fields);
                                const d = try self.schema.documentFromRows(sa, .{ .kind = self.schema.kind, .key = oi.owned_key }, rows);
                                break :blk_pf d.fields;
                            } else null)
                        else
                            null;

                        var ref_edges: std.ArrayList(ReferenceEdge) = .empty;
                        for (new_refs) |rr| {
                            for (rr.targets) |tgt| {
                                try ref_edges.append(sa, .{
                                    .field = rr.name,
                                    .target_kind = tgt.kind,
                                    .target_key = tgt.key,
                                });
                            }
                        }

                        if (oi.column_updates != null) _ = self.column_only_patches.fetchAdd(1, .monotonic);
                        try docs_to_index.append(self.allocator, .{
                            .key = oi.owned_key,
                            .op = oi.item.op,
                            .incarnation = outcome.incarnation,
                            .revision = outcome.revision,
                            .fields = oi.new_core_fields,
                            .prior_fields = prior_core_fields,
                            .references = ref_edges.items,
                            .body_ref = outcome.body_ref,
                            .expires_at_ms = outcome.expires_at_ms,
                            .input_bytes = oi.input_bytes,
                            .column_updates = oi.column_updates,
                        });
                    },
                }
            }
            used_optimistic_slices = true;
            }
        }

        if (!used_optimistic_slices) {
            var seq_seen_keys: std.StringHashMapUnmanaged(void) = .empty;
            for (parsed.items, 0..) |orig_item, item_ord| {
            // Fast-path idempotency replay check BEFORE touching BodyStore or merging PATCH!
            if (orig_item.request_id.len != 0 and self.engine.state.idempotency.contains(orig_item.request_id)) {
                _ = try self.engine.state.applySingleItem(index, item_ord, hlc_ts, orig_item, &self.engine.bodies, &tmp_outcomes);
                continue;
            }
            // Schema-epoch barrier (`[C-2]`): if a concurrent `BRSHDSCH` already advanced
            // `self.schema` before this prepared `BRSHD001` entry applied, deterministically
            // reject the stale-schema item BEFORE touching `ShardState` or `BodyStore` so
            // `ShardApplyJob` is NEVER fenced and WAL replay after restart is 100% clean!
            if (orig_item.schema_fingerprint) |fp| {
                if (!std.mem.eql(u8, &fp, &self.schema.fingerprint)) {
                    try tmp_outcomes.append(self.data_allocator, .{
                        .key = orig_item.key,
                        .request_id = orig_item.request_id,
                        .tag = .rejected_schema,
                        .replayed = false,
                        .incarnation = @splat(0),
                        .revision = @splat(0),
                        .hlc_ts = hlc_ts,
                        .shard_index = index,
                        .body_ref = .{},
                    });
                    continue;
                }
            }

            var item = orig_item;
            const input_bytes = item.body.len + item.key.len;
            var prior_decoded: ?shard_codec.DecodedEntity = null;
            defer if (prior_decoded) |*pd| pd.deinit();
            var merged_body: ?[]u8 = null;
            defer if (merged_body) |mb| self.allocator.free(mb);

            const commit_ms_prior = hlc.physicalMs(hlc_ts);
            const prior_ent = self.engine.state.entities.get(item.key);
            const prior_alive = if (prior_ent) |em|
                (em.alive and (em.expires_at_ms == 0 or em.expires_at_ms > commit_ms_prior))
            else
                false;
            const prior_incarnation: [16]u8 = if (prior_ent) |em| em.incarnation else @splat(0);

            if (item.op == .patch and !prior_alive) {
                // Missing or logically expired target on PATCH -> ShardState rejects with `.rejected_existence`.
                item.existence = .present;
                item.body = &.{};
            }
            // Fast precondition reject BEFORE reading prior body, merging PATCH, or invoking text analysis.
            if (shard_state.ShardState.checkPreconditionsForEntity(prior_ent, item, commit_ms_prior) != null) {
                _ = try self.engine.state.applySingleItem(index, item_ord, hlc_ts, item, &self.engine.bodies, &tmp_outcomes);
                continue;
            }

            if (try self.engine.readBody(self.allocator, item.key)) |prior_raw| {
                defer self.allocator.free(prior_raw);
                prior_decoded = try shard_codec.decodeCanonicalEntity(self.allocator, prior_raw);
            }
            var decoded_patch: ?shard_codec.DecodedPatch = null;
            defer if (decoded_patch) |*dp| dp.deinit();
            if (item.op == .patch) {
                if (prior_alive and prior_decoded != null) {
                    var patch = try shard_codec.decodePatchBody(self.allocator, item.body);
                    errdefer patch.deinit();
                    const merged = shard_codec.mergePatchToCanonical(self.allocator, prior_decoded.?.fields, prior_decoded.?.references, patch) catch |err| {
                        if (shard_indexer.isDeterministicDocError(err)) {
                            patch.deinit();
                            _ = try self.engine.state.rejectInvalidInput(index, hlc_ts, item, &tmp_outcomes);
                            continue;
                        }
                        return err;
                    };
                    decoded_patch = patch;
                    merged_body = merged;
                    item.body = merged;
                } else {
                    item.existence = .present;
                    item.body = &.{};
                    _ = try self.engine.state.applySingleItem(index, item_ord, hlc_ts, item, &self.engine.bodies, &tmp_outcomes);
                    continue;
                }
            }

            // Single-pass decode directly into `target_alloc` (`bulk_arena` or `sa`).
            // For interactive/external-tokenizer writes (`bypass_entity_bulk`), either route
            // column-only PATCHes (`canUpdateColumn()` fields / relations / TTL) through Wimble's
            // COW `ValueImage` (`ZS-470`, zero text re-tokenization / vector rebuild / new segment),
            // or run `Lane` analysis + inversion BEFORE mutating `ShardState`/`BodyStore` (`ZS-468`).
            const target_alloc = if (!bypass_entity_bulk) self.bulk.arena.allocator() else sa;
            const owned_key = try target_alloc.dupe(u8, item.key);
            const new_slices: ?shard_codec.DecodedCanonicalSlices = if (item.op != .delete and item.body.len >= shard_codec.canonical_body_magic.len)
                try shard_codec.decodeCanonicalEntityInto(target_alloc, item.body)
            else
                null;

            const prior_same_batch = if (parsed.items.len > 1) seq_seen_keys.contains(item.key) else false;
            const col_updates: ?[]const native_image.FieldUpdate = if (bypass_entity_bulk and !prior_same_batch)
                (if (decoded_patch) |dp| blk_cu: {
                    const mfields = if (new_slices) |ns| ns.fields else &.{};
                    break :blk_cu try self.tryPrepareColumnOnlyPatch(sa, owned_key, dp, mfields, &owned_col_rows);
                } else null)
            else
                null;

            const new_core_fields: []const model_doc.Field = if (col_updates == null)
                (if (new_slices) |ns| blk: {
                    const d = try self.schema.documentFromRows(target_alloc, .{ .kind = self.schema.kind, .key = owned_key }, ns.fields);
                    break :blk d.fields;
                } else &.{})
            else
                &.{};

            var pre_out: ?@import("../native/lane.zig").Output = null;
            defer if (pre_out) |*po| po.deinit();
            if (bypass_entity_bulk and item.op != .delete and col_updates == null) {
                pre_out = self.indexer.prepareSingleDocument(sa, owned_key, new_core_fields, input_bytes, hlc_ts) catch |err| {
                    if (shard_indexer.isDeterministicDocError(err)) {
                        _ = try self.engine.state.rejectInvalidInput(index, hlc_ts, item, &tmp_outcomes);
                        continue;
                    }
                    return err;
                };
            }

            const outcome = try self.engine.state.applySingleItem(index, item_ord, hlc_ts, item, &self.engine.bodies, &tmp_outcomes);
            if (outcome.tag != .applied or outcome.replayed) continue;
            if (parsed.items.len > 1) try seq_seen_keys.put(sa, owned_key, {});

            // Emit cross-shard reverse deltas (diff `prior_refs` vs `new_refs`) ONLY when
            // requested (i.e. on the source shard's current leader or crash recovery) and
            // skip pure value updates whose liveness, incarnation, and reference set are unchanged.
            const prior_refs: []const effect.ReferenceRow = if (prior_decoded) |*pd| pd.references else &.{};
            const new_refs: []const effect.ReferenceRow = if (new_slices) |ns| ns.references else &.{};
            const same_live_incarnation = prior_alive and item.op != .delete and std.mem.eql(u8, &prior_incarnation, &outcome.incarnation);
            if (out_reverse_deltas) |rev_out| {
                if (!same_live_incarnation or !refRowsEqual(prior_refs, new_refs)) {
                    try self.emitCrossShardReverseDeltas(
                        out_alloc,
                        item.key,
                        outcome.incarnation,
                        outcome.revision,
                        hlc_ts,
                        index,
                        item.op != .delete,
                        same_live_incarnation,
                        prior_refs,
                        new_refs,
                        rev_out,
                    );
                }
            }

            const prior_core_fields: ?[]const model_doc.Field = if (col_updates == null)
                (if (prior_decoded) |*pd| blk: {
                    const rows = try cloneFieldRows(target_alloc, pd.fields);
                    const d = try self.schema.documentFromRows(target_alloc, .{ .kind = self.schema.kind, .key = owned_key }, rows);
                    break :blk d.fields;
                } else null)
            else
                null;

            var ref_edges: std.ArrayList(ReferenceEdge) = .empty;
            for (new_refs) |rr| {
                for (rr.targets) |tgt| {
                    try ref_edges.append(target_alloc, .{
                        .field = rr.name,
                        .target_kind = tgt.kind,
                        .target_key = tgt.key,
                    });
                }
            }

            if (col_updates != null) _ = self.column_only_patches.fetchAdd(1, .monotonic);
            const idx_doc = IndexedDoc{
                .key = owned_key,
                .op = item.op,
                .incarnation = outcome.incarnation,
                .revision = outcome.revision,
                .fields = new_core_fields,
                .prior_fields = prior_core_fields,
                .references = ref_edges.items,
                .body_ref = outcome.body_ref,
                .expires_at_ms = outcome.expires_at_ms,
                .input_bytes = input_bytes,
                .prepared_output = pre_out,
                .column_updates = col_updates,
            };

            if (!bypass_entity_bulk) {
                self.indexer.defer_csr_prewarm = true;
                self.bulk.defer_atomic.store(true, .release);
                try self.bulk.docs.append(self.data_allocator, .{
                    .doc = idx_doc,
                    .hlc_ts = hlc_ts,
                });
                pre_out = null;
                self.bulk.bytes += @max(input_bytes, 64);
                if (self.bulk.first_ts == 0) self.bulk.first_ts = hlc_ts;
                self.bulk.last_ts = @max(self.bulk.last_ts, hlc_ts);
                self.bulk.last_ns.store(@intCast(@min(@max(now_batch, 1), std.math.maxInt(i64))), .release);
            } else {
                try docs_to_index.append(self.allocator, idx_doc);
                pre_out = null;
            }
            }
        }

        self.engine.state.finishBatch(index, term, hlc_ts);
        try out_outcomes.appendSlice(out_alloc, tmp_outcomes.items);

        if (!bypass_entity_bulk) {
            if (self.bulk.bytes >= self.bulk.flush_bytes.load(.monotonic)) {
                try self.flushBulkLocked();
            } else if (self.bulk.docs.items.len == 0 and self.bulk.rev_edges.items.len == 0) {
                self.engine.advanceClosedTs(hlc_ts);
            }
        } else if (docs_to_index.items.len != 0) {
            _ = try self.indexer.indexBatchWithPrepared(
                &self.engine,
                hlc_ts,
                docs_to_index.items,
                &.{},
                if (used_optimistic_slices and prepared_slices.items.len != 0) prepared_slices.items else null,
            );
        } else {
            self.engine.advanceClosedTs(hlc_ts);
        }

        self.entries_since_checkpoint += 1;
        self.syncMetricAtomicsLocked();
        self.closed_cond.broadcast(self.io);
    }

    /// Flush any buffered bulk docs/reverse edges into `engine.snapshots` cleanly under `self.lock`.
    pub fn flushPendingBulk(self: *ShardWorker) !void {
        self.lock.lockUncancelable(self.io);
        defer self.lock.unlock(self.io);
        try self.flushBulkLocked();
    }

    pub fn flushBulkLocked(self: *ShardWorker) !void {
        if (self.bulk.docs.items.len == 0 and self.bulk.rev_edges.items.len == 0) return;
        const docs = try self.allocator.alloc(IndexedDoc, self.bulk.docs.items.len);
        defer self.allocator.free(docs);
        for (self.bulk.docs.items, docs) |b, *dst| dst.* = b.doc;
        const ts = @max(self.bulk.last_ts, self.engine.closed_ts);
        const first_ts = if (self.bulk.first_ts != 0) @min(self.bulk.first_ts, ts) else ts;
        _ = try self.indexer.indexBatchRange(&self.engine, first_ts, ts, docs, self.bulk.rev_edges.items);
        self.clearBulkBuffer();
        self.syncMetricAtomicsLocked();
        self.closed_cond.broadcast(self.io);
        _ = @import("../../runtime/heap_tune.zig").trimProcessHeap(std.Io.Clock.awake.now(self.io).nanoseconds);
    }

    fn clearBulkBuffer(self: *ShardWorker) void {
        self.bulk.docs.clearRetainingCapacity();
        self.bulk.rev_edges.clearRetainingCapacity();
        // Bound retained arena capacity to 4 MiB so 3+ shards never pin hundreds of MiB
        // inside `data_env` and starve checkpoint serialization (`BRSHARD2`)!
        _ = self.bulk.arena.reset(.{ .retain_with_limit = 4 * 1024 * 1024 });
        self.bulk.bytes = 0;
        self.bulk.first_ts = 0;
        if (!self.indexer.defer_csr_prewarm) {
            self.bulk.last_ns.store(0, .release);
        }
    }

    /// Disk-only phase of per-shard durable checkpoint (runs OUTSIDE `raft_lock`!):
    /// Runs heavy `BRIMAGE6` + `BRCSR002` disk IO **OUTSIDE `self.lock`** on a retained
    /// immutable `*Generation` so online `acquireGenerationAt` reads NEVER stall behind
    /// background checkpoints (`AGENTS.md §5`)! If a concurrent write advances `current`
    /// while disk IO is in flight, cleanly retries once under `self.lock` so `BRIMAGE6`
    /// and `shard.ckpt` ALWAYS commit at the EXACT same `applied_index`!
    fn isFollowerReverseSafe(self: *ShardWorker, applied_index: u64) bool {
        // Check buffered `follower_rev_log` FIRST (before `!has_refs_atomic` and
        // `is_leader_atomic`) so `BRSHDSCH` dropping all refs or a concurrent
        // leader takeover can NEVER bypass buffered follower deltas (`[H-1]`)!
        if (self.minFollowerRevIndex()) |min_idx| {
            if (min_idx <= applied_index) return false;
        }
        if (!self.has_refs_atomic.load(.acquire)) return true;
        if (self.is_leader_atomic.load(.acquire)) return true;
        return applied_index <= self.peer_reverse_acked_index.load(.acquire);
    }

    pub fn saveCheckpointDisk(self: *ShardWorker) !ShardEngine.CheckpointReceipt {
        return self.saveCheckpointDiskWithFence(null);
    }

    pub fn saveCheckpointDiskWithFence(self: *ShardWorker, fence: ?CheckpointFence) !ShardEngine.CheckpointReceipt {
        // Refuse to save a checkpoint or advance WAL compaction past a fenced shard!
        if (self.applyFailure()) |ferr| return ferr;
        self.ckpt_lock.lockUncancelable(self.io);
        defer self.ckpt_lock.unlock(self.io);
        return self.saveCheckpointDiskWithFenceLocked(fence);
    }

    /// Caller MUST hold `self.ckpt_lock` (and MUST NOT hold `self.lock` or `self.apply.lock`).
    pub fn saveCheckpointDiskWithFenceLocked(self: *ShardWorker, fence: ?CheckpointFence) !ShardEngine.CheckpointReceipt {
        return self.saveCheckpointDiskImplLocked(fence, false);
    }

    /// Persist a freshly installed recovery snapshot (`BRIMAGE6` + `shard.ckpt`) while
    /// keeping `lock_apply_failed` latched until `RaftHost.adoptRecoveredSnapshot` commits.
    /// Caller MUST hold `self.ckpt_lock` (and MUST NOT hold `self.lock` or `self.apply.lock`).
    pub fn saveCheckpointDiskForRecoveryLocked(self: *ShardWorker) !ShardEngine.CheckpointReceipt {
        return self.saveCheckpointDiskImplLocked(null, true);
    }

    fn saveCheckpointDiskImplLocked(self: *ShardWorker, fence: ?CheckpointFence, allow_fenced_recovery: bool) !ShardEngine.CheckpointReceipt {
        const io_buf = try self.allocator.alloc(u8, 256 * 1024);
        defer self.allocator.free(io_buf);

        // Phase A (brief `self.lock`): flush bulk buffer, wait briefly OUTSIDE lock if
        // healthy local reverse deltas for `<= snap_applied` are still in flight, then
        // snapshot immutable `*Generation`.
        var snap_applied: u64 = 0;
        var fence_attempts: usize = 0;
        self.lock.lockUncancelable(self.io);
        while (true) {
            if (!allow_fenced_recovery) {
                if (self.lock_apply_failed) |ferr| {
                    self.lock.unlock(self.io);
                    return ferr;
                }
            }
            if (self.bulk.docs.items.len != 0 or self.bulk.rev_edges.items.len != 0) {
                self.flushBulkLocked() catch |err| {
                    self.lock.unlock(self.io);
                    return err;
                };
            }
            snap_applied = self.engine.state.applied_index;
            if (fence) |f| {
                if (!self.isFollowerReverseSafe(snap_applied)) {
                    self.lock.unlock(self.io);
                    return error.ReverseDrainPending;
                }
                if (!f.is_safe(f.context, self.shard_id, snap_applied)) {
                    if (f.wait_safe) |wf| {
                        if (fence_attempts < 3) {
                            fence_attempts += 1;
                            self.lock.unlock(self.io);
                            if (!wf(f.context, self.shard_id, snap_applied, 200 * std.time.ns_per_ms)) {
                                return error.ReverseDrainPending;
                            }
                            self.lock.lockUncancelable(self.io);
                            continue;
                        }
                    }
                    self.lock.unlock(self.io);
                    return error.ReverseDrainPending;
                }
            }
            break;
        }
        const now_ckpt_a = std.Io.Clock.awake.now(self.io).nanoseconds;
        self.reapExpiredBackupPinLocked(now_ckpt_a);
        if (self.last_clean_checkpoint) |cached| {
            if (self.entries_since_checkpoint == 0 and
                !self.indexer.defer_csr_prewarm and !self.last_clean_checkpoint_was_bulk and
                self.engine.state.applied_index == cached.applied_index and
                self.engine.state.applied_term == cached.applied_term and
                self.engine.closed_ts <= self.last_clean_checkpoint_closed_ts and
                self.engine.snapshots.items.len <= 1 and
                !self.engine.hasUnreferencedOrFragmentedBodyParts() and
                !self.indexer.current.needsCsrPrewarm() and
                !self.indexer.current.native().needsCompactionForSchema(self.schema, self.isDenseVectorIdleUnify()))
            {
                self.lock.unlock(self.io);
                return cached;
            }
        }
        // Prune any retired historical snapshot slots with 0 external readers FIRST
        // so `live_generations` drops to 1 before `canGarbageCollectBodyParts()`,
        // UNLESS Phase-1 HLC backup eviction freeze is active!
        self.pruneRetiredSnapshotsLocked(now_ckpt_a);
        // Two-phase body fragmentation compaction: stage relocated copies into the
        // active `.brb` part without touching `state.entities`, rebind `Anchor.bodyRef`
        // in `self.indexer.current`, and ONLY then infallibly commit `state.entities`!
        if (!self.indexer.defer_csr_prewarm and self.engine.canGarbageCollectBodyParts()) {
            if (self.engine.stageFragmentedBodyCompaction(self.allocator)) |relocs_val| {
                var relocs = relocs_val;
                defer relocs.deinit(self.allocator);
                if (relocs.items.len != 0) {
                    if (self.indexer.rebindRelocatedBodyRefs(&self.engine, relocs.items)) |_| {
                        self.engine.commitRelocatedBodyRefs(relocs.items);
                    } else |err| {
                        // `state.entities` and `indexer.current` remain 100% consistent on old parts!
                        std.log.warn("ShardWorker shard={d} pre-checkpoint Anchor rebind skipped: {s}", .{ self.shard_id, @errorName(err) });
                    }
                }
            } else |err| {
                std.log.warn("ShardWorker shard={d} pre-checkpoint body compaction skipped: {s}", .{ self.shard_id, @errorName(err) });
            }
        }
        const snap_body_refs_digest = self.engine.state.bodyRefsDigest();
        var snap_gen_opt: ?*@import("../read/generation.zig").Generation = self.indexer.current.retain() catch |err| {
            self.lock.unlock(self.io);
            return err;
        };
        defer if (snap_gen_opt) |sg| sg.release();
        const snap_gen = snap_gen_opt.?;
        const snap_schema = self.schema.retain() catch |err| {
            self.lock.unlock(self.io);
            return err;
        };
        defer snap_schema.release();
        const is_bulk = self.indexer.defer_csr_prewarm;
        const covered = @max(self.engine.closed_ts, snap_gen.binding().cut);
        self.lock.unlock(self.io);

        // Phase B (OUTSIDE `self.lock` — zero online read blocking!):
        // Bounded multi-wave LSM tier compaction convergence (`ZS-264`), `BRIMAGE6` save,
        // mmap reopen, and `BRCSR002`. Each wave merges <= 8 parts so peak heap/temp disk
        // stay strictly bounded while converging high-part shards down to `<= 12` parts!
        var save_target_opt: ?*@import("../read/generation.zig").Generation = try snap_gen.retain();
        defer if (save_target_opt) |st| st.release();
        const allow_unify = self.isDenseVectorIdleUnify();
        if (!is_bulk and save_target_opt.?.native().needsCompactionForSchema(snap_schema, allow_unify)) {
            const max_waves: usize = 32;
            var wave: usize = 0;
            while (wave < max_waves) : (wave += 1) {
                // Stop immediately if a concurrent write or bulk-ingest wave already
                // superseded `snap_gen` (Phase C would discard `save_target` anyway).
                if (self.applied_index_atomic.load(.acquire) != snap_applied or self.bulk.defer_atomic.load(.acquire)) break;
                if (!save_target_opt.?.native().needsCompactionForSchema(snap_schema, allow_unify)) break;
                const before_live = save_target_opt.?.native().livePartCount();
                const compacted = self.compactGenerationOutsideLock(save_target_opt.?, io_buf, allow_unify) catch |err| {
                    std.log.warn("ShardWorker shard={d} tier compact wave={d} stopped: {s}", .{ self.shard_id, wave, @errorName(err) });
                    break;
                };
                const after_live = compacted.native().livePartCount();
                save_target_opt.?.release();
                save_target_opt = compacted;
                if (after_live >= before_live and !compacted.native().hasFragmentedParts()) break;
            }
        }
        save_target_opt.?.adoptCsrFrom(snap_gen);

        try restart.save(
            self.env,
            .{ .store = self.restart_store, .scope = self.shard_id, .identity = self.restart_identity, .body_refs_digest = snap_body_refs_digest },
            self.dir,
            self.indexer.account,
            save_target_opt.?,
            covered,
            snap_applied,
            io_buf,
            null,
        );
        // Pin unchanged Store-backed maps/parts for O(1) reuse, then release
        // `save_target_opt` immediately BEFORE `openHlcWithReuse` so newly
        // flushed/compacted temp parts are freed before opening replacements.
        var reuse_handles: ?restart.ReuseHandles = restart.ReuseHandles.capture(self.allocator, self.io, self.restart_store, save_target_opt.?) catch null;
        defer if (reuse_handles) |*rh| rh.deinit();
        if (save_target_opt) |st| {
            st.release();
            save_target_opt = null;
        }

        var reopened_img: ?*@import("../read/generation.zig").Generation = null;
        defer if (reopened_img) |img| img.release();
        var csr_persisted = true;
        if (try restart.openHlcWithReuse(
            self.env,
            .{ .store = self.restart_store, .scope = self.shard_id, .identity = self.restart_identity },
            self.dir,
            self.indexer.account,
            snap_schema,
            if (reuse_handles) |*rh| rh else null,
        )) |restored| {
            if (reuse_handles) |*rh| {
                rh.deinit();
                reuse_handles = null;
            }
            reopened_img = restored.image;
            if (!is_bulk and restored.image.needsCsrPrewarm()) {
                restored.image.prewarmCsrWithHint(null);
                if (restored.image.currentCsr() != null) {
                    restart.save(
                        self.env,
                        .{ .store = self.restart_store, .scope = self.shard_id, .identity = self.restart_identity, .body_refs_digest = snap_body_refs_digest },
                        self.dir,
                        self.indexer.account,
                        restored.image,
                        covered,
                        snap_applied,
                        io_buf,
                        null,
                    ) catch |err| {
                        csr_persisted = false;
                        std.log.warn("ShardWorker shard={d} BRCSR002 persist skipped: {s}", .{ self.shard_id, @errorName(err) });
                    };
                }
            }
        }

        // Phase C (brief `self.lock`): verify no concurrent write or bulk-defer
        // transition raced with Phase B. If unchanged, adopt zero-copy mmap image + save `shard.ckpt`!
        self.lock.lockUncancelable(self.io);
        defer self.lock.unlock(self.io);
        self.reapExpiredBackupPinLocked(std.Io.Clock.awake.now(self.io).nanoseconds);
        if (!allow_fenced_recovery) {
            if (self.lock_apply_failed) |ferr| return ferr;
        }
        if (self.indexer.current == snap_gen and self.schema == snap_schema and self.engine.state.applied_index == snap_applied and self.indexer.defer_csr_prewarm == is_bulk) {
            if (fence) |f| {
                if (!self.isFollowerReverseSafe(snap_applied) or !f.is_safe(f.context, self.shard_id, snap_applied)) return error.ReverseDrainPending;
            }
            // Release local checkpoint references BEFORE `adoptRestored` / `saveCheckpointDiskOpts`
            // so `live_generations` and `hasExternalReaders` reflect ONLY real external readers!
            if (save_target_opt) |st| {
                st.release();
                save_target_opt = null;
            }
            if (snap_gen_opt) |sg| {
                sg.release();
                snap_gen_opt = null;
            }
            if (reopened_img) |img| {
                try self.indexer.adoptRestored(&self.engine, img, covered);
                img.release();
                reopened_img = null;
                self.pruneRetiredSnapshotsLocked(std.Io.Clock.awake.now(self.io).nanoseconds);
            }
            self.indexer.releaseUnits();
            // Persist `schema-<applied_index>.bin` BEFORE `shard.ckpt` rename (`[C1-R2]`)!
            try shard_codec.writeShardSchemaForIndexWithCipher(self.allocator, self.raw_io, self.dir, self.engine.state.applied_index, self.schema, self.cipher_handle);
            const did_gc = self.engine.canGarbageCollectBodyParts();
            const receipt = try self.engine.saveCheckpointDiskOpts(.{
                .compact_bodies = false,
                .delete_unreferenced = true,
            });
            self.entries_since_checkpoint = 0;
            self.last_clean_checkpoint = if (did_gc and csr_persisted and !self.engine.hasUnreferencedOrFragmentedBodyParts()) receipt else null;
            self.last_clean_checkpoint_closed_ts = covered;
            self.last_clean_checkpoint_was_bulk = is_bulk;
            self.syncMetricAtomicsLocked();
            return receipt;
        }

        // Concurrent write or bulk-defer change raced during Phase B: resync
        // `BRIMAGE6` + `BRCSR002` + `shard.ckpt` at exact current `applied_index`!
        var cur_applied: u64 = 0;
        var retry_fence_attempts: usize = 0;
        while (true) {
            if (!allow_fenced_recovery) {
                if (self.lock_apply_failed) |ferr| return ferr;
            }
            if (self.bulk.docs.items.len != 0 or self.bulk.rev_edges.items.len != 0) try self.flushBulkLocked();
            cur_applied = self.engine.state.applied_index;
            if (fence) |f| {
                if (!self.isFollowerReverseSafe(cur_applied)) return error.ReverseDrainPending;
                if (!f.is_safe(f.context, self.shard_id, cur_applied)) {
                    if (f.wait_safe) |wf| {
                        if (retry_fence_attempts < 3) {
                            retry_fence_attempts += 1;
                            self.lock.unlock(self.io);
                            const ok = wf(f.context, self.shard_id, cur_applied, 200 * std.time.ns_per_ms);
                            self.lock.lockUncancelable(self.io);
                            if (!ok) return error.ReverseDrainPending;
                            continue;
                        }
                    }
                    return error.ReverseDrainPending;
                }
            }
            break;
        }
        const cur_covered = @max(self.engine.closed_ts, self.indexer.current.binding().cut);
        const cur_body_refs_digest = self.engine.state.bodyRefsDigest();
        try restart.save(
            self.env,
            .{ .store = self.restart_store, .scope = self.shard_id, .identity = self.restart_identity, .body_refs_digest = cur_body_refs_digest },
            self.dir,
            self.indexer.account,
            self.indexer.current,
            cur_covered,
            cur_applied,
            io_buf,
            null,
        );
        var retry_opened = false;
        var retry_csr_persisted = true;
        var retry_reuse: ?restart.ReuseHandles = restart.ReuseHandles.capture(self.allocator, self.io, self.restart_store, self.indexer.current) catch null;
        defer if (retry_reuse) |*rh| rh.deinit();
        if (save_target_opt) |st| {
            st.release();
            save_target_opt = null;
        }
        if (snap_gen_opt) |sg| {
            sg.release();
            snap_gen_opt = null;
        }
        if (reopened_img) |img| {
            img.release();
            reopened_img = null;
        }
        if (try restart.openHlcWithReuse(
            self.env,
            .{ .store = self.restart_store, .scope = self.shard_id, .identity = self.restart_identity },
            self.dir,
            self.indexer.account,
            self.schema,
            if (retry_reuse) |*rh| rh else null,
        )) |restored2| {
            if (retry_reuse) |*rh| {
                rh.deinit();
                retry_reuse = null;
            }
            var r2_opt: ?*@import("../read/generation.zig").Generation = restored2.image;
            defer if (r2_opt) |r2| r2.release();
            retry_opened = true;
            if (!self.indexer.defer_csr_prewarm and restored2.image.needsCsrPrewarm()) {
                restored2.image.prewarmCsrWithHint(null);
                if (restored2.image.currentCsr() != null) {
                    restart.save(
                        self.env,
                        .{ .store = self.restart_store, .scope = self.shard_id, .identity = self.restart_identity, .body_refs_digest = cur_body_refs_digest },
                        self.dir,
                        self.indexer.account,
                        restored2.image,
                        cur_covered,
                        cur_applied,
                        io_buf,
                        null,
                    ) catch |err| {
                        retry_csr_persisted = false;
                        std.log.warn("ShardWorker shard={d} BRCSR002 retry persist skipped: {s}", .{ self.shard_id, @errorName(err) });
                    };
                }
            }
            try self.indexer.adoptRestored(&self.engine, restored2.image, cur_covered);
            r2_opt = null;
            restored2.image.release();
            self.pruneRetiredSnapshotsLocked(std.Io.Clock.awake.now(self.io).nanoseconds);
        }
        self.indexer.releaseUnits();
        // Persist `schema-<applied_index>.bin` BEFORE `shard.ckpt` rename (`[C1-R2]`)!
        try shard_codec.writeShardSchemaForIndexWithCipher(self.allocator, self.raw_io, self.dir, self.engine.state.applied_index, self.schema, self.cipher_handle);
        const retry_did_gc = self.engine.canGarbageCollectBodyParts();
        const receipt = try self.engine.saveCheckpointDiskOpts(.{
            .compact_bodies = false,
            .delete_unreferenced = true,
        });
        self.entries_since_checkpoint = 0;
        self.last_clean_checkpoint = if (retry_opened and retry_csr_persisted and retry_did_gc and !self.engine.hasUnreferencedOrFragmentedBodyParts()) receipt else null;
        self.last_clean_checkpoint_closed_ts = cur_covered;
        self.last_clean_checkpoint_was_bulk = self.indexer.defer_csr_prewarm;
        self.syncMetricAtomicsLocked();
        return receipt;
    }

    /// Sustained write-idle threshold (10 s) before unifying 2+ HNSW-bearing parts
    /// into a single graph (`ZS-471`). Long enough that multi-wave bulk migrations
    /// never trigger mid-ingest O(N^2) rebuilds, short enough for post-ingest queries.
    const dense_vector_idle_unify_ns: i64 = 10_000 * std.time.ns_per_ms;

    fn isDenseVectorIdleUnify(self: *const ShardWorker) bool {
        if (self.hnsw_parts_atomic.load(.acquire) < 2) return false;
        const last_ns = self.last_write_ns.load(.acquire);
        if (last_ns <= 0) return true;
        const now_ns: i64 = @intCast(@min(std.Io.Clock.awake.now(self.io).nanoseconds, @as(i96, std.math.maxInt(i64))));
        return (now_ns -| last_ns) >= dense_vector_idle_unify_ns;
    }

    pub fn needsOnlineCompaction(self: *const ShardWorker) bool {
        if (self.stopping.load(.acquire) or self.unmounted.load(.acquire)) return false;
        if (self.bulk.defer_atomic.load(.acquire) or self.compacting_atomic.load(.acquire)) return false;
        const backoff_until = self.compact_backoff_until_ns.load(.acquire);
        if (backoff_until != 0) {
            const now_ns: i64 = @intCast(@min(std.Io.Clock.awake.now(self.io).nanoseconds, @as(i96, std.math.maxInt(i64))));
            if (now_ns < backoff_until) return false;
        }
        if (self.needs_online_compact_atomic.load(.acquire)) return true;
        return self.isDenseVectorIdleUnify();
    }

    /// Record a failed online compaction attempt with bounded exponential backoff (1s .. 60s).
    pub fn recordOnlineCompactionFailure(self: *ShardWorker) void {
        const fails = self.compact_consecutive_failures.fetchAdd(1, .acq_rel) +| 1;
        const shift: u6 = @intCast(@min(fails -| 1, 6));
        const backoff_ns: i64 = @min(@as(i64, std.time.ns_per_s) << shift, 60 * std.time.ns_per_s);
        const now_ns: i64 = @intCast(@min(std.Io.Clock.awake.now(self.io).nanoseconds, @as(i96, std.math.maxInt(i64))));
        self.compact_backoff_until_ns.store(now_ns +| backoff_ns, .release);
    }

    /// Lightweight online tier compaction decoupled from full WAL/restart checkpointing (`ZS-447`).
    /// Runs `Plan.createTierCompactWithPolicy` + `plan.write` completely outside `self.lock`, then
    /// rebases onto the live `self.indexer.current` via `Output.rebase` even when steady
    /// concurrent single-doc PUTs landed during Phase B.
    pub fn compactPartsOnline(self: *ShardWorker) !void {
        self.ckpt_lock.lockUncancelable(self.io);
        defer self.ckpt_lock.unlock(self.io);
        if (self.stopping.load(.acquire) or self.unmounted.load(.acquire)) return;

        var snap_gen_opt: ?*@import("../read/generation.zig").Generation = null;
        defer if (snap_gen_opt) |sg| sg.release();
        var snap_schema: *const Schema = undefined;
        var allow_unify = false;
        {
            self.lock.lockUncancelable(self.io);
            defer self.lock.unlock(self.io);
            if (self.stopping.load(.acquire) or self.unmounted.load(.acquire) or self.indexer.defer_csr_prewarm) return;
            allow_unify = self.isDenseVectorIdleUnify();
            if (!self.indexer.current.native().needsCompactionForSchema(self.schema, allow_unify)) return;
            snap_gen_opt = try self.indexer.current.retain();
            snap_schema = self.schema;
        }

        const storage_search = @import("../storage/search.zig");
        const io_buf = try self.allocator.alloc(u8, 256 * 1024);
        defer self.allocator.free(io_buf);

        const input = try storage_search.Input.capture(self.env, snap_gen_opt.?);
        defer input.release();
        var plan = try storage_search.Plan.createTierCompactWithPolicy(self.env, input, allow_unify);
        defer plan.deinit();
        if (plan.native.items.len == 0) {
            self.compact_consecutive_failures.store(0, .release);
            self.compact_backoff_until_ns.store(0, .release);
            return;
        }

        var nonce: [16]u8 = undefined;
        try self.io.randomSecure(&nonce);
        var name_buf: [64]u8 = undefined;
        const cname = std.fmt.bufPrint(&name_buf, "search-online-{s}", .{std.fmt.bytesToHex(nonce, .lower)}) catch unreachable;
        const output = try plan.write(self.dir, cname, self.indexer.account, io_buf);
        defer output.destroy();

        if (snap_gen_opt) |sg| {
            sg.release();
            snap_gen_opt = null;
        }

        self.lock.lockUncancelable(self.io);
        defer self.lock.unlock(self.io);
        if (self.stopping.load(.acquire) or self.unmounted.load(.acquire) or self.schema != snap_schema) return;
        const can_re = try output.canRebase(self.indexer.current);
        if (!can_re) return;
        const rebased = try output.rebase(self.indexer.current);
        defer rebased.release();
        rebased.adoptCsrFrom(self.indexer.current);
        try self.indexer.adoptRestored(&self.engine, rebased, self.engine.closed_ts);
        self.pruneRetiredSnapshotsLocked(std.Io.Clock.awake.now(self.io).nanoseconds);
        self.indexer.releaseUnits();
        self.syncMetricAtomicsLocked();
        self.compact_consecutive_failures.store(0, .release);
        self.compact_backoff_until_ns.store(0, .release);
    }

    fn compactGenerationOutsideLock(
        self: *ShardWorker,
        gen: *@import("../read/generation.zig").Generation,
        io_buf: []u8,
        allow_unify: bool,
    ) !*@import("../read/generation.zig").Generation {
        const storage_search = @import("../storage/search.zig");
        const input = try storage_search.Input.capture(self.env, gen);
        defer input.release();
        var plan = try storage_search.Plan.createTierCompactWithPolicy(self.env, input, allow_unify);
        defer plan.deinit();
        if (plan.native.items.len == 0) return try gen.retain();

        var nonce: [16]u8 = undefined;
        try self.io.randomSecure(&nonce);
        var name_buf: [64]u8 = undefined;
        const cname = std.fmt.bufPrint(&name_buf, "search-output-{s}", .{std.fmt.bytesToHex(nonce, .lower)}) catch unreachable;
        const output = try plan.write(self.dir, cname, self.indexer.account, io_buf);
        defer output.destroy();
        if (try output.canRebase(gen)) {
            return try output.rebase(gen);
        }
        return try gen.retain();
    }

    /// Combined durable checkpoint + Raft WAL compaction.
    pub fn checkpoint(self: *ShardWorker, host: ?*raft_host.RaftHost) !usize {
        const receipt = try self.saveCheckpointDisk();
        if (host) |rh| {
            self.lock.lockUncancelable(self.io);
            defer self.lock.unlock(self.io);
            return try self.engine.compactRaftGroup(rh, receipt);
        }
        return 0;
    }

    fn emitCrossShardReverseDeltas(
        self: *ShardWorker,
        a: A,
        source_key: []const u8,
        incarnation: [16]u8,
        revision: [32]u8,
        source_hlc: u64,
        source_index: u64,
        source_alive: bool,
        same_live_incarnation: bool,
        prior_refs: []const effect.ReferenceRow,
        new_refs: []const effect.ReferenceRow,
        out: *std.ArrayList(OutgoingReverseDelta),
    ) !void {
        // 1. Emit `present = true` for every cross-shard target in `new_refs`
        //    (targets with different kind OR target hash outside this shard's range).
        //    Carry-over edges unchanged under the same live incarnation are marked
        //    `changed = false` so `ReverseCoordinator` only ships them to target shards
        //    that also have a `changed == true` edge for this mutation.
        for (new_refs) |rr| {
            for (rr.targets) |tgt| {
                if (!self.isRemoteTarget(tgt)) continue;
                const edge_changed = !same_live_incarnation or !containsRef(prior_refs, rr.name, tgt);
                var delta = try OutgoingReverseDelta.initOwned(
                    a,
                    tgt.kind,
                    tgt.key,
                    .{
                        .field = rr.name,
                        .target_key = tgt.key,
                        .source_kind = self.schema.kind,
                        .source_key = source_key,
                        .source_incarnation = incarnation,
                        .source_revision = revision,
                        .source_hlc = source_hlc,
                        .source_index = source_index,
                        .source_alive = source_alive,
                        .present = true,
                    },
                    0,
                    0,
                    edge_changed,
                );
                errdefer delta.deinit(a);
                try out.append(a, delta);
            }
        }
        // 2. Emit `present = false` for any prior cross-shard target no longer in `new_refs`.
        for (prior_refs) |pr| {
            for (pr.targets) |ptgt| {
                if (!self.isRemoteTarget(ptgt)) continue;
                if (containsRef(new_refs, pr.name, ptgt)) continue;
                var delta = try OutgoingReverseDelta.initOwned(
                    a,
                    ptgt.kind,
                    ptgt.key,
                    .{
                        .field = pr.name,
                        .target_key = ptgt.key,
                        .source_kind = self.schema.kind,
                        .source_key = source_key,
                        .source_incarnation = incarnation,
                        .source_revision = revision,
                        .source_hlc = source_hlc,
                        .source_index = source_index,
                        .source_alive = source_alive,
                        .present = false,
                    },
                    0,
                    0,
                    true,
                );
                errdefer delta.deinit(a);
                try out.append(a, delta);
            }
        }
    }

    fn isRemoteTarget(self: *const ShardWorker, tgt: ids.EntityKey) bool {
        if (!std.mem.eql(u8, tgt.kind, self.schema.kind)) return true;
        const digest = ids.entityDigest(tgt) catch return true;
        const h = std.mem.readInt(u64, digest[0..8], .big);
        return h < self.range_first or h > self.range_last;
    }

    /// Immutable snapshot captured under a brief `self.lock` for streaming bounded-chunk
    /// reverse-edge resync (`ZS-358`) with zero read stall and zero `lock` hold during I/O.
    /// Pins `body_gate` across the full streaming scan so concurrent checkpoint GC can never
    /// unlink `.brb` parts referenced by `gen` (matching `validateSchemaChangeChunk`).
    pub const ReverseResyncSnapshot = struct {
        gen: *@import("../read/generation.zig").Generation,
        body_gate: *@import("../shard/body_store.zig").BodyGate,
        body_epoch: u64,
        applied_index: u64,
        /// Replicated Raft commit HLC watermark (`engine.state.last_hlc`), NEVER
        /// unreplicated leader-local `engine.closed_ts`, so failover under clock skew
        /// cannot drop subsequent deletes or recreations (`ZS-358`).
        snap_hlc: hlc.Timestamp,
        source_kind: []u8,
        range_first: u64,
        range_last: u64,
        has_relations: bool,

        pub fn deinit(self: *ReverseResyncSnapshot, a: A) void {
            self.body_gate.unpinSnapshot();
            self.gen.release();
            a.free(self.source_kind);
        }
    };

    pub fn snapshotForReverseResync(self: *ShardWorker, a: A) !ReverseResyncSnapshot {
        self.lock.lockUncancelable(self.io);
        defer self.lock.unlock(self.io);
        if (self.unmounted.load(.acquire)) return error.ShardNotLocal;
        if (self.lock_apply_failed) |ferr| return ferr;
        if (self.bulk.docs.items.len != 0 or self.bulk.rev_edges.items.len != 0) {
            try self.flushBulkLocked();
        }
        const body_epoch = self.body_gate.currentInstallEpoch();
        const kind_copy = try a.dupe(u8, self.schema.kind);
        errdefer a.free(kind_copy);
        const gen_ref = try self.indexer.current.retain();
        self.body_gate.pinSnapshot();
        return .{
            .gen = gen_ref,
            .body_gate = &self.body_gate,
            .body_epoch = body_epoch,
            .applied_index = self.engine.state.applied_index,
            .snap_hlc = self.engine.state.last_hlc,
            .source_kind = kind_copy,
            .range_first = self.range_first,
            .range_last = self.range_last,
            .has_relations = self.schema.relations.len != 0,
        };
    }

    pub fn readResyncBody(self: *ShardWorker, a: A, bref: BodyRef, body_epoch: u64) ![]u8 {
        return BodyStore.readGated(&self.body_gate, self.io, &self.engine.bodies, a, bref, body_epoch);
    }

    pub fn isBodyEpochCurrent(self: *const ShardWorker, body_epoch: u64) bool {
        return self.body_gate.currentInstallEpoch() == body_epoch;
    }

    pub const BackupPhase1Info = shard_worker_backup.BackupPhase1Info;
    pub const CapturedChunkMeta = shard_worker_backup.CapturedChunkMeta;
    pub const CapturedPartMeta = shard_worker_backup.CapturedPartMeta;
    pub const CapturedShardBackup = shard_worker_backup.CapturedShardBackup;
    pub const waitBackupCutReady = shard_worker_backup.waitBackupCutReady;
    pub const prepareBackupCut = shard_worker_backup.prepareBackupCut;
    pub const captureBackupAtTs = shard_worker_backup.captureBackupAtTs;
    pub const readBackupChunk = shard_worker_backup.readBackupChunk;
    pub const releaseBackupCapture = shard_worker_backup.releaseBackupCapture;
    pub const scanLiveOutgoingEdgesToKinds = shard_worker_backup.scanLiveOutgoingEdgesToKinds;
};

fn cloneFieldRows(aa: A, rows: []const effect.FieldRow) ![]effect.FieldRow {
    const out = try aa.alloc(effect.FieldRow, rows.len);
    for (rows, out) |r, *dst| {
        const vals = try aa.alloc([]const u8, r.values.len);
        for (r.values, vals) |v, *vd| vd.* = try aa.dupe(u8, v);
        dst.* = .{
            .name = try aa.dupe(u8, r.name),
            .type_tag = try aa.dupe(u8, r.type_tag),
            .values = vals,
        };
    }
    return out;
}

fn refRowsEqual(a: []const effect.ReferenceRow, b: []const effect.ReferenceRow) bool {
    if (a.len != b.len) return false;
    for (a, b) |ra, rb| {
        if (!std.mem.eql(u8, ra.name, rb.name)) return false;
        if (ra.targets.len != rb.targets.len) return false;
        for (ra.targets, rb.targets) |ta, tb| {
            if (ids.order(ta, tb) != .eq) return false;
        }
    }
    return true;
}

fn containsRef(rows: []const effect.ReferenceRow, field: []const u8, tgt: ids.EntityKey) bool {
    for (rows) |rr| {
        if (!std.mem.eql(u8, rr.name, field)) continue;
        for (rr.targets) |t_key| {
            if (ids.order(t_key, tgt) == .eq) return true;
        }
    }
    return false;
}

