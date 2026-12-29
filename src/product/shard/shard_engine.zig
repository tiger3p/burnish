//! Self-Contained Per-Shard Engine (`ShardState` + `BodyStore` + HLC Snapshot Ring).
//!
//! Invariant (`ARCH-MULTIRAFT §3-4`):
//! - Mounted ONLY on the `RF` (default 3) owner nodes of `shard_id`.
//! - Replaces monolithic `journal/state.zig` + `source/store.zig` + `Results.Index`
//!   + global scalar `cut: u64` `Publisher` barriers for shard `shard_id`.
//! - Maintains a bounded ring of immutable HLC-versioned snapshot watermarks
//!   (`[begin_ts, end_ts]`) and shard-local `closed_ts`, allowing `.nrt`,
//!   `.fresh`, and `.at_least(hlc_ts)` queries without any global Raft commit.
//! - Independent shard checkpointing flushes `BodyStore`, saves `shard.ckpt`
//!   atomically, and calls `RaftHost.compactGroup()` to unlink sealed `SharedWal`
//!   segments immediately in O(1).
const std = @import("std");
const A = std.mem.Allocator;
const t = @import("../consensus/types.zig");
const hlc = @import("../journal/hlc.zig");
const durability = @import("../journal/durability.zig");
const raft_host = @import("../host/raft_host.zig");
const body_store = @import("body_store.zig");
const BodyStore = body_store.BodyStore;
const BodyRef = body_store.BodyRef;
const shard_state = @import("shard_state.zig");
const ShardState = shard_state.ShardState;
const ItemOutcome = shard_state.ItemOutcome;
const at_rest_cipher = @import("../storage/at_rest_cipher.zig");

pub const checkpoint_file = "shard.ckpt";
pub const snapshot_bundle_magic = "BRSHDSB1";
pub const default_snapshot_ring: usize = 32;

/// Immutable HLC-stamped read point exposed by one local shard.
pub const SnapshotSlot = struct {
    /// Inclusive HLC interval covered by this immutable snapshot generation.
    begin_ts: hlc.Timestamp = 0,
    end_ts: hlc.Timestamp = 0,
    shard_index: u64 = 0,
    live_count: u64 = 0,
    /// Optional opaque search generation pointer (bound when Core/Read image attached).
    generation: ?*anyopaque = null,
    retain_fn: ?*const fn (*anyopaque) anyerror!*anyopaque = null,
    release_fn: ?*const fn (*anyopaque) void = null,
    ref_count_fn: ?*const fn (*anyopaque) usize = null,

    pub fn covers(self: SnapshotSlot, read_ts: hlc.Timestamp) bool {
        return self.begin_ts <= read_ts and read_ts <= self.end_ts;
    }

    pub fn hasExternalReaders(self: SnapshotSlot, internal_refs: usize) bool {
        if (self.generation) |g| {
            if (self.ref_count_fn) |rc| return rc(g) > internal_refs;
        }
        return false;
    }

    pub fn release(self: *SnapshotSlot) void {
        if (self.generation) |g| if (self.release_fn) |rel| rel(g);
        self.generation = null;
    }
};

pub const SnapshotLookup = union(enum) {
    /// Ready immutable snapshot covering `read_ts`.
    ready: SnapshotSlot,
    /// `read_ts > closed_ts`: caller should wait locally for `closed_ts >= read_ts`.
    wait: hlc.Timestamp,
    /// `read_ts < oldest_begin_ts`: requested historical timestamp has been compacted.
    stale,
};

pub const ShardEngine = struct {
    allocator: A,
    io: std.Io,
    dir: std.Io.Dir,
    shard_id: u64,
    cipher_handle: ?*at_rest_cipher.CipherHandle = null,
    bodies: BodyStore,
    state: ShardState,
    /// Latest HLC timestamp closed by this shard (no future commit will have `ts <= closed_ts`).
    closed_ts: hlc.Timestamp = 0,
    /// Bounded ring of immutable HLC snapshots ordered oldest -> newest.
    snapshots: std.ArrayList(SnapshotSlot) = .empty,
    /// Optional pure-leaf mutex owned by `ShardWorker` protecting ONLY `snapshots` and
    /// `closed_ts` transitions (held for nanoseconds, NEVER across disk I/O or Core
    /// indexing, so concurrent queries NEVER stall behind writes or checkpoints).
    snapshot_lock: ?*std.Io.Mutex = null,
    max_snapshots: usize = default_snapshot_ring,
    checkpoints_written: u64 = 0,
    indexer_account: ?*@import("../native/account.zig").Account = null,
    /// Monotonic awake deadline during the 1-RTT Phase 1 -> Phase 2 HLC backup cut
    /// (`ZS-295`): pauses snapshot ring eviction and `BodyStore` GC so the exact
    /// `*Generation` covering `backup_ts` is never evicted even under write bursts.
    backup_freeze_eviction_until_ns: i96 = 0,
    /// Per-task bounded snapshot eviction leases (`<= 8` concurrent `by_query` Phase 0
    /// scans, `ZS-297`) so multi-page `read_ts` collection never hits `StaleSnapshot`
    /// under write bursts while remaining independent of concurrent backup cuts.
    query_eviction_leases: [8]QueryEvictionLease = @splat(.{}),
    /// Set while a captured backup holds `.brb` part references (`BKPN` -> `BKRL`).
    backup_pin_active: bool = false,
    backup_pin_until_ns: i96 = 0,

    pub const QueryEvictionLease = struct {
        id: [16]u8 = @splat(0),
        until_ns: i96 = 0,
    };

    pub fn lockSnapshots(self: *const ShardEngine) void {
        if (self.snapshot_lock) |lk| lk.lockUncancelable(self.io);
    }

    pub fn unlockSnapshots(self: *const ShardEngine) void {
        if (self.snapshot_lock) |lk| lk.unlock(self.io);
    }

    pub fn bindIndexerAccount(self: *ShardEngine, account: *@import("../native/account.zig").Account) !void {
        if (self.indexer_account == account) return;
        const held = try account.retain();
        if (self.indexer_account) |prev| prev.release();
        self.indexer_account = held;
    }

    pub fn open(a: A, io: std.Io, dir: std.Io.Dir, shard_id: u64, body_part_bytes: u64) !ShardEngine {
        return openWithCipherOpts(a, io, dir, shard_id, body_part_bytes, null, null);
    }

    pub fn openWithCipherHandle(
        a: A,
        io: std.Io,
        dir: std.Io.Dir,
        shard_id: u64,
        body_part_bytes: u64,
        cipher_handle: ?*at_rest_cipher.CipherHandle,
    ) !ShardEngine {
        return openWithCipherRingAndHandle(a, io, dir, shard_id, body_part_bytes, null, cipher_handle);
    }

    pub fn openWithCipherRingAndHandle(
        a: A,
        io: std.Io,
        dir: std.Io.Dir,
        shard_id: u64,
        body_part_bytes: u64,
        explicit_ring: ?at_rest_cipher.Keyring,
        cipher_handle: ?*at_rest_cipher.CipherHandle,
    ) !ShardEngine {
        if (explicit_ring) |er| {
            return openWithCipherOpts(a, io, dir, shard_id, body_part_bytes, er, cipher_handle);
        }
        if (cipher_handle) |ch| {
            var snap = try ch.snapshotOwned(a);
            defer snap.deinit();
            return openWithCipherOpts(a, io, dir, shard_id, body_part_bytes, snap.view(), ch);
        }
        return openWithCipherOpts(a, io, dir, shard_id, body_part_bytes, null, null);
    }

    fn openWithCipherOpts(
        a: A,
        io: std.Io,
        dir: std.Io.Dir,
        shard_id: u64,
        body_part_bytes: u64,
        cipher: ?at_rest_cipher.Keyring,
        cipher_handle: ?*at_rest_cipher.CipherHandle,
    ) !ShardEngine {
        var st = loadCheckpointIfPresentWithCipher(a, io, dir, shard_id, cipher_handle) catch |err| switch (err) {
            error.FileNotFound => ShardState.init(a, shard_id),
            else => return err,
        };
        errdefer st.deinit();

        var durable_max_block_by_part: std.AutoHashMapUnmanaged(u32, u32) = .empty;
        defer durable_max_block_by_part.deinit(a);
        {
            var eit = st.entities.valueIterator();
            while (eit.next()) |ent| {
                if (!ent.alive or ent.body_ref.isEmpty()) continue;
                const gop = try durable_max_block_by_part.getOrPut(a, ent.body_ref.part_id);
                if (!gop.found_existing or ent.body_ref.block_offset > gop.value_ptr.*) {
                    gop.value_ptr.* = ent.body_ref.block_offset;
                }
            }
        }

        var bodies = try BodyStore.openWithCipherOpts(a, io, dir, body_part_bytes, cipher, &durable_max_block_by_part);
        errdefer bodies.deinit();

        var self = ShardEngine{
            .allocator = a,
            .io = io,
            .dir = dir,
            .shard_id = shard_id,
            .cipher_handle = cipher_handle,
            .bodies = bodies,
            .state = st,
            .closed_ts = st.last_hlc,
        };
        try self.snapshots.append(a, .{
            .begin_ts = st.last_hlc,
            .end_ts = st.last_hlc,
            .shard_index = st.applied_index,
            .live_count = st.live_count,
        });
        return self;
    }

    pub fn deinit(self: *ShardEngine) void {
        for (self.snapshots.items) |*s| s.release();
        self.snapshots.deinit(self.allocator);
        if (self.indexer_account) |acct| acct.release();
        self.state.deinit();
        self.bodies.deinit();
        self.* = undefined;
    }

    /// Apply one committed `Shard-Raft` entry (`BRSHD001`), update `BodyStore`
    /// ONCE, and advance the shard's HLC snapshot ring + `closed_ts`.
    pub fn applyCommitted(
        self: *ShardEngine,
        index: u64,
        term: u64,
        hlc_ts: hlc.Timestamp,
        payload: []const u8,
        out_outcomes: *std.ArrayList(ItemOutcome),
    ) !void {
        try self.state.apply(index, term, hlc_ts, payload, &self.bodies, out_outcomes);
        var evicted: std.ArrayList(SnapshotSlot) = .empty;
        defer {
            for (evicted.items) |*s| s.release();
            evicted.deinit(self.allocator);
        }
        self.lockSnapshots();
        defer self.unlockSnapshots();
        const eff_ts = @max(hlc_ts, self.closed_ts);
        if (self.snapshots.items.len != 0) {
            const last = &self.snapshots.items[self.snapshots.items.len - 1];
            if (eff_ts > last.end_ts) {
                // Close previous snapshot interval strictly before this mutation's HLC.
                last.end_ts = eff_ts - 1;
            }
        }
        try self.pushSnapshotLocked(.{
            .begin_ts = eff_ts,
            .end_ts = eff_ts,
            .shard_index = self.state.applied_index,
            .live_count = self.state.live_count,
        }, &evicted);
        self.closed_ts = eff_ts;
    }

    /// Advance `closed_ts` on an idle heartbeat tick (`<= 50ms`), extending the
    /// latest immutable snapshot's validity interval without copying data!
    pub fn advanceClosedTs(self: *ShardEngine, ts: hlc.Timestamp) void {
        self.lockSnapshots();
        defer self.unlockSnapshots();
        if (ts <= self.closed_ts) return;
        self.closed_ts = ts;
        if (self.snapshots.items.len != 0) {
            self.snapshots.items[self.snapshots.items.len - 1].end_ts = ts;
        }
    }

    /// Resolve a snapshot covering `read_ts` (for `.nrt`, `.fresh`, `.at_least`).
    pub fn snapshotAt(self: *const ShardEngine, read_ts: hlc.Timestamp) SnapshotLookup {
        if (read_ts > self.closed_ts) return .{ .wait = self.closed_ts };
        if (self.snapshots.items.len == 0) return .stale;
        if (read_ts < self.snapshots.items[0].begin_ts) return .stale;
        var i = self.snapshots.items.len;
        while (i > 0) {
            i -= 1;
            const slot = self.snapshots.items[i];
            if (slot.covers(read_ts)) return .{ .ready = slot };
        }
        return .stale;
    }

    /// Read canonical entity body directly from this shard's single `BodyStore`.
    pub fn readBody(self: *ShardEngine, a: A, key: []const u8) !?[]u8 {
        const meta = self.state.entities.get(key) orelse return null;
        if (!meta.alive) return null;
        return try self.bodies.read(a, meta.body_ref);
    }

    pub const CheckpointReceipt = struct {
        applied_index: u64,
        applied_term: u64,
        digest: [32]u8,
    };

    pub const CheckpointOptions = struct {
        compact_bodies: bool = true,
        delete_unreferenced: bool = true,
    };

    pub const RelocatedBody = struct {
        key: []const u8,
        incarnation: [16]u8,
        revision: [32]u8,
        hlc_ts: hlc.Timestamp,
        body_ref: @import("body_store.zig").BodyRef,
        expires_at_ms: u64 = 0,
    };

    /// Disk-only phase of per-shard durable checkpoint (safe to run OUTSIDE `raft_lock`!):
    /// 1) Flush & sync `BodyStore`
    /// 2) Atomically write `shard.ckpt`
    /// 3) Delete any unreferenced superseded `BodyStore` parts when no historical
    ///    `*Generation` or external cursor holds older `BodyRef`s.
    pub fn saveCheckpointDisk(self: *ShardEngine) !CheckpointReceipt {
        return self.saveCheckpointDiskOpts(.{});
    }

    pub fn saveCheckpointDiskOpts(self: *ShardEngine, opts: CheckpointOptions) !CheckpointReceipt {
        const can_gc = self.canGarbageCollectBodyParts();
        // Compact any fragmented sealed BodyStore parts (< 50% live byte ratio)
        // BEFORE saving `shard.ckpt` only when no `ShardIndexer` owns `Anchor.bodyRef`
        // (`ShardWorker` runs `compactFragmentedBodyPartsCollect` + `rebindRelocatedBodyRefs`
        // prior to saving `BRIMAGE6` so `BRIMAGE6` and `shard.ckpt` stay 100% aligned!).
        if (opts.compact_bodies and can_gc and self.indexer_account == null) {
            self.compactFragmentedBodyParts() catch |err| {
                std.log.warn("ShardEngine shard={d} body compaction skipped: {s}", .{ self.shard_id, @errorName(err) });
            };
        }
        try self.bodies.flush();
        const digest = try writeCheckpointStreamAtomic(self.allocator, self.io, self.dir, self.shard_id, &self.state, self.cipher_handle);
        self.checkpoints_written += 1;

        if (opts.delete_unreferenced and can_gc) {
            var live_parts = try self.state.collectLiveBodyParts(self.allocator);
            defer live_parts.deinit(self.allocator);
            // If no live entities reference the current non-empty active `.brb` part
            // (including when permanent entities live in other parts while TTL/by-query
            // deletes emptied the active part), roll to a fresh 0-byte active part so
            // `deleteUnreferencedParts` reclaims 100% of dead active-part bytes immediately.
            if (!live_parts.contains(self.bodies.active_part_id) and self.bodies.active_offset > 0) {
                self.bodies.rollEmptyPartForGc() catch {};
            }
            _ = try self.bodies.deleteUnreferencedParts(&live_parts);
        }

        // Return freed glibc worker-arena pages promptly on Linux after durable checkpoints.
        _ = @import("../../runtime/heap_tune.zig").trimProcessHeap(std.Io.Clock.awake.now(self.io).nanoseconds);

        return .{
            .applied_index = self.state.applied_index,
            .applied_term = self.state.applied_term,
            .digest = digest,
        };
    }

    pub fn setQueryEvictionLease(self: *ShardEngine, task_id: [16]u8, lease_ns: u64) void {
        const now = std.Io.Clock.awake.now(self.io).nanoseconds;
        if (lease_ns == 0) {
            for (&self.query_eviction_leases) |*slot| {
                if (std.mem.eql(u8, &slot.id, &task_id)) {
                    slot.* = .{};
                } else if (slot.until_ns != 0 and now >= slot.until_ns) {
                    slot.* = .{};
                }
            }
            return;
        }
        const exp = now + @as(i96, @intCast(lease_ns));
        var free_idx: ?usize = null;
        var oldest_idx: usize = 0;
        var oldest_until: i96 = std.math.maxInt(i96);
        for (&self.query_eviction_leases, 0..) |*slot, i| {
            if (std.mem.eql(u8, &slot.id, &task_id)) {
                slot.until_ns = exp;
                return;
            }
            if (slot.until_ns == 0 or now >= slot.until_ns) {
                slot.* = .{};
                if (free_idx == null) free_idx = i;
            } else if (slot.until_ns < oldest_until) {
                oldest_until = slot.until_ns;
                oldest_idx = i;
            }
        }
        const dst = free_idx orelse oldest_idx;
        self.query_eviction_leases[dst] = .{ .id = task_id, .until_ns = exp };
    }

    pub fn hasActiveQueryEvictionLease(self: *const ShardEngine, now_ns: i96) bool {
        for (self.query_eviction_leases) |slot| {
            if (slot.until_ns != 0 and now_ns < slot.until_ns) return true;
        }
        return false;
    }

    pub fn isBackupEvictionFrozen(self: *const ShardEngine, now_ns: i96) bool {
        return now_ns < self.backup_freeze_eviction_until_ns or self.hasActiveQueryEvictionLease(now_ns);
    }

    pub fn canGarbageCollectBodyParts(self: *const ShardEngine) bool {
        const now = std.Io.Clock.awake.now(self.io).nanoseconds;
        if (self.isBackupEvictionFrozen(now)) return false;
        if (self.backup_pin_active and now < self.backup_pin_until_ns) return false;
        if (self.bodies.gate) |g| {
            if (g.activeReaders(self.io) > 0 or g.snapshotPins() > 0) return false;
        }
        if (self.indexer_account) |acct| {
            if (acct.live_generations.load(.acquire) > 1) return false;
        }
        if (self.snapshots.items.len > 1) return false;
        if (self.snapshots.items.len == 1) {
            const s = self.snapshots.items[0];
            if (s.shard_index != self.state.applied_index) return false;
            const baseline: usize = if (self.indexer_account != null) 2 else 1;
            if (s.hasExternalReaders(baseline)) return false;
        }
        return true;
    }

    pub fn hasUnreferencedOrFragmentedBodyParts(self: *const ShardEngine) bool {
        const min_frag_disk_bytes: u64 = @min(@as(u64, 64 * 1024), @max(@as(u64, 16 * 1024), self.bodies.part_bytes / 2));
        var live_bytes_by_part: std.AutoHashMapUnmanaged(u32, u64) = .empty;
        defer live_bytes_by_part.deinit(self.allocator);
        var eit = self.state.entities.valueIterator();
        while (eit.next()) |e| {
            if (!e.alive or e.body_ref.part_id == 0) continue;
            const gop = live_bytes_by_part.getOrPut(self.allocator, e.body_ref.part_id) catch return true;
            if (!gop.found_existing) gop.value_ptr.* = 0;
            gop.value_ptr.* += e.body_ref.raw_len;
        }
        const active_live = live_bytes_by_part.get(self.bodies.active_part_id) orelse 0;
        const active_disk = @as(u64, self.bodies.active_offset);
        if (active_live == 0 and active_disk > 0) return true;
        if (active_live > 0 and active_disk >= min_frag_disk_bytes and active_live * 2 < active_disk) return true;
        for (self.bodies.parts.items) |pid| {
            if (pid == self.bodies.active_part_id) continue;
            const live_raw = live_bytes_by_part.get(pid) orelse 0;
            if (live_raw == 0) return true;
            const disk_sz = self.bodies.partDiskBytes(pid);
            if (disk_sz >= min_frag_disk_bytes and live_raw * 2 < disk_sz) return true;
        }
        return false;
    }

    /// Stage live bodies out of `.brb` parts (including a fragmented active part rolled
    /// cleanly onto a new active part) whose live raw bytes dropped below 50% of on-disk
    /// part bytes WITHOUT mutating `self.state.entities`! Callers commit the returned
    /// relocations via infallible `commitRelocatedBodyRefs` only after
    /// `ShardIndexer.rebindRelocatedBodyRefs` succeeds.
    pub fn stageFragmentedBodyCompaction(self: *ShardEngine, a: A) !std.ArrayList(RelocatedBody) {
        var relocs: std.ArrayList(RelocatedBody) = .empty;
        errdefer relocs.deinit(a);
        if (self.bodies.parts.items.len == 0) return relocs;

        const min_frag_disk_bytes: u64 = @min(@as(u64, 64 * 1024), @max(@as(u64, 16 * 1024), self.bodies.part_bytes / 2));
        var live_bytes_by_part: std.AutoHashMapUnmanaged(u32, u64) = .empty;
        defer live_bytes_by_part.deinit(self.allocator);
        var eit = self.state.entities.valueIterator();
        while (eit.next()) |e| {
            if (!e.alive or e.body_ref.part_id == 0) continue;
            const gop = try live_bytes_by_part.getOrPut(self.allocator, e.body_ref.part_id);
            if (!gop.found_existing) gop.value_ptr.* = 0;
            gop.value_ptr.* += e.body_ref.raw_len;
        }

        const active_live = live_bytes_by_part.get(self.bodies.active_part_id) orelse 0;
        if (active_live > 0) {
            const est_active_disk = @as(u64, self.bodies.active_offset) + self.bodies.staging.items.len;
            if (est_active_disk >= min_frag_disk_bytes and active_live * 2 < est_active_disk) {
                try self.bodies.flush();
                if (@as(u64, self.bodies.active_offset) >= min_frag_disk_bytes and active_live * 2 < @as(u64, self.bodies.active_offset)) {
                    try self.bodies.rollEmptyPartForGc();
                }
            }
        }

        if (self.bodies.parts.items.len <= 1) return relocs;

        var fragmented: std.AutoHashMapUnmanaged(u32, void) = .empty;
        defer fragmented.deinit(self.allocator);
        for (self.bodies.parts.items) |pid| {
            if (pid == self.bodies.active_part_id) continue;
            const disk_sz = self.bodies.partDiskBytes(pid);
            if (disk_sz < min_frag_disk_bytes) continue;
            const live_raw = live_bytes_by_part.get(pid) orelse 0;
            if (live_raw > 0 and live_raw * 2 < disk_sz) {
                try fragmented.put(self.allocator, pid, {});
            }
        }
        if (fragmented.count() == 0) return relocs;

        var mit = self.state.entities.iterator();
        while (mit.next()) |kv| {
            const e = kv.value_ptr.*;
            if (!e.alive or !fragmented.contains(e.body_ref.part_id)) continue;
            const raw = try self.bodies.read(self.allocator, e.body_ref);
            defer self.allocator.free(raw);
            const new_ref = try self.bodies.append(raw);
            try relocs.append(a, .{
                .key = kv.key_ptr.*,
                .incarnation = e.incarnation,
                .revision = e.revision,
                .hlc_ts = e.updated_hlc,
                .body_ref = new_ref,
                .expires_at_ms = e.expires_at_ms,
            });
        }
        try self.bodies.flush();
        return relocs;
    }

    /// Infallible commit phase paired with `stageFragmentedBodyCompaction`:
    /// updates `self.state.entities` only after `ShardIndexer` rebound all `Anchor`s.
    pub fn commitRelocatedBodyRefs(self: *ShardEngine, relocs: []const RelocatedBody) void {
        for (relocs) |r| {
            if (self.state.entities.getPtr(r.key)) |e| {
                if (e.alive and std.mem.eql(u8, &e.revision, &r.revision)) {
                    e.body_ref = r.body_ref;
                }
            }
        }
    }

    fn compactFragmentedBodyParts(self: *ShardEngine) !void {
        var relocs = try self.stageFragmentedBodyCompaction(self.allocator);
        defer relocs.deinit(self.allocator);
        self.commitRelocatedBodyRefs(relocs.items);
    }

    /// O(1) Raft log compaction phase (runs under `raft_lock` in < 1 ms).
    pub fn compactRaftGroup(self: *ShardEngine, host: *raft_host.RaftHost, receipt: CheckpointReceipt) !usize {
        if (receipt.applied_index == 0) return 0;
        const gid = raft_host.shardGroup(self.shard_id);
        if (host.groups.get(gid)) |rep| {
            if (receipt.applied_index <= rep.core.applied and receipt.applied_index >= rep.core.log.base_index) {
                var live_cfg = try rep.core.configuration.clone(self.allocator);
                defer live_cfg.deinit(self.allocator);
                return try host.compactGroup(gid, .{
                    .index = receipt.applied_index,
                    .term = receipt.applied_term,
                    .configuration = live_cfg,
                    .manifest = receipt.digest,
                });
            }
        }
        return 0;
    }

    /// Combined durable checkpoint + Raft WAL compaction (convenience for direct callers/tests).
    pub fn checkpoint(self: *ShardEngine, host: ?*raft_host.RaftHost, voters: []const t.NodeId) !usize {
        _ = voters;
        const receipt = try self.saveCheckpointDisk();
        if (host) |rh| return try self.compactRaftGroup(rh, receipt);
        return 0;
    }

    fn pushSnapshotLocked(self: *ShardEngine, slot: SnapshotSlot, evicted: *std.ArrayList(SnapshotSlot)) !void {
        const now = std.Io.Clock.awake.now(self.io).nanoseconds;
        const cap: usize = if (self.isBackupEvictionFrozen(now)) 65536 else self.max_snapshots;
        var idx: usize = 0;
        while (self.snapshots.items.len >= cap and idx < self.snapshots.items.len) {
            if (self.snapshots.items[idx].hasExternalReaders(1)) {
                idx += 1;
                continue;
            }
            const oldest = self.snapshots.orderedRemove(idx);
            evicted.append(self.allocator, oldest) catch {
                var o = oldest;
                o.release();
            };
        }
        try self.snapshots.append(self.allocator, slot);
    }
};

const Sha256 = @import("../../protocol/sha256.zig").Sha256;

const PlainFileCheckpointSink = struct {
    io: std.Io,
    file: std.Io.File,
    file_pos: u64 = 0,
    buf: [64 * 1024]u8 = undefined,
    buf_len: usize = 0,
    hasher: Sha256 = Sha256.init(.{}),

    fn flush(self: *@This()) !void {
        if (self.buf_len == 0) return;
        try self.file.writePositionalAll(self.io, self.buf[0..self.buf_len], self.file_pos);
        self.file_pos += self.buf_len;
        self.buf_len = 0;
    }

    pub fn writeAll(self: *@This(), bytes: []const u8) !void {
        if (bytes.len == 0) return;
        self.hasher.update(bytes);
        var rem = bytes;
        if (self.buf_len > 0) {
            const take = @min(self.buf.len - self.buf_len, rem.len);
            @memcpy(self.buf[self.buf_len .. self.buf_len + take], rem[0..take]);
            self.buf_len += take;
            rem = rem[take..];
            if (self.buf_len == self.buf.len) try self.flush();
        }
        while (rem.len >= self.buf.len) {
            try self.file.writePositionalAll(self.io, rem[0..self.buf.len], self.file_pos);
            self.file_pos += self.buf.len;
            rem = rem[self.buf.len..];
        }
        if (rem.len > 0) {
            @memcpy(self.buf[0..rem.len], rem);
            self.buf_len = rem.len;
        }
    }

    fn finish(self: *@This()) ![32]u8 {
        try self.flush();
        var digest: [32]u8 = undefined;
        self.hasher.final(&digest);
        return digest;
    }
};

const EncryptedFileCheckpointSink = struct {
    writer: *at_rest_cipher.ZseatStreamWriter,
    hasher: Sha256 = Sha256.init(.{}),

    pub fn writeAll(self: *@This(), bytes: []const u8) !void {
        if (bytes.len == 0) return;
        self.hasher.update(bytes);
        try self.writer.write(bytes);
    }

    fn finish(self: *@This()) ![32]u8 {
        _ = try self.writer.finish();
        var digest: [32]u8 = undefined;
        self.hasher.final(&digest);
        return digest;
    }
};

/// Buffered sequential reader over `std.Io.File` for streaming `BRSHARD4` decode
/// (works with both raw `std.Io` and `EncryptedStorageIo`, zero full-file RAM buffer).
pub const FileCheckpointSource = struct {
    io: std.Io,
    file: std.Io.File,
    file_size: u64,
    file_pos: u64 = 0,
    buf: [64 * 1024]u8 = undefined,
    buf_pos: usize = 0,
    buf_len: usize = 0,

    pub fn read(self: *@This(), dst: []u8) !usize {
        if (dst.len == 0) return 0;
        if (self.buf_pos == self.buf_len) {
            if (self.file_pos >= self.file_size) return 0;
            const rem = self.file_size - self.file_pos;
            const want: usize = @intCast(@min(rem, self.buf.len));
            const got = try self.file.readPositionalAll(self.io, self.buf[0..want], self.file_pos);
            if (got != want) return error.CorruptShardCheckpoint;
            self.file_pos += got;
            self.buf_pos = 0;
            self.buf_len = got;
        }
        const avail = self.buf_len - self.buf_pos;
        const take = @min(dst.len, avail);
        @memcpy(dst[0..take], self.buf[self.buf_pos .. self.buf_pos + take]);
        self.buf_pos += take;
        return take;
    }
};

/// Descriptor of one staged canonical `.brb` part file (`part-<pid:010>.stage`)
/// inside an isolated snapshot staging directory (`ZS-356`).
pub const StagedPartSpec = struct {
    pid: u32,
    total_bytes: u64,
};

pub fn formatStagedPartFileName(buf: *[40]u8, pid: u32) []const u8 {
    return std.fmt.bufPrint(buf, "part-{d:0>10}.stage", .{pid}) catch unreachable;
}

pub const PreparedStagedSnapshot = struct {
    applied_index: u64,
    applied_term: u64,
    last_hlc: u64,
    digest: [32]u8,
};

/// Pre-validate and transcode a staged snapshot directory (`state.ckpt` + `part-<pid>.stage`
/// written via `stage_io`) into ready-to-install `shard.ckpt` + `body-<pid>.brb` (via `raw_io`)
/// COMPLETELY inside `stage_dir` BEFORE touching any live shard directory (`ZS-356`).
/// Uses bounded streaming RAM (single `BRBODY02` block + `BRSHARD4` chunk).
pub fn prepareStagedSnapshotDir(
    a: A,
    raw_io: std.Io,
    stage_io: std.Io,
    stage_dir: std.Io.Dir,
    expected_shard: u64,
    part_specs: []const StagedPartSpec,
    cipher_handle: ?*at_rest_cipher.CipherHandle,
    override_applied_index: ?u64,
    override_applied_term: ?u64,
) !PreparedStagedSnapshot {
    var part_map: std.AutoHashMapUnmanaged(u32, u64) = .empty;
    defer part_map.deinit(a);
    try part_map.ensureTotalCapacity(a, @intCast(part_specs.len));
    for (part_specs) |ps| {
        if (ps.pid == 0 or part_map.contains(ps.pid)) return error.CorruptShardCheckpoint;
        part_map.putAssumeCapacity(ps.pid, ps.total_bytes);
    }

    // 1. Stream-decode and validate `state.ckpt` (`BRSHARD4`/`BRSHARD3`) + live BodyRef part bounds.
    var st = blk_st: {
        const sf = try stage_dir.openFile(stage_io, "state.ckpt", .{ .mode = .read_only });
        defer sf.close(stage_io);
        const st_sz = (try sf.stat(stage_io)).size;
        break :blk_st try readCheckpointFromFile(a, stage_io, sf, st_sz);
    };
    defer st.deinit();
    if (st.shard_id != expected_shard) return error.WrongShardCheckpoint;
    if (override_applied_index) |ov_idx| {
        if (ov_idx < st.applied_index) return error.StaleSnapshot;
    }
    var eit = st.entities.valueIterator();
    while (eit.next()) |e| {
        if (e.alive and e.body_ref.part_id != 0) {
            const part_bytes = part_map.get(e.body_ref.part_id) orelse return error.CorruptShardCheckpoint;
            if (e.body_ref.raw_len == 0 or @as(u64, e.body_ref.block_offset) + body_store.block_header_bytes > part_bytes) {
                return error.CorruptBodyRef;
            }
        }
    }

    // 2. Verify & transcode every staged canonical part file block-by-block into `body-<pid>.brb`,
    //    recording every verified `(part_id, block_offset) -> raw_len` boundary.
    var local_key: ?at_rest_cipher.ActiveKey = if (cipher_handle) |ch| ch.primaryKey() else null;
    defer if (local_key) |*lk| lk.wipe();
    var valid_blocks: std.AutoHashMapUnmanaged(u64, u32) = .empty;
    defer valid_blocks.deinit(a);

    for (part_specs) |ps| {
        var sname_buf: [40]u8 = undefined;
        const sname = formatStagedPartFileName(&sname_buf, ps.pid);
        const sf = try stage_dir.openFile(stage_io, sname, .{ .mode = .read_only });
        defer sf.close(stage_io);
        const st_sz = (try sf.stat(stage_io)).size;
        if (st_sz != ps.total_bytes) return error.CorruptBodyBlock;

        var pname_buf: [32]u8 = undefined;
        const pname = BodyStore.formatPartFileName(&pname_buf, ps.pid);
        var tmp_buf: [48]u8 = undefined;
        const tmp_name = std.fmt.bufPrint(&tmp_buf, "{s}.tmp", .{pname}) catch unreachable;
        errdefer stage_dir.deleteFile(raw_io, tmp_name) catch {};
        {
            const pf = try stage_dir.createFile(raw_io, tmp_name, .{ .read = true, .truncate = true });
            errdefer pf.close(raw_io);
            if (ps.total_bytes != 0) {
                try BodyStore.verifyAndTranscodeCanonicalPartFile(
                    a,
                    stage_io,
                    sf,
                    ps.total_bytes,
                    raw_io,
                    pf,
                    ps.pid,
                    local_key,
                    &valid_blocks,
                );
            }
            try durability.file(raw_io, pf);
            pf.close(raw_io);
        }
        try stage_dir.rename(tmp_name, stage_dir, pname, raw_io);
        stage_dir.deleteFile(raw_io, sname) catch {};
    }

    // 2b. Verify every alive entity's exact `(part_id, block_offset, in_block_offset + raw_len)`
    //     resolves cleanly against the verified block index BEFORE touching live `shards/shard-<id>`.
    var eit2 = st.entities.valueIterator();
    while (eit2.next()) |e| {
        if (e.alive and e.body_ref.part_id != 0) {
            const blk_key = (@as(u64, e.body_ref.part_id) << 32) | e.body_ref.block_offset;
            const blk_raw_len = valid_blocks.get(blk_key) orelse return error.CorruptBodyRef;
            if (@as(u64, e.body_ref.in_block_offset) + e.body_ref.raw_len > blk_raw_len) {
                return error.CorruptBodyRef;
            }
        }
    }

    if (override_applied_index) |ov_idx| {
        if (ov_idx > st.applied_index) {
            st.applied_index = ov_idx;
            if (override_applied_term) |ov_term| st.applied_term = ov_term;
        }
    }

    // 3. Stream final `shard.ckpt` (encrypted via `ZseatStreamWriter` if enabled) into `stage_dir`.
    const digest = try writeCheckpointStreamAtomic(a, raw_io, stage_dir, expected_shard, &st, cipher_handle);
    stage_dir.deleteFile(raw_io, "state.ckpt") catch {};
    try durability.directory(raw_io, stage_dir);

    return .{
        .applied_index = st.applied_index,
        .applied_term = st.applied_term,
        .last_hlc = st.last_hlc,
        .digest = digest,
    };
}

/// Atomically move validated `body-*.brb`, `schema-*.bin`, and `shard.ckpt` from an isolated
/// prepared `stage_dir` into live `dst_dir`, deleting stale `restart-{shard_id}` head (`S11#1`)
/// and unreferenced old `.brb` parts. Caller MUST hold `body_gate.beginReinstall` when hot-swapping.
pub fn commitStagedSnapshotIntoShardDir(
    a: A,
    io: std.Io,
    stage_dir: std.Io.Dir,
    dst_dir: std.Io.Dir,
    shard_id: u64,
    part_specs: []const StagedPartSpec,
) !void {
    var head_buf: [64]u8 = undefined;
    const head_name = std.fmt.bufPrint(&head_buf, "restart-{d}", .{shard_id}) catch unreachable;
    dst_dir.deleteFile(io, head_name) catch |err| switch (err) {
        error.FileNotFound => {},
        else => return err,
    };

    var installed_parts: std.AutoHashMapUnmanaged(u32, void) = .empty;
    defer installed_parts.deinit(a);
    try installed_parts.ensureTotalCapacity(a, @intCast(part_specs.len));
    for (part_specs) |ps| {
        installed_parts.putAssumeCapacity(ps.pid, {});
        var pname_buf: [32]u8 = undefined;
        const pname = BodyStore.formatPartFileName(&pname_buf, ps.pid);
        try stage_dir.rename(pname, dst_dir, pname, io);
    }

    // Move any staged `schema-<idx>.bin` before final `shard.ckpt` rename.
    {
        var schema_names: std.ArrayList([]u8) = .empty;
        defer {
            for (schema_names.items) |nm| a.free(nm);
            schema_names.deinit(a);
        }
        var sit_dir = try stage_dir.openDir(io, ".", .{ .iterate = true });
        defer sit_dir.close(io);
        var sit = sit_dir.iterate();
        while (try sit.next(io)) |entry| {
            if (entry.kind == .file and std.mem.startsWith(u8, entry.name, "schema-")) {
                try schema_names.append(a, try a.dupe(u8, entry.name));
            }
        }
        for (schema_names.items) |nm| {
            try stage_dir.rename(nm, dst_dir, nm, io);
        }
    }

    // Rename `shard.ckpt` LAST so a crash prior to this point never exposes a partial part set.
    try stage_dir.rename(checkpoint_file, dst_dir, checkpoint_file, io);

    // Clean up orphaned `.brb` parts no longer referenced by the installed snapshot.
    var stale_names: std.ArrayList([]u8) = .empty;
    defer {
        for (stale_names.items) |nm| a.free(nm);
        stale_names.deinit(a);
    }
    var it_dir = try dst_dir.openDir(io, ".", .{ .iterate = true });
    defer it_dir.close(io);
    var it = it_dir.iterate();
    while (try it.next(io)) |entry| {
        if (entry.kind != .file) continue;
        if (!std.mem.startsWith(u8, entry.name, "body-") or !std.mem.endsWith(u8, entry.name, ".brb")) continue;
        const num_str = entry.name["body-".len .. entry.name.len - ".brb".len];
        const pid = std.fmt.parseInt(u32, num_str, 10) catch continue;
        if (!installed_parts.contains(pid)) {
            const nm = a.dupe(u8, entry.name) catch continue;
            stale_names.append(a, nm) catch {
                a.free(nm);
                continue;
            };
        }
    }
    for (stale_names.items) |nm| dst_dir.deleteFile(io, nm) catch {};
    try durability.directory(io, dst_dir);
}

/// Stream-decode a plaintext (or `EncryptedStorageIo`-backed) `BRSHARD4`/`BRSHARD3`
/// checkpoint directly from an open file handle without buffering the whole file in RAM.
pub fn readCheckpointFromFile(a: A, io: std.Io, file: std.Io.File, file_size: u64) !ShardState {
    var src = FileCheckpointSource{
        .io = io,
        .file = file,
        .file_size = file_size,
    };
    defer std.crypto.secureZero(u8, &src.buf);
    return ShardState.readCheckpointStream(a, &src);
}

/// Stream `state` directly into `shard.ckpt` atomically (64 KiB `BREAT001` streaming AEAD
/// when encrypted, 64 KiB buffered writes when plaintext) with bounded scratch RAM and
/// zero 512 MiB / 4 GiB ceiling (`ZS-355`). Returns the plaintext `BRSHARD4` SHA-256 digest.
pub fn writeCheckpointStreamAtomic(
    a: A,
    io: std.Io,
    dir: std.Io.Dir,
    shard_id: u64,
    state: *const ShardState,
    cipher_handle: ?*at_rest_cipher.CipherHandle,
) ![32]u8 {
    return writeCheckpointStreamAtomicOpts(a, io, dir, shard_id, state, cipher_handle, .{});
}

pub fn writeCheckpointStreamAtomicOpts(
    a: A,
    io: std.Io,
    dir: std.Io.Dir,
    shard_id: u64,
    state: *const ShardState,
    cipher_handle: ?*at_rest_cipher.CipherHandle,
    opts: shard_state.CheckpointWriteOptions,
) ![32]u8 {
    const tmp_name = "shard.ckpt.tmp";
    errdefer dir.deleteFile(io, tmp_name) catch {};
    var digest: [32]u8 = undefined;
    {
        const f = try dir.createFile(io, tmp_name, .{ .read = true, .truncate = true });
        errdefer f.close(io);
        if (cipher_handle) |ch| {
            var sid_le: [8]u8 = undefined;
            std.mem.writeInt(u64, &sid_le, shard_id, .little);
            var pkey = ch.primaryKey();
            defer pkey.wipe();
            const ctx = at_rest_cipher.hashContextTag("shard.ckpt", &sid_le);
            var zw = try at_rest_cipher.ZseatStreamWriter.init(a, io, f, pkey, ctx);
            defer zw.deinit();
            var sink = EncryptedFileCheckpointSink{ .writer = &zw };
            try state.writeCheckpointStream(a, &sink, opts);
            digest = try sink.finish();
        } else {
            var sink = PlainFileCheckpointSink{ .io = io, .file = f };
            try state.writeCheckpointStream(a, &sink, opts);
            digest = try sink.finish();
        }
        try durability.file(io, f);
        f.close(io);
    }
    try dir.rename(tmp_name, dir, checkpoint_file, io);
    try durability.directory(io, dir);
    return digest;
}

fn loadCheckpointIfPresentWithCipher(
    a: A,
    io: std.Io,
    dir: std.Io.Dir,
    expected_shard: u64,
    cipher_handle: ?*at_rest_cipher.CipherHandle,
) !ShardState {
    const f = try dir.openFile(io, checkpoint_file, .{ .mode = .read_only });
    defer f.close(io);
    const sz = (try f.stat(io)).size;
    if (cipher_handle) |ch| {
        var sid_le: [8]u8 = undefined;
        std.mem.writeInt(u64, &sid_le, expected_shard, .little);
        var snap = try ch.snapshotOwned(a);
        defer snap.deinit();
        const ctx = at_rest_cipher.hashContextTag("shard.ckpt", &sid_le);
        var reader = try at_rest_cipher.ZseatStreamReader.initRandom(a, io, f, sz, snap.view(), ctx, ch);
        defer reader.deinit();
        var st = try ShardState.readCheckpointStream(a, &reader);
        errdefer st.deinit();
        try reader.finish();
        if (st.shard_id != expected_shard) return error.WrongShardCheckpoint;
        return st;
    }
    if (sz >= at_rest_cipher.zseat_magic.len) {
        var magic: [at_rest_cipher.zseat_magic.len]u8 = undefined;
        if (try f.readPositionalAll(io, &magic, 0) != magic.len) return error.CorruptShardCheckpoint;
        if (std.mem.eql(u8, &magic, at_rest_cipher.zseat_magic)) {
            return error.MissingEncryptionKey;
        }
    }
    var st = try readCheckpointFromFile(a, io, f, sz);
    errdefer st.deinit();
    if (st.shard_id != expected_shard) return error.WrongShardCheckpoint;
    return st;
}

test "ShardEngine integrates RaftHost + SharedWal O(1) truncation + single BodyStore + HLC snapshot ring + fast restart" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var wal_dir = std.testing.tmpDir(.{});
    defer wal_dir.cleanup();
    var shard_dir = std.testing.tmpDir(.{});
    defer shard_dir.cleanup();

    const voters = [_]t.NodeId{1};
    const gid = raft_host.shardGroup(101);
    const gcfg = raft_host.GroupConfig{
        .timing = .{ .election_min = 4, .election_max = 8, .heartbeat = 1 },
        .limits = .{ .metadata_bytes = 64 * 1024, .cached_bytes = 64 * 1024, .peer_inflight_bytes = 64 * 1024, .message_bytes = 64 * 1024, .pending_reads = 16 },
    };

    var first_ts: hlc.Timestamp = 0;
    var last_ts: hlc.Timestamp = 0;
    {
        var opened = try raft_host.RaftHost.open(a, io, wal_dir.dir, 1, 2048);
        defer opened.recovery.deinit();
        var rh = opened.host;
        defer rh.deinit();
        try rh.addGroup(gid, gcfg, .{ .incoming = &voters }, null);
        try rh.campaign(gid);
        _ = try rh.flushGroupCommit();

        var eng = try ShardEngine.open(a, io, shard_dir.dir, 101, 64 * 1024);
        defer eng.deinit();

        var outcomes: std.ArrayList(ItemOutcome) = .empty;
        defer outcomes.deinit(a);
        var prng = std.Random.DefaultPrng.init(0x11223344);

        for (0..16) |i| {
            var key_buf: [24]u8 = undefined;
            const key = try std.fmt.bufPrint(&key_buf, "k-{d}", .{i});
            var req_buf: [24]u8 = undefined;
            const req = try std.fmt.bufPrint(&req_buf, "r-{d}", .{i});
            var body_buf: [300]u8 = undefined;
            prng.random().bytes(&body_buf);
            body_buf[0] = @truncate(i + 1);
            const cmd = try shard_state.encodeBatch(a, 101, &.{.{
                .op = .put,
                .key = key,
                .request_id = req,
                .request_digest = @splat(@truncate(i + 1)),
                .body = &body_buf,
            }});
            defer cmd.release();
            try rh.propose(gid, cmd);
            _ = try rh.flushGroupCommit();

            for (rh.committed.items) |*c| {
                defer c.deinit();
                outcomes.clearRetainingCapacity();
                try eng.applyCommitted(c.index, c.term, c.commit_ts, c.payload.?.bytes(), &outcomes);
                if (first_ts == 0) first_ts = c.commit_ts;
                last_ts = c.commit_ts;
            }
            rh.committed.clearRetainingCapacity();
        }

        // Snapshot lookup at historical HLC (`first_ts`) and fresh HLC (`last_ts`) both succeed with 0 global barrier!
        try std.testing.expectEqual(@as(u64, 1), eng.snapshotAt(first_ts).ready.live_count);
        try std.testing.expectEqual(@as(u64, 16), eng.snapshotAt(last_ts).ready.live_count);
        // Future HLC returns `.wait` until `advanceClosedTs` runs on idle heartbeat!
        try std.testing.expect(eng.snapshotAt(last_ts + 100) == .wait);
        eng.advanceClosedTs(last_ts + 100);
        try std.testing.expectEqual(@as(u64, 16), eng.snapshotAt(last_ts + 100).ready.live_count);

        // Per-shard checkpoint flushes BodyStore, writes shard.ckpt, AND unlinks sealed SharedWal segments O(1)!
        const segs_before = rh.wal.segments.items.len;
        try std.testing.expect(segs_before >= 2);
        const unlinked = try eng.checkpoint(&rh, &voters);
        try std.testing.expect(unlinked >= 1);
        try std.testing.expect(rh.wal.segments.items.len < segs_before);
    }

    // Reopen ShardEngine cold from disk (`shard.ckpt` + single `BodyStore`) -> O(1) instant restore!
    {
        var reopened = try ShardEngine.open(a, io, shard_dir.dir, 101, 64 * 1024);
        defer reopened.deinit();
        try std.testing.expectEqual(@as(u64, 16), reopened.state.live_count);
        const b0 = (try reopened.readBody(a, "k-0")).?;
        defer a.free(b0);
        try std.testing.expectEqual(@as(u8, 1), b0[0]);
        const b15 = (try reopened.readBody(a, "k-15")).?;
        defer a.free(b15);
        try std.testing.expectEqual(@as(u8, 16), b15[0]);

        // Export a staged streaming snapshot and install onto a brand-new replica node via `prepareStagedSnapshotDir` + `commitStagedSnapshotIntoShardDir`!
        var stage_dir = std.testing.tmpDir(.{});
        defer stage_dir.cleanup();
        const staged_parts = try testStageEngineSnapshot(a, io, &reopened, stage_dir.dir);
        defer a.free(staged_parts);
        _ = try prepareStagedSnapshotDir(a, io, io, stage_dir.dir, 101, staged_parts, null, null, null);
        var replica_dir = std.testing.tmpDir(.{});
        defer replica_dir.cleanup();
        try commitStagedSnapshotIntoShardDir(a, io, stage_dir.dir, replica_dir.dir, 101, staged_parts);
        var replica = try ShardEngine.open(a, io, replica_dir.dir, 101, 64 * 1024);
        defer replica.deinit();
        try std.testing.expectEqual(@as(u64, 16), replica.state.live_count);
        const rb7 = (try replica.readBody(a, "k-7")).?;
        defer a.free(rb7);
        try std.testing.expectEqual(@as(u8, 8), rb7[0]);
    }
}

fn testStageEngineSnapshot(a: A, io: std.Io, eng: *ShardEngine, stage_dir: std.Io.Dir) ![]StagedPartSpec {
    try eng.bodies.flush();
    {
        const sf = try stage_dir.createFile(io, "state.ckpt", .{ .read = true, .truncate = true });
        defer sf.close(io);
        var sink = PlainFileCheckpointSink{ .io = io, .file = sf };
        try eng.state.writeCheckpointStream(a, &sink, .{});
        _ = try sink.finish();
    }
    var live_parts = try eng.state.collectLiveBodyParts(a);
    defer live_parts.deinit(a);
    var pids: std.ArrayList(u32) = .empty;
    defer pids.deinit(a);
    var pit = live_parts.keyIterator();
    while (pit.next()) |pid| try pids.append(a, pid.*);
    std.mem.sort(u32, pids.items, {}, std.sort.asc(u32));

    const specs = try a.alloc(StagedPartSpec, pids.items.len);
    errdefer a.free(specs);
    for (pids.items, specs) |pid, *sp| {
        const sz = eng.bodies.partDiskBytes(pid);
        const canonical = try BodyStore.readCanonicalPartSliceGated(eng.bodies.gate, io, &eng.bodies, a, pid, 0, @intCast(sz), 0, null);
        defer a.free(canonical);
        var sname_buf: [40]u8 = undefined;
        const sname = formatStagedPartFileName(&sname_buf, pid);
        const pf = try stage_dir.createFile(io, sname, .{ .read = true, .truncate = true });
        defer pf.close(io);
        if (canonical.len != 0) try pf.writePositionalAll(io, canonical, 0);
        sp.* = .{ .pid = pid, .total_bytes = sz };
    }
    return specs;
}

test "ZS-355 ShardEngine streaming BRSHARD4 checkpoint roundtrip (plaintext and encrypted) and fail-closed guards" {
    const a = std.testing.allocator;
    const io = std.testing.io;

    const algs = [_]?at_rest_cipher.Algorithm{ null, .xchacha20_poly1305, .aes_256_gcm };
    for (algs, 0..) |alg_opt, ai| {
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();

        var ch_opt: ?*at_rest_cipher.CipherHandle = null;
        defer if (ch_opt) |ch| ch.destroy();
        if (alg_opt) |alg| {
            const dek = at_rest_cipher.ActiveKey{
                .algorithm = alg,
                .key_id = 1,
                .dek = @splat(@as(u8, @intCast(0x61 + ai))),
            };
            ch_opt = try at_rest_cipher.CipherHandle.create(a, io, @splat(0x22), at_rest_cipher.OwnedKeyring.initSingle(a, dek));
        }

        // Write multi-chunk BRSHARD4 (using 1 KiB chunk target across 120 entities -> >10 compressed chunks + >64 KiB encrypted stream!).
        {
            var eng = try ShardEngine.openWithCipherHandle(a, io, tmp.dir, 303, 64 * 1024, ch_opt);
            defer eng.deinit();
            var outcomes: std.ArrayList(ItemOutcome) = .empty;
            defer outcomes.deinit(a);
            var payload_buf: [256]u8 = undefined;
            for (0..120) |i| {
                var kbuf: [48]u8 = undefined;
                const key = std.fmt.bufPrint(&kbuf, "stream-entity-key-{d:0>4}-padding", .{i}) catch unreachable;
                @memset(&payload_buf, @truncate(i + 1));
                outcomes.clearRetainingCapacity();
                const b = try shard_state.encodeBatch(a, 303, &.{.{
                    .op = .put,
                    .key = key,
                    .request_id = "",
                    .request_digest = @splat(0),
                    .body = &payload_buf,
                }});
                defer b.release();
                try eng.state.apply(i + 1, 1, (i + 1) * 1000, b.bytes(), &eng.bodies, &outcomes);
            }
            try eng.bodies.flush();
            _ = try writeCheckpointStreamAtomicOpts(a, io, tmp.dir, 303, &eng.state, ch_opt, .{ .chunk_target_bytes = 1024 });
        }

        // Reopen with matching cipher succeeds and verifies all 120 live entities.
        {
            var reopened = try ShardEngine.openWithCipherHandle(a, io, tmp.dir, 303, 64 * 1024, ch_opt);
            defer reopened.deinit();
            try std.testing.expectEqual(@as(u64, 120), reopened.state.live_count);
            try std.testing.expectEqual(@as(usize, 120), reopened.state.entities.count());
            const b99 = (try reopened.readBody(a, "stream-entity-key-0099-padding")).?;
            defer a.free(b99);
            try std.testing.expectEqual(@as(u8, 100), b99[0]);
        }

        // Fail-closed cross-mode checks:
        if (ch_opt != null) {
            // Opening encrypted checkpoint without key -> MissingEncryptionKey!
            try std.testing.expectError(error.MissingEncryptionKey, ShardEngine.openWithCipherHandle(a, io, tmp.dir, 303, 64 * 1024, null));
            // Opening with wrong key -> AuthenticationFailed!
            const bad_dek = at_rest_cipher.ActiveKey{
                .algorithm = alg_opt.?,
                .key_id = 1,
                .dek = @splat(0xee),
            };
            const bad_ch = try at_rest_cipher.CipherHandle.create(a, io, @splat(0x22), at_rest_cipher.OwnedKeyring.initSingle(a, bad_dek));
            defer bad_ch.destroy();
            try std.testing.expectError(error.AuthenticationFailed, ShardEngine.openWithCipherHandle(a, io, tmp.dir, 303, 64 * 1024, bad_ch));
        } else {
            // Opening plaintext checkpoint with encryption enabled -> PlaintextFileInEncryptedStore!
            const dek = at_rest_cipher.ActiveKey{ .algorithm = .xchacha20_poly1305, .key_id = 1, .dek = @splat(0x77) };
            const enc_ch = try at_rest_cipher.CipherHandle.create(a, io, @splat(0x22), at_rest_cipher.OwnedKeyring.initSingle(a, dek));
            defer enc_ch.destroy();
            try std.testing.expectError(error.PlaintextFileInEncryptedStore, ShardEngine.openWithCipherHandle(a, io, tmp.dir, 303, 64 * 1024, enc_ch));
        }
    }
}

test "ZS-387 plaintext prepareStagedSnapshotDir pre-validates .brb CRC32C before touching live disk files" {
    const a = std.testing.allocator;
    const io = std.testing.io;

    var tmp_src = std.testing.tmpDir(.{});
    defer tmp_src.cleanup();
    var tmp_stage = std.testing.tmpDir(.{});
    defer tmp_stage.cleanup();
    var tmp_dst = std.testing.tmpDir(.{});
    defer tmp_dst.cleanup();

    var outcomes: std.ArrayList(shard_state.ItemOutcome) = .empty;
    defer outcomes.deinit(a);

    // Seed destination with live entity `"alive-before"` so we can prove it survives corrupt staging!
    {
        var dst = try ShardEngine.open(a, io, tmp_dst.dir, 404, 64 * 1024);
        defer dst.deinit();
        const b = try shard_state.encodeBatch(a, 404, &.{.{
            .op = .put,
            .key = "alive-before",
            .request_id = "",
            .request_digest = @splat(0),
            .body = "intact-destination-payload",
        }});
        defer b.release();
        try dst.state.apply(1, 1, 1000, b.bytes(), &dst.bodies, &outcomes);
        _ = try dst.saveCheckpointDisk();
    }

    // Export a valid plaintext staged snapshot from source, then corrupt one byte in the staged `.brb` payload.
    const staged_parts = blk_b: {
        var src = try ShardEngine.open(a, io, tmp_src.dir, 404, 64 * 1024);
        defer src.deinit();
        outcomes.clearRetainingCapacity();
        const b = try shard_state.encodeBatch(a, 404, &.{.{
            .op = .put,
            .key = "incoming-doc",
            .request_id = "",
            .request_digest = @splat(0),
            .body = "incoming-payload-with-crc-check",
        }});
        defer b.release();
        try src.state.apply(2, 1, 2000, b.bytes(), &src.bodies, &outcomes);
        break :blk_b try testStageEngineSnapshot(a, io, &src, tmp_stage.dir);
    };
    defer a.free(staged_parts);

    var sname_buf: [40]u8 = undefined;
    const sname = formatStagedPartFileName(&sname_buf, staged_parts[0].pid);
    {
        const f = try tmp_stage.dir.openFile(io, sname, .{ .mode = .read_write });
        defer f.close(io);
        var last: [1]u8 = undefined;
        try std.testing.expectEqual(@as(usize, 1), try f.readPositionalAll(io, &last, staged_parts[0].total_bytes - 1));
        last[0] ^= 0xFF;
        try f.writePositionalAll(io, &last, staged_parts[0].total_bytes - 1);
    }

    try std.testing.expectError(
        error.CorruptBodyBlock,
        prepareStagedSnapshotDir(a, io, io, tmp_stage.dir, 404, staged_parts, null, null, null),
    );

    // Live destination shard MUST remain untouched and readable!
    var check = try ShardEngine.open(a, io, tmp_dst.dir, 404, 64 * 1024);
    defer check.deinit();
    try std.testing.expectEqual(@as(u64, 1), check.state.live_count);
    const body = (try check.readBody(a, "alive-before")).?;
    defer a.free(body);
    try std.testing.expectEqualStrings("intact-destination-payload", body);
}
