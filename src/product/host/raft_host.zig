//! Per-Shard Multi-Raft Host Engine (`Meta-Raft group=0` + `Shard-Raft group=scope`).
//! Reference: Dragonboat (`b3545c3c`) + TiKV `raftstore` + CockroachDB Multi-Raft.
//!
//! Architecture:
//! - Reuses `consensus/core.zig` (`raft.Node`) verbatim as the per-group state
//!   machine (zero consensus reimplementation!).
//! - **Shared Tick Wheel**: ONE `tickAll()` advances all active Raft groups on
//!   a node (supports 10–1,000+ shard groups with zero per-group threads).
//! - **Shared Group-Commit WAL (`BRWAL005`)**: `flushPending()` drains
//!   `Output.persist` across ALL active Raft groups and commits them in **ONE
//!   `SharedWal.commitBatch` (1 `F_FULLFSYNC`)**, then notifies every group of
//!   durable persistence and releases held outgoing peer messages (`after`).
//! - **Wire Group Multiplexing**: every outgoing `t.Message` carries
//!   `message.group = group_id` and encodes directly through `transport/frame.zig`
//!   over shared per-peer TCP connections.
//! - **HLC `commit_ts` / `closed_ts`**: stamps committed shard mutations with
//!   a 64-bit HLC timestamp and tracks per-replica `closed_ts` so distributed
//!   multi-shard reads obtain consistent snapshots without a single global Raft.
const std = @import("std");
const A = std.mem.Allocator;
const raft = @import("../consensus/core.zig");
const t = @import("../consensus/types.zig");
const frame = @import("../transport/frame.zig");
const shared_wal = @import("../journal/shared_wal.zig");
const hlc = @import("../journal/hlc.zig");
const meta_state = @import("../cluster/meta_state.zig");

/// Maximum applied entries retained in RAM per group before falling back to
/// O(1) `SharedWal.readEntry` disk fetches (prevents unbounded RSS growth).
pub const default_max_cached_entries: usize = 64;
/// Maximum total applied payload bytes retained in RAM per group (4 MiB) so
/// large bulk ingest batches never pin tens of MiB per shard in RAM.
pub const default_max_cached_bytes: usize = 4 * 1024 * 1024;

pub const shard_group_bit: t.GroupId = @as(t.GroupId, 1) << 63;
pub inline fn shardGroup(scope: u64) t.GroupId {
    return shard_group_bit | scope;
}
pub inline fn groupScope(group: t.GroupId) u64 {
    return group & ~shard_group_bit;
}

pub const CommittedEntry = struct {
    group: t.GroupId,
    index: u64,
    term: u64,
    commit_ts: hlc.Timestamp,
    payload: ?*t.Buffer,

    pub fn deinit(self: *CommittedEntry) void {
        if (self.payload) |p| p.release();
        self.payload = null;
    }
};

pub const OutboundMessage = struct {
    turn: t.Turn,
    message: t.Message,

    pub fn deinit(self: *OutboundMessage) void {
        self.turn.deinit();
        self.* = undefined;
    }
};

pub const GroupConfig = struct {
    timing: raft.Timing,
    limits: raft.Limits,
    seed: u64 = 1,
    /// Optional durable state-machine `applied_index` recovered from `shard.ckpt` /
    /// `meta.ckpt`. Because WAL entries are fsynced before commit while pure
    /// `hard.commit` advances may be buffered, recovery raises `hard.commit` and
    /// `applied` up to `@min(known_applied, log_last)` so reboot never bricks on
    /// `error.UnexpectedCompletion` (`ZS-365`).
    known_applied: u64 = 0,
};

/// One Raft group hosted inside `RaftHost` (`group=0` Meta-Raft or `group=scope` Shard-Raft).
pub const GroupReplica = struct {
    group: t.GroupId,
    core: raft.Core,
    /// In-memory durable log store backing `fetch` / `apply` for this group.
    entries: std.AutoHashMapUnmanaged(u64, t.Entry) = .empty,
    /// Outgoing messages waiting on a specific persist `id` before wire send.
    held_sends: std.ArrayList(HeldSend) = .empty,
    /// Latest applied log index.
    applied_index: u64 = 0,
    /// Latest HLC commit timestamp observed on this shard.
    last_commit_ts: hlc.Timestamp = 0,
    /// Per-shard closed HLC watermark maintained inline on the replica (`ZS-366`).
    closed_ts: hlc.Timestamp = 0,
    /// Last `F_FULLFSYNC`-durable Raft hard state (`term`, `vote`).
    durable_term: u64 = 0,
    durable_vote: t.NodeId = 0,
    /// Unapplied `BRSHDFRZ` freeze barriers in this replica's log tail (`> applied_index`)
    /// tracked in RAM so `isShardProposalFrozenLocked` is O(1) with zero disk WAL I/O (`ZS-372`).
    pending_freezes: std.ArrayListUnmanaged(PendingFreeze) = .empty,
    /// Bounded monotonic awake deadline pausing elections/steps during atomic `"BKIN"` restore cutover.
    paused_until_ns: i96 = 0,

    const PendingFreeze = struct {
        index: u64,
        shard_id: u64,
        frozen: bool,
    };

    fn parseFreezeBarrier(entry: t.Entry) ?struct { shard_id: u64, frozen: bool } {
        if (entry.kind != .command) return null;
        const p = entry.payload orelse return null;
        const body = unwrapTimestamp(p.bytes()).body;
        if (body.len != 25 or !std.mem.eql(u8, body[0..8], "BRSHDFRZ")) return null;
        const frozen_b = body[16];
        if (frozen_b > 1) return null;
        return .{
            .shard_id = std.mem.readInt(u64, body[8..16], .little),
            .frozen = frozen_b != 0,
        };
    }

    fn truncatePendingFreezes(self: *GroupReplica, from_index: u64) void {
        var keep: usize = 0;
        for (self.pending_freezes.items) |pf| {
            if (pf.index < from_index) {
                self.pending_freezes.items[keep] = pf;
                keep += 1;
            }
        }
        self.pending_freezes.items.len = keep;
    }

    fn pruneAppliedFreezes(self: *GroupReplica, through_index: u64) void {
        var keep: usize = 0;
        for (self.pending_freezes.items) |pf| {
            if (pf.index > through_index) {
                self.pending_freezes.items[keep] = pf;
                keep += 1;
            }
        }
        self.pending_freezes.items.len = keep;
    }

    fn recordPendingFreezeAssumeCapacity(self: *GroupReplica, index: u64, shard_id: u64, frozen: bool) void {
        for (self.pending_freezes.items) |*pf| {
            if (pf.index == index) {
                pf.shard_id = shard_id;
                pf.frozen = frozen;
                return;
            }
        }
        var pos = self.pending_freezes.items.len;
        self.pending_freezes.appendAssumeCapacity(.{ .index = index, .shard_id = shard_id, .frozen = frozen });
        while (pos > 0 and self.pending_freezes.items[pos - 1].index > index) : (pos -= 1) {
            std.mem.swap(PendingFreeze, &self.pending_freezes.items[pos - 1], &self.pending_freezes.items[pos]);
        }
    }

    const HeldSend = struct {
        after: u64,
        turn: t.Turn,
        message: t.Message,

        fn deinit(self: *HeldSend) void {
            self.turn.deinit();
            self.* = undefined;
        }
    };

    fn deinit(self: *GroupReplica, a: A) void {
        self.pending_freezes.deinit(a);
        for (self.held_sends.items) |*h| h.deinit();
        self.held_sends.deinit(a);
        var it = self.entries.valueIterator();
        while (it.next()) |e| {
            var copy = e.*;
            copy.deinit();
        }
        self.entries.deinit(a);
        self.core.deinit();
        self.* = undefined;
    }
};

/// Replicated leader HLC timestamp envelope for shard Raft entries (`BRTS0001`
/// + `u64` little-endian `leader_ts` + inner payload). Ensures leader, all RF=3
/// followers, and crash recovery apply the EXACT same `commit_ts`!
pub const ts_envelope_magic = "BRTS0001";

pub fn wrapTimestamp(a: A, ts: hlc.Timestamp, payload: *const t.Buffer) !*t.Buffer {
    const raw = payload.bytes();
    var out = try t.Buffer.output(a, ts_envelope_magic.len + 8 + raw.len);
    errdefer out.deinit();
    const dst = out.bytes();
    @memcpy(dst[0..ts_envelope_magic.len], ts_envelope_magic);
    std.mem.writeInt(u64, dst[ts_envelope_magic.len..][0..8], ts, .little);
    @memcpy(dst[ts_envelope_magic.len + 8 ..], raw);
    const finished = out.finish();
    if (payload.walTail()) |tail| {
        finished.attachWalTail(@intCast(ts_envelope_magic.len + 8 + tail.offset), @constCast(tail.compressed)) catch {};
    }
    return finished;
}

pub fn unwrapTimestamp(raw: []const u8) struct { ts: ?hlc.Timestamp, body: []const u8 } {
    if (raw.len >= ts_envelope_magic.len + 8 and std.mem.eql(u8, raw[0..ts_envelope_magic.len], ts_envelope_magic)) {
        const ts = std.mem.readInt(u64, raw[ts_envelope_magic.len..][0..8], .little);
        return .{ .ts = ts, .body = raw[ts_envelope_magic.len + 8 ..] };
    }
    return .{ .ts = null, .body = raw };
}

pub const PendingInstall = struct {
    group: t.GroupId,
    snapshot: t.Snapshot,
    from_leader: t.NodeId,

    pub fn deinit(self: *PendingInstall, a: A) void {
        self.snapshot.configuration.deinit(a);
        self.* = undefined;
    }
};

/// Multi-Raft Host running on one cluster node: owns `SharedWal` (`BRWAL005`),
/// `hlc.Clock`, and all local `GroupReplica`s.
pub const RaftHost = struct {
    allocator: A,
    node_id: t.NodeId,
    wal: shared_wal.SharedWal,
    clock: hlc.Clock = .{},
    groups: std.AutoHashMapUnmanaged(t.GroupId, *GroupReplica) = .empty,
    /// Pending persists queued from the current turn batch awaiting ONE shared fsync.
    pending_persists: std.ArrayList(PendingPersist) = .empty,
    /// Ready-to-send peer messages (already unblocked by durable WAL fsync).
    outbox: std.ArrayList(OutboundMessage) = .empty,
    /// Maximum applied entries kept resident in RAM per group.
    max_cached_entries: usize = default_max_cached_entries,
    /// Maximum applied payload bytes kept resident in RAM per group.
    max_cached_bytes: usize = default_max_cached_bytes,
    /// Newly committed entries ready for shard state-machine application.
    committed: std.ArrayList(CommittedEntry) = .empty,
    /// Pending follower snapshot installations requested by `Core` (`.install`).
    pending_installs: std.ArrayList(PendingInstall) = .empty,
    /// Shard groups whose on-demand `ReadIndex` quorum heartbeat completed (`.read_ready`).
    ready_read_groups: std.ArrayList(t.GroupId) = .empty,
    next_read_id: u64 = 1,

    const PendingPersist = struct {
        turn: t.Turn,
        record: t.Persist,

        fn deinit(self: *PendingPersist) void {
            self.turn.deinit();
            self.* = undefined;
        }
    };

    pub const Opened = struct { host: RaftHost, recovery: shared_wal.Recovery };

    pub fn open(a: A, io: std.Io, dir: std.Io.Dir, node_id: t.NodeId, segment_bytes: u64) !Opened {
        return openWithCipher(a, io, dir, node_id, segment_bytes, null);
    }

    pub fn openWithCipher(
        a: A,
        io: std.Io,
        dir: std.Io.Dir,
        node_id: t.NodeId,
        segment_bytes: u64,
        cipher: ?*@import("../storage/at_rest_cipher.zig").CipherHandle,
    ) !Opened {
        var opened = try shared_wal.SharedWal.openWithCipher(a, io, dir, segment_bytes, cipher);
        errdefer opened.wal.deinit();
        errdefer opened.recovery.deinit();
        return .{
            .host = .{
                .allocator = a,
                .node_id = node_id,
                .wal = opened.wal,
                .clock = .{ .io = io },
            },
            .recovery = opened.recovery,
        };
    }

    pub fn deinit(self: *RaftHost) void {
        for (self.pending_persists.items) |*p| p.deinit();
        self.pending_persists.deinit(self.allocator);
        for (self.outbox.items) |*m| m.deinit();
        self.outbox.deinit(self.allocator);
        for (self.committed.items) |*c| c.deinit();
        self.committed.deinit(self.allocator);
        for (self.pending_installs.items) |*pi| pi.deinit(self.allocator);
        self.pending_installs.deinit(self.allocator);
        self.ready_read_groups.deinit(self.allocator);
        var it = self.groups.valueIterator();
        while (it.next()) |gp| {
            gp.*.deinit(self.allocator);
            self.allocator.destroy(gp.*);
        }
        self.groups.deinit(self.allocator);
        self.wal.deinit();
        self.* = undefined;
    }

    /// Mount a Raft group (`group = 0` for Meta-Raft, `group = scope` for Shard-Raft),
    /// optionally restoring its durable state from `recovered`.
    pub fn addGroup(
        self: *RaftHost,
        group: t.GroupId,
        config: GroupConfig,
        initial_cfg: t.Configuration,
        recovered: ?*const shared_wal.RecoveredGroup,
    ) !void {
        if (self.groups.contains(group)) return error.DuplicateGroup;
        const rep = try self.allocator.create(GroupReplica);
        errdefer self.allocator.destroy(rep);

        var restored_entries: std.ArrayList(t.Entry) = .empty;
        defer {
            for (restored_entries.items) |*e| e.deinit();
            restored_entries.deinit(self.allocator);
        }

        var hard: t.HardState = .{};
        var snap: ?t.Snapshot = null;
        var cfg: t.Configuration = initial_cfg;
        var cfg_owned: ?t.Configuration = null;
        defer if (cfg_owned) |*owned| owned.deinit(self.allocator);

        if (recovered) |rg| {
            hard = rg.hard;
            if (rg.snapshot) |s| {
                snap = s;
                cfg = s.configuration;
            }
            const log_last: u64 = @max(rg.last_index, if (snap) |s| s.index else 0);
            const committed_floor: u64 = @min(config.known_applied, log_last);
            if (committed_floor > hard.commit) hard.commit = committed_floor;

            var idx: u64 = rg.first_index;
            while (idx <= rg.last_index) : (idx += 1) {
                if (rg.entries.get(idx)) |e| {
                    {
                        var cloned = try e.clone();
                        errdefer cloned.deinit();
                        try restored_entries.append(self.allocator, cloned);
                    }
                    if (e.kind == .configuration and e.index <= hard.commit) {
                        const p = e.payload orelse return error.CorruptLog;
                        var r = @import("../codec.zig").Reader{ .bytes = p.bytes() };
                        var decoded_cfg = try r.config(self.allocator);
                        errdefer decoded_cfg.deinit(self.allocator);
                        try r.end();
                        if (cfg_owned) |*old| old.deinit(self.allocator);
                        cfg_owned = decoded_cfg;
                        cfg = cfg_owned.?;
                    }
                }
            }
        }

        const snap_index: u64 = if (snap) |s| s.index else 0;
        const init_applied: u64 = @max(snap_index, @min(config.known_applied, hard.commit));

        // Capture any unapplied `BRSHDFRZ` entries BEFORE `cached_bytes` payload eviction
        // so `effectiveFreezeTail` stays O(1) in RAM with zero disk WAL reads after boot (`ZS-372`).
        var boot_freezes: std.ArrayListUnmanaged(GroupReplica.PendingFreeze) = .empty;
        errdefer boot_freezes.deinit(self.allocator);
        for (restored_entries.items) |e| {
            if (e.index <= init_applied) continue;
            if (GroupReplica.parseFreezeBarrier(e)) |fb| {
                try boot_freezes.append(self.allocator, .{
                    .index = e.index,
                    .shard_id = fb.shard_id,
                    .frozen = fb.frozen,
                });
            }
        }

        // Ensure recovered in-RAM payloads fit inside `config.limits.cached_bytes` by
        // evicting oldest non-configuration payloads first (they remain durable on
        // disk in `SharedWal` and are fetched on demand on `.apply` / `.fetch`;
        // `.configuration` payloads are always retained so `Core.appliedThrough`
        // never hits `error.LogUnavailable`).
        {
            var cached_total: usize = 0;
            for (restored_entries.items) |e| {
                if (e.payload) |p| cached_total +|= p.bytes().len;
            }
            var ei: usize = 0;
            while (cached_total > config.limits.cached_bytes and ei < restored_entries.items.len) : (ei += 1) {
                if (restored_entries.items[ei].kind == .configuration) continue;
                if (restored_entries.items[ei].payload) |p| {
                    cached_total -|= p.bytes().len;
                    p.release();
                    restored_entries.items[ei].payload = null;
                }
            }
        }

        const core_rec = raft.Recovered{
            .hard = hard,
            .entries = restored_entries.items,
            .configuration = cfg,
            .applied = init_applied,
            .snapshot = snap,
        };
        // Diversify default initial election RNG seed per (node_id, group) so
        // cold-boot voters do not pick identical election deadlines.
        const eff_seed: u64 = if (config.seed <= 1) blk: {
            var x: u64 = (self.node_id *% 0x9E3779B97F4A7C15) ^ (group *% 0xBF58476D1CE4E5B9) ^ 0x94D049BB133111EB;
            x = (x ^ (x >> 30)) *% 0xBF58476D1CE4E5B9;
            x = (x ^ (x >> 27)) *% 0x94D049BB133111EB;
            x = x ^ (x >> 31);
            break :blk if (x == 0) 1 else x;
        } else config.seed;
        var core = try raft.Core.init(self.allocator, self.node_id, core_rec, config.timing, config.limits, eff_seed);
        var core_owned = true;
        errdefer if (core_owned) core.deinit();

        rep.* = .{
            .group = group,
            .core = core,
            .applied_index = init_applied,
            .durable_term = hard.term,
            .durable_vote = hard.vote,
            .pending_freezes = boot_freezes,
        };
        core_owned = false;
        boot_freezes = .empty;
        errdefer rep.deinit(self.allocator);
        // Only populate `rep.entries` with payload-resident entries (or `.noop`).
        // Evicted entries stay off-RAM so `.fetch` and `.apply` transparently read
        // their full payload from `SharedWal` instead of observing `payload == null`.
        for (restored_entries.items) |e| {
            if (e.kind == .noop or e.payload != null) {
                var cloned = try e.clone();
                errdefer cloned.deinit();
                try rep.entries.put(self.allocator, e.index, cloned);
            }
        }
        try self.groups.put(self.allocator, group, rep);
    }

    pub fn groupRole(self: *const RaftHost, group: t.GroupId) ?t.Role {
        const rep = self.groups.get(group) orelse return null;
        return rep.core.role;
    }

    pub fn groupLeader(self: *const RaftHost, group: t.GroupId) t.NodeId {
        const rep = self.groups.get(group) orelse return 0;
        return rep.core.leader;
    }

    pub fn groupCount(self: *const RaftHost) usize {
        return self.groups.count();
    }

    /// O(1) RAM check of effective freeze state across a leader's unapplied Raft log tail
    /// `(applied_index .. log.last()]` with zero disk WAL I/O (`ZS-372`).
    pub fn effectiveFreezeTail(self: *const RaftHost, group: t.GroupId, shard_id: u64, base_fenced: bool) bool {
        const rep = self.groups.get(group) orelse return base_fenced;
        if (rep.core.role != .leader) return base_fenced;
        const last = rep.core.log.last();
        if (last <= rep.applied_index) return base_fenced;
        var eff = base_fenced;
        for (rep.pending_freezes.items) |pf| {
            if (pf.index > rep.applied_index and pf.index <= last and pf.shard_id == shard_id) {
                eff = pf.frozen;
            }
        }
        return eff;
    }

    pub fn shardClosed(self: *const RaftHost, group: t.GroupId) hlc.Timestamp {
        const rep = self.groups.get(group) orelse return 0;
        return rep.closed_ts;
    }

    pub fn closedTimestamp(self: *const RaftHost) hlc.Timestamp {
        var min_ts: hlc.Timestamp = std.math.maxInt(hlc.Timestamp);
        var found = false;
        var it = self.groups.valueIterator();
        while (it.next()) |gp| {
            if (gp.*.group == t.meta_group) continue;
            found = true;
            if (gp.*.closed_ts < min_ts) min_ts = gp.*.closed_ts;
        }
        return if (found) min_ts else 0;
    }

    pub fn setGroupRestorePause(self: *RaftHost, group: t.GroupId, until_ns: i96) void {
        if (self.groups.get(group)) |rep| {
            rep.paused_until_ns = until_ns;
        }
    }

    /// Propose a batch of command payloads on `group` in one Raft turn (leader only).
    /// Group 0 (`Meta-Raft`) hard-rejects non-`BRMETA01` payloads (`DataOnMetaGroupForbidden`).
    /// Shard groups replicate the leader's exact HLC `commit_ts` inside `BRTS0001`!
    pub fn proposeBatch(self: *RaftHost, group: t.GroupId, payloads: []const *const t.Buffer) !void {
        if (payloads.len == 0) return;
        if (group == t.meta_group) {
            for (payloads) |p| {
                if (!meta_state.isControlPayload(p.bytes())) return error.DataOnMetaGroupForbidden;
            }
            const rep = self.groups.get(group) orelse return error.UnknownGroup;
            if (rep.core.role != .leader) return error.NotLeader;
            var turn = try rep.core.step(.{ .propose = payloads });
            try self.consumeTurn(rep, &turn);
            return;
        }
        const rep = self.groups.get(group) orelse return error.UnknownGroup;
        if (rep.paused_until_ns != 0) {
            if (self.clock.io) |io| {
                if (std.Io.Clock.awake.now(io).nanoseconds < rep.paused_until_ns) return error.TopologyFrozen;
            }
        }
        if (rep.core.role != .leader) return error.NotLeader;
        // Before minting new HLC timestamps on this leader, ensure our local HLC
        // advances past committed/closed watermarks AND any unapplied prior-term
        // log entries' embedded `BRTS0001` timestamps (`ZS-365`).
        if (rep.last_commit_ts != 0) _ = try self.clock.observeCommitted(rep.last_commit_ts);
        if (rep.closed_ts != 0) _ = try self.clock.observeCommitted(rep.closed_ts);
        const log_last = rep.core.log.last();
        if (log_last > rep.applied_index and (rep.core.log.term(rep.applied_index) orelse 0) < rep.core.hard.term) {
            var idx = rep.applied_index + 1;
            while (idx <= log_last) : (idx += 1) {
                if ((rep.core.log.term(idx) orelse 0) >= rep.core.hard.term) break;
                var disk_ent: ?t.Entry = null;
                defer if (disk_ent) |*de| de.deinit();
                const ent_opt: ?t.Entry = blk_ent: {
                    if (rep.entries.get(idx)) |e| {
                        if (e.kind == .noop or e.payload != null) break :blk_ent e;
                    }
                    if (rep.core.log.at(idx) catch null) |le| {
                        if (le.kind == .noop or le.payload != null) break :blk_ent le.*;
                    }
                    if (try self.wal.readEntry(self.allocator, group, idx)) |de| {
                        disk_ent = de;
                        break :blk_ent de;
                    }
                    break :blk_ent null;
                };
                if (ent_opt) |ent| {
                    if (ent.kind == .command) {
                        const p = ent.payload orelse return error.CorruptLog;
                        if (unwrapTimestamp(p.bytes()).ts) |ets| {
                            _ = try self.clock.observeCommitted(ets);
                        }
                    }
                } else {
                    const meta_ent = rep.core.log.at(idx) catch return error.CorruptLog;
                    if (meta_ent.kind == .command) return error.CorruptLog;
                }
            }
        }
        const wrapped = try self.allocator.alloc(*t.Buffer, payloads.len);
        var made: usize = 0;
        defer {
            for (wrapped[0..made]) |b| b.release();
            self.allocator.free(wrapped);
        }
        const ptrs = try self.allocator.alloc(*const t.Buffer, payloads.len);
        defer self.allocator.free(ptrs);
        for (payloads, 0..) |p, i| {
            const ts = try self.clock.now();
            wrapped[i] = try wrapTimestamp(self.allocator, ts, p);
            ptrs[i] = wrapped[i];
            made += 1;
        }
        var turn = try rep.core.step(.{ .propose = ptrs });
        try self.consumeTurn(rep, &turn);
    }

    /// True iff `group` is a current-term leader that has already committed an
    /// entry in its current term (guaranteeing prior-term HLCs were observed) and
    /// has zero uncommitted/unapplied proposals in flight (`ZS-365`).
    pub fn canAdvanceClosedTs(self: *const RaftHost, group: t.GroupId) bool {
        const rep = self.groups.get(group) orelse return false;
        if (rep.core.role != .leader) return false;
        const commit_term = rep.core.log.term(rep.core.hard.commit) orelse return false;
        if (commit_term != rep.core.hard.term) return false;
        const last = rep.core.log.last();
        if (rep.core.applied < last or rep.applied_index < last) return false;
        for (self.committed.items) |ce| {
            if (ce.group == group) return false;
        }
        return true;
    }

    /// Issue an on-demand Raft `ReadIndex` quorum heartbeat for `group` (`ZS-446`).
    /// For a sole-voter (`RF=1`) leader, `Core` confirms quorum immediately in the
    /// same turn with zero network I/O and zero fsync; for multi-voter (`RF=3`)
    /// leaders, queues empty heartbeat `AppendEntries` into `outbox` and coalesces
    /// concurrent `.fresh` readers onto the in-flight heartbeat.
    pub fn requestReadFence(self: *RaftHost, group: t.GroupId) !bool {
        const rep = self.groups.get(group) orelse return false;
        if (!self.canAdvanceClosedTs(group)) return false;
        if (rep.core.reads.items.len != 0) return true;
        const rid = self.next_read_id;
        self.next_read_id +%= 1;
        if (self.next_read_id == 0) self.next_read_id = 1;
        var turn = rep.core.step(.{ .read = rid }) catch return false;
        try self.consumeTurn(rep, &turn);
        return true;
    }

    /// Drive ONE logical tick across all mounted Raft groups on this node
    /// (shared tick wheel — O(groups), zero per-group threads) and advance
    /// idle shard leaders' HLC `closed_ts` so distributed reads never stall.
    /// Per-group errors are isolated so one failing group never starves heartbeats
    /// or elections on sibling groups (including Meta-Raft).
    pub fn tickAll(self: *RaftHost, now: u64, entropy: u64) !void {
        const awake_now: i96 = if (self.clock.io) |io| std.Io.Clock.awake.now(io).nanoseconds else 0;
        var first_err: ?anyerror = null;
        var it = self.groups.valueIterator();
        while (it.next()) |gp| {
            const rep = gp.*;
            if (rep.paused_until_ns != 0 and awake_now < rep.paused_until_ns) continue;
            var turn = rep.core.step(.{ .deadline = .{ .now = now, .entropy = entropy } }) catch |err| {
                if (first_err == null) first_err = err;
                continue;
            };
            self.consumeTurn(rep, &turn) catch |err| {
                if (first_err == null) first_err = err;
                continue;
            };
            if (rep.group != t.meta_group and self.canAdvanceClosedTs(rep.group)) {
                const ts = self.clock.now() catch |err| {
                    if (first_err == null) first_err = err;
                    continue;
                };
                if (ts > rep.closed_ts) rep.closed_ts = ts;
            }
        }
        if (first_err) |err| return err;
    }

    /// Returns true if `group` currently has any unpersisted Raft `Persist`
    /// records queued in `self.pending_persists` (e.g. awaiting group commit or
    /// retrying after transient `ENOSPC`).
    pub fn hasPendingPersistFor(self: *const RaftHost, group: t.GroupId) bool {
        for (self.pending_persists.items) |p| {
            if (p.record.group == group) return true;
        }
        return false;
    }

    /// Compact `group` through `snapshot.index` after a durable shard/meta
    /// checkpoint: trims `Core.log`, flushes the snapshot + latest `HardState`
    /// durably into the active WAL segment FIRST, drops resident `rep.entries`,
    /// and then triggers O(1) `SharedWal` sealed-segment deletion.
    pub fn compactGroup(self: *RaftHost, group: t.GroupId, snapshot: t.Snapshot) !usize {
        const rep = self.groups.get(group) orelse return error.UnknownGroup;
        // Flush any already-queued WAL batch BEFORE stepping `.checkpoint` so
        // repeated background checkpoints during prolonged `ENOSPC` never append
        // unbounded duplicate checkpoint `PendingPersist` records (`[R2-H2]`).
        if (self.pending_persists.items.len != 0) {
            _ = self.flushGroupCommit() catch |err| {
                if (err == error.NoSpaceLeft or err == error.JournalSpaceExhausted) {
                    _ = self.wal.reclaimPrefix(&self.wal.compacted_by_group) catch 0;
                }
                return err;
            };
        }
        var turn = try rep.core.step(.{ .checkpoint = snapshot });
        try self.consumeTurn(rep, &turn);
        // MUST durably persist the snapshot + HardState into the active WAL segment
        // BEFORE unlinking older sealed segments (prevents LogGap / HardState loss!).
        // If disk space is exhausted, still run zero-write `reclaimPrefix` so any
        // already-compacted sealed WAL segments can unlink immediately.
        _ = self.flushGroupCommit() catch |err| {
            if (err == error.NoSpaceLeft or err == error.JournalSpaceExhausted) {
                _ = self.wal.reclaimPrefix(&self.wal.compacted_by_group) catch 0;
            }
            return err;
        };
        self.evictEntriesThrough(rep, snapshot.index);
        return self.wal.compactGroup(group, snapshot.index);
    }

    /// Re-persist an idle group's latest `HardState` (and `available_snapshot` if any)
    /// into the active WAL segment so older sealed segments can unlink safely without
    /// ever losing this group's durable `term`/`vote`/`snapshot`.
    pub fn refreshGroupHardState(self: *RaftHost, group: t.GroupId) !void {
        // NEVER bypass `pending_persists` to write a newer `hard.commit` ahead of
        // unpersisted log entries (would cause `InvalidRecovery` on crash restart).
        if (self.hasPendingPersistFor(group)) return;
        const rep = self.groups.get(group) orelse return;
        const rec = t.Persist{
            .group = group,
            .id = rep.core.persist_sequence,
            .hard = rep.core.hard,
            .snapshot = rep.core.available_snapshot,
            .entries = &.{},
        };
        try self.wal.commitBatch(&.{rec});
        rep.durable_term = rep.core.hard.term;
        rep.durable_vote = rep.core.hard.vote;
    }

    /// Re-persist tiny `(HardState, available_snapshot)` pins for all mounted groups
    /// without pending WAL persists into the active WAL segment in ONE `commitBatch`,
    /// optionally rolling an oversized fully-compacted active segment first, and
    /// unlink all reclaimable sealed WAL segments.
    pub fn reclaimWalSegments(self: *RaftHost, force_roll_active: bool) !usize {
        if (force_roll_active and self.pending_persists.items.len == 0 and self.wal.active_offset >= 4096 and self.wal.segments.items.len != 0) {
            const active_seg = &self.wal.segments.items[self.wal.segments.items.len - 1];
            var all_compacted = true;
            var it = active_seg.group_max_index.iterator();
            while (it.next()) |kv| {
                const compacted = self.wal.compacted_by_group.get(kv.key_ptr.*) orelse 0;
                if (kv.value_ptr.* > compacted) {
                    all_compacted = false;
                    break;
                }
            }
            if (all_compacted) {
                _ = self.wal.forceRollSegment() catch |err| {
                    if (err != error.NoSpaceLeft and err != error.JournalSpaceExhausted) return err;
                };
            }
        }

        if (self.wal.segments.items.len <= 1) return 0;

        const active_sid = self.wal.active_segment_id;
        var records: std.ArrayList(t.Persist) = .empty;
        defer records.deinit(self.allocator);
        var git = self.groups.iterator();
        while (git.next()) |kv| {
            const gid = kv.key_ptr.*;
            // Never commit a group's `rep.core.hard` bypassing `pending_persists`
            // (prevents persisting `hard.commit > durable_log_last`).
            if (self.hasPendingPersistFor(gid)) continue;
            const rep = kv.value_ptr.*;
            const hard_pinned_old = if (self.wal.latest_hard_seg.get(gid)) |s| s != active_sid else false;
            const snap_pinned_old = if (self.wal.latest_snap_seg.get(gid)) |s| s != active_sid else false;
            if (hard_pinned_old or snap_pinned_old) {
                try records.append(self.allocator, .{
                    .group = gid,
                    .id = rep.core.persist_sequence,
                    .hard = rep.core.hard,
                    .snapshot = rep.core.available_snapshot,
                    .entries = &.{},
                });
            }
        }
        if (records.items.len != 0) {
            self.wal.commitBatch(records.items) catch |err| {
                if (err == error.NoSpaceLeft or err == error.JournalSpaceExhausted) {
                    return self.wal.reclaimPrefix(&self.wal.compacted_by_group);
                }
                return err;
            };
            for (records.items) |rec| {
                if (self.groups.get(rec.group)) |rep| {
                    rep.durable_term = rec.hard.term;
                    rep.durable_vote = rec.hard.vote;
                }
            }
        }
        return self.wal.reclaimPrefix(&self.wal.compacted_by_group);
    }

    /// Adopt an external authoritative recovery snapshot (`BRSHDSB1`) for a fenced
    /// non-leader replica, preserving Raft election safety (`term` monotonic, never
    /// double-voting in the same term, `commit` monotonic), durably persisting the
    /// new `(HardState, Snapshot)` to `SharedWal`, rebuilding `rep.core` cleanly at
    /// `snapshot.index`, and compacting superseded WAL entries.
    pub fn adoptRecoveredSnapshot(self: *RaftHost, group: t.GroupId, snapshot: t.Snapshot) !usize {
        return self.adoptSnapshotImpl(group, snapshot, false);
    }

    /// Install an operator-authorized restored backup snapshot (`ZS-295`) onto an
    /// existing local Raft group (leader, candidate, or follower) at monotonic
    /// `snapshot.index > commit` and `snapshot.term > hard.term`, persisting
    /// `(HardState, Snapshot, truncate_from)` to `SharedWal` and resetting `leader = 0`
    /// so restored voters cleanly elect a fresh leader at the restored epoch.
    pub fn installRestoredGroupSnapshot(self: *RaftHost, group: t.GroupId, snapshot: t.Snapshot) !usize {
        return self.adoptSnapshotImpl(group, snapshot, true);
    }

    fn adoptSnapshotImpl(self: *RaftHost, group: t.GroupId, snapshot: t.Snapshot, allow_leader_reset: bool) !usize {
        const rep = self.groups.get(group) orelse return error.UnknownGroup;
        if (!allow_leader_reset and rep.core.role == .leader) return error.StillLeader;
        if (snapshot.index < rep.core.hard.commit or snapshot.index < rep.applied_index) {
            return error.RecoverySnapshotStale;
        }
        try snapshot.configuration.validate();

        const min_term = if (allow_leader_reset) rep.core.hard.term + 1 else rep.core.hard.term;
        const new_term = @max(min_term, snapshot.term);
        const new_vote: t.NodeId = if (new_term > rep.core.hard.term) 0 else rep.core.hard.vote;
        const new_hard = t.HardState{
            .term = new_term,
            .vote = new_vote,
            .commit = snapshot.index,
        };
        const next_seq = rep.core.persist_sequence + 1;

        // Build replacement Core in memory first so OOM never leaves half-mutated state.
        var seed: u64 = (self.node_id *% 0x9E3779B97F4A7C15) ^ (group *% 0xBF58476D1CE4E5B9) ^ (snapshot.index *% 0x94D049BB133111EB);
        if (seed == 0) seed = 1;
        var new_core = try raft.Core.init(
            self.allocator,
            self.node_id,
            .{
                .persist_sequence = next_seq,
                .hard = new_hard,
                .entries = &.{},
                .configuration = snapshot.configuration,
                .applied = snapshot.index,
                .snapshot = snapshot,
            },
            rep.core.timing,
            rep.core.limits,
            seed,
        );
        var new_core_owned = true;
        errdefer if (new_core_owned) new_core.deinit();
        try new_core.setTime(rep.core.now);
        // Re-arm election/heartbeat timers relative to `rep.core.now` (`Core.init`
        // armed them from `now = 0`), preventing an immediate spurious campaign on
        // the very next `tickAll()` right after snapshot recovery!
        new_core.election_due = rep.core.now +| rep.core.timing.election_max;
        new_core.heartbeat_due = rep.core.now +| rep.core.timing.heartbeat;
        for (rep.core.progress.items) |old_p| {
            if (old_p.online) {
                if (new_core.progressFor(old_p.id)) |np| np.online = true;
            }
        }
        new_core.leader = if (allow_leader_reset) 0 else rep.core.leader;

        // Durably persist `(HardState, Snapshot)` + `truncate_from` to `SharedWal`
        // BEFORE swapping live Core so any stale uncommitted suffix > `snapshot.index`
        // is discarded identically in live memory and on crash recovery.
        const persist_rec = t.Persist{
            .group = group,
            .id = next_seq,
            .hard = new_hard,
            .truncate_from = snapshot.index + 1,
            .snapshot = snapshot,
            .entries = &.{},
        };
        try self.wal.commitBatch(&.{persist_rec});

        // Purge any queued stale records belonging to `group` from `pending_persists`,
        // `committed`, `pending_installs`, `outbox`, `held_sends`, and resident `entries`.
        self.purgeGroupQueues(group, snapshot.index);
        for (rep.held_sends.items) |*hs| hs.deinit();
        rep.held_sends.clearRetainingCapacity();
        self.evictEntriesThrough(rep, std.math.maxInt(u64));

        rep.core.deinit();
        rep.core = new_core;
        new_core_owned = false;
        rep.applied_index = snapshot.index;
        rep.pending_freezes.clearRetainingCapacity();
        rep.durable_term = new_hard.term;
        rep.durable_vote = new_hard.vote;

        return self.wal.compactGroup(group, snapshot.index);
    }

    /// Notify `Core` that a `.install` follower snapshot has been durably installed
    /// into local shard/meta storage, unblocking `apply`, `vote`, and `campaign`.
    pub fn completeInstall(self: *RaftHost, group: t.GroupId, snapshot_index: u64) !void {
        const rep = self.groups.get(group) orelse return error.UnknownGroup;
        const matched = if (rep.core.pending_snapshot) |ps| ps.index == snapshot_index else false;
        var turn = try rep.core.step(.{ .snapshot_applied = snapshot_index });
        try self.consumeTurn(rep, &turn);
        if (matched) {
            if (snapshot_index > rep.applied_index) rep.applied_index = snapshot_index;
            rep.pruneAppliedFreezes(snapshot_index);
            self.evictEntriesThrough(rep, std.math.maxInt(u64));
        }
    }

    /// Clear a failed/abandoned follower `.install` attempt so the replica can
    /// immediately accept normal `AppendEntries`, elections, or retry snapshots,
    /// and consume any deferred `.apply` outputs released by `maybeApply`.
    /// On error while stepping or consuming deferred outputs, fences `rep.core.faulted`
    /// so committed entries are never silently skipped on an unfenced replica.
    pub fn abortInstall(self: *RaftHost, group: t.GroupId, snapshot_index: u64) void {
        const rep = self.groups.get(group) orelse return;
        var turn = rep.core.step(.{ .snapshot_aborted = snapshot_index }) catch {
            rep.core.faulted = true;
            return;
        };
        self.consumeTurn(rep, &turn) catch {
            rep.core.faulted = true;
        };
    }

    fn purgeGroupQueues(self: *RaftHost, group: t.GroupId, max_index: u64) void {
        {
            var keep: usize = 0;
            for (self.pending_persists.items) |*p| {
                if (p.record.group == group) {
                    p.deinit();
                } else {
                    self.pending_persists.items[keep] = p.*;
                    keep += 1;
                }
            }
            self.pending_persists.items.len = keep;
        }
        {
            var keep: usize = 0;
            for (self.committed.items) |*ce| {
                if (ce.group == group and ce.index <= max_index) {
                    ce.deinit();
                } else {
                    self.committed.items[keep] = ce.*;
                    keep += 1;
                }
            }
            self.committed.items.len = keep;
        }
        {
            var keep: usize = 0;
            for (self.pending_installs.items) |*pi| {
                if (pi.group == group and pi.snapshot.index <= max_index) {
                    pi.deinit(self.allocator);
                } else {
                    self.pending_installs.items[keep] = pi.*;
                    keep += 1;
                }
            }
            self.pending_installs.items.len = keep;
        }
        {
            var keep: usize = 0;
            for (self.outbox.items) |*om| {
                if (om.message.group == group) {
                    om.deinit();
                } else {
                    self.outbox.items[keep] = om.*;
                    keep += 1;
                }
            }
            self.outbox.items.len = keep;
        }
    }

    /// Infallibly remove a Raft group's in-memory state and queued persists/messages
    /// without touching disk WAL (used by rollback paths after an uncommitted mount
    /// or before a separate WAL tombstone step).
    pub fn detachGroupMemory(self: *RaftHost, group: t.GroupId) bool {
        const kv = self.groups.fetchRemove(group) orelse return false;
        const rep = kv.value;
        // Purge queued persists/outbox/committed/installs BEFORE releasing memory so a
        // subsequent `flushGroupCommit()` can never resurrect the removed group (`ZS-366`).
        self.purgeGroupQueues(group, std.math.maxInt(u64));
        rep.deinit(self.allocator);
        self.allocator.destroy(rep);
        return true;
    }

    /// Unmount a Raft group (e.g. after a shard rebalances off this node) and
    /// reclaim its in-memory state, queued persists/messages, and WAL watermark.
    pub fn removeGroup(self: *RaftHost, group: t.GroupId) !void {
        if (!self.detachGroupMemory(group)) return;
        _ = try self.wal.resetGroup(group);
    }

    fn evictEntriesThrough(self: *RaftHost, rep: *GroupReplica, through: u64) void {
        _ = self;
        if (rep.entries.count() == 0) return;
        var batch: [256]u64 = undefined;
        while (true) {
            var n: usize = 0;
            var it = rep.entries.keyIterator();
            while (it.next()) |k| {
                if (k.* <= through) {
                    batch[n] = k.*;
                    n += 1;
                    if (n == batch.len) break;
                }
            }
            if (n == 0) break;
            for (batch[0..n]) |k| {
                if (rep.entries.fetchRemove(k)) |kv| {
                    var e = kv.value;
                    e.deinit();
                }
            }
            if (n < batch.len) break;
        }
    }

    fn evictAppliedEntriesOverBytes(self: *RaftHost, rep: *GroupReplica, max_bytes: usize) void {
        _ = self;
        if (rep.entries.count() <= 2) return;
        var total_bytes: usize = 0;
        var applied_count: usize = 0;
        var max1: u64 = 0;
        var max2: u64 = 0;
        var it = rep.entries.iterator();
        while (it.next()) |kv| {
            const idx = kv.key_ptr.*;
            if (idx <= rep.applied_index) {
                applied_count += 1;
                if (idx >= max1) {
                    max2 = max1;
                    max1 = idx;
                } else if (idx > max2) {
                    max2 = idx;
                }
                if (kv.value_ptr.payload) |p| total_bytes += p.bytes().len;
            }
        }
        if (total_bytes <= max_bytes or applied_count <= 2) return;
        // Evict in zero-allocation fixed batches, always preserving the two
        // highest applied indices (`max2`, `max1`) without heap allocation.
        var batch: [256]u64 = undefined;
        while (total_bytes > max_bytes) {
            var n: usize = 0;
            var kit = rep.entries.keyIterator();
            while (kit.next()) |k| {
                const idx = k.*;
                if (idx <= rep.applied_index and idx < max2) {
                    batch[n] = idx;
                    n += 1;
                    if (n == batch.len) break;
                }
            }
            if (n == 0) break;
            for (batch[0..n]) |k| {
                if (total_bytes <= max_bytes) break;
                if (rep.entries.fetchRemove(k)) |kv| {
                    var e = kv.value;
                    if (e.payload) |p| total_bytes -|= p.bytes().len;
                    e.deinit();
                }
            }
            if (n < batch.len) break;
        }
    }

    /// Force an immediate election campaign on `group` (useful for deterministic
    /// leader placement & tests).
    pub fn isLeader(self: *const RaftHost, group: t.GroupId) bool {
        const slot = self.groups.get(group) orelse return false;
        return slot.core.role == .leader;
    }

    pub fn campaign(self: *RaftHost, group: t.GroupId) !void {
        const rep = self.groups.get(group) orelse return error.UnknownGroup;
        var turn = try rep.core.step(.campaign);
        try self.consumeTurn(rep, &turn);
    }

    pub fn transferCampaign(self: *RaftHost, group: t.GroupId) !void {
        const rep = self.groups.get(group) orelse return error.UnknownGroup;
        var turn = try rep.core.step(.transfer_campaign);
        try self.consumeTurn(rep, &turn);
    }

    /// Propose a command payload on `group` (must be leader of `group`).
    /// Group 0 (`Meta-Raft`) hard-rejects non-`BRMETA01` payloads (`DataOnMetaGroupForbidden`).
    /// Shard groups replicate the leader's exact HLC `commit_ts` inside `BRTS0001`!
    pub fn propose(self: *RaftHost, group: t.GroupId, payload: *const t.Buffer) !void {
        return self.proposeBatch(group, &.{payload});
    }

    /// Synchronize `rep.applied_index` and `rep.core.applied`/`applying` after
    /// boot-time WAL replay (clamped to `hard.commit`) so `Core` neither
    /// redundantly re-applies committed entries nor faults with `UnexpectedCompletion`.
    pub fn markRecoveredApplied(self: *RaftHost, group: t.GroupId, index: u64) void {
        const rep = self.groups.get(group) orelse return;
        const clamped = @min(index, rep.core.hard.commit);
        if (clamped > rep.applied_index) rep.applied_index = clamped;
        rep.pruneAppliedFreezes(rep.applied_index);
        if (clamped > rep.core.applied) rep.core.applied = clamped;
        if (clamped > rep.core.applying) rep.core.applying = clamped;
        rep.core.refreshPendingConfiguration();
    }

    /// Deliver an inbound group-multiplexed Raft message (decoded from
    /// `transport/frame.zig`) to its target `GroupReplica`.
    pub fn deliver(self: *RaftHost, msg: t.Message) !void {
        const rep = self.groups.get(msg.group) orelse return;
        if (rep.paused_until_ns != 0) {
            if (self.clock.io) |io| {
                if (std.Io.Clock.awake.now(io).nanoseconds < rep.paused_until_ns) return;
            }
        }
        var turn = try rep.core.step(.{ .receive = msg });
        try self.consumeTurn(rep, &turn);
    }

    /// Notify all mounted Shard-Raft groups that authenticated peer `peer_id` is online.
    /// Isolates per-group errors so one failing group never suppresses peer readiness
    /// notifications for remaining groups.
    pub fn peerReady(self: *RaftHost, peer_id: t.NodeId) !void {
        var first_err: ?anyerror = null;
        var it = self.groups.valueIterator();
        while (it.next()) |gp| {
            const rep = gp.*;
            var turn = rep.core.step(.{ .peer_ready = peer_id }) catch |err| {
                if (first_err == null) first_err = err;
                continue;
            };
            self.consumeTurn(rep, &turn) catch |err| {
                if (first_err == null) first_err = err;
                continue;
            };
        }
        if (first_err) |err| return err;
    }

    /// Advance a mounted Shard-Raft group toward `target` using Raft Ch. 6
    /// safe reconfiguration: learner catch-up -> joint consensus -> finalize.
    pub fn configureGroup(self: *RaftHost, group: t.GroupId, target: t.Configuration) !bool {
        const rep = self.groups.get(group) orelse return false;
        if (rep.core.role != .leader or rep.core.pending_configuration != null) return false;
        const cur = rep.core.configuration;
        if (cur.outgoing.len != 0) {
            var final_learners: std.ArrayList(u64) = .empty;
            defer final_learners.deinit(self.allocator);
            for (target.learners) |id| {
                if (!t.has(cur.incoming, id) and !t.has(final_learners.items, id)) {
                    try final_learners.append(self.allocator, id);
                }
            }
            std.mem.sort(u64, final_learners.items, {}, std.sort.asc(u64));
            var turn = try rep.core.step(.{ .configure = .{
                .incoming = cur.incoming,
                .outgoing = &.{},
                .learners = final_learners.items,
            } });
            try self.consumeTurn(rep, &turn);
            return true;
        }
        if (std.mem.eql(u64, cur.incoming, target.incoming) and std.mem.eql(u64, cur.learners, target.learners)) return false;

        // Stage 1: ensure every new voter is first added as a learner and caught up.
        var need_learner_add = false;
        for (target.incoming) |id| {
            if (!t.has(cur.incoming, id) and !t.has(cur.learners, id)) {
                need_learner_add = true;
                break;
            }
        }
        if (need_learner_add) {
            var learners_list: std.ArrayList(u64) = .empty;
            defer learners_list.deinit(self.allocator);
            for (cur.learners) |id| try learners_list.append(self.allocator, id);
            for (target.incoming) |id| {
                if (!t.has(cur.incoming, id) and !t.has(learners_list.items, id)) {
                    try learners_list.append(self.allocator, id);
                }
            }
            for (target.learners) |id| {
                if (!t.has(cur.incoming, id) and !t.has(learners_list.items, id)) {
                    try learners_list.append(self.allocator, id);
                }
            }
            std.mem.sort(u64, learners_list.items, {}, std.sort.asc(u64));
            var turn = try rep.core.step(.{ .configure = .{
                .incoming = cur.incoming,
                .outgoing = &.{},
                .learners = learners_list.items,
            } });
            try self.consumeTurn(rep, &turn);
            return true;
        }

        // If voters unchanged, perform direct learner-only update.
        if (std.mem.eql(u64, cur.incoming, target.incoming)) {
            var turn = try rep.core.step(.{ .configure = .{
                .incoming = cur.incoming,
                .outgoing = &.{},
                .learners = target.learners,
            } });
            try self.consumeTurn(rep, &turn);
            return true;
        }

        // Stage 2: wait until all promoted learners have caught up to commitIndex,
        // then enter joint consensus (outgoing = cur.incoming, incoming = target.incoming).
        for (target.incoming) |id| {
            if (!t.has(cur.incoming, id)) {
                var ready = false;
                for (rep.core.progress.items) |p| {
                    if (p.id == id and p.matched >= rep.core.hard.commit) {
                        ready = true;
                        break;
                    }
                }
                if (!ready) return false;
            }
        }
        // Exclude any joint voter from learners during the joint step.
        var joint_learners: std.ArrayList(u64) = .empty;
        defer joint_learners.deinit(self.allocator);
        for (target.learners) |id| {
            if (!t.has(target.incoming, id) and !t.has(cur.incoming, id)) {
                try joint_learners.append(self.allocator, id);
            }
        }
        std.mem.sort(u64, joint_learners.items, {}, std.sort.asc(u64));
        var turn = try rep.core.step(.{ .configure = .{
            .incoming = target.incoming,
            .outgoing = cur.incoming,
            .learners = joint_learners.items,
        } });
        try self.consumeTurn(rep, &turn);
        return true;
    }

    /// Flush all queued `Output.persist` records across ALL Raft groups in
    /// **ONE `SharedWal.commitBatch` (1 `F_FULLFSYNC`)** when any record alters
    /// durable Raft state (`entries`, `snapshot`, `truncate_from`, `term`, or
    /// `vote`), or via `appendBuffered` (0 `F_FULLFSYNC`) for pure volatile
    /// `commitIndex` watermark updates, then notify each group's `persisted(id)`
    /// and release held outgoing messages + newly committed entries!
    pub fn flushGroupCommit(self: *RaftHost) !usize {
        if (self.pending_persists.items.len == 0) return 0;

        const n = self.pending_persists.items.len;
        const records = try self.allocator.alloc(t.Persist, n);
        defer self.allocator.free(records);
        var needs_fsync = false;
        for (self.pending_persists.items, records) |p, *dst| {
            dst.* = p.record;
            if (!needs_fsync) {
                const rep = self.groups.get(p.record.group);
                const d_term = if (rep) |r| r.durable_term else 0;
                const d_vote = if (rep) |r| r.durable_vote else 0;
                // Every mounted replica (including rebalance learners eligible for voter
                // promotion) MUST fsync entries, snapshots, truncations, and term/vote changes;
                // only pure volatile `commitIndex` watermark updates use `appendBuffered`.
                if (p.record.entries.len != 0 or
                    p.record.snapshot != null or
                    p.record.truncate_from != null or
                    p.record.hard.term != d_term or
                    p.record.hard.vote != d_vote)
                {
                    needs_fsync = true;
                }
            }
        }

        if (needs_fsync) {
            try self.wal.commitBatch(records);
            for (self.pending_persists.items) |p| {
                if (self.groups.get(p.record.group)) |rep| {
                    rep.durable_term = p.record.hard.term;
                    rep.durable_vote = p.record.hard.vote;
                }
            }
        } else {
            try self.wal.appendBuffered(records);
        }

        // 2. Snapshot pending list and clear before notifying cores (since persisted() may emit new turns).
        var done_list = self.pending_persists;
        self.pending_persists = .empty;
        defer {
            for (done_list.items) |*p| p.deinit();
            done_list.deinit(self.allocator);
        }

        for (done_list.items) |p| {
            const rep = self.groups.get(p.record.group) orelse continue;
            // Record entries in local durable map for apply/fetch.
            if (p.record.truncate_from) |from| {
                var drop: std.ArrayList(u64) = .empty;
                defer drop.deinit(self.allocator);
                var it = rep.entries.keyIterator();
                while (it.next()) |k| if (k.* >= from) try drop.append(self.allocator, k.*);
                for (drop.items) |k| {
                    if (rep.entries.fetchRemove(k)) |kv| {
                        var e = kv.value;
                        e.deinit();
                    }
                }
            }
            for (p.record.entries) |e| {
                var cloned = try e.clone();
                errdefer cloned.deinit();
                const gop = try rep.entries.getOrPut(self.allocator, e.index);
                if (gop.found_existing) {
                    var old = gop.value_ptr.*;
                    old.deinit();
                }
                gop.value_ptr.* = cloned;
            }

            // Release outgoing messages that were waiting on `p.record.id` (pre-reserve
            // `outbox` so OOM can never double-free shallow-copied `Turn`s).
            var ready_sends: usize = 0;
            for (rep.held_sends.items) |hs| {
                if (hs.after <= p.record.id) ready_sends += 1;
            }
            try self.outbox.ensureUnusedCapacity(self.allocator, ready_sends);
            var keep: usize = 0;
            for (rep.held_sends.items) |*hs| {
                if (hs.after <= p.record.id) {
                    self.outbox.appendAssumeCapacity(.{ .turn = hs.turn, .message = hs.message });
                } else {
                    rep.held_sends.items[keep] = hs.*;
                    keep += 1;
                }
            }
            rep.held_sends.items.len = keep;

            // Notify Raft core that persist `id` is durable!
            var turn = try rep.core.step(.{ .persisted = p.record.id });
            try self.consumeTurn(rep, &turn);
        }
        return n;
    }

    fn consumeTurn(self: *RaftHost, rep: *GroupReplica, turn: *t.Turn) !void {
        defer turn.deinit();
        for (turn.outputs.items) |out| {
            switch (out) {
                .persist => |p| {
                    var freeze_n: usize = 0;
                    for (p.entries) |e| {
                        if (GroupReplica.parseFreezeBarrier(e) != null) freeze_n += 1;
                    }
                    if (freeze_n != 0) try rep.pending_freezes.ensureUnusedCapacity(self.allocator, freeze_n);

                    var pt = t.Turn.init(self.allocator);
                    errdefer pt.deinit();
                    var copy = p;
                    copy.group = rep.group;
                    copy.entries = try pt.entries(p.entries);
                    if (p.snapshot) |s| copy.snapshot = try pt.snapshot(s);
                    try self.pending_persists.append(self.allocator, .{ .turn = pt, .record = copy });

                    if (p.truncate_from) |from| rep.truncatePendingFreezes(from);
                    for (p.entries) |e| {
                        if (GroupReplica.parseFreezeBarrier(e)) |fb| {
                            if (e.index > rep.applied_index) {
                                rep.recordPendingFreezeAssumeCapacity(e.index, fb.shard_id, fb.frozen);
                            }
                        }
                    }
                },
                .send => |s| {
                    var mt = t.Turn.init(self.allocator);
                    errdefer mt.deinit();
                    var msg = s.message;
                    msg.group = rep.group;
                    switch (msg.body) {
                        .append => |a_body| msg.body.append.entries = try mt.entries(a_body.entries),
                        .snapshot => |snap| msg.body.snapshot = try mt.snapshot(snap),
                        else => {},
                    }
                    // Leader `AppendEntries` may pipeline ahead of local `F_FULLFSYNC` ONLY when:
                    // 1. current `term` and `vote` are already durable on disk (`Raft §10.2.1`), AND
                    // 2. `append.commit <= rep.core.stable` (so a sole-voter + learner group never
                    //    exposes an un-fsynced `hard.commit` to learners before local WAL persistence).
                    // `Vote*`/`AppendReply`/commit heartbeats/snapshots carry `s.after > completed_persistence`
                    // and stay held until `flushGroupCommit()` finishes.
                    const term_vote_durable = (rep.core.hard.term == rep.durable_term and rep.core.hard.vote == rep.durable_vote);
                    const can_send_now = s.after <= rep.core.completed_persistence and
                        (msg.body != .append or (term_vote_durable and msg.body.append.commit <= rep.core.stable));
                    if (can_send_now) {
                        try self.outbox.append(self.allocator, .{ .turn = mt, .message = msg });
                    } else {
                        const wait_after = if (s.after > rep.core.completed_persistence) s.after else rep.core.persist_sequence;
                        try rep.held_sends.append(self.allocator, .{ .after = wait_after, .turn = mt, .message = msg });
                    }
                },
                .fetch => |f| {
                    // Serve from bounded resident entry cache, falling back to
                    // O(1) positional `SharedWal.readEntry` disk reads on miss.
                    var list: std.ArrayList(t.Entry) = .empty;
                    defer {
                        for (list.items) |*e| e.deinit();
                        list.deinit(self.allocator);
                    }
                    const expected_count: usize = @intCast(f.last - f.first + 1);
                    var idx = f.first;
                    while (idx <= f.last) : (idx += 1) {
                        if (rep.entries.get(idx)) |e| {
                            if (e.kind == .noop or e.payload != null) {
                                var cloned = try e.clone();
                                errdefer cloned.deinit();
                                try list.append(self.allocator, cloned);
                                continue;
                            }
                        }
                        if (try self.wal.readEntry(self.allocator, rep.group, idx)) |disk_e| {
                            var owned_e = disk_e;
                            errdefer owned_e.deinit();
                            try list.append(self.allocator, owned_e);
                        }
                    }
                    if (list.items.len == expected_count) {
                        var next_turn = try rep.core.step(.{ .fetched = .{ .id = f.id, .entries = list.items } });
                        try self.consumeTurn(rep, &next_turn);
                    } else {
                        // Missing WAL entry before any snapshot (`base_index == 0`) is WAL
                        // corruption, not compaction — fail closed instead of faulting on `SnapshotUnavailable`.
                        if (rep.core.log.base_index == 0) return error.CorruptLog;
                        // Entry was compacted out of SharedWal: clear pending fetch and
                        // reset peer `next` to `base_index` so `Core` falls back to
                        // `.snapshot` transfer instead of faulting the leader!
                        for (rep.core.progress.items) |*p| {
                            if (p.id == f.peer) {
                                p.fetch = null;
                                p.next = rep.core.log.base_index;
                                break;
                            }
                        }
                    }
                },
                .apply => |range| {
                    var idx = @max(range.first, rep.applied_index + 1);
                    while (idx <= range.last) : (idx += 1) {
                        var disk_owned: ?t.Entry = null;
                        defer if (disk_owned) |*de| de.deinit();

                        const cached_ent: ?t.Entry = if (rep.entries.get(idx)) |e|
                            (if (e.kind == .noop or e.payload != null) e else null)
                        else
                            null;
                        const ent_opt: ?t.Entry = if (cached_ent) |e|
                            e
                        else if (try self.wal.readEntry(self.allocator, rep.group, idx)) |disk_e| blk: {
                            disk_owned = disk_e;
                            break :blk disk_e;
                        } else null;

                        var ts: hlc.Timestamp = 0;
                        var body_buf: ?*t.Buffer = null;
                        errdefer if (body_buf) |b| b.release();

                        if (ent_opt) |e| {
                            if (e.kind == .command) {
                                const p = e.payload orelse return error.CorruptLog;
                                const un = unwrapTimestamp(p.bytes());
                                if (un.ts) |replicated_ts| {
                                    ts = replicated_ts;
                                    _ = try self.clock.observeCommitted(replicated_ts);
                                    body_buf = try t.Buffer.copy(self.allocator, un.body);
                                } else {
                                    ts = try self.clock.now();
                                    body_buf = try p.retain();
                                }
                                try self.committed.append(self.allocator, .{
                                    .group = rep.group,
                                    .index = e.index,
                                    .term = e.term,
                                    .commit_ts = ts,
                                    .payload = body_buf,
                                });
                                body_buf = null;
                            } else {
                                ts = try self.clock.now();
                            }
                        } else {
                            // Never silently skip a missing committed `.command` entry (`ZS-366`):
                            // only `.noop` and `.configuration` entries have no command payload.
                            const log_ent = rep.core.log.at(idx) catch return error.CorruptLog;
                            if (log_ent.kind == .command) return error.CorruptLog;
                            ts = try self.clock.now();
                        }

                        rep.applied_index = idx;
                        rep.last_commit_ts = @max(rep.last_commit_ts, ts);
                        if (rep.group != t.meta_group and rep.last_commit_ts > rep.closed_ts) {
                            rep.closed_ts = rep.last_commit_ts;
                        }
                    }
                    if (rep.applied_index > rep.core.applied) {
                        rep.pruneAppliedFreezes(rep.applied_index);
                        var app_turn = try rep.core.step(.{ .applied = rep.applied_index });
                        try self.consumeTurn(rep, &app_turn);
                        // Evict already-applied payloads from `core.log` immediately so
                        // large bulk pages never trip `CacheExhausted`; lagging followers
                        // read evicted entries directly from `SharedWal` via `.fetch`.
                        if (rep.applied_index > 1) {
                            rep.core.log.evict(rep.applied_index - 1);
                        }
                        if (rep.applied_index > self.max_cached_entries) {
                            self.evictEntriesThrough(rep, rep.applied_index - self.max_cached_entries);
                        }
                        self.evictAppliedEntriesOverBytes(rep, self.max_cached_bytes);
                    }
                },
                .install => |snap| {
                    var copy = snap;
                    copy.configuration = try snap.configuration.clone(self.allocator);
                    errdefer copy.configuration.deinit(self.allocator);
                    try self.pending_installs.append(self.allocator, .{
                        .group = rep.group,
                        .snapshot = copy,
                        .from_leader = rep.core.leader,
                    });
                },
                .read_ready => {
                    try self.ready_read_groups.append(self.allocator, rep.group);
                },
                .role, .deadline, .read_failed => {},
            }
        }
    }
};

test "10-node Per-Shard Multi-Raft cluster (Meta-Raft + 8 Shard-Rafts) with wire multiplexing, single-fsync group commit, HLC closed_ts, and crash recovery" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    const num_nodes: usize = 10;
    const num_shards: usize = 8;

    var dirs: [num_nodes]std.testing.TmpDir = undefined;
    for (&dirs) |*d| d.* = std.testing.tmpDir(.{});
    defer for (&dirs) |*d| d.cleanup();

    var hosts: [num_nodes]RaftHost = undefined;
    var opened_count: usize = 0;
    errdefer for (hosts[0..opened_count]) |*h| h.deinit();

    for (0..num_nodes) |i| {
        var res = try RaftHost.open(a, io, dirs[i].dir, @intCast(i + 1), 64 * 1024);
        res.recovery.deinit();
        hosts[i] = res.host;
        opened_count += 1;
    }
    defer for (&hosts) |*h| h.deinit();

    const makeCfg = struct {
        fn build(node_id: u64) GroupConfig {
            return .{
                .timing = .{ .heartbeat = 2, .election_min = 5, .election_max = 10 },
                .limits = .{
                    .metadata_bytes = 256 * 1024,
                    .cached_bytes = 512 * 1024,
                    .peer_inflight_bytes = 256 * 1024,
                    .message_bytes = 64 * 1024,
                    .pending_reads = 64,
                },
                .seed = node_id * 17,
            };
        }
    }.build;

    // 1. Mount Meta-Raft (group=0) on nodes {1, 2, 3}.
    const meta_voters = [_]t.NodeId{ 1, 2, 3 };
    for (meta_voters) |nid| {
        try hosts[nid - 1].addGroup(t.meta_group, makeCfg(nid), .{ .incoming = &meta_voters }, null);
    }

    // 2. Mount 8 independent Shard-Raft groups (group=1..8), each with a 3-voter
    //    replica set rotated across all 10 nodes so leaders spread horizontally!
    var shard_voters: [num_shards][3]t.NodeId = undefined;
    for (0..num_shards) |s| {
        var v = [3]t.NodeId{
            @intCast((s % num_nodes) + 1),
            @intCast(((s + 3) % num_nodes) + 1),
            @intCast(((s + 6) % num_nodes) + 1),
        };
        std.mem.sort(t.NodeId, &v, {}, std.sort.asc(t.NodeId));
        shard_voters[s] = v;
        for (v) |nid| {
            try hosts[nid - 1].addGroup(@intCast(s + 1), makeCfg(nid), .{ .incoming = &v }, null);
        }
    }

    const epoch: [16]u8 = @splat(0x42);
    var wire_seq: u64 = 1;
    const pumpCluster = struct {
        fn run(all_hosts: []RaftHost, seq: *u64, ep: [16]u8, alloc: A) !void {
            var progressed = true;
            var rounds: usize = 0;
            while (progressed and rounds < 32) : (rounds += 1) {
                progressed = false;
                for (all_hosts) |*h| {
                    if (try h.flushGroupCommit() > 0) progressed = true;
                }
                for (all_hosts) |*h| {
                    if (h.outbox.items.len == 0) continue;
                    progressed = true;
                    var batch = h.outbox;
                    h.outbox = .empty;
                    defer {
                        for (batch.items) |*m| m.deinit();
                        batch.deinit(alloc);
                    }
                    for (batch.items) |m| {
                        // Exercise real `transport/frame.zig` wire group multiplexing!
                        const wire_bytes = try frame.encode(alloc, m.message, seq.*, ep);
                        defer alloc.free(wire_bytes);
                        seq.* += 1;
                        var decoded = try frame.decode(alloc, wire_bytes, wire_bytes.len + 64);
                        defer decoded.deinit();
                        try std.testing.expectEqual(m.message.group, decoded.message.group);
                        const dst_idx: usize = @intCast(decoded.message.to - 1);
                        try all_hosts[dst_idx].deliver(decoded.message);
                    }
                }
            }
        }
    }.run;

    // 3. Elect leaders on distinct nodes: Meta-Raft on node 1, Shard s on node (s + 1).
    try hosts[0].campaign(t.meta_group);
    for (0..num_shards) |s| {
        const leader_nid = (s % num_nodes) + 1;
        try hosts[leader_nid - 1].campaign(@intCast(s + 1));
    }
    try pumpCluster(&hosts, &wire_seq, epoch, a);

    // Verify every single group elected its expected leader across 8 distinct nodes!
    try std.testing.expectEqual(t.Role.leader, hosts[0].groupRole(t.meta_group).?);
    for (0..num_shards) |s| {
        const leader_nid = (s % num_nodes) + 1;
        try std.testing.expectEqual(t.Role.leader, hosts[leader_nid - 1].groupRole(@intCast(s + 1)).?);
    }

    // 4. Verify Group 0 Meta-Raft hard-rejects non-control data payloads!
    const bad_data = try t.Buffer.copy(a, "BRJCMD01_illegal_data_on_meta");
    defer bad_data.release();
    try std.testing.expectError(error.DataOnMetaGroupForbidden, hosts[0].propose(t.meta_group, bad_data));

    // Concurrently propose valid BRMETA01 control command on Meta-Raft + data on all 8 Shard-Rafts!
    const meta_cmd = try meta_state.encodeCommand(a, .{ .put_schema = .{
        .kind = "article",
        .fingerprint = @splat(0x42),
        .schema_bytes = "schema-v1",
    } });
    defer meta_cmd.release();
    try hosts[0].propose(t.meta_group, meta_cmd);

    for (0..num_shards) |s| {
        const leader_nid = (s % num_nodes) + 1;
        var buf: [32]u8 = undefined;
        const msg = try std.fmt.bufPrint(&buf, "shard-{d}-doc-1", .{s + 1});
        const p = try t.Buffer.copy(a, msg);
        defer p.release();
        try hosts[leader_nid - 1].propose(@intCast(s + 1), p);
    }
    try pumpCluster(&hosts, &wire_seq, epoch, a);

    // Verify all 8 shards committed on all 3 quorum replicas & HLC closed_ts advanced!
    for (0..num_shards) |s| {
        const gid: t.GroupId = @intCast(s + 1);
        for (shard_voters[s]) |nid| {
            const rep = hosts[nid - 1].groups.get(gid).?;
            try std.testing.expect(rep.applied_index >= 2); // noop + command
            try std.testing.expect(rep.last_commit_ts > 0);
            try std.testing.expect(hosts[nid - 1].shardClosed(gid) > 0);
        }
    }
    // Verify group-commit amortization: Node 1 hosted multiple groups (Meta + Shard 1 + Shard 5 + Shard 8)
    // and batched their writes into fewer fsyncs than total frames persisted!
    try std.testing.expect(hosts[0].wal.frame_count > hosts[0].wal.fsync_count);

    // 5. Simulate Node 1 crash & full BRWAL005 SharedWal recovery!
    hosts[0].deinit();
    var recovered = try RaftHost.open(a, io, dirs[0].dir, 1, 64 * 1024);
    defer recovered.recovery.deinit();
    hosts[0] = recovered.host;
    // Verify Meta-Raft + every shard hosted on Node 1 recovered its exact committed log!
    const meta_rg = recovered.recovery.groups.get(t.meta_group).?;
    try std.testing.expect(meta_rg.hard.commit >= 2);
    const s1_rg = recovered.recovery.groups.get(1).?;
    try std.testing.expect(s1_rg.hard.commit >= 2);
}

test "RaftHost bounds resident entry cache, fetches evicted entries from SharedWal disk, compacts segments, and removes groups" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp1 = std.testing.tmpDir(.{});
    defer tmp1.cleanup();
    var tmp2 = std.testing.tmpDir(.{});
    defer tmp2.cleanup();

    var o1 = try RaftHost.open(a, io, tmp1.dir, 1, 2048);
    defer o1.recovery.deinit();
    var h1 = o1.host;
    defer h1.deinit();
    h1.max_cached_entries = 4;

    var o2 = try RaftHost.open(a, io, tmp2.dir, 2, 2048);
    defer o2.recovery.deinit();
    var h2 = o2.host;
    defer h2.deinit();

    const cfg = GroupConfig{
        .timing = .{ .election_min = 4, .election_max = 8, .heartbeat = 1 },
        .limits = .{ .metadata_bytes = 64 * 1024, .cached_bytes = 64 * 1024, .peer_inflight_bytes = 64 * 1024, .message_bytes = 64 * 1024, .pending_reads = 16 },
    };
    const voters = [_]t.NodeId{1};
    const g: t.GroupId = shardGroup(101);
    try h1.addGroup(g, cfg, .{ .incoming = &voters }, null);
    try h1.campaign(g);
    _ = try h1.flushGroupCommit();
    try std.testing.expectEqual(t.Role.leader, h1.groupRole(g).?);

    // Commit 24 entries on shard 101 -> triggers bounded eviction of rep.entries + multi-segment WAL roll.
    var prng = std.Random.DefaultPrng.init(0x99887766);
    for (0..24) |i| {
        var raw: [512]u8 = undefined;
        prng.random().bytes(&raw);
        raw[0] = @truncate(i + 1);
        const p = try t.Buffer.copy(a, &raw);
        defer p.release();
        try h1.propose(g, p);
        _ = try h1.flushGroupCommit();
    }
    const rep = h1.groups.get(g).?;
    try std.testing.expect(rep.applied_index >= 25);
    try std.testing.expect(rep.entries.count() <= h1.max_cached_entries + 1);

    // Evicted early entry is no longer in RAM, yet readable O(1) off SharedWal disk!
    try std.testing.expect(rep.entries.get(2) == null);
    {
        var disk_e = (try h1.wal.readEntry(a, g, 2)).?;
        defer disk_e.deinit();
        const unwrapped = unwrapTimestamp(disk_e.payload.?.bytes());
        try std.testing.expect(unwrapped.ts != null);
        try std.testing.expectEqual(@as(u8, 1), unwrapped.body[0]);
    }

    // Compact through index 20 -> unlinks sealed WAL segments immediately!
    const segs_before = h1.wal.segments.items.len;
    try std.testing.expect(segs_before >= 2);
    const snap = t.Snapshot{
        .index = 20,
        .term = rep.core.hard.term,
        .configuration = .{ .incoming = &voters },
        .manifest = @splat(0x77),
    };
    const unlinked = try h1.compactGroup(g, snap);
    try std.testing.expect(unlinked >= 1);
    try std.testing.expect(h1.wal.segments.items.len < segs_before);

    // Drain committed entries (simulating state-machine apply) so the shard is idle
    // before verifying idle `tickAll` advances leader `closed_ts`.
    for (h1.committed.items) |*ce| ce.deinit();
    h1.committed.clearRetainingCapacity();

    // Idle tick advances leader closed_ts cleanly.
    const prev_closed = h1.shardClosed(g);
    try h1.tickAll(10, 1);
    try std.testing.expect(h1.shardClosed(g) > prev_closed);

    // Clean group unmount on rebalance removes group replica and queued records.
    try h1.removeGroup(g);
    try std.testing.expectEqual(@as(usize, 0), h1.groupCount());
}

test "RaftHost addGroup recovers WAL larger than cached_bytes without CacheExhausted" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const voters = [_]t.NodeId{1};
    const g = shardGroup(201);

    // 1. Write 40 entries x 4 KiB = 160 KiB (> 32 KiB cached_bytes limit used on reopen).
    {
        var opened = try RaftHost.open(a, io, tmp.dir, 1, 64 * 1024);
        defer opened.host.deinit();
        defer opened.recovery.deinit();

        try opened.host.addGroup(g, .{
            .timing = .{ .election_min = 4, .election_max = 8, .heartbeat = 1 },
            .limits = .{
                .metadata_bytes = 64 * 1024,
                .cached_bytes = 512 * 1024,
                .peer_inflight_bytes = 512 * 1024,
                .message_bytes = 64 * 1024,
                .pending_reads = 64,
            },
        }, .{ .incoming = &voters }, null);
        try opened.host.campaign(g);
        _ = try opened.host.flushGroupCommit();

        var raw: [4096]u8 = undefined;
        for (0..40) |i| {
            @memset(&raw, @truncate(i + 1));
            const p = try t.Buffer.copy(a, &raw);
            defer p.release();
            try opened.host.propose(g, p);
            _ = try opened.host.flushGroupCommit();
        }
    }

    // 2. Reopen with a strict 32 KiB `cached_bytes` cap — MUST NOT fail with `CacheExhausted`!
    {
        var opened = try RaftHost.open(a, io, tmp.dir, 1, 64 * 1024);
        defer opened.host.deinit();
        defer opened.recovery.deinit();

        const rg = opened.recovery.groups.get(g).?;
        try opened.host.addGroup(g, .{
            .timing = .{ .election_min = 4, .election_max = 8, .heartbeat = 1 },
            .limits = .{
                .metadata_bytes = 64 * 1024,
                .cached_bytes = 32 * 1024,
                .peer_inflight_bytes = 512 * 1024,
                .message_bytes = 64 * 1024,
                .pending_reads = 64,
            },
        }, .{ .incoming = &voters }, &rg);

        // 2a. Verify evicted early command entries are NOT cached with `payload == null` in `rep.entries`!
        const rep = opened.host.groups.get(g).?;
        try std.testing.expect(rep.entries.get(2) == null);
        var eit = rep.entries.valueIterator();
        while (eit.next()) |ent| {
            if (ent.kind == .command) try std.testing.expect(ent.payload != null);
        }

        // 2b. Re-elect and trigger `.apply` across ALL 40 entries (including evicted disk-only entries)!
        try opened.host.campaign(g);
        _ = try opened.host.flushGroupCommit();
        var applied_cmds: usize = 0;
        for (opened.host.committed.items) |c| {
            if (c.group == g) {
                try std.testing.expect(c.payload != null);
                try std.testing.expectEqual(@as(usize, 4096), c.payload.?.bytes().len);
                applied_cmds += 1;
            }
        }
        try std.testing.expectEqual(@as(usize, 40), applied_cmds);
    }
}

test "ZS-316 RaftHost leader AppendEntries pipelining and term/vote durability guard" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp1 = std.testing.tmpDir(.{});
    defer tmp1.cleanup();
    var tmp2 = std.testing.tmpDir(.{});
    defer tmp2.cleanup();
    var tmp3 = std.testing.tmpDir(.{});
    defer tmp3.cleanup();

    var o1 = try RaftHost.open(a, io, tmp1.dir, 1, 64 * 1024);
    defer o1.host.deinit();
    defer o1.recovery.deinit();
    var o2 = try RaftHost.open(a, io, tmp2.dir, 2, 64 * 1024);
    defer o2.host.deinit();
    defer o2.recovery.deinit();
    var o3 = try RaftHost.open(a, io, tmp3.dir, 3, 64 * 1024);
    defer o3.host.deinit();
    defer o3.recovery.deinit();

    const g: t.GroupId = shardGroup(77);
    const voters = [_]t.NodeId{ 1, 2, 3 };
    const cfg = GroupConfig{
        .timing = .{ .election_min = 4, .election_max = 8, .heartbeat = 1 },
        .limits = .{
            .metadata_bytes = 64 * 1024,
            .cached_bytes = 512 * 1024,
            .peer_inflight_bytes = 512 * 1024,
            .message_bytes = 64 * 1024,
            .pending_reads = 64,
        },
    };
    try o1.host.addGroup(g, cfg, .{ .incoming = &voters }, null);
    try o2.host.addGroup(g, cfg, .{ .incoming = &voters }, null);
    try o3.host.addGroup(g, cfg, .{ .incoming = &voters }, null);
    try o1.host.peerReady(2);
    try o1.host.peerReady(3);

    // 1. Elect node 1 as leader and flush initial term/noop across cluster.
    try o1.host.campaign(g);
    const hosts = [_]*RaftHost{ &o1.host, &o2.host, &o3.host };
    var rounds: usize = 0;
    while (rounds < 20) : (rounds += 1) {
        var progressed = false;
        for (hosts) |h| {
            if (try h.flushGroupCommit() > 0) progressed = true;
            var msgs: std.ArrayList(OutboundMessage) = .empty;
            std.mem.swap(std.ArrayList(OutboundMessage), &msgs, &h.outbox);
            defer {
                for (msgs.items) |*om| om.deinit();
                msgs.deinit(a);
            }
            if (msgs.items.len != 0) progressed = true;
            for (msgs.items) |om| {
                const dst = hosts[@intCast(om.message.to - 1)];
                try dst.deliver(om.message);
            }
        }
        if (o1.host.isLeader(g) and o1.host.groups.get(g).?.core.hard.commit >= 1 and !progressed) break;
    }
    try std.testing.expect(o1.host.isLeader(g));
    const rep1 = o1.host.groups.get(g).?;
    try std.testing.expectEqual(rep1.core.hard.term, rep1.durable_term);
    try std.testing.expectEqual(rep1.core.hard.vote, rep1.durable_vote);
    const stable_before = rep1.core.stable;

    // 2. Propose a 2-entry batch on leader with durable term/vote:
    //    `AppendEntries` containing BOTH entries MUST be ready in `o1.host.outbox`
    //    BEFORE `o1.host.flushGroupCommit()`, while `rep1.core.stable` stays unadvanced!
    const p1 = try t.Buffer.copy(a, "cmd-pipe-1");
    defer p1.release();
    const p2 = try t.Buffer.copy(a, "cmd-pipe-2");
    defer p2.release();
    try o1.host.proposeBatch(g, &.{ p1, p2 });

    try std.testing.expectEqual(stable_before, rep1.core.stable);
    try std.testing.expect(o1.host.pending_persists.items.len == 1);
    var append_msgs: usize = 0;
    for (o1.host.outbox.items) |om| {
        if (om.message.body == .append) {
            try std.testing.expectEqual(@as(usize, 2), om.message.body.append.entries.len);
            append_msgs += 1;
        }
    }
    try std.testing.expectEqual(@as(usize, 2), append_msgs);

    // 3. Deliver pipelined `AppendEntries` to follower 2 BEFORE leader flushes WAL:
    //    follower 2 MUST hold its `AppendReply` in `held_sends` (NOT `outbox`) until follower 2 fsyncs!
    {
        var pre_msgs: std.ArrayList(OutboundMessage) = .empty;
        std.mem.swap(std.ArrayList(OutboundMessage), &pre_msgs, &o1.host.outbox);
        defer {
            for (pre_msgs.items) |*om| om.deinit();
            pre_msgs.deinit(a);
        }
        for (pre_msgs.items) |om| {
            const dst = hosts[@intCast(om.message.to - 1)];
            try dst.deliver(om.message);
        }
    }
    try std.testing.expectEqual(@as(usize, 0), o2.host.outbox.items.len);
    try std.testing.expect(o2.host.groups.get(g).?.held_sends.items.len >= 1);

    // 4. Flush leader & followers and verify commit completes cleanly.
    for (0..6) |_| {
        for (hosts) |h| {
            _ = try h.flushGroupCommit();
            var msgs: std.ArrayList(OutboundMessage) = .empty;
            std.mem.swap(std.ArrayList(OutboundMessage), &msgs, &h.outbox);
            defer {
                for (msgs.items) |*om| om.deinit();
                msgs.deinit(a);
            }
            for (msgs.items) |om| {
                const dst = hosts[@intCast(om.message.to - 1)];
                try dst.deliver(om.message);
            }
        }
    }
    try std.testing.expect(rep1.core.hard.commit >= stable_before + 2);
    try std.testing.expectEqual(rep1.core.log.last(), rep1.core.stable);

    // 5. Term/vote durability guard: if `durable_term` lags behind `hard.term`,
    //    `AppendEntries` MUST NOT enter `outbox` ahead of `flushGroupCommit()`!
    const saved_term = rep1.durable_term;
    rep1.durable_term = saved_term - 1;
    const p3 = try t.Buffer.copy(a, "cmd-term-guard");
    defer p3.release();
    try o1.host.propose(g, p3);
    try std.testing.expectEqual(@as(usize, 0), o1.host.outbox.items.len);
    try std.testing.expect(rep1.held_sends.items.len >= 2);
    _ = try o1.host.flushGroupCommit();
    try std.testing.expectEqual(saved_term, rep1.durable_term);
    try std.testing.expect(o1.host.outbox.items.len >= 2);

    // 6. Sole-voter + learner State Machine Safety guard: when a 1-voter leader has a learner
    //    (e.g. RF=1 -> RF=3 scaling), `core.isSoleVoter()` advances `hard.commit` pre-fsync;
    //    `AppendEntries` carrying `commit > stable` MUST be held in `held_sends` until `flushGroupCommit()`.
    var tmp_solo = std.testing.tmpDir(.{});
    defer tmp_solo.cleanup();
    var o_solo = try RaftHost.open(a, io, tmp_solo.dir, 1, 64 * 1024);
    defer o_solo.host.deinit();
    defer o_solo.recovery.deinit();
    const g_solo: t.GroupId = shardGroup(78);
    const solo_voters = [_]t.NodeId{1};
    const solo_learners = [_]t.NodeId{2};
    try o_solo.host.addGroup(g_solo, cfg, .{ .incoming = &solo_voters, .learners = &solo_learners }, null);
    try o_solo.host.peerReady(2);
    try o_solo.host.campaign(g_solo);
    _ = try o_solo.host.flushGroupCommit();
    for (o_solo.host.outbox.items) |*om| om.deinit();
    o_solo.host.outbox.clearRetainingCapacity();
    // Simulate learner 2 having acknowledged the leader noop so `inflight == 0`.
    const rep_solo = o_solo.host.groups.get(g_solo).?;
    if (rep_solo.core.progressFor(2)) |prog2| {
        prog2.inflight = 0;
        prog2.matched = rep_solo.core.log.last();
        prog2.next = rep_solo.core.log.last() + 1;
    }
    const p_solo = try t.Buffer.copy(a, "solo-learner-guard");
    defer p_solo.release();
    try o_solo.host.propose(g_solo, p_solo);
    try std.testing.expect(rep_solo.core.hard.commit > rep_solo.core.stable);
    try std.testing.expectEqual(@as(usize, 0), o_solo.host.outbox.items.len);
    try std.testing.expect(rep_solo.held_sends.items.len >= 1);
    _ = try o_solo.host.flushGroupCommit();
    try std.testing.expect(o_solo.host.outbox.items.len >= 1);
}

test "ZS-365 RaftHost recovers durable known_applied ahead of unsynced hard.commit and enforces HLC closed_ts causality" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const g: t.GroupId = shardGroup(99);
    const voters = [_]t.NodeId{1};
    const cfg = GroupConfig{
        .timing = .{ .heartbeat = 1, .election_min = 3, .election_max = 6 },
        .limits = .{ .message_bytes = 64 * 1024, .peer_inflight_bytes = 128 * 1024, .metadata_bytes = 128 * 1024, .cached_bytes = 512 * 1024, .pending_reads = 16 },
        .seed = 42,
    };

    // 1. Write 2 committed entries, then simulate an unsynced hard.commit lag on disk:
    //    WAL contains entries 1..3 with hard.commit=1, while shard.ckpt durably applied index=3!
    {
        var opened = try RaftHost.open(a, io, tmp.dir, 1, 64 * 1024);
        defer opened.host.deinit();
        defer opened.recovery.deinit();
        try opened.host.addGroup(g, cfg, .{ .incoming = &voters }, null);
        try opened.host.campaign(g);
        _ = try opened.host.flushGroupCommit();
        const b1 = try t.Buffer.copy(a, "k1");
        defer b1.release();
        const b2 = try t.Buffer.copy(a, "k2");
        defer b2.release();
        try opened.host.propose(g, b1);
        // While uncommitted/unflushed, canAdvanceClosedTs MUST be false!
        try std.testing.expect(!opened.host.canAdvanceClosedTs(g));
        _ = try opened.host.flushGroupCommit();
        try opened.host.propose(g, b2);
        _ = try opened.host.flushGroupCommit();
    }

    // 2. Reopen with simulated stale hard.commit=1 in recovered group but known_applied=3:
    //    must raise hard.commit & applied to 3 and apply entry 4 without error.UnexpectedCompletion!
    {
        var reopened = try RaftHost.open(a, io, tmp.dir, 1, 64 * 1024);
        defer reopened.host.deinit();
        defer reopened.recovery.deinit();
        var rg = reopened.recovery.groups.getPtr(g).?;
        rg.hard.commit = 1; // Simulate lost buffered commitIndex watermark.

        var rec_cfg = cfg;
        rec_cfg.known_applied = 3;
        try reopened.host.addGroup(g, rec_cfg, .{ .incoming = &voters }, rg);
        reopened.host.markRecoveredApplied(g, 3);
        const rep = reopened.host.groups.get(g).?;
        try std.testing.expectEqual(@as(u64, 3), rep.core.hard.commit);
        try std.testing.expectEqual(@as(u64, 3), rep.core.applied);
        try std.testing.expectEqual(@as(u64, 3), rep.applied_index);

        try reopened.host.campaign(g);
        _ = try reopened.host.flushGroupCommit();
        const b3 = try t.Buffer.copy(a, "k3");
        defer b3.release();
        try reopened.host.propose(g, b3);
        _ = try reopened.host.flushGroupCommit();
        try std.testing.expect(!rep.core.faulted);
        try std.testing.expect(rep.applied_index >= 5);

        // Drain committed entries -> now canAdvanceClosedTs becomes true!
        for (reopened.host.committed.items) |*ce| ce.deinit();
        reopened.host.committed.clearRetainingCapacity();
        try std.testing.expect(reopened.host.canAdvanceClosedTs(g));

        // observeCommitted MUST advance clock even past max_offset_ms skew (never swallowed!).
        const future_ts = hlc.pack(hlc.physicalMs(try reopened.host.clock.now()) + 10_000, 7);
        const obs = try reopened.host.clock.observeCommitted(future_ts);
        try std.testing.expect(obs > future_ts);
        try std.testing.expect(reopened.host.clock.current() >= obs);
    }

    // 3. Newly elected slower-clock leader with an unapplied prior-term `BRTS0001(future_ts)`
    //    entry MUST advance HLC past `future_ts` BEFORE stamping its very first `propose`!
    {
        var tmp2 = std.testing.tmpDir(.{});
        defer tmp2.cleanup();
        var o2 = try RaftHost.open(a, io, tmp2.dir, 1, 64 * 1024);
        defer o2.host.deinit();
        defer o2.recovery.deinit();
        const future_prior_ts = hlc.pack(hlc.physicalMs(try o2.host.clock.now()) + 15_000, 3);
        const raw_prior = try t.Buffer.copy(a, "prior-term");
        defer raw_prior.release();
        const wrapped_prior = try wrapTimestamp(a, future_prior_ts, raw_prior);
        defer wrapped_prior.release();
        var rec_entries = std.AutoHashMapUnmanaged(u64, t.Entry){};
        defer {
            var it = rec_entries.valueIterator();
            while (it.next()) |e| e.deinit();
            rec_entries.deinit(a);
        }
        try rec_entries.put(a, 1, .{ .index = 1, .term = 1, .kind = .command, .payload = try wrapped_prior.retain() });
        const rg2 = shared_wal.RecoveredGroup{
            .group = g,
            .hard = .{ .term = 1, .vote = 1, .commit = 0 },
            .entries = rec_entries,
            .first_index = 1,
            .last_index = 1,
        };
        try o2.host.addGroup(g, cfg, .{ .incoming = &voters }, &rg2);
        try o2.host.campaign(g);
        // Propose BEFORE flushGroupCommit (so entry #1 is still unapplied in `(applied_index .. log.last()]`)!
        const b_new = try t.Buffer.copy(a, "new-term");
        defer b_new.release();
        try o2.host.propose(g, b_new);
        const rep2 = o2.host.groups.get(g).?;
        const new_ent = try rep2.core.log.at(rep2.core.log.last());
        const new_ts = unwrapTimestamp(new_ent.payload.?.bytes()).ts.?;
        try std.testing.expect(new_ts > future_prior_ts);
    }
}

test "ZS-366 RaftHost fails closed on missing WAL command entry and removeGroup purges queued state" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const g: t.GroupId = 202;
    const cfg = GroupConfig{
        .timing = .{ .heartbeat = 1, .election_min = 4, .election_max = 8 },
        .limits = .{ .metadata_bytes = 256 * 1024, .cached_bytes = 256 * 1024, .peer_inflight_bytes = 64 * 1024, .message_bytes = 64 * 1024, .pending_reads = 8 },
        .seed = 202,
    };
    const voters = [_]t.NodeId{1};

    // 1. `removeGroup` purges queued `pending_persists` / `outbox` / `committed` / `pending_installs`
    //    so a subsequent `flushGroupCommit()` does not resurrect the removed group in WAL.
    {
        var opened = try RaftHost.open(a, io, tmp.dir, 1, 64 * 1024);
        defer opened.host.deinit();
        defer opened.recovery.deinit();

        try opened.host.addGroup(g, cfg, .{ .incoming = &voters }, null);
        try opened.host.campaign(g);
        _ = try opened.host.flushGroupCommit();

        // Propose without flushing -> leaves pending_persists queued for `g`!
        const p = try t.Buffer.copy(a, "ephemeral");
        defer p.release();
        try opened.host.propose(g, p);
        try std.testing.expect(opened.host.hasPendingPersistFor(g));
        try opened.host.removeGroup(g);
        try std.testing.expect(!opened.host.hasPendingPersistFor(g));
        try std.testing.expectEqual(@as(usize, 0), opened.host.committed.items.len);
        _ = try opened.host.flushGroupCommit();
    }
    // Reopen WAL: removed group MUST remain absent!
    {
        var reopened = try RaftHost.open(a, io, tmp.dir, 1, 64 * 1024);
        defer reopened.host.deinit();
        defer reopened.recovery.deinit();
        try std.testing.expect(!reopened.recovery.groups.contains(g));
    }

    // 2. Missing committed command payload in both RAM cache and `SharedWal` MUST return `error.CorruptLog`
    //    instead of silently advancing `applied_index`.
    {
        var tmp2 = std.testing.tmpDir(.{});
        defer tmp2.cleanup();
        var o2 = try RaftHost.open(a, io, tmp2.dir, 1, 64 * 1024);
        defer o2.host.deinit();
        defer o2.recovery.deinit();

        try o2.host.addGroup(g, cfg, .{ .incoming = &voters }, null);
        try o2.host.campaign(g);
        _ = try o2.host.flushGroupCommit();

        const p = try t.Buffer.copy(a, "committed-cmd");
        defer p.release();
        try o2.host.propose(g, p);
        _ = try o2.host.flushGroupCommit();

        // Simulate a missing WAL entry at committed command index 2 by clearing `rep.entries`
        // and `wal.locations`, then rewinding `rep.applied_index` and stepping an apply turn.
        const rep = o2.host.groups.get(g).?;
        const cmd_idx = rep.applied_index;
        try std.testing.expect(cmd_idx >= 2);
        if (rep.entries.fetchRemove(cmd_idx)) |kv| {
            var ev = kv.value;
            ev.deinit();
        }
        _ = o2.host.wal.locations.remove(.{ .group = g, .index = cmd_idx });
        rep.applied_index = cmd_idx - 1;
        var fake_turn = t.Turn.init(a);
        try fake_turn.emit(.{ .apply = .{ .first = cmd_idx, .last = cmd_idx } });
        try std.testing.expectError(error.CorruptLog, o2.host.consumeTurn(rep, &fake_turn));
        try std.testing.expectEqual(cmd_idx - 1, rep.applied_index);
    }
}

test "ZS-372 RaftHost.effectiveFreezeTail tracks BRSHDFRZ in O(1) RAM across propose/apply/reboot and Core batches multi-entry fetches" {
    const a = std.testing.allocator;
    const io = std.testing.io;

    const g: t.GroupId = 101;
    const cfg = GroupConfig{
        .timing = .{ .heartbeat = 1, .election_min = 4, .election_max = 8 },
        .limits = .{ .metadata_bytes = 256 * 1024, .cached_bytes = 256 * 1024, .peer_inflight_bytes = 64 * 1024, .message_bytes = 64 * 1024, .pending_reads = 8 },
        .seed = 372,
    };

    const mkFreeze = struct {
        fn f(alloc: A, sid: u64, frozen: bool, epoch: u64) !*t.Buffer {
            var raw: [25]u8 = undefined;
            @memcpy(raw[0..8], "BRSHDFRZ");
            std.mem.writeInt(u64, raw[8..16], sid, .little);
            raw[16] = @intFromBool(frozen);
            std.mem.writeInt(u64, raw[17..25], epoch, .little);
            return t.Buffer.copy(alloc, &raw);
        }
    }.f;

    // 1. O(1) RAM tracking across uncommitted propose -> unfreeze -> reboot recovery (even with tiny `cached_bytes`).
    {
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        const voters3 = [_]t.NodeId{ 1, 2, 3 };
        const solo = [_]t.NodeId{1};

        {
            var o = try RaftHost.open(a, io, tmp.dir, 1, 64 * 1024);
            defer o.host.deinit();
            defer o.recovery.deinit();

            // Become sole-voter leader first, then test uncommitted pre-flush freeze visibility
            // AND persisted unapplied freeze visibility across reboot.
            try o.host.addGroup(g, cfg, .{ .incoming = &solo }, null);
            try o.host.campaign(g);
            _ = try o.host.flushGroupCommit();
            for (o.host.committed.items) |*ce| ce.deinit();
            o.host.committed.clearRetainingCapacity();

            // Propose `BRSHDFRZ(frozen=true)` WITHOUT flushing yet: `effectiveFreezeTail` MUST
            // immediately observe `true` in O(1) RAM before `flushGroupCommit()`!
            const frz_on = try mkFreeze(a, 101, true, 1);
            defer frz_on.release();
            try o.host.propose(g, frz_on);
            try std.testing.expect(o.host.effectiveFreezeTail(g, 101, false));
            try std.testing.expect(!o.host.effectiveFreezeTail(g, 999, false)); // different shard_id unaffected

            // Follow with `BRSHDFRZ(frozen=false)` in the same batch: latest unapplied barrier wins!
            const frz_off = try mkFreeze(a, 101, false, 2);
            defer frz_off.release();
            try o.host.propose(g, frz_off);
            try std.testing.expect(!o.host.effectiveFreezeTail(g, 101, false));

            // Propose a final `BRSHDFRZ(frozen=true)` and flush to WAL so it commits & applies.
            const frz_on2 = try mkFreeze(a, 101, true, 3);
            defer frz_on2.release();
            try o.host.propose(g, frz_on2);
            try std.testing.expect(o.host.effectiveFreezeTail(g, 101, false));
            _ = try o.host.flushGroupCommit();
            // Once applied (`rep.applied_index == log.last()`), `pending_freezes` is pruned cleanly.
            const rep = o.host.groups.get(g).?;
            try std.testing.expectEqual(@as(usize, 0), rep.pending_freezes.items.len);
        }

        // Reboot with `known_applied = 1` (unapplied tail contains the persisted `BRSHDFRZ(true)`)
        // AND tiny `cached_bytes = 1` (forcing all command payloads out of `rep.entries`!).
        {
            var o = try RaftHost.open(a, io, tmp.dir, 1, 64 * 1024);
            defer o.host.deinit();
            defer o.recovery.deinit();

            var tight_cfg = cfg;
            tight_cfg.known_applied = 1;
            tight_cfg.limits.cached_bytes = 1;
            try o.host.addGroup(g, tight_cfg, .{ .incoming = &solo }, o.recovery.groups.getPtr(g));
            const rep = o.host.groups.get(g).?;
            // Promote to leader via campaign (or check directly after winning election).
            rep.core.role = .leader;
            try std.testing.expect(rep.pending_freezes.items.len >= 1);
            try std.testing.expect(o.host.effectiveFreezeTail(g, 101, false));
        }

        // 2. Multi-entry `.fetch` batching: when a lagging peer needs 5 consecutive evicted
        //    entries, `Core` emits ONE batched `.fetch(first..last)` covering all 5!
        var tmp_b = std.testing.tmpDir(.{});
        defer tmp_b.cleanup();
        var ob = try RaftHost.open(a, io, tmp_b.dir, 1, 64 * 1024);
        defer ob.host.deinit();
        defer ob.recovery.deinit();
        try ob.host.addGroup(g, cfg, .{ .incoming = &voters3 }, null);
        const rep = ob.host.groups.get(g).?;
        // Elect node 1 cleanly via pre-vote + vote from node 2.
        try ob.host.campaign(g);
        _ = try ob.host.flushGroupCommit();
        try ob.host.deliver(.{ .group = g, .from = 2, .to = 1, .term = rep.core.hard.term + 1, .body = .{ .pre_vote_reply = .{ .granted = true } } });
        _ = try ob.host.flushGroupCommit();
        try ob.host.deliver(.{ .group = g, .from = 2, .to = 1, .term = rep.core.hard.term, .body = .{ .vote_reply = .{ .granted = true } } });
        _ = try ob.host.flushGroupCommit();
        try std.testing.expectEqual(t.Role.leader, rep.core.role);

        // Commit 5 entries with node 2 while node 3 is offline, evicting `core.log` payloads.
        for (0..5) |_| {
            const p = try t.Buffer.copy(a, "batch-fetch-item");
            defer p.release();
            try ob.host.propose(g, p);
        }
        _ = try ob.host.flushGroupCommit();
        const last_idx = rep.core.log.last();
        try ob.host.deliver(.{ .group = g, .from = 2, .to = 1, .term = rep.core.hard.term, .body = .{ .append_reply = .{ .index = last_idx } } });
        _ = try ob.host.flushGroupCommit();
        // Force eviction of payload cache in `core.log` through `last_idx`.
        rep.core.log.evict(last_idx);

        // Bring node 3 online at `matched = 0, next = 2` and ack index 1: `Core.step` MUST emit ONE multi-entry `.fetch` (`last > first`)!
        if (rep.core.progressFor(3)) |p3| {
            p3.online = true;
            p3.matched = 0;
            p3.next = 2;
            p3.inflight = 0;
            p3.fetch = null;
        }
        var t_fetch = try rep.core.step(.{ .receive = .{ .group = g, .from = 3, .to = 1, .term = rep.core.hard.term, .body = .{ .append_reply = .{ .index = 1 } } } });
        defer t_fetch.deinit();
        var saw_batched_fetch = false;
        for (t_fetch.outputs.items) |out| {
            if (out == .fetch) {
                if (out.fetch.peer == 3 and out.fetch.last > out.fetch.first) {
                    saw_batched_fetch = true;
                }
            }
        }
        try std.testing.expect(saw_batched_fetch);
    }
}

test "ZS-383 RaftHost.addGroup fails closed on corrupt committed configuration entry" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const g: t.GroupId = 19;
    {
        var opened = try shared_wal.SharedWal.open(a, io, tmp.dir, 64 * 1024);
        defer opened.recovery.deinit();
        defer opened.wal.deinit();
        const bad_cfg = try t.Buffer.copy(a, "corrupt-configuration-payload");
        defer bad_cfg.release();
        const ents = [_]t.Entry{.{ .index = 1, .term = 1, .kind = .configuration, .payload = bad_cfg }};
        try opened.wal.commitBatch(&.{.{
            .group = g,
            .id = 1,
            .hard = .{ .term = 1, .vote = 1, .commit = 1 },
            .entries = &ents,
        }});
    }

    var ob = try RaftHost.open(a, io, tmp.dir, 1, 64 * 1024);
    defer ob.host.deinit();
    defer ob.recovery.deinit();
    const voters = [_]t.NodeId{1};
    const cfg = GroupConfig{
        .timing = .{ .heartbeat = 1, .election_min = 4, .election_max = 8 },
        .limits = .{ .metadata_bytes = 64 * 1024, .cached_bytes = 64 * 1024, .peer_inflight_bytes = 64 * 1024, .message_bytes = 4096, .pending_reads = 8 },
    };
    const rg = ob.recovery.groups.getPtr(g);
    const res = ob.host.addGroup(g, cfg, .{ .incoming = &voters }, rg);
    try std.testing.expect(std.meta.isError(res));
}

test "ZS-481 RaftHost zero-alloc evictEntriesThrough >256 entries and infallible detachGroupMemory" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var ob = try RaftHost.open(a, io, tmp.dir, 1, 1024 * 1024);
    defer ob.host.deinit();
    defer ob.recovery.deinit();

    const g: t.GroupId = 77;
    const voters = [_]t.NodeId{1};
    const cfg = GroupConfig{
        .timing = .{ .heartbeat = 1, .election_min = 4, .election_max = 8 },
        .limits = .{ .metadata_bytes = 256 * 1024, .cached_bytes = 256 * 1024, .peer_inflight_bytes = 256 * 1024, .message_bytes = 4096, .pending_reads = 8 },
    };
    try ob.host.addGroup(g, cfg, .{ .incoming = &voters }, null);
    const rep = ob.host.groups.get(g).?;

    // Populate 320 cached entries (> 256 stack batch size) and evict through 300.
    for (1..321) |idx| {
        const b = try t.Buffer.copy(a, "payload");
        try rep.entries.put(a, @intCast(idx), .{
            .index = @intCast(idx),
            .term = 1,
            .kind = .command,
            .payload = b,
        });
    }
    try std.testing.expectEqual(@as(usize, 320), rep.entries.count());
    ob.host.evictEntriesThrough(rep, 300);
    try std.testing.expectEqual(@as(usize, 20), rep.entries.count());
    try std.testing.expect(rep.entries.get(300) == null);
    try std.testing.expect(rep.entries.get(301) != null);

    // `detachGroupMemory` removes group from RAM infallibly with zero leaks.
    try std.testing.expect(ob.host.detachGroupMemory(g));
    try std.testing.expect(!ob.host.detachGroupMemory(g));
    try std.testing.expect(!ob.host.groups.contains(g));
}
