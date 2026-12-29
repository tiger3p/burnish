//! Stage 2 Deterministic Multi-Raft (`RaftHost`) + Real `SharedWal(BRWAL005)` + HLC DST (`ZS-324`).
//!
//! Runs a 3-node Multi-Raft cluster hosting 4 concurrent Raft groups per node
//! (`Meta-Raft group=0` + 3 `Shard-Raft` groups) over per-node in-memory `SimIo`:
//! - Dirty/Durable 2-stage virtual disk (no OS fsync latency -> 50,000x faster!)
//! - Real `BRWAL005` frame codec, Zstd compression, CRC32C, rolling 4 KiB segments
//! - Real `transport/frame.zig` wire multiplexing with delay/drop/dup/reorder/asymmetric partition
//! - Injected `ENOSPC` / `EIO` (including torn write prefixes), sudden power-loss crashes
//!   (dirty write evaporation, torn tail frames, unsynced unlink resurrection), `compactGroup`,
//!   `reclaimWalSegments`, and per-node virtual HLC clock skew (`Clock.real` jumps).
//!
//! Verifies across every tick and every crash recovery:
//! 1. Per-group Election Safety & State Machine Safety (exact payload + replicated HLC `commit_ts` parity).
//! 2. Zero `CorruptLog` / `InvalidRecovery` and zero loss of committed entries, `HardState`, or `Snapshot`
//!    across `compactGroup`, `reclaimWalSegments`, `ENOSPC`/`EIO`, and `crashPowerLoss`.
//! 3. Strict per-shard and global `closed_ts` HLC monotonicity even under clock skew.
//! 4. Post-heal Liveness Convergence across all 4 Raft groups.
const std = @import("std");
const A = std.mem.Allocator;
const raft_host = @import("raft_host.zig");
const RaftHost = raft_host.RaftHost;
const GroupConfig = raft_host.GroupConfig;
const t = @import("../consensus/types.zig");
const frame = @import("../transport/frame.zig");
const hlc = @import("../journal/hlc.zig");
const SimIo = @import("../journal/sim_io.zig").SimIo;
const meta_state = @import("../cluster/meta_state.zig");

const num_nodes: usize = 3;
const groups = [_]t.GroupId{ t.meta_group, 1, 2, 3 };
const all_voters = [_]t.NodeId{ 1, 2, 3 };
const wal_segment_bytes: u64 = 4096;

pub const HostDstStats = struct {
    seed: u64,
    ticks: u64 = 0,
    proposals: u64 = 0,
    committed_entries: u64 = 0,
    compactions: u64 = 0,
    reclaimed_segments: u64 = 0,
    wal_faults: u64 = 0,
    power_losses: u64 = 0,
    frames_sent: u64 = 0,
    frames_dropped: u64 = 0,
};

const GroupTermKey = struct { group: t.GroupId, term: u64 };
const GroupIndexKey = struct { group: t.GroupId, index: u64 };

const CommittedOracle = struct {
    term: u64,
    commit_ts: hlc.Timestamp,
    payload: ?[]u8,

    fn deinit(self: *CommittedOracle, a: A) void {
        if (self.payload) |p| a.free(p);
        self.* = undefined;
    }
};

const WirePacket = struct {
    deliver_at: u64,
    from: usize,
    to: usize,
    bytes: []u8,

    fn deinit(self: *WirePacket, a: A) void {
        a.free(self.bytes);
        self.* = undefined;
    }
};

const DurableWatermark = struct {
    term: u64 = 0,
    vote: t.NodeId = 0,
    commit: u64 = 0,
    snap_index: u64 = 0,
};

const HostNode = struct {
    id: t.NodeId,
    sim_io: SimIo,
    host: RaftHost = undefined,
    alive: bool = false,
    /// Tracks durable Raft hard state & snapshot watermarks observed after successful
    /// `flushGroupCommit()` / `compactGroup()`, verifying zero regression after `crashPowerLoss`.
    durable_marks: [groups.len]DurableWatermark = @splat(.{}),
    /// Monotonic closed_ts watermarks per shard & globally on this node.
    last_global_closed: hlc.Timestamp = 0,
    last_shard_closed: [groups.len]hlc.Timestamp = @splat(0),

    fn deinit(self: *HostNode) void {
        if (self.alive) {
            self.host.deinit();
            self.alive = false;
        }
        self.sim_io.deinit();
    }
};

fn groupSlot(g: t.GroupId) usize {
    for (groups, 0..) |cand, i| if (cand == g) return i;
    unreachable;
}

fn makeGroupCfg(node_id: t.NodeId, group: t.GroupId, seed: u64) GroupConfig {
    return .{
        .timing = .{ .heartbeat = 2, .election_min = 6, .election_max = 14 },
        .limits = .{
            .metadata_bytes = 256 * 1024,
            .cached_bytes = 256 * 1024,
            .peer_inflight_bytes = 64 * 1024,
            .message_bytes = 32 * 1024,
            .pending_reads = 32,
        },
        .seed = (seed *% 0x9E3779B97F4A7C15) ^ (node_id *% 31) ^ (group *% 131) | 1,
    };
}

pub const HostSimulator = struct {
    allocator: A,
    seed: u64,
    rng: std.Random.DefaultPrng,
    nodes: [num_nodes]HostNode = undefined,
    blocked: [num_nodes][num_nodes]bool = @splat(@splat(false)),
    net: std.ArrayList(WirePacket) = .empty,
    epoch: [16]u8 = @splat(0x5A),
    wire_seq: u64 = 1,
    now: u64 = 0,
    in_chaos: bool = true,
    next_cmd: u64 = 1,
    term_leader: std.AutoHashMapUnmanaged(GroupTermKey, t.NodeId) = .empty,
    oracle: std.AutoHashMapUnmanaged(GroupIndexKey, CommittedOracle) = .empty,
    stats: HostDstStats,

    pub fn init(a: A, seed: u64) !HostSimulator {
        var sim = HostSimulator{
            .allocator = a,
            .seed = seed,
            .rng = .init(if (seed == 0) 1 else seed),
            .stats = .{ .seed = seed },
        };
        var made: usize = 0;
        errdefer {
            for (0..made) |i| sim.nodes[i].deinit();
            sim.deinitMaps();
        }
        for (0..num_nodes) |i| {
            const nid: t.NodeId = @intCast(i + 1);
            sim.nodes[i] = .{
                .id = nid,
                .sim_io = SimIo.init(a, seed ^ (nid *% 0xBF58476D1CE4E5B9)),
            };
            // Give each node an initial realistic virtual clock skew within ±120 ms
            const init_skew: i64 = sim.rng.random().intRangeAtMost(i64, -120, 120);
            sim.nodes[i].sim_io.skewRealMs(init_skew);
            made += 1;
        }
        // IMPORTANT: `RaftHost.open` stores `&sim_io` inside `io.userdata`, so open
        // hosts ONLY after `sim` is in its final memory location (caller calls `bootAll`).
        return sim;
    }

    pub fn bootAll(self: *HostSimulator) !void {
        for (0..num_nodes) |i| {
            try self.openNode(i, false);
        }
    }

    fn openNode(self: *HostSimulator, idx: usize, verify_watermarks: bool) !void {
        const node = &self.nodes[idx];
        var res = try RaftHost.open(self.allocator, node.sim_io.io(), node.sim_io.rootDir(), node.id, wal_segment_bytes);
        defer res.recovery.deinit();
        node.host = res.host;
        // Keep RAM entry cache small (8 entries) so `.fetch` reads from real `SharedWal` constantly!
        node.host.max_cached_entries = 8;
        errdefer node.host.deinit();

        for (groups, 0..) |gid, gi| {
            const rg_ptr = res.recovery.groups.getPtr(gid);
            if (verify_watermarks) {
                const wm = node.durable_marks[gi];
                if (wm.term > 0 or wm.snap_index > 0) {
                    const rg = rg_ptr orelse return error.DurableGroupLostAfterCrash;
                    if (rg.hard.term < wm.term) return error.DurableHardStateTermRegressed;
                    if (rg.hard.term == wm.term and wm.vote != 0 and rg.hard.vote != wm.vote) {
                        return error.DurableHardStateVoteLost;
                    }
                    if (rg.hard.commit < wm.commit) return error.DurableCommitRegressed;
                    const rec_snap = if (rg.snapshot) |s| s.index else 0;
                    if (rec_snap < wm.snap_index) return error.DurableSnapshotLostAfterReclaim;
                }
            }
            try node.host.addGroup(gid, makeGroupCfg(node.id, gid, self.seed), .{ .incoming = &all_voters }, rg_ptr);
        }
        node.alive = true;
    }

    fn deinitMaps(self: *HostSimulator) void {
        for (self.net.items) |*p| p.deinit(self.allocator);
        self.net.deinit(self.allocator);
        self.term_leader.deinit(self.allocator);
        var it = self.oracle.valueIterator();
        while (it.next()) |o| o.deinit(self.allocator);
        self.oracle.deinit(self.allocator);
    }

    pub fn deinit(self: *HostSimulator) void {
        for (0..num_nodes) |i| self.nodes[i].deinit();
        self.deinitMaps();
        self.* = undefined;
    }

    pub fn run(self: *HostSimulator, chaos_ticks: u64, heal_ticks: u64) !HostDstStats {
        try self.bootAll();
        self.in_chaos = true;

        // Verify HLC skew guard once per simulation (excessive >500ms skew fails closed!)
        {
            const base_ms: u64 = @intCast(@divTrunc(self.nodes[0].sim_io.real_ns, std.time.ns_per_ms));
            try std.testing.expectError(
                error.ClockSkewExceeded,
                self.nodes[0].host.clock.observe(hlc.pack(base_ms + 2000, 0)),
            );
        }

        var tick: u64 = 0;
        while (tick < chaos_ticks) : (tick += 1) {
            try self.stepTick();
        }

        try self.healAndVerifyLiveness(heal_ticks);
        return self.stats;
    }

    fn stepTick(self: *HostSimulator) !void {
        self.now += 1;
        self.stats.ticks += 1;
        const r = self.rng.random();

        // 1. Advance virtual clocks (with bounded independent drift/skew during chaos)
        for (0..num_nodes) |i| {
            self.nodes[i].sim_io.advanceMs(10);
            if (self.in_chaos and r.intRangeAtMost(u8, 0, 99) < 8) {
                const skew = r.intRangeAtMost(i64, -40, 40);
                self.nodes[i].sim_io.skewRealMs(skew);
            }
        }

        // 2. Deliver due framed Raft messages
        try self.deliverNetwork();

        // 3. Drive shared tick wheel (`tickAll`) + group-commit WAL (`flushGroupCommit`) + installs
        for (0..num_nodes) |i| {
            const node = &self.nodes[i];
            if (!node.alive) continue;

            try node.host.tickAll(self.now, r.int(u64));

            // Inject transient ENOSPC / EIO faults on WAL write or fsync (~5% during chaos)
            if (self.in_chaos and node.host.pending_persists.items.len != 0 and r.intRangeAtMost(u8, 0, 99) < 5) {
                const fkind: @import("../journal/sim_io.zig").FaultKind = if (r.boolean()) .no_space else .io_error;
                if (r.boolean()) {
                    node.sim_io.fault = .{ .write_err = fkind, .torn_write_prefix = r.boolean(), .one_shot = true };
                } else {
                    node.sim_io.fault = .{ .sync_err = fkind, .one_shot = true };
                }
            }

            const wal_fsyncs_before = node.host.wal.fsync_count;
            if (node.host.flushGroupCommit()) |_| {
                self.recordDurableWatermarks(i, node.host.wal.fsync_count > wal_fsyncs_before);
            } else |err| switch (err) {
                error.NoSpaceLeft, error.InputOutput, error.StableBarrierFailed, error.JournalSpaceExhausted => {
                    self.stats.wal_faults += 1;
                    // Clear fault so future ticks can retry cleanly (mirrors operator/reclaim recovery)
                    node.sim_io.fault = .{};
                },
                else => return err,
            }

            // Complete pending snapshot installs on lagging followers
            if (node.host.pending_installs.items.len != 0) {
                var installs = node.host.pending_installs;
                node.host.pending_installs = .empty;
                defer {
                    for (installs.items) |*ins| ins.deinit(self.allocator);
                    installs.deinit(self.allocator);
                }
                for (installs.items) |ins| {
                    try node.host.completeInstall(ins.group, ins.snapshot.index);
                }
                const ins_wal_fsyncs_before = node.host.wal.fsync_count;
                if (node.host.flushGroupCommit()) |_| {
                    self.recordDurableWatermarks(i, node.host.wal.fsync_count > ins_wal_fsyncs_before);
                } else |err| switch (err) {
                    error.NoSpaceLeft, error.InputOutput, error.StableBarrierFailed, error.JournalSpaceExhausted => {
                        self.stats.wal_faults += 1;
                        node.sim_io.fault = .{};
                    },
                    else => return err,
                }
            }

            try self.drainOutbox(i);
            try self.drainAndVerifyCommitted(i);
        }

        // 4. Chaos mutations, compactions, WAL reclamation, partitions, power-loss crashes
        if (self.in_chaos) {
            try self.injectChaos();
        }

        // 5. Per-tick safety & HLC monotonicity checks
        try self.checkInvariants();
    }

    fn recordDurableWatermarks(self: *HostSimulator, idx: usize, did_fsync: bool) void {
        const node = &self.nodes[idx];
        for (groups, 0..) |gid, gi| {
            const rep = node.host.groups.get(gid) orelse continue;
            if (node.host.hasPendingPersistFor(gid)) continue;
            if (rep.durable_term > node.durable_marks[gi].term) {
                node.durable_marks[gi].term = rep.durable_term;
                node.durable_marks[gi].vote = rep.durable_vote;
            } else if (rep.durable_term == node.durable_marks[gi].term and rep.durable_vote != 0) {
                node.durable_marks[gi].vote = rep.durable_vote;
            }
            // Pure volatile `commitIndex` updates use `appendBuffered` (no fsync);
            // only record `commit` as durable when `commitBatch` actually executed a file sync.
            if (did_fsync and rep.core.hard.commit > node.durable_marks[gi].commit and rep.core.stable >= rep.core.hard.commit) {
                node.durable_marks[gi].commit = rep.core.hard.commit;
            }
            if (rep.core.available_snapshot) |s| {
                if (s.index > node.durable_marks[gi].snap_index) {
                    node.durable_marks[gi].snap_index = s.index;
                }
            }
        }
    }

    fn drainOutbox(self: *HostSimulator, idx: usize) !void {
        const node = &self.nodes[idx];
        if (node.host.outbox.items.len == 0) return;
        var batch = node.host.outbox;
        node.host.outbox = .empty;
        defer {
            for (batch.items) |*m| m.deinit();
            batch.deinit(self.allocator);
        }

        const r = self.rng.random();
        for (batch.items) |out| {
            const to_i: usize = @intCast(out.message.to - 1);
            if (to_i >= num_nodes) continue;
            self.stats.frames_sent += 1;
            if (self.blocked[idx][to_i]) {
                self.stats.frames_dropped += 1;
                continue;
            }
            if (self.in_chaos and r.intRangeAtMost(u8, 0, 99) < 10) {
                self.stats.frames_dropped += 1;
                continue;
            }
            if (self.net.items.len >= 2048) {
                self.stats.frames_dropped += 1;
                continue;
            }
            const wire_bytes = try frame.encode(self.allocator, out.message, self.wire_seq, self.epoch);
            self.wire_seq += 1;
            errdefer self.allocator.free(wire_bytes);

            if (self.in_chaos and r.intRangeAtMost(u8, 0, 99) < 5) {
                const dup_bytes = try self.allocator.dupe(u8, wire_bytes);
                try self.net.append(self.allocator, .{
                    .deliver_at = self.now + r.intRangeAtMost(u64, 1, 4),
                    .from = idx,
                    .to = to_i,
                    .bytes = dup_bytes,
                });
            }
            const delay: u64 = if (self.in_chaos) r.intRangeAtMost(u64, 1, 3) else 1;
            try self.net.append(self.allocator, .{
                .deliver_at = self.now + delay,
                .from = idx,
                .to = to_i,
                .bytes = wire_bytes,
            });
        }
    }

    fn deliverNetwork(self: *HostSimulator) !void {
        const r = self.rng.random();
        var i: usize = 0;
        while (i < self.net.items.len) {
            if (self.net.items[i].deliver_at > self.now) {
                i += 1;
                continue;
            }
            if (self.in_chaos and i + 1 < self.net.items.len and r.boolean()) {
                var j = i + 1;
                while (j < self.net.items.len) : (j += 1) {
                    if (self.net.items[j].deliver_at <= self.now) {
                        std.mem.swap(WirePacket, &self.net.items[i], &self.net.items[j]);
                        break;
                    }
                }
            }
            var pkt = self.net.swapRemove(i);
            defer pkt.deinit(self.allocator);
            if (!self.nodes[pkt.to].alive or self.blocked[pkt.from][pkt.to]) continue;

            var dec = try frame.decode(self.allocator, pkt.bytes, 1024 * 1024);
            defer dec.deinit();
            self.nodes[pkt.to].host.deliver(dec.message) catch |err| switch (err) {
                error.CacheExhausted, error.MetadataExhausted => continue,
                else => return err,
            };
        }
    }

    fn drainAndVerifyCommitted(self: *HostSimulator, idx: usize) !void {
        const node = &self.nodes[idx];
        if (node.host.committed.items.len == 0) return;
        var batch = node.host.committed;
        node.host.committed = .empty;
        defer {
            for (batch.items) |*ce| ce.deinit();
            batch.deinit(self.allocator);
        }

        for (batch.items) |ce| {
            self.stats.committed_entries += 1;
            const key = GroupIndexKey{ .group = ce.group, .index = ce.index };
            const bytes: ?[]const u8 = if (ce.payload) |p| p.bytes() else null;
            if (self.oracle.get(key)) |expected| {
                if (expected.term != ce.term) return error.HostStateMachineTermMismatch;
                // Shard groups replicate exact leader HLC `commit_ts` inside `BRTS0001`!
                if (ce.group != t.meta_group and expected.commit_ts != ce.commit_ts) {
                    return error.HostReplicatedHlcMismatch;
                }
                const both_null = expected.payload == null and bytes == null;
                const both_eq = expected.payload != null and bytes != null and std.mem.eql(u8, expected.payload.?, bytes.?);
                if (!both_null and !both_eq) return error.HostStateMachinePayloadMismatch;
            } else {
                const copy: ?[]u8 = if (bytes) |b| try self.allocator.dupe(u8, b) else null;
                errdefer if (copy) |c| self.allocator.free(c);
                try self.oracle.put(self.allocator, key, .{
                    .term = ce.term,
                    .commit_ts = ce.commit_ts,
                    .payload = copy,
                });
            }
        }
    }

    fn findGroupLeader(self: *const HostSimulator, gid: t.GroupId) ?usize {
        var best: ?usize = null;
        var best_term: u64 = 0;
        for (0..num_nodes) |i| {
            if (!self.nodes[i].alive) continue;
            const rep = self.nodes[i].host.groups.get(gid) orelse continue;
            if (rep.core.role == .leader and rep.core.hard.term >= best_term) {
                best = i;
                best_term = rep.core.hard.term;
            }
        }
        return best;
    }

    fn injectChaos(self: *HostSimulator) !void {
        const r = self.rng.random();

        // A. Proposals across Meta-Raft and Shard-Raft groups (triggers multi-group 1-fsync batching!)
        for (groups) |gid| {
            if (self.findGroupLeader(gid)) |li| {
                if (r.intRangeAtMost(u8, 0, 99) < 35) {
                    var tmp_buf: [64]u8 = undefined;
                    const payload_slice = if (gid == t.meta_group)
                        std.fmt.bufPrint(&tmp_buf, "{s}op-{d}", .{ meta_state.magic, self.next_cmd }) catch unreachable
                    else
                        std.fmt.bufPrint(&tmp_buf, "shard-{d}-doc-{d}-seed-{d}", .{ gid, self.next_cmd, self.seed % 1000 }) catch unreachable;
                    const buf = try t.Buffer.copy(self.allocator, payload_slice);
                    defer buf.release();
                    if (self.nodes[li].host.propose(gid, buf)) |_| {
                        self.next_cmd += 1;
                        self.stats.proposals += 1;
                    } else |_| {}
                }
            }
        }

        // B. Compaction + O(1) SharedWal segment reclamation (`compactGroup` + `reclaimWalSegments`)
        if (r.intRangeAtMost(u8, 0, 99) < 12) {
            const ni = r.uintLessThan(usize, num_nodes);
            const node = &self.nodes[ni];
            if (node.alive) {
                const gid = groups[r.uintLessThan(usize, groups.len)];
                if (node.host.groups.get(gid)) |rep| {
                    if (rep.applied_index > rep.core.log.base_index + 3 and rep.core.applied >= rep.applied_index) {
                        const ckpt_idx = rep.core.applied;
                        if (rep.core.log.term(ckpt_idx)) |ckpt_term| {
                            var manifest: [32]u8 = @splat(0);
                            std.mem.writeInt(u64, manifest[0..8], ckpt_idx, .little);
                            std.mem.writeInt(u64, manifest[8..16], ckpt_term, .little);
                            const snap = t.Snapshot{
                                .index = ckpt_idx,
                                .term = ckpt_term,
                                .configuration = rep.core.configuration,
                                .manifest = manifest,
                            };
                            const cp_wal_fsyncs_before = node.host.wal.fsync_count;
                            if (node.host.compactGroup(gid, snap)) |reclaimed| {
                                self.stats.compactions += 1;
                                self.stats.reclaimed_segments += reclaimed;
                                self.recordDurableWatermarks(ni, node.host.wal.fsync_count > cp_wal_fsyncs_before);
                            } else |err| switch (err) {
                                error.NoSpaceLeft, error.InputOutput, error.StableBarrierFailed, error.JournalSpaceExhausted => {
                                    self.stats.wal_faults += 1;
                                    node.sim_io.fault = .{};
                                },
                                else => return err,
                            }
                        }
                    }
                }
                if (r.boolean()) {
                    // Occasionally inject a one-shot `dir_sync_err` to exercise unsynced-unlink resurrection!
                    if (r.intRangeAtMost(u8, 0, 99) < 10) {
                        node.sim_io.fault = .{ .dir_sync_err = .io_error, .one_shot = true };
                    }
                    if (node.host.reclaimWalSegments(r.boolean())) |extra| {
                        self.stats.reclaimed_segments += extra;
                    } else |err| switch (err) {
                        error.NoSpaceLeft, error.InputOutput, error.StableBarrierFailed, error.JournalSpaceExhausted => {
                            self.stats.wal_faults += 1;
                            node.sim_io.fault = .{};
                        },
                        else => return err,
                    }
                }
            }
        }

        // C. Asymmetric network partitions (~5% per tick)
        const p_roll = r.intRangeAtMost(u8, 0, 99);
        if (p_roll < 2) {
            const victim = r.uintLessThan(usize, num_nodes);
            const asym = r.boolean();
            for (0..num_nodes) |j| {
                if (j == victim) continue;
                self.blocked[victim][j] = true;
                if (!asym) self.blocked[j][victim] = true;
            }
        } else if (p_roll < 6) {
            self.blocked = @splat(@splat(false));
        }

        // D. Sudden power-loss crash (`SimIo.crashPowerLoss` + cold WAL recovery, ~3% per tick)
        const c_roll = r.intRangeAtMost(u8, 0, 99);
        if (c_roll < 2) {
            var alive_cnt: usize = 0;
            for (0..num_nodes) |i| if (self.nodes[i].alive) {
                alive_cnt += 1;
            };
            if (alive_cnt >= 2) {
                const victim = r.uintLessThan(usize, num_nodes);
                if (self.nodes[victim].alive) {
                    self.nodes[victim].host.deinit();
                    self.nodes[victim].alive = false;
                    // Fresh boot conservatively resets in-memory closed_ts to 0 until WAL replay / ticks advance it.
                    self.nodes[victim].last_shard_closed = @splat(0);
                    self.nodes[victim].last_global_closed = 0;
                    // Simulate dirty evaporation, torn tail writes, and unsynced unlink resurrection!
                    try self.nodes[victim].sim_io.crashPowerLoss(r, true);
                    self.stats.power_losses += 1;
                }
            }
        } else if (c_roll < 10) {
            for (0..num_nodes) |i| {
                if (!self.nodes[i].alive and r.boolean()) {
                    try self.openNode(i, true);
                }
            }
        }
    }

    fn checkInvariants(self: *HostSimulator) !void {
        for (0..num_nodes) |i| {
            const node = &self.nodes[i];
            if (!node.alive) continue;

            // 1. Per-group Election Safety
            for (groups, 0..) |gid, gi| {
                const rep = node.host.groups.get(gid) orelse continue;
                if (rep.core.role == .leader) {
                    const gop = try self.term_leader.getOrPut(self.allocator, .{ .group = gid, .term = rep.core.hard.term });
                    if (gop.found_existing) {
                        if (gop.value_ptr.* != node.id) return error.HostElectionSafetyViolation;
                    } else {
                        gop.value_ptr.* = node.id;
                    }
                }

                // 2. Per-shard HLC ClosedTimestamp monotonicity!
                if (gid != t.meta_group) {
                    const sc = node.host.shardClosed(gid);
                    if (sc < node.last_shard_closed[gi]) return error.ShardClosedTsRegressed;
                    node.last_shard_closed[gi] = sc;
                }
            }

            // 3. Global ClosedTimestamp monotonicity!
            const gc = node.host.closedTimestamp();
            if (gc < node.last_global_closed) return error.GlobalClosedTsRegressed;
            node.last_global_closed = gc;
        }
    }

    fn healAndVerifyLiveness(self: *HostSimulator, heal_ticks: u64) !void {
        self.in_chaos = false;
        self.blocked = @splat(@splat(false));

        for (0..num_nodes) |i| {
            self.nodes[i].sim_io.fault = .{};
            if (!self.nodes[i].alive) {
                try self.openNode(i, true);
            }
        }

        var probe_sent: [groups.len]bool = @splat(false);
        var probe_idx: [groups.len]u64 = @splat(0);
        var probe_term: [groups.len]u64 = @splat(0);
        var converged = false;

        var tick: u64 = 0;
        while (tick < heal_ticks) : (tick += 1) {
            try self.stepTick();

            var all_done = true;
            for (groups, 0..) |gid, gi| {
                if (probe_sent[gi]) {
                    // If a stale partitioned leader proposed the probe right as heal began
                    // and was superseded by a higher-term leader, retry on the healthy leader.
                    if (self.findGroupLeader(gid)) |li| {
                        const rep = self.nodes[li].host.groups.get(gid).?;
                        if (rep.core.hard.term != probe_term[gi]) {
                            probe_sent[gi] = false;
                        }
                    }
                }
                if (!probe_sent[gi]) {
                    all_done = false;
                    if (self.findGroupLeader(gid)) |li| {
                        var buf_mem: [48]u8 = undefined;
                        const s = if (gid == t.meta_group)
                            std.fmt.bufPrint(&buf_mem, "{s}heal-probe", .{meta_state.magic}) catch unreachable
                        else
                            std.fmt.bufPrint(&buf_mem, "heal-probe-g{d}", .{gid}) catch unreachable;
                        const payload = try t.Buffer.copy(self.allocator, s);
                        defer payload.release();
                        if (self.nodes[li].host.propose(gid, payload)) |_| {
                            const rep = self.nodes[li].host.groups.get(gid).?;
                            probe_sent[gi] = true;
                            probe_idx[gi] = rep.core.log.last();
                            probe_term[gi] = rep.core.hard.term;
                        } else |_| {}
                    }
                } else {
                    var applied_nodes: usize = 0;
                    for (0..num_nodes) |ni| {
                        const rep = self.nodes[ni].host.groups.get(gid).?;
                        if (rep.applied_index >= probe_idx[gi]) applied_nodes += 1;
                    }
                    if (applied_nodes < num_nodes) all_done = false;
                }
            }
            if (all_done) {
                converged = true;
                break;
            }
        }

        if (!converged) {
            std.debug.print("\n[ZS-324 Stage 2 LIVENESS FAIL seed={d} now={d}]\n", .{ self.seed, self.now });
            for (groups, 0..) |gid, gi| {
                std.debug.print("  group={d} probe_sent={} probe_idx={d}\n", .{ gid, probe_sent[gi], probe_idx[gi] });
                for (0..num_nodes) |ni| {
                    const rep = self.nodes[ni].host.groups.get(gid).?;
                    std.debug.print("    node={d} role={s} term={d} leader={d} last={d} commit={d} applied={d} base={d} faulted={} pend_p={d} held={d} pend_ins={d}\n", .{
                        self.nodes[ni].id,
                        @tagName(rep.core.role),
                        rep.core.hard.term,
                        rep.core.leader,
                        rep.core.log.last(),
                        rep.core.hard.commit,
                        rep.applied_index,
                        rep.core.log.base_index,
                        rep.core.faulted,
                        self.nodes[ni].host.pending_persists.items.len,
                        rep.held_sends.items.len,
                        self.nodes[ni].host.pending_installs.items.len,
                    });
                    if (rep.core.role == .leader) {
                        for (rep.core.progress.items) |p| {
                            std.debug.print("      peer={d} next={d} match={d} inflight={d} online={} active={} fetch={} snap={}\n", .{
                                p.id, p.next, p.matched, p.inflight, p.online, p.active, p.fetch != null, p.snapshot != null,
                            });
                        }
                    }
                }
            }
            return error.HostLivenessConvergenceViolation;
        }
    }
};

pub fn runSeed(a: A, seed: u64) !HostDstStats {
    var sim = try HostSimulator.init(a, seed);
    defer sim.deinit();
    return sim.run(140, 220);
}

test "ZS-324 Stage 2 RaftHost + SharedWal + HLC SimIo DST smoke (16 deterministic seeds: power loss, torn writes, ENOSPC/EIO, compaction, HLC skew)" {
    const a = std.testing.allocator;
    var total_committed: u64 = 0;
    var total_power_losses: u64 = 0;
    var total_wal_faults: u64 = 0;
    var total_compactions: u64 = 0;

    for (1..17) |s| {
        const st = runSeed(a, @intCast(s)) catch |err| {
            std.debug.print("ZS-324 Stage 2 Host DST FAILED on seed={d}: {s}\n", .{ s, @errorName(err) });
            return err;
        };
        total_committed += st.committed_entries;
        total_power_losses += st.power_losses;
        total_wal_faults += st.wal_faults;
        total_compactions += st.compactions;
    }

    try std.testing.expect(total_committed > 0);
    try std.testing.expect(total_power_losses > 0);
    try std.testing.expect(total_wal_faults > 0);
    try std.testing.expect(total_compactions > 0);
}
