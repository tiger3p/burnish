//! Deterministic Simulation Testing (DST / VOPR) Harness for Pure `consensus/core.zig` (`ZS-324`).
//!
//! Drives `N` `raft.Core` state machines strictly from a deterministic `seed: u64` over:
//! - Monotonic virtual clock (`now: u64`)
//! - Unreliable virtual network (random delay, drop, duplicate, reorder, asymmetric partitions)
//! - Out-of-order `.persisted` notifications + durable WAL prefix crash/restart recovery
//! - Delayed `.applied`, `.snapshot_applied`, and on-demand `.fetched` completions
//! - Full Raft operation surface: `propose`, `read`, `cancel_read`, `configure` (Joint Consensus),
//!   `transfer_campaign` (1-RTT TimeoutNow), `checkpoint`, and `evict`
//!
//! Verifies all 6 Raft safety & liveness invariants on every virtual tick:
//! 1. Election Safety (at most 1 leader per term across all history)
//! 2. Log Matching (matching `(index, term)` implies identical prefix)
//! 3. Leader Completeness (every leader contains all previously committed entries)
//! 4. State Machine Safety (identical `(term, kind, payload)` applied at every index)
//! 5. ReadIndex Linearizability (`read_ready.index >= global_commit_hwm_at_start` and `<= applied`)
//! 6. Liveness Convergence (after healing faults, elects leader, commits probe, completes linearizable read)
const std = @import("std");
const A = std.mem.Allocator;
const raft = @import("core.zig");
const t = @import("types.zig");
const codec = @import("../codec.zig");

pub const max_nodes: usize = 5;

pub const SimConfig = struct {
    seed: u64,
    node_count: usize = 3,
    chaos_ticks: u64 = 320,
    heal_ticks: u64 = 400,
    enable_joint_consensus: bool = true,
    enable_transfer: bool = true,
    enable_crashes: bool = true,
    enable_evict_snapshot: bool = true,
    enable_reads: bool = true,
};

pub const SimStats = struct {
    seed: u64,
    ticks: u64 = 0,
    proposals_submitted: u64 = 0,
    commits_reached: u64 = 0,
    reads_started: u64 = 0,
    reads_completed: u64 = 0,
    reads_cancelled: u64 = 0,
    transfers_triggered: u64 = 0,
    reconfigs_started: u64 = 0,
    checkpoints_taken: u64 = 0,
    snapshots_installed: u64 = 0,
    fetches_served: u64 = 0,
    crashes: u64 = 0,
    restarts: u64 = 0,
    packets_sent: u64 = 0,
    packets_dropped: u64 = 0,
    packets_duplicated: u64 = 0,
    max_term: u64 = 0,
};

const LogRecord = struct {
    term: u64,
    kind: t.Kind,
    payload: ?[]u8,

    fn clone(self: LogRecord, a: A) !LogRecord {
        return .{
            .term = self.term,
            .kind = self.kind,
            .payload = if (self.payload) |p| try a.dupe(u8, p) else null,
        };
    }

    fn deinit(self: *LogRecord, a: A) void {
        if (self.payload) |p| a.free(p);
        self.* = undefined;
    }

    fn eql(self: LogRecord, other: LogRecord) bool {
        if (self.term != other.term or self.kind != other.kind) return false;
        if (self.payload == null and other.payload == null) return true;
        if (self.payload == null or other.payload == null) return false;
        return std.mem.eql(u8, self.payload.?, other.payload.?);
    }
};

const OwnedEntry = struct {
    index: u64,
    term: u64,
    kind: t.Kind,
    payload: ?[]u8,

    fn fromEntry(a: A, e: t.Entry) !OwnedEntry {
        return .{
            .index = e.index,
            .term = e.term,
            .kind = e.kind,
            .payload = if (e.payload) |p| try a.dupe(u8, p.bytes()) else null,
        };
    }

    fn toEntry(self: OwnedEntry, a: A) !t.Entry {
        return .{
            .index = self.index,
            .term = self.term,
            .kind = self.kind,
            .payload = if (self.payload) |p| try t.Buffer.copy(a, p) else null,
        };
    }

    fn deinit(self: *OwnedEntry, a: A) void {
        if (self.payload) |p| a.free(p);
        self.* = undefined;
    }
};

const OwnedSnapshot = struct {
    index: u64,
    term: u64,
    configuration: t.Configuration,
    manifest: [32]u8,

    fn fromSnapshot(a: A, s: t.Snapshot) !OwnedSnapshot {
        return .{
            .index = s.index,
            .term = s.term,
            .configuration = try s.configuration.clone(a),
            .manifest = s.manifest,
        };
    }

    fn asSnapshot(self: *const OwnedSnapshot) t.Snapshot {
        return .{
            .index = self.index,
            .term = self.term,
            .configuration = self.configuration,
            .manifest = self.manifest,
        };
    }

    fn deinit(self: *OwnedSnapshot, a: A) void {
        self.configuration.deinit(a);
        self.* = undefined;
    }
};

const OwnedMessage = struct {
    from: t.NodeId,
    to: t.NodeId,
    term: u64,
    body: union(enum) {
        pre_vote: t.Message.Vote,
        pre_vote_reply: t.Message.VoteReply,
        vote: t.Message.Vote,
        vote_reply: t.Message.VoteReply,
        append: struct { previous: u64, previous_term: u64, commit: u64, entries: []OwnedEntry },
        append_reply: struct { index: u64, reject: bool, hint: u64 },
        heartbeat: struct { commit: u64, context: u64 },
        heartbeat_reply: u64,
        snapshot: OwnedSnapshot,
    },

    fn fromMessage(a: A, m: t.Message) !OwnedMessage {
        return switch (m.body) {
            .pre_vote => |v| .{ .from = m.from, .to = m.to, .term = m.term, .body = .{ .pre_vote = v } },
            .pre_vote_reply => |v| .{ .from = m.from, .to = m.to, .term = m.term, .body = .{ .pre_vote_reply = v } },
            .vote => |v| .{ .from = m.from, .to = m.to, .term = m.term, .body = .{ .vote = v } },
            .vote_reply => |v| .{ .from = m.from, .to = m.to, .term = m.term, .body = .{ .vote_reply = v } },
            .append => |ap| blk: {
                const ents = try a.alloc(OwnedEntry, ap.entries.len);
                var made: usize = 0;
                errdefer {
                    for (ents[0..made]) |*e| e.deinit(a);
                    a.free(ents);
                }
                for (ap.entries, ents) |src, *dst| {
                    dst.* = try OwnedEntry.fromEntry(a, src);
                    made += 1;
                }
                break :blk .{ .from = m.from, .to = m.to, .term = m.term, .body = .{ .append = .{
                    .previous = ap.previous,
                    .previous_term = ap.previous_term,
                    .commit = ap.commit,
                    .entries = ents,
                } } };
            },
            .append_reply => |ar| .{ .from = m.from, .to = m.to, .term = m.term, .body = .{ .append_reply = .{
                .index = ar.index,
                .reject = ar.reject,
                .hint = ar.hint,
            } } },
            .heartbeat => |hb| .{ .from = m.from, .to = m.to, .term = m.term, .body = .{ .heartbeat = .{
                .commit = hb.commit,
                .context = hb.context,
            } } },
            .heartbeat_reply => |ctx| .{ .from = m.from, .to = m.to, .term = m.term, .body = .{ .heartbeat_reply = ctx } },
            .snapshot => |s| .{ .from = m.from, .to = m.to, .term = m.term, .body = .{ .snapshot = try OwnedSnapshot.fromSnapshot(a, s) } },
        };
    }

    fn clone(self: *const OwnedMessage, a: A) !OwnedMessage {
        return switch (self.body) {
            .pre_vote => |v| .{ .from = self.from, .to = self.to, .term = self.term, .body = .{ .pre_vote = v } },
            .pre_vote_reply => |v| .{ .from = self.from, .to = self.to, .term = self.term, .body = .{ .pre_vote_reply = v } },
            .vote => |v| .{ .from = self.from, .to = self.to, .term = self.term, .body = .{ .vote = v } },
            .vote_reply => |v| .{ .from = self.from, .to = self.to, .term = self.term, .body = .{ .vote_reply = v } },
            .append => |ap| blk: {
                const ents = try a.alloc(OwnedEntry, ap.entries.len);
                var made: usize = 0;
                errdefer {
                    for (ents[0..made]) |*e| e.deinit(a);
                    a.free(ents);
                }
                for (ap.entries, ents) |src, *dst| {
                    dst.* = .{
                        .index = src.index,
                        .term = src.term,
                        .kind = src.kind,
                        .payload = if (src.payload) |p| try a.dupe(u8, p) else null,
                    };
                    made += 1;
                }
                break :blk .{ .from = self.from, .to = self.to, .term = self.term, .body = .{ .append = .{
                    .previous = ap.previous,
                    .previous_term = ap.previous_term,
                    .commit = ap.commit,
                    .entries = ents,
                } } };
            },
            .append_reply => |ar| .{ .from = self.from, .to = self.to, .term = self.term, .body = .{ .append_reply = ar } },
            .heartbeat => |hb| .{ .from = self.from, .to = self.to, .term = self.term, .body = .{ .heartbeat = hb } },
            .heartbeat_reply => |ctx| .{ .from = self.from, .to = self.to, .term = self.term, .body = .{ .heartbeat_reply = ctx } },
            .snapshot => |*s| .{ .from = self.from, .to = self.to, .term = self.term, .body = .{ .snapshot = try OwnedSnapshot.fromSnapshot(a, s.asSnapshot()) } },
        };
    }

    fn deinit(self: *OwnedMessage, a: A) void {
        switch (self.body) {
            .append => |ap| {
                for (ap.entries) |*e| e.deinit(a);
                a.free(ap.entries);
            },
            .snapshot => |*s| s.deinit(a),
            else => {},
        }
        self.* = undefined;
    }
};

const PendingPersist = struct {
    id: u64,
    deliver_at: u64,
    hard: t.HardState,
    truncate_from: ?u64,
    entries: []OwnedEntry,
    snapshot: ?OwnedSnapshot,
    written_to_disk: bool = false,
    notified_core: bool = false,

    fn deinit(self: *PendingPersist, a: A) void {
        for (self.entries) |*e| e.deinit(a);
        a.free(self.entries);
        if (self.snapshot) |*s| s.deinit(a);
        self.* = undefined;
    }
};

const HeldSend = struct {
    after: u64,
    msg: OwnedMessage,

    fn deinit(self: *HeldSend, a: A) void {
        self.msg.deinit(a);
        self.* = undefined;
    }
};

const PendingApply = struct {
    deliver_at: u64,
    first: u64,
    last: u64,
};

const PendingInstall = struct {
    deliver_at: u64,
    snapshot: OwnedSnapshot,

    fn deinit(self: *PendingInstall, a: A) void {
        self.snapshot.deinit(a);
        self.* = undefined;
    }
};

const PendingFetch = struct {
    deliver_at: u64,
    id: u64,
    first: u64,
    last: u64,
};

const NetPacket = struct {
    deliver_at: u64,
    msg: OwnedMessage,

    fn deinit(self: *NetPacket, a: A) void {
        self.msg.deinit(a);
        self.* = undefined;
    }
};

const SimNode = struct {
    id: t.NodeId,
    alive: bool = true,
    core: raft.Core,
    // Sequential durable WAL state (survives crashes)
    durable_hard: t.HardState = .{},
    durable_snapshot: ?OwnedSnapshot = null,
    durable_entries: std.AutoHashMapUnmanaged(u64, OwnedEntry) = .empty,
    durable_applied: u64 = 0,
    durable_last_id: u64 = 0,
    // Volatile queues (lost on crash)
    pending_persists: std.ArrayList(PendingPersist) = .empty,
    held_sends: std.ArrayList(HeldSend) = .empty,
    pending_applies: std.ArrayList(PendingApply) = .empty,
    pending_installs: std.ArrayList(PendingInstall) = .empty,
    pending_fetches: std.ArrayList(PendingFetch) = .empty,
    applied_index: u64 = 0,
    // Active read ids started on this node
    active_read_ids: std.ArrayList(u64) = .empty,

    fn deinit(self: *SimNode, a: A) void {
        if (self.alive) self.core.deinit();
        if (self.durable_snapshot) |*s| s.deinit(a);
        var it = self.durable_entries.valueIterator();
        while (it.next()) |e| e.deinit(a);
        self.durable_entries.deinit(a);
        self.clearVolatile(a);
        self.pending_persists.deinit(a);
        self.held_sends.deinit(a);
        self.pending_applies.deinit(a);
        self.pending_installs.deinit(a);
        self.pending_fetches.deinit(a);
        self.active_read_ids.deinit(a);
        self.* = undefined;
    }

    fn clearVolatile(self: *SimNode, a: A) void {
        for (self.pending_persists.items) |*p| p.deinit(a);
        self.pending_persists.clearRetainingCapacity();
        for (self.held_sends.items) |*h| h.deinit(a);
        self.held_sends.clearRetainingCapacity();
        self.pending_applies.clearRetainingCapacity();
        for (self.pending_installs.items) |*ins| ins.deinit(a);
        self.pending_installs.clearRetainingCapacity();
        self.pending_fetches.clearRetainingCapacity();
        self.active_read_ids.clearRetainingCapacity();
    }

    fn applyDurablePersist(self: *SimNode, a: A, p: *const PendingPersist) !void {
        self.durable_hard = p.hard;
        if (p.snapshot) |*s| {
            const copy = try OwnedSnapshot.fromSnapshot(a, s.asSnapshot());
            if (self.durable_snapshot) |*old| old.deinit(a);
            self.durable_snapshot = copy;
            var to_rm: std.ArrayList(u64) = .empty;
            defer to_rm.deinit(a);
            var it = self.durable_entries.keyIterator();
            while (it.next()) |k| if (k.* <= copy.index) try to_rm.append(a, k.*);
            for (to_rm.items) |k| {
                if (self.durable_entries.fetchRemove(k)) |kv| {
                    var e = kv.value;
                    e.deinit(a);
                }
            }
            if (copy.index > self.durable_applied) self.durable_applied = copy.index;
        }
        if (p.truncate_from) |from| {
            var to_rm: std.ArrayList(u64) = .empty;
            defer to_rm.deinit(a);
            var it = self.durable_entries.keyIterator();
            while (it.next()) |k| if (k.* >= from) try to_rm.append(a, k.*);
            for (to_rm.items) |k| {
                if (self.durable_entries.fetchRemove(k)) |kv| {
                    var e = kv.value;
                    e.deinit(a);
                }
            }
        }
        for (p.entries) |src| {
            const copy = OwnedEntry{
                .index = src.index,
                .term = src.term,
                .kind = src.kind,
                .payload = if (src.payload) |b| try a.dupe(u8, b) else null,
            };
            if (self.durable_entries.fetchRemove(src.index)) |old_kv| {
                var old = old_kv.value;
                old.deinit(a);
            }
            try self.durable_entries.put(a, src.index, copy);
        }
        if (p.id > self.durable_last_id) self.durable_last_id = p.id;
    }
};

pub const Simulator = struct {
    allocator: A,
    cfg: SimConfig,
    rng: std.Random.DefaultPrng,
    timing: raft.Timing,
    limits: raft.Limits,
    now: u64 = 0,
    nodes: [max_nodes]SimNode = undefined,
    node_count: usize,
    initial_voters_buf: [max_nodes]t.NodeId = undefined,
    initial_voters_len: usize,
    blocked: [max_nodes][max_nodes]bool = @splat(@splat(false)),
    net: std.ArrayList(NetPacket) = .empty,
    in_chaos: bool = true,
    next_proposal_seq: u64 = 1,
    next_read_id: u64 = 1,
    // Oracles for the 6 invariants
    term_leader: std.AutoHashMapUnmanaged(u64, t.NodeId) = .empty,
    committed_oracle: std.AutoHashMapUnmanaged(u64, LogRecord) = .empty,
    applied_oracle: std.AutoHashMapUnmanaged(u64, LogRecord) = .empty,
    active_reads: std.AutoHashMapUnmanaged(u64, u64) = .empty, // read_id -> global_commit_hwm_at_start
    cancelled_reads: std.AutoHashMapUnmanaged(u64, void) = .empty,
    global_commit_hwm: u64 = 0,
    reconfig_step: u8 = 0,
    stats: SimStats,

    pub fn init(a: A, cfg: SimConfig) !Simulator {
        std.debug.assert(cfg.node_count == 3 or cfg.node_count == 5);
        var rng = std.Random.DefaultPrng.init(if (cfg.seed == 0) 1 else cfg.seed);
        const r = rng.random();

        const timing = raft.Timing{
            .heartbeat = 2,
            .election_min = 8,
            .election_max = 18,
        };
        const limits = raft.Limits{
            .metadata_bytes = 256 * 1024,
            .cached_bytes = 512 * 1024,
            .peer_inflight_bytes = 64 * 1024,
            .message_bytes = 16 * 1024,
            .pending_reads = 32,
        };

        // For 5-node simulations with joint consensus enabled, start with 3 voters
        // half the time so we exercise learner addition + joint promotion + demotion!
        const init_voters_len: usize = if (cfg.node_count == 5 and cfg.enable_joint_consensus and r.boolean()) 3 else cfg.node_count;

        var sim = Simulator{
            .allocator = a,
            .cfg = cfg,
            .rng = rng,
            .timing = timing,
            .limits = limits,
            .node_count = cfg.node_count,
            .initial_voters_len = init_voters_len,
            .stats = .{ .seed = cfg.seed },
        };
        for (0..init_voters_len) |i| sim.initial_voters_buf[i] = @intCast(i + 1);
        const init_cfg = t.Configuration{ .incoming = sim.initial_voters_buf[0..init_voters_len] };

        var made: usize = 0;
        errdefer {
            for (0..made) |i| sim.nodes[i].deinit(a);
            sim.deinitMaps();
        }
        for (0..cfg.node_count) |i| {
            const id: t.NodeId = @intCast(i + 1);
            const node_seed = r.int(u64) | 1;
            const core = try raft.Core.init(a, id, .{ .configuration = init_cfg }, timing, limits, node_seed);
            sim.nodes[i] = .{ .id = id, .alive = true, .core = core };
            made += 1;
        }
        return sim;
    }

    fn deinitMaps(self: *Simulator) void {
        for (self.net.items) |*pkt| pkt.deinit(self.allocator);
        self.net.deinit(self.allocator);
        self.term_leader.deinit(self.allocator);
        var cit = self.committed_oracle.valueIterator();
        while (cit.next()) |rec| rec.deinit(self.allocator);
        self.committed_oracle.deinit(self.allocator);
        var ait = self.applied_oracle.valueIterator();
        while (ait.next()) |rec| rec.deinit(self.allocator);
        self.applied_oracle.deinit(self.allocator);
        self.active_reads.deinit(self.allocator);
        self.cancelled_reads.deinit(self.allocator);
    }

    pub fn deinit(self: *Simulator) void {
        for (0..self.node_count) |i| self.nodes[i].deinit(self.allocator);
        self.deinitMaps();
        self.* = undefined;
    }

    pub fn run(self: *Simulator) !SimStats {
        // Phase 1: Chaos ticks with faults, partitions, crashes, transfers, reconfigs, reads, evictions.
        self.in_chaos = true;
        var tick: u64 = 0;
        while (tick < self.cfg.chaos_ticks) : (tick += 1) {
            try self.stepTick();
        }

        // Phase 2: Heal all faults & partitions, restart crashed nodes, verify Liveness Convergence!
        try self.healAndVerifyLiveness();
        return self.stats;
    }

    fn stepTick(self: *Simulator) !void {
        self.now += 1;
        self.stats.ticks += 1;
        const r = self.rng.random();

        // 1. Complete ready durable persists (in-order disk flush, out-of-order Core notification!)
        for (0..self.node_count) |i| {
            if (!self.nodes[i].alive) continue;
            try self.driveNodeAsync(i);
        }

        // 2. Deliver due network packets
        try self.deliverNetwork();

        // 3. Advance virtual clock deadlines on all live nodes
        for (0..self.node_count) |i| {
            if (!self.nodes[i].alive) continue;
            var turn = try self.nodes[i].core.step(.{ .deadline = .{ .now = self.now, .entropy = r.int(u64) } });
            try self.consumeTurn(i, &turn);
        }

        // 4. Chaos actions (only during chaos phase)
        if (self.in_chaos) {
            try self.injectChaos();
        }

        // 5. Verify all safety invariants on EVERY SINGLE TICK!
        try self.checkInvariants();
    }

    fn driveNodeAsync(self: *Simulator, idx: usize) !void {
        const node = &self.nodes[idx];

        // Flush sequential WAL prefix up to the first pending persist not yet due?
        // To model realistic sequential WAL + out-of-order completion callbacks:
        // flush any pending persist in `id` order whose `deliver_at <= now` or whose
        // predecessor is already written, and notify `Core.step(.{ .persisted = id })`
        // for any persist with `deliver_at <= now` (which may arrive out of `id` order!).
        var min_unwritten_id: u64 = std.math.maxInt(u64);
        for (node.pending_persists.items) |p| {
            if (!p.written_to_disk and p.id < min_unwritten_id) min_unwritten_id = p.id;
        }
        // Write contiguous ready disk prefix in `id` order whenever any ready persist exists.
        var max_ready_id: u64 = 0;
        for (node.pending_persists.items) |p| {
            if (p.deliver_at <= self.now and p.id > max_ready_id) max_ready_id = p.id;
        }
        if (max_ready_id >= min_unwritten_id) {
            // Sort by id ascending and persist through max_ready_id in order.
            while (true) {
                var next_pos: ?usize = null;
                var next_id: u64 = std.math.maxInt(u64);
                for (node.pending_persists.items, 0..) |p, pi| {
                    if (!p.written_to_disk and p.id <= max_ready_id and p.id < next_id) {
                        next_id = p.id;
                        next_pos = pi;
                    }
                }
                const pos = next_pos orelse break;
                try node.applyDurablePersist(self.allocator, &node.pending_persists.items[pos]);
                node.pending_persists.items[pos].written_to_disk = true;
            }
        }

        // Notify Core of due persists (preserving random out-of-order `deliver_at`!)
        var pi: usize = 0;
        while (pi < node.pending_persists.items.len) {
            const p = &node.pending_persists.items[pi];
            if (p.written_to_disk and !p.notified_core and p.deliver_at <= self.now) {
                const pid = p.id;
                p.notified_core = true;
                var removed = node.pending_persists.swapRemove(pi);
                removed.deinit(self.allocator);
                var turn = try node.core.step(.{ .persisted = pid });
                try self.consumeTurn(idx, &turn);
                if (!node.alive) return;
            } else {
                pi += 1;
            }
        }

        // Release held sends whose `after <= completed_persistence`
        var hi: usize = 0;
        while (hi < node.held_sends.items.len) {
            if (node.held_sends.items[hi].after <= node.core.completed_persistence) {
                var hs = node.held_sends.orderedRemove(hi);
                try self.enqueueNetwork(hs.msg);
                hs.msg = undefined;
            } else {
                hi += 1;
            }
        }

        // Complete due snapshot installs
        var ii: usize = 0;
        while (ii < node.pending_installs.items.len) {
            if (node.pending_installs.items[ii].deliver_at <= self.now) {
                var ins = node.pending_installs.orderedRemove(ii);
                defer ins.deinit(self.allocator);
                const snap_idx = ins.snapshot.index;
                if (node.core.pending_snapshot != null and node.core.pending_snapshot.?.index == snap_idx) {
                    if (snap_idx > node.applied_index) node.applied_index = snap_idx;
                    if (snap_idx > node.durable_applied) node.durable_applied = snap_idx;
                    self.stats.snapshots_installed += 1;
                    var turn = try node.core.step(.{ .snapshot_applied = snap_idx });
                    try self.consumeTurn(idx, &turn);
                }
            } else {
                ii += 1;
            }
        }

        // Complete due applies (and check State Machine Safety!)
        var ai: usize = 0;
        while (ai < node.pending_applies.items.len) {
            if (node.pending_applies.items[ai].deliver_at <= self.now) {
                const ap = node.pending_applies.orderedRemove(ai);
                const start_i = @max(node.applied_index, node.core.log.base_index) + 1;
                if (node.core.pending_snapshot == null and start_i <= ap.last and ap.last <= node.core.hard.commit) {
                    var k = start_i;
                    while (k <= ap.last) : (k += 1) {
                        const rec = try self.lookupEntryRecord(node, k);
                        try self.verifyAndRecordApplied(k, rec);
                    }
                    node.applied_index = ap.last;
                    if (ap.last > node.durable_applied) node.durable_applied = ap.last;
                    if (ap.last > node.core.applied) {
                        var turn = try node.core.step(.{ .applied = ap.last });
                        try self.consumeTurn(idx, &turn);
                    }
                }
            } else {
                ai += 1;
            }
        }

        // Complete due disk fetches (from `durable_entries`)
        var fi: usize = 0;
        while (fi < node.pending_fetches.items.len) {
            if (node.pending_fetches.items[fi].deliver_at <= self.now) {
                const f = node.pending_fetches.orderedRemove(fi);
                const count: usize = @intCast(f.last - f.first + 1);
                var fetched_entries: std.ArrayList(t.Entry) = .empty;
                defer {
                    for (fetched_entries.items) |*e| e.deinit();
                    fetched_entries.deinit(self.allocator);
                }
                var k = f.first;
                var all_found = true;
                while (k <= f.last) : (k += 1) {
                    if (node.durable_entries.get(k)) |de| {
                        try fetched_entries.append(self.allocator, try de.toEntry(self.allocator));
                    } else {
                        all_found = false;
                        break;
                    }
                }
                if (all_found and fetched_entries.items.len == count) {
                    self.stats.fetches_served += 1;
                    var turn = node.core.step(.{ .fetched = .{ .id = f.id, .entries = fetched_entries.items } }) catch |err| switch (err) {
                        error.EntryTooLarge => continue,
                        else => return err,
                    };
                    try self.consumeTurn(idx, &turn);
                }
            } else {
                fi += 1;
            }
        }
    }

    fn lookupEntryRecord(self: *Simulator, node: *SimNode, index: u64) !LogRecord {
        if (node.core.log.at(index)) |e| {
            if (e.kind == .noop or e.payload != null) {
                return .{
                    .term = e.term,
                    .kind = e.kind,
                    .payload = if (e.payload) |p| try self.allocator.dupe(u8, p.bytes()) else null,
                };
            }
        } else |_| {}
        if (node.durable_entries.get(index)) |de| {
            return .{
                .term = de.term,
                .kind = de.kind,
                .payload = if (de.payload) |p| try self.allocator.dupe(u8, p) else null,
            };
        }
        return error.MissingAppliedEntry;
    }

    fn verifyAndRecordApplied(self: *Simulator, index: u64, rec_owned: LogRecord) !void {
        var rec = rec_owned;
        errdefer rec.deinit(self.allocator);
        if (self.applied_oracle.get(index)) |expected| {
            if (!expected.eql(rec)) {
                rec.deinit(self.allocator);
                return error.StateMachineSafetyViolation;
            }
            rec.deinit(self.allocator);
        } else {
            try self.applied_oracle.put(self.allocator, index, rec);
        }
        // Cross-check against committed_oracle if already recorded
        if (self.committed_oracle.get(index)) |com| {
            const app = self.applied_oracle.get(index).?;
            if (!com.eql(app)) return error.StateMachineSafetyViolation;
        }
    }

    fn consumeTurn(self: *Simulator, idx: usize, turn: *t.Turn) !void {
        defer turn.deinit();
        const node = &self.nodes[idx];
        const r = self.rng.random();

        for (turn.outputs.items) |out| {
            switch (out) {
                .persist => |p| {
                    const ents = try self.allocator.alloc(OwnedEntry, p.entries.len);
                    var made: usize = 0;
                    errdefer {
                        for (ents[0..made]) |*e| e.deinit(self.allocator);
                        self.allocator.free(ents);
                    }
                    for (p.entries, ents) |src, *dst| {
                        dst.* = try OwnedEntry.fromEntry(self.allocator, src);
                        made += 1;
                    }
                    const snap_opt: ?OwnedSnapshot = if (p.snapshot) |s| try OwnedSnapshot.fromSnapshot(self.allocator, s) else null;
                    const delay: u64 = if (self.in_chaos) r.intRangeAtMost(u64, 0, 3) else 0;
                    try node.pending_persists.append(self.allocator, .{
                        .id = p.id,
                        .deliver_at = self.now + delay,
                        .hard = p.hard,
                        .truncate_from = p.truncate_from,
                        .entries = ents,
                        .snapshot = snap_opt,
                    });
                },
                .send => |s| {
                    const owned = try OwnedMessage.fromMessage(self.allocator, s.message);
                    if (s.after > node.core.completed_persistence) {
                        try node.held_sends.append(self.allocator, .{ .after = s.after, .msg = owned });
                    } else {
                        try self.enqueueNetwork(owned);
                    }
                },
                .apply => |ap| {
                    const delay: u64 = if (self.in_chaos) r.intRangeAtMost(u64, 0, 2) else 0;
                    try node.pending_applies.append(self.allocator, .{
                        .deliver_at = self.now + delay,
                        .first = ap.first,
                        .last = ap.last,
                    });
                },
                .install => |snap| {
                    const delay: u64 = if (self.in_chaos) r.intRangeAtMost(u64, 0, 2) else 0;
                    try node.pending_installs.append(self.allocator, .{
                        .deliver_at = self.now + delay,
                        .snapshot = try OwnedSnapshot.fromSnapshot(self.allocator, snap),
                    });
                },
                .fetch => |f| {
                    const delay: u64 = if (self.in_chaos) r.intRangeAtMost(u64, 0, 2) else 0;
                    try node.pending_fetches.append(self.allocator, .{
                        .deliver_at = self.now + delay,
                        .id = f.id,
                        .first = f.first,
                        .last = f.last,
                    });
                },
                .read_ready => |rr| {
                    // INVARIANT 5: ReadIndex Linearizability!
                    if (self.cancelled_reads.contains(rr.id)) {
                        return error.CancelledReadCompleted;
                    }
                    const start_hwm = self.active_reads.get(rr.id) orelse return error.UnknownReadReady;
                    if (rr.index < start_hwm) {
                        return error.ReadIndexLinearizabilityViolation;
                    }
                    if (node.core.applied < rr.index) {
                        return error.ReadIndexNotAppliedViolation;
                    }
                    _ = self.active_reads.remove(rr.id);
                    removeId(&node.active_read_ids, rr.id);
                    self.stats.reads_completed += 1;
                },
                .read_failed => |rid| {
                    _ = self.active_reads.remove(rid);
                    removeId(&node.active_read_ids, rid);
                },
                .role, .deadline => {},
            }
        }
    }

    fn removeId(list: *std.ArrayList(u64), id: u64) void {
        for (list.items, 0..) |v, i| {
            if (v == id) {
                _ = list.swapRemove(i);
                return;
            }
        }
    }

    fn enqueueNetwork(self: *Simulator, msg_owned: OwnedMessage) !void {
        var msg = msg_owned;
        const r = self.rng.random();
        self.stats.packets_sent += 1;

        const from_i: usize = @intCast(msg.from - 1);
        const to_i: usize = @intCast(msg.to - 1);
        if (from_i >= self.node_count or to_i >= self.node_count) {
            msg.deinit(self.allocator);
            return;
        }
        // Directed asymmetric partition drop
        if (self.blocked[from_i][to_i]) {
            self.stats.packets_dropped += 1;
            msg.deinit(self.allocator);
            return;
        }
        // Random packet drop during chaos (~12%)
        if (self.in_chaos and r.intRangeAtMost(u8, 0, 99) < 12) {
            self.stats.packets_dropped += 1;
            msg.deinit(self.allocator);
            return;
        }
        // Random packet duplication during chaos (~6%)
        if (self.in_chaos and r.intRangeAtMost(u8, 0, 99) < 6 and self.net.items.len < 1024) {
            const dup = try msg.clone(self.allocator);
            const dup_delay = r.intRangeAtMost(u64, 1, 6);
            try self.net.append(self.allocator, .{ .deliver_at = self.now + dup_delay, .msg = dup });
            self.stats.packets_duplicated += 1;
        }
        if (self.net.items.len >= 2048) {
            self.stats.packets_dropped += 1;
            msg.deinit(self.allocator);
            return;
        }
        const delay: u64 = if (self.in_chaos) r.intRangeAtMost(u64, 1, 5) else 1;
        try self.net.append(self.allocator, .{ .deliver_at = self.now + delay, .msg = msg });
    }

    fn deliverNetwork(self: *Simulator) !void {
        const r = self.rng.random();
        var i: usize = 0;
        while (i < self.net.items.len) {
            if (self.net.items[i].deliver_at > self.now) {
                i += 1;
                continue;
            }
            // Swap with a random ready packet to exercise message reordering!
            if (self.in_chaos and i + 1 < self.net.items.len and r.boolean()) {
                var j = i + 1;
                while (j < self.net.items.len) : (j += 1) {
                    if (self.net.items[j].deliver_at <= self.now) {
                        std.mem.swap(NetPacket, &self.net.items[i], &self.net.items[j]);
                        break;
                    }
                }
            }
            var pkt = self.net.swapRemove(i);
            defer pkt.deinit(self.allocator);

            const to_i: usize = @intCast(pkt.msg.to - 1);
            const from_i: usize = @intCast(pkt.msg.from - 1);
            if (!self.nodes[to_i].alive or self.blocked[from_i][to_i]) continue;

            // Convert `OwnedMessage` to transient `t.Message`
            var temp_entries: []t.Entry = &.{};
            defer {
                for (temp_entries) |*e| e.deinit();
                if (temp_entries.len != 0) self.allocator.free(temp_entries);
            }
            const wire_msg: t.Message = switch (pkt.msg.body) {
                .pre_vote => |v| .{ .from = pkt.msg.from, .to = pkt.msg.to, .term = pkt.msg.term, .body = .{ .pre_vote = v } },
                .pre_vote_reply => |v| .{ .from = pkt.msg.from, .to = pkt.msg.to, .term = pkt.msg.term, .body = .{ .pre_vote_reply = v } },
                .vote => |v| .{ .from = pkt.msg.from, .to = pkt.msg.to, .term = pkt.msg.term, .body = .{ .vote = v } },
                .vote_reply => |v| .{ .from = pkt.msg.from, .to = pkt.msg.to, .term = pkt.msg.term, .body = .{ .vote_reply = v } },
                .append => |ap| blk: {
                    temp_entries = try self.allocator.alloc(t.Entry, ap.entries.len);
                    var made: usize = 0;
                    errdefer for (temp_entries[0..made]) |*e| e.deinit();
                    for (ap.entries, temp_entries) |src, *dst| {
                        dst.* = try src.toEntry(self.allocator);
                        made += 1;
                    }
                    break :blk .{ .from = pkt.msg.from, .to = pkt.msg.to, .term = pkt.msg.term, .body = .{ .append = .{
                        .previous = ap.previous,
                        .previous_term = ap.previous_term,
                        .commit = ap.commit,
                        .entries = temp_entries,
                    } } };
                },
                .append_reply => |ar| .{ .from = pkt.msg.from, .to = pkt.msg.to, .term = pkt.msg.term, .body = .{ .append_reply = .{
                    .index = ar.index,
                    .reject = ar.reject,
                    .hint = ar.hint,
                } } },
                .heartbeat => |hb| .{ .from = pkt.msg.from, .to = pkt.msg.to, .term = pkt.msg.term, .body = .{ .heartbeat = .{
                    .commit = hb.commit,
                    .context = hb.context,
                } } },
                .heartbeat_reply => |ctx| .{ .from = pkt.msg.from, .to = pkt.msg.to, .term = pkt.msg.term, .body = .{ .heartbeat_reply = ctx } },
                .snapshot => |*s| .{ .from = pkt.msg.from, .to = pkt.msg.to, .term = pkt.msg.term, .body = .{ .snapshot = s.asSnapshot() } },
            };

            var turn = self.nodes[to_i].core.step(.{ .receive = wire_msg }) catch |err| switch (err) {
                error.UnauthorizedPeer, error.CacheExhausted, error.MetadataExhausted => continue,
                else => return err,
            };
            try self.consumeTurn(to_i, &turn);
        }
    }

    fn findLeader(self: *const Simulator) ?usize {
        var best: ?usize = null;
        var best_term: u64 = 0;
        for (0..self.node_count) |i| {
            if (!self.nodes[i].alive) continue;
            if (self.nodes[i].core.role == .leader and self.nodes[i].core.hard.term >= best_term) {
                best = i;
                best_term = self.nodes[i].core.hard.term;
            }
        }
        return best;
    }

    fn injectChaos(self: *Simulator) !void {
        const r = self.rng.random();

        // A. Asymmetric partition toggles (~6% per tick)
        const p_roll = r.intRangeAtMost(u8, 0, 99);
        if (p_roll < 3) {
            // Isolate one random node (symmetric or asymmetric one-way cut)
            const victim = r.uintLessThan(usize, self.node_count);
            const asymmetric = r.boolean();
            for (0..self.node_count) |j| {
                if (j == victim) continue;
                self.blocked[victim][j] = true;
                if (!asymmetric) self.blocked[j][victim] = true;
            }
        } else if (p_roll < 5) {
            // Cut a single directed link (asymmetric partition!)
            const a_i = r.uintLessThan(usize, self.node_count);
            const b_i = r.uintLessThan(usize, self.node_count);
            if (a_i != b_i) self.blocked[a_i][b_i] = !self.blocked[a_i][b_i];
        } else if (p_roll < 9) {
            // Heal all partitions
            self.blocked = @splat(@splat(false));
        }

        // B. Crash & restart nodes (~4% per tick; keep at least 1 node alive)
        if (self.cfg.enable_crashes) {
            const c_roll = r.intRangeAtMost(u8, 0, 99);
            if (c_roll < 2) {
                var alive_cnt: usize = 0;
                for (0..self.node_count) |i| if (self.nodes[i].alive) {
                    alive_cnt += 1;
                };
                if (alive_cnt > 1) {
                    const victim = r.uintLessThan(usize, self.node_count);
                    if (self.nodes[victim].alive) {
                        self.crashNode(victim);
                    }
                }
            } else if (c_roll < 8) {
                for (0..self.node_count) |i| {
                    if (!self.nodes[i].alive and r.boolean()) {
                        try self.restartNode(i);
                    }
                }
            }
        }

        // C. Leader proposals (~35% per tick)
        if (self.findLeader()) |li| {
            if (r.intRangeAtMost(u8, 0, 99) < 35) {
                var buf_bytes: [24]u8 = undefined;
                const slice = std.fmt.bufPrint(&buf_bytes, "cmd-{d}-{d}", .{ self.cfg.seed % 10000, self.next_proposal_seq }) catch unreachable;
                const payload = try t.Buffer.copy(self.allocator, slice);
                defer payload.release();
                if (self.nodes[li].core.step(.{ .propose = &.{payload} })) |turn_val| {
                    var turn = turn_val;
                    self.next_proposal_seq += 1;
                    self.stats.proposals_submitted += 1;
                    try self.consumeTurn(li, &turn);
                } else |_| {}
            }

            // D. ReadIndex linearizable reads + cancel_read (~20% per tick)
            if (self.cfg.enable_reads and r.intRangeAtMost(u8, 0, 99) < 20) {
                const rid = self.next_read_id;
                if (self.nodes[li].core.step(.{ .read = rid })) |turn_val| {
                    var turn = turn_val;
                    self.next_read_id += 1;
                    self.stats.reads_started += 1;
                    try self.active_reads.put(self.allocator, rid, self.global_commit_hwm);
                    try self.nodes[li].active_read_ids.append(self.allocator, rid);
                    try self.consumeTurn(li, &turn);
                } else |_| {}
            }
            if (self.cfg.enable_reads and self.nodes[li].active_read_ids.items.len > 0 and r.intRangeAtMost(u8, 0, 99) < 15) {
                const pos = r.uintLessThan(usize, self.nodes[li].active_read_ids.items.len);
                const rid = self.nodes[li].active_read_ids.items[pos];
                try self.cancelled_reads.put(self.allocator, rid, {});
                var turn = try self.nodes[li].core.step(.{ .cancel_read = rid });
                self.stats.reads_cancelled += 1;
                try self.consumeTurn(li, &turn);
            }

            // E. Joint Consensus membership changes (when 5 nodes & enabled)
            if (self.cfg.enable_joint_consensus and self.node_count == 5 and self.nodes[li].core.pending_configuration == null and r.intRangeAtMost(u8, 0, 99) < 8) {
                try self.maybeStepJointReconfig(li);
            }
        }

        // F. 1-RTT Leadership Transfer (`transfer_campaign`, ~3% per tick)
        if (self.cfg.enable_transfer and r.intRangeAtMost(u8, 0, 99) < 3) {
            const target = r.uintLessThan(usize, self.node_count);
            if (self.nodes[target].alive and self.nodes[target].core.role == .follower and self.nodes[target].core.configuration.voter(self.nodes[target].id)) {
                if (self.nodes[target].core.step(.transfer_campaign)) |turn_val| {
                    var turn = turn_val;
                    self.stats.transfers_triggered += 1;
                    try self.consumeTurn(target, &turn);
                } else |_| {}
            }
        }

        // G. Checkpoint + Evict (~8% per tick on random live node with applied > base_index + 3)
        if (self.cfg.enable_evict_snapshot and r.intRangeAtMost(u8, 0, 99) < 8) {
            const ni = r.uintLessThan(usize, self.node_count);
            const node = &self.nodes[ni];
            if (node.alive and node.core.applied > node.core.log.base_index + 2 and node.core.pending_configuration == null) {
                if (r.boolean()) {
                    // Evict resident RAM payloads while keeping them in durable_entries (forces `.fetch`!)
                    const evict_idx = @min(node.core.stable, node.core.applied);
                    if (evict_idx > node.core.log.base_index) {
                        var turn = try node.core.step(.{ .evict = evict_idx });
                        try self.consumeTurn(ni, &turn);
                    }
                } else {
                    // Checkpoint & compact log (forces lagging peers to install `.snapshot`!)
                    const ckpt_idx = node.core.applied;
                    if (node.core.log.term(ckpt_idx)) |ckpt_term| {
                        var manifest: [32]u8 = @splat(0);
                        std.mem.writeInt(u64, manifest[0..8], ckpt_idx, .little);
                        std.mem.writeInt(u64, manifest[8..16], ckpt_term, .little);
                        if (node.core.step(.{ .checkpoint = .{
                            .index = ckpt_idx,
                            .term = ckpt_term,
                            .configuration = node.core.configuration,
                            .manifest = manifest,
                        } })) |turn_val| {
                            var turn = turn_val;
                            self.stats.checkpoints_taken += 1;
                            try self.consumeTurn(ni, &turn);
                        } else |_| {}
                    }
                }
            }
        }
    }

    fn maybeStepJointReconfig(self: *Simulator, li: usize) !void {
        const core = &self.nodes[li].core;
        const cur = core.configuration;
        if (cur.outgoing.len != 0) {
            // Finalize joint config -> pure incoming
            const next = t.Configuration{ .incoming = cur.incoming, .outgoing = &.{}, .learners = cur.learners };
            if (core.step(.{ .configure = next })) |turn_val| {
                var turn = turn_val;
                self.stats.reconfigs_started += 1;
                try self.consumeTurn(li, &turn);
            } else |_| {}
            return;
        }
        // Cycle cleanly between `{1,2,3}` <-> `{1,2,4}` (via learner addition + joint consensus)
        const v123 = [_]t.NodeId{ 1, 2, 3 };
        const v124 = [_]t.NodeId{ 1, 2, 4 };
        const l4 = [_]t.NodeId{4};
        const l3 = [_]t.NodeId{3};

        if (std.mem.eql(u64, cur.incoming, &v123)) {
            if (!t.has(cur.learners, 4)) {
                // Step 1: Add node 4 as learner
                if (core.step(.{ .configure = .{ .incoming = &v123, .learners = &l4 } })) |turn_val| {
                    var turn = turn_val;
                    self.stats.reconfigs_started += 1;
                    try self.consumeTurn(li, &turn);
                } else |_| {}
            } else {
                // Step 2: Enter joint `{1,2,4}` + `{1,2,3}` once learner 4 caught up
                if (core.step(.{ .configure = .{ .incoming = &v124, .outgoing = &v123, .learners = &.{} } })) |turn_val| {
                    var turn = turn_val;
                    self.stats.reconfigs_started += 1;
                    try self.consumeTurn(li, &turn);
                } else |_| {}
            }
        } else if (std.mem.eql(u64, cur.incoming, &v124)) {
            if (!t.has(cur.learners, 3)) {
                if (core.step(.{ .configure = .{ .incoming = &v124, .learners = &l3 } })) |turn_val| {
                    var turn = turn_val;
                    self.stats.reconfigs_started += 1;
                    try self.consumeTurn(li, &turn);
                } else |_| {}
            } else {
                if (core.step(.{ .configure = .{ .incoming = &v123, .outgoing = &v124, .learners = &.{} } })) |turn_val| {
                    var turn = turn_val;
                    self.stats.reconfigs_started += 1;
                    try self.consumeTurn(li, &turn);
                } else |_| {}
            }
        }
    }

    fn crashNode(self: *Simulator, idx: usize) void {
        const node = &self.nodes[idx];
        if (!node.alive) return;
        for (node.active_read_ids.items) |rid| _ = self.active_reads.remove(rid);
        node.core.deinit();
        node.clearVolatile(self.allocator);
        node.alive = false;
        self.stats.crashes += 1;
    }

    fn restartNode(self: *Simulator, idx: usize) !void {
        const node = &self.nodes[idx];
        if (node.alive) return;

        // Reconstruct sorted durable entries strictly after durable_snapshot (if any).
        const base_idx: u64 = if (node.durable_snapshot) |*s| s.index else 0;
        var keys: std.ArrayList(u64) = .empty;
        defer keys.deinit(self.allocator);
        var it = node.durable_entries.keyIterator();
        while (it.next()) |k| {
            if (k.* > base_idx) try keys.append(self.allocator, k.*);
        }
        std.mem.sort(u64, keys.items, {}, std.sort.asc(u64));

        var entries: std.ArrayList(t.Entry) = .empty;
        defer {
            for (entries.items) |*e| e.deinit();
            entries.deinit(self.allocator);
        }
        var cfg: t.Configuration = if (node.durable_snapshot) |*s|
            s.configuration
        else
            .{ .incoming = self.initial_voters_buf[0..self.initial_voters_len] };
        var cfg_owned: ?t.Configuration = null;
        defer if (cfg_owned) |*owned| owned.deinit(self.allocator);

        for (keys.items) |k| {
            const de = node.durable_entries.get(k).?;
            const ent = blk_e: {
                var e = try de.toEntry(self.allocator);
                errdefer e.deinit();
                try entries.append(self.allocator, e);
                break :blk_e e;
            };
            if (ent.kind == .configuration and ent.index <= node.durable_hard.commit) {
                const p = ent.payload orelse return error.CorruptLog;
                var rd = codec.Reader{ .bytes = p.bytes() };
                var decoded = try rd.config(self.allocator);
                errdefer decoded.deinit(self.allocator);
                try rd.end();
                if (cfg_owned) |*old| old.deinit(self.allocator);
                cfg_owned = decoded;
                cfg = cfg_owned.?;
            }
        }

        const recovered_applied = @min(node.durable_hard.commit, @max(base_idx, node.durable_applied));
        // If `recovered_applied > base_idx`, ensure `cfg` reflects configurations up to `recovered_applied`.
        const snap_opt: ?t.Snapshot = if (node.durable_snapshot) |*s| s.asSnapshot() else null;
        const core_rec = raft.Recovered{
            .persist_sequence = node.durable_last_id,
            .hard = node.durable_hard,
            .entries = entries.items,
            .configuration = cfg,
            .applied = if (snap_opt) |s| s.index else 0,
            .snapshot = snap_opt,
        };
        node.core = try raft.Core.init(self.allocator, node.id, core_rec, self.timing, self.limits, self.rng.random().int(u64) | 1);
        try node.core.setTime(self.now);
        node.applied_index = if (snap_opt) |s| s.index else 0;
        node.alive = true;
        self.stats.restarts += 1;
        _ = recovered_applied;
    }

    fn checkInvariants(self: *Simulator) !void {
        // 1. Update committed_oracle & Election Safety
        for (0..self.node_count) |i| {
            const node = &self.nodes[i];
            if (!node.alive) continue;
            if (node.core.hard.term > self.stats.max_term) self.stats.max_term = node.core.hard.term;

            // INVARIANT 1: Election Safety (at most 1 leader per term across entire history)
            if (node.core.role == .leader) {
                const gop = try self.term_leader.getOrPut(self.allocator, node.core.hard.term);
                if (gop.found_existing) {
                    if (gop.value_ptr.* != node.id) {
                        return error.ElectionSafetyViolation;
                    }
                } else {
                    gop.value_ptr.* = node.id;
                }
            }

            // Record every committed entry visible in this node's log into `committed_oracle`
            const commit = node.core.hard.commit;
            if (commit > self.global_commit_hwm) {
                self.global_commit_hwm = commit;
                self.stats.commits_reached = commit;
            }
            var idx = node.core.log.base_index + 1;
            const max_idx = @min(commit, node.core.log.last());
            while (idx <= max_idx) : (idx += 1) {
                const rec = try self.lookupEntryRecord(node, idx);
                if (self.committed_oracle.get(idx)) |existing| {
                    const eq = existing.eql(rec);
                    var tmp = rec;
                    tmp.deinit(self.allocator);
                    if (!eq) return error.LogMatchingCommitViolation;
                } else {
                    try self.committed_oracle.put(self.allocator, idx, rec);
                }
            }
        }

        // INVARIANT 2: Log Matching across every pair of live nodes
        for (0..self.node_count) |i| {
            if (!self.nodes[i].alive) continue;
            for (i + 1..self.node_count) |j| {
                if (!self.nodes[j].alive) continue;
                const a_log = &self.nodes[i].core.log;
                const b_log = &self.nodes[j].core.log;
                const lo = @max(a_log.base_index + 1, b_log.base_index + 1);
                const hi = @min(a_log.last(), b_log.last());
                if (lo > hi) continue;

                // Find highest matching `(index, term)` and verify full preceding prefix matches
                var match_idx: u64 = 0;
                var k: u64 = hi;
                while (k >= lo) : (k -= 1) {
                    const ta = a_log.term(k) orelse break;
                    const tb = b_log.term(k) orelse break;
                    if (ta == tb) {
                        match_idx = k;
                        break;
                    }
                    if (k == lo) break;
                }
                if (match_idx != 0) {
                    var p: u64 = lo;
                    while (p <= match_idx) : (p += 1) {
                        const ea = a_log.at(p) catch return error.LogMatchingViolation;
                        const eb = b_log.at(p) catch return error.LogMatchingViolation;
                        if (ea.term != eb.term or ea.kind != eb.kind) return error.LogMatchingViolation;
                        if (ea.payload != null and eb.payload != null) {
                            if (!std.mem.eql(u8, ea.payload.?.bytes(), eb.payload.?.bytes())) {
                                return error.LogMatchingViolation;
                            }
                        }
                    }
                }
            }
        }

        // INVARIANT 3: Leader Completeness
        for (0..self.node_count) |i| {
            const node = &self.nodes[i];
            if (!node.alive or node.core.role != .leader) continue;
            var cit = self.committed_oracle.iterator();
            while (cit.next()) |kv| {
                const cidx = kv.key_ptr.*;
                const crec = kv.value_ptr.*;
                if (crec.term > node.core.hard.term) continue;
                if (cidx > node.core.log.base_index) {
                    const lt = node.core.log.term(cidx) orelse return error.LeaderCompletenessViolation;
                    if (lt != crec.term) return error.LeaderCompletenessViolation;
                } else if (cidx == node.core.log.base_index) {
                    if (node.core.log.base_term != crec.term) return error.LeaderCompletenessViolation;
                }
            }
        }
    }

    fn healAndVerifyLiveness(self: *Simulator) !void {
        self.in_chaos = false;
        self.blocked = @splat(@splat(false));

        // Restart all crashed nodes
        for (0..self.node_count) |i| {
            if (!self.nodes[i].alive) try self.restartNode(i);
        }

        // Tick until a healthy leader emerges, finalizes any half-finished joint config,
        // commits a fresh liveness probe, and completes a fresh linearizable read!
        var probe_proposed = false;
        var probe_target_index: u64 = 0;
        var probe_term: u64 = 0;
        var probe_read_id: u64 = 0;
        var reads_before_probe: u64 = 0;
        var probe_read_done = false;

        var t_heal: u64 = 0;
        while (t_heal < self.cfg.heal_ticks) : (t_heal += 1) {
            try self.stepTick();

            if (probe_read_id != 0 and !self.active_reads.contains(probe_read_id)) {
                if (self.stats.reads_completed > reads_before_probe) {
                    probe_read_done = true;
                    break;
                }
                // Read failed due to leader transition during heal; retry on new leader.
                probe_read_id = 0;
            }

            if (self.findLeader()) |li| {
                const lcore = &self.nodes[li].core;
                // Finalize any in-flight joint configuration first
                if (lcore.configuration.outgoing.len != 0 and lcore.pending_configuration == null) {
                    const fin = t.Configuration{ .incoming = lcore.configuration.incoming, .outgoing = &.{}, .learners = lcore.configuration.learners };
                    if (lcore.step(.{ .configure = fin })) |turn_val| {
                        var turn = turn_val;
                        try self.consumeTurn(li, &turn);
                    } else |_| {}
                }
                if (probe_proposed and lcore.hard.term != probe_term) {
                    // Stale partitioned leader stepped down during heal; retry on current leader.
                    probe_proposed = false;
                }
                if (!probe_proposed) {
                    const payload = try t.Buffer.copy(self.allocator, "liveness-probe");
                    defer payload.release();
                    if (lcore.step(.{ .propose = &.{payload} })) |turn_val| {
                        var turn = turn_val;
                        probe_proposed = true;
                        probe_target_index = lcore.log.last();
                        probe_term = lcore.hard.term;
                        try self.consumeTurn(li, &turn);
                    } else |_| {}
                } else if (lcore.applied >= probe_target_index and probe_read_id == 0) {
                    const rid = self.next_read_id;
                    if (lcore.step(.{ .read = rid })) |turn_val| {
                        var turn = turn_val;
                        self.next_read_id += 1;
                        probe_read_id = rid;
                        reads_before_probe = self.stats.reads_completed;
                        try self.active_reads.put(self.allocator, rid, self.global_commit_hwm);
                        try self.nodes[li].active_read_ids.append(self.allocator, rid);
                        try self.consumeTurn(li, &turn);
                        if (self.stats.reads_completed > reads_before_probe) {
                            probe_read_done = true;
                            break;
                        }
                    } else |_| {}
                }
            }
        }

        if (!probe_proposed or self.global_commit_hwm < probe_target_index or !probe_read_done) {
            return error.LivenessConvergenceViolation;
        }
    }
};
