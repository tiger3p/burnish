//! Raft transitions adapted from TiKV raft-rs ad13f3d (Apache-2.0).
//! Exclusive owner turn; file/network execution belongs to JournalOwner workers.
const std = @import("std");
const t = @import("types.zig");
const quorum = @import("quorum.zig");
const Log = @import("log.zig").Log;
const codec = @import("../codec.zig");
const A = std.mem.Allocator;
pub const Timing = struct { heartbeat: u64, election_min: u64, election_max: u64 };
pub const Limits = struct { metadata_bytes: usize, cached_bytes: usize, peer_inflight_bytes: usize, message_bytes: usize, pending_reads: usize };
pub const Recovered = struct { persist_sequence: u64 = 0, hard: t.HardState = .{}, entries: []const t.Entry = &.{}, configuration: t.Configuration, applied: u64 = 0, snapshot: ?t.Snapshot = null };
pub const Event = union(enum) {
    campaign,
    /// Raft Ch. 3.10 explicit leadership transfer (`TimeoutNow`): skips pre-vote
    /// so an up-to-date target voter wins leadership in 1 RTT while the prior leader steps down.
    transfer_campaign,
    peer_ready: u64,
    receive: t.Message,
    propose: []const *const t.Buffer,
    persisted: u64,
    fetched: struct { id: u64, entries: []const t.Entry },
    read: u64,
    cancel_read: u64,
    applied: u64,
    snapshot_applied: u64,
    snapshot_aborted: u64,
    checkpoint: t.Snapshot,
    configure: t.Configuration,
    deadline: struct { now: u64, entropy: u64 },
    evict: u64,
    shutdown,
};
const Pending = struct { id: u64, done: bool = false, last: u64, term: u64, hard_term: u64, hard_vote: u64, snapshot: ?t.Snapshot = null };
const Read = struct { id: u64, context: u64 = 0, term: u64, index: ?u64 = null, confirmed: bool = false, acknowledgements: std.ArrayList(u64) = .empty };
pub const Core = struct {
    allocator: A,
    id: u64,
    hard: t.HardState,
    durable_term: u64 = 0,
    durable_vote: u64 = 0,
    role: t.Role = .follower,
    leader: u64 = 0,
    log: Log,
    configuration: t.Configuration,
    progress: std.ArrayList(quorum.Progress) = .empty,
    stable: u64,
    applied: u64,
    applying: u64,
    persist_sequence: u64 = 0,
    completed_persistence: u64 = 0,
    fetch_sequence: u64 = 0,
    read_context_sequence: u64 = 0,
    persistence: std.ArrayList(Pending) = .empty,
    reads: std.ArrayList(Read) = .empty,
    timing: Timing,
    limits: Limits,
    election_due: u64 = 0,
    heartbeat_due: u64 = 0,
    now: u64 = 0,
    entropy: std.Random.DefaultPrng,
    pending_configuration: ?u64 = null,
    pending_snapshot: ?t.Snapshot = null,
    pending_snapshot_from: u64 = 0,
    available_snapshot: ?t.Snapshot = null,
    faulted: bool = false,
    stopped: bool = false,

    pub fn init(a: A, id: u64, recovered: Recovered, timing: Timing, limits: Limits, random_seed: u64) !Core {
        try recovered.configuration.validate();
        if (id == 0 or timing.heartbeat == 0 or timing.heartbeat >= timing.election_min or timing.election_min >= timing.election_max or limits.message_bytes < 22 or limits.peer_inflight_bytes < limits.message_bytes) return error.InvalidConfiguration;
        var self = Core{ .allocator = a, .id = id, .hard = recovered.hard, .durable_term = recovered.hard.term, .durable_vote = recovered.hard.vote, .log = .{ .allocator = a, .entry_limit = limits.metadata_bytes / @sizeOf(t.Entry) }, .configuration = try recovered.configuration.clone(a), .stable = 0, .applied = recovered.applied, .applying = recovered.applied, .timing = timing, .limits = limits, .entropy = .init(random_seed), .persist_sequence = recovered.persist_sequence, .completed_persistence = recovered.persist_sequence };
        errdefer self.deinit();
        if (recovered.snapshot) |snapshot| {
            self.log.restore(snapshot);
            var copy_ = snapshot;
            copy_.configuration = try snapshot.configuration.clone(a);
            self.available_snapshot = copy_;
        }
        _ = try self.log.append(recovered.entries, 0);
        if (self.hard.commit > self.log.last() or self.applied > self.hard.commit or self.applied < self.log.base_index or self.hard.term < (self.log.term(self.log.last()) orelse 0)) return error.InvalidRecovery;
        self.stable = self.log.last();
        self.refreshPendingConfiguration();
        try self.rebuildProgress();
        self.resetElection();
        return self;
    }
    pub fn deinit(self: *Core) void {
        self.log.deinit();
        self.configuration.deinit(self.allocator);
        for (self.progress.items) |*p| p.clearSnapshot(self.allocator);
        self.progress.deinit(self.allocator);
        for (self.persistence.items) |*pending| if (pending.snapshot) |*snapshot| snapshot.configuration.deinit(self.allocator);
        self.persistence.deinit(self.allocator);
        for (self.reads.items) |*read| read.acknowledgements.deinit(self.allocator);
        self.reads.deinit(self.allocator);
        if (self.pending_snapshot) |*snapshot| snapshot.configuration.deinit(self.allocator);
        if (self.available_snapshot) |*snapshot| snapshot.configuration.deinit(self.allocator);
        self.* = undefined;
    }
    /// Advance the caller-supplied monotonic clock without running a timer.
    pub fn setTime(self: *Core, now: u64) !void {
        if (now < self.now) return error.ClockWentBackwards;
        self.now = now;
    }
    /// Absolute due in the same caller-supplied monotonic units as Timing.
    pub fn nextDeadline(self: *const Core) ?@FieldType(t.Output, "deadline") {
        if (self.stopped or self.faulted or (self.pending_snapshot != null and self.role != .leader)) return null;
        return .{ .kind = if (self.role == .leader) .heartbeat else .election, .due = if (self.role == .leader) @min(self.heartbeat_due, self.election_due) else self.election_due };
    }
    /// Capacity-only check for an ordered host handoff before any of its
    /// bounded persistence turns adopt entries. State remains owned here.
    pub fn checkProposals(self: *const Core, buffers: []const *const t.Buffer) !void {
        if (self.faulted or self.stopped) return error.JournalStopped;
        if (self.role != .leader) return error.NotLeader;
        if (buffers.len > self.limits.metadata_bytes / @sizeOf(t.Entry) -| self.log.entries.items.len) return error.MetadataExhausted;
        var bytes = self.log.payloadBytes();
        for (buffers) |buffer| {
            if (buffer.bytes().len > self.limits.message_bytes -| 22) return error.EntryTooLarge;
            bytes = std.math.add(usize, bytes, buffer.bytes().len) catch return error.CacheExhausted;
        }
        if (bytes > self.limits.cached_bytes) return error.CacheExhausted;
    }
    /// Inputs remain caller-owned. Returned Turn owns every asynchronous output.
    /// A resource/storage invariant failure fences the kernel; never report an
    /// already accepted proposal as unexecuted merely because output failed.
    pub fn step(self: *Core, event: Event) !t.Turn {
        if (self.faulted) return error.JournalStopped;
        if (self.stopped) switch (event) {
            .propose, .read, .configure, .campaign, .transfer_campaign => return error.JournalStopped,
            else => {},
        };
        switch (event) {
            .propose => |buffers| try self.checkProposals(buffers),
            .read => |id| {
                if (self.role != .leader) return error.NotLeader;
                if (id == 0) return error.InvalidReadId;
                for (self.reads.items) |read| if (read.id == id) return error.DuplicateReadId;
                if (self.reads.items.len >= self.limits.pending_reads) return error.ReadCapacity;
            },
            .configure => |configuration| {
                if (self.role != .leader) return error.NotLeader;
                if (self.pending_configuration != null) return error.ConfigurationInProgress;
                try self.validateConfiguration(configuration);
                var bytes: usize = 12;
                for ([_][]const u64{ configuration.incoming, configuration.outgoing, configuration.learners }) |ids| bytes = try std.math.add(usize, bytes, try std.math.mul(usize, ids.len, 8));
                if (bytes > self.limits.message_bytes - 22) return error.EntryTooLarge;
                if (bytes > self.limits.cached_bytes -| self.log.payloadBytes()) return error.CacheExhausted;
                if (self.log.entries.items.len >= self.log.entry_limit) return error.MetadataExhausted;
            },
            .receive => |message| {
                const allow_unknown_sender = (message.body == .append or message.body == .heartbeat or message.body == .snapshot);
                if (message.to != self.id or message.from == 0 or (!allow_unknown_sender and !self.configuration.member(message.from))) return error.UnauthorizedPeer;
                // Capacity refusal precedes adoption. The receiving worker keeps
                // its owned frame until capacity changes; control has its own lane.
                if (message.term >= self.hard.term and message.body == .append) {
                    const append = message.body.append;
                    if (self.log.term(append.previous)) |term| if (term == append.previous_term) {
                        try self.checkAppendCapacity(append.entries, try self.log.planAppend(append.entries, self.hard.commit));
                    };
                }
            },
            else => {},
        }
        var turn = t.Turn.init(self.allocator);
        errdefer turn.deinit();
        try turn.outputs.ensureTotalCapacity(self.allocator, self.progress.items.len * 3 + self.reads.items.len + 8);
        errdefer self.faulted = true;
        self.transition(event, &turn) catch |err| {
            self.faulted = true;
            return err;
        };
        try self.maybeApply(&turn);
        try self.finishReads(&turn);
        return turn;
    }
    fn transition(self: *Core, event: Event, turn: *t.Turn) !void {
        switch (event) {
            .peer_ready => |id| {
                if (self.progressFor(id)) |p| p.online = true;
                if (self.role == .leader) try self.sendAppend(turn, id) else if ((self.role == .candidate or self.role == .pre_candidate) and self.configuration.voter(id)) {
                    const vote = t.Message.Vote{ .last_index = self.log.last(), .last_term = self.log.term(self.log.last()).? };
                    const pre = self.role == .pre_candidate;
                    try turn.send(.{ .from = self.id, .to = id, .term = if (pre) try std.math.add(u64, self.hard.term, 1) else self.hard.term, .body = if (pre) .{ .pre_vote = vote } else .{ .vote = vote } }, if (pre) 0 else self.persist_sequence);
                }
            },
            .checkpoint => |snapshot| {
                if (snapshot.index > self.applied or snapshot.index < self.log.base_index) return error.InvalidSnapshot;
                try snapshot.configuration.validate();
                try self.log.compact(snapshot);
                _ = try self.persist(turn, null, &.{}, snapshot);
            },
            .campaign => try self.campaign(turn, true),
            .transfer_campaign => try self.campaign(turn, false),
            .receive => |message| try self.receive(turn, message),
            .propose => |buffers| {
                if (self.role != .leader) return error.NotLeader;
                const entries = try turn.arena.allocator().alloc(t.Entry, buffers.len);
                for (buffers, entries, 0..) |buffer, *entry, i| entry.* = .{ .index = try std.math.add(u64, self.log.last(), i + 1), .term = self.hard.term, .kind = .command, .payload = @constCast(buffer) };
                if (entries.len != 0) {
                    _ = try self.log.append(entries, self.hard.commit);
                    // Sole-voter cluster reaches quorum the moment this single
                    // WAL frame is durable; persist entries + hard.commit in one
                    // atomic F_FULLFSYNC (`maybeApply` still waits on `stable`).
                    if (self.isSoleVoter()) self.hard.commit = self.log.last();
                    _ = try self.persist(turn, null, entries, null);
                }
                try self.broadcastAppend(turn);
            },
            .persisted => |id| try self.persisted(turn, id),
            .applied => |index| try self.appliedThrough(turn, index),
            .snapshot_applied => |index| {
                const snapshot = self.pending_snapshot orelse {
                    if (index <= self.applied) return;
                    return error.UnexpectedCompletion;
                };
                if (index < snapshot.index) return; // A newer snapshot superseded this owned install.
                if (snapshot.index != index) return error.UnexpectedCompletion;
                const from = self.pending_snapshot_from;
                const trunc_from = try std.math.add(u64, snapshot.index, 1);
                self.log.restore(snapshot);
                self.refreshPendingConfiguration();
                self.stable = @min(self.stable, snapshot.index -| 1);
                self.hard.commit = @max(self.hard.commit, snapshot.index);
                self.applied = snapshot.index;
                self.applying = snapshot.index;
                try self.setConfiguration(snapshot.configuration);
                const dependency = try self.persist(turn, trunc_from, &.{}, snapshot);
                if (from != 0 and self.role == .follower and self.leader == from) {
                    try turn.send(.{
                        .from = self.id,
                        .to = from,
                        .term = self.hard.term,
                        .body = .{ .append_reply = .{ .index = snapshot.index } },
                    }, dependency);
                }
                self.pending_snapshot.?.configuration.deinit(self.allocator);
                self.pending_snapshot = null;
                self.pending_snapshot_from = 0;
            },
            .snapshot_aborted => |index| {
                const snapshot = self.pending_snapshot orelse return;
                if (snapshot.index != index) return;
                self.pending_snapshot.?.configuration.deinit(self.allocator);
                self.pending_snapshot = null;
                self.pending_snapshot_from = 0;
            },
            .fetched => |fetch| try self.fetched(turn, fetch.id, fetch.entries),
            .read => |id| try self.readFence(turn, id),
            .cancel_read => |id| {
                for (self.reads.items, 0..) |read, i| if (read.id == id) {
                    var cancelled = self.reads.orderedRemove(i);
                    cancelled.acknowledgements.deinit(self.allocator);
                    try turn.emit(.{ .read_failed = id });
                    break;
                };
            },
            .configure => |configuration| try self.configure(turn, configuration),
            .deadline => |deadline| {
                if (self.stopped) return;
                if (deadline.now < self.now) return error.ClockWentBackwards;
                self.now = deadline.now;
                self.entropy.seed(deadline.entropy);
                if (self.role == .leader) {
                    if (self.now >= self.heartbeat_due) {
                        self.heartbeat_due = self.now +| self.timing.heartbeat;
                        for (self.progress.items) |*p| {
                            if (p.inflight != 0) p.inflight_stale = true;
                        }
                        try self.broadcastHeartbeat(turn, 0);
                    }
                    if (self.now >= self.election_due) {
                        var active: std.ArrayList(u64) = .empty;
                        defer active.deinit(self.allocator);
                        for (self.progress.items) |*p| {
                            if (p.id == self.id or p.active) try active.append(self.allocator, p.id);
                            p.active = false;
                        }
                        if (!quorum.acknowledged(self.configuration, active.items)) try self.follower(turn, self.hard.term, 0);
                        self.resetElection();
                    }
                } else if (self.now >= self.election_due and self.pending_snapshot == null) try self.campaign(turn, true);
                try turn.emit(.{ .deadline = .{ .kind = if (self.role == .leader) .heartbeat else .election, .due = if (self.role == .leader) @min(self.heartbeat_due, self.election_due) else self.election_due } });
            },
            .evict => |index| {
                if (index > @min(self.stable, self.applied)) return error.UnsafeEviction;
                self.log.evict(index);
            },
            .shutdown => {
                self.stopped = true;
                for (self.reads.items) |*read| {
                    try turn.emit(.{ .read_failed = read.id });
                    read.acknowledgements.deinit(self.allocator);
                }
                self.reads.clearRetainingCapacity();
            },
        }
    }
    pub fn progressFor(self: *Core, id: u64) ?*quorum.Progress {
        for (self.progress.items) |*p| if (p.id == id) return p;
        return null;
    }
    fn resetElection(self: *Core) void {
        self.election_due = self.now +| (self.timing.election_min + self.entropy.random().uintLessThan(u64, self.timing.election_max - self.timing.election_min));
    }
    fn rebuildProgress(self: *Core) !void {
        for ([_][]const u64{ self.configuration.incoming, self.configuration.outgoing, self.configuration.learners }) |list| for (list) |id| if (self.progressFor(id) == null) {
            try self.progress.append(self.allocator, .{ .id = id, .next = self.log.last() + 1 });
        };
        var i: usize = 0;
        while (i < self.progress.items.len) {
            if (!self.configuration.member(self.progress.items[i].id)) {
                self.progress.items[i].clearSnapshot(self.allocator);
                _ = self.progress.swapRemove(i);
            } else i += 1;
        }
        if (self.progressFor(self.id)) |p| p.matched = self.stable;
    }
    fn emitRole(self: *Core, turn: *t.Turn) !void {
        try turn.emit(.{ .role = .{ .role = self.role, .leader = self.leader } });
    }
    fn follower(self: *Core, turn: *t.Turn, term: u64, leader: u64) !void {
        if (term < self.hard.term) return error.TermRegression;
        if (term > self.hard.term) {
            self.hard.term = term;
            self.hard.vote = 0;
            _ = try self.persist(turn, null, &.{}, null);
        }
        self.role = .follower;
        self.leader = leader;
        self.resetElection();
        for (self.reads.items) |*read| {
            try turn.emit(.{ .read_failed = read.id });
            read.acknowledgements.deinit(self.allocator);
        }
        self.reads.clearRetainingCapacity();
        try self.emitRole(turn);
    }
    fn campaign(self: *Core, turn: *t.Turn, preliminary: bool) !void {
        if (self.stopped) return;
        if (!self.configuration.voter(self.id) or self.pending_snapshot != null) return;
        self.role = if (preliminary) .pre_candidate else .candidate;
        self.leader = 0;
        self.resetElection();
        for (self.progress.items) |*p| p.vote = if (p.id == self.id) true else null;
        if (!preliminary) {
            self.hard.term = try std.math.add(u64, self.hard.term, 1);
            self.hard.vote = self.id;
            _ = try self.persist(turn, null, &.{}, null);
        }
        try self.emitRole(turn);
        const term = if (preliminary) try std.math.add(u64, self.hard.term, 1) else self.hard.term;
        for (self.progress.items) |p| if (p.id != self.id and self.configuration.voter(p.id)) {
            const vote = t.Message.Vote{ .last_index = self.log.last(), .last_term = self.log.term(self.log.last()).? };
            try turn.send(.{ .from = self.id, .to = p.id, .term = term, .body = if (preliminary) .{ .pre_vote = vote } else .{ .vote = vote } }, if (preliminary) 0 else self.persist_sequence);
        };
        if (quorum.votes(self.configuration, self.progress.items) == .won) {
            if (preliminary) try self.campaign(turn, false) else try self.becomeLeader(turn);
        }
    }
    fn becomeLeader(self: *Core, turn: *t.Turn) !void {
        if (self.stopped) return;
        self.role = .leader;
        self.leader = self.id;
        self.resetElection();
        self.heartbeat_due = self.now +| self.timing.heartbeat;
        for (self.progress.items) |*p| {
            p.next = self.log.last() + 1;
            p.matched = if (p.id == self.id) self.stable else 0;
            p.inflight = 0;
            p.inflight_stale = false;
            p.fetch = null;
            p.clearSnapshot(self.allocator);
        }
        try self.emitRole(turn);
        try self.appendOwn(turn, .noop, null);
        try self.broadcastAppend(turn);
    }
    fn receive(self: *Core, turn: *t.Turn, message: t.Message) !void {
        const allow_unknown_sender = (message.body == .append or message.body == .heartbeat or message.body == .snapshot);
        if (message.to != self.id or message.from == 0 or (!allow_unknown_sender and !self.configuration.member(message.from))) return error.UnauthorizedPeer;
        if (self.progressFor(message.from)) |p| p.online = true;
        const pre = message.body == .pre_vote or (message.body == .pre_vote_reply and message.body.pre_vote_reply.granted);
        if (message.term > self.hard.term and !pre) try self.follower(turn, message.term, 0);
        if (message.term < self.hard.term) {
            if (message.body == .pre_vote) try turn.send(.{ .from = self.id, .to = message.from, .term = self.hard.term, .body = .{ .pre_vote_reply = .{ .granted = false } } }, self.persist_sequence);
            if (message.body == .append or message.body == .heartbeat) try turn.send(.{ .from = self.id, .to = message.from, .term = self.hard.term, .body = .{ .append_reply = .{ .index = self.log.last(), .reject = true, .hint = self.log.last() } } }, self.persist_sequence);
            return;
        }
        switch (message.body) {
            .pre_vote, .vote => |vote| {
                const is_pre = message.body == .pre_vote;
                const up_to_date = vote.last_term > self.log.term(self.log.last()).? or (vote.last_term == self.log.term(self.log.last()).? and vote.last_index >= self.log.last());
                const available = if (is_pre) message.term > self.hard.term and (self.leader == 0 or self.now >= self.election_due) else (self.hard.vote == message.from or (self.hard.vote == 0 and self.leader == 0));
                const granted = self.configuration.voter(message.from) and self.configuration.voter(self.id) and self.pending_snapshot == null and up_to_date and available;
                if (granted and !is_pre) {
                    self.hard.vote = message.from;
                    self.resetElection();
                    _ = try self.persist(turn, null, &.{}, null);
                }
                try turn.send(.{ .from = self.id, .to = message.from, .term = if (is_pre and granted) message.term else self.hard.term, .body = if (is_pre) .{ .pre_vote_reply = .{ .granted = granted } } else .{ .vote_reply = .{ .granted = granted } } }, if (is_pre) 0 else self.persist_sequence);
            },
            .pre_vote_reply, .vote_reply => |reply| {
                if ((self.role == .pre_candidate and message.body == .pre_vote_reply and message.term == self.hard.term + 1) or (self.role == .candidate and message.body == .vote_reply and message.term == self.hard.term)) {
                    if (self.progressFor(message.from)) |p| p.vote = reply.granted;
                    switch (quorum.votes(self.configuration, self.progress.items)) {
                        .won => if (self.role == .pre_candidate) try self.campaign(turn, false) else try self.becomeLeader(turn),
                        .lost => try self.follower(turn, self.hard.term, 0),
                        .pending => {},
                    }
                }
            },
            .append => |append| {
                if (self.role != .follower or self.leader != message.from) try self.follower(turn, message.term, message.from);
                self.leader = message.from;
                self.resetElection();
                if (self.pending_snapshot != null) return;
                if (append.previous < self.log.base_index) {
                    // Leader probed behind our compacted snapshot prefix (`base_index <= hard.commit`).
                    // Fast-forward the leader to `hard.commit` instead of rejecting backwards into
                    // the compacted void (which permanently livelocks replication).
                    try turn.send(.{ .from = self.id, .to = message.from, .term = self.hard.term, .body = .{ .append_reply = .{ .index = self.hard.commit } } }, self.persist_sequence);
                    return;
                }
                if (self.log.term(append.previous) == null or self.log.term(append.previous).? != append.previous_term) {
                    try turn.send(.{ .from = self.id, .to = message.from, .term = self.hard.term, .body = .{ .append_reply = .{ .index = append.previous, .reject = true, .hint = @min(self.log.last(), append.previous -| 1) } } }, self.persist_sequence);
                    return;
                }
                if (append.entries.len != 0 and append.entries[0].index != append.previous + 1) return error.LogGap;
                const accepted = try std.math.add(u64, append.previous, append.entries.len);
                const plan = try self.log.planAppend(append.entries, self.hard.commit);
                try self.checkAppendCapacity(append.entries, plan);
                const from = try self.log.appendPrepared(append.entries, plan);
                if (from) |index| {
                    self.refreshPendingConfiguration();
                    self.stable = @min(self.stable, index - 1);
                    self.hard.commit = @max(self.hard.commit, @min(append.commit, accepted));
                    _ = try self.persist(turn, index, self.log.entries.items[@intCast(index - self.log.base_index - 1)..], null);
                } else if (@min(append.commit, accepted) > self.hard.commit) {
                    self.hard.commit = @min(append.commit, accepted);
                    _ = try self.persist(turn, null, &.{}, null);
                }
                try turn.send(.{ .from = self.id, .to = message.from, .term = self.hard.term, .body = .{ .append_reply = .{ .index = accepted } } }, self.persist_sequence);
            },
            .append_reply => |reply| {
                if (self.role != .leader) return;
                const p = self.progressFor(message.from) orelse return;
                p.active = true;
                if (reply.reject) {
                    if (reply.index < p.matched) return;
                    p.next = @max(p.matched + 1, @min(p.next -| 1, reply.hint + 1));
                    p.inflight = 0;
                    p.inflight_stale = false;
                    p.fetch = null;
                } else {
                    if (reply.index > self.log.last()) return error.InvalidAcknowledgement;
                    if (p.snapshot) |snapshot| if (reply.index >= snapshot.index) p.clearSnapshot(self.allocator);
                    // A delayed ACK must not release the newer append's
                    // inflight window or trigger another commit heartbeat.
                    if (reply.index <= p.matched) return;
                    p.matched = reply.index;
                    p.next = @max(p.next, p.matched + 1);
                    p.inflight = 0;
                    p.inflight_stale = false;
                }
                const previous_commit = self.hard.commit;
                try self.maybeCommit(turn);
                if (!reply.reject and self.hard.commit == previous_commit and p.matched >= self.hard.commit) try turn.send(.{ .from = self.id, .to = message.from, .term = self.hard.term, .body = .{ .heartbeat = .{ .commit = self.hard.commit } } }, self.persist_sequence);
                try self.sendAppend(turn, message.from);
            },
            .heartbeat => |heartbeat| {
                if (self.role != .follower or self.leader != message.from) try self.follower(turn, message.term, message.from);
                self.leader = message.from;
                self.resetElection();
                if (self.pending_snapshot == null) {
                    const next_commit = @min(heartbeat.commit, self.stable);
                    if (next_commit > self.hard.commit) {
                        self.hard.commit = next_commit;
                        _ = try self.persist(turn, null, &.{}, null);
                    }
                }
                try turn.send(.{ .from = self.id, .to = message.from, .term = self.hard.term, .body = .{ .heartbeat_reply = heartbeat.context } }, self.persist_sequence);
            },
            .heartbeat_reply => |context| {
                if (self.role != .leader) return;
                if (self.progressFor(message.from)) |p| {
                    p.active = true;
                    // Never rewind `p.next = p.matched + 1` (causes snapshot storms on fresh
                    // leaders with `matched == 0` and `base_index > 0`), and only release an
                    // in-flight window after a full periodic heartbeat tick (`inflight_stale`)
                    // so commit/read heartbeats never duplicate active `AppendEntries`/`Snapshot`s.
                    if (context == 0 and p.inflight != 0 and p.inflight_stale) {
                        p.inflight = 0;
                        p.inflight_stale = false;
                    }
                }
                for (self.reads.items) |*read| if (read.context == context and read.index != null and read.term == self.hard.term) {
                    if (!t.has(read.acknowledgements.items, message.from)) try read.acknowledgements.append(self.allocator, message.from);
                    if (quorum.acknowledged(self.configuration, read.acknowledgements.items)) read.confirmed = true;
                };
                try self.sendAppend(turn, message.from);
            },
            .snapshot => |snapshot| try self.acceptSnapshot(turn, message.from, snapshot),
        }
    }
    fn checkAppendCapacity(self: *Core, entries: []const t.Entry, plan: Log.AppendPlan) !void {
        const count = try std.math.add(usize, plan.retained, entries.len - plan.skip);
        if (count > self.limits.metadata_bytes / @sizeOf(t.Entry)) return error.MetadataExhausted;
        var bytes = self.log.payloadBytes();
        for (self.log.entries.items[plan.retained..]) |entry| bytes -= if (entry.payload) |p| p.bytes().len else 0;
        for (entries[plan.skip..]) |entry| bytes = try std.math.add(usize, bytes, if (entry.payload) |p| p.bytes().len else 0);
        if (bytes > self.limits.cached_bytes) return error.CacheExhausted;
    }
    fn appendOwn(self: *Core, turn: *t.Turn, kind: t.Kind, payload: ?*const t.Buffer) !void {
        const entry = t.Entry{ .index = try std.math.add(u64, self.log.last(), 1), .term = self.hard.term, .kind = kind, .payload = if (payload) |p| @constCast(p) else null };
        const plan = try self.log.planAppend(&.{entry}, self.hard.commit);
        try self.checkAppendCapacity(&.{entry}, plan);
        _ = try self.log.appendPrepared(&.{entry}, plan);
        _ = try self.persist(turn, null, &.{entry}, null);
    }
    fn persist(self: *Core, turn: *t.Turn, truncate: ?u64, entries: []const t.Entry, snapshot: ?t.Snapshot) !u64 {
        const id = try std.math.add(u64, self.persist_sequence, 1);
        const copy = if (snapshot) |s| t.Snapshot{ .index = s.index, .term = s.term, .configuration = try s.configuration.clone(self.allocator), .manifest = s.manifest } else null;
        var copy_owned = true;
        errdefer if (copy_owned) if (copy) |value| {
            var configuration = value.configuration;
            configuration.deinit(self.allocator);
        };
        const turn_entries = try turn.entries(entries);
        const turn_snap = if (snapshot) |s| try turn.snapshot(s) else null;
        try self.persistence.append(self.allocator, .{
            .id = id,
            .last = self.log.last(),
            .term = self.log.term(self.log.last()).?,
            .hard_term = self.hard.term,
            .hard_vote = self.hard.vote,
            .snapshot = copy,
        });
        copy_owned = false;
        self.persist_sequence = id;
        try turn.emit(.{ .persist = .{ .id = id, .hard = self.hard, .truncate_from = truncate, .entries = turn_entries, .snapshot = turn_snap } });
        return id;
    }
    fn persisted(self: *Core, turn: *t.Turn, id: u64) !void {
        if (id <= self.completed_persistence) return;
        var found = false;
        for (self.persistence.items) |*pending| if (pending.id == id) {
            pending.done = true;
            found = true;
            break;
        };
        if (!found) return error.UnexpectedCompletion;
        var snapshot_became_available = false;
        while (self.persistence.items.len != 0 and self.persistence.items[0].done) {
            var pending = self.persistence.orderedRemove(0);
            defer if (pending.snapshot) |*snapshot| snapshot.configuration.deinit(self.allocator);
            self.completed_persistence = pending.id;
            if (pending.hard_term > self.durable_term or (pending.hard_term == self.durable_term and pending.hard_vote != 0)) {
                self.durable_term = pending.hard_term;
                self.durable_vote = pending.hard_vote;
            }
            if (self.log.term(pending.last)) |term| if (term == pending.term) {
                self.stable = @max(self.stable, pending.last);
            };
            if (pending.snapshot) |snapshot| {
                var copy_ = snapshot;
                copy_.configuration = try snapshot.configuration.clone(self.allocator);
                if (self.available_snapshot) |*old| old.configuration.deinit(self.allocator);
                self.available_snapshot = copy_;
                snapshot_became_available = true;
            }
        }
        if (self.progressFor(self.id)) |p| p.matched = self.stable;
        if (self.role == .leader) {
            try self.maybeCommit(turn);
            if (snapshot_became_available) try self.broadcastAppend(turn);
            try self.startReads(turn);
        }
    }
    fn isSoleVoter(self: *const Core) bool {
        return self.pending_configuration == null and self.configuration.outgoing.len == 0 and self.configuration.incoming.len == 1 and self.configuration.incoming[0] == self.id;
    }
    fn maybeCommit(self: *Core, turn: *t.Turn) !void {
        const candidate = try quorum.committed(self.allocator, self.configuration, self.progress.items);
        if (candidate > self.hard.commit and self.log.term(candidate) != null and self.log.term(candidate).? == self.hard.term) {
            self.hard.commit = candidate;
            _ = try self.persist(turn, null, &.{}, null);
            try self.broadcastHeartbeat(turn, 0);
            try self.broadcastAppend(turn);
            try self.startReads(turn);
        }
    }
    fn appendAfter(self: *const Core) u64 {
        if (self.hard.term != self.durable_term or self.hard.vote != self.durable_vote or self.hard.commit > self.stable) {
            return self.persist_sequence;
        }
        return 0;
    }
    fn sendAppend(self: *Core, turn: *t.Turn, peer: u64) !void {
        const p = self.progressFor(peer) orelse return;
        if (p.id == self.id or !p.online or p.inflight != 0 or p.fetch != null) return;
        // If `p.next` sits past `log.last()` (e.g. newly added learner initialized to
        // `log.last() + 1` on an idle group), probe at `log.last()` when `p.matched < log.last()`
        // instead of stalling permanently or rewinding to `1` (`ZS-366`).
        if (p.next > self.log.last()) {
            if (p.matched >= self.log.last()) return;
            p.next = self.log.last();
        }
        if (p.next <= self.log.base_index) {
            if (p.snapshot == null) {
                var snapshot = self.available_snapshot orelse {
                    // Wait while the first checkpoint snapshot is still persisting to WAL,
                    // matching the `snapshot.index < self.log.base_index` wait below.
                    for (self.persistence.items) |pending| {
                        if (pending.snapshot) |ps| if (ps.index >= self.log.base_index) return;
                    }
                    return error.SnapshotUnavailable;
                };
                if (snapshot.index < self.log.base_index) return;
                snapshot.configuration = try snapshot.configuration.clone(self.allocator);
                p.snapshot = snapshot;
            }
            const snapshot = p.snapshot.?;
            try turn.send(.{ .from = self.id, .to = peer, .term = self.hard.term, .body = .{ .snapshot = snapshot } }, self.persist_sequence);
            p.inflight = @sizeOf(t.Snapshot);
            p.inflight_stale = false;
            return;
        }
        if (p.next > self.log.last()) return;
        const previous = p.next - 1;
        var entries: []const t.Entry = &.{};
        if (p.next <= self.log.last()) {
            const start: usize = @intCast(p.next - self.log.base_index - 1);
            var end = start;
            var bytes: usize = 0;
            while (end < self.log.entries.items.len) {
                const entry = self.log.entries.items[end];
                if (entry.kind != .noop and entry.payload == null) {
                    if (end != start) break; // Send the ready prefix before fetching its suffix.
                    const id = try std.math.add(u64, self.fetch_sequence, 1);
                    self.fetch_sequence = id;
                    // Batch consecutive payloadless entries (up to 16) in one `.fetch`
                    // instead of 1-entry-per-RTT fetch storms on lagging followers (`ZS-372`).
                    var fetch_end = end;
                    const max_fetch_batch: usize = 16;
                    while (fetch_end + 1 < self.log.entries.items.len and (fetch_end - end + 1) < max_fetch_batch) {
                        const next_ent = self.log.entries.items[fetch_end + 1];
                        if (next_ent.kind == .noop or next_ent.payload != null) break;
                        fetch_end += 1;
                    }
                    p.fetch = .{ .id = id, .first = entry.index, .last = self.log.entries.items[fetch_end].index, .peer = peer };
                    try turn.emit(.{ .fetch = p.fetch.? });
                    return;
                }
                const size = entry.size();
                if (size > self.limits.message_bytes) return error.EntryTooLarge;
                if (bytes + size > self.limits.message_bytes) break;
                bytes += size;
                end += 1;
            }
            entries = self.log.entries.items[start..end];
            p.inflight = bytes;
            p.inflight_stale = false;
        }
        try turn.send(.{ .from = self.id, .to = peer, .term = self.hard.term, .body = .{ .append = .{ .previous = previous, .previous_term = self.log.term(previous).?, .commit = self.hard.commit, .entries = entries } } }, self.appendAfter());
    }
    fn broadcastAppend(self: *Core, turn: *t.Turn) !void {
        for (self.progress.items) |p| if (p.id != self.id) {
            try self.sendAppend(turn, p.id);
        };
    }
    fn broadcastHeartbeat(self: *Core, turn: *t.Turn, context: u64) !void {
        for (self.progress.items) |p| if (p.id != self.id and p.online) {
            try turn.send(.{ .from = self.id, .to = p.id, .term = self.hard.term, .body = .{ .heartbeat = .{ .commit = @min(self.hard.commit, p.matched), .context = context } } }, self.persist_sequence);
        };
    }
    fn maybeApply(self: *Core, turn: *t.Turn) !void {
        if (self.pending_snapshot != null) return;
        const last = @min(self.hard.commit, self.stable);
        if (last > self.applying) {
            try turn.emit(.{ .apply = .{ .first = self.applying + 1, .last = last } });
            self.applying = last;
        }
    }
    fn appliedThrough(self: *Core, turn: *t.Turn, index: u64) !void {
        if (index < self.applied or index > self.applying) return error.UnexpectedCompletion;
        if (self.pending_snapshot != null) {
            // An already issued apply owns its old input. Its configurations
            // are superseded by the snapshot, whose install is serialized next.
            if (index >= self.pending_snapshot.?.index) return error.UnexpectedCompletion;
            self.applied = index;
            return;
        }
        var config_applied = false;
        var current = self.applied + 1;
        while (current <= index) : (current += 1) {
            const entry = try self.log.at(current);
            if (entry.kind == .configuration) {
                const payload = entry.payload orelse return error.LogUnavailable;
                var r = codec.Reader{ .bytes = payload.bytes() };
                var configuration = try r.config(self.allocator);
                defer configuration.deinit(self.allocator);
                try r.end();
                try self.setConfiguration(configuration);
                config_applied = true;
                for (self.reads.items) |*read| {
                    read.confirmed = false;
                    read.index = null;
                    read.acknowledgements.clearRetainingCapacity();
                }
                if (!self.configuration.voter(self.id) and self.role == .leader) try self.follower(turn, self.hard.term, 0);
            }
        }
        self.applied = index;
        self.refreshPendingConfiguration();
        if (self.role == .leader) {
            try self.maybeCommit(turn);
            if (config_applied) try self.broadcastAppend(turn);
            try self.startReads(turn);
        }
    }
    fn setConfiguration(self: *Core, input: t.Configuration) !void {
        const next = try input.clone(self.allocator);
        self.configuration.deinit(self.allocator);
        self.configuration = next;
        try self.rebuildProgress();
    }
    pub fn refreshPendingConfiguration(self: *Core) void {
        self.pending_configuration = if (self.log.last_configuration) |index| (if (index > self.applied) index else null) else null;
    }
    fn validateConfiguration(self: *Core, next: t.Configuration) !void {
        try next.validate();
        if (self.configuration.outgoing.len == 0 and next.outgoing.len == 0 and std.mem.eql(u64, self.configuration.incoming, next.incoming)) {
            // Learner-only membership changes never alter the voting quorum.
        } else if (self.configuration.outgoing.len == 0) {
            if (!std.mem.eql(u64, next.outgoing, self.configuration.incoming)) return error.InvalidConfiguration;
            for (next.incoming) |id| if (!self.configuration.voter(id)) {
                const p = self.progressFor(id) orelse return error.LearnerNotReady;
                if (!t.has(self.configuration.learners, id) or p.matched < self.hard.commit) return error.LearnerNotReady;
            };
        } else if (next.outgoing.len != 0 or !std.mem.eql(u64, next.incoming, self.configuration.incoming)) return error.InvalidConfiguration;
    }
    fn configure(self: *Core, turn: *t.Turn, next: t.Configuration) !void {
        const payload = try codec.encodeConfiguration(self.allocator, next);
        defer payload.release();
        try self.appendOwn(turn, .configuration, payload);
        self.pending_configuration = self.log.last();
        try self.broadcastAppend(turn);
    }
    fn readFence(self: *Core, turn: *t.Turn, id: u64) !void {
        if (self.role != .leader) return error.NotLeader;
        if (id == 0) return error.InvalidReadId;
        for (self.reads.items) |read| if (read.id == id) return error.DuplicateReadId;
        if (self.reads.items.len >= self.limits.pending_reads) return error.ReadCapacity;
        try self.reads.append(self.allocator, .{ .id = id, .term = self.hard.term });
        try self.startReads(turn);
    }
    fn startReads(self: *Core, turn: *t.Turn) !void {
        if (self.log.term(self.hard.commit) == null or self.log.term(self.hard.commit).? != self.hard.term) return;
        for (self.reads.items) |*read| if (read.index == null) {
            self.read_context_sequence = try std.math.add(u64, self.read_context_sequence, 1);
            read.context = self.read_context_sequence;
            read.index = self.hard.commit;
            try read.acknowledgements.append(self.allocator, self.id);
            read.confirmed = quorum.acknowledged(self.configuration, read.acknowledgements.items);
            try self.broadcastHeartbeat(turn, read.context);
        };
    }
    fn finishReads(self: *Core, turn: *t.Turn) !void {
        var i: usize = 0;
        while (i < self.reads.items.len) {
            const read = &self.reads.items[i];
            if (read.confirmed and read.index.? <= self.applied) {
                try turn.emit(.{ .read_ready = .{ .id = read.id, .index = read.index.? } });
                var done = self.reads.orderedRemove(i);
                done.acknowledgements.deinit(self.allocator);
            } else i += 1;
        }
    }
    fn fetched(self: *Core, turn: *t.Turn, id: u64, entries: []const t.Entry) !void {
        var peer: ?u64 = null;
        var expected: ?t.Fetch = null;
        for (self.progress.items) |*p| if (p.fetch != null and p.fetch.?.id == id) {
            expected = p.fetch;
            p.fetch = null;
            peer = p.id;
            break;
        };
        if (peer == null) return; // Late completion belongs to the old peer/term; caller still releases it.
        if (self.role != .leader or self.stopped) return;
        if (entries.len != expected.?.last - expected.?.first + 1) return error.InvalidFetchCompletion;
        const p = self.progressFor(peer.?).?;
        if (p.next != expected.?.first) return self.sendAppend(turn, peer.?);
        var bytes: usize = 0;
        var end: usize = 0;
        for (entries, 0..) |entry, i| {
            if (entry.index != expected.?.first + i) return error.InvalidFetchCompletion;
            const current = self.log.at(entry.index) catch return self.sendAppend(turn, peer.?);
            if (current.term != entry.term or current.kind != entry.kind) return self.sendAppend(turn, peer.?);
            if (entry.kind != .noop and entry.payload == null) return error.InvalidFetchCompletion;
            if (entry.size() > self.limits.message_bytes) return error.EntryTooLarge;
            if (bytes + entry.size() > self.limits.message_bytes) break;
            bytes += entry.size();
            end += 1;
        }
        if (end == 0) return error.InvalidFetchCompletion;
        const previous = p.next - 1;
        const previous_term = self.log.term(previous) orelse return self.sendAppend(turn, peer.?);
        // The bounded fetched batch is already owned by the IO completion.
        // Turn/Owner retain it for this send; the resident cache is unrelated.
        p.inflight = bytes;
        p.inflight_stale = false;
        try turn.send(.{ .from = self.id, .to = peer.?, .term = self.hard.term, .body = .{ .append = .{ .previous = previous, .previous_term = previous_term, .commit = self.hard.commit, .entries = entries[0..end] } } }, self.appendAfter());
    }
    fn acceptSnapshot(self: *Core, turn: *t.Turn, from: u64, snapshot: t.Snapshot) !void {
        if (snapshot.index <= self.hard.commit) {
            try turn.send(.{ .from = self.id, .to = from, .term = self.hard.term, .body = .{ .append_reply = .{ .index = self.hard.commit } } }, self.persist_sequence);
            return;
        }
        // If our log already matches `(snapshot.index, snapshot.term)`, we already have
        // this committed prefix (and may also have persisted/acknowledged entries beyond
        // `snapshot.index`). Never call `log.restore` and wipe entries > `snapshot.index`!
        if (self.log.term(snapshot.index)) |existing_term| {
            if (existing_term == snapshot.term) {
                if (self.role != .follower or self.leader != from) try self.follower(turn, self.hard.term, from);
                self.leader = from;
                self.resetElection();
                self.hard.commit = snapshot.index;
                _ = try self.persist(turn, null, &.{}, null);
                try turn.send(.{ .from = self.id, .to = from, .term = self.hard.term, .body = .{ .append_reply = .{ .index = self.hard.commit } } }, self.persist_sequence);
                return;
            }
        }
        try snapshot.configuration.validate();
        if (self.role != .follower or self.leader != from) try self.follower(turn, self.hard.term, from);
        self.leader = from;
        self.resetElection();
        if (self.pending_snapshot) |existing| {
            if (existing.index > snapshot.index) return;
            if (existing.index == snapshot.index and existing.term == snapshot.term) {
                // Re-emit `.install` on leader retry so a transient bundle-pull failure recovers.
                self.pending_snapshot_from = from;
                try turn.emit(.{ .install = try turn.snapshot(existing) });
                return;
            }
        }
        var copy_ = snapshot;
        copy_.configuration = try snapshot.configuration.clone(self.allocator);
        if (self.pending_snapshot) |*old| old.configuration.deinit(self.allocator);
        self.pending_snapshot = copy_;
        self.pending_snapshot_from = from;
        // Defer WAL snapshot persistence, log compaction, and `append_reply` until
        // `.snapshot_applied` confirms the snapshot bundle is durably installed on disk.
        try turn.emit(.{ .install = try turn.snapshot(copy_) });
    }
};
