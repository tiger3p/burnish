//! Algorithm cases adapted from TiKV raft-rs (Apache-2.0); deterministic virtual IO.
const std = @import("std");
const core = @import("core.zig");
const t = @import("types.zig");
const a = std.testing.allocator;
const timing = core.Timing{ .heartbeat = 10, .election_min = 100, .election_max = 200 };
const limits = core.Limits{ .metadata_bytes = 1 << 20, .cached_bytes = 1 << 20, .peer_inflight_bytes = 4096, .message_bytes = 4096, .pending_reads = 16 };
fn node(id: u64, configuration: t.Configuration) !core.Core {
    return core.Core.init(a, id, .{ .configuration = configuration }, timing, limits, id);
}

test "raft durable frontier does not grant vote or stabilize a gap" {
    var follower = try node(2, .{ .incoming = &.{ 1, 2, 3 } });
    defer follower.deinit();
    var vote = try follower.step(.{ .receive = .{ .from = 1, .to = 2, .term = 1, .body = .{ .vote = .{ .last_index = 0, .last_term = 0 } } } });
    defer vote.deinit();
    var highest: u64 = 0;
    for (vote.outputs.items) |output| switch (output) {
        .persist => |persist| highest = @max(highest, persist.id),
        .send => |send| {
            try std.testing.expect(send.after > follower.completed_persistence);
            try std.testing.expect(send.message.body.vote_reply.granted);
        },
        else => {},
    };
    try std.testing.expect(highest >= 2);
    var later = try follower.step(.{ .persisted = highest });
    defer later.deinit();
    try std.testing.expectEqual(@as(u64, 0), follower.completed_persistence);
    var first = try follower.step(.{ .persisted = 1 });
    defer first.deinit();
    try std.testing.expectEqual(highest, follower.completed_persistence);
    var repeated = try follower.step(.{ .receive = .{ .from = 3, .to = 2, .term = 1, .body = .{ .vote = .{ .last_index = 0, .last_term = 0 } } } });
    defer repeated.deinit();
    for (repeated.outputs.items) |output| if (output == .send) try std.testing.expect(!output.send.message.body.vote_reply.granted);
}

test "raft singleton persists current term and applies before safe read readiness" {
    var self = try node(7, .{ .incoming = &.{7} });
    defer self.deinit();
    var election = try self.step(.campaign);
    defer election.deinit();
    try std.testing.expectEqual(t.Role.leader, self.role);
    const last = self.persist_sequence;
    var i: u64 = 1;
    while (i <= last) : (i += 1) {
        var turn = try self.step(.{ .persisted = i });
        turn.deinit();
    }
    const commit_batch = self.persist_sequence;
    try std.testing.expect(commit_batch > last);
    var committed = try self.step(.{ .persisted = commit_batch });
    defer committed.deinit();
    try std.testing.expectEqual(@as(u64, 1), self.hard.commit);
    var read = try self.step(.{ .read = 11 });
    defer read.deinit();
    for (read.outputs.items) |output| try std.testing.expect(output != .read_ready);
    var applied = try self.step(.{ .applied = 1 });
    defer applied.deinit();
    var found = false;
    for (applied.outputs.items) |output| if (output == .read_ready) {
        try std.testing.expectEqual(@as(u64, 11), output.read_ready.id);
        found = true;
    };
    try std.testing.expect(found);
}

const Cluster = struct {
    nodes: []core.Core,
    isolated: []const u64 = &.{},
    turns: std.ArrayList(struct { owner: usize, turn: t.Turn, next: usize = 0 }) = .empty,
    fn init(ids: []const u64) !Cluster {
        const nodes = try a.alloc(core.Core, ids.len);
        errdefer a.free(nodes);
        var n: usize = 0;
        errdefer for (nodes[0..n]) |*self| self.deinit();
        for (ids, nodes) |id, *self| {
            self.* = try node(id, .{ .incoming = ids });
            n += 1;
        }
        return .{ .nodes = nodes };
    }
    fn deinit(self: *Cluster) void {
        for (self.turns.items) |*turn| turn.turn.deinit();
        self.turns.deinit(a);
        for (self.nodes) |*self_| self_.deinit();
        a.free(self.nodes);
    }
    fn event(self: *Cluster, index: usize, event_: core.Event) !void {
        var turn = try self.nodes[index].step(event_);
        errdefer turn.deinit();
        try self.turns.append(a, .{ .owner = index, .turn = turn });
    }
    fn pump(self: *Cluster) !void {
        var remaining: usize = 10000;
        while (true) {
            var progressed = false;
            for (0..self.turns.items.len) |turn_index| {
                const item = &self.turns.items[turn_index];
                if (item.next >= item.turn.outputs.items.len) continue;
                const output = item.turn.outputs.items[item.next];
                const owner_ = item.owner;
                if (output == .send and output.send.after > self.nodes[owner_].completed_persistence) continue;
                item.next += 1;
                progressed = true;
                switch (output) {
                    .persist => |persist| try self.event(owner_, .{ .persisted = persist.id }),
                    .send => |send| for (self.nodes, 0..) |self_, i| {
                        if (t.has(self.isolated, send.message.from) or t.has(self.isolated, send.message.to)) break;
                        if (self_.id == send.message.to) {
                            try self.event(i, .{ .receive = send.message });
                            break;
                        }
                    },
                    .apply => |apply| try self.event(owner_, .{ .applied = apply.last }),
                    .install => |snapshot| try self.event(owner_, .{ .snapshot_applied = snapshot.index }),
                    else => {},
                }
                remaining -= 1;
                if (remaining == 0) return error.NoQuiescence;
            }
            if (!progressed) return;
        }
    }
};

test "raft arbitrary voter count replicates proposes elects and preserves commit" {
    for ([_][]const u64{ &.{1}, &.{ 1, 2, 3 }, &.{ 1, 2, 3, 4, 5 } }) |ids| {
        var cluster = try Cluster.init(ids);
        defer cluster.deinit();
        try cluster.event(0, .campaign);
        try cluster.pump();
        try std.testing.expectEqual(t.Role.leader, cluster.nodes[0].role);
        const payload = try t.Buffer.copy(a, "source");
        defer payload.release();
        try cluster.event(0, .{ .propose = &.{payload} });
        try cluster.pump();
        for (cluster.nodes) |self| {
            try std.testing.expectEqual(@as(u64, 2), self.hard.commit);
            try std.testing.expectEqual(@as(u64, 2), self.applied);
        }
    }
}

test "raft joint transitions and durable snapshot replication selection" {
    var cluster = try Cluster.init(&.{ 1, 2, 3 });
    defer cluster.deinit();
    try cluster.event(0, .campaign);
    try cluster.pump();
    try cluster.event(0, .{ .configure = .{ .incoming = &.{ 1, 2, 3 }, .outgoing = &.{ 1, 2, 3 } } });
    try cluster.pump();
    try std.testing.expectEqual(@as(usize, 3), cluster.nodes[0].configuration.outgoing.len);
    try cluster.event(0, .{ .configure = .{ .incoming = &.{ 1, 2, 3 } } });
    try cluster.pump();
    try std.testing.expectEqual(@as(usize, 0), cluster.nodes[0].configuration.outgoing.len);
    const leader = &cluster.nodes[0];
    try cluster.event(0, .{ .checkpoint = .{ .index = leader.applied, .term = leader.log.term(leader.applied).?, .configuration = leader.configuration, .manifest = @splat(9) } });
    try cluster.pump();
    try std.testing.expect(leader.available_snapshot != null);
    for (leader.progress.items) |*peer| if (peer.id == 3) {
        peer.next = 1;
        peer.matched = 0;
        peer.inflight = 0;
    };
    var turn = try leader.step(.{ .receive = .{ .from = 3, .to = 1, .term = leader.hard.term, .body = .{ .heartbeat_reply = 0 } } });
    defer turn.deinit();
    var sent = false;
    for (turn.outputs.items) |output| if (output == .send and output.send.message.body == .snapshot) {
        sent = true;
    };
    try std.testing.expect(sent);
}

test "raft leader replacement preserves committed prefix and replaces only uncommitted suffix" {
    var cluster = try Cluster.init(&.{ 1, 2, 3 });
    defer cluster.deinit();
    try cluster.event(0, .campaign);
    try cluster.pump();
    cluster.isolated = &.{1};
    const payload = try t.Buffer.copy(a, "uncommitted");
    defer payload.release();
    try cluster.event(0, .{ .propose = &.{payload} });
    try cluster.pump();
    try std.testing.expectEqual(@as(u64, 1), cluster.nodes[0].hard.commit);
    try cluster.event(1, .{ .deadline = .{ .now = 1000, .entropy = 42 } });
    try cluster.event(2, .{ .deadline = .{ .now = 1000, .entropy = 17 } });
    try cluster.pump();
    var new_leader: ?usize = null;
    for (cluster.nodes[1..], 1..) |self, i| if (self.role == .leader) {
        new_leader = i;
        break;
    };
    if (new_leader == null) {
        const first: usize = if (cluster.nodes[1].election_due < cluster.nodes[2].election_due) 1 else 2;
        try cluster.event(first, .{ .deadline = .{ .now = cluster.nodes[first].election_due, .entropy = 71 } });
        try cluster.pump();
        for (cluster.nodes[1..], 1..) |self, i| if (self.role == .leader) {
            new_leader = i;
            break;
        };
    }
    const elected = new_leader orelse return error.NoLeader;
    cluster.isolated = &.{};
    try cluster.event(elected, .{ .deadline = .{ .now = cluster.nodes[elected].now + 20, .entropy = 5 } });
    try cluster.pump();
    for (cluster.nodes) |self| {
        try std.testing.expectEqual(cluster.nodes[elected].hard.term, self.hard.term);
        try std.testing.expectEqual(cluster.nodes[elected].hard.commit, self.hard.commit);
        try std.testing.expectEqual(cluster.nodes[elected].log.term(2).?, self.log.term(2).?);
    }
}

test "raft joint old and new majorities are both required after learner catches up" {
    const ids = [_]u64{ 1, 2, 3, 4 };
    const nodes = try a.alloc(core.Core, ids.len);
    for (ids, nodes) |id, *self| self.* = try node(id, .{ .incoming = &.{ 1, 2, 3 }, .learners = &.{4} });
    var cluster = Cluster{ .nodes = nodes };
    defer cluster.deinit();
    try cluster.event(0, .campaign);
    try cluster.pump();
    try cluster.event(0, .{ .configure = .{ .incoming = &.{ 1, 2, 3, 4 }, .outgoing = &.{ 1, 2, 3 } } });
    try cluster.pump();
    const committed = cluster.nodes[0].hard.commit;
    cluster.isolated = &.{ 3, 4 };
    const payload = try t.Buffer.copy(a, "joint source");
    defer payload.release();
    try cluster.event(0, .{ .propose = &.{payload} });
    try cluster.pump();
    try std.testing.expectEqual(committed, cluster.nodes[0].hard.commit);
    cluster.isolated = &.{3};
    try cluster.event(0, .{ .deadline = .{ .now = 20, .entropy = 1 } });
    try cluster.pump();
    try std.testing.expect(cluster.nodes[0].hard.commit > committed);
}

test "raft retransmission accounts only changed suffix and capacity rejection preserves progress" {
    const payload = try t.Buffer.copy(a, "entry");
    defer payload.release();
    const original = [_]t.Entry{.{ .index = 1, .term = 1, .kind = .command, .payload = payload }};
    var bounded = limits;
    bounded.metadata_bytes = 2 * @sizeOf(t.Entry);
    bounded.cached_bytes = payload.bytes().len;
    var self = try core.Core.init(a, 2, .{ .configuration = .{ .incoming = &.{ 1, 2, 3 } }, .hard = .{ .term = 1 }, .entries = &original }, timing, bounded, 2);
    defer self.deinit();
    var repeated = try self.step(.{ .receive = .{ .from = 1, .to = 2, .term = 1, .body = .{ .append = .{ .previous = 0, .previous_term = 0, .commit = 0, .entries = &original } } } });
    repeated.deinit();
    const next = [_]t.Entry{.{ .index = 2, .term = 1, .kind = .command, .payload = payload }};
    try std.testing.expectError(error.CacheExhausted, self.step(.{ .receive = .{ .from = 1, .to = 2, .term = 1, .body = .{ .append = .{ .previous = 1, .previous_term = 1, .commit = 0, .entries = &next } } } }));
    try std.testing.expect(!self.faulted);
    try std.testing.expectEqual(@as(u64, 1), self.log.last());
    var heartbeat = try self.step(.{ .receive = .{ .from = 1, .to = 2, .term = 1, .body = .{ .heartbeat = .{ .commit = 0 } } } });
    heartbeat.deinit();
    const invalid = [_]t.Entry{ next[0], .{ .index = 4, .term = 1, .kind = .command, .payload = payload } };
    try std.testing.expectError(error.InvalidEntry, self.log.planAppend(&invalid, 0));
    try std.testing.expectEqual(@as(u64, 1), self.log.last());
}

test "raft received configuration remains pending through leader replacement and cancellation releases read" {
    const config = t.Configuration{ .incoming = &.{ 1, 2, 3 }, .learners = &.{4} };
    const payload = try @import("../codec.zig").encodeConfiguration(a, config);
    defer payload.release();
    var self = try node(2, .{ .incoming = &.{ 1, 2, 3 } });
    defer self.deinit();
    const entries = [_]t.Entry{.{ .index = 1, .term = 1, .kind = .configuration, .payload = payload }};
    var receive = try self.step(.{ .receive = .{ .from = 1, .to = 2, .term = 1, .body = .{ .append = .{ .previous = 0, .previous_term = 0, .commit = 0, .entries = &entries } } } });
    receive.deinit();
    try std.testing.expectEqual(@as(?u64, 1), self.pending_configuration);
    var campaign = try self.step(.campaign);
    campaign.deinit();
    var preliminary = try self.step(.{ .receive = .{ .from = 3, .to = 2, .term = 2, .body = .{ .pre_vote_reply = .{ .granted = true } } } });
    preliminary.deinit();
    var vote = try self.step(.{ .receive = .{ .from = 3, .to = 2, .term = 2, .body = .{ .vote_reply = .{ .granted = true } } } });
    vote.deinit();
    try std.testing.expectEqual(t.Role.leader, self.role);
    try std.testing.expectError(error.ConfigurationInProgress, self.step(.{ .configure = config }));
    try std.testing.expect(!self.faulted);
    var read = try self.step(.{ .read = 71 });
    read.deinit();
    var cancel = try self.step(.{ .cancel_read = 71 });
    defer cancel.deinit();
    try std.testing.expectEqual(@as(usize, 0), self.reads.items.len);
    try std.testing.expectEqual(@as(usize, 1), cancel.outputs.items.len);
    try std.testing.expectEqual(@as(u64, 71), cancel.outputs.items[0].read_failed);
    const prefix = [_]t.Entry{.{ .index = 1, .term = 3, .kind = .noop, .payload = null }};
    var replace = try self.step(.{ .receive = .{ .from = 1, .to = 2, .term = 3, .body = .{ .append = .{ .previous = 0, .previous_term = 0, .commit = 0, .entries = &prefix } } } });
    replace.deinit();
    try std.testing.expectEqual(@as(?u64, null), self.pending_configuration);
}

test "raft bounded append never commits an unverified follower tail" {
    const entries = [_]t.Entry{
        .{ .index = 1, .term = 1, .kind = .noop, .payload = null },
        .{ .index = 2, .term = 1, .kind = .noop, .payload = null },
        .{ .index = 3, .term = 1, .kind = .noop, .payload = null },
    };
    var self = try core.Core.init(a, 2, .{ .hard = .{ .term = 2, .commit = 1 }, .entries = &entries, .configuration = .{ .incoming = &.{ 1, 2, 3 } }, .applied = 1 }, timing, limits, 3);
    defer self.deinit();
    var turn = try self.step(.{ .receive = .{ .from = 1, .to = 2, .term = 2, .body = .{ .append = .{ .previous = 1, .previous_term = 1, .commit = 3, .entries = entries[1..2] } } } });
    turn.deinit();
    try std.testing.expectEqual(@as(u64, 2), self.hard.commit);
}

test "raft configuration capacity refusal leaves journal live and unchanged" {
    var bounded = limits;
    bounded.message_bytes = 64;
    bounded.peer_inflight_bytes = 64;
    var self = try core.Core.init(a, 1, .{ .configuration = .{ .incoming = &.{ 1, 2, 3 } }, .hard = .{ .term = 1 } }, timing, bounded, 1);
    defer self.deinit();
    self.role = .leader;
    self.leader = 1;
    try std.testing.expectError(error.EntryTooLarge, self.step(.{ .configure = .{ .incoming = &.{ 1, 2, 3 }, .learners = &.{ 4, 5, 6 } } }));
    try std.testing.expect(!self.faulted);
    try std.testing.expectEqual(@as(u64, 0), self.log.last());
    try std.testing.expectEqual(@as(u64, 0), self.persist_sequence);
}

test "raft shutdown consumes late deadline without starting election or persistence" {
    var self = try node(1, .{ .incoming = &.{1} });
    defer self.deinit();
    var stop = try self.step(.shutdown);
    stop.deinit();
    var late = try self.step(.{ .deadline = .{ .now = 1000, .entropy = 1 } });
    defer late.deinit();
    try std.testing.expectEqual(@as(u64, 0), self.persist_sequence);
    try std.testing.expectEqual(t.Role.follower, self.role);
    try std.testing.expectEqual(@as(usize, 0), late.outputs.items.len);
}

test "raft log owns incremental cache bytes through replace eviction fetch and compact" {
    const Log = @import("log.zig").Log;
    var log = Log{ .allocator = a };
    defer log.deinit();
    const payload = try t.Buffer.copy(a, "owned");
    defer payload.release();
    _ = try log.append(&.{ .{ .index = 1, .term = 1, .kind = .command, .payload = payload }, .{ .index = 2, .term = 1, .kind = .configuration, .payload = payload } }, 0);
    try std.testing.expectEqual(2 * payload.bytes().len, log.payloadBytes());
    log.evict(1);
    try std.testing.expectEqual(payload.bytes().len, log.payloadBytes());
    try log.cachePayload(1, payload);
    try std.testing.expectEqual(2 * payload.bytes().len, log.payloadBytes());
    _ = try log.append(&.{.{ .index = 2, .term = 2, .kind = .noop, .payload = null }}, 0);
    try std.testing.expectEqual(@as(?u64, null), log.last_configuration);
    try std.testing.expectEqual(payload.bytes().len, log.payloadBytes());
    try log.compact(.{ .index = 1, .term = 1, .configuration = .{ .incoming = &.{1} }, .manifest = @splat(0) });
    try std.testing.expectEqual(@as(usize, 0), log.payloadBytes());
}

test "raft replication streams fetched entries without promoting into a full log cache" {
    const payload = try t.Buffer.copy(a, "fullcache");
    defer payload.release();
    const original = [_]t.Entry{ .{ .index = 1, .term = 1, .kind = .command, .payload = null }, .{ .index = 2, .term = 1, .kind = .command, .payload = payload } };
    var bounded = limits;
    bounded.cached_bytes = payload.bytes().len;
    var self = try core.Core.init(a, 1, .{ .configuration = .{ .incoming = &.{ 1, 2 } }, .hard = .{ .term = 1, .commit = 2 }, .applied = 2, .entries = &original }, timing, bounded, 1);
    defer self.deinit();
    self.role = .leader;
    self.leader = 1;
    for (self.progress.items) |*p| if (p.id == 2) {
        p.next = 1;
        p.fetch = .{ .id = 7, .first = 1, .last = 1, .peer = 2 };
    };
    var read: ?*t.Buffer = try t.Buffer.copy(a, "fetched");
    defer if (read) |buffer| buffer.release();
    const loaded = [_]t.Entry{.{ .index = 1, .term = 1, .kind = .command, .payload = read.? }};
    const event = core.Event{ .fetched = .{ .id = 7, .entries = &loaded } };
    var completed = try self.step(event);
    defer completed.deinit();
    read.?.release();
    read = null;
    try std.testing.expect(!self.faulted);
    try std.testing.expect((try self.log.at(1)).payload == null);
    try std.testing.expectEqual(payload.bytes().len, self.log.payloadBytes());
    var sent = false;
    for (completed.outputs.items) |output| if (output == .send and output.send.message.body == .append) {
        try std.testing.expectEqualStrings("fetched", output.send.message.body.append.entries[0].payload.?.bytes());
        sent = true;
    };
    try std.testing.expect(sent);
}

test "raft receipt time moves election due without waiting for a timer tick" {
    var follower = try node(2, .{ .incoming = &.{ 1, 2 } });
    defer follower.deinit();
    try follower.setTime(95);
    var receipt = try follower.step(.{ .receive = .{ .from = 1, .to = 2, .term = 1, .body = .{ .heartbeat = .{ .commit = 0, .context = 0 } } } });
    defer receipt.deinit();
    try std.testing.expect(follower.nextDeadline().?.due >= 195);
    try std.testing.expectError(error.ClockWentBackwards, follower.setTime(94));
    var stopped = try follower.step(.shutdown);
    defer stopped.deinit();
    try std.testing.expect(follower.nextDeadline() == null);
}

test "raft delayed duplicate append acknowledgement does not release newer inflight or generate traffic" {
    var cluster = try Cluster.init(&.{ 1, 2, 3 });
    defer cluster.deinit();
    try cluster.event(0, .campaign);
    try cluster.pump();
    const leader = &cluster.nodes[0];
    const old = leader.hard.commit;
    const payload = try t.Buffer.copy(a, "new source awaiting replication");
    defer payload.release();
    try cluster.event(0, .{ .propose = &.{payload} });
    const progress = for (leader.progress.items) |*p| {
        if (p.id == 2) break p;
    } else unreachable;
    const inflight = progress.inflight;
    try std.testing.expect(inflight != 0);
    var duplicate = try leader.step(.{ .receive = .{ .from = 2, .to = 1, .term = leader.hard.term, .body = .{ .append_reply = .{ .index = old } } } });
    defer duplicate.deinit();
    try std.testing.expectEqual(inflight, progress.inflight);
    for (duplicate.outputs.items) |output| try std.testing.expect(output != .send);
    try cluster.pump();
    for (cluster.nodes) |n| try std.testing.expectEqual(old + 1, n.hard.commit);
}

test "raft stable committed entry applies before commit-only watermark completion" {
    var self = try node(7, .{ .incoming = &.{7} });
    defer self.deinit();
    var campaign = try self.step(.campaign);
    defer campaign.deinit();
    const last = self.persist_sequence;
    var applied = false;
    var id: u64 = 1;
    while (id <= last) : (id += 1) {
        var turn = try self.step(.{ .persisted = id });
        defer turn.deinit();
        for (turn.outputs.items) |output| if (output == .apply) {
            try std.testing.expectEqual(@as(u64, 1), output.apply.last);
            applied = true;
        };
    }
    try std.testing.expect(applied);
    try std.testing.expect(self.persist_sequence > self.completed_persistence);
    try std.testing.expectEqual(@as(u64, 1), self.stable);
    try std.testing.expectEqual(@as(u64, 1), self.hard.commit);
}

test "raft keeps offered snapshot cut while newer checkpoint becomes available" {
    const config = t.Configuration{ .incoming = &.{19}, .learners = &.{83} };
    var entries: [4]t.Entry = undefined;
    for (&entries, 5..) |*entry, index| entry.* = .{ .index = index, .term = 1, .kind = .noop, .payload = null };
    var leader = try core.Core.init(a, 19, .{ .persist_sequence = 5, .hard = .{ .term = 1, .commit = 8 }, .entries = &entries, .configuration = config, .applied = 8, .snapshot = .{ .index = 4, .term = 1, .configuration = config, .manifest = @splat(4) } }, timing, limits, 19);
    defer leader.deinit();
    var election = try leader.step(.campaign);
    election.deinit();
    while (leader.completed_persistence < leader.persist_sequence) {
        var saved = try leader.step(.{ .persisted = leader.completed_persistence + 1 });
        saved.deinit();
    }
    for (leader.progress.items) |*p| if (p.id == 83) {
        p.next = 1;
        p.inflight = 0;
    };
    var offered = try leader.step(.{ .receive = .{ .from = 83, .to = 19, .term = leader.hard.term, .body = .{ .heartbeat_reply = 0 } } });
    defer offered.deinit();
    var first = false;
    for (offered.outputs.items) |out| if (out == .send and out.send.message.body == .snapshot) {
        try std.testing.expectEqual(@as(u64, 4), out.send.message.body.snapshot.index);
        first = true;
    };
    try std.testing.expect(first);
    var checkpoint = try leader.step(.{ .checkpoint = .{ .index = 8, .term = 1, .configuration = config, .manifest = @splat(8) } });
    checkpoint.deinit();
    while (leader.completed_persistence < leader.persist_sequence) {
        var saved = try leader.step(.{ .persisted = leader.completed_persistence + 1 });
        saved.deinit();
    }
    try std.testing.expectEqual(@as(u64, 8), leader.available_snapshot.?.index);
    var hb_tick = try leader.step(.{ .deadline = .{ .now = timing.heartbeat, .entropy = 1 } });
    hb_tick.deinit();
    var repeated = try leader.step(.{ .receive = .{ .from = 83, .to = 19, .term = leader.hard.term, .body = .{ .heartbeat_reply = 0 } } });
    defer repeated.deinit();
    var fixed = false;
    for (repeated.outputs.items) |out| if (out == .send and out.send.message.body == .snapshot) {
        try std.testing.expectEqual(@as(u64, 4), out.send.message.body.snapshot.index);
        fixed = true;
    };
    try std.testing.expect(fixed);
    var acknowledged = try leader.step(.{ .receive = .{ .from = 83, .to = 19, .term = leader.hard.term, .body = .{ .append_reply = .{ .index = 4 } } } });
    defer acknowledged.deinit();
    var latest = false;
    for (acknowledged.outputs.items) |out| if (out == .send and out.send.message.body == .snapshot) {
        try std.testing.expectEqual(@as(u64, 8), out.send.message.body.snapshot.index);
        latest = true;
    };
    try std.testing.expect(latest);
}

test "sole voter commits propose in a single persistence batch" {
    var self = try node(7, .{ .incoming = &.{7} });
    defer self.deinit();
    var election = try self.step(.campaign);
    defer election.deinit();
    while (self.completed_persistence < self.persist_sequence) {
        var done = try self.step(.{ .persisted = self.completed_persistence + 1 });
        done.deinit();
    }
    var noop_applied = try self.step(.{ .applied = 1 });
    defer noop_applied.deinit();
    const before = self.persist_sequence;
    const payload = try t.Buffer.copy(a, "payload-1");
    defer payload.release();
    var proposed = try self.step(.{ .propose = &.{payload} });
    defer proposed.deinit();
    // Single persistence batch advances hard.commit atomically with the log entry.
    try std.testing.expectEqual(before + 1, self.persist_sequence);
    try std.testing.expectEqual(@as(u64, 2), self.hard.commit);
    var persisted = try self.step(.{ .persisted = self.persist_sequence });
    defer persisted.deinit();
    try std.testing.expectEqual(before + 1, self.persist_sequence);
    var saw_apply = false;
    for (persisted.outputs.items) |out| if (out == .apply and out.apply.first <= 2 and out.apply.last >= 2) {
        saw_apply = true;
    };
    try std.testing.expect(saw_apply);
}

test "first checkpoint in-flight waits cleanly for persistence before sending snapshot" {
    var cluster = try Cluster.init(&.{ 1, 2, 3 });
    defer cluster.deinit();
    try cluster.event(0, .campaign);
    try cluster.pump();
    const payload = try t.Buffer.copy(a, "v1");
    defer payload.release();
    try cluster.event(0, .{ .propose = &.{payload} });
    try cluster.pump();

    const leader = &cluster.nodes[0];
    try std.testing.expectEqual(@as(?t.Snapshot, null), leader.available_snapshot);

    // Step first checkpoint WITHOUT completing `.persisted` yet.
    const snap = t.Snapshot{
        .index = leader.applied,
        .term = leader.log.term(leader.applied).?,
        .configuration = leader.configuration,
        .manifest = @splat(7),
    };
    var cp_turn = try leader.step(.{ .checkpoint = snap });
    defer cp_turn.deinit();
    try std.testing.expectEqual(@as(?t.Snapshot, null), leader.available_snapshot);

    // Simulate a lagging follower triggering `sendAppend` while first checkpoint is still in flight.
    for (leader.progress.items) |*p| if (p.id == 3) {
        p.matched = 0;
        p.next = 1;
        p.inflight = 0;
    };
    var wait_turn = try leader.step(.{ .receive = .{ .from = 3, .to = 1, .term = leader.hard.term, .body = .{ .heartbeat_reply = 0 } } });
    defer wait_turn.deinit();
    try std.testing.expect(!leader.faulted);
    for (wait_turn.outputs.items) |out| {
        try std.testing.expect(!(out == .send and out.send.message.body == .snapshot));
    }

    // Once checkpoint persistence finishes, leader makes snapshot available and sends it immediately.
    var persisted = try leader.step(.{ .persisted = leader.persist_sequence });
    defer persisted.deinit();
    try std.testing.expect(leader.available_snapshot != null);
    var sent_snap = false;
    for (persisted.outputs.items) |out| {
        if (out == .send and out.send.message.to == 3 and out.send.message.body == .snapshot) {
            try std.testing.expectEqual(snap.index, out.send.message.body.snapshot.index);
            sent_snap = true;
        }
    }
    try std.testing.expect(sent_snap);
}

test "compacted follower fast-forwards leader probing behind base_index without livelock" {
    var cluster = try Cluster.init(&.{ 1, 2, 3 });
    defer cluster.deinit();
    try cluster.event(0, .campaign);
    try cluster.pump();
    for (0..4) |_| {
        const p = try t.Buffer.copy(a, "entry");
        defer p.release();
        try cluster.event(0, .{ .propose = &.{p} });
        try cluster.pump();
    }

    // Follower 2 compacts its log while leader 1 still has base_index = 0.
    const f2 = &cluster.nodes[1];
    try cluster.event(1, .{ .checkpoint = .{
        .index = f2.applied,
        .term = f2.log.term(f2.applied).?,
        .configuration = f2.configuration,
        .manifest = @splat(3),
    } });
    try cluster.pump();
    try std.testing.expect(f2.log.base_index >= 4);
    try std.testing.expectEqual(@as(u64, 0), cluster.nodes[0].log.base_index);

    // Simulate leader 1 resetting progress for follower 2 (e.g. fresh leader election / heartbeat_reply).
    for (cluster.nodes[0].progress.items) |*p| if (p.id == 2) {
        p.matched = 0;
        p.next = 1;
        p.inflight = 0;
    };

    const next_p = try t.Buffer.copy(a, "after-compact");
    defer next_p.release();
    try cluster.event(0, .{ .propose = &.{next_p} });
    try cluster.pump();

    // Follower 2 must converge cleanly without getting stuck rejecting prev=0 forever.
    try std.testing.expectEqual(cluster.nodes[0].log.last(), f2.log.last());
    try std.testing.expectEqual(cluster.nodes[0].hard.commit, f2.hard.commit);
}

test "delayed snapshot matching existing log entry advances commit without wiping acknowledged suffix" {
    var cluster = try Cluster.init(&.{ 1, 2, 3 });
    defer cluster.deinit();
    try cluster.event(0, .campaign);
    try cluster.pump();
    for (0..4) |_| {
        const p = try t.Buffer.copy(a, "v");
        defer p.release();
        try cluster.event(0, .{ .propose = &.{p} });
        try cluster.pump();
    }

    // Follower 3 receives entries through index 5, with commit held at 3 for this scenario.
    const f3 = &cluster.nodes[2];
    const last_before = f3.log.last();
    try std.testing.expect(last_before >= 5);
    f3.hard.commit = 3;
    f3.applied = 3;
    f3.applying = 3;

    // A delayed snapshot for index 4 (matching f3's term at 4, > f3.hard.commit=3, < f3.last=5) arrives.
    const snap = t.Snapshot{
        .index = 4,
        .term = f3.log.term(4).?,
        .configuration = f3.configuration,
        .manifest = @splat(5),
    };
    var turn = try f3.step(.{ .receive = .{ .from = 1, .to = 3, .term = f3.hard.term, .body = .{ .snapshot = snap } } });
    defer turn.deinit();

    // Must advance hard.commit to 4 WITHOUT wiping entry 5 or installing a destructive snapshot!
    try std.testing.expectEqual(@as(u64, 4), f3.hard.commit);
    try std.testing.expectEqual(last_before, f3.log.last());
    try std.testing.expectEqual(@as(?t.Snapshot, null), f3.pending_snapshot);
    var replied = false;
    for (turn.outputs.items) |out| {
        if (out == .send and out.send.message.body == .append_reply) {
            try std.testing.expect(!out.send.message.body.append_reply.reject);
            try std.testing.expectEqual(@as(u64, 4), out.send.message.body.append_reply.index);
            replied = true;
        }
    }
    try std.testing.expect(replied);
}

test "ZS-365 acceptSnapshot defers WAL persist and append_reply until snapshot_applied" {
    var cluster = try Cluster.init(&.{ 1, 2, 3 });
    defer cluster.deinit();
    try cluster.event(0, .campaign);
    try cluster.pump();

    const f3 = &cluster.nodes[2];
    const snap = t.Snapshot{
        .index = 10,
        .term = f3.hard.term,
        .configuration = f3.configuration,
        .manifest = @splat(7),
    };
    const commit_before = f3.hard.commit;
    const last_before = f3.log.last();

    // 1. Receiving snapshot MUST emit `.install` ONLY — zero WAL snapshot persist, zero `append_reply`,
    //    and zero premature `hard.commit` / `log.restore`!
    var turn = try f3.step(.{ .receive = .{ .from = 1, .to = 3, .term = f3.hard.term, .body = .{ .snapshot = snap } } });
    defer turn.deinit();
    var saw_install = false;
    for (turn.outputs.items) |out| {
        if (out == .install) saw_install = true;
        try std.testing.expect(out != .persist or out.persist.snapshot == null);
        try std.testing.expect(out != .send or out.send.message.body != .append_reply);
    }
    try std.testing.expect(saw_install);
    try std.testing.expectEqual(commit_before, f3.hard.commit);
    try std.testing.expectEqual(last_before, f3.log.last());
    try std.testing.expect(f3.pending_snapshot != null);

    // 2. While `pending_snapshot != null`, concurrent `.append` and `.heartbeat` MUST NOT
    //    mutate `log` or `hard.commit` or emit `append_reply` (prevents wiping acknowledged entries
    //    and bricking with `hard.commit > log.last()` when `.snapshot_applied` runs).
    {
        const p_concurrent = try t.Buffer.copy(std.testing.allocator, "concurrent");
        defer p_concurrent.release();
        const ents = [_]t.Entry{.{ .index = last_before + 1, .term = f3.hard.term, .kind = .command, .payload = p_concurrent }};
        var app_turn = try f3.step(.{ .receive = .{
            .from = 1,
            .to = 3,
            .term = f3.hard.term,
            .body = .{ .append = .{
                .previous = last_before,
                .previous_term = f3.log.term(last_before).?,
                .commit = last_before + 1,
                .entries = &ents,
            } },
        } });
        defer app_turn.deinit();
        for (app_turn.outputs.items) |out| {
            try std.testing.expect(out != .send or out.send.message.body != .append_reply);
        }
        try std.testing.expectEqual(commit_before, f3.hard.commit);
        try std.testing.expectEqual(last_before, f3.log.last());

        var hb_turn = try f3.step(.{ .receive = .{
            .from = 1,
            .to = 3,
            .term = f3.hard.term,
            .body = .{ .heartbeat = .{ .commit = 12, .context = 99 } },
        } });
        defer hb_turn.deinit();
        try std.testing.expectEqual(commit_before, f3.hard.commit);
    }

    // 3. Retrying the same snapshot (e.g. after transient PULL failure) re-emits `.install`.
    var retry_turn = try f3.step(.{ .receive = .{ .from = 1, .to = 3, .term = f3.hard.term, .body = .{ .snapshot = snap } } });
    defer retry_turn.deinit();
    var saw_retry_install = false;
    for (retry_turn.outputs.items) |out| {
        if (out == .install) saw_retry_install = true;
    }
    try std.testing.expect(saw_retry_install);

    // 4. Only `.snapshot_applied` restores log, persists snapshot + `truncate_from = snap.index + 1`
    //    to WAL (wiping any stale conflicting suffix), and emits `append_reply` held on persist!
    var done_turn = try f3.step(.{ .snapshot_applied = snap.index });
    defer done_turn.deinit();
    var persist_id: ?u64 = null;
    var persist_trunc: ?u64 = null;
    var reply_after: ?u64 = null;
    for (done_turn.outputs.items) |out| {
        if (out == .persist and out.persist.snapshot != null) {
            persist_id = out.persist.id;
            persist_trunc = out.persist.truncate_from;
        }
        if (out == .send and out.send.message.body == .append_reply) {
            try std.testing.expectEqual(snap.index, out.send.message.body.append_reply.index);
            reply_after = out.send.after;
        }
    }
    try std.testing.expect(persist_id != null);
    try std.testing.expectEqual(snap.index + 1, persist_trunc.?);
    try std.testing.expectEqual(persist_id.?, reply_after.?);
    try std.testing.expectEqual(snap.index, f3.hard.commit);
    try std.testing.expectEqual(snap.index, f3.applied);
    try std.testing.expectEqual(@as(?t.Snapshot, null), f3.pending_snapshot);

    // 5. A `.heartbeat` arriving right after `.snapshot_applied` (before `.persisted`, when
    //    `stable < hard.commit`) MUST NOT regress `hard.commit` below `snap.index`!
    try std.testing.expect(f3.stable < f3.hard.commit);
    var post_hb = try f3.step(.{ .receive = .{
        .from = 1,
        .to = 3,
        .term = f3.hard.term,
        .body = .{ .heartbeat = .{ .commit = snap.index + 5, .context = 100 } },
    } });
    defer post_hb.deinit();
    try std.testing.expectEqual(snap.index, f3.hard.commit);

    // 6. `.snapshot_aborted` clears a failed pending install so normal `.append` resumes.
    const snap2 = t.Snapshot{
        .index = 20,
        .term = f3.hard.term,
        .configuration = f3.configuration,
        .manifest = @splat(8),
    };
    var t2 = try f3.step(.{ .receive = .{ .from = 1, .to = 3, .term = f3.hard.term, .body = .{ .snapshot = snap2 } } });
    defer t2.deinit();
    try std.testing.expect(f3.pending_snapshot != null);
    var ab_turn = try f3.step(.{ .snapshot_aborted = snap2.index });
    defer ab_turn.deinit();
    try std.testing.expectEqual(@as(?t.Snapshot, null), f3.pending_snapshot);
}

test "ZS-366 heartbeat_reply does not rewind fresh leader next into snapshot storm and accepts 2-voter replaced leader" {
    // 1. Freshly elected leader with `base_index = 10` and `matched == 0` for peer 2:
    //    `heartbeat_reply` MUST NOT rewind `p.next` to `1` or emit a snapshot storm, and
    //    immediate commit/read heartbeats MUST NOT duplicate an in-flight append.
    {
        const cfg = t.Configuration{ .incoming = &.{ 1, 2, 3 } };
        var entries: [3]t.Entry = undefined;
        for (&entries, 11..) |*e, idx| e.* = .{ .index = idx, .term = 1, .kind = .noop, .payload = null };
        var leader = try core.Core.init(a, 1, .{
            .persist_sequence = 5,
            .hard = .{ .term = 1, .commit = 13 },
            .entries = &entries,
            .configuration = cfg,
            .applied = 13,
            .snapshot = .{ .index = 10, .term = 1, .configuration = cfg, .manifest = @splat(10) },
        }, timing, limits, 11);
        defer leader.deinit();

        var c1 = try leader.step(.campaign);
        c1.deinit();
        var v2 = try leader.step(.{ .receive = .{ .from = 2, .to = 1, .term = leader.hard.term + 1, .body = .{ .pre_vote_reply = .{ .granted = true } } } });
        v2.deinit();
        var vr2 = try leader.step(.{ .receive = .{ .from = 2, .to = 1, .term = leader.hard.term, .body = .{ .vote_reply = .{ .granted = true } } } });
        vr2.deinit();
        try std.testing.expectEqual(t.Role.leader, leader.role);
        // `becomeLeader` reset `election_due` and cleared stale snapshots.
        try std.testing.expect(leader.election_due >= timing.election_min);

        const p2 = leader.progressFor(2).?;
        const next_before = p2.next;
        try std.testing.expect(next_before > leader.log.base_index);
        try std.testing.expect(p2.inflight != 0);

        // Immediate commit/read `heartbeat_reply` before periodic heartbeat tick MUST NOT
        // rewind `p.next` to `1` (`<= base_index`) or re-send `append`/`snapshot`!
        var hb0 = try leader.step(.{ .receive = .{ .from = 2, .to = 1, .term = leader.hard.term, .body = .{ .heartbeat_reply = 0 } } });
        defer hb0.deinit();
        try std.testing.expectEqual(next_before, leader.progressFor(2).?.next);
        for (hb0.outputs.items) |out| {
            try std.testing.expect(out != .send);
        }
        var hb_read = try leader.step(.{ .receive = .{ .from = 2, .to = 1, .term = leader.hard.term, .body = .{ .heartbeat_reply = 42 } } });
        defer hb_read.deinit();
        try std.testing.expectEqual(next_before, leader.progressFor(2).?.next);
        for (hb_read.outputs.items) |out| {
            try std.testing.expect(out != .send);
        }
    }

    // 2. Partitioned follower with stale config `{1, 2, 3}` replaced twice to `{4, 5, 3}`
    //    MUST accept `.append`/`.heartbeat`/`.snapshot` from new leader `4` (no `UnauthorizedPeer`),
    //    while still rejecting unauthorized `.vote` requests from non-members.
    {
        var f3 = try node(3, .{ .incoming = &.{ 1, 2, 3 } });
        defer f3.deinit();
        try std.testing.expectError(error.UnauthorizedPeer, f3.step(.{ .receive = .{
            .from = 4,
            .to = 3,
            .term = 2,
            .body = .{ .vote = .{ .last_index = 1, .last_term = 1 } },
        } }));
        const new_cfg = t.Configuration{ .incoming = &.{ 3, 4, 5 } };
        const snap = t.Snapshot{ .index = 5, .term = 2, .configuration = new_cfg, .manifest = @splat(5) };
        var st = try f3.step(.{ .receive = .{
            .from = 4,
            .to = 3,
            .term = 2,
            .body = .{ .snapshot = snap },
        } });
        defer st.deinit();
        try std.testing.expectEqual(@as(u64, 4), f3.leader);
        try std.testing.expect(f3.pending_snapshot != null);

        // Sentinel `from == 0` MUST still be rejected with `UnauthorizedPeer` across all message kinds.
        try std.testing.expectError(error.UnauthorizedPeer, f3.step(.{ .receive = .{
            .from = 0,
            .to = 3,
            .term = 3,
            .body = .{ .heartbeat = .{ .commit = 0, .context = 0 } },
        } }));
        try std.testing.expectError(error.UnauthorizedPeer, f3.step(.{ .receive = .{
            .from = 0,
            .to = 3,
            .term = 3,
            .body = .{ .append = .{ .previous = 0, .previous_term = 0, .commit = 0, .entries = &.{} } },
        } }));
        try std.testing.expectError(error.UnauthorizedPeer, f3.step(.{ .receive = .{
            .from = 0,
            .to = 3,
            .term = 3,
            .body = .{ .snapshot = snap },
        } }));
    }

    // 3. Learner added via `.configure` on an IDLE leader (zero subsequent proposals)
    //    MUST catch up to `log.last()` cleanly on both uncompacted and compacted (`base_index > 0`) logs!
    {
        var cluster = try Cluster.init(&.{ 1, 2 });
        defer cluster.deinit();
        // Start with sole voter 1 so node 2 joins as an idle learner.
        cluster.nodes[0].deinit();
        cluster.nodes[0] = try node(1, .{ .incoming = &.{1} });
        cluster.nodes[1].deinit();
        cluster.nodes[1] = try node(2, .{ .incoming = &.{1} });
        try cluster.event(0, .campaign);
        try cluster.pump();
        const p = try t.Buffer.copy(a, "seed");
        defer p.release();
        try cluster.event(0, .{ .propose = &.{p} });
        try cluster.pump();

        // Add learner 2 while group is completely idle (no further proposals after configure).
        try cluster.event(0, .{ .configure = .{ .incoming = &.{1}, .learners = &.{2} } });
        try cluster.pump();
        const tip = cluster.nodes[0].log.last();
        try std.testing.expectEqual(tip, cluster.nodes[0].progressFor(2).?.matched);
        try std.testing.expectEqual(tip, cluster.nodes[1].hard.commit);

        // Compact leader completely (`base_index == log.last()`) and verify an idle learner
        // whose `p.next == log.last() + 1, p.matched == 0` immediately triggers snapshot transfer.
        const leader = &cluster.nodes[0];
        try cluster.event(0, .{ .checkpoint = .{
            .index = leader.applied,
            .term = leader.log.term(leader.applied).?,
            .configuration = leader.configuration,
            .manifest = @splat(0x55),
        } });
        try cluster.pump();
        try std.testing.expectEqual(leader.log.last(), leader.log.base_index);
        for (leader.progress.items) |*pr| if (pr.id == 2) {
            pr.matched = 0;
            pr.next = leader.log.last() + 1;
            pr.inflight = 0;
        };
        var probe = try leader.step(.{ .receive = .{
            .from = 2,
            .to = 1,
            .term = leader.hard.term,
            .body = .{ .heartbeat_reply = 0 },
        } });
        defer probe.deinit();
        var sent_snap = false;
        for (probe.outputs.items) |out| {
            if (out == .send and out.send.message.to == 2 and out.send.message.body == .snapshot) sent_snap = true;
        }
        try std.testing.expect(sent_snap);
    }
}

test "ZS-383 Core.sendAppend gates AppendEntries after persist_sequence until (term, vote) is durable" {
    var c = try node(1, .{ .incoming = &.{1}, .learners = &.{2} });
    defer c.deinit();

    // Mark learner 2 online so election immediately emits AppendEntries to peer 2.
    {
        var t_ready = try c.step(.{ .peer_ready = 2 });
        t_ready.deinit();
    }

    // Sole voter campaigns -> wins immediately in a brand-new term before WAL fsync finishes.
    var t_camp = try c.step(.campaign);
    defer t_camp.deinit();
    try std.testing.expectEqual(t.Role.leader, c.role);
    var saw_gated_append = false;
    var last_persist_id: u64 = 0;
    for (t_camp.outputs.items) |out| {
        switch (out) {
            .persist => |p| last_persist_id = p.id,
            .send => |s| if (s.message.to == 2 and s.message.body == .append) {
                try std.testing.expect(s.after != 0);
                try std.testing.expectEqual(c.persist_sequence, s.after);
                saw_gated_append = true;
            },
            else => {},
        }
    }
    try std.testing.expect(saw_gated_append);

    // Once persistence finishes, durable (term, vote) matches hard -> steady-state pipelined
    // leader AppendEntries uses `after == 0` when hard.commit <= stable.
    for (1..last_persist_id + 1) |pid| {
        var tp = try c.step(.{ .persisted = pid });
        tp.deinit();
    }
    // Ack learner 2 so inflight resets to 0.
    {
        var tack = try c.step(.{ .receive = .{
            .from = 2,
            .to = 1,
            .term = c.hard.term,
            .body = .{ .append_reply = .{ .index = c.log.last() } },
        } });
        tack.deinit();
    }
    // Sole-voter propose advances `hard.commit > stable` before WAL fsync -> MUST STILL
    // gate `AppendEntries` on `persist_sequence` so learner 2 never learns uncommitted `commit`!
    const payload = try t.Buffer.copy(a, "sole-voter-entry");
    defer payload.release();
    var t_prop = try c.step(.{ .propose = &.{payload} });
    defer t_prop.deinit();
    var saw_sole_gated = false;
    for (t_prop.outputs.items) |out| {
        if (out == .send and out.send.message.to == 2 and out.send.message.body == .append) {
            try std.testing.expectEqual(c.persist_sequence, out.send.after);
            saw_sole_gated = true;
        }
    }
    try std.testing.expect(saw_sole_gated);

    // On a 3-voter cluster with durable `(term, vote)` and `hard.commit <= stable`,
    // steady-state pipelined `AppendEntries` keeps `after == 0` (zero extra fsync latency).
    var c3 = try node(1, .{ .incoming = &.{ 1, 2, 3 } });
    defer c3.deinit();
    {
        var r2 = try c3.step(.{ .peer_ready = 2 });
        r2.deinit();
        var r3 = try c3.step(.{ .peer_ready = 3 });
        r3.deinit();
    }
    {
        var camp = try c3.step(.campaign);
        camp.deinit();
        var pv = try c3.step(.{ .receive = .{ .from = 2, .to = 1, .term = 1, .body = .{ .pre_vote_reply = .{ .granted = true } } } });
        pv.deinit();
        var v = try c3.step(.{ .receive = .{ .from = 2, .to = 1, .term = 1, .body = .{ .vote_reply = .{ .granted = true } } } });
        v.deinit();
        try std.testing.expectEqual(t.Role.leader, c3.role);
        for (1..c3.persist_sequence + 1) |pid| {
            var tp = try c3.step(.{ .persisted = pid });
            tp.deinit();
        }
        var ack2 = try c3.step(.{ .receive = .{ .from = 2, .to = 1, .term = 1, .body = .{ .append_reply = .{ .index = c3.log.last() } } } });
        ack2.deinit();
        for (1..c3.persist_sequence + 1) |pid| {
            var tp = try c3.step(.{ .persisted = pid });
            tp.deinit();
        }
    }
    var t_pipe = try c3.step(.{ .propose = &.{payload} });
    defer t_pipe.deinit();
    var saw_pipelined = false;
    for (t_pipe.outputs.items) |out| {
        if (out == .send and out.send.message.to == 2 and out.send.message.body == .append) {
            try std.testing.expectEqual(@as(u64, 0), out.send.after);
            saw_pipelined = true;
        }
    }
    try std.testing.expect(saw_pipelined);
}
