//! Cluster-Consistent Online Restore Coordinator & Bounded-RAM `StreamingPartScanner` (`ZS-320`).
const std = @import("std");
const A = std.mem.Allocator;
const t = @import("../consensus/types.zig");
const hlc = @import("../journal/hlc.zig");
const codec = @import("../codec.zig");
const raft_host = @import("../host/raft_host.zig");
const meta_state = @import("meta_state.zig");
const shard_state = @import("../shard/shard_state.zig");
const shard_codec = @import("shard_codec.zig");
const body_store_mod = @import("../shard/body_store.zig");
const BodyStore = body_store_mod.BodyStore;
const IncomingReverseEdge = @import("../shard/shard_indexer.zig").IncomingReverseEdge;
const schema_def = @import("schema_def.zig");
const ids = @import("../source/identity.zig");
const backup_repo = @import("../backup/backup_repo.zig");
const BackupRepo = backup_repo.BackupRepo;
const wire = @import("../../protocol/client/root.zig");
const cluster_control = @import("cluster_control.zig");
const cluster_rebalance = @import("cluster_rebalance.zig");
const cluster_node = @import("cluster_node.zig");
const ClusterNode = cluster_node.ClusterNode;
const cluster_backup = @import("cluster_backup.zig");

const rev_stream_batch_edges: usize = 8192;
const max_backup_parallel_workers = cluster_backup.max_backup_parallel_workers;
const runBoundedParallel = cluster_backup.runBoundedParallel;
const nextMetaCompletionIndex = cluster_backup.nextMetaCompletionIndex;
const commitRestoreTask = cluster_backup.commitRestoreTask;
const callShardLeaderOrVoter = cluster_backup.callShardLeaderOrVoter;
const callSpecificNodeBackupRpc = cluster_backup.callSpecificNodeBackupRpc;

const PartEntityRef = struct {
    key: []const u8,
    incarnation: [16]u8,
    revision: [32]u8,
    body_ref: @import("../read/entities.zig").BodyRef,

    fn less(_: void, x: PartEntityRef, y: PartEntityRef) bool {
        if (x.body_ref.block_offset != y.body_ref.block_offset) {
            return x.body_ref.block_offset < y.body_ref.block_offset;
        }
        return x.body_ref.in_block_offset < y.body_ref.in_block_offset;
    }
};

/// Bounded-RAM streaming `.brb` block scanner for restore outgoing-relation extraction (`ZS-316`).
/// Feeds 4 MiB backup chunks one at a time, scans all complete blocks in-place with an O(1) read
/// cursor (zero per-block `memmove`), retains ONLY the trailing incomplete block in `carry` across
/// chunk boundaries, decompresses each `BRBODY02` block ONCE per `block_offset`, and wipes all
/// transient plaintext buffers on compaction and exit.
const StreamingPartScanner = struct {
    allocator: A,
    refs: []const PartEntityRef,
    next_idx: usize = 0,
    carry: std.ArrayList(u8) = .empty,
    carry_base: u64 = 0,
    blocks_decoded: usize = 0,

    fn init(a: A, sorted_refs: []const PartEntityRef) StreamingPartScanner {
        return .{ .allocator = a, .refs = sorted_refs };
    }

    fn deinit(self: *StreamingPartScanner) void {
        if (self.carry.items.len != 0) std.crypto.secureZero(u8, self.carry.items);
        self.carry.deinit(self.allocator);
        self.* = undefined;
    }

    fn feedChunk(
        self: *StreamingPartScanner,
        chunk_offset: u64,
        chunk_plain: []const u8,
        cb_ctx: anytype,
        comptime on_entity: fn (@TypeOf(cb_ctx), PartEntityRef, []const u8) anyerror!void,
    ) !void {
        if (self.next_idx >= self.refs.len) return;
        const chunk_end = try std.math.add(u64, chunk_offset, chunk_plain.len);
        if (self.carry.items.len == 0) {
            const want_off: u64 = self.refs[self.next_idx].body_ref.block_offset;
            if (want_off < chunk_offset) return error.CorruptBodyBlock;
            if (want_off >= chunk_end) return;
            const skip: usize = @intCast(want_off - chunk_offset);
            try self.carry.appendSlice(self.allocator, chunk_plain[skip..]);
            self.carry_base = want_off;
        } else {
            const expected_off = try std.math.add(u64, self.carry_base, self.carry.items.len);
            if (expected_off != chunk_offset) return error.CorruptBodyBlock;
            try self.carry.appendSlice(self.allocator, chunk_plain);
        }

        const buf = self.carry.items;
        var pos: usize = 0;
        var base: u64 = self.carry_base;

        while (self.next_idx < self.refs.len) {
            const blk_off: u64 = self.refs[self.next_idx].body_ref.block_offset;
            if (blk_off < base) return error.CorruptBodyBlock;
            const rel_off = blk_off - base;
            const avail = buf.len - pos;
            if (rel_off >= avail) {
                pos = buf.len;
                base = try std.math.add(u64, base, avail);
                break;
            }
            const shift: usize = @intCast(rel_off);
            pos += shift;
            base = blk_off;

            if (buf.len - pos < body_store_mod.block_header_bytes) break;
            const hdr = try BodyStore.parseCanonicalBlockHeader(buf[pos..][0..body_store_mod.block_header_bytes]);
            const total_blk_len = try std.math.add(usize, body_store_mod.block_header_bytes, hdr.payload_len);
            if (buf.len - pos < total_blk_len) break;

            const raw_block = try BodyStore.decodeCanonicalBlock(
                self.allocator,
                hdr,
                buf[pos + body_store_mod.block_header_bytes .. pos + total_blk_len],
            );
            defer {
                std.crypto.secureZero(u8, raw_block);
                self.allocator.free(raw_block);
            }
            self.blocks_decoded += 1;

            while (self.next_idx < self.refs.len and self.refs[self.next_idx].body_ref.block_offset == blk_off) {
                const ref = self.refs[self.next_idx];
                const start: usize = ref.body_ref.in_block_offset;
                const end = try std.math.add(usize, start, ref.body_ref.raw_len);
                if (end > raw_block.len) return error.CorruptBodyRef;
                try on_entity(cb_ctx, ref, raw_block[start..end]);
                self.next_idx += 1;
            }

            pos += total_blk_len;
            base = try std.math.add(u64, base, total_blk_len);
        }

        // Compact & zero consumed bytes ONCE per chunk (leaving at most one incomplete trailing block).
        const rem = buf.len - pos;
        if (rem == 0 or self.next_idx >= self.refs.len) {
            std.crypto.secureZero(u8, self.carry.items);
            self.carry.clearRetainingCapacity();
            self.carry_base = 0;
        } else if (pos > 0) {
            std.mem.copyForwards(u8, self.carry.items[0..rem], self.carry.items[pos..]);
            std.crypto.secureZero(u8, self.carry.items[rem..]);
            self.carry.items.len = rem;
            self.carry_base = base;
        }
    }

    fn finish(self: *const StreamingPartScanner) !void {
        if (self.next_idx != self.refs.len) return error.CorruptBodyBlock;
    }
};

pub fn cleanupRestoreStagingAcrossNodes(self: *ClusterNode, restore_id: [16]u8, live_nodes: []const t.NodeId) void {
    var cw = codec.Writer{ .allocator = self.allocator };
    defer cw.deinit();
    cw.bytes.appendSlice(self.allocator, "BKCN") catch return;
    cw.bytes.appendSlice(self.allocator, &restore_id) catch return;
    for (live_nodes) |nid| {
        if (callSpecificNodeBackupRpc(self, self.allocator, nid, cw.bytes.items, 3 * std.time.ns_per_s)) |rep| {
            self.allocator.free(rep);
        } else |_| {}
    }
}

pub fn finishRestoreExecution(
    self: *ClusterNode,
    a: A,
    repo: *const BackupRepo,
    manifest: *const backup_repo.Manifest,
    restore_id: [16]u8,
    kinds: []const []const u8,
    rec: *meta_state.RestoreTaskRecord,
    msg_buf: *[128]u8,
) !void {
    var cutover_started = false;
    if (executeOnlineRestore(self, a, repo, manifest, restore_id, kinds, rec, &cutover_started)) |_| {
        self.obs.recordLifecycle(.{
            .level = .info,
            .event = .restore_completed,
            .items = rec.restored_entities,
            .outcome = "ok",
        });
    } else |err| {
        cluster_control.syncMetaFromLeader(self);
        const CommittedState = struct { cutover_committed: bool, terminal: bool };
        const committed_state: CommittedState = blk_st: {
            self.raft_lock.lockUncancelable(self.io);
            defer self.raft_lock.unlock(self.io);
            if (self.meta.restore_tasks.get(restore_id)) |cur| {
                break :blk_st .{
                    .cutover_committed = cur.cutover_committed,
                    .terminal = (cur.decision != 0 or
                        cur.phase == @intFromEnum(wire.backup.RestorePhase.completed) or
                        cur.phase == @intFromEnum(wire.backup.RestorePhase.failed)),
                };
            }
            break :blk_st .{ .cutover_committed = false, .terminal = false };
        };

        var terminal_commit_err: ?anyerror = null;
        if (rec.cutover_committed or committed_state.cutover_committed) {
            // Topology cutover already committed to MetaState: NEVER downgrade to `.failed`.
            // Roll forward so all live placements unpause/unfreeze and callers observe `.completed`.
            rec.cutover_committed = true;
            unpauseAllLivePlacementsBestEffort(self);
            if (!committed_state.terminal) {
                rec.phase = @intFromEnum(wire.backup.RestorePhase.completed);
                rec.completed = nextMetaCompletionIndex(self, rec.started);
                rec.message = "ok";
                cluster_backup.commitTerminalRestoreTask(self, rec.*) catch |cerr| {
                    std.log.warn("ClusterNode restore roll-forward completed commit failed: {s}", .{@errorName(cerr)});
                    self.install.meta_reconcile_needed.store(true, .release);
                    terminal_commit_err = cerr;
                };
            }
            cluster_control.unfreezeAllLiveShardsIfIdle(self);
            cluster_rebalance.broadcastMetaSync(self);
            cluster_rebalance.reconcileLocalShardsFromMeta(self, true);
        } else {
            const msg: []const u8 = if (cutover_started)
                std.fmt.bufPrint(msg_buf, "cutover_fenced:{s}", .{@errorName(err)}) catch "cutover_fenced"
            else
                @errorName(err);
            rec.phase = @intFromEnum(wire.backup.RestorePhase.failed);
            rec.completed = nextMetaCompletionIndex(self, rec.started);
            rec.message = msg;
            cluster_backup.commitTerminalRestoreTask(self, rec.*) catch |cerr| {
                std.log.warn("ClusterNode restore terminal failed commit failed: {s}", .{@errorName(cerr)});
                self.install.meta_reconcile_needed.store(true, .release);
                terminal_commit_err = cerr;
            };
        }

        // Align `rec.*` with authoritative terminal `MetaState` so synchronous
        // `begin_restore(wait_terminal=true)` never contradicts committed `MetaState`.
        cluster_control.syncMetaFromLeader(self);
        {
            self.raft_lock.lockUncancelable(self.io);
            defer self.raft_lock.unlock(self.io);
            if (self.meta.restore_tasks.get(restore_id)) |cur| {
                const cur_terminal = (cur.decision != 0 or
                    cur.phase == @intFromEnum(wire.backup.RestorePhase.completed) or
                    cur.phase == @intFromEnum(wire.backup.RestorePhase.failed));
                if (cur_terminal) {
                    const n = @min(cur.message.len, msg_buf.len);
                    @memcpy(msg_buf[0..n], cur.message[0..n]);
                    rec.* = cur;
                    rec.message = msg_buf[0..n];
                }
            }
        }

        if (rec.phase == @intFromEnum(wire.backup.RestorePhase.completed)) {
            self.obs.recordLifecycle(.{
                .level = .info,
                .event = .restore_completed,
                .items = rec.restored_entities,
                .outcome = rec.message,
            });
        } else {
            self.obs.recordLifecycle(.{
                .level = .err,
                .event = .restore_failed,
                .outcome = rec.message,
            });
        }
        if (terminal_commit_err) |cerr| return cerr;
    }
}

fn kindSelected(selected_kinds: []const []const u8, kind: []const u8) bool {
    if (selected_kinds.len == 0) return true;
    for (selected_kinds) |sk| {
        if (std.mem.eql(u8, sk, kind)) return true;
    }
    return false;
}

pub fn collectLiveClusterNodeIds(self: *ClusterNode, a: A) ![]t.NodeId {
    return cluster_control.collectActiveClusterNodeIds(self, a);
}

fn chooseVotersForRestoredShard(
    a: A,
    live_nodes: []const t.NodeId,
    existing_voters: ?[]const t.NodeId,
    ordinal: usize,
) ![]t.NodeId {
    if (existing_voters) |ev| {
        var all_live = ev.len > 0;
        for (ev) |v| {
            if (!t.has(live_nodes, v)) {
                all_live = false;
                break;
            }
        }
        if (all_live) {
            const copy = try a.dupe(t.NodeId, ev);
            std.mem.sort(t.NodeId, copy, {}, std.sort.asc(t.NodeId));
            return copy;
        }
    }
    const rf = @min(@as(usize, 3), live_nodes.len);
    const out = try a.alloc(t.NodeId, rf);
    for (0..rf) |i| {
        out[i] = live_nodes[(ordinal + i) % live_nodes.len];
    }
    std.mem.sort(t.NodeId, out, {}, std.sort.asc(t.NodeId));
    return out;
}

const OldPlacement = struct {
    shard_id: u64,
    kind: []u8,
    range_first: u64,
    range_last: u64,
    voters: []t.NodeId,
    epoch: u64,
    max_idx: u64 = 0,
    max_term: u64 = 0,
    /// True if a Raft majority quorum was ALREADY durably frozen or restore-paused before
    /// this restore attempt started (e.g. a prior failed cutover); pre-cutover aborts MUST
    /// preserve that durable fence (`ZS-318`).
    preexisting_frozen: bool = false,
    /// True only once this restore attempt initiated a fresh freeze on `shard_id`.
    froze_in_this_restore: bool = false,

    fn deinit(op: *OldPlacement, alloc: A) void {
        alloc.free(op.kind);
        alloc.free(op.voters);
    }
};

const PausedGroup = struct {
    shard_id: u64,
    voters: []t.NodeId,
    preserve_pause_on_abort: bool = false,

    fn deinit(pg: *PausedGroup, alloc: A) void {
        alloc.free(pg.voters);
    }
};

const PlannedRestoreShard = struct {
    manifest_shard: *const backup_repo.ShardEntry,
    schema_bytes: []const u8,
    has_outgoing_relations: bool,
    voters: []t.NodeId,
    restore_index: u64,
    restore_term: u64,
    next_epoch: u64,
    staged_rev_bytes: u64 = 0,
    rev_batch: std.ArrayList(IncomingReverseEdge) = .empty,

    fn deinit(self: *PlannedRestoreShard, a: A) void {
        a.free(self.voters);
        for (self.rev_batch.items) |e| {
            a.free(e.field);
            a.free(e.target_key);
            a.free(e.source_kind);
            a.free(e.source_key);
        }
        self.rev_batch.deinit(a);
        self.* = undefined;
    }
};

const LiveSiblingShard = struct {
    shard_id: u64,
    kind: []u8,
    range_first: u64,
    range_last: u64,
    voters: []t.NodeId,
    existing_rev_raw: ?[]u8 = null,
    pending_rev: std.ArrayList(IncomingReverseEdge) = .empty,

    fn deinit(self: *LiveSiblingShard, a: A) void {
        a.free(self.kind);
        a.free(self.voters);
        if (self.existing_rev_raw) |er| a.free(er);
        for (self.pending_rev.items) |e| {
            a.free(e.field);
            a.free(e.target_key);
            a.free(e.source_kind);
            a.free(e.source_key);
        }
        self.pending_rev.deinit(a);
        self.* = undefined;
    }
};

fn cloneIncomingEdge(a: A, e: IncomingReverseEdge) !IncomingReverseEdge {
    const f = try a.dupe(u8, e.field);
    errdefer a.free(f);
    const tk = try a.dupe(u8, e.target_key);
    errdefer a.free(tk);
    const sk = try a.dupe(u8, e.source_kind);
    errdefer a.free(sk);
    const skey = try a.dupe(u8, e.source_key);
    var copy = e;
    copy.field = f;
    copy.target_key = tk;
    copy.source_kind = sk;
    copy.source_key = skey;
    return copy;
}

fn flushPlannedIncomingReverseToVoters(
    self: *ClusterNode,
    a: A,
    restore_id: [16]u8,
    ps: *PlannedRestoreShard,
) !void {
    if (ps.rev_batch.items.len == 0) return;
    defer {
        for (ps.rev_batch.items) |e| {
            a.free(e.field);
            a.free(e.target_key);
            a.free(e.source_kind);
            a.free(e.source_key);
        }
        ps.rev_batch.clearRetainingCapacity();
    }
    const rbuf = try shard_codec.encodeReverseBatch(a, ps.manifest_shard.shard_id, ps.rev_batch.items);
    defer rbuf.release();

    const frame_bytes = rbuf.bytes();
    const cur_off = ps.staged_rev_bytes;
    const RevFanoutCtx = struct {
        node: *ClusterNode,
        alloc: A,
        restore_id: [16]u8,
        shard_id: u64,
        offset: u64,
        frame_bytes: []const u8,
        voters: []const t.NodeId,

        fn sendOne(ctx: *const @This(), idx: usize) !void {
            const alloc = ctx.alloc;
            var rw = codec.Writer{ .allocator = alloc };
            defer rw.deinit();
            try rw.bytes.appendSlice(alloc, "BKSR");
            try rw.bytes.appendSlice(alloc, &ctx.restore_id);
            try rw.int(u64, ctx.shard_id);
            try rw.int(u64, ctx.offset);
            try rw.blob(ctx.frame_bytes);
            const rep = try callSpecificNodeBackupRpc(ctx.node, alloc, ctx.voters[idx], rw.bytes.items, 30 * std.time.ns_per_s);
            alloc.free(rep);
        }
    };
    const rf_ctx = RevFanoutCtx{
        .node = self,
        .alloc = a,
        .restore_id = restore_id,
        .shard_id = ps.manifest_shard.shard_id,
        .offset = cur_off,
        .frame_bytes = frame_bytes,
        .voters = ps.voters,
    };
    try runBoundedParallel(self.io, ps.voters.len, max_backup_parallel_workers, &rf_ctx, RevFanoutCtx.sendOne);
    ps.staged_rev_bytes += 4 + frame_bytes.len;
}

fn unpauseGroupsBestEffort(self: *ClusterNode, groups: []const PausedGroup, min_hlc: hlc.Timestamp) void {
    for (groups) |pg| {
        if (pg.preserve_pause_on_abort) continue;
        var uw = codec.Writer{ .allocator = self.allocator };
        defer uw.deinit();
        uw.bytes.appendSlice(self.allocator, "BKUP") catch continue;
        uw.int(u64, pg.shard_id) catch continue;
        uw.int(u64, min_hlc) catch continue;
        for (pg.voters) |vid| {
            if (callSpecificNodeBackupRpc(self, self.allocator, vid, uw.bytes.items, 5 * std.time.ns_per_s)) |rep| {
                self.allocator.free(rep);
            } else |_| {}
        }
    }
}

fn unpausePlannedGroupsBestEffort(self: *ClusterNode, planned: []const PlannedRestoreShard, min_hlc: hlc.Timestamp) void {
    for (planned) |ps| {
        var uw = codec.Writer{ .allocator = self.allocator };
        defer uw.deinit();
        uw.bytes.appendSlice(self.allocator, "BKUP") catch continue;
        uw.int(u64, ps.manifest_shard.shard_id) catch continue;
        uw.int(u64, min_hlc) catch continue;
        for (ps.voters) |vid| {
            if (callSpecificNodeBackupRpc(self, self.allocator, vid, uw.bytes.items, 5 * std.time.ns_per_s)) |rep| {
                self.allocator.free(rep);
            } else |_| {}
        }
    }
}

/// Best-effort `"BKUP"` across all live `MetaState.placements` when finalizing an
/// orphaned post-cutover (`cutover_committed == true`) restore task (`ZS-385`).
pub fn unpauseAllLivePlacementsBestEffort(self: *ClusterNode) void {
    const LiveShard = struct { sid: u64, voters: []t.NodeId };
    var shards: std.ArrayList(LiveShard) = .empty;
    defer {
        for (shards.items) |ls| self.allocator.free(ls.voters);
        shards.deinit(self.allocator);
    }
    {
        self.raft_lock.lockUncancelable(self.io);
        defer self.raft_lock.unlock(self.io);
        var pit = self.meta.placements.valueIterator();
        while (pit.next()) |p| {
            const vc = self.allocator.dupe(t.NodeId, p.voters) catch continue;
            shards.append(self.allocator, .{ .sid = p.shard_id, .voters = vc }) catch {
                self.allocator.free(vc);
            };
        }
    }
    const min_hlc = self.raft_host.clock.now() catch 0;
    for (shards.items) |ls| {
        var uw = codec.Writer{ .allocator = self.allocator };
        defer uw.deinit();
        uw.bytes.appendSlice(self.allocator, "BKUP") catch continue;
        uw.int(u64, ls.sid) catch continue;
        uw.int(u64, min_hlc) catch continue;
        for (ls.voters) |vid| {
            if (callSpecificNodeBackupRpc(self, self.allocator, vid, uw.bytes.items, 5 * std.time.ns_per_s)) |rep| {
                self.allocator.free(rep);
            } else |_| {}
        }
    }
}

/// Returns `true` iff a Raft majority quorum of `voters` (or all live voters when none
/// failed the probe) is ALREADY durably frozen or restore-paused, meaning no client write
/// can commit a Raft quorum after `setShardFreezeOnVoters(..., true)` and Recovery Restore #2
/// should proceed straight to `BKWM` without deadlocking on `commitDurableFreezeBarrier` (`ZS-318`).
/// Fails closed (`error.ShardUnavailable`) if neither a frozen quorum nor an unfrozen quorum
/// affirmatively responds (`ZS-480`).
fn isShardAlreadyDurablyFrozenAcrossLiveVoters(self: *ClusterNode, a: A, shard_id: u64, voters: []const t.NodeId, live_nodes: []const t.NodeId) !bool {
    if (voters.len == 0) return false;
    var live_voter_count: usize = 0;
    var frozen_count: usize = 0;
    var unfrozen_count: usize = 0;
    var unreachable_count: usize = 0;
    var qw = codec.Writer{ .allocator = a };
    defer qw.deinit();
    try qw.bytes.appendSlice(a, "BKFZ");
    try qw.int(u64, shard_id);

    for (voters) |vid| {
        if (!t.has(live_nodes, vid)) continue;
        live_voter_count += 1;
        const rep = callSpecificNodeBackupRpc(self, a, vid, qw.bytes.items, 3 * std.time.ns_per_s) catch {
            unreachable_count += 1;
            continue;
        };
        defer a.free(rep);
        if (rep.len == 1 and rep[0] == 1) {
            frozen_count += 1;
        } else if (rep.len == 1 and rep[0] == 0) {
            unfrozen_count += 1;
        } else {
            unreachable_count += 1;
        }
    }
    if (frozen_count * 2 > voters.len) return true;
    if (live_voter_count > 0 and unreachable_count == 0 and frozen_count == live_voter_count) return true;
    if (unfrozen_count * 2 > voters.len) return false;
    if (live_voter_count > 0 and unreachable_count == 0 and unfrozen_count > 0) return false;
    return error.ShardUnavailable;
}

fn unfreezeTargetPlacementsBestEffort(self: *ClusterNode, old_targets: []const OldPlacement, freeze_epoch: u64) void {
    const unfreeze_epoch = @max(self.raft_host.clock.now() catch (freeze_epoch + 1), freeze_epoch + 1);
    var any_unfreeze_failed = false;
    for (old_targets) |op| {
        if (op.preexisting_frozen or !op.froze_in_this_restore) continue;
        var uw = codec.Writer{ .allocator = self.allocator };
        defer uw.deinit();
        if (uw.bytes.appendSlice(self.allocator, "BKUP")) |_| {
            if (uw.int(u64, op.shard_id)) |_| {
                if (uw.int(u64, unfreeze_epoch)) |_| {
                    for (op.voters) |vid| {
                        if (callSpecificNodeBackupRpc(self, self.allocator, vid, uw.bytes.items, 3 * std.time.ns_per_s)) |rep| {
                            self.allocator.free(rep);
                        } else |err| {
                            std.log.warn("ClusterNode restore rollback BKUP shard={d} node={d} failed: {s}", .{ op.shard_id, vid, @errorName(err) });
                            any_unfreeze_failed = true;
                        }
                    }
                } else |_| {
                    any_unfreeze_failed = true;
                }
            } else |_| {
                any_unfreeze_failed = true;
            }
        } else |_| {
            any_unfreeze_failed = true;
        }
        // Wait briefly for the unpaused group to elect a leader before committing durable unfreeze (`ZS-480`).
        _ = cluster_rebalance.awaitShardLeader(self, op.shard_id, op.voters, 3 * std.time.ns_per_s) catch |err| {
            std.log.warn("ClusterNode restore rollback awaitShardLeader shard={d} failed: {s}", .{ op.shard_id, @errorName(err) });
            any_unfreeze_failed = true;
        };
        _ = cluster_rebalance.commitDurableFreezeBarrier(self, op.shard_id, false, unfreeze_epoch, 5 * std.time.ns_per_s) catch |err| {
            std.log.warn("ClusterNode restore rollback durable unfreeze shard={d} failed: {s}", .{ op.shard_id, @errorName(err) });
            any_unfreeze_failed = true;
        };
        cluster_rebalance.setShardFreezeOnVoters(self, op.shard_id, op.voters, false) catch |err| {
            std.log.warn("ClusterNode restore rollback volatile unfreeze shard={d} failed: {s}", .{ op.shard_id, @errorName(err) });
            any_unfreeze_failed = true;
        };
    }
    if (any_unfreeze_failed) {
        self.install.meta_reconcile_needed.store(true, .release);
    }
}

const RestoredSourceMeta = struct {
    incarnation: [16]u8,
    revision: [32]u8,
};

fn collectSiblingReverseState(
    self: *ClusterNode,
    a: A,
    restore_id: [16]u8,
    restored_kind_names: []const []const u8,
    planned: []PlannedRestoreShard,
    live_siblings: []LiveSiblingShard,
) !void {
    for (live_siblings) |*sib| {
        var sib_barrier_idx: u64 = 0;
        {
            const sib_bar = try shard_codec.encodeBackupBarrier(a, sib.shard_id);
            defer sib_bar.release();
            var sib_outcomes: std.ArrayList(shard_state.ItemOutcome) = .empty;
            defer sib_outcomes.deinit(a);
            const sib_commit_ts = try self.submitToShardLeader(sib.shard_id, sib_bar, 15 * std.time.ns_per_s, &sib_outcomes);
            _ = try self.raft_host.clock.observeCommitted(sib_commit_ts);
            if (sib_outcomes.items.len == 1) {
                sib_barrier_idx = sib_outcomes.items[0].shard_index;
                _ = try self.raft_host.clock.observeCommitted(sib_outcomes.items[0].hlc_ts);
            }
        }
        {
            var fw = codec.Writer{ .allocator = a };
            defer fw.deinit();
            try fw.bytes.appendSlice(a, "BKRF");
            try fw.int(u64, sib.shard_id);
            try fw.int(u64, sib_barrier_idx);
            try fw.int(u32, @intCast(restored_kind_names.len));
            for (restored_kind_names) |kn| try fw.blob(kn);

            const frep = try callShardLeaderOrVoter(self, a, sib.shard_id, sib.voters, fw.bytes.items, 20 * std.time.ns_per_s, null);
            defer a.free(frep);
            var fr = codec.Reader{ .bytes = frep };
            const sib_closed_ts = try fr.int(u64);
            _ = try self.raft_host.clock.observeCommitted(sib_closed_ts);
            const n_deltas = try fr.count(40);
            for (0..n_deltas) |_| {
                const tkind = try fr.blob();
                const field = try fr.blob();
                const tkey = try fr.blob();
                const skind = try fr.blob();
                const skey = try fr.blob();
                const inc = (try fr.take(16))[0..16].*;
                const rev = (try fr.take(32))[0..32].*;
                const shlc = try fr.int(u64);
                _ = try self.raft_host.clock.observeCommitted(shlc);
                const tdig = try ids.entityDigest(.{ .kind = tkind, .key = tkey });
                const thash = std.mem.readInt(u64, tdig[0..8], .big);
                for (planned) |*dst_ps| {
                    if (std.mem.eql(u8, dst_ps.manifest_shard.kind, tkind) and
                        thash >= dst_ps.manifest_shard.range_first and thash <= dst_ps.manifest_shard.range_last)
                    {
                        try dst_ps.rev_batch.append(a, try cloneIncomingEdge(a, .{
                            .field = field,
                            .target_key = tkey,
                            .source_kind = skind,
                            .source_key = skey,
                            .source_incarnation = inc,
                            .source_revision = rev,
                            .source_hlc = shlc,
                            .source_index = 0,
                            .source_alive = true,
                            .present = true,
                        }));
                        if (dst_ps.rev_batch.items.len >= rev_stream_batch_edges) {
                            try flushPlannedIncomingReverseToVoters(self, a, restore_id, dst_ps);
                        }
                        break;
                    }
                }
            }
            try fr.end();
        }

        {
            var xw = codec.Writer{ .allocator = a };
            defer xw.deinit();
            try xw.bytes.appendSlice(a, "BKXR");
            try xw.int(u64, sib.shard_id);
            try xw.int(u64, sib_barrier_idx);
            const xrep = try callShardLeaderOrVoter(self, a, sib.shard_id, sib.voters, xw.bytes.items, 20 * std.time.ns_per_s, null);
            errdefer a.free(xrep);
            const existing_rev = try shard_codec.decodeReverseBatch(a, xrep);
            defer a.free(existing_rev.edges);
            for (existing_rev.edges) |old_e| {
                _ = try self.raft_host.clock.observeCommitted(old_e.source_hlc);
            }
            sib.existing_rev_raw = xrep;
        }
    }
}

fn streamRestoreShardToVoters(
    self: *ClusterNode,
    a: A,
    rsa: A,
    repo: *const backup_repo.BackupRepo,
    restore_id: [16]u8,
    restore_cut_hlc: hlc.Timestamp,
    full_restore: bool,
    ps: *PlannedRestoreShard,
    planned: []PlannedRestoreShard,
    live_siblings: []LiveSiblingShard,
    restored_live_sources: *std.StringHashMapUnmanaged(RestoredSourceMeta),
    sources_with_sib_edges: *std.StringHashMapUnmanaged(void),
) !void {
    const msh = ps.manifest_shard;

    // Stream `msh.state_blob_id` directly from `BackupRepo.BlobReader` in `<= 4 MiB` slices
    // via `"BKSS"` across all voters in bounded-parallel (supports >512 MiB / >4 GiB checkpoints).
    {
        const StateFanoutCtx = struct {
            node: *ClusterNode,
            alloc: A,
            restore_id: [16]u8,
            shard_id: u64,
            offset: u64,
            slice: []const u8,
            voters: []const t.NodeId,

            fn sendOne(ctx: *const @This(), idx: usize) !void {
                const alloc = ctx.alloc;
                var sw = codec.Writer{ .allocator = alloc };
                defer sw.deinit();
                try sw.bytes.appendSlice(alloc, "BKSS");
                try sw.bytes.appendSlice(alloc, &ctx.restore_id);
                try sw.int(u64, ctx.shard_id);
                try sw.int(u64, ctx.offset);
                try sw.blob(ctx.slice);
                const srep = try callSpecificNodeBackupRpc(ctx.node, alloc, ctx.voters[idx], sw.bytes.items, 30 * std.time.ns_per_s);
                alloc.free(srep);
            }
        };
        var state_reader = try repo.openBlobReader(a, msh.state_blob_id, msh.state_raw_len);
        defer state_reader.deinit();
        const buf_cap: usize = @intCast(@min(@max(msh.state_raw_len, 1), backup_repo.canonical_chunk_bytes));
        const chunk_buf = try a.alloc(u8, buf_cap);
        defer {
            std.crypto.secureZero(u8, chunk_buf);
            a.free(chunk_buf);
        }
        var soff: u64 = 0;
        while (true) {
            const want: usize = @intCast(@min(msh.state_raw_len - soff, chunk_buf.len));
            var got: usize = 0;
            while (got < want) {
                const n = try state_reader.read(chunk_buf[got..want]);
                if (n == 0) return error.CorruptBackupBlob;
                got += n;
            }
            const sf_ctx = StateFanoutCtx{
                .node = self,
                .alloc = a,
                .restore_id = restore_id,
                .shard_id = msh.shard_id,
                .offset = soff,
                .slice = chunk_buf[0..got],
                .voters = ps.voters,
            };
            try runBoundedParallel(self.io, ps.voters.len, max_backup_parallel_workers, &sf_ctx, StateFanoutCtx.sendOne);
            soff += got;
            if (soff >= msh.state_raw_len) break;
        }
        try state_reader.finish();
    }

    var parsed_st = blk_st: {
        var dec_reader = try repo.openBlobReader(a, msh.state_blob_id, msh.state_raw_len);
        defer dec_reader.deinit();
        var st = try shard_state.ShardState.readCheckpointStream(a, &dec_reader);
        errdefer st.deinit();
        try dec_reader.finish();
        break :blk_st st;
    };
    defer parsed_st.deinit();
    if (parsed_st.shard_id != msh.shard_id) return error.WrongShardCheckpoint;

    if (!full_restore and parsed_st.live_count > 0) {
        var eit_meta = parsed_st.entities.iterator();
        while (eit_meta.next()) |kv| {
            const ent = kv.value_ptr.*;
            if (!ent.alive) continue;
            const comp_k = try std.fmt.allocPrint(rsa, "{s}\x00{s}", .{ msh.kind, kv.key_ptr.* });
            try restored_live_sources.put(rsa, comp_k, .{
                .incarnation = ent.incarnation,
                .revision = ent.revision,
            });
        }
    }

    const need_rel_scan = ps.has_outgoing_relations and parsed_st.live_count > 0;
    const RelEmitCtx = struct {
        node: *ClusterNode,
        alloc: A,
        rsa: A,
        restore_id: [16]u8,
        msh: *const backup_repo.ShardEntry,
        restore_cut_hlc: hlc.Timestamp,
        full_restore: bool,
        planned: []PlannedRestoreShard,
        live_siblings: []LiveSiblingShard,
        sources_with_sib_edges: *std.StringHashMapUnmanaged(void),

        fn emitEntity(ctx: *const @This(), ref: PartEntityRef, raw: []const u8) !void {
            if (raw.len < shard_codec.canonical_body_magic.len) return;
            var dec = try shard_codec.decodeCanonicalEntity(ctx.alloc, raw);
            defer dec.deinit();

            for (dec.references) |rr| {
                for (rr.targets) |tgt| {
                    const tdig = try ids.entityDigest(tgt);
                    const thash = std.mem.readInt(u64, tdig[0..8], .big);
                    if (std.mem.eql(u8, tgt.kind, ctx.msh.kind) and thash >= ctx.msh.range_first and thash <= ctx.msh.range_last) {
                        continue;
                    }
                    const edge_proto = IncomingReverseEdge{
                        .field = rr.name,
                        .target_key = tgt.key,
                        .source_kind = ctx.msh.kind,
                        .source_key = ref.key,
                        .source_incarnation = ref.incarnation,
                        .source_revision = ref.revision,
                        .source_hlc = ctx.restore_cut_hlc,
                        .source_index = 1,
                        .source_alive = true,
                        .present = true,
                    };
                    for (ctx.planned) |*dst_ps| {
                        if (std.mem.eql(u8, dst_ps.manifest_shard.kind, tgt.kind) and
                            thash >= dst_ps.manifest_shard.range_first and thash <= dst_ps.manifest_shard.range_last)
                        {
                            try dst_ps.rev_batch.append(ctx.alloc, try cloneIncomingEdge(ctx.alloc, edge_proto));
                            if (dst_ps.rev_batch.items.len >= rev_stream_batch_edges) {
                                try flushPlannedIncomingReverseToVoters(ctx.node, ctx.alloc, ctx.restore_id, dst_ps);
                            }
                            break;
                        }
                    }
                    if (!ctx.full_restore) {
                        for (ctx.live_siblings) |*sib| {
                            if (std.mem.eql(u8, sib.kind, tgt.kind) and thash >= sib.range_first and thash <= sib.range_last) {
                                try sib.pending_rev.append(ctx.alloc, try cloneIncomingEdge(ctx.alloc, edge_proto));
                                const sib_src_k = try std.fmt.allocPrint(ctx.rsa, "{d}\x00{s}\x00{s}", .{ sib.shard_id, ctx.msh.kind, ref.key });
                                try ctx.sources_with_sib_edges.put(ctx.rsa, sib_src_k, {});
                                break;
                            }
                        }
                    }
                }
            }
        }
    };
    const rel_emit_ctx = RelEmitCtx{
        .node = self,
        .alloc = a,
        .rsa = rsa,
        .restore_id = restore_id,
        .msh = msh,
        .restore_cut_hlc = restore_cut_hlc,
        .full_restore = full_restore,
        .planned = planned,
        .live_siblings = live_siblings,
        .sources_with_sib_edges = sources_with_sib_edges,
    };

    for (msh.parts) |part| {
        var part_refs: std.ArrayList(PartEntityRef) = .empty;
        defer part_refs.deinit(a);
        if (need_rel_scan) {
            var eit = parsed_st.entities.iterator();
            while (eit.next()) |kv| {
                const ent = kv.value_ptr.*;
                if (!ent.alive or ent.body_ref.isEmpty() or ent.body_ref.part_id != part.part_id) continue;
                try part_refs.append(a, .{
                    .key = kv.key_ptr.*,
                    .incarnation = ent.incarnation,
                    .revision = ent.revision,
                    .body_ref = ent.body_ref,
                });
            }
            std.mem.sort(PartEntityRef, part_refs.items, {}, PartEntityRef.less);
        }
        var scanner = StreamingPartScanner.init(a, part_refs.items);
        defer scanner.deinit();

        var offset: u64 = 0;
        for (part.chunks) |cref| {
            const chunk_plain = try repo.readAndVerifyBlobAlloc(a, cref.blob_id, cref.raw_len);
            defer {
                std.crypto.secureZero(u8, chunk_plain);
                a.free(chunk_plain);
            }

            const ChunkFanoutCtx = struct {
                node: *ClusterNode,
                alloc: A,
                restore_id: [16]u8,
                shard_id: u64,
                part_id: u32,
                offset: u64,
                chunk_plain: []const u8,
                voters: []const t.NodeId,

                fn sendOne(ctx: *const @This(), idx: usize) !void {
                    const alloc = ctx.alloc;
                    var cw = codec.Writer{ .allocator = alloc };
                    defer cw.deinit();
                    try cw.bytes.appendSlice(alloc, "BKSC");
                    try cw.bytes.appendSlice(alloc, &ctx.restore_id);
                    try cw.int(u64, ctx.shard_id);
                    try cw.int(u32, ctx.part_id);
                    try cw.int(u64, ctx.offset);
                    try cw.blob(ctx.chunk_plain);
                    const crep = try callSpecificNodeBackupRpc(ctx.node, alloc, ctx.voters[idx], cw.bytes.items, 30 * std.time.ns_per_s);
                    alloc.free(crep);
                }
            };
            const cf_ctx = ChunkFanoutCtx{
                .node = self,
                .alloc = a,
                .restore_id = restore_id,
                .shard_id = msh.shard_id,
                .part_id = part.part_id,
                .offset = offset,
                .chunk_plain = chunk_plain,
                .voters = ps.voters,
            };
            try runBoundedParallel(self.io, ps.voters.len, max_backup_parallel_workers, &cf_ctx, ChunkFanoutCtx.sendOne);
            if (part_refs.items.len != 0) {
                try scanner.feedChunk(offset, chunk_plain, &rel_emit_ctx, RelEmitCtx.emitEntity);
            }
            offset += cref.raw_len;
        }
        if (offset != part.total_bytes) return error.CorruptBackupBlob;
        if (part_refs.items.len != 0) try scanner.finish();
    }
}

fn synthesizeSiblingTombstones(
    a: A,
    rsa: A,
    restore_cut_hlc: hlc.Timestamp,
    restored_kind_names: []const []const u8,
    live_siblings: []LiveSiblingShard,
    restored_live_sources: *const std.StringHashMapUnmanaged(RestoredSourceMeta),
    sources_with_sib_edges: *const std.StringHashMapUnmanaged(void),
) !void {
    var emitted_tombstones: std.StringHashMapUnmanaged(void) = .empty;
    for (live_siblings) |*sib| {
        const xrep = sib.existing_rev_raw orelse continue;
        const existing_rev = try shard_codec.decodeReverseBatch(a, xrep);
        defer a.free(existing_rev.edges);

        for (existing_rev.edges) |old_e| {
            if (!kindSelected(restored_kind_names, old_e.source_kind)) continue;
            const sib_src_k = try std.fmt.allocPrint(rsa, "{d}\x00{s}\x00{s}", .{ sib.shard_id, old_e.source_kind, old_e.source_key });
            if (sources_with_sib_edges.contains(sib_src_k)) continue;
            if (emitted_tombstones.contains(sib_src_k)) continue;
            try emitted_tombstones.put(rsa, sib_src_k, {});

            const comp_k = try std.fmt.allocPrint(rsa, "{s}\x00{s}", .{ old_e.source_kind, old_e.source_key });
            const restored_meta = restored_live_sources.get(comp_k);

            var tomb = old_e;
            if (restored_meta) |rm| {
                tomb.source_incarnation = rm.incarnation;
                tomb.source_revision = rm.revision;
                tomb.source_alive = true;
            } else {
                tomb.source_incarnation = @splat(0);
                tomb.source_revision = @splat(0);
                tomb.source_alive = false;
            }
            tomb.source_hlc = restore_cut_hlc;
            tomb.source_index = 1;
            tomb.present = false;
            try sib.pending_rev.append(a, try cloneIncomingEdge(a, tomb));
        }
    }
}

fn commitRestoredTopologyAndUnfreeze(
    self: *ClusterNode,
    a: A,
    restore_id: [16]u8,
    restore_cut_hlc: hlc.Timestamp,
    expected_epoch: u64,
    full_restore: bool,
    total_restored_entities: u64,
    rec: *meta_state.RestoreTaskRecord,
    old_target_placements: []const OldPlacement,
    planned: []const PlannedRestoreShard,
    live_siblings: []const LiveSiblingShard,
    extra_kinds_to_remove: []const []const u8,
    upsert_schemas: []const meta_state.SchemaUpsertSpec,
) !void {
    if (!full_restore) {
        for (live_siblings) |sib| {
            var off: usize = 0;
            while (off < sib.pending_rev.items.len) {
                const take = @min(sib.pending_rev.items.len - off, rev_stream_batch_edges);
                const rbuf = try shard_codec.encodeReverseBatch(a, sib.shard_id, sib.pending_rev.items[off .. off + take]);
                defer rbuf.release();
                var outcomes: std.ArrayList(shard_state.ItemOutcome) = .empty;
                defer outcomes.deinit(a);
                _ = try self.submitToShardLeader(sib.shard_id, rbuf, 20 * std.time.ns_per_s, &outcomes);
                off += take;
            }
        }
    }

    // 8. Atomically update `Meta-Raft` placements, verify installation, unmount retired shards,
    //    unpause restored groups (`"BKUP"`), elect leaders, and broadcast `"SCHR"`.
    var remove_ids: std.ArrayList(u64) = .empty;
    defer remove_ids.deinit(a);
    for (old_target_placements) |op| {
        var kept = false;
        for (planned) |ps| {
            if (ps.manifest_shard.shard_id == op.shard_id) {
                kept = true;
                break;
            }
        }
        if (!kept) try remove_ids.append(a, op.shard_id);
    }

    var add_specs = try a.alloc(meta_state.PlacementSpec, planned.len);
    defer a.free(add_specs);
    for (planned, 0..) |ps, idx| {
        add_specs[idx] = .{
            .shard_id = ps.manifest_shard.shard_id,
            .kind = ps.manifest_shard.kind,
            .range_first = ps.manifest_shard.range_first,
            .range_last = ps.manifest_shard.range_last,
            .voters = ps.voters,
            .epoch = ps.next_epoch,
        };
    }

    if (remove_ids.items.len != 0 or add_specs.len != 0 or extra_kinds_to_remove.len != 0 or upsert_schemas.len != 0) {
        const tcmd = try meta_state.encodeCommand(a, .{ .install_restored_topology = .{
            .remove_shards = remove_ids.items,
            .upsert_placements = add_specs,
            .remove_schemas = extra_kinds_to_remove,
            .upsert_schemas = upsert_schemas,
            .expected_topology_epoch = expected_epoch,
            .task_id = restore_id,
        } });
        defer tcmd.release();
        try cluster_control.submitToMetaLeader(self, tcmd, 10 * std.time.ns_per_s);
    }
    cluster_control.syncMetaFromLeader(self);
    try cluster_control.syncSchemasFromMeta(self);

    // Verify `MetaState` actually installed every restored placement (`valid == true` and
    // `cutover_committed == true` when `install_restored_topology` was proposed).
    const proposed_topology = (remove_ids.items.len != 0 or add_specs.len != 0 or extra_kinds_to_remove.len != 0 or upsert_schemas.len != 0);
    {
        self.raft_lock.lockUncancelable(self.io);
        defer self.raft_lock.unlock(self.io);
        if (proposed_topology) {
            const rt = self.meta.restore_tasks.get(restore_id) orelse return error.RestoreTopologyRejected;
            if (!rt.cutover_committed) return error.RestoreTopologyRejected;
            rec.cutover_committed = true;
            rec.restored_shards = @intCast(planned.len);
            rec.restored_entities = total_restored_entities;
        }
        for (planned) |ps| {
            const p = self.meta.placements.get(ps.manifest_shard.shard_id) orelse return error.RestoreTopologyRejected;
            if (p.epoch < ps.next_epoch or !std.mem.eql(u8, p.kind, ps.manifest_shard.kind)) {
                return error.RestoreTopologyRejected;
            }
        }
    }

    for (old_target_placements) |op| {
        var new_voters_opt: ?[]const t.NodeId = null;
        for (planned) |ps| {
            if (ps.manifest_shard.shard_id == op.shard_id) {
                new_voters_opt = ps.voters;
                break;
            }
        }
        if (new_voters_opt) |nv| {
            for (op.voters) |ov| {
                if (!t.has(nv, ov)) {
                    cluster_rebalance.unmountShardOnVoters(self, op.shard_id, &.{ov});
                }
            }
        } else {
            cluster_rebalance.unmountShardOnVoters(self, op.shard_id, op.voters);
        }
    }

    // Unpause all restored Shard-Raft groups (`"BKUP"`), elect leaders, durably lift
    // `topology_frozen` ONLY now that Step 7 `sib.pending_rev` & Step 8 `install_restored_topology`
    // have both succeeded, and broadcast `"SCHR"`!
    unpausePlannedGroupsBestEffort(self, planned, restore_cut_hlc);

    const unfreeze_epoch = @max(try self.raft_host.clock.now(), restore_cut_hlc + 1);
    var closed_seeds = try a.alloc(cluster_rebalance.ShardClosedSeed, planned.len);
    defer a.free(closed_seeds);
    for (planned, 0..) |ps, idx| {
        const sid = ps.manifest_shard.shard_id;
        if (ps.voters.len > 1) {
            const gid = raft_host.shardGroup(sid);
            const first = ps.voters[0];
            if (first == self.node_id) {
                self.raft_lock.lockUncancelable(self.io);
                if (self.raft_host.groups.get(gid)) |rep| {
                    if (rep.core.role == .follower and rep.core.leader == 0) {
                        self.raft_host.transferCampaign(gid) catch {};
                        self.raft_cond.broadcast(self.io);
                    }
                }
                self.raft_lock.unlock(self.io);
            } else {
                var lreq: [12]u8 = undefined;
                @memcpy(lreq[0..4], "LEAD");
                std.mem.writeInt(u64, lreq[4..12], gid, .little);
                if (self.rpc.call(first, .shard_snapshot, &lreq, 2 * std.time.ns_per_s)) |rep| {
                    self.allocator.free(rep);
                } else |_| {}
            }
        }
        _ = try cluster_rebalance.awaitShardLeader(self, sid, ps.voters, 15 * std.time.ns_per_s);
        const unfreeze_ts = try cluster_rebalance.commitDurableFreezeBarrier(self, sid, false, unfreeze_epoch, 15 * std.time.ns_per_s);
        try cluster_rebalance.setShardFreezeOnVoters(self, sid, ps.voters, false);
        closed_seeds[idx] = .{ .shard_id = sid, .closed_ts = @max(restore_cut_hlc, unfreeze_ts) };
    }
    cluster_rebalance.broadcastMetaSyncWithClosed(self, closed_seeds);

}

pub fn executeOnlineRestore(
    self: *ClusterNode,
    a: A,
    repo: *const BackupRepo,
    manifest: *const backup_repo.Manifest,
    restore_id: [16]u8,
    selected_kinds: []const []const u8,
    rec: *meta_state.RestoreTaskRecord,
    out_cutover_started: *bool,
) !void {
    const full_restore = (selected_kinds.len == 0);
    cluster_control.syncMetaFromLeader(self);
    try cluster_control.syncSchemasFromMeta(self);
    _ = try self.raft_host.clock.observeCommitted(manifest.backup_ts);

    const live_nodes = try collectLiveClusterNodeIds(self, a);
    defer a.free(live_nodes);
    if (live_nodes.len == 0) return error.ShardUnavailable;
    defer cleanupRestoreStagingAcrossNodes(self, restore_id, live_nodes);

    // 1. Snapshot current live placements: separate shards being replaced/retired vs untouched live siblings.
    var old_target_placements: std.ArrayList(OldPlacement) = .empty;
    defer {
        for (old_target_placements.items) |*op| op.deinit(a);
        old_target_placements.deinit(a);
    }
    var live_siblings: std.ArrayList(LiveSiblingShard) = .empty;
    defer {
        for (live_siblings.items) |*ls| ls.deinit(a);
        live_siblings.deinit(a);
    }
    var extra_kinds_to_remove: std.ArrayList([]u8) = .empty;
    defer {
        for (extra_kinds_to_remove.items) |k| a.free(k);
        extra_kinds_to_remove.deinit(a);
    }

    var expected_epoch: u64 = 0;
    {
        self.raft_lock.lockUncancelable(self.io);
        defer self.raft_lock.unlock(self.io);
        expected_epoch = self.meta.topology_epoch;
        var pit = self.meta.placements.valueIterator();
        while (pit.next()) |p| {
            if (full_restore or kindSelected(selected_kinds, p.kind)) {
                const kc = try a.dupe(u8, p.kind);
                errdefer a.free(kc);
                const vc = try a.dupe(t.NodeId, p.voters);
                errdefer a.free(vc);
                try old_target_placements.append(a, .{
                    .shard_id = p.shard_id,
                    .kind = kc,
                    .range_first = p.range_first,
                    .range_last = p.range_last,
                    .voters = vc,
                    .epoch = p.epoch,
                });
            } else {
                const kc = try a.dupe(u8, p.kind);
                errdefer a.free(kc);
                const vc = try a.dupe(t.NodeId, p.voters);
                errdefer a.free(vc);
                try live_siblings.append(a, .{
                    .shard_id = p.shard_id,
                    .kind = kc,
                    .range_first = p.range_first,
                    .range_last = p.range_last,
                    .voters = vc,
                });
            }
        }
        if (full_restore) {
            var sit = self.meta.schemas.keyIterator();
            while (sit.next()) |k_ptr| {
                var in_manifest = false;
                for (manifest.schemas) |ms| {
                    if (std.mem.eql(u8, ms.kind, k_ptr.*)) {
                        in_manifest = true;
                        break;
                    }
                }
                if (!in_manifest) {
                    try extra_kinds_to_remove.append(a, try a.dupe(u8, k_ptr.*));
                }
            }
        }
    }

    for (manifest.shards) |*msh| {
        if (!kindSelected(selected_kinds, msh.kind)) continue;
        for (live_siblings.items) |ls| {
            if (ls.shard_id == msh.shard_id) return error.ShardIdConflictWithLiveSibling;
        }
    }

    var restored_kind_names: std.ArrayList([]const u8) = .empty;
    defer restored_kind_names.deinit(a);
    for (manifest.schemas) |ms| {
        if (kindSelected(selected_kinds, ms.kind)) try restored_kind_names.append(a, ms.kind);
    }

    // 2. Durably freeze existing live target shards & drain/purge all pre-restore `BRSHDREV` queues!
    //    Any pre-cutover failure rolls back the freeze; once Step 6 `"BKIN"` begins
    //    (`destructive_swap_started == true`), partially installed shards remain fenced!
    const freeze_epoch = try self.raft_host.clock.now();
    var destructive_swap_started = false;
    errdefer if (!destructive_swap_started) {
        unfreezeTargetPlacementsBestEffort(self, old_target_placements.items, freeze_epoch);
    };

    var old_target_sids = try a.alloc(u64, old_target_placements.items.len);
    defer a.free(old_target_sids);
    for (old_target_placements.items, 0..) |*op, idx| {
        old_target_sids[idx] = op.shard_id;
        // Probe durable freeze / restore-pause state BEFORE touching volatile `topology_fenced`
        // so pre-cutover aborts NEVER lift a durable fence left by a prior failed cutover (`ZS-318`).
        const already_frozen = try isShardAlreadyDurablyFrozenAcrossLiveVoters(self, a, op.shard_id, op.voters, live_nodes);
        op.preexisting_frozen = already_frozen;
        var live_op_voters: std.ArrayList(t.NodeId) = .empty;
        defer live_op_voters.deinit(a);
        for (op.voters) |vid| {
            if (t.has(live_nodes, vid)) try live_op_voters.append(a, vid);
        }
        if (!already_frozen) op.froze_in_this_restore = true;
        if (live_op_voters.items.len != 0) {
            try cluster_rebalance.setShardFreezeOnVoters(self, op.shard_id, live_op_voters.items, true);
        }
        if (!already_frozen) {
            _ = try cluster_rebalance.commitDurableFreezeBarrier(self, op.shard_id, true, freeze_epoch, 10 * std.time.ns_per_s);
        }
    }

    {
        var dw = codec.Writer{ .allocator = a };
        defer dw.deinit();
        try dw.bytes.appendSlice(a, "BKDR");
        try dw.int(u8, @intFromBool(full_restore));
        try dw.int(u32, @intCast(old_target_sids.len));
        for (old_target_sids) |sid| try dw.int(u64, sid);
        try dw.int(u32, @intCast(restored_kind_names.items.len));
        for (restored_kind_names.items) |kn| try dw.blob(kn);
        for (live_nodes) |nid| {
            const rep = try callSpecificNodeBackupRpc(self, a, nid, dw.bytes.items, 20 * std.time.ns_per_s);
            a.free(rep);
        }
    }

    // 3. Build planned restore shards, pause ALL old & planned Shard-Raft groups (`"BKWM"`), and gather
    //    cluster-wide max `(index, term, hlc)` across ALL target voters (fail-closed if any planned voter is unreachable!).
    var paused_groups: std.ArrayList(PausedGroup) = .empty;
    defer {
        for (paused_groups.items) |*pg| pg.deinit(a);
        paused_groups.deinit(a);
    }
    errdefer if (!destructive_swap_started) {
        unpauseGroupsBestEffort(self, paused_groups.items, 0);
    };

    for (old_target_placements.items) |*op| {
        var live_op_voters: std.ArrayList(t.NodeId) = .empty;
        errdefer live_op_voters.deinit(a);
        for (op.voters) |vid| {
            if (t.has(live_nodes, vid)) try live_op_voters.append(a, vid);
        }
        const pg_voters = try live_op_voters.toOwnedSlice(a);
        try paused_groups.append(a, .{
            .shard_id = op.shard_id,
            .voters = pg_voters,
            .preserve_pause_on_abort = op.preexisting_frozen,
        });
        for (pg_voters) |vid| {
            var ww = codec.Writer{ .allocator = a };
            defer ww.deinit();
            try ww.bytes.appendSlice(a, "BKWM");
            try ww.int(u64, op.shard_id);
            const wrep = try callSpecificNodeBackupRpc(self, a, vid, ww.bytes.items, 10 * std.time.ns_per_s);
            defer a.free(wrep);
            var wr = codec.Reader{ .bytes = wrep };
            const v_idx = try wr.int(u64);
            const v_term = try wr.int(u64);
            const v_hlc = try wr.int(u64);
            try wr.end();
            op.max_idx = @max(op.max_idx, v_idx);
            op.max_term = @max(op.max_term, v_term);
            _ = try self.raft_host.clock.observeCommitted(v_hlc);
        }
    }

    var planned: std.ArrayList(PlannedRestoreShard) = .empty;
    defer {
        for (planned.items) |*ps| ps.deinit(a);
        planned.deinit(a);
    }

    var total_restored_entities: u64 = 0;
    for (manifest.shards, 0..) |*msh, ord| {
        if (!kindSelected(selected_kinds, msh.kind)) continue;

        var schema_bytes: ?[]const u8 = null;
        for (manifest.schemas) |ms| {
            if (std.mem.eql(u8, ms.kind, msh.kind)) {
                schema_bytes = ms.schema_bytes;
                break;
            }
        }
        const sb = schema_bytes orelse return error.CorruptBackupManifest;
        const parsed_s = try schema_def.Definition.decodeSingleSchema(self.native_env, sb, self.plan.providers);
        const has_rels = (parsed_s.relations.len != 0);
        parsed_s.release();

        var existing_voters: ?[]const t.NodeId = null;
        var prev_epoch: u64 = 0;
        var max_idx: u64 = msh.applied_index;
        var max_term: u64 = msh.applied_term;
        var old_preexisting_frozen = false;
        for (old_target_placements.items) |op| {
            if (op.shard_id == msh.shard_id) {
                if (std.mem.eql(u8, op.kind, msh.kind) and op.range_first == msh.range_first and op.range_last == msh.range_last) {
                    existing_voters = op.voters;
                }
                prev_epoch = @max(prev_epoch, op.epoch);
                max_idx = @max(max_idx, op.max_idx);
                max_term = @max(max_term, op.max_term);
                if (op.preexisting_frozen) old_preexisting_frozen = true;
            }
        }
        const voters = try chooseVotersForRestoredShard(a, live_nodes, existing_voters, ord);
        errdefer a.free(voters);

        const pg_voters = try a.dupe(t.NodeId, voters);
        try paused_groups.append(a, .{
            .shard_id = msh.shard_id,
            .voters = pg_voters,
            .preserve_pause_on_abort = old_preexisting_frozen,
        });

        for (voters) |vid| {
            var ww = codec.Writer{ .allocator = a };
            defer ww.deinit();
            try ww.bytes.appendSlice(a, "BKWM");
            try ww.int(u64, msh.shard_id);
            const wrep = try callSpecificNodeBackupRpc(self, a, vid, ww.bytes.items, 10 * std.time.ns_per_s);
            defer a.free(wrep);
            var wr = codec.Reader{ .bytes = wrep };
            const v_idx = try wr.int(u64);
            const v_term = try wr.int(u64);
            const v_hlc = try wr.int(u64);
            try wr.end();
            max_idx = @max(max_idx, v_idx);
            max_term = @max(max_term, v_term);
            _ = try self.raft_host.clock.observeCommitted(v_hlc);
        }

        // Initialize `0o700`/`0o600` staging directory (`"BKST"`) on all RF voters upfront so
        // cross-shard incoming reverse edges can be streamed incrementally without buffering 64 shards in RAM!
        for (voters) |vid| {
            var sw = codec.Writer{ .allocator = a };
            defer sw.deinit();
            try sw.bytes.appendSlice(a, "BKST");
            try sw.bytes.appendSlice(a, &restore_id);
            try sw.int(u64, msh.shard_id);
            const srep = try callSpecificNodeBackupRpc(self, a, vid, sw.bytes.items, 15 * std.time.ns_per_s);
            a.free(srep);
        }

        total_restored_entities += msh.live_count;
        try planned.append(a, .{
            .manifest_shard = msh,
            .schema_bytes = sb,
            .has_outgoing_relations = has_rels,
            .voters = voters,
            .restore_index = max_idx + 100,
            .restore_term = max_term + 1,
            .next_epoch = @max(prev_epoch, manifest.meta_epoch) + 1,
        });
    }

    // 4a. For selected-`kind` restore, commit a linearizable `BRSHDBAR` barrier on every
    //     `live_sibling` first so `"BKRF"` + `"BKXR"` never read from a lagging/deposed follower,
    //     and `self.raft_host.clock` observes every sibling shard's HLC before minting `restore_cut_hlc`!
    if (!full_restore) {
        try collectSiblingReverseState(self, a, restore_id, restored_kind_names.items, planned.items, live_siblings.items);
    }
    // Mint cluster-global `restore_cut_hlc` strictly greater than `backup_ts` and every observed shard HLC!
    const restore_cut_hlc = try self.raft_host.clock.now();

    var restored_sources_arena = std.heap.ArenaAllocator.init(a);
    defer restored_sources_arena.deinit();
    const rsa = restored_sources_arena.allocator();
    var restored_live_sources: std.StringHashMapUnmanaged(RestoredSourceMeta) = .empty;
    var sources_with_sib_edges: std.StringHashMapUnmanaged(void) = .empty;

    // 4b. Stream `BRSHARD4` state (`"BKSS"`) and 4 MiB `.brb` chunks (`"BKSC"`) shard-by-shard
    //     with bounded RAM (zero contiguous full-checkpoint buffer, `ZS-355`), scanning outgoing
    //     references only when `has_outgoing_relations`!
    for (planned.items) |*ps| {
        try streamRestoreShardToVoters(
            self, a, rsa, repo, restore_id, restore_cut_hlc, full_restore,
            ps, planned.items, live_siblings.items, &restored_live_sources, &sources_with_sib_edges,
        );
    }

    for (planned.items) |*dst_ps| {
        try flushPlannedIncomingReverseToVoters(self, a, restore_id, dst_ps);
    }

    // 4c. Complete O(|E_old| + |E_new|) selected-`kind` sibling tombstone synthesis:
    //     - Sources WITH `>= 1` restored edges to `sib` (`sources_with_sib_edges`) automatically
    //       retire all post-backup edges on `sib` via epoch bump (`same_gen == false`) when
    //       their restored `present = true` edges (`source_hlc = restore_cut_hlc, source_index = 1`) apply!
    //     - Sources with `0` restored edges to `sib` get ONE appended retire tombstone per source!
    if (!full_restore and live_siblings.items.len != 0) {
        try synthesizeSiblingTombstones(
            a, rsa, restore_cut_hlc, restored_kind_names.items,
            live_siblings.items, &restored_live_sources, &sources_with_sib_edges,
        );
    }

    // 5. Pre-validate all restored schemas in memory (committed atomically with placements
    //    in Step 8 `install_restored_topology`, avoiding pre-swap MetaState split-brain `ZS-371`).
    var upsert_schemas: std.ArrayList(meta_state.SchemaUpsertSpec) = .empty;
    defer upsert_schemas.deinit(a);
    for (manifest.schemas) |ms| {
        if (!kindSelected(selected_kinds, ms.kind)) continue;
        const parsed_s = try schema_def.Definition.decodeSingleSchema(self.native_env, ms.schema_bytes, self.plan.providers);
        parsed_s.release();
        try upsert_schemas.append(a, .{
            .kind = ms.kind,
            .fingerprint = ms.fingerprint,
            .schema_bytes = ms.schema_bytes,
        });
    }

    // 6. Advance phase to `.rebuilding` immediately before destructive swap and finalize install
    //    & Core/CSR index rebuild on every RF voter (`"BKIN"` — tiny metadata frame!),
    //    bounded-parallel across all `(shard, voter)` pairs (`ZS-316`).
    //    Groups remain paused across `"BKIN"` so no voter can campaign early while peers are installing!
    rec.phase = @intFromEnum(wire.backup.RestorePhase.rebuilding);
    rec.expected_epoch = expected_epoch;
    try commitRestoreTask(self, rec.*);
    // Verify our `.rebuilding` update actually committed (`MetaState.apply` drops if orphaned/fenced).
    {
        self.raft_lock.lockUncancelable(self.io);
        defer self.raft_lock.unlock(self.io);
        const cur = self.meta.restore_tasks.get(restore_id) orelse return error.RestoreTopologyRejected;
        if (cur.decision != 0 or cur.phase != @intFromEnum(wire.backup.RestorePhase.rebuilding) or
            cur.owner_node != self.node_id or !std.mem.eql(u8, &cur.owner_boot, &self.boot))
        {
            return error.RestoreTopologyRejected;
        }
    }
    destructive_swap_started = true;
    out_cutover_started.* = true;
    {
        const InstallTask = struct {
            ps: *const PlannedRestoreShard,
            voter: t.NodeId,
        };
        var install_tasks: std.ArrayList(InstallTask) = .empty;
        defer install_tasks.deinit(a);
        for (planned.items) |*ps| {
            for (ps.voters) |vid| {
                try install_tasks.append(a, .{ .ps = ps, .voter = vid });
            }
        }
        const InstallCtx = struct {
            node: *ClusterNode,
            alloc: A,
            restore_id: [16]u8,
            restore_cut_hlc: hlc.Timestamp,
            tasks: []const InstallTask,

            fn installOne(ctx: *const @This(), idx: usize) !void {
                const task = ctx.tasks[idx];
                const ps = task.ps;
                const msh = ps.manifest_shard;
                const alloc = ctx.alloc;
                var iw = codec.Writer{ .allocator = alloc };
                defer iw.deinit();
                try iw.bytes.appendSlice(alloc, "BKIN");
                try iw.bytes.appendSlice(alloc, &ctx.restore_id);
                try iw.int(u64, msh.shard_id);
                try iw.blob(msh.kind);
                try iw.int(u64, msh.range_first);
                try iw.int(u64, msh.range_last);
                try iw.int(u64, ps.restore_index);
                try iw.int(u64, ps.restore_term);
                try iw.int(u64, ctx.restore_cut_hlc);
                try iw.int(u32, @intCast(ps.voters.len));
                for (ps.voters) |v| try iw.int(u64, v);
                try iw.blob(ps.schema_bytes);
                try iw.int(u32, @intCast(msh.parts.len));
                for (msh.parts) |p| {
                    try iw.int(u32, p.part_id);
                    try iw.int(u64, p.total_bytes);
                }
                try iw.int(u64, ps.staged_rev_bytes);

                const irep = try callSpecificNodeBackupRpc(ctx.node, alloc, task.voter, iw.bytes.items, 120 * std.time.ns_per_s);
                alloc.free(irep);
            }
        };
        const install_ctx = InstallCtx{
            .node = self,
            .alloc = a,
            .restore_id = restore_id,
            .restore_cut_hlc = restore_cut_hlc,
            .tasks = install_tasks.items,
        };
        try runBoundedParallel(self.io, install_tasks.items.len, max_backup_parallel_workers, &install_ctx, InstallCtx.installOne);
    }

    // 7-8. Deliver sibling BRSHDREV updates, commit restored Meta-Raft topology, unmount retired
    //      shards, unpause & elect leaders, lift topology_frozen, and broadcast SCHR.
    try commitRestoredTopologyAndUnfreeze(
        self, a, restore_id, restore_cut_hlc, expected_epoch, full_restore,
        total_restored_entities, rec, old_target_placements.items, planned.items,
        live_siblings.items, extra_kinds_to_remove.items, upsert_schemas.items,
    );

    rec.phase = @intFromEnum(wire.backup.RestorePhase.completed);
    rec.restored_shards = @intCast(planned.items.len);
    rec.restored_entities = total_restored_entities;
    rec.completed = nextMetaCompletionIndex(self, rec.started);
    rec.message = "ok";
    try commitRestoreTask(self, rec.*);
}

test "ZS-316 StreamingPartScanner decodes each BRBODY02 block once across chunk splits and fails closed" {
    const a = std.testing.allocator;
    const Crc32 = @import("wimble_kernel").storage.checksum.Crc32;
    const BodyRef = @import("../read/entities.zig").BodyRef;

    // Build two uncompressed canonical `BRBODY02` blocks concatenated into one synthetic part:
    // Block 1 holds 2 entities ("alpha", "beta-payload"); Block 2 holds 1 entity ("gamma-tail").
    const buildBlock = struct {
        fn call(alloc: A, raw: []const u8) ![]u8 {
            const out = try alloc.alloc(u8, body_store_mod.block_header_bytes + raw.len);
            @memset(out[0..body_store_mod.block_header_bytes], 0);
            @memcpy(out[0..8], body_store_mod.block_magic);
            std.mem.writeInt(u32, out[8..12], @intCast(raw.len), .little);
            std.mem.writeInt(u32, out[12..16], 0, .little); // uncompressed
            std.mem.writeInt(u32, out[16..20], Crc32.hash(raw), .little);
            @memcpy(out[body_store_mod.block_header_bytes..], raw);
            return out;
        }
    }.call;

    const b1_raw = "alpha" ++ "beta-payload";
    const b2_raw = "gamma-tail";
    const b1 = try buildBlock(a, b1_raw);
    defer a.free(b1);
    const b2 = try buildBlock(a, b2_raw);
    defer a.free(b2);

    const part = try std.mem.concat(a, u8, &.{ b1, b2 });
    defer a.free(part);

    var refs = [_]PartEntityRef{
        .{ .key = "k3", .incarnation = @splat(3), .revision = @splat(3), .body_ref = BodyRef{ .part_id = 1, .block_offset = @intCast(b1.len), .in_block_offset = 0, .raw_len = @intCast(b2_raw.len) } },
        .{ .key = "k2", .incarnation = @splat(2), .revision = @splat(2), .body_ref = BodyRef{ .part_id = 1, .block_offset = 0, .in_block_offset = 5, .raw_len = 12 } },
        .{ .key = "k1", .incarnation = @splat(1), .revision = @splat(1), .body_ref = BodyRef{ .part_id = 1, .block_offset = 0, .in_block_offset = 0, .raw_len = 5 } },
    };
    std.mem.sort(PartEntityRef, &refs, {}, PartEntityRef.less);

    // Feed `part` in tiny 19-byte chunks so BOTH the 64-byte headers AND payloads cross multiple chunk boundaries!
    var scanner = StreamingPartScanner.init(a, &refs);
    defer scanner.deinit();

    const Collect = struct {
        alloc: A,
        got: std.ArrayList([]u8) = .empty,
        fn onEnt(ctx: *@This(), ref: PartEntityRef, raw: []const u8) !void {
            const line = try std.fmt.allocPrint(ctx.alloc, "{s}:{s}", .{ ref.key, raw });
            try ctx.got.append(ctx.alloc, line);
        }
    };
    var col = Collect{ .alloc = a };
    defer {
        for (col.got.items) |s| a.free(s);
        col.got.deinit(a);
    }

    var off: usize = 0;
    while (off < part.len) {
        const take = @min(@as(usize, 19), part.len - off);
        try scanner.feedChunk(off, part[off .. off + take], &col, Collect.onEnt);
        off += take;
    }
    try scanner.finish();

    // Exact 3 entities extracted in order, and ONLY 2 blocks decoded (Block 1 decoded ONCE for k1 + k2!).
    try std.testing.expectEqual(@as(usize, 2), scanner.blocks_decoded);
    try std.testing.expectEqual(@as(usize, 3), col.got.items.len);
    try std.testing.expectEqualStrings("k1:alpha", col.got.items[0]);
    try std.testing.expectEqualStrings("k2:beta-payload", col.got.items[1]);
    try std.testing.expectEqualStrings("k3:gamma-tail", col.got.items[2]);

    // Truncated stream MUST fail closed in `finish()`.
    var trunc = StreamingPartScanner.init(a, &refs);
    defer trunc.deinit();
    var col2 = Collect{ .alloc = a };
    defer {
        for (col2.got.items) |s| a.free(s);
        col2.got.deinit(a);
    }
    try trunc.feedChunk(0, part[0 .. b1.len + 10], &col2, Collect.onEnt);
    try std.testing.expectError(error.CorruptBodyBlock, trunc.finish());
}

