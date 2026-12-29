//! Shard Snapshot Streaming, Follower Install, Staging & Peer Control RPCs.
//!
//! Uses unified bounded-RAM `<= 4 MiB` chunked snapshot streaming (`snapshot_stream.zig`:
//! `"SNOP"`/`"SNCH"`/`"SNCL"` pull & `"SNPB"`/`"SNPC"`/`"SNPF"` push) across follower
//! snapshot install (`handleFollowerInstall`), fenced recovery (`recoverFencedShard`),
//! rebalance (`ensureShardSnapshotOnNode`), and online
//! split/merge (`pullShardSnapshotToDir`, `stageStagedDirOnVoters`).
const std = @import("std");
const A = std.mem.Allocator;
const t = @import("../consensus/types.zig");
const hlc = @import("../journal/hlc.zig");
const codec = @import("../codec.zig");
const raft_host = @import("../host/raft_host.zig");
const meta_state = @import("meta_state.zig");
const shard_engine = @import("../shard/shard_engine.zig");
const ShardEngine = shard_engine.ShardEngine;
const StagedPartSpec = shard_engine.StagedPartSpec;
const shard_state = @import("../shard/shard_state.zig");
const IncomingReverseEdge = @import("../shard/shard_indexer.zig").IncomingReverseEdge;
const shard_codec = @import("shard_codec.zig");
const ShardWorker = @import("shard_worker.zig").ShardWorker;
const schema_def = @import("schema_def.zig");
const source_schema = @import("../source/schema.zig");
const LaneLimits = @import("../native/lane.zig").Limits;
const cluster_control = @import("cluster_control.zig");
const cluster_collections = @import("cluster_collections.zig");
const cluster_iam = @import("cluster_iam.zig");
const cluster_admin_obs = @import("cluster_admin_obs.zig");
const cluster_backup = @import("cluster_backup.zig");
const cluster_lifecycle = @import("cluster_lifecycle.zig");
const cluster_ingest = @import("cluster_ingest.zig");
const reverse_coordinator = @import("reverse_coordinator.zig");
const snapshot_stream = @import("snapshot_stream.zig");
const node_components = @import("node_components.zig");
const cluster_node = @import("cluster_node.zig");
const ClusterNode = cluster_node.ClusterNode;

comptime {
    // Keep `PeerRpc.isNonLeafShardSnapshot` in exact lockstep with `PullMode.quiesced`.
    std.debug.assert(@intFromEnum(snapshot_stream.PullMode.quiesced) == 2);
}

pub fn unmountLocalShard(self: *ClusterNode, shard_id: u64) void {
    unmountLocalShardWithMeta(self, shard_id, null);
}

fn unmountLocalShardWithMeta(self: *ClusterNode, shard_id: u64, inline_meta_snap: ?[]const u8) void {
    const gid = raft_host.shardGroup(shard_id);
    var removed_worker: ?*ShardWorker = null;
    self.install.install_lock.lockUncancelable(self.io);
    {
        {
            self.raft_lock.lockUncancelable(self.io);
            defer self.raft_lock.unlock(self.io);
            if (self.local_shards.fetchRemove(shard_id)) |kv| {
                removed_worker = kv.value;
                self.rebalancePerShardLanesLocked();
            }
            self.raft_host.removeGroup(gid) catch |err| {
                if (err == error.NoSpaceLeft) self.disk_guard.tripEnospc();
                _ = self.raft_host.detachGroupMemory(gid);
                self.install.recordPendingWalTombstone(self.allocator, gid);
                std.log.warn("ClusterNode unmount shard={d} WAL tombstone failed (queued for retry): {s}", .{ shard_id, @errorName(err) });
            };
            self.refreshRouteCacheLocked();
        }
        self.leader_lock.lockUncancelable(self.io);
        _ = self.shard_leaders.remove(shard_id);
        self.leader_lock.unlock(self.io);
        // Immediately evict any idle page cursors pinning this unmounted shard so
        // retirement does not wait for the 5-minute cursor TTL, and clear any stale
        // `unacked_origins` belonging to the unmounted shard (`ZS-371`).
        self.page_store.evictShard(shard_id);
        reverse_coordinator.purgeOriginsUpTo(self, shard_id, std.math.maxInt(u64));
        if (removed_worker) |w| {
            // Wake any in-flight `waitClosed` reader immediately with `error.ShardNotLocal`.
            w.markUnmounted();
            w.waitApplyIdle();
            w.lock.lockUncancelable(self.io);
            w.indexer.releaseUnits();
            w.lock.unlock(self.io);

            // Rename `shards/shard-<id>` -> `shards/retired-<id>-<seq>` so immediate
            // remount of `shard_id` never clobbers open fds/mmaps while any last reader
            // finishes; deleted automatically as soon as `w.refs == 0`.
            const seq = self.retired.nextDirSeq();
            var old_buf: [64]u8 = undefined;
            var new_buf: [96]u8 = undefined;
            const old_path = std.fmt.bufPrint(&old_buf, "shards/shard-{d}", .{shard_id}) catch unreachable;
            const new_path = std.fmt.bufPrint(&new_buf, "shards/retired-{d}-{d}", .{ shard_id, seq }) catch unreachable;
            var renamed_path: ?[]const u8 = null;
            if (self.dir.rename(old_path, self.dir, new_path, self.io)) |_| {
                renamed_path = new_path;
            } else |err| switch (err) {
                error.FileNotFound => {},
                else => std.log.warn("ClusterNode unmount rename {s} -> {s} failed: {s}", .{ old_path, new_path, @errorName(err) }),
            }

            // `registerMountedLocalShard` pre-reserved capacity in `self.retired`, and
            // `RetiredShard.init` stores `renamed_path` inline with zero heap allocation.
            self.retired.pushAssumeCapacity(self.io, node_components.RetiredShard.init(w, renamed_path));
        }
    }
    self.install.install_lock.unlock(self.io);
    if (removed_worker) |w| {
        // Drop the mounted-owner reference (`local_shards`). If no concurrent reader
        // holds `w`, `refs` reaches `0` immediately and `reapRetiredShards()` frees
        // RAM, closes FDs, and deletes `shards/retired-<id>-<seq>` right away.
        self.releaseShardWorker(w);
    }
    self.reapRetiredShards();
    if (inline_meta_snap) |snap| {
        _ = cluster_control.adoptMetaSnapshot(self, snap) catch |err| {
            std.log.warn("ClusterNode unmount adoptMetaSnapshot failed (will reconcile): {s}", .{@errorName(err)});
            self.install.meta_reconcile_needed.store(true, .release);
        };
    } else {
        _ = cluster_control.syncMetaFromLeader(self);
    }
    cluster_control.saveMetaCheckpointBestEffort(self);
}

fn readStageMetaFileAlloc(a: A, sio: std.Io, dir: std.Io.Dir, name: []const u8) ![]u8 {
    const f = try dir.openFile(sio, name, .{ .mode = .read_only });
    defer f.close(sio);
    const sz = (try f.stat(sio)).size;
    if (sz == 0) return a.alloc(u8, 0);
    if (sz > 128 * 1024 * 1024) return error.CorruptShardCheckpoint;
    const buf = try a.alloc(u8, @intCast(sz));
    errdefer {
        std.crypto.secureZero(u8, buf);
        a.free(buf);
    }
    if (try f.readPositionalAll(sio, buf, 0) != buf.len) return error.CorruptShardCheckpoint;
    return buf;
}

const DecodedStageMeta = struct {
    schema: *source_schema.Schema,
    /// Backing buffer for zero-copy string slices inside `rev_edges` (`decodeReverseBatch`).
    rev_bytes: []u8,
    rev_edges: []const IncomingReverseEdge,

    fn deinit(self: *DecodedStageMeta, a: A) void {
        self.schema.release();
        if (self.rev_edges.len != 0) a.free(self.rev_edges);
        if (self.rev_bytes.len != 0) {
            std.crypto.secureZero(u8, self.rev_bytes);
            a.free(self.rev_bytes);
        }
        self.* = undefined;
    }
};

fn decodeStagedSchemaAndReverse(
    self: *ClusterNode,
    stage_dir: std.Io.Dir,
    shard_id: u64,
    expected_kind: ?[]const u8,
) !DecodedStageMeta {
    const sio = self.storageIo();
    const schema_bytes = try readStageMetaFileAlloc(self.allocator, sio, stage_dir, "schema.bin");
    defer {
        std.crypto.secureZero(u8, schema_bytes);
        self.allocator.free(schema_bytes);
    }
    const target_schema: *source_schema.Schema = try schema_def.Definition.decodeSingleSchema(self.native_env, schema_bytes, self.plan.providers);
    errdefer target_schema.release();
    if (expected_kind) |ek| {
        if (!std.mem.eql(u8, target_schema.kind, ek)) return error.WrongEntityKind;
    }

    const rev_bytes = try readStageMetaFileAlloc(self.allocator, sio, stage_dir, "reverse.bin");
    errdefer {
        std.crypto.secureZero(u8, rev_bytes);
        self.allocator.free(rev_bytes);
    }
    const rev_edges: []const IncomingReverseEdge = blk_rev: {
        if (rev_bytes.len == 0) break :blk_rev &.{};
        const dec = try shard_codec.decodeReverseBatch(self.allocator, rev_bytes);
        if (dec.shard_id != shard_id) {
            self.allocator.free(dec.edges);
            return error.WrongShardCheckpoint;
        }
        break :blk_rev dec.edges;
    };
    return .{ .schema = target_schema, .rev_bytes = rev_bytes, .rev_edges = rev_edges };
}

pub fn createIsolatedStageDir(self: *ClusterNode, prefix: []const u8, rel_buf: *[96]u8) !struct { dir: std.Io.Dir, rel: []const u8 } {
    var nonce: [16]u8 = undefined;
    try self.io.randomSecure(&nonce);
    const rel = std.fmt.bufPrint(rel_buf, "{s}/{s}-{s}", .{
        snapshot_stream.stage_root_name,
        prefix,
        std.fmt.bytesToHex(nonce, .lower),
    }) catch unreachable;
    const dir = try self.dir.createDirPathOpen(self.io, rel, .{});
    return .{ .dir = dir, .rel = rel };
}

/// Stream a shard snapshot from any live owner (local or remote `"SNOP"`/`"SNCH"`/`"SNCL"`)
/// and install it on `target_node` with authoritative `voters` in bounded `<= 4 MiB` chunks.
pub fn ensureShardSnapshotOnNode(self: *ClusterNode, shard_id: u64, target_node: t.NodeId) !void {
    var kind_copy: []u8 = &.{};
    var range_first: u64 = 0;
    var range_last: u64 = 0;
    var voters_copy: []t.NodeId = &.{};
    var local_w: ?*ShardWorker = null;
    defer {
        if (kind_copy.len != 0) self.allocator.free(kind_copy);
        if (voters_copy.len != 0) self.allocator.free(voters_copy);
    }
    {
        self.raft_lock.lockUncancelable(self.io);
        defer self.raft_lock.unlock(self.io);
        const p = self.meta.placements.get(shard_id) orelse return error.UnknownSourceScope;
        kind_copy = try self.allocator.dupe(u8, p.kind);
        range_first = p.range_first;
        range_last = p.range_last;
        voters_copy = try self.allocator.dupe(t.NodeId, p.voters);
        local_w = self.retainLocalShardLocked(shard_id);
    }
    defer if (local_w) |w| self.releaseShardWorker(w);

    if (local_w) |w| {
        if (target_node == self.node_id) {
            return;
        }
        const sess = try snapshot_stream.openLocalPullSession(self, w, .shard, 0);
        defer sess.release(self);
        try snapshot_stream.pushPullSessionToPeer(self, sess, shard_id, kind_copy, range_first, range_last, voters_copy, target_node);
        return;
    }

    var rel_buf: [96]u8 = undefined;
    var stage = try createIsolatedStageDir(self, "ensure-pull", &rel_buf);
    defer {
        stage.dir.close(self.io);
        self.dir.deleteTree(self.io, stage.rel) catch {};
    }
    var pulled: ?snapshot_stream.PulledStageMeta = null;
    defer if (pulled) |*pm| pm.deinit(self.allocator);
    for (voters_copy) |v| {
        if (v == self.node_id) continue;
        if (snapshot_stream.pullRemoteToStageDir(self, self.allocator, v, shard_id, .shard, 0, 0, stage.dir, 20 * std.time.ns_per_s, null, null)) |pm| {
            pulled = pm;
            break;
        } else |_| {}
    }
    const pm = pulled orelse return error.ShardUnavailable;
    if (target_node == self.node_id) {
        try installStagedRebalancedShardDir(self, stage.dir, shard_id, kind_copy, range_first, range_last, voters_copy, pm.parts);
    } else {
        try snapshot_stream.pushStagedDirToNode(self, stage.dir, shard_id, kind_copy, range_first, range_last, voters_copy, pm.parts, false, target_node);
    }
}

pub fn handleFollowerInstall(self: *ClusterNode, pi: raft_host.PendingInstall) void {
    var install_completed = false;
    defer if (!install_completed) {
        var need_wake = false;
        self.raft_lock.lockUncancelable(self.io);
        self.raft_host.abortInstall(pi.group, pi.snapshot.index);
        need_wake = self.raft_host.committed.items.len != 0 or
            self.raft_host.pending_persists.items.len != 0 or
            self.raft_host.outbox.items.len != 0;
        self.raft_cond.broadcast(self.io);
        self.raft_lock.unlock(self.io);
        if (need_wake) {
            self.queue_lock.lockUncancelable(self.io);
            self.raft_wakeup_requested = true;
            self.queue_cond.broadcast(self.io);
            self.queue_lock.unlock(self.io);
        }
    };
    if (pi.from_leader == 0 or pi.from_leader == self.node_id) return;

    if (pi.group == t.meta_group) {
        {
            self.raft_lock.lockUncancelable(self.io);
            defer self.raft_lock.unlock(self.io);
            if (self.raft_host.isLeader(t.meta_group)) return;
        }
        var req_w = codec.Writer{ .allocator = self.allocator };
        defer req_w.deinit();
        req_w.bytes.appendSlice(self.allocator, "PULL") catch return;
        req_w.int(u64, pi.group) catch return;

        const bundle = self.rpc.call(pi.from_leader, .shard_snapshot, req_w.bytes.items, 10 * std.time.ns_per_s) catch |err| {
            std.log.warn("ClusterNode follower meta snapshot pull from={d} failed: {s}", .{ pi.from_leader, @errorName(err) });
            return;
        };
        defer self.allocator.free(bundle);

        var restored = meta_state.MetaState.decodeSnapshot(self.allocator, bundle) catch return;
        const pre_ok: bool = blk_pre: {
            self.raft_lock.lockUncancelable(self.io);
            defer self.raft_lock.unlock(self.io);
            if (self.raft_host.isLeader(t.meta_group)) break :blk_pre false;
            var min_idx = @max(pi.snapshot.index, self.meta.applied_index);
            if (self.raft_host.groups.get(t.meta_group)) |rep| {
                min_idx = @max(min_idx, rep.core.hard.commit);
            }
            break :blk_pre restored.applied_index >= min_idx;
        };
        if (!pre_ok) {
            restored.deinit();
            return;
        }
        // Durably persist `meta.ckpt` BEFORE committing the WAL snapshot and replacing
        // in-memory `self.meta`.
        self.writeMetaCheckpointAtomic(bundle, restored.applied_index) catch |err| {
            if (err == error.NoSpaceLeft) self.disk_guard.tripEnospc();
            std.log.warn("ClusterNode follower meta checkpoint write failed: {s}", .{@errorName(err)});
            restored.deinit();
            return;
        };
        {
            self.raft_lock.lockUncancelable(self.io);
            defer self.raft_lock.unlock(self.io);
            if (self.raft_host.isLeader(t.meta_group)) {
                restored.deinit();
                return;
            }
            var min_idx = @max(pi.snapshot.index, self.meta.applied_index);
            if (self.raft_host.groups.get(t.meta_group)) |rep| {
                min_idx = @max(min_idx, rep.core.hard.commit);
            }
            if (restored.applied_index < min_idx) {
                restored.deinit();
                return;
            }
            // Commit WAL snapshot install BEFORE mutating in-memory `self.meta` so a
            // WAL persistence failure (`ENOSPC`/EIO) leaves `self.meta` and Raft state
            // atomically aligned for `abortInstall` + leader retry.
            self.raft_host.completeInstall(pi.group, pi.snapshot.index) catch |err| {
                if (err == error.NoSpaceLeft) self.disk_guard.tripEnospc();
                std.log.warn("ClusterNode follower meta completeInstall failed (aborting meta swap): {s}", .{@errorName(err)});
                restored.deinit();
                return;
            };
            install_completed = true;
            self.meta.deinit();
            self.meta = restored;
            self.refreshRouteCacheLocked();
            self.raft_cond.broadcast(self.io);
        }
        cluster_control.syncSchemasFromMeta(self) catch |err| {
            std.log.warn("ClusterNode follower meta install schema sync failed (will retry): {s}", .{@errorName(err)});
            self.install.meta_reconcile_needed.store(true, .release);
        };
        self.syncLocalKeyringFromMeta() catch |err| {
            std.log.warn("ClusterNode follower meta install keyring sync failed (will retry): {s}", .{@errorName(err)});
            self.install.meta_reconcile_needed.store(true, .release);
        };
        cluster_iam.syncIamFromMeta(self);
        reverse_coordinator.purgeDroppedKindsFromMeta(self);
        self.scheduleReconcileLocalShards();
        return;
    }

    // Stream shard snapshot in `<= 4 MiB` chunks into an isolated staging directory.
    // Early-reject stale snapshots (`applied_index < max(pi.snapshot.index, local_applied)`)
    // and leader groups before downloading any `.brb` chunks.
    const sid = raft_host.groupScope(pi.group);
    var rel_buf: [96]u8 = undefined;
    var stage = createIsolatedStageDir(self, "follower", &rel_buf) catch return;
    defer {
        stage.dir.close(self.io);
        self.dir.deleteTree(self.io, stage.rel) catch {};
    }

    const AcceptCtx = struct { node: *ClusterNode, gid: t.GroupId, sid: u64, min_index: u64 };
    const accept_ctx = AcceptCtx{ .node = self, .gid = pi.group, .sid = sid, .min_index = pi.snapshot.index };
    const acceptFn = struct {
        fn check(ctx_ptr: *const anyopaque, app_idx: u64, _: u64, _: ?t.Configuration) anyerror!void {
            const c: *const AcceptCtx = @ptrCast(@alignCast(ctx_ptr));
            c.node.raft_lock.lockUncancelable(c.node.io);
            defer c.node.raft_lock.unlock(c.node.io);
            var min_idx = c.min_index;
            if (c.node.raft_host.groups.get(c.gid)) |rep| {
                if (rep.core.role == .leader) return error.StillLeader;
                min_idx = @max(min_idx, rep.core.hard.commit);
                min_idx = @max(min_idx, rep.applied_index);
            }
            if (c.node.local_shards.get(c.sid)) |lw| {
                min_idx = @max(min_idx, lw.currentAppliedIndex());
            }
            if (app_idx < min_idx) return error.StaleSnapshot;
        }
    }.check;

    var pulled = snapshot_stream.pullRemoteToStageDir(
        self,
        self.allocator,
        pi.from_leader,
        sid,
        .shard,
        0,
        0,
        stage.dir,
        15 * std.time.ns_per_s,
        &accept_ctx,
        acceptFn,
    ) catch |err| {
        std.log.warn("ClusterNode follower snapshot stream shard={d} from={d} failed: {s}", .{ sid, pi.from_leader, @errorName(err) });
        return;
    };
    defer pulled.deinit(self.allocator);

    var decoded = decodeStagedSchemaAndReverse(self, stage.dir, sid, null) catch return;
    defer decoded.deinit(self.allocator);

    // Pre-validate & transcode ALL `.brb` parts + `shard.ckpt` + `schema-<idx>.bin` inside
    // isolated `stage.dir` BEFORE mutating schema, live `w.engine`, or `shards/shard-<id>`.
    const prep = shard_engine.prepareStagedSnapshotDir(
        self.allocator,
        self.io,
        self.storageIo(),
        stage.dir,
        sid,
        pulled.parts,
        self.cipher_handle,
        null,
        null,
    ) catch |err| {
        std.log.warn("ClusterNode follower snapshot stage prep shard={d} failed: {s}", .{ sid, @errorName(err) });
        return;
    };
    if (prep.applied_index < pi.snapshot.index) {
        std.log.warn("ClusterNode follower snapshot shard={d} applied={d} < expected={d}", .{ sid, prep.applied_index, pi.snapshot.index });
        return;
    }
    shard_codec.writeShardSchemaForIndexWithCipher(self.allocator, self.io, stage.dir, prep.applied_index, decoded.schema, self.cipher_handle) catch return;

    self.install.install_lock.lockUncancelable(self.io);
    defer self.install.install_lock.unlock(self.io);

    const w: *ShardWorker = blk_w: {
        self.raft_lock.lockUncancelable(self.io);
        defer self.raft_lock.unlock(self.io);
        const lw = self.local_shards.get(sid) orelse {
            std.log.warn("ClusterNode follower snapshot install skipped for unmounted shard={d}", .{sid});
            return;
        };
        var min_idx = @max(pi.snapshot.index, lw.currentAppliedIndex());
        if (self.raft_host.groups.get(pi.group)) |rep| {
            if (rep.core.role == .leader) return;
            min_idx = @max(min_idx, rep.core.hard.commit);
            min_idx = @max(min_idx, rep.applied_index);
        }
        if (prep.applied_index < min_idx) {
            std.log.warn("ClusterNode follower snapshot shard={d} applied={d} < min_required={d}", .{ sid, prep.applied_index, min_idx });
            return;
        }
        break :blk_w lw.retain();
    };
    defer self.releaseShardWorker(w);

    const rcpt = w.hotReinstallFromStage(.{
        .stage_dir = stage.dir,
        .part_specs = pulled.parts,
        .target_schema = decoded.schema,
        .rev_edges = decoded.rev_edges,
        .body_part_bytes = self.plan.body_part_bytes,
        .keep_fenced_until_raft_align = true,
    }) catch |err| {
        std.log.warn("ClusterNode follower snapshot hot reinstall shard={d} err={s}", .{ sid, @errorName(err) });
        return;
    };
    if (rcpt.applied_index < pi.snapshot.index) {
        std.log.warn("ClusterNode follower snapshot shard={d} applied={d} < expected={d}", .{ sid, rcpt.applied_index, pi.snapshot.index });
        w.recordApplyFailure(error.StaleSnapshot);
        return;
    }
    cluster_control.replaceSchema(self, decoded.schema) catch |err| {
        std.log.warn("ClusterNode follower snapshot shard={d} replaceSchema failed: {s}", .{ sid, @errorName(err) });
        self.install.meta_reconcile_needed.store(true, .release);
        w.recordApplyFailure(err);
        return;
    };

    {
        self.raft_lock.lockUncancelable(self.io);
        defer self.raft_lock.unlock(self.io);
        const rep = self.raft_host.groups.get(pi.group) orelse {
            w.recordApplyFailure(error.UnknownGroup);
            return;
        };
        if (rep.core.role == .leader) {
            w.recordApplyFailure(error.StillLeader);
            return;
        }
        if (rcpt.applied_index < rep.core.hard.commit or rcpt.applied_index < rep.applied_index) {
            w.recordApplyFailure(error.StaleSnapshot);
            return;
        }
        if (self.raft_host.completeInstall(pi.group, pi.snapshot.index)) |_| {
            w.clearApplyFailureAfterRecovery();
            w.observePeerReverseAcked(rcpt.applied_index);
            install_completed = true;
        } else |err| {
            w.recordApplyFailure(err);
        }
        self.raft_cond.broadcast(self.io);
    }
    if (install_completed) {
        reverse_coordinator.purgeOriginsUpTo(self, sid, rcpt.applied_index);
        _ = self.raft_host.clock.observeCommitted(rcpt.closed_ts) catch |err| {
            std.log.warn("ClusterNode follower install shard={d} observeCommitted failed: {s}", .{ sid, @errorName(err) });
        };
        self.router.observeClosed(sid, rcpt.closed_ts) catch |err| {
            std.log.warn("ClusterNode follower install shard={d} observeClosed failed: {s}", .{ sid, @errorName(err) });
        };
        self.disk_guard.noteActivity();
    }
}

pub fn onPeerShardSnapshot(ptr: *anyopaque, a: A, _: t.NodeId, payload: []const u8) anyerror![]u8 {
    const self: *ClusterNode = @ptrCast(@alignCast(ptr));
    if (snapshot_stream.isSnapshotStreamRpc(payload)) {
        return snapshot_stream.handleSnapshotStreamRpc(self, a, payload);
    }
    if (payload.len == 5 and std.mem.eql(u8, payload, "DRAIN")) {
        try cluster_ingest.drainLocalIngestPipeline(self);
        return try a.alloc(u8, 0);
    }
    // Forwarded runtime collection mutation (`create_collection` / `drop_collection`) on Meta-Raft leader.
    if (payload.len >= 6 and std.mem.eql(u8, payload[0..4], "COLM")) {
        return cluster_collections.onPeerCollectionMutation(self, a, payload[4..]);
    }
    // Leader-only Group 0 `MetaState` pull (never serves stale non-leader MetaState).
    if (payload.len == 4 and std.mem.eql(u8, payload, "MPUL")) {
        self.raft_lock.lockUncancelable(self.io);
        defer self.raft_lock.unlock(self.io);
        if (!self.raft_host.isLeader(t.meta_group)) return error.NotLeader;
        return try self.meta.encodeSnapshot(a);
    }
    // Leader-only Group 0 live `(voters, learners)` query.
    if (payload.len == 4 and std.mem.eql(u8, payload, "MCFG")) {
        self.raft_lock.lockUncancelable(self.io);
        defer self.raft_lock.unlock(self.io);
        const rep = self.raft_host.groups.get(t.meta_group) orelse return error.NotLeader;
        if (rep.core.role != .leader) return error.NotLeader;
        var cw = codec.Writer{ .allocator = a };
        defer cw.deinit();
        try cw.int(u32, @intCast(rep.core.configuration.incoming.len));
        for (rep.core.configuration.incoming) |v| try cw.int(u64, v);
        try cw.int(u32, @intCast(rep.core.configuration.learners.len));
        for (rep.core.configuration.learners) |l| try cw.int(u64, l);
        return cw.bytes.toOwnedSlice(a);
    }
    // Unmount Group 0 on a node removed from both voters and learners.
    if (payload.len == 4 and std.mem.eql(u8, payload, "MUNM")) {
        self.raft_lock.lockUncancelable(self.io);
        const rm_res = self.raft_host.removeGroup(t.meta_group);
        if (rm_res) |_| {} else |err| {
            if (err == error.NoSpaceLeft) self.disk_guard.tripEnospc();
            _ = self.raft_host.detachGroupMemory(t.meta_group);
            self.install.recordPendingWalTombstone(self.allocator, t.meta_group);
        }
        self.raft_lock.unlock(self.io);
        try rm_res;
        cluster_control.syncMetaFromLeader(self);
        cluster_control.saveMetaCheckpointBestEffort(self);
        return try a.alloc(u8, 0);
    }
    // Query live Raft group leader ID.
    if (payload.len == 12 and std.mem.eql(u8, payload[0..4], "LDRQ")) {
        const gid = std.mem.readInt(u64, payload[4..12], .little);
        const ldr = blk: {
            self.raft_lock.lockUncancelable(self.io);
            defer self.raft_lock.unlock(self.io);
            break :blk self.raft_host.groupLeader(gid);
        };
        const out = try a.alloc(u8, 8);
        std.mem.writeInt(u64, out[0..8], ldr, .little);
        return out;
    }
    // Check whether `target_node` has caught up to leader's `commit` on `gid`.
    if (payload.len == 20 and std.mem.eql(u8, payload[0..4], "LCHK")) {
        const gid = std.mem.readInt(u64, payload[4..12], .little);
        const target_node = std.mem.readInt(u64, payload[12..20], .little);
        const caught: u8 = blk: {
            self.raft_lock.lockUncancelable(self.io);
            defer self.raft_lock.unlock(self.io);
            const rep = self.raft_host.groups.get(gid) orelse break :blk 0;
            if (rep.core.role != .leader) break :blk 0;
            if (target_node == self.node_id) break :blk 1;
            if (rep.core.progressFor(target_node)) |p| {
                break :blk @intFromBool(p.matched >= rep.core.hard.commit);
            }
            break :blk 0;
        };
        const out = try a.alloc(u8, 1);
        out[0] = caught;
        return out;
    }
    // Read-only bounded-chunk schema validation dry-run on one local shard (off-lock, `ZS-357`).
    // Wire: `"SCHV"[sid:u64][def_bytes:blob]` (legacy) OR
    //       `"SCHV"[sid:u64][def_bytes:blob][cursor:blob][since_applied:u64][since_hlc:u64][require_leader?:u8]`.
    // Reply: `[status:u8 (0=more, 1=done, 2=not_leader)][snap_applied:u64][snap_hlc:u64][next_cursor:blob]`.
    if (payload.len >= 4 and std.mem.eql(u8, payload[0..4], "SCHV")) {
        var sr = codec.Reader{ .bytes = payload[4..] };
        const sid = try sr.int(u64);
        const def_bytes = try sr.blob();
        var cursor_key: []const u8 = &.{};
        var since_applied: u64 = 0;
        var since_hlc: u64 = 0;
        var require_leader = false;
        if (sr.at < sr.bytes.len) {
            cursor_key = try sr.blob();
            since_applied = try sr.int(u64);
            since_hlc = try sr.int(u64);
            if (sr.at < sr.bytes.len) {
                require_leader = (try sr.int(u8)) != 0;
            }
        }
        try sr.end();
        var def = try schema_def.Definition.decode(self.native_env, def_bytes, self.plan.providers);
        defer def.deinit();
        const w = self.retainLocalShard(sid) orelse return error.ShardNotLocal;
        defer self.releaseShardWorker(w);
        if (require_leader) {
            waitLocalLeaderCaughtUp(self, sid, w, cursor_key.len == 0, 5 * std.time.ns_per_s) catch |err| switch (err) {
                error.NotLeader => {
                    var rw = codec.Writer{ .allocator = a };
                    errdefer rw.deinit();
                    try rw.int(u8, 2);
                    try rw.int(u64, 0);
                    try rw.int(u64, 0);
                    try rw.blob(&.{});
                    return rw.bytes.toOwnedSlice(a);
                },
                else => return err,
            };
        }
        var chunk = try w.validateSchemaChangeChunk(
            a,
            &def,
            cursor_key,
            since_applied,
            since_hlc,
            ShardWorker.default_schema_validate_chunk_docs,
            ShardWorker.default_schema_validate_chunk_ns,
        );
        defer chunk.deinit(a);
        if (require_leader and !w.is_leader_atomic.load(.acquire)) {
            var rw = codec.Writer{ .allocator = a };
            errdefer rw.deinit();
            try rw.int(u8, 2);
            try rw.int(u64, 0);
            try rw.int(u64, 0);
            try rw.blob(&.{});
            return rw.bytes.toOwnedSlice(a);
        }
        var rw = codec.Writer{ .allocator = a };
        errdefer rw.deinit();
        try rw.int(u8, @intFromBool(chunk.done));
        try rw.int(u64, chunk.snap_applied);
        try rw.int(u64, chunk.snap_hlc);
        try rw.blob(chunk.next_cursor);
        return rw.bytes.toOwnedSlice(a);
    }
    // Non-blocking schema-apply progress probe (`ZS-357`):
    // Wire: `"SCHS"[sid:u64][expected_fp:32B]`.
    // Reply: `[status:u8][is_leader:u8]` (never acquires `ShardWorker.lock` or `raft_lock`).
    if (payload.len == 4 + 8 + 32 and std.mem.eql(u8, payload[0..4], "SCHS")) {
        const sid = std.mem.readInt(u64, payload[4..12], .little);
        const expected_fp = payload[12..44].*;
        const w = self.retainLocalShardFast(sid) orelse return error.ShardNotLocal;
        defer self.releaseShardWorker(w);
        var st = w.schemaApplyStatus(expected_fp);
        if (st == .applied and !reverse_coordinator.isCheckpointSafe(self, sid, w.applied_index_atomic.load(.acquire))) {
            st = .pending;
        }
        const is_leader: u8 = @intFromBool(w.is_leader_atomic.load(.acquire));
        const out = try a.alloc(u8, 2);
        out[0] = @intFromEnum(st);
        out[1] = is_leader;
        return out;
    }
    // Refresh non-owner node's `self.schemas`, `self.meta`, `router` closed_ts
    // watermarks for newly cut-over shards, and `meta.ckpt` from Meta-Raft leader.
    // Inline `MetaState` snapshot makes `"SCHR"` a strict leaf on `rpc_exec` (zero `"MPUL"` RPC).
    if (payload.len >= 4 and std.mem.eql(u8, payload[0..4], "SCHR")) {
        var applied_inline_meta = false;
        if (payload.len > 4) {
            var sr = codec.Reader{ .bytes = payload[4..] };
            const n_closed = try sr.count(16);
            for (0..n_closed) |_| {
                const csid = try sr.int(u64);
                const cts = try sr.int(u64);
                _ = self.raft_host.clock.observeCommitted(cts) catch {};
                if (self.retainLocalShard(csid)) |w| {
                    defer self.releaseShardWorker(w);
                    self.router.observeClosed(csid, w.currentClosedTs()) catch {};
                } else {
                    self.router.observeClosed(csid, cts) catch {};
                }
            }
            if (sr.at < sr.bytes.len) {
                const snap_bytes = try sr.blob();
                try sr.end();
                _ = try cluster_control.adoptMetaSnapshot(self, snap_bytes);
                applied_inline_meta = true;
            } else {
                try sr.end();
            }
        }
        if (!applied_inline_meta) {
            _ = cluster_control.syncMetaFromLeader(self);
        }
        self.syncLocalKeyringFromMeta() catch |err| {
            std.log.warn("ClusterNode MSYN keyring sync failed (will retry): {s}", .{@errorName(err)});
            self.install.meta_reconcile_needed.store(true, .release);
        };
        try cluster_control.syncSchemasFromMeta(self);
        cluster_iam.syncIamFromMeta(self);
        reverse_coordinator.purgeDroppedKindsFromMeta(self);
        cluster_control.saveMetaCheckpointBestEffort(self);
        return try a.alloc(u8, 0);
    }
    // Advance local shard HLC clock & closed_ts watermark on a newly staged child voter.
    if (payload.len == 20 and std.mem.eql(u8, payload[0..4], "ADVT")) {
        const sid = std.mem.readInt(u64, payload[4..12], .little);
        const min_ts = std.mem.readInt(u64, payload[12..20], .little);
        _ = self.raft_host.clock.observeCommitted(min_ts) catch {};
        if (self.retainLocalShard(sid)) |w| {
            defer self.releaseShardWorker(w);
            w.advanceClosedTs(min_ts);
            self.router.observeClosed(sid, @max(min_ts, w.currentClosedTs())) catch {};
        } else {
            self.router.observeClosed(sid, min_ts) catch {};
        }
        return try a.alloc(u8, 0);
    }
    // Layout coordinator liveness probe (`4B "LLIV" + 16B task_id + 16B expected_boot`):
    // returns `"LIVE"` iff this node has the exact same boot ID and is actively running `task_id`.
    if (payload.len == 36 and std.mem.eql(u8, payload[0..4], "LLIV")) {
        const probe_task = payload[4..20].*;
        const probe_boot = payload[20..36].*;
        const is_live = std.mem.eql(u8, &self.boot, &probe_boot) and self.tasks.isLive(self.io, probe_task);
        return try a.dupe(u8, if (is_live) "LIVE" else "GONE");
    }
    // Set or clear per-shard topology write-freeze barrier under `raft_lock`
    // so `raftLoop` linearly observes the fence on every subsequent proposal pass.
    if (payload.len == 13 and std.mem.eql(u8, payload[0..4], "FRZE")) {
        const sid = std.mem.readInt(u64, payload[4..12], .little);
        const fenced = payload[12] != 0;
        var was_fenced = false;
        self.raft_lock.lockUncancelable(self.io);
        const maybe_w = self.local_shards.get(sid);
        if (maybe_w) |w| {
            if (fenced) {
                was_fenced = w.topology_fenced.swap(true, .acq_rel) or w.isDurablyFrozen();
            } else {
                w.setTopologyFenced(false);
            }
        }
        self.raft_lock.unlock(self.io);
        if (fenced and maybe_w == null) return error.ShardNotLocal;
        const out = try a.alloc(u8, 1);
        out[0] = @intFromBool(was_fenced);
        return out;
    }
    if (payload.len >= 4 and std.mem.eql(u8, payload[0..4], "CONF")) {
        var cr = codec.Reader{ .bytes = payload[4..] };
        const gid = try cr.int(u64);
        const nv = try cr.count(8);
        const voters = try a.alloc(t.NodeId, nv);
        defer a.free(voters);
        for (voters) |*v| v.* = try cr.int(u64);
        const nl = try cr.count(8);
        const learners = try a.alloc(t.NodeId, nl);
        defer a.free(learners);
        for (learners) |*l| l.* = try cr.int(u64);
        try cr.end();

        self.raft_lock.lockUncancelable(self.io);
        var converged: u8 = 0;
        var conf_err: ?anyerror = null;
        if (self.raft_host.groups.get(gid)) |rep| {
            if (rep.core.role == .leader) {
                if (rep.core.pending_configuration == null and
                    rep.core.configuration.outgoing.len == 0 and
                    std.mem.eql(u64, rep.core.configuration.incoming, voters) and
                    std.mem.eql(u64, rep.core.configuration.learners, learners))
                {
                    converged = 1;
                } else {
                    if (self.raft_host.configureGroup(gid, .{ .incoming = voters, .learners = learners })) |_| {
                        self.raft_cond.broadcast(self.io);
                    } else |err| {
                        conf_err = err;
                    }
                }
            }
        }
        self.raft_lock.unlock(self.io);
        if (conf_err) |err| return err;
        const out = try a.alloc(u8, 1);
        out[0] = converged;
        return out;
    }
    if (payload.len >= 12 and std.mem.eql(u8, payload[0..4], "UNMT")) {
        const sid = std.mem.readInt(u64, payload[4..12], .little);
        if (payload.len > 12) {
            var ur = codec.Reader{ .bytes = payload[12..] };
            const snap_bytes = try ur.blob();
            try ur.end();
            unmountLocalShardWithMeta(self, sid, snap_bytes);
        } else {
            unmountLocalShard(self, sid);
        }
        return try a.alloc(u8, 0);
    }
    if (cluster_backup.isBackupPeerRpc(payload)) {
        return cluster_backup.handlePeerBackupRpc(self, a, payload);
    }
    if (cluster_lifecycle.isLifecyclePeerRpc(payload)) {
        return cluster_lifecycle.handlePeerLifecycleRpc(self, a, payload);
    }
    if (cluster_admin_obs.isAdminObsPeerRpc(payload)) {
        return cluster_admin_obs.handlePeerAdminObsRpc(self, a, payload);
    }
    if (payload.len == 12 and std.mem.eql(u8, payload[0..4], "LEAD")) {
        const gid = std.mem.readInt(u64, payload[4..12], .little);
        self.raft_lock.lockUncancelable(self.io);
        var is_ldr: u8 = 0;
        var triggered = false;
        var lead_err: ?anyerror = null;
        if (self.raft_host.isLeader(gid)) {
            is_ldr = 1;
        } else if (self.raft_host.groups.get(gid)) |rep| {
            // Never trigger another election term while already campaigning.
            if (rep.core.role != .candidate) {
                if (self.raft_host.transferCampaign(gid)) |_| {
                    self.raft_cond.broadcast(self.io);
                    triggered = true;
                } else |err| {
                    lead_err = err;
                }
            }
        }
        self.raft_lock.unlock(self.io);
        if (lead_err) |err| return err;
        if (triggered) {
            self.queue_lock.lockUncancelable(self.io);
            self.raft_wakeup_requested = true;
            self.queue_cond.broadcast(self.io);
            self.queue_lock.unlock(self.io);
        }
        const out = try a.alloc(u8, 1);
        out[0] = is_ldr;
        return out;
    }
    if (payload.len >= 4 and std.mem.eql(u8, payload[0..4], "MMNT")) {
        var mr = codec.Reader{ .bytes = payload[4..] };
        const nv = try mr.count(8);
        const voters = try a.alloc(t.NodeId, nv);
        defer a.free(voters);
        for (voters) |*v| v.* = try mr.int(u64);
        const snap_bytes = try mr.blob();
        try mr.end();

        const restored = try meta_state.MetaState.decodeSnapshot(self.allocator, snap_bytes);
        {
            self.raft_lock.lockUncancelable(self.io);
            defer self.raft_lock.unlock(self.io);
            if (restored.applied_index > self.meta.applied_index) {
                self.meta.deinit();
                self.meta = restored;
                self.refreshRouteCacheLocked();
            } else {
                var discard = restored;
                discard.deinit();
            }
            if (!self.raft_host.groups.contains(t.meta_group)) {
                try self.raft_host.addGroup(t.meta_group, cluster_node.defaultGroupConfig(), .{ .incoming = voters }, null);
            }
            self.raft_cond.broadcast(self.io);
        }
        try cluster_control.syncSchemasFromMeta(self);
        self.syncLocalKeyringFromMeta() catch |err| {
            std.log.warn("ClusterNode MADD keyring sync failed (will retry): {s}", .{@errorName(err)});
            self.install.meta_reconcile_needed.store(true, .release);
        };
        cluster_iam.syncIamFromMeta(self);
        return try a.alloc(u8, 0);
    }
    // Leader-only Group 0 `MetaState` snapshot pull (data shards use chunked `SNOP`/`SNCH`/`SNCL`).
    if (payload.len >= 4 and std.mem.eql(u8, payload[0..4], "PULL")) {
        var pr = codec.Reader{ .bytes = payload[4..] };
        const gid = try pr.int(u64);
        try pr.end();
        if (gid != t.meta_group) return error.InvalidInput;
        self.raft_lock.lockUncancelable(self.io);
        defer self.raft_lock.unlock(self.io);
        if (!self.raft_host.isLeader(t.meta_group)) return error.NotLeader;
        return try self.meta.encodeSnapshot(a);
    }
    return error.InvalidInput;
}

/// Pre-validate, transcode, and install an isolated staged snapshot directory
/// (`schema.bin`, `state.ckpt`, `reverse.bin`, `part-<pid>.stage` written via `storageIo()`)
/// onto this node — hot-reinstalling if `shard_id` is already mounted or fresh-mounting
/// completely outside `raft_lock` before registration (`ZS-356`).
pub fn installStagedRebalancedShardDir(
    self: *ClusterNode,
    stage_dir: std.Io.Dir,
    shard_id: u64,
    kind: []const u8,
    range_first: u64,
    range_last: u64,
    voters: []const t.NodeId,
    part_specs: []const StagedPartSpec,
) !void {
    var decoded = try decodeStagedSchemaAndReverse(self, stage_dir, shard_id, kind);
    defer decoded.deinit(self.allocator);

    // Pre-validate & transcode all `.brb` parts + `shard.ckpt` + `schema-<idx>.bin`
    // inside isolated `stage_dir` BEFORE acquiring `install_lock` or touching live disk!
    const prep = try shard_engine.prepareStagedSnapshotDir(
        self.allocator,
        self.io,
        self.storageIo(),
        stage_dir,
        shard_id,
        part_specs,
        self.cipher_handle,
        null,
        null,
    );
    try shard_codec.writeShardSchemaForIndexWithCipher(self.allocator, self.io, stage_dir, prep.applied_index, decoded.schema, self.cipher_handle);

    // Serialize all local snapshot installs so concurrent RPCs cannot clobber `shards/shard-<id>`.
    self.install.install_lock.lockUncancelable(self.io);
    defer self.install.install_lock.unlock(self.io);

    const gid = raft_host.shardGroup(shard_id);
    const existing_worker: ?*ShardWorker = blk_ex: {
        self.raft_lock.lockUncancelable(self.io);
        defer self.raft_lock.unlock(self.io);
        const lw = self.local_shards.get(shard_id) orelse break :blk_ex null;
        // For live mounted shards (`!staged_pending_meta`), refuse leader clobbering or
        // stale applied_index regressions. Pre-cutover split/merge children (`staged_pending_meta`)
        // may legitimately refresh at `applied_index = 0` before cutover (`ZS-371`).
        if (!lw.staged_pending_meta) {
            if (self.raft_host.groups.get(gid)) |rep| {
                if (rep.core.role == .leader) return error.StillLeader;
                if (prep.applied_index < rep.core.hard.commit or prep.applied_index < rep.applied_index) {
                    return error.RecoverySnapshotStale;
                }
            }
            if (prep.applied_index < lw.currentAppliedIndex()) {
                return error.RecoverySnapshotStale;
            }
        }
        break :blk_ex lw.retain();
    };
    defer if (existing_worker) |w| self.releaseShardWorker(w);

    if (existing_worker) |w| {
        const rcpt = try w.hotReinstallFromStage(.{
            .stage_dir = stage_dir,
            .part_specs = part_specs,
            .target_schema = decoded.schema,
            .rev_edges = decoded.rev_edges,
            .body_part_bytes = self.plan.body_part_bytes,
            .rebind_range = .{ .kind = kind, .range_first = range_first, .range_last = range_last },
            .keep_fenced_until_raft_align = false,
        });
        try cluster_control.replaceSchema(self, decoded.schema);
        w.observePeerReverseAcked(rcpt.applied_index);
        reverse_coordinator.purgeOriginsUpTo(self, shard_id, rcpt.applied_index);
        _ = try self.raft_host.clock.observeCommitted(rcpt.closed_ts);
        try self.router.observeClosed(shard_id, rcpt.closed_ts);
        self.disk_guard.noteActivity();
        return;
    }
    try cluster_control.replaceSchema(self, decoded.schema);

    // Fresh mount: commit pre-validated files into `shards/shard-<id>`, build Core index +
    // cross-shard incoming reverse edges, and persist `BRIMAGE6` + `BRCSR002` + `shard.ckpt`
    // COMPLETELY OUTSIDE `raft_lock` BEFORE registering live in `local_shards` / `raft_host`!
    var name_buf: [64]u8 = undefined;
    const sub = std.fmt.bufPrint(&name_buf, "shards/shard-{d}", .{shard_id}) catch unreachable;
    var sdir = try self.dir.createDirPathOpen(self.io, sub, .{});
    var dir_transferred = false;
    errdefer if (!dir_transferred) sdir.close(self.io);

    sdir.deleteTree(self.io, "restart") catch {};
    try shard_engine.commitStagedSnapshotIntoShardDir(self.allocator, self.io, stage_dir, sdir, shard_id, part_specs);

    const lane_limits = LaneLimits{
        .heap = @max(self.plan.native_heap_bytes / 2, 16 * 1024 * 1024),
        .disk = self.plan.disk_limit_bytes,
        .mapping = self.plan.disk_limit_bytes,
    };
    const worker = try ShardWorker.openWithProvidersOpts(
        self.data_env,
        self.native_env,
        sdir,
        self.domain,
        shard_id,
        range_first,
        range_last,
        self.boot,
        decoded.schema,
        self.plan.providers,
        lane_limits,
        self.plan.body_part_bytes,
        .{ .auto_rebuild = false, .cipher_handle = self.cipher_handle },
    );
    errdefer if (!dir_transferred) worker.destroy();

    const per_shard_lanes: usize = @min(@max(self.plan.cpu_workers, 1), 4);
    worker.indexer.setIndexExecutor(self.work_exec, per_shard_lanes);
    try worker.rebuildIndexFromBodyStoreWithReverse(decoded.rev_edges);
    _ = try worker.saveCheckpointDiskWithFence(null);
    const installed_ts = worker.currentClosedTs();

    const eff_voters: []const t.NodeId = if (voters.len != 0) voters else &[_]t.NodeId{self.node_id};
    {
        self.raft_lock.lockUncancelable(self.io);
        defer self.raft_lock.unlock(self.io);
        const already_owned = if (self.meta.placements.get(shard_id)) |p| t.has(p.voters, self.node_id) else false;
        var preserved_hard: ?@import("../journal/shared_wal.zig").RecoveredGroup = null;
        defer if (preserved_hard) |*ph| ph.deinit(self.allocator);
        var clear_boot_wal = false;
        if (!self.raft_host.groups.contains(gid)) {
            if (self.install.pending_wal_tombstones.contains(gid)) {
                _ = self.raft_host.wal.resetGroup(gid) catch |err| {
                    if (err == error.NoSpaceLeft) self.disk_guard.tripEnospc();
                    return err;
                };
                _ = self.install.pending_wal_tombstones.remove(gid);
            }
            if (self.install.boot_unmounted_wal.getPtr(gid)) |old_rg| {
                if (already_owned and (old_rg.hard.term != 0 or old_rg.hard.vote != 0)) {
                    preserved_hard = .{
                        .group = gid,
                        .hard = .{ .term = old_rg.hard.term, .vote = old_rg.hard.vote, .commit = 0 },
                    };
                    clear_boot_wal = true;
                } else {
                    _ = self.raft_host.wal.resetGroup(gid) catch |err| {
                        if (err == error.NoSpaceLeft) self.disk_guard.tripEnospc();
                        return err;
                    };
                    if (self.install.boot_unmounted_wal.fetchRemove(gid)) |kv| {
                        var rem = kv.value;
                        rem.deinit(self.allocator);
                    }
                }
            } else if (!already_owned) {
                _ = self.raft_host.wal.resetGroup(gid) catch |err| {
                    if (err == error.NoSpaceLeft) self.disk_guard.tripEnospc();
                    return err;
                };
            }
        }
        worker.staged_pending_meta = !already_owned;
        worker.staged_meta_topology_epoch = self.meta.topology_epoch;
        worker.staged_at_ns = if (!already_owned) std.Io.Clock.awake.now(self.io).nanoseconds else 0;
        try self.registerMountedLocalShard(shard_id, eff_voters, worker, if (preserved_hard) |*ph| ph else null, &dir_transferred);
        if (clear_boot_wal) {
            if (self.install.boot_unmounted_wal.fetchRemove(gid)) |kv| {
                var rem = kv.value;
                rem.deinit(self.allocator);
            }
        }
        self.refreshRouteCacheLocked();
    }
    _ = try self.raft_host.clock.observeCommitted(installed_ts);
    try self.router.observeClosed(shard_id, installed_ts);
    cluster_control.saveMetaCheckpointBestEffort(self);
}

/// Stream a warm (`.shard`) or durably-frozen quiesced (`.quiesced`) shard snapshot
/// from the live leader / voter into isolated `stage_dir` in `<= 4 MiB` chunks.
pub fn pullShardSnapshotToDir(
    self: *ClusterNode,
    shard_id: u64,
    voters: []const t.NodeId,
    mode: snapshot_stream.PullMode,
    min_freeze_index: u64,
    ignore_target_shard: u64,
    stage_dir: std.Io.Dir,
    timeout_ns: u64,
) !snapshot_stream.PulledStageMeta {
    const deadline = std.Io.Clock.awake.now(self.io).nanoseconds + @as(i96, @intCast(timeout_ns));
    while (true) {
        if (self.stopping.load(.acquire)) return error.NodeStopped;
        const leader = cluster_control.resolveLiveShardLeader(self, shard_id, voters);
        var cands: std.ArrayList(t.NodeId) = .empty;
        defer cands.deinit(self.allocator);
        if (leader != 0) try cands.append(self.allocator, leader);
        for (voters) |v| {
            if (!t.has(cands.items, v)) try cands.append(self.allocator, v);
        }

        for (cands.items) |nid| {
            const now = std.Io.Clock.awake.now(self.io).nanoseconds;
            if (now >= deadline) return error.DeadlineExceeded;
            const rem_ns: u64 = @intCast(deadline - now);
            if (nid == self.node_id) {
                if (mode == .quiesced) {
                    const w = quiesceLocalShardForPull(self, shard_id, min_freeze_index, ignore_target_shard, @min(rem_ns, 5 * std.time.ns_per_s)) catch |err| switch (err) {
                        error.NotLeader, error.ShardNotLocal => continue,
                        else => return err,
                    };
                    defer self.releaseShardWorker(w);
                    return snapshot_stream.exportLocalToStageDir(self, self.allocator, w, .quiesced, min_freeze_index, stage_dir);
                } else {
                    if (self.retainLocalShard(shard_id)) |w| {
                        defer self.releaseShardWorker(w);
                        w.waitApplyIdle();
                        return snapshot_stream.exportLocalToStageDir(self, self.allocator, w, .shard, 0, stage_dir) catch |err| {
                            if (err == error.OutOfMemory) return err;
                            continue;
                        };
                    }
                }
            } else {
                const max_to: u64 = if (mode == .quiesced) 15 * std.time.ns_per_s else 20 * std.time.ns_per_s;
                const rpc_to: u64 = @min(rem_ns, max_to);
                if (snapshot_stream.pullRemoteToStageDir(self, self.allocator, nid, shard_id, mode, min_freeze_index, ignore_target_shard, stage_dir, rpc_to, null, null)) |pm| {
                    return pm;
                } else |err| {
                    if (mode == .quiesced and err == error.ReverseBackpressure) return err;
                }
            }
        }

        if (mode != .quiesced) return error.ShardUnavailable;
        const now2 = std.Io.Clock.awake.now(self.io).nanoseconds;
        if (now2 >= deadline) return error.ShardUnavailable;
        const wait_ns: u64 = @min(@as(u64, @intCast(deadline - now2)), 25 * std.time.ns_per_ms);
        self.raft_lock.lockUncancelable(self.io);
        if (!self.stopping.load(.acquire)) {
            self.raft_cond.waitTimeout(self.io, &self.raft_lock, .{
                .duration = .{ .raw = .fromNanoseconds(@intCast(wait_ns)), .clock = .awake },
            }) catch {};
        }
        self.raft_lock.unlock(self.io);
    }
}

/// Enable or disable the per-shard topology write-freeze barrier across all `voters`.
/// Enabling (`enable == true`) requires acknowledgement from EVERY voter so no
/// unfrozen voter can win an election and accept mutations during Phase 2 cutover;
/// on partial failure, rolls back ONLY voters newly fenced by this call (preserving any
/// pre-existing volatile or durable cutover fence, `ZS-318`/`ZS-386`).
/// Disabling (`enable == false`) is best-effort across every voter for rollback hygiene.
pub fn setShardFreezeOnVoters(self: *ClusterNode, shard_id: u64, voters: []const t.NodeId, enable: bool) !void {
    var req: [13]u8 = undefined;
    @memcpy(req[0..4], "FRZE");
    std.mem.writeInt(u64, req[4..12], shard_id, .little);
    req[12] = @intFromBool(enable);

    var newly_frozen_buf: [16]t.NodeId = undefined;
    var newly_frozen_len: usize = 0;
    var first_unfreeze_err: ?anyerror = null;

    for (voters) |nid| {
        if (nid == self.node_id) {
            var was_fenced = false;
            self.raft_lock.lockUncancelable(self.io);
            const maybe_w = self.local_shards.get(shard_id);
            if (maybe_w) |w| {
                if (enable) {
                    was_fenced = w.topology_fenced.swap(true, .acq_rel) or w.isDurablyFrozen();
                } else {
                    w.setTopologyFenced(false);
                }
            }
            self.raft_lock.unlock(self.io);
            if (enable and maybe_w == null) {
                if (newly_frozen_len != 0) {
                    setShardFreezeOnVoters(self, shard_id, newly_frozen_buf[0..newly_frozen_len], false) catch |rb_err| {
                        std.log.warn("ClusterNode shard={d} freeze rollback failed (will reconcile): {s}", .{ shard_id, @errorName(rb_err) });
                        self.install.meta_reconcile_needed.store(true, .release);
                    };
                }
                return error.ShardNotLocal;
            }
            if (enable and !was_fenced and newly_frozen_len < newly_frozen_buf.len) {
                newly_frozen_buf[newly_frozen_len] = nid;
                newly_frozen_len += 1;
            }
        } else {
            if (self.rpc.call(nid, .shard_snapshot, &req, 5 * std.time.ns_per_s)) |rep| {
                const was_fenced = (rep.len >= 1 and rep[0] != 0);
                self.allocator.free(rep);
                if (enable and !was_fenced and newly_frozen_len < newly_frozen_buf.len) {
                    newly_frozen_buf[newly_frozen_len] = nid;
                    newly_frozen_len += 1;
                }
            } else |err| {
                if (enable) {
                    if (newly_frozen_len != 0) {
                        setShardFreezeOnVoters(self, shard_id, newly_frozen_buf[0..newly_frozen_len], false) catch |rb_err| {
                            std.log.warn("ClusterNode shard={d} freeze rollback failed (will reconcile): {s}", .{ shard_id, @errorName(rb_err) });
                            self.install.meta_reconcile_needed.store(true, .release);
                        };
                    }
                    return err;
                } else if (first_unfreeze_err == null) {
                    first_unfreeze_err = err;
                }
            }
        }
    }
    if (!enable) {
        if (first_unfreeze_err) |e| return e;
    }
}

/// Commit a durable replicated `BRSHDFRZ` freeze/unfreeze barrier through `shard_id`'s
/// majority-backed Shard-Raft leader, returning the committed Raft log index `F`.
/// Provides both crash-persistent fencing across restarts and a linearized quorum
/// barrier preventing stale deposed-leader exports.
pub fn commitDurableFreezeBarrier(
    self: *ClusterNode,
    shard_id: u64,
    frozen: bool,
    fence_epoch: u64,
    timeout_ns: u64,
) !u64 {
    const buf = try shard_codec.encodeFreezeBarrier(self.allocator, shard_id, frozen, fence_epoch);
    defer buf.release();
    var outcomes: std.ArrayList(shard_state.ItemOutcome) = .empty;
    defer outcomes.deinit(self.allocator);
    _ = try self.submitToShardLeader(shard_id, buf, timeout_ns, &outcomes);
    if (outcomes.items.len == 0) return error.ShardUnavailable;
    return outcomes.items[0].shard_index;
}

/// Verify `shard_id` is currently the Shard-Raft leader on this node and, when
/// `wait_commit` is true, wait until all committed/log-tail entries have been handed
/// off to `ShardWorker` so Phase 1b schema validation never misses leader commits (`ZS-357`).
pub fn waitLocalLeaderCaughtUp(
    self: *ClusterNode,
    shard_id: u64,
    w: *ShardWorker,
    wait_commit: bool,
    timeout_ns: u64,
) !void {
    if (!wait_commit) {
        if (!w.is_leader_atomic.load(.acquire)) return error.NotLeader;
        return;
    }

    const gid = raft_host.shardGroup(shard_id);
    const deadline = std.Io.Clock.awake.now(self.io).nanoseconds + @as(i96, @intCast(timeout_ns));

    self.queue_lock.lockUncancelable(self.io);
    self.rev_flush_requested = true;
    self.queue_cond.broadcast(self.io);
    self.queue_lock.unlock(self.io);

    while (true) {
        if (self.stopping.load(.acquire)) return error.NodeStopped;
        var caught_up = false;
        {
            self.raft_lock.lockUncancelable(self.io);
            defer self.raft_lock.unlock(self.io);
            const slot = self.raft_host.groups.get(gid) orelse return error.ShardNotLocal;
            if (slot.core.role != .leader) return error.NotLeader;
            if (slot.core.applied >= slot.core.hard.commit and slot.core.applied >= slot.core.log.last()) {
                caught_up = true;
            } else {
                const now = std.Io.Clock.awake.now(self.io).nanoseconds;
                if (now >= deadline) return error.ShardUnavailable;
                const rem: u64 = @min(@as(u64, @intCast(deadline - now)), 25 * std.time.ns_per_ms);
                self.raft_cond.waitTimeout(self.io, &self.raft_lock, .{
                    .duration = .{ .raw = .fromNanoseconds(@intCast(rem)), .clock = .awake },
                }) catch {};
            }
        }
        if (caught_up) break;
    }
    w.waitApplyIdle();
    if (!w.is_leader_atomic.load(.acquire)) return error.NotLeader;
}

/// Advance local HLC clocks and `closed_ts` watermarks across every voter of a
/// newly staged child shard (ensuring `child.closed_ts >= parent_closed_ts` even
/// on the Phase 2 fast path when `final.applied_index == warm.applied_index`).
pub fn advanceShardClockOnVoters(
    self: *ClusterNode,
    shard_id: u64,
    voters: []const t.NodeId,
    min_closed_ts: hlc.Timestamp,
) void {
    if (min_closed_ts == 0) return;
    _ = self.raft_host.clock.observeCommitted(min_closed_ts) catch {};
    self.router.observeClosed(shard_id, min_closed_ts) catch {};

    var req: [20]u8 = undefined;
    @memcpy(req[0..4], "ADVT");
    std.mem.writeInt(u64, req[4..12], shard_id, .little);
    std.mem.writeInt(u64, req[12..20], min_closed_ts, .little);

    for (voters) |nid| {
        if (nid == self.node_id) {
            if (self.retainLocalShard(shard_id)) |w| {
                defer self.releaseShardWorker(w);
                w.advanceClosedTs(min_closed_ts);
                self.router.observeClosed(shard_id, @max(min_closed_ts, w.currentClosedTs())) catch {};
            }
        } else {
            if (self.rpc.call(nid, .shard_snapshot, &req, 3 * std.time.ns_per_s)) |rep| {
                self.allocator.free(rep);
            } else |_| {}
        }
    }
}

/// Quiesce a durably frozen local leader shard past `min_freeze_index` (`BRSHDFRZ`)
/// and return a retained `*ShardWorker` ready for `snapshot_stream.openLocalPullSession`
/// (caller MUST release via `self.releaseShardWorker(w)`).
pub fn quiesceLocalShardForPull(self: *ClusterNode, shard_id: u64, min_freeze_index: u64, ignore_target_shard: u64, timeout_ns: u64) !*ShardWorker {
    const gid = raft_host.shardGroup(shard_id);
    const deadline = std.Io.Clock.awake.now(self.io).nanoseconds + @as(i96, @intCast(timeout_ns));

    const w: *ShardWorker = blk_w: {
        self.raft_lock.lockUncancelable(self.io);
        defer self.raft_lock.unlock(self.io);
        const found = self.local_shards.get(shard_id) orelse return error.ShardNotLocal;
        if (!found.isTopologyFenced()) return error.InvalidLayoutRequest;
        break :blk_w found.retain();
    };
    errdefer self.releaseShardWorker(w);

    // Wake `raftLoop` so any pre-freeze queued items drain immediately.
    self.queue_lock.lockUncancelable(self.io);
    self.rev_flush_requested = true;
    self.queue_cond.broadcast(self.io);
    self.queue_lock.unlock(self.io);

    var quiesced_log_last: u64 = 0;
    while (true) {
        if (self.stopping.load(.acquire)) return error.NodeStopped;
        if (!w.isTopologyFenced()) return error.InvalidLayoutRequest;

        var raft_ready = false;
        {
            self.raft_lock.lockUncancelable(self.io);
            defer self.raft_lock.unlock(self.io);
            const slot = self.raft_host.groups.get(gid) orelse return error.ShardNotLocal;
            if (slot.core.role != .leader) return error.NotLeader;

            var has_inflight = false;
            var wit = self.inflight_waiters.keyIterator();
            while (wit.next()) |wk| {
                if (wk.group == gid) {
                    has_inflight = true;
                    break;
                }
            }
            if (!has_inflight) {
                var rit = self.rev.inflight_local_revs.keyIterator();
                while (rit.next()) |rk| {
                    if (rk.group == gid) {
                        has_inflight = true;
                        break;
                    }
                }
            }
            if (!has_inflight and slot.core.applied >= min_freeze_index and slot.core.applied >= slot.core.log.last()) {
                quiesced_log_last = slot.core.log.last();
                raft_ready = true;
            }
        }

        if (raft_ready) {
            w.waitApplyIdle();
            if (w.applyFailure()) |ferr| return ferr;

            const durable_frozen_ok: bool = blk_df: {
                w.lock.lockUncancelable(self.io);
                defer w.lock.unlock(self.io);
                break :blk_df (w.engine.state.topology_frozen and w.engine.state.applied_index >= min_freeze_index);
            };
            if (durable_frozen_ok) {
                reverse_coordinator.flushBulkRemoteStage(self);
                self.queue_lock.lockUncancelable(self.io);
                self.rev_flush_requested = true;
                self.queue_cond.broadcast(self.io);
                self.queue_lock.unlock(self.io);

                // Gate split/merge retirement on `isQuiesceSafe` (zero `unacked_origins` and
                // zero `resync_pending` sourced from this retiring shard, ignoring only bounced
                // `retry_remote_revs` / `resync_pending` targeting a frozen merge sibling whose
                // `BodyStore` is being combined into the same target shard) so offline-target
                // reverse resyncs are never silently dropped when the shard unmounts (`ZS-387`).
                const applied_idx = w.currentAppliedIndex();
                if (!reverse_coordinator.isQuiesceSafe(self, shard_id, applied_idx, ignore_target_shard)) {
                    const now_q = std.Io.Clock.awake.now(self.io).nanoseconds;
                    if (now_q >= deadline) return error.ReverseBackpressure;
                    const wait_q: u64 = @min(@as(u64, @intCast(deadline - now_q)), 100 * std.time.ns_per_ms);
                    reverse_coordinator.waitQuiesceProgressTimeout(self, shard_id, applied_idx, ignore_target_shard, wait_q);
                    if (!reverse_coordinator.isQuiesceSafe(self, shard_id, applied_idx, ignore_target_shard)) {
                        continue;
                    }
                }
                reverse_coordinator.waitRemoteDrainTimeout(self, 500 * std.time.ns_per_ms);

                const still_quiesced: bool = blk_chk: {
                    self.raft_lock.lockUncancelable(self.io);
                    defer self.raft_lock.unlock(self.io);
                    const slot = self.raft_host.groups.get(gid) orelse return error.ShardNotLocal;
                    if (slot.core.role != .leader) return error.NotLeader;
                    if (!w.isTopologyFenced()) return error.InvalidLayoutRequest;
                    break :blk_chk (slot.core.applied >= min_freeze_index and
                        slot.core.applied >= slot.core.log.last() and
                        slot.core.log.last() == quiesced_log_last);
                };
                if (still_quiesced and reverse_coordinator.isQuiesceSafe(self, shard_id, applied_idx, ignore_target_shard)) return w;
            }
        }

        const now = std.Io.Clock.awake.now(self.io).nanoseconds;
        if (now >= deadline) return error.DeadlineExceeded;
        const rem: u64 = @min(@as(u64, @intCast(deadline - now)), 15 * std.time.ns_per_ms);
        self.raft_lock.lockUncancelable(self.io);
        if (!self.stopping.load(.acquire)) {
            self.raft_cond.waitTimeout(self.io, &self.raft_lock, .{
                .duration = .{ .raw = .fromNanoseconds(@intCast(rem)), .clock = .awake },
            }) catch {};
        }
        self.raft_lock.unlock(self.io);
    }
}

/// Stream a staged snapshot directory onto every voter in `voters` in `<= 4 MiB` chunks
/// and optionally nudge `voters[0]` to start its initial Shard-Raft election immediately.
pub fn stageStagedDirOnVoters(
    self: *ClusterNode,
    shard_id: u64,
    kind: []const u8,
    range_first: u64,
    range_last: u64,
    voters: []const t.NodeId,
    stage_dir: std.Io.Dir,
    parts: []const StagedPartSpec,
    parts_are_body_store: bool,
    nudge_election: bool,
) !void {
    for (voters) |nid| {
        try snapshot_stream.pushStagedDirToNode(
            self,
            stage_dir,
            shard_id,
            kind,
            range_first,
            range_last,
            voters,
            parts,
            parts_are_body_store,
            nid,
        );
    }
    if (nudge_election and voters.len > 1) {
        const gid = raft_host.shardGroup(shard_id);
        const first = voters[0];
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
}

/// Push a small `BRSHDW02` bundle (e.g. empty collection creation) onto every voter
/// via `stageStagedDirOnVoters` (single unified streaming path).
pub fn stageBundleOnVoters(
    self: *ClusterNode,
    shard_id: u64,
    kind: []const u8,
    range_first: u64,
    range_last: u64,
    voters: []const t.NodeId,
    bundle: []const u8,
    nudge_election: bool,
) !void {
    var rel_buf: [96]u8 = undefined;
    var stage = try createIsolatedStageDir(self, "stage-bundle", &rel_buf);
    defer {
        stage.dir.close(self.io);
        self.dir.deleteTree(self.io, stage.rel) catch {};
    }
    const parts = try snapshot_stream.unpackBundleToStageDir(self.allocator, self.storageIo(), stage.dir, shard_id, bundle);
    defer if (parts.len != 0) self.allocator.free(parts);
    try stageStagedDirOnVoters(self, shard_id, kind, range_first, range_last, voters, stage.dir, parts, false, nudge_election);
}

/// Wait until a staged child shard elects a live Shard-Raft leader across `voters`
/// and cache that leader hint in `self.shard_leaders`.
pub fn awaitShardLeader(self: *ClusterNode, shard_id: u64, voters: []const t.NodeId, timeout_ns: u64) !t.NodeId {
    const gid = raft_host.shardGroup(shard_id);
    const deadline = std.Io.Clock.awake.now(self.io).nanoseconds + @as(i96, @intCast(timeout_ns));
    var req: [12]u8 = undefined;
    @memcpy(req[0..4], "LDRQ");
    std.mem.writeInt(u64, req[4..12], gid, .little);

    while (true) {
        if (self.stopping.load(.acquire)) return error.NodeStopped;
        const local_ldr = blk: {
            self.raft_lock.lockUncancelable(self.io);
            defer self.raft_lock.unlock(self.io);
            break :blk self.raft_host.groupLeader(gid);
        };
        if (local_ldr != 0) {
            self.leader_lock.lockUncancelable(self.io);
            self.recordShardLeaderHintLocked(shard_id, local_ldr, 0);
            self.leader_lock.unlock(self.io);
            return local_ldr;
        }
        for (voters) |v| {
            if (v == self.node_id) continue;
            if (self.rpc.call(v, .shard_snapshot, &req, 1500 * std.time.ns_per_ms)) |rep| {
                defer self.allocator.free(rep);
                if (rep.len == 8) {
                    const ldr = std.mem.readInt(u64, rep[0..8], .little);
                    if (ldr != 0) {
                        self.leader_lock.lockUncancelable(self.io);
                        self.recordShardLeaderHintLocked(shard_id, ldr, 0);
                        self.leader_lock.unlock(self.io);
                        return ldr;
                    }
                }
            } else |_| {}
        }
        const now = std.Io.Clock.awake.now(self.io).nanoseconds;
        if (now >= deadline) return error.ShardUnavailable;
        const rem: u64 = @min(@as(u64, @intCast(deadline - now)), 25 * std.time.ns_per_ms);
        self.raft_lock.lockUncancelable(self.io);
        if (!self.stopping.load(.acquire)) {
            self.raft_cond.waitTimeout(self.io, &self.raft_lock, .{
                .duration = .{ .raw = .fromNanoseconds(@intCast(rem)), .clock = .awake },
            }) catch {};
        }
        self.raft_lock.unlock(self.io);
    }
}

/// Best-effort unmount of `shard_id` across every node in `voters` (used for both
/// retired source shards post-cutover and staged child rollback on error/cancel).
/// Carries the caller's `MetaState` snapshot inline so remote `"UNMT"` stays a
/// strict leaf on `rpc_exec` with zero outbound `"MPUL"` round-trips (`ZS-384`).
pub fn unmountShardOnVoters(self: *ClusterNode, shard_id: u64, voters: []const t.NodeId) void {
    const synced = cluster_control.syncMetaFromLeaderChecked(self);
    const meta_snap: ?[]u8 = if (synced) blk_ms: {
        self.raft_lock.lockUncancelable(self.io);
        defer self.raft_lock.unlock(self.io);
        break :blk_ms self.meta.encodeSnapshot(self.allocator) catch null;
    } else null;
    defer if (meta_snap) |ms| self.allocator.free(ms);

    var req_w = codec.Writer{ .allocator = self.allocator };
    defer req_w.deinit();
    var req_stack: [12]u8 = undefined;
    const req: []const u8 = blk_req: {
        if (meta_snap) |ms| {
            req_w.bytes.appendSlice(self.allocator, "UNMT") catch break :blk_req null;
            req_w.int(u64, shard_id) catch break :blk_req null;
            req_w.blob(ms) catch break :blk_req null;
            break :blk_req req_w.bytes.items;
        }
        break :blk_req null;
    } orelse blk_fb: {
        @memcpy(req_stack[0..4], "UNMT");
        std.mem.writeInt(u64, req_stack[4..12], shard_id, .little);
        break :blk_fb &req_stack;
    };
    for (voters) |nid| {
        if (nid == self.node_id) {
            unmountLocalShardWithMeta(self, shard_id, meta_snap);
        } else {
            if (self.rpc.call(nid, .shard_snapshot, req, 5 * std.time.ns_per_s)) |rep| {
                self.allocator.free(rep);
            } else |_| {}
        }
    }
}

pub const ShardClosedSeed = struct {
    shard_id: u64,
    closed_ts: hlc.Timestamp,
};

/// Broadcast `"SCHR"` to all cluster peers so every node (including non-Meta-voters)
/// immediately refreshes `self.meta`, `route_cache`, `self.schemas`, `meta.ckpt`,
/// and seeds `router.observeClosed` for newly cut-over shards (zero `.nrt` StaleSnapshot).
/// Carries `MetaState` snapshot inline so `"SCHR"` executes as a strict leaf on `rpc_exec`
/// without outbound `"MPUL"` round-trips (`ZS-384`).
pub fn broadcastMetaSync(self: *ClusterNode) void {
    broadcastMetaSyncWithClosed(self, &.{});
}

pub fn broadcastMetaSyncWithClosed(self: *ClusterNode, seeds: []const ShardClosedSeed) void {
    for (seeds) |s| {
        _ = self.raft_host.clock.observeCommitted(s.closed_ts) catch {};
        if (self.retainLocalShard(s.shard_id)) |w| {
            defer self.releaseShardWorker(w);
            self.router.observeClosed(s.shard_id, w.currentClosedTs()) catch {};
        } else {
            self.router.observeClosed(s.shard_id, s.closed_ts) catch {};
        }
    }
    const synced = cluster_control.syncMetaFromLeaderChecked(self);
    const meta_snap: ?[]u8 = if (synced) blk_ms: {
        self.raft_lock.lockUncancelable(self.io);
        defer self.raft_lock.unlock(self.io);
        break :blk_ms self.meta.encodeSnapshot(self.allocator) catch null;
    } else null;
    defer if (meta_snap) |ms| self.allocator.free(ms);

    var req_w = codec.Writer{ .allocator = self.allocator };
    defer req_w.deinit();
    req_w.bytes.appendSlice(self.allocator, "SCHR") catch return;
    if (seeds.len != 0 or meta_snap != null) {
        req_w.int(u32, @intCast(seeds.len)) catch return;
        for (seeds) |s| {
            req_w.int(u64, s.shard_id) catch return;
            req_w.int(u64, s.closed_ts) catch return;
        }
        if (meta_snap) |ms| {
            req_w.blob(ms) catch return;
        }
    }
    var peer_ids: std.ArrayList(t.NodeId) = .empty;
    defer peer_ids.deinit(self.allocator);
    cluster_control.collectAllPeerIds(self, &peer_ids) catch return;
    for (peer_ids.items) |pid| {
        if (self.rpc.call(pid, .shard_snapshot, req_w.bytes.items, 5 * std.time.ns_per_s)) |rep| {
            self.allocator.free(rep);
        } else |_| {}
    }
}

pub const CoordinatorLiveness = enum { live, gone, unreachable_peer };

/// Probe the coordinator node recorded on an active `LayoutTaskRecord` to distinguish
/// a live slow coordinator from a rebooted or permanently dead coordinator.
pub fn queryCoordinatorLiveness(self: *ClusterNode, owner_node: t.NodeId, task_id: [16]u8, owner_boot: [16]u8) CoordinatorLiveness {
    if (owner_node == 0) return .gone;
    if (owner_node == self.node_id) {
        if (!std.mem.eql(u8, &self.boot, &owner_boot)) return .gone;
        return if (self.tasks.isLive(self.io, task_id)) .live else .gone;
    }
    var req: [36]u8 = undefined;
    @memcpy(req[0..4], "LLIV");
    @memcpy(req[4..20], &task_id);
    @memcpy(req[20..36], &owner_boot);
    const rep = self.rpc.call(owner_node, .shard_snapshot, &req, 1500 * std.time.ns_per_ms) catch return .unreachable_peer;
    defer self.allocator.free(rep);
    if (std.mem.eql(u8, rep, "LIVE")) return .live;
    return .gone;
}

/// Remount a live shard directly from its surviving local `shards/shard-<id>` directory
/// and intact `boot_unmounted_wal` `RecoveredGroup` (preserving exact Raft `HardState(term, vote)`
/// and committed log entries after a pre-`"SCHR"` or lagging-Meta-voter crash).
fn mountPreservedLocalShard(self: *ClusterNode, shard_id: u64) !bool {
    self.install.install_lock.lockUncancelable(self.io);
    defer self.install.install_lock.unlock(self.io);

    const gid = raft_host.shardGroup(shard_id);
    var kind_copy: []u8 = &.{};
    var range_first: u64 = 0;
    var range_last: u64 = 0;
    var voters_copy: []t.NodeId = &.{};
    defer {
        if (kind_copy.len != 0) self.allocator.free(kind_copy);
        if (voters_copy.len != 0) self.allocator.free(voters_copy);
    }
    {
        self.raft_lock.lockUncancelable(self.io);
        defer self.raft_lock.unlock(self.io);
        if (self.local_shards.contains(shard_id)) return true;
        if (!self.install.boot_unmounted_wal.contains(gid)) return false;
        const p = self.meta.placements.get(shard_id) orelse return false;
        if (!t.has(p.voters, self.node_id)) return false;
        kind_copy = try self.allocator.dupe(u8, p.kind);
        range_first = p.range_first;
        range_last = p.range_last;
        voters_copy = try self.allocator.dupe(t.NodeId, p.voters);
    }

    var ckpt_buf: [80]u8 = undefined;
    const ckpt_path = std.fmt.bufPrint(&ckpt_buf, "shards/shard-{d}/shard.ckpt", .{shard_id}) catch unreachable;
    self.dir.access(self.io, ckpt_path, .{}) catch return false;

    const sschema = self.retainSchema(kind_copy) catch return false;
    defer sschema.release();

    var name_buf: [64]u8 = undefined;
    const sub = std.fmt.bufPrint(&name_buf, "shards/shard-{d}", .{shard_id}) catch unreachable;
    var sdir = try self.dir.openDir(self.io, sub, .{ .iterate = true });
    var dir_transferred = false;
    defer if (!dir_transferred) sdir.close(self.io);

    const lane_limits = LaneLimits{
        .heap = @max(self.plan.native_heap_bytes / 2, 16 * 1024 * 1024),
        .disk = self.plan.disk_limit_bytes,
        .mapping = self.plan.disk_limit_bytes,
    };
    const worker = try ShardWorker.openWithProvidersOpts(
        self.data_env,
        self.native_env,
        sdir,
        self.domain,
        shard_id,
        range_first,
        range_last,
        self.boot,
        sschema,
        self.plan.providers,
        lane_limits,
        self.plan.body_part_bytes,
        .{ .cipher_handle = self.cipher_handle },
    );
    // LIFO order guarantees `worker.destroy()` runs BEFORE `sdir.close(self.io)` (exactly once)
    // on both error exits and duplicate-mount returns (`ZS-371`).
    defer if (!dir_transferred) worker.destroy();

    // Snapshot committed WAL commands under `raft_lock` WITHOUT removing `boot_unmounted_wal[gid]`
    // until registration succeeds, so any transient replay error preserves `HardState(term, vote)`,
    // and execute `worker.applyCommitted` completely OUTSIDE `raft_lock` (`ZS-371`).
    const ReplayItem = struct {
        index: u64,
        term: u64,
        payload: ?*t.Buffer,
    };
    var replay_items: std.ArrayList(ReplayItem) = .empty;
    defer {
        for (replay_items.items) |it| {
            if (it.payload) |p| p.release();
        }
        replay_items.deinit(self.allocator);
    }
    var max_applied: u64 = worker.engine.state.applied_index;
    {
        self.raft_lock.lockUncancelable(self.io);
        defer self.raft_lock.unlock(self.io);
        if (self.install.boot_unmounted_wal.getPtr(gid)) |gstate| {
            const commit_limit = gstate.hard.commit;
            var kit = gstate.entries.keyIterator();
            while (kit.next()) |idx_ptr| {
                const idx = idx_ptr.*;
                if (idx > commit_limit or idx <= max_applied) continue;
                const ent = gstate.entries.get(idx).?;
                const retained: ?*t.Buffer = if (ent.kind == .command)
                    if (ent.payload) |p| try p.retain() else null
                else
                    null;
                errdefer if (retained) |p| p.release();
                try replay_items.append(self.allocator, .{
                    .index = ent.index,
                    .term = ent.term,
                    .payload = retained,
                });
            }
        }
    }
    std.mem.sort(ReplayItem, replay_items.items, {}, struct {
        fn less(_: void, x: ReplayItem, y: ReplayItem) bool {
            return x.index < y.index;
        }
    }.less);

    var local_revs: std.ArrayList(@import("shard_worker.zig").OutgoingReverseDelta) = .empty;
    defer {
        for (local_revs.items) |*d| d.deinit(self.allocator);
        local_revs.deinit(self.allocator);
    }
    var outcomes: std.ArrayList(shard_state.ItemOutcome) = .empty;
    defer outcomes.deinit(self.allocator);
    for (replay_items.items) |it| {
        if (it.payload) |p| {
            const unwrapped = raft_host.unwrapTimestamp(p.bytes());
            const ts = if (unwrapped.ts) |rep_ts| blk: {
                _ = try self.raft_host.clock.observeCommitted(rep_ts);
                break :blk rep_ts;
            } else try self.raft_host.clock.now();
            outcomes.clearRetainingCapacity();
            const rev_before = local_revs.items.len;
            try worker.applyCommitted(self.allocator, it.index, it.term, ts, unwrapped.body, &outcomes, &local_revs);
            for (local_revs.items[rev_before..]) |*d| {
                d.source_shard_id = shard_id;
                d.source_index = it.index;
            }
            if (shard_codec.isSchemaChangePayload(unwrapped.body)) {
                const ws = try worker.retainSchema();
                defer ws.release();
                try cluster_control.replaceSchema(self, ws);
            }
        }
        if (it.index > max_applied) max_applied = it.index;
    }

    var mounted_here = false;
    {
        self.raft_lock.lockUncancelable(self.io);
        defer self.raft_lock.unlock(self.io);
        if (!self.local_shards.contains(shard_id)) {
            // Pre-reserve reverse_queue capacity BEFORE mutating `local_shards` or `boot_unmounted_wal`
            // so OOM fails cleanly while `boot_unmounted_wal` stays intact (zero silent drops / double origins).
            if (local_revs.items.len != 0) {
                try self.rev.reverse_queue.ensureUnusedCapacity(self.allocator, local_revs.items.len);
            }
            const preserved_ptr = self.install.boot_unmounted_wal.getPtr(gid);
            worker.staged_pending_meta = false;
            worker.staged_meta_topology_epoch = self.meta.topology_epoch;
            try self.registerMountedLocalShard(shard_id, voters_copy, worker, preserved_ptr, &dir_transferred);
            if (self.install.boot_unmounted_wal.fetchRemove(gid)) |kv| {
                var rg = kv.value;
                rg.deinit(self.allocator);
            }
            for (local_revs.items) |d| {
                self.rev.reverse_queue.appendAssumeCapacity(d);
                if (d.source_shard_id != 0) {
                    reverse_coordinator.beginOrigin(self, .{ .shard_id = d.source_shard_id, .index = d.source_index });
                }
            }
            local_revs.clearRetainingCapacity();
            self.raft_host.markRecoveredApplied(gid, max_applied);
            self.refreshRouteCacheLocked();
            self.raft_cond.broadcast(self.io);
            mounted_here = true;
        }
    }
    if (mounted_here) {
        const cts = worker.currentClosedTs();
        _ = self.raft_host.clock.observeCommitted(cts) catch {};
        self.router.observeClosed(shard_id, cts) catch {};
    }
    return true;
}

/// Reconcile locally mounted shards and preserved `boot_unmounted_wal` groups against
/// authoritative `self.meta.placements`:
/// - Mounts any shard where `self.node_id` is in `p.voters` but missing from `local_shards`
///   (preserving surviving local disk + WAL `HardState`/log on pre-`"SCHR"` crashes!).
/// - Unmounts retired shards and tombstones truly orphaned `boot_unmounted_wal` groups
///   ONLY when no active `.preparing`/`.finishing` layout task exists in `self.meta.layout_tasks`
///   (and WAL tombstoning requires `meta_linearized == true` with live Meta-Raft leader!).
/// Grace period (15s) before linearized `reconcileLocalShardsFromMeta` reclaims an
/// unowned `staged_pending_meta` replica when zero layout/restore tasks are active and
/// `topology_epoch` did not advance (e.g., aborted pre-cutover staging, `ZS-386`).
pub const staged_orphan_grace_ns: i96 = 15 * std.time.ns_per_s;

pub fn reconcileLocalShardsFromMeta(self: *ClusterNode, meta_linearized: bool) void {
    if (self.stopping.load(.acquire)) return;
    self.syncLocalKeyringFromMeta() catch |err| {
        std.log.warn("ClusterNode reconcile keyring sync failed (will retry): {s}", .{@errorName(err)});
        self.install.meta_reconcile_needed.store(true, .release);
    };
    cluster_control.syncSchemasFromMeta(self) catch |err| {
        std.log.warn("ClusterNode reconcile schema sync failed (will retry): {s}", .{@errorName(err)});
        self.install.meta_reconcile_needed.store(true, .release);
    };
    cluster_iam.syncIamFromMeta(self);
    var to_mount: std.ArrayList(u64) = .empty;
    defer to_mount.deinit(self.allocator);
    var to_unmount: std.ArrayList(u64) = .empty;
    defer to_unmount.deinit(self.allocator);
    var to_tombstone_wal: std.ArrayList(t.GroupId) = .empty;
    defer to_tombstone_wal.deinit(self.allocator);
    var to_retry_tombstone: std.ArrayList(t.GroupId) = .empty;
    defer to_retry_tombstone.deinit(self.allocator);
    var reconcile_incomplete = false;

    {
        self.raft_lock.lockUncancelable(self.io);
        defer self.raft_lock.unlock(self.io);
        if (self.meta.applied_index == 0 and self.meta.placements.count() == 0) return;

        var has_active_layout = false;
        var ltit = self.meta.layout_tasks.valueIterator();
        while (ltit.next()) |tr| {
            if (tr.phase == 0 or tr.phase == 1) {
                has_active_layout = true;
                break;
            }
        }
        if (!has_active_layout) {
            var rtit = self.meta.restore_tasks.valueIterator();
            while (rtit.next()) |rt| {
                // `Decision.accepted == 0`; `RestorePhase.completed == 4`, `failed == 5`.
                if (rt.decision == 0 and rt.phase < 4) {
                    has_active_layout = true;
                    break;
                }
            }
        }

        var pit = self.meta.placements.valueIterator();
        while (pit.next()) |p| {
            if (t.has(p.voters, self.node_id) and !self.local_shards.contains(p.shard_id)) {
                to_mount.append(self.allocator, p.shard_id) catch {
                    reconcile_incomplete = true;
                };
            }
        }
        const now_ns = std.Io.Clock.awake.now(self.io).nanoseconds;
        var sit = self.local_shards.iterator();
        while (sit.next()) |kv| {
            const sid = kv.key_ptr.*;
            const w = kv.value_ptr.*;
            const still_owned = if (self.meta.placements.get(sid)) |p| t.has(p.voters, self.node_id) else false;
            if (still_owned) {
                if (!w.staged_pending_meta or self.meta.topology_epoch > w.staged_meta_topology_epoch) {
                    w.staged_pending_meta = false;
                    w.staged_at_ns = 0;
                }
            } else if (!has_active_layout) {
                const grace_expired = meta_linearized and w.staged_at_ns > 0 and
                    (now_ns - w.staged_at_ns >= staged_orphan_grace_ns);
                if (w.staged_pending_meta and self.meta.topology_epoch <= w.staged_meta_topology_epoch and !grace_expired) {
                    continue;
                }
                to_unmount.append(self.allocator, sid) catch {
                    reconcile_incomplete = true;
                };
            }
        }
        // Only tombstone unmounted boot WAL groups AFTER linearizing with live Meta-Raft
        // leader and confirming zero active layout tasks AND that this shard is not placed here.
        if (meta_linearized and !has_active_layout) {
            var bwit = self.install.boot_unmounted_wal.keyIterator();
            while (bwit.next()) |gid_ptr| {
                const gid = gid_ptr.*;
                const sid = raft_host.groupScope(gid);
                const owned = if (self.meta.placements.get(sid)) |p| t.has(p.voters, self.node_id) else false;
                if (!owned and !self.local_shards.contains(sid)) {
                    to_tombstone_wal.append(self.allocator, gid) catch {
                        reconcile_incomplete = true;
                    };
                }
            }
        }
        var ptit = self.install.pending_wal_tombstones.keyIterator();
        while (ptit.next()) |gid_ptr| {
            to_retry_tombstone.append(self.allocator, gid_ptr.*) catch {
                reconcile_incomplete = true;
            };
        }
    }

    var changed = false;
    for (to_mount.items) |sid| {
        if (self.stopping.load(.acquire)) return;
        const mounted_preserved = mountPreservedLocalShard(self, sid) catch |err| blk_mp: {
            std.log.warn("ClusterNode reconcile preserved mount shard={d} failed (falling back to snapshot): {s}", .{ sid, @errorName(err) });
            break :blk_mp false;
        };
        if (mounted_preserved) {
            changed = true;
            continue;
        }
        ensureShardSnapshotOnNode(self, sid, self.node_id) catch |err| {
            std.log.warn("ClusterNode reconcile mount shard={d} failed: {s}", .{ sid, @errorName(err) });
            reconcile_incomplete = true;
            continue;
        };
        changed = true;
    }
    for (to_unmount.items) |sid| {
        if (self.stopping.load(.acquire)) return;
        unmountLocalShard(self, sid);
        changed = true;
    }
    for (to_tombstone_wal.items) |gid| {
        if (self.stopping.load(.acquire)) return;
        const sid = raft_host.groupScope(gid);
        self.install.install_lock.lockUncancelable(self.io);
        var did_tombstone = false;
        {
            self.raft_lock.lockUncancelable(self.io);
            defer self.raft_lock.unlock(self.io);
            var active_layout_now = self.meta.hasActiveRestoreTask();
            if (!active_layout_now) {
                var ltit = self.meta.layout_tasks.valueIterator();
                while (ltit.next()) |tr| {
                    if (tr.phase == 0 or tr.phase == 1) {
                        active_layout_now = true;
                        break;
                    }
                }
            }
            const still_unowned = if (self.meta.placements.get(sid)) |p| !t.has(p.voters, self.node_id) else true;
            if (!active_layout_now and still_unowned and !self.local_shards.contains(sid)) {
                if (self.raft_host.wal.resetGroup(gid)) |_| {
                    if (self.install.boot_unmounted_wal.fetchRemove(gid)) |kv| {
                        var rg = kv.value;
                        rg.deinit(self.allocator);
                    }
                    did_tombstone = true;
                } else |err| {
                    if (err == error.NoSpaceLeft) self.disk_guard.tripEnospc();
                    std.log.warn("ClusterNode reconcile WAL tombstone gid={d} failed (keeping boot_unmounted_wal for retry): {s}", .{ gid, @errorName(err) });
                    reconcile_incomplete = true;
                }
            }
        }
        if (did_tombstone) {
            var name_buf: [64]u8 = undefined;
            const sub = std.fmt.bufPrint(&name_buf, "shards/shard-{d}", .{sid}) catch unreachable;
            self.dir.deleteTree(self.io, sub) catch {};
            changed = true;
        }
        self.install.install_lock.unlock(self.io);
    }
    // Retry any previously deferred WAL tombstones (from failed `removeGroup` during unmount/MUNM).
    for (to_retry_tombstone.items) |gid| {
        if (self.stopping.load(.acquire)) return;
        self.install.install_lock.lockUncancelable(self.io);
        defer self.install.install_lock.unlock(self.io);
        self.raft_lock.lockUncancelable(self.io);
        defer self.raft_lock.unlock(self.io);
        if (!self.install.pending_wal_tombstones.contains(gid)) continue;
        if (self.raft_host.groups.contains(gid)) {
            _ = self.install.pending_wal_tombstones.remove(gid);
            continue;
        }
        if (self.raft_host.wal.resetGroup(gid)) |_| {
            _ = self.install.pending_wal_tombstones.remove(gid);
            changed = true;
        } else |err| {
            if (err == error.NoSpaceLeft) self.disk_guard.tripEnospc();
            std.log.warn("ClusterNode reconcile retry WAL tombstone gid={d} failed: {s}", .{ gid, @errorName(err) });
            reconcile_incomplete = true;
        }
    }
    // Retry any deferred `drop_collection` `BRSHDPRG` reverse-edge purges on surviving target shards.
    {
        var pending_purges: std.ArrayList(node_components.InstallCoordinator.PendingReversePurge) = .empty;
        defer {
            for (pending_purges.items) |it| self.allocator.free(it.source_kind);
            pending_purges.deinit(self.allocator);
        }
        self.install.job_lock.lockUncancelable(self.io);
        if (self.install.pending_reverse_purges.items.len != 0) {
            pending_purges = self.install.pending_reverse_purges;
            self.install.pending_reverse_purges = .empty;
        }
        self.install.job_lock.unlock(self.io);

        for (pending_purges.items) |item| {
            if (self.stopping.load(.acquire)) {
                self.install.recordPendingReversePurge(self.allocator, self.io, item.target_shard_id, item.source_kind);
                continue;
            }
            const still_exists = blk_ex: {
                self.raft_lock.lockUncancelable(self.io);
                defer self.raft_lock.unlock(self.io);
                break :blk_ex self.meta.placements.contains(item.target_shard_id);
            };
            if (!still_exists) continue;
            const buf = shard_codec.encodePurgeReverseSourceKind(self.allocator, item.target_shard_id, item.source_kind) catch {
                self.install.recordPendingReversePurge(self.allocator, self.io, item.target_shard_id, item.source_kind);
                reconcile_incomplete = true;
                continue;
            };
            defer buf.release();
            var outs: std.ArrayList(shard_state.ItemOutcome) = .empty;
            defer outs.deinit(self.allocator);
            _ = self.submitToShardLeader(item.target_shard_id, buf, 5 * std.time.ns_per_s, &outs) catch |err| switch (err) {
                error.ShardNotLocal, error.UnknownShard, error.CollectionNotFound => continue,
                else => {
                    std.log.warn("ClusterNode reconcile retry BRSHDPRG target_shard={d} kind={s} failed: {s}", .{ item.target_shard_id, item.source_kind, @errorName(err) });
                    self.install.recordPendingReversePurge(self.allocator, self.io, item.target_shard_id, item.source_kind);
                    reconcile_incomplete = true;
                    continue;
                },
            };
        }
    }
    if (reconcile_incomplete) {
        self.install.meta_reconcile_needed.store(true, .release);
    }
    if (changed) {
        cluster_control.saveMetaCheckpointBestEffort(self);
    }
}

/// Transfer leadership of a single Raft group off the local node via `"LEAD"`
/// (`TimeoutNow`) to ONE healthy remote voter at a time (preventing simultaneous
/// dual-candidate split votes!) so a fenced multi-voter shard leader steps down
/// cleanly before pulling an authoritative snapshot from the newly elected leader.
fn stepDownFencedGroupLeader(self: *ClusterNode, gid: t.GroupId, voters: []const t.NodeId, timeout_ns: u64) !void {
    const deadline = std.Io.Clock.awake.now(self.io).nanoseconds + @as(i96, @intCast(timeout_ns));
    var req: [12]u8 = undefined;
    @memcpy(req[0..4], "LEAD");
    std.mem.writeInt(u64, req[4..12], gid, .little);

    var remote: std.ArrayList(t.NodeId) = .empty;
    defer remote.deinit(self.allocator);
    for (voters) |vid| {
        if (vid != self.node_id) try remote.append(self.allocator, vid);
    }
    if (remote.items.len == 0) return error.NoHealthyReplica;

    var round: usize = 0;
    while (!self.stopping.load(.acquire)) : (round += 1) {
        const still_leader = blk: {
            self.raft_lock.lockUncancelable(self.io);
            defer self.raft_lock.unlock(self.io);
            break :blk self.raft_host.isLeader(gid);
        };
        if (!still_leader) return;
        const now = std.Io.Clock.awake.now(self.io).nanoseconds;
        if (now >= deadline) return error.LeadershipTransferFailed;

        // Target ONE remote voter per round so two followers never trigger a
        // simultaneous split-vote campaign in the same term!
        const target = remote.items[round % remote.items.len];
        const rem: u64 = @intCast(@min(deadline - now, 500 * std.time.ns_per_ms));
        if (self.rpc.call(target, .shard_snapshot, &req, rem)) |rep| {
            self.allocator.free(rep);
        } else |_| {}

        const wait_until = @min(deadline, std.Io.Clock.awake.now(self.io).nanoseconds + 150 * std.time.ns_per_ms);
        self.raft_lock.lockUncancelable(self.io);
        while (!self.stopping.load(.acquire) and self.raft_host.isLeader(gid)) {
            const now2 = std.Io.Clock.awake.now(self.io).nanoseconds;
            if (now2 >= wait_until) break;
            self.raft_cond.waitTimeout(self.io, &self.raft_lock, .{
                .duration = .{ .raw = .fromNanoseconds(@intCast(@min(wait_until - now2, 25 * std.time.ns_per_ms))), .clock = .awake },
            }) catch {};
        }
        const done_now = !self.raft_host.isLeader(gid);
        self.raft_lock.unlock(self.io);
        if (done_now) return;
    }
    return error.NodeStopped;
}

/// Recover a locally mounted shard fenced by a fatal apply error (`ZS-291`)
/// by transferring leadership (if leader), streaming an authoritative snapshot
/// from the live healthy Shard-Raft leader in `<= 4 MiB` chunks (`"SNOP"` `.leader_fenced` /
/// `"SNCH"` / `"SNCL"`), pre-validating in an isolated staging dir, installing + rebuilding
/// + checkpointing atomically under `install_lock -> ckpt_lock -> lock`, aligning `RaftHost`
/// (`adoptRecoveredSnapshot` with monotonic `term`/`vote`/`commit`), and unfencing `ShardWorker`.
pub fn recoverFencedShard(self: *ClusterNode, shard_id: u64, timeout_ns: u64) !cluster_node.FencedRecoveryResult {
    if (self.stopping.load(.acquire) or self.draining.load(.acquire)) return error.NodeStopped;
    const gid = raft_host.shardGroup(shard_id);
    const deadline = std.Io.Clock.awake.now(self.io).nanoseconds + @as(i96, @intCast(timeout_ns));

    // 1. Inspect mounted worker and voters under `raft_lock`.
    var voters: []t.NodeId = &.{};
    defer if (voters.len != 0) self.allocator.free(voters);
    var is_leader = false;
    var leader_hint: t.NodeId = 0;
    {
        self.raft_lock.lockUncancelable(self.io);
        defer self.raft_lock.unlock(self.io);
        const w = self.local_shards.get(shard_id) orelse return error.ShardNotLocal;
        if (!w.hasApplyFailure()) {
            return .{
                .shard_id = shard_id,
                .recovered = false,
                .applied_index = w.currentAppliedIndex(),
                .source_node = self.node_id,
            };
        }
        const rep = self.raft_host.groups.get(gid) orelse return error.UnknownGroup;
        voters = try self.allocator.dupe(t.NodeId, rep.core.configuration.incoming);
        is_leader = (rep.core.role == .leader);
        leader_hint = rep.core.leader;
    }

    var remote_voters: usize = 0;
    for (voters) |v| if (v != self.node_id) {
        remote_voters += 1;
    };
    if (remote_voters == 0) return error.NoHealthyReplica;

    // 2. If the fenced local replica is still Raft leader, step down to a healthy peer first.
    if (is_leader) {
        const now = std.Io.Clock.awake.now(self.io).nanoseconds;
        const step_budget: u64 = if (deadline > now) @min(@as(u64, @intCast(deadline - now)) / 2, 3 * std.time.ns_per_s) else 1;
        try stepDownFencedGroupLeader(self, gid, voters, step_budget);
    }

    const AcceptCtx = struct { node: *ClusterNode, gid: t.GroupId };
    const accept_ctx = AcceptCtx{ .node = self, .gid = gid };
    const acceptFn = struct {
        fn check(ctx_ptr: *const anyopaque, app_idx: u64, _: u64, leader_cfg_opt: ?t.Configuration) anyerror!void {
            const c: *const AcceptCtx = @ptrCast(@alignCast(ctx_ptr));
            const lcfg = leader_cfg_opt orelse return error.CorruptShardCheckpoint;
            c.node.raft_lock.lockUncancelable(c.node.io);
            defer c.node.raft_lock.unlock(c.node.io);
            const rep = c.node.raft_host.groups.get(c.gid) orelse return error.UnknownGroup;
            if (rep.core.role == .leader) return error.StillLeader;
            if (!lcfg.member(c.node.node_id)) return error.ShardNotLocal;
            if (app_idx < rep.core.hard.commit or app_idx < rep.applied_index) {
                return error.RecoverySnapshotStale;
            }
        }
    }.check;

    // 3. Stream -> pre-validate -> install -> align RaftHost until `deadline`.
    var saw_stale = false;
    while (true) {
        if (self.stopping.load(.acquire)) return error.NodeStopped;
        const now = std.Io.Clock.awake.now(self.io).nanoseconds;
        if (now >= deadline) {
            return if (saw_stale) error.RecoverySnapshotStale else error.DeadlineExceeded;
        }

        const locally_leader = blk_l: {
            self.raft_lock.lockUncancelable(self.io);
            defer self.raft_lock.unlock(self.io);
            break :blk_l self.raft_host.isLeader(gid);
        };
        if (locally_leader) {
            const rem_step: u64 = @intCast(@min(deadline - now, 2 * std.time.ns_per_s));
            stepDownFencedGroupLeader(self, gid, voters, rem_step) catch |err| {
                std.log.warn("ClusterNode recoverFencedShard shard={d} stepDown failed: {s}", .{ shard_id, @errorName(err) });
                self.raft_lock.lockUncancelable(self.io);
                if (!self.stopping.load(.acquire)) {
                    self.raft_cond.waitTimeout(self.io, &self.raft_lock, .{
                        .duration = .{ .raw = .fromNanoseconds(50 * std.time.ns_per_ms), .clock = .awake },
                    }) catch {};
                }
                self.raft_lock.unlock(self.io);
            };
            continue;
        }

        const resolved = cluster_control.resolveLiveShardLeader(self, shard_id, voters);
        var cands: std.ArrayList(t.NodeId) = .empty;
        defer cands.deinit(self.allocator);
        if (resolved != 0 and resolved != self.node_id) try cands.append(self.allocator, resolved);
        if (leader_hint != 0 and leader_hint != self.node_id and !t.has(cands.items, leader_hint)) {
            try cands.append(self.allocator, leader_hint);
        }
        for (voters) |v| {
            if (v != self.node_id and !t.has(cands.items, v)) try cands.append(self.allocator, v);
        }

        var rel_buf: [96]u8 = undefined;
        var stage = try createIsolatedStageDir(self, "recover", &rel_buf);
        defer {
            stage.dir.close(self.io);
            self.dir.deleteTree(self.io, stage.rel) catch {};
        }

        var pulled_opt: ?snapshot_stream.PulledStageMeta = null;
        defer if (pulled_opt) |*pm| pm.deinit(self.allocator);
        var source_node: t.NodeId = 0;
        for (cands.items) |cand| {
            const now_c = std.Io.Clock.awake.now(self.io).nanoseconds;
            if (now_c >= deadline) break;
            const rem: u64 = @intCast(@min(deadline - now_c, 15 * std.time.ns_per_s));
            if (rem == 0) break;
            if (snapshot_stream.pullRemoteToStageDir(
                self,
                self.allocator,
                cand,
                shard_id,
                .leader_fenced,
                0,
                0,
                stage.dir,
                rem,
                &accept_ctx,
                acceptFn,
            )) |pm| {
                pulled_opt = pm;
                source_node = cand;
                break;
            } else |err| switch (err) {
                error.RecoverySnapshotStale => saw_stale = true,
                error.ShardNotLocal, error.UnknownGroup => return err,
                error.StillLeader => break,
                else => {},
            }
        }
        const pulled = pulled_opt orelse {
            self.raft_lock.lockUncancelable(self.io);
            if (!self.stopping.load(.acquire)) {
                self.raft_cond.waitTimeout(self.io, &self.raft_lock, .{
                    .duration = .{ .raw = .fromNanoseconds(50 * std.time.ns_per_ms), .clock = .awake },
                }) catch {};
            }
            self.raft_lock.unlock(self.io);
            continue;
        };

        const leader_cfg = pulled.leader_cfg orelse return error.CorruptShardCheckpoint;
        const snap_applied = pulled.applied_index;
        const snap_term = pulled.applied_term;

        var decoded = try decodeStagedSchemaAndReverse(self, stage.dir, shard_id, null);
        defer decoded.deinit(self.allocator);

        // Pre-validate & transcode all `.brb` parts + `shard.ckpt` (with trailing `.noop`/`.config`
        // `(snap_applied, snap_term)` override) + `schema-<idx>.bin` inside `stage.dir` outside locks!
        const prep = try shard_engine.prepareStagedSnapshotDir(
            self.allocator,
            self.io,
            self.storageIo(),
            stage.dir,
            shard_id,
            pulled.parts,
            self.cipher_handle,
            snap_applied,
            snap_term,
        );
        try shard_codec.writeShardSchemaForIndexWithCipher(self.allocator, self.io, stage.dir, prep.applied_index, decoded.schema, self.cipher_handle);

        var eff_applied: u64 = 0;
        var eff_term: u64 = 0;
        var need_retry_stale = false;
        {
            self.install.install_lock.lockUncancelable(self.io);
            defer self.install.install_lock.unlock(self.io);

            const w = blk_lw: {
                self.raft_lock.lockUncancelable(self.io);
                defer self.raft_lock.unlock(self.io);
                const lw = self.local_shards.get(shard_id) orelse return error.ShardNotLocal;
                const rep = self.raft_host.groups.get(gid) orelse return error.UnknownGroup;
                if (rep.core.role == .leader) return error.StillLeader;
                if (!leader_cfg.member(self.node_id)) return error.ShardNotLocal;
                if (prep.applied_index < rep.core.hard.commit or prep.applied_index < rep.applied_index) {
                    need_retry_stale = true;
                }
                break :blk_lw lw.retain();
            };
            defer self.releaseShardWorker(w);
            if (!need_retry_stale) {
                const rcpt = try w.hotReinstallFromStage(.{
                    .stage_dir = stage.dir,
                    .part_specs = pulled.parts,
                    .target_schema = decoded.schema,
                    .rev_edges = decoded.rev_edges,
                    .body_part_bytes = self.plan.body_part_bytes,
                    .keep_fenced_until_raft_align = true,
                });
                try cluster_control.replaceSchema(self, decoded.schema);
                eff_applied = @max(rcpt.applied_index, snap_applied);
                eff_term = if (rcpt.applied_term != 0) rcpt.applied_term else snap_term;

                self.raft_lock.lockUncancelable(self.io);
                defer self.raft_lock.unlock(self.io);
                w.waitApplyIdle();

                const rep = self.raft_host.groups.get(gid) orelse return error.UnknownGroup;
                if (rep.core.role == .leader) return error.StillLeader;
                if (eff_applied < rep.core.hard.commit or eff_applied < rep.applied_index) {
                    need_retry_stale = true;
                } else {
                    const unlinked = self.raft_host.adoptRecoveredSnapshot(gid, .{
                        .index = eff_applied,
                        .term = eff_term,
                        .configuration = leader_cfg,
                        .manifest = rcpt.digest,
                    }) catch |err| {
                        w.recordApplyFailure(err);
                        return err;
                    };
                    if (unlinked != 0) _ = self.wal_unlinked_count.fetchAdd(unlinked, .monotonic);
                    w.clearApplyFailureAfterRecovery();
                    const installed_ts = w.currentClosedTs();
                    _ = self.raft_host.clock.observeCommitted(installed_ts) catch |err| {
                        std.log.warn("ClusterNode recoverFencedShard shard={d} observeCommitted failed: {s}", .{ shard_id, @errorName(err) });
                    };
                    w.observePeerReverseAcked(eff_applied);
                    reverse_coordinator.purgeOriginsUpTo(self, shard_id, eff_applied);
                    self.router.observeClosed(shard_id, installed_ts) catch |err| {
                        std.log.warn("ClusterNode recoverFencedShard shard={d} observeClosed failed: {s}", .{ shard_id, @errorName(err) });
                    };
                    self.raft_cond.broadcast(self.io);
                }
            }
        }
        if (need_retry_stale) {
            saw_stale = true;
            self.raft_lock.lockUncancelable(self.io);
            if (!self.stopping.load(.acquire)) {
                self.raft_cond.waitTimeout(self.io, &self.raft_lock, .{
                    .duration = .{ .raw = .fromNanoseconds(30 * std.time.ns_per_ms), .clock = .awake },
                }) catch {};
            }
            self.raft_lock.unlock(self.io);
            continue;
        }

        _ = self.refreshDiskStatus();
        self.obs.recordLifecycle(.{
            .level = .info,
            .event = .fenced_recovered,
            .shard_id = shard_id,
            .outcome = "ok",
        });
        std.log.info(
            "ClusterNode recovered fenced shard={d} from leader={d} at applied_index={d} term={d}",
            .{ shard_id, source_node, eff_applied, eff_term },
        );
        return .{
            .shard_id = shard_id,
            .recovered = true,
            .applied_index = eff_applied,
            .source_node = source_node,
        };
    }
}

/// Attempt to recover every currently fenced local shard from its healthy leader.
pub fn recoverAllFencedShards(self: *ClusterNode, timeout_ns: u64) !cluster_node.FencedRecoverySummary {
    if (self.stopping.load(.acquire) or self.draining.load(.acquire)) return error.NodeStopped;
    var fenced_ids: std.ArrayList(u64) = .empty;
    defer fenced_ids.deinit(self.allocator);
    {
        self.raft_lock.lockUncancelable(self.io);
        defer self.raft_lock.unlock(self.io);
        var sit = self.local_shards.iterator();
        while (sit.next()) |kv| {
            if (kv.value_ptr.*.hasApplyFailure()) {
                try fenced_ids.append(self.allocator, kv.key_ptr.*);
            }
        }
    }
    var summary = cluster_node.FencedRecoverySummary{
        .attempted = fenced_ids.items.len,
    };
    const deadline = std.Io.Clock.awake.now(self.io).nanoseconds + @as(i96, @intCast(timeout_ns));
    for (fenced_ids.items) |sid| {
        const now = std.Io.Clock.awake.now(self.io).nanoseconds;
        const rem: u64 = if (deadline > now) @intCast(deadline - now) else 1;
        if (recoverFencedShard(self, sid, rem)) |res| {
            if (res.recovered) summary.recovered += 1;
        } else |err| {
            std.log.warn("ClusterNode recoverFencedShard shard={d} failed: {s}", .{ sid, @errorName(err) });
            summary.failed += 1;
        }
    }
    return summary;
}
