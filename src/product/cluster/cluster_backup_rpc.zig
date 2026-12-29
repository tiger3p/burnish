//! Peer-side `"BK*"` Backup/Restore RPC Handlers & Local Staged Shard Install (`ZS-320`).
const std = @import("std");
const A = std.mem.Allocator;
const t = @import("../consensus/types.zig");
const hlc = @import("../journal/hlc.zig");
const durability = @import("../journal/durability.zig");
const codec = @import("../codec.zig");
const raft_host = @import("../host/raft_host.zig");
const shard_state = @import("../shard/shard_state.zig");
const shard_codec = @import("shard_codec.zig");
const shard_engine_mod = @import("../shard/shard_engine.zig");
const ShardEngine = shard_engine_mod.ShardEngine;
const body_store_mod = @import("../shard/body_store.zig");
const BodyStore = body_store_mod.BodyStore;
const ShardWorker = @import("shard_worker.zig").ShardWorker;
const CapturedShardBackup = ShardWorker.CapturedShardBackup;
const IncomingReverseEdge = @import("../shard/shard_indexer.zig").IncomingReverseEdge;
const OutgoingReverseDelta = @import("shard_worker.zig").OutgoingReverseDelta;
const schema_def = @import("schema_def.zig");
const source_schema = @import("../source/schema.zig");
const LaneLimits = @import("../native/lane.zig").Limits;
const backup_repo = @import("../backup/backup_repo.zig");
const at_rest_cipher = @import("../storage/at_rest_cipher.zig");
const cluster_control = @import("cluster_control.zig");
const reverse_coordinator = @import("reverse_coordinator.zig");
const cluster_node = @import("cluster_node.zig");
const ClusterNode = cluster_node.ClusterNode;

const restore_pause_lease_ns: i96 = 180 * std.time.ns_per_s;
const raw_state_stage_file = "raw_state.ckpt";
const incoming_rev_stage_file = "incoming_rev.bin";

fn formatBodyStageFile(buf: *[40]u8, pid: u32) []const u8 {
    return std.fmt.bufPrint(buf, "body-stage-{d:0>6}.bin", .{pid}) catch unreachable;
}

/// Dispatch inbound `.shard_snapshot` PeerRpc frames carrying `"BK*"` 4-byte prefixes.
pub fn isBackupPeerRpc(payload: []const u8) bool {
    if (payload.len < 4) return false;
    const tag = payload[0..4];
    return std.mem.eql(u8, tag, "BKPR") or
        std.mem.eql(u8, tag, "BKCL") or
        std.mem.eql(u8, tag, "BKPN") or
        std.mem.eql(u8, tag, "BKCH") or
        std.mem.eql(u8, tag, "BKRL") or
        std.mem.eql(u8, tag, "BKFZ") or
        std.mem.eql(u8, tag, "BKDR") or
        std.mem.eql(u8, tag, "BKWM") or
        std.mem.eql(u8, tag, "BKUP") or
        std.mem.eql(u8, tag, "BKRF") or
        std.mem.eql(u8, tag, "BKXR") or
        std.mem.eql(u8, tag, "BKST") or
        std.mem.eql(u8, tag, "BKSC") or
        std.mem.eql(u8, tag, "BKSS") or
        std.mem.eql(u8, tag, "BKSR") or
        std.mem.eql(u8, tag, "BKCN") or
        std.mem.eql(u8, tag, "BKIN");
}

pub fn handlePeerBackupRpc(self: *ClusterNode, a: A, payload: []const u8) ![]u8 {
    if (payload.len < 4) return error.InvalidPeerBackupRpc;
    const tag = payload[0..4];
    var r = codec.Reader{ .bytes = payload[4..] };

    if (std.mem.eql(u8, tag, "BKPR")) {
        const backup_id = (try r.take(16))[0..16].*;
        const shard_id = try r.int(u64);
        const lease_ns = try r.int(u64);
        try r.end();

        const w = self.retainLocalShard(shard_id) orelse return error.ShardNotLocal;
        defer self.releaseShardWorker(w);
        const info = try w.prepareBackupCut(backup_id, lease_ns);
        var ow = codec.Writer{ .allocator = a };
        errdefer ow.deinit();
        try ow.int(u64, info.closed_ts);
        try ow.int(u64, info.applied_index);
        try ow.int(u64, info.applied_term);
        try ow.bytes.appendSlice(a, &info.schema_fingerprint);
        return ow.bytes.toOwnedSlice(a);
    }

    if (std.mem.eql(u8, tag, "BKCL")) {
        const ts = try r.int(u64);
        try r.end();
        _ = try self.raft_host.clock.observeCommitted(ts);
        return a.dupe(u8, "OK");
    }

    if (std.mem.eql(u8, tag, "BKPN")) {
        const backup_id = (try r.take(16))[0..16].*;
        const shard_id = try r.int(u64);
        const min_applied_index = try r.int(u64);
        const min_closed_ts = try r.int(u64);
        const backup_ts = try r.int(u64);
        const expected_fp = (try r.take(32))[0..32].*;
        const has_sk = try r.int(u8);
        var hmac_subkey: ?[32]u8 = null;
        defer if (hmac_subkey) |*sk| std.crypto.secureZero(u8, sk);
        if (has_sk != 0) {
            hmac_subkey = (try r.take(32))[0..32].*;
        }
        try r.end();

        const w = self.retainLocalShard(shard_id) orelse return error.ShardNotLocal;
        defer self.releaseShardWorker(w);
        var cap: CapturedShardBackup = try w.captureBackupAtTs(a, backup_id, min_applied_index, min_closed_ts, backup_ts, expected_fp, hmac_subkey);
        defer cap.deinit(a);

        var ow = codec.Writer{ .allocator = a };
        errdefer ow.deinit();
        try ow.int(u64, cap.applied_index);
        try ow.int(u64, cap.applied_term);
        try ow.int(u64, cap.live_count);
        try ow.int(u64, cap.tombstone_count);
        try ow.bytes.appendSlice(a, &cap.state_blob_id);
        try ow.int(u64, cap.state_raw_len);
        try ow.int(u32, @intCast(cap.parts.len));
        for (cap.parts) |p| {
            try ow.int(u32, p.part_id);
            try ow.int(u64, p.total_bytes);
            try ow.int(u32, @intCast(p.chunks.len));
            for (p.chunks) |cm| {
                try ow.bytes.appendSlice(a, &cm.blob_id);
                try ow.int(u32, cm.raw_len);
            }
        }
        return ow.bytes.toOwnedSlice(a);
    }

    if (std.mem.eql(u8, tag, "BKCH")) {
        const backup_id = (try r.take(16))[0..16].*;
        const shard_id = try r.int(u64);
        const part_id = try r.int(u32);
        const offset = try r.int(u64);
        const len = try r.int(u32);
        try r.end();

        const w = self.retainLocalShard(shard_id) orelse return error.ShardNotLocal;
        defer self.releaseShardWorker(w);
        return w.readBackupChunk(a, backup_id, part_id, offset, len);
    }

    if (std.mem.eql(u8, tag, "BKRL")) {
        const backup_id = (try r.take(16))[0..16].*;
        const shard_id = try r.int(u64);
        try r.end();
        if (self.retainLocalShard(shard_id)) |w| {
            defer self.releaseShardWorker(w);
            w.releaseBackupCapture(backup_id);
        }
        return a.dupe(u8, "OK");
    }

    if (std.mem.eql(u8, tag, "BKFZ")) {
        const shard_id = try r.int(u64);
        try r.end();
        const gid = raft_host.shardGroup(shard_id);
        if (self.retainLocalShard(shard_id)) |w| {
            defer self.releaseShardWorker(w);
            w.waitApplyIdle();
        }
        const now_ns = std.Io.Clock.awake.now(self.io).nanoseconds;
        var already: u8 = 0;
        {
            self.raft_lock.lockUncancelable(self.io);
            defer self.raft_lock.unlock(self.io);
            const durably_frozen = if (self.local_shards.get(shard_id)) |w| w.topology_frozen_atomic.load(.acquire) else false;
            const restore_paused = if (self.raft_host.groups.get(gid)) |rep| (rep.paused_until_ns != 0 and now_ns < rep.paused_until_ns) else false;
            if (durably_frozen or restore_paused) already = 1;
        }
        return a.dupe(u8, &.{already});
    }

    if (std.mem.eql(u8, tag, "BKDR")) {
        const full_restore_b = try r.int(u8);
        if (full_restore_b > 1) return error.InvalidPeerBackupRpc;
        const n_sids = try r.count(8);
        const sids = try a.alloc(u64, n_sids);
        defer a.free(sids);
        for (sids) |*s| s.* = try r.int(u64);
        const n_kinds = try r.count(4);
        const kinds = try a.alloc([]const u8, n_kinds);
        defer a.free(kinds);
        for (kinds) |*k| k.* = try r.blob();
        try r.end();

        try reverse_coordinator.drainAndPurgeForRestoreTargets(self, sids, kinds, full_restore_b != 0, 15 * std.time.ns_per_s);
        return a.dupe(u8, "OK");
    }

    if (std.mem.eql(u8, tag, "BKWM")) {
        const shard_id = try r.int(u64);
        try r.end();
        const gid = raft_host.shardGroup(shard_id);
        if (self.retainLocalShard(shard_id)) |w| {
            defer self.releaseShardWorker(w);
            w.waitApplyIdle();
        }

        var max_idx: u64 = 0;
        var max_term: u64 = 0;
        var local_hlc: u64 = 0;
        {
            self.raft_lock.lockUncancelable(self.io);
            defer self.raft_lock.unlock(self.io);
            const until = std.Io.Clock.awake.now(self.io).nanoseconds + restore_pause_lease_ns;
            self.raft_host.setGroupRestorePause(gid, until);
            if (self.raft_host.groups.get(gid)) |rep| {
                max_idx = @max(max_idx, @max(rep.core.hard.commit, rep.core.log.last()));
                max_term = @max(max_term, rep.core.hard.term);
            }
            if (self.install.boot_unmounted_wal.get(gid)) |rg| {
                max_idx = @max(max_idx, @max(rg.hard.commit, rg.last_index));
                max_term = @max(max_term, rg.hard.term);
            }
            if (self.local_shards.get(shard_id)) |w| {
                max_idx = @max(max_idx, w.currentAppliedIndex());
                local_hlc = @max(local_hlc, w.currentClosedTs());
            }
            local_hlc = @max(local_hlc, try self.raft_host.clock.now());
        }
        var ow = codec.Writer{ .allocator = a };
        errdefer ow.deinit();
        try ow.int(u64, max_idx);
        try ow.int(u64, max_term);
        try ow.int(u64, local_hlc);
        return ow.bytes.toOwnedSlice(a);
    }

    if (std.mem.eql(u8, tag, "BKUP")) {
        const shard_id = try r.int(u64);
        const min_hlc = try r.int(u64);
        try r.end();
        const gid = raft_host.shardGroup(shard_id);
        if (min_hlc != 0) _ = try self.raft_host.clock.observeCommitted(min_hlc);
        self.raft_lock.lockUncancelable(self.io);
        self.raft_host.setGroupRestorePause(gid, 0);
        if (self.raft_host.groups.get(gid)) |rep| {
            if (rep.core.configuration.incoming.len == 1 and rep.core.configuration.incoming[0] == self.node_id and rep.core.role != .leader) {
                self.raft_host.campaign(gid) catch {};
            }
        }
        self.raft_cond.broadcast(self.io);
        self.raft_lock.unlock(self.io);
        return a.dupe(u8, "OK");
    }

    if (std.mem.eql(u8, tag, "BKRF")) {
        const shard_id = try r.int(u64);
        const min_applied_idx = try r.int(u64);
        const nk = try r.count(4);
        const kinds = try a.alloc([]const u8, nk);
        defer a.free(kinds);
        for (kinds) |*k| k.* = try r.blob();
        try r.end();

        const w = self.retainLocalShard(shard_id) orelse return error.ShardNotLocal;
        defer self.releaseShardWorker(w);
        w.waitApplyIdle();
        if (min_applied_idx != 0) try w.waitBackupCutReady(min_applied_idx, 0, 10 * std.time.ns_per_s);
        try w.flushPendingBulk();

        var deltas: std.ArrayList(OutgoingReverseDelta) = .empty;
        defer {
            for (deltas.items) |*d| d.deinit(a);
            deltas.deinit(a);
        }
        try w.scanLiveOutgoingEdgesToKinds(a, kinds, &deltas);

        var ow = codec.Writer{ .allocator = a };
        errdefer ow.deinit();
        try ow.int(u64, w.currentClosedTs());
        try ow.int(u32, @intCast(deltas.items.len));
        for (deltas.items) |d| {
            try ow.blob(d.target_kind);
            try ow.blob(d.edge.field);
            try ow.blob(d.edge.target_key);
            try ow.blob(d.edge.source_kind);
            try ow.blob(d.edge.source_key);
            try ow.bytes.appendSlice(a, &d.edge.source_incarnation);
            try ow.bytes.appendSlice(a, &d.edge.source_revision);
            try ow.int(u64, d.edge.source_hlc);
        }
        return ow.bytes.toOwnedSlice(a);
    }

    if (std.mem.eql(u8, tag, "BKXR")) {
        const shard_id = try r.int(u64);
        const min_applied_idx = try r.int(u64);
        try r.end();
        const w = self.retainLocalShard(shard_id) orelse return error.ShardNotLocal;
        defer self.releaseShardWorker(w);
        w.waitApplyIdle();
        if (min_applied_idx != 0) try w.waitBackupCutReady(min_applied_idx, 0, 10 * std.time.ns_per_s);
        try w.flushPendingBulk();

        w.lock.lockUncancelable(self.io);
        var live_rev = w.indexer.exportLiveReverseEdges(a, &w.engine) catch |err| {
            w.lock.unlock(self.io);
            return err;
        };
        w.lock.unlock(self.io);
        defer live_rev.deinit();
        const rbuf = try shard_codec.encodeReverseBatch(a, shard_id, live_rev.edges);
        defer rbuf.release();
        return a.dupe(u8, rbuf.bytes());
    }

    if (std.mem.eql(u8, tag, "BKST")) {
        const restore_id = (try r.take(16))[0..16].*;
        const shard_id = try r.int(u64);
        try r.end();
        var sub_buf: [96]u8 = undefined;
        const sub = formatStageDir(&sub_buf, restore_id, shard_id);
        try self.dir.deleteTree(self.io, sub);
        var sdir = try self.dir.createDirPathOpen(self.io, sub, .{});
        if (comptime @import("builtin").os.tag != .windows) {
            _ = std.c.fchmod(sdir.handle, @as(std.c.mode_t, 0o700));
        }
        sdir.close(self.io);
        return a.dupe(u8, "OK");
    }

    if (std.mem.eql(u8, tag, "BKSC")) {
        const restore_id = (try r.take(16))[0..16].*;
        const shard_id = try r.int(u64);
        const part_id = try r.int(u32);
        const offset = try r.int(u64);
        const chunk = try r.blob();
        try r.end();

        const sio = self.storageIo();
        var sub_buf: [96]u8 = undefined;
        const sub = formatStageDir(&sub_buf, restore_id, shard_id);
        var sdir = try self.dir.openDir(self.io, sub, .{});
        defer sdir.close(self.io);

        var sname_buf: [40]u8 = undefined;
        const sname = formatBodyStageFile(&sname_buf, part_id);
        const pf = if (offset == 0)
            try createStageFile(self.io, sio, sdir, sname)
        else
            try sdir.openFile(sio, sname, .{ .mode = .read_write });
        defer pf.close(sio);
        if (chunk.len != 0) try pf.writePositionalAll(sio, chunk, offset);
        return a.dupe(u8, "OK");
    }

    if (std.mem.eql(u8, tag, "BKSS")) {
        const restore_id = (try r.take(16))[0..16].*;
        const shard_id = try r.int(u64);
        const offset = try r.int(u64);
        const chunk = try r.blob();
        try r.end();

        const sio = self.storageIo();
        var sub_buf: [96]u8 = undefined;
        const sub = formatStageDir(&sub_buf, restore_id, shard_id);
        var sdir = try self.dir.openDir(self.io, sub, .{});
        defer sdir.close(self.io);

        const sf = if (offset == 0)
            try createStageFile(self.io, sio, sdir, raw_state_stage_file)
        else
            try sdir.openFile(sio, raw_state_stage_file, .{ .mode = .read_write });
        defer sf.close(sio);
        if (chunk.len != 0) try sf.writePositionalAll(sio, chunk, offset);
        return a.dupe(u8, "OK");
    }

    if (std.mem.eql(u8, tag, "BKSR")) {
        const restore_id = (try r.take(16))[0..16].*;
        const shard_id = try r.int(u64);
        const offset = try r.int(u64);
        const rev_bytes = try r.blob();
        try r.end();

        const sio = self.storageIo();
        var sub_buf: [96]u8 = undefined;
        const sub = formatStageDir(&sub_buf, restore_id, shard_id);
        var sdir = try self.dir.openDir(self.io, sub, .{});
        defer sdir.close(self.io);

        const rf = if (offset == 0)
            try createStageFile(self.io, sio, sdir, incoming_rev_stage_file)
        else
            try sdir.openFile(sio, incoming_rev_stage_file, .{ .mode = .read_write });
        defer rf.close(sio);
        var len_le: [4]u8 = undefined;
        std.mem.writeInt(u32, &len_le, @intCast(rev_bytes.len), .little);
        try rf.writePositionalAll(sio, &len_le, offset);
        if (rev_bytes.len != 0) try rf.writePositionalAll(sio, rev_bytes, offset + 4);
        return a.dupe(u8, "OK");
    }

    if (std.mem.eql(u8, tag, "BKCN")) {
        const restore_id = (try r.take(16))[0..16].*;
        try r.end();
        var hex: [32]u8 = undefined;
        _ = backup_repo.encodeHex(16, restore_id, &hex);
        var prefix_buf: [32]u8 = undefined;
        const prefix = std.fmt.bufPrint(&prefix_buf, "restore-{s}-", .{hex[0..16]}) catch unreachable;

        if (self.dir.openDir(self.io, "shards", .{ .iterate = true })) |sdir_val| {
            var sdir = sdir_val;
            defer sdir.close(self.io);
            var names: std.ArrayList([]u8) = .empty;
            defer {
                for (names.items) |nm| a.free(nm);
                names.deinit(a);
            }
            var it = sdir.iterate();
            while (it.next(self.io) catch null) |entry| {
                if (entry.kind == .directory and std.mem.startsWith(u8, entry.name, prefix)) {
                    const dup = a.dupe(u8, entry.name) catch continue;
                    names.append(a, dup) catch {
                        a.free(dup);
                    };
                }
            }
            for (names.items) |nm| sdir.deleteTree(self.io, nm) catch {};
        } else |_| {}
        return a.dupe(u8, "OK");
    }

    if (std.mem.eql(u8, tag, "BKIN")) {
        const restore_id = (try r.take(16))[0..16].*;
        const shard_id = try r.int(u64);
        const kind = try r.blob();
        const range_first = try r.int(u64);
        const range_last = try r.int(u64);
        const restore_index = try r.int(u64);
        const restore_term = try r.int(u64);
        const restore_cut_hlc = try r.int(u64);
        const nv = try r.count(8);
        const voters = try a.alloc(t.NodeId, nv);
        defer a.free(voters);
        for (voters) |*v| v.* = try r.int(u64);
        const schema_bytes = try r.blob();
        const n_parts = try r.count(12);
        const part_specs = try a.alloc(shard_engine_mod.StagedPartSpec, n_parts);
        defer a.free(part_specs);
        for (part_specs) |*ps| {
            ps.* = .{ .pid = try r.int(u32), .total_bytes = try r.int(u64) };
        }
        const expected_rev_bytes = try r.int(u64);
        try r.end();

        try installStagedRestoredShardOnLocalNode(
            self,
            a,
            restore_id,
            shard_id,
            kind,
            range_first,
            range_last,
            restore_index,
            restore_term,
            restore_cut_hlc,
            voters,
            schema_bytes,
            part_specs,
            expected_rev_bytes,
        );
        return a.dupe(u8, "OK");
    }

    return error.InvalidPeerBackupRpc;
}

fn createStageFile(raw_io: std.Io, sio: std.Io, dir: std.Io.Dir, sub_path: []const u8) !std.Io.File {
    if (dir.statFile(raw_io, sub_path, .{ .follow_symlinks = false })) |st| {
        if (st.kind != .file) return error.InvalidRepoPath;
    } else |err| switch (err) {
        error.FileNotFound => {},
        else => return err,
    }
    const perms: std.Io.File.Permissions = if (comptime @import("builtin").os.tag != .windows) .fromMode(0o600) else .default_file;
    const f = try dir.createFile(sio, sub_path, .{ .read = true, .truncate = true, .permissions = perms });
    errdefer f.close(sio);
    if (comptime @import("builtin").os.tag != .windows) {
        try f.setPermissions(raw_io, .fromMode(0o600));
    }
    return f;
}

fn formatStageDir(buf: *[96]u8, restore_id: [16]u8, shard_id: u64) []const u8 {
    var hex: [32]u8 = undefined;
    _ = backup_repo.encodeHex(16, restore_id, &hex);
    return std.fmt.bufPrint(buf, "shards/restore-{s}-{d}", .{ hex[0..16], shard_id }) catch unreachable;
}

fn installStagedRestoredShardOnLocalNode(
    self: *ClusterNode,
    a: A,
    restore_id: [16]u8,
    shard_id: u64,
    kind: []const u8,
    range_first: u64,
    range_last: u64,
    restore_index: u64,
    restore_term: u64,
    restore_cut_hlc: hlc.Timestamp,
    voters: []const t.NodeId,
    schema_bytes: []const u8,
    part_specs: []const shard_engine_mod.StagedPartSpec,
    expected_rev_bytes: u64,
) !void {
    var stage_buf: [96]u8 = undefined;
    const stage_sub = formatStageDir(&stage_buf, restore_id, shard_id);
    defer self.dir.deleteTree(self.io, stage_sub) catch {};

    const target_schema: *source_schema.Schema = try schema_def.Definition.decodeSingleSchema(self.native_env, schema_bytes, self.plan.providers);
    defer target_schema.release();
    if (!std.mem.eql(u8, target_schema.kind, kind)) return error.WrongEntityKind;

    const gid = raft_host.shardGroup(shard_id);
    self.install.install_lock.lockUncancelable(self.io);
    defer self.install.install_lock.unlock(self.io);

    // Pre-check Raft commit / applied watermark BEFORE touching live shard directory on disk!
    var existing_worker: ?*ShardWorker = null;
    defer if (existing_worker) |ew| self.releaseShardWorker(ew);
    var local_cipher: ?at_rest_cipher.ActiveKey = null;
    defer if (local_cipher) |*lc| lc.wipe();
    {
        self.raft_lock.lockUncancelable(self.io);
        defer self.raft_lock.unlock(self.io);
        if (self.raft_host.groups.get(gid)) |rep| {
            if (restore_index < rep.core.hard.commit or restore_index < rep.applied_index) {
                return error.RecoverySnapshotStale;
            }
        }
        existing_worker = self.retainLocalShardLocked(shard_id);
    }
    if (existing_worker) |ew| {
        ew.waitApplyIdle();
        ew.lock.lockUncancelable(self.io);
        if (ew.engine.bodies.cipher) |ring| local_cipher = ring.primary;
        ew.lock.unlock(self.io);
    }
    if (local_cipher == null) {
        if (self.cipher_handle) |ch| local_cipher = ch.primaryKey();
    }

    var rev_arena = std.heap.ArenaAllocator.init(a);
    defer rev_arena.deinit();
    var rev_list: std.ArrayList(IncomingReverseEdge) = .empty;
    defer rev_list.deinit(a);

    // 1. Validate every staged `.brb` part file (Zstd + CRC32C + optional local AEAD transcode),
    //    decode staged `raw_state.ckpt` + `incoming_rev.bin`, and write `0o600` `shard.ckpt` BEFORE touching `shards/shard-<id>`!
    {
        const sio = self.storageIo();
        var sdir = try self.dir.openDir(self.io, stage_sub, .{});
        defer sdir.close(self.io);

        for (part_specs) |ps| {
            var sname_buf: [40]u8 = undefined;
            const sname = formatBodyStageFile(&sname_buf, ps.pid);
            const st_file = try sdir.openFile(sio, sname, .{ .mode = .read_only });
            defer st_file.close(sio);
            const st_sz = (try st_file.stat(sio)).size;
            if (st_sz != ps.total_bytes) return error.CorruptBodyBlock;

            // Stream-validate & transcode block-by-block into `body-<pid>.brb` (`ZS-356`, zero 64 MiB+ RAM buffer!).
            var pname_buf: [32]u8 = undefined;
            const pname = BodyStore.formatPartFileName(&pname_buf, ps.pid);
            const pf = try backup_repo.createPrivateFile(self.io, sdir, pname);
            errdefer pf.close(self.io);
            if (ps.total_bytes != 0) {
                try BodyStore.verifyAndTranscodeCanonicalPartFile(
                    a,
                    sio,
                    st_file,
                    ps.total_bytes,
                    self.io,
                    pf,
                    ps.pid,
                    local_cipher,
                    null,
                );
            }
            try durability.file(self.io, pf);
            pf.close(self.io);
            sdir.deleteFile(self.io, sname) catch |err| switch (err) {
                error.FileNotFound => {},
                else => return err,
            };
        }

        var st = blk_st: {
            const sf = try sdir.openFile(sio, raw_state_stage_file, .{ .mode = .read_only });
            defer sf.close(sio);
            const st_stat = try sf.stat(sio);
            break :blk_st try shard_engine_mod.readCheckpointFromFile(a, sio, sf, st_stat.size);
        };
        defer st.deinit();
        sdir.deleteFile(self.io, raw_state_stage_file) catch |err| switch (err) {
            error.FileNotFound => {},
            else => return err,
        };

        if (expected_rev_bytes == 0) {
            if (sdir.openFile(sio, incoming_rev_stage_file, .{ .mode = .read_only })) |rf| {
                rf.close(sio);
                return error.CorruptBackupBlob;
            } else |err| switch (err) {
                error.FileNotFound => {},
                else => return err,
            }
        } else {
            const rf = try sdir.openFile(sio, incoming_rev_stage_file, .{ .mode = .read_only });
            const rstat = try rf.stat(sio);
            if (rstat.size != expected_rev_bytes) {
                rf.close(sio);
                return error.CorruptBackupBlob;
            }
            const rlen = std.math.cast(usize, rstat.size) orelse {
                rf.close(sio);
                return error.CorruptBackupBlob;
            };
            const rbytes = try rev_arena.allocator().alloc(u8, rlen);
            if (try rf.readPositionalAll(sio, rbytes, 0) != rlen) {
                rf.close(sio);
                return error.CorruptBackupBlob;
            }
            rf.close(sio);
            sdir.deleteFile(self.io, incoming_rev_stage_file) catch |err| switch (err) {
                error.FileNotFound => {},
                else => return err,
            };

            var roff: usize = 0;
            while (roff < rbytes.len) {
                if (rbytes.len - roff < 4) return error.CorruptBackupBlob;
                const flen = std.mem.readInt(u32, rbytes[roff..][0..4], .little);
                roff += 4;
                if (rbytes.len - roff < flen) return error.CorruptBackupBlob;
                const dec = try shard_codec.decodeReverseBatch(rev_arena.allocator(), rbytes[roff .. roff + flen]);
                if (dec.shard_id != shard_id) return error.WrongShardCheckpoint;
                try rev_list.appendSlice(a, dec.edges);
                roff += flen;
            }
        }

        if (st.shard_id != shard_id) return error.WrongShardCheckpoint;
        st.applied_index = restore_index;
        st.applied_term = restore_term;
        st.last_hlc = @max(st.last_hlc, restore_cut_hlc);
        // Keep restored shards durably fenced across Step 6 -> Step 8 until Step 7
        // `sib.pending_rev` and Step 8 `install_restored_topology` both succeed!
        st.topology_frozen = true;
        st.freeze_epoch = restore_cut_hlc;

        _ = try shard_engine_mod.writeCheckpointStreamAtomic(a, self.io, sdir, shard_id, &st, self.cipher_handle);
        try shard_codec.writeShardSchemaForIndexWithCipher(a, self.io, sdir, restore_index, target_schema, self.cipher_handle);
        try durability.directory(self.io, sdir);
    }

    _ = try self.raft_host.clock.observeCommitted(restore_cut_hlc);

    const sorted_voters = try a.dupe(t.NodeId, voters);
    defer a.free(sorted_voters);
    std.mem.sort(t.NodeId, sorted_voters, {}, std.sort.asc(t.NodeId));

    // Re-verify Raft watermark immediately before destructive file swap!
    {
        self.raft_lock.lockUncancelable(self.io);
        defer self.raft_lock.unlock(self.io);
        if (self.raft_host.groups.get(gid)) |rep| {
            if (restore_index < rep.core.hard.commit or restore_index < rep.applied_index) {
                return error.RecoverySnapshotStale;
            }
        }
    }

    var ckpt_digest: [32]u8 = @splat(0);
    if (existing_worker) |w| {
        var stage_dir = try self.dir.openDir(self.io, stage_sub, .{ .iterate = true });
        defer stage_dir.close(self.io);

        const rcpt = try w.hotReinstallFromStage(.{
            .stage_dir = stage_dir,
            .part_specs = part_specs,
            .target_schema = target_schema,
            .rev_edges = rev_list.items,
            .body_part_bytes = self.plan.body_part_bytes,
            .rebind_range = .{ .kind = kind, .range_first = range_first, .range_last = range_last },
            .force_durable_freeze_epoch = restore_cut_hlc,
            .keep_fenced_until_raft_align = true,
        });
        ckpt_digest = rcpt.digest;
        try cluster_control.replaceSchema(self, target_schema);

        {
            self.raft_lock.lockUncancelable(self.io);
            defer self.raft_lock.unlock(self.io);
            w.waitApplyIdle();
            const unlinked = self.raft_host.installRestoredGroupSnapshot(gid, .{
                .index = restore_index,
                .term = restore_term,
                .configuration = .{ .incoming = sorted_voters },
                .manifest = ckpt_digest,
            }) catch |err| {
                // Keep BOTH `apply_failed_atomic` and `lock_apply_failed` visibly latched!
                w.recordApplyFailure(err);
                return err;
            };
            if (unlinked != 0) _ = self.wal_unlinked_count.fetchAdd(unlinked, .monotonic);
            self.raft_host.setGroupRestorePause(gid, std.Io.Clock.awake.now(self.io).nanoseconds + restore_pause_lease_ns);
            w.clearApplyFailureAfterRecovery();
            w.observePeerReverseAcked(restore_index);
            reverse_coordinator.purgeOriginsUpTo(self, shard_id, restore_index);
            self.raft_cond.broadcast(self.io);
            self.router.observeClosed(shard_id, w.currentClosedTs()) catch |err| {
                std.log.warn("ClusterNode restore hot reinstall shard={d} observeClosed failed: {s}", .{ shard_id, @errorName(err) });
            };
        }
        self.disk_guard.noteActivity();
        return;
    }

    try cluster_control.replaceSchema(self, target_schema);
    // Fresh mount on wiped / newly assigned voter: rename `stage_sub` -> `shards/shard-<id>` atomically!
    var target_sub_buf: [64]u8 = undefined;
    const target_sub = std.fmt.bufPrint(&target_sub_buf, "shards/shard-{d}", .{shard_id}) catch unreachable;
    self.dir.deleteTree(self.io, target_sub) catch {};
    try self.dir.createDirPath(self.io, "shards");
    try self.dir.rename(stage_sub, self.dir, target_sub, self.io);

    var sdir = try self.dir.openDir(self.io, target_sub, .{ .iterate = true });
    var dir_transferred = false;
    errdefer if (!dir_transferred) sdir.close(self.io);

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
        target_schema,
        self.plan.providers,
        lane_limits,
        self.plan.body_part_bytes,
        .{ .auto_rebuild = false, .cipher_handle = self.cipher_handle },
    );
    errdefer if (!dir_transferred) worker.destroy();

    const per_shard_lanes: usize = @min(@max(self.plan.cpu_workers, 1), 4);
    worker.indexer.setIndexExecutor(self.work_exec, per_shard_lanes);
    {
        worker.lock.lockUncancelable(self.io);
        worker.engine.state.topology_frozen = true;
        worker.engine.state.freeze_epoch = @max(worker.engine.state.freeze_epoch, restore_cut_hlc);
        worker.topology_frozen_atomic.store(true, .release);
        worker.lock.unlock(self.io);
    }
    worker.setTopologyFenced(true);
    worker.durable_frozen_committed.store(true, .release);
    try worker.rebuildIndexFromBodyStoreWithReverse(rev_list.items);
    const receipt = try worker.saveCheckpointDiskWithFence(null);
    ckpt_digest = receipt.digest;

    {
        self.raft_lock.lockUncancelable(self.io);
        defer self.raft_lock.unlock(self.io);
        // Commit durable WAL tombstone BEFORE clearing `boot_unmounted_wal` or mounting
        // the restored worker so an `ENOSPC`/EIO failure never leaves stale WAL records
        // that could resurrect on restart (`ZS-480`).
        if (self.raft_host.groups.contains(gid)) {
            self.raft_host.removeGroup(gid) catch |err| {
                if (err == error.NoSpaceLeft) self.disk_guard.tripEnospc();
                self.install.recordPendingWalTombstone(self.allocator, gid);
                return err;
            };
        } else {
            _ = self.raft_host.wal.resetGroup(gid) catch |err| {
                if (err == error.NoSpaceLeft) self.disk_guard.tripEnospc();
                self.install.recordPendingWalTombstone(self.allocator, gid);
                return err;
            };
        }
        _ = self.install.pending_wal_tombstones.remove(gid);
        if (self.install.boot_unmounted_wal.fetchRemove(gid)) |kv| {
            var old_rg = kv.value;
            old_rg.deinit(self.allocator);
        }
        worker.staged_pending_meta = true;
        worker.staged_meta_topology_epoch = self.meta.topology_epoch;
        worker.staged_at_ns = std.Io.Clock.awake.now(self.io).nanoseconds;
        try self.registerMountedLocalShard(shard_id, sorted_voters, worker, null, &dir_transferred);
        const unlinked = self.raft_host.installRestoredGroupSnapshot(gid, .{
            .index = restore_index,
            .term = restore_term,
            .configuration = .{ .incoming = sorted_voters },
            .manifest = ckpt_digest,
        }) catch |err| {
            // Roll back partial mount under `raft_lock` infallibly (`detachGroupMemory`) so
            // `local_shards` & `raft_host.groups` never diverge or leak an uninitialized staged
            // worker, and queue durable WAL tombstone if `wal.resetGroup` fails (`ZS-386`, `ZS-480`).
            if (err == error.NoSpaceLeft) self.disk_guard.tripEnospc();
            _ = self.local_shards.remove(shard_id);
            _ = self.raft_host.detachGroupMemory(gid);
            _ = self.raft_host.wal.resetGroup(gid) catch |werr| blk_w: {
                if (werr == error.NoSpaceLeft) self.disk_guard.tripEnospc();
                self.install.recordPendingWalTombstone(self.allocator, gid);
                break :blk_w 0;
            };
            self.rebalancePerShardLanesLocked();
            self.refreshRouteCacheLocked();
            dir_transferred = false;
            return err;
        };
        if (unlinked != 0) _ = self.wal_unlinked_count.fetchAdd(unlinked, .monotonic);
        self.raft_host.setGroupRestorePause(gid, std.Io.Clock.awake.now(self.io).nanoseconds + restore_pause_lease_ns);
        worker.observePeerReverseAcked(restore_index);
        self.refreshRouteCacheLocked();
        self.raft_cond.broadcast(self.io);
    }
    try self.router.observeClosed(shard_id, worker.currentClosedTs());
}

