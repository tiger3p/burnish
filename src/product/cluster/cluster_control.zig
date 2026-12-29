//! Cluster Control Plane (`Meta-Raft` Sync, Joint Consensus & Management RPCs).
//!
//! Owns Group 0 (`Meta-Raft`) leader submission and state synchronization
//! (`submitToMetaLeader`, `syncMetaFromLeader`, `syncSchemasFromMeta`,
//! `saveMetaCheckpointBestEffort`, `replaceSchema`), Raft Ch. 6 joint-consensus
//! configuration transitions (`driveGroupConfiguration`), and external domain
//! management task state machines:
//! - Online schema evolution (`begin_schema` / `get_schema` / `cancel_schema`)
//! - Physical replica layout transitions (`begin_layout` / `get_layout` / `cancel_layout`)
//! - `Meta-Raft` voter/learner membership changes (`begin_membership` / `get_membership`)
//! - Shard leadership transfer (`begin_owner` / `get_owner`)
const std = @import("std");
const envs = @import("../../runtime/environment.zig");
const t = @import("../consensus/types.zig");
const durability = @import("../journal/durability.zig");
const codec = @import("../codec.zig");
const raft_host = @import("../host/raft_host.zig");
const meta_state = @import("meta_state.zig");
const shard_codec = @import("shard_codec.zig");
const shard_split = @import("shard_split.zig");
const shard_worker = @import("shard_worker.zig");
const ShardWorker = shard_worker.ShardWorker;
const schema_def = @import("schema_def.zig");
const source_schema = @import("../source/schema.zig");
const wire = @import("../../protocol/client/root.zig");
const native_session = @import("../gateway/native_session.zig");
const gw_output = @import("../gateway/output.zig");
const cluster_ingest = @import("cluster_ingest.zig");
const cluster_rebalance = @import("cluster_rebalance.zig");
const cluster_iam = @import("cluster_iam.zig");
const cluster_backup = @import("cluster_backup.zig");
const reverse_coordinator = @import("reverse_coordinator.zig");
const meta_task = @import("meta_task.zig");
const cluster_node = @import("cluster_node.zig");
const ClusterNode = cluster_node.ClusterNode;

pub fn replaceSchema(self: *ClusterNode, next: *source_schema.Schema) !void {
    const retained = try next.retain();
    errdefer retained.release();
    var old_to_release: ?*source_schema.Schema = null;
    {
        self.schema_lock.lockUncancelable(self.io);
        defer self.schema_lock.unlock(self.io);
        const gop = try self.schemas.getOrPut(self.allocator, retained.kind);
        if (gop.found_existing) {
            old_to_release = gop.value_ptr.*;
        }
        gop.key_ptr.* = retained.kind;
        gop.value_ptr.* = retained;
    }
    if (old_to_release) |old| {
        const changed = !std.mem.eql(u8, &old.fingerprint, &retained.fingerprint);
        old.release();
        if (changed) cluster_ingest.failOpenIngestSessionsForKind(self, retained.kind);
    }
}

/// Collect the sorted, deduplicated set of authoritative active cluster node IDs
/// derived strictly from `MetaState` (`meta_voters` + `meta_learners` when
/// `has_meta_membership` is true, else bootstrap `plan.meta_voters`, unioned with
/// live `placements[*].voters`). Permanently evicted initial peers are excluded (`ZS-385`).
pub fn collectActiveClusterNodeIds(self: *ClusterNode, a: std.mem.Allocator) ![]t.NodeId {
    var ids_list: std.ArrayList(t.NodeId) = .empty;
    errdefer ids_list.deinit(a);
    {
        self.raft_lock.lockUncancelable(self.io);
        defer self.raft_lock.unlock(self.io);
        if (self.meta.has_meta_membership) {
            for (self.meta.meta_voters) |v| {
                if (v != 0 and !t.has(ids_list.items, v)) try ids_list.append(a, v);
            }
            for (self.meta.meta_learners) |v| {
                if (v != 0 and !t.has(ids_list.items, v)) try ids_list.append(a, v);
            }
        } else {
            for (self.plan.meta_voters) |v| {
                if (v != 0 and !t.has(ids_list.items, v)) try ids_list.append(a, v);
            }
        }
        var pit = self.meta.placements.valueIterator();
        while (pit.next()) |p| {
            for (p.voters) |v| {
                if (v != 0 and !t.has(ids_list.items, v)) try ids_list.append(a, v);
            }
        }
        if (ids_list.items.len == 0 and self.node_id != 0) {
            try ids_list.append(a, self.node_id);
        }
    }
    std.mem.sort(t.NodeId, ids_list.items, {}, std.sort.asc(t.NodeId));
    return ids_list.toOwnedSlice(a);
}

/// True iff `nid` is an authoritative active cluster member in `MetaState`
/// (`meta_voters`/`meta_learners` once `has_meta_membership` is committed, else
/// bootstrap `plan.meta_voters`, unioned with live `placements[*].voters`).
/// Caller holds `self.raft_lock` (`ZS-385`).
pub fn isActiveClusterMemberLocked(self: *ClusterNode, nid: t.NodeId) bool {
    if (nid == 0) return false;
    if (self.meta.has_meta_membership) {
        if (t.has(self.meta.meta_voters, nid) or t.has(self.meta.meta_learners, nid)) return true;
    } else if (self.plan.meta_voters.len != 0) {
        if (t.has(self.plan.meta_voters, nid)) return true;
    } else if (nid == self.node_id) {
        return true;
    }
    var pit = self.meta.placements.valueIterator();
    while (pit.next()) |p| {
        if (t.has(p.voters, nid)) return true;
    }
    return false;
}

/// True iff `nid` is a dialable/known peer (`self.node_id`, `plan.peers`, live
/// `PeerRpc` peer, or active cluster member). Used to validate target node IDs
/// when adding new nodes in `begin_layout`, `begin_membership`, and `begin_owner` (`ZS-385`).
fn isKnownNode(self: *ClusterNode, nid: t.NodeId) bool {
    if (nid == 0) return false;
    if (nid == self.node_id) return true;
    for (self.plan.peers) |p| if (p.node_id == nid) return true;
    if (self.rpc.hasPeer(nid)) return true;
    self.raft_lock.lockUncancelable(self.io);
    defer self.raft_lock.unlock(self.io);
    return isActiveClusterMemberLocked(self, nid);
}

pub fn collectAllPeerIds(self: *ClusterNode, out: *std.ArrayList(t.NodeId)) !void {
    for (self.plan.peers) |p| {
        if (p.node_id != 0 and p.node_id != self.node_id and !t.has(out.items, p.node_id)) {
            try out.append(self.allocator, p.node_id);
        }
    }
    try self.rpc.copyPeerIds(self.allocator, out);
}

/// Submit a `BRMETA01` control command to the `Group 0` (`Meta-Raft`) leader
/// (locally if this node leads Group 0, otherwise forwarded via `PeerRpc`).
/// Retries seamlessly across transient `NotLeader` / leadership handoff windows.
pub fn submitToMetaLeader(self: *ClusterNode, cmd: *t.Buffer, timeout_ns: u64) !void {
    const deadline = std.Io.Clock.awake.now(self.io).nanoseconds + @as(i96, @intCast(timeout_ns));

    var req_w = codec.Writer{ .allocator = self.allocator };
    defer req_w.deinit();
    try req_w.int(u64, 0); // shard_id == 0 -> Meta-Raft Group 0
    try req_w.blob(cmd.bytes());

    while (true) {
        if (self.stopping.load(.acquire)) return error.NodeStopped;
        self.raft_lock.lockUncancelable(self.io);
        const raw_local_leader = self.raft_host.isLeader(t.meta_group);
        const hint_leader = self.raft_host.groupLeader(t.meta_group);
        const voter_count: usize = if (self.raft_host.groups.get(t.meta_group)) |g| g.core.configuration.incoming.len else self.plan.meta_voters.len;
        self.raft_lock.unlock(self.io);

        const local_is_leader = raw_local_leader and (!self.draining.load(.acquire) or voter_count <= 1);
        if (local_is_leader) {
            const now = std.Io.Clock.awake.now(self.io).nanoseconds;
            const rem: u64 = if (deadline > now) @intCast(deadline - now) else 1;
            if (self.proposeLocalAndWait(t.meta_group, 0, cmd, rem, null)) |_| {
                return;
            } else |err| switch (err) {
                error.NotLeader => {},
                else => return err,
            }
        }

        var cands: std.ArrayList(t.NodeId) = .empty;
        defer cands.deinit(self.allocator);
        if (hint_leader != 0 and hint_leader != self.node_id) try cands.append(self.allocator, hint_leader);
        for (self.plan.meta_voters) |v| {
            if (v != self.node_id and !t.has(cands.items, v)) try cands.append(self.allocator, v);
        }
        try collectAllPeerIds(self, &cands);

        for (cands.items) |v| {
            if (self.stopping.load(.acquire)) return error.NodeStopped;
            const now = std.Io.Clock.awake.now(self.io).nanoseconds;
            if (now >= deadline) return error.ShardUnavailable;
            const rpc_to: u64 = @intCast(@min(@as(i96, 3 * std.time.ns_per_s), deadline - now));
            if (self.rpc.call(v, .forward_write, req_w.bytes.items, rpc_to)) |reply| {
                self.allocator.free(reply);
                return;
            } else |_| {}
        }

        const now2 = std.Io.Clock.awake.now(self.io).nanoseconds;
        if (now2 >= deadline) return error.ShardUnavailable;
        self.raft_lock.lockUncancelable(self.io);
        if (!self.stopping.load(.acquire)) {
            self.raft_cond.waitTimeout(self.io, &self.raft_lock, .{
                .duration = .{ .raw = .fromNanoseconds(@intCast(@min(deadline - now2, 20 * std.time.ns_per_ms))), .clock = .awake },
            }) catch {};
        }
        self.raft_lock.unlock(self.io);
    }
}

/// Refresh `self.schemas` from any newer schema persisted in `self.meta.schemas`.
pub fn syncSchemasFromMeta(self: *ClusterNode) !void {
    const Item = struct { kind: []u8, fp: [32]u8, bytes: []u8 };
    var pending: std.ArrayList(Item) = .empty;
    defer {
        for (pending.items) |it| {
            self.allocator.free(it.kind);
            self.allocator.free(it.bytes);
        }
        pending.deinit(self.allocator);
    }
    var live_kinds: std.StringHashMapUnmanaged(void) = .empty;
    defer {
        var kit = live_kinds.keyIterator();
        while (kit.next()) |kp| self.allocator.free(kp.*);
        live_kinds.deinit(self.allocator);
    }
    var meta_ready = false;
    {
        self.raft_lock.lockUncancelable(self.io);
        defer self.raft_lock.unlock(self.io);
        meta_ready = (self.meta.applied_index > 0 and (self.meta.placements.count() > 0 or self.meta.schemas.count() > 0 or self.meta.topology_epoch > 0)) or
            (self.plan.shards.len == 0 and self.meta.placements.count() == 0 and self.meta.schemas.count() == 0);
        var it = self.meta.schemas.iterator();
        while (it.next()) |kv| {
            const k = try self.allocator.dupe(u8, kv.key_ptr.*);
            errdefer self.allocator.free(k);
            const b = try self.allocator.dupe(u8, kv.value_ptr.schema_bytes);
            errdefer self.allocator.free(b);
            try pending.append(self.allocator, .{
                .kind = k,
                .fp = kv.value_ptr.fingerprint,
                .bytes = b,
            });
            if (!live_kinds.contains(kv.key_ptr.*)) {
                const lk = try self.allocator.dupe(u8, kv.key_ptr.*);
                errdefer self.allocator.free(lk);
                try live_kinds.put(self.allocator, lk, {});
            }
        }
        var pit = self.meta.placements.valueIterator();
        while (pit.next()) |p| {
            if (!live_kinds.contains(p.kind)) {
                const lk = try self.allocator.dupe(u8, p.kind);
                errdefer self.allocator.free(lk);
                try live_kinds.put(self.allocator, lk, {});
            }
        }
    }
    for (pending.items) |it| {
        const matches = blk: {
            self.schema_lock.lockUncancelable(self.io);
            defer self.schema_lock.unlock(self.io);
            if (self.schemas.get(it.kind)) |cur| {
                break :blk std.mem.eql(u8, &cur.fingerprint, &it.fp);
            }
            break :blk false;
        };
        if (!matches) {
            const decoded = try schema_def.Definition.decodeSingleSchema(self.native_env, it.bytes, self.plan.providers);
            defer decoded.release();
            try replaceSchema(self, decoded);
        }
    }
    if (meta_ready) {
        var to_release: std.ArrayList(*source_schema.Schema) = .empty;
        defer {
            for (to_release.items) |s| s.release();
            to_release.deinit(self.allocator);
        }
        var stale_keys: std.ArrayList([]const u8) = .empty;
        defer stale_keys.deinit(self.allocator);
        {
            self.schema_lock.lockUncancelable(self.io);
            defer self.schema_lock.unlock(self.io);
            const cap = self.schemas.count();
            try stale_keys.ensureTotalCapacity(self.allocator, cap);
            try to_release.ensureTotalCapacity(self.allocator, cap);
            var sit = self.schemas.keyIterator();
            while (sit.next()) |kp| {
                if (!live_kinds.contains(kp.*)) {
                    stale_keys.appendAssumeCapacity(kp.*);
                }
            }
            for (stale_keys.items) |sk| {
                if (self.schemas.fetchRemove(sk)) |kv| {
                    to_release.appendAssumeCapacity(kv.value);
                }
            }
        }
    }
}

pub fn saveMetaCheckpointBestEffort(self: *ClusterNode) void {
    var snap_bytes: ?[]u8 = null;
    var meta_idx: u64 = 0;
    {
        self.raft_lock.lockUncancelable(self.io);
        defer self.raft_lock.unlock(self.io);
        if (self.meta.applied_index != 0) {
            snap_bytes = self.meta.encodeSnapshot(self.allocator) catch null;
            meta_idx = self.meta.applied_index;
        }
    }
    const bytes = snap_bytes orelse return;
    defer {
        if (self.cipher_handle != null) std.crypto.secureZero(u8, bytes);
        self.allocator.free(bytes);
    }
    self.writeMetaCheckpointAtomic(bytes, meta_idx) catch |err| {
        if (err == error.NoSpaceLeft or err == error.JournalSpaceExhausted) self.disk_guard.tripEnospc();
        std.log.warn("ClusterNode saveMetaCheckpointBestEffort idx={d} failed: {s}", .{ meta_idx, @errorName(err) });
    };
}

/// Decode and adopt a fresher `MetaState` snapshot (used by `"MPUL"`, inline `"SCHR"`,
/// and inline `"UNMT"` so leaf peer RPCs never issue outbound `"MPUL"` round-trips).
pub fn adoptMetaSnapshot(self: *ClusterNode, snap_bytes: []const u8) !bool {
    const restored = try meta_state.MetaState.decodeSnapshot(self.allocator, snap_bytes);
    var adopted = false;
    {
        self.raft_lock.lockUncancelable(self.io);
        defer self.raft_lock.unlock(self.io);
        if (restored.applied_index > self.meta.applied_index) {
            self.meta.deinit();
            self.meta = restored;
            self.refreshRouteCacheLocked();
            self.raft_cond.broadcast(self.io);
            adopted = true;
        }
    }
    if (adopted) {
        syncSchemasFromMeta(self) catch |err| {
            self.install.meta_reconcile_needed.store(true, .release);
            self.scheduleReconcileLocalShards();
            return err;
        };
        cluster_iam.syncIamFromMeta(self);
        self.scheduleReconcileLocalShards();
        return true;
    }
    var discard = restored;
    discard.deinit();
    return false;
}

/// Pull the latest Group 0 `MetaState` snapshot directly from the current
/// Meta-Raft leader via leader-only `"MPUL"` RPC (non-leaders return
/// `error.NotLeader`, so stale followers are never accepted).
pub fn syncMetaFromLeader(self: *ClusterNode) void {
    _ = syncMetaFromLeaderChecked(self);
}

/// Same as `syncMetaFromLeader`, returning `true` iff this node IS the live
/// Meta-Raft leader or successfully synced a snapshot from the live leader.
pub fn syncMetaFromLeaderChecked(self: *ClusterNode) bool {
    const meta_info = blk: {
        self.raft_lock.lockUncancelable(self.io);
        defer self.raft_lock.unlock(self.io);
        break :blk .{
            .is_leader = self.raft_host.isLeader(t.meta_group),
            .hint = self.raft_host.groupLeader(t.meta_group),
        };
    };
    if (meta_info.is_leader) {
        syncSchemasFromMeta(self) catch |err| {
            std.log.warn("ClusterNode syncMetaFromLeaderChecked leader schema sync failed: {s}", .{@errorName(err)});
            self.install.meta_reconcile_needed.store(true, .release);
            self.scheduleReconcileLocalShards();
            return false;
        };
        cluster_iam.syncIamFromMeta(self);
        return true;
    }

    const req = "MPUL";
    var cands: std.ArrayList(t.NodeId) = .empty;
    defer cands.deinit(self.allocator);
    if (meta_info.hint != 0 and meta_info.hint != self.node_id) {
        cands.append(self.allocator, meta_info.hint) catch return false;
    }
    for (self.plan.meta_voters) |v| {
        if (v != self.node_id and !t.has(cands.items, v)) {
            cands.append(self.allocator, v) catch return false;
        }
    }
    collectAllPeerIds(self, &cands) catch return false;

    for (cands.items) |v| {
        const snap = self.rpc.call(v, .shard_snapshot, req, 3 * std.time.ns_per_s) catch continue;
        defer self.allocator.free(snap);
        _ = adoptMetaSnapshot(self, snap) catch continue;
        return true;
    }
    return false;
}

pub fn requireClusterPerm(call: *const native_session.RequestContext, bit: u32) !void {
    if (!call.principal.allowsCluster(bit)) return error.Forbidden;
}

pub fn requireAnyClusterPerm(call: *const native_session.RequestContext, bits: u32) !void {
    if ((call.principal.effectiveClusterPerms() & bits) == 0) return error.Forbidden;
}

/// Resolve the live Shard-Raft leader of `shard_id` by checking local state
/// first, then querying placement voters via leaf `"LDRQ"` RPC, falling back
/// to gossip/Meta hints only if needed.
pub fn resolveLiveShardLeader(self: *ClusterNode, shard_id: u64, voters: []const t.NodeId) u64 {
    const gid = raft_host.shardGroup(shard_id);
    const local_ldr = blk: {
        self.raft_lock.lockUncancelable(self.io);
        defer self.raft_lock.unlock(self.io);
        break :blk self.raft_host.groupLeader(gid);
    };
    if (local_ldr != 0) return local_ldr;

    var req: [12]u8 = undefined;
    @memcpy(req[0..4], "LDRQ");
    std.mem.writeInt(u64, req[4..12], gid, .little);
    for (voters) |v| {
        if (v == self.node_id) continue;
        if (self.rpc.call(v, .shard_snapshot, &req, 1500 * std.time.ns_per_ms)) |rep| {
            defer self.allocator.free(rep);
            if (rep.len == 8) {
                const ldr = std.mem.readInt(u64, rep[0..8], .little);
                if (ldr != 0) return ldr;
            }
        } else |_| {}
    }

    self.leader_lock.lockUncancelable(self.io);
    const gossip_ldr = self.getShardLeaderHintLocked(shard_id) orelse 0;
    self.leader_lock.unlock(self.io);
    if (gossip_ldr != 0) return gossip_ldr;

    self.raft_lock.lockUncancelable(self.io);
    defer self.raft_lock.unlock(self.io);
    return self.meta.shard_owners.get(shard_id) orelse 0;
}

/// Fetch the live Group 0 (`Meta-Raft`) `(voters, learners)` configuration
/// directly from the current Meta-Raft leader (locally or via `"MCFG"` RPC).
fn fetchLiveMetaConfig(self: *ClusterNode) !struct { voters: []t.NodeId, learners: []t.NodeId } {
    {
        self.raft_lock.lockUncancelable(self.io);
        defer self.raft_lock.unlock(self.io);
        if (self.raft_host.groups.get(t.meta_group)) |rep| {
            if (rep.core.role == .leader) {
                const vs = try self.allocator.dupe(t.NodeId, rep.core.configuration.incoming);
                errdefer self.allocator.free(vs);
                const ls = try self.allocator.dupe(t.NodeId, rep.core.configuration.learners);
                return .{ .voters = vs, .learners = ls };
            }
        }
    }
    var cands: std.ArrayList(t.NodeId) = .empty;
    defer cands.deinit(self.allocator);
    const hint = blk: {
        self.raft_lock.lockUncancelable(self.io);
        defer self.raft_lock.unlock(self.io);
        break :blk self.raft_host.groupLeader(t.meta_group);
    };
    if (hint != 0 and hint != self.node_id) try cands.append(self.allocator, hint);
    for (self.plan.meta_voters) |v| {
        if (v != self.node_id and !t.has(cands.items, v)) try cands.append(self.allocator, v);
    }
    try collectAllPeerIds(self, &cands);

    for (cands.items) |v| {
        const rep = self.rpc.call(v, .shard_snapshot, "MCFG", 3 * std.time.ns_per_s) catch continue;
        defer self.allocator.free(rep);
        var r = codec.Reader{ .bytes = rep };
        const nv = r.count(8) catch continue;
        const vs = try self.allocator.alloc(t.NodeId, nv);
        errdefer self.allocator.free(vs);
        var ok = true;
        for (vs) |*x| x.* = r.int(u64) catch {
            ok = false;
            break;
        };
        if (!ok) {
            self.allocator.free(vs);
            continue;
        }
        const nl = r.count(8) catch {
            self.allocator.free(vs);
            continue;
        };
        const ls = try self.allocator.alloc(t.NodeId, nl);
        errdefer self.allocator.free(ls);
        for (ls) |*x| x.* = r.int(u64) catch {
            ok = false;
            break;
        };
        if (!ok or (r.end() catch null) == null) {
            self.allocator.free(vs);
            self.allocator.free(ls);
            continue;
        }
        return .{ .voters = vs, .learners = ls };
    }
    return error.ShardUnavailable;
}

/// Wait until `target_node`'s matched log index catches up to the current
/// leader's commit index for `gid` before triggering leadership transfer.
fn waitTargetCaughtUp(self: *ClusterNode, gid: t.GroupId, voters: []const t.NodeId, target_node: t.NodeId, timeout_ns: u64) void {
    const deadline = std.Io.Clock.awake.now(self.io).nanoseconds + @as(i96, @intCast(timeout_ns));
    var req: [20]u8 = undefined;
    @memcpy(req[0..4], "LCHK");
    std.mem.writeInt(u64, req[4..12], gid, .little);
    std.mem.writeInt(u64, req[12..20], target_node, .little);
    while (!self.stopping.load(.acquire)) {
        const local_caught: ?bool = blk: {
            self.raft_lock.lockUncancelable(self.io);
            defer self.raft_lock.unlock(self.io);
            if (self.raft_host.groups.get(gid)) |rep| {
                if (rep.core.role == .leader) {
                    if (target_node == self.node_id) break :blk true;
                    if (rep.core.progressFor(target_node)) |p| {
                        break :blk p.matched >= rep.core.hard.commit;
                    }
                    break :blk false;
                }
            }
            break :blk null;
        };
        if (local_caught) |ok| {
            if (ok) return;
        } else {
            for (voters) |v| {
                if (v == self.node_id) continue;
                if (self.rpc.call(v, .shard_snapshot, &req, 1500 * std.time.ns_per_ms)) |rep| {
                    defer self.allocator.free(rep);
                    if (rep.len == 1 and rep[0] == 1) return;
                } else |_| {}
            }
        }
        if (std.Io.Clock.awake.now(self.io).nanoseconds >= deadline) return;
        self.raft_lock.lockUncancelable(self.io);
        if (!self.stopping.load(.acquire)) {
            self.raft_cond.waitTimeout(self.io, &self.raft_lock, .{
                .duration = .{ .raw = .fromNanoseconds(25 * std.time.ns_per_ms), .clock = .awake },
            }) catch {};
        }
        self.raft_lock.unlock(self.io);
    }
}

/// Drive a Raft group (`t.meta_group` or `shardGroup(sid)`) to exact target
/// `(incoming, learners)` via Raft Ch. 6 safe joint consensus across its leader.
fn driveGroupConfiguration(
    self: *ClusterNode,
    group: t.GroupId,
    target_voters: []const t.NodeId,
    target_learners: []const t.NodeId,
    candidates: []const t.NodeId,
    timeout_ns: u64,
) !void {
    var req_w = codec.Writer{ .allocator = self.allocator };
    defer req_w.deinit();
    try req_w.bytes.appendSlice(self.allocator, "CONF");
    try req_w.int(u64, group);
    try req_w.int(u32, @intCast(target_voters.len));
    for (target_voters) |v| try req_w.int(u64, v);
    try req_w.int(u32, @intCast(target_learners.len));
    for (target_learners) |l| try req_w.int(u64, l);

    const deadline = std.Io.Clock.awake.now(self.io).nanoseconds + @as(i96, @intCast(timeout_ns));
    while (true) {
        if (self.stopping.load(.acquire)) return error.NodeStopped;
        self.raft_lock.lockUncancelable(self.io);
        var cfg_err: ?anyerror = null;
        const local_done: ?bool = if (self.raft_host.groups.get(group)) |rep| blk: {
            if (rep.core.role != .leader) break :blk null;
            if (rep.core.pending_configuration == null and
                rep.core.configuration.outgoing.len == 0 and
                std.mem.eql(u64, rep.core.configuration.incoming, target_voters) and
                std.mem.eql(u64, rep.core.configuration.learners, target_learners))
            {
                break :blk true;
            }
            _ = self.raft_host.configureGroup(group, .{ .incoming = target_voters, .learners = target_learners }) catch |err| {
                cfg_err = err;
                break :blk null;
            };
            self.raft_cond.broadcast(self.io);
            break :blk false;
        } else null;
        self.raft_lock.unlock(self.io);
        if (cfg_err) |err| return err;

        if (local_done) |done| {
            if (done) return;
        } else {
            for (candidates) |c| {
                if (c == self.node_id) continue;
                if (self.rpc.call(c, .shard_snapshot, req_w.bytes.items, 2 * std.time.ns_per_s)) |reply| {
                    defer self.allocator.free(reply);
                    if (reply.len == 1 and reply[0] == 1) return;
                } else |_| {}
            }
        }

        const now = std.Io.Clock.awake.now(self.io).nanoseconds;
        if (now >= deadline) return error.DeadlineExceeded;
        self.raft_lock.lockUncancelable(self.io);
        if (!self.stopping.load(.acquire)) {
            self.raft_cond.waitTimeout(self.io, &self.raft_lock, .{
                .duration = .{ .raw = .fromNanoseconds(25 * std.time.ns_per_ms), .clock = .awake },
            }) catch {};
        }
        self.raft_lock.unlock(self.io);
    }
}

fn schemaTaskToWire(rec: meta_state.SchemaTaskRecord, decision_override: ?wire.schema.Decision) wire.schema.Result {
    return .{
        .id = rec.id,
        .decision = decision_override orelse (std.enums.fromInt(wire.schema.Decision, rec.decision) orelse .accepted),
        .epoch = rec.epoch,
        .phase = std.enums.fromInt(wire.schema.Phase, rec.phase) orelse .preparing,
        .cut = .{ .index = rec.cut_index, .visible = @min(rec.cut_visible, rec.cut_index) },
        .closed = if (rec.has_closed) .{ .index = rec.closed_index, .visible = @min(rec.closed_visible, rec.closed_index) } else null,
        .activated = if (rec.has_activated) .{ .index = rec.activated_index, .visible = @min(rec.activated_visible, rec.activated_index) } else null,
    };
}

fn isSchemaPhaseTerminal(phase: wire.schema.Phase) bool {
    return phase == .aborted or phase == .checkpointed;
}

const SchemaTargetShard = struct {
    sid: u64,
    voters: []t.NodeId,
    local_w: ?*ShardWorker,
};

fn collectKindTargetShards(self: *ClusterNode, kind: []const u8, out: *std.ArrayList(SchemaTargetShard)) !void {
    self.raft_lock.lockUncancelable(self.io);
    defer self.raft_lock.unlock(self.io);
    var pit = self.meta.placements.valueIterator();
    while (pit.next()) |p| {
        if (std.mem.eql(u8, p.kind, kind)) {
            const vc = try self.allocator.dupe(t.NodeId, p.voters);
            errdefer self.allocator.free(vc);
            const lw = self.retainLiveLocalShardLocked(p.shard_id);
            out.append(self.allocator, .{
                .sid = p.shard_id,
                .voters = vc,
                .local_w = lw,
            }) catch |err| {
                if (lw) |w| self.releaseShardWorkerDeferred(w);
                return err;
            };
        }
    }
    std.mem.sort(SchemaTargetShard, out.items, {}, struct {
        fn less(_: void, x: SchemaTargetShard, y: SchemaTargetShard) bool {
            return x.sid < y.sid;
        }
    }.less);
}

const SchemaShardWatermark = struct {
    snap_applied: u64 = 0,
    snap_hlc: u64 = 0,
};

fn isSchemaTaskAborted(self: *ClusterNode, task_id: [16]u8) bool {
    syncMetaFromLeader(self);
    self.raft_lock.lockUncancelable(self.io);
    defer self.raft_lock.unlock(self.io);
    const rec = self.meta.schema_tasks.get(task_id) orelse return false;
    return rec.phase == @intFromEnum(wire.schema.Phase.aborted);
}

fn validateSchemaOnTargetShards(
    self: *ClusterNode,
    task_id: [16]u8,
    def: *const schema_def.Definition,
    definition_bytes: []const u8,
    target_shards: []const SchemaTargetShard,
    watermarks: []SchemaShardWatermark,
    use_watermarks: bool,
) !void {
    const max_attempts: usize = 6;
    for (target_shards, 0..) |ts, idx| {
        if (self.stopping.load(.acquire)) return error.NodeStopped;
        if (idx != 0 and isSchemaTaskAborted(self, task_id)) return error.SchemaTaskCancelled;

        const since_applied: u64 = if (use_watermarks) watermarks[idx].snap_applied else 0;
        const since_hlc: u64 = if (use_watermarks) watermarks[idx].snap_hlc else 0;

        var attempt: usize = 0;
        while (attempt < max_attempts) : (attempt += 1) {
            if (self.stopping.load(.acquire)) return error.NodeStopped;
            const resolved_leader = resolveLiveShardLeader(self, ts.sid, ts.voters);

            // Build candidate replica order: live Shard-Raft leader first, then remaining voters.
            // Phase 1b (`use_watermarks == true`) enforces `require_leader = true` so lagging
            // followers can never validate or mask leader commits via `since_applied` skip (`ZS-357`).
            var cands: std.ArrayList(t.NodeId) = .empty;
            defer cands.deinit(self.allocator);
            if (resolved_leader != 0) try cands.append(self.allocator, resolved_leader);
            for (ts.voters) |v| {
                if (!t.has(cands.items, v)) try cands.append(self.allocator, v);
            }

            var validated = false;
            var saw_stale = false;
            var shard_snap_applied: u64 = 0;
            var shard_snap_hlc: u64 = 0;
            var validated_on_leader = false;

            for (cands.items) |cand| {
                var cursor: []u8 = &.{};
                defer if (cursor.len != 0) self.allocator.free(cursor);
                var first_chunk = true;
                var restart_shard = false;
                var next_cand = false;

                while (true) {
                    if (self.stopping.load(.acquire)) return error.NodeStopped;
                    if (!first_chunk and isSchemaTaskAborted(self, task_id)) return error.SchemaTaskCancelled;

                    if (cand == self.node_id) {
                        const w = ts.local_w orelse {
                            next_cand = true;
                            break;
                        };
                        if (use_watermarks) {
                            cluster_rebalance.waitLocalLeaderCaughtUp(self, ts.sid, w, first_chunk, 5 * std.time.ns_per_s) catch |err| switch (err) {
                                error.NotLeader, error.ShardNotLocal, error.ShardUnavailable => {
                                    if (first_chunk) {
                                        next_cand = true;
                                    } else {
                                        restart_shard = true;
                                    }
                                    break;
                                },
                                else => return err,
                            };
                        }
                        var res = w.validateSchemaChangeChunk(
                            self.allocator,
                            def,
                            cursor,
                            since_applied,
                            since_hlc,
                            shard_worker.ShardWorker.default_schema_validate_chunk_docs,
                            shard_worker.ShardWorker.default_schema_validate_chunk_ns,
                        ) catch |err| switch (err) {
                            error.StaleSnapshot => {
                                saw_stale = true;
                                restart_shard = true;
                                break;
                            },
                            error.ShardNotLocal => {
                                if (first_chunk) {
                                    next_cand = true;
                                } else {
                                    restart_shard = true;
                                }
                                break;
                            },
                            else => return err,
                        };
                        errdefer res.deinit(self.allocator);
                        if (use_watermarks and !w.is_leader_atomic.load(.acquire)) {
                            res.deinit(self.allocator);
                            if (first_chunk) {
                                next_cand = true;
                            } else {
                                restart_shard = true;
                            }
                            break;
                        }
                        if (first_chunk) {
                            shard_snap_applied = res.snap_applied;
                            shard_snap_hlc = res.snap_hlc;
                            first_chunk = false;
                        }
                        if (cursor.len != 0) {
                            self.allocator.free(cursor);
                            cursor = &.{};
                        }
                        if (res.done) {
                            res.deinit(self.allocator);
                            validated = true;
                            validated_on_leader = (resolved_leader != 0 and cand == resolved_leader);
                            break;
                        }
                        cursor = res.next_cursor;
                    } else {
                        var vw = codec.Writer{ .allocator = self.allocator };
                        defer vw.deinit();
                        try vw.bytes.appendSlice(self.allocator, "SCHV");
                        try vw.int(u64, ts.sid);
                        try vw.blob(definition_bytes);
                        try vw.blob(cursor);
                        try vw.int(u64, since_applied);
                        try vw.int(u64, since_hlc);
                        try vw.int(u8, @intFromBool(use_watermarks));

                        const rep = self.rpc.call(cand, .shard_snapshot, vw.bytes.items, 10 * std.time.ns_per_s) catch |err| switch (err) {
                            error.StaleSnapshot => {
                                saw_stale = true;
                                restart_shard = true;
                                break;
                            },
                            error.RemoteRpcFailed,
                            error.InvalidInput,
                            error.FieldTypeMismatch,
                            error.InvalidVector,
                            error.InvalidGeo,
                            error.UnknownField,
                            error.NumericOverflow,
                            error.NumericPrecisionLoss,
                            error.InvalidValueType,
                            error.InvalidValuePlan,
                            error.TopologyFrozen,
                            error.NoSpaceLeft,
                            error.DiskFloodStage,
                            error.ShardFenced,
                            => return err,
                            else => {
                                if (first_chunk) {
                                    next_cand = true;
                                } else {
                                    restart_shard = true;
                                }
                                break;
                            },
                        };
                        defer self.allocator.free(rep);

                        var rr = codec.Reader{ .bytes = rep };
                        const status = try rr.int(u8);
                        const sa = try rr.int(u64);
                        const sh = try rr.int(u64);
                        const nc = try rr.blob();
                        try rr.end();
                        if (status == 2) {
                            // Remote voter is not the caught-up Shard-Raft leader (`NotLeader`).
                            if (first_chunk) {
                                next_cand = true;
                            } else {
                                restart_shard = true;
                            }
                            break;
                        }
                        if (first_chunk) {
                            shard_snap_applied = sa;
                            shard_snap_hlc = sh;
                            first_chunk = false;
                        }
                        if (cursor.len != 0) {
                            self.allocator.free(cursor);
                            cursor = &.{};
                        }
                        if (status != 0) {
                            validated = true;
                            validated_on_leader = (resolved_leader != 0 and cand == resolved_leader);
                            break;
                        }
                        cursor = try self.allocator.dupe(u8, nc);
                    }
                }

                if (validated or restart_shard) break;
                if (next_cand) continue;
            }

            if (validated) {
                if (!use_watermarks) {
                    // Only reuse Phase 1a watermark when captured on the resolved leader;
                    // fallback follower scans force a full Phase 1b leader scan.
                    if (validated_on_leader) {
                        watermarks[idx] = .{ .snap_applied = shard_snap_applied, .snap_hlc = shard_snap_hlc };
                    } else {
                        watermarks[idx] = .{};
                    }
                }
                break;
            }
            if (attempt + 1 == max_attempts) {
                return if (saw_stale) error.StaleSnapshot else error.ShardUnavailable;
            }
            if (!saw_stale) {
                self.raft_lock.lockUncancelable(self.io);
                if (!self.stopping.load(.acquire)) {
                    self.raft_cond.waitTimeout(self.io, &self.raft_lock, .{
                        .duration = .{ .raw = .fromNanoseconds(100 * std.time.ns_per_ms), .clock = .awake },
                    }) catch {};
                }
                self.raft_lock.unlock(self.io);
            }
        }
    }
}

const VoterSchemaProbe = struct {
    status: shard_worker.ShardWorker.SchemaApplyStatus,
    is_leader: bool,
};

fn probeVoterSchemaStatus(
    self: *ClusterNode,
    ts: SchemaTargetShard,
    voter: t.NodeId,
    expected_fp: [32]u8,
) ?VoterSchemaProbe {
    if (voter == self.node_id) {
        const w = ts.local_w orelse return null;
        var st = w.schemaApplyStatus(expected_fp);
        if (st == .applied and !reverse_coordinator.isCheckpointSafe(self, ts.sid, w.applied_index_atomic.load(.acquire))) {
            st = .pending;
        }
        return .{ .status = st, .is_leader = w.is_leader_atomic.load(.acquire) };
    }
    var req: [4 + 8 + 32]u8 = undefined;
    @memcpy(req[0..4], "SCHS");
    std.mem.writeInt(u64, req[4..12], ts.sid, .little);
    @memcpy(req[12..44], &expected_fp);
    const rep = self.rpc.call(voter, .shard_snapshot, &req, 2 * std.time.ns_per_s) catch return null;
    defer self.allocator.free(rep);
    if (rep.len != 2) return null;
    const st = std.enums.fromInt(shard_worker.ShardWorker.SchemaApplyStatus, rep[0]) orelse return null;
    return .{ .status = st, .is_leader = rep[1] != 0 };
}

fn proposeSchemaChangeDurable(
    self: *ClusterNode,
    sid: u64,
    definition_bytes: []const u8,
) !void {
    const scmd = try shard_codec.encodeSchemaChange(self.allocator, sid, definition_bytes);
    defer scmd.release();
    var sch_outcomes: std.ArrayList(shard_worker.ItemOutcome) = .empty;
    defer sch_outcomes.deinit(self.allocator);
    var durable_ack = false;
    _ = try self.submitToShardLeaderDurable(sid, scmd, 15 * std.time.ns_per_s, true, &sch_outcomes, &durable_ack, null, null);
    for (sch_outcomes.items) |oc| {
        if (oc.tag == .rejected_frozen) return error.TopologyFrozen;
    }
}

/// Deterministic roll-forward executor for a `.closed` schema evolution task (`ZS-371`, `ZS-357`).
/// Shared by `runSchemaEvolution` (normal Phase 2/3) and `reconcileOrphanedControlTasks`
/// (crash recovery after coordinator loss mid-evolution). Every step is idempotent:
/// - Submits `BRSHDSCH` with `durable_only = true` to all un-applied target shards so
///   multi-shard rebuilds run in parallel and never hit 1.5s `.forward_write` or 30s RPC caps.
/// - Waits for leader + quorum + local replica completion via non-blocking `"SCHS"` probes
///   with no fixed 30s cap while shards actively rebuild (failing only on durable freeze,
///   shard fence, node stop, or 30s continuous leader unreachability).
fn finishClosedSchemaEvolution(
    self: *ClusterNode,
    task_rec: *meta_state.SchemaTaskRecord,
    definition_bytes: []const u8,
    def: *const schema_def.Definition,
    target_shards: []const SchemaTargetShard,
    frozen_count: *usize,
) !void {
    // Ensure volatile write-freeze is active across all target shards during cutover.
    while (frozen_count.* < target_shards.len) {
        const ts = target_shards[frozen_count.*];
        try cluster_rebalance.setShardFreezeOnVoters(self, ts.sid, ts.voters, true);
        frozen_count.* += 1;
    }

    const expected_fp = def.next.fingerprint;
    const done = try self.allocator.alloc(bool, target_shards.len);
    defer self.allocator.free(done);
    @memset(done, false);
    const last_propose_ns = try self.allocator.alloc(i96, target_shards.len);
    defer self.allocator.free(last_propose_ns);
    @memset(last_propose_ns, 0);
    const stall_since_ns = try self.allocator.alloc(?i96, target_shards.len);
    defer self.allocator.free(stall_since_ns);
    @memset(stall_since_ns, null);

    // Step 2a: Submit idempotent `BRSHDSCH` (durable quorum commit, ms latency) to all
    // un-applied shards so multi-shard rebuilds proceed concurrently.
    for (target_shards, 0..) |ts, i| {
        var already_applied = false;
        const quorum = (ts.voters.len / 2) + 1;
        var applied_n: usize = 0;
        var leader_applied = false;
        var local_ok = (ts.local_w == null);
        for (ts.voters) |v| {
            const pr = probeVoterSchemaStatus(self, ts, v, expected_fp) orelse continue;
            if (pr.status == .frozen) return error.TopologyFrozen;
            if (pr.status == .failed and (pr.is_leader or v == self.node_id)) return error.ShardFenced;
            if (pr.status == .applied) {
                applied_n += 1;
                if (pr.is_leader) leader_applied = true;
                if (v == self.node_id) local_ok = true;
            }
        }
        if (leader_applied and applied_n >= quorum and local_ok) {
            already_applied = true;
        }
        if (already_applied) {
            done[i] = true;
            continue;
        }
        try proposeSchemaChangeDurable(self, ts.sid, definition_bytes);
        last_propose_ns[i] = std.Io.Clock.awake.now(self.io).nanoseconds;
    }

    // Step 2b: Progress-driven completion wait (NO 30s hard ceiling on active rebuilds!).
    const max_unreachable_ns: i96 = 30 * std.time.ns_per_s;
    const repropose_interval_ns: i96 = 1 * std.time.ns_per_s;
    while (true) {
        if (self.stopping.load(.acquire)) return error.NodeStopped;
        var remaining: usize = 0;
        var local_pending_w: ?*ShardWorker = null;
        var local_rev_pending: ?struct { sid: u64, applied_index: u64 } = null;
        const now = std.Io.Clock.awake.now(self.io).nanoseconds;

        for (target_shards, 0..) |ts, i| {
            if (done[i]) continue;
            remaining += 1;

            const quorum = (ts.voters.len / 2) + 1;
            var applied_n: usize = 0;
            var any_pending = false;
            var leader_status: ?shard_worker.ShardWorker.SchemaApplyStatus = null;
            var local_status: ?shard_worker.ShardWorker.SchemaApplyStatus = null;

            for (ts.voters) |v| {
                const pr = probeVoterSchemaStatus(self, ts, v, expected_fp) orelse continue;
                if (pr.status == .frozen) return error.TopologyFrozen;
                if (pr.status == .failed and (pr.is_leader or v == self.node_id)) return error.ShardFenced;
                if (pr.status == .applied) applied_n += 1;
                if (pr.status == .pending) any_pending = true;
                if (pr.is_leader) leader_status = pr.status;
                if (v == self.node_id) local_status = pr.status;
            }

            const local_ok = (ts.local_w == null or local_status == .applied);
            if (leader_status == .applied and applied_n >= quorum and local_ok) {
                done[i] = true;
                remaining -= 1;
                continue;
            }
            if (ts.local_w) |lw| {
                if (local_status == .pending) {
                    if (lw.schemaApplyStatus(expected_fp) == .pending) {
                        if (local_pending_w == null) local_pending_w = lw;
                    } else if (local_rev_pending == null) {
                        local_rev_pending = .{
                            .sid = ts.sid,
                            .applied_index = lw.applied_index_atomic.load(.acquire),
                        };
                    }
                }
            }

            if (leader_status == .not_queued) {
                var reproposed = false;
                if (now - last_propose_ns[i] >= repropose_interval_ns) {
                    if (proposeSchemaChangeDurable(self, ts.sid, definition_bytes)) |_| {
                        reproposed = true;
                    } else |err| switch (err) {
                        error.TopologyFrozen, error.ShardFenced, error.NodeStopped => return err,
                        else => {},
                    }
                    last_propose_ns[i] = now;
                }
                if (reproposed) {
                    stall_since_ns[i] = null;
                } else {
                    if (stall_since_ns[i]) |since| {
                        if (now - since >= max_unreachable_ns) return error.ShardUnavailable;
                    } else {
                        stall_since_ns[i] = now;
                    }
                }
            } else if (leader_status == .pending or local_status == .pending or any_pending) {
                // Active rebuild / reverse drain in progress: never time out!
                stall_since_ns[i] = null;
            } else {
                // Leader temporarily absent or replication stalled before enqueueing.
                if (stall_since_ns[i]) |since| {
                    if (now - since >= max_unreachable_ns) return error.ShardUnavailable;
                } else {
                    stall_since_ns[i] = now;
                }
            }
        }

        if (remaining == 0) break;
        if (local_pending_w) |lw| {
            _ = lw.waitSchemaProgress(expected_fp, 50 * std.time.ns_per_ms);
        } else if (local_rev_pending) |rp| {
            reverse_coordinator.waitCheckpointProgressTimeout(self, rp.sid, rp.applied_index, 50 * std.time.ns_per_ms);
        } else {
            self.raft_lock.lockUncancelable(self.io);
            if (!self.stopping.load(.acquire)) {
                self.raft_cond.waitTimeout(self.io, &self.raft_lock, .{
                    .duration = .{ .raw = .fromNanoseconds(50 * std.time.ns_per_ms), .clock = .awake },
                }) catch {};
            }
            self.raft_lock.unlock(self.io);
        }
    }
    reverse_coordinator.waitRemoteDrain(self);
    {
        const rev_fence = shard_worker.CheckpointFence{
            .context = self,
            .is_safe = reverse_coordinator.isCheckpointSafeCb,
        };
        self.ckpt.run_lock.lockUncancelable(self.io);
        defer self.ckpt.run_lock.unlock(self.io);
        for (target_shards) |ts| {
            if (ts.local_w) |w| {
                w.waitApplyIdle();
                _ = w.saveCheckpointDiskWithFence(rev_fence) catch |err| {
                    if (err == error.NoSpaceLeft or err == error.JournalSpaceExhausted) self.disk_guard.tripEnospc();
                    if (err != error.ReverseDrainPending) {
                        std.log.warn("ClusterNode begin_schema shard={d} checkpoint skipped: {s}", .{ ts.sid, @errorName(err) });
                    }
                };
            }
        }
    }
    try replaceSchema(self, def.next);

    // Persist new schema in Group 0 `Meta-Raft`, lift volatile `FRZE`, refresh non-owner
    // peers via `"SCHR"`, and commit terminal `.checkpointed` task record.
    const single_bytes = try schema_def.Definition.encodeSingleSchema(self.allocator, def.next);
    defer self.allocator.free(single_bytes);
    const put_cmd = try meta_state.encodeCommand(self.allocator, .{
        .put_schema = .{
            .kind = def.next.kind,
            .fingerprint = def.next.fingerprint,
            .schema_bytes = single_bytes,
        },
    });
    defer put_cmd.release();
    try submitToMetaLeader(self, put_cmd, 10 * std.time.ns_per_s);

    var any_unfreeze_failed = false;
    for (target_shards[0..frozen_count.*]) |ts| {
        cluster_rebalance.setShardFreezeOnVoters(self, ts.sid, ts.voters, false) catch |err| {
            any_unfreeze_failed = true;
            std.log.warn("ClusterNode schema unfreeze shard={d} failed (will reconcile): {s}", .{ ts.sid, @errorName(err) });
        };
    }
    if (any_unfreeze_failed) {
        self.install.meta_reconcile_needed.store(true, .release);
        self.scheduleReconcileLocalShards();
    }
    frozen_count.* = 0;

    cluster_rebalance.broadcastMetaSync(self);

    syncMetaFromLeader(self);
    const cut_idx = blk: {
        self.raft_lock.lockUncancelable(self.io);
        defer self.raft_lock.unlock(self.io);
        break :blk @max(self.meta.applied_index, task_rec.cut_index);
    };

    task_rec.decision = @intFromEnum(wire.schema.Decision.accepted);
    task_rec.phase = @intFromEnum(wire.schema.Phase.checkpointed);
    task_rec.cut_index = @max(task_rec.cut_index, cut_idx);
    task_rec.cut_visible = task_rec.cut_index;
    task_rec.has_closed = true;
    if (task_rec.closed_index == 0) {
        task_rec.closed_index = cut_idx;
        task_rec.closed_visible = cut_idx;
    }
    task_rec.has_activated = true;
    task_rec.activated_index = cut_idx;
    task_rec.activated_visible = cut_idx;
    task_rec.owner_node = self.node_id;
    task_rec.owner_boot = self.boot;

    const tcmd = try meta_state.encodeCommand(self.allocator, .{ .put_schema_task = .{ .rec = task_rec.* } });
    defer tcmd.release();
    try submitToMetaLeader(self, tcmd, 10 * std.time.ns_per_s);
    syncMetaFromLeader(self);
}

fn waitMetaStep(self: *ClusterNode, deadline_ns: i96, cancelled: *const std.atomic.Value(bool)) !void {
    return meta_task.waitMetaStep(self, deadline_ns, 50 * std.time.ns_per_ms, cancelled);
}

pub fn handleSchema(self: *ClusterNode, out_env: *envs.Environment, call: *const native_session.RequestContext, cancelled: *const std.atomic.Value(bool), limits: gw_output.Limits) !*gw_output.Encoded {
    const CP = wire.iam.ClusterPerms;
    if (call.method == .get_schema) {
        try requireAnyClusterPerm(call, CP.cluster_monitor | CP.schema_manage);
    } else {
        try requireClusterPerm(call, CP.schema_manage);
    }
    const input = try wire.schema.Input.read(call.input, call.method, self.domain);
    syncMetaFromLeader(self);

    switch (call.method) {
        .get_schema => {
            const deadline = if (call.deadline > 0)
                call.deadline
            else
                std.Io.Clock.awake.now(self.io).nanoseconds + @as(i96, 30 * std.time.ns_per_s);
            while (true) {
                const maybe_rec = blk: {
                    self.raft_lock.lockUncancelable(self.io);
                    defer self.raft_lock.unlock(self.io);
                    break :blk self.meta.schema_tasks.get(input.id);
                };
                const rec = maybe_rec orelse return error.SchemaTaskNotFound;
                const phase = std.enums.fromInt(wire.schema.Phase, rec.phase) orelse .preparing;
                if (!input.wait_terminal or isSchemaPhaseTerminal(phase)) {
                    return gw_output.Encoded.schema(out_env, schemaTaskToWire(rec, null), limits);
                }
                if (self.mgmt_lock.tryLock()) {
                    reconcileOrphanedControlTasks(self);
                    self.mgmt_lock.unlock(self.io);
                }
                try waitMetaStep(self, deadline, cancelled);
            }
        },
        .cancel_schema => {
            // Do NOT acquire `mgmt_lock`: `runSchemaEvolution` holds `mgmt_lock`, so
            // cancellation coordinates purely through Meta-Raft phase immutability (`ZS-371`).
            syncMetaFromLeader(self);
            const maybe_rec = blk: {
                self.raft_lock.lockUncancelable(self.io);
                defer self.raft_lock.unlock(self.io);
                break :blk self.meta.schema_tasks.get(input.id);
            };
            var rec = maybe_rec orelse return error.SchemaTaskNotFound;
            const phase = std.enums.fromInt(wire.schema.Phase, rec.phase) orelse .preparing;
            if (phase == .closed or phase == .activated or phase == .checkpointed) {
                return gw_output.Encoded.schema(out_env, schemaTaskToWire(rec, .retired), limits);
            }
            if (phase == .aborted) {
                return gw_output.Encoded.schema(out_env, schemaTaskToWire(rec, .inactive), limits);
            }
            rec.phase = @intFromEnum(wire.schema.Phase.aborted);
            rec.decision = @intFromEnum(wire.schema.Decision.accepted);
            try meta_task.commit(self, .{ .put_schema_task = .{ .rec = rec } }, 10 * std.time.ns_per_s);
            const committed_rec = blk_chk: {
                self.raft_lock.lockUncancelable(self.io);
                defer self.raft_lock.unlock(self.io);
                break :blk_chk self.meta.schema_tasks.get(input.id) orelse rec;
            };
            const committed_phase = std.enums.fromInt(wire.schema.Phase, committed_rec.phase) orelse .aborted;
            if (committed_phase == .closed or committed_phase == .activated or committed_phase == .checkpointed) {
                return gw_output.Encoded.schema(out_env, schemaTaskToWire(committed_rec, .retired), limits);
            }
            return gw_output.Encoded.schema(out_env, schemaTaskToWire(committed_rec, .accepted), limits);
        },
        .begin_schema => {
            const res = try runSchemaEvolution(self, input.id, input.definition);
            return gw_output.Encoded.schema(out_env, res, limits);
        },
        else => return error.UnsupportedMethod,
    }
}

/// Shared 3-phase online schema evolution engine used by both legacy `begin_schema`
/// (`BRSCHEMA` bytes) and `update_collection_schema` (`PATCH /v1/collections/{kind}`).
/// Uses a durable `.closed` Meta-Raft commit point (with persisted `pending_schema_def_bytes`)
/// wrapped in brief volatile per-shard write fencing (`"FRZE"`) so multi-shard cutovers
/// cannot split-brain on partial failure or coordinator crash (`ZS-371`).
pub fn runSchemaEvolution(self: *ClusterNode, task_id: [16]u8, definition_bytes: []const u8) !wire.schema.Result {
    self.mgmt_lock.lockUncancelable(self.io);
    defer self.mgmt_lock.unlock(self.io);
    syncMetaFromLeader(self);
    reconcileOrphanedLayoutTasks(self);
    cluster_backup.reconcileOrphanedBackupRestoreTasks(self);

    var req_digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(definition_bytes, &req_digest, .{});

    // Idempotency / collision / cluster-wide `.occupied` check on durable Meta-Raft task registry.
    var existing: ?meta_state.SchemaTaskRecord = null;
    var occupied_rec: ?meta_state.SchemaTaskRecord = null;
    var other_occupied = false;
    var base_epoch: u64 = 1;
    var start_cut: u64 = 1;
    {
        self.raft_lock.lockUncancelable(self.io);
        defer self.raft_lock.unlock(self.io);
        existing = self.meta.schema_tasks.get(task_id);
        base_epoch = @max(self.meta.topology_epoch, 1);
        start_cut = @max(self.meta.applied_index + 1, 1);
        if (existing == null) {
            var tit = self.meta.schema_tasks.valueIterator();
            while (tit.next()) |tr| {
                const ph = std.enums.fromInt(wire.schema.Phase, tr.phase) orelse .preparing;
                if (!isSchemaPhaseTerminal(ph)) {
                    occupied_rec = tr.*;
                    break;
                }
            }
            if (occupied_rec == null and self.meta.hasActiveControlPlaneTask()) {
                other_occupied = true;
            }
        }
    }
    if (existing) |rec| {
        if (std.mem.eql(u8, &rec.request_digest, &req_digest)) {
            return schemaTaskToWire(rec, null);
        }
        return schemaTaskToWire(rec, .collision);
    }
    if (occupied_rec) |occ| {
        return .{
            .id = task_id,
            .decision = .occupied,
            .epoch = occ.epoch,
            .phase = std.enums.fromInt(wire.schema.Phase, occ.phase) orelse .preparing,
            .cut = .{ .index = occ.cut_index, .visible = @min(occ.cut_visible, occ.cut_index) },
            .closed = null,
            .activated = null,
        };
    }
    if (other_occupied) {
        return .{
            .id = task_id,
            .decision = .occupied,
            .epoch = base_epoch,
            .phase = .preparing,
            .cut = .{ .index = start_cut, .visible = start_cut },
            .closed = null,
            .activated = null,
        };
    }

    // Decode & validate canonical `BRSCHEMA` definition with configured providers.
    var def = try schema_def.Definition.decode(self.native_env, definition_bytes, self.plan.providers);
    defer def.deinit();

    const cur_schema = self.retainSchema(def.old.kind) catch return error.UnknownEntityKind;
    defer cur_schema.release();

    if (!std.mem.eql(u8, &cur_schema.fingerprint, &def.old.fingerprint)) {
        return .{
            .id = task_id,
            .decision = .stale,
            .epoch = base_epoch,
            .phase = .aborted,
            .cut = .{ .index = 0, .visible = 0 },
            .closed = null,
            .activated = null,
        };
    }

    // Collect all shards belonging to `def.old.kind` from `self.meta.placements`.
    var target_shards: std.ArrayList(SchemaTargetShard) = .empty;
    defer {
        for (target_shards.items) |ts| {
            if (ts.local_w) |w| self.releaseShardWorker(w);
            self.allocator.free(ts.voters);
        }
        target_shards.deinit(self.allocator);
    }
    try collectKindTargetShards(self, def.old.kind, &target_shards);
    const next_epoch = blk_ep: {
        self.raft_lock.lockUncancelable(self.io);
        defer self.raft_lock.unlock(self.io);
        break :blk_ep self.meta.topology_epoch + 1;
    };

    // Register `"LLIV"` coordinator liveness BEFORE committing `.preparing` in Meta-Raft.
    var live_guard = try meta_task.LiveTaskGuard.acquire(self, task_id);
    defer live_guard.release();

    // Commit durable `.preparing` barrier in Group 0 `Meta-Raft`.
    const prep_rec = meta_state.SchemaTaskRecord{
        .id = task_id,
        .request_digest = req_digest,
        .decision = @intFromEnum(wire.schema.Decision.accepted),
        .epoch = next_epoch,
        .phase = @intFromEnum(wire.schema.Phase.preparing),
        .cut_index = start_cut,
        .cut_visible = start_cut,
        .has_closed = false,
        .closed_index = 0,
        .closed_visible = 0,
        .has_activated = false,
        .activated_index = 0,
        .activated_visible = 0,
        .owner_node = self.node_id,
        .owner_boot = self.boot,
    };
    {
        const pcmd = try meta_state.encodeCommand(self.allocator, .{ .put_schema_task = .{ .rec = prep_rec } });
        defer pcmd.release();
        try submitToMetaLeader(self, pcmd, 10 * std.time.ns_per_s);
        syncMetaFromLeader(self);
    }
    // Linearizable cross-node `[C-1]` admission verification: verify BOTH presence AND
    // exact `(owner_node, owner_boot, request_digest)` ownership (`ZS-385`).
    {
        self.raft_lock.lockUncancelable(self.io);
        defer self.raft_lock.unlock(self.io);
        const committed_opt = self.meta.schema_tasks.get(task_id);
        const we_won = if (committed_opt) |c|
            c.owner_node == self.node_id and std.mem.eql(u8, &c.owner_boot, &self.boot) and std.mem.eql(u8, &c.request_digest, &req_digest)
        else
            false;
        if (!we_won) {
            if (committed_opt) |c| {
                const same = std.mem.eql(u8, &c.request_digest, &req_digest);
                return schemaTaskToWire(c, if (same) null else .collision);
            }
            var active_occ = prep_rec;
            var tit = self.meta.schema_tasks.valueIterator();
            while (tit.next()) |tr| {
                const ph = std.enums.fromInt(wire.schema.Phase, tr.phase) orelse .preparing;
                if (!isSchemaPhaseTerminal(ph)) {
                    active_occ = tr.*;
                    break;
                }
            }
            return .{
                .id = task_id,
                .decision = .occupied,
                .epoch = active_occ.epoch,
                .phase = std.enums.fromInt(wire.schema.Phase, active_occ.phase) orelse .preparing,
                .cut = .{ .index = active_occ.cut_index, .visible = @min(active_occ.cut_visible, active_occ.cut_index) },
                .closed = null,
                .activated = null,
            };
        }
    }

    var closed_committed = false;
    var finalized = false;
    var frozen_count: usize = 0;
    defer if (frozen_count != 0 and (!closed_committed or finalized)) {
        var unfreeze_err = false;
        for (target_shards.items[0..frozen_count]) |ts| {
            cluster_rebalance.setShardFreezeOnVoters(self, ts.sid, ts.voters, false) catch |err| {
                unfreeze_err = true;
                std.log.warn("ClusterNode begin_schema rollback unfreeze shard={d} failed: {s}", .{ ts.sid, @errorName(err) });
            };
        }
        if (unfreeze_err) {
            self.install.meta_reconcile_needed.store(true, .release);
            self.scheduleReconcileLocalShards();
        }
    };
    errdefer if (!closed_committed and !finalized) {
        var abort_rec = prep_rec;
        abort_rec.phase = @intFromEnum(wire.schema.Phase.aborted);
        const committed_abort = blk_sa: {
            const acmd = meta_state.encodeCommand(self.allocator, .{ .put_schema_task = .{ .rec = abort_rec } }) catch break :blk_sa false;
            defer acmd.release();
            submitToMetaLeader(self, acmd, 5 * std.time.ns_per_s) catch break :blk_sa false;
            break :blk_sa true;
        };
        if (!committed_abort) {
            self.install.meta_reconcile_needed.store(true, .release);
            self.scheduleReconcileLocalShards();
        }
    };

    const watermarks = try self.allocator.alloc(SchemaShardWatermark, target_shards.items.len);
    defer self.allocator.free(watermarks);
    @memset(watermarks, .{});

    // Phase 1a (unlocked, zero write/read pause, chunked): read-only validation across all
    // shards so obvious schema errors fail fast without freezing writes, capturing per-shard
    // snapshot watermarks for O(1)/delta-only Phase 1b re-validation (`ZS-357`).
    validateSchemaOnTargetShards(self, task_id, &def, definition_bytes, target_shards.items, watermarks, false) catch |err| switch (err) {
        error.SchemaTaskCancelled => {
            syncMetaFromLeader(self);
            finalized = true;
            const cur = blk_c1: {
                self.raft_lock.lockUncancelable(self.io);
                defer self.raft_lock.unlock(self.io);
                break :blk_c1 self.meta.schema_tasks.get(task_id) orelse prep_rec;
            };
            return schemaTaskToWire(cur, null);
        },
        else => return err,
    };

    // Phase 1b: Engage brief volatile `"FRZE"` on all target shards, re-validate ONLY
    // entities modified since Phase 1a's watermark (O(1) instant when idle!),
    // and commit the irreversible `.closed` Meta-Raft barrier carrying `definition_bytes`.
    for (target_shards.items) |ts| {
        frozen_count += 1;
        try cluster_rebalance.setShardFreezeOnVoters(self, ts.sid, ts.voters, true);
    }
    validateSchemaOnTargetShards(self, task_id, &def, definition_bytes, target_shards.items, watermarks, true) catch |err| switch (err) {
        error.SchemaTaskCancelled => {
            syncMetaFromLeader(self);
            finalized = true;
            const cur = blk_c2: {
                self.raft_lock.lockUncancelable(self.io);
                defer self.raft_lock.unlock(self.io);
                break :blk_c2 self.meta.schema_tasks.get(task_id) orelse prep_rec;
            };
            return schemaTaskToWire(cur, null);
        },
        else => return err,
    };

    const close_idx = blk_ci: {
        self.raft_lock.lockUncancelable(self.io);
        defer self.raft_lock.unlock(self.io);
        break :blk_ci @max(self.meta.applied_index + 1, start_cut);
    };
    var task_rec = prep_rec;
    task_rec.phase = @intFromEnum(wire.schema.Phase.closed);
    task_rec.has_closed = true;
    task_rec.closed_index = close_idx;
    task_rec.closed_visible = close_idx;
    {
        const ccmd = try meta_state.encodeCommand(self.allocator, .{
            .put_schema_task = .{ .rec = task_rec, .pending_def_bytes = definition_bytes },
        });
        defer ccmd.release();
        try submitToMetaLeader(self, ccmd, 10 * std.time.ns_per_s);
        syncMetaFromLeader(self);
    }
    // Check whether a concurrent `cancel_schema` won the race before `.closed` committed.
    {
        self.raft_lock.lockUncancelable(self.io);
        defer self.raft_lock.unlock(self.io);
        if (self.meta.schema_tasks.get(task_id)) |cur| {
            if (cur.phase != @intFromEnum(wire.schema.Phase.closed)) {
                finalized = true;
                return schemaTaskToWire(cur, null);
            }
        }
    }
    closed_committed = true;

    // Phase 2 & 3 (irreversible roll-forward): any transient error after `.closed`
    // leaves the task `.closed` with `pending_schema_def_bytes` intact so
    // `reconcileOrphanedControlTasks` deterministically finishes the cutover.
    try finishClosedSchemaEvolution(self, &task_rec, definition_bytes, &def, target_shards.items, &frozen_count);
    finalized = true;

    return schemaTaskToWire(task_rec, null);
}

fn layoutTaskToWire(rec: meta_state.LayoutTaskRecord, decision_override: ?wire.layout.Decision) wire.layout.Result {
    return .{
        .id = rec.id,
        .decision = decision_override orelse (std.enums.fromInt(wire.layout.Decision, rec.decision) orelse .accepted),
        .phase = std.enums.fromInt(wire.layout.Phase, rec.phase) orelse .preparing,
        .started = rec.started,
        .activated = rec.activated,
        .completed = rec.completed,
    };
}

fn isLayoutPhaseTerminal(phase: wire.layout.Phase) bool {
    return phase == .completed or phase == .cancelled;
}

pub fn handleLayout(self: *ClusterNode, out_env: *envs.Environment, call: *const native_session.RequestContext, cancelled: *const std.atomic.Value(bool), limits: gw_output.Limits) !*gw_output.Encoded {
    const CP = wire.iam.ClusterPerms;
    if (call.method == .get_layout) {
        try requireAnyClusterPerm(call, CP.cluster_monitor | CP.cluster_topology);
    } else {
        try requireClusterPerm(call, CP.cluster_topology);
    }
    var arena = std.heap.ArenaAllocator.init(self.allocator);
    defer arena.deinit();
    const input = try wire.layout.Input.read(arena.allocator(), call.input, call.method, self.domain);
    syncMetaFromLeader(self);

    switch (call.method) {
        .get_layout => {
            const deadline = if (call.deadline > 0)
                call.deadline
            else
                std.Io.Clock.awake.now(self.io).nanoseconds + @as(i96, 30 * std.time.ns_per_s);
            while (true) {
                const maybe_rec = blk: {
                    self.raft_lock.lockUncancelable(self.io);
                    defer self.raft_lock.unlock(self.io);
                    break :blk self.meta.layout_tasks.get(input.id);
                };
                const rec = maybe_rec orelse return error.LayoutTaskNotFound;
                const phase = std.enums.fromInt(wire.layout.Phase, rec.phase) orelse .preparing;
                if (!input.wait_terminal or isLayoutPhaseTerminal(phase)) {
                    return gw_output.Encoded.layout(out_env, layoutTaskToWire(rec, null), limits);
                }
                if (self.mgmt_lock.tryLock()) {
                    reconcileOrphanedLayoutTasks(self);
                    self.mgmt_lock.unlock(self.io);
                }
                try waitMetaStep(self, deadline, cancelled);
            }
        },
        .cancel_layout => {
            // Linearized directly by Group 0 `Meta-Raft` (`MetaState.apply`), so
            // cancellation can run concurrently with an in-flight `begin_layout` on
            // the same node without blocking behind `mgmt_lock`.
            syncMetaFromLeader(self);
            const snap = blk: {
                self.raft_lock.lockUncancelable(self.io);
                defer self.raft_lock.unlock(self.io);
                break :blk .{
                    .rec = self.meta.layout_tasks.get(input.id),
                    .idx = @max(self.meta.applied_index, 1),
                };
            };
            var rec = snap.rec orelse return error.LayoutTaskNotFound;
            const phase = std.enums.fromInt(wire.layout.Phase, rec.phase) orelse .preparing;
            if (phase == .completed or phase == .finishing) {
                return gw_output.Encoded.layout(out_env, layoutTaskToWire(rec, .retired), limits);
            }
            if (phase == .cancelled) {
                return gw_output.Encoded.layout(out_env, layoutTaskToWire(rec, .inactive), limits);
            }
            rec.phase = @intFromEnum(wire.layout.Phase.cancelled);
            rec.decision = @intFromEnum(wire.layout.Decision.accepted);
            rec.activated = 0; // Distinguishes `.preparing` cancel from `.finishing` abort.
            rec.completed = @max(snap.idx, rec.started);
            const cmd = try meta_state.encodeCommand(self.allocator, .{ .put_layout_task = rec });
            defer cmd.release();
            try submitToMetaLeader(self, cmd, 10 * std.time.ns_per_s);
            syncMetaFromLeader(self);
            const after = blk_a: {
                self.raft_lock.lockUncancelable(self.io);
                defer self.raft_lock.unlock(self.io);
                break :blk_a self.meta.layout_tasks.get(input.id) orelse rec;
            };
            const after_phase = std.enums.fromInt(wire.layout.Phase, after.phase) orelse .cancelled;
            if (after_phase != .cancelled) {
                return gw_output.Encoded.layout(out_env, layoutTaskToWire(after, .retired), limits);
            }
            unfreezeLiveShards(self, true);
            cluster_rebalance.broadcastMetaSync(self);
            cluster_rebalance.reconcileLocalShardsFromMeta(self, true);
            return gw_output.Encoded.layout(out_env, layoutTaskToWire(after, .accepted), limits);
        },
        .begin_layout => {
            self.mgmt_lock.lockUncancelable(self.io);
            defer self.mgmt_lock.unlock(self.io);
            syncMetaFromLeader(self);
            reconcileOrphanedLayoutTasks(self);
            cluster_backup.reconcileOrphanedBackupRestoreTasks(self);

            var req_digest: [32]u8 = undefined;
            std.crypto.hash.sha2.Sha256.hash(call.input, &req_digest, .{});

            var existing: ?meta_state.LayoutTaskRecord = null;
            var occupied_rec: ?meta_state.LayoutTaskRecord = null;
            var other_occupied = false;
            var started_idx: u64 = 1;
            {
                self.raft_lock.lockUncancelable(self.io);
                defer self.raft_lock.unlock(self.io);
                existing = self.meta.layout_tasks.get(input.id);
                started_idx = @max(self.meta.applied_index + 1, 1);
                if (existing == null) {
                    var tit = self.meta.layout_tasks.valueIterator();
                    while (tit.next()) |tr| {
                        const ph = std.enums.fromInt(wire.layout.Phase, tr.phase) orelse .preparing;
                        if (!isLayoutPhaseTerminal(ph)) {
                            occupied_rec = tr.*;
                            break;
                        }
                    }
                    if (occupied_rec == null and self.meta.hasActiveControlPlaneTask()) {
                        other_occupied = true;
                    }
                }
            }
            if (existing) |rec| {
                if (std.mem.eql(u8, &rec.request_digest, &req_digest)) {
                    return gw_output.Encoded.layout(out_env, layoutTaskToWire(rec, null), limits);
                }
                return gw_output.Encoded.layout(out_env, layoutTaskToWire(rec, .collision), limits);
            }
            if (occupied_rec) |occ| {
                return gw_output.Encoded.layout(out_env, .{
                    .id = input.id,
                    .decision = .occupied,
                    .phase = std.enums.fromInt(wire.layout.Phase, occ.phase) orelse .preparing,
                    .started = occ.started,
                    .activated = occ.activated,
                    .completed = occ.completed,
                }, limits);
            }
            if (other_occupied) {
                return gw_output.Encoded.layout(out_env, .{
                    .id = input.id,
                    .decision = .occupied,
                    .phase = .preparing,
                    .started = started_idx,
                    .activated = 0,
                    .completed = 0,
                }, limits);
            }

            const op = input.operation orelse return error.InvalidLayoutRequest;

            // Check `expected` CAS digest FIRST and validate target placements against
            // the exact same locked `MetaState` snapshot so concurrent topology shifts
            // return `.stale` rather than `UnknownSourceScope`/`InvalidLayoutRequest`.
            const stale_expected = blk_check: {
                self.raft_lock.lockUncancelable(self.io);
                defer self.raft_lock.unlock(self.io);
                if (input.expected) |exp| {
                    const cur_digest = try self.meta.topologyDigest(self.allocator);
                    if (!std.mem.eql(u8, &cur_digest, &exp)) break :blk_check true;
                }
                switch (op) {
                    .rebalance => |parts| {
                        for (parts) |part| {
                            if (!self.meta.placements.contains(part.scope)) return error.UnknownSourceScope;
                        }
                    },
                    .split => |s| {
                        _ = try self.meta.validateSplitPlan(.{
                            .source_scope = s.source_scope,
                            .split_key = s.split_key,
                            .left_scope = s.left_scope,
                            .left_voters = s.left_nodes,
                            .right_scope = s.right_scope,
                            .right_voters = s.right_nodes,
                        });
                    },
                    .merge => |m| {
                        _ = try self.meta.validateMergePlan(.{
                            .left_scope = m.left_scope,
                            .right_scope = m.right_scope,
                            .target_scope = m.target_scope,
                            .target_voters = m.target_nodes,
                        });
                    },
                }
                break :blk_check false;
            };
            if (stale_expected) {
                return gw_output.Encoded.layout(out_env, .{
                    .id = input.id,
                    .decision = .stale,
                    .phase = .cancelled,
                    .started = started_idx,
                    .activated = started_idx,
                    .completed = started_idx,
                }, limits);
            }

            // Validate target node IDs against cluster membership.
            switch (op) {
                .rebalance => |parts| {
                    for (parts) |part| {
                        for (part.nodes) |nid| if (!isKnownNode(self, nid)) return error.UnknownLayoutNode;
                    }
                },
                .split => |s| {
                    for (s.left_nodes) |nid| if (!isKnownNode(self, nid)) return error.UnknownLayoutNode;
                    for (s.right_nodes) |nid| if (!isKnownNode(self, nid)) return error.UnknownLayoutNode;
                },
                .merge => |m| {
                    for (m.target_nodes) |nid| if (!isKnownNode(self, nid)) return error.UnknownLayoutNode;
                },
            }

            const rebalance_parts = switch (op) {
                .rebalance => |parts| parts,
                .split => |s| return executeSplitLayout(self, out_env, input.id, req_digest, started_idx, s, limits),
                .merge => |m| return executeMergeLayout(self, out_env, input.id, req_digest, started_idx, m, limits),
            };

            const cur_topo_epoch = blk_te: {
                self.raft_lock.lockUncancelable(self.io);
                defer self.raft_lock.unlock(self.io);
                break :blk_te self.meta.topology_epoch;
            };

            // Register task liveness BEFORE submitting `.preparing` so peers probing `"LLIV"`
            // never observe a transient `"GONE"` window for a brand-new live task.
            var live_guard = try meta_task.LiveTaskGuard.acquire(self, input.id);
            defer live_guard.release();

            // Commit durable `.preparing` barrier.
            const prep_rec = meta_state.LayoutTaskRecord{
                .id = input.id,
                .request_digest = req_digest,
                .decision = @intFromEnum(wire.layout.Decision.accepted),
                .phase = @intFromEnum(wire.layout.Phase.preparing),
                .started = started_idx,
                .activated = 0,
                .completed = 0,
                .owner_node = self.node_id,
                .owner_boot = self.boot,
                .expected_epoch = cur_topo_epoch,
            };
            {
                const pcmd = try meta_state.encodeCommand(self.allocator, .{ .put_layout_task = prep_rec });
                defer pcmd.release();
                try submitToMetaLeader(self, pcmd, 10 * std.time.ns_per_s);
                syncMetaFromLeader(self);
            }
            // Linearizable cross-node `[C-1]` admission verification (`ZS-385`).
            {
                self.raft_lock.lockUncancelable(self.io);
                defer self.raft_lock.unlock(self.io);
                const committed_opt = self.meta.layout_tasks.get(input.id);
                const we_won = if (committed_opt) |c|
                    c.owner_node == self.node_id and std.mem.eql(u8, &c.owner_boot, &self.boot) and std.mem.eql(u8, &c.request_digest, &req_digest)
                else
                    false;
                if (!we_won) {
                    if (committed_opt) |c| {
                        const same = std.mem.eql(u8, &c.request_digest, &req_digest);
                        return gw_output.Encoded.layout(out_env, layoutTaskToWire(c, if (same) null else .collision), limits);
                    }
                    var active_occ = prep_rec;
                    var tit = self.meta.layout_tasks.valueIterator();
                    while (tit.next()) |tr| {
                        const ph = std.enums.fromInt(wire.layout.Phase, tr.phase) orelse .preparing;
                        if (!isLayoutPhaseTerminal(ph)) {
                            active_occ = tr.*;
                            break;
                        }
                    }
                    return gw_output.Encoded.layout(out_env, .{
                        .id = input.id,
                        .decision = .occupied,
                        .phase = std.enums.fromInt(wire.layout.Phase, active_occ.phase) orelse .preparing,
                        .started = active_occ.started,
                        .activated = active_occ.activated,
                        .completed = active_occ.completed,
                    }, limits);
                }
            }
            var finalized = false;
            var reb_activated: u64 = 0;
            errdefer if (!finalized) {
                var cancel_rec = prep_rec;
                cancel_rec.phase = @intFromEnum(wire.layout.Phase.cancelled);
                cancel_rec.activated = reb_activated;
                cancel_rec.completed = @max(started_idx, reb_activated);
                const committed_cancel = blk_rc: {
                    const ccmd = meta_state.encodeCommand(self.allocator, .{ .put_layout_task = cancel_rec }) catch break :blk_rc false;
                    defer ccmd.release();
                    submitToMetaLeader(self, ccmd, 5 * std.time.ns_per_s) catch break :blk_rc false;
                    break :blk_rc true;
                };
                if (!committed_cancel) {
                    self.install.meta_reconcile_needed.store(true, .release);
                    self.scheduleReconcileLocalShards();
                }
            };

            // Capture snapshot of current placements for all target partitions under `raft_lock`.
            const PartPlan = struct {
                scope: u64,
                kind: []u8,
                rf: u64,
                rl: u64,
                next_epoch: u64,
                old_voters: []t.NodeId,
                new_voters: []const u64,
            };
            var plans: std.ArrayList(PartPlan) = .empty;
            defer {
                for (plans.items) |pp| {
                    self.allocator.free(pp.kind);
                    self.allocator.free(pp.old_voters);
                }
                plans.deinit(self.allocator);
            }
            {
                self.raft_lock.lockUncancelable(self.io);
                defer self.raft_lock.unlock(self.io);
                for (rebalance_parts) |part| {
                    const p = self.meta.placements.get(part.scope) orelse return error.UnknownSourceScope;
                    const kcopy = try self.allocator.dupe(u8, p.kind);
                    errdefer self.allocator.free(kcopy);
                    const ov = try self.allocator.dupe(t.NodeId, p.voters);
                    errdefer self.allocator.free(ov);
                    try plans.append(self.allocator, .{
                        .scope = part.scope,
                        .kind = kcopy,
                        .rf = p.range_first,
                        .rl = p.range_last,
                        .next_epoch = p.epoch + 1,
                        .old_voters = ov,
                        .new_voters = part.nodes,
                    });
                }
            }

            // Phase 1: Stage `BRSHDW02` snapshots on all new target nodes across
            // all partitions before driving any Raft `configureGroup` or unmounting any shard.
            // Track staged non-owner replicas so any pre-Phase-2 error or cancel linearizes with
            // Meta-Raft and unmounts ONLY targets still not placed live (matching Split/Merge, `ZS-386`).
            const StagedTarget = struct { scope: u64, nid: t.NodeId };
            const rollbackStagedTargets = struct {
                fn run(node: *ClusterNode, this_id: [16]u8, targets: []const StagedTarget) void {
                    if (targets.len == 0) return;
                    if (!syncMetaFromLeaderChecked(node)) {
                        node.install.meta_reconcile_needed.store(true, .release);
                        return;
                    }
                    var to_unmount: std.ArrayList(StagedTarget) = .empty;
                    defer to_unmount.deinit(node.allocator);
                    to_unmount.ensureTotalCapacity(node.allocator, targets.len) catch {
                        node.install.meta_reconcile_needed.store(true, .release);
                        return;
                    };
                    {
                        node.raft_lock.lockUncancelable(node.io);
                        defer node.raft_lock.unlock(node.io);
                        var tit = node.meta.layout_tasks.valueIterator();
                        while (tit.next()) |tr| {
                            if (std.mem.eql(u8, &tr.id, &this_id)) continue;
                            const ph = std.enums.fromInt(wire.layout.Phase, tr.phase) orelse .preparing;
                            if (!isLayoutPhaseTerminal(ph)) return;
                        }
                        for (targets) |st| {
                            const is_live_voter = if (node.meta.placements.get(st.scope)) |p| t.has(p.voters, st.nid) else false;
                            if (!is_live_voter) {
                                to_unmount.appendAssumeCapacity(st);
                            }
                        }
                    }
                    for (to_unmount.items) |st| {
                        cluster_rebalance.unmountShardOnVoters(node, st.scope, &.{st.nid});
                    }
                }
            }.run;
            var staged_targets: std.ArrayList(StagedTarget) = .empty;
            defer staged_targets.deinit(self.allocator);
            var phase2_started = false;
            errdefer if (!finalized and !phase2_started) {
                rollbackStagedTargets(self, input.id, staged_targets.items);
            };
            for (plans.items) |pp| {
                for (pp.new_voters) |nid| {
                    if (!t.has(pp.old_voters, nid)) {
                        try staged_targets.ensureUnusedCapacity(self.allocator, 1);
                        try cluster_rebalance.ensureShardSnapshotOnNode(self, pp.scope, nid);
                        staged_targets.appendAssumeCapacity(.{ .scope = pp.scope, .nid = nid });
                    }
                }
            }

            // Check cancellation & commit `.finishing` boundary BEFORE driving joint consensus.
            if (checkLayoutCancelled(self, input.id)) |crec| {
                rollbackStagedTargets(self, input.id, staged_targets.items);
                finalized = true;
                return gw_output.Encoded.layout(out_env, layoutTaskToWire(crec, null), limits);
            }
            const act_idx = meta_task.nextCompletionIndex(self, started_idx);
            {
                var fin_rec = prep_rec;
                fin_rec.phase = @intFromEnum(wire.layout.Phase.finishing);
                fin_rec.activated = act_idx;
                try meta_task.commit(self, .{ .put_layout_task = fin_rec }, 10 * std.time.ns_per_s);
            }
            if (checkLayoutCancelled(self, input.id)) |crec| {
                rollbackStagedTargets(self, input.id, staged_targets.items);
                finalized = true;
                return gw_output.Encoded.layout(out_env, layoutTaskToWire(crec, null), limits);
            }
            reb_activated = act_idx;
            phase2_started = true;

            // Phase 2: Drive Shard-Raft Ch. 6 joint consensus, commit Meta-Raft placement,
            // and unmount removed voters (preserving RF owner / 0-learner invariant).
            for (plans.items) |pp| {
                var union_cands: std.ArrayList(t.NodeId) = .empty;
                defer union_cands.deinit(self.allocator);
                for (pp.old_voters) |v| if (!t.has(union_cands.items, v)) try union_cands.append(self.allocator, v);
                for (pp.new_voters) |v| if (!t.has(union_cands.items, v)) try union_cands.append(self.allocator, v);
                try driveGroupConfiguration(self, raft_host.shardGroup(pp.scope), pp.new_voters, &.{}, union_cands.items, 15 * std.time.ns_per_s);

                const pcmd = try meta_state.encodeCommand(self.allocator, .{
                    .put_placement = .{
                        .shard_id = pp.scope,
                        .kind = pp.kind,
                        .range_first = pp.rf,
                        .range_last = pp.rl,
                        .voters = pp.new_voters,
                        .epoch = pp.next_epoch,
                    },
                });
                defer pcmd.release();
                try submitToMetaLeader(self, pcmd, 10 * std.time.ns_per_s);

                for (pp.old_voters) |old_nid| {
                    if (t.has(pp.new_voters, old_nid)) continue;
                    cluster_rebalance.unmountShardOnVoters(self, pp.scope, &.{old_nid});
                }
            }

            syncMetaFromLeader(self);
            const done_idx = meta_task.nextCompletionIndex(self, act_idx);

            const task_rec = meta_state.LayoutTaskRecord{
                .id = input.id,
                .request_digest = req_digest,
                .decision = @intFromEnum(wire.layout.Decision.accepted),
                .phase = @intFromEnum(wire.layout.Phase.completed),
                .started = started_idx,
                .activated = act_idx,
                .completed = done_idx,
                .owner_node = self.node_id,
                .owner_boot = self.boot,
                .expected_epoch = cur_topo_epoch,
            };
            try meta_task.commit(self, .{ .put_layout_task = task_rec }, 10 * std.time.ns_per_s);
            finalized = true;
            const auth_rec = blk_ar: {
                self.raft_lock.lockUncancelable(self.io);
                defer self.raft_lock.unlock(self.io);
                break :blk_ar self.meta.layout_tasks.get(input.id) orelse task_rec;
            };
            return gw_output.Encoded.layout(out_env, layoutTaskToWire(auth_rec, null), limits);
        },
        else => return error.UnsupportedMethod,
    }
}

fn checkLayoutCancelled(self: *ClusterNode, id: [16]u8) ?meta_state.LayoutTaskRecord {
    syncMetaFromLeader(self);
    self.raft_lock.lockUncancelable(self.io);
    defer self.raft_lock.unlock(self.io);
    const rec = self.meta.layout_tasks.get(id) orelse return null;
    const phase = std.enums.fromInt(wire.layout.Phase, rec.phase) orelse .preparing;
    return if (phase == .cancelled) rec else null;
}

pub fn unfreezeAllLiveShardsIfIdle(self: *ClusterNode) void {
    unfreezeLiveShards(self, true);
}

fn unfreezeLiveShards(self: *ClusterNode, may_have_durable_freeze: bool) void {
    const FrozenShard = struct { sid: u64, voters: []t.NodeId, needs_durable_unfreeze: bool };
    var frozen_live: std.ArrayList(FrozenShard) = .empty;
    defer {
        for (frozen_live.items) |fs| self.allocator.free(fs.voters);
        frozen_live.deinit(self.allocator);
    }
    {
        self.raft_lock.lockUncancelable(self.io);
        defer self.raft_lock.unlock(self.io);
        // Never unfreeze while any active non-terminal layout, schema, or restore task still holds shards,
        // or while a failed mid-cutover online restore (`restore_cutover_fenced`) keeps partially installed
        // shards durably fenced until a subsequent recovery restore completes (`ZS-385`).
        if (self.meta.restore_cutover_fenced) return;
        if (self.meta.hasActiveRestoreTask()) return;
        var stit = self.meta.schema_tasks.valueIterator();
        while (stit.next()) |tr| {
            const ph = std.enums.fromInt(wire.schema.Phase, tr.phase) orelse .preparing;
            if (!isSchemaPhaseTerminal(ph)) return;
        }
        var ltit = self.meta.layout_tasks.valueIterator();
        while (ltit.next()) |tr| {
            const ph = std.enums.fromInt(wire.layout.Phase, tr.phase) orelse .preparing;
            if (!isLayoutPhaseTerminal(ph)) return;
        }
        var pit = self.meta.placements.valueIterator();
        while (pit.next()) |p| {
            const local_w = self.local_shards.get(p.shard_id);
            // Skip ONLY when this node is the sole voter and is locally unfenced.
            // On multi-voter shards (or non-local shards), surviving peer voters may still
            // hold volatile `"FRZE"` or durable `BRSHDFRZ` after this node rebooted (`ZS-371`).
            const can_skip = if (local_w) |w|
                (p.voters.len <= 1 and !w.isTopologyFenced() and !w.isDurablyFrozen())
            else
                false;
            if (!can_skip) {
                const needs_durable = if (local_w) |w|
                    (w.isDurablyFrozen() or (may_have_durable_freeze and p.voters.len > 1))
                else
                    may_have_durable_freeze;
                const vc = self.allocator.dupe(t.NodeId, p.voters) catch {
                    self.install.meta_reconcile_needed.store(true, .release);
                    continue;
                };
                frozen_live.append(self.allocator, .{
                    .sid = p.shard_id,
                    .voters = vc,
                    .needs_durable_unfreeze = needs_durable,
                }) catch {
                    self.allocator.free(vc);
                    self.install.meta_reconcile_needed.store(true, .release);
                };
            }
        }
    }
    var any_unfreeze_failed = false;
    for (frozen_live.items) |fs| {
        const unfreeze_epoch = self.raft_host.clock.now() catch 1;
        // Lift durable `BRSHDFRZ` barrier BEFORE clearing volatile `"FRZE"` (`ZS-371`).
        if (fs.needs_durable_unfreeze) {
            _ = cluster_rebalance.commitDurableFreezeBarrier(self, fs.sid, false, unfreeze_epoch, 5 * std.time.ns_per_s) catch |err| {
                any_unfreeze_failed = true;
                std.log.warn("ClusterNode unfreezeLiveShards durable unfreeze shard={d} failed (will retry): {s}", .{ fs.sid, @errorName(err) });
                continue;
            };
        }
        cluster_rebalance.setShardFreezeOnVoters(self, fs.sid, fs.voters, false) catch |err| {
            any_unfreeze_failed = true;
            std.log.warn("ClusterNode unfreezeLiveShards volatile unfreeze shard={d} failed (will retry): {s}", .{ fs.sid, @errorName(err) });
        };
    }
    if (any_unfreeze_failed) {
        self.install.meta_reconcile_needed.store(true, .release);
    }
}

/// Reconcile orphaned non-terminal `schema_tasks`, `membership_tasks`, and `owner_tasks`
/// left behind by a rebooted or evicted coordinator (`meta_task.isCoordinatorOrphaned`, `[C-2]`)
/// so the control plane never permanently wedges in `.occupied` (`ZS-371`, `ZS-385`).
/// - Dead `.preparing` schema tasks are aborted (and any residual volatile `"FRZE"` lifted).
/// - Dead `.closed` schema tasks are deterministically rolled forward via `pending_schema_def_bytes`.
/// - Dead `.activated` schema tasks finish `"SCHR"` broadcast and mark `.checkpointed`.
/// - Dead `membership_tasks` (`completed == 0`) are marked `.inactive` + completed.
/// - Dead `owner_tasks` (`phase == .preparing`) are marked `.superseded` + completed.
pub fn reconcileOrphanedControlTasks(self: *ClusterNode) void {
    const SchemaCand = struct { rec: meta_state.SchemaTaskRecord, member_active: bool };
    const MembershipCand = struct { rec: meta_state.MembershipTaskRecord, member_active: bool };
    const OwnerCand = struct { rec: meta_state.OwnerTaskRecord, member_active: bool };
    var active_schemas: std.ArrayList(SchemaCand) = .empty;
    defer active_schemas.deinit(self.allocator);
    var active_memberships: std.ArrayList(MembershipCand) = .empty;
    defer active_memberships.deinit(self.allocator);
    var active_owners: std.ArrayList(OwnerCand) = .empty;
    defer active_owners.deinit(self.allocator);

    var pending_schema_id: [16]u8 = @splat(0);
    var pending_def_copy: []u8 = &.{};
    defer if (pending_def_copy.len != 0) self.allocator.free(pending_def_copy);

    var cur_idx: u64 = 1;
    var any_oom = false;
    {
        self.raft_lock.lockUncancelable(self.io);
        defer self.raft_lock.unlock(self.io);
        cur_idx = @max(self.meta.applied_index + 1, 1);
        var sit = self.meta.schema_tasks.valueIterator();
        while (sit.next()) |tr| {
            const ph = std.enums.fromInt(wire.schema.Phase, tr.phase) orelse .preparing;
            if (!isSchemaPhaseTerminal(ph)) {
                active_schemas.append(self.allocator, .{
                    .rec = tr.*,
                    .member_active = isActiveClusterMemberLocked(self, tr.owner_node),
                }) catch {
                    any_oom = true;
                };
            }
        }
        if (self.meta.pending_schema_def_bytes.len != 0) {
            pending_schema_id = self.meta.pending_schema_task_id;
            pending_def_copy = self.allocator.dupe(u8, self.meta.pending_schema_def_bytes) catch blk_pd: {
                any_oom = true;
                break :blk_pd &.{};
            };
        }
        var mit = self.meta.membership_tasks.valueIterator();
        while (mit.next()) |tr| {
            if (tr.completed == 0) {
                active_memberships.append(self.allocator, .{
                    .rec = tr.*,
                    .member_active = isActiveClusterMemberLocked(self, tr.owner_node),
                }) catch {
                    any_oom = true;
                };
            }
        }
        var oit = self.meta.owner_tasks.valueIterator();
        while (oit.next()) |tr| {
            const ph = std.enums.fromInt(wire.owner.Phase, tr.phase) orelse .preparing;
            if (ph == .preparing) {
                active_owners.append(self.allocator, .{
                    .rec = tr.*,
                    .member_active = isActiveClusterMemberLocked(self, tr.owner_node),
                }) catch {
                    any_oom = true;
                };
            }
        }
    }
    if (any_oom) self.install.meta_reconcile_needed.store(true, .release);

    if (active_schemas.items.len == 0 and active_memberships.items.len == 0 and active_owners.items.len == 0) {
        return;
    }

    var any_schema_aborted = false;
    var any_changed = false;

    for (active_schemas.items) |cand| {
        const tr = cand.rec;
        if (!meta_task.isCoordinatorOrphaned(self, tr.owner_node, tr.id, tr.owner_boot, cand.member_active)) continue;

        const ph = std.enums.fromInt(wire.schema.Phase, tr.phase) orelse .preparing;
        if (ph == .preparing) {
            var abort_rec = tr;
            abort_rec.phase = @intFromEnum(wire.schema.Phase.aborted);
            abort_rec.decision = @intFromEnum(wire.schema.Decision.accepted);
            if (meta_state.encodeCommand(self.allocator, .{ .put_schema_task = .{ .rec = abort_rec } })) |cmd| {
                defer cmd.release();
                if (submitToMetaLeader(self, cmd, 5 * std.time.ns_per_s)) |_| {
                    any_schema_aborted = true;
                    any_changed = true;
                } else |err| {
                    std.log.warn("ClusterNode orphan schema abort commit failed (will retry): {s}", .{@errorName(err)});
                    self.install.meta_reconcile_needed.store(true, .release);
                }
            } else |_| {
                self.install.meta_reconcile_needed.store(true, .release);
            }
        } else if (ph == .closed) {
            if (pending_def_copy.len != 0 and std.mem.eql(u8, &pending_schema_id, &tr.id)) {
                var live_guard = meta_task.LiveTaskGuard.acquire(self, tr.id) catch continue;
                defer live_guard.release();
                if (schema_def.Definition.decode(self.native_env, pending_def_copy, self.plan.providers)) |def_val| {
                    var def = def_val;
                    defer def.deinit();
                    var target_shards: std.ArrayList(SchemaTargetShard) = .empty;
                    defer {
                        for (target_shards.items) |ts| {
                            if (ts.local_w) |w| self.releaseShardWorker(w);
                            self.allocator.free(ts.voters);
                        }
                        target_shards.deinit(self.allocator);
                    }
                    collectKindTargetShards(self, def.old.kind, &target_shards) catch {
                        self.install.meta_reconcile_needed.store(true, .release);
                        continue;
                    };
                    var roll_rec = tr;
                    var frozen_cnt: usize = 0;
                    if (finishClosedSchemaEvolution(self, &roll_rec, pending_def_copy, &def, target_shards.items, &frozen_cnt)) |_| {
                        any_changed = true;
                    } else |err| {
                        std.log.warn("ClusterNode schema roll-forward task failed (will retry): {s}", .{@errorName(err)});
                        self.install.meta_reconcile_needed.store(true, .release);
                    }
                } else |err| {
                    std.log.warn("ClusterNode schema roll-forward decode failed: {s}", .{@errorName(err)});
                }
            }
        } else if (ph == .activated) {
            cluster_rebalance.broadcastMetaSync(self);
            var done_rec = tr;
            done_rec.phase = @intFromEnum(wire.schema.Phase.checkpointed);
            done_rec.decision = @intFromEnum(wire.schema.Decision.accepted);
            done_rec.has_activated = true;
            if (done_rec.activated_index == 0) {
                done_rec.activated_index = cur_idx;
                done_rec.activated_visible = cur_idx;
            }
            if (meta_state.encodeCommand(self.allocator, .{ .put_schema_task = .{ .rec = done_rec } })) |cmd| {
                defer cmd.release();
                if (submitToMetaLeader(self, cmd, 5 * std.time.ns_per_s)) |_| {
                    any_schema_aborted = true; // lift any residual volatile freeze
                    any_changed = true;
                } else |err| {
                    std.log.warn("ClusterNode orphan schema finalize commit failed (will retry): {s}", .{@errorName(err)});
                    self.install.meta_reconcile_needed.store(true, .release);
                }
            } else |_| {
                self.install.meta_reconcile_needed.store(true, .release);
            }
        }
    }

    for (active_memberships.items) |cand| {
        const tr = cand.rec;
        if (!meta_task.isCoordinatorOrphaned(self, tr.owner_node, tr.id, tr.owner_boot, cand.member_active)) continue;
        var abort_rec = tr;
        abort_rec.decision = @intFromEnum(wire.membership.Decision.inactive);
        abort_rec.completed = @max(cur_idx, tr.started + 1);
        if (meta_state.encodeCommand(self.allocator, .{ .put_membership_task = abort_rec })) |cmd| {
            defer cmd.release();
            if (submitToMetaLeader(self, cmd, 5 * std.time.ns_per_s)) |_| {
                any_changed = true;
            } else |err| {
                std.log.warn("ClusterNode orphan membership abort commit failed (will retry): {s}", .{@errorName(err)});
                self.install.meta_reconcile_needed.store(true, .release);
            }
        } else |_| {
            self.install.meta_reconcile_needed.store(true, .release);
        }
    }

    for (active_owners.items) |cand| {
        const tr = cand.rec;
        if (!meta_task.isCoordinatorOrphaned(self, tr.owner_node, tr.id, tr.owner_boot, cand.member_active)) continue;
        var abort_rec = tr;
        abort_rec.phase = @intFromEnum(wire.owner.Phase.superseded);
        abort_rec.completed = @max(cur_idx, tr.started);
        if (meta_state.encodeCommand(self.allocator, .{ .put_owner_task = abort_rec })) |cmd| {
            defer cmd.release();
            if (submitToMetaLeader(self, cmd, 5 * std.time.ns_per_s)) |_| {
                any_changed = true;
            } else |err| {
                std.log.warn("ClusterNode orphan owner abort commit failed (will retry): {s}", .{@errorName(err)});
                self.install.meta_reconcile_needed.store(true, .release);
            }
        } else |_| {
            self.install.meta_reconcile_needed.store(true, .release);
        }
    }

    if (any_changed) {
        _ = syncMetaFromLeaderChecked(self);
    }
    if (any_schema_aborted) {
        unfreezeLiveShards(self, false);
    }
}

/// Commit a linearizable `fence_topology_epoch(expected_epoch)` CAS through Meta-Raft
/// and return `true` iff live Meta-Raft confirms `self.meta.topology_epoch > expected_epoch`,
/// mathematically preventing any delayed in-flight `transition_topology` or
/// `install_restored_topology` carrying `expected_epoch` from committing after rollback.
pub fn fenceTopologyEpoch(self: *ClusterNode, expected_epoch: u64) bool {
    const fcmd = meta_state.encodeCommand(self.allocator, .{ .fence_topology_epoch = .{
        .expected_topology_epoch = expected_epoch,
    } }) catch return false;
    defer fcmd.release();
    submitToMetaLeader(self, fcmd, 10 * std.time.ns_per_s) catch {};
    if (!syncMetaFromLeaderChecked(self)) return false;
    self.raft_lock.lockUncancelable(self.io);
    defer self.raft_lock.unlock(self.io);
    return self.meta.topology_epoch > expected_epoch;
}

/// Reconcile orphaned `.preparing` / `.finishing` layout tasks left behind by a
/// rebooted or evicted coordinator so the cluster never wedges in `.occupied`
/// or leaves live shards durably frozen (`[C-2]`, `ZS-385`):
/// - Uses `meta_task.isCoordinatorOrphaned` (NEVER aborts a live/partitioned active member!).
/// - Finalizes `.finishing` tasks ONLY using the exact atomic `tr.cutover_committed`
///   proof set by `MetaState.apply(.transition_topology)` (never generic `topology_epoch`!).
/// - Before cancelling any dead/evicted `.finishing` task without `cutover_committed`,
///   commits `fence_topology_epoch(tr.expected_epoch)` through Meta-Raft so a delayed
///   `transition_topology` cannot commit afterward.
pub fn reconcileOrphanedLayoutTasks(self: *ClusterNode) void {
    // Also reconcile orphaned `schema_tasks`, `membership_tasks`, and `owner_tasks`
    // so every control-plane entry point and boot hook clears wedged tasks (`ZS-371`).
    reconcileOrphanedControlTasks(self);

    const LayoutCand = struct { rec: meta_state.LayoutTaskRecord, member_active: bool };
    var active: std.ArrayList(LayoutCand) = .empty;
    defer active.deinit(self.allocator);
    var cur_idx: u64 = 1;
    var any_oom = false;
    {
        self.raft_lock.lockUncancelable(self.io);
        defer self.raft_lock.unlock(self.io);
        cur_idx = @max(self.meta.applied_index + 1, 1);
        var tit = self.meta.layout_tasks.valueIterator();
        while (tit.next()) |tr| {
            const ph = std.enums.fromInt(wire.layout.Phase, tr.phase) orelse .preparing;
            if (isLayoutPhaseTerminal(ph)) continue;
            active.append(self.allocator, .{
                .rec = tr.*,
                .member_active = isActiveClusterMemberLocked(self, tr.owner_node),
            }) catch {
                any_oom = true;
            };
        }
    }
    if (any_oom) self.install.meta_reconcile_needed.store(true, .release);
    if (active.items.len == 0) return;

    var any_completed = false;
    var any_aborted = false;
    for (active.items) |cand| {
        const tr = cand.rec;
        const ph = std.enums.fromInt(wire.layout.Phase, tr.phase) orelse .preparing;
        if (tr.owner_node == 0 and !tr.cutover_committed) continue;

        if (!meta_task.isCoordinatorOrphaned(self, tr.owner_node, tr.id, tr.owner_boot, cand.member_active)) continue;

        var next_rec = tr;
        var mark_completed = false;
        var mark_aborted = false;
        if (ph == .finishing and tr.cutover_committed) {
            next_rec.phase = @intFromEnum(wire.layout.Phase.completed);
            next_rec.decision = @intFromEnum(wire.layout.Decision.accepted);
            next_rec.completed = @max(cur_idx, next_rec.activated);
            mark_completed = true;
        } else if (ph == .finishing) {
            const fenced = fenceTopologyEpoch(self, tr.expected_epoch);
            const refreshed = blk_rf: {
                self.raft_lock.lockUncancelable(self.io);
                defer self.raft_lock.unlock(self.io);
                cur_idx = @max(self.meta.applied_index + 1, cur_idx);
                break :blk_rf self.meta.layout_tasks.get(tr.id);
            };
            if (refreshed) |rf| {
                const rf_ph = std.enums.fromInt(wire.layout.Phase, rf.phase) orelse .finishing;
                if (isLayoutPhaseTerminal(rf_ph)) continue;
                next_rec = rf;
                if (rf.cutover_committed) {
                    next_rec.phase = @intFromEnum(wire.layout.Phase.completed);
                    next_rec.decision = @intFromEnum(wire.layout.Decision.accepted);
                    next_rec.completed = @max(cur_idx, next_rec.activated);
                    mark_completed = true;
                } else if (fenced) {
                    next_rec.phase = @intFromEnum(wire.layout.Phase.cancelled);
                    next_rec.decision = @intFromEnum(wire.layout.Decision.accepted);
                    if (next_rec.activated == 0) next_rec.activated = @max(next_rec.started, 1);
                    next_rec.completed = @max(cur_idx, @max(next_rec.started, next_rec.activated));
                    mark_aborted = true;
                } else {
                    continue;
                }
            } else continue;
        } else {
            next_rec.phase = @intFromEnum(wire.layout.Phase.cancelled);
            next_rec.decision = @intFromEnum(wire.layout.Decision.accepted);
            next_rec.completed = @max(cur_idx, next_rec.started);
            mark_aborted = true;
        }
        if (meta_state.encodeCommand(self.allocator, .{ .put_layout_task = next_rec })) |cmd| {
            defer cmd.release();
            if (submitToMetaLeader(self, cmd, 5 * std.time.ns_per_s)) |_| {
                if (mark_completed) any_completed = true;
                if (mark_aborted) any_aborted = true;
            } else |err| {
                std.log.warn("ClusterNode orphan layout reconcile commit failed (will retry): {s}", .{@errorName(err)});
                self.install.meta_reconcile_needed.store(true, .release);
            }
        } else |_| {
            self.install.meta_reconcile_needed.store(true, .release);
        }
    }
    const synced = syncMetaFromLeaderChecked(self);

    if (any_aborted) {
        unfreezeLiveShards(self, true);
    }
    if (any_completed or any_aborted) {
        cluster_rebalance.broadcastMetaSync(self);
        cluster_rebalance.reconcileLocalShardsFromMeta(self, synced);
    }
}

/// Online zero-downtime Shard Split (`1 -> 2`):
/// - Phase 0: Durable `.preparing` barrier + linearizable `.occupied` check.
/// - Phase 1 (ZERO write pause): Pull warm `BRSHDW02` bundle, split into `{left, right}`,
///   stage & mount children on target voters, and elect child Shard-Raft leaders.
/// - Phase 2 (brief write freeze): Freeze source shard across all source voters (`FRZE`),
///   commit durable replicated `BRSHDFRZ` quorum barrier at index `F`, quiesce & pull
///   exact final snapshot (`SNOP(.quiesced)` >= `F`), refresh children if mutations arrived after
///   warm pull (or advance child clocks on fast path), and transition task to `.finishing`.
/// - Phase 3 (atomic 1-entry cutover): Commit `MetaState.Command.transition_topology`
///   with `expected_topology_epoch`, broadcast `"SCHR"` + child `closed_ts` seeds to all
///   peers, unmount retired source shard, and record `.completed`.
fn executeSplitLayout(
    self: *ClusterNode,
    out_env: *envs.Environment,
    task_id: [16]u8,
    req_digest: [32]u8,
    started_idx: u64,
    split: wire.layout.Split,
    limits: gw_output.Limits,
) !*gw_output.Encoded {
    // Snapshot authoritative source placement & topology epoch under `raft_lock`
    // BEFORE recording `prep_rec` so `expected_epoch` is exact on crash recovery.
    var kind_copy: []u8 = &.{};
    var source_voters: []t.NodeId = &.{};
    defer {
        if (kind_copy.len != 0) self.allocator.free(kind_copy);
        if (source_voters.len != 0) self.allocator.free(source_voters);
    }
    var captured_epoch: u64 = 0;
    var resolved: meta_state.SplitResolved = undefined;
    {
        self.raft_lock.lockUncancelable(self.io);
        defer self.raft_lock.unlock(self.io);
        captured_epoch = self.meta.topology_epoch;
        resolved = try self.meta.validateSplitPlan(.{
            .source_scope = split.source_scope,
            .split_key = split.split_key,
            .left_scope = split.left_scope,
            .left_voters = split.left_nodes,
            .right_scope = split.right_scope,
            .right_voters = split.right_nodes,
        });
        const src_p = self.meta.placements.get(split.source_scope) orelse return error.UnknownSourceScope;
        kind_copy = try self.allocator.dupe(u8, src_p.kind);
        source_voters = try self.allocator.dupe(t.NodeId, src_p.voters);
    }

    // Register task liveness BEFORE submitting `.preparing` so peers probing `"LLIV"`
    // never observe a transient `"GONE"` window for a brand-new live task.
    var live_guard = try meta_task.LiveTaskGuard.acquire(self, task_id);
    defer live_guard.release();

    // Commit durable `.preparing` barrier + linearizable `.occupied` verification.
    const prep_rec = meta_state.LayoutTaskRecord{
        .id = task_id,
        .request_digest = req_digest,
        .decision = @intFromEnum(wire.layout.Decision.accepted),
        .phase = @intFromEnum(wire.layout.Phase.preparing),
        .started = started_idx,
        .activated = 0,
        .completed = 0,
        .owner_node = self.node_id,
        .owner_boot = self.boot,
        .expected_epoch = captured_epoch,
    };
    {
        const pcmd = try meta_state.encodeCommand(self.allocator, .{ .put_layout_task = prep_rec });
        defer pcmd.release();
        try submitToMetaLeader(self, pcmd, 10 * std.time.ns_per_s);
        syncMetaFromLeader(self);
    }
    {
        self.raft_lock.lockUncancelable(self.io);
        defer self.raft_lock.unlock(self.io);
        const committed_opt = self.meta.layout_tasks.get(task_id);
        const we_won = if (committed_opt) |c|
            c.owner_node == self.node_id and std.mem.eql(u8, &c.owner_boot, &self.boot) and std.mem.eql(u8, &c.request_digest, &req_digest)
        else
            false;
        if (!we_won) {
            if (committed_opt) |c| {
                const same = std.mem.eql(u8, &c.request_digest, &req_digest);
                return gw_output.Encoded.layout(out_env, layoutTaskToWire(c, if (same) null else .collision), limits);
            }
            var active_occ = prep_rec;
            var tit = self.meta.layout_tasks.valueIterator();
            while (tit.next()) |tr| {
                const ph = std.enums.fromInt(wire.layout.Phase, tr.phase) orelse .preparing;
                if (!isLayoutPhaseTerminal(ph)) {
                    active_occ = tr.*;
                    break;
                }
            }
            return gw_output.Encoded.layout(out_env, .{
                .id = task_id,
                .decision = .occupied,
                .phase = std.enums.fromInt(wire.layout.Phase, active_occ.phase) orelse .preparing,
                .started = active_occ.started,
                .activated = active_occ.activated,
                .completed = active_occ.completed,
            }, limits);
        }
    }

    var finalized = false;
    var cutover_committed = false;
    var rollback_allowed = true;
    var unfreeze_failed = false;
    var activated_idx: u64 = 0;
    errdefer if (!finalized and !cutover_committed and rollback_allowed and !unfreeze_failed) {
        var cancel_rec = prep_rec;
        cancel_rec.phase = @intFromEnum(wire.layout.Phase.cancelled);
        cancel_rec.activated = activated_idx;
        cancel_rec.completed = @max(started_idx, activated_idx);
        const committed_cancel = blk_sc: {
            const ccmd = meta_state.encodeCommand(self.allocator, .{ .put_layout_task = cancel_rec }) catch break :blk_sc false;
            defer ccmd.release();
            submitToMetaLeader(self, ccmd, 5 * std.time.ns_per_s) catch break :blk_sc false;
            break :blk_sc true;
        };
        if (!committed_cancel) {
            self.install.meta_reconcile_needed.store(true, .release);
            self.scheduleReconcileLocalShards();
        }
    };

    var source_frozen = false;
    var durable_frozen = false;
    var freeze_epoch: u64 = 0;
    var staged_left = false;
    var staged_right = false;
    defer if (!cutover_committed and rollback_allowed) {
        // Linearize with Meta-Raft BEFORE rolling back so a fenced stale coordinator
        // never unfreezes sources or wipes live children owned by a newer layout task!
        if (syncMetaFromLeaderChecked(self)) {
            var other_active = false;
            var src_live = false;
            var left_live = false;
            var right_live = false;
            {
                self.raft_lock.lockUncancelable(self.io);
                defer self.raft_lock.unlock(self.io);
                var tit = self.meta.layout_tasks.valueIterator();
                while (tit.next()) |tr| {
                    if (std.mem.eql(u8, &tr.id, &task_id)) continue;
                    const ph = std.enums.fromInt(wire.layout.Phase, tr.phase) orelse .preparing;
                    if (!isLayoutPhaseTerminal(ph)) {
                        other_active = true;
                        break;
                    }
                }
                src_live = self.meta.placements.contains(split.source_scope);
                left_live = self.meta.placements.contains(split.left_scope);
                right_live = self.meta.placements.contains(split.right_scope);
            }
            if (!other_active) {
                if (durable_frozen and src_live) {
                    const unfreeze_epoch = @max(self.raft_host.clock.now() catch 0, freeze_epoch + 1);
                    _ = cluster_rebalance.commitDurableFreezeBarrier(self, split.source_scope, false, unfreeze_epoch, 5 * std.time.ns_per_s) catch |err| {
                        unfreeze_failed = true;
                        self.install.meta_reconcile_needed.store(true, .release);
                        self.scheduleReconcileLocalShards();
                        std.log.err("ClusterNode split rollback durable unfreeze shard={d} failed (leaving task non-terminal for reconcile): {s}", .{ split.source_scope, @errorName(err) });
                    };
                }
                if (source_frozen and src_live and !unfreeze_failed) {
                    cluster_rebalance.setShardFreezeOnVoters(self, split.source_scope, source_voters, false) catch |err| {
                        self.install.meta_reconcile_needed.store(true, .release);
                        self.scheduleReconcileLocalShards();
                        std.log.warn("ClusterNode split rollback volatile unfreeze shard={d} failed: {s}", .{ split.source_scope, @errorName(err) });
                    };
                }
                if (staged_left and !left_live) cluster_rebalance.unmountShardOnVoters(self, split.left_scope, split.left_nodes);
                if (staged_right and !right_live) cluster_rebalance.unmountShardOnVoters(self, split.right_scope, split.right_nodes);
            }
        } else if (durable_frozen) {
            unfreeze_failed = true;
            self.install.meta_reconcile_needed.store(true, .release);
            self.scheduleReconcileLocalShards();
        }
    };

    // Phase 1: Background warm snapshot streaming, disk-to-disk split & child leader election (ZERO write pause).
    var warm_applied_index: u64 = 0;
    var warm_applied_term: u64 = 0;
    {
        var work_rel_buf: [96]u8 = undefined;
        var work = try cluster_rebalance.createIsolatedStageDir(self, "split-warm", &work_rel_buf);
        defer {
            work.dir.close(self.io);
            self.dir.deleteTree(self.io, work.rel) catch {};
        }
        var src_dir = try work.dir.createDirPathOpen(self.io, "src", .{});
        defer src_dir.close(self.io);
        var left_dir = try work.dir.createDirPathOpen(self.io, "left", .{});
        defer left_dir.close(self.io);
        var right_dir = try work.dir.createDirPathOpen(self.io, "right", .{});
        defer right_dir.close(self.io);

        var warm = try cluster_rebalance.pullShardSnapshotToDir(self, split.source_scope, source_voters, .shard, 0, 0, src_dir, 20 * std.time.ns_per_s);
        defer warm.deinit(self.allocator);
        warm_applied_index = warm.applied_index;
        warm_applied_term = warm.applied_term;

        var warm_split = try shard_split.splitStagedDir(self.allocator, self.io, self.storageIo(), src_dir, warm.parts, left_dir, right_dir, .{
            .kind = kind_copy,
            .source_shard_id = split.source_scope,
            .source_range_first = resolved.range_first,
            .source_range_last = resolved.range_last,
            .split_key = split.split_key,
            .left_shard_id = split.left_scope,
            .right_shard_id = split.right_scope,
            .body_part_bytes = self.plan.body_part_bytes,
            .closed_hlc = warm.closed_ts,
            .cipher_handle = self.cipher_handle,
        });
        defer warm_split.deinit(self.allocator);

        staged_left = true;
        try cluster_rebalance.stageStagedDirOnVoters(self, split.left_scope, kind_copy, resolved.left_first, resolved.left_last, split.left_nodes, left_dir, warm_split.left_parts, true, true);
        staged_right = true;
        try cluster_rebalance.stageStagedDirOnVoters(self, split.right_scope, kind_copy, resolved.right_first, resolved.right_last, split.right_nodes, right_dir, warm_split.right_parts, true, true);
    }
    _ = try cluster_rebalance.awaitShardLeader(self, split.left_scope, split.left_nodes, 10 * std.time.ns_per_s);
    _ = try cluster_rebalance.awaitShardLeader(self, split.right_scope, split.right_nodes, 10 * std.time.ns_per_s);

    // Re-check cancellation and commit linearizable `.finishing` boundary BEFORE
    // engaging durable `BRSHDFRZ` write freeze so `cancel_layout` can never cancel
    // a task while a live source shard is durably frozen.
    if (checkLayoutCancelled(self, task_id)) |crec| {
        finalized = true;
        return gw_output.Encoded.layout(out_env, layoutTaskToWire(crec, null), limits);
    }
    const act_idx = meta_task.nextCompletionIndex(self, started_idx);
    {
        var fin_rec = prep_rec;
        fin_rec.phase = @intFromEnum(wire.layout.Phase.finishing);
        fin_rec.activated = act_idx;
        try meta_task.commit(self, .{ .put_layout_task = fin_rec }, 10 * std.time.ns_per_s);
    }
    if (checkLayoutCancelled(self, task_id)) |crec| {
        finalized = true;
        return gw_output.Encoded.layout(out_env, layoutTaskToWire(crec, null), limits);
    }
    activated_idx = act_idx;

    // Phase 2: Freeze all source voters (`FRZE`) + commit durable replicated `BRSHDFRZ`
    // quorum barrier at index `freeze_idx`, then quiesce & stream final snapshot disk-to-disk.
    freeze_epoch = try self.raft_host.clock.now();
    source_frozen = true;
    try cluster_rebalance.setShardFreezeOnVoters(self, split.source_scope, source_voters, true);
    durable_frozen = true;
    const freeze_idx = try cluster_rebalance.commitDurableFreezeBarrier(self, split.source_scope, true, freeze_epoch, 10 * std.time.ns_per_s);

    var final_closed_ts: u64 = 0;
    {
        var work_rel_buf: [96]u8 = undefined;
        var work = try cluster_rebalance.createIsolatedStageDir(self, "split-final", &work_rel_buf);
        defer {
            work.dir.close(self.io);
            self.dir.deleteTree(self.io, work.rel) catch {};
        }
        var src_dir = try work.dir.createDirPathOpen(self.io, "src", .{});
        defer src_dir.close(self.io);
        var final = try cluster_rebalance.pullShardSnapshotToDir(self, split.source_scope, source_voters, .quiesced, freeze_idx, 0, src_dir, 15 * std.time.ns_per_s);
        defer final.deinit(self.allocator);
        final_closed_ts = final.closed_ts;

        const no_new_mutations = (final.applied_index == freeze_idx and
            freeze_idx == warm_applied_index + 1 and
            final.applied_term == warm_applied_term);
        if (!no_new_mutations) {
            var left_dir = try work.dir.createDirPathOpen(self.io, "left", .{});
            defer left_dir.close(self.io);
            var right_dir = try work.dir.createDirPathOpen(self.io, "right", .{});
            defer right_dir.close(self.io);
            var final_split = try shard_split.splitStagedDir(self.allocator, self.io, self.storageIo(), src_dir, final.parts, left_dir, right_dir, .{
                .kind = kind_copy,
                .source_shard_id = split.source_scope,
                .source_range_first = resolved.range_first,
                .source_range_last = resolved.range_last,
                .split_key = split.split_key,
                .left_shard_id = split.left_scope,
                .right_shard_id = split.right_scope,
                .body_part_bytes = self.plan.body_part_bytes,
                .closed_hlc = final.closed_ts,
                .cipher_handle = self.cipher_handle,
            });
            defer final_split.deinit(self.allocator);
            try cluster_rebalance.stageStagedDirOnVoters(self, split.left_scope, kind_copy, resolved.left_first, resolved.left_last, split.left_nodes, left_dir, final_split.left_parts, true, false);
            try cluster_rebalance.stageStagedDirOnVoters(self, split.right_scope, kind_copy, resolved.right_first, resolved.right_last, split.right_nodes, right_dir, final_split.right_parts, true, false);
            _ = try cluster_rebalance.awaitShardLeader(self, split.left_scope, split.left_nodes, 10 * std.time.ns_per_s);
            _ = try cluster_rebalance.awaitShardLeader(self, split.right_scope, split.right_nodes, 10 * std.time.ns_per_s);
        }
    }
    // Always advance child HLC clocks & closed_ts >= `final_closed_ts` (even on fast path).
    cluster_rebalance.advanceShardClockOnVoters(self, split.left_scope, split.left_nodes, final_closed_ts);
    cluster_rebalance.advanceShardClockOnVoters(self, split.right_scope, split.right_nodes, final_closed_ts);

    // Phase 3: Atomic single-entry Meta-Raft topology transition with exact `task_id` proof.
    // On ambiguous transport/leader errors, NEVER roll back without first committing
    // `fence_topology_epoch(captured_epoch)` through Meta-Raft to fence out delayed commits!
    const remove_ids = [_]u64{split.source_scope};
    const add_placements = [_]meta_state.PlacementSpec{
        .{
            .shard_id = split.left_scope,
            .kind = kind_copy,
            .range_first = resolved.left_first,
            .range_last = resolved.left_last,
            .voters = split.left_nodes,
            .epoch = resolved.next_epoch,
        },
        .{
            .shard_id = split.right_scope,
            .kind = kind_copy,
            .range_first = resolved.right_first,
            .range_last = resolved.right_last,
            .voters = split.right_nodes,
            .epoch = resolved.next_epoch,
        },
    };
    var submit_err: ?anyerror = null;
    {
        const tcmd = try meta_state.encodeCommand(self.allocator, .{ .transition_topology = .{
            .expected_topology_epoch = captured_epoch,
            .task_id = task_id,
            .remove_shards = &remove_ids,
            .add_placements = &add_placements,
        } });
        defer tcmd.release();
        submitToMetaLeader(self, tcmd, 10 * std.time.ns_per_s) catch |err| {
            submit_err = err;
        };
    }
    _ = syncMetaFromLeaderChecked(self);

    var applied_ok = blk_ok: {
        self.raft_lock.lockUncancelable(self.io);
        defer self.raft_lock.unlock(self.io);
        if (self.meta.layout_tasks.get(task_id)) |tr| break :blk_ok tr.cutover_committed;
        break :blk_ok false;
    };
    if (!applied_ok and submit_err != null) {
        // Linearizable fencing CAS: bumps `topology_epoch` if still `== captured_epoch`
        // so any delayed in-flight `tcmd` becomes a deterministic CAS no-op.
        const fenced = fenceTopologyEpoch(self, captured_epoch);
        applied_ok = blk_ok2: {
            self.raft_lock.lockUncancelable(self.io);
            defer self.raft_lock.unlock(self.io);
            if (self.meta.layout_tasks.get(task_id)) |tr| break :blk_ok2 tr.cutover_committed;
            break :blk_ok2 false;
        };
        if (!applied_ok) {
            if (!fenced) {
                rollback_allowed = false;
            }
            return submit_err.?;
        }
    }
    if (!applied_ok) {
        var stale_rec = prep_rec;
        stale_rec.decision = @intFromEnum(wire.layout.Decision.stale);
        stale_rec.phase = @intFromEnum(wire.layout.Phase.cancelled);
        stale_rec.activated = activated_idx;
        stale_rec.completed = @max(started_idx, activated_idx);
        const scmd = try meta_state.encodeCommand(self.allocator, .{ .put_layout_task = stale_rec });
        defer scmd.release();
        var stale_try: usize = 0;
        while (stale_try < 3) : (stale_try += 1) {
            if (submitToMetaLeader(self, scmd, 10 * std.time.ns_per_s)) |_| {
                finalized = true;
                break;
            } else |err| {
                if (stale_try + 1 == 3) return err;
            }
        }
        return gw_output.Encoded.layout(out_env, layoutTaskToWire(stale_rec, .stale), limits);
    }

    cutover_committed = true;
    saveMetaCheckpointBestEffort(self);
    // Sync Meta + `route_cache` + `meta.ckpt` + child `closed_ts` seeds across ALL peers
    // BEFORE unmounting the retired source shard (zero `.fresh`/`.nrt` read downtime).
    const closed_seeds = [_]cluster_rebalance.ShardClosedSeed{
        .{ .shard_id = split.left_scope, .closed_ts = final_closed_ts },
        .{ .shard_id = split.right_scope, .closed_ts = final_closed_ts },
    };
    cluster_rebalance.broadcastMetaSyncWithClosed(self, &closed_seeds);
    cluster_rebalance.unmountShardOnVoters(self, split.source_scope, source_voters);

    syncMetaFromLeader(self);
    const done_idx = meta_task.nextCompletionIndex(self, activated_idx);
    var task_rec = prep_rec;
    task_rec.phase = @intFromEnum(wire.layout.Phase.completed);
    task_rec.activated = activated_idx;
    task_rec.completed = done_idx;
    const done_cmd = try meta_state.encodeCommand(self.allocator, .{ .put_layout_task = task_rec });
    defer done_cmd.release();
    var done_try: usize = 0;
    while (done_try < 3) : (done_try += 1) {
        if (submitToMetaLeader(self, done_cmd, 10 * std.time.ns_per_s)) |_| {
            finalized = true;
            break;
        } else |err| {
            if (done_try + 1 == 3) return err;
        }
    }
    syncMetaFromLeader(self);
    saveMetaCheckpointBestEffort(self);
    return gw_output.Encoded.layout(out_env, layoutTaskToWire(task_rec, null), limits);
}

/// Online zero-downtime Shard Merge (`2 -> 1`) following the same 3-phase
/// warm-stage -> durable `BRSHDFRZ` freeze/quiesce -> atomic `transition_topology` protocol.
fn executeMergeLayout(
    self: *ClusterNode,
    out_env: *envs.Environment,
    task_id: [16]u8,
    req_digest: [32]u8,
    started_idx: u64,
    merge: wire.layout.Merge,
    limits: gw_output.Limits,
) !*gw_output.Encoded {
    var kind_copy: []u8 = &.{};
    var left_voters: []t.NodeId = &.{};
    var right_voters: []t.NodeId = &.{};
    defer {
        if (kind_copy.len != 0) self.allocator.free(kind_copy);
        if (left_voters.len != 0) self.allocator.free(left_voters);
        if (right_voters.len != 0) self.allocator.free(right_voters);
    }
    var captured_epoch: u64 = 0;
    var left_rf: u64 = 0;
    var left_rl: u64 = 0;
    var right_rf: u64 = 0;
    var right_rl: u64 = 0;
    var resolved: meta_state.MergeResolved = undefined;
    {
        self.raft_lock.lockUncancelable(self.io);
        defer self.raft_lock.unlock(self.io);
        captured_epoch = self.meta.topology_epoch;
        resolved = try self.meta.validateMergePlan(.{
            .left_scope = merge.left_scope,
            .right_scope = merge.right_scope,
            .target_scope = merge.target_scope,
            .target_voters = merge.target_nodes,
        });
        const lp = self.meta.placements.get(merge.left_scope) orelse return error.UnknownSourceScope;
        const rp = self.meta.placements.get(merge.right_scope) orelse return error.UnknownSourceScope;
        kind_copy = try self.allocator.dupe(u8, lp.kind);
        left_rf = lp.range_first;
        left_rl = lp.range_last;
        right_rf = rp.range_first;
        right_rl = rp.range_last;
        left_voters = try self.allocator.dupe(t.NodeId, lp.voters);
        right_voters = try self.allocator.dupe(t.NodeId, rp.voters);
    }

    // Register task liveness BEFORE submitting `.preparing` so peers probing `"LLIV"`
    // never observe a transient `"GONE"` window for a brand-new live task.
    var live_guard = try meta_task.LiveTaskGuard.acquire(self, task_id);
    defer live_guard.release();

    const prep_rec = meta_state.LayoutTaskRecord{
        .id = task_id,
        .request_digest = req_digest,
        .decision = @intFromEnum(wire.layout.Decision.accepted),
        .phase = @intFromEnum(wire.layout.Phase.preparing),
        .started = started_idx,
        .activated = 0,
        .completed = 0,
        .owner_node = self.node_id,
        .owner_boot = self.boot,
        .expected_epoch = captured_epoch,
    };
    {
        const pcmd = try meta_state.encodeCommand(self.allocator, .{ .put_layout_task = prep_rec });
        defer pcmd.release();
        try submitToMetaLeader(self, pcmd, 10 * std.time.ns_per_s);
        syncMetaFromLeader(self);
    }
    {
        self.raft_lock.lockUncancelable(self.io);
        defer self.raft_lock.unlock(self.io);
        const committed_opt = self.meta.layout_tasks.get(task_id);
        const we_won = if (committed_opt) |c|
            c.owner_node == self.node_id and std.mem.eql(u8, &c.owner_boot, &self.boot) and std.mem.eql(u8, &c.request_digest, &req_digest)
        else
            false;
        if (!we_won) {
            if (committed_opt) |c| {
                const same = std.mem.eql(u8, &c.request_digest, &req_digest);
                return gw_output.Encoded.layout(out_env, layoutTaskToWire(c, if (same) null else .collision), limits);
            }
            var active_occ = prep_rec;
            var tit = self.meta.layout_tasks.valueIterator();
            while (tit.next()) |tr| {
                const ph = std.enums.fromInt(wire.layout.Phase, tr.phase) orelse .preparing;
                if (!isLayoutPhaseTerminal(ph)) {
                    active_occ = tr.*;
                    break;
                }
            }
            return gw_output.Encoded.layout(out_env, .{
                .id = task_id,
                .decision = .occupied,
                .phase = std.enums.fromInt(wire.layout.Phase, active_occ.phase) orelse .preparing,
                .started = active_occ.started,
                .activated = active_occ.activated,
                .completed = active_occ.completed,
            }, limits);
        }
    }

    var finalized = false;
    var cutover_committed = false;
    var rollback_allowed = true;
    var unfreeze_failed = false;
    var activated_idx: u64 = 0;
    errdefer if (!finalized and !cutover_committed and rollback_allowed and !unfreeze_failed) {
        var cancel_rec = prep_rec;
        cancel_rec.phase = @intFromEnum(wire.layout.Phase.cancelled);
        cancel_rec.activated = activated_idx;
        cancel_rec.completed = @max(started_idx, activated_idx);
        const committed_cancel = blk_mc: {
            const ccmd = meta_state.encodeCommand(self.allocator, .{ .put_layout_task = cancel_rec }) catch break :blk_mc false;
            defer ccmd.release();
            submitToMetaLeader(self, ccmd, 5 * std.time.ns_per_s) catch break :blk_mc false;
            break :blk_mc true;
        };
        if (!committed_cancel) {
            self.install.meta_reconcile_needed.store(true, .release);
            self.scheduleReconcileLocalShards();
        }
    };

    var left_frozen = false;
    var right_frozen = false;
    var left_durable_frozen = false;
    var right_durable_frozen = false;
    var freeze_epoch: u64 = 0;
    var staged_target = false;
    defer if (!cutover_committed and rollback_allowed) {
        // Linearize with Meta-Raft BEFORE rolling back so a fenced stale coordinator
        // never unfreezes sources or wipes live children owned by a newer layout task!
        if (syncMetaFromLeaderChecked(self)) {
            var other_active = false;
            var left_live = false;
            var right_live = false;
            var target_live = false;
            {
                self.raft_lock.lockUncancelable(self.io);
                defer self.raft_lock.unlock(self.io);
                var tit = self.meta.layout_tasks.valueIterator();
                while (tit.next()) |tr| {
                    if (std.mem.eql(u8, &tr.id, &task_id)) continue;
                    const ph = std.enums.fromInt(wire.layout.Phase, tr.phase) orelse .preparing;
                    if (!isLayoutPhaseTerminal(ph)) {
                        other_active = true;
                        break;
                    }
                }
                left_live = self.meta.placements.contains(merge.left_scope);
                right_live = self.meta.placements.contains(merge.right_scope);
                target_live = self.meta.placements.contains(merge.target_scope);
            }
            if (!other_active) {
                var left_uf_ok = true;
                var right_uf_ok = true;
                if (left_durable_frozen and left_live) {
                    const uf = @max(self.raft_host.clock.now() catch 0, freeze_epoch + 1);
                    _ = cluster_rebalance.commitDurableFreezeBarrier(self, merge.left_scope, false, uf, 5 * std.time.ns_per_s) catch |err| {
                        left_uf_ok = false;
                        unfreeze_failed = true;
                        self.install.meta_reconcile_needed.store(true, .release);
                        self.scheduleReconcileLocalShards();
                        std.log.err("ClusterNode merge rollback durable unfreeze left shard={d} failed: {s}", .{ merge.left_scope, @errorName(err) });
                    };
                }
                if (right_durable_frozen and right_live) {
                    const uf = @max(self.raft_host.clock.now() catch 0, freeze_epoch + 1);
                    _ = cluster_rebalance.commitDurableFreezeBarrier(self, merge.right_scope, false, uf, 5 * std.time.ns_per_s) catch |err| {
                        right_uf_ok = false;
                        unfreeze_failed = true;
                        self.install.meta_reconcile_needed.store(true, .release);
                        self.scheduleReconcileLocalShards();
                        std.log.err("ClusterNode merge rollback durable unfreeze right shard={d} failed: {s}", .{ merge.right_scope, @errorName(err) });
                    };
                }
                if (left_frozen and left_live and left_uf_ok) {
                    cluster_rebalance.setShardFreezeOnVoters(self, merge.left_scope, left_voters, false) catch |err| {
                        self.install.meta_reconcile_needed.store(true, .release);
                        self.scheduleReconcileLocalShards();
                        std.log.warn("ClusterNode merge rollback volatile unfreeze left shard={d} failed: {s}", .{ merge.left_scope, @errorName(err) });
                    };
                }
                if (right_frozen and right_live and right_uf_ok) {
                    cluster_rebalance.setShardFreezeOnVoters(self, merge.right_scope, right_voters, false) catch |err| {
                        self.install.meta_reconcile_needed.store(true, .release);
                        self.scheduleReconcileLocalShards();
                        std.log.warn("ClusterNode merge rollback volatile unfreeze right shard={d} failed: {s}", .{ merge.right_scope, @errorName(err) });
                    };
                }
                if (staged_target and !target_live) cluster_rebalance.unmountShardOnVoters(self, merge.target_scope, merge.target_nodes);
            }
        } else if (left_durable_frozen or right_durable_frozen) {
            unfreeze_failed = true;
            self.install.meta_reconcile_needed.store(true, .release);
            self.scheduleReconcileLocalShards();
        }
    };

    // Phase 1: Background warm snapshot streaming, disk-to-disk merge & child leader election (ZERO write pause).
    var warm_l_applied_index: u64 = 0;
    var warm_l_applied_term: u64 = 0;
    var warm_r_applied_index: u64 = 0;
    var warm_r_applied_term: u64 = 0;
    {
        var work_rel_buf: [96]u8 = undefined;
        var work = try cluster_rebalance.createIsolatedStageDir(self, "merge-warm", &work_rel_buf);
        defer {
            work.dir.close(self.io);
            self.dir.deleteTree(self.io, work.rel) catch {};
        }
        var left_dir = try work.dir.createDirPathOpen(self.io, "left", .{});
        defer left_dir.close(self.io);
        var right_dir = try work.dir.createDirPathOpen(self.io, "right", .{});
        defer right_dir.close(self.io);
        var target_dir = try work.dir.createDirPathOpen(self.io, "target", .{});
        defer target_dir.close(self.io);

        var warm_l = try cluster_rebalance.pullShardSnapshotToDir(self, merge.left_scope, left_voters, .shard, 0, 0, left_dir, 20 * std.time.ns_per_s);
        defer warm_l.deinit(self.allocator);
        var warm_r = try cluster_rebalance.pullShardSnapshotToDir(self, merge.right_scope, right_voters, .shard, 0, 0, right_dir, 20 * std.time.ns_per_s);
        defer warm_r.deinit(self.allocator);
        warm_l_applied_index = warm_l.applied_index;
        warm_l_applied_term = warm_l.applied_term;
        warm_r_applied_index = warm_r.applied_index;
        warm_r_applied_term = warm_r.applied_term;

        var warm_merged = try shard_split.mergeStagedDirs(self.allocator, self.io, self.storageIo(), left_dir, warm_l.parts, right_dir, warm_r.parts, target_dir, .{
            .kind = kind_copy,
            .left_shard_id = merge.left_scope,
            .left_range_first = left_rf,
            .left_range_last = left_rl,
            .right_shard_id = merge.right_scope,
            .right_range_first = right_rf,
            .right_range_last = right_rl,
            .target_shard_id = merge.target_scope,
            .body_part_bytes = self.plan.body_part_bytes,
            .closed_hlc = @max(warm_l.closed_ts, warm_r.closed_ts),
            .cipher_handle = self.cipher_handle,
        });
        defer warm_merged.deinit(self.allocator);

        staged_target = true;
        try cluster_rebalance.stageStagedDirOnVoters(self, merge.target_scope, kind_copy, resolved.range_first, resolved.range_last, merge.target_nodes, target_dir, warm_merged.target_parts, true, true);
    }
    _ = try cluster_rebalance.awaitShardLeader(self, merge.target_scope, merge.target_nodes, 10 * std.time.ns_per_s);

    // Re-check cancellation and commit linearizable `.finishing` boundary BEFORE
    // engaging durable `BRSHDFRZ` write freeze so `cancel_layout` can never cancel
    // a task while live source shards are durably frozen.
    if (checkLayoutCancelled(self, task_id)) |crec| {
        finalized = true;
        return gw_output.Encoded.layout(out_env, layoutTaskToWire(crec, null), limits);
    }
    const act_idx = meta_task.nextCompletionIndex(self, started_idx);
    {
        var fin_rec = prep_rec;
        fin_rec.phase = @intFromEnum(wire.layout.Phase.finishing);
        fin_rec.activated = act_idx;
        try meta_task.commit(self, .{ .put_layout_task = fin_rec }, 10 * std.time.ns_per_s);
    }
    if (checkLayoutCancelled(self, task_id)) |crec| {
        finalized = true;
        return gw_output.Encoded.layout(out_env, layoutTaskToWire(crec, null), limits);
    }
    activated_idx = act_idx;

    // Phase 2: Freeze both adjacent source shards (`FRZE`) + commit durable `BRSHDFRZ`
    // barriers on both, then quiesce & pull final `BRSHDW02` bundles.
    freeze_epoch = try self.raft_host.clock.now();
    left_frozen = true;
    try cluster_rebalance.setShardFreezeOnVoters(self, merge.left_scope, left_voters, true);
    right_frozen = true;
    try cluster_rebalance.setShardFreezeOnVoters(self, merge.right_scope, right_voters, true);

    left_durable_frozen = true;
    const left_freeze_idx = try cluster_rebalance.commitDurableFreezeBarrier(self, merge.left_scope, true, freeze_epoch, 10 * std.time.ns_per_s);
    right_durable_frozen = true;
    const right_freeze_idx = try cluster_rebalance.commitDurableFreezeBarrier(self, merge.right_scope, true, freeze_epoch, 10 * std.time.ns_per_s);

    var merged_closed_ts: u64 = 0;
    {
        var work_rel_buf: [96]u8 = undefined;
        var work = try cluster_rebalance.createIsolatedStageDir(self, "merge-final", &work_rel_buf);
        defer {
            work.dir.close(self.io);
            self.dir.deleteTree(self.io, work.rel) catch {};
        }
        var left_dir = try work.dir.createDirPathOpen(self.io, "left", .{});
        defer left_dir.close(self.io);
        var right_dir = try work.dir.createDirPathOpen(self.io, "right", .{});
        defer right_dir.close(self.io);

        var final_l = try cluster_rebalance.pullShardSnapshotToDir(self, merge.left_scope, left_voters, .quiesced, left_freeze_idx, merge.right_scope, left_dir, 15 * std.time.ns_per_s);
        defer final_l.deinit(self.allocator);
        var final_r = try cluster_rebalance.pullShardSnapshotToDir(self, merge.right_scope, right_voters, .quiesced, right_freeze_idx, merge.left_scope, right_dir, 15 * std.time.ns_per_s);
        defer final_r.deinit(self.allocator);

        merged_closed_ts = @max(final_l.closed_ts, final_r.closed_ts);
        const no_new_mutations = (final_l.applied_index == left_freeze_idx and
            left_freeze_idx == warm_l_applied_index + 1 and
            final_l.applied_term == warm_l_applied_term and
            final_r.applied_index == right_freeze_idx and
            right_freeze_idx == warm_r_applied_index + 1 and
            final_r.applied_term == warm_r_applied_term);
        if (!no_new_mutations) {
            var target_dir = try work.dir.createDirPathOpen(self.io, "target", .{});
            defer target_dir.close(self.io);
            var final_merged = try shard_split.mergeStagedDirs(self.allocator, self.io, self.storageIo(), left_dir, final_l.parts, right_dir, final_r.parts, target_dir, .{
                .kind = kind_copy,
                .left_shard_id = merge.left_scope,
                .left_range_first = left_rf,
                .left_range_last = left_rl,
                .right_shard_id = merge.right_scope,
                .right_range_first = right_rf,
                .right_range_last = right_rl,
                .target_shard_id = merge.target_scope,
                .body_part_bytes = self.plan.body_part_bytes,
                .closed_hlc = merged_closed_ts,
                .cipher_handle = self.cipher_handle,
            });
            defer final_merged.deinit(self.allocator);
            try cluster_rebalance.stageStagedDirOnVoters(self, merge.target_scope, kind_copy, resolved.range_first, resolved.range_last, merge.target_nodes, target_dir, final_merged.target_parts, true, false);
            _ = try cluster_rebalance.awaitShardLeader(self, merge.target_scope, merge.target_nodes, 10 * std.time.ns_per_s);
        }
    }
    cluster_rebalance.advanceShardClockOnVoters(self, merge.target_scope, merge.target_nodes, merged_closed_ts);

    // Phase 3: Atomic single-entry Meta-Raft topology transition with exact `task_id` proof.
    const remove_ids = [_]u64{ merge.left_scope, merge.right_scope };
    const add_placements = [_]meta_state.PlacementSpec{
        .{
            .shard_id = merge.target_scope,
            .kind = kind_copy,
            .range_first = resolved.range_first,
            .range_last = resolved.range_last,
            .voters = merge.target_nodes,
            .epoch = resolved.next_epoch,
        },
    };
    var submit_err: ?anyerror = null;
    {
        const tcmd = try meta_state.encodeCommand(self.allocator, .{ .transition_topology = .{
            .expected_topology_epoch = captured_epoch,
            .task_id = task_id,
            .remove_shards = &remove_ids,
            .add_placements = &add_placements,
        } });
        defer tcmd.release();
        submitToMetaLeader(self, tcmd, 10 * std.time.ns_per_s) catch |err| {
            submit_err = err;
        };
    }
    _ = syncMetaFromLeaderChecked(self);

    var applied_ok = blk_ok: {
        self.raft_lock.lockUncancelable(self.io);
        defer self.raft_lock.unlock(self.io);
        if (self.meta.layout_tasks.get(task_id)) |tr| break :blk_ok tr.cutover_committed;
        break :blk_ok false;
    };
    if (!applied_ok and submit_err != null) {
        const fenced = fenceTopologyEpoch(self, captured_epoch);
        applied_ok = blk_ok2: {
            self.raft_lock.lockUncancelable(self.io);
            defer self.raft_lock.unlock(self.io);
            if (self.meta.layout_tasks.get(task_id)) |tr| break :blk_ok2 tr.cutover_committed;
            break :blk_ok2 false;
        };
        if (!applied_ok) {
            if (!fenced) {
                rollback_allowed = false;
            }
            return submit_err.?;
        }
    }
    if (!applied_ok) {
        var stale_rec = prep_rec;
        stale_rec.decision = @intFromEnum(wire.layout.Decision.stale);
        stale_rec.phase = @intFromEnum(wire.layout.Phase.cancelled);
        stale_rec.activated = activated_idx;
        stale_rec.completed = @max(started_idx, activated_idx);
        const scmd = try meta_state.encodeCommand(self.allocator, .{ .put_layout_task = stale_rec });
        defer scmd.release();
        var stale_try: usize = 0;
        while (stale_try < 3) : (stale_try += 1) {
            if (submitToMetaLeader(self, scmd, 10 * std.time.ns_per_s)) |_| {
                finalized = true;
                break;
            } else |err| {
                if (stale_try + 1 == 3) return err;
            }
        }
        return gw_output.Encoded.layout(out_env, layoutTaskToWire(stale_rec, .stale), limits);
    }

    cutover_committed = true;
    saveMetaCheckpointBestEffort(self);
    const closed_seeds = [_]cluster_rebalance.ShardClosedSeed{
        .{ .shard_id = merge.target_scope, .closed_ts = merged_closed_ts },
    };
    cluster_rebalance.broadcastMetaSyncWithClosed(self, &closed_seeds);
    cluster_rebalance.unmountShardOnVoters(self, merge.left_scope, left_voters);
    cluster_rebalance.unmountShardOnVoters(self, merge.right_scope, right_voters);

    syncMetaFromLeader(self);
    const done_idx = meta_task.nextCompletionIndex(self, activated_idx);
    var task_rec = prep_rec;
    task_rec.phase = @intFromEnum(wire.layout.Phase.completed);
    task_rec.activated = activated_idx;
    task_rec.completed = done_idx;
    const done_cmd = try meta_state.encodeCommand(self.allocator, .{ .put_layout_task = task_rec });
    defer done_cmd.release();
    var done_try: usize = 0;
    while (done_try < 3) : (done_try += 1) {
        if (submitToMetaLeader(self, done_cmd, 10 * std.time.ns_per_s)) |_| {
            finalized = true;
            break;
        } else |err| {
            if (done_try + 1 == 3) return err;
        }
    }
    syncMetaFromLeader(self);
    saveMetaCheckpointBestEffort(self);
    return gw_output.Encoded.layout(out_env, layoutTaskToWire(task_rec, null), limits);
}

fn membershipTaskToWire(rec: meta_state.MembershipTaskRecord, decision_override: ?wire.membership.Decision) wire.membership.Result {
    return .{
        .id = rec.id,
        .decision = decision_override orelse (std.enums.fromInt(wire.membership.Decision, rec.decision) orelse .accepted),
        .started = rec.started,
        .completed = rec.completed,
    };
}

pub fn handleMembership(self: *ClusterNode, out_env: *envs.Environment, call: *const native_session.RequestContext, cancelled: *const std.atomic.Value(bool), limits: gw_output.Limits) !*gw_output.Encoded {
    const CP = wire.iam.ClusterPerms;
    if (call.method == .get_membership) {
        try requireAnyClusterPerm(call, CP.cluster_monitor | CP.cluster_topology);
    } else {
        try requireClusterPerm(call, CP.cluster_topology);
    }
    var arena = std.heap.ArenaAllocator.init(self.allocator);
    defer arena.deinit();
    const input = try wire.membership.Input.read(arena.allocator(), call.input, call.method, self.domain);
    syncMetaFromLeader(self);

    switch (call.method) {
        .get_membership => {
            const deadline = if (call.deadline > 0)
                call.deadline
            else
                std.Io.Clock.awake.now(self.io).nanoseconds + @as(i96, 30 * std.time.ns_per_s);
            while (true) {
                const maybe_rec = blk: {
                    self.raft_lock.lockUncancelable(self.io);
                    defer self.raft_lock.unlock(self.io);
                    break :blk self.meta.membership_tasks.get(input.id);
                };
                const rec = maybe_rec orelse return error.MembershipTaskNotFound;
                if (!input.wait_terminal or rec.completed != 0) {
                    return gw_output.Encoded.membership(out_env, membershipTaskToWire(rec, null), limits);
                }
                if (self.mgmt_lock.tryLock()) {
                    reconcileOrphanedControlTasks(self);
                    self.mgmt_lock.unlock(self.io);
                }
                try waitMetaStep(self, deadline, cancelled);
            }
        },
        .begin_membership => {
            self.mgmt_lock.lockUncancelable(self.io);
            defer self.mgmt_lock.unlock(self.io);
            syncMetaFromLeader(self);
            reconcileOrphanedLayoutTasks(self);
            cluster_backup.reconcileOrphanedBackupRestoreTasks(self);

            var req_digest: [32]u8 = undefined;
            std.crypto.hash.sha2.Sha256.hash(call.input, &req_digest, .{});

            var existing: ?meta_state.MembershipTaskRecord = null;
            var occupied_rec: ?meta_state.MembershipTaskRecord = null;
            var other_occupied = false;
            var started_idx: u64 = 1;
            {
                self.raft_lock.lockUncancelable(self.io);
                defer self.raft_lock.unlock(self.io);
                existing = self.meta.membership_tasks.get(input.id);
                started_idx = @max(self.meta.applied_index + 1, 1);
                if (existing == null) {
                    var tit = self.meta.membership_tasks.valueIterator();
                    while (tit.next()) |tr| {
                        if (tr.completed == 0) {
                            occupied_rec = tr.*;
                            break;
                        }
                    }
                    if (occupied_rec == null and self.meta.hasActiveControlPlaneTask()) {
                        other_occupied = true;
                    }
                }
            }
            if (existing) |rec| {
                if (std.mem.eql(u8, &rec.request_digest, &req_digest)) {
                    return gw_output.Encoded.membership(out_env, membershipTaskToWire(rec, null), limits);
                }
                return gw_output.Encoded.membership(out_env, membershipTaskToWire(rec, .collision), limits);
            }
            if (occupied_rec) |occ| {
                return gw_output.Encoded.membership(out_env, .{
                    .id = input.id,
                    .decision = .occupied,
                    .started = occ.started,
                    .completed = occ.completed,
                }, limits);
            }
            if (other_occupied) {
                return gw_output.Encoded.membership(out_env, .{
                    .id = input.id,
                    .decision = .occupied,
                    .started = started_idx,
                    .completed = 0,
                }, limits);
            }

            for (input.voters) |nid| if (!isKnownNode(self, nid)) return error.UnknownMembershipNode;
            for (input.learners) |nid| if (!isKnownNode(self, nid)) return error.UnknownMembershipNode;

            // Fetch live Group 0 `(voters, learners)` directly from Meta-Raft leader.
            const live_cfg = try fetchLiveMetaConfig(self);
            defer self.allocator.free(live_cfg.voters);
            defer self.allocator.free(live_cfg.learners);

            const snap_bytes = blk: {
                self.raft_lock.lockUncancelable(self.io);
                defer self.raft_lock.unlock(self.io);
                break :blk try self.meta.encodeSnapshot(self.allocator);
            };
            defer self.allocator.free(snap_bytes);

            var mmnt_w = codec.Writer{ .allocator = self.allocator };
            defer mmnt_w.deinit();
            try mmnt_w.bytes.appendSlice(self.allocator, "MMNT");
            try mmnt_w.int(u32, @intCast(live_cfg.voters.len));
            for (live_cfg.voters) |v| try mmnt_w.int(u64, v);
            try mmnt_w.blob(snap_bytes);

            // Mount Group 0 on every target voter/learner and verify quorum safety.
            // If any target voter/learner is unreachable or pre-drive setup fails, linearize
            // with Meta-Raft before `"MUNM"` so a losing racer or stale coordinator never tears
            // down a live Group 0 member or another coordinator's in-flight mount (`ZS-386`).
            var newly_mounted_meta: std.ArrayList(t.NodeId) = .empty;
            defer newly_mounted_meta.deinit(self.allocator);
            var meta_driving_started = false;
            defer if (!meta_driving_started and newly_mounted_meta.items.len != 0) {
                if (syncMetaFromLeaderChecked(self)) {
                    const has_active_mem = blk_am: {
                        self.raft_lock.lockUncancelable(self.io);
                        defer self.raft_lock.unlock(self.io);
                        var mit = self.meta.membership_tasks.valueIterator();
                        while (mit.next()) |tr| {
                            if (tr.completed == 0) break :blk_am true;
                        }
                        break :blk_am false;
                    };
                    if (!has_active_mem) {
                        if (fetchLiveMetaConfig(self)) |cur_cfg| {
                            defer self.allocator.free(cur_cfg.voters);
                            defer self.allocator.free(cur_cfg.learners);
                            for (newly_mounted_meta.items) |mnid| {
                                if (t.has(cur_cfg.voters, mnid) or t.has(cur_cfg.learners, mnid)) continue;
                                if (mnid == self.node_id) {
                                    self.raft_lock.lockUncancelable(self.io);
                                    self.raft_host.removeGroup(t.meta_group) catch |err| {
                                        if (err == error.NoSpaceLeft or err == error.JournalSpaceExhausted) self.disk_guard.tripEnospc();
                                        self.install.recordPendingWalTombstone(self.allocator, t.meta_group);
                                    };
                                    self.raft_lock.unlock(self.io);
                                } else {
                                    if (self.rpc.call(mnid, .shard_snapshot, "MUNM", 5 * std.time.ns_per_s)) |rep| {
                                        self.allocator.free(rep);
                                    } else |_| {}
                                }
                            }
                        } else |_| {}
                    }
                }
            };
            try newly_mounted_meta.ensureTotalCapacity(self.allocator, input.voters.len + input.learners.len);
            var reachable_voters: usize = 0;
            for (input.voters) |nid| {
                const was_member = t.has(live_cfg.voters, nid) or t.has(live_cfg.learners, nid);
                if (nid == self.node_id) {
                    self.raft_lock.lockUncancelable(self.io);
                    const added = !self.raft_host.groups.contains(t.meta_group);
                    if (added) {
                        self.raft_host.addGroup(t.meta_group, cluster_node.defaultGroupConfig(), .{ .incoming = live_cfg.voters }, null) catch |err| {
                            self.raft_lock.unlock(self.io);
                            return err;
                        };
                    }
                    self.raft_lock.unlock(self.io);
                    if (added and !was_member and !t.has(newly_mounted_meta.items, nid)) {
                        newly_mounted_meta.appendAssumeCapacity(nid);
                    }
                    reachable_voters += 1;
                } else {
                    if (self.rpc.call(nid, .shard_snapshot, mmnt_w.bytes.items, 10 * std.time.ns_per_s)) |rep| {
                        self.allocator.free(rep);
                        if (!was_member and !t.has(newly_mounted_meta.items, nid)) {
                            newly_mounted_meta.appendAssumeCapacity(nid);
                        }
                        reachable_voters += 1;
                    } else |_| {}
                }
            }
            if (reachable_voters * 2 <= input.voters.len or reachable_voters < input.voters.len) {
                return gw_output.Encoded.membership(out_env, .{
                    .id = input.id,
                    .decision = .unsafe_target,
                    .started = started_idx,
                    .completed = started_idx + 1,
                }, limits);
            }
            for (input.learners) |nid| {
                const was_member = t.has(live_cfg.voters, nid) or t.has(live_cfg.learners, nid);
                if (nid == self.node_id) {
                    self.raft_lock.lockUncancelable(self.io);
                    const added = !self.raft_host.groups.contains(t.meta_group);
                    if (added) {
                        self.raft_host.addGroup(t.meta_group, cluster_node.defaultGroupConfig(), .{ .incoming = live_cfg.voters }, null) catch |err| {
                            self.raft_lock.unlock(self.io);
                            return err;
                        };
                    }
                    self.raft_lock.unlock(self.io);
                    if (added and !was_member and !t.has(newly_mounted_meta.items, nid)) {
                        newly_mounted_meta.appendAssumeCapacity(nid);
                    }
                } else {
                    const rep = self.rpc.call(nid, .shard_snapshot, mmnt_w.bytes.items, 10 * std.time.ns_per_s) catch {
                        return gw_output.Encoded.membership(out_env, .{
                            .id = input.id,
                            .decision = .unsafe_target,
                            .started = started_idx,
                            .completed = started_idx + 1,
                        }, limits);
                    };
                    self.allocator.free(rep);
                    if (!was_member and !t.has(newly_mounted_meta.items, nid)) {
                        newly_mounted_meta.appendAssumeCapacity(nid);
                    }
                }
            }

            // Register `"LLIV"` coordinator liveness BEFORE committing `.preparing` (`ZS-371`).
            var live_guard = try meta_task.LiveTaskGuard.acquire(self, input.id);
            defer live_guard.release();

            // Commit durable `.preparing` barrier (`completed = 0`).
            const prep_rec = meta_state.MembershipTaskRecord{
                .id = input.id,
                .request_digest = req_digest,
                .decision = @intFromEnum(wire.membership.Decision.accepted),
                .started = started_idx,
                .completed = 0,
                .owner_node = self.node_id,
                .owner_boot = self.boot,
            };
            {
                const pcmd = try meta_state.encodeCommand(self.allocator, .{ .put_membership_task = prep_rec });
                defer pcmd.release();
                try submitToMetaLeader(self, pcmd, 10 * std.time.ns_per_s);
                syncMetaFromLeader(self);
            }
            // Linearizable cross-node `[C-1]` admission verification (`ZS-385`).
            {
                self.raft_lock.lockUncancelable(self.io);
                defer self.raft_lock.unlock(self.io);
                const committed_opt = self.meta.membership_tasks.get(input.id);
                const we_won = if (committed_opt) |c|
                    c.owner_node == self.node_id and std.mem.eql(u8, &c.owner_boot, &self.boot) and std.mem.eql(u8, &c.request_digest, &req_digest)
                else
                    false;
                if (!we_won) {
                    meta_driving_started = true;
                    if (committed_opt) |c| {
                        const same = std.mem.eql(u8, &c.request_digest, &req_digest);
                        return gw_output.Encoded.membership(out_env, membershipTaskToWire(c, if (same) null else .collision), limits);
                    }
                    var active_occ = prep_rec;
                    var tit = self.meta.membership_tasks.valueIterator();
                    while (tit.next()) |tr| {
                        if (tr.completed == 0) {
                            active_occ = tr.*;
                            break;
                        }
                    }
                    return gw_output.Encoded.membership(out_env, .{
                        .id = input.id,
                        .decision = .occupied,
                        .started = active_occ.started,
                        .completed = active_occ.completed,
                    }, limits);
                }
            }
            var finalized = false;
            errdefer if (!finalized) {
                var abort_rec = prep_rec;
                abort_rec.decision = @intFromEnum(wire.membership.Decision.inactive);
                abort_rec.completed = started_idx + 1;
                const committed_abort = blk_ma: {
                    const acmd = meta_state.encodeCommand(self.allocator, .{ .put_membership_task = abort_rec }) catch break :blk_ma false;
                    defer acmd.release();
                    submitToMetaLeader(self, acmd, 5 * std.time.ns_per_s) catch break :blk_ma false;
                    break :blk_ma true;
                };
                if (!committed_abort) {
                    self.install.meta_reconcile_needed.store(true, .release);
                    self.scheduleReconcileLocalShards();
                }
            };

            // Drive Group 0 `Meta-Raft` Ch. 6 joint consensus to `(input.voters, input.learners)`.
            meta_driving_started = true;
            var cands: std.ArrayList(t.NodeId) = .empty;
            defer cands.deinit(self.allocator);
            for (live_cfg.voters) |v| if (!t.has(cands.items, v)) try cands.append(self.allocator, v);
            for (input.voters) |v| if (!t.has(cands.items, v)) try cands.append(self.allocator, v);
            try driveGroupConfiguration(self, t.meta_group, input.voters, input.learners, cands.items, 15 * std.time.ns_per_s);

            // Persist updated Group 0 `(voters, learners)` in `MetaState` before unmounting
            // removed nodes so an evicted node never remounts Group 0 after WAL compaction.
            {
                const mcmd = try meta_state.encodeCommand(self.allocator, .{
                    .set_meta_membership = .{ .voters = input.voters, .learners = input.learners },
                });
                defer mcmd.release();
                try submitToMetaLeader(self, mcmd, 10 * std.time.ns_per_s);
            }

            // Unmount `t.meta_group` on any former voter/learner removed from both sets.
            for ([_][]const t.NodeId{ live_cfg.voters, live_cfg.learners }) |old_list| {
                for (old_list) |old_nid| {
                    if (t.has(input.voters, old_nid) or t.has(input.learners, old_nid)) continue;
                    if (old_nid == self.node_id) {
                        self.raft_lock.lockUncancelable(self.io);
                        self.raft_host.removeGroup(t.meta_group) catch |err| {
                            if (err == error.NoSpaceLeft or err == error.JournalSpaceExhausted) self.disk_guard.tripEnospc();
                            self.install.recordPendingWalTombstone(self.allocator, t.meta_group);
                        };
                        self.raft_lock.unlock(self.io);
                        syncMetaFromLeader(self);
                        saveMetaCheckpointBestEffort(self);
                    } else {
                        if (self.rpc.call(old_nid, .shard_snapshot, "MUNM", 5 * std.time.ns_per_s)) |rep| {
                            self.allocator.free(rep);
                        } else |_| {}
                    }
                }
            }

            syncMetaFromLeader(self);
            const done_idx = meta_task.nextCompletionIndex(self, started_idx + 1);

            const task_rec = meta_state.MembershipTaskRecord{
                .id = input.id,
                .request_digest = req_digest,
                .decision = @intFromEnum(wire.membership.Decision.accepted),
                .started = started_idx,
                .completed = done_idx,
                .owner_node = self.node_id,
                .owner_boot = self.boot,
            };
            try meta_task.commit(self, .{ .put_membership_task = task_rec }, 10 * std.time.ns_per_s);
            finalized = true;

            return gw_output.Encoded.membership(out_env, membershipTaskToWire(task_rec, null), limits);
        },
        else => return error.UnsupportedMethod,
    }
}

fn ownerTaskToWire(rec: meta_state.OwnerTaskRecord, decision_override: ?wire.owner.Decision) wire.owner.Result {
    return .{
        .id = rec.id,
        .decision = decision_override orelse (std.enums.fromInt(wire.owner.Decision, rec.decision) orelse .accepted),
        .phase = std.enums.fromInt(wire.owner.Phase, rec.phase) orelse .preparing,
        .owner = rec.owner,
        .started = rec.started,
        .completed = rec.completed,
    };
}

pub fn handleOwner(self: *ClusterNode, out_env: *envs.Environment, call: *const native_session.RequestContext, cancelled: *const std.atomic.Value(bool), limits: gw_output.Limits) !*gw_output.Encoded {
    const CP = wire.iam.ClusterPerms;
    if (call.method == .get_owner) {
        try requireAnyClusterPerm(call, CP.cluster_monitor | CP.cluster_topology);
    } else {
        try requireClusterPerm(call, CP.cluster_topology);
    }
    var arena = std.heap.ArenaAllocator.init(self.allocator);
    defer arena.deinit();
    const input = try wire.owner.Input.read(arena.allocator(), call.input, call.method, self.domain);
    syncMetaFromLeader(self);

    switch (call.method) {
        .get_owner => {
            const deadline = if (call.deadline > 0)
                call.deadline
            else
                std.Io.Clock.awake.now(self.io).nanoseconds + @as(i96, 30 * std.time.ns_per_s);
            while (true) {
                const maybe_rec = blk: {
                    self.raft_lock.lockUncancelable(self.io);
                    defer self.raft_lock.unlock(self.io);
                    break :blk self.meta.owner_tasks.get(input.id);
                };
                const rec = maybe_rec orelse return error.OwnerTaskNotFound;
                const phase = std.enums.fromInt(wire.owner.Phase, rec.phase) orelse .preparing;
                if (!input.wait_terminal or phase != .preparing) {
                    return gw_output.Encoded.owner(out_env, ownerTaskToWire(rec, null), limits);
                }
                if (self.mgmt_lock.tryLock()) {
                    reconcileOrphanedControlTasks(self);
                    self.mgmt_lock.unlock(self.io);
                }
                try waitMetaStep(self, deadline, cancelled);
            }
        },
        .begin_owner => {
            self.mgmt_lock.lockUncancelable(self.io);
            defer self.mgmt_lock.unlock(self.io);
            syncMetaFromLeader(self);
            reconcileOrphanedControlTasks(self);

            var req_digest: [32]u8 = undefined;
            std.crypto.hash.sha2.Sha256.hash(call.input, &req_digest, .{});

            var existing: ?meta_state.OwnerTaskRecord = null;
            var occupied_rec: ?meta_state.OwnerTaskRecord = null;
            var started_idx: u64 = 1;
            var kind_copy: []u8 = &.{};
            var rf: u64 = 0;
            var rl: u64 = 0;
            var next_epoch: u64 = 1;
            var voters_copy: []t.NodeId = &.{};
            var has_scope = false;
            defer {
                if (kind_copy.len != 0) self.allocator.free(kind_copy);
                if (voters_copy.len != 0) self.allocator.free(voters_copy);
            }
            {
                self.raft_lock.lockUncancelable(self.io);
                defer self.raft_lock.unlock(self.io);
                existing = self.meta.owner_tasks.get(input.id);
                started_idx = @max(self.meta.applied_index + 1, 1);
                if (existing == null) {
                    var tit = self.meta.owner_tasks.valueIterator();
                    while (tit.next()) |tr| {
                        const ph = std.enums.fromInt(wire.owner.Phase, tr.phase) orelse .preparing;
                        if (tr.scope == input.scope and ph == .preparing) {
                            occupied_rec = tr.*;
                            break;
                        }
                    }
                }
                if (self.meta.placements.get(input.scope)) |p| {
                    has_scope = true;
                    kind_copy = try self.allocator.dupe(u8, p.kind);
                    rf = p.range_first;
                    rl = p.range_last;
                    next_epoch = p.epoch + 1;
                    voters_copy = try self.allocator.dupe(t.NodeId, p.voters);
                }
            }

            if (existing) |rec| {
                if (std.mem.eql(u8, &rec.request_digest, &req_digest)) {
                    return gw_output.Encoded.owner(out_env, ownerTaskToWire(rec, null), limits);
                }
                return gw_output.Encoded.owner(out_env, ownerTaskToWire(rec, .collision), limits);
            }
            if (occupied_rec) |occ| {
                return gw_output.Encoded.owner(out_env, .{
                    .id = input.id,
                    .decision = .occupied,
                    .phase = std.enums.fromInt(wire.owner.Phase, occ.phase) orelse .preparing,
                    .owner = occ.owner,
                    .started = occ.started,
                    .completed = occ.completed,
                }, limits);
            }
            if (!has_scope) return error.UnknownSourceScope;
            const target_node = input.target.?.node;
            if (!isKnownNode(self, target_node)) return error.UnknownOwnerNode;

            // Resolve live Shard-Raft leader across placement voters (never bypass `expected`).
            const current_owner = resolveLiveShardLeader(self, input.scope, voters_copy);
            if (input.expected) |exp| {
                if (current_owner == 0) return error.ShardUnavailable;
                if (current_owner != exp) {
                    return gw_output.Encoded.owner(out_env, .{
                        .id = input.id,
                        .decision = .stale,
                        .phase = .superseded,
                        .owner = current_owner,
                        .started = started_idx,
                        .completed = started_idx,
                    }, limits);
                }
            }

            // Register `"LLIV"` coordinator liveness BEFORE committing `.preparing` (`ZS-371`).
            var live_guard = try meta_task.LiveTaskGuard.acquire(self, input.id);
            defer live_guard.release();

            // Commit durable `.preparing` barrier.
            const prep_rec = meta_state.OwnerTaskRecord{
                .id = input.id,
                .scope = input.scope,
                .request_digest = req_digest,
                .decision = @intFromEnum(wire.owner.Decision.accepted),
                .phase = @intFromEnum(wire.owner.Phase.preparing),
                .owner = if (current_owner != 0) current_owner else target_node,
                .started = started_idx,
                .completed = 0,
                .owner_node = self.node_id,
                .owner_boot = self.boot,
            };
            {
                const pcmd = try meta_state.encodeCommand(self.allocator, .{ .put_owner_task = prep_rec });
                defer pcmd.release();
                try submitToMetaLeader(self, pcmd, 10 * std.time.ns_per_s);
                syncMetaFromLeader(self);
            }
            // Linearizable per-scope cross-node `[C-1]` admission verification (`ZS-385`).
            {
                self.raft_lock.lockUncancelable(self.io);
                defer self.raft_lock.unlock(self.io);
                const committed_opt = self.meta.owner_tasks.get(input.id);
                const we_won = if (committed_opt) |c|
                    c.owner_node == self.node_id and std.mem.eql(u8, &c.owner_boot, &self.boot) and std.mem.eql(u8, &c.request_digest, &req_digest)
                else
                    false;
                if (!we_won) {
                    if (committed_opt) |c| {
                        const same = std.mem.eql(u8, &c.request_digest, &req_digest);
                        return gw_output.Encoded.owner(out_env, ownerTaskToWire(c, if (same) null else .collision), limits);
                    }
                    var active_occ = prep_rec;
                    var tit = self.meta.owner_tasks.valueIterator();
                    while (tit.next()) |tr| {
                        const ph = std.enums.fromInt(wire.owner.Phase, tr.phase) orelse .preparing;
                        if (tr.scope == input.scope and ph == .preparing) {
                            active_occ = tr.*;
                            break;
                        }
                    }
                    return gw_output.Encoded.owner(out_env, .{
                        .id = input.id,
                        .decision = .occupied,
                        .phase = std.enums.fromInt(wire.owner.Phase, active_occ.phase) orelse .preparing,
                        .owner = active_occ.owner,
                        .started = active_occ.started,
                        .completed = active_occ.completed,
                    }, limits);
                }
            }
            var finalized = false;
            errdefer if (!finalized) {
                var abort_rec = prep_rec;
                abort_rec.phase = @intFromEnum(wire.owner.Phase.superseded);
                abort_rec.completed = started_idx;
                const committed_abort = blk_oa: {
                    const acmd = meta_state.encodeCommand(self.allocator, .{ .put_owner_task = abort_rec }) catch break :blk_oa false;
                    defer acmd.release();
                    submitToMetaLeader(self, acmd, 5 * std.time.ns_per_s) catch break :blk_oa false;
                    break :blk_oa true;
                };
                if (!committed_abort) {
                    self.install.meta_reconcile_needed.store(true, .release);
                    self.scheduleReconcileLocalShards();
                }
            };

            // Ensure `target_node` is a voter of `input.scope` (shipping `BRSHDSB1` + joint consensus if needed).
            var active_voters: []t.NodeId = voters_copy;
            var owned_new_voters: ?[]t.NodeId = null;
            defer if (owned_new_voters) |nv| self.allocator.free(nv);
            if (!t.has(voters_copy, target_node)) {
                try cluster_rebalance.ensureShardSnapshotOnNode(self, input.scope, target_node);
                const new_voters = try self.allocator.alloc(t.NodeId, voters_copy.len + 1);
                owned_new_voters = new_voters;
                @memcpy(new_voters[0..voters_copy.len], voters_copy);
                new_voters[voters_copy.len] = target_node;
                std.mem.sort(t.NodeId, new_voters, {}, std.sort.asc(t.NodeId));
                try driveGroupConfiguration(self, raft_host.shardGroup(input.scope), new_voters, &.{}, new_voters, 15 * std.time.ns_per_s);
                const pcmd = try meta_state.encodeCommand(self.allocator, .{
                    .put_placement = .{
                        .shard_id = input.scope,
                        .kind = kind_copy,
                        .range_first = rf,
                        .range_last = rl,
                        .voters = new_voters,
                        .epoch = next_epoch,
                    },
                });
                defer pcmd.release();
                try submitToMetaLeader(self, pcmd, 10 * std.time.ns_per_s);
                active_voters = new_voters;
            }

            // Wait for `target_node` to catch up to leader commit index before triggering
            // leadership transfer, and rate-limit `transferCampaign` retries to >= 300ms.
            const gid = raft_host.shardGroup(input.scope);
            waitTargetCaughtUp(self, gid, active_voters, target_node, 2 * std.time.ns_per_s);

            const retry_interval_ns: i96 = 300 * std.time.ns_per_ms;
            const deadline = std.Io.Clock.awake.now(self.io).nanoseconds + @as(i96, 10 * std.time.ns_per_s);
            var last_trigger_ns: i96 = 0;
            while (true) {
                if (self.stopping.load(.acquire)) return error.NodeStopped;
                const now_ns = std.Io.Clock.awake.now(self.io).nanoseconds;
                const should_trigger = (last_trigger_ns == 0) or (now_ns - last_trigger_ns >= retry_interval_ns);
                var is_target_leader = false;
                if (target_node == self.node_id) {
                    self.raft_lock.lockUncancelable(self.io);
                    defer self.raft_lock.unlock(self.io);
                    if (self.raft_host.isLeader(gid)) {
                        is_target_leader = true;
                    } else if (should_trigger) {
                        if (self.raft_host.groups.get(gid)) |rep| {
                            if (rep.core.role != .candidate) {
                                try self.raft_host.transferCampaign(gid);
                                self.raft_cond.broadcast(self.io);
                                last_trigger_ns = now_ns;
                            }
                        }
                    }
                } else if (should_trigger) {
                    var lw = codec.Writer{ .allocator = self.allocator };
                    defer lw.deinit();
                    try lw.bytes.appendSlice(self.allocator, "LEAD");
                    try lw.int(u64, gid);
                    if (self.rpc.call(target_node, .shard_snapshot, lw.bytes.items, 2 * std.time.ns_per_s)) |rep| {
                        defer self.allocator.free(rep);
                        if (rep.len == 1 and rep[0] == 1) is_target_leader = true;
                    } else |_| {}
                    last_trigger_ns = now_ns;
                } else {
                    var lq: [12]u8 = undefined;
                    @memcpy(lq[0..4], "LDRQ");
                    std.mem.writeInt(u64, lq[4..12], gid, .little);
                    if (self.rpc.call(target_node, .shard_snapshot, &lq, 1 * std.time.ns_per_s)) |rep| {
                        defer self.allocator.free(rep);
                        if (rep.len == 8 and std.mem.readInt(u64, rep[0..8], .little) == target_node) {
                            is_target_leader = true;
                        }
                    } else |_| {}
                }
                if (is_target_leader) break;
                if (now_ns >= deadline) return error.DeadlineExceeded;
                self.raft_lock.lockUncancelable(self.io);
                if (!self.stopping.load(.acquire)) {
                    self.raft_cond.waitTimeout(self.io, &self.raft_lock, .{
                        .duration = .{ .raw = .fromNanoseconds(30 * std.time.ns_per_ms), .clock = .awake },
                    }) catch {};
                }
                self.raft_lock.unlock(self.io);
            }

            self.leader_lock.lockUncancelable(self.io);
            self.recordShardLeaderHintLocked(input.scope, target_node, 0);
            self.leader_lock.unlock(self.io);

            syncMetaFromLeader(self);
            const done_idx = meta_task.nextCompletionIndex(self, started_idx);

            const task_rec = meta_state.OwnerTaskRecord{
                .id = input.id,
                .scope = input.scope,
                .request_digest = req_digest,
                .decision = @intFromEnum(wire.owner.Decision.accepted),
                .phase = @intFromEnum(wire.owner.Phase.completed),
                .owner = target_node,
                .started = started_idx,
                .completed = done_idx,
                .owner_node = self.node_id,
                .owner_boot = self.boot,
            };
            try meta_task.commit(self, .{ .put_owner_task = task_rec }, 10 * std.time.ns_per_s);
            finalized = true;

            return gw_output.Encoded.owner(out_env, ownerTaskToWire(task_rec, null), limits);
        },
        else => return error.UnsupportedMethod,
    }
}
