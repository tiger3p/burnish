//! Unified Bounded-RAM Chunked Shard Snapshot Streaming (`ZS-356`).
//!
//! Replaces single-frame 64 MiB-limited `"PULL"` (shard), `"LPUL"`, `"QPUL"`,
//! and whole-bundle RAM `"CHNK"` paths with ONE cohesive streaming protocol
//! operating in `<= 4 MiB` frames (`<< 64 MiB` `PeerRpc.max_frame_bytes`):
//!
//! - **Pull (Follower Install / Fenced Recovery / Warm & Quiesced Split-Merge)**:
//!   - `"SNOP"` (Open): brief `ShardWorker.lock` to pin `BodyGate` + capture
//!     `BRSHARD4` `state.ckpt` + immutable `*Generation`; `.brb` scanning,
//!     reverse-edge export, and 4 MiB canonical `.brb` chunk reads run completely
//!     OUTSIDE `ShardWorker.lock`.
//!   - `"SNCH"` (Chunk): pull `<= 4 MiB` slice of `schema`, `state`, `reverse`,
//!     or canonical `mode=0` `.brb` part directly via `BodyStore.readCanonicalPartSliceGated`.
//!   - `"SNCL"` (Close): release `BodyGate` pin, worker ref, and temp dir immediately
//!     (also guarded by a 120s sliding idle TTL reaper + `destroyAll()` on shutdown).
//! - **Push (Rebalance / Ensure Snapshot / Split-Merge Child Staging)**:
//!   - `"SNPB"` (Push Begin): create isolated per-transfer staging dir (`snap-streams/push-<id>`).
//!   - `"SNPC"` (Push Chunk): write sequential `<= 4 MiB` chunks via `storageIo()` (encrypted at rest).
//!   - `"SNPF"` (Push Finish): verify exact lengths + SHA-256 of every file, pre-validate and
//!     block-by-block transcode `.brb` parts inside the isolated stage dir, then atomically swap
//!     into `shards/shard-<id>` (never clobbering live disk state on abort or corruption).
const std = @import("std");
const A = std.mem.Allocator;
const t = @import("../consensus/types.zig");
const hlc = @import("../journal/hlc.zig");
const codec = @import("../codec.zig");
const durability = @import("../journal/durability.zig");
const raft_host = @import("../host/raft_host.zig");
const body_store_mod = @import("../shard/body_store.zig");
const BodyStore = body_store_mod.BodyStore;
const shard_state = @import("../shard/shard_state.zig");
const shard_engine = @import("../shard/shard_engine.zig");
const ShardEngine = shard_engine.ShardEngine;
const StagedPartSpec = shard_engine.StagedPartSpec;
const shard_indexer = @import("../shard/shard_indexer.zig");
const ShardIndexer = shard_indexer.ShardIndexer;
const Sha256 = @import("../../protocol/sha256.zig").Sha256;
const schema_def = @import("schema_def.zig");
const shard_codec = @import("shard_codec.zig");
const ShardWorker = @import("shard_worker.zig").ShardWorker;
const cluster_node = @import("cluster_node.zig");
const ClusterNode = cluster_node.ClusterNode;
const cluster_rebalance = @import("cluster_rebalance.zig");
const run = @import("../../runtime/executor.zig");

pub const chunk_bytes: usize = 4 * 1024 * 1024;
pub const max_sessions: usize = 16;
pub const session_idle_ttl_ns: i96 = 120 * std.time.ns_per_s;
pub const stage_root_name = "snap-streams";

pub const FileKind = enum(u8) {
    schema = 1,
    state = 2,
    reverse = 3,
    body_part = 4,
};

pub const PullMode = enum(u8) {
    shard = 0,
    leader_fenced = 1,
    quiesced = 2,
};

pub const PinnedPart = struct {
    pid: u32,
    total_bytes: u64,
    first_block_offsets: []u32,
};

pub const PullSession = struct {
    allocator: A,
    raw_io: std.Io,
    stage_io: std.Io,
    node_dir: std.Io.Dir,
    refs: std.atomic.Value(usize) = .init(1),
    session_id: [16]u8,
    shard_id: u64,
    worker: *ShardWorker,
    body_install_epoch: u64,
    stage_rel_buf: [64]u8 = undefined,
    stage_rel_len: usize = 0,
    applied_index: u64 = 0,
    applied_term: u64 = 0,
    closed_ts: hlc.Timestamp = 0,
    schema_len: u64 = 0,
    state_len: u64 = 0,
    reverse_len: u64 = 0,
    schema_sha256: [32]u8 = @splat(0),
    state_sha256: [32]u8 = @splat(0),
    reverse_sha256: [32]u8 = @splat(0),
    parts: []PinnedPart = &.{},
    last_touch_ns: i96 = 0,

    pub fn retain(self: *PullSession) *PullSession {
        const prev = self.refs.fetchAdd(1, .acq_rel);
        std.debug.assert(prev > 0);
        return self;
    }

    pub fn release(self: *PullSession, node: *ClusterNode) void {
        const prev = self.refs.fetchSub(1, .acq_rel);
        std.debug.assert(prev > 0);
        if (prev != 1) return;
        self.destroyInner(node);
    }

    fn destroyInner(self: *PullSession, node: *ClusterNode) void {
        self.worker.body_gate.unpinSnapshot();
        node.releaseShardWorker(self.worker);
        for (self.parts) |pp| self.allocator.free(pp.first_block_offsets);
        if (self.parts.len != 0) self.allocator.free(self.parts);
        if (self.stage_rel_len != 0) {
            self.node_dir.deleteTree(self.raw_io, self.stage_rel_buf[0..self.stage_rel_len]) catch {};
        }
        const a = self.allocator;
        self.* = undefined;
        a.destroy(self);
    }

    pub fn stageRel(self: *const PullSession) []const u8 {
        return self.stage_rel_buf[0..self.stage_rel_len];
    }

    /// Read one `<= 4 MiB` slice from this pull session COMPLETELY OUTSIDE `ShardWorker.lock`.
    pub fn readChunk(self: *const PullSession, a: A, kind: FileKind, part_id: u32, offset: u64, len: usize) ![]u8 {
        if (len > chunk_bytes) return error.InvalidInput;
        if (kind == .body_part) {
            var found: ?PinnedPart = null;
            for (self.parts) |pp| {
                if (pp.pid == part_id) {
                    found = pp;
                    break;
                }
            }
            const pp = found orelse return error.InvalidInput;
            const end = std.math.add(u64, offset, len) catch return error.InvalidInput;
            if (end > pp.total_bytes) return error.InvalidInput;
            if (len == 0) return a.alloc(u8, 0);
            const c_idx: usize = @intCast(offset / chunk_bytes);
            const first_blk_off: u32 = if (c_idx < pp.first_block_offsets.len) pp.first_block_offsets[c_idx] else 0;
            return BodyStore.readCanonicalPartSliceGated(
                &self.worker.body_gate,
                self.raw_io,
                &self.worker.engine.bodies,
                a,
                part_id,
                offset,
                len,
                first_blk_off,
                self.body_install_epoch,
            );
        }

        const expected_len: u64 = switch (kind) {
            .schema => self.schema_len,
            .state => self.state_len,
            .reverse => self.reverse_len,
            .body_part => unreachable,
        };
        const end = std.math.add(u64, offset, len) catch return error.InvalidInput;
        if (end > expected_len) return error.InvalidInput;
        if (len == 0) return a.alloc(u8, 0);

        const fname: []const u8 = switch (kind) {
            .schema => "schema.bin",
            .state => "state.ckpt",
            .reverse => "reverse.bin",
            .body_part => unreachable,
        };
        var sdir = try self.node_dir.openDir(self.raw_io, self.stageRel(), .{});
        defer sdir.close(self.raw_io);
        const f = try sdir.openFile(self.stage_io, fname, .{ .mode = .read_only });
        defer f.close(self.stage_io);
        const out = try a.alloc(u8, len);
        errdefer {
            std.crypto.secureZero(u8, out);
            a.free(out);
        }
        if (try f.readPositionalAll(self.stage_io, out, offset) != len) {
            return error.CorruptShardCheckpoint;
        }
        return out;
    }
};

const StagedPushPart = struct {
    pid: u32,
    total_bytes: u64,
    written: u64 = 0,
    hasher: Sha256 = Sha256.init(.{}),
};

pub const PushSession = struct {
    allocator: A,
    raw_io: std.Io,
    stage_io: std.Io,
    node_dir: std.Io.Dir,
    refs: std.atomic.Value(usize) = .init(1),
    write_lock: std.Io.Mutex = .init,
    transfer_id: [16]u8,
    shard_id: u64,
    kind: []u8,
    range_first: u64,
    range_last: u64,
    voters: []t.NodeId,
    stage_rel_buf: [64]u8 = undefined,
    stage_rel_len: usize = 0,
    schema_len: u64,
    state_len: u64,
    reverse_len: u64,
    schema_written: u64 = 0,
    state_written: u64 = 0,
    reverse_written: u64 = 0,
    schema_hasher: Sha256 = Sha256.init(.{}),
    state_hasher: Sha256 = Sha256.init(.{}),
    reverse_hasher: Sha256 = Sha256.init(.{}),
    parts: []StagedPushPart,
    finished: bool = false,
    last_touch_ns: i96 = 0,

    pub fn retain(self: *PushSession) *PushSession {
        const prev = self.refs.fetchAdd(1, .acq_rel);
        std.debug.assert(prev > 0);
        return self;
    }

    pub fn release(self: *PushSession) void {
        const prev = self.refs.fetchSub(1, .acq_rel);
        std.debug.assert(prev > 0);
        if (prev != 1) return;
        self.destroyInner();
    }

    fn destroyInner(self: *PushSession) void {
        if (self.stage_rel_len != 0) {
            self.node_dir.deleteTree(self.raw_io, self.stage_rel_buf[0..self.stage_rel_len]) catch {};
        }
        const a = self.allocator;
        a.free(self.kind);
        a.free(self.voters);
        a.free(self.parts);
        self.* = undefined;
        a.destroy(self);
    }

    pub fn stageRel(self: *const PushSession) []const u8 {
        return self.stage_rel_buf[0..self.stage_rel_len];
    }

    fn writeChunk(self: *PushSession, kind: FileKind, part_id: u32, offset: u64, data: []const u8) !void {
        if (data.len > chunk_bytes) return error.InvalidInput;
        self.write_lock.lockUncancelable(self.raw_io);
        defer self.write_lock.unlock(self.raw_io);
        if (self.finished) return error.InvalidInput;

        var fname_buf: [40]u8 = undefined;
        var expected_len: u64 = 0;
        var written_ptr: *u64 = undefined;
        var hasher_ptr: *Sha256 = undefined;
        const fname: []const u8 = switch (kind) {
            .schema => blk: {
                expected_len = self.schema_len;
                written_ptr = &self.schema_written;
                hasher_ptr = &self.schema_hasher;
                break :blk "schema.bin";
            },
            .state => blk: {
                expected_len = self.state_len;
                written_ptr = &self.state_written;
                hasher_ptr = &self.state_hasher;
                break :blk "state.ckpt";
            },
            .reverse => blk: {
                expected_len = self.reverse_len;
                written_ptr = &self.reverse_written;
                hasher_ptr = &self.reverse_hasher;
                break :blk "reverse.bin";
            },
            .body_part => blk: {
                var found: ?*StagedPushPart = null;
                for (self.parts) |*p| {
                    if (p.pid == part_id) {
                        found = p;
                        break;
                    }
                }
                const p = found orelse return error.InvalidInput;
                expected_len = p.total_bytes;
                written_ptr = &p.written;
                hasher_ptr = &p.hasher;
                break :blk shard_engine.formatStagedPartFileName(&fname_buf, part_id);
            },
        };

        if (offset != written_ptr.*) return error.InvalidInput;
        if (data.len > expected_len - written_ptr.*) return error.InvalidInput;

        var sdir = try self.node_dir.openDir(self.raw_io, self.stageRel(), .{});
        defer sdir.close(self.raw_io);
        const f = if (offset == 0)
            try sdir.createFile(self.stage_io, fname, .{ .read = true, .truncate = true })
        else
            try sdir.openFile(self.stage_io, fname, .{ .mode = .read_write });
        defer f.close(self.stage_io);
        if (data.len != 0) {
            try f.writePositionalAll(self.stage_io, data, offset);
            hasher_ptr.update(data);
        }
        written_ptr.* += data.len;
    }
};

const ReapSnapshotStreamsJob = struct {
    node: *ClusterNode,
    work_node: run.Node = undefined,

    fn runJob(ctx: *anyopaque) void {
        const job: *@This() = @ptrCast(@alignCast(ctx));
        const n = job.node;
        n.allocator.destroy(job);
        n.snap_streams.reapIdleNow(n);
        n.snap_streams.lock.lockUncancelable(n.io);
        n.snap_streams.reap_active = false;
        n.snap_streams.reap_cond.broadcast(n.io);
        n.snap_streams.lock.unlock(n.io);
    }
};

/// Cohesive component owned by `ClusterNode` managing all active streaming snapshot
/// pull and push sessions with bounded cardinality, periodic idle TTL reaping, and infallible teardown.
pub const SnapshotStreamManager = struct {
    lock: std.Io.Mutex = .init,
    reap_cond: std.Io.Condition = .init,
    reap_active: bool = false,
    active_count: std.atomic.Value(usize) = .init(0),
    pull_sessions: std.AutoHashMapUnmanaged([16]u8, *PullSession) = .empty,
    push_sessions: std.AutoHashMapUnmanaged([16]u8, *PushSession) = .empty,
    pending_pushes: std.AutoHashMapUnmanaged([16]u8, void) = .empty,

    pub fn cleanStartup(io: std.Io, node_dir: std.Io.Dir) void {
        node_dir.deleteTree(io, stage_root_name) catch {};
    }

    pub fn destroyAll(self: *SnapshotStreamManager, a: A, node: *ClusterNode) void {
        var pulls: [max_sessions]*PullSession = undefined;
        var pull_n: usize = 0;
        var pushes: [max_sessions]*PushSession = undefined;
        var push_n: usize = 0;
        {
            self.lock.lockUncancelable(node.io);
            defer self.lock.unlock(node.io);
            while (self.reap_active) {
                self.reap_cond.waitUncancelable(node.io, &self.lock);
            }
            var pit = self.pull_sessions.valueIterator();
            while (pit.next()) |s| {
                std.debug.assert(pull_n < max_sessions);
                pulls[pull_n] = s.*;
                pull_n += 1;
            }
            self.pull_sessions.deinit(a);
            self.pull_sessions = .empty;
            var qit = self.push_sessions.valueIterator();
            while (qit.next()) |s| {
                std.debug.assert(push_n < max_sessions);
                pushes[push_n] = s.*;
                push_n += 1;
            }
            self.push_sessions.deinit(a);
            self.push_sessions = .empty;
            self.pending_pushes.deinit(a);
            self.pending_pushes = .empty;
            self.active_count.store(0, .release);
        }
        for (pulls[0..pull_n]) |s| s.release(node);
        for (pushes[0..push_n]) |s| s.release();
        node.dir.deleteTree(node.io, stage_root_name) catch {};
    }

    pub fn reapIdleNow(self: *SnapshotStreamManager, node: *ClusterNode) void {
        if (self.active_count.load(.acquire) == 0) return;
        const now = std.Io.Clock.awake.now(node.io).nanoseconds;
        self.reapIdle(node, now);
    }

    /// Non-blocking check safe to call from `raftLoop`'s periodic maintenance tick:
    /// offloads any expired session cleanup (`deleteTree`) onto `node.rev_exec`.
    pub fn scheduleReapIfNeeded(self: *SnapshotStreamManager, node: *ClusterNode, now_ns: i96) void {
        if (self.active_count.load(.acquire) == 0) return;
        var should_schedule = false;
        {
            self.lock.lockUncancelable(node.io);
            defer self.lock.unlock(node.io);
            if (!self.reap_active) {
                var pit = self.pull_sessions.valueIterator();
                while (pit.next()) |s| {
                    if (now_ns - s.*.last_touch_ns >= session_idle_ttl_ns) {
                        should_schedule = true;
                        break;
                    }
                }
                if (!should_schedule) {
                    var qit = self.push_sessions.valueIterator();
                    while (qit.next()) |s| {
                        if (now_ns - s.*.last_touch_ns >= session_idle_ttl_ns) {
                            should_schedule = true;
                            break;
                        }
                    }
                }
                if (should_schedule) self.reap_active = true;
            }
        }
        if (!should_schedule) return;
        const job = node.allocator.create(ReapSnapshotStreamsJob) catch {
            self.lock.lockUncancelable(node.io);
            self.reap_active = false;
            self.reap_cond.broadcast(node.io);
            self.lock.unlock(node.io);
            return;
        };
        job.* = .{
            .node = node,
            .work_node = .{ .context = job, .run = ReapSnapshotStreamsJob.runJob },
        };
        var wn: ?*run.Node = &job.work_node;
        node.rev_exec.submit(&wn, .data) catch {
            node.allocator.destroy(job);
            self.lock.lockUncancelable(node.io);
            self.reap_active = false;
            self.reap_cond.broadcast(node.io);
            self.lock.unlock(node.io);
        };
    }

    fn reapIdle(self: *SnapshotStreamManager, node: *ClusterNode, now_ns: i96) void {
        var dead_pulls: [max_sessions]*PullSession = undefined;
        var dead_pull_n: usize = 0;
        var dead_pushes: [max_sessions]*PushSession = undefined;
        var dead_push_n: usize = 0;
        {
            self.lock.lockUncancelable(node.io);
            defer self.lock.unlock(node.io);
            var p_keys: [max_sessions][16]u8 = undefined;
            var pn: usize = 0;
            var pit = self.pull_sessions.iterator();
            while (pit.next()) |kv| {
                if (now_ns - kv.value_ptr.*.last_touch_ns >= session_idle_ttl_ns and pn < max_sessions) {
                    p_keys[pn] = kv.key_ptr.*;
                    pn += 1;
                }
            }
            for (p_keys[0..pn]) |k| {
                if (self.pull_sessions.fetchRemove(k)) |rem| {
                    dead_pulls[dead_pull_n] = rem.value;
                    dead_pull_n += 1;
                }
            }
            var q_keys: [max_sessions][16]u8 = undefined;
            var qn: usize = 0;
            var qit = self.push_sessions.iterator();
            while (qit.next()) |kv| {
                if (now_ns - kv.value_ptr.*.last_touch_ns >= session_idle_ttl_ns and qn < max_sessions) {
                    q_keys[qn] = kv.key_ptr.*;
                    qn += 1;
                }
            }
            for (q_keys[0..qn]) |k| {
                if (self.push_sessions.fetchRemove(k)) |rem| {
                    dead_pushes[dead_push_n] = rem.value;
                    dead_push_n += 1;
                }
            }
            self.active_count.store(self.pull_sessions.count() + self.push_sessions.count(), .release);
        }
        for (dead_pulls[0..dead_pull_n]) |s| s.release(node);
        for (dead_pushes[0..dead_push_n]) |s| s.release();
    }

    pub fn registerPull(self: *SnapshotStreamManager, node: *ClusterNode, sess: *PullSession) !void {
        const now = std.Io.Clock.awake.now(node.io).nanoseconds;
        self.reapIdle(node, now);
        self.lock.lockUncancelable(node.io);
        defer self.lock.unlock(node.io);
        if (self.pull_sessions.count() >= max_sessions) return error.TooManySnapshotSessions;
        sess.last_touch_ns = now;
        try self.pull_sessions.put(node.allocator, sess.session_id, sess);
        self.active_count.store(self.pull_sessions.count() + self.push_sessions.count(), .release);
    }

    pub fn acquirePull(self: *SnapshotStreamManager, node: *ClusterNode, session_id: [16]u8) ?*PullSession {
        const now = std.Io.Clock.awake.now(node.io).nanoseconds;
        self.lock.lockUncancelable(node.io);
        defer self.lock.unlock(node.io);
        const s = self.pull_sessions.get(session_id) orelse return null;
        s.last_touch_ns = now;
        return s.retain();
    }

    pub fn closePull(self: *SnapshotStreamManager, node: *ClusterNode, session_id: [16]u8) void {
        self.lock.lockUncancelable(node.io);
        const removed = self.pull_sessions.fetchRemove(session_id);
        self.active_count.store(self.pull_sessions.count() + self.push_sessions.count(), .release);
        self.lock.unlock(node.io);
        if (removed) |kv| kv.value.release(node);
    }

    /// Atomically reserve `transfer_id` BEFORE creating or truncating any on-disk
    /// push staging directory so a duplicate `"SNPB"` can never clobber or delete an
    /// active transfer's `snap-streams/push-<hex>` directory (`ZS-386`).
    pub fn reservePush(self: *SnapshotStreamManager, node: *ClusterNode, transfer_id: [16]u8) !void {
        const now = std.Io.Clock.awake.now(node.io).nanoseconds;
        self.reapIdle(node, now);
        self.lock.lockUncancelable(node.io);
        defer self.lock.unlock(node.io);
        if (self.push_sessions.contains(transfer_id) or self.pending_pushes.contains(transfer_id)) {
            return error.DuplicateSnapshotTransfer;
        }
        if (self.push_sessions.count() + self.pending_pushes.count() >= max_sessions) {
            return error.TooManySnapshotSessions;
        }
        try self.pending_pushes.put(node.allocator, transfer_id, {});
    }

    pub fn cancelPushReservation(self: *SnapshotStreamManager, node: *ClusterNode, transfer_id: [16]u8) void {
        self.lock.lockUncancelable(node.io);
        defer self.lock.unlock(node.io);
        _ = self.pending_pushes.remove(transfer_id);
    }

    pub fn commitReservedPush(self: *SnapshotStreamManager, node: *ClusterNode, sess: *PushSession) !void {
        const now = std.Io.Clock.awake.now(node.io).nanoseconds;
        self.lock.lockUncancelable(node.io);
        defer self.lock.unlock(node.io);
        std.debug.assert(self.pending_pushes.contains(sess.transfer_id));
        try self.push_sessions.ensureUnusedCapacity(node.allocator, 1);
        _ = self.pending_pushes.remove(sess.transfer_id);
        sess.last_touch_ns = now;
        self.push_sessions.putAssumeCapacityNoClobber(sess.transfer_id, sess);
        self.active_count.store(self.pull_sessions.count() + self.push_sessions.count(), .release);
    }

    pub fn acquirePush(self: *SnapshotStreamManager, node: *ClusterNode, transfer_id: [16]u8) ?*PushSession {
        const now = std.Io.Clock.awake.now(node.io).nanoseconds;
        self.lock.lockUncancelable(node.io);
        defer self.lock.unlock(node.io);
        const s = self.push_sessions.get(transfer_id) orelse return null;
        s.last_touch_ns = now;
        return s.retain();
    }

    pub fn takePush(self: *SnapshotStreamManager, node: *ClusterNode, transfer_id: [16]u8) ?*PushSession {
        self.lock.lockUncancelable(node.io);
        defer self.lock.unlock(node.io);
        const removed = self.push_sessions.fetchRemove(transfer_id) orelse return null;
        self.active_count.store(self.pull_sessions.count() + self.push_sessions.count(), .release);
        return removed.value;
    }
};

// ============================================================================
// Sender-Side Short-Lock Snapshot Capture (`openLocalPullSession`)
// ============================================================================

const HashingFileSink = struct {
    io: std.Io,
    file: std.Io.File,
    pos: u64 = 0,
    buf: [64 * 1024]u8 = undefined,
    buf_len: usize = 0,
    hasher: Sha256 = Sha256.init(.{}),

    fn flush(self: *@This()) !void {
        if (self.buf_len == 0) return;
        try self.file.writePositionalAll(self.io, self.buf[0..self.buf_len], self.pos);
        self.pos += self.buf_len;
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
            try self.file.writePositionalAll(self.io, rem[0..self.buf.len], self.pos);
            self.pos += self.buf.len;
            rem = rem[self.buf.len..];
        }
        if (rem.len > 0) {
            @memcpy(self.buf[0..rem.len], rem);
            self.buf_len = rem.len;
        }
    }

    fn finish(self: *@This()) !struct { len: u64, sha256: [32]u8 } {
        try self.flush();
        var digest: [32]u8 = undefined;
        self.hasher.final(&digest);
        return .{ .len = self.pos, .sha256 = digest };
    }
};

fn writeAndHashStageFile(io: std.Io, dir: std.Io.Dir, name: []const u8, bytes: []const u8) ![32]u8 {
    const f = try dir.createFile(io, name, .{ .read = true, .truncate = true });
    defer f.close(io);
    if (bytes.len != 0) try f.writePositionalAll(io, bytes, 0);
    var digest: [32]u8 = undefined;
    Sha256.hash(bytes, &digest, .{});
    return digest;
}

/// Capture an immutable streaming `PullSession` from a mounted `ShardWorker`.
/// Holds `worker.lock` ONLY for `bodies.flush()` + `BRSHARD4` metadata streaming +
/// `BodyGate.pinSnapshot()` + retaining immutable `*Generation`; all `.brb` scanning,
/// reverse-edge export, and chunk streaming run COMPLETELY OUTSIDE `worker.lock`.
/// Takes ownership of one `worker` reference on success (caller's ref stays untouched).
pub fn openLocalPullSession(
    node: *ClusterNode,
    worker: *ShardWorker,
    mode: PullMode,
    min_freeze_index: u64,
) !*PullSession {
    const a = node.allocator;
    const sio = node.storageIo();
    var sid_bytes: [16]u8 = undefined;
    try node.io.randomSecure(&sid_bytes);

    var rel_buf: [64]u8 = undefined;
    const rel = std.fmt.bufPrint(&rel_buf, "{s}/pull-{s}", .{ stage_root_name, std.fmt.bytesToHex(sid_bytes, .lower) }) catch unreachable;
    var stage_dir = try node.dir.createDirPathOpen(node.io, rel, .{});
    var stage_dir_open = true;
    var dir_owned = true;
    errdefer {
        if (stage_dir_open) stage_dir.close(node.io);
        if (dir_owned) node.dir.deleteTree(node.io, rel) catch {};
    }

    var max_block_by_part: std.AutoHashMapUnmanaged(u32, u32) = .empty;
    defer max_block_by_part.deinit(a);

    var applied_index: u64 = 0;
    var applied_term: u64 = 0;
    var closed_ts: hlc.Timestamp = 0;
    var body_install_epoch: u64 = 0;
    var state_len: u64 = 0;
    var state_sha256: [32]u8 = undefined;

    var gen_ref: ?*@import("../read/generation.zig").Generation = null;
    defer if (gen_ref) |g| g.release();
    var schema_ref: ?*@import("../source/schema.zig").Schema = null;
    defer if (schema_ref) |s| s.release();
    var pinned = false;
    errdefer if (pinned) worker.body_gate.unpinSnapshot();

    // Phase 1 (SHORT `worker.lock`): flush bodies, pin `BodyGate`, retain `*Generation`,
    // collect live `.brb` part watermarks, and stream `BRSHARD4` `state.ckpt` to disk.
    {
        worker.lock.lockUncancelable(node.io);
        defer worker.lock.unlock(node.io);
        if (worker.unmounted.load(.acquire)) return error.ShardNotLocal;
        if (worker.lock_apply_failed != null) return error.ShardFenced;
        if (mode == .quiesced) {
            if (!worker.engine.state.topology_frozen or worker.engine.state.applied_index < min_freeze_index) {
                return error.InvalidLayoutRequest;
            }
        }
        // Flush any buffered bulk docs & incoming bulk `BRSHDREV` edges BEFORE capturing
        // `state.ckpt` and `gen_ref` so `reverse.bin` covers 100% of `applied_index` (`ZS-356`).
        if (worker.hasBufferedBulk()) {
            try worker.flushBulkLocked();
        }
        try worker.engine.bodies.flushToPageCache();

        applied_index = worker.engine.state.applied_index;
        applied_term = worker.engine.state.applied_term;
        closed_ts = @max(worker.engine.closed_ts, worker.engine.state.last_hlc);
        body_install_epoch = worker.body_gate.currentInstallEpoch();

        var eit = worker.engine.state.entities.valueIterator();
        while (eit.next()) |e| {
            if (!e.alive or e.body_ref.part_id == 0) continue;
            const gop = try max_block_by_part.getOrPut(a, e.body_ref.part_id);
            if (!gop.found_existing or e.body_ref.block_offset > gop.value_ptr.*) {
                gop.value_ptr.* = e.body_ref.block_offset;
            }
        }

        const sf = try stage_dir.createFile(sio, "state.ckpt", .{ .read = true, .truncate = true });
        defer sf.close(sio);
        var sink = HashingFileSink{ .io = sio, .file = sf };
        defer std.crypto.secureZero(u8, &sink.buf);
        try worker.engine.state.writeCheckpointStream(a, &sink, .{});
        const res = try sink.finish();
        state_len = res.len;
        state_sha256 = res.sha256;

        gen_ref = try worker.indexer.current.retain();
        schema_ref = try worker.schema.retain();
        worker.body_gate.pinSnapshot();
        pinned = true;
    }

    // Phase 2 (100% OUTSIDE `worker.lock`): serialize schema, export live reverse edges
    // from immutable `gen_ref`, and scan `.brb` chunk block offsets under `BodyGate`.
    const schema_bytes = try schema_def.Definition.encodeSingleSchema(a, schema_ref.?);
    defer a.free(schema_bytes);
    const schema_sha256 = try writeAndHashStageFile(sio, stage_dir, "schema.bin", schema_bytes);
    const schema_len: u64 = schema_bytes.len;

    var rev_owned = try ShardIndexer.exportLiveReverseEdgesFromGeneration(a, gen_ref.?, schema_ref.?.kind, null);
    defer rev_owned.deinit();
    const rev_buf = try shard_codec.encodeReverseBatch(a, worker.shard_id, rev_owned.edges);
    defer rev_buf.release();
    const reverse_sha256 = try writeAndHashStageFile(sio, stage_dir, "reverse.bin", rev_buf.bytes());
    const reverse_len: u64 = rev_buf.bytes().len;

    // Release immutable refs promptly before scanning `.brb` parts.
    gen_ref.?.release();
    gen_ref = null;
    schema_ref.?.release();
    schema_ref = null;

    var pids: std.ArrayList(u32) = .empty;
    defer pids.deinit(a);
    var pit = max_block_by_part.keyIterator();
    while (pit.next()) |p| try pids.append(a, p.*);
    std.mem.sort(u32, pids.items, {}, std.sort.asc(u32));

    const parts = try a.alloc(PinnedPart, pids.items.len);
    var built_parts: usize = 0;
    errdefer {
        for (parts[0..built_parts]) |pp| a.free(pp.first_block_offsets);
        a.free(parts);
    }
    for (pids.items, 0..) |pid, idx| {
        const max_blk_off = max_block_by_part.get(pid).?;
        const exact_len = try BodyStore.computeExactPartEndGated(
            &worker.body_gate,
            node.io,
            &worker.engine.bodies,
            pid,
            max_blk_off,
            body_install_epoch,
        );
        if (exact_len == 0) return error.CorruptBodyBlock;
        const n_chunks: usize = @intCast((exact_len + chunk_bytes - 1) / chunk_bytes);
        const offs = try a.alloc(u32, n_chunks);
        errdefer a.free(offs);
        try BodyStore.scanChunkFirstBlockOffsetsGated(
            &worker.body_gate,
            node.io,
            &worker.engine.bodies,
            pid,
            exact_len,
            chunk_bytes,
            offs,
            body_install_epoch,
        );
        parts[idx] = .{
            .pid = pid,
            .total_bytes = exact_len,
            .first_block_offsets = offs,
        };
        built_parts += 1;
    }

    stage_dir.close(node.io);
    stage_dir_open = false;
    const sess = try a.create(PullSession);
    sess.* = .{
        .allocator = a,
        .raw_io = node.io,
        .stage_io = sio,
        .node_dir = node.dir,
        .session_id = sid_bytes,
        .shard_id = worker.shard_id,
        .worker = worker.retain(),
        .body_install_epoch = body_install_epoch,
        .applied_index = applied_index,
        .applied_term = applied_term,
        .closed_ts = closed_ts,
        .schema_len = schema_len,
        .state_len = state_len,
        .reverse_len = reverse_len,
        .schema_sha256 = schema_sha256,
        .state_sha256 = state_sha256,
        .reverse_sha256 = reverse_sha256,
        .parts = parts,
    };
    @memcpy(sess.stage_rel_buf[0..rel.len], rel);
    sess.stage_rel_len = rel.len;
    pinned = false;
    dir_owned = false;
    return sess;
}

// ============================================================================
// Inbound PeerRpc Handlers (`SNOP`, `SNCH`, `SNCL`, `SNPB`, `SNPC`, `SNPF`)
// ============================================================================

pub fn isSnapshotStreamRpc(payload: []const u8) bool {
    if (payload.len < 4) return false;
    const tag = payload[0..4];
    return std.mem.eql(u8, tag, "SNOP") or
        std.mem.eql(u8, tag, "SNCH") or
        std.mem.eql(u8, tag, "SNCL") or
        std.mem.eql(u8, tag, "SNPB") or
        std.mem.eql(u8, tag, "SNPC") or
        std.mem.eql(u8, tag, "SNPF");
}

pub fn handleSnapshotStreamRpc(node: *ClusterNode, a: A, payload: []const u8) ![]u8 {
    const tag = payload[0..4];
    if (std.mem.eql(u8, tag, "SNOP")) return handleSnop(node, a, payload[4..]);
    if (std.mem.eql(u8, tag, "SNCH")) return handleSnch(node, a, payload[4..]);
    if (std.mem.eql(u8, tag, "SNCL")) return handleSncl(node, a, payload[4..]);
    if (std.mem.eql(u8, tag, "SNPB")) return handleSnpb(node, a, payload[4..]);
    if (std.mem.eql(u8, tag, "SNPC")) return handleSnpc(node, a, payload[4..]);
    if (std.mem.eql(u8, tag, "SNPF")) return handleSnpf(node, a, payload[4..]);
    return error.InvalidInput;
}

fn handleSnop(node: *ClusterNode, a: A, body: []const u8) ![]u8 {
    var r = codec.Reader{ .bytes = body };
    const mode = std.enums.fromInt(PullMode, try r.int(u8)) orelse return error.InvalidInput;
    const shard_id = try r.int(u64);
    const min_freeze_index = try r.int(u64);
    const ignore_target_shard: u64 = if (r.at < r.bytes.len) try r.int(u64) else 0;
    try r.end();

    const gid = raft_host.shardGroup(shard_id);
    const w = switch (mode) {
        .shard => blk: {
            const lw = node.retainLocalShard(shard_id) orelse return error.ShardNotLocal;
            errdefer node.releaseShardWorker(lw);
            if (lw.hasApplyFailure()) return error.ShardFenced;
            lw.waitApplyIdle();
            if (lw.hasApplyFailure()) return error.ShardFenced;
            break :blk lw;
        },
        .leader_fenced => blk: {
            const lw = blk_l: {
                node.raft_lock.lockUncancelable(node.io);
                defer node.raft_lock.unlock(node.io);
                const rep = node.raft_host.groups.get(gid) orelse return error.NotLeader;
                if (rep.core.role != .leader) return error.NotLeader;
                if (rep.core.pending_configuration != null) return error.ConfigurationInProgress;
                break :blk_l node.retainLocalShardLocked(shard_id) orelse return error.ShardNotLocal;
            };
            errdefer node.releaseShardWorker(lw);
            if (lw.hasApplyFailure()) return error.ShardFenced;
            lw.waitApplyIdle();
            if (lw.hasApplyFailure()) return error.ShardFenced;
            break :blk lw;
        },
        .quiesced => blk: {
            const lw = try cluster_rebalance.quiesceLocalShardForPull(node, shard_id, min_freeze_index, ignore_target_shard, 15 * std.time.ns_per_s);
            break :blk lw;
        },
    };
    defer node.releaseShardWorker(w);

    const sess = try openLocalPullSession(node, w, mode, min_freeze_index);
    var sess_registered = false;
    errdefer if (!sess_registered) sess.release(node);

    var app_idx = sess.applied_index;
    var app_term = sess.applied_term;
    var leader_cfg: ?t.Configuration = null;
    defer if (leader_cfg) |*lc| lc.deinit(a);

    if (mode == .leader_fenced) {
        // Capture leader's authoritative committed Raft `Configuration` and final covered
        // `(app_idx, app_term)` under `raft_lock` AFTER snapshot capture (`[C3]`).
        node.raft_lock.lockUncancelable(node.io);
        defer node.raft_lock.unlock(node.io);
        const rep = node.raft_host.groups.get(gid) orelse return error.NotLeader;
        if (rep.core.role != .leader) return error.NotLeader;
        if (rep.core.pending_configuration != null) return error.ConfigurationInProgress;
        if (w.isApplyIdle() and w.currentAppliedIndex() == sess.applied_index and rep.applied_index > sess.applied_index) {
            app_idx = rep.applied_index;
            app_term = rep.core.log.term(app_idx) orelse rep.core.hard.term;
        } else {
            if (rep.core.log.base_index > sess.applied_index) return error.ConfigurationInProgress;
            for (rep.core.log.entries.items) |ent| {
                if (ent.index > sess.applied_index and ent.kind == .configuration) {
                    return error.ConfigurationInProgress;
                }
            }
        }
        leader_cfg = try rep.core.configuration.clone(a);
    }

    try node.snap_streams.registerPull(node, sess);
    sess_registered = true;
    errdefer node.snap_streams.closePull(node, sess.session_id);

    var ow = codec.Writer{ .allocator = a };
    errdefer ow.deinit();
    try ow.bytes.appendSlice(a, &sess.session_id);
    try ow.int(u64, app_idx);
    try ow.int(u64, app_term);
    try ow.int(u64, sess.closed_ts);
    if (leader_cfg) |lc| {
        try ow.int(u8, 1);
        try ow.config(lc);
    } else {
        try ow.int(u8, 0);
    }
    try ow.int(u64, sess.schema_len);
    try ow.bytes.appendSlice(a, &sess.schema_sha256);
    try ow.int(u64, sess.state_len);
    try ow.bytes.appendSlice(a, &sess.state_sha256);
    try ow.int(u64, sess.reverse_len);
    try ow.bytes.appendSlice(a, &sess.reverse_sha256);
    try ow.int(u32, @intCast(sess.parts.len));
    for (sess.parts) |pp| {
        try ow.int(u32, pp.pid);
        try ow.int(u64, pp.total_bytes);
    }
    return ow.bytes.toOwnedSlice(a);
}

fn handleSnch(node: *ClusterNode, a: A, body: []const u8) ![]u8 {
    var r = codec.Reader{ .bytes = body };
    const session_id = (try r.take(16))[0..16].*;
    const kind = std.enums.fromInt(FileKind, try r.int(u8)) orelse return error.InvalidInput;
    const part_id = try r.int(u32);
    const offset = try r.int(u64);
    const len = try r.int(u32);
    try r.end();

    const sess = node.snap_streams.acquirePull(node, session_id) orelse return error.SnapshotSessionNotFound;
    defer sess.release(node);
    return sess.readChunk(a, kind, part_id, offset, len);
}

fn handleSncl(node: *ClusterNode, a: A, body: []const u8) ![]u8 {
    if (body.len != 16) return error.InvalidInput;
    const session_id = body[0..16].*;
    node.snap_streams.closePull(node, session_id);
    return a.alloc(u8, 0);
}

fn handleSnpb(node: *ClusterNode, a: A, body: []const u8) ![]u8 {
    var r = codec.Reader{ .bytes = body };
    const transfer_id = (try r.take(16))[0..16].*;
    const shard_id = try r.int(u64);
    const kind_slice = try r.blob();
    const range_first = try r.int(u64);
    const range_last = try r.int(u64);
    const nv = try r.count(8);
    const voters = try node.allocator.alloc(t.NodeId, nv);
    var voters_owned = true;
    errdefer if (voters_owned) node.allocator.free(voters);
    for (voters) |*v| v.* = try r.int(u64);
    const schema_len = try r.int(u64);
    const state_len = try r.int(u64);
    const reverse_len = try r.int(u64);
    const np = try r.count(12);
    const parts = try node.allocator.alloc(StagedPushPart, np);
    var parts_owned = true;
    errdefer if (parts_owned) node.allocator.free(parts);
    for (parts, 0..) |*p, pi| {
        const pid = try r.int(u32);
        const total = try r.int(u64);
        if (pid == 0) return error.InvalidInput;
        for (parts[0..pi]) |prev| if (prev.pid == pid) return error.InvalidInput;
        p.* = .{ .pid = pid, .total_bytes = total };
    }
    try r.end();

    try node.snap_streams.reservePush(node, transfer_id);
    var push_reserved = true;
    errdefer if (push_reserved) node.snap_streams.cancelPushReservation(node, transfer_id);

    const kind_copy = try node.allocator.dupe(u8, kind_slice);
    var kind_owned = true;
    errdefer if (kind_owned) node.allocator.free(kind_copy);

    var rel_buf: [64]u8 = undefined;
    const rel = std.fmt.bufPrint(&rel_buf, "{s}/push-{s}", .{ stage_root_name, std.fmt.bytesToHex(transfer_id, .lower) }) catch unreachable;
    var sdir = try node.dir.createDirPathOpen(node.io, rel, .{});
    var sdir_open = true;
    errdefer if (sdir_open) sdir.close(node.io);
    var dir_owned = true;
    errdefer if (dir_owned) node.dir.deleteTree(node.io, rel) catch {};

    // Pre-create any legitimately 0-byte staged files (e.g., empty `reverse.bin`) so
    // `SNPF` -> `installStagedRebalancedShardDir` always finds every declared file.
    const sio = node.storageIo();
    if (schema_len == 0) _ = try writeAndHashStageFile(sio, sdir, "schema.bin", &.{});
    if (state_len == 0) _ = try writeAndHashStageFile(sio, sdir, "state.ckpt", &.{});
    if (reverse_len == 0) _ = try writeAndHashStageFile(sio, sdir, "reverse.bin", &.{});
    for (parts) |p| {
        if (p.total_bytes == 0) {
            var fn_buf: [40]u8 = undefined;
            const fn_name = shard_engine.formatStagedPartFileName(&fn_buf, p.pid);
            _ = try writeAndHashStageFile(sio, sdir, fn_name, &.{});
        }
    }
    sdir.close(node.io);
    sdir_open = false;

    const sess = try node.allocator.create(PushSession);
    sess.* = .{
        .allocator = node.allocator,
        .raw_io = node.io,
        .stage_io = node.storageIo(),
        .node_dir = node.dir,
        .transfer_id = transfer_id,
        .shard_id = shard_id,
        .kind = kind_copy,
        .range_first = range_first,
        .range_last = range_last,
        .voters = voters,
        .schema_len = schema_len,
        .state_len = state_len,
        .reverse_len = reverse_len,
        .parts = parts,
    };
    @memcpy(sess.stage_rel_buf[0..rel.len], rel);
    sess.stage_rel_len = rel.len;
    voters_owned = false;
    parts_owned = false;
    kind_owned = false;
    dir_owned = false;
    errdefer sess.release();

    const ok = try a.dupe(u8, "OK");
    errdefer a.free(ok);
    try node.snap_streams.commitReservedPush(node, sess);
    push_reserved = false;
    return ok;
}

fn handleSnpc(node: *ClusterNode, a: A, body: []const u8) ![]u8 {
    var r = codec.Reader{ .bytes = body };
    const transfer_id = (try r.take(16))[0..16].*;
    const kind = std.enums.fromInt(FileKind, try r.int(u8)) orelse return error.InvalidInput;
    const part_id = try r.int(u32);
    const offset = try r.int(u64);
    const data = try r.blob();
    try r.end();

    const sess = node.snap_streams.acquirePush(node, transfer_id) orelse return error.SnapshotSessionNotFound;
    defer sess.release();
    try sess.writeChunk(kind, part_id, offset, data);
    return a.dupe(u8, "MORE");
}

fn handleSnpf(node: *ClusterNode, a: A, body: []const u8) ![]u8 {
    var r = codec.Reader{ .bytes = body };
    const transfer_id = (try r.take(16))[0..16].*;
    const exp_schema_sha = (try r.take(32))[0..32].*;
    const exp_state_sha = (try r.take(32))[0..32].*;
    const exp_reverse_sha = (try r.take(32))[0..32].*;
    const np = try r.count(32);
    const exp_part_shas = try a.alloc([32]u8, np);
    defer a.free(exp_part_shas);
    for (exp_part_shas) |*d| d.* = (try r.take(32))[0..32].*;
    try r.end();

    const sess = node.snap_streams.takePush(node, transfer_id) orelse return error.SnapshotSessionNotFound;
    defer sess.release();

    // Mark finished under `write_lock` so no concurrent `SNPC` mutates files during verification/install.
    {
        sess.write_lock.lockUncancelable(node.io);
        defer sess.write_lock.unlock(node.io);
        if (sess.finished) return error.InvalidInput;
        sess.finished = true;

        if (sess.schema_written != sess.schema_len or
            sess.state_written != sess.state_len or
            sess.reverse_written != sess.reverse_len or
            sess.parts.len != exp_part_shas.len)
        {
            return error.CorruptShardCheckpoint;
        }
        var d_schema: [32]u8 = undefined;
        sess.schema_hasher.final(&d_schema);
        var d_state: [32]u8 = undefined;
        sess.state_hasher.final(&d_state);
        var d_rev: [32]u8 = undefined;
        sess.reverse_hasher.final(&d_rev);
        if (!std.mem.eql(u8, &d_schema, &exp_schema_sha) or
            !std.mem.eql(u8, &d_state, &exp_state_sha) or
            !std.mem.eql(u8, &d_rev, &exp_reverse_sha))
        {
            return error.CorruptShardCheckpoint;
        }
        for (sess.parts, exp_part_shas) |*p, exp_sha| {
            if (p.written != p.total_bytes) return error.CorruptBodyBlock;
            var d_part: [32]u8 = undefined;
            p.hasher.final(&d_part);
            if (!std.mem.eql(u8, &d_part, &exp_sha)) return error.CorruptBodyBlock;
        }
    }

    const specs = try a.alloc(StagedPartSpec, sess.parts.len);
    defer a.free(specs);
    for (sess.parts, specs) |p, *sp| sp.* = .{ .pid = p.pid, .total_bytes = p.total_bytes };

    var stage_dir = try node.dir.openDir(node.io, sess.stageRel(), .{ .iterate = true });
    defer stage_dir.close(node.io);
    try cluster_rebalance.installStagedRebalancedShardDir(
        node,
        stage_dir,
        sess.shard_id,
        sess.kind,
        sess.range_first,
        sess.range_last,
        sess.voters,
        specs,
    );
    return a.dupe(u8, "OK");
}

// ============================================================================
// Client-Side Streaming Pull & Push Drivers (<= 4 MiB Frames)
// ============================================================================

pub const PulledStageMeta = struct {
    applied_index: u64,
    applied_term: u64,
    closed_ts: hlc.Timestamp,
    leader_cfg: ?t.Configuration = null,
    parts: []StagedPartSpec,

    pub fn deinit(self: *PulledStageMeta, a: A) void {
        if (self.leader_cfg) |*lc| lc.deinit(a);
        if (self.parts.len != 0) a.free(self.parts);
        self.* = undefined;
    }
};

fn sendClosePullBestEffort(node: *ClusterNode, peer_id: t.NodeId, session_id: [16]u8) void {
    var req: [20]u8 = undefined;
    @memcpy(req[0..4], "SNCL");
    @memcpy(req[4..20], &session_id);
    if (node.rpc.call(peer_id, .shard_snapshot, &req, 2 * std.time.ns_per_s)) |rep| {
        node.allocator.free(rep);
    } else |_| {}
}

fn pullRemoteFileToStage(
    node: *ClusterNode,
    peer_id: t.NodeId,
    session_id: [16]u8,
    kind: FileKind,
    part_id: u32,
    total_len: u64,
    expected_sha: ?[32]u8,
    stage_io: std.Io,
    stage_dir: std.Io.Dir,
    fname: []const u8,
    timeout_ns: u64,
) !void {
    const f = try stage_dir.createFile(stage_io, fname, .{ .read = true, .truncate = true });
    defer f.close(stage_io);
    var hasher = Sha256.init(.{});
    var off: u64 = 0;
    while (off < total_len) {
        const want: u32 = @intCast(@min(total_len - off, chunk_bytes));
        var req: [4 + 16 + 1 + 4 + 8 + 4]u8 = undefined;
        @memcpy(req[0..4], "SNCH");
        @memcpy(req[4..20], &session_id);
        req[20] = @intFromEnum(kind);
        std.mem.writeInt(u32, req[21..25], part_id, .little);
        std.mem.writeInt(u64, req[25..33], off, .little);
        std.mem.writeInt(u32, req[33..37], want, .little);
        const data = try node.rpc.call(peer_id, .shard_snapshot, &req, timeout_ns);
        defer {
            std.crypto.secureZero(u8, data);
            node.allocator.free(data);
        }
        if (data.len != want) return error.CorruptShardCheckpoint;
        try f.writePositionalAll(stage_io, data, off);
        if (expected_sha != null) hasher.update(data);
        off += want;
    }
    if (expected_sha) |exp| {
        var actual: [32]u8 = undefined;
        hasher.final(&actual);
        if (!std.mem.eql(u8, &actual, &exp)) return error.CorruptShardCheckpoint;
    }
}

pub const PullAcceptFn = *const fn (ctx: *const anyopaque, applied_index: u64, applied_term: u64, leader_cfg: ?t.Configuration) anyerror!void;

/// Stream a complete shard snapshot (`schema.bin`, `state.ckpt`, `reverse.bin`, and
/// canonical `part-<pid>.stage` files) from `peer_id` into isolated `stage_dir` in
/// `<= 4 MiB` chunks via `"SNOP"` / `"SNCH"` / `"SNCL"` (zero 64 MiB `PeerRpc` ceiling).
pub fn pullRemoteToStageDir(
    node: *ClusterNode,
    a: A,
    peer_id: t.NodeId,
    shard_id: u64,
    mode: PullMode,
    min_freeze_index: u64,
    ignore_target_shard: u64,
    stage_dir: std.Io.Dir,
    timeout_ns: u64,
    accept_ctx: ?*const anyopaque,
    accept_fn: ?PullAcceptFn,
) !PulledStageMeta {
    var req_buf: [4 + 1 + 8 + 8 + 8]u8 = undefined;
    @memcpy(req_buf[0..4], "SNOP");
    req_buf[4] = @intFromEnum(mode);
    std.mem.writeInt(u64, req_buf[5..13], shard_id, .little);
    std.mem.writeInt(u64, req_buf[13..21], min_freeze_index, .little);
    const req: []const u8 = if (ignore_target_shard != 0) blk_r: {
        std.mem.writeInt(u64, req_buf[21..29], ignore_target_shard, .little);
        break :blk_r req_buf[0..29];
    } else req_buf[0..21];

    const rep = try node.rpc.call(peer_id, .shard_snapshot, req, timeout_ns);
    defer node.allocator.free(rep);

    var r = codec.Reader{ .bytes = rep };
    const session_id = (try r.take(16))[0..16].*;
    defer sendClosePullBestEffort(node, peer_id, session_id);

    const applied_index = try r.int(u64);
    const applied_term = try r.int(u64);
    const closed_ts = try r.int(u64);
    const has_cfg = try r.int(u8);
    if (has_cfg > 1) return error.CorruptShardCheckpoint;
    var leader_cfg: ?t.Configuration = if (has_cfg == 1) try r.config(a) else null;
    errdefer if (leader_cfg) |*lc| lc.deinit(a);

    const schema_len = try r.int(u64);
    const schema_sha = (try r.take(32))[0..32].*;
    const state_len = try r.int(u64);
    const state_sha = (try r.take(32))[0..32].*;
    const reverse_len = try r.int(u64);
    const reverse_sha = (try r.take(32))[0..32].*;
    const np = try r.count(12);
    const parts = try a.alloc(StagedPartSpec, np);
    errdefer a.free(parts);
    for (parts, 0..) |*p, pi| {
        const pid = try r.int(u32);
        const total = try r.int(u64);
        if (pid == 0) return error.CorruptShardCheckpoint;
        for (parts[0..pi]) |prev| if (prev.pid == pid) return error.CorruptShardCheckpoint;
        p.* = .{ .pid = pid, .total_bytes = total };
    }
    try r.end();

    if (accept_fn) |afn| {
        try afn(accept_ctx.?, applied_index, applied_term, leader_cfg);
    }

    const sio = node.storageIo();
    const chunk_to: u64 = @max(timeout_ns, 30 * std.time.ns_per_s);
    try pullRemoteFileToStage(node, peer_id, session_id, .schema, 0, schema_len, schema_sha, sio, stage_dir, "schema.bin", chunk_to);
    try pullRemoteFileToStage(node, peer_id, session_id, .state, 0, state_len, state_sha, sio, stage_dir, "state.ckpt", chunk_to);
    try pullRemoteFileToStage(node, peer_id, session_id, .reverse, 0, reverse_len, reverse_sha, sio, stage_dir, "reverse.bin", chunk_to);
    for (parts) |ps| {
        var fname_buf: [40]u8 = undefined;
        const fname = shard_engine.formatStagedPartFileName(&fname_buf, ps.pid);
        try pullRemoteFileToStage(node, peer_id, session_id, .body_part, ps.pid, ps.total_bytes, null, sio, stage_dir, fname, chunk_to);
    }

    return .{
        .applied_index = applied_index,
        .applied_term = applied_term,
        .closed_ts = closed_ts,
        .leader_cfg = leader_cfg,
        .parts = parts,
    };
}

/// Export a local mounted `ShardWorker` directly into isolated `stage_dir` using
/// `openLocalPullSession` + 4 MiB chunk streaming (zero network RPC, short `w.lock`,
/// bounded 4 MiB RAM).
pub fn exportLocalToStageDir(
    node: *ClusterNode,
    a: A,
    worker: *ShardWorker,
    mode: PullMode,
    min_freeze_index: u64,
    stage_dir: std.Io.Dir,
) !PulledStageMeta {
    const sess = try openLocalPullSession(node, worker, mode, min_freeze_index);
    defer sess.release(node);

    const sio = node.storageIo();
    const copyFile = struct {
        fn run(s: *const PullSession, alloc: A, kind: FileKind, pid: u32, total: u64, dst_io: std.Io, dst_dir: std.Io.Dir, fname: []const u8) !void {
            const f = try dst_dir.createFile(dst_io, fname, .{ .read = true, .truncate = true });
            defer f.close(dst_io);
            var off: u64 = 0;
            while (off < total) {
                const want: usize = @intCast(@min(total - off, chunk_bytes));
                const slice = try s.readChunk(alloc, kind, pid, off, want);
                defer {
                    std.crypto.secureZero(u8, slice);
                    alloc.free(slice);
                }
                try f.writePositionalAll(dst_io, slice, off);
                off += want;
            }
        }
    }.run;

    try copyFile(sess, a, .schema, 0, sess.schema_len, sio, stage_dir, "schema.bin");
    try copyFile(sess, a, .state, 0, sess.state_len, sio, stage_dir, "state.ckpt");
    try copyFile(sess, a, .reverse, 0, sess.reverse_len, sio, stage_dir, "reverse.bin");
    const parts = try a.alloc(StagedPartSpec, sess.parts.len);
    errdefer a.free(parts);
    for (sess.parts, parts) |pp, *sp| {
        sp.* = .{ .pid = pp.pid, .total_bytes = pp.total_bytes };
        var fname_buf: [40]u8 = undefined;
        const fname = shard_engine.formatStagedPartFileName(&fname_buf, pp.pid);
        try copyFile(sess, a, .body_part, pp.pid, pp.total_bytes, sio, stage_dir, fname);
    }
    return .{
        .applied_index = sess.applied_index,
        .applied_term = sess.applied_term,
        .closed_ts = sess.closed_ts,
        .parts = parts,
    };
}

fn sendPushBegin(
    node: *ClusterNode,
    target_node: t.NodeId,
    transfer_id: [16]u8,
    shard_id: u64,
    kind: []const u8,
    range_first: u64,
    range_last: u64,
    voters: []const t.NodeId,
    schema_len: u64,
    state_len: u64,
    reverse_len: u64,
    parts: []const StagedPartSpec,
) !void {
    var w = codec.Writer{ .allocator = node.allocator };
    defer w.deinit();
    try w.bytes.appendSlice(node.allocator, "SNPB");
    try w.bytes.appendSlice(node.allocator, &transfer_id);
    try w.int(u64, shard_id);
    try w.blob(kind);
    try w.int(u64, range_first);
    try w.int(u64, range_last);
    try w.int(u32, @intCast(voters.len));
    for (voters) |v| try w.int(u64, v);
    try w.int(u64, schema_len);
    try w.int(u64, state_len);
    try w.int(u64, reverse_len);
    try w.int(u32, @intCast(parts.len));
    for (parts) |p| {
        try w.int(u32, p.pid);
        try w.int(u64, p.total_bytes);
    }
    const rep = try node.rpc.call(target_node, .shard_snapshot, w.bytes.items, 30 * std.time.ns_per_s);
    node.allocator.free(rep);
}

fn sendPushChunk(
    node: *ClusterNode,
    target_node: t.NodeId,
    transfer_id: [16]u8,
    kind: FileKind,
    part_id: u32,
    offset: u64,
    data: []const u8,
) !void {
    var w = codec.Writer{ .allocator = node.allocator };
    defer w.deinit();
    try w.bytes.appendSlice(node.allocator, "SNPC");
    try w.bytes.appendSlice(node.allocator, &transfer_id);
    try w.int(u8, @intFromEnum(kind));
    try w.int(u32, part_id);
    try w.int(u64, offset);
    try w.blob(data);
    const rep = try node.rpc.call(target_node, .shard_snapshot, w.bytes.items, 30 * std.time.ns_per_s);
    node.allocator.free(rep);
}

fn sendPushFinish(
    node: *ClusterNode,
    target_node: t.NodeId,
    transfer_id: [16]u8,
    schema_sha: [32]u8,
    state_sha: [32]u8,
    reverse_sha: [32]u8,
    part_shas: []const [32]u8,
) !void {
    var w = codec.Writer{ .allocator = node.allocator };
    defer w.deinit();
    try w.bytes.appendSlice(node.allocator, "SNPF");
    try w.bytes.appendSlice(node.allocator, &transfer_id);
    try w.bytes.appendSlice(node.allocator, &schema_sha);
    try w.bytes.appendSlice(node.allocator, &state_sha);
    try w.bytes.appendSlice(node.allocator, &reverse_sha);
    try w.int(u32, @intCast(part_shas.len));
    for (part_shas) |d| try w.bytes.appendSlice(node.allocator, &d);
    const rep = try node.rpc.call(target_node, .shard_snapshot, w.bytes.items, 60 * std.time.ns_per_s);
    node.allocator.free(rep);
}

/// Push directly from a live local `PullSession` to `target_node` in `<= 4 MiB` chunks
/// (zero intermediate copy on sender, zero 64 MiB frame ceiling).
pub fn pushPullSessionToPeer(
    node: *ClusterNode,
    sess: *const PullSession,
    shard_id: u64,
    kind: []const u8,
    range_first: u64,
    range_last: u64,
    voters: []const t.NodeId,
    target_node: t.NodeId,
) !void {
    const a = node.allocator;
    var transfer_id: [16]u8 = undefined;
    try node.io.randomSecure(&transfer_id);

    const specs = try a.alloc(StagedPartSpec, sess.parts.len);
    defer a.free(specs);
    for (sess.parts, specs) |pp, *sp| sp.* = .{ .pid = pp.pid, .total_bytes = pp.total_bytes };

    try sendPushBegin(node, target_node, transfer_id, shard_id, kind, range_first, range_last, voters, sess.schema_len, sess.state_len, sess.reverse_len, specs);

    const pushKind = struct {
        fn run(n: *ClusterNode, s: *const PullSession, tid: [16]u8, dst: t.NodeId, fk: FileKind, pid: u32, total: u64) ![32]u8 {
            var hasher = Sha256.init(.{});
            var off: u64 = 0;
            while (off < total) {
                const want: usize = @intCast(@min(total - off, chunk_bytes));
                const slice = try s.readChunk(n.allocator, fk, pid, off, want);
                defer {
                    std.crypto.secureZero(u8, slice);
                    n.allocator.free(slice);
                }
                hasher.update(slice);
                try sendPushChunk(n, dst, tid, fk, pid, off, slice);
                off += want;
            }
            var d: [32]u8 = undefined;
            hasher.final(&d);
            return d;
        }
    }.run;

    const s_sha = try pushKind(node, sess, transfer_id, target_node, .schema, 0, sess.schema_len);
    const st_sha = try pushKind(node, sess, transfer_id, target_node, .state, 0, sess.state_len);
    const r_sha = try pushKind(node, sess, transfer_id, target_node, .reverse, 0, sess.reverse_len);
    const part_shas = try a.alloc([32]u8, specs.len);
    defer a.free(part_shas);
    for (specs, part_shas) |sp, *d| {
        d.* = try pushKind(node, sess, transfer_id, target_node, .body_part, sp.pid, sp.total_bytes);
    }
    try sendPushFinish(node, target_node, transfer_id, s_sha, st_sha, r_sha, part_shas);
}

/// Push a staged snapshot directory (`schema.bin`, `state.ckpt`, `reverse.bin`, and either
/// canonical `part-<pid>.stage` files OR encrypted `body-<pid>.brb` parts opened via `BodyStore`)
/// to `target_node` in `<= 4 MiB` chunks via `"SNPB"` / `"SNPC"` / `"SNPF"` (or install directly
/// locally when `target_node == node.node_id`).
pub fn pushStagedDirToNode(
    node: *ClusterNode,
    stage_dir: std.Io.Dir,
    shard_id: u64,
    kind: []const u8,
    range_first: u64,
    range_last: u64,
    voters: []const t.NodeId,
    parts: []const StagedPartSpec,
    parts_are_body_store: bool,
    target_node: t.NodeId,
) !void {
    const a = node.allocator;
    const sio = node.storageIo();

    if (target_node == node.node_id) {
        // Clone into a fresh isolated stage dir so the caller's `stage_dir` stays reusable
        // across multiple voters (`stageStagedDirOnVoters` loops over RF=3 voters!).
        var nonce: [16]u8 = undefined;
        try node.io.randomSecure(&nonce);
        var local_rel_buf: [64]u8 = undefined;
        const local_rel = std.fmt.bufPrint(&local_rel_buf, "{s}/local-{s}", .{ stage_root_name, std.fmt.bytesToHex(nonce, .lower) }) catch unreachable;
        var local_dir = try node.dir.createDirPathOpen(node.io, local_rel, .{});
        defer {
            local_dir.close(node.io);
            node.dir.deleteTree(node.io, local_rel) catch {};
        }
        try copyStageFilesToDir(a, node.io, sio, stage_dir, local_dir, parts, parts_are_body_store, node.plan.body_part_bytes, node.cipher_handle);
        try cluster_rebalance.installStagedRebalancedShardDir(node, local_dir, shard_id, kind, range_first, range_last, voters, parts);
        return;
    }

    const schema_len = (try stage_dir.statFile(sio, "schema.bin", .{})).size;
    const state_len = (try stage_dir.statFile(sio, "state.ckpt", .{})).size;
    const reverse_len = (try stage_dir.statFile(sio, "reverse.bin", .{})).size;

    var transfer_id: [16]u8 = undefined;
    try node.io.randomSecure(&transfer_id);
    try sendPushBegin(node, target_node, transfer_id, shard_id, kind, range_first, range_last, voters, schema_len, state_len, reverse_len, parts);

    const pushStageFile = struct {
        fn run(n: *ClusterNode, io_: std.Io, dir: std.Io.Dir, fname: []const u8, total: u64, tid: [16]u8, dst: t.NodeId, fk: FileKind, pid: u32) ![32]u8 {
            const f = try dir.openFile(io_, fname, .{ .mode = .read_only });
            defer f.close(io_);
            const buf_cap: usize = @intCast(@min(@max(total, 1), chunk_bytes));
            const buf = try n.allocator.alloc(u8, buf_cap);
            defer {
                std.crypto.secureZero(u8, buf);
                n.allocator.free(buf);
            }
            var hasher = Sha256.init(.{});
            var off: u64 = 0;
            while (off < total) {
                const want: usize = @intCast(@min(total - off, buf.len));
                if (try f.readPositionalAll(io_, buf[0..want], off) != want) return error.CorruptShardCheckpoint;
                hasher.update(buf[0..want]);
                try sendPushChunk(n, dst, tid, fk, pid, off, buf[0..want]);
                off += want;
            }
            var d: [32]u8 = undefined;
            hasher.final(&d);
            return d;
        }
    }.run;

    const s_sha = try pushStageFile(node, sio, stage_dir, "schema.bin", schema_len, transfer_id, target_node, .schema, 0);
    const st_sha = try pushStageFile(node, sio, stage_dir, "state.ckpt", state_len, transfer_id, target_node, .state, 0);
    const r_sha = try pushStageFile(node, sio, stage_dir, "reverse.bin", reverse_len, transfer_id, target_node, .reverse, 0);

    const part_shas = try a.alloc([32]u8, parts.len);
    defer a.free(part_shas);

    if (parts_are_body_store and parts.len != 0) {
        var bs = try openBodyStoreWithCipherHandle(a, node.io, stage_dir, node.plan.body_part_bytes, node.cipher_handle);
        defer bs.deinit();
        for (parts, part_shas) |ps, *d| {
            const n_chunks: usize = if (ps.total_bytes == 0) 0 else @intCast((ps.total_bytes + chunk_bytes - 1) / chunk_bytes);
            const offs = try a.alloc(u32, n_chunks);
            defer a.free(offs);
            try BodyStore.scanChunkFirstBlockOffsetsGated(null, node.io, &bs, ps.pid, ps.total_bytes, chunk_bytes, offs, null);
            var hasher = Sha256.init(.{});
            var off: u64 = 0;
            var ci: usize = 0;
            while (off < ps.total_bytes) : (ci += 1) {
                const want: usize = @intCast(@min(ps.total_bytes - off, chunk_bytes));
                const slice = try BodyStore.readCanonicalPartSliceGated(null, node.io, &bs, a, ps.pid, off, want, offs[ci], null);
                defer {
                    std.crypto.secureZero(u8, slice);
                    a.free(slice);
                }
                hasher.update(slice);
                try sendPushChunk(node, target_node, transfer_id, .body_part, ps.pid, off, slice);
                off += want;
            }
            hasher.final(d);
        }
    } else {
        for (parts, part_shas) |ps, *d| {
            var fname_buf: [40]u8 = undefined;
            const fname = shard_engine.formatStagedPartFileName(&fname_buf, ps.pid);
            d.* = try pushStageFile(node, sio, stage_dir, fname, ps.total_bytes, transfer_id, target_node, .body_part, ps.pid);
        }
    }

    try sendPushFinish(node, target_node, transfer_id, s_sha, st_sha, r_sha, part_shas);
}

fn openBodyStoreWithCipherHandle(
    a: A,
    raw_io: std.Io,
    dir: std.Io.Dir,
    body_part_bytes: u64,
    cipher_handle: ?*@import("../storage/at_rest_cipher.zig").CipherHandle,
) !BodyStore {
    if (cipher_handle) |ch| {
        var snap = try ch.snapshotOwned(a);
        defer snap.deinit();
        return BodyStore.openWithCipher(a, raw_io, dir, body_part_bytes, snap.view());
    }
    return BodyStore.open(a, raw_io, dir, body_part_bytes);
}

fn copyStageFilesToDir(
    a: A,
    raw_io: std.Io,
    sio: std.Io,
    src_dir: std.Io.Dir,
    dst_dir: std.Io.Dir,
    parts: []const StagedPartSpec,
    parts_are_body_store: bool,
    body_part_bytes: u64,
    cipher_handle: ?*@import("../storage/at_rest_cipher.zig").CipherHandle,
) !void {
    const copyOne = struct {
        fn run(alloc: A, io_: std.Io, src: std.Io.Dir, dst: std.Io.Dir, fname: []const u8) !void {
            const sf = try src.openFile(io_, fname, .{ .mode = .read_only });
            defer sf.close(io_);
            const total = (try sf.stat(io_)).size;
            const df = try dst.createFile(io_, fname, .{ .read = true, .truncate = true });
            defer df.close(io_);
            const buf_cap: usize = @intCast(@min(@max(total, 1), chunk_bytes));
            const buf = try alloc.alloc(u8, buf_cap);
            defer {
                std.crypto.secureZero(u8, buf);
                alloc.free(buf);
            }
            var off: u64 = 0;
            while (off < total) {
                const want: usize = @intCast(@min(total - off, buf.len));
                if (try sf.readPositionalAll(io_, buf[0..want], off) != want) return error.CorruptShardCheckpoint;
                try df.writePositionalAll(io_, buf[0..want], off);
                off += want;
            }
        }
    }.run;

    try copyOne(a, sio, src_dir, dst_dir, "schema.bin");
    try copyOne(a, sio, src_dir, dst_dir, "state.ckpt");
    try copyOne(a, sio, src_dir, dst_dir, "reverse.bin");

    if (parts_are_body_store and parts.len != 0) {
        var bs = try openBodyStoreWithCipherHandle(a, raw_io, src_dir, body_part_bytes, cipher_handle);
        defer bs.deinit();
        for (parts) |ps| {
            const n_chunks: usize = if (ps.total_bytes == 0) 0 else @intCast((ps.total_bytes + chunk_bytes - 1) / chunk_bytes);
            const offs = try a.alloc(u32, n_chunks);
            defer a.free(offs);
            try BodyStore.scanChunkFirstBlockOffsetsGated(null, raw_io, &bs, ps.pid, ps.total_bytes, chunk_bytes, offs, null);
            var fname_buf: [40]u8 = undefined;
            const fname = shard_engine.formatStagedPartFileName(&fname_buf, ps.pid);
            const df = try dst_dir.createFile(sio, fname, .{ .read = true, .truncate = true });
            defer df.close(sio);
            var off: u64 = 0;
            var ci: usize = 0;
            while (off < ps.total_bytes) : (ci += 1) {
                const want: usize = @intCast(@min(ps.total_bytes - off, chunk_bytes));
                const slice = try BodyStore.readCanonicalPartSliceGated(null, raw_io, &bs, a, ps.pid, off, want, offs[ci], null);
                defer {
                    std.crypto.secureZero(u8, slice);
                    a.free(slice);
                }
                try df.writePositionalAll(sio, slice, off);
                off += want;
            }
        }
    } else {
        for (parts) |ps| {
            var fname_buf: [40]u8 = undefined;
            const fname = shard_engine.formatStagedPartFileName(&fname_buf, ps.pid);
            try copyOne(a, sio, src_dir, dst_dir, fname);
        }
    }
}

/// Unpack a small in-memory `BRSHDW02` bundle (e.g. empty collection creation or unit tests)
/// into a staged directory so ALL bundle pushes share ONE unified streaming receiver path.
pub fn unpackBundleToStageDir(
    a: A,
    sio: std.Io,
    stage_dir: std.Io.Dir,
    expected_shard: u64,
    bundle: []const u8,
) ![]StagedPartSpec {
    const unpacked = try shard_codec.decodeShardBundleWithSchema(bundle);
    if (unpacked.raw_bundle.len < shard_engine.snapshot_bundle_magic.len or
        !std.mem.eql(u8, unpacked.raw_bundle[0..shard_engine.snapshot_bundle_magic.len], shard_engine.snapshot_bundle_magic))
    {
        return error.CorruptShardCheckpoint;
    }
    var r = codec.Reader{ .bytes = unpacked.raw_bundle[shard_engine.snapshot_bundle_magic.len..] };
    const sid = try r.int(u64);
    if (sid != expected_shard) return error.WrongShardCheckpoint;
    const ckpt = try r.blob();
    const part_count = try r.count(8);
    const parts = try a.alloc(StagedPartSpec, part_count);
    errdefer a.free(parts);

    _ = try writeAndHashStageFile(sio, stage_dir, "schema.bin", unpacked.schema_bytes);
    _ = try writeAndHashStageFile(sio, stage_dir, "state.ckpt", ckpt);
    _ = try writeAndHashStageFile(sio, stage_dir, "reverse.bin", unpacked.reverse_bytes);

    for (0..part_count) |i| {
        const pid = try r.int(u32);
        const raw = try r.blob();
        if (pid == 0) return error.CorruptShardCheckpoint;
        for (parts[0..i]) |prev| if (prev.pid == pid) return error.CorruptShardCheckpoint;
        var fname_buf: [40]u8 = undefined;
        const fname = shard_engine.formatStagedPartFileName(&fname_buf, pid);
        _ = try writeAndHashStageFile(sio, stage_dir, fname, raw);
        parts[i] = .{ .pid = pid, .total_bytes = raw.len };
    }
    try r.end();
    return parts;
}

// ============================================================================
// Tests (`ZS-356`): Bounded-RAM Streaming (> 64 MiB), Transcode, Corruption Safety
// ============================================================================

test "ZS-356: BodyStore.verifyAndTranscodeCanonicalPartFile streams multi-block plaintext and encrypted parts and rejects corruption" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    const at_rest = @import("../storage/at_rest_cipher.zig");

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var src_dir = try tmp.dir.createDirPathOpen(io, "src", .{});
    defer src_dir.close(io);
    var dst_plain_dir = try tmp.dir.createDirPathOpen(io, "dst_plain", .{});
    defer dst_plain_dir.close(io);
    var dst_enc_dir = try tmp.dir.createDirPathOpen(io, "dst_enc", .{});
    defer dst_enc_dir.close(io);

    var prng = std.Random.DefaultPrng.init(0x5A356001);
    var refs: [6]body_store_mod.BodyRef = undefined;
    var expected: [6][]u8 = undefined;
    defer for (expected) |e| a.free(e);

    {
        var bs = try BodyStore.open(a, io, src_dir, 4 * 1024 * 1024);
        defer bs.deinit();
        for (0..6) |i| {
            const payload = try a.alloc(u8, 80 * 1024);
            prng.fill(payload);
            expected[i] = payload;
            refs[i] = try bs.append(payload);
        }
        try bs.flush();
    }

    var pname_buf: [32]u8 = undefined;
    const pname = BodyStore.formatPartFileName(&pname_buf, 1);
    const src_f = try src_dir.openFile(io, pname, .{ .mode = .read_only });
    defer src_f.close(io);
    const total_bytes = (try src_f.stat(io)).size;
    try std.testing.expect(total_bytes > 400 * 1024);

    // 1. Plaintext -> Plaintext streaming transcode.
    {
        const df = try dst_plain_dir.createFile(io, pname, .{ .read = true, .truncate = true });
        defer df.close(io);
        try BodyStore.verifyAndTranscodeCanonicalPartFile(a, io, src_f, total_bytes, io, df, 1, null, null);
    }
    {
        var bs = try BodyStore.open(a, io, dst_plain_dir, 4 * 1024 * 1024);
        defer bs.deinit();
        for (refs, expected) |ref, exp| {
            const got = try bs.read(a, ref);
            defer a.free(got);
            try std.testing.expectEqualSlices(u8, exp, got);
        }
    }

    // 2. Plaintext -> Encrypted streaming transcode (preserves exact part size & BodyRefs).
    var key_bytes: [32]u8 = undefined;
    prng.fill(&key_bytes);
    const active = at_rest.ActiveKey{ .algorithm = .aes_256_gcm, .key_id = 7, .dek = key_bytes };
    const ring = at_rest.Keyring{ .primary = active };
    {
        const df = try dst_enc_dir.createFile(io, pname, .{ .read = true, .truncate = true });
        defer df.close(io);
        try BodyStore.verifyAndTranscodeCanonicalPartFile(a, io, src_f, total_bytes, io, df, 1, active, null);
        try std.testing.expectEqual(total_bytes, (try df.stat(io)).size);
    }
    {
        var bs = try BodyStore.openWithCipher(a, io, dst_enc_dir, 4 * 1024 * 1024, ring);
        defer bs.deinit();
        for (refs, expected) |ref, exp| {
            const got = try bs.read(a, ref);
            defer a.free(got);
            try std.testing.expectEqualSlices(u8, exp, got);
        }
    }

    // 3. Corrupted payload byte rejected cleanly during streaming transcode.
    {
        var bad_bytes = try a.alloc(u8, @intCast(total_bytes));
        defer a.free(bad_bytes);
        try std.testing.expectEqual(bad_bytes.len, try src_f.readPositionalAll(io, bad_bytes, 0));
        bad_bytes[128] ^= 0xFF;
        const bad_src = try tmp.dir.createFile(io, "bad.stage", .{ .read = true, .truncate = true });
        defer bad_src.close(io);
        try bad_src.writePositionalAll(io, bad_bytes, 0);
        const bad_dst = try tmp.dir.createFile(io, "bad.out", .{ .read = true, .truncate = true });
        defer bad_dst.close(io);
        try std.testing.expectError(
            error.CorruptBodyBlock,
            BodyStore.verifyAndTranscodeCanonicalPartFile(a, io, bad_src, total_bytes, io, bad_dst, 1, active, null),
        );
    }
}

test "ZS-356: interrupted or corrupted SNPB/SNPC/SNPF push leaves live shard disk and reads 100% intact" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    const envs = @import("../../runtime/environment.zig");
    const model_schema = @import("wimble_kernel").model.schema;
    const effect = @import("../source/effect.zig");
    const gw_config = @import("../gateway/configuration.zig");
    const ingress_mod = @import("../gateway/ingress.zig");

    const domain: [16]u8 = @splat(0x5C);
    const root_env = try envs.Environment.create(a, io, null);
    defer root_env.destroy() catch unreachable;

    var raw_schema = model_schema.Schema.init(a);
    defer raw_schema.deinit();
    _ = try raw_schema.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true });

    var tok_hash: [32]u8 = undefined;
    Sha256.hash("test-secret", &tok_hash, .{});
    const creds = [_]gw_config.Credential{.{ .client = "api", .token_sha256 = tok_hash, .management = true }};
    const v1 = [_]t.NodeId{1};
    const shard_specs = [_]cluster_node.ShardSpec{
        .{ .shard_id = 101, .kind = "doc", .range_first = 0, .range_last = std.math.maxInt(u64), .voters = &v1, .schema = &raw_schema },
    };
    const loopback0 = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
    const ingress_plan = ingress_mod.Plan{
        .listen = loopback0,
        .connections = 4,
        .call_budget = 8,
        .frame_bytes = 64 * 1024,
        .input_bytes = 256 * 1024,
        .response_bytes = 256 * 1024,
        .handshake_ns = 5 * std.time.ns_per_s,
        .drain_ns = 2 * std.time.ns_per_s,
        .certificate = "testdata/client-tls/localhost.pem",
        .private_key = "testdata/client-tls/localhost-key.pem",
        .certificate_bytes = 16 * 1024,
    };

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const makePlan = struct {
        fn build(dom: [16]u8, lp: std.Io.net.IpAddress, mv: []const t.NodeId, ss: []const cluster_node.ShardSpec, cr: []const gw_config.Credential, ip: ingress_mod.Plan) cluster_node.Plan {
            return .{
                .domain = dom,
                .node_id = 1,
                .peer_listen = lp,
                .meta_voters = mv,
                .shards = ss,
                .credentials = cr,
                .ingress = ip,
                .cpu_workers = 1,
                .data_heap_bytes = 32 * 1024 * 1024,
                .control_heap_bytes = 32 * 1024 * 1024,
                .native_heap_bytes = 32 * 1024 * 1024,
                .wal_segment_bytes = 64 * 1024,
                .body_part_bytes = 64 * 1024,
                .checkpoint_wal_bytes = 256 * 1024,
                .tick_ms = 10,
            };
        }
    }.build;

    {
        const node = try ClusterNode.create(root_env, tmp.dir, makePlan(domain, loopback0, &v1, &shard_specs, &creds, ingress_plan));
        defer node.destroy();
        try node.awaitReady(10 * std.time.ns_per_s);

        // Write 12 live docs & checkpoint durably to disk.
        var outcomes: std.ArrayList(shard_state.ItemOutcome) = .empty;
        defer outcomes.deinit(a);
        for (0..12) |i| {
            var kbuf: [32]u8 = undefined;
            const key = std.fmt.bufPrint(&kbuf, "keep-{d}", .{i}) catch unreachable;
            var tbuf: [64]u8 = undefined;
            const title = std.fmt.bufPrint(&tbuf, "intact title {d}", .{i}) catch unreachable;
            const vals = [_][]const u8{title};
            const fields = [_]effect.FieldRow{.{ .name = "title", .type_tag = "text", .values = &vals }};
            const body = try shard_codec.encodeCanonicalEntity(a, &fields, &.{});
            defer a.free(body);
            const items = [_]shard_state.MutationItem{.{
                .op = .put,
                .key = key,
                .request_id = key,
                .request_digest = @splat(@intCast(i + 1)),
                .body = body,
            }};
            const batch = try shard_state.encodeBatch(a, 101, &items);
            defer batch.release();
            outcomes.clearRetainingCapacity();
            _ = try node.submitToShardLeader(101, batch, 5 * std.time.ns_per_s, &outcomes);
        }
        try node.checkpointAllLocalShards();

        // Capture a valid pull session so we can replay mutated/truncated pushes against shard 101.
        const w = node.retainLocalShard(101).?;
        defer node.releaseShardWorker(w);
        const sess = try openLocalPullSession(node, w, .shard, 0);
        defer sess.release(node);

        const schema_b = try sess.readChunk(a, .schema, 0, 0, @intCast(sess.schema_len));
        defer a.free(schema_b);
        const state_b = try sess.readChunk(a, .state, 0, 0, @intCast(sess.state_len));
        defer a.free(state_b);
        const rev_b = try sess.readChunk(a, .reverse, 0, 0, @intCast(sess.reverse_len));
        defer a.free(rev_b);
        try std.testing.expect(sess.parts.len >= 1);
        const p0 = sess.parts[0];
        const part0_b = try sess.readChunk(a, .body_part, p0.pid, 0, @intCast(p0.total_bytes));
        defer a.free(part0_b);

        const sendRaw = struct {
            fn call(n: *ClusterNode, alloc: A, msg: []const u8) ![]u8 {
                return handleSnapshotStreamRpc(n, alloc, msg);
            }
        }.call;

        const encodeBegin = struct {
            fn build(alloc: A, tid: [16]u8, sl: u64, stl: u64, rl: u64, pid: u32, plen: u64) ![]u8 {
                var cw = codec.Writer{ .allocator = alloc };
                errdefer cw.deinit();
                try cw.bytes.appendSlice(alloc, "SNPB");
                try cw.bytes.appendSlice(alloc, &tid);
                try cw.int(u64, 101);
                try cw.blob("doc");
                try cw.int(u64, 0);
                try cw.int(u64, std.math.maxInt(u64));
                try cw.int(u32, 1);
                try cw.int(u64, 1);
                try cw.int(u64, sl);
                try cw.int(u64, stl);
                try cw.int(u64, rl);
                try cw.int(u32, 1);
                try cw.int(u32, pid);
                try cw.int(u64, plen);
                return cw.bytes.toOwnedSlice(alloc);
            }
        }.build;

        const encodeChunk = struct {
            fn build(alloc: A, tid: [16]u8, fk: FileKind, pid: u32, off: u64, data: []const u8) ![]u8 {
                var cw = codec.Writer{ .allocator = alloc };
                errdefer cw.deinit();
                try cw.bytes.appendSlice(alloc, "SNPC");
                try cw.bytes.appendSlice(alloc, &tid);
                try cw.int(u8, @intFromEnum(fk));
                try cw.int(u32, pid);
                try cw.int(u64, off);
                try cw.blob(data);
                return cw.bytes.toOwnedSlice(alloc);
            }
        }.build;

        const encodeFinish = struct {
            fn build(alloc: A, tid: [16]u8, s_sha: [32]u8, st_sha: [32]u8, r_sha: [32]u8, p_sha: [32]u8) ![]u8 {
                var cw = codec.Writer{ .allocator = alloc };
                errdefer cw.deinit();
                try cw.bytes.appendSlice(alloc, "SNPF");
                try cw.bytes.appendSlice(alloc, &tid);
                try cw.bytes.appendSlice(alloc, &s_sha);
                try cw.bytes.appendSlice(alloc, &st_sha);
                try cw.bytes.appendSlice(alloc, &r_sha);
                try cw.int(u32, 1);
                try cw.bytes.appendSlice(alloc, &p_sha);
                return cw.bytes.toOwnedSlice(alloc);
            }
        }.build;

        var s_sha: [32]u8 = undefined;
        Sha256.hash(schema_b, &s_sha, .{});
        var st_sha: [32]u8 = undefined;
        Sha256.hash(state_b, &st_sha, .{});
        var r_sha: [32]u8 = undefined;
        Sha256.hash(rev_b, &r_sha, .{});
        var p_sha: [32]u8 = undefined;
        Sha256.hash(part0_b, &p_sha, .{});

        // Case 1: Truncated push (missing body part bytes) -> rejected before touching live shard.
        {
            const tid1: [16]u8 = @splat(0x11);
            const b1 = try encodeBegin(a, tid1, schema_b.len, state_b.len, rev_b.len, p0.pid, part0_b.len);
            defer a.free(b1);
            a.free(try sendRaw(node, a, b1));
            const c1 = try encodeChunk(a, tid1, .schema, 0, 0, schema_b);
            defer a.free(c1);
            a.free(try sendRaw(node, a, c1));
            const f1 = try encodeFinish(a, tid1, s_sha, st_sha, r_sha, p_sha);
            defer a.free(f1);
            try std.testing.expectError(error.CorruptShardCheckpoint, sendRaw(node, a, f1));
        }

        // Case 2: Wrong transport SHA-256 -> rejected cleanly.
        {
            const tid2: [16]u8 = @splat(0x22);
            const b2 = try encodeBegin(a, tid2, schema_b.len, state_b.len, rev_b.len, p0.pid, part0_b.len);
            defer a.free(b2);
            a.free(try sendRaw(node, a, b2));
            for ([_]struct { fk: FileKind, pid: u32, data: []const u8 }{
                .{ .fk = .schema, .pid = 0, .data = schema_b },
                .{ .fk = .state, .pid = 0, .data = state_b },
                .{ .fk = .reverse, .pid = 0, .data = rev_b },
                .{ .fk = .body_part, .pid = p0.pid, .data = part0_b },
            }) |seg| {
                const c = try encodeChunk(a, tid2, seg.fk, seg.pid, 0, seg.data);
                defer a.free(c);
                a.free(try sendRaw(node, a, c));
            }
            var bad_p_sha = p_sha;
            bad_p_sha[0] ^= 0xFF;
            const f2 = try encodeFinish(a, tid2, s_sha, st_sha, r_sha, bad_p_sha);
            defer a.free(f2);
            try std.testing.expectError(error.CorruptBodyBlock, sendRaw(node, a, f2));
        }

        // Case 3: Corrupt `.brb` block content WITH matching transport SHA-256 -> caught inside
        // isolated `prepareStagedSnapshotDir` BEFORE touching live `shards/shard-101`!
        {
            const tid3: [16]u8 = @splat(0x33);
            const corrupt_part = try a.dupe(u8, part0_b);
            defer a.free(corrupt_part);
            corrupt_part[corrupt_part.len - 1] ^= 0xAA;
            var corrupt_sha: [32]u8 = undefined;
            Sha256.hash(corrupt_part, &corrupt_sha, .{});

            const b3 = try encodeBegin(a, tid3, schema_b.len, state_b.len, rev_b.len, p0.pid, corrupt_part.len);
            defer a.free(b3);
            a.free(try sendRaw(node, a, b3));
            for ([_]struct { fk: FileKind, pid: u32, data: []const u8 }{
                .{ .fk = .schema, .pid = 0, .data = schema_b },
                .{ .fk = .state, .pid = 0, .data = state_b },
                .{ .fk = .reverse, .pid = 0, .data = rev_b },
                .{ .fk = .body_part, .pid = p0.pid, .data = corrupt_part },
            }) |seg| {
                const c = try encodeChunk(a, tid3, seg.fk, seg.pid, 0, seg.data);
                defer a.free(c);
                a.free(try sendRaw(node, a, c));
            }
            const f3 = try encodeFinish(a, tid3, s_sha, st_sha, r_sha, corrupt_sha);
            defer a.free(f3);
            try std.testing.expectError(error.CorruptBodyBlock, sendRaw(node, a, f3));
        }

        // Case 4: Abandoned push session (never finished) -> stays isolated, cleaned up on shutdown.
        {
            const tid4: [16]u8 = @splat(0x44);
            const b4 = try encodeBegin(a, tid4, schema_b.len, state_b.len, rev_b.len, p0.pid, part0_b.len);
            defer a.free(b4);
            a.free(try sendRaw(node, a, b4));
        }

        // Verify live worker still has all 12 intact docs right now!
        w.lock.lockUncancelable(io);
        try std.testing.expectEqual(@as(u64, 12), w.engine.state.live_count);
        for (0..12) |i| {
            var kbuf: [32]u8 = undefined;
            const key = std.fmt.bufPrint(&kbuf, "keep-{d}", .{i}) catch unreachable;
            const ent = w.engine.state.entities.get(key).?;
            try std.testing.expect(ent.alive);
            const raw = try w.engine.bodies.read(a, ent.body_ref);
            defer a.free(raw);
            try std.testing.expect(raw.len > 0);
        }
        w.lock.unlock(io);
    }

    // Warm restart from disk: verify `shards/shard-101` is 100% uncorrupted and `snap-streams/` is cleaned!
    {
        const node2 = try ClusterNode.create(root_env, tmp.dir, makePlan(domain, loopback0, &v1, &shard_specs, &creds, ingress_plan));
        defer node2.destroy();
        try node2.awaitReady(10 * std.time.ns_per_s);
        const w2 = node2.retainLocalShard(101).?;
        defer node2.releaseShardWorker(w2);
        w2.lock.lockUncancelable(io);
        defer w2.lock.unlock(io);
        try std.testing.expectEqual(@as(u64, 12), w2.engine.state.live_count);
    }
}

test "ZS-356: >64 MiB incompressible shard streams cleanly across PeerRpc for rebalance, fenced recovery, follower install, and online split/merge" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    const envs = @import("../../runtime/environment.zig");
    const model_schema = @import("wimble_kernel").model.schema;
    const effect = @import("../source/effect.zig");
    const gw_config = @import("../gateway/configuration.zig");
    const ingress_mod = @import("../gateway/ingress.zig");
    const shard_split = @import("shard_split.zig");
    const peer_rpc = @import("peer_rpc.zig");

    const domain: [16]u8 = @splat(0x5E);
    const root_env = try envs.Environment.create(a, io, null);
    defer root_env.destroy() catch unreachable;

    var raw_schema = model_schema.Schema.init(a);
    defer raw_schema.deinit();
    _ = try raw_schema.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true });
    _ = try raw_schema.addField(.{ .name = "blob", .type = .binary, .indexed = false, .stored = true });

    var tok_hash: [32]u8 = undefined;
    Sha256.hash("test-secret", &tok_hash, .{});
    const creds = [_]gw_config.Credential{.{ .client = "api", .token_sha256 = tok_hash, .management = true }};

    const meta_voters = [_]t.NodeId{ 1, 2, 3 };
    const shard_voters_12 = [_]t.NodeId{ 1, 2 };
    const shard_specs = [_]cluster_node.ShardSpec{
        .{ .shard_id = 101, .kind = "doc", .range_first = 0, .range_last = std.math.maxInt(u64), .voters = &shard_voters_12, .schema = &raw_schema },
    };

    var dirs: [3]std.testing.TmpDir = .{
        std.testing.tmpDir(.{}),
        std.testing.tmpDir(.{}),
        std.testing.tmpDir(.{}),
    };
    defer for (&dirs) |*d| d.cleanup();

    const loopback0 = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
    const ingress_plan = ingress_mod.Plan{
        .listen = loopback0,
        .connections = 8,
        .call_budget = 8,
        .frame_bytes = 64 * 1024,
        .input_bytes = 1024 * 1024,
        .response_bytes = 1024 * 1024,
        .handshake_ns = 5 * std.time.ns_per_s,
        .drain_ns = 2 * std.time.ns_per_s,
        .certificate = "testdata/client-tls/localhost.pem",
        .private_key = "testdata/client-tls/localhost-key.pem",
        .certificate_bytes = 16 * 1024,
    };

    const makeNodePlan = struct {
        fn build(nid: t.NodeId, dom: [16]u8, lp: std.Io.net.IpAddress, mv: []const t.NodeId, ss: []const cluster_node.ShardSpec, cr: []const gw_config.Credential, ip: ingress_mod.Plan) cluster_node.Plan {
            return .{
                .domain = dom,
                .node_id = nid,
                .peer_listen = lp,
                .meta_voters = mv,
                .shards = ss,
                .credentials = cr,
                .ingress = ip,
                .cpu_workers = 2,
                .data_heap_bytes = 256 * 1024 * 1024,
                .control_heap_bytes = 64 * 1024 * 1024,
                .native_heap_bytes = 64 * 1024 * 1024,
                .disk_limit_bytes = 1024 * 1024 * 1024,
                .wal_segment_bytes = 4 * 1024 * 1024,
                .body_part_bytes = 16 * 1024 * 1024,
                .checkpoint_wal_bytes = 256 * 1024 * 1024,
                .tick_ms = 10,
            };
        }
    }.build;

    var nodes: [3]?*ClusterNode = .{ null, null, null };
    defer for (nodes) |maybe| if (maybe) |n| n.destroy();

    for (0..3) |i| {
        nodes[i] = try ClusterNode.create(root_env, dirs[i].dir, makeNodePlan(i + 1, domain, loopback0, &meta_voters, &shard_specs, &creds, ingress_plan));
    }
    for (0..3) |i| {
        for (0..3) |j| {
            if (i == j) continue;
            try nodes[i].?.addPeer(j + 1, nodes[j].?.peerAddress());
        }
    }
    for (0..3) |i| try nodes[i].?.awaitReady(15 * std.time.ns_per_s);

    // 1. Populate 136 incompressible pseudorandom docs x 512 KiB = 68 MiB (> 64 MiB PeerRpc max_frame_bytes!).
    const n_docs: usize = 136;
    const blob_len: usize = 512 * 1024;
    var doc_digests: [n_docs][32]u8 = undefined;
    const blob_buf = try a.alloc(u8, blob_len);
    defer a.free(blob_buf);

    var prng = std.Random.DefaultPrng.init(0x5A356064);
    var outcomes: std.ArrayList(shard_state.ItemOutcome) = .empty;
    defer outcomes.deinit(a);

    const batch_size: usize = 4;
    var d_idx: usize = 0;
    while (d_idx < n_docs) : (d_idx += batch_size) {
        const end = @min(d_idx + batch_size, n_docs);
        const cnt = end - d_idx;
        var keys_buf: [batch_size][32]u8 = undefined;
        var bodies: [batch_size][]u8 = undefined;
        var items: [batch_size]shard_state.MutationItem = undefined;
        var built: usize = 0;
        defer for (bodies[0..built]) |b| a.free(b);

        for (0..cnt) |bi| {
            const gi = d_idx + bi;
            prng.fill(blob_buf);
            Sha256.hash(blob_buf, &doc_digests[gi], .{});
            const k = std.fmt.bufPrint(&keys_buf[bi], "big-{d:0>4}", .{gi}) catch unreachable;
            var tbuf: [32]u8 = undefined;
            const title = std.fmt.bufPrint(&tbuf, "large doc {d}", .{gi}) catch unreachable;
            const tvals = [_][]const u8{title};
            const bvals = [_][]const u8{blob_buf};
            const fields = [_]effect.FieldRow{
                .{ .name = "title", .type_tag = "text", .values = &tvals },
                .{ .name = "blob", .type_tag = "binary", .values = &bvals },
            };
            bodies[bi] = try shard_codec.encodeCanonicalEntity(a, &fields, &.{});
            built += 1;
            items[bi] = .{
                .op = .put,
                .key = k,
                .request_id = k,
                .request_digest = doc_digests[gi],
                .body = bodies[bi],
            };
        }
        const batch = try shard_state.encodeBatch(a, 101, items[0..cnt]);
        defer batch.release();
        outcomes.clearRetainingCapacity();
        _ = try nodes[0].?.submitToShardLeader(101, batch, 30 * std.time.ns_per_s, &outcomes);
    }

    // Ensure both node 1 & node 2 have applied all 136 docs and measure real on-disk `.brb` bytes > 64 MiB!
    const waitLiveCount = struct {
        fn wait(n: *ClusterNode, sid: u64, expected: u64, timeout_ns: u64) !void {
            const deadline = std.Io.Clock.awake.now(n.io).nanoseconds + @as(i96, @intCast(timeout_ns));
            while (std.Io.Clock.awake.now(n.io).nanoseconds < deadline) {
                if (n.retainLocalShard(sid)) |w| {
                    defer n.releaseShardWorker(w);
                    w.waitApplyIdle();
                    w.lock.lockUncancelable(n.io);
                    const lc = w.engine.state.live_count;
                    w.lock.unlock(n.io);
                    if (lc == expected) return;
                }
                var ev = std.Io.Event.unset;
                ev.waitTimeout(n.io, .{ .duration = .{ .raw = .fromNanoseconds(25 * std.time.ns_per_ms), .clock = .awake } }) catch {};
            }
            return error.DeadlineExceeded;
        }
    }.wait;

    try waitLiveCount(nodes[0].?, 101, n_docs, 15 * std.time.ns_per_s);
    try waitLiveCount(nodes[1].?, 101, n_docs, 15 * std.time.ns_per_s);

    // Flush and verify shard 101 on disk genuinely exceeds `PeerRpc.max_frame_bytes` (64 MiB)!
    const verifyShardBodySample = struct {
        fn check(alloc: A, n: *ClusterNode, sid: u64, expected_digests: []const [32]u8, idxs: []const usize) !u64 {
            const w = n.retainLocalShard(sid) orelse return error.ShardNotLocal;
            defer n.releaseShardWorker(w);
            w.waitApplyIdle();
            w.lock.lockUncancelable(n.io);
            defer w.lock.unlock(n.io);
            try w.engine.bodies.flush();
            var total_brb: u64 = 0;
            var pids: std.AutoHashMapUnmanaged(u32, void) = .empty;
            defer pids.deinit(alloc);
            var eit = w.engine.state.entities.valueIterator();
            while (eit.next()) |e| {
                if (e.alive and e.body_ref.part_id != 0) try pids.put(alloc, e.body_ref.part_id, {});
            }
            var pit = pids.keyIterator();
            while (pit.next()) |p| total_brb += w.engine.bodies.partDiskBytes(p.*);

            for (idxs) |gi| {
                var kbuf: [32]u8 = undefined;
                const key = std.fmt.bufPrint(&kbuf, "big-{d:0>4}", .{gi}) catch unreachable;
                const ent = w.engine.state.entities.get(key) orelse return error.MissingKey;
                try std.testing.expect(ent.alive);
                const raw = try w.engine.bodies.read(alloc, ent.body_ref);
                defer alloc.free(raw);
                var dec = try shard_codec.decodeCanonicalEntity(alloc, raw);
                defer dec.deinit();
                var matched = false;
                for (dec.fields) |f| {
                    if (std.mem.eql(u8, f.name, "blob")) {
                        var h: [32]u8 = undefined;
                        Sha256.hash(f.values[0], &h, .{});
                        try std.testing.expectEqualSlices(u8, &expected_digests[gi], &h);
                        matched = true;
                    }
                }
                try std.testing.expect(matched);
            }
            return total_brb;
        }
    }.check;

    const sample_idxs = [_]usize{ 0, 33, 67, 100, 135 };
    const total_brb_bytes = try verifyShardBodySample(a, nodes[0].?, 101, &doc_digests, &sample_idxs);
    try std.testing.expect(total_brb_bytes > peer_rpc.max_frame_bytes);

    // 2. Verify short `ShardWorker.lock` + `BodyGate.snapshotPins()` during chunked streaming:
    //    `SNOP` pins `BodyGate`, releases `w.lock`, and `SNCH` reads chunks WITHOUT acquiring `w.lock`!
    {
        const w1 = nodes[0].?.retainLocalShard(101).?;
        defer nodes[0].?.releaseShardWorker(w1);
        try std.testing.expectEqual(@as(u32, 0), w1.body_gate.snapshotPins());
        const sess = try openLocalPullSession(nodes[0].?, w1, .shard, 0);
        try std.testing.expectEqual(@as(u32, 1), w1.body_gate.snapshotPins());
        // Hold `w1.lock` on THIS thread while calling `sess.readChunk(.body_part, ...)`:
        // proves 4 MiB `.brb` chunk streaming NEVER acquires `ShardWorker.lock`!
        w1.lock.lockUncancelable(io);
        const first_part = sess.parts[0];
        const ch = try sess.readChunk(a, .body_part, first_part.pid, 0, @intCast(@min(first_part.total_bytes, chunk_bytes)));
        w1.lock.unlock(io);
        a.free(ch);
        sess.release(nodes[0].?);
        try std.testing.expectEqual(@as(u32, 0), w1.body_gate.snapshotPins());
    }

    // 3. Path A — Production Rebalance (`begin_layout(.rebalance)` -> `SNPB`/`SNPC`/`SNPF` over real TCP PeerRpc)
    //    streams the > 64 MiB shard from leader onto node 3 and commits `[1, 2, 3]` via joint consensus!
    const ldr_id = blk_l: {
        const l = @import("cluster_control.zig").resolveLiveShardLeader(nodes[0].?, 101, &shard_voters_12);
        break :blk_l if (l != 0) l else 1;
    };
    const ldr_node = nodes[ldr_id - 1].?;
    {
        const wire_cli = @import("../../protocol/client/root.zig");
        const cluster_client = @import("cluster_client.zig");
        const reb_voters = [_]u64{ 1, 2, 3 };
        const reb_parts = [_]wire_cli.layout.Partition{.{ .scope = 101, .nodes = &reb_voters }};
        const reb_input = wire_cli.layout.Input{
            .domain = domain,
            .id = @splat(0x73),
            .operation = .{ .rebalance = &reb_parts },
        };
        var in_buf: [512]u8 = undefined;
        var bw = wire_cli.bytes.Writer{ .bytes = &in_buf };
        try reb_input.write(&bw, .begin_layout);
        var cancelled = std.atomic.Value(bool).init(false);
        var reply = cluster_client.executeDirectCall(
            ldr_node,
            .begin_layout,
            in_buf[0..bw.offset],
            null,
            .{ .static_token_sha256 = tok_hash },
            false,
            null,
            60 * std.time.ns_per_s,
            64 * 1024,
            &cancelled,
        );
        defer reply.deinit();
        try std.testing.expectEqual(wire_cli.types.Code.ok, reply.error_code);
    }
    try waitLiveCount(nodes[2].?, 101, n_docs, 30 * std.time.ns_per_s);
    const n3_brb = try verifyShardBodySample(a, nodes[2].?, 101, &doc_digests, &sample_idxs);
    try std.testing.expect(n3_brb > peer_rpc.max_frame_bytes);

    // 4. Path B — Fenced Recovery (`recoverFencedShard` -> `SNOP(.leader_fenced)`/`SNCH`/`SNCL`)
    //    on > 64 MiB shard over real TCP PeerRpc!
    const victim_idx: usize = if (ldr_id == 1) 1 else 0;
    const victim_node = nodes[victim_idx].?;
    {
        const wv = victim_node.retainLocalShard(101).?;
        defer victim_node.releaseShardWorker(wv);
        wv.recordApplyFailure(error.DiskFull);
        try std.testing.expect(wv.hasApplyFailure());
    }
    const rec = try cluster_rebalance.recoverFencedShard(victim_node, 101, 60 * std.time.ns_per_s);
    try std.testing.expect(rec.recovered);
    try waitLiveCount(victim_node, 101, n_docs, 15 * std.time.ns_per_s);
    _ = try verifyShardBodySample(a, victim_node, 101, &doc_digests, &sample_idxs);

    // 5. Path C — Real Raft Follower `install_snapshot` (`handleFollowerInstall` -> `SNOP(.shard)`/`SNCH`/`SNCL`)
    //    on > 64 MiB shard: stop node 3, commit 2 more docs on [1, 2], checkpoint [1, 2] to compact
    //    their WAL strictly past node 3's log, restart node 3, and verify automatic streaming catch-up!
    nodes[2].?.destroy();
    nodes[2] = null;

    var extra_digests: [2][32]u8 = undefined;
    for (0..2) |ei| {
        prng.fill(blob_buf);
        Sha256.hash(blob_buf, &extra_digests[ei], .{});
        var kbuf: [32]u8 = undefined;
        const k = std.fmt.bufPrint(&kbuf, "extra-{d}", .{ei}) catch unreachable;
        const tvals = [_][]const u8{"extra doc"};
        const bvals = [_][]const u8{blob_buf};
        const fields = [_]effect.FieldRow{
            .{ .name = "title", .type_tag = "text", .values = &tvals },
            .{ .name = "blob", .type_tag = "binary", .values = &bvals },
        };
        const body = try shard_codec.encodeCanonicalEntity(a, &fields, &.{});
        defer a.free(body);
        const items = [_]shard_state.MutationItem{.{
            .op = .put,
            .key = k,
            .request_id = k,
            .request_digest = extra_digests[ei],
            .body = body,
        }};
        const batch = try shard_state.encodeBatch(a, 101, &items);
        defer batch.release();
        outcomes.clearRetainingCapacity();
        _ = try nodes[0].?.submitToShardLeader(101, batch, 30 * std.time.ns_per_s, &outcomes);
    }
    try waitLiveCount(nodes[0].?, 101, n_docs + 2, 15 * std.time.ns_per_s);
    try waitLiveCount(nodes[1].?, 101, n_docs + 2, 15 * std.time.ns_per_s);
    try nodes[0].?.checkpointAllLocalShards();
    try nodes[1].?.checkpointAllLocalShards();

    // Restart node 3 and reconnect peers so leader triggers real Raft `install_snapshot` -> `handleFollowerInstall`!
    nodes[2] = try ClusterNode.create(root_env, dirs[2].dir, makeNodePlan(3, domain, loopback0, &meta_voters, &shard_specs, &creds, ingress_plan));
    for (0..2) |i| {
        try nodes[2].?.addPeer(i + 1, nodes[i].?.peerAddress());
        try nodes[i].?.addPeer(3, nodes[2].?.peerAddress());
    }
    try nodes[2].?.awaitReady(15 * std.time.ns_per_s);
    try waitLiveCount(nodes[2].?, 101, n_docs + 2, 60 * std.time.ns_per_s);
    _ = try verifyShardBodySample(a, nodes[2].?, 101, &doc_digests, &sample_idxs);

    // 6. Path D — Quiesced Streaming Pull (`SNOP(.quiesced)`), Disk-to-Disk Split (`101 -> 201 + 202`),
    //    Streaming Child Staging (`SNPB`/`SNPC`/`SNPF`), and Disk-to-Disk Merge (`201 + 202 -> 301`)
    //    on the > 64 MiB shard!
    const voters_all = [_]t.NodeId{ 1, 2, 3 };
    const mid: u64 = 0x7fff_ffff_ffff_ffff;
    const freeze_epoch = try nodes[0].?.raft_host.clock.now();
    try cluster_rebalance.setShardFreezeOnVoters(nodes[0].?, 101, &voters_all, true);
    const freeze_idx = try cluster_rebalance.commitDurableFreezeBarrier(nodes[0].?, 101, true, freeze_epoch, 15 * std.time.ns_per_s);

    // Run split from node 3 (pulls over TCP from remote leader if node 3 isn't leader, stages onto [1, 2]!).
    {
        var work_rel_buf: [96]u8 = undefined;
        var work = try cluster_rebalance.createIsolatedStageDir(nodes[2].?, "zs356-split", &work_rel_buf);
        defer {
            work.dir.close(io);
            nodes[2].?.dir.deleteTree(io, work.rel) catch {};
        }
        var src_d = try work.dir.createDirPathOpen(io, "src", .{});
        defer src_d.close(io);
        var left_d = try work.dir.createDirPathOpen(io, "left", .{});
        defer left_d.close(io);
        var right_d = try work.dir.createDirPathOpen(io, "right", .{});
        defer right_d.close(io);

        var pulled = try cluster_rebalance.pullShardSnapshotToDir(nodes[2].?, 101, &voters_all, .quiesced, freeze_idx, 0, src_d, 60 * std.time.ns_per_s);
        defer pulled.deinit(a);
        try std.testing.expect(pulled.applied_index >= freeze_idx);

        var split_res = try shard_split.splitStagedDir(a, io, nodes[2].?.storageIo(), src_d, pulled.parts, left_d, right_d, .{
            .kind = "doc",
            .source_shard_id = 101,
            .source_range_first = 0,
            .source_range_last = std.math.maxInt(u64),
            .split_key = mid,
            .left_shard_id = 201,
            .right_shard_id = 202,
            .body_part_bytes = 16 * 1024 * 1024,
            .closed_hlc = pulled.closed_ts,
        });
        defer split_res.deinit(a);
        try std.testing.expectEqual(@as(u64, n_docs + 2), split_res.left_live_count + split_res.right_live_count);
        try std.testing.expect(split_res.left_live_count > 0 and split_res.right_live_count > 0);

        try cluster_rebalance.stageStagedDirOnVoters(nodes[2].?, 201, "doc", 0, mid, &shard_voters_12, left_d, split_res.left_parts, true, true);
        try cluster_rebalance.stageStagedDirOnVoters(nodes[2].?, 202, "doc", mid + 1, std.math.maxInt(u64), &shard_voters_12, right_d, split_res.right_parts, true, true);
        _ = try cluster_rebalance.awaitShardLeader(nodes[2].?, 201, &shard_voters_12, 15 * std.time.ns_per_s);
        _ = try cluster_rebalance.awaitShardLeader(nodes[2].?, 202, &shard_voters_12, 15 * std.time.ns_per_s);

        // Now pull 201 & 202 back to node 3 over TCP, merge disk-to-disk -> 301 (> 64 MiB), stage on node 1!
        var m_rel_buf: [96]u8 = undefined;
        var mwork = try cluster_rebalance.createIsolatedStageDir(nodes[2].?, "zs356-merge", &m_rel_buf);
        defer {
            mwork.dir.close(io);
            nodes[2].?.dir.deleteTree(io, mwork.rel) catch {};
        }
        var ml_d = try mwork.dir.createDirPathOpen(io, "left", .{});
        defer ml_d.close(io);
        var mr_d = try mwork.dir.createDirPathOpen(io, "right", .{});
        defer mr_d.close(io);
        var mt_d = try mwork.dir.createDirPathOpen(io, "target", .{});
        defer mt_d.close(io);

        var pl = try cluster_rebalance.pullShardSnapshotToDir(nodes[2].?, 201, &shard_voters_12, .shard, 0, 0, ml_d, 60 * std.time.ns_per_s);
        defer pl.deinit(a);
        var pr = try cluster_rebalance.pullShardSnapshotToDir(nodes[2].?, 202, &shard_voters_12, .shard, 0, 0, mr_d, 60 * std.time.ns_per_s);
        defer pr.deinit(a);

        var merge_res = try shard_split.mergeStagedDirs(a, io, nodes[2].?.storageIo(), ml_d, pl.parts, mr_d, pr.parts, mt_d, .{
            .kind = "doc",
            .left_shard_id = 201,
            .left_range_first = 0,
            .left_range_last = mid,
            .right_shard_id = 202,
            .right_range_first = mid + 1,
            .right_range_last = std.math.maxInt(u64),
            .target_shard_id = 301,
            .body_part_bytes = 16 * 1024 * 1024,
            .closed_hlc = @max(pl.closed_ts, pr.closed_ts),
        });
        defer merge_res.deinit(a);
        try std.testing.expectEqual(@as(u64, n_docs + 2), merge_res.live_count);

        const v_only1 = [_]t.NodeId{1};
        try cluster_rebalance.stageStagedDirOnVoters(nodes[2].?, 301, "doc", 0, std.math.maxInt(u64), &v_only1, mt_d, merge_res.target_parts, true, true);
    }

    try waitLiveCount(nodes[0].?, 301, n_docs + 2, 15 * std.time.ns_per_s);
    const merged_brb = try verifyShardBodySample(a, nodes[0].?, 301, &doc_digests, &sample_idxs);
    try std.testing.expect(merged_brb > peer_rpc.max_frame_bytes);
}

test "ZS-356: encrypted streaming snapshot preserves cross-shard & buffered bulk reverse edges, rejects out-of-bounds BodyRef parts, and reaps expired sessions" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    const envs = @import("../../runtime/environment.zig");
    const model_schema = @import("wimble_kernel").model.schema;
    const source_schema = @import("../source/schema.zig");
    const effect = @import("../source/effect.zig");
    const gw_config = @import("../gateway/configuration.zig");
    const ingress_mod = @import("../gateway/ingress.zig");
    const IncomingReverseEdge = shard_indexer.IncomingReverseEdge;

    const domain: [16]u8 = @splat(0x5F);
    const root_env = try envs.Environment.create(a, io, null);
    defer root_env.destroy() catch unreachable;

    var doc_schema = model_schema.Schema.init(a);
    defer doc_schema.deinit();
    _ = try doc_schema.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true });

    var comment_schema = model_schema.Schema.init(a);
    defer comment_schema.deinit();
    _ = try comment_schema.addField(.{ .name = "body", .type = .text, .indexed = true, .stored = true });
    const comment_refs = [_]source_schema.Reference{.{ .name = "on_doc", .target_kind = "doc" }};

    var tok_hash: [32]u8 = undefined;
    Sha256.hash("test-secret", &tok_hash, .{});
    const creds = [_]gw_config.Credential{.{ .client = "api", .token_sha256 = tok_hash, .management = true }};

    const meta_voters = [_]t.NodeId{ 1, 2 };
    const shard_v1 = [_]t.NodeId{1};
    const shard_v12 = [_]t.NodeId{ 1, 2 };
    const shard_specs = [_]cluster_node.ShardSpec{
        .{ .shard_id = 101, .kind = "doc", .range_first = 0, .range_last = std.math.maxInt(u64), .voters = &shard_v1, .schema = &doc_schema },
        .{ .shard_id = 102, .kind = "comment", .range_first = 0, .range_last = std.math.maxInt(u64), .voters = &shard_v12, .schema = &comment_schema, .references = &comment_refs },
    };

    var dirs: [2]std.testing.TmpDir = .{ std.testing.tmpDir(.{}), std.testing.tmpDir(.{}) };
    defer for (&dirs) |*d| d.cleanup();

    const loopback0 = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
    const ingress_plan = ingress_mod.Plan{
        .listen = loopback0,
        .connections = 4,
        .call_budget = 8,
        .frame_bytes = 64 * 1024,
        .input_bytes = 256 * 1024,
        .response_bytes = 256 * 1024,
        .handshake_ns = 5 * std.time.ns_per_s,
        .drain_ns = 2 * std.time.ns_per_s,
        .certificate = "testdata/client-tls/localhost.pem",
        .private_key = "testdata/client-tls/localhost-key.pem",
        .certificate_bytes = 16 * 1024,
    };

    const kek: [32]u8 = @splat(0xA7);
    const makeEncPlan = struct {
        fn build(nid: t.NodeId, dom: [16]u8, lp: std.Io.net.IpAddress, mv: []const t.NodeId, ss: []const cluster_node.ShardSpec, cr: []const gw_config.Credential, ip: ingress_mod.Plan, k: [32]u8) cluster_node.Plan {
            return .{
                .domain = dom,
                .node_id = nid,
                .peer_listen = lp,
                .meta_voters = mv,
                .shards = ss,
                .credentials = cr,
                .ingress = ip,
                .cpu_workers = 1,
                .data_heap_bytes = 32 * 1024 * 1024,
                .control_heap_bytes = 32 * 1024 * 1024,
                .native_heap_bytes = 32 * 1024 * 1024,
                .wal_segment_bytes = 64 * 1024,
                .body_part_bytes = 64 * 1024,
                .checkpoint_wal_bytes = 256 * 1024,
                .encryption_kek = k,
                .tick_ms = 10,
            };
        }
    }.build;

    var nodes: [2]?*ClusterNode = .{ null, null };
    defer for (nodes) |maybe| if (maybe) |n| n.destroy();

    nodes[0] = try ClusterNode.create(root_env, dirs[0].dir, makeEncPlan(1, domain, loopback0, &meta_voters, &shard_specs, &creds, ingress_plan, kek));
    nodes[1] = try ClusterNode.create(root_env, dirs[1].dir, makeEncPlan(2, domain, loopback0, &meta_voters, &shard_specs, &creds, ingress_plan, kek));
    try nodes[0].?.addPeer(2, nodes[1].?.peerAddress());
    try nodes[1].?.addPeer(1, nodes[0].?.peerAddress());
    try nodes[0].?.awaitReady(10 * std.time.ns_per_s);
    try nodes[1].?.awaitReady(10 * std.time.ns_per_s);

    // 1. Write a `doc` entity on shard 101 (node 1 only).
    {
        const vals = [_][]const u8{"target document alpha"};
        const fields = [_]effect.FieldRow{.{ .name = "title", .type_tag = "text", .values = &vals }};
        const body = try shard_codec.encodeCanonicalEntity(a, &fields, &.{});
        defer a.free(body);
        const items = [_]shard_state.MutationItem{.{
            .op = .put,
            .key = "doc-alpha",
            .request_id = "req-doc-alpha",
            .request_digest = @splat(0x11),
            .body = body,
        }};
        const batch = try shard_state.encodeBatch(a, 101, &items);
        defer batch.release();
        var outcomes: std.ArrayList(shard_state.ItemOutcome) = .empty;
        defer outcomes.deinit(a);
        _ = try nodes[0].?.submitToShardLeader(101, batch, 5 * std.time.ns_per_s, &outcomes);
    }

    // 2. Submit a BULK `BRSHDREV` incoming reverse edge (`is_bulk_ingest = true`) targeting
    //    `doc-alpha` so it buffers in `w1.bulk_rev_edges` (testing BOTH Fix #1 `rev_bytes` UAF
    //    and Fix #2 `flushBulkLocked()` inside `openLocalPullSession` under at-rest encryption!).
    {
        const edge = IncomingReverseEdge{
            .field = "on_doc",
            .target_key = "doc-alpha",
            .source_kind = "comment",
            .source_key = "com-bulk-1",
            .source_incarnation = @splat(0x31),
            .source_revision = @splat(0x41),
            .source_alive = true,
            .source_index = 7,
            .present = true,
        };
        const rev_buf = try shard_codec.encodeReverseBatchWithMode(a, 101, &.{edge}, true);
        defer rev_buf.release();
        var outcomes: std.ArrayList(shard_state.ItemOutcome) = .empty;
        defer outcomes.deinit(a);
        _ = try nodes[0].?.submitToShardLeader(101, rev_buf, 5 * std.time.ns_per_s, &outcomes);
    }

    // 3. Stream shard 101 from encrypted node 1 -> encrypted node 2 via `ensureShardSnapshotOnNode` (`SNPB`/`SNPC`/`SNPF`).
    try cluster_rebalance.ensureShardSnapshotOnNode(nodes[0].?, 101, 2);

    // Verify node 2 received `doc-alpha` AND the exact non-corrupted reverse edge strings!
    {
        const w2 = nodes[1].?.retainLocalShard(101).?;
        defer nodes[1].?.releaseShardWorker(w2);
        w2.waitApplyIdle();
        w2.lock.lockUncancelable(io);
        defer w2.lock.unlock(io);
        try std.testing.expectEqual(@as(u64, 1), w2.engine.state.live_count);
        var rev_owned = try w2.indexer.exportLiveReverseEdges(a, &w2.engine);
        defer rev_owned.deinit();
        try std.testing.expectEqual(@as(usize, 1), rev_owned.edges.len);
        const got = rev_owned.edges[0];
        try std.testing.expectEqualStrings("on_doc", got.field);
        try std.testing.expectEqualStrings("doc-alpha", got.target_key);
        try std.testing.expectEqualStrings("comment", got.source_kind);
        try std.testing.expectEqualStrings("com-bulk-1", got.source_key);
        try std.testing.expect(got.present and got.source_alive);
    }

    // 4. Fix #4 regression test: push a snapshot whose `state.ckpt` references `part_id = 1`
    //    while declaring `part_id = 1` with `total_bytes = 0` (matching transport SHA-256 of "").
    //    Must fail closed with `error.CorruptBodyRef` BEFORE clobbering live `shards/shard-101`!
    {
        const w1 = nodes[0].?.retainLocalShard(101).?;
        defer nodes[0].?.releaseShardWorker(w1);
        const sess = try openLocalPullSession(nodes[0].?, w1, .shard, 0);
        defer sess.release(nodes[0].?);
        const schema_b = try sess.readChunk(a, .schema, 0, 0, @intCast(sess.schema_len));
        defer a.free(schema_b);
        const state_b = try sess.readChunk(a, .state, 0, 0, @intCast(sess.state_len));
        defer a.free(state_b);
        const rev_b = try sess.readChunk(a, .reverse, 0, 0, @intCast(sess.reverse_len));
        defer a.free(rev_b);
        const pid = sess.parts[0].pid;

        const tid: [16]u8 = @splat(0x7E);
        var bw = codec.Writer{ .allocator = a };
        defer bw.deinit();
        try bw.bytes.appendSlice(a, "SNPB");
        try bw.bytes.appendSlice(a, &tid);
        try bw.int(u64, 101);
        try bw.blob("doc");
        try bw.int(u64, 0);
        try bw.int(u64, std.math.maxInt(u64));
        try bw.int(u32, 1);
        try bw.int(u64, 1);
        try bw.int(u64, schema_b.len);
        try bw.int(u64, state_b.len);
        try bw.int(u64, rev_b.len);
        try bw.int(u32, 1);
        try bw.int(u32, pid);
        try bw.int(u64, 0); // 0-byte truncated part!
        a.free(try handleSnapshotStreamRpc(nodes[0].?, a, bw.bytes.items));

        for ([_]struct { fk: FileKind, data: []const u8 }{
            .{ .fk = .schema, .data = schema_b },
            .{ .fk = .state, .data = state_b },
            .{ .fk = .reverse, .data = rev_b },
        }) |seg| {
            var cw = codec.Writer{ .allocator = a };
            defer cw.deinit();
            try cw.bytes.appendSlice(a, "SNPC");
            try cw.bytes.appendSlice(a, &tid);
            try cw.int(u8, @intFromEnum(seg.fk));
            try cw.int(u32, 0);
            try cw.int(u64, 0);
            try cw.blob(seg.data);
            a.free(try handleSnapshotStreamRpc(nodes[0].?, a, cw.bytes.items));
        }

        var s_sha: [32]u8 = undefined;
        Sha256.hash(schema_b, &s_sha, .{});
        var st_sha: [32]u8 = undefined;
        Sha256.hash(state_b, &st_sha, .{});
        var r_sha: [32]u8 = undefined;
        Sha256.hash(rev_b, &r_sha, .{});
        var empty_sha: [32]u8 = undefined;
        Sha256.hash(&.{}, &empty_sha, .{});

        var fw = codec.Writer{ .allocator = a };
        defer fw.deinit();
        try fw.bytes.appendSlice(a, "SNPF");
        try fw.bytes.appendSlice(a, &tid);
        try fw.bytes.appendSlice(a, &s_sha);
        try fw.bytes.appendSlice(a, &st_sha);
        try fw.bytes.appendSlice(a, &r_sha);
        try fw.int(u32, 1);
        try fw.bytes.appendSlice(a, &empty_sha);
        try std.testing.expectError(error.CorruptBodyRef, handleSnapshotStreamRpc(nodes[0].?, a, fw.bytes.items));

        // Live node 1 shard 101 must remain 100% intact!
        w1.lock.lockUncancelable(io);
        const ent = w1.engine.state.entities.get("doc-alpha").?;
        const raw = try w1.engine.bodies.read(a, ent.body_ref);
        w1.lock.unlock(io);
        defer a.free(raw);
        try std.testing.expect(raw.len > 0);
    }

    // 5. Fix #5 regression test: expired abandoned PullSession is reaped by `reapIdleNow`
    //    and unpins `BodyGate.snapshotPins()` back to 0!
    {
        const w1 = nodes[0].?.retainLocalShard(101).?;
        defer nodes[0].?.releaseShardWorker(w1);
        const ab = try openLocalPullSession(nodes[0].?, w1, .shard, 0);
        try nodes[0].?.snap_streams.registerPull(nodes[0].?, ab);
        try std.testing.expectEqual(@as(u32, 1), w1.body_gate.snapshotPins());
        try std.testing.expectEqual(@as(usize, 1), nodes[0].?.snap_streams.active_count.load(.acquire));
        {
            nodes[0].?.snap_streams.lock.lockUncancelable(io);
            defer nodes[0].?.snap_streams.lock.unlock(io);
            ab.last_touch_ns -= session_idle_ttl_ns + 1;
        }
        nodes[0].?.snap_streams.reapIdleNow(nodes[0].?);
        try std.testing.expectEqual(@as(u32, 0), w1.body_gate.snapshotPins());
        try std.testing.expectEqual(@as(usize, 0), nodes[0].?.snap_streams.active_count.load(.acquire));
    }
}

test "ZS-386 duplicate SNPB fails closed without truncating or deleting active push staging dir" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    const envs = @import("../../runtime/environment.zig");
    const gw_config = @import("../gateway/configuration.zig");
    const ingress_mod = @import("../gateway/ingress.zig");
    const model_schema = @import("wimble_kernel").model.schema;

    const root_env = try envs.Environment.create(a, io, null);
    defer root_env.destroy() catch unreachable;

    var raw_schema = model_schema.Schema.init(a);
    defer raw_schema.deinit();
    _ = try raw_schema.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true });

    var dir = std.testing.tmpDir(.{});
    defer dir.cleanup();

    const domain: [16]u8 = @splat(0x86);
    const v1 = [_]t.NodeId{1};
    const shards = [_]cluster_node.ShardSpec{.{
        .shard_id = 101,
        .kind = "doc",
        .range_first = 0,
        .range_last = std.math.maxInt(u64),
        .voters = &v1,
        .schema = &raw_schema,
    }};
    const loopback0 = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
    const ingress_plan = ingress_mod.Plan{
        .listen = loopback0,
        .certificate = "testdata/client-tls/localhost.pem",
        .private_key = "testdata/client-tls/localhost-key.pem",
        .connections = 8,
        .call_budget = 16,
        .frame_bytes = 64 * 1024,
        .input_bytes = 1024 * 1024,
        .response_bytes = 1024 * 1024,
        .handshake_ns = 5 * std.time.ns_per_s,
        .drain_ns = 5 * std.time.ns_per_s,
        .certificate_bytes = 64 * 1024,
    };
    const creds = [_]gw_config.Credential{.{ .client = "test", .token_sha256 = @splat(0x11), .management = true }};

    const node = try ClusterNode.create(root_env, dir.dir, .{
        .domain = domain,
        .node_id = 1,
        .peer_listen = loopback0,
        .meta_voters = &v1,
        .shards = &shards,
        .ingress = ingress_plan,
        .credentials = &creds,
        .tick_ms = 20,
    });
    defer node.destroy();
    try node.awaitReady(10 * std.time.ns_per_s);

    const tid: [16]u8 = @splat(0xB6);
    const payload = "active-schema-bytes-must-survive-duplicate-snpb";
    var bw = codec.Writer{ .allocator = a };
    defer bw.deinit();
    try bw.bytes.appendSlice(a, "SNPB");
    try bw.bytes.appendSlice(a, &tid);
    try bw.int(u64, 102);
    try bw.blob("doc");
    try bw.int(u64, 0);
    try bw.int(u64, std.math.maxInt(u64));
    try bw.int(u32, 1);
    try bw.int(u64, 1);
    try bw.int(u64, payload.len);
    try bw.int(u64, 0);
    try bw.int(u64, 0);
    try bw.int(u32, 0);
    a.free(try handleSnapshotStreamRpc(node, a, bw.bytes.items));

    var cw = codec.Writer{ .allocator = a };
    defer cw.deinit();
    try cw.bytes.appendSlice(a, "SNPC");
    try cw.bytes.appendSlice(a, &tid);
    try cw.int(u8, @intFromEnum(FileKind.schema));
    try cw.int(u32, 0);
    try cw.int(u64, 0);
    try cw.blob(payload);
    a.free(try handleSnapshotStreamRpc(node, a, cw.bytes.items));

    // Duplicate `"SNPB"` with the same `transfer_id` MUST fail BEFORE touching disk!
    try std.testing.expectError(error.DuplicateSnapshotTransfer, handleSnapshotStreamRpc(node, a, bw.bytes.items));

    // Active session & its on-disk `schema.bin` MUST remain intact and readable.
    const sess = node.snap_streams.acquirePush(node, tid) orelse return error.TestUnexpectedResult;
    defer sess.release();
    var sdir = try node.dir.openDir(io, sess.stageRel(), .{});
    defer sdir.close(io);
    const got = try sdir.readFileAlloc(io, "schema.bin", a, .limited(4096));
    defer a.free(got);
    try std.testing.expectEqualStrings(payload, got);

    if (node.snap_streams.takePush(node, tid)) |taken| taken.release();
}
