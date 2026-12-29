//! ClusterNode Multi-Raft Loop, Proposal Batching, Commit Drain, ShardApplyJob & Checkpointing (`ZS-320`).
const std = @import("std");
const A = std.mem.Allocator;
const run = @import("../../runtime/executor.zig");
const runtime_parallel = @import("../../runtime/parallel.zig");
const t = @import("../consensus/types.zig");
const hlc = @import("../journal/hlc.zig");
const zstd = @import("../storage/zstd.zig");
const codec = @import("../codec.zig");
const frame = @import("../transport/frame.zig");
const raft_host = @import("../host/raft_host.zig");
const peer_rpc = @import("peer_rpc.zig");
const shard_state = @import("../shard/shard_state.zig");
const ShardEngine = @import("../shard/shard_engine.zig").ShardEngine;
const shard_codec = @import("shard_codec.zig");
const shard_worker = @import("shard_worker.zig");
const ShardWorker = shard_worker.ShardWorker;
const cluster_control = @import("cluster_control.zig");
const cluster_ingest = @import("cluster_ingest.zig");
const cluster_lifecycle = @import("cluster_lifecycle.zig");
const cluster_rebalance = @import("cluster_rebalance.zig");
const reverse_coordinator = @import("reverse_coordinator.zig");
const cluster_node = @import("cluster_node.zig");
const ClusterNode = cluster_node.ClusterNode;
const PendingProposal = cluster_node.PendingProposal;
const InboundRaftFrame = cluster_node.InboundRaftFrame;
const WaitKey = ClusterNode.WaitKey;

const ShardApplyJob = struct {
    node: *ClusterNode,
    worker: *ShardWorker,
    work_node: run.Node = undefined,

    fn runWorker(ptr: *anyopaque) void {
        const self: *ShardApplyJob = @ptrCast(@alignCast(ptr));
        const node = self.node;
        const worker = self.worker;
        node.allocator.destroy(self);
        defer node.releaseShardWorker(worker);
        drainWorker(node, worker);
    }

    fn drainWorker(node: *ClusterNode, worker: *ShardWorker) void {
        var outcomes: std.ArrayList(shard_state.ItemOutcome) = .empty;
        defer outcomes.deinit(node.allocator);
        var rev_deltas: std.ArrayList(shard_worker.OutgoingReverseDelta) = .empty;
        defer {
            for (rev_deltas.items) |*d| d.deinit(node.allocator);
            rev_deltas.deinit(node.allocator);
        }

        while (worker.popCommit()) |qc| {
            const payload_bytes: usize = if (qc.payload) |p| p.bytes().len else 0;
            defer {
                if (qc.payload) |p| p.release();
                worker.finishCommitBytes(payload_bytes);
            }
            outcomes.clearRetainingCapacity();
            for (rev_deltas.items) |*d| d.deinit(node.allocator);
            rev_deltas.clearRetainingCapacity();

            var apply_err: ?anyerror = worker.applyFailure();
            const is_rev_payload = if (qc.payload) |p| shard_codec.isReversePayload(p.bytes()) else false;
            const track_outgoing = apply_err == null and qc.payload != null and !is_rev_payload and (worker.hasReferences() or shard_codec.isSchemaChangePayload(qc.payload.?.bytes()));
            // Pre-register `(source_shard, source_index)` for all `track_outgoing` commits
            // (both leader and follower) before `applyCommitted` advances `applied_index`,
            // closing the election-during-follower-apply window.
            const emit_origin: ?reverse_coordinator.ReverseOrigin = if (track_outgoing)
                .{ .shard_id = worker.shard_id, .index = qc.index }
            else
                null;
            if (emit_origin) |orig| reverse_coordinator.beginOrigin(node, orig);
            if (apply_err == null) {
                if (qc.payload) |p| {
                    // Capture outgoing cross-shard reverse deltas on both leader (to ship now)
                    // and follower (buffered in `worker.follower_rev_log` for RF=3 takeover).
                    const rev_out: ?*std.ArrayList(shard_worker.OutgoingReverseDelta) =
                        if (track_outgoing) &rev_deltas else null;
                    worker.applyCommitted(node.allocator, qc.index, qc.term, qc.commit_ts, p.bytes(), &outcomes, rev_out) catch |err| {
                        apply_err = err;
                        if (err == error.NoSpaceLeft or err == error.JournalSpaceExhausted) {
                            node.disk_guard.tripEnospc();
                        }
                        worker.recordApplyFailure(err);
                        node.obs.recordLifecycle(.{
                            .level = .err,
                            .event = .shard_fenced,
                            .shard_id = worker.shard_id,
                            .outcome = @errorName(err),
                        });
                        std.log.err("ClusterNode ShardApplyJob shard={d} idx={d} FATAL apply error={s}; fencing shard", .{ worker.shard_id, qc.index, @errorName(err) });
                    };
                            if (apply_err == null) {
                        node.router.observeClosed(worker.shard_id, worker.currentClosedTs()) catch {};
                        if (worker.minExpiresAtMs() < node.ttl.next_wake_ms.load(.acquire)) {
                            node.notifyTtlReaper();
                        }
                        if (shard_codec.isSchemaChangePayload(p.bytes())) {
                            if (worker.retainSchema()) |ws| {
                                defer ws.release();
                                cluster_control.replaceSchema(node, ws) catch |serr| {
                                    std.log.err("ClusterNode ShardApplyJob replaceSchema shard={d} err={s}; scheduling reconcile", .{ worker.shard_id, @errorName(serr) });
                                    node.install.meta_reconcile_needed.store(true, .release);
                                    node.scheduleReconcileLocalShards();
                                };
                            } else |serr| {
                                std.log.err("ClusterNode ShardApplyJob retainSchema shard={d} err={s}; scheduling reconcile", .{ worker.shard_id, @errorName(serr) });
                                node.install.meta_reconcile_needed.store(true, .release);
                                node.scheduleReconcileLocalShards();
                            }
                        } else {
                            const under_pressure = node.disk_guard.stage() != .ok;
                            if ((under_pressure or worker.metricSnapshot().live_docs == 0) and shard_state.batchContainsTtlReap(p.bytes())) {
                                cluster_lifecycle.maybeScheduleTtlCheckpoint(node, under_pressure);
                            }
                        }
                        node.disk_guard.noteActivity();
                    }
                }
            }

            // Account and enqueue cross-shard `BRSHDREV` before waking `qc.waiter`, before
            // decrementing `pending_schema_changes`, and before releasing `emit_origin` so
            // `schemaApplyStatus == .applied` and `unacked_origins` never race (`ZS-357`).
            if (qc.is_freeze_barrier) {
                _ = worker.pending_freeze_barriers.fetchSub(1, .acq_rel);
            }
            var emitted_any_rev = false;
            if (apply_err == null and rev_deltas.items.len != 0) {
                if (qc.emit_reverse) {
                    const is_bulk_batch = if (qc.payload) |qp| shard_state.batchIsBulkIngest(qp.bytes()) else false;
                    emitted_any_rev = reverse_coordinator.enqueueEmittedDeltas(node, rev_deltas.items, emit_origin, is_bulk_batch);
                } else {
                    worker.appendFollowerRevDeltas(rev_deltas.items, qc.index);
                }
            }
            if (emit_origin) |orig| {
                // Always release the pre-registered origin hold: on `apply_err == null`,
                // `enqueueEmittedDeltas` already acquired per-batch holds; on `apply_err != null`,
                // zero deltas were emitted and the shard is fenced by `recordApplyFailure` (`ZS-371`).
                reverse_coordinator.ackOrigin(node, orig);
            }
            if (qc.is_schema_change) {
                _ = worker.pending_schema_changes.fetchSub(1, .acq_rel);
                worker.apply.wake(node.io);
            }

            if (qc.is_local_rev) {
                if (apply_err == null) {
                    reverse_coordinator.observeCommitTs(node, qc.commit_ts);
                    if (qc.local_rev_source_shard != 0) {
                        reverse_coordinator.ackOrigin(node, .{
                            .shard_id = qc.local_rev_source_shard,
                            .index = qc.local_rev_source_index,
                        });
                    }
                }
                reverse_coordinator.subInflight(node, 1);
            }

            var saw_frozen_rej = false;
            var saw_schema_rej = false;
            if (apply_err == null) {
                for (outcomes.items) |oc| {
                    if (oc.tag == .rejected_frozen) saw_frozen_rej = true;
                    if (oc.tag == .rejected_schema) saw_schema_rej = true;
                }
            }

            if (qc.waiter) |raw_pp| {
                const pp: *PendingProposal = @ptrCast(@alignCast(raw_pp));
                pp.lock.lockUncancelable(node.io);
                pp.commit_ts = qc.commit_ts;
                pp.commit_index = qc.index;
                pp.emitted_reverse = emitted_any_rev;
                if (apply_err) |ae| {
                    pp.err = ae;
                } else if (saw_frozen_rej and pp.durable_only) {
                    // Demoted `durable_only` bulk batch was rejected by durable `topology_frozen`.
                    pp.err = error.TopologyFrozen;
                } else {
                    pp.outcomes.appendSlice(node.allocator, outcomes.items) catch |err| {
                        pp.err = err;
                    };
                }
                pp.done = true;
                pp.cond.broadcast(node.io);
                pp.lock.unlock(node.io);
                pp.release(node.allocator);
            } else if (qc.was_durable_ack and !qc.is_schema_change) {
                if (saw_frozen_rej) {
                    cluster_ingest.markOpenIngestSessionsFrozenAborted(node);
                }
                if (saw_schema_rej) {
                    var kind_buf: [256]u8 = undefined;
                    const kind_len = worker.copyKindName(&kind_buf);
                    if (kind_len != 0) {
                        cluster_ingest.failOpenIngestSessionsForKind(node, kind_buf[0..kind_len]);
                    }
                }
            }
        }
    }
};

/// Checkpoint all locally mounted shards (`BRIMAGE6` + `BRCSR002` + `shard.ckpt`
/// + O(1) `SharedWal` compaction) and `meta.ckpt`.
/// Heavy disk IO runs **OUTSIDE `raft_lock`**; `raft_lock` is held ONLY for
/// microsecond snapshot capture and O(1) `compactGroup` WAL truncation so
/// Raft heartbeats & elections NEVER stall during multi-second checkpoints!
pub fn checkpointAllLocalShards(self: *ClusterNode) !void {
    return self.checkpointAllLocalShardsInner(true);
}

pub fn checkpointAllLocalShardsInner(self: *ClusterNode, wait_drain: bool) !void {
    self.snap_streams.reapIdleNow(self);
    self.ckpt.run_lock.lockUncancelable(self.io);
    defer self.ckpt.run_lock.unlock(self.io);

    // Foreground callers wait briefly for in-flight foreground reverse deliveries;
    // background checkpoints (`BackgroundCheckpointJob`) never block on `rev_exec`.
    if (wait_drain) reverse_coordinator.waitRemoteDrain(self);
    const rev_fence = shard_worker.CheckpointFence{
        .context = self,
        .is_safe = reverse_coordinator.isCheckpointSafeCb,
        .wait_safe = reverse_coordinator.waitCheckpointSafeCb,
    };
    // Non-blocking leaf fence for `work_exec` workers so `work_exec` NEVER blocks
    // waiting on `rev_exec` (`ZS-315` executor DAG invariant).
    const leaf_fence = shard_worker.CheckpointFence{
        .context = self,
        .is_safe = reverse_coordinator.isCheckpointSafeCb,
        .wait_safe = null,
    };

    // 1. Capture `MetaState` bytes under `raft_lock`, write `meta.ckpt` OUTSIDE lock,
    //    then compact `Group 0` under `raft_lock`!
    var meta_snap_bytes: ?[]u8 = null;
    var meta_idx: u64 = 0;
    var meta_term: u64 = 0;
    var workers: std.ArrayList(struct { sid: u64, w: *ShardWorker }) = .empty;
    defer {
        if (meta_snap_bytes) |mb| self.allocator.free(mb);
        for (workers.items) |item| self.releaseShardWorker(item.w);
        workers.deinit(self.allocator);
        self.disk_guard.noteActivity();
    }
    {
        self.raft_lock.lockUncancelable(self.io);
        defer self.raft_lock.unlock(self.io);
        if (self.meta.applied_index != 0) {
            meta_snap_bytes = try self.meta.encodeSnapshot(self.allocator);
            meta_idx = self.meta.applied_index;
            meta_term = self.meta.applied_term;
        }
        try workers.ensureTotalCapacity(self.allocator, self.local_shards.count());
        var sit = self.local_shards.iterator();
        while (sit.next()) |kv| {
            workers.appendAssumeCapacity(.{ .sid = kv.key_ptr.*, .w = kv.value_ptr.*.retain() });
        }
    }

    var meta_first_err: ?anyerror = null;
    if (meta_snap_bytes) |snap_bytes| {
        defer if (self.cipher_handle != null) std.crypto.secureZero(u8, snap_bytes);
        self.writeMetaCheckpointAtomic(snap_bytes, meta_idx) catch |err| {
            if (err == error.NoSpaceLeft) self.disk_guard.tripEnospc();
            return err;
        };

        var digest: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(snap_bytes, &digest, .{});

        self.raft_lock.lockUncancelable(self.io);
        if (self.raft_host.groups.get(t.meta_group)) |slot| {
            if (meta_idx <= slot.core.applied and meta_idx >= slot.core.log.base_index) {
                if (slot.core.configuration.clone(self.allocator)) |live_cfg| {
                    var cfg_mut = live_cfg;
                    defer cfg_mut.deinit(self.allocator);
                    const meta_unlinked = self.raft_host.compactGroup(t.meta_group, .{
                        .index = meta_idx,
                        .term = meta_term,
                        .configuration = cfg_mut,
                        .manifest = digest,
                    }) catch |err| blk_mc: {
                        if (err == error.NoSpaceLeft or err == error.JournalSpaceExhausted) self.disk_guard.tripEnospc();
                        std.log.warn("ClusterNode meta compactGroup failed: {s}", .{@errorName(err)});
                        if (meta_first_err == null) meta_first_err = err;
                        break :blk_mc 0;
                    };
                    if (meta_unlinked != 0) _ = self.wal_unlinked_count.fetchAdd(meta_unlinked, .monotonic);
                } else |err| {
                    std.log.warn("ClusterNode meta config clone failed: {s}", .{@errorName(err)});
                    if (meta_first_err == null) meta_first_err = err;
                }
            } else {
                self.raft_host.refreshGroupHardState(t.meta_group) catch |err| {
                    if (err == error.NoSpaceLeft or err == error.JournalSpaceExhausted) self.disk_guard.tripEnospc();
                    std.log.warn("ClusterNode meta refreshGroupHardState failed: {s}", .{@errorName(err)});
                    if (meta_first_err == null) meta_first_err = err;
                };
            }
        }
        self.raft_lock.unlock(self.io);
    } else {
        self.raft_lock.lockUncancelable(self.io);
        if (self.raft_host.groups.contains(t.meta_group)) {
            self.raft_host.refreshGroupHardState(t.meta_group) catch |err| {
                if (err == error.NoSpaceLeft or err == error.JournalSpaceExhausted) self.disk_guard.tripEnospc();
                std.log.warn("ClusterNode meta refreshGroupHardState failed: {s}", .{@errorName(err)});
                if (meta_first_err == null) meta_first_err = err;
            };
        }
        self.raft_lock.unlock(self.io);
    }

    // 2. Run heavy per-shard disk IO (`BRIMAGE6` + `BRCSR002` + `BodyStore` + `shard.ckpt`)
    //    in parallel across `workers` on `work_exec` OUTSIDE `raft_lock`, then acquire
    //    `raft_lock` briefly for O(1) `compactRaftGroup`!
    const CkptResult = struct {
        sid: u64,
        w: *ShardWorker,
        fence: shard_worker.CheckpointFence,
        receipt: ?ShardEngine.CheckpointReceipt = null,
        err: ?anyerror = null,
        group: *runtime_parallel.ParallelGroup(@This()) = undefined,
        work_node: run.Node = undefined,
        submitted: bool = false,

        pub fn execute(r: *@This()) void {
            if (r.w.saveCheckpointDiskWithFence(r.fence)) |rcpt| {
                r.receipt = rcpt;
            } else |err| {
                r.err = err;
            }
        }
    };

    const results = try self.allocator.alloc(CkptResult, workers.items.len);
    defer self.allocator.free(results);

    for (workers.items, results) |entry, *res| {
        res.* = .{
            .sid = entry.sid,
            .w = entry.w,
            .fence = rev_fence,
        };
    }

    if (results.len > 1 and !self.work_exec.isCurrent()) {
        // Pre-wait reverse fences on the caller thread (outside `work_exec`) and
        // run worker pool jobs with `leaf_fence` (`wait_safe = null`) so `work_exec`
        // stays a strict leaf pool with zero dependency on `rev_exec`.
        for (results[1..]) |*res| {
            const snap_idx = res.w.currentAppliedIndex();
            if (!reverse_coordinator.isCheckpointSafe(self, res.sid, snap_idx)) {
                _ = reverse_coordinator.waitCheckpointSafeCb(self, res.sid, snap_idx, 200 * std.time.ns_per_ms);
            }
            res.fence = leaf_fence;
        }
        var group = runtime_parallel.ParallelGroup(CkptResult){ .exec = self.work_exec, .priority = .data };
        defer group.join();
        group.dispatch(results, 1);
        for (results) |*res| {
            if (!res.submitted) {
                res.fence = rev_fence;
                res.execute();
            }
        }
        group.join();
        // If a concurrent commit raced into a shard during parallel fan-out,
        // give it one bounded retry on the caller thread with `rev_fence`.
        for (results[1..]) |*res| {
            if (res.err) |err_val| if (err_val == error.ReverseDrainPending) {
                res.err = null;
                if (res.w.saveCheckpointDiskWithFence(rev_fence)) |rcpt| {
                    res.receipt = rcpt;
                } else |err| {
                    res.err = err;
                }
            };
        }
    } else {
        const fence_here = if (self.work_exec.isCurrent()) leaf_fence else rev_fence;
        for (results) |*res| {
            if (res.w.saveCheckpointDiskWithFence(fence_here)) |rcpt| {
                res.receipt = rcpt;
            } else |err| {
                res.err = err;
            }
        }
    }

    var first_err: ?anyerror = null;
    for (results) |res| {
        if (res.err) |err| {
            if (err == error.ReverseDrainPending) {
                // Safe deferral (`ZS-261`): source shard still has unacked cross-shard
                // reverse deltas; keep `shard.ckpt` & WAL uncompacted until target commits!
                std.log.info("ClusterNode shard={d} checkpoint deferred (unacked cross-shard reverse deltas pending)", .{res.sid});
                continue;
            }
            if (err == error.NoSpaceLeft or err == error.JournalSpaceExhausted) {
                self.disk_guard.tripEnospc();
            }
            std.log.warn("ClusterNode shard={d} checkpoint disk save failed: {s}", .{ res.sid, @errorName(err) });
            if (first_err == null) first_err = err;
            continue;
        }
        const receipt = res.receipt orelse continue;
        if (!reverse_coordinator.isCheckpointSafe(self, res.sid, receipt.applied_index)) {
            std.log.info("ClusterNode shard={d} WAL compact deferred at idx={d} (reverse deltas pending)", .{ res.sid, receipt.applied_index });
            continue;
        }
        self.raft_lock.lockUncancelable(self.io);
        const unlinked = res.w.engine.compactRaftGroup(&self.raft_host, receipt) catch |err| blk: {
            if (err == error.NoSpaceLeft or err == error.JournalSpaceExhausted) {
                self.disk_guard.tripEnospc();
            }
            std.log.warn("ClusterNode shard={d} compactRaftGroup failed: {s}", .{ res.sid, @errorName(err) });
            break :blk 0;
        };
        self.raft_lock.unlock(self.io);
        self.router.observeClosed(res.sid, res.w.currentClosedTs()) catch {};
        _ = self.checkpoints_written_count.fetchAdd(1, .monotonic);
        if (unlinked != 0) _ = self.wal_unlinked_count.fetchAdd(unlinked, .monotonic);
    }
    // Unpin any idle groups holding older WAL segments, and when under disk
    // pressure or graceful shutdown roll & unlink a fully-compacted active segment (`ZS-443`).
    const force_roll = self.disk_guard.stage() != .ok or self.stopping.load(.acquire);
    self.raft_lock.lockUncancelable(self.io);
    const reclaimed = self.raft_host.reclaimWalSegments(force_roll) catch |err| blk_rec: {
        if (err == error.NoSpaceLeft or err == error.JournalSpaceExhausted) self.disk_guard.tripEnospc();
        std.log.warn("ClusterNode reclaimWalSegments failed: {s}", .{@errorName(err)});
        if (first_err == null) first_err = err;
        break :blk_rec 0;
    };
    self.raft_lock.unlock(self.io);
    if (reclaimed != 0) _ = self.wal_unlinked_count.fetchAdd(reclaimed, .monotonic);
    _ = self.disk_guard.refresh();
    if (first_err) |e| return e;
    if (meta_first_err) |e| return e;
}

pub fn waitAllShardsApplyIdle(self: *ClusterNode) void {
    // Drain in bounded stack batches ordered by `shard_id` (zero heap allocation,
    // so OOM can never silently skip waiting on any local shard's apply pipeline).
    var has_cursor = false;
    var cursor_sid: u64 = 0;
    while (true) {
        var batch_sids: [64]u64 = undefined;
        var batch_workers: [64]*ShardWorker = undefined;
        var count: usize = 0;
        {
            self.raft_lock.lockUncancelable(self.io);
            defer self.raft_lock.unlock(self.io);
            var sit = self.local_shards.iterator();
            while (sit.next()) |kv| {
                const sid = kv.key_ptr.*;
                if (has_cursor and sid <= cursor_sid) continue;
                if (count == batch_sids.len and sid >= batch_sids[count - 1]) continue;
                var pos: usize = count;
                if (count < batch_sids.len) {
                    count += 1;
                } else {
                    pos = count - 1;
                }
                while (pos > 0 and sid < batch_sids[pos - 1]) : (pos -= 1) {
                    batch_sids[pos] = batch_sids[pos - 1];
                    batch_workers[pos] = batch_workers[pos - 1];
                }
                batch_sids[pos] = sid;
                batch_workers[pos] = kv.value_ptr.*;
            }
            for (batch_workers[0..count]) |*wp| {
                wp.* = wp.*.retain();
            }
        }
        if (count == 0) break;
        for (batch_workers[0..count]) |w| {
            w.waitApplyIdle();
            self.releaseShardWorker(w);
        }
        cursor_sid = batch_sids[count - 1];
        has_cursor = true;
        if (count < batch_sids.len) break;
    }
}

pub fn checkAllShardsHealthy(self: *ClusterNode) !void {
    var workers: std.ArrayList(*ShardWorker) = .empty;
    defer {
        for (workers.items) |w| self.releaseShardWorker(w);
        workers.deinit(self.allocator);
    }
    {
        self.raft_lock.lockUncancelable(self.io);
        defer self.raft_lock.unlock(self.io);
        try workers.ensureTotalCapacity(self.allocator, self.local_shards.count());
        var sit = self.local_shards.valueIterator();
        while (sit.next()) |wp| {
            workers.appendAssumeCapacity(wp.*.retain());
        }
    }
    for (workers.items) |w| {
        if (w.applyFailure()) |ferr| return ferr;
    }
}

const FollowerInstallJob = struct {
    node: *ClusterNode,
    pi: raft_host.PendingInstall,
    work_node: run.Node = undefined,

    fn runWorker(ptr: *anyopaque) void {
        const self: *FollowerInstallJob = @ptrCast(@alignCast(ptr));
        const node = self.node;
        var pi = self.pi;
        const group = pi.group;
        node.allocator.destroy(self);
        defer {
            pi.deinit(node.allocator);
            node.install.endGroup(node.io, group);
        }
        if (node.stopping.load(.acquire)) return;
        cluster_rebalance.handleFollowerInstall(node, pi);
    }
};

pub fn scheduleFollowerInstall(self: *ClusterNode, pi: *raft_host.PendingInstall) void {
    if (self.stopping.load(.acquire)) {
        pi.deinit(self.allocator);
        return;
    }
    if (!self.install.tryBeginGroup(self.allocator, self.io, pi.group)) {
        pi.deinit(self.allocator);
        return;
    }

    const job = self.allocator.create(FollowerInstallJob) catch {
        self.install.endGroup(self.io, pi.group);
        pi.deinit(self.allocator);
        return;
    };
    job.* = .{
        .node = self,
        .pi = pi.*,
        .work_node = .{ .context = job, .run = FollowerInstallJob.runWorker },
    };
    var node_ptr: ?*run.Node = &job.work_node;
    self.rev_exec.submit(&node_ptr, .data) catch {
        var owned = job.pi;
        const group = owned.group;
        self.allocator.destroy(job);
        owned.deinit(self.allocator);
        self.install.endGroup(self.io, group);
    };
}

const ReconcileLocalShardsJob = struct {
    node: *ClusterNode,
    work_node: run.Node = undefined,

    fn runWorker(ptr: *anyopaque) void {
        const self: *ReconcileLocalShardsJob = @ptrCast(@alignCast(ptr));
        const node = self.node;
        node.allocator.destroy(self);
        while (true) {
            if (!node.stopping.load(.acquire)) {
                const synced = cluster_control.syncMetaFromLeaderChecked(node);
                if (synced) {
                    node.syncLocalKeyringFromMeta() catch |err| {
                        std.log.warn("ClusterNode keyring sync failed (will retry): {s}", .{@errorName(err)});
                        node.install.meta_reconcile_needed.store(true, .release);
                    };
                }
                if (synced and !node.install.boot_layout_reconciled.swap(true, .acq_rel)) {
                    node.mgmt_lock.lockUncancelable(node.io);
                    cluster_control.reconcileOrphanedLayoutTasks(node);
                    @import("cluster_backup.zig").reconcileOrphanedBackupRestoreTasks(node);
                    cluster_lifecycle.reconcileOrphanedByQueryTasks(node);
                    node.mgmt_lock.unlock(node.io);
                }
                cluster_rebalance.reconcileLocalShardsFromMeta(node, synced);
            }
            if (!node.install.finishReconcileOrContinue(node.io, node.stopping.load(.acquire))) break;
        }
    }
};

pub fn scheduleReconcileLocalShards(self: *ClusterNode) void {
    if (self.stopping.load(.acquire)) return;
    if (!self.install.tryBeginReconcile(self.io)) return;

    const job = self.allocator.create(ReconcileLocalShardsJob) catch {
        self.install.cancelReconcile(self.io);
        self.install.meta_reconcile_needed.store(true, .release);
        return;
    };
    job.* = .{
        .node = self,
        .work_node = .{ .context = job, .run = ReconcileLocalShardsJob.runWorker },
    };
    var node_ptr: ?*run.Node = &job.work_node;
    // Run on `cpu_exec` (NOT `rev_exec`) because orphan reconciliation calls
    // `submitToMetaLeader`, keeping `rev_exec` free of reverse-direction DAG edges.
    self.cpu_exec.submit(&node_ptr, .data) catch {
        self.allocator.destroy(job);
        self.install.cancelReconcile(self.io);
        self.install.meta_reconcile_needed.store(true, .release);
    };
}

pub fn waitFollowerInstallsIdle(self: *ClusterNode) void {
    self.install.waitJobsIdle(self.io);
}

pub fn waitAsyncMgmtJobsIdle(self: *ClusterNode) void {
    self.tasks.waitAsyncIdle(self.io);
}

const BackgroundCheckpointJob = struct {
    node: *ClusterNode,
    work_node: run.Node = undefined,

    fn runWorker(ptr: *anyopaque) void {
        const self: *BackgroundCheckpointJob = @ptrCast(@alignCast(ptr));
        const node = self.node;
        node.allocator.destroy(self);
        while (true) {
            if (!node.stopping.load(.acquire)) {
                node.checkpointAllLocalShardsInner(false) catch |err| {
                    std.log.warn("ClusterNode async checkpoint failed: {s}", .{@errorName(err)});
                };
            }
            if (node.ckpt.finishCycleOrContinue(node.io, node.stopping.load(.acquire))) {
                continue;
            }
            break;
        }
    }
};

pub fn scheduleBackgroundCheckpoint(self: *ClusterNode) void {
    if (!self.ckpt.tryBeginSchedule(self.io)) return;

    const job = self.allocator.create(BackgroundCheckpointJob) catch {
        self.ckpt.cancelSchedule(self.io);
        return;
    };
    job.* = .{
        .node = self,
        .work_node = .{ .context = job, .run = BackgroundCheckpointJob.runWorker },
    };
    var wn: ?*run.Node = &job.work_node;
    // Submit background checkpointing onto `write_exec` so it never starves
    // low-latency `.search` requests on `cpu_exec` (`ZS-442`).
    self.write_exec.submit(&wn, .data) catch {
        self.allocator.destroy(job);
        self.ckpt.cancelSchedule(self.io);
    };
}

pub fn waitBackgroundCheckpoint(self: *ClusterNode) void {
    // Wait until any in-flight background checkpoint finishes before teardown
    // so `destroy()` never frees `local_shards` / `native_env` under an active job (`ZS-369`).
    self.ckpt.waitIdle(self.io);
}

// -------------------------------------------------------------------------
// Background Raft / Multi-Client Group-Commit / Gossip Event Loop
// -------------------------------------------------------------------------
/// Returns true if shard `sid` is currently fenced in RAM (`topology_fenced`)
/// OR if the local leader's authoritative post-`deliver` Raft log tail
/// `(applied_index .. log.last()]` contains an unapplied `BRSHDFRZ(frozen=true)`
/// — O(1) RAM lookup via `RaftHost.effectiveFreezeTail`, zero disk WAL I/O under `raft_lock` (`ZS-372`).
pub fn isShardProposalFrozenLocked(self: *ClusterNode, gid: t.GroupId, sid: u64) bool {
    return isShardProposalFrozenImpl(self, gid, sid, false);
}

fn isShardProposalFrozenImpl(self: *ClusterNode, gid: t.GroupId, sid: u64, durable_only: bool) bool {
    const w = self.local_shards.get(sid) orelse return false;
    const base_fenced = if (durable_only) w.isDurablyFrozen() else w.isTopologyFenced();
    return self.raft_host.effectiveFreezeTail(gid, sid, base_fenced);
}

pub fn raftLoop(self: *ClusterNode) void {
    self.raft_thread_id.store(std.Thread.getCurrentId(), .release);
    // Wake & fail any queued or in-flight proposal waiters immediately when `raftLoop`
    // exits on shutdown so in-process callers (e.g. embedded HTTP workers joining before
    // `node.destroy()`) never stall until proposal timeout expires.
    defer {
        self.queue_lock.lockUncancelable(self.io);
        for (self.pending_proposals.items) |pp| {
            failProposal(self.io, pp, error.NodeStopped);
            pp.release(self.allocator);
        }
        self.pending_proposals.clearRetainingCapacity();
        self.queue_lock.unlock(self.io);

        self.raft_lock.lockUncancelable(self.io);
        var wit = self.inflight_waiters.valueIterator();
        while (wit.next()) |pp_ptr| {
            failProposal(self.io, pp_ptr.*, error.NodeStopped);
            pp_ptr.*.release(self.allocator);
        }
        self.inflight_waiters.clearRetainingCapacity();
        self.raft_lock.unlock(self.io);
    }
    const tick_ns: i96 = @intCast(self.plan.tick_ms * std.time.ns_per_ms);
    var next_tick = std.Io.Clock.awake.now(self.io).nanoseconds + tick_ns;
    var last_gossip = std.Io.Clock.awake.now(self.io).nanoseconds;
    var last_disk_check = last_gossip;
    var last_pressure_ckpt = last_gossip;
    var tick_seq: u64 = 1;
    var prng = std.Random.DefaultPrng.init(self.node_id *% 0x9E3779B97F4A7C15 ^ @as(u64, @truncate(@as(u96, @bitCast(next_tick)))));
    var immediate_pass = false;
    var last_ckpt_batch: u64 = 0;
    var wal_enospc_active = false;
    var wal_enospc_backoff_until: i96 = 0;
    var last_enospc_ckpt: i96 = 0;

    while (!self.stopping.load(.acquire)) {
        var inbound_batch: std.ArrayList(InboundRaftFrame) = .empty;
        var prop_batch: std.ArrayList(*PendingProposal) = .empty;
        var local_rev_batch: std.ArrayList(reverse_coordinator.LocalRevProposal) = .empty;
        var read_fence_batch: std.ArrayList(cluster_node.ReadFenceRequest) = .empty;
        defer read_fence_batch.deinit(self.allocator);

        if (wal_enospc_active) {
            // Bounded ENOSPC recovery wait (`[C1]`): wait out backoff on `queue_cond`
            // without busy-spinning on inbound Raft frames, cap inbound frame backlog,
            // fast-fail new proposals cleanly, refresh disk headroom outside `raft_lock`,
            // and skip `deliver`/`propose`/`tickAll` while `pending_persists` is stuck.
            var now_e = std.Io.Clock.awake.now(self.io).nanoseconds;
            self.queue_lock.lockUncancelable(self.io);
            while (!self.stopping.load(.acquire) and now_e < wal_enospc_backoff_until and self.pending_proposals.items.len == 0) {
                const rem_ns: u64 = @intCast(wal_enospc_backoff_until - now_e);
                self.queue_cond.waitTimeout(self.io, &self.queue_lock, .{
                    .duration = .{ .raw = .fromNanoseconds(@intCast(rem_ns)), .clock = .awake },
                }) catch {};
                now_e = std.Io.Clock.awake.now(self.io).nanoseconds;
            }
            if (self.stopping.load(.acquire)) {
                self.queue_lock.unlock(self.io);
                return;
            }
            // Inbound Raft frames are already strictly bounded in `onPeerRaft` (`ZS-369`).
            std.mem.swap(std.ArrayList(*PendingProposal), &prop_batch, &self.pending_proposals);
            std.mem.swap(std.ArrayList(cluster_node.ReadFenceRequest), &read_fence_batch, &self.pending_read_fences);
            self.queue_lock.unlock(self.io);

            if (prop_batch.items.len != 0) {
                self.raft_lock.lockUncancelable(self.io);
                for (prop_batch.items) |pp| {
                    const is_ldr = self.raft_host.isLeader(pp.group);
                    if (!is_ldr) {
                        failProposal(self.io, pp, error.NotLeader);
                    } else if (pp.group != t.meta_group and !shard_codec.isFreezeBarrierPayload(pp.payload.bytes()) and shard_state.batchContainsNonDelete(pp.payload.bytes())) {
                        self.disk_guard.recordFloodRejection();
                        failProposal(self.io, pp, error.DiskFloodStage);
                    } else {
                        failProposal(self.io, pp, error.NoSpaceLeft);
                    }
                    pp.release(self.allocator);
                }
                self.raft_lock.unlock(self.io);
                prop_batch.deinit(self.allocator);
                prop_batch = .empty;
                if (now_e < wal_enospc_backoff_until) continue;
            }

            self.disk_guard.requestRefresh();
            if (!self.ckpt.isRunning() and now_e - last_enospc_ckpt >= std.time.ns_per_s) {
                last_enospc_ckpt = now_e;
                self.scheduleBackgroundCheckpoint();
            }
        } else {
            self.queue_lock.lockUncancelable(self.io);
            const now = std.Io.Clock.awake.now(self.io).nanoseconds;
            const has_urgent_rev = self.pending_local_revs.items.len != 0 and
                (self.rev_flush_requested or self.pending_local_revs.items.len >= 32);
            const has_work = immediate_pass or
                self.raft_wakeup_requested or
                self.pending_proposals.items.len != 0 or
                self.pending_read_fences.items.len != 0 or
                has_urgent_rev or
                self.inbound_raft.items.len != 0;
            if (!has_work and now < next_tick) {
                const wait_ns: u64 = @intCast(next_tick - now);
                self.queue_cond.waitTimeout(self.io, &self.queue_lock, .{
                    .duration = .{ .raw = .fromNanoseconds(@intCast(wait_ns)), .clock = .awake },
                }) catch {};
            }
            const was_rev_flush = self.rev_flush_requested;
            self.rev_flush_requested = false;
            self.raft_wakeup_requested = false;
            immediate_pass = false;
            if (self.stopping.load(.acquire)) {
                self.queue_lock.unlock(self.io);
                return;
            }
            std.mem.swap(std.ArrayList(InboundRaftFrame), &inbound_batch, &self.inbound_raft);
            self.inbound_raft_bytes = 0;
            std.mem.swap(std.ArrayList(*PendingProposal), &prop_batch, &self.pending_proposals);
            std.mem.swap(std.ArrayList(cluster_node.ReadFenceRequest), &read_fence_batch, &self.pending_read_fences);
            const drain_revs_now = prop_batch.items.len != 0 or
                was_rev_flush or
                self.pending_local_revs.items.len >= 32 or
                std.Io.Clock.awake.now(self.io).nanoseconds >= next_tick;
            if (drain_revs_now) {
                std.mem.swap(std.ArrayList(reverse_coordinator.LocalRevProposal), &local_rev_batch, &self.pending_local_revs);
            }
            self.queue_lock.unlock(self.io);
        }

        self.raft_lock.lockUncancelable(self.io);

        var remote_revs: std.ArrayList(reverse_coordinator.OutboundRemoteRev) = .empty;
        var trigger_reconcile = false;
        var force_read_gossip = false;
        const now2 = std.Io.Clock.awake.now(self.io).nanoseconds;

        if (!wal_enospc_active or self.raft_host.pending_persists.items.len == 0) {
            if (self.wal_key_rotate_pending.load(.acquire)) {
                if (self.raft_host.wal.rotateActiveKey()) |rotated| {
                    self.wal_key_rotate_pending.store(false, .release);
                    if (rotated) self.raft_cond.broadcast(self.io);
                } else |err| {
                    std.log.err("ClusterNode SharedWal rotateActiveKey failed: {s}", .{@errorName(err)});
                    if (err == error.NoSpaceLeft or err == error.JournalSpaceExhausted) {
                        self.disk_guard.tripEnospc();
                        wal_enospc_active = true;
                        wal_enospc_backoff_until = now2 + 200 * std.time.ns_per_ms;
                    } else {
                        self.failure = err;
                        self.failed_atomic.store(true, .release);
                        var wit_r = self.inflight_waiters.valueIterator();
                        while (wit_r.next()) |pp| {
                            failProposal(self.io, pp.*, err);
                            pp.*.release(self.allocator);
                        }
                        self.inflight_waiters.clearRetainingCapacity();
                        self.raft_lock.unlock(self.io);
                        for (inbound_batch.items) |rf| self.allocator.free(rf.bytes);
                        inbound_batch.deinit(self.allocator);
                        for (prop_batch.items) |pp| {
                            failProposal(self.io, pp, err);
                            pp.release(self.allocator);
                        }
                        prop_batch.deinit(self.allocator);
                        for (local_rev_batch.items) |lr| lr.deinit(self.allocator);
                        reverse_coordinator.subInflight(self, local_rev_batch.items.len);
                        local_rev_batch.deinit(self.allocator);
                        reverse_coordinator.dropOutboundRemoteRevs(self, &remote_revs);
                        self.stop();
                        return;
                    }
                }
            }
            for (inbound_batch.items) |rf| {
                defer self.allocator.free(rf.bytes);
                if (frame.decode(self.allocator, rf.bytes, peer_rpc.max_frame_bytes)) |decoded_val| {
                    var dec = decoded_val;
                    defer dec.deinit();
                    self.raft_host.deliver(dec.message) catch |err| {
                        if (err != error.UnknownGroup) {
                            if (err == error.NoSpaceLeft or err == error.JournalSpaceExhausted) {
                                self.disk_guard.tripEnospc();
                            }
                            std.log.warn("ClusterNode raft_host.deliver group={d} err={s}", .{ dec.message.group, @errorName(err) });
                            if (self.raft_host.groups.get(dec.message.group)) |slot| {
                                if (slot.core.faulted) {
                                    if (dec.message.group != t.meta_group) {
                                        if (self.local_shards.get(raft_host.groupScope(dec.message.group))) |w| {
                                            w.recordApplyFailure(err);
                                        }
                                    }
                                }
                            }
                        }
                    };
                } else |_| {}
            }
            inbound_batch.deinit(self.allocator);

            // Coalesce contiguous eligible proposals for the same Raft group into one
            // `proposeBatch` turn so they share a single persist record and one pipelined
            // `AppendEntries` RPC instead of serializing behind per-proposal RTTs.
            var eligible_pps: std.ArrayList(*PendingProposal) = .empty;
            defer eligible_pps.deinit(self.allocator);
            for (prop_batch.items) |pp| {
                const slot = self.raft_host.groups.get(pp.group);
                if (slot == null or slot.?.core.role != .leader) {
                    failProposal(self.io, pp, error.NotLeader);
                    pp.release(self.allocator);
                    continue;
                }
                if (pp.group != t.meta_group and !shard_codec.isFreezeBarrierPayload(pp.payload.bytes())) {
                    // `BRSHDSCH` is permitted through temporary volatile `"FRZE"` fencing
                    // (engaged by schema evolution to freeze concurrent writes across shards),
                    // while still strictly blocked by durable `BRSHDFRZ(frozen=true)` (`ZS-371`).
                    const is_schema_change = shard_codec.isSchemaChangePayload(pp.payload.bytes());
                    if (isShardProposalFrozenImpl(self, pp.group, pp.shard_id, is_schema_change)) {
                        failProposal(self.io, pp, error.TopologyFrozen);
                        pp.release(self.allocator);
                        continue;
                    }
                    if (self.disk_guard.isFloodStage() and shard_state.batchContainsNonDelete(pp.payload.bytes())) {
                        self.disk_guard.recordFloodRejection();
                        failProposal(self.io, pp, error.DiskFloodStage);
                        pp.release(self.allocator);
                        continue;
                    }
                }
                eligible_pps.append(self.allocator, pp) catch {
                    failProposal(self.io, pp, error.OutOfMemory);
                    pp.release(self.allocator);
                };
            }
            prop_batch.deinit(self.allocator);

            var pi: usize = 0;
            var group_payloads: std.ArrayList(*const t.Buffer) = .empty;
            defer group_payloads.deinit(self.allocator);
            while (pi < eligible_pps.items.len) {
                const first_pp = eligible_pps.items[pi];
                const grp = first_pp.group;
                if (grp != t.meta_group) {
                    if (self.local_shards.get(raft_host.groupScope(grp))) |w| {
                        _ = self.raft_host.clock.observeCommitted(w.currentClosedTs()) catch {};
                    }
                }
                const s = self.raft_host.groups.get(grp).?;
                const max_batch_bytes = s.core.limits.message_bytes;
                group_payloads.clearRetainingCapacity();
                var batch_bytes: usize = 0;
                var pj = pi;
                while (pj < eligible_pps.items.len and eligible_pps.items[pj].group == grp) : (pj += 1) {
                    const cand = eligible_pps.items[pj];
                    const sz = cand.payload.bytes().len + 64;
                    if (pj > pi and batch_bytes + sz > max_batch_bytes) break;
                    group_payloads.append(self.allocator, cand.payload) catch break;
                    batch_bytes += sz;
                }
                if (pj == pi) pj = pi + 1;
                const run_slice = eligible_pps.items[pi..pj];
                if (run_slice.len > 1) {
                    const before_last = s.core.log.last();
                    const prop_term = s.core.hard.term;
                    if (self.raft_host.proposeBatch(grp, group_payloads.items)) |_| {
                        const after_last = self.raft_host.groups.get(grp).?.core.log.last();
                        if (after_last >= before_last + run_slice.len) {
                            for (run_slice, 0..) |pp, off| {
                                pp.term = prop_term;
                                const entry_idx = before_last + 1 + off;
                                if (self.inflight_waiters.fetchPut(self.allocator, .{ .group = pp.group, .index = entry_idx }, pp)) |maybe_old| {
                                    if (maybe_old) |old_kv| {
                                        failProposal(self.io, old_kv.value, error.NotLeader);
                                        old_kv.value.release(self.allocator);
                                    }
                                } else |_| {
                                    failProposal(self.io, pp, error.OutOfMemory);
                                    pp.release(self.allocator);
                                }
                            }
                            pi = pj;
                            continue;
                        }
                    } else |batch_err| {
                        // Only fall back to per-item `propose` if `core.log` did NOT advance
                        // (e.g., `checkProposals` rejected total batch size before mutating log).
                        // If entries were already appended to `core.log` and `consumeTurn` failed
                        // later (e.g., OOM), never re-propose them a second time.
                        const cur_last = if (self.raft_host.groups.get(grp)) |cur_s| cur_s.core.log.last() else before_last + 1;
                        if (cur_last != before_last) {
                            for (run_slice) |pp| {
                                failProposal(self.io, pp, batch_err);
                                pp.release(self.allocator);
                            }
                            pi = pj;
                            continue;
                        }
                    }
                }
                // Single proposal or batch capacity fallback: propose individually to preserve exact per-item errors.
                for (run_slice) |pp| {
                    const slot = self.raft_host.groups.get(pp.group);
                    if (slot == null or slot.?.core.role != .leader) {
                        failProposal(self.io, pp, error.NotLeader);
                        pp.release(self.allocator);
                        continue;
                    }
                    const sg = slot.?;
                    const before_last = sg.core.log.last();
                    const prop_term = sg.core.hard.term;
                    if (self.raft_host.propose(pp.group, pp.payload)) |_| {
                        const after_last = self.raft_host.groups.get(pp.group).?.core.log.last();
                        if (after_last > before_last) {
                            pp.term = prop_term;
                            if (self.inflight_waiters.fetchPut(self.allocator, .{ .group = pp.group, .index = after_last }, pp)) |maybe_old| {
                                if (maybe_old) |old_kv| {
                                    failProposal(self.io, old_kv.value, error.NotLeader);
                                    old_kv.value.release(self.allocator);
                                }
                            } else |_| {
                                failProposal(self.io, pp, error.OutOfMemory);
                                pp.release(self.allocator);
                            }
                        } else {
                            failProposal(self.io, pp, error.NotLeader);
                            pp.release(self.allocator);
                        }
                    } else |err| {
                        failProposal(self.io, pp, err);
                        pp.release(self.allocator);
                    }
                }
                pi = pj;
            }

            reverse_coordinator.proposeLocalBatchLocked(self, local_rev_batch.items, &remote_revs);
            local_rev_batch.deinit(self.allocator);

            // 2b. On-demand Raft `ReadIndex` quorum heartbeats for waiting `.fresh` readers (`ZS-446`).
            for (read_fence_batch.items) |rf| {
                if (rf.min_ts != 0) _ = self.raft_host.clock.observeCommitted(rf.min_ts) catch {};
                _ = self.raft_host.requestReadFence(raft_host.shardGroup(rf.shard_id)) catch |err| blk_rf: {
                    if (err == error.NoSpaceLeft or err == error.JournalSpaceExhausted) self.disk_guard.tripEnospc();
                    std.log.warn("ClusterNode requestReadFence shard={d} err={s}", .{ rf.shard_id, @errorName(err) });
                    break :blk_rf false;
                };
            }
            read_fence_batch.clearRetainingCapacity();

            // 2c. Advance `closed_ts` immediately for every shard whose `ReadIndex` confirmed quorum.
            if (self.raft_host.ready_read_groups.items.len != 0) {
                for (self.raft_host.ready_read_groups.items) |gid| {
                    if (gid == t.meta_group) continue;
                    const sid = raft_host.groupScope(gid);
                    if (self.local_shards.get(sid)) |w| {
                        if (self.raft_host.canAdvanceClosedTs(gid)) {
                            _ = self.raft_host.clock.observeCommitted(w.currentClosedTs()) catch {};
                            if (self.raft_host.clock.now()) |read_ts| {
                                w.advanceClosedTs(read_ts);
                                self.router.observeClosed(sid, w.currentClosedTs()) catch {};
                                force_read_gossip = true;
                            } else |_| {}
                        }
                    }
                }
                self.raft_host.ready_read_groups.clearRetainingCapacity();
            }

            // 3. Periodic tick wheel (heartbeats, elections, idle shard `closed_ts` advance).
            if (now2 >= next_tick) {
                tick_seq += 1;
                self.raft_host.tickAll(tick_seq, prng.random().int(u64)) catch |err| {
                    if (err == error.NoSpaceLeft or err == error.JournalSpaceExhausted) self.disk_guard.tripEnospc();
                    std.log.warn("ClusterNode raft_host.tickAll err={s}", .{@errorName(err)});
                    var fit = self.raft_host.groups.iterator();
                    while (fit.next()) |gkv| {
                        if (gkv.value_ptr.*.core.faulted and gkv.key_ptr.* != t.meta_group) {
                            if (self.local_shards.get(raft_host.groupScope(gkv.key_ptr.*))) |fw| {
                                fw.recordApplyFailure(err);
                            }
                        }
                    }
                };
                next_tick = now2 + tick_ns;
                if (tick_seq % 20 == 0 and (!self.raft_host.groups.contains(t.meta_group) or self.install.boot_unmounted_wal.count() != 0 or !self.install.boot_layout_reconciled.load(.acquire))) {
                    trigger_reconcile = true;
                }
                var sit = self.local_shards.iterator();
                while (sit.next()) |kv| {
                    const w = kv.value_ptr.*;
                    if (tick_seq % 20 == 0 and w.staged_pending_meta and w.staged_at_ns > 0 and
                        now2 - w.staged_at_ns >= cluster_rebalance.staged_orphan_grace_ns)
                    {
                        const still_owned = if (self.meta.placements.get(kv.key_ptr.*)) |p| t.has(p.voters, self.node_id) else false;
                        if (!still_owned) trigger_reconcile = true;
                    }
                    const gid = raft_host.shardGroup(kv.key_ptr.*);
                    if (self.raft_host.canAdvanceClosedTs(gid)) {
                        // Ensure a newly elected slower-clock leader's HLC advances past
                        // this shard's existing closed_ts before minting future timestamps.
                        _ = self.raft_host.clock.observeCommitted(w.currentClosedTs()) catch {};
                        if (self.raft_host.clock.now()) |tick_ts| {
                            w.advanceClosedTs(tick_ts);
                            self.router.observeClosed(kv.key_ptr.*, w.currentClosedTs()) catch {};
                        } else |_| {}
                    }
                }
            }
        }

        // 3b. Leader WAL F_FULLFSYNC + follower AppendEntries pipelining (`ZS-316`):
        //     `RaftHost.consumeTurn` places ready pre-fsync messages (leader `AppendEntries`
        //     with already-durable `term`/`vote`, and `pre_vote`) into `outbox` while keeping
        //     `Vote*`/`AppendReply`/commit heartbeats/term-change frames in `held_sends`.
        //     Enqueue those ready frames onto non-blocking per-peer async TCP queues BEFORE
        //     `flushGroupCommit()` so leader `F_FULLFSYNC` overlaps with RTT + follower fsync.
        if (self.raft_host.outbox.items.len != 0) {
            var pre_out_msgs: std.ArrayList(raft_host.OutboundMessage) = .empty;
            std.mem.swap(std.ArrayList(raft_host.OutboundMessage), &pre_out_msgs, &self.raft_host.outbox);
            defer pre_out_msgs.deinit(self.allocator);
            for (pre_out_msgs.items) |*om| {
                const seq = self.raft_msg_seq.fetchAdd(1, .monotonic);
                self.rpc.sendRaft(om.message.to, om.message, seq, self.boot);
                om.deinit();
            }
        }

        // 4. Batched `SharedWal` `F_FULLFSYNC` group commit across all groups.
        const persisted = self.raft_host.flushGroupCommit() catch |err| {
            if (err == error.NoSpaceLeft or err == error.JournalSpaceExhausted) {
                // Graceful ENOSPC defense (`ZS-291`, `[C1]`): preserve in-memory Raft
                // `pending_persists` intact (zero crash / zero state corruption),
                // latch read-only `flood_stage`, fail waiting `inflight_waiters` with
                // `NoSpaceLeft` (`outcome_unknown = true`), drain already-unblocked
                // `outbox`, dispatch `remote_revs` cleanly (never drop!), and enter
                // bounded backoff until disk headroom / checkpoint reclaim recovers.
                self.disk_guard.tripEnospc();
                var wit = self.inflight_waiters.valueIterator();
                while (wit.next()) |pp| {
                    failProposal(self.io, pp.*, error.NoSpaceLeft);
                    pp.*.release(self.allocator);
                }
                self.inflight_waiters.clearRetainingCapacity();
                var err_out_msgs: std.ArrayList(raft_host.OutboundMessage) = .empty;
                std.mem.swap(std.ArrayList(raft_host.OutboundMessage), &err_out_msgs, &self.raft_host.outbox);
                const now_err = std.Io.Clock.awake.now(self.io).nanoseconds;
                const trigger_emerg_ckpt = !self.ckpt.isRunning() and (now_err - last_enospc_ckpt >= std.time.ns_per_s);
                if (trigger_emerg_ckpt) last_enospc_ckpt = now_err;
                self.raft_lock.unlock(self.io);

                for (err_out_msgs.items) |*om| {
                    const seq = self.raft_msg_seq.fetchAdd(1, .monotonic);
                    self.rpc.sendRaft(om.message.to, om.message, seq, self.boot);
                    om.deinit();
                }
                err_out_msgs.deinit(self.allocator);
                for (remote_revs.items) |rr| {
                    reverse_coordinator.dispatchRemoteBatch(self, rr.shard_id, rr.buf, rr.target_kind, rr.origin);
                }
                remote_revs.deinit(self.allocator);
                if (trigger_emerg_ckpt) self.scheduleBackgroundCheckpoint();
                wal_enospc_active = true;
                wal_enospc_backoff_until = now_err + 200 * std.time.ns_per_ms;
                continue;
            }
            std.log.err("ClusterNode SharedWal flushGroupCommit failed: {s}", .{@errorName(err)});
            self.failure = err;
            self.failed_atomic.store(true, .release);
            var wit = self.inflight_waiters.valueIterator();
            while (wit.next()) |pp| {
                failProposal(self.io, pp.*, err);
                pp.*.release(self.allocator);
            }
            self.inflight_waiters.clearRetainingCapacity();
            self.raft_lock.unlock(self.io);
            reverse_coordinator.dropOutboundRemoteRevs(self, &remote_revs);
            self.stop();
            return;
        };
        if (wal_enospc_active) immediate_pass = true;
        wal_enospc_active = false;
        if (persisted != 0) {
            _ = self.group_commits_count.fetchAdd(1, .monotonic);
            self.disk_guard.noteActivity();
        }

        // 5. Capture outbound Raft messages & follower `.install` snapshot requests.
        var out_msgs: std.ArrayList(raft_host.OutboundMessage) = .empty;
        std.mem.swap(std.ArrayList(raft_host.OutboundMessage), &out_msgs, &self.raft_host.outbox);
        var pending_installs: std.ArrayList(raft_host.PendingInstall) = .empty;
        std.mem.swap(std.ArrayList(raft_host.PendingInstall), &pending_installs, &self.raft_host.pending_installs);

        // 6a. Fail any `inflight_waiters` whose group stepped down or advanced term before `drainCommittedLocked`.
        //     Uses zero-allocation stack batches so OOM never leaves deposed-leader waiters hanging.
        while (self.inflight_waiters.count() != 0) {
            var stale_batch: [64]WaitKey = undefined;
            var stale_n: usize = 0;
            var wit = self.inflight_waiters.iterator();
            while (wit.next()) |kv| {
                const slot = self.raft_host.groups.get(kv.key_ptr.group);
                const still_same_leader = if (slot) |s| (s.core.role == .leader and s.core.hard.term == kv.value_ptr.*.term) else false;
                if (!still_same_leader) {
                    stale_batch[stale_n] = kv.key_ptr.*;
                    stale_n += 1;
                    if (stale_n == stale_batch.len) break;
                }
            }
            if (stale_n == 0) break;
            for (stale_batch[0..stale_n]) |wk| {
                if (self.inflight_waiters.fetchRemove(wk)) |kv| {
                    failProposal(self.io, kv.value, error.NotLeader);
                    kv.value.release(self.allocator);
                }
            }
            if (stale_n < stale_batch.len) break;
        }

        reverse_coordinator.scrubStaleLocalRevsLocked(self, &remote_revs);

        // 6b. Apply `Meta-Raft` entries synchronously and O(1)-enqueue committed
        //     data-shard entries onto per-shard FIFO `apply_queue`s.
        var ready_waiters: std.ArrayList(*PendingProposal) = .empty;
        var to_schedule: std.ArrayList(*ShardWorker) = .empty;
        var mismatched_local_revs: std.ArrayList(reverse_coordinator.TrackedLocalRevWithShard) = .empty;
        defer mismatched_local_revs.deinit(self.allocator);
        self.drainCommittedLocked(&ready_waiters, &to_schedule, &mismatched_local_revs) catch |err| {
            const head_is_meta = self.raft_host.committed.items.len != 0 and self.raft_host.committed.items[0].group == t.meta_group;
            if (head_is_meta and err != error.OutOfMemory) {
                std.log.err("ClusterNode FATAL Meta-Raft apply error={s}; stopping node to prevent head-of-line livelock", .{@errorName(err)});
                self.failure = err;
                self.failed_atomic.store(true, .release);
                var wit_f = self.inflight_waiters.valueIterator();
                while (wit_f.next()) |pp| {
                    failProposal(self.io, pp.*, err);
                    pp.*.release(self.allocator);
                }
                self.inflight_waiters.clearRetainingCapacity();
                for (ready_waiters.items) |pp| {
                    failProposal(self.io, pp, err);
                    pp.release(self.allocator);
                }
                ready_waiters.deinit(self.allocator);
                for (to_schedule.items) |sw| self.releaseShardWorkerDeferred(sw);
                to_schedule.deinit(self.allocator);
                for (out_msgs.items) |*om| om.deinit();
                out_msgs.deinit(self.allocator);
                for (pending_installs.items) |*pi| pi.deinit(self.allocator);
                pending_installs.deinit(self.allocator);
                for (mismatched_local_revs.items) |mm| {
                    mm.payload.release();
                    if (mm.target_kind) |tk| self.allocator.free(tk);
                }
                reverse_coordinator.subInflight(self, mismatched_local_revs.items.len);
                mismatched_local_revs.clearRetainingCapacity();
                self.raft_lock.unlock(self.io);
                reverse_coordinator.dropOutboundRemoteRevs(self, &remote_revs);
                self.stop();
                return;
            }
            std.log.warn("ClusterNode drainCommittedLocked transient err={s}", .{@errorName(err)});
        };
        reverse_coordinator.rerouteMismatchedLocalRevs(self, mismatched_local_revs.items, &remote_revs);

        // Capture updated leader map, gossip payload, and any shards whose buffered bulk
        // docs/edges have been idle >= 250ms (so follower `.fresh` reads never stall).
        var gossip_entries: std.ArrayList(peer_rpc.GossipEntry) = .empty;
        var idle_bulk_flushes: std.ArrayList(*ShardWorker) = .empty;
        const do_gossip = force_read_gossip or (now2 - last_gossip) >= 30 * std.time.ns_per_ms;
        if (do_gossip) last_gossip = now2;

        var wake_ttl_reaper = false;
        var git = self.raft_host.groups.iterator();
        while (git.next()) |kv| {
            const gid = kv.key_ptr.*;
            const slot = kv.value_ptr.*;
            if (gid != t.meta_group) {
                const sid = raft_host.groupScope(gid);
                self.leader_lock.lockUncancelable(self.io);
                if (slot.core.leader != 0) {
                    self.recordShardLeaderHintLocked(sid, slot.core.leader, slot.core.hard.term);
                }
                for (self.route_cache.items) |*re| {
                    if (re.shard_id == sid) {
                        re.is_local_leader = (slot.core.role == .leader);
                        if (slot.core.leader != 0) re.leader_hint = slot.core.leader;
                        break;
                    }
                }
                self.leader_lock.unlock(self.io);
                if (self.local_shards.get(sid)) |w| {
                    const is_now_leader = (slot.core.role == .leader);
                    if (is_now_leader) {
                        reverse_coordinator.takeoverFollowerDeltasLocked(self, w);
                    }
                    const was_leader = w.setIsLeader(is_now_leader);
                    if (is_now_leader and !was_leader and w.minExpiresAtMs() < std.math.maxInt(u64)) {
                        wake_ttl_reaper = true;
                    }
                    if (do_gossip and w.hasIdleBulkPending(now2, 250 * std.time.ns_per_ms)) {
                        if (!w.bulk.idle_flush_scheduled.swap(true, .acq_rel)) {
                            const rw = w.retain();
                            idle_bulk_flushes.append(self.allocator, rw) catch {
                                w.bulk.idle_flush_scheduled.store(false, .release);
                                self.releaseShardWorkerDeferred(rw);
                            };
                        }
                    }
                    if (do_gossip and is_now_leader) {
                        const app_idx = w.currentAppliedIndex();
                        var rev_acked = reverse_coordinator.safeAckedIndex(self, sid, app_idx);
                        if (w.minFollowerRevIndex()) |min_f| {
                            rev_acked = @min(rev_acked, min_f -| 1);
                        }
                        gossip_entries.append(self.allocator, .{
                            .shard_id = sid,
                            .closed_ts = w.currentClosedTs(),
                            .leader_node = self.node_id,
                            .commit_index = app_idx,
                            .term = slot.core.hard.term,
                            .reverse_acked_index = rev_acked,
                        }) catch {};
                    }
                }
            }
        }

        if (reverse_coordinator.flushQueuedDeltasLocked(self, &remote_revs)) {
            immediate_pass = true;
        }

        for (ready_waiters.items) |pp| {
            pp.lock.lockUncancelable(self.io);
            pp.done = true;
            pp.cond.broadcast(self.io);
            pp.lock.unlock(self.io);
            pp.release(self.allocator);
        }
        ready_waiters.deinit(self.allocator);

        const cur_wal_batch = self.raft_host.wal.batch_count;
        var log_pressure = false;
        var gpit = self.raft_host.groups.valueIterator();
        while (gpit.next()) |slot_ptr| {
            if (slot_ptr.*.core.log.entries.items.len >= 4096) {
                log_pressure = true;
                break;
            }
        }
        const wal_pressure = self.raft_host.wal.total_disk_bytes >= self.plan.checkpoint_wal_bytes and
            self.raft_host.wal.segments.items.len >= 2;
        const need_ckpt = !self.ckpt.isRunning() and
            (wal_pressure or log_pressure) and
            cur_wal_batch >= last_ckpt_batch + 16;

        // Collect local shards whose live micro-part count exceeds `max_parts_atomic`
        // for lightweight non-blocking online tier compaction (`ZS-447`).
        var compact_shards: [8]*ShardWorker = undefined;
        var compact_count: usize = 0;
        if (!self.stopping.load(.acquire)) {
            var lsit = self.local_shards.valueIterator();
            while (lsit.next()) |w_ptr| {
                if (compact_count >= compact_shards.len) break;
                const w = w_ptr.*;
                if (w.needsOnlineCompaction()) {
                    if (w.compacting_atomic.cmpxchgStrong(false, true, .acq_rel, .acquire) == null) {
                        compact_shards[compact_count] = w.retain();
                        compact_count += 1;
                    }
                }
            }
        }

        if (self.route_cache_dirty.load(.acquire)) {
            self.refreshRouteCacheLocked();
        }
        if (self.draining.load(.acquire)) {
            self.raft_cond.broadcast(self.io);
        }
        self.raft_lock.unlock(self.io);

        for (compact_shards[0..compact_count]) |w| {
            scheduleOnlineCompaction(self, w);
        }

        for (to_schedule.items) |w| {
            self.scheduleShardApply(w);
        }
        to_schedule.deinit(self.allocator);

        for (idle_bulk_flushes.items) |w| {
            scheduleIdleBulkFlush(self, w);
        }
        idle_bulk_flushes.deinit(self.allocator);

        for (out_msgs.items) |*om| {
            const seq = self.raft_msg_seq.fetchAdd(1, .monotonic);
            self.rpc.sendRaft(om.message.to, om.message, seq, self.boot);
            om.deinit();
        }
        out_msgs.deinit(self.allocator);

        if (gossip_entries.items.len != 0) {
            self.rpc.broadcastGossip(gossip_entries.items);
        }
        gossip_entries.deinit(self.allocator);

        for (pending_installs.items) |*pi| {
            self.scheduleFollowerInstall(pi);
        }
        pending_installs.deinit(self.allocator);

        for (remote_revs.items) |rr| {
            reverse_coordinator.dispatchRemoteBatch(self, rr.shard_id, rr.buf, rr.target_kind, rr.origin);
        }
        remote_revs.deinit(self.allocator);
        reverse_coordinator.drainDueRetries(self);

        const now_disk = std.Io.Clock.awake.now(self.io).nanoseconds;
        var disk_pressure_ckpt = false;
        if (now_disk - last_disk_check >= 500 * std.time.ns_per_ms) {
            last_disk_check = now_disk;
            self.snap_streams.scheduleReapIfNeeded(self, now_disk);
            const dstage = self.disk_guard.stage();
            if (dstage != .ok and !self.ckpt.isRunning() and
                (now_disk - last_pressure_ckpt >= 2 * std.time.ns_per_s or cur_wal_batch > last_ckpt_batch))
            {
                last_pressure_ckpt = now_disk;
                disk_pressure_ckpt = true;
            }
        }

        if (need_ckpt or disk_pressure_ckpt) {
            last_ckpt_batch = cur_wal_batch;
            self.scheduleBackgroundCheckpoint();
        }
        if (trigger_reconcile or self.install.meta_reconcile_needed.swap(false, .acq_rel)) {
            self.scheduleReconcileLocalShards();
        }
        if (wake_ttl_reaper or self.ttl.wakeup_requested.load(.acquire)) {
            self.notifyTtlReaper();
        }
        if (self.retired.reap_needed.load(.acquire)) {
            self.scheduleReapRetiredShards();
        }
        if (self.tasks.shard_apply_retry_needed.swap(false, .acq_rel)) {
            retryPendingShardApplies(self);
        }
    }
}

/// Callback installed on `ShardWorker.apply_drainer` at mount time so any
/// non-`raftLoop` `waitApplyIdle()` caller can drain deferred commits directly (`ZS-372`).
pub fn drainShardApplyCb(ctx: *anyopaque, worker: *ShardWorker) void {
    const node: *ClusterNode = @ptrCast(@alignCast(ctx));
    ShardApplyJob.drainWorker(node, worker);
}

const ReapRetiredShardsJob = struct {
    node: *ClusterNode,
    work_node: run.Node = undefined,

    fn runWorker(ptr: *anyopaque) void {
        const self: *@This() = @ptrCast(@alignCast(ptr));
        const n = self.node;
        n.allocator.destroy(self);
        defer n.tasks.endAsyncJob(n.io);
        while (true) {
            _ = n.retired.reap_needed.swap(false, .seq_cst);
            n.reapRetiredShards();
            n.retired.reap_running.store(false, .seq_cst);
            // Strict `.seq_cst` StoreLoad re-check so no concurrent `markReapNeeded()` is missed.
            if (!n.retired.reap_needed.load(.seq_cst) or n.stopping.load(.acquire)) break;
            if (n.retired.reap_running.swap(true, .seq_cst)) break;
        }
    }
};

/// Offload retired-shard directory cleanup (`deleteTree`) off `raftLoop` / `state_exec`
/// onto `cpu_exec` (`AGENTS.md §4`, `ZS-372`).
pub fn scheduleReapRetiredShards(self: *ClusterNode) void {
    if (self.stopping.load(.acquire)) return;
    if (self.retired.reap_running.swap(true, .seq_cst)) return;
    if (!self.tasks.tryBeginAsyncJob(self.io, &self.stopping)) {
        self.retired.reap_running.store(false, .seq_cst);
        return;
    }
    const job = self.allocator.create(ReapRetiredShardsJob) catch {
        self.tasks.endAsyncJob(self.io);
        self.retired.reap_running.store(false, .seq_cst);
        self.retired.markReapNeeded();
        return;
    };
    job.* = .{
        .node = self,
        .work_node = .{ .context = job, .run = ReapRetiredShardsJob.runWorker },
    };
    var wn: ?*run.Node = &job.work_node;
    // Submit background checkpointing onto `write_exec` so it never starves
    // low-latency `.search` requests on `cpu_exec` (`ZS-442`).
    self.write_exec.submit(&wn, .data) catch {
        self.allocator.destroy(job);
        self.tasks.endAsyncJob(self.io);
        self.retired.reap_running.store(false, .seq_cst);
        self.retired.markReapNeeded();
    };
}

fn retryPendingShardApplies(self: *ClusterNode) void {
    var pending: std.ArrayList(*ShardWorker) = .empty;
    defer pending.deinit(self.allocator);
    {
        self.raft_lock.lockUncancelable(self.io);
        defer self.raft_lock.unlock(self.io);
        var sit = self.local_shards.valueIterator();
        while (sit.next()) |wp| {
            const w = wp.*;
            pending.ensureUnusedCapacity(self.allocator, 1) catch {
                self.tasks.shard_apply_retry_needed.store(true, .release);
                break;
            };
            if (w.tryBeginPendingApply()) {
                pending.appendAssumeCapacity(w.retain());
            }
        }
    }
    for (pending.items) |w| {
        self.scheduleShardApply(w);
    }
}

/// Shutdown-only fallback after `raft_thread` has joined (`ClusterNode.destroy()`):
/// drains any shard whose async `work_exec` submit was deferred right before stop
/// using a fixed stack batch (zero heap allocations on shutdown, `ZS-372`).
pub fn drainPendingShardAppliesOnShutdown(self: *ClusterNode) void {
    while (true) {
        var batch: [32]*ShardWorker = undefined;
        var count: usize = 0;
        {
            self.raft_lock.lockUncancelable(self.io);
            defer self.raft_lock.unlock(self.io);
            var sit = self.local_shards.valueIterator();
            while (sit.next()) |wp| {
                const w = wp.*;
                if (w.tryBeginPendingApply()) {
                    batch[count] = w.retain();
                    count += 1;
                    if (count == batch.len) break;
                }
            }
        }
        if (count == 0) break;
        for (batch[0..count]) |w| {
            defer self.releaseShardWorker(w);
            ShardApplyJob.drainWorker(self, w);
        }
        if (count < batch.len) break;
    }
}

pub fn scheduleShardApply(self: *ClusterNode, worker: *ShardWorker) void {
    // NEVER fall back to synchronous `ShardApplyJob.drainWorker` inline on `raftLoop`
    // (`AGENTS.md §4`, `ZS-372`): on transient allocation/queue saturation, revert
    // `apply_running = false` and re-schedule asynchronously on the next tick.
    const job = self.allocator.create(ShardApplyJob) catch {
        worker.cancelApplySchedule();
        self.releaseShardWorkerDeferred(worker);
        self.tasks.shard_apply_retry_needed.store(true, .release);
        return;
    };
    job.* = .{
        .node = self,
        .worker = worker,
        .work_node = .{ .context = job, .run = ShardApplyJob.runWorker },
    };
    var wn: ?*run.Node = &job.work_node;
    self.work_exec.submit(&wn, .data) catch {
        self.allocator.destroy(job);
        worker.cancelApplySchedule();
        self.releaseShardWorkerDeferred(worker);
        self.tasks.shard_apply_retry_needed.store(true, .release);
    };
}

const IdleBulkFlushJob = struct {
    node: *ClusterNode,
    worker: *ShardWorker,
    work_node: run.Node = undefined,

    fn runWorker(ptr: *anyopaque) void {
        const self: *@This() = @ptrCast(@alignCast(ptr));
        const n = self.node;
        const w = self.worker;
        defer {
            w.bulk.idle_flush_scheduled.store(false, .release);
            n.releaseShardWorker(w);
            n.allocator.destroy(self);
            n.tasks.endAsyncJob(n.io);
        }
        if (n.stopping.load(.acquire)) return;
        w.flushPendingBulkAndPrewarm() catch |err| {
            if (err != error.TopologyFrozen) {
                if (err == error.NoSpaceLeft or err == error.JournalSpaceExhausted) {
                    n.disk_guard.tripEnospc();
                }
                w.recordApplyFailure(err);
                std.log.err("ClusterNode IdleBulkFlushJob shard={d} FATAL err={s}; fencing shard", .{ w.shard_id, @errorName(err) });
            }
        };
        n.router.observeClosed(w.shard_id, w.currentClosedTs()) catch {};
    }
};

const OnlineCompactJob = struct {
    node: *ClusterNode,
    worker: *ShardWorker,
    work_node: run.Node = undefined,

    fn runWorker(ptr: *anyopaque) void {
        const self: *@This() = @ptrCast(@alignCast(ptr));
        const node = self.node;
        const worker = self.worker;
        node.allocator.destroy(self);
        defer {
            worker.compacting_atomic.store(false, .release);
            node.releaseShardWorkerDeferred(worker);
            node.tasks.endAsyncJob(node.io);
        }
        worker.compactPartsOnline() catch |err| {
            if (err == error.NoSpaceLeft) node.disk_guard.tripEnospc();
            worker.recordOnlineCompactionFailure();
            std.log.warn("ClusterNode online compaction shard={d} failed (backing off): {s}", .{ worker.shard_id, @errorName(err) });
        };
    }
};

fn scheduleOnlineCompaction(self: *ClusterNode, worker: *ShardWorker) void {
    if (!self.tasks.tryBeginAsyncJob(self.io, &self.stopping)) {
        worker.compacting_atomic.store(false, .release);
        self.releaseShardWorkerDeferred(worker);
        return;
    }
    const job = self.allocator.create(OnlineCompactJob) catch {
        worker.compacting_atomic.store(false, .release);
        self.releaseShardWorkerDeferred(worker);
        self.tasks.endAsyncJob(self.io);
        return;
    };
    job.* = .{
        .node = self,
        .worker = worker,
        .work_node = .{ .context = job, .run = OnlineCompactJob.runWorker },
    };
    var wn: ?*run.Node = &job.work_node;
    self.write_exec.submit(&wn, .data) catch {
        self.allocator.destroy(job);
        worker.compacting_atomic.store(false, .release);
        self.releaseShardWorkerDeferred(worker);
        self.tasks.endAsyncJob(self.io);
    };
}

fn scheduleIdleBulkFlush(self: *ClusterNode, worker: *ShardWorker) void {
    if (!self.tasks.tryBeginAsyncJob(self.io, &self.stopping)) {
        worker.bulk.idle_flush_scheduled.store(false, .release);
        self.releaseShardWorkerDeferred(worker);
        return;
    }
    const job = self.allocator.create(IdleBulkFlushJob) catch {
        worker.bulk.idle_flush_scheduled.store(false, .release);
        self.releaseShardWorkerDeferred(worker);
        self.tasks.endAsyncJob(self.io);
        return;
    };
    job.* = .{
        .node = self,
        .worker = worker,
        .work_node = .{ .context = job, .run = IdleBulkFlushJob.runWorker },
    };
    var wn: ?*run.Node = &job.work_node;
    self.work_exec.submit(&wn, .data) catch {
        self.allocator.destroy(job);
        worker.bulk.idle_flush_scheduled.store(false, .release);
        self.releaseShardWorkerDeferred(worker);
        self.tasks.endAsyncJob(self.io);
    };
}

/// Pre-compress a `t.Buffer` payload into its `walTail` on a parallel worker
/// thread (`cpu_exec` / `work_exec`, reusing thread-local `zstd.WorkerContext`)
/// so `raftLoop` never runs Zstd inside `F_FULLFSYNC`!
pub fn precompressWalTail(a: A, buf: *t.Buffer) void {
    const raw = buf.bytes();
    if (raw.len < 256) return;
    const max_comp = raw.len -| 9;
    if (max_comp == 0) return;
    const tmp = a.alloc(u8, max_comp) catch return;
    defer a.free(tmp);
    const clen = zstd.compressWal(a, raw, tmp) orelse return;
    if (clen + 32 >= raw.len) return;
    const cbuf = t.Buffer.copy(a, tmp[0..clen]) catch return;
    defer cbuf.release();
    buf.attachWalTail(0, cbuf) catch {};
}


pub fn needsLocalShardReconcileLocked(self: *const ClusterNode) bool {
    if (self.install.boot_unmounted_wal.count() != 0) return true;
    var pit = self.meta.placements.valueIterator();
    while (pit.next()) |p| {
        if (t.has(p.voters, self.node_id) and !self.local_shards.contains(p.shard_id)) {
            return true;
        }
    }
    var sit = self.local_shards.keyIterator();
    while (sit.next()) |sid_ptr| {
        const still_owned = if (self.meta.placements.get(sid_ptr.*)) |p| t.has(p.voters, self.node_id) else false;
        if (!still_owned) return true;
    }
    return false;
}

pub fn drainCommittedLocked(
    self: *ClusterNode,
    ready_waiters: ?*std.ArrayList(*PendingProposal),
    to_schedule: ?*std.ArrayList(*ShardWorker),
    mismatched_local_revs: ?*std.ArrayList(reverse_coordinator.TrackedLocalRevWithShard),
) !void {
    var outcomes: std.ArrayList(shard_state.ItemOutcome) = .empty;
    defer outcomes.deinit(self.allocator);

    // Track exact consumed prefix so an error in `meta.apply` or boot-time
    // `worker.applyCommitted` NEVER frees/nulls `c.payload` or skips retrying `c` (`ZS-369`).
    var consumed: usize = 0;
    defer {
        for (self.raft_host.committed.items[0..consumed]) |*ce| ce.deinit();
        if (consumed > 0) {
            const rem = self.raft_host.committed.items.len - consumed;
            if (rem > 0) {
                std.mem.copyForwards(
                    raft_host.CommittedEntry,
                    self.raft_host.committed.items[0..rem],
                    self.raft_host.committed.items[consumed..],
                );
            }
            self.raft_host.committed.items.len = rem;
        }
    }

    for (self.raft_host.committed.items) |*c| {
        outcomes.clearRetainingCapacity();

        if (c.group == t.meta_group) {
            if (c.payload) |p| {
                const prev_topo_epoch = self.meta.topology_epoch;
                const prev_key_rev = self.meta.keyring_revision;
                const prev_iam_ver = self.meta.iam.version;
                try self.meta.apply(c.index, c.term, p.bytes());
                self.refreshRouteCacheLocked();
                if (self.meta.keyring_revision != prev_key_rev or
                    self.meta.iam.version != prev_iam_ver or
                    (self.meta.topology_epoch != prev_topo_epoch and self.needsLocalShardReconcileLocked()))
                {
                    self.install.meta_reconcile_needed.store(true, .release);
                }
                self.raft_cond.broadcast(self.io);
                self.notifyByQueryWaiters();
            }
            if (self.inflight_waiters.fetchRemove(.{ .group = c.group, .index = c.index })) |kv| {
                const pp = kv.value;
                if (c.term != pp.term) {
                    failProposal(self.io, pp, error.NotLeader);
                    pp.release(self.allocator);
                } else {
                    pp.lock.lockUncancelable(self.io);
                    pp.commit_ts = c.commit_ts;
                    if (ready_waiters) |rw| {
                        pp.lock.unlock(self.io);
                        rw.append(self.allocator, pp) catch {
                            pp.lock.lockUncancelable(self.io);
                            pp.done = true;
                            pp.cond.broadcast(self.io);
                            pp.lock.unlock(self.io);
                            pp.release(self.allocator);
                        };
                    } else {
                        pp.done = true;
                        pp.cond.broadcast(self.io);
                        pp.lock.unlock(self.io);
                        pp.release(self.allocator);
                    }
                }
            }
        } else if (self.local_shards.get(raft_host.groupScope(c.group))) |worker| {
            const sid = raft_host.groupScope(c.group);
            // Mirror committed `BRSHDFRZ` (both freeze and unfreeze) synchronously inside
            // `raftLoop` in exact Raft log order so post-freeze entries in the same batch
            // immediately observe `isTopologyFenced() == true`.
            var is_freeze_entry = false;
            var is_schema_entry = false;
            if (c.payload) |p| {
                if (shard_codec.isFreezeBarrierPayload(p.bytes())) {
                    is_freeze_entry = true;
                    if (shard_codec.decodeFreezeBarrier(p.bytes())) |fb| {
                        if (fb.shard_id == sid) {
                            worker.setTopologyFenced(fb.frozen);
                            worker.durable_frozen_committed.store(fb.frozen, .release);
                        }
                    } else |err| {
                        std.log.err("ClusterNode corrupt committed BRSHDFRZ shard={d} err={s}; fencing shard", .{ sid, @errorName(err) });
                        worker.setTopologyFenced(true);
                        worker.recordApplyFailure(err);
                    }
                } else if (shard_codec.isSchemaChangePayload(p.bytes())) {
                    is_schema_entry = true;
                }
            }
            const shard_fenced_now = (!is_freeze_entry and (worker.isTopologyFenced() or worker.durable_frozen_committed.load(.acquire)));
            const is_leader = self.raft_host.isLeader(c.group);
            const rev_chk = reverse_coordinator.checkCommittedLocalRevLocked(self, c.group, c.index, c.term, sid, shard_fenced_now, mismatched_local_revs);
            const is_local_rev = rev_chk.is_local_rev;
            const local_rev_origin = rev_chk.origin;

            if (to_schedule) |sched| {
                if (is_schema_entry) {
                    _ = worker.pending_schema_changes.fetchAdd(1, .acq_rel);
                }
                if (is_freeze_entry) {
                    _ = worker.pending_freeze_barriers.fetchAdd(1, .acq_rel);
                }
                var waiter_pp: ?*PendingProposal = null;
                var durable_waiter: ?*PendingProposal = null;
                if (self.inflight_waiters.fetchRemove(.{ .group = c.group, .index = c.index })) |kv| {
                    const pp = kv.value;
                    if (c.term != pp.term) {
                        failProposal(self.io, pp, error.NotLeader);
                        pp.release(self.allocator);
                    } else {
                        // Only fast-ack `durable_only` when the shard is healthy & unfenced:
                        // - For `BRSHD001` bulk ingest (`ZS-370`): no `BRSHDSCH`/`BRSHDFRZ` pending
                        //   and every item is an unconditional PUT matching the live committed schema.
                        // - For `BRSHDSCH` (`ZS-357`): no durable freeze or pending freeze barrier,
                        //   allowing the Raft quorum commit to ack in ms while `ShardApplyJob` runs
                        //   asynchronously and the coordinator polls `"SCHS"` without a 30s RPC cap.
                        const can_durable_ack = pp.durable_only and
                            !worker.apply_failed_atomic.load(.acquire) and
                            worker.pending_freeze_barriers.load(.acquire) == 0 and
                            if (is_schema_entry)
                                !worker.durable_frozen_committed.load(.acquire)
                            else
                                (!shard_fenced_now and
                                    worker.pending_schema_changes.load(.acquire) == 0 and
                                    !worker.hasExternalOrGraphText() and
                                    (if (c.payload) |p| shard_state.batchEligibleForDurableAck(p.bytes(), sid, worker.readPublishedSchemaFingerprint()) else false));
                        if (can_durable_ack) {
                            durable_waiter = pp;
                        } else {
                            waiter_pp = pp;
                        }
                    }
                }
                var retained_payload: ?*t.Buffer = null;
                const enqueue_res: anyerror!bool = blk: {
                    retained_payload = if (c.payload) |p|
                        (p.retain() catch |err| break :blk err)
                    else
                        null;
                    sched.ensureUnusedCapacity(self.allocator, 1) catch |err| break :blk err;
                    const qc = shard_worker.QueuedCommit{
                        .index = c.index,
                        .term = c.term,
                        .commit_ts = c.commit_ts,
                        .payload = retained_payload,
                        .emit_reverse = is_leader,
                        .waiter = if (waiter_pp) |pp| @ptrCast(pp) else null,
                        .is_local_rev = is_local_rev,
                        .local_rev_source_shard = if (local_rev_origin) |o| o.shard_id else 0,
                        .local_rev_source_index = if (local_rev_origin) |o| o.index else 0,
                        .is_schema_change = is_schema_entry,
                        .is_freeze_barrier = is_freeze_entry,
                        .was_durable_ack = (durable_waiter != null),
                    };
                    break :blk worker.enqueueCommit(qc);
                };
                if (enqueue_res) |need_sched| {
                    if (need_sched) {
                        sched.appendAssumeCapacity(worker.retain());
                    }
                    if (durable_waiter) |dpp| {
                        dpp.lock.lockUncancelable(self.io);
                        dpp.commit_ts = c.commit_ts;
                        dpp.commit_index = c.index;
                        dpp.durable_ack = true;
                        dpp.done = true;
                        dpp.cond.broadcast(self.io);
                        dpp.lock.unlock(self.io);
                        dpp.release(self.allocator);
                    }
                } else |err| {
                    if (is_schema_entry) {
                        _ = worker.pending_schema_changes.fetchSub(1, .acq_rel);
                    }
                    if (is_freeze_entry) {
                        _ = worker.pending_freeze_barriers.fetchSub(1, .acq_rel);
                    }
                    if (retained_payload) |p| p.release();
                    worker.recordApplyFailure(err);
                    if (waiter_pp) |pp| {
                        failProposal(self.io, pp, err);
                        pp.release(self.allocator);
                    }
                    if (durable_waiter) |dpp| {
                        failProposal(self.io, dpp, err);
                        dpp.release(self.allocator);
                    }
                    if (is_local_rev) {
                        reverse_coordinator.subInflight(self, 1);
                    }
                }
                consumed += 1;
                continue;
            }

            // Synchronous startup/boot path (`to_schedule == null`).
            const rev_out: ?*std.ArrayList(shard_worker.OutgoingReverseDelta) =
                if (is_leader) &self.rev.reverse_queue else null;
            if (c.payload) |p| {
                const rev_before = self.rev.reverse_queue.items.len;
                try worker.applyCommitted(self.allocator, c.index, c.term, c.commit_ts, p.bytes(), &outcomes, rev_out);
                if (rev_out != null) {
                    reverse_coordinator.recordQueuedOriginsFrom(self, sid, c.index, rev_before);
                }
                self.router.observeClosed(sid, worker.currentClosedTs()) catch {};
            }
            if (is_local_rev) {
                reverse_coordinator.observeCommitTs(self, c.commit_ts);
                reverse_coordinator.ackOrigin(self, local_rev_origin);
                reverse_coordinator.subInflight(self, 1);
            }
            if (self.inflight_waiters.fetchRemove(.{ .group = c.group, .index = c.index })) |kv| {
                const pp = kv.value;
                if (c.term != pp.term) {
                    failProposal(self.io, pp, error.NotLeader);
                    pp.release(self.allocator);
                } else {
                    pp.lock.lockUncancelable(self.io);
                    pp.commit_ts = c.commit_ts;
                    pp.outcomes.appendSlice(self.allocator, outcomes.items) catch |err| {
                        pp.err = err;
                    };
                    if (ready_waiters) |rw| {
                        pp.lock.unlock(self.io);
                        rw.append(self.allocator, pp) catch {
                            pp.lock.lockUncancelable(self.io);
                            pp.done = true;
                            pp.cond.broadcast(self.io);
                            pp.lock.unlock(self.io);
                            pp.release(self.allocator);
                        };
                    } else {
                        pp.done = true;
                        pp.cond.broadcast(self.io);
                        pp.lock.unlock(self.io);
                        pp.release(self.allocator);
                    }
                }
            }
        }
        consumed += 1;
    }
}

pub fn failProposal(io: std.Io, pp: *PendingProposal, err: anyerror) void {
    pp.lock.lockUncancelable(io);
    pp.err = err;
    pp.done = true;
    pp.cond.broadcast(io);
    pp.lock.unlock(io);
}

/// Propose `payload` to `group` locally (via `raftLoop` group-commit batching)
/// and block on `Condition` until committed & applied!
pub fn proposeLocalAndWait(
    self: *ClusterNode,
    group: t.GroupId,
    shard_id: u64,
    payload: *t.Buffer,
    timeout_ns: u64,
    out_outcomes: ?*std.ArrayList(shard_state.ItemOutcome),
) !hlc.Timestamp {
    return self.proposeLocalAndWaitEx(group, shard_id, payload, timeout_ns, out_outcomes, null, null);
}

pub fn proposeLocalAndWaitEx(
    self: *ClusterNode,
    group: t.GroupId,
    shard_id: u64,
    payload: *t.Buffer,
    timeout_ns: u64,
    out_outcomes: ?*std.ArrayList(shard_state.ItemOutcome),
    out_emitted_reverse: ?*bool,
    out_commit_index: ?*u64,
) !hlc.Timestamp {
    return self.proposeLocalAndWaitDurable(group, shard_id, payload, timeout_ns, false, out_outcomes, null, out_emitted_reverse, out_commit_index);
}

pub fn proposeLocalAndWaitDurable(
    self: *ClusterNode,
    group: t.GroupId,
    shard_id: u64,
    payload: *t.Buffer,
    timeout_ns: u64,
    durable_only: bool,
    out_outcomes: ?*std.ArrayList(shard_state.ItemOutcome),
    out_durable_ack: ?*bool,
    out_emitted_reverse: ?*bool,
    out_commit_index: ?*u64,
) !hlc.Timestamp {
    if (out_durable_ack) |da| da.* = false;
    if (self.stopping.load(.acquire)) return error.NodeStopped;
    if (group != t.meta_group and !shard_codec.isFreezeBarrierPayload(payload.bytes())) {
        const is_schema_change = shard_codec.isSchemaChangePayload(payload.bytes());
        const rt = self.copyShardRouteFast(shard_id, null);
        const is_leader = rt.is_local_leader;
        const fenced = rt.is_topology_fenced;
        // Non-leader followers MUST return `NotLeader` before checking local
        // freeze or `flood_stage` so forwarded writes route to the healthy leader (`[H2]`).
        // `raftLoop` authoritatively re-checks `isLeader` and `isShardProposalFrozenImpl` on pop.
        if (!is_leader) return error.NotLeader;
        if (fenced and !is_schema_change) return error.TopologyFrozen;
        if (self.disk_guard.isFloodStage() and shard_state.batchContainsNonDelete(payload.bytes())) {
            self.disk_guard.recordFloodRejection();
            return error.DiskFloodStage;
        }
        try reverse_coordinator.checkBatchBackpressure(self, payload.bytes());
    }
    if (group == t.meta_group) {
        _ = self.meta_proposals_count.fetchAdd(1, .monotonic);
    } else {
        _ = self.shard_proposals_count.fetchAdd(1, .monotonic);
    }

    const pp = try self.allocator.create(PendingProposal);
    const retained_payload = payload.retain() catch |err| {
        self.allocator.destroy(pp);
        return err;
    };
    pp.* = .{
        .group = group,
        .shard_id = shard_id,
        .payload = retained_payload,
        .durable_only = durable_only,
    };
    defer pp.release(self.allocator); // caller ref

    self.queue_lock.lockUncancelable(self.io);
    if (self.stopping.load(.acquire)) {
        self.queue_lock.unlock(self.io);
        pp.release(self.allocator); // queue ref never transferred
        return error.NodeStopped;
    }
    self.pending_proposals.append(self.allocator, pp) catch |err| {
        self.queue_lock.unlock(self.io);
        pp.release(self.allocator); // queue ref never transferred
        return err;
    };
    self.queue_cond.broadcast(self.io);
    self.queue_lock.unlock(self.io);

    pp.lock.lockUncancelable(self.io);
    defer pp.lock.unlock(self.io);
    const deadline = std.Io.Clock.awake.now(self.io).nanoseconds + @as(i96, @intCast(timeout_ns));
    while (!pp.done) {
        const now = std.Io.Clock.awake.now(self.io).nanoseconds;
        if (now >= deadline) return error.DeadlineExceeded;
        const rem: u64 = @intCast(deadline - now);
        pp.cond.waitTimeout(self.io, &pp.lock, .{
            .duration = .{ .raw = .fromNanoseconds(@intCast(rem)), .clock = .awake },
        }) catch |err| switch (err) {
            error.Timeout => return error.DeadlineExceeded,
            else => return err,
        };
    }
    if (pp.err) |e| return e;
    if (out_durable_ack) |dst_da| dst_da.* = pp.durable_ack;
    if (out_emitted_reverse) |dst_rev| dst_rev.* = pp.emitted_reverse;
    if (out_commit_index) |dst_idx| dst_idx.* = pp.commit_index;
    if (out_outcomes) |dst| try dst.appendSlice(self.allocator, pp.outcomes.items);
    return pp.commit_ts;
}

/// Submit a shard payload (`BRSHD001` or `BRSHDREV`) to `shard_id`'s `Shard-Raft`
/// leader — either locally (zero hop!) or via `PeerRpc.forward_write`!
pub fn submitToShardLeader(
    self: *ClusterNode,
    shard_id: u64,
    payload: *t.Buffer,
    timeout_ns: u64,
    out_outcomes: ?*std.ArrayList(shard_state.ItemOutcome),
) !hlc.Timestamp {
    return self.submitToShardLeaderEx(shard_id, payload, timeout_ns, out_outcomes, null, null);
}

pub fn submitToShardLeaderEx(
    self: *ClusterNode,
    shard_id: u64,
    payload: *t.Buffer,
    timeout_ns: u64,
    out_outcomes: ?*std.ArrayList(shard_state.ItemOutcome),
    out_local_emitted_reverse: ?*bool,
    out_local_commit_index: ?*u64,
) !hlc.Timestamp {
    return self.submitToShardLeaderDurable(shard_id, payload, timeout_ns, false, out_outcomes, null, out_local_emitted_reverse, out_local_commit_index);
}

pub fn submitToShardLeaderDurable(
    self: *ClusterNode,
    shard_id: u64,
    payload: *t.Buffer,
    timeout_ns: u64,
    durable_only: bool,
    out_outcomes: ?*std.ArrayList(shard_state.ItemOutcome),
    out_durable_ack: ?*bool,
    out_local_emitted_reverse: ?*bool,
    out_local_commit_index: ?*u64,
) !hlc.Timestamp {
    if (out_durable_ack) |da| da.* = false;
    const gid = raft_host.shardGroup(shard_id);
    const deadline = std.Io.Clock.awake.now(self.io).nanoseconds + @as(i96, @intCast(timeout_ns));

    while (true) {
        if (self.stopping.load(.acquire)) return error.NodeStopped;
        // Fast path: lock-free-of-`raft_lock` route lookup via `leader_lock` so
        // writes NEVER stall behind `raftLoop`'s `F_FULLFSYNC`!
        var voters_buf: [8]t.NodeId = undefined;
        const rt = self.copyShardRouteFast(shard_id, &voters_buf);
        var voters_n = rt.voters_n;
        var shard_found = rt.found;
        var raw_local_leader = rt.is_local_leader;
        var local_hint = rt.local_hint;
        const gossip_hint = rt.gossip_hint;
        if (!shard_found) {
            self.raft_lock.lockUncancelable(self.io);
            raw_local_leader = self.raft_host.isLeader(gid);
            local_hint = if (self.raft_host.groups.get(gid)) |slot| (if (slot.core.leader != 0) slot.core.leader else null) else null;
            if (self.meta.placements.get(shard_id)) |placement| {
                shard_found = true;
                voters_n = 0;
                for (placement.voters) |v| {
                    if (voters_n < voters_buf.len) {
                        voters_buf[voters_n] = v;
                        voters_n += 1;
                    }
                }
            }
            self.raft_lock.unlock(self.io);
        }

        // Suppress local leader proposals during graceful handoff ONLY when another
        // voter exists to take over; single-voter shards keep committing locally.
        const local_leader = raw_local_leader and (!self.draining.load(.acquire) or voters_n <= 1);

        if (local_leader) {
            var local_emitted_rev = false;
            var local_commit_idx: u64 = 0;
            var local_durable_ack = false;
            const local_w = if (durable_only) self.retainLocalShardFast(shard_id) else null;
            defer if (local_w) |w| self.releaseShardWorker(w);
            if (local_w) |w| w.waitApplyBudget(64 * 1024 * 1024, &self.stopping);
            if (self.proposeLocalAndWaitDurable(gid, shard_id, payload, timeout_ns, durable_only, out_outcomes, &local_durable_ack, &local_emitted_rev, &local_commit_idx)) |ts| {
                if (out_durable_ack) |da| {
                    da.* = (local_durable_ack and (out_outcomes == null or out_outcomes.?.items.len == 0));
                }
                if (out_local_emitted_reverse) |dst| dst.* = local_emitted_rev;
                if (out_local_commit_index) |dst_idx| dst_idx.* = local_commit_idx;
                return ts;
            } else |err| switch (err) {
                error.NotLeader => {},
                else => return err,
            }
        }

        // Remote path: find leader hint or try each voter of `shard_id` via `.forward_write`!
        if (!shard_found) return error.UnknownShard;

        var candidates: [8]t.NodeId = undefined;
        var cand_n: usize = 0;
        if (local_hint) |h| if (h != self.node_id and cand_n < candidates.len) {
            candidates[cand_n] = h;
            cand_n += 1;
        };
        if (gossip_hint) |h| if (h != self.node_id and cand_n < candidates.len) {
            var dup = false;
            for (candidates[0..cand_n]) |c| if (c == h) {
                dup = true;
                break;
            };
            if (!dup) {
                candidates[cand_n] = h;
                cand_n += 1;
            }
        };
        for (voters_buf[0..voters_n]) |v| {
            if (v == self.node_id or cand_n >= candidates.len) continue;
            var dup = false;
            for (candidates[0..cand_n]) |c| if (c == v) {
                dup = true;
                break;
            };
            if (!dup) {
                candidates[cand_n] = v;
                cand_n += 1;
            }
        }

        var req_w = codec.Writer{ .allocator = self.allocator };
        defer req_w.deinit();
        try req_w.int(u64, shard_id);
        try req_w.blob(payload.bytes());
        if (durable_only) try req_w.int(u8, 1);

        var saw_missing_shard: usize = 0;
        for (candidates[0..cand_n]) |target| {
            if (self.stopping.load(.acquire)) return error.NodeStopped;
            _ = self.forward_writes_count.fetchAdd(1, .monotonic);
            if (self.rpc.call(target, .forward_write, req_w.bytes.items, 1500 * std.time.ns_per_ms)) |reply_bytes| {
                defer self.allocator.free(reply_bytes);
                var r = codec.Reader{ .bytes = reply_bytes };
                const commit_ts = try r.int(u64);
                const n_out = try r.count(8);
                for (0..n_out) |_| {
                    const tag = std.enums.fromInt(shard_state.OutcomeTag, try r.int(u8)) orelse return error.CorruptReply;
                    const replayed = (try r.int(u8)) != 0;
                    const inc = (try r.take(16))[0..16].*;
                    const rev = (try r.take(32))[0..32].*;
                    const hts = try r.int(u64);
                    const sidx = try r.int(u64);
                    if (out_outcomes) |dst| {
                        try dst.append(self.allocator, .{
                            .key = "",
                            .request_id = "",
                            .tag = tag,
                            .replayed = replayed,
                            .incarnation = inc,
                            .revision = rev,
                            .hlc_ts = hts,
                            .shard_index = sidx,
                            .body_ref = .{},
                        });
                    }
                }
                const remote_durable_ack = if (r.at < r.bytes.len) (try r.int(u8)) != 0 else false;
                try r.end();
                if (out_durable_ack) |da| da.* = (durable_only and n_out == 0 and remote_durable_ack);
                // Remember this working leader & causally advance local HLC past `commit_ts`
                // so subsequent `.fresh` reads on this node strictly observe this write!
                self.leader_lock.lockUncancelable(self.io);
                self.recordShardLeaderHintLocked(shard_id, target, 0);
                self.leader_lock.unlock(self.io);
                _ = try self.raft_host.clock.observeCommitted(commit_ts);
                const is_local = self.isShardLocalFast(shard_id);
                if (!is_local) {
                    try self.router.observeClosed(shard_id, commit_ts);
                }
                return commit_ts;
            } else |err| {
                if (err == error.TopologyFrozen) return error.TopologyFrozen;
                if (err == error.DiskFloodStage) return error.DiskFloodStage;
                if (err == error.ReverseBackpressure) return error.ReverseBackpressure;
                if (err == error.NoSpaceLeft) return error.NoSpaceLeft;
                if (err == error.ShardFenced) return error.ShardFenced;
                if (err == error.UnknownShard or err == error.ShardNotLocal) {
                    saw_missing_shard += 1;
                }
                // Evict stale leader hint immediately on disconnect/failure so retries
                // route straight to the newly elected leader!
                self.leader_lock.lockUncancelable(self.io);
                self.clearShardLeaderHintIfLocked(shard_id, target);
                self.leader_lock.unlock(self.io);
            }
        }
        if (cand_n > 0 and saw_missing_shard == cand_n) return error.UnknownShard;

        // Brief wait on `raft_cond` during leader election failover before retrying.
        const now = std.Io.Clock.awake.now(self.io).nanoseconds;
        if (now >= deadline) return error.ShardUnavailable;
        self.raft_lock.lockUncancelable(self.io);
        self.raft_cond.waitTimeout(self.io, &self.raft_lock, .{
            .duration = .{ .raw = .fromNanoseconds(20 * std.time.ns_per_ms), .clock = .awake },
        }) catch {};
        self.raft_lock.unlock(self.io);
    }
}

