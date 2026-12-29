//! ClusterNode Health, Readiness, Prometheus Metrics & Security Reload Handlers (`ZS-320`).
const std = @import("std");
const A = std.mem.Allocator;
const budget = @import("../../runtime/budget.zig");
const t = @import("../consensus/types.zig");
const raft_host = @import("../host/raft_host.zig");
const peer_rpc = @import("peer_rpc.zig");
const shard_worker = @import("shard_worker.zig");
const wire = @import("../../protocol/client/root.zig");
const ingress_mod = @import("../gateway/ingress.zig");
const audit_log = @import("../gateway/audit_log.zig");
const obs_log = @import("../gateway/obs_log.zig");
const metrics_http_mod = @import("../gateway/metrics_http.zig");
const gw_config = @import("../gateway/configuration.zig");
const tls_mod = @import("../../net/tls.zig");
const process_obs = @import("../../runtime/observation/process.zig");
const histogram_mod = @import("../../runtime/observation/histogram.zig");
const cluster_node = @import("cluster_node.zig");
const ClusterNode = cluster_node.ClusterNode;
const MetricsSnapshot = cluster_node.MetricsSnapshot;
const ShardMetric = cluster_node.ShardMetric;
const DetailedMetrics = cluster_node.DetailedMetrics;
const SecurityReload = cluster_node.SecurityReload;
const ReloadReport = cluster_node.ReloadReport;
const IngressTlsSpec = cluster_node.IngressTlsSpec;

/// Lightweight readiness snapshot for `/readyz` & `/healthz` that never acquires
/// `ShardWorker.lock`, `ShardWorker.apply_lock`, `rev.done_lock`, `page_store.lock`, or budget locks.
pub fn healthStatus(self: *ClusterNode) metrics_http_mod.HealthStatus {
    self.raft_lock.lockUncancelable(self.io);
    const stopping_now = self.stopping.load(.acquire);
    const draining_now = self.draining.load(.acquire);
    const ready_now = self.isReadyLocked(stopping_now);
    const meta_slot = self.raft_host.groups.get(t.meta_group);
    const meta_mounted = meta_slot != null;
    const meta_leader: u64 = if (meta_slot) |ms| ms.core.leader else 0;
    const topo_epoch = self.meta.topology_epoch;
    const total_shards = self.meta.placements.count();
    const mounted = self.local_shards.count();
    var snap_complete: bool = true;
    var fenced_shards: usize = 0;
    var sit = self.local_shards.valueIterator();
    while (sit.next()) |w| {
        const m = w.*.metricSnapshot();
        if (!m.snapshot_complete) snap_complete = false;
        if (m.apply_failed) fenced_shards += 1;
    }
    self.raft_lock.unlock(self.io);
    const dsnap = self.disk_guard.snapshot();
    return .{
        .live = self.isLive(),
        .ready = ready_now,
        .draining = draining_now,
        .stopping = stopping_now,
        .node_id = self.node_id,
        .meta_mounted = meta_mounted,
        .meta_leader = meta_leader,
        .mounted_shards = mounted,
        .total_shards = total_shards,
        .topology_epoch = topo_epoch,
        .snapshot_complete = snap_complete,
        .fenced_shards = fenced_shards,
        .disk_watermark = dsnap.stage.label(),
        .disk_used_bytes = dsnap.used_bytes,
        .disk_limit_bytes = if (dsnap.limit_bytes != 0) dsnap.limit_bytes else dsnap.effective_limit_bytes,
    };
}

const RawShardSnapshot = struct {
    shard_id: u64,
    /// Inline copy of `ShardWorker.kind_name` so `collectMetrics` never borrows
    /// `ShardWorker` memory after releasing `raft_lock` (safe under immediate shard retirement).
    kind_buf: [128]u8 = undefined,
    kind_len: usize = 0,
    leader_node: u64,
    is_leader: bool,
    atomics: shard_worker.ShardWorker.MetricAtomics,

    fn kindSlice(self: *const RawShardSnapshot) []const u8 {
        return self.kind_buf[0..self.kind_len];
    }
};

pub fn collectMetrics(self: *ClusterNode, shard_alloc: ?A, shards_out: ?*std.ArrayList(ShardMetric)) !MetricsSnapshot {
    var stack_buf: [64]RawShardSnapshot = undefined;
    var heap_buf: []RawShardSnapshot = &.{};
    defer if (heap_buf.len != 0) shard_alloc.?.free(heap_buf);

    var raw_count: usize = 0;
    var stopping_now: bool = false;
    var ready_now: bool = false;
    var meta_mounted: bool = false;
    var meta_leader: u64 = 0;
    var meta_applied: u64 = 0;
    var topo_epoch: u64 = 0;
    var wal_fsyncs: u64 = 0;
    var wal_bytes: u64 = 0;
    var wal_segs: usize = 0;
    var wal_fsync_hist: histogram_mod.Snapshot = .{};
    var active_handoffs: usize = 0;
    var completed_owner_handoffs: u64 = 0;
    var total_shards: usize = 0;
    var mounted: usize = 0;
    var live_docs: u64 = 0;
    var snap_complete: bool = true;
    var fenced_shards: usize = 0;

    // Hold `raft_lock` ONLY for lock-free atomic reads (zero `ShardWorker.lock`,
    // zero `ShardWorker.apply_lock`, zero heap allocations under `raft_lock`).
    while (true) {
        self.raft_lock.lockUncancelable(self.io);
        mounted = self.local_shards.count();
        if (shard_alloc != null) {
            const cap = if (heap_buf.len != 0) heap_buf.len else stack_buf.len;
            if (mounted > cap) {
                const need = mounted + 16;
                self.raft_lock.unlock(self.io);
                if (heap_buf.len != 0) {
                    shard_alloc.?.free(heap_buf);
                    heap_buf = &.{};
                }
                heap_buf = try shard_alloc.?.alloc(RawShardSnapshot, need);
                continue;
            }
        }
        const dst: []RawShardSnapshot = if (heap_buf.len != 0) heap_buf else &stack_buf;
        stopping_now = self.stopping.load(.acquire);
        ready_now = self.isReadyLocked(stopping_now);
        const meta_slot = self.raft_host.groups.get(t.meta_group);
        meta_mounted = meta_slot != null;
        meta_leader = if (meta_slot) |ms| ms.core.leader else 0;
        meta_applied = self.meta.applied_index;
        topo_epoch = self.meta.topology_epoch;
        wal_fsyncs = self.raft_host.wal.fsync_count;
        wal_bytes = self.raft_host.wal.total_disk_bytes;
        wal_segs = self.raft_host.wal.segments.items.len;
        wal_fsync_hist = self.raft_host.wal.fsync_hist.snapshot();
        active_handoffs = 0;
        completed_owner_handoffs = 0;
        var ot_it = self.meta.owner_tasks.valueIterator();
        while (ot_it.next()) |ot| {
            if (ot.phase == @intFromEnum(wire.owner.Phase.preparing)) {
                active_handoffs += 1;
            } else if (ot.phase == @intFromEnum(wire.owner.Phase.completed)) {
                completed_owner_handoffs += 1;
            }
        }
        total_shards = self.meta.placements.count();
        live_docs = 0;
        snap_complete = true;
        fenced_shards = 0;
        raw_count = 0;

        var sit = self.local_shards.iterator();
        while (sit.next()) |kv| {
            const sid = kv.key_ptr.*;
            const w = kv.value_ptr.*;
            const m = w.metricSnapshot();
            live_docs += m.live_docs;
            if (!m.snapshot_complete) snap_complete = false;
            if (m.apply_failed) fenced_shards += 1;
            if (shard_alloc != null) {
                const gslot = self.raft_host.groups.get(raft_host.shardGroup(sid));
                const leader_node: u64 = if (gslot) |gs| gs.core.leader else 0;
                dst[raw_count] = .{
                    .shard_id = sid,
                    .kind_len = 0,
                    .leader_node = leader_node,
                    .is_leader = leader_node == self.node_id and leader_node != 0,
                    .atomics = m,
                };
                dst[raw_count].kind_len = w.copyKindName(&dst[raw_count].kind_buf);
                raw_count += 1;
            }
        }
        self.raft_lock.unlock(self.io);
        break;
    }

    if (shard_alloc) |a| {
        const raw_base: []const RawShardSnapshot = if (heap_buf.len != 0) heap_buf else &stack_buf;
        const raw_slice = raw_base[0..raw_count];
        try shards_out.?.ensureTotalCapacity(a, raw_slice.len);
        for (raw_slice) |*r| {
            const dk = try a.dupe(u8, r.kindSlice());
            shards_out.?.appendAssumeCapacity(.{
                .shard_id = r.shard_id,
                .kind = dk,
                .is_leader = r.is_leader,
                .applied_index = r.atomics.applied_index,
                .live_docs = r.atomics.live_docs,
                .native_parts = r.atomics.native_parts,
                .topology_frozen = r.atomics.topology_frozen,
                .pending_apply_bytes = r.atomics.pending_apply_bytes,
                .closed_ts = r.atomics.closed_ts,
                .leader_node = r.leader_node,
                .apply_fenced = r.atomics.apply_failed,
            });
        }
        std.mem.sort(ShardMetric, shards_out.?.items, {}, struct {
            fn lessThan(_: void, x: ShardMetric, y: ShardMetric) bool {
                return x.shard_id < y.shard_id;
            }
        }.lessThan);
    }

    self.rev.done_lock.lockUncancelable(self.io);
    const rev_unacked = self.rev.unacked_origins.count() + self.rev.resync_pending.count();
    const rev_retry = self.rev.retry_remote_revs.items.len + self.rev.resync_pending.count();
    const rev_inflight = self.rev.inflight_remote_rev;
    self.rev.done_lock.unlock(self.io);

    const page_stats = self.page_store.stats();

    const data_u = budget.Budget.usage(self.data_env) catch null;
    const ctrl_u = budget.Budget.usage(self.control_env) catch null;
    const nat_u = budget.Budget.usage(self.native_env) catch null;
    const unified_pool = budget.Budget.sharesPool(self.data_env, self.control_env) and
        budget.Budget.sharesPool(self.data_env, self.native_env);
    var denials: u64 = 0;
    if (unified_pool) {
        if (data_u) |u| denials = u.denial_count;
    } else {
        if (data_u) |u| denials +|= u.denial_count;
        if (ctrl_u) |u| denials +|= u.denial_count;
        if (nat_u) |u| denials +|= u.denial_count;
    }

    const dsnap = self.disk_guard.snapshot();
    const obs_c = self.obs.counters();
    const aud_c = self.audit.counters();
    return .{
        .node_id = self.node_id,
        .ready = ready_now,
        .stopping = stopping_now,
        .meta_mounted = meta_mounted,
        .meta_leader = meta_leader,
        .meta_applied_index = meta_applied,
        .topology_epoch = topo_epoch,
        .mounted_shard_groups = mounted,
        .total_cluster_shards = total_shards,
        .shard_proposals = self.shard_proposals_count.load(.monotonic),
        .meta_proposals = self.meta_proposals_count.load(.monotonic),
        .group_commits = self.group_commits_count.load(.monotonic),
        .shared_wal_fsyncs = wal_fsyncs,
        .shared_wal_bytes = wal_bytes,
        .wal_segments = wal_segs,
        .wal_unlinked_segments = self.wal_unlinked_count.load(.monotonic),
        .checkpoints_written = self.checkpoints_written_count.load(.monotonic),
        .forward_writes = self.forward_writes_count.load(.monotonic),
        .remote_queries = self.remote_queries_count.load(.monotonic),
        .total_live_docs = live_docs,
        .data_heap_used = if (data_u) |u| (if (unified_pool) u.class_used else u.used) else 0,
        .data_heap_peak = if (data_u) |u| (if (unified_pool) u.class_peak else u.peak) else 0,
        .data_heap_limit = if (unified_pool) self.plan.data_heap_bytes else (if (data_u) |u| u.limit else self.plan.data_heap_bytes),
        .control_heap_used = if (ctrl_u) |u| (if (unified_pool) u.class_used else u.used) else 0,
        .control_heap_peak = if (ctrl_u) |u| (if (unified_pool) u.class_peak else u.peak) else 0,
        .control_heap_limit = if (unified_pool) self.plan.control_heap_bytes else (if (ctrl_u) |u| u.limit else self.plan.control_heap_bytes),
        .native_heap_used = if (nat_u) |u| (if (unified_pool) u.class_used else u.used) else 0,
        .native_heap_peak = if (nat_u) |u| (if (unified_pool) u.class_peak else u.peak) else 0,
        .native_heap_limit = if (unified_pool) self.plan.native_heap_bytes else (if (nat_u) |u| u.limit else self.plan.native_heap_bytes),
        .budget_denials = denials,
        .client_requests_total = self.client_requests_total.load(.monotonic),
        .client_errors_total = self.client_errors_total.load(.monotonic),
        .search_requests_total = self.search_requests_total.load(.monotonic),
        .mutate_requests_total = self.mutate_requests_total.load(.monotonic),
        .ingest_requests_total = self.ingest_requests_total.load(.monotonic),
        .control_requests_total = self.control_requests_total.load(.monotonic),
        .active_page_cursors = page_stats.active_cursors,
        .page_cache_bytes = page_stats.cached_bytes,
        .reverse_unacked_origins = rev_unacked,
        .reverse_retry_queue = rev_retry,
        .reverse_inflight_remote = rev_inflight,
        .snapshot_complete = snap_complete,
        .fenced_shards = fenced_shards,
        .disk_used_bytes = dsnap.used_bytes,
        .disk_limit_bytes = dsnap.limit_bytes,
        .disk_effective_limit_bytes = dsnap.effective_limit_bytes,
        .disk_fs_avail_bytes = dsnap.fs_avail_bytes,
        .disk_fs_total_bytes = dsnap.fs_total_bytes,
        .disk_watermark_stage = @intFromEnum(dsnap.stage),
        .disk_flood_rejections_total = dsnap.flood_rejections,
        .disk_enospc_trips_total = dsnap.enospc_trips,
        .draining = self.draining.load(.acquire),
        .leader_handoff_tasks_active = active_handoffs + self.active_local_handoffs.load(.acquire),
        .leader_handoffs_completed_total = completed_owner_handoffs +| self.leader_handoffs_local_count.load(.monotonic),
        .backup_state = self.backup_state.load(.acquire),
        .backup_last_success_timestamp_seconds = self.backup_last_success_ts_sec.load(.acquire),
        .obs_log_records_total = obs_c.total_records,
        .obs_log_slow_queries_total = obs_c.slow_queries_total,
        .obs_log_slow_writes_total = obs_c.slow_writes_total,
        .obs_log_dropped_records_total = obs_c.dropped_records,
        .obs_log_write_errors_total = obs_c.write_errors,
        .audit_events_total = aud_c.total_events,
        .audit_dropped_records_total = aud_c.dropped_records,
        .audit_write_errors_total = aud_c.write_errors,
        .search_latency_hist = self.search_latency_hist.snapshot(),
        .join_latency_hist = self.join_latency_hist.snapshot(),
        .mutate_latency_hist = self.mutate_latency_hist.snapshot(),
        .wal_fsync_latency_hist = wal_fsync_hist,
        .peer_rpc_latency_hist = self.rpc.rpc_latency_hist.snapshot(),
    };
}

/// Honest real-time node summary metrics snapshot (zero heap allocations).
pub fn metrics(self: *ClusterNode) MetricsSnapshot {
    return self.collectMetrics(null, null) catch unreachable;
}

/// Honest real-time detailed snapshot including sorted per-shard metrics and OS process counters.
pub fn detailedMetrics(self: *ClusterNode, a: A) !DetailedMetrics {
    var shards: std.ArrayList(ShardMetric) = .empty;
    errdefer {
        for (shards.items) |sh| a.free(sh.kind);
        shards.deinit(a);
    }
    const summary = try self.collectMetrics(a, &shards);
    return .{
        .summary = summary,
        .shards = try shards.toOwnedSlice(a),
        .process = process_obs.read(),
    };
}

pub fn renderMetricsHttp(ctx: *anyopaque, a: A) anyerror![]u8 {
    const self: *ClusterNode = @ptrCast(@alignCast(ctx));
    var det = try self.detailedMetrics(a);
    defer det.deinit(a);
    const views = try a.alloc(metrics_http_mod.ShardView, det.shards.len);
    defer a.free(views);
    for (det.shards, views) |sh, *v| {
        v.* = .{
            .shard_id = sh.shard_id,
            .kind = sh.kind,
            .is_leader = sh.is_leader,
            .applied_index = sh.applied_index,
            .live_docs = sh.live_docs,
            .native_parts = sh.native_parts,
            .topology_frozen = sh.topology_frozen,
            .pending_apply_bytes = sh.pending_apply_bytes,
            .closed_ts = sh.closed_ts,
            .leader_node = sh.leader_node,
            .apply_fenced = sh.apply_fenced,
        };
    }
    return metrics_http_mod.renderPrometheus(a, det.summary, views, det.process);
}

pub fn renderHealthHttp(ctx: *anyopaque, a: A) anyerror!metrics_http_mod.HealthResponse {
    const self: *ClusterNode = @ptrCast(@alignCast(ctx));
    return metrics_http_mod.renderHealthStatus(a, self.healthStatus());
}

pub fn renderLiveHttp(ctx: *anyopaque, a: A) anyerror!metrics_http_mod.LiveResponse {
    const self: *ClusterNode = @ptrCast(@alignCast(ctx));
    return metrics_http_mod.renderLiveStatus(a, self.liveStatus());
}

pub fn handleAdminRecoverFencedHttp(ctx: *anyopaque, a: A, bearer_token: ?[]const u8) anyerror!metrics_http_mod.AdminReloadResponse {
    const self: *ClusterNode = @ptrCast(@alignCast(ctx));
    const tok = bearer_token orelse {
        self.audit.record(.{
            .event = .auth_failed,
            .outcome = .denied,
            .method = "admin_recover_fenced",
            .detail = "missing_bearer_token",
        });
        return .{ .status_code = 401, .body = try a.dupe(u8, "{\"error\":\"unauthorized\"}\n") };
    };
    const view = self.gw_configuration.retainAuthView();
    defer view.release();
    const now_ns = std.Io.Clock.real.now(self.io).nanoseconds;
    const now_ms: u64 = if (now_ns > 0) @intCast(@divTrunc(now_ns, std.time.ns_per_ms)) else 0;
    const auth = view.authenticateToken(tok, now_ms) catch {
        self.audit.record(.{
            .event = .auth_failed,
            .outcome = .denied,
            .method = "admin_recover_fenced",
            .detail = "invalid_bearer_token",
        });
        return .{ .status_code = 401, .body = try a.dupe(u8, "{\"error\":\"unauthorized\"}\n") };
    };
    if (!auth.principal.allowsCluster(wire.iam.ClusterPerms.cluster_topology)) {
        self.audit.record(.{
            .event = .access_denied,
            .outcome = .denied,
            .principal = auth.principal.client,
            .method = "admin_recover_fenced",
            .action = "admin",
            .detail = "forbidden",
        });
        return .{ .status_code = 403, .body = try a.dupe(u8, "{\"error\":\"forbidden\"}\n") };
    }
    const summary = self.recoverAllFencedShards(15 * std.time.ns_per_s) catch |err| {
        self.audit.record(.{
            .event = .admin_rpc,
            .outcome = .failed,
            .principal = auth.principal.client,
            .method = "admin_recover_fenced",
            .action = "admin",
            .detail = @errorName(err),
        });
        var out: std.Io.Writer.Allocating = .init(a);
        errdefer out.deinit();
        try std.json.Stringify.value(.{ .@"error" = "recovery_failed", .detail = @errorName(err) }, .{}, &out.writer);
        try out.writer.writeByte('\n');
        return .{ .status_code = 503, .body = try out.toOwnedSlice() };
    };
    self.audit.record(.{
        .event = .admin_rpc,
        .outcome = if (summary.failed == 0) .ok else .failed,
        .principal = auth.principal.client,
        .method = "admin_recover_fenced",
        .action = "admin",
    });
    var out: std.Io.Writer.Allocating = .init(a);
    errdefer out.deinit();
    try std.json.Stringify.value(.{
        .status = if (summary.failed == 0) "ok" else "partial",
        .attempted = summary.attempted,
        .recovered = summary.recovered,
        .failed = summary.failed,
    }, .{}, &out.writer);
    try out.writer.writeByte('\n');
    return .{ .status_code = if (summary.failed == 0) 200 else 503, .body = try out.toOwnedSlice() };
}

pub fn handleAdminReloadHttp(ctx: *anyopaque, a: A, bearer_token: ?[]const u8) anyerror!metrics_http_mod.AdminReloadResponse {
    const self: *ClusterNode = @ptrCast(@alignCast(ctx));
    const tok = bearer_token orelse {
        self.audit.record(.{
            .event = .auth_failed,
            .outcome = .denied,
            .method = "admin_reload",
            .detail = "missing_bearer_token",
        });
        return .{ .status_code = 401, .body = try a.dupe(u8, "{\"error\":\"unauthorized\"}\n") };
    };
    const view = self.gw_configuration.retainAuthView();
    defer view.release();
    const now_ns = std.Io.Clock.real.now(self.io).nanoseconds;
    const now_ms: u64 = if (now_ns > 0) @intCast(@divTrunc(now_ns, std.time.ns_per_ms)) else 0;
    const auth = view.authenticateToken(tok, now_ms) catch {
        self.audit.record(.{
            .event = .auth_failed,
            .outcome = .denied,
            .method = "admin_reload",
            .detail = "invalid_bearer_token",
        });
        return .{ .status_code = 401, .body = try a.dupe(u8, "{\"error\":\"unauthorized\"}\n") };
    };
    if (!auth.principal.allowsCluster(wire.iam.ClusterPerms.cluster_security)) {
        self.audit.record(.{
            .event = .access_denied,
            .outcome = .denied,
            .principal = auth.principal.client,
            .method = "admin_reload",
            .action = "admin",
            .detail = "forbidden",
        });
        return .{ .status_code = 403, .body = try a.dupe(u8, "{\"error\":\"forbidden\"}\n") };
    }
    const hook = self.plan.admin_reload_hook orelse {
        return .{ .status_code = 500, .body = try a.dupe(u8, "{\"error\":\"reload_unavailable\"}\n") };
    };
    const report = hook.reload(hook.context, self, auth.principal.client) catch |err| {
        var out: std.Io.Writer.Allocating = .init(a);
        errdefer out.deinit();
        try std.json.Stringify.value(.{ .@"error" = "reload_failed", .detail = @errorName(err) }, .{}, &out.writer);
        try out.writer.writeByte('\n');
        return .{ .status_code = 422, .body = try out.toOwnedSlice() };
    };
    var out: std.Io.Writer.Allocating = .init(a);
    errdefer out.deinit();
    try std.json.Stringify.value(.{
        .status = "reloaded",
        .credential_generation = report.credential_generation,
        .reloaded_credentials = report.reloaded_credentials,
        .reloaded_ingress_tls = report.reloaded_ingress_tls,
        .reloaded_peer_tls = report.reloaded_peer_tls,
    }, .{}, &out.writer);
    try out.writer.writeByte('\n');
    return .{ .status_code = 200, .body = try out.toOwnedSlice() };
}

/// Atomically reload credentials, client ingress TLS `SSL_CTX`, peer mTLS
/// `SSL_CTX`, and/or `AuditLog` file descriptor with zero downtime (`ZS-289`, `ZS-302`).
///
/// Prepare-then-commit atomicity: every requested component (including any
/// rotated `audit_log_path` descriptor) is opened and validated outside live
/// component locks BEFORE any live slot is swapped, so a broken cert/key,
/// invalid credential set, or invalid audit path leaves live traffic and the
/// active audit descriptor 100% untouched.
pub fn reloadSecurity(self: *ClusterNode, req: SecurityReload) !ReloadReport {
    self.reload_lock.lockUncancelable(self.io);
    defer self.reload_lock.unlock(self.io);

    if (self.stopping.load(.acquire) or self.draining.load(.acquire)) {
        self.audit.record(.{
            .event = .security_reload,
            .outcome = .failed,
            .principal = req.principal,
            .trigger = @tagName(req.trigger),
            .detail = "NodeStopped",
        });
        return error.NodeStopped;
    }

    if (req.update_audit_log_path) self.audit.lockReopen();
    defer if (req.update_audit_log_path) self.audit.unlockReopen();
    if (req.update_obs_log) self.obs.lockReopen();
    defer if (req.update_obs_log) self.obs.unlockReopen();

    // Phase 1: Prepare & validate all components outside live locks.
    var next_creds: ?*gw_config.CredentialSnapshot = null;
    errdefer if (next_creds) |c| c.release();
    var next_ingress_tls: ?tls_mod.Context = null;
    errdefer if (next_ingress_tls) |*t_ctx| t_ctx.deinit();
    var next_peer_tls: ?*peer_rpc.PeerTlsSnapshot = null;
    errdefer if (next_peer_tls) |p_ctx| p_ctx.release();
    var next_audit: ?audit_log.PreparedReopen = null;
    errdefer if (next_audit) |*na| na.discard();
    var next_obs: ?obs_log.PreparedReopen = null;
    errdefer if (next_obs) |*no| no.discard();

    const prep_res: anyerror!void = blk_prep: {
        if (req.credentials) |creds| {
            next_creds = self.gw_configuration.prepareCredentials(creds) catch |err| break :blk_prep err;
        }
        if (req.ingress_tls) |itls| {
            next_ingress_tls = ingress_mod.Server.prepareTls(itls.certificate, itls.private_key, itls.certificate_bytes) catch |err| break :blk_prep err;
        }
        if (req.peer_tls) |ptls| {
            next_peer_tls = self.rpc.prepareTlsSnapshot(ptls) catch |err| break :blk_prep err;
        }
        if (req.update_audit_log_path) {
            next_audit = self.audit.prepareReopenLocked(req.audit_log_path) catch |err| break :blk_prep err;
        }
        if (req.update_obs_log) {
            next_obs = self.obs.prepareReopenLocked(req.obs_log_path) catch |err| break :blk_prep err;
        }
        break :blk_prep {};
    };
    prep_res catch |err| {
        self.audit.record(.{
            .event = .security_reload,
            .outcome = .failed,
            .principal = req.principal,
            .trigger = @tagName(req.trigger),
            .detail = @errorName(err),
        });
        return err;
    };

    // Phase 2: Infallible atomic commit (zero-downtime pointer/fd swaps).
    const reloaded_ingress = next_ingress_tls != null;
    if (next_ingress_tls) |itls| {
        self.ingress.commitTls(itls);
        next_ingress_tls = null;
    }
    const reloaded_peer = next_peer_tls != null;
    if (next_peer_tls) |ptls| {
        self.rpc.commitTlsSnapshot(ptls);
        next_peer_tls = null;
    }
    const reloaded_creds = next_creds != null;
    const cred_gen: u64 = if (next_creds) |csnap| blk_c: {
        const g = self.gw_configuration.commitCredentials(csnap);
        next_creds = null;
        self.ingress.checkRevokedSessions();
        break :blk_c g;
    } else self.gw_configuration.credentialGeneration();
    if (next_audit) |*na| {
        self.audit.commitReopenLocked(na);
        next_audit = null;
    }
    if (next_obs) |*no| {
        self.obs.commitReopenLocked(no);
        next_obs = null;
    }
    if (req.update_obs_log) {
        self.obs.updatePolicy(req.obs_policy);
        if (self.cipher_handle != null) self.obs.setForceRedaction(true);
    }

    // Phase 3: Emit structured audit & observability log events.
    self.audit.record(.{
        .event = .security_reload,
        .outcome = .ok,
        .principal = req.principal,
        .trigger = @tagName(req.trigger),
        .credential_generation = cred_gen,
        .reloaded_credentials = reloaded_creds,
        .reloaded_ingress_tls = reloaded_ingress,
        .reloaded_peer_tls = reloaded_peer,
    });
    self.obs.recordLifecycle(.{
        .level = .info,
        .event = .security_reloaded,
        .principal = req.principal,
        .outcome = "ok",
    });
    return .{
        .credential_generation = cred_gen,
        .reloaded_credentials = reloaded_creds,
        .reloaded_ingress_tls = reloaded_ingress,
        .reloaded_peer_tls = reloaded_peer,
    };
}

pub fn reloadCredentials(self: *ClusterNode, creds: []const gw_config.Credential) !u64 {
    const rep = try self.reloadSecurity(.{ .trigger = .direct_api, .credentials = creds });
    return rep.credential_generation;
}

pub fn reloadPeerTls(self: *ClusterNode, cfg: peer_rpc.TlsConfig) !void {
    _ = try self.reloadSecurity(.{ .trigger = .direct_api, .peer_tls = cfg });
}

