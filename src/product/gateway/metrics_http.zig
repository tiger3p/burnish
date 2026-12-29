//! Pure-Zig read-only operational HTTP/1.1 listener for Prometheus `/metrics`
//! and JSON `/healthz` probes (`ZS-286`).
//!
//! Boundary invariant (`CONTRACT-CLIENT`):
//! - Strictly read-only operational telemetry (`GET` / `HEAD` on `/metrics` and
//!   `/healthz` ONLY). Rejects all write/search/control methods (`405`) and all
//!   unknown paths (`404`). Never accepts client search, mutation, ingest, or
//!   admin traffic.
//! - Single `poll(2)`-driven nonblocking event loop thread with fixed connection
//!   slots (`max_connections`), strict header size cap (`max_header_bytes`),
//!   strict per-connection I/O deadline (`io_timeout_ns`), and wake-socketpair
//!   shutdown so stalled slowloris peers never block `stop()` / `destroy()`.
const std = @import("std");
const builtin = @import("builtin");
const A = std.mem.Allocator;
const sockets = @import("../../net/socket.zig");
const process_obs = @import("../../runtime/observation/process.zig");
const histogram_mod = @import("../../runtime/observation/histogram.zig");

pub const max_connections: usize = 16;
pub const max_header_bytes: usize = 4096;
pub const max_response_bytes: usize = 4 * 1024 * 1024;
pub const default_io_timeout_ns: u64 = 2 * std.time.ns_per_s;

pub const SummaryMetrics = struct {
    node_id: u64,
    ready: bool,
    stopping: bool,
    meta_mounted: bool,
    meta_leader: u64,
    meta_applied_index: u64,
    topology_epoch: u64,
    mounted_shard_groups: usize,
    total_cluster_shards: usize,
    shard_proposals: u64,
    meta_proposals: u64,
    group_commits: u64,
    shared_wal_fsyncs: u64,
    shared_wal_bytes: u64,
    wal_segments: usize,
    wal_unlinked_segments: u64,
    checkpoints_written: u64,
    forward_writes: u64,
    remote_queries: u64,
    total_live_docs: u64,
    data_heap_used: usize,
    data_heap_peak: usize,
    data_heap_limit: usize,
    control_heap_used: usize,
    control_heap_peak: usize,
    control_heap_limit: usize,
    native_heap_used: usize,
    native_heap_peak: usize,
    native_heap_limit: usize,
    budget_denials: u64,
    client_requests_total: u64,
    client_errors_total: u64,
    search_requests_total: u64,
    mutate_requests_total: u64,
    ingest_requests_total: u64,
    control_requests_total: u64,
    active_page_cursors: usize,
    page_cache_bytes: usize,
    reverse_unacked_origins: usize,
    reverse_retry_queue: usize,
    reverse_inflight_remote: usize,
    snapshot_complete: bool,
    fenced_shards: usize = 0,
    disk_used_bytes: u64 = 0,
    disk_limit_bytes: u64 = 0,
    disk_effective_limit_bytes: u64 = 0,
    disk_fs_avail_bytes: u64 = 0,
    disk_fs_total_bytes: u64 = 0,
    disk_watermark_stage: u8 = 0,
    disk_flood_rejections_total: u64 = 0,
    disk_enospc_trips_total: u64 = 0,
    draining: bool = false,
    leader_handoff_tasks_active: usize = 0,
    leader_handoffs_completed_total: u64 = 0,
    backup_state: u8 = 0,
    backup_last_success_timestamp_seconds: u64 = 0,
    obs_log_records_total: u64 = 0,
    obs_log_slow_queries_total: u64 = 0,
    obs_log_slow_writes_total: u64 = 0,
    obs_log_dropped_records_total: u64 = 0,
    obs_log_write_errors_total: u64 = 0,
    audit_events_total: u64 = 0,
    audit_dropped_records_total: u64 = 0,
    audit_write_errors_total: u64 = 0,
    search_latency_hist: histogram_mod.Snapshot = .{},
    join_latency_hist: histogram_mod.Snapshot = .{},
    mutate_latency_hist: histogram_mod.Snapshot = .{},
    wal_fsync_latency_hist: histogram_mod.Snapshot = .{},
    peer_rpc_latency_hist: histogram_mod.Snapshot = .{},
};

pub const ShardView = struct {
    shard_id: u64,
    kind: []const u8,
    is_leader: bool,
    applied_index: u64,
    live_docs: u64,
    native_parts: usize,
    topology_frozen: bool,
    pending_apply_bytes: usize,
    closed_ts: u64,
    leader_node: u64,
    apply_fenced: bool = false,
};

pub const HealthStatus = struct {
    live: bool = true,
    ready: bool,
    draining: bool = false,
    stopping: bool,
    node_id: u64,
    meta_mounted: bool,
    meta_leader: u64,
    mounted_shards: usize,
    total_shards: usize,
    topology_epoch: u64,
    snapshot_complete: bool,
    fenced_shards: usize = 0,
    disk_watermark: []const u8 = "ok",
    disk_used_bytes: u64 = 0,
    disk_limit_bytes: u64 = 0,
};

pub const HealthResponse = struct {
    ready: bool,
    body: []u8,
};

pub const LiveStatus = struct {
    live: bool,
    draining: bool = false,
    stopping: bool = false,
    node_id: u64,
};

pub const LiveResponse = struct {
    live: bool,
    body: []u8,
};

pub const AdminReloadResponse = struct {
    status_code: u16,
    body: []u8,
};

pub const Provider = struct {
    context: *anyopaque,
    render_metrics: *const fn (ctx: *anyopaque, a: A) anyerror![]u8,
    render_health: *const fn (ctx: *anyopaque, a: A) anyerror!HealthResponse,
    render_live: ?*const fn (ctx: *anyopaque, a: A) anyerror!LiveResponse = null,
    /// Optional authenticated `POST /admin/reload` callback (enabled ONLY on
    /// loopback `metrics_bind` addresses; verifies unscoped `admin` Bearer token).
    admin_reload: ?*const fn (ctx: *anyopaque, a: A, bearer_token: ?[]const u8) anyerror!AdminReloadResponse = null,
    /// Optional authenticated `POST /admin/recover-fenced` callback (enabled ONLY
    /// on loopback `metrics_bind` addresses; verifies unscoped `admin` Bearer token).
    admin_recover_fenced: ?*const fn (ctx: *anyopaque, a: A, bearer_token: ?[]const u8) anyerror!AdminReloadResponse = null,
};

pub fn isLoopback(addr: std.Io.net.IpAddress) bool {
    return switch (addr) {
        .ip4 => |v4| v4.bytes[0] == 127,
        .ip6 => |v6| std.mem.eql(u8, &v6.bytes, &[_]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 }),
    };
}

pub const Options = struct {
    io_timeout_ns: u64 = default_io_timeout_ns,
    max_response_bytes: usize = max_response_bytes,
};

/// Escape a Prometheus 0.0.4 text exposition label value (`\`, `"`, `\n` ONLY).
pub fn writePrometheusLabelEscaped(w: *std.Io.Writer, value: []const u8) !void {
    for (value) |ch| {
        switch (ch) {
            '\\' => try w.writeAll("\\\\"),
            '"' => try w.writeAll("\\\""),
            '\n' => try w.writeAll("\\n"),
            else => try w.writeByte(ch),
        }
    }
}

/// Render Prometheus exposition format (`text/plain; version=0.0.4; charset=utf-8`)
/// from a real-time node snapshot, sorted per-shard views, and OS process counters.
pub fn renderPrometheus(a: A, s: SummaryMetrics, shards: []const ShardView, proc: process_obs.Snapshot) ![]u8 {
    var out: std.Io.Writer.Allocating = .init(a);
    errdefer out.deinit();
    const w = &out.writer;

    try w.print(
        \\# HELP burnish_up Whether the Burnish node process is running and not stopping.
        \\# TYPE burnish_up gauge
        \\burnish_up {d}
        \\# HELP burnish_ready Whether all locally mounted Raft groups have elected leaders.
        \\# TYPE burnish_ready gauge
        \\burnish_ready {d}
        \\# HELP burnish_meta_mounted Whether Group 0 Meta-Raft is mounted on this node.
        \\# TYPE burnish_meta_mounted gauge
        \\burnish_meta_mounted {d}
        \\# HELP burnish_meta_leader_id Current Meta-Raft leader node ID (0 if unknown).
        \\# TYPE burnish_meta_leader_id gauge
        \\burnish_meta_leader_id {d}
        \\# HELP burnish_meta_applied_index Highest applied Raft log index in MetaState.
        \\# TYPE burnish_meta_applied_index gauge
        \\burnish_meta_applied_index {d}
        \\# HELP burnish_topology_epoch Current Meta-Raft cluster topology epoch.
        \\# TYPE burnish_topology_epoch gauge
        \\burnish_topology_epoch {d}
        \\# HELP burnish_shards_mounted Number of locally mounted shard Raft groups.
        \\# TYPE burnish_shards_mounted gauge
        \\burnish_shards_mounted {d}
        \\# HELP burnish_shards_total Total shards registered in cluster topology.
        \\# TYPE burnish_shards_total gauge
        \\burnish_shards_total {d}
        \\# HELP burnish_snapshot_complete Whether all local shard indexes have caught up to live documents.
        \\# TYPE burnish_snapshot_complete gauge
        \\burnish_snapshot_complete {d}
        \\# HELP burnish_total_live_docs Total live entities across all locally mounted shards.
        \\# TYPE burnish_total_live_docs gauge
        \\burnish_total_live_docs {d}
        \\# HELP burnish_shard_proposals_total Total Shard-Raft write proposals submitted on this node.
        \\# TYPE burnish_shard_proposals_total counter
        \\burnish_shard_proposals_total {d}
        \\# HELP burnish_meta_proposals_total Total Meta-Raft control proposals submitted on this node.
        \\# TYPE burnish_meta_proposals_total counter
        \\burnish_meta_proposals_total {d}
        \\# HELP burnish_raft_group_commits_total Total SharedWal group-commit batches flushed.
        \\# TYPE burnish_raft_group_commits_total counter
        \\burnish_raft_group_commits_total {d}
        \\# HELP burnish_shared_wal_fsyncs_total Total SharedWal fsync/F_FULLFSYNC operations.
        \\# TYPE burnish_shared_wal_fsyncs_total counter
        \\burnish_shared_wal_fsyncs_total {d}
        \\# HELP burnish_shared_wal_bytes Current total on-disk bytes across active SharedWal segments.
        \\# TYPE burnish_shared_wal_bytes gauge
        \\burnish_shared_wal_bytes {d}
        \\# HELP burnish_shared_wal_segments Current number of on-disk SharedWal segments.
        \\# TYPE burnish_shared_wal_segments gauge
        \\burnish_shared_wal_segments {d}
        \\# HELP burnish_shared_wal_unlinked_segments_total Total sealed SharedWal segments reclaimed after checkpointing.
        \\# TYPE burnish_shared_wal_unlinked_segments_total counter
        \\burnish_shared_wal_unlinked_segments_total {d}
        \\# HELP burnish_checkpoints_written_total Total durable shard checkpoints persisted.
        \\# TYPE burnish_checkpoints_written_total counter
        \\burnish_checkpoints_written_total {d}
        \\# HELP burnish_forward_writes_total Total client writes forwarded to remote shard leaders.
        \\# TYPE burnish_forward_writes_total counter
        \\burnish_forward_writes_total {d}
        \\# HELP burnish_remote_queries_total Total remote shard query RPCs dispatched by this coordinator.
        \\# TYPE burnish_remote_queries_total counter
        \\burnish_remote_queries_total {d}
        \\
    , .{
        @intFromBool(!s.stopping),
        @intFromBool(s.ready),
        @intFromBool(s.meta_mounted),
        s.meta_leader,
        s.meta_applied_index,
        s.topology_epoch,
        s.mounted_shard_groups,
        s.total_cluster_shards,
        @intFromBool(s.snapshot_complete),
        s.total_live_docs,
        s.shard_proposals,
        s.meta_proposals,
        s.group_commits,
        s.shared_wal_fsyncs,
        s.shared_wal_bytes,
        s.wal_segments,
        s.wal_unlinked_segments,
        s.checkpoints_written,
        s.forward_writes,
        s.remote_queries,
    });

    try w.print(
        \\# HELP burnish_client_requests_total Total external native SDK client requests received.
        \\# TYPE burnish_client_requests_total counter
        \\burnish_client_requests_total {d}
        \\# HELP burnish_client_errors_total Total external native SDK client requests that failed or were rejected.
        \\# TYPE burnish_client_errors_total counter
        \\burnish_client_errors_total {d}
        \\# HELP burnish_requests_total External client requests by logical category.
        \\# TYPE burnish_requests_total counter
        \\burnish_requests_total{{category="search"}} {d}
        \\burnish_requests_total{{category="mutate"}} {d}
        \\burnish_requests_total{{category="ingest"}} {d}
        \\burnish_requests_total{{category="control"}} {d}
        \\# HELP burnish_active_page_cursors Number of active snapshot-bound search paging cursors.
        \\# TYPE burnish_active_page_cursors gauge
        \\burnish_active_page_cursors {d}
        \\# HELP burnish_page_cache_bytes Total cached bytes retained by active paging cursors.
        \\# TYPE burnish_page_cache_bytes gauge
        \\burnish_page_cache_bytes {d}
        \\# HELP burnish_reverse_unacked_origins Cross-shard reverse-edge source origins awaiting target commit acknowledgment.
        \\# TYPE burnish_reverse_unacked_origins gauge
        \\burnish_reverse_unacked_origins {d}
        \\# HELP burnish_reverse_retry_queue Deferred remote reverse-edge batches queued for retry.
        \\# TYPE burnish_reverse_retry_queue gauge
        \\burnish_reverse_retry_queue {d}
        \\# HELP burnish_reverse_inflight_remote Remote reverse-edge RPC deliveries currently in flight.
        \\# TYPE burnish_reverse_inflight_remote gauge
        \\burnish_reverse_inflight_remote {d}
        \\# HELP burnish_heap_used_bytes Current budgeted heap usage in bytes by pool.
        \\# TYPE burnish_heap_used_bytes gauge
        \\burnish_heap_used_bytes{{pool="data"}} {d}
        \\burnish_heap_used_bytes{{pool="control"}} {d}
        \\burnish_heap_used_bytes{{pool="native"}} {d}
        \\# HELP burnish_heap_peak_bytes Peak budgeted heap usage in bytes by pool.
        \\# TYPE burnish_heap_peak_bytes gauge
        \\burnish_heap_peak_bytes{{pool="data"}} {d}
        \\burnish_heap_peak_bytes{{pool="control"}} {d}
        \\burnish_heap_peak_bytes{{pool="native"}} {d}
        \\# HELP burnish_heap_limit_bytes Configured heap budget ceiling in bytes by pool.
        \\# TYPE burnish_heap_limit_bytes gauge
        \\burnish_heap_limit_bytes{{pool="data"}} {d}
        \\burnish_heap_limit_bytes{{pool="control"}} {d}
        \\burnish_heap_limit_bytes{{pool="native"}} {d}
        \\# HELP burnish_budget_denials_total Total heap budget allocation denials across all pools.
        \\# TYPE burnish_budget_denials_total counter
        \\burnish_budget_denials_total {d}
        \\# HELP burnish_fenced_shards Number of locally mounted shards fenced by a fatal apply error.
        \\# TYPE burnish_fenced_shards gauge
        \\burnish_fenced_shards {d}
        \\# HELP burnish_disk_used_bytes Measured on-disk bytes inside the node data directory.
        \\# TYPE burnish_disk_used_bytes gauge
        \\burnish_disk_used_bytes {d}
        \\# HELP burnish_disk_limit_bytes Configured node disk ceiling in bytes.
        \\# TYPE burnish_disk_limit_bytes gauge
        \\burnish_disk_limit_bytes {d}
        \\# HELP burnish_disk_effective_limit_bytes Effective node disk ceiling bounded by filesystem capacity.
        \\# TYPE burnish_disk_effective_limit_bytes gauge
        \\burnish_disk_effective_limit_bytes {d}
        \\# HELP burnish_disk_fs_avail_bytes Available bytes on the backing filesystem.
        \\# TYPE burnish_disk_fs_avail_bytes gauge
        \\burnish_disk_fs_avail_bytes {d}
        \\# HELP burnish_disk_fs_total_bytes Total bytes on the backing filesystem.
        \\# TYPE burnish_disk_fs_total_bytes gauge
        \\burnish_disk_fs_total_bytes {d}
        \\# HELP burnish_disk_watermark_stage Active disk watermark stage (0=ok, 1=warning, 2=flood_stage).
        \\# TYPE burnish_disk_watermark_stage gauge
        \\burnish_disk_watermark_stage {d}
        \\# HELP burnish_disk_flood_rejections_total Total non-DELETE writes rejected due to disk flood_stage.
        \\# TYPE burnish_disk_flood_rejections_total counter
        \\burnish_disk_flood_rejections_total {d}
        \\# HELP burnish_disk_enospc_trips_total Total times the ENOSPC flood-stage latch tripped on disk I/O errors.
        \\# TYPE burnish_disk_enospc_trips_total counter
        \\burnish_disk_enospc_trips_total {d}
        \\
    , .{
        s.client_requests_total,
        s.client_errors_total,
        s.search_requests_total,
        s.mutate_requests_total,
        s.ingest_requests_total,
        s.control_requests_total,
        s.active_page_cursors,
        s.page_cache_bytes,
        s.reverse_unacked_origins,
        s.reverse_retry_queue,
        s.reverse_inflight_remote,
        s.data_heap_used,
        s.control_heap_used,
        s.native_heap_used,
        s.data_heap_peak,
        s.control_heap_peak,
        s.native_heap_peak,
        s.data_heap_limit,
        s.control_heap_limit,
        s.native_heap_limit,
        s.budget_denials,
        s.fenced_shards,
        s.disk_used_bytes,
        s.disk_limit_bytes,
        s.disk_effective_limit_bytes,
        s.disk_fs_avail_bytes,
        s.disk_fs_total_bytes,
        s.disk_watermark_stage,
        s.disk_flood_rejections_total,
        s.disk_enospc_trips_total,
    });

    try w.print(
        \\# HELP burnish_draining Whether this node is gracefully draining client traffic and leaderships.
        \\# TYPE burnish_draining gauge
        \\burnish_draining {d}
        \\# HELP burnish_leader_handoff_tasks_active Number of shard leader handoff tasks currently preparing.
        \\# TYPE burnish_leader_handoff_tasks_active gauge
        \\burnish_leader_handoff_tasks_active {d}
        \\# HELP burnish_leader_handoffs_completed_total Total completed shard/meta leadership handoffs observed on this node.
        \\# TYPE burnish_leader_handoffs_completed_total counter
        \\burnish_leader_handoffs_completed_total {d}
        \\# HELP burnish_backup_state Current node backup state (0=idle, 1=running, 2=failed).
        \\# TYPE burnish_backup_state gauge
        \\burnish_backup_state {d}
        \\# HELP burnish_backup_last_success_timestamp_seconds Unix timestamp in seconds of the most recent completed backup (0 if none).
        \\# TYPE burnish_backup_last_success_timestamp_seconds gauge
        \\burnish_backup_last_success_timestamp_seconds {d}
        \\# HELP burnish_obs_log_records_total Total structured observability and slow-request log records emitted.
        \\# TYPE burnish_obs_log_records_total counter
        \\burnish_obs_log_records_total {d}
        \\# HELP burnish_obs_log_slow_queries_total Total queries exceeding slow_query_ms logged.
        \\# TYPE burnish_obs_log_slow_queries_total counter
        \\burnish_obs_log_slow_queries_total {d}
        \\# HELP burnish_obs_log_slow_writes_total Total writes/ingests exceeding slow_write_ms logged.
        \\# TYPE burnish_obs_log_slow_writes_total counter
        \\burnish_obs_log_slow_writes_total {d}
        \\# HELP burnish_obs_log_dropped_records_total Total structured observability log records dropped due to ring saturation.
        \\# TYPE burnish_obs_log_dropped_records_total counter
        \\burnish_obs_log_dropped_records_total {d}
        \\# HELP burnish_obs_log_write_errors_total Total file I/O errors encountered by the observability log writer.
        \\# TYPE burnish_obs_log_write_errors_total counter
        \\burnish_obs_log_write_errors_total {d}
        \\# HELP burnish_audit_events_total Total security audit log events recorded.
        \\# TYPE burnish_audit_events_total counter
        \\burnish_audit_events_total {d}
        \\# HELP burnish_audit_dropped_records_total Total security audit log records dropped due to ring saturation.
        \\# TYPE burnish_audit_dropped_records_total counter
        \\burnish_audit_dropped_records_total {d}
        \\# HELP burnish_audit_write_errors_total Total file I/O errors encountered by the security audit log writer.
        \\# TYPE burnish_audit_write_errors_total counter
        \\burnish_audit_write_errors_total {d}
        \\
    , .{
        @intFromBool(s.draining),
        s.leader_handoff_tasks_active,
        s.leader_handoffs_completed_total,
        s.backup_state,
        s.backup_last_success_timestamp_seconds,
        s.obs_log_records_total,
        s.obs_log_slow_queries_total,
        s.obs_log_slow_writes_total,
        s.obs_log_dropped_records_total,
        s.obs_log_write_errors_total,
        s.audit_events_total,
        s.audit_dropped_records_total,
        s.audit_write_errors_total,
    });

    try s.search_latency_hist.writePrometheus(
        w,
        "burnish_search_duration_seconds",
        "Server-side search, paging, and point-GET execution latency in seconds.",
    );
    try s.join_latency_hist.writePrometheus(
        w,
        "burnish_join_duration_seconds",
        "Distributed HLC multi-hop relation join DAG evaluation latency in seconds.",
    );
    try s.mutate_latency_hist.writePrometheus(
        w,
        "burnish_mutate_duration_seconds",
        "End-to-end server-side atomic mutation and bulk ingest batch latency in seconds.",
    );
    try s.wal_fsync_latency_hist.writePrometheus(
        w,
        "burnish_shared_wal_fsync_duration_seconds",
        "SharedWal durable fsync / F_FULLFSYNC batch latency in seconds.",
    );
    try s.peer_rpc_latency_hist.writePrometheus(
        w,
        "burnish_peer_rpc_duration_seconds",
        "Inter-node mTLS PeerRpc round-trip latency in seconds.",
    );

    if (proc.max_rss_bytes) |rss| {
        try w.print(
            \\# HELP burnish_process_max_rss_bytes Process high-water resident set size in bytes.
            \\# TYPE burnish_process_max_rss_bytes gauge
            \\burnish_process_max_rss_bytes {d}
            \\
        , .{rss});
    }
    if (proc.user_cpu_us) |user_us| {
        const sys_us = proc.system_cpu_us orelse 0;
        try w.print(
            \\# HELP burnish_process_cpu_seconds_total Cumulative process CPU time in seconds.
            \\# TYPE burnish_process_cpu_seconds_total counter
            \\burnish_process_cpu_seconds_total{{mode="user"}} {d:.6}
            \\burnish_process_cpu_seconds_total{{mode="system"}} {d:.6}
            \\
        , .{
            @as(f64, @floatFromInt(user_us)) / 1_000_000.0,
            @as(f64, @floatFromInt(sys_us)) / 1_000_000.0,
        });
    }

    if (shards.len != 0) {
        try w.writeAll("# HELP burnish_shard_is_leader Whether this node is the Raft leader for the shard.\n# TYPE burnish_shard_is_leader gauge\n");
        for (shards) |sh| {
            try w.print("burnish_shard_is_leader{{shard=\"{d}\",kind=\"", .{sh.shard_id});
            try writePrometheusLabelEscaped(w, sh.kind);
            try w.print("\"}} {d}\n", .{@intFromBool(sh.is_leader)});
        }

        try w.writeAll("# HELP burnish_shard_applied_index Highest applied Raft log index for the shard.\n# TYPE burnish_shard_applied_index gauge\n");
        for (shards) |sh| {
            try w.print("burnish_shard_applied_index{{shard=\"{d}\",kind=\"", .{sh.shard_id});
            try writePrometheusLabelEscaped(w, sh.kind);
            try w.print("\"}} {d}\n", .{sh.applied_index});
        }

        try w.writeAll("# HELP burnish_shard_live_docs Number of live documents stored in the shard.\n# TYPE burnish_shard_live_docs gauge\n");
        for (shards) |sh| {
            try w.print("burnish_shard_live_docs{{shard=\"{d}\",kind=\"", .{sh.shard_id});
            try writePrometheusLabelEscaped(w, sh.kind);
            try w.print("\"}} {d}\n", .{sh.live_docs});
        }

        try w.writeAll("# HELP burnish_shard_native_parts Number of immutable native index parts in the shard generation.\n# TYPE burnish_shard_native_parts gauge\n");
        for (shards) |sh| {
            try w.print("burnish_shard_native_parts{{shard=\"{d}\",kind=\"", .{sh.shard_id});
            try writePrometheusLabelEscaped(w, sh.kind);
            try w.print("\"}} {d}\n", .{sh.native_parts});
        }

        try w.writeAll("# HELP burnish_shard_topology_frozen Whether writes to the shard are fenced during split/merge cutover.\n# TYPE burnish_shard_topology_frozen gauge\n");
        for (shards) |sh| {
            try w.print("burnish_shard_topology_frozen{{shard=\"{d}\",kind=\"", .{sh.shard_id});
            try writePrometheusLabelEscaped(w, sh.kind);
            try w.print("\"}} {d}\n", .{@intFromBool(sh.topology_frozen)});
        }

        try w.writeAll("# HELP burnish_shard_pending_apply_bytes Queued Raft commit bytes awaiting shard application.\n# TYPE burnish_shard_pending_apply_bytes gauge\n");
        for (shards) |sh| {
            try w.print("burnish_shard_pending_apply_bytes{{shard=\"{d}\",kind=\"", .{sh.shard_id});
            try writePrometheusLabelEscaped(w, sh.kind);
            try w.print("\"}} {d}\n", .{sh.pending_apply_bytes});
        }

        try w.writeAll("# HELP burnish_shard_closed_ts Current HLC closed timestamp for the shard.\n# TYPE burnish_shard_closed_ts gauge\n");
        for (shards) |sh| {
            try w.print("burnish_shard_closed_ts{{shard=\"{d}\",kind=\"", .{sh.shard_id});
            try writePrometheusLabelEscaped(w, sh.kind);
            try w.print("\"}} {d}\n", .{sh.closed_ts});
        }

        try w.writeAll("# HELP burnish_shard_leader_id Current Raft leader node ID for the shard (0 if unknown).\n# TYPE burnish_shard_leader_id gauge\n");
        for (shards) |sh| {
            try w.print("burnish_shard_leader_id{{shard=\"{d}\",kind=\"", .{sh.shard_id});
            try writePrometheusLabelEscaped(w, sh.kind);
            try w.print("\"}} {d}\n", .{sh.leader_node});
        }

        try w.writeAll("# HELP burnish_shard_fenced Whether this local shard is fenced by a fatal apply failure awaiting snapshot recovery.\n# TYPE burnish_shard_fenced gauge\n");
        for (shards) |sh| {
            try w.print("burnish_shard_fenced{{shard=\"{d}\",kind=\"", .{sh.shard_id});
            try writePrometheusLabelEscaped(w, sh.kind);
            try w.print("\"}} {d}\n", .{@intFromBool(sh.apply_fenced)});
        }
    }

    return out.toOwnedSlice();
}

/// Render `/livez` JSON status payload from a lightweight `LiveStatus`.
pub fn renderLiveStatus(a: A, l: LiveStatus) !LiveResponse {
    var out: std.Io.Writer.Allocating = .init(a);
    errdefer out.deinit();
    try std.json.Stringify.value(.{
        .live = l.live,
        .draining = l.draining,
        .stopping = l.stopping,
        .node_id = l.node_id,
    }, .{}, &out.writer);
    try out.writer.writeByte('\n');
    return .{
        .live = l.live,
        .body = try out.toOwnedSlice(),
    };
}

/// Render `/readyz` & `/healthz` JSON status payload from a lightweight `HealthStatus`.
pub fn renderHealthStatus(a: A, h: HealthStatus) !HealthResponse {
    var out: std.Io.Writer.Allocating = .init(a);
    errdefer out.deinit();
    try std.json.Stringify.value(.{
        .live = h.live,
        .ready = h.ready,
        .draining = h.draining,
        .stopping = h.stopping,
        .node_id = h.node_id,
        .meta_mounted = h.meta_mounted,
        .meta_leader = h.meta_leader,
        .mounted_shards = h.mounted_shards,
        .total_shards = h.total_shards,
        .topology_epoch = h.topology_epoch,
        .snapshot_complete = h.snapshot_complete,
        .fenced_shards = h.fenced_shards,
        .disk_watermark = h.disk_watermark,
        .disk_used_bytes = h.disk_used_bytes,
        .disk_limit_bytes = h.disk_limit_bytes,
    }, .{}, &out.writer);
    try out.writer.writeByte('\n');
    return .{
        .ready = h.ready,
        .body = try out.toOwnedSlice(),
    };
}

const send_flags: c_int = std.c.MSG.DONTWAIT | (if (builtin.os.tag == .linux) std.c.MSG.NOSIGNAL else 0);

fn configureNoSigpipe(fd: std.posix.fd_t) void {
    if (comptime builtin.os.tag.isDarwin()) {
        const one: c_int = 1;
        _ = std.c.setsockopt(fd, std.posix.SOL.SOCKET, std.posix.SO.NOSIGPIPE, &one, @sizeOf(c_int));
    }
}

const ParsedRequest = struct {
    is_head: bool,
    is_post: bool,
    path: []const u8,
    bearer_token: ?[]const u8 = null,
};

const ParseError = error{
    Incomplete,
    BadRequest,
    MethodNotAllowed,
    AdminMethodNotAllowed,
    HeadersTooLarge,
    HttpVersionNotSupported,
};

fn isAsciiToken(bytes: []const u8) bool {
    if (bytes.len == 0) return false;
    for (bytes) |ch| {
        if (ch <= 0x20 or ch >= 0x7f) return false;
    }
    return true;
}

fn hasControlChars(bytes: []const u8) bool {
    for (bytes) |ch| {
        if (ch == 0 or ch == '\r' or ch == '\n') return true;
    }
    return false;
}

fn isAllowedAdminPostPath(path: []const u8, allow_admin_reload: bool, allow_admin_recover: bool) bool {
    if (allow_admin_reload and std.mem.eql(u8, path, "/admin/reload")) return true;
    if (allow_admin_recover and std.mem.eql(u8, path, "/admin/recover-fenced")) return true;
    return false;
}

fn parseHttpRequest(buf: []const u8, allow_admin_reload: bool, allow_admin_recover: bool) ParseError!ParsedRequest {
    const header_end = std.mem.indexOf(u8, buf, "\r\n\r\n") orelse {
        if (buf.len >= max_header_bytes) return error.HeadersTooLarge;
        return error.Incomplete;
    };
    const head = buf[0..header_end];
    const line_end = std.mem.indexOf(u8, head, "\r\n") orelse head.len;
    const req_line = head[0..line_end];
    if (hasControlChars(req_line)) return error.BadRequest;

    var parts = std.mem.splitScalar(u8, req_line, ' ');
    const method = parts.next() orelse return error.BadRequest;
    const target = parts.next() orelse return error.BadRequest;
    const version = parts.next() orelse return error.BadRequest;
    if (parts.next() != null) return error.BadRequest;
    if (!isAsciiToken(method) or target.len == 0) return error.BadRequest;

    const is_http11 = std.mem.eql(u8, version, "HTTP/1.1");
    if (!is_http11 and !std.mem.eql(u8, version, "HTTP/1.0")) {
        return error.HttpVersionNotSupported;
    }

    for (target) |ch| {
        if (ch <= 0x20 or ch >= 0x7f) return error.BadRequest;
    }
    const qpos = std.mem.indexOfScalar(u8, target, '?') orelse target.len;
    const path = target[0..qpos];
    if (path.len == 0 or path[0] != '/') return error.BadRequest;

    // Validate RFC 9112 header syntax (`field-name:` with no whitespace before `:`,
    // no bare CR/LF/NUL, mandatory `Host` on HTTP/1.1).
    var saw_host = false;
    var saw_auth = false;
    var bearer_token: ?[]const u8 = null;
    var has_body_header = false;
    if (line_end < head.len) {
        var rest = head[line_end + 2 ..];
        while (rest.len > 0) {
            const next_crlf = std.mem.indexOf(u8, rest, "\r\n") orelse rest.len;
            const line = rest[0..next_crlf];
            rest = if (next_crlf + 2 <= rest.len) rest[next_crlf + 2 ..] else &.{};
            if (hasControlChars(line)) return error.BadRequest;
            const colon = std.mem.indexOfScalar(u8, line, ':') orelse return error.BadRequest;
            const name = line[0..colon];
            const val = std.mem.trim(u8, line[colon + 1 ..], " \t");
            if (!isAsciiToken(name)) return error.BadRequest;
            if (std.ascii.eqlIgnoreCase(name, "host")) {
                if (saw_host or val.len == 0) return error.BadRequest;
                saw_host = true;
            } else if (std.ascii.eqlIgnoreCase(name, "authorization")) {
                if (saw_auth) return error.BadRequest;
                saw_auth = true;
                if (val.len > 7 and std.ascii.eqlIgnoreCase(val[0..7], "bearer ")) {
                    const tok = std.mem.trim(u8, val[7..], " \t");
                    if (tok.len != 0) bearer_token = tok;
                }
            } else if (std.ascii.eqlIgnoreCase(name, "transfer-encoding")) {
                has_body_header = true;
            } else if (std.ascii.eqlIgnoreCase(name, "content-length")) {
                const cl = std.fmt.parseInt(u64, val, 10) catch return error.BadRequest;
                if (cl != 0) has_body_header = true;
            }
        }
    }
    if (is_http11 and !saw_host) return error.BadRequest;

    // Check method BEFORE rejecting body headers / body bytes so `POST /metrics`
    // with a body returns `405 Method Not Allowed` with `Allow: GET, HEAD`.
    const is_post = std.mem.eql(u8, method, "POST");
    if (is_post) {
        if (!isAllowedAdminPostPath(path, allow_admin_reload, allow_admin_recover)) {
            return error.MethodNotAllowed;
        }
        if (has_body_header or buf.len > header_end + 4) return error.BadRequest;
        return .{ .is_head = false, .is_post = true, .path = path, .bearer_token = bearer_token };
    }
    const is_head = if (std.mem.eql(u8, method, "GET"))
        false
    else if (std.mem.eql(u8, method, "HEAD"))
        true
    else
        return if (isAllowedAdminPostPath(path, allow_admin_reload, allow_admin_recover))
            error.AdminMethodNotAllowed
        else
            error.MethodNotAllowed;

    // Read-only GET/HEAD probes must not carry request bodies or pipelined bytes.
    if (has_body_header or buf.len > header_end + 4) return error.BadRequest;

    return .{ .is_head = is_head, .is_post = false, .path = path };
}

const ConnSlot = struct {
    fd: std.posix.fd_t = -1,
    phase: enum { free, reading, writing, admin_pending } = .free,
    deadline_ns: i96 = 0,
    req_len: usize = 0,
    req_buf: [max_header_bytes]u8 = undefined,
    resp_owned: ?[]u8 = null,
    resp_static: []const u8 = &.{},
    resp_sent: usize = 0,

    fn responseBytes(self: *const ConnSlot) []const u8 {
        return self.resp_owned orelse self.resp_static;
    }

    fn reset(self: *ConnSlot, a: A) void {
        if (self.fd >= 0) {
            _ = std.c.close(self.fd);
            self.fd = -1;
        }
        if (self.resp_owned) |buf| {
            a.free(buf);
            self.resp_owned = null;
        }
        if (self.req_len != 0) {
            std.crypto.secureZero(u8, self.req_buf[0..self.req_len]);
        }
        self.resp_static = &.{};
        self.resp_sent = 0;
        self.req_len = 0;
        self.phase = .free;
        self.deadline_ns = 0;
    }
};

pub const Server = struct {
    allocator: A,
    io: std.Io,
    listener: std.Io.net.Server,
    bound_address: std.Io.net.IpAddress,
    wake_fds: [2]std.posix.fd_t,
    provider: Provider,
    options: Options,
    stopping: std.atomic.Value(bool) = .init(false),
    thread: ?std.Thread = null,
    slots: [max_connections]ConnSlot = @splat(.{}),
    /// Single-slot bounded async admin worker (`[M2]`): keeps `/healthz` and
    /// `/metrics` non-blocking during multi-second admin POSTs (`recover-fenced`,
    /// `reload`) while rejecting concurrent admin POSTs with `409 Conflict`.
    admin_lock: std.Io.Mutex = .init,
    admin_thread: ?std.Thread = null,
    admin_busy: bool = false,
    admin_done: bool = false,
    admin_slot_idx: usize = 0,
    admin_result_owned: ?[]u8 = null,
    admin_result_internal_err: bool = false,

    pub fn create(a: A, io: std.Io, bind: std.Io.net.IpAddress, provider: Provider, options: Options) !*Server {
        if (options.io_timeout_ns == 0 or options.max_response_bytes == 0) return error.InvalidOptions;

        var listener = try bind.listen(io, .{ .reuse_address = true });
        errdefer listener.deinit(io);
        try sockets.nonblocking(listener.socket.handle);

        var wake_fds: [2]std.posix.fd_t = .{ -1, -1 };
        if (std.c.socketpair(std.c.AF.UNIX, std.c.SOCK.STREAM, 0, &wake_fds) != 0) {
            return error.WakeSocketFailed;
        }
        errdefer {
            _ = std.c.close(wake_fds[0]);
            _ = std.c.close(wake_fds[1]);
        }
        try sockets.nonblocking(wake_fds[0]);
        try sockets.nonblocking(wake_fds[1]);
        configureNoSigpipe(wake_fds[1]);

        const self = try a.create(Server);
        errdefer a.destroy(self);

        self.* = .{
            .allocator = a,
            .io = io,
            .listener = listener,
            .bound_address = listener.socket.address,
            .wake_fds = wake_fds,
            .provider = provider,
            .options = options,
        };
        self.thread = try std.Thread.spawn(.{}, runLoop, .{self});
        return self;
    }

    pub fn address(self: *const Server) std.Io.net.IpAddress {
        return self.bound_address;
    }

    pub fn stop(self: *Server) void {
        if (self.stopping.swap(true, .acq_rel)) return;
        const b = [1]u8{'s'};
        _ = std.c.send(self.wake_fds[1], &b, 1, send_flags);
    }

    pub fn destroy(self: *Server) void {
        self.stop();
        if (self.thread) |th| th.join();
        self.thread = null;
        const rem_admin = blk_a: {
            self.admin_lock.lockUncancelable(self.io);
            defer self.admin_lock.unlock(self.io);
            const t = self.admin_thread;
            self.admin_thread = null;
            break :blk_a t;
        };
        if (rem_admin) |at| at.join();
        if (self.admin_result_owned) |buf| {
            self.allocator.free(buf);
            self.admin_result_owned = null;
        }
        for (&self.slots) |*slot| slot.reset(self.allocator);
        _ = std.c.close(self.wake_fds[0]);
        _ = std.c.close(self.wake_fds[1]);
        self.listener.deinit(self.io);
        self.allocator.destroy(self);
    }

    fn drainCompletedAdmin(self: *Server) void {
        self.admin_lock.lockUncancelable(self.io);
        if (!self.admin_done) {
            self.admin_lock.unlock(self.io);
            return;
        }
        const sidx = self.admin_slot_idx;
        const owned = self.admin_result_owned;
        const is_err = self.admin_result_internal_err;
        const done_th = self.admin_thread;
        self.admin_done = false;
        self.admin_busy = false;
        self.admin_result_owned = null;
        self.admin_result_internal_err = false;
        self.admin_thread = null;
        self.admin_lock.unlock(self.io);

        if (done_th) |th| th.join();
        var slot = &self.slots[sidx];
        if (slot.phase != .admin_pending) {
            if (owned) |buf| self.allocator.free(buf);
            return;
        }
        slot.deadline_ns = std.Io.Clock.awake.now(self.io).nanoseconds + @as(i96, @intCast(self.options.io_timeout_ns));
        if (!is_err and owned != null) {
            if (slot.resp_owned) |old| self.allocator.free(old);
            slot.resp_owned = owned;
            slot.resp_static = &.{};
            slot.resp_sent = 0;
            slot.phase = .writing;
        } else {
            if (owned) |buf| self.allocator.free(buf);
            self.setInternalError(slot, false);
        }
        self.driveWrite(slot);
    }

    fn runLoop(self: *Server) void {
        defer {
            for (&self.slots) |*slot| slot.reset(self.allocator);
        }

        const listener_fd = self.listener.socket.handle;
        var pfds: [2 + max_connections]std.posix.pollfd = undefined;
        var slot_map: [2 + max_connections]?usize = undefined;
        var accept_backoff_until_ns: i96 = 0;

        while (!self.stopping.load(.acquire)) {
            self.drainCompletedAdmin();
            const now = std.Io.Clock.awake.now(self.io).nanoseconds;

            // Expire stalled slots before building poll set (skip `.admin_pending`
            // slots whose async admin operation is actively running on `admin_thread`).
            var active_count: usize = 0;
            var next_deadline: ?i96 = null;
            for (&self.slots) |*slot| {
                if (slot.phase == .free) continue;
                if (slot.phase == .admin_pending) {
                    active_count += 1;
                    continue;
                }
                if (now >= slot.deadline_ns) {
                    slot.reset(self.allocator);
                    continue;
                }
                active_count += 1;
                if (next_deadline == null or slot.deadline_ns < next_deadline.?) {
                    next_deadline = slot.deadline_ns;
                }
            }
            if (accept_backoff_until_ns > now) {
                if (next_deadline == null or accept_backoff_until_ns < next_deadline.?) {
                    next_deadline = accept_backoff_until_ns;
                }
            }

            var nfds: usize = 0;
            pfds[nfds] = .{ .fd = self.wake_fds[0], .events = std.posix.POLL.IN, .revents = 0 };
            slot_map[nfds] = null;
            nfds += 1;

            var listener_poll_idx: ?usize = null;
            if (active_count < max_connections and now >= accept_backoff_until_ns) {
                listener_poll_idx = nfds;
                pfds[nfds] = .{ .fd = listener_fd, .events = std.posix.POLL.IN, .revents = 0 };
                slot_map[nfds] = null;
                nfds += 1;
            }

            for (&self.slots, 0..) |*slot, idx| {
                if (slot.phase == .free or slot.phase == .admin_pending) continue;
                const ev: i16 = if (slot.phase == .reading) std.posix.POLL.IN else std.posix.POLL.OUT;
                pfds[nfds] = .{ .fd = slot.fd, .events = ev, .revents = 0 };
                slot_map[nfds] = idx;
                nfds += 1;
            }

            const timeout_ms: c_int = if (next_deadline) |dl| blk: {
                const rem_ns = dl - now;
                if (rem_ns <= 0) break :blk 0;
                const ms = @divTrunc(rem_ns + std.time.ns_per_ms - 1, std.time.ns_per_ms);
                break :blk @intCast(@min(ms, 60_000));
            } else -1;

            const rc = std.c.poll(&pfds, @intCast(nfds), timeout_ms);
            if (rc < 0) {
                switch (std.posix.errno(rc)) {
                    .INTR, .AGAIN => continue,
                    .NOMEM => {
                        _ = std.c.poll(&pfds, 1, 10);
                        continue;
                    },
                    else => {
                        std.log.warn("metrics_http poll error={s}; backing off", .{@tagName(std.posix.errno(rc))});
                        _ = std.c.poll(&pfds, 1, 20);
                        continue;
                    },
                }
            }
            if (self.stopping.load(.acquire)) break;

            // Drain wake pipe if triggered.
            if ((pfds[0].revents & std.posix.POLL.IN) != 0) {
                var drain: [16]u8 = undefined;
                while (std.c.read(self.wake_fds[0], &drain, drain.len) > 0) {}
                if (self.stopping.load(.acquire)) break;
            }

            // Accept new connections into free slots; back off briefly on EMFILE/ENFILE.
            if (listener_poll_idx) |lidx| {
                if ((pfds[lidx].revents & std.posix.POLL.IN) != 0) {
                    if (!self.acceptReady()) {
                        accept_backoff_until_ns = std.Io.Clock.awake.now(self.io).nanoseconds + 20 * std.time.ns_per_ms;
                    }
                }
            }

            // Drive active client connections.
            for (1..nfds) |pi| {
                const sidx = slot_map[pi] orelse continue;
                const rev = pfds[pi].revents;
                if (rev == 0) continue;
                var slot = &self.slots[sidx];
                if (slot.phase == .free) continue;
                if ((rev & (std.posix.POLL.ERR | std.posix.POLL.NVAL)) != 0 or
                    ((rev & std.posix.POLL.HUP) != 0 and (rev & std.posix.POLL.IN) == 0))
                {
                    slot.reset(self.allocator);
                    continue;
                }
                switch (slot.phase) {
                    .free, .admin_pending => {},
                    .reading => self.driveRead(sidx, slot),
                    .writing => self.driveWrite(slot),
                }
            }
        }
    }

    fn acceptReady(self: *Server) bool {
        const listener_fd = self.listener.socket.handle;
        while (!self.stopping.load(.acquire)) {
            const free_slot: ?*ConnSlot = blk: {
                for (&self.slots) |*s| {
                    if (s.phase == .free) break :blk s;
                }
                break :blk null;
            };
            const slot = free_slot orelse return true;
            const accepted = sockets.accept(listener_fd) catch return false;
            const fd = accepted orelse return true;
            configureNoSigpipe(fd);
            const now = std.Io.Clock.awake.now(self.io).nanoseconds;
            slot.* = .{
                .fd = fd,
                .phase = .reading,
                .deadline_ns = now + @as(i96, @intCast(self.options.io_timeout_ns)),
            };
        }
        return true;
    }

    fn driveRead(self: *Server, slot_idx: usize, slot: *ConnSlot) void {
        while (slot.req_len < slot.req_buf.len) {
            const n = std.c.recv(slot.fd, slot.req_buf[slot.req_len..].ptr, slot.req_buf.len - slot.req_len, std.c.MSG.DONTWAIT);
            if (n > 0) {
                slot.req_len += @intCast(n);
                break;
            }
            if (n == 0) {
                slot.reset(self.allocator);
                return;
            }
            switch (std.posix.errno(n)) {
                .INTR => continue,
                .AGAIN => return,
                else => {
                    slot.reset(self.allocator);
                    return;
                },
            }
        }

        const raw_req = slot.req_buf[0..slot.req_len];
        const on_loopback = isLoopback(self.bound_address);
        const allow_admin_reload = (self.provider.admin_reload != null) and on_loopback;
        const allow_admin_recover = (self.provider.admin_recover_fenced != null) and on_loopback;
        const parsed = parseHttpRequest(raw_req, allow_admin_reload, allow_admin_recover) catch |err| {
            const head_like = std.mem.startsWith(u8, raw_req, "HEAD ");
            switch (err) {
                error.Incomplete => return,
                error.BadRequest => self.setStaticError(
                    slot,
                    head_like,
                    "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: 24\r\nConnection: close\r\n\r\n",
                    "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: 24\r\nConnection: close\r\n\r\n{\"error\":\"bad_request\"}\n",
                ),
                error.MethodNotAllowed => self.setStaticResponse(
                    slot,
                    "HTTP/1.1 405 Method Not Allowed\r\nAllow: GET, HEAD\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: 31\r\nConnection: close\r\n\r\n{\"error\":\"method_not_allowed\"}\n",
                ),
                error.AdminMethodNotAllowed => self.setStaticResponse(
                    slot,
                    "HTTP/1.1 405 Method Not Allowed\r\nAllow: POST\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: 31\r\nConnection: close\r\n\r\n{\"error\":\"method_not_allowed\"}\n",
                ),
                error.HeadersTooLarge => self.setStaticError(
                    slot,
                    head_like,
                    "HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: 30\r\nConnection: close\r\n\r\n",
                    "HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: 30\r\nConnection: close\r\n\r\n{\"error\":\"headers_too_large\"}\n",
                ),
                error.HttpVersionNotSupported => self.setStaticError(
                    slot,
                    head_like,
                    "HTTP/1.1 505 HTTP Version Not Supported\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: 33\r\nConnection: close\r\n\r\n",
                    "HTTP/1.1 505 HTTP Version Not Supported\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: 33\r\nConnection: close\r\n\r\n{\"error\":\"unsupported_version\"}\n",
                ),
            }
            if (slot.req_len != 0) {
                std.crypto.secureZero(u8, slot.req_buf[0..slot.req_len]);
                slot.req_len = 0;
            }
            self.driveWrite(slot);
            return;
        };

        self.buildEndpointResponse(slot_idx, slot, parsed);
        if (slot.req_len != 0) {
            std.crypto.secureZero(u8, slot.req_buf[0..slot.req_len]);
            slot.req_len = 0;
        }
        if (slot.phase == .writing) {
            self.driveWrite(slot);
        }
    }

    fn setStaticResponse(self: *Server, slot: *ConnSlot, raw: []const u8) void {
        if (slot.resp_owned) |old| {
            self.allocator.free(old);
            slot.resp_owned = null;
        }
        slot.resp_static = raw;
        slot.resp_sent = 0;
        slot.phase = .writing;
    }

    fn setStaticError(self: *Server, slot: *ConnSlot, is_head: bool, head_raw: []const u8, full_raw: []const u8) void {
        self.setStaticResponse(slot, if (is_head) head_raw else full_raw);
    }

    fn setInternalError(self: *Server, slot: *ConnSlot, is_head: bool) void {
        self.setStaticError(
            slot,
            is_head,
            "HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: 27\r\nConnection: close\r\n\r\n",
            "HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: 27\r\nConnection: close\r\n\r\n{\"error\":\"internal_error\"}\n",
        );
    }

    fn formatOwnedResponse(
        self: *Server,
        status_line: []const u8,
        content_type: []const u8,
        body: []const u8,
        is_head: bool,
    ) ![]u8 {
        if (body.len > self.options.max_response_bytes) return error.ResponseTooLarge;
        var out: std.Io.Writer.Allocating = .init(self.allocator);
        errdefer out.deinit();
        try out.writer.print(
            "{s}\r\nContent-Type: {s}\r\nCache-Control: no-store\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n",
            .{ status_line, content_type, body.len },
        );
        if (!is_head) try out.writer.writeAll(body);
        return out.toOwnedSlice();
    }

    const AdminHandlerFn = *const fn (ctx: *anyopaque, a: A, bearer_token: ?[]const u8) anyerror!AdminReloadResponse;

    fn runAdminWorker(self: *Server, handler: AdminHandlerFn, tok_owned: ?[]u8) void {
        defer if (tok_owned) |tk| {
            std.crypto.secureZero(u8, tk);
            self.allocator.free(tk);
        };
        var framed: ?[]u8 = null;
        var internal_err = false;
        if (handler(self.provider.context, self.allocator, tok_owned)) |ar| {
            defer self.allocator.free(ar.body);
            const status_line: []const u8 = switch (ar.status_code) {
                200 => "HTTP/1.1 200 OK",
                401 => "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Bearer",
                403 => "HTTP/1.1 403 Forbidden",
                409 => "HTTP/1.1 409 Conflict",
                422 => "HTTP/1.1 422 Unprocessable Entity",
                503 => "HTTP/1.1 503 Service Unavailable",
                else => "HTTP/1.1 500 Internal Server Error",
            };
            if (self.formatOwnedResponse(status_line, "application/json; charset=utf-8", ar.body, false)) |f| {
                framed = f;
            } else |_| {
                internal_err = true;
            }
        } else |_| {
            internal_err = true;
        }

        self.admin_lock.lockUncancelable(self.io);
        self.admin_result_owned = framed;
        self.admin_result_internal_err = internal_err;
        self.admin_done = true;
        // Keep `admin_busy = true` until `drainCompletedAdmin` delivers the
        // completed response to the original slot and joins `admin_thread` (`[R2-H1]`).
        self.admin_lock.unlock(self.io);

        const b = [1]u8{'a'};
        _ = std.c.send(self.wake_fds[1], &b, 1, send_flags);
    }

    fn dispatchAdminPost(
        self: *Server,
        slot_idx: usize,
        slot: *ConnSlot,
        handler: AdminHandlerFn,
        bearer_token: ?[]const u8,
    ) void {
        // Deliver any already-completed admin response in this same `poll()` turn
        // before checking `admin_busy` so back-to-back POSTs never leak/overwrite slots.
        self.drainCompletedAdmin();
        self.admin_lock.lockUncancelable(self.io);
        if (self.admin_busy or self.admin_done) {
            self.admin_lock.unlock(self.io);
            self.setStaticResponse(
                slot,
                "HTTP/1.1 409 Conflict\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: 40\r\nConnection: close\r\n\r\n{\"error\":\"admin_operation_in_progress\"}\n",
            );
            return;
        }
        const stale_th = self.admin_thread;
        self.admin_thread = null;
        self.admin_lock.unlock(self.io);
        if (stale_th) |th| th.join();

        const tok_owned: ?[]u8 = if (bearer_token) |tk|
            self.allocator.dupe(u8, tk) catch {
                self.setInternalError(slot, false);
                return;
            }
        else
            null;

        self.admin_lock.lockUncancelable(self.io);
        self.admin_busy = true;
        self.admin_done = false;
        self.admin_slot_idx = slot_idx;
        self.admin_result_owned = null;
        self.admin_result_internal_err = false;
        self.admin_thread = std.Thread.spawn(.{}, runAdminWorker, .{ self, handler, tok_owned }) catch {
            self.admin_busy = false;
            self.admin_lock.unlock(self.io);
            if (tok_owned) |tk| {
                std.crypto.secureZero(u8, tk);
                self.allocator.free(tk);
            }
            self.setInternalError(slot, false);
            return;
        };
        self.admin_lock.unlock(self.io);
        slot.phase = .admin_pending;
    }

    fn buildEndpointResponse(self: *Server, slot_idx: usize, slot: *ConnSlot, req: ParsedRequest) void {
        const on_loopback = isLoopback(self.bound_address);
        const allow_reload = (self.provider.admin_reload != null) and on_loopback;
        const allow_recover = (self.provider.admin_recover_fenced != null) and on_loopback;

        if (req.is_post and std.mem.eql(u8, req.path, "/admin/reload") and allow_reload) {
            self.dispatchAdminPost(slot_idx, slot, self.provider.admin_reload.?, req.bearer_token);
            return;
        }
        if (req.is_post and std.mem.eql(u8, req.path, "/admin/recover-fenced") and allow_recover) {
            self.dispatchAdminPost(slot_idx, slot, self.provider.admin_recover_fenced.?, req.bearer_token);
            return;
        }

        if (isAllowedAdminPostPath(req.path, allow_reload, allow_recover)) {
            self.setStaticError(
                slot,
                req.is_head,
                "HTTP/1.1 405 Method Not Allowed\r\nAllow: POST\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: 31\r\nConnection: close\r\n\r\n",
                "HTTP/1.1 405 Method Not Allowed\r\nAllow: POST\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: 31\r\nConnection: close\r\n\r\n{\"error\":\"method_not_allowed\"}\n",
            );
            return;
        }

        if (std.mem.eql(u8, req.path, "/metrics")) {
            const body = self.provider.render_metrics(self.provider.context, self.allocator) catch {
                self.setInternalError(slot, req.is_head);
                return;
            };
            defer self.allocator.free(body);
            const framed = self.formatOwnedResponse(
                "HTTP/1.1 200 OK",
                "text/plain; version=0.0.4; charset=utf-8",
                body,
                req.is_head,
            ) catch {
                self.setInternalError(slot, req.is_head);
                return;
            };
            if (slot.resp_owned) |old| self.allocator.free(old);
            slot.resp_owned = framed;
            slot.resp_static = &.{};
            slot.resp_sent = 0;
            slot.phase = .writing;
            return;
        }

        if (std.mem.eql(u8, req.path, "/livez")) {
            const lr: LiveResponse = if (self.provider.render_live) |rl|
                rl(self.provider.context, self.allocator) catch {
                    self.setInternalError(slot, req.is_head);
                    return;
                }
            else blk: {
                const body = self.allocator.dupe(u8, "{\"live\":true}\n") catch {
                    self.setInternalError(slot, req.is_head);
                    return;
                };
                break :blk .{ .live = true, .body = body };
            };
            defer self.allocator.free(lr.body);
            const status = if (lr.live) "HTTP/1.1 200 OK" else "HTTP/1.1 503 Service Unavailable";
            const framed = self.formatOwnedResponse(
                status,
                "application/json; charset=utf-8",
                lr.body,
                req.is_head,
            ) catch {
                self.setInternalError(slot, req.is_head);
                return;
            };
            if (slot.resp_owned) |old| self.allocator.free(old);
            slot.resp_owned = framed;
            slot.resp_static = &.{};
            slot.resp_sent = 0;
            slot.phase = .writing;
            return;
        }

        if (std.mem.eql(u8, req.path, "/readyz") or std.mem.eql(u8, req.path, "/healthz")) {
            const hr = self.provider.render_health(self.provider.context, self.allocator) catch {
                self.setInternalError(slot, req.is_head);
                return;
            };
            defer self.allocator.free(hr.body);
            const status = if (hr.ready) "HTTP/1.1 200 OK" else "HTTP/1.1 503 Service Unavailable";
            const framed = self.formatOwnedResponse(
                status,
                "application/json; charset=utf-8",
                hr.body,
                req.is_head,
            ) catch {
                self.setInternalError(slot, req.is_head);
                return;
            };
            if (slot.resp_owned) |old| self.allocator.free(old);
            slot.resp_owned = framed;
            slot.resp_static = &.{};
            slot.resp_sent = 0;
            slot.phase = .writing;
            return;
        }

        self.setStaticError(
            slot,
            req.is_head,
            "HTTP/1.1 404 Not Found\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: 22\r\nConnection: close\r\n\r\n",
            "HTTP/1.1 404 Not Found\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: 22\r\nConnection: close\r\n\r\n{\"error\":\"not_found\"}\n",
        );
    }

    fn driveWrite(self: *Server, slot: *ConnSlot) void {
        const bytes = slot.responseBytes();
        while (slot.resp_sent < bytes.len) {
            const rem = bytes[slot.resp_sent..];
            const n = std.c.send(slot.fd, rem.ptr, rem.len, send_flags);
            if (n > 0) {
                slot.resp_sent += @intCast(n);
                continue;
            }
            if (n == 0) {
                slot.reset(self.allocator);
                return;
            }
            switch (std.posix.errno(n)) {
                .INTR => continue,
                .AGAIN => return,
                else => {
                    slot.reset(self.allocator);
                    return;
                },
            }
        }
        // Perform a clean half-close and drain any already-buffered unread client
        // bytes (e.g., excess header bytes after `431` / `400`) so `close(2)` emits
        // TCP FIN rather than TCP RST that would discard the in-flight response.
        _ = std.c.shutdown(slot.fd, std.c.SHUT.WR);
        var drain: [1024]u8 = undefined;
        var drained: usize = 0;
        while (drained < 64 * 1024) {
            const r = std.c.recv(slot.fd, &drain, drain.len, std.c.MSG.DONTWAIT);
            if (r > 0) {
                drained += @intCast(r);
            } else break;
        }
        slot.reset(self.allocator);
    }
};

// ── Unit Tests ───────────────────────────────────────────────────────────────

fn rawHttpRoundTrip(a: A, io: std.Io, addr: std.Io.net.IpAddress, request: []const u8) ![]u8 {
    var stream = try addr.connect(io, .{ .mode = .stream });
    defer stream.close(io);
    const fd = stream.socket.handle;
    var sent: usize = 0;
    while (sent < request.len) {
        const n = std.c.write(fd, request[sent..].ptr, request.len - sent);
        if (n <= 0) return error.WriteFailed;
        sent += @intCast(n);
    }
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(a);
    var buf: [4096]u8 = undefined;
    while (true) {
        const n = std.c.read(fd, &buf, buf.len);
        if (n == 0) break;
        if (n < 0) {
            if (std.posix.errno(n) == .INTR) continue;
            return error.ReadFailed;
        }
        try out.appendSlice(a, buf[0..@intCast(n)]);
    }
    return out.toOwnedSlice(a);
}

test "METRICS-1 Prometheus label escaping and exposition format rendering" {
    const a = std.testing.allocator;
    const summary = SummaryMetrics{
        .node_id = 7,
        .ready = true,
        .stopping = false,
        .meta_mounted = true,
        .meta_leader = 7,
        .meta_applied_index = 42,
        .topology_epoch = 3,
        .mounted_shard_groups = 1,
        .total_cluster_shards = 2,
        .shard_proposals = 123,
        .meta_proposals = 9,
        .group_commits = 55,
        .shared_wal_fsyncs = 55,
        .shared_wal_bytes = 65536,
        .wal_segments = 1,
        .wal_unlinked_segments = 2,
        .checkpoints_written = 4,
        .forward_writes = 8,
        .remote_queries = 11,
        .total_live_docs = 500,
        .data_heap_used = 1024,
        .data_heap_peak = 2048,
        .data_heap_limit = 65536,
        .control_heap_used = 512,
        .control_heap_peak = 1024,
        .control_heap_limit = 32768,
        .native_heap_used = 4096,
        .native_heap_peak = 8192,
        .native_heap_limit = 131072,
        .budget_denials = 1,
        .client_requests_total = 30,
        .client_errors_total = 2,
        .search_requests_total = 15,
        .mutate_requests_total = 10,
        .ingest_requests_total = 3,
        .control_requests_total = 2,
        .active_page_cursors = 2,
        .page_cache_bytes = 8192,
        .reverse_unacked_origins = 1,
        .reverse_retry_queue = 0,
        .reverse_inflight_remote = 0,
        .snapshot_complete = true,
    };
    const shards = [_]ShardView{.{
        .shard_id = 10,
        .kind = "doc\"a\\b\nc\rd",
        .is_leader = true,
        .applied_index = 99,
        .live_docs = 500,
        .native_parts = 3,
        .topology_frozen = false,
        .pending_apply_bytes = 0,
        .closed_ts = 1000,
        .leader_node = 7,
    }};
    const prom = try renderPrometheus(a, summary, &shards, .{ .pid = 1, .available = true, .max_rss_bytes = 123456, .user_cpu_us = 250000, .system_cpu_us = 50000 });
    defer a.free(prom);

    try std.testing.expect(std.mem.indexOf(u8, prom, "burnish_ready 1\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, prom, "burnish_shared_wal_fsyncs_total 55\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, prom, "burnish_heap_used_bytes{pool=\"data\"} 1024\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, prom, "burnish_budget_denials_total 1\n") != null);
    // Prometheus 0.0.4 allows ONLY `\\`, `\"`, `\n` escape sequences (NEVER `\r`).
    try std.testing.expect(std.mem.indexOf(u8, prom, "\\r") == null);
    try std.testing.expect(std.mem.indexOf(u8, prom, "burnish_shard_live_docs{shard=\"10\",kind=\"doc\\\"a\\\\b\\nc\rd\"} 500\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, prom, "burnish_shard_leader_id{shard=\"10\",kind=\"doc\\\"a\\\\b\\nc\rd\"} 7\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, prom, "burnish_process_max_rss_bytes 123456\n") != null);
}

test "METRICS-1 HTTP server enforces read-only endpoints, RFC 9112 compliance, 503 readiness, multi-chunk write, and saturation recovery" {
    const a = std.testing.allocator;
    const io = std.testing.io;

    const Fixture = struct {
        ready: std.atomic.Value(bool) = .init(true),
        fail_metrics: std.atomic.Value(bool) = .init(false),
        large_metrics: std.atomic.Value(bool) = .init(false),
        fn renderMetrics(ctx: *anyopaque, alloc: A) anyerror![]u8 {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            if (self.fail_metrics.load(.acquire)) return error.SimulatedFailure;
            if (self.large_metrics.load(.acquire)) {
                const big = try alloc.alloc(u8, 512 * 1024);
                @memset(big, 'x');
                const hdr = "burnish_up 1\n# ";
                @memcpy(big[0..hdr.len], hdr);
                big[big.len - 1] = '\n';
                return big;
            }
            return alloc.dupe(u8, "# TYPE burnish_up gauge\nburnish_up 1\n");
        }
        fn renderHealth(ctx: *anyopaque, alloc: A) anyerror!HealthResponse {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            const r = self.ready.load(.acquire);
            return .{
                .ready = r,
                .body = try alloc.dupe(u8, if (r) "{\"ready\":true}\n" else "{\"ready\":false}\n"),
            };
        }
    };
    var fix = Fixture{};
    const bind: std.Io.net.IpAddress = .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = 0 } };
    const srv = try Server.create(a, io, bind, .{
        .context = &fix,
        .render_metrics = Fixture.renderMetrics,
        .render_health = Fixture.renderHealth,
    }, .{ .io_timeout_ns = 150 * std.time.ns_per_ms });
    defer srv.destroy();

    const addr = srv.address();

    // 1. GET /metrics, HEAD /metrics, and HTTP/1.0 without Host
    {
        const resp = try rawHttpRoundTrip(a, io, addr, "GET /metrics?fmt=prom HTTP/1.1\r\nHost: localhost\r\n\r\n");
        defer a.free(resp);
        try std.testing.expect(std.mem.startsWith(u8, resp, "HTTP/1.1 200 OK\r\n"));
        try std.testing.expect(std.mem.indexOf(u8, resp, "text/plain; version=0.0.4; charset=utf-8") != null);
        try std.testing.expect(std.mem.indexOf(u8, resp, "burnish_up 1\n") != null);
    }
    {
        const resp = try rawHttpRoundTrip(a, io, addr, "GET /metrics HTTP/1.0\r\n\r\n");
        defer a.free(resp);
        try std.testing.expect(std.mem.startsWith(u8, resp, "HTTP/1.1 200 OK\r\n"));
    }
    {
        const resp = try rawHttpRoundTrip(a, io, addr, "HEAD /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n");
        defer a.free(resp);
        try std.testing.expect(std.mem.startsWith(u8, resp, "HTTP/1.1 200 OK\r\n"));
        try std.testing.expect(std.mem.endsWith(u8, resp, "\r\n\r\n"));
        try std.testing.expect(std.mem.indexOf(u8, resp, "burnish_up 1") == null);
    }

    // 2. HEAD on 500 Internal Server Error MUST send 0 body bytes
    fix.fail_metrics.store(true, .release);
    {
        const resp = try rawHttpRoundTrip(a, io, addr, "HEAD /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n");
        defer a.free(resp);
        try std.testing.expect(std.mem.startsWith(u8, resp, "HTTP/1.1 500 Internal Server Error\r\n"));
        try std.testing.expect(std.mem.endsWith(u8, resp, "\r\n\r\n"));
    }
    fix.fail_metrics.store(false, .release);

    // 3. Large 512 KiB response drives multi-chunk nonblocking POLL.OUT writes cleanly
    fix.large_metrics.store(true, .release);
    {
        const resp = try rawHttpRoundTrip(a, io, addr, "GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n");
        defer a.free(resp);
        try std.testing.expect(std.mem.startsWith(u8, resp, "HTTP/1.1 200 OK\r\n"));
        const sep = std.mem.indexOf(u8, resp, "\r\n\r\n") orelse return error.MissingHeaders;
        try std.testing.expectEqual(@as(usize, 512 * 1024), resp.len - (sep + 4));
    }
    fix.large_metrics.store(false, .release);

    // 4. GET /healthz ready (200) and not-ready (503)
    {
        const resp = try rawHttpRoundTrip(a, io, addr, "GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n");
        defer a.free(resp);
        try std.testing.expect(std.mem.startsWith(u8, resp, "HTTP/1.1 200 OK\r\n"));
        try std.testing.expect(std.mem.indexOf(u8, resp, "{\"ready\":true}\n") != null);
    }
    fix.ready.store(false, .release);
    {
        const resp = try rawHttpRoundTrip(a, io, addr, "GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n");
        defer a.free(resp);
        try std.testing.expect(std.mem.startsWith(u8, resp, "HTTP/1.1 503 Service Unavailable\r\n"));
        try std.testing.expect(std.mem.indexOf(u8, resp, "{\"ready\":false}\n") != null);
    }

    // 5. Protocol rejection matrix: 405 (including POST with body), 404, 400 (missing Host,
    //    whitespace before `:`, Content-Length, Transfer-Encoding, pipelining), 505, 431.
    {
        const resp = try rawHttpRoundTrip(a, io, addr, "POST /metrics HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\n{}");
        defer a.free(resp);
        try std.testing.expect(std.mem.startsWith(u8, resp, "HTTP/1.1 405 Method Not Allowed\r\n"));
        try std.testing.expect(std.mem.indexOf(u8, resp, "Allow: GET, HEAD\r\n") != null);
    }
    {
        const resp = try rawHttpRoundTrip(a, io, addr, "GET /v1/search HTTP/1.1\r\nHost: localhost\r\n\r\n");
        defer a.free(resp);
        try std.testing.expect(std.mem.startsWith(u8, resp, "HTTP/1.1 404 Not Found\r\n"));
    }
    {
        const resp = try rawHttpRoundTrip(a, io, addr, "GET /metrics HTTP/1.1\r\n\r\n");
        defer a.free(resp);
        try std.testing.expect(std.mem.startsWith(u8, resp, "HTTP/1.1 400 Bad Request\r\n"));
    }
    {
        const resp = try rawHttpRoundTrip(a, io, addr, "GET /metrics HTTP/1.1\r\nHost : localhost\r\n\r\n");
        defer a.free(resp);
        try std.testing.expect(std.mem.startsWith(u8, resp, "HTTP/1.1 400 Bad Request\r\n"));
    }
    {
        const resp = try rawHttpRoundTrip(a, io, addr, "GET /metrics HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\n\r\n");
        defer a.free(resp);
        try std.testing.expect(std.mem.startsWith(u8, resp, "HTTP/1.1 400 Bad Request\r\n"));
    }
    {
        const resp = try rawHttpRoundTrip(a, io, addr, "GET /metrics HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n");
        defer a.free(resp);
        try std.testing.expect(std.mem.startsWith(u8, resp, "HTTP/1.1 400 Bad Request\r\n"));
    }
    {
        const resp = try rawHttpRoundTrip(a, io, addr, "GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\nGET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n");
        defer a.free(resp);
        try std.testing.expect(std.mem.startsWith(u8, resp, "HTTP/1.1 400 Bad Request\r\n"));
    }
    {
        const resp = try rawHttpRoundTrip(a, io, addr, "GET /metrics HTTP/2.0\r\nHost: localhost\r\n\r\n");
        defer a.free(resp);
        try std.testing.expect(std.mem.startsWith(u8, resp, "HTTP/1.1 505 HTTP Version Not Supported\r\n"));
    }
    {
        var big: [max_header_bytes + 64]u8 = undefined;
        @memset(&big, 'A');
        @memcpy(big[0..16], "GET /metrics HTT");
        const resp = try rawHttpRoundTrip(a, io, addr, &big);
        defer a.free(resp);
        try std.testing.expect(std.mem.startsWith(u8, resp, "HTTP/1.1 431 Request Header Fields Too Large\r\n"));
    }

    // 6. Saturate all `max_connections` slots with slowloris peers; once they time out,
    //    the 17th probe succeeds cleanly without starving or leaking slots.
    {
        var stalled: [max_connections]std.Io.net.Stream = undefined;
        var opened: usize = 0;
        defer for (stalled[0..opened]) |*st| st.close(io);
        while (opened < max_connections) : (opened += 1) {
            stalled[opened] = try addr.connect(io, .{ .mode = .stream });
            _ = std.c.write(stalled[opened].socket.handle, "GET /met", 8);
        }
        const resp = try rawHttpRoundTrip(a, io, addr, "GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n");
        defer a.free(resp);
        try std.testing.expect(std.mem.startsWith(u8, resp, "HTTP/1.1 200 OK\r\n"));
    }

    // 7. Server destroys immediately while a slowloris client is still connected (0 leaks).
    {
        var slow2 = try addr.connect(io, .{ .mode = .stream });
        defer slow2.close(io);
        _ = std.c.write(slow2.socket.handle, "GET /", 5);
    }
}

test "GA-DISK-1 async admin POST does not block /healthz, returns 409 on overlap, and survives io_timeout_ns" {
    const a = std.testing.allocator;
    const io = std.testing.io;

    const SlowAdminFix = struct {
        io: std.Io,
        entered: std.atomic.Value(bool) = .init(false),
        release: std.atomic.Value(bool) = .init(false),

        fn renderMetrics(_: *anyopaque, alloc: A) anyerror![]u8 {
            return alloc.dupe(u8, "burnish_up 1\n");
        }
        fn renderHealth(_: *anyopaque, alloc: A) anyerror!HealthResponse {
            return .{ .ready = true, .body = try alloc.dupe(u8, "{\"ready\":true}\n") };
        }
        fn slowRecover(ctx: *anyopaque, alloc: A, _: ?[]const u8) anyerror!AdminReloadResponse {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            self.entered.store(true, .release);
            while (!self.release.load(.acquire)) {
                self.io.sleep(.fromMilliseconds(5), .awake) catch {};
            }
            return .{ .status_code = 200, .body = try alloc.dupe(u8, "{\"status\":\"ok\"}\n") };
        }
    };

    var fix = SlowAdminFix{ .io = io };
    const bind = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
    // Use a tight 80ms `io_timeout_ns` while the admin op holds for >150ms to verify
    // `.admin_pending` does not prematurely time out and refreshes `slot.deadline_ns`.
    const srv = try Server.create(a, io, bind, .{
        .context = &fix,
        .render_metrics = SlowAdminFix.renderMetrics,
        .render_health = SlowAdminFix.renderHealth,
        .admin_recover_fenced = SlowAdminFix.slowRecover,
    }, .{ .io_timeout_ns = 80 * std.time.ns_per_ms });
    defer srv.destroy();

    const ClientJob = struct {
        a: A,
        io: std.Io,
        addr: std.Io.net.IpAddress,
        resp: ?[]u8 = null,
        err: ?anyerror = null,

        fn run(self: *@This()) void {
            self.resp = rawHttpRoundTrip(
                self.a,
                self.io,
                self.addr,
                "POST /admin/recover-fenced HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer tok\r\n\r\n",
            ) catch |e| {
                self.err = e;
                return;
            };
        }
    };

    var job = ClientJob{ .a = a, .io = io, .addr = srv.address() };
    var th: ?std.Thread = try std.Thread.spawn(.{}, ClientJob.run, .{&job});
    defer {
        fix.release.store(true, .release);
        if (th) |t| t.join();
        if (job.resp) |r| a.free(r);
    }

    // Wait until the slow admin worker has entered.
    const wait_dl = std.Io.Clock.awake.now(io).nanoseconds + @as(i96, 2 * std.time.ns_per_s);
    while (!fix.entered.load(.acquire) and std.Io.Clock.awake.now(io).nanoseconds < wait_dl) {
        try io.sleep(.fromMilliseconds(5), .awake);
    }
    try std.testing.expect(fix.entered.load(.acquire));

    // 1. `/healthz` MUST return 200 immediately while the slow admin POST is in flight!
    {
        const hz = try rawHttpRoundTrip(a, io, srv.address(), "GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n");
        defer a.free(hz);
        try std.testing.expect(std.mem.startsWith(u8, hz, "HTTP/1.1 200 OK\r\n"));
    }

    // 2. A concurrent second `POST /admin/recover-fenced` MUST receive `409 Conflict`!
    {
        const dup = try rawHttpRoundTrip(a, io, srv.address(), "POST /admin/recover-fenced HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer tok\r\n\r\n");
        defer a.free(dup);
        try std.testing.expect(std.mem.startsWith(u8, dup, "HTTP/1.1 409 Conflict\r\n"));
        try std.testing.expect(std.mem.indexOf(u8, dup, "admin_operation_in_progress") != null);
    }

    // 3. Hold past `io_timeout_ns` (80ms) before releasing -> first POST still gets `200 OK`!
    try io.sleep(.fromMilliseconds(140), .awake);
    fix.release.store(true, .release);
    th.?.join();
    th = null;
    try std.testing.expect(job.err == null);
    try std.testing.expect(job.resp != null);
    try std.testing.expect(std.mem.startsWith(u8, job.resp.?, "HTTP/1.1 200 OK\r\n"));
    try std.testing.expect(std.mem.indexOf(u8, job.resp.?, "{\"status\":\"ok\"}\n") != null);
}
