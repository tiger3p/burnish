//! Unified Cluster Overview, Jobs, Backups, and Audit/Slow Log RPCs (`ZS-331`).
//!
//! Concurrency & Ownership Invariants (`AGENTS.md §3, §4`):
//! - Leaf peer RPCs (`"STAT"`, `"LOGS"`) NEVER acquire `ShardWorker.lock`, NEVER perform
//!   blocking disk I/O, and NEVER make outbound RPCs, making them strictly safe on `rpc_exec`.
//! - Coordinator RPCs (`handleClusterOverview`, `handleListJobs`, `handleListBackups`,
//!   `handleReadLogs`) run on `cpu_exec`, enforce authoritative 7-bit `ClusterPerms`,
//!   and degrade gracefully when individual peers are unreachable (`alive = false`).
const std = @import("std");
const A = std.mem.Allocator;
const envs = @import("../../runtime/environment.zig");
const t = @import("../consensus/types.zig");
const codec = @import("../codec.zig");
const wire = @import("../../protocol/client/root.zig");
const native_session = @import("../gateway/native_session.zig");
const gw_output = @import("../gateway/output.zig");
const BackupRepo = @import("../backup/backup_repo.zig").BackupRepo;
const cluster_backup = @import("cluster_backup.zig");
const cluster_control = @import("cluster_control.zig");
const cluster_node = @import("cluster_node.zig");
const ClusterNode = cluster_node.ClusterNode;

const peer_telemetry_timeout_ns: u64 = 1500 * std.time.ns_per_ms;

pub const PeerShardStat = struct {
    shard_id: u64,
    is_leader: bool,
    leader_node: u64,
    live_docs: u64,
    applied_index: u64,
    apply_fenced: bool,
    topology_frozen: bool,
};

pub const PeerTelemetry = struct {
    node_id: u64,
    ready: bool,
    draining: bool,
    meta_leader: u64,
    meta_applied_index: u64,
    cpu_user_us: u64,
    cpu_sys_us: u64,
    rss_bytes: u64,
    data_heap_used: u64,
    data_heap_limit: u64,
    control_heap_used: u64,
    control_heap_limit: u64,
    native_heap_used: u64,
    native_heap_limit: u64,
    disk_used_bytes: u64,
    disk_limit_bytes: u64,
    disk_stage: u8,
    search_p50_ms: f64,
    search_p95_ms: f64,
    search_count: u64,
    write_p50_ms: f64,
    write_p95_ms: f64,
    write_count: u64,
    live_docs: u64,
    mounted_shards: u32,
    fenced_shards: u32,
    shards: []PeerShardStat,

    fn deinit(self: *PeerTelemetry, a: A) void {
        a.free(self.shards);
        self.* = undefined;
    }
};

pub fn isAdminObsPeerRpc(payload: []const u8) bool {
    return payload.len >= 4 and
        (std.mem.eql(u8, payload[0..4], "STAT") or std.mem.eql(u8, payload[0..4], "LOGS"));
}

fn collectLocalTelemetry(self: *ClusterNode, a: A) !PeerTelemetry {
    var det = try self.detailedMetrics(a);
    defer det.deinit(a);

    const shards = try a.alloc(PeerShardStat, det.shards.len);
    for (det.shards, shards) |sh, *dst| {
        dst.* = .{
            .shard_id = sh.shard_id,
            .is_leader = sh.is_leader,
            .leader_node = sh.leader_node,
            .live_docs = sh.live_docs,
            .applied_index = sh.applied_index,
            .apply_fenced = sh.apply_fenced,
            .topology_frozen = sh.topology_frozen,
        };
    }

    const s = det.summary;
    return .{
        .node_id = s.node_id,
        .ready = s.ready,
        .draining = s.draining,
        .meta_leader = s.meta_leader,
        .meta_applied_index = s.meta_applied_index,
        .cpu_user_us = det.process.user_cpu_us orelse 0,
        .cpu_sys_us = det.process.system_cpu_us orelse 0,
        .rss_bytes = det.process.max_rss_bytes orelse 0,
        .data_heap_used = s.data_heap_used,
        .data_heap_limit = s.data_heap_limit,
        .control_heap_used = s.control_heap_used,
        .control_heap_limit = s.control_heap_limit,
        .native_heap_used = s.native_heap_used,
        .native_heap_limit = s.native_heap_limit,
        .disk_used_bytes = s.disk_used_bytes,
        .disk_limit_bytes = if (s.disk_limit_bytes != 0) s.disk_limit_bytes else s.disk_effective_limit_bytes,
        .disk_stage = s.disk_watermark_stage,
        .search_p50_ms = s.search_latency_hist.quantileMs(0.50),
        .search_p95_ms = s.search_latency_hist.quantileMs(0.95),
        .search_count = s.search_latency_hist.count(),
        .write_p50_ms = s.mutate_latency_hist.quantileMs(0.50),
        .write_p95_ms = s.mutate_latency_hist.quantileMs(0.95),
        .write_count = s.mutate_latency_hist.count(),
        .live_docs = s.total_live_docs,
        .mounted_shards = @intCast(s.mounted_shard_groups),
        .fenced_shards = @intCast(s.fenced_shards),
        .shards = shards,
    };
}

fn encodeTelemetry(a: A, tel: PeerTelemetry) ![]u8 {
    var w = codec.Writer{ .allocator = a };
    errdefer w.deinit();
    try w.int(u64, tel.node_id);
    try w.int(u8, @intFromBool(tel.ready));
    try w.int(u8, @intFromBool(tel.draining));
    try w.int(u64, tel.meta_leader);
    try w.int(u64, tel.meta_applied_index);
    try w.int(u64, tel.cpu_user_us);
    try w.int(u64, tel.cpu_sys_us);
    try w.int(u64, tel.rss_bytes);
    try w.int(u64, tel.data_heap_used);
    try w.int(u64, tel.data_heap_limit);
    try w.int(u64, tel.control_heap_used);
    try w.int(u64, tel.control_heap_limit);
    try w.int(u64, tel.native_heap_used);
    try w.int(u64, tel.native_heap_limit);
    try w.int(u64, tel.disk_used_bytes);
    try w.int(u64, tel.disk_limit_bytes);
    try w.int(u8, tel.disk_stage);
    try w.int(u64, @bitCast(tel.search_p50_ms));
    try w.int(u64, @bitCast(tel.search_p95_ms));
    try w.int(u64, tel.search_count);
    try w.int(u64, @bitCast(tel.write_p50_ms));
    try w.int(u64, @bitCast(tel.write_p95_ms));
    try w.int(u64, tel.write_count);
    try w.int(u64, tel.live_docs);
    try w.int(u32, tel.mounted_shards);
    try w.int(u32, tel.fenced_shards);
    try w.int(u32, @intCast(tel.shards.len));
    for (tel.shards) |sh| {
        try w.int(u64, sh.shard_id);
        try w.int(u8, @intFromBool(sh.is_leader));
        try w.int(u64, sh.leader_node);
        try w.int(u64, sh.live_docs);
        try w.int(u64, sh.applied_index);
        try w.int(u8, @intFromBool(sh.apply_fenced));
        try w.int(u8, @intFromBool(sh.topology_frozen));
    }
    return w.bytes.toOwnedSlice(a);
}

fn decodeTelemetry(a: A, raw: []const u8) !PeerTelemetry {
    var r = codec.Reader{ .bytes = raw };
    const node_id = try r.int(u64);
    const ready = (try r.int(u8)) != 0;
    const draining = (try r.int(u8)) != 0;
    const meta_leader = try r.int(u64);
    const meta_applied_index = try r.int(u64);
    const cpu_user_us = try r.int(u64);
    const cpu_sys_us = try r.int(u64);
    const rss_bytes = try r.int(u64);
    const data_heap_used = try r.int(u64);
    const data_heap_limit = try r.int(u64);
    const control_heap_used = try r.int(u64);
    const control_heap_limit = try r.int(u64);
    const native_heap_used = try r.int(u64);
    const native_heap_limit = try r.int(u64);
    const disk_used_bytes = try r.int(u64);
    const disk_limit_bytes = try r.int(u64);
    const disk_stage = try r.int(u8);
    const sp50: f64 = @bitCast(try r.int(u64));
    const sp95: f64 = @bitCast(try r.int(u64));
    const scnt = try r.int(u64);
    const wp50: f64 = @bitCast(try r.int(u64));
    const wp95: f64 = @bitCast(try r.int(u64));
    const wcnt = try r.int(u64);
    const live_docs = try r.int(u64);
    const mounted_shards = try r.int(u32);
    const fenced_shards = try r.int(u32);
    const n_shards = try r.count(35);
    const shards = try a.alloc(PeerShardStat, n_shards);
    errdefer a.free(shards);
    for (shards) |*sh| {
        sh.* = .{
            .shard_id = try r.int(u64),
            .is_leader = (try r.int(u8)) != 0,
            .leader_node = try r.int(u64),
            .live_docs = try r.int(u64),
            .applied_index = try r.int(u64),
            .apply_fenced = (try r.int(u8)) != 0,
            .topology_frozen = (try r.int(u8)) != 0,
        };
    }
    try r.end();
    return .{
        .node_id = node_id,
        .ready = ready,
        .draining = draining,
        .meta_leader = meta_leader,
        .meta_applied_index = meta_applied_index,
        .cpu_user_us = cpu_user_us,
        .cpu_sys_us = cpu_sys_us,
        .rss_bytes = rss_bytes,
        .data_heap_used = data_heap_used,
        .data_heap_limit = data_heap_limit,
        .control_heap_used = control_heap_used,
        .control_heap_limit = control_heap_limit,
        .native_heap_used = native_heap_used,
        .native_heap_limit = native_heap_limit,
        .disk_used_bytes = disk_used_bytes,
        .disk_limit_bytes = disk_limit_bytes,
        .disk_stage = disk_stage,
        .search_p50_ms = if (std.math.isFinite(sp50)) sp50 else 0.0,
        .search_p95_ms = if (std.math.isFinite(sp95)) sp95 else 0.0,
        .search_count = scnt,
        .write_p50_ms = if (std.math.isFinite(wp50)) wp50 else 0.0,
        .write_p95_ms = if (std.math.isFinite(wp95)) wp95 else 0.0,
        .write_count = wcnt,
        .live_docs = live_docs,
        .mounted_shards = mounted_shards,
        .fenced_shards = fenced_shards,
        .shards = shards,
    };
}

pub fn fetchPeerTelemetry(self: *ClusterNode, aa: A, nid: u64) ?PeerTelemetry {
    if (nid == self.node_id) {
        return collectLocalTelemetry(self, aa) catch null;
    }
    if (self.stopping.load(.acquire)) return null;
    const rep = self.rpc.call(nid, .shard_snapshot, "STAT", peer_telemetry_timeout_ns) catch return null;
    defer self.allocator.free(rep);
    return decodeTelemetry(aa, rep) catch null;
}

/// Pure leaf peer RPC handler for `"STAT"` (node telemetry) and `"LOGS"` (recent audit/slow ring).
pub fn handlePeerAdminObsRpc(self: *ClusterNode, a: A, payload: []const u8) ![]u8 {
    if (payload.len == 4 and std.mem.eql(u8, payload, "STAT")) {
        var tel = try collectLocalTelemetry(self, a);
        defer tel.deinit(a);
        return encodeTelemetry(a, tel);
    }
    if (payload.len == 9 and std.mem.eql(u8, payload[0..4], "LOGS")) {
        const stream = std.enums.fromInt(wire.admin_obs.LogStream, payload[4]) orelse return error.InvalidAdminObsRequest;
        const raw_limit = std.mem.readInt(u32, payload[5..9], .little);
        const eff_limit: usize = @min(@max(raw_limit, 1), wire.admin_obs.max_log_entries);
        const lines = switch (stream) {
            .audit => try self.audit.copyRecentRecords(a, eff_limit),
            .slow => try self.obs.copyRecentSlowRecords(a, eff_limit),
        };
        defer {
            for (lines) |l| a.free(l);
            a.free(lines);
        }
        var w = codec.Writer{ .allocator = a };
        errdefer w.deinit();
        try w.int(u32, @intCast(lines.len));
        for (lines) |l| try w.blob(l);
        return w.bytes.toOwnedSlice(a);
    }
    return error.InvalidAdminObsRequest;
}

pub fn handleAdminObsRpc(
    self: *ClusterNode,
    out_env: *envs.Environment,
    call: *const native_session.RequestContext,
    limits: gw_output.Limits,
) !*gw_output.Encoded {
    return switch (call.method) {
        .admin_cluster_overview => handleClusterOverview(self, out_env, call, limits),
        .admin_list_jobs => handleListJobs(self, out_env, call, limits),
        .admin_list_backups => handleListBackups(self, out_env, call, limits),
        .admin_read_logs => handleReadLogs(self, out_env, call, limits),
        else => error.UnsupportedMethod,
    };
}

fn handleClusterOverview(
    self: *ClusterNode,
    out_env: *envs.Environment,
    call: *const native_session.RequestContext,
    limits: gw_output.Limits,
) !*gw_output.Encoded {
    if (!call.principal.allowsCluster(wire.iam.ClusterPerms.cluster_monitor)) return error.Forbidden;
    _ = try wire.admin_obs.DomainInput.read(call.input, self.domain);

    _ = cluster_control.syncMetaFromLeader(self);

    var arena = std.heap.ArenaAllocator.init(self.allocator);
    defer arena.deinit();
    const aa = arena.allocator();

    const PlacementSnap = struct {
        shard_id: u64,
        kind: []const u8,
        range_first: u64,
        range_last: u64,
        voters: []const u64,
    };
    var placements: std.ArrayList(PlacementSnap) = .empty;
    var topo_epoch: u64 = 0;

    {
        self.raft_lock.lockUncancelable(self.io);
        defer self.raft_lock.unlock(self.io);
        topo_epoch = self.meta.topology_epoch;
        var pit = self.meta.placements.valueIterator();
        while (pit.next()) |p| {
            try placements.append(aa, .{
                .shard_id = p.shard_id,
                .kind = try aa.dupe(u8, p.kind),
                .range_first = p.range_first,
                .range_last = p.range_last,
                .voters = try aa.dupe(u64, p.voters),
            });
        }
    }

    std.mem.sort(PlacementSnap, placements.items, {}, struct {
        fn less(_: void, x: PlacementSnap, y: PlacementSnap) bool {
            return x.shard_id < y.shard_id;
        }
    }.less);

    const node_ids = try cluster_control.collectActiveClusterNodeIds(self, aa);
    const nodes = try aa.alloc(wire.admin_obs.NodeOverview, node_ids.len);

    const ShardAgg = struct {
        leader: u64 = 0,
        has_leader_stats: bool = false,
        live_docs: u64 = 0,
        applied_index: u64 = 0,
        fenced: bool = false,
        frozen: bool = false,
    };
    var shard_aggs: std.AutoHashMapUnmanaged(u64, ShardAgg) = .empty;

    var cluster_meta_leader: u64 = 0;
    var leader_self_confirmed = false;
    var alive_nodes: usize = 0;
    var any_not_ready = false;
    var any_draining = false;
    var any_disk_warn = false;
    var any_fenced = false;

    for (node_ids, nodes) |nid, *dst| {
        const tel_opt = fetchPeerTelemetry(self, aa, nid);

        if (tel_opt) |tel| {
            alive_nodes += 1;
            if (tel.meta_leader == nid and nid != 0) {
                cluster_meta_leader = nid;
                leader_self_confirmed = true;
            } else if (!leader_self_confirmed and cluster_meta_leader == 0 and tel.meta_leader != 0) {
                cluster_meta_leader = tel.meta_leader;
            }
            if (!tel.ready) any_not_ready = true;
            if (tel.draining) any_draining = true;
            if (tel.disk_stage >= 1) any_disk_warn = true;
            if (tel.fenced_shards > 0) any_fenced = true;

            dst.* = .{
                .node_id = nid,
                .peer_addr = "",
                .endpoint = "",
                .alive = true,
                .ready = tel.ready,
                .draining = tel.draining,
                .meta_leader = tel.meta_leader,
                .meta_applied_index = tel.meta_applied_index,
                .cpu_user_us = tel.cpu_user_us,
                .cpu_sys_us = tel.cpu_sys_us,
                .rss_bytes = tel.rss_bytes,
                .data_heap_used = tel.data_heap_used,
                .data_heap_limit = tel.data_heap_limit,
                .control_heap_used = tel.control_heap_used,
                .control_heap_limit = tel.control_heap_limit,
                .native_heap_used = tel.native_heap_used,
                .native_heap_limit = tel.native_heap_limit,
                .disk_used_bytes = tel.disk_used_bytes,
                .disk_limit_bytes = tel.disk_limit_bytes,
                .disk_stage = tel.disk_stage,
                .search_p50_ms = tel.search_p50_ms,
                .search_p95_ms = tel.search_p95_ms,
                .search_count = tel.search_count,
                .write_p50_ms = tel.write_p50_ms,
                .write_p95_ms = tel.write_p95_ms,
                .write_count = tel.write_count,
                .live_docs = tel.live_docs,
                .mounted_shards = tel.mounted_shards,
                .fenced_shards = tel.fenced_shards,
            };

            for (tel.shards) |sh| {
                const gop = try shard_aggs.getOrPut(aa, sh.shard_id);
                if (!gop.found_existing) gop.value_ptr.* = .{};
                const agg = gop.value_ptr;
                if (sh.apply_fenced) agg.fenced = true;
                if (sh.topology_frozen) agg.frozen = true;
                if (sh.is_leader) {
                    agg.leader = nid;
                    agg.has_leader_stats = true;
                    agg.live_docs = sh.live_docs;
                    agg.applied_index = sh.applied_index;
                } else {
                    if (agg.leader == 0 and sh.leader_node != 0) agg.leader = sh.leader_node;
                    if (!agg.has_leader_stats and sh.applied_index >= agg.applied_index) {
                        agg.applied_index = sh.applied_index;
                        agg.live_docs = sh.live_docs;
                    }
                }
            }
        } else {
            dst.* = .{
                .node_id = nid,
                .peer_addr = "",
                .endpoint = "",
                .alive = false,
            };
        }
    }

    const shards = try aa.alloc(wire.admin_obs.ShardOverview, placements.items.len);
    var any_leaderless_shard = false;
    for (placements.items, shards) |p, *dst| {
        const agg = shard_aggs.get(p.shard_id) orelse ShardAgg{};
        if (agg.fenced) any_fenced = true;
        if (agg.leader == 0) any_leaderless_shard = true;
        dst.* = .{
            .shard_id = p.shard_id,
            .kind = p.kind,
            .range_first = p.range_first,
            .range_last = p.range_last,
            .voters = p.voters,
            .leader = agg.leader,
            .live_docs = agg.live_docs,
            .applied_index = agg.applied_index,
            .fenced = agg.fenced,
            .frozen = agg.frozen,
        };
    }

    const status: wire.admin_obs.ClusterStatus = blk_st: {
        if (cluster_meta_leader == 0 or any_fenced or any_leaderless_shard or alive_nodes * 2 <= node_ids.len) {
            break :blk_st .red;
        }
        if (alive_nodes < node_ids.len or any_not_ready or any_draining or any_disk_warn) {
            break :blk_st .yellow;
        }
        break :blk_st .green;
    };

    return gw_output.Encoded.adminClusterOverview(out_env, .{
        .domain = self.domain,
        .status = status,
        .meta_leader = cluster_meta_leader,
        .topology_epoch = topo_epoch,
        .nodes = nodes,
        .shards = shards,
    }, limits);
}

fn enumTagOrUnknown(comptime E: type, v: u8) []const u8 {
    if (std.enums.fromInt(E, v)) |e| return @tagName(e);
    return "unknown";
}

fn handleListJobs(
    self: *ClusterNode,
    out_env: *envs.Environment,
    call: *const native_session.RequestContext,
    limits: gw_output.Limits,
) !*gw_output.Encoded {
    if (!call.principal.allowsCluster(wire.iam.ClusterPerms.cluster_monitor)) return error.Forbidden;
    _ = try wire.admin_obs.DomainInput.read(call.input, self.domain);

    _ = cluster_control.syncMetaFromLeader(self);

    var arena = std.heap.ArenaAllocator.init(self.allocator);
    defer arena.deinit();
    const aa = arena.allocator();

    // Snapshot raw job metadata briefly under `raft_lock` (zero `allocPrint` formatting
    // under lock!), then sort, truncate to `max_jobs`, and format details outside lock (`ZS-359`).
    const RawDetail = union(enum) {
        empty,
        msg: []const u8,
        schema: struct { epoch: u64 },
        layout: struct { expected_epoch: u64, cutover_committed: bool },
        owner: struct { scope: u64, owner: u64 },
        backup: struct { shards: u32, total_bytes: u64, new_bytes: u64 },
        restore: struct { restored_shards: u32, restored_entities: u64 },
        by_query: struct { op_kind: u8, matched: u64, succeeded: u64, version_conflicts: u64, message: []const u8 },
    };
    const RawJob = struct {
        id: [16]u8,
        job_type: wire.admin_obs.JobType,
        phase: []const u8,
        decision: []const u8,
        terminal: bool,
        started: u64,
        completed: u64,
        detail: RawDetail,
    };
    var raw_jobs: std.ArrayList(RawJob) = .empty;
    {
        self.raft_lock.lockUncancelable(self.io);
        defer self.raft_lock.unlock(self.io);

        // 1. Schema tasks
        var sit = self.meta.schema_tasks.valueIterator();
        while (sit.next()) |st| {
            const phase_s = enumTagOrUnknown(wire.schema.Phase, st.phase);
            const dec_s = enumTagOrUnknown(wire.schema.Decision, st.decision);
            const terminal = st.decision != 0 or st.phase == @intFromEnum(wire.schema.Phase.aborted) or st.phase == @intFromEnum(wire.schema.Phase.checkpointed);
            const comp_ts = if (st.has_activated) st.activated_visible else if (st.has_closed) st.closed_visible else 0;
            try raw_jobs.append(aa, .{
                .id = st.id,
                .job_type = .schema,
                .phase = phase_s,
                .decision = dec_s,
                .terminal = terminal,
                .started = st.cut_visible,
                .completed = comp_ts,
                .detail = .{ .schema = .{ .epoch = st.epoch } },
            });
        }

        // 2. Layout tasks
        var lit = self.meta.layout_tasks.valueIterator();
        while (lit.next()) |lt| {
            const phase_s = enumTagOrUnknown(wire.layout.Phase, lt.phase);
            const dec_s = enumTagOrUnknown(wire.layout.Decision, lt.decision);
            const terminal = lt.decision != 0 or lt.phase == @intFromEnum(wire.layout.Phase.completed) or lt.phase == @intFromEnum(wire.layout.Phase.cancelled);
            try raw_jobs.append(aa, .{
                .id = lt.id,
                .job_type = .layout,
                .phase = phase_s,
                .decision = dec_s,
                .terminal = terminal,
                .started = lt.started,
                .completed = lt.completed,
                .detail = .{ .layout = .{ .expected_epoch = lt.expected_epoch, .cutover_committed = lt.cutover_committed } },
            });
        }

        // 3. Membership tasks
        var mit = self.meta.membership_tasks.valueIterator();
        while (mit.next()) |mt| {
            const dec_s = enumTagOrUnknown(wire.membership.Decision, mt.decision);
            const terminal = mt.decision != 0 or mt.completed != 0;
            try raw_jobs.append(aa, .{
                .id = mt.id,
                .job_type = .membership,
                .phase = if (terminal) "completed" else "running",
                .decision = dec_s,
                .terminal = terminal,
                .started = mt.started,
                .completed = mt.completed,
                .detail = .empty,
            });
        }

        // 4. Owner handoff tasks
        var oit = self.meta.owner_tasks.valueIterator();
        while (oit.next()) |ot| {
            const phase_s = enumTagOrUnknown(wire.owner.Phase, ot.phase);
            const dec_s = enumTagOrUnknown(wire.owner.Decision, ot.decision);
            const terminal = ot.decision != 0 or ot.phase != @intFromEnum(wire.owner.Phase.preparing);
            try raw_jobs.append(aa, .{
                .id = ot.id,
                .job_type = .owner,
                .phase = phase_s,
                .decision = dec_s,
                .terminal = terminal,
                .started = ot.started,
                .completed = ot.completed,
                .detail = .{ .owner = .{ .scope = ot.scope, .owner = ot.owner } },
            });
        }

        // 5. Backup tasks
        var bit = self.meta.backup_tasks.valueIterator();
        while (bit.next()) |bt| {
            const phase_s = enumTagOrUnknown(wire.backup.BackupPhase, bt.phase);
            const dec_s = enumTagOrUnknown(wire.backup.Decision, bt.decision);
            const terminal = bt.decision != 0 or bt.phase == @intFromEnum(wire.backup.BackupPhase.completed) or bt.phase == @intFromEnum(wire.backup.BackupPhase.failed);
            const det: RawDetail = if (bt.message.len != 0)
                .{ .msg = try aa.dupe(u8, bt.message) }
            else
                .{ .backup = .{ .shards = bt.shards, .total_bytes = bt.total_bytes, .new_bytes = bt.new_bytes } };
            try raw_jobs.append(aa, .{
                .id = bt.id,
                .job_type = .backup,
                .phase = phase_s,
                .decision = dec_s,
                .terminal = terminal,
                .started = bt.started,
                .completed = bt.completed,
                .detail = det,
            });
        }

        // 6. Restore tasks
        var rit = self.meta.restore_tasks.valueIterator();
        while (rit.next()) |rt| {
            const phase_s = enumTagOrUnknown(wire.backup.RestorePhase, rt.phase);
            const dec_s = enumTagOrUnknown(wire.backup.Decision, rt.decision);
            const terminal = rt.decision != 0 or rt.phase == @intFromEnum(wire.backup.RestorePhase.completed) or rt.phase == @intFromEnum(wire.backup.RestorePhase.failed);
            const det: RawDetail = if (rt.message.len != 0)
                .{ .msg = try aa.dupe(u8, rt.message) }
            else
                .{ .restore = .{ .restored_shards = rt.restored_shards, .restored_entities = rt.restored_entities } };
            try raw_jobs.append(aa, .{
                .id = rt.id,
                .job_type = .restore,
                .phase = phase_s,
                .decision = dec_s,
                .terminal = terminal,
                .started = rt.started,
                .completed = rt.completed,
                .detail = det,
            });
        }

        // 7. By-Query tasks (delete_by_query / update_by_query)
        var qit = self.meta.by_query_tasks.valueIterator();
        while (qit.next()) |qt| {
            const phase_s = enumTagOrUnknown(wire.lifecycle.ByQueryPhase, qt.phase);
            const dec_s = enumTagOrUnknown(wire.lifecycle.ByQueryDecision, qt.decision);
            const msg_dup: []const u8 = if (qt.message.len != 0) try aa.dupe(u8, qt.message) else "";
            try raw_jobs.append(aa, .{
                .id = qt.id,
                .job_type = .by_query,
                .phase = phase_s,
                .decision = dec_s,
                .terminal = qt.isTerminal(),
                .started = qt.started,
                .completed = qt.completed,
                .detail = .{ .by_query = .{
                    .op_kind = qt.op_kind,
                    .matched = qt.matched,
                    .succeeded = qt.succeeded,
                    .version_conflicts = qt.version_conflicts,
                    .message = msg_dup,
                } },
            });
        }
    }

    std.mem.sort(RawJob, raw_jobs.items, {}, struct {
        fn less(_: void, x: RawJob, y: RawJob) bool {
            if (x.started != y.started) return x.started > y.started;
            if (x.completed != y.completed) return x.completed > y.completed;
            return std.mem.order(u8, &x.id, &y.id) == .gt;
        }
    }.less);

    const capped_raw = raw_jobs.items[0..@min(raw_jobs.items.len, wire.admin_obs.max_jobs)];
    const jobs = try aa.alloc(wire.admin_obs.JobEntry, capped_raw.len);
    for (capped_raw, jobs) |rj, *dst| {
        const detail: []const u8 = switch (rj.detail) {
            .empty => "",
            .msg => |m| m,
            .schema => |s| try std.fmt.allocPrint(aa, "epoch={d}", .{s.epoch}),
            .layout => |l| try std.fmt.allocPrint(aa, "expected_epoch={d} cutover={s}", .{ l.expected_epoch, if (l.cutover_committed) "true" else "false" }),
            .owner => |o| try std.fmt.allocPrint(aa, "shard={d} target_owner={d}", .{ o.scope, o.owner }),
            .backup => |b| try std.fmt.allocPrint(aa, "shards={d} bytes={d} new_bytes={d}", .{ b.shards, b.total_bytes, b.new_bytes }),
            .restore => |rs| try std.fmt.allocPrint(aa, "shards={d} entities={d}", .{ rs.restored_shards, rs.restored_entities }),
            .by_query => |q| blk_q: {
                const op_s: []const u8 = if (q.op_kind == 1) "update_by_query" else "delete_by_query";
                break :blk_q if (q.message.len != 0)
                    try std.fmt.allocPrint(aa, "{s} matched={d} succeeded={d} conflicts={d} ({s})", .{ op_s, q.matched, q.succeeded, q.version_conflicts, q.message })
                else
                    try std.fmt.allocPrint(aa, "{s} matched={d} succeeded={d} conflicts={d}", .{ op_s, q.matched, q.succeeded, q.version_conflicts });
            },
        };
        dst.* = .{
            .id = rj.id,
            .job_type = rj.job_type,
            .phase = rj.phase,
            .decision = rj.decision,
            .terminal = rj.terminal,
            .started = rj.started,
            .completed = rj.completed,
            .detail = detail,
        };
    }

    return gw_output.Encoded.adminJobList(out_env, .{ .jobs = jobs }, limits);
}

fn handleListBackups(
    self: *ClusterNode,
    out_env: *envs.Environment,
    call: *const native_session.RequestContext,
    limits: gw_output.Limits,
) !*gw_output.Encoded {
    if (!call.principal.allowsCluster(wire.iam.ClusterPerms.cluster_backup)) return error.Forbidden;
    const input = try wire.admin_obs.ListBackupsInput.read(call.input, self.domain);

    // Use `self.allocator` (not the arena) for `openExisting`/`listManifests` so each
    // manifest's temporary file/decrypt buffers are reclaimed immediately per iteration.
    var repo = try BackupRepo.openExisting(self.allocator, self.io, input.repo_path, self.plan.encryption_kek);
    defer repo.deinit();
    try cluster_backup.validateRepoDisjointFromDataDir(self, self.allocator, repo.root_dir);

    const listed = try repo.listManifests(self.allocator);
    defer {
        for (listed) |*m| m.deinit(self.allocator);
        self.allocator.free(listed);
    }

    var arena = std.heap.ArenaAllocator.init(self.allocator);
    defer arena.deinit();
    const aa = arena.allocator();

    var backups_list: std.ArrayList(wire.admin_obs.BackupSummary) = .empty;
    for (listed) |m| {
        if (!std.mem.eql(u8, &m.domain, &self.domain)) continue;
        if (backups_list.items.len >= wire.admin_obs.max_backups) break;
        const kinds = try aa.alloc([]const u8, m.kinds.len);
        for (m.kinds, kinds) |k, *kd| kd.* = k;
        try backups_list.append(aa, .{
            .backup_id = m.backup_id,
            .parent_backup_id = m.parent_backup_id,
            .backup_ts = m.backup_ts,
            .created_unix_ns = m.created_unix_ns,
            .meta_epoch = m.meta_epoch,
            .shards = m.shards,
            .total_blobs = m.total_blobs,
            .total_bytes = m.total_bytes,
            .new_bytes = m.new_bytes,
            .encrypted = m.encrypted,
            .kinds = kinds,
        });
    }

    return gw_output.Encoded.adminBackupList(out_env, .{
        .repo_path = input.repo_path,
        .encrypted = repo.repo_ring != null,
        .backups = backups_list.items,
    }, limits);
}

fn extractTsNs(json_line: []const u8) i128 {
    const marker = "\"ts_ns\":";
    const idx = std.mem.indexOf(u8, json_line, marker) orelse return 0;
    var pos = idx + marker.len;
    while (pos < json_line.len and json_line[pos] == ' ') pos += 1;
    var end = pos;
    if (end < json_line.len and json_line[end] == '-') end += 1;
    while (end < json_line.len and std.ascii.isDigit(json_line[end])) end += 1;
    if (end == pos) return 0;
    return std.fmt.parseInt(i128, json_line[pos..end], 10) catch 0;
}

fn handleReadLogs(
    self: *ClusterNode,
    out_env: *envs.Environment,
    call: *const native_session.RequestContext,
    limits: gw_output.Limits,
) !*gw_output.Encoded {
    if (!call.principal.allowsCluster(wire.iam.ClusterPerms.audit_read)) return error.Forbidden;
    const input = try wire.admin_obs.ReadLogsInput.read(call.input, self.domain);

    const eff_limit: usize = if (input.limit == 0) 100 else @min(@as(usize, input.limit), wire.admin_obs.max_log_entries);

    var arena = std.heap.ArenaAllocator.init(self.allocator);
    defer arena.deinit();
    const aa = arena.allocator();

    const Entry = struct { ts_ns: i128, raw: []const u8 };
    var all: std.ArrayList(Entry) = .empty;

    // 1. Local node's recent ring
    const local_lines = switch (input.stream) {
        .audit => try self.audit.copyRecentRecords(aa, eff_limit),
        .slow => try self.obs.copyRecentSlowRecords(aa, eff_limit),
    };
    for (local_lines) |l| {
        try all.append(aa, .{ .ts_ns = extractTsNs(l), .raw = l });
    }

    // 2. Remote peers' recent rings via pure leaf `"LOGS"` RPC (graceful on unreachable peers)
    const node_ids = try cluster_control.collectActiveClusterNodeIds(self, aa);
    var req_buf: [9]u8 = undefined;
    @memcpy(req_buf[0..4], "LOGS");
    req_buf[4] = @intFromEnum(input.stream);
    std.mem.writeInt(u32, req_buf[5..9], @intCast(eff_limit), .little);

    for (node_ids) |nid| {
        if (nid == self.node_id or self.stopping.load(.acquire)) continue;
        if (self.rpc.call(nid, .shard_snapshot, &req_buf, peer_telemetry_timeout_ns)) |rep| {
            defer self.allocator.free(rep);
            var rr = codec.Reader{ .bytes = rep };
            const n = rr.count(4) catch continue;
            for (0..@min(n, wire.admin_obs.max_log_entries)) |_| {
                const line = rr.blob() catch break;
                if (line.len == 0 or line.len > wire.admin_obs.max_log_entry_bytes) continue;
                const copy = try aa.dupe(u8, line);
                try all.append(aa, .{ .ts_ns = extractTsNs(copy), .raw = copy });
            }
        } else |_| {}
    }

    std.mem.sort(Entry, all.items, {}, struct {
        fn less(_: void, x: Entry, y: Entry) bool {
            if (x.ts_ns != y.ts_ns) return x.ts_ns > y.ts_ns;
            return std.mem.lessThan(u8, y.raw, x.raw);
        }
    }.less);

    // Trim cleanly to `eff_limit` AND ensure encoded wire body fits inside `limits.body_bytes`.
    const max_items = @min(all.items.len, eff_limit);
    var out_entries: std.ArrayList([]const u8) = .empty;
    var est_bytes: usize = 1 + 4;
    for (all.items[0..max_items]) |ent| {
        if (est_bytes + 4 + ent.raw.len > limits.body_bytes) break;
        est_bytes += 4 + ent.raw.len;
        try out_entries.append(aa, ent.raw);
    }

    return gw_output.Encoded.adminLogList(out_env, .{
        .stream = input.stream,
        .entries = out_entries.items,
    }, limits);
}

test "extractTsNs parses signed nanosecond timestamps from audit/obs JSONL lines" {
    try std.testing.expectEqual(@as(i128, 1733300000123456789), extractTsNs("{\"ts_ns\":1733300000123456789,\"event\":\"admin_rpc\"}"));
    try std.testing.expectEqual(@as(i128, 99), extractTsNs("{\"ts_ms\":1,\"ts_ns\":99,\"event\":\"slow_query\"}"));
    try std.testing.expectEqual(@as(i128, 0), extractTsNs("{\"event\":\"missing\"}"));
}
