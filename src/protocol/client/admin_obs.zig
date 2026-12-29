//! Unified Cluster Overview, Jobs, Backups, and Audit/Slow Log Wire DTOs (`ZS-331`).
//!
//! Pure client wire schema (`std` + sibling `protocol` modules only; zero server/core imports).
const std = @import("std");
const A = std.mem.Allocator;
const bytes = @import("bytes.zig");
const backup = @import("backup.zig");

pub const max_nodes: usize = 1024;
pub const max_shards: usize = 65536;
pub const max_jobs: usize = 4096;
pub const max_backups: usize = 4096;
pub const max_log_entries: usize = 500;
pub const max_log_entry_bytes: usize = 16 * 1024;
pub const max_repo_path_len: usize = 4096;

pub const ClusterStatus = enum(u8) {
    green = 1,
    yellow = 2,
    red = 3,

    pub fn label(self: ClusterStatus) []const u8 {
        return switch (self) {
            .green => "green",
            .yellow => "yellow",
            .red => "red",
        };
    }
};

pub const JobType = enum(u8) {
    schema = 1,
    layout = 2,
    membership = 3,
    owner = 4,
    backup = 5,
    restore = 6,
    by_query = 7,

    pub fn label(self: JobType) []const u8 {
        return switch (self) {
            .schema => "schema",
            .layout => "layout",
            .membership => "membership",
            .owner => "owner",
            .backup => "backup",
            .restore => "restore",
            .by_query => "by_query",
        };
    }
};

pub const LogStream = enum(u8) {
    audit = 1,
    slow = 2,

    pub fn label(self: LogStream) []const u8 {
        return switch (self) {
            .audit => "audit",
            .slow => "slow",
        };
    }
};

pub fn diskStageLabel(stage: u8) []const u8 {
    return switch (stage) {
        0 => "normal",
        1 => "warning",
        2 => "flood",
        else => "unknown",
    };
}

fn readStr(r: *bytes.Reader, max_len: usize, err_val: anyerror) ![]const u8 {
    const n = try r.int(u32);
    if (n > max_len) return err_val;
    const s = try r.take(n);
    if (!std.unicode.utf8ValidateSlice(s)) return err_val;
    return s;
}

fn writeCount(w: *bytes.Writer, len: usize) !void {
    try w.int(u32, std.math.cast(u32, len) orelse return error.InputTooLarge);
}

fn writeF64(w: *bytes.Writer, v: f64) !void {
    try w.int(u64, @bitCast(v));
}

fn readF64(r: *bytes.Reader) !f64 {
    const bits = try r.int(u64);
    const v: f64 = @bitCast(bits);
    return if (std.math.isFinite(v)) v else 0.0;
}

pub const DomainInput = struct {
    domain: [16]u8,

    pub fn write(self: DomainInput, w: *bytes.Writer) !void {
        try w.put(&self.domain);
    }

    pub fn read(raw: []const u8, expected_domain: [16]u8) !DomainInput {
        var r = bytes.Reader{ .bytes = raw };
        const dom = (try r.take(16))[0..16].*;
        if (!std.mem.eql(u8, &dom, &expected_domain)) return error.WrongDomain;
        try r.end();
        return .{ .domain = dom };
    }
};

pub const NodeOverview = struct {
    node_id: u64,
    peer_addr: []const u8 = "",
    endpoint: []const u8 = "",
    alive: bool = false,
    ready: bool = false,
    draining: bool = false,
    meta_leader: u64 = 0,
    meta_applied_index: u64 = 0,
    cpu_user_us: u64 = 0,
    cpu_sys_us: u64 = 0,
    rss_bytes: u64 = 0,
    data_heap_used: u64 = 0,
    data_heap_limit: u64 = 0,
    control_heap_used: u64 = 0,
    control_heap_limit: u64 = 0,
    native_heap_used: u64 = 0,
    native_heap_limit: u64 = 0,
    disk_used_bytes: u64 = 0,
    disk_limit_bytes: u64 = 0,
    disk_stage: u8 = 0,
    search_p50_ms: f64 = 0.0,
    search_p95_ms: f64 = 0.0,
    search_count: u64 = 0,
    write_p50_ms: f64 = 0.0,
    write_p95_ms: f64 = 0.0,
    write_count: u64 = 0,
    live_docs: u64 = 0,
    mounted_shards: u32 = 0,
    fenced_shards: u32 = 0,
};

pub const ShardOverview = struct {
    shard_id: u64,
    kind: []const u8,
    range_first: u64,
    range_last: u64,
    voters: []const u64,
    leader: u64 = 0,
    live_docs: u64 = 0,
    applied_index: u64 = 0,
    fenced: bool = false,
    frozen: bool = false,
};

pub const ClusterOverviewResult = struct {
    domain: [16]u8,
    status: ClusterStatus,
    meta_leader: u64,
    topology_epoch: u64,
    nodes: []const NodeOverview,
    shards: []const ShardOverview,

    pub fn write(self: ClusterOverviewResult, w: *bytes.Writer) !void {
        try w.put(&self.domain);
        try w.int(u8, @intFromEnum(self.status));
        try w.int(u64, self.meta_leader);
        try w.int(u64, self.topology_epoch);
        try writeCount(w, self.nodes.len);
        for (self.nodes) |n| {
            try w.int(u64, n.node_id);
            try w.blob(n.peer_addr);
            try w.blob(n.endpoint);
            try w.int(u8, @intFromBool(n.alive));
            try w.int(u8, @intFromBool(n.ready));
            try w.int(u8, @intFromBool(n.draining));
            try w.int(u64, n.meta_leader);
            try w.int(u64, n.meta_applied_index);
            try w.int(u64, n.cpu_user_us);
            try w.int(u64, n.cpu_sys_us);
            try w.int(u64, n.rss_bytes);
            try w.int(u64, n.data_heap_used);
            try w.int(u64, n.data_heap_limit);
            try w.int(u64, n.control_heap_used);
            try w.int(u64, n.control_heap_limit);
            try w.int(u64, n.native_heap_used);
            try w.int(u64, n.native_heap_limit);
            try w.int(u64, n.disk_used_bytes);
            try w.int(u64, n.disk_limit_bytes);
            try w.int(u8, n.disk_stage);
            try writeF64(w, n.search_p50_ms);
            try writeF64(w, n.search_p95_ms);
            try w.int(u64, n.search_count);
            try writeF64(w, n.write_p50_ms);
            try writeF64(w, n.write_p95_ms);
            try w.int(u64, n.write_count);
            try w.int(u64, n.live_docs);
            try w.int(u32, n.mounted_shards);
            try w.int(u32, n.fenced_shards);
        }
        try writeCount(w, self.shards.len);
        for (self.shards) |s| {
            try w.int(u64, s.shard_id);
            try w.blob(s.kind);
            try w.int(u64, s.range_first);
            try w.int(u64, s.range_last);
            try writeCount(w, s.voters.len);
            for (s.voters) |v| try w.int(u64, v);
            try w.int(u64, s.leader);
            try w.int(u64, s.live_docs);
            try w.int(u64, s.applied_index);
            try w.int(u8, @intFromBool(s.fenced));
            try w.int(u8, @intFromBool(s.frozen));
        }
    }

    pub fn read(a: A, raw: []const u8) !ClusterOverviewResult {
        var r = bytes.Reader{ .bytes = raw };
        const dom = (try r.take(16))[0..16].*;
        const status_b = try r.int(u8);
        const status = std.enums.fromInt(ClusterStatus, status_b) orelse return error.InvalidAdminObsResponse;
        const meta_leader = try r.int(u64);
        const topo_epoch = try r.int(u64);

        const n_nodes = try r.count(188);
        if (n_nodes > max_nodes) return error.InvalidAdminObsResponse;
        const nodes = try a.alloc(NodeOverview, n_nodes);
        for (nodes) |*n| {
            n.* = .{
                .node_id = try r.int(u64),
                .peer_addr = try readStr(&r, 512, error.InvalidAdminObsResponse),
                .endpoint = try readStr(&r, 512, error.InvalidAdminObsResponse),
                .alive = (try r.int(u8)) != 0,
                .ready = (try r.int(u8)) != 0,
                .draining = (try r.int(u8)) != 0,
                .meta_leader = try r.int(u64),
                .meta_applied_index = try r.int(u64),
                .cpu_user_us = try r.int(u64),
                .cpu_sys_us = try r.int(u64),
                .rss_bytes = try r.int(u64),
                .data_heap_used = try r.int(u64),
                .data_heap_limit = try r.int(u64),
                .control_heap_used = try r.int(u64),
                .control_heap_limit = try r.int(u64),
                .native_heap_used = try r.int(u64),
                .native_heap_limit = try r.int(u64),
                .disk_used_bytes = try r.int(u64),
                .disk_limit_bytes = try r.int(u64),
                .disk_stage = try r.int(u8),
                .search_p50_ms = try readF64(&r),
                .search_p95_ms = try readF64(&r),
                .search_count = try r.int(u64),
                .write_p50_ms = try readF64(&r),
                .write_p95_ms = try readF64(&r),
                .write_count = try r.int(u64),
                .live_docs = try r.int(u64),
                .mounted_shards = try r.int(u32),
                .fenced_shards = try r.int(u32),
            };
        }

        const n_shards = try r.count(58);
        if (n_shards > max_shards) return error.InvalidAdminObsResponse;
        const shards = try a.alloc(ShardOverview, n_shards);
        for (shards) |*s| {
            const sid = try r.int(u64);
            const kind = try readStr(&r, 256, error.InvalidAdminObsResponse);
            const rf = try r.int(u64);
            const rl = try r.int(u64);
            const nv = try r.count(8);
            if (nv > 64) return error.InvalidAdminObsResponse;
            const voters = try a.alloc(u64, nv);
            for (voters) |*v| v.* = try r.int(u64);
            s.* = .{
                .shard_id = sid,
                .kind = kind,
                .range_first = rf,
                .range_last = rl,
                .voters = voters,
                .leader = try r.int(u64),
                .live_docs = try r.int(u64),
                .applied_index = try r.int(u64),
                .fenced = (try r.int(u8)) != 0,
                .frozen = (try r.int(u8)) != 0,
            };
        }
        try r.end();
        return .{
            .domain = dom,
            .status = status,
            .meta_leader = meta_leader,
            .topology_epoch = topo_epoch,
            .nodes = nodes,
            .shards = shards,
        };
    }
};

pub const JobEntry = struct {
    id: [16]u8,
    job_type: JobType,
    phase: []const u8,
    decision: []const u8,
    terminal: bool,
    started: u64,
    completed: u64,
    detail: []const u8 = "",
};

pub const JobListResult = struct {
    jobs: []const JobEntry,

    pub fn write(self: JobListResult, w: *bytes.Writer) !void {
        try writeCount(w, self.jobs.len);
        for (self.jobs) |j| {
            try w.put(&j.id);
            try w.int(u8, @intFromEnum(j.job_type));
            try w.blob(j.phase);
            try w.blob(j.decision);
            try w.int(u8, @intFromBool(j.terminal));
            try w.int(u64, j.started);
            try w.int(u64, j.completed);
            try w.blob(j.detail);
        }
    }

    pub fn read(a: A, raw: []const u8) !JobListResult {
        var r = bytes.Reader{ .bytes = raw };
        const n = try r.count(46);
        if (n > max_jobs) return error.InvalidAdminObsResponse;
        const jobs = try a.alloc(JobEntry, n);
        for (jobs) |*j| {
            const id = (try r.take(16))[0..16].*;
            const jt = std.enums.fromInt(JobType, try r.int(u8)) orelse return error.InvalidAdminObsResponse;
            j.* = .{
                .id = id,
                .job_type = jt,
                .phase = try readStr(&r, 64, error.InvalidAdminObsResponse),
                .decision = try readStr(&r, 64, error.InvalidAdminObsResponse),
                .terminal = (try r.int(u8)) != 0,
                .started = try r.int(u64),
                .completed = try r.int(u64),
                .detail = try readStr(&r, 1024, error.InvalidAdminObsResponse),
            };
        }
        try r.end();
        return .{ .jobs = jobs };
    }
};

pub const ListBackupsInput = struct {
    domain: [16]u8,
    repo_path: []const u8,

    pub fn write(self: ListBackupsInput, w: *bytes.Writer) !void {
        try backup.validatePathWire(self.repo_path);
        try w.put(&self.domain);
        try w.blob(self.repo_path);
    }

    pub fn read(raw: []const u8, expected_domain: [16]u8) !ListBackupsInput {
        var r = bytes.Reader{ .bytes = raw };
        const dom = (try r.take(16))[0..16].*;
        if (!std.mem.eql(u8, &dom, &expected_domain)) return error.WrongDomain;
        const rp = try readStr(&r, max_repo_path_len, error.InvalidBackupRequest);
        try backup.validatePathWire(rp);
        try r.end();
        return .{ .domain = dom, .repo_path = rp };
    }
};

pub const BackupSummary = struct {
    backup_id: [16]u8,
    parent_backup_id: ?[16]u8 = null,
    backup_ts: u64,
    created_unix_ns: u64,
    meta_epoch: u64,
    shards: u32,
    total_blobs: u64,
    total_bytes: u64,
    new_bytes: u64,
    encrypted: bool,
    kinds: []const []const u8,
};

pub const BackupListResult = struct {
    repo_path: []const u8,
    encrypted: bool,
    backups: []const BackupSummary,

    pub fn write(self: BackupListResult, w: *bytes.Writer) !void {
        try w.blob(self.repo_path);
        try w.int(u8, @intFromBool(self.encrypted));
        try writeCount(w, self.backups.len);
        for (self.backups) |b| {
            try w.put(&b.backup_id);
            try w.int(u8, @intFromBool(b.parent_backup_id != null));
            if (b.parent_backup_id) |pid| try w.put(&pid);
            try w.int(u64, b.backup_ts);
            try w.int(u64, b.created_unix_ns);
            try w.int(u64, b.meta_epoch);
            try w.int(u32, b.shards);
            try w.int(u64, b.total_blobs);
            try w.int(u64, b.total_bytes);
            try w.int(u64, b.new_bytes);
            try w.int(u8, @intFromBool(b.encrypted));
            try writeCount(w, b.kinds.len);
            for (b.kinds) |k| try w.blob(k);
        }
    }

    pub fn read(a: A, raw: []const u8) !BackupListResult {
        var r = bytes.Reader{ .bytes = raw };
        const rp = try readStr(&r, max_repo_path_len, error.InvalidAdminObsResponse);
        const enc = (try r.int(u8)) != 0;
        const n = try r.count(74);
        if (n > max_backups) return error.InvalidAdminObsResponse;
        const backups = try a.alloc(BackupSummary, n);
        for (backups) |*b| {
            const bid = (try r.take(16))[0..16].*;
            const has_p = (try r.int(u8)) != 0;
            const pid: ?[16]u8 = if (has_p) (try r.take(16))[0..16].* else null;
            const bts = try r.int(u64);
            const cns = try r.int(u64);
            const mep = try r.int(u64);
            const sh = try r.int(u32);
            const tblobs = try r.int(u64);
            const tbytes = try r.int(u64);
            const nbytes = try r.int(u64);
            const benc = (try r.int(u8)) != 0;
            const nk = try r.count(4);
            if (nk > 1024) return error.InvalidAdminObsResponse;
            const kinds = try a.alloc([]const u8, nk);
            for (kinds) |*k| k.* = try readStr(&r, 256, error.InvalidAdminObsResponse);
            b.* = .{
                .backup_id = bid,
                .parent_backup_id = pid,
                .backup_ts = bts,
                .created_unix_ns = cns,
                .meta_epoch = mep,
                .shards = sh,
                .total_blobs = tblobs,
                .total_bytes = tbytes,
                .new_bytes = nbytes,
                .encrypted = benc,
                .kinds = kinds,
            };
        }
        try r.end();
        return .{ .repo_path = rp, .encrypted = enc, .backups = backups };
    }
};

pub const ReadLogsInput = struct {
    domain: [16]u8,
    stream: LogStream,
    limit: u32 = 100,

    pub fn write(self: ReadLogsInput, w: *bytes.Writer) !void {
        try w.put(&self.domain);
        try w.int(u8, @intFromEnum(self.stream));
        try w.int(u32, self.limit);
    }

    pub fn read(raw: []const u8, expected_domain: [16]u8) !ReadLogsInput {
        var r = bytes.Reader{ .bytes = raw };
        const dom = (try r.take(16))[0..16].*;
        if (!std.mem.eql(u8, &dom, &expected_domain)) return error.WrongDomain;
        const st = std.enums.fromInt(LogStream, try r.int(u8)) orelse return error.InvalidAdminObsRequest;
        const lim = try r.int(u32);
        try r.end();
        return .{ .domain = dom, .stream = st, .limit = lim };
    }
};

pub const LogListResult = struct {
    stream: LogStream,
    entries: []const []const u8,

    pub fn write(self: LogListResult, w: *bytes.Writer) !void {
        try w.int(u8, @intFromEnum(self.stream));
        try writeCount(w, self.entries.len);
        for (self.entries) |e| try w.blob(e);
    }

    pub fn read(a: A, raw: []const u8) !LogListResult {
        var r = bytes.Reader{ .bytes = raw };
        const st = std.enums.fromInt(LogStream, try r.int(u8)) orelse return error.InvalidAdminObsResponse;
        const n = try r.count(4);
        if (n > max_log_entries) return error.InvalidAdminObsResponse;
        const entries = try a.alloc([]const u8, n);
        for (entries) |*e| e.* = try readStr(&r, max_log_entry_bytes, error.InvalidAdminObsResponse);
        try r.end();
        return .{ .stream = st, .entries = entries };
    }
};

test "admin_obs wire codecs roundtrip all 4 observability results and inputs" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    const dom: [16]u8 = @splat(0x55);
    const voters = [_]u64{ 1, 2, 3 };
    const ov = ClusterOverviewResult{
        .domain = dom,
        .status = .green,
        .meta_leader = 2,
        .topology_epoch = 7,
        .nodes = &.{.{
            .node_id = 1,
            .peer_addr = "127.0.0.1:9101",
            .endpoint = "127.0.0.1:9001",
            .alive = true,
            .ready = true,
            .search_p50_ms = 1.25,
            .search_p95_ms = 8.5,
            .search_count = 42,
            .live_docs = 100,
            .mounted_shards = 2,
        }},
        .shards = &.{.{
            .shard_id = 1,
            .kind = "article",
            .range_first = 0,
            .range_last = std.math.maxInt(u64),
            .voters = &voters,
            .leader = 1,
            .live_docs = 100,
            .applied_index = 15,
        }},
    };
    var cw = bytes.Writer{};
    try ov.write(&cw);
    const ov_buf = try a.alloc(u8, cw.offset);
    var ww = bytes.Writer{ .bytes = ov_buf };
    try ov.write(&ww);
    const ov_dec = try ClusterOverviewResult.read(a, ov_buf);
    try std.testing.expectEqual(ClusterStatus.green, ov_dec.status);
    try std.testing.expectEqual(@as(usize, 1), ov_dec.nodes.len);
    try std.testing.expectApproxEqAbs(@as(f64, 1.25), ov_dec.nodes[0].search_p50_ms, 1e-9);
    try std.testing.expectEqualStrings("article", ov_dec.shards[0].kind);

    const jl = JobListResult{
        .jobs = &.{.{
            .id = @splat(0xaa),
            .job_type = .backup,
            .phase = "completed",
            .decision = "accepted",
            .terminal = true,
            .started = 10,
            .completed = 20,
            .detail = "shards=2",
        }},
    };
    var jcw = bytes.Writer{};
    try jl.write(&jcw);
    const jbuf = try a.alloc(u8, jcw.offset);
    var jw = bytes.Writer{ .bytes = jbuf };
    try jl.write(&jw);
    const jdec = try JobListResult.read(a, jbuf);
    try std.testing.expectEqual(JobType.backup, jdec.jobs[0].job_type);
    try std.testing.expectEqualStrings("shards=2", jdec.jobs[0].detail);

    const bl = BackupListResult{
        .repo_path = "/tmp/repo",
        .encrypted = true,
        .backups = &.{.{
            .backup_id = @splat(0xbb),
            .parent_backup_id = @splat(0xaa),
            .backup_ts = 12345,
            .created_unix_ns = 999999,
            .meta_epoch = 3,
            .shards = 2,
            .total_blobs = 5,
            .total_bytes = 4096,
            .new_bytes = 1024,
            .encrypted = true,
            .kinds = &.{"article"},
        }},
    };
    var bcw = bytes.Writer{};
    try bl.write(&bcw);
    const bbuf = try a.alloc(u8, bcw.offset);
    var bw = bytes.Writer{ .bytes = bbuf };
    try bl.write(&bw);
    const bdec = try BackupListResult.read(a, bbuf);
    try std.testing.expect(bdec.encrypted);
    try std.testing.expectEqualStrings("article", bdec.backups[0].kinds[0]);

    const ll = LogListResult{ .stream = .slow, .entries = &.{"{\"event\":\"slow_query\"}"} };
    var lcw = bytes.Writer{};
    try ll.write(&lcw);
    const lbuf = try a.alloc(u8, lcw.offset);
    var lw = bytes.Writer{ .bytes = lbuf };
    try ll.write(&lw);
    const ldec = try LogListResult.read(a, lbuf);
    try std.testing.expectEqual(LogStream.slow, ldec.stream);
    try std.testing.expectEqualStrings("{\"event\":\"slow_query\"}", ldec.entries[0]);

    // Adversarial truncated frame claiming 65536 shards MUST fail fast with TruncatedInput (zero upfront allocation).
    var bad_ov: [16 + 1 + 8 + 8 + 4 + 4]u8 = @splat(0);
    bad_ov[16] = 1; // status = green
    std.mem.writeInt(u32, bad_ov[33..37], 0, .little); // 0 nodes
    std.mem.writeInt(u32, bad_ov[37..41], 65536, .little); // 65536 shards in 0 remaining bytes
    try std.testing.expectError(error.TruncatedInput, ClusterOverviewResult.read(a, &bad_ov));

    // ListBackupsInput rejects path traversal, control bytes, non-UTF-8, wrong domain, and oversized path.
    var bad_lb_w = bytes.Writer{};
    try std.testing.expectError(error.InvalidBackupRequest, (ListBackupsInput{ .domain = dom, .repo_path = "/tmp/../etc" }).write(&bad_lb_w));
    var raw_lb: [128]u8 = undefined;
    var rlw = bytes.Writer{ .bytes = &raw_lb };
    try rlw.put(&dom);
    try rlw.blob("/tmp/../etc");
    try std.testing.expectError(error.InvalidBackupRequest, ListBackupsInput.read(raw_lb[0..rlw.offset], dom));
    try std.testing.expectError(error.WrongDomain, ListBackupsInput.read(raw_lb[0..rlw.offset], @splat(0x99)));

    // Invalid UTF-8 in response string is rejected.
    var bad_log: [32]u8 = undefined;
    var blw = bytes.Writer{ .bytes = &bad_log };
    try blw.int(u8, @intFromEnum(LogStream.audit));
    try blw.int(u32, 1);
    try blw.blob(&.{ 0xFF, 0xFE });
    try std.testing.expectError(error.InvalidAdminObsResponse, LogListResult.read(a, bad_log[0..blw.offset]));

    // ZS-380: 3-stage DiskGuard.Stage labels (`0=ok -> normal`, `1=warning`, `2=flood_stage -> flood`).
    try std.testing.expectEqualStrings("normal", diskStageLabel(0));
    try std.testing.expectEqualStrings("warning", diskStageLabel(1));
    try std.testing.expectEqualStrings("flood", diskStageLabel(2));
    try std.testing.expectEqualStrings("unknown", diskStageLabel(3));
}
