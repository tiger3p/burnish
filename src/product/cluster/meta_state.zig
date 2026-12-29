//! Group 0 (`Meta-Raft`) Control-Plane-Only State Machine (`BRMETA01`).
//!
//! Invariant (`ARCH-MULTIRAFT §2`):
//! - Owns ONLY low-frequency cluster control metadata: logical kind schemas,
//!   shard placement (`shard -> RF voters`, NEVER cluster-wide non-voting
//!   learners), bounded control-plane tasks, IAM ledger, and bulk ingest session metadata.
//! - Rejects any non-`BRMETA01` payload with `error.DataOnMetaGroupForbidden`.
//!   All document mutations (`PUT`/`PATCH`/`DELETE`, sliced batches, partitioned
//!   bulk ingest pages) belong exclusively to `Shard-Raft` groups.
const std = @import("std");
const A = std.mem.Allocator;
const codec = @import("../codec.zig");
const t = @import("../consensus/types.zig");
pub const iam_ledger = @import("iam_ledger.zig");

pub const magic = "BRMETA01";
pub const snapshot_magic = "BRMETAS2";

pub inline fn isControlPayload(bytes: []const u8) bool {
    return bytes.len >= magic.len and std.mem.eql(u8, bytes[0..magic.len], magic);
}

pub const SchemaRecord = struct {
    kind: []const u8,
    fingerprint: [32]u8,
    schema_bytes: []const u8,
    revision: u64,

    fn deinit(self: *SchemaRecord, a: A) void {
        a.free(self.kind);
        a.free(self.schema_bytes);
        self.* = undefined;
    }
};

pub const ShardPlacement = struct {
    shard_id: u64,
    kind: []const u8,
    range_first: u64,
    range_last: u64,
    /// Strictly the `RF` (default 3) owner voters for this shard.
    /// Non-owner cluster nodes NEVER mount this shard group or replicate its log.
    voters: []const t.NodeId,
    epoch: u64,

    fn deinit(self: *ShardPlacement, a: A) void {
        a.free(self.kind);
        a.free(self.voters);
        self.* = undefined;
    }
};

pub const PlacementSpec = struct {
    shard_id: u64,
    kind: []const u8,
    range_first: u64,
    range_last: u64,
    voters: []const t.NodeId,
    epoch: u64,
};

pub const SchemaUpsertSpec = struct {
    kind: []const u8,
    fingerprint: [32]u8,
    schema_bytes: []const u8,
};

pub const SplitPlan = struct {
    source_scope: u64,
    split_key: u64,
    left_scope: u64,
    left_voters: []const t.NodeId,
    right_scope: u64,
    right_voters: []const t.NodeId,
};

/// Resolved ranges for a validated 1 -> 2 shard split.
/// `kind` borrows memory owned by `MetaState.placements` and is valid only while `MetaState` is locked/unchanged.
pub const SplitResolved = struct {
    kind: []const u8,
    range_first: u64,
    range_last: u64,
    source_epoch: u64,
    left_first: u64,
    left_last: u64,
    right_first: u64,
    right_last: u64,
    next_epoch: u64,
};

pub const MergePlan = struct {
    left_scope: u64,
    right_scope: u64,
    target_scope: u64,
    target_voters: []const t.NodeId,
};

/// Resolved range for a validated 2 -> 1 shard merge.
/// `kind` borrows memory owned by `MetaState.placements` and is valid only while `MetaState` is locked/unchanged.
pub const MergeResolved = struct {
    kind: []const u8,
    range_first: u64,
    range_last: u64,
    left_epoch: u64,
    right_epoch: u64,
    next_epoch: u64,
};

const KeyRange = struct {
    first: u64,
    last: u64,
};

fn hasValidSortedVoters(voters: []const t.NodeId) bool {
    if (voters.len == 0) return false;
    for (voters, 0..) |v, i| {
        if (v == 0 or (i != 0 and voters[i - 1] >= v)) return false;
    }
    return true;
}

fn hasUniqueNonZeroIds(ids: []const u64) bool {
    for (ids, 0..) |id, i| {
        if (id == 0) return false;
        for (ids[0..i]) |prev| if (prev == id) return false;
    }
    return true;
}

fn hasId(ids: []const u64, target: u64) bool {
    for (ids) |id| if (id == target) return true;
    return false;
}

fn hasKind(kinds: []const []const u8, target: []const u8) bool {
    for (kinds) |k| if (std.mem.eql(u8, k, target)) return true;
    return false;
}

fn isExactFullCoverage(ranges: []KeyRange) bool {
    if (ranges.len == 0) return false;
    std.mem.sort(KeyRange, ranges, {}, struct {
        fn less(_: void, x: KeyRange, y: KeyRange) bool {
            if (x.first != y.first) return x.first < y.first;
            return x.last < y.last;
        }
    }.less);
    if (ranges[0].first != 0) return false;
    for (0..ranges.len - 1) |i| {
        if (ranges[i].first > ranges[i].last) return false;
        if (ranges[i].last == std.math.maxInt(u64)) return false;
        if (ranges[i + 1].first != ranges[i].last + 1) return false;
    }
    const last = ranges[ranges.len - 1];
    return last.first <= last.last and last.last == std.math.maxInt(u64);
}

pub const IngestPhase = enum(u8) {
    open = 1,
    committed = 2,
    aborted = 3,
};

pub const IngestSession = struct {
    id: [16]u8,
    epoch: u64 = 1,
    phase: IngestPhase,
    pages: u64 = 0,
    total_items: u64,
    succeeded: u64 = 0,
    chain: [32]u8 = @splat(0),
    last_version: u64 = 0,
    owner_client_hash: [32]u8 = @splat(0),
    has_owner: bool = false,
    updated_index: u64,
};

pub const SchemaTaskRecord = struct {
    id: [16]u8,
    request_digest: [32]u8,
    decision: u8,
    epoch: u64,
    phase: u8,
    cut_index: u64,
    cut_visible: u64,
    has_closed: bool,
    closed_index: u64,
    closed_visible: u64,
    has_activated: bool,
    activated_index: u64,
    activated_visible: u64,
    owner_node: u64 = 0,
    owner_boot: [16]u8 = @splat(0),
};

pub const PutSchemaTask = struct {
    rec: SchemaTaskRecord,
    /// Optional serialized `wire.schema.Definition` payload persisted atomically on
    /// `.closed` (phase 1) so any surviving node can deterministically roll forward
    /// all shards after a coordinator crash (`ZS-371`).
    pending_def_bytes: []const u8 = "",
};

pub const LayoutTaskRecord = struct {
    id: [16]u8,
    request_digest: [32]u8,
    decision: u8,
    phase: u8,
    started: u64,
    activated: u64,
    completed: u64,
    /// Coordinator identity + pre-cutover `topology_epoch` + atomic cutover proof
    /// for crash recovery of orphaned `.preparing` / `.finishing` tasks.
    owner_node: u64 = 0,
    owner_boot: [16]u8 = @splat(0),
    expected_epoch: u64 = 0,
    /// Atomically set to `true` by `MetaState.apply(.transition_topology)` in the exact
    /// same Meta-Raft log entry that swaps shard placements; never inferred from generic epochs.
    cutover_committed: bool = false,
};

pub const MembershipTaskRecord = struct {
    id: [16]u8,
    request_digest: [32]u8,
    decision: u8,
    started: u64,
    completed: u64,
    owner_node: u64 = 0,
    owner_boot: [16]u8 = @splat(0),
};

pub const OwnerTaskRecord = struct {
    id: [16]u8,
    scope: u64,
    request_digest: [32]u8,
    decision: u8,
    phase: u8,
    owner: u64,
    started: u64,
    completed: u64,
    owner_node: u64 = 0,
    owner_boot: [16]u8 = @splat(0),
};

pub const BackupTaskRecord = struct {
    id: [16]u8,
    request_digest: [32]u8,
    decision: u8,
    phase: u8,
    backup_ts: u64 = 0,
    shards: u32 = 0,
    total_blobs: u64 = 0,
    new_blobs: u64 = 0,
    reused_blobs: u64 = 0,
    total_bytes: u64 = 0,
    new_bytes: u64 = 0,
    started: u64 = 0,
    completed: u64 = 0,
    owner_node: u64 = 0,
    owner_boot: [16]u8 = @splat(0),
    message: []const u8 = "",

    pub fn deinit(self: *BackupTaskRecord, a: A) void {
        if (self.message.len != 0) a.free(self.message);
        self.* = undefined;
    }
};

pub const RestoreTaskRecord = struct {
    id: [16]u8,
    request_digest: [32]u8,
    decision: u8,
    phase: u8,
    backup_id: [16]u8 = @splat(0),
    backup_ts: u64 = 0,
    restored_shards: u32 = 0,
    restored_entities: u64 = 0,
    started: u64 = 0,
    completed: u64 = 0,
    owner_node: u64 = 0,
    owner_boot: [16]u8 = @splat(0),
    message: []const u8 = "",
    /// Pre-cutover `topology_epoch` captured before restore cutover for `fence_topology_epoch` (`ZS-385`).
    expected_epoch: u64 = 0,
    /// Atomically set to `true` by `MetaState.apply(.install_restored_topology)` in the exact
    /// same Meta-Raft log entry that commits restored placements/schemas (`ZS-385`).
    cutover_committed: bool = false,

    pub fn deinit(self: *RestoreTaskRecord, a: A) void {
        if (self.message.len != 0) a.free(self.message);
        self.* = undefined;
    }
};

pub const ByQueryTaskRecord = struct {
    id: [16]u8,
    request_digest: [32]u8,
    op_kind: u8 = 0, // 0 = delete_by_query, 1 = update_by_query
    decision: u8 = 0, // 0 = accepted, 1 = rejected_busy, 2 = rejected_conflict, 3 = rejected_invalid
    phase: u8 = 0, // 0 = scanning, 1 = mutating, 2 = completed, 3 = cancelled, 4 = failed, 5 = aborted_conflict
    conflicts_policy: u8 = 0, // 0 = proceed, 1 = abort
    cancel_requested: bool = false,
    snapshot_hlc: u64 = 0,
    last_write_version: u64 = 0,
    matched: u64 = 0,
    succeeded: u64 = 0,
    version_conflicts: u64 = 0,
    batches: u64 = 0,
    started: u64 = 0,
    completed: u64 = 0,
    owner_node: u64 = 0,
    owner_boot: [16]u8 = @splat(0),
    coord_token: [16]u8 = @splat(0),
    kinds: []const []const u8 = &.{},
    message: []const u8 = "",

    pub fn isTerminal(self: ByQueryTaskRecord) bool {
        return self.decision != 0 or self.phase >= 2;
    }

    pub fn deinit(self: *ByQueryTaskRecord, a: A) void {
        freeOwnedKinds(a, self.kinds);
        if (self.message.len != 0) a.free(self.message);
        self.* = undefined;
    }
};

fn freeOwnedKinds(a: A, ks: []const []const u8) void {
    for (ks) |k| a.free(k);
    if (ks.len != 0) a.free(ks);
}

fn cloneKindsSlice(a: A, src: []const []const u8) ![]const []const u8 {
    if (src.len == 0) return &.{};
    const out = try a.alloc([]const u8, src.len);
    var n: usize = 0;
    errdefer {
        for (out[0..n]) |k| a.free(k);
        a.free(out);
    }
    for (src, out) |s, *dst| {
        dst.* = try a.dupe(u8, s);
        n += 1;
    }
    return out;
}

pub const Command = union(enum(u8)) {
    // Tags 1 (`register_node`), 2 (`open_session`), and 3 (`close_session`) are retired;
    // `MetaState.apply` skip-decodes legacy entries for WAL compatibility (`ZS-371`, `ZS-359`).
    put_schema: struct {
        kind: []const u8,
        fingerprint: [32]u8,
        schema_bytes: []const u8,
    } = 4,
    put_placement: struct {
        shard_id: u64,
        kind: []const u8,
        range_first: u64,
        range_last: u64,
        voters: []const t.NodeId,
        epoch: u64,
    } = 5,
    remove_placement: struct {
        shard_id: u64,
        epoch: u64,
    } = 6,
    ingest_session: struct {
        id: [16]u8,
        epoch: u64 = 1,
        phase: IngestPhase,
        pages: u64 = 0,
        total_items: u64,
        succeeded: u64 = 0,
        chain: [32]u8 = @splat(0),
        last_version: u64 = 0,
        owner_client_hash: [32]u8 = @splat(0),
        has_owner: bool = false,
    } = 7,
    put_schema_task: PutSchemaTask = 8,
    put_layout_task: LayoutTaskRecord = 9,
    put_membership_task: MembershipTaskRecord = 10,
    put_owner_task: OwnerTaskRecord = 11,
    set_meta_membership: struct {
        voters: []const t.NodeId,
        learners: []const t.NodeId,
    } = 12,
    transition_topology: struct {
        expected_topology_epoch: ?u64 = null,
        task_id: ?[16]u8 = null,
        remove_shards: []const u64,
        add_placements: []const PlacementSpec,
    } = 13,
    /// Linearizable epoch-fencing CAS: if `self.topology_epoch == expected_topology_epoch`,
    /// bumps `self.topology_epoch += 1` so any delayed in-flight `transition_topology`
    /// carrying `expected_topology_epoch` is guaranteed to become a CAS no-op.
    fence_topology_epoch: struct {
        expected_topology_epoch: u64,
    } = 14,
    put_backup_task: BackupTaskRecord = 15,
    put_restore_task: RestoreTaskRecord = 16,
    install_restored_topology: struct {
        remove_shards: []const u64,
        upsert_placements: []const PlacementSpec,
        remove_schemas: []const []const u8 = &.{},
        upsert_schemas: []const SchemaUpsertSpec = &.{},
        expected_topology_epoch: ?u64 = null,
        task_id: ?[16]u8 = null,
    } = 17,
    set_encryption_keyring: struct {
        revision: u64,
        wrapped_keyring: []const u8,
    } = 18,
    put_by_query_task: ByQueryTaskRecord = 19,
    cancel_by_query_task: struct {
        id: [16]u8,
    } = 20,
    create_collection: struct {
        kind: []const u8,
        fingerprint: [32]u8,
        schema_bytes: []const u8,
        placements: []const PlacementSpec,
    } = 21,
    drop_collection: struct {
        kind: []const u8,
    } = 22,
    iam_bootstrap_admin: iam_ledger.BootstrapAdminCmd = 23,
    iam_put_role: iam_ledger.PutRoleCmd = 24,
    iam_delete_role: iam_ledger.DeleteNameCmd = 25,
    iam_put_user: iam_ledger.PutUserCmd = 26,
    iam_delete_user: iam_ledger.DeleteNameCmd = 27,
    iam_put_api_key: iam_ledger.PutApiKeyCmd = 28,
    iam_revoke_api_key: iam_ledger.DeleteNameCmd = 29,
};

pub fn encodeCommand(a: A, cmd: Command) !*t.Buffer {
    var w = codec.Writer{ .allocator = a };
    defer w.deinit();
    try w.bytes.appendSlice(a, magic);
    try w.int(u8, @intFromEnum(cmd));
    switch (cmd) {
        .put_schema => |v| {
            try w.blob(v.kind);
            try w.bytes.appendSlice(a, &v.fingerprint);
            try w.blob(v.schema_bytes);
        },
        .put_placement => |v| {
            if (v.shard_id == 0 or v.voters.len == 0 or v.range_first > v.range_last) return error.InvalidPlacement;
            try w.int(u64, v.shard_id);
            try w.blob(v.kind);
            try w.int(u64, v.range_first);
            try w.int(u64, v.range_last);
            try w.int(u64, v.epoch);
            try w.int(u32, @intCast(v.voters.len));
            for (v.voters) |nid| try w.int(u64, nid);
        },
        .remove_placement => |v| {
            try w.int(u64, v.shard_id);
            try w.int(u64, v.epoch);
        },
        .ingest_session => |v| {
            try w.bytes.appendSlice(a, &v.id);
            try w.int(u64, v.epoch);
            try w.int(u8, @intFromEnum(v.phase));
            try w.int(u64, v.pages);
            try w.int(u64, v.total_items);
            try w.int(u64, v.succeeded);
            try w.bytes.appendSlice(a, &v.chain);
            try w.int(u64, v.last_version);
            try w.bytes.appendSlice(a, &v.owner_client_hash);
            try w.int(u8, @intFromBool(v.has_owner));
        },
        .put_schema_task => |v| {
            const r = v.rec;
            try w.bytes.appendSlice(a, &r.id);
            try w.bytes.appendSlice(a, &r.request_digest);
            try w.int(u8, r.decision);
            try w.int(u64, r.epoch);
            try w.int(u8, r.phase);
            try w.int(u64, r.cut_index);
            try w.int(u64, r.cut_visible);
            try w.int(u8, @intFromBool(r.has_closed));
            try w.int(u64, r.closed_index);
            try w.int(u64, r.closed_visible);
            try w.int(u8, @intFromBool(r.has_activated));
            try w.int(u64, r.activated_index);
            try w.int(u64, r.activated_visible);
            try w.int(u64, r.owner_node);
            try w.bytes.appendSlice(a, &r.owner_boot);
            try w.blob(v.pending_def_bytes);
        },
        .put_layout_task => |v| {
            try w.bytes.appendSlice(a, &v.id);
            try w.bytes.appendSlice(a, &v.request_digest);
            try w.int(u8, v.decision);
            try w.int(u8, v.phase);
            try w.int(u64, v.started);
            try w.int(u64, v.activated);
            try w.int(u64, v.completed);
            try w.int(u64, v.owner_node);
            try w.bytes.appendSlice(a, &v.owner_boot);
            try w.int(u64, v.expected_epoch);
            try w.int(u8, @intFromBool(v.cutover_committed));
        },
        .put_membership_task => |v| {
            try w.bytes.appendSlice(a, &v.id);
            try w.bytes.appendSlice(a, &v.request_digest);
            try w.int(u8, v.decision);
            try w.int(u64, v.started);
            try w.int(u64, v.completed);
            try w.int(u64, v.owner_node);
            try w.bytes.appendSlice(a, &v.owner_boot);
        },
        .put_owner_task => |v| {
            try w.bytes.appendSlice(a, &v.id);
            try w.int(u64, v.scope);
            try w.bytes.appendSlice(a, &v.request_digest);
            try w.int(u8, v.decision);
            try w.int(u8, v.phase);
            try w.int(u64, v.owner);
            try w.int(u64, v.started);
            try w.int(u64, v.completed);
            try w.int(u64, v.owner_node);
            try w.bytes.appendSlice(a, &v.owner_boot);
        },
        .set_meta_membership => |v| {
            try w.int(u32, @intCast(v.voters.len));
            for (v.voters) |nid| try w.int(u64, nid);
            try w.int(u32, @intCast(v.learners.len));
            for (v.learners) |nid| try w.int(u64, nid);
        },
        .transition_topology => |v| {
            if (v.remove_shards.len == 0 and v.add_placements.len == 0) return error.InvalidPlacement;
            if (!hasUniqueNonZeroIds(v.remove_shards)) return error.InvalidPlacement;
            for (v.add_placements, 0..) |p, i| {
                if (p.shard_id == 0 or p.kind.len == 0 or p.range_first > p.range_last) return error.InvalidPlacement;
                if (!hasValidSortedVoters(p.voters)) return error.InvalidPlacement;
                if (hasId(v.remove_shards, p.shard_id)) return error.InvalidPlacement;
                for (v.add_placements[0..i]) |prev| if (prev.shard_id == p.shard_id) return error.InvalidPlacement;
            }
            try w.int(u8, @intFromBool(v.expected_topology_epoch != null));
            if (v.expected_topology_epoch) |exp| try w.int(u64, exp);
            try w.int(u8, @intFromBool(v.task_id != null));
            if (v.task_id) |tid| try w.bytes.appendSlice(a, &tid);
            try w.int(u32, std.math.cast(u32, v.remove_shards.len) orelse return error.InvalidPlacement);
            for (v.remove_shards) |sid| try w.int(u64, sid);
            try w.int(u32, std.math.cast(u32, v.add_placements.len) orelse return error.InvalidPlacement);
            for (v.add_placements) |p| {
                try w.int(u64, p.shard_id);
                try w.blob(p.kind);
                try w.int(u64, p.range_first);
                try w.int(u64, p.range_last);
                try w.int(u64, p.epoch);
                try w.int(u32, std.math.cast(u32, p.voters.len) orelse return error.InvalidPlacement);
                for (p.voters) |nid| try w.int(u64, nid);
            }
        },
        .fence_topology_epoch => |v| {
            try w.int(u64, v.expected_topology_epoch);
        },
        .put_backup_task => |v| {
            try w.bytes.appendSlice(a, &v.id);
            try w.bytes.appendSlice(a, &v.request_digest);
            try w.int(u8, v.decision);
            try w.int(u8, v.phase);
            try w.int(u64, v.backup_ts);
            try w.int(u32, v.shards);
            try w.int(u64, v.total_blobs);
            try w.int(u64, v.new_blobs);
            try w.int(u64, v.reused_blobs);
            try w.int(u64, v.total_bytes);
            try w.int(u64, v.new_bytes);
            try w.int(u64, v.started);
            try w.int(u64, v.completed);
            try w.int(u64, v.owner_node);
            try w.bytes.appendSlice(a, &v.owner_boot);
            try w.blob(v.message);
        },
        .put_restore_task => |v| {
            try w.bytes.appendSlice(a, &v.id);
            try w.bytes.appendSlice(a, &v.request_digest);
            try w.int(u8, v.decision);
            try w.int(u8, v.phase);
            try w.bytes.appendSlice(a, &v.backup_id);
            try w.int(u64, v.backup_ts);
            try w.int(u32, v.restored_shards);
            try w.int(u64, v.restored_entities);
            try w.int(u64, v.started);
            try w.int(u64, v.completed);
            try w.int(u64, v.owner_node);
            try w.bytes.appendSlice(a, &v.owner_boot);
            try w.blob(v.message);
            // Trailing restore fencing fields (`ZS-385`; skipped when decoding older WAL entries).
            try w.int(u64, v.expected_epoch);
            try w.int(u8, @intFromBool(v.cutover_committed));
        },
        .install_restored_topology => |v| {
            if (v.remove_shards.len == 0 and v.upsert_placements.len == 0 and v.remove_schemas.len == 0 and v.upsert_schemas.len == 0) {
                return error.InvalidPlacement;
            }
            if (!hasUniqueNonZeroIds(v.remove_shards)) return error.InvalidPlacement;
            for (v.upsert_placements, 0..) |p, i| {
                if (p.shard_id == 0 or p.kind.len == 0 or p.range_first > p.range_last) return error.InvalidPlacement;
                if (!hasValidSortedVoters(p.voters)) return error.InvalidPlacement;
                if (hasId(v.remove_shards, p.shard_id)) return error.InvalidPlacement;
                for (v.upsert_placements[0..i]) |prev| if (prev.shard_id == p.shard_id) return error.InvalidPlacement;
            }
            for (v.upsert_schemas, 0..) |s, i| {
                if (s.kind.len == 0 or s.schema_bytes.len == 0) return error.InvalidPlacement;
                if (hasKind(v.remove_schemas, s.kind)) return error.InvalidPlacement;
                for (v.upsert_schemas[0..i]) |prev| if (std.mem.eql(u8, prev.kind, s.kind)) return error.InvalidPlacement;
            }
            try w.int(u32, std.math.cast(u32, v.remove_shards.len) orelse return error.InvalidPlacement);
            for (v.remove_shards) |sid| try w.int(u64, sid);
            try w.int(u32, std.math.cast(u32, v.upsert_placements.len) orelse return error.InvalidPlacement);
            for (v.upsert_placements) |p| {
                try w.int(u64, p.shard_id);
                try w.blob(p.kind);
                try w.int(u64, p.range_first);
                try w.int(u64, p.range_last);
                try w.int(u64, p.epoch);
                try w.int(u32, std.math.cast(u32, p.voters.len) orelse return error.InvalidPlacement);
                for (p.voters) |nid| try w.int(u64, nid);
            }
            try w.int(u32, std.math.cast(u32, v.remove_schemas.len) orelse return error.InvalidPlacement);
            for (v.remove_schemas) |sk| {
                if (sk.len == 0) return error.InvalidPlacement;
                try w.blob(sk);
            }
            try w.int(u32, std.math.cast(u32, v.upsert_schemas.len) orelse return error.InvalidPlacement);
            for (v.upsert_schemas) |s| {
                try w.blob(s.kind);
                try w.bytes.appendSlice(a, &s.fingerprint);
                try w.blob(s.schema_bytes);
            }
            // Trailing fencing fields (`ZS-385`; skipped when decoding older WAL entries).
            try w.int(u8, @intFromBool(v.expected_topology_epoch != null));
            if (v.expected_topology_epoch) |exp| try w.int(u64, exp);
            try w.int(u8, @intFromBool(v.task_id != null));
            if (v.task_id) |tid| try w.bytes.appendSlice(a, &tid);
        },
        .set_encryption_keyring => |v| {
            if (v.revision == 0 or v.wrapped_keyring.len == 0) return error.CorruptKeyEnvelope;
            try w.int(u64, v.revision);
            try w.blob(v.wrapped_keyring);
        },
        .put_by_query_task => |v| {
            try w.bytes.appendSlice(a, &v.id);
            try w.bytes.appendSlice(a, &v.request_digest);
            try w.int(u8, v.op_kind);
            try w.int(u8, v.decision);
            try w.int(u8, v.phase);
            try w.int(u8, v.conflicts_policy);
            try w.int(u8, @intFromBool(v.cancel_requested));
            try w.int(u64, v.snapshot_hlc);
            try w.int(u64, v.last_write_version);
            try w.int(u64, v.matched);
            try w.int(u64, v.succeeded);
            try w.int(u64, v.version_conflicts);
            try w.int(u64, v.batches);
            try w.int(u64, v.started);
            try w.int(u64, v.completed);
            try w.int(u64, v.owner_node);
            try w.bytes.appendSlice(a, &v.owner_boot);
            try w.bytes.appendSlice(a, &v.coord_token);
            try w.int(u32, std.math.cast(u32, v.kinds.len) orelse return error.RecordTooLarge);
            for (v.kinds) |k| try w.blob(k);
            try w.blob(v.message);
        },
        .cancel_by_query_task => |v| {
            try w.bytes.appendSlice(a, &v.id);
        },
        .create_collection => |v| {
            if (v.kind.len == 0 or v.schema_bytes.len == 0 or v.placements.len == 0) return error.InvalidPlacement;
            for (v.placements, 0..) |p, i| {
                if (p.shard_id == 0 or !std.mem.eql(u8, p.kind, v.kind) or p.range_first > p.range_last) return error.InvalidPlacement;
                if (!hasValidSortedVoters(p.voters)) return error.InvalidPlacement;
                for (v.placements[0..i]) |prev| if (prev.shard_id == p.shard_id) return error.InvalidPlacement;
            }
            try w.blob(v.kind);
            try w.bytes.appendSlice(a, &v.fingerprint);
            try w.blob(v.schema_bytes);
            try w.int(u32, std.math.cast(u32, v.placements.len) orelse return error.InvalidPlacement);
            for (v.placements) |p| {
                try w.int(u64, p.shard_id);
                try w.int(u64, p.range_first);
                try w.int(u64, p.range_last);
                try w.int(u64, p.epoch);
                try w.int(u32, std.math.cast(u32, p.voters.len) orelse return error.InvalidPlacement);
                for (p.voters) |nid| try w.int(u64, nid);
            }
        },
        .drop_collection => |v| {
            if (v.kind.len == 0) return error.InvalidPlacement;
            try w.blob(v.kind);
        },
        .iam_bootstrap_admin => |v| try iam_ledger.Ledger.writeBootstrapAdmin(&w, v),
        .iam_put_role => |v| try iam_ledger.Ledger.writePutRole(&w, v),
        .iam_delete_role => |v| try iam_ledger.Ledger.writeDeleteName(&w, v),
        .iam_put_user => |v| try iam_ledger.Ledger.writePutUser(&w, v),
        .iam_delete_user => |v| try iam_ledger.Ledger.writeDeleteName(&w, v),
        .iam_put_api_key => |v| try iam_ledger.Ledger.writePutApiKey(&w, v),
        .iam_revoke_api_key => |v| try iam_ledger.Ledger.writeDeleteName(&w, v),
    }
    return t.Buffer.copy(a, w.bytes.items);
}

pub const MetaState = struct {
    allocator: A,
    applied_index: u64 = 0,
    applied_term: u64 = 0,
    topology_epoch: u64 = 0,
    next_shard_id: u64 = 101,
    schemas: std.StringHashMapUnmanaged(SchemaRecord) = .empty,
    placements: std.AutoHashMapUnmanaged(u64, ShardPlacement) = .empty,
    ingest_sessions: std.AutoHashMapUnmanaged([16]u8, IngestSession) = .empty,
    schema_tasks: std.AutoHashMapUnmanaged([16]u8, SchemaTaskRecord) = .empty,
    /// Serialized `wire.schema.Definition` payload persisted on `.closed` for crash roll-forward (`ZS-371`).
    pending_schema_task_id: [16]u8 = @splat(0),
    pending_schema_def_bytes: []u8 = &.{},
    layout_tasks: std.AutoHashMapUnmanaged([16]u8, LayoutTaskRecord) = .empty,
    membership_tasks: std.AutoHashMapUnmanaged([16]u8, MembershipTaskRecord) = .empty,
    owner_tasks: std.AutoHashMapUnmanaged([16]u8, OwnerTaskRecord) = .empty,
    backup_tasks: std.AutoHashMapUnmanaged([16]u8, BackupTaskRecord) = .empty,
    restore_tasks: std.AutoHashMapUnmanaged([16]u8, RestoreTaskRecord) = .empty,
    by_query_tasks: std.AutoHashMapUnmanaged([16]u8, ByQueryTaskRecord) = .empty,
    shard_owners: std.AutoHashMapUnmanaged(u64, u64) = .empty,
    has_meta_membership: bool = false,
    meta_voters: []t.NodeId = &.{},
    meta_learners: []t.NodeId = &.{},
    keyring_revision: u64 = 0,
    wrapped_keyring: []u8 = &.{},
    /// Durable restore-cutover fence (`ZS-385`): set when a restore enters destructive `.rebuilding`
    /// (or fails with `cutover_fenced:`), and cleared ONLY when a subsequent restore commits `.completed`.
    /// Prevents `unfreezeLiveShards` from lifting durable `BRSHDFRZ` freezes after a failed cutover.
    restore_cutover_fenced: bool = false,
    iam: iam_ledger.Ledger = iam_ledger.Ledger.init(),

    pub fn init(a: A) MetaState {
        return .{ .allocator = a };
    }

    pub fn hasActiveRestoreTask(self: *const MetaState) bool {
        var rtit = self.restore_tasks.valueIterator();
        while (rtit.next()) |tr| {
            if (tr.decision == 0 and tr.phase != 4 and tr.phase != 5) return true;
        }
        return false;
    }

    pub fn hasActiveBackupOrRestoreTask(self: *const MetaState) bool {
        var bit = self.backup_tasks.valueIterator();
        while (bit.next()) |tr| {
            if (tr.decision == 0 and tr.phase != 3 and tr.phase != 4) return true;
        }
        return self.hasActiveRestoreTask();
    }

    pub fn hasActiveControlPlaneTask(self: *const MetaState) bool {
        var stit = self.schema_tasks.valueIterator();
        while (stit.next()) |tr| {
            if (tr.phase == 0 or tr.phase == 1 or tr.phase == 3) return true;
        }
        var ltit = self.layout_tasks.valueIterator();
        while (ltit.next()) |tr| {
            if (tr.phase == 0 or tr.phase == 1) return true;
        }
        var mtit = self.membership_tasks.valueIterator();
        while (mtit.next()) |tr| {
            if (tr.completed == 0) return true;
        }
        return self.hasActiveBackupOrRestoreTask();
    }

    /// Unified deterministic retention cap for all terminal task/session history maps
    /// in `MetaState` (`ingest_sessions`, `schema_tasks`, `layout_tasks`, `membership_tasks`,
    /// `owner_tasks`, `backup_tasks`, `restore_tasks`, `by_query_tasks`, `ZS-359`).
    /// Active / non-terminal entries are NEVER evicted even if active count exceeds this cap.
    pub const max_retained_terminal_entries: usize = 256;

    const PruneOrderKey = struct {
        primary: u64,
        secondary: u64,
    };

    /// Deterministic Raft state-machine pruner (zero wall-clock dependence): evicts the
    /// oldest terminal entries (excluding `keep_id`) by `(primary, secondary, id)` ascending
    /// until `map.count() <= max_retained_terminal_entries` or no terminal victims remain.
    fn pruneTerminalMap(
        a: A,
        map: anytype,
        keep_id: [16]u8,
        comptime isTerminalFn: anytype,
        comptime orderKeyFn: anytype,
    ) void {
        while (map.count() > max_retained_terminal_entries) {
            var victim_id: ?[16]u8 = null;
            var best_primary: u64 = std.math.maxInt(u64);
            var best_secondary: u64 = std.math.maxInt(u64);
            var it = map.valueIterator();
            while (it.next()) |rec| {
                if (std.mem.eql(u8, &rec.id, &keep_id)) continue;
                if (!isTerminalFn(rec.*)) continue;
                const k: PruneOrderKey = orderKeyFn(rec.*);
                const take = if (victim_id == null)
                    true
                else if (k.primary != best_primary)
                    k.primary < best_primary
                else if (k.secondary != best_secondary)
                    k.secondary < best_secondary
                else
                    std.mem.order(u8, &rec.id, &victim_id.?) == .lt;
                if (take) {
                    victim_id = rec.id;
                    best_primary = k.primary;
                    best_secondary = k.secondary;
                }
            }
            const vid = victim_id orelse break;
            if (map.fetchRemove(vid)) |kv| {
                var old = kv.value;
                if (@hasDecl(@TypeOf(old), "deinit")) old.deinit(a);
            } else break;
        }
    }

    fn completedStartedKey(rec: anytype) PruneOrderKey {
        return .{ .primary = rec.completed, .secondary = rec.started };
    }

    fn isTerminalIngestSession(rec: IngestSession) bool {
        return rec.phase != .open;
    }

    fn ingestSessionKey(rec: IngestSession) PruneOrderKey {
        return .{ .primary = rec.updated_index, .secondary = rec.epoch };
    }

    fn isTerminalSchemaTask(rec: SchemaTaskRecord) bool {
        return rec.phase == 2 or rec.phase == 4;
    }

    fn schemaTaskKey(rec: SchemaTaskRecord) PruneOrderKey {
        return .{
            .primary = @max(rec.activated_index, @max(rec.closed_index, rec.cut_index)),
            .secondary = @max(rec.activated_visible, @max(rec.closed_visible, @max(rec.cut_visible, rec.epoch))),
        };
    }

    fn isTerminalLayoutTask(rec: LayoutTaskRecord) bool {
        return rec.phase == 2 or rec.phase == 3;
    }

    fn isTerminalMembershipTask(rec: MembershipTaskRecord) bool {
        return rec.completed != 0;
    }

    fn isTerminalOwnerTask(rec: OwnerTaskRecord) bool {
        return rec.phase != 0;
    }

    fn isTerminalBackupTask(rec: BackupTaskRecord) bool {
        return !(rec.decision == 0 and rec.phase != 3 and rec.phase != 4);
    }

    fn isTerminalRestoreTask(rec: RestoreTaskRecord) bool {
        return !(rec.decision == 0 and rec.phase != 4 and rec.phase != 5);
    }

    fn isTerminalByQueryTask(rec: ByQueryTaskRecord) bool {
        return rec.isTerminal();
    }

    /// `[C-1]` non-terminal task ownership CAS: once a non-terminal control/backup/restore
    /// task records an owner `(owner_node, owner_boot)`, another node or rebooted incarnation
    /// cannot overwrite its non-terminal state under the same `task_id` (`ZS-385`).
    fn sameNonTerminalOwner(cur_node: u64, cur_boot: [16]u8, next_node: u64, next_boot: [16]u8) bool {
        if (cur_node == 0 and std.mem.allEqual(u8, &cur_boot, 0)) return true;
        return cur_node == next_node and std.mem.eql(u8, &cur_boot, &next_boot);
    }

    pub fn deinit(self: *MetaState) void {
        var sit = self.schemas.valueIterator();
        while (sit.next()) |s| s.deinit(self.allocator);
        self.schemas.deinit(self.allocator);

        var pit = self.placements.valueIterator();
        while (pit.next()) |p| p.deinit(self.allocator);
        self.placements.deinit(self.allocator);

        self.ingest_sessions.deinit(self.allocator);
        self.schema_tasks.deinit(self.allocator);
        if (self.pending_schema_def_bytes.len != 0) self.allocator.free(self.pending_schema_def_bytes);
        self.layout_tasks.deinit(self.allocator);
        self.membership_tasks.deinit(self.allocator);
        self.owner_tasks.deinit(self.allocator);
        var btit = self.backup_tasks.valueIterator();
        while (btit.next()) |b| b.deinit(self.allocator);
        self.backup_tasks.deinit(self.allocator);
        var rtit = self.restore_tasks.valueIterator();
        while (rtit.next()) |rt| rt.deinit(self.allocator);
        self.restore_tasks.deinit(self.allocator);
        var bqit = self.by_query_tasks.valueIterator();
        while (bqit.next()) |bq| bq.deinit(self.allocator);
        self.by_query_tasks.deinit(self.allocator);
        self.shard_owners.deinit(self.allocator);
        if (self.meta_voters.len != 0) self.allocator.free(self.meta_voters);
        if (self.meta_learners.len != 0) self.allocator.free(self.meta_learners);
        if (self.wrapped_keyring.len != 0) self.allocator.free(self.wrapped_keyring);
        self.iam.deinit(self.allocator);
        self.* = undefined;
    }

    /// Deep-copy ONLY the shard placement map (`placements`) and `applied_index`
    /// into a caller-owned `MetaState` snapshot under `raft_lock` so concurrent
    /// `hlc_query.executeSearch` calls NEVER read `&self.meta` across `Meta-Raft`
    /// applies or `syncMetaFromLeader` replacements (`[C-1]` UAF-free reads).
    pub fn clonePlacements(self: *const MetaState, a: A) !MetaState {
        var out = MetaState.init(a);
        errdefer out.deinit();
        out.applied_index = self.applied_index;
        out.applied_term = self.applied_term;
        out.topology_epoch = self.topology_epoch;
        try out.placements.ensureTotalCapacity(a, self.placements.count());
        var pit = self.placements.valueIterator();
        while (pit.next()) |p| {
            const kind_copy = try a.dupe(u8, p.kind);
            errdefer a.free(kind_copy);
            const voters_copy = try a.dupe(t.NodeId, p.voters);
            errdefer a.free(voters_copy);
            out.placements.putAssumeCapacity(p.shard_id, .{
                .shard_id = p.shard_id,
                .kind = kind_copy,
                .range_first = p.range_first,
                .range_last = p.range_last,
                .voters = voters_copy,
                .epoch = p.epoch,
            });
        }
        return out;
    }

    /// Seed an initial bootstrap shard placement without advancing `applied_index`
    /// so real committed `Group 0` Raft entries `1..N` are never skipped on boot!
    pub fn seedPlacement(
        self: *MetaState,
        shard_id: u64,
        kind: []const u8,
        range_first: u64,
        range_last: u64,
        voters: []const t.NodeId,
        epoch: u64,
    ) !void {
        if (self.placements.contains(shard_id)) return;
        const kind_copy = try self.allocator.dupe(u8, kind);
        errdefer self.allocator.free(kind_copy);
        const voters_copy = try self.allocator.dupe(t.NodeId, voters);
        errdefer self.allocator.free(voters_copy);
        try self.placements.put(self.allocator, shard_id, .{
            .shard_id = shard_id,
            .kind = kind_copy,
            .range_first = range_first,
            .range_last = range_last,
            .voters = voters_copy,
            .epoch = epoch,
        });
        if (shard_id >= self.next_shard_id) self.next_shard_id = shard_id +| 1;
    }

    /// Deterministically apply one committed `Group 0` control entry.
    /// Rejects non-`BRMETA01` payloads loudly with `error.DataOnMetaGroupForbidden`.
    pub fn apply(self: *MetaState, index: u64, term: u64, payload: []const u8) !void {
        if (index <= self.applied_index) return;
        if (!isControlPayload(payload)) return error.DataOnMetaGroupForbidden;
        var r = codec.Reader{ .bytes = payload[magic.len..] };
        const tag = try r.int(u8);
        switch (tag) {
            1...7, 12 => try self.applyCoreEntry(tag, index, &r),
            8...11 => try self.applyControlTaskEntry(tag, &r),
            13, 14 => try self.applyTopologyEntry(tag, &r),
            15, 16 => try self.applyBackupRestoreTaskEntry(tag, &r),
            17 => try self.applyInstallRestoredTopologyEntry(index, &r),
            18...20 => try self.applyKeyringOrByQueryEntry(tag, &r),
            21, 22 => try self.applyCollectionEntry(tag, &r),
            23...29 => try self.iam.applyCommand(self.allocator, tag, &r),
            else => return error.CorruptRecord,
        }
        self.applied_index = index;
        self.applied_term = term;
    }

    fn applyCoreEntry(self: *MetaState, tag: u8, index: u64, r: *codec.Reader) !void {
        switch (tag) {
            1 => { // legacy register_node (retired; skip-decode for old WAL compatibility)
                _ = try r.int(u64);
                _ = try r.take(16);
                _ = try r.blob();
                _ = try r.blob();
                try r.end();
            },
            2 => { // legacy open_session (retired; skip-decode for old WAL compatibility)
                _ = try r.int(u64);
                const session_id = try r.int(u64);
                _ = try r.take(16);
                try r.end();
                if (session_id == 0) return error.CorruptRecord;
            },
            3 => { // legacy close_session (retired; skip-decode for old WAL compatibility)
                _ = try r.int(u64);
                try r.end();
            },
            4 => { // put_schema
                const kind = try r.blob();
                const fp = (try r.take(32))[0..32].*;
                const bytes = try r.blob();
                try r.end();
                const kind_copy = try self.allocator.dupe(u8, kind);
                errdefer self.allocator.free(kind_copy);
                const bytes_copy = try self.allocator.dupe(u8, bytes);
                errdefer self.allocator.free(bytes_copy);
                try self.schemas.ensureUnusedCapacity(self.allocator, 1);
                if (self.schemas.fetchRemove(kind)) |old| {
                    var rec = old.value;
                    rec.deinit(self.allocator);
                }
                self.schemas.putAssumeCapacity(kind_copy, .{
                    .kind = kind_copy,
                    .fingerprint = fp,
                    .schema_bytes = bytes_copy,
                    .revision = index,
                });
            },
            5 => { // put_placement
                const shard_id = try r.int(u64);
                const kind = try r.blob();
                const range_first = try r.int(u64);
                const range_last = try r.int(u64);
                const epoch = try r.int(u64);
                const count = try r.count(8);
                if (shard_id == 0 or count == 0 or range_first > range_last) return error.InvalidPlacement;
                const voters = try self.allocator.alloc(t.NodeId, count);
                errdefer self.allocator.free(voters);
                for (voters) |*v| v.* = try r.int(u64);
                try r.end();
                // Ignore stale placement epochs.
                if (self.placements.get(shard_id)) |existing| {
                    if (epoch < existing.epoch) {
                        self.allocator.free(voters);
                        return;
                    }
                }
                const kind_copy = try self.allocator.dupe(u8, kind);
                errdefer self.allocator.free(kind_copy);
                const gop = try self.placements.getOrPut(self.allocator, shard_id);
                if (gop.found_existing) gop.value_ptr.deinit(self.allocator);
                gop.value_ptr.* = .{
                    .shard_id = shard_id,
                    .kind = kind_copy,
                    .range_first = range_first,
                    .range_last = range_last,
                    .voters = voters,
                    .epoch = epoch,
                };
                self.topology_epoch += 1;
                if (shard_id >= self.next_shard_id) self.next_shard_id = shard_id +| 1;
            },
            6 => { // remove_placement
                const shard_id = try r.int(u64);
                const epoch = try r.int(u64);
                try r.end();
                if (self.placements.get(shard_id)) |existing| {
                    if (epoch >= existing.epoch) {
                        if (self.placements.fetchRemove(shard_id)) |kv| {
                            var p = kv.value;
                            p.deinit(self.allocator);
                        }
                        _ = self.shard_owners.remove(shard_id);
                        self.topology_epoch += 1;
                    }
                }
            },
            7 => { // ingest_session
                const id = (try r.take(16))[0..16].*;
                const epoch = try r.int(u64);
                const phase_raw = try r.int(u8);
                const phase = std.enums.fromInt(IngestPhase, phase_raw) orelse return error.CorruptRecord;
                const pages = try r.int(u64);
                const total_items = try r.int(u64);
                const succeeded = try r.int(u64);
                const chain = (try r.take(32))[0..32].*;
                const last_version = try r.int(u64);
                const owner_client_hash = (try r.take(32))[0..32].*;
                const has_owner = (try r.int(u8)) != 0;
                try r.end();
                var should_apply = true;
                if (self.ingest_sessions.get(id)) |existing| {
                    // Terminal ingest phases (`.committed` / `.aborted`) are immutable in
                    // Meta-Raft so delayed or replayed replications can never clobber a sealed session (`ZS-370`).
                    if (existing.phase != .open) should_apply = false;
                    if (phase == .open and pages < existing.pages) should_apply = false;
                }
                if (should_apply) {
                    try self.ingest_sessions.put(self.allocator, id, .{
                        .id = id,
                        .epoch = epoch,
                        .phase = phase,
                        .pages = pages,
                        .total_items = total_items,
                        .succeeded = succeeded,
                        .chain = chain,
                        .last_version = last_version,
                        .owner_client_hash = owner_client_hash,
                        .has_owner = has_owner,
                        .updated_index = index,
                    });
                    pruneTerminalMap(self.allocator, &self.ingest_sessions, id, isTerminalIngestSession, ingestSessionKey);
                }
            },
            12 => { // set_meta_membership
                const nv = try r.count(8);
                const voters = try self.allocator.alloc(t.NodeId, nv);
                errdefer self.allocator.free(voters);
                for (voters) |*v| v.* = try r.int(u64);
                const nl = try r.count(8);
                const learners = try self.allocator.alloc(t.NodeId, nl);
                errdefer self.allocator.free(learners);
                for (learners) |*l| l.* = try r.int(u64);
                try r.end();
                if (self.meta_voters.len != 0) self.allocator.free(self.meta_voters);
                if (self.meta_learners.len != 0) self.allocator.free(self.meta_learners);
                self.meta_voters = voters;
                self.meta_learners = learners;
                self.has_meta_membership = true;
                self.topology_epoch += 1;
            },
            else => unreachable,
        }
    }

    fn applyControlTaskEntry(self: *MetaState, tag: u8, r: *codec.Reader) !void {
        switch (tag) {
            8 => { // put_schema_task (atomic cross-node `.occupied` mutex + terminal immutability)
                var rec = SchemaTaskRecord{
                    .id = (try r.take(16))[0..16].*,
                    .request_digest = (try r.take(32))[0..32].*,
                    .decision = try r.int(u8),
                    .epoch = try r.int(u64),
                    .phase = try r.int(u8),
                    .cut_index = try r.int(u64),
                    .cut_visible = try r.int(u64),
                    .has_closed = (try r.int(u8)) != 0,
                    .closed_index = try r.int(u64),
                    .closed_visible = try r.int(u64),
                    .has_activated = (try r.int(u8)) != 0,
                    .activated_index = try r.int(u64),
                    .activated_visible = try r.int(u64),
                };
                var pending_def: []const u8 = "";
                if (r.at < r.bytes.len) {
                    rec.owner_node = try r.int(u64);
                    rec.owner_boot = (try r.take(16))[0..16].*;
                }
                if (r.at < r.bytes.len) {
                    pending_def = try r.blob();
                }
                try r.end();
                const is_non_terminal = (rec.phase == 0 or rec.phase == 1 or rec.phase == 3); // preparing | closed | activated
                var blocked = false;
                if (self.schema_tasks.get(rec.id)) |cur| {
                    // Terminal schema phases (`aborted = 2`, `checkpointed = 4`) are immutable.
                    // Once `.closed` (1) or `.activated` (3) commits, rollback/cancel/regression is forbidden.
                    if (cur.phase == 2 or cur.phase == 4) {
                        blocked = true;
                    } else if ((cur.phase == 1 or cur.phase == 3) and (rec.phase == 0 or rec.phase == 2)) {
                        blocked = true;
                    } else if (cur.phase == 3 and rec.phase == 1) {
                        blocked = true;
                    } else if (is_non_terminal and !sameNonTerminalOwner(cur.owner_node, cur.owner_boot, rec.owner_node, rec.owner_boot)) {
                        blocked = true;
                    }
                    if (!blocked and rec.owner_node == 0 and std.mem.allEqual(u8, &rec.owner_boot, 0)) {
                        rec.owner_node = cur.owner_node;
                        rec.owner_boot = cur.owner_boot;
                    }
                } else if (is_non_terminal) {
                    if (self.hasActiveControlPlaneTask()) blocked = true;
                }
                if (!blocked) {
                    const staged_pending: ?[]u8 = if (rec.phase == 1 and pending_def.len != 0)
                        try self.allocator.dupe(u8, pending_def)
                    else
                        null;
                    errdefer if (staged_pending) |sp| self.allocator.free(sp);
                    try self.schema_tasks.put(self.allocator, rec.id, rec);
                    if (staged_pending) |sp| {
                        if (self.pending_schema_def_bytes.len != 0) self.allocator.free(self.pending_schema_def_bytes);
                        self.pending_schema_def_bytes = sp;
                        self.pending_schema_task_id = rec.id;
                    } else if ((rec.phase == 2 or rec.phase == 4) and std.mem.eql(u8, &self.pending_schema_task_id, &rec.id)) {
                        if (self.pending_schema_def_bytes.len != 0) {
                            self.allocator.free(self.pending_schema_def_bytes);
                            self.pending_schema_def_bytes = &.{};
                        }
                        self.pending_schema_task_id = @splat(0);
                    }
                    pruneTerminalMap(self.allocator, &self.schema_tasks, rec.id, isTerminalSchemaTask, schemaTaskKey);
                }
            },
            9 => { // put_layout_task (atomic cross-node `.occupied` mutex!)
                var rec = LayoutTaskRecord{
                    .id = (try r.take(16))[0..16].*,
                    .request_digest = (try r.take(32))[0..32].*,
                    .decision = try r.int(u8),
                    .phase = try r.int(u8),
                    .started = try r.int(u64),
                    .activated = try r.int(u64),
                    .completed = try r.int(u64),
                    .owner_node = try r.int(u64),
                    .owner_boot = (try r.take(16))[0..16].*,
                    .expected_epoch = try r.int(u64),
                    .cutover_committed = (try r.int(u8)) != 0,
                };
                try r.end();
                const is_non_terminal = (rec.phase == 0 or rec.phase == 1); // preparing | finishing
                var blocked = false;
                if (self.layout_tasks.get(rec.id)) |cur| {
                    // Preserve atomic `cutover_committed` proof and forbid cancelling post-cutover tasks.
                    if (cur.cutover_committed) {
                        rec.cutover_committed = true;
                        if (rec.phase == 3) blocked = true;
                    }
                    // Terminal layout phases (`completed = 2`, `cancelled = 3`) are immutable,
                    // `.finishing` cannot regress to `.preparing`, and a racing `cancel_layout`
                    // from `.preparing` (`activated == 0`) cannot cancel `.finishing`.
                    if (cur.phase == 2 or cur.phase == 3) {
                        blocked = true;
                    } else if (cur.phase == 1 and rec.phase == 0) {
                        blocked = true;
                    } else if (cur.phase == 1 and rec.phase == 3 and rec.activated == 0) {
                        blocked = true;
                    } else if (is_non_terminal and !sameNonTerminalOwner(cur.owner_node, cur.owner_boot, rec.owner_node, rec.owner_boot)) {
                        blocked = true;
                    }
                } else if (is_non_terminal) {
                    if (self.hasActiveControlPlaneTask()) blocked = true;
                }
                if (!blocked) {
                    try self.layout_tasks.put(self.allocator, rec.id, rec);
                    pruneTerminalMap(self.allocator, &self.layout_tasks, rec.id, isTerminalLayoutTask, completedStartedKey);
                }
            },
            10 => { // put_membership_task (atomic cross-node `.occupied` mutex + terminal immutability)
                var rec = MembershipTaskRecord{
                    .id = (try r.take(16))[0..16].*,
                    .request_digest = (try r.take(32))[0..32].*,
                    .decision = try r.int(u8),
                    .started = try r.int(u64),
                    .completed = try r.int(u64),
                };
                if (r.at < r.bytes.len) {
                    rec.owner_node = try r.int(u64);
                    rec.owner_boot = (try r.take(16))[0..16].*;
                }
                try r.end();
                const is_non_terminal = (rec.completed == 0);
                var blocked = false;
                if (self.membership_tasks.get(rec.id)) |cur| {
                    if (cur.completed != 0) {
                        blocked = true;
                    } else if (is_non_terminal and !sameNonTerminalOwner(cur.owner_node, cur.owner_boot, rec.owner_node, rec.owner_boot)) {
                        blocked = true;
                    } else if (rec.owner_node == 0 and std.mem.allEqual(u8, &rec.owner_boot, 0)) {
                        rec.owner_node = cur.owner_node;
                        rec.owner_boot = cur.owner_boot;
                    }
                } else if (is_non_terminal) {
                    if (self.hasActiveControlPlaneTask()) blocked = true;
                }
                if (!blocked) {
                    try self.membership_tasks.put(self.allocator, rec.id, rec);
                    pruneTerminalMap(self.allocator, &self.membership_tasks, rec.id, isTerminalMembershipTask, completedStartedKey);
                }
            },
            11 => { // put_owner_task (atomic per-scope cross-node `.occupied` mutex + terminal immutability)
                var rec = OwnerTaskRecord{
                    .id = (try r.take(16))[0..16].*,
                    .scope = try r.int(u64),
                    .request_digest = (try r.take(32))[0..32].*,
                    .decision = try r.int(u8),
                    .phase = try r.int(u8),
                    .owner = try r.int(u64),
                    .started = try r.int(u64),
                    .completed = try r.int(u64),
                };
                if (r.at < r.bytes.len) {
                    rec.owner_node = try r.int(u64);
                    rec.owner_boot = (try r.take(16))[0..16].*;
                }
                try r.end();
                const is_non_terminal = (rec.phase == 0);
                var blocked = false;
                if (self.owner_tasks.get(rec.id)) |cur| {
                    if (cur.phase != 0) {
                        blocked = true;
                    } else if (is_non_terminal and !sameNonTerminalOwner(cur.owner_node, cur.owner_boot, rec.owner_node, rec.owner_boot)) {
                        blocked = true;
                    } else if (rec.owner_node == 0 and std.mem.allEqual(u8, &rec.owner_boot, 0)) {
                        rec.owner_node = cur.owner_node;
                        rec.owner_boot = cur.owner_boot;
                    }
                } else if (is_non_terminal) {
                    var tit = self.owner_tasks.valueIterator();
                    while (tit.next()) |tr| {
                        if (tr.scope == rec.scope and tr.phase == 0) {
                            blocked = true;
                            break;
                        }
                    }
                }
                if (!blocked) {
                    const update_owner = (rec.owner != 0 and rec.phase == 1);
                    try self.owner_tasks.ensureUnusedCapacity(self.allocator, 1);
                    if (update_owner) try self.shard_owners.ensureUnusedCapacity(self.allocator, 1);
                    self.owner_tasks.putAssumeCapacity(rec.id, rec);
                    if (update_owner) { // completed
                        self.shard_owners.putAssumeCapacity(rec.scope, rec.owner);
                    }
                    pruneTerminalMap(self.allocator, &self.owner_tasks, rec.id, isTerminalOwnerTask, completedStartedKey);
                }
            },
            else => unreachable,
        }
    }

    fn applyTopologyEntry(self: *MetaState, tag: u8, r: *codec.Reader) !void {
        switch (tag) {
            13 => { // transition_topology (atomic single-entry split/merge/re-partition)
                const has_exp = try r.int(u8);
                if (has_exp > 1) return error.CorruptRecord;
                const expected_epoch: ?u64 = if (has_exp == 1) try r.int(u64) else null;
                const has_tid = try r.int(u8);
                if (has_tid > 1) return error.CorruptRecord;
                const task_id: ?[16]u8 = if (has_tid == 1) (try r.take(16))[0..16].* else null;

                const remove_count = try r.count(8);
                const remove_shards = try self.allocator.alloc(u64, remove_count);
                defer self.allocator.free(remove_shards);
                for (remove_shards) |*sid| sid.* = try r.int(u64);

                // Minimum bytes per PlacementSpec: 8B id + 4B kind len + 8B first + 8B last + 8B epoch + 4B voter count.
                const add_count = try r.count(40);
                if (remove_count == 0 and add_count == 0) return error.InvalidPlacement;

                const ParsedAdd = struct {
                    shard_id: u64,
                    kind: []const u8,
                    range_first: u64,
                    range_last: u64,
                    epoch: u64,
                    voters: []t.NodeId,
                };
                const parsed_adds = try self.allocator.alloc(ParsedAdd, add_count);
                var parsed_len: usize = 0;
                defer {
                    for (parsed_adds[0..parsed_len]) |pa| self.allocator.free(pa.voters);
                    self.allocator.free(parsed_adds);
                }
                for (0..add_count) |i| {
                    const sid = try r.int(u64);
                    const kind = try r.blob();
                    const rf = try r.int(u64);
                    const rl = try r.int(u64);
                    const ep = try r.int(u64);
                    const vc = try r.count(8);
                    if (sid == 0 or kind.len == 0 or vc == 0 or rf > rl) return error.InvalidPlacement;
                    const voters = try self.allocator.alloc(t.NodeId, vc);
                    errdefer self.allocator.free(voters);
                    for (voters) |*v| v.* = try r.int(u64);
                    if (!hasValidSortedVoters(voters)) return error.InvalidPlacement;
                    parsed_adds[i] = .{
                        .shard_id = sid,
                        .kind = kind,
                        .range_first = rf,
                        .range_last = rl,
                        .epoch = ep,
                        .voters = voters,
                    };
                    parsed_len = i + 1;
                }
                try r.end();

                if (!hasUniqueNonZeroIds(remove_shards)) return error.InvalidPlacement;
                for (parsed_adds, 0..) |pa, i| {
                    if (hasId(remove_shards, pa.shard_id)) return error.InvalidPlacement;
                    for (parsed_adds[0..i]) |prev| if (prev.shard_id == pa.shard_id) return error.InvalidPlacement;
                }

                // State-dependent guards (CAS mismatch, missing source shard, colliding
                // surviving shard, or non-contiguous resulting key coverage) are deterministic
                // no-ops that advance `applied_index`/`applied_term` without stalling Meta-Raft.
                var valid = true;
                if (expected_epoch) |exp| {
                    if (exp != self.topology_epoch) valid = false;
                }
                if (valid) {
                    if (task_id) |tid| {
                        if (self.layout_tasks.get(tid)) |tr| {
                            if (tr.phase == 3 or tr.cutover_committed) valid = false;
                        }
                    }
                }
                if (valid) {
                    for (remove_shards) |rid| {
                        if (!self.placements.contains(rid)) {
                            valid = false;
                            break;
                        }
                    }
                }
                if (valid) {
                    for (parsed_adds) |pa| {
                        if (self.placements.contains(pa.shard_id)) {
                            valid = false;
                            break;
                        }
                    }
                }
                if (valid) {
                    var affected_kinds: std.ArrayList([]const u8) = .empty;
                    defer affected_kinds.deinit(self.allocator);
                    for (remove_shards) |rid| {
                        const k = self.placements.get(rid).?.kind;
                        if (!hasKind(affected_kinds.items, k)) try affected_kinds.append(self.allocator, k);
                    }
                    for (parsed_adds) |pa| {
                        if (!hasKind(affected_kinds.items, pa.kind)) try affected_kinds.append(self.allocator, pa.kind);
                    }

                    var ranges: std.ArrayList(KeyRange) = .empty;
                    defer ranges.deinit(self.allocator);
                    for (affected_kinds.items) |kind| {
                        ranges.clearRetainingCapacity();
                        var pit = self.placements.valueIterator();
                        while (pit.next()) |p| {
                            if (!std.mem.eql(u8, p.kind, kind)) continue;
                            if (hasId(remove_shards, p.shard_id)) continue;
                            try ranges.append(self.allocator, .{ .first = p.range_first, .last = p.range_last });
                        }
                        for (parsed_adds) |pa| {
                            if (!std.mem.eql(u8, pa.kind, kind)) continue;
                            try ranges.append(self.allocator, .{ .first = pa.range_first, .last = pa.range_last });
                        }
                        if (!isExactFullCoverage(ranges.items)) {
                            valid = false;
                            break;
                        }
                    }
                }

                if (valid) {
                    const staged = try self.allocator.alloc(ShardPlacement, parsed_adds.len);
                    var staged_len: usize = 0;
                    var committed = false;
                    defer {
                        if (!committed) {
                            for (staged[0..staged_len]) |sp| self.allocator.free(sp.kind);
                        }
                        self.allocator.free(staged);
                    }
                    for (parsed_adds, 0..) |pa, i| {
                        const kind_copy = try self.allocator.dupe(u8, pa.kind);
                        staged[i] = .{
                            .shard_id = pa.shard_id,
                            .kind = kind_copy,
                            .range_first = pa.range_first,
                            .range_last = pa.range_last,
                            .voters = pa.voters,
                            .epoch = pa.epoch,
                        };
                        staged_len = i + 1;
                    }
                    try self.placements.ensureUnusedCapacity(self.allocator, @intCast(staged.len));

                    // Infallible commit point: transfer ownership of `voters` and swap atomically.
                    committed = true;
                    parsed_len = 0;
                    for (remove_shards) |rid| {
                        if (self.placements.fetchRemove(rid)) |kv| {
                            var old = kv.value;
                            old.deinit(self.allocator);
                        }
                        _ = self.shard_owners.remove(rid);
                    }
                    for (staged) |sp| {
                        _ = self.shard_owners.remove(sp.shard_id);
                        self.placements.putAssumeCapacity(sp.shard_id, sp);
                        if (sp.shard_id >= self.next_shard_id) self.next_shard_id = sp.shard_id +| 1;
                    }
                    self.topology_epoch += 1;
                    if (task_id) |tid| {
                        if (self.layout_tasks.getPtr(tid)) |tr| {
                            tr.cutover_committed = true;
                        }
                    }
                }
            },
            14 => { // fence_topology_epoch (linearizable epoch-bump CAS for ambiguous cutover fencing)
                const expected_epoch = try r.int(u64);
                try r.end();
                if (self.topology_epoch == expected_epoch) {
                    self.topology_epoch += 1;
                }
            },
            else => unreachable,
        }
    }

    fn applyBackupRestoreTaskEntry(self: *MetaState, tag: u8, r: *codec.Reader) !void {
        switch (tag) {
            15 => { // put_backup_task (atomic cross-node `.occupied` mutex!)
                const id = (try r.take(16))[0..16].*;
                const req_digest = (try r.take(32))[0..32].*;
                const decision = try r.int(u8);
                const phase = try r.int(u8);
                const backup_ts = try r.int(u64);
                const shards = try r.int(u32);
                const total_blobs = try r.int(u64);
                const new_blobs = try r.int(u64);
                const reused_blobs = try r.int(u64);
                const total_bytes = try r.int(u64);
                const new_bytes = try r.int(u64);
                const started = try r.int(u64);
                const completed = try r.int(u64);
                const owner_node = try r.int(u64);
                const owner_boot = (try r.take(16))[0..16].*;
                const msg_raw = try r.blob();
                try r.end();

                const is_non_terminal = (decision == 0 and phase != 3 and phase != 4);
                var eff_owner_node = owner_node;
                var eff_owner_boot = owner_boot;
                var blocked = false;
                if (self.backup_tasks.get(id)) |cur| {
                    if (isTerminalBackupTask(cur)) {
                        blocked = true;
                    } else if (phase < cur.phase) {
                        blocked = true;
                    } else if (is_non_terminal and !sameNonTerminalOwner(cur.owner_node, cur.owner_boot, owner_node, owner_boot)) {
                        blocked = true;
                    } else if (eff_owner_node == 0 and std.mem.allEqual(u8, &eff_owner_boot, 0)) {
                        eff_owner_node = cur.owner_node;
                        eff_owner_boot = cur.owner_boot;
                    }
                } else if (is_non_terminal) {
                    if (self.hasActiveControlPlaneTask()) blocked = true;
                }
                if (!blocked) {
                    const msg = if (msg_raw.len != 0) try self.allocator.dupe(u8, msg_raw) else "";
                    errdefer if (msg.len != 0) self.allocator.free(msg);
                    const gop = try self.backup_tasks.getOrPut(self.allocator, id);
                    if (gop.found_existing) gop.value_ptr.deinit(self.allocator);
                    gop.value_ptr.* = .{
                        .id = id,
                        .request_digest = req_digest,
                        .decision = decision,
                        .phase = phase,
                        .backup_ts = backup_ts,
                        .shards = shards,
                        .total_blobs = total_blobs,
                        .new_blobs = new_blobs,
                        .reused_blobs = reused_blobs,
                        .total_bytes = total_bytes,
                        .new_bytes = new_bytes,
                        .started = started,
                        .completed = completed,
                        .owner_node = eff_owner_node,
                        .owner_boot = eff_owner_boot,
                        .message = msg,
                    };
                    pruneTerminalMap(self.allocator, &self.backup_tasks, id, isTerminalBackupTask, completedStartedKey);
                }
            },
            16 => { // put_restore_task (atomic cross-node `.occupied` mutex!)
                const id = (try r.take(16))[0..16].*;
                const req_digest = (try r.take(32))[0..32].*;
                const decision = try r.int(u8);
                const phase = try r.int(u8);
                const backup_id = (try r.take(16))[0..16].*;
                const backup_ts = try r.int(u64);
                const restored_shards = try r.int(u32);
                const restored_entities = try r.int(u64);
                const started = try r.int(u64);
                const completed = try r.int(u64);
                const owner_node = try r.int(u64);
                const owner_boot = (try r.take(16))[0..16].*;
                const msg_raw = try r.blob();
                var expected_epoch: u64 = 0;
                var cutover_committed = false;
                if (r.at < r.bytes.len) {
                    expected_epoch = try r.int(u64);
                    cutover_committed = (try r.int(u8)) != 0;
                }
                try r.end();

                const is_non_terminal = (decision == 0 and phase != 4 and phase != 5);
                var eff_owner_node = owner_node;
                var eff_owner_boot = owner_boot;
                var eff_expected_epoch = expected_epoch;
                var eff_cutover_committed = cutover_committed;
                var blocked = false;
                if (self.restore_tasks.get(id)) |cur| {
                    if (cur.cutover_committed) eff_cutover_committed = true;
                    if (eff_expected_epoch == 0) eff_expected_epoch = cur.expected_epoch;
                    if (isTerminalRestoreTask(cur)) {
                        blocked = true;
                    } else if (cur.cutover_committed and phase == 5) {
                        // Once `install_restored_topology` committed, orphan reconcilers MUST NOT mark `.failed`.
                        blocked = true;
                    } else if (phase < cur.phase) {
                        blocked = true;
                    } else if (is_non_terminal and !sameNonTerminalOwner(cur.owner_node, cur.owner_boot, owner_node, owner_boot)) {
                        blocked = true;
                    } else if (eff_owner_node == 0 and std.mem.allEqual(u8, &eff_owner_boot, 0)) {
                        eff_owner_node = cur.owner_node;
                        eff_owner_boot = cur.owner_boot;
                    }
                } else if (is_non_terminal) {
                    if (self.hasActiveControlPlaneTask()) blocked = true;
                }
                if (!blocked) {
                    const msg = if (msg_raw.len != 0) try self.allocator.dupe(u8, msg_raw) else "";
                    errdefer if (msg.len != 0) self.allocator.free(msg);
                    const gop = try self.restore_tasks.getOrPut(self.allocator, id);
                    if (gop.found_existing) gop.value_ptr.deinit(self.allocator);
                    gop.value_ptr.* = .{
                        .id = id,
                        .request_digest = req_digest,
                        .decision = decision,
                        .phase = phase,
                        .backup_id = backup_id,
                        .backup_ts = backup_ts,
                        .restored_shards = restored_shards,
                        .restored_entities = restored_entities,
                        .started = started,
                        .completed = completed,
                        .owner_node = eff_owner_node,
                        .owner_boot = eff_owner_boot,
                        .message = msg,
                        .expected_epoch = eff_expected_epoch,
                        .cutover_committed = eff_cutover_committed,
                    };
                    if (decision == 0 and phase == 4) {
                        self.restore_cutover_fenced = false;
                    } else if ((decision == 0 and phase == 3) or (phase == 5 and std.mem.startsWith(u8, msg_raw, "cutover_fenced"))) {
                        self.restore_cutover_fenced = true;
                    }
                    pruneTerminalMap(self.allocator, &self.restore_tasks, id, isTerminalRestoreTask, completedStartedKey);
                }
            },
            else => unreachable,
        }
    }

    fn applyInstallRestoredTopologyEntry(self: *MetaState, index: u64, r: *codec.Reader) !void {
        switch (@as(u8, 17)) {
            17 => { // install_restored_topology (atomic restore placement upsert + retired shard/schema cleanup)
                const rm_count = try r.count(8);
                const remove_shards = try self.allocator.alloc(u64, rm_count);
                defer self.allocator.free(remove_shards);
                for (remove_shards) |*sid| sid.* = try r.int(u64);

                const up_count = try r.count(40);
                const ParsedUpsert = struct {
                    shard_id: u64,
                    kind: []const u8,
                    range_first: u64,
                    range_last: u64,
                    epoch: u64,
                    voters: []t.NodeId,
                };
                const parsed_ups = try self.allocator.alloc(ParsedUpsert, up_count);
                var parsed_len: usize = 0;
                defer {
                    for (parsed_ups[0..parsed_len]) |pa| self.allocator.free(pa.voters);
                    self.allocator.free(parsed_ups);
                }
                for (0..up_count) |i| {
                    const sid = try r.int(u64);
                    const kind = try r.blob();
                    const rf = try r.int(u64);
                    const rl = try r.int(u64);
                    const ep = try r.int(u64);
                    const vc = try r.count(8);
                    if (sid == 0 or kind.len == 0 or vc == 0 or rf > rl) return error.InvalidPlacement;
                    const voters = try self.allocator.alloc(t.NodeId, vc);
                    errdefer self.allocator.free(voters);
                    for (voters) |*v| v.* = try r.int(u64);
                    if (!hasValidSortedVoters(voters)) return error.InvalidPlacement;
                    parsed_ups[i] = .{
                        .shard_id = sid,
                        .kind = kind,
                        .range_first = rf,
                        .range_last = rl,
                        .epoch = ep,
                        .voters = voters,
                    };
                    parsed_len = i + 1;
                }

                const rs_count = try r.count(4);
                const remove_schemas = try self.allocator.alloc([]const u8, rs_count);
                defer self.allocator.free(remove_schemas);
                for (remove_schemas) |*sk| {
                    sk.* = try r.blob();
                    if (sk.*.len == 0) return error.InvalidPlacement;
                }
                var upsert_schemas: []SchemaUpsertSpec = &.{};
                defer if (upsert_schemas.len != 0) self.allocator.free(upsert_schemas);
                var expected_epoch: ?u64 = null;
                var task_id: ?[16]u8 = null;
                if (r.at < r.bytes.len) {
                    const us_count = try r.count(40);
                    if (us_count != 0) {
                        upsert_schemas = try self.allocator.alloc(SchemaUpsertSpec, us_count);
                        for (upsert_schemas, 0..) |*us, i| {
                            const sk = try r.blob();
                            const fp = (try r.take(32))[0..32].*;
                            const sb = try r.blob();
                            if (sk.len == 0 or sb.len == 0) return error.InvalidPlacement;
                            if (hasKind(remove_schemas, sk)) return error.InvalidPlacement;
                            for (upsert_schemas[0..i]) |prev| if (std.mem.eql(u8, prev.kind, sk)) return error.InvalidPlacement;
                            us.* = .{ .kind = sk, .fingerprint = fp, .schema_bytes = sb };
                        }
                    }
                    if (r.at < r.bytes.len) {
                        const has_exp = try r.int(u8);
                        if (has_exp > 1) return error.CorruptRecord;
                        if (has_exp == 1) expected_epoch = try r.int(u64);
                        const has_tid = try r.int(u8);
                        if (has_tid > 1) return error.CorruptRecord;
                        if (has_tid == 1) task_id = (try r.take(16))[0..16].*;
                    }
                }
                try r.end();

                if (!hasUniqueNonZeroIds(remove_shards)) return error.InvalidPlacement;
                for (parsed_ups, 0..) |pa, i| {
                    if (hasId(remove_shards, pa.shard_id)) return error.InvalidPlacement;
                    for (parsed_ups[0..i]) |prev| if (prev.shard_id == pa.shard_id) return error.InvalidPlacement;
                }

                // State-dependent guards (epoch/task fencing + exact [0..maxInt(u64)] coverage):
                // deterministic no-ops that advance `applied_index`/`applied_term` without stalling Meta-Raft.
                var valid = true;
                if (expected_epoch) |exp| {
                    if (exp != self.topology_epoch) valid = false;
                }
                if (valid) {
                    if (task_id) |tid| {
                        if (self.restore_tasks.get(tid)) |tr| {
                            if (isTerminalRestoreTask(tr) or tr.cutover_committed) valid = false;
                        } else {
                            valid = false;
                        }
                    }
                }
                if (valid) {
                    var affected_kinds: std.ArrayList([]const u8) = .empty;
                    defer affected_kinds.deinit(self.allocator);
                    for (remove_shards) |rid| {
                        if (self.placements.get(rid)) |op| {
                            if (!hasKind(affected_kinds.items, op.kind)) try affected_kinds.append(self.allocator, op.kind);
                        }
                    }
                    for (parsed_ups) |pa| {
                        if (self.placements.get(pa.shard_id)) |op| {
                            if (!hasKind(affected_kinds.items, op.kind)) try affected_kinds.append(self.allocator, op.kind);
                        }
                        if (!hasKind(affected_kinds.items, pa.kind)) try affected_kinds.append(self.allocator, pa.kind);
                    }

                    var ranges: std.ArrayList(KeyRange) = .empty;
                    defer ranges.deinit(self.allocator);
                    for (affected_kinds.items) |kind| {
                        ranges.clearRetainingCapacity();
                        var pit = self.placements.valueIterator();
                        while (pit.next()) |p| {
                            if (!std.mem.eql(u8, p.kind, kind)) continue;
                            if (hasId(remove_shards, p.shard_id)) continue;
                            var replaced = false;
                            for (parsed_ups) |pa| if (pa.shard_id == p.shard_id) {
                                replaced = true;
                                break;
                            };
                            if (replaced) continue;
                            try ranges.append(self.allocator, .{ .first = p.range_first, .last = p.range_last });
                        }
                        for (parsed_ups) |pa| {
                            if (!std.mem.eql(u8, pa.kind, kind)) continue;
                            try ranges.append(self.allocator, .{ .first = pa.range_first, .last = pa.range_last });
                        }
                        if (ranges.items.len > 0 and !isExactFullCoverage(ranges.items)) {
                            valid = false;
                            break;
                        }
                    }
                }

                if (valid) {
                    const staged = try self.allocator.alloc(ShardPlacement, parsed_ups.len);
                    var staged_len: usize = 0;
                    var committed = false;
                    defer {
                        if (!committed) {
                            for (staged[0..staged_len]) |sp| self.allocator.free(sp.kind);
                        }
                        self.allocator.free(staged);
                    }
                    for (parsed_ups, 0..) |pa, i| {
                        const kind_copy = try self.allocator.dupe(u8, pa.kind);
                        staged[i] = .{
                            .shard_id = pa.shard_id,
                            .kind = kind_copy,
                            .range_first = pa.range_first,
                            .range_last = pa.range_last,
                            .voters = pa.voters,
                            .epoch = pa.epoch,
                        };
                        staged_len = i + 1;
                    }
                    const staged_schemas = try self.allocator.alloc(SchemaRecord, upsert_schemas.len);
                    var staged_schemas_len: usize = 0;
                    defer {
                        if (!committed) {
                            for (staged_schemas[0..staged_schemas_len]) |*ss| ss.deinit(self.allocator);
                        }
                        self.allocator.free(staged_schemas);
                    }
                    for (upsert_schemas, 0..) |us, i| {
                        const sk_copy = try self.allocator.dupe(u8, us.kind);
                        errdefer self.allocator.free(sk_copy);
                        const sb_copy = try self.allocator.dupe(u8, us.schema_bytes);
                        staged_schemas[i] = .{
                            .kind = sk_copy,
                            .fingerprint = us.fingerprint,
                            .schema_bytes = sb_copy,
                            .revision = index,
                        };
                        staged_schemas_len = i + 1;
                    }
                    try self.placements.ensureUnusedCapacity(self.allocator, @intCast(staged.len));
                    try self.schemas.ensureUnusedCapacity(self.allocator, @intCast(staged_schemas.len));

                    // Infallible atomic commit of placements + schemas.
                    committed = true;
                    parsed_len = 0;
                    for (remove_shards) |rid| {
                        if (self.placements.fetchRemove(rid)) |kv| {
                            var old = kv.value;
                            old.deinit(self.allocator);
                        }
                        _ = self.shard_owners.remove(rid);
                    }
                    for (staged) |sp| {
                        if (self.placements.fetchRemove(sp.shard_id)) |kv| {
                            var old = kv.value;
                            old.deinit(self.allocator);
                        }
                        _ = self.shard_owners.remove(sp.shard_id);
                        self.placements.putAssumeCapacity(sp.shard_id, sp);
                        if (sp.shard_id >= self.next_shard_id) self.next_shard_id = sp.shard_id +| 1;
                    }
                    for (remove_schemas) |sk| {
                        if (self.schemas.fetchRemove(sk)) |kv| {
                            var rec = kv.value;
                            rec.deinit(self.allocator);
                        }
                    }
                    for (staged_schemas) |ss| {
                        if (self.schemas.fetchRemove(ss.kind)) |kv| {
                            var old = kv.value;
                            old.deinit(self.allocator);
                        }
                        self.schemas.putAssumeCapacity(ss.kind, ss);
                    }
                    self.topology_epoch += 1;
                    if (task_id) |tid| {
                        if (self.restore_tasks.getPtr(tid)) |tr| {
                            tr.cutover_committed = true;
                        }
                    }
                }
            },
            else => unreachable,
        }
    }

    fn applyKeyringOrByQueryEntry(self: *MetaState, tag: u8, r: *codec.Reader) !void {
        switch (tag) {
            18 => { // set_encryption_keyring
                const rev = try r.int(u64);
                const wk = try r.blob();
                try r.end();
                if (rev > self.keyring_revision and wk.len != 0) {
                    const owned = try self.allocator.dupe(u8, wk);
                    if (self.wrapped_keyring.len != 0) self.allocator.free(self.wrapped_keyring);
                    self.wrapped_keyring = owned;
                    self.keyring_revision = rev;
                }
            },
            19 => { // put_by_query_task
                const id = (try r.take(16))[0..16].*;
                const req_digest = (try r.take(32))[0..32].*;
                const op_kind = try r.int(u8);
                const decision = try r.int(u8);
                const phase = try r.int(u8);
                const conflicts_policy = try r.int(u8);
                var cancel_req = (try r.int(u8)) != 0;
                const snapshot_hlc = try r.int(u64);
                const last_wv = try r.int(u64);
                const matched = try r.int(u64);
                const succeeded = try r.int(u64);
                const version_conflicts = try r.int(u64);
                const batches = try r.int(u64);
                const started = try r.int(u64);
                const completed = try r.int(u64);
                const owner_node = try r.int(u64);
                const owner_boot = (try r.take(16))[0..16].*;
                const coord_token = (try r.take(16))[0..16].*;
                const nk = try r.count(4);
                const raw_kinds = try self.allocator.alloc([]const u8, nk);
                defer self.allocator.free(raw_kinds);
                for (raw_kinds) |*k| k.* = try r.blob();
                const msg_raw = try r.blob();
                try r.end();

                const msg = if (msg_raw.len != 0) try self.allocator.dupe(u8, msg_raw) else "";
                errdefer if (msg.len != 0) self.allocator.free(msg);
                const owned_kinds = try cloneKindsSlice(self.allocator, raw_kinds);
                errdefer freeOwnedKinds(self.allocator, owned_kinds);

                const is_terminal_update = (decision != 0 or phase >= 2);
                if (self.by_query_tasks.getPtr(id)) |existing| {
                    const same_identity = std.mem.eql(u8, &existing.request_digest, &req_digest) and
                        existing.owner_node == owner_node and
                        std.mem.eql(u8, &existing.owner_boot, &owner_boot) and
                        std.mem.eql(u8, &existing.coord_token, &coord_token);
                    if (existing.isTerminal() or !same_identity) {
                        // Strict terminal immutability (`[C-2]`) & per-call `coord_token` CAS (`[C-1]`):
                        // never overwrite a terminal record or a record owned by another invocation.
                        freeOwnedKinds(self.allocator, owned_kinds);
                        if (msg.len != 0) self.allocator.free(msg);
                    } else {
                        cancel_req = cancel_req or existing.cancel_requested;
                        const eff_phase = @max(phase, existing.phase);
                        const eff_snap = if (snapshot_hlc != 0) snapshot_hlc else existing.snapshot_hlc;
                        const eff_wv = @max(last_wv, existing.last_write_version);
                        const eff_matched = @max(matched, existing.matched);
                        const eff_succeeded = @max(succeeded, existing.succeeded);
                        const eff_conflicts = @max(version_conflicts, existing.version_conflicts);
                        const eff_batches = @max(batches, existing.batches);
                        const final_kinds = if (owned_kinds.len != 0) blk_k: {
                            break :blk_k owned_kinds;
                        } else blk_k: {
                            const preserved = existing.kinds;
                            existing.kinds = &.{};
                            break :blk_k preserved;
                        };
                        existing.deinit(self.allocator);
                        existing.* = .{
                            .id = id,
                            .request_digest = req_digest,
                            .op_kind = op_kind,
                            .decision = decision,
                            .phase = eff_phase,
                            .conflicts_policy = conflicts_policy,
                            .cancel_requested = cancel_req,
                            .snapshot_hlc = eff_snap,
                            .last_write_version = eff_wv,
                            .matched = eff_matched,
                            .succeeded = eff_succeeded,
                            .version_conflicts = eff_conflicts,
                            .batches = eff_batches,
                            .started = started,
                            .completed = completed,
                            .owner_node = owner_node,
                            .owner_boot = owner_boot,
                            .coord_token = coord_token,
                            .kinds = final_kinds,
                            .message = msg,
                        };
                    }
                } else {
                    var active_count: usize = 0;
                    if (!is_terminal_update) {
                        var bq_it = self.by_query_tasks.valueIterator();
                        while (bq_it.next()) |tr| {
                            if (!tr.isTerminal()) active_count += 1;
                        }
                    }
                    if (!is_terminal_update and active_count >= 8) {
                        freeOwnedKinds(self.allocator, owned_kinds);
                        if (msg.len != 0) self.allocator.free(msg);
                    } else {
                        try self.by_query_tasks.put(self.allocator, id, .{
                            .id = id,
                            .request_digest = req_digest,
                            .op_kind = op_kind,
                            .decision = decision,
                            .phase = phase,
                            .conflicts_policy = conflicts_policy,
                            .cancel_requested = cancel_req,
                            .snapshot_hlc = snapshot_hlc,
                            .last_write_version = last_wv,
                            .matched = matched,
                            .succeeded = succeeded,
                            .version_conflicts = version_conflicts,
                            .batches = batches,
                            .started = started,
                            .completed = completed,
                            .owner_node = owner_node,
                            .owner_boot = owner_boot,
                            .coord_token = coord_token,
                            .kinds = owned_kinds,
                            .message = msg,
                        });
                    }
                }
                pruneTerminalMap(self.allocator, &self.by_query_tasks, id, isTerminalByQueryTask, completedStartedKey);
            },
            20 => { // cancel_by_query_task
                const id = (try r.take(16))[0..16].*;
                try r.end();
                if (self.by_query_tasks.getPtr(id)) |rec| {
                    if (!rec.isTerminal()) {
                        rec.cancel_requested = true;
                    }
                }
            },
            else => unreachable,
        }
    }

    fn applyCollectionEntry(self: *MetaState, tag: u8, r: *codec.Reader) !void {
        switch (tag) {
            21 => { // create_collection (atomic schema + full-coverage placements + monotonic next_shard_id)
                const kind = try r.blob();
                const fp = (try r.take(32))[0..32].*;
                const sbytes = try r.blob();
                const pcount = try r.count(36);
                if (kind.len == 0 or sbytes.len == 0 or pcount == 0) return error.InvalidPlacement;
                const ParsedColPlacement = struct {
                    shard_id: u64,
                    range_first: u64,
                    range_last: u64,
                    epoch: u64,
                    voters: []t.NodeId,
                };
                const parsed_p = try self.allocator.alloc(ParsedColPlacement, pcount);
                var parsed_len: usize = 0;
                defer {
                    for (parsed_p[0..parsed_len]) |pp| self.allocator.free(pp.voters);
                    self.allocator.free(parsed_p);
                }
                var ranges = try self.allocator.alloc(KeyRange, pcount);
                defer self.allocator.free(ranges);
                for (0..pcount) |i| {
                    const sid = try r.int(u64);
                    const rf = try r.int(u64);
                    const rl = try r.int(u64);
                    const ep = try r.int(u64);
                    const vc = try r.count(8);
                    if (sid == 0 or vc == 0 or rf > rl) return error.InvalidPlacement;
                    const voters = try self.allocator.alloc(t.NodeId, vc);
                    errdefer self.allocator.free(voters);
                    for (voters) |*v| v.* = try r.int(u64);
                    if (!hasValidSortedVoters(voters)) return error.InvalidPlacement;
                    for (parsed_p[0..i]) |prev| if (prev.shard_id == sid) return error.InvalidPlacement;
                    parsed_p[i] = .{ .shard_id = sid, .range_first = rf, .range_last = rl, .epoch = ep, .voters = voters };
                    ranges[i] = .{ .first = rf, .last = rl };
                    parsed_len = i + 1;
                }
                try r.end();

                var conflict = self.hasActiveControlPlaneTask() or self.schemas.contains(kind) or !isExactFullCoverage(ranges);
                if (!conflict) {
                    var pit = self.placements.valueIterator();
                    while (pit.next()) |p| {
                        if (std.mem.eql(u8, p.kind, kind)) {
                            conflict = true;
                            break;
                        }
                    }
                }
                if (!conflict) {
                    for (parsed_p) |pp| {
                        if (self.placements.contains(pp.shard_id)) {
                            conflict = true;
                            break;
                        }
                    }
                }
                if (!conflict) {
                    const sk_copy = try self.allocator.dupe(u8, kind);
                    errdefer self.allocator.free(sk_copy);
                    const sb_copy = try self.allocator.dupe(u8, sbytes);
                    errdefer self.allocator.free(sb_copy);

                    const staged = try self.allocator.alloc(ShardPlacement, parsed_p.len);
                    var staged_len: usize = 0;
                    var committed = false;
                    defer {
                        if (!committed) {
                            for (staged[0..staged_len]) |sp| self.allocator.free(sp.kind);
                        }
                        self.allocator.free(staged);
                    }
                    for (parsed_p, 0..) |pp, i| {
                        staged[i] = .{
                            .shard_id = pp.shard_id,
                            .kind = try self.allocator.dupe(u8, kind),
                            .range_first = pp.range_first,
                            .range_last = pp.range_last,
                            .voters = pp.voters,
                            .epoch = pp.epoch,
                        };
                        staged_len = i + 1;
                    }
                    try self.schemas.ensureUnusedCapacity(self.allocator, 1);
                    try self.placements.ensureUnusedCapacity(self.allocator, @intCast(staged.len));

                    committed = true;
                    parsed_len = 0;
                    self.schemas.putAssumeCapacity(sk_copy, .{
                        .kind = sk_copy,
                        .fingerprint = fp,
                        .schema_bytes = sb_copy,
                        .revision = 1,
                    });
                    for (staged) |sp| {
                        self.placements.putAssumeCapacity(sp.shard_id, sp);
                        if (sp.shard_id >= self.next_shard_id) self.next_shard_id = sp.shard_id +| 1;
                    }
                    self.topology_epoch += 1;
                }
            },
            22 => { // drop_collection (atomic schema + all placements removal)
                const kind = try r.blob();
                try r.end();
                if (kind.len == 0) return error.InvalidPlacement;
                if (!self.hasActiveControlPlaneTask()) {
                    // Collect all matching shard IDs BEFORE mutating `schemas` or `placements`
                    // so OOM leaves `MetaState` completely intact (`ZS-369`).
                    var rm_sids: std.ArrayList(u64) = .empty;
                    defer rm_sids.deinit(self.allocator);
                    var pit = self.placements.valueIterator();
                    while (pit.next()) |p| {
                        if (std.mem.eql(u8, p.kind, kind)) try rm_sids.append(self.allocator, p.shard_id);
                    }
                    var removed_any = false;
                    if (self.schemas.fetchRemove(kind)) |kv| {
                        var rec = kv.value;
                        rec.deinit(self.allocator);
                        removed_any = true;
                    }
                    for (rm_sids.items) |sid| {
                        if (self.placements.fetchRemove(sid)) |kv| {
                            var old = kv.value;
                            old.deinit(self.allocator);
                            removed_any = true;
                        }
                        _ = self.shard_owners.remove(sid);
                    }
                    if (removed_any) self.topology_epoch += 1;
                }
            },
            else => unreachable,
        }
    }

    /// Verify that all current placements for `kind` form an exact, non-overlapping,
    /// gap-free partition of `[0 .. std.math.maxInt(u64)]`.
    pub fn validateRangeCoverageForKind(self: *const MetaState, kind: []const u8) !void {
        var ranges: std.ArrayList(KeyRange) = .empty;
        defer ranges.deinit(self.allocator);
        var pit = self.placements.valueIterator();
        while (pit.next()) |p| {
            if (std.mem.eql(u8, p.kind, kind)) {
                try ranges.append(self.allocator, .{ .first = p.range_first, .last = p.range_last });
            }
        }
        if (!isExactFullCoverage(ranges.items)) return error.InvalidPlacement;
    }

    /// Validate a 1 -> 2 shard split plan against current placements and return the resolved ranges.
    pub fn validateSplitPlan(self: *const MetaState, plan: SplitPlan) !SplitResolved {
        if (plan.source_scope == 0 or plan.left_scope == 0 or plan.right_scope == 0) return error.InvalidLayoutRequest;
        if (plan.left_scope == plan.right_scope or plan.left_scope == plan.source_scope or plan.right_scope == plan.source_scope) return error.InvalidLayoutRequest;
        if (!hasValidSortedVoters(plan.left_voters) or !hasValidSortedVoters(plan.right_voters)) return error.InvalidLayoutRequest;

        const src = self.placements.get(plan.source_scope) orelse return error.UnknownSourceScope;
        if (self.placements.contains(plan.left_scope) or self.placements.contains(plan.right_scope)) return error.InvalidLayoutRequest;
        if (plan.split_key < src.range_first or plan.split_key >= src.range_last) return error.InvalidLayoutRequest;
        const next_epoch = std.math.add(u64, src.epoch, 1) catch return error.InvalidLayoutRequest;
        self.validateRangeCoverageForKind(src.kind) catch |err| switch (err) {
            error.InvalidPlacement => return error.IncompleteCoverage,
            else => return err,
        };

        return .{
            .kind = src.kind,
            .range_first = src.range_first,
            .range_last = src.range_last,
            .source_epoch = src.epoch,
            .left_first = src.range_first,
            .left_last = plan.split_key,
            .right_first = plan.split_key + 1,
            .right_last = src.range_last,
            .next_epoch = next_epoch,
        };
    }

    /// Validate a 2 -> 1 adjacent same-kind shard merge plan against current placements.
    pub fn validateMergePlan(self: *const MetaState, plan: MergePlan) !MergeResolved {
        if (plan.left_scope == 0 or plan.right_scope == 0 or plan.target_scope == 0) return error.InvalidLayoutRequest;
        if (plan.left_scope == plan.right_scope or plan.target_scope == plan.left_scope or plan.target_scope == plan.right_scope) return error.InvalidLayoutRequest;
        if (!hasValidSortedVoters(plan.target_voters)) return error.InvalidLayoutRequest;

        const left = self.placements.get(plan.left_scope) orelse return error.UnknownSourceScope;
        const right = self.placements.get(plan.right_scope) orelse return error.UnknownSourceScope;
        if (!std.mem.eql(u8, left.kind, right.kind)) return error.InvalidLayoutRequest;
        if (self.placements.contains(plan.target_scope)) return error.InvalidLayoutRequest;
        if (left.range_last == std.math.maxInt(u64) or left.range_last + 1 != right.range_first) return error.InvalidLayoutRequest;
        const next_epoch = std.math.add(u64, @max(left.epoch, right.epoch), 1) catch return error.InvalidLayoutRequest;
        self.validateRangeCoverageForKind(left.kind) catch |err| switch (err) {
            error.InvalidPlacement => return error.IncompleteCoverage,
            else => return err,
        };

        return .{
            .kind = left.kind,
            .range_first = left.range_first,
            .range_last = right.range_last,
            .left_epoch = left.epoch,
            .right_epoch = right.epoch,
            .next_epoch = next_epoch,
        };
    }

    /// Feed one placement into the canonical topology/route SHA-256 digest.
    pub fn updatePlacementDigest(h: *std.crypto.hash.sha2.Sha256, p: ShardPlacement) void {
        var num_buf: [32]u8 = undefined;
        std.mem.writeInt(u64, num_buf[0..8], p.shard_id, .little);
        std.mem.writeInt(u64, num_buf[8..16], p.epoch, .little);
        std.mem.writeInt(u64, num_buf[16..24], p.range_first, .little);
        std.mem.writeInt(u64, num_buf[24..32], p.range_last, .little);
        h.update(&num_buf);
        var klen: [4]u8 = undefined;
        std.mem.writeInt(u32, &klen, @intCast(p.kind.len), .little);
        h.update(&klen);
        h.update(p.kind);
        var vlen: [4]u8 = undefined;
        std.mem.writeInt(u32, &vlen, @intCast(p.voters.len), .little);
        h.update(&vlen);
        for (p.voters) |v| {
            var vb: [8]u8 = undefined;
            std.mem.writeInt(u64, &vb, v, .little);
            h.update(&vb);
        }
    }

    /// Compute the deterministic cluster-wide topology digest (matches domain-admin `get_routes.revision`).
    pub fn topologyDigest(self: *const MetaState, a: A) ![32]u8 {
        var list: std.ArrayList(ShardPlacement) = .empty;
        defer list.deinit(a);
        try list.ensureTotalCapacity(a, self.placements.count());
        var pit = self.placements.valueIterator();
        while (pit.next()) |p| list.appendAssumeCapacity(p.*);
        std.mem.sort(ShardPlacement, list.items, {}, struct {
            fn less(_: void, x: ShardPlacement, y: ShardPlacement) bool {
                const ko = std.mem.order(u8, x.kind, y.kind);
                if (ko != .eq) return ko == .lt;
                if (x.range_first != y.range_first) return x.range_first < y.range_first;
                return x.shard_id < y.shard_id;
            }
        }.less);
        var h = std.crypto.hash.sha2.Sha256.init(.{});
        h.update("burnish-routes-v1");
        for (list.items) |p| updatePlacementDigest(&h, p);
        return h.finalResult();
    }

    /// Resolve the owning shard for `(kind, key_hash)`.
    pub fn lookupShard(self: *const MetaState, kind: []const u8, key_hash: u64) ?ShardPlacement {
        var it = self.placements.valueIterator();
        while (it.next()) |p| {
            if (std.mem.eql(u8, p.kind, kind) and key_hash >= p.range_first and key_hash <= p.range_last) {
                return p.*;
            }
        }
        return null;
    }

    /// Returns whether `node_id` is one of the `RF` owner voters for `shard_id`.
    pub fn isShardOwner(self: *const MetaState, shard_id: u64, node_id: t.NodeId) bool {
        const p = self.placements.get(shard_id) orelse return false;
        return t.has(p.voters, node_id);
    }

    /// Encode deterministic binary snapshot for `Group 0` checkpoint & `SharedWal` truncation.
    pub fn encodeSnapshot(self: *const MetaState, a: A) ![]u8 {
        var w = codec.Writer{ .allocator = a };
        defer w.deinit();
        try w.bytes.appendSlice(a, snapshot_magic);
        try w.int(u64, self.applied_index);
        try w.int(u64, self.applied_term);
        try w.int(u64, self.topology_epoch);
        // Legacy `next_session_id`, `nodes`, and `sessions` slots kept as 0 for
        // binary `BRMETAS2` snapshot compatibility (`ZS-371`, `ZS-359`).
        try w.int(u64, 0);
        try w.int(u32, 0);
        try w.int(u32, 0);

        try w.int(u32, @intCast(self.schemas.count()));
        var scit = self.schemas.valueIterator();
        while (scit.next()) |s| {
            try w.blob(s.kind);
            try w.bytes.appendSlice(a, &s.fingerprint);
            try w.blob(s.schema_bytes);
            try w.int(u64, s.revision);
        }

        try w.int(u32, @intCast(self.placements.count()));
        var pit = self.placements.valueIterator();
        while (pit.next()) |p| {
            try w.int(u64, p.shard_id);
            try w.blob(p.kind);
            try w.int(u64, p.range_first);
            try w.int(u64, p.range_last);
            try w.int(u64, p.epoch);
            try w.int(u32, @intCast(p.voters.len));
            for (p.voters) |v| try w.int(u64, v);
        }

        try w.int(u32, @intCast(self.ingest_sessions.count()));
        var iit = self.ingest_sessions.valueIterator();
        while (iit.next()) |is| {
            try w.bytes.appendSlice(a, &is.id);
            try w.int(u64, is.epoch);
            try w.int(u8, @intFromEnum(is.phase));
            try w.int(u64, is.pages);
            try w.int(u64, is.total_items);
            try w.int(u64, is.succeeded);
            try w.bytes.appendSlice(a, &is.chain);
            try w.int(u64, is.last_version);
            try w.bytes.appendSlice(a, &is.owner_client_hash);
            try w.int(u8, @intFromBool(is.has_owner));
            try w.int(u64, is.updated_index);
        }

        try w.int(u32, @intCast(self.schema_tasks.count()));
        var st_it = self.schema_tasks.valueIterator();
        while (st_it.next()) |rec| {
            try w.bytes.appendSlice(a, &rec.id);
            try w.bytes.appendSlice(a, &rec.request_digest);
            try w.int(u8, rec.decision);
            try w.int(u64, rec.epoch);
            try w.int(u8, rec.phase);
            try w.int(u64, rec.cut_index);
            try w.int(u64, rec.cut_visible);
            try w.int(u8, @intFromBool(rec.has_closed));
            try w.int(u64, rec.closed_index);
            try w.int(u64, rec.closed_visible);
            try w.int(u8, @intFromBool(rec.has_activated));
            try w.int(u64, rec.activated_index);
            try w.int(u64, rec.activated_visible);
        }

        try w.int(u32, @intCast(self.layout_tasks.count()));
        var lt_it = self.layout_tasks.valueIterator();
        while (lt_it.next()) |rec| {
            try w.bytes.appendSlice(a, &rec.id);
            try w.bytes.appendSlice(a, &rec.request_digest);
            try w.int(u8, rec.decision);
            try w.int(u8, rec.phase);
            try w.int(u64, rec.started);
            try w.int(u64, rec.activated);
            try w.int(u64, rec.completed);
            try w.int(u64, rec.owner_node);
            try w.bytes.appendSlice(a, &rec.owner_boot);
            try w.int(u64, rec.expected_epoch);
            try w.int(u8, @intFromBool(rec.cutover_committed));
        }

        try w.int(u32, @intCast(self.membership_tasks.count()));
        var mt_it = self.membership_tasks.valueIterator();
        while (mt_it.next()) |rec| {
            try w.bytes.appendSlice(a, &rec.id);
            try w.bytes.appendSlice(a, &rec.request_digest);
            try w.int(u8, rec.decision);
            try w.int(u64, rec.started);
            try w.int(u64, rec.completed);
        }

        try w.int(u32, @intCast(self.owner_tasks.count()));
        var ot_it = self.owner_tasks.valueIterator();
        while (ot_it.next()) |rec| {
            try w.bytes.appendSlice(a, &rec.id);
            try w.int(u64, rec.scope);
            try w.bytes.appendSlice(a, &rec.request_digest);
            try w.int(u8, rec.decision);
            try w.int(u8, rec.phase);
            try w.int(u64, rec.owner);
            try w.int(u64, rec.started);
            try w.int(u64, rec.completed);
        }

        try w.int(u32, @intCast(self.shard_owners.count()));
        var so_it = self.shard_owners.iterator();
        while (so_it.next()) |kv| {
            try w.int(u64, kv.key_ptr.*);
            try w.int(u64, kv.value_ptr.*);
        }

        try w.int(u8, @intFromBool(self.has_meta_membership));
        try w.int(u32, @intCast(self.meta_voters.len));
        for (self.meta_voters) |v| try w.int(u64, v);
        try w.int(u32, @intCast(self.meta_learners.len));
        for (self.meta_learners) |l| try w.int(u64, l);

        try w.int(u32, @intCast(self.backup_tasks.count()));
        var bt_it = self.backup_tasks.valueIterator();
        while (bt_it.next()) |rec| {
            try w.bytes.appendSlice(a, &rec.id);
            try w.bytes.appendSlice(a, &rec.request_digest);
            try w.int(u8, rec.decision);
            try w.int(u8, rec.phase);
            try w.int(u64, rec.backup_ts);
            try w.int(u32, rec.shards);
            try w.int(u64, rec.total_blobs);
            try w.int(u64, rec.new_blobs);
            try w.int(u64, rec.reused_blobs);
            try w.int(u64, rec.total_bytes);
            try w.int(u64, rec.new_bytes);
            try w.int(u64, rec.started);
            try w.int(u64, rec.completed);
            try w.int(u64, rec.owner_node);
            try w.bytes.appendSlice(a, &rec.owner_boot);
            try w.blob(rec.message);
        }

        try w.int(u32, @intCast(self.restore_tasks.count()));
        var rt_it = self.restore_tasks.valueIterator();
        while (rt_it.next()) |rec| {
            try w.bytes.appendSlice(a, &rec.id);
            try w.bytes.appendSlice(a, &rec.request_digest);
            try w.int(u8, rec.decision);
            try w.int(u8, rec.phase);
            try w.bytes.appendSlice(a, &rec.backup_id);
            try w.int(u64, rec.backup_ts);
            try w.int(u32, rec.restored_shards);
            try w.int(u64, rec.restored_entities);
            try w.int(u64, rec.started);
            try w.int(u64, rec.completed);
            try w.int(u64, rec.owner_node);
            try w.bytes.appendSlice(a, &rec.owner_boot);
            try w.blob(rec.message);
        }

        try w.int(u64, self.keyring_revision);
        try w.blob(self.wrapped_keyring);

        try w.int(u32, @intCast(self.by_query_tasks.count()));
        var bq_it = self.by_query_tasks.valueIterator();
        while (bq_it.next()) |rec| {
            try w.bytes.appendSlice(a, &rec.id);
            try w.bytes.appendSlice(a, &rec.request_digest);
            try w.int(u8, rec.op_kind);
            try w.int(u8, rec.decision);
            try w.int(u8, rec.phase);
            try w.int(u8, rec.conflicts_policy);
            try w.int(u8, @intFromBool(rec.cancel_requested));
            try w.int(u64, rec.snapshot_hlc);
            try w.int(u64, rec.last_write_version);
            try w.int(u64, rec.matched);
            try w.int(u64, rec.succeeded);
            try w.int(u64, rec.version_conflicts);
            try w.int(u64, rec.batches);
            try w.int(u64, rec.started);
            try w.int(u64, rec.completed);
            try w.int(u64, rec.owner_node);
            try w.bytes.appendSlice(a, &rec.owner_boot);
            try w.bytes.appendSlice(a, &rec.coord_token);
            try w.int(u32, @intCast(rec.kinds.len));
            for (rec.kinds) |k| try w.blob(k);
            try w.blob(rec.message);
        }

        try w.int(u64, self.next_shard_id);
        try self.iam.encodeSnapshot(&w);

        // Trailing control-plane owner metadata + pending `.closed` schema definition (`ZS-371`).
        try w.int(u32, @intCast(self.schema_tasks.count()));
        var st_own_it = self.schema_tasks.valueIterator();
        while (st_own_it.next()) |rec| {
            try w.bytes.appendSlice(a, &rec.id);
            try w.int(u64, rec.owner_node);
            try w.bytes.appendSlice(a, &rec.owner_boot);
        }
        try w.int(u32, @intCast(self.membership_tasks.count()));
        var mt_own_it = self.membership_tasks.valueIterator();
        while (mt_own_it.next()) |rec| {
            try w.bytes.appendSlice(a, &rec.id);
            try w.int(u64, rec.owner_node);
            try w.bytes.appendSlice(a, &rec.owner_boot);
        }
        try w.int(u32, @intCast(self.owner_tasks.count()));
        var ot_own_it = self.owner_tasks.valueIterator();
        while (ot_own_it.next()) |rec| {
            try w.bytes.appendSlice(a, &rec.id);
            try w.int(u64, rec.owner_node);
            try w.bytes.appendSlice(a, &rec.owner_boot);
        }
        try w.bytes.appendSlice(a, &self.pending_schema_task_id);
        try w.blob(self.pending_schema_def_bytes);

        // Trailing restore cutover-fencing & restore task epoch/cutover latch (`ZS-385`).
        try w.int(u8, @intFromBool(self.restore_cutover_fenced));
        try w.int(u32, @intCast(self.restore_tasks.count()));
        var rt_meta_it = self.restore_tasks.valueIterator();
        while (rt_meta_it.next()) |rec| {
            try w.bytes.appendSlice(a, &rec.id);
            try w.int(u64, rec.expected_epoch);
            try w.int(u8, @intFromBool(rec.cutover_committed));
        }

        return w.bytes.toOwnedSlice(a);
    }

    pub fn decodeSnapshot(a: A, bytes: []const u8) !MetaState {
        if (bytes.len < snapshot_magic.len or !std.mem.eql(u8, bytes[0..snapshot_magic.len], snapshot_magic)) {
            return error.CorruptSnapshot;
        }
        var self = MetaState.init(a);
        errdefer self.deinit();
        var r = codec.Reader{ .bytes = bytes[snapshot_magic.len..] };
        self.applied_index = try r.int(u64);
        self.applied_term = try r.int(u64);
        self.topology_epoch = try r.int(u64);
        _ = try r.int(u64); // legacy `next_session_id`

        // Legacy `nodes` section (skip-decoded for backward compatibility with older snapshots).
        const node_count = try r.count(25);
        for (0..node_count) |_| {
            _ = try r.int(u64);
            _ = try r.take(16);
            _ = try r.blob();
            _ = try r.blob();
            _ = try r.int(u8);
        }

        // Legacy `sessions` section (skip-decoded for backward compatibility with older snapshots, `ZS-359`).
        const sess_count = try r.count(33);
        for (0..sess_count) |_| {
            _ = try r.int(u64);
            _ = try r.int(u64);
            _ = try r.take(16);
            _ = try r.int(u8);
        }

        const schema_count = try r.count(44);
        for (0..schema_count) |_| {
            const kind_raw = try r.blob();
            const fp = (try r.take(32))[0..32].*;
            const sb_raw = try r.blob();
            const rev = try r.int(u64);
            if (self.schemas.contains(kind_raw)) return error.CorruptSnapshot;
            const kind = try a.dupe(u8, kind_raw);
            errdefer a.free(kind);
            const sb = try a.dupe(u8, sb_raw);
            errdefer a.free(sb);
            try self.schemas.putNoClobber(a, kind, .{ .kind = kind, .fingerprint = fp, .schema_bytes = sb, .revision = rev });
        }

        const place_count = try r.count(40);
        for (0..place_count) |_| {
            const sid = try r.int(u64);
            const kind_raw = try r.blob();
            const rf = try r.int(u64);
            const rl = try r.int(u64);
            const ep = try r.int(u64);
            const vc = try r.count(8);
            if (self.placements.contains(sid)) return error.CorruptSnapshot;
            const kind = try a.dupe(u8, kind_raw);
            errdefer a.free(kind);
            const voters = try a.alloc(t.NodeId, vc);
            errdefer a.free(voters);
            for (voters) |*v| v.* = try r.int(u64);
            try self.placements.putNoClobber(a, sid, .{
                .shard_id = sid,
                .kind = kind,
                .range_first = rf,
                .range_last = rl,
                .voters = voters,
                .epoch = ep,
            });
        }

        const ing_count = try r.count(122);
        for (0..ing_count) |_| {
            const id = (try r.take(16))[0..16].*;
            const epoch = try r.int(u64);
            const phase = std.enums.fromInt(IngestPhase, try r.int(u8)) orelse return error.CorruptSnapshot;
            const pages = try r.int(u64);
            const total = try r.int(u64);
            const succeeded = try r.int(u64);
            const chain = (try r.take(32))[0..32].*;
            const last_version = try r.int(u64);
            const owner_client_hash = (try r.take(32))[0..32].*;
            const has_owner = (try r.int(u8)) != 0;
            const uidx = try r.int(u64);
            try self.ingest_sessions.put(a, id, .{
                .id = id,
                .epoch = epoch,
                .phase = phase,
                .pages = pages,
                .total_items = total,
                .succeeded = succeeded,
                .chain = chain,
                .last_version = last_version,
                .owner_client_hash = owner_client_hash,
                .has_owner = has_owner,
                .updated_index = uidx,
            });
        }

        const st_count = try r.count(108);
        for (0..st_count) |_| {
            const rec = SchemaTaskRecord{
                .id = (try r.take(16))[0..16].*,
                .request_digest = (try r.take(32))[0..32].*,
                .decision = try r.int(u8),
                .epoch = try r.int(u64),
                .phase = try r.int(u8),
                .cut_index = try r.int(u64),
                .cut_visible = try r.int(u64),
                .has_closed = (try r.int(u8)) != 0,
                .closed_index = try r.int(u64),
                .closed_visible = try r.int(u64),
                .has_activated = (try r.int(u8)) != 0,
                .activated_index = try r.int(u64),
                .activated_visible = try r.int(u64),
            };
            try self.schema_tasks.put(a, rec.id, rec);
        }

        const lt_count = try r.count(107);
        for (0..lt_count) |_| {
            const rec = LayoutTaskRecord{
                .id = (try r.take(16))[0..16].*,
                .request_digest = (try r.take(32))[0..32].*,
                .decision = try r.int(u8),
                .phase = try r.int(u8),
                .started = try r.int(u64),
                .activated = try r.int(u64),
                .completed = try r.int(u64),
                .owner_node = try r.int(u64),
                .owner_boot = (try r.take(16))[0..16].*,
                .expected_epoch = try r.int(u64),
                .cutover_committed = (try r.int(u8)) != 0,
            };
            try self.layout_tasks.put(a, rec.id, rec);
        }

        const mt_count = try r.count(65);
        for (0..mt_count) |_| {
            const rec = MembershipTaskRecord{
                .id = (try r.take(16))[0..16].*,
                .request_digest = (try r.take(32))[0..32].*,
                .decision = try r.int(u8),
                .started = try r.int(u64),
                .completed = try r.int(u64),
            };
            try self.membership_tasks.put(a, rec.id, rec);
        }

        const ot_count = try r.count(82);
        for (0..ot_count) |_| {
            const rec = OwnerTaskRecord{
                .id = (try r.take(16))[0..16].*,
                .scope = try r.int(u64),
                .request_digest = (try r.take(32))[0..32].*,
                .decision = try r.int(u8),
                .phase = try r.int(u8),
                .owner = try r.int(u64),
                .started = try r.int(u64),
                .completed = try r.int(u64),
            };
            try self.owner_tasks.put(a, rec.id, rec);
        }

        const so_count = try r.count(16);
        for (0..so_count) |_| {
            const sid = try r.int(u64);
            const owner_nid = try r.int(u64);
            try self.shard_owners.put(a, sid, owner_nid);
        }

        self.has_meta_membership = (try r.int(u8)) != 0;
        const mv_count = try r.count(8);
        if (mv_count != 0) {
            self.meta_voters = try a.alloc(t.NodeId, mv_count);
            for (self.meta_voters) |*v| v.* = try r.int(u64);
        }
        const ml_count = try r.count(8);
        if (ml_count != 0) {
            self.meta_learners = try a.alloc(t.NodeId, ml_count);
            for (self.meta_learners) |*l| l.* = try r.int(u64);
        }

        if (r.at < r.bytes.len) {
            const bt_count = try r.count(140);
            for (0..bt_count) |_| {
                const id = (try r.take(16))[0..16].*;
                const req_digest = (try r.take(32))[0..32].*;
                const decision = try r.int(u8);
                const phase = try r.int(u8);
                const bts = try r.int(u64);
                const shards = try r.int(u32);
                const tblobs = try r.int(u64);
                const nblobs = try r.int(u64);
                const rblobs = try r.int(u64);
                const tbytes = try r.int(u64);
                const nbytes = try r.int(u64);
                const started = try r.int(u64);
                const completed = try r.int(u64);
                const owner_node = try r.int(u64);
                const owner_boot = (try r.take(16))[0..16].*;
                const msg_raw = try r.blob();
                if (self.backup_tasks.contains(id)) return error.CorruptSnapshot;
                const msg = if (msg_raw.len != 0) try a.dupe(u8, msg_raw) else "";
                errdefer if (msg.len != 0) a.free(msg);
                try self.backup_tasks.putNoClobber(a, id, .{
                    .id = id,
                    .request_digest = req_digest,
                    .decision = decision,
                    .phase = phase,
                    .backup_ts = bts,
                    .shards = shards,
                    .total_blobs = tblobs,
                    .new_blobs = nblobs,
                    .reused_blobs = rblobs,
                    .total_bytes = tbytes,
                    .new_bytes = nbytes,
                    .started = started,
                    .completed = completed,
                    .owner_node = owner_node,
                    .owner_boot = owner_boot,
                    .message = msg,
                });
            }

            const rt_count = try r.count(120);
            for (0..rt_count) |_| {
                const id = (try r.take(16))[0..16].*;
                const req_digest = (try r.take(32))[0..32].*;
                const decision = try r.int(u8);
                const phase = try r.int(u8);
                const bid = (try r.take(16))[0..16].*;
                const bts = try r.int(u64);
                const rshards = try r.int(u32);
                const rents = try r.int(u64);
                const started = try r.int(u64);
                const completed = try r.int(u64);
                const owner_node = try r.int(u64);
                const owner_boot = (try r.take(16))[0..16].*;
                const msg_raw = try r.blob();
                if (self.restore_tasks.contains(id)) return error.CorruptSnapshot;
                const msg = if (msg_raw.len != 0) try a.dupe(u8, msg_raw) else "";
                errdefer if (msg.len != 0) a.free(msg);
                try self.restore_tasks.putNoClobber(a, id, .{
                    .id = id,
                    .request_digest = req_digest,
                    .decision = decision,
                    .phase = phase,
                    .backup_id = bid,
                    .backup_ts = bts,
                    .restored_shards = rshards,
                    .restored_entities = rents,
                    .started = started,
                    .completed = completed,
                    .owner_node = owner_node,
                    .owner_boot = owner_boot,
                    .message = msg,
                });
            }
        }

        if (r.at < r.bytes.len) {
            self.keyring_revision = try r.int(u64);
            const wk = try r.blob();
            if (wk.len != 0) {
                self.wrapped_keyring = try a.dupe(u8, wk);
            }
            const bq_count = try r.count(160);
            for (0..bq_count) |_| {
                const id = (try r.take(16))[0..16].*;
                const req_digest = (try r.take(32))[0..32].*;
                const op_kind = try r.int(u8);
                const decision = try r.int(u8);
                const phase = try r.int(u8);
                const conflicts_policy = try r.int(u8);
                const cancel_req = (try r.int(u8)) != 0;
                const snapshot_hlc = try r.int(u64);
                const last_wv = try r.int(u64);
                const matched = try r.int(u64);
                const succeeded = try r.int(u64);
                const version_conflicts = try r.int(u64);
                const batches = try r.int(u64);
                const started = try r.int(u64);
                const completed = try r.int(u64);
                const owner_node = try r.int(u64);
                const owner_boot = (try r.take(16))[0..16].*;
                const coord_token = (try r.take(16))[0..16].*;
                const nk = try r.count(4);
                const raw_kinds = try a.alloc([]const u8, nk);
                defer a.free(raw_kinds);
                for (raw_kinds) |*k| k.* = try r.blob();
                const msg_raw = try r.blob();
                if (self.by_query_tasks.contains(id)) return error.CorruptSnapshot;
                const msg = if (msg_raw.len != 0) try a.dupe(u8, msg_raw) else "";
                errdefer if (msg.len != 0) a.free(msg);
                const owned_kinds = try cloneKindsSlice(a, raw_kinds);
                errdefer freeOwnedKinds(a, owned_kinds);
                try self.by_query_tasks.putNoClobber(a, id, .{
                    .id = id,
                    .request_digest = req_digest,
                    .op_kind = op_kind,
                    .decision = decision,
                    .phase = phase,
                    .conflicts_policy = conflicts_policy,
                    .cancel_requested = cancel_req,
                    .snapshot_hlc = snapshot_hlc,
                    .last_write_version = last_wv,
                    .matched = matched,
                    .succeeded = succeeded,
                    .version_conflicts = version_conflicts,
                    .batches = batches,
                    .started = started,
                    .completed = completed,
                    .owner_node = owner_node,
                    .owner_boot = owner_boot,
                    .coord_token = coord_token,
                    .kinds = owned_kinds,
                    .message = msg,
                });
            }
        }

        if (r.at < r.bytes.len) {
            self.next_shard_id = @max(try r.int(u64), 1);
        }
        if (r.at < r.bytes.len) {
            try self.iam.decodeSnapshot(a, &r);
        }
        if (r.at < r.bytes.len) {
            const st_own_count = try r.count(40);
            for (0..st_own_count) |_| {
                const tid = (try r.take(16))[0..16].*;
                const onode = try r.int(u64);
                const oboot = (try r.take(16))[0..16].*;
                if (self.schema_tasks.getPtr(tid)) |rec| {
                    rec.owner_node = onode;
                    rec.owner_boot = oboot;
                }
            }
            const mt_own_count = try r.count(40);
            for (0..mt_own_count) |_| {
                const tid = (try r.take(16))[0..16].*;
                const onode = try r.int(u64);
                const oboot = (try r.take(16))[0..16].*;
                if (self.membership_tasks.getPtr(tid)) |rec| {
                    rec.owner_node = onode;
                    rec.owner_boot = oboot;
                }
            }
            const ot_own_count = try r.count(40);
            for (0..ot_own_count) |_| {
                const tid = (try r.take(16))[0..16].*;
                const onode = try r.int(u64);
                const oboot = (try r.take(16))[0..16].*;
                if (self.owner_tasks.getPtr(tid)) |rec| {
                    rec.owner_node = onode;
                    rec.owner_boot = oboot;
                }
            }
            self.pending_schema_task_id = (try r.take(16))[0..16].*;
            const pdef = try r.blob();
            if (pdef.len != 0) {
                self.pending_schema_def_bytes = try a.dupe(u8, pdef);
            }
        }
        if (r.at < r.bytes.len) {
            self.restore_cutover_fenced = (try r.int(u8)) != 0;
            const rt_meta_count = try r.count(25);
            for (0..rt_meta_count) |_| {
                const tid = (try r.take(16))[0..16].*;
                const exp_ep = try r.int(u64);
                const cut_comm = (try r.int(u8)) != 0;
                if (self.restore_tasks.getPtr(tid)) |rec| {
                    rec.expected_epoch = exp_ep;
                    rec.cutover_committed = cut_comm;
                }
            }
        }
        {
            var pit = self.placements.keyIterator();
            while (pit.next()) |sid_ptr| {
                if (sid_ptr.* >= self.next_shard_id) self.next_shard_id = sid_ptr.* +| 1;
            }
        }

        try r.end();
        return self;
    }
};

test "MetaState applies control plane commands, rejects data payloads, and roundtrips snapshots" {
    const a = std.testing.allocator;
    var st = MetaState.init(a);
    defer st.deinit();

    // Non-control data payload MUST be rejected with DataOnMetaGroupForbidden.
    try std.testing.expectError(error.DataOnMetaGroupForbidden, st.apply(1, 1, "BRJCMD01_data_bundle"));

    // Legacy tag 1 (`register_node`) is cleanly skip-decoded for WAL compatibility.
    var legacy_w = codec.Writer{ .allocator = a };
    defer legacy_w.deinit();
    try legacy_w.bytes.appendSlice(a, magic);
    try legacy_w.int(u8, 1);
    try legacy_w.int(u64, 1);
    try legacy_w.bytes.appendSlice(a, &@as([16]u8, @splat(0x11)));
    try legacy_w.blob("127.0.0.1:7001");
    try legacy_w.blob("127.0.0.1:18001");
    try st.apply(1, 1, legacy_w.bytes.items);

    // Legacy tags 2 (`open_session`) and 3 (`close_session`) are cleanly skip-decoded (`ZS-359`).
    var legacy_s2 = codec.Writer{ .allocator = a };
    defer legacy_s2.deinit();
    try legacy_s2.bytes.appendSlice(a, magic);
    try legacy_s2.int(u8, 2);
    try legacy_s2.int(u64, 1);
    try legacy_s2.int(u64, 1);
    try legacy_s2.bytes.appendSlice(a, &@as([16]u8, @splat(0x11)));
    try st.apply(2, 1, legacy_s2.bytes.items);

    const b3 = try encodeCommand(a, .{ .put_schema = .{ .kind = "article", .fingerprint = @splat(0xaa), .schema_bytes = "schema-v1" } });
    defer b3.release();
    try st.apply(3, 1, b3.bytes());

    const b4 = try encodeCommand(a, .{ .put_placement = .{
        .shard_id = 101,
        .kind = "article",
        .range_first = 0,
        .range_last = std.math.maxInt(u64),
        .voters = &.{ 1, 2, 3 },
        .epoch = 1,
    } });
    defer b4.release();
    try st.apply(4, 1, b4.bytes());

    // Only owner voters {1, 2, 3} own shard 101; non-owner node 4 is NOT an owner/learner.
    try std.testing.expect(st.isShardOwner(101, 1));
    try std.testing.expect(st.isShardOwner(101, 3));
    try std.testing.expect(!st.isShardOwner(101, 4));
    try std.testing.expectEqual(@as(u64, 101), st.lookupShard("article", 42).?.shard_id);

    const snap = try st.encodeSnapshot(a);
    defer a.free(snap);

    var restored = try MetaState.decodeSnapshot(a, snap);
    defer restored.deinit();
    try std.testing.expectEqual(@as(u64, 4), restored.applied_index);
    try std.testing.expectEqual(@as(u64, 101), restored.lookupShard("article", 999).?.shard_id);
    try std.testing.expect(restored.isShardOwner(101, 2));
    try std.testing.expect(!restored.isShardOwner(101, 10));
}

test "MetaState seedPlacement preserves applied_index == 0 so real Meta-Raft entry 1 is never skipped" {
    const a = std.testing.allocator;
    var st = MetaState.init(a);
    defer st.deinit();

    try st.seedPlacement(101, "doc", 0, std.math.maxInt(u64), &.{ 1, 2, 3 }, 1);
    try std.testing.expectEqual(@as(u64, 0), st.applied_index);
    try std.testing.expectEqual(@as(u64, 101), st.lookupShard("doc", 7).?.shard_id);

    const cmd = try encodeCommand(a, .{ .put_placement = .{
        .shard_id = 101,
        .kind = "doc",
        .range_first = 0,
        .range_last = std.math.maxInt(u64),
        .voters = &.{ 2, 3, 4 },
        .epoch = 2,
    } });
    defer cmd.release();
    try st.apply(1, 1, cmd.bytes());
    try std.testing.expectEqual(@as(u64, 1), st.applied_index);
    try std.testing.expectEqual(@as(u64, 2), st.placements.get(101).?.epoch);
    try std.testing.expect(st.isShardOwner(101, 4));
    try std.testing.expect(!st.isShardOwner(101, 1));
}

test "MetaState enforces atomic cross-node occupied exclusion and roundtrips set_meta_membership" {
    const a = std.testing.allocator;
    var st = MetaState.init(a);
    defer st.deinit();

    // Concurrent preparing layout task B MUST be ignored while task A is preparing (`[M4-R2]`)!
    const id_a: [16]u8 = @splat(0xA1);
    const id_b: [16]u8 = @splat(0xB2);
    const c_a = try encodeCommand(a, .{ .put_layout_task = .{
        .id = id_a,
        .request_digest = @splat(1),
        .decision = 0,
        .phase = 0, // preparing
        .started = 1,
        .activated = 0,
        .completed = 0,
    } });
    defer c_a.release();
    try st.apply(1, 1, c_a.bytes());
    try std.testing.expect(st.layout_tasks.contains(id_a));

    const c_b = try encodeCommand(a, .{ .put_layout_task = .{
        .id = id_b,
        .request_digest = @splat(2),
        .decision = 0,
        .phase = 0, // preparing
        .started = 2,
        .activated = 0,
        .completed = 0,
    } });
    defer c_b.release();
    try st.apply(2, 1, c_b.bytes());
    try std.testing.expect(!st.layout_tasks.contains(id_b));

    // Completing task A allows task B to proceed cleanly.
    const c_a_done = try encodeCommand(a, .{ .put_layout_task = .{
        .id = id_a,
        .request_digest = @splat(1),
        .decision = 0,
        .phase = 2, // completed
        .started = 1,
        .activated = 3,
        .completed = 3,
    } });
    defer c_a_done.release();
    try st.apply(3, 1, c_a_done.bytes());
    try st.apply(4, 1, c_b.bytes());
    try std.testing.expect(st.layout_tasks.contains(id_b));

    // `set_meta_membership` roundtrips cleanly through snapshot (`[M2-R2]`)!
    const cm = try encodeCommand(a, .{ .set_meta_membership = .{ .voters = &.{ 2, 3, 4 }, .learners = &.{5} } });
    defer cm.release();
    try st.apply(5, 1, cm.bytes());

    const snap = try st.encodeSnapshot(a);
    defer a.free(snap);
    var restored = try MetaState.decodeSnapshot(a, snap);
    defer restored.deinit();
    try std.testing.expect(restored.has_meta_membership);
    try std.testing.expectEqualSlices(t.NodeId, &.{ 2, 3, 4 }, restored.meta_voters);
    try std.testing.expectEqualSlices(t.NodeId, &.{5}, restored.meta_learners);
}

test "MetaState transition_topology executes atomic split and merge with exact coverage, CAS, and snapshot roundtrip" {
    const a = std.testing.allocator;
    const max_u64 = std.math.maxInt(u64);
    var st = MetaState.init(a);
    defer st.deinit();

    // Seed two independent kinds: "article" (shard 101) and "user" (shard 201).
    const p101 = try encodeCommand(a, .{ .put_placement = .{
        .shard_id = 101,
        .kind = "article",
        .range_first = 0,
        .range_last = max_u64,
        .voters = &.{ 1, 2, 3 },
        .epoch = 1,
    } });
    defer p101.release();
    try st.apply(1, 1, p101.bytes());

    const p201 = try encodeCommand(a, .{ .put_placement = .{
        .shard_id = 201,
        .kind = "user",
        .range_first = 0,
        .range_last = max_u64,
        .voters = &.{ 1, 2, 3 },
        .epoch = 1,
    } });
    defer p201.release();
    try st.apply(2, 1, p201.bytes());

    // Record an owner hint for shard 101 so we verify retirement cleans `shard_owners`.
    const own = try encodeCommand(a, .{ .put_owner_task = .{
        .id = @splat(0x41),
        .scope = 101,
        .request_digest = @splat(1),
        .decision = 0,
        .phase = 1, // completed
        .owner = 2,
        .started = 1,
        .completed = 3,
    } });
    defer own.release();
    try st.apply(3, 1, own.bytes());
    try std.testing.expectEqual(@as(?u64, 2), st.shard_owners.get(101));

    const digest_before = try st.topologyDigest(a);
    const epoch_before = st.topology_epoch;

    // 1. Validate split plan and atomically split shard 101 -> 102 [0..mid] + 103 [mid+1..max_u64].
    const mid: u64 = 0x7fff_ffff_ffff_ffff;
    const resolved = try st.validateSplitPlan(.{
        .source_scope = 101,
        .split_key = mid,
        .left_scope = 102,
        .left_voters = &.{ 1, 2, 3 },
        .right_scope = 103,
        .right_voters = &.{ 2, 3, 4 },
    });
    try std.testing.expectEqualStrings("article", resolved.kind);
    try std.testing.expectEqual(@as(u64, 0), resolved.left_first);
    try std.testing.expectEqual(mid, resolved.left_last);
    try std.testing.expectEqual(mid + 1, resolved.right_first);
    try std.testing.expectEqual(max_u64, resolved.right_last);

    const split_cmd = try encodeCommand(a, .{ .transition_topology = .{
        .expected_topology_epoch = epoch_before,
        .remove_shards = &.{101},
        .add_placements = &.{
            .{ .shard_id = 102, .kind = "article", .range_first = 0, .range_last = mid, .voters = &.{ 1, 2, 3 }, .epoch = resolved.next_epoch },
            .{ .shard_id = 103, .kind = "article", .range_first = mid + 1, .range_last = max_u64, .voters = &.{ 2, 3, 4 }, .epoch = resolved.next_epoch },
        },
    } });
    defer split_cmd.release();
    try st.apply(4, 1, split_cmd.bytes());

    try std.testing.expectEqual(epoch_before + 1, st.topology_epoch);
    try std.testing.expect(!st.placements.contains(101));
    try std.testing.expect(st.shard_owners.get(101) == null);
    try std.testing.expectEqual(@as(u64, 102), st.lookupShard("article", 0).?.shard_id);
    try std.testing.expectEqual(@as(u64, 102), st.lookupShard("article", mid).?.shard_id);
    try std.testing.expectEqual(@as(u64, 103), st.lookupShard("article", mid + 1).?.shard_id);
    try std.testing.expectEqual(@as(u64, 103), st.lookupShard("article", max_u64).?.shard_id);
    try std.testing.expectEqual(@as(u64, 201), st.lookupShard("user", mid).?.shard_id);
    try st.validateRangeCoverageForKind("article");
    try st.validateRangeCoverageForKind("user");

    const digest_after_split = try st.topologyDigest(a);
    try std.testing.expect(!std.mem.eql(u8, &digest_before, &digest_after_split));

    // 2. Stale `expected_topology_epoch` MUST be a deterministic no-op advancing `applied_index`.
    const stale_cmd = try encodeCommand(a, .{ .transition_topology = .{
        .expected_topology_epoch = epoch_before, // stale!
        .remove_shards = &.{ 102, 103 },
        .add_placements = &.{
            .{ .shard_id = 104, .kind = "article", .range_first = 0, .range_last = max_u64, .voters = &.{ 1, 2, 3 }, .epoch = 3 },
        },
    } });
    defer stale_cmd.release();
    try st.apply(5, 1, stale_cmd.bytes());
    try std.testing.expectEqual(@as(u64, 5), st.applied_index);
    try std.testing.expectEqual(epoch_before + 1, st.topology_epoch);
    try std.testing.expect(st.placements.contains(102) and st.placements.contains(103) and !st.placements.contains(104));

    // 3. Split shard 102 at extreme boundary `split_key = 0` -> 105 [0..0] + 106 [1..mid].
    const b_res = try st.validateSplitPlan(.{
        .source_scope = 102,
        .split_key = 0,
        .left_scope = 105,
        .left_voters = &.{ 1, 2 },
        .right_scope = 106,
        .right_voters = &.{ 2, 3 },
    });
    const b_split = try encodeCommand(a, .{ .transition_topology = .{
        .expected_topology_epoch = st.topology_epoch,
        .remove_shards = &.{102},
        .add_placements = &.{
            .{ .shard_id = 105, .kind = "article", .range_first = 0, .range_last = 0, .voters = &.{ 1, 2 }, .epoch = b_res.next_epoch },
            .{ .shard_id = 106, .kind = "article", .range_first = 1, .range_last = mid, .voters = &.{ 2, 3 }, .epoch = b_res.next_epoch },
        },
    } });
    defer b_split.release();
    try st.apply(6, 1, b_split.bytes());
    try std.testing.expectEqual(@as(u64, 105), st.lookupShard("article", 0).?.shard_id);
    try std.testing.expectEqual(@as(u64, 106), st.lookupShard("article", 1).?.shard_id);
    // Single-key shard [0..0] cannot be split further!
    try std.testing.expectError(error.InvalidLayoutRequest, st.validateSplitPlan(.{
        .source_scope = 105,
        .split_key = 0,
        .left_scope = 107,
        .left_voters = &.{1},
        .right_scope = 108,
        .right_voters = &.{2},
    }));

    // 4. Reject non-adjacent merge (105 [0..0] and 103 [mid+1..max]), reversed merge (106, 105), and cross-kind merge (105, 201).
    try std.testing.expectError(error.InvalidLayoutRequest, st.validateMergePlan(.{
        .left_scope = 105,
        .right_scope = 103,
        .target_scope = 110,
        .target_voters = &.{ 1, 2, 3 },
    }));
    try std.testing.expectError(error.InvalidLayoutRequest, st.validateMergePlan(.{
        .left_scope = 106,
        .right_scope = 105,
        .target_scope = 110,
        .target_voters = &.{ 1, 2, 3 },
    }));
    try std.testing.expectError(error.InvalidLayoutRequest, st.validateMergePlan(.{
        .left_scope = 105,
        .right_scope = 201,
        .target_scope = 110,
        .target_voters = &.{ 1, 2, 3 },
    }));

    // 5. Merge adjacent shards 106 [1..mid] + 103 [mid+1..max] -> 109 [1..max] while keeping 105 [0..0] intact.
    const m_res = try st.validateMergePlan(.{
        .left_scope = 106,
        .right_scope = 103,
        .target_scope = 109,
        .target_voters = &.{ 1, 3, 4 },
    });
    try std.testing.expectEqual(@as(u64, 1), m_res.range_first);
    try std.testing.expectEqual(max_u64, m_res.range_last);
    const merge_cmd = try encodeCommand(a, .{ .transition_topology = .{
        .expected_topology_epoch = st.topology_epoch,
        .remove_shards = &.{ 106, 103 },
        .add_placements = &.{
            .{ .shard_id = 109, .kind = "article", .range_first = m_res.range_first, .range_last = m_res.range_last, .voters = &.{ 1, 3, 4 }, .epoch = m_res.next_epoch },
        },
    } });
    defer merge_cmd.release();
    try st.apply(7, 1, merge_cmd.bytes());
    try std.testing.expectEqual(@as(u64, 105), st.lookupShard("article", 0).?.shard_id);
    try std.testing.expectEqual(@as(u64, 109), st.lookupShard("article", 1).?.shard_id);
    try std.testing.expectEqual(@as(u64, 109), st.lookupShard("article", max_u64).?.shard_id);
    try st.validateRangeCoverageForKind("article");

    // 6. Snapshot roundtrip preserves exact post-split/merge placements and digest.
    const expected_digest = try st.topologyDigest(a);
    const snap = try st.encodeSnapshot(a);
    defer a.free(snap);
    var restored = try MetaState.decodeSnapshot(a, snap);
    defer restored.deinit();
    try std.testing.expectEqual(st.topology_epoch, restored.topology_epoch);
    try std.testing.expectEqualSlices(u8, &expected_digest, &(try restored.topologyDigest(a)));
    try std.testing.expectEqual(@as(u64, 109), restored.lookupShard("article", mid).?.shard_id);
}

test "MetaState transition_topology rejects gap, overlap, collision, and invalid placements without mutating state" {
    const a = std.testing.allocator;
    const max_u64 = std.math.maxInt(u64);
    var st = MetaState.init(a);
    defer st.deinit();

    const p101 = try encodeCommand(a, .{ .put_placement = .{
        .shard_id = 101,
        .kind = "doc",
        .range_first = 0,
        .range_last = max_u64,
        .voters = &.{ 1, 2, 3 },
        .epoch = 1,
    } });
    defer p101.release();
    try st.apply(1, 1, p101.bytes());
    const base_epoch = st.topology_epoch;

    // Gap in coverage ([0..99] + [101..max]) must be ignored cleanly without mutating state.
    const gap_cmd = try encodeCommand(a, .{ .transition_topology = .{
        .remove_shards = &.{101},
        .add_placements = &.{
            .{ .shard_id = 102, .kind = "doc", .range_first = 0, .range_last = 99, .voters = &.{1}, .epoch = 2 },
            .{ .shard_id = 103, .kind = "doc", .range_first = 101, .range_last = max_u64, .voters = &.{2}, .epoch = 2 },
        },
    } });
    defer gap_cmd.release();
    try st.apply(2, 1, gap_cmd.bytes());
    try std.testing.expectEqual(base_epoch, st.topology_epoch);
    try std.testing.expect(st.placements.contains(101) and !st.placements.contains(102));

    // Overlap in coverage ([0..100] + [100..max]) must be ignored cleanly.
    const overlap_cmd = try encodeCommand(a, .{ .transition_topology = .{
        .remove_shards = &.{101},
        .add_placements = &.{
            .{ .shard_id = 102, .kind = "doc", .range_first = 0, .range_last = 100, .voters = &.{1}, .epoch = 2 },
            .{ .shard_id = 103, .kind = "doc", .range_first = 100, .range_last = max_u64, .voters = &.{2}, .epoch = 2 },
        },
    } });
    defer overlap_cmd.release();
    try st.apply(3, 1, overlap_cmd.bytes());
    try std.testing.expectEqual(base_epoch, st.topology_epoch);
    try std.testing.expect(st.placements.contains(101));

    // Missing upper bound ([0..max-1]) must be ignored cleanly.
    const short_cmd = try encodeCommand(a, .{ .transition_topology = .{
        .remove_shards = &.{101},
        .add_placements = &.{
            .{ .shard_id = 102, .kind = "doc", .range_first = 0, .range_last = max_u64 - 1, .voters = &.{1}, .epoch = 2 },
        },
    } });
    defer short_cmd.release();
    try st.apply(4, 1, short_cmd.bytes());
    try std.testing.expectEqual(base_epoch, st.topology_epoch);
    try std.testing.expect(st.placements.contains(101));

    // Encode-time rejections: duplicate/unsorted voters, overlapping remove/add shard_id, inverted range.
    try std.testing.expectError(error.InvalidPlacement, encodeCommand(a, .{ .transition_topology = .{
        .remove_shards = &.{101},
        .add_placements = &.{
            .{ .shard_id = 102, .kind = "doc", .range_first = 0, .range_last = max_u64, .voters = &.{ 1, 1 }, .epoch = 2 },
        },
    } }));
    try std.testing.expectError(error.InvalidPlacement, encodeCommand(a, .{ .transition_topology = .{
        .remove_shards = &.{101},
        .add_placements = &.{
            .{ .shard_id = 102, .kind = "doc", .range_first = 0, .range_last = max_u64, .voters = &.{ 3, 1, 2 }, .epoch = 2 },
        },
    } }));
    try std.testing.expectError(error.InvalidPlacement, encodeCommand(a, .{ .transition_topology = .{
        .remove_shards = &.{101},
        .add_placements = &.{
            .{ .shard_id = 101, .kind = "doc", .range_first = 0, .range_last = max_u64, .voters = &.{1}, .epoch = 2 },
        },
    } }));
    try std.testing.expectError(error.InvalidPlacement, encodeCommand(a, .{ .transition_topology = .{
        .remove_shards = &.{101},
        .add_placements = &.{
            .{ .shard_id = 102, .kind = "doc", .range_first = 50, .range_last = 10, .voters = &.{1}, .epoch = 2 },
        },
    } }));
}

test "MetaState fence_topology_epoch invalidates delayed transition_topology and transition_topology atomically sets cutover_committed" {
    const a = std.testing.allocator;
    const max_u64 = std.math.maxInt(u64);
    const mid: u64 = (@as(u64, 1) << 63);
    var st = MetaState.init(a);
    defer st.deinit();

    const p101 = try encodeCommand(a, .{ .put_placement = .{
        .shard_id = 101,
        .kind = "doc",
        .range_first = 0,
        .range_last = max_u64,
        .voters = &.{ 1, 2, 3 },
        .epoch = 1,
    } });
    defer p101.release();
    try st.apply(1, 1, p101.bytes());
    const ep1 = st.topology_epoch;

    const tid1: [16]u8 = @splat(0xE1);
    const put_t1 = try encodeCommand(a, .{ .put_layout_task = .{
        .id = tid1,
        .request_digest = @splat(0x01),
        .decision = 0,
        .phase = 1, // finishing
        .started = 2,
        .activated = 2,
        .completed = 0,
        .owner_node = 1,
        .owner_boot = @splat(0x11),
        .expected_epoch = ep1,
    } });
    defer put_t1.release();
    try st.apply(2, 1, put_t1.bytes());

    // Commit `fence_topology_epoch(ep1)` -> bumps `topology_epoch` to `ep1 + 1`!
    const fcmd = try encodeCommand(a, .{ .fence_topology_epoch = .{ .expected_topology_epoch = ep1 } });
    defer fcmd.release();
    try st.apply(3, 1, fcmd.bytes());
    try std.testing.expectEqual(ep1 + 1, st.topology_epoch);

    // Delayed `transition_topology(expected=ep1, task_id=tid1)` MUST become a deterministic CAS no-op!
    const delayed = try encodeCommand(a, .{ .transition_topology = .{
        .expected_topology_epoch = ep1,
        .task_id = tid1,
        .remove_shards = &.{101},
        .add_placements = &.{
            .{ .shard_id = 501, .kind = "doc", .range_first = 0, .range_last = mid - 1, .voters = &.{1}, .epoch = 2 },
            .{ .shard_id = 502, .kind = "doc", .range_first = mid, .range_last = max_u64, .voters = &.{2}, .epoch = 2 },
        },
    } });
    defer delayed.release();
    try st.apply(4, 1, delayed.bytes());
    try std.testing.expect(st.placements.contains(101) and !st.placements.contains(501));
    try std.testing.expect(!st.layout_tasks.get(tid1).?.cutover_committed);

    // Cancel `tid1`, open `tid2`, and commit valid `transition_topology(expected=ep1+1, task_id=tid2)`.
    const cancel_t1 = try encodeCommand(a, .{ .put_layout_task = .{
        .id = tid1,
        .request_digest = @splat(0x01),
        .decision = 0,
        .phase = 3, // cancelled
        .started = 2,
        .activated = 2,
        .completed = 5,
        .owner_node = 1,
        .owner_boot = @splat(0x11),
        .expected_epoch = ep1,
    } });
    defer cancel_t1.release();
    try st.apply(5, 1, cancel_t1.bytes());

    const tid2: [16]u8 = @splat(0xE2);
    const put_t2 = try encodeCommand(a, .{ .put_layout_task = .{
        .id = tid2,
        .request_digest = @splat(0x02),
        .decision = 0,
        .phase = 1,
        .started = 6,
        .activated = 6,
        .completed = 0,
        .owner_node = 1,
        .owner_boot = @splat(0x11),
        .expected_epoch = ep1 + 1,
    } });
    defer put_t2.release();
    try st.apply(6, 1, put_t2.bytes());

    const valid_tt = try encodeCommand(a, .{ .transition_topology = .{
        .expected_topology_epoch = ep1 + 1,
        .task_id = tid2,
        .remove_shards = &.{101},
        .add_placements = &.{
            .{ .shard_id = 501, .kind = "doc", .range_first = 0, .range_last = mid - 1, .voters = &.{1}, .epoch = 2 },
            .{ .shard_id = 502, .kind = "doc", .range_first = mid, .range_last = max_u64, .voters = &.{2}, .epoch = 2 },
        },
    } });
    defer valid_tt.release();
    try st.apply(7, 1, valid_tt.bytes());
    try std.testing.expect(!st.placements.contains(101) and st.placements.contains(501) and st.placements.contains(502));
    try std.testing.expect(st.layout_tasks.get(tid2).?.cutover_committed);

    // Attempting to cancel `tid2` after `cutover_committed == true` MUST be blocked!
    const bad_cancel_t2 = try encodeCommand(a, .{ .put_layout_task = .{
        .id = tid2,
        .request_digest = @splat(0x02),
        .decision = 0,
        .phase = 3,
        .started = 6,
        .activated = 6,
        .completed = 8,
        .owner_node = 1,
        .owner_boot = @splat(0x11),
        .expected_epoch = ep1 + 1,
    } });
    defer bad_cancel_t2.release();
    try st.apply(8, 1, bad_cancel_t2.bytes());
    try std.testing.expectEqual(@as(u8, 1), st.layout_tasks.get(tid2).?.phase);
    try std.testing.expect(st.layout_tasks.get(tid2).?.cutover_committed);

    // Snapshot round-trip preserves `cutover_committed`.
    const snap = try st.encodeSnapshot(a);
    defer a.free(snap);
    var restored = try MetaState.decodeSnapshot(a, snap);
    defer restored.deinit();
    try std.testing.expect(restored.layout_tasks.get(tid2).?.cutover_committed);
    try std.testing.expect(!restored.layout_tasks.get(tid1).?.cutover_committed);
}

test "ZS-329 MetaState create_collection & drop_collection atomic transitions, duplicate CAS no-op, next_shard_id, and snapshot roundtrip" {
    const a = std.testing.allocator;
    const max_u64 = std.math.maxInt(u64);
    const mid: u64 = max_u64 / 2;

    var st = MetaState.init(a);
    defer st.deinit();
    try std.testing.expectEqual(@as(u64, 101), st.next_shard_id);

    // 1. Atomic `create_collection` installs schema + 2 full-range placements and advances `next_shard_id`.
    const c1 = try encodeCommand(a, .{ .create_collection = .{
        .kind = "author",
        .fingerprint = @splat(0xA1),
        .schema_bytes = "schema-author-v1",
        .placements = &.{
            .{ .shard_id = 101, .kind = "author", .range_first = 0, .range_last = mid, .voters = &.{ 1, 2, 3 }, .epoch = 1 },
            .{ .shard_id = 102, .kind = "author", .range_first = mid + 1, .range_last = max_u64, .voters = &.{ 1, 2, 3 }, .epoch = 1 },
        },
    } });
    defer c1.release();
    try st.apply(1, 1, c1.bytes());
    try std.testing.expect(st.schemas.contains("author"));
    try std.testing.expect(st.placements.contains(101) and st.placements.contains(102));
    try std.testing.expectEqual(@as(u64, 103), st.next_shard_id);
    const ep1 = st.topology_epoch;
    try std.testing.expect(ep1 >= 1);

    // 2. Duplicate kind `create_collection` MUST be a deterministic CAS no-op.
    const dup_kind = try encodeCommand(a, .{ .create_collection = .{
        .kind = "author",
        .fingerprint = @splat(0xA2),
        .schema_bytes = "schema-author-v2",
        .placements = &.{
            .{ .shard_id = 103, .kind = "author", .range_first = 0, .range_last = max_u64, .voters = &.{1}, .epoch = 1 },
        },
    } });
    defer dup_kind.release();
    try st.apply(2, 1, dup_kind.bytes());
    try std.testing.expect(!st.placements.contains(103));
    try std.testing.expectEqual(@as(u64, 103), st.next_shard_id);
    try std.testing.expectEqualStrings("schema-author-v1", st.schemas.get("author").?.schema_bytes);

    // 3. Overlapping shard ID `create_collection` MUST also be a deterministic CAS no-op.
    const dup_sid = try encodeCommand(a, .{ .create_collection = .{
        .kind = "article",
        .fingerprint = @splat(0xB1),
        .schema_bytes = "schema-article-v1",
        .placements = &.{
            .{ .shard_id = 102, .kind = "article", .range_first = 0, .range_last = max_u64, .voters = &.{1}, .epoch = 1 },
        },
    } });
    defer dup_sid.release();
    try st.apply(3, 1, dup_sid.bytes());
    try std.testing.expect(!st.schemas.contains("article"));
    try std.testing.expectEqualStrings("author", st.placements.get(102).?.kind);

    // 4. Snapshot roundtrip preserves `next_shard_id`, schemas, and placements.
    const snap = try st.encodeSnapshot(a);
    defer a.free(snap);
    var restored = try MetaState.decodeSnapshot(a, snap);
    defer restored.deinit();
    try std.testing.expectEqual(@as(u64, 103), restored.next_shard_id);
    try std.testing.expect(restored.schemas.contains("author"));
    try std.testing.expectEqual(@as(usize, 2), restored.placements.count());

    // 5. While an active control-plane task (e.g. schema evolution) is open, both
    //    `create_collection` and `drop_collection` MUST be deterministic CAS no-ops.
    const active_st_id: [16]u8 = @splat(0x77);
    const open_st = try encodeCommand(a, .{ .put_schema_task = .{ .rec = .{
        .id = active_st_id,
        .request_digest = @splat(0x11),
        .decision = 0,
        .epoch = 1,
        .phase = 0, // preparing (active!)
        .cut_index = 1,
        .cut_visible = 1,
        .has_closed = false,
        .closed_index = 0,
        .closed_visible = 0,
        .has_activated = false,
        .activated_index = 0,
        .activated_visible = 0,
    } } });
    defer open_st.release();
    try restored.apply(4, 1, open_st.bytes());

    const busy_create = try encodeCommand(a, .{ .create_collection = .{
        .kind = "blocked_kind",
        .fingerprint = @splat(0xC1),
        .schema_bytes = "schema-blocked",
        .placements = &.{
            .{ .shard_id = 103, .kind = "blocked_kind", .range_first = 0, .range_last = max_u64, .voters = &.{1}, .epoch = 1 },
        },
    } });
    defer busy_create.release();
    try restored.apply(5, 1, busy_create.bytes());
    try std.testing.expect(!restored.schemas.contains("blocked_kind"));
    try std.testing.expect(!restored.placements.contains(103));

    const busy_drop = try encodeCommand(a, .{ .drop_collection = .{ .kind = "author" } });
    defer busy_drop.release();
    try restored.apply(6, 1, busy_drop.bytes());
    try std.testing.expect(restored.schemas.contains("author"));
    try std.testing.expectEqual(@as(usize, 2), restored.placements.count());

    // Complete schema task -> now `drop_collection` succeeds!
    const done_st = try encodeCommand(a, .{ .put_schema_task = .{ .rec = .{
        .id = active_st_id,
        .request_digest = @splat(0x11),
        .decision = 0,
        .epoch = 1,
        .phase = 4, // checkpointed (terminal)
        .cut_index = 1,
        .cut_visible = 1,
        .has_closed = true,
        .closed_index = 1,
        .closed_visible = 1,
        .has_activated = true,
        .activated_index = 1,
        .activated_visible = 1,
    } } });
    defer done_st.release();
    try restored.apply(7, 1, done_st.bytes());

    // 6. `drop_collection` atomically removes schema + placements, bumps `topology_epoch`,
    //    and keeps `next_shard_id` monotonic (never reusing dropped shard IDs).
    const drop = try encodeCommand(a, .{ .drop_collection = .{ .kind = "author" } });
    defer drop.release();
    try restored.apply(8, 1, drop.bytes());
    try std.testing.expect(!restored.schemas.contains("author"));
    try std.testing.expectEqual(@as(usize, 0), restored.placements.count());
    try std.testing.expect(restored.topology_epoch > ep1);
    try std.testing.expectEqual(@as(u64, 103), restored.next_shard_id);

    // Snapshot after dropping last collection roundtrips cleanly.
    const snap2 = try restored.encodeSnapshot(a);
    defer a.free(snap2);
    var restored2 = try MetaState.decodeSnapshot(a, snap2);
    defer restored2.deinit();
    try std.testing.expectEqual(@as(usize, 0), restored2.schemas.count());
    try std.testing.expectEqual(@as(usize, 0), restored2.placements.count());
    try std.testing.expectEqual(@as(u64, 103), restored2.next_shard_id);
    try std.testing.expect(restored2.topology_epoch > ep1);
}

test "ZS-369 MetaState put_by_query_task enforces 8-task cap without UB and put_schema/drop_collection are OOM-atomic" {
    const a = std.testing.allocator;

    // 1. Deterministic 8-active-task cap on `put_by_query_task`:
    //    insert 8 non-terminal tasks -> all 8 accepted; 9th non-terminal MUST be rejected;
    //    completing 1 task allows the 9th to succeed cleanly.
    {
        var ms = MetaState.init(a);
        defer ms.deinit();

        var idx: u64 = 1;
        for (0..8) |i| {
            var id: [16]u8 = @splat(0);
            id[0] = @intCast(i + 1);
            var tok: [16]u8 = @splat(0);
            tok[0] = @intCast(i + 1);
            const cmd = try encodeCommand(a, .{ .put_by_query_task = .{
                .id = id,
                .request_digest = @splat(@intCast(i + 1)),
                .op_kind = 1,
                .decision = 0,
                .phase = 0, // scanning (non-terminal)
                .owner_node = 1,
                .owner_boot = @splat(0x11),
                .coord_token = tok,
                .kinds = &.{"doc"},
                .message = "running",
            } });
            defer cmd.release();
            try ms.apply(idx, 1, cmd.bytes());
            idx += 1;
        }
        try std.testing.expectEqual(@as(usize, 8), ms.by_query_tasks.count());

        // 9th non-terminal task MUST be deterministically rejected.
        var id9: [16]u8 = @splat(0);
        id9[0] = 9;
        var tok9: [16]u8 = @splat(0);
        tok9[0] = 9;
        const cmd9 = try encodeCommand(a, .{ .put_by_query_task = .{
            .id = id9,
            .request_digest = @splat(9),
            .op_kind = 1,
            .decision = 0,
            .phase = 0,
            .owner_node = 1,
            .owner_boot = @splat(0x11),
            .coord_token = tok9,
            .kinds = &.{"doc"},
        } });
        defer cmd9.release();
        try ms.apply(idx, 1, cmd9.bytes());
        idx += 1;
        try std.testing.expect(!ms.by_query_tasks.contains(id9));
        try std.testing.expectEqual(@as(usize, 8), ms.by_query_tasks.count());

        // Mark task #1 terminal -> now 9th task is accepted!
        var id1: [16]u8 = @splat(0);
        id1[0] = 1;
        var tok1: [16]u8 = @splat(0);
        tok1[0] = 1;
        const done1 = try encodeCommand(a, .{ .put_by_query_task = .{
            .id = id1,
            .request_digest = @splat(1),
            .op_kind = 1,
            .decision = 1,
            .phase = 2, // terminal
            .owner_node = 1,
            .owner_boot = @splat(0x11),
            .coord_token = tok1,
            .kinds = &.{"doc"},
        } });
        defer done1.release();
        try ms.apply(idx, 1, done1.bytes());
        idx += 1;
        try ms.apply(idx, 1, cmd9.bytes());
        try std.testing.expect(ms.by_query_tasks.contains(id9));
    }

    // 2. OOM atomicity on `put_schema` update and `drop_collection`:
    //    forcing OOM on every allocation point MUST preserve existing schema + placements intact.
    {
        const create_cmd = try encodeCommand(a, .{ .create_collection = .{
            .kind = "item",
            .fingerprint = @splat(0xA1),
            .schema_bytes = "schema-v1",
            .placements = &.{
                .{ .shard_id = 101, .kind = "item", .range_first = 0, .range_last = std.math.maxInt(u64), .voters = &.{1}, .epoch = 1 },
            },
        } });
        defer create_cmd.release();
        const upd_cmd = try encodeCommand(a, .{ .put_schema = .{
            .kind = "item",
            .fingerprint = @splat(0xA2),
            .schema_bytes = "schema-v2-longer-bytes",
        } });
        defer upd_cmd.release();
        const drop_cmd = try encodeCommand(a, .{ .drop_collection = .{ .kind = "item" } });
        defer drop_cmd.release();

        // Inject OOM at every allocation index for `put_schema`: existing "schema-v1" MUST never disappear!
        var fail_idx: usize = 0;
        while (fail_idx < 16) : (fail_idx += 1) {
            var fa = std.testing.FailingAllocator.init(a, .{});
            var ms = MetaState.init(fa.allocator());
            defer ms.deinit();
            try ms.apply(1, 1, create_cmd.bytes());
            fa.fail_index = fa.alloc_index + fail_idx;
            const res = ms.apply(2, 1, upd_cmd.bytes());
            if (res) |_| {
                try std.testing.expectEqualStrings("schema-v2-longer-bytes", ms.schemas.get("item").?.schema_bytes);
                break;
            } else |err| {
                try std.testing.expectEqual(error.OutOfMemory, err);
                try std.testing.expectEqualStrings("schema-v1", ms.schemas.get("item").?.schema_bytes);
                try std.testing.expectEqual(@as(u64, 1), ms.applied_index);
            }
        }

        // Inject OOM at every allocation index for `drop_collection`: schema & placement MUST vanish together or stay together!
        fail_idx = 0;
        while (fail_idx < 16) : (fail_idx += 1) {
            var fa = std.testing.FailingAllocator.init(a, .{});
            var ms = MetaState.init(fa.allocator());
            defer ms.deinit();
            try ms.apply(1, 1, create_cmd.bytes());
            fa.fail_index = fa.alloc_index + fail_idx;
            const res = ms.apply(2, 1, drop_cmd.bytes());
            if (res) |_| {
                try std.testing.expect(!ms.schemas.contains("item"));
                try std.testing.expect(!ms.placements.contains(101));
                break;
            } else |err| {
                try std.testing.expectEqual(error.OutOfMemory, err);
                try std.testing.expect(ms.schemas.contains("item"));
                try std.testing.expect(ms.placements.contains(101));
                try std.testing.expectEqual(@as(u64, 1), ms.applied_index);
            }
        }
    }
}

test "ZS-370 MetaState ingest_session terminal phase immutability" {
    const a = std.testing.allocator;
    var ms = MetaState.init(a);
    defer ms.deinit();

    const id: [16]u8 = @splat(0x70);
    const open1 = try encodeCommand(a, .{ .ingest_session = .{
        .id = id,
        .epoch = 1,
        .phase = .open,
        .pages = 2,
        .total_items = 10,
        .succeeded = 10,
        .chain = @splat(1),
        .last_version = 100,
    } });
    defer open1.release();
    try ms.apply(1, 1, open1.bytes());
    try std.testing.expectEqual(IngestPhase.open, ms.ingest_sessions.get(id).?.phase);
    try std.testing.expectEqual(@as(u64, 2), ms.ingest_sessions.get(id).?.pages);

    // Stale lower-page `.open` must not regress `.open` progress.
    const open_stale = try encodeCommand(a, .{ .ingest_session = .{
        .id = id,
        .epoch = 1,
        .phase = .open,
        .pages = 1,
        .total_items = 5,
        .succeeded = 5,
        .chain = @splat(0),
        .last_version = 50,
    } });
    defer open_stale.release();
    try ms.apply(2, 1, open_stale.bytes());
    try std.testing.expectEqual(@as(u64, 2), ms.ingest_sessions.get(id).?.pages);

    // Transition `.open` -> `.committed`.
    const committed = try encodeCommand(a, .{ .ingest_session = .{
        .id = id,
        .epoch = 1,
        .phase = .committed,
        .pages = 2,
        .total_items = 10,
        .succeeded = 10,
        .chain = @splat(1),
        .last_version = 100,
    } });
    defer committed.release();
    try ms.apply(3, 1, committed.bytes());
    try std.testing.expectEqual(IngestPhase.committed, ms.ingest_sessions.get(id).?.phase);

    // Delayed `.aborted` or `.open` MUST NOT overwrite `.committed`!
    const aborted = try encodeCommand(a, .{ .ingest_session = .{
        .id = id,
        .epoch = 1,
        .phase = .aborted,
        .pages = 2,
        .total_items = 10,
        .succeeded = 10,
        .chain = @splat(1),
        .last_version = 100,
    } });
    defer aborted.release();
    try ms.apply(4, 1, aborted.bytes());
    try std.testing.expectEqual(IngestPhase.committed, ms.ingest_sessions.get(id).?.phase);
    try std.testing.expectEqual(@as(u64, 4), ms.applied_index);
    try ms.apply(5, 1, open1.bytes());
    try std.testing.expectEqual(IngestPhase.committed, ms.ingest_sessions.get(id).?.phase);
    try std.testing.expectEqual(@as(u64, 5), ms.applied_index);
}

test "ZS-371 MetaState control-plane terminal immutability, pending schema payload, and atomic restore schema upsert" {
    const a = std.testing.allocator;
    var ms = MetaState.init(a);
    defer ms.deinit();

    // 1. Schema task: `.preparing` -> `.closed` (with `pending_def_bytes`) blocks `.aborted`/`.preparing`,
    //    round-trips owner & pending_def_bytes through snapshot, and clears payload on `.checkpointed`.
    const sid: [16]u8 = @splat(0x31);
    const owner_boot: [16]u8 = @splat(0xB1);
    const s_prep = try encodeCommand(a, .{ .put_schema_task = .{ .rec = .{
        .id = sid,
        .request_digest = @splat(1),
        .decision = 0,
        .epoch = 1,
        .phase = 0,
        .cut_index = 1,
        .cut_visible = 1,
        .has_closed = false,
        .closed_index = 0,
        .closed_visible = 0,
        .has_activated = false,
        .activated_index = 0,
        .activated_visible = 0,
        .owner_node = 7,
        .owner_boot = owner_boot,
    } } });
    defer s_prep.release();
    try ms.apply(1, 1, s_prep.bytes());
    try std.testing.expect(ms.hasActiveControlPlaneTask());

    const s_closed = try encodeCommand(a, .{ .put_schema_task = .{
        .rec = .{
            .id = sid,
            .request_digest = @splat(1),
            .decision = 0,
            .epoch = 1,
            .phase = 1, // closed
            .cut_index = 1,
            .cut_visible = 1,
            .has_closed = true,
            .closed_index = 2,
            .closed_visible = 2,
            .has_activated = false,
            .activated_index = 0,
            .activated_visible = 0,
            .owner_node = 7,
            .owner_boot = owner_boot,
        },
        .pending_def_bytes = "BRSCHEMA-payload-v2",
    } });
    defer s_closed.release();
    try ms.apply(2, 1, s_closed.bytes());
    try std.testing.expectEqual(@as(u8, 1), ms.schema_tasks.get(sid).?.phase);
    try std.testing.expectEqualStrings("BRSCHEMA-payload-v2", ms.pending_schema_def_bytes);

    // Delayed `.aborted` (2) or regression `.preparing` (0) MUST be blocked once `.closed`!
    const s_abort = try encodeCommand(a, .{ .put_schema_task = .{ .rec = .{
        .id = sid,
        .request_digest = @splat(1),
        .decision = 0,
        .epoch = 1,
        .phase = 2,
        .cut_index = 1,
        .cut_visible = 1,
        .has_closed = false,
        .closed_index = 0,
        .closed_visible = 0,
        .has_activated = false,
        .activated_index = 0,
        .activated_visible = 0,
    } } });
    defer s_abort.release();
    try ms.apply(3, 1, s_abort.bytes());
    try std.testing.expectEqual(@as(u8, 1), ms.schema_tasks.get(sid).?.phase);
    try ms.apply(4, 1, s_prep.bytes());
    try std.testing.expectEqual(@as(u8, 1), ms.schema_tasks.get(sid).?.phase);

    // Snapshot round-trip preserves `owner_node`, `owner_boot`, and `pending_schema_def_bytes`.
    const snap = try ms.encodeSnapshot(a);
    defer a.free(snap);
    var ms2 = try MetaState.decodeSnapshot(a, snap);
    defer ms2.deinit();
    try std.testing.expectEqual(@as(u64, 7), ms2.schema_tasks.get(sid).?.owner_node);
    try std.testing.expectEqualSlices(u8, &owner_boot, &ms2.schema_tasks.get(sid).?.owner_boot);
    try std.testing.expectEqualStrings("BRSCHEMA-payload-v2", ms2.pending_schema_def_bytes);

    // `.checkpointed` (4) clears `pending_schema_def_bytes` and becomes strictly immutable.
    const s_done = try encodeCommand(a, .{ .put_schema_task = .{ .rec = .{
        .id = sid,
        .request_digest = @splat(1),
        .decision = 0,
        .epoch = 1,
        .phase = 4,
        .cut_index = 1,
        .cut_visible = 1,
        .has_closed = true,
        .closed_index = 2,
        .closed_visible = 2,
        .has_activated = true,
        .activated_index = 5,
        .activated_visible = 5,
    } } });
    defer s_done.release();
    try ms2.apply(5, 1, s_done.bytes());
    try std.testing.expectEqual(@as(u8, 4), ms2.schema_tasks.get(sid).?.phase);
    try std.testing.expectEqual(@as(usize, 0), ms2.pending_schema_def_bytes.len);
    try std.testing.expect(!ms2.hasActiveControlPlaneTask());
    try ms2.apply(6, 1, s_abort.bytes());
    try std.testing.expectEqual(@as(u8, 4), ms2.schema_tasks.get(sid).?.phase);

    // 2. Membership and owner tasks: terminal immutability + owner metadata preserved.
    const mid: [16]u8 = @splat(0x32);
    const m_done = try encodeCommand(a, .{ .put_membership_task = .{
        .id = mid,
        .request_digest = @splat(2),
        .decision = 0,
        .started = 6,
        .completed = 7,
        .owner_node = 3,
        .owner_boot = owner_boot,
    } });
    defer m_done.release();
    try ms2.apply(7, 1, m_done.bytes());
    const m_reopen = try encodeCommand(a, .{ .put_membership_task = .{
        .id = mid,
        .request_digest = @splat(2),
        .decision = 0,
        .started = 6,
        .completed = 0,
    } });
    defer m_reopen.release();
    try ms2.apply(8, 1, m_reopen.bytes());
    try std.testing.expectEqual(@as(u64, 7), ms2.membership_tasks.get(mid).?.completed);

    const oid: [16]u8 = @splat(0x33);
    const o_done = try encodeCommand(a, .{ .put_owner_task = .{
        .id = oid,
        .scope = 101,
        .request_digest = @splat(3),
        .decision = 0,
        .phase = 1,
        .owner = 2,
        .started = 8,
        .completed = 9,
        .owner_node = 4,
        .owner_boot = owner_boot,
    } });
    defer o_done.release();
    try ms2.apply(9, 1, o_done.bytes());
    const o_reopen = try encodeCommand(a, .{ .put_owner_task = .{
        .id = oid,
        .scope = 101,
        .request_digest = @splat(3),
        .decision = 0,
        .phase = 0,
        .owner = 1,
        .started = 8,
        .completed = 0,
    } });
    defer o_reopen.release();
    try ms2.apply(10, 1, o_reopen.bytes());
    try std.testing.expectEqual(@as(u8, 1), ms2.owner_tasks.get(oid).?.phase);

    // 3. `install_restored_topology` atomically upserts schemas + placements in ONE entry.
    const inst = try encodeCommand(a, .{ .install_restored_topology = .{
        .remove_shards = &.{},
        .upsert_placements = &.{
            .{ .shard_id = 501, .kind = "restored_doc", .range_first = 0, .range_last = std.math.maxInt(u64), .voters = &.{1}, .epoch = 2 },
        },
        .remove_schemas = &.{},
        .upsert_schemas = &.{
            .{ .kind = "restored_doc", .fingerprint = @splat(0xEE), .schema_bytes = "restored-schema-v1" },
        },
    } });
    defer inst.release();
    try ms2.apply(11, 1, inst.bytes());
    try std.testing.expect(ms2.placements.contains(501));
    try std.testing.expectEqualStrings("restored-schema-v1", ms2.schemas.get("restored_doc").?.schema_bytes);
}

test "ZS-359 MetaState deterministically prunes all terminal task/session maps, preserves active entries, and skip-decodes legacy sessions" {
    const a = std.testing.allocator;
    const cap = MetaState.max_retained_terminal_entries;
    const total_term: usize = cap + 12;

    const mkId = struct {
        fn f(prefix: u8, n: u32) [16]u8 {
            var id: [16]u8 = @splat(0);
            id[0] = prefix;
            std.mem.writeInt(u32, id[12..16], n, .big);
            return id;
        }
    }.f;

    var cmds: std.ArrayList(*t.Buffer) = .empty;
    defer {
        for (cmds.items) |buf| buf.release();
        cmds.deinit(a);
    }

    // 1. Ingest sessions: 2 active `.open` sessions + `total_term` terminal sessions.
    for (0..2) |i| {
        try cmds.append(a, try encodeCommand(a, .{ .ingest_session = .{
            .id = mkId(0xA0, @intCast(i)),
            .epoch = 1,
            .phase = .open,
            .pages = 1,
            .total_items = 1,
            .succeeded = 1,
            .chain = @splat(0x01),
            .last_version = 1,
        } }));
    }
    for (0..total_term) |i| {
        try cmds.append(a, try encodeCommand(a, .{ .ingest_session = .{
            .id = mkId(0xA1, @intCast(i)),
            .epoch = 1,
            .phase = if (i % 2 == 0) .committed else .aborted,
            .pages = 1,
            .total_items = 1,
            .succeeded = 1,
            .chain = @splat(0x02),
            .last_version = @intCast(i + 1),
        } }));
    }

    // 2. Schema tasks: `total_term` terminal (`checkpointed`/`aborted`) + 1 active (`preparing`).
    for (0..total_term) |i| {
        try cmds.append(a, try encodeCommand(a, .{ .put_schema_task = .{ .rec = .{
            .id = mkId(0xB1, @intCast(i)),
            .request_digest = @splat(0x11),
            .decision = 0,
            .epoch = @intCast(i + 1),
            .phase = if (i % 2 == 0) 4 else 2,
            .cut_index = @intCast(i + 1),
            .cut_visible = @intCast(i + 1),
            .has_closed = false,
            .closed_index = 0,
            .closed_visible = 0,
            .has_activated = (i % 2 == 0),
            .activated_index = if (i % 2 == 0) @intCast(i + 10) else 0,
            .activated_visible = if (i % 2 == 0) @intCast(i + 10) else 0,
        } } }));
    }
    const active_schema_id = mkId(0xB0, 1);
    try cmds.append(a, try encodeCommand(a, .{ .put_schema_task = .{ .rec = .{
        .id = active_schema_id,
        .request_digest = @splat(0x12),
        .decision = 0,
        .epoch = 9999,
        .phase = 0,
        .cut_index = 1,
        .cut_visible = 1,
        .has_closed = false,
        .closed_index = 0,
        .closed_visible = 0,
        .has_activated = false,
        .activated_index = 0,
        .activated_visible = 0,
    } } }));
    // Close active schema task before creating other control-plane tasks (global mutex), then re-open active check on owner tasks.
    try cmds.append(a, try encodeCommand(a, .{ .put_schema_task = .{ .rec = .{
        .id = active_schema_id,
        .request_digest = @splat(0x12),
        .decision = 0,
        .epoch = 9999,
        .phase = 4,
        .cut_index = 1,
        .cut_visible = 1,
        .has_closed = true,
        .closed_index = 9999,
        .closed_visible = 9999,
        .has_activated = true,
        .activated_index = 10_000,
        .activated_visible = 10_000,
    } } }));

    // 3. Layout tasks: `total_term` terminal (`completed`/`cancelled`).
    for (0..total_term) |i| {
        try cmds.append(a, try encodeCommand(a, .{ .put_layout_task = .{
            .id = mkId(0xC1, @intCast(i)),
            .request_digest = @splat(0x21),
            .decision = 0,
            .phase = if (i % 2 == 0) 2 else 3,
            .started = @intCast(i + 1),
            .activated = @intCast(i + 2),
            .completed = @intCast(i + 100),
            .owner_node = 1,
            .owner_boot = @splat(0x01),
            .expected_epoch = 1,
            .cutover_committed = (i % 2 == 0),
        } }));
    }

    // 4. Membership tasks: `total_term` terminal (`completed != 0`).
    for (0..total_term) |i| {
        try cmds.append(a, try encodeCommand(a, .{ .put_membership_task = .{
            .id = mkId(0xD1, @intCast(i)),
            .request_digest = @splat(0x31),
            .decision = 0,
            .started = @intCast(i + 1),
            .completed = @intCast(i + 200),
            .owner_node = 1,
            .owner_boot = @splat(0x01),
        } }));
    }

    // 5. Owner tasks: 1 active (`phase == 0`) + `total_term` terminal (`phase == 1`).
    const active_owner_id = mkId(0xE0, 1);
    try cmds.append(a, try encodeCommand(a, .{ .put_owner_task = .{
        .id = active_owner_id,
        .scope = 500,
        .request_digest = @splat(0x40),
        .decision = 0,
        .phase = 0,
        .owner = 1,
        .started = 1,
        .completed = 0,
        .owner_node = 1,
        .owner_boot = @splat(0x01),
    } }));
    for (0..total_term) |i| {
        try cmds.append(a, try encodeCommand(a, .{ .put_owner_task = .{
            .id = mkId(0xE1, @intCast(i)),
            .scope = 101,
            .request_digest = @splat(0x41),
            .decision = 0,
            .phase = 1,
            .owner = 1,
            .started = @intCast(i + 1),
            .completed = @intCast(i + 300),
            .owner_node = 1,
            .owner_boot = @splat(0x01),
        } }));
    }

    // Replay full stream on `ms_a`, and mid-stream snapshot + tail replay on `ms_b` to prove
    // snapshot-crossing deterministic pruning equivalence across replicas!
    var ms_a = MetaState.init(a);
    defer ms_a.deinit();
    var ms_b = MetaState.init(a);
    defer ms_b.deinit();

    const snap_at = cmds.items.len / 2;
    for (cmds.items, 0..) |buf, idx| {
        const log_idx: u64 = @intCast(idx + 1);
        try ms_a.apply(log_idx, 1, buf.bytes());
        if (idx + 1 == snap_at) {
            const snap = try ms_a.encodeSnapshot(a);
            defer a.free(snap);
            ms_b.deinit();
            ms_b = try MetaState.decodeSnapshot(a, snap);
        } else if (idx + 1 > snap_at) {
            try ms_b.apply(log_idx, 1, buf.bytes());
        }
    }

    // All 5 newly pruned maps MUST be capped at `max_retained_terminal_entries` (256),
    // while active entries are NEVER evicted!
    try std.testing.expectEqual(cap, ms_a.ingest_sessions.count());
    try std.testing.expect(ms_a.ingest_sessions.contains(mkId(0xA0, 0)));
    try std.testing.expect(ms_a.ingest_sessions.contains(mkId(0xA0, 1)));
    try std.testing.expect(!ms_a.ingest_sessions.contains(mkId(0xA1, 0)));
    try std.testing.expect(ms_a.ingest_sessions.contains(mkId(0xA1, @intCast(total_term - 1))));

    try std.testing.expectEqual(cap, ms_a.schema_tasks.count());
    try std.testing.expect(ms_a.schema_tasks.contains(active_schema_id));
    try std.testing.expect(!ms_a.schema_tasks.contains(mkId(0xB1, 1))); // smallest primary key (aborted i=1 -> key=2) evicted

    try std.testing.expectEqual(cap, ms_a.layout_tasks.count());
    try std.testing.expect(!ms_a.layout_tasks.contains(mkId(0xC1, 0)));
    try std.testing.expect(ms_a.layout_tasks.contains(mkId(0xC1, @intCast(total_term - 1))));

    try std.testing.expectEqual(cap, ms_a.membership_tasks.count());
    try std.testing.expect(!ms_a.membership_tasks.contains(mkId(0xD1, 0)));
    try std.testing.expect(ms_a.membership_tasks.contains(mkId(0xD1, @intCast(total_term - 1))));

    try std.testing.expectEqual(cap, ms_a.owner_tasks.count());
    try std.testing.expect(ms_a.owner_tasks.contains(active_owner_id));
    try std.testing.expect(!ms_a.owner_tasks.contains(mkId(0xE1, 0)));
    try std.testing.expect(ms_a.owner_tasks.contains(mkId(0xE1, @intCast(total_term - 1))));

    // Replica `ms_b` (loaded from mid-stream snapshot + tail) MUST hold the EXACT same retained IDs!
    try std.testing.expectEqual(ms_a.ingest_sessions.count(), ms_b.ingest_sessions.count());
    try std.testing.expectEqual(ms_a.schema_tasks.count(), ms_b.schema_tasks.count());
    try std.testing.expectEqual(ms_a.layout_tasks.count(), ms_b.layout_tasks.count());
    try std.testing.expectEqual(ms_a.membership_tasks.count(), ms_b.membership_tasks.count());
    try std.testing.expectEqual(ms_a.owner_tasks.count(), ms_b.owner_tasks.count());
    {
        var it = ms_a.ingest_sessions.keyIterator();
        while (it.next()) |k| try std.testing.expect(ms_b.ingest_sessions.contains(k.*));
    }
    {
        var it = ms_a.schema_tasks.keyIterator();
        while (it.next()) |k| try std.testing.expect(ms_b.schema_tasks.contains(k.*));
    }
    {
        var it = ms_a.layout_tasks.keyIterator();
        while (it.next()) |k| try std.testing.expect(ms_b.layout_tasks.contains(k.*));
    }
    {
        var it = ms_a.membership_tasks.keyIterator();
        while (it.next()) |k| try std.testing.expect(ms_b.membership_tasks.contains(k.*));
    }
    {
        var it = ms_a.owner_tasks.keyIterator();
        while (it.next()) |k| try std.testing.expect(ms_b.owner_tasks.contains(k.*));
    }

    // 6. Active `.open` ingest sessions > cap are NEVER evicted!
    var ms_open = MetaState.init(a);
    defer ms_open.deinit();
    for (0..cap + 5) |i| {
        const b = try encodeCommand(a, .{ .ingest_session = .{
            .id = mkId(0xF0, @intCast(i)),
            .epoch = 1,
            .phase = .open,
            .pages = 0,
            .total_items = 0,
            .succeeded = 0,
            .chain = @splat(0),
            .last_version = 0,
        } });
        defer b.release();
        try ms_open.apply(@intCast(i + 1), 1, b.bytes());
    }
    try std.testing.expectEqual(cap + 5, ms_open.ingest_sessions.count());

    // 7. Legacy tags 2 (`open_session`) and 3 (`close_session`) + legacy `sessions` snapshot entries skip-decode cleanly.
    var leg_open = codec.Writer{ .allocator = a };
    defer leg_open.deinit();
    try leg_open.bytes.appendSlice(a, magic);
    try leg_open.int(u8, 2);
    try leg_open.int(u64, 1);
    try leg_open.int(u64, 42);
    try leg_open.bytes.appendSlice(a, &@as([16]u8, @splat(0x77)));
    try ms_open.apply(cap + 10, 1, leg_open.bytes.items);

    var leg_close = codec.Writer{ .allocator = a };
    defer leg_close.deinit();
    try leg_close.bytes.appendSlice(a, magic);
    try leg_close.int(u8, 3);
    try leg_close.int(u64, 42);
    try ms_open.apply(cap + 11, 1, leg_close.bytes.items);

    var leg_bad = codec.Writer{ .allocator = a };
    defer leg_bad.deinit();
    try leg_bad.bytes.appendSlice(a, magic);
    try leg_bad.int(u8, 2);
    try leg_bad.int(u64, 1);
    try leg_bad.int(u64, 0);
    try leg_bad.bytes.appendSlice(a, &@as([16]u8, @splat(0x77)));
    try std.testing.expectError(error.CorruptRecord, ms_open.apply(cap + 12, 1, leg_bad.bytes.items));

    // Craft a legacy `BRMETAS2` snapshot containing 2 legacy `sessions` records and verify skip-decode!
    var leg_snap = codec.Writer{ .allocator = a };
    defer leg_snap.deinit();
    try leg_snap.bytes.appendSlice(a, snapshot_magic);
    try leg_snap.int(u64, 9); // applied_index
    try leg_snap.int(u64, 2); // applied_term
    try leg_snap.int(u64, 3); // topology_epoch
    try leg_snap.int(u64, 7); // legacy next_session_id
    try leg_snap.int(u32, 0); // legacy nodes count
    try leg_snap.int(u32, 2); // legacy sessions count = 2
    for (0..2) |i| {
        try leg_snap.int(u64, @intCast(i + 1)); // session_id
        try leg_snap.int(u64, 1); // node_id
        try leg_snap.bytes.appendSlice(a, &@as([16]u8, @splat(@intCast(i + 1)))); // boot
        try leg_snap.int(u8, 1); // active
    }
    try leg_snap.int(u32, 0); // schemas
    try leg_snap.int(u32, 0); // placements
    try leg_snap.int(u32, 0); // ingest_sessions
    try leg_snap.int(u32, 0); // schema_tasks
    try leg_snap.int(u32, 0); // layout_tasks
    try leg_snap.int(u32, 0); // membership_tasks
    try leg_snap.int(u32, 0); // owner_tasks
    try leg_snap.int(u32, 0); // shard_owners
    try leg_snap.int(u8, 0); // has_meta_membership
    try leg_snap.int(u32, 0); // meta_voters
    try leg_snap.int(u32, 0); // meta_learners

    var ms_leg = try MetaState.decodeSnapshot(a, leg_snap.bytes.items);
    defer ms_leg.deinit();
    try std.testing.expectEqual(@as(u64, 9), ms_leg.applied_index);
    try std.testing.expectEqual(@as(u64, 3), ms_leg.topology_epoch);
    try std.testing.expect(!ms_leg.restore_cutover_fenced);
}

test "ZS-385 MetaState enforces restore epoch/task fencing, cutover_committed, restore_cutover_fenced, phase monotonicity, and [C-1] owner CAS" {
    const a = std.testing.allocator;
    var ms = MetaState.init(a);
    defer ms.deinit();

    const boot1: [16]u8 = @splat(0x11);
    const boot2: [16]u8 = @splat(0x22);
    const digest1: [32]u8 = @splat(0xAA);
    const digest2: [32]u8 = @splat(0xBB);

    // 1. `[C-1]` cross-owner non-terminal overwrite rejection across schema, layout, membership, owner, backup, restore.
    const sid: [16]u8 = @splat(0x01);
    {
        const s1 = try encodeCommand(a, .{ .put_schema_task = .{ .rec = .{
            .id = sid,
            .request_digest = digest1,
            .decision = 0,
            .epoch = 1,
            .phase = 0,
            .cut_index = 1,
            .cut_visible = 1,
            .has_closed = false,
            .closed_index = 0,
            .closed_visible = 0,
            .has_activated = false,
            .activated_index = 0,
            .activated_visible = 0,
            .owner_node = 1,
            .owner_boot = boot1,
        } } });
        defer s1.release();
        try ms.apply(1, 1, s1.bytes());

        const s2 = try encodeCommand(a, .{ .put_schema_task = .{ .rec = .{
            .id = sid,
            .request_digest = digest1,
            .decision = 0,
            .epoch = 1,
            .phase = 0,
            .cut_index = 2,
            .cut_visible = 2,
            .has_closed = false,
            .closed_index = 0,
            .closed_visible = 0,
            .has_activated = false,
            .activated_index = 0,
            .activated_visible = 0,
            .owner_node = 2,
            .owner_boot = boot2,
        } } });
        defer s2.release();
        try ms.apply(2, 1, s2.bytes());
        try std.testing.expectEqual(@as(u64, 1), ms.schema_tasks.get(sid).?.owner_node);

        // Authorized terminal abort by another node still succeeds.
        const s_abort = try encodeCommand(a, .{ .put_schema_task = .{ .rec = .{
            .id = sid,
            .request_digest = digest1,
            .decision = 0,
            .epoch = 1,
            .phase = 2,
            .cut_index = 1,
            .cut_visible = 1,
            .has_closed = false,
            .closed_index = 0,
            .closed_visible = 0,
            .has_activated = false,
            .activated_index = 0,
            .activated_visible = 0,
            .owner_node = 2,
            .owner_boot = boot2,
        } } });
        defer s_abort.release();
        try ms.apply(3, 1, s_abort.bytes());
        try std.testing.expectEqual(@as(u8, 2), ms.schema_tasks.get(sid).?.phase);
    }

    const lid: [16]u8 = @splat(0x02);
    {
        const l1 = try encodeCommand(a, .{ .put_layout_task = .{
            .id = lid,
            .request_digest = digest1,
            .decision = 0,
            .phase = 0,
            .started = 4,
            .activated = 0,
            .completed = 0,
            .owner_node = 1,
            .owner_boot = boot1,
            .expected_epoch = 0,
        } });
        defer l1.release();
        try ms.apply(4, 1, l1.bytes());

        const l2 = try encodeCommand(a, .{ .put_layout_task = .{
            .id = lid,
            .request_digest = digest1,
            .decision = 0,
            .phase = 0,
            .started = 5,
            .activated = 0,
            .completed = 0,
            .owner_node = 2,
            .owner_boot = boot2,
            .expected_epoch = 0,
        } });
        defer l2.release();
        try ms.apply(5, 1, l2.bytes());
        try std.testing.expectEqual(@as(u64, 1), ms.layout_tasks.get(lid).?.owner_node);

        const l_cancel = try encodeCommand(a, .{ .put_layout_task = .{
            .id = lid,
            .request_digest = digest1,
            .decision = 0,
            .phase = 3,
            .started = 4,
            .activated = 0,
            .completed = 6,
            .owner_node = 2,
            .owner_boot = boot2,
            .expected_epoch = 0,
        } });
        defer l_cancel.release();
        try ms.apply(6, 1, l_cancel.bytes());
        try std.testing.expectEqual(@as(u8, 3), ms.layout_tasks.get(lid).?.phase);
    }

    // Backup task: [C-1] CAS, phase regression rejection, and `decision != 0` terminal immutability.
    const bid: [16]u8 = @splat(0x03);
    {
        const b1 = try encodeCommand(a, .{ .put_backup_task = .{
            .id = bid,
            .request_digest = digest1,
            .decision = 0,
            .phase = 1, // capturing
            .started = 7,
            .owner_node = 1,
            .owner_boot = boot1,
        } });
        defer b1.release();
        try ms.apply(7, 1, b1.bytes());

        // Cross-owner non-terminal overwrite dropped.
        const b_other = try encodeCommand(a, .{ .put_backup_task = .{
            .id = bid,
            .request_digest = digest1,
            .decision = 0,
            .phase = 2,
            .started = 7,
            .owner_node = 2,
            .owner_boot = boot2,
        } });
        defer b_other.release();
        try ms.apply(8, 1, b_other.bytes());
        try std.testing.expectEqual(@as(u64, 1), ms.backup_tasks.get(bid).?.owner_node);
        try std.testing.expectEqual(@as(u8, 1), ms.backup_tasks.get(bid).?.phase);

        // Same-owner phase regression (1 -> 0) dropped.
        const b_reg = try encodeCommand(a, .{ .put_backup_task = .{
            .id = bid,
            .request_digest = digest1,
            .decision = 0,
            .phase = 0,
            .started = 7,
            .owner_node = 1,
            .owner_boot = boot1,
        } });
        defer b_reg.release();
        try ms.apply(9, 1, b_reg.bytes());
        try std.testing.expectEqual(@as(u8, 1), ms.backup_tasks.get(bid).?.phase);

        // Non-zero decision makes backup task terminal & immutable.
        const b_rej = try encodeCommand(a, .{ .put_backup_task = .{
            .id = bid,
            .request_digest = digest1,
            .decision = 3, // invalid_repo
            .phase = 1,
            .started = 7,
            .completed = 10,
            .owner_node = 1,
            .owner_boot = boot1,
        } });
        defer b_rej.release();
        try ms.apply(10, 1, b_rej.bytes());
        const b_after_rej = try encodeCommand(a, .{ .put_backup_task = .{
            .id = bid,
            .request_digest = digest1,
            .decision = 0,
            .phase = 3,
            .started = 7,
            .completed = 11,
            .owner_node = 1,
            .owner_boot = boot1,
        } });
        defer b_after_rej.release();
        try ms.apply(11, 1, b_after_rej.bytes());
        try std.testing.expectEqual(@as(u8, 3), ms.backup_tasks.get(bid).?.decision);
        try std.testing.expectEqual(@as(u8, 1), ms.backup_tasks.get(bid).?.phase);
    }

    // 2. Restore task: `.rebuilding` trips `restore_cutover_fenced`, mid-cutover failure keeps it set
    //    across snapshots, and fenced `install_restored_topology` is rejected deterministically.
    const rid_fail: [16]u8 = @splat(0x04);
    {
        const r1 = try encodeCommand(a, .{ .put_restore_task = .{
            .id = rid_fail,
            .request_digest = digest1,
            .decision = 0,
            .phase = 2, // installing
            .started = 12,
            .owner_node = 1,
            .owner_boot = boot1,
            .expected_epoch = ms.topology_epoch,
        } });
        defer r1.release();
        try ms.apply(12, 1, r1.bytes());
        try std.testing.expect(!ms.restore_cutover_fenced);

        // Cross-owner overwrite rejected.
        const r_other = try encodeCommand(a, .{ .put_restore_task = .{
            .id = rid_fail,
            .request_digest = digest1,
            .decision = 0,
            .phase = 2,
            .started = 12,
            .owner_node = 2,
            .owner_boot = boot2,
            .expected_epoch = ms.topology_epoch,
        } });
        defer r_other.release();
        try ms.apply(13, 1, r_other.bytes());
        try std.testing.expectEqual(@as(u64, 1), ms.restore_tasks.get(rid_fail).?.owner_node);

        // Entering `.rebuilding` sets `restore_cutover_fenced = true`.
        const r_reb = try encodeCommand(a, .{ .put_restore_task = .{
            .id = rid_fail,
            .request_digest = digest1,
            .decision = 0,
            .phase = 3, // rebuilding
            .started = 12,
            .owner_node = 1,
            .owner_boot = boot1,
            .expected_epoch = ms.topology_epoch,
        } });
        defer r_reb.release();
        try ms.apply(14, 1, r_reb.bytes());
        try std.testing.expect(ms.restore_cutover_fenced);

        // Orphan reconciler fences `topology_epoch` (`0 -> 1`) and marks task failed.
        const fence = try encodeCommand(a, .{ .fence_topology_epoch = .{ .expected_topology_epoch = 0 } });
        defer fence.release();
        try ms.apply(15, 1, fence.bytes());
        try std.testing.expectEqual(@as(u64, 1), ms.topology_epoch);

        // Delayed `install_restored_topology` carrying stale epoch `0` MUST be rejected as a no-op!
        const stale_inst = try encodeCommand(a, .{ .install_restored_topology = .{
            .remove_shards = &.{},
            .upsert_placements = &.{
                .{ .shard_id = 701, .kind = "stale_doc", .range_first = 0, .range_last = std.math.maxInt(u64), .voters = &.{1}, .epoch = 2 },
            },
            .upsert_schemas = &.{
                .{ .kind = "stale_doc", .fingerprint = @splat(0x11), .schema_bytes = "stale-v1" },
            },
            .expected_topology_epoch = 0,
            .task_id = rid_fail,
        } });
        defer stale_inst.release();
        try ms.apply(16, 1, stale_inst.bytes());
        try std.testing.expect(!ms.placements.contains(701));
        try std.testing.expect(!ms.restore_tasks.get(rid_fail).?.cutover_committed);

        // Mark `rid_fail` failed mid-cutover: `restore_cutover_fenced` MUST remain `true` across snapshot!
        const r_fail = try encodeCommand(a, .{ .put_restore_task = .{
            .id = rid_fail,
            .request_digest = digest1,
            .decision = 0,
            .phase = 5, // failed
            .started = 12,
            .completed = 17,
            .owner_node = 1,
            .owner_boot = boot1,
            .message = "cutover_fenced:coordinator_lost",
        } });
        defer r_fail.release();
        try ms.apply(17, 1, r_fail.bytes());
        try std.testing.expect(ms.restore_cutover_fenced);
        try std.testing.expect(!ms.hasActiveRestoreTask());

        const snap = try ms.encodeSnapshot(a);
        defer a.free(snap);
        var ms2 = try MetaState.decodeSnapshot(a, snap);
        defer ms2.deinit();
        try std.testing.expect(ms2.restore_cutover_fenced);
        try std.testing.expectEqual(@as(u64, 0), ms2.restore_tasks.get(rid_fail).?.expected_epoch);
        try std.testing.expect(!ms2.restore_tasks.get(rid_fail).?.cutover_committed);
    }

    // 3. Recovery restore #2: succeeds with matching `expected_topology_epoch` & `task_id`,
    //    atomically latches `cutover_committed = true`, rejects post-cutover `.failed`,
    //    persists across snapshot, and clears `restore_cutover_fenced` on `.completed`.
    const rid_ok: [16]u8 = @splat(0x05);
    {
        const cur_ep = ms.topology_epoch;
        const r_ok_start = try encodeCommand(a, .{ .put_restore_task = .{
            .id = rid_ok,
            .request_digest = digest2,
            .decision = 0,
            .phase = 3, // rebuilding
            .started = 18,
            .owner_node = 2,
            .owner_boot = boot2,
            .expected_epoch = cur_ep,
        } });
        defer r_ok_start.release();
        try ms.apply(18, 1, r_ok_start.bytes());

        const inst_ok = try encodeCommand(a, .{ .install_restored_topology = .{
            .remove_shards = &.{},
            .upsert_placements = &.{
                .{ .shard_id = 702, .kind = "ok_doc", .range_first = 0, .range_last = std.math.maxInt(u64), .voters = &.{ 1, 2 }, .epoch = 3 },
            },
            .upsert_schemas = &.{
                .{ .kind = "ok_doc", .fingerprint = @splat(0x22), .schema_bytes = "ok-v1" },
            },
            .expected_topology_epoch = cur_ep,
            .task_id = rid_ok,
        } });
        defer inst_ok.release();
        try ms.apply(19, 1, inst_ok.bytes());
        try std.testing.expect(ms.placements.contains(702));
        try std.testing.expectEqual(cur_ep + 1, ms.topology_epoch);
        try std.testing.expect(ms.restore_tasks.get(rid_ok).?.cutover_committed);

        // Racing orphan `.failed` AFTER `cutover_committed == true` MUST be rejected!
        const r_bad_fail = try encodeCommand(a, .{ .put_restore_task = .{
            .id = rid_ok,
            .request_digest = digest2,
            .decision = 0,
            .phase = 5, // failed
            .started = 18,
            .completed = 20,
            .owner_node = 2,
            .owner_boot = boot2,
            .message = "cutover_fenced:coordinator_lost",
        } });
        defer r_bad_fail.release();
        try ms.apply(20, 1, r_bad_fail.bytes());
        try std.testing.expectEqual(@as(u8, 3), ms.restore_tasks.get(rid_ok).?.phase);
        try std.testing.expect(ms.restore_tasks.get(rid_ok).?.cutover_committed);

        // Snapshot preserves `expected_epoch` + `cutover_committed = true` + `restore_cutover_fenced = true`.
        const snap = try ms.encodeSnapshot(a);
        defer a.free(snap);
        var ms_snap = try MetaState.decodeSnapshot(a, snap);
        defer ms_snap.deinit();
        try std.testing.expect(ms_snap.restore_cutover_fenced);
        try std.testing.expectEqual(cur_ep, ms_snap.restore_tasks.get(rid_ok).?.expected_epoch);
        try std.testing.expect(ms_snap.restore_tasks.get(rid_ok).?.cutover_committed);

        // Committing `.completed` clears `restore_cutover_fenced = false`!
        const r_done = try encodeCommand(a, .{ .put_restore_task = .{
            .id = rid_ok,
            .request_digest = digest2,
            .decision = 0,
            .phase = 4, // completed
            .started = 18,
            .completed = 21,
            .owner_node = 2,
            .owner_boot = boot2,
            .message = "ok",
        } });
        defer r_done.release();
        try ms_snap.apply(21, 1, r_done.bytes());
        try std.testing.expect(!ms_snap.restore_cutover_fenced);
        try std.testing.expectEqual(@as(u8, 4), ms_snap.restore_tasks.get(rid_ok).?.phase);
        try std.testing.expect(ms_snap.restore_tasks.get(rid_ok).?.cutover_committed);
    }
}

test "ZS-399 put_by_query_task preserves monotonic phase and decodeSnapshot rejects duplicate keys without leaking" {
    const a = std.testing.allocator;
    var ms = MetaState.init(a);
    defer ms.deinit();

    const tid: [16]u8 = @splat(0x31);
    const dig: [32]u8 = @splat(0x32);
    const boot: [16]u8 = @splat(0x33);
    const tok: [16]u8 = @splat(0x34);

    // 1. `put_by_query_task` phase MUST advance monotonically (`1` -> stale `0` stays `1`).
    const c1 = try encodeCommand(a, .{ .put_by_query_task = .{
        .id = tid,
        .request_digest = dig,
        .op_kind = 0,
        .decision = 0,
        .phase = 1,
        .conflicts_policy = 0,
        .cancel_requested = false,
        .snapshot_hlc = 100,
        .last_write_version = 10,
        .matched = 5,
        .succeeded = 2,
        .version_conflicts = 0,
        .batches = 1,
        .started = 1,
        .completed = 0,
        .owner_node = 1,
        .owner_boot = boot,
        .coord_token = tok,
        .kinds = &.{"article"},
        .message = "mutating",
    } });
    defer c1.release();
    try ms.apply(1, 1, c1.bytes());
    try std.testing.expectEqual(@as(u8, 1), ms.by_query_tasks.get(tid).?.phase);

    const c_stale = try encodeCommand(a, .{ .put_by_query_task = .{
        .id = tid,
        .request_digest = dig,
        .op_kind = 0,
        .decision = 0,
        .phase = 0, // stale earlier phase!
        .conflicts_policy = 0,
        .cancel_requested = false,
        .snapshot_hlc = 100,
        .last_write_version = 5,
        .matched = 2,
        .succeeded = 1,
        .version_conflicts = 0,
        .batches = 1,
        .started = 1,
        .completed = 0,
        .owner_node = 1,
        .owner_boot = boot,
        .coord_token = tok,
        .kinds = &.{"article"},
        .message = "stale-scanning",
    } });
    defer c_stale.release();
    try ms.apply(2, 1, c_stale.bytes());
    try std.testing.expectEqual(@as(u8, 1), ms.by_query_tasks.get(tid).?.phase);

    // 2. Crafted snapshot repeating a schema key MUST return `error.CorruptSnapshot` with 0 leaked bytes!
    var w = codec.Writer{ .allocator = a };
    defer w.deinit();
    try w.bytes.appendSlice(a, snapshot_magic);
    try w.int(u64, 1); // applied_index
    try w.int(u64, 1); // applied_term
    try w.int(u64, 1); // topology_epoch
    try w.int(u64, 1); // schema_epoch
    try w.int(u32, 0); // legacy nodes
    try w.int(u32, 0); // legacy sessions
    try w.int(u32, 2); // 2 schemas with duplicate kind `"dup"`
    const fp1: [32]u8 = @splat(0xaa);
    const fp2: [32]u8 = @splat(0xbb);
    try w.blob("dup");
    try w.bytes.appendSlice(a, &fp1);
    try w.blob("schema-bytes-1");
    try w.int(u64, 1);
    try w.blob("dup");
    try w.bytes.appendSlice(a, &fp2);
    try w.blob("schema-bytes-2");
    try w.int(u64, 2);
    try std.testing.expectError(error.CorruptSnapshot, MetaState.decodeSnapshot(a, w.bytes.items));
}
