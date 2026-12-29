//! Runtime Collection Lifecycle (`create_collection`, `list_collections`, `get_collection`,
//! `update_collection_schema`, `drop_collection`) & Live Text Analysis (`analyze_text`) (`ZS-329`).
//!
//! Single Responsibility & Ownership (`AGENTS.md §1, §3`):
//! - Owns JSON ↔ `*source_schema.Schema` compilation/rendering (single source of truth in `src/product/`),
//!   gap-free `[0, maxInt(u64)]` N-way shard range splitting, balanced voter placement, empty `BRSHDW02`
//!   shard staging with full error rollback, and auto-rule synthesis for online schema evolution.
//! - Zero edits to `src/core/`; reuses `cluster_rebalance.stageBundleOnVoters`, `awaitShardLeader`,
//!   `unmountShardOnVoters`, `broadcastMetaSyncWithClosed`, and `cluster_control.runSchemaEvolution`.
const std = @import("std");
const A = std.mem.Allocator;
const envs = @import("../../runtime/environment.zig");
const t = @import("../consensus/types.zig");
const codec = @import("../codec.zig");
const raft_host = @import("../host/raft_host.zig");
const meta_state = @import("meta_state.zig");
const shard_state = @import("../shard/shard_state.zig");
const shard_codec = @import("shard_codec.zig");
const schema_def = @import("schema_def.zig");
const source_schema = @import("../source/schema.zig");
const model = @import("wimble_kernel").model.schema;
const core_analysis = @import("wimble_kernel").analysis.analyzer;
const wire = @import("../../protocol/client/root.zig");
const native_session = @import("../gateway/native_session.zig");
const gw_output = @import("../gateway/output.zig");
const cluster_admin_obs = @import("cluster_admin_obs.zig");
const cluster_control = @import("cluster_control.zig");
const cluster_rebalance = @import("cluster_rebalance.zig");
const cluster_ingest = @import("cluster_ingest.zig");
const reverse_coordinator = @import("reverse_coordinator.zig");
const ClusterNode = @import("cluster_node.zig").ClusterNode;

pub const ShardRange = struct {
    first: u64,
    last: u64,
};

/// Partition `[0, maxInt(u64)]` into `shard_count` disjoint, gap-free ranges using exact `u128` math.
pub fn computeShardRanges(a: A, shard_count: u32) ![]ShardRange {
    if (shard_count == 0 or shard_count > wire.collection.max_collection_shards) {
        return error.InvalidCollectionRequest;
    }
    const out = try a.alloc(ShardRange, shard_count);
    const total: u128 = @as(u128, std.math.maxInt(u64)) + 1;
    const n: u128 = shard_count;
    for (0..shard_count) |i| {
        const start128: u128 = (@as(u128, i) * total) / n;
        const next128: u128 = (@as(u128, i + 1) * total) / n;
        out[i] = .{
            .first = @intCast(start128),
            .last = @intCast(next128 - 1),
        };
    }
    return out;
}

/// Select `replicas` distinct voters from sorted `cluster_nodes` in round-robin order starting
/// at `(start_offset + shard_idx) % cluster_nodes.len`, returning them sorted ascending (`MetaState` invariant).
pub fn selectBalancedVoters(
    a: A,
    cluster_nodes: []const t.NodeId,
    start_offset: usize,
    shard_idx: usize,
    replicas: usize,
) ![]t.NodeId {
    if (cluster_nodes.len == 0 or replicas == 0 or replicas > cluster_nodes.len) {
        return error.InsufficientNodes;
    }
    const voters = try a.alloc(t.NodeId, replicas);
    const base = (start_offset + shard_idx) % cluster_nodes.len;
    for (0..replicas) |r| {
        voters[r] = cluster_nodes[(base + r) % cluster_nodes.len];
    }
    std.mem.sort(t.NodeId, voters, {}, std.sort.asc(t.NodeId));
    return voters;
}

const CreateSchemaJson = struct {
    fields: []const model.FieldDef = &.{},
    analyzers: []const model.AnalyzerDefinition = &.{},
    references: []const source_schema.Reference = &.{},
    default_ttl_ms: u64 = 0,
};

const UpdateSchemaJson = struct {
    fields: []const model.FieldDef = &.{},
    analyzers: []const model.AnalyzerDefinition = &.{},
    references: []const source_schema.Reference = &.{},
    default_ttl_ms: ?u64 = null,
    rules: ?schema_def.JsonRulesSpec = null,
};

const InlineAnalyzerJson = struct {
    tokenizer: core_analysis.TokenizerKind,
    filters: []const core_analysis.FilterKind = &.{},
    char_filters: []const core_analysis.char_filter.Config = &.{},
    external_tokenizer: ?core_analysis.ProviderSpec = null,
    ngram: ?core_analysis.token_filters.NgramConfig = null,
    edge_ngram: ?core_analysis.token_filters.NgramConfig = null,
    word_delimiter: ?core_analysis.token_filters.WordDelimiterConfig = null,
    stop_words: []const []const u8 = &.{},
};

fn buildSourceSchemaFromSpec(
    a: A,
    native_env: *envs.Environment,
    kind: []const u8,
    providers: []const core_analysis.Provider,
    fields: []const model.FieldDef,
    analyzers: []const model.AnalyzerDefinition,
    references: []const source_schema.Reference,
    default_ttl_ms: u64,
) !*source_schema.Schema {
    if (fields.len == 0 and references.len == 0) return error.InvalidCollectionRequest;
    var raw = model.Schema.init(a);
    defer raw.deinit();
    for (providers) |prov| try raw.registerProvider(prov);
    for (analyzers) |an| try raw.registerAnalyzer(an);
    for (fields) |f| _ = try raw.addField(f);
    return source_schema.Schema.createWithOptions(native_env, kind, &raw, references, .{ .default_ttl_ms = default_ttl_ms });
}

/// Render a live `*source_schema.Schema` back to canonical JSON (restoring caller `.stored` flags
/// and stripping internal system fields so the output roundtrips cleanly through PUT/PATCH).
pub fn renderSchemaJson(a: A, sschema: *const source_schema.Schema) ![]u8 {
    const raw_schema = sschema.native.borrow();
    const fields = try a.alloc(model.FieldDef, sschema.user_fields);
    defer a.free(fields);
    for (0..sschema.user_fields) |i| {
        var fd = raw_schema.fieldDefinition(raw_schema.field(@intCast(i)));
        fd.stored = sschema.isUserStored(@intCast(i));
        fields[i] = fd;
    }
    var out: std.Io.Writer.Allocating = .init(a);
    errdefer out.deinit();
    try std.json.Stringify.value(CreateSchemaJson{
        .fields = fields,
        .analyzers = raw_schema.analyzers.items,
        .references = sschema.relations,
        .default_ttl_ms = sschema.default_ttl_ms,
    }, .{}, &out.writer);
    return out.toOwnedSlice();
}

/// Encode an empty `BRSHDW02` bundle (`schema + empty BRSHDSB1 + empty BRSHDREV`) in memory
/// with zero temporary disk I/O so newly created shards can be staged directly via `stageBundleOnVoters`.
fn encodeEmptyShardBundle(a: A, shard_id: u64, sschema: *source_schema.Schema) ![]u8 {
    var empty_state = shard_state.ShardState.init(a, shard_id);
    defer empty_state.deinit();
    const ckpt = try empty_state.encodeCheckpoint(a);
    defer a.free(ckpt);

    var sb = codec.Writer{ .allocator = a };
    defer sb.deinit();
    try sb.bytes.appendSlice(a, "BRSHDSB1");
    try sb.int(u64, shard_id);
    try sb.blob(ckpt);
    try sb.int(u32, 0); // 0 body parts

    const rev_buf = try shard_codec.encodeReverseBatch(a, shard_id, &.{});
    defer rev_buf.release();

    return shard_codec.encodeShardBundleWithSchema(a, sschema, sb.bytes.items, rev_buf.bytes());
}

const PeerTelemetryCache = std.AutoHashMapUnmanaged(u64, ?cluster_admin_obs.PeerTelemetry);

fn cachedPeerTelemetry(self: *ClusterNode, aa: A, cache: *PeerTelemetryCache, nid: u64) !?cluster_admin_obs.PeerTelemetry {
    if (cache.get(nid)) |cached| return cached;
    const fetched = cluster_admin_obs.fetchPeerTelemetry(self, aa, nid);
    try cache.put(aa, nid, fetched);
    return fetched;
}

fn buildCollectionInfo(
    self: *ClusterNode,
    aa: A,
    kind: []const u8,
    peer_cache_opt: ?*PeerTelemetryCache,
) !?wire.collection.CollectionInfo {
    const sschema = self.retainSchema(kind) catch return null;
    defer sschema.release();

    const RawShard = struct {
        shard_id: u64,
        range_first: u64,
        range_last: u64,
        voters: []u64,
        epoch: u64,
        leader_node: u64,
        live_docs: u64,
        is_local: bool,
    };
    var raw_shards: std.ArrayList(RawShard) = .empty;
    var revision: u64 = 1;
    var any_remote = false;

    {
        self.raft_lock.lockUncancelable(self.io);
        defer self.raft_lock.unlock(self.io);
        if (self.meta.schemas.get(kind)) |srec| {
            revision = srec.revision;
        }
        var pit = self.meta.placements.valueIterator();
        while (pit.next()) |p| {
            if (!std.mem.eql(u8, p.kind, kind)) continue;
            const vcopy = try aa.dupe(u64, p.voters);
            const gid = raft_host.shardGroup(p.shard_id);
            var leader: u64 = if (self.raft_host.groups.get(gid)) |gs| gs.core.leader else 0;
            var docs: u64 = 0;
            var is_local = false;
            if (self.local_shards.get(p.shard_id)) |w| {
                if (self.isLiveLocalShardLocked(p.shard_id, w)) {
                    docs = w.metricSnapshot().live_docs;
                    is_local = true;
                } else {
                    any_remote = true;
                }
            } else {
                any_remote = true;
            }
            if (leader == 0) {
                self.leader_lock.lockUncancelable(self.io);
                leader = self.getShardLeaderHintLocked(p.shard_id) orelse 0;
                self.leader_lock.unlock(self.io);
            }
            try raw_shards.append(aa, .{
                .shard_id = p.shard_id,
                .range_first = p.range_first,
                .range_last = p.range_last,
                .voters = vcopy,
                .epoch = p.epoch,
                .leader_node = leader,
                .live_docs = docs,
                .is_local = is_local,
            });
        }
    }

    // Resolve authoritative `live_docs` for non-local shards via peer `"STAT"` telemetry
    // (0 RPCs when all shards are hosted locally; cached per remote peer across `list_collections`).
    if (any_remote) {
        var local_cache: PeerTelemetryCache = .empty;
        const cache = peer_cache_opt orelse &local_cache;
        for (raw_shards.items) |*rs| {
            if (rs.is_local) continue;
            var best_applied: u64 = 0;
            var has_any = false;
            var leader_confirmed = false;
            const probed_leader = rs.leader_node;
            // Probe cached leader first for 1-hop fast path when known.
            if (probed_leader != 0 and probed_leader != self.node_id) {
                if (try cachedPeerTelemetry(self, aa, cache, probed_leader)) |tel| {
                    for (tel.shards) |sh| {
                        if (sh.shard_id != rs.shard_id) continue;
                        rs.live_docs = sh.live_docs;
                        best_applied = sh.applied_index;
                        has_any = true;
                        if (sh.is_leader) {
                            leader_confirmed = true;
                            break;
                        }
                    }
                }
            }
            // If leader wasn't confirmed or wasn't reachable, inspect remaining voters.
            if (!leader_confirmed) {
                for (rs.voters) |vid| {
                    if (vid == self.node_id or vid == probed_leader) continue;
                    const tel = (try cachedPeerTelemetry(self, aa, cache, vid)) orelse continue;
                    for (tel.shards) |sh| {
                        if (sh.shard_id != rs.shard_id) continue;
                        if (sh.is_leader) {
                            rs.leader_node = vid;
                            rs.live_docs = sh.live_docs;
                            leader_confirmed = true;
                            break;
                        }
                        if (rs.leader_node == 0 and sh.leader_node != 0) rs.leader_node = sh.leader_node;
                        if (!has_any or sh.applied_index >= best_applied) {
                            best_applied = sh.applied_index;
                            rs.live_docs = sh.live_docs;
                            has_any = true;
                        }
                    }
                    if (leader_confirmed) break;
                }
            }
        }
    }

    var total_docs: u64 = 0;
    for (raw_shards.items) |rs| total_docs +|= rs.live_docs;

    std.mem.sort(RawShard, raw_shards.items, {}, struct {
        fn less(_: void, x: RawShard, y: RawShard) bool {
            return x.shard_id < y.shard_id;
        }
    }.less);

    const shard_infos = try aa.alloc(wire.collection.ShardInfo, raw_shards.items.len);
    for (raw_shards.items, shard_infos) |rs, *dst| {
        dst.* = .{
            .shard_id = rs.shard_id,
            .range_first = rs.range_first,
            .range_last = rs.range_last,
            .voters = rs.voters,
            .epoch = rs.epoch,
            .leader_node = rs.leader_node,
            .live_docs = rs.live_docs,
        };
    }
    const schema_json = try renderSchemaJson(aa, sschema);
    return .{
        .kind = try aa.dupe(u8, sschema.kind),
        .fingerprint = sschema.fingerprint,
        .revision = revision,
        .default_ttl_ms = sschema.default_ttl_ms,
        .schema_json = schema_json,
        .shards = shard_infos,
        .total_docs = total_docs,
    };
}

pub fn handleCollectionRpc(
    self: *ClusterNode,
    out_env: *envs.Environment,
    call: *const native_session.RequestContext,
    limits: gw_output.Limits,
) !*gw_output.Encoded {
    return switch (call.method) {
        .create_collection => handleCreateCollection(self, out_env, call, limits),
        .list_collections => handleListCollections(self, out_env, call, limits),
        .get_collection => handleGetCollection(self, out_env, call, limits),
        .update_collection_schema => handleUpdateCollectionSchema(self, out_env, call, limits),
        .drop_collection => handleDropCollection(self, out_env, call, limits),
        .analyze_text => handleAnalyzeText(self, out_env, call, limits),
        else => error.UnsupportedMethod,
    };
}

const max_schema_json_depth: usize = 32;

fn checkJsonDepth(raw: []const u8, max_depth: usize) !void {
    var depth: usize = 0;
    var in_str = false;
    var escape = false;
    for (raw) |c| {
        if (in_str) {
            if (escape) {
                escape = false;
            } else if (c == '\\') {
                escape = true;
            } else if (c == '"') {
                in_str = false;
            }
            continue;
        }
        switch (c) {
            '"' => in_str = true,
            '{', '[' => {
                depth += 1;
                if (depth > max_depth) return error.InvalidCollectionRequest;
            },
            '}', ']' => {
                if (depth == 0) return error.InvalidCollectionRequest;
                depth -= 1;
            },
            else => {},
        }
    }
}

const PeerErrCode = enum(u8) {
    not_leader = 1,
    collection_already_exists = 2,
    topology_busy = 3,
    insufficient_nodes = 4,
    invalid_collection_request = 5,
    shard_unavailable = 6,
    unknown_entity_kind = 7,
    wrong_domain = 8,
    internal_failure = 9,
};

fn errorToPeerCode(err: anyerror) PeerErrCode {
    return switch (err) {
        error.NotLeader => .not_leader,
        error.CollectionAlreadyExists => .collection_already_exists,
        error.TopologyBusy => .topology_busy,
        error.InsufficientNodes => .insufficient_nodes,
        error.ShardUnavailable, error.DeadlineExceeded => .shard_unavailable,
        error.UnknownEntityKind => .unknown_entity_kind,
        error.WrongDomain => .wrong_domain,
        else => if (gw_output.errorCode(err) == .invalid_input) .invalid_collection_request else .internal_failure,
    };
}

fn peerCodeToError(code: PeerErrCode) anyerror {
    return switch (code) {
        .not_leader => error.NotLeader,
        .collection_already_exists => error.CollectionAlreadyExists,
        .topology_busy => error.TopologyBusy,
        .insufficient_nodes => error.InsufficientNodes,
        .invalid_collection_request => error.InvalidCollectionRequest,
        .shard_unavailable => error.ShardUnavailable,
        .unknown_entity_kind => error.UnknownEntityKind,
        .wrong_domain => error.WrongDomain,
        .internal_failure => error.InternalFailure,
    };
}

fn encodePeerErr(a: A, code: PeerErrCode) ![]u8 {
    const out = try a.alloc(u8, 2);
    out[0] = 1;
    out[1] = @intFromEnum(code);
    return out;
}

/// Forward `create_collection` / `drop_collection` to the live `Group 0` Meta-Raft leader
/// so concurrent collection mutations across cluster nodes serialize strictly under the
/// Meta-Raft leader's `mgmt_lock` with zero shard-ID collision.
fn forwardCollectionMutationToMetaLeader(
    self: *ClusterNode,
    method: wire.types.Method,
    raw_input: []const u8,
    timeout_ns: u64,
) !?[]u8 {
    const deadline = std.Io.Clock.awake.now(self.io).nanoseconds + @as(i96, @intCast(timeout_ns));
    const req = try self.allocator.alloc(u8, 6 + raw_input.len);
    defer self.allocator.free(req);
    @memcpy(req[0..4], "COLM");
    std.mem.writeInt(u16, req[4..6], @intFromEnum(method), .little);
    @memcpy(req[6..], raw_input);

    while (true) {
        if (self.stopping.load(.acquire)) return error.NodeStopped;
        self.raft_lock.lockUncancelable(self.io);
        const is_leader = self.raft_host.isLeader(t.meta_group);
        const hint_leader = self.raft_host.groupLeader(t.meta_group);
        self.raft_lock.unlock(self.io);
        if (is_leader) return null;

        var cands: std.ArrayList(t.NodeId) = .empty;
        defer cands.deinit(self.allocator);
        if (hint_leader != 0 and hint_leader != self.node_id) try cands.append(self.allocator, hint_leader);
        for (self.plan.meta_voters) |v| {
            if (v != self.node_id and !t.has(cands.items, v)) try cands.append(self.allocator, v);
        }
        try cluster_control.collectAllPeerIds(self, &cands);

        for (cands.items) |v| {
            const now = std.Io.Clock.awake.now(self.io).nanoseconds;
            if (now >= deadline) return error.ShardUnavailable;
            const rpc_to: u64 = @intCast(@min(@as(i96, 15 * std.time.ns_per_s), deadline - now));
            const reply = self.rpc.call(v, .shard_snapshot, req, rpc_to) catch continue;
            defer self.allocator.free(reply);
            if (reply.len < 2) continue;
            if (reply[0] == 0) {
                return try self.allocator.dupe(u8, reply[1..]);
            }
            const code = std.enums.fromInt(PeerErrCode, reply[1]) orelse .internal_failure;
            if (code == .not_leader) continue;
            return peerCodeToError(code);
        }

        const now2 = std.Io.Clock.awake.now(self.io).nanoseconds;
        if (now2 >= deadline) return error.ShardUnavailable;
        self.raft_lock.lockUncancelable(self.io);
        if (!self.stopping.load(.acquire)) {
            self.raft_cond.waitTimeout(self.io, &self.raft_lock, .{
                .duration = .{ .raw = .fromNanoseconds(@intCast(@min(deadline - now2, 25 * std.time.ns_per_ms))), .clock = .awake },
            }) catch {};
        }
        self.raft_lock.unlock(self.io);
    }
}

/// Inbound `"COLM"` handler on the live Meta-Raft leader.
pub fn onPeerCollectionMutation(self: *ClusterNode, a: A, payload: []const u8) ![]u8 {
    if (payload.len < 2) return encodePeerErr(a, .invalid_collection_request);
    const method = std.enums.fromInt(wire.types.Method, std.mem.readInt(u16, payload[0..2], .little)) orelse return encodePeerErr(a, .invalid_collection_request);
    const raw_input = payload[2..];

    const is_leader = blk: {
        self.raft_lock.lockUncancelable(self.io);
        defer self.raft_lock.unlock(self.io);
        break :blk self.raft_host.isLeader(t.meta_group);
    };
    if (!is_leader) return encodePeerErr(a, .not_leader);

    const tmp_limits = gw_output.Limits{ .body_bytes = 8 * 1024 * 1024, .terminal_bytes = 64 * 1024 };
    const encoded = switch (method) {
        .create_collection => executeCreateCollectionLocal(self, self.control_env, raw_input, tmp_limits) catch |err| {
            return encodePeerErr(a, errorToPeerCode(err));
        },
        .drop_collection => executeDropCollectionLocal(self, self.control_env, raw_input, tmp_limits) catch |err| {
            return encodePeerErr(a, errorToPeerCode(err));
        },
        else => return encodePeerErr(a, .invalid_collection_request),
    };
    defer encoded.destroy();
    const body = encoded.body orelse return encodePeerErr(a, .internal_failure);
    const out = try a.alloc(u8, 1 + body.len);
    out[0] = 0;
    @memcpy(out[1..], body);
    return out;
}

fn handleCreateCollection(
    self: *ClusterNode,
    out_env: *envs.Environment,
    call: *const native_session.RequestContext,
    limits: gw_output.Limits,
) !*gw_output.Encoded {
    try cluster_control.requireClusterPerm(call, wire.iam.ClusterPerms.schema_manage);
    _ = try wire.collection.CreateInput.read(call.input, self.domain);
    if (try forwardCollectionMutationToMetaLeader(self, .create_collection, call.input, 20 * std.time.ns_per_s)) |raw_body| {
        defer self.allocator.free(raw_body);
        cluster_control.syncMetaFromLeader(self);
        try cluster_control.syncSchemasFromMeta(self);
        return gw_output.Encoded.rawObserved(out_env, raw_body, limits);
    }
    return executeCreateCollectionLocal(self, out_env, call.input, limits);
}

fn executeCreateCollectionLocal(
    self: *ClusterNode,
    out_env: *envs.Environment,
    raw_input: []const u8,
    limits: gw_output.Limits,
) !*gw_output.Encoded {
    const input = try wire.collection.CreateInput.read(raw_input, self.domain);
    const shard_count: u32 = if (input.shards == 0) 1 else input.shards;

    // 1. Strictly compile & validate the JSON schema outside all locks first.
    try checkJsonDepth(input.schema_json, max_schema_json_depth);
    var parse_arena = std.heap.ArenaAllocator.init(self.allocator);
    defer parse_arena.deinit();
    const pa = parse_arena.allocator();
    const parsed = std.json.parseFromSliceLeaky(CreateSchemaJson, pa, input.schema_json, .{
        .ignore_unknown_fields = false,
        .duplicate_field_behavior = .@"error",
        .allocate = .alloc_always,
    }) catch |err| return if (err == error.OutOfMemory) error.OutOfMemory else error.InvalidCollectionRequest;

    const new_schema = try buildSourceSchemaFromSpec(
        self.allocator,
        self.native_env,
        input.kind,
        self.plan.providers,
        parsed.fields,
        parsed.analyzers,
        parsed.references,
        parsed.default_ttl_ms,
    );
    defer new_schema.release();

    const single_schema_bytes = try schema_def.Definition.encodeSingleSchema(self.allocator, new_schema);
    defer self.allocator.free(single_schema_bytes);

    // 2. Serialize cluster topology mutations under `mgmt_lock`.
    self.mgmt_lock.lockUncancelable(self.io);
    defer self.mgmt_lock.unlock(self.io);
    cluster_control.syncMetaFromLeader(self);
    cluster_control.reconcileOrphanedLayoutTasks(self);
    @import("cluster_backup.zig").reconcileOrphanedBackupRestoreTasks(self);
    try cluster_control.syncSchemasFromMeta(self);

    const cluster_nodes = try cluster_control.collectActiveClusterNodeIds(self, pa);
    const effective_replicas: usize = if (input.replicas == 0)
        @min(@as(usize, 3), cluster_nodes.len)
    else blk_r: {
        if (input.replicas > cluster_nodes.len) return error.InsufficientNodes;
        break :blk_r input.replicas;
    };

    var base_sid: u64 = 101;
    var existing_placements: usize = 0;
    {
        self.raft_lock.lockUncancelable(self.io);
        defer self.raft_lock.unlock(self.io);
        if (self.meta.hasActiveControlPlaneTask()) return error.TopologyBusy;
        if (self.meta.schemas.contains(input.kind)) return error.CollectionAlreadyExists;
        existing_placements = self.meta.placements.count();
        var max_sid: u64 = 0;
        var pit = self.meta.placements.valueIterator();
        while (pit.next()) |p| {
            if (std.mem.eql(u8, p.kind, input.kind)) return error.CollectionAlreadyExists;
            if (p.shard_id > max_sid) max_sid = p.shard_id;
        }
        base_sid = @max(self.meta.next_shard_id, max_sid +| 1);
    }

    const ranges = try computeShardRanges(pa, shard_count);
    const specs = try pa.alloc(meta_state.PlacementSpec, shard_count);
    const closed_seeds = try pa.alloc(cluster_rebalance.ShardClosedSeed, shard_count);
    for (ranges, 0..) |rng, i| {
        const sid = std.math.add(u64, base_sid, @as(u64, @intCast(i))) catch return error.InvalidCollectionRequest;
        const voters = try selectBalancedVoters(pa, cluster_nodes, existing_placements, i, effective_replicas);
        specs[i] = .{
            .shard_id = sid,
            .kind = input.kind,
            .range_first = rng.first,
            .range_last = rng.last,
            .voters = voters,
            .epoch = 1,
        };
        closed_seeds[i] = .{ .shard_id = sid, .closed_ts = 0 };
    }

    // 3. Stage empty `BRSHDW02` bundles on every shard's voters BEFORE committing to Meta-Raft.
    //    On failure or concurrent failover race, unmount ONLY shards NOT committed in `MetaState`
    //    and prune any uncommitted staged schema so we never touch another leader's live shard.
    var staged_count: usize = 0;
    var committed_to_meta = false;
    defer if (!committed_to_meta and staged_count > 0) {
        cluster_control.syncMetaFromLeader(self);
        for (specs[0..staged_count]) |sp| {
            const committed_now = blk_chk: {
                self.raft_lock.lockUncancelable(self.io);
                defer self.raft_lock.unlock(self.io);
                break :blk_chk self.meta.placements.contains(sp.shard_id);
            };
            if (!committed_now) {
                cluster_rebalance.unmountShardOnVoters(self, sp.shard_id, sp.voters);
            }
        }
        const kind_committed = blk_k: {
            self.raft_lock.lockUncancelable(self.io);
            defer self.raft_lock.unlock(self.io);
            break :blk_k self.meta.schemas.contains(input.kind);
        };
        if (!kind_committed) {
            var removed_schema: ?*source_schema.Schema = null;
            self.schema_lock.lockUncancelable(self.io);
            if (self.schemas.fetchRemove(input.kind)) |kv| {
                removed_schema = kv.value;
            }
            self.schema_lock.unlock(self.io);
            if (removed_schema) |rs| rs.release();
        }
        cluster_rebalance.broadcastMetaSync(self);
    };

    for (specs, 0..) |sp, i| {
        const bundle = try encodeEmptyShardBundle(self.allocator, sp.shard_id, new_schema);
        defer self.allocator.free(bundle);
        // Mark BEFORE staging so partial voter staging failures always roll back `specs[i]`.
        staged_count = i + 1;
        try cluster_rebalance.stageBundleOnVoters(
            self,
            sp.shard_id,
            sp.kind,
            sp.range_first,
            sp.range_last,
            sp.voters,
            bundle,
            true,
        );
    }

    // Wait for every new shard to elect a Shard-Raft leader before exposing it in Meta-Raft!
    for (specs) |sp| {
        _ = try cluster_rebalance.awaitShardLeader(self, sp.shard_id, sp.voters, 15 * std.time.ns_per_s);
    }

    // 4. Atomically commit schema + all shard placements to Group 0 `Meta-Raft`.
    const cmd = try meta_state.encodeCommand(self.allocator, .{ .create_collection = .{
        .kind = input.kind,
        .fingerprint = new_schema.fingerprint,
        .schema_bytes = single_schema_bytes,
        .placements = specs,
    } });
    defer cmd.release();
    try cluster_control.submitToMetaLeader(self, cmd, 10 * std.time.ns_per_s);

    cluster_control.syncMetaFromLeader(self);
    // Verify OUR shard IDs won (not a concurrent `create_collection` or active control-plane task race).
    const CommitOutcome = enum { won, exists, busy };
    const commit_outcome: CommitOutcome = blk_won: {
        self.raft_lock.lockUncancelable(self.io);
        defer self.raft_lock.unlock(self.io);
        if (self.meta.placements.get(specs[0].shard_id)) |first_p| {
            if (std.mem.eql(u8, first_p.kind, input.kind)) break :blk_won .won;
        }
        if (self.meta.schemas.contains(input.kind)) break :blk_won .exists;
        var pit = self.meta.placements.valueIterator();
        while (pit.next()) |p| {
            if (std.mem.eql(u8, p.kind, input.kind)) break :blk_won .exists;
        }
        break :blk_won .busy;
    };
    switch (commit_outcome) {
        .won => {},
        .exists => return error.CollectionAlreadyExists,
        .busy => return error.TopologyBusy,
    }
    committed_to_meta = true;

    try cluster_control.syncSchemasFromMeta(self);
    cluster_control.saveMetaCheckpointBestEffort(self);
    cluster_rebalance.broadcastMetaSyncWithClosed(self, closed_seeds);

    const info = (try buildCollectionInfo(self, pa, input.kind, null)) orelse return error.UnknownEntityKind;
    return gw_output.Encoded.collectionInfo(out_env, info, limits);
}

fn handleListCollections(
    self: *ClusterNode,
    out_env: *envs.Environment,
    call: *const native_session.RequestContext,
    limits: gw_output.Limits,
) !*gw_output.Encoded {
    const has_schema_read = call.principal.allowsCluster(wire.iam.ClusterPerms.schema_read);
    if (!has_schema_read and !call.principal.allowsAction(.read)) return error.Forbidden;
    _ = try wire.collection.ListInput.read(call.input, self.domain);
    cluster_control.syncMetaFromLeader(self);
    try cluster_control.syncSchemasFromMeta(self);

    var arena = std.heap.ArenaAllocator.init(self.allocator);
    defer arena.deinit();
    const aa = arena.allocator();

    var kinds: std.ArrayList([]const u8) = .empty;
    {
        self.schema_lock.lockUncancelable(self.io);
        defer self.schema_lock.unlock(self.io);
        var kit = self.schemas.keyIterator();
        while (kit.next()) |kp| {
            if (has_schema_read or call.principal.allows(.read, kp.*)) {
                try kinds.append(aa, try aa.dupe(u8, kp.*));
            }
        }
    }
    std.mem.sort([]const u8, kinds.items, {}, struct {
        fn less(_: void, x: []const u8, y: []const u8) bool {
            return std.mem.order(u8, x, y) == .lt;
        }
    }.less);

    var cols: std.ArrayList(wire.collection.CollectionInfo) = .empty;
    var peer_cache: PeerTelemetryCache = .empty;
    for (kinds.items) |k| {
        if (try buildCollectionInfo(self, aa, k, &peer_cache)) |info| {
            try cols.append(aa, info);
        }
    }
    return gw_output.Encoded.collectionList(out_env, .{ .collections = cols.items }, limits);
}

fn handleGetCollection(
    self: *ClusterNode,
    out_env: *envs.Environment,
    call: *const native_session.RequestContext,
    limits: gw_output.Limits,
) !*gw_output.Encoded {
    const has_schema_read = call.principal.allowsCluster(wire.iam.ClusterPerms.schema_read);
    if (!has_schema_read and !call.principal.allowsAction(.read)) return error.Forbidden;
    const input = try wire.collection.GetInput.read(call.input, self.domain);
    if (!has_schema_read and !call.principal.allows(.read, input.kind)) return error.Forbidden;

    cluster_control.syncMetaFromLeader(self);
    try cluster_control.syncSchemasFromMeta(self);

    var arena = std.heap.ArenaAllocator.init(self.allocator);
    defer arena.deinit();
    const aa = arena.allocator();

    const maybe = try buildCollectionInfo(self, aa, input.kind, null);
    return gw_output.Encoded.collectionGet(out_env, .{
        .found = maybe != null,
        .collection = maybe,
    }, limits);
}

fn handleUpdateCollectionSchema(
    self: *ClusterNode,
    out_env: *envs.Environment,
    call: *const native_session.RequestContext,
    limits: gw_output.Limits,
) !*gw_output.Encoded {
    try cluster_control.requireClusterPerm(call, wire.iam.ClusterPerms.schema_manage);
    const input = try wire.collection.UpdateInput.read(call.input, self.domain);

    cluster_control.syncMetaFromLeader(self);
    try cluster_control.syncSchemasFromMeta(self);

    const old_schema = self.retainSchema(input.kind) catch {
        return gw_output.Encoded.collectionUpdate(out_env, .{ .found = false }, limits);
    };
    defer old_schema.release();

    var arena = std.heap.ArenaAllocator.init(self.allocator);
    defer arena.deinit();
    const aa = arena.allocator();

    try checkJsonDepth(input.schema_json, max_schema_json_depth);
    const parsed = std.json.parseFromSliceLeaky(UpdateSchemaJson, aa, input.schema_json, .{
        .ignore_unknown_fields = false,
        .duplicate_field_behavior = .@"error",
        .parse_numbers = false,
        .allocate = .alloc_always,
    }) catch |err| return if (err == error.OutOfMemory) error.OutOfMemory else error.InvalidCollectionRequest;

    const next_schema = try buildSourceSchemaFromSpec(
        self.allocator,
        self.native_env,
        input.kind,
        self.plan.providers,
        parsed.fields,
        parsed.analyzers,
        parsed.references,
        parsed.default_ttl_ms orelse old_schema.default_ttl_ms,
    );
    defer next_schema.release();

    const rules = try schema_def.compileJsonRules(aa, old_schema, next_schema, parsed.rules);

    var def = try schema_def.Definition.create(self.allocator, old_schema, next_schema, rules);
    defer def.deinit();

    const task_res = try cluster_control.runSchemaEvolution(self, input.id, def.bytes);
    const info = (try buildCollectionInfo(self, aa, input.kind, null)) orelse return error.UnknownEntityKind;
    return gw_output.Encoded.collectionUpdate(out_env, .{
        .found = true,
        .collection = info,
        .task = task_res,
    }, limits);
}

fn handleDropCollection(
    self: *ClusterNode,
    out_env: *envs.Environment,
    call: *const native_session.RequestContext,
    limits: gw_output.Limits,
) !*gw_output.Encoded {
    try cluster_control.requireClusterPerm(call, wire.iam.ClusterPerms.schema_manage);
    _ = try wire.collection.DropInput.read(call.input, self.domain);
    if (try forwardCollectionMutationToMetaLeader(self, .drop_collection, call.input, 20 * std.time.ns_per_s)) |raw_body| {
        defer self.allocator.free(raw_body);
        cluster_control.syncMetaFromLeader(self);
        try cluster_control.syncSchemasFromMeta(self);
        return gw_output.Encoded.rawObserved(out_env, raw_body, limits);
    }
    return executeDropCollectionLocal(self, out_env, call.input, limits);
}

fn executeDropCollectionLocal(
    self: *ClusterNode,
    out_env: *envs.Environment,
    raw_input: []const u8,
    limits: gw_output.Limits,
) !*gw_output.Encoded {
    const input = try wire.collection.DropInput.read(raw_input, self.domain);

    self.mgmt_lock.lockUncancelable(self.io);
    defer self.mgmt_lock.unlock(self.io);
    cluster_control.syncMetaFromLeader(self);
    cluster_control.reconcileOrphanedLayoutTasks(self);
    @import("cluster_backup.zig").reconcileOrphanedBackupRestoreTasks(self);
    try cluster_control.syncSchemasFromMeta(self);

    // Capture any surviving target kinds referenced by `input.kind`'s outgoing relations
    // BEFORE removing the schema so we can durably purge ghost incoming reverse edges (`ZS-371`).
    var purge_all_surviving_kinds = false;
    var ref_target_kinds: std.ArrayList([]u8) = .empty;
    defer {
        for (ref_target_kinds.items) |tk| self.allocator.free(tk);
        ref_target_kinds.deinit(self.allocator);
    }
    if (self.retainSchema(input.kind)) |dropped_schema| {
        defer dropped_schema.release();
        for (dropped_schema.relations) |rel| {
            const target_kind = rel.target_kind orelse {
                purge_all_surviving_kinds = true;
                continue;
            };
            if (std.mem.eql(u8, target_kind, input.kind)) continue;
            var dup_found = false;
            for (ref_target_kinds.items) |ex| if (std.mem.eql(u8, ex, target_kind)) {
                dup_found = true;
                break;
            };
            if (!dup_found) {
                const tk = try self.allocator.dupe(u8, target_kind);
                errdefer self.allocator.free(tk);
                try ref_target_kinds.append(self.allocator, tk);
            }
        }
    } else |_| {}

    const DroppedShard = struct { sid: u64, voters: []t.NodeId };
    var dropped: std.ArrayList(DroppedShard) = .empty;
    defer {
        for (dropped.items) |d| self.allocator.free(d.voters);
        dropped.deinit(self.allocator);
    }

    var exists = false;
    {
        self.raft_lock.lockUncancelable(self.io);
        defer self.raft_lock.unlock(self.io);
        if (self.meta.hasActiveControlPlaneTask()) return error.TopologyBusy;
        if (self.meta.schemas.contains(input.kind)) exists = true;
        var pit = self.meta.placements.valueIterator();
        while (pit.next()) |p| {
            if (!std.mem.eql(u8, p.kind, input.kind)) continue;
            exists = true;
            const voters_copy = try self.allocator.dupe(t.NodeId, p.voters);
            errdefer self.allocator.free(voters_copy);
            try dropped.append(self.allocator, .{
                .sid = p.shard_id,
                .voters = voters_copy,
            });
        }
    }
    if (!exists) {
        self.schema_lock.lockUncancelable(self.io);
        exists = self.schemas.contains(input.kind);
        self.schema_lock.unlock(self.io);
    }
    if (!exists) {
        return gw_output.Encoded.collectionDrop(out_env, .{
            .found = false,
            .kind = input.kind,
            .dropped_shards = 0,
        }, limits);
    }

    cluster_ingest.failOpenIngestSessionsForKind(self, input.kind);

    // 1. Atomically remove schema + all shard placements in Group 0 `Meta-Raft`.
    const cmd = try meta_state.encodeCommand(self.allocator, .{ .drop_collection = .{ .kind = input.kind } });
    defer cmd.release();
    try cluster_control.submitToMetaLeader(self, cmd, 10 * std.time.ns_per_s);

    // Verify `MetaState` actually removed `input.kind` (not fenced by a concurrent control-plane task)
    // BEFORE unmounting any live shard on voters!
    cluster_control.syncMetaFromLeader(self);
    const still_present = blk_sp: {
        self.raft_lock.lockUncancelable(self.io);
        defer self.raft_lock.unlock(self.io);
        if (self.meta.schemas.contains(input.kind)) break :blk_sp true;
        var pit = self.meta.placements.valueIterator();
        while (pit.next()) |p| {
            if (std.mem.eql(u8, p.kind, input.kind)) break :blk_sp true;
        }
        break :blk_sp false;
    };
    if (still_present) return error.TopologyBusy;

    // 2. Unmount every dropped shard across all its voters (also evicts page cursors + deletes disk dirs).
    var dropped_sids = try self.allocator.alloc(u64, dropped.items.len);
    defer self.allocator.free(dropped_sids);
    for (dropped.items, 0..) |d, i| {
        dropped_sids[i] = d.sid;
        cluster_rebalance.unmountShardOnVoters(self, d.sid, d.voters);
    }

    // 2b. Purge any local queued retry/staged reverse batches aimed at `input.kind` OR emitted
    //     by `dropped_sids`, drain in-flight foreground deliveries, and commit replicated
    //     `BRSHDPRG` on surviving referenced target shards to durably retire ghost edges (`ZS-371`).
    reverse_coordinator.purgeDroppedKind(self, input.kind, dropped_sids);
    reverse_coordinator.waitRemoteDrain(self);
    reverse_coordinator.purgeDroppedKind(self, input.kind, dropped_sids);
    if (purge_all_surviving_kinds or ref_target_kinds.items.len != 0) {
        var target_sids: std.ArrayList(u64) = .empty;
        defer target_sids.deinit(self.allocator);
        {
            self.raft_lock.lockUncancelable(self.io);
            defer self.raft_lock.unlock(self.io);
            try target_sids.ensureTotalCapacity(self.allocator, self.meta.placements.count());
            var pit = self.meta.placements.valueIterator();
            while (pit.next()) |p| {
                if (purge_all_surviving_kinds) {
                    target_sids.appendAssumeCapacity(p.shard_id);
                    continue;
                }
                for (ref_target_kinds.items) |tk| {
                    if (std.mem.eql(u8, p.kind, tk)) {
                        target_sids.appendAssumeCapacity(p.shard_id);
                        break;
                    }
                }
            }
        }
        for (target_sids.items) |tsid| {
            const prg_buf = try shard_codec.encodePurgeReverseSourceKind(self.allocator, tsid, input.kind);
            defer prg_buf.release();
            var prg_outcomes: std.ArrayList(shard_state.ItemOutcome) = .empty;
            defer prg_outcomes.deinit(self.allocator);
            var ok = false;
            var attempt: usize = 0;
            while (attempt < 3) : (attempt += 1) {
                prg_outcomes.clearRetainingCapacity();
                if (self.submitToShardLeader(tsid, prg_buf, 5 * std.time.ns_per_s, &prg_outcomes)) |_| {
                    ok = true;
                    break;
                } else |err| {
                    if (err == error.UnknownShard) {
                        ok = true;
                        break;
                    }
                    if (attempt + 1 == 3) {
                        std.log.warn("ClusterNode drop_collection kind={s} BRSHDPRG target shard={d} deferred to reconcile: {s}", .{ input.kind, tsid, @errorName(err) });
                    }
                }
            }
            if (!ok) {
                self.install.recordPendingReversePurge(self.allocator, self.io, tsid, input.kind);
            }
        }
    }

    // 3. Synchronize schemas/routes on local node and broadcast `"SCHR"` to every cluster peer
    //    (each peer also runs `reverse_coordinator.purgeDroppedKindsFromMeta` on `"SCHR"`).
    try cluster_control.syncSchemasFromMeta(self);
    reverse_coordinator.purgeDroppedKindsFromMeta(self);
    cluster_control.saveMetaCheckpointBestEffort(self);
    cluster_rebalance.broadcastMetaSync(self);

    return gw_output.Encoded.collectionDrop(out_env, .{
        .found = true,
        .kind = input.kind,
        .dropped_shards = @intCast(dropped.items.len),
    }, limits);
}

fn handleAnalyzeText(
    self: *ClusterNode,
    out_env: *envs.Environment,
    call: *const native_session.RequestContext,
    limits: gw_output.Limits,
) !*gw_output.Encoded {
    const has_schema_read = call.principal.allowsCluster(wire.iam.ClusterPerms.schema_read);
    if (!has_schema_read and !call.principal.allowsAction(.read)) return error.Forbidden;
    const input = try wire.collection.AnalyzeInput.read(call.input, self.domain);

    var arena = std.heap.ArenaAllocator.init(self.allocator);
    defer arena.deinit();
    const aa = arena.allocator();

    var analyzer_label: []const u8 = "default";
    var positioned: []core_analysis.PositionedToken = &.{};

    if (input.kind) |kind| {
        if (!has_schema_read and !call.principal.allows(.read, kind)) return error.Forbidden;
        const sschema = self.retainSchema(kind) catch blk_sync: {
            cluster_control.syncMetaFromLeader(self);
            try cluster_control.syncSchemasFromMeta(self);
            break :blk_sync self.retainSchema(kind) catch return error.UnknownEntityKind;
        };
        defer sschema.release();
        const raw_schema = sschema.native.borrow();
        const field_name = input.field.?;
        const fid = raw_schema.fieldByName(field_name) orelse return error.UnknownField;
        if (fid >= sschema.user_fields) return error.UnknownField;
        var fdef = raw_schema.field(fid);
        if (!fdef.isLexical()) return error.InvalidAnalyzeRequest;
        if (input.use_query_analyzer) {
            if (fdef.query_analyzer) |qa| {
                fdef.analyzer = qa;
                if (raw_schema.analyzerDefinition(qa)) |ad| {
                    fdef.analysis_chain = ad.chain;
                    fdef.stop_words = ad.stop_words;
                } else {
                    fdef.analysis_chain = null;
                    fdef.stop_words = &.{};
                }
            }
        }
        analyzer_label = fdef.analyzer;
        const an = try raw_schema.configureAnalyzer(aa, fdef);
        positioned = try core_analysis.tokenizeAll(aa, &an, input.text);
    } else {
        var tmp = model.Schema.init(self.allocator);
        defer tmp.deinit();
        for (self.plan.providers) |prov| try tmp.registerProvider(prov);

        const spec_raw = input.analyzer orelse "default";
        const trimmed = std.mem.trim(u8, spec_raw, " \t\r\n");
        var fdef = model.FieldDef{
            .name = "_analyze",
            .type = .text,
            .indexed = true,
            .stored = false,
            .positions = true,
            .offsets = true,
        };
        if (trimmed.len != 0 and trimmed[0] == '{') {
            checkJsonDepth(trimmed, max_schema_json_depth) catch return error.InvalidAnalyzerConfig;
            const inline_spec = std.json.parseFromSliceLeaky(InlineAnalyzerJson, aa, trimmed, .{
                .ignore_unknown_fields = false,
                .duplicate_field_behavior = .@"error",
                .allocate = .alloc_always,
            }) catch |err| return if (err == error.OutOfMemory) error.OutOfMemory else error.InvalidAnalyzerConfig;
            fdef.analyzer = "default";
            fdef.analysis_chain = .{
                .tokenizer = inline_spec.tokenizer,
                .filters = inline_spec.filters,
                .char_filters = inline_spec.char_filters,
                .external_tokenizer = inline_spec.external_tokenizer,
                .ngram = inline_spec.ngram,
                .edge_ngram = inline_spec.edge_ngram,
                .word_delimiter = inline_spec.word_delimiter,
            };
            fdef.stop_words = inline_spec.stop_words;
            analyzer_label = "inline";
        } else {
            fdef.analyzer = trimmed;
            analyzer_label = trimmed;
        }
        const fid = try tmp.addField(fdef);
        const resolved = tmp.field(fid);
        const an = try tmp.configureAnalyzer(aa, resolved);
        positioned = try core_analysis.tokenizeAll(aa, &an, input.text);
    }

    const wire_toks = try aa.alloc(wire.collection.TokenInfo, positioned.len);
    for (positioned, wire_toks) |pt, *dst| {
        dst.* = .{
            .text = pt.text,
            .position = pt.pos,
            .position_length = pt.position_length,
            .start_offset = pt.start,
            .end_offset = pt.end,
        };
    }
    return gw_output.Encoded.analyze(out_env, .{
        .analyzer = analyzer_label,
        .tokens = wire_toks,
    }, limits);
}

test "ZS-329 computeShardRanges guarantees exact gap-free [0..u64_max] coverage and selectBalancedVoters spreads replicas" {
    const a = std.testing.allocator;
    for ([_]u32{ 1, 2, 3, 4, 7, 16, 64 }) |n| {
        const ranges = try computeShardRanges(a, n);
        defer a.free(ranges);
        try std.testing.expectEqual(@as(usize, n), ranges.len);
        try std.testing.expectEqual(@as(u64, 0), ranges[0].first);
        try std.testing.expectEqual(std.math.maxInt(u64), ranges[n - 1].last);
        for (0..n - 1) |i| {
            try std.testing.expect(ranges[i].first <= ranges[i].last);
            try std.testing.expectEqual(ranges[i].last + 1, ranges[i + 1].first);
        }
    }

    const nodes = [_]t.NodeId{ 1, 2, 3, 4 };
    const v0 = try selectBalancedVoters(a, &nodes, 0, 0, 3);
    defer a.free(v0);
    try std.testing.expectEqualSlices(t.NodeId, &.{ 1, 2, 3 }, v0);
    const v1 = try selectBalancedVoters(a, &nodes, 0, 1, 3);
    defer a.free(v1);
    try std.testing.expectEqualSlices(t.NodeId, &.{ 2, 3, 4 }, v1);
    const v2 = try selectBalancedVoters(a, &nodes, 0, 2, 3);
    defer a.free(v2);
    try std.testing.expectEqualSlices(t.NodeId, &.{ 1, 3, 4 }, v2);
    try std.testing.expectError(error.InsufficientNodes, selectBalancedVoters(a, &nodes, 0, 0, 5));
}
