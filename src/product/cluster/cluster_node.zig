//! Unified Zero-Legacy Multi-Raft Cluster Node (`ClusterNode`).
//!
//! Replaces the ENTIRE legacy single-Raft stack (`host/node.zig`, `journal/owner.zig`,
//! `source/application.zig`, `publication/*`, `read/replica.zig`, `query/coordinator.zig`).
//!
//! Invariant (`ARCH-MULTIRAFT §1-6`):
//! - Single `RaftHost` + single `SharedWal` (`BRWAL005`) per node:
//!   - `Group 0` (`Meta-Raft`): control-plane `MetaState` ONLY (`DataOnMetaGroupForbidden`
//!     enforced at `RaftHost.propose`).
//!   - `Group s` (`Shard-Raft`): mounted ONLY on the `RF` (default 3) owner voters of
//!     shard `s` (ZERO cluster-wide non-voting learners! 10-node/10-shard/RF=3 = 30 groups).
//! - Single `BodyStore` (`BRBODY02`) + `ShardWorker` (`ShardState` + `ShardIndexer` +
//!   `BRIMAGE6`/`BRCSR002`) per mounted shard.
//! - Multi-client group-commit batching (`raftLoop`): drains all pending proposals across
//!   all concurrent clients & local shards into ONE `SharedWal` `F_FULLFSYNC` batch.
//! - Bulk `append_ingest` partitions page items by target shard and proposes 100% directly
//!   to `Shard-Raft` leaders (0 data bytes on `Group 0` Meta-Raft).
//! - Distributed `search` runs `HlcQuery` (`.nrt` 0-RTT, `.fresh` & `.at_least` via
//!   per-shard `Condition` waiter, 2-phase global exact BM25, full multi-hop/cyclic/AND/NOT
//!   `relations.Plan` DAG, remote owners via `PeerRpc.shard_query`) with ZERO `Publisher`
//!   or `ViewGrant`.
//! - Dynamic shard rebalancing transfers `BRSHDSB1` snapshots directly leader -> target node.
const std = @import("std");
const A = std.mem.Allocator;
const envs = @import("../../runtime/environment.zig");
const budget = @import("../../runtime/budget.zig");
const run = @import("../../runtime/executor.zig");
const runtime_parallel = @import("../../runtime/parallel.zig");
const reactors = @import("../../runtime/reactor.zig");
const t = @import("../consensus/types.zig");
const hlc = @import("../journal/hlc.zig");
const durability = @import("../journal/durability.zig");
const zstd = @import("../storage/zstd.zig");
const codec = @import("../codec.zig");
const raft_host = @import("../host/raft_host.zig");
const meta_state = @import("meta_state.zig");
const peer_rpc = @import("peer_rpc.zig");
const shard_state = @import("../shard/shard_state.zig");
const shard_codec = @import("shard_codec.zig");
const shard_worker = @import("shard_worker.zig");
const ShardWorker = shard_worker.ShardWorker;
const hlc_snapshot = @import("../query/hlc_snapshot.zig");
const cluster_query_rpc = @import("cluster_query_rpc.zig");
const cluster_client = @import("cluster_client.zig");
const node_components = @import("node_components.zig");
const cluster_control = @import("cluster_control.zig");
const cluster_iam = @import("cluster_iam.zig");
const cluster_lifecycle = @import("cluster_lifecycle.zig");
const cluster_ingest = @import("cluster_ingest.zig");
const cluster_rebalance = @import("cluster_rebalance.zig");
const snapshot_stream = @import("snapshot_stream.zig");
const reverse_coordinator = @import("reverse_coordinator.zig");
const page_store_mod = @import("page_store.zig");
const schema_def = @import("schema_def.zig");
const model_schema = @import("wimble_kernel").model.schema;
const source_schema = @import("../source/schema.zig");
const query_providers = @import("../query/providers.zig");
const similarity_mod = @import("../query/similarity.zig");
const model_registry_mod = @import("../query/model_registry.zig");
const LaneLimits = @import("../native/lane.zig").Limits;
const wire = @import("../../protocol/client/root.zig");
const ingress_mod = @import("../gateway/ingress.zig");
const metrics_http_mod = @import("../gateway/metrics_http.zig");
const gw_config = @import("../gateway/configuration.zig");
const audit_log = @import("../gateway/audit_log.zig");
const obs_log = @import("../gateway/obs_log.zig");
const disk_guard = @import("disk_guard.zig");
const at_rest_cipher = @import("../storage/at_rest_cipher.zig");
const encrypted_io_mod = @import("../storage/encrypted_io.zig");
const process_obs = @import("../../runtime/observation/process.zig");
const histogram_mod = @import("../../runtime/observation/histogram.zig");
const cluster_metrics = @import("cluster_metrics.zig");
const cluster_raft_loop = @import("cluster_raft_loop.zig");

pub const meta_ckpt_file = "meta.ckpt";
pub const encryption_key_file_name = "encryption.key";

pub const ShardSpec = struct {
    shard_id: u64,
    kind: []const u8,
    range_first: u64,
    range_last: u64,
    /// Exact `RF` voters owning this shard (NO cluster-wide non-voting learners!).
    voters: []const t.NodeId,
    schema: *const model_schema.Schema,
    references: []const source_schema.Reference = &.{},
    default_ttl_ms: u64 = 0,
    endpoint: ?wire.routing.Endpoint = null,
};

pub const Plan = struct {
    domain: [16]u8,
    node_id: t.NodeId,
    peer_listen: std.Io.net.IpAddress,
    peers: []const peer_rpc.PeerEndpoint = &.{},
    meta_voters: []const t.NodeId,
    shards: []const ShardSpec,
    credentials: []const gw_config.Credential,
    ingress: ingress_mod.Plan,
    shutdown_ns: u64 = 5 * std.time.ns_per_s,
    cpu_workers: usize = 4,
    data_heap_bytes: usize = 512 * 1024 * 1024,
    control_heap_bytes: usize = 128 * 1024 * 1024,
    native_heap_bytes: usize = 512 * 1024 * 1024,
    wal_segment_bytes: u64 = 64 * 1024 * 1024,
    body_part_bytes: u64 = 64 * 1024 * 1024,
    checkpoint_wal_bytes: u64 = 256 * 1024 * 1024,
    disk_limit_bytes: u64 = 4 * 1024 * 1024 * 1024,
    /// Usage percentage (`1..99`) that raises disk `.warning` and triggers proactive WAL/body reclaim.
    disk_warn_percent: u8 = disk_guard.default_warn_percent,
    /// Usage percentage (`disk_warn_percent+1..100`) that enters read-only `.flood_stage`.
    disk_flood_percent: u8 = disk_guard.default_flood_percent,
    tick_ms: u64 = 10,
    max_input_bytes: usize = 16 * 1024 * 1024,
    /// Optional custom analyzer/tokenizer providers registered with Core (`schema_def.Definition.decode`).
    providers: []const @import("wimble_kernel").analysis.analyzer.Provider = &.{},
    /// Optional lexical similarity & versioned model rerank registries (`serve.runWithProviders`).
    query_bindings: query_providers.Bindings = .{},
    /// Optional explicit peer-to-peer mutual TLS config.
    /// Production multi-node deployments using CA-signed leaf certificates (or
    /// `serverAuth`-only ingress certificates) MUST configure `peer_tls` with a
    /// dedicated cluster-private CA (`ca_certificate`) and dual-purpose
    /// `clientAuth`+`serverAuth` peer certificates. When null, falls back to
    /// `ingress.certificate` / `ingress.private_key` (suitable for self-signed
    /// CA certificates such as local test/dev deployments).
    peer_tls: ?peer_rpc.TlsConfig = null,
    /// Optional read-only operational HTTP listener (`GET /metrics` & `GET /healthz`).
    /// Strictly operational telemetry only (rejects all write/search/control traffic),
    /// plus authenticated loopback-only `POST /admin/reload` when `admin_reload_hook` is set.
    metrics_bind: ?std.Io.net.IpAddress = null,
    /// Optional path to a dedicated append-only `0o600` JSONL security audit log file.
    audit_log_path: ?[]const u8 = null,
    /// Optional path to a dedicated append-only `0o600` JSONL structured & slow-request observability log.
    obs_log_path: ?[]const u8 = null,
    /// Slow query logging threshold in milliseconds (`0` = disabled unless `slow_query_us != 0`).
    slow_query_ms: u64 = 0,
    /// Slow write/ingest logging threshold in milliseconds (`0` = disabled unless `slow_write_us != 0`).
    slow_write_ms: u64 = 0,
    /// Optional microsecond-granularity slow query threshold (takes precedence over `slow_query_ms`).
    slow_query_us: u64 = 0,
    /// Optional microsecond-granularity slow write threshold (takes precedence over `slow_write_ms`).
    slow_write_us: u64 = 0,
    /// Whether slow-request logs mask query literals, vector payloads, and entity keys (`true` by default).
    slow_log_redact_sensitive: bool = true,
    /// Optional 256-bit master Key-Encryption-Key (KEK) for `BRKEY001` / `BRKEYS01` DEK wrapping
    /// across encrypted `BRBCK001` backups (`ZS-295`) and full storage encryption at rest (`ZS-297`).
    encryption_kek: ?[32]u8 = null,
    /// Cipher algorithm used when minting the initial or rotated active DEK (`xchacha20_poly1305` default).
    encryption_cipher: at_rest_cipher.Algorithm = .xchacha20_poly1305,
    /// Optional hook invoked by authenticated loopback `POST /admin/reload`.
    admin_reload_hook: ?AdminReloadHook = null,
};

pub const IngressTlsSpec = struct {
    certificate: [:0]const u8,
    private_key: [:0]const u8,
    certificate_bytes: usize = 64 * 1024,
};

pub const ReloadTrigger = enum {
    direct_api,
    sighup,
    admin_api,
};

pub const SecurityReload = struct {
    trigger: ReloadTrigger = .direct_api,
    principal: ?[]const u8 = null,
    credentials: ?[]const gw_config.Credential = null,
    ingress_tls: ?IngressTlsSpec = null,
    peer_tls: ?peer_rpc.TlsConfig = null,
    update_audit_log_path: bool = false,
    audit_log_path: ?[]const u8 = null,
    update_obs_log: bool = false,
    obs_log_path: ?[]const u8 = null,
    obs_policy: obs_log.Policy = .{},
};

pub const ReloadReport = struct {
    credential_generation: u64,
    reloaded_credentials: bool,
    reloaded_ingress_tls: bool,
    reloaded_peer_tls: bool,
};

pub const AdminReloadHook = struct {
    context: *anyopaque,
    reload: *const fn (ctx: *anyopaque, node: *ClusterNode, principal: []const u8) anyerror!ReloadReport,
};

pub const MetricsSnapshot = metrics_http_mod.SummaryMetrics;

pub const ShardMetric = struct {
    shard_id: u64,
    kind: []u8,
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

pub const FencedRecoveryResult = struct {
    shard_id: u64,
    recovered: bool,
    applied_index: u64,
    source_node: t.NodeId,
};

pub const FencedRecoverySummary = struct {
    attempted: usize = 0,
    recovered: usize = 0,
    failed: usize = 0,
};

pub const DetailedMetrics = struct {
    summary: MetricsSnapshot,
    shards: []ShardMetric,
    process: process_obs.Snapshot,

    pub fn deinit(self: *DetailedMetrics, a: A) void {
        for (self.shards) |sh| a.free(sh.kind);
        if (self.shards.len != 0) a.free(self.shards);
        self.* = undefined;
    }
};

pub const PendingProposal = struct {
    refs: std.atomic.Value(usize) = .init(2), // 1 = caller, 1 = raftLoop queue/waiter map
    group: t.GroupId,
    shard_id: u64,
    term: u64 = 0,
    payload: *t.Buffer,
    /// When true (unconditional bulk `PUT` ingest batches), wake the client as soon as
    /// `SharedWal` `F_FULLFSYNC` + Raft quorum commit succeeds while `work_exec` indexes
    /// asynchronously in the background (with bounded 64 MiB per-shard backpressure and
    /// full `waitAllShardsApplyIdle()` barrier on `ingest.seal`!).
    durable_only: bool = false,
    /// Set `true` ONLY when `drainCommittedLocked` actually woke this proposal on the
    /// non-demoted `durable_only` fast path (false when demoted to `ShardApplyJob`!).
    durable_ack: bool = false,
    lock: std.Io.Mutex = .init,
    cond: std.Io.Condition = .init,
    done: bool = false,
    emitted_reverse: bool = false,
    commit_index: u64 = 0,
    err: ?anyerror = null,
    commit_ts: hlc.Timestamp = 0,
    outcomes: std.ArrayList(shard_state.ItemOutcome) = .empty,

    pub fn release(self: *PendingProposal, a: A) void {
        if (self.refs.fetchSub(1, .acq_rel) == 1) {
            self.payload.release();
            self.outcomes.deinit(a);
            a.destroy(self);
        }
    }
};

pub const ReadFenceRequest = struct {
    shard_id: u64,
    min_ts: hlc.Timestamp = 0,
};

pub const InboundRaftFrame = struct {
    from: t.NodeId,
    bytes: []u8,
};

pub const RouteMetaSnap = struct {
    refs: std.atomic.Value(usize) = .init(1),
    allocator: A,
    meta: meta_state.MetaState,

    pub fn retain(self: *RouteMetaSnap) *RouteMetaSnap {
        _ = self.refs.fetchAdd(1, .monotonic);
        return self;
    }

    pub fn release(self: *RouteMetaSnap) void {
        if (self.refs.fetchSub(1, .acq_rel) == 1) {
            self.meta.deinit();
            self.allocator.destroy(self);
        }
    }
};

pub const RouteEntry = struct {
    shard_id: u64,
    kind: []u8,
    range_first: u64,
    range_last: u64,
    is_local_leader: bool,
    leader_hint: t.NodeId = 0,
    voters: [8]t.NodeId = @splat(0),
    voters_len: u8 = 0,
    local_worker: ?*ShardWorker,
};

pub const TransferStats = struct {
    attempted_groups: usize = 0,
    transferred_groups: usize = 0,
    elapsed_ns: u64 = 0,
};

pub const RetiredShard = node_components.RetiredShard;

pub const ClusterNode = struct {
    allocator: A,
    io: std.Io,
    root_env: *envs.Environment,
    data_env: *envs.Environment,
    control_env: *envs.Environment,
    native_env: *envs.Environment,
    dir: std.Io.Dir,
    wal_dir: std.Io.Dir,
    dir_lock_file: ?std.Io.File = null,
    domain: [16]u8,
    node_id: t.NodeId,
    boot: [16]u8,
    plan: Plan,

    reactor: *reactors.Reactor,
    /// Non-blocking single-worker state & session-reclaim lane (merged from `state_exec` + `reclaim_exec`).
    state_exec: *run.Executor,
    cpu_exec: *run.Executor,
    /// Dedicated quorum-wait write executor for client `mutate` and inbound non-leaf
    /// `.forward_write` (`BRSHD001`) so I/O-waiting Raft quorum commits never starve
    /// CPU-bound `search` on `cpu_exec` or leaf `.shard_query`/`BRSHDREV` on `rpc_exec`.
    write_exec: *run.Executor,
    /// Dedicated leaf-only executor for inbound `PeerRpc` synchronous handlers
    /// (`shard_query`, leaf `BRSHDREV`, `shard_snapshot`). Separating leaf PeerRpc
    /// handlers from `cpu_exec` and `write_exec` preserves a strict acyclic DAG.
    rpc_exec: *run.Executor,
    /// Single unified pure-leaf CPU compute pool (`workers = max(cpu_workers, 1)`, `ZS-262`):
    /// - `.data` queue: per-shard ordered `ShardApplyJob`, parallel checkpoints (non-blocking fence), bulk flush
    /// - `.progress` queue: pure-leaf Core `Lane` indexing chunks, drained cooperatively
    ///   via `work_exec.helpOneProgress()` (0 deadlock even at `workers = 1`!).
    work_exec: *run.Executor,
    /// Dedicated outbound `BRSHDREV` reverse-shipper & follower snapshot executor.
    rev_exec: *run.Executor,

    gw_configuration: *gw_config.Configuration,
    audit: audit_log.AuditLog,
    obs: obs_log.ObsLog,
    disk_guard: disk_guard.DiskGuard,
    reload_lock: std.Io.Mutex = .init,
    ingress: *ingress_mod.Server,
    ingress_closed: std.Io.Event = .unset,
    direct_calls: cluster_client.DirectCallTracker = .{},
    metrics_http: ?*metrics_http_mod.Server = null,

    raft_host: raft_host.RaftHost,
    meta: meta_state.MetaState,
    router: hlc_snapshot.SnapshotRouter,
    rpc: *peer_rpc.PeerRpc,

    /// Schemas keyed by entity `kind` (owned, retained for all shards; protected by `schema_lock`).
    schema_lock: std.Io.Mutex = .init,
    schemas: std.StringHashMapUnmanaged(*source_schema.Schema) = .empty,
    /// Serializes online management RPCs (`schema`, `layout`, `membership`, `owner`).
    mgmt_lock: std.Io.Mutex = .init,
    /// Follower install serialization, active install tracking, and boot WAL preservation.
    install: node_components.InstallCoordinator = .{},
    /// Bounded-RAM chunked snapshot streaming sessions (`SNOP`/`SNCH`/`SNCL`, `SNPB`/`SNPC`/`SNPF`).
    snap_streams: snapshot_stream.SnapshotStreamManager = .{},
    /// Coordinator liveness map (`"LLIV"`), local by-query cancel flags, and async mgmt threads.
    tasks: node_components.AsyncTaskRegistry = .{},
    /// ONLY shards where `self.node_id` is an `RF` voter! (0 learners!)
    local_shards: std.AutoHashMapUnmanaged(u64, *ShardWorker) = .empty,
    /// Unmounted shards awaiting their final concurrent reader/cursor ref drop.
    retired: node_components.RetiredShardQueue = .{},
    /// Shard leader hints (node + term atomically paired) and lock-free-of-`raft_lock` routing cache.
    leader_lock: std.Io.Mutex = .init,
    shard_leaders: std.AutoHashMapUnmanaged(u64, ShardLeaderHint) = .empty,
    route_cache: std.ArrayList(RouteEntry) = .empty,
    route_meta_snap: ?*RouteMetaSnap = null,
    route_revision: [32]u8 = @splat(0),
    route_cache_dirty: std.atomic.Value(bool) = .init(false),
    ingress_ready: std.atomic.Value(bool) = .init(false),

    /// Ingest session metadata (lightweight control plane; doc data -> Shard-Raft!).
    ingest_lock: std.Io.Mutex = .init,
    ingest_cond: std.Io.Condition = .init,
    ingest_sessions: std.AutoHashMapUnmanaged([16]u8, cluster_ingest.IngestSessionState) = .empty,
    /// Snapshot-bound HLC cursor paging registry (`next_page` / `close_page`).
    page_store: page_store_mod.PageStore,
    similarities: similarity_mod.Registry,
    models: model_registry_mod.Registry,
    owned_providers: []@import("wimble_kernel").analysis.analyzer.Provider = &.{},
    cipher_handle: ?*at_rest_cipher.CipherHandle = null,
    encrypted_io: ?*encrypted_io_mod.EncryptedStorageIo = null,
    keyring_sync_lock: std.Io.Mutex = .init,
    applied_keyring_revision: std.atomic.Value(u64) = .init(0),
    wal_key_rotate_pending: std.atomic.Value(bool) = .init(false),

    /// Lock-separated proposal/inbound queue so concurrent clients never block behind
    /// `F_FULLFSYNC` — all arrivals during a disk flush coalesce into the next single batch.
    queue_lock: std.Io.Mutex = .init,
    queue_cond: std.Io.Condition = .init,
    pending_proposals: std.ArrayList(*PendingProposal) = .empty,
    pending_local_revs: std.ArrayList(reverse_coordinator.LocalRevProposal) = .empty,
    /// On-demand `ReadIndex` shard fences requested by `.fresh`/`.at_least` readers (`ZS-446`).
    pending_read_fences: std.ArrayList(ReadFenceRequest) = .empty,
    rev_flush_requested: bool = false,
    raft_wakeup_requested: bool = false,
    inbound_raft: std.ArrayList(InboundRaftFrame) = .empty,
    inbound_raft_bytes: usize = 0,

    /// Protects `raft_host`, `meta`, `inflight_waiters`, and `rev.reverse_queue` / `rev.inflight_local_revs`.
    raft_lock: std.Io.Mutex = .init,
    raft_cond: std.Io.Condition = .init,
    /// In-flight committed-index waiters keyed by `(group, raft_index)`.
    inflight_waiters: std.AutoHashMapUnmanaged(WaitKey, *PendingProposal) = .empty,
    /// Cross-shard reverse-edge (`BRSHDREV`) durability coordinator & shipper state.
    rev: reverse_coordinator.ReverseCoordinator = .{},
    /// Asynchronous background checkpoint scheduling & serialization.
    ckpt: node_components.CheckpointCoordinator = .{},

    raft_thread: ?std.Thread = null,
    raft_thread_id: std.atomic.Value(std.Thread.Id) = .init(0),
    /// Lazy TTL reaper state (0 OS threads until a TTL document exists).
    ttl: node_components.TtlReaperState = .{},
    draining: std.atomic.Value(bool) = .init(false),
    drain_done: std.Io.Event = .unset,
    shutdown_lock: std.Io.Mutex = .init,
    shutdown_cond: std.Io.Condition = .init,
    last_transfer_stats: TransferStats = .{},
    stopping: std.atomic.Value(bool) = .init(false),
    failed_atomic: std.atomic.Value(bool) = .init(false),
    closed: std.Io.Event = .unset,
    failure: ?anyerror = null,

    // Real atomic counters (reported verbatim by `metrics()` & `serve_metrics.zig`).
    shard_proposals_count: std.atomic.Value(u64) = .init(0),
    meta_proposals_count: std.atomic.Value(u64) = .init(0),
    group_commits_count: std.atomic.Value(u64) = .init(0),
    checkpoints_written_count: std.atomic.Value(u64) = .init(0),
    wal_unlinked_count: std.atomic.Value(u64) = .init(0),
    forward_writes_count: std.atomic.Value(u64) = .init(0),
    remote_queries_count: std.atomic.Value(u64) = .init(0),
    client_requests_total: std.atomic.Value(u64) = .init(0),
    client_errors_total: std.atomic.Value(u64) = .init(0),
    search_requests_total: std.atomic.Value(u64) = .init(0),
    mutate_requests_total: std.atomic.Value(u64) = .init(0),
    ingest_requests_total: std.atomic.Value(u64) = .init(0),
    control_requests_total: std.atomic.Value(u64) = .init(0),
    search_latency_hist: histogram_mod.LatencyHistogram = .{},
    join_latency_hist: histogram_mod.LatencyHistogram = .{},
    mutate_latency_hist: histogram_mod.LatencyHistogram = .{},
    backup_state: std.atomic.Value(u8) = .init(0),
    backup_last_success_ts_sec: std.atomic.Value(u64) = .init(0),
    active_local_handoffs: std.atomic.Value(usize) = .init(0),
    leader_handoffs_local_count: std.atomic.Value(u64) = .init(0),
    raft_msg_seq: std.atomic.Value(u64) = .init(1),

    pub const WaitKey = struct { group: t.GroupId, index: u64 };
    pub const ShardLeaderHint = struct { node: t.NodeId, term: u64 = 0 };

    pub inline fn storageIo(self: *const ClusterNode) std.Io {
        return if (self.encrypted_io) |eio| eio.io() else self.io;
    }

    pub fn notifyTtlReaper(self: *ClusterNode) void {
        self.ttl.wakeup_requested.store(true, .release);
        self.shutdown_lock.lockUncancelable(self.io);
        if (self.ttl.thread == null and !self.stopping.load(.acquire)) {
            self.ttl.thread = std.Thread.spawn(.{}, cluster_lifecycle.ttlReaperMain, .{self}) catch |err| blk_ttl: {
                std.log.warn("ClusterNode failed to spawn TTL reaper thread (will retry on raftLoop): {s}", .{@errorName(err)});
                break :blk_ttl null;
            };
        }
        self.shutdown_cond.broadcast(self.io);
        self.shutdown_lock.unlock(self.io);
    }

    pub fn getShardLeaderHintLocked(self: *const ClusterNode, shard_id: u64) ?t.NodeId {
        return if (self.shard_leaders.get(shard_id)) |h| h.node else null;
    }

    /// Update `(leader, term)` atomically in a single map entry so leader & term can never diverge on OOM (`ZS-484`).
    /// When `term != 0`, rejects stale deposed-leader updates with `term < known.term`.
    pub fn recordShardLeaderHintLocked(self: *ClusterNode, shard_id: u64, leader: t.NodeId, term: u64) void {
        if (leader == 0) return;
        if (self.shard_leaders.getPtr(shard_id)) |cur| {
            if (term != 0 and term < cur.term) return;
            cur.node = leader;
            if (term > cur.term) cur.term = term;
            return;
        }
        self.shard_leaders.put(self.allocator, shard_id, .{ .node = leader, .term = term }) catch {};
    }

    pub fn clearShardLeaderHintIfLocked(self: *ClusterNode, shard_id: u64, expected: t.NodeId) void {
        if (self.shard_leaders.get(shard_id)) |cur| {
            if (cur.node == expected) _ = self.shard_leaders.remove(shard_id);
        }
    }

    /// Wake `by_query` terminal waiters via the leaf `shutdown_cond` (safe from any thread).
    pub fn notifyByQueryWaiters(self: *ClusterNode) void {
        _ = self.tasks.by_query_wait_gen.fetchAdd(1, .acq_rel);
        self.shutdown_lock.lockUncancelable(self.io);
        self.shutdown_cond.broadcast(self.io);
        self.shutdown_lock.unlock(self.io);
    }

    fn reapRetiredShardsCb(ctx: *anyopaque) void {
        const self: *ClusterNode = @ptrCast(@alignCast(ctx));
        self.retired.markReapNeeded();
        self.scheduleReapRetiredShards();
    }

    /// Reclaim every unmounted shard whose reference count has reached `0`.
    /// MUST NOT be called while holding `raft_lock` or `retired.lock`.
    pub fn reapRetiredShards(self: *ClusterNode) void {
        if (self.retired.reap(self.allocator, self.io, self.dir)) {
            self.disk_guard.noteActivity();
            self.disk_guard.requestRefresh();
        }
    }

    pub fn retiredShardCount(self: *ClusterNode) usize {
        return self.retired.count(self.io);
    }

    pub fn releaseShardWorker(self: *ClusterNode, w: *ShardWorker) void {
        if (w.releaseRef()) {
            self.reapRetiredShards();
        }
    }

    /// Safe to invoke while holding `raft_lock`: defers destruction to `reapRetiredShards()`.
    pub fn releaseShardWorkerDeferred(self: *ClusterNode, w: *ShardWorker) void {
        if (w.releaseRef()) {
            self.retired.markReapNeeded();
        }
    }

    /// Returns `true` iff local shard `sid` is an authoritative live voter in `self.meta.placements`
    /// and NOT an uncommitted pre-cutover staged replica (`staged_pending_meta`). Caller MUST hold `raft_lock`.
    pub fn isLiveLocalShardLocked(self: *const ClusterNode, sid: u64, w: *const ShardWorker) bool {
        const live_voter = if (self.meta.placements.get(sid)) |pl| t.has(pl.voters, self.node_id) else false;
        if (!live_voter) return false;
        return !(w.staged_pending_meta and self.meta.topology_epoch <= w.staged_meta_topology_epoch);
    }

    pub fn retainLiveLocalShardLocked(self: *ClusterNode, shard_id: u64) ?*ShardWorker {
        const w = self.local_shards.get(shard_id) orelse return null;
        if (!self.isLiveLocalShardLocked(shard_id, w)) return null;
        return w.retain();
    }

    pub fn retainLocalShardLocked(self: *ClusterNode, shard_id: u64) ?*ShardWorker {
        return if (self.local_shards.get(shard_id)) |w| w.retain() else null;
    }

    pub fn retainLocalShard(self: *ClusterNode, shard_id: u64) ?*ShardWorker {
        self.raft_lock.lockUncancelable(self.io);
        defer self.raft_lock.unlock(self.io);
        return self.retainLocalShardLocked(shard_id);
    }

    fn retainProviders(a: A, src: []const @import("wimble_kernel").analysis.analyzer.Provider) ![]@import("wimble_kernel").analysis.analyzer.Provider {
        const Provider = @import("wimble_kernel").analysis.analyzer.Provider;
        if (src.len == 0) return &.{};
        const dst = try a.alloc(Provider, src.len);
        errdefer a.free(dst);
        var built: usize = 0;
        errdefer for (dst[0..built]) |p| {
            p.releaseFn(p.factory.ctx);
            a.free(p.spec.id);
            if (p.normalizer) |n| if (n.context.len != 0) a.free(n.context);
        };
        for (src, dst) |p, *out| {
            var copy = p;
            copy.spec.id = try a.dupe(u8, p.spec.id);
            errdefer a.free(copy.spec.id);
            if (p.normalizer) |n| {
                copy.normalizer = .{
                    .context = if (n.context.len != 0) try a.dupe(u8, n.context) else &.{},
                    .run = n.run,
                    .bound_handle = n.bound_handle,
                    .bound_run = n.bound_run,
                };
            }
            p.retainFn(p.factory.ctx);
            out.* = copy;
            built += 1;
        }
        return dst;
    }

    fn releaseProviders(a: A, items: []@import("wimble_kernel").analysis.analyzer.Provider) void {
        if (items.len == 0) return;
        for (items) |p| {
            p.releaseFn(p.factory.ctx);
            a.free(p.spec.id);
            if (p.normalizer) |n| if (n.context.len != 0) a.free(n.context);
        }
        a.free(items);
    }

    pub fn create(root_env: *envs.Environment, dir: std.Io.Dir, plan: Plan) !*ClusterNode {
        const a = root_env.allocator;
        const io = root_env.io;

        // Acquire exclusive non-blocking OS directory lock (`<dir>/LOCK`) BEFORE
        // touching `SharedWal`, `meta.ckpt`, or `shards/` so concurrent processes
        // (e.g., duplicate `serve` or `admin-reset-password` against a live node)
        // fail closed instead of corrupting WAL/checkpoint state (`ZS-365`).
        var dir_lock_file: ?std.Io.File = null;
        var lock_transferred = false;
        errdefer if (!lock_transferred) if (dir_lock_file) |lf| lf.close(io);
        if (!@import("../journal/sim_io.zig").isSimIo(io)) {
            const lf = try dir.createFile(io, "LOCK", .{ .read = true, .truncate = false });
            errdefer lf.close(io);
            const acquired = lf.tryLock(io, .exclusive) catch |err| switch (err) {
                error.FileLocksUnsupported => true,
                else => return err,
            };
            if (!acquired) return error.DataDirectoryLocked;
            dir_lock_file = lf;
        }

        const dg = try disk_guard.DiskGuard.init(io, dir, .{
            .limit_bytes = plan.disk_limit_bytes,
            .warn_percent = plan.disk_warn_percent,
            .flood_percent = plan.disk_flood_percent,
        });

        // Fail-closed Encryption-at-Rest startup verification (`ZS-297`):
        // - If `encryption.key` exists on disk while `encryption_kek == null`, fail closed (`MissingEncryptionKey`).
        // - If `encryption_kek != null` and `encryption.key` is absent while plaintext `meta.ckpt` or
        //   `wal/shared-wal-*.log` already exists, fail closed (`PlaintextStoreCannotEnableInPlace`).
        var initialized = false;
        var cipher_handle: ?*at_rest_cipher.CipherHandle = null;
        errdefer if (!initialized) if (cipher_handle) |ch| ch.destroy();
        var enc_io_wrapper: ?*encrypted_io_mod.EncryptedStorageIo = null;
        errdefer if (!initialized) if (enc_io_wrapper) |ew| ew.destroy();

        if (plan.encryption_kek) |kek| {
            const has_keyring_file = blk_hk: {
                dir.access(io, encryption_key_file_name, .{}) catch |err| switch (err) {
                    error.FileNotFound => break :blk_hk false,
                    else => return err,
                };
                break :blk_hk true;
            };
            if (!has_keyring_file) {
                const has_plain_meta = blk_pm: {
                    dir.access(io, meta_ckpt_file, .{}) catch |err| switch (err) {
                        error.FileNotFound => break :blk_pm false,
                        else => return err,
                    };
                    break :blk_pm true;
                };
                if (has_plain_meta) return error.PlaintextStoreCannotEnableInPlace;
                if (dir.openDir(io, "wal", .{ .iterate = true })) |wdir_val| {
                    var wdir = wdir_val;
                    defer wdir.close(io);
                    var wit = wdir.iterate();
                    while (try wit.next(io)) |entry| {
                        if (entry.kind == .file and std.mem.startsWith(u8, entry.name, "shared-wal-")) {
                            return error.PlaintextStoreCannotEnableInPlace;
                        }
                    }
                } else |err| switch (err) {
                    error.FileNotFound => {},
                    else => return err,
                }
            }
            const loaded_ring = try at_rest_cipher.loadOrInitKeyringFileWithDomain(
                a,
                io,
                dir,
                encryption_key_file_name,
                kek,
                plan.domain,
                plan.encryption_cipher,
                true,
            );
            var ring_owned = true;
            errdefer if (ring_owned) {
                var r_mut = loaded_ring;
                r_mut.deinit();
            };
            const ch = try at_rest_cipher.CipherHandle.create(a, io, kek, loaded_ring);
            ring_owned = false;
            cipher_handle = ch;
            const total_heap = plan.data_heap_bytes +| plan.native_heap_bytes +| plan.control_heap_bytes;
            const anon_cap = @max(total_heap, 256 * 1024 * 1024) *| 2;
            enc_io_wrapper = try encrypted_io_mod.EncryptedStorageIo.createWithCap(a, io, ch, anon_cap);
        } else {
            if (dir.access(io, encryption_key_file_name, .{})) |_| {
                return error.MissingEncryptionKey;
            } else |err| switch (err) {
                error.FileNotFound => {},
                else => return err,
            }
        }

        const total_heap_limit = plan.data_heap_bytes +| plan.control_heap_bytes +| plan.native_heap_bytes;
        const unified_envs = try budget.Budget.createUnified(
            root_env,
            total_heap_limit,
            plan.control_heap_bytes,
            plan.data_heap_bytes,
            false,
        );
        const data_env = unified_envs.data;
        errdefer data_env.destroy() catch unreachable;
        const control_env = unified_envs.control;
        errdefer control_env.destroy() catch unreachable;
        const native_env = unified_envs.native;
        if (enc_io_wrapper) |ew| {
            native_env.io = ew.io();
        }
        errdefer native_env.destroy() catch unreachable;

        var sim_reg = try similarity_mod.Registry.init(a, plan.query_bindings.similarities);
        var regs_owned_by_node = false;
        errdefer if (!regs_owned_by_node) sim_reg.deinit();
        var model_reg = try model_registry_mod.Registry.init(a, plan.query_bindings.models);
        errdefer if (!regs_owned_by_node) model_reg.deinit();
        const owned_providers = try retainProviders(a, plan.providers);
        errdefer if (!regs_owned_by_node) releaseProviders(a, owned_providers);

        const needs = try ingress_mod.Server.needs(plan.ingress);
        const reactor = try reactors.Reactor.create(control_env, .{
            .watches = needs.watches + 16,
            .timers = needs.timers + 16,
            .commands = needs.commands + 64,
            .stack_bytes = std.Thread.SpawnConfig.default_stack_size,
        });
        errdefer {
            reactor.stop();
            reactor.destroy();
        }
        const state_plan = run.Plan{
            .lane = .state,
            .workers = 1,
            .initial_workers = 1,
            .progress_nodes = needs.state_progress + needs.reclaim_progress + plan.ingress.call_budget + 512,
            .data_nodes = 256,
        };
        const state_exec = try run.Executor.create(control_env, state_plan, try state_plan.stackBytes());
        errdefer {
            state_exec.close();
            state_exec.destroy();
        }
        const cpu_plan = run.Plan{ .lane = .cpu, .workers = @max(plan.cpu_workers, 1), .initial_workers = 0, .progress_nodes = 256, .data_nodes = needs.cpu_data + 256, .worker_hook = zstd.workerHook() };
        const cpu_exec = try run.Executor.create(control_env, cpu_plan, try cpu_plan.stackBytes());
        errdefer {
            cpu_exec.close();
            cpu_exec.destroy();
        }
        const write_workers: usize = @min(@max(plan.cpu_workers * 2, 4), 16);
        const write_plan = run.Plan{ .lane = .cpu, .workers = write_workers, .initial_workers = 0, .progress_nodes = 16, .data_nodes = needs.cpu_data + 256, .worker_hook = zstd.workerHook() };
        const write_exec = try run.Executor.create(control_env, write_plan, try write_plan.stackBytes());
        errdefer {
            write_exec.close();
            write_exec.destroy();
        }
        const rpc_plan = run.Plan{ .lane = .cpu, .workers = @max(plan.cpu_workers, 2), .initial_workers = 0, .progress_nodes = 16, .data_nodes = needs.cpu_data + 256, .worker_hook = zstd.workerHook() };
        const rpc_exec = try run.Executor.create(control_env, rpc_plan, try rpc_plan.stackBytes());
        errdefer {
            rpc_exec.close();
            rpc_exec.destroy();
        }
        const work_plan = run.Plan{ .lane = .cpu, .workers = @max(plan.cpu_workers, 1), .initial_workers = 0, .progress_nodes = 1024, .data_nodes = 1024, .worker_hook = zstd.workerHook() };
        const work_exec = try run.Executor.create(control_env, work_plan, try work_plan.stackBytes());
        errdefer {
            work_exec.close();
            work_exec.destroy();
        }
        const rev_plan = run.Plan{ .lane = .cpu, .workers = @min(@max(plan.cpu_workers, 2), 4), .initial_workers = 0, .progress_nodes = 16, .data_nodes = 4096, .worker_hook = zstd.workerHook() };
        const rev_exec = try run.Executor.create(control_env, rev_plan, try rev_plan.stackBytes());
        errdefer {
            rev_exec.close();
            rev_exec.destroy();
        }

        // Build Gateway Configuration (credentials + call budget) for `ingress.Server`.
        const gw_cfg = try gw_config.Configuration.create(
            control_env,
            plan.credentials,
            .{ .active = plan.ingress.call_budget, .input_bytes = plan.ingress.input_bytes, .heap_bytes = plan.control_heap_bytes / 2, .work_units = 50_000_000 },
            4096,
        );
        errdefer gw_cfg.destroy();

        // Open Single SharedWal (`BRWAL005` / encrypted `BRWALSG1`+`BRWAL006`) + RaftHost!
        var wal_dir = try dir.createDirPathOpen(io, "wal", .{});
        errdefer wal_dir.close(io);
        var opened = try raft_host.RaftHost.openWithCipher(a, io, wal_dir, plan.node_id, plan.wal_segment_bytes, cipher_handle);
        var self_owns_state = false;
        errdefer if (!self_owns_state) opened.host.deinit();
        defer opened.recovery.deinit();

        var initial_meta = try loadMetaCheckpointIfPresentWithCipher(a, io, dir, cipher_handle);
        errdefer if (!self_owns_state) initial_meta.deinit();

        var audit = try audit_log.AuditLog.init(a, io, plan.node_id, plan.audit_log_path);
        errdefer if (!self_owns_state) audit.deinit();

        var obs = try obs_log.ObsLog.init(a, io, plan.node_id, plan.obs_log_path, .{
            .slow_query_ms = plan.slow_query_ms,
            .slow_write_ms = plan.slow_write_ms,
            .slow_query_us = plan.slow_query_us,
            .slow_write_us = plan.slow_write_us,
            .redact_sensitive = plan.slow_log_redact_sensitive or (cipher_handle != null),
        });
        errdefer if (!self_owns_state) obs.deinit();
        if (cipher_handle != null) obs.setForceRedaction(true);

        const self = try a.create(ClusterNode);
        errdefer a.destroy(self);

        var boot: [16]u8 = undefined;
        try io.randomSecure(&boot);

        self.* = .{
            .allocator = a,
            .io = io,
            .root_env = root_env,
            .data_env = data_env,
            .control_env = control_env,
            .native_env = native_env,
            .dir = dir,
            .wal_dir = wal_dir,
            .dir_lock_file = dir_lock_file,
            .domain = plan.domain,
            .node_id = plan.node_id,
            .boot = boot,
            .plan = plan,
            .reactor = reactor,
            .state_exec = state_exec,
            .cpu_exec = cpu_exec,
            .write_exec = write_exec,
            .rpc_exec = rpc_exec,
            .work_exec = work_exec,
            .rev_exec = rev_exec,
            .gw_configuration = gw_cfg,
            .audit = audit,
            .obs = obs,
            .disk_guard = dg,
            .ingress = undefined,
            .raft_host = opened.host,
            .meta = initial_meta,
            .router = undefined,
            .rpc = undefined,
            .page_store = page_store_mod.PageStore.init(a, io, plan.node_id, boot),
            .similarities = sim_reg,
            .models = model_reg,
            .owned_providers = owned_providers,
            .cipher_handle = cipher_handle,
            .encrypted_io = enc_io_wrapper,
        };
        self.plan.providers = owned_providers;
        self.page_store.on_worker_zero = .{ .context = self, .reap = reapRetiredShardsCb };
        self.router = hlc_snapshot.SnapshotRouter.init(a, plan.node_id, &self.raft_host.clock);
        self_owns_state = true;
        lock_transferred = true;

        // Complete late-startup unwind cleanup: share single SSOT teardown helper with `destroy()`
        // so any new `ClusterNode` field is freed in one place on startup failure or shutdown.
        errdefer if (!initialized) {
            self.stopping.store(true, .release);
            self.waitFollowerInstallsIdle();
            self.waitBackgroundCheckpoint();
            self.waitAsyncMgmtJobsIdle();
            self.deinitOwnedCoreState(true);
            var schit = self.schemas.valueIterator();
            while (schit.next()) |s| s.*.release();
            self.schemas.deinit(a);
            self.obs.deinit();
            self.audit.deinit();
            if (self.dir_lock_file) |lf| {
                lf.close(io);
                self.dir_lock_file = null;
            }
        };

        // 1. Mount Group 0 (`Meta-Raft`) FIRST and replay Group 0 WAL into `self.meta`
        //    BEFORE initializing `self.schemas` or mounting local data shards so restarts
        //    after `begin_schema` / `begin_layout` / `begin_membership` recover exact
        //    post-transition control state (`[C2]`)!
        //    If `meta.ckpt` already recorded an authoritative `set_meta_membership` at or
        //    beyond Group 0's local WAL commit (`[M-3]`), honor `self.meta` over stale WAL `C_old`
        //    so an evicted Meta-Raft node never remounts Group 0 on restart.
        const gcfg = defaultGroupConfig();
        const recovered_meta = opened.recovery.groups.getPtr(t.meta_group);
        const should_mount_meta: bool = if (self.meta.has_meta_membership and (recovered_meta == null or self.meta.applied_index >= recovered_meta.?.hard.commit))
            (containsNode(self.meta.meta_voters, plan.node_id) or containsNode(self.meta.meta_learners, plan.node_id))
        else if (recovered_meta) |rg| blk_rm: {
            if (try latestRecoveredConfig(a, rg)) |cfg_val| {
                var cfg_mut = cfg_val;
                defer cfg_mut.deinit(a);
                break :blk_rm containsNode(cfg_mut.incoming, plan.node_id) or
                    containsNode(cfg_mut.outgoing, plan.node_id) or
                    containsNode(cfg_mut.learners, plan.node_id);
            }
            break :blk_rm if (self.meta.has_meta_membership)
                (containsNode(self.meta.meta_voters, plan.node_id) or containsNode(self.meta.meta_learners, plan.node_id))
            else
                containsNode(plan.meta_voters, plan.node_id);
        } else if (self.meta.has_meta_membership)
            (containsNode(self.meta.meta_voters, plan.node_id) or containsNode(self.meta.meta_learners, plan.node_id))
        else
            containsNode(plan.meta_voters, plan.node_id);

        // Seed initial bootstrap placements ONLY from uninitialized state and BEFORE
        // replaying Group 0 WAL so committed `transition_topology` entries find their
        // source shards deterministically and retired shards are never resurrected.
        if (self.meta.applied_index == 0 and self.meta.placements.count() == 0) {
            for (plan.shards) |sp| {
                try self.meta.seedPlacement(sp.shard_id, sp.kind, sp.range_first, sp.range_last, sp.voters, 1);
            }
        }

        if (should_mount_meta) {
            var meta_gcfg = gcfg;
            meta_gcfg.known_applied = self.meta.applied_index;
            if (recovered_meta) |rg| if (rg.snapshot) |snap| {
                if (self.meta.applied_index < snap.index) return error.IncompleteSnapshotInstall;
            };
            try self.raft_host.addGroup(t.meta_group, meta_gcfg, .{ .incoming = plan.meta_voters }, recovered_meta);
            if (recovered_meta == null and plan.meta_voters.len == 1 and plan.meta_voters[0] == plan.node_id) {
                try self.raft_host.campaign(t.meta_group);
            }
            // Replay committed Group 0 WAL entries into `self.meta` BEFORE reading schemas/placements!
            try self.replayMetaWal(&opened.recovery);
        }
        // Apply any replicated post-rotation keyring from `self.meta` BEFORE mounting local data shards!
        // Do NOT schedule `BackgroundCheckpointJob` until `create()` finishes mounting & starting threads (`ZS-384`).
        try self.syncLocalKeyringFromMetaWithOpts(false);
        const boot_keyring_rotated = self.wal_key_rotate_pending.swap(false, .acq_rel);
        if (boot_keyring_rotated) {
            _ = try self.raft_host.wal.rotateActiveKey();
        }

        // 2. Register `source_schema.Schema` for every entity kind from POST-WAL-REPLAY
        //    `self.meta.schemas` (failing loudly on corrupt persisted schema bytes — NEVER
        //    silently falling back to stale bootstrap schemas!).
        for (plan.shards) |sp| {
            if (!self.schemas.contains(sp.kind)) {
                const sschema: *source_schema.Schema = if (self.meta.schemas.get(sp.kind)) |mrec|
                    try schema_def.Definition.decodeSingleSchema(native_env, mrec.schema_bytes, self.plan.providers)
                else
                    try source_schema.Schema.createWithOptions(native_env, sp.kind, sp.schema, sp.references, .{ .default_ttl_ms = sp.default_ttl_ms });
                errdefer sschema.release();
                try self.schemas.put(a, sschema.kind, sschema);
            }
        }
        {
            var mit = self.meta.schemas.iterator();
            while (mit.next()) |kv| {
                if (!self.schemas.contains(kv.key_ptr.*)) {
                    const sschema = try schema_def.Definition.decodeSingleSchema(native_env, kv.value_ptr.schema_bytes, self.plan.providers);
                    errdefer sschema.release();
                    try self.schemas.put(a, sschema.kind, sschema);
                }
            }
        }

        // Clean up any leftover `snap-streams/`, `shards/retired-*`, and `shards/restore-*`
        // staging directories from a prior crash.
        snapshot_stream.SnapshotStreamManager.cleanStartup(io, self.dir);
        if (self.dir.openDir(io, "shards", .{ .iterate = true })) |shards_dir_val| {
            var shards_dir = shards_dir_val;
            defer shards_dir.close(io);
            var stale_dirs: std.ArrayList([]u8) = .empty;
            defer {
                for (stale_dirs.items) |name| a.free(name);
                stale_dirs.deinit(a);
            }
            var it = shards_dir.iterate();
            while (it.next(io) catch null) |entry| {
                if (entry.kind == .directory and
                    (std.mem.startsWith(u8, entry.name, "retired-") or std.mem.startsWith(u8, entry.name, "restore-")))
                {
                    const dup = a.dupe(u8, entry.name) catch continue;
                    stale_dirs.append(a, dup) catch {
                        a.free(dup);
                    };
                } else if (entry.kind == .directory and std.mem.startsWith(u8, entry.name, "shard-")) {
                    if (shards_dir.openDir(io, entry.name, .{})) |sdir_val| {
                        var sdir = sdir_val;
                        defer sdir.close(io);
                        sdir.deleteFile(io, "snapshot.bundle.part") catch {};
                    } else |_| {}
                }
            }
            for (stale_dirs.items) |name| shards_dir.deleteTree(io, name) catch {};
        } else |_| {}

        // 3. Mount ONLY the `RF` shards owned by `self.node_id` according to POST-WAL-REPLAY
        //    `self.meta.placements` (NOT static `plan.shards`! Preserves 0-learner invariant!).
        const lane_limits = LaneLimits{
            .heap = @max(plan.native_heap_bytes / 2, 16 * 1024 * 1024),
            .disk = plan.disk_limit_bytes,
            .mapping = plan.disk_limit_bytes,
        };
        {
            var mount_ids: std.ArrayList(u64) = .empty;
            defer mount_ids.deinit(a);
            var pit = self.meta.placements.valueIterator();
            while (pit.next()) |p| {
                const gid = raft_host.shardGroup(p.shard_id);
                const rg = opened.recovery.groups.getPtr(gid);
                // If this node is not a Meta voter, a shard's own committed Raft config on disk
                // is authoritative when `meta.ckpt` wasn't updated after a layout change.
                const owns_shard: bool = if (!should_mount_meta and rg != null) blk_os: {
                    if (try latestRecoveredConfig(a, rg.?)) |cfg_val| {
                        var cfg_mut = cfg_val;
                        defer cfg_mut.deinit(a);
                        break :blk_os containsNode(cfg_mut.incoming, plan.node_id) or
                            containsNode(cfg_mut.outgoing, plan.node_id);
                    }
                    break :blk_os containsNode(p.voters, plan.node_id);
                } else containsNode(p.voters, plan.node_id);
                if (owns_shard) try mount_ids.append(a, p.shard_id);
            }
            std.mem.sort(u64, mount_ids.items, {}, std.sort.asc(u64));
            if (mount_ids.items.len <= 1 or self.work_exec.isCurrent()) {
                for (mount_ids.items) |sid| {
                    const p = self.meta.placements.get(sid).?;
                    const gid = raft_host.shardGroup(sid);
                    try self.mountLocalShard(sid, p.kind, p.range_first, p.range_last, p.voters, lane_limits, opened.recovery.groups.getPtr(gid));
                }
            } else {
                // Parallelize independent `ShardWorker.openWithProviders` across `work_exec`
                // on Warm Restart / startup (`ZS-264`), then register in strict sorted `sid` order!
                const OpenShardTask = struct {
                    node: *ClusterNode,
                    sid: u64,
                    range_first: u64,
                    range_last: u64,
                    lane_limits: LaneLimits,
                    sdir: ?std.Io.Dir = null,
                    sschema: ?*source_schema.Schema = null,
                    worker: ?*ShardWorker = null,
                    transferred: bool = false,
                    err: ?anyerror = null,
                    group: *runtime_parallel.ParallelGroup(@This()) = undefined,
                    work_node: run.Node = undefined,
                    submitted: bool = false,

                    pub fn execute(tk: *@This()) void {
                        tk.worker = ShardWorker.openWithProvidersOpts(
                            tk.node.data_env,
                            tk.node.native_env,
                            tk.sdir.?,
                            tk.node.domain,
                            tk.sid,
                            tk.range_first,
                            tk.range_last,
                            tk.node.boot,
                            tk.sschema.?,
                            tk.node.plan.providers,
                            tk.lane_limits,
                            tk.node.plan.body_part_bytes,
                            .{ .cipher_handle = tk.node.cipher_handle },
                        ) catch |e| {
                            tk.err = e;
                            return;
                        };
                    }
                };

                const tasks = try a.alloc(OpenShardTask, mount_ids.items.len);
                for (mount_ids.items, tasks) |sid, *tk| {
                    const p = self.meta.placements.get(sid).?;
                    tk.* = .{
                        .node = self,
                        .sid = sid,
                        .range_first = p.range_first,
                        .range_last = p.range_last,
                        .lane_limits = lane_limits,
                    };
                }
                defer {
                    for (tasks) |*tk| {
                        if (tk.sschema) |s| s.release();
                        if (!tk.transferred) {
                            if (tk.worker) |w| w.destroy();
                            if (tk.sdir) |d| {
                                var dm = d;
                                dm.close(io);
                            }
                        }
                    }
                    a.free(tasks);
                }

                // Pre-create shard subdirectories & retain schemas on the caller thread
                // so worker threads never race on `shards/` creation or `self.schemas`.
                for (mount_ids.items, tasks) |sid, *tk| {
                    const p = self.meta.placements.get(sid).?;
                    var name_buf: [64]u8 = undefined;
                    const sub = std.fmt.bufPrint(&name_buf, "shards/shard-{d}", .{sid}) catch unreachable;
                    tk.sdir = try self.dir.createDirPathOpen(self.io, sub, .{});
                    tk.sschema = try self.retainSchema(p.kind);
                }

                // LIFO `defer`: join ALL submitted workers BEFORE freeing `tasks`!
                var open_group = runtime_parallel.ParallelGroup(OpenShardTask){ .exec = self.work_exec, .priority = .data };
                defer open_group.join();
                open_group.dispatch(tasks, 1);
                runtime_parallel.ParallelGroup(OpenShardTask).runUnsubmittedInline(tasks);
                open_group.join();

                for (tasks) |tk| {
                    if (tk.err) |e| return e;
                }
                for (tasks) |*tk| {
                    const p = self.meta.placements.get(tk.sid).?;
                    const gid = raft_host.shardGroup(tk.sid);
                    try self.registerMountedLocalShard(tk.sid, p.voters, tk.worker.?, opened.recovery.groups.getPtr(gid), &tk.transferred);
                }
            }
        }

        for (plan.peers) |p| {
            if (p.node_id != plan.node_id) try self.raft_host.peerReady(p.node_id);
        }

        // 4. Replay uncompacted Shard-Raft WAL entries (including `BRSHDSCH` / `BRSHDFRZ`).
        try self.replayShardWals(&opened.recovery);

        // Preserve unmounted non-Meta WAL groups intact in `self.boot_unmounted_wal`
        // rather than tombstoning on boot from un-linearized local `meta`:
        // - If a live shard crashed before `"SCHR"` or Meta replication caught up,
        //   reconciliation remounts it directly with its exact `HardState(term, vote)` & log.
        // - Only AFTER linearizing with the live Meta-Raft leader and confirming
        //   `!has_active_layout` and `!meta.placements.contains(sid)` are orphans tombstoned.
        {
            var move_ids: std.ArrayList(t.GroupId) = .empty;
            defer move_ids.deinit(a);
            var rgit = opened.recovery.groups.keyIterator();
            while (rgit.next()) |gid_ptr| {
                const gid = gid_ptr.*;
                if (gid == t.meta_group) continue;
                const sid = raft_host.groupScope(gid);
                if (self.local_shards.contains(sid)) continue;
                try move_ids.append(a, gid);
            }
            for (move_ids.items) |gid| {
                if (opened.recovery.groups.fetchRemove(gid)) |kv| {
                    try self.install.boot_unmounted_wal.put(a, gid, kv.value);
                }
            }
        }

        // Restore ONLY active `.open` `IngestSession` records into local RAM on boot;
        // terminal `.committed`/`.aborted` sessions remain bounded in `self.meta.ingest_sessions`
        // and are served via MetaState fallback without consuming local session RAM (`ZS-359`).
        {
            var isit = self.meta.ingest_sessions.valueIterator();
            while (isit.next()) |ms| {
                if (ms.phase != .open) continue;
                try self.ingest_sessions.put(a, ms.id, cluster_ingest.metaToIngestState(ms.*));
            }
        }

        // Flush initial Raft state (single-node immediate leadership).
        _ = try self.raft_host.flushGroupCommit();
        try self.drainCommittedLocked(null, null, null);
        self.refreshRouteCacheLocked();

        // 4. Start multiplexed PeerRpc mesh over OpenSSL 3 mutual TLS + domain token binding
        //    (dispatched on leaf-only `rpc_exec`!).
        var peer_auth: [32]u8 = undefined;
        {
            var ah = std.crypto.hash.sha2.Sha256.init(.{});
            ah.update("burnish-peer-mesh-v1");
            ah.update(&plan.domain);
            peer_auth = ah.finalResult();
        }
        const effective_peer_tls: peer_rpc.TlsConfig = plan.peer_tls orelse .{
            .certificate = plan.ingress.certificate,
            .private_key = plan.ingress.private_key,
            .ca_certificate = plan.ingress.certificate,
            .certificate_bytes = plan.ingress.certificate_bytes,
        };
        self.rpc = try peer_rpc.PeerRpc.createWithOptions(a, io, plan.node_id, plan.peer_listen, plan.peers, .{
            .context = self,
            .on_raft = onPeerRaft,
            .on_gossip = onPeerGossip,
            .on_read_fence = onPeerReadFence,
            .on_forward_write = onPeerForwardWrite,
            .on_shard_query = cluster_query_rpc.onPeerShardQuery,
            .on_shard_snapshot = cluster_rebalance.onPeerShardSnapshot,
        }, .{
            .exec = rpc_exec,
            .write_exec = write_exec,
            .auth_token = peer_auth,
            .tls = effective_peer_tls,
        });
        errdefer self.snap_streams.destroyAll(a, self);
        errdefer {
            self.stopping.store(true, .release);
            self.rpc.stop();
            self.waitFollowerInstallsIdle();
            self.waitBackgroundCheckpoint();
            self.waitAsyncMgmtJobsIdle();
            self.rpc.destroy();
        }

        // 5. Start external TLS Ingress server directly wired to `ClusterNode`!
        self.ingress = try ingress_mod.Server.create(
            control_env,
            reactor,
            state_exec,
            cpu_exec,
            state_exec,
            gw_cfg,
            plan.domain,
            plan.node_id,
            plan.ingress,
            .{ .context = self, .closed = cluster_client.onIngressClosed },
        );
        var ingress_started = false;
        errdefer {
            self.raft_lock.lockUncancelable(io);
            self.ingress_ready.store(false, .release);
            self.raft_lock.unlock(io);
            if (ingress_started) {
                self.ingress.stop();
                self.ingress_closed.waitUncancelable(io);
            }
            self.ingress.destroy() catch |err| {
                std.log.warn("ClusterNode startup errdefer ingress.destroy failed: {s}", .{@errorName(err)});
            };
        }

        const features = wire.negotiation.Features.observation |
            wire.negotiation.Features.mutation |
            wire.negotiation.Features.routes |
            wire.negotiation.Features.lookup |
            wire.negotiation.Features.ingestion |
            wire.negotiation.Features.schema |
            wire.negotiation.Features.layout |
            wire.negotiation.Features.membership |
            wire.negotiation.Features.owner |
            wire.negotiation.Features.entity_get |
            wire.negotiation.Features.search_inspect |
            wire.negotiation.Features.backup |
            wire.negotiation.Features.lifecycle |
            wire.negotiation.Features.collections |
            wire.negotiation.Features.admin_obs |
            wire.negotiation.Features.iam |
            wire.negotiation.Features.search;
        self.ingress.setAuditLog(&self.audit);
        cluster_iam.syncIamFromMeta(self);
        self.raft_lock.lockUncancelable(io);
        self.ingress.setRouteRevision(self.route_revision);
        self.ingress_ready.store(true, .release);
        self.raft_lock.unlock(io);
        self.ingress.startWithHandler(.{
            .context = self,
            .start = cluster_client.onClientStart,
            .cancel = cluster_client.onClientCancel,
        }, features);
        ingress_started = true;

        // 5b. Start optional operational HTTP listener (`/metrics`, `/livez`, `/readyz`, `/healthz`,
        //     and authenticated loopback-only `POST /admin/reload` & `POST /admin/recover-fenced`).
        if (plan.metrics_bind) |mbind| {
            self.metrics_http = try metrics_http_mod.Server.create(a, io, mbind, .{
                .context = self,
                .render_metrics = renderMetricsHttp,
                .render_health = renderHealthHttp,
                .render_live = renderLiveHttp,
                .admin_reload = if (plan.admin_reload_hook != null) handleAdminReloadHttp else null,
                .admin_recover_fenced = handleAdminRecoverFencedHttp,
            }, .{});
        }
        errdefer if (self.metrics_http) |m| {
            m.destroy();
            self.metrics_http = null;
        };

        // 6. Start the background DiskGuard monitor thread and single Raft event thread!
        try self.disk_guard.start();
        errdefer self.disk_guard.stop();
        self.raft_thread = try std.Thread.spawn(.{}, raftLoop, .{self});
        errdefer {
            self.stop();
            if (self.raft_thread) |th| th.join();
            self.raft_thread = null;
        }
        // Lazy TTL reaper + boot reconcile checks under `raft_lock` now that `raft_thread` is live.
        // Skip scheduling a boot reconcile job on single-node steady-state boot
        // when Meta-Raft is already mounted and there are no unmounted WAL groups
        // or in-flight control tasks to reconcile — keeps idle CPU workers at 0!
        var has_boot_ttl = false;
        var need_boot_reconcile = false;
        {
            self.raft_lock.lockUncancelable(self.io);
            defer self.raft_lock.unlock(self.io);
            var sit = self.local_shards.valueIterator();
            while (sit.next()) |wp| {
                if (wp.*.minExpiresAtMs() < std.math.maxInt(u64)) {
                    has_boot_ttl = true;
                    break;
                }
            }
            need_boot_reconcile = !self.raft_host.groups.contains(t.meta_group) or
                self.install.boot_unmounted_wal.count() != 0 or
                self.meta.schema_tasks.count() != 0 or
                self.meta.layout_tasks.count() != 0 or
                self.meta.membership_tasks.count() != 0 or
                self.meta.owner_tasks.count() != 0 or
                self.meta.backup_tasks.count() != 0 or
                self.meta.restore_tasks.count() != 0 or
                self.meta.by_query_tasks.count() != 0 or
                self.plan.peers.len > 1;
        }
        if (has_boot_ttl) self.notifyTtlReaper();
        regs_owned_by_node = true;
        initialized = true;
        if (boot_keyring_rotated) {
            self.scheduleBackgroundCheckpoint();
        }
        if (need_boot_reconcile) {
            self.scheduleReconcileLocalShards();
        } else {
            self.install.boot_layout_reconciled.store(true, .release);
        }
        self.obs.recordLifecycle(.{
            .level = .info,
            .event = .node_started,
            .outcome = "ok",
        });

        return self;
    }

    pub fn mountLocalShard(
        self: *ClusterNode,
        shard_id: u64,
        kind: []const u8,
        range_first: u64,
        range_last: u64,
        voters: []const t.NodeId,
        lane_limits: LaneLimits,
        recovered: ?*const @import("../journal/shared_wal.zig").RecoveredGroup,
    ) !void {
        var name_buf: [64]u8 = undefined;
        const sub = std.fmt.bufPrint(&name_buf, "shards/shard-{d}", .{shard_id}) catch unreachable;
        var sdir = try self.dir.createDirPathOpen(self.io, sub, .{});
        var dir_transferred = false;
        errdefer if (!dir_transferred) sdir.close(self.io);
        const sschema = try self.retainSchema(kind);
        defer sschema.release();
        // `ShardWorker.openWithProviders` pairs `shard.ckpt.applied_index` with its exact
        // `schema-<applied_index>.bin` on disk (`[C1-R2]`) so uncheckpointed WAL `BRSHDSCH`
        // entries always replay cleanly from the exact matching `BodyStore` schema!
        const worker = try ShardWorker.openWithProvidersOpts(
            self.data_env,
            self.native_env,
            sdir,
            self.domain,
            shard_id,
            range_first,
            range_last,
            self.boot,
            sschema,
            self.plan.providers,
            lane_limits,
            self.plan.body_part_bytes,
            .{ .cipher_handle = self.cipher_handle },
        );
        errdefer if (!dir_transferred) worker.destroy();
        try self.registerMountedLocalShard(shard_id, voters, worker, recovered, &dir_transferred);
    }

    pub fn rebalancePerShardLanesLocked(self: *ClusterNode) void {
        const shard_count = @max(self.local_shards.count(), 1);
        const per_shard_lanes: usize = @min(@max(self.plan.cpu_workers / shard_count, 1), 4);
        // Scale coalesced bulk batch size proportionally (`12 MiB * per_shard_lanes`, floored
        // at 24 MiB, capped at `data_heap_bytes / 4`) so each parallel lane builds ~12 MiB
        // Parts in 1 wave without over-fragmenting into tiny segments.
        const bulk_flush = @max(
            shard_worker.default_bulk_flush_bytes,
            @min(per_shard_lanes * 12 * 1024 * 1024, self.plan.data_heap_bytes / 4),
        );
        var it = self.local_shards.valueIterator();
        while (it.next()) |w| {
            w.*.indexer.setMaxIndexWorkers(per_shard_lanes);
            w.*.bulk.flush_bytes.store(bulk_flush, .monotonic);
        }
    }

    pub fn registerMountedLocalShard(
        self: *ClusterNode,
        shard_id: u64,
        voters: []const t.NodeId,
        worker: *ShardWorker,
        recovered: ?*const @import("../journal/shared_wal.zig").RecoveredGroup,
        transferred: *bool,
    ) !void {
        // Compute adaptive per-shard Core indexing lanes (`cpu_workers / local_shards`,
        // clamped to `1..4`) so 1-shard deployments saturate all `work_exec` cores while
        // multi-shard deployments avoid tiny fragmented segments (`AGENTS.md §4`).
        const next_shards = self.local_shards.count() + 1;
        const per_shard_lanes: usize = @min(@max(self.plan.cpu_workers / next_shards, 1), 4);
        worker.indexer.setIndexExecutor(self.work_exec, per_shard_lanes);
        worker.apply.drainer = .{ .context = self, .drain = cluster_raft_loop.drainShardApplyCb };

        // Pre-reserve retirement slot at mount time (`retired.len + mounted + 1`)
        // so `unmountLocalShard` can park any retiring worker via `appendAssumeCapacity`
        // without OOM risk before dropping its mount reference.
        try self.retired.reserveForMount(self.allocator, self.io, self.local_shards.count());
        try self.local_shards.put(self.allocator, shard_id, worker);
        errdefer {
            _ = self.local_shards.remove(shard_id);
            transferred.* = false;
        }
        transferred.* = true;
        self.disk_guard.noteActivity();

        const gid = raft_host.shardGroup(shard_id);
        const sorted_voters = try self.allocator.dupe(t.NodeId, voters);
        defer self.allocator.free(sorted_voters);
        std.mem.sort(t.NodeId, sorted_voters, {}, std.sort.asc(t.NodeId));
        var sgcfg = defaultGroupConfig();
        sgcfg.known_applied = worker.engine.state.applied_index;
        if (recovered) |rg| if (rg.snapshot) |snap| {
            if (worker.engine.state.applied_index < snap.index) return error.IncompleteSnapshotInstall;
        };
        try self.raft_host.addGroup(gid, sgcfg, .{ .incoming = sorted_voters }, recovered);
        // Roll back only in-memory group registration so a transient `campaign` / `observeClosed`
        // failure NEVER tombstones durable recovered WAL on disk (`ZS-484`).
        errdefer _ = self.raft_host.detachGroupMemory(gid);
        if (recovered == null and voters.len == 1 and voters[0] == self.node_id) {
            try self.raft_host.campaign(gid);
        }
        self.rebalancePerShardLanesLocked();
        try self.router.observeClosed(shard_id, worker.currentClosedTs());
    }

    fn latestRecoveredConfig(a: A, rg: *const @import("../journal/shared_wal.zig").RecoveredGroup) !?t.Configuration {
        var cfg: ?t.Configuration = if (rg.snapshot) |s| try s.configuration.clone(a) else null;
        errdefer if (cfg) |*c| c.deinit(a);
        var keys: std.ArrayList(u64) = .empty;
        defer keys.deinit(a);
        var kit = rg.entries.keyIterator();
        while (kit.next()) |idx| try keys.append(a, idx.*);
        std.mem.sort(u64, keys.items, {}, std.sort.asc(u64));
        for (keys.items) |idx| {
            if (idx > rg.hard.commit) break;
            const ent = rg.entries.get(idx).?;
            if (ent.kind == .configuration) {
                const p = ent.payload orelse return error.CorruptLog;
                var r = codec.Reader{ .bytes = p.bytes() };
                var decoded_cfg = try r.config(a);
                errdefer decoded_cfg.deinit(a);
                try r.end();
                if (cfg) |*old| old.deinit(a);
                cfg = decoded_cfg;
            }
        }
        return cfg;
    }

    fn replayMetaWal(self: *ClusterNode, rec: *const @import("../journal/shared_wal.zig").Recovery) !void {
        const gstate = rec.groups.get(t.meta_group) orelse return;
        const commit_limit = gstate.hard.commit;
        var keys: std.ArrayList(u64) = .empty;
        defer keys.deinit(self.allocator);
        var kit = gstate.entries.keyIterator();
        while (kit.next()) |idx| try keys.append(self.allocator, idx.*);
        std.mem.sort(u64, keys.items, {}, std.sort.asc(u64));

        var max_applied: u64 = self.meta.applied_index;
        for (keys.items) |idx| {
            if (idx > commit_limit) break;
            if (idx <= self.meta.applied_index) continue;
            const ent = gstate.entries.get(idx).?;
            if (ent.kind == .command) {
                if (ent.payload) |p| try self.meta.apply(ent.index, ent.term, p.bytes());
            }
            if (idx > max_applied) max_applied = idx;
        }
        self.raft_host.markRecoveredApplied(t.meta_group, max_applied);
    }

    fn replayShardWals(self: *ClusterNode, rec: *const @import("../journal/shared_wal.zig").Recovery) !void {
        var outcomes: std.ArrayList(shard_state.ItemOutcome) = .empty;
        defer outcomes.deinit(self.allocator);
        var keys: std.ArrayList(u64) = .empty;
        defer keys.deinit(self.allocator);

        var it = rec.groups.iterator();
        while (it.next()) |kv| {
            const gid = kv.key_ptr.*;
            if (gid == t.meta_group) continue;
            const gstate = kv.value_ptr.*;
            const commit_limit = gstate.hard.commit;
            keys.clearRetainingCapacity();
            var kit = gstate.entries.keyIterator();
            while (kit.next()) |idx| try keys.append(self.allocator, idx.*);
            std.mem.sort(u64, keys.items, {}, std.sort.asc(u64));

            if (self.local_shards.get(raft_host.groupScope(gid))) |worker| {
                const sid = raft_host.groupScope(gid);
                var max_applied: u64 = worker.engine.state.applied_index;
                for (keys.items) |idx| {
                    // NEVER execute uncommitted speculative WAL entries!
                    if (idx > commit_limit) break;
                    if (idx <= worker.engine.state.applied_index) continue;
                    const ent = gstate.entries.get(idx).?;
                    if (ent.kind == .command) {
                        if (ent.payload) |p| {
                            const unwrapped = raft_host.unwrapTimestamp(p.bytes());
                            const ts = if (unwrapped.ts) |rep_ts| blk: {
                                _ = try self.raft_host.clock.observeCommitted(rep_ts);
                                break :blk rep_ts;
                            } else try self.raft_host.clock.now();
                            // Preserve recovered cross-shard reverse deltas in `self.rev.reverse_queue`
                            // with their exact `(source_shard_id, source_index)` origin fenced in
                            // `unacked_origins` so WAL cannot be compacted before delivery.
                            const rev_before = self.rev.reverse_queue.items.len;
                            try worker.applyCommitted(self.allocator, ent.index, ent.term, ts, unwrapped.body, &outcomes, &self.rev.reverse_queue);
                            reverse_coordinator.recordQueuedOriginsFrom(self, sid, ent.index, rev_before);
                            if (shard_codec.isSchemaChangePayload(unwrapped.body)) {
                                const ws = try worker.retainSchema();
                                defer ws.release();
                                try cluster_control.replaceSchema(self, ws);
                            }
                        }
                    }
                    if (idx > max_applied) max_applied = idx;
                }
                self.raft_host.markRecoveredApplied(gid, max_applied);
                const w_closed = worker.currentClosedTs();
                _ = self.raft_host.clock.observeCommitted(w_closed) catch {};
                try self.router.observeClosed(sid, w_closed);
            }
        }
    }

    /// Proactively hand off leadership of `Meta-Raft` (Group 0) and every locally-led
    /// multi-voter `Shard-Raft` group to its most up-to-date follower via 1-RTT
    /// `TimeoutNow` (`"LEAD"`) RPCs in parallel (`ZS-288`).
    ///
    /// Must be invoked while `raftLoop` is still active so this node grants the
    /// successor's `RequestVote` immediately and steps down within 1 RTT (< 100 ms).
    pub fn transferLocalLeaderships(self: *ClusterNode, timeout_ns: u64) TransferStats {
        if (timeout_ns == 0 or self.stopping.load(.acquire) or self.failed_atomic.load(.acquire)) return .{};
        if (self.raft_thread_id.load(.acquire) == std.Thread.getCurrentId()) return .{};

        const TargetGroup = struct {
            gid: t.GroupId,
            candidates: [8]t.NodeId = undefined,
            cand_count: usize = 0,
            next_cand: usize = 0,
            last_sent_ns: i96 = 0,
            exhausted: bool = false,
            done: bool = false,
        };
        const CandScore = struct {
            id: t.NodeId,
            online: bool,
            active: bool,
            matched: u64,
        };

        const start_ns = std.Io.Clock.awake.now(self.io).nanoseconds;
        const deadline_ns = start_ns + @as(i96, @intCast(timeout_ns));

        var groups: std.ArrayList(TargetGroup) = .empty;
        defer groups.deinit(self.allocator);

        var needs_catchup_flush = false;
        self.raft_lock.lockUncancelable(self.io);
        var git = self.raft_host.groups.iterator();
        while (git.next()) |kv| {
            const gid = kv.key_ptr.*;
            const rep = kv.value_ptr.*;
            if (rep.core.role != .leader) continue;

            var scored: [16]CandScore = undefined;
            var scored_n: usize = 0;
            const cfg = rep.core.configuration;
            for (cfg.incoming) |vid| {
                if (vid == self.node_id or scored_n >= scored.len) continue;
                if (cfg.outgoing.len != 0 and !t.has(cfg.outgoing, vid)) continue;
                var sc = CandScore{ .id = vid, .online = true, .active = false, .matched = 0 };
                for (rep.core.progress.items) |p| {
                    if (p.id == vid) {
                        sc.online = p.online;
                        sc.active = p.active;
                        sc.matched = p.matched;
                        break;
                    }
                }
                scored[scored_n] = sc;
                scored_n += 1;
            }
            // Fallback during joint consensus if no voter overlaps both incoming and outgoing.
            if (scored_n == 0 and cfg.outgoing.len != 0) {
                for (cfg.incoming) |vid| {
                    if (vid == self.node_id or scored_n >= scored.len) continue;
                    var sc = CandScore{ .id = vid, .online = true, .active = false, .matched = 0 };
                    for (rep.core.progress.items) |p| {
                        if (p.id == vid) {
                            sc.online = p.online;
                            sc.active = p.active;
                            sc.matched = p.matched;
                            break;
                        }
                    }
                    scored[scored_n] = sc;
                    scored_n += 1;
                }
            }
            if (scored_n == 0) continue; // Single-voter group: nothing to transfer.

            std.mem.sort(CandScore, scored[0..scored_n], {}, struct {
                fn lessThan(_: void, a: CandScore, b: CandScore) bool {
                    if (a.online != b.online) return a.online;
                    if (a.active != b.active) return a.active;
                    if (a.matched != b.matched) return a.matched > b.matched;
                    return a.id < b.id;
                }
            }.lessThan);

            if (scored[0].matched < rep.core.log.last()) needs_catchup_flush = true;
            var tg = TargetGroup{ .gid = gid };
            for (scored[0..@min(scored_n, tg.candidates.len)]) |sc| {
                tg.candidates[tg.cand_count] = sc.id;
                tg.cand_count += 1;
            }
            groups.append(self.allocator, tg) catch break;
        }
        self.raft_lock.unlock(self.io);

        if (groups.items.len == 0) return .{};

        // Give in-flight AppendEntries up to 20ms to replicate the final log entry
        // to the top follower before issuing TimeoutNow so 1-RTT election wins immediately.
        if (needs_catchup_flush) {
            self.queue_lock.lockUncancelable(self.io);
            self.queue_cond.broadcast(self.io);
            self.queue_lock.unlock(self.io);
            const catchup_until = @min(deadline_ns, start_ns + 20 * std.time.ns_per_ms);
            while (!self.stopping.load(.acquire)) {
                const now = std.Io.Clock.awake.now(self.io).nanoseconds;
                if (now >= catchup_until) break;
                var all_caught_up = true;
                self.raft_lock.lockUncancelable(self.io);
                for (groups.items) |tg| {
                    if (self.raft_host.groups.get(tg.gid)) |rep| {
                        if (rep.core.role == .leader and tg.cand_count != 0) {
                            const best_id = tg.candidates[0];
                            for (rep.core.progress.items) |p| {
                                if (p.id == best_id and p.matched < rep.core.log.last()) {
                                    all_caught_up = false;
                                    break;
                                }
                            }
                        }
                    }
                }
                if (!all_caught_up and !self.stopping.load(.acquire)) {
                    const rem = catchup_until - now;
                    node_components.waitTimeoutNs(&self.raft_cond, self.io, &self.raft_lock, @min(rem, 5 * std.time.ns_per_ms));
                }
                self.raft_lock.unlock(self.io);
                if (all_caught_up) break;
            }
        }

        const DispatchItem = struct {
            node: *ClusterNode,
            group_idx: usize,
            gid: t.GroupId,
            target: t.NodeId,
            rpc_timeout_ns: u64,
            rpc_ok: bool = false,
            already_leader: bool = false,
            fn run(item: *@This()) void {
                var req: [12]u8 = undefined;
                @memcpy(req[0..4], "LEAD");
                std.mem.writeInt(u64, req[4..12], item.gid, .little);
                if (item.node.rpc.call(item.target, .shard_snapshot, &req, item.rpc_timeout_ns)) |rep| {
                    defer item.node.allocator.free(rep);
                    item.rpc_ok = true;
                    if (rep.len == 1 and rep[0] == 1) item.already_leader = true;
                } else |_| {
                    item.rpc_ok = false;
                }
            }
        };

        const retry_interval_ns: i96 = 120 * std.time.ns_per_ms;
        var batch: std.ArrayList(DispatchItem) = .empty;
        defer batch.deinit(self.allocator);
        _ = self.active_local_handoffs.fetchAdd(groups.items.len, .acq_rel);
        defer _ = self.active_local_handoffs.fetchSub(groups.items.len, .acq_rel);

        while (!self.stopping.load(.acquire)) {
            const now = std.Io.Clock.awake.now(self.io).nanoseconds;
            var remaining_active: usize = 0;

            batch.clearRetainingCapacity();
            self.raft_lock.lockUncancelable(self.io);
            for (groups.items, 0..) |*tg, gi| {
                if (tg.done or tg.exhausted) continue;
                if (!self.raft_host.isLeader(tg.gid)) {
                    tg.done = true;
                    continue;
                }
                remaining_active += 1;
                if (tg.last_sent_ns == 0 or now - tg.last_sent_ns >= retry_interval_ns) {
                    if (tg.next_cand >= tg.cand_count) {
                        tg.exhausted = true;
                        remaining_active -= 1;
                        continue;
                    }
                    const rem_ns = deadline_ns - now;
                    if (rem_ns <= 0) continue;
                    const rpc_to: u64 = @intCast(@min(rem_ns, 250 * std.time.ns_per_ms));
                    if (batch.append(self.allocator, .{
                        .node = self,
                        .group_idx = gi,
                        .gid = tg.gid,
                        .target = tg.candidates[tg.next_cand],
                        .rpc_timeout_ns = rpc_to,
                    })) |_| {
                        tg.last_sent_ns = now;
                    } else |_| {}
                }
            }
            self.raft_lock.unlock(self.io);

            if (remaining_active == 0) break;

            // Fan out "LEAD" RPCs in parallel across groups (capped at 8 threads).
            if (batch.items.len == 1) {
                batch.items[0].run();
            } else if (batch.items.len > 1) {
                var offset: usize = 0;
                while (offset < batch.items.len) {
                    const chunk_len = @min(@as(usize, 8), batch.items.len - offset);
                    var threads: [8]?std.Thread = @splat(null);
                    for (0..chunk_len) |ci| {
                        const item = &batch.items[offset + ci];
                        threads[ci] = std.Thread.spawn(.{}, DispatchItem.run, .{item}) catch blk: {
                            item.run();
                            break :blk null;
                        };
                    }
                    for (threads[0..chunk_len]) |maybe_th| {
                        if (maybe_th) |th| th.join();
                    }
                    offset += chunk_len;
                }
            }

            // Advance candidate index immediately for unreachable peers so we fail over
            // to the next voter (or abort immediately if all peers are dead).
            for (batch.items) |item| {
                var tg = &groups.items[item.group_idx];
                if (item.already_leader) {
                    tg.done = true;
                } else if (!item.rpc_ok) {
                    tg.next_cand += 1;
                    tg.last_sent_ns = 0; // Retry next candidate immediately on next pass.
                    if (tg.next_cand >= tg.cand_count) tg.exhausted = true;
                } else {
                    // Peer accepted LEAD; if still leader after retry_interval_ns, try next voter.
                    tg.next_cand += 1;
                }
            }

            // Check completion & wait briefly on `raft_cond` for 1-RTT stepdown.
            var still_waiting: usize = 0;
            var immediate_retry = false;
            self.raft_lock.lockUncancelable(self.io);
            for (groups.items) |*tg| {
                if (tg.done or tg.exhausted) continue;
                if (!self.raft_host.isLeader(tg.gid)) {
                    tg.done = true;
                    continue;
                }
                still_waiting += 1;
                if (tg.last_sent_ns == 0) immediate_retry = true;
            }
            const now2 = std.Io.Clock.awake.now(self.io).nanoseconds;
            if (still_waiting != 0 and !immediate_retry and now2 < deadline_ns and !self.stopping.load(.acquire)) {
                const rem = deadline_ns - now2;
                node_components.waitTimeoutNs(&self.raft_cond, self.io, &self.raft_lock, @min(rem, 10 * std.time.ns_per_ms));
            }
            self.raft_lock.unlock(self.io);

            if (still_waiting == 0 or now2 >= deadline_ns) break;
        }

        var transferred: usize = 0;
        self.raft_lock.lockUncancelable(self.io);
        for (groups.items) |*tg| {
            if (tg.done or !self.raft_host.isLeader(tg.gid)) {
                transferred += 1;
            }
        }
        self.raft_lock.unlock(self.io);
        const end_ns = std.Io.Clock.awake.now(self.io).nanoseconds;
        const elapsed: u64 = if (end_ns > start_ns) @intCast(end_ns - start_ns) else 0;
        if (transferred != 0) {
            _ = self.leader_handoffs_local_count.fetchAdd(transferred, .monotonic);
            self.obs.recordLifecycle(.{
                .level = .info,
                .event = .leader_handoff,
                .items = transferred,
                .duration_ns = elapsed,
                .outcome = "ok",
            });
        }
        return .{
            .attempted_groups = groups.items.len,
            .transferred_groups = transferred,
            .elapsed_ns = elapsed,
        };
    }

    pub fn stop(self: *ClusterNode) void {
        const on_raft_thread = self.raft_thread_id.load(.acquire) == std.Thread.getCurrentId();
        if (on_raft_thread) {
            self.finalizeStopInner();
            if (!self.draining.swap(true, .acq_rel)) {
                const io = self.io;
                self.closed.set(io);
                self.drain_done.set(io);
            }
            return;
        }
        if (!self.draining.swap(true, .acq_rel)) {
            // 1. Stop accepting new client connections and emit wire `Drain` frames
            //    to connected SDKs so in-flight calls complete cleanly while new calls
            //    fail over to healthy peers immediately. Keep `metrics_http` open during
            //    drain (`finalizeStopInner` stops it) so Kubernetes / load balancers
            //    observe `/readyz=503` + `/livez=200` instead of premature `ECONNREFUSED`.
            self.obs.recordLifecycle(.{
                .level = .info,
                .event = .node_draining,
                .outcome = "draining",
            });
            self.ingress.beginDrain();

            // 2. Proactively transfer Meta-Raft & all locally-led Shard-Raft groups
            //    to up-to-date followers in 1 RTT while `raftLoop` is still alive.
            const transfer_budget = @min(self.plan.shutdown_ns / 2, 1500 * std.time.ns_per_ms);
            if (transfer_budget != 0 and !self.failed_atomic.load(.acquire) and !self.stopping.load(.acquire)) {
                self.last_transfer_stats = self.transferLocalLeaderships(transfer_budget);
            }

            // 3. Give already-draining ingress calls a bounded window to finish
            //    (forwarding seamlessly to the newly elected leader across macOS F_FULLFSYNC)
            //    before hard-closing; exits immediately via `ingress_closed.isSet()` once idle.
            const remaining_shutdown = self.plan.shutdown_ns -| self.last_transfer_stats.elapsed_ns;
            const drain_grace_ns: u64 = @min(remaining_shutdown, 2000 * std.time.ns_per_ms);
            if (self.raft_thread != null and drain_grace_ns != 0) {
                const grace_deadline = std.Io.Clock.awake.now(self.io).nanoseconds + @as(i96, @intCast(drain_grace_ns));
                self.shutdown_lock.lockUncancelable(self.io);
                while ((!self.ingress_closed.isSet() or self.direct_calls.active != 0) and !self.stopping.load(.acquire)) {
                    const now = std.Io.Clock.awake.now(self.io).nanoseconds;
                    if (now >= grace_deadline) break;
                    node_components.waitTimeoutNs(&self.shutdown_cond, self.io, &self.shutdown_lock, grace_deadline - now);
                }
                self.shutdown_lock.unlock(self.io);
            }

            self.finalizeStopInner();
            // Signal `closed` BEFORE `drain_done` (making `drain_done.set(io)` the final
            // touch of `self`):
            // - A `destroy()` woken by `closed` still enters `stop()` and blocks on `drain_done`.
            // - A `destroy()` already waiting on `drain_done` wakes only after `closed` is set.
            const io = self.io;
            self.closed.set(io);
            self.drain_done.set(io);
            return;
        }
        // Unconditionally wait for the winning thread's bounded graceful handoff to
        // finish regardless of `self.stopping`, eliminating UAF races with `destroy()`.
        self.drain_done.waitUncancelable(self.io);
    }

    fn finalizeStopInner(self: *ClusterNode) void {
        if (self.stopping.swap(true, .acq_rel)) return;
        if (self.metrics_http) |m| m.stop();
        self.ingress.stop();
        self.queue_lock.lockUncancelable(self.io);
        self.rev_flush_requested = true;
        self.queue_cond.broadcast(self.io);
        self.queue_lock.unlock(self.io);
        self.raft_lock.lockUncancelable(self.io);
        {
            var sw_it = self.local_shards.valueIterator();
            while (sw_it.next()) |w_ptr| {
                w_ptr.*.stopping.store(true, .release);
            }
        }
        self.raft_cond.broadcast(self.io);
        self.raft_lock.unlock(self.io);
        while (true) {
            var batch: [64]*ShardWorker = undefined;
            var n: usize = 0;
            self.raft_lock.lockUncancelable(self.io);
            var sw_it = self.local_shards.valueIterator();
            while (sw_it.next()) |w_ptr| {
                const w = w_ptr.*;
                if (!w.stop_woken.swap(true, .acq_rel)) {
                    batch[n] = w.retain();
                    n += 1;
                    if (n == batch.len) break;
                }
            }
            self.raft_lock.unlock(self.io);
            for (batch[0..n]) |w| {
                w.markStopping();
                self.releaseShardWorker(w);
            }
            if (n < batch.len) break;
        }
        self.ingest_lock.lockUncancelable(self.io);
        self.ingest_cond.broadcast(self.io);
        self.ingest_lock.unlock(self.io);
        self.shutdown_lock.lockUncancelable(self.io);
        self.direct_calls.cancelAllLocked();
        self.shutdown_cond.broadcast(self.io);
        self.shutdown_lock.unlock(self.io);
        self.notifyByQueryWaiters();
        reverse_coordinator.broadcastStop(self);
    }

    /// Shared teardown of core node state owned by `ClusterNode`, called by BOTH
    /// `create()`'s startup `errdefer` and `destroy()` so teardown never drifts.
    fn deinitOwnedCoreState(self: *ClusterNode, wait_apply_idle: bool) void {
        const a = self.allocator;
        for (self.pending_proposals.items) |pp| {
            failProposal(self.io, pp, error.NodeStopped);
            pp.release(a);
        }
        self.pending_proposals.deinit(a);
        self.pending_read_fences.deinit(a);
        for (self.pending_local_revs.items) |lr| lr.deinit(a);
        self.pending_local_revs.deinit(a);
        self.inflight_waiters.deinit(a);
        self.rev.deinit(a);
        for (self.inbound_raft.items) |rf| a.free(rf.bytes);
        self.inbound_raft.deinit(a);
        self.inbound_raft_bytes = 0;

        self.page_store.deinit();
        for (self.route_cache.items) |re| {
            if (re.local_worker) |w| _ = w.releaseRef();
            a.free(re.kind);
        }
        self.route_cache.deinit(a);
        if (self.route_meta_snap) |rms| {
            rms.release();
            self.route_meta_snap = null;
        }
        self.retired.destroyAll(a, self.io, self.dir);
        var sit = self.local_shards.valueIterator();
        while (sit.next()) |w| {
            if (wait_apply_idle) w.*.waitApplyIdle();
            var sdir = w.*.dir;
            w.*.destroy();
            sdir.close(self.io);
        }
        self.local_shards.deinit(a);
        self.shard_leaders.deinit(a);
        cluster_ingest.deinitSessions(self);
        self.install.deinit(a);
        self.tasks.deinit(a);
        self.router.deinit();
        self.meta.deinit();
        self.raft_host.deinit();
    }

    pub fn destroy(self: *ClusterNode) void {
        self.stop();
        // Signal `metrics_http` idempotently even if `raftLoop` won `stopping.swap(true)`
        // first, then join `raft_thread` BEFORE freeing `self.metrics_http` so `raftLoop`
        // can never dereference a freed `metrics_http` handle during `self.stop()`.
        // Destroying `metrics_http` here still runs strictly before any `ClusterNode`
        // storage/shard/environment teardown so scrape callbacks never see freed state.
        if (self.metrics_http) |m| m.stop();
        if (self.raft_thread) |th| th.join();
        self.raft_thread = null;
        // Drain any deferred shard applies and stop `PeerRpc` IMMEDIATELY after `raft_thread`
        // joins and BEFORE `metrics_http.destroy()` joins in-flight admin handlers (e.g.
        // `admin_recover_fenced` calling `rpc.call` or waiting on `w.waitApplyIdle()`),
        // aborting outbound RPCs in milliseconds instead of stalling shutdown up to 15s (`ZS-372`, `ZS-384`).
        // `rpc.destroy()` still runs after all async jobs finish.
        self.drainPendingShardAppliesOnShutdown();
        self.rpc.stop();
        if (self.metrics_http) |m| {
            m.destroy();
            self.metrics_http = null;
        }

        // Immediately wake & fail any still-pending / in-flight proposals before waiting on
        // `ingress_closed` / `waitAllJobsIdle` so active callers never hang.
        self.queue_lock.lockUncancelable(self.io);
        for (self.pending_proposals.items) |pp| {
            failProposal(self.io, pp, error.NodeStopped);
            pp.release(self.allocator);
        }
        self.pending_proposals.clearRetainingCapacity();
        const dropped_queued_revs = self.pending_local_revs.items.len;
        for (self.pending_local_revs.items) |lr| lr.deinit(self.allocator);
        self.pending_local_revs.clearRetainingCapacity();
        self.queue_lock.unlock(self.io);

        self.raft_lock.lockUncancelable(self.io);
        var wit = self.inflight_waiters.valueIterator();
        while (wit.next()) |pp_ptr| {
            failProposal(self.io, pp_ptr.*, error.NodeStopped);
            pp_ptr.*.release(self.allocator);
        }
        self.inflight_waiters.clearRetainingCapacity();
        const dropped_local_revs = reverse_coordinator.abortAllLocalLocked(self, dropped_queued_revs);
        self.raft_lock.unlock(self.io);
        reverse_coordinator.subInflight(self, dropped_local_revs);

        self.ttl.stopAndJoin(self.io, &self.shutdown_lock);

        // Wait for all in-flight per-shard `ShardApplyJob`s to finish draining committed entries.
        self.drainPendingShardAppliesOnShutdown();
        self.waitAllShardsApplyIdle();

        self.ingress_closed.waitUncancelable(self.io);
        self.shutdown_lock.lockUncancelable(self.io);
        while (self.direct_calls.active != 0) {
            self.shutdown_cond.waitUncancelable(self.io, &self.shutdown_lock);
        }
        self.shutdown_lock.unlock(self.io);
        self.raft_lock.lockUncancelable(self.io);
        self.ingress_ready.store(false, .release);
        self.raft_lock.unlock(self.io);
        self.ingress.destroy() catch |err| {
            std.log.warn("ClusterNode shutdown ingress.destroy failed: {s}", .{@errorName(err)});
        };
        reverse_coordinator.waitAllJobsIdle(self);
        self.waitFollowerInstallsIdle();
        self.waitBackgroundCheckpoint();
        self.waitAsyncMgmtJobsIdle();
        self.disk_guard.stop();
        self.rpc.destroy();
        self.snap_streams.destroyAll(self.allocator, self);

        // Clean checkpoint on graceful shutdown (non-blocking fence check: healthy shards
        // checkpoint cleanly while any unacked source shard preserves its WAL).
        self.checkpointAllLocalShardsInner(false) catch |err| {
            std.log.warn("ClusterNode shutdown final checkpoint failed (WAL preserved for recovery): {s}", .{@errorName(err)});
        };

        self.reactor.stop();
        self.state_exec.close();
        self.cpu_exec.close();
        self.write_exec.close();
        self.rpc_exec.close();
        self.work_exec.close();
        self.rev_exec.close();

        self.gw_configuration.destroy();

        self.deinitOwnedCoreState(false);
        self.wal_dir.close(self.io);

        // Destroy caller pools (`cpu_exec`, `rpc_exec`, `rev_exec`) BEFORE `work_exec`
        // matching the DAG (`[High-1]` guarantees zero external `helpOneProgress()` callers)!
        self.rev_exec.destroy();
        self.rpc_exec.destroy();
        self.write_exec.destroy();
        self.cpu_exec.destroy();
        self.work_exec.destroy();
        self.state_exec.destroy();
        self.reactor.destroy();

        // Release schemas (which may retain dynamic tokenizer plugin handles),
        // owned tokenizer providers, and similarity/model registries ONLY after
        // every worker pool and reactor thread has stopped, and strictly before
        // `native_env.destroy()`.
        var schit = self.schemas.valueIterator();
        while (schit.next()) |s| s.*.release();
        self.schemas.deinit(self.allocator);
        releaseProviders(self.allocator, self.owned_providers);
        self.owned_providers = &.{};
        self.similarities.deinit();
        self.models.deinit();
        self.obs.deinit();
        self.audit.deinit();
        if (self.plan.encryption_kek) |*kek| std.crypto.secureZero(u8, kek);

        self.native_env.destroy() catch unreachable;
        self.control_env.destroy() catch unreachable;
        self.data_env.destroy() catch unreachable;
        if (self.encrypted_io) |ew| ew.destroy();
        if (self.cipher_handle) |ch| ch.destroy();
        if (self.dir_lock_file) |lf| {
            lf.close(self.io);
            self.dir_lock_file = null;
        }
        self.allocator.destroy(self);
    }

    /// Register or update a peer endpoint and mark it reachable in `RaftHost`.
    pub fn addPeer(self: *ClusterNode, node_id: t.NodeId, address: std.Io.net.IpAddress) !void {
        if (node_id == self.node_id) return;
        try self.rpc.setPeer(node_id, address);
        var is_non_meta = false;
        {
            self.raft_lock.lockUncancelable(self.io);
            defer self.raft_lock.unlock(self.io);
            defer self.raft_cond.broadcast(self.io);
            try self.raft_host.peerReady(node_id);
            is_non_meta = !self.raft_host.groups.contains(t.meta_group);
        }
        if (is_non_meta) self.scheduleReconcileLocalShards();
    }

    pub fn clientAddress(self: *const ClusterNode) std.Io.net.IpAddress {
        return self.ingress.address;
    }

    pub fn peerAddress(self: *const ClusterNode) std.Io.net.IpAddress {
        return self.rpc.address;
    }

    pub fn metricsAddress(self: *const ClusterNode) ?std.Io.net.IpAddress {
        return if (self.metrics_http) |m| m.address() else null;
    }

    /// Idempotently bootstrap the initial `admin` (`superadmin`) account in Group 0 (`Meta-Raft`)
    /// when the IAM user table is empty (`ZS-330`). Returns `true` iff this call created `admin`.
    pub fn bootstrapInitialAdmin(self: *ClusterNode, explicit_password: ?[]const u8, generated_buf: ?*[24]u8) !bool {
        return @import("cluster_iam.zig").bootstrapInitialAdmin(self, explicit_password, generated_buf);
    }

    /// Reset (or create) an enabled `superadmin` user password in Group 0 (`Meta-Raft`) (`ZS-330`).
    pub fn forceResetAdminPassword(self: *ClusterNode, username: []const u8, new_password: []const u8) !void {
        return @import("cluster_iam.zig").forceResetAdminPassword(self, username, new_password);
    }

    /// Wait until every locally mounted Raft group (Meta + local Shards) has elected
    /// a leader (or `timeout_ns` expires / `stop()` is called). Zero busy-polling (`std.Io.Condition`).
    pub fn awaitReady(self: *ClusterNode, timeout_ns: u64) !void {
        const deadline = std.Io.Clock.awake.now(self.io).nanoseconds + @as(i96, @intCast(timeout_ns));
        while (true) {
            if (self.stopping.load(.acquire)) return error.NodeStopped;
            if (self.isReady()) return;
            const now = std.Io.Clock.awake.now(self.io).nanoseconds;
            if (now >= deadline) return error.DeadlineExceeded;
            const rem: u64 = @min(@as(u64, @intCast(deadline - now)), 20 * std.time.ns_per_ms);
            self.raft_lock.lockUncancelable(self.io);
            if (!self.stopping.load(.acquire)) {
                node_components.waitTimeoutNs(&self.raft_cond, self.io, &self.raft_lock, rem);
            }
            self.raft_lock.unlock(self.io);
        }
    }

    pub fn isLive(self: *const ClusterNode) bool {
        return !self.failed_atomic.load(.acquire);
    }

    pub fn liveStatus(self: *const ClusterNode) metrics_http_mod.LiveStatus {
        return .{
            .live = self.isLive(),
            .draining = self.draining.load(.acquire),
            .stopping = self.stopping.load(.acquire),
            .node_id = self.node_id,
        };
    }

    pub fn isReadyLocked(self: *ClusterNode, stopping_now: bool) bool {
        if (stopping_now or self.draining.load(.acquire) or self.failed_atomic.load(.acquire)) return false;
        const meta_mounted = self.raft_host.groups.contains(t.meta_group);
        if (!meta_mounted and self.meta.placements.count() == 0 and self.plan.shards.len > 0) return false;
        var it = self.raft_host.groups.valueIterator();
        while (it.next()) |slot| {
            if (slot.*.core.leader == 0 or slot.*.core.faulted) return false;
        }
        var sit = self.local_shards.valueIterator();
        while (sit.next()) |w| {
            if (w.*.hasApplyFailure()) return false;
        }
        return true;
    }

    /// Returns true when the node is not stopping/draining/failed, every locally mounted
    /// Raft group is healthy with an elected leader, and no mounted shard is fenced.
    pub fn isReady(self: *ClusterNode) bool {
        self.raft_lock.lockUncancelable(self.io);
        defer self.raft_lock.unlock(self.io);
        return self.isReadyLocked(self.stopping.load(.acquire));
    }

    pub inline fn isDiskFloodStage(self: *const ClusterNode) bool {
        return self.disk_guard.isFloodStage();
    }

    pub fn diskStatus(self: *const ClusterNode) disk_guard.Snapshot {
        return self.disk_guard.snapshot();
    }

    pub fn refreshDiskStatus(self: *ClusterNode) disk_guard.Stage {
        return self.disk_guard.refresh();
    }

    pub fn recoverFencedShard(self: *ClusterNode, shard_id: u64, timeout_ns: u64) !FencedRecoveryResult {
        return cluster_rebalance.recoverFencedShard(self, shard_id, timeout_ns);
    }

    pub fn recoverAllFencedShards(self: *ClusterNode, timeout_ns: u64) !FencedRecoverySummary {
        return cluster_rebalance.recoverAllFencedShards(self, timeout_ns);
    }

    pub const healthStatus = cluster_metrics.healthStatus;
    pub const collectMetrics = cluster_metrics.collectMetrics;
    pub const metrics = cluster_metrics.metrics;
    pub const detailedMetrics = cluster_metrics.detailedMetrics;
    pub const renderMetricsHttp = cluster_metrics.renderMetricsHttp;
    pub const renderHealthHttp = cluster_metrics.renderHealthHttp;
    pub const renderLiveHttp = cluster_metrics.renderLiveHttp;
    pub const handleAdminRecoverFencedHttp = cluster_metrics.handleAdminRecoverFencedHttp;
    pub const handleAdminReloadHttp = cluster_metrics.handleAdminReloadHttp;
    pub const reloadSecurity = cluster_metrics.reloadSecurity;
    pub const reloadCredentials = cluster_metrics.reloadCredentials;
    pub const reloadPeerTls = cluster_metrics.reloadPeerTls;

    pub const checkpointAllLocalShards = cluster_raft_loop.checkpointAllLocalShards;
    pub const checkpointAllLocalShardsInner = cluster_raft_loop.checkpointAllLocalShardsInner;
    pub const waitAllShardsApplyIdle = cluster_raft_loop.waitAllShardsApplyIdle;
    pub const checkAllShardsHealthy = cluster_raft_loop.checkAllShardsHealthy;
    pub const scheduleFollowerInstall = cluster_raft_loop.scheduleFollowerInstall;
    pub const scheduleReconcileLocalShards = cluster_raft_loop.scheduleReconcileLocalShards;
    pub const waitFollowerInstallsIdle = cluster_raft_loop.waitFollowerInstallsIdle;
    pub const waitAsyncMgmtJobsIdle = cluster_raft_loop.waitAsyncMgmtJobsIdle;
    fn onPeerReadFence(ctx: *anyopaque, shard_id: u64, min_ts: hlc.Timestamp) void {
        const self: *ClusterNode = @ptrCast(@alignCast(ctx));
        self.requestShardReadFence(shard_id, min_ts);
    }

    pub fn requestShardReadFence(self: *ClusterNode, shard_id: u64, min_ts: hlc.Timestamp) void {
        self.queue_lock.lockUncancelable(self.io);
        defer self.queue_lock.unlock(self.io);
        if (self.stopping.load(.acquire)) return;
        for (self.pending_read_fences.items) |*existing| {
            if (existing.shard_id == shard_id) {
                if (min_ts > existing.min_ts) existing.min_ts = min_ts;
                return;
            }
        }
        self.pending_read_fences.append(self.allocator, .{ .shard_id = shard_id, .min_ts = min_ts }) catch {
            self.raft_wakeup_requested = true;
            self.queue_cond.signal(self.io);
            std.log.warn("ClusterNode pending_read_fences OOM for shard={d}; waking raftLoop directly", .{shard_id});
            return;
        };
        self.queue_cond.signal(self.io);
    }

    pub const scheduleBackgroundCheckpoint = cluster_raft_loop.scheduleBackgroundCheckpoint;
    pub const waitBackgroundCheckpoint = cluster_raft_loop.waitBackgroundCheckpoint;
    pub const isShardProposalFrozenLocked = cluster_raft_loop.isShardProposalFrozenLocked;
    pub const raftLoop = cluster_raft_loop.raftLoop;
    pub const scheduleShardApply = cluster_raft_loop.scheduleShardApply;
    pub const scheduleReapRetiredShards = cluster_raft_loop.scheduleReapRetiredShards;
    pub const drainPendingShardAppliesOnShutdown = cluster_raft_loop.drainPendingShardAppliesOnShutdown;
    pub const precompressWalTail = cluster_raft_loop.precompressWalTail;
    pub const needsLocalShardReconcileLocked = cluster_raft_loop.needsLocalShardReconcileLocked;
    pub const drainCommittedLocked = cluster_raft_loop.drainCommittedLocked;
    pub const failProposal = cluster_raft_loop.failProposal;
    pub const proposeLocalAndWait = cluster_raft_loop.proposeLocalAndWait;
    pub const proposeLocalAndWaitEx = cluster_raft_loop.proposeLocalAndWaitEx;
    pub const proposeLocalAndWaitDurable = cluster_raft_loop.proposeLocalAndWaitDurable;
    pub const submitToShardLeader = cluster_raft_loop.submitToShardLeader;
    pub const submitToShardLeaderEx = cluster_raft_loop.submitToShardLeaderEx;
    pub const submitToShardLeaderDurable = cluster_raft_loop.submitToShardLeaderDurable;

    /// Rebuild `route_cache` and immutable `route_meta_snap` atomically from `self.meta.placements`
    /// + `self.raft_host` + `self.local_shards`. Caller MUST hold `self.raft_lock`
    /// (or be inside single-threaded startup). On OOM, preserves the previous consistent snapshot (`ZS-369`).
    pub fn refreshRouteCacheLocked(self: *ClusterNode) void {
        var next: std.ArrayList(RouteEntry) = .empty;
        var next_committed = false;
        defer if (!next_committed) {
            self.route_cache_dirty.store(true, .release);
            for (next.items) |re| {
                if (re.local_worker) |w| self.releaseShardWorkerDeferred(w);
                self.allocator.free(re.kind);
            }
            next.deinit(self.allocator);
        };
        next.ensureTotalCapacity(self.allocator, self.meta.placements.count()) catch return;

        var pit = self.meta.placements.valueIterator();
        while (pit.next()) |p| {
            const kcopy = self.allocator.dupe(u8, p.kind) catch return;
            const gid = raft_host.shardGroup(p.shard_id);
            var vbuf: [8]t.NodeId = @splat(0);
            var vn: u8 = 0;
            for (p.voters) |v| {
                if (vn < vbuf.len) {
                    vbuf[vn] = v;
                    vn += 1;
                }
            }
            const lhint: t.NodeId = if (self.raft_host.groups.get(gid)) |slot| slot.core.leader else 0;
            // Expose `local_worker` ONLY to live placed voters and NEVER while a pre-cutover
            // staged replica (`staged_pending_meta`) awaits its `MetaState` topology epoch (`ZS-386`).
            const lw = if (t.has(p.voters, self.node_id)) blk_lw: {
                if (self.local_shards.get(p.shard_id)) |w| {
                    if (w.staged_pending_meta and self.meta.topology_epoch > w.staged_meta_topology_epoch) {
                        w.staged_pending_meta = false;
                        w.staged_at_ns = 0;
                    }
                    if (!w.staged_pending_meta) break :blk_lw w.retain();
                }
                break :blk_lw null;
            } else null;
            next.appendAssumeCapacity(.{
                .shard_id = p.shard_id,
                .kind = kcopy,
                .range_first = p.range_first,
                .range_last = p.range_last,
                .is_local_leader = self.raft_host.isLeader(gid),
                .leader_hint = lhint,
                .voters = vbuf,
                .voters_len = vn,
                .local_worker = lw,
            });
        }
        var cloned = self.meta.clonePlacements(self.allocator) catch return;
        const next_snap = self.allocator.create(RouteMetaSnap) catch {
            cloned.deinit();
            return;
        };
        next_snap.* = .{ .allocator = self.allocator, .meta = cloned };
        defer if (!next_committed) next_snap.release();

        // Compute dynamic `"burnish-routes-v1"` fingerprint over live sorted placements
        // (matching `handleGetRoutes`) so `Welcome.route_revision` tracks splits/merges/rebalances!
        var sorted_p: std.ArrayList(meta_state.ShardPlacement) = .empty;
        defer sorted_p.deinit(self.allocator);
        sorted_p.ensureTotalCapacity(self.allocator, self.meta.placements.count()) catch return;
        var pit2 = self.meta.placements.valueIterator();
        while (pit2.next()) |p| {
            sorted_p.appendAssumeCapacity(p.*);
        }
        std.mem.sort(meta_state.ShardPlacement, sorted_p.items, {}, struct {
            fn less(_: void, x: meta_state.ShardPlacement, y: meta_state.ShardPlacement) bool {
                const ko = std.mem.order(u8, x.kind, y.kind);
                if (ko != .eq) return ko == .lt;
                if (x.range_first != y.range_first) return x.range_first < y.range_first;
                return x.shard_id < y.shard_id;
            }
        }.less);
        var rev_hash = std.crypto.hash.sha2.Sha256.init(.{});
        rev_hash.update("burnish-routes-v1");
        for (sorted_p.items) |p| {
            meta_state.MetaState.updatePlacementDigest(&rev_hash, p);
        }
        const next_route_rev = rev_hash.finalResult();

        next_committed = true;
        self.route_cache_dirty.store(false, .release);
        self.leader_lock.lockUncancelable(self.io);
        var old = self.route_cache;
        self.route_cache = next;
        const old_snap = self.route_meta_snap;
        self.route_meta_snap = next_snap;
        self.leader_lock.unlock(self.io);

        self.route_revision = next_route_rev;
        if (self.ingress_ready.load(.acquire)) {
            self.ingress.setRouteRevision(next_route_rev);
        }

        if (old_snap) |os| os.release();
        for (old.items) |re| {
            if (re.local_worker) |w| self.releaseShardWorkerDeferred(w);
            self.allocator.free(re.kind);
        }
        old.deinit(self.allocator);
    }

    pub const ShardRouteFast = struct {
        found: bool = false,
        is_local_leader: bool = false,
        has_local_worker: bool = false,
        is_topology_fenced: bool = false,
        local_hint: ?t.NodeId = null,
        gossip_hint: ?t.NodeId = null,
        voters_n: usize = 0,
    };

    /// Lock-free-of-`raft_lock` routing lookup (`leader_lock` only — NEVER stalls behind `F_FULLFSYNC`).
    /// Retains the returned `*ShardWorker`; caller MUST release via `releaseShardWorker()`.
    pub fn retainLocalShardFast(self: *ClusterNode, shard_id: u64) ?*ShardWorker {
        self.leader_lock.lockUncancelable(self.io);
        defer self.leader_lock.unlock(self.io);
        for (self.route_cache.items) |re| {
            if (re.shard_id == shard_id) {
                return if (re.local_worker) |w| w.retain() else null;
            }
        }
        return null;
    }

    pub fn isShardLocalFast(self: *ClusterNode, shard_id: u64) bool {
        self.leader_lock.lockUncancelable(self.io);
        defer self.leader_lock.unlock(self.io);
        for (self.route_cache.items) |re| {
            if (re.shard_id == shard_id) return re.local_worker != null;
        }
        return false;
    }

    pub fn lookupShardForKeyFast(self: *ClusterNode, kind: []const u8, hash: u64) ?u64 {
        self.leader_lock.lockUncancelable(self.io);
        defer self.leader_lock.unlock(self.io);
        for (self.route_cache.items) |re| {
            if (std.mem.eql(u8, re.kind, kind) and hash >= re.range_first and hash <= re.range_last) {
                return re.shard_id;
            }
        }
        return null;
    }

    pub fn copyShardRouteFast(self: *ClusterNode, shard_id: u64, voters_out: ?*[8]t.NodeId) ShardRouteFast {
        self.leader_lock.lockUncancelable(self.io);
        defer self.leader_lock.unlock(self.io);
        var res = ShardRouteFast{ .gossip_hint = self.getShardLeaderHintLocked(shard_id) };
        for (self.route_cache.items) |re| {
            if (re.shard_id == shard_id) {
                res.found = true;
                res.is_local_leader = re.is_local_leader;
                if (re.local_worker) |w| {
                    res.has_local_worker = true;
                    res.is_topology_fenced = w.isTopologyFenced();
                }
                res.local_hint = if (re.leader_hint != 0) re.leader_hint else null;
                res.voters_n = re.voters_len;
                if (voters_out) |vo| vo.* = re.voters;
                break;
            }
        }
        return res;
    }

    /// Scoped lease holding a retained `RouteMetaSnap` and retained `*ShardWorker`s
    /// backing every `ShardHandle` in `handles` so unmounted shards remain alive until
    /// the query and any page-cursor registration finish.
    pub const QueryRouteLease = struct {
        node: *ClusterNode,
        route_snap: *RouteMetaSnap,
        handles: std.ArrayList(@import("hlc_query_types.zig").ShardHandle) = .empty,
        workers: std.ArrayList(*ShardWorker) = .empty,

        pub fn release(self: *QueryRouteLease) void {
            self.handles.deinit(self.node.allocator);
            for (self.workers.items) |w| self.node.releaseShardWorker(w);
            self.workers.deinit(self.node.allocator);
            self.route_snap.release();
        }
    };

    /// Snapshot immutable `RouteMetaSnap` and retained local `ShardHandle`s under ONE
    /// `leader_lock` acquisition (ZERO `raft_lock`, ZERO per-search `MetaState` HashMap cloning!).
    pub fn acquireQueryRouteLease(
        self: *ClusterNode,
        local_ids_out: ?*std.ArrayList(u64),
    ) !QueryRouteLease {
        self.leader_lock.lockUncancelable(self.io);
        defer self.leader_lock.unlock(self.io);
        const snap = if (self.route_meta_snap) |rms| rms.retain() else return error.ShardUnavailable;
        var lease = QueryRouteLease{ .node = self, .route_snap = snap };
        errdefer {
            lease.handles.deinit(self.allocator);
            for (lease.workers.items) |w| self.releaseShardWorkerDeferred(w);
            lease.workers.deinit(self.allocator);
            lease.route_snap.release();
        }
        for (self.route_cache.items) |re| {
            if (re.local_worker) |w| {
                const retained = w.retain();
                lease.workers.append(self.allocator, retained) catch |err| {
                    self.releaseShardWorkerDeferred(retained);
                    return err;
                };
                try lease.handles.append(self.allocator, retained.shardHandle());
                if (local_ids_out) |lids| try lids.append(self.allocator, re.shard_id);
            }
        }
        return lease;
    }

    pub fn retainSchema(self: *ClusterNode, kind: []const u8) !*source_schema.Schema {
        self.schema_lock.lockUncancelable(self.io);
        defer self.schema_lock.unlock(self.io);
        const s = self.schemas.get(kind) orelse return error.UnknownEntityKind;
        return try s.retain();
    }

    // -------------------------------------------------------------------------
    // Inbound PeerRpc Handlers
    // -------------------------------------------------------------------------
    /// Maximum queued inbound Raft frames / bytes awaiting `raftLoop` drain (`ZS-369`).
    /// Raft tolerates lossy transport and retransmits dropped messages cleanly.
    const max_inbound_raft_frames: usize = 4096;
    const max_inbound_raft_bytes: usize = 128 * 1024 * 1024;

    pub fn onPeerRaft(ptr: *anyopaque, from: t.NodeId, msg_bytes: []const u8) void {
        const self: *ClusterNode = @ptrCast(@alignCast(ptr));
        if (self.stopping.load(.acquire) or msg_bytes.len > max_inbound_raft_bytes) return;
        const owned = self.allocator.dupe(u8, msg_bytes) catch return;
        self.queue_lock.lockUncancelable(self.io);
        if (self.inbound_raft.items.len >= max_inbound_raft_frames or
            self.inbound_raft_bytes + owned.len > max_inbound_raft_bytes)
        {
            self.queue_lock.unlock(self.io);
            self.allocator.free(owned);
            return;
        }
        self.inbound_raft.append(self.allocator, .{ .from = from, .bytes = owned }) catch {
            self.queue_lock.unlock(self.io);
            self.allocator.free(owned);
            return;
        };
        self.inbound_raft_bytes += owned.len;
        self.queue_cond.broadcast(self.io);
        self.queue_lock.unlock(self.io);
    }

    fn onPeerGossip(ptr: *anyopaque, _: t.NodeId, entries: []const peer_rpc.GossipEntry) void {
        const self: *ClusterNode = @ptrCast(@alignCast(ptr));
        for (entries) |e| {
            // Reject stale deposed-leader gossip (`e.term < known_term`) so a
            // partitioned old leader can NEVER regress leader hints or closed_ts!
            self.leader_lock.lockUncancelable(self.io);
            const cur_hint = self.shard_leaders.get(e.shard_id);
            if (e.term != 0 and cur_hint != null and e.term < cur_hint.?.term) {
                self.leader_lock.unlock(self.io);
                continue;
            }
            if (e.leader_node != 0) {
                self.recordShardLeaderHintLocked(e.shard_id, e.leader_node, e.term);
            }
            self.leader_lock.unlock(self.io);

            _ = self.raft_host.clock.observe(e.closed_ts) catch {};
            // Causally safe follower closed_ts advancement: once our local follower
            // has applied up to the leader's `commit_index`, no write with `ts <= e.closed_ts`
            // can exist beyond `commit_index`, so follower reads at `<= e.closed_ts` are exact.
            // Never advance `router.shard_closed` past a local follower's actual applied `closed_ts`
            // so 0-RTT `.nrt` reads on local followers never hit `.wait` (`SnapshotNotReady`).
            // Lock-free-of-`raft_lock` lookup + non-blocking `w.lock.tryLock` because
            // `onPeerGossip` runs synchronously inside `PeerRpc.readerLoop` (which also
            // drains `.raft`, `.shard_query_reply`, and `.forward_write_reply` frames!).
            const local_w = self.retainLocalShardFast(e.shard_id);
            if (local_w) |w| {
                // Never run synchronous `deleteTree` inside `PeerRpc.readerLoop` (`ZS-372`).
                defer self.releaseShardWorkerDeferred(w);
                // Advance follower reverse watermark from leader gossip & prune buffered
                // follower reverse deltas `<= reverse_acked_index` (`ZS-261`, `ZS-358`).
                if (e.reverse_acked_index != 0) {
                    w.observePeerReverseAcked(e.reverse_acked_index);
                    if (!w.is_leader_atomic.load(.acquire)) {
                        reverse_coordinator.observePeerReverseAcked(self, e.shard_id, e.reverse_acked_index);
                    }
                }
                if (w.lock.tryLock()) {
                    const caught_up = w.engine.state.applied_index >= e.commit_index;
                    if (caught_up and !w.hasBufferedBulk() and e.closed_ts > w.engine.closed_ts) {
                        _ = self.raft_host.clock.observeCommitted(e.closed_ts) catch {};
                        w.engine.advanceClosedTs(e.closed_ts);
                        w.closed_ts_atomic.store(w.engine.closed_ts, .release);
                        w.closed_cond.broadcast(self.io);
                    }
                    const eff_ts = w.engine.closed_ts;
                    w.lock.unlock(self.io);
                    self.router.observeClosed(e.shard_id, eff_ts) catch {};
                } else {
                    self.router.observeClosed(e.shard_id, w.currentClosedTs()) catch {};
                }
            } else {
                self.router.observeClosed(e.shard_id, e.closed_ts) catch {};
            }
        }
    }

    fn onPeerForwardWrite(ptr: *anyopaque, a: A, _: t.NodeId, payload: []const u8) anyerror![]u8 {
        const self: *ClusterNode = @ptrCast(@alignCast(ptr));
        if (self.draining.load(.acquire)) return error.NotLeader;
        var r = codec.Reader{ .bytes = payload };
        const shard_id = try r.int(u64);
        const batch_bytes = try r.blob();
        const durable_only = if (r.at < r.bytes.len) (try r.int(u8)) != 0 else false;
        try r.end();

        const gid: t.GroupId = if (shard_id == 0) t.meta_group else raft_host.shardGroup(shard_id);
        var local_w: ?*ShardWorker = null;
        defer if (local_w) |w| self.releaseShardWorker(w);
        if (shard_id == 0) {
            self.raft_lock.lockUncancelable(self.io);
            const is_leader = self.raft_host.isLeader(gid);
            self.raft_lock.unlock(self.io);
            if (!is_leader) return error.NotLeader;
        } else {
            const rt = self.copyShardRouteFast(shard_id, null);
            if (!rt.has_local_worker) return error.ShardNotLocal;
            if (!rt.is_local_leader) return error.NotLeader;
            if (durable_only) {
                local_w = self.retainLocalShardFast(shard_id) orelse return error.ShardNotLocal;
                local_w.?.waitApplyBudget(64 * 1024 * 1024, &self.stopping);
            }
        }
        const buf = try t.Buffer.copy(self.allocator, batch_bytes);
        defer buf.release();
        if (durable_only and shard_id != 0) {
            ClusterNode.precompressWalTail(self.allocator, buf);
        }

        var outcomes: std.ArrayList(shard_state.ItemOutcome) = .empty;
        defer outcomes.deinit(self.allocator);
        var emitted_rev = false;
        var commit_idx: u64 = 0;
        var local_durable_ack = false;
        const eff_durable = durable_only and shard_id != 0;
        var commit_ts = try self.proposeLocalAndWaitDurable(gid, shard_id, buf, 10 * std.time.ns_per_s, eff_durable, &outcomes, &local_durable_ack, &emitted_rev, &commit_idx);

        // For non-bulk online mutations that actually emitted cross-shard reverse deltas,
        // wait ONLY for THIS mutation's `(shard_id, commit_idx)` reverse batches to commit
        // so the caller's `WriteVersion` causally covers them without convoy-stalling behind
        // unrelated concurrent mutations!
        if (!local_durable_ack and emitted_rev and shard_id != 0 and shard_codec.emitsCrossShardReverse(batch_bytes)) {
            const is_bulk = shard_state.batchIsBulkIngest(batch_bytes);
            if (!is_bulk) {
                if (commit_idx != 0) {
                    switch (reverse_coordinator.waitOriginDrain(self, .{ .shard_id = shard_id, .index = commit_idx })) {
                        .synced => |rev_ts| if (rev_ts > commit_ts) {
                            commit_ts = rev_ts;
                        },
                        .deferred => std.log.warn(
                            "ClusterNode cross-shard reverse drain deferred shard={d} index={d}; fresh/at_least relational reads will fail closed until target recovers",
                            .{ shard_id, commit_idx },
                        ),
                    }
                } else {
                    reverse_coordinator.waitRemoteDrain(self);
                    const rev_ts = self.rev.last_commit_ts.load(.acquire);
                    if (rev_ts > commit_ts) commit_ts = rev_ts;
                }
            }
        }

        var w = codec.Writer{ .allocator = a };
        errdefer w.deinit();
        try w.int(u64, commit_ts);
        try w.int(u32, @intCast(outcomes.items.len));
        for (outcomes.items) |oc| {
            try w.int(u8, @intFromEnum(oc.tag));
            try w.int(u8, @intFromBool(oc.replayed));
            try w.bytes.appendSlice(a, &oc.incarnation);
            try w.bytes.appendSlice(a, &oc.revision);
            try w.int(u64, oc.hlc_ts);
            try w.int(u64, oc.shard_index);
        }
        if (local_durable_ack and outcomes.items.len == 0) {
            try w.int(u8, 1);
        }
        return w.bytes.toOwnedSlice(a);
    }

    pub fn writeMetaCheckpointAtomic(self: *ClusterNode, snap_bytes: []const u8, meta_applied_index: u64) !void {
        self.ckpt.meta_lock.lockUncancelable(self.io);
        defer self.ckpt.meta_lock.unlock(self.io);
        if (meta_applied_index != 0 and meta_applied_index < self.ckpt.last_meta_ckpt_index) {
            return;
        }
        if (self.cipher_handle) |ch| {
            try ch.writeZseatFileAtomic(self.allocator, self.dir, meta_ckpt_file, "meta.ckpt", "", snap_bytes);
            if (meta_applied_index > self.ckpt.last_meta_ckpt_index) self.ckpt.last_meta_ckpt_index = meta_applied_index;
            return;
        }
        const tmp = "meta.ckpt.tmp";
        errdefer self.dir.deleteFile(self.io, tmp) catch {};
        {
            const f = try self.dir.createFile(self.io, tmp, .{ .read = true, .truncate = true });
            errdefer f.close(self.io);
            try f.writePositionalAll(self.io, snap_bytes, 0);
            try durability.file(self.io, f);
            f.close(self.io);
        }
        try self.dir.rename(tmp, self.dir, meta_ckpt_file, self.io);
        try durability.directory(self.io, self.dir);
        if (meta_applied_index > self.ckpt.last_meta_ckpt_index) self.ckpt.last_meta_ckpt_index = meta_applied_index;
    }

    /// Synchronize replicated `MetaState.wrapped_keyring` into `self.cipher_handle`,
    /// `<data_dir>/encryption.key`, every mounted `ShardWorker`'s `BodyStore`, and
    /// `SharedWal` active segment rotation (`ZS-297`, safe OUTSIDE `raftLoop`!).
    pub fn syncLocalKeyringFromMeta(self: *ClusterNode) !void {
        return self.syncLocalKeyringFromMetaWithOpts(true);
    }

    fn syncLocalKeyringFromMetaWithOpts(self: *ClusterNode, schedule_ckpt: bool) !void {
        const ch = self.cipher_handle orelse return;
        self.keyring_sync_lock.lockUncancelable(self.io);
        defer self.keyring_sync_lock.unlock(self.io);

        var rev: u64 = 0;
        var wrapped_copy: []u8 = &.{};
        defer if (wrapped_copy.len != 0) self.allocator.free(wrapped_copy);
        {
            self.raft_lock.lockUncancelable(self.io);
            defer self.raft_lock.unlock(self.io);
            if (self.meta.keyring_revision <= self.applied_keyring_revision.load(.acquire) or self.meta.wrapped_keyring.len == 0) {
                return;
            }
            rev = self.meta.keyring_revision;
            wrapped_copy = try self.allocator.dupe(u8, self.meta.wrapped_keyring);
        }

        var kek = ch.kekBytes();
        defer std.crypto.secureZero(u8, &kek);
        var next_ring = try at_rest_cipher.decodeWrappedKeyringAlloc(self.allocator, kek, wrapped_copy);
        var ring_owned = true;
        errdefer if (ring_owned) next_ring.deinit();

        _ = try ch.installOwnedRing(next_ring, self.dir, encryption_key_file_name);
        ring_owned = false;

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
        var first_err: ?anyerror = null;
        for (workers.items) |w| {
            w.onCipherRotated() catch |err| {
                if (first_err == null) first_err = err;
            };
        }
        if (first_err) |err| return err;
        self.applied_keyring_revision.store(rev, .release);
        self.wal_key_rotate_pending.store(true, .release);
        self.queue_lock.lockUncancelable(self.io);
        self.raft_wakeup_requested = true;
        self.queue_cond.broadcast(self.io);
        self.queue_lock.unlock(self.io);
        if (schedule_ckpt) {
            self.scheduleBackgroundCheckpoint();
        }
    }
};

pub fn defaultGroupConfig() raft_host.GroupConfig {
    return .{
        .timing = .{ .election_min = 15, .election_max = 30, .heartbeat = 3 },
        .limits = .{
            // 512 KiB (~16,384 Raft log entries per group) paired with the 4,096-entry
            // automatic checkpoint trigger prevents `MetadataExhausted` deadlocks.
            .metadata_bytes = 512 * 1024,
            .cached_bytes = 64 * 1024 * 1024,
            .peer_inflight_bytes = 32 * 1024 * 1024,
            // Derived strictly below `SharedWal.default_max_frame_bytes` (with 4 MiB WAL
            // header/AEAD headroom) so multi-entry `AppendEntries` batches never trip
            // `error.RecordTooLarge` during follower persistence (`ZS-372`).
            .message_bytes = @import("../journal/shared_wal.zig").default_max_frame_bytes - (4 * 1024 * 1024),
            .pending_reads = 64,
        },
    };
}

fn containsNode(list: []const t.NodeId, node: t.NodeId) bool {
    for (list) |id| if (id == node) return true;
    return false;
}

pub fn loadMetaCheckpointIfPresentWithCipher(
    a: A,
    io: std.Io,
    dir: std.Io.Dir,
    cipher_handle: ?*at_rest_cipher.CipherHandle,
) !meta_state.MetaState {
    if (cipher_handle) |ch| {
        const plain = ch.readZseatFileAlloc(a, dir, meta_ckpt_file, "meta.ckpt", "", 256 * 1024 * 1024) catch |err| switch (err) {
            error.FileNotFound => return meta_state.MetaState.init(a),
            else => return err,
        };
        defer {
            std.crypto.secureZero(u8, plain);
            a.free(plain);
        }
        return meta_state.MetaState.decodeSnapshot(a, plain);
    }
    const f = dir.openFile(io, meta_ckpt_file, .{ .mode = .read_only }) catch |err| switch (err) {
        error.FileNotFound => return meta_state.MetaState.init(a),
        else => return err,
    };
    defer f.close(io);
    const sz = (try f.stat(io)).size;
    const raw = try a.alloc(u8, @intCast(sz));
    defer a.free(raw);
    if (try f.readPositionalAll(io, raw, 0) != raw.len) return error.CorruptMetaCheckpoint;
    if (raw.len >= at_rest_cipher.zseat_magic.len and std.mem.eql(u8, raw[0..at_rest_cipher.zseat_magic.len], at_rest_cipher.zseat_magic)) {
        return error.MissingEncryptionKey;
    }
    return meta_state.MetaState.decodeSnapshot(a, raw);
}

test "ZS-384 latestRecoveredConfig fails closed on missing, corrupt, or trailing-garbage configuration entries" {
    const a = std.testing.allocator;
    const sw = @import("../journal/shared_wal.zig");

    // 1. Valid committed `.configuration` succeeds.
    {
        var rg = sw.RecoveredGroup{ .group = 0, .hard = .{ .term = 1, .vote = 1, .commit = 2 } };
        defer rg.deinit(a);
        const voters = [_]t.NodeId{ 1, 2 };
        {
            const buf = try codec.encodeConfiguration(a, .{ .incoming = &voters });
            errdefer buf.release();
            try rg.entries.put(a, 2, .{ .index = 2, .term = 1, .kind = .configuration, .payload = buf });
        }
        var cfg = (try ClusterNode.latestRecoveredConfig(a, &rg)) orelse return error.TestUnexpectedResult;
        defer cfg.deinit(a);
        try std.testing.expectEqualSlices(t.NodeId, &voters, cfg.incoming);
    }

    // 2. Missing payload on committed `.configuration` fails closed with `error.CorruptLog`.
    {
        var rg = sw.RecoveredGroup{ .group = 0, .hard = .{ .term = 1, .vote = 1, .commit = 1 } };
        defer rg.deinit(a);
        try rg.entries.put(a, 1, .{ .index = 1, .term = 1, .kind = .configuration, .payload = null });
        try std.testing.expectError(error.CorruptLog, ClusterNode.latestRecoveredConfig(a, &rg));
    }

    // 3. Truncated / corrupt payload on committed `.configuration` fails closed.
    {
        var rg = sw.RecoveredGroup{ .group = 0, .hard = .{ .term = 1, .vote = 1, .commit = 1 } };
        defer rg.deinit(a);
        {
            const bad = try t.Buffer.copy(a, &.{ 0xff, 0xff });
            errdefer bad.release();
            try rg.entries.put(a, 1, .{ .index = 1, .term = 1, .kind = .configuration, .payload = bad });
        }
        try std.testing.expectError(error.CorruptRecord, ClusterNode.latestRecoveredConfig(a, &rg));
    }

    // 4. Trailing garbage bytes after valid `.configuration` fails closed via `r.end()`.
    {
        var rg = sw.RecoveredGroup{ .group = 0, .hard = .{ .term = 1, .vote = 1, .commit = 1 } };
        defer rg.deinit(a);
        const voters = [_]t.NodeId{1};
        const valid = try codec.encodeConfiguration(a, .{ .incoming = &voters });
        defer valid.release();
        var raw = try a.alloc(u8, valid.bytes().len + 1);
        defer a.free(raw);
        @memcpy(raw[0..valid.bytes().len], valid.bytes());
        raw[valid.bytes().len] = 0x42;
        {
            const bad = try t.Buffer.copy(a, raw);
            errdefer bad.release();
            try rg.entries.put(a, 1, .{ .index = 1, .term = 1, .kind = .configuration, .payload = bad });
        }
        try std.testing.expectError(error.CorruptRecord, ClusterNode.latestRecoveredConfig(a, &rg));
    }
}
