//! Multiplexed TCP Peer Mesh (`PeerRpc`) for Unified Multi-Raft.
//!
//! Carries ALL inter-node traffic over persistent framed TCP connections:
//!   1. `.raft`             — Group 0 (`Meta-Raft`) & Group `s` (`Shard-Raft`) messages
//!   2. `.closed_ts_gossip` — Per-shard `{ shard_id, closed_ts, leader_node }` (`<= 50ms`)
//!   3. `.forward_write`    — Forwarded `BRSHD001`/`BRSHDREV` batch to remote shard leader
//!   4. `.shard_query`      — Distributed HLC stats / fragment / CSR relation RPC at `read_ts`
//!   5. `.shard_snapshot`   — Direct leader-to-follower `BRSHDSB1` shard snapshot transfer
//!
//! Invariant (`AGENTS.md §5`):
//! - Pending synchronous RPCs wait on `std.Io.Condition` (zero polling / zero sleep).
//! - Clean shutdown closes listener & peer sockets so every reader thread exits promptly.
const std = @import("std");
const builtin = @import("builtin");
const A = std.mem.Allocator;
const t = @import("../consensus/types.zig");
const hlc = @import("../journal/hlc.zig");
const codec = @import("../codec.zig");
const frame = @import("../transport/frame.zig");
const executor = @import("../../runtime/executor.zig");
const sockets = @import("../../net/socket.zig");
const ssl_c = @import("../../net/openssl.zig");

pub const TlsConfig = struct {
    /// PEM certificate chain presented by this node (as both peer TLS server and client).
    /// Must include both `serverAuth` and `clientAuth` extended key usage (or unrestricted EKU).
    certificate: []const u8,
    /// PEM private key matching `certificate`.
    private_key: []const u8,
    /// PEM CA bundle trusted for strict mutual TLS peer verification
    /// (`SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT`). MUST be a dedicated
    /// cluster-private CA (never a public/shared CA), as any peer certificate
    /// chaining to `ca_certificate` is authorized to join the cluster peer mesh.
    ca_certificate: []const u8,
    /// Optional expected server SAN/hostname on outbound dials. When null, verifies peer IP SAN strictly!
    server_name: ?[]const u8 = null,
    /// Maximum peer certificate chain bytes accepted by OpenSSL.
    certificate_bytes: usize = 64 * 1024,
};

pub const wire_magic = "BRP1";
pub const auth_magic = "BRA1";
pub const auth_bytes: usize = 4 + 32; // magic + shared-secret/domain digest
pub const header_bytes: usize = 4 + 1 + 8 + 8 + 4; // magic + kind + sender + req_id + len
pub const max_frame_bytes: usize = 64 * 1024 * 1024; // 64 MiB (supports BRSHDSB1 shard snapshots)

pub const FrameKind = enum(u8) {
    raft = 1,
    closed_ts_gossip = 2,
    forward_write = 3,
    forward_write_reply = 4,
    shard_query = 5,
    shard_query_reply = 6,
    shard_snapshot = 7,
    shard_snapshot_reply = 8,
    read_fence = 9,
};

pub const PeerEndpoint = struct {
    node_id: t.NodeId,
    address: ?std.Io.net.IpAddress = null,
    host: ?[]const u8 = null,
    port: u16 = 0,
    server_name: ?[]const u8 = null,

    pub fn validate(self: PeerEndpoint) !void {
        const has_addr = (self.address != null);
        const has_host = (self.host != null);
        if (has_addr == has_host) return error.InvalidPeerEndpoint;
        if (self.host) |h| {
            if (h.len == 0 or h.len > 253 or std.mem.indexOfScalar(u8, h, 0) != null) return error.InvalidPeerEndpoint;
            if (self.port == 0) return error.InvalidPeerEndpoint;
        }
        if (self.server_name) |sn| {
            if (sn.len == 0 or sn.len > 253 or std.mem.indexOfScalar(u8, sn, 0) != null) return error.InvalidPeerEndpoint;
        }
    }
};

pub const GossipEntry = struct {
    shard_id: u64,
    closed_ts: hlc.Timestamp,
    leader_node: t.NodeId,
    commit_index: u64 = 0,
    term: u64 = 0,
    /// Highest Raft index on `shard_id` whose outgoing cross-shard `BRSHDREV`
    /// deltas have all been durably committed on their target shards (`ZS-261`).
    reverse_acked_index: u64 = 0,
};

pub fn encodeGossip(a: A, entries: []const GossipEntry) ![]u8 {
    var w = codec.Writer{ .allocator = a };
    errdefer w.deinit();
    try w.int(u32, @intCast(entries.len));
    for (entries) |e| {
        try w.int(u64, e.shard_id);
        try w.int(u64, e.closed_ts);
        try w.int(u64, e.leader_node);
        try w.int(u64, e.commit_index);
        try w.int(u64, e.term);
        try w.int(u64, e.reverse_acked_index);
    }
    return w.bytes.toOwnedSlice(a);
}

pub fn decodeGossip(a: A, bytes: []const u8) ![]GossipEntry {
    var r = codec.Reader{ .bytes = bytes };
    const n = try r.count(48);
    const out = try a.alloc(GossipEntry, n);
    errdefer a.free(out);
    for (out) |*e| {
        e.* = .{
            .shard_id = try r.int(u64),
            .closed_ts = try r.int(u64),
            .leader_node = try r.int(u64),
            .commit_index = try r.int(u64),
            .term = try r.int(u64),
            .reverse_acked_index = try r.int(u64),
        };
    }
    try r.end();
    return out;
}

/// Callback interface delivered to `ClusterNode` when inbound frames arrive.
pub const Handler = struct {
    context: *anyopaque,
    on_raft: *const fn (ctx: *anyopaque, from: t.NodeId, msg_bytes: []const u8) void,
    on_gossip: *const fn (ctx: *anyopaque, from: t.NodeId, entries: []const GossipEntry) void,
    /// Optional non-blocking fire-and-forget read-fence trigger handled inline (`ZS-446`).
    on_read_fence: ?*const fn (ctx: *anyopaque, shard_id: u64, min_ts: hlc.Timestamp) void = null,
    /// Synchronous RPC handlers return an allocated reply buffer (freed by `PeerRpc` after send)
    /// or `error` (encoded as error reply `[0][msg]`).
    on_forward_write: *const fn (ctx: *anyopaque, a: A, from: t.NodeId, payload: []const u8) anyerror![]u8,
    on_shard_query: *const fn (ctx: *anyopaque, a: A, from: t.NodeId, payload: []const u8) anyerror![]u8,
    on_shard_snapshot: *const fn (ctx: *anyopaque, a: A, from: t.NodeId, payload: []const u8) anyerror![]u8,
};

const RpcStatus = enum(u8) {
    failed = 0,
    ok = 1,
    stale_snapshot = 2,
    field_type_mismatch = 3,
    invalid_vector = 4,
    invalid_query = 5,
    invalid_corpus = 6,
    invalid_vector_corpus = 7,
    query_too_complex = 8,
    search_cancelled = 9,
    invalid_query_budget = 10,
    unknown_similarity = 11,
    unknown_field = 12,
    invalid_value_plan = 13,
    invalid_value_type = 14,
    invalid_score = 15,
    missing_score = 16,
    invalid_search_request = 17,
    invalid_query_graph = 18,
    unknown_model = 19,
    numeric_overflow = 20,
    numeric_precision_loss = 21,
    unsupported_query = 22,
    too_many_terms = 23,
    invalid_geo = 24,
    no_approximate_index = 25,
    deterministic_invalid_input = 26,
    deterministic_query_limit = 27,
    topology_frozen = 28,
    unknown_shard = 29,
    shard_not_local = 30,
    disk_flood_stage = 31,
    no_space_left = 32,
    shard_fenced = 33,
    offsets_not_indexed = 34,
    field_not_stored = 35,
    reverse_backpressure = 36,
    read_unavailable = 37,

    fn fromError(err: anyerror) RpcStatus {
        return switch (err) {
            error.TopologyFrozen => .topology_frozen,
            error.UnknownShard, error.UnknownGroup => .unknown_shard,
            error.ShardNotLocal => .shard_not_local,
            error.DiskFloodStage => .disk_flood_stage,
            error.ReverseBackpressure => .reverse_backpressure,
            error.ReadUnavailable => .read_unavailable,
            error.NoSpaceLeft, error.JournalSpaceExhausted => .no_space_left,
            error.ShardFenced => .shard_fenced,
            error.OffsetsNotIndexed => .offsets_not_indexed,
            error.FieldNotStored => .field_not_stored,
            error.StaleSnapshot => .stale_snapshot,
            error.FieldTypeMismatch => .field_type_mismatch,
            error.InvalidVector => .invalid_vector,
            error.InvalidQuery => .invalid_query,
            error.InvalidCorpus => .invalid_corpus,
            error.InvalidVectorCorpus => .invalid_vector_corpus,
            error.QueryTooComplex => .query_too_complex,
            error.SearchCancelled => .search_cancelled,
            error.InvalidQueryBudget => .invalid_query_budget,
            error.UnknownSimilarity => .unknown_similarity,
            error.UnknownField => .unknown_field,
            error.InvalidValuePlan => .invalid_value_plan,
            error.InvalidValueType => .invalid_value_type,
            error.InvalidScore => .invalid_score,
            error.MissingScore => .missing_score,
            error.InvalidSearchRequest => .invalid_search_request,
            error.InvalidQueryGraph => .invalid_query_graph,
            error.UnknownModel => .unknown_model,
            error.NumericOverflow => .numeric_overflow,
            error.NumericPrecisionLoss => .numeric_precision_loss,
            error.UnsupportedQuery => .unsupported_query,
            error.TooManyTerms => .too_many_terms,
            error.InvalidGeo => .invalid_geo,
            error.NoApproximateIndex => .no_approximate_index,
            error.TooManyLeaves, error.VisitLimit, error.CostTooLarge, error.ScriptStackExceeded => .deterministic_query_limit,
            else => switch (@import("../gateway/output.zig").errorCode(err)) {
                .invalid_input => .deterministic_invalid_input,
                else => .failed,
            },
        };
    }

    fn toError(self: RpcStatus) anyerror {
        return switch (self) {
            .topology_frozen => error.TopologyFrozen,
            .unknown_shard => error.UnknownShard,
            .shard_not_local => error.ShardNotLocal,
            .disk_flood_stage => error.DiskFloodStage,
            .reverse_backpressure => error.ReverseBackpressure,
            .read_unavailable => error.ReadUnavailable,
            .no_space_left => error.NoSpaceLeft,
            .shard_fenced => error.ShardFenced,
            .offsets_not_indexed => error.OffsetsNotIndexed,
            .field_not_stored => error.FieldNotStored,
            .stale_snapshot => error.StaleSnapshot,
            .field_type_mismatch => error.FieldTypeMismatch,
            .invalid_vector => error.InvalidVector,
            .invalid_query => error.InvalidQuery,
            .invalid_corpus => error.InvalidCorpus,
            .invalid_vector_corpus => error.InvalidVectorCorpus,
            .query_too_complex, .deterministic_query_limit => error.QueryTooComplex,
            .search_cancelled => error.SearchCancelled,
            .invalid_query_budget => error.InvalidQueryBudget,
            .unknown_similarity => error.UnknownSimilarity,
            .unknown_field => error.UnknownField,
            .invalid_value_plan => error.InvalidValuePlan,
            .invalid_value_type => error.InvalidValueType,
            .invalid_score => error.InvalidScore,
            .missing_score => error.MissingScore,
            .invalid_search_request => error.InvalidSearchRequest,
            .invalid_query_graph => error.InvalidQueryGraph,
            .unknown_model => error.UnknownModel,
            .numeric_overflow => error.NumericOverflow,
            .numeric_precision_loss => error.NumericPrecisionLoss,
            .unsupported_query => error.UnsupportedQuery,
            .too_many_terms => error.TooManyTerms,
            .invalid_geo => error.InvalidGeo,
            .no_approximate_index => error.NoApproximateIndex,
            .deterministic_invalid_input => error.InvalidInput,
            .failed, .ok => error.RemoteRpcFailed,
        };
    }
};

const PendingRpc = struct {
    refs: std.atomic.Value(usize) = .init(1),
    target: t.NodeId = 0,
    peer_epoch: u64 = 0,
    started_ns: i96 = 0,
    completed_ns: i96 = 0,
    lock: std.Io.Mutex = .init,
    cond: std.Io.Condition = .init,
    done: bool = false,
    status: RpcStatus = .failed,
    reply_bytes: []u8 = &.{},

    fn retain(self: *PendingRpc) void {
        _ = self.refs.fetchAdd(1, .monotonic);
    }

    fn release(self: *PendingRpc, a: A) void {
        if (self.refs.fetchSub(1, .acq_rel) == 1) {
            if (self.reply_bytes.len != 0) a.free(self.reply_bytes);
            a.destroy(self);
        }
    }
};

const OutboundConn = struct {
    const max_async_frames: usize = 256;
    const max_async_bytes: usize = 8 * 1024 * 1024;
    const AsyncFrame = struct {
        kind: FrameKind,
        bytes: []u8,
    };

    rpc: *PeerRpc,
    node_id: t.NodeId,
    /// Serializes concurrent dials without holding `lock` across DNS/TCP/mTLS I/O.
    /// Strict lock order: `dial_lock` -> `lock` (never `lock` -> `dial_lock`).
    dial_lock: std.Io.Mutex = .init,
    lock: std.Io.Mutex = .init,
    stream: ?std.Io.net.Stream = null,
    ssl: ?*ssl_c.SSL = null,
    address: ?std.Io.net.IpAddress = null,
    host: ?[:0]u8 = null,
    port: u16 = 0,
    server_name: ?[:0]u8 = null,
    /// Monotonic connection epoch (incremented atomically by `setPeerEndpoint` and
    /// `detachLocked` on every socket close/reconnect). Prevents a dying stale inbound
    /// `ReaderCtx` from aborting brand-new `PendingRpc` waiters opened after a reconnect (`S09#3`).
    epoch: std.atomic.Value(u64) = .init(1),
    /// Atomic mirror of `stream != null`.
    connected: std.atomic.Value(bool) = .init(false),
    /// Guards batched peer stop traversal in `PeerRpc.stop()` without heap allocation (`ZS-372`).
    stop_signaled: bool = false,

    /// Pure-leaf bounded async send queue for `raftLoop` (`sendRaft`/`broadcastGossip`),
    /// drained by a lazy per-peer writer thread so a stalled/blackholed peer can NEVER
    /// block `raftLoop` or delay Raft traffic to healthy peers.
    async_lock: std.Io.Mutex = .init,
    async_cond: std.Io.Condition = .init,
    async_queue: std.ArrayListUnmanaged(AsyncFrame) = .empty,
    async_head: usize = 0,
    async_bytes: usize = 0,
    async_thread: ?std.Thread = null,
    async_stopping: bool = false,

    const Detached = struct { stream: ?std.Io.net.Stream, ssl: ?*ssl_c.SSL };

    /// Detach `(stream, ssl)` under `self.lock` so closing/freeing never happens
    /// while holding `PeerRpc.lock`, and never calls blocking `SSL_shutdown` on
    /// errored or forced-close sockets (`[H-2]`)!
    fn detachLocked(self: *OutboundConn) Detached {
        const out = Detached{ .stream = self.stream, .ssl = self.ssl };
        if (out.stream != null or out.ssl != null) {
            _ = self.epoch.fetchAdd(1, .acq_rel);
        }
        self.stream = null;
        self.ssl = null;
        self.connected.store(false, .release);
        return out;
    }

    fn closeDetached(io: std.Io, stream: ?std.Io.net.Stream, ssl: ?*ssl_c.SSL) void {
        if (ssl) |s| ssl_c.SSL_free(s);
        if (stream) |st| st.close(io);
    }

    fn closeLocked(self: *OutboundConn, io: std.Io) void {
        const d = self.detachLocked();
        closeDetached(io, d.stream, d.ssl);
    }

    fn deinitOwned(self: *OutboundConn, a: A) void {
        if (self.host) |h| a.free(h);
        if (self.server_name) |sn| a.free(sn);
        self.host = null;
        self.server_name = null;
        for (self.async_queue.items[self.async_head..]) |f| a.free(f.bytes);
        self.async_queue.deinit(a);
        self.async_head = 0;
        self.async_bytes = 0;
    }

    fn stopAsync(self: *OutboundConn, io: std.Io) void {
        self.async_lock.lockUncancelable(io);
        self.async_stopping = true;
        self.async_cond.broadcast(io);
        self.async_lock.unlock(io);
    }

    fn shutdownSocket(self: *OutboundConn, io: std.Io) void {
        self.lock.lockUncancelable(io);
        if (self.stream) |s| {
            _ = std.c.shutdown(s.socket.handle, std.c.SHUT.RDWR);
        }
        self.lock.unlock(io);
    }

    fn joinAsync(self: *OutboundConn, io: std.Io) void {
        self.async_lock.lockUncancelable(io);
        self.async_stopping = true;
        self.async_cond.broadcast(io);
        const th = self.async_thread;
        self.async_thread = null;
        self.async_lock.unlock(io);
        if (th) |t_handle| t_handle.join();
    }

    /// Connect (DNS + non-blocking bounded TCP `connect` + mTLS + auth header)
    /// WITHOUT holding `self.lock` across any blocking network syscall.
    /// Re-resolves `host:port` on every reconnect for K8s/Docker IP changes.
    fn ensureConnected(self: *OutboundConn, rpc: *PeerRpc) !void {
        if (self.connected.load(.acquire)) return;
        self.dial_lock.lockUncancelable(rpc.io);
        defer self.dial_lock.unlock(rpc.io);
        if (rpc.stopping.load(.acquire)) return error.PeerStopped;
        if (self.connected.load(.acquire)) return;

        // Snapshot endpoint metadata under brief `self.lock`, then unlock before dialing!
        var snap_addr: ?std.Io.net.IpAddress = null;
        var snap_host: ?[:0]u8 = null;
        defer if (snap_host) |h| rpc.allocator.free(h);
        var snap_sn: ?[:0]u8 = null;
        defer if (snap_sn) |sn| rpc.allocator.free(sn);
        var snap_port: u16 = 0;
        var snap_epoch: u64 = 0;
        {
            self.lock.lockUncancelable(rpc.io);
            defer self.lock.unlock(rpc.io);
            if (self.stream != null) return;
            snap_addr = self.address;
            snap_port = self.port;
            snap_epoch = self.epoch.load(.acquire);
            if (self.host) |h| snap_host = try rpc.allocator.dupeSentinel(u8, h, 0);
            if (self.server_name) |sn| snap_sn = try rpc.allocator.dupeSentinel(u8, sn, 0);
        }

        const peer_addr: std.Io.net.IpAddress = if (snap_host) |h|
            try sockets.resolveHost(rpc.io, h, snap_port)
        else
            (snap_addr orelse return error.UnknownPeer);

        const dial_budget = @min(rpc.handshake_timeout_ns, 1500 * std.time.ns_per_ms);
        const dial_deadline = std.Io.Clock.awake.now(rpc.io).nanoseconds + @as(i96, @intCast(dial_budget));

        const dialed = try connectWithDeadline(peer_addr, rpc.io, dial_deadline, &rpc.stopping);
        const fd = dialed.socket.handle;
        configurePeerSocket(fd, 1500, 1500);
        var ssl: ?*ssl_c.SSL = null;
        if (rpc.retainTlsSnap()) |tls_snap| {
            defer tls_snap.release();
            setNonblocking(fd, true) catch {
                dialed.close(rpc.io);
                return error.PeerTlsHandshakeFailed;
            };
            const expected_sn: ?[:0]const u8 = snap_sn orelse tls_snap.server_name orelse snap_host;
            ssl = dialMutualTlsDeadline(tls_snap.client_ctx, fd, peer_addr, expected_sn, rpc.io, dial_deadline, &rpc.stopping) catch {
                dialed.close(rpc.io);
                return error.PeerTlsHandshakeFailed;
            };
            setNonblocking(fd, false) catch {
                if (ssl) |s| ssl_c.SSL_free(s);
                dialed.close(rpc.io);
                return error.PeerTlsHandshakeFailed;
            };
        }
        if (rpc.auth_token) |tok| {
            var auth_hdr: [auth_bytes]u8 = undefined;
            @memcpy(auth_hdr[0..4], auth_magic);
            @memcpy(auth_hdr[4..36], &tok);
            if (!writeAllConn(fd, ssl, &auth_hdr)) {
                if (ssl) |s| ssl_c.SSL_free(s);
                dialed.close(rpc.io);
                return error.PeerSendFailed;
            }
        }

        var discard = false;
        {
            self.lock.lockUncancelable(rpc.io);
            defer self.lock.unlock(rpc.io);
            if (rpc.stopping.load(.acquire) or self.epoch.load(.acquire) != snap_epoch or self.stream != null) {
                discard = true;
            } else {
                self.stream = dialed;
                self.ssl = ssl;
                self.connected.store(true, .release);
            }
        }
        if (discard) closeDetached(rpc.io, dialed, ssl);
    }

    fn enqueueAsync(self: *OutboundConn, rpc: *PeerRpc, kind: FrameKind, wire_bytes: []u8) void {
        self.async_lock.lockUncancelable(rpc.io);
        if (self.async_stopping or rpc.stopping.load(.acquire)) {
            self.async_lock.unlock(rpc.io);
            rpc.allocator.free(wire_bytes);
            return;
        }
        // Compact consumed prefix before checking bounds.
        if (self.async_head > 0 and self.async_head == self.async_queue.items.len) {
            self.async_queue.clearRetainingCapacity();
            self.async_head = 0;
        } else if (self.async_head >= 64 and self.async_head * 2 >= self.async_queue.items.len) {
            const rem = self.async_queue.items.len - self.async_head;
            std.mem.copyForwards(AsyncFrame, self.async_queue.items[0..rem], self.async_queue.items[self.async_head..]);
            self.async_queue.items.len = rem;
            self.async_head = 0;
        }

        // Enforce bounded memory/count: drop oldest frames (Raft retransmits cleanly on tick).
        while ((self.async_queue.items.len - self.async_head) >= max_async_frames or
            (self.async_bytes + wire_bytes.len > max_async_bytes and self.async_head < self.async_queue.items.len))
        {
            const dropped = self.async_queue.items[self.async_head];
            self.async_head += 1;
            self.async_bytes -|= dropped.bytes.len;
            rpc.allocator.free(dropped.bytes);
        }

        self.async_queue.append(rpc.allocator, .{ .kind = kind, .bytes = wire_bytes }) catch {
            self.async_lock.unlock(rpc.io);
            rpc.allocator.free(wire_bytes);
            return;
        };
        self.async_bytes += wire_bytes.len;

        if (self.async_thread == null) {
            self.async_thread = std.Thread.spawn(.{}, OutboundConn.asyncWriterLoop, .{self}) catch null;
        }
        self.async_cond.signal(rpc.io);
        self.async_lock.unlock(rpc.io);
    }

    fn asyncWriterLoop(self: *OutboundConn) void {
        const rpc = self.rpc;
        var sig_guard = SigpipeGuard.enter();
        defer sig_guard.leave();

        while (true) {
            var item: AsyncFrame = undefined;
            {
                self.async_lock.lockUncancelable(rpc.io);
                while (self.async_head >= self.async_queue.items.len and !self.async_stopping) {
                    self.async_cond.waitUncancelable(rpc.io, &self.async_lock);
                }
                if (self.async_stopping) {
                    self.async_lock.unlock(rpc.io);
                    return;
                }
                item = self.async_queue.items[self.async_head];
                self.async_head += 1;
                self.async_bytes -|= item.bytes.len;
                if (self.async_head == self.async_queue.items.len) {
                    self.async_queue.clearRetainingCapacity();
                    self.async_head = 0;
                }
                self.async_lock.unlock(rpc.io);
            }
            defer rpc.allocator.free(item.bytes);

            if (rpc.stopping.load(.acquire)) return;

            const conn_epoch = self.epoch.load(.acquire);
            self.ensureConnected(rpc) catch {
                rpc.failPendingForPeer(self.node_id, conn_epoch);
                continue;
            };

            var write_failed = false;
            {
                self.lock.lockUncancelable(rpc.io);
                defer self.lock.unlock(rpc.io);
                if (self.stream) |s| {
                    if (!writeAllConn(s.socket.handle, self.ssl, item.bytes)) {
                        self.closeLocked(rpc.io);
                        write_failed = true;
                    }
                } else {
                    write_failed = true;
                }
            }
            if (write_failed) {
                rpc.failPendingForPeer(self.node_id, conn_epoch);
            }
        }
    }
};

const ReaderCtx = struct {
    rpc: *PeerRpc,
    stream: std.Io.net.Stream,
    /// Guards `fd` close vs `destroy()`'s `shutdown(fd)` so `destroy()` NEVER
    /// calls `shutdown()` on a closed & OS-recycled file descriptor (`[H-4]`)!
    fd_lock: std.Io.Mutex = .init,
    fd: std.posix.fd_t,
    thread: ?std.Thread = null,
    remote_node: std.atomic.Value(u64) = .init(0),
    /// Peer epoch observed by this inbound connection (reader-thread private).
    peer_epoch: u64 = 0,
    done: std.atomic.Value(bool) = .init(false),
};

/// Immutable refcounted mutual-TLS context snapshot for zero-downtime peer
/// certificate/CA rotation (`ZS-289`). Existing `SSL*` connections retain their
/// own OpenSSL refcount on `SSL_CTX`, while new dials/accepts atomically pick
/// up the latest snapshot via `retainTlsSnap()`.
pub const PeerTlsSnapshot = struct {
    allocator: A,
    refs: std.atomic.Value(usize) = .init(1),
    server_ctx: *ssl_c.SSL_CTX,
    client_ctx: *ssl_c.SSL_CTX,
    server_name: ?[:0]u8 = null,

    pub fn create(a: A, cfg: TlsConfig) !*PeerTlsSnapshot {
        const ctxs = try buildMutualTlsContexts(a, cfg);
        errdefer {
            ssl_c.SSL_CTX_free(ctxs.client);
            ssl_c.SSL_CTX_free(ctxs.server);
        }
        var server_name: ?[:0]u8 = null;
        errdefer if (server_name) |sn| a.free(sn);
        if (cfg.server_name) |sn| {
            if (sn.len == 0 or std.mem.indexOfScalar(u8, sn, 0) != null) return error.InvalidTlsEndpoint;
            server_name = try a.dupeSentinel(u8, sn, 0);
        }
        const snap = try a.create(PeerTlsSnapshot);
        snap.* = .{
            .allocator = a,
            .server_ctx = ctxs.server,
            .client_ctx = ctxs.client,
            .server_name = server_name,
        };
        return snap;
    }

    pub fn retain(self: *PeerTlsSnapshot) *PeerTlsSnapshot {
        _ = self.refs.fetchAdd(1, .monotonic);
        return self;
    }

    pub fn release(self: *PeerTlsSnapshot) void {
        if (self.refs.fetchSub(1, .acq_rel) == 1) {
            const a = self.allocator;
            if (self.server_name) |sn| a.free(sn);
            ssl_c.SSL_CTX_free(self.client_ctx);
            ssl_c.SSL_CTX_free(self.server_ctx);
            a.destroy(self);
        }
    }
};

pub const PeerRpc = struct {
    allocator: A,
    io: std.Io,
    local_node: t.NodeId,
    listener: std.Io.net.Server,
    address: std.Io.net.IpAddress,
    handler: Handler,
    /// Optional unified CPU worker pool (`cpu_exec`) so inbound sync RPCs never
    /// spawn unbounded OS threads (`AGENTS.md §5`).
    exec: ?*executor.Executor = null,
    /// Optional dedicated quorum-wait write executor for non-leaf `.forward_write`
    /// (`BRSHD001`) so blocking Raft quorum waits never starve leaf `.shard_query`
    /// or `BRSHDREV` handlers on `exec`.
    write_exec: ?*executor.Executor = null,
    /// Optional 32-byte shared-secret/domain authentication token verified on
    /// every peer connection handshake (`BRA1` + 32B token, sent inside mTLS).
    auth_token: ?[32]u8 = null,
    /// Leaf lock protecting atomic swap/retain of `tls_snap` (never held across I/O).
    tls_lock: std.Io.Mutex = .init,
    /// Optional OpenSSL 3 mutual TLS snapshot (strict `SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT`).
    tls_snap: ?*PeerTlsSnapshot = null,
    max_inbound_connections: usize = 256,
    handshake_timeout_ns: u64 = 3 * std.time.ns_per_s,
    stopping: std.atomic.Value(bool) = .init(false),

    lock: std.Io.Mutex = .init,
    peers: std.AutoHashMapUnmanaged(t.NodeId, *OutboundConn) = .empty,
    pending: std.AutoHashMapUnmanaged(u64, *PendingRpc) = .empty,
    readers: std.ArrayList(*ReaderCtx) = .empty,
    next_req_id: std.atomic.Value(u64) = .init(1),
    active_rpcs: std.atomic.Value(usize) = .init(0),
    active_calls: std.atomic.Value(usize) = .init(0),
    rpc_done_cond: std.Io.Condition = .init,
    accept_thread: ?std.Thread = null,
    rpc_latency_hist: @import("../../runtime/observation/histogram.zig").LatencyHistogram = .{},

    pub const Options = struct {
        exec: ?*executor.Executor = null,
        write_exec: ?*executor.Executor = null,
        auth_token: ?[32]u8 = null,
        tls: ?TlsConfig = null,
        /// Hard cap on concurrent inbound peer reader threads (`AGENTS.md §5`).
        max_inbound_connections: usize = 256,
        /// Monotonic total deadline for mTLS + `auth_token` handshake (Slowloris bound).
        handshake_timeout_ns: u64 = 3 * std.time.ns_per_s,
    };

    pub fn create(
        a: A,
        io: std.Io,
        local_node: t.NodeId,
        listen_addr: std.Io.net.IpAddress,
        initial_peers: []const PeerEndpoint,
        handler: Handler,
    ) !*PeerRpc {
        return createWithOptions(a, io, local_node, listen_addr, initial_peers, handler, .{});
    }

    pub fn createWithOptions(
        a: A,
        io: std.Io,
        local_node: t.NodeId,
        listen_addr: std.Io.net.IpAddress,
        initial_peers: []const PeerEndpoint,
        handler: Handler,
        opts: Options,
    ) !*PeerRpc {
        if (opts.max_inbound_connections == 0 or opts.handshake_timeout_ns == 0) return error.InvalidTlsLimits;
        var tls_snap: ?*PeerTlsSnapshot = null;
        errdefer if (tls_snap) |s| s.release();
        if (opts.tls) |tls_cfg| {
            tls_snap = try PeerTlsSnapshot.create(a, tls_cfg);
        }

        var listener = try listen_addr.listen(io, .{ .reuse_address = true });
        errdefer listener.deinit(io);

        const self = try a.create(PeerRpc);
        errdefer a.destroy(self);
        self.* = .{
            .allocator = a,
            .io = io,
            .local_node = local_node,
            .listener = listener,
            .address = listener.socket.address,
            .handler = handler,
            .exec = opts.exec,
            .write_exec = opts.write_exec,
            .auth_token = opts.auth_token,
            .tls_snap = tls_snap,
            .max_inbound_connections = opts.max_inbound_connections,
            .handshake_timeout_ns = opts.handshake_timeout_ns,
        };
        errdefer {
            var oit = self.peers.valueIterator();
            while (oit.next()) |cp| {
                cp.*.closeLocked(io);
                cp.*.deinitOwned(a);
                a.destroy(cp.*);
            }
            self.peers.deinit(a);
        }

        for (initial_peers) |p| {
            if (p.node_id == local_node) continue;
            try self.setPeerEndpoint(p);
        }

        self.accept_thread = try std.Thread.spawn(.{}, acceptLoop, .{self});
        return self;
    }

    /// Signal stop and immediately wake all in-flight RPC callers and outbound async
    /// writers across ALL peers (no fixed peer count cap, 0 heap allocations; safe to
    /// call idempotently before draining background RPC jobs prior to `destroy()`, `ZS-372`).
    pub fn stop(self: *PeerRpc) void {
        self.stopping.store(true, .release);
        self.lock.lockUncancelable(self.io);
        var pit = self.pending.valueIterator();
        while (pit.next()) |waiter_ptr| {
            const w = waiter_ptr.*;
            w.lock.lockUncancelable(self.io);
            w.done = true;
            w.status = .failed;
            w.cond.broadcast(self.io);
            w.lock.unlock(self.io);
        }
        self.lock.unlock(self.io);

        while (true) {
            var conns: [64]*OutboundConn = undefined;
            var conn_n: usize = 0;
            self.lock.lockUncancelable(self.io);
            var oit = self.peers.valueIterator();
            while (oit.next()) |cp| {
                const c = cp.*;
                if (c.stop_signaled) continue;
                c.stop_signaled = true;
                conns[conn_n] = c;
                conn_n += 1;
                if (conn_n == conns.len) break;
            }
            self.lock.unlock(self.io);
            if (conn_n == 0) break;
            for (conns[0..conn_n]) |c| {
                c.stopAsync(self.io);
                c.shutdownSocket(self.io);
            }
            if (conn_n < conns.len) break;
        }
    }

    pub fn destroy(self: *PeerRpc) void {
        self.stop();

        // Wake the accept thread by shutting down the listener socket and connecting briefly.
        _ = std.c.shutdown(self.listener.socket.handle, std.c.SHUT.RDWR);
        if (std.Io.net.IpAddress.connect(&self.address, self.io, .{ .mode = .stream })) |wake| {
            wake.close(self.io);
        } else |_| {}

        if (self.accept_thread) |th| th.join();
        self.accept_thread = null;

        // Wake any still-waiting RPC callers with failure (holding refs safely).
        self.lock.lockUncancelable(self.io);
        var pit = self.pending.valueIterator();
        while (pit.next()) |waiter_ptr| {
            const w = waiter_ptr.*;
            w.lock.lockUncancelable(self.io);
            w.done = true;
            w.status = .failed;
            w.cond.broadcast(self.io);
            w.lock.unlock(self.io);
            w.release(self.allocator);
        }
        self.pending.clearRetainingCapacity();
        self.lock.unlock(self.io);

        // `accept_thread` is already joined so `self.readers` cannot grow.
        // Shut down ONLY live (not yet closed) reader fds under `rctx.fd_lock` so we
        // NEVER call `shutdown()` on an OS-recycled fd, and join EVERY reader thread
        // infallibly without any heap allocation (`[H-4]`)!
        for (self.readers.items) |rctx| {
            rctx.fd_lock.lockUncancelable(self.io);
            if (rctx.fd >= 0) {
                _ = std.c.shutdown(rctx.fd, std.c.SHUT.RDWR);
            }
            rctx.fd_lock.unlock(self.io);
        }
        // Join ALL reader threads BEFORE destroying any `rctx`, because exiting
        // readers inspect sibling entries in `self.readers.items` under `self.lock`.
        for (self.readers.items) |rctx| {
            if (rctx.thread) |th| th.join();
        }
        for (self.readers.items) |rctx| {
            self.allocator.destroy(rctx);
        }
        self.readers.deinit(self.allocator);

        // Wait for all in-flight outbound calls (`call`, `sendRaft`, `broadcastGossip`)
        // AND inbound async RPCs to exit cleanly BEFORE joining per-peer async writers
        // and freeing `self.pending` / `SSL_CTX` / `self`!
        self.lock.lockUncancelable(self.io);
        while (self.active_rpcs.load(.acquire) != 0 or self.active_calls.load(.acquire) != 0) {
            self.rpc_done_cond.waitUncancelable(self.io, &self.lock);
        }
        self.lock.unlock(self.io);

        // Join all per-peer outbound async writer threads cleanly (no caller can enqueue
        // new async frames or call `setPeerEndpoint` once `stopping` & `active_calls == 0`).
        var jit = self.peers.valueIterator();
        while (jit.next()) |conn_ptr| {
            conn_ptr.*.shutdownSocket(self.io);
            conn_ptr.*.joinAsync(self.io);
        }

        self.lock.lockUncancelable(self.io);
        self.pending.deinit(self.allocator);
        self.lock.unlock(self.io);

        // Close all outbound peer connections (`SSL_free` + fd close; no blocking `SSL_shutdown` `[H-2]`).
        var oit = self.peers.valueIterator();
        while (oit.next()) |conn_ptr| {
            const conn = conn_ptr.*;
            conn.lock.lockUncancelable(self.io);
            conn.closeLocked(self.io);
            conn.deinitOwned(self.allocator);
            conn.lock.unlock(self.io);
            self.allocator.destroy(conn);
        }
        self.peers.deinit(self.allocator);

        if (self.tls_snap) |s| {
            s.release();
            self.tls_snap = null;
        }

        self.listener.deinit(self.io);
        self.allocator.destroy(self);
    }

    fn retainTlsSnap(self: *PeerRpc) ?*PeerTlsSnapshot {
        self.tls_lock.lockUncancelable(self.io);
        const snap = if (self.tls_snap) |s| s.retain() else null;
        self.tls_lock.unlock(self.io);
        return snap;
    }

    /// Build and validate a replacement mutual-TLS context pair outside any lock.
    pub fn prepareTlsSnapshot(self: *PeerRpc, cfg: TlsConfig) !*PeerTlsSnapshot {
        return PeerTlsSnapshot.create(self.allocator, cfg);
    }

    /// Atomically install a prepared `PeerTlsSnapshot` (existing peer streams
    /// keep running uninterrupted; new dials/accepts use the new mTLS contexts).
    pub fn commitTlsSnapshot(self: *PeerRpc, next: *PeerTlsSnapshot) void {
        self.tls_lock.lockUncancelable(self.io);
        const old = self.tls_snap;
        self.tls_snap = next;
        self.tls_lock.unlock(self.io);
        if (old) |o| o.release();
    }

    pub fn hasPeer(self: *PeerRpc, node_id: t.NodeId) bool {
        self.lock.lockUncancelable(self.io);
        defer self.lock.unlock(self.io);
        return self.peers.contains(node_id);
    }

    pub fn copyPeerIds(self: *PeerRpc, a: A, out: *std.ArrayList(t.NodeId)) !void {
        self.lock.lockUncancelable(self.io);
        defer self.lock.unlock(self.io);
        var it = self.peers.keyIterator();
        while (it.next()) |k| {
            const nid = k.*;
            if (nid != 0 and nid != self.local_node and !t.has(out.items, nid)) {
                try out.append(a, nid);
            }
        }
    }

    pub fn setPeer(self: *PeerRpc, node_id: t.NodeId, address: std.Io.net.IpAddress) !void {
        return self.setPeerEndpoint(.{ .node_id = node_id, .address = address });
    }

    pub fn setPeerEndpoint(self: *PeerRpc, ep: PeerEndpoint) !void {
        if (ep.node_id == self.local_node) return;
        try ep.validate();

        var new_host: ?[:0]u8 = if (ep.host) |h| try self.allocator.dupeSentinel(u8, h, 0) else null;
        errdefer if (new_host) |h| self.allocator.free(h);
        var new_sn: ?[:0]u8 = if (ep.server_name) |sn| try self.allocator.dupeSentinel(u8, sn, 0) else null;
        errdefer if (new_sn) |sn| self.allocator.free(sn);

        var target_conn: *OutboundConn = undefined;
        {
            self.lock.lockUncancelable(self.io);
            defer self.lock.unlock(self.io);
            if (self.peers.get(ep.node_id)) |existing| {
                _ = existing.epoch.fetchAdd(1, .acq_rel);
                target_conn = existing;
            } else {
                const conn = try self.allocator.create(OutboundConn);
                errdefer self.allocator.destroy(conn);
                conn.* = .{
                    .rpc = self,
                    .node_id = ep.node_id,
                    .address = ep.address,
                    .host = new_host,
                    .port = ep.port,
                    .server_name = new_sn,
                };
                try self.peers.put(self.allocator, ep.node_id, conn);
                new_host = null;
                new_sn = null;
                return;
            }
        }

        // Update existing `OutboundConn` outside `self.lock` so `self.lock` NEVER waits on I/O!
        var detached_stream: ?std.Io.net.Stream = null;
        var detached_ssl: ?*ssl_c.SSL = null;
        var old_host: ?[:0]u8 = null;
        var old_sn: ?[:0]u8 = null;
        {
            target_conn.lock.lockUncancelable(self.io);
            defer target_conn.lock.unlock(self.io);
            old_host = target_conn.host;
            old_sn = target_conn.server_name;
            target_conn.address = ep.address;
            target_conn.host = new_host;
            target_conn.port = ep.port;
            target_conn.server_name = new_sn;
            // Bump epoch atomically under `target_conn.lock` alongside endpoint swap so
            // any concurrent `ensureConnected` that snapshotted the old endpoint sees a
            // mismatched epoch and discards its stale socket.
            _ = target_conn.epoch.fetchAdd(1, .acq_rel);
            new_host = null;
            new_sn = null;
            const d = target_conn.detachLocked();
            detached_stream = d.stream;
            detached_ssl = d.ssl;
        }
        if (old_host) |h| self.allocator.free(h);
        if (old_sn) |sn| self.allocator.free(sn);
        // Close detached old socket/SSL outside ALL locks (`[H-2]`)!
        OutboundConn.closeDetached(self.io, detached_stream, detached_ssl);
    }

    fn enterOutbound(self: *PeerRpc) bool {
        if (self.stopping.load(.acquire)) return false;
        _ = self.active_calls.fetchAdd(1, .acq_rel);
        if (self.stopping.load(.acquire)) {
            self.leaveOutbound();
            return false;
        }
        return true;
    }

    fn leaveOutbound(self: *PeerRpc) void {
        if (self.active_calls.fetchSub(1, .acq_rel) == 1) {
            self.lock.lockUncancelable(self.io);
            self.rpc_done_cond.broadcast(self.io);
            self.lock.unlock(self.io);
        }
    }

    /// Async frame delivery for `raftLoop` (`sendRaft` / `broadcastGossip`):
    /// Enqueues onto the peer's bounded async writer queue in O(1) without ever
    /// acquiring `c.lock` or executing DNS/TCP/mTLS/socket syscalls on `raftLoop`.
    fn sendAsyncFrame(self: *PeerRpc, to: t.NodeId, kind: FrameKind, payload: []const u8) void {
        if (payload.len > max_frame_bytes) return;
        self.lock.lockUncancelable(self.io);
        const conn = self.peers.get(to);
        self.lock.unlock(self.io);
        const c = conn orelse return;

        const wire_bytes = self.allocator.alloc(u8, header_bytes + payload.len) catch return;
        @memcpy(wire_bytes[0..4], wire_magic);
        wire_bytes[4] = @intFromEnum(kind);
        std.mem.writeInt(u64, wire_bytes[5..13], self.local_node, .little);
        std.mem.writeInt(u64, wire_bytes[13..21], 0, .little);
        std.mem.writeInt(u32, wire_bytes[21..25], @intCast(payload.len), .little);
        if (payload.len != 0) @memcpy(wire_bytes[header_bytes..], payload);
        c.enqueueAsync(self, kind, wire_bytes);
    }

    /// Send an async Raft message (`transport/frame.zig` encoded) to `to`.
    pub fn sendRaft(self: *PeerRpc, to: t.NodeId, msg: t.Message, sequence: u64, epoch: [16]u8) void {
        if (!self.enterOutbound()) return;
        defer self.leaveOutbound();
        const encoded = frame.encode(self.allocator, msg, sequence, epoch) catch return;
        defer self.allocator.free(encoded);
        self.sendAsyncFrame(to, .raft, encoded);
    }

    /// Non-blocking fire-and-forget read-fence hint to a shard leader (`ZS-446`).
    /// Never waits for a reply and never enters `rpc_exec` (preserving the strict
    /// acyclic executor DAG `cpu_exec -> write_exec -> rev_exec -> rpc_exec`).
    pub fn sendReadFence(self: *PeerRpc, to: t.NodeId, shard_id: u64, min_ts: hlc.Timestamp) void {
        if (!self.enterOutbound()) return;
        defer self.leaveOutbound();
        var buf: [16]u8 = undefined;
        std.mem.writeInt(u64, buf[0..8], shard_id, .little);
        std.mem.writeInt(u64, buf[8..16], min_ts, .little);
        self.sendAsyncFrame(to, .read_fence, &buf);
    }

    /// Broadcast `closed_ts` gossip to every known peer (fire-and-forget).
    pub fn broadcastGossip(self: *PeerRpc, entries: []const GossipEntry) void {
        if (entries.len == 0 or !self.enterOutbound()) return;
        defer self.leaveOutbound();
        const raw = encodeGossip(self.allocator, entries) catch return;
        defer self.allocator.free(raw);

        var targets: std.ArrayList(t.NodeId) = .empty;
        defer targets.deinit(self.allocator);
        self.lock.lockUncancelable(self.io);
        var it = self.peers.keyIterator();
        while (it.next()) |nid| targets.append(self.allocator, nid.*) catch break;
        self.lock.unlock(self.io);

        for (targets.items) |nid| {
            self.sendAsyncFrame(nid, .closed_ts_gossip, raw);
        }
    }

    /// Non-blocking pipelined handle for parallel multi-shard RPC fan-out (`ZS-263`).
    /// Must be completed via `awaitUntil` OR cancelled via `cancel` to release
    /// `PendingRpc` and `active_calls`!
    pub const AsyncCall = struct {
        req_id: u64,
        waiter: ?*PendingRpc = null,

        pub fn cancel(self: *AsyncCall, rpc: *PeerRpc) void {
            const w = self.waiter orelse return;
            self.waiter = null;
            rpc.lock.lockUncancelable(rpc.io);
            if (rpc.pending.fetchRemove(self.req_id)) |kv| {
                kv.value.release(rpc.allocator);
            }
            rpc.lock.unlock(rpc.io);
            w.release(rpc.allocator);
            rpc.leaveOutbound();
        }

        pub fn awaitUntil(self: *AsyncCall, rpc: *PeerRpc, deadline_ns: i96) ![]u8 {
            const waiter = self.waiter orelse return error.RemoteRpcFailed;
            defer self.cancel(rpc);
            waiter.lock.lockUncancelable(rpc.io);
            defer waiter.lock.unlock(rpc.io);
            defer if (waiter.started_ns != 0) {
                const end_ns = if (waiter.completed_ns != 0)
                    waiter.completed_ns
                else
                    std.Io.Clock.awake.now(rpc.io).nanoseconds;
                const elapsed_ns: u64 = if (end_ns > waiter.started_ns) @intCast(end_ns - waiter.started_ns) else 0;
                rpc.rpc_latency_hist.recordNs(elapsed_ns);
            };
            while (!waiter.done) {
                const now = std.Io.Clock.awake.now(rpc.io).nanoseconds;
                if (now >= deadline_ns) return error.DeadlineExceeded;
                const rem: i64 = @intCast(@min(deadline_ns - now, std.math.maxInt(i64)));
                waiter.cond.waitTimeout(rpc.io, &waiter.lock, .{ .duration = .{ .raw = .fromNanoseconds(rem), .clock = .awake } }) catch |err| switch (err) {
                    error.Timeout => return error.DeadlineExceeded,
                    else => return err,
                };
            }
            if (waiter.status != .ok) return waiter.status.toError();
            // Transfer ownership of `reply_bytes` to caller so `waiter.release` does not free it!
            const out = waiter.reply_bytes;
            waiter.reply_bytes = &.{};
            return out;
        }
    };

    /// Send a request frame without blocking for its reply (pair with `AsyncCall.awaitUntil`
    /// or `AsyncCall.cancel`). Enables 1-RTT parallel multi-shard RPC fan-out with 0 extra threads!
    pub fn startCall(self: *PeerRpc, to: t.NodeId, kind: FrameKind, payload: []const u8) !AsyncCall {
        if (!self.enterOutbound()) return error.PeerClosed;
        var owned_by_handle = false;
        errdefer if (!owned_by_handle) self.leaveOutbound();

        const req_id = self.next_req_id.fetchAdd(1, .monotonic);
        const waiter = try self.allocator.create(PendingRpc);
        waiter.* = .{ .target = to, .started_ns = std.Io.Clock.awake.now(self.io).nanoseconds };

        self.lock.lockUncancelable(self.io);
        if (self.stopping.load(.acquire)) {
            self.lock.unlock(self.io);
            waiter.release(self.allocator);
            return error.PeerClosed;
        }
        waiter.peer_epoch = if (self.peers.get(to)) |c| c.epoch.load(.acquire) else 0;
        waiter.retain(); // map ownership ref
        self.pending.put(self.allocator, req_id, waiter) catch |err| {
            self.lock.unlock(self.io);
            waiter.release(self.allocator); // map ref
            waiter.release(self.allocator); // caller ref
            return err;
        };
        self.lock.unlock(self.io);

        var handle = AsyncCall{ .req_id = req_id, .waiter = waiter };
        owned_by_handle = true;
        errdefer handle.cancel(self);
        try self.sendFrame(to, kind, req_id, payload);
        return handle;
    }

    /// Synchronous request-response RPC (`.forward_write`, `.shard_query`, `.shard_snapshot`).
    /// Caller owns the returned reply bytes.
    pub fn call(self: *PeerRpc, to: t.NodeId, kind: FrameKind, payload: []const u8, timeout_ns: u64) ![]u8 {
        var handle = try self.startCall(to, kind, payload);
        const deadline = std.Io.Clock.awake.now(self.io).nanoseconds + @as(i96, @intCast(timeout_ns));
        return handle.awaitUntil(self, deadline);
    }

    fn sendFrame(self: *PeerRpc, to: t.NodeId, kind: FrameKind, req_id: u64, payload: []const u8) !void {
        if (payload.len > max_frame_bytes) return error.FrameTooLarge;
        self.lock.lockUncancelable(self.io);
        const conn = self.peers.get(to);
        self.lock.unlock(self.io);
        const c = conn orelse return error.UnknownPeer;
        const conn_epoch = c.epoch.load(.acquire);

        var hdr: [header_bytes]u8 = undefined;
        @memcpy(hdr[0..4], wire_magic);
        hdr[4] = @intFromEnum(kind);
        std.mem.writeInt(u64, hdr[5..13], self.local_node, .little);
        std.mem.writeInt(u64, hdr[13..21], req_id, .little);
        std.mem.writeInt(u32, hdr[21..25], @intCast(payload.len), .little);

        // Strict lock discipline (`AGENTS.md §4`): NEVER hold `c.lock` during DNS/TCP/mTLS dial,
        // and NEVER call `failPendingForPeer` (which acquires `self.lock`) while holding `c.lock`.
        var sig_guard = SigpipeGuard.enter();
        defer sig_guard.leave();
        var send_err: ?anyerror = error.PeerSendFailed;
        var attempt: usize = 0;
        while (attempt < 2) : (attempt += 1) {
            const had_existing = c.connected.load(.acquire);
            if (!had_existing) {
                c.ensureConnected(self) catch |err| {
                    send_err = err;
                    break;
                };
            }
            var wrote_ok = false;
            var need_redial = false;
            {
                c.lock.lockUncancelable(self.io);
                defer c.lock.unlock(self.io);
                if (c.stream) |s| {
                    if (writeAllConn(s.socket.handle, c.ssl, &hdr) and (payload.len == 0 or writeAllConn(s.socket.handle, c.ssl, payload))) {
                        wrote_ok = true;
                    } else {
                        c.closeLocked(self.io);
                    }
                } else {
                    need_redial = true;
                }
            }
            if (wrote_ok) {
                send_err = null;
                break;
            }
            if (!had_existing and !need_redial) break;
        }
        if (send_err) |err| {
            self.failPendingForPeer(to, conn_epoch);
            return err;
        }
    }

    /// Immediately wake and fail all in-flight RPC waiters targeting a peer
    /// whose TCP socket disconnected or errored (drops failover from 3,300ms -> < 350ms!),
    /// scoped to `peer_epoch <= max_epoch` so a dying stale connection from before a
    /// `setPeer()` reconnect never aborts fresh RPCs on the new connection.
    fn failPendingForPeer(self: *PeerRpc, peer_id: t.NodeId, max_epoch: u64) void {
        if (peer_id == 0) return;
        while (true) {
            self.lock.lockUncancelable(self.io);
            var to_fail: [64]*PendingRpc = undefined;
            var count: usize = 0;
            var it = self.pending.valueIterator();
            while (it.next()) |wp| {
                const w = wp.*;
                if (w.target == peer_id and w.peer_epoch <= max_epoch) {
                    w.lock.lockUncancelable(self.io);
                    const already_done = w.done;
                    w.lock.unlock(self.io);
                    if (!already_done) {
                        w.retain();
                        to_fail[count] = w;
                        count += 1;
                        if (count == to_fail.len) break;
                    }
                }
            }
            self.lock.unlock(self.io);
            if (count == 0) return;
            for (to_fail[0..count]) |w| {
                const fail_ns = std.Io.Clock.awake.now(self.io).nanoseconds;
                w.lock.lockUncancelable(self.io);
                if (!w.done) {
                    w.status = .failed;
                    w.completed_ns = fail_ns;
                    w.done = true;
                    w.cond.broadcast(self.io);
                }
                w.lock.unlock(self.io);
                w.release(self.allocator);
            }
            if (count < to_fail.len) return;
        }
    }

    fn acceptLoop(self: *PeerRpc) void {
        // Bounded exponential backoff (`1ms..50ms`) on transient `accept()` errors
        // prevents 100% CPU spin under `EMFILE`/transient socket errors (`ZS-372`).
        var err_backoff_ms: i64 = 1;
        while (!self.stopping.load(.acquire)) {
            const stream = self.listener.accept(self.io) catch {
                if (self.stopping.load(.acquire)) return;
                self.io.sleep(.fromMilliseconds(err_backoff_ms), .awake) catch {};
                err_backoff_ms = @min(err_backoff_ms * 2, 50);
                continue;
            };
            err_backoff_ms = 1;
            if (self.stopping.load(.acquire)) {
                stream.close(self.io);
                return;
            }
            // Reap finished readers OUTSIDE `self.lock` BEFORE checking inbound budget
            // so `th.join()` NEVER runs under `self.lock` (`[C-1]`, `[H-5]`)!
            self.reapFinishedReaders();

            const rctx = self.allocator.create(ReaderCtx) catch {
                stream.close(self.io);
                continue;
            };
            rctx.* = .{ .rpc = self, .stream = stream, .fd = stream.socket.handle };

            self.lock.lockUncancelable(self.io);
            if (self.readers.items.len >= self.max_inbound_connections) {
                self.lock.unlock(self.io);
                stream.close(self.io);
                self.allocator.destroy(rctx);
                continue;
            }
            self.readers.ensureUnusedCapacity(self.allocator, 1) catch {
                self.lock.unlock(self.io);
                stream.close(self.io);
                self.allocator.destroy(rctx);
                continue;
            };
            rctx.thread = std.Thread.spawn(.{}, readerLoop, .{rctx}) catch {
                self.lock.unlock(self.io);
                stream.close(self.io);
                self.allocator.destroy(rctx);
                continue;
            };
            self.readers.appendAssumeCapacity(rctx);
            self.lock.unlock(self.io);
        }
    }

    /// Reap finished reader threads cleanly OUTSIDE `self.lock` (eliminates `[C-1]`
    /// AB-BA deadlock between `acceptLoop` joining and `readerLoop.failPendingForPeer`)!
    fn reapFinishedReaders(self: *PeerRpc) void {
        while (true) {
            var batch: [32]*ReaderCtx = undefined;
            var count: usize = 0;
            self.lock.lockUncancelable(self.io);
            var i: usize = 0;
            while (i < self.readers.items.len and count < batch.len) {
                if (self.readers.items[i].done.load(.acquire)) {
                    batch[count] = self.readers.swapRemove(i);
                    count += 1;
                } else {
                    i += 1;
                }
            }
            self.lock.unlock(self.io);
            if (count == 0) return;
            for (batch[0..count]) |rctx| {
                if (rctx.thread) |th| th.join();
                self.allocator.destroy(rctx);
            }
            if (count < batch.len) return;
        }
    }

    fn readerLoop(rctx: *ReaderCtx) void {
        const self = rctx.rpc;
        // On Linux, block SIGPIPE on this dedicated reader thread (matches `reactor.zig:457-460`)
        // so OpenSSL `SSL_do_handshake` / `SSL_read_ex` can never terminate the process (`[C-2]`)!
        if (comptime builtin.os.tag == .linux) {
            var blocked = std.posix.sigemptyset();
            std.posix.sigaddset(&blocked, .PIPE);
            var prev: std.posix.sigset_t = undefined;
            _ = std.c.pthread_sigmask(@intCast(std.posix.SIG.BLOCK), &blocked, &prev);
        }
        var ssl: ?*ssl_c.SSL = null;
        defer {
            const peer = rctx.remote_node.load(.acquire);
            // Never call blocking `SSL_shutdown` on teardown (`[H-2]`).
            if (ssl) |s| ssl_c.SSL_free(s);
            // Clear `rctx.fd = -1` under `rctx.fd_lock` BEFORE closing fd so `destroy()`
            // can never call `shutdown()` on an OS-recycled fd (`[H-4]`)!
            rctx.fd_lock.lockUncancelable(self.io);
            rctx.fd = -1;
            rctx.stream.close(self.io);
            rctx.fd_lock.unlock(self.io);
            // Peer disconnected / crashed: wake any RPC waiters from this or earlier epochs,
            // UNLESS another live `ReaderCtx` for the same `peer` is already active (e.g.
            // reconnected peer stream racing ahead of stale reader teardown, `S09#3`).
            if (peer != 0) {
                self.lock.lockUncancelable(self.io);
                var has_other_active = false;
                for (self.readers.items) |other| {
                    if (other != rctx and !other.done.load(.acquire) and other.remote_node.load(.acquire) == peer) {
                        has_other_active = true;
                        break;
                    }
                }
                self.lock.unlock(self.io);
                if (!has_other_active) {
                    self.failPendingForPeer(peer, rctx.peer_epoch);
                }
            }
            // Publish `done = true` as the VERY LAST action AFTER `failPendingForPeer`
            // so `reapFinishedReaders` NEVER deadlocks on `self.lock` (`[C-1]`)!
            rctx.done.store(true, .release);
        }
        const fd = rctx.stream.socket.handle;
        configurePeerSocket(fd, 0, 0);

        // Enforce a TRUE monotonic total deadline across mTLS handshake + `auth_token`
        // using nonblocking `poll()` (Slowloris-proof `[H-5]`)!
        const hs_deadline = std.Io.Clock.awake.now(self.io).nanoseconds + @as(i96, @intCast(self.handshake_timeout_ns));
        {
            const tls_snap = self.retainTlsSnap();
            defer if (tls_snap) |s| s.release();
            if (tls_snap != null or self.auth_token != null) {
                setNonblocking(fd, true) catch return;
                if (tls_snap) |snap| {
                    ssl = acceptMutualTlsDeadline(snap.server_ctx, fd, self.io, hs_deadline, &self.stopping) catch return;
                }
                if (self.auth_token) |expected_tok| {
                    var auth_hdr: [auth_bytes]u8 = undefined;
                    if (!readAllWithDeadline(fd, ssl, &auth_hdr, self.io, hs_deadline, &self.stopping)) return;
                    if (!std.mem.eql(u8, auth_hdr[0..4], auth_magic)) return;
                    if (!std.crypto.timing_safe.eql([32]u8, auth_hdr[4..36].*, expected_tok)) return;
                }
                setNonblocking(fd, false) catch return;
            }
        }
        // Steady-state persistent connection (no idle read timeout; `destroy()` shuts down fd).
        configurePeerSocket(fd, 0, 0);
        var hdr: [header_bytes]u8 = undefined;
        while (!self.stopping.load(.acquire)) {
            if (!readAllConn(fd, ssl, &hdr, &self.stopping)) return;
            if (!std.mem.eql(u8, hdr[0..4], wire_magic)) return;
            const kind = std.enums.fromInt(FrameKind, hdr[4]) orelse return;
            const sender = std.mem.readInt(u64, hdr[5..13], .little);
            const req_id = std.mem.readInt(u64, hdr[13..21], .little);
            const len = std.mem.readInt(u32, hdr[21..25], .little);
            // Validate frame length BEFORE recording `remote_node` so a corrupt/oversized
            // frame cannot hijack peer teardown notifications (`S09#3`).
            if (len > max_frame_bytes) return;
            if (sender != 0 and rctx.remote_node.load(.monotonic) == 0) {
                self.lock.lockUncancelable(self.io);
                rctx.peer_epoch = if (self.peers.get(sender)) |c| c.epoch.load(.acquire) else 0;
                self.lock.unlock(self.io);
                rctx.remote_node.store(sender, .release);
            }

            const payload = self.allocator.alloc(u8, len) catch return;
            defer self.allocator.free(payload);
            if (len != 0 and !readAllConn(fd, ssl, payload, &self.stopping)) return;

            self.dispatchInbound(rctx, kind, sender, req_id, payload);
        }
    }

    fn dispatchInbound(self: *PeerRpc, rctx: *ReaderCtx, kind: FrameKind, sender: t.NodeId, req_id: u64, payload: []const u8) void {
        switch (kind) {
            .raft => self.handler.on_raft(self.handler.context, sender, payload),
            .closed_ts_gossip => {
                const entries = decodeGossip(self.allocator, payload) catch return;
                defer self.allocator.free(entries);
                self.handler.on_gossip(self.handler.context, sender, entries);
            },
            .read_fence => {
                if (payload.len == 16) {
                    if (self.handler.on_read_fence) |cb| {
                        const sid = std.mem.readInt(u64, payload[0..8], .little);
                        const min_ts = std.mem.readInt(u64, payload[8..16], .little);
                        cb(self.handler.context, sid, min_ts);
                    }
                }
            },
            .forward_write => self.handleSyncRpc(sender, req_id, .forward_write_reply, self.handler.on_forward_write, payload),
            .shard_query => self.handleSyncRpc(sender, req_id, .shard_query_reply, self.handler.on_shard_query, payload),
            .shard_snapshot => self.handleSyncRpc(sender, req_id, .shard_snapshot_reply, self.handler.on_shard_snapshot, payload),
            .forward_write_reply, .shard_query_reply, .shard_snapshot_reply => {
                const ep = self.completePending(req_id, payload);
                if (ep > rctx.peer_epoch) rctx.peer_epoch = ep;
            },
        }
    }

    const SyncRpcJob = struct {
        rpc: *PeerRpc,
        sender: t.NodeId,
        req_id: u64,
        reply_kind: FrameKind,
        cb: *const fn (ctx: *anyopaque, a: A, from: t.NodeId, payload: []const u8) anyerror![]u8,
        payload: []u8,
        work_node: executor.Node = undefined,

        fn runExec(ptr: *anyopaque) void {
            const job: *SyncRpcJob = @ptrCast(@alignCast(ptr));
            run(job);
        }

        fn run(job: *SyncRpcJob) void {
            const self = job.rpc;
            defer {
                self.allocator.free(job.payload);
                self.allocator.destroy(job);
                if (self.active_rpcs.fetchSub(1, .acq_rel) == 1) {
                    self.lock.lockUncancelable(self.io);
                    self.rpc_done_cond.broadcast(self.io);
                    self.lock.unlock(self.io);
                }
            }
            if (self.stopping.load(.acquire)) {
                const err_flag = [_]u8{0};
                self.sendFrame(job.sender, job.reply_kind, job.req_id, &err_flag) catch {};
                return;
            }
            if (job.cb(self.handler.context, self.allocator, job.sender, job.payload)) |reply| {
                defer self.allocator.free(reply);
                const framed = self.allocator.alloc(u8, 1 + reply.len) catch {
                    const err_flag = [_]u8{@intFromEnum(RpcStatus.failed)};
                    self.sendFrame(job.sender, job.reply_kind, job.req_id, &err_flag) catch {};
                    return;
                };
                defer self.allocator.free(framed);
                framed[0] = 1; // ok
                @memcpy(framed[1..], reply);
                self.sendFrame(job.sender, job.reply_kind, job.req_id, framed) catch {};
            } else |err| {
                const err_flag = [_]u8{@intFromEnum(RpcStatus.fromError(err))};
                self.sendFrame(job.sender, job.reply_kind, job.req_id, &err_flag) catch {};
            }
        }
    };

    /// Leaf `.forward_write` payloads (`shard_id == 0` Meta-Raft commands, plus
    /// `BRSHDREV`, `BRSHDFRZ`, `BRSHDBAR`, `BRSHDPRG`) never wait on `rev_exec`
    /// (`waitRemoteDrain`/`waitOriginDrain`) and stay on leaf-only `self.exec`
    /// (`rpc_exec`) to preserve a strict acyclic DAG
    /// (`cpu_exec -> write_exec -> rev_exec -> rpc_exec`). Client mutations
    /// (`BRSHD001`, `BRSHDSCH`) run on `self.write_exec` so quorum waits never
    /// starve `.shard_query` or `BRSHDREV`.
    fn isLeafForwardWrite(payload: []const u8) bool {
        if (payload.len >= 8 and std.mem.readInt(u64, payload[0..8], .little) == 0) return true;
        if (payload.len < 20) return false;
        const magic = payload[12..20];
        return std.mem.eql(u8, magic, "BRSHDREV") or
            std.mem.eql(u8, magic, "BRSHDFRZ") or
            std.mem.eql(u8, magic, "BRSHDBAR") or
            std.mem.eql(u8, magic, "BRSHDPRG");
    }

    /// Non-leaf `.shard_snapshot` RPCs that wait on `rev_exec` (`DRAIN`, `BKDR`,
    /// `.quiesced` `SNOP`) or perform outbound peer RPCs (`COLM`, `MUNM`, `KRSY`,
    /// and legacy snapshot-less `SCHR`/`UNMT`) run on `self.write_exec`, keeping
    /// `self.exec` (`rpc_exec`) strictly leaf-only for an acyclic executor DAG
    /// (`cpu_exec -> write_exec -> rev_exec -> rpc_exec`).
    fn isNonLeafShardSnapshot(payload: []const u8) bool {
        if (payload.len < 4) return false;
        const tag = payload[0..4];
        if (payload.len >= 6 and std.mem.eql(u8, tag, "COLM")) return true;
        if (payload.len == 5 and std.mem.eql(u8, payload, "DRAIN")) return true;
        if (std.mem.eql(u8, tag, "BKDR")) return true;
        // `SNOP` with `PullMode.quiesced == 2` waits on `rev_exec` (`quiesceLocalShardForPull`),
        // whereas `.shard == 0` and `.leader_fenced == 1` are pure leaves callable by `rev_exec`.
        if (payload.len >= 5 and std.mem.eql(u8, tag, "SNOP") and payload[4] == 2) return true;
        if (payload.len == 4 and (std.mem.eql(u8, tag, "MUNM") or std.mem.eql(u8, tag, "KRSY"))) return true;
        if (std.mem.eql(u8, tag, "SCHR")) {
            if (payload.len < 8) return true;
            const n_closed = std.mem.readInt(u32, payload[4..8], .little);
            const seeds_end = std.math.add(usize, 8, std.math.mul(usize, n_closed, 16) catch return true) catch return true;
            // Inline `MetaState` snapshot present -> pure leaf on `rpc_exec` (zero `"MPUL"` RPC).
            return payload.len <= seeds_end;
        }
        if (std.mem.eql(u8, tag, "UNMT")) {
            // Legacy 12-byte `"UNMT"[sid]` calls `"MPUL"` -> `write_exec`;
            // inline `"UNMT"[sid][meta_snap]` is a pure leaf on `rpc_exec`.
            return payload.len == 12;
        }
        return false;
    }

    fn handleSyncRpc(
        self: *PeerRpc,
        sender: t.NodeId,
        req_id: u64,
        reply_kind: FrameKind,
        cb: *const fn (ctx: *anyopaque, a: A, from: t.NodeId, payload: []const u8) anyerror![]u8,
        payload: []const u8,
    ) void {
        if (self.stopping.load(.acquire)) {
            const err_flag = [_]u8{0};
            self.sendFrame(sender, reply_kind, req_id, &err_flag) catch {};
            return;
        }
        const job = self.allocator.create(SyncRpcJob) catch {
            const err_flag = [_]u8{0};
            self.sendFrame(sender, reply_kind, req_id, &err_flag) catch {};
            return;
        };
        const owned = self.allocator.dupe(u8, payload) catch {
            self.allocator.destroy(job);
            const err_flag = [_]u8{0};
            self.sendFrame(sender, reply_kind, req_id, &err_flag) catch {};
            return;
        };
        job.* = .{
            .rpc = self,
            .sender = sender,
            .req_id = req_id,
            .reply_kind = reply_kind,
            .cb = cb,
            .payload = owned,
            .work_node = .{ .context = job, .run = SyncRpcJob.runExec },
        };
        const cur_active = self.active_rpcs.fetchAdd(1, .acq_rel);
        const use_write_exec = (reply_kind == .forward_write_reply and !isLeafForwardWrite(payload)) or
            (reply_kind == .shard_snapshot_reply and isNonLeafShardSnapshot(payload));
        const chosen_exec = if (use_write_exec)
            (self.write_exec orelse self.exec)
        else
            self.exec;
        if (chosen_exec) |ex| {
            var wn: ?*executor.Node = &job.work_node;
            ex.submit(&wn, .data) catch {
                self.allocator.free(owned);
                self.allocator.destroy(job);
                if (self.active_rpcs.fetchSub(1, .acq_rel) == 1) {
                    self.lock.lockUncancelable(self.io);
                    self.rpc_done_cond.broadcast(self.io);
                    self.lock.unlock(self.io);
                }
                const err_flag = [_]u8{0};
                self.sendFrame(sender, reply_kind, req_id, &err_flag) catch {};
            };
            return;
        }
        // Fallback for standalone unit tests without an executor (bounded <= 64).
        if (cur_active >= 64) {
            self.allocator.free(owned);
            self.allocator.destroy(job);
            if (self.active_rpcs.fetchSub(1, .acq_rel) == 1) {
                self.lock.lockUncancelable(self.io);
                self.rpc_done_cond.broadcast(self.io);
                self.lock.unlock(self.io);
            }
            const err_flag = [_]u8{0};
            self.sendFrame(sender, reply_kind, req_id, &err_flag) catch {};
            return;
        }
        const th = std.Thread.spawn(.{}, SyncRpcJob.run, .{job}) catch {
            self.allocator.free(owned);
            self.allocator.destroy(job);
            if (self.active_rpcs.fetchSub(1, .acq_rel) == 1) {
                self.lock.lockUncancelable(self.io);
                self.rpc_done_cond.broadcast(self.io);
                self.lock.unlock(self.io);
            }
            const err_flag = [_]u8{0};
            self.sendFrame(sender, reply_kind, req_id, &err_flag) catch {};
            return;
        };
        th.detach();
    }

    fn completePending(self: *PeerRpc, req_id: u64, payload: []const u8) u64 {
        self.lock.lockUncancelable(self.io);
        const w = if (self.pending.get(req_id)) |waiter| blk: {
            waiter.retain();
            break :blk waiter;
        } else null;
        self.lock.unlock(self.io);
        const waiter = w orelse return 0;
        defer waiter.release(self.allocator);
        const ep = waiter.peer_epoch;

        const arrival_ns = std.Io.Clock.awake.now(self.io).nanoseconds;
        waiter.lock.lockUncancelable(self.io);
        defer waiter.lock.unlock(self.io);
        if (waiter.done) return ep;
        if (payload.len >= 1 and payload[0] == @intFromEnum(RpcStatus.ok)) {
            if (self.allocator.dupe(u8, payload[1..])) |duped| {
                waiter.reply_bytes = duped;
                waiter.status = .ok;
            } else |_| {
                waiter.status = .failed;
            }
        } else {
            waiter.status = if (payload.len >= 1)
                (std.enums.fromInt(RpcStatus, payload[0]) orelse .failed)
            else
                .failed;
            if (waiter.status == .ok) waiter.status = .failed;
        }
        waiter.completed_ns = arrival_ns;
        waiter.done = true;
        waiter.cond.broadcast(self.io);
        return ep;
    }
};

fn rejectPasswordPrompt(_: [*]u8, _: c_int, _: c_int, _: ?*anyopaque) callconv(.c) c_int {
    return 0;
}

fn buildMutualTlsContexts(a: A, cfg: TlsConfig) !struct { server: *ssl_c.SSL_CTX, client: *ssl_c.SSL_CTX } {
    if (cfg.certificate_bytes == 0 or cfg.certificate_bytes > std.math.maxInt(c_long)) return error.InvalidTlsLimits;
    if (cfg.certificate.len == 0 or cfg.private_key.len == 0 or cfg.ca_certificate.len == 0) return error.TlsConfigurationFailed;
    const version = ssl_c.OpenSSL_version_num();
    if (version < 0x30000000 or version >= 0x40000000) return error.UnsupportedTlsLibrary;

    if (std.mem.indexOfScalar(u8, cfg.certificate, 0) != null or
        std.mem.indexOfScalar(u8, cfg.private_key, 0) != null or
        std.mem.indexOfScalar(u8, cfg.ca_certificate, 0) != null) return error.TlsConfigurationFailed;

    const cert_z = try a.dupeSentinel(u8, cfg.certificate, 0);
    defer a.free(cert_z);
    const key_z = try a.dupeSentinel(u8, cfg.private_key, 0);
    defer a.free(key_z);
    const ca_z = try a.dupeSentinel(u8, cfg.ca_certificate, 0);
    defer a.free(ca_z);

    ssl_c.ERR_clear_error();
    const server_ctx = ssl_c.SSL_CTX_new(ssl_c.TLS_server_method()) orelse return error.TlsContextFailed;
    errdefer ssl_c.SSL_CTX_free(server_ctx);
    if (ssl_c.SSL_CTX_ctrl(server_ctx, ssl_c.SSL_CTRL_SET_MIN_PROTO_VERSION, ssl_c.TLS1_2_VERSION, null) != 1) return error.TlsConfigurationFailed;
    _ = ssl_c.SSL_CTX_ctrl(server_ctx, ssl_c.SSL_CTRL_SET_MAX_CERT_LIST, @intCast(cfg.certificate_bytes), null);
    ssl_c.SSL_CTX_set_default_passwd_cb(server_ctx, rejectPasswordPrompt);
    if (ssl_c.SSL_CTX_use_certificate_chain_file(server_ctx, cert_z) != 1 or
        ssl_c.SSL_CTX_use_PrivateKey_file(server_ctx, key_z, ssl_c.SSL_FILETYPE_PEM) != 1 or
        ssl_c.SSL_CTX_check_private_key(server_ctx) != 1) return error.TlsCertificateFailed;
    if (ssl_c.SSL_CTX_load_verify_locations(server_ctx, ca_z, null) != 1) return error.TlsTrustFailed;
    // Strict mutual TLS: require every connecting peer to present a valid certificate signed by `ca_certificate`!
    ssl_c.SSL_CTX_set_verify(server_ctx, ssl_c.SSL_VERIFY_PEER | ssl_c.SSL_VERIFY_FAIL_IF_NO_PEER_CERT, null);

    ssl_c.ERR_clear_error();
    const client_ctx = ssl_c.SSL_CTX_new(ssl_c.TLS_client_method()) orelse return error.TlsContextFailed;
    errdefer ssl_c.SSL_CTX_free(client_ctx);
    if (ssl_c.SSL_CTX_ctrl(client_ctx, ssl_c.SSL_CTRL_SET_MIN_PROTO_VERSION, ssl_c.TLS1_2_VERSION, null) != 1) return error.TlsConfigurationFailed;
    _ = ssl_c.SSL_CTX_ctrl(client_ctx, ssl_c.SSL_CTRL_SET_MAX_CERT_LIST, @intCast(cfg.certificate_bytes), null);
    ssl_c.SSL_CTX_set_default_passwd_cb(client_ctx, rejectPasswordPrompt);
    if (ssl_c.SSL_CTX_use_certificate_chain_file(client_ctx, cert_z) != 1 or
        ssl_c.SSL_CTX_use_PrivateKey_file(client_ctx, key_z, ssl_c.SSL_FILETYPE_PEM) != 1 or
        ssl_c.SSL_CTX_check_private_key(client_ctx) != 1) return error.TlsCertificateFailed;
    if (ssl_c.SSL_CTX_load_verify_locations(client_ctx, ca_z, null) != 1) return error.TlsTrustFailed;
    ssl_c.SSL_CTX_set_verify(client_ctx, ssl_c.SSL_VERIFY_PEER, null);

    return .{ .server = server_ctx, .client = client_ctx };
}

fn formatIpZ(addr: std.Io.net.IpAddress, buf: *[64]u8) [:0]const u8 {
    const s = switch (addr) {
        .ip4 => |v4| std.fmt.bufPrint(buf[0..63], "{d}.{d}.{d}.{d}", .{
            v4.bytes[0], v4.bytes[1], v4.bytes[2], v4.bytes[3],
        }) catch unreachable,
        .ip6 => |v6| std.fmt.bufPrint(buf[0..63], "{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}", .{
            v6.bytes[0],  v6.bytes[1],  v6.bytes[2],  v6.bytes[3],
            v6.bytes[4],  v6.bytes[5],  v6.bytes[6],  v6.bytes[7],
            v6.bytes[8],  v6.bytes[9],  v6.bytes[10], v6.bytes[11],
            v6.bytes[12], v6.bytes[13], v6.bytes[14], v6.bytes[15],
        }) catch unreachable,
    };
    buf[s.len] = 0;
    return buf[0..s.len :0];
}

const SigpipeGuard = struct {
    prev: std.posix.sigset_t = undefined,
    active: bool = false,

    /// On Linux, OpenSSL's `SSL_set_fd` socket BIO does not pass `MSG_NOSIGNAL`.
    /// Temporarily block `SIGPIPE` on the calling thread, drain any thread-directed
    /// pending `SIGPIPE` via zero-timeout `rt_sigtimedwait` on exit, and restore the
    /// exact previous mask without mutating process-wide signal dispositions (`[C-2]`)!
    fn enter() SigpipeGuard {
        if (comptime builtin.os.tag != .linux) return .{};
        var mask = std.posix.sigemptyset();
        std.posix.sigaddset(&mask, .PIPE);
        var prev: std.posix.sigset_t = undefined;
        if (std.c.pthread_sigmask(@intCast(std.posix.SIG.BLOCK), &mask, &prev) != 0) return .{};
        return .{ .prev = prev, .active = !std.posix.sigismember(&prev, .PIPE) };
    }

    fn leave(self: *SigpipeGuard) void {
        if (comptime builtin.os.tag != .linux) return;
        if (!self.active) return;
        const c_linux = struct {
            extern "c" fn sigtimedwait(set: *const std.posix.sigset_t, info: ?*anyopaque, timeout: *const std.c.timespec) c_int;
        };
        var mask = std.posix.sigemptyset();
        std.posix.sigaddset(&mask, .PIPE);
        const zero = std.c.timespec{ .sec = 0, .nsec = 0 };
        while (true) {
            const rc = c_linux.sigtimedwait(&mask, null, &zero);
            if (rc < 0 and std.posix.errno(rc) == .INTR) continue;
            break;
        }
        var ignored: std.posix.sigset_t = undefined;
        _ = std.c.pthread_sigmask(@intCast(std.posix.SIG.SETMASK), &self.prev, &ignored);
        self.active = false;
    }
};

pub fn setNonblocking(fd: std.posix.fd_t, enabled: bool) !void {
    const flags = while (true) {
        const n = std.c.fcntl(fd, std.c.F.GETFL);
        if (n >= 0) break n;
        if (std.posix.errno(n) != .INTR) return error.SocketFlagsFailed;
    };
    const nonblock_bit: c_int = @bitCast(std.c.O{ .NONBLOCK = true });
    const next_flags: c_int = if (enabled) (flags | nonblock_bit) else (flags & ~nonblock_bit);
    while (std.c.fcntl(fd, std.c.F.SETFL, next_flags) < 0) {
        if (std.posix.errno(-1) != .INTR) return error.SocketFlagsFailed;
    }
}

fn pollFdUntil(fd: std.posix.fd_t, events: i16, io: std.Io, deadline_ns: i96, stopping: *const std.atomic.Value(bool)) bool {
    while (!stopping.load(.acquire)) {
        const now = std.Io.Clock.awake.now(io).nanoseconds;
        if (now >= deadline_ns) return false;
        const rem_ns = deadline_ns - now;
        // Poll in bounded <= 200ms slices so `stopping` is noticed promptly even if shutdown races.
        const slice_ms: c_int = @intCast(@max(@min(@divTrunc(rem_ns + std.time.ns_per_ms - 1, std.time.ns_per_ms), 200), 1));
        var pfd = [1]std.posix.pollfd{.{ .fd = fd, .events = events, .revents = 0 }};
        const rc = std.c.poll(&pfd, 1, slice_ms);
        if (rc > 0) return true;
        if (rc == 0) continue;
        if (std.posix.errno(-1) == .INTR) continue;
        return false;
    }
    return false;
}

fn dialMutualTlsDeadline(
    client_ctx: *ssl_c.SSL_CTX,
    fd: std.posix.fd_t,
    peer_addr: std.Io.net.IpAddress,
    server_name: ?[:0]const u8,
    io: std.Io,
    deadline_ns: i96,
    stopping: *const std.atomic.Value(bool),
) !*ssl_c.SSL {
    ssl_c.ERR_clear_error();
    const ssl = ssl_c.SSL_new(client_ctx) orelse return error.PeerTlsHandshakeFailed;
    errdefer ssl_c.SSL_free(ssl);
    if (ssl_c.SSL_set_fd(ssl, fd) != 1) return error.PeerTlsHandshakeFailed;

    // Enforce strict SAN verification (configured `server_name` OR exact peer IP SAN!).
    if (server_name) |sn| {
        if (std.Io.net.IpAddress.parse(sn, 0)) |_| {
            if (ssl_c.X509_VERIFY_PARAM_set1_ip_asc(ssl_c.SSL_get0_param(ssl), sn) != 1) return error.PeerTlsHandshakeFailed;
        } else |_| {
            if (ssl_c.SSL_set1_host(ssl, sn) != 1 or
                ssl_c.SSL_ctrl(ssl, ssl_c.SSL_CTRL_SET_TLSEXT_HOSTNAME, ssl_c.TLSEXT_NAMETYPE_host_name, @ptrCast(@constCast(sn.ptr))) != 1)
                return error.PeerTlsHandshakeFailed;
        }
    } else {
        var ip_buf: [64]u8 = undefined;
        const ip_z = formatIpZ(peer_addr, &ip_buf);
        if (ssl_c.X509_VERIFY_PARAM_set1_ip_asc(ssl_c.SSL_get0_param(ssl), ip_z) != 1) return error.PeerTlsHandshakeFailed;
    }

    ssl_c.SSL_set_connect_state(ssl);
    if (!doHandshakeDeadline(ssl, fd, io, deadline_ns, stopping)) return error.PeerTlsHandshakeFailed;
    return ssl;
}

fn acceptMutualTlsDeadline(
    server_ctx: *ssl_c.SSL_CTX,
    fd: std.posix.fd_t,
    io: std.Io,
    deadline_ns: i96,
    stopping: *const std.atomic.Value(bool),
) !*ssl_c.SSL {
    ssl_c.ERR_clear_error();
    const ssl = ssl_c.SSL_new(server_ctx) orelse return error.PeerTlsHandshakeFailed;
    errdefer ssl_c.SSL_free(ssl);
    if (ssl_c.SSL_set_fd(ssl, fd) != 1) return error.PeerTlsHandshakeFailed;
    ssl_c.SSL_set_accept_state(ssl);
    if (!doHandshakeDeadline(ssl, fd, io, deadline_ns, stopping)) return error.PeerTlsHandshakeFailed;
    return ssl;
}

pub fn doHandshakeDeadline(ssl: *ssl_c.SSL, fd: std.posix.fd_t, io: std.Io, deadline_ns: i96, stopping: *const std.atomic.Value(bool)) bool {
    while (!stopping.load(.acquire)) {
        if (std.Io.Clock.awake.now(io).nanoseconds >= deadline_ns) return false;
        std.c._errno().* = 0;
        ssl_c.ERR_clear_error();
        const rc = ssl_c.SSL_do_handshake(ssl);
        if (rc == 1) return true;
        const code = ssl_c.SSL_get_error(ssl, rc);
        switch (code) {
            ssl_c.SSL_ERROR_WANT_READ => if (!pollFdUntil(fd, std.posix.POLL.IN, io, deadline_ns, stopping)) return false,
            ssl_c.SSL_ERROR_WANT_WRITE => if (!pollFdUntil(fd, std.posix.POLL.OUT, io, deadline_ns, stopping)) return false,
            ssl_c.SSL_ERROR_SYSCALL => if (std.posix.errno(-1) != .INTR) return false,
            else => return false,
        }
    }
    return false;
}

pub fn readAllWithDeadline(
    fd: std.posix.fd_t,
    ssl_opt: ?*ssl_c.SSL,
    buf: []u8,
    io: std.Io,
    deadline_ns: i96,
    stopping: *const std.atomic.Value(bool),
) bool {
    var off: usize = 0;
    while (off < buf.len) {
        if (stopping.load(.acquire)) return false;
        if (std.Io.Clock.awake.now(io).nanoseconds >= deadline_ns) return false;
        if (ssl_opt) |ssl| {
            std.c._errno().* = 0;
            ssl_c.ERR_clear_error();
            var got: usize = 0;
            const rc = ssl_c.SSL_read_ex(ssl, buf.ptr + off, buf.len - off, &got);
            if (rc == 1) {
                if (got == 0) return false;
                off += got;
                continue;
            }
            const code = ssl_c.SSL_get_error(ssl, rc);
            switch (code) {
                ssl_c.SSL_ERROR_WANT_READ => if (!pollFdUntil(fd, std.posix.POLL.IN, io, deadline_ns, stopping)) return false,
                ssl_c.SSL_ERROR_WANT_WRITE => if (!pollFdUntil(fd, std.posix.POLL.OUT, io, deadline_ns, stopping)) return false,
                ssl_c.SSL_ERROR_SYSCALL => if (std.posix.errno(-1) != .INTR) return false,
                else => return false,
            }
        } else {
            const rc = std.c.read(fd, buf.ptr + off, buf.len - off);
            if (rc > 0) {
                off += @intCast(rc);
            } else if (rc < 0) {
                const e = std.posix.errno(rc);
                if (e == .INTR) continue;
                if (e == .AGAIN) {
                    if (!pollFdUntil(fd, std.posix.POLL.IN, io, deadline_ns, stopping)) return false;
                    continue;
                }
                return false;
            } else {
                return false;
            }
        }
    }
    return true;
}

fn isOpenSslEintr(code: c_int) bool {
    // OpenSSL 3's `BIO_sock_non_fatal_error(EINTR)` maps interrupted blocking
    // syscalls to `SSL_ERROR_WANT_READ`/`SSL_ERROR_WANT_WRITE` (not only `SYSCALL`).
    // Checking `errno == .INTR` retries signal interrupts (e.g. `SIGUSR1`) while
    // failing promptly on real `EAGAIN`/`EWOULDBLOCK` timeouts (`[H-3]`).
    return (code == ssl_c.SSL_ERROR_WANT_READ or
        code == ssl_c.SSL_ERROR_WANT_WRITE or
        code == ssl_c.SSL_ERROR_SYSCALL) and std.posix.errno(-1) == .INTR;
}

fn connectWithDeadline(
    address: std.Io.net.IpAddress,
    io: std.Io,
    deadline_ns: i96,
    stopping: *const std.atomic.Value(bool),
) !std.Io.net.Stream {
    const fd = try sockets.connect(address);
    errdefer _ = std.c.close(fd);
    if (!pollFdUntil(fd, std.posix.POLL.OUT, io, deadline_ns, stopping)) {
        return error.ConnectionTimedOut;
    }
    try sockets.connected(fd);
    try setNonblocking(fd, false);
    return .{ .socket = .{ .handle = fd, .address = address } };
}

pub fn configurePeerSocket(fd: std.posix.fd_t, snd_timeout_ms: u64, rcv_timeout_ms: u64) void {
    const one: c_int = 1;
    _ = std.c.setsockopt(fd, std.posix.IPPROTO.TCP, std.posix.TCP.NODELAY, &one, @sizeOf(c_int));
    if (comptime builtin.os.tag.isDarwin()) {
        _ = std.c.setsockopt(fd, std.posix.SOL.SOCKET, std.posix.SO.NOSIGPIPE, &one, @sizeOf(c_int));
    }
    const snd_tv = std.posix.timeval{
        .sec = @intCast(snd_timeout_ms / 1000),
        .usec = @intCast((snd_timeout_ms % 1000) * 1000),
    };
    _ = std.c.setsockopt(fd, std.posix.SOL.SOCKET, std.posix.SO.SNDTIMEO, &snd_tv, @sizeOf(std.posix.timeval));
    const rcv_tv = std.posix.timeval{
        .sec = @intCast(rcv_timeout_ms / 1000),
        .usec = @intCast((rcv_timeout_ms % 1000) * 1000),
    };
    _ = std.c.setsockopt(fd, std.posix.SOL.SOCKET, std.posix.SO.RCVTIMEO, &rcv_tv, @sizeOf(std.posix.timeval));
}

fn writeAllConn(fd: std.posix.fd_t, ssl_opt: ?*ssl_c.SSL, data: []const u8) bool {
    if (ssl_opt) |ssl| {
        var off: usize = 0;
        while (off < data.len) {
            std.c._errno().* = 0;
            ssl_c.ERR_clear_error();
            var sent: usize = 0;
            const rc = ssl_c.SSL_write_ex(ssl, data.ptr + off, data.len - off, &sent);
            if (rc == 1) {
                off += sent;
                continue;
            }
            if (isOpenSslEintr(ssl_c.SSL_get_error(ssl, rc))) continue;
            return false;
        }
        return true;
    }
    return writeAllFd(fd, data);
}

fn readAllConn(fd: std.posix.fd_t, ssl_opt: ?*ssl_c.SSL, buf: []u8, stopping: *const std.atomic.Value(bool)) bool {
    if (ssl_opt) |ssl| {
        var off: usize = 0;
        while (off < buf.len) {
            if (stopping.load(.acquire)) return false;
            std.c._errno().* = 0;
            ssl_c.ERR_clear_error();
            var got: usize = 0;
            const rc = ssl_c.SSL_read_ex(ssl, buf.ptr + off, buf.len - off, &got);
            if (rc == 1) {
                if (got == 0) return false;
                off += got;
                continue;
            }
            if (isOpenSslEintr(ssl_c.SSL_get_error(ssl, rc)) and !stopping.load(.acquire)) continue;
            return false;
        }
        return true;
    }
    return readAllFd(fd, buf);
}

pub fn writeAllFd(fd: std.posix.fd_t, data: []const u8) bool {
    var off: usize = 0;
    const flags: c_int = if (comptime builtin.os.tag == .linux) std.posix.MSG.NOSIGNAL else 0;
    while (off < data.len) {
        const rc = std.c.send(fd, data.ptr + off, data.len - off, flags);
        if (rc > 0) {
            off += @intCast(rc);
        } else if (rc < 0 and std.posix.errno(rc) == .INTR) {
            continue;
        } else {
            return false;
        }
    }
    return true;
}

fn readAllFd(fd: std.posix.fd_t, buf: []u8) bool {
    var off: usize = 0;
    while (off < buf.len) {
        const rc = std.c.read(fd, buf.ptr + off, buf.len - off);
        if (rc > 0) {
            off += @intCast(rc);
        } else if (rc < 0 and std.posix.errno(rc) == .INTR) {
            continue;
        } else {
            return false;
        }
    }
    return true;
}

test "ZS-372 PeerRpc.stop signals >64 peers, detachLocked bumps epoch, and active replacement reader suppresses stale failPendingForPeer" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    const loopback0 = try std.Io.net.IpAddress.parse("127.0.0.1", 0);

    const NoopHandler = struct {
        fn onRaft(_: *anyopaque, _: t.NodeId, _: []const u8) void {}
        fn onGossip(_: *anyopaque, _: t.NodeId, _: []const GossipEntry) void {}
        fn onSync(_: *anyopaque, alloc: A, _: t.NodeId, payload: []const u8) anyerror![]u8 {
            return alloc.dupe(u8, payload);
        }
    };
    var dummy_ctx: u8 = 0;
    const handler = Handler{
        .context = &dummy_ctx,
        .on_raft = NoopHandler.onRaft,
        .on_gossip = NoopHandler.onGossip,
        .on_forward_write = NoopHandler.onSync,
        .on_shard_query = NoopHandler.onSync,
        .on_shard_snapshot = NoopHandler.onSync,
    };

    // 1. Register 75 peers (>64 fixed stack cap) and verify `stop()` signals EVERY peer!
    {
        const rpc = try PeerRpc.create(a, io, 1, loopback0, &.{}, handler);
        defer rpc.destroy();
        for (2..77) |nid| {
            const addr = try std.Io.net.IpAddress.parse("127.0.0.1", @intCast(20000 + nid));
            try rpc.setPeer(@intCast(nid), addr);
        }
        rpc.stop();
        rpc.lock.lockUncancelable(io);
        defer rpc.lock.unlock(io);
        try std.testing.expectEqual(@as(usize, 75), rpc.peers.count());
        var it = rpc.peers.valueIterator();
        while (it.next()) |cp| {
            try std.testing.expect(cp.*.stop_signaled);
        }
    }

    // 2. `OutboundConn.detachLocked()` increments `epoch` on live socket detach AND a live
    //    replacement `ReaderCtx` prevents stale reader teardown from aborting newer RPCs.
    {
        const rpc1 = try PeerRpc.create(a, io, 1, loopback0, &.{}, handler);
        defer rpc1.destroy();
        const rpc2 = try PeerRpc.create(a, io, 2, loopback0, &.{}, handler);
        defer rpc2.destroy();
        try rpc1.setPeer(2, rpc2.address);
        try rpc2.setPeer(1, rpc1.address);

        // First call establishes both outbound (1->2) and inbound (2->1) streams.
        const r1 = try rpc1.call(2, .shard_query, "ping-1", 5 * std.time.ns_per_s);
        defer a.free(r1);
        try std.testing.expectEqualStrings("ping-1", r1);

        // Detaching the live outbound socket MUST bump `OutboundConn.epoch`!
        const conn12 = blk: {
            rpc1.lock.lockUncancelable(io);
            defer rpc1.lock.unlock(io);
            break :blk rpc1.peers.get(2).?;
        };
        const ep_before = conn12.epoch.load(.acquire);
        conn12.lock.lockUncancelable(io);
        const det = conn12.detachLocked();
        conn12.lock.unlock(io);
        OutboundConn.closeDetached(io, det.stream, det.ssl);
        const ep_after = conn12.epoch.load(.acquire);
        try std.testing.expect(ep_after > ep_before);

        // Subsequent RPC transparently reconnects on the higher epoch and succeeds cleanly.
        const r2 = try rpc1.call(2, .shard_query, "ping-2", 5 * std.time.ns_per_s);
        defer a.free(r2);
        try std.testing.expectEqualStrings("ping-2", r2);

        // 3. Stale `ReaderCtx` teardown MUST skip `failPendingForPeer` when another live
        //    replacement `ReaderCtx` for peer 2 is already active (`S09#3`).
        //    Open a second inbound connection from peer 2 -> peer 1, inject a synthetic
        //    in-flight `PendingRpc` for peer 2 at the current epoch, then shut down ONLY
        //    the first (stale) inbound stream -> the pending waiter MUST stay alive!
        {
            const conn21 = blk_c21: {
                rpc2.lock.lockUncancelable(io);
                defer rpc2.lock.unlock(io);
                break :blk_c21 rpc2.peers.get(1).?;
            };
            // Save & detach rpc2->rpc1 outbound stream so we keep the first fd open while
            // dialing a second parallel connection from rpc2->rpc1.
            conn21.lock.lockUncancelable(io);
            const first_out = conn21.detachLocked();
            conn21.lock.unlock(io);
            defer OutboundConn.closeDetached(io, first_out.stream, first_out.ssl);

            // Second call opens a brand-new 2->1 inbound `ReaderCtx` on `rpc1` alongside the first!
            const r3 = try rpc1.call(2, .shard_query, "ping-3", 5 * std.time.ns_per_s);
            defer a.free(r3);
            try std.testing.expectEqualStrings("ping-3", r3);

            // Verify `rpc1` currently has 2 active `ReaderCtx`s for peer 2.
            var active_readers: usize = 0;
            {
                rpc1.lock.lockUncancelable(io);
                defer rpc1.lock.unlock(io);
                for (rpc1.readers.items) |rc| {
                    if (!rc.done.load(.acquire) and rc.remote_node.load(.acquire) == 2) active_readers += 1;
                }
            }
            try std.testing.expectEqual(@as(usize, 2), active_readers);

            // Park a synthetic in-flight `PendingRpc` for peer 2 at the active epoch.
            const synth_req_id: u64 = 999_999;
            const waiter = try a.create(PendingRpc);
            waiter.* = .{ .target = 2, .peer_epoch = conn12.epoch.load(.acquire) };
            defer {
                rpc1.lock.lockUncancelable(io);
                if (rpc1.pending.fetchRemove(synth_req_id)) |kv| kv.value.release(a);
                rpc1.lock.unlock(io);
                waiter.release(a);
            }
            rpc1.lock.lockUncancelable(io);
            waiter.retain();
            try rpc1.pending.put(a, synth_req_id, waiter);
            rpc1.lock.unlock(io);

            // Close the FIRST (stale) 2->1 stream and wait until its `ReaderCtx` exits (`active == 1`).
            if (first_out.stream) |st| _ = std.c.shutdown(st.socket.handle, std.c.SHUT.RDWR);
            const dl = std.Io.Clock.awake.now(io).nanoseconds + @as(i96, 5 * std.time.ns_per_s);
            while (true) {
                var rem_active: usize = 0;
                rpc1.lock.lockUncancelable(io);
                for (rpc1.readers.items) |rc| {
                    if (!rc.done.load(.acquire) and rc.remote_node.load(.acquire) == 2) rem_active += 1;
                }
                rpc1.lock.unlock(io);
                if (rem_active == 1) break;
                if (std.Io.Clock.awake.now(io).nanoseconds >= dl) return error.DeadlineExceeded;
                io.sleep(.fromMilliseconds(10), .awake) catch {};
            }

            // Because the newer replacement `ReaderCtx` is still active, the stale reader's
            // teardown MUST NOT have aborted our live `PendingRpc` waiter!
            waiter.lock.lockUncancelable(io);
            const aborted = waiter.done;
            waiter.lock.unlock(io);
            try std.testing.expect(!aborted);
        }
    }
}

test "ZS-384 PeerRpc enforces acyclic executor DAG routing for forward_write and shard_snapshot" {
    // 1. `isLeafForwardWrite`: Group 0 (`shard_id == 0`) + leaf shard ops (`BRSHDREV`/`BRSHDFRZ`/`BRSHDBAR`/`BRSHDPRG`)
    //    route to leaf `rpc_exec`; client mutations (`BRSHD001`/`BRSHDSCH`) route to `write_exec`.
    var fw_buf: [20]u8 = undefined;
    std.mem.writeInt(u64, fw_buf[0..8], 0, .little);
    std.mem.writeInt(u32, fw_buf[8..12], 8, .little);
    @memcpy(fw_buf[12..20], "BRMETA01");
    try std.testing.expect(PeerRpc.isLeafForwardWrite(&fw_buf));

    std.mem.writeInt(u64, fw_buf[0..8], 101, .little);
    for ([_][]const u8{ "BRSHDREV", "BRSHDFRZ", "BRSHDBAR", "BRSHDPRG" }) |m| {
        @memcpy(fw_buf[12..20], m);
        try std.testing.expect(PeerRpc.isLeafForwardWrite(&fw_buf));
    }
    for ([_][]const u8{ "BRSHD001", "BRSHDSCH" }) |m| {
        @memcpy(fw_buf[12..20], m);
        try std.testing.expect(!PeerRpc.isLeafForwardWrite(&fw_buf));
    }

    // 2. `isNonLeafShardSnapshot`: `rev_exec`-waiting & outbound-RPC handlers route to `write_exec`,
    //    while inline-snapshot `SCHR`/`UNMT` and `.shard`/`.leader_fenced` `SNOP` stay leaf on `rpc_exec`.
    try std.testing.expect(PeerRpc.isNonLeafShardSnapshot("COLM\x00\x01"));
    try std.testing.expect(PeerRpc.isNonLeafShardSnapshot("DRAIN"));
    try std.testing.expect(PeerRpc.isNonLeafShardSnapshot("BKDR\x01"));
    try std.testing.expect(PeerRpc.isNonLeafShardSnapshot("SNOP\x02\x00\x00\x00\x00\x00\x00\x00\x00")); // .quiesced
    try std.testing.expect(!PeerRpc.isNonLeafShardSnapshot("SNOP\x00\x00\x00\x00\x00\x00\x00\x00\x00")); // .shard
    try std.testing.expect(!PeerRpc.isNonLeafShardSnapshot("SNOP\x01\x00\x00\x00\x00\x00\x00\x00\x00")); // .leader_fenced
    try std.testing.expect(PeerRpc.isNonLeafShardSnapshot("MUNM"));
    try std.testing.expect(PeerRpc.isNonLeafShardSnapshot("KRSY"));
    try std.testing.expect(PeerRpc.isNonLeafShardSnapshot("SCHR")); // legacy 4B
    try std.testing.expect(PeerRpc.isNonLeafShardSnapshot("SCHR\x00\x00\x00\x00")); // 0 seeds, no snap
    try std.testing.expect(!PeerRpc.isNonLeafShardSnapshot("SCHR\x00\x00\x00\x00\x04\x00\x00\x00SNAP")); // inline snap
    var unmt_legacy: [12]u8 = undefined;
    @memcpy(unmt_legacy[0..4], "UNMT");
    std.mem.writeInt(u64, unmt_legacy[4..12], 101, .little);
    try std.testing.expect(PeerRpc.isNonLeafShardSnapshot(&unmt_legacy));
    var unmt_inline: [20]u8 = undefined;
    @memcpy(unmt_inline[0..12], &unmt_legacy);
    std.mem.writeInt(u32, unmt_inline[12..16], 4, .little);
    @memcpy(unmt_inline[16..20], "SNAP");
    try std.testing.expect(!PeerRpc.isNonLeafShardSnapshot(&unmt_inline));
    try std.testing.expect(!PeerRpc.isNonLeafShardSnapshot("MPUL"));
    try std.testing.expect(!PeerRpc.isNonLeafShardSnapshot("LDRQ\x00\x00\x00\x00\x00\x00\x00\x00"));
    try std.testing.expect(!PeerRpc.isNonLeafShardSnapshot("LLIV"));
}
